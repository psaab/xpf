package natshow

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"time"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/dataplane"
)

// persistentNATTable resolves the persistent-NAT table ONCE.
//
// #2114/#6743-F2: the daemon hands these renderers a live indirection
// whose GetPersistentNAT() performs a fresh cell load per call, so the
// old `dp.GetPersistentNAT() == nil` check followed by a second
// `dp.GetPersistentNAT().All()` was a check-then-use across two distinct
// resolutions — a setDataplane(nil) in between nil-dereferenced. One
// resolution bound to a local removes the window; the pointer is then
// live for the render, bounded by the #6741 lifetime gap.
func persistentNATTable(dp Reader) *dataplane.PersistentNATTable {
	if dp == nil {
		return nil
	}
	return dp.GetPersistentNAT()
}

// RenderPersistent renders the persistent-NAT bindings table with
// remaining timeout per binding.
//
// It takes NO context because it drives NO conntrack walk. #7315's premise
// listed it among the four walking ShowText topics, citing persistent.go:85
// and :102 — but both of those lines are inside RenderPersistentDetail
// below. This renderer's only dataplane read is PersistentNATTable.All(),
// an O(bindings) snapshot copy of an in-process map taken under that
// table's own RWMutex (#4811); it touches no conntrack bucket and holds no
// session-store lock. A ctx parameter here would be a cancellation
// guarantee with nothing to cancel.
func RenderPersistent(w io.Writer, dp Reader) {
	// #2114/#6743-F2: single resolution — see persistentNATTable.
	table := persistentNATTable(dp)
	if table == nil {
		io.WriteString(w, "Persistent NAT table not available\n")
		return
	}
	bindings := table.All()
	if len(bindings) == 0 {
		io.WriteString(w, "No persistent NAT bindings\n")
		return
	}
	fmt.Fprintf(w, "Total persistent NAT bindings: %d\n\n", len(bindings))
	fmt.Fprintf(w, "%-20s %-8s %-20s %-8s %-15s %-10s\n",
		"Source IP", "SrcPort", "NAT IP", "NATPort", "Pool", "Timeout")
	for _, b := range bindings {
		remaining := time.Until(b.LastSeen.Add(b.Timeout))
		if remaining < 0 {
			remaining = 0
		}
		fmt.Fprintf(w, "%-20s %-8d %-20s %-8d %-15s %-10s\n",
			b.SrcIP, b.SrcPort, b.NatIP, b.NatPort, b.PoolName,
			remaining.Truncate(time.Second))
	}
}

type persistentNATKey struct {
	addr          netip.Addr
	port          uint16
	protocol      uint8
	routingDomain uint32
}

type persistentNATEndpointKey struct {
	addr netip.Addr
	port uint16
}

// natSessionPortHostOrder decodes a BPF/Rust-mirrored __be16 port stored in
// native-endian uint16 form into host byte order (#20646). Matches the
// native-endian byte recovery used for SessionValue.NATSrcIP above and
// ntohs(val.NATSrcPort) in pkg/cli/cli_show_flow.go.
func natSessionPortHostOrder(raw uint16) uint16 {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], raw)
	return binary.BigEndian.Uint16(b[:])
}

// tallyPersistentSessions counts active forward SNAT sessions matching the
// requested persistent NAT bindings. Maps are preseeded with only the target
// keys derived from bindings so unrelated translated endpoints are never
// retained (#20773), and mirrored session ports are decoded from network order
// once at the walk boundary (#20646).
func tallyPersistentSessions(ctx context.Context, dp Reader, bindings []*dataplane.PersistentNATBinding) (map[persistentNATKey]int, map[persistentNATEndpointKey]int, error) {
	var legacySessionCounts map[persistentNATEndpointKey]int
	sessionCounts := make(map[persistentNATKey]int)
	for _, b := range bindings {
		if b.Protocol == 0 && b.RoutingScope == 0 {
			if legacySessionCounts == nil {
				legacySessionCounts = make(map[persistentNATEndpointKey]int)
			}
			legacySessionCounts[persistentNATEndpointKey{b.NatIP, b.NatPort}] = 0
			continue
		}
		sessionCounts[persistentNATKey{
			addr:          b.NatIP,
			port:          b.NatPort,
			protocol:      b.Protocol,
			routingDomain: persistentRoutingScopeWire(b.RoutingScope),
		}] = 0
	}
	scanErr := walkSessionEntries(ctx, dp,
		func(key dataplane.SessionKey, val dataplane.SessionValue) {
			if val.IsReverse == 0 && val.Flags&dataplane.SessFlagSNAT != 0 {
				// SessionValue.NATSrcIP is a `uint32` holding the IP's
				// network-order bytes in native-endian word form (the
				// BPF `__be32` is serialized as native-endian uint32 by
				// cilium/ebpf; see CLAUDE.md "Byte Order"). Recover the
				// original 4 bytes via NativeEndian.PutUint32 to match
				// conntrack/gc.go:277-279's storage path. Do NOT use
				// BigEndian here — that would re-swap the bytes.
				var ip4 [4]byte
				binary.NativeEndian.PutUint32(ip4[:], val.NATSrcIP)
				addr := netip.AddrFrom4(ip4)
				port := natSessionPortHostOrder(val.NATSrcPort)
				if legacySessionCounts != nil {
					ek := persistentNATEndpointKey{addr, port}
					if _, ok := legacySessionCounts[ek]; ok {
						legacySessionCounts[ek]++
					}
				}
				if len(sessionCounts) > 0 {
					nk := persistentNATKey{
						addr:          addr,
						port:          port,
						protocol:      key.Protocol,
						routingDomain: persistentRoutingScopeWire(val.RoutingDomain),
					}
					if _, ok := sessionCounts[nk]; ok {
						sessionCounts[nk]++
					}
				}
			}
		},
		func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
			if val.IsReverse == 0 && val.Flags&dataplane.SessFlagSNAT != 0 {
				// Match conntrack/gc.go:397 — no Unmap, the binding
				// stores the 16-byte form for v6 NAT.
				addr := netip.AddrFrom16(val.NATSrcIP)
				port := natSessionPortHostOrder(val.NATSrcPort)
				if legacySessionCounts != nil {
					ek := persistentNATEndpointKey{addr, port}
					if _, ok := legacySessionCounts[ek]; ok {
						legacySessionCounts[ek]++
					}
				}
				if len(sessionCounts) > 0 {
					nk := persistentNATKey{
						addr:          addr,
						port:          port,
						protocol:      key.Protocol,
						routingDomain: persistentRoutingScopeWire(val.RoutingDomain),
					}
					if _, ok := sessionCounts[nk]; ok {
						sessionCounts[nk]++
					}
				}
			}
		})
	return sessionCounts, legacySessionCounts, scanErr
}

// RenderPersistentDetail renders per-binding detail for persistent-NAT
// bindings, including current session counts per translated endpoint,
// protocol and routing scope. ctx is the admission-lease context (#7315);
// the v4+v6 session tally below stops on cancellation via the shared walk.
func RenderPersistentDetail(ctx context.Context, w io.Writer, dp Reader) {
	// #2114/#6743-F2: single resolution — see persistentNATTable.
	table := persistentNATTable(dp)
	if table == nil {
		io.WriteString(w, "Persistent NAT table not available\n")
		return
	}
	bindings := table.All()
	if len(bindings) == 0 {
		io.WriteString(w, "No persistent NAT bindings\n")
		return
	}
	sessionCounts, legacySessionCounts, scanErr := tallyPersistentSessions(ctx, dp, bindings)

	noteSessionScanError(w, scanErr)
	fmt.Fprintf(w, "Total persistent NAT bindings: %d\n\n", len(bindings))
	for i, b := range bindings {
		if i > 0 {
			io.WriteString(w, "\n")
		}
		remaining := time.Until(b.LastSeen.Add(b.Timeout))
		if remaining < 0 {
			remaining = 0
		}
		var sessions int
		if b.Protocol == 0 && b.RoutingScope == 0 {
			sessions = legacySessionCounts[persistentNATEndpointKey{b.NatIP, b.NatPort}]
		} else {
			sessions = sessionCounts[persistentNATKey{
				addr:          b.NatIP,
				port:          b.NatPort,
				protocol:      b.Protocol,
				routingDomain: persistentRoutingScopeWire(b.RoutingScope),
			}]
		}

		fmt.Fprintf(w, "Persistent NAT binding:\n")
		fmt.Fprintf(w, "  Internal IP:        %s\n", b.SrcIP)
		fmt.Fprintf(w, "  Internal port:      %d\n", b.SrcPort)
		fmt.Fprintf(w, "  Reflexive IP:       %s\n", b.NatIP)
		fmt.Fprintf(w, "  Reflexive port:     %d\n", b.NatPort)
		fmt.Fprintf(w, "  Pool:               %s\n", b.PoolName)
		if b.Protocol != 0 {
			fmt.Fprintf(w, "  Protocol:           %s\n", persistentProtocolName(b.Protocol))
		}
		fmt.Fprintf(w, "  Routing scope:      %d\n", b.RoutingScope)
		// #3193: render the full three-way persistent-NAT permit mode
		// (any-remote-host / target-host / target-host-port), not the
		// pre-#3193 binary any-remote-host flag — an operator could not
		// otherwise tell target-host from target-host-port.
		fmt.Fprintf(w, "  Permit:             %s\n", b.PermitMode())
		for _, remote := range b.PermittedRemotes {
			if remote.Port == 0 {
				fmt.Fprintf(w, "  Permitted remote:   %s (any port)\n", remote.IP)
			} else {
				fmt.Fprintf(w, "  Permitted remote:   %s:%d\n", remote.IP, remote.Port)
			}
		}
		fmt.Fprintf(w, "  Current sessions:   %d\n", sessions)
		fmt.Fprintf(w, "  Left time:          %s\n", remaining.Truncate(time.Second))
		fmt.Fprintf(w, "  Configured timeout: %ds\n", int(b.Timeout.Seconds()))
	}
}

// persistentRoutingScopeWire maps raw and helper-wire routing domains to the
// representation used in the join. The Go session store carries default scope
// 0 while the Rust helper states the default as wire marker 1.
func persistentRoutingScopeWire(scope uint32) uint32 {
	if scope == 0 {
		return 1
	}
	return scope
}

// persistentProtocolName renders a lease protocol number, falling back to
// the decimal number for protocols appid does not name.
func persistentProtocolName(protocol uint8) string {
	if name := appid.ProtocolName(protocol); name != "" {
		return name
	}
	return strconv.Itoa(int(protocol))
}
