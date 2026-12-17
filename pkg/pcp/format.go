package pcp

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// ListenerDegraded reports whether the daemon-reported PCP listener has zero
// active sockets or any failed/unresolved desired bindings (#20193).
func (st *Stats) ListenerDegraded() bool {
	if st == nil || !st.ListenerStateKnown {
		return false
	}
	return st.BindingsActive == 0 ||
		st.BindingsFailed > 0 ||
		st.BindingsUnresolved > 0 ||
		(st.BindingsDesired > 0 && st.BindingsActive < st.BindingsDesired)
}

// ListenerStatusSummary returns a concise operator status label describing the
// live UDP listener state (#20193).
func (st *Stats) ListenerStatusSummary() string {
	if st == nil {
		return "not running"
	}
	if !st.ListenerStateKnown {
		return "running"
	}
	if st.BindingsActive == 0 {
		if st.ListenerRetrying {
			return "not listening (0 active sockets, retry active)"
		}
		return "not listening (0 active sockets)"
	}
	if st.ListenerDegraded() {
		if st.ListenerRetrying {
			return fmt.Sprintf("degraded (%d/%d sockets active, retry active)", st.BindingsActive, st.BindingsDesired)
		}
		return fmt.Sprintf("degraded (%d/%d sockets active)", st.BindingsActive, st.BindingsDesired)
	}
	return fmt.Sprintf("listening (%d active socket(s))", st.BindingsActive)
}

// FormatStats writes human-readable PCP runtime counters for `show security nat pcp`.
func FormatStats(w io.Writer, st *Stats) {
	if st == nil {
		fmt.Fprintln(w, "PCP server not running")
		return
	}
	fmt.Fprintf(w, "PCP Statistics (Epoch: %ds, Active mappings: %d):\n", st.Epoch, st.Active)
	if st.ListenerStateKnown {
		fmt.Fprintf(w, "  Listener: %s (active=%d desired=%d failed=%d unresolved=%d retrying=%v)\n",
			st.ListenerStatusSummary(), st.BindingsActive, st.BindingsDesired,
			st.BindingsFailed, st.BindingsUnresolved, st.ListenerRetrying)
	}
	fmt.Fprintf(w, "  Requests: total=%d announce=%d map=%d peer=%d\n",
		st.Requests, st.Announce, st.Map, st.Peer)
	fmt.Fprintf(w, "  Leases: created=%d adopted=%d refreshed=%d deleted=%d expired=%d cleared=%d synced=%d\n",
		st.Created, st.Adopted, st.Refreshed, st.Deleted, st.Expired, st.Cleared, st.Synced)
	fmt.Fprintf(w, "  Drops: not-inside=%d not-subscriber=%d rate-limited=%d queue-full=%d short=%d\n",
		st.DropNotInside, st.DropNotSubscriber, st.DropRateLimited, st.DropQueueFull, st.DropShort)
	fmt.Fprintf(w, "  Refusals: filter-denied=%d third-party=%d local-target=%d nonce-mismatch=%d addr-mismatch=%d busy=%d\n",
		st.FilterDenied, st.ThirdPartyRefused, st.LocalTarget, st.NonceMismatch, st.AddressMismatch, st.BackendBusy)
	var codes []string
	for code, count := range st.Responses {
		if count > 0 {
			codes = append(codes, fmt.Sprintf("%s=%d", ResultName(uint8(code)), count))
		}
	}
	if len(codes) > 0 {
		fmt.Fprintf(w, "  Responses: %s\n", strings.Join(codes, " "))
	}
}

// LeaseDisplay holds the compact value fields needed to sort and render one
// active PCP mapping row without allocating or cloning filter slices
// (#20789, #20923).
type LeaseDisplay struct {
	Opcode      uint8
	Proto       uint8
	VRF         uint32
	Internal    netip.AddrPort
	External    netip.AddrPort
	Remote      netip.AddrPort
	FilterCount int
	Client      netip.Addr
	Expires     time.Time
}

// LeaseDisplaySnapshot carries a bounded sorted prefix of active PCP mappings
// together with the exact total active lease count (#20789).
type LeaseDisplaySnapshot struct {
	Total int
	Rows  []LeaseDisplay
}

// Display projects a full LeaseInfo into its compact display representation.
func (l LeaseInfo) Display() LeaseDisplay {
	return LeaseDisplay{
		Opcode:      l.Opcode,
		Proto:       l.Proto,
		VRF:         l.VRF,
		Internal:    l.Internal,
		External:    l.External,
		Remote:      l.Remote,
		FilterCount: len(l.Filters),
		Client:      l.Client,
		Expires:     l.Expires,
	}
}

// CompareLeaseDisplay defines the single canonical ordering shared across local
// CLI and remote gRPC PCP mapping tables (#20923): VRF, numeric Internal IP,
// Internal port, Proto, numeric External IP, External port, numeric Remote IP,
// Remote port, Opcode, and numeric Client IP.
func CompareLeaseDisplay(a, b LeaseDisplay) int {
	if a.VRF != b.VRF {
		if a.VRF < b.VRF {
			return -1
		}
		return 1
	}
	if c := a.Internal.Addr().Compare(b.Internal.Addr()); c != 0 {
		return c
	}
	if a.Internal.Port() != b.Internal.Port() {
		if a.Internal.Port() < b.Internal.Port() {
			return -1
		}
		return 1
	}
	if a.Proto != b.Proto {
		if a.Proto < b.Proto {
			return -1
		}
		return 1
	}
	if c := a.External.Addr().Compare(b.External.Addr()); c != 0 {
		return c
	}
	if a.External.Port() != b.External.Port() {
		if a.External.Port() < b.External.Port() {
			return -1
		}
		return 1
	}
	if c := a.Remote.Addr().Compare(b.Remote.Addr()); c != 0 {
		return c
	}
	if a.Remote.Port() != b.Remote.Port() {
		if a.Remote.Port() < b.Remote.Port() {
			return -1
		}
		return 1
	}
	if a.Opcode != b.Opcode {
		if a.Opcode < b.Opcode {
			return -1
		}
		return 1
	}
	return a.Client.Compare(b.Client)
}

// CompareLeaseInfo compares two LeaseInfo values using the canonical
// CompareLeaseDisplay ordering (#20923).
func CompareLeaseInfo(a, b LeaseInfo) int {
	return CompareLeaseDisplay(a.Display(), b.Display())
}

// SelectSmallestLeaseDisplays selects the smallest `limit` rows from a slice
// of LeaseInfo using a bounded max-heap and canonical CompareLeaseDisplay
// ordering (#20789, #20923).
func SelectSmallestLeaseDisplays(leases []LeaseInfo, limit int) LeaseDisplaySnapshot {
	total := len(leases)
	if total == 0 {
		return LeaseDisplaySnapshot{}
	}
	if limit < 1 {
		limit = 1
	}
	if total <= limit {
		rows := make([]LeaseDisplay, total)
		for i, l := range leases {
			rows[i] = l.Display()
		}
		sort.Slice(rows, func(i, j int) bool {
			return CompareLeaseDisplay(rows[i], rows[j]) < 0
		})
		return LeaseDisplaySnapshot{Total: total, Rows: rows}
	}
	h := make([]LeaseDisplay, 0, limit)
	for _, l := range leases {
		d := l.Display()
		if len(h) < limit {
			h = append(h, d)
			for i := len(h) - 1; i > 0; {
				p := (i - 1) / 2
				if CompareLeaseDisplay(h[i], h[p]) <= 0 {
					break
				}
				h[i], h[p] = h[p], h[i]
				i = p
			}
			continue
		}
		if CompareLeaseDisplay(d, h[0]) >= 0 {
			continue
		}
		h[0] = d
		for i := 0; ; {
			left := 2*i + 1
			if left >= len(h) {
				break
			}
			largest := left
			if right := left + 1; right < len(h) && CompareLeaseDisplay(h[right], h[left]) > 0 {
				largest = right
			}
			if CompareLeaseDisplay(h[largest], h[i]) <= 0 {
				break
			}
			h[i], h[largest] = h[largest], h[i]
			i = largest
		}
	}
	sort.Slice(h, func(i, j int) bool {
		return CompareLeaseDisplay(h[i], h[j]) < 0
	})
	return LeaseDisplaySnapshot{Total: total, Rows: h}
}

// FormatLeasesHeader writes the shared active PCP mappings table header (#20923).
func FormatLeasesHeader(w io.Writer, total int) {
	fmt.Fprintf(w, "Active PCP Mappings (%d):\n", total)
	fmt.Fprintf(w, "  %-6s %-5s %-4s %-22s %-22s %-22s %-8s %s\n",
		"OPCODE", "PROTO", "VRF", "INTERNAL", "EXTERNAL", "REMOTE/FILTERS", "TTL", "CLIENT")
}

// FormatLeaseDisplayRow renders a single PCP mapping row using the shared
// formatting contract across local CLI and remote gRPC views (#20923).
func FormatLeaseDisplayRow(l LeaseDisplay, now time.Time) string {
	rem := l.Expires.Sub(now).Truncate(time.Second)
	if rem < 0 {
		rem = 0
	}
	scope := "*"
	if l.Remote.IsValid() {
		scope = l.Remote.String()
	} else if l.FilterCount > 0 {
		scope = fmt.Sprintf("%d filter(s)", l.FilterCount)
	}
	return fmt.Sprintf("  %-6s %-5d %-4d %-22s %-22s %-22s %-8s %s\n",
		OpcodeName(l.Opcode), l.Proto, l.VRF,
		l.Internal.String(), l.External.String(), scope,
		rem.String(), l.Client.String())
}

// FormatLeases writes a sorted table of active PCP mappings for `show security nat pcp mappings`.
func FormatLeases(w io.Writer, leases []LeaseInfo, now time.Time) {
	if len(leases) == 0 {
		fmt.Fprintln(w, "No active PCP mappings")
		return
	}
	rows := make([]LeaseDisplay, len(leases))
	for i, l := range leases {
		rows[i] = l.Display()
	}
	sort.Slice(rows, func(i, j int) bool {
		return CompareLeaseDisplay(rows[i], rows[j]) < 0
	})
	FormatLeasesHeader(w, len(rows))
	for _, r := range rows {
		io.WriteString(w, FormatLeaseDisplayRow(r, now))
	}
}
