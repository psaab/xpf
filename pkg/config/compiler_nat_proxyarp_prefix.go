package config

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// compiler_nat_proxyarp_prefix.go carries the #6559 host expansion for
// `security nat proxy-arp ... address <prefix>`.
//
// THE DEFECT. `ProxyARPEntry.Addresses` is documented as "/32 CIDRs (expanded
// from ranges)", and the installer reads it that way: pkg/dataplane/proxyarp.go
// parses each entry with netip.ParsePrefix and keys the desired set on
// `prefix.Addr()` alone — one kernel NTF_PROXY neighbour per configured STRING.
// The prefix length is referenced nowhere. So `address 10.0.1.0/24` installed
// exactly one entry.
//
// It is worse than "the base address only", because ParsePrefix does NOT mask:
// Addr() returns the address exactly as authored. For a CANONICAL prefix that
// is the NETWORK address, which no host ever ARPs for — the block gets ZERO
// useful proxy entries while the per-interface proxy_arp/proxy_ndp sysctl is
// still switched on, so the operator sees "proxy-arp configured" with nothing
// behind it. And it committed clean: validateProxyARPAddressesStrict checks
// parseability, and `netip.ParsePrefix("10.0.1.0/24")` parses fine.
//
// WHY THE COMPILER AND NOT THE INSTALLER. `Addresses` is the compiled contract
// the commit gate reads and the type comment describes. Expanding at the
// installer instead would leave both of those lying, and would put the bound
// on the far side of the gate that has to reject an over-bound block.
//
// THE BOUND IS 256, MATCHING THE RANGE SIBLING. `address <low> to <high>` — the
// other spelling of "a block of proxy-ARP addresses", under the SAME stanza —
// already expands with a hard cap of 256 (expandAddressRange,
// compiler_nat_helpers.go). Two spellings of one intent must not carry
// different caps, so the prefix branch takes the range branch's number rather
// than destination.rs's MAX_LOCAL_PREFIX_HOSTS (4096), which governs a
// different surface (the userspace local-address set, not kernel neighbour
// entries + a GARP each). A /24 is 256 addresses and fits (inclusive of block
// endpoints, #19253); anything larger is rejected at commit rather than
// silently truncated.
//
// OVER-BOUND BLOCKS ARE LEFT AUTHORED, ON PURPOSE. When the host count exceeds
// the cap this function returns the value UNCHANGED. That keeps the offending
// prefix visible to validateProxyARPAddressesStrict, which rejects it on the
// strict path and warns on the tolerant one (#1960 no-brick: an appliance whose
// active config already carries an oversized block must still boot, and on that
// path the installed set is byte-identical to today's — one useless entry —
// so a leniently-loaded config is no worse than before this change).

// proxyARPMaxExpandedHosts is the per-statement host cap, deliberately equal to
// expandAddressRange's range cap (see the file comment).
const proxyARPMaxExpandedHosts = 256

// proxyARPHostSuffix returns the single-host prefix suffix for a bare address.
//
// Before #6559 the compiler appended "/32" unconditionally, so a bare IPv6
// address compiled to e.g. "2001:db8::1/32". That parsed, and Addr() recovered
// the full address, so the INSTALL was correct by accident — but the compiled
// form was a 32-bit prefix on a 128-bit address, indistinguishable from an
// authored /32 v6 block. That ambiguity has to go before a prefix length can
// mean anything here, because the expansion below keys on exactly that
// distinction.
func proxyARPHostSuffix(addr string) string {
	if a, err := netip.ParseAddr(addr); err == nil && a.Is6() && !a.Is4In6() {
		return "/128"
	}
	return "/32"
}

// proxyARPUnmap4In6 converts a v4-mapped prefix (`::ffff:a.b.c.d/N`) to its v4
// equivalent, converting the MASK as well as the address. Every other prefix is
// returned unchanged, so this is a no-op for genuine v6 and for plain v4.
//
// #8631: two layers classified the identical literal differently. The installer
// (`pkg/dataplane/proxyarp.go`) asks `addr.Is6() && !addr.Is4In6()`, so a
// `::ffff:` block is v4 and installs as AF_INET. The expansion here asked
// `addr.Is4()`, which is FALSE for a 4-in-6 address, so the same literal
// expanded under v6 rules — no network-address skip, and a `/128` suffix. A
// v4-mapped block therefore expanded into host entries the installer then
// treated as v4, including the network address no host ARPs for.
//
// THE MASK IS THE TRAP, and it is why this is not `Unmap()` and done. A
// prefix length on a 4-in-6 address is in v6 bit-space: `::ffff:10.0.0.0/126`
// describes four addresses, and the v4-equivalent mask is `126 - 96 = 30`.
// Unmapping the address while keeping `Bits()` at 126 constructs a v4 address
// with a /126 mask — not a narrower answer, an INVALID one, and everything
// downstream is then wrong in a new way.
//
// `Bits() < 96` is left ALONE rather than converted. Such a prefix does not
// denote a v4 block at all (`/64` would convert to a nonsensical `-32`), and it
// already fails closed: it is over the expansion cap, so it survives to
// `proxyARPNonHostPrefixError` and is rejected at commit. Converting it would
// replace a clear refusal with a malformed prefix.
//
// That floor and the `IsValid` check below are REDUNDANT with each other, and
// deliberately so — deleting the floor leaves every #8631 cell green, which was
// measured rather than assumed. `netip.PrefixFrom` returns an invalid prefix
// for a negative length, so the backstop catches the same inputs. The floor is
// kept because it states the INTENT ("below /96 is not a v4 block") where
// `IsValid` only states the mechanism, and a reader deleting either one should
// know the other still holds rather than discovering it from a green suite.
func proxyARPUnmap4In6(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if !addr.Is4In6() || p.Bits() < 96 {
		return p
	}
	q := netip.PrefixFrom(addr.Unmap(), p.Bits()-96)
	if !q.IsValid() {
		return p
	}
	return q
}

// expandProxyARPPrefix expands one compiled proxy-ARP address value into the
// single-host prefixes the installer must program.
//
// A value that is already a single host, that does not parse, or whose host
// count exceeds proxyARPMaxExpandedHosts is returned unchanged as a one-element
// slice — the first two so this function never changes what an existing valid
// or already-diagnosed config installs, the third so the commit gate can see
// and reject the oversized block.
//
// #19253: every address in the prefix (first..=last inclusive, 2^host_bits) is
// expanded, matching the sibling `address <low> to <high>` range spelling
// (expandAddressRange) and all NAT dataplane pool expanders (Rust SNAT
// expand.rs, Go deterministic.go, static_nat.rs, destination.rs). A NAT pool
// carved as a sub-prefix of a wider connected L2 subnet (e.g. 203.0.113.128/26
// or /30 on a 203.0.113.1/24 WAN) or routed off-subnet uses its block edges as
// ordinary unicast hosts; skipping them unconditionally left flows minted on
// those addresses with no ARP answer. Connected-subnet network and broadcast
// addresses are excluded separately in pruneProxyARPConnectedSubnetEdges once
// interface subnets are compiled (P5).
func expandProxyARPPrefix(value string) []string {
	p, err := netip.ParsePrefix(value)
	if err != nil {
		return []string{value}
	}
	// #8631: decide v4-ness ONCE, here, on the same rule the installer uses.
	// `value` is re-derived so every return below — including the single-host
	// early return — emits the normalized literal rather than a v4 address
	// still wearing a v6 mask.
	if q := proxyARPUnmap4In6(p); q != p {
		p = q
		value = q.String()
	}
	addr := p.Addr()
	if p.Bits() == addr.BitLen() {
		// Already a single host.
		return []string{value}
	}
	n, ok := proxyARPPrefixHostCount(p)
	if !ok || n == 0 || n > proxyARPMaxExpandedHosts {
		return []string{value}
	}

	// Masked() is what makes this deterministic: an operator may author
	// `10.0.1.5/24`, which describes the same BLOCK as `10.0.1.0/24`. Both must
	// expand to the same host set, or the installed entries would depend on
	// which address inside the block happened to be typed.
	cur := p.Masked().Addr()
	out := make([]string, 0, n)
	suffix := "/32"
	if !addr.Is4() {
		suffix = "/128"
	}
	for i := 0; i < n; i++ {
		if !cur.IsValid() {
			break
		}
		out = append(out, cur.String()+suffix)
		cur = cur.Next()
	}
	if len(out) == 0 {
		return []string{value}
	}
	return out
}

// proxyARPPrefixHostCount returns the number of addresses in a multi-host
// prefix (2^(BitLen - Bits), inclusive of first and last, #19253), and false
// when that count cannot be represented (a v6 block wider than the cap can be,
// by many orders of magnitude).
//
// It is computed in a width that cannot wrap: the widest block this can be
// asked about is bounded below by the caller's cap check, and a v6 prefix
// shorter than /120 is reported as over-cap without ever forming the count.
func proxyARPPrefixHostCount(p netip.Prefix) (int, bool) {
	// #8631: normalize here too, so the count and the expansion cannot
	// disagree about what a `::ffff:` block is. Both callers reach this.
	p = proxyARPUnmap4In6(p)
	bits := p.Addr().BitLen() - p.Bits()
	if bits < 0 {
		return 0, false
	}
	// Anything with more than 16 host bits is over any plausible cap and would
	// overflow the shift on a 32-bit int; report it as un-representable rather
	// than forming a wrapped count (the #5194 A3-b2-F9 lesson from
	// expandAddressRange, where a uint32 +1 wrapped to 0 and let an oversized
	// range through as an EMPTY pool).
	if bits > 16 {
		return 0, false
	}
	return 1 << uint(bits), true
}

// pruneProxyARPConnectedSubnetEdges removes compiled single-host IPv4 proxy-ARP
// addresses that equal the network or broadcast address of an IPv4 subnet
// directly connected to the same interface (#19253).
//
// Why P5 (after compileSections) instead of P4 (expandProxyARPPrefix):
//   - A carved NAT sub-block (e.g. 203.0.113.128/26 or /30 on a 203.0.113.1/24
//     WAN) or a routed non-connected pool block (198.51.100.0/29 on a
//     10.0.0.1/24 WAN) has ordinary unicast hosts at its block edges; pruning
//     only against the interface's actual connected subnet(s) preserves those
//     edges while still refusing to proxy-ARP or GARP the connected segment's
//     own network (.0) and directed-broadcast (.255) addresses.
//   - `security` may be authored before or after `interfaces`, so connected
//     interface subnets are only complete once compileSections finishes.
//
// Connected /31 (RFC 3021) and /32 interface addresses have no network or
// broadcast address and exclude nothing. IPv6 has no broadcast address and is
// never pruned. Unexpanded over-cap prefixes (Bits() != 32) and unparseable
// literals are left untouched so validateProxyARPAddressesStrict (P6b) still
// sees and diagnoses them verbatim.
func pruneProxyARPConnectedSubnetEdges(cfg *Config) {
	if cfg == nil || len(cfg.Security.NAT.ProxyARP) == 0 || len(cfg.Interfaces.Interfaces) == 0 {
		return
	}
	tunMap := cfg.TunnelNameMap()
	connectedEdges := make(map[string]map[netip.Addr]struct{})
	for ifName, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		for unitNum, unit := range ifc.Units {
			if unit == nil || len(unit.Addresses) == 0 {
				continue
			}
			unitRef := fmt.Sprintf("%s.%d", ifName, unitNum)
			kernelIf := cfg.ResolveKernelIfNameWith(unitRef, tunMap)
			if kernelIf == "" {
				continue
			}
			for _, raw := range unit.Addresses {
				netAddr, bcastAddr, ok := ipv4ConnectedSubnetEdges(raw)
				if !ok {
					continue
				}
				edges := connectedEdges[kernelIf]
				if edges == nil {
					edges = make(map[netip.Addr]struct{}, 2)
					connectedEdges[kernelIf] = edges
				}
				edges[netAddr] = struct{}{}
				edges[bcastAddr] = struct{}{}
			}
		}
	}
	if len(connectedEdges) == 0 {
		return
	}
	for _, entry := range cfg.Security.NAT.ProxyARP {
		if entry == nil || len(entry.Addresses) == 0 {
			continue
		}
		edges := proxyARPConnectedEdgesFor(cfg, entry.Interface, tunMap, connectedEdges)
		if len(edges) == 0 {
			continue
		}
		pruneCount := 0
		for _, raw := range entry.Addresses {
			if isPrunableProxyARPSubnetEdge(raw, edges) {
				pruneCount++
			}
		}
		if pruneCount == 0 {
			continue
		}
		if pruneCount == len(entry.Addresses) {
			entry.Addresses = nil
			continue
		}
		filtered := make([]string, 0, len(entry.Addresses)-pruneCount)
		for _, raw := range entry.Addresses {
			if !isPrunableProxyARPSubnetEdge(raw, edges) {
				filtered = append(filtered, raw)
			}
		}
		entry.Addresses = filtered
	}
}

// proxyARPConnectedEdgesFor looks up the connected IPv4 subnet edge set for a
// proxy-arp interface ref. If the ref names a unit on a RETH member physical
// interface (whose logical units live on its RedundantParent RETH), fall back
// to resolving the corresponding unit on the parent RETH.
func proxyARPConnectedEdgesFor(cfg *Config, ref string, tunMap map[string]string, connectedEdges map[string]map[netip.Addr]struct{}) map[netip.Addr]struct{} {
	kernelIf := cfg.ResolveKernelIfNameWith(ref, tunMap)
	if edges := connectedEdges[kernelIf]; len(edges) > 0 {
		return edges
	}
	s := cfg.SplitInterfaceUnitRef(ref)
	if _, ifc, ok := LookupInterfaceByLinuxName(cfg, s.Base); ok && ifc != nil && ifc.RedundantParent != "" {
		parentRef := ifc.RedundantParent
		if s.HasUnit {
			parentRef = parentRef + "." + s.UnitTok
		}
		return connectedEdges[cfg.ResolveKernelIfNameWith(parentRef, tunMap)]
	}
	return nil
}

// ipv4ConnectedSubnetEdges returns the network and directed-broadcast addresses
// of a connected IPv4 subnet prefix with length 1..30. /31 (RFC 3021), /32, /0,
// IPv6, and unparseable strings return ok=false.
func ipv4ConnectedSubnetEdges(raw string) (netip.Addr, netip.Addr, bool) {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	p = proxyARPUnmap4In6(p)
	if !p.Addr().Is4() || p.Bits() < 1 || p.Bits() >= 31 {
		return netip.Addr{}, netip.Addr{}, false
	}
	netAddr := p.Masked().Addr()
	b := netAddr.As4()
	netU32 := binary.BigEndian.Uint32(b[:])
	hostMask := (uint32(1) << uint(32-p.Bits())) - 1
	var bb [4]byte
	binary.BigEndian.PutUint32(bb[:], netU32|hostMask)
	return netAddr, netip.AddrFrom4(bb), true
}

// isPrunableProxyARPSubnetEdge reports whether a compiled proxy-ARP entry is a
// single-host IPv4 address matching a connected subnet's network or broadcast
// address. Over-cap multi-host prefixes (Bits() != 32), IPv6 addresses, and
// unparseable literals return false so downstream validators see them verbatim.
func isPrunableProxyARPSubnetEdge(raw string, edges map[netip.Addr]struct{}) bool {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return false
	}
	p = proxyARPUnmap4In6(p)
	if !p.Addr().Is4() || p.Bits() != 32 {
		return false
	}
	_, ok := edges[p.Addr()]
	return ok
}

// proxyARPNonHostPrefixError reports a compiled proxy-ARP address that is still
// a multi-host prefix after expansion — i.e. one whose host count exceeded
// proxyARPMaxExpandedHosts. Returns nil for every single-host value.
func proxyARPNonHostPrefixError(iface, addr string) error {
	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return nil // the parse arm of the gate owns this one
	}
	// #8631: a mapped single host (`::ffff:10.0.0.1/128`) is a v4 /32, so
	// normalize before the single-host test or it is misread as multi-host.
	// The error text below still quotes the address AS AUTHORED.
	p = proxyARPUnmap4In6(p)
	if p.Bits() == p.Addr().BitLen() {
		return nil
	}
	n, ok := proxyARPPrefixHostCount(p)
	size := "more than 65536"
	if ok {
		size = fmt.Sprintf("%d", n)
	}
	return fmt.Errorf(
		"security nat proxy-arp interface %q address %q covers %s hosts, more than "+
			"the %d this statement can install. The dataplane programs ONE kernel "+
			"proxy-neighbour entry per compiled address and sends a gratuitous "+
			"ARP for each, so an unbounded block cannot be expanded; before #6559 "+
			"it was not expanded at all and the whole block installed a single "+
			"entry for the address as authored — for a canonical prefix that is "+
			"the NETWORK address, which no host ARPs for, so the block answered "+
			"nothing while the proxy_arp sysctl still read as enabled. Split it "+
			"into blocks of at most %d hosts (the same cap `address <low> to "+
			"<high>` already carries)",
		iface, addr, size, proxyARPMaxExpandedHosts, proxyARPMaxExpandedHosts)
}
