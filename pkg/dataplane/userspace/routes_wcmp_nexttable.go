package userspace

import (
	"math"
	"net/netip"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// buildStaticTierNextHopsAndWeights encodes a single static-route tier's
// next-hops and optional WCMP weights for RouteSnapshot (#19587).
// When every next-hop has default weight (0 or 1), weights is returned as nil
// so the wire payload omits next_hop_weights.
func buildStaticTierNextHopsAndWeights(
	tier config.StaticRouteNextHopTier,
	staticNHIfaces *staticNextHopInterfaceIndex19366,
) ([]string, []uint32) {
	nextHops := make([]string, 0, len(tier.NextHops))
	weights := make([]uint32, 0, len(tier.NextHops))
	for _, nh := range tier.NextHops {
		nhIf := staticNHIfaces.resolve(nh.Interface)
		w := uint32(1)
		if nh.Weight > 0 {
			w = uint32(nh.Weight)
		}
		switch {
		case nh.Address != "" && nhIf != "":
			nextHops = append(nextHops, nh.Address+"@"+nhIf)
			weights = append(weights, w)
		case nh.Address != "":
			nextHops = append(nextHops, nh.Address)
			weights = append(weights, w)
		case nhIf != "":
			nextHops = append(nextHops, "@"+nhIf)
			weights = append(weights, w)
		}
	}
	return nextHops, nonDefaultRouteWeights(weights)
}

// skippedRecursiveStaticWCMP records an all-recursive bare-gateway static route
// that buildRouteSnapshots withheld so FRR's resolved kernel copy fills the
// gap (#11317), carrying authored WCMP tiers so addLearnedRouteSnapshots can
// re-associate configured weights with each resolved leg (#19730).
type skippedRecursiveStaticWCMP struct {
	tiers []config.StaticRouteNextHopTier
}

func staticTierHasNonDefaultWeight(tier config.StaticRouteNextHopTier) bool {
	if len(tier.NextHops) < 2 {
		return false
	}
	for _, nh := range tier.NextHops {
		if nh.Weight > 1 {
			return true
		}
	}
	return false
}

func recordSkippedRecursiveWCMP(
	dst *map[string][]skippedRecursiveStaticWCMP,
	table, family string,
	route *config.StaticRoute,
) {
	if route == nil {
		return
	}
	tiers := config.StaticRouteNextHopTiers(route)
	hasWCMP := false
	for _, tier := range tiers {
		if staticTierHasNonDefaultWeight(tier) {
			hasWCMP = true
			break
		}
	}
	if !hasWCMP {
		return
	}
	dest := route.Destination
	if normalized, ok := routeDestinationForWire(dest); ok {
		dest = normalized
	}
	if *dst == nil {
		*dst = make(map[string][]skippedRecursiveStaticWCMP)
	}
	key := learnedRouteGapKey(table, family, dest)
	(*dst)[key] = append((*dst)[key], skippedRecursiveStaticWCMP{tiers: tiers})
}

type recursiveLPMEntry struct {
	prefix     netip.Prefix
	preference int
	nextHops   []string // empty => connected route
}

func splitSnapshotNextHop(raw string) (addr netip.Addr, ifName string) {
	addrStr := raw
	if at := strings.IndexByte(raw, '@'); at >= 0 {
		addrStr = raw[:at]
		ifName = raw[at+1:]
	}
	if addrStr != "" {
		if parsed, err := netip.ParseAddr(addrStr); err == nil {
			addr = parsed.Unmap()
		}
	}
	return addr, ifName
}

func buildRecursiveLPMTable(
	table, family, skipDest string,
	existing []RouteSnapshot,
	learned []routing.LearnedRoute,
	instByTableID map[int]string,
) []recursiveLPMEntry {
	skipPrefix, _ := netip.ParsePrefix(skipDest)
	var entries []recursiveLPMEntry
	for _, snap := range existing {
		if snap.Table != table || snap.Family != family ||
			snap.Discard || snap.Reject || snap.NextTable != "" {
			continue
		}
		pfx, err := netip.ParsePrefix(snap.Destination)
		if err != nil {
			continue
		}
		pfx = pfx.Masked()
		if skipPrefix.IsValid() && pfx == skipPrefix.Masked() {
			continue
		}
		entries = append(entries, recursiveLPMEntry{
			prefix:     pfx,
			preference: snap.Preference,
			nextHops:   snap.NextHops,
		})
	}
	for _, lr := range learned {
		if lr.Discard || lr.Reject || len(lr.NextHops) == 0 {
			continue
		}
		lrFamily := "inet"
		if lr.Family == netlink.FAMILY_V6 {
			lrFamily = "inet6"
		}
		if lrFamily != family {
			continue
		}
		lrTable, ok := learnedRouteTableName(lr.TableID, lrFamily, instByTableID)
		if !ok || lrTable != table {
			continue
		}
		dest := lr.Destination
		if normalized, ok := routeDestinationForWire(dest); ok {
			dest = normalized
		}
		pfx, err := netip.ParsePrefix(dest)
		if err != nil {
			continue
		}
		pfx = pfx.Masked()
		if skipPrefix.IsValid() && pfx == skipPrefix.Masked() {
			continue
		}
		pref := routing.LearnedRouteImportPreference
		if dist, ok := learnedRouteProtocolDistance(lr.Protocol); ok {
			pref = dist
		}
		entries = append(entries, recursiveLPMEntry{
			prefix:     pfx,
			preference: pref,
			nextHops:   lr.NextHops,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].prefix.Bits() != entries[j].prefix.Bits() {
			return entries[i].prefix.Bits() > entries[j].prefix.Bits()
		}
		// Connected routes (empty NextHops) outrank static/learned routes at the same prefix.
		iConn := len(entries[i].nextHops) == 0
		jConn := len(entries[j].nextHops) == 0
		if iConn != jConn {
			return iConn
		}
		return entries[i].preference < entries[j].preference
	})
	return entries
}

func resolveRecursiveGatewayLegs(
	gw netip.Addr,
	lpm []recursiveLPMEntry,
	visited []netip.Prefix,
	depth int,
) []string {
	const maxDepth = 4
	if !gw.IsValid() || depth >= maxDepth {
		return nil
	}
	var matched *recursiveLPMEntry
	for i := range lpm {
		if !lpm[i].prefix.Contains(gw) {
			continue
		}
		seen := false
		for _, vp := range visited {
			if vp == lpm[i].prefix {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		matched = &lpm[i]
		break
	}
	if matched == nil || len(matched.nextHops) == 0 {
		return nil
	}
	nextVisited := append(visited, matched.prefix)
	seenLeg := make(map[string]struct{}, len(matched.nextHops))
	var out []string
	addLeg := func(leg string) {
		if _, ok := seenLeg[leg]; ok {
			return
		}
		seenLeg[leg] = struct{}{}
		out = append(out, leg)
	}
	for _, nh := range matched.nextHops {
		addr, ifName := splitSnapshotNextHop(nh)
		if ifName != "" {
			addLeg(nh)
			continue
		}
		if !addr.IsValid() {
			continue
		}
		if deeper := resolveRecursiveGatewayLegs(addr, lpm, nextVisited, depth+1); len(deeper) > 0 {
			for _, d := range deeper {
				addLeg(d)
			}
			continue
		}
		addLeg(addr.String())
	}
	return out
}

func uint64GCD(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func uint64LCM(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	g := uint64GCD(a, b)
	q := a / g
	if q > math.MaxUint64/b {
		return a
	}
	return q * b
}

// joinRecursiveStaticWCMPWeights maps authored static WCMP weights from a
// skipped all-recursive static route onto FRR's kernel-resolved multipath legs
// by resolving each configured bare gateway through the same table's transit
// routes (#19730). Returns nil when no tier cleanly accounts for all kernel
// legs so the caller falls back to the kernel's own weights.
func joinRecursiveStaticWCMPWeights(
	cfg *config.Config,
	table, family, dest string,
	kernelNextHops []string,
	candidates []skippedRecursiveStaticWCMP,
	existing []RouteSnapshot,
	learned []routing.LearnedRoute,
	instByTableID map[int]string,
) []uint32 {
	if len(kernelNextHops) < 2 || len(candidates) == 0 {
		return nil
	}
	lpm := buildRecursiveLPMTable(table, family, dest, existing, learned, instByTableID)
	if len(lpm) == 0 {
		return nil
	}
	normIf := func(ifName string) string {
		if ifName == "" || cfg == nil {
			return ifName
		}
		if resolved := cfg.ResolveKernelIfName(ifName); resolved != "" {
			return resolved
		}
		return ifName
	}

	type exactLegKey struct {
		addr   netip.Addr
		ifName string
	}

	for _, cand := range candidates {
		for _, tier := range cand.tiers {
			if !staticTierHasNonDefaultWeight(tier) {
				continue
			}
			resolvedPerNH := make([][]string, len(tier.NextHops))
			scale := uint64(1)
			for i, nh := range tier.NextHops {
				if nh.Address == "" {
					continue
				}
				gw, err := netip.ParseAddr(nh.Address)
				if err != nil {
					continue
				}
				legs := resolveRecursiveGatewayLegs(gw.Unmap(), lpm, nil, 0)
				if len(legs) == 0 {
					continue
				}
				resolvedPerNH[i] = legs
				scale = uint64LCM(scale, uint64(len(legs)))
			}
			exactWeights := make(map[exactLegKey]uint64)
			addrOnlyWeights := make(map[netip.Addr]uint64)
			for i, nh := range tier.NextHops {
				legs := resolvedPerNH[i]
				if len(legs) == 0 {
					continue
				}
				w := uint64(1)
				if nh.Weight > 1 {
					w = uint64(nh.Weight)
				}
				share := w * (scale / uint64(len(legs)))
				for _, leg := range legs {
					addr, ifName := splitSnapshotNextHop(leg)
					if !addr.IsValid() && ifName == "" {
						continue
					}
					if ifName != "" {
						exactWeights[exactLegKey{addr: addr, ifName: normIf(ifName)}] += share
					} else if addr.IsValid() {
						addrOnlyWeights[addr] += share
					}
				}
			}
			if len(exactWeights) == 0 && len(addrOnlyWeights) == 0 {
				continue
			}
			rawWeights := make([]uint64, len(kernelNextHops))
			allMatched := true
			for k, knh := range kernelNextHops {
				addr, ifName := splitSnapshotNextHop(knh)
				var w uint64
				if ifName != "" {
					w = exactWeights[exactLegKey{addr: addr, ifName: normIf(ifName)}]
				}
				if w == 0 && addr.IsValid() {
					w = addrOnlyWeights[addr]
				}
				if w == 0 {
					allMatched = false
					break
				}
				rawWeights[k] = w
			}
			if !allMatched {
				continue
			}
			g := uint64(0)
			for _, w := range rawWeights {
				g = uint64GCD(g, w)
			}
			out := make([]uint32, len(rawWeights))
			for k, w := range rawWeights {
				if g > 1 {
					w /= g
				}
				if w > math.MaxUint32 {
					w = math.MaxUint32
				}
				out[k] = uint32(w)
			}
			return out
		}
	}
	return nil
}
