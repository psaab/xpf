package userspace

import (
	"math"
	"math/big"
	"net/netip"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// addLearnedRouteSnapshots keeps the 3-argument test/internal signature while
// delegating to the recursive-WCMP-aware implementation in routes.go (#19730).
func addLearnedRouteSnapshots(cfg *config.Config, existing []RouteSnapshot, addSnapshot func(RouteSnapshot)) (bool, map[int]int, error) {
	return addLearnedRouteSnapshotsWithRecursiveWCMP(cfg, existing, nil, addSnapshot)
}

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
// gap (#11317), carrying authored tiers in preference/metric order so
// addLearnedRouteSnapshots can re-associate configured weights with each
// resolved leg (#19730).
type skippedRecursiveStaticWCMP struct {
	tiers []config.StaticRouteNextHopTier
}

type recursiveLPMSnapshotCache map[routeSnapshotTableFamily][]recursiveLPMEntry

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

func resolveLearnedStaticRouteWeights(
	cfg *config.Config,
	table, family, dest, key string,
	lr routing.LearnedRoute,
	skippedRecursiveWCMP map[string][]skippedRecursiveStaticWCMP,
	cache *recursiveLPMSnapshotCache,
	existing []RouteSnapshot,
	sorted []routing.LearnedRoute,
	instByTableID map[int]string,
) []uint32 {
	weights := nonDefaultRouteWeights(lr.NextHopWeights)
	if len(skippedRecursiveWCMP) > 0 && lr.Protocol == "static" &&
		!lr.Discard && !lr.Reject && len(lr.NextHops) > 1 {
		if candidates := skippedRecursiveWCMP[key]; len(candidates) > 0 {
			if joined := joinRecursiveStaticWCMPWeights(
				cfg, table, family, dest, lr.NextHops, candidates, cache, existing, sorted, instByTableID,
			); len(joined) == len(lr.NextHops) {
				weights = nonDefaultRouteWeights(joined)
			}
		}
	}
	return weights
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

func getOrBuildRecursiveLPMTable(
	cache *recursiveLPMSnapshotCache,
	table, family string,
	existing []RouteSnapshot,
	learned []routing.LearnedRoute,
	instByTableID map[int]string,
) []recursiveLPMEntry {
	tf := routeSnapshotTableFamily{table: table, family: family}
	if cache != nil && *cache != nil {
		if cached, ok := (*cache)[tf]; ok {
			return cached
		}
	}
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
		entries = append(entries, recursiveLPMEntry{
			prefix:     pfx.Masked(),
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
		pref := routing.LearnedRouteImportPreference
		if dist, ok := learnedRouteProtocolDistance(lr.Protocol); ok {
			pref = dist
		}
		entries = append(entries, recursiveLPMEntry{
			prefix:     pfx.Masked(),
			preference: pref,
			nextHops:   lr.NextHops,
		})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].prefix.Bits() != entries[j].prefix.Bits() {
			return entries[i].prefix.Bits() > entries[j].prefix.Bits()
		}
		iConn := len(entries[i].nextHops) == 0
		jConn := len(entries[j].nextHops) == 0
		if iConn != jConn {
			return iConn
		}
		if entries[i].preference != entries[j].preference {
			return entries[i].preference < entries[j].preference
		}
		return entries[i].prefix.String() < entries[j].prefix.String()
	})
	if cache != nil {
		if *cache == nil {
			*cache = make(recursiveLPMSnapshotCache)
		}
		(*cache)[tf] = entries
	}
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
	nextVisited := append(visited[:len(visited):len(visited)], matched.prefix)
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

func bigLCM(a, b *big.Int) *big.Int {
	if a.Sign() == 0 || b.Sign() == 0 {
		return big.NewInt(0)
	}
	g := new(big.Int).GCD(nil, nil, a, b)
	q := new(big.Int).Quo(a, g)
	return q.Mul(q, b)
}

// reduceAndScaleBigWeights reduces positive big.Int weights by their GCD and,
// if the largest reduced weight exceeds math.MaxUint32, proportionally scales
// every leg down into [1..math.MaxUint32] rather than independently clamping
// each leg (which would flatten unequal ratios to 1:1) (#19730).
func reduceAndScaleBigWeights(raw []*big.Int) []uint32 {
	if len(raw) == 0 {
		return nil
	}
	var g *big.Int
	for _, w := range raw {
		if w == nil || w.Sign() <= 0 {
			return nil
		}
		if g == nil {
			g = new(big.Int).Set(w)
		} else {
			g.GCD(nil, nil, g, w)
		}
	}
	reduced := make([]*big.Int, len(raw))
	maxW := big.NewInt(0)
	for i, w := range raw {
		r := new(big.Int).Quo(w, g)
		reduced[i] = r
		if r.Cmp(maxW) > 0 {
			maxW = r
		}
	}
	maxU32 := big.NewInt(math.MaxUint32)
	out := make([]uint32, len(reduced))
	if maxW.Cmp(maxU32) <= 0 {
		for i, r := range reduced {
			out[i] = uint32(r.Uint64())
		}
		return out
	}
	for i, r := range reduced {
		scaled := new(big.Int).Mul(r, maxU32)
		scaled.Quo(scaled, maxW)
		if scaled.Sign() <= 0 {
			out[i] = 1
		} else {
			out[i] = uint32(scaled.Uint64())
		}
	}
	return out
}

// joinRecursiveStaticWCMPWeights maps authored static WCMP weights from a
// skipped all-recursive static route onto FRR's kernel-resolved multipath legs
// by resolving each configured bare gateway through the same table's transit
// routes (#19730). Tiers are evaluated in preference/metric order without
// pre-skipping equal-cost tiers: if the highest-priority matching tier is
// equal-cost, returns nil immediately so lower-preference backup weights never
// overwrite an active equal-cost primary tier.
func joinRecursiveStaticWCMPWeights(
	cfg *config.Config,
	table, family, dest string,
	kernelNextHops []string,
	candidates []skippedRecursiveStaticWCMP,
	cache *recursiveLPMSnapshotCache,
	existing []RouteSnapshot,
	learned []routing.LearnedRoute,
	instByTableID map[int]string,
) []uint32 {
	if len(kernelNextHops) < 2 || len(candidates) == 0 {
		return nil
	}
	lpm := getOrBuildRecursiveLPMTable(cache, table, family, existing, learned, instByTableID)
	if len(lpm) == 0 {
		return nil
	}
	var initialVisited []netip.Prefix
	if skipPrefix, err := netip.ParsePrefix(dest); err == nil {
		initialVisited = []netip.Prefix{skipPrefix.Masked()}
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

	// Count distinct interfaces per gateway IP across kernelNextHops so
	// address-only transit weights combine cleanly when unambiguous.
	addrIfaces := make(map[netip.Addr]map[string]struct{}, len(kernelNextHops))
	for _, knh := range kernelNextHops {
		addr, ifName := splitSnapshotNextHop(knh)
		if !addr.IsValid() {
			continue
		}
		if addrIfaces[addr] == nil {
			addrIfaces[addr] = make(map[string]struct{}, 1)
		}
		addrIfaces[addr][normIf(ifName)] = struct{}{}
	}

	for _, cand := range candidates {
		for _, tier := range cand.tiers {
			resolvedPerNH := make([][]string, len(tier.NextHops))
			scale := big.NewInt(1)
			for i, nh := range tier.NextHops {
				if nh.Address == "" {
					continue
				}
				gw, err := netip.ParseAddr(nh.Address)
				if err != nil {
					continue
				}
				legs := resolveRecursiveGatewayLegs(gw.Unmap(), lpm, initialVisited, 0)
				if len(legs) == 0 {
					continue
				}
				resolvedPerNH[i] = legs
				scale = bigLCM(scale, big.NewInt(int64(len(legs))))
			}
			exactWeights := make(map[exactLegKey]*big.Int)
			addrOnlyWeights := make(map[netip.Addr]*big.Int)
			for i, nh := range tier.NextHops {
				legs := resolvedPerNH[i]
				if len(legs) == 0 {
					continue
				}
				w := int64(1)
				if nh.Weight > 1 {
					w = int64(nh.Weight)
				}
				share := new(big.Int).Quo(scale, big.NewInt(int64(len(legs))))
				share.Mul(share, big.NewInt(w))
				for _, leg := range legs {
					addr, ifName := splitSnapshotNextHop(leg)
					if !addr.IsValid() && ifName == "" {
						continue
					}
					if ifName != "" {
						ek := exactLegKey{addr: addr, ifName: normIf(ifName)}
						if exactWeights[ek] == nil {
							exactWeights[ek] = new(big.Int)
						}
						exactWeights[ek].Add(exactWeights[ek], share)
					} else if addr.IsValid() {
						if addrOnlyWeights[addr] == nil {
							addrOnlyWeights[addr] = new(big.Int)
						}
						addrOnlyWeights[addr].Add(addrOnlyWeights[addr], share)
					}
				}
			}
			if len(exactWeights) == 0 && len(addrOnlyWeights) == 0 {
				continue
			}
			rawWeights := make([]*big.Int, len(kernelNextHops))
			allMatched := true
			for k, knh := range kernelNextHops {
				addr, ifName := splitSnapshotNextHop(knh)
				total := new(big.Int)
				if ifName != "" {
					if ew := exactWeights[exactLegKey{addr: addr, ifName: normIf(ifName)}]; ew != nil {
						total.Add(total, ew)
					}
				}
				if addr.IsValid() {
					if aw := addrOnlyWeights[addr]; aw != nil &&
						(!addr.IsLinkLocalUnicast() || len(addrIfaces[addr]) <= 1) {
						total.Add(total, aw)
					}
				}
				if total.Sign() <= 0 {
					allMatched = false
					break
				}
				rawWeights[k] = total
			}
			if !allMatched {
				continue
			}
			// Winning highest-priority tier matched all kernel legs: if it is
			// equal-cost, return nil immediately so a lower-preference weighted
			// backup tier never overwrites the active primary tier (#19730).
			if !staticTierHasNonDefaultWeight(tier) {
				return nil
			}
			return reduceAndScaleBigWeights(rawWeights)
		}
	}
	return nil
}
