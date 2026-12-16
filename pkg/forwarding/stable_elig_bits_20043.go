package forwarding

import (
	"fmt"
	"net/netip"
	"sort"
)

func cloneEligBitsMap(in map[string]map[netip.Addr]uint32) map[string]map[netip.Addr]uint32 {
	out := make(map[string]map[netip.Addr]uint32, len(in))
	for tbl, m := range in {
		cp := make(map[netip.Addr]uint32, len(m))
		for a, b := range m {
			cp[a] = b
		}
		out[tbl] = cp
	}
	return out
}

// allocStableEligBitsLocked preserves existing peer->bit assignments across
// config compiles so adding or removing a BGP-eligible member never renumbers
// incumbent peers or clears their live BMP eligibility prefixes (#20043).
// Newly added peers prefer unused bits before recycling any bit retired in the
// same transition.
func allocStableEligBitsLocked(
	eligBits map[string]map[netip.Addr]uint32,
	tableTargets map[string]map[netip.Addr]struct{},
) (map[string]map[netip.Addr]uint32, error) {
	result := make(map[string]map[netip.Addr]uint32, len(tableTargets))
	for tbl, addrs := range tableTargets {
		if len(addrs) > EligMaxTargets {
			return nil, fmt.Errorf("routing table %q exceeds maximum %d BGP eligibility targets (%d)",
				tbl, EligMaxTargets, len(addrs))
		}
		prev := eligBits[tbl]
		next := make(map[netip.Addr]uint32, len(addrs))
		var usedMask, prevMask uint32

		for a, b := range prev {
			prevMask |= b
			if _, stillWanted := addrs[a]; !stillWanted {
				continue
			}
			if b != 0 && (b&(b-1)) == 0 && b < (uint32(1)<<EligMaxTargets) && (usedMask&b) == 0 {
				next[a] = b
				usedMask |= b
			}
		}

		added := make([]netip.Addr, 0, len(addrs)-len(next))
		for a := range addrs {
			if _, kept := next[a]; !kept {
				added = append(added, a)
			}
		}
		sort.Slice(added, func(i, j int) bool { return added[i].Less(added[j]) })

		for _, a := range added {
			var assigned uint32
			// First pass: prefer bits not held by any peer in the previous
			// generation so retired bits are not immediately aliased unless
			// all EligMaxTargets slots are exhausted.
			for i := 0; i < EligMaxTargets; i++ {
				bit := uint32(1) << uint(i)
				if (usedMask|prevMask)&bit == 0 {
					assigned = bit
					break
				}
			}
			if assigned == 0 {
				for i := 0; i < EligMaxTargets; i++ {
					bit := uint32(1) << uint(i)
					if usedMask&bit == 0 {
						assigned = bit
						break
					}
				}
			}
			if assigned == 0 {
				return nil, fmt.Errorf("routing table %q exhausted %d BGP eligibility bits", tbl, EligMaxTargets)
			}
			next[a] = assigned
			usedMask |= assigned
		}
		result[tbl] = next
	}

	// Update the persistent map in place to reflect active tables.
	for tbl := range eligBits {
		if _, ok := result[tbl]; !ok {
			delete(eligBits, tbl)
		}
	}
	for tbl, bits := range result {
		eligBits[tbl] = bits
	}
	return result, nil
}

// scrubRemovedEligBitsLocked clears any peer bit that was retired or changed
// between prevBits and nextBits directly in m.eligViews so the eligibility
// table pushed before cbProg never aliases a retired peer's prefixes onto a
// newly allocated peer (#20043).
func scrubRemovedEligBitsLocked(
	prevBits map[string]map[netip.Addr]uint32,
	nextBits map[string]map[netip.Addr]uint32,
	eligViews map[string]*EligView,
) {
	for tbl, oldMap := range prevBits {
		newMap := nextBits[tbl]
		var removed uint32
		for addr, oldBit := range oldMap {
			if newMap[addr] != oldBit {
				removed |= oldBit
			}
		}
		if removed == 0 {
			continue
		}
		if v := eligViews[tbl]; v != nil {
			cp := *v
			if v.Table != nil {
				cp.Table = v.Table.ClearBits(removed)
				cp.All4 = cp.Table.AllMask4
				cp.All6 = cp.Table.AllMask6
			} else {
				cp.All4 &^= removed
				cp.All6 &^= removed
			}
			eligViews[tbl] = &cp
		}
	}
}
