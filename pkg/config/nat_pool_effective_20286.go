package config

import (
	"bytes"
	"net/netip"
	"sort"
	"strings"
)

// sourceNATPoolExcludeIntervals parses pool.ExcludeAddresses (bare IP, CIDR, or
// "lo to hi" range, IPv4 or IPv6) into normalized, merged inclusive intervals
// without expanding prefixes IP-by-IP (#20286).
func sourceNATPoolExcludeIntervals(excludes []string) []sourceNATPoolAddressInterval {
	if len(excludes) == 0 {
		return nil
	}
	var out []sourceNATPoolAddressInterval
	for _, raw := range excludes {
		if iv, ok := sourceNATPoolExcludeIntervalOf(raw); ok {
			out = append(out, iv)
		}
	}
	return mergeSourceNATPoolIntervals(out)
}

func sourceNATPoolExcludeIntervalOf(raw string) (sourceNATPoolAddressInterval, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || PoolAddressHasZoneScope(s) {
		return sourceNATPoolAddressInterval{}, false
	}
	if loStr, hiStr, ok := strings.Cut(s, " to "); ok {
		lo, e1 := netip.ParseAddr(strings.TrimSpace(loStr))
		hi, e2 := netip.ParseAddr(strings.TrimSpace(hiStr))
		if e1 != nil || e2 != nil || lo.Zone() != "" || hi.Zone() != "" || lo.Is4() != hi.Is4() || lo.Compare(hi) > 0 {
			return sourceNATPoolAddressInterval{}, false
		}
		return sourceNATPoolRangeInterval(lo, hi), true
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		return sourceNATPoolPrefixInterval(prefix), true
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.Zone() == "" {
		return sourceNATPoolRangeInterval(addr, addr), true
	}
	return sourceNATPoolAddressInterval{}, false
}

func sourceNATPoolRangeInterval(lo, hi netip.Addr) sourceNATPoolAddressInterval {
	var iv sourceNATPoolAddressInterval
	if lo.Is4() {
		iv.width = 4
		l4 := lo.As4()
		h4 := hi.As4()
		copy(iv.lo[:4], l4[:])
		copy(iv.hi[:4], h4[:])
	} else {
		iv.width = 16
		l16 := lo.As16()
		h16 := hi.As16()
		copy(iv.lo[:16], l16[:])
		copy(iv.hi[:16], h16[:])
	}
	return iv
}

func sourceNATPoolPrefixInterval(prefix netip.Prefix) sourceNATPoolAddressInterval {
	prefix = prefix.Masked()
	addr := prefix.Addr()
	var iv sourceNATPoolAddressInterval
	var addrBits int
	if addr.Is4() {
		raw := addr.As4()
		iv.width = 4
		addrBits = 32
		copy(iv.lo[:4], raw[:])
	} else {
		raw := addr.As16()
		iv.width = 16
		addrBits = 128
		copy(iv.lo[:16], raw[:])
	}
	iv.hi = iv.lo
	for bit := prefix.Bits(); bit < addrBits; bit++ {
		iv.hi[bit/8] |= byte(1 << (7 - bit%8))
	}
	return iv
}

func mergeSourceNATPoolIntervals(in []sourceNATPoolAddressInterval) []sourceNATPoolAddressInterval {
	if len(in) <= 1 {
		return in
	}
	sort.Slice(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.width != b.width {
			return a.width < b.width
		}
		if cmp := bytes.Compare(a.lo[:a.width], b.lo[:b.width]); cmp != 0 {
			return cmp < 0
		}
		return bytes.Compare(a.hi[:a.width], b.hi[:b.width]) < 0
	})
	out := make([]sourceNATPoolAddressInterval, 0, len(in))
	cur := in[0]
	for _, next := range in[1:] {
		if cur.width == next.width && intervalTouchesOrOverlaps(cur, next) {
			if bytes.Compare(next.hi[:next.width], cur.hi[:cur.width]) > 0 {
				cur.hi = next.hi
			}
			continue
		}
		out = append(out, cur)
		cur = next
	}
	return append(out, cur)
}

func intervalTouchesOrOverlaps(a, b sourceNATPoolAddressInterval) bool {
	if bytes.Compare(b.lo[:b.width], a.hi[:a.width]) <= 0 {
		return true
	}
	nextAfterA, ok := incIntervalAddr(a.hi, a.width)
	return ok && bytes.Equal(nextAfterA[:a.width], b.lo[:b.width])
}

func incIntervalAddr(b [16]byte, width int) ([16]byte, bool) {
	out := b
	for i := width - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			return out, true
		}
	}
	return out, false
}

func decIntervalAddr(b [16]byte, width int) ([16]byte, bool) {
	out := b
	for i := width - 1; i >= 0; i-- {
		if out[i] > 0 {
			out[i]--
			return out, true
		}
		out[i] = 0xff
	}
	return out, false
}

// sourceNATPoolEffectiveUniqueAddressCount computes the exact unique expanded
// address count of pool AFTER subtracting pool.ExcludeAddresses (#20286).
// Uses O((N+M) log(N+M)) interval arithmetic so large prefixes or ranges never
// expand IP-by-IP.
func sourceNATPoolEffectiveUniqueAddressCount(pool *NATPool) uint64 {
	if pool == nil {
		return 0
	}
	members := SourceNATPoolMembers(pool)
	if len(pool.ExcludeAddresses) == 0 {
		return sourceNATPoolUniqueAddressCount(members)
	}
	var memberIvs []sourceNATPoolAddressInterval
	for _, m := range members {
		if iv, ok := sourceNATPoolAddressIntervalOf(m); ok {
			memberIvs = append(memberIvs, iv)
		}
	}
	if len(memberIvs) == 0 {
		return 0
	}
	memberIvs = mergeSourceNATPoolIntervals(memberIvs)
	exclIvs := sourceNATPoolExcludeIntervals(pool.ExcludeAddresses)
	if len(exclIvs) == 0 {
		var total uint64
		for _, iv := range memberIvs {
			total = checkedAddU64(total, sourceNATPoolIntervalSize(iv))
		}
		return total
	}
	remaining := subtractSourceNATPoolIntervals(memberIvs, exclIvs)
	var total uint64
	for _, iv := range remaining {
		total = checkedAddU64(total, sourceNATPoolIntervalSize(iv))
	}
	return total
}

// sourceNATPoolEffectiveUniqueAddressCountForFamily computes the unique
// expanded address count for one address family ("v4" or "v6") AFTER
// subtracting pool.ExcludeAddresses (#20286, #16600).
func sourceNATPoolEffectiveUniqueAddressCountForFamily(pool *NATPool, family string) uint64 {
	if pool == nil {
		return 0
	}
	wantWidth := 4
	if family == "v6" {
		wantWidth = 16
	} else if family != "v4" {
		return 0
	}
	var memberIvs []sourceNATPoolAddressInterval
	for _, m := range SourceNATPoolMembers(pool) {
		if iv, ok := sourceNATPoolAddressIntervalOf(m); ok && iv.width == wantWidth {
			memberIvs = append(memberIvs, iv)
		}
	}
	if len(memberIvs) == 0 {
		return 0
	}
	memberIvs = mergeSourceNATPoolIntervals(memberIvs)
	exclIvs := sourceNATPoolExcludeIntervals(pool.ExcludeAddresses)
	if len(exclIvs) > 0 {
		memberIvs = subtractSourceNATPoolIntervals(memberIvs, exclIvs)
	}
	var total uint64
	for _, iv := range memberIvs {
		total = checkedAddU64(total, sourceNATPoolIntervalSize(iv))
	}
	return total
}

func subtractSourceNATPoolIntervals(members, excludes []sourceNATPoolAddressInterval) []sourceNATPoolAddressInterval {
	var out []sourceNATPoolAddressInterval
	for _, m := range members {
		cur := []sourceNATPoolAddressInterval{m}
		for _, ex := range excludes {
			if ex.width != m.width {
				continue
			}
			var next []sourceNATPoolAddressInterval
			for _, seg := range cur {
				if bytes.Compare(ex.hi[:ex.width], seg.lo[:seg.width]) < 0 ||
					bytes.Compare(ex.lo[:ex.width], seg.hi[:seg.width]) > 0 {
					next = append(next, seg)
					continue
				}
				// Left surviving slice: [seg.lo, ex.lo - 1]
				if bytes.Compare(seg.lo[:seg.width], ex.lo[:ex.width]) < 0 {
					if hiLeft, ok := decIntervalAddr(ex.lo, seg.width); ok {
						next = append(next, sourceNATPoolAddressInterval{
							width: seg.width,
							lo:    seg.lo,
							hi:    hiLeft,
						})
					}
				}
				// Right surviving slice: [ex.hi + 1, seg.hi]
				if bytes.Compare(ex.hi[:ex.width], seg.hi[:seg.width]) < 0 {
					if loRight, ok := incIntervalAddr(ex.hi, seg.width); ok {
						next = append(next, sourceNATPoolAddressInterval{
							width: seg.width,
							lo:    loRight,
							hi:    seg.hi,
						})
					}
				}
			}
			cur = next
			if len(cur) == 0 {
				break
			}
		}
		out = append(out, cur...)
	}
	return out
}

func sourceNATPoolAddrExcluded(addr netip.Addr, excludes []sourceNATPoolAddressInterval) bool {
	if len(excludes) == 0 {
		return false
	}
	var raw [16]byte
	width := 16
	if addr.Is4() {
		width = 4
		b4 := addr.As4()
		copy(raw[:4], b4[:])
	} else {
		b16 := addr.As16()
		copy(raw[:16], b16[:])
	}
	for _, ex := range excludes {
		if ex.width != width {
			continue
		}
		if bytes.Compare(raw[:width], ex.lo[:width]) >= 0 &&
			bytes.Compare(raw[:width], ex.hi[:width]) <= 0 {
			return true
		}
	}
	return false
}
