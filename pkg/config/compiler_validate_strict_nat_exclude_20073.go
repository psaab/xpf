package config

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

type natExcludeV4Range20073 struct {
	lo, hi uint64
}

type natExcludeV6Range20073 struct {
	lo, hi netip.Addr
}

func prefixLastV6Addr20073(pfx netip.Prefix) netip.Addr {
	pfx = pfx.Masked()
	bits := pfx.Bits()
	b := pfx.Addr().As16()
	hi := binary.BigEndian.Uint64(b[:8])
	lo := binary.BigEndian.Uint64(b[8:])
	switch {
	case bits == 0:
		hi = ^uint64(0)
		lo = ^uint64(0)
	case bits < 64:
		hi |= (uint64(1) << (64 - bits)) - 1
		lo = ^uint64(0)
	case bits == 64:
		lo = ^uint64(0)
	case bits < 128:
		lo |= (uint64(1) << (128 - bits)) - 1
	}
	var out [16]byte
	binary.BigEndian.PutUint64(out[:8], hi)
	binary.BigEndian.PutUint64(out[8:], lo)
	return netip.AddrFrom16(out)
}

func v4Uint64OfAddr20073(a netip.Addr) uint64 {
	b := a.As4()
	return uint64(binary.BigEndian.Uint32(b[:]))
}

// parseNATPoolExcludeRanges20073 parses pool.ExcludeAddresses into inclusive
// IPv4 and IPv6 ranges (supporting bare IP, canonical CIDR prefix, and
// "lo to hi" range, matching userspace-dp's cgnat.rs exclusion semantics and
// #20286 strict parsing). Rejects zone-scoped IPv6 addresses, IPv4-mapped IPv6
// literals, and non-canonical prefixes (e.g. "/+32", "/024") so overlap gates
// stay fail-closed (#20073).
func parseNATPoolExcludeRanges20073(excludes []string) ([]natExcludeV4Range20073, []natExcludeV6Range20073, bool) {
	if len(excludes) == 0 {
		return nil, nil, true
	}
	var v4 []natExcludeV4Range20073
	var v6 []natExcludeV6Range20073
	for _, raw := range excludes {
		s := strings.TrimSpace(raw)
		if s == "" || PoolAddressHasZoneScope(s) {
			return nil, nil, false
		}
		if loStr, hiStr, ok := strings.Cut(s, " to "); ok {
			loRaw := strings.TrimSpace(loStr)
			hiRaw := strings.TrimSpace(hiStr)
			if PoolAddressHasZoneScope(loRaw) || PoolAddressHasZoneScope(hiRaw) {
				return nil, nil, false
			}
			lo, e1 := netip.ParseAddr(loRaw)
			hi, e2 := netip.ParseAddr(hiRaw)
			if e1 != nil || e2 != nil || lo.Zone() != "" || hi.Zone() != "" ||
				lo.Is4In6() || hi.Is4In6() || lo.Is4() != hi.Is4() || lo.Compare(hi) > 0 {
				return nil, nil, false
			}
			if lo.Is4() {
				v4 = append(v4, natExcludeV4Range20073{
					lo: v4Uint64OfAddr20073(lo),
					hi: v4Uint64OfAddr20073(hi),
				})
			} else {
				v6 = append(v6, natExcludeV6Range20073{lo: lo, hi: hi})
			}
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil || pfx.Addr().Zone() != "" || pfx.Addr().Is4In6() {
				return nil, nil, false
			}
			pfx = pfx.Masked()
			if pfx.Addr().Is4() {
				lo := v4Uint64OfAddr20073(pfx.Addr())
				var hi uint64
				if pfx.Bits() == 0 {
					hi = uint64(^uint32(0))
				} else if pfx.Bits() < 32 {
					hi = lo | uint64((uint32(1)<<(32-pfx.Bits()))-1)
				} else {
					hi = lo
				}
				v4 = append(v4, natExcludeV4Range20073{lo: lo, hi: hi})
			} else {
				v6 = append(v6, natExcludeV6Range20073{lo: pfx.Addr(), hi: prefixLastV6Addr20073(pfx)})
			}
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" || addr.Is4In6() {
			return nil, nil, false
		}
		if addr.Is4() {
			v := v4Uint64OfAddr20073(addr)
			v4 = append(v4, natExcludeV4Range20073{lo: v, hi: v})
		} else {
			v6 = append(v6, natExcludeV6Range20073{lo: addr, hi: addr})
		}
	}
	return v4, v6, true
}

func subtractV4Excludes20073(ivs []natV4Interval, excludes []natExcludeV4Range20073) []natV4Interval {
	if len(ivs) == 0 || len(excludes) == 0 {
		return ivs
	}
	cur := ivs
	for _, ex := range excludes {
		next := make([]natV4Interval, 0, len(cur))
		for _, iv := range cur {
			if ex.hi < iv.lo || ex.lo > iv.hi {
				next = append(next, iv)
				continue
			}
			if ex.lo > iv.lo {
				left := iv
				left.hi = ex.lo - 1
				next = append(next, left)
			}
			if ex.hi < iv.hi {
				right := iv
				right.lo = ex.hi + 1
				next = append(next, right)
			}
		}
		cur = next
		if len(cur) == 0 {
			break
		}
	}
	return cur
}

func subtractV6Excludes20073(ivs []natV6Interval, excludes []natExcludeV6Range20073) []natV6Interval {
	if len(ivs) == 0 || len(excludes) == 0 {
		return ivs
	}
	cur := ivs
	for _, ex := range excludes {
		next := make([]natV6Interval, 0, len(cur))
		for _, iv := range cur {
			if ex.hi.Compare(iv.lo) < 0 || ex.lo.Compare(iv.hi) > 0 {
				next = append(next, iv)
				continue
			}
			if ex.lo.Compare(iv.lo) > 0 {
				left := iv
				left.hi = ex.lo.Prev()
				next = append(next, left)
			}
			if ex.hi.Compare(iv.hi) < 0 {
				right := iv
				right.lo = ex.hi.Next()
				next = append(next, right)
			}
		}
		cur = next
		if len(cur) == 0 {
			break
		}
	}
	return cur
}

// appendEffectiveIntervals20073 expands an owner's members into numeric v4/v6
// intervals and subtracts any valid pool.ExcludeAddresses so overlap gates
// match the Rust allocator's mintable address set (#20073). Malformed
// exclusion entries are NOT subtracted (conservative fail-closed behavior).
func (o natAllocOwner) appendEffectiveIntervals20073(idx int, v4Out *[]natV4Interval, v6Out *[]natV6Interval) {
	var ownV4 []natV4Interval
	var ownV6 []natV6Interval
	for _, m := range o.expandedMembers() {
		n := parsePoolAddr(m)
		if n == nil {
			continue
		}
		switch natAddrFamily(natCIDRIPPart(m)) {
		case "v4":
			if lo, hi, ok := natV4IntervalOf(n); ok {
				ownV4 = append(ownV4, natV4Interval{lo: lo, hi: hi, inst: idx, member: m})
			}
		case "v6":
			if lo, hi, ok := natV6IntervalOf(n); ok {
				ownV6 = append(ownV6, natV6Interval{lo: lo, hi: hi, inst: idx, member: m})
			}
		}
	}
	if o.pool != nil && len(o.pool.ExcludeAddresses) > 0 {
		if exV4, exV6, ok := parseNATPoolExcludeRanges20073(o.pool.ExcludeAddresses); ok {
			ownV4 = subtractV4Excludes20073(ownV4, exV4)
			ownV6 = subtractV6Excludes20073(ownV6, exV6)
		}
	}
	if v4Out != nil {
		*v4Out = append(*v4Out, ownV4...)
	}
	if v6Out != nil {
		*v6Out = append(*v6Out, ownV6...)
	}
}

// NATPoolAddressExcluded20073 reports whether host is covered by any entry in
// excludes (bare IP, CIDR, or "lo to hi" range, IPv4 or IPv6). Returns false
// when any exclusion token is malformed so runtime overlap gates remain
// conservative (#20073).
func NATPoolAddressExcluded20073(host netip.Addr, excludes []string) bool {
	if !host.IsValid() || len(excludes) == 0 {
		return false
	}
	host = host.Unmap()
	exV4, exV6, ok := parseNATPoolExcludeRanges20073(excludes)
	if !ok {
		return false
	}
	if host.Is4() {
		b := host.As4()
		v := uint64(binary.BigEndian.Uint32(b[:]))
		for _, r := range exV4 {
			if v >= r.lo && v <= r.hi {
				return true
			}
		}
		return false
	}
	for _, r := range exV6 {
		if host.Compare(r.lo) >= 0 && host.Compare(r.hi) <= 0 {
			return true
		}
	}
	return false
}
