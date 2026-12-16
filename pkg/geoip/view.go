package geoip

import "net/netip"

// LookupView is an immutable, generation-identified GeoIP view captured under
// a single Manager read lock (#19639). Every Lookup call queries the pinned
// immutable *DB handles directly with zero lock acquisition and cannot tear
// across concurrent database reloads or clears.
type LookupView struct {
	Generation uint64
	HasCountry bool
	HasASN     bool
	country    *DB
	asn        *DB
	lookupFn   func(netip.Addr) LookupResult
}

// NewTestLookupView constructs an immutable LookupView backed by lookupFn for
// unit tests that do not load MMDB files from disk.
func NewTestLookupView(generation uint64, hasCountry, hasASN bool, lookupFn func(netip.Addr) LookupResult) LookupView {
	return LookupView{
		Generation: generation,
		HasCountry: hasCountry,
		HasASN:     hasASN,
		lookupFn:   lookupFn,
	}
}

// LookupView atomically captures (Generation, country *DB, asn *DB) under a
// single read lock so a multi-rule policy simulation evaluates against one
// consistent GeoIP database generation (#19639).
func (m *Manager) LookupView() LookupView {
	if m == nil {
		return LookupView{}
	}
	m.mu.RLock()
	gen := m.status.Generation
	cDB := m.country
	aDB := m.asn
	m.mu.RUnlock()
	return LookupView{
		Generation: gen,
		HasCountry: cDB != nil,
		HasASN:     aDB != nil,
		country:    cDB,
		asn:        aDB,
	}
}

// TransitionV4Addr extracts an embedded IPv4 address from IPv6 transition
// ranges mirrored from userspace-dp/src/geoip/mod.rs transition_v4 (#20274):
//   - 2002::/16 (6to4): bytes 2..6
//   - 2001::/32 (Teredo): bytes 4..8
//   - ::ffff:0:0/96 (IPv4-mapped): bytes 12..16
//   - ::/96 (IPv4-compatible, non-zero): bytes 12..16
func TransitionV4Addr(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() {
		return netip.Addr{}, false
	}
	a := ip.As16()
	if a[0] == 0x20 && a[1] == 0x02 {
		return netip.AddrFrom4([4]byte{a[2], a[3], a[4], a[5]}), true
	}
	if a[0] == 0x20 && a[1] == 0x01 && a[2] == 0 && a[3] == 0 {
		return netip.AddrFrom4([4]byte{a[4], a[5], a[6], a[7]}), true
	}
	if a[0]|a[1]|a[2]|a[3]|a[4]|a[5]|a[6]|a[7]|a[8]|a[9] == 0 {
		if a[10] == 0xff && a[11] == 0xff {
			return netip.AddrFrom4([4]byte{a[12], a[13], a[14], a[15]}), true
		}
		if a[10] == 0 && a[11] == 0 && (a[12]|a[13]|a[14]|a[15]) != 0 {
			return netip.AddrFrom4([4]byte{a[12], a[13], a[14], a[15]}), true
		}
	}
	return netip.Addr{}, false
}

// lookupDBsWithTransitionFallback queries cDB and aDB directly for ip and, on a
// per-attribute IPv6 miss, falls back to the embedded IPv4 transition address
// without overriding any valid explicit IPv6 result (#20274).
func lookupDBsWithTransitionFallback(cDB, aDB *DB, ip netip.Addr) LookupResult {
	res := LookupResult{IP: ip}
	if cDB != nil {
		cc, pfx := cDB.LookupCountry(ip)
		if cc != CountryUnknown {
			res.Country = cc
			res.CountryNet = pfx
			res.FoundCountry = true
		}
	}
	if aDB != nil {
		asn, org, pfx := aDB.LookupASN(ip)
		if asn != 0 {
			res.ASN = asn
			res.ASOrg = org
			res.ASNNet = pfx
			res.FoundASN = true
		}
	}
	if (!res.FoundCountry && cDB != nil) || (!res.FoundASN && aDB != nil) {
		if v4, ok := TransitionV4Addr(ip); ok {
			if !res.FoundCountry && cDB != nil {
				cc, pfx := cDB.LookupCountry(v4)
				if cc != CountryUnknown {
					res.Country = cc
					res.CountryNet = pfx
					res.FoundCountry = true
				}
			}
			if !res.FoundASN && aDB != nil {
				asn, org, pfx := aDB.LookupASN(v4)
				if asn != 0 {
					res.ASN = asn
					res.ASOrg = org
					res.ASNNet = pfx
					res.FoundASN = true
				}
			}
		}
	}
	return res
}

// Lookup queries the pinned immutable MMDB handles captured in v without
// acquiring any lock, applying dataplane-matching IPv6 transition fallback on
// direct IPv6 misses (#20274).
func (v LookupView) Lookup(ip netip.Addr) LookupResult {
	if v.lookupFn != nil {
		return v.lookupFn(ip)
	}
	return lookupDBsWithTransitionFallback(v.country, v.asn, ip)
}
