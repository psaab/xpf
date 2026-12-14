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

// Lookup queries the pinned immutable MMDB handles captured in v without
// acquiring any lock.
func (v LookupView) Lookup(ip netip.Addr) LookupResult {
	if v.lookupFn != nil {
		return v.lookupFn(ip)
	}
	res := LookupResult{IP: ip}
	if v.country != nil {
		cc, pfx := v.country.LookupCountry(ip)
		if cc != CountryUnknown {
			res.Country = cc
			res.CountryNet = pfx
			res.FoundCountry = true
		}
	}
	if v.asn != nil {
		asn, org, pfx := v.asn.LookupASN(ip)
		if asn != 0 {
			res.ASN = asn
			res.ASOrg = org
			res.ASNNet = pfx
			res.FoundASN = true
		}
	}
	return res
}
