package geoip

import (
	"net/netip"
	"testing"
)

// #19639: Manager.LookupView must atomically pin (Generation, country *DB,
// asn *DB) under one lock so subsequent reloads or clears cannot tear a
// captured view mid-simulation.
func TestManagerLookupViewAtomicAcrossReloadAndClear19639(t *testing.T) {
	mgr := NewManager(nil)
	defer mgr.Close()

	// Empty manager yields zero-generation, unavailable view.
	v0 := mgr.LookupView()
	if v0.Generation != 0 || v0.HasCountry || v0.HasASN {
		t.Fatalf("empty LookupView = %+v", v0)
	}

	// Build two distinct synthetic MMDBs using the existing test helpers in geoip_test.go.
	path1 := writeFixture(t, "v1", mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
		"198.51.100.0/24": makeCountryRec("US"),
	}))
	path2 := writeFixture(t, "v2", mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
		"198.51.100.0/24": makeCountryRec("DE"),
	}))

	if err := mgr.ApplyConfig(ManagerConfig{CountryDBPath: path1}); err != nil {
		t.Fatalf("ApplyConfig(v1): %v", err)
	}
	v1 := mgr.LookupView()
	if v1.Generation != 1 || !v1.HasCountry || v1.HasASN {
		t.Fatalf("v1 LookupView = %+v, want gen=1 HasCountry=true HasASN=false", v1)
	}

	// Reload to v2, then clear completely — v1 MUST keep answering US at gen 1!
	if err := mgr.ApplyConfig(ManagerConfig{CountryDBPath: path2}); err != nil {
		t.Fatalf("ApplyConfig(v2): %v", err)
	}
	v2 := mgr.LookupView()
	if v2.Generation != 2 || !v2.HasCountry {
		t.Fatalf("v2 LookupView = %+v, want gen=2 HasCountry=true", v2)
	}
	if err := mgr.ApplyConfig(ManagerConfig{}); err != nil {
		t.Fatalf("ApplyConfig(clear): %v", err)
	}
	vCleared := mgr.LookupView()
	if vCleared.HasCountry || vCleared.HasASN || vCleared.Generation <= v2.Generation {
		t.Fatalf("cleared LookupView = %+v, want HasCountry=false HasASN=false gen>%d", vCleared, v2.Generation)
	}

	ip := netip.MustParseAddr("198.51.100.42")
	r1 := v1.Lookup(ip)
	if !r1.FoundCountry || r1.Country.String() != "US" {
		t.Fatalf("pinned v1 lookup after reload+clear = %+v, want US", r1)
	}
	r2 := v2.Lookup(ip)
	if !r2.FoundCountry || r2.Country.String() != "DE" {
		t.Fatalf("pinned v2 lookup after clear = %+v, want DE", r2)
	}
	rc := vCleared.Lookup(ip)
	if rc.FoundCountry {
		t.Fatalf("cleared view lookup = %+v, want not found", rc)
	}
}
