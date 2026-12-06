package config

import (
	"strings"
	"testing"
)

// #19252 — verify HasSuccessfulFamilyEmptyDNS, DNSResolutionUnavailableOnly
// composition with family-empty + unavailable DNS siblings, and that strict
// commit still rejects successful family-empty DNS per pkg/config/README.md.
func TestSuccessfulFamilyEmptyDNSResolutionState19252(t *testing.T) {
	ab := &AddressBook{
		Addresses: map[string]*Address{
			"family-empty-v6": {
				Name:      "family-empty-v6",
				DNSName:   "fe-v6-19252.example",
				DNSFamily: "ipv6-only",
			},
			"family-empty-v4": {
				Name:      "family-empty-v4",
				DNSName:   "fe-v4-19252.example",
				DNSFamily: "ipv4-only",
			},
			"unscoped-empty": {
				Name:    "unscoped-empty",
				DNSName: "unscoped-19252.example",
			},
			"failed-v6": {
				Name:            "failed-v6",
				DNSName:         "fail-v6-19252.example",
				DNSFamily:       "ipv6-only",
				DNSLookupFailed: true,
			},
			"cold-v4": {
				Name:          "cold-v4",
				DNSName:       "cold-v4-19252.example",
				DNSFamily:     "ipv4-only",
				DNSUnresolved: true,
			},
			"tainted-v6": {
				Name:               "tainted-v6",
				Value:              "10.0.0.1/32",
				DNSName:            "tainted-19252.example",
				DNSFamily:          "ipv6-only",
				UnimplementedForms: []string{"dns-name"},
			},
		},
		AddressSets: map[string]*AddressSet{
			"only-family-empty":       {Name: "only-family-empty", Addresses: []string{"family-empty-v6", "family-empty-v4"}},
			"family-empty-and-failed": {Name: "family-empty-and-failed", Addresses: []string{"family-empty-v6", "failed-v6"}},
			"family-empty-and-cold":   {Name: "family-empty-and-cold", Addresses: []string{"family-empty-v4", "cold-v4"}},
			"family-empty-and-bad":    {Name: "family-empty-and-bad", Addresses: []string{"family-empty-v6", "failed-v6", "no-such"}},
			"family-empty-and-taint":  {Name: "family-empty-and-taint", Addresses: []string{"family-empty-v6", "failed-v6", "tainted-v6"}},
		},
	}

	if !ab.Addresses["family-empty-v6"].HasSuccessfulFamilyEmptyDNS() || !ab.Addresses["family-empty-v4"].HasSuccessfulFamilyEmptyDNS() {
		t.Fatal("untainted family-scoped successful-empty entries must report HasSuccessfulFamilyEmptyDNS")
	}
	for _, name := range []string{"unscoped-empty", "failed-v6", "cold-v4", "tainted-v6"} {
		if ab.Addresses[name].HasSuccessfulFamilyEmptyDNS() {
			t.Errorf("%s must not report HasSuccessfulFamilyEmptyDNS", name)
		}
	}

	// Pure family-empty is NOT DNS-unavailable.
	for _, name := range []string{"family-empty-v6", "family-empty-v4", "only-family-empty"} {
		if ab.DNSResolutionUnavailableOnly(name) {
			t.Errorf("%s must not report DNSResolutionUnavailableOnly", name)
		}
	}
	// Mixing valid family-empty with unavailable DNS reports unavailable-only so
	// userspace applies #17722 per-rule quarantine rather than whole-snapshot reject.
	for _, name := range []string{"family-empty-and-failed", "family-empty-and-cold"} {
		if !ab.DNSResolutionUnavailableOnly(name) {
			t.Errorf("%s must report DNSResolutionUnavailableOnly", name)
		}
	}
	// Static failures (undefined or tainted) still disqualify DNSResolutionUnavailableOnly.
	for _, name := range []string{"family-empty-and-bad", "family-empty-and-taint"} {
		if ab.DNSResolutionUnavailableOnly(name) {
			t.Errorf("%s must not report DNSResolutionUnavailableOnly", name)
		}
	}

	// Strict commit remains unchanged: successful family-empty DNS still rejects strict.
	restore := SeedDNSAnswerCacheForTest("strict-fe-19252.example", "ipv6-only", nil)
	t.Cleanup(restore)
	tree := buildTree(t, []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security address-book global address svc dns-name strict-fe-19252.example ipv6-only",
		"set security policies from-zone trust to-zone untrust policy p1 match source-address any",
		"set security policies from-zone trust to-zone untrust policy p1 match destination-address svc",
		"set security policies from-zone trust to-zone untrust policy p1 match application any",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
	})
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "does not fully resolve") {
		t.Fatalf("strict commit must still reject successful family-empty dns-name, got %v", err)
	}
}

// TestSideIsPureSuccessfulFamilyEmptyDNSDAGAndFlags19252 pins O(V+E) behavior
// on a deep diamond address-set DAG (40 layers = 2^40 paths if backtracking
// with defer delete) plus DNSUnresolved visibility in DNSAnswersSnapshot.
func TestSideIsPureSuccessfulFamilyEmptyDNSDAGAndFlags19252(t *testing.T) {
	ab := &AddressBook{
		Addresses: map[string]*Address{
			"svc-v6": {Name: "svc-v6", DNSName: "dag-19252.example", DNSFamily: "ipv6-only"},
			"res":    {Name: "res", DNSName: "res-19252.example", DNSAddresses: []string{"203.0.113.1/32"}},
			"rng":    {Name: "rng", ExpandedPrefixes: []string{"10.2.0.0/24"}},
			"wc":     {Name: "wc", ExpandedPrefixes: []string{"10.3.0.0/24"}},
			"failed": {Name: "failed", DNSName: "fail-19252.example", DNSFamily: "ipv6-only", DNSLookupFailed: true},
			"cold":   {Name: "cold", DNSName: "cold-19252.example", DNSFamily: "ipv6-only", DNSUnresolved: true},
		},
		AddressSets: map[string]*AddressSet{
			"cycle-with-fe": {Name: "cycle-with-fe", Addresses: []string{"svc-v6"}, AddressSets: []string{"cycle-with-fe"}},
			"pure-cycle":    {Name: "pure-cycle", AddressSets: []string{"pure-cycle"}},
		},
	}
	// Build a 40-layer diamond DAG ending at svc-v6: 2^40 distinct paths.
	prev := "svc-v6"
	for i := 0; i < 40; i++ {
		left := "dagL-" + string(rune('a'+i%26)) + "-" + strings.Repeat("x", i/26+1)
		right := "dagR-" + string(rune('a'+i%26)) + "-" + strings.Repeat("x", i/26+1)
		join := "dagJ-" + string(rune('a'+i%26)) + "-" + strings.Repeat("x", i/26+1)
		if i == 0 {
			ab.AddressSets[left] = &AddressSet{Name: left, Addresses: []string{prev}}
			ab.AddressSets[right] = &AddressSet{Name: right, Addresses: []string{prev}}
		} else {
			ab.AddressSets[left] = &AddressSet{Name: left, AddressSets: []string{prev}}
			ab.AddressSets[right] = &AddressSet{Name: right, AddressSets: []string{prev}}
		}
		ab.AddressSets[join] = &AddressSet{Name: join, AddressSets: []string{left, right}}
		prev = join
	}
	if !ab.SideIsPureSuccessfulFamilyEmptyDNS([]string{prev}, nil, nil) {
		t.Fatal("40-layer diamond DAG terminating at svc-v6 must return true in O(V+E)")
	}
	if !ab.SideIsPureSuccessfulFamilyEmptyDNS([]string{"cycle-with-fe"}, nil, nil) {
		t.Fatal("cycle-with-fe must return true")
	}
	if ab.SideIsPureSuccessfulFamilyEmptyDNS([]string{"pure-cycle"}, nil, nil) {
		t.Fatal("pure-cycle must return false")
	}
	for _, mixed := range [][]string{
		{"svc-v6", "res"},
		{"svc-v6", "rng"},
		{"svc-v6", "wc"},
		{"svc-v6", "failed"},
		{"svc-v6", "cold"},
		{"svc-v6", "10.0.0.1/32"},
		{"svc-v6", "any"},
	} {
		if ab.SideIsPureSuccessfulFamilyEmptyDNS(mixed, nil, nil) {
			t.Errorf("SideIsPureSuccessfulFamilyEmptyDNS(%v) = true, want false", mixed)
		}
	}

	// DNSAnswersSnapshot must record DNSUnresolved distinctly.
	cfgUnres := &Config{}
	cfgUnres.Security.AddressBook = &AddressBook{
		Addresses: map[string]*Address{
			"svc": {Name: "svc", DNSName: "snap-19252.example", DNSFamily: "ipv6-only", DNSUnresolved: true},
		},
	}
	cfgEmpty := &Config{}
	cfgEmpty.Security.AddressBook = &AddressBook{
		Addresses: map[string]*Address{
			"svc": {Name: "svc", DNSName: "snap-19252.example", DNSFamily: "ipv6-only"},
		},
	}
	snapUnres := DNSAnswersSnapshot(cfgUnres)
	snapEmpty := DNSAnswersSnapshot(cfgEmpty)
	k := dnsIdentityKey("global/", "svc")
	if !snapUnres[k].DNSUnresolved || snapEmpty[k].DNSUnresolved {
		t.Fatalf("DNSAnswersSnapshot DNSUnresolved mismatch: unres=%+v empty=%+v", snapUnres[k], snapEmpty[k])
	}
}
