package config

import (
	"strings"
	"testing"
)

// TestSourceNATPoolExcludeExemptsOverlapGates20073 pins #20073 on commit-time
// strict overlap validation:
//   - A source-NAT pool whose CIDR covers the interface-mode egress address,
//     a static-NAT external address, or an NPTv6 prefix passes strict commit
//     when that address/prefix is explicitly excluded via exclude-address.
//   - A non-excluded overlapping sibling address is still hard-rejected.
func TestSourceNATPoolExcludeExemptsOverlapGates20073(t *testing.T) {
	baseCfg := func(exclude []string, ifaceIP string) *Config {
		return &Config{
			Interfaces: InterfacesConfig{
				Interfaces: map[string]*InterfaceConfig{
					"ge-0/0/1": {
						Name: "ge-0/0/1",
						Units: map[int]*InterfaceUnit{
							0: {Number: 0, Addresses: []string{ifaceIP}},
						},
					},
				},
			},
			Security: SecurityConfig{
				Zones: map[string]*ZoneConfig{
					"trust":   {Name: "trust"},
					"untrust": {Name: "untrust", Interfaces: []string{"ge-0/0/1.0"}},
				},
				NAT: NATConfig{
					SourcePools: map[string]*NATPool{
						"p1": {
							Name:             "p1",
							Address:          "203.0.113.0/28",
							ExcludeAddresses: exclude,
						},
					},
					Source: []*NATRuleSet{
						{
							Name:     "rs-pool",
							FromZone: "trust",
							ToZone:   "untrust",
							Rules: []*NATRule{
								{
									Name: "r-pool",
									Then: NATThen{PoolName: "p1"},
								},
							},
						},
						{
							Name:     "rs-iface",
							FromZone: "trust",
							ToZone:   "untrust",
							Rules: []*NATRule{
								{
									Name: "r-iface",
									Then: NATThen{Interface: true},
								},
							},
						},
					},
				},
			},
		}
	}

	// Excluded interface address (.1/32) must NOT trigger overlap rejection.
	if _, err := validateNATPoolExternalTupleOverlapStrict(baseCfg([]string{"203.0.113.1/32"}, "203.0.113.1/28"), false); err != nil {
		t.Fatalf("expected excluded interface address to pass overlap gate, got: %v", err)
	}

	// Non-excluded interface address (.2/28) MUST still be rejected.
	if _, err := validateNATPoolExternalTupleOverlapStrict(baseCfg([]string{"203.0.113.1/32"}, "203.0.113.2/28"), false); err == nil || !strings.Contains(err.Error(), "203.0.113") {
		t.Fatalf("expected non-excluded interface sibling .2 to fail overlap gate, got: %v", err)
	}

	// Static NAT external address excluded from source pool passes; non-excluded fails.
	staticCfg := baseCfg([]string{"203.0.113.1/32", "203.0.113.5/32"}, "203.0.113.1/28")
	staticCfg.Security.NAT.Static = []*StaticNATRuleSet{
		{
			Name:     "st1",
			FromZone: "untrust",
			Rules: []*StaticNATRule{
				{Name: "s1", Match: "203.0.113.5/32", Then: "10.0.0.5/32"},
			},
		},
	}
	if _, err := validateStaticNATPoolOverlapStrict(staticCfg, false); err != nil {
		t.Fatalf("expected excluded static-NAT address to pass static overlap gate, got: %v", err)
	}
	staticCfg.Security.NAT.Static[0].Rules[0].Match = "203.0.113.6/32"
	if _, err := validateStaticNATPoolOverlapStrict(staticCfg, false); err == nil {
		t.Fatal("expected non-excluded static-NAT address .6 to fail static overlap gate")
	}
}

// TestSourceNATPoolExcludeRejectsZoneScopeAndNonCanonicalPrefixes20073 pins
// Seat 2 review parity with Rust cgnat.rs / #20286: zone-scoped IPv6 ranges/
// literals and non-canonical prefixes ("/+32", "/024", v4-in-v6) fail closed
// and MUST NOT exempt overlapping addresses in strict commit gates.
func TestSourceNATPoolExcludeRejectsZoneScopeAndNonCanonicalPrefixes20073(t *testing.T) {
	badExcludes := []string{
		"fe80::1%eth0 to fe80::3%eth0",
		"fe80::1%eth0",
		"203.0.113.1/+32",
		"203.0.113.0/024",
		"::ffff:203.0.113.1",
	}
	for _, bad := range badExcludes {
		if _, _, ok := parseNATPoolExcludeRanges20073([]string{bad}); ok {
			t.Errorf("parseNATPoolExcludeRanges20073(%q) unexpectedly accepted malformed/non-canonical exclude", bad)
		}
		cfg := &Config{
			Interfaces: InterfacesConfig{
				Interfaces: map[string]*InterfaceConfig{
					"ge-0/0/1": {
						Name: "ge-0/0/1",
						Units: map[int]*InterfaceUnit{
							0: {Number: 0, Addresses: []string{"203.0.113.1/28"}},
						},
					},
				},
			},
			Security: SecurityConfig{
				Zones: map[string]*ZoneConfig{
					"trust":   {Name: "trust"},
					"untrust": {Name: "untrust", Interfaces: []string{"ge-0/0/1.0"}},
				},
				NAT: NATConfig{
					SourcePools: map[string]*NATPool{
						"p1": {
							Name:             "p1",
							Address:          "203.0.113.0/28",
							ExcludeAddresses: []string{"203.0.113.1/32", bad},
						},
					},
					Source: []*NATRuleSet{
						{
							Name: "rs-pool", FromZone: "trust", ToZone: "untrust",
							Rules: []*NATRule{{Name: "r-pool", Then: NATThen{PoolName: "p1"}}},
						},
						{
							Name: "rs-iface", FromZone: "trust", ToZone: "untrust",
							Rules: []*NATRule{{Name: "r-iface", Then: NATThen{Interface: true}}},
						},
					},
				},
			},
		}
		if _, err := validateNATPoolExternalTupleOverlapStrict(cfg, false); err == nil {
			t.Errorf("exclude %q must fail closed and NOT exempt overlapping 203.0.113.1 in strict overlap gate", bad)
		}
	}
}
