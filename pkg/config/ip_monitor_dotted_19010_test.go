package config

import (
	"reflect"
	"strings"
	"testing"
)

// #19010: ipMonitorTargetUnitAddresses previously raw-last-dot split the bound
// ip-monitoring interface ref, contradicting resolveProbeInterface on declared
// dotted interface names and slash/dash cross-spellings. Both now share
// Config.ResolveUnitRefByLinuxName so commit-time strict validation and
// runtime probe resolution agree on every input.
//
// Fail-on-revert: restoring the raw strings.LastIndex split in
// ipMonitorTargetUnitAddresses flips both declared-dotted cases below (an
// IPv4-bearing declared dotted interface coexisting with an IPv6-only bare
// unit 10 is falsely rejected, and an IPv6-only declared dotted interface
// coexisting with an IPv4 bare unit 10 is falsely admitted).
func TestIPMonitorTargetUnitAddressesDeclaredDotted19010(t *testing.T) {
	cfg := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/0": {
					Name:        "ge-0/0/0",
					VlanTagging: true,
					Units: map[int]*InterfaceUnit{
						0:  {Number: 0, Addresses: []string{"10.0.0.2/24"}},
						10: {Number: 10, VlanID: 200, Addresses: []string{"2001:db8:200::2/64"}},
						20: {Number: 20, VlanID: 220, Addresses: []string{"10.220.0.2/24"}},
					},
				},
				// Declared dotted interface with slash spelling.
				"ge-0/0/0.10": {
					Name:        "ge-0/0/0.10",
					VlanTagging: true,
					Units: map[int]*InterfaceUnit{
						0:  {Number: 0, Addresses: []string{"10.10.0.2/24"}},
						20: {Number: 20, VlanID: 220, Addresses: []string{"10.10.20.2/24"}},
					},
				},
				// Declared dotted interface with dash spelling.
				"ge-0-0-1.10": {
					Name: "ge-0-0-1.10",
					Units: map[int]*InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.11.0.2/24"}},
					},
				},
			},
		},
	}

	tests := []struct {
		name      string
		ref       string
		wantAddrs []string
		wantOK    bool
	}{
		{
			name:      "declared dotted ge-0/0/0.10 wins over ge-0/0/0 unit 10",
			ref:       "ge-0/0/0.10",
			wantAddrs: []string{"10.10.0.2/24"},
			wantOK:    true,
		},
		{
			name:      "Linux-spelled ge-0-0-0.10 matches declared ge-0/0/0.10",
			ref:       "ge-0-0-0.10",
			wantAddrs: []string{"10.10.0.2/24"},
			wantOK:    true,
		},
		{
			name:      "slash-spelled ge-0/0/1.10 matches declared dash-spelled ge-0-0-1.10",
			ref:       "ge-0/0/1.10",
			wantAddrs: []string{"10.11.0.2/24"},
			wantOK:    true,
		},
		{
			name:      "Linux-spelled ge-0-0-0.0 matches declared ge-0/0/0 unit 0",
			ref:       "ge-0-0-0.0",
			wantAddrs: []string{"10.0.0.2/24"},
			wantOK:    true,
		},
		{
			name:      "Linux-spelled ge-0-0-0.10.20 matches declared ge-0/0/0.10 unit 20",
			ref:       "ge-0-0-0.10.20",
			wantAddrs: []string{"10.10.20.2/24"},
			wantOK:    true,
		},
		{
			name:      "positive control: normal unit ref ge-0/0/0.20",
			ref:       "ge-0/0/0.20",
			wantAddrs: []string{"10.220.0.2/24"},
			wantOK:    true,
		},
		{
			name:      "leading-dot .0 rejected",
			ref:       ".0",
			wantAddrs: nil,
			wantOK:    false,
		},
		{
			name:      "leading-dot .10 rejected",
			ref:       ".10",
			wantAddrs: nil,
			wantOK:    false,
		},
		{
			name:      "trailing-dot ge-0/0/0. rejected",
			ref:       "ge-0/0/0.",
			wantAddrs: nil,
			wantOK:    false,
		},
		{
			name:      "negative unit ge-0/0/0.-1 rejected",
			ref:       "ge-0/0/0.-1",
			wantAddrs: nil,
			wantOK:    false,
		},
		{
			name:      "non-numeric unit ge-0/0/0.foo rejected",
			ref:       "ge-0/0/0.foo",
			wantAddrs: nil,
			wantOK:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotAddrs, gotOK := ipMonitorTargetUnitAddresses(cfg, tt.ref)
			if gotOK != tt.wantOK || !reflect.DeepEqual(gotAddrs, tt.wantAddrs) {
				t.Errorf("ipMonitorTargetUnitAddresses(%q) = (%v, %v), want (%v, %v) (#19010)",
					tt.ref, gotAddrs, gotOK, tt.wantAddrs, tt.wantOK)
			}
		})
	}
}

// TestIPMonitoringFamilyGateDeclaredDottedParity19010 drives both the full
// CompileConfig strict validator (on a standalone declared dotted interface
// eth0.10) and validateChassisClusterStrict directly (on coexisting eth0
// unit 10 + declared dotted eth0.10), proving commit-time validation matches
// resolveProbeInterface's exact-declared-first precedence.
//
// Fail-on-revert: restoring raw strings.LastIndex in ipMonitorTargetUnitAddresses
// splits "eth0.10" to base="eth0", unit=10:
//   - on the standalone CompileConfig test, eth0 is absent so the strict gate
//     abstains and admits an IPv6-only eth0.10;
//   - on the coexisting validateChassisClusterStrict test, both IPv4-admit and
//     IPv6-reject flip to eth0 unit 10's family instead of eth0.10's unit 0.
func TestIPMonitoringFamilyGateDeclaredDottedParity19010(t *testing.T) {
	standaloneSrc := func(dottedUnit0 string) string {
		return `chassis {
	cluster {
		control-interface em0;
		peer-address 10.99.0.2;
		cluster-id 1;
		node 0;
		authentication-key aaaaaaaaaaaaaaaa;
		redundancy-group 1 {
			ip-monitoring {
				global-weight 255;
				family inet {
					10.10.0.1 {
						weight 255;
						interface eth0.10;
					}
				}
			}
		}
	}
}
interfaces {
	eth0.10 {
		unit 0 {
` + dottedUnit0 + `
		}
	}
}
`
	}

	t.Run("CompileConfig admits IPv4 declared dotted eth0.10", func(t *testing.T) {
		src := standaloneSrc(`family inet { address 10.10.0.2/24; }`)
		if _, err := CompileConfig(hierTree(t, src)); err != nil {
			t.Fatalf("CompileConfig rejected valid IPv4 declared dotted interface eth0.10: %v (#19010)", err)
		}
	})

	t.Run("CompileConfig rejects IPv6-only declared dotted eth0.10 instead of abstaining on absent eth0", func(t *testing.T) {
		src := standaloneSrc(`family inet6 { address 2001:db8:10::2/64; }`)
		_, err := CompileConfig(hierTree(t, src))
		if err == nil {
			t.Fatalf("CompileConfig admitted IPv6-only declared dotted interface eth0.10 (raw LastIndex split missed declared eth0.10) (#19010)")
		}
		if !strings.Contains(err.Error(), "no IPv4 address") {
			t.Fatalf("CompileConfig error = %q, want substring %q", err.Error(), "no IPv4 address")
		}
	})

	coexistingCfg := func(baseUnit10Addrs, dottedUnit0Addrs []string) *Config {
		return &Config{
			Chassis: ChassisConfig{
				Cluster: &ClusterConfig{
					ClusterID: 1,
					NodeID:    0,
					RedundancyGroups: []*RedundancyGroup{
						{
							ID: 1,
							IPMonitoring: &IPMonitoring{
								GlobalWeight: 255,
								Targets: []*IPMonitorTarget{
									{Address: "10.10.0.1", Weight: 255, Interface: "eth0.10"},
								},
							},
						},
					},
				},
			},
			Interfaces: InterfacesConfig{
				Interfaces: map[string]*InterfaceConfig{
					"eth0": {
						Name:        "eth0",
						VlanTagging: true,
						Units: map[int]*InterfaceUnit{
							10: {Number: 10, VlanID: 200, Addresses: baseUnit10Addrs},
						},
					},
					"eth0.10": {
						Name: "eth0.10",
						Units: map[int]*InterfaceUnit{
							0: {Number: 0, Addresses: dottedUnit0Addrs},
						},
					},
				},
			},
		}
	}

	t.Run("coexisting: declared dotted eth0.10 with IPv4 passes even when eth0 unit 10 is IPv6-only", func(t *testing.T) {
		cfg := coexistingCfg([]string{"2001:db8:200::2/64"}, []string{"10.10.0.2/24"})
		if err := validateChassisClusterStrict(cfg, false); err != nil {
			t.Fatalf("validateChassisClusterStrict rejected valid IPv4 declared dotted eth0.10: %v (#19010)", err)
		}
	})

	t.Run("coexisting: declared dotted eth0.10 with IPv6-only rejects even when eth0 unit 10 has IPv4", func(t *testing.T) {
		cfg := coexistingCfg([]string{"10.200.0.2/24"}, []string{"2001:db8:10::2/64"})
		err := validateChassisClusterStrict(cfg, false)
		if err == nil {
			t.Fatalf("validateChassisClusterStrict admitted IPv6-only declared dotted eth0.10 because eth0 unit 10 had IPv4 (#19010)")
		}
		if !strings.Contains(err.Error(), "no IPv4 address") {
			t.Fatalf("validateChassisClusterStrict error = %q, want substring %q", err.Error(), "no IPv4 address")
		}
	})
}
