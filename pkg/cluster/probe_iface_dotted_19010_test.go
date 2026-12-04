package cluster

import (
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19010: resolveProbeInterface / splitUnitRef previously raw-last-dot split
// every probe interface ref. A declared dotted interface name (e.g.
// "ge-0/0/0.10", "eth0.100", or "reth0.10") was misread as base.unit, losing
// its configured unit-0 addresses or binding the wrong base interface's unit
// and VLAN device. Routing through config.Config.ResolveUnitRefByLinuxName
// aligns probe resolution with ResolveKernelIfName's exact-declared-first
// precedence (#8994/#9821/#18623), including slash/dash cross-spellings
// (#8829) and empty-base/negative-suffix rejection.
//
// Fail-on-revert: restoring the raw strings.LastIndex(ref, ".") splitter in
// splitUnitRef (or dropping LookupInterfaceByLinuxName / empty-base rejection)
// fails the declared-dotted, cross-spelling, and leading-dot cases below.
func TestResolveProbeInterfaceDeclaredDottedPrecedence19010(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				// Declared dotted interface with NO bare "eth9" parent.
				"eth9.10": {
					Name: "eth9.10",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.9.10.2/24"}},
					},
				},
				// Declared dotted interface COEXISTING with a tagged bare parent
				// whose unit 10 has a different VLAN ID and address.
				"ge-0/0/0": {
					Name:        "ge-0/0/0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, Addresses: []string{"10.0.0.2/24"}},
						10: {Number: 10, VlanID: 200, Addresses: []string{"10.200.0.2/24"}},
						20: {Number: 20, VlanID: 220, Addresses: []string{"10.220.0.2/24"}},
					},
				},
				"ge-0/0/0.10": {
					Name:        "ge-0/0/0.10",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, Addresses: []string{"10.10.0.2/24"}},
						20: {Number: 20, VlanID: 220, Addresses: []string{"10.10.20.2/24"}},
					},
				},
				// Dash-spelled declared dotted interface for slash-vs-dash symmetry.
				"ge-0-0-2.10": {
					Name: "ge-0-0-2.10",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.12.0.2/24"}},
					},
				},
				// Declared dotted base with both unit 0 and a tagged logical unit 20.
				"eth0": {
					Name:        "eth0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 300, Addresses: []string{"192.0.2.200/24"}},
					},
				},
				"eth0.100": {
					Name:        "eth0.100",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, Addresses: []string{"192.0.2.100/24"}},
						20: {Number: 20, VlanID: 220, Addresses: []string{"192.0.2.220/24"}},
					},
				},
				// Declared dotted RETH coexisting with a normal RETH.
				"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth0"},
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					VlanTagging:     true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, Addresses: []string{"172.16.0.2/24"}},
						10: {Number: 10, VlanID: 210, Addresses: []string{"172.16.210.2/24"}},
						80: {Number: 80, VlanID: 180, Addresses: []string{"172.16.80.2/24"}},
					},
				},
				"ge-0/0/5": {Name: "ge-0/0/5", RedundantParent: "reth0.10"},
				"reth0.10": {
					Name:            "reth0.10",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"172.16.10.2/24"}},
					},
				},
			},
		},
	}

	tests := []struct {
		name      string
		cfg       *config.Config
		ref       string
		wantDev   string
		wantAddrs []string
	}{
		{
			name:      "declared dotted standalone interface without bare parent",
			cfg:       cfg,
			ref:       "eth9.10",
			wantDev:   "eth9.10",
			wantAddrs: []string{"10.9.10.2/24"},
		},
		{
			name:      "declared dotted ge-0/0/0.10 wins over ge-0/0/0 unit 10",
			cfg:       cfg,
			ref:       "ge-0/0/0.10",
			wantDev:   "ge-0-0-0.10",
			wantAddrs: []string{"10.10.0.2/24"},
		},
		{
			name:      "slash/dash cross-spelling: ge-0-0-0.10 matches declared ge-0/0/0.10",
			cfg:       cfg,
			ref:       "ge-0-0-0.10",
			wantDev:   "ge-0-0-0.10",
			wantAddrs: []string{"10.10.0.2/24"},
		},
		{
			name:      "slash/dash cross-spelling: ge-0/0/2.10 matches declared ge-0-0-2.10",
			cfg:       cfg,
			ref:       "ge-0/0/2.10",
			wantDev:   "ge-0-0-2.10",
			wantAddrs: []string{"10.12.0.2/24"},
		},
		{
			name:      "slash/dash cross-spelling: ge-0-0-0.0 matches declared ge-0/0/0 unit 0",
			cfg:       cfg,
			ref:       "ge-0-0-0.0",
			wantDev:   "ge-0-0-0",
			wantAddrs: []string{"10.0.0.2/24"},
		},
		{
			name:      "slash/dash cross-spelling: ge-0-0-0.10.20 matches declared ge-0/0/0.10 unit 20 vlan-id 220",
			cfg:       cfg,
			ref:       "ge-0-0-0.10.20",
			wantDev:   "ge-0-0-0.10.220",
			wantAddrs: []string{"10.10.20.2/24"},
		},
		{
			name:      "declared dotted eth0.100 wins over eth0 unit 100",
			cfg:       cfg,
			ref:       "eth0.100",
			wantDev:   "eth0.100",
			wantAddrs: []string{"192.0.2.100/24"},
		},
		{
			name:      "declared dotted reth0.10 wins over reth0 unit 10",
			cfg:       cfg,
			ref:       "reth0.10",
			wantDev:   "ge-0-0-5",
			wantAddrs: []string{"172.16.10.2/24"},
		},
		{
			name:      "unit 0 ref on declared dotted base eth0.100.0",
			cfg:       cfg,
			ref:       "eth0.100.0",
			wantDev:   "eth0.100",
			wantAddrs: []string{"192.0.2.100/24"},
		},
		{
			name:      "tagged unit ref on declared dotted base eth0.100.20",
			cfg:       cfg,
			ref:       "eth0.100.20",
			wantDev:   "eth0.100.220",
			wantAddrs: []string{"192.0.2.220/24"},
		},
		{
			name:      "positive control: normal tagged unit ref ge-0/0/0.20",
			cfg:       cfg,
			ref:       "ge-0/0/0.20",
			wantDev:   "ge-0-0-0.220",
			wantAddrs: []string{"10.220.0.2/24"},
		},
		{
			name:      "positive control: normal reth unit 0 ref",
			cfg:       cfg,
			ref:       "reth0.0",
			wantDev:   "ge-0-0-1",
			wantAddrs: []string{"172.16.0.2/24"},
		},
		{
			name:      "positive control: normal reth tagged unit 80 ref",
			cfg:       cfg,
			ref:       "reth0.80",
			wantDev:   "ge-0-0-1.180",
			wantAddrs: []string{"172.16.80.2/24"},
		},
		{
			name:      "malformed non-numeric suffix does not collapse onto base unit 0",
			cfg:       cfg,
			ref:       "ge-0/0/0.foo",
			wantDev:   "ge-0-0-0.foo",
			wantAddrs: nil,
		},
		{
			name:      "negative suffix ge-0/0/0.-1 does not collapse onto base unit 0",
			cfg:       cfg,
			ref:       "ge-0/0/0.-1",
			wantDev:   "ge-0-0-0.-1",
			wantAddrs: nil,
		},
		{
			name:      "trailing-dot eth0. does not collapse onto base unit 0",
			cfg:       cfg,
			ref:       "eth0.",
			wantDev:   "eth0.",
			wantAddrs: nil,
		},
		{
			name:      "leading-dot .0 does not collapse onto empty device name",
			cfg:       cfg,
			ref:       ".0",
			wantDev:   ".0",
			wantAddrs: nil,
		},
		{
			name:      "leading-dot .10 does not resolve as unit 10 of empty base",
			cfg:       cfg,
			ref:       ".10",
			wantDev:   ".10",
			wantAddrs: nil,
		},
		{
			name:      "nil config leading-dot .0 does not collapse onto empty device name",
			cfg:       nil,
			ref:       ".0",
			wantDev:   ".0",
			wantAddrs: nil,
		},
		{
			name:      "nil config positive control: non-zero unit",
			cfg:       nil,
			ref:       "ge-0/0/0.1",
			wantDev:   "ge-0-0-0.1",
			wantAddrs: nil,
		},
		{
			name:      "nil config positive control: unit 0 collapses",
			cfg:       nil,
			ref:       "ge-0/0/0.0",
			wantDev:   "ge-0-0-0",
			wantAddrs: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotDev, gotAddrs := resolveProbeInterface(tt.cfg, tt.ref)
			if gotDev != tt.wantDev {
				t.Errorf("resolveProbeInterface(%q) device = %q, want %q (#19010)", tt.ref, gotDev, tt.wantDev)
			}
			if !reflect.DeepEqual(gotAddrs, tt.wantAddrs) {
				t.Errorf("resolveProbeInterface(%q) addrs = %v, want %v (#19010)", tt.ref, gotAddrs, tt.wantAddrs)
			}
		})
	}
}

// TestProbeSourceForDeclaredDottedInterface19010 exercises Monitor.probeSourceFor
// end-to-end when an IP-monitor target binds to a declared dotted interface name
// ("ge-0/0/0.10" or its Linux alias "ge-0-0-0.10") coexisting with a tagged
// "ge-0/0/0" unit 10.
func TestProbeSourceForDeclaredDottedInterface19010(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name:        "ge-0/0/0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						10: {Number: 10, VlanID: 200, Addresses: []string{"10.200.0.2/24"}},
					},
				},
				"ge-0/0/0.10": {
					Name: "ge-0/0/0.10",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.10.0.2/24"}},
					},
				},
			},
		},
	}

	for _, ref := range []string{"ge-0/0/0.10", "ge-0-0-0.10"} {
		t.Run(ref, func(t *testing.T) {
			target := &config.IPMonitorTarget{Address: "10.10.0.1", Weight: 255, Interface: ref}
			rg := &config.RedundancyGroup{
				ID:             1,
				Preempt:        true,
				NodePriorities: map[int]int{0: 200, 1: 100},
				IPMonitoring:   &config.IPMonitoring{GlobalWeight: 255, Targets: []*config.IPMonitorTarget{target}},
			}
			ccfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
			m := NewManager(0, 1)
			m.UpdateConfig(ccfg)
			drainEvents(m, 1)
			m.SetGroupStateForTesting(1, StatePrimary)

			mon := NewMonitor(m, ccfg.RedundancyGroups)
			mon.SetConfig(cfg)

			src, device, canMeasure := mon.probeSourceFor(rg, target)
			if !canMeasure {
				t.Fatalf("probeSourceFor(%q) canMeasure = false, want true", ref)
			}
			if device != "ge-0-0-0.10" {
				t.Fatalf("probeSourceFor(%q) device = %q, want ge-0-0-0.10 (declared dotted interface must win over ge-0/0/0 unit 10)", ref, device)
			}
			if src != "10.10.0.2" {
				t.Fatalf("probeSourceFor(%q) src = %q, want 10.10.0.2 (declared dotted interface unit-0 address)", ref, src)
			}
		})
	}
}
