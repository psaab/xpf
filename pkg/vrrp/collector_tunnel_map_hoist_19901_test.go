package vrrp

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19901: CollectInstances must skip units without VRRP groups before
// resolving kernel interface names and lazily construct TunnelNameMap at most
// once per collection, reusing it across unit and tracked-interface lookups.

func TestCollectInstancesTunnelMapBuildsZeroWithoutGroupsAndAtMostOnceWithGroups_19901(t *testing.T) {
	orig := vrrpTunnelNameMapFn
	t.Cleanup(func() { vrrpTunnelNameMapFn = orig })

	var builds atomic.Int64
	vrrpTunnelNameMapFn = func(c *config.Config) map[string]string {
		builds.Add(1)
		return c.TunnelNameMap()
	}

	t.Run("zero-groups-builds-zero-tunnel-maps", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: make(map[string]*config.InterfaceConfig),
			},
		}
		for i := range 25 {
			ifName := fmt.Sprintf("ge-0/0/%d", i)
			units := map[int]*config.InterfaceUnit{
				0:   {Number: 0},
				100: {Number: 100, VlanID: 100, VRRPGroups: map[string]*config.VRRPGroup{"nil-entry": nil}},
			}
			cfg.Interfaces.Interfaces[ifName] = &config.InterfaceConfig{
				Name:  ifName,
				Units: units,
			}
		}
		// Disabled interface with a real VRRP group must also be skipped before map build.
		cfg.Interfaces.Interfaces["ge-0/0/99"] = &config.InterfaceConfig{
			Name:    "ge-0/0/99",
			Disable: true,
			Units: map[int]*config.InterfaceUnit{
				0: {
					Number: 0,
					VRRPGroups: map[string]*config.VRRPGroup{
						"10.0.0.1/24_grp1": {ID: 1, Priority: 200, VirtualAddresses: []string{"10.0.0.1/24"}},
					},
				},
			},
		}

		builds.Store(0)
		insts := CollectInstances(cfg)
		if len(insts) != 0 {
			t.Fatalf("CollectInstances returned %d instances for group-less config, want 0", len(insts))
		}
		if got := builds.Load(); got != 0 {
			t.Fatalf("TunnelNameMap builds = %d for group-less config, want 0", got)
		}
	})

	t.Run("many-groups-and-tracks-builds-at-most-one-tunnel-map", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"gr-0/0/0": {
						Name: "gr-0/0/0",
						Units: map[int]*config.InterfaceUnit{
							0: {Number: 0, Tunnel: &config.TunnelConfig{Name: "gr-0-0-0", Mode: "gre"}},
							1: {Number: 1, Tunnel: &config.TunnelConfig{Name: "gr-0-0-0u1", Mode: "gre"}},
						},
					},
					"ge-0/0/5": {
						Name:            "ge-0/0/5",
						RedundantParent: "reth0",
					},
					"reth0": {
						Name:        "reth0",
						VlanTagging: true,
						Units: map[int]*config.InterfaceUnit{
							50: {Number: 50, VlanID: 50},
						},
					},
				},
			},
		}
		for i := range 10 {
			ifName := fmt.Sprintf("ge-0/0/%d", 10+i)
			trackRef := "gr-0/0/0.1"
			if i%2 == 0 {
				trackRef = "reth0.50"
			}
			cfg.Interfaces.Interfaces[ifName] = &config.InterfaceConfig{
				Name:        ifName,
				VlanTagging: true,
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0}, // group-less unit alongside grouped units
					10: {
						Number: 10,
						VlanID: 10,
						VRRPGroups: map[string]*config.VRRPGroup{
							fmt.Sprintf("10.10.%d.1/24_grp1", i): {
								ID:                 1,
								Priority:           200,
								VirtualAddresses:   []string{fmt.Sprintf("10.10.%d.1/24", i)},
								TrackInterface:     trackRef,
								TrackPriorityDelta: 50,
							},
							fmt.Sprintf("10.10.%d.2/24_grp2", i): {
								ID:                 2,
								Priority:           150,
								VirtualAddresses:   []string{fmt.Sprintf("10.10.%d.2/24", i)},
								TrackInterface:     "gr-0/0/0.0",
								TrackPriorityDelta: 30,
							},
						},
					},
				},
			}
		}

		builds.Store(0)
		insts := CollectInstances(cfg)
		if got := builds.Load(); got != 1 {
			t.Fatalf("TunnelNameMap builds = %d for 20-group config, want 1", got)
		}
		if len(insts) != 20 {
			t.Fatalf("CollectInstances returned %d instances, want 20", len(insts))
		}
		wantTrackA := cfg.ResolveKernelIfName("reth0.50")
		wantTrackB := cfg.ResolveKernelIfName("gr-0/0/0.1")
		wantTrackC := cfg.ResolveKernelIfName("gr-0/0/0.0")
		wantIfaces := make(map[string]int, 10)
		for i := range 10 {
			wantIfaces[cfg.ResolveKernelIfName(fmt.Sprintf("ge-0/0/%d.10", 10+i))] = 2
		}
		gotIfaces := make(map[string]int, 10)
		for _, inst := range insts {
			gotIfaces[inst.Interface]++
			if inst.GroupID == 2 && inst.TrackInterface != wantTrackC {
				t.Fatalf("Group 2 TrackInterface = %q, want %q", inst.TrackInterface, wantTrackC)
			}
			if inst.GroupID == 1 && inst.TrackInterface != wantTrackA && inst.TrackInterface != wantTrackB {
				t.Fatalf("Group 1 TrackInterface = %q, want %q or %q", inst.TrackInterface, wantTrackA, wantTrackB)
			}
		}
		for wantIf, wantCount := range wantIfaces {
			if gotIfaces[wantIf] != wantCount {
				t.Fatalf("resolved interface %q count = %d, want %d (got map: %v)",
					wantIf, gotIfaces[wantIf], wantCount, gotIfaces)
			}
		}
	})

	t.Run("sentinel-map-proves-both-unit-and-track-use-hoisted-map", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"gr-0/0/0": {
						Name: "gr-0/0/0",
						Units: map[int]*config.InterfaceUnit{
							0: {
								Number: 0,
								Tunnel: &config.TunnelConfig{Name: "gr-0-0-0", Mode: "gre"},
								VRRPGroups: map[string]*config.VRRPGroup{
									"10.1.0.1/24_grp1": {
										ID:               1,
										Priority:         200,
										VirtualAddresses: []string{"10.1.0.1/24"},
										TrackInterface:   "gr-0/0/0.1",
									},
								},
							},
							1: {
								Number: 1,
								Tunnel: &config.TunnelConfig{Name: "gr-0-0-0u1", Mode: "gre"},
							},
						},
					},
				},
			},
		}

		builds.Store(0)
		vrrpTunnelNameMapFn = func(*config.Config) map[string]string {
			builds.Add(1)
			return map[string]string{
				"gr-0/0/0.0": "sentinel-unit-dev",
				"gr-0/0/0.1": "sentinel-track-dev",
			}
		}

		insts := CollectInstances(cfg)
		if got := builds.Load(); got != 1 {
			t.Fatalf("sentinel TunnelNameMap builds = %d, want 1", got)
		}
		if len(insts) != 1 {
			t.Fatalf("CollectInstances returned %d instances, want 1", len(insts))
		}
		if insts[0].Interface != "sentinel-unit-dev" {
			t.Fatalf("unit lookup did not consume hoisted tunnel map: Interface = %q, want sentinel-unit-dev",
				insts[0].Interface)
		}
		if insts[0].TrackInterface != "sentinel-track-dev" {
			t.Fatalf("track lookup did not consume hoisted tunnel map: TrackInterface = %q, want sentinel-track-dev",
				insts[0].TrackInterface)
		}
	})
}
