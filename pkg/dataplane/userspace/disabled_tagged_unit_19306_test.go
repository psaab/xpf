package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// #19306: a disabled tagged logical unit must not receive an EgressZone stamp
// or poison its trunk carrier's unanimousUnitZone, while an enabled sibling
// VLAN unit keeps its zone and addresses and tagged-only parent ownership
// remains intact.
func TestDisabledTaggedUnitSnapshotEgressZone19306(t *testing.T) {
	oldBuild := buildLinkSnapshot
	buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
		switch linuxName {
		case "ge-0-0-1":
			return 10, 1500, "02:00:00:00:00:10", nil
		case "ge-0-0-1.100":
			return 11, 1500, "02:00:00:00:00:11", []InterfaceAddressSnapshot{{Family: "inet", Address: "10.0.10.1/24"}}
		case "ge-0-0-1.200":
			return 12, 1500, "02:00:00:00:00:12", []InterfaceAddressSnapshot{{Family: "inet", Address: "10.0.20.1/24"}}
		default:
			return 0, 0, "", nil
		}
	}
	t.Cleanup(func() { buildLinkSnapshot = oldBuild })
	oldRule := ruleListFn
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }
	t.Cleanup(func() { ruleListFn = oldRule })

	t.Run("disabled tagged unit alongside enabled sibling", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {
						Name:        "ge-0/0/1",
						VlanTagging: true,
						Units: map[int]*config.InterfaceUnit{
							100: {Number: 100, VlanID: 100, Disable: true, Addresses: []string{"10.0.10.1/24"}},
							200: {Number: 200, VlanID: 200, Addresses: []string{"10.0.20.1/24"}},
						},
					},
				},
			},
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"trust": {Name: "trust", Interfaces: []string{"ge-0/0/1.100"}},
					"dmz":   {Name: "dmz", Interfaces: []string{"ge-0/0/1.200"}},
				},
			},
		}

		snaps := buildInterfaceSnapshotsFrom(cfg, map[string]bool{})
		byName := make(map[string]InterfaceSnapshot, len(snaps))
		for _, s := range snaps {
			byName[s.Name] = s
		}

		u100 := byName["ge-0/0/1.100"]
		if !u100.AdminDisabled {
			t.Fatalf("ge-0/0/1.100 AdminDisabled = false, want true")
		}
		if len(u100.Addresses) != 0 {
			t.Fatalf("ge-0/0/1.100 Addresses = %+v, want none", u100.Addresses)
		}
		if u100.EgressZone != "" {
			t.Fatalf("ge-0/0/1.100 EgressZone = %q, want empty for disabled unit", u100.EgressZone)
		}

		u200 := byName["ge-0/0/1.200"]
		if u200.AdminDisabled {
			t.Fatalf("ge-0/0/1.200 AdminDisabled = true, want false")
		}
		if u200.EgressZone != "dmz" {
			t.Fatalf("ge-0/0/1.200 EgressZone = %q, want %q", u200.EgressZone, "dmz")
		}

		base := byName["ge-0/0/1"]
		if base.EgressZone != "dmz" {
			t.Fatalf("base ge-0/0/1 EgressZone = %q, want %q (disabled .100 must not contest enabled .200)", base.EgressZone, "dmz")
		}
	})

	t.Run("disabled-only tagged trunk stamps empty egress zone and stays tagged-only", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {
						Name:        "ge-0/0/1",
						VlanTagging: true,
						Units: map[int]*config.InterfaceUnit{
							100: {Number: 100, VlanID: 100, Disable: true, Addresses: []string{"10.0.10.1/24"}},
						},
					},
				},
			},
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"trust": {Name: "trust", Interfaces: []string{"ge-0/0/1.100"}},
				},
			},
		}

		snaps := buildInterfaceSnapshotsFrom(cfg, map[string]bool{})
		byName := make(map[string]InterfaceSnapshot, len(snaps))
		for _, s := range snaps {
			byName[s.Name] = s
		}
		if got := byName["ge-0/0/1.100"].EgressZone; got != "" {
			t.Fatalf("disabled-only ge-0/0/1.100 EgressZone = %q, want empty", got)
		}
		if got := byName["ge-0/0/1"].EgressZone; got != "" {
			t.Fatalf("disabled-only trunk base ge-0/0/1 EgressZone = %q, want empty", got)
		}
		taggedOnly := buildUserspaceTaggedOnlyIngressIfindexes(&ConfigSnapshot{Interfaces: snaps})
		if _, ok := taggedOnly[10]; !ok {
			t.Fatalf("tagged-only set = %v, want parent ifindex 10 retained", taggedOnly)
		}
	})

	t.Run("bondless RETH disabled tagged unit alongside enabled sibling", func(t *testing.T) {
		cfg := &config.Config{
			Chassis: config.ChassisConfig{
				Cluster: &config.ClusterConfig{
					ClusterID: 1,
					NodeID:    0,
					RedundancyGroups: []*config.RedundancyGroup{
						{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
					},
				},
			},
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth0"},
					"reth0": {
						Name:            "reth0",
						RedundancyGroup: 1,
						VlanTagging:     true,
						Units: map[int]*config.InterfaceUnit{
							100: {Number: 100, VlanID: 100, Disable: true, Addresses: []string{"10.0.10.1/24"}},
							200: {Number: 200, VlanID: 200, Addresses: []string{"10.0.20.1/24"}},
						},
					},
				},
			},
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"trust": {Name: "trust", Interfaces: []string{"reth0.100"}},
					"dmz":   {Name: "dmz", Interfaces: []string{"reth0.200"}},
				},
			},
		}

		// Force bondless synthetic logical ifindex for reth0.100 and reth0.200.
		prevBuild := buildLinkSnapshot
		buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
			if linuxName == "ge-0-0-1" {
				return 10, 1500, "02:bf:72:00:00:10", nil
			}
			return 0, 0, "", nil
		}
		t.Cleanup(func() { buildLinkSnapshot = prevBuild })

		snaps := buildInterfaceSnapshotsFrom(cfg, map[string]bool{})
		byName := make(map[string]InterfaceSnapshot, len(snaps))
		for _, s := range snaps {
			byName[s.Name] = s
		}
		u100 := byName["reth0.100"]
		if !u100.AdminDisabled || !u100.LogicalOnly || u100.Ifindex <= 0 {
			t.Fatalf("reth0.100 = %+v, want AdminDisabled + LogicalOnly + positive synthetic ifindex", u100)
		}
		if u100.EgressZone != "" {
			t.Fatalf("reth0.100 EgressZone = %q, want empty", u100.EgressZone)
		}
		u200 := byName["reth0.200"]
		if u200.AdminDisabled || u200.EgressZone != "dmz" {
			t.Fatalf("reth0.200 = %+v, want enabled with EgressZone=dmz", u200)
		}
	})

	t.Run("alphabetically earlier disabled unit does not poison base Zone or EgressZone", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {
						Name:        "ge-0/0/1",
						VlanTagging: true,
						Units: map[int]*config.InterfaceUnit{
							100: {Number: 100, VlanID: 100, Disable: true, Addresses: []string{"10.0.10.1/24"}},
							200: {Number: 200, VlanID: 200, Addresses: []string{"10.0.20.1/24"}},
						},
					},
				},
			},
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					// "alpha" sorts BEFORE "trust" — pre-fold InterfaceZoneMap
					// fanned "alpha" onto base ge-0/0/1 while unanimousUnitZone
					// stamped EgressZone="trust", causing a false zone contest
					// and egress-zone corroboration failure in Rust.
					"alpha": {Name: "alpha", Interfaces: []string{"ge-0/0/1.100"}},
					"trust": {Name: "trust", Interfaces: []string{"ge-0/0/1.200"}},
				},
			},
		}

		snaps := buildInterfaceSnapshotsFrom(cfg, map[string]bool{})
		byName := make(map[string]InterfaceSnapshot, len(snaps))
		for _, s := range snaps {
			byName[s.Name] = s
		}
		base := byName["ge-0/0/1"]
		if base.Zone != "trust" {
			t.Fatalf("base ge-0/0/1 Zone = %q, want %q (must prefer enabled sibling over alphabetically-earlier disabled unit)", base.Zone, "trust")
		}
		if base.EgressZone != "trust" {
			t.Fatalf("base ge-0/0/1 EgressZone = %q, want %q", base.EgressZone, "trust")
		}
		if got := byName["ge-0/0/1.100"].EgressZone; got != "" {
			t.Fatalf("disabled ge-0/0/1.100 EgressZone = %q, want empty", got)
		}
		if got := byName["ge-0/0/1.200"].EgressZone; got != "trust" {
			t.Fatalf("enabled ge-0/0/1.200 EgressZone = %q, want %q", got, "trust")
		}
	})

	t.Run("split-RG HA local member disable keeps peer-owned metadata while cluster unit disable fences", func(t *testing.T) {
		mkHACfg := func(memDisable, rethDisable, unit100Disable bool) *config.Config {
			return &config.Config{
				Chassis: config.ChassisConfig{
					Cluster: &config.ClusterConfig{
						ClusterID: 1,
						NodeID:    0,
						RedundancyGroups: []*config.RedundancyGroup{
							{ID: 1, NodePriorities: map[int]int{0: 100, 1: 200}},
						},
					},
				},
				Interfaces: config.InterfacesConfig{
					Interfaces: map[string]*config.InterfaceConfig{
						"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth0", Disable: memDisable},
						"ge-7/0/1": {Name: "ge-7/0/1", RedundantParent: "reth0"},
						"reth0": {
							Name:            "reth0",
							RedundancyGroup: 1,
							VlanTagging:     true,
							Disable:         rethDisable,
							Units: map[int]*config.InterfaceUnit{
								100: {Number: 100, VlanID: 100, Disable: unit100Disable, Addresses: []string{"10.0.10.1/24"}},
								200: {Number: 200, VlanID: 200, Addresses: []string{"10.0.20.1/24"}},
							},
						},
					},
				},
				Security: config.SecurityConfig{
					Zones: map[string]*config.ZoneConfig{
						"wan": {Name: "wan", Interfaces: []string{"reth0.100"}},
						"dmz": {Name: "dmz", Interfaces: []string{"reth0.200"}},
					},
				},
			}
		}
		peerOwned := func(rg int) (bool, bool) { return false, true }

		// Case (a): only node0 local physical member ge-0/0/1 is disabled;
		// reth0 and reth0.100 are enabled cluster-wide and owned by peer node1.
		cfgLocal := mkHACfg(true, false, false)
		snapsLocal := markConnectedRGPeerOwned(cfgLocal, buildInterfaceSnapshotsFrom(cfgLocal, map[string]bool{}), peerOwned)
		localByName := make(map[string]InterfaceSnapshot, len(snapsLocal))
		for _, s := range snapsLocal {
			localByName[s.Name] = s
		}
		u100Local := localByName["reth0.100"]
		if !u100Local.AdminDisabled {
			t.Fatalf("local member disable: reth0.100 AdminDisabled = false, want true (#19478)")
		}
		if !u100Local.ConnectedRGPeerOwned {
			t.Fatalf("local member disable: reth0.100 ConnectedRGPeerOwned = false, want true for split-RG HA failover")
		}
		if u100Local.EgressZone != "wan" {
			t.Fatalf("local member disable: reth0.100 EgressZone = %q, want %q for peer-owned HA forwarding", u100Local.EgressZone, "wan")
		}

		// Case (b): cluster-wide reth0.100 disable even when RG 1 is peer-owned.
		cfgUnit := mkHACfg(false, false, true)
		snapsUnit := markConnectedRGPeerOwned(cfgUnit, buildInterfaceSnapshotsFrom(cfgUnit, map[string]bool{}), peerOwned)
		unitByName := make(map[string]InterfaceSnapshot, len(snapsUnit))
		for _, s := range snapsUnit {
			unitByName[s.Name] = s
		}
		u100Cluster := unitByName["reth0.100"]
		if !u100Cluster.AdminDisabled || u100Cluster.ConnectedRGPeerOwned || u100Cluster.EgressZone != "" {
			t.Fatalf("cluster unit disable: reth0.100 = %+v, want AdminDisabled=true, ConnectedRGPeerOwned=false, EgressZone=\"\"", u100Cluster)
		}
		u200Sibling := unitByName["reth0.200"]
		if u200Sibling.AdminDisabled || !u200Sibling.ConnectedRGPeerOwned || u200Sibling.EgressZone != "dmz" {
			t.Fatalf("enabled sibling under peer-owned RG: reth0.200 = %+v, want enabled + ConnectedRGPeerOwned=true + EgressZone=dmz", u200Sibling)
		}

		// Case (c): cluster-wide reth0 disable even when RG 1 is peer-owned.
		cfgReth := mkHACfg(false, true, false)
		snapsReth := markConnectedRGPeerOwned(cfgReth, buildInterfaceSnapshotsFrom(cfgReth, map[string]bool{}), peerOwned)
		for _, s := range snapsReth {
			if s.ConnectedRGPeerOwned {
				t.Fatalf("cluster reth0 disable: row %s unexpectedly marked ConnectedRGPeerOwned=true", s.Name)
			}
			if s.EgressZone != "" {
				t.Fatalf("cluster reth0 disable: row %s unexpectedly stamped EgressZone=%q", s.Name, s.EgressZone)
			}
		}
	})
}
