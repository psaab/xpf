package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19478: userspace snapshot AdminDisabled, localDataMembers readiness
// exclusion, and hostInboundInterfaceAdminDisabled must all apply the same
// logical-OR disable rule (member.Disable || reth.Disable) as the dataplane
// compiler and systemd-networkd.
func TestRethAdminDisabledUnifiedAcrossSnapshotAndReadiness_19478(t *testing.T) {
	oldBuildLinkSnapshot := buildLinkSnapshot
	buildLinkSnapshot = func(name string) (int, int, string, []InterfaceAddressSnapshot) {
		return 27, 1500, "02:00:00:00:00:27", []InterfaceAddressSnapshot{{
			Family:  "inet",
			Address: "10.0.1.1/24",
		}}
	}
	t.Cleanup(func() { buildLinkSnapshot = oldBuildLinkSnapshot })

	mkCfg := func(nodeID int, rethDisable, mem0Disable bool) *config.Config {
		return &config.Config{
			Chassis: config.ChassisConfig{
				Cluster: &config.ClusterConfig{
					NodeID: nodeID,
					RedundancyGroups: []*config.RedundancyGroup{
						{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
					},
				},
			},
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/2": {
						Name:            "ge-0/0/2",
						RedundantParent: "reth0",
						Disable:         mem0Disable,
					},
					"ge-7/0/2": {
						Name:            "ge-7/0/2",
						RedundantParent: "reth0",
					},
					"reth0": {
						Name:            "reth0",
						RedundancyGroup: 1,
						Disable:         rethDisable,
						Units: map[int]*config.InterfaceUnit{
							0: {Number: 0, Addresses: []string{"10.0.1.1/24"}},
						},
					},
				},
			},
		}
	}

	cases := []struct {
		name         string
		nodeID       int
		memberName   string
		rethDisable  bool
		mem0Disable  bool
		wantDisabled bool
	}{
		{name: "reth-only disable disables both member and reth rows", nodeID: 0, memberName: "ge-0/0/2", rethDisable: true, mem0Disable: false, wantDisabled: true},
		{name: "member-only disable disables both member and reth rows on node 0", nodeID: 0, memberName: "ge-0/0/2", rethDisable: false, mem0Disable: true, wantDisabled: true},
		{name: "enabled control keeps member and reth rows active", nodeID: 0, memberName: "ge-0/0/2", rethDisable: false, mem0Disable: false, wantDisabled: false},
		{name: "node 0 member-only disable keeps node 1 active", nodeID: 1, memberName: "ge-7/0/2", rethDisable: false, mem0Disable: true, wantDisabled: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mkCfg(tc.nodeID, tc.rethDisable, tc.mem0Disable)
			snaps := buildInterfaceSnapshotsFrom(cfg, map[string]bool{})
			byName := make(map[string]InterfaceSnapshot, len(snaps))
			for _, s := range snaps {
				byName[s.Name] = s
			}

			for _, rowName := range []string{tc.memberName, "reth0", "reth0.0"} {
				row, ok := byName[rowName]
				if !ok {
					t.Fatalf("missing snapshot row %s", rowName)
				}
				if row.AdminDisabled != tc.wantDisabled {
					t.Fatalf("%s AdminDisabled = %t, want %t", rowName, row.AdminDisabled, tc.wantDisabled)
				}
				if tc.wantDisabled && len(row.Addresses) != 0 {
					t.Fatalf("disabled %s retained addresses %+v", rowName, row.Addresses)
				}
				if !tc.wantDisabled && len(row.Addresses) == 0 {
					t.Fatalf("enabled %s lost addresses", rowName)
				}
			}

			if got := hostInboundInterfaceAdminDisabled(cfg, "reth0.0"); got != tc.wantDisabled {
				t.Fatalf("hostInboundInterfaceAdminDisabled(reth0.0) = %t, want %t", got, tc.wantDisabled)
			}

			members := localDataMembers(cfg)
			if len(members) != 1 {
				t.Fatalf("localDataMembers = %+v, want 1 local member", members)
			}
			if members[0].disabled != tc.wantDisabled {
				t.Fatalf("localDataMembers[0].disabled = %t, want %t", members[0].disabled, tc.wantDisabled)
			}
		})
	}
}

// #19478 R1 fold: verify all 8 sibling host-inbound / observability walks in
// zones_observability.go and zones_host_inbound.go honor rethEffectiveDisabled
// (member-disabled RETH with DHCP + standalone VRRP VIPs must not latch
// pending intent, emit backstop netdevs, or leak VRRP VIPs on node 0, while
// node 1 stays active), and verify VRF sharedNetdevClaims excludes disabled
// RETH/member pairs.
func TestRethMemberDisableHostInboundObservabilityAndVRFClaims_19478(t *testing.T) {
	oldBuildLinkSnapshot := buildLinkSnapshot
	buildLinkSnapshot = func(name string) (int, int, string, []InterfaceAddressSnapshot) {
		return 27, 1500, "02:00:00:00:00:27", nil
	}
	t.Cleanup(func() { buildLinkSnapshot = oldBuildLinkSnapshot })

	mkHostInboundCfg := func(nodeID int, mem0Disable bool) *config.Config {
		return &config.Config{
			Chassis: config.ChassisConfig{
				Cluster: &config.ClusterConfig{
					NodeID: nodeID,
					RedundancyGroups: []*config.RedundancyGroup{
						{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
					},
				},
			},
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0", Disable: mem0Disable},
					"ge-7/0/2": {Name: "ge-7/0/2", RedundantParent: "reth0"},
					"ge-0/0/3": {Name: "ge-0/0/3", RedundantParent: "reth1", Disable: mem0Disable},
					"ge-7/0/3": {Name: "ge-7/0/3", RedundantParent: "reth1"},
					"ge-0/0/4": {Name: "ge-0/0/4", RedundantParent: "reth2", Disable: mem0Disable},
					"ge-7/0/4": {Name: "ge-7/0/4", RedundantParent: "reth2"},
					"reth0": {
						Name:            "reth0",
						RedundancyGroup: 1,
						Units: map[int]*config.InterfaceUnit{
							0: {Number: 0, DHCP: true},
						},
					},
					"reth1": {
						Name:            "reth1",
						RedundancyGroup: 1,
						Units: map[int]*config.InterfaceUnit{
							0: {
								Number: 0,
								DHCP:   true,
								VRRPGroups: map[string]*config.VRRPGroup{
									"v4": {ID: 2, VirtualAddresses: []string{"203.0.113.254/24"}},
								},
							},
						},
					},
					"reth2": {
						Name:            "reth2",
						RedundancyGroup: 1,
						Units: map[int]*config.InterfaceUnit{
							0: {
								Number: 0,
								VRRPGroups: map[string]*config.VRRPGroup{
									"v4": {ID: 1, VirtualAddresses: []string{"198.51.100.254/24"}},
								},
							},
						},
					},
				},
			},
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"wan": {
						Name:       "wan",
						Interfaces: []string{"reth0.0"},
						HostInboundTraffic: &config.HostInboundTraffic{
							SystemServices: []string{"ssh"},
						},
					},
					"dmz": {
						Name:       "dmz",
						Interfaces: []string{"reth2.0"},
						HostInboundTraffic: &config.HostInboundTraffic{
							SystemServices: []string{"ssh"},
						},
					},
				},
			},
		}
	}

	t.Run("node 0 member-disabled RETH does not latch DHCP intent, backstops, or VRRP VIPs", func(t *testing.T) {
		cfg := mkHostInboundCfg(0, true)
		snaps := buildInterfaceSnapshotsFrom(cfg, map[string]bool{})

		if HostInboundPendingIntentFromSnapshots(cfg, snaps) {
			t.Fatal("member-disabled RETH latched HostInboundPendingIntent")
		}
		if az := addresslessEnforcingZonesFromSnapshots(cfg, snaps); len(az) != 0 {
			t.Fatalf("member-disabled RETH emitted addressless zones: %+v", az)
		}
		if ai := addresslessEnforcingInterfacesFromSnapshots(cfg, snaps); len(ai) != 0 {
			t.Fatalf("member-disabled RETH emitted addressless interfaces: %+v", ai)
		}
		if bs := BuildDHCPHostInboundBackstopNetdevs(cfg, snaps); len(bs.V4) != 0 || len(bs.V6) != 0 || len(bs.VRFSlavesV4) != 0 || len(bs.VRFSlavesV6) != 0 {
			t.Fatalf("member-disabled RETH emitted DHCP backstops: %+v", bs)
		}
		if u4, u6 := BuildUnzonedDHCPUnleasedNetdevs(cfg, snaps); len(u4) != 0 || len(u6) != 0 {
			t.Fatalf("member-disabled unzoned RETH emitted unleased DHCP netdevs: v4=%v v6=%v", u4, u6)
		}
		for _, view := range BuildZoneHostInboundViewsFromSnapshots(cfg, snaps) {
			for _, addr := range view.V4Addrs {
				if addr == "198.51.100.254" {
					t.Fatalf("member-disabled RETH VIP leaked into zone %s view: %v", view.Zone, view.V4Addrs)
				}
			}
		}
		if unzonedV4, _ := BuildUnzonedHostInboundAddrsFromSnapshots(cfg, snaps); len(unzonedV4) != 0 {
			t.Fatalf("member-disabled unzoned RETH VIP leaked into unzoned addrs: %v", unzonedV4)
		}
	})

	t.Run("node 1 enabled control retains DHCP intent, backstops, and VRRP VIPs while node 0 member is disabled", func(t *testing.T) {
		cfg := mkHostInboundCfg(1, true)
		snaps := buildInterfaceSnapshotsFrom(cfg, map[string]bool{})

		if !HostInboundPendingIntentFromSnapshots(cfg, snaps) {
			t.Fatal("node 1 enabled RETH lost HostInboundPendingIntent")
		}
		if bs := BuildDHCPHostInboundBackstopNetdevs(cfg, snaps); len(bs.V4) == 0 {
			t.Fatalf("node 1 enabled RETH lost DHCP backstop netdevs: %+v", bs)
		}
		if u4, _ := BuildUnzonedDHCPUnleasedNetdevs(cfg, snaps); len(u4) == 0 {
			t.Fatal("node 1 enabled unzoned RETH lost unleased DHCP netdev")
		}
		foundZonedVIP := false
		for _, view := range BuildZoneHostInboundViewsFromSnapshots(cfg, snaps) {
			for _, addr := range view.V4Addrs {
				if addr == "198.51.100.254" {
					foundZonedVIP = true
				}
			}
		}
		if !foundZonedVIP {
			t.Fatal("node 1 enabled RETH lost zoned VRRP VIP 198.51.100.254")
		}
		unzonedV4, _ := BuildUnzonedHostInboundAddrsFromSnapshots(cfg, snaps)
		foundUnzonedVIP := false
		for _, addr := range unzonedV4 {
			if addr == "203.0.113.254" {
				foundUnzonedVIP = true
			}
		}
		if !foundUnzonedVIP {
			t.Fatalf("node 1 enabled unzoned RETH lost VRRP VIP 203.0.113.254: got %v", unzonedV4)
		}
	})

	t.Run("VRF sharedNetdevClaims excludes disabled RETH or member and binds enabled control", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			rethDisable bool
			memDisable  bool
			wantBound   bool
		}{
			{name: "enabled control inherits VRF", wantBound: true},
			{name: "reth disabled stays default domain 0", rethDisable: true, wantBound: false},
			{name: "member disabled stays default domain 0", memDisable: true, wantBound: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &config.Config{
					Chassis: config.ChassisConfig{
						Cluster: &config.ClusterConfig{NodeID: 0},
					},
					Interfaces: config.InterfacesConfig{
						Interfaces: map[string]*config.InterfaceConfig{
							"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0", Disable: tc.memDisable},
							"reth0": {
								Name:            "reth0",
								RedundancyGroup: 1,
								Disable:         tc.rethDisable,
								Units: map[int]*config.InterfaceUnit{
									0: {Number: 0, Addresses: []string{"10.0.1.1/24"}},
								},
							},
						},
					},
					RoutingInstances: []*config.RoutingInstanceConfig{{
						Name:       "vrf-lan",
						TableID:    101,
						Interfaces: []string{"reth0.0"},
					}},
				}
				snaps := buildInterfaceSnapshotsFrom(cfg, map[string]bool{})
				var memRow *InterfaceSnapshot
				for i := range snaps {
					if snaps[i].Name == "ge-0/0/2" {
						memRow = &snaps[i]
						break
					}
				}
				if memRow == nil {
					t.Fatal("missing ge-0/0/2 base snapshot row")
				}
				if tc.wantBound {
					if memRow.RoutingDomain == 0 || memRow.RoutingInstance != "vrf-lan" {
						t.Fatalf("enabled member base row = domain:%d instance:%q, want non-zero vrf-lan",
							memRow.RoutingDomain, memRow.RoutingInstance)
					}
				} else {
					if memRow.RoutingDomain != 0 || memRow.RoutingInstance != "" {
						t.Fatalf("disabled member base row inherited VRF: domain:%d instance:%q, want 0/empty",
							memRow.RoutingDomain, memRow.RoutingInstance)
					}
				}
			})
		}
	})
}
