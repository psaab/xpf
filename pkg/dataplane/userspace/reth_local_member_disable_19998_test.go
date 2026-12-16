package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestRethLocalMemberDisablePreservesPeerOwnedGatewayCoverage19998(t *testing.T) {
	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID: 1,
				NodeID:    0,
				RethCount: 2,
				RedundancyGroups: []*config.RedundancyGroup{
					{ID: 1},
				},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:            "ge-0/0/1",
					RedundantParent: "reth1",
					Disable:         true, // node-local member disabled for maintenance
				},
				"reth1": {
					Name:            "reth1",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:    0,
							Addresses: []string{"172.16.80.2/24"},
						},
					},
				},
			},
		},
		RoutingOptions: config.RoutingOptionsConfig{
			StaticRoutes: []*config.StaticRoute{
				{
					Destination: "0.0.0.0/0",
					NextHops: []config.NextHopEntry{
						{Address: "172.16.80.1"}, // bare gateway (no @reth1.0)
					},
				},
			},
		},
	}

	ifaces := buildInterfaceSnapshots(cfg)
	var rethUnit *InterfaceSnapshot
	for i := range ifaces {
		if ifaces[i].Name == "reth1.0" {
			rethUnit = &ifaces[i]
			break
		}
	}
	if rethUnit == nil {
		t.Fatalf("missing reth1.0 snapshot row")
	}
	if !rethUnit.AdminDisabled {
		t.Fatalf("expected reth1.0 AdminDisabled=true when local member ge-0/0/1 is disabled")
	}
	if len(rethUnit.Addresses) == 0 {
		t.Fatalf("reth1.0 must retain configured addresses when only local member is disabled (#19998)")
	}
	// Populate a synthetic kernel ifindex as present on a real node (the test
	// netns has no ge-0-0-1 netdev, so buildInterfaceSnapshots leaves Ifindex=0).
	rethUnit.Ifindex = 12

	// RG1 is peer-owned on node0 (primary=false, known=true).
	peerOwnedProvider := func(rgID int) (bool, bool) { return false, true }
	routes, _, err := buildRouteSnapshotsWithRGPrimary(cfg, ifaces, nil, peerOwnedProvider)
	if err != nil {
		t.Fatalf("buildRouteSnapshotsWithRGPrimary: %v", err)
	}
	foundDefault := false
	for _, r := range routes {
		if r.Destination == "0.0.0.0/0" && !r.Discard && !r.Reject {
			for _, nh := range r.NextHops {
				if nh == "172.16.80.1" {
					foundDefault = true
				}
			}
		}
	}
	if !foundDefault {
		t.Fatalf("bare-gateway default route 0.0.0.0/0 -> 172.16.80.1 was dropped on local RETH member disable (#19998); routes=%+v", routes)
	}

	// Negative control: cluster-wide disable of reth1 itself must clear addresses
	// and must NOT keep bare-gateway coverage.
	cfg.Interfaces.Interfaces["reth1"].Disable = true
	clusterDisabledIfaces := buildInterfaceSnapshots(cfg)
	for i := range clusterDisabledIfaces {
		if clusterDisabledIfaces[i].Name == "reth1.0" {
			clusterDisabledIfaces[i].Ifindex = 12
			if len(clusterDisabledIfaces[i].Addresses) != 0 {
				t.Fatalf("cluster-disabled reth1.0 must clear addresses, got %+v", clusterDisabledIfaces[i].Addresses)
			}
		}
	}
	clusterDisabledRoutes, _, err := buildRouteSnapshotsWithRGPrimary(cfg, clusterDisabledIfaces, nil, peerOwnedProvider)
	if err != nil {
		t.Fatalf("buildRouteSnapshotsWithRGPrimary (cluster disabled): %v", err)
	}
	for _, r := range clusterDisabledRoutes {
		if r.Destination == "0.0.0.0/0" && !r.Discard && !r.Reject {
			t.Fatalf("cluster-disabled reth1 must NOT emit bare-gateway default route, got %+v", r)
		}
	}
}
