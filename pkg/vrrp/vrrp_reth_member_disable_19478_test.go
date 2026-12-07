package vrrp

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19478 R1 fold (Seat 2 MINOR-4): CollectInstances must skip standalone
// vrrp-groups on a RETH whose local physical member is disabled on this node
// (while preserving node 1's enabled member and keeping RethVIPsByRG intact so
// checkVIPReadinessForConfig still fails over RG1 when node 0's member is down).
func TestCollectInstancesSkipsMemberDisabledRethPreservingFailover_19478(t *testing.T) {
	mkCfg := func(nodeID int, mem0Disable bool) *config.Config {
		return &config.Config{
			Chassis: config.ChassisConfig{
				Cluster: &config.ClusterConfig{
					ClusterID: 1,
					NodeID:    nodeID,
					RedundancyGroups: []*config.RedundancyGroup{
						{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
					},
				},
			},
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0", Disable: mem0Disable},
					"ge-7/0/2": {Name: "ge-7/0/2", RedundantParent: "reth0"},
					"reth0": {
						Name:            "reth0",
						RedundancyGroup: 1,
						Units: map[int]*config.InterfaceUnit{
							0: {
								Number:    0,
								Addresses: []string{"10.0.1.1/24"},
								VRRPGroups: map[string]*config.VRRPGroup{
									"10.0.1.1/24_grp1": {ID: 1, VirtualAddresses: []string{"10.0.1.254/24"}},
								},
							},
						},
					},
				},
			},
		}
	}

	cfgNode0Disabled := mkCfg(0, true)
	if insts := CollectInstances(cfgNode0Disabled); len(insts) != 0 {
		t.Fatalf("node 0 member-disabled RETH collected standalone VRRP instances %+v, want none", insts)
	}
	// HA failover guard: RethVIPsByRG must still list ge-0-0-2 when only the
	// local member is disabled so checkVIPReadinessForConfig sees interface down
	// and fails RG1 over to node 1.
	if vips := cfgNode0Disabled.RethVIPsByRG()[1]; len(vips["ge-0-0-2"]) != 1 || vips["ge-0-0-2"][0] != "10.0.1.1/24" {
		t.Fatalf("node 0 member-disabled RethVIPsByRG[1] = %+v, want ge-0-0-2 -> [10.0.1.1/24] retained for HA failover readiness", vips)
	}

	cfgNode1 := mkCfg(1, true)
	instsNode1 := CollectInstances(cfgNode1)
	if len(instsNode1) != 1 || instsNode1[0].Interface != "ge-7-0-2" {
		t.Fatalf("node 1 enabled RETH standalone VRRP instances = %+v, want [ge-7-0-2]", instsNode1)
	}

	cfgNode0Enabled := mkCfg(0, false)
	instsNode0 := CollectInstances(cfgNode0Enabled)
	if len(instsNode0) != 1 || instsNode0[0].Interface != "ge-0-0-2" {
		t.Fatalf("node 0 enabled control standalone VRRP instances = %+v, want [ge-0-0-2]", instsNode0)
	}
}
