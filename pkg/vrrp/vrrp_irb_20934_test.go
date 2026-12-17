package vrrp

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestIRBBridgeVRRPCollectionAndMemberLinkState20934(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyBridge: true, BridgeMode: "access", BridgeVLANMembers: []int{100}},
					},
				},
				"ge-0/0/2": {
					Name: "ge-0/0/2",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyBridge: true, BridgeMode: "access", BridgeVLANMembers: []int{100}},
					},
				},
				"irb": {
					Name: "irb",
					Units: map[int]*config.InterfaceUnit{
						100: {
							Number:    100,
							Addresses: []string{"10.100.0.2/24"},
							VRRPGroups: map[string]*config.VRRPGroup{
								"10.100.0.2/24_grp10": {
									ID:               10,
									Priority:         150,
									Preempt:          true,
									VirtualAddresses: []string{"10.100.0.1/24"},
								},
							},
						},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{Name: "bd100", VlanIDs: []int{100}, RoutingInterface: "irb.100"},
		},
	}

	insts := CollectInstances(cfg)
	if len(insts) != 1 {
		t.Fatalf("CollectInstances len = %d, want 1", len(insts))
	}
	inst := insts[0]
	if !inst.IsIRB || inst.BridgeDomain != "bd100" || len(inst.BridgeMembers) != 2 {
		t.Fatalf("IRB instance metadata = %+v", inst)
	}

	// Member-driven LinkUp: up if >= 1 member up, down if all down.
	allDown := func(string) (bool, error) { return false, nil }
	oneUp := func(name string) (bool, error) { return name == "ge-0-0-2", nil }
	if IRBBridgeLinkUp(inst.BridgeMembers, allDown) {
		t.Fatal("IRBBridgeLinkUp must be false when all members are down")
	}
	if !IRBBridgeLinkUp(inst.BridgeMembers, oneUp) {
		t.Fatal("IRBBridgeLinkUp must be true when at least one member is up")
	}

	// Flooding targets carry RFC VRRP virtual MAC across both bridge members.
	targets := BuildIRBFloodAnnounceTargets(inst.BridgeMembers, 10, inst.VirtualAddresses, 3)
	if len(targets) != 2 {
		t.Fatalf("BuildIRBFloodAnnounceTargets len = %d, want 2", len(targets))
	}
	for _, tgt := range targets {
		if tgt.SrcMAC.String() != "00:00:5e:00:01:0a" {
			t.Fatalf("target %s SrcMAC = %s, want 00:00:5e:00:01:0a", tgt.Iface, tgt.SrcMAC)
		}
	}

	// Verify ResolveIRBBridgeMembers matches exact parsed unit number for VLANID.
	cfgMultiUnit := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						10: {Number: 10, VlanID: 10},
						20: {Number: 20, VlanID: 20},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{Name: "bd20", RoutingInterface: "irb.20", Members: []string{"ge-0/0/1.20"}},
		},
	}
	_, members20, ok20 := ResolveIRBBridgeMembers(cfgMultiUnit, "irb.20", nil)
	if !ok20 || len(members20) != 1 || members20[0].VLANID != 20 {
		t.Fatalf("ResolveIRBBridgeMembers VLANID mismatch: ok=%v members=%+v", ok20, members20)
	}

	// Verify IRB instance withdraws when all bridge members go down and recovers when one comes up.
	vi := newInstance(*inst, nil, make(chan VRRPEvent, 4), nil)
	vi.syncIRBMemberLinkState(allDown)
	if !vi.isTrackWithdrawn() {
		t.Fatal("IRB instance must be withdrawn when all bridge members are down")
	}
	vi.syncIRBMemberLinkState(oneUp)
	if vi.isTrackWithdrawn() {
		t.Fatal("IRB instance must recover when at least one bridge member is up")
	}
}
