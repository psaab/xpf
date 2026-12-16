package dataplane

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
)

// TestBridgeDomainBVIMACAndFamilyBridgePortWiring20005 pins #20005:
//  1. buildBridgeDomainModels must stamp the shared deterministic BVI MAC
//     (config.BridgeDomainEffectiveBVIMAC) onto br-<bd> for both derived and
//     explicit bvi-mac bridge domains, preventing random per-node kernel bridge
//     MACs from poisoning host ARP/NDP caches on failover GARP/NA.
//  2. Enabled `family bridge` VLAN-member RETH units (both tagged VLAN units
//     and untagged access ports) must receive BridgeMaster="br-<bd>" and be
//     enumerated by bridgeDomainMemberVLANs so GARP/NA emitted on br-<bd>
//     transmits onto the wire RETH ports, while #11387 isolation still excludes
//     unrelated non-member VLANs.
func TestBridgeDomainBVIMACAndFamilyBridgePortWiring20005(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					VlanTagging:     true,
					Units: map[int]*config.InterfaceUnit{
						200: {Number: 200, VlanID: 200, FamilyBridge: true, BridgeVLANMembers: []int{200}},
						300: {Number: 300, VlanID: 300}, // NOT family bridge, NOT in bd.Members
					},
				},
				"ge-0/0/0": {Name: "ge-0/0/0", RedundantParent: "reth0"},
				"ge-7/0/0": {Name: "ge-7/0/0", RedundantParent: "reth0"},
				"reth1": {
					Name:            "reth1",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyBridge: true, BridgeMode: "access", BridgeVLANMembers: []int{400}},
					},
				},
				"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth1"},
				"irb": {
					Name: "irb",
					Units: map[int]*config.InterfaceUnit{
						20: {Number: 20, Addresses: []string{"192.168.20.1/24", "2001:db8:20::1/64"}},
						40: {Number: 40, Addresses: []string{"192.168.40.1/24"}},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:             "bd20",
				VlanIDs:          []int{200},
				RoutingInterface: "irb.20",
			},
			{
				Name:             "bd40",
				VlanIDs:          []int{400},
				RoutingInterface: "irb.40",
				BviMAC:           "02:aa:bb:cc:dd:40",
			},
		},
	}

	// bridgeDomainMemberVLANs must enumerate the local RETH member's family-bridge VLAN 200.
	vlans := bridgeDomainMemberVLANs(cfg)
	if len(vlans) != 1 || vlans[0].subName != "ge-0-0-0.200" || vlans[0].bridge != "br-bd20" {
		t.Fatalf("bridgeDomainMemberVLANs = %+v, want [{subName:ge-0-0-0.200 bridge:br-bd20}]", vlans)
	}

	result := &CompileResult{
		ManagedInterfaces: []networkd.InterfaceConfig{
			{Name: "ge-0-0-0.200"},
			{Name: "ge-0-0-0.300"},
			{Name: "ge-0-0-1"},
		},
	}
	buildBridgeDomainModels(cfg, result, map[string]bool{})

	byName := make(map[string]networkd.InterfaceConfig, len(result.ManagedInterfaces))
	for _, mi := range result.ManagedInterfaces {
		byName[mi.Name] = mi
	}

	// Tagged family-bridge RETH member gets BridgeMaster="br-bd20".
	if got := byName["ge-0-0-0.200"].BridgeMaster; got != "br-bd20" {
		t.Fatalf("ge-0-0-0.200 BridgeMaster = %q, want br-bd20", got)
	}
	// #11387 control: non-member VLAN 300 stays unattached.
	if got := byName["ge-0-0-0.300"].BridgeMaster; got != "" {
		t.Fatalf("non-member ge-0-0-0.300 unexpectedly got BridgeMaster=%q", got)
	}
	// Untagged access-mode family-bridge RETH member gets BridgeMaster="br-bd40".
	if got := byName["ge-0-0-1"].BridgeMaster; got != "br-bd40" {
		t.Fatalf("access port ge-0-0-1 BridgeMaster = %q, want br-bd40", got)
	}

	// Deterministic derived BVI MAC stamped onto br-bd20 matches shared helper.
	wantDerived := config.DeriveBridgeDomainBVIMAC("bd20", 0)
	if got := byName["br-bd20"].MACAddress; got != wantDerived {
		t.Fatalf("br-bd20 MACAddress = %q, want deterministic BVI MAC %q", got, wantDerived)
	}
	// Explicit bvi-mac stamped verbatim onto br-bd40.
	if got := byName["br-bd40"].MACAddress; got != "02:aa:bb:cc:dd:40" {
		t.Fatalf("br-bd40 MACAddress = %q, want explicit 02:aa:bb:cc:dd:40", got)
	}
}
