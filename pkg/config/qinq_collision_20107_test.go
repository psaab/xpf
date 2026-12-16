package config

import (
	"fmt"
	"strings"
	"testing"
)

// TestQinQOuterAndInnerNamesFitIFNAMSIZOnLongParent20107 pins #20107:
// both QinQOuterCarrierName and QinQSubInterfaceName stay strictly <= 15 bytes
// even for 13-byte physical NIC names with 4-digit VLAN IDs (e.g. enp129s0f0np0.4094).
func TestQinQOuterAndInnerNamesFitIFNAMSIZOnLongParent20107(t *testing.T) {
	outer := QinQOuterCarrierName("enp129s0f0np0", 4094)
	inner := QinQSubInterfaceName("enp129s0f0np0", 4094, 4094)
	if len(outer) == 0 || len(outer) > 15 {
		t.Fatalf("QinQOuterCarrierName(%q, 4094) = %q (%d bytes), want <= 15", "enp129s0f0np0", outer, len(outer))
	}
	if len(inner) == 0 || len(inner) > 15 {
		t.Fatalf("QinQSubInterfaceName(%q, 4094, 4094) = %q (%d bytes), want <= 15", "enp129s0f0np0", inner, len(inner))
	}
	if outer == inner {
		t.Fatalf("outer %q and inner %q must never collide", outer, inner)
	}
	if got := QinQOuterCarrierName("ge-0-0-0", 100); got != "ge-0-0-0.100" {
		t.Fatalf("normal parent QinQOuterCarrierName = %q, want ge-0-0-0.100", got)
	}
}

// TestQinQStrictValidationRejectsConflictingOuterProtocolAndGlobalCollisions20107
// pins the Seat 2 strict-commit guards for #20107:
//  1. Two QinQ units sharing (parent, outerVID) with different outer TPIDs
//     (0x88a8 vs 0x8100) are hard-rejected.
//  2. Mixing a single-tag 802.1Q unit and a stacked QinQ unit on the same
//     (parent, outerVID) is hard-rejected.
//  3. Cross-interface 16-bit parent-hash collisions producing identical derived
//     QinQ Linux device names are hard-rejected globally across all interfaces.
//  4. An authored interface whose Linux name collides with a derived QinQ outer
//     carrier is hard-rejected.
func TestQinQStrictValidationRejectsConflictingOuterProtocolAndGlobalCollisions20107(t *testing.T) {
	// 1. Conflicting outer TPID (0x88a8 vs 0x8100) on same (parent, outerVID).
	cfgTPID := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*InterfaceUnit{
						100: {Number: 100, VlanID: 100, InnerVlanID: 200, OuterTPID: 0x88a8},
						101: {Number: 101, VlanID: 100, InnerVlanID: 201, OuterTPID: EtherType8021Q},
					},
				},
			},
		},
	}
	if err := validateInterfaceNameCollisionStrict(cfgTPID); err == nil || !strings.Contains(err.Error(), "conflicting outer TPIDs") {
		t.Fatalf("conflicting outer TPIDs err = %v, want conflicting outer TPIDs error", err)
	}

	// 2. Single-tag 802.1Q + stacked QinQ sharing (parent, outerVID).
	cfgMixed := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*InterfaceUnit{
						100: {Number: 100, VlanID: 100, InnerVlanID: 0},
						101: {Number: 101, VlanID: 100, InnerVlanID: 201, OuterTPID: 0x88a8},
					},
				},
			},
		},
	}
	if err := validateInterfaceNameCollisionStrict(cfgMixed); err == nil || !strings.Contains(err.Error(), "single-tag vs stacked QinQ") {
		t.Fatalf("single-tag + QinQ same outer err = %v, want single-tag vs stacked QinQ error", err)
	}

	// 3. Cross-interface 16-bit parent-hash collision: deterministically find
	// two distinct valid <=15B parent names (>11 chars so inner hashes) with
	// identical qinQParentHash16 and verify strict commit rejects the pair.
	byHash := make(map[uint16]string, 70000)
	var p1, p2 string
	for i := 0; i < 200000; i++ {
		cand := fmt.Sprintf("enp0s%06d", i)
		h := qinQParentHash16(cand)
		if prev, ok := byHash[h]; ok {
			p1, p2 = prev, cand
			break
		}
		byHash[h] = cand
	}
	if p1 == "" || p2 == "" {
		t.Fatal("failed to construct colliding 16-bit parent hash pair")
	}
	if QinQSubInterfaceName(p1, 100, 200) != QinQSubInterfaceName(p2, 100, 200) {
		t.Fatalf("test premise broken: %q and %q did not collide on QinQSubInterfaceName", p1, p2)
	}
	cfgHashColl := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				p1: {Name: p1, Units: map[int]*InterfaceUnit{100: {Number: 100, VlanID: 100, InnerVlanID: 200}}},
				p2: {Name: p2, Units: map[int]*InterfaceUnit{100: {Number: 100, VlanID: 100, InnerVlanID: 200}}},
			},
		},
	}
	if err := validateInterfaceNameCollisionStrict(cfgHashColl); err == nil || !strings.Contains(err.Error(), "derive the same") {
		t.Fatalf("cross-interface q%%04x collision err = %v, want derive the same error", err)
	}

	// 4. Authored interface colliding with derived QinQ outer carrier name.
	outerName := QinQOuterCarrierName("enp129s0f0np0", 4094)
	cfgOuterColl := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"enp129s0f0np0": {
					Name: "enp129s0f0np0",
					Units: map[int]*InterfaceUnit{
						100: {Number: 100, VlanID: 4094, InnerVlanID: 200},
					},
				},
				outerName: {Name: outerName},
			},
		},
	}
	if err := validateInterfaceNameCollisionStrict(cfgOuterColl); err == nil || !strings.Contains(err.Error(), "outer carrier") {
		t.Fatalf("authored vs QinQ outer carrier collision err = %v, want outer carrier error", err)
	}
}
