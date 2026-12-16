package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestBGPGlobalBareTokenExportPreservedWithSiblingOrigination_20202 verifies
// that a peer inheriting global bare-token redistribution (`export static`)
// keeps advertising both BGP and static routes when another peer adds an
// originating export policy (e.g. OSPF), while still denying unrelated
// peer-originated routes, and that no-origination rendering is unchanged.
func TestBGPGlobalBareTokenExportPreservedWithSiblingOrigination_20202(t *testing.T) {
	m := New()

	po := &config.PolicyOptionsConfig{
		PolicyStatements: map[string]*config.PolicyStatement{
			"ORIG-OSPF": {
				Name: "ORIG-OSPF",
				Terms: []*config.PolicyTerm{
					{
						Name:          "t1",
						FromProtocols: []string{"ospf"},
						Action:        "accept",
					},
				},
			},
		},
	}

	t.Run("inheriting_peer_keeps_static_and_bgp_blocks_sibling_ospf", func(t *testing.T) {
		fc := &FullConfig{
			BGP: &config.BGPConfig{
				LocalAS:  65001,
				RouterID: "10.0.0.1",
				Export:   []string{"static"},
				Neighbors: []*config.BGPNeighbor{
					// N1 inherits global `export static`.
					{Address: "10.0.1.2", PeerAS: 65002, FamilyInet: true},
					// N2 adds an unrelated originating policy for OSPF.
					{Address: "10.0.2.2", PeerAS: 65003, FamilyInet: true, Export: []string{"ORIG-OSPF"}},
				},
			},
			PolicyOptions: po,
		}
		got := m.buildManagedSection(fc)

		wantMap := "xpf-default-export-static" + ReservedChainSuffix
		if !strings.Contains(got, "  neighbor 10.0.1.2 route-map "+wantMap+" out\n") {
			t.Fatalf("N1 missing bare-token default-export route-map %q:\n%s", wantMap, got)
		}
		if strings.Contains(got, "  neighbor 10.0.1.2 route-map "+bgpDefaultExportName15157+" out\n") {
			t.Fatalf("N1 wrongly attached BGP-only default-export map (withdrawing static routes):\n%s", got)
		}
		wantDef := "route-map " + wantMap + " permit 10\n" +
			" match source-protocol bgp\n" +
			"exit\n" +
			"route-map " + wantMap + " permit 20\n" +
			" match source-protocol static\n" +
			"exit\n" +
			"route-map " + wantMap + " deny 30\n" +
			"exit\n"
		if !strings.Contains(got, wantDef) {
			t.Fatalf("expected bare-token default-export definition:\n%s\ngot:\n%s", wantDef, got)
		}
		if strings.Contains(got, "match source-protocol ospf\n") {
			// Ensure OSPF is only permitted in ORIG-OSPF, not in wantMap.
			if idx := strings.Index(got, "route-map "+wantMap+" "); idx >= 0 {
				block := got[idx:]
				if end := strings.Index(block, "!\n"); end >= 0 {
					block = block[:end]
				}
				if strings.Contains(block, "ospf") {
					t.Fatalf("bare-token default-export map leaked sibling ospf origination:\n%s", block)
				}
			}
		}
	})

	t.Run("no_origination_control_renders_no_default_export_map", func(t *testing.T) {
		fc := &FullConfig{
			BGP: &config.BGPConfig{
				LocalAS:  65001,
				RouterID: "10.0.0.1",
				Export:   []string{"static"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "10.0.1.2", PeerAS: 65002, FamilyInet: true},
				},
			},
			PolicyOptions: po,
		}
		got := m.buildManagedSection(fc)
		if strings.Contains(got, "xpf-default-export") {
			t.Fatalf("no-origination fixture must not emit any xpf-default-export map:\n%s", got)
		}
		if !strings.Contains(got, "  redistribute static\n") {
			t.Fatalf("expected global redistribute static:\n%s", got)
		}
	})

	t.Run("multiple_bare_tokens_and_separate_empty_vrf", func(t *testing.T) {
		fc := &FullConfig{
			BGP: &config.BGPConfig{
				LocalAS:  65001,
				RouterID: "10.0.0.1",
				Export:   []string{"static", "direct"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "10.0.1.2", PeerAS: 65002, FamilyInet: true},
					{Address: "10.0.2.2", PeerAS: 65003, FamilyInet: true, Export: []string{"ORIG-OSPF"}},
				},
			},
			Instances: []InstanceConfig{
				{
					Name:    "vrf-plain",
					VRFName: "vrf-vrf-plain",
					BGP: &config.BGPConfig{
						LocalAS:  65010,
						RouterID: "10.10.0.1",
						Neighbors: []*config.BGPNeighbor{
							{Address: "10.10.1.2", PeerAS: 65011, FamilyInet: true},
							{Address: "10.10.2.2", PeerAS: 65012, FamilyInet: true, Export: []string{"ORIG-OSPF"}},
						},
					},
				},
			},
			PolicyOptions: po,
		}
		got := m.buildManagedSection(fc)
		wantBare := "xpf-default-export-connected-static" + ReservedChainSuffix
		if !strings.Contains(got, "  neighbor 10.0.1.2 route-map "+wantBare+" out\n") {
			t.Fatalf("default instance N1 missing %q:\n%s", wantBare, got)
		}
		if !strings.Contains(got, "  neighbor 10.10.1.2 route-map "+bgpDefaultExportName15157+" out\n") {
			t.Fatalf("vrf-plain empty-export peer lost plain BGP-only default-export map:\n%s", got)
		}
	})

	t.Run("collision_belt_refuses_operator_policy_forging_bare_default_map", func(t *testing.T) {
		forged := "xpf-default-export-static" + ReservedChainSuffix
		fc := &FullConfig{
			BGP: &config.BGPConfig{
				LocalAS:  65001,
				RouterID: "10.0.0.1",
				Export:   []string{"static"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "10.0.1.2", PeerAS: 65002, FamilyInet: true},
					{Address: "10.0.2.2", PeerAS: 65003, FamilyInet: true, Export: []string{"ORIG-OSPF"}},
				},
			},
			PolicyOptions: &config.PolicyOptionsConfig{
				PolicyStatements: map[string]*config.PolicyStatement{
					"ORIG-OSPF": po.PolicyStatements["ORIG-OSPF"],
					forged:      {Name: forged, Terms: []*config.PolicyTerm{{Name: "t1", Action: "accept"}}},
				},
			},
		}
		if err := bgpDefaultExportCollision15157(fc); err == nil || !strings.Contains(err.Error(), forged) {
			t.Fatalf("expected collision refusal for %q, got %v", forged, err)
		}
	})
}
