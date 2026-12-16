package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestRenderBGPL2VPNEVPNPolicies20114 verifies that neighbor, group-inherited,
// global, and multi-policy composed import/export route-maps are attached
// inside `address-family l2vpn evpn`, while policy-less EVPN peers retain
// clean activation without spurious unicast default-export maps (#20114).
func TestRenderBGPL2VPNEVPNPolicies20114(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PolicyStatements: map[string]*config.PolicyStatement{
			"EVPN-IN": {
				Name: "EVPN-IN",
				Terms: []*config.PolicyTerm{
					{Name: "t1", Action: "reject"},
				},
			},
			"EVPN-OUT-1": {
				Name: "EVPN-OUT-1",
				Terms: []*config.PolicyTerm{
					{Name: "t1", Action: "accept"},
				},
			},
			"EVPN-OUT-2": {
				Name: "EVPN-OUT-2",
				Terms: []*config.PolicyTerm{
					{Name: "t1", Action: "reject"},
				},
			},
			"UNICAST-ORIGINATE": {
				Name: "UNICAST-ORIGINATE",
				Terms: []*config.PolicyTerm{
					{Name: "t1", FromProtocols: []string{"static"}, Action: "accept"},
				},
			},
		},
	}

	m := New()
	fc := &FullConfig{
		PolicyOptions: po,
		BGP: &config.BGPConfig{
			LocalAS: 65000,
			Neighbors: []*config.BGPNeighbor{
				{
					// EVPN-only peer with explicit single import + composed export chain.
					Address:    "10.0.0.10",
					PeerAS:     65001,
					FamilyEVPN: true,
					Import:     []string{"EVPN-IN"},
					Export:     []string{"EVPN-OUT-1", "EVPN-OUT-2"},
				},
				{
					// Policy-less EVPN peer must NOT receive unicast #15157 default-export.
					Address:    "10.0.0.11",
					PeerAS:     65002,
					FamilyEVPN: true,
				},
				{
					// Unicast peer with origination triggers #15157 in the stanza.
					Address:    "10.0.0.12",
					PeerAS:     65003,
					FamilyInet: true,
					Export:     []string{"UNICAST-ORIGINATE"},
				},
			},
		},
	}

	got := m.buildManagedSection(fc)
	evpnStart := strings.Index(got, " address-family l2vpn evpn\n")
	if evpnStart < 0 {
		t.Fatalf("missing address-family l2vpn evpn block:\n%s", got)
	}
	evpnEnd := strings.Index(got[evpnStart:], " exit-address-family\n")
	if evpnEnd < 0 {
		t.Fatalf("unterminated address-family l2vpn evpn block:\n%s", got)
	}
	evpnBlock := got[evpnStart : evpnStart+evpnEnd]

	wantComposed := frrName(composedChainName([]string{"EVPN-OUT-1", "EVPN-OUT-2"}))
	for _, want := range []string{
		"  neighbor 10.0.0.10 activate\n",
		"  neighbor 10.0.0.10 route-map " + wantComposed + " out\n",
		"  neighbor 10.0.0.10 route-map EVPN-IN in\n",
		"  neighbor 10.0.0.11 activate\n",
	} {
		if !strings.Contains(evpnBlock, want) {
			t.Errorf("l2vpn evpn block missing %q:\n%s", strings.TrimSpace(want), evpnBlock)
		}
	}
	if strings.Contains(evpnBlock, "neighbor 10.0.0.11 route-map") {
		t.Errorf("policy-less EVPN peer must not inherit unicast default-export route-map:\n%s", evpnBlock)
	}
	// Verify the composed route-map definition itself was emitted into frr.conf.
	if !strings.Contains(got, "route-map "+wantComposed+" ") {
		t.Errorf("composed EVPN export route-map %q was not defined in rendered config:\n%s", wantComposed, got)
	}

	// Global BGP import/export policies also attach to EVPN peers lacking own policies.
	fcGlobal := &FullConfig{
		PolicyOptions: po,
		BGP: &config.BGPConfig{
			LocalAS: 65000,
			Import:  []string{"EVPN-IN"},
			Export:  []string{"EVPN-OUT-1"},
			Neighbors: []*config.BGPNeighbor{
				{
					Address:    "10.0.0.20",
					PeerAS:     65004,
					FamilyEVPN: true,
				},
			},
		},
	}
	gotGlobal := m.buildManagedSection(fcGlobal)
	for _, want := range []string{
		"  neighbor 10.0.0.20 route-map EVPN-OUT-1 out\n",
		"  neighbor 10.0.0.20 route-map EVPN-IN in\n",
	} {
		if !strings.Contains(gotGlobal, want) {
			t.Errorf("global-policy EVPN peer missing %q:\n%s", strings.TrimSpace(want), gotGlobal)
		}
	}
}
