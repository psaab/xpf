package cluster

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestAnnounceTargetsIncludesIRBGatewayOverRethBridgeMembers20005 pins #20005:
// an IRB gateway whose bridge domain includes RETH members (via explicit
// bridge-domains members, physical RETH members, or family-bridge VLAN
// membership) MUST be announced via GARP (IPv4) and unsolicited NA (IPv6) on
// the bridge device ("br-<bd>") when the owning RG activates — in both direct
// mode (AnnounceTargets) and legacy VRRP mode (NonVIPAnnounceTargets).
//
// Fail-on-revert: omitting BridgeIRBGatewaysForRG from AnnounceTargets and
// NonVIPAnnounceTargets leaves the IRB gateway completely unannounced on
// failover and fails both target-selection and SendAnnounceTargets assertions.
func TestAnnounceTargetsIncludesIRBGatewayOverRethBridgeMembers20005(t *testing.T) {
	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				RedundancyGroups: []*config.RedundancyGroup{
					{ID: 1, GratuitousARPCount: 5},
					{ID: 2, GratuitousARPCount: 4},
				},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					VlanTagging:     true,
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 100, FamilyBridge: true},
						200: {Number: 200, VlanID: 200, FamilyBridge: true, BridgeVLANMembers: []int{200}},
					},
				},
				"ge-0/0/1": {
					Name:            "ge-0/0/1",
					RedundantParent: "reth0",
				},
				"ge-0/0/5": {
					Name: "ge-0/0/5",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyBridge: true},
					},
				},
				"irb": {
					Name: "irb",
					Units: map[int]*config.InterfaceUnit{
						10: {
							Number:    10,
							Addresses: []string{"192.168.10.1/24", "2001:db8:10::1/64"},
						},
						20: {
							Number:    20,
							Addresses: []string{"192.168.20.1/24"},
						},
						30: {
							Number:    30,
							Addresses: []string{"192.168.30.1/24"},
						},
						40: {
							Number:    40,
							Disable:   true,
							Addresses: []string{"192.168.40.1/24"},
						},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				// Explicit RETH unit member -> RG 1
				Name:             "bd10",
				VlanIDs:          []int{100},
				Members:          []string{"reth0.100"},
				RoutingInterface: "irb.10",
			},
			{
				// Implicit family-bridge VLAN member on reth0 -> RG 1
				Name:             "bd20",
				VlanIDs:          []int{200},
				RoutingInterface: "irb.20",
			},
			{
				// Non-HA bridge (plain interface only) -> NOT announced for RG 1
				Name:             "bd30",
				Members:          []string{"ge-0/0/5.0"},
				RoutingInterface: "irb.30",
			},
			{
				// Disabled IRB unit -> NOT announced
				Name:             "bd40",
				Members:          []string{"reth0.100"},
				RoutingInterface: "irb.40",
			},
		},
	}

	// Direct-mode full targets for RG 1 must include br-bd10 (v4+v6) and br-bd20 (v4),
	// with RG 1's configured burst (5), and exclude non-HA br-bd30 and disabled br-bd40.
	gotFull := AnnounceTargets(cfg, 1, nil)
	gotNonVIP := NonVIPAnnounceTargets(cfg, 1)

	want := []struct {
		iface string
		ip    string
		burst int
	}{
		{"br-bd10", "192.168.10.1", 5},
		{"br-bd10", "2001:db8:10::1", 5},
		{"br-bd20", "192.168.20.1", 5},
	}
	for label, targets := range map[string][]AnnounceTarget{
		"AnnounceTargets":       gotFull,
		"NonVIPAnnounceTargets": gotNonVIP,
	} {
		if len(targets) != len(want) {
			t.Fatalf("%s(RG1) len = %d (%+v), want %d", label, len(targets), targets, len(want))
		}
		for i, w := range want {
			if targets[i].Iface != w.iface || targets[i].IP.String() != w.ip || targets[i].Burst != w.burst {
				t.Errorf("%s[%d] = (%s, %s, burst=%d), want (%s, %s, burst=%d)",
					label, i, targets[i].Iface, targets[i].IP, targets[i].Burst, w.iface, w.ip, w.burst)
			}
		}
	}

	// RG 2 owns no members in any bridge domain -> zero targets.
	if gotRG2 := AnnounceTargets(cfg, 2, nil); len(gotRG2) != 0 {
		t.Fatalf("AnnounceTargets(RG2) = %+v, want empty", gotRG2)
	}

	// End-to-end SendAnnounceTargets emits GARP for v4 and unsolicited NA for v6.
	type sentFrame struct {
		kind  string
		iface string
		ip    string
		burst int
	}
	var sent []sentFrame
	sender := AnnounceSender{
		GARP: func(iface string, ip net.IP, count int, _ BurstStillValid) error {
			sent = append(sent, sentFrame{"garp", iface, ip.String(), count})
			return nil
		},
		NA: func(iface string, ip net.IP, count int, _ BurstStillValid) error {
			sent = append(sent, sentFrame{"na", iface, ip.String(), count})
			return nil
		},
	}
	res := SendAnnounceTargets(gotFull, func() bool { return true }, sender)
	if res.Sent != 3 || res.FirstErr != nil {
		t.Fatalf("SendAnnounceTargets = %+v, want Sent=3 FirstErr=nil", res)
	}
	wantSent := []sentFrame{
		{"garp", "br-bd10", "192.168.10.1", 5},
		{"na", "br-bd10", "2001:db8:10::1", 5},
		{"garp", "br-bd20", "192.168.20.1", 5},
	}
	if len(sent) != len(wantSent) {
		t.Fatalf("sent frames = %+v, want %+v", sent, wantSent)
	}
	for i := range wantSent {
		if sent[i] != wantSent[i] {
			t.Errorf("sent[%d] = %+v, want %+v", i, sent[i], wantSent[i])
		}
	}
}
