package grpcapi

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestShowFirewallRendersBridgeOnlyConfig20284 verifies that gRPC raw firewall
// show views consult firewallshow.HasAnyFilters and render family bridge
// filters and their L2 match criteria instead of reporting no filters
// configured (#20284).
func TestShowFirewallRendersBridgeOnlyConfig20284(t *testing.T) {
	cfg := &config.Config{
		Firewall: config.FirewallConfig{
			FiltersBridge: map[string]*config.FirewallFilter{
				"l2-edge": {
					Name: "l2-edge",
					Terms: []*config.FirewallFilterTerm{
						{
							Name:         "drop-arp",
							SourceMACs:   []string{"00:11:22:33:44:55"},
							DestMACs:     []string{"ff:ff:ff:ff:ff:ff"},
							EtherTypes:   []string{"0x0806"},
							VlanIDs:      []int{100},
							InnerVlanIDs: []int{200},
							VlanPCPs:     []int{5},
							Count:        "arp-drops",
							Action:       config.FilterActionDiscard,
						},
						{
							Name:   "allow-all",
							Action: config.FilterActionAccept,
						},
					},
				},
			},
		},
	}

	s := &Server{}

	var allBuf strings.Builder
	s.showFirewall(cfg, &allBuf)
	allOut := allBuf.String()
	if strings.Contains(allOut, "No firewall filters configured") {
		t.Fatalf("showFirewall rendered false no-filters notice for bridge-only config:\n%s", allOut)
	}

	wantSubstrings := []string{
		"Filter: l2-edge (family bridge)",
		"Term: drop-arp",
		"from source-mac-address 00:11:22:33:44:55",
		"from destination-mac-address ff:ff:ff:ff:ff:ff",
		"from ether-type 0x0806",
		"from vlan-id 100",
		"from inner-vlan-id 200",
		"from vlan-pcp 5",
		"then count arp-drops",
		"then discard",
		"Term: allow-all",
		"then accept",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(allOut, want) {
			t.Errorf("showFirewall output missing %q:\n%s", want, allOut)
		}
	}

	for _, topic := range []string{"firewall-filter:l2-edge", "firewall-filter:l2-edge:bridge"} {
		var filterBuf strings.Builder
		resp, err := s.showFirewallFilter(&pb.ShowTextRequest{Topic: topic}, cfg, &filterBuf)
		if err != nil {
			t.Fatalf("showFirewallFilter(%q) error = %v", topic, err)
		}
		out := resp.GetOutput()
		if strings.Contains(out, "Filter not found") || strings.Contains(out, "invalid family") {
			t.Fatalf("showFirewallFilter(%q) failed to resolve bridge filter:\n%s", topic, out)
		}
		for _, want := range wantSubstrings {
			if !strings.Contains(out, want) {
				t.Errorf("showFirewallFilter(%q) output missing %q:\n%s", topic, want, out)
			}
		}
	}
}

// TestShowFirewallFilterBridgeCommandAuthz20284 verifies that ShowText
// `firewall-filter:<name>:bridge` reconstructs `show firewall filter <name>
// family bridge` in rpcArgumentForms/authorizeCommand (parity with local
// console), enforces filter-name and family-bridge denies, admits matching
// allow-commands, and does not treat `:bridge` as a family on effective views
// (#20284).
func TestShowFirewallFilterBridgeCommandAuthz20284(t *testing.T) {
	req := &pb.ShowTextRequest{Topic: "firewall-filter:l2-edge:bridge"}
	forms, ok := rpcArgumentForms(nil, pb.BpfrxService_ShowText_FullMethodName, req, "show firewall filter")
	if !ok || len(forms) == 0 || forms[0] != "show firewall filter l2-edge family bridge" {
		t.Fatalf("rpcArgumentForms(%q) = (%v, %v), want forms[0] = %q",
			req.Topic, forms, ok, "show firewall filter l2-edge family bridge")
	}

	// Effective filter views only serve inet/inet6, so `:bridge` must NOT be
	// split as a family there.
	effForms, effOK := rpcArgumentForms(nil, pb.BpfrxService_ShowText_FullMethodName,
		&pb.ShowTextRequest{Topic: "firewall-effective-filter:l2-edge:bridge"},
		"show firewall filter")
	if effOK && len(effForms) > 0 && effForms[0] == "show firewall filter l2-edge effective family bridge" {
		t.Fatalf("effective filter unexpectedly split :bridge family: %v", effForms)
	}

	cells := []struct {
		name       string
		allow      string
		deny       string
		topic      string
		console    string
		wantDenied bool
	}{
		{
			name:       "deny_family_bridge_blocks_bridge_topic",
			deny:       `^show firewall filter .* family bridge$`,
			topic:      "firewall-filter:l2-edge:bridge",
			console:    "show firewall filter l2-edge family bridge",
			wantDenied: true,
		},
		{
			name:       "deny_filter_name_word_boundary_blocks_bridge_topic",
			deny:       `^show firewall filter l2-edge( |$)`,
			topic:      "firewall-filter:l2-edge:bridge",
			console:    "show firewall filter l2-edge family bridge",
			wantDenied: true,
		},
		{
			name:       "deny_anchored_bare_filter_blocks_unqualified_topic",
			deny:       `^show firewall filter l2-edge$`,
			topic:      "firewall-filter:l2-edge",
			console:    "show firewall filter l2-edge",
			wantDenied: true,
		},
		{
			name:       "deny_base_blocks_bridge_topic",
			deny:       `^show firewall$`,
			topic:      "firewall-filter:l2-edge:bridge",
			console:    "show firewall filter l2-edge family bridge",
			wantDenied: true,
		},
		{
			name:       "deny_selector_blocks_bridge_topic",
			deny:       `^show firewall filter$`,
			topic:      "firewall-filter:l2-edge:bridge",
			console:    "show firewall filter l2-edge family bridge",
			wantDenied: true,
		},
		{
			name:       "allow_exact_bridge_command_admits_bridge_topic",
			allow:      `^show firewall filter l2-edge family bridge$`,
			topic:      "firewall-filter:l2-edge:bridge",
			console:    "show firewall filter l2-edge family bridge",
			wantDenied: false,
		},
		{
			name:       "allow_exact_bridge_command_rejects_other_filter",
			allow:      `^show firewall filter l2-edge family bridge$`,
			topic:      "firewall-filter:other:bridge",
			console:    "show firewall filter other family bridge",
			wantDenied: true,
		},
	}

	for _, tc := range cells {
		t.Run(tc.name, func(t *testing.T) {
			if got := consoleVerdict16472(t, tc.allow, tc.deny, tc.console); got != tc.wantDenied {
				t.Fatalf("console verdict for %q (allow=%q deny=%q) = denied %v, want %v",
					tc.console, tc.allow, tc.deny, got, tc.wantDenied)
			}
			cfg := cfg16067(t, tc.deny, tc.allow)
			err := gateDecide7172(t, cfg, "ShowText", &pb.ShowTextRequest{Topic: tc.topic})
			if denied := err != nil; denied != tc.wantDenied {
				t.Errorf("ShowText(%q) under allow=%q deny=%q: denied=%v, want %v (err=%v)",
					tc.topic, tc.allow, tc.deny, denied, tc.wantDenied, err)
			}
		})
	}
}
