package grpcapi

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestShowFirewallFilterColonBearingNamesRoundTrip20670(t *testing.T) {
	cfg := &config.Config{
		Firewall: config.FirewallConfig{
			FiltersInet: map[string]*config.FirewallFilter{
				"branch": {
					Name: "branch",
					Terms: []*config.FirewallFilterTerm{
						{Name: "short-branch-term", Action: config.FilterActionAccept},
					},
				},
				"branch:east": {
					Name: "branch:east",
					Terms: []*config.FirewallFilterTerm{
						{Name: "east-v4-term", Action: config.FilterActionDiscard},
					},
				},
				"branch:inet": {
					Name: "branch:inet",
					Terms: []*config.FirewallFilterTerm{
						{Name: "colon-inet-v4-term", Action: config.FilterActionAccept},
					},
				},
			},
			FiltersInet6: map[string]*config.FirewallFilter{
				"branch:east": {
					Name: "branch:east",
					Terms: []*config.FirewallFilterTerm{
						{Name: "east-v6-term", Action: config.FilterActionAccept},
					},
				},
				"branch:inet": {
					Name: "branch:inet",
					Terms: []*config.FirewallFilterTerm{
						{Name: "colon-inet-v6-term", Action: config.FilterActionDiscard},
					},
				},
			},
			FiltersBridge: map[string]*config.FirewallFilter{
				"l2-edge": {
					Name: "l2-edge",
					Terms: []*config.FirewallFilterTerm{
						{Name: "bridge-term", Action: config.FilterActionAccept},
					},
				},
			},
		},
	}

	s := &Server{}

	rawCases := []struct {
		name           string
		filter         string
		family         string
		wantSubstrings []string
		forbid         []string
	}{
		{
			name:   "branch_east_unqualified",
			filter: "branch:east",
			family: "",
			wantSubstrings: []string{
				"Filter: branch:east (family inet)",
				"Term: east-v4-term",
			},
			forbid: []string{"invalid family", "Filter not found"},
		},
		{
			name:   "branch_east_inet6",
			filter: "branch:east",
			family: "inet6",
			wantSubstrings: []string{
				"Filter: branch:east (family inet6)",
				"Term: east-v6-term",
			},
			forbid: []string{"east-v4-term", "invalid family", "Filter not found"},
		},
		{
			name:   "branch_inet_unqualified_does_not_alias_branch",
			filter: "branch:inet",
			family: "",
			wantSubstrings: []string{
				"Filter: branch:inet (family inet)",
				"Term: colon-inet-v4-term",
			},
			forbid: []string{"short-branch-term", "invalid family", "Filter not found"},
		},
		{
			name:   "branch_inet_explicit_inet6",
			filter: "branch:inet",
			family: "inet6",
			wantSubstrings: []string{
				"Filter: branch:inet (family inet6)",
				"Term: colon-inet-v6-term",
			},
			forbid: []string{"short-branch-term", "colon-inet-v4-term", "invalid family"},
		},
		{
			name:   "ordinary_branch_inet_control",
			filter: "branch",
			family: "inet",
			wantSubstrings: []string{
				"Filter: branch (family inet)",
				"Term: short-branch-term",
			},
			forbid: []string{"colon-inet-v4-term"},
		},
		{
			name:   "raw_bridge_control",
			filter: "l2-edge",
			family: "bridge",
			wantSubstrings: []string{
				"Filter: l2-edge (family bridge)",
				"Term: bridge-term",
			},
			forbid: []string{"invalid family", "Filter not found"},
		},
	}

	for _, tc := range rawCases {
		t.Run("raw/"+tc.name, func(t *testing.T) {
			topic := cmdtree.FirewallFilterTopic("firewall-filter:", tc.filter, tc.family)
			var buf strings.Builder
			resp, err := s.showFirewallFilter(&pb.ShowTextRequest{Topic: topic}, cfg, &buf)
			if err != nil {
				t.Fatalf("showFirewallFilter(%q): %v", topic, err)
			}
			out := resp.GetOutput()
			for _, want := range tc.wantSubstrings {
				if !strings.Contains(out, want) {
					t.Errorf("showFirewallFilter(%q) missing %q:\n%s", topic, want, out)
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(out, bad) {
					t.Errorf("showFirewallFilter(%q) unexpectedly contained %q:\n%s", topic, bad, out)
				}
			}
		})
	}

	effCases := []struct {
		name           string
		filter         string
		family         string
		wantSubstrings []string
		forbid         []string
	}{
		{
			name:   "branch_east_unqualified",
			filter: "branch:east",
			family: "",
			wantSubstrings: []string{
				"Filter: branch:east (family inet)",
				"Filter: branch:east (family inet6)",
			},
			forbid: []string{"invalid family", "Filter not found", "short-branch-term"},
		},
		{
			name:   "branch_east_inet",
			filter: "branch:east",
			family: "inet",
			wantSubstrings: []string{
				"Filter: branch:east (family inet)",
			},
			forbid: []string{"Filter: branch:east (family inet6)", "invalid family", "Filter not found"},
		},
		{
			name:   "branch_inet_unqualified_does_not_alias_branch",
			filter: "branch:inet",
			family: "",
			wantSubstrings: []string{
				"Filter: branch:inet (family inet)",
				"Filter: branch:inet (family inet6)",
			},
			forbid: []string{"Filter: branch (family inet)", "invalid family", "Filter not found"},
		},
		{
			name:   "branch_inet_explicit_inet6",
			filter: "branch:inet",
			family: "inet6",
			wantSubstrings: []string{
				"Filter: branch:inet (family inet6)",
			},
			forbid: []string{"Filter: branch:inet (family inet)", "Filter: branch (family inet)"},
		},
		{
			name:   "ordinary_branch_inet_control",
			filter: "branch",
			family: "inet",
			wantSubstrings: []string{
				"Filter: branch (family inet)",
			},
			forbid: []string{"Filter: branch:inet"},
		},
	}

	for _, tc := range effCases {
		t.Run("effective/"+tc.name, func(t *testing.T) {
			topic := cmdtree.FirewallFilterTopic("firewall-effective-filter:", tc.filter, tc.family)
			var buf strings.Builder
			resp, err := s.showEffectiveFirewallFilter(&pb.ShowTextRequest{Topic: topic}, cfg, &buf)
			if err != nil {
				t.Fatalf("showEffectiveFirewallFilter(%q): %v", topic, err)
			}
			out := resp.GetOutput()
			for _, want := range tc.wantSubstrings {
				if !strings.Contains(out, want) {
					t.Errorf("showEffectiveFirewallFilter(%q) missing %q:\n%s", topic, want, out)
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(out, bad) {
					t.Errorf("showEffectiveFirewallFilter(%q) unexpectedly contained %q:\n%s", topic, bad, out)
				}
			}
		})
	}

	// Authz parity: denying `show firewall filter branch:inet` blocks the
	// encoded branch:inet topic without blocking shorter `branch` family inet.
	authCfg := cfg16067(t, `^show firewall filter branch:inet( |$)`, "")
	if err := gateDecide7172(t, authCfg, "ShowText", &pb.ShowTextRequest{
		Topic: cmdtree.FirewallFilterTopic("firewall-filter:", "branch:inet", ""),
	}); err == nil {
		t.Fatal("expected deny regex for branch:inet to block encoded branch:inet topic")
	}
	if err := gateDecide7172(t, authCfg, "ShowText", &pb.ShowTextRequest{
		Topic: cmdtree.FirewallFilterTopic("firewall-filter:", "branch", "inet"),
	}); err != nil {
		t.Fatalf("deny regex for branch:inet unexpectedly blocked branch family inet: %v", err)
	}

	// Malformed and whitespace-smuggling topics MUST fail closed in both handlers
	// (codes.InvalidArgument) and in authz.
	malformedRaw := []string{
		"firewall-filter:",
		"firewall-filter::inet",
		"firewall-filter:f1:",
		"firewall-filter:a:b:inet",
		"firewall-filter:raw%zz",
		"firewall-filter:pub%20family%20inet",
		"firewall-filter:pub family inet",
	}
	for _, bad := range malformedRaw {
		t.Run("reject_raw/"+bad, func(t *testing.T) {
			var buf strings.Builder
			if resp, err := s.showFirewallFilter(&pb.ShowTextRequest{Topic: bad}, cfg, &buf); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("showFirewallFilter(%q) = (%v, %v), want codes.InvalidArgument", bad, resp, err)
			}
			allowPubCfg := cfg16067(t, "", `^show firewall filter pub family inet$`)
			if err := gateDecide7172(t, allowPubCfg, "ShowText", &pb.ShowTextRequest{Topic: bad}); err == nil {
				t.Fatalf("authz gate unexpectedly admitted malformed/smuggled topic %q", bad)
			}
		})
	}
	malformedEff := []string{
		"firewall-effective-filter:",
		"firewall-effective-filter::inet",
		"firewall-effective-filter:f1:",
		"firewall-effective-filter:a:b:inet",
		"firewall-effective-filter:raw%zz",
		"firewall-effective-filter:pub%20family%20inet",
	}
	for _, bad := range malformedEff {
		t.Run("reject_effective/"+bad, func(t *testing.T) {
			var buf strings.Builder
			if resp, err := s.showEffectiveFirewallFilter(&pb.ShowTextRequest{Topic: bad}, cfg, &buf); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("showEffectiveFirewallFilter(%q) = (%v, %v), want codes.InvalidArgument", bad, resp, err)
			}
		})
	}
}
