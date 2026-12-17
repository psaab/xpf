package main

import (
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
)

func TestRemoteShowFirewallColonFilterNamesEncodeReversibly20670(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		wantTopic  string
		wantPrefix string
		wantFilter string
		wantFamily string
	}{
		{
			name:       "raw_branch_east",
			args:       []string{"firewall", "filter", "branch:east"},
			wantTopic:  "firewall-filter:branch%3Aeast",
			wantPrefix: "firewall-filter:",
			wantFilter: "branch:east",
			wantFamily: "",
		},
		{
			name:       "raw_branch_east_inet",
			args:       []string{"firewall", "filter", "branch:east", "family", "inet"},
			wantTopic:  "firewall-filter:branch%3Aeast:inet",
			wantPrefix: "firewall-filter:",
			wantFilter: "branch:east",
			wantFamily: "inet",
		},
		{
			name:       "raw_branch_inet_unqualified",
			args:       []string{"firewall", "filter", "branch:inet"},
			wantTopic:  "firewall-filter:branch%3Ainet",
			wantPrefix: "firewall-filter:",
			wantFilter: "branch:inet",
			wantFamily: "",
		},
		{
			name:       "raw_branch_inet_with_family_inet6",
			args:       []string{"firewall", "filter", "branch:inet", "family", "inet6"},
			wantTopic:  "firewall-filter:branch%3Ainet:inet6",
			wantPrefix: "firewall-filter:",
			wantFilter: "branch:inet",
			wantFamily: "inet6",
		},
		{
			name:       "raw_ordinary_inet_control",
			args:       []string{"firewall", "filter", "branch", "family", "inet"},
			wantTopic:  "firewall-filter:branch:inet",
			wantPrefix: "firewall-filter:",
			wantFilter: "branch",
			wantFamily: "inet",
		},
		{
			name:       "raw_bridge_control",
			args:       []string{"firewall", "filter", "l2-edge", "family", "bridge"},
			wantTopic:  "firewall-filter:l2-edge:bridge",
			wantPrefix: "firewall-filter:",
			wantFilter: "l2-edge",
			wantFamily: "bridge",
		},
		{
			name:       "effective_branch_east",
			args:       []string{"firewall", "filter", "branch:east", "effective"},
			wantTopic:  "firewall-effective-filter:branch%3Aeast",
			wantPrefix: "firewall-effective-filter:",
			wantFilter: "branch:east",
			wantFamily: "",
		},
		{
			name:       "effective_branch_inet_with_family_inet",
			args:       []string{"firewall", "filter", "branch:inet", "effective", "family", "inet"},
			wantTopic:  "firewall-effective-filter:branch%3Ainet:inet",
			wantPrefix: "firewall-effective-filter:",
			wantFilter: "branch:inet",
			wantFamily: "inet",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeBpfrxClient{}
			c := &ctl{client: fake}
			_ = captureStdout(t, func() {
				if err := c.handleShow(tc.args); err != nil {
					t.Fatalf("handleShow(%v): %v", tc.args, err)
				}
			})
			if fake.showTextCalls != 1 {
				t.Fatalf("showTextCalls = %d, want 1", fake.showTextCalls)
			}
			if fake.showTextTopic != tc.wantTopic {
				t.Fatalf("handleShow(%v) topic = %q, want %q", tc.args, fake.showTextTopic, tc.wantTopic)
			}
			gotName, gotFamily, ok := cmdtree.ParseFirewallFilterTopic(fake.showTextTopic, tc.wantPrefix)
			if !ok || gotName != tc.wantFilter || gotFamily != tc.wantFamily {
				t.Fatalf("ParseFirewallFilterTopic(%q) = (%q, %q, %v), want (%q, %q, true)",
					fake.showTextTopic, gotName, gotFamily, ok, tc.wantFilter, tc.wantFamily)
			}
		})
	}
}
