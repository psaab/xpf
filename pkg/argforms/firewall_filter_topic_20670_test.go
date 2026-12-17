package argforms

import (
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
)

func TestFirewallFilterFormsReversibleColonNames20670(t *testing.T) {
	cases := []struct {
		name      string
		prefix    string
		effective bool
		topic     string
		wantForm0 string
		wantOK    bool
	}{
		{
			name:      "raw_branch_east_unqualified",
			prefix:    "firewall-filter:",
			topic:     cmdtree.FirewallFilterTopic("firewall-filter:", "branch:east", ""),
			wantForm0: "show firewall filter branch:east",
			wantOK:    true,
		},
		{
			name:      "raw_branch_east_inet",
			prefix:    "firewall-filter:",
			topic:     cmdtree.FirewallFilterTopic("firewall-filter:", "branch:east", "inet"),
			wantForm0: "show firewall filter branch:east family inet",
			wantOK:    true,
		},
		{
			name:      "raw_branch_inet_unqualified",
			prefix:    "firewall-filter:",
			topic:     cmdtree.FirewallFilterTopic("firewall-filter:", "branch:inet", ""),
			wantForm0: "show firewall filter branch:inet",
			wantOK:    true,
		},
		{
			name:      "raw_branch_inet_with_inet6",
			prefix:    "firewall-filter:",
			topic:     cmdtree.FirewallFilterTopic("firewall-filter:", "branch:inet", "inet6"),
			wantForm0: "show firewall filter branch:inet family inet6",
			wantOK:    true,
		},
		{
			name:      "raw_branch_with_inet_control",
			prefix:    "firewall-filter:",
			topic:     cmdtree.FirewallFilterTopic("firewall-filter:", "branch", "inet"),
			wantForm0: "show firewall filter branch family inet",
			wantOK:    true,
		},
		{
			name:      "raw_bridge_control",
			prefix:    "firewall-filter:",
			topic:     cmdtree.FirewallFilterTopic("firewall-filter:", "l2-edge", "bridge"),
			wantForm0: "show firewall filter l2-edge family bridge",
			wantOK:    true,
		},
		{
			name:      "effective_branch_east_unqualified",
			prefix:    "firewall-effective-filter:",
			effective: true,
			topic:     cmdtree.FirewallFilterTopic("firewall-effective-filter:", "branch:east", ""),
			wantForm0: "show firewall filter branch:east effective",
			wantOK:    true,
		},
		{
			name:      "effective_branch_inet_with_inet",
			prefix:    "firewall-effective-filter:",
			effective: true,
			topic:     cmdtree.FirewallFilterTopic("firewall-effective-filter:", "branch:inet", "inet"),
			wantForm0: "show firewall filter branch:inet effective family inet",
			wantOK:    true,
		},
		{
			name:   "raw_invalid_family_rejected",
			prefix: "firewall-filter:",
			topic:  cmdtree.FirewallFilterTopic("firewall-filter:", "branch:east", "bogus"),
			wantOK: false,
		},
		{
			name:      "effective_bridge_family_rejected",
			prefix:    "firewall-effective-filter:",
			effective: true,
			topic:     cmdtree.FirewallFilterTopic("firewall-effective-filter:", "l2-edge", "bridge"),
			wantOK:    false,
		},
		{
			name:   "smuggle_percent20_rejected",
			prefix: "firewall-filter:",
			topic:  "firewall-filter:pub%20family%20inet",
			wantOK: false,
		},
		{
			name:   "smuggle_literal_space_rejected",
			prefix: "firewall-filter:",
			topic:  "firewall-filter:pub family inet",
			wantOK: false,
		},
		{
			name:   "smuggle_pipe_rejected",
			prefix: "firewall-filter:",
			topic:  "firewall-filter:pub|match",
			wantOK: false,
		},
		{
			name:   "malformed_invalid_escape_rejected",
			prefix: "firewall-filter:",
			topic:  "firewall-filter:raw%zz",
			wantOK: false,
		},
		{
			name:   "malformed_trailing_colon_rejected",
			prefix: "firewall-filter:",
			topic:  "firewall-filter:f1:",
			wantOK: false,
		},
		{
			name:   "malformed_leading_colon_rejected",
			prefix: "firewall-filter:",
			topic:  "firewall-filter::inet",
			wantOK: false,
		},
		{
			name:   "malformed_extra_colon_rejected",
			prefix: "firewall-filter:",
			topic:  "firewall-filter:a:b:inet",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			forms, ok := FirewallFilterForms(tc.topic, tc.prefix, "show firewall filter", tc.effective)
			if ok != tc.wantOK {
				t.Fatalf("FirewallFilterForms(%q) ok=%v (forms=%v), want ok=%v", tc.topic, ok, forms, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			if len(forms) == 0 || forms[0] != tc.wantForm0 {
				t.Fatalf("FirewallFilterForms(%q) = %v, want forms[0]=%q", tc.topic, forms, tc.wantForm0)
			}
		})
	}
}
