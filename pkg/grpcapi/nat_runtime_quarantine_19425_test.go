package grpcapi

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19425: gRPC NAT endpoints (GetNATRuleStats, GetNATSource, ShowText
// source-rule detail) must qualify runtime quarantine verdicts by (rule-set,
// rule) so quarantining rs-a/r1 never reports healthy sibling rs-b/r1 as
// not_installed.

func twoRuleSetsSameRuleGRPCCfg19425() string {
	return `security {
	nat {
		source {
			pool p-bad {
				address 172.16.80.8/32;
				port { range low 1024 high 2023; }
			}
			pool p-good {
				address 198.51.100.7/32;
				port { range low 1024 high 2023; }
			}
			rule-set rs-a {
				from zone trust;
				to zone untrust;
				rule r1 {
					match { source-address 10.0.0.0/8; }
					then { source-nat { pool p-bad; } }
				}
			}
			rule-set rs-b {
				from zone dmz;
				to zone untrust;
				rule r1 {
					match { source-address 10.1.0.0/16; }
					then { source-nat { pool p-good; } }
				}
			}
		}
	}
}
`
}

func TestGRPCNATRuntimeQuarantineRuleSetIsolation19425(t *testing.T) {
	srv := natStructuredServer(t, twoRuleSetsSameRuleGRPCCfg19425())
	srv.dp = &natVerdictsGRPCDP{Manager: dataplane.New(), verdicts: dpuserspace.AppliedNATSnapshotVerdicts{
		Available: true,
		SourceNATRuleVerdicts: map[dpuserspace.SourceNATRuleKey]string{
			{RuleSet: "rs-a", Rule: "r1"}: "iface_snat_egress_overlap",
		},
		SourceNATPools: map[string]string{"p-bad": "iface_snat_egress_overlap"},
		NAT64Rules:     map[string]string{},
	}}

	stats, err := srv.GetNATRuleStats(context.Background(), &pb.GetNATRuleStatsRequest{})
	if err != nil {
		t.Fatalf("GetNATRuleStats: %v", err)
	}
	if len(stats.GetRules()) != 2 {
		t.Fatalf("GetNATRuleStats returned %d rules, want 2", len(stats.GetRules()))
	}
	if !stats.GetRules()[0].GetNotInstalled() {
		t.Errorf("GetNATRuleStats: rs-a/r1 reports not_installed=false")
	}
	if stats.GetRules()[1].GetNotInstalled() {
		t.Errorf("GetNATRuleStats: healthy sibling rs-b/r1 falsely marked not_installed (%q)",
			stats.GetRules()[1].GetNotInstalledReason())
	}

	src, err := srv.GetNATSource(context.Background(), &pb.GetNATSourceRequest{})
	if err != nil {
		t.Fatalf("GetNATSource: %v", err)
	}
	if len(src.GetRules()) != 2 {
		t.Fatalf("GetNATSource returned %d rules, want 2", len(src.GetRules()))
	}
	if !src.GetRules()[0].GetNotInstalled() {
		t.Errorf("GetNATSource: rs-a/r1 reports not_installed=false")
	}
	if src.GetRules()[1].GetNotInstalled() {
		t.Errorf("GetNATSource: healthy sibling rs-b/r1 falsely marked not_installed (%q)",
			src.GetRules()[1].GetNotInstalledReason())
	}

	var buf strings.Builder
	if err := srv.showNATSourceRuleDetail(context.Background(), srv.store.ActiveConfig(), &buf); err != nil {
		t.Fatalf("showNATSourceRuleDetail: %v", err)
	}
	parts := strings.Split(buf.String(), "Rule-set: rs-b")
	if len(parts) != 2 {
		t.Fatalf("showNATSourceRuleDetail missing both rule-sets:\n%s", buf.String())
	}
	if !strings.Contains(parts[0], "NOT INSTALLED") {
		t.Errorf("showNATSourceRuleDetail: rs-a/r1 missing NOT INSTALLED:\n%s", parts[0])
	}
	if strings.Contains(parts[1], "NOT INSTALLED") {
		t.Errorf("showNATSourceRuleDetail: healthy sibling rs-b/r1 falsely annotated NOT INSTALLED:\n%s", parts[1])
	}
}
