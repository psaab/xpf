package api

import (
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #19425: REST NAT handlers must qualify runtime quarantine verdicts by
// (rule-set, rule) so quarantining rs-a/r1 never reports healthy sibling
// rs-b/r1 as not_installed.

func twoRuleSetsSameRuleAPICfg19425() string {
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

func TestRESTNATRuntimeQuarantineRuleSetIsolation19425(t *testing.T) {
	srv := natRESTServer(t, twoRuleSetsSameRuleAPICfg19425())
	srv.dp = &natVerdictsAPIDP{Manager: dataplane.New(), verdicts: dpuserspace.AppliedNATSnapshotVerdicts{
		Available: true,
		SourceNATRuleVerdicts: map[dpuserspace.SourceNATRuleKey]string{
			{RuleSet: "rs-a", Rule: "r1"}: "iface_snat_egress_overlap",
		},
		SourceNATPools: map[string]string{"p-bad": "iface_snat_egress_overlap"},
		NAT64Rules:     map[string]string{},
	}}

	rules := decodeNATObjects(t, srv.natRuleStatsHandler, "/api/v1/security/nat/rules")
	if len(rules) != 2 {
		t.Fatalf("natRuleStatsHandler returned %d rules, want 2", len(rules))
	}
	if !rules[0].NotInstalled {
		t.Errorf("natRuleStatsHandler: rs-a/r1 not marked not_installed: %+v", rules[0])
	}
	if rules[1].NotInstalled {
		t.Errorf("natRuleStatsHandler: healthy sibling rs-b/r1 falsely marked not_installed: %+v", rules[1])
	}

	src := decodeNATObjects(t, srv.natSourceHandler, "/api/v1/security/nat/source")
	if len(src) != 2 {
		t.Fatalf("natSourceHandler returned %d rules, want 2", len(src))
	}
	if !src[0].NotInstalled {
		t.Errorf("natSourceHandler: rs-a/r1 not marked not_installed: %+v", src[0])
	}
	if src[1].NotInstalled {
		t.Errorf("natSourceHandler: healthy sibling rs-b/r1 falsely marked not_installed: %+v", src[1])
	}
}
