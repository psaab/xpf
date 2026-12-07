package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #19425: CLI source-NAT views must scope runtime quarantine verdicts by
// (rule-set, rule) so a quarantined rs-a/r1 never reports healthy sibling
// rs-b/r1 as NOT INSTALLED.

func twoRuleSetsSameRuleCLICfg19425() *config.Config {
	cfg := &config.Config{}
	cfg.Security.NAT.SourcePools = map[string]*config.NATPool{
		"p-bad":  {Name: "p-bad", Addresses: []string{"172.16.80.8/32"}},
		"p-good": {Name: "p-good", Addresses: []string{"198.51.100.7/32"}},
	}
	cfg.Security.NAT.Source = []*config.NATRuleSet{
		{
			Name: "rs-a", FromZone: "trust", ToZone: "untrust",
			Rules: []*config.NATRule{{
				Name: "r1",
				Then: config.NATThen{Type: config.NATSource, PoolName: "p-bad"},
			}},
		},
		{
			Name: "rs-b", FromZone: "dmz", ToZone: "untrust",
			Rules: []*config.NATRule{{
				Name: "r1",
				Then: config.NATThen{Type: config.NATSource, PoolName: "p-good"},
			}},
		},
	}
	return cfg
}

func TestCLINATRuntimeQuarantineRuleSetIsolation19425(t *testing.T) {
	cfg := twoRuleSetsSameRuleCLICfg19425()
	c := &CLI{dp: &natVerdictsCLIDP{Manager: dataplane.New(), verdicts: dpuserspace.AppliedNATSnapshotVerdicts{
		Available: true,
		SourceNATRuleVerdicts: map[dpuserspace.SourceNATRuleKey]string{
			{RuleSet: "rs-a", Rule: "r1"}: "iface_snat_egress_overlap",
		},
		SourceNATPools: map[string]string{"p-bad": "iface_snat_egress_overlap"},
		NAT64Rules:     map[string]string{},
	}}}

	// rule-set view: rs-a is quarantined, rs-b is armed.
	outA := captureStdout(t, func() {
		if err := c.showNATSourceRuleSet(cfg, "rs-a"); err != nil {
			t.Fatalf("showNATSourceRuleSet(rs-a): %v", err)
		}
	})
	if !strings.Contains(outA, "NOT INSTALLED") {
		t.Errorf("rs-a/r1 missing NOT INSTALLED:\n%s", outA)
	}
	outB := captureStdout(t, func() {
		if err := c.showNATSourceRuleSet(cfg, "rs-b"); err != nil {
			t.Fatalf("showNATSourceRuleSet(rs-b): %v", err)
		}
	})
	if strings.Contains(outB, "NOT INSTALLED") {
		t.Errorf("healthy sibling rs-b/r1 falsely annotated NOT INSTALLED:\n%s", outB)
	}

	// rule all, default view, and rule detail must annotate rs-a/r1 ONLY.
	for _, tc := range []struct {
		name  string
		split string
		call  func() error
	}{
		{"ruleAll", "Rule-set: rs-b", func() error { return c.showNATSourceRuleAll(cfg, "") }},
		{"default", "Source NAT rule-set: rs-b", func() error { return c.showNATSource(cfg, nil) }},
		{"ruleDetail", "Rule-set: rs-b", func() error { return c.showNATSourceRuleDetail(cfg) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := captureStdout(t, func() {
				if err := tc.call(); err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
			})
			parts := strings.Split(out, tc.split)
			if len(parts) != 2 {
				t.Fatalf("%s: expected split marker %q:\n%s", tc.name, tc.split, out)
			}
			if !strings.Contains(parts[0], "NOT INSTALLED") {
				t.Errorf("%s: quarantined rs-a/r1 missing NOT INSTALLED:\n%s", tc.name, parts[0])
			}
			if strings.Contains(parts[1], "NOT INSTALLED") {
				t.Errorf("%s: healthy sibling rs-b/r1 falsely annotated NOT INSTALLED:\n%s", tc.name, parts[1])
			}
		})
	}
}
