package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// loadedUserspaceCLIDP19413 wraps a real LegacyDataPlaneAdapter with IsLoaded()
// == true so CLI show surfaces drive the production NewPolicyCounterReader ->
// ReadAllPolicyCounters path against real PolicyCounterID handles.
type loadedUserspaceCLIDP19413 struct {
	*dpuserspace.LegacyDataPlaneAdapter
}

func (d *loadedUserspaceCLIDP19413) IsLoaded() bool { return true }

// fallbackUserspaceCLIDP19413 exposes ONLY the per-policy ReadPolicyCounters
// fallback (no ReadAllPolicyCounters), exercising policyRuleIDForCounter on the
// real userspace.Manager.
type fallbackUserspaceCLIDP19413 struct {
	*dataplane.Manager
	mgr *dpuserspace.Manager
}

func (d *fallbackUserspaceCLIDP19413) IsLoaded() bool { return true }

func (d *fallbackUserspaceCLIDP19413) ReadPolicyCounters(id uint32) (dataplane.CounterValue, error) {
	return d.mgr.ReadPolicyCounters(id)
}

func buildAbove256CLIFixture(t *testing.T) (*config.Config, *dpuserspace.Manager, *CLI, *CLI) {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
security {
    policy-stats {
        system-wide enable;
    }
    zones {
        security-zone lan;
        security-zone dmz;
        security-zone wan;
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	cfg := store.ActiveConfig()

	first := make([]*config.Policy, 0, 257)
	counters := make([]dpuserspace.PolicyRuleCounterStatus, 0, 257+1+257+1)
	for i := 0; i < 257; i++ {
		name := fmt.Sprintf("rule-%d", i)
		first = append(first, &config.Policy{
			Name:   name,
			Match:  config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}},
			Action: config.PolicyPermit,
		})
		pkts := uint64(i + 1)
		if i == 256 {
			pkts = 256001
		}
		counters = append(counters, dpuserspace.PolicyRuleCounterStatus{
			RuleID:  dpuserspace.StablePolicyRuleID("lan", "wan", name),
			Packets: pkts,
			Bytes:   pkts * 10,
		})
	}
	globals := make([]*config.Policy, 0, 257)
	for i := 0; i < 257; i++ {
		name := fmt.Sprintf("g%d", i)
		globals = append(globals, &config.Policy{
			Name:   name,
			Match:  config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}},
			Action: config.PolicyPermit,
		})
		pkts := uint64(200000 + i + 1)
		if i == 256 {
			pkts = 225601
		}
		counters = append(counters, dpuserspace.PolicyRuleCounterStatus{
			RuleID:  dpuserspace.StablePolicyRuleID("junos-global", "junos-global", name),
			Packets: pkts,
			Bytes:   pkts * 10,
		})
	}
	counters = append(counters,
		dpuserspace.PolicyRuleCounterStatus{
			RuleID:  dpuserspace.StablePolicyRuleID("dmz", "wan", "next-set-rule"),
			Packets: 100001,
			Bytes:   1000010,
		},
		dpuserspace.PolicyRuleCounterStatus{
			RuleID:  dataplane.DefaultPolicyName,
			Packets: 999001,
			Bytes:   9990010,
		},
	)

	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "lan", ToZone: "wan", Policies: first},
		{FromZone: "dmz", ToZone: "wan", Policies: []*config.Policy{{
			Name:   "next-set-rule",
			Match:  config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}},
			Action: config.PolicyPermit,
		}}},
	}
	cfg.Security.GlobalPolicies = globals

	mgr := dpuserspace.New()
	mgr.SeedPolicyCountersStateForTest(cfg, counters)

	bulkCLI := &CLI{
		store: store,
		dp:    &loadedUserspaceCLIDP19413{LegacyDataPlaneAdapter: dpuserspace.NewLegacyDataPlaneAdapter(mgr)},
	}
	fallbackCLI := &CLI{
		store: store,
		dp:    &fallbackUserspaceCLIDP19413{Manager: dataplane.New(), mgr: mgr},
	}
	return cfg, mgr, bulkCLI, fallbackCLI
}

func policyDetailBlock19413(out, policyName string) string {
	lines := strings.Split(out, "\n")
	start := -1
	prefix := "Policy: " + policyName + ","
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "Policy: ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// Test19413_CLIShowPoliciesNoCounterCollisionAbove256 verifies that CLI
// hit-count, detail, and brief surfaces attribute exact per-rule counters for
// sets with >256 policies (rule-256 vs next-set-rule vs global g0/g256) on
// BOTH the bulk reader and single-read fallback paths.
//
// Fail-on-revert: restoring policySetID*256+sliceIndex causes rule-256 to show
// next-set-rule's 100001 instead of 256001 and g256 to show 0 on fallback -> RED.
func Test19413_CLIShowPoliciesNoCounterCollisionAbove256(t *testing.T) {
	cfg, _, bulkCLI, fallbackCLI := buildAbove256CLIFixture(t)

	for _, tc := range []struct {
		mode string
		cli  *CLI
	}{
		{"bulk", bulkCLI},
		{"fallback", fallbackCLI},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			hit := captureStdout(t, func() {
				if err := tc.cli.showPoliciesHitCount(cfg, "", ""); err != nil {
					t.Fatalf("showPoliciesHitCount: %v", err)
				}
			})
			for _, want := range []struct {
				name string
				pkts string
			}{
				{"rule-256", "256001"},
				{"next-set-rule", "100001"},
				{"g0", "200001"},
				{"g256", "225601"},
				{dataplane.DefaultPolicyName, "999001"},
			} {
				row := rowContaining(hit, " "+want.name+" ")
				if row == "" || !strings.Contains(row, want.pkts) {
					t.Fatalf("hit-count %s row = %q, want packets %s", want.name, row, want.pkts)
				}
			}

			brief := captureStdout(t, func() {
				if err := tc.cli.handleShowSecurity([]string{"policies", "brief"}); err != nil {
					t.Fatalf("handleShowSecurity(brief): %v", err)
				}
			})
			for _, want := range []struct {
				name string
				pkts string
			}{
				{"rule-256", "256001"},
				{"next-set-rule", "100001"},
				{"g0", "200001"},
				{"g256", "225601"},
			} {
				row := rowContaining(brief, " "+want.name+" ")
				if row == "" || !strings.Contains(row, want.pkts) {
					t.Fatalf("brief %s row = %q, want packets %s", want.name, row, want.pkts)
				}
			}

			detail := captureStdout(t, func() {
				if err := tc.cli.showPoliciesDetail(cfg, "", ""); err != nil {
					t.Fatalf("showPoliciesDetail: %v", err)
				}
			})
			for _, want := range []struct {
				name  string
				stats string
			}{
				{"rule-256", "256001 packets, 2560010 bytes"},
				{"next-set-rule", "100001 packets, 1000010 bytes"},
				{"g0", "200001 packets, 2000010 bytes"},
				{"g256", "225601 packets, 2256010 bytes"},
			} {
				block := policyDetailBlock19413(detail, want.name)
				if !strings.Contains(block, want.stats) {
					t.Fatalf("detail %s block missing %q:\n%s", want.name, want.stats, block)
				}
			}
		})
	}
}
