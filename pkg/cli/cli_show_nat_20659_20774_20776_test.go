package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestShowNATSourceSummaryPreservesDistinctNonZoneInterfaceScopes20659 verifies #20659:
// two distinct interface-scoped source NAT rule-sets targeting the same zone
// plus a duplicate of the first (in both orders) must yield two distinct
// labelled unmeasured rows and Total pools: 2, while same-zone-pair dedup
// remains one row.
func TestShowNATSourceSummaryPreservesDistinctNonZoneInterfaceScopes20659(t *testing.T) {
	makeRuleSet := func(name, fromIface, fromZone, toZone string) *config.NATRuleSet {
		return &config.NATRuleSet{
			Name:          name,
			FromInterface: fromIface,
			FromZone:      fromZone,
			ToZone:        toZone,
			Rules: []*config.NATRule{
				{Name: "r-" + name, Then: config.NATThen{Interface: true}},
			},
		}
	}

	for _, tc := range []struct {
		name string
		sets []*config.NATRuleSet
	}{
		{
			name: "forward_order",
			sets: []*config.NATRuleSet{
				makeRuleSet("rs-a", "ge-0/0/0.0", "", "untrust"),
				makeRuleSet("rs-b", "ge-0/0/1.0", "", "untrust"),
				makeRuleSet("rs-a-dup", "ge-0/0/0.0", "", "untrust"),
			},
		},
		{
			name: "reversed_order",
			sets: []*config.NATRuleSet{
				makeRuleSet("rs-b", "ge-0/0/1.0", "", "untrust"),
				makeRuleSet("rs-a", "ge-0/0/0.0", "", "untrust"),
				makeRuleSet("rs-a-dup", "ge-0/0/0.0", "", "untrust"),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Security: config.SecurityConfig{
					NAT: config.NATConfig{Source: tc.sets},
				},
			}
			c := &CLI{}
			out := captureStdout(t, func() {
				if err := c.showNATSourceSummary(cfg); err != nil {
					t.Fatalf("showNATSourceSummary: %v", err)
				}
			})
			if !strings.Contains(out, "Total pools: 2\n") {
				t.Fatalf("expected Total pools: 2, got:\n%s", out)
			}
			if !strings.Contains(out, "interface ge-0/0/0.0/untrust (interface)") {
				t.Fatalf("missing ge-0/0/0.0 scope row:\n%s", out)
			}
			if !strings.Contains(out, "interface ge-0/0/1.0/untrust (interface)") {
				t.Fatalf("missing ge-0/0/1.0 scope row:\n%s", out)
			}
			if got := strings.Count(out, "interface ge-0/0/0.0/untrust (interface)"); got != 1 {
				t.Fatalf("duplicate ge-0/0/0.0 scope rendered %d times, want 1:\n%s", got, out)
			}
		})
	}

	// Control: duplicate zone-scoped rule-sets still collapse to one row.
	t.Run("zone_pair_dedup_control", func(t *testing.T) {
		cfg := &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					Source: []*config.NATRuleSet{
						makeRuleSet("rs-z1", "", "trust", "untrust"),
						makeRuleSet("rs-z2", "", "trust", "untrust"),
					},
				},
			},
		}
		c := &CLI{}
		out := captureStdout(t, func() {
			if err := c.showNATSourceSummary(cfg); err != nil {
				t.Fatalf("showNATSourceSummary: %v", err)
			}
		})
		if !strings.Contains(out, "Total pools: 1\n") {
			t.Fatalf("zone-pair control expected Total pools: 1, got:\n%s", out)
		}
	})
}

type alternatingVerdictDP20774 struct {
	dataplane.DataPlane
	calls int
}

func (d *alternatingVerdictDP20774) IsLoaded() bool { return false }

func (d *alternatingVerdictDP20774) AppliedNATSnapshotVerdicts() dpuserspace.AppliedNATSnapshotVerdicts {
	d.calls++
	if d.calls%2 == 1 {
		return dpuserspace.AppliedNATSnapshotVerdicts{
			Available:      true,
			SourceNATPools: map[string]string{"p1": "gen1-quarantine", "p2": "gen1-quarantine"},
			SourceNATRuleVerdicts: map[dpuserspace.SourceNATRuleKey]string{
				{RuleSet: "rs1", Rule: "r1"}: "gen1-quarantine",
				{RuleSet: "rs1", Rule: "r2"}: "gen1-quarantine",
			},
		}
	}
	return dpuserspace.AppliedNATSnapshotVerdicts{
		Available:      true,
		SourceNATPools: map[string]string{"p1": "gen2-quarantine", "p2": "gen2-quarantine"},
		SourceNATRuleVerdicts: map[dpuserspace.SourceNATRuleKey]string{
			{RuleSet: "rs1", Rule: "r1"}: "gen2-quarantine",
			{RuleSet: "rs1", Rule: "r2"}: "gen2-quarantine",
		},
	}
}

// TestShowNATSourceReadsAppliedVerdictsOncePerDisplay20774 verifies #20774:
// multi-pool and multi-rule source NAT displays must acquire one applied
// verdict snapshot per command invocation so every rendered row observes the
// same generation instead of locking/rebuilding per row.
func TestShowNATSourceReadsAppliedVerdictsOncePerDisplay20774(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"p1": {Addresses: []string{"198.51.100.1/32"}},
					"p2": {Addresses: []string{"198.51.100.2/32"}},
				},
				Source: []*config.NATRuleSet{
					{
						Name:     "rs1",
						FromZone: "trust",
						ToZone:   "untrust",
						Rules: []*config.NATRule{
							{Name: "r1", Then: config.NATThen{PoolName: "p1"}},
							{Name: "r2", Then: config.NATThen{PoolName: "p2"}},
						},
					},
				},
			},
		},
	}

	views := []struct {
		name string
		fn   func(*CLI) error
	}{
		{name: "showNATSource", fn: func(c *CLI) error { return c.showNATSource(cfg, nil) }},
		{name: "showNATSourceSummary", fn: func(c *CLI) error { return c.showNATSourceSummary(cfg) }},
		{name: "showNATSourcePool_all", fn: func(c *CLI) error { return c.showNATSourcePool(cfg, "all") }},
		{name: "showNATSourceRuleSet", fn: func(c *CLI) error { return c.showNATSourceRuleSet(cfg, "rs1") }},
		{name: "showNATSourceRuleAll", fn: func(c *CLI) error { return c.showNATSourceRuleAll(cfg, "") }},
	}

	for _, tc := range views {
		t.Run(tc.name, func(t *testing.T) {
			dp := &alternatingVerdictDP20774{}
			c := &CLI{dp: dp}
			out := captureStdout(t, func() {
				if err := tc.fn(c); err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
			})
			if dp.calls != 1 {
				t.Fatalf("%s invoked AppliedNATSnapshotVerdicts %d times, want 1 (#20774)", tc.name, dp.calls)
			}
			if strings.Contains(out, "gen2-quarantine") {
				t.Fatalf("%s mixed verdict generations in one display:\n%s", tc.name, out)
			}
			if !strings.Contains(out, "gen1-quarantine") {
				t.Fatalf("%s missing gen1-quarantine verdict:\n%s", tc.name, out)
			}
		})
	}
}

// TestDestNATPoolsNotInstalledSingleRulePass20776 verifies #20776:
// destination pool installation reduction visits each rule exactly once
// regardless of pool count, while preserving unreferenced, partially installed,
// and all-excluded pool semantics.
func TestDestNATPoolsNotInstalledSingleRulePass20776(t *testing.T) {
	makeCfg := func(extraUnreferencedPools int) *config.Config {
		pools := map[string]*config.NATPool{
			"p-all-excluded": {Address: "10.0.0.1/32"},
			"p-mixed":        {Address: "10.0.0.2/32"},
			"p-unreferenced": {Address: "10.0.0.3/32"},
		}
		for i := 0; i < extraUnreferencedPools; i++ {
			pools[fmt.Sprintf("p-extra-%02d", i)] = &config.NATPool{Address: "10.0.1.1/32"}
		}
		return &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					Destination: &config.DestinationNATConfig{
						Pools: pools,
						RuleSets: []*config.NATRuleSet{
							{
								Name:     "rs1",
								FromZone: "untrust",
								Rules: []*config.NATRule{
									{
										Name:  "r-excl-1",
										Match: config.NATMatch{DestinationAddress: "198.51.100.1/32"},
										Then:  config.NATThen{PoolName: "p-all-excluded"},
									},
									{
										Name:  "r-excl-2",
										Match: config.NATMatch{DestinationAddress: "198.51.100.2/32"},
										Then:  config.NATThen{PoolName: "p-mixed"},
									},
									{
										Name:  "r-ok",
										Match: config.NATMatch{DestinationAddress: "198.51.100.3/32"},
										Then:  config.NATThen{PoolName: "p-mixed"},
									},
								},
							},
						},
					},
				},
			},
		}
	}

	// Mark r-excl-1 and r-excl-2 as lenient-match-dropped so the exclusion predicate fires.
	cfgSmall := makeCfg(0)
	cfgSmall.Security.NAT.Destination.RuleSets[0].Rules[0].LenientMatchDropped = true
	cfgSmall.Security.NAT.Destination.RuleSets[0].Rules[1].LenientMatchDropped = true

	cfgManyPools := makeCfg(50)
	cfgManyPools.Security.NAT.Destination.RuleSets[0].Rules[0].LenientMatchDropped = true
	cfgManyPools.Security.NAT.Destination.RuleSets[0].Rules[1].LenientMatchDropped = true

	visitsSmall := 0
	gotSmall := reduceDestNATPoolsNotInstalled(cfgSmall, func() { visitsSmall++ })
	visitsMany := 0
	gotMany := reduceDestNATPoolsNotInstalled(cfgManyPools, func() { visitsMany++ })

	if visitsSmall != 3 || visitsMany != 3 {
		t.Fatalf("rule visits = %d (3 pools) / %d (53 pools), want 3 / 3 (#20776)", visitsSmall, visitsMany)
	}
	if gotSmall["p-all-excluded"] != "every referencing rule is excluded" {
		t.Fatalf("p-all-excluded reason = %q, want every referencing rule is excluded", gotSmall["p-all-excluded"])
	}
	if gotSmall["p-mixed"] != "" {
		t.Fatalf("p-mixed reason = %q, want empty (partially installed)", gotSmall["p-mixed"])
	}
	if gotSmall["p-unreferenced"] != "" {
		t.Fatalf("p-unreferenced reason = %q, want empty (unreferenced)", gotSmall["p-unreferenced"])
	}
	if gotMany["p-all-excluded"] != gotSmall["p-all-excluded"] {
		t.Fatalf("many-pool verdict diverged: %+v", gotMany)
	}
}
