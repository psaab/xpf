package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// Regression tests for #19254: Junos SRX source-NAT rule-set precedence is
// lexicographic (to-tier, from-tier) with interface > zone > routing-instance >
// unscoped on each axis, NOT MIN(from-tier, to-tier).

func TestSourceNATFull3x3ToFromPrecedenceMatrix19254(t *testing.T) {
	// Official Junos SRX 9-row priority table, highest (row 1) to lowest (row 9).
	junosOrder := []*config.NATRuleSet{
		snatRuleSet("row1-to-if-from-if", "", "", "ge-0/0/1.0", "ge-0/0/2.0", "", ""),
		snatRuleSet("row2-to-if-from-zone", "trust", "", "", "ge-0/0/2.0", "", ""),
		snatRuleSet("row3-to-if-from-ri", "", "", "", "ge-0/0/2.0", "VR1", ""),
		snatRuleSet("row4-to-zone-from-if", "", "untrust", "ge-0/0/1.0", "", "", ""),
		snatRuleSet("row5-to-zone-from-zone", "trust", "untrust", "", "", "", ""),
		snatRuleSet("row6-to-zone-from-ri", "", "untrust", "", "", "VR1", ""),
		snatRuleSet("row7-to-ri-from-if", "", "", "ge-0/0/1.0", "", "", "VR2"),
		snatRuleSet("row8-to-ri-from-zone", "trust", "", "", "", "", "VR2"),
		snatRuleSet("row9-to-ri-from-ri", "", "", "", "", "VR1", "VR2"),
	}
	want := make([]string, len(junosOrder))
	for i, rs := range junosOrder {
		want[i] = rs.Name
	}

	// Declare in REVERSE Junos priority order (row 9 down to row 1).
	reversed := make([]*config.NATRuleSet, len(junosOrder))
	for i := range junosOrder {
		reversed[i] = junosOrder[len(junosOrder)-1-i]
	}
	gotRev := snatOrder(t, reversed...)
	for i, w := range want {
		if gotRev[i] != w {
			t.Fatalf("reverse-declared 3x3 matrix order = %v, want %v", gotRev, want)
		}
	}

	// Declare in a non-monotonic interleaved permutation.
	permIdx := []int{6, 2, 8, 0, 5, 3, 7, 1, 4}
	permuted := make([]*config.NATRuleSet, len(permIdx))
	for i, idx := range permIdx {
		permuted[i] = junosOrder[idx]
	}
	gotPerm := snatOrder(t, permuted...)
	for i, w := range want {
		if gotPerm[i] != w {
			t.Fatalf("permuted 3x3 matrix order = %v, want %v", gotPerm, want)
		}
	}
}

func TestSourceNATAsymmetricToFromPairsBothConfigOrders19254(t *testing.T) {
	// Every asymmetric pair where lexicographic (to-tier, from-tier) diverges
	// from MIN(from-tier, to-tier), verified in BOTH config declaration orders.
	pairs := []struct {
		name   string
		winner *config.NATRuleSet
		loser  *config.NATRuleSet
	}{
		{
			name:   "to-if-from-zone-beats-to-zone-from-if",
			winner: snatRuleSet("to-if-from-zone", "trust", "", "", "ge-0/0/2.0", "", ""),
			loser:  snatRuleSet("to-zone-from-if", "", "untrust", "ge-0/0/1.0", "", "", ""),
		},
		{
			name:   "to-if-from-ri-beats-to-zone-from-if",
			winner: snatRuleSet("to-if-from-ri", "", "", "", "ge-0/0/2.0", "VR1", ""),
			loser:  snatRuleSet("to-zone-from-if", "", "untrust", "ge-0/0/1.0", "", "", ""),
		},
		{
			name:   "to-if-from-ri-beats-to-zone-from-zone",
			winner: snatRuleSet("to-if-from-ri", "", "", "", "ge-0/0/2.0", "VR1", ""),
			loser:  snatRuleSet("to-zone-from-zone", "trust", "untrust", "", "", "", ""),
		},
		{
			name:   "to-if-from-ri-beats-to-ri-from-if",
			winner: snatRuleSet("to-if-from-ri", "", "", "", "ge-0/0/2.0", "VR1", ""),
			loser:  snatRuleSet("to-ri-from-if", "", "", "ge-0/0/1.0", "", "", "VR2"),
		},
		{
			name:   "to-zone-from-zone-beats-to-ri-from-if",
			winner: snatRuleSet("to-zone-from-zone", "trust", "untrust", "", "", "", ""),
			loser:  snatRuleSet("to-ri-from-if", "", "", "ge-0/0/1.0", "", "", "VR2"),
		},
		{
			name:   "to-zone-from-ri-beats-to-ri-from-if",
			winner: snatRuleSet("to-zone-from-ri", "", "untrust", "", "", "VR1", ""),
			loser:  snatRuleSet("to-ri-from-if", "", "", "ge-0/0/1.0", "", "", "VR2"),
		},
		{
			name:   "to-zone-from-ri-beats-to-ri-from-zone",
			winner: snatRuleSet("to-zone-from-ri", "", "untrust", "", "", "VR1", ""),
			loser:  snatRuleSet("to-ri-from-zone", "trust", "", "", "", "", "VR2"),
		},
		{
			name:   "to-ri-from-unscoped-beats-to-unscoped-from-if",
			winner: snatRuleSet("to-ri-from-unscoped", "", "", "", "", "", "VR2"),
			loser:  snatRuleSet("to-unscoped-from-if", "", "", "ge-0/0/1.0", "", "", ""),
		},
	}

	for _, tc := range pairs {
		t.Run(tc.name+"/winner-declared-first", func(t *testing.T) {
			got := snatOrder(t, tc.winner, tc.loser)
			if got[0] != tc.winner.Name || got[1] != tc.loser.Name {
				t.Fatalf("got %v, want [%s %s]", got, tc.winner.Name, tc.loser.Name)
			}
		})
		t.Run(tc.name+"/loser-declared-first", func(t *testing.T) {
			got := snatOrder(t, tc.loser, tc.winner)
			if got[0] != tc.winner.Name || got[1] != tc.loser.Name {
				t.Fatalf("got %v, want [%s %s]", got, tc.winner.Name, tc.loser.Name)
			}
		})
	}
}

func TestSourceNATExplicitDefaultRoutingInstancePrecedence19254(t *testing.T) {
	// Explicit `routing-instance default` lowers to NATDefaultRoutingInstanceWire
	// and must participate at the routing-instance tier on both `from` and `to`.
	toZoneFromDefault := &config.NATRuleSet{
		Name:                       "to-zone-from-default",
		FromRoutingInstanceDefault: true,
		ToZone:                     "untrust",
		Rules:                      []*config.NATRule{{Name: "to-zone-from-default", Then: config.NATThen{Type: config.NATSource, Interface: true}}},
	}
	toDefaultFromIf := &config.NATRuleSet{
		Name:                     "to-default-from-if",
		FromInterface:            "ge-0/0/1.0",
		ToRoutingInstanceDefault: true,
		Rules:                    []*config.NATRule{{Name: "to-default-from-if", Then: config.NATThen{Type: config.NATSource, Interface: true}}},
	}
	toUnscopedFromIf := snatRuleSet("to-unscoped-from-if", "", "", "ge-0/0/1.0", "", "", "")

	got := snatOrder(t, toUnscopedFromIf, toDefaultFromIf, toZoneFromDefault)
	want := []string{"to-zone-from-default", "to-default-from-if", "to-unscoped-from-if"}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("explicit-default ordering = %v, want %v", got, want)
		}
	}
}

func TestSourceNATEqualToFromTierPreservesConfigOrder19254(t *testing.T) {
	// Equal (to, from) ranks must preserve config declaration order via
	// sort.SliceStable even when higher/lower ranks are interleaved around them.
	a := snatRuleSet("to-zone-from-if-A", "", "untrust-a", "ge-0/0/1.0", "", "", "")
	b := snatRuleSet("to-zone-from-if-B", "", "untrust-b", "ge-0/0/3.0", "", "", "")
	c := snatRuleSet("to-zone-from-if-C", "", "untrust-c", "ge-0/0/4.0", "", "", "")
	hi := snatRuleSet("to-if-from-ri", "", "", "", "ge-0/0/2.0", "VR1", "")
	lo := snatRuleSet("to-ri-from-if", "", "", "ge-0/0/1.0", "", "", "VR2")

	got := snatOrder(t, lo, a, b, hi, c)
	want := []string{"to-if-from-ri", "to-zone-from-if-A", "to-zone-from-if-B", "to-zone-from-if-C", "to-ri-from-if"}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("equal-rank tie-break order = %v, want %v", got, want)
		}
	}
}

func TestSourceNATSnapshotAndBudgetPoisonParity19254(t *testing.T) {
	// Verify snapshot emission order and #6812 aggregate budget poisoning agree
	// on asymmetric (to, from) pairs regardless of config declaration order.
	cases := []struct {
		name      string
		winScope  []string
		loseScope []string
	}{
		{
			name: "CaseA-to-if-from-zone-vs-from-if-to-zone",
			winScope: []string{
				"set security nat source rule-set winrs from zone trust",
				"set security nat source rule-set winrs to interface ge-0/0/2.0",
			},
			loseScope: []string{
				"set security nat source rule-set losrs from interface ge-0/0/1.0",
				"set security nat source rule-set losrs to zone untrust",
			},
		},
		{
			name: "CaseB-to-zone-from-zone-vs-from-if-to-ri",
			winScope: []string{
				"set security nat source rule-set winrs from zone trust",
				"set security nat source rule-set winrs to zone untrust",
			},
			loseScope: []string{
				"set security nat source rule-set losrs from interface ge-0/0/1.0",
				"set security nat source rule-set losrs to routing-instance VR1",
			},
		},
	}

	for _, tc := range cases {
		for _, loserFirst := range []bool{false, true} {
			orderLabel := "winner-first"
			if loserFirst {
				orderLabel = "loser-first"
			}
			t.Run(tc.name+"/"+orderLabel, func(t *testing.T) {
				tree := &config.ConfigTree{}
				var cmds []string
				emitWin := func() {
					cmds = append(cmds, tc.winScope...)
					cmds = append(cmds,
						"set security nat source rule-set winrs rule r0 match source-address 10.0.0.0/24",
						"set security nat source rule-set winrs rule r0 then source-nat pool pwin",
						"set security nat source pool pwin address 10.200.0.0/16",
					)
				}
				emitLose := func() {
					cmds = append(cmds, tc.loseScope...)
					cmds = append(cmds,
						"set security nat source rule-set losrs rule r0 match source-address 10.0.0.0/24",
						"set security nat source rule-set losrs rule r0 then source-nat pool plose",
						"set security nat source pool plose address 10.100.0.0/16",
						"set security nat source pool plose address 10.101.0.0/16",
					)
				}
				if loserFirst {
					emitLose()
					emitWin()
				} else {
					emitWin()
					emitLose()
				}
				for _, cmd := range cmds {
					path, err := config.ParseSetCommand(cmd)
					if err != nil {
						t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
					}
					if err := tree.SetPath(path); err != nil {
						t.Fatalf("SetPath(%q): %v", cmd, err)
					}
				}
				cfg, err := config.CompileConfigLenient(tree)
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				out := buildSourceNATSnapshots(cfg, nil)
				if len(out) != 2 {
					t.Fatalf("emitted %d snapshots, want 2", len(out))
				}
				if out[0].PoolName != "pwin" || out[1].PoolName != "plose" {
					t.Fatalf("emitted order = [%s %s], want [pwin plose]", out[0].PoolName, out[1].PoolName)
				}
				if out[0].PoolUnusable {
					t.Fatalf("winning pool %q was poisoned (%q)", out[0].PoolName, out[0].PoolUnusableReason)
				}
				if !out[1].PoolUnusable || out[1].PoolUnusableReason != "aggregate_over_budget" {
					t.Fatalf("losing pool %q unusable=%v reason=%q, want aggregate_over_budget",
						out[1].PoolName, out[1].PoolUnusable, out[1].PoolUnusableReason)
				}
				if !(sourceNATScopeTier(out[0]) < sourceNATScopeTier(out[1])) {
					t.Fatalf("rank(out[0])=%d must be < rank(out[1])=%d",
						sourceNATScopeTier(out[0]), sourceNATScopeTier(out[1]))
				}
				// Confirm exact equality with pkg/config's SourceNATScopeTierWire via
				// identical ranks across both packages.
				cfgTier0 := config.SourceNATScopeTierScoped(
					cfg.Security.NAT.Source[0].FromInterface, cfg.Security.NAT.Source[0].FromZone,
					cfg.Security.NAT.Source[0].FromRoutingInstance, cfg.Security.NAT.Source[0].FromRoutingInstanceDefault,
					cfg.Security.NAT.Source[0].ToInterface, cfg.Security.NAT.Source[0].ToZone,
					cfg.Security.NAT.Source[0].ToRoutingInstance, cfg.Security.NAT.Source[0].ToRoutingInstanceDefault,
				)
				cfgTier1 := config.SourceNATScopeTierScoped(
					cfg.Security.NAT.Source[1].FromInterface, cfg.Security.NAT.Source[1].FromZone,
					cfg.Security.NAT.Source[1].FromRoutingInstance, cfg.Security.NAT.Source[1].FromRoutingInstanceDefault,
					cfg.Security.NAT.Source[1].ToInterface, cfg.Security.NAT.Source[1].ToZone,
					cfg.Security.NAT.Source[1].ToRoutingInstance, cfg.Security.NAT.Source[1].ToRoutingInstanceDefault,
				)
				if loserFirst {
					if sourceNATScopeTier(out[0]) != cfgTier1 || sourceNATScopeTier(out[1]) != cfgTier0 {
						t.Fatalf("snapshot vs config tier mismatch: snap=[%d %d], cfg=[%d %d]",
							sourceNATScopeTier(out[0]), sourceNATScopeTier(out[1]), cfgTier1, cfgTier0)
					}
				} else {
					if sourceNATScopeTier(out[0]) != cfgTier0 || sourceNATScopeTier(out[1]) != cfgTier1 {
						t.Fatalf("snapshot vs config tier mismatch: snap=[%d %d], cfg=[%d %d]",
							sourceNATScopeTier(out[0]), sourceNATScopeTier(out[1]), cfgTier0, cfgTier1)
					}
				}
			})
		}
	}
}
