package config

import (
	"fmt"
	"testing"
)

// Regression tests for #19254: Junos SRX source-NAT rule-set precedence is
// lexicographic (to-tier, from-tier) with interface > zone > routing-instance >
// unscoped on each axis, NOT MIN(from-tier, to-tier).

type snatScopeCase19254 struct {
	label               string
	fromIface, fromZone string
	fromRI              string
	fromDefault         bool
	toIface, toZone     string
	toRI                string
	toDefault           bool
	wantToTier          int
	wantFromTier        int
}

func junos3x3Matrix19254() []snatScopeCase19254 {
	return []snatScopeCase19254{
		// Junos SRX 9-row priority table, highest (row 1) to lowest (row 9):
		{"row1-to-if-from-if", "ge-0/0/1.0", "", "", false, "ge-0/0/2.0", "", "", false, SourceNATTierInterface, SourceNATTierInterface},
		{"row2-to-if-from-zone", "", "trust", "", false, "ge-0/0/2.0", "", "", false, SourceNATTierInterface, SourceNATTierZone},
		{"row3-to-if-from-ri", "", "", "VR1", false, "ge-0/0/2.0", "", "", false, SourceNATTierInterface, SourceNATTierRoutingInstance},
		{"row4-to-zone-from-if", "ge-0/0/1.0", "", "", false, "", "untrust", "", false, SourceNATTierZone, SourceNATTierInterface},
		{"row5-to-zone-from-zone", "", "trust", "", false, "", "untrust", "", false, SourceNATTierZone, SourceNATTierZone},
		{"row6-to-zone-from-ri", "", "", "VR1", false, "", "untrust", "", false, SourceNATTierZone, SourceNATTierRoutingInstance},
		{"row7-to-ri-from-if", "ge-0/0/1.0", "", "", false, "", "", "VR2", false, SourceNATTierRoutingInstance, SourceNATTierInterface},
		{"row8-to-ri-from-zone", "", "trust", "", false, "", "", "VR2", false, SourceNATTierRoutingInstance, SourceNATTierZone},
		{"row9-to-ri-from-ri", "", "", "VR1", false, "", "", "VR2", false, SourceNATTierRoutingInstance, SourceNATTierRoutingInstance},
	}
}

func TestSourceNATScopeTierFull3x3And4x4Matrix19254(t *testing.T) {
	// Strict monotonic order across all 9 Junos SRX (to, from) rows.
	matrix := junos3x3Matrix19254()
	ranks := make([]int, len(matrix))
	for i, c := range matrix {
		tier := SourceNATScopeTier(c.fromIface, c.fromZone, c.fromRI, c.toIface, c.toZone, c.toRI)
		scoped := SourceNATScopeTierScoped(c.fromIface, c.fromZone, c.fromRI, c.fromDefault, c.toIface, c.toZone, c.toRI, c.toDefault)
		rs := &NATRuleSet{
			FromInterface:              c.fromIface,
			FromZone:                   c.fromZone,
			FromRoutingInstance:        c.fromRI,
			FromRoutingInstanceDefault: c.fromDefault,
			ToInterface:                c.toIface,
			ToZone:                     c.toZone,
			ToRoutingInstance:          c.toRI,
			ToRoutingInstanceDefault:   c.toDefault,
		}
		rsTier := natRuleSetScopeTier(rs)
		wireTier := SourceNATScopeTierWire(c.fromIface, c.fromZone, c.fromRI, c.toIface, c.toZone, c.toRI)
		if tier != scoped || tier != rsTier || tier != wireTier {
			t.Fatalf("%s: helper mismatch tier=%d scoped=%d rsTier=%d wireTier=%d", c.label, tier, scoped, rsTier, wireTier)
		}
		ranks[i] = tier
		if i > 0 && ranks[i-1] >= ranks[i] {
			t.Fatalf("Junos precedence violated: %s (rank %d) must strictly beat %s (rank %d)",
				matrix[i-1].label, ranks[i-1], c.label, ranks[i])
		}
	}

	// Explicit asymmetric pairs where (to, from) diverges from MIN(from, to).
	rankOf := func(c snatScopeCase19254) int {
		return SourceNATScopeTier(c.fromIface, c.fromZone, c.fromRI, c.toIface, c.toZone, c.toRI)
	}
	toIfFromRI := matrix[2]     // (to=iface, from=ri)
	toIfFromZone := matrix[1]   // (to=iface, from=zone)
	toZoneFromIf := matrix[3]   // (to=zone, from=iface)
	toZoneFromZone := matrix[4] // (to=zone, from=zone)
	toZoneFromRI := matrix[5]   // (to=zone, from=ri)
	toRIFromIf := matrix[6]     // (to=ri, from=iface)
	toRIFromZone := matrix[7]   // (to=ri, from=zone)

	asymmetric := []struct {
		winner, loser snatScopeCase19254
	}{
		{toIfFromZone, toZoneFromIf},
		{toIfFromRI, toZoneFromIf},
		{toIfFromRI, toZoneFromZone},
		{toIfFromRI, toRIFromIf},
		{toZoneFromZone, toRIFromIf},
		{toZoneFromRI, toRIFromIf},
		{toZoneFromRI, toRIFromZone},
	}
	for _, pair := range asymmetric {
		w, l := rankOf(pair.winner), rankOf(pair.loser)
		if !(w < l) {
			t.Fatalf("asymmetric pair failed: %s (rank %d) must strictly beat %s (rank %d)",
				pair.winner.label, w, pair.loser.label, l)
		}
	}

	// Full 4x4 matrix including unscoped (3) on each axis, plus nil *NATRuleSet
	// sorting strictly after even (to=unscoped, from=unscoped).
	type axisSpec struct {
		name              string
		iface, zone, ri   string
		expectedAxisOrder int
	}
	axes := []axisSpec{
		{"if", "ge-0/0/1.0", "", "", SourceNATTierInterface},
		{"zone", "", "trust", "", SourceNATTierZone},
		{"ri", "", "", "VR1", SourceNATTierRoutingInstance},
		{"unscoped", "", "", "", SourceNATTierUnscoped},
	}
	prev := -1
	for _, to := range axes {
		for _, from := range axes {
			got := SourceNATScopeTier(from.iface, from.zone, from.ri, to.iface, to.zone, to.ri)
			if got <= prev {
				t.Fatalf("4x4 monotonicity violated at (to=%s, from=%s): rank %d <= prev %d",
					to.name, from.name, got, prev)
			}
			prev = got
		}
	}
	if nilRank := natRuleSetScopeTier(nil); nilRank <= prev {
		t.Fatalf("nil rule-set rank %d must sort strictly after unscoped rank %d", nilRank, prev)
	}
}

func TestSourceNATScopeTierExplicitDefaultRoutingInstance19254(t *testing.T) {
	// Explicit `to routing-instance default` (lowered to "" + ToRoutingInstanceDefault)
	// must rank at (to=ri, from=...) — strictly beating (to=unscoped, from=if) and
	// strictly losing to (to=zone, from=ri).
	toDefaultFromIf := SourceNATScopeTierScoped("ge-0/0/1.0", "", "", false, "", "", "", true)
	toNamedRIFromIf := SourceNATScopeTierScoped("ge-0/0/1.0", "", "", false, "", "", "VR2", false)
	toUnscopedFromIf := SourceNATScopeTierScoped("ge-0/0/1.0", "", "", false, "", "", "", false)
	toZoneFromDefault := SourceNATScopeTierScoped("", "", "", true, "", "untrust", "", false)
	toZoneFromNamedRI := SourceNATScopeTierScoped("", "", "VR1", false, "", "untrust", "", false)
	toZoneFromUnscoped := SourceNATScopeTierScoped("", "", "", false, "", "untrust", "", false)

	if toDefaultFromIf != toNamedRIFromIf {
		t.Fatalf("to-default/from-if rank = %d, want named-RI parity %d", toDefaultFromIf, toNamedRIFromIf)
	}
	if wireToDefault := SourceNATScopeTierWire("ge-0/0/1.0", "", "", "", "", NATDefaultRoutingInstanceWire); wireToDefault != toDefaultFromIf {
		t.Fatalf("wire to-default/from-if rank = %d, want scoped rank %d", wireToDefault, toDefaultFromIf)
	}
	if wireFromDefault := SourceNATScopeTierWire("", "", NATDefaultRoutingInstanceWire, "", "untrust", ""); wireFromDefault != toZoneFromDefault {
		t.Fatalf("wire to-zone/from-default rank = %d, want scoped rank %d", wireFromDefault, toZoneFromDefault)
	}
	if !(toDefaultFromIf < toUnscopedFromIf) {
		t.Fatalf("to-default/from-if (%d) must beat to-unscoped/from-if (%d)", toDefaultFromIf, toUnscopedFromIf)
	}
	if !(toZoneFromDefault < toDefaultFromIf) {
		t.Fatalf("to-zone/from-default (%d) must beat to-default/from-if (%d)", toZoneFromDefault, toDefaultFromIf)
	}
	if toZoneFromDefault != toZoneFromNamedRI {
		t.Fatalf("to-zone/from-default (%d) must equal to-zone/from-named-RI (%d)", toZoneFromDefault, toZoneFromNamedRI)
	}
	if !(toZoneFromDefault < toZoneFromUnscoped) {
		t.Fatalf("to-zone/from-default (%d) must beat to-zone/from-unscoped (%d)", toZoneFromDefault, toZoneFromUnscoped)
	}
}

func TestAggregateBudgetWalkFollowsToFromPrecedenceBothOrders19254(t *testing.T) {
	// Both pools fit alone (1x/16 and 2x/16 against 2^33 port-slot cap) but
	// exceed budget together; the higher-precedence rule-set MUST be charged
	// first and survive regardless of config declaration order.
	type ruleSetSpec struct {
		name     string
		poolName string
		scope    []string
	}
	cases := []struct {
		name   string
		winner ruleSetSpec
		loser  ruleSetSpec
	}{
		{
			name: "CaseA-to-interface-from-zone-beats-from-interface-to-zone",
			winner: ruleSetSpec{
				name: "rs-to-if", poolName: "win",
				scope: []string{
					"set security nat source rule-set rs-to-if from zone trust",
					"set security nat source rule-set rs-to-if to interface ge-0/0/2.0",
				},
			},
			loser: ruleSetSpec{
				name: "rs-from-if", poolName: "lose",
				scope: []string{
					"set security nat source rule-set rs-from-if from interface ge-0/0/1.0",
					"set security nat source rule-set rs-from-if to zone untrust",
				},
			},
		},
		{
			name: "CaseB-to-zone-from-zone-beats-from-interface-to-ri",
			winner: ruleSetSpec{
				name: "rs-to-zone", poolName: "win",
				scope: []string{
					"set security nat source rule-set rs-to-zone from zone trust",
					"set security nat source rule-set rs-to-zone to zone untrust",
				},
			},
			loser: ruleSetSpec{
				name: "rs-to-ri", poolName: "lose",
				scope: []string{
					"set security nat source rule-set rs-to-ri from interface ge-0/0/1.0",
					"set security nat source rule-set rs-to-ri to routing-instance VR1",
				},
			},
		},
		{
			name: "CaseC-to-zone-from-ri-beats-from-interface-to-ri",
			winner: ruleSetSpec{
				name: "rs-to-zone-ri", poolName: "win",
				scope: []string{
					"set security nat source rule-set rs-to-zone-ri from routing-instance VR1",
					"set security nat source rule-set rs-to-zone-ri to zone untrust",
				},
			},
			loser: ruleSetSpec{
				name: "rs-to-ri-if", poolName: "lose",
				scope: []string{
					"set security nat source rule-set rs-to-ri-if from interface ge-0/0/1.0",
					"set security nat source rule-set rs-to-ri-if to routing-instance VR2",
				},
			},
		},
	}

	for _, tc := range cases {
		for _, order := range []string{"winner-first", "loser-first"} {
			t.Run(tc.name+"/"+order, func(t *testing.T) {
				var cmds []string
				emit := func(spec ruleSetSpec, big bool) {
					cmds = append(cmds, spec.scope...)
					cmds = append(cmds,
						fmt.Sprintf("set security nat source rule-set %s rule r0 match source-address 10.0.0.0/24", spec.name),
						fmt.Sprintf("set security nat source rule-set %s rule r0 then source-nat pool %s", spec.name, spec.poolName),
					)
					if big {
						cmds = append(cmds,
							fmt.Sprintf("set security nat source pool %s address 10.100.0.0/16", spec.poolName),
							fmt.Sprintf("set security nat source pool %s address 10.101.0.0/16", spec.poolName),
						)
					} else {
						cmds = append(cmds,
							fmt.Sprintf("set security nat source pool %s address 10.200.0.0/16", spec.poolName),
						)
					}
				}
				if order == "winner-first" {
					emit(tc.winner, false)
					emit(tc.loser, true)
				} else {
					emit(tc.loser, true)
					emit(tc.winner, false)
				}
				cfg, err := CompileConfigLenient(snat5877Tree(t, cmds...))
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				charges := sourceNATAggregateReferencedCharges(cfg)
				if len(charges) != 2 {
					t.Fatalf("charges = %+v, want 2", charges)
				}
				if charges[0].name != tc.winner.poolName || charges[1].name != tc.loser.poolName {
					t.Fatalf("charge order = [%s %s], want [%s %s]",
						charges[0].name, charges[1].name, tc.winner.poolName, tc.loser.poolName)
				}
				assertPoison(t, SourceNATAggregateOverBudgetPools(cfg), tc.loser.poolName)
			})
		}
	}
}
