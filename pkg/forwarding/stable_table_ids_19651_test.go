package forwarding

import (
	"net/netip"
	"testing"
)

func TestAddingAndRemovingEarlierRoutingTablePreservesHelperEligibility19651(t *testing.T) {
	mgr := NewManager()

	// Simulate the helper's slot-keyed eligibility store and compiled program.
	type helperEligSlot struct {
		state EligState
		table *EligTable
	}
	helperElig := make(map[uint8]helperEligSlot)
	var helperProg ProgramDataplaneSpec

	mgr.SetDataplaneHooks(
		func(spec ProgramDataplaneSpec) {
			helperProg = spec
		},
		func(tableIdx uint8, _ string, entries []EligPrefixEntry, state EligState) {
			b := NewEligBuilder(len(entries))
			for _, e := range entries {
				b.Add(e.Prefix, e.Mask)
			}
			helperElig[tableIdx] = helperEligSlot{
				state: state,
				table: b.Build(),
			}
		},
		nil,
	)

	peer1 := netip.MustParseAddr("198.51.100.1")
	dst := netip.MustParseAddr("203.0.113.42")

	// 1. Initial config: single BMP-gated fallback=drop group in inet.0.
	baseCfg := ProgramConfig{
		Groups: []GroupSpec{
			{
				Name:           "gated-inet0",
				RoutingTable:   "inet.0",
				Fallback:       FallbackDrop,
				BGPEligibility: true,
				Members: []MemberSpec{
					{Name: "isp-a", NextHop: peer1, Weight: 100},
				},
			},
		},
		Policies: []PolicySpec{
			{
				Name:       "pol",
				Interfaces: []string{"ge-0/0/1.0"},
				Terms:      []TermSpec{{Name: "t1", Group: "gated-inet0"}},
			},
		},
	}
	if err := mgr.ApplyConfig(baseCfg); err != nil {
		t.Fatalf("ApplyConfig (base): %v", err)
	}

	// Publish established BMP eligibility for inet.0 (quiet feed from here on).
	eb := NewEligBuilder(1)
	eb.Add(netip.MustParsePrefix("203.0.113.0/24"), 0b01)
	mgr.SetEligibility("inet.0", eb.Build(), EligFresh)

	findGroup := func(name string) GroupDataplaneSpec {
		t.Helper()
		for _, g := range helperProg.Groups {
			if g.Name == name {
				return g
			}
		}
		t.Fatalf("group %q missing from helper program", name)
		return GroupDataplaneSpec{}
	}

	g0 := findGroup("gated-inet0")
	origSlot := g0.EligTab
	if g0.Members[0].EligTab != origSlot {
		t.Fatalf("member EligTab %d != group EligTab %d", g0.Members[0].EligTab, origSlot)
	}
	if slot := helperElig[origSlot]; slot.state != EligFresh || slot.table.LookupAddr(dst)&g0.Members[0].EligBit == 0 {
		t.Fatalf("initial helper eligibility missing at slot %d: %+v", origSlot, slot)
	}

	// 2. Add an unrelated ungated group in a lexically earlier table "aaa.inet.0"
	//    with ZERO additional BMP publication.
	withEarlierCfg := ProgramConfig{
		Groups: []GroupSpec{
			baseCfg.Groups[0],
			{
				Name:         "ungated-aaa",
				RoutingTable: "aaa.inet.0",
				Fallback:     FallbackFIB,
				Members: []MemberSpec{
					{Name: "m-aaa", NextHop: netip.MustParseAddr("198.51.102.1"), Weight: 100},
				},
			},
		},
		Policies: baseCfg.Policies,
	}
	if err := mgr.ApplyConfig(withEarlierCfg); err != nil {
		t.Fatalf("ApplyConfig (add earlier table): %v", err)
	}

	g1 := findGroup("gated-inet0")
	gAAA := findGroup("ungated-aaa")
	if g1.EligTab != origSlot || g1.Members[0].EligTab != origSlot {
		t.Fatalf("adding earlier table shifted inet.0 slot from %d to %d (member=%d)",
			origSlot, g1.EligTab, g1.Members[0].EligTab)
	}
	if gAAA.EligTab == origSlot {
		t.Fatalf("new table aaa.inet.0 collided with inet.0 slot %d", origSlot)
	}
	if slot := helperElig[g1.EligTab]; slot.state != EligFresh || slot.table.LookupAddr(dst)&g1.Members[0].EligBit == 0 {
		t.Fatalf("helper lost live BMP eligibility for inet.0 after adding earlier table: slot=%d view=%+v", g1.EligTab, slot)
	}
	if slotAAA, exists := helperElig[gAAA.EligTab]; exists && slotAAA.table != nil && slotAAA.table.LookupAddr(dst) != 0 {
		t.Fatalf("unrelated table aaa.inet.0 (slot %d) inherited inet.0 eligibility trie", gAAA.EligTab)
	}

	// 3. Remove "aaa.inet.0" with ZERO BMP publication: inet.0 remains identical.
	if err := mgr.ApplyConfig(baseCfg); err != nil {
		t.Fatalf("ApplyConfig (remove earlier table): %v", err)
	}
	g2 := findGroup("gated-inet0")
	if g2.EligTab != origSlot {
		t.Fatalf("removing earlier table shifted inet.0 slot from %d to %d", origSlot, g2.EligTab)
	}
	if slot := helperElig[g2.EligTab]; slot.state != EligFresh || slot.table.LookupAddr(dst)&g2.Members[0].EligBit == 0 {
		t.Fatalf("helper lost live BMP eligibility for inet.0 after removing earlier table")
	}

	// 4. SetEligibility for a brand-new table arriving BEFORE ApplyConfig must
	//    never alias onto inet.0's slot 0.
	ebZ := NewEligBuilder(1)
	ebZ.Add(netip.MustParsePrefix("198.18.0.0/16"), 0b01)
	mgr.SetEligibility("vrf-z.inet.0", ebZ.Build(), EligFresh)
	if slot := helperElig[origSlot]; slot.table.LookupAddr(dst) == 0 || slot.table.LookupAddr(netip.MustParseAddr("198.18.0.1")) != 0 {
		t.Fatalf("SetEligibility for unreferenced vrf-z.inet.0 clobbered inet.0 slot %d", origSlot)
	}
}
