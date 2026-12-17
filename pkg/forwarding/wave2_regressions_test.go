package forwarding

import (
	"fmt"
	"net/netip"
	"testing"
)

// #20660: Staged member-ID allocation must consume zero IDs on failed
// ApplyConfig, preserve unchanged sibling IDs, quarantine retired IDs across
// at least one dataplane generation barrier, and sustain >32,764 sequential
// replacements without exhausting MemberMaxID.
func TestMemberIDsStagedAndRetireAcrossGenerationsWithoutExhaustion(t *testing.T) {
	m := NewManager()
	var pushedSpecs []ProgramDataplaneSpec
	m.SetDataplaneHooks(func(spec ProgramDataplaneSpec) {
		pushedSpecs = append(pushedSpecs, spec)
	}, nil, nil)

	sibling := MemberSpec{
		Name:      "sibling",
		NextHop:   netip.MustParseAddr("10.0.0.1"),
		Interface: "ge-0/0/0",
		Weight:    1,
	}
	mkCfg := func(rotatingIdx int) ProgramConfig {
		return ProgramConfig{
			Groups: []GroupSpec{{
				Name: "g1",
				Members: []MemberSpec{
					sibling,
					{
						Name:      fmt.Sprintf("rot-%d", rotatingIdx),
						NextHop:   netip.MustParseAddr("10.0.0.2"),
						Interface: "ge-0/0/1",
						Weight:    1,
					},
				},
			}},
		}
	}

	if err := m.ApplyConfig(mkCfg(0)); err != nil {
		t.Fatalf("initial ApplyConfig: %v", err)
	}
	m.mu.RLock()
	siblingID := m.memberIDs[memberIDKey("g1", sibling)]
	rot0ID := m.memberIDs[memberIDKey("g1", mkCfg(0).Groups[0].Members[1])]
	nextBeforeFail := m.nextMemberID
	m.mu.RUnlock()

	// Failed ApplyConfig (invalid policy referencing unknown group) must consume ZERO IDs.
	badCfg := mkCfg(999999)
	badCfg.Policies = []PolicySpec{{
		Name:       "bad-pol",
		Interfaces: []string{"ge-0/0/0"},
		Terms: []TermSpec{{
			Name:  "r1",
			Group: "does-not-exist",
		}},
	}}
	if err := m.ApplyConfig(badCfg); err == nil {
		t.Fatal("expected invalid policy ApplyConfig to fail")
	}
	m.mu.RLock()
	if m.nextMemberID != nextBeforeFail {
		t.Fatalf("failed ApplyConfig advanced nextMemberID from %d to %d (#20660)", nextBeforeFail, m.nextMemberID)
	}
	m.mu.RUnlock()

	// Next generation replaces rot-0 with rot-1: rot-0's ID must NOT be immediately reused.
	if err := m.ApplyConfig(mkCfg(1)); err != nil {
		t.Fatalf("ApplyConfig(1): %v", err)
	}
	m.mu.RLock()
	rot1ID := m.memberIDs[memberIDKey("g1", mkCfg(1).Groups[0].Members[1])]
	m.mu.RUnlock()
	if rot1ID == rot0ID {
		t.Fatalf("departed member ID %d reused immediately without an absent generation barrier (#20660)", rot0ID)
	}

	// Rotate >32,764 distinct members one-at-a-time (use 33,000 iterations).
	// Disable hook during bulk loop for speed (pure-Go self-ack per generation).
	m.SetDataplaneHooks(nil, nil, nil)
	for i := 2; i <= 33000; i++ {
		if err := m.ApplyConfig(mkCfg(i)); err != nil {
			t.Fatalf("ApplyConfig(%d) exhausted member IDs: %v (#20660)", i, err)
		}
	}

	m.mu.RLock()
	gotSiblingID := m.memberIDs[memberIDKey("g1", sibling)]
	activeCount := len(m.memberIDs)
	retiredCount := len(m.retiredMemberIDs)
	m.mu.RUnlock()
	if gotSiblingID != siblingID {
		t.Fatalf("unchanged sibling ID drifted from %d to %d", siblingID, gotSiblingID)
	}
	if activeCount != 2 {
		t.Fatalf("active memberIDs len = %d, want 2 (bounded storage)", activeCount)
	}
	if retiredCount > 2 {
		t.Fatalf("retiredMemberIDs len = %d, want <= 2 (bounded quarantine)", retiredCount)
	}
}

// #20775: SetLinkHealthBatch must apply a 16-interface census under one lock,
// compile once, and fire exactly one program callback (zero on an identical
// repeat census, and one on a subsequent single-link event).
func TestSetLinkHealthBatchCompilesAndPublishesOncePerCensus(t *testing.T) {
	m := NewManager()
	members := make([]MemberSpec, 16)
	for i := 0; i < 16; i++ {
		members[i] = MemberSpec{
			Name:      fmt.Sprintf("m%d", i),
			NextHop:   netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)}),
			Interface: fmt.Sprintf("ge-0/0/%d", i),
			Weight:    1,
		}
	}
	if err := m.ApplyConfig(ProgramConfig{
		Groups: []GroupSpec{{Name: "g-batch", Members: members}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	var pushes int
	var lastSpec ProgramDataplaneSpec
	m.SetDataplaneHooks(func(spec ProgramDataplaneSpec) {
		pushes++
		lastSpec = spec
	}, nil, nil)

	census := make(map[string]bool, 16)
	for i := 0; i < 16; i++ {
		census[fmt.Sprintf("ge-0/0/%d", i)] = i%2 == 0
	}
	m.SetLinkHealthBatch(census)
	if pushes != 1 {
		t.Fatalf("16-interface changed census triggered %d program pushes, want 1 (#20775)", pushes)
	}
	if len(lastSpec.Groups) != 1 || len(lastSpec.Groups[0].Members) != 16 {
		t.Fatalf("pushed spec groups = %+v, want 1 group with 16 members", lastSpec.Groups)
	}

	// Identical repeat census triggers zero callbacks.
	m.SetLinkHealthBatch(census)
	if pushes != 1 {
		t.Fatalf("identical repeat census triggered %d total pushes, want 1 (#20775)", pushes)
	}

	// Subsequent real single-link event still fires one immediate callback.
	m.SetLinkHealth("ge-0/0/1", true)
	if pushes != 2 {
		t.Fatalf("single-link event after batch triggered %d total pushes, want 2", pushes)
	}
}
