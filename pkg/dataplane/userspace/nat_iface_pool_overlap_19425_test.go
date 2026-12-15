package userspace

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// #19425: two distinct source-NAT rule-sets (and a source-NAT rule-set vs a
// NAT64 rule-set) may legally share a bare rule name (e.g. "r1"). Overlap
// quarantine and AppliedNATSnapshotVerdicts must key by (kind, rule-set, rule)
// so quarantining one overlapping rule never disarms a healthy sibling sharing
// its bare name.

func TestReportInterfaceSNATOverlapSameBareNameDifferentRuleSets19425(t *testing.T) {
	snap := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{wanUnit()},
		SourceNAT: []SourceNATRuleSnapshot{
			{RuleSet: "rs-iface", Name: "r1", InterfaceMode: true},
			{RuleSet: "rs-a", Name: "r1", PoolName: "p-overlap", PoolAddresses: []string{overlapEgress}},
			{RuleSet: "rs-b", Name: "r1", PoolName: "p-clean", PoolAddresses: []string{"198.51.100.7"}},
		},
	}

	reportInterfaceSNATPoolOverlaps(snap)

	if snap.SourceNAT[0].PoolUnusable {
		t.Fatalf("interface-mode rule rs-iface/r1 marked PoolUnusable=%v reason=%q",
			snap.SourceNAT[0].PoolUnusable, snap.SourceNAT[0].PoolUnusableReason)
	}
	if !snap.SourceNAT[1].PoolUnusable || snap.SourceNAT[1].PoolUnusableReason != poolUnusableReasonIfaceOverlap {
		t.Fatalf("overlapping rule rs-a/r1 = (%v, %q), want (true, %q)",
			snap.SourceNAT[1].PoolUnusable, snap.SourceNAT[1].PoolUnusableReason, poolUnusableReasonIfaceOverlap)
	}
	if snap.SourceNAT[2].PoolUnusable || snap.SourceNAT[2].PoolUnusableReason != "" {
		t.Fatalf("healthy sibling rs-b/r1 falsely quarantined = (%v, %q), want (false, \"\")",
			snap.SourceNAT[2].PoolUnusable, snap.SourceNAT[2].PoolUnusableReason)
	}

	// Both overlapping in different rule-sets: detector must emit TWO findings
	// (not deduped by bare rule name) and quarantine both.
	snapBoth := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{wanUnit()},
		SourceNAT: []SourceNATRuleSnapshot{
			{RuleSet: "rs-iface", Name: "iface", InterfaceMode: true},
			{RuleSet: "rs-a", Name: "r1", PoolName: "p-a", PoolAddresses: []string{overlapEgress}},
			{RuleSet: "rs-b", Name: "r1", PoolName: "p-b", PoolAddresses: []string{overlapEgress}},
		},
	}
	findings := detectInterfaceSNATPoolOverlaps(snapBoth)
	if len(findings) != 2 {
		t.Fatalf("detectInterfaceSNATPoolOverlaps(both) = %d findings %+v, want 2", len(findings), findings)
	}
	if findings[0].PoolRuleSet != "rs-a" || findings[1].PoolRuleSet != "rs-b" {
		t.Fatalf("findings rule-sets = (%q, %q), want (rs-a, rs-b)", findings[0].PoolRuleSet, findings[1].PoolRuleSet)
	}
	reportInterfaceSNATPoolOverlaps(snapBoth)
	if !snapBoth.SourceNAT[1].PoolUnusable || !snapBoth.SourceNAT[2].PoolUnusable {
		t.Fatalf("both overlapping siblings must be quarantined: rs-a=%v rs-b=%v",
			snapBoth.SourceNAT[1].PoolUnusable, snapBoth.SourceNAT[2].PoolUnusable)
	}

	// Same (RuleSet, Name) duplicate (lenient-load shape): an InterfaceMode
	// row or an Off / empty-PoolAddresses row sharing the exact same key as
	// an overlapping pool row must NOT be stamped PoolUnusable.
	for _, rs := range []string{"", "rs-dup"} {
		snapDup := &ConfigSnapshot{
			Interfaces: []InterfaceSnapshot{wanUnit()},
			SourceNAT: []SourceNATRuleSnapshot{
				{RuleSet: rs, Name: "r1", InterfaceMode: true},
				{RuleSet: rs, Name: "r1", Off: true},
				{RuleSet: rs, Name: "r1", PoolName: "p-overlap", PoolAddresses: []string{overlapEgress}},
			},
		}
		reportInterfaceSNATPoolOverlaps(snapDup)
		if snapDup.SourceNAT[0].PoolUnusable {
			t.Fatalf("ruleset=%q: InterfaceMode row sharing key with overlapping pool row was marked PoolUnusable (%q)",
				rs, snapDup.SourceNAT[0].PoolUnusableReason)
		}
		if snapDup.SourceNAT[1].PoolUnusable {
			t.Fatalf("ruleset=%q: Off/empty-pool row sharing key with overlapping pool row was marked PoolUnusable (%q)",
				rs, snapDup.SourceNAT[1].PoolUnusableReason)
		}
		if !snapDup.SourceNAT[2].PoolUnusable || snapDup.SourceNAT[2].PoolUnusableReason != poolUnusableReasonIfaceOverlap {
			t.Fatalf("ruleset=%q: overlapping pool row = (%v, %q), want (true, %q)",
				rs, snapDup.SourceNAT[2].PoolUnusable, snapDup.SourceNAT[2].PoolUnusableReason, poolUnusableReasonIfaceOverlap)
		}
	}
}

func TestBuilderQuarantinesOnlyOverlappingRuleSetSameBareName19425(t *testing.T) {
	defer stubLinkSnapshot5619(t, map[string]int{"ge-0-0-2": 42})()

	cfg := &config.Config{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/2": {Name: "ge-0/0/2", Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, Addresses: []string{overlapEgress + "/24"}},
		}},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"wan": {Name: "wan", Interfaces: []string{"ge-0/0/2.0"}},
	}
	cfg.Security.NAT.SourcePools = map[string]*config.NATPool{
		"p-overlap": {Name: "p-overlap", Addresses: []string{overlapEgress}},
		"p-clean":   {Name: "p-clean", Addresses: []string{"198.51.100.7"}},
	}
	cfg.Security.NAT.Source = []*config.NATRuleSet{
		{Name: "rs-iface", FromZone: "lan", ToZone: "wan", Rules: []*config.NATRule{{
			Name: "r1",
			Then: config.NATThen{Type: config.NATSource, Interface: true},
		}}},
		{Name: "rs-a", FromZone: "lan", ToZone: "wan", Rules: []*config.NATRule{{
			Name: "r1",
			Then: config.NATThen{Type: config.NATSource, PoolName: "p-overlap"},
		}}},
		{Name: "rs-b", FromZone: "dmz", ToZone: "wan", Rules: []*config.NATRule{{
			Name: "r1",
			Then: config.NATThen{Type: config.NATSource, PoolName: "p-clean"},
		}}},
	}

	snap := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 1, 0)

	byKey := map[SourceNATRuleKey]SourceNATRuleSnapshot{}
	for _, r := range snap.SourceNAT {
		byKey[SourceNATRuleKey{RuleSet: r.RuleSet, Rule: r.Name}] = r
	}
	if len(byKey) != 3 {
		t.Fatalf("expected 3 rule-set-qualified SourceNAT rows, got %d (%+v)", len(byKey), snap.SourceNAT)
	}
	bad := byKey[SourceNATRuleKey{RuleSet: "rs-a", Rule: "r1"}]
	if !bad.PoolUnusable || bad.PoolUnusableReason != poolUnusableReasonIfaceOverlap {
		t.Fatalf("rs-a/r1 = (%v, %q), want (true, %q)", bad.PoolUnusable, bad.PoolUnusableReason, poolUnusableReasonIfaceOverlap)
	}
	good := byKey[SourceNATRuleKey{RuleSet: "rs-b", Rule: "r1"}]
	if good.PoolUnusable || good.PoolUnusableReason != "" {
		t.Fatalf("rs-b/r1 falsely quarantined = (%v, %q), want (false, \"\")", good.PoolUnusable, good.PoolUnusableReason)
	}
	iface := byKey[SourceNATRuleKey{RuleSet: "rs-iface", Rule: "r1"}]
	if iface.PoolUnusable {
		t.Fatalf("rs-iface/r1 marked PoolUnusable=true")
	}

	// RuleSet is serialized as `rule_set` (#19734) so Rust can bind shared-pool
	// PCP grants to their originating `<rule_set>/<name>`, while the Go struct
	// field name itself (`RuleSet`) must never appear on the JSON wire.
	raw, err := json.Marshal(bad)
	if err != nil {
		t.Fatalf("json.Marshal(SourceNATRuleSnapshot): %v", err)
	}
	if !strings.Contains(string(raw), `"rule_set":"rs-a"`) || strings.Contains(string(raw), "RuleSet") {
		t.Fatalf("unexpected RuleSet JSON wire encoding: %s", raw)
	}
}

func TestReportInterfaceSNATOverlapIsolatesSourceNATAndNAT64SameName19425(t *testing.T) {
	// SourceNAT overlaps; same-named NAT64 rule-set has a disjoint pool.
	snap1 := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{wanUnit()},
		SourceNAT: []SourceNATRuleSnapshot{
			{RuleSet: "rs-iface", Name: "iface", InterfaceMode: true},
			{RuleSet: "rs-a", Name: "shared", PoolName: "p-bad", PoolAddresses: []string{overlapEgress}},
			{RuleSet: "", Name: "shared", PoolName: "p-bad-legacy", PoolAddresses: []string{overlapEgress}},
		},
		NAT64: []NAT64RuleSnapshot{
			{Name: "shared", Prefix: "64:ff9b::/96", PoolName: "p-n64-clean", PoolAddresses: []string{"198.51.100.9"}},
		},
	}
	reportInterfaceSNATPoolOverlaps(snap1)
	if !snap1.SourceNAT[1].PoolUnusable || !snap1.SourceNAT[2].PoolUnusable {
		t.Fatalf("overlapping SourceNAT rows must be quarantined: %+v", snap1.SourceNAT)
	}
	if snap1.NAT64[0].PoolUnusable {
		t.Fatalf("healthy NAT64 rule-set \"shared\" falsely quarantined by SourceNAT finding: %+v", snap1.NAT64[0])
	}

	// NAT64 overlaps; same-named SourceNAT rules (qualified and legacy) are disjoint.
	snap2 := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{wanUnit()},
		SourceNAT: []SourceNATRuleSnapshot{
			{RuleSet: "rs-iface", Name: "iface", InterfaceMode: true},
			{RuleSet: "rs-a", Name: "shared", PoolName: "p-clean", PoolAddresses: []string{"198.51.100.7"}},
			{RuleSet: "", Name: "shared", PoolName: "p-clean-legacy", PoolAddresses: []string{"198.51.100.8"}},
		},
		NAT64: []NAT64RuleSnapshot{
			{Name: "shared", Prefix: "64:ff9b::/96", PoolName: "p-n64-bad", PoolAddresses: []string{overlapEgress}},
		},
	}
	reportInterfaceSNATPoolOverlaps(snap2)
	if !snap2.NAT64[0].PoolUnusable || snap2.NAT64[0].PoolUnusableReason != poolUnusableReasonIfaceOverlap {
		t.Fatalf("overlapping NAT64 rule-set = (%v, %q), want (true, %q)",
			snap2.NAT64[0].PoolUnusable, snap2.NAT64[0].PoolUnusableReason, poolUnusableReasonIfaceOverlap)
	}
	if snap2.SourceNAT[1].PoolUnusable || snap2.SourceNAT[2].PoolUnusable {
		t.Fatalf("healthy SourceNAT rules falsely quarantined by NAT64 finding: %+v", snap2.SourceNAT)
	}

	// Both overlap with the same bare name: detector must emit one source and
	// one nat64 finding rather than deduping them onto one bare key.
	snap3 := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{wanUnit()},
		SourceNAT: []SourceNATRuleSnapshot{
			{RuleSet: "rs-iface", Name: "iface", InterfaceMode: true},
			{RuleSet: "", Name: "shared", PoolName: "p-bad", PoolAddresses: []string{overlapEgress}},
		},
		NAT64: []NAT64RuleSnapshot{
			{Name: "shared", Prefix: "64:ff9b::/96", PoolName: "p-n64-bad", PoolAddresses: []string{overlapEgress}},
		},
	}
	got := detectInterfaceSNATPoolOverlaps(snap3)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings (nat64 + source), got %d: %+v", len(got), got)
	}
	reportInterfaceSNATPoolOverlaps(snap3)
	if !snap3.SourceNAT[1].PoolUnusable || !snap3.NAT64[0].PoolUnusable {
		t.Fatalf("both overlapping source and nat64 rows must be quarantined: src=%v n64=%v",
			snap3.SourceNAT[1].PoolUnusable, snap3.NAT64[0].PoolUnusable)
	}
}

func TestAppliedNATSnapshotVerdictsSameBareNameDifferentRuleSets19425(t *testing.T) {
	snap := &ConfigSnapshot{
		Generation: 5,
		SourceNAT: []SourceNATRuleSnapshot{
			{RuleSet: "rs-a", Name: "r1", PoolName: "p-overlap", PoolUnusable: true, PoolUnusableReason: poolUnusableReasonIfaceOverlap},
			{RuleSet: "rs-b", Name: "r1", PoolName: "p-clean"},
		},
	}
	v := verdictsManager16547(t, snap).AppliedNATSnapshotVerdicts()
	if !v.Available {
		t.Fatal("verdicts unavailable")
	}
	if got := v.SourceNATRuleReason("rs-a", "r1"); got != poolUnusableReasonIfaceOverlap {
		t.Errorf("SourceNATRuleReason(rs-a, r1) = %q, want %q", got, poolUnusableReasonIfaceOverlap)
	}
	if got := v.SourceNATRuleReason("rs-b", "r1"); got != "" {
		t.Errorf("SourceNATRuleReason(rs-b, r1) = %q, want \"\" (healthy sibling)", got)
	}
	if _, bareLeaked := v.SourceNATRules["r1"]; bareLeaked {
		t.Errorf("rule-set-qualified row leaked into bare SourceNATRules map: %+v", v.SourceNATRules)
	}
	if got := v.SourceNATPools["p-overlap"]; got != poolUnusableReasonIfaceOverlap {
		t.Errorf("SourceNATPools[p-overlap] = %q, want %q", got, poolUnusableReasonIfaceOverlap)
	}
	if _, ok := v.SourceNATPools["p-clean"]; ok {
		t.Errorf("clean pool p-clean falsely reported quarantined")
	}

	// Empty rule-set ("", "r1") quarantined must NOT bleed onto ("rs-b", "r1").
	snapEmptyRS := &ConfigSnapshot{
		Generation: 6,
		SourceNAT: []SourceNATRuleSnapshot{
			{RuleSet: "", Name: "r1", PoolName: "p-overlap", PoolUnusable: true, PoolUnusableReason: poolUnusableReasonIfaceOverlap},
			{RuleSet: "rs-b", Name: "r1", PoolName: "p-clean"},
		},
	}
	v2 := verdictsManager16547(t, snapEmptyRS).AppliedNATSnapshotVerdicts()
	if got := v2.SourceNATRuleReason("", "r1"); got != poolUnusableReasonIfaceOverlap {
		t.Errorf("SourceNATRuleReason(\"\", r1) = %q, want %q", got, poolUnusableReasonIfaceOverlap)
	}
	if got := v2.SourceNATRuleReason("rs-b", "r1"); got != "" {
		t.Errorf("empty-ruleset quarantine bled onto (rs-b, r1): %q", got)
	}

	// Legacy synthetic fixture fallback: only bare SourceNATRules populated.
	legacy := AppliedNATSnapshotVerdicts{
		Available:      true,
		SourceNATRules: map[string]string{"r1": poolUnusableReasonIfaceOverlap},
	}
	if got := legacy.SourceNATRuleReason("rs-any", "r1"); got != poolUnusableReasonIfaceOverlap {
		t.Errorf("legacy fallback SourceNATRuleReason = %q, want %q", got, poolUnusableReasonIfaceOverlap)
	}
}

func TestLinkRefreshAndRevalidatePreserveRuleSetQuarantineIsolation19425(t *testing.T) {
	cfg := &config.Config{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/2": {Name: "ge-0/0/2", Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, Addresses: []string{overlapEgress + "/24"}},
		}},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"wan": {Name: "wan", Interfaces: []string{"ge-0/0/2.0"}},
	}
	cfg.Security.NAT.SourcePools = map[string]*config.NATPool{
		"p-overlap": {Name: "p-overlap", Addresses: []string{overlapEgress}},
		"p-clean":   {Name: "p-clean", Addresses: []string{"198.51.100.7"}},
		"p-n64":     {Name: "p-n64", Addresses: []string{"198.51.100.9"}},
	}
	cfg.Security.NAT.Source = []*config.NATRuleSet{
		{Name: "rs-iface", FromZone: "lan", ToZone: "wan", Rules: []*config.NATRule{{
			Name: "r1",
			Then: config.NATThen{Type: config.NATSource, Interface: true},
		}}},
		{Name: "rs-a", FromZone: "lan", ToZone: "wan", Rules: []*config.NATRule{{
			Name: "r1",
			Then: config.NATThen{Type: config.NATSource, PoolName: "p-overlap"},
		}}},
		{Name: "rs-b", FromZone: "dmz", ToZone: "wan", Rules: []*config.NATRule{{
			Name: "r1",
			Then: config.NATThen{Type: config.NATSource, PoolName: "p-clean"},
		}}},
	}
	cfg.Security.NAT.NAT64 = []*config.NAT64RuleSet{
		{Name: "r1", Prefix: "64:ff9b::/96", SourcePool: "p-n64"},
	}

	assertIsolated := func(t *testing.T, where string, snap *ConfigSnapshot) {
		t.Helper()
		var gotA, gotB bool
		for _, r := range snap.SourceNAT {
			switch r.RuleSet {
			case "rs-a":
				gotA = true
				if !r.PoolUnusable || r.PoolUnusableReason != poolUnusableReasonIfaceOverlap {
					t.Fatalf("%s: rs-a/r1 = (%v, %q), want quarantined", where, r.PoolUnusable, r.PoolUnusableReason)
				}
			case "rs-b":
				gotB = true
				if r.PoolUnusable {
					t.Fatalf("%s: healthy sibling rs-b/r1 falsely quarantined (%q)", where, r.PoolUnusableReason)
				}
			case "rs-iface":
				if r.PoolUnusable {
					t.Fatalf("%s: interface-mode rs-iface/r1 marked unusable", where)
				}
			}
		}
		if !gotA || !gotB {
			t.Fatalf("%s: missing expected SourceNAT rows (gotA=%v gotB=%v)", where, gotA, gotB)
		}
		if len(snap.NAT64) != 1 || snap.NAT64[0].PoolUnusable {
			t.Fatalf("%s: healthy same-named NAT64 rule-set r1 falsely quarantined: %+v", where, snap.NAT64)
		}
	}

	// Leg 1: RefreshInterfaceRowsForLink (manager_link_refresh.go).
	m, _, setLink := interfaceLinkRefreshManager11530(t, cfg, "ge-0-0-2", 17, 1500)
	assertIsolated(t, "seed", m.lastSnapshot)
	for i := range m.lastSnapshot.SourceNAT {
		m.lastSnapshot.SourceNAT[i].PoolUnusable = false
		m.lastSnapshot.SourceNAT[i].PoolUnusableReason = ""
	}
	setLink(29, 9000)
	published, err := m.RefreshInterfaceRowsForLink(cfg, "ge-0-0-2")
	if err != nil || !published {
		t.Fatalf("RefreshInterfaceRowsForLink = (%t, %v), want publish", published, err)
	}
	assertIsolated(t, "link-refresh", m.lastSnapshot)

	// Leg 1b: RefreshInterfaceRowsForLink must detach next.NAT64 before
	// reportInterfaceSNATPoolOverlaps stamps PoolUnusable so the prior
	// retained NAT64 backing array is never mutated in place.
	m.lastSnapshot.NAT64[0].PoolAddresses = []string{overlapEgress}
	m.lastSnapshot.NAT64[0].PoolUnusable = false
	m.lastSnapshot.NAT64[0].PoolUnusableReason = ""
	retainedRefreshNAT64 := m.lastSnapshot.NAT64
	setLink(31, 9000)
	published, err = m.RefreshInterfaceRowsForLink(cfg, "ge-0-0-2")
	if err != nil || !published {
		t.Fatalf("RefreshInterfaceRowsForLink(nat64) = (%t, %v), want publish", published, err)
	}
	if !m.lastSnapshot.NAT64[0].PoolUnusable || m.lastSnapshot.NAT64[0].PoolUnusableReason != poolUnusableReasonIfaceOverlap {
		t.Fatalf("link-refresh NAT64 = (%v, %q), want (true, %q)",
			m.lastSnapshot.NAT64[0].PoolUnusable, m.lastSnapshot.NAT64[0].PoolUnusableReason, poolUnusableReasonIfaceOverlap)
	}
	if retainedRefreshNAT64[0].PoolUnusable {
		t.Fatal("RefreshInterfaceRowsForLink mutated retained NAT64 slice backing array")
	}

	// Leg 2: prepareSnapshotForApply / rebuildDerivedSectionsAfterRevalidate
	// (apply_snapshot_identity_9520.go), including NAT64 slice detachment.
	defer stubLinkSnapshot5619(t, map[string]int{"ge-0-0-2": 17})()
	snap := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 7, 0)
	assertIsolated(t, "full-build", snap)
	for i := range snap.SourceNAT {
		snap.SourceNAT[i].PoolUnusable = false
		snap.SourceNAT[i].PoolUnusableReason = ""
	}
	// Make NAT64 overlap on a separate retained copy to also verify detachment.
	snap.NAT64[0].PoolAddresses = []string{overlapEgress}
	retainedNAT64 := snap.NAT64
	for i := range snap.Interfaces {
		if snap.Interfaces[i].Ifindex == 17 {
			snap.Interfaces[i].Ifindex = 99
		}
	}
	m2 := New()
	m2.prepareSnapshotForApply(snap)
	if !snap.NAT64[0].PoolUnusable {
		t.Fatal("apply-time rebuild did not quarantine overlapping NAT64 rule")
	}
	if retainedNAT64[0].PoolUnusable {
		t.Fatal("apply-time rebuild mutated retained NAT64 slice backing array")
	}
	// Verify rs-b/r1 still stayed usable while rs-a/r1 was quarantined.
	for _, r := range snap.SourceNAT {
		if r.RuleSet == "rs-a" && !r.PoolUnusable {
			t.Fatal("apply-time rebuild lost quarantine on rs-a/r1")
		}
		if r.RuleSet == "rs-b" && r.PoolUnusable {
			t.Fatalf("apply-time rebuild falsely quarantined sibling rs-b/r1 (%q)", r.PoolUnusableReason)
		}
	}
}

// TestSchedulerRepublishRetainsPreparedNAT64Quarantine19425 pins the #15043 /
// #19425 write-back contract for copyPreparedSectionsBack when
// rebuildDerivedSectionsAfterRevalidate detaches snap.NAT64 and stamps
// PoolUnusable=true:
//   - On a successful UpdatePolicyScheduleStateWithLatch republish, the
//     prepared NAT64 slice must be copied back into m.lastSnapshot so
//     m.lastSnapshot.NAT64 reflects the quarantine, the hash invariant
//     snapshotContentHash(m.lastSnapshot) == m.lastSnapshotHash holds, and
//     AppliedNATSnapshotVerdicts reports the NAT64 rule quarantined.
//   - On a failed republish, the retained m.lastSnapshot.NAT64 slice must
//     remain untouched (no in-place mutation of the retained backing array).
func TestSchedulerRepublishRetainsPreparedNAT64Quarantine19425(t *testing.T) {
	origBuild := buildLinkSnapshot
	t.Cleanup(func() { buildLinkSnapshot = origBuild })
	origLookup := linkByNameFn
	t.Cleanup(func() { linkByNameFn = origLookup })
	origXfrm := liveXfrmNetdevs
	t.Cleanup(func() { liveXfrmNetdevs = origXfrm })

	liveIfindex := 17
	buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
		if linuxName == "ge-0-0-2" {
			return liveIfindex, 1500, "", []InterfaceAddressSnapshot{{
				Family: "inet", Address: overlapEgress + "/24",
			}}
		}
		return 0, 0, "", nil
	}
	linkByNameFn = func(string) (netlink.Link, error) { return nil, errors.New("test link lookup") }
	liveXfrmNetdevs = func() (map[string]bool, error) { return nil, nil }

	cfg := &config.Config{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/2": {Name: "ge-0/0/2", Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, Addresses: []string{overlapEgress + "/24"}},
		}},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"wan": {Name: "wan", Interfaces: []string{"ge-0/0/2.0"}},
	}
	cfg.Security.NAT.SourcePools = map[string]*config.NATPool{
		"p-n64": {Name: "p-n64", Addresses: []string{overlapEgress}},
	}
	cfg.Security.NAT.Source = []*config.NATRuleSet{
		{Name: "rs-iface", FromZone: "lan", ToZone: "wan", Rules: []*config.NATRule{{
			Name: "iface-snat",
			Then: config.NATThen{Type: config.NATSource, Interface: true},
		}}},
	}
	cfg.Security.NAT.NAT64 = []*config.NAT64RuleSet{
		{Name: "n64-overlap", Prefix: "64:ff9b::/96", SourcePool: "p-n64"},
	}

	newSeedManager := func(t *testing.T, hookErr error) (*Manager, []NAT64RuleSnapshot) {
		t.Helper()
		liveIfindex = 17
		seed := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 7, 0)
		// Clear the quarantine on the retained seed and move the live ifindex
		// so prepareSnapshotForApply triggers rebuildDerivedSectionsAfterRevalidate
		// and re-stamps NAT64 quarantine onto the detached publish copy.
		seed.NAT64[0].PoolUnusable = false
		seed.NAT64[0].PoolUnusableReason = ""
		retainedBefore := seed.NAT64
		liveIfindex = 29

		m := New()
		m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
		m.helperStatusCtrlMapHook = &fakeCtrlMap{}
		m.helperStatusBindingsMapHook = &fakeBindingsMap{}
		m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
		m.clearHelperHAStateHook = func() error { return nil }
		m.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion
		m.helperStatusObserved = true
		m.lastSnapshot = seed
		m.generation = 7
		m.publishedSnapshot = 7
		m.publishedPlanKey = snapshotBindingPlanKey(m.lastSnapshot)
		m.markAppliedSnapshotLocked()
		if h, ok := snapshotContentHash(m.lastSnapshot); ok {
			m.lastSnapshotHash = h
		} else {
			t.Fatal("fixture: seed snapshot must hash")
		}
		m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
			if req.Type == "apply_snapshot" && hookErr != nil {
				return hookErr
			}
			return nil
		}
		return m, retainedBefore
	}

	t.Run("success retains prepared NAT64 quarantine and preserves hash invariant", func(t *testing.T) {
		m, retainedBefore := newSeedManager(t, nil)
		if err := m.UpdatePolicyScheduleStateWithLatch(cfg, map[string]bool{}, false); err != nil {
			t.Fatalf("UpdatePolicyScheduleStateWithLatch: %v", err)
		}
		if retainedBefore[0].PoolUnusable {
			t.Fatal("republish mutated prior retained NAT64 backing array in place")
		}
		if !m.lastSnapshot.NAT64[0].PoolUnusable || m.lastSnapshot.NAT64[0].PoolUnusableReason != poolUnusableReasonIfaceOverlap {
			t.Fatalf("m.lastSnapshot.NAT64[0] = (%v, %q), want (true, %q) — copyPreparedSectionsBack must copy NAT64 back",
				m.lastSnapshot.NAT64[0].PoolUnusable, m.lastSnapshot.NAT64[0].PoolUnusableReason, poolUnusableReasonIfaceOverlap)
		}
		if h, ok := snapshotContentHash(m.lastSnapshot); !ok || h != m.lastSnapshotHash {
			t.Fatalf("hash invariant broken: hash(lastSnapshot)=%x ok=%v stored=%x (#15043)", h, ok, m.lastSnapshotHash)
		}
		v := m.AppliedNATSnapshotVerdicts()
		if !v.Available || v.NAT64Rules["n64-overlap"] != poolUnusableReasonIfaceOverlap {
			t.Fatalf("AppliedNATSnapshotVerdicts = %+v, want n64-overlap=%q", v, poolUnusableReasonIfaceOverlap)
		}
	})

	t.Run("failed publish leaves retained NAT64 slice untouched", func(t *testing.T) {
		m, retainedBefore := newSeedManager(t, errors.New("helper rejected"))
		if err := m.UpdatePolicyScheduleStateWithLatch(cfg, map[string]bool{}, false); err == nil {
			t.Fatal("expected publish error")
		}
		if m.lastSnapshot.NAT64[0].PoolUnusable || retainedBefore[0].PoolUnusable {
			t.Fatalf("failed publish mutated retained NAT64 quarantine: last=%v before=%v",
				m.lastSnapshot.NAT64[0].PoolUnusable, retainedBefore[0].PoolUnusable)
		}
	})
}
