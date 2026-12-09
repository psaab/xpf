package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// routeMapSequenceContaining returns the text of the single `route-map <name>
// <action> <seq>` block (up to its `exit`) that contains needle, or "" if no
// sequence contains it. Used to assert that an AND predicate co-resides in the
// SAME sequence as a route-filter match (FRR ANDs match clauses within one
// sequence).
func routeMapSequenceContaining(render, name, needle string) string {
	marker := "route-map " + name + " "
	idx := 0
	for {
		start := strings.Index(render[idx:], marker)
		if start < 0 {
			return ""
		}
		start += idx
		// The sequence body runs to its terminating "exit\n" line.
		rest := render[start:]
		end := strings.Index(rest, "\nexit\n")
		var block string
		if end < 0 {
			block = rest
		} else {
			block = rest[:end+len("\nexit\n")]
		}
		if strings.Contains(block, needle) {
			return block
		}
		idx = start + len(marker)
	}
}

// TestMixedFamilyRouteFilterFromPrefixList_OffFamilyNonMatching_5702 (updated
// for #19330): Junos evaluates `from route-filter` and `from prefix-list` in
// one term as a single destination-prefix OR / longest-match lookup (each
// prefix-list entry acting as `exact`), NEVER logical AND.
//
// The earlier #5702/#5730 design mistakenly forced AND semantics (emitting an
// off-family `match ipv6 address prefix-list` in the v4 sequence so every v4
// route AND-NOMATCHed, and materializing an `ipv6 access-list` in the v6
// sequence). Under #19330:
//   - the v4 sequence carries ONLY the v4 inline route-filter match (so v4
//     routes under 10.0.0.0/8 match and are rejected);
//   - the v6 sequence unifies the v6 route-filter (`2001:db8::/32 orlonger`)
//     and V6ONLY (`2001:db8:aaaa::/48 exact`) into the term's `_v6` inline
//     prefix-list under #16762 longest-match (no `xpf-rf-` access-list, no
//     second `match ipv6 address prefix-list V6ONLY`).
func TestMixedFamilyRouteFilterFromPrefixList_OffFamilyNonMatching_5702(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"V6ONLY": {Name: "V6ONLY", Prefixes: []string{"2001:db8:aaaa::/48"}},
		},
		Communities: map[string]*config.CommunityDef{},
		ASPaths:     map[string]*config.ASPathDef{},
		PolicyStatements: map[string]*config.PolicyStatement{
			"MIX": {Name: "MIX", Terms: []*config.PolicyTerm{
				{
					Name: "t1",
					RouteFilters: []*config.RouteFilter{
						{Prefix: "10.0.0.0/8", MatchType: "orlonger"},    // v4 → splits
						{Prefix: "2001:db8::/32", MatchType: "orlonger"}, // v6 → splits
					},
					PrefixList: []string{"V6ONLY"},
					Action:     "reject",
				},
			}, DefaultAction: "accept"},
		},
	}
	got := New().generatePolicyOptions(po)
	v4Name := inlinePrefixListName("MIX", "MIX", "t1", "_v4")
	v6Name := inlinePrefixListName("MIX", "MIX", "t1", "_v6")

	// The v4 sequence carries ONLY its v4 inline route-filter match (no
	// cross-family AND-NOMATCH against V6ONLY).
	v4seq := routeMapSequenceContaining(got, "MIX", "match ip address prefix-list "+v4Name)
	if v4seq == "" {
		t.Fatalf("expected a v4 route-filter sequence in render:\n%s", got)
	}
	if strings.Contains(v4seq, "match ipv6 ") {
		t.Fatalf("v4 sequence must not AND an off-family ipv6 match (#19330 OR semantics):\n%s", v4seq)
	}
	if strings.Contains(got, "access-list ") || strings.Contains(got, "match ipv6 address prefix-list V6ONLY") {
		t.Fatalf("combined route-filter + prefix-list must unify into inline prefix-lists without legacy ACLs or duplicate matches:\n%s", got)
	}

	// The v6 sequence references the unified `_v6` inline prefix-list laid out
	// with #16762 longest-match (`2001:db8:aaaa::/48` exact + stop before
	// `2001:db8::/32 le 128`).
	v6seq := routeMapSequenceContaining(got, "MIX", "match ipv6 address prefix-list "+v6Name)
	if v6seq == "" {
		t.Fatalf("expected a v6 route-filter sequence in render:\n%s", got)
	}
	v6Lines := prefixListLines16762(t, got, v6Name)
	wantV6 := []string{
		"ipv6 prefix-list " + v6Name + " seq 5 permit 2001:db8:aaaa::/48",
		"ipv6 prefix-list " + v6Name + " seq 10 deny 2001:db8:aaaa::/48 le 128",
		"ipv6 prefix-list " + v6Name + " seq 15 permit 2001:db8::/32 le 128",
	}
	if len(v6Lines) != len(wantV6) {
		t.Fatalf("v6 unified inline list = %v, want %v:\n%s", v6Lines, wantV6, got)
	}
	for i := range wantV6 {
		if v6Lines[i] != wantV6[i] {
			t.Errorf("v6 line %d = %q, want %q", i, v6Lines[i], wantV6[i])
		}
	}
}

// TestMixedFamilyRouteFilterFromPrefixList_V4List_OffFamilyNonMatching_5702
// (updated for #19330): mirror case with a v4-only `from prefix-list` combined
// with mixed-family route-filters. The v6 sequence must NOT carry an off-family
// v4 match, and the v4 inline list unifies `10.0.0.0/8 orlonger` + `192.0.2.0/24 exact`.
func TestMixedFamilyRouteFilterFromPrefixList_V4List_OffFamilyNonMatching_5702(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"V4ONLY": {Name: "V4ONLY", Prefixes: []string{"192.0.2.0/24"}},
		},
		Communities: map[string]*config.CommunityDef{},
		ASPaths:     map[string]*config.ASPathDef{},
		PolicyStatements: map[string]*config.PolicyStatement{
			"MIX": {Name: "MIX", Terms: []*config.PolicyTerm{
				{
					Name: "t1",
					RouteFilters: []*config.RouteFilter{
						{Prefix: "10.0.0.0/8", MatchType: "orlonger"},
						{Prefix: "2001:db8::/32", MatchType: "orlonger"},
					},
					PrefixList: []string{"V4ONLY"},
					Action:     "reject",
				},
			}, DefaultAction: "accept"},
		},
	}
	got := New().generatePolicyOptions(po)
	v4Name := inlinePrefixListName("MIX", "MIX", "t1", "_v4")
	v6Name := inlinePrefixListName("MIX", "MIX", "t1", "_v6")

	v6seq := routeMapSequenceContaining(got, "MIX", "match ipv6 address prefix-list "+v6Name)
	if v6seq == "" {
		t.Fatalf("expected a v6 route-filter sequence in render:\n%s", got)
	}
	if strings.Contains(v6seq, "match ip ") {
		t.Fatalf("v6 sequence must not AND an off-family v4 match (#19330 OR semantics):\n%s", v6seq)
	}
	v4Lines := prefixListLines16762(t, got, v4Name)
	if len(v4Lines) != 2 ||
		!strings.Contains(got, "ip prefix-list "+v4Name+" seq 5 permit 10.0.0.0/8 le 32\n") ||
		!strings.Contains(got, "ip prefix-list "+v4Name+" seq 15 permit 192.0.2.0/24\n") {
		t.Fatalf("v4 inline list must unify route-filter and V4ONLY exact entry:\n%s", got)
	}
}

// TestMixedFamilyRouteFilterNoPrefixList_Unchanged_5702 guards the common case:
// a mixed-family route-filter term with NO `from prefix-list` is byte-identical
// to the pre-#5702 render (the fix only touches the off-family prefix-list
// emission). Both family sequences carry only their own route-filter match.
func TestMixedFamilyRouteFilterNoPrefixList_Unchanged_5702(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{},
		Communities: map[string]*config.CommunityDef{},
		ASPaths:     map[string]*config.ASPathDef{},
		PolicyStatements: map[string]*config.PolicyStatement{
			"MIX": {Name: "MIX", Terms: []*config.PolicyTerm{
				{
					Name: "t1",
					RouteFilters: []*config.RouteFilter{
						{Prefix: "10.0.0.0/8", MatchType: "orlonger"},
						{Prefix: "2001:db8::/32", MatchType: "orlonger"},
					},
					Action: "reject",
				},
			}, DefaultAction: "accept"},
		},
	}
	got := New().generatePolicyOptions(po)
	v4Name := inlinePrefixListName("MIX", "MIX", "t1", "_v4")
	v6Name := inlinePrefixListName("MIX", "MIX", "t1", "_v6")
	// No stray prefix-list AND predicate leaks into either sequence.
	if strings.Contains(got, "prefix-list V6ONLY") || strings.Contains(got, "prefix-list V4ONLY") {
		t.Fatalf("no from-prefix-list configured; render must not emit one:\n%s", got)
	}
	// Exactly the two per-family route-filter matches, nothing else.
	if !strings.Contains(got, "match ip address prefix-list "+v4Name+"\n") ||
		!strings.Contains(got, "match ipv6 address prefix-list "+v6Name+"\n") {
		t.Fatalf("mixed-family split must keep both per-family route-filter matches:\n%s", got)
	}
}
