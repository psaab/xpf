package frr

// #2607 (referenced-prefix-list residual): a Junos policy-statement term's
// `from prefix-list <PL>` that names a MIXED v4+v6 list used to collapse to a
// SINGLE family (prefixListMatchKW: "ipv6 if any v6 entry, else ip"), emitting
// exactly one of `match ip address prefix-list PL` / `match ipv6 address
// prefix-list PL`. FRR keeps `ip` and `ipv6` prefix-lists in independent
// namespaces, so the OTHER family's entries were written into the config but
// never bound to a match line — every route of that family silently failed the
// term (routing asymmetry / blackhole, no commit error).
//
// The route-filter mixed-family case was already family-split (#2607 base +
// #5702/#5730). THIS closes the issue's own residual: the REFERENCED
// prefix-list. A mixed list is exactly the Junos OR "(in its v4 half) OR (in its
// v6 half)", so it expands (fromPrefixListRefs) into one `ip` ref and one `ipv6`
// ref, each emitted in its own route-map sequence — mirroring the existing #2642
// one-sequence-per-OR-value mechanism. A single-family / undefined / empty list
// yields exactly one ref, so its render is byte-identical to before.
//
// FAIL-ON-REVERT: restore the single-family collapse (fromPrefixListRefs → a
// lone prefixListMatchKW keyword) and the IPv4 half of every mixed referenced
// list loses its `match ip address` line — TestFromPrefixListMixed_BindsBothFamilies_2607
// and the co-resident v4-route-filter access-list assertion go RED.

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// mixedFromPrefixListPO builds a one-term policy "p"/"t1" whose action is
// termAction ("accept" → permit, "reject" → deny), referencing prefix-list
// "mixed" (v4 10.0.0.0/8 + v6 2001:db8::/32), optionally co-resident with a
// route-filter of family rfFamily ("" none, "v4" 10.1.0.0/16, "v6"
// 2001:db8:1::/48 — both intentionally NON-disjoint with the mixed list so a
// same-family route genuinely matches, exercising the fix rather than an
// incidental empty intersection).
func mixedFromPrefixListPO(termAction, rfFamily string) *config.PolicyOptionsConfig {
	term := &config.PolicyTerm{
		Name:       "t1",
		PrefixList: []string{"mixed"},
		Action:     termAction,
	}
	switch rfFamily {
	case "v4":
		term.RouteFilters = []*config.RouteFilter{{Prefix: "10.1.0.0/16", MatchType: "orlonger"}}
	case "v6":
		term.RouteFilters = []*config.RouteFilter{{Prefix: "2001:db8:1::/48", MatchType: "orlonger"}}
	}
	return &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"mixed": {Name: "mixed", Prefixes: []string{"10.0.0.0/8", "2001:db8::/32"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"p": {Name: "p", Terms: []*config.PolicyTerm{term}},
		},
	}
}

// TestFromPrefixListMixed_BindsBothFamilies_2607 is the core assertion: a mixed
// referenced list alone must emit BOTH family match lines, in SEPARATE
// sequences, each against the family-correct FRR prefix-list object.
func TestFromPrefixListMixed_BindsBothFamilies_2607(t *testing.T) {
	m := New()
	got := m.generatePolicyOptions(mixedFromPrefixListPO("accept", ""))

	// Both family match lines must appear (the crux — pre-#2607 only ipv6 did).
	if !strings.Contains(got, " match ip address prefix-list mixed\n") {
		t.Errorf("mixed from-prefix-list: missing the IPv4 matcher — every v4 route silently fails the term:\n%s", got)
	}
	if !strings.Contains(got, " match ipv6 address prefix-list mixed\n") {
		t.Errorf("mixed from-prefix-list: missing the IPv6 matcher:\n%s", got)
	}
	// FRR ANDs match clauses within one index, so the two families cannot share
	// a sequence — they live in two separate sequences.
	seqV4 := routeMapSequenceContaining(got, "p", " match ip address prefix-list mixed\n")
	seqV6 := routeMapSequenceContaining(got, "p", " match ipv6 address prefix-list mixed\n")
	if seqV4 == "" || seqV6 == "" || seqV4 == seqV6 {
		t.Errorf("mixed from-prefix-list: the ip and ipv6 matchers must be in DISTINCT route-map sequences (FRR ANDs within one index):\n%s", got)
	}
	// The family-correct FRR prefix-list objects exist under the shared name.
	if !strings.Contains(got, "ip prefix-list mixed seq 5 permit 10.0.0.0/8\n") {
		t.Errorf("mixed from-prefix-list: missing the v4 prefix-list object:\n%s", got)
	}
	if !strings.Contains(got, "ipv6 prefix-list mixed seq 10 permit 2001:db8::/32\n") {
		t.Errorf("mixed from-prefix-list: missing the v6 prefix-list object:\n%s", got)
	}
}

// TestFromPrefixListMixed_Deny_2607 proves the split preserves the term action:
// a `then reject` term renders BOTH families as `deny` sequences.
func TestFromPrefixListMixed_Deny_2607(t *testing.T) {
	m := New()
	got := m.generatePolicyOptions(mixedFromPrefixListPO("reject", ""))

	seqV4 := routeMapSequenceContaining(got, "p", " match ip address prefix-list mixed\n")
	seqV6 := routeMapSequenceContaining(got, "p", " match ipv6 address prefix-list mixed\n")
	if seqV4 == "" || seqV6 == "" {
		t.Fatalf("deny mixed from-prefix-list: both family matchers must be emitted:\n%s", got)
	}
	if !strings.HasPrefix(seqV4, "route-map p deny ") {
		t.Errorf("deny mixed from-prefix-list: v4 sequence must be a `deny`:\n%s", seqV4)
	}
	if !strings.HasPrefix(seqV6, "route-map p deny ") {
		t.Errorf("deny mixed from-prefix-list: v6 sequence must be a `deny`:\n%s", seqV6)
	}
}

// TestFromPrefixListMixed_CoResidentV4RouteFilter_2607 (updated for #19330)
// proves Junos OR / longest-match unification when a mixed v4+v6 prefix-list
// shares a term with a v4 route-filter:
//   - v4 sequence (`_v4`): unifies `10.1.0.0/16 orlonger` + `10.0.0.0/8 exact`
//     into one inline IPv4 prefix-list under #16762 longest-match.
//   - v6 sequence (`_v6`): carries `2001:db8::/32 exact` in its own inline
//     IPv6 prefix-list (NO cross-family AND-NOMATCH, NO legacy ACL).
func TestFromPrefixListMixed_CoResidentV4RouteFilter_2607(t *testing.T) {
	m := New()
	got := m.generatePolicyOptions(mixedFromPrefixListPO("accept", "v4"))
	v4Name := inlinePrefixListName("p", "p", "t1", "_v4")
	v6Name := inlinePrefixListName("p", "p", "t1", "_v6")

	if strings.Contains(got, "access-list ") {
		t.Errorf("co-resident v4 rf must not emit legacy AND access-lists (#19330):\n%s", got)
	}
	seqV4 := routeMapSequenceContaining(got, "p", " match ip address prefix-list "+v4Name+"\n")
	if seqV4 == "" || strings.Contains(seqV4, "match ipv6 ") {
		t.Fatalf("co-resident v4 rf: missing clean v4 sequence:\n%s", got)
	}
	seqV6 := routeMapSequenceContaining(got, "p", " match ipv6 address prefix-list "+v6Name+"\n")
	if seqV6 == "" || strings.Contains(seqV6, "match ip ") {
		t.Fatalf("co-resident v4 rf: missing clean v6 sequence:\n%s", got)
	}
	for route, want := range map[string]string{
		"10.0.0.0/8":      "permit",
		"10.1.0.0/16":     "permit",
		"10.1.2.0/24":     "permit",
		"2001:db8::/32":   "permit",
		"2001:db8:1::/48": "deny",
	} {
		if verdict, _ := evalRouteMap19330(t, got, "p", evalRoute19330{prefix: route}); verdict != want {
			t.Errorf("route %s = %s, want %s\n%s", route, verdict, want, got)
		}
	}
}

// TestFromPrefixListMixed_CoResidentV6RouteFilter_2607 (updated for #19330) is
// the mirror: a co-resident v6 route-filter unifies with the mixed list's v6
// half in `_v6`, while the v4 half matches cleanly in `_v4`.
func TestFromPrefixListMixed_CoResidentV6RouteFilter_2607(t *testing.T) {
	m := New()
	got := m.generatePolicyOptions(mixedFromPrefixListPO("accept", "v6"))
	v4Name := inlinePrefixListName("p", "p", "t1", "_v4")
	v6Name := inlinePrefixListName("p", "p", "t1", "_v6")

	if strings.Contains(got, "access-list ") {
		t.Errorf("co-resident v6 rf must not emit legacy AND access-lists (#19330):\n%s", got)
	}
	seqV4 := routeMapSequenceContaining(got, "p", " match ip address prefix-list "+v4Name+"\n")
	if seqV4 == "" || strings.Contains(seqV4, "match ipv6 ") {
		t.Fatalf("co-resident v6 rf: missing clean v4 sequence:\n%s", got)
	}
	seqV6 := routeMapSequenceContaining(got, "p", " match ipv6 address prefix-list "+v6Name+"\n")
	if seqV6 == "" || strings.Contains(seqV6, "match ip ") {
		t.Fatalf("co-resident v6 rf: missing clean v6 sequence:\n%s", got)
	}
	for route, want := range map[string]string{
		"10.0.0.0/8":      "permit",
		"10.1.0.0/16":     "deny",
		"2001:db8::/32":   "permit",
		"2001:db8:1::/48": "permit",
		"2001:db8:1::/64": "permit",
	} {
		if verdict, _ := evalRouteMap19330(t, got, "p", evalRoute19330{prefix: route}); verdict != want {
			t.Errorf("route %s = %s, want %s\n%s", route, verdict, want, got)
		}
	}
}

// TestPrefixListFamilies_2607 unit-tests the per-family SSOT that drives both
// the renderer and the collision precheck.
func TestPrefixListFamilies_2607(t *testing.T) {
	cases := []struct {
		name     string
		prefixes []string
		want     []string
	}{
		{"v4-only", []string{"10.0.0.0/8", "172.16.0.0/12"}, []string{"ip"}},
		{"v6-only", []string{"2001:db8::/32"}, []string{"ipv6"}},
		{"mixed", []string{"10.0.0.0/8", "2001:db8::/32"}, []string{"ip", "ipv6"}},
		{"mixed-v6-first", []string{"2001:db8::/32", "10.0.0.0/8"}, []string{"ip", "ipv6"}}, // order is fixed ip-before-ipv6
		{"empty", nil, []string{"ip"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var pl *config.PrefixList
			if tc.prefixes != nil {
				pl = &config.PrefixList{Name: tc.name, Prefixes: tc.prefixes}
			}
			got := prefixListFamilies(pl)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("prefixListFamilies(%v) = %v, want %v", tc.prefixes, got, tc.want)
			}
		})
	}
	// nil list defaults to IPv4 (fail-closed, no panic).
	if got := prefixListFamilies(nil); len(got) != 1 || got[0] != "ip" {
		t.Errorf("prefixListFamilies(nil) = %v, want [ip]", got)
	}
}

// TestFromPrefixListEmpty_FailClosed_2607 proves an undefined/empty referenced
// list does not panic. #14136: the dangling match is now skipped (accept
// emits no sequence and falls through) instead of emitting an undefined
// reference FRR resolves to NOMATCH.
func TestFromPrefixListEmpty_FailClosed_2607(t *testing.T) {
	m := New()
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{}, // "ghost" undefined
		PolicyStatements: map[string]*config.PolicyStatement{
			"p": {Name: "p", Terms: []*config.PolicyTerm{
				{Name: "t1", PrefixList: []string{"ghost"}, Action: "accept"},
			}},
		},
	}
	got := m.generatePolicyOptions(po)
	if strings.Contains(got, "address prefix-list ghost") {
		t.Errorf("undefined from-prefix-list: must NOT emit a dangling matcher:\n%s", got)
	}
	if strings.Contains(got, "route-map p permit") {
		t.Errorf("undefined from-prefix-list accept must not degrade to a permit:\n%s", got)
	}
}

// TestRouteFilterACLNameCollision_MixedPerFamily_2607 (updated for #19330)
// verifies the inline prefix-list reserved-namespace precheck accepts clean
// mixed + single-family lists and fails closed on reserved-namespace intrusion.
func TestRouteFilterACLNameCollision_MixedPerFamily_2607(t *testing.T) {
	ok := &config.PolicyOptionsConfig{PrefixLists: map[string]*config.PrefixList{
		"mixed":  {Name: "mixed", Prefixes: []string{"10.0.0.0/8", "2001:db8::/32"}},
		"v4only": {Name: "v4only", Prefixes: []string{"192.0.2.0/24"}},
		"v6only": {Name: "v6only", Prefixes: []string{"2001:db8:aaaa::/48"}},
	}}
	if err := inlinePrefixListNameCollision(ok); err != nil {
		t.Errorf("clean mixed + single-family lists must not collide: %v", err)
	}
	bad := &config.PolicyOptionsConfig{PrefixLists: map[string]*config.PrefixList{
		"x" + inlinePrefixListNamespace + "y": {
			Name:     "x" + inlinePrefixListNamespace + "y",
			Prefixes: []string{"10.0.0.0/8", "2001:db8::/32"},
		},
	}}
	if err := inlinePrefixListNameCollision(bad); err == nil {
		t.Error("a mixed prefix-list intruding on the reserved inline namespace must be rejected (fail-closed)")
	}
}
