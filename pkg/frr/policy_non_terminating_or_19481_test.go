package frr

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func parseNamedRouteMap19481(t *testing.T, rendered, mapName string) ([]routeMapSequence17867, map[string]communityList17867) {
	t.Helper()
	var seqs []routeMapSequence17867
	var current *routeMapSequence17867
	lists := make(map[string]communityList17867)
	headerPrefix := "route-map " + frrName(mapName) + " "
	for _, line := range strings.Split(rendered, "\n") {
		if strings.HasPrefix(line, "bgp community-list ") {
			fields := strings.Fields(strings.TrimPrefix(line, "bgp community-list "))
			if len(fields) >= 4 && fields[2] == "permit" {
				list := lists[fields[1]]
				list.kind = fields[0]
				list.entries = append(list.entries, strings.Join(fields[3:], " "))
				lists[fields[1]] = list
			}
			continue
		}
		if strings.HasPrefix(line, headerPrefix) {
			fields := strings.Fields(line)
			if len(fields) != 4 {
				t.Fatalf("malformed route-map header %q", line)
			}
			if current != nil {
				seqs = append(seqs, *current)
			}
			n, err := strconv.Atoi(fields[3])
			if err != nil {
				t.Fatalf("malformed sequence number in %q: %v", line, err)
			}
			current = &routeMapSequence17867{seq: n, action: fields[2], gotoSeq: -1}
			continue
		}
		if strings.HasPrefix(line, "route-map ") && current != nil {
			seqs = append(seqs, *current)
			current = nil
			continue
		}
		if current == nil {
			continue
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "exit":
			seqs = append(seqs, *current)
			current = nil
		case strings.HasPrefix(trimmed, "match "):
			current.matches = append(current.matches, trimmed)
		case strings.HasPrefix(trimmed, "set "):
			current.sets = append(current.sets, trimmed)
		case strings.HasPrefix(trimmed, "on-match goto "):
			n, err := strconv.Atoi(strings.TrimPrefix(trimmed, "on-match goto "))
			if err != nil {
				t.Fatalf("malformed goto in %q: %v", trimmed, err)
			}
			current.gotoSeq = n
		case trimmed == "on-match next":
			current.next = true
		}
	}
	if current != nil {
		seqs = append(seqs, *current)
	}
	seen := make(map[int]bool, len(seqs))
	for _, s := range seqs {
		if seen[s.seq] {
			t.Fatalf("duplicate sequence %d in route-map %s\n%s", s.seq, mapName, rendered)
		}
		seen[s.seq] = true
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i].seq < seqs[j].seq })
	return seqs, lists
}

func assertValidGotoTargets19481(t *testing.T, rendered string, seqs []routeMapSequence17867) {
	t.Helper()
	present := make(map[int]bool, len(seqs))
	for _, s := range seqs {
		present[s.seq] = true
	}
	for _, s := range seqs {
		if s.action == "deny" && (s.next || s.gotoSeq >= 0) {
			t.Fatalf("deny sequence %d must not carry continuation\n%s", s.seq, rendered)
		}
		if s.gotoSeq >= 0 {
			if s.gotoSeq <= s.seq {
				t.Fatalf("sequence %d goto %d must point strictly forward\n%s", s.seq, s.gotoSeq, rendered)
			}
			if !present[s.gotoSeq] {
				t.Fatalf("sequence %d goto %d targets missing sequence\n%s", s.seq, s.gotoSeq, rendered)
			}
		}
	}
}

// TestNonTerminatingSingleAlternativeKeepsOnMatchNext19481 is the positive
// control: a single-variant non-terminating term retains `on-match next` (no
// unnecessary `on-match goto`) and still chains into the next term once.
func TestNonTerminatingSingleAlternativeKeepsOnMatchNext19481(t *testing.T) {
	got, seqs, lists := renderPolicy17867(t, []*config.PolicyTerm{
		{
			Name:               "single",
			FromCommunity:      []string{"C1"},
			ASPathPrepend:      []string{"65001"},
			HasLocalPreference: true,
			LocalPreference:    180,
		},
		{
			Name:      "accept-all",
			HasMetric: true,
			Metric:    42,
			Action:    "accept",
		},
	})
	if len(seqs) != 3 { // seq 10, seq 20, trailing default 30
		t.Fatalf("got %d sequences, want 3\n%s", len(seqs), got)
	}
	if !seqs[0].next || seqs[0].gotoSeq >= 0 {
		t.Fatalf("single-variant non-terminating term must keep on-match next (next=%v goto=%d)\n%s",
			seqs[0].next, seqs[0].gotoSeq, got)
	}
	result, applied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{communities: "65000:1"})
	want := []string{
		"set local-preference 180",
		"set as-path prepend 65001",
		"set metric 42",
	}
	if result != "permit" || strings.Join(applied, "|") != strings.Join(want, "|") {
		t.Fatalf("single-variant evaluation = (%s, %v), want (permit, %v)\n%s", result, applied, want, got)
	}
}

// TestNonTerminatingORMultiTermActionsAndNextTerm19481 verifies exact single
// execution per term across all modifying actions (as-path-prepend,
// local-preference, metric, community add/delete, and `then next term`),
// chaining across consecutive multi-variant terms into a terminating accept.
func TestNonTerminatingORMultiTermActionsAndNextTerm19481(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		Communities: map[string]*config.CommunityDef{
			"C1":  {Name: "C1", Members: []string{"65000:1"}},
			"C2":  {Name: "C2", Members: []string{"65000:2"}},
			"DEL": {Name: "DEL", Members: []string{"65000:99"}},
		},
		PrefixLists: map[string]*config.PrefixList{
			"PL1": {Name: "PL1", Prefixes: []string{"10.0.0.0/8"}},
			"PL2": {Name: "PL2", Prefixes: []string{"10.0.0.0/8"}},
		},
		ASPaths: map[string]*config.ASPathDef{
			"AP1": {Name: "AP1", Regex: "65000"},
			"AP2": {Name: "AP2", Regex: "65000"},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"P": {
				Name: "P",
				Terms: []*config.PolicyTerm{
					{
						Name:               "t1-comm-modify",
						FromCommunity:      []string{"C1", "C2"},
						ASPathPrepend:      []string{"65001", "65001"},
						HasLocalPreference: true,
						LocalPreference:    200,
						CommunityDelete:    []string{"DEL"},
						CommunityOp:        "add",
						CommunityAdd:       "65000:10",
					},
					{
						Name:          "t2-next-term",
						PrefixList:    []string{"PL1", "PL2"},
						FromASPath:    []string{"AP1", "AP2"},
						ASPathPrepend: []string{"65002"},
						HasMetric:     true,
						Metric:        75,
						NextTerm:      true,
					},
					{
						Name:   "t3-accept",
						Action: "accept",
					},
				},
				DefaultAction: "reject",
			},
		},
	}

	got := New().generatePolicyOptions(po)
	seqs, lists := parseNamedRouteMap19481(t, got, "P")
	assertValidGotoTargets19481(t, got, seqs)

	// t1 occupies 10, 20 -> goto 30; t2 occupies 30, 40, 50, 60 -> goto 70;
	// t3 occupies 70 (accept); default reject occupies 80.
	if len(seqs) != 8 {
		t.Fatalf("got %d sequences, want 8\n%s", len(seqs), got)
	}
	for _, i := range []int{0, 1} {
		if seqs[i].gotoSeq != 30 || seqs[i].next {
			t.Fatalf("t1 seq %d continuation = (goto=%d, next=%v), want goto 30\n%s",
				seqs[i].seq, seqs[i].gotoSeq, seqs[i].next, got)
		}
	}
	for _, i := range []int{2, 3, 4, 5} {
		if seqs[i].gotoSeq != 70 || seqs[i].next {
			t.Fatalf("t2 seq %d continuation = (goto=%d, next=%v), want goto 70\n%s",
				seqs[i].seq, seqs[i].gotoSeq, seqs[i].next, got)
		}
	}

	// Route matching ALL alternatives in BOTH t1 and t2 must execute each
	// term's action set exactly once and then hit t3 accept.
	routeAll := routeInput17867{
		communities:  "65000:1 65000:2",
		otherMatches: allOtherMatches17867(seqs, true),
	}
	result, applied := evaluateRouteMapActions17867(seqs, lists, routeAll)
	wantAll := []string{
		"set local-preference 200",
		"set comm-list DEL delete",
		"set community 65000:10 additive",
		"set as-path prepend 65001 65001",
		"set metric 75",
		"set as-path prepend 65002",
	}
	if result != "permit" || strings.Join(applied, "|") != strings.Join(wantAll, "|") {
		t.Fatalf("both terms overlapping = (%s, %v), want (permit, %v)\n%s", result, applied, wantAll, got)
	}

	// Route matching t1 (C2 only) but missing t2 still executes t1 once and
	// reaches t3 accept without executing t2's actions.
	routeT1Only := routeInput17867{
		communities:  "65000:2",
		otherMatches: allOtherMatches17867(seqs, false),
	}
	result, applied = evaluateRouteMapActions17867(seqs, lists, routeT1Only)
	wantT1 := []string{
		"set local-preference 200",
		"set comm-list DEL delete",
		"set community 65000:10 additive",
		"set as-path prepend 65001 65001",
	}
	if result != "permit" || strings.Join(applied, "|") != strings.Join(wantT1, "|") {
		t.Fatalf("t1-only route = (%s, %v), want (permit, %v)\n%s", result, applied, wantT1, got)
	}
}

// TestTerminatingAndNextPolicyORControls19481 verifies terminating accept/reject
// terms emit no on-match continuation (stopping on the first match with single
// action execution) and next-policy terms jump directly to the policy escape.
func TestTerminatingAndNextPolicyORControls19481(t *testing.T) {
	t.Run("accept-term", func(t *testing.T) {
		got, seqs, lists := renderPolicy17867(t, []*config.PolicyTerm{
			{
				Name:          "t-accept",
				FromCommunity: []string{"C1", "C2"},
				ASPathPrepend: []string{"65001"},
				Action:        "accept",
			},
			{
				Name:          "unreachable-for-match",
				ASPathPrepend: []string{"65099"},
				Action:        "accept",
			},
		})
		for _, s := range seqs[:2] {
			if s.next || s.gotoSeq >= 0 {
				t.Fatalf("terminating accept variant %d must not carry on-match (next=%v goto=%d)\n%s",
					s.seq, s.next, s.gotoSeq, got)
			}
		}
		result, applied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{communities: "65000:1 65000:2"})
		if result != "permit" || strings.Join(applied, "|") != "set as-path prepend 65001" {
			t.Fatalf("terminating accept = (%s, %v), want (permit, [set as-path prepend 65001])\n%s", result, applied, got)
		}
	})

	t.Run("reject-term", func(t *testing.T) {
		got, seqs, lists := renderPolicy17867(t, []*config.PolicyTerm{
			{
				Name:       "t-reject",
				PrefixList: []string{"PL", "PL2"},
				Action:     "reject",
			},
			{
				Name:          "later-accept",
				ASPathPrepend: []string{"65099"},
				Action:        "accept",
			},
		})
		assertValidGotoTargets19481(t, got, seqs)
		result, applied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{
			otherMatches: allOtherMatches17867(seqs, true),
		})
		if result != "deny" || len(applied) != 0 {
			t.Fatalf("terminating reject = (%s, %v), want (deny, [])\n%s", result, applied, got)
		}
	})

	t.Run("next-policy-term", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			Communities: map[string]*config.CommunityDef{
				"C1": {Name: "C1", Members: []string{"65000:1"}},
				"C2": {Name: "C2", Members: []string{"65000:2"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"A": {
					Name: "A",
					Terms: []*config.PolicyTerm{
						{
							Name:          "escape",
							FromCommunity: []string{"C1", "C2"},
							ASPathPrepend: []string{"65001"},
							NextPolicy:    true,
						},
						{
							Name:          "skipped-in-A",
							ASPathPrepend: []string{"65099"},
							Action:        "reject",
						},
					},
					DefaultAction: "reject",
				},
				"B": {
					Name: "B",
					Terms: []*config.PolicyTerm{
						{
							Name:          "b-accept",
							ASPathPrepend: []string{"65002"},
							Action:        "accept",
						},
					},
				},
			},
		}
		got := New().generatePolicyOptions(po) + New().renderComposedRouteMap(po, "CHAIN", []string{"A", "B"})
		seqs, lists := parseNamedRouteMap19481(t, got, "CHAIN")
		assertValidGotoTargets19481(t, got, seqs)
		result, applied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{communities: "65000:1 65000:2"})
		want := []string{"set as-path prepend 65001", "set as-path prepend 65002"}
		if result != "permit" || strings.Join(applied, "|") != strings.Join(want, "|") {
			t.Fatalf("next-policy OR = (%s, %v), want (permit, %v)\n%s", result, applied, want, got)
		}
	})
}

// TestNonTerminatingVariantCountMatchesEmissionWithDanglingAndMixedFamily19481
// pins that bodyVariantCount matches the actual emitted sequence span across
// mixed-family route-filters (including a dangling family), mixed v4+v6
// prefix-lists, dangling OR entries, and aliased vs distinct protocols.
func TestNonTerminatingVariantCountMatchesEmissionWithDanglingAndMixedFamily19481(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		Communities: map[string]*config.CommunityDef{
			"C1": {Name: "C1", Members: []string{"65000:1"}},
			"C2": {Name: "C2", Members: []string{"65000:2"}},
		},
		PrefixLists: map[string]*config.PrefixList{
			"PL_MIXED": {Name: "PL_MIXED", Prefixes: []string{"10.0.0.0/8", "2001:db8::/32"}},
			"PL_PARTIAL": {
				Name:     "PL_PARTIAL",
				Prefixes: []string{"10.0.0.0/8", "2001:db8::zzzz/32"},
			},
		},
	}

	cases := []struct {
		name         string
		term         *config.PolicyTerm
		wantVariants int
		wantGoto     bool
	}{
		{
			name: "mixed-route-filter-both-valid",
			term: &config.PolicyTerm{
				Name: "t1",
				RouteFilters: []*config.RouteFilter{
					{Prefix: "10.0.0.0/8", MatchType: "orlonger"},
					{Prefix: "2001:db8::/32", MatchType: "orlonger"},
				},
				ASPathPrepend: []string{"65001"},
			},
			wantVariants: 2,
			wantGoto:     true,
		},
		{
			name: "mixed-route-filter-v4-dangling-single-v6",
			term: &config.PolicyTerm{
				Name: "t1",
				RouteFilters: []*config.RouteFilter{
					{Prefix: "not-a-v4-prefix", MatchType: "exact"},
					{Prefix: "2001:db8::/32", MatchType: "orlonger"},
				},
				ASPathPrepend: []string{"65001"},
			},
			wantVariants: 1,
			wantGoto:     false,
		},
		{
			name: "mixed-route-filter-v4-dangling-two-communities",
			term: &config.PolicyTerm{
				Name:          "t1",
				FromCommunity: []string{"C1", "C2"},
				RouteFilters: []*config.RouteFilter{
					{Prefix: "not-a-v4-prefix", MatchType: "exact"},
					{Prefix: "2001:db8::/32", MatchType: "orlonger"},
				},
				ASPathPrepend: []string{"65001"},
			},
			wantVariants: 2,
			wantGoto:     true,
		},
		{
			name: "mixed-prefix-list-expands-to-two-families",
			term: &config.PolicyTerm{
				Name:          "t1",
				PrefixList:    []string{"PL_MIXED"},
				ASPathPrepend: []string{"65001"},
			},
			wantVariants: 2,
			wantGoto:     true,
		},
		{
			name: "partial-dangling-prefix-list-single-valid-family",
			term: &config.PolicyTerm{
				Name:          "t1",
				PrefixList:    []string{"PL_PARTIAL"},
				ASPathPrepend: []string{"65001"},
			},
			wantVariants: 1,
			wantGoto:     false,
		},
		{
			name: "one-valid-one-dangling-community",
			term: &config.PolicyTerm{
				Name:          "t1",
				FromCommunity: []string{"C1", "MISSING"},
				ASPathPrepend: []string{"65001"},
			},
			wantVariants: 1,
			wantGoto:     false,
		},
		{
			name: "aliased-protocols-collapse-to-one",
			term: &config.PolicyTerm{
				Name:          "t1",
				FromProtocols: []string{"direct", "connected"},
				ASPathPrepend: []string{"65001"},
			},
			wantVariants: 1,
			wantGoto:     false,
		},
		{
			name: "distinct-protocols-expand-to-two",
			term: &config.PolicyTerm{
				Name:          "t1",
				FromProtocols: []string{"bgp", "ospf2"},
				ASPathPrepend: []string{"65001"},
			},
			wantVariants: 2,
			wantGoto:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps := &config.PolicyStatement{
				Name: "P",
				Terms: []*config.PolicyTerm{
					tc.term,
					{Name: "t2", Action: "accept"},
				},
				DefaultAction: "reject",
			}
			got := New().renderRouteMapForPolicy(po, "P", ps, "deny")
			seqs, _ := parseNamedRouteMap19481(t, got, "P")
			assertValidGotoTargets19481(t, got, seqs)
			// Expect wantVariants for t1 + 1 for t2 + 1 for trailing default.
			if len(seqs) != tc.wantVariants+2 {
				t.Fatalf("got %d sequences, want %d\n%s", len(seqs), tc.wantVariants+2, got)
			}
			t2Seq := seqs[tc.wantVariants].seq
			for i := 0; i < tc.wantVariants; i++ {
				if tc.wantGoto {
					if seqs[i].gotoSeq != t2Seq || seqs[i].next {
						t.Fatalf("variant %d continuation = (goto=%d, next=%v), want goto %d (t2)\n%s",
							seqs[i].seq, seqs[i].gotoSeq, seqs[i].next, t2Seq, got)
					}
				} else {
					if !seqs[i].next || seqs[i].gotoSeq >= 0 {
						t.Fatalf("single variant %d continuation = (goto=%d, next=%v), want on-match next\n%s",
							seqs[i].seq, seqs[i].gotoSeq, seqs[i].next, got)
					}
				}
			}
		})
	}
}

// TestNonTerminatingORRelocateContinuationAndSiblingConsumers19481 verifies
// that sibling consumers (composed BGP chain, QNH metric policy with startSeq
// > 10, and OR-composed redistribute maps via relocateContinuation16868 in both
// standard and cluster-static modes) preserve exact goto targets and single
// action execution per term.
func TestNonTerminatingORRelocateContinuationAndSiblingConsumers19481(t *testing.T) {
	t.Run("composed-bgp-chain", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			Communities: map[string]*config.CommunityDef{
				"C1": {Name: "C1", Members: []string{"65000:1"}},
				"C2": {Name: "C2", Members: []string{"65000:2"}},
			},
			PrefixLists: map[string]*config.PrefixList{
				"PL1": {Name: "PL1", Prefixes: []string{"10.0.0.0/8"}},
				"PL2": {Name: "PL2", Prefixes: []string{"10.0.0.0/8"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"A": {
					Name: "A",
					Terms: []*config.PolicyTerm{
						{
							Name:          "a1",
							FromCommunity: []string{"C1", "C2"},
							ASPathPrepend: []string{"65001"},
						},
					},
				},
				"B": {
					Name: "B",
					Terms: []*config.PolicyTerm{
						{
							Name:          "b1",
							PrefixList:    []string{"PL1", "PL2"},
							ASPathPrepend: []string{"65002"},
						},
						{
							Name:   "b2",
							Action: "accept",
						},
					},
				},
			},
		}
		got := New().generatePolicyOptions(po) + New().renderComposedRouteMap(po, "CHAIN", []string{"A", "B"})
		seqs, lists := parseNamedRouteMap19481(t, got, "CHAIN")
		assertValidGotoTargets19481(t, got, seqs)
		result, applied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{
			communities:  "65000:1 65000:2",
			otherMatches: allOtherMatches17867(seqs, true),
		})
		want := []string{"set as-path prepend 65001", "set as-path prepend 65002"}
		if result != "permit" || strings.Join(applied, "|") != strings.Join(want, "|") {
			t.Fatalf("composed chain = (%s, %v), want (permit, %v)\n%s", result, applied, want, got)
		}
	})

	t.Run("qnh-metric-policy-nonzero-start-seq", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"PL1": {Name: "PL1", Prefixes: []string{"10.0.0.0/8"}},
				"PL2": {Name: "PL2", Prefixes: []string{"10.0.0.0/8"}},
			},
		}
		ps := &config.PolicyStatement{
			Name: "STATIC-EXP",
			Terms: []*config.PolicyTerm{
				{
					Name:          "t1",
					FromProtocols: []string{"static"},
					PrefixList:    []string{"PL1", "PL2"},
					ASPathPrepend: []string{"65001"},
				},
				{
					Name:   "t2",
					Action: "accept",
				},
			},
			DefaultAction: "reject",
		}
		scope := &qnhMetricScope11447{
			routes: []qnhMetricRoute11447{
				{destination: "10.1.0.0/24", destinationList: "QNH_DST_1", metric: 100},
				{destination: "10.2.0.0/24", destinationList: "QNH_DST_2", metric: 200},
			},
		}
		got := New().renderQNHMetricPolicyMap11447(po, "QNH-MAP", ps, scope)
		seqs, lists := parseNamedRouteMap19481(t, got, "QNH-MAP")
		assertValidGotoTargets19481(t, got, seqs)
		// Metric rules occupy 10, 20; t1 occupies 30, 40 -> must goto 50 (t2).
		if len(seqs) != 6 {
			t.Fatalf("got %d sequences, want 6\n%s", len(seqs), got)
		}
		for _, idx := range []int{2, 3} {
			if seqs[idx].gotoSeq != 50 {
				t.Fatalf("QNH policy variant seq %d goto = %d, want 50\n%s", seqs[idx].seq, seqs[idx].gotoSeq, got)
			}
		}
		other := allOtherMatches17867(seqs, false)
		other["match ip address prefix-list PL1"] = true
		other["match ip address prefix-list PL2"] = true
		result, applied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{otherMatches: other})
		if result != "permit" || strings.Join(applied, "|") != "set as-path prepend 65001" {
			t.Fatalf("QNH policy evaluation = (%s, %v), want (permit, [set as-path prepend 65001])\n%s", result, applied, got)
		}
	})

	t.Run("relocateContinuation16868-direct", func(t *testing.T) {
		kept := []redistOrSeqSpan16868{{seq: 10}, {seq: 20}, {seq: 30}}
		if got := relocateContinuation16868(" on-match goto 30", 40, 50, kept, 0, 80, false); got != " on-match goto 70" {
			t.Fatalf("relocateContinuation16868 shifted goto = %q, want %q", got, " on-match goto 70")
		}
		if got := relocateContinuation16868(" on-match goto 30", 40, 60, kept, 1, 80, true); got != " on-match goto 70" {
			t.Fatalf("relocateContinuation16868 final-chain goto = %q, want %q", got, " on-match goto 70")
		}
	})

	for _, clusterMode := range []bool{false, true} {
		t.Run(fmt.Sprintf("redist-or-composed-cluster-%v", clusterMode), func(t *testing.T) {
			po := &config.PolicyOptionsConfig{
				PrefixLists: map[string]*config.PrefixList{
					"PL1":   {Name: "PL1", Prefixes: []string{"10.0.0.0/8"}},
					"PL2":   {Name: "PL2", Prefixes: []string{"10.0.0.0/8"}},
					"OTHER": {Name: "OTHER", Prefixes: []string{"192.0.2.0/24"}},
				},
				PolicyStatements: map[string]*config.PolicyStatement{
					"CHAIN0": {
						Name: "CHAIN0",
						Terms: []*config.PolicyTerm{
							{
								Name:          "mark0",
								FromProtocols: []string{"static"},
								PrefixList:    []string{"PL1", "PL2"},
								ASPathPrepend: []string{"65001"},
							},
							{
								Name:       "only-other",
								PrefixList: []string{"OTHER"},
								Action:     "accept",
							},
						},
					},
					"CHAIN1": {
						Name: "CHAIN1",
						Terms: []*config.PolicyTerm{
							{
								Name:          "mark1",
								FromProtocols: []string{"static"},
								PrefixList:    []string{"PL1", "PL2"},
								ASPathPrepend: []string{"65002"},
							},
							{
								Name:   "accept1",
								Action: "accept",
							},
						},
					},
				},
			}

			got := New().renderRedistOrComposedMap16868(po, "REDIST-OR", [][]string{{"CHAIN0"}, {"CHAIN1"}}, "static", redistVariantBGP16864, clusterMode)
			seqs, lists := parseNamedRouteMap19481(t, got, "REDIST-OR")
			assertValidGotoTargets19481(t, got, seqs)
			// Verify existing redist parser invariants (strictly increasing,
			// forward gotos, no deny continuations) hold too.
			_ = parseOrSeqs16868(t, got, "REDIST-OR")

			// A route matching BOTH PL1 and PL2 (and NOT OTHER or cluster tag)
			// runs CHAIN0's mark0 ONCE, jumps past its sibling variant to
			// only-other (misses), hits CHAIN0's demoted fallback -> CHAIN1,
			// runs CHAIN1's mark1 ONCE, jumps past its sibling variant to
			// accept1, and permits.
			other := allOtherMatches17867(seqs, false)
			other["match ip address prefix-list PL1"] = true
			other["match ip address prefix-list PL2"] = true
			result, applied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{otherMatches: other})
			want := []string{"set as-path prepend 65001", "set as-path prepend 65002"}
			if result != "permit" || strings.Join(applied, "|") != strings.Join(want, "|") {
				t.Fatalf("redist OR composed (cluster=%v) = (%s, %v), want (permit, %v)\n%s",
					clusterMode, result, applied, want, got)
			}
			if clusterMode {
				tagged := allOtherMatches17867(seqs, false)
				tagged["match tag 2500"] = true
				tagged["match ip address prefix-list PL1"] = true
				tagged["match ip address prefix-list PL2"] = true
				tagRes, tagApplied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{otherMatches: tagged})
				if tagRes != "deny" || len(tagApplied) != 0 {
					t.Fatalf("cluster tagged route = (%s, %v), want (deny, [])\n%s", tagRes, tagApplied, got)
				}
			}
		})
	}
}

// TestDenyConflictActionNeverEmitsContinuation19481 pins that a tolerant-load
// deny-forced conflicting/unknown action (e.g. Action="bogus" with
// NextTerm=true) never emits `on-match next` or `on-match goto` on any `deny`
// sequence, including mixed-family terms where a dangling group emits a bare
// deny-all sequence.
func TestDenyConflictActionNeverEmitsContinuation19481(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		Communities: map[string]*config.CommunityDef{
			"C1": {Name: "C1", Members: []string{"65000:1"}},
			"C2": {Name: "C2", Members: []string{"65000:2"}},
		},
	}
	cases := []struct {
		name string
		term *config.PolicyTerm
	}{
		{
			name: "ordinary-or-communities",
			term: &config.PolicyTerm{
				Name:          "conflict-or",
				FromCommunity: []string{"C1", "C2"},
				Action:        "bogus",
				NextTerm:      true,
				ASPathPrepend: []string{"65001"},
			},
		},
		{
			name: "mixed-family-v4-dangling",
			term: &config.PolicyTerm{
				Name:          "conflict-mixed-dangling",
				FromCommunity: []string{"C1", "C2"},
				RouteFilters: []*config.RouteFilter{
					{Prefix: "not-a-v4-prefix", MatchType: "exact"},
					{Prefix: "2001:db8::/32", MatchType: "orlonger"},
				},
				Action:        "bogus",
				NextTerm:      true,
				ASPathPrepend: []string{"65001"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps := &config.PolicyStatement{
				Name: "P",
				Terms: []*config.PolicyTerm{
					tc.term,
					{Name: "t2", Action: "accept"},
				},
				DefaultAction: "reject",
			}
			got := New().renderRouteMapForPolicy(po, "P", ps, "deny")
			seqs, _ := parseNamedRouteMap19481(t, got, "P")
			assertValidGotoTargets19481(t, got, seqs)
			if strings.Contains(got, "on-match next") || strings.Contains(got, "on-match goto") {
				t.Fatalf("deny-forced conflicting term must not emit any on-match continuation\n%s", got)
			}
			// Every sequence belonging to tc.term (all before t2 permit and
			// trailing default deny) must be deny.
			if len(seqs) < 4 {
				t.Fatalf("expected >=4 sequences, got %d\n%s", len(seqs), got)
			}
			for _, s := range seqs[:len(seqs)-2] {
				if s.action != "deny" {
					t.Fatalf("expected deny for conflicting term seq %d, got %s\n%s", s.seq, s.action, got)
				}
			}
		})
	}
}

// TestNonTerminatingORLastTermBeforeDefaultAndCarvedExport19481 verifies a
// multi-variant non-terminating term as the final term of a standalone policy
// jumps directly to the trailing default (explicit accept/reject) or to the
// #15157 carved BGP export tail, applying actions once.
func TestNonTerminatingORLastTermBeforeDefaultAndCarvedExport19481(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		Communities: map[string]*config.CommunityDef{
			"C1": {Name: "C1", Members: []string{"65000:1"}},
			"C2": {Name: "C2", Members: []string{"65000:2"}},
		},
	}

	for _, tc := range []struct {
		name           string
		defaultAction  string
		trailingAction string
		wantResult     string
	}{
		{name: "explicit-accept-default", defaultAction: "accept", trailingAction: "permit", wantResult: "permit"},
		{name: "explicit-reject-default", defaultAction: "reject", trailingAction: "deny", wantResult: "deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps := &config.PolicyStatement{
				Name: "P",
				Terms: []*config.PolicyTerm{
					{
						Name:          "final-or",
						FromCommunity: []string{"C1", "C2"},
						ASPathPrepend: []string{"65001"},
					},
				},
				DefaultAction: tc.defaultAction,
			}
			poCopy := *po
			poCopy.PolicyStatements = map[string]*config.PolicyStatement{"P": ps}
			got := New().generatePolicyOptions(&poCopy)
			seqs, lists := parseNamedRouteMap19481(t, got, "P")
			assertValidGotoTargets19481(t, got, seqs)
			if len(seqs) != 3 { // 10, 20 -> goto 30 (default)
				t.Fatalf("got %d sequences, want 3\n%s", len(seqs), got)
			}
			for _, i := range []int{0, 1} {
				if seqs[i].gotoSeq != 30 {
					t.Fatalf("variant seq %d goto = %d, want 30 (trailing default)\n%s", seqs[i].seq, seqs[i].gotoSeq, got)
				}
			}
			result, applied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{communities: "65000:1 65000:2"})
			if result != tc.wantResult || strings.Join(applied, "|") != "set as-path prepend 65001" {
				t.Fatalf("last-term default = (%s, %v), want (%s, [set as-path prepend 65001])\n%s",
					result, applied, tc.wantResult, got)
			}
		})
	}

	t.Run("carved-bgp-export-tail", func(t *testing.T) {
		ps := &config.PolicyStatement{
			Name: "EXP",
			Terms: []*config.PolicyTerm{
				{
					Name:          "final-or",
					FromCommunity: []string{"C1", "C2"},
					ASPathPrepend: []string{"65001"},
				},
			},
		}
		got := New().generatePolicyOptions(po) + New().renderRouteMapForPolicyExport15157(po, "EXP", ps, "permit", true)
		seqs, lists := parseNamedRouteMap19481(t, got, "EXP")
		assertValidGotoTargets19481(t, got, seqs)
		// 10, 20 (OR variants -> goto 30), 30 (carved permit match source-protocol bgp), 40 (carved deny).
		if len(seqs) != 4 {
			t.Fatalf("got %d sequences, want 4\n%s", len(seqs), got)
		}
		for _, i := range []int{0, 1} {
			if seqs[i].gotoSeq != 30 {
				t.Fatalf("carved export variant seq %d goto = %d, want 30\n%s", seqs[i].seq, seqs[i].gotoSeq, got)
			}
		}
		bgpResult, bgpApplied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{
			communities:  "65000:1 65000:2",
			otherMatches: map[string]bool{"match source-protocol bgp": true},
		})
		if bgpResult != "permit" || strings.Join(bgpApplied, "|") != "set as-path prepend 65001" {
			t.Fatalf("carved BGP route = (%s, %v), want (permit, [set as-path prepend 65001])\n%s",
				bgpResult, bgpApplied, got)
		}
		nonBGPResult, nonBGPApplied := evaluateRouteMapActions17867(seqs, lists, routeInput17867{
			communities:  "65000:1 65000:2",
			otherMatches: map[string]bool{"match source-protocol bgp": false},
		})
		if nonBGPResult != "deny" || strings.Join(nonBGPApplied, "|") != "set as-path prepend 65001" {
			t.Fatalf("carved non-BGP route = (%s, %v), want (deny, [set as-path prepend 65001])\n%s",
				nonBGPResult, nonBGPApplied, got)
		}
	})
}
