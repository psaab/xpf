package config

import (
	"fmt"
	"testing"
)

// TestRouteMapSequenceCountCombinedRouteFilterPrefixList19330 verifies that
// RouteMapSequenceCount counts a term combining `from route-filter` and
// `from prefix-list` by the union of destination families (1 same-family, 2
// dual-stack) rather than multiplying route-filter families by
// TermPrefixListRefCount (#19330).
//
// FAIL-ON-REVERT: pre-#19330 multiplied `fam * TermPrefixListRefCount`, so:
//   - v4 RF + v6 PL returned 1*1 = 1 instead of 2 (under-count!);
//   - v4 RF + 3 v4 PLs returned 1*3 = 3 instead of 1 (over-count!);
//   - mixed RF + 2 mixed PLs returned 2*4 = 8 instead of 2!
func TestRouteMapSequenceCountCombinedRouteFilterPrefixList19330(t *testing.T) {
	po := &PolicyOptionsConfig{
		PrefixLists: map[string]*PrefixList{
			"V4A":   {Name: "V4A", Prefixes: []string{"10.0.0.0/8"}},
			"V4B":   {Name: "V4B", Prefixes: []string{"172.16.0.0/12"}},
			"V4C":   {Name: "V4C", Prefixes: []string{"192.168.0.0/16"}},
			"V6A":   {Name: "V6A", Prefixes: []string{"2001:db8:1::/48"}},
			"MIX1":  {Name: "MIX1", Prefixes: []string{"10.1.0.0/16", "2001:db8:2::/48"}},
			"MIX2":  {Name: "MIX2", Prefixes: []string{"10.2.0.0/16", "2001:db8:3::/48"}},
			"EMPTY": {Name: "EMPTY"},
		},
	}

	cases := []struct {
		name string
		term *PolicyTerm
		want uint64
	}{
		{
			name: "v4 rf + v6 pl is dual-stack (2, not 1*1=1)",
			term: &PolicyTerm{
				Name:         "t1",
				RouteFilters: []*RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
				PrefixList:   []string{"V6A"},
				Action:       "accept",
			},
			want: 2,
		},
		{
			name: "v6 rf + v4 pl is dual-stack (2, not 1*1=1)",
			term: &PolicyTerm{
				Name:         "t1",
				RouteFilters: []*RouteFilter{{Prefix: "2001:db8::/32", MatchType: "orlonger"}},
				PrefixList:   []string{"V4A"},
				Action:       "accept",
			},
			want: 2,
		},
		{
			name: "v4 rf + 3 v4 pls collapses to 1",
			term: &PolicyTerm{
				Name:         "t1",
				RouteFilters: []*RouteFilter{{Prefix: "198.51.100.0/24", MatchType: "exact"}},
				PrefixList:   []string{"V4A", "V4B", "V4C"},
				Action:       "reject",
			},
			want: 1,
		},
		{
			name: "mixed rf + 2 mixed pls collapses to 2",
			term: &PolicyTerm{
				Name: "t1",
				RouteFilters: []*RouteFilter{
					{Prefix: "198.51.100.0/24", MatchType: "exact"},
					{Prefix: "2001:db8::/32", MatchType: "orlonger"},
				},
				PrefixList: []string{"MIX1", "MIX2"},
				Action:     "accept",
			},
			want: 2,
		},
		{
			name: "v6 rf + empty/undefined pl stays 1",
			term: &PolicyTerm{
				Name:         "t1",
				RouteFilters: []*RouteFilter{{Prefix: "2001:db8::/32", MatchType: "orlonger"}},
				PrefixList:   []string{"EMPTY", "MISSING"},
				Action:       "accept",
			},
			want: 1,
		},
		{
			name: "prefix-list-only unchanged (2 mixed pls = 4)",
			term: &PolicyTerm{
				Name:       "t1",
				PrefixList: []string{"MIX1", "MIX2"},
				Action:     "accept",
			},
			want: 4,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps := &PolicyStatement{Name: "P", Terms: []*PolicyTerm{tc.term}}
			if got := RouteMapSequenceCount(po, ps); got != tc.want {
				t.Errorf("RouteMapSequenceCount = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestValidatePolicyRouteMapSequenceBoundCombinedOppositeFamily19330 proves
// the strict admission gate catches an opposite-family combined term that
// doubles past MaxRouteMapSequences (pre-#19330 under-counted it as 1x instead
// of 2x and admitted an FRR-overflowing policy!).
func TestValidatePolicyRouteMapSequenceBoundCombinedOppositeFamily19330(t *testing.T) {
	halfOver := int(MaxRouteMapSequences)/2 + 1 // 3277: 1x fits, 2x = 6554 > 6552!
	comms := make([]string, halfOver)
	commDefs := make(map[string]*CommunityDef, halfOver)
	for i := range comms {
		name := fmt.Sprintf("C%d", i)
		comms[i] = name
		commDefs[name] = &CommunityDef{Name: name, Members: []string{fmt.Sprintf("65000:%d", i+1)}}
	}
	cfg := &Config{
		PolicyOptions: PolicyOptionsConfig{
			Communities: commDefs,
			PrefixLists: map[string]*PrefixList{
				"V6ONLY": {Name: "V6ONLY", Prefixes: []string{"2001:db8::/32"}},
			},
			PolicyStatements: map[string]*PolicyStatement{
				"OVER": {
					Name: "OVER",
					Terms: []*PolicyTerm{{
						Name:          "t1",
						RouteFilters:  []*RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
						PrefixList:    []string{"V6ONLY"},
						FromCommunity: comms,
						Action:        "accept",
					}},
				},
			},
		},
	}
	if err := validatePolicyRouteMapSequenceBoundStrict(cfg); err == nil {
		t.Fatalf("expected strict bound rejection for dual-stack combined term expanding to %d > %d sequences",
			2*halfOver, MaxRouteMapSequences)
	}
}
