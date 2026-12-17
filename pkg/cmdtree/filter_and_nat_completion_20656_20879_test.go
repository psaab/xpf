package cmdtree

import (
	"fmt"
	"sort"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func candidateNames20656(cands []Candidate) []string {
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.Name
	}
	sort.Strings(out)
	return out
}

// TestShowFirewallFilterCompletionSlot20656 verifies #20656:
// at the empty required filter-name slot of `show firewall filter <TAB>`, both
// unfiltered and authorization-filtered walks must offer permitted inet, inet6,
// and bridge filter names (not `effective`/`family`), and after a filter name
// is supplied they must offer `effective`/`family` and never a second name.
func TestShowFirewallFilterCompletionSlot20656(t *testing.T) {
	cfg := &config.Config{
		Firewall: config.FirewallConfig{
			FiltersInet:   map[string]*config.FirewallFilter{"f-v4": {Name: "f-v4"}},
			FiltersInet6:  map[string]*config.FirewallFilter{"f-v6": {Name: "f-v6"}},
			FiltersBridge: map[string]*config.FirewallFilter{"f-br": {Name: "f-br"}},
		},
	}

	t.Run("unfiltered_empty_slot_offers_all_filter_names", func(t *testing.T) {
		got := candidateNames20656(CompleteFromTreeWithDesc(OperationalTree, []string{"show", "firewall", "filter"}, "", cfg))
		want := []string{"f-br", "f-v4", "f-v6"}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("empty filter slot candidates = %v, want %v (#20656)", got, want)
		}
	})

	t.Run("unfiltered_after_name_offers_only_modifiers", func(t *testing.T) {
		got := candidateNames20656(CompleteFromTreeWithDesc(OperationalTree, []string{"show", "firewall", "filter", "f-v4"}, "", cfg))
		want := []string{"effective", "family"}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("post-filter-name candidates = %v, want %v (#20656)", got, want)
		}
	})

	t.Run("authorized_empty_slot_filters_by_config_rules", func(t *testing.T) {
		confRules := compileRules19371(t, `^firewall family (inet6 filter f-v6|bridge filter f-br)$`, true, "", false)
		got := candidateNames20656(CompleteFromTreeWithDescAuth(
			OperationalTree,
			[]string{"show", "firewall", "filter"},
			"",
			cfg,
			confRules, true,
			config.CompiledLoginRegexes{}, false,
		))
		want := []string{"f-br", "f-v6"}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("authorized empty filter slot = %v, want %v (#20656)", got, want)
		}

		// After a filter name, only modifiers are offered.
		gotAfter := candidateNames20656(CompleteFromTreeWithDescAuth(
			OperationalTree,
			[]string{"show", "firewall", "filter", "f-v6"},
			"",
			cfg,
			confRules, true,
			config.CompiledLoginRegexes{}, false,
		))
		wantAfter := []string{"effective", "family"}
		if fmt.Sprint(gotAfter) != fmt.Sprint(wantAfter) {
			t.Fatalf("authorized post-filter-name = %v, want %v (#20656)", gotAfter, wantAfter)
		}
	})
}

// TestNATRuleAuthzCompletionScalesLinearly20879 verifies #20879:
// restricted completion of source and destination NAT rules indexes owning
// config paths once per request so rule visits scale linearly (N -> 2N) while
// preserving shared-name authorization decisions, nil entries, and direction
// isolation.
func TestNATRuleAuthzCompletionScalesLinearly20879(t *testing.T) {
	buildNATConfig := func(n int) *config.Config {
		srcRules := make([]*config.NATRule, 0, n+2)
		dstRules := make([]*config.NATRule, 0, n+2)
		srcRules = append(srcRules, nil)
		dstRules = append(dstRules, nil)
		for i := 0; i < n; i++ {
			srcRules = append(srcRules, &config.NATRule{Name: fmt.Sprintf("r-%03d", i)})
			dstRules = append(dstRules, &config.NATRule{Name: fmt.Sprintf("r-%03d", i)})
		}
		return &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					Source: []*config.NATRuleSet{
						nil,
						{Name: "rs-allow", Rules: srcRules},
						{Name: "rs-deny", Rules: []*config.NATRule{{Name: "shared-rule"}}},
						{Name: "rs-allow-2", Rules: []*config.NATRule{{Name: "shared-rule"}}},
					},
					Destination: &config.DestinationNATConfig{
						RuleSets: []*config.NATRuleSet{
							nil,
							{Name: "rs-allow", Rules: dstRules},
							{Name: "rs-deny", Rules: []*config.NATRule{{Name: "shared-rule"}}},
							{Name: "rs-allow-2", Rules: []*config.NATRule{{Name: "shared-rule"}}},
						},
					},
				},
			},
		}
	}

	confRules := compileRules19371(t, `^security nat (source|destination) rule-set rs-allow`, true, `rs-deny`, true)

	for _, tc := range []struct {
		name  string
		words []string
		isSrc bool
	}{
		{name: "source", words: []string{"show", "security", "nat", "source", "rule"}, isSrc: true},
		{name: "destination", words: []string{"show", "security", "nat", "destination", "rule"}, isSrc: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgN := buildNATConfig(20)
			var cacheN completionAuthzCache
			candsN := completeFromTreeWithDescAuthCached(
				OperationalTree, tc.words, "", cfgN,
				confRules, true, config.CompiledLoginRegexes{}, false, &cacheN,
			)

			cfg2N := buildNATConfig(40)
			var cache2N completionAuthzCache
			cands2N := completeFromTreeWithDescAuthCached(
				OperationalTree, tc.words, "", cfg2N,
				confRules, true, config.CompiledLoginRegexes{}, false, &cache2N,
			)

			dynamicOnly := func(cands []Candidate) []Candidate {
				var out []Candidate
				for _, c := range cands {
					if c.Desc == "(configured)" {
						out = append(out, c)
					}
				}
				return out
			}
			dynN := dynamicOnly(candsN)
			dyn2N := dynamicOnly(cands2N)
			if len(dynN) != 20 || len(dyn2N) != 40 {
				t.Fatalf("%s dynamic candidates len = %d/%d, want 20/40 (shared-rule must be denied via rs-deny)",
					tc.name, len(dynN), len(dyn2N))
			}
			for _, c := range dynN {
				if c.Name == "shared-rule" {
					t.Fatalf("%s shared-rule leaked despite denied owning rule-set rs-deny", tc.name)
				}
			}

			visitsN, visits2N := cacheN.destNATVisits, cache2N.destNATVisits
			if tc.isSrc {
				visitsN, visits2N = cacheN.sourceNATVisits, cache2N.sourceNATVisits
			}
			// Expect exact single-pass counts: (N + 1 nil + 2 shared) = 23 and 43.
			if visitsN != 23 || visits2N != 43 {
				t.Fatalf("%s rule visits = %d (N=20) / %d (N=40), want linear 23 / 43 (#20879)",
					tc.name, visitsN, visits2N)
			}
		})
	}
}
