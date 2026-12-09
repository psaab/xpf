package frr

import (
	"regexp"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19332: Junos standard community wildcards (`65000:*`, `*:100`, `*:*`)
// render as whole-token POSIX EREs in FRR expanded community-lists
// rather than verbatim `65000:*` (which over-matched `174:65000` and
// `165000:100`) or failing regcomp on leading `*`.

func TestCommunityWildcardRenderAndMatch19332(t *testing.T) {
	cases := []struct {
		name    string
		member  string
		wantRE  string
		matches []string
		misses  []string
	}{
		{
			name:   "WILD-ASN",
			member: "65000:*",
			wantRE: "(^|[ ])65000:[0-9]+([ ]|$)",
			matches: []string{
				"65000:7",
				"65000:100",
				"100:1 65000:100",
				"65000:100 65001:200",
			},
			misses: []string{
				"174:65000",
				"666:65000",
				"165000:100",
				"650001:1",
				"65000:",
				"no-export",
				"",
			},
		},
		{
			name:   "WILD-VAL",
			member: "*:100",
			wantRE: "(^|[ ])[0-9]+:100([ ]|$)",
			matches: []string{
				"65000:100",
				"0:100",
				"100:1 65000:100",
				"65000:100 65001:200",
			},
			misses: []string{
				"100:65000",
				"65000:1000",
				"65000:2100",
				":100",
				"no-export",
				"",
			},
		},
		{
			name:   "WILD-ANY",
			member: "*:*",
			wantRE: "(^|[ ])[0-9]+:[0-9]+([ ]|$)",
			matches: []string{
				"65000:100",
				"0:0",
				"100:1 65001:200",
			},
			misses: []string{
				"",
				"65000:",
				":100",
				"65000:1:2",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			po := &config.PolicyOptionsConfig{
				Communities: map[string]*config.CommunityDef{
					tc.name: {Name: tc.name, Members: []string{tc.member}},
				},
			}
			got := New().generatePolicyOptions(po)
			wantLine := "bgp community-list expanded " + tc.name + " permit " + tc.wantRE + "\n"
			if !strings.Contains(got, wantLine) {
				t.Fatalf("missing %q in:\n%s", wantLine, got)
			}
			if strings.Contains(got, "bgp community-list standard "+tc.name+" ") {
				t.Errorf("wildcard rendered as standard list:\n%s", got)
			}
			if strings.Contains(got, "permit "+tc.member+"\n") {
				t.Errorf("raw wildcard %q survived verbatim:\n%s", tc.member, got)
			}
			if strings.Contains(got, "| ") {
				t.Errorf("rendered line carries vty pipe-space:\n%s", got)
			}
			patterns := expandedPatterns16788(t, got, tc.name)
			if len(patterns) != 1 {
				t.Fatalf("%s rendered %d expanded patterns %q, want 1", tc.name, len(patterns), patterns)
			}
			re, err := regexp.CompilePOSIX(patterns[0])
			if err != nil {
				t.Fatalf("CompilePOSIX(%q): %v", patterns[0], err)
			}
			for _, joined := range tc.matches {
				if !re.MatchString(joined) {
					t.Errorf("%s (rendered %q) failed to match %q", tc.name, patterns[0], joined)
				}
			}
			for _, joined := range tc.misses {
				if re.MatchString(joined) {
					t.Errorf("%s (rendered %q) falsely matched %q", tc.name, patterns[0], joined)
				}
			}
		})
	}
}

func TestCommunityWildcardMultiMemberConjunctionChainAndDelete19332(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		Communities: map[string]*config.CommunityDef{
			"BOTH": {Name: "BOTH", Members: []string{"65000:*", "*:100"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"P": {
				Name: "P",
				Terms: []*config.PolicyTerm{
					{Name: "t-match", FromCommunity: []string{"BOTH"}, Action: "accept"},
					{Name: "t-del", CommunityOp: "delete", CommunityDelete: []string{"BOTH"}, Action: "accept"},
				},
			},
		},
	}
	got := New().generatePolicyOptions(po)

	// Public conjunction list: 2 ordered permutations with anchored cores.
	wantConjunction := []string{
		"bgp community-list expanded BOTH permit (^|[ ])65000:[0-9]+([ ][^ ]+)*[ ][0-9]+:100([ ]|$)\n",
		"bgp community-list expanded BOTH permit (^|[ ])[0-9]+:100([ ][^ ]+)*[ ]65000:[0-9]+([ ]|$)\n",
	}
	for _, w := range wantConjunction {
		if !strings.Contains(got, w) {
			t.Errorf("missing conjunction entry %q in:\n%s", w, got)
		}
	}

	// #16835 chain lists: each single-factor list gets its translated wildcard.
	c1 := communityChainListName16835("BOTH", "65000:*")
	c2 := communityChainListName16835("BOTH", "*:100")
	wantChains := []string{
		"bgp community-list expanded " + c1 + " permit (^|[ ])65000:[0-9]+([ ]|$)\n",
		"bgp community-list expanded " + c2 + " permit (^|[ ])[0-9]+:100([ ]|$)\n",
	}
	for _, w := range wantChains {
		if !strings.Contains(got, w) {
			t.Errorf("missing chain entry %q in:\n%s", w, got)
		}
	}

	// Delete backing: translated per-community wildcards, never verbatim.
	delBacking := communityDeleteListName("BOTH")
	wantDel := []string{
		"bgp community-list expanded " + delBacking + " permit (^|[ ])65000:[0-9]+([ ]|$)\n",
		"bgp community-list expanded " + delBacking + " permit (^|[ ])[0-9]+:100([ ]|$)\n",
		" set comm-list " + delBacking + " delete\n",
	}
	for _, w := range wantDel {
		if !strings.Contains(got, w) {
			t.Errorf("missing delete backing line %q in:\n%s", w, got)
		}
	}
	if strings.Contains(got, "permit 65000:*\n") || strings.Contains(got, "permit *:100\n") {
		t.Errorf("raw wildcard survived on rendered list:\n%s", got)
	}

	// Compile and execute the actual rendered public conjunction patterns,
	// #16835 chain list patterns, and delete backing patterns extracted from got.
	conjPatterns := expandedPatterns16788(t, got, "BOTH")
	if len(conjPatterns) != 2 {
		t.Fatalf("BOTH rendered %d conjunction patterns %q, want 2", len(conjPatterns), conjPatterns)
	}
	for _, tc := range []struct {
		joined string
		want   bool
	}{
		{"65000:7 65001:100", true},
		{"65001:100 65000:7", true},
		{"100:1 65000:7 200:2 65001:100", true},
		{"174:65000 65001:100", false},
		{"65000:7 65001:1000", false},
		{"165000:7 65001:100", false},
		{"65000:7", false},
		{"65001:100", false},
	} {
		if m := anyMatch16788(t, conjPatterns, tc.joined); m != tc.want {
			t.Errorf("rendered conjunction BOTH %q vs %q = %v, want %v", conjPatterns, tc.joined, m, tc.want)
		}
	}

	c1Patterns := expandedPatterns16788(t, got, c1)
	c2Patterns := expandedPatterns16788(t, got, c2)
	if len(c1Patterns) != 1 || len(c2Patterns) != 1 {
		t.Fatalf("chain patterns = (%q, %q), want 1 each", c1Patterns, c2Patterns)
	}
	for _, tc := range []struct {
		joined string
		want   bool
	}{
		{"65000:100", true},
		{"65000:7 65001:100", true},
		{"65001:100 65000:7", true},
		{"174:65000 65001:100", false},
		{"65000:1000", false},
		{"165000:100", false},
	} {
		bothMatch := anyMatch16788(t, c1Patterns, tc.joined) && anyMatch16788(t, c2Patterns, tc.joined)
		if bothMatch != tc.want {
			t.Errorf("rendered chain BOTH (%q && %q) vs %q = %v, want %v",
				c1Patterns[0], c2Patterns[0], tc.joined, bothMatch, tc.want)
		}
	}

	delPatterns := expandedPatterns16788(t, got, delBacking)
	if len(delPatterns) != 2 {
		t.Fatalf("delete backing rendered %d patterns %q, want 2", len(delPatterns), delPatterns)
	}
	for _, tc := range []struct {
		single string
		want   bool
	}{
		{"65000:7", true},
		{"65001:100", true},
		{"65000:100", true},
		{"174:65000", false},
		{"165000:7", false},
		{"65001:1000", false},
	} {
		if m := anyMatch16788(t, delPatterns, tc.single); m != tc.want {
			t.Errorf("rendered delete backing %q vs %q = %v, want %v", delPatterns, tc.single, m, tc.want)
		}
	}
}

func TestCommunityWildcardOutOfRangeFailsClosed19332(t *testing.T) {
	for _, bad := range []string{"65536:*", "*:65536"} {
		po := &config.PolicyOptionsConfig{
			Communities: map[string]*config.CommunityDef{
				"BAD": {Name: "BAD", Members: []string{bad}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{
						{Name: "t-reject", FromCommunity: []string{"BAD"}, Action: "reject"},
					},
				},
			},
		}
		got := New().generatePolicyOptions(po)
		if strings.Contains(got, "bgp community-list ") {
			t.Errorf("out-of-range wildcard %q rendered a community-list:\n%s", bad, got)
		}
		if !communityListMissingAtRender(po, "BAD") {
			t.Errorf("out-of-range wildcard %q not reported missing at render", bad)
		}
		if !strings.Contains(got, "route-map P deny 10\nexit\n") {
			t.Errorf("reject term referencing omitted %q did not fail closed to deny-all:\n%s", bad, got)
		}
	}
}
