package cmdtree

import (
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19502: CanonicalizeCompletionWords must share CompleteFromTreeWithDesc's
// exact traversal through dynamic, typed, placeholder, and Options value slots
// so post-value keyword abbreviations expand identically in authorization gates
// and in the completion walker, without invoking any dynamic provider.
func TestCanonicalizeCompletionWordsPostValue19502(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "empty",
			in:   nil,
			want: nil,
		},
		{
			name: "issue-19502-policy-post-value",
			in:   []string{"show", "security", "policies", "from-zone", "trust", "to", "untrust", "pol"},
			want: []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
		},
		{
			name: "all-abbreviated-policy-post-value",
			in:   []string{"sh", "sec", "pol", "from", "trust", "to", "untrust", "pol"},
			want: []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
		},
		{
			name: "pending-to-zone-after-from-zone-value",
			in:   []string{"show", "security", "policies", "from-zone", "trust", "to"},
			want: []string{"show", "security", "policies", "from-zone", "trust", "to-zone"},
		},
		{
			name: "policies-hit-count-options-after-value",
			in:   []string{"show", "security", "policies", "hit-count", "from", "trust", "to"},
			want: []string{"show", "security", "policies", "hit-count", "from-zone", "trust", "to-zone"},
		},
		{
			name: "ping-options-after-host-routing-instance",
			in:   []string{"ping", "h", "rou"},
			want: []string{"ping", "h", "routing-instance"},
		},
		{
			name: "ping-options-after-host-pending-typed-count",
			in:   []string{"ping", "h", "cou"},
			want: []string{"ping", "h", "count"},
		},
		{
			name: "ping-options-after-count-value-routing-instance",
			in:   []string{"ping", "h", "count", "3", "rou"},
			want: []string{"ping", "h", "count", "3", "routing-instance"},
		},
		{
			name: "ping-options-after-routing-instance-value-pending-typed-count",
			in:   []string{"ping", "h", "rou", "vrf1", "cou"},
			want: []string{"ping", "h", "routing-instance", "vrf1", "count"},
		},
		{
			name: "ping-extra-positional-before-routing-instance-matches-walker",
			in:   []string{"ping", "h1", "h2", "rou"},
			want: []string{"ping", "h1", "h2", "routing-instance"},
		},
		{
			name: "flow-session-options-after-zone-value-source-nat-pool",
			in:   []string{"show", "security", "flow", "session", "zone", "trust", "source-n"},
			want: []string{"show", "security", "flow", "session", "zone", "trust", "source-nat-pool"},
		},
		{
			name: "flow-session-options-after-zone-value-pending-typed-source-prefix",
			in:   []string{"show", "security", "flow", "session", "zone", "trust", "source-pr"},
			want: []string{"show", "security", "flow", "session", "zone", "trust", "source-prefix"},
		},
		{
			name: "flow-session-repeated-option-before-source-nat-pool-matches-walker",
			in:   []string{"show", "security", "flow", "session", "zone", "trust", "zone", "untrust", "source-n"},
			want: []string{"show", "security", "flow", "session", "zone", "trust", "zone", "untrust", "source-nat-pool"},
		},
		{
			name: "flow-session-subtree-then-zone-then-source-nat-pool",
			in:   []string{"show", "security", "flow", "session", "sort", "b", "z", "trust", "source-n"},
			want: []string{"show", "security", "flow", "session", "sort-by", "bytes", "zone", "trust", "source-nat-pool"},
		},
		{
			name: "firewall-filter-options-pending-typed-family",
			in:   []string{"show", "firewall", "filter", "f1", "fam"},
			want: []string{"show", "firewall", "filter", "f1", "family"},
		},
		{
			name: "firewall-filter-flag-then-pending-typed-family",
			in:   []string{"show", "firewall", "filter", "f1", "eff", "fam"},
			want: []string{"show", "firewall", "filter", "f1", "effective", "family"},
		},
		{
			name: "test-policy-options-after-from-zone-value",
			in:   []string{"test", "policy", "from", "trust", "to"},
			want: []string{"test", "policy", "from-zone", "trust", "to-zone"},
		},
		{
			name: "test-policy-options-after-from-zone-ingress-interface",
			in:   []string{"test", "policy", "from", "trust", "ing"},
			want: []string{"test", "policy", "from-zone", "trust", "ingress-interface"},
		},
		{
			name: "match-policies-options-after-from-zone",
			in:   []string{"show", "security", "match-policies", "from", "trust", "to"},
			want: []string{"show", "security", "match-policies", "from-zone", "trust", "to-zone"},
		},
		{
			name: "deterministic-nat-nested-placeholders",
			in:   []string{"show", "security", "nat", "source", "deterministic-nat", "nat-ip", "1.2.3.4", "nat-p", "1234", "p"},
			want: []string{"show", "security", "nat", "source", "deterministic-nat", "nat-ip", "1.2.3.4", "nat-port", "1234", "pool"},
		},
		{
			name: "ambiguous-post-value-prefix-stays-raw",
			in:   []string{"show", "security", "flow", "session", "zone", "trust", "s"},
			want: []string{"show", "security", "flow", "session", "zone", "trust", "s"},
		},
		{
			name: "unknown-trailing-word-preserves-prior-post-value-expansion",
			in:   []string{"show", "security", "policies", "from-zone", "trust", "to", "untrust", "zzunknown"},
			want: []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "zzunknown"},
		},
		{
			name: "quoted-values-stay-verbatim-while-post-value-keywords-expand",
			in:   []string{"show", "security", "policies", "from-zone", `"trust"`, "to", `"untrust"`, "pol"},
			want: []string{"show", "security", "policies", "from-zone", `"trust"`, "to-zone", `"untrust"`, "policy"},
		},
		{
			name: "quoted-keyword-like-value-is-consumed-as-value",
			in:   []string{"show", "security", "policies", "from-zone", `"to"`, "to", "untrust", "pol"},
			want: []string{"show", "security", "policies", "from-zone", `"to"`, "to-zone", "untrust", "policy"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := append([]string(nil), tc.in...)
			got := CanonicalizeCompletionWords(OperationalTree, tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("CanonicalizeCompletionWords(%q)\n  got  %q\n  want %q", tc.in, got, tc.want)
			}
			if !reflect.DeepEqual(tc.in, orig) {
				t.Errorf("CanonicalizeCompletionWords mutated caller slice: got %q, orig %q", tc.in, orig)
			}
		})
	}
}

// Parity pin: whenever CompleteFromTreeWithDesc reaches a ContextDynamicFn,
// CanonicalizeCompletionWords must produce the EXACT same canonical word slice
// that CompleteFromTreeWithDesc hands to the provider.
func TestCanonicalizeCompletionWordsMatchesWalkerCanonWords19502(t *testing.T) {
	var seen []string
	tree := map[string]*Node{
		"show": {Desc: "Show", Children: map[string]*Node{
			"policies": {Desc: "Policies", Children: map[string]*Node{
				"from-zone": {Desc: "From", RequiresValue: true, DynamicFn: func(*config.Config) []string { return []string{"trust"} }, Children: map[string]*Node{
					"to-zone": {Desc: "To", RequiresValue: true, DynamicFn: func(*config.Config) []string { return []string{"untrust"} }, Children: map[string]*Node{
						"policy": {Desc: "Policy", RequiresValue: true, ContextDynamicFn: func(_ *config.Config, words []string) []string {
							seen = append([]string(nil), words...)
							return []string{"allow-web"}
						}},
					}},
				}},
			}},
		}},
		"ping": {Desc: "Ping", Options: true, Children: map[string]*Node{
			"<host>": {Desc: "Host"},
			"count":  {Desc: "Count", ValueType: ValueInteger},
			"routing-instance": {Desc: "RI", ContextDynamicFn: func(_ *config.Config, words []string) []string {
				seen = append([]string(nil), words...)
				return []string{"vrf-a"}
			}},
		}},
	}

	lines := []string{
		"sh pol from trust to untrust pol",
		"show policies from-zone trust to untrust pol",
		"ping h rou",
		"ping h cou 3 rou",
		"ping h1 h2 rou",
	}
	for _, line := range lines {
		words := strings.Fields(line)
		seen = nil
		cands := CompleteFromTreeWithDesc(tree, words, "", nil)
		if len(cands) == 0 || len(seen) == 0 {
			t.Fatalf("precondition failed for %q: walker did not invoke ContextDynamicFn (cands=%v)", line, cands)
		}
		got := CanonicalizeCompletionWords(tree, words)
		if !reflect.DeepEqual(got, seen) {
			t.Errorf("gate/walker divergence for %q:\n  CanonicalizeCompletionWords = %q\n  walker ContextDynamicFn     = %q", line, got, seen)
		}
	}
}

// Provider-free guarantee: CanonicalizeCompletionWords must never invoke any
// DynamicFn or ContextDynamicFn while CompleteFromTreeWithDesc does (positive
// control).
func TestCanonicalizeCompletionWordsInvokesNoProvider19502(t *testing.T) {
	calls := 0
	dyn := func(*config.Config) []string { calls++; return []string{"trust", "untrust"} }
	ctxDyn := func(*config.Config, []string) []string { calls++; return []string{"allow-web"} }
	tree := map[string]*Node{
		"show": {Desc: "Show", Children: map[string]*Node{
			"policies": {Desc: "Policies", Children: map[string]*Node{
				"from-zone": {Desc: "From", RequiresValue: true, DynamicFn: dyn, Children: map[string]*Node{
					"to-zone": {Desc: "To", RequiresValue: true, DynamicFn: dyn, Children: map[string]*Node{
						"policy": {Desc: "Policy", RequiresValue: true, ContextDynamicFn: ctxDyn},
					}},
				}},
			}},
		}},
		"ping": {Desc: "Ping", Options: true, Children: map[string]*Node{
			"<host>":           {Desc: "Host"},
			"routing-instance": {Desc: "RI", DynamicFn: dyn},
		}},
	}

	for _, line := range []string{
		"sh pol from trust to untrust pol",
		"sh pol from trust to",
		"sh pol from",
		"ping h rou",
		"ping h1 h2 rou",
	} {
		before := calls
		_ = CanonicalizeCompletionWords(tree, strings.Fields(line))
		if calls != before {
			t.Errorf("CanonicalizeCompletionWords(%q) invoked dynamic provider %d times, want 0", line, calls-before)
		}
	}
	// Positive control: completion DOES invoke the providers.
	before := calls
	_ = CompleteFromTreeWithDesc(tree, strings.Fields("sh pol from trust to untrust pol"), "", nil)
	if calls == before {
		t.Fatal("positive control failed: CompleteFromTreeWithDesc did not invoke provider")
	}
}

// #19502 (R1 Seat 1 BLOCKER): a childless dynamic leaf (such as `show route
// protocol`, `show security nat source pool`, or `show class-of-service
// scheduler-map`) must descend to a nil child map when words remain so the
// next word fills that leaf's value slot instead of jumping sideways to a
// sibling provider (`instance`, `table`, `rule`, `classifier`).
func TestChildlessDynamicLeafNoSiblingJump19502(t *testing.T) {
	cfg := &config.Config{
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "secret-vrf"},
		},
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				Source: []*config.NATRuleSet{
					{
						Name: "snat-rs",
						Rules: []*config.NATRule{
							{Name: "secret-snat-rule"},
						},
					},
				},
			},
		},
		ClassOfService: &config.ClassOfServiceConfig{
			DSCPClassifiers: map[string]*config.CoSDSCPClassifier{
				"secret-clf": {Name: "secret-clf"},
			},
		},
	}

	// Positive controls: each sibling provider genuinely returns live names on
	// its own lawful command path so the negative checks below are non-vacuous.
	for _, ctrl := range []struct {
		line string
		want string
	}{
		{"show route instance", "secret-vrf"},
		{"show route table", "secret-vrf.inet.0"},
		{"show security nat source rule", "secret-snat-rule"},
		{"show class-of-service classifier", "secret-clf"},
	} {
		cands := CompleteFromTree(OperationalTree, strings.Fields(ctrl.line), "", cfg)
		found := false
		for _, c := range cands {
			if c == ctrl.want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("positive control %q missing %q (got %v)", ctrl.line, ctrl.want, cands)
		}
	}

	// Sideways sibling jumps from childless dynamic leaves must produce zero
	// candidates and keep the value token unexpanded.
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"show route protocol ins", []string{"show", "route", "protocol", "ins"}},
		{"show route protocol tab", []string{"show", "route", "protocol", "tab"}},
		{"show security nat source pool r", []string{"show", "security", "nat", "source", "pool", "r"}},
		{"show class-of-service scheduler-map cl", []string{"show", "class-of-service", "scheduler-map", "cl"}},
	} {
		words := strings.Fields(tc.line)
		if got := CompleteFromTreeWithDesc(OperationalTree, words, "", cfg); len(got) != 0 {
			t.Errorf("CompleteFromTreeWithDesc(%q) jumped sideways to sibling: got %v, want empty", tc.line, got)
		}
		if got := CanonicalizeCompletionWords(OperationalTree, words); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("CanonicalizeCompletionWords(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

// #19502 (R1 Seat 1 MINOR): an ambiguous prefix inside an Options subtree
// (`show security flow session sort-by s `) must not fall back to the outer
// options map and panic indexing current[name].Desc on a missing key.
func TestOptionsSubtreeAmbiguousPrefixNoPanic19502(t *testing.T) {
	words := []string{"show", "security", "flow", "session", "sort-by", "s"}
	if got := CompleteFromTreeWithDesc(OperationalTree, words, "", nil); len(got) != 0 {
		t.Errorf("CompleteFromTreeWithDesc(%q) = %v, want empty", words, got)
	}
	if got := CompleteFromTree(OperationalTree, words, "", nil); len(got) != 0 {
		t.Errorf("CompleteFromTree(%q) = %v, want empty", words, got)
	}
	if got := LookupDesc(words, "bytes", false); got != "" {
		t.Errorf("LookupDesc(%q, bytes) = %q, want empty", words, got)
	}
	wantCanon := []string{"show", "security", "flow", "session", "sort-by", "s"}
	if got := CanonicalizeCompletionWords(OperationalTree, words); !reflect.DeepEqual(got, wantCanon) {
		t.Errorf("CanonicalizeCompletionWords(%q) = %q, want %q", words, got, wantCanon)
	}
}
