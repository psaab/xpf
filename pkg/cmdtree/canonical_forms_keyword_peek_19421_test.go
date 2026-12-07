package cmdtree

import (
	"sort"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19421: CanonicalForms must peek whether the next canonical token after
// an optional dynamic node is a declared keyword child before consuming it
// as the dynamic slot value — matching Canonicalize and the #16469
// placeholder keyword-peek.
func TestCanonicalFormsOptionalDynamicKeywordPeek19421(t *testing.T) {
	for _, tc := range []struct {
		line              string
		base, full, chain string
		selectors         []string
	}{
		// Keyword children of optional dynamic nodes (including those that
		// take their own dynamic value) must extend base/full and NOT mint
		// a spurious chainForm.
		{"show interfaces queue ge-0/0/0", "show interfaces queue", "show interfaces queue", "", nil},
		{"show interfaces queue", "show interfaces queue", "show interfaces queue", "", nil},
		{"show interfaces extensive", "show interfaces extensive", "show interfaces extensive", "", nil},
		{"show interfaces detail", "show interfaces detail", "show interfaces detail", "", nil},
		{"show interfaces terse", "show interfaces terse", "show interfaces terse", "", nil},
		{"show interfaces statistics", "show interfaces statistics", "show interfaces statistics", "", nil},
		{"show interfaces tunnel", "show interfaces tunnel", "show interfaces tunnel", "", nil},
		{"show security zones detail", "show security zones detail", "show security zones detail", "", nil},
		{"show security zones terse", "show security zones terse", "show security zones terse", "", nil},
		{"show security nat source rule detail", "show security nat source rule detail", "show security nat source rule detail", "", nil},
		{"show security nat source rule all", "show security nat source rule all", "show security nat source rule all", "", nil},
		{"show security nat destination rule detail", "show security nat destination rule detail", "show security nat destination rule detail", "", nil},
		{"show security nat destination rule all", "show security nat destination rule all", "show security nat destination rule all", "", nil},
		{"show class-of-service classifier name my-cls", "show class-of-service classifier name", "show class-of-service classifier name", "", nil},
		{"show class-of-service classifier type dscp", "show class-of-service classifier type dscp", "show class-of-service classifier type dscp", "", nil},
		{"show class-of-service rewrite-rule name my-rw", "show class-of-service rewrite-rule name", "show class-of-service rewrite-rule name", "", nil},
		{"show class-of-service rewrite-rule type dscp", "show class-of-service rewrite-rule type dscp", "show class-of-service rewrite-rule type dscp", "", nil},
		{"monitor interface traffic", "monitor interface traffic", "monitor interface traffic", "", nil},

		// Abbreviated spellings expand through Canonicalize and agree 100%.
		{"sh int q ge-0/0/0", "show interfaces queue", "show interfaces queue", "", nil},
		{"sh int ext", "show interfaces extensive", "show interfaces extensive", "", nil},
		{"sh int te", "show interfaces terse", "show interfaces terse", "", nil},
		{"sh sec z det", "show security zones detail", "show security zones detail", "", nil},

		// Genuine dynamic slot values (not declared keyword children) must
		// still fill the slot and preserve chainForm / post-value subcommands.
		{"show interfaces ge-0/0/0", "show interfaces", "show interfaces", "show interfaces", nil},
		{"show interfaces ge-0/0/0 extensive", "show interfaces extensive", "show interfaces extensive", "show interfaces", nil},
		{"show interfaces ge-0/0/0 detail", "show interfaces detail", "show interfaces detail", "show interfaces", nil},
		// Ambiguous prefix `t` (terse vs tunnel) is consumed as a dynamic
		// interface name by Canonicalize, so CanonicalForms treats it as data.
		{"show interfaces t", "show interfaces", "show interfaces", "show interfaces", nil},
		{"show security zones trust", "show security zones", "show security zones", "show security zones", nil},
		{"show security zones trust detail", "show security zones detail", "show security zones detail", "show security zones", nil},
		{"show security nat source rule r1", "show security nat source rule", "show security nat source rule", "show security nat source rule", nil},
		{"show security nat source rule r1 detail", "show security nat source rule detail", "show security nat source rule detail", "show security nat source rule", nil},
		{"show class-of-service classifier my-cls", "show class-of-service classifier", "show class-of-service classifier", "show class-of-service classifier", nil},
		{"show class-of-service classifier my-cls type dscp", "show class-of-service classifier type dscp", "show class-of-service classifier type dscp", "show class-of-service classifier", nil},
		{"monitor interface ge-0/0/0", "monitor interface", "monitor interface", "monitor interface", nil},

		// Literal placeholder spelling `<destination>` is data (#14196), not
		// a keyword child.
		{"show route <destination>", "show route", "show route", "", nil},
	} {
		canon, res := Canonicalize(OperationalTree, strings.Fields(tc.line))
		if res != CanonicalOK {
			t.Fatalf("line %q did not canonicalize (res=%v)", tc.line, res)
		}
		base, full, sels, chain := CanonicalForms(canon)
		if base != tc.base || full != tc.full || chain != tc.chain {
			t.Errorf("CanonicalForms(%q) = (base=%q, full=%q, chain=%q), want (base=%q, full=%q, chain=%q)",
				tc.line, base, full, chain, tc.base, tc.full, tc.chain)
		}
		gotSels := append([]string(nil), sels...)
		wantSels := append([]string(nil), tc.selectors...)
		sort.Strings(gotSels)
		sort.Strings(wantSels)
		if strings.Join(gotSels, "|") != strings.Join(wantSels, "|") {
			t.Errorf("CanonicalForms(%q) selectors = %v, want %v", tc.line, sels, tc.selectors)
		}
		if prefix := CanonicalPrefix(canon); prefix != tc.base {
			t.Errorf("CanonicalPrefix(%q) = %q, want %q", tc.line, prefix, tc.base)
		}
	}
}

// Census over OperationalTree: for every optional dynamic node with
// declared keyword children, invoking a keyword child directly must not
// collapse base back to the parent or mint a spurious chainForm, and
// CanonicalFormsForCharge must agree with CanonicalForms.
func TestCanonicalFormsOptionalDynamicCensus19421(t *testing.T) {
	checked := 0
	var walk func(children map[string]*Node, path []string)
	walk = func(children map[string]*Node, path []string) {
		names := make([]string, 0, len(children))
		for name := range children {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			node := children[name]
			if node == nil || strings.HasPrefix(name, "<") {
				continue
			}
			p := append(append([]string(nil), path...), name)
			if node.HasDynamic() && !node.RequiresValue && !node.IsTypedLeaf() && !node.Options && len(node.Children) > 0 {
				parentStr := strings.Join(p, " ")
				childNames := make([]string, 0, len(node.Children))
				for cn := range node.Children {
					if !strings.HasPrefix(cn, "<") {
						childNames = append(childNames, cn)
					}
				}
				sort.Strings(childNames)
				for _, cn := range childNames {
					child := node.Children[cn]
					words := append(append([]string(nil), p...), cn)
					isSel := child.IsTypedLeaf() || (child.RequiresValue && child.HasDynamic())
					if isSel || child.HasDynamic() {
						words = append(words, "xpf-sample")
					}
					canon, res := Canonicalize(OperationalTree, words)
					if res != CanonicalOK {
						continue
					}
					checked++
					base, full, sels, chain := CanonicalForms(canon)
					wantChild := parentStr + " " + cn
					if isSel {
						if len(sels) == 0 || sels[0] != wantChild {
							t.Errorf("optional dynamic %q + selector child %q: selectors=%v, want %q",
								parentStr, cn, sels, wantChild)
						}
					} else {
						if base != wantChild || full != wantChild {
							t.Errorf("optional dynamic %q + keyword child %q: base=%q full=%q, want %q",
								parentStr, cn, base, full, wantChild)
						}
						if chain != "" {
							t.Errorf("optional dynamic %q + keyword child %q: spurious chainForm=%q, want empty",
								parentStr, cn, chain)
						}
						chargeBase, chargeFull, chargeSels, ok := CanonicalFormsForCharge(wantChild)
						if !ok || chargeBase != wantChild || chargeFull != wantChild || len(chargeSels) != 0 {
							t.Errorf("CanonicalFormsForCharge(%q) = (%q,%q,%v,%v), want (%q,%q,nil,true)",
								wantChild, chargeBase, chargeFull, chargeSels, ok, wantChild, wantChild)
						}
					}
				}
			}
			walk(node.Children, p)
		}
	}
	walk(OperationalTree, nil)
	if checked < 15 {
		t.Fatalf("census checked only %d optional-dynamic keyword children; expected at least 15", checked)
	}
}

// #19421: DistinctNarrowerAllowed must detect allowlist participation from
// cmdVerdict (not the already-proven-deny baseForm), so an allowlist for an
// unrelated command plus a base deny cannot rescue an unaffirmed dynamic
// value command (`allow ^show version$` + `deny ^show interfaces$` must not
// rescue `show interfaces ge-0/0/0`).
func TestDistinctNarrowerAllowedAllowParticipates19421(t *testing.T) {
	mustCompile := func(allow, deny string) config.CompiledLoginRegexes {
		t.Helper()
		rules, err := config.CompileLoginRegexes(config.LoginRegexPlainFamily,
			allow, allow != "", deny, deny != "")
		if err != nil {
			t.Fatalf("compile allow=%q deny=%q: %v", allow, deny, err)
		}
		return rules
	}

	// Unaffirmed allowlist + base deny: MUST NOT rescue.
	rules := mustCompile(`^show version$`, `^show interfaces$`)
	if DistinctNarrowerAllowed(rules, "show interfaces ge-0/0/0", "show interfaces ge-0/0/0", "show interfaces", "show interfaces", nil) {
		t.Error("DistinctNarrowerAllowed rescued unaffirmed command under allow ^show version$ + deny ^show interfaces$")
	}
	if DistinctNarrowerAllowed(rules, "show interfaces ge-0/0/0 | match up", "show interfaces ge-0/0/0", "show interfaces", "show interfaces", nil) {
		t.Error("DistinctNarrowerAllowed rescued piped unaffirmed command under allow ^show version$ + deny ^show interfaces$")
	}

	// Deny-only class (no allowlist): rescue still applies for genuine
	// narrower value commands (R09).
	denyOnly := mustCompile("", `^show interfaces$`)
	if !DistinctNarrowerAllowed(denyOnly, "show interfaces ge-0/0/0", "show interfaces ge-0/0/0", "show interfaces", "show interfaces", nil) {
		t.Error("DistinctNarrowerAllowed failed to rescue deny-only narrower dynamic command")
	}

	// Affirmed allowlist + base deny: rescue still applies when the
	// executed command matches the allowlist.
	affirmed := mustCompile(`^show interfaces ge-0/0/0$`, `^show interfaces$`)
	if !DistinctNarrowerAllowed(affirmed, "show interfaces ge-0/0/0", "show interfaces ge-0/0/0", "show interfaces", "show interfaces", nil) {
		t.Error("DistinctNarrowerAllowed failed to rescue affirmatively allowed narrower dynamic command")
	}
}

// #19421: synthetic-tree coverage for BOTH nested pending arms in
// CanonicalForms (nested optional-dynamic node and nested placeholder+keyword
// node reached after a filled outer dynamic slot). Non-parallel because it
// temporarily swaps OperationalTree.
func TestCanonicalFormsNestedPendingArmsSynthetic19421(t *testing.T) {
	dyn := func(*config.Config) []string { return []string{"v1"} }
	synth := map[string]*Node{
		"parent": {
			Desc:      "outer optional dynamic",
			DynamicFn: dyn,
			Children: map[string]*Node{
				"child": {
					Desc:      "nested optional dynamic",
					DynamicFn: dyn,
					Children: map[string]*Node{
						"kw": {Desc: "plain keyword child"},
						"sel": {
							Desc:          "nested selector child",
							RequiresValue: true,
							DynamicFn:     dyn,
							Children: map[string]*Node{
								"sub": {Desc: "selector plain subcommand"},
							},
						},
					},
				},
				"phnode": {
					Desc: "nested placeholder-sibling node",
					Children: map[string]*Node{
						"<arg>": {Desc: "placeholder value"},
						"kw":    {Desc: "plain keyword sibling"},
						"sel": {
							Desc:          "selector sibling",
							RequiresValue: true,
							DynamicFn:     dyn,
							Children: map[string]*Node{
								"sub": {Desc: "selector plain subcommand"},
							},
						},
					},
				},
			},
		},
	}

	orig := OperationalTree
	OperationalTree = synth
	t.Cleanup(func() { OperationalTree = orig })

	for _, tc := range []struct {
		line              string
		base, full, chain string
		selectors         []string
	}{
		// Nested optional-dynamic arm: keyword child resolves normally without
		// being consumed as the nested slot value or resetting chainForm.
		{"parent val1 child kw", "parent child kw", "parent child kw", "parent", nil},
		{"parent val1 child sel val2", "parent child", "parent child", "parent child", []string{"parent child sel"}},
		// Genuine nested dynamic value fills the nested slot.
		{"parent val1 child val2", "parent child", "parent child", "parent child", nil},
		{"parent val1 child val2 kw", "parent child kw", "parent child kw", "parent child", nil},
		// Nested placeholder+keyword arm: keyword sibling falls through to the
		// normal arm (so selector siblings properly initialize slotChain), and
		// literal `<arg>` is treated as data (#14196), not a keyword.
		{"parent val1 phnode kw", "parent phnode kw", "parent phnode kw", "parent", nil},
		{"parent val1 phnode sel val2", "parent phnode", "parent phnode", "parent phnode", []string{"parent phnode sel"}},
		{"parent val1 phnode <arg>", "parent phnode", "parent phnode", "parent", nil},
		{"parent val1 phnode val2", "parent phnode", "parent phnode", "parent", nil},
	} {
		canon, res := Canonicalize(OperationalTree, strings.Fields(tc.line))
		if res != CanonicalOK {
			t.Fatalf("synthetic line %q did not canonicalize (res=%v)", tc.line, res)
		}
		base, full, sels, chain := CanonicalForms(canon)
		if base != tc.base || full != tc.full || chain != tc.chain {
			t.Errorf("CanonicalForms(%q) = (base=%q, full=%q, chain=%q), want (base=%q, full=%q, chain=%q)",
				tc.line, base, full, chain, tc.base, tc.full, tc.chain)
		}
		gotSels := append([]string(nil), sels...)
		wantSels := append([]string(nil), tc.selectors...)
		sort.Strings(gotSels)
		sort.Strings(wantSels)
		if strings.Join(gotSels, "|") != strings.Join(wantSels, "|") {
			t.Errorf("CanonicalForms(%q) selectors = %v, want %v", tc.line, sels, tc.selectors)
		}
	}
}
