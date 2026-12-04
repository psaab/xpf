package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// #8807 / #8787 originally recorded twelve predicate-B keywords as
// UNDECLARED and never measured for consequence.
//
// #11780 declared routing-policy `next`, and #15691 declared DHCP pool
// `subnet`, `address-range`, and `router`. (`#15698` declared `system services
// dns dns-proxy view`, not `snmp view`, so `snmp view` remains undeclared.)
// The eight remaining rows below are still undeclared today (checked against
// each case's owning schema container path); what follows is what they COST.
//
// Measured, every one of them:
//
//	READ                4  compiled result changes; the value reaches a field
//	STRICT-REJECT       0  refused on purpose, with a specific message
//	ACCEPTED + ADVISORY 4  accepted, warned as unenforced, value not compiled
//	SILENTLY DROPPED    0
//
// ZERO silent drops and zero fail-opens, which is the answer #8787 did not have.
//
// WHY THIS IS PINNED RATHER THAN JUST REPORTED. These keywords are invisible to
// every other guard in the package: undeclared means SchemaValidate never sees
// them, completion never offers them, and no census keyed on declared children
// can reach them. If a refactor stopped reading one, the config would be
// silently dropped and NOTHING would fail -- the regression would present as
// "no test caught it". Measured-clean-but-unpinned is a coincidence with a good
// outcome, not coverage.
//
// ONE FIXTURE TRAP, which produced a WRONG verdict on the first pass and is
// recorded so the next reader does not re-hit it:
//
// WARNINGS ARE PART OF THE COMPILED RESULT. Nulling cfg.Warnings before
// comparing reported `member` as a silent drop -- it is read, and the proof
// is the "no members" advisory DISAPPEARING when a member is present.
type undeclCase8807 struct {
	kw                  string
	container           []string // declared ancestor schema path under setSchema (strict literal children)
	undeclaredContainer []string // optional undeclared sub-container steps below container (no wildcard fallback)
	base                string   // the statement ABSENT
	with                string   // identical, statement PRESENT
	class               string
}

func (c undeclCase8807) fullPath() string {
	parts := make([]string, 0, len(c.container)+len(c.undeclaredContainer))
	parts = append(parts, c.container...)
	parts = append(parts, c.undeclaredContainer...)
	return strings.Join(parts, " ")
}

const (
	kwRead     = "READ"     // the compiled result changes
	kwRejected = "REJECTED" // strict commit refuses it, on purpose
	kwAdvisory = "ADVISORY" // accepted, warned as unenforced, not compiled
)

// signature8807 returns the compiled config AND its warning count, because a
// keyword whose only effect is an advisory is still being read.
func signature8807(t *testing.T, text string) (js string, warnings int, strictOK bool) {
	t.Helper()
	tree, perrs := NewParser(text).Parse()
	if len(perrs) > 0 {
		t.Fatalf("fixture does not parse: %v", perrs)
	}
	cfg, err := compileTree(tree, lenientCompileOpts(), nil)
	if err != nil || cfg == nil {
		t.Fatalf("fixture does not compile leniently: %v", err)
	}
	warnings = len(cfg.Warnings)
	cfg.Warnings = nil
	b, _ := json.Marshal(cfg)
	strictTree, _ := NewParser(text).Parse()
	_, serr := compileTree(strictTree, strictCompileOpts(), nil)
	return string(b), warnings, serr == nil
}

func TestRemainingUndeclaredKeywordsHaveNoSilentDrop8807(t *testing.T) {
	for _, c := range undeclCases8807() {
		c := c
		t.Run(c.kw, func(t *testing.T) {
			bj, bw, _ := signature8807(t, c.base)
			wj, ww, wStrict := signature8807(t, c.with)

			got := ""
			switch {
			case !wStrict:
				got = kwRejected
			case wj != bj:
				got = kwRead
			case ww != bw:
				got = kwAdvisory
			default:
				got = "SILENTLY-DROPPED"
			}
			if got != c.class {
				t.Errorf("#8807 keyword %q: measured %q, expected %q.\n"+
					"This keyword is UNDECLARED in the schema, so no other guard in this package "+
					"covers it -- SchemaValidate never sees it and completion never offers it. A "+
					"move from %s to SILENTLY-DROPPED means a configuration statement now compiles "+
					"to nothing with no diagnostic, which is the fail-open shape this family keeps "+
					"producing. Re-measure with the base and with legs differing ONLY by the "+
					"statement before changing this expectation.",
					c.kw, got, c.class, c.class)
			}
			if got == kwAdvisory && ww <= bw {
				t.Errorf("#8807 keyword %q is classed ADVISORY but the warning count did not rise "+
					"(%d -> %d); an unenforced knob that warns about nothing is indistinguishable "+
					"from a silent drop", c.kw, bw, ww)
			}
		})
	}
}

// schemaDeclaresKeywordAt8807 walks ancestor strictly via literal children from
// setSchema (never falling back to cur.wildcard, which would alias an
// undeclared literal container like `interfaces interface-range` onto a sibling
// wildcard such as `interfaces <interface-name>`), then probes any optional
// undeclaredSubpath steps strictly via literal children. If every step
// resolves, it reports whether kw is declared on the target container's
// children or its wildcard instance node's children. Scoping to the owning
// container also prevents an unrelated stanza declaring the same token (e.g.
// `system services dns dns-proxy view` vs `snmp view`) from falsely marking an
// undeclared keyword declared.
func schemaDeclaresKeywordAt8807(ancestor, undeclaredSubpath []string, kw string) (ancestorFound bool, declared bool) {
	return schemaDeclaresKeywordFrom8807(setSchema, ancestor, undeclaredSubpath, kw)
}

func schemaDeclaresKeywordFrom8807(root *schemaNode, ancestor, undeclaredSubpath []string, kw string) (ancestorFound bool, declared bool) {
	cur := root
	for _, step := range ancestor {
		if cur == nil {
			return false, false
		}
		next, ok := cur.children[step]
		if !ok || next == nil {
			return false, false
		}
		cur = next
	}
	if cur == nil {
		return false, false
	}
	for _, step := range undeclaredSubpath {
		next, ok := cur.children[step]
		if !ok || next == nil {
			// The owning sub-container itself is not yet declared as a literal
			// child of its parent, so kw beneath it is undeclared.
			return true, false
		}
		cur = next
	}
	if cur.children[kw] != nil {
		return true, true
	}
	if cur.wildcard != nil && cur.wildcard.children[kw] != nil {
		return true, true
	}
	return true, false
}

// The classification above is only meaningful while these keywords remain
// undeclared. If one gains a schema declaration its consequence changes -- it
// becomes completable, validated, and visible to the census machinery -- and the
// row above stops describing it.
func TestRemainingUndeclaredKeywordsAreStillUndeclared8807(t *testing.T) {
	if found, decl := schemaDeclaresKeywordAt8807([]string{"snmp"}, nil, "community"); !found || !decl {
		t.Fatal("the schema walk found no `community` under snmp, so it is not reaching the live " +
			"schema and the absence results below are vacuous")
	}
	if found, decl := schemaDeclaresKeywordAt8807([]string{"interfaces"}, nil, "mtu"); !found || !decl {
		t.Fatal("the schema walk found no `mtu` under interfaces wildcard, so wildcard-child " +
			"detection is not reaching the live schema")
	}
	// Negative controls: literal steps must NEVER fall back to cur.wildcard
	// (otherwise `interfaces interface-range` aliases onto `<interface-name>`
	// and falsely reports `mtu` declared while masking missing ancestors).
	if found, decl := schemaDeclaresKeywordAt8807([]string{"interfaces"}, []string{"interface-range"}, "mtu"); !found || decl {
		t.Fatalf("schemaDeclaresKeywordAt8807(interfaces, [interface-range], mtu) = (%v, %v), want (true, false): "+
			"undeclared sub-container probe must not alias onto cur.wildcard", found, decl)
	}
	if found, decl := schemaDeclaresKeywordAt8807([]string{"interfaces", "interface-range"}, nil, "mtu"); found || decl {
		t.Fatalf("schemaDeclaresKeywordAt8807([interfaces interface-range], nil, mtu) = (%v, %v), want (false, false): "+
			"declared ancestor walk must not fall back to cur.wildcard", found, decl)
	}
	// Synthetic control: once `interface-range` is declared in
	// schemaInterfaces.children, both its direct children and its wildcard
	// instance children (`interface-range <name>`) must report declared=true
	// without inheriting sibling `<interface-name>` children like `mtu`.
	syntheticRoot := &schemaNode{children: map[string]*schemaNode{
		"interfaces": {
			wildcard: &schemaNode{children: map[string]*schemaNode{"mtu": {}}},
			children: map[string]*schemaNode{
				"interface-range": {
					children: map[string]*schemaNode{"direct-kw": {}},
					wildcard: &schemaNode{children: map[string]*schemaNode{"member": {}}},
				},
			},
		},
	}}
	if found, decl := schemaDeclaresKeywordFrom8807(syntheticRoot, []string{"interfaces"}, []string{"interface-range"}, "member"); !found || !decl {
		t.Fatalf("synthetic declared interface-range wildcard child: got (%v, %v), want (true, true)", found, decl)
	}
	if found, decl := schemaDeclaresKeywordFrom8807(syntheticRoot, []string{"interfaces"}, []string{"interface-range"}, "direct-kw"); !found || !decl {
		t.Fatalf("synthetic declared interface-range direct child: got (%v, %v), want (true, true)", found, decl)
	}
	if found, decl := schemaDeclaresKeywordFrom8807(syntheticRoot, []string{"interfaces"}, []string{"interface-range"}, "mtu"); !found || decl {
		t.Fatalf("synthetic declared interface-range must not inherit sibling wildcard mtu: got (%v, %v), want (true, false)", found, decl)
	}

	for _, c := range undeclCases8807() {
		found, decl := schemaDeclaresKeywordAt8807(c.container, c.undeclaredContainer, c.kw)
		if !found {
			t.Fatalf("#8807: declared ancestor schema container %q for %q did not resolve in setSchema",
				strings.Join(c.container, " "), c.kw)
		}
		if decl {
			t.Errorf("#8807: %q is now DECLARED under %q in the schema. That is progress, not a "+
				"regression -- but its row in TestRemainingUndeclaredKeywordsHaveNoSilentDrop8807 "+
				"describes an undeclared keyword and no longer applies. Re-measure it and move it "+
				"out of this list.", c.kw, c.fullPath())
		}
	}
}

func undeclCases8807() []undeclCase8807 {
	ir := func(b string) string {
		return "interfaces {\n interface-range r1 {\n  description d;\n" + b + "\n }\n}\n"
	}
	sn := func(b string) string { return "snmp {\n community public;\n" + b + "\n}\n" }
	return []undeclCase8807{
		{"commit", []string{"system"}, nil, "system {\n host-name h1;\n}\n", "system {\n host-name h1;\n commit persist-groups-inheritance;\n}\n", kwRead},
		// interfaces interface-range — `interface-range` itself is still
		// undeclared in schemaInterfaces.children, and `member` being read is
		// visible as the "no members" advisory disappearing, not as a new field.
		{"member", []string{"interfaces"}, []string{"interface-range"}, ir(""), ir("  member ge-0-0-1;"), kwRead},
		{"member-range", []string{"interfaces"}, []string{"interface-range"}, ir(""), ir("  member-range ge-0-0-1 to ge-0-0-3;"), kwRead},
		// snmp knobs: accepted and warned as unenforced, by design. The
		// compiler names each one precisely to emit that advisory.
		{"trap-options", []string{"snmp"}, nil, sn(""), sn(" trap-options { source-address 10.0.0.1; }"), kwAdvisory},
		{"health-monitor", []string{"snmp"}, nil, sn(""), sn(" health-monitor { interval 60; }"), kwAdvisory},
		{"rmon", []string{"snmp"}, nil, sn(""), sn(" rmon { event 1 { description e; } }"), kwAdvisory},
		{"view", []string{"snmp"}, nil, sn(""), sn(" view v1 { oid .1.3.6.1; }"), kwAdvisory},
		{"userspace", []string{"system", "dataplane"}, nil, "system {\n dataplane-type userspace;\n dataplane { workers 4; }\n}\n",
			"system {\n dataplane-type userspace;\n dataplane { userspace { workers 4; } }\n}\n", kwRead},
	}
}
