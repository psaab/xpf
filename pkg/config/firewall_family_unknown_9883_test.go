package config

import (
	"strings"
	"testing"
)

// #9883: a braced filter under an UNKNOWN address family folded into the IPv4
// pool on the tolerant path while the #9017 warning told the operator it
// compiles to NOTHING — an inverted diagnostic. The fix quarantines
// undeclared families out of BOTH pools in compileFirewall, making the message
// true on every route. Each cell below asserts the message text and the pool
// membership AGREE (the issue's acceptance), on both ingress routes.

// #18954: the unknown-family diagnostic's tail is per-arm. The strict
// arm refuses the commit, so its tail says so; the compiles-to-NOTHING
// wording stays on the lenient arm, where the family is warned and
// skipped and the committed config silently lacks the filter. The
// constants pin each arm's wording literally (not by builder reference,
// so a tail swap cannot satisfy them tautologically); the head ("is not
// a known address family") is shared and unchanged.
const (
	strictTail9017  = "— the commit is refused (#9017)"
	lenientTail9017 = "— the filter under it compiles to NOTHING: it commits clean, renders in `show configuration`, and enforces no rule at all (#9017)"
)

func hier9883(t *testing.T, text string) *ConfigTree {
	t.Helper()
	root, perrs := NewParser(text).Parse()
	if len(perrs) > 0 {
		t.Fatalf("parse hierarchical: %v", perrs)
	}
	return &ConfigTree{Children: root.Children}
}

// TestUnknownFamilyMessageAndPoolsAgree9883 is the defect itself, one cell per
// route: flat-set and braced spellings of a filter under `family inett` must
// both warn (lenient) / reject (strict) with the NOTHING message AND leave the
// filter out of both pools. Before the fix the braced lenient cell installed
// BAD into FiltersInet while warning it enforces nothing.
func TestUnknownFamilyMessageAndPoolsAgree9883(t *testing.T) {
	const filter = "BAD"
	routes := []struct {
		name string
		tree func(t *testing.T) *ConfigTree
	}{
		{"flat-set", func(t *testing.T) *ConfigTree {
			return buildTree(t, []string{
				"set firewall family inett filter BAD term T1 from protocol tcp",
				"set firewall family inett filter BAD term T1 then discard",
			})
		}},
		{"braced", func(t *testing.T) *ConfigTree {
			return hier9883(t, `firewall {
				family inett {
					filter BAD {
						term T1 {
							from { protocol tcp; }
							then { discard; }
						}
					}
				}
			}`)
		}},
	}
	for _, r := range routes {
		t.Run(r.name+"/strict-rejects", func(t *testing.T) {
			_, err := CompileConfig(r.tree(t))
			if err == nil {
				t.Fatalf("strict compile accepted family %q", "inett")
			}
			if !strings.Contains(err.Error(), "inett") ||
				!strings.Contains(err.Error(), "is not a known address family") ||
				!strings.Contains(err.Error(), strictTail9017) {
				t.Fatalf("strict refusal must name the token and say the commit is refused (#18954): %v", err)
			}
		})
		t.Run(r.name+"/lenient-warns-and-installs-nothing", func(t *testing.T) {
			cfg, err := CompileConfigLenient(r.tree(t))
			if err != nil {
				t.Fatalf("lenient compile must not brick on an unknown family (#1960): %v", err)
			}
			var warned bool
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "inett") && strings.Contains(w, "is not a known address family") && strings.Contains(w, lenientTail9017) {
					warned = true
				}
			}
			if !warned {
				t.Fatalf("lenient path said NOTHING about family %q (warnings=%v)", "inett", cfg.Warnings)
			}
			// THE AGREEMENT: the message says NOTHING is installed, so neither
			// pool may carry the filter.
			if _, ok := cfg.Firewall.FiltersInet[filter]; ok {
				t.Errorf("quarantine breach: %q landed in FiltersInet while the warning says NOTHING", filter)
			}
			if _, ok := cfg.Firewall.FiltersInet6[filter]; ok {
				t.Errorf("quarantine breach: %q landed in FiltersInet6 while the warning says NOTHING", filter)
			}
			if got := len(cfg.Firewall.FiltersInet) + len(cfg.Firewall.FiltersInet6); got != 0 {
				t.Errorf("unknown-family filter minted %d pool entries, want 0", got)
			}
		})
	}
}

// TestDeclaredFamiliesStillInstall9883 guards the quarantine against
// overreach: inet/inet6/any must keep installing exactly where they did, with
// no unknown-token warning, on both routes.
func TestDeclaredFamiliesStillInstall9883(t *testing.T) {
	for _, tc := range []struct {
		family      string
		inet, inet6 int
	}{
		{"inet", 1, 0},
		{"inet6", 0, 1},
		{"any", 1, 1},
	} {
		t.Run("flat-"+tc.family, func(t *testing.T) {
			cfg, err := CompileConfigLenient(buildTree(t, []string{
				"set firewall family " + tc.family + " filter OK term T1 from protocol tcp",
				"set firewall family " + tc.family + " filter OK term T1 then discard",
			}))
			if err != nil {
				t.Fatalf("lenient compile: %v", err)
			}
			assertDeclaredInstall9883(t, cfg, tc.family, tc.inet, tc.inet6)
		})
		t.Run("braced-"+tc.family, func(t *testing.T) {
			cfg, err := CompileConfigLenient(hier9883(t, `firewall {
				family `+tc.family+` {
					filter OK {
						term T1 {
							from { protocol tcp; }
							then { discard; }
						}
					}
				}
			}`))
			if err != nil {
				t.Fatalf("lenient compile: %v", err)
			}
			assertDeclaredInstall9883(t, cfg, tc.family, tc.inet, tc.inet6)
		})
	}
}

func assertDeclaredInstall9883(t *testing.T, cfg *Config, family string, wantInet, wantInet6 int) {
	t.Helper()
	if got := len(cfg.Firewall.FiltersInet); got != wantInet {
		t.Errorf("family %s: FiltersInet = %d, want %d", family, got, wantInet)
	}
	if got := len(cfg.Firewall.FiltersInet6); got != wantInet6 {
		t.Errorf("family %s: FiltersInet6 = %d, want %d", family, got, wantInet6)
	}
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "not a known address family") {
			t.Errorf("family %s: declared family drew an unknown-token warning: %s", family, w)
		}
	}
}

// TestUnknownFamilyEscapesCollisionGate9883: the #3884 gate exists to catch
// last-write-wins overwrites in FiltersInet. A quarantined family writes
// nothing, so `inett/X` + `inet/X` must NOT draw the collision warning —
// otherwise the two gates contradict each other on one config (the same
// defect class, moved not fixed). The token gate names the typo instead, and
// the declared filter installs alone.
func TestUnknownFamilyEscapesCollisionGate9883(t *testing.T) {
	text := `firewall {
		family inett {
			filter X { term T1 { then { discard; } } }
		}
		family inet {
			filter X { term T1 { then { accept; } } }
		}
	}`
	t.Run("strict-names-the-token", func(t *testing.T) {
		_, err := CompileConfig(hier9883(t, text))
		if err == nil {
			t.Fatal("strict compile accepted an unknown family, want rejection")
		}
		if !strings.Contains(err.Error(), "inett") {
			t.Fatalf("strict refusal must name the unknown token: %v", err)
		}
		if strings.Contains(err.Error(), "#3884") || strings.Contains(err.Error(), "silently overwrites") {
			t.Fatalf("strict refusal blamed the collision gate instead of the typo: %v", err)
		}
	})
	t.Run("lenient-token-warning-only", func(t *testing.T) {
		cfg, err := CompileConfigLenient(hier9883(t, text))
		if err != nil {
			t.Fatalf("lenient compile must not brick (#1960): %v", err)
		}
		var tokenWarned bool
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "inett") {
				tokenWarned = true
			}
			if strings.Contains(w, "#3884") || strings.Contains(w, "silently overwrites") {
				t.Errorf("quarantined family drew a collision warning for an overwrite that cannot happen: %s", w)
			}
		}
		if !tokenWarned {
			t.Fatalf("lenient path did not warn about family %q (warnings=%v)", "inett", cfg.Warnings)
		}
		// The declared definition installs alone — nothing overwrote it.
		got, ok := cfg.Firewall.FiltersInet["X"]
		if !ok {
			t.Fatalf("declared family inet filter X was not installed (pools: inet=%d inet6=%d)",
				len(cfg.Firewall.FiltersInet), len(cfg.Firewall.FiltersInet6))
		}
		if len(got.Terms) != 1 || got.Terms[0].Action != FilterActionAccept {
			t.Errorf("inet/X installed with wrong terms (quarantined copy leaked in?): %+v", got.Terms)
		}
	})
}

// TestHookedQuarantinedFilterDanglesLenient9883: an interface hook naming a
// quarantined filter dangles. Strict rejects the token; lenient boots with
// BOTH warnings true at once (unknown token + dangling reference) and empty
// pools. Per #3296, the snapshot-integrity backstop then refuses to publish such
// a snapshot (fail-closed — proven in #3296; this cell pins the backstop INPUT:
// pools empty + hook dangling + both warnings, not the Rust refusal itself), so
// the hook never degrades to Accept on the userspace path.
func TestHookedQuarantinedFilterDanglesLenient9883(t *testing.T) {
	text := `firewall {
		family inett {
			filter BAD { term T1 { then { discard; } } }
		}
	}
	interfaces {
		ge-0/0/0 {
			unit 0 {
				family inet {
					filter { input BAD; }
				}
			}
		}
	}`
	t.Run("strict-rejects", func(t *testing.T) {
		_, err := CompileConfig(hier9883(t, text))
		if err == nil {
			t.Fatal("strict compile accepted an unknown family with a hook, want rejection")
		}
		if !strings.Contains(err.Error(), "inett") {
			t.Fatalf("strict refusal must name the unknown token: %v", err)
		}
	})
	t.Run("lenient-warns-twice-pools-empty", func(t *testing.T) {
		cfg, err := CompileConfigLenient(hier9883(t, text))
		if err != nil {
			t.Fatalf("lenient compile must not brick (#1960): %v", err)
		}
		var tokenWarned, danglingWarned bool
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "inett") {
				tokenWarned = true
			}
			if strings.Contains(w, "undefined filter") {
				danglingWarned = true
			}
		}
		if !tokenWarned {
			t.Errorf("missing unknown-token warning (warnings=%v)", cfg.Warnings)
		}
		if !danglingWarned {
			t.Errorf("missing dangling-reference warning for the hooked quarantine (warnings=%v)", cfg.Warnings)
		}
		if _, ok := cfg.Firewall.FiltersInet["BAD"]; ok {
			t.Errorf("quarantine breach: hooked BAD landed in FiltersInet")
		}
		if _, ok := cfg.Firewall.FiltersInet6["BAD"]; ok {
			t.Errorf("quarantine breach: hooked BAD landed in FiltersInet6")
		}
		// The hook itself is still recorded — only its target is absent.
		u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
		if u.FilterInputV4 != "BAD" {
			t.Errorf("interface hook lost: FilterInputV4=%q, want %q", u.FilterInputV4, "BAD")
		}
	})
}

// TestMultiKeyFamilyChildCannotSplitGateAndCompiler9883 is the nested
// multi-key coverage: a set-shape family child carrying extra keys (only
// producible via a peer-synced / hand-built AST — the parser and SetPath
// always mint single-key children, and a flat-set unknown collapses to a
// LEAF) must not split the gate from the compiler in either direction.
func TestMultiKeyFamilyChildCannotSplitGateAndCompiler9883(t *testing.T) {
	mkChild := func(keys []string, name string) *ConfigTree {
		return &ConfigTree{Children: []*Node{
			{Keys: []string{"firewall"}, Children: []*Node{
				{Keys: []string{"family"}, Children: []*Node{
					{Keys: keys, Children: []*Node{
						{Keys: []string{"filter", name}, Children: []*Node{
							{Keys: []string{"term", "T1"}, Children: []*Node{
								{Keys: []string{"then", "discard"}, IsLeaf: true},
							}},
						}},
					}},
				}},
			}},
		}}
	}
	for _, tc := range []struct {
		name string
		keys []string
		want string
	}{
		// Undeclared leading + declared trailing: the old compiler read
		// Keys[1] ("inet") and INSTALLED while the gate warned NOTHING.
		{"undeclared-leading", []string{"inett", "inet"}, "F"},
		// Declared leading + undeclared trailing: the old gate read Keys[0]
		// ("inet") only and the old compiler quarantined on Keys[1] — a
		// strict silent void with no diagnostic anywhere.
		{"declared-leading", []string{"inet", "inett"}, "G"},
	} {
		t.Run(tc.name+"/strict-rejects-naming-trailing-or-leading", func(t *testing.T) {
			_, err := CompileConfig(mkChild(tc.keys, tc.want))
			if err == nil {
				t.Fatalf("strict compile accepted multi-key child %q with no diagnostic", tc.keys)
			}
			if !strings.Contains(err.Error(), "inett") ||
				!strings.Contains(err.Error(), "is not a known address family") ||
				!strings.Contains(err.Error(), strictTail9017) {
				t.Fatalf("strict refusal must name the undeclared token with the unknown-family head and refused tail (#18954): %v", err)
			}
		})
		t.Run(tc.name+"/lenient-warns-and-installs-nothing", func(t *testing.T) {
			cfg, err := CompileConfigLenient(mkChild(tc.keys, tc.want))
			if err != nil {
				t.Fatalf("lenient compile must not brick (#1960): %v", err)
			}
			var warned bool
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "inett") && strings.Contains(w, "is not a known address family") && strings.Contains(w, lenientTail9017) {
					warned = true
				}
			}
			if !warned {
				t.Fatalf("lenient path silent on multi-key child %q (warnings=%v)", tc.keys, cfg.Warnings)
			}
			if _, ok := cfg.Firewall.FiltersInet[tc.want]; ok {
				t.Errorf("quarantine breach: %q installed from multi-key child %q", tc.want, tc.keys)
			}
			if _, ok := cfg.Firewall.FiltersInet6[tc.want]; ok {
				t.Errorf("quarantine breach: %q installed from multi-key child %q", tc.want, tc.keys)
			}
		})
	}
	// Packed-shape residue: `family inet inett { filter H }` — the trailing
	// token rides on the family node itself (Keys[2:]) rather than a child.
	t.Run("packed-residue", func(t *testing.T) {
		tree := &ConfigTree{Children: []*Node{
			{Keys: []string{"firewall"}, Children: []*Node{
				{Keys: []string{"family", "inet", "inett"}, Children: []*Node{
					{Keys: []string{"filter", "H"}, Children: []*Node{
						{Keys: []string{"term", "T1"}, Children: []*Node{
							{Keys: []string{"then", "discard"}, IsLeaf: true},
						}},
					}},
				}},
			}},
		}}
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("strict compile accepted packed residue [family inet inett] with no diagnostic")
		} else if !strings.Contains(err.Error(), "inett") ||
			!strings.Contains(err.Error(), "is not a known address family") ||
			!strings.Contains(err.Error(), strictTail9017) {
			t.Fatalf("strict refusal must name the undeclared trailing token with the unknown-family head and refused tail (#18954): %v", err)
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient compile must not brick (#1960): %v", err)
		}
		var warned bool
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "inett") && strings.Contains(w, "is not a known address family") && strings.Contains(w, lenientTail9017) {
				warned = true
			}
		}
		if !warned {
			t.Fatalf("lenient path silent on packed residue (warnings=%v)", cfg.Warnings)
		}
		if _, ok := cfg.Firewall.FiltersInet["H"]; ok {
			t.Error("quarantine breach: H installed from packed residue node")
		}
		if _, ok := cfg.Firewall.FiltersInet6["H"]; ok {
			t.Error("quarantine breach: H installed from packed residue node")
		}
	})
}

// TestEmptyPermittedSetFailsLoud9883 (GPT-LOW): an empty permitted set (the
// schema could not be read) disables BOTH the quarantine and the token gate —
// and compileFirewall's IPv4 default restores the pre-#9883 wrong-family fold.
// That fold must never be silent: the gate warns loud (lenient) / hard-rejects
// (strict) whenever a firewall family is present. With no families there is
// nothing to fold and the gate stays silent.
func TestEmptyPermittedSetFailsLoud9883(t *testing.T) {
	// The quarantine helper declines to judge on empty (documented fold).
	m := familyMember{AfNode: &Node{Keys: []string{"inett"}}, Af: "inett"}
	if firewallFamilyQuarantined9883(m, map[string]bool{}) {
		t.Fatal("empty permitted set must decline to judge (return false), not quarantine everything into an outage")
	}
	if firewallFamilyQuarantined9883(m, nil) {
		t.Fatal("nil permitted set must decline to judge (return false)")
	}

	// The gate fails loud on empty — mock the schema unreadable.
	orig := schemaFirewall.children["family"]
	schemaFirewall.children["family"] = nil
	defer func() { schemaFirewall.children["family"] = orig }()
	if got := firewallFamilyPermitted9017(); len(got) != 0 {
		t.Fatalf("precondition: mocked schema must yield an empty permitted set, got %v", got)
	}

	withFamily := hier9883(t, `firewall { family inet { filter F { term T1 { then { accept; } } } } }`)
	if _, err := validateFirewallFilterFamilyTokensAST(withFamily.Children, false); err == nil {
		t.Fatal("strict gate with an unreadable schema must hard-reject when a firewall family is present, got nil")
	} else if !strings.Contains(err.Error(), "schema unreadable") {
		t.Fatalf("strict refusal must name the schema failure, got: %v", err)
	}
	if warns, err := validateFirewallFilterFamilyTokensAST(withFamily.Children, true); err != nil {
		t.Fatalf("lenient gate with an unreadable schema must warn, not error: %v", err)
	} else if len(warns) != 1 || !strings.Contains(warns[0], "schema unreadable") {
		t.Fatalf("lenient gate must warn loud on an unreadable schema, got %v", warns)
	}

	// No firewall families — nothing to fold, nothing at risk, stays silent.
	empty := &ConfigTree{Children: []*Node{{Keys: []string{"system"}}}}
	if warns, err := validateFirewallFilterFamilyTokensAST(empty.Children, true); err != nil || len(warns) != 0 {
		t.Fatalf("gate with no firewall families must stay silent on empty schema, got warns=%v err=%v", warns, err)
	}
	if _, err := validateFirewallFilterFamilyTokensAST(empty.Children, false); err != nil {
		t.Fatalf("strict gate with no firewall families must stay silent on empty schema, got %v", err)
	}
}

// TestDeclaredFamilyDestArms9883 (SPARK-F2): every schema-DECLARED firewall family
// must have an explicit dest arm in compileFirewall's switch — a 4th declared
// family must NOT silently inherit the IPv4 default (that would reintroduce the
// pre-#9883 wrong-pool compile for the new family). Declaring a fourth family
// without adding its arm turns this RED with instructions.
func TestDeclaredFamilyDestArms9883(t *testing.T) {
	permitted := firewallFamilyPermitted9017()
	if len(permitted) == 0 {
		t.Fatal("precondition: schema must declare at least one firewall family")
	}
	// The explicit arms in compileFirewall today, with their expected pools.
	// Keep in sync with the dest switch (inet/inet6/any); a new family adds a
	// row here AND an arm there.
	wantPools := map[string][3]int{
		"inet":               {1, 0, 0},
		"inet6":              {0, 1, 0},
		"any":                {1, 1, 0},
		"bridge":             {0, 0, 1},
		"ethernet-switching": {0, 0, 1},
	}
	for fam := range permitted {
		want, ok := wantPools[fam]
		if !ok {
			t.Errorf("firewall family %q is schema-declared but has NO explicit dest arm "+
				"in compileFirewall — add a `case %q:` arm (SPARK-F2) and a row in this test; "+
				"it must NOT silently inherit the IPv4 default", fam, fam)
			continue
		}
		// Pin the arm's pools end-to-end (braced route; flat pinned by
		// TestDeclaredFamiliesStillInstall9883).
		cfg, err := CompileConfigLenient(hier9883(t, `firewall {
			family `+fam+` {
				filter OK {
					term T1 {
						from { protocol tcp; }
						then { discard; }
					}
				}
			}
		}`))
		if err != nil {
			t.Errorf("family %s: lenient compile: %v", fam, err)
			continue
		}
		if got := len(cfg.Firewall.FiltersInet); got != want[0] {
			t.Errorf("family %s: FiltersInet = %d, want %d (dest arm drift)", fam, got, want[0])
		}
		if got := len(cfg.Firewall.FiltersInet6); got != want[1] {
			t.Errorf("family %s: FiltersInet6 = %d, want %d (dest arm drift)", fam, got, want[1])
		}
		if got := len(cfg.Firewall.FiltersBridge); got != want[2] {
			t.Errorf("family %s: FiltersBridge = %d, want %d (dest arm drift)", fam, got, want[2])
		}
	}
}
