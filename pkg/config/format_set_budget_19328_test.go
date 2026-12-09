package config

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

func buildAmplifiedHierarchical19328(ancestorLen, leaves int) string {
	var b strings.Builder
	b.Grow(ancestorLen + leaves*10 + 16)
	b.WriteString(strings.Repeat("k", ancestorLen))
	b.WriteString(" {\n")
	for i := range leaves {
		fmt.Fprintf(&b, "a%d;\n", i)
	}
	b.WriteString("}\n")
	return b.String()
}

func buildSchemaSplitFlatLine19328(groupNameLen, entries int) string {
	var b strings.Builder
	b.Grow(groupNameLen + entries*22 + 32)
	b.WriteString("set groups ")
	b.WriteString(strings.Repeat("g", groupNameLen))
	b.WriteString(" system")
	for i := range entries {
		fmt.Fprintf(&b, " domain-search d%d.example", i)
	}
	return b.String()
}

func cfgAuthzClasses19328(t *testing.T) *Config {
	t.Helper()
	src := `
system {
    host-name authz-19328;
    login {
        class denyall {
            permissions [ configure view ];
            deny-configuration ".*";
        }
        class limited {
            permissions [ configure view ];
            deny-configuration "system root-authentication";
        }
        class surcharged {
            permissions [ configure view ];
        }
    }
}
`
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse fixture: %v", errs)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("compile fixture: %v", err)
	}
	return cfg
}

func TestLoadMutationLinesAmplifiedRefused19328(t *testing.T) {
	// Acceptance fixture: 64 KiB ancestor key x 20,000 leaves (~1.31 GiB unfixed).
	payload := buildAmplifiedHierarchical19328(64<<10, 20_000)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	_, err := LoadMutationLines(payload)

	runtime.ReadMemStats(&after)
	allocDelta := after.TotalAlloc - before.TotalAlloc

	if !errors.Is(err, ErrFormatSetBudgetExceeded) {
		t.Fatalf("LoadMutationLines err=%v, want ErrFormatSetBudgetExceeded (#19328)", err)
	}
	const maxAllowedAlloc = 48 << 20
	if allocDelta > maxAllowedAlloc {
		t.Fatalf("LoadMutationLines allocated %d bytes (> %d ceiling) before refusing: %v", allocDelta, maxAllowedAlloc, err)
	}
}

func TestAuthorizeConfigLoadAmplifiedRefused19328(t *testing.T) {
	cfg := cfgAuthzClasses19328(t)
	// Acceptance fixture: 64 KiB ancestor key x 20,000 leaves (~1.31 GiB unfixed).
	payload := buildAmplifiedHierarchical19328(64<<10, 20_000)

	for _, class := range []string{"denyall", "limited", "surcharged"} {
		t.Run(class, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)

			err := AuthorizeConfigLoad(cfg, class, "merge", payload)

			runtime.ReadMemStats(&after)
			allocDelta := after.TotalAlloc - before.TotalAlloc

			if !errors.Is(err, ErrFormatSetBudgetExceeded) {
				t.Fatalf("AuthorizeConfigLoad(%s) err=%v, want ErrFormatSetBudgetExceeded (#19328)", class, err)
			}
			const maxAllowedAlloc = 48 << 20
			if allocDelta > maxAllowedAlloc {
				t.Fatalf("AuthorizeConfigLoad(%s) allocated %d bytes (> %d ceiling) before refusing: %v", class, allocDelta, maxAllowedAlloc, err)
			}
		})
	}
}

func TestFormatSetBudgetNestedDepthAndEscapeAmplification19328(t *testing.T) {
	t.Run("nested depth path amplification", func(t *testing.T) {
		// Depth 100 x 1 KiB per level = 100 KiB path x 500 leaves = ~50 MiB (> 32 MiB),
		// even though every individual token is only 1 KiB.
		const depth = 100
		const leaves = 500
		var b strings.Builder
		seg := strings.Repeat("d", 1024)
		for i := range depth {
			fmt.Fprintf(&b, "%s%d {\n", seg, i)
		}
		for i := range leaves {
			fmt.Fprintf(&b, "a%d;\n", i)
		}
		for range depth {
			b.WriteString("}\n")
		}
		tree, errs := NewParser(b.String()).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse nested fixture: %v", errs)
		}
		if err := tree.CheckFormatSetBudget(MaxFormatSetBytes, MaxFormatSetLines); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("CheckFormatSetBudget nested err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if _, err := tree.FormatSetLinesForLoadMergeBounded(MaxFormatSetBytes, MaxFormatSetLines); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("FormatSetLinesForLoadMergeBounded nested err=%v, want ErrFormatSetBudgetExceeded", err)
		}
	})

	t.Run("escape doubling amplification", func(t *testing.T) {
		// Raw key is 32 KiB of quotes (~19 MiB unescaped across 600 leaves),
		// but escaping doubles it to ~39 MiB (> 32 MiB).
		quoteKey := strings.Repeat(`"`, 32<<10)
		children := make([]*Node, 600)
		for i := range children {
			children[i] = &Node{Keys: []string{fmt.Sprintf("a%d", i)}, IsLeaf: true}
		}
		tree := &ConfigTree{
			Children: []*Node{
				{Keys: []string{quoteKey}, Children: children},
			},
		}
		if err := tree.CheckFormatSetBudget(MaxFormatSetBytes, MaxFormatSetLines); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("CheckFormatSetBudget escape err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if _, err := tree.FormatSetBounded(MaxFormatSetBytes, MaxFormatSetLines); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("FormatSetBounded escape err=%v, want ErrFormatSetBudgetExceeded", err)
		}
	})

	t.Run("line count ceiling", func(t *testing.T) {
		tree, errs := NewParser("system { a; b; c; d; e; }").Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		if _, err := tree.FormatSetLinesBounded(nil, MaxFormatSetBytes, 4); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("FormatSetLinesBounded(maxLines=4) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		lines, err := tree.FormatSetLinesBounded(nil, MaxFormatSetBytes, 5)
		if err != nil || len(lines) != 5 {
			t.Fatalf("FormatSetLinesBounded(maxLines=5) lines=%d err=%v", len(lines), err)
		}
	})

	t.Run("scoped path set and redacted bounded", func(t *testing.T) {
		payload := buildAmplifiedHierarchical19328(64<<10, 20_000)
		tree, errs := NewParser(payload).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		ancestor := strings.Repeat("k", 64<<10)
		if _, err := tree.FormatPathSetBounded([]string{ancestor}, MaxFormatSetBytes, MaxFormatSetLines); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("FormatPathSetBounded err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if _, err := tree.FormatPathSetRedactedBounded([]string{ancestor}, MaxFormatSetBytes, MaxFormatSetLines); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("FormatPathSetRedactedBounded err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if _, err := tree.FormatPathSetLinesBounded([]string{ancestor}, MaxFormatSetBytes, MaxFormatSetLines); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("FormatPathSetLinesBounded err=%v, want ErrFormatSetBudgetExceeded", err)
		}
	})
}

func TestAuthorizeExpandedAndSubtreeAmplifiedRefused19328(t *testing.T) {
	cfg := cfgAuthzClasses19328(t)
	payload := buildAmplifiedHierarchical19328(64<<10, 20_000)
	amplifiedTree, errs := NewParser(payload).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	smallTree, errs := NewParser("system { host-name ok; }").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse small: %v", errs)
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	err := AuthorizeExpandedCandidate(cfg, "limited", amplifiedTree, smallTree)

	runtime.ReadMemStats(&after)
	allocDelta := after.TotalAlloc - before.TotalAlloc
	if !errors.Is(err, ErrFormatSetBudgetExceeded) {
		t.Fatalf("AuthorizeExpandedCandidate(amplified candidate) err=%v, want ErrFormatSetBudgetExceeded", err)
	}
	if allocDelta > 16<<20 {
		t.Fatalf("AuthorizeExpandedCandidate allocated %d bytes (> 16 MiB)", allocDelta)
	}

	// Amplified active tree exercises formatActiveEffectiveSetLines19259 & literalSetLines19259.
	runtime.GC()
	runtime.ReadMemStats(&before)

	err = AuthorizeExpandedCandidate(cfg, "limited", smallTree, amplifiedTree)

	runtime.ReadMemStats(&after)
	allocDelta = after.TotalAlloc - before.TotalAlloc
	if !errors.Is(err, ErrFormatSetBudgetExceeded) {
		t.Fatalf("AuthorizeExpandedCandidate(amplified active) err=%v, want ErrFormatSetBudgetExceeded", err)
	}
	if allocDelta > 16<<20 {
		t.Fatalf("AuthorizeExpandedCandidate(amplified active) allocated %d bytes (> 16 MiB)", allocDelta)
	}

	ancestor := strings.Repeat("k", 64<<10)
	runtime.GC()
	runtime.ReadMemStats(&before)

	err = AuthorizeConfigMutationOnCandidate(cfg, "limited", nil, "delete "+ancestor, amplifiedTree)

	runtime.ReadMemStats(&after)
	allocDelta = after.TotalAlloc - before.TotalAlloc
	if !errors.Is(err, ErrFormatSetBudgetExceeded) {
		t.Fatalf("AuthorizeConfigMutationOnCandidate err=%v, want ErrFormatSetBudgetExceeded", err)
	}
	if allocDelta > 16<<20 {
		t.Fatalf("AuthorizeConfigMutationOnCandidate allocated %d bytes (> 16 MiB)", allocDelta)
	}
}

func TestGroupsAndApplyGroupsAmplifiedRefused19328(t *testing.T) {
	cfg := cfgAuthzClasses19328(t)
	longDesc := strings.Repeat("d", 64<<10)

	// Build a small hierarchical body (~76 KiB, 602 lines) that passes
	// LoadMutationLines cleanly, then expands <ge-*> across 600 interfaces
	// to ~39.3 MiB (> MaxFormatSetBytes) inside ExpandedMutationLines /
	// authorizeConfigLoadExpansion14981.
	buildGroupAmplified := func(groupName, applyExpr string) string {
		var b strings.Builder
		fmt.Fprintf(&b, "groups {\n    %s {\n        interfaces {\n            <ge-*> {\n                description %s;\n            }\n        }\n    }\n}\n", groupName, longDesc)
		fmt.Fprintf(&b, "apply-groups %s;\n", applyExpr)
		b.WriteString("interfaces {\n")
		for i := range 600 {
			fmt.Fprintf(&b, "    ge-0/0/%d {\n        unit 0;\n    }\n", i)
		}
		b.WriteString("}\n")
		return b.String()
	}

	t.Run("plain group expansion bounded in ExpandedMutationLines and AuthorizeConfigLoadOnCandidate", func(t *testing.T) {
		body := buildGroupAmplified("G", "G")
		// Premise: raw body passes LoadMutationLines (well under 32 MiB).
		if lines, err := LoadMutationLines(body); err != nil || len(lines) < 600 {
			t.Fatalf("premise failed: LoadMutationLines lines=%d err=%v", len(lines), err)
		}
		tree, errs := NewParser(body).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		if _, err := ExpandedMutationLines(tree); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("ExpandedMutationLines(plain group) err=%v, want ErrFormatSetBudgetExceeded", err)
		}

		// Candidate-aware load authorization exercises authorizeConfigLoadExpansion14981.
		cand, errs := NewParser("system { host-name base; }").Parse()
		if len(errs) > 0 {
			t.Fatalf("parse cand: %v", errs)
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)

		err := AuthorizeConfigLoadOnCandidate(cfg, "limited", cand, "merge", body)

		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("AuthorizeConfigLoadOnCandidate(plain group) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if delta := after.TotalAlloc - before.TotalAlloc; delta > 48<<20 {
			t.Fatalf("AuthorizeConfigLoadOnCandidate allocated %d bytes (> 48 MiB)", delta)
		}
	})

	t.Run("node var group expansion bounded in expandedNodeViewLines16428", func(t *testing.T) {
		body := buildGroupAmplified("node0", `"${node}"`)
		tree, errs := NewParser(body).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		if _, err := ExpandedMutationLines(tree); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("ExpandedMutationLines(${node} group) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if err := AuthorizeConfigLoadOnCandidate(cfg, "limited", nil, "merge", body); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("AuthorizeConfigLoadOnCandidate(${node} group) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
	})
}

func TestFlatLoadMutationLinesBudgetAndSchemaSplit19328(t *testing.T) {
	t.Run("flat line count exceeds MaxFormatSetLines", func(t *testing.T) {
		var b strings.Builder
		b.Grow((MaxFormatSetLines + 1) * 25)
		for range MaxFormatSetLines + 1 {
			b.WriteString("set system host-name fw\n")
		}
		if _, err := LoadMutationLines(b.String()); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("LoadMutationLines(200001 flat lines) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
	})

	t.Run("single #16598 schema-splitting flat line exceeds byte budget", func(t *testing.T) {
		// 64 KiB group name x 600 domain-search statements in ONE ~76 KiB flat line -> ~39.3 MiB.
		line := buildSchemaSplitFlatLine19328(64<<10, 600)
		if len(line) > 256<<10 {
			t.Fatalf("fixture too large (%d bytes)", len(line))
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)

		_, err := LoadMutationLines(line)

		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("LoadMutationLines(#16598 split) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if delta := after.TotalAlloc - before.TotalAlloc; delta > 32<<20 {
			t.Fatalf("LoadMutationLines(#16598 split) allocated %d bytes (> 32 MiB)", delta)
		}

		cfg := cfgAuthzClasses19328(t)
		if err := AuthorizeConfigMutation(cfg, "limited", nil, line); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("AuthorizeConfigMutation(#16598 split) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
	})

	t.Run("multi-line #16598 split threads remaining budget across lines", func(t *testing.T) {
		// 10 lines, each splitting into 64 KiB x 64 statements (~4 MiB each, ~40 MiB cumulative > 32 MiB).
		var b strings.Builder
		for i := range 10 {
			b.WriteString("set groups ")
			b.WriteString(strings.Repeat(fmt.Sprintf("%d", i), 64<<10))
			b.WriteString(" system")
			for j := range 64 {
				fmt.Fprintf(&b, " domain-search d%d.example", j)
			}
			b.WriteByte('\n')
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)

		_, err := LoadMutationLines(b.String())

		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("LoadMutationLines(multi-line #16598 split) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if delta := after.TotalAlloc - before.TotalAlloc; delta > 96<<20 {
			t.Fatalf("LoadMutationLines(multi-line #16598 split) allocated %d bytes (> 96 MiB)", delta)
		}
	})
}

func TestFormatSetBudgetBoundariesAndEdgeCases19328(t *testing.T) {
	t.Run("exact byte boundary without overcount across plain, quoted, and bracketed trees", func(t *testing.T) {
		cases := []struct {
			name      string
			tree      *ConfigTree
			loadMerge bool
		}{
			{
				name: "plain hierarchical",
				tree: func() *ConfigTree {
					tr, _ := NewParser("system { host-name fw1; services { ssh; } }").Parse()
					return tr
				}(),
			},
			{
				name: "authored quotes on bare keys",
				tree: func() *ConfigTree {
					tr, _ := NewParser(`"system" { "host-name" "fw1"; "services" { "ssh"; } }`).Parse()
					return tr
				}(),
			},
			{
				name: "multi-key container bracket group and adjacent child bracket group",
				tree: &ConfigTree{
					Children: []*Node{
						{
							Keys:          []string{"interfaces", "ge-0/0/0", "ge-0/0/1"},
							KeysBracketed: []bool{false, true, true},
							Children: []*Node{
								{
									Keys:          []string{"unit", "0", "1"},
									KeysBracketed: []bool{true, true, true},
									IsLeaf:        false,
									Children: []*Node{
										{Keys: []string{"description", "hello"}, IsLeaf: true},
									},
								},
							},
						},
					},
				},
			},
			{
				name: "load-merge single-key leaf bracket and inactive nameless policy term",
				tree: func() *ConfigTree {
					tr, _ := NewParser(`
policy-options {
    policy-statement P1 {
        inactive: term {
            t1 {
                from {
                    prefix-list [ "then" ];
                }
                then accept;
            }
            t2 {
                then reject;
            }
        }
    }
}
`).Parse()
					return tr
				}(),
				loadMerge: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var rendered string
				var err error
				if tc.loadMerge {
					rendered, err = tc.tree.FormatSetForLoadMergeBounded(0, 0)
				} else {
					rendered, err = tc.tree.FormatSetBounded(0, 0)
				}
				if err != nil {
					t.Fatalf("default (<=0) render failed: %v", err)
				}
				exact := len(rendered)
				if exact == 0 {
					t.Fatal("rendered empty output")
				}
				if tc.loadMerge {
					if got, err := tc.tree.FormatSetForLoadMergeBounded(exact, 0); err != nil || got != rendered {
						t.Fatalf("exact maxBytes=%d failed: err=%v", exact, err)
					}
					if _, err := tc.tree.FormatSetForLoadMergeBounded(exact-1, 0); !errors.Is(err, ErrFormatSetBudgetExceeded) {
						t.Fatalf("maxBytes=%d (exact-1) err=%v, want ErrFormatSetBudgetExceeded", exact-1, err)
					}
				} else {
					if got, err := tc.tree.FormatSetBounded(exact, 0); err != nil || got != rendered {
						t.Fatalf("exact maxBytes=%d failed: err=%v", exact, err)
					}
					if _, err := tc.tree.FormatSetBounded(exact-1, 0); !errors.Is(err, ErrFormatSetBudgetExceeded) {
						t.Fatalf("maxBytes=%d (exact-1) err=%v, want ErrFormatSetBudgetExceeded", exact-1, err)
					}
				}
			})
		}
	})

	t.Run("preflight accounts for authored quotes and bracket groups directly", func(t *testing.T) {
		tree := &ConfigTree{
			Children: []*Node{
				{
					Keys:          []string{"a", "b", "c"},
					KeysQuoted:    []bool{true, true, false},
					KeysBracketed: []bool{false, true, true},
					Children: []*Node{
						{Keys: []string{"leaf"}, IsLeaf: true},
					},
				},
			},
		}
		// Rendered line: `set "a" [ "b" c ] leaf\n` (23 bytes); unquoted/unbracketed would be `set a b c leaf\n` (15 bytes).
		rendered, err := tree.FormatSetBounded(0, 0)
		if err != nil {
			t.Fatalf("FormatSetBounded: %v", err)
		}
		if len(rendered) != 23 {
			t.Fatalf("unexpected rendered %q (len=%d)", rendered, len(rendered))
		}
		if err := tree.CheckFormatSetBudget(23, 0); err != nil {
			t.Fatalf("CheckFormatSetBudget(23) refused exact size: %v", err)
		}
		if err := tree.CheckFormatSetBudget(22, 0); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("CheckFormatSetBudget(22) err=%v, want ErrFormatSetBudgetExceeded (preflight undercounted quotes/brackets)", err)
		}
	})

	t.Run("emit-phase chargeLine rejects crossing cleanly", func(t *testing.T) {
		tree, errs := NewParser("system { host-name fw1; domain-name example.com; }").Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		var b strings.Builder
		emitBudget := newFormatSetBudget(30, 10)
		if err := formatSetNodesModeBounded(&b, tree.Children, nil, nil, nil, false, &emitBudget); !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("formatSetNodesModeBounded tight budget err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if b.Len() > 30 {
			t.Fatalf("builder exceeded budget: len=%d > 30", b.Len())
		}
	})

	t.Run("CheckFormatSetBudget zero output buffer allocation on amplified tree", func(t *testing.T) {
		payload := buildAmplifiedHierarchical19328(64<<10, 20_000)
		tree, errs := NewParser(payload).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)

		err := tree.CheckFormatSetBudget(MaxFormatSetBytes, MaxFormatSetLines)

		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrFormatSetBudgetExceeded) {
			t.Fatalf("CheckFormatSetBudget err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if delta := after.TotalAlloc - before.TotalAlloc; delta > 64<<10 {
			t.Fatalf("CheckFormatSetBudget allocated %d bytes (> 64 KiB)", delta)
		}
	})

	t.Run("nil receiver and empty tree across all bounded helpers", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			tree *ConfigTree
		}{
			{name: "nil", tree: nil},
			{name: "empty", tree: &ConfigTree{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if err := tc.tree.CheckFormatSetBudget(0, 0); err != nil {
					t.Fatalf("CheckFormatSetBudget: %v", err)
				}
				if s, err := tc.tree.FormatSetBounded(0, 0); err != nil || s != "" {
					t.Fatalf("FormatSetBounded: %q, %v", s, err)
				}
				if s, err := tc.tree.FormatPathSetBounded([]string{"system"}, 0, 0); err != nil || s != "" {
					t.Fatalf("FormatPathSetBounded: %q, %v", s, err)
				}
				if s, err := tc.tree.FormatPathSetRedactedBounded([]string{"system"}, 0, 0); err != nil || s != "" {
					t.Fatalf("FormatPathSetRedactedBounded: %q, %v", s, err)
				}
				if s, err := tc.tree.FormatSetForLoadMergeBounded(0, 0); err != nil || s != "" {
					t.Fatalf("FormatSetForLoadMergeBounded: %q, %v", s, err)
				}
				if lines, err := tc.tree.FormatSetLinesBounded(nil, 0, 0); err != nil || len(lines) != 0 {
					t.Fatalf("FormatSetLinesBounded: %v, %v", lines, err)
				}
				if lines, err := tc.tree.FormatSetLinesForLoadMergeBounded(0, 0); err != nil || len(lines) != 0 {
					t.Fatalf("FormatSetLinesForLoadMergeBounded: %v, %v", lines, err)
				}
				if lines, err := tc.tree.FormatPathSetLinesBounded([]string{"system"}, 0, 0); err != nil || len(lines) != 0 {
					t.Fatalf("FormatPathSetLinesBounded: %v, %v", lines, err)
				}
			})
		}
	})

	t.Run("scoped path set, redacted secrets, and FormatSetLinesBounded reuse", func(t *testing.T) {
		src := `
system {
    host-name sec-fw;
    root-authentication {
        plain-text-password-value supersecret123;
    }
}
`
		tree, errs := NewParser(src).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		pathOut, err := tree.FormatPathSetBounded([]string{"system", "host-name"}, 0, 0)
		if err != nil || pathOut != "set system host-name sec-fw\n" {
			t.Fatalf("FormatPathSetBounded = %q err=%v", pathOut, err)
		}
		pathLines, err := tree.FormatPathSetLinesBounded([]string{"system", "host-name"}, 0, 0)
		if err != nil || len(pathLines) != 1 || pathLines[0] != "set system host-name sec-fw" {
			t.Fatalf("FormatPathSetLinesBounded = %v err=%v", pathLines, err)
		}
		redacted, err := tree.FormatPathSetRedactedBounded([]string{"system"}, 0, 0)
		if err != nil {
			t.Fatalf("FormatPathSetRedactedBounded: %v", err)
		}
		if strings.Contains(redacted, "supersecret123") || !strings.Contains(redacted, SecretDataPlaceholder) {
			t.Fatalf("FormatPathSetRedactedBounded did not mask secret: %q", redacted)
		}
		if want := tree.FormatPathSetRedacted([]string{"system"}); redacted != want {
			t.Fatalf("FormatPathSetRedactedBounded mismatch: got %q want %q", redacted, want)
		}

		// Verify FormatSetLinesBounded reuses identical backing string data from reuse slice.
		first, err := tree.FormatSetLinesBounded(nil, 0, 0)
		if err != nil || len(first) == 0 {
			t.Fatalf("first FormatSetLinesBounded: %v %v", first, err)
		}
		second, err := tree.FormatSetLinesBounded(first, 0, 0)
		if err != nil || len(second) != len(first) {
			t.Fatalf("second FormatSetLinesBounded: %v %v", second, err)
		}
		for i := range first {
			if unsafe.StringData(first[i]) != unsafe.StringData(second[i]) {
				t.Fatalf("line %d was not reused from reuse slice", i)
			}
		}
	})
}

func TestFormatSetBoundedParityAndLegitimateControl19328(t *testing.T) {
	rich := `
/* top comment with "quotes" and \slash */
system {
    host-name fw-19328;
    inactive: services {
        ssh;
    }
    empty-stanza {
    }
}
policy-options {
    policy-statement P1 {
        inactive: term T1 {
            from {
                prefix-list [ PL1 "then" ];
            }
            then accept;
        }
    }
}
security {
    address-book global {
        /* addr note */
        address web 10.0.0.1/32;
    }
}
`
	tree, errs := NewParser(rich).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse rich: %v", errs)
	}

	gotSet, err := tree.FormatSetBounded(MaxFormatSetBytes, MaxFormatSetLines)
	if err != nil {
		t.Fatalf("FormatSetBounded: %v", err)
	}
	if want := tree.FormatSet(); gotSet != want {
		t.Fatalf("FormatSetBounded mismatch:\ngot:\n%s\nwant:\n%s", gotSet, want)
	}

	gotLines, err := tree.FormatSetLinesBounded(nil, MaxFormatSetBytes, MaxFormatSetLines)
	if err != nil {
		t.Fatalf("FormatSetLinesBounded: %v", err)
	}
	var wantLines []string
	for _, l := range strings.Split(gotSet, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			wantLines = append(wantLines, l)
		}
	}
	if len(gotLines) != len(wantLines) {
		t.Fatalf("FormatSetLinesBounded len=%d want %d", len(gotLines), len(wantLines))
	}
	for i := range gotLines {
		if gotLines[i] != wantLines[i] {
			t.Fatalf("line %d mismatch: got %q want %q", i, gotLines[i], wantLines[i])
		}
	}

	gotMerge, err := tree.FormatSetForLoadMergeBounded(MaxFormatSetBytes, MaxFormatSetLines)
	if err != nil {
		t.Fatalf("FormatSetForLoadMergeBounded: %v", err)
	}
	if want := tree.FormatSetForLoadMerge(); gotMerge != want {
		t.Fatalf("FormatSetForLoadMergeBounded mismatch:\ngot:\n%s\nwant:\n%s", gotMerge, want)
	}
	gotMergeLines, err := tree.FormatSetLinesForLoadMergeBounded(MaxFormatSetBytes, MaxFormatSetLines)
	if err != nil {
		t.Fatalf("FormatSetLinesForLoadMergeBounded: %v", err)
	}
	var wantMergeLines []string
	for _, l := range strings.Split(gotMerge, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			wantMergeLines = append(wantMergeLines, l)
		}
	}
	if len(gotMergeLines) != len(wantMergeLines) {
		t.Fatalf("FormatSetLinesForLoadMergeBounded len=%d want %d", len(gotMergeLines), len(wantMergeLines))
	}
	for i := range gotMergeLines {
		if gotMergeLines[i] != wantMergeLines[i] {
			t.Fatalf("merge line %d mismatch: got %q want %q", i, gotMergeLines[i], wantMergeLines[i])
		}
	}

	// Legitimate large hierarchical config (5,000 address entries) must pass cleanly.
	var legit strings.Builder
	legit.WriteString("security {\n    address-book global {\n")
	for i := range 5_000 {
		fmt.Fprintf(&legit, "        address a%d 10.0.%d.%d/32;\n", i, (i>>8)&0xff, i&0xff)
	}
	legit.WriteString("    }\n}\n")

	cfg := cfgAuthzClasses19328(t)
	if err := AuthorizeConfigLoad(cfg, "limited", "merge", legit.String()); err != nil {
		t.Fatalf("legitimate 5000-entry hierarchical load refused: %v", err)
	}
}
