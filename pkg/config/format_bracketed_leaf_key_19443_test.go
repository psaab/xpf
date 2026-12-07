package config

import (
	"slices"
	"strings"
	"testing"
)

// applyFlatSetLines19443 builds a ConfigTree by replaying flat set commands
// through the exact operator ingress pair (ParseSetVerbGroupedClosed +
// SetPathQuotedGrouped).
func applyFlatSetLines19443(t *testing.T, lines []string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		verb, path, quoted, grouped, closed, err := ParseSetVerbGroupedClosed(line)
		if err != nil {
			t.Fatalf("ParseSetVerbGroupedClosed(%q): %v", line, err)
		}
		switch verb {
		case "set":
			if err := tree.SetPathQuotedGrouped(path, quoted, grouped, closed); err != nil {
				t.Fatalf("SetPathQuotedGrouped(%q): %v", line, err)
			}
		case "deactivate":
			if err := tree.DeactivatePathGrouped(path, grouped); err != nil {
				t.Fatalf("DeactivatePathGrouped(%q): %v", line, err)
			}
		default:
			t.Fatalf("ParseSetVerbGroupedClosed(%q) unexpected verb = %q", line, verb)
		}
	}
	return tree
}

// TestBracketedLeafKeyInactiveMarkerRoundTrip19443 pins the #19443 defect:
// flat `set` lists containing bare `inactive:` build a bracketed leaf with
// unquoted `inactive:` provenance. Format() must quote `"inactive:"` inside
// `[ ... ]` so hierarchical re-parse (HA config sync, rollback, rescue) does
// not hit parseStatement's inline-inactive truncation and silently drop
// `inactive:` and all subsequent list members.
//
// FAIL-ON-REVERT: reverting bracketedLeafKey emits `inactive:` unquoted,
// causing NewParser(tree.Format()).Parse() to truncate the key list before
// `inactive:` and drop both `inactive:` and every trailing list member.
func TestBracketedLeafKeyInactiveMarkerRoundTrip19443(t *testing.T) {
	t.Run("policy source-address", func(t *testing.T) {
		tree := applyFlatSetLines19443(t, []string{
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security address-book global address inactive: 10.0.0.1/32",
			"set security address-book global address real-block 10.0.0.2/32",
			"set security policies from-zone trust to-zone untrust policy p1 match source-address [ inactive: real-block ]",
			"set security policies from-zone trust to-zone untrust policy p1 match destination-address any",
			"set security policies from-zone trust to-zone untrust policy p1 match application any",
			"set security policies from-zone trust to-zone untrust policy p1 then deny",
		})

		origCfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("strict CompileConfig(orig) failed: %v", err)
		}
		wantAddrs := []string{"inactive:", "real-block"}
		assertPolicySourceAddresses19443(t, "orig", origCfg, wantAddrs)

		formatted := tree.Format()
		if !strings.Contains(formatted, `source-address [ "inactive:" real-block ];`) {
			t.Fatalf("Format() did not quote inactive: inside bracketed leaf:\n%s", formatted)
		}

		reparsed, errs := NewParser(formatted).Parse()
		if len(errs) != 0 {
			t.Fatalf("NewParser(Format()) errors: %v\n%s", errs, formatted)
		}
		reparsedCfg, err := CompileConfig(reparsed)
		if err != nil {
			t.Fatalf("strict CompileConfig(reparsed) failed: %v\n%s", err, formatted)
		}
		assertPolicySourceAddresses19443(t, "reparsed", reparsedCfg, wantAddrs)

		if got := reparsed.Format(); got != formatted {
			t.Fatalf("Format() is not a fixed point:\nwant:\n%s\ngot:\n%s", formatted, got)
		}

		// Both flat serializers must quote inactive: and round-trip cleanly.
		for label, flat := range map[string]string{
			"FormatSet":             tree.FormatSet(),
			"FormatSetForLoadMerge": tree.FormatSetForLoadMerge(),
		} {
			if !strings.Contains(flat, `"inactive:"`) {
				t.Fatalf("%s did not quote inactive::\n%s", label, flat)
			}
			replayed := applyFlatSetLines19443(t, strings.Split(flat, "\n"))
			replayedHier, herrs := NewParser(replayed.Format()).Parse()
			if len(herrs) != 0 {
				t.Fatalf("%s replay Format()->Parse() errors: %v\n%s", label, herrs, replayed.Format())
			}
			replayedCfg, err := CompileConfig(replayedHier)
			if err != nil {
				t.Fatalf("%s replay CompileConfig failed: %v\n%s", label, err, replayed.Format())
			}
			assertPolicySourceAddresses19443(t, label+" replay", replayedCfg, wantAddrs)
		}
	})

	t.Run("apply-groups", func(t *testing.T) {
		tree := applyFlatSetLines19443(t, []string{
			"set groups inactive: system host-name from-inactive",
			"set groups G system domain-name example.com",
			"set apply-groups [ inactive: G ]",
		})

		origCfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("strict CompileConfig(orig) failed: %v", err)
		}
		if origCfg.System.HostName != "from-inactive" || origCfg.System.DomainName != "example.com" {
			t.Fatalf("orig compiled system = (%q, %q), want (from-inactive, example.com)",
				origCfg.System.HostName, origCfg.System.DomainName)
		}

		formatted := tree.Format()
		if !strings.Contains(formatted, `apply-groups [ "inactive:" G ];`) {
			t.Fatalf("Format() did not quote inactive: in apply-groups:\n%s", formatted)
		}

		reparsed, errs := NewParser(formatted).Parse()
		if len(errs) != 0 {
			t.Fatalf("NewParser(Format()) errors: %v\n%s", errs, formatted)
		}
		ag := reparsed.FindChild("apply-groups")
		if ag == nil {
			t.Fatalf("apply-groups missing after Format()->Parse():\n%s", formatted)
		}
		if ag.Inactive {
			t.Fatalf("apply-groups became Inactive after Format()->Parse():\n%s", formatted)
		}
		wantKeys := []string{"apply-groups", "inactive:", "G"}
		if !slices.Equal(ag.Keys, wantKeys) {
			t.Fatalf("apply-groups keys = %q, want %q\n%s", ag.Keys, wantKeys, formatted)
		}
		wantBracketed := []bool{false, true, true}
		if !slices.Equal(ag.KeysBracketed, wantBracketed) {
			t.Fatalf("apply-groups KeysBracketed = %v, want %v\n%s", ag.KeysBracketed, wantBracketed, formatted)
		}
		reparsedCfg, err := CompileConfig(reparsed)
		if err != nil {
			t.Fatalf("strict CompileConfig(reparsed) failed: %v\n%s", err, formatted)
		}
		if reparsedCfg.System.HostName != "from-inactive" || reparsedCfg.System.DomainName != "example.com" {
			t.Fatalf("reparsed compiled system = (%q, %q), want (from-inactive, example.com)",
				reparsedCfg.System.HostName, reparsedCfg.System.DomainName)
		}
		if got := reparsed.Format(); got != formatted {
			t.Fatalf("Format() is not a fixed point:\nwant:\n%s\ngot:\n%s", formatted, got)
		}

		for label, flat := range map[string]string{
			"FormatSet":             tree.FormatSet(),
			"FormatSetForLoadMerge": tree.FormatSetForLoadMerge(),
		} {
			if !strings.Contains(flat, `"inactive:"`) {
				t.Fatalf("%s did not quote inactive::\n%s", label, flat)
			}
			replayed := applyFlatSetLines19443(t, strings.Split(flat, "\n"))
			replayedHier, herrs := NewParser(replayed.Format()).Parse()
			if len(herrs) != 0 {
				t.Fatalf("%s replay Format()->Parse() errors: %v\n%s", label, herrs, replayed.Format())
			}
			replayedCfg, err := CompileConfig(replayedHier)
			if err != nil {
				t.Fatalf("%s replay CompileConfig failed: %v\n%s", label, err, replayed.Format())
			}
			if replayedCfg.System.HostName != "from-inactive" || replayedCfg.System.DomainName != "example.com" {
				t.Fatalf("%s replay system = (%q, %q), want (from-inactive, example.com)",
					label, replayedCfg.System.HostName, replayedCfg.System.DomainName)
			}
		}
	})

	t.Run("deactivated bracketed leaf with literal inactive:", func(t *testing.T) {
		tree := applyFlatSetLines19443(t, []string{
			"set groups inactive: system host-name from-inactive",
			"set groups G system domain-name example.com",
			"set apply-groups [ inactive: G ]",
			"deactivate apply-groups",
		})
		formatted := tree.Format()
		if !strings.Contains(formatted, `inactive: apply-groups [ "inactive:" G ];`) {
			t.Fatalf("Format() did not preserve deactivated leaf + quoted literal inactive::\n%s", formatted)
		}
		reparsed, errs := NewParser(formatted).Parse()
		if len(errs) != 0 {
			t.Fatalf("NewParser(Format()) errors: %v\n%s", errs, formatted)
		}
		ag := reparsed.FindChild("apply-groups")
		if ag == nil {
			t.Fatalf("apply-groups missing after Format()->Parse():\n%s", formatted)
		}
		if !ag.Inactive {
			t.Fatalf("apply-groups lost Inactive flag:\n%s", formatted)
		}
		wantKeys := []string{"apply-groups", "inactive:", "G"}
		wantBracketed := []bool{false, true, true}
		if !slices.Equal(ag.Keys, wantKeys) {
			t.Fatalf("deactivated apply-groups keys = %q, want %q\n%s", ag.Keys, wantKeys, formatted)
		}
		if !slices.Equal(ag.KeysBracketed, wantBracketed) {
			t.Fatalf("deactivated apply-groups KeysBracketed = %v, want %v\n%s", ag.KeysBracketed, wantBracketed, formatted)
		}
		if got := reparsed.Format(); got != formatted {
			t.Fatalf("deactivated leaf Format() is not a fixed point:\nwant:\n%s\ngot:\n%s", formatted, got)
		}
		// Deactivated apply-groups must not apply either group on strict compile.
		cfg, err := CompileConfig(reparsed)
		if err != nil {
			t.Fatalf("strict CompileConfig(reparsed) failed: %v", err)
		}
		if cfg.System.HostName != "" || cfg.System.DomainName != "" {
			t.Fatalf("deactivated apply-groups unexpectedly inherited (%q, %q)",
				cfg.System.HostName, cfg.System.DomainName)
		}
	})
}

func assertPolicySourceAddresses19443(t *testing.T, label string, cfg *Config, want []string) {
	t.Helper()
	if cfg == nil || len(cfg.Security.Policies) != 1 || len(cfg.Security.Policies[0].Policies) != 1 {
		t.Fatalf("%s: expected 1 policy, got %+v", label, cfg.Security.Policies)
	}
	got := cfg.Security.Policies[0].Policies[0].Match.SourceAddresses
	if !slices.Equal(got, want) {
		t.Fatalf("%s: SourceAddresses = %q, want %q", label, got, want)
	}
}

type bracketedListShape19443 struct {
	name      string
	keys      func(tok string) []string
	bracketed func() []bool
	tokIdx    int
}

var allBracketedListShapes19443 = []bracketedListShape19443{
	{
		name:      "single",
		keys:      func(tok string) []string { return []string{"leaf", tok} },
		bracketed: func() []bool { return []bool{false, true} },
		tokIdx:    1,
	},
	{
		name:      "leading",
		keys:      func(tok string) []string { return []string{"leaf", tok, "trailer"} },
		bracketed: func() []bool { return []bool{false, true, true} },
		tokIdx:    1,
	},
	{
		name:      "trailing",
		keys:      func(tok string) []string { return []string{"leaf", "leading", tok} },
		bracketed: func() []bool { return []bool{false, true, true} },
		tokIdx:    2,
	},
	{
		name:      "interior",
		keys:      func(tok string) []string { return []string{"leaf", "leading", tok, "trailer"} },
		bracketed: func() []bool { return []bool{false, true, true, true} },
		tokIdx:    2,
	},
}

// TestBracketedLeafKeyUnsafeTokensMultiPosition19443 verifies that every unsafe
// non-gap-loss unquoted token inside a bracketed leaf (parser markers, empty
// strings, comments, pipes, leading brackets, whitespace, quotes, braces,
// semicolons, control bytes) is quoted by bracketedLeafKey across all four
// list positions (single, leading, trailing, interior) and round-trips
// losslessly through Format()->Parse()->Format() with exact Keys, exact
// KeysBracketed, zero sibling bleed, and hop-1 fixed point.
//
// FAIL-ON-REVERT: reverting bracketedLeafKey leaves empty strings, parser
// markers, comments (`#`, `//`, `/*`), pipes, brackets, and non-ident bytes
// unquoted, causing truncation, comment swallowing, parse errors, or bracket
// bleed into the following sibling leaf.
func TestBracketedLeafKeyUnsafeTokensMultiPosition19443(t *testing.T) {
	cases := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"inactive_marker", "inactive:"},
		{"line_comment", "//comment"},
		{"line_comment_bare", "//"},
		{"block_comment_closed", "/*x*/"},
		{"block_comment_open", "/*x"},
		{"hash_comment", "#comment"},
		{"hash_mid", "a#b"},
		{"open_bracket", "["},
		{"close_bracket", "]"},
		{"empty_brackets", "[]"},
		{"leading_bracket_word", "[a]"},
		{"leading_close_word", "]a"},
		{"endpoint_literal", "[2001:db8::1]:51820"},
		{"space", "a b"},
		{"tab", "a\tb"},
		{"newline", "a\nb"},
		{"quote", `a"b`},
		{"semicolon", "a;b"},
		{"lbrace", "a{b"},
		{"rbrace", "a}b"},
		{"pipe", "a|b"},
		{"dollar_template", "${node}"},
		{"backslash", `a\b`},
		{"control_nul", "a\x00b"},
		{"leading_line_comment_with_bracket", "//a]b"},
		{"leading_block_comment_closed_with_bracket", "/*a]b*/"},
		{"leading_block_comment_open_with_bracket", "/*a]b"},
	}

	for _, tc := range cases {
		for _, shape := range allBracketedListShapes19443 {
			t.Run(tc.name+"/"+shape.name, func(t *testing.T) {
				leaf := &Node{
					Keys:          shape.keys(tc.token),
					IsLeaf:        true,
					KeysBracketed: shape.bracketed(),
				}
				sibling := &Node{
					Keys:   []string{"sibling", "ok"},
					IsLeaf: true,
				}
				emitted := bracketedLeafKey(leaf, shape.tokIdx)
				if !strings.HasPrefix(emitted, `"`) || !strings.HasSuffix(emitted, `"`) {
					t.Fatalf("bracketedLeafKey(%q) = %q, want quoted string", tc.token, emitted)
				}

				tree := &ConfigTree{Children: []*Node{leaf, sibling}}
				formatted := tree.Format()
				reparsed, errs := NewParser(formatted).Parse()
				if len(errs) != 0 {
					t.Fatalf("NewParser(Format()) errors for %q (%s): %v\n%s", tc.token, shape.name, errs, formatted)
				}
				if len(reparsed.Children) != 2 {
					t.Fatalf("expected 2 nodes after round-trip for %q (%s), got %d\n%s",
						tc.token, shape.name, len(reparsed.Children), formatted)
				}
				gotLeaf := reparsed.Children[0]
				if gotLeaf.Inactive {
					t.Fatalf("leaf became Inactive for %q (%s)\n%s", tc.token, shape.name, formatted)
				}
				if !slices.Equal(gotLeaf.Keys, leaf.Keys) {
					t.Fatalf("leaf keys = %q, want %q\n%s", gotLeaf.Keys, leaf.Keys, formatted)
				}
				if !slices.Equal(gotLeaf.KeysBracketed, leaf.KeysBracketed) {
					t.Fatalf("leaf KeysBracketed = %v, want %v\n%s", gotLeaf.KeysBracketed, leaf.KeysBracketed, formatted)
				}
				gotSibling := reparsed.Children[1]
				if !slices.Equal(gotSibling.Keys, sibling.Keys) {
					t.Fatalf("sibling keys = %q, want %q\n%s", gotSibling.Keys, sibling.Keys, formatted)
				}
				if len(gotSibling.KeysBracketed) != 0 {
					t.Fatalf("bracket depth bled into sibling for %q (%s): sibling.KeysBracketed = %v\n%s",
						tc.token, shape.name, gotSibling.KeysBracketed, formatted)
				}
				if got := reparsed.Format(); got != formatted {
					t.Fatalf("Format() is not a hop-1 fixed point for %q (%s):\nwant:\n%s\ngot:\n%s",
						tc.token, shape.name, formatted, got)
				}
			})
		}
	}
}

// TestBracketedLeafGapLossExactRoundTrip19443 verifies that unquoted gap-loss
// survivors containing mid-token bracket bytes (including #16530's `0-9]+` and
// hostile/unbalanced/comment-suffix shapes) are NEVER emitted bare inside
// `[ ... ]` (where bracketDepth==1 splits them or closes the list prematurely),
// and instead emit via `[] <k>` outside `[ ... ]` so Format()->Parse()->Format()
// preserves exact Keys, exact KeysBracketed, unquoted KeysQuoted==nil,
// BracketedClosed==true, zero sibling bleed, and hop-1 fixed point.
func TestBracketedLeafGapLossExactRoundTrip19443(t *testing.T) {
	gapTokens := []struct {
		name  string
		token string
	}{
		{"aspath_16530", "0-9]+"},
		{"foo_close_open_bar", "foo][bar"},
		{"foo_brackets_bar", "foo[bar]"},
		{"mid_brackets", "a[b]c"},
		{"double_close", "0-9]]"},
		{"close_open_tail", "a]["},
		{"single_close_tail", "a]"},
		{"repeated_close", "a]b]c"},
		{"close_then_open", "a]b[c"},
		{"close_open_inactive", "a]b[inactive:"},
		{"close_open_line_comment", "a]b[//comment"},
		{"close_open_block_comment", "a]b[/*unterminated"},
		{"bracketed_port_suffix", "a[x]:1"},
		{"trailing_inactive", "a]inactive:"},
		{"inner_inactive", "a[inactive:]"},
		{"after_brackets_inactive", "a[b]inactive:"},
		{"leading_inactive_prefix", "inactive:]a"},
		{"trailing_line_comment", "a]//foo"},
		{"trailing_block_comment_closed", "a]/*foo*/"},
		{"trailing_block_comment_open", "a]/*foo"},
		{"inner_line_comment", "a[//x]"},
		{"unbalanced_open", "a[b"},
		{"nested_unbalanced_open", "a[b[c]"},
	}

	for _, tc := range gapTokens {
		for _, shape := range allBracketedListShapes19443 {
			t.Run(tc.name+"/"+shape.name, func(t *testing.T) {
				leaf := &Node{
					Keys:          shape.keys(tc.token),
					IsLeaf:        true,
					KeysBracketed: shape.bracketed(),
				}
				sibling := &Node{
					Keys:   []string{"sibling", "ok"},
					IsLeaf: true,
				}
				tree := &ConfigTree{Children: []*Node{leaf, sibling}}
				formatted := tree.Format()
				if !strings.Contains(formatted, "[] "+tc.token) {
					t.Fatalf("gap-loss token %q (%s) not emitted via `[] <k>` outside `[ ... ]`:\n%s",
						tc.token, shape.name, formatted)
				}
				reparsed, errs := NewParser(formatted).Parse()
				if len(errs) != 0 {
					t.Fatalf("NewParser(Format()) errors for %q (%s): %v\n%s", tc.token, shape.name, errs, formatted)
				}
				if len(reparsed.Children) != 2 {
					t.Fatalf("expected 2 nodes for %q (%s), got %d\n%s",
						tc.token, shape.name, len(reparsed.Children), formatted)
				}
				gotLeaf := reparsed.Children[0]
				if gotLeaf.Inactive {
					t.Fatalf("leaf became Inactive for %q (%s)\n%s", tc.token, shape.name, formatted)
				}
				if !slices.Equal(gotLeaf.Keys, leaf.Keys) {
					t.Fatalf("leaf keys = %q, want %q\n%s", gotLeaf.Keys, leaf.Keys, formatted)
				}
				if !slices.Equal(gotLeaf.KeysBracketed, leaf.KeysBracketed) {
					t.Fatalf("leaf KeysBracketed = %v, want %v\n%s", gotLeaf.KeysBracketed, leaf.KeysBracketed, formatted)
				}
				if len(gotLeaf.KeysQuoted) != 0 {
					t.Fatalf("gap-loss leaf acquired KeysQuoted = %v (must stay unquoted)\n%s",
						gotLeaf.KeysQuoted, formatted)
				}
				if !gotLeaf.BracketedClosed {
					t.Fatalf("gap-loss leaf lost BracketedClosed\n%s", formatted)
				}
				gotSibling := reparsed.Children[1]
				if !slices.Equal(gotSibling.Keys, sibling.Keys) || len(gotSibling.KeysBracketed) != 0 {
					t.Fatalf("sibling corrupted or tainted for %q (%s): keys=%q bracketed=%v\n%s",
						tc.token, shape.name, gotSibling.Keys, gotSibling.KeysBracketed, formatted)
				}
				if got := reparsed.Format(); got != formatted {
					t.Fatalf("Format() is not a hop-1 fixed point for %q (%s):\nwant:\n%s\ngot:\n%s",
						tc.token, shape.name, formatted, got)
				}
			})
		}
	}

	// Extra structural combinations: back-to-back gap-loss keys, gap-loss +
	// multi-member bracket tail, gap-loss followed by unbracketed key, and
	// formatNodeKeyPath (`from prefix-list` with non-omitted brackets).
	t.Run("structural_combos", func(t *testing.T) {
		combos := []struct {
			name string
			leaf *Node
		}{
			{
				name: "back_to_back_gap_loss",
				leaf: &Node{
					Keys:          []string{"leaf", "0-9]+", "a[b]c"},
					IsLeaf:        true,
					KeysBracketed: []bool{false, true, true},
				},
			},
			{
				name: "gap_loss_then_mid_and_trailer",
				leaf: &Node{
					Keys:          []string{"leaf", "0-9]+", "mid", "trailer"},
					IsLeaf:        true,
					KeysBracketed: []bool{false, true, true, true},
				},
			},
			{
				name: "gap_loss_followed_by_unbracketed",
				leaf: &Node{
					Keys:          []string{"leaf", "0-9]+", "bare"},
					IsLeaf:        true,
					KeysBracketed: []bool{false, true, false},
				},
			},
			{
				name: "from_prefix_list_formatNodeKeyPath",
				leaf: &Node{
					Keys:            []string{"from", "prefix-list", "0-9]+", "then", "accept"},
					IsLeaf:          true,
					KeysQuoted:      []bool{false, false, false, true, false},
					KeysBracketed:   []bool{false, false, true, true, true},
					BracketedClosed: true,
				},
			},
		}
		for _, tc := range combos {
			t.Run(tc.name, func(t *testing.T) {
				tree := &ConfigTree{Children: []*Node{tc.leaf, {Keys: []string{"sibling", "ok"}, IsLeaf: true}}}
				formatted := tree.Format()
				reparsed, errs := NewParser(formatted).Parse()
				if len(errs) != 0 {
					t.Fatalf("NewParser errors: %v\n%s", errs, formatted)
				}
				if len(reparsed.Children) != 2 {
					t.Fatalf("expected 2 nodes, got %d\n%s", len(reparsed.Children), formatted)
				}
				got := reparsed.Children[0]
				if !slices.Equal(got.Keys, tc.leaf.Keys) {
					t.Fatalf("keys = %q, want %q\n%s", got.Keys, tc.leaf.Keys, formatted)
				}
				if !slices.Equal(got.KeysBracketed, tc.leaf.KeysBracketed) {
					t.Fatalf("KeysBracketed = %v, want %v\n%s", got.KeysBracketed, tc.leaf.KeysBracketed, formatted)
				}
				if !slices.Equal(got.KeysQuoted, tc.leaf.KeysQuoted) {
					t.Fatalf("KeysQuoted = %v, want %v\n%s", got.KeysQuoted, tc.leaf.KeysQuoted, formatted)
				}
				if len(reparsed.Children[1].KeysBracketed) != 0 {
					t.Fatalf("bracket bleed into sibling: %v\n%s", reparsed.Children[1].KeysBracketed, formatted)
				}
				if second := reparsed.Format(); second != formatted {
					t.Fatalf("Format() not hop-1 fixed point:\nwant:\n%s\ngot:\n%s", formatted, second)
				}
			})
		}
	})

	// #16530 exact parity: `as-path AP1 []0-9]+;` now round-trips with exact
	// Keys, byte-identical strict diagnostic, and hop-1 Format() fixed point.
	t.Run("as_path_16530_exact_hop1", func(t *testing.T) {
		tree := parseHierText(t, `policy-options { as-path AP1 []0-9]+; }`)
		origErr := func() error {
			_, err := CompileConfig(tree)
			return err
		}()
		if origErr == nil || !strings.Contains(origErr.Error(), "UNQUOTED") {
			t.Fatalf("premise: orig must strict-reject UNQUOTED, got %v", origErr)
		}
		formatted := tree.Format()
		if !strings.Contains(formatted, "as-path AP1 [] 0-9]+;") {
			t.Fatalf("Format() did not emit `as-path AP1 [] 0-9]+;`:\n%s", formatted)
		}
		reparsed := parseHierText(t, formatted)
		if got := reparsed.Format(); got != formatted {
			t.Fatalf("as-path gap-loss Format() is not a hop-1 fixed point:\nwant:\n%s\ngot:\n%s", formatted, got)
		}
		_, reErr := CompileConfig(reparsed)
		if reErr == nil || reErr.Error() != origErr.Error() {
			t.Fatalf("strict diagnostic diverged:\nwant: %v\ngot:  %v", origErr, reErr)
		}
	})
}

// TestBracketedLeafKeyControlsUnquoted19443 verifies that legitimate unquoted
// Junos tokens inside bracketed lists stay unquoted (no over-quoting churn)
// and round-trip with exact Keys, KeysBracketed, and hop-1 Format() fixed point.
func TestBracketedLeafKeyControlsUnquoted19443(t *testing.T) {
	controls := []string{
		"ge-0/0/1.0",
		"2001:db8::/32",
		"10.0.0.0/24",
		"G1",
		"G2",
		"trust",
		"untrust",
		"junos-http",
		"00:11:22:33:44:55",
		"*",
		"<*>",
		".*",
		"65000",
		"1024-65535",
		"a//b",
		"a/*b",
		"inactive",
		"protect:",
	}
	for _, tok := range controls {
		t.Run(tok, func(t *testing.T) {
			leaf := &Node{
				Keys:          []string{"items", tok, "tail"},
				IsLeaf:        true,
				KeysBracketed: []bool{false, true, true},
			}
			if got := bracketedLeafKey(leaf, 1); got != tok {
				t.Fatalf("bracketedLeafKey(%q) = %q, want bare %q", tok, got, tok)
			}
			tree := &ConfigTree{Children: []*Node{leaf}}
			formatted := tree.Format()
			reparsed, errs := NewParser(formatted).Parse()
			if len(errs) != 0 {
				t.Fatalf("NewParser(Format()) errors for %q: %v\n%s", tok, errs, formatted)
			}
			if len(reparsed.Children) != 1 ||
				!slices.Equal(reparsed.Children[0].Keys, leaf.Keys) ||
				!slices.Equal(reparsed.Children[0].KeysBracketed, leaf.KeysBracketed) {
				t.Fatalf("control %q did not round-trip: got %+v\n%s", tok, reparsed.Children, formatted)
			}
			if got := reparsed.Format(); got != formatted {
				t.Fatalf("control %q Format() not stable:\nwant:\n%s\ngot:\n%s", tok, formatted, got)
			}
		})
	}
}
