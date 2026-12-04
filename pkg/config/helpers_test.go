package config

// In-package per-channel test kit (#16139, W2.11 part C).
//
// Each helper is exactly ONE compile channel — there is deliberately no
// bool lenient flag and no combined MustCompile(opts...): a lenient flag
// would let a test silently exercise the tolerant channel while claiming
// the strict operator channel (docs/engineering-style.md:50, the
// CompileConfig-vs-CheckText disaster). External `configtest` packages
// are rejected for in-package tests: they cannot be imported without a
// cycle (95%+ of this package's tests are internal).
//
// Channels provided, and what each one is:
//
//	parseHierText           hierarchical text -> *ConfigTree (NewParser.Parse, fatal on []ParseError)
//	parseSetCommands        flat config commands -> *ConfigTree (ApplySetLine: ParseSetVerbGroupedClosed + SetPathQuotedGrouped, never NewParser)
//	parseSetCommandsNilMask legacy nil-mask flat `set` commands -> *ConfigTree (ParseSetCommand + SetPath; only for tests pinning the legacy nil-mask API)
//	compileHierStrict       hierarchical text -> *Config via CompileConfig (strict operator compile)
//	compileHierLenient      hierarchical text -> *Config via CompileConfigLenient (tolerant load only)
//	compileTreeStrictKit    *ConfigTree -> *Config via CompileConfig
//	compileTreeLenientKit   *ConfigTree -> *Config via CompileConfigLenient
//	compileTreeForNodeKit   *ConfigTree -> *Config via CompileConfigForNode (strict, node-aware)
//
// configstore.CheckText is NOT wrapped here: it lives in pkg/configstore
// (the real commit gate: SchemaValidate on the expanded view, then
// compileTreeStrict). In-package tests cannot import configstore without
// a cycle, so tests that need the operator commit gate belong in
// pkg/configstore or in package config_test where that import is legal.
// Naming a CompileConfig helper "check" would flatten that distinction.
//
// Decl census at introduction (origin/master 0ffdc6f35b, pkg/config,
// package config test files only): 73 pure parse clones of the
// parseHierText shape (single string arg, *ConfigTree return, only
// NewParser(param).Parse() + len(errs) guard + return) were found by
// scripted census; #16139 migrated that one clone family and deleted
// every clone. #17284 migrated the set-command clone family (131 pure
// clones of parseSetCommands / compileSetStrict / compileSetLenient across
// variadic, []string, and single-string shapes, plus 48 error-discarding
// SetPath sites) onto this kit and pinned the ratchet in
// TestNoSetCommandLoaderClones (set_kit_hygiene_17284_test.go). Helpers
// that wrap text, inject fixtures,
// expand groups, mutate warnings, or assert extra premises are NOT clones
// and are left untouched. Permanent clone-equivalence is pinned by
// helpers_equivalence_test.go against independent expected fixtures (a
// comparison against the deleted functions cannot compile, so none is
// attempted).

import (
	"strings"
	"testing"
)

// parseHierText parses hierarchical Junos text and fails the test on
// any parse error. This is the parse-only channel: it does not compile.
func parseHierText(t *testing.T, src string) *ConfigTree {
	t.Helper()
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse errors for %q: %v", src, errs)
	}
	return tree
}

// parseSetCommands builds a tree from flat config commands via ApplySetLine
// (ParseSetVerbGroupedClosed + SetPathQuotedGrouped, the exact operator `set` /
// `load set` / display-set replay channel, #17288). It never goes through
// NewParser, so it exercises the flat-set channel, not the hierarchical one.
func parseSetCommands(t *testing.T, cmds ...string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range cmds {
		if err := ApplySetLine(tree, cmd); err != nil {
			t.Fatalf("ApplySetLine(%q): %v", cmd, err)
		}
	}
	return tree
}

// parseSetCommandsNilMask builds a tree via the legacy nil-mask API
// (ParseSetCommand + SetPath, i.e. SetPathQuotedGrouped with nil quote and
// bracket masks). Keep ONLY for tests that explicitly pin the legacy nil-mask
// API; all operator-channel flat-set tests must use parseSetCommands (#17288).
func parseSetCommandsNilMask(t *testing.T, cmds ...string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range cmds {
		path, err := ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	return tree
}

// compileTreeStrictKit compiles an already-parsed tree on the strict
// channel (CompileConfig). Use on candidate/commit-shaped fixtures.
func compileTreeStrictKit(t *testing.T, tree *ConfigTree) *Config {
	t.Helper()
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	return cfg
}

// compileTreeLenientKit compiles an already-parsed tree on the tolerant
// channel (CompileConfigLenient). Use only for already-persisted /
// already-active fixtures; never as a substitute for the strict gate.
func compileTreeLenientKit(t *testing.T, tree *ConfigTree) *Config {
	t.Helper()
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	return cfg
}

// compileTreeForNodeKit compiles an already-parsed tree on the strict
// node-aware channel (CompileConfigForNode) for the given node ID.
func compileTreeForNodeKit(t *testing.T, tree *ConfigTree, nodeID int) *Config {
	t.Helper()
	cfg, err := CompileConfigForNode(tree, nodeID)
	if err != nil {
		t.Fatalf("CompileConfigForNode(%d): %v", nodeID, err)
	}
	return cfg
}

// compileHierStrict parses hierarchical text and compiles it on the
// strict channel. Equivalent to compileTreeStrictKit(parseHierText).
func compileHierStrict(t *testing.T, src string) *Config {
	t.Helper()
	return compileTreeStrictKit(t, parseHierText(t, src))
}

// compileHierLenient parses hierarchical text and compiles it on the
// tolerant channel. Equivalent to compileTreeLenientKit(parseHierText).
func compileHierLenient(t *testing.T, src string) *Config {
	t.Helper()
	return compileTreeLenientKit(t, parseHierText(t, src))
}

// compileSetStrict builds a tree from flat `set` commands and compiles
// it on the strict channel.
func compileSetStrict(t *testing.T, cmds ...string) *Config {
	t.Helper()
	return compileTreeStrictKit(t, parseSetCommands(t, cmds...))
}

// compileSetLenient builds a tree from flat `set` commands and compiles
// it on the tolerant channel.
func compileSetLenient(t *testing.T, cmds ...string) *Config {
	t.Helper()
	return compileTreeLenientKit(t, parseSetCommands(t, cmds...))
}

// TestParseSetCommandsOperatorChannelAndNilMask17288 pins the #17288 split in
// the in-package test kit: parseSetCommands routes through ApplySetLine (so
// bracket-widened containers and quote provenance match operator `set` /
// `load set` and #12516 refusals fire), while parseSetCommandsNilMask preserves
// the legacy nil-mask SetPath API for tests that explicitly pin it.
func TestParseSetCommandsOperatorChannelAndNilMask17288(t *testing.T) {
	const bracketContainer = `set interfaces [ ge-0/0/0 ge-0/0/1 ] description x`
	opTree := parseSetCommands(t, bracketContainer)
	nilTree := parseSetCommandsNilMask(t, bracketContainer)
	if got := opTree.FormatSet(); !strings.Contains(got, "[ ge-0/0/0 ge-0/0/1 ]") {
		t.Fatalf("parseSetCommands lost bracket container grouping:\n%s", got)
	}
	if got := nilTree.FormatSet(); strings.Contains(got, "[ ge-0/0/0 ge-0/0/1 ]") {
		t.Fatalf("parseSetCommandsNilMask unexpectedly widened bracket container:\n%s", got)
	}

	const quotedKeyword = `set system host-name "from"`
	opQ := parseSetCommands(t, quotedKeyword)
	nilQ := parseSetCommandsNilMask(t, quotedKeyword)
	opHost := opQ.FindChild("system").FindChild("host-name")
	nilHost := nilQ.FindChild("system").FindChild("host-name")
	if opHost == nil || !opHost.KeyQuoted(1) {
		t.Fatalf("parseSetCommands dropped quote provenance on %q", quotedKeyword)
	}
	if nilHost == nil || nilHost.KeysHaveQuoteProvenance() {
		t.Fatalf("parseSetCommandsNilMask unexpectedly recorded quote provenance on %q", quotedKeyword)
	}

	const refused12516 = `set policy-options policy-statement P term T then accept [ from ] protocol bgp`
	if err := ApplySetLine(&ConfigTree{}, refused12516); err == nil || !strings.Contains(err.Error(), "#12516") {
		t.Fatalf("ApplySetLine(%q) = %v, want #12516 refusal", refused12516, err)
	}
	_ = parseSetCommandsNilMask(t, refused12516) // legacy nil-mask accepts it

	if err := ApplySetLine(nil, `set system host-name fw`); err == nil {
		t.Fatal("ApplySetLine(nil, ...) = nil, want error")
	}
}
