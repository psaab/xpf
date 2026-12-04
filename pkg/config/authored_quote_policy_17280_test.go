package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #17280 (R4-Q26-07): preserveAuthoredQuote is the single source of truth for
// authored-quote retention across all hierarchical, display-set, and load-merge
// renderers.

func TestPreserveAuthoredQuotePolicyMatrix17280(t *testing.T) {
	cases := []struct {
		name           string
		keys           []string
		quoted         []bool
		idx            int
		wantDrop       bool
		wantKeepInline bool
		wantKeepAll    bool
	}{
		{
			name:           "non-terminal plain",
			keys:           []string{"set", "value"},
			quoted:         []bool{true, false},
			idx:            0,
			wantDrop:       true,
			wantKeepInline: true,
			wantKeepAll:    true,
		},
		{
			name:           "non-terminal inline keyword",
			keys:           []string{"then", "value"},
			quoted:         []bool{true, false},
			idx:            0,
			wantDrop:       true,
			wantKeepInline: true,
			wantKeepAll:    true,
		},
		{
			name:           "terminal plain",
			keys:           []string{"description", "foo"},
			quoted:         []bool{false, true},
			idx:            1,
			wantDrop:       false,
			wantKeepInline: false,
			wantKeepAll:    true,
		},
		{
			name:           "terminal inline keyword",
			keys:           []string{"prefix-list", "then"},
			quoted:         []bool{false, true},
			idx:            1,
			wantDrop:       false,
			wantKeepInline: true,
			wantKeepAll:    true,
		},
		{
			name:           "single-key plain",
			keys:           []string{"foo"},
			quoted:         []bool{true},
			idx:            0,
			wantDrop:       false,
			wantKeepInline: false,
			wantKeepAll:    true,
		},
		{
			name:           "single-key inline keyword",
			keys:           []string{"from"},
			quoted:         []bool{true},
			idx:            0,
			wantDrop:       false,
			wantKeepInline: true,
			wantKeepAll:    true,
		},
		{
			name:           "unquoted key",
			keys:           []string{"prefix-list", "then"},
			quoted:         []bool{false, false},
			idx:            1,
			wantDrop:       false,
			wantKeepInline: false,
			wantKeepAll:    false,
		},
		{
			name:           "nil quoted mask",
			keys:           []string{"prefix-list", "then"},
			quoted:         nil,
			idx:            0,
			wantDrop:       false,
			wantKeepInline: false,
			wantKeepAll:    false,
		},
		{
			name:           "short quoted mask at tail",
			keys:           []string{"prefix-list", "then"},
			quoted:         []bool{true},
			idx:            1,
			wantDrop:       false,
			wantKeepInline: false,
			wantKeepAll:    false,
		},
		{
			name:           "negative index",
			keys:           []string{"then"},
			quoted:         []bool{true},
			idx:            -1,
			wantDrop:       false,
			wantKeepInline: false,
			wantKeepAll:    false,
		},
		{
			name:           "out-of-range index",
			keys:           []string{"then"},
			quoted:         []bool{true},
			idx:            1,
			wantDrop:       false,
			wantKeepInline: false,
			wantKeepAll:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := preserveAuthoredQuote(tc.keys, tc.quoted, tc.idx, authoredQuoteDropFinal); got != tc.wantDrop {
				t.Errorf("dropFinal = %v, want %v", got, tc.wantDrop)
			}
			if got := preserveAuthoredQuote(tc.keys, tc.quoted, tc.idx, authoredQuoteKeepFinalInlineKeyword); got != tc.wantKeepInline {
				t.Errorf("keepFinalInlineKeyword = %v, want %v", got, tc.wantKeepInline)
			}
			if got := preserveAuthoredQuote(tc.keys, tc.quoted, tc.idx, authoredQuoteKeepFinal); got != tc.wantKeepAll {
				t.Errorf("keepFinal = %v, want %v", got, tc.wantKeepAll)
			}
		})
	}
}

// TestAuthoredQuoteRenderersMatrix17280 pins the full
// {non-terminal, terminal plain, terminal inline keyword} x
// {hierarchical, display-set, display-set public bracket, load-merge bracket}
// contract across every authored-quote rendering site.
func TestAuthoredQuoteRenderersMatrix17280(t *testing.T) {
	cases := []struct {
		name               string
		keys               []string
		quoted             []bool
		idx                int
		wantHier           string
		wantDisplaySet     string
		wantPublicBracket  string
		wantLoadMergeBrk   string
		wantHierNeedQuote  bool
		wantSetToken       string
		wantPublicBrkToken string
		wantLoadMergeToken string
	}{
		{
			name:               "non-terminal",
			keys:               []string{"set", "target"},
			quoted:             []bool{true, false},
			idx:                0,
			wantHier:           `"set" target`,
			wantDisplaySet:     `"set" target`,
			wantPublicBracket:  `[ "set" target ]`,
			wantLoadMergeBrk:   `[ "set" target ]`,
			wantHierNeedQuote:  true,
			wantSetToken:       `"set"`,
			wantPublicBrkToken: `"set"`,
			wantLoadMergeToken: `"set"`,
		},
		{
			name:               "terminal plain",
			keys:               []string{"description", "foo"},
			quoted:             []bool{false, true},
			idx:                1,
			wantHier:           `description foo`,
			wantDisplaySet:     `description foo`,
			wantPublicBracket:  `[ description foo ]`,
			wantLoadMergeBrk:   `[ description "foo" ]`,
			wantHierNeedQuote:  false,
			wantSetToken:       `foo`,
			wantPublicBrkToken: `foo`,
			wantLoadMergeToken: `"foo"`,
		},
		{
			name:               "terminal inline keyword",
			keys:               []string{"prefix-list", "then"},
			quoted:             []bool{false, true},
			idx:                1,
			wantHier:           `prefix-list "then"`,
			wantDisplaySet:     `prefix-list "then"`,
			wantPublicBracket:  `[ prefix-list then ]`,
			wantLoadMergeBrk:   `[ prefix-list "then" ]`,
			wantHierNeedQuote:  true,
			wantSetToken:       `"then"`,
			wantPublicBrkToken: `then`,
			wantLoadMergeToken: `"then"`,
		},
	}

	allGrouped := []bool{true, true}
	unGrouped := []bool{false, false}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Hierarchical renderer (ast.go).
			node := &Node{Keys: tc.keys, KeysQuoted: tc.quoted, IsLeaf: true}
			if got := keyNeedsAuthoredQuote(node, tc.idx); got != tc.wantHierNeedQuote {
				t.Errorf("keyNeedsAuthoredQuote = %v, want %v", got, tc.wantHierNeedQuote)
			}
			if got := node.QuotedKeyPath(); got != tc.wantHier {
				t.Errorf("QuotedKeyPath = %q, want %q", got, tc.wantHier)
			}

			// Display-set unbracketed renderers (string and byte-slice paths).
			if got := quoteKeyProv(tc.keys, tc.quoted, tc.idx); got != tc.wantSetToken {
				t.Errorf("quoteKeyProv = %q, want %q", got, tc.wantSetToken)
			}
			if got := string(appendQuoteKeyProv(nil, tc.keys, tc.quoted, tc.idx)); got != tc.wantSetToken {
				t.Errorf("appendQuoteKeyProv = %q, want %q", got, tc.wantSetToken)
			}
			if got := joinQuotedKeysProv(tc.keys, tc.quoted); got != tc.wantDisplaySet {
				t.Errorf("joinQuotedKeysProv = %q, want %q", got, tc.wantDisplaySet)
			}
			if got := joinKeysProvGrouped(tc.keys, tc.quoted, unGrouped); got != tc.wantDisplaySet {
				t.Errorf("joinKeysProvGrouped(unGrouped) = %q, want %q", got, tc.wantDisplaySet)
			}
			if got := joinKeysProvGrouped(tc.keys, tc.quoted, nil); got != tc.wantDisplaySet {
				t.Errorf("joinKeysProvGrouped(nil) = %q, want %q", got, tc.wantDisplaySet)
			}
			if got := string(appendFormatSetKeys(nil, tc.keys, tc.quoted, unGrouped)); got != tc.wantDisplaySet {
				t.Errorf("appendFormatSetKeys(unGrouped) = %q, want %q", got, tc.wantDisplaySet)
			}
			if got := string(appendFormatSetKeys(nil, tc.keys, tc.quoted, nil)); got != tc.wantDisplaySet {
				t.Errorf("appendFormatSetKeys(nil) = %q, want %q", got, tc.wantDisplaySet)
			}

			// Display-set public bracket group (authoredQuoteDropFinal).
			if got := quoteKeyProvForLoadMerge(tc.keys, tc.quoted, tc.idx, false); got != tc.wantPublicBrkToken {
				t.Errorf("quoteKeyProvForLoadMerge(false) = %q, want %q", got, tc.wantPublicBrkToken)
			}
			if got := string(appendQuoteKeyProvGrouped(nil, tc.keys, tc.quoted, tc.idx)); got != tc.wantPublicBrkToken {
				t.Errorf("appendQuoteKeyProvGrouped = %q, want %q", got, tc.wantPublicBrkToken)
			}
			if got := joinKeysProvGrouped(tc.keys, tc.quoted, allGrouped); got != tc.wantPublicBracket {
				t.Errorf("joinKeysProvGrouped(allGrouped) = %q, want %q", got, tc.wantPublicBracket)
			}
			if got := string(appendFormatSetKeys(nil, tc.keys, tc.quoted, allGrouped)); got != tc.wantPublicBracket {
				t.Errorf("appendFormatSetKeys(allGrouped) = %q, want %q", got, tc.wantPublicBracket)
			}

			// Load-merge leaf bracket group (authoredQuoteKeepFinal).
			if got := quoteKeyProvForLoadMerge(tc.keys, tc.quoted, tc.idx, true); got != tc.wantLoadMergeToken {
				t.Errorf("quoteKeyProvForLoadMerge(true) = %q, want %q", got, tc.wantLoadMergeToken)
			}
			if got := joinKeysProvGroupedFrom(tc.keys, tc.quoted, allGrouped, 0); got != tc.wantLoadMergeBrk {
				t.Errorf("joinKeysProvGroupedFrom(0) = %q, want %q", got, tc.wantLoadMergeBrk)
			}
		})
	}
}

// TestJoinQuotedKeysProvParity17280 pins that joinQuotedKeysProv agrees with
// quoteKeyProv and appendFormatSetKeys on unbracketed paths, including #12516
// refusal diagnostics (both with an all-false grouped mask and with a nil
// grouped mask that exercises joinKeysProvGroupedFrom's joinQuotedKeysProv
// fallback) when the quoted inline keyword is the terminal token.
func TestJoinQuotedKeysProvParity17280(t *testing.T) {
	line := `set policy-options policy-statement P term T then metric "from"`
	_, path, quoted, grouped, _, err := ParseSetVerbGroupedClosed(line)
	if err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}

	gotJoin := joinQuotedKeysProv(path, quoted)
	wantSuffix := `then metric "from"`
	if !strings.HasSuffix(gotJoin, wantSuffix) {
		t.Fatalf("joinQuotedKeysProv = %q, want suffix %q", gotJoin, wantSuffix)
	}

	for _, tc := range []struct {
		name    string
		grouped []bool
	}{
		{"parsed-unbracketed", grouped},
		{"nil-grouped-fallback", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := joinKeysProvGrouped(path, quoted, tc.grouped); got != gotJoin {
				t.Fatalf("joinKeysProvGrouped = %q, want parity with joinQuotedKeysProv %q", got, gotJoin)
			}
			if got := string(appendFormatSetKeys(nil, path, quoted, tc.grouped)); got != gotJoin {
				t.Fatalf("appendFormatSetKeys = %q, want parity with joinQuotedKeysProv %q", got, gotJoin)
			}
			_, _, splitErr := policyTermThenFromSplit12516(path, quoted, tc.grouped)
			if splitErr == nil {
				t.Fatalf("policyTermThenFromSplit12516(%q) succeeded, want #12516 refusal", line)
			}
			if !strings.Contains(splitErr.Error(), wantSuffix) {
				t.Fatalf("#12516 refusal dropped terminal inline-keyword quote: %v", splitErr)
			}
		})
	}
}

// TestKeyNeedsAuthoredQuoteMisalignedMask17280 pins that keyNeedsAuthoredQuote
// preserves Node.KeyQuoted's misaligned-mask rejection after delegating to
// preserveAuthoredQuote.
func TestKeyNeedsAuthoredQuoteMisalignedMask17280(t *testing.T) {
	if keyNeedsAuthoredQuote(nil, 0) {
		t.Fatal("nil node must return false")
	}
	short := &Node{Keys: []string{"set", "x"}, KeysQuoted: []bool{true}}
	if keyNeedsAuthoredQuote(short, 0) {
		t.Fatal("misaligned short KeysQuoted must return false")
	}
	long := &Node{Keys: []string{"then"}, KeysQuoted: []bool{true, true}}
	if keyNeedsAuthoredQuote(long, 0) {
		t.Fatal("misaligned long KeysQuoted must return false")
	}
}

// TestPolicyTermInlineKeywordsSingleLookupInAST17280 pins the #17280 SSOT
// acceptance criterion: policyTermInlineKeywords[ appears exactly once across
// pkg/config/ast*.go.
func TestPolicyTermInlineKeywordsSingleLookupInAST17280(t *testing.T) {
	files, err := filepath.Glob("ast*.go")
	if err != nil {
		t.Fatalf("glob ast*.go: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("glob ast*.go matched no files")
	}
	total := 0
	var hits []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		n := strings.Count(string(data), "policyTermInlineKeywords[")
		if n > 0 {
			total += n
			hits = append(hits, f)
		}
	}
	if total != 1 || len(hits) != 1 || hits[0] != "ast_keys.go" {
		t.Fatalf("policyTermInlineKeywords[ occurrences in ast*.go = %d (files %v), want 1 in [ast_keys.go]", total, hits)
	}
}
