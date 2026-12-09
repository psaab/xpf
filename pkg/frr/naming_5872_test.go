package frr

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/config"
)

// #5872 / #12068 / #19330: generated FRR identifiers for per-term inline
// route-filter prefix-lists (which now also carry unified `from prefix-list`
// entries under #19330, retiring the legacy #5730 `xpf-rf-` ACL path) must stay
// bounded below FRR's 128-byte limit, namespaced, pure ASCII, deterministic,
// and collision-checked.

func frrTruncate(s string) string {
	const frrStoredLimit = 128
	if len(s) > frrStoredLimit {
		return s[:frrStoredLimit]
	}
	return s
}

func TestInlinePrefixListNameBoundedAndNoTruncationCollision5872(t *testing.T) {
	name1 := strings.Repeat("a", 200) + "-alpha"
	name2 := strings.Repeat("a", 200) + "-bravo"
	for _, fam := range []string{"", "_v4", "_v6"} {
		a := inlinePrefixListName(name1, name1, "t1", fam)
		b := inlinePrefixListName(name2, name2, "t1", fam)
		for _, name := range []string{a, b} {
			if len(name) > frrInlinePrefixListMaxLen || len(name) >= 128 {
				t.Errorf("inlinePrefixListName(%q) = %d bytes, exceeds bound %d", name, len(name), frrInlinePrefixListMaxLen)
			}
			if !strings.Contains(name, inlinePrefixListNamespace) {
				t.Errorf("inlinePrefixListName(%q) missing reserved marker %q", name, inlinePrefixListNamespace)
			}
			if !utf8.ValidString(name) || strings.ContainsAny(name, " \t\n") {
				t.Errorf("inlinePrefixListName(%q) is not a clean single-token identifier", name)
			}
		}
		if a == b || frrTruncate(a) == frrTruncate(b) {
			t.Fatalf("[%s] distinct long inputs truncate-collide:\n  %q\n  %q", fam, a, b)
		}
	}
}

func TestSanitizeFRRIdentUnicode5872(t *testing.T) {
	if got := sanitizeFRRIdent("a b.c/名"); got != "a_b_c__" {
		t.Fatalf("sanitizeFRRIdent(%q) = %q, want %q", "a b.c/名", got, "a_b_c__")
	}
	in := strings.Repeat("名前→", 60) + "PL"
	name := inlinePrefixListName(in, in, "t1", "_v6")
	if len(name) > frrInlinePrefixListMaxLen {
		t.Fatalf("unicode input overflowed the bound: %d > %d (%q)", len(name), frrInlinePrefixListMaxLen, name)
	}
	for i, r := range name {
		if r >= 0x80 {
			t.Fatalf("generated name has a non-ASCII rune at %d: %q", i, name)
		}
	}
}

func TestInlinePrefixListNameCollisionCheck5872(t *testing.T) {
	if err := inlinePrefixListNameCollision(nil); err != nil {
		t.Fatalf("inlinePrefixListNameCollision(nil): unexpected error %v", err)
	}
	poOK := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"V6ONLY": {Name: "V6ONLY", Prefixes: []string{"2001:db8::/48"}},
			"V4ONLY": {Name: "V4ONLY", Prefixes: []string{"10.0.0.0/8"}},
			"MIXED":  {Name: "MIXED", Prefixes: []string{"10.0.0.0/8", "2001:db8::/48"}},
		},
	}
	if err := inlinePrefixListNameCollision(poOK); err != nil {
		t.Fatalf("inlinePrefixListNameCollision on clean config: unexpected error %v", err)
	}
	poBad := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"p" + inlinePrefixListNamespace + "sneaky": {
				Name:     "p" + inlinePrefixListNamespace + "sneaky",
				Prefixes: []string{"10.0.0.0/8"},
			},
		},
	}
	if err := inlinePrefixListNameCollision(poBad); err == nil {
		t.Fatalf("inlinePrefixListNameCollision must reject an operator prefix-list using %q", inlinePrefixListNamespace)
	}
}

func TestCombinedRouteFilterPrefixListRenderDeterministic5872(t *testing.T) {
	m := New()
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"V6ONLY": {Name: "V6ONLY", Prefixes: []string{"2001:db8:ffff::/48"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"MIX": {
				Name: "MIX",
				Terms: []*config.PolicyTerm{{
					Name:         "t1",
					Action:       "accept",
					RouteFilters: []*config.RouteFilter{{Prefix: "2001:db8::/32", MatchType: "orlonger"}},
					PrefixList:   []string{"V6ONLY"},
				}},
				DefaultAction: "reject",
			},
		},
	}
	first := m.generatePolicyOptions(po)
	second := m.generatePolicyOptions(po)
	if first != second {
		t.Fatalf("render is not deterministic across calls:\n--- first ---\n%s\n--- second ---\n%s", first, second)
	}
	if strings.Contains(first, "access-list ") {
		t.Fatalf("render must not emit retired legacy access-list (#19330):\n%s", first)
	}
	if !strings.Contains(first, inlinePrefixListName("MIX", "MIX", "t1", "")) {
		t.Fatalf("render missing deterministic inline prefix-list name:\n%s", first)
	}
}
