package config

import (
	"strconv"
	"strings"
	"testing"
)

const sentinel7395 = "SENTINEL-CREDENTIAL-VALUE"

// The #1798 validators must behave identically in BOTH AST shapes (CLAUDE.md
// dual-shape rule):
//
//   - FLAT (set syntax): the keyword and its value collapse onto ONE node's Keys.
//   - HIERARCHICAL (block parse): they are SEPARATE chained nodes.
//
// #6625's fix keyed on keys[0], which is the keyword in the flat shape and the
// VALUE in the hierarchical one — so it covered one shape and left the other
// publishing the credential twice over (#7395).

func flatLeaf7395(path []string, kw, val string) []*Node {
	var head, cur *Node
	for _, k := range path {
		n := &Node{Keys: []string{k}}
		if head == nil {
			head = n
		} else {
			cur.Children = []*Node{n}
		}
		cur = n
	}
	leaf := &Node{Keys: []string{kw, val}, IsLeaf: true}
	if cur == nil {
		return []*Node{leaf}
	}
	cur.Children = []*Node{leaf}
	return []*Node{head}
}

func hierLeaf7395(path []string, kw, val string) []*Node {
	var head, cur *Node
	for _, k := range append(append([]string(nil), path...), kw, val) {
		n := &Node{Keys: []string{k}}
		if head == nil {
			head = n
		} else {
			cur.Children = []*Node{n}
		}
		cur = n
	}
	cur.IsLeaf = true
	return []*Node{head}
}

// secretLeaves7395 covers every disambiguation class, not one keyword: the
// unconditional keywords, the format-qualifier case, and all three
// CONTEXT-gated generic keywords whose secrecy depends on an ancestor.
func secretLeaves7395() map[string]struct {
	path []string
	kw   string
} {
	return map[string]struct {
		path []string
		kw   string
	}{
		"authentication-key":               {[]string{"chassis", "cluster"}, "authentication-key"},
		"pre-shared-key":                   {[]string{"security", "ike", "policy", "p1"}, "pre-shared-key"},
		"private-key":                      {[]string{"interfaces", "wg0", "unit", "0"}, "private-key"},
		"tsig-secret":                      {[]string{"system", "services", "dynamic-dns", "provider", "p1"}, "tsig-secret"},
		"api-key":                          {[]string{"system", "services", "rest-api"}, "api-key"},
		"password (context: dynamic-dns)":  {[]string{"system", "services", "dynamic-dns", "provider", "p1"}, "password"},
		"api-token (context: dynamic-dns)": {[]string{"system", "services", "dynamic-dns", "provider", "p1"}, "api-token"},
		"community (context: snmp)":        {[]string{"system", "snmp"}, "community"},
		"key (context: authentication md5)": {[]string{
			"protocols", "ospf", "area", "0", "interface", "ge-0/0/0", "authentication", "md5", "1",
		}, "key"},
		"api-auth named-key secret": {
			[]string{"system", "services", "web-management", "api-auth", "key", "automation"},
			"secret",
		},
	}
}

// TestControlCharSecretRedactedInBothShapes_7395 is the fail-on-revert gate for
// all FOUR cells: {strict, lenient} x {flat, hierarchical}.
//
// Before this, exactly one of the four redacted. The hierarchical shape defeated
// the predicate entirely, and the lenient sanitizer was never fixed at all —
// and that one is the worse surface, because its caller LOGS every path it
// returns and it runs on Store.Load at BOOT and Store.SyncApply on every HA
// peer-sync. A persisted key with a stray tab was re-published every boot.
func TestControlCharSecretRedactedInBothShapes_7395(t *testing.T) {
	for name, leaf := range secretLeaves7395() {
		for shape, build := range map[string]func([]string, string, string) []*Node{
			"flat": flatLeaf7395,
			"hier": hierLeaf7395,
		} {
			t.Run(name+"/"+shape+"/strict", func(t *testing.T) {
				err := validateNodesControlChars(build(leaf.path, leaf.kw, "\t"+sentinel7395), "")
				if err == nil {
					t.Fatal("setup: a control character must still be REJECTED; if it is now " +
						"accepted this case exercises no error render")
				}
				if strings.Contains(err.Error(), sentinel7395) {
					t.Fatalf("the credential reached the commit error:\n%v", err)
				}
			})
			t.Run(name+"/"+shape+"/lenient", func(t *testing.T) {
				tree := &ConfigTree{Children: build(leaf.path, leaf.kw, "\t"+sentinel7395)}
				got := SanitizeTreeControlChars(tree)
				if len(got) == 0 {
					t.Fatal("setup: nothing was sanitized; this case exercises no path render")
				}
				for _, p := range got {
					if strings.Contains(p, sentinel7395) {
						t.Fatalf("the credential reached a LOGGED sanitize path (boot / HA "+
							"peer-sync): %q", p)
					}
				}
			})
		}
	}
}

// TestNonSecretValueStillRenderedInBothShapes_7395 is the over-reach guard.
//
// A validator that stopped echoing EVERY value would satisfy the gate above
// completely and destroy a real diagnostic: for a description the offending
// value is exactly what the operator needs to see.
//
// It asserts the QUOTED form, not a bare substring — the rendered PATH also
// contains the value (sanitized), so a Contains() check passes whether or not
// the value branch ran.
func TestNonSecretValueStillRenderedInBothShapes_7395(t *testing.T) {
	const plain = "PLAIN-DESCRIPTION-VALUE"
	for shape, build := range map[string]func([]string, string, string) []*Node{
		"flat": flatLeaf7395,
		"hier": hierLeaf7395,
	} {
		t.Run(shape+"/strict", func(t *testing.T) {
			err := validateNodesControlChars(
				build([]string{"interfaces", "ge-0/0/0"}, "description", "\t"+plain), "")
			if err == nil {
				t.Fatal("expected rejection")
			}
			if want := strconv.Quote("\t" + plain); !strings.Contains(err.Error(), want) {
				t.Fatalf("a NON-secret leaf must still render its value as %s — blanket "+
					"suppression is a lost diagnostic, not a fix. got:\n%v", want, err)
			}
		})
		t.Run(shape+"/lenient", func(t *testing.T) {
			tree := &ConfigTree{Children: build([]string{"interfaces", "ge-0/0/0"}, "description", "\t"+plain)}
			got := SanitizeTreeControlChars(tree)
			if len(got) != 1 || !strings.Contains(got[0], plain) {
				t.Fatalf("the lenient path must still NAME a non-secret value: %q", got)
			}
		})
	}
}

// TestPolicyOptionsCommunityStaysLegible_7395 pins the #4097 diagnostic that
// motivates root-gating `community`: under snmp it is the credential, under
// policy-options it is a BGP route-target name and the operator needs to see
// WHICH member carried the newline. The union of the two secret resolutions
// must not blanket-redact it.
func TestPolicyOptionsCommunityStaysLegible_7395(t *testing.T) {
	const rt = "65000:100"
	err := validateNodesControlChars(
		flatLeaf7395([]string{"policy-options"}, "community", "\t"+rt), "")
	if err == nil {
		t.Fatal("expected rejection")
	}
	if !strings.Contains(err.Error(), rt) {
		t.Fatalf("a policy-options community is a route target, not a credential, and must "+
			"stay legible (#4097). got:\n%v", err)
	}
}

// TestAllSecretConsumersAgree_7395 verifies that every consumer of the single
// canonical secret classifier in secret_classify.go agrees on every distinctive
// keyword and context-gated secret path (#7395, #17274):
//   - isSecretLeaf / isSecretLeafTokens + fold-6 (typedLeafErrorf, typedLeafInvalidErrorf)
//   - scrubSecretTokens
//   - RedactedClone
//   - validateNodesControlChars / SanitizeTreeControlChars / secretValueIndicesFlat
//
// Each consumer is also verified against a non-secret control so blanket
// masking cannot pass this test vacuously.
func TestAllSecretConsumersAgree_7395(t *testing.T) {
	if len(distinctiveSecretKeywordTable) == 0 {
		t.Fatal("distinctiveSecretKeywordTable is empty")
	}
	type secretCase struct {
		name   string
		prefix []string
		kw     string
	}
	var cases []secretCase
	for _, entry := range distinctiveSecretKeywordTable {
		cases = append(cases, secretCase{
			name:   "distinctive/" + entry.keyword,
			prefix: []string{"chassis", "cluster"},
			kw:     entry.keyword,
		})
	}
	cases = append(cases,
		secretCase{
			name:   "gated/snmp-community",
			prefix: []string{"snmp"},
			kw:     "community",
		},
		secretCase{
			name:   "gated/snmp-trap-group",
			prefix: []string{"snmp"},
			kw:     "trap-group",
		},
		secretCase{
			name:   "gated/ospf-md5-key",
			prefix: []string{"protocols", "ospf", "area", "0", "interface", "ge-0/0/0", "authentication", "md5", "1"},
			kw:     "key",
		},
		secretCase{
			name:   "gated/api-auth-secret",
			prefix: []string{"system", "services", "web-management", "api-auth", "key", "automation"},
			kw:     "secret",
		},
		secretCase{
			name:   "gated/ad-user-password",
			prefix: []string{"services", "user-identification", "active-directory-access"},
			kw:     "user-password",
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leafPath := append(append([]string(nil), tc.prefix...), tc.kw)
			fullPath := append(append([]string(nil), leafPath...), sentinel7395)

			// 1. isSecretLeaf + isSecretLeafTokens + fold-6 typed-leaf error construction.
			// Test both short ("abc") and vocabulary ("password") operands on BOTH
			// typedLeafErrorf and typedLeafInvalidErrorf so fold-6 is verified directly
			// (the belt scrub skips short/vocabulary tokens).
			if !isSecretLeaf(strings.Join(tc.prefix, " "), []string{tc.kw}) {
				t.Errorf("isSecretLeaf(%q, [%q]) = false, want true", strings.Join(tc.prefix, " "), tc.kw)
			}
			if !isSecretLeafTokens(tc.prefix, []string{tc.kw}) {
				t.Errorf("isSecretLeafTokens(%v, [%q]) = false, want true", tc.prefix, tc.kw)
			}
			for _, fold6Tok := range []string{"abc", "password"} {
				if err := typedLeafErrorf(leafPath, "unknown modifier %q", fold6Tok); strings.Contains(err.Error(), strconv.Quote(fold6Tok)) || !strings.Contains(err.Error(), SecretRedacted) {
					t.Errorf("fold-6 typedLeafErrorf did not redact %q for %v: %v", fold6Tok, leafPath, err)
				}
				if err := typedLeafInvalidErrorf(leafPath, fold6Tok, nil); strings.Contains(err.Error(), strconv.Quote(fold6Tok)) || !strings.Contains(err.Error(), SecretRedacted) {
					t.Errorf("fold-6 typedLeafInvalidErrorf did not redact %q for %v: %v", fold6Tok, leafPath, err)
				}
			}
			if err := typedLeafInvalidErrorf(leafPath, sentinel7395, nil); strings.Contains(err.Error(), sentinel7395) || !strings.Contains(err.Error(), SecretRedacted) {
				t.Errorf("fold-6 typedLeafInvalidErrorf leaked value for %v: %v", leafPath, err)
			}

			// 2. scrubSecretTokens.
			scrubbed := scrubSecretTokens(fullPath, "bad value "+sentinel7395)
			if strings.Contains(scrubbed, sentinel7395) || !strings.Contains(scrubbed, SecretRedacted) {
				t.Errorf("scrubSecretTokens leaked value for %v: %q", fullPath, scrubbed)
			}

			// 3. RedactedClone.
			tree := &ConfigTree{Children: flatLeaf7395(tc.prefix, tc.kw, sentinel7395)}
			red := tree.RedactedClone()
			for name, rendered := range map[string]string{
				"Format":    red.Format(),
				"FormatSet": red.FormatSet(),
			} {
				if strings.Contains(rendered, sentinel7395) {
					t.Errorf("RedactedClone().%s leaked value for %v:\n%s", name, fullPath, rendered)
				}
				if !strings.Contains(rendered, SecretDataPlaceholder) {
					t.Errorf("RedactedClone().%s missing placeholder for %v:\n%s", name, fullPath, rendered)
				}
			}

			// 4. validateNodesControlChars / SanitizeTreeControlChars / secretValueIndicesFlat.
			if !isSecretValueIndex(fullPath, len(fullPath)-1) {
				t.Errorf("secretValueIndicesFlat did not mark %v[%d] secret", fullPath, len(fullPath)-1)
			}
			if err := validateNodesControlChars(flatLeaf7395(tc.prefix, tc.kw, "\t"+sentinel7395), ""); err == nil || strings.Contains(err.Error(), sentinel7395) {
				t.Errorf("validateNodesControlChars failed to reject+mask %v: %v", fullPath, err)
			}
			sanitized := SanitizeTreeControlChars(&ConfigTree{Children: flatLeaf7395(tc.prefix, tc.kw, "\t"+sentinel7395)})
			if len(sanitized) == 0 {
				t.Errorf("SanitizeTreeControlChars returned no warnings for %v", fullPath)
			}
			for _, w := range sanitized {
				if strings.Contains(w, sentinel7395) {
					t.Errorf("SanitizeTreeControlChars leaked value for %v: %q", fullPath, w)
				}
			}
		})
	}

	// Non-secret control across all four consumers (proves no blanket redaction).
	t.Run("non-secret-control", func(t *testing.T) {
		const plain = "PLAIN-CONTROL-7395"
		prefix := []string{"system"}
		kw := "host-name"
		leafPath := []string{"system", "host-name"}
		fullPath := []string{"system", "host-name", plain}

		if isSecretLeaf("system", []string{kw}) {
			t.Errorf("isSecretLeaf wrongly marked system host-name secret")
		}
		if err := typedLeafErrorf(leafPath, "unknown modifier %q", "abc"); !strings.Contains(err.Error(), `"abc"`) {
			t.Errorf("typedLeafErrorf over-redacted non-secret leaf: %v", err)
		}
		if err := typedLeafInvalidErrorf(leafPath, plain, nil); !strings.Contains(err.Error(), plain) {
			t.Errorf("typedLeafInvalidErrorf over-redacted non-secret leaf: %v", err)
		}
		if got := scrubSecretTokens(fullPath, "bad value "+plain); !strings.Contains(got, plain) {
			t.Errorf("scrubSecretTokens over-redacted non-secret leaf: %q", got)
		}
		if out := (&ConfigTree{Children: flatLeaf7395(prefix, kw, plain)}).RedactedClone().FormatSet(); !strings.Contains(out, plain) {
			t.Errorf("RedactedClone over-redacted non-secret leaf: %s", out)
		}
		if isSecretValueIndex(fullPath, 2) {
			t.Errorf("secretValueIndicesFlat wrongly marked non-secret leaf")
		}
		if err := validateNodesControlChars(flatLeaf7395(prefix, kw, "\t"+plain), ""); err == nil || !strings.Contains(err.Error(), strconv.Quote("\t"+plain)) {
			t.Errorf("validateNodesControlChars over-redacted non-secret leaf: %v", err)
		}
		if got := SanitizeTreeControlChars(&ConfigTree{Children: flatLeaf7395(prefix, kw, "\t"+plain)}); len(got) != 1 || !strings.Contains(got[0], plain) {
			t.Errorf("SanitizeTreeControlChars over-redacted non-secret leaf: %q", got)
		}
	})
}
