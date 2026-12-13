package config

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

const sentinel17274 = "SENTINEL-SECRET-17274"

// TestSingleSecretClassifierTablePin_17274 pins the single canonical
// distinctiveSecretKeywordTable and its derived IsSecretLeafKeyword /
// SecretLeafKeywordSet16794 / SecretContextKeywords16794 surfaces (#17274).
//
// FAIL-ON-REVERT: removing ANY one keyword from distinctiveSecretKeywordTable
// turns this test RED immediately.
func TestSingleSecretClassifierTablePin_17274(t *testing.T) {
	wantDistinctive := []string{
		"pre-shared-key",
		"authentication-key",
		"additional-authentication-key",
		"authentication-password",
		"privacy-password",
		"encrypted-password",
		"simple-password",
		"api-key",
		"tsig-secret",
		"plain-text-password",
		"plain-text-password-value",
		"api-token",
		"aws-secret-key",
		"private-key",
		"preshared-key",
		"auth-key",
		"client-secret",
		"shared-secret",
		"radius-shared-secret",
		"password",
	}

	seenTable := make(map[string]bool, len(distinctiveSecretKeywordTable))
	for _, entry := range distinctiveSecretKeywordTable {
		if seenTable[entry.keyword] {
			t.Errorf("duplicate entry %q in distinctiveSecretKeywordTable", entry.keyword)
		}
		seenTable[entry.keyword] = true
		if !IsSecretLeafKeyword(entry.keyword) {
			t.Errorf("table entry %q not reported true by IsSecretLeafKeyword", entry.keyword)
		}
		if !isPublicVocabulary(entry.keyword) {
			t.Errorf("table entry %q not reported true by isPublicVocabulary", entry.keyword)
		}
	}

	// Exact table size pin: adding or removing any keyword in
	// distinctiveSecretKeywordTable must keep this test in sync.
	if len(seenTable) != len(wantDistinctive) {
		t.Errorf("distinctiveSecretKeywordTable len = %d, want %d", len(seenTable), len(wantDistinctive))
	}

	// Removing any one expected keyword from distinctiveSecretKeywordTable
	// must red this test.
	for _, kw := range wantDistinctive {
		if !seenTable[kw] {
			t.Errorf("expected distinctive secret keyword %q missing from distinctiveSecretKeywordTable", kw)
		}
		if !IsSecretLeafKeyword(kw) {
			t.Errorf("IsSecretLeafKeyword(%q) = false, want true", kw)
		}
	}

	// Negative controls: context-gated and ordinary keywords must NOT be in
	// IsSecretLeafKeyword.
	for _, nonDistinctive := range []string{
		"host-name",
		"description",
		"community",
		"trap-group",
		"secret",
		"key",
		"user-password",
	} {
		if IsSecretLeafKeyword(nonDistinctive) {
			t.Errorf("IsSecretLeafKeyword(%q) = true, want false", nonDistinctive)
		}
	}

	// SecretLeafKeywordSet16794 must match distinctiveSecretKeywordTable 1:1
	// and return a defensive copy.
	exported := SecretLeafKeywordSet16794()
	if len(exported) != len(seenTable) {
		t.Errorf("SecretLeafKeywordSet16794 len = %d, want %d", len(exported), len(seenTable))
	}
	for kw := range seenTable {
		if !exported[kw] {
			t.Errorf("SecretLeafKeywordSet16794 missing %q", kw)
		}
	}
	exported["mutated-sentinel"] = true
	if IsSecretLeafKeyword("mutated-sentinel") {
		t.Errorf("mutating SecretLeafKeywordSet16794 return value mutated package state")
	}

	// SecretContextKeywords16794 must cover every distinctive, context-gated,
	// and exact credential-shaped keyword without duplicates.
	ctxList := SecretContextKeywords16794()
	ctxSet := make(map[string]bool, len(ctxList))
	for _, kw := range ctxList {
		if ctxSet[kw] {
			t.Errorf("SecretContextKeywords16794 returned duplicate %q", kw)
		}
		ctxSet[kw] = true
	}
	for _, kw := range wantDistinctive {
		if !ctxSet[kw] {
			t.Errorf("SecretContextKeywords16794 missing distinctive keyword %q", kw)
		}
	}
	for _, kw := range []string{"secret", "key", "community", "trap-group", "user-password", "auth-token", "community-name"} {
		if !ctxSet[kw] {
			t.Errorf("SecretContextKeywords16794 missing context/shape keyword %q", kw)
		}
	}
}

// TestListBOnlyLeavesCoveredByFold6AndAllConsumers_17274 verifies that the ten
// credentials previously known only to List B (secretIndices) and missed by
// List A (secretLeafKeywords / isSecretLeaf) are now covered by EVERY consumer,
// specifically including fold-6 construction-time redaction for short and
// vocabulary-word operands ("abc", "password") that the exit belt cannot scrub
// (#17274).
func TestListBOnlyLeavesCoveredByFold6AndAllConsumers_17274(t *testing.T) {
	listBOnly := []struct {
		name   string
		prefix []string
		kw     string
	}{
		{
			name:   "api-token",
			prefix: []string{"system", "services", "dynamic-dns", "provider", "p1"},
			kw:     "api-token",
		},
		{
			name:   "aws-secret-key",
			prefix: []string{"system", "services", "dynamic-dns", "provider", "p1"},
			kw:     "aws-secret-key",
		},
		{
			name:   "authentication-password",
			prefix: []string{"snmp", "v3", "usm", "local-engine", "user", "u1"},
			kw:     "authentication-password",
		},
		{
			name:   "privacy-password",
			prefix: []string{"snmp", "v3", "usm", "local-engine", "user", "u1"},
			kw:     "privacy-password",
		},
		{
			name:   "simple-password",
			prefix: []string{"protocols", "ospf", "area", "0", "interface", "ge-0/0/0", "authentication"},
			kw:     "simple-password",
		},
		{
			name:   "additional-authentication-key",
			prefix: []string{"chassis", "cluster"},
			kw:     "additional-authentication-key",
		},
		{
			name:   "client-secret",
			prefix: []string{"services", "user-identification", "identity-management", "connection"},
			kw:     "client-secret",
		},
		{
			name:   "shared-secret",
			prefix: []string{"services", "user-identification", "identity-management", "connection"},
			kw:     "shared-secret",
		},
		{
			name:   "radius-shared-secret",
			prefix: []string{"services", "user-identification"},
			kw:     "radius-shared-secret",
		},
		{
			name:   "user-password",
			prefix: []string{"services", "user-identification", "active-directory-access"},
			kw:     "user-password",
		},
	}

	for _, tc := range listBOnly {
		t.Run(tc.name, func(t *testing.T) {
			leafPath := append(append([]string(nil), tc.prefix...), tc.kw)
			fullPath := append(append([]string(nil), leafPath...), sentinel17274)

			// 1. isSecretLeaf / isSecretLeafTokens + isPublicVocabulary.
			if !isSecretLeaf(strings.Join(tc.prefix, " "), []string{tc.kw}) {
				t.Errorf("isSecretLeaf(%q, [%q]) = false, want true", strings.Join(tc.prefix, " "), tc.kw)
			}
			if !isSecretLeafTokens(tc.prefix, []string{tc.kw}) {
				t.Errorf("isSecretLeafTokens(%v, [%q]) = false, want true", tc.prefix, tc.kw)
			}
			if !isPublicVocabulary(tc.kw) {
				t.Errorf("isPublicVocabulary(%q) = false, want true", tc.kw)
			}

			// 2. Fold-6 construction layer: short ("abc") and vocabulary
			// ("password") operands cannot be caught by the belt scrub;
			// construction is the only sound layer.
			for _, shortTok := range []string{"abc", "password"} {
				err := typedLeafErrorf(leafPath, "unknown modifier %q", shortTok)
				if strings.Contains(err.Error(), strconv.Quote(shortTok)) {
					t.Errorf("typedLeafErrorf echoed short/vocab operand %q on %v: %v", shortTok, leafPath, err)
				}
				if !strings.Contains(err.Error(), SecretRedacted) {
					t.Errorf("typedLeafErrorf missing %q on %v: %v", SecretRedacted, leafPath, err)
				}

				inv := typedLeafInvalidErrorf(leafPath, shortTok, errors.New("not valid "+shortTok))
				if strings.Contains(inv.Error(), strconv.Quote(shortTok)) {
					t.Errorf("typedLeafInvalidErrorf echoed short/vocab operand %q on %v: %v", shortTok, leafPath, inv)
				}
				if !strings.Contains(inv.Error(), SecretRedacted) {
					t.Errorf("typedLeafInvalidErrorf missing %q on %v: %v", SecretRedacted, leafPath, inv)
				}
			}

			// 3. scrubSecretTokens.
			scrubbed := scrubSecretTokens(fullPath, "offending value "+sentinel17274)
			if strings.Contains(scrubbed, sentinel17274) || !strings.Contains(scrubbed, SecretRedacted) {
				t.Errorf("scrubSecretTokens leaked %q on %v: %q", sentinel17274, fullPath, scrubbed)
			}

			// 4. RedactedClone across all four AST render formats.
			tree := &ConfigTree{Children: flatLeaf7395(tc.prefix, tc.kw, sentinel17274)}
			red := tree.RedactedClone()
			for format, rendered := range map[string]string{
				"Format":     red.Format(),
				"FormatSet":  red.FormatSet(),
				"FormatJSON": red.FormatJSON(),
				"FormatXML":  red.FormatXML(),
			} {
				if strings.Contains(rendered, sentinel17274) {
					t.Errorf("RedactedClone().%s leaked value for %v:\n%s", format, fullPath, rendered)
				}
				if !strings.Contains(rendered, SecretDataPlaceholder) {
					t.Errorf("RedactedClone().%s missing placeholder for %v:\n%s", format, fullPath, rendered)
				}
			}

			// 5. Control-character validators (strict + lenient, flat + hier)
			// and secretValueIndicesFlat.
			if !isSecretValueIndex(fullPath, len(fullPath)-1) {
				t.Errorf("secretValueIndicesFlat did not mark %v[%d] secret", fullPath, len(fullPath)-1)
			}
			for shape, build := range map[string]func([]string, string, string) []*Node{
				"flat": flatLeaf7395,
				"hier": hierLeaf7395,
			} {
				err := validateNodesControlChars(build(tc.prefix, tc.kw, "\t"+sentinel17274), "")
				if err == nil {
					t.Fatalf("%s: expected control-char rejection for %v", shape, fullPath)
				}
				if strings.Contains(err.Error(), sentinel17274) {
					t.Errorf("%s: validateNodesControlChars leaked value for %v: %v", shape, fullPath, err)
				}
				sanitized := SanitizeTreeControlChars(&ConfigTree{Children: build(tc.prefix, tc.kw, "\t"+sentinel17274)})
				if len(sanitized) == 0 {
					t.Fatalf("%s: expected sanitize warning for %v", shape, fullPath)
				}
				for _, w := range sanitized {
					if strings.Contains(w, sentinel17274) {
						t.Errorf("%s: SanitizeTreeControlChars leaked value for %v: %q", shape, fullPath, w)
					}
				}
			}
		})
	}
}

// TestContextSensitiveSecretLeavesAndControls_17274 verifies that deriving
// isSecretLeaf / isSecretLeafTokens from secretIndices preserves every
// context-gated distinction and never over-redacts non-secret controls or
// non-secret descendants beneath a secret ancestor (#17274).
func TestContextSensitiveSecretLeavesAndControls_17274(t *testing.T) {
	cases := []struct {
		name       string
		prefix     []string
		keys       []string
		wantSecret bool
	}{
		// Positive secret cases.
		{
			name:       "password under chassis cluster (open-world keyword position)",
			prefix:     []string{"chassis", "cluster"},
			keys:       []string{"password"},
			wantSecret: true,
		},
		{
			name:       "password under dynamic-dns",
			prefix:     []string{"system", "services", "dynamic-dns", "provider", "p1"},
			keys:       []string{"password"},
			wantSecret: true,
		},
		{
			name:       "authentication-key under chassis cluster",
			prefix:     []string{"chassis", "cluster"},
			keys:       []string{"authentication-key"},
			wantSecret: true,
		},
		{
			name:       "pre-shared-key bare",
			prefix:     []string{"security", "ike", "policy", "p1"},
			keys:       []string{"pre-shared-key"},
			wantSecret: true,
		},
		{
			name:       "pre-shared-key with ascii-text qualifier only",
			prefix:     []string{"security", "ike", "policy", "p1"},
			keys:       []string{"pre-shared-key", "ascii-text"},
			wantSecret: true,
		},
		{
			name:       "pre-shared-key qualifier as last path token",
			prefix:     []string{"security", "ike", "policy", "p1", "pre-shared-key"},
			keys:       []string{"ascii-text"},
			wantSecret: true,
		},
		{
			name:       "ospf md5 key",
			prefix:     []string{"protocols", "ospf", "area", "0", "interface", "ge-0/0/0", "authentication", "md5", "1"},
			keys:       []string{"key"},
			wantSecret: true,
		},
		{
			name:       "snmp community",
			prefix:     []string{"snmp"},
			keys:       []string{"community"},
			wantSecret: true,
		},
		{
			name:       "groups snmp community",
			prefix:     []string{"groups", "g1", "snmp"},
			keys:       []string{"community"},
			wantSecret: true,
		},
		{
			name:       "snmp trap-group",
			prefix:     []string{"snmp"},
			keys:       []string{"trap-group"},
			wantSecret: true,
		},
		{
			name:       "groups snmp trap-group",
			prefix:     []string{"groups", "g1", "snmp"},
			keys:       []string{"trap-group"},
			wantSecret: true,
		},
		{
			name:       "api-auth named key secret",
			prefix:     []string{"system", "services", "web-management", "api-auth", "key", "k1"},
			keys:       []string{"secret"},
			wantSecret: true,
		},
		{
			name:       "radius-server secret",
			prefix:     []string{"system", "radius-server", "192.0.2.1"},
			keys:       []string{"secret"},
			wantSecret: true,
		},
		{
			name:       "outbound-ssh secret",
			prefix:     []string{"system", "services", "outbound-ssh", "client", "c1"},
			keys:       []string{"secret"},
			wantSecret: true,
		},
		{
			name:       "ad user-password under services",
			prefix:     []string{"services", "user-identification", "active-directory-access", "domain", "corp.example"},
			keys:       []string{"user-password"},
			wantSecret: true,
		},
		// Non-secret negative controls.
		{
			name:       "system host-name",
			prefix:     []string{"system"},
			keys:       []string{"host-name"},
			wantSecret: false,
		},
		{
			name:       "policy-options community (BGP route target)",
			prefix:     []string{"policy-options"},
			keys:       []string{"community"},
			wantSecret: false,
		},
		{
			name:       "policy-options trap-group",
			prefix:     []string{"policy-options"},
			keys:       []string{"trap-group"},
			wantSecret: false,
		},
		{
			name:       "gre tunnel key",
			prefix:     []string{"interfaces", "gr-0/0/0", "unit", "0", "tunnel"},
			keys:       []string{"key"},
			wantSecret: false,
		},
		{
			name:       "login user named user-password",
			prefix:     []string{"system", "login", "user"},
			keys:       []string{"user-password"},
			wantSecret: false,
		},
		{
			name:       "login user named password (value slot)",
			prefix:     []string{"system", "login", "user"},
			keys:       []string{"password"},
			wantSecret: false,
		},
		{
			name:       "class leaf under login user named password",
			prefix:     []string{"system", "login", "user", "password"},
			keys:       []string{"class"},
			wantSecret: false,
		},
		{
			name:       "class leaf under login user named secret",
			prefix:     []string{"system", "login", "user", "secret"},
			keys:       []string{"class"},
			wantSecret: false,
		},
		{
			name:       "non-secret descendant authorization under snmp community",
			prefix:     []string{"snmp", "community", "SECRET-COMM"},
			keys:       []string{"authorization"},
			wantSecret: false,
		},
		{
			name:       "non-secret descendant targets under snmp trap-group",
			prefix:     []string{"snmp", "trap-group", "SECRET-TRAP"},
			keys:       []string{"targets"},
			wantSecret: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSecretLeafTokens(tc.prefix, tc.keys); got != tc.wantSecret {
				t.Errorf("isSecretLeafTokens(%v, %v) = %v, want %v", tc.prefix, tc.keys, got, tc.wantSecret)
			}
			if got := isSecretLeaf(strings.Join(tc.prefix, " "), tc.keys); got != tc.wantSecret {
				t.Errorf("isSecretLeaf(%q, %v) = %v, want %v", strings.Join(tc.prefix, " "), tc.keys, got, tc.wantSecret)
			}
		})
	}

	// Verify redactSecretPath masks the secret ancestor in
	// `snmp community SECRET authorization` while fold-6 keeps the invalid
	// value of `authorization` visible.
	path := []string{"snmp", "community", sentinel17274, "authorization"}
	err := typedLeafInvalidErrorf(path, "read-wrote", errors.New("expected read-only or read-write"))
	if strings.Contains(err.Error(), sentinel17274) {
		t.Errorf("typedLeafInvalidErrorf leaked ancestor community: %v", err)
	}
	if !strings.Contains(err.Error(), `invalid value "read-wrote"`) {
		t.Errorf("typedLeafInvalidErrorf over-redacted non-secret descendant authorization: %v", err)
	}
}

// TestPackedTailCredentialDerivedFromCanonicalTable_17274 pins
// isPackedTailCredentialToken14412 directly to distinctiveSecretKeywordTable
// so adding a new distinctive credential keyword cannot silently drift out of
// #14412 packed-tail detection (#17274).
func TestPackedTailCredentialDerivedFromCanonicalTable_17274(t *testing.T) {
	for _, entry := range distinctiveSecretKeywordTable {
		want := entry.keyword != "password"
		for _, spelling := range []string{entry.keyword, strings.ToUpper(entry.keyword)} {
			if got := isPackedTailCredentialToken14412(spelling); got != want {
				t.Errorf("isPackedTailCredentialToken14412(%q) = %v, want %v", spelling, got, want)
			}
		}
	}
	// Explicit carve-out for user-password (unambiguous at a packed-tail head).
	for _, spelling := range []string{"user-password", "User-Password"} {
		if !isPackedTailCredentialToken14412(spelling) {
			t.Errorf("isPackedTailCredentialToken14412(%q) = false, want true", spelling)
		}
	}
	// Context-gated generic tokens and ordinary keywords must stay false.
	for _, nonPacked := range []string{"password", "secret", "key", "community", "trap-group", "host-name", "description"} {
		if isPackedTailCredentialToken14412(nonPacked) {
			t.Errorf("isPackedTailCredentialToken14412(%q) = true, want false", nonPacked)
		}
	}
}

// TestURLLeafKeywordListBackedByURLLeafIndices_17274 verifies that
// urlLeafKeywordList is load-bearing and every listed keyword is handled by
// urlLeafIndices in its valid context (#17274).
func TestURLLeafKeywordListBackedByURLLeafIndices_17274(t *testing.T) {
	const urlVal = "https://user:pass@example.test/path?token=abc"
	samplePaths := map[string][]string{
		"url":           {"security", "dynamic-address", "feed-server", "s1", "url", urlVal},
		"asn-url":       {"services", "geoip", "auto-update", "asn-url", urlVal},
		"url-template":  {"system", "services", "dynamic-dns", "provider", "p1", "url-template", urlVal},
		"checkip-url":   {"system", "services", "dynamic-dns", "provider", "p1", "checkip-url", urlVal},
		"server":        {"system", "services", "dynamic-dns", "provider", "p1", "server", urlVal},
		"update-server": {"system", "services", "dynamic-dns", "provider", "p1", "update-server", urlVal},
		"target":        {"services", "rpm", "probe", "p1", "test", "t1", "target", urlVal},
		"path":          {"security", "dynamic-address", "feed-server", "s1", "feed-name", "f1", "path", urlVal},
		"hostname":      {"security", "dynamic-address", "feed-server", "s1", "hostname", urlVal},
		"endpoint":      {"interfaces", "wg0", "unit", "0", "tunnel", "wireguard", "peer", "p1", "endpoint", urlVal},
		"login-server":  {"services", "tailscale", "login-server", urlVal},
		"archive-sites": {"system", "archival", "configuration", "archive-sites", urlVal},
	}

	if len(urlLeafKeywordList) != len(samplePaths) {
		t.Fatalf("urlLeafKeywordList len = %d, want %d — update samplePaths when changing urlLeafKeywordList", len(urlLeafKeywordList), len(samplePaths))
	}
	seen := make(map[string]bool, len(urlLeafKeywordList))
	for _, kw := range urlLeafKeywordList {
		if seen[kw] {
			t.Errorf("duplicate %q in urlLeafKeywordList", kw)
		}
		seen[kw] = true
		if !urlLeafKeywords[kw] {
			t.Errorf("urlLeafKeywords map missing %q", kw)
		}
		fp, ok := samplePaths[kw]
		if !ok {
			t.Errorf("no sample path registered for urlLeafKeywordList entry %q", kw)
			continue
		}
		got := urlLeafIndices(fp)
		if len(got) == 0 || got[len(got)-1] != len(fp)-1 {
			t.Errorf("urlLeafIndices(%v) = %v, want value index %d", fp, got, len(fp)-1)
		}
	}

	// Negative controls: ordinary and out-of-context keywords return empty.
	for _, fp := range [][]string{
		{"system", "host-name", "fw1"},
		{"system", "ntp", "server", "192.0.2.1"},
		{"security", "ike", "gateway", "gw1", "dynamic", "hostname", "peer.example"},
	} {
		if got := urlLeafIndices(fp); len(got) != 0 {
			t.Errorf("urlLeafIndices(%v) = %v, want empty", fp, got)
		}
	}
}
