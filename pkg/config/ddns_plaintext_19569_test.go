package config

import (
	"strings"
	"testing"
)

// ddns_plaintext_19569_test.go: #19569 fail-on-revert proofs (config side).
//
// Nothing in xpf expands {{...}} in generic DDNS url-templates:
// renderGenericURL expands only %h, %i, %u, %p, and %%, and sends braces
// and every enclosed byte verbatim. Skipping terminated {{...}} spans in
// ddnsTemplateValueHasLiteral allowed a literal token wrapped in braces
// (e.g. http://host.example/upd?token={{SECRET}}) to commit clean and be
// transmitted in cleartext over HTTP.
//
// RED-on-revert: restoring the {{...}} skip in ddnsTemplateValueHasLiteral
// makes every brace-wrapped probe below compile clean / classify false.

func TestDDNS19569StrictRejectsBraceWrappedLiteral(t *testing.T) {
	queryProbes := []struct {
		tmpl   string
		secret string
	}{
		{"http://host.example/upd?token={{SECRET}}", "SECRET"},
		{"http://host.example/upd?x={{token}}", "token"},
		{"http://host.example/upd?x=%h{{SECRET}}%i", "SECRET"},
		{"http://host.example/upd?pass={{LITERALPW}}&ip=%i", "LITERALPW"},
		{"http://host.example/upd?x={{}}", "{{}}"},
		{"http://host.example/upd?x={{%h}}", "{{%h}}"},
		{"http://host.example/upd?token={{{SECRET}}}", "SECRET"},
		{"http://host.example/upd?token={{unclosed", "unclosed"},
	}
	for _, tc := range queryProbes {
		tree := buildTree(t, []string{
			"set system services dynamic-dns provider p backend generic",
			`set system services dynamic-dns provider p url-template "` + tc.tmpl + `"`,
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatalf("strict must reject brace-wrapped http template %q", tc.tmpl)
		} else if strings.Contains(err.Error(), tc.secret) {
			t.Fatalf("strict error leaks query token %q for %q: %v", tc.secret, tc.tmpl, err)
		}

		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient %q: %v", tc.tmpl, err)
		}
		if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil {
			if _, ok := cfg.System.Services.DynamicDNS.Providers["p"]; ok {
				t.Fatalf("lenient must DROP brace-wrapped http provider %q", tc.tmpl)
			}
		}
		for _, w := range cfg.Warnings {
			if strings.Contains(w, tc.secret) {
				t.Fatalf("lenient warning leaks query token %q for %q: %q", tc.secret, tc.tmpl, w)
			}
		}

		p := &DDNSProvider{Backend: "generic", URLTemplate: tc.tmpl}
		if !DDNSTemplateCarriesLiteralToken(tc.tmpl) {
			t.Fatalf("DDNSTemplateCarriesLiteralToken(%q) = false, want true", tc.tmpl)
		}
		if !DDNSCredentialBearing(p) {
			t.Fatalf("DDNSCredentialBearing(%q) = false, want true", tc.tmpl)
		}
	}

	// Credential-named path pair with a brace-wrapped value: must also
	// classify as literal/credentialed, fail strict commit, and drop on
	// lenient load.
	pathProbes := []string{
		"http://host.example/update/token={{SECRET}}",
		"http://host.example/update/secret=%h{{SECRET}}",
	}
	for _, tmpl := range pathProbes {
		tree := buildTree(t, []string{
			"set system services dynamic-dns provider p backend generic",
			`set system services dynamic-dns provider p url-template "` + tmpl + `"`,
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatalf("strict must reject brace-wrapped path-pair http template %q", tmpl)
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient %q: %v", tmpl, err)
		}
		if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil {
			if _, ok := cfg.System.Services.DynamicDNS.Providers["p"]; ok {
				t.Fatalf("lenient must DROP brace-wrapped path-pair http provider %q", tmpl)
			}
		}
		if !DDNSTemplateCarriesLiteralToken(tmpl) {
			t.Fatalf("DDNSTemplateCarriesLiteralToken(%q) = false, want true", tmpl)
		}
		p := &DDNSProvider{Backend: "generic", URLTemplate: tmpl}
		if !DDNSCredentialBearing(p) {
			t.Fatalf("DDNSCredentialBearing(%q) = false, want true", tmpl)
		}
	}
}

func TestDDNS19569ControlsAndHTTPSBraceTemplatesAccepted(t *testing.T) {
	// Over https://, brace-wrapped literals are still classified as
	// credential-bearing, but TLS protects them so strict commit accepts.
	for _, tmpl := range []string{
		"https://host.example/upd?token={{SECRET}}",
		"https://host.example/upd?x=%h{{SECRET}}%i",
		"https://host.example/update/token={{SECRET}}",
	} {
		p := &DDNSProvider{Backend: "generic", URLTemplate: tmpl}
		if !DDNSTemplateCarriesLiteralToken(tmpl) {
			t.Fatalf("DDNSTemplateCarriesLiteralToken(%q) = false, want true", tmpl)
		}
		if !DDNSCredentialBearing(p) {
			t.Fatalf("DDNSCredentialBearing(%q) = false, want true", tmpl)
		}
		tree := buildTree(t, []string{
			"set system services dynamic-dns provider p backend generic",
			`set system services dynamic-dns provider p url-template "` + tmpl + `"`,
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("https brace-wrapped template %q must compile: %v", tmpl, err)
		}
	}

	// Legitimate documented renderGenericURL specifiers (%h/%i/%%) and
	// value-less / bare-path controls stay unflagged and compile over http://.
	for _, tmpl := range []string{
		"http://host.example/upd?host=%h&ip=%i",
		"http://host.example/upd?lit=%%",
		"http://host.example/upd?x=%h%i%%",
		"http://host.example/upd?flag=&ip=%i",
		"http://host.example/upd?flag&ip=%i",
		"http://host.example/update/SECRET",
		"http://host.example/update/token=%h",
	} {
		p := &DDNSProvider{Backend: "generic", URLTemplate: tmpl}
		if DDNSCredentialBearing(p) {
			t.Fatalf("DDNSCredentialBearing(%q) = true, want false", tmpl)
		}
		tree := buildTree(t, []string{
			"set system services dynamic-dns provider p backend generic",
			`set system services dynamic-dns provider p url-template "` + tmpl + `"`,
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("specifier-only control %q must compile: %v", tmpl, err)
		}
	}
}
