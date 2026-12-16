package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestProtocolsFileStrictValidationRejectsUnenforceableAndMalformed20036 proves
// #20036: strict commit must parse full protocols-file match expressions,
// reject malformed atoms and runtime-dropped ip:/cidr: prefix rules with
// line-specific errors, and never register inert application names from a file
// that runtime parsing discards.
func TestProtocolsFileStrictValidationRejectsUnenforceableAndMalformed20036(t *testing.T) {
	t.Run("ip-cidr-rule-rejected-for-deny", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		if err := os.WriteFile(pf, []byte("ip:203.0.113.0/24@BadApp\n"), 0o600); err != nil {
			t.Fatalf("write protocols file: %v", err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security policies from-zone trust to-zone untrust policy block-bad match source-address any destination-address any application any dynamic-application BadApp",
			"set security policies from-zone trust to-zone untrust policy block-bad then deny",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("expected ip:/cidr: protocols-file rule to fail strict CompileConfig")
		}
		if !strings.Contains(err.Error(), "line 1") {
			t.Fatalf("error %q must name offending line 1", err.Error())
		}
	})

	t.Run("cidr-rule-rejected", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		if err := os.WriteFile(pf, []byte("cidr:198.51.100.0/24@BadCIDR\n"), 0o600); err != nil {
			t.Fatalf("write protocols file: %v", err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("expected cidr: protocols-file rule to fail strict CompileConfig")
		}
		if !strings.Contains(err.Error(), "line 1") {
			t.Fatalf("error %q must name offending line 1", err.Error())
		}
	})

	t.Run("valid-line-plus-bad-atom-discards-all-names-and-names-line", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		content := "tcp:8443@GoodApp:corp\nhostname:x@Y\n"
		if err := os.WriteFile(pf, []byte(content), 0o600); err != nil {
			t.Fatalf("write protocols file: %v", err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security policies from-zone trust to-zone untrust policy block-good match source-address any destination-address any application any dynamic-application GoodApp",
			"set security policies from-zone trust to-zone untrust policy block-good then deny",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("expected malformed atom hostname:x@Y to fail strict CompileConfig")
		}
		if !strings.Contains(err.Error(), "line 2") {
			t.Fatalf("error %q must name offending line 2", err.Error())
		}

		// Verify customNames is NOT populated when the file has any error.
		customNames := map[string]bool{}
		customCats := map[string]bool{}
		issues := validateProtocolsFileIfPresent(pf, customNames, customCats)
		if len(issues) == 0 {
			t.Fatalf("expected validation issues for malformed protocols-file")
		}
		if customNames["goodapp"] || customNames["y"] {
			t.Fatalf("errored protocols-file must not register any names (got %v)", customNames)
		}
	})

	t.Run("valid-supported-atoms-still-compile-cleanly", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		content := strings.Join([]string{
			"# comment",
			"tcp:8443,udp:8444-8450@CorpApp:corp-cat",
			`host:"*.corp.example",sni:"api.corp.example"@CorpWeb:web`,
			"hex:0x160301,prefix:\"GET \"@CorpRaw",
		}, "\n") + "\n"
		if err := os.WriteFile(pf, []byte(content), 0o600); err != nil {
			t.Fatalf("write protocols file: %v", err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security policies from-zone trust to-zone untrust policy block-corp match source-address any destination-address any application any dynamic-application CorpApp",
			"set security policies from-zone trust to-zone untrust policy block-corp then deny",
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("valid supported protocols-file unexpectedly failed: %v", err)
		}
	})

	t.Run("rust-host-pattern-rejected-forms", func(t *testing.T) {
		badLines := []struct {
			name string
			line string
		}{
			{"double-star", `host:"**"@BadStar`},
			{"bare-dot", `host:"."@BadDot`},
			{"spaces-only", `host:"   "@BadSpace`},
			{"wildcard-space-wildcard", `sni:"* *"@BadWildSpace`},
		}
		for _, tc := range badLines {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				pf := filepath.Join(dir, "protocols.txt")
				if err := os.WriteFile(pf, []byte(tc.line+"\n"), 0o600); err != nil {
					t.Fatalf("write protocols file: %v", err)
				}
				tree := buildTree(t, []string{
					"set services application-identification protocols-file " + pf,
				})
				_, err := CompileConfig(tree)
				if err == nil {
					t.Fatalf("expected Rust-rejected host/SNI pattern %q to fail strict CompileConfig", tc.line)
				}
				if !strings.Contains(err.Error(), "line 1") {
					t.Fatalf("error %q must name offending line 1", err.Error())
				}
			})
		}
	})

	t.Run("max-compiled-rules-cap-breaks-outer-loop", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < MaxDPICustomApps+5; i++ {
			b.WriteString("tcp:8443@App\n")
		}
		customNames := map[string]bool{}
		customCats := map[string]bool{}
		issues := validateProtocolsFileContent20036("/etc/protocols.txt", b.String(), customNames, customCats)
		if len(issues) != 1 {
			t.Fatalf("expected exactly 1 cap issue when exceeding MaxDPICustomApps, got %d: %v", len(issues), issues)
		}
		if len(customNames) != 0 {
			t.Fatalf("errored file must not register customNames, got %v", customNames)
		}
	})
}
