package config

import (
	"strings"
	"testing"
)

// TestGeoIPDBPathConfinement20125 verifies that services geoip country-db and
// asn-db reject arbitrary host paths, relative paths, traversal components, and
// trailing slashes at both SchemaValidate and strict CompileConfig, while
// permitting valid paths under /var/lib/xpf/geoip/ and downgrading legacy
// out-of-bounds paths to warnings on lenient boot (#20125).
func TestGeoIPDBPathConfinement20125(t *testing.T) {
	badPaths := []struct {
		name string
		path string
	}{
		{"etc_shadow", "/etc/shadow"},
		{"tmp_escape", "/tmp/evil.mmdb"},
		{"prefix_sibling_bypass", "/var/lib/xpf/geoip-evil/db.mmdb"},
		{"dir_itself", "/var/lib/xpf/geoip"},
		{"trailing_slash", "/var/lib/xpf/geoip/sub/"},
		{"dotdot_traversal", "/var/lib/xpf/geoip/../../etc/shadow"},
		{"dot_component", "/var/lib/xpf/geoip/./db.mmdb"},
		{"doubled_slash", "/var/lib/xpf/geoip//db.mmdb"},
		{"relative", "dbip-country-lite.mmdb"},
	}

	for _, tc := range badPaths {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if err := ValidateGeoIPDBPath(tc.path); err == nil {
				t.Fatalf("ValidateGeoIPDBPath(%q) = nil, want error", tc.path)
			}
			for _, leaf := range []string{"country-db", "asn-db"} {
				src := "services { geoip { " + leaf + " \"" + tc.path + "\"; } }"
				tree := mustParseTree(t, src)
				if err := SchemaValidate(tree); err == nil {
					t.Fatalf("SchemaValidate accepted %s %q", leaf, tc.path)
				}
				if _, err := CompileConfig(tree); err == nil {
					t.Fatalf("CompileConfig accepted %s %q", leaf, tc.path)
				}
				lenientCfg, err := CompileConfigLenient(tree)
				if err != nil {
					t.Fatalf("CompileConfigLenient failed on %s %q: %v", leaf, tc.path, err)
				}
				foundWarn := false
				for _, w := range lenientCfg.Warnings {
					if strings.Contains(w, leaf) {
						foundWarn = true
						break
					}
				}
				if !foundWarn {
					t.Fatalf("CompileConfigLenient warnings = %v, want warning naming %s", lenientCfg.Warnings, leaf)
				}
			}
		})
	}

	goodPaths := []string{
		"/var/lib/xpf/geoip/dbip-country-lite.mmdb",
		"/var/lib/xpf/geoip/custom/country.mmdb",
	}
	for _, p := range goodPaths {
		t.Run("accept_"+p, func(t *testing.T) {
			if err := ValidateGeoIPDBPath(p); err != nil {
				t.Fatalf("ValidateGeoIPDBPath(%q): %v", p, err)
			}
			src := `services { geoip { country-db "` + p + `"; auto-update { provider custom; url "https://geo.example.com/c.mmdb"; interval 3600; } } }`
			tree := mustParseTree(t, src)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate rejected valid path %q: %v", p, err)
			}
			if _, err := CompileConfig(tree); err != nil {
				t.Fatalf("CompileConfig rejected valid path %q: %v", p, err)
			}
		})
	}
}
