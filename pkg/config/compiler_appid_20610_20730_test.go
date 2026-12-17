package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestProtocolsFileInteriorWildcardRejected20610 pins #20610: strict validation
// must reject interior wildcards ("foo*bar") and bare "*" with the offending
// line number rather than passing strict compile and losing neighboring rules
// at runtime.
func TestProtocolsFileInteriorWildcardRejected20610(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
	}{
		{"interior-wildcard", `host:"foo*bar"@BadWild`},
		{"bare-star", `host:"*"@BadStar`},
		{"nested-substring-star", `sni:"*foo*bar*"@BadSub`},
		{"suffix-interior-star", `host:"*.foo*bar"@BadSuf`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pf := filepath.Join(dir, "protocols.txt")
			content := "tcp:8443@GoodNeighbor:corp\n" + tc.line + "\n"
			if err := os.WriteFile(pf, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			tree := buildTree(t, []string{
				"set services application-identification protocols-file " + pf,
			})
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("strict CompileConfig accepted %s; want line-2 rejection (#20610)", tc.name)
			}
			if !strings.Contains(err.Error(), "line 2") {
				t.Fatalf("error = %q, want line 2", err.Error())
			}
			// Must not admit neighbor names when file has errors.
			names := map[string]bool{}
			cats := map[string]bool{}
			if issues := validateProtocolsFileIfPresent(pf, names, cats); len(issues) == 0 || names["goodneighbor"] {
				t.Fatalf("errored file admitted neighbor names: issues=%v names=%v", issues, names)
			}
		})
	}

	t.Run("valid-suffix-preserves-both-rows", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		content := "tcp:8443@GoodNeighbor:corp\nhost:\"*.example\"@GoodWild:web\n"
		if err := os.WriteFile(pf, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application any dynamic-application GoodNeighbor",
			"set security policies from-zone trust to-zone untrust policy p1 then permit",
			"set security policies from-zone trust to-zone untrust policy p2 match source-address any destination-address any application any dynamic-application GoodWild",
			"set security policies from-zone trust to-zone untrust policy p2 then permit",
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("valid wildcard control failed: %v", err)
		}
	})
}

// TestAppIDSharedInlineAndFileCapacity20619 pins #20619: inline applications
// and protocols-file atoms share the single MaxDPICustomApps (426) budget.
func TestAppIDSharedInlineAndFileCapacity20619(t *testing.T) {
	writePortsFile := func(t *testing.T, count int) string {
		t.Helper()
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		var b strings.Builder
		for i := 0; i < count; i++ {
			fmt.Fprintf(&b, "tcp:%d@FileOwner:corp\n", 10000+i)
		}
		if err := os.WriteFile(pf, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return pf
	}

	t.Run("one-inline-plus-425-file-atoms-passes", func(t *testing.T) {
		pf := writePortsFile(t, MaxDPICustomApps-1)
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set services application-identification application inline-one protocol tcp",
			"set services application-identification application inline-one destination-port 9999",
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("1 inline + 425 file atoms (exact 426) failed: %v", err)
		}
	})

	t.Run("one-inline-plus-426-file-atoms-fails-strict", func(t *testing.T) {
		pf := writePortsFile(t, MaxDPICustomApps)
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set services application-identification application inline-one protocol tcp",
			"set services application-identification application inline-one destination-port 9999",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("1 inline + 426 file atoms (427 total) passed strict compile (#20619)")
		}
		if !strings.Contains(err.Error(), "427") || !strings.Contains(err.Error(), "426") {
			t.Fatalf("error = %q, want combined count 427 and shared limit 426", err.Error())
		}
	})
}

// TestAppIDFileOwnershipCollision20626 pins #20626: protocols-file owners must
// participate in the custom L7 candidate-ID collision registry across both
// mixed-source (inline + file) and file-only owners, while allowing multiple
// atoms for the same owner.
func TestAppIDFileOwnershipCollision20626(t *testing.T) {
	if CustomL7CandidateID("office-1") != CustomL7CandidateID("office-14") {
		t.Fatalf("fixture sanity: office-1 (%d) and office-14 (%d) expected to collide",
			CustomL7CandidateID("office-1"), CustomL7CandidateID("office-14"))
	}

	t.Run("mixed-source-collision-rejected", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		if err := os.WriteFile(pf, []byte("tcp:8082@office-14:corp\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set services application-identification application office-1 protocol tcp",
			"set services application-identification application office-1 destination-port 8081",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("mixed-source office-1 / office-14 collision passed strict compile (#20626)")
		}
		if !strings.Contains(err.Error(), "collides") || !strings.Contains(err.Error(), "office-14") {
			t.Fatalf("error = %q, want collision naming office-14", err.Error())
		}
	})

	t.Run("file-only-collision-rejected", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		content := "tcp:8081@office-1:corp\ntcp:8082@office-14:corp\n"
		if err := os.WriteFile(pf, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("file-only office-1 / office-14 collision passed strict compile (#20626)")
		}
		if !strings.Contains(err.Error(), "collides") {
			t.Fatalf("error = %q, want collision diagnostic", err.Error())
		}
	})

	t.Run("same-owner-multiple-atoms-allowed", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		content := "tcp:8081@office-1:corp\ntcp:8082@office-1:corp\n"
		if err := os.WriteFile(pf, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("same-owner multi-atom control failed: %v", err)
		}
	})
}

// TestAppIDConflictingCategoriesPerOwner20631 pins #20631: multiple rules for
// the same normalized application must agree on effective category (including
// default "custom") regardless of line order.
func TestAppIDConflictingCategoriesPerOwner20631(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"alpha-then-beta", "tcp:8081@MultiCat:alpha\ntcp:8082@MultiCat:beta\n"},
		{"beta-then-alpha", "tcp:8082@MultiCat:beta\ntcp:8081@MultiCat:alpha\n"},
		{"explicit-then-default", "tcp:8081@MultiCat:alpha\ntcp:8082@MultiCat\n"},
		{"default-then-explicit", "tcp:8081@MultiCat\ntcp:8082@MultiCat:alpha\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pf := filepath.Join(dir, "protocols.txt")
			if err := os.WriteFile(pf, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			tree := buildTree(t, []string{
				"set services application-identification protocols-file " + pf,
			})
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("%s passed strict compile; expected conflicting-category error (#20631)", tc.name)
			}
			if !strings.Contains(err.Error(), "conflicting category") {
				t.Fatalf("error = %q, want 'conflicting category'", err.Error())
			}
		})
	}

	t.Run("inline-vs-file-category-conflict-rejected", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		if err := os.WriteFile(pf, []byte("tcp:8082@SharedApp:beta\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set services application-identification application SharedApp protocol tcp",
			"set services application-identification application SharedApp destination-port 8081",
			"set services application-identification application SharedApp category alpha",
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("inline alpha vs file beta conflict passed strict compile (#20631)")
		}
	})

	t.Run("same-category-two-ports-succeeds", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		content := "tcp:8081@GoodCat:alpha\ntcp:8082@GoodCat:alpha\n"
		if err := os.WriteFile(pf, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application any application-category alpha",
			"set security policies from-zone trust to-zone untrust policy p1 then permit",
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("same-category two-port control failed: %v", err)
		}
	})
}

// TestAppIDReservedUnknownNameRejected20651 pins #20651: exact "UNKNOWN" must
// be rejected in both inline L7 application and protocols-file declarations on
// strict compile while remaining non-bricking on tolerant loads.
func TestAppIDReservedUnknownNameRejected20651(t *testing.T) {
	t.Run("inline-UNKNOWN-rejected-strict-warned-tolerant", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set services application-identification application UNKNOWN protocol tcp",
			"set services application-identification application UNKNOWN destination-port 9100",
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("strict CompileConfig accepted inline L7 application UNKNOWN (#20651)")
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("tolerant load must not brick on inline UNKNOWN: %v", err)
		}
		joined := strings.Join(cfg.Warnings, "\n")
		if !strings.Contains(joined, "UNKNOWN") {
			t.Fatalf("tolerant load missing UNKNOWN warning: %v", cfg.Warnings)
		}
	})

	t.Run("protocols-file-UNKNOWN-rejected-strict-warned-tolerant", func(t *testing.T) {
		dir := t.TempDir()
		pf := filepath.Join(dir, "protocols.txt")
		if err := os.WriteFile(pf, []byte("tcp:9100@UNKNOWN:corp\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tree := buildTree(t, []string{
			"set services application-identification protocols-file " + pf,
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("strict CompileConfig accepted protocols-file owner UNKNOWN (#20651)")
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("tolerant load must not brick on file UNKNOWN: %v", err)
		}
		joined := strings.Join(cfg.Warnings, "\n")
		if !strings.Contains(joined, "UNKNOWN") {
			t.Fatalf("tolerant load missing UNKNOWN warning: %v", cfg.Warnings)
		}
	})

	t.Run("ordinary-name-and-unknown-query-keyword-still-work", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set services application-identification application custom-app protocol tcp",
			"set services application-identification application custom-app destination-port 9100",
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application any dynamic-application UNKNOWN",
			"set security policies from-zone trust to-zone untrust policy p1 then deny",
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("ordinary custom app + UNKNOWN query control failed: %v", err)
		}
	})
}

// TestServicesMultipleRootsPreserveAppIDBudgets20725 pins #20725: splitting
// `services application-identification` across multiple top-level `services`
// roots must preserve earlier budget fields and custom apps while applying
// later scalar overrides in author order.
func TestServicesMultipleRootsPreserveAppIDBudgets20725(t *testing.T) {
	forms := []struct {
		name string
		hier string
	}{
		{
			name: "combined-root",
			hier: `
services {
    application-identification {
        max-packets 16;
        max-bytes 32768;
        application app1 { protocol tcp; destination-port 8081; }
        application app2 { protocol tcp; destination-port 8082; }
    }
}`,
		},
		{
			name: "packets-then-bytes",
			hier: `
services {
    application-identification {
        max-packets 16;
        application app1 { protocol tcp; destination-port 8081; }
    }
}
services {
    application-identification {
        max-bytes 32768;
        application app2 { protocol tcp; destination-port 8082; }
    }
}`,
		},
		{
			name: "bytes-then-packets",
			hier: `
services {
    application-identification {
        max-bytes 32768;
        application app2 { protocol tcp; destination-port 8082; }
    }
}
services {
    application-identification {
        max-packets 16;
        application app1 { protocol tcp; destination-port 8081; }
    }
}`,
		},
	}

	for _, tc := range forms {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseHierText(t, tc.hier)
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig(%s): %v", tc.name, err)
			}
			if cfg.Services.AppID == nil {
				t.Fatal("AppID config is nil")
			}
			if cfg.Services.AppID.MaxPackets != 16 || cfg.Services.AppID.MaxBytes != 32768 {
				t.Fatalf("budgets = (packets=%d, bytes=%d), want (16, 32768)",
					cfg.Services.AppID.MaxPackets, cfg.Services.AppID.MaxBytes)
			}
			if cfg.Services.AppID.CustomApps["app1"] == nil || cfg.Services.AppID.CustomApps["app2"] == nil {
				t.Fatalf("custom apps lost across services roots: %v", cfg.Services.AppID.CustomApps)
			}
		})
	}

	t.Run("later-root-overrides-only-repeated-scalar", func(t *testing.T) {
		tree := parseHierText(t, `
services {
    application-identification {
        max-packets 16;
        max-bytes 32768;
    }
}
services {
    application-identification {
        max-packets 24;
    }
}`)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		if cfg.Services.AppID.MaxPackets != 24 || cfg.Services.AppID.MaxBytes != 32768 {
			t.Fatalf("budgets = (packets=%d, bytes=%d), want (24, 32768)",
				cfg.Services.AppID.MaxPackets, cfg.Services.AppID.MaxBytes)
		}
	})
}

// TestAppIDBracketedHostnameAndSNIWithKeywordValue20730 pins #20730: a
// bracketed multi-value hostname or sni list containing a literal "category"
// token must retain all authored hosts/SNIs and leave Category unset.
func TestAppIDBracketedHostnameAndSNIWithKeywordValue20730(t *testing.T) {
	want := []string{"edge.example", "category", "video"}

	for _, field := range []string{"hostname", "sni"} {
		t.Run(field+"/bracketed-hier", func(t *testing.T) {
			tree := parseHierText(t, fmt.Sprintf(`
services {
    application-identification {
        application media-edge {
            %s [ edge.example category video ];
        }
    }
}`, field))
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			app := cfg.Services.AppID.CustomApps["media-edge"]
			if app == nil {
				t.Fatal("media-edge missing")
			}
			if app.Category != "" {
				t.Fatalf("Category = %q, want empty (#20730)", app.Category)
			}
			got := app.Hostnames
			if field == "sni" {
				got = app.SNIs
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s = %v, want %v", field, got, want)
			}
		})

		t.Run(field+"/repeated-set", func(t *testing.T) {
			tree := buildTree(t, []string{
				"set services application-identification application media-edge " + field + " edge.example",
				"set services application-identification application media-edge " + field + " category",
				"set services application-identification application media-edge " + field + " video",
			})
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			app := cfg.Services.AppID.CustomApps["media-edge"]
			if app.Category != "" {
				t.Fatalf("Category = %q, want empty", app.Category)
			}
			got := app.Hostnames
			if field == "sni" {
				got = app.SNIs
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s = %v, want %v", field, got, want)
			}
		})

		t.Run(field+"/explicit-separate-category-control", func(t *testing.T) {
			tree := parseHierText(t, fmt.Sprintf(`
services {
    application-identification {
        application media-edge {
            %s [ edge.example category video ];
            category streaming;
        }
    }
}`, field))
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			app := cfg.Services.AppID.CustomApps["media-edge"]
			if app.Category != "streaming" {
				t.Fatalf("Category = %q, want streaming", app.Category)
			}
			got := app.Hostnames
			if field == "sni" {
				got = app.SNIs
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s = %v, want %v", field, got, want)
			}
		})
	}
}
