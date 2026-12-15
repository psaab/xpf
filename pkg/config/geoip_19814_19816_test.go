package config

import (
	"strings"
	"testing"
)

// TestGeoIPIntervalOnlyAutoUpdateRejected_19814 pins #19814:
//   - strict commit rejects interval-only auto-update configs (both flat set
//     and hierarchical forms) when provider is omitted
//   - lenient load downgrades to a warning without failing boot
//   - explicit provider dbip with the same interval compiles cleanly in both forms
func TestGeoIPIntervalOnlyAutoUpdateRejected_19814(t *testing.T) {
	t.Run("hierarchical_interval_only_rejected", func(t *testing.T) {
		src := `services { geoip { auto-update { interval 600; } } }`
		tree, errs := NewParser(src).Parse()
		if len(errs) > 0 {
			t.Fatalf("Parse failed: %v", errs)
		}
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("CompileConfig accepted interval-only hierarchical auto-update")
		} else if !strings.Contains(err.Error(), "provider is required") {
			t.Fatalf("unexpected error: %v", err)
		}

		cfgLenient, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient failed: %v", err)
		}
		found := false
		for _, w := range cfgLenient.Warnings {
			if strings.Contains(w, "provider is required") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("CompileConfigLenient warnings = %v, want missing provider warning", cfgLenient.Warnings)
		}
	})

	t.Run("flat_interval_only_rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set services geoip auto-update interval 600",
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("CompileConfig accepted interval-only flat set auto-update")
		} else if !strings.Contains(err.Error(), "provider is required") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("explicit_dbip_interval_accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			tree *ConfigTree
		}{
			{
				name: "flat",
				tree: buildTree(t, []string{
					"set services geoip auto-update provider dbip",
					"set services geoip auto-update interval 600",
				}),
			},
			{
				name: "hierarchical",
				tree: func() *ConfigTree {
					tr, errs := NewParser(`services { geoip { auto-update { provider dbip; interval 600; } } }`).Parse()
					if len(errs) > 0 {
						t.Fatalf("Parse failed: %v", errs)
					}
					return tr
				}(),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg, err := CompileConfig(tc.tree)
				if err != nil {
					t.Fatalf("CompileConfig rejected valid explicit dbip config: %v", err)
				}
				if cfg.Services.GeoIP == nil || cfg.Services.GeoIP.AutoUpdate == nil ||
					cfg.Services.GeoIP.AutoUpdate.Provider != "dbip" ||
					cfg.Services.GeoIP.AutoUpdate.Interval != 600 {
					t.Fatalf("unexpected compiled GeoIP config: %+v", cfg.Services.GeoIP)
				}
			})
		}
	})
}

// TestGeoIPBuiltInProductTokenPrerequisites_19815 pins #19815:
//   - strict commit rejects any planned built-in MaxMind or IPinfo product leg
//     left without an explicit URL override when api-token is missing
//   - strict commit accepts MaxMind with both URLs overridden and no token,
//     token-backed MaxMind/IPinfo defaults, tokenless DB-IP, and custom URLs
func TestGeoIPBuiltInProductTokenPrerequisites_19815(t *testing.T) {
	rejectCases := []struct {
		name    string
		src     string
		wantSub string
	}{
		{
			name: "maxmind_country_override_only_no_token",
			src: `services { geoip { auto-update {
				provider maxmind;
				url "https://mirror.example.com/country.mmdb?key=SUPER-SECRET-19815";
				interval 3600;
			} } }`,
			wantSub: "asn-url is not overridden",
		},
		{
			name: "maxmind_asn_override_only_no_token",
			src: `services { geoip { auto-update {
				provider maxmind;
				asn-url "https://mirror.example.com/asn.mmdb";
				interval 3600;
			} } }`,
			wantSub: "url is not overridden",
		},
		{
			name:    "maxmind_defaults_no_token",
			src:     `services { geoip { auto-update { provider maxmind; interval 3600; } } }`,
			wantSub: "requires api-token",
		},
		{
			name:    "ipinfo_default_no_token",
			src:     `services { geoip { auto-update { provider ipinfo; interval 3600; } } }`,
			wantSub: "requires api-token",
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			tree, errs := NewParser(tc.src).Parse()
			if len(errs) > 0 {
				t.Fatalf("Parse failed: %v", errs)
			}
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("CompileConfig accepted invalid %s config", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("CompileConfig error = %q, want substring %q", err.Error(), tc.wantSub)
			}
			if strings.Contains(err.Error(), "SUPER-SECRET-19815") {
				t.Fatalf("CompileConfig error leaked secret: %q", err.Error())
			}
		})
	}

	allowCases := []struct {
		name string
		src  string
	}{
		{
			name: "maxmind_both_overrides_no_token",
			src: `services { geoip { auto-update {
				provider maxmind;
				url "https://mirror.example.com/country.mmdb";
				asn-url "https://mirror.example.com/asn.mmdb";
				interval 3600;
			} } }`,
		},
		{
			name: "maxmind_token_defaults",
			src:  `services { geoip { auto-update { provider maxmind; api-token "mm-key"; interval 3600; } } }`,
		},
		{
			name: "ipinfo_token_default",
			src:  `services { geoip { auto-update { provider ipinfo; api-token "ip-tok"; interval 3600; } } }`,
		},
		{
			name: "ipinfo_url_override_no_token",
			src:  `services { geoip { auto-update { provider ipinfo; url "https://mirror.example.com/ipinfo.mmdb"; interval 3600; } } }`,
		},
		{
			name: "dbip_tokenless",
			src:  `services { geoip { auto-update { provider dbip; interval 3600; } } }`,
		},
		{
			name: "custom_explicit_url_only",
			src:  `services { geoip { auto-update { provider custom; url "https://mirror.example.com/c.mmdb"; interval 3600; } } }`,
		},
	}

	for _, tc := range allowCases {
		t.Run(tc.name, func(t *testing.T) {
			tree, errs := NewParser(tc.src).Parse()
			if len(errs) > 0 {
				t.Fatalf("Parse failed: %v", errs)
			}
			if _, err := CompileConfig(tree); err != nil {
				t.Fatalf("CompileConfig rejected valid %s config: %v", tc.name, err)
			}
		})
	}
}

// TestGeoIPIPinfoRejectsASNURL_19816 pins #19816:
//   - strict commit rejects auto-update asn-url when provider is ipinfo
//   - lenient load downgrades to a warning
//   - ipinfo with combined url (and optional local asn-db) remains accepted
//   - two-product providers (dbip, maxmind, custom) still accept both url and asn-url
func TestGeoIPIPinfoRejectsASNURL_19816(t *testing.T) {
	bad := `services { geoip { auto-update {
		provider ipinfo;
		url "https://mirror.example.com/ipinfo.mmdb";
		asn-url "https://mirror.example.com/asn.mmdb";
		interval 3600;
	} } }`
	tree, errs := NewParser(bad).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse failed: %v", errs)
	}
	if _, err := CompileConfig(tree); err == nil {
		t.Fatal("CompileConfig accepted asn-url for provider ipinfo")
	} else if !strings.Contains(err.Error(), "does not support a separate asn-url") {
		t.Fatalf("unexpected error: %v", err)
	}

	cfgLenient, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient failed: %v", err)
	}
	found := false
	for _, w := range cfgLenient.Warnings {
		if strings.Contains(w, "does not support a separate asn-url") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("CompileConfigLenient warnings = %v, want ipinfo asn-url warning", cfgLenient.Warnings)
	}

	allowCases := []struct {
		name string
		src  string
	}{
		{
			name: "ipinfo_combined_url_and_local_asn_db",
			src: `services { geoip {
				country-db /var/lib/xpf/geoip/ipinfo-lite.mmdb;
				asn-db /var/lib/xpf/geoip/local-asn.mmdb;
				auto-update {
					provider ipinfo;
					url "https://mirror.example.com/ipinfo.mmdb";
					interval 3600;
				}
			} }`,
		},
		{
			name: "dbip_both_urls",
			src: `services { geoip { auto-update {
				provider dbip;
				url "https://mirror.example.com/country.mmdb";
				asn-url "https://mirror.example.com/asn.mmdb";
				interval 3600;
			} } }`,
		},
		{
			name: "maxmind_both_urls",
			src: `services { geoip { auto-update {
				provider maxmind;
				url "https://mirror.example.com/country.mmdb";
				asn-url "https://mirror.example.com/asn.mmdb";
				interval 3600;
			} } }`,
		},
	}

	for _, tc := range allowCases {
		t.Run(tc.name, func(t *testing.T) {
			tr, perrs := NewParser(tc.src).Parse()
			if len(perrs) > 0 {
				t.Fatalf("Parse failed: %v", perrs)
			}
			if _, err := CompileConfig(tr); err != nil {
				t.Fatalf("CompileConfig rejected valid %s config: %v", tc.name, err)
			}
		})
	}
}
