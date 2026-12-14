package config

import (
	"strings"
	"testing"
)

// TestGeoIPDistinctDownloadDestinations_19714 pins #19714:
//   - strict commit rejects equal resolved country-db and asn-db paths when
//     both products are independently downloaded (explicit equal, cleaned path
//     aliases, or explicit asn-db colliding with implicit default country-db)
//   - lenient mode downgrades to a warning (#1960)
//   - combined local file (country-db == asn-db with no auto-update) and
//     IPinfo combined mode remain accepted
func TestGeoIPDistinctDownloadDestinations_19714(t *testing.T) {
	rejectCases := []struct {
		name string
		src  string
	}{
		{
			name: "dbip_explicit_same_path",
			src: `services { geoip {
				country-db /var/lib/xpf/geoip/shared.mmdb;
				asn-db /var/lib/xpf/geoip/shared.mmdb;
				auto-update { provider dbip; interval 86400; }
			} }`,
		},
		{
			name: "maxmind_cleaned_alias_same_path",
			src: `services { geoip {
				country-db /var/lib/xpf/geoip/./shared.mmdb;
				asn-db /var/lib/xpf/geoip//shared.mmdb;
				auto-update { provider maxmind; api-token "tok"; interval 86400; }
			} }`,
		},
		{
			name: "dbip_explicit_asn_collides_with_default_country",
			src: `services { geoip {
				asn-db /var/lib/xpf/geoip/dbip-country-lite.mmdb;
				auto-update { provider dbip; interval 86400; }
			} }`,
		},
		{
			name: "custom_dual_url_same_path",
			src: `services { geoip {
				country-db /tmp/geo.mmdb;
				asn-db /tmp/geo.mmdb;
				auto-update {
					provider custom;
					url "https://geo.example.com/c.mmdb";
					asn-url "https://geo.example.com/a.mmdb";
					interval 3600;
				}
			} }`,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			tree, errs := NewParser(tc.src).Parse()
			if len(errs) > 0 {
				t.Fatalf("Parse failed: %v", errs)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatal("CompileConfig accepted colliding dual-download paths")
			} else if !strings.Contains(err.Error(), "same download destination") {
				t.Fatalf("unexpected error: %v", err)
			}

			cfgLenient, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient failed: %v", err)
			}
			found := false
			for _, w := range cfgLenient.Warnings {
				if strings.Contains(w, "same download destination") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("CompileConfigLenient warnings = %v, want destination collision warning", cfgLenient.Warnings)
			}
		})
	}

	allowCases := []struct {
		name string
		src  string
	}{
		{
			name: "combined_local_file_no_autoupdate",
			src: `services { geoip {
				country-db /var/lib/xpf/geoip/ipinfo-lite.mmdb;
				asn-db /var/lib/xpf/geoip/ipinfo-lite.mmdb;
			} }`,
		},
		{
			name: "ipinfo_combined_autoupdate",
			src: `services { geoip {
				country-db /var/lib/xpf/geoip/ipinfo-lite.mmdb;
				asn-db /var/lib/xpf/geoip/ipinfo-lite.mmdb;
				auto-update { provider ipinfo; api-token "tok"; interval 86400; }
			} }`,
		},
		{
			name: "custom_single_url_same_path",
			src: `services { geoip {
				country-db /var/lib/xpf/geoip/combined.mmdb;
				asn-db /var/lib/xpf/geoip/combined.mmdb;
				auto-update { provider custom; url "https://geo.example.com/combined.mmdb"; interval 3600; }
			} }`,
		},
	}

	for _, tc := range allowCases {
		t.Run(tc.name, func(t *testing.T) {
			tree, errs := NewParser(tc.src).Parse()
			if len(errs) > 0 {
				t.Fatalf("Parse failed: %v", errs)
			}
			if _, err := CompileConfig(tree); err != nil {
				t.Fatalf("CompileConfig rejected legitimate %s config: %v", tc.name, err)
			}
		})
	}
}
