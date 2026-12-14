package config

import (
	"strings"
	"testing"
)

// TestGeoIPCustomProviderRequiresAtLeastOneURL_19712 pins #19712:
//   - strict commit rejects `provider custom` when both url and asn-url are omitted
//   - strict commit accepts country-only (`url` only) and ASN-only (`asn-url` only)
//   - lenient load downgrades the error to a warning (#1960)
func TestGeoIPCustomProviderRequiresAtLeastOneURL_19712(t *testing.T) {
	noURL := `services { geoip { auto-update { provider custom; interval 3600; } } }`
	tree, errs := NewParser(noURL).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse failed: %v", errs)
	}
	if _, err := CompileConfig(tree); err == nil {
		t.Fatal("CompileConfig accepted provider=custom with no url/asn-url")
	} else if !strings.Contains(err.Error(), "requires at least one of url or asn-url") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Lenient mode downgrades to warning without failing boot/HA sync.
	cfgLenient, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient failed: %v", err)
	}
	foundWarn := false
	for _, w := range cfgLenient.Warnings {
		if strings.Contains(w, "requires at least one of url or asn-url") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("CompileConfigLenient warnings = %v, want custom URL warning", cfgLenient.Warnings)
	}

	// Country-only and ASN-only custom configs remain valid.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"country_only", `services { geoip { auto-update { provider custom; url "https://geo.example.com/c.mmdb"; interval 3600; } } }`},
		{"asn_only", `services { geoip { auto-update { provider custom; asn-url "https://geo.example.com/a.mmdb"; interval 3600; } } }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, perrs := NewParser(tc.src).Parse()
			if len(perrs) > 0 {
				t.Fatalf("Parse failed: %v", perrs)
			}
			if _, err := CompileConfig(tr); err != nil {
				t.Fatalf("CompileConfig rejected valid %s custom config: %v", tc.name, err)
			}
		})
	}
}
