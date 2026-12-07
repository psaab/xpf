package configstore

import (
	"strings"
	"testing"
)

// TestCheckTextIPsecGatewaySectionName19416 pins #19416 on the operator CheckText
// (`xpfd check-config` / day-0 config-drive) seam: section-breaking and non-allowlisted
// IKE gateway names (dotted FQDN, colon, percent, slash, whitespace, braces, reserved
// `include`) — both referenced and unreferenced — must be rejected at strict commit-check,
// while valid gateway names (`gw-1`, `hub_site-2`) pass cleanly.
func TestCheckTextIPsecGatewaySectionName19416(t *testing.T) {
	baseValid := func(gw string) string {
		return "security {\n" +
			"  ike {\n" +
			"    gateway \"" + gw + "\" {\n" +
			"      address 198.51.100.1;\n" +
			"    }\n" +
			"  }\n" +
			"  ipsec {\n" +
			"    vpn v1 {\n" +
			"      bind-interface st0.0;\n" +
			"      ike {\n" +
			"        gateway \"" + gw + "\";\n" +
			"      }\n" +
			"      pre-shared-key ascii-text fixture-secret;\n" +
			"    }\n" +
			"  }\n" +
			"}\n"
	}

	for _, tc := range []struct {
		name   string
		gw     string
		reject bool
	}{
		{"fqdn dotted", "hub.example.net", true},
		{"colon", "hub:site", true},
		{"percent", "hub%site", true},
		{"slash", "hub/site", true},
		{"whitespace", "hub site", true},
		{"braces", "hub{1}", true},
		{"reserved include", "include", true},
		{"valid dash", "gw-1", false},
		{"valid underscore and dash", "hub_site-2", false},
	} {
		t.Run("referenced/"+tc.name, func(t *testing.T) {
			cfg, err := CheckText(baseValid(tc.gw), -1)
			if tc.reject {
				if err == nil {
					t.Fatalf("CheckText accepted invalid IKE gateway name %q", tc.gw)
				}
				if !strings.Contains(err.Error(), "security ike gateway") || !strings.Contains(err.Error(), tc.gw) {
					t.Fatalf("CheckText(%q) error = %v, want security ike gateway naming %q", tc.gw, err, tc.gw)
				}
				return
			}
			if err != nil {
				t.Fatalf("CheckText rejected valid IKE gateway name %q: %v", tc.gw, err)
			}
			if cfg == nil || cfg.Security.IPsec.Gateways[tc.gw] == nil {
				t.Fatalf("CheckText valid gateway %q missing from compiled config", tc.gw)
			}
		})

		t.Run("unreferenced/"+tc.name, func(t *testing.T) {
			text := "security {\n  ike {\n    gateway \"" + tc.gw + "\" {\n      address 198.51.100.1;\n    }\n  }\n}\n"
			_, err := CheckText(text, -1)
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "security ike gateway") || !strings.Contains(err.Error(), tc.gw) {
					t.Fatalf("CheckText must reject unreferenced gateway %q, got %v", tc.gw, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("CheckText rejected valid unreferenced gateway %q: %v", tc.gw, err)
			}
		})
	}
}
