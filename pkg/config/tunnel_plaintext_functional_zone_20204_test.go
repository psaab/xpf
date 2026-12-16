package config

import (
	"strings"
	"testing"
)

// TestTunnelPlaintextAdvisoryRecognizesFunctionalZoneManagement20204 proves
// #20204: a tunnel interface whose only zone membership is `security zones
// functional-zone management` (#15668) must be classified as ZONED by both
// plaintext advisories (#5619 IPsec and #5618 WireGuard) rather than falsely
// reported under `NOT ZONE-ADJUDICATED`.
func TestTunnelPlaintextAdvisoryRecognizesFunctionalZoneManagement20204(t *testing.T) {
	t.Run("ipsec-st0-in-functional-zone-management", func(t *testing.T) {
		cfg := compileWarn5619(t,
			"set security ipsec vpn mgmt-vpn bind-interface st0.0",
			"set security zones functional-zone management interfaces st0.0",
		)
		got := plaintextWarnings5619(cfg)
		if len(got) != 1 {
			t.Fatalf("want exactly 1 IPsec plaintext advisory, got %d: %v", len(got), got)
		}
		if strings.Contains(got[0], "NOT ZONE-ADJUDICATED") {
			t.Fatalf("st0.0 in functional-zone management was misclassified as unzoned: %s", got[0])
		}
		if !strings.Contains(got[0], "st0.0") || !strings.Contains(got[0], "management") {
			t.Fatalf("advisory must name st0.0 in zone management: %s", got[0])
		}
	})

	t.Run("wireguard-in-functional-zone-management", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel listen-port 51820",
			"set interfaces wg0 unit 0 family inet address 10.200.0.1/24",
			"set security zones functional-zone management interfaces wg0.0",
		})
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		var wgAdvisories []string
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "WireGuard") && strings.Contains(w, "wg0") {
				wgAdvisories = append(wgAdvisories, w)
			}
		}
		if len(wgAdvisories) == 0 {
			t.Fatalf("expected WireGuard plaintext advisory, got warnings=%v", cfg.Warnings)
		}
		for _, w := range wgAdvisories {
			if strings.Contains(w, "NOT ZONE-ADJUDICATED") {
				t.Fatalf("wg0.0 in functional-zone management was misclassified as unzoned: %s", w)
			}
		}
	})

	t.Run("collectZoneNamesAST-includes-functional-zone-management", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set security zones functional-zone management interfaces fxp0.0",
		})
		out := map[string]struct{}{}
		for _, n := range tree.FindChildren("security") {
			collectZoneNamesAST(n, out)
		}
		if _, ok := out["management"]; !ok {
			t.Fatalf("collectZoneNamesAST missed functional-zone management: %v", out)
		}
	})
}
