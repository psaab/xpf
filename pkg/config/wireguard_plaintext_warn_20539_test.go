package config

import (
	"strings"
	"testing"
)

func hasWGPlaintextWarning20539(warnings []string) bool {
	for _, w := range warnings {
		if strings.Contains(w, "#5618") {
			return true
		}
	}
	return false
}

// TestWireGuardPlaintextAdvisoryFlatRunAndMergedLastWins_20539 verifies that
// warnWireGuardPlaintextUnadjudicatedAST agrees with the compiler's
// run-expanded, last-wins tunnel mode extraction at both interface and unit
// scope across flat runs and duplicate tunnel/interfaces blocks.
func TestWireGuardPlaintextAdvisoryFlatRunAndMergedLastWins_20539(t *testing.T) {
	t.Run("flat_run_iface_level_warns", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set interfaces wg0 tunnel keepalive-retry 5 mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key "+wgKeyA,
			"set interfaces wg0 tunnel wireguard peer "+wgKeyB+" allowed-ips 10.77.0.0/16",
			"set interfaces wg0 unit 0 family inet address 10.10.0.1/24",
		)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		if cfg.Interfaces.Interfaces["wg0"].Tunnel == nil || cfg.Interfaces.Interfaces["wg0"].Tunnel.Mode != TunnelModeWireGuard {
			t.Fatalf("compiled mode = %+v, want wireguard", cfg.Interfaces.Interfaces["wg0"].Tunnel)
		}
		if !hasWGPlaintextWarning20539(cfg.Warnings) {
			t.Fatalf("expected #5618 WireGuard plaintext advisory for flat-run interface tunnel, got warnings: %v", cfg.Warnings)
		}
	})

	t.Run("flat_run_unit_level_warns", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set interfaces wg1 unit 0 tunnel keepalive-retry 5 mode wireguard",
			"set interfaces wg1 unit 0 tunnel wireguard listen-port 51821",
			"set interfaces wg1 unit 0 tunnel wireguard private-key "+wgKeyB,
			"set interfaces wg1 unit 0 tunnel wireguard peer "+wgKeyC+" allowed-ips 10.78.0.0/16",
			"set interfaces wg1 unit 0 family inet address 10.10.1.1/24",
		)
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		u := cfg.Interfaces.Interfaces["wg1"].Units[0]
		if u == nil || u.Tunnel == nil || u.Tunnel.Mode != TunnelModeWireGuard {
			t.Fatalf("compiled unit mode = %+v, want wireguard", u)
		}
		if !hasWGPlaintextWarning20539(cfg.Warnings) {
			t.Fatalf("expected #5618 WireGuard plaintext advisory for flat-run unit tunnel, got warnings: %v", cfg.Warnings)
		}
	})

	t.Run("duplicate_tunnel_blocks_later_gre_suppresses_warning", func(t *testing.T) {
		src := `interfaces {
    gr-0/0/0 {
        tunnel {
            mode wireguard;
            source 192.0.2.1;
            destination 192.0.2.2;
        }
        tunnel {
            mode gre;
        }
        unit 0 {
            family inet { address 10.20.0.1/30; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		if cfg.Interfaces.Interfaces["gr-0/0/0"].Tunnel == nil || cfg.Interfaces.Interfaces["gr-0/0/0"].Tunnel.Mode != TunnelModeGRE {
			t.Fatalf("compiled mode = %+v, want gre", cfg.Interfaces.Interfaces["gr-0/0/0"].Tunnel)
		}
		if hasWGPlaintextWarning20539(cfg.Warnings) {
			t.Fatalf("unexpected #5618 WireGuard advisory when later tunnel block overrides to gre: %v", cfg.Warnings)
		}
	})

	t.Run("duplicate_unit_tunnel_blocks_later_gre_suppresses_warning", func(t *testing.T) {
		src := `interfaces {
    gr-0/0/1 {
        unit 0 {
            tunnel {
                mode wireguard;
                source 192.0.2.1;
                destination 192.0.2.2;
            }
            tunnel {
                mode gre;
            }
            family inet { address 10.20.1.1/30; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		u := cfg.Interfaces.Interfaces["gr-0/0/1"].Units[0]
		if u == nil || u.Tunnel == nil || u.Tunnel.Mode != TunnelModeGRE {
			t.Fatalf("compiled unit mode = %+v, want gre", u)
		}
		if hasWGPlaintextWarning20539(cfg.Warnings) {
			t.Fatalf("unexpected #5618 WireGuard advisory when later unit tunnel block overrides to gre: %v", cfg.Warnings)
		}
	})

	t.Run("canonical_braced_wireguard_control_still_warns", func(t *testing.T) {
		src := `interfaces {
    wg2 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51822;
                private-key "` + wgKeyA + `";
                peer "` + wgKeyC + `" {
                    allowed-ips 10.79.0.0/16;
                }
            }
        }
        unit 0 {
            family inet { address 10.10.2.1/24; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		if !hasWGPlaintextWarning20539(cfg.Warnings) {
			t.Fatalf("canonical braced WireGuard tunnel lost #5618 advisory: %v", cfg.Warnings)
		}
	})
}
