package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestCollectAppliedTunnelsWireguardModeOverrideParity19424 verifies that
// routing-side collectAppliedTunnels and dataplane-side EmitTunnelEndpointNames
// agree 1:1 on devices and modes across Case A, Case B, Case C, unit 0-only
// GRE, and incomplete GRE (#9156) under an interface-level WireGuard tunnel.
func TestCollectAppliedTunnelsWireguardModeOverrideParity19424(t *testing.T) {
	base := []string{
		"set system dataplane-type userspace",
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key " + wg19007Priv,
		"set interfaces wg0 tunnel wireguard peer " + wg19007PeerX + " allowed-ips 10.100.0.0/24",
	}
	join := func(extra ...string) []string {
		return append(append([]string{}, base...), extra...)
	}

	cases := []struct {
		name        string
		cmds        []string
		wantDevices map[string]config.TunnelMode
	}{
		{
			name: "caseA_only_unit3_gre",
			cmds: join(
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			),
			wantDevices: map[string]config.TunnelMode{
				"wg0":   config.TunnelModeWireGuard,
				"wg0u3": config.TunnelModeGRE,
			},
		},
		{
			name: "caseB_unit0_wg_unit3_gre",
			cmds: join(
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			),
			wantDevices: map[string]config.TunnelMode{
				"wg0":   config.TunnelModeWireGuard,
				"wg0u3": config.TunnelModeGRE,
			},
		},
		{
			name: "caseC_unit0_gre_unit3_wg",
			cmds: join(
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
			),
			wantDevices: map[string]config.TunnelMode{
				"wg0":   config.TunnelModeWireGuard,
				"wg0u0": config.TunnelModeGRE,
			},
		},
		{
			name: "unit0_only_gre",
			cmds: join(
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
			),
			wantDevices: map[string]config.TunnelMode{
				"wg0":   config.TunnelModeWireGuard,
				"wg0u0": config.TunnelModeGRE,
			},
		},
		{
			name: "unit0_only_incomplete_gre_9156",
			cmds: join(
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
			),
			wantDevices: map[string]config.TunnelMode{
				"wg0": config.TunnelModeWireGuard,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := compileStrict19007(t, tc.cmds)

			applied := collectAppliedTunnels(cfg)
			if len(applied) != len(tc.wantDevices) {
				t.Fatalf("collectAppliedTunnels returned %d records %+v, want %d", len(applied), applied, len(tc.wantDevices))
			}
			appliedModes := make(map[string]config.TunnelMode, len(applied))
			for _, a := range applied {
				appliedModes[a.Name] = a.Mode
			}

			emitted := config.EmitTunnelEndpointNames(cfg)
			if len(emitted) != len(tc.wantDevices) {
				t.Fatalf("EmitTunnelEndpointNames returned %d endpoints %+v, want %d", len(emitted), emitted, len(tc.wantDevices))
			}
			emittedModes := make(map[string]config.TunnelMode, len(emitted))
			for _, ep := range emitted {
				emittedModes[ep.Tunnel.Name] = ep.Tunnel.Mode
			}

			for dev, wantMode := range tc.wantDevices {
				if got := appliedModes[dev]; got != wantMode {
					t.Errorf("routing device %q mode = %q, want %q", dev, got, wantMode)
				}
				if got := emittedModes[dev]; got != wantMode {
					t.Errorf("dataplane device %q mode = %q, want %q", dev, got, wantMode)
				}
			}
		})
	}
}
