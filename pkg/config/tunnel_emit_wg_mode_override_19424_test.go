package config

import (
	"strings"
	"testing"
)

const (
	wg19424Priv  = "3de6404700006875ca73c26dfc1f4a50fa627601e24664d40310b975b40514c2"
	wg19424PeerX = "5a9303297e0c6babb14de8cfcc2a84491da7f760ec8bd9729494f71d17829980"
	wg19424PeerA = "6e2cc0919a4d6127938b531ab7cd6e69a908a780fd2b73083b31cba690abc177"
	wg19424PeerB = "892f9db59473d45dad1b10a68e562115cc633c972e1664b1660990309792c228"
)

func wg19424Base() []string {
	return []string{
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key " + wg19424Priv,
		"set interfaces wg0 tunnel wireguard peer " + wg19424PeerX + " allowed-ips 10.100.0.0/24",
	}
}

func wg19424Tree(t *testing.T, extra ...string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range append(wg19424Base(), extra...) {
		p, err := ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(p); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	return tree
}

func wg19424CompileStrict(t *testing.T, extra ...string) *Config {
	t.Helper()
	cfg, err := CompileConfig(wg19424Tree(t, extra...))
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	return cfg
}

// TestEmitTunnelEndpointNamesWireguardModeOverrides19424 pins all mixed-mode
// shapes under an interface-level `tunnel mode wireguard` (#19424):
//   - Case A: only mode-overriding GRE/IP6GRE unit (unit 3) -> WG binds bare
//     "wg0" (never misbound to wg0.3/wg0u3) and unit 3 emits on wg0.3 (wg0u3).
//   - Case B: lower WG-sharing unit (unit 0) + mode-overriding unit 3 -> WG
//     binds wg0.0 (wg0) and unit 3 emits on wg0.3 (wg0u3).
//   - Case C: unit 0 overrides to GRE + higher WG-sharing unit 3 -> unit 0
//     gets its own wg0u0 device and emits GRE on wg0.0, while WG binds wg0.3
//     (wg0) with merged WG peers only.
//   - Unit 0 only mode-overriding GRE -> WG binds bare "wg0" (wg0), unit 0
//     emits GRE on wg0.0 (wg0u0), with zero LinuxName collision.
//   - Incomplete GRE override (#9156) -> only WG emits; incomplete unit is
//     suppressed without misbinding WG.
func TestEmitTunnelEndpointNamesWireguardModeOverrides19424(t *testing.T) {
	type wantEp struct {
		name    string
		mode    TunnelMode
		devName string
		src     string
		dst     string
		key     uint32
		wgPeers int
	}

	cases := []struct {
		name        string
		extra       []string
		wantNameMap map[string]string
		want        []wantEp
	}{
		{
			name: "caseA_only_unit3_gre",
			extra: []string{
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
				"set interfaces wg0 unit 3 tunnel key 42",
			},
			wantNameMap: map[string]string{
				"wg0.3": "wg0u3",
			},
			want: []wantEp{
				{name: "wg0", mode: TunnelModeWireGuard, devName: "wg0", wgPeers: 1},
				{name: "wg0.3", mode: TunnelModeGRE, devName: "wg0u3", src: "10.1.1.1", dst: "10.1.1.2", key: 42},
			},
		},
		{
			name: "caseA_only_unit3_ip6gre",
			extra: []string{
				"set interfaces wg0 unit 3 family inet6 address fd00:3::1/64",
				"set interfaces wg0 unit 3 tunnel mode ip6gre",
				"set interfaces wg0 unit 3 tunnel source 2001:db8::1",
				"set interfaces wg0 unit 3 tunnel destination 2001:db8::2",
			},
			wantNameMap: map[string]string{
				"wg0.3": "wg0u3",
			},
			want: []wantEp{
				{name: "wg0", mode: TunnelModeWireGuard, devName: "wg0", wgPeers: 1},
				{name: "wg0.3", mode: TunnelModeIP6GRE, devName: "wg0u3", src: "2001:db8::1", dst: "2001:db8::2"},
			},
		},
		{
			name: "caseA_only_unit3_incomplete_gre_suppressed_9156",
			extra: []string{
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
			},
			wantNameMap: map[string]string{
				"wg0.3": "wg0u3",
			},
			want: []wantEp{
				{name: "wg0", mode: TunnelModeWireGuard, devName: "wg0", wgPeers: 1},
			},
		},
		{
			name: "caseB_unit0_wg_and_unit3_gre",
			extra: []string{
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			},
			wantNameMap: map[string]string{
				"wg0.0": "wg0",
				"wg0.3": "wg0u3",
			},
			want: []wantEp{
				{name: "wg0.0", mode: TunnelModeWireGuard, devName: "wg0", wgPeers: 1},
				{name: "wg0.3", mode: TunnelModeGRE, devName: "wg0u3", src: "10.1.1.1", dst: "10.1.1.2"},
			},
		},
		{
			name: "caseC_unit0_gre_and_unit3_wg_with_peer",
			extra: []string{
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
				"set interfaces wg0 unit 3 tunnel wireguard peer " + wg19424PeerA + " allowed-ips 10.200.1.0/24",
			},
			wantNameMap: map[string]string{
				"wg0.0": "wg0u0",
				"wg0.3": "wg0",
			},
			want: []wantEp{
				{name: "wg0.0", mode: TunnelModeGRE, devName: "wg0u0", src: "10.1.1.1", dst: "10.1.1.2"},
				{name: "wg0.3", mode: TunnelModeWireGuard, devName: "wg0", wgPeers: 2},
			},
		},
		{
			name: "unit0_only_gre_gets_wg0u0_and_wg_binds_bare_wg0",
			extra: []string{
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
			},
			wantNameMap: map[string]string{
				"wg0.0": "wg0u0",
			},
			want: []wantEp{
				{name: "wg0", mode: TunnelModeWireGuard, devName: "wg0", wgPeers: 1},
				{name: "wg0.0", mode: TunnelModeGRE, devName: "wg0u0", src: "10.1.1.1", dst: "10.1.1.2"},
			},
		},
		{
			name: "multiple_mode_overrides_plus_multiple_wg_units",
			extra: []string{
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
				"set interfaces wg0 unit 2 family inet address 10.66.2.1/24",
				"set interfaces wg0 unit 3 tunnel mode ip6gre",
				"set interfaces wg0 unit 3 tunnel source 2001:db8::1",
				"set interfaces wg0 unit 3 tunnel destination 2001:db8::2",
				"set interfaces wg0 unit 5 tunnel wireguard peer " + wg19424PeerA + " allowed-ips 10.200.5.0/24",
			},
			wantNameMap: map[string]string{
				"wg0.0": "wg0u0",
				"wg0.2": "wg0",
				"wg0.3": "wg0u3",
				"wg0.5": "wg0",
			},
			want: []wantEp{
				{name: "wg0.0", mode: TunnelModeGRE, devName: "wg0u0", src: "10.1.1.1", dst: "10.1.1.2"},
				{name: "wg0.2", mode: TunnelModeWireGuard, devName: "wg0", wgPeers: 2},
				{name: "wg0.3", mode: TunnelModeIP6GRE, devName: "wg0u3", src: "2001:db8::1", dst: "2001:db8::2"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := wg19424CompileStrict(t, tc.extra...)

			nameMap := cfg.TunnelNameMap()
			for ref, wantDev := range tc.wantNameMap {
				if got := nameMap[ref]; got != wantDev {
					t.Errorf("TunnelNameMap[%q] = %q, want %q", ref, got, wantDev)
				}
			}

			eps := EmitTunnelEndpointNames(cfg)
			if len(eps) != len(tc.want) {
				t.Fatalf("EmitTunnelEndpointNames returned %d endpoints %+v, want %d", len(eps), eps, len(tc.want))
			}
			for i, w := range tc.want {
				got := eps[i]
				if got.Name != w.name {
					t.Errorf("eps[%d].Name = %q, want %q", i, got.Name, w.name)
				}
				if got.Tunnel == nil {
					t.Fatalf("eps[%d].Tunnel is nil", i)
				}
				if got.Tunnel.Mode != w.mode {
					t.Errorf("eps[%d] (%s) Mode = %q, want %q", i, got.Name, got.Tunnel.Mode, w.mode)
				}
				if got.Tunnel.Name != w.devName {
					t.Errorf("eps[%d] (%s) Tunnel.Name = %q, want %q", i, got.Name, got.Tunnel.Name, w.devName)
				}
				if w.src != "" && got.Tunnel.Source != w.src {
					t.Errorf("eps[%d] (%s) Source = %q, want %q", i, got.Name, got.Tunnel.Source, w.src)
				}
				if w.dst != "" && got.Tunnel.Destination != w.dst {
					t.Errorf("eps[%d] (%s) Destination = %q, want %q", i, got.Name, got.Tunnel.Destination, w.dst)
				}
				if w.key != 0 && got.Tunnel.Key != w.key {
					t.Errorf("eps[%d] (%s) Key = %d, want %d", i, got.Name, got.Tunnel.Key, w.key)
				}
				if w.mode == TunnelModeWireGuard && len(got.Tunnel.WgPeers) != w.wgPeers {
					t.Errorf("eps[%d] (%s) WgPeers = %d, want %d", i, got.Name, len(got.Tunnel.WgPeers), w.wgPeers)
				}
			}
		})
	}
}

// TestMergeWireguardUnitPeersIgnoresModeOverridingUnits19424 pins that neither
// mergeWireguardUnitPeers nor validateMergedWireguardUnitPeers reads peers or
// routing-instance scopes from a non-WG mode-overriding unit — including when
// another WG-sharing unit declares the SAME peer pubkey (pinning loop 1 of
// validateMergedWireguardUnitPeers) and when a hand-built non-WG unit shares
// the interface's Linux device name.
func TestMergeWireguardUnitPeersIgnoresModeOverridingUnits19424(t *testing.T) {
	cfg := wg19424CompileStrict(t,
		"set routing-instances vrfGRE instance-type virtual-router",
		"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
		// WG-sharing unit 1 declares wg19424PeerB; unit 3 (mode gre) ALSO
		// carries stray wg19424PeerB. Reverting the Mode guard in loop 1 of
		// validateMergedWireguardUnitPeers rejects this as a duplicate pubkey.
		"set interfaces wg0 unit 1 tunnel wireguard peer "+wg19424PeerB+" allowed-ips 10.200.1.0/24",
		"set interfaces wg0 unit 3 tunnel mode gre",
		"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
		"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
		"set interfaces wg0 unit 3 tunnel routing-instance destination vrfGRE",
		// Stray wireguard peers authored on a mode-overriding GRE unit must
		// NOT leak into the WireGuard endpoint or trigger a merged-WG conflict:
		// wg19424PeerB pins validateMergedWireguardUnitPeers loop 1 (dup pubkey
		// with WG unit 1), while wg19424PeerA pins loop 2 independently (allowed-IP
		// collision with iface wg19424PeerX without being skipped by mergedPubkeys).
		"set interfaces wg0 unit 3 tunnel wireguard peer "+wg19424PeerB+" allowed-ips 10.100.0.0/24",
		"set interfaces wg0 unit 3 tunnel wireguard peer "+wg19424PeerA+" allowed-ips 10.100.0.0/24",
	)

	eps := EmitTunnelEndpointNames(cfg)
	if len(eps) != 2 {
		t.Fatalf("expected 2 endpoints, got %+v", eps)
	}
	wgEp := eps[0]
	if wgEp.Name != "wg0.0" || wgEp.Tunnel.Mode != TunnelModeWireGuard {
		t.Fatalf("eps[0] = %+v, want wg0.0 wireguard", wgEp)
	}
	if len(wgEp.Tunnel.WgPeers) != 2 {
		t.Fatalf("expected 2 WG peers [PeerX, PeerB from unit 1], got %+v", wgEp.Tunnel.WgPeers)
	}
	for _, p := range wgEp.Tunnel.WgPeers {
		if p.PublicKeyHex == wg19424PeerB && (len(p.AllowedIPs) != 1 || p.AllowedIPs[0] != "10.200.1.0/24") {
			t.Fatalf("GRE unit's stray peer overrode WG unit 1 peer: %+v", p)
		}
	}
	if wgEp.Tunnel.RoutingInstance != "" {
		t.Fatalf("GRE unit's routing-instance leaked into WG endpoint: %q", wgEp.Tunnel.RoutingInstance)
	}
	// Direct call belt-and-braces: pass unit 1 (so contributes==true and loop 2
	// executes) alongside GRE unit 3 — loop 2 must skip unit 3's stray PeerA.
	iface := cfg.Interfaces.Interfaces["wg0"]
	merged := mergeWireguardUnitPeers(iface, []int{0, 1, 3})
	if len(merged.WgPeers) != 2 {
		t.Fatalf("direct mergeWireguardUnitPeers leaked GRE unit peer: got %d peers %+v, want 2 [PeerX, PeerB]",
			len(merged.WgPeers), merged.WgPeers)
	}
	for _, p := range merged.WgPeers {
		if p.PublicKeyHex == wg19424PeerA {
			t.Fatalf("direct mergeWireguardUnitPeers loop 2 leaked GRE unit 3 stray PeerA: %+v", merged.WgPeers)
		}
	}

	// Defensive guards on hand-built same-Name non-WG unit (tunnelemit.go:145-147, :253):
	// (a) EmitTunnelEndpointNames skips a usable non-WG unit sharing iface.Tunnel.Name;
	// (b) mergeWireguardUnitPeers returns iface.Tunnel unchanged (pointer identity)
	// and ignores RoutingInstance on a same-Name non-WG unit.
	ifaceTunnel := &TunnelConfig{
		Name:              "wg0",
		Mode:              TunnelModeWireGuard,
		WgListenPort:      51820,
		WgLocalPrivkeyHex: NewSecret(wg19424Priv),
		WgPeers: []WgPeerConfig{{
			PublicKeyHex: wg19424PeerX,
			AllowedIPs:   []string{"10.100.0.0/24"},
		}},
	}
	handIface := &InterfaceConfig{
		Name:   "wg0",
		Tunnel: ifaceTunnel,
		Units: map[int]*InterfaceUnit{
			0: {
				Number: 0,
				Tunnel: &TunnelConfig{
					Name:            "wg0",
					Mode:            TunnelModeGRE,
					Source:          "10.1.1.1",
					Destination:     "10.1.1.2",
					RoutingInstance: "vrfGRE",
					WgPeers: []WgPeerConfig{{
						PublicKeyHex: wg19424PeerA,
						AllowedIPs:   []string{"10.200.9.0/24"},
					}},
				},
			},
		},
	}
	handCfg := &Config{Interfaces: InterfacesConfig{Interfaces: map[string]*InterfaceConfig{"wg0": handIface}}}
	handEps := EmitTunnelEndpointNames(handCfg)
	if len(handEps) != 1 || handEps[0].Name != "wg0" || handEps[0].Tunnel != ifaceTunnel {
		t.Fatalf("hand-built same-Name GRE unit must be skipped and leave WG endpoint intact: %+v", handEps)
	}
	if got := mergeWireguardUnitPeers(handIface, []int{0}); got != ifaceTunnel {
		t.Fatalf("mergeWireguardUnitPeers must return iface.Tunnel unchanged when only non-WG unit is present; got %+v", got)
	}
	if claims := routingInstanceTunnelDeviceClaims(handCfg); len(claims) != 0 {
		t.Fatalf("routingInstanceTunnelDeviceClaims must skip hand-built same-Name non-WG unit; got %+v", claims)
	}
}

// TestUnit0ModeOverrideIpipStrictReject19424 verifies unit 0 overriding to
// complete mode ipip under interface-level WG is emitted on wg0.0 (wg0u0) and
// rejected by the #4785 strict gate, while lenient compile emits both wg0 and
// wg0.0 without LinuxName collision.
func TestUnit0ModeOverrideIpipStrictReject19424(t *testing.T) {
	tree := wg19424Tree(t,
		"set interfaces wg0 unit 0 tunnel mode ipip",
		"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
		"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
	)
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), `tunnel endpoint "wg0.0" has mode ipip`) {
		t.Fatalf("strict compile must reject complete ipip unit 0 under WG; got err=%v", err)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	if got := cfg.TunnelNameMap()["wg0.0"]; got != "wg0u0" {
		t.Fatalf("TunnelNameMap[wg0.0] = %q, want wg0u0", got)
	}
	eps := EmitTunnelEndpointNames(cfg)
	if len(eps) != 2 || eps[0].Name != "wg0" || eps[0].Tunnel.Mode != TunnelModeWireGuard ||
		eps[1].Name != "wg0.0" || eps[1].Tunnel.Mode != TunnelModeIPIP {
		t.Fatalf("expected [wg0 (wg), wg0.0 (ipip)], got %+v", eps)
	}
}

// TestCollectTunnelEndpointNamesASTMatchesEmitMixedWG19424 pins View 1 of the
// StableTunnelEndpointID collision gate to EmitTunnelEndpointNames for Case A,
// Case B, Case C, and unit 0 mode overrides under interface-level WireGuard.
func TestCollectTunnelEndpointNamesASTMatchesEmitMixedWG19424(t *testing.T) {
	cases := []struct {
		name  string
		extra []string
		want  []string
	}{
		{
			name: "caseA_only_unit3_gre",
			extra: []string{
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			},
			want: []string{"wg0", "wg0.3"},
		},
		{
			name: "caseB_unit0_wg_unit3_gre",
			extra: []string{
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			},
			want: []string{"wg0.0", "wg0.3"},
		},
		{
			name: "caseC_unit0_gre_unit3_wg",
			extra: []string{
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
			},
			want: []string{"wg0.0", "wg0.3"},
		},
		{
			name: "unit0_only_gre",
			extra: []string{
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
			},
			want: []string{"wg0", "wg0.0"},
		},
		{
			// Pins `|| astTunnelModeWireguardMerged14450(tNodes)` in tunnelid.go:
			// unit 2 explicitly states `mode wireguard`, so it is WG-sharing
			// (merged into wg0.0) and must NOT emit a separate endpoint.
			name: "explicit_wg_unit2_not_emitted_separately",
			extra: []string{
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 2 tunnel mode wireguard",
				"set interfaces wg0 unit 2 tunnel wireguard peer " + wg19424PeerA + " allowed-ips 10.200.2.0/24",
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			},
			want: []string{"wg0.0", "wg0.3"},
		},
		{
			// Pins `|| astTunnelModeWireguardMerged14450(tNodes)` when lowest
			// unit 0 overrides to gre and unit 3 explicitly states mode wireguard:
			// unit 3 owns the WG slot (so bare wg0 is NOT emitted).
			name: "unit0_gre_plus_explicit_wg_unit3",
			extra: []string{
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
				"set interfaces wg0 unit 3 tunnel mode wireguard",
				"set interfaces wg0 unit 3 tunnel wireguard peer " + wg19424PeerA + " allowed-ips 10.200.3.0/24",
			},
			want: []string{"wg0.0", "wg0.3"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := wg19424Tree(t, tc.extra...)
			gotAST := make(map[string]struct{})
			for _, ifacesNode := range tree.FindChildren("interfaces") {
				collectTunnelEndpointNamesAST(ifacesNode, gotAST)
			}
			if len(gotAST) != len(tc.want) {
				t.Fatalf("collectTunnelEndpointNamesAST = %v, want %v", gotAST, tc.want)
			}
			for _, w := range tc.want {
				if _, ok := gotAST[w]; !ok {
					t.Errorf("collectTunnelEndpointNamesAST missing %q; got %v", w, gotAST)
				}
			}
		})
	}
}

// TestWireguardUnitDeviceFlatRunAndLastWinsMode19424 pins the flat-run and
// last-wins mode scan in unitSharesInterfaceWireguardDevice: a mode override
// tucked behind an untyped head leaf (`routing-instance`) must still assign
// wg0uN (including wg0u0), and a second `mode` leaf must win last-wins.
func TestWireguardUnitDeviceFlatRunAndLastWinsMode19424(t *testing.T) {
	cfg := wg19424CompileStrict(t,
		"set routing-instances vrfGRE instance-type virtual-router",
		"set interfaces wg0 unit 0 tunnel routing-instance destination vrfGRE mode gre source 10.1.1.1 destination 10.1.1.2",
		"set interfaces wg0 unit 3 tunnel routing-instance destination vrfGRE mode gre source 10.1.1.3 destination 10.1.1.4",
	)
	nameMap := cfg.TunnelNameMap()
	if nameMap["wg0.0"] != "wg0u0" || nameMap["wg0.3"] != "wg0u3" {
		t.Fatalf("flat-run mode override lost dedicated uN device: got wg0.0=%q wg0.3=%q, want wg0u0 and wg0u3",
			nameMap["wg0.0"], nameMap["wg0.3"])
	}

	// Last-wins across repeated tunnel blocks: `mode gre` then `mode wireguard`
	// returns to sharing wg0; `mode wireguard` then `mode gre` keeps wg0u3.
	hierBackToWG := `interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + wg19424Priv + `;
                peer ` + wg19424PeerX + ` { allowed-ips 10.100.0.0/24; }
            }
        }
        unit 3 {
            tunnel { mode gre; }
            tunnel { mode wireguard; }
        }
    }
}`
	treeBack, errs := NewParser(hierBackToWG).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse hierBackToWG: %v", errs)
	}
	cfgBack, err := CompileConfig(treeBack)
	if err != nil {
		t.Fatalf("CompileConfig(hierBackToWG): %v", err)
	}
	if got := cfgBack.TunnelNameMap()["wg0.3"]; got != "wg0" {
		t.Errorf("last-wins mode wireguard should share wg0; got %q", got)
	}

	hierToGRE := `interfaces {
    wg0 {
        tunnel {
            mode wireguard;
            wireguard {
                listen-port 51820;
                private-key ` + wg19424Priv + `;
                peer ` + wg19424PeerX + ` { allowed-ips 10.100.0.0/24; }
            }
        }
        unit 3 {
            tunnel { mode wireguard; }
            tunnel { mode gre; source 10.1.1.1; destination 10.1.1.2; }
        }
    }
}`
	treeGRE, errs := NewParser(hierToGRE).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse hierToGRE: %v", errs)
	}
	cfgGRE, err := CompileConfig(treeGRE)
	if err != nil {
		t.Fatalf("CompileConfig(hierToGRE): %v", err)
	}
	if got := cfgGRE.TunnelNameMap()["wg0.3"]; got != "wg0u3" {
		t.Errorf("last-wins mode gre should get wg0u3; got %q", got)
	}
}

// TestWireguardInterfaceRIClaimsPreservedOnModeOverride19424 pins R1 F1:
// under Case A (only unit 3 mode gre) and unit 0-only mode gre, the
// interface-level WG `tunnel routing-instance` claim on `wg0` must NOT be
// dropped by routingInstanceTunnelDeviceClaims, so:
//   - routingInstanceTunnelDeviceClaims emits BOTH wg0->vrfA and wg0uN->vrfB;
//   - RoutingInstanceMemberDeviceConflicts detects dual-VRF `vrfB interface wg0`;
//   - validateTunnelRoutingInstanceTargetsStrict12520 rejects reserved `mgmt`
//     on wg0 even when the mode-overriding unit uses a valid VRF.
func TestWireguardInterfaceRIClaimsPreservedOnModeOverride19424(t *testing.T) {
	for _, unitStr := range []string{"3", "0"} {
		devName := "wg0u" + unitStr
		t.Run("unit"+unitStr+"_only_gre", func(t *testing.T) {
			cfg := wg19424CompileStrict(t,
				"set routing-instances vrfA instance-type virtual-router",
				"set routing-instances vrfB instance-type virtual-router",
				"set interfaces wg0 tunnel routing-instance destination vrfA",
				"set interfaces wg0 unit "+unitStr+" tunnel mode gre",
				"set interfaces wg0 unit "+unitStr+" tunnel source 10.1.1.1",
				"set interfaces wg0 unit "+unitStr+" tunnel destination 10.1.1.2",
				"set interfaces wg0 unit "+unitStr+" tunnel routing-instance destination vrfB",
			)
			claims := routingInstanceTunnelDeviceClaims(cfg)
			gotByDev := make(map[string]string, len(claims))
			for _, c := range claims {
				gotByDev[c.LinuxName] = c.Instance
			}
			if gotByDev["wg0"] != "vrfA" || gotByDev[devName] != "vrfB" {
				t.Fatalf("routingInstanceTunnelDeviceClaims = %+v, want wg0->vrfA and %s->vrfB", claims, devName)
			}

			// Dual-VRF conflict: `routing-instances vrfB interface wg0` must
			// collide with `wg0 tunnel routing-instance destination vrfA`.
			conflictTree := wg19424Tree(t,
				"set routing-instances vrfA instance-type virtual-router",
				"set routing-instances vrfB instance-type virtual-router",
				"set routing-instances vrfB interface wg0",
				"set interfaces wg0 tunnel routing-instance destination vrfA",
				"set interfaces wg0 unit "+unitStr+" tunnel mode gre",
				"set interfaces wg0 unit "+unitStr+" tunnel source 10.1.1.1",
				"set interfaces wg0 unit "+unitStr+" tunnel destination 10.1.1.2",
				"set interfaces wg0 unit "+unitStr+" tunnel routing-instance destination vrfB",
			)
			if _, err := CompileConfig(conflictTree); err == nil {
				t.Fatalf("strict compile must reject dual-VRF claim on wg0 (vrfA tunnel RI vs vrfB interface list)")
			}
			// Also verify RoutingInstanceMemberDeviceConflicts directly on the
			// pre-quarantine config model.
			cfg.RoutingInstances[1].Interfaces = append(cfg.RoutingInstances[1].Interfaces, "wg0")
			conflicts := RoutingInstanceMemberDeviceConflicts(cfg, cfg.TunnelNameMap())
			foundWG0 := false
			for _, c := range conflicts {
				if c.LinuxName == "wg0" {
					foundWG0 = true
				}
			}
			if !foundWG0 {
				t.Fatalf("RoutingInstanceMemberDeviceConflicts missed dual-VRF conflict on wg0: %+v", conflicts)
			}

			// Reserved target `mgmt` on wg0 must still be caught by #12520 even
			// when the only unit overrides to GRE with valid vrfB. Call
			// validateTunnelRoutingInstanceTargetsStrict12520 directly so #9909
			// (which runs earlier in CompileConfig) cannot mask a F1 regression.
			reservedCfg := wg19424CompileStrict(t,
				"set routing-instances vrfA instance-type virtual-router",
				"set routing-instances vrfB instance-type virtual-router",
				"set interfaces wg0 tunnel routing-instance destination vrfA",
				"set interfaces wg0 unit "+unitStr+" tunnel mode gre",
				"set interfaces wg0 unit "+unitStr+" tunnel source 10.1.1.1",
				"set interfaces wg0 unit "+unitStr+" tunnel destination 10.1.1.2",
				"set interfaces wg0 unit "+unitStr+" tunnel routing-instance destination vrfB",
			)
			reservedCfg.Interfaces.Interfaces["wg0"].Tunnel.RoutingInstance = "mgmt"
			if err := validateTunnelRoutingInstanceTargetsStrict12520(reservedCfg); err == nil || !strings.Contains(err.Error(), "#12520") {
				t.Fatalf("validateTunnelRoutingInstanceTargetsStrict12520 must reject reserved mgmt RI on wg0; got err=%v", err)
			}
		})
	}
}

// TestDedicatedTunnelUnitDoesNotBleedZoneOntoBaseWG19424 pins R1 F3 on the
// config layer (InterfaceZoneMap + junosHostZoneExemptNetdevs): zoning ONLY
// wg0.3 (wg0u3) or ONLY wg0.0 (wg0u0) must NOT bleed that zone or its
// host-inbound exemptions onto the unzoned base `wg0` WireGuard interface,
// while normal WG-sharing units and VLAN subinterfaces retain fan-up.
func TestDedicatedTunnelUnitDoesNotBleedZoneOntoBaseWG19424(t *testing.T) {
	for _, unitStr := range []string{"3", "0"} {
		t.Run("unit"+unitStr+"_only_gre_zoned", func(t *testing.T) {
			cfg := wg19424CompileStrict(t,
				"set interfaces wg0 unit "+unitStr+" family inet address 10.66."+unitStr+".1/24",
				"set interfaces wg0 unit "+unitStr+" tunnel mode gre",
				"set interfaces wg0 unit "+unitStr+" tunnel source 10.1.1.1",
				"set interfaces wg0 unit "+unitStr+" tunnel destination 10.1.1.2",
				"set security zones security-zone gre-zone host-inbound-traffic system-services ike",
				"set security zones security-zone gre-zone interfaces wg0."+unitStr,
			)
			zm := InterfaceZoneMap(cfg)
			if got := zm["wg0"]; got != "" {
				t.Errorf("InterfaceZoneMap[wg0] = %q, want empty — dedicated tunnel wg0.%s must not bleed zone onto unzoned wg0", got, unitStr)
			}
			if got := zm["wg0."+unitStr]; got != "gre-zone" {
				t.Errorf("InterfaceZoneMap[wg0.%s] = %q, want gre-zone", unitStr, got)
			}
			// junosHostZoneExemptNetdevs must not attribute wg0.0/wg0.3's IKE
			// exemption onto wg0.
			dev := "wg0u" + unitStr
			ike, _, _, _ := junosHostZoneExemptNetdevs(cfg, "gre-zone", cfg.Security.Zones["gre-zone"], []string{"wg0", dev}, nil)
			for _, nd := range ike {
				if nd == "wg0" {
					t.Errorf("junosHostZoneExemptNetdevs bled gre-zone IKE exemption from wg0.%s onto wg0: %v", unitStr, ike)
				}
			}
		})
	}

	// When BOTH wg0 and dedicated-device wg0.0 (wg0u0) are explicitly in the
	// same zone, junosHostZoneExemptNetdevs must still evaluate wg0's own row
	// (pins `|| unit0DedicatedTunnel` in junos_host_deny.go).
	t.Run("both_wg0_and_unit0_gre_explicitly_in_same_zone", func(t *testing.T) {
		cfg := wg19424CompileStrict(t,
			"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
			"set interfaces wg0 unit 0 tunnel mode gre",
			"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
			"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
			"set security zones security-zone gre-zone host-inbound-traffic system-services ike",
			"set security zones security-zone gre-zone interfaces wg0",
			"set security zones security-zone gre-zone interfaces wg0.0",
		)
		ike, _, _, _ := junosHostZoneExemptNetdevs(cfg, "gre-zone", cfg.Security.Zones["gre-zone"], []string{"wg0", "wg0u0"}, nil)
		foundWG0 := false
		for _, nd := range ike {
			if nd == "wg0" {
				foundWG0 = true
			}
		}
		if !foundWG0 {
			t.Errorf("junosHostZoneExemptNetdevs dropped wg0's own IKE exemption when wg0 and wg0.0 (wg0u0) share gre-zone: got %v", ike)
		}
	})

	// Positive controls: WG-sharing unit 0 and VLAN unit 10 still fan up.
	ctrl := wg19424CompileStrict(t,
		"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
		"set security zones security-zone vpn interfaces wg0.0",
		"set interfaces ge-0/0/0 vlan-tagging",
		"set interfaces ge-0/0/0 unit 10 vlan-id 10",
		"set interfaces ge-0/0/0 unit 10 family inet address 10.10.10.1/24",
		"set security zones security-zone lan interfaces ge-0/0/0.10",
	)
	zm := InterfaceZoneMap(ctrl)
	if zm["wg0"] != "vpn" {
		t.Errorf("shared-device WG unit 0 must still fan up to wg0; got %q", zm["wg0"])
	}
	if zm["ge-0/0/0"] != "lan" {
		t.Errorf("VLAN unit 10 must still fan up to ge-0/0/0; got %q", zm["ge-0/0/0"])
	}
}
