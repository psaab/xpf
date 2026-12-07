package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestTunnelEndpointSnapshotsWireguardModeOverrides19424 is the RED-on-revert
// end-to-end guard for #19424 across CompileConfig -> EmitTunnelEndpointNames
// -> buildInterfaceSnapshots -> buildTunnelEndpointSnapshots.
//
// It verifies Case A (only unit 3 mode gre/ip6gre), Case B (unit 0 WG + unit 3
// mode gre), Case C (unit 0 mode gre + unit 3 WG), and unit 0-only mode gre:
//   - the WG endpoint ALWAYS binds LinuxName "wg0" with wg0's own Ifindex
//     (never misbound to wg0u3 or wg0u0);
//   - every usable mode-overriding GRE/IP6GRE unit emits its own endpoint on
//     its dedicated uN device ("wg0u3" / "wg0u0") with its own distinct Ifindex;
//   - every emitted endpoint satisfies the #6941/#7785 LinuxName/Ifindex
//     co-sourcing invariant required by Rust tunnel_supervision.rs and fib.rs.
func TestTunnelEndpointSnapshotsWireguardModeOverrides19424(t *testing.T) {
	const (
		priv  = "00bedd4ed26623ab2f765d16af2dcba4f6dbe17c284a66c6494b48b823f4c654"
		peerX = "04d9dab116416940a490d8bab5d0dd921094f0a278dee3db867df8fbd2db6e16"
		peerA = "6e2cc0919a4d6127938b531ab7cd6e69a908a780fd2b73083b31cba690abc177"
	)
	wgBase := []string{
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key " + priv,
		"set interfaces wg0 tunnel wireguard peer " + peerX + " allowed-ips 10.0.0.0/24",
	}
	join := func(extra ...string) []string {
		return append(append([]string{}, wgBase...), extra...)
	}

	type wantSnap struct {
		iface       string
		linuxName   string
		mode        string
		outerFamily string
		src         string
		dst         string
		wgPeers     int
	}

	cases := []struct {
		name string
		cmds []string
		want []wantSnap
	}{
		{
			name: "caseA_only_unit3_gre",
			cmds: join(
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			),
			want: []wantSnap{
				{iface: "wg0", linuxName: "wg0", mode: "wireguard", outerFamily: "inet", wgPeers: 1},
				{iface: "wg0.3", linuxName: "wg0u3", mode: "gre", outerFamily: "inet", src: "10.1.1.1", dst: "10.1.1.2"},
			},
		},
		{
			name: "caseA_only_unit3_ip6gre",
			cmds: join(
				"set interfaces wg0 unit 3 family inet6 address fd00:3::1/64",
				"set interfaces wg0 unit 3 tunnel mode ip6gre",
				"set interfaces wg0 unit 3 tunnel source 2001:db8::1",
				"set interfaces wg0 unit 3 tunnel destination 2001:db8::2",
			),
			want: []wantSnap{
				{iface: "wg0", linuxName: "wg0", mode: "wireguard", outerFamily: "inet", wgPeers: 1},
				{iface: "wg0.3", linuxName: "wg0u3", mode: "ip6gre", outerFamily: "inet6", src: "2001:db8::1", dst: "2001:db8::2"},
			},
		},
		{
			name: "caseB_unit0_wg_and_unit3_gre",
			cmds: join(
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
				"set interfaces wg0 unit 3 tunnel mode gre",
				"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			),
			want: []wantSnap{
				{iface: "wg0.0", linuxName: "wg0", mode: "wireguard", outerFamily: "inet", wgPeers: 1},
				{iface: "wg0.3", linuxName: "wg0u3", mode: "gre", outerFamily: "inet", src: "10.1.1.1", dst: "10.1.1.2"},
			},
		},
		{
			name: "caseC_unit0_gre_and_unit3_wg",
			cmds: join(
				"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
				"set interfaces wg0 unit 0 tunnel mode gre",
				"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
				"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
				"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
				"set interfaces wg0 unit 3 tunnel wireguard peer "+peerA+" allowed-ips 10.200.3.0/24",
			),
			want: []wantSnap{
				{iface: "wg0.0", linuxName: "wg0u0", mode: "gre", outerFamily: "inet", src: "10.1.1.1", dst: "10.1.1.2"},
				{iface: "wg0.3", linuxName: "wg0", mode: "wireguard", outerFamily: "inet", wgPeers: 2},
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
			want: []wantSnap{
				{iface: "wg0", linuxName: "wg0", mode: "wireguard", outerFamily: "inet", wgPeers: 1},
				{iface: "wg0.0", linuxName: "wg0u0", mode: "gre", outerFamily: "inet", src: "10.1.1.1", dst: "10.1.1.2"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := &config.ConfigTree{}
			for _, cmd := range tc.cmds {
				p, err := config.ParseSetCommand(cmd)
				if err != nil {
					t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
				}
				if err := tree.SetPath(p); err != nil {
					t.Fatalf("SetPath(%q): %v", cmd, err)
				}
			}
			cfg, err := config.CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}

			// Assign one realistic ifindex per distinct LinuxName (mirroring
			// the kernel, where rows sharing a Linux netdev share its ifindex
			// while distinct devices wg0 vs wg0u0/wg0u3 get distinct ifindexes).
			ifaces := buildInterfaceSnapshots(cfg)
			ifindexByLinux := make(map[string]int)
			nextIfindex := 100
			for i := range ifaces {
				ln := ifaces[i].LinuxName
				idx, ok := ifindexByLinux[ln]
				if !ok {
					idx = nextIfindex
					nextIfindex++
					ifindexByLinux[ln] = idx
				}
				ifaces[i].Ifindex = idx
			}
			linuxByIfindex := make(map[int]string, len(ifindexByLinux))
			for ln, idx := range ifindexByLinux {
				linuxByIfindex[idx] = ln
			}

			snaps := buildTunnelEndpointSnapshots(cfg, ifaces)
			if len(snaps) != len(tc.want) {
				t.Fatalf("buildTunnelEndpointSnapshots returned %d rows %+v, want %d", len(snaps), snaps, len(tc.want))
			}

			seenIfindexes := make(map[int]string, len(snaps))
			for i, w := range tc.want {
				got := snaps[i]
				if got.Interface != w.iface {
					t.Errorf("snaps[%d].Interface = %q, want %q", i, got.Interface, w.iface)
				}
				if got.LinuxName != w.linuxName {
					t.Errorf("snaps[%d] (%s) LinuxName = %q, want %q", i, got.Interface, got.LinuxName, w.linuxName)
				}
				if got.Mode != w.mode {
					t.Errorf("snaps[%d] (%s) Mode = %q, want %q", i, got.Interface, got.Mode, w.mode)
				}
				if got.OuterFamily != w.outerFamily {
					t.Errorf("snaps[%d] (%s) OuterFamily = %q, want %q", i, got.Interface, got.OuterFamily, w.outerFamily)
				}
				if got.Ifindex != ifindexByLinux[w.linuxName] {
					t.Errorf("snaps[%d] (%s) Ifindex = %d, want %d (%s)", i, got.Interface, got.Ifindex, ifindexByLinux[w.linuxName], w.linuxName)
				}
				// Co-sourcing invariant (#6941/#7785): LinuxName == ifindex_to_name[Ifindex].
				if linuxByIfindex[got.Ifindex] != got.LinuxName {
					t.Errorf("snaps[%d] (%s) broke co-sourcing: LinuxName=%q != ifindex_to_name[%d]=%q",
						i, got.Interface, got.LinuxName, got.Ifindex, linuxByIfindex[got.Ifindex])
				}
				// Rust fib.rs maps tunnel_endpoint_by_ifindex uniquely: endpoints
				// on the same interface must never collide on one ifindex.
				if prev, dup := seenIfindexes[got.Ifindex]; dup {
					t.Errorf("endpoints %q and %q collided on Ifindex %d (%s)", prev, got.Interface, got.Ifindex, got.LinuxName)
				}
				seenIfindexes[got.Ifindex] = got.Interface

				if w.mode == "wireguard" {
					if got.WgListenPort != 51820 || len(got.WgPeers) != w.wgPeers {
						t.Errorf("snaps[%d] (%s) WG listenPort=%d peers=%d, want 51820/%d",
							i, got.Interface, got.WgListenPort, len(got.WgPeers), w.wgPeers)
					}
				} else {
					if got.Source != w.src || got.Destination != w.dst {
						t.Errorf("snaps[%d] (%s) src/dst = %q/%q, want %q/%q",
							i, got.Interface, got.Source, got.Destination, w.src, w.dst)
					}
				}
			}
		})
	}
}

// TestUserspaceWireguardModeOverrideIsolationR1_19424 pins R1 F1, F3, and F4
// in the userspace snapshot builder:
//   - F1: interface-level WG `tunnel routing-instance destination vrfA` stamps
//     RoutingInstance="vrfA" and nonzero RoutingDomain on `wg0` even when all
//     configured units override mode to GRE on wg0u3 / wg0u0 (vrfB).
//   - F3: zoning ONLY wg0.3 (wg0u3) or ONLY wg0.0 (wg0u0) leaves `wg0` base
//     row and WG TunnelEndpointSnapshot UNZONED (Zone=="", EgressZone==""),
//     and dedicated-device tunnel units carry ParentIfindex==0 /
//     ParentLinuxName=="" (independent L3 tunnels, not VLAN children). Case B
//     and Case C keep `vpn` and `gre-zone` cleanly isolated.
//   - F4: disabling mode-overriding `unit 0` (wg0u0) does NOT wipe live
//     addresses off the base `wg0` netdev.
func TestUserspaceWireguardModeOverrideIsolationR1_19424(t *testing.T) {
	const (
		priv  = "00bedd4ed26623ab2f765d16af2dcba4f6dbe17c284a66c6494b48b823f4c654"
		peerX = "04d9dab116416940a490d8bab5d0dd921094f0a278dee3db867df8fbd2db6e16"
	)
	compile := func(t *testing.T, cmds []string) *config.Config {
		t.Helper()
		tree := &config.ConfigTree{}
		for _, cmd := range cmds {
			p, err := config.ParseSetCommand(cmd)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
			}
			if err := tree.SetPath(p); err != nil {
				t.Fatalf("SetPath(%q): %v", cmd, err)
			}
		}
		cfg, err := config.CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		return cfg
	}
	wgBase := []string{
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key " + priv,
		"set interfaces wg0 tunnel wireguard peer " + peerX + " allowed-ips 10.0.0.0/24",
	}
	join := func(extra ...string) []string {
		return append(append([]string{}, wgBase...), extra...)
	}

	// F1: Case A & unit 0-only GRE preserve WG's vrfA RoutingInstance /
	// RoutingDomain on base row `wg0` and TransportTable "vrfA.inet.0".
	for _, unitStr := range []string{"3", "0"} {
		dev := "wg0u" + unitStr
		t.Run("F1_wg_ri_preserved_unit"+unitStr, func(t *testing.T) {
			orig := buildLinkSnapshot
			defer func() { buildLinkSnapshot = orig }()
			buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
				switch linuxName {
				case "wg0":
					return 201, 1420, "", nil
				case dev:
					return 202, 1476, "", nil
				default:
					return 0, 0, "", nil
				}
			}
			cfg := compile(t, join(
				"set routing-instances vrfA instance-type virtual-router",
				"set routing-instances vrfB instance-type virtual-router",
				"set interfaces wg0 tunnel routing-instance destination vrfA",
				"set interfaces wg0 unit "+unitStr+" family inet address 10.66."+unitStr+".1/24",
				"set interfaces wg0 unit "+unitStr+" tunnel mode gre",
				"set interfaces wg0 unit "+unitStr+" tunnel source 10.1.1.1",
				"set interfaces wg0 unit "+unitStr+" tunnel destination 10.1.1.2",
				"set interfaces wg0 unit "+unitStr+" tunnel routing-instance destination vrfB",
			))
			ifaces := buildInterfaceSnapshots(cfg)
			byName := make(map[string]InterfaceSnapshot, len(ifaces))
			for _, row := range ifaces {
				byName[row.Name] = row
			}
			wgRow := byName["wg0"]
			if wgRow.RoutingInstance != "vrfA" || wgRow.RoutingDomain == 0 {
				t.Errorf("wg0 row RoutingInstance=%q RoutingDomain=%d, want vrfA / nonzero", wgRow.RoutingInstance, wgRow.RoutingDomain)
			}
			greRow := byName["wg0."+unitStr]
			if greRow.RoutingInstance != "vrfB" || greRow.RoutingDomain == 0 {
				t.Errorf("wg0.%s row RoutingInstance=%q RoutingDomain=%d, want vrfB / nonzero", unitStr, greRow.RoutingInstance, greRow.RoutingDomain)
			}
			eps := buildTunnelEndpointSnapshots(cfg, ifaces)
			if len(eps) != 2 {
				t.Fatalf("expected 2 endpoints, got %+v", eps)
			}
			if eps[0].Interface != "wg0" || eps[0].TransportTable != "vrfA.inet.0" {
				t.Errorf("WG endpoint = %+v, want Interface=wg0 TransportTable=vrfA.inet.0", eps[0])
			}
			if eps[1].Interface != "wg0."+unitStr || eps[1].TransportTable != "vrfB.inet.0" {
				t.Errorf("GRE endpoint = %+v, want Interface=wg0.%s TransportTable=vrfB.inet.0", eps[1], unitStr)
			}
		})
	}

	// F3: Case A & unit 0-only GRE zoned in gre-zone must NOT bleed Zone or
	// EgressZone onto unzoned `wg0`, and must carry ParentIfindex==0.
	for _, unitStr := range []string{"3", "0"} {
		dev := "wg0u" + unitStr
		t.Run("F3_no_zone_bleed_unit"+unitStr, func(t *testing.T) {
			orig := buildLinkSnapshot
			defer func() { buildLinkSnapshot = orig }()
			buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
				switch linuxName {
				case "wg0":
					return 301, 1420, "", nil
				case dev:
					return 302, 1476, "", nil
				default:
					return 0, 0, "", nil
				}
			}
			cfg := compile(t, join(
				"set interfaces wg0 unit "+unitStr+" family inet address 10.66."+unitStr+".1/24",
				"set interfaces wg0 unit "+unitStr+" tunnel mode gre",
				"set interfaces wg0 unit "+unitStr+" tunnel source 10.1.1.1",
				"set interfaces wg0 unit "+unitStr+" tunnel destination 10.1.1.2",
				"set security zones security-zone gre-zone interfaces wg0."+unitStr,
			))
			ifaces := buildInterfaceSnapshots(cfg)
			byName := make(map[string]InterfaceSnapshot, len(ifaces))
			for _, row := range ifaces {
				byName[row.Name] = row
			}
			wgRow := byName["wg0"]
			if wgRow.Zone != "" || wgRow.EgressZone != "" {
				t.Errorf("wg0 leaked zone from wg0.%s: Zone=%q EgressZone=%q, want both empty", unitStr, wgRow.Zone, wgRow.EgressZone)
			}
			greRow := byName["wg0."+unitStr]
			if greRow.Zone != "gre-zone" || greRow.EgressZone != "gre-zone" {
				t.Errorf("wg0.%s Zone=%q EgressZone=%q, want gre-zone/gre-zone", unitStr, greRow.Zone, greRow.EgressZone)
			}
			if greRow.ParentIfindex != 0 || greRow.ParentLinuxName != "" {
				t.Errorf("dedicated L3 tunnel wg0.%s must have ParentIfindex=0 ParentLinuxName=\"\"; got %d / %q",
					unitStr, greRow.ParentIfindex, greRow.ParentLinuxName)
			}
			eps := buildTunnelEndpointSnapshots(cfg, ifaces)
			if len(eps) != 2 || eps[0].Interface != "wg0" || eps[0].Zone != "" || eps[1].Zone != "gre-zone" {
				t.Errorf("endpoint zones drifted: %+v", eps)
			}
		})
	}

	// F3 Case B & Case C: distinct zones on WG and GRE stay cleanly isolated.
	t.Run("F3_caseB_and_caseC_zone_isolation", func(t *testing.T) {
		orig := buildLinkSnapshot
		defer func() { buildLinkSnapshot = orig }()
		buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
			switch linuxName {
			case "wg0":
				return 401, 1420, "", nil
			case "wg0u3":
				return 402, 1476, "", nil
			case "wg0u0":
				return 403, 1476, "", nil
			default:
				return 0, 0, "", nil
			}
		}
		cfgB := compile(t, join(
			"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
			"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
			"set interfaces wg0 unit 3 tunnel mode gre",
			"set interfaces wg0 unit 3 tunnel source 10.1.1.1",
			"set interfaces wg0 unit 3 tunnel destination 10.1.1.2",
			"set security zones security-zone vpn interfaces wg0.0",
			"set security zones security-zone gre-zone interfaces wg0.3",
		))
		ifacesB := buildInterfaceSnapshots(cfgB)
		epsB := buildTunnelEndpointSnapshots(cfgB, ifacesB)
		if len(epsB) != 2 || epsB[0].Zone != "vpn" || epsB[1].Zone != "gre-zone" {
			t.Errorf("Case B zones = %+v, want [vpn, gre-zone]", epsB)
		}

		cfgC := compile(t, join(
			"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
			"set interfaces wg0 unit 0 tunnel mode gre",
			"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
			"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
			"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
			"set security zones security-zone gre-zone interfaces wg0.0",
			"set security zones security-zone vpn interfaces wg0.3",
		))
		ifacesC := buildInterfaceSnapshots(cfgC)
		epsC := buildTunnelEndpointSnapshots(cfgC, ifacesC)
		if len(epsC) != 2 || epsC[0].Zone != "gre-zone" || epsC[1].Zone != "vpn" {
			t.Errorf("Case C zones = %+v, want [gre-zone, vpn]", epsC)
		}
	})

	// F4: disabling dedicated-device `unit 0` (wg0u0) must NOT wipe live
	// addresses off `wg0`.
	t.Run("F4_unit0_gre_disable_preserves_wg0_live_addresses", func(t *testing.T) {
		orig := buildLinkSnapshot
		defer func() { buildLinkSnapshot = orig }()
		buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
			switch linuxName {
			case "wg0":
				return 501, 1420, "", []InterfaceAddressSnapshot{{Family: "inet", Address: "10.99.0.1/30"}}
			case "wg0u0":
				return 502, 1476, "", []InterfaceAddressSnapshot{{Family: "inet", Address: "10.66.0.1/24"}}
			default:
				return 0, 0, "", nil
			}
		}
		cfg := compile(t, join(
			"set interfaces wg0 unit 0 disable",
			"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
			"set interfaces wg0 unit 0 tunnel mode gre",
			"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
			"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
		))
		ifaces := buildInterfaceSnapshots(cfg)
		byName := make(map[string]InterfaceSnapshot, len(ifaces))
		for _, row := range ifaces {
			byName[row.Name] = row
		}
		wgRow := byName["wg0"]
		if wgRow.AdminDisabled {
			t.Errorf("wg0 AdminDisabled = true, want false when only dedicated wg0u0 unit 0 is disabled")
		}
		if len(wgRow.Addresses) != 1 || wgRow.Addresses[0].Address != "10.99.0.1/30" {
			t.Errorf("wg0 live addresses wiped by unit 0 GRE disable: got %+v, want [10.99.0.1/30]", wgRow.Addresses)
		}
		greRow := byName["wg0.0"]
		if !greRow.AdminDisabled || len(greRow.Addresses) != 0 {
			t.Errorf("disabled wg0.0 should have AdminDisabled=true and empty Addresses; got disabled=%v addrs=%+v",
				greRow.AdminDisabled, greRow.Addresses)
		}
	})
}
