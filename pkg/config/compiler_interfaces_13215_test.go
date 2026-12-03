// #13215 (D3-09): compileInterfaces silently dropped three AST shapes:
//  1. WireGuard peers hoisted by expandResolvingRuns9792 in a flat-set run
//     were discarded because parseTunnelWireguard re-read peers from the
//     unexpanded node.
//  2. Brace-elided prefix-delegating / update-router-advertisement children
//     under dhcpv6-client were lost because only FindChild (never packedBody)
//     was used on those nested containers.
//  3. Braced source { ...; } / destination { ...; } / mode { ...; } on an
//     interface-level tunnel were lost because the reader required Keys[1]
//     instead of nodeVal (which also reads the braced child shape).
package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestCompileInterfacesWireguardRunAndDHCPv6PackedChildren(t *testing.T) {
	t.Run("D3-09a wireguard flat-set run peer after listen-port", func(t *testing.T) {
		cmds := []string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820 peer " + wgKeyB + " allowed-ips 10.0.0.0/24",
			"set interfaces wg0 tunnel wireguard private-key " + wgKeyA,
		}
		oracleCfg, err := compileSet(t, []string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard peer " + wgKeyB + " allowed-ips 10.0.0.0/24",
			"set interfaces wg0 tunnel wireguard private-key " + wgKeyA,
		})
		if err != nil {
			t.Fatalf("oracle CompileConfig: %v", err)
		}
		oracleTun := wgTunnel(t, oracleCfg, "wg0")

		assertPeer := func(t *testing.T, cfg *Config) {
			t.Helper()
			tc := wgTunnel(t, cfg, "wg0")
			if tc.WgListenPort != 51820 {
				t.Errorf("WgListenPort = %d, want 51820", tc.WgListenPort)
			}
			if tc.WgLocalPrivkeyHex.Reveal() != wgKeyA {
				t.Errorf("WgLocalPrivkeyHex = %q, want %q", tc.WgLocalPrivkeyHex.Reveal(), wgKeyA)
			}
			if len(tc.WgPeers) != 1 {
				t.Fatalf("WgPeers = %v, want 1 peer from expanded flat-set run", tc.WgPeers)
			}
			if tc.WgPeers[0].PublicKeyHex != wgKeyB {
				t.Errorf("WgPeers[0].PublicKeyHex = %q, want %q", tc.WgPeers[0].PublicKeyHex, wgKeyB)
			}
			if len(tc.WgPeers[0].AllowedIPs) != 1 || tc.WgPeers[0].AllowedIPs[0] != "10.0.0.0/24" {
				t.Errorf("WgPeers[0].AllowedIPs = %v, want [10.0.0.0/24]", tc.WgPeers[0].AllowedIPs)
			}
			if !reflect.DeepEqual(tc, oracleTun) {
				t.Errorf("compiled tunnel differs from separate-line oracle:\n got: %+v\nwant: %+v", tc, oracleTun)
			}
		}
		cfg, err := compileSet(t, cmds)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		assertPeer(t, cfg)

		// #19193: lenient load (boot from saved config / HA sync) must ALSO
		// compile the authored peer instead of silently loading a peerless tunnel.
		lenientCfg, err := CompileConfigLenient(parseSetCommands(t, cmds...))
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		assertPeer(t, lenientCfg)
		for _, w := range lenientCfg.Warnings {
			if strings.Contains(w, "tunnel has no peer") {
				t.Errorf("lenient warnings unexpectedly claim peerless tunnel: %v", lenientCfg.Warnings)
			}
		}
	})

	t.Run("19193 wireguard flat-set and braced packed peer runs", func(t *testing.T) {
		onePeerStrictCfg := compileTreeStrictKit(t, parseSetCommands(t,
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key "+wgKeyA,
			"set interfaces wg0 tunnel wireguard peer "+wgKeyB+" allowed-ips 10.0.0.0/24",
		))
		onePeerLenientCfg := compileTreeLenientKit(t, parseSetCommands(t,
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key "+wgKeyA,
			"set interfaces wg0 tunnel wireguard peer "+wgKeyB+" allowed-ips 10.0.0.0/24",
		))
		twoPeerStrictCfg := compileTreeStrictKit(t, parseSetCommands(t,
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key "+wgKeyA,
			"set interfaces wg0 tunnel wireguard peer "+wgKeyB+" allowed-ips 10.0.0.0/24",
			"set interfaces wg0 tunnel wireguard peer "+wgKeyC+" allowed-ips 10.0.1.0/24",
		))
		twoPeerLenientCfg := compileTreeLenientKit(t, parseSetCommands(t,
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key "+wgKeyA,
			"set interfaces wg0 tunnel wireguard peer "+wgKeyB+" allowed-ips 10.0.0.0/24",
			"set interfaces wg0 tunnel wireguard peer "+wgKeyC+" allowed-ips 10.0.1.0/24",
		))
		onePeerOracle := wgTunnel(t, onePeerStrictCfg, "wg0")
		twoPeerOracle := wgTunnel(t, twoPeerStrictCfg, "wg0")

		for _, tc := range []struct {
			name         string
			oracle       *TunnelConfig
			strictWarns  []string
			lenientWarns []string
			tree         func(t *testing.T) *ConfigTree
		}{
			{
				name:         "flat-set peer after private-key",
				oracle:       onePeerOracle,
				strictWarns:  onePeerStrictCfg.Warnings,
				lenientWarns: onePeerLenientCfg.Warnings,
				tree: func(t *testing.T) *ConfigTree {
					return parseSetCommands(t,
						"set interfaces wg0 tunnel mode wireguard",
						"set interfaces wg0 tunnel wireguard listen-port 51820",
						"set interfaces wg0 tunnel wireguard private-key "+wgKeyA+" peer "+wgKeyB+" allowed-ips 10.0.0.0/24",
					)
				},
			},
			{
				name:         "flat-set two peers after listen-port",
				oracle:       twoPeerOracle,
				strictWarns:  twoPeerStrictCfg.Warnings,
				lenientWarns: twoPeerLenientCfg.Warnings,
				tree: func(t *testing.T) *ConfigTree {
					return parseSetCommands(t,
						"set interfaces wg0 tunnel mode wireguard",
						"set interfaces wg0 tunnel wireguard listen-port 51820 peer "+wgKeyB+" allowed-ips 10.0.0.0/24 peer "+wgKeyC+" allowed-ips 10.0.1.0/24",
						"set interfaces wg0 tunnel wireguard private-key "+wgKeyA,
					)
				},
			},
			{
				name:         "flat-set listen-port then peer then private-key",
				oracle:       onePeerOracle,
				strictWarns:  onePeerStrictCfg.Warnings,
				lenientWarns: onePeerLenientCfg.Warnings,
				tree: func(t *testing.T) *ConfigTree {
					return parseSetCommands(t,
						"set interfaces wg0 tunnel mode wireguard",
						"set interfaces wg0 tunnel wireguard listen-port 51820 peer "+wgKeyB+" allowed-ips 10.0.0.0/24 private-key "+wgKeyA,
					)
				},
			},
			{
				name:         "braced packed listen-port then peer",
				oracle:       onePeerOracle,
				strictWarns:  onePeerStrictCfg.Warnings,
				lenientWarns: onePeerLenientCfg.Warnings,
				tree: func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces {
						wg0 {
							tunnel {
								mode wireguard;
								wireguard {
									private-key `+wgKeyA+`;
									listen-port 51820 peer `+wgKeyB+` allowed-ips 10.0.0.0/24;
								}
							}
						}
					}`)
				},
			},
			{
				name:         "braced scalar listen-port { 51820; } preserved",
				oracle:       onePeerOracle,
				strictWarns:  onePeerStrictCfg.Warnings,
				lenientWarns: onePeerLenientCfg.Warnings,
				tree: func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces {
						wg0 {
							tunnel {
								mode wireguard;
								wireguard {
									listen-port { 51820; }
									private-key `+wgKeyA+`;
									peer `+wgKeyB+` { allowed-ips 10.0.0.0/24; }
								}
							}
						}
					}`)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for _, lenient := range []bool{false, true} {
					tree := tc.tree(t)
					var (
						cfg       *Config
						err       error
						wantWarns []string
					)
					if lenient {
						cfg, err = CompileConfigLenient(tree)
						wantWarns = tc.lenientWarns
					} else {
						cfg, err = CompileConfig(tree)
						wantWarns = tc.strictWarns
					}
					if err != nil {
						t.Fatalf("lenient=%v compile: %v", lenient, err)
					}
					tun := wgTunnel(t, cfg, "wg0")
					if tun.WgLocalPrivkeyHex.Reveal() != wgKeyA {
						t.Errorf("lenient=%v WgLocalPrivkeyHex = %q, want %q", lenient, tun.WgLocalPrivkeyHex.Reveal(), wgKeyA)
					}
					if !reflect.DeepEqual(tun, tc.oracle) {
						t.Errorf("lenient=%v compiled tunnel differs from separate-line oracle:\n got: %+v\nwant: %+v", lenient, tun, tc.oracle)
					}
					if !reflect.DeepEqual(cfg.Warnings, wantWarns) {
						t.Errorf("lenient=%v warnings differ from separate-line oracle:\n got: %v\nwant: %v", lenient, cfg.Warnings, wantWarns)
					}
				}
			})
		}

		t.Run("negative/listen-port with unknown tail rejected by SchemaValidate", func(t *testing.T) {
			tree := parseSetCommands(t,
				"set interfaces wg0 tunnel mode wireguard",
				"set interfaces wg0 tunnel wireguard listen-port 51820 bogus x",
				"set interfaces wg0 tunnel wireguard private-key "+wgKeyA,
				"set interfaces wg0 tunnel wireguard peer "+wgKeyB+" allowed-ips 10.0.0.0/24",
			)
			if err := SchemaValidate(tree); err == nil {
				t.Fatal("expected SchemaValidate to reject trailing bogus tokens on listen-port")
			}
		})
	})

	t.Run("D3-09b dhcpv6-client brace-elided children", func(t *testing.T) {
		src := `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet6 {
                dhcpv6-client {
                    client-type stateful;
                    client-ia-type ia-pd;
                    prefix-delegating preferred-prefix-length 48;
                    prefix-delegating sub-prefix-length 64;
                    update-router-advertisement interface ge-0/0/1.0;
                }
            }
        }
    }
}`
		cfg := compileHierarchical(t, src)
		iface := cfg.Interfaces.Interfaces["ge-0/0/0"]
		if iface == nil || len(iface.Units) == 0 {
			t.Fatalf("interface/unit not compiled: %+v", cfg.Interfaces.Interfaces)
		}
		dc := iface.Units[0].DHCPv6Client
		if dc == nil {
			t.Fatal("DHCPv6Client not compiled")
		}
		if dc.PrefixDelegatingPrefixLen != 48 {
			t.Errorf("PrefixDelegatingPrefixLen = %d, want 48", dc.PrefixDelegatingPrefixLen)
		}
		if dc.PrefixDelegatingSubPrefLen != 64 {
			t.Errorf("PrefixDelegatingSubPrefLen = %d, want 64", dc.PrefixDelegatingSubPrefLen)
		}
		if dc.UpdateRAInterface != "ge-0/0/1.0" {
			t.Errorf("UpdateRAInterface = %q, want %q", dc.UpdateRAInterface, "ge-0/0/1.0")
		}
		if dc.ClientType != "stateful" {
			t.Errorf("ClientType = %q, want stateful", dc.ClientType)
		}
	})

	t.Run("D3-09c braced source destination mode on interface tunnel", func(t *testing.T) {
		src := `interfaces {
    gr-0/0/0 {
        tunnel {
            source { 10.0.0.1; }
            destination { 10.0.0.2; }
            mode { ip6gre; }
        }
    }
}`
		cfg := compileHierarchical(t, src)
		iface := cfg.Interfaces.Interfaces["gr-0/0/0"]
		if iface == nil || iface.Tunnel == nil {
			t.Fatalf("interface tunnel not compiled: %+v", cfg.Interfaces.Interfaces)
		}
		if iface.Tunnel.Source != "10.0.0.1" {
			t.Errorf("Source = %q, want 10.0.0.1", iface.Tunnel.Source)
		}
		if iface.Tunnel.Destination != "10.0.0.2" {
			t.Errorf("Destination = %q, want 10.0.0.2", iface.Tunnel.Destination)
		}
		if iface.Tunnel.Mode != "ip6gre" {
			t.Errorf("Mode = %q, want ip6gre", iface.Tunnel.Mode)
		}
	})
}
