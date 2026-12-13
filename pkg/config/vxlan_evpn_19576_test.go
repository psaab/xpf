package config

import (
	"strings"
	"testing"
)

func TestVXLANAndEVPNConfigCompileBothSpellings19576(t *testing.T) {
	setCmds := []string{
		"set routing-options autonomous-system 65001",
		"set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
		"set interfaces ge-0/0/1 unit 0 family bridge interface-mode access",
		"set interfaces ge-0/0/1 unit 0 family bridge vlan-id 100",
		"set routing-instances underlay instance-type virtual-router",
		"set bridge-domains bd100 vlan-id 100",
		"set bridge-domains bd100 vxlan vni 10100",
		"set bridge-domains bd100 vxlan ingress-node-replication",
		"set bridge-domains bd100 vxlan static-remote-vtep 10.255.0.2",
		"set bridge-domains bd100 vxlan static-remote-vtep 10.255.0.3",
		"set bridge-domains bd100 vxlan source-interface lo0.0",
		"set bridge-domains bd100 vxlan source-address 10.255.0.1",
		"set bridge-domains bd100 vxlan underlay-routing-instance underlay",
		"set bridge-domains bd100 vxlan dst-port 4790",
		"set protocols evpn encapsulation vxlan",
		"set protocols evpn extended-vni-list 10100",
		"set protocols evpn default-gateway do-not-advertise",
		"set protocols evpn multicast-mode ingress-replication",
		"set protocols bgp group evpn-peers type internal",
		"set protocols bgp group evpn-peers local-address 10.255.0.1",
		"set protocols bgp group evpn-peers family evpn signaling",
		"set protocols bgp group evpn-peers neighbor 10.255.0.2",
	}

	hierText := `
routing-options {
    autonomous-system 65001;
}
interfaces {
    lo0 {
        unit 0 {
            family inet {
                address 10.255.0.1/32;
            }
        }
    }
    ge-0/0/1 {
        unit 0 {
            family bridge {
                interface-mode access;
                vlan-id 100;
            }
        }
    }
}
routing-instances {
    underlay {
        instance-type virtual-router;
    }
}
bridge-domains {
    bd100 {
        vlan-id 100;
        vxlan {
            vni 10100;
            ingress-node-replication;
            static-remote-vtep [ 10.255.0.2 10.255.0.3 ];
            source-interface lo0.0;
            source-address 10.255.0.1;
            underlay-routing-instance underlay;
            dst-port 4790;
        }
    }
}
protocols {
    evpn {
        encapsulation vxlan;
        extended-vni-list 10100;
        default-gateway do-not-advertise;
        multicast-mode ingress-replication;
    }
    bgp {
        group evpn-peers {
            type internal;
            local-address 10.255.0.1;
            family evpn {
                signaling;
            }
            neighbor 10.255.0.2;
        }
    }
}
`
	for _, tc := range []struct {
		name string
		tree *ConfigTree
	}{
		{"flat-set", parseSetCommands(t, setCmds...)},
		{"hier", parseHierText(t, hierText)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfig(tc.tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			if len(cfg.BridgeDomains) != 1 || cfg.BridgeDomains[0].VXLAN == nil {
				t.Fatalf("expected 1 bridge domain with VXLAN, got %+v", cfg.BridgeDomains)
			}
			vx := cfg.BridgeDomains[0].VXLAN
			if vx.VNI != 10100 || !vx.IngressNodeReplication || !vx.EVPN {
				t.Fatalf("unexpected VXLAN config: %+v", vx)
			}
			if vx.SourceInterface != "lo0.0" || vx.SourceAddress != "10.255.0.1" || vx.UnderlayRoutingInstance != "underlay" || vx.EffectiveDstPort() != 4790 {
				t.Fatalf("unexpected VXLAN transport fields: %+v", vx)
			}
			if len(vx.StaticRemoteVTEPs) != 2 || vx.StaticRemoteVTEPs[0] != "10.255.0.2" || vx.StaticRemoteVTEPs[1] != "10.255.0.3" {
				t.Fatalf("unexpected static remote VTEPs: %v", vx.StaticRemoteVTEPs)
			}
			ev := cfg.Protocols.EVPN
			if ev == nil || ev.Encapsulation != "vxlan" || ev.DefaultGateway != "do-not-advertise" || ev.MulticastMode != "ingress-replication" {
				t.Fatalf("unexpected protocols evpn: %+v", ev)
			}
			if len(ev.ExtendedVNIList) != 1 || ev.ExtendedVNIList[0] != 10100 {
				t.Fatalf("unexpected extended-vni-list: %v", ev.ExtendedVNIList)
			}
			if cfg.Protocols.BGP == nil || len(cfg.Protocols.BGP.Neighbors) != 1 || !cfg.Protocols.BGP.Neighbors[0].FamilyEVPN {
				t.Fatalf("expected BGP neighbor with FamilyEVPN=true, got %+v", cfg.Protocols.BGP)
			}
		})
	}
}

func TestVXLANStrictValidationRejectsInvalidInputs19576(t *testing.T) {
	cases := []struct {
		name    string
		cmds    []string
		wantSub string
	}{
		{
			name: "vni-zero",
			cmds: []string{
				"set bridge-domains bd1 vxlan vni 0",
				"set bridge-domains bd1 vxlan source-address 10.0.0.1",
			},
			wantSub: "invalid vxlan vni",
		},
		{
			name: "vni-overflow",
			cmds: []string{
				"set bridge-domains bd1 vxlan vni 16777216",
				"set bridge-domains bd1 vxlan source-address 10.0.0.1",
			},
			wantSub: "invalid vxlan vni",
		},
		{
			name: "duplicate-vni",
			cmds: []string{
				"set bridge-domains bd1 vxlan vni 5000",
				"set bridge-domains bd1 vxlan source-address 10.0.0.1",
				"set bridge-domains bd2 vxlan vni 5000",
				"set bridge-domains bd2 vxlan source-address 10.0.0.1",
			},
			wantSub: "duplicate vxlan vni 5000",
		},
		{
			name: "invalid-remote-vtep",
			cmds: []string{
				"set bridge-domains bd1 vxlan vni 5000",
				"set bridge-domains bd1 vxlan source-address 10.0.0.1",
				"set bridge-domains bd1 vxlan static-remote-vtep 224.0.0.1",
			},
			wantSub: "invalid vxlan static-remote-vtep",
		},
		{
			name: "remote-equals-local",
			cmds: []string{
				"set bridge-domains bd1 vxlan vni 5000",
				"set bridge-domains bd1 vxlan source-address 10.0.0.1",
				"set bridge-domains bd1 vxlan static-remote-vtep 10.0.0.1",
			},
			wantSub: "must not equal local VTEP",
		},
		{
			name: "undeclared-underlay-ri",
			cmds: []string{
				"set bridge-domains bd1 vxlan vni 5000",
				"set bridge-domains bd1 vxlan source-address 10.0.0.1",
				"set bridge-domains bd1 vxlan underlay-routing-instance no-such-ri",
			},
			wantSub: "not a declared routing-instance",
		},
		{
			name: "undeclared-source-interface",
			cmds: []string{
				"set bridge-domains bd1 vxlan vni 5000",
				"set bridge-domains bd1 vxlan source-interface lo0.99",
			},
			wantSub: "not a declared interface unit",
		},
		{
			name: "invalid-dst-port",
			cmds: []string{
				"set bridge-domains bd1 vxlan vni 5000",
				"set bridge-domains bd1 vxlan source-address 10.0.0.1",
				"set bridge-domains bd1 vxlan dst-port 70000",
			},
			wantSub: "invalid vxlan dst-port",
		},
		{
			name: "invalid-evpn-encap",
			cmds: []string{
				"set protocols evpn encapsulation mpls-bad",
			},
			wantSub: "unsupported encapsulation",
		},
		{
			name: "malformed-source-interface-unit",
			cmds: []string{
				"set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
				"set bridge-domains bd1 vxlan vni 5000",
				"set bridge-domains bd1 vxlan source-interface lo0.abc",
			},
			wantSub: "invalid vxlan source-interface",
		},
		{
			name: "multi-dot-source-interface",
			cmds: []string{
				"set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
				"set bridge-domains bd1 vxlan vni 5000",
				"set bridge-domains bd1 vxlan source-interface lo0.0.1",
			},
			wantSub: "invalid vxlan source-interface",
		},
		{
			name: "vrf-bgp-family-evpn-rejected",
			cmds: []string{
				"set routing-instances vrf-a instance-type vrf",
				"set routing-instances vrf-a protocols bgp local-as 65001",
				"set routing-instances vrf-a protocols bgp group evpn-vrf family evpn signaling",
				"set routing-instances vrf-a protocols bgp group evpn-vrf neighbor 10.255.0.2 peer-as 65001",
			},
			wantSub: "family evpn is only supported in the master routing instance",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileConfig(parseSetCommands(t, tc.cmds...))
			if err == nil {
				t.Fatalf("expected strict compile error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}
