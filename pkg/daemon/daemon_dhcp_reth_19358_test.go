package daemon

import (
	"sort"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
)

func specKeys19358(specs []dhcp.ClientSpec) []string {
	out := make([]string, 0, len(specs))
	for _, s := range specs {
		fam := "v4"
		if s.Family == dhcp.AFInet6 {
			fam = "v6"
		}
		out = append(out, s.Iface+":"+fam)
	}
	sort.Strings(out)
	return out
}

func assertSpecKeys19358(t *testing.T, label string, specs []dhcp.ClientSpec, want []string) {
	t.Helper()
	got := specKeys19358(specs)
	wantSorted := append([]string(nil), want...)
	sort.Strings(wantSorted)
	if len(got) != len(wantSorted) {
		t.Fatalf("%s: got specs %v, want %v", label, got, wantSorted)
	}
	for i := range got {
		if got[i] != wantSorted[i] {
			t.Fatalf("%s: got specs %v, want %v", label, got, wantSorted)
		}
	}
}

func TestBuildDHCPClientSpecsSkipsRethAndMembers19358(t *testing.T) {
	// Leniently load a legacy cluster config carrying DHCP/DHCPv6 clients on:
	// - nominal reth0 (untagged unit 0 + VLAN-tagged units 50 and 60)
	// - structural non-reth owner bond0 (backed by ge-0/0/2)
	// - a RETH member port ge-0/0/0 carrying a unit (leniently loaded)
	// alongside a valid local fxp0 unit 0 and ge-0/0/3 unit 0.
	src := `
chassis {
    cluster {
        reth-count 2;
        authentication-key test-cluster-psk-19358;
        control-interface em0;
        peer-address 10.99.0.2;
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    fxp0 {
        unit 0 {
            family inet { dhcp; }
        }
    }
    ge-0/0/0 {
        gigether-options { redundant-parent reth0; }
        unit 0 {
            family inet { dhcp; }
        }
    }
    ge-7/0/0 {
        gigether-options { redundant-parent reth0; }
    }
    reth0 {
        vlan-tagging;
        redundant-ether-options { redundancy-group 1; }
        unit 0 {
            family inet { dhcp; }
        }
        unit 50 {
            vlan-id 50;
            family inet6 { dhcpv6; }
        }
        unit 60 {
            vlan-id 60;
            family inet6 { dhcpv6-client { client-type stateful; } }
        }
    }
    ge-0/0/2 {
        gigether-options { redundant-parent bond0; }
    }
    bond0 {
        redundant-ether-options { redundancy-group 1; }
        unit 0 {
            family inet { dhcp; }
        }
    }
    ge-0/0/3 {
        unit 0 {
            family inet { dhcp; }
            family inet6 { dhcpv6; }
        }
    }
}
`
	tree, perrs := config.NewParser(src).Parse()
	if len(perrs) > 0 {
		t.Fatalf("Parse: %v", perrs)
	}
	cfg, err := config.CompileConfigForNodeLenient(tree, 0)
	if err != nil {
		t.Fatalf("CompileConfigForNodeLenient: %v", err)
	}

	specs := buildDHCPClientSpecs(cfg)
	assertSpecKeys19358(t, "lenient cluster node0 skips RETH and RETH member", specs, []string{
		"fxp0:v4",
		"ge-0-0-3:v4",
		"ge-0-0-3:v6",
	})
}

func TestBuildDHCPClientSpecsPeerSlotFiltering19358(t *testing.T) {
	src := `
chassis {
    cluster {
        reth-count 1;
        authentication-key test-cluster-psk-19358;
        control-interface em0;
        peer-address 10.99.0.2;
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    em0 {
        unit 0 {
            family inet { dhcp; }
        }
    }
    fxp0 {
        unit 0 {
            family inet { dhcp; }
        }
    }
    ge-0/0/3 {
        vlan-tagging;
        unit 0 {
            family inet { dhcp; }
        }
        unit 50 {
            vlan-id 50;
            family inet6 { dhcpv6; }
        }
    }
    xe-0/0/1 {
        unit 0 {
            family inet { dhcp; }
        }
    }
    et-0/0/1 {
        unit 0 {
            family inet6 { dhcpv6; }
        }
    }
    ge-7/0/3 {
        vlan-tagging;
        unit 0 {
            family inet { dhcp; }
        }
        unit 50 {
            vlan-id 50;
            family inet6 { dhcpv6-client { client-type stateful; } }
        }
    }
    ge-7-0-4 {
        unit 0 {
            family inet { dhcp; }
        }
    }
    xe-7/0/1 {
        unit 0 {
            family inet { dhcp; }
        }
    }
    et-7/0/1 {
        unit 0 {
            family inet6 { dhcpv6; }
        }
    }
}
`
	tree, perrs := config.NewParser(src).Parse()
	if len(perrs) > 0 {
		t.Fatalf("Parse: %v", perrs)
	}

	cfg0, err := config.CompileConfigForNode(tree, 0)
	if err != nil {
		t.Fatalf("CompileConfigForNode(0): %v", err)
	}
	assertSpecKeys19358(t, "cluster node0 keeps slot-0 + fxp0/em0 and drops slot-7", buildDHCPClientSpecs(cfg0), []string{
		"em0:v4",
		"et-0-0-1:v6",
		"fxp0:v4",
		"ge-0-0-3:v4",
		"ge-0-0-3.50:v6",
		"xe-0-0-1:v4",
	})

	cfg1, err := config.CompileConfigForNode(tree, 1)
	if err != nil {
		t.Fatalf("CompileConfigForNode(1): %v", err)
	}
	assertSpecKeys19358(t, "cluster node1 keeps slot-7 + fxp0/em0 and drops slot-0", buildDHCPClientSpecs(cfg1), []string{
		"em0:v4",
		"et-7-0-1:v6",
		"fxp0:v4",
		"ge-7-0-3:v4",
		"ge-7-0-3.50:v6",
		"ge-7-0-4:v4",
		"xe-7-0-1:v4",
	})
}

func TestBuildDHCPClientSpecsStandaloneKeepsAllSlotsAndDHCPv6ClientOnly19358(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: false, DHCPOptions: &config.DHCPInetOptions{LeaseTime: 3600}},
					},
				},
				"ge-7/0/3": {
					Name: "ge-7/0/3",
					Units: map[int]*config.InterfaceUnit{
						50: {
							Number:       50,
							VlanID:       50,
							DHCPv6Client: &config.DHCPv6ClientConfig{ClientType: "stateful"},
						},
					},
				},
				"reth0": {
					Name: "reth0",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:       0,
							DHCPv6Client: &config.DHCPv6ClientConfig{ClientType: "stateful"},
						},
					},
				},
				// Non-reth* interface carrying RedundancyGroup > 0 with no members
				// must still be skipped by buildDHCPClientSpecs.
				"bondrg": {
					Name:            "bondrg",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: false, DHCPOptions: &config.DHCPInetOptions{ForceDiscover: true}},
					},
				},
			},
		},
	}

	assertSpecKeys19358(t, "standalone keeps all non-RETH slots (including DHCPOptions-only) and skips RETH/RG", buildDHCPClientSpecs(cfg), []string{
		"fxp0:v4",
		"ge-0-0-3:v4",
		"ge-7-0-3.50:v6",
	})

	if got := buildDHCPClientSpecs(nil); got != nil {
		t.Fatalf("buildDHCPClientSpecs(nil) = %v, want nil", got)
	}
}

// TestDHCPLeaseChangeRequiresRecompile_PeerSlotRethAndDHCPv6Client19358 pins
// that dhcpLeaseChangeRequiresRecompile shares the exact local/non-RETH/
// non-member/DHCPOptions/DHCPv6Client walker with buildDHCPClientSpecs (#19358).
// FAIL-ON-REVERT: reverting dhcpLeaseChangeRequiresRecompile to walk raw
// cfg.Interfaces.Interfaces checking only unit.DHCP || unit.DHCPv6 breaks both
// the HA management-only fast path (peer-slot/RETH units force needless full
// recompiles) and local DHCPv6Client-only / DHCPOptions-only recompile triggers.
func TestDHCPLeaseChangeRequiresRecompile_PeerSlotRethAndDHCPv6Client19358(t *testing.T) {
	d := &Daemon{}
	d.publishMgmtVRFIfaces(map[string]bool{"fxp0": true})

	// Case 1: Cluster node1 with local fxp0 DHCP + peer-slot ge-0/0/3 DHCP
	// must keep the management-only fast path (false).
	cfgNode1PeerSlot := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{NodeID: 1},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true, DHCPv6: true},
					},
				},
			},
		},
	}
	if d.dhcpLeaseChangeRequiresRecompile(cfgNode1PeerSlot, false) {
		t.Fatal("node1 with only local fxp0 DHCP + peer-slot ge-0/0/3 DHCP must preserve management-only fast path (want false)")
	}

	// Case 2: Leniently-loaded RETH (nominal reth0, non-reth RedundancyGroup > 0)
	// and RETH-member DHCP alongside local fxp0 DHCP must also keep the
	// management-only fast path (false).
	cfgLenientReth := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{NodeID: 0},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true, DHCPv6: true},
					},
				},
				"bondrg": {
					Name:            "bondrg",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: false, DHCPOptions: &config.DHCPInetOptions{LeaseTime: 3600}},
					},
				},
				"ge-0/0/0": {
					Name:            "ge-0/0/0",
					RedundantParent: "reth0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
			},
		},
	}
	if d.dhcpLeaseChangeRequiresRecompile(cfgLenientReth, false) {
		t.Fatal("local fxp0 DHCP + skipped RETH/RETH-member DHCP must preserve management-only fast path (want false)")
	}

	// Case 3: Local non-lifeline interface with DHCPv6Client != nil (and
	// DHCPv6: false) must require full recompile (true).
	cfgLocalDHCPv6Client := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{NodeID: 1},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
				"ge-7/0/3": {
					Name: "ge-7/0/3",
					Units: map[int]*config.InterfaceUnit{
						50: {
							Number:       50,
							VlanID:       50,
							DHCPv6:       false,
							DHCPv6Client: &config.DHCPv6ClientConfig{ClientType: "stateful"},
						},
					},
				},
			},
		},
	}
	if !d.dhcpLeaseChangeRequiresRecompile(cfgLocalDHCPv6Client, false) {
		t.Fatal("local non-lifeline ge-7/0/3 with DHCPv6Client != nil must require dataplane recompile (want true)")
	}

	// Case 4: Local non-lifeline interface with DHCPOptions != nil (and
	// DHCP: false) must require full recompile (true).
	cfgLocalDHCPOptions := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:      0,
							DHCP:        false,
							DHCPOptions: &config.DHCPInetOptions{LeaseTime: 1800},
						},
					},
				},
			},
		},
	}
	if !d.dhcpLeaseChangeRequiresRecompile(cfgLocalDHCPOptions, false) {
		t.Fatal("local non-lifeline ge-0/0/3 with DHCPOptions != nil must require dataplane recompile (want true)")
	}
}
