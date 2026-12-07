package config

import (
	"fmt"
	"strings"
	"testing"
)

// #19423 (#8444 residual): validateFabricMemberDefinedStrict previously checked
// only InterfaceSlot(base) >= 0. Because SlotToNodeID maps slot 7 to node 1 and
// every other slot (0, 1..6, 8..) to node 0, a one-digit wrong-slot typo such
// as `fab1 member-interfaces ge-1/0/0` or `fab1 member-interfaces ge-0/0/3`
// committed clean on BOTH nodes and left node 1 with FabricInterface == "" and
// zero fabric warnings.
//
// FAIL-ON-REVERT: reverting the unmodelled-slot, local-node resolution, and
// two-fab node-coverage checks in validateFabricMemberDefinedStrict makes all
// strict-rejection and tolerant-warning cells below go RED.

// canonicalGroupsFabric19423 mirrors the docs/ha-cluster-userspace.conf
// groups-form HA cluster topology with parameterized fab0/fab1 members.
func canonicalGroupsFabric19423(m0, m1 string) string {
	return fmt.Sprintf(`
groups {
    node0 {
        system { host-name xpf-userspace-fw0; }
        chassis {
            cluster {
                node 0;
                peer-address 10.99.12.2;
                fabric-peer-address 10.99.13.2;
            }
        }
        interfaces {
            fxp0 { unit 0 { family inet { dhcp; } } }
            em0  { unit 0 { family inet { address 10.99.12.1/30; } } }
            fab0 { unit 0 { family inet { address 10.99.13.1/30; } } }
        }
    }
    node1 {
        system { host-name xpf-userspace-fw1; }
        chassis {
            cluster {
                node 1;
                peer-address 10.99.12.1;
                fabric-peer-address 10.99.13.1;
            }
        }
        interfaces {
            fxp0 { unit 0 { family inet { dhcp; } } }
            em0  { unit 0 { family inet { address 10.99.12.2/30; } } }
            fab1 { unit 0 { family inet { address 10.99.13.2/30; } } }
        }
    }
}
apply-groups "${node}";
system {
    ntp { server 192.0.2.1; }
}
chassis {
    cluster {
        cluster-id 22;
        authentication-key "test-cluster-psk-19423-long-enough";
        control-interface em0;
        fabric-interface-private;
        configuration-synchronize;
        redundancy-group 0 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    fab0 {
        fabric-options { member-interfaces { %s; } }
    }
    fab1 {
        fabric-options { member-interfaces { %s; } }
    }
}
`, m0, m1)
}

func TestFabricMemberWrongSlotStrictRejected_19423(t *testing.T) {
	cases := []struct {
		name      string
		src       string
		node      int
		wantSubsq []string
	}{
		{
			name:      "groups-form unmodelled slot ge-1/0/0 on node 0",
			src:       canonicalGroupsFabric19423("ge-0/0/0", "ge-1/0/0"),
			node:      0,
			wantSubsq: []string{"fab1", "ge-1/0/0", "FPC slot 1", "not a modelled cluster node slot"},
		},
		{
			name:      "groups-form unmodelled slot ge-1/0/0 on node 1",
			src:       canonicalGroupsFabric19423("ge-0/0/0", "ge-1/0/0"),
			node:      1,
			wantSubsq: []string{"fab1", "ge-1/0/0", "FPC slot 1", `(node 1 derived FabricInterface="")`},
		},
		{
			name:      "groups-form wrong-slot node-0 member ge-0/0/3 on fab1 (node 0)",
			src:       canonicalGroupsFabric19423("ge-0/0/0", "ge-0/0/3"),
			node:      0,
			wantSubsq: []string{"node 1", "FPC slot 7", `FabricInterface=""`, "NO fabric link"},
		},
		{
			name:      "groups-form wrong-slot node-0 member ge-0/0/3 on fab1 (node 1)",
			src:       canonicalGroupsFabric19423("ge-0/0/0", "ge-0/0/3"),
			node:      1,
			wantSubsq: []string{"node 1", `FabricInterface=""`, "FPC slot 7", "NO fabric link"},
		},
		{
			name: "flat vSRX wrong-slot node-0 member ge-0/0/3 on node 1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/0; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/3; } } }
}
`,
			node:      1,
			wantSubsq: []string{"node 1", `FabricInterface=""`, "NO fabric link"},
		},
		{
			name: "explicit fabric-interface fab1 with non-local member ge-0/0/3 on node 1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 1;
        fabric-interface fab1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab1 { fabric-options { member-interfaces { ge-0/0/3; } } }
}
`,
			node:      1,
			wantSubsq: []string{"node 1", "fab1", `LocalFabricMember=""`, "NO fabric link"},
		},
		{
			name: "single-fab node-0-only member compiled for node 1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/0; } } }
}
`,
			node:      1,
			wantSubsq: []string{"node 1", `FabricInterface=""`, "NO fabric link"},
		},
		{
			name:      "two-fab node-1-only compiled on node 1 rejects missing node 0",
			src:       canonicalGroupsFabric19423("ge-7/0/0", "ge-7/0/3"),
			node:      1,
			wantSubsq: []string{"node 0", "FPC slot 0", "ge-0/0/0", `FabricInterface=""`, "NO fabric link"},
		},
		{
			name: "single-fab node-1-only member compiled for node 0",
			src: `
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab1 { fabric-options { member-interfaces { ge-7/0/0; } } }
}
`,
			node:      0,
			wantSubsq: []string{"node 0", "FPC slot 0", "ge-0/0/0", `FabricInterface=""`, "NO fabric link"},
		},
		{
			name: "explicit fabric1-interface fab1 with non-local member on node 1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 1;
        fabric1-interface fab1;
        fabric1-peer-address 10.99.2.1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-7/0/7; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/8; } } }
}
`,
			node:      1,
			wantSubsq: []string{"node 1", "fabric1-interface", "fab1", `LocalFabricMember=""`, "NO fabric link"},
		},
		{
			name: "dual-fabric asymmetric fab1 missing node 1 (ge-0/0/8 + ge-0/0/9) on node 0",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-7/0/7; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/8; ge-0/0/9; } } }
}
`,
			node:      0,
			wantSubsq: []string{"asymmetric fabric coverage", "node 1", "FPC slot 7", `Fabric1Interface=""`},
		},
		{
			name: "dual-fabric asymmetric fab1 missing node 1 (ge-0/0/8 + ge-0/0/9) on node 1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-7/0/7; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/8; ge-0/0/9; } } }
}
`,
			node:      1,
			wantSubsq: []string{"asymmetric fabric coverage", "node 1", "FPC slot 7", `Fabric1Interface=""`},
		},
		{
			name: "dual-fabric asymmetric fab0 missing node 1 (ge-0/0/7 + ge-0/0/9) on node 0",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-0/0/9; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/8; ge-7/0/8; } } }
}
`,
			node:      0,
			wantSubsq: []string{"asymmetric fabric coverage", "node 1", "FPC slot 7", `Fabric1Interface=""`},
		},
		{
			name: "dual-fabric asymmetric fab0 missing node 1 (ge-0/0/7 + ge-0/0/9) on node 1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-0/0/9; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/8; ge-7/0/8; } } }
}
`,
			node:      1,
			wantSubsq: []string{"asymmetric fabric coverage", "node 1", "FPC slot 7", `Fabric1Interface=""`},
		},
		{
			name: "dual-fabric asymmetric fab1 missing node 0 (ge-7/0/8 + ge-7/0/9) on node 0",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-7/0/7; } } }
    fab1 { fabric-options { member-interfaces { ge-7/0/8; ge-7/0/9; } } }
}
`,
			node:      0,
			wantSubsq: []string{"asymmetric fabric coverage", "node 0", "FPC slot 0", `Fabric1Interface=""`},
		},
		{
			name: "dual-fabric asymmetric fab1 missing node 0 (ge-7/0/8 + ge-7/0/9) on node 1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-7/0/7; } } }
    fab1 { fabric-options { member-interfaces { ge-7/0/8; ge-7/0/9; } } }
}
`,
			node:      1,
			wantSubsq: []string{"asymmetric fabric coverage", "node 0", "FPC slot 0", `Fabric1Interface=""`},
		},
		{
			name: "explicit member-less fabric-interface fab0 with wrong-slot fab1 on node 0",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 0;
        fabric-interface fab0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { unit 0 { family inet { address 10.99.1.1/30; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/3; } } }
}
`,
			node:      0,
			wantSubsq: []string{"fab1", "node 1", "FPC slot 7", `Fabric1Interface=""`},
		},
		{
			name: "explicit member-less fabric-interface fab0 with wrong-slot fab1 on node 1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 1;
        fabric-interface fab0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { unit 0 { family inet { address 10.99.1.2/30; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/3; } } }
}
`,
			node:      1,
			wantSubsq: []string{"node 1", "fab1", "FPC slot 7", `Fabric1Interface=""`},
		},
		{
			name: "unselected fab2 does not mask missing node 1 across selectable fab0 and fab1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/0; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/3; } } }
    fab2 { fabric-options { member-interfaces { ge-7/0/0; } } }
}
`,
			node:      0,
			wantSubsq: []string{"node 1", "FPC slot 7", `FabricInterface=""`, "NO fabric link"},
		},
		{
			name: "unselected fab2 on node 1 reports auto-detection selects fab0 and fab1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/0; } } }
    fab2 { fabric-options { member-interfaces { ge-7/0/0; } } }
}
`,
			node:      1,
			wantSubsq: []string{"node 1", `FabricInterface=""`, "fab2", "auto-detection only selects fab0 and fab1", "chassis cluster fabric-interface fab2"},
		},
		{
			name: "unselected fab2 on node 0 reports auto-detection selects fab0 and fab1",
			src: `
chassis {
    cluster {
        cluster-id 1;
        node 0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab2 { fabric-options { member-interfaces { ge-0/0/0; } } }
}
`,
			node:      0,
			wantSubsq: []string{"node 0", `FabricInterface=""`, "fab2", "auto-detection only selects fab0 and fab1", "chassis cluster fabric-interface fab2"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseHierText(t, tc.src)
			_, err := CompileConfigForNode(tree, tc.node)
			if err == nil {
				t.Fatalf("CompileConfigForNode(node %d) succeeded, want strict rejection", tc.node)
			}
			for _, want := range tc.wantSubsq {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q missing expected substring %q", err.Error(), want)
				}
			}
		})
	}
}

func TestFabricMemberWrongSlotLenientWarnsNamingNode1_19423(t *testing.T) {
	cases := []struct {
		name      string
		src       string
		node      int
		wantFab   string
		wantSubsq []string
	}{
		{
			name:      "groups-form ge-1/0/0 on node 1 boots with warning",
			src:       canonicalGroupsFabric19423("ge-0/0/0", "ge-1/0/0"),
			node:      1,
			wantFab:   "",
			wantSubsq: []string{"fabric member interface (downgraded to warning on tolerant path)", "node 1", `FabricInterface=""`, "ge-1/0/0"},
		},
		{
			name:      "groups-form ge-0/0/3 on node 1 boots with warning",
			src:       canonicalGroupsFabric19423("ge-0/0/0", "ge-0/0/3"),
			node:      1,
			wantFab:   "",
			wantSubsq: []string{"fabric member interface (downgraded to warning on tolerant path)", "node 1", `FabricInterface=""`},
		},
		{
			name:      "groups-form ge-0/0/3 on node 0 boots and warns about node 1",
			src:       canonicalGroupsFabric19423("ge-0/0/0", "ge-0/0/3"),
			node:      0,
			wantFab:   "fab0",
			wantSubsq: []string{"fabric member interface (downgraded to warning on tolerant path)", "node 1", `FabricInterface=""`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseHierText(t, tc.src)
			cfg, err := CompileConfigForNodeLenient(tree, tc.node)
			if err != nil {
				t.Fatalf("CompileConfigForNodeLenient(node %d) must tolerate persisted/synced config (#1960): %v", tc.node, err)
			}
			if cfg.Chassis.Cluster == nil {
				t.Fatal("compiled cluster config is nil")
			}
			if cfg.Chassis.Cluster.FabricInterface != tc.wantFab {
				t.Fatalf("FabricInterface = %q, want %q", cfg.Chassis.Cluster.FabricInterface, tc.wantFab)
			}
			joined := strings.Join(cfg.Warnings, "\n")
			for _, want := range tc.wantSubsq {
				if !strings.Contains(joined, want) {
					t.Errorf("lenient warnings missing %q; warnings:\n%s", want, joined)
				}
			}
		})
	}
}

func assertNoFabricWarnings19423(t *testing.T, node int, warnings []string) {
	t.Helper()
	for _, w := range warnings {
		for _, bad := range []string{
			"fabric member",
			"FabricInterface",
			"LocalFabricMember",
			"fabric-interface",
			"fabric1-interface",
			"fab0",
			"fab1",
		} {
			if strings.Contains(w, bad) {
				t.Fatalf("node %d: unexpected fabric warning (%q): %s", node, bad, w)
			}
		}
	}
}

func TestFabricMemberPositiveControlsPreserved_19423(t *testing.T) {
	t.Run("canonical groups-form fab0=ge-0/0/0 fab1=ge-7/0/0 on both nodes", func(t *testing.T) {
		for _, tc := range []struct {
			node      int
			wantFab   string
			wantLocal string
		}{
			{0, "fab0", "ge-0/0/0"},
			{1, "fab1", "ge-7/0/0"},
		} {
			tree := parseHierText(t, canonicalGroupsFabric19423("ge-0/0/0", "ge-7/0/0"))
			cfg, err := CompileConfigForNode(tree, tc.node)
			if err != nil {
				t.Fatalf("node %d: canonical config must commit: %v", tc.node, err)
			}
			if cfg.Chassis.Cluster.FabricInterface != tc.wantFab {
				t.Fatalf("node %d: FabricInterface = %q, want %q", tc.node, cfg.Chassis.Cluster.FabricInterface, tc.wantFab)
			}
			if got := cfg.Interfaces.Interfaces[tc.wantFab].LocalFabricMember; got != tc.wantLocal {
				t.Fatalf("node %d: LocalFabricMember = %q, want %q", tc.node, got, tc.wantLocal)
			}
			assertNoFabricWarnings19423(t, tc.node, cfg.Warnings)
		}
	})

	t.Run("dual-fabric ge-0/0/7+ge-7/0/7 on fab0 and ge-0/0/8+ge-7/0/8 on fab1", func(t *testing.T) {
		for _, tc := range []struct {
			node   int
			local0 string
			local1 string
			addr0  string
			addr1  string
		}{
			{0, "ge-0/0/7", "ge-0/0/8", "10.99.1.1/30", "10.99.2.1/30"},
			{1, "ge-7/0/7", "ge-7/0/8", "10.99.1.2/30", "10.99.2.2/30"},
		} {
			tree := parseSetCommands(t,
				"set system ntp server 192.0.2.1",
				"set chassis cluster cluster-id 1",
				fmt.Sprintf("set chassis cluster node %d", tc.node),
				"set chassis cluster authentication-key test-cluster-psk-19423-long-enough",
				"set chassis cluster fabric-interface-private",
				"set chassis cluster fabric1-interface-private",
				"set interfaces fab0 fabric-options member-interfaces ge-0/0/7",
				"set interfaces fab0 fabric-options member-interfaces ge-7/0/7",
				"set interfaces fab0 unit 0 family inet address "+tc.addr0,
				"set interfaces fab1 fabric-options member-interfaces ge-0/0/8",
				"set interfaces fab1 fabric-options member-interfaces ge-7/0/8",
				"set interfaces fab1 unit 0 family inet address "+tc.addr1,
			)
			cfg, err := CompileConfigForNode(tree, tc.node)
			if err != nil {
				t.Fatalf("node %d: dual-fabric must commit strict-clean: %v", tc.node, err)
			}
			cc := cfg.Chassis.Cluster
			if cc.FabricInterface != "fab0" || cc.Fabric1Interface != "fab1" {
				t.Fatalf("node %d: derived (%q, %q), want (fab0, fab1)", tc.node, cc.FabricInterface, cc.Fabric1Interface)
			}
			if got := cfg.Interfaces.Interfaces["fab0"].LocalFabricMember; got != tc.local0 {
				t.Fatalf("node %d: fab0 LocalFabricMember = %q, want %q", tc.node, got, tc.local0)
			}
			if got := cfg.Interfaces.Interfaces["fab1"].LocalFabricMember; got != tc.local1 {
				t.Fatalf("node %d: fab1 LocalFabricMember = %q, want %q", tc.node, got, tc.local1)
			}
			assertNoFabricWarnings19423(t, tc.node, cfg.Warnings)
		}
	})

	t.Run("swapped fab0=ge-7/0/0 fab1=ge-0/0/0 allowed (no hardcoded fab0=>node0)", func(t *testing.T) {
		for _, tc := range []struct {
			node      int
			wantFab   string
			wantLocal string
		}{
			{0, "fab1", "ge-0/0/0"},
			{1, "fab0", "ge-7/0/0"},
		} {
			tree := parseHierText(t, canonicalGroupsFabric19423("ge-7/0/0", "ge-0/0/0"))
			cfg, err := CompileConfigForNode(tree, tc.node)
			if err != nil {
				t.Fatalf("node %d: swapped fab naming must commit: %v", tc.node, err)
			}
			if cfg.Chassis.Cluster.FabricInterface != tc.wantFab {
				t.Fatalf("node %d: FabricInterface = %q, want %q", tc.node, cfg.Chassis.Cluster.FabricInterface, tc.wantFab)
			}
			if got := cfg.Interfaces.Interfaces[tc.wantFab].LocalFabricMember; got != tc.wantLocal {
				t.Fatalf("node %d: LocalFabricMember = %q, want %q", tc.node, got, tc.wantLocal)
			}
			assertNoFabricWarnings19423(t, tc.node, cfg.Warnings)
		}
	})

	t.Run("active-backup multi-member bond per fab commits clean (1 == 1 stanzas)", func(t *testing.T) {
		for _, tc := range []struct {
			node      int
			wantFab   string
			wantLocal string
		}{
			{0, "fab0", "ge-0/0/0"},
			{1, "fab1", "ge-7/0/0"},
		} {
			tree := parseSetCommands(t,
				"set system ntp server 192.0.2.1",
				"set chassis cluster cluster-id 1",
				fmt.Sprintf("set chassis cluster node %d", tc.node),
				"set chassis cluster authentication-key test-cluster-psk-19423-long-enough",
				"set chassis cluster fabric-interface-private",
				"set interfaces fab0 fabric-options member-interfaces ge-0/0/0",
				"set interfaces fab0 fabric-options member-interfaces ge-0/0/1",
				"set interfaces fab1 fabric-options member-interfaces ge-7/0/0",
			)
			cfg, err := CompileConfigForNode(tree, tc.node)
			if err != nil {
				t.Fatalf("node %d: multi-member bond per fab must commit: %v", tc.node, err)
			}
			if cfg.Chassis.Cluster.FabricInterface != tc.wantFab {
				t.Fatalf("node %d: FabricInterface = %q, want %q", tc.node, cfg.Chassis.Cluster.FabricInterface, tc.wantFab)
			}
			if got := cfg.Interfaces.Interfaces[tc.wantFab].LocalFabricMember; got != tc.wantLocal {
				t.Fatalf("node %d: LocalFabricMember = %q, want %q", tc.node, got, tc.wantLocal)
			}
			assertNoFabricWarnings19423(t, tc.node, cfg.Warnings)
		}
	})

	t.Run("member-less legacy fab0 commits clean", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set system ntp server 192.0.2.1",
			"set chassis cluster cluster-id 1",
			"set chassis cluster node 0",
			"set chassis cluster fabric-interface fab0",
			"set chassis cluster fabric-interface-private",
			"set chassis cluster authentication-key test-cluster-psk-19423-long-enough",
			"set interfaces fab0 unit 0 family inet address 10.99.1.1/30",
		)
		cfg, err := CompileConfigForNode(tree, 0)
		if err != nil {
			t.Fatalf("legacy member-less fab0 must commit: %v", err)
		}
		if cfg.Chassis.Cluster.FabricInterface != "fab0" {
			t.Fatalf("FabricInterface = %q, want fab0", cfg.Chassis.Cluster.FabricInterface)
		}
		assertNoFabricWarnings19423(t, 0, cfg.Warnings)
	})

	t.Run("member-less explicit fab0 with valid two-node fab1 commits clean", func(t *testing.T) {
		for _, tc := range []struct {
			node   int
			addr0  string
			addr1  string
			local1 string
		}{
			{0, "10.99.1.1/30", "10.99.2.1/30", "ge-0/0/8"},
			{1, "10.99.1.2/30", "10.99.2.2/30", "ge-7/0/8"},
		} {
			tree := parseSetCommands(t,
				"set system ntp server 192.0.2.1",
				"set chassis cluster cluster-id 1",
				fmt.Sprintf("set chassis cluster node %d", tc.node),
				"set chassis cluster fabric-interface fab0",
				"set chassis cluster fabric-interface-private",
				"set chassis cluster fabric1-interface-private",
				"set chassis cluster authentication-key test-cluster-psk-19423-long-enough",
				"set interfaces fab0 unit 0 family inet address "+tc.addr0,
				"set interfaces fab1 fabric-options member-interfaces ge-0/0/8",
				"set interfaces fab1 fabric-options member-interfaces ge-7/0/8",
				"set interfaces fab1 unit 0 family inet address "+tc.addr1,
			)
			cfg, err := CompileConfigForNode(tree, tc.node)
			if err != nil {
				t.Fatalf("node %d: member-less fab0 + two-node fab1 must commit: %v", tc.node, err)
			}
			if cfg.Chassis.Cluster.FabricInterface != "fab0" || cfg.Chassis.Cluster.Fabric1Interface != "fab1" {
				t.Fatalf("node %d: derived (%q, %q), want (fab0, fab1)", tc.node, cfg.Chassis.Cluster.FabricInterface, cfg.Chassis.Cluster.Fabric1Interface)
			}
			if got := cfg.Interfaces.Interfaces["fab1"].LocalFabricMember; got != tc.local1 {
				t.Fatalf("node %d: fab1 LocalFabricMember = %q, want %q", tc.node, got, tc.local1)
			}
			assertNoFabricWarnings19423(t, tc.node, cfg.Warnings)
		}
	})

	t.Run("single-node node-0 fixtures preserved cleanly", func(t *testing.T) {
		fixtures := []struct {
			name    string
			cmds    []string
			wantFab string
		}{
			{
				name: "single fab0 ge-0/0/0",
				cmds: []string{
					"set chassis cluster cluster-id 1",
					"set chassis cluster authentication-key test-cluster-psk-19423-long-enough",
					"set chassis cluster fabric-interface-private",
					"set interfaces fab0 fabric-options member-interfaces ge-0/0/0",
				},
				wantFab: "fab0",
			},
			{
				name: "single fab1 ge-0/0/1 (#19150 shape)",
				cmds: []string{
					"set chassis cluster cluster-id 1",
					"set chassis cluster authentication-key test-cluster-psk-19423-long-enough",
					"set chassis cluster fabric-interface-private",
					"set interfaces fab1 fabric-options member-interfaces ge-0/0/1",
				},
				wantFab: "fab1",
			},
			{
				name: "explicit fab2 ge-0/0/0 (#18719 shape)",
				cmds: []string{
					"set chassis cluster cluster-id 1",
					"set chassis cluster node 0",
					"set chassis cluster authentication-key test-cluster-psk-19423-long-enough",
					"set chassis cluster fabric-interface fab2",
					"set chassis cluster fabric-interface-private",
					"set interfaces fab2 fabric-options member-interfaces ge-0/0/0",
				},
				wantFab: "fab2",
			},
		}
		for _, fx := range fixtures {
			t.Run(fx.name, func(t *testing.T) {
				cfg, err := CompileConfig(parseSetCommands(t, fx.cmds...))
				if err != nil {
					t.Fatalf("%s: single-node fixture must commit: %v", fx.name, err)
				}
				if cfg.Chassis.Cluster.FabricInterface != fx.wantFab {
					t.Fatalf("%s: FabricInterface = %q, want %q", fx.name, cfg.Chassis.Cluster.FabricInterface, fx.wantFab)
				}
				assertNoFabricWarnings19423(t, 0, cfg.Warnings)
			})
		}
	})
}
