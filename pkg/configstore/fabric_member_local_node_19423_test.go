package configstore

import (
	"fmt"
	"strings"
	"testing"
)

// #19423 (#8444 residual): CheckText and Store.SyncApply end-to-end coverage
// for wrong-slot fabric members (ge-1/0/0 unmodelled slot, ge-0/0/3 node-0
// member on fab1 leaving node 1 with FabricInterface == "").
//
// FAIL-ON-REVERT: reverting validateFabricMemberDefinedStrict in
// pkg/config/compiler_validate_strict_fabric_member_8444.go makes the
// strict-rejection and tolerant-warning cells below go RED.

func canonicalGroupsBody19423(m0, m1 string) string {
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

func TestCheckTextRejectsWrongSlotFabricMember_19423(t *testing.T) {
	cases := []struct {
		name      string
		body      func(node int) string
		wantSubsq []string
	}{
		{
			name: "groups-form fab1 ge-1/0/0 (unmodelled slot 1)",
			body: func(int) string { return canonicalGroupsBody19423("ge-0/0/0", "ge-1/0/0") },
			wantSubsq: []string{
				"fab1", "ge-1/0/0", "FPC slot 1", "not a modelled cluster node slot",
			},
		},
		{
			name: "groups-form fab1 ge-0/0/3 (no node-1 coverage)",
			body: func(int) string { return canonicalGroupsBody19423("ge-0/0/0", "ge-0/0/3") },
			wantSubsq: []string{
				"node 1", `FabricInterface=""`, "FPC slot 7", "NO fabric link",
			},
		},
		{
			name: "literal-node fabricBody8444 fab1 ge-1/0/0",
			body: func(node int) string { return fabricBody8444("ge-0/0/0", "ge-1/0/0", node) },
			wantSubsq: []string{
				"fab1", "ge-1/0/0", "FPC slot 1",
			},
		},
		{
			name: "literal-node fabricBody8444 fab1 ge-0/0/3",
			body: func(node int) string { return fabricBody8444("ge-0/0/0", "ge-0/0/3", node) },
			wantSubsq: []string{
				"node 1", `FabricInterface=""`, "NO fabric link",
			},
		},
		{
			name: "flat leaf-less single-fab ge-0/0/0 rejected via #9619 peer strict on node 0 and locally on node 1",
			body: func(int) string {
				return `
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/0; } } }
}
`
			},
			wantSubsq: []string{
				"node 1", `FabricInterface=""`, "NO fabric link",
			},
		},
		{
			name: "dual-fabric asymmetric fab1 missing node 1 (ge-0/0/8 + ge-0/0/9)",
			body: func(int) string {
				return `
groups {
    node0 { chassis { cluster { node 0; } } }
    node1 { chassis { cluster { node 1; } } }
}
apply-groups "${node}";
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-7/0/7; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/8; ge-0/0/9; } } }
}
`
			},
			wantSubsq: []string{
				"asymmetric fabric coverage", "node 1", "FPC slot 7", `Fabric1Interface=""`,
			},
		},
		{
			name: "dual-fabric asymmetric fab0 missing node 1 (ge-0/0/7 + ge-0/0/9)",
			body: func(int) string {
				return `
groups {
    node0 { chassis { cluster { node 0; } } }
    node1 { chassis { cluster { node 1; } } }
}
apply-groups "${node}";
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-0/0/9; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/8; ge-7/0/8; } } }
}
`
			},
			wantSubsq: []string{
				"asymmetric fabric coverage", "node 1", "FPC slot 7", `Fabric1Interface=""`,
			},
		},
		{
			name: "dual-fabric asymmetric fab1 missing node 0 (ge-7/0/8 + ge-7/0/9)",
			body: func(int) string {
				return `
groups {
    node0 { chassis { cluster { node 0; } } }
    node1 { chassis { cluster { node 1; } } }
}
apply-groups "${node}";
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/7; ge-7/0/7; } } }
    fab1 { fabric-options { member-interfaces { ge-7/0/8; ge-7/0/9; } } }
}
`
			},
			wantSubsq: []string{
				"asymmetric fabric coverage", "node 0", "FPC slot 0", `Fabric1Interface=""`,
			},
		},
		{
			name: "explicit member-less fabric-interface fab0 with wrong-slot fab1",
			body: func(int) string {
				return `
groups {
    node0 { chassis { cluster { node 0; } } }
    node1 { chassis { cluster { node 1; } } }
}
apply-groups "${node}";
chassis {
    cluster {
        cluster-id 1;
        fabric-interface fab0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { unit 0 { family inet { address 10.99.1.1/30; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/3; } } }
}
`
			},
			wantSubsq: []string{
				"fab1", "node 1", "FPC slot 7", `Fabric1Interface=""`,
			},
		},
		{
			name: "groups-form unselected fab2 ge-7/0/0 fails with auto-detection diagnostic",
			body: func(int) string {
				return `
groups {
    node0 { chassis { cluster { node 0; } } }
    node1 { chassis { cluster { node 1; } } }
}
apply-groups "${node}";
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { fabric-options { member-interfaces { ge-0/0/0; } } }
    fab2 { fabric-options { member-interfaces { ge-7/0/0; } } }
}
`
			},
			wantSubsq: []string{
				"node 1", `FabricInterface=""`, "fab2", "auto-detection only selects fab0 and fab1",
			},
		},
		{
			name: "two-fab node-1-only rejects missing node 0 on both nodes",
			body: func(int) string { return canonicalGroupsBody19423("ge-7/0/0", "ge-7/0/3") },
			wantSubsq: []string{
				"node 0", "FPC slot 0", "ge-0/0/0", `FabricInterface=""`, "NO fabric link",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, node := range []int{0, 1} {
				_, err := CheckText(tc.body(node), node)
				if err == nil {
					t.Fatalf("node %d: CheckText succeeded, want strict rejection", node)
				}
				for _, want := range tc.wantSubsq {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("node %d: error %q missing expected substring %q", node, err.Error(), want)
					}
				}
			}
		})
	}
}

func TestSyncApplyToleratesWrongSlotAndWarnsNode1_19423(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		wantFab   string
		wantFab1  string
		wantSubsq []string
	}{
		{
			name:     "groups-form fab1 ge-1/0/0 on node 1",
			body:     canonicalGroupsBody19423("ge-0/0/0", "ge-1/0/0"),
			wantFab:  "",
			wantFab1: "",
			wantSubsq: []string{
				"fabric member interface (downgraded to warning on tolerant path)",
				"ge-1/0/0",
				`(node 1 derived FabricInterface="")`,
			},
		},
		{
			name:     "groups-form fab1 ge-0/0/3 on node 1",
			body:     canonicalGroupsBody19423("ge-0/0/0", "ge-0/0/3"),
			wantFab:  "",
			wantFab1: "",
			wantSubsq: []string{
				"fabric member interface (downgraded to warning on tolerant path)",
				"node 1",
				`FabricInterface=""`,
			},
		},
		{
			name: "member-less fabric-interface fab0 with wrong-slot fab1 on node 1",
			body: `
groups {
    node0 { chassis { cluster { node 0; } } }
    node1 { chassis { cluster { node 1; } } }
}
apply-groups "${node}";
chassis {
    cluster {
        cluster-id 1;
        fabric-interface fab0;
        authentication-key "test-cluster-psk-19423-long-enough";
    }
}
interfaces {
    fab0 { unit 0 { family inet { address 10.99.1.2/30; } } }
    fab1 { fabric-options { member-interfaces { ge-0/0/3; } } }
}
`,
			wantFab:  "fab0",
			wantFab1: "",
			wantSubsq: []string{
				"fabric member interface (downgraded to warning on tolerant path)",
				"node 1",
				"fab1",
				`Fabric1Interface=""`,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			s.SetNodeID(1)
			compiled, err := s.SyncApply(tc.body, nil)
			if err != nil {
				t.Fatalf("SyncApply on node 1 must tolerate peer-synced config (#1960): %v", err)
			}
			if compiled.Chassis.Cluster == nil {
				t.Fatal("compiled cluster config is nil")
			}
			if compiled.Chassis.Cluster.FabricInterface != tc.wantFab {
				t.Fatalf("node 1 FabricInterface = %q, want %q", compiled.Chassis.Cluster.FabricInterface, tc.wantFab)
			}
			if compiled.Chassis.Cluster.Fabric1Interface != tc.wantFab1 {
				t.Fatalf("node 1 Fabric1Interface = %q, want %q", compiled.Chassis.Cluster.Fabric1Interface, tc.wantFab1)
			}
			joined := strings.Join(compiled.Warnings, "\n")
			for _, want := range tc.wantSubsq {
				if !strings.Contains(joined, want) {
					t.Errorf("SyncApply warnings missing %q; warnings:\n%s", want, joined)
				}
			}
		})
	}
}

func assertNoFabricWarningsStore19423(t *testing.T, node int, warnings []string) {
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

func TestCheckTextPreservesDualFabricAndCanonicalCluster_19423(t *testing.T) {
	t.Run("dual-fabric ge-0/0/7+ge-7/0/7 on fab0 and ge-0/0/8+ge-7/0/8 on fab1", func(t *testing.T) {
		dualFabric := `
groups {
    node0 {
        chassis { cluster { node 0; peer-address 10.99.0.2; fabric-peer-address 10.99.1.2; fabric1-peer-address 10.99.2.2; } }
        interfaces {
            em0  { unit 0 { family inet { address 10.99.0.1/30; } } }
            fab0 { unit 0 { family inet { address 10.99.1.1/30; } } }
            fab1 { unit 0 { family inet { address 10.99.2.1/30; } } }
        }
    }
    node1 {
        chassis { cluster { node 1; peer-address 10.99.0.1; fabric-peer-address 10.99.1.1; fabric1-peer-address 10.99.2.1; } }
        interfaces {
            em0  { unit 0 { family inet { address 10.99.0.2/30; } } }
            fab0 { unit 0 { family inet { address 10.99.1.2/30; } } }
            fab1 { unit 0 { family inet { address 10.99.2.2/30; } } }
        }
    }
}
apply-groups "${node}";
system {
    ntp { server 192.0.2.1; }
}
chassis {
    cluster {
        cluster-id 1;
        authentication-key "test-cluster-psk-19423-long-enough";
        control-interface em0;
        fabric-interface-private;
        fabric1-interface-private;
    }
}
interfaces {
    fab0 {
        fabric-options { member-interfaces { ge-0/0/7; ge-7/0/7; } }
    }
    fab1 {
        fabric-options { member-interfaces { ge-0/0/8; ge-7/0/8; } }
    }
}
`
		for _, tc := range []struct {
			node   int
			local0 string
			local1 string
		}{
			{0, "ge-0/0/7", "ge-0/0/8"},
			{1, "ge-7/0/7", "ge-7/0/8"},
		} {
			cfg, err := CheckText(dualFabric, tc.node)
			if err != nil {
				t.Fatalf("node %d: dual-fabric CheckText must commit strict-clean: %v", tc.node, err)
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
			assertNoFabricWarningsStore19423(t, tc.node, cfg.Warnings)
		}
	})

	t.Run("canonical groups-form fab0=ge-0/0/0 fab1=ge-7/0/0 commits clean on both nodes", func(t *testing.T) {
		body := canonicalGroupsBody19423("ge-0/0/0", "ge-7/0/0")
		for _, tc := range []struct {
			node      int
			wantFab   string
			wantLocal string
		}{
			{0, "fab0", "ge-0/0/0"},
			{1, "fab1", "ge-7/0/0"},
		} {
			cfg, err := CheckText(body, tc.node)
			if err != nil {
				t.Fatalf("node %d: canonical groups-form CheckText must commit: %v", tc.node, err)
			}
			if cfg.Chassis.Cluster.FabricInterface != tc.wantFab {
				t.Fatalf("node %d: FabricInterface = %q, want %q", tc.node, cfg.Chassis.Cluster.FabricInterface, tc.wantFab)
			}
			if got := cfg.Interfaces.Interfaces[tc.wantFab].LocalFabricMember; got != tc.wantLocal {
				t.Fatalf("node %d: LocalFabricMember = %q, want %q", tc.node, got, tc.wantLocal)
			}
			assertNoFabricWarningsStore19423(t, tc.node, cfg.Warnings)
		}
	})
}
