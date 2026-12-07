package userspace

import (
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

func compileStructuralBondReth19437(t *testing.T, lenient bool, extra ...string) *config.Config {
	t.Helper()
	lines := append([]string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key test-cluster-psk-19437",
		"set chassis cluster reth-count 2",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent bond0",
		"set interfaces bond0 redundant-ether-options redundancy-group 1",
	}, extra...)
	tree := &config.ConfigTree{}
	for _, line := range lines {
		path, err := config.ParseSetCommand(line)
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		tree.SetPath(path)
	}
	var (
		cfg *config.Config
		err error
	)
	if lenient {
		cfg, err = config.CompileConfigLenient(tree)
	} else {
		cfg, err = config.CompileConfig(tree)
	}
	if err != nil {
		t.Fatalf("compile (lenient=%v): %v", lenient, err)
	}
	return cfg
}

// TestStructuralNonRethSnapshotIngressAndXDPAttach19437 pins the full
// end-to-end Go control-plane pipeline for a structural RETH owner not spelled
// reth* (bond0 + ge-0/0/1 redundant-parent bond0):
//   - buildInterfaceSnapshots resolves bare, untagged unit 0, and VLAN-tagged
//     units onto ge-0-0-1 (including ParentLinuxName/ParentIfindex, logical-only
//     synthetic ifindex when no VLAN child netdev exists, and EgressZone).
//   - buildUserspaceIngressIfindexes retains ge-0-0-1's ifindex (24).
//   - syncInterfaceAttachments does NOT detach XDP from ge-0-0-1.
//   - Plain non-RETH bond1 resolves to "bond1" and keeps its own ifindex (30).
func TestStructuralNonRethSnapshotIngressAndXDPAttach19437(t *testing.T) {
	cases := []struct {
		name           string
		lenient        bool
		extra          []string
		links          map[string]int
		wantZone       string
		wantUnitRow    string
		wantUnitLinux  string
		wantLogical    bool
		wantChildIndex int
	}{
		{
			name: "unitless-bare-zoned",
			extra: []string{
				"set security zones security-zone lan interfaces bond0",
				"set interfaces bond1 unit 0 family inet address 10.0.62.1/24",
				"set security zones security-zone plain interfaces bond1",
			},
			links:    map[string]int{"ge-0-0-1": 24, "bond1": 30},
			wantZone: "lan",
		},
		{
			name: "bare-zoned-untagged-unit0",
			extra: []string{
				"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
				"set security zones security-zone lan interfaces bond0",
				"set interfaces bond1 unit 0 family inet address 10.0.62.1/24",
				"set security zones security-zone plain interfaces bond1",
			},
			links:         map[string]int{"ge-0-0-1": 24, "bond1": 30},
			wantZone:      "lan",
			wantUnitRow:   "bond0.0",
			wantUnitLinux: "ge-0-0-1",
		},
		{
			// #15034 rejects nonzero untagged units on strict commit; tolerant
			// load admits them and must still resolve bond0.5 onto ge-0-0-1.5.
			name:    "nonzero-untagged-unit5",
			lenient: true,
			extra: []string{
				"set interfaces bond0 unit 5 family inet address 10.0.65.1/24",
				"set security zones security-zone lan interfaces bond0.5",
				"set interfaces bond1 unit 0 family inet address 10.0.62.1/24",
				"set security zones security-zone plain interfaces bond1.0",
			},
			links:          map[string]int{"ge-0-0-1": 24, "ge-0-0-1.5": 26, "bond1": 30},
			wantZone:       "lan",
			wantUnitRow:    "bond0.5",
			wantUnitLinux:  "ge-0-0-1.5",
			wantChildIndex: 26,
		},
		{
			name: "unit0-zoned",
			extra: []string{
				"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
				"set security zones security-zone lan interfaces bond0.0",
				"set interfaces bond1 unit 0 family inet address 10.0.62.1/24",
				"set security zones security-zone plain interfaces bond1.0",
			},
			links:         map[string]int{"ge-0-0-1": 24, "bond1": 30},
			wantZone:      "lan",
			wantUnitRow:   "bond0.0",
			wantUnitLinux: "ge-0-0-1",
		},
		{
			name: "vlan-tagged-with-kernel-child",
			extra: []string{
				"set interfaces bond0 vlan-tagging",
				"set interfaces bond0 unit 50 vlan-id 50 family inet address 10.0.50.1/24",
				"set security zones security-zone wan interfaces bond0.50",
				"set interfaces bond1 unit 0 family inet address 10.0.62.1/24",
				"set security zones security-zone plain interfaces bond1.0",
			},
			links:          map[string]int{"ge-0-0-1": 24, "ge-0-0-1.50": 25, "bond1": 30},
			wantZone:       "wan",
			wantUnitRow:    "bond0.50",
			wantUnitLinux:  "ge-0-0-1.50",
			wantChildIndex: 25,
		},
		{
			name: "vlan-tagged-logical-only-parent-bound",
			extra: []string{
				"set interfaces bond0 vlan-tagging",
				"set interfaces bond0 unit 50 vlan-id 50 family inet address 10.0.50.1/24",
				"set security zones security-zone wan interfaces bond0.50",
				"set interfaces bond1 unit 0 family inet address 10.0.62.1/24",
				"set security zones security-zone plain interfaces bond1.0",
			},
			// No ge-0-0-1.50 kernel VLAN child: bond0.50 must mint a logical-only
			// synthetic ifindex bound to parent ge-0-0-1 (24).
			links:         map[string]int{"ge-0-0-1": 24, "bond1": 30},
			wantZone:      "wan",
			wantUnitRow:   "bond0.50",
			wantUnitLinux: "ge-0-0-1.50",
			wantLogical:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prevLink := buildLinkSnapshot
			prevQueues := userspaceRXQueueCountFn
			t.Cleanup(func() {
				buildLinkSnapshot = prevLink
				userspaceRXQueueCountFn = prevQueues
			})
			buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
				if idx, ok := tc.links[linuxName]; ok {
					return idx, 1500, "02:bf:72:01:00:01", nil
				}
				return 0, 0, "", nil
			}
			userspaceRXQueueCountFn = func(string) int { return 2 }

			cfg := compileStructuralBondReth19437(t, tc.lenient, tc.extra...)
			snaps := buildInterfaceSnapshots(cfg)

			byName := make(map[string]InterfaceSnapshot, len(snaps))
			for _, s := range snaps {
				byName[s.Name] = s
			}

			base, ok := byName["bond0"]
			if !ok {
				t.Fatalf("missing bond0 base snapshot row")
			}
			if base.LinuxName != "ge-0-0-1" || base.Ifindex != 24 {
				t.Fatalf("bond0 base = (LinuxName=%q, Ifindex=%d), want (ge-0-0-1, 24)",
					base.LinuxName, base.Ifindex)
			}
			if base.EgressZone != tc.wantZone {
				t.Errorf("bond0 base EgressZone = %q, want %q", base.EgressZone, tc.wantZone)
			}

			if tc.wantUnitRow != "" {
				unitRow, ok := byName[tc.wantUnitRow]
				if !ok {
					t.Fatalf("missing %s unit snapshot row", tc.wantUnitRow)
				}
				if unitRow.LinuxName != tc.wantUnitLinux {
					t.Errorf("%s LinuxName = %q, want %q", tc.wantUnitRow, unitRow.LinuxName, tc.wantUnitLinux)
				}
				if unitRow.ParentLinuxName != "ge-0-0-1" || unitRow.ParentIfindex != 24 {
					t.Errorf("%s Parent = (%q, %d), want (ge-0-0-1, 24)",
						tc.wantUnitRow, unitRow.ParentLinuxName, unitRow.ParentIfindex)
				}
				if tc.wantLogical {
					if !unitRow.LogicalOnly || unitRow.Ifindex <= 0 {
						t.Errorf("%s = (LogicalOnly=%v, Ifindex=%d), want logical-only synthetic ifindex > 0",
							tc.wantUnitRow, unitRow.LogicalOnly, unitRow.Ifindex)
					}
				} else if tc.wantChildIndex > 0 {
					if unitRow.Ifindex != tc.wantChildIndex {
						t.Errorf("%s Ifindex = %d, want %d", tc.wantUnitRow, unitRow.Ifindex, tc.wantChildIndex)
					}
				} else if unitRow.Ifindex != 24 {
					t.Errorf("%s Ifindex = %d, want 24", tc.wantUnitRow, unitRow.Ifindex)
				}
			}

			// Member row shares ifindex 24 and must inherit EgressZone via coherent
			// structural RETH ownership.
			member, ok := byName["ge-0/0/1"]
			if !ok {
				t.Fatalf("missing ge-0/0/1 member row")
			}
			if member.EgressZone != tc.wantZone {
				t.Errorf("ge-0/0/1 EgressZone = %q, want %q", member.EgressZone, tc.wantZone)
			}

			// Negative control: plain non-RETH bond1 stays on "bond1" (30).
			plain, ok := byName["bond1"]
			if !ok {
				t.Fatalf("missing plain bond1 row")
			}
			if plain.LinuxName != "bond1" || plain.Ifindex != 30 {
				t.Errorf("plain bond1 = (%q, %d), want (bond1, 30)", plain.LinuxName, plain.Ifindex)
			}

			// buildUserspaceIngressIfindexes MUST include ge-0-0-1 (24) and bond1 (30).
			snap := &ConfigSnapshot{Interfaces: snaps}
			ingress := buildUserspaceIngressIfindexes(snap)
			if !slices.Contains(ingress, uint32(24)) {
				t.Fatalf("buildUserspaceIngressIfindexes = %v, missing physical member ge-0-0-1 (24)", ingress)
			}
			if !slices.Contains(ingress, uint32(30)) {
				t.Fatalf("buildUserspaceIngressIfindexes = %v, missing plain bond1 (30)", ingress)
			}

			// syncInterfaceAttachments MUST NOT detach XDP from ge-0-0-1 (24).
			m := New()
			var detaches []int
			t.Cleanup(dataplane.SetXDPTransitionSeamForTest(func(op string, ifindex int, _ bool) (bool, error) {
				if op == "detach" {
					detaches = append(detaches, ifindex)
				}
				return false, nil
			}))
			m.bpfShim.SetLinkForTest(24, &reconcilerLink10519{}, nil)
			m.bpfShim.SetLinkForTest(30, &reconcilerLink10519{}, nil)
			if err := m.syncInterfaceAttachments(&dataplane.CompileResult{}, snap); err != nil {
				t.Fatalf("syncInterfaceAttachments: %v", err)
			}
			if slices.Contains(detaches, 24) {
				t.Fatalf("syncInterfaceAttachments detached XDP from ge-0-0-1 (24); detaches=%v", detaches)
			}
			if _, attached := m.bpfShim.XDPLinks()[24]; !attached {
				t.Fatalf("ge-0-0-1 (24) lost its XDP link after syncInterfaceAttachments")
			}
		})
	}
}

// TestStructuralNonRethOwnerAsMemberFailsClosed19437 confirms that any
// unitless structural non-reth* RETH owner (carrying a redundancy-group, or
// owning either a local or remote-only member at RG 0) named as another RETH's
// member is rejected by strict commit AND fails closed on egress zone identity
// on the lenient path (matching #6722 cell O symmetrically on both HA nodes).
func TestStructuralNonRethOwnerAsMemberFailsClosed19437(t *testing.T) {
	cases := []struct {
		name      string
		lines     []string
		links     map[string]int
		checkSnap bool
	}{
		{
			name: "carrying-redundancy-group",
			lines: []string{
				"set chassis cluster cluster-id 1",
				"set chassis cluster authentication-key test-cluster-psk-19437",
				"set chassis cluster reth-count 2",
				"set chassis cluster no-private-rg-election",
				"set chassis cluster redundancy-group 1 node 0 priority 200",
				"set chassis cluster redundancy-group 1 node 1 priority 100",
				"set interfaces bond1 redundant-ether-options redundancy-group 1",
				"set interfaces bond1 gigether-options redundant-parent bond0",
				"set interfaces bond0 redundant-ether-options redundancy-group 1",
				"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
				"set security zones security-zone lan interfaces bond0",
			},
			links:     map[string]int{"bond1": 24},
			checkSnap: true,
		},
		{
			name: "rg0-owner-with-local-member",
			lines: []string{
				"set chassis cluster cluster-id 1",
				"set chassis cluster authentication-key test-cluster-psk-19437",
				"set chassis cluster reth-count 2",
				"set chassis cluster no-private-rg-election",
				"set chassis cluster redundancy-group 1 node 0 priority 200",
				"set chassis cluster redundancy-group 1 node 1 priority 100",
				"set interfaces ge-0/0/2 gigether-options redundant-parent bond1",
				"set interfaces bond1 gigether-options redundant-parent bond0",
				"set interfaces bond0 redundant-ether-options redundancy-group 1",
				"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
				"set security zones security-zone lan interfaces bond0",
			},
			links: map[string]int{"bond1": 24, "ge-0-0-2": 25},
		},
		{
			// Pins locality-independent HasRedundantMembers: on node 0, ge-7/0/1
			// is remote-only (ResolveRethBase("bond1") misses), so both bond0
			// and bond1 resolve onto netdev "bond1" (ifindex 24), yet bond1 is
			// still a structural RETH owner and must fail closed on both nodes.
			name: "rg0-owner-with-remote-only-member",
			lines: []string{
				"set chassis cluster cluster-id 1",
				"set chassis cluster authentication-key test-cluster-psk-19437",
				"set chassis cluster reth-count 2",
				"set chassis cluster no-private-rg-election",
				"set chassis cluster redundancy-group 1 node 0 priority 200",
				"set chassis cluster redundancy-group 1 node 1 priority 100",
				"set interfaces ge-7/0/1 gigether-options redundant-parent bond1",
				"set interfaces bond1 gigether-options redundant-parent bond0",
				"set interfaces bond0 redundant-ether-options redundancy-group 1",
				"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
				"set security zones security-zone lan interfaces bond0",
			},
			links:     map[string]int{"bond1": 24},
			checkSnap: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.CompileConfig(treeFromSet6722(t, tc.lines)); err == nil {
				t.Fatalf("precondition: strict CompileConfig admitted %s; commit gate must reject", tc.name)
			}
			cfg := compileWithStubbedLinks6722(t, tc.lines, tc.links, map[string]string{}, true)
			bond1 := cfg.Interfaces.Interfaces["bond1"]
			if egressMemberIsBarePort(cfg, "bond1", bond1) {
				t.Errorf("%s: egressMemberIsBarePort(bond1) = true, want false", tc.name)
			}
			if egressRethMemberOf(cfg, "bond1", "bond0") {
				t.Errorf("%s: egressRethMemberOf(bond1, bond0) = true, want false", tc.name)
			}
			if egressIdentitiesCohere(cfg, map[string]string{"bond1": "bond1", "bond0": "bond0"}) {
				t.Errorf("%s: egressIdentitiesCohere({bond1, bond0}) = true, want false", tc.name)
			}
			if tc.checkSnap {
				snaps := buildInterfaceSnapshots(cfg)
				assertEgressZone6722(t, snaps, 24, "",
					"a structural RETH owner is never a bare member port regardless of member locality")
			}
		})
	}

	// Positive control: a plain bare physical member of bond0 resolves "lan".
	ctlLines := []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key test-cluster-psk-19437",
		"set chassis cluster reth-count 2",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent bond0",
		"set interfaces bond0 redundant-ether-options redundancy-group 1",
		"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
		"set security zones security-zone lan interfaces bond0",
	}
	ctlCfg := compileWithStubbedLinks6722(t, ctlLines, map[string]int{"ge-0-0-1": 24}, map[string]string{}, true)
	if !egressMemberIsBarePort(ctlCfg, "ge-0/0/1", ctlCfg.Interfaces.Interfaces["ge-0/0/1"]) {
		t.Fatalf("positive control: egressMemberIsBarePort(ge-0/0/1) = false, want true")
	}
	if !egressRethMemberOf(ctlCfg, "ge-0/0/1", "bond0") {
		t.Fatalf("positive control: egressRethMemberOf(ge-0/0/1, bond0) = false, want true")
	}
	assertEgressZone6722(t, buildInterfaceSnapshots(ctlCfg), 24, "lan",
		"bare physical member of structural RETH bond0 must resolve lan")
}

// TestSnapshotLinuxNameDeclaredDottedUnitBesideStructuralReth19437 pins that
// snapshotLinuxName keeps a declared dotted interface (bond0.0) carrying a
// VLAN unit on its own netdev instead of splitting "bond0.0" through
// structural RETH bond0 (#8994, #19437).
func TestSnapshotLinuxNameDeclaredDottedUnitBesideStructuralReth19437(t *testing.T) {
	unit50 := &config.InterfaceUnit{Number: 50, VlanID: 50}
	bond0Dot0 := &config.InterfaceConfig{
		Name:  "bond0.0",
		Units: map[int]*config.InterfaceUnit{50: unit50},
	}
	cfg := &config.Config{
		Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{NodeID: 0}},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "bond0"},
				"bond0":    {Name: "bond0", RedundancyGroup: 1},
				"bond0.0":  bond0Dot0,
			},
		},
	}
	if got := snapshotLinuxName(cfg, "bond0.0", bond0Dot0, nil); got != "bond0.0" {
		t.Errorf("snapshotLinuxName(bond0.0, nil) = %q, want bond0.0", got)
	}
	if got := snapshotLinuxName(cfg, "bond0.0", bond0Dot0, unit50); got != "bond0.0.50" {
		t.Errorf("snapshotLinuxName(bond0.0, unit 50) = %q, want bond0.0.50", got)
	}
}
