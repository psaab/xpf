package config

import (
	"slices"
	"testing"
)

func structuralRethFixture19437() *Config {
	return &Config{
		Chassis: ChassisConfig{Cluster: &ClusterConfig{NodeID: 0}},
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "bond0"},
				"ge-7/0/1": {Name: "ge-7/0/1", RedundantParent: "bond0"},
				"bond0": {
					Name:            "bond0",
					RedundancyGroup: 1,
					MTU:             9000,
					Units: map[int]*InterfaceUnit{
						0:  {Number: 0, VlanID: 0, Addresses: []string{"10.0.61.1/24"}},
						5:  {Number: 5, VlanID: 0, Addresses: []string{"10.0.65.1/24"}},
						50: {Number: 50, VlanID: 50, Addresses: []string{"10.0.50.1/24"}},
						80: {Number: 80, VlanID: 180, Addresses: []string{"10.0.80.1/24"}},
					},
				},
				// Negative control: plain interface not named as any member's
				// redundant-parent must resolve to its own netdev.
				"bond1": {
					Name: "bond1",
					MTU:  1500,
					Units: map[int]*InterfaceUnit{
						0:  {Number: 0, VlanID: 0, Addresses: []string{"10.0.62.1/24"}},
						50: {Number: 50, VlanID: 50, Addresses: []string{"10.0.52.1/24"}},
					},
				},
			},
		},
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"lan":   {Name: "lan", Interfaces: []string{"bond0.0"}},
				"wan":   {Name: "wan", Interfaces: []string{"bond0.50"}},
				"plain": {Name: "plain", Interfaces: []string{"bond1.0"}},
			},
		},
	}
}

func TestStructuralNonRethKernelNameResolvers19437(t *testing.T) {
	cfg := structuralRethFixture19437()

	// ResolveKernelIfName: bare, untagged unit 0, nonzero untagged unit, and
	// VLAN-tagged units all resolve onto the local physical member; plain bond1
	// stays bond1.
	for _, tc := range []struct {
		ref, want string
	}{
		{"bond0", "ge-0-0-1"},
		{"bond0.0", "ge-0-0-1"},
		{"bond0.5", "ge-0-0-1.5"},
		{"bond0.50", "ge-0-0-1.50"},
		{"bond0.80", "ge-0-0-1.180"},
		{"bond1", "bond1"},
		{"bond1.0", "bond1"},
		{"bond1.50", "bond1.50"},
	} {
		if got := cfg.ResolveKernelIfName(tc.ref); got != tc.want {
			t.Errorf("node 0: ResolveKernelIfName(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}

	// Node 1 selects its own slot-7 member.
	cfg.Chassis.Cluster.NodeID = 1
	for _, tc := range []struct {
		ref, want string
	}{
		{"bond0", "ge-7-0-1"},
		{"bond0.0", "ge-7-0-1"},
		{"bond0.50", "ge-7-0-1.50"},
		{"bond1", "bond1"},
	} {
		if got := cfg.ResolveKernelIfName(tc.ref); got != tc.want {
			t.Errorf("node 1: ResolveKernelIfName(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}

	// Remote-only member on node 0 stays unresolved (bond0), never binds peer port.
	delete(cfg.Interfaces.Interfaces, "ge-0/0/1")
	cfg.Chassis.Cluster.NodeID = 0
	for _, tc := range []struct {
		ref, want string
	}{
		{"bond0", "bond0"},
		{"bond0.0", "bond0"},
		{"bond0.50", "bond0.50"},
	} {
		if got := cfg.ResolveKernelIfName(tc.ref); got != tc.want {
			t.Errorf("remote-only: ResolveKernelIfName(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}

	// Declared dotted interface name (bond0.0) carrying a VLAN unit 50 beside
	// structural RETH bond0 keeps its own whole-device identity across bare,
	// unit, junos-host, and RI-member resolvers unless a member explicitly names
	// bond0.0 (#8994, #19437).
	dottedCfg := structuralRethFixture19437()
	dottedUnit50 := &InterfaceUnit{Number: 50, VlanID: 50}
	dottedCfg.Interfaces.Interfaces["bond0.0"] = &InterfaceConfig{
		Name:  "bond0.0",
		Units: map[int]*InterfaceUnit{50: dottedUnit50},
	}
	if got := dottedCfg.ResolveKernelIfName("bond0.0"); got != "bond0.0" {
		t.Errorf("declared dotted bond0.0: ResolveKernelIfName = %q, want bond0.0", got)
	}
	if got := dottedCfg.ResolveKernelIfName("bond0.0.50"); got != "bond0.0.50" {
		t.Errorf("declared dotted bond0.0.50: ResolveKernelIfName = %q, want bond0.0.50", got)
	}
	if got := junosHostLinuxNameWith(dottedCfg, "bond0.0", dottedUnit50, dottedCfg.TunnelNameMap()); got != "bond0.0.50" {
		t.Errorf("declared dotted bond0.0 unit 50: junosHostLinuxNameWith = %q, want bond0.0.50", got)
	}
	if got := LogicalUnitDeviceKeyForRef(dottedCfg, "bond0.0"); got != "bond0.0" {
		t.Errorf("declared dotted bond0.0: LogicalUnitDeviceKeyForRef = %q, want bond0.0", got)
	}
	if got := LogicalUnitDeviceKeyForRef(dottedCfg, "bond0.0.50"); got != "bond0.0.50" {
		t.Errorf("declared dotted bond0.0.50: LogicalUnitDeviceKeyForRef = %q, want bond0.0.50", got)
	}

	// Linux-spelled unit ref to a slash-named structural RETH owner resolves via
	// the declared stanza key on both ResolveKernelIfName and
	// LogicalUnitDeviceKeyForRef (#9815, #19437).
	slashCfg := &Config{
		Chassis: ChassisConfig{Cluster: &ClusterConfig{NodeID: 0}},
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "ae-0/0/0"},
				"ae-0/0/0": {
					Name:            "ae-0/0/0",
					RedundancyGroup: 1,
					Units: map[int]*InterfaceUnit{
						50: {Number: 50, VlanID: 50},
					},
				},
			},
		},
	}
	if got := slashCfg.ResolveKernelIfName("ae-0-0-0.50"); got != "ge-0-0-1.50" {
		t.Errorf("Linux-spelled slash RETH: ResolveKernelIfName(ae-0-0-0.50) = %q, want ge-0-0-1.50", got)
	}
	if got := LogicalUnitDeviceKeyForRef(slashCfg, "ae-0-0-0.50"); got != "ge-0-0-1.50" {
		t.Errorf("Linux-spelled slash RETH: LogicalUnitDeviceKeyForRef(ae-0-0-0.50) = %q, want ge-0-0-1.50", got)
	}
}

func TestStructuralNonRethJunosHostAndRIMemberResolvers19437(t *testing.T) {
	cfg := structuralRethFixture19437()

	// junosHostLinuxNameWith: bare, unit 0, nonzero untagged, and VLAN-tagged.
	tunMap := cfg.TunnelNameMap()
	bond0 := cfg.Interfaces.Interfaces["bond0"]
	for _, tc := range []struct {
		name string
		unit *InterfaceUnit
		want string
	}{
		{"bond0", nil, "ge-0-0-1"},
		{"bond0", bond0.Units[0], "ge-0-0-1"},
		{"bond0", bond0.Units[5], "ge-0-0-1.5"},
		{"bond0", bond0.Units[50], "ge-0-0-1.50"},
		{"bond0", bond0.Units[80], "ge-0-0-1.180"},
		{"bond1", nil, "bond1"},
		{"bond1", cfg.Interfaces.Interfaces["bond1"].Units[0], "bond1"},
		{"bond1", cfg.Interfaces.Interfaces["bond1"].Units[50], "bond1.50"},
	} {
		if got := junosHostLinuxNameWith(cfg, tc.name, tc.unit, tunMap); got != tc.want {
			t.Errorf("junosHostLinuxNameWith(%q, unit=%v) = %q, want %q", tc.name, tc.unit, got, tc.want)
		}
	}

	// JunosHostZoneIngressNetdevs: bare-zoned bond0 must scope to ge-0-0-1,
	// never nonexistent "bond0".
	bareCfg := structuralRethFixture19437()
	bareCfg.Security.Zones = map[string]*ZoneConfig{
		"lan":   {Name: "lan", Interfaces: []string{"bond0"}},
		"plain": {Name: "plain", Interfaces: []string{"bond1"}},
	}
	netdevs := JunosHostZoneIngressNetdevs(bareCfg)
	if !slices.Contains(netdevs["lan"], "ge-0-0-1") || slices.Contains(netdevs["lan"], "bond0") {
		t.Errorf("JunosHostZoneIngressNetdevs[lan] = %v, want ge-0-0-1 and not bond0", netdevs["lan"])
	}
	if !slices.Contains(netdevs["plain"], "bond1") {
		t.Errorf("JunosHostZoneIngressNetdevs[plain] = %v, want bond1", netdevs["plain"])
	}

	// Routing-instance member device keys (LogicalUnitDeviceKeyForRef +
	// RoutingInstanceMemberDeviceKeys): bare, unit 0, VLAN-tagged, trailing
	// dot, malformed suffix inert, and plain bond1 control.
	for _, tc := range []struct {
		ref, want string
	}{
		{"bond0", "ge-0-0-1"},
		{"bond0.0", "ge-0-0-1"},
		{"bond0.5", "ge-0-0-1.5"},
		{"bond0.50", "ge-0-0-1.50"},
		{"bond0.80", "ge-0-0-1.180"},
		{"bond0.", "ge-0-0-1"},
		{"bond0.foo", "bond0.foo"},
		{"bond1", "bond1"},
		{"bond1.0", "bond1"},
		{"bond1.50", "bond1.50"},
	} {
		if got := LogicalUnitDeviceKeyForRef(cfg, tc.ref); got != tc.want {
			t.Errorf("LogicalUnitDeviceKeyForRef(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}
	riKeys := RoutingInstanceMemberDeviceKeys(cfg, tunMap, "bond0.50")
	if len(riKeys) != 1 || riKeys[0].LinuxName != "ge-0-0-1.50" {
		t.Errorf("RoutingInstanceMemberDeviceKeys(bond0.50) = %+v, want LinuxName ge-0-0-1.50", riKeys)
	}
	bareRIKeys := RoutingInstanceMemberDeviceKeys(cfg, tunMap, "bond0")
	if len(bareRIKeys) == 0 || bareRIKeys[0].LinuxName != "ge-0-0-1" {
		t.Errorf("RoutingInstanceMemberDeviceKeys(bond0) = %+v, want base LinuxName ge-0-0-1", bareRIKeys)
	}
}

func TestStructuralNonRethRxMTUAndSessionTable19437(t *testing.T) {
	cfg := structuralRethFixture19437()

	// userspaceRxMTUBoundParents: bind target is ge-0-0-1 and its MTU stanza
	// comes from bond0 (MTU 9000), not ge-0/0/1 (MTU 0).
	parents := userspaceRxMTUBoundParents(cfg)
	got, ok := parents["ge-0-0-1"]
	if !ok {
		t.Fatalf("userspaceRxMTUBoundParents missing ge-0-0-1; got %+v", parents)
	}
	if got.Parent != "bond0" || got.MTU != 9000 {
		t.Errorf("userspaceRxMTUBoundParents[ge-0-0-1] = %+v, want Parent=bond0 MTU=9000", got)
	}
	if plain, ok := parents["bond1"]; !ok || plain.Parent != "bond1" || plain.MTU != 1500 {
		t.Errorf("userspaceRxMTUBoundParents[bond1] = %+v (ok=%v), want Parent=bond1 MTU=1500", plain, ok)
	}

	// SessionIfaceTableFor: remove the extra untagged unit 5 so {parentIdx, 0}
	// is uniquely claimed by unit 0, then verify {24, 0} -> "bond0" and
	// {24, 50} -> "bond0.50".
	sessionCfg := structuralRethFixture19437()
	delete(sessionCfg.Interfaces.Interfaces["bond0"].Units, 5)
	ifindexes := map[string]int{
		"ge-0-0-1":    24,
		"ge-0-0-1.50": 25,
		"bond1":       30,
		"bond1.50":    31,
	}
	table := SessionIfaceTableFor(sessionCfg, func(name string) (int, error) {
		return ifindexes[name], nil
	})
	if got := table.Names[SessionIfaceKey{Ifindex: 24, VlanID: 0}]; got != "bond0" {
		t.Errorf("SessionIfaceTable[{24,0}] = %q, want bond0", got)
	}
	if got := table.Names[SessionIfaceKey{Ifindex: 24, VlanID: 50}]; got != "bond0.50" {
		t.Errorf("SessionIfaceTable[{24,50}] = %q, want bond0.50", got)
	}
	if got := table.Names[SessionIfaceKey{Ifindex: 30, VlanID: 0}]; got != "bond1" {
		t.Errorf("SessionIfaceTable[{30,0}] = %q, want bond1", got)
	}
}

func TestResolveRethBaseParityAndZeroAlloc19437(t *testing.T) {
	// nil config safety.
	var nilCfg *Config
	if got, ok := nilCfg.ResolveRethBase("bond0"); ok || got != "bond0" {
		t.Errorf("nil ResolveRethBase(bond0) = (%q, %v), want (bond0, false)", got, ok)
	}
	if nilCfg.HasRedundantMembers("bond0") {
		t.Errorf("nil HasRedundantMembers(bond0) = true, want false")
	}

	// Score-2 local member beats score-1 slotless; lexical tie-break picks
	// ge-0/0/1 over ge-0/0/2; single-node (Cluster == nil) keeps slot-7 member;
	// self-parent does not count as an external member in HasRedundantMembers.
	cfg := &Config{
		Chassis: ChassisConfig{Cluster: &ClusterConfig{NodeID: 0}},
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"eth0":       {Name: "eth0", RedundantParent: "bond0"},
				"ge-0/0/2":   {Name: "ge-0/0/2", RedundantParent: "bond0"},
				"ge-0/0/1":   {Name: "ge-0/0/1", RedundantParent: "bond0"},
				"ge-7/0/1":   {Name: "ge-7/0/1", RedundantParent: "bondRemote"},
				"selfparent": {Name: "selfparent", RedundantParent: "selfparent"},
				"bond0":      {Name: "bond0", RedundancyGroup: 1},
				"bondRemote": {Name: "bondRemote", RedundancyGroup: 2},
				"bondPlain":  {Name: "bondPlain"},
			},
		},
	}

	rethMap := cfg.RethToPhysical()
	for _, name := range []string{"bond0", "bondRemote", "selfparent", "bondPlain", "missing"} {
		wantPhys, wantOK := rethMap[name]
		gotPhys, gotOK := cfg.ResolveRethBase(name)
		if !wantOK {
			wantPhys = name
		}
		if gotPhys != wantPhys || gotOK != wantOK {
			t.Errorf("node 0 parity ResolveRethBase(%q) = (%q, %v), want (%q, %v)",
				name, gotPhys, gotOK, wantPhys, wantOK)
		}
	}
	if got, ok := cfg.ResolveRethBase("bond0"); !ok || got != "ge-0/0/1" {
		t.Fatalf("bond0 = (%q, %v), want (ge-0/0/1, true) via score-2 + lexical tie-break", got, ok)
	}
	// Locality-independent HasRedundantMembers returns true for bondRemote on node 0,
	// false for selfparent and bondPlain.
	if !cfg.HasRedundantMembers("bond0") {
		t.Error("HasRedundantMembers(bond0) = false, want true")
	}
	if !cfg.HasRedundantMembers("bondRemote") {
		t.Error("HasRedundantMembers(bondRemote) = false on node 0, want true (locality-independent)")
	}
	if cfg.HasRedundantMembers("selfparent") {
		t.Error("HasRedundantMembers(selfparent) = true, want false")
	}
	if cfg.HasRedundantMembers("bondPlain") {
		t.Error("HasRedundantMembers(bondPlain) = true, want false")
	}

	// Single-node (Chassis.Cluster == nil): slot-7 member resolves.
	singleNode := &Config{Interfaces: cfg.Interfaces}
	if got, ok := singleNode.ResolveRethBase("bondRemote"); !ok || got != "ge-7/0/1" {
		t.Errorf("single-node ResolveRethBase(bondRemote) = (%q, %v), want (ge-7/0/1, true)", got, ok)
	}

	// Zero-allocation invariant for both helpers.
	if allocs := testing.AllocsPerRun(100, func() {
		_, _ = cfg.ResolveRethBase("bond0")
	}); allocs != 0 {
		t.Errorf("ResolveRethBase allocated %.1f allocs/run, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_ = cfg.HasRedundantMembers("bondRemote")
	}); allocs != 0 {
		t.Errorf("HasRedundantMembers allocated %.1f allocs/run, want 0", allocs)
	}
}

func TestValidateRethMemberStrictRejectsStructuralOwnerAsMember19437(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
	}{
		{
			name: "structural-rg-owner-as-member",
			lines: []string{
				"set interfaces bond1 redundant-ether-options redundancy-group 1",
				"set interfaces bond1 gigether-options redundant-parent bond0",
				"set interfaces bond0 redundant-ether-options redundancy-group 1",
				"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
			},
		},
		{
			name: "rg0-structural-owner-with-local-member-as-member",
			lines: []string{
				"set interfaces ge-0/0/2 gigether-options redundant-parent bond1",
				"set interfaces bond1 gigether-options redundant-parent bond0",
				"set interfaces bond0 redundant-ether-options redundancy-group 1",
				"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
			},
		},
		{
			name: "rg0-structural-owner-with-remote-only-member-as-member",
			lines: []string{
				"set interfaces ge-7/0/1 gigether-options redundant-parent bond1",
				"set interfaces bond1 gigether-options redundant-parent bond0",
				"set interfaces bond0 redundant-ether-options redundancy-group 1",
				"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := buildTree(t, rethRGGateLines(tc.lines...))
			if cfg, err := CompileConfig(tree); err == nil {
				t.Fatalf("strict CompileConfig must reject %s; got nil error (warnings=%v)", tc.name, cfg.Warnings)
			} else if !stringContainsAll(err.Error(), "is a redundant-ethernet interface", "bond1") {
				t.Fatalf("strict error = %q, want structural RETH member diagnostic naming bond1", err.Error())
			}
			lcfg, lerr := CompileConfigLenient(tree)
			if lerr != nil {
				t.Fatalf("lenient CompileConfigLenient must not brick %s: %v", tc.name, lerr)
			}
			if !warningsContain(lcfg.Warnings, "is a redundant-ethernet interface") {
				t.Fatalf("lenient compile must warn on %s; warnings=%v", tc.name, lcfg.Warnings)
			}
		})
	}

	// Positive control: a plain bare physical member commits cleanly.
	ctlTree := buildTree(t, rethRGGateLines(
		"set interfaces ge-0/0/1 gigether-options redundant-parent bond0",
		"set interfaces bond0 redundant-ether-options redundancy-group 1",
		"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
	))
	if _, err := CompileConfig(ctlTree); err != nil {
		t.Fatalf("positive control bare physical member of bond0 must commit cleanly: %v", err)
	}
}

func TestInterfaceMonitorPeerOfStructuralRethCommits19437(t *testing.T) {
	// Per-node HA effective config on node 0: only local member ge-0/0/1 is
	// declared under structural RETH bond0; RG 1 monitors peer port ge-7/0/1.
	lines := rethRGGateLines(
		"set chassis cluster redundancy-group 1 interface-monitor ge-7/0/1 weight 255",
		"set interfaces ge-0/0/1 gigether-options redundant-parent bond0",
		"set interfaces bond0 redundant-ether-options redundancy-group 1",
		"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
	)
	if _, err := CompileConfig(buildTree(t, lines)); err != nil {
		t.Fatalf("peer-slot interface-monitor ge-7/0/1 for structural RETH bond0 must commit cleanly: %v", err)
	}

	// Negative control: wrong-tail peer port ge-7/0/99 beside ge-0/0/1 -> bond0
	// remains rejected as an undeclared typo.
	typoLines := rethRGGateLines(
		"set chassis cluster redundancy-group 1 interface-monitor ge-7/0/99 weight 255",
		"set interfaces ge-0/0/1 gigether-options redundant-parent bond0",
		"set interfaces bond0 redundant-ether-options redundancy-group 1",
		"set interfaces bond0 unit 0 family inet address 10.0.61.1/24",
	)
	if _, err := CompileConfig(buildTree(t, typoLines)); err == nil {
		t.Fatalf("wrong-tail interface-monitor ge-7/0/99 must still be rejected")
	}
}
