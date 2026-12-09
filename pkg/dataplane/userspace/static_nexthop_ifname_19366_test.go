package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// TestStaticNextHopIfNameUserspaceFRRParity19366 verifies that static-route
// next-hop interfaces in Junos unit spelling (including unit != vlan-id and
// RETH unit != vlan-id) resolve to the exact same kernel device in FRR's
// ResolveKernelIfName and the userspace snapshot route/interface builders,
// including cross-spelled Linux-base unit references (#19366).
func TestStaticNextHopIfNameUserspaceFRRParity19366(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, l := range []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key test-cluster-psk-19366-us",
		"set chassis cluster reth-count 2",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24",
		"set interfaces ge-0/0/1 unit 100 vlan-id 50 family inet address 10.50.0.1/24",
		"set interfaces ge-0/0/3 vlan-tagging",
		"set interfaces ge-0/0/3 unit 0 vlan-id 100 family inet address 10.100.0.1/24",
		"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 unit 0 family inet address 10.2.0.1/24",
		"set interfaces reth0 unit 100 vlan-id 50 family inet address 10.52.0.1/24",
		"set interfaces eth0.0 unit 0 family inet address 10.10.0.1/24",
		"set routing-options static route 10.60.0.0/16 next-hop 10.1.0.254 interface ge-0/0/1.0",
		"set routing-options static route 10.61.0.0/16 next-hop 10.50.0.254 interface ge-0/0/1.100",
		"set routing-options static route 10.62.0.0/16 next-hop 10.100.0.254 interface ge-0/0/3.0",
		"set routing-options static route 10.63.0.0/16 next-hop 10.52.0.254 interface reth0.100",
		"set routing-options static route 10.64.0.0/16 next-hop 10.50.0.254 interface ge-0-0-1.100",
		"set routing-options static route 10.65.0.0/16 next-hop 10.10.0.254 interface eth0.0",
	} {
		path, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		tree.SetPath(path)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	// Build InterfaceSnapshot entries mirroring buildInterfaceSnapshots using
	// snapshotLinuxName, then verify FRR ResolveKernelIfName agrees on every
	// unit's kernel LinuxName and buildRouteSnapshots binds every static route
	// next-hop to an interface name present in Rust's name_to_ifindex or
	// linux_to_ifindex maps.
	type unitSpec struct {
		base    string
		unitNum int
		ref     string
		ifindex int
		wantDev string
	}
	specs := []unitSpec{
		{"ge-0/0/1", 0, "ge-0/0/1.0", 11, "ge-0-0-1"},
		{"ge-0/0/1", 100, "ge-0/0/1.100", 12, "ge-0-0-1.50"},
		{"ge-0/0/3", 0, "ge-0/0/3.0", 13, "ge-0-0-3.100"},
		{"reth0", 0, "reth0.0", 14, "ge-0-0-2"},
		{"reth0", 100, "reth0.100", 15, "ge-0-0-2.50"},
	}
	interfaces := []InterfaceSnapshot{
		{Name: "eth0.0", LinuxName: "eth0.0", Ifindex: 16},
	}
	nameToDev := map[string]string{"eth0.0": "eth0.0"}
	linuxToDev := map[string]string{"eth0.0": "eth0.0"}
	for _, sp := range specs {
		ifc := cfg.Interfaces.Interfaces[sp.base]
		if ifc == nil || ifc.Units[sp.unitNum] == nil {
			t.Fatalf("missing %s unit %d", sp.base, sp.unitNum)
		}
		snapLinux := snapshotLinuxName(cfg, sp.base, ifc, ifc.Units[sp.unitNum])
		frrLinux := cfg.ResolveKernelIfName(sp.ref)
		if snapLinux != sp.wantDev || frrLinux != sp.wantDev {
			t.Fatalf("%s: snapshotLinuxName=%q ResolveKernelIfName=%q, want %q", sp.ref, snapLinux, frrLinux, sp.wantDev)
		}
		interfaces = append(interfaces, InterfaceSnapshot{
			Name:      sp.ref,
			LinuxName: snapLinux,
			Ifindex:   sp.ifindex,
		})
		nameToDev[sp.ref] = snapLinux
		linuxToDev[snapLinux] = snapLinux
	}

	routes, _, err := buildRouteSnapshots(cfg, interfaces, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}
	wantByDest := map[string]struct {
		wantNH  string
		wantDev string
	}{
		"10.60.0.0/16": {"10.1.0.254@ge-0/0/1.0", "ge-0-0-1"},
		"10.61.0.0/16": {"10.50.0.254@ge-0/0/1.100", "ge-0-0-1.50"},
		"10.62.0.0/16": {"10.100.0.254@ge-0/0/3.0", "ge-0-0-3.100"},
		"10.63.0.0/16": {"10.52.0.254@reth0.100", "ge-0-0-2.50"},
		"10.64.0.0/16": {"10.50.0.254@ge-0/0/1.100", "ge-0-0-1.50"},
		"10.65.0.0/16": {"10.10.0.254@eth0.0", "eth0.0"},
	}
	seen := make(map[string]bool, len(wantByDest))
	for _, r := range routes {
		want, ok := wantByDest[r.Destination]
		if !ok {
			continue
		}
		seen[r.Destination] = true
		if len(r.NextHops) != 1 || r.NextHops[0] != want.wantNH {
			t.Fatalf("route %s NextHops = %v, want [%s]", r.Destination, r.NextHops, want.wantNH)
		}
		// Simulate Rust resolve_ifindex(name, names, linux_names): verify the
		// emitted @<iface> resolves to the exact same kernel device as FRR.
		atIdx := len(r.NextHops[0])
		for i := 0; i < len(r.NextHops[0]); i++ {
			if r.NextHops[0][i] == '@' {
				atIdx = i
				break
			}
		}
		ifaceTok := r.NextHops[0][atIdx+1:]
		gotDev := nameToDev[ifaceTok]
		if gotDev == "" {
			gotDev = linuxToDev[ifaceTok]
		}
		if gotDev != want.wantDev {
			t.Errorf("route %s @%s resolves to userspace device %q, want FRR device %q", r.Destination, ifaceTok, gotDev, want.wantDev)
		}
	}
	for dest := range wantByDest {
		if !seen[dest] {
			t.Errorf("missing route snapshot for %s", dest)
		}
	}
}

// TestStaticNextHopIfNameOverlapAndMeaningParity19366 pins Seat 2's two
// invariants:
//  1. Overlapping unit numbers and VLAN IDs (unit 50 vlan-id 99 and unit 100
//     vlan-id 50) must NOT short-circuit on unit LinuxName: `ge-0-0-1.50`
//     resolves to unit 50 (`ge-0/0/1.50` / `ge-0-0-1.99`) matching FRR, while
//     `ge-0-0-1.100` resolves to unit 100 (`ge-0/0/1.100` / `ge-0-0-1.50`).
//     Returning the live unit's snapshot Name also prevents double-resolution
//     in routeNextHopMeaningOf(..., configSide=true), preserving suppressed
//     learned-route MTU propagation.
//  2. An Ifindex:0 colliding row must not shadow a live unit row; unmodeled
//     `.0` refs collapse to the live base row matching FRR; cross-spelled GRE
//     interface-only next-hops (`gr-0-0-0.1` -> `gr-0-0-0u1`) resolve to the
//     live unit row.
func TestStaticNextHopIfNameOverlapAndMeaningParity19366(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, l := range []string{
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 50 vlan-id 99 family inet address 10.99.0.1/24",
		"set interfaces ge-0/0/1 unit 100 vlan-id 50 family inet address 10.50.0.1/24",
		"set interfaces ge-0/0/4 description base-without-unit-zero",
		"set interfaces gr-0/0/0 unit 1 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 1 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/0 unit 1 tunnel destination 198.51.100.2",
		"set interfaces gr-0/0/0 unit 1 family inet address 169.254.11.1/30",
		"set routing-options static route 10.199.0.0/16 next-hop 10.99.0.254 interface ge-0-0-1.50",
		"set routing-options static route 10.150.0.0/16 next-hop 10.50.0.254 interface ge-0-0-1.100",
		"set routing-options static route 10.140.0.0/16 next-hop 10.4.0.254 interface ge-0/0/4.0",
		"set routing-options static route 10.130.0.0/16 next-hop gr-0-0-0.1",
	} {
		path, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		tree.SetPath(path)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	// Verify FRR's canonical resolver answers before checking userspace parity.
	if got := cfg.ResolveKernelIfName("ge-0-0-1.50"); got != "ge-0-0-1.99" {
		t.Fatalf("ResolveKernelIfName(ge-0-0-1.50) = %q, want ge-0-0-1.99", got)
	}
	if got := cfg.ResolveKernelIfName("ge-0-0-1.100"); got != "ge-0-0-1.50" {
		t.Fatalf("ResolveKernelIfName(ge-0-0-1.100) = %q, want ge-0-0-1.50", got)
	}
	if got := cfg.ResolveKernelIfName("gr-0-0-0.1"); got != "gr-0-0-0u1" {
		t.Fatalf("ResolveKernelIfName(gr-0-0-0.1) = %q, want gr-0-0-0u1", got)
	}

	interfaces := []InterfaceSnapshot{
		// Colliding Ifindex:0 row must never shadow the live unit on ge-0-0-1.50.
		{Name: "stale.50", IsUnit: true, LinuxName: "ge-0-0-1.50", Ifindex: 0},
		{Name: "ge-0/0/1", LinuxName: "ge-0-0-1", Ifindex: 10},
		{Name: "ge-0/0/1.50", IsUnit: true, LinuxName: "ge-0-0-1.99", Ifindex: 11},
		{Name: "ge-0/0/1.100", IsUnit: true, LinuxName: "ge-0-0-1.50", Ifindex: 12},
		{Name: "ge-0/0/4", LinuxName: "ge-0-0-4", Ifindex: 14},
		{Name: "gr-0/0/0.1", IsUnit: true, LinuxName: "gr-0-0-0u1", Ifindex: 21},
	}

	routes, _, err := buildRouteSnapshots(cfg, interfaces, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}

	byDest := make(map[string]RouteSnapshot, len(routes))
	for _, r := range routes {
		byDest[r.Destination] = r
	}

	wantNH := map[string]struct {
		nh          string
		kernelIface string
		wrongIface  string
	}{
		"10.199.0.0/16": {"10.99.0.254@ge-0/0/1.50", "10.99.0.254@ge-0-0-1.99", "10.99.0.254@ge-0-0-1.50"},
		"10.150.0.0/16": {"10.50.0.254@ge-0/0/1.100", "10.50.0.254@ge-0-0-1.50", "10.50.0.254@ge-0-0-1.99"},
		"10.140.0.0/16": {"10.4.0.254@ge-0/0/4", "10.4.0.254@ge-0-0-4", "10.4.0.254@ge-0-0-1"},
		"10.130.0.0/16": {"@gr-0/0/0.1", "@gr-0-0-0u1", "@gr-0-0-0"},
	}
	for dest, want := range wantNH {
		got, ok := byDest[dest]
		if !ok {
			t.Fatalf("missing route snapshot for %s", dest)
		}
		if len(got.NextHops) != 1 || got.NextHops[0] != want.nh {
			t.Fatalf("route %s NextHops = %v, want [%s]", dest, got.NextHops, want.nh)
		}
		// Verify routeNextHopsMatchByMeaning agrees with the kernel-learned
		// device (no double-resolution) and disagrees with the overlapping VLAN.
		if !routeNextHopsMatchByMeaning(cfg, got.NextHops, []string{want.kernelIface}) {
			t.Errorf("route %s: routeNextHopsMatchByMeaning(%v, [%s]) = false, want true", dest, got.NextHops, want.kernelIface)
		}
		if routeNextHopsMatchByMeaning(cfg, got.NextHops, []string{want.wrongIface}) {
			t.Errorf("route %s: routeNextHopsMatchByMeaning(%v, [%s]) = true, want false", dest, got.NextHops, want.wrongIface)
		}
	}

	// Drive the real production addLearnedRouteSnapshots path via
	// learnedRouteImportFn to verify suppressed learned-route MTU propagation
	// survives with zero double-resolution in routeNextHopMeaningOf.
	prevImport := learnedRouteImportFn
	t.Cleanup(func() { learnedRouteImportFn = prevImport })
	learnedRouteImportFn = func([]int) ([]routing.LearnedRoute, error) {
		return []routing.LearnedRoute{
			{
				TableID:     learnedRouteMainTableID,
				Family:      netlink.FAMILY_V4,
				Destination: "10.199.0.0/16",
				Protocol:    "static",
				NextHops:    []string{"10.99.0.254@ge-0-0-1.99"},
				MTU:         1420,
			},
			{
				TableID:     learnedRouteMainTableID,
				Family:      netlink.FAMILY_V4,
				Destination: "10.150.0.0/16",
				Protocol:    "static",
				NextHops:    []string{"10.50.0.254@ge-0-0-1.50"},
				MTU:         1400,
			},
		}, nil
	}
	routesWithMTU, _, err := buildRouteSnapshots(cfg, interfaces, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots(with learned MTU): %v", err)
	}
	mtuByDest := make(map[string]int, len(routesWithMTU))
	for _, r := range routesWithMTU {
		if r.Destination == "10.199.0.0/16" || r.Destination == "10.150.0.0/16" {
			mtuByDest[r.Destination] = r.MTU
		}
	}
	if mtuByDest["10.199.0.0/16"] != 1420 {
		t.Errorf("10.199.0.0/16 MTU = %d, want 1420 (propagated from suppressed ge-0-0-1.99 learned route)", mtuByDest["10.199.0.0/16"])
	}
	if mtuByDest["10.150.0.0/16"] != 1400 {
		t.Errorf("10.150.0.0/16 MTU = %d, want 1400 (propagated from suppressed ge-0-0-1.50 learned route)", mtuByDest["10.150.0.0/16"])
	}
}

// TestStaticNextHopIfNameVRFAndDashDottedReth19366 pins two edge cases from
// #19366 hostile review:
//  1. VRF routing-instance static routes resolve cross-spelled Junos unit
//     next-hop interfaces (`ge-0-0-1.100` -> `ge-0/0/1.100` / `ge-0-0-1.50`)
//     into the VRF's table snapshot identically to the default table.
//  2. Dash-spelled reference to a slash-named declared dotted structural RETH
//     (`ge-0-0-9.0` -> declared `ge-0/0/9.0` with member `ge-0/0/3`) resolves
//     directly to the live physical member snapshot row (`ge-0/0/3`) without
//     falling through to unit-parsing `ge-0-0-9`, while declared dotted
//     non-RETH `ge-0-0-5.100` alongside `ge-0/0/5 unit 100 vlan-id 50` stays
//     on `ge-0/0/5.100` matching FRR.
func TestStaticNextHopIfNameVRFAndDashDottedReth19366(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, l := range []string{
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 100 vlan-id 50 family inet address 10.50.0.1/24",
		"set routing-instances tenant-vrf instance-type virtual-router",
		"set routing-instances tenant-vrf interface ge-0/0/1.100",
		"set routing-instances tenant-vrf routing-options static route 10.220.0.0/16 next-hop 10.50.0.254 interface ge-0-0-1.100",
	} {
		path, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		tree.SetPath(path)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	// Add declared dotted structural RETH ge-0/0/9.0 -> ge-0/0/3 and declared
	// dotted non-RETH ge-0/0/5.100 alongside ge-0/0/5 unit 100 vlan-id 50.
	cfg.Interfaces.Interfaces["ge-0/0/3"] = &config.InterfaceConfig{
		Name:            "ge-0/0/3",
		RedundantParent: "ge-0/0/9.0",
	}
	cfg.Interfaces.Interfaces["ge-0/0/9.0"] = &config.InterfaceConfig{
		Name:  "ge-0/0/9.0",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.Interfaces.Interfaces["ge-0/0/5"] = &config.InterfaceConfig{
		Name:  "ge-0/0/5",
		Units: map[int]*config.InterfaceUnit{100: {Number: 100, VlanID: 50}},
	}
	cfg.Interfaces.Interfaces["ge-0/0/5.100"] = &config.InterfaceConfig{
		Name:  "ge-0/0/5.100",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.RoutingOptions.StaticRoutes = append(cfg.RoutingOptions.StaticRoutes,
		&config.StaticRoute{
			Destination: "10.221.0.0/16",
			NextHops:    []config.NextHopEntry{{Address: "10.9.0.254", Interface: "ge-0-0-9.0"}},
		},
		&config.StaticRoute{
			Destination: "10.222.0.0/16",
			NextHops:    []config.NextHopEntry{{Address: "10.5.0.254", Interface: "ge-0-0-5.100"}},
		},
	)

	interfaces := []InterfaceSnapshot{
		{Name: "ge-0/0/1", LinuxName: "ge-0-0-1", Ifindex: 10},
		{Name: "ge-0/0/1.100", IsUnit: true, LinuxName: "ge-0-0-1.50", Ifindex: 11},
		// Only physical member ge-0/0/3 is live (ge-0/0/9.0 is not a snapshot Name).
		{Name: "ge-0/0/3", LinuxName: "ge-0-0-3", Ifindex: 13},
		{Name: "ge-0/0/5.100", LinuxName: "ge-0-0-5.100", Ifindex: 15},
	}

	routes, _, err := buildRouteSnapshots(cfg, interfaces, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}

	type routeKey struct {
		table string
		dest  string
	}
	byKey := make(map[routeKey]RouteSnapshot, len(routes))
	for _, r := range routes {
		byKey[routeKey{r.Table, r.Destination}] = r
	}

	for _, tc := range []struct {
		table  string
		dest   string
		wantNH string
	}{
		{"tenant-vrf.inet.0", "10.220.0.0/16", "10.50.0.254@ge-0/0/1.100"},
		{"inet.0", "10.221.0.0/16", "10.9.0.254@ge-0/0/3"},
		{"inet.0", "10.222.0.0/16", "10.5.0.254@ge-0/0/5.100"},
	} {
		got, ok := byKey[routeKey{tc.table, tc.dest}]
		if !ok {
			t.Fatalf("missing route snapshot for (%s, %s); have %v", tc.table, tc.dest, byKey)
		}
		if len(got.NextHops) != 1 || got.NextHops[0] != tc.wantNH {
			t.Errorf("route (%s, %s) NextHops = %v, want [%s]", tc.table, tc.dest, got.NextHops, tc.wantNH)
		}
	}
}
