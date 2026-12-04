package daemon

import (
	"context"
	"net"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

// #19010: rethSubIfaceNameNeedsLinkLocal and configuredRethLinkLocalIPsForVlan
// previously raw-last-dot split every child netdev name, so a declared dotted
// interface name (e.g. "eth0.180" or slash-spelled "ge-7/0/1.180" whose Linux
// name is "ge-7-0-1.180") was misread as a VLAN-180 sub-interface of the RETH.
// Both helpers and rethSubIfaceLinkLocalRepairWithConfig now route through
// rethSubIfaceVlanID using exact-declared-first precedence matching
// config.SplitInterfaceUnitRef / ResolveKernelIfName (#8994/#9821/#18623),
// extended with LookupInterfaceByLinuxName (#8829) for slash-named interfaces.
//
// Fail-on-revert:
//   - Replacing rethSubIfaceVlanID with a raw strings.LastIndex split fails
//     TestRethSubIfaceDeclaredDottedPrecedence19010.
//   - Dropping the early rethSubIfaceIsDeclared guard in
//     finishRethMemberLinkTailWithConfig fails
//     TestFinishRethMemberLinkTailThreadsConfigForDeclaredDotted19010 (MAC
//     propagation mutates the declared dotted child).
//   - Reverting applyDataplaneAndHACore from finishRethMemberLinkTailWithConfig
//     back to finishRethMemberLinkTail fails
//     TestApplyConfigLockedThreadsConfigToRethLinkTail19010.
//   - Dropping cfg inside rethSubIfaceLinkLocalRepairWithConfig fails
//     TestRethSubIfaceLinkLocalRepairDeclaredDottedMemberChild19010.
func TestRethSubIfaceDeclaredDottedPrecedence19010(t *testing.T) {
	rethCfg := &config.InterfaceConfig{
		Name:            "reth0",
		RedundancyGroup: 1,
		VlanTagging:     true,
		Units: map[int]*config.InterfaceUnit{
			10: {Number: 10, VlanID: 100, Addresses: []string{"fe80::10/64", "2001:db8:10::8/64"}},
			80: {Number: 80, VlanID: 180, Addresses: []string{"fe80::80/64", "2001:db8:80::8/64"}},
			90: {Number: 90, VlanID: 190, Addresses: []string{"172.16.90.8/24"}},
		},
	}
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0": rethCfg,
				// Normal slash-named RETH member.
				"ge-7/0/1": {Name: "ge-7/0/1", RedundantParent: "reth0"},
				// Separately declared dotted interface (slash spelling -> Linux "ge-7-0-1.100").
				"ge-7/0/1.100": {Name: "ge-7/0/1.100"},
				// Declared dotted RETH member (no slashes).
				"eth0.100": {Name: "eth0.100", RedundantParent: "reth0"},
				// Declared dotted RETH member (slash spelling -> Linux "ge-7-0-2.10").
				"ge-7/0/2.10": {Name: "ge-7/0/2.10", RedundantParent: "reth0"},
				// Separately declared dotted interface (no slashes).
				"eth1.180": {Name: "eth1.180"},
			},
		},
	}

	// Nil rethCfg safety check (rethUnitForVlanID nil guard).
	if unit, ok := rethUnitForVlanID(nil, 180); ok || unit != 0 {
		t.Fatalf("rethUnitForVlanID(nil, 180) = (%d, %v), want (0, false)", unit, ok)
	}
	if rethSubIfaceNameNeedsLinkLocalWithConfig(cfg, nil, "ge-7-0-1.180") {
		t.Fatalf("rethSubIfaceNameNeedsLinkLocalWithConfig(cfg, nil, ...) = true, want false")
	}

	tests := []struct {
		name         string
		subName      string
		wantVid      int
		wantOK       bool
		wantNeedsLL  bool
		wantConfigLL []net.IP
	}{
		{
			name:         "declared dotted eth1.180 is NOT misread as VLAN 180",
			subName:      "eth1.180",
			wantVid:      0,
			wantOK:       false,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
		{
			name:         "declared dotted eth0.100 is NOT misread as VLAN 100",
			subName:      "eth0.100",
			wantVid:      0,
			wantOK:       false,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
		{
			name:         "declared slash-spelled dotted ge-7/0/1.100 (Linux ge-7-0-1.100) is NOT misread as VLAN 100",
			subName:      "ge-7-0-1.100",
			wantVid:      0,
			wantOK:       false,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
		{
			name:         "VLAN 180 child of declared dotted eth0.100 resolves via longest declared prefix",
			subName:      "eth0.100.180",
			wantVid:      180,
			wantOK:       true,
			wantNeedsLL:  true,
			wantConfigLL: []net.IP{net.ParseIP("fe80::80")},
		},
		{
			name:         "VLAN 180 child of slash-spelled declared dotted ge-7/0/2.10 resolves via LinuxName prefix",
			subName:      "ge-7-0-2.10.180",
			wantVid:      180,
			wantOK:       true,
			wantNeedsLL:  true,
			wantConfigLL: []net.IP{net.ParseIP("fe80::80")},
		},
		{
			name:         "undeclared intermediate dot ge-7-0-1.10.180 does NOT raw-last-dot split",
			subName:      "ge-7-0-1.10.180",
			wantVid:      0,
			wantOK:       false,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
		{
			name:         "leading-dot .180 rejected (empty base)",
			subName:      ".180",
			wantVid:      0,
			wantOK:       false,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
		{
			name:         "leading-dot .0 rejected (empty base)",
			subName:      ".0",
			wantVid:      0,
			wantOK:       false,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
		{
			name:         "trailing-dot eth0. rejected",
			subName:      "eth0.",
			wantVid:      0,
			wantOK:       false,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
		{
			name:         "negative suffix ge-7-0-1.-1 rejected",
			subName:      "ge-7-0-1.-1",
			wantVid:      0,
			wantOK:       false,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
		{
			name:         "positive control: normal RETH VLAN child ge-7-0-1.180 (IPv6)",
			subName:      "ge-7-0-1.180",
			wantVid:      180,
			wantOK:       true,
			wantNeedsLL:  true,
			wantConfigLL: []net.IP{net.ParseIP("fe80::80")},
		},
		{
			name:         "positive control: normal RETH VLAN child ge-7-0-1.190 (IPv4-only)",
			subName:      "ge-7-0-1.190",
			wantVid:      190,
			wantOK:       true,
			wantNeedsLL:  false,
			wantConfigLL: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotVid, gotOK := rethSubIfaceVlanID(cfg, tt.subName)
			if gotVid != tt.wantVid || gotOK != tt.wantOK {
				t.Errorf("rethSubIfaceVlanID(%q) = (%d, %v), want (%d, %v) (#19010)",
					tt.subName, gotVid, gotOK, tt.wantVid, tt.wantOK)
			}
			if got := rethSubIfaceNameNeedsLinkLocalWithConfig(cfg, rethCfg, tt.subName); got != tt.wantNeedsLL {
				t.Errorf("rethSubIfaceNameNeedsLinkLocalWithConfig(%q) = %v, want %v (#19010)",
					tt.subName, got, tt.wantNeedsLL)
			}
			if got := configuredRethLinkLocalIPsForVlanWithConfig(cfg, rethCfg, tt.subName); !equalIPs(got, tt.wantConfigLL) {
				t.Errorf("configuredRethLinkLocalIPsForVlanWithConfig(%q) = %v, want %v (#19010)",
					tt.subName, got, tt.wantConfigLL)
			}
		})
	}
}

// TestFinishRethMemberLinkTailThreadsConfigForDeclaredDotted19010 pins the
// child-loop guard in finishRethMemberLinkTailWithConfig: a genuine VLAN child
// ("ge-7-0-1.180") gets its MAC propagated and link-local repaired, while a
// child link matching a separately declared dotted interface ("ge-7/0/1.100" ->
// Linux "ge-7-0-1.100") with a distinct MAC is skipped BEFORE MAC propagation
// and link-local repair.
func TestFinishRethMemberLinkTailThreadsConfigForDeclaredDotted19010(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0xbf, 0x72, 1, 2, 3}
	staleMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	distinctMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}

	rethCfg := &config.InterfaceConfig{
		Name:            "reth0",
		RedundancyGroup: 1,
		VlanTagging:     true,
		Units: map[int]*config.InterfaceUnit{
			10: {Number: 10, VlanID: 100, Addresses: []string{"2001:db8:10::8/64"}},
			80: {Number: 80, VlanID: 180, Addresses: []string{"2001:db8:80::8/64"}},
		},
	}
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0":        rethCfg,
				"ge-7/0/1":     {Name: "ge-7/0/1", RedundantParent: "reth0"},
				"ge-7/0/1.100": {Name: "ge-7/0/1.100"},
			},
		},
	}

	parent := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        42,
		Name:         "ge-7-0-1",
		HardwareAddr: mac,
	}}
	genuineVlanChild := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        43,
		ParentIndex:  42,
		Name:         "ge-7-0-1.180",
		HardwareAddr: staleMAC,
	}}
	declaredDottedChild := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        44,
		ParentIndex:  42,
		Name:         "ge-7-0-1.100",
		HardwareAddr: distinctMAC,
	}}

	origParent := rethParentLinkByName
	origList := rethLinkLister
	origSetMAC := rethChildSetHardwareAddrFn
	origRemove := removeAutoLinkLocalFn
	origEnsure := ensureRethLinkLocalFn
	origRun := runCommandTimeout

	var macSet, removed, ensured []string
	rethParentLinkByName = func(name string) (netlink.Link, error) {
		if name == "ge-7-0-1" {
			return parent, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	rethLinkLister = func() ([]netlink.Link, error) {
		return []netlink.Link{parent, genuineVlanChild, declaredDottedChild}, nil
	}
	rethChildSetHardwareAddrFn = func(l netlink.Link, _ net.HardwareAddr) error {
		macSet = append(macSet, l.Attrs().Name)
		return nil
	}
	removeAutoLinkLocalFn = func(n string, _ []net.IP) { removed = append(removed, n) }
	ensureRethLinkLocalFn = func(n string, _ []net.IP) { ensured = append(ensured, n) }
	runCommandTimeout = func(name string, args ...string) ([]byte, error) {
		if name == "ethtool" && len(args) >= 2 && args[0] == "-k" {
			return []byte("rx-vlan-offload: off\nrx-vlan-stag-hw-parse: off [fixed]\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() {
		rethParentLinkByName = origParent
		rethLinkLister = origList
		rethChildSetHardwareAddrFn = origSetMAC
		removeAutoLinkLocalFn = origRemove
		ensureRethLinkLocalFn = origEnsure
		runCommandTimeout = origRun
	})

	d := &Daemon{}
	if err := d.finishRethMemberLinkTailWithConfig(cfg, "ge-7-0-1", mac, rethCfg); err != nil {
		t.Fatalf("finishRethMemberLinkTailWithConfig returned unexpected error: %v", err)
	}

	// Only the genuine VLAN child receives MAC propagation; declared dotted
	// ge-7-0-1.100 (distinct MAC) must be skipped BEFORE MAC overwrite.
	wantMACSet := []string{"ge-7-0-1.180"}
	if !equalStrs(macSet, wantMACSet) {
		t.Fatalf("MAC propagation calls = %v, want %v (declared dotted ge-7-0-1.100 must not have its MAC overwritten)",
			macSet, wantMACSet)
	}
	wantRemoved := []string{"ge-7-0-1", "ge-7-0-1.180"}
	if !equalStrs(removed, wantRemoved) {
		t.Fatalf("removeAutoLinkLocalFn calls = %v, want %v (declared dotted ge-7-0-1.100 must not be repaired as RETH VLAN 100)",
			removed, wantRemoved)
	}
	wantEnsured := []string{"ge-7-0-1.180"}
	if !equalStrs(ensured, wantEnsured) {
		t.Fatalf("ensureRethLinkLocalFn calls = %v, want %v (only genuine VLAN child ge-7-0-1.180)",
			ensured, wantEnsured)
	}
}

// TestRethSubIfaceLinkLocalRepairDeclaredDottedMemberChild19010 exercises a
// VLAN child ("ge-7-0-2.10.180") of a declared dotted RETH member
// ("ge-7/0/2.10") through both rethSubIfaceLinkLocalRepairWithConfig and
// finishRethMemberLinkTailWithConfig, pinning BOTH the configured link-locals
// passed to removeAutoLinkLocalFn/ensureRethLinkLocalFn AND that ensure fires.
//
// Fail-on-revert: dropping cfg in either configuredRethLinkLocalIPsForVlanWithConfig
// or rethSubIfaceNameNeedsLinkLocalWithConfig inside rethSubIfaceLinkLocalRepairWithConfig
// breaks two-dot prefix resolution for "ge-7-0-2.10.180" (nil-cfg splits at the
// first dot -> "10.180" fails Atoi), dropping configured LLs and/or ensure.
func TestRethSubIfaceLinkLocalRepairDeclaredDottedMemberChild19010(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0xbf, 0x72, 1, 2, 4}
	wantLL := []net.IP{net.ParseIP("fe80::80")}
	rethCfg := &config.InterfaceConfig{
		Name:            "reth0",
		RedundancyGroup: 1,
		VlanTagging:     true,
		Units: map[int]*config.InterfaceUnit{
			80: {Number: 80, VlanID: 180, Addresses: []string{"fe80::80/64", "2001:db8:80::8/64"}},
		},
	}
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0":       rethCfg,
				"ge-7/0/2.10": {Name: "ge-7/0/2.10", RedundantParent: "reth0"},
			},
		},
	}

	parent := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        52,
		Name:         "ge-7-0-2.10",
		HardwareAddr: mac,
	}}
	vlanChild := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        53,
		ParentIndex:  52,
		Name:         "ge-7-0-2.10.180",
		HardwareAddr: mac,
	}}

	origParent := rethParentLinkByName
	origList := rethLinkLister
	origSetMAC := rethChildSetHardwareAddrFn
	origRemove := removeAutoLinkLocalFn
	origEnsure := ensureRethLinkLocalFn
	origRun := runCommandTimeout

	removedCfg := map[string][]net.IP{}
	ensuredCfg := map[string][]net.IP{}
	var removed, ensured []string
	rethParentLinkByName = func(name string) (netlink.Link, error) {
		if name == "ge-7-0-2.10" {
			return parent, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	rethLinkLister = func() ([]netlink.Link, error) {
		return []netlink.Link{parent, vlanChild}, nil
	}
	rethChildSetHardwareAddrFn = func(netlink.Link, net.HardwareAddr) error { return nil }
	removeAutoLinkLocalFn = func(n string, configured []net.IP) {
		removed = append(removed, n)
		removedCfg[n] = configured
	}
	ensureRethLinkLocalFn = func(n string, configured []net.IP) {
		ensured = append(ensured, n)
		ensuredCfg[n] = configured
	}
	runCommandTimeout = func(name string, args ...string) ([]byte, error) {
		if name == "ethtool" && len(args) >= 2 && args[0] == "-k" {
			return []byte("rx-vlan-offload: off\nrx-vlan-stag-hw-parse: off [fixed]\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() {
		rethParentLinkByName = origParent
		rethLinkLister = origList
		rethChildSetHardwareAddrFn = origSetMAC
		removeAutoLinkLocalFn = origRemove
		ensureRethLinkLocalFn = origEnsure
		runCommandTimeout = origRun
	})

	d := &Daemon{}
	if err := d.finishRethMemberLinkTailWithConfig(cfg, "ge-7-0-2.10", mac, rethCfg); err != nil {
		t.Fatalf("finishRethMemberLinkTailWithConfig returned unexpected error: %v", err)
	}

	if !equalStrs(removed, []string{"ge-7-0-2.10", "ge-7-0-2.10.180"}) {
		t.Fatalf("removeAutoLinkLocalFn calls = %v, want [ge-7-0-2.10 ge-7-0-2.10.180]", removed)
	}
	if !equalIPs(removedCfg["ge-7-0-2.10.180"], wantLL) {
		t.Fatalf("removeAutoLinkLocalFn configured LLs for ge-7-0-2.10.180 = %v, want %v (#19010)",
			removedCfg["ge-7-0-2.10.180"], wantLL)
	}
	if !equalStrs(ensured, []string{"ge-7-0-2.10.180"}) {
		t.Fatalf("ensureRethLinkLocalFn calls = %v, want [ge-7-0-2.10.180] (#19010)", ensured)
	}
	if !equalIPs(ensuredCfg["ge-7-0-2.10.180"], wantLL) {
		t.Fatalf("ensureRethLinkLocalFn configured LLs for ge-7-0-2.10.180 = %v, want %v (#19010)",
			ensuredCfg["ge-7-0-2.10.180"], wantLL)
	}
}

// TestApplyConfigLockedThreadsConfigToRethLinkTail19010 binds the production
// caller -> helper boundary in applyDataplaneAndHACore (line 588) through the
// real applyConfigLocked path (same harness as reth_callsite_effect_5103_test.go).
//
// Fail-on-revert: reverting applyDataplaneAndHACore from
// d.finishRethMemberLinkTailWithConfig(cfg, ...) back to
// d.finishRethMemberLinkTail(...) passes cfg=nil into the child loop, causing
// declared dotted child "ge-0-0-1.100" to have its MAC overwritten and
// link-locals mutated.
func TestApplyConfigLockedThreadsConfigToRethLinkTail19010(t *testing.T) {
	mac := cluster.RethMAC(1, 1, 0, 0)
	staleMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	distinctMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}

	var events []string
	withRethOps(t, newRecordingRethOps(t, &events, mac, false))
	d, _ := rethCallsiteDaemon(t, nil)

	rethCfg := &config.InterfaceConfig{
		Name:            "reth0",
		RedundancyGroup: 1,
		VlanTagging:     true,
		Units: map[int]*config.InterfaceUnit{
			10: {Number: 10, VlanID: 100, Addresses: []string{"fe80::10/64", "2001:db8:10::8/64"}},
			80: {Number: 80, VlanID: 180, Addresses: []string{"fe80::80/64", "2001:db8:80::8/64"}},
		},
	}
	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{ClusterID: 1, NodeID: 0},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0":        rethCfg,
				"ge-0/0/1":     {Name: "ge-0/0/1", RedundantParent: "reth0"},
				"ge-0/0/1.100": {Name: "ge-0/0/1.100"},
			},
		},
	}

	parent := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        62,
		Name:         "ge-0-0-1",
		HardwareAddr: mac,
	}}
	genuineVlanChild := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        63,
		ParentIndex:  62,
		Name:         "ge-0-0-1.180",
		HardwareAddr: staleMAC,
	}}
	declaredDottedChild := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        64,
		ParentIndex:  62,
		Name:         "ge-0-0-1.100",
		HardwareAddr: distinctMAC,
	}}

	origParent := rethParentLinkByName
	origList := rethLinkLister
	origSetMAC := rethChildSetHardwareAddrFn
	origRemove := removeAutoLinkLocalFn
	origEnsure := ensureRethLinkLocalFn

	var macSet, removed, ensured []string
	rethParentLinkByName = func(name string) (netlink.Link, error) {
		if name == "ge-0-0-1" {
			return parent, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	rethLinkLister = func() ([]netlink.Link, error) {
		return []netlink.Link{parent, genuineVlanChild, declaredDottedChild}, nil
	}
	rethChildSetHardwareAddrFn = func(l netlink.Link, _ net.HardwareAddr) error {
		macSet = append(macSet, l.Attrs().Name)
		return nil
	}
	removeAutoLinkLocalFn = func(n string, _ []net.IP) { removed = append(removed, n) }
	ensureRethLinkLocalFn = func(n string, _ []net.IP) { ensured = append(ensured, n) }
	t.Cleanup(func() {
		rethParentLinkByName = origParent
		rethLinkLister = origList
		rethChildSetHardwareAddrFn = origSetMAC
		removeAutoLinkLocalFn = origRemove
		ensureRethLinkLocalFn = origEnsure
	})

	if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
		t.Fatalf("applyConfigLocked returned unexpected error: %v", err)
	}

	// Positive control + #19010 callsite discriminator: applyDataplaneAndHACore
	// must reach the tail, repair genuine VLAN child ge-0-0-1.180, and pass cfg
	// so declared dotted child ge-0-0-1.100 is completely skipped.
	if !equalStrs(macSet, []string{"ge-0-0-1.180"}) {
		t.Fatalf("applyConfigLocked MAC propagation calls = %v, want [ge-0-0-1.180] (#19010 callsite cfg threading)", macSet)
	}
	if !equalStrs(removed, []string{"ge-0-0-1", "ge-0-0-1.180"}) {
		t.Fatalf("applyConfigLocked removeAutoLinkLocalFn calls = %v, want [ge-0-0-1 ge-0-0-1.180] (#19010 callsite cfg threading)", removed)
	}
	if !equalStrs(ensured, []string{"ge-0-0-1.180"}) {
		t.Fatalf("applyConfigLocked ensureRethLinkLocalFn calls = %v, want [ge-0-0-1.180] (#19010 callsite cfg threading)", ensured)
	}
}
