package daemon

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"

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
// Fail-on-revert: replacing rethSubIfaceVlanID with a raw strings.LastIndex
// split fails the declared-dotted cases below (declared dotted names falsely
// match reth0's VLAN units and trigger link-local mutation).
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
// production wiring from finishRethMemberLinkTailWithConfig through
// rethSubIfaceLinkLocalRepairWithConfig: a genuine VLAN child ("ge-7-0-1.180")
// is repaired using unit 80's IPv6/link-local config, while a child link whose
// name matches a separately declared dotted interface ("ge-7/0/1.100" -> Linux
// "ge-7-0-1.100") is NOT misread as RETH VLAN 100 and its link-locals are left
// untouched.
func TestFinishRethMemberLinkTailThreadsConfigForDeclaredDotted19010(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0xbf, 0x72, 1, 2, 3}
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
		HardwareAddr: mac,
	}}
	declaredDottedChild := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        44,
		ParentIndex:  42,
		Name:         "ge-7-0-1.100",
		HardwareAddr: mac,
	}}

	origParent := rethParentLinkByName
	origList := rethLinkLister
	origRemove := removeAutoLinkLocalFn
	origEnsure := ensureRethLinkLocalFn
	origRun := runCommandTimeout

	var removed, ensured []string
	rethParentLinkByName = func(name string) (netlink.Link, error) {
		if name == "ge-7-0-1" {
			return parent, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	rethLinkLister = func() ([]netlink.Link, error) {
		return []netlink.Link{parent, genuineVlanChild, declaredDottedChild}, nil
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
		removeAutoLinkLocalFn = origRemove
		ensureRethLinkLocalFn = origEnsure
		runCommandTimeout = origRun
	})

	d := &Daemon{}
	if err := d.finishRethMemberLinkTailWithConfig(cfg, "ge-7-0-1", mac, rethCfg); err != nil {
		t.Fatalf("finishRethMemberLinkTailWithConfig returned unexpected error: %v", err)
	}

	// Parent ("ge-7-0-1") plus ONLY the genuine VLAN child ("ge-7-0-1.180")
	// are repaired; declared dotted "ge-7-0-1.100" must NOT be touched.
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
