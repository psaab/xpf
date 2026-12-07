package config

import (
	"fmt"
	"testing"
)

// #19453: VRRPv3 IPv6 adverts carry 40B IPv6 + 8B VRRP + 16*(n+1) bytes (with
// the mandatory link-local prepend). Whenever that exceeds the effective link
// MTU (default 1500 when unconfigured), Linux fragments the advert with
// Next-Header 44, which peers hard-drop in cBPF and walkIPv6ExtHeaders,
// causing master-down expiry and dual-MASTER.

func TestMaxVRRPVirtualAddressesForMTU19453(t *testing.T) {
	cases := []struct {
		name      string
		isIPv6    bool
		mtu       int
		wantMax   int
		wantBytes int // IP packet size at wantMax
	}{
		{"v6-unset-mtu", true, 0, MaxVRRPVirtualAddressesIPv6, 4128},
		{"v6-min-ipv6-mtu-1280", true, 1280, 76, 1280},
		{"v6-pppoe-1492", true, 1492, 89, 1488},
		{"v6-default-1500", true, 1500, 89, 1488},
		{"v6-below-full-4127", true, 4127, 253, 4112},
		{"v6-exact-full-4128", true, 4128, 254, 4128},
		{"v6-jumbo-9000", true, 9000, 254, 4128},
		{"v4-unset-mtu", false, 0, MaxVRRPVirtualAddressesIPv4, 1048},
		{"v4-default-1500", false, 1500, 255, 1048},
		{"v4-exact-full-1048", false, 1048, 255, 1048},
		{"v4-below-full-1047", false, 1047, 254, 1044},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MaxVRRPVirtualAddressesForMTU(tc.isIPv6, tc.mtu)
			if got != tc.wantMax {
				t.Fatalf("MaxVRRPVirtualAddressesForMTU(%v, %d) = %d, want %d",
					tc.isIPv6, tc.mtu, got, tc.wantMax)
			}
			gotBytes := VRRPAdvertPacketLen(tc.isIPv6, got)
			if gotBytes != tc.wantBytes {
				t.Fatalf("VRRPAdvertPacketLen(%v, %d) = %d, want %d",
					tc.isIPv6, got, gotBytes, tc.wantBytes)
			}
			if tc.mtu > 0 {
				if gotBytes > tc.mtu {
					t.Errorf("packet size %d at max=%d exceeds MTU %d", gotBytes, got, tc.mtu)
				}
				if got < maxVRRPVirtualAddresses(tc.isIPv6) {
					nextBytes := VRRPAdvertPacketLen(tc.isIPv6, got+1)
					if nextBytes <= tc.mtu {
						t.Errorf("max+1 (%d) packet size %d still fits in MTU %d", got+1, nextBytes, tc.mtu)
					}
				}
			}
		})
	}
}

func TestVRRPIP6VIPCountDefault1500MTUBoundary19453(t *testing.T) {
	// 89 IPv6 VIPs -> 40 + 8 + 16*90 = 1488 bytes <= 1500 default MTU -> commits cleanly.
	lines89 := vrrpGroupVIPSetLines(89, true)
	cfg89, err := CompileConfig(buildTree(t, lines89))
	if err != nil {
		t.Fatalf("89 IPv6 VIPs on default 1500 MTU must commit, got %v", err)
	}
	if got, ok := compiledGroupVIPCount(cfg89); !ok || got != 89 {
		t.Fatalf("compiledGroupVIPCount = (%d, %v), want (89, true)", got, ok)
	}

	// 89 unique IPv6 VIPs + 1 spelling alias must also commit on default 1500 MTU.
	lines89Alias := append(append([]string(nil), lines89...),
		"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64 "+
			"vrrp-group 1 virtual-address 2001:0DB8:0:0:0:0:0:2/64")
	if _, err := CompileConfig(buildTree(t, lines89Alias)); err != nil {
		t.Fatalf("89 unique IPv6 VIPs + 1 alias on default 1500 MTU must commit, got %v", err)
	}

	// 90 IPv6 VIPs -> 40 + 8 + 16*91 = 1504 bytes > 1500 default MTU -> rejected at commit.
	tree90 := buildTree(t, vrrpGroupVIPSetLines(90, true))
	if cfg90, err := CompileConfig(tree90); err == nil {
		t.Fatalf("90 IPv6 VIPs on default 1500 MTU must be rejected, got nil (warnings=%v)", cfg90.Warnings)
	} else if !stringContainsAll(err.Error(), "virtual addresses", "exceeds", "MTU 1500", "1504") {
		t.Fatalf("unexpected error for 90 IPv6 VIPs on default 1500 MTU: %q", err.Error())
	}

	// Tolerant load (#1960 no-brick) must warn rather than brick on 90 IPv6 VIPs.
	lcfg, lerr := CompileConfigLenient(tree90)
	if lerr != nil {
		t.Fatalf("lenient compile must not reject 90 IPv6 VIPs (no-brick), got %v", lerr)
	}
	if !warningsContain(lcfg.Warnings, "MTU 1500") {
		t.Fatalf("lenient compile should warn about MTU 1500; warnings=%v", lcfg.Warnings)
	}
}

func TestVRRPIP6VIPCountJumboMTU19453(t *testing.T) {
	// Exact untagged media MTU 4142 -> L3 MTU 4128 (4142-14) fits 254 IPv6 VIPs.
	lines4128 := append([]string{"set interfaces ge-0/0/0 mtu 4142"}, vrrpGroupVIPSetLines(254, true)...)
	if _, err := CompileConfig(buildTree(t, lines4128)); err != nil {
		t.Fatalf("254 IPv6 VIPs on L3 MTU 4128 (media 4142) must commit, got %v", err)
	}

	// One byte smaller: media MTU 4141 -> L3 MTU 4127 fits 253, rejects 254.
	lines4127OK := append([]string{"set interfaces ge-0/0/0 mtu 4141"}, vrrpGroupVIPSetLines(253, true)...)
	if _, err := CompileConfig(buildTree(t, lines4127OK)); err != nil {
		t.Fatalf("253 IPv6 VIPs on L3 MTU 4127 must commit, got %v", err)
	}
	lines4127Over := append([]string{"set interfaces ge-0/0/0 mtu 4141"}, vrrpGroupVIPSetLines(254, true)...)
	if _, err := CompileConfig(buildTree(t, lines4127Over)); err == nil {
		t.Fatal("254 IPv6 VIPs on L3 MTU 4127 must be rejected")
	}

	// Family inet6 MTU 9000 admits 90..254 IPv6 VIPs and still rejects 255 (wire Count cap).
	lines9000 := append([]string{"set interfaces ge-0/0/0 unit 0 family inet6 mtu 9000"},
		vrrpGroupVIPSetLines(254, true)...)
	if _, err := CompileConfig(buildTree(t, lines9000)); err != nil {
		t.Fatalf("254 IPv6 VIPs with family inet6 mtu 9000 must commit, got %v", err)
	}
	lines9000Over := append([]string{"set interfaces ge-0/0/0 unit 0 family inet6 mtu 9000"},
		vrrpGroupVIPSetLines(255, true)...)
	if _, err := CompileConfig(buildTree(t, lines9000Over)); err == nil {
		t.Fatal("255 IPv6 VIPs must be rejected even with family inet6 mtu 9000")
	} else if !stringContainsAll(err.Error(), "254", "RFC 5798") {
		t.Fatalf("255 IPv6 VIPs on MTU 9000 should report wire Count cap, got %q", err.Error())
	}

	// Lower explicit MTU 1280: 76 accepted (1280B), 77 rejected (1296B).
	lines1280OK := append([]string{"set interfaces ge-0/0/0 unit 0 family inet6 mtu 1280"},
		vrrpGroupVIPSetLines(76, true)...)
	if _, err := CompileConfig(buildTree(t, lines1280OK)); err != nil {
		t.Fatalf("76 IPv6 VIPs on MTU 1280 must commit, got %v", err)
	}
	lines1280Over := append([]string{"set interfaces ge-0/0/0 unit 0 family inet6 mtu 1280"},
		vrrpGroupVIPSetLines(77, true)...)
	if _, err := CompileConfig(buildTree(t, lines1280Over)); err == nil {
		t.Fatal("77 IPv6 VIPs on MTU 1280 must be rejected")
	}
}

func TestVRRPIP6VIPCountTaggedVLANAndRETHMTU19453(t *testing.T) {
	// Tagged VLAN unit inherits parent jumbo MTU (9018 media -> 9000 L3) unless
	// overridden by unit family inet6 mtu.
	buildTagged := func(unit50MTU string, n50, n60 int) []string {
		lines := []string{
			"set interfaces ge-0/0/0 vlan-tagging",
			"set interfaces ge-0/0/0 mtu 9018",
			"set interfaces ge-0/0/0 unit 50 vlan-id 50",
			"set interfaces ge-0/0/0 unit 60 vlan-id 60",
		}
		if unit50MTU != "" {
			lines = append(lines, "set interfaces ge-0/0/0 unit 50 family inet6 mtu "+unit50MTU)
		}
		for _, vip := range vipCountV6(n50) {
			lines = append(lines, fmt.Sprintf(
				"set interfaces ge-0/0/0 unit 50 family inet6 address 2001:db8::1/64 vrrp-group 1 virtual-address %s/64",
				vip))
		}
		for i := 0; i < n60; i++ {
			lines = append(lines, fmt.Sprintf(
				"set interfaces ge-0/0/0 unit 60 family inet6 address 2001:db9::1/64 vrrp-group 2 virtual-address 2001:db9::%x/64",
				i+2))
		}
		return lines
	}

	// Unit 50 overrides to MTU 1500 (max 89) while unit 60 inherits 9000 (max 254).
	if _, err := CompileConfig(buildTree(t, buildTagged("1500", 89, 254))); err != nil {
		t.Fatalf("unit 50 (MTU 1500, 89 VIPs) + unit 60 (inherited 9000, 254 VIPs) must commit, got %v", err)
	}
	if _, err := CompileConfig(buildTree(t, buildTagged("1500", 90, 89))); err == nil {
		t.Fatal("unit 50 (MTU 1500, 90 VIPs) must be rejected despite parent MTU 9018")
	}

	// RETH IPv6: default MTU rejects 90, accepts 89; jumbo MTU 9014 accepts 254.
	buildRethV6 := func(mtuLine string, n int) []string {
		lines := []string{
			"set chassis cluster cluster-id 1",
			"set chassis cluster control-interface em0",
			"set chassis cluster peer-address 10.99.0.2",
			"set chassis cluster authentication-key test-cluster-psk-19453",
			"set chassis cluster reth-count 1",
			"set chassis cluster no-private-rg-election",
			"set chassis cluster redundancy-group 1 node 0 priority 200",
			"set chassis cluster redundancy-group 1 node 1 priority 100",
			"set interfaces reth0 redundant-ether-options redundancy-group 1",
		}
		if mtuLine != "" {
			lines = append(lines, mtuLine)
		}
		for _, vip := range vipCountV6(n) {
			lines = append(lines, "set interfaces reth0 unit 0 family inet6 address "+vip+"/64")
		}
		return lines
	}

	if _, err := CompileConfig(buildTree(t, buildRethV6("", 89))); err != nil {
		t.Fatalf("RETH with 89 IPv6 addresses on default MTU must commit, got %v", err)
	}
	if _, err := CompileConfig(buildTree(t, buildRethV6("", 90))); err == nil {
		t.Fatal("RETH with 90 IPv6 addresses on default MTU must be rejected")
	}
	if _, err := CompileConfig(buildTree(t, buildRethV6("set interfaces reth0 mtu 9014", 254))); err != nil {
		t.Fatalf("RETH with 254 IPv6 addresses on mtu 9014 must commit, got %v", err)
	}
	if _, err := CompileConfig(buildTree(t, buildRethV6("set interfaces reth0 mtu 9014", 255))); err == nil {
		t.Fatal("RETH with 255 IPv6 addresses must be rejected even on mtu 9014")
	}

	// Tagged VLAN unit WITHOUT parent interface mtu: Linux clamps VLAN child
	// MTU to the parent's default 1500, so family inet6 mtu 9000 on unit 50
	// must NOT unlock 90 IPv6 VIPs.
	noParentTagged := []string{
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 50 vlan-id 50",
		"set interfaces ge-0/0/1 unit 50 family inet6 mtu 9000",
	}
	for _, vip := range vipCountV6(90) {
		noParentTagged = append(noParentTagged, fmt.Sprintf(
			"set interfaces ge-0/0/1 unit 50 family inet6 address 2001:db8::1/64 vrrp-group 1 virtual-address %s/64",
			vip))
	}
	if _, err := CompileConfig(buildTree(t, noParentTagged)); err == nil {
		t.Fatal("tagged unit with family inet6 mtu 9000 but no parent mtu must reject 90 IPv6 VIPs (clamped to parent 1500)")
	}
	noParentTagged89 := noParentTagged[:len(noParentTagged)-1]
	if _, err := CompileConfig(buildTree(t, noParentTagged89)); err != nil {
		t.Fatalf("tagged unit without parent mtu must still accept 89 IPv6 VIPs, got %v", err)
	}

	// Disabled untagged unit with jumbo MTU must NOT lift parent MTU for an
	// enabled sibling unit.
	disabledUnitCfg := &Config{Interfaces: InterfacesConfig{Interfaces: map[string]*InterfaceConfig{
		"ge-0/0/2": {
			Name: "ge-0/0/2",
			Units: map[int]*InterfaceUnit{
				0: {Number: 0, Disable: true, MTU: 9000},
				1: {
					Number: 1,
					VRRPGroups: map[string]*VRRPGroup{
						"2001:db8::1/64_grp1": {ID: 1, VirtualAddresses: vipCountV6(90)},
					},
				},
			},
		},
	}}}
	if err := validateVRRPVIPCountStrict(disabledUnitCfg); err == nil {
		t.Fatal("disabled unit 0 jumbo MTU must not lift parent MTU for sibling unit 1")
	}

	// Canonical IRB units are independent logical SVIs: irb.10 jumbo MTU admits
	// 254 IPv6 VIPs without bleeding into irb.20 (which defaults to 1500).
	irbCfg := &Config{Interfaces: InterfacesConfig{Interfaces: map[string]*InterfaceConfig{
		"irb": {
			Name: "irb",
			Units: map[int]*InterfaceUnit{
				10: {
					Number: 10,
					MTU:    9000,
					VRRPGroups: map[string]*VRRPGroup{
						"2001:db8::1/64_grp1": {ID: 1, VirtualAddresses: vipCountV6(254)},
					},
				},
				20: {
					Number: 20,
					VRRPGroups: map[string]*VRRPGroup{
						"2001:db9::1/64_grp2": {ID: 2, VirtualAddresses: vipCountV6(89)},
					},
				},
			},
		},
	}}}
	if err := validateVRRPVIPCountStrict(irbCfg); err != nil {
		t.Fatalf("irb.10 (MTU 9000, 254 VIPs) + irb.20 (default 1500, 89 VIPs) must pass: %v", err)
	}
	irbCfg.Interfaces.Interfaces["irb"].Units[20].VRRPGroups["2001:db9::1/64_grp2"].VirtualAddresses = vipCountV6(90)
	if err := validateVRRPVIPCountStrict(irbCfg); err == nil {
		t.Fatal("irb.20 (default 1500 MTU) with 90 IPv6 VIPs must be rejected despite irb.10 having MTU 9000")
	}

	// TaggingEnabled RETH with two untagged (VlanID==0) units concatenating to
	// 90 IPv6 VIPs on default 1500 MTU must be rejected (matching RethVIPsByRG).
	all90 := vipCountV6(90)
	for i := range all90 {
		all90[i] += "/64"
	}
	taggedRethUntaggedUnits := &Config{Interfaces: InterfacesConfig{Interfaces: map[string]*InterfaceConfig{
		"reth0": {
			Name:            "reth0",
			RedundancyGroup: 1,
			VlanTagging:     true,
			Units: map[int]*InterfaceUnit{
				0: {Number: 0, VlanID: 0, Addresses: all90[:45]},
				1: {Number: 1, VlanID: 0, Addresses: all90[45:]},
			},
		},
	}}}
	if err := validateVRRPVIPCountStrict(taggedRethUntaggedUnits); err == nil {
		t.Fatal("tagging-enabled RETH with two untagged units totaling 90 IPv6 VIPs on default 1500 MTU must be rejected")
	}

	// Unzoned untagged unit family mtu (1500) overrides interface mtu (9014 -> 9000).
	unzonedOverride := append([]string{
		"set interfaces ge-0/0/0 mtu 9014",
		"set interfaces ge-0/0/0 unit 0 family inet6 mtu 1500",
	}, vrrpGroupVIPSetLines(90, true)...)
	if _, err := CompileConfig(buildTree(t, unzonedOverride)); err == nil {
		t.Fatal("unzoned unit 0 family inet6 mtu 1500 must override interface mtu 9014 and reject 90 IPv6 VIPs")
	}
}
