package userspace

import (
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
)

func TestBridgeDomainSnapshotAndIRB19575(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:            0,
							FamilyBridge:      true,
							BridgeMode:        "access",
							BridgeVLANMembers: []int{100},
							FilterInputBridge: "l2-in",
						},
					},
				},
				"ge-0/0/2": {
					Name: "ge-0/0/2",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:            0,
							FamilyBridge:      true,
							BridgeMode:        "trunk",
							BridgeVLANMembers: []int{100},
							BridgeNativeVLAN:  10,
						},
					},
				},
				"irb": {
					Name: "irb",
					Units: map[int]*config.InterfaceUnit{
						100: {
							Number:    100,
							Addresses: []string{"10.100.0.1/24"},
						},
					},
				},
			},
		},
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust": {
					Name:       "trust",
					Interfaces: []string{"irb.100"},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:             "bd100",
				VlanIDs:          []int{100},
				RoutingInterface: "irb.100",
				BviMAC:           "02:bf:bd:00:01:00",
				MacTableSize:     4096,
				MacAgingSeconds:  300,
				FilterInput:      "l2-in",
				StaticMACs: []config.BridgeStaticMACEntry{
					{MAC: "02:aa:bb:cc:dd:01", Interface: "ge-0/0/1.0", VlanID: 100},
				},
			},
		},
		Firewall: config.FirewallConfig{
			FiltersBridge: map[string]*config.FirewallFilter{
				"l2-in": {
					Name: "l2-in",
					Terms: []*config.FirewallFilterTerm{
						{
							Name:       "allow-arp",
							EtherTypes: []string{"arp"},
							VlanIDs:    []int{100},
							VlanPCPs:   []int{3},
							Action:     config.FilterActionAccept,
						},
					},
				},
			},
		},
	}

	ifaces := buildInterfaceSnapshots(cfg)
	ifaces = ensureIRBInterfaceSnapshots19575(cfg, ifaces)
	bds := buildBridgeDomainSnapshots(cfg, ifaces)
	l2Filters := buildL2FilterSnapshots(cfg)

	if len(bds) != 1 {
		t.Fatalf("buildBridgeDomainSnapshots len = %d, want 1", len(bds))
	}
	bd := bds[0]
	if bd.Name != "bd100" || bd.RoutingInterface != "irb.100" || bd.IRBIfindex != 60100 || bd.BviMAC != "02:bf:bd:00:01:00" {
		t.Fatalf("unexpected BridgeDomainSnapshot: %+v", bd)
	}
	if len(bd.Members) != 2 {
		t.Fatalf("expected 2 members (ge-0/0/1.0, ge-0/0/2.0), got %+v", bd.Members)
	}
	if len(l2Filters) != 1 || l2Filters[0].Name != "l2-in" || len(l2Filters[0].Terms) != 1 {
		t.Fatalf("unexpected L2FilterSnapshots: %+v", l2Filters)
	}

	// Verify IRB is excluded as unbindable netdev, while BD member ifindexes enter ingress set.
	if !userspaceUnbindableNetdev(InterfaceSnapshot{Name: "irb.100", LinuxName: "irb.100"}) {
		t.Fatal("irb.100 must be classified unbindable")
	}
	snap := &ConfigSnapshot{
		Interfaces: ifaces,
		BridgeDomains: []BridgeDomainSnapshot{
			{
				Name: "bd100",
				Members: []BridgeMemberSnapshot{
					{Name: "ge-0/0/1.0", LinuxName: "ge-0-0-1", ParentLinuxName: "ge-0-0-1", Ifindex: 41, BindIfindex: 41},
					{Name: "ge-0/0/2.0", LinuxName: "ge-0-0-2", ParentLinuxName: "ge-0-0-2", Ifindex: 42, BindIfindex: 42},
				},
			},
		},
	}
	ingress := buildUserspaceIngressIfindexes(snap)
	if !slices.Contains(ingress, 41) || !slices.Contains(ingress, 42) {
		t.Fatalf("buildUserspaceIngressIfindexes = %v, missing BD members 41/42", ingress)
	}
	if slices.Contains(ingress, 60100) {
		t.Fatalf("buildUserspaceIngressIfindexes = %v, must NOT contain virtual irb ifindex 60100", ingress)
	}
	planKey := snapshotBindingPlanKey(snap)
	if !strings.Contains(planKey, "bd_member=bd100/ge-0-0-1/41/") {
		t.Fatalf("snapshotBindingPlanKey missing bd_member tuple: %s", planKey)
	}

	// Formatters produce clean Junos-style text.
	macText := FormatBridgeMACTable([]L2MacEntryStatus{
		{BridgeDomain: "bd100", MAC: "02:aa:bb:cc:dd:01", Interface: "ge-0/0/1.0", VlanID: 100, IsStatic: true},
	}, "")
	if !strings.Contains(macText, "02:aa:bb:cc:dd:01") || !strings.Contains(macText, "Static") {
		t.Fatalf("unexpected FormatBridgeMACTable output:\n%s", macText)
	}
	fallback := BuildConfigFallbackBridgeDomains(cfg, "")
	domText := FormatBridgeDomains(fallback, &L2StatsStatus{KnownUnicast: 12, BviPunt: 3}, "")
	if !strings.Contains(domText, "Bridge domain: bd100") || !strings.Contains(domText, "Known unicast: 12") {
		t.Fatalf("unexpected FormatBridgeDomains output:\n%s", domText)
	}
}

func TestVirtualIRBSurvivalDedupAndFallbackParity19575(t *testing.T) {
	prevLookup := linkByNameFn
	t.Cleanup(func() { linkByNameFn = prevLookup })
	linkByNameFn = func(name string) (netlink.Link, error) {
		if name == "ge-0-0-1" {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				Name:      name,
				Flags:     net.FlagUp,
				OperState: netlink.OperUp,
			}}, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:            0,
							FamilyBridge:      true,
							BridgeMode:        "access",
							BridgeVLANMembers: []int{100},
						},
					},
				},
				"irb": {
					Name: "irb",
					Units: map[int]*config.InterfaceUnit{
						100: {
							Number:    100,
							Addresses: []string{"10.100.0.1/24"},
						},
					},
				},
			},
		},
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust": {Name: "trust", Interfaces: []string{"irb.100"}},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:             "bd100",
				VlanIDs:          []int{100},
				Members:          []string{"ge-0/0/1.0"}, // ALSO listed explicitly -> must deduplicate!
				RoutingInterface: "irb.100",
			},
		},
	}

	// buildInterfaceSnapshots must synthesize irb.100 BEFORE stampEgressZones / routes!
	ifaces := buildInterfaceSnapshots(cfg)
	var irbRow *InterfaceSnapshot
	for i := range ifaces {
		if ifaces[i].Name == "irb.100" {
			irbRow = &ifaces[i]
			break
		}
	}
	if irbRow == nil {
		t.Fatal("buildInterfaceSnapshots did not include virtual irb.100")
	}
	if irbRow.Ifindex != 60100 || irbRow.Zone != "trust" || irbRow.LinkUp == nil || !*irbRow.LinkUp {
		t.Fatalf("unexpected virtual irb.100 row: %+v", *irbRow)
	}

	// Virtual IRB row must survive revalidateSnapshotIfindexesInPlace (even with no kernel netlink row).
	snap := &ConfigSnapshot{
		Interfaces:    ifaces,
		BridgeDomains: buildBridgeDomainSnapshots(cfg, ifaces),
	}
	if len(snap.BridgeDomains) != 1 || len(snap.BridgeDomains[0].Members) != 1 {
		t.Fatalf("expected deduplicated single member ge-0/0/1.0, got: %+v", snap.BridgeDomains)
	}
	if !isVirtualIRBInterfaceRow19575(*irbRow) {
		t.Fatal("isVirtualIRBInterfaceRow19575 returned false for virtual IRB row")
	}

	// Fallback BVI MAC must match buildBridgeDomainSnapshots (both index 0) and include family bridge members.
	fallback := BuildConfigFallbackBridgeDomains(cfg, "")
	if len(fallback) != 1 {
		t.Fatalf("fallback len = %d, want 1", len(fallback))
	}
	if fallback[0].BviMAC != snap.BridgeDomains[0].BviMAC {
		t.Fatalf("fallback BviMAC %q != snapshot BviMAC %q", fallback[0].BviMAC, snap.BridgeDomains[0].BviMAC)
	}
	if !slices.Contains(fallback[0].Members, "ge-0/0/1.0") {
		t.Fatalf("fallback missing family bridge member ge-0/0/1.0: %+v", fallback[0].Members)
	}

	// Bridge-domain ingress ifindexes helper must pick up BD member bind ifindexes.
	snap.BridgeDomains[0].Members[0].BindIfindex = 77
	bdIfs := buildUserspaceBridgeDomainIngressIfindexes(snap)
	if _, ok := bdIfs[77]; !ok {
		t.Fatalf("buildUserspaceBridgeDomainIngressIfindexes = %v, want 77", bdIfs)
	}
}

func TestBridgeAccessPortIgnoresOuterUnitVlanID19658(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:         "ge-0/0/1",
					VlanTagging:  true,
					NativeVlanID: 100,
					Units: map[int]*config.InterfaceUnit{
						100: {
							Number:            100,
							VlanID:            100,
							FamilyBridge:      true,
							BridgeMode:        "access",
							BridgeVLANMembers: []int{100},
						},
					},
				},
				"ge-0/0/2": {
					Name:        "ge-0/0/2",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						100: {
							Number:            100,
							VlanID:            100,
							FamilyBridge:      true,
							BridgeMode:        "trunk",
							BridgeVLANMembers: []int{100},
						},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:    "bd100",
				VlanIDs: []int{100},
			},
		},
	}

	ifaces := []InterfaceSnapshot{
		{Name: "ge-0/0/1", LinuxName: "ge-0-0-1", Ifindex: 10, NativeVLANID: 100},
		{Name: "ge-0/0/1.100", LinuxName: "ge-0-0-1.100", ParentLinuxName: "ge-0-0-1", Ifindex: 110, ParentIfindex: 10, VLANID: 100, NativeVLANID: 100},
		{Name: "ge-0/0/2", LinuxName: "ge-0-0-2", Ifindex: 20},
		{Name: "ge-0/0/2.100", LinuxName: "ge-0-0-2.100", ParentLinuxName: "ge-0-0-2", Ifindex: 120, ParentIfindex: 20, VLANID: 100},
	}

	bds := buildBridgeDomainSnapshots(cfg, ifaces)
	if len(bds) != 1 || len(bds[0].Members) != 2 {
		t.Fatalf("expected 1 BD with 2 members, got %+v", bds)
	}
	byName := make(map[string]BridgeMemberSnapshot, len(bds[0].Members))
	for _, m := range bds[0].Members {
		byName[m.Name] = m
	}
	accessMem := byName["ge-0/0/1.100"]
	if accessMem.VlanID != 0 || accessMem.NativeVlanID != 0 {
		t.Fatalf("access member must carry wire VlanID=0 and NativeVlanID=0 despite outer unit VlanID=100, got %+v", accessMem)
	}
	trunkMem := byName["ge-0/0/2.100"]
	if trunkMem.VlanID != 100 {
		t.Fatalf("trunk control member must carry wire VlanID=100, got %+v", trunkMem)
	}
}
