package userspace

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/vipstamp"
	"github.com/vishvananda/netlink"
)

// TestManagementVRFInterfacesDoNotPopulateDefaultRoutesOrSuppressLearned19308
// pins #19308: management-VRF interfaces (fxp*, em*, fab*) belong exclusively
// to kernel table 999 (vrf-mgmt). They must not emit Preference=0 connected
// RouteSnapshots into inet.0/inet6.0, nor populate gatewayNetworks for default
// tables, nor suppress genuine kernel main-table learned routes overlapping
// the management/control/fabric subnets.
func TestManagementVRFInterfacesDoNotPopulateDefaultRoutesOrSuppressLearned19308(t *testing.T) {
	prevImport := learnedRouteImportFn
	prevRules := ruleListFn
	prevDSCP := ruleDSCPSelectorsFn
	t.Cleanup(func() {
		learnedRouteImportFn = prevImport
		ruleListFn = prevRules
		ruleDSCPSelectorsFn = prevDSCP
	})
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }
	ruleDSCPSelectorsFn = func(int) ([]routing.RuleDSCPSelector, error) { return nil, nil }
	learnedRouteImportFn = func([]int) ([]routing.LearnedRoute, error) {
		return []routing.LearnedRoute{
			{
				TableID:     254,
				Family:      netlink.FAMILY_V4,
				Destination: "192.168.1.0/24",
				NextHops:    []string{"10.10.0.254"},
				Protocol:    "bgp",
			},
			{
				TableID:     254,
				Family:      netlink.FAMILY_V6,
				Destination: "2001:db8:1::/64",
				NextHops:    []string{"2001:db8:10::fe"},
				Protocol:    "bgp",
			},
			{
				TableID:     254,
				Family:      netlink.FAMILY_V4,
				Destination: "169.254.0.0/24",
				NextHops:    []string{"10.10.0.254"},
				Protocol:    "bgp",
			},
			{
				TableID:     254,
				Family:      netlink.FAMILY_V4,
				Destination: "10.99.1.0/30",
				NextHops:    []string{"10.10.0.254"},
				Protocol:    "bgp",
			},
		}, nil
	}

	interfaces := []InterfaceSnapshot{
		{
			Name:      "fxp0.0",
			LinuxName: "fxp0",
			Ifindex:   2,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "192.168.1.10/24"},
				{Family: "inet6", Address: "2001:db8:1::10/64"},
			},
		},
		{
			Name:      "em0.0",
			LinuxName: "em0",
			Ifindex:   3,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "169.254.0.1/24"},
				{Family: "inet6", Address: "fd00:10::1/64"},
			},
		},
		{
			Name:      "fab0.0",
			LinuxName: "fab0",
			Ifindex:   4,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.99.1.1/30"},
				{Family: "inet6", Address: "fd00:fab::1/64"},
			},
		},
		{
			Name:      "ge-0/0/1.0",
			LinuxName: "ge-0-0-1",
			Zone:      "wan",
			Ifindex:   11,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.10.0.1/24"},
				{Family: "inet6", Address: "2001:db8:10::1/64"},
			},
		},
	}

	routes, _, err := buildRouteSnapshotsWithRGPrimary(&config.Config{}, interfaces, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshotsWithRGPrimary: %v", err)
	}

	mgmtPrefixes := map[string]bool{
		"192.168.1.0/24":  true,
		"2001:db8:1::/64": true,
		"169.254.0.0/24":  true,
		"fd00:10::/64":    true,
		"10.99.1.0/30":    true,
		"fd00:fab::/64":   true,
	}
	learnedSeen := map[string]bool{}
	var sawTransitConnectedV4, sawTransitConnectedV6 bool
	for _, r := range routes {
		if mgmtPrefixes[r.Destination] && len(r.NextHops) == 0 && !r.Discard && !r.Reject {
			t.Errorf("management-VRF prefix %s leaked as connected route into %s: %+v", r.Destination, r.Table, r)
		}
		if len(r.NextHops) == 1 && (r.NextHops[0] == "10.10.0.254" || r.NextHops[0] == "2001:db8:10::fe") {
			learnedSeen[r.Table+"|"+r.Destination] = true
		}
		if r.Table == "inet.0" && r.Destination == "10.10.0.0/24" && len(r.NextHops) == 0 {
			sawTransitConnectedV4 = true
		}
		if r.Table == "inet6.0" && r.Destination == "2001:db8:10::/64" && len(r.NextHops) == 0 {
			sawTransitConnectedV6 = true
		}
	}

	for _, want := range []string{
		"inet.0|192.168.1.0/24",
		"inet6.0|2001:db8:1::/64",
		"inet.0|169.254.0.0/24",
		"inet.0|10.99.1.0/30",
	} {
		if !learnedSeen[want] {
			t.Errorf("overlapping main-table learned route %s was suppressed by management-VRF prefix (routes=%+v)", want, routes)
		}
	}
	if !sawTransitConnectedV4 || !sawTransitConnectedV6 {
		t.Errorf("normal transit connected routes missing: v4=%v v6=%v", sawTransitConnectedV4, sawTransitConnectedV6)
	}
}

// TestManagementVRFInterfacesDoNotPopulateDomain0LocalAddresses19308 pins
// #19308 across buildLocalAddressEntriesWithExclusions,
// buildDesiredLocalAddressSetsWithExclusions, and
// buildUserspaceIngressDomainEntries:
//   - fxp* and em* are never XDP-shimmed and must not populate USERSPACE_LOCAL_V4/V6
//     in Domain 0 (or any domain).
//   - fab* must not populate Domain 0; it uses ManagementVRFTableID (999) so
//     fabric-parent local traffic (#18212) stays intact without colliding with
//     default-table transit traffic.
//   - Normal transit interfaces and lo0 remain in Domain 0.
func TestManagementVRFInterfacesDoNotPopulateDomain0LocalAddresses19308(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mgmtRI     string
		mgmtDomain uint32
	}{
		{name: "legacy_unstamped", mgmtRI: "", mgmtDomain: 0},
		{name: "go_stamped_mgmt_999", mgmtRI: config.ManagementVRFInstanceName, mgmtDomain: uint32(config.ManagementVRFTableID)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := &ConfigSnapshot{
				Interfaces: []InterfaceSnapshot{
					{
						Name:            "fxp0.0",
						LinuxName:       "fxp0",
						Ifindex:         2,
						IsUnit:          true,
						RoutingInstance: tc.mgmtRI,
						RoutingDomain:   tc.mgmtDomain,
						Addresses: []InterfaceAddressSnapshot{
							{Family: "inet", Address: "192.168.1.10/24"},
							{Family: "inet6", Address: "2001:db8:1::10/64"},
						},
					},
					{
						Name:            "em0.0",
						LinuxName:       "em0",
						Ifindex:         3,
						IsUnit:          true,
						RoutingInstance: tc.mgmtRI,
						RoutingDomain:   tc.mgmtDomain,
						Addresses: []InterfaceAddressSnapshot{
							{Family: "inet", Address: "169.254.0.1/24"},
							{Family: "inet6", Address: "fd00:10::1/64"},
						},
					},
					{
						Name:            "fab0.0",
						LinuxName:       "fab0",
						Ifindex:         31,
						IsUnit:          true,
						RoutingInstance: tc.mgmtRI,
						RoutingDomain:   tc.mgmtDomain,
						Addresses: []InterfaceAddressSnapshot{
							{Family: "inet", Address: "10.99.1.1/30"},
							{Family: "inet6", Address: "fd00:fab::1/64"},
						},
					},
					{
						Name:      "ge-0/0/1.0",
						LinuxName: "ge-0-0-1",
						Zone:      "wan",
						Ifindex:   11,
						IsUnit:    true,
						Addresses: []InterfaceAddressSnapshot{
							{Family: "inet", Address: "10.10.0.1/24"},
							{Family: "inet6", Address: "2001:db8:10::1/64"},
						},
					},
					{
						Name:      "lo0.0",
						LinuxName: "lo",
						Ifindex:   1,
						IsUnit:    true,
						Addresses: []InterfaceAddressSnapshot{
							{Family: "inet", Address: "10.255.0.1/32"},
							{Family: "inet6", Address: "2001:db8:255::1/128"},
						},
					},
				},
				Fabrics: []FabricSnapshot{
					{
						Name:            "fab0",
						ParentInterface: "ge-0/0/0",
						ParentLinuxName: "ge-0-0-0",
						ParentIfindex:   40,
						OverlayLinux:    "fab0",
						OverlayIfindex:  31,
					},
				},
			}

			v4Key := func(ipStr string) uint32 {
				return binary.BigEndian.Uint32(net.ParseIP(ipStr).To4())
			}
			v6Key := func(ipStr string) [16]byte {
				var out [16]byte
				copy(out[:], net.ParseIP(ipStr).To16())
				return out
			}

			entries := buildLocalAddressEntriesWithExclusions(snapshot, nil, nil)
			v4Domains := map[userspaceLocalV4Key]bool{}
			v6Domains := map[userspaceShimLocalV6Key]bool{}
			for _, e := range entries {
				if e.v4 {
					v4Domains[userspaceLocalV4Key{Domain: e.domain, Addr: e.v4Key}] = true
				} else {
					v6Domains[userspaceShimLocalV6Key{Domain: e.domain, Addr: e.v6Key.Addr}] = true
				}
			}

			// fxp0, em0, fab0 must NEVER populate Domain 0.
			for _, ip := range []string{"192.168.1.10", "169.254.0.1", "10.99.1.1"} {
				if v4Domains[userspaceLocalV4Key{Domain: 0, Addr: v4Key(ip)}] {
					t.Errorf("management-VRF IPv4 %s leaked into Domain 0 local entries", ip)
				}
			}
			for _, ip := range []string{"2001:db8:1::10", "fd00:10::1", "fd00:fab::1"} {
				if v6Domains[userspaceShimLocalV6Key{Domain: 0, Addr: v6Key(ip)}] {
					t.Errorf("management-VRF IPv6 %s leaked into Domain 0 local entries", ip)
				}
			}
			// fxp0 and em0 must not appear in ANY domain (never XDP-shimmed).
			mgmtDomain := uint32(config.ManagementVRFTableID)
			for _, ip := range []string{"192.168.1.10", "169.254.0.1"} {
				if v4Domains[userspaceLocalV4Key{Domain: mgmtDomain, Addr: v4Key(ip)}] {
					t.Errorf("unshimmed management IPv4 %s should not be in local entries at all", ip)
				}
			}
			for _, ip := range []string{"2001:db8:1::10", "fd00:10::1"} {
				if v6Domains[userspaceShimLocalV6Key{Domain: mgmtDomain, Addr: v6Key(ip)}] {
					t.Errorf("unshimmed management IPv6 %s should not be in local entries at all", ip)
				}
			}
			// fab0 must remain in ManagementVRFTableID (999) and agree with fabric parent ingress domain.
			if !v4Domains[userspaceLocalV4Key{Domain: mgmtDomain, Addr: v4Key("10.99.1.1")}] {
				t.Errorf("fab0 IPv4 10.99.1.1 missing from management domain %d", mgmtDomain)
			}
			if !v6Domains[userspaceShimLocalV6Key{Domain: mgmtDomain, Addr: v6Key("fd00:fab::1")}] {
				t.Errorf("fab0 IPv6 fd00:fab::1 missing from management domain %d", mgmtDomain)
			}
			ingressDomains := buildUserspaceIngressDomainEntries(snapshot)
			fabParentKey := userspaceIngressDomainKey{Ifindex: 40, VLANID: userspaceIngressDomainUntaggedVLANID}
			if got, ok := ingressDomains[fabParentKey]; !ok || got != mgmtDomain {
				t.Errorf("fabric parent ingress domain = (%d, %v), want (%d, true)", got, ok, mgmtDomain)
			}
			// Normal transit interface and lo0 stay in Domain 0.
			for _, ip := range []string{"10.10.0.1", "10.255.0.1"} {
				if !v4Domains[userspaceLocalV4Key{Domain: 0, Addr: v4Key(ip)}] {
					t.Errorf("default-instance IPv4 %s missing from Domain 0", ip)
				}
			}
			for _, ip := range []string{"2001:db8:10::1", "2001:db8:255::1"} {
				if !v6Domains[userspaceShimLocalV6Key{Domain: 0, Addr: v6Key(ip)}] {
					t.Errorf("default-instance IPv6 %s missing from Domain 0", ip)
				}
			}

			// Netlink AddrList sync path must enforce the exact same isolation for BOTH v4 and v6.
			m := &Manager{
				addrListForLocalSyncHook: func(_ netlink.Link, family int) ([]netlink.Addr, error) {
					switch family {
					case netlink.FAMILY_V4:
						return []netlink.Addr{
							{LinkIndex: 2, IPNet: &net.IPNet{IP: net.ParseIP("192.168.1.10"), Mask: net.CIDRMask(24, 32)}},
							{LinkIndex: 3, IPNet: &net.IPNet{IP: net.ParseIP("169.254.0.1"), Mask: net.CIDRMask(24, 32)}},
							{LinkIndex: 31, IPNet: &net.IPNet{IP: net.ParseIP("10.99.1.1"), Mask: net.CIDRMask(30, 32)}},
							{LinkIndex: 11, IPNet: &net.IPNet{IP: net.ParseIP("10.10.0.99"), Mask: net.CIDRMask(24, 32)}},
						}, nil
					case netlink.FAMILY_V6:
						return []netlink.Addr{
							{LinkIndex: 2, IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:1::10"), Mask: net.CIDRMask(64, 128)}},
							{LinkIndex: 3, IPNet: &net.IPNet{IP: net.ParseIP("fd00:10::1"), Mask: net.CIDRMask(64, 128)}},
							{LinkIndex: 31, IPNet: &net.IPNet{IP: net.ParseIP("fd00:fab::1"), Mask: net.CIDRMask(64, 128)}},
							{LinkIndex: 11, IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:10::99"), Mask: net.CIDRMask(64, 128)}},
						}, nil
					}
					return nil, nil
				},
			}
			desiredV4, desiredV6, complete := m.buildDesiredLocalAddressSetsWithExclusions(snapshot, nil, nil)
			if !complete {
				t.Fatal("expected complete netlink enumeration")
			}
			for _, ip := range []string{"192.168.1.10", "169.254.0.1", "10.99.1.1"} {
				if _, leaked := desiredV4[userspaceLocalV4Key{Domain: 0, Addr: v4Key(ip)}]; leaked {
					t.Errorf("netlink AddrList leaked management-VRF IPv4 %s into Domain 0", ip)
				}
			}
			for _, ip := range []string{"2001:db8:1::10", "fd00:10::1", "fd00:fab::1"} {
				if _, leaked := desiredV6[userspaceShimLocalV6Key{Domain: 0, Addr: v6Key(ip)}]; leaked {
					t.Errorf("netlink AddrList leaked management-VRF IPv6 %s into Domain 0", ip)
				}
			}
			for _, ip := range []string{"2001:db8:1::10", "fd00:10::1"} {
				if _, leaked := desiredV6[userspaceShimLocalV6Key{Domain: mgmtDomain, Addr: v6Key(ip)}]; leaked {
					t.Errorf("netlink AddrList leaked unshimmed management IPv6 %s into domain %d", ip, mgmtDomain)
				}
			}
			if _, ok := desiredV4[userspaceLocalV4Key{Domain: mgmtDomain, Addr: v4Key("10.99.1.1")}]; !ok {
				t.Errorf("netlink AddrList missing fab0 IPv4 in management domain %d", mgmtDomain)
			}
			if _, ok := desiredV6[userspaceShimLocalV6Key{Domain: mgmtDomain, Addr: v6Key("fd00:fab::1")}]; !ok {
				t.Errorf("netlink AddrList missing fab0 IPv6 in management domain %d", mgmtDomain)
			}
			if _, ok := desiredV4[userspaceLocalV4Key{Domain: 0, Addr: v4Key("10.10.0.99")}]; !ok {
				t.Errorf("netlink AddrList missing transit VIP 10.10.0.99 in Domain 0")
			}
			if _, ok := desiredV6[userspaceShimLocalV6Key{Domain: 0, Addr: v6Key("2001:db8:10::99")}]; !ok {
				t.Errorf("netlink AddrList missing transit VIP 2001:db8:10::99 in Domain 0")
			}
		})
	}
}

// TestBuildInterfaceSnapshotsIsolatesManagementVRFMetadata19308 verifies that
// buildInterfaceSnapshotsFrom stamps ManagementVRFInstanceName ("mgmt") and
// ManagementVRFTableID (999) on fxp*/em*/fab* rows while leaving default and
// tenant VRF rows untouched.
func TestBuildInterfaceSnapshotsIsolatesManagementVRFMetadata19308(t *testing.T) {
	prevBuild, prevXfrm := buildLinkSnapshot, liveXfrmNetdevs
	prevLookup := linkByNameFn
	prevRXQueues := userspaceRXQueueCountFn
	prevVIPDump := directVIPStampDumpFn
	t.Cleanup(func() {
		buildLinkSnapshot, liveXfrmNetdevs = prevBuild, prevXfrm
		linkByNameFn = prevLookup
		userspaceRXQueueCountFn = prevRXQueues
		directVIPStampDumpFn = prevVIPDump
	})
	buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
		switch linuxName {
		case "fxp0":
			return 2, 1500, "02:00:00:00:00:02", []InterfaceAddressSnapshot{{Family: "inet", Address: "192.168.1.10/24"}}
		case "em0":
			return 3, 1500, "02:00:00:00:00:03", []InterfaceAddressSnapshot{{Family: "inet", Address: "169.254.0.1/24"}}
		case "fab0":
			return 4, 9000, "02:00:00:00:00:04", []InterfaceAddressSnapshot{{Family: "inet", Address: "10.99.1.1/30"}}
		case "ge-0-0-1":
			return 11, 1500, "02:00:00:00:00:11", []InterfaceAddressSnapshot{{Family: "inet", Address: "10.10.0.1/24"}}
		case "ge-0-0-2":
			return 12, 1500, "02:00:00:00:00:12", []InterfaceAddressSnapshot{{Family: "inet", Address: "10.20.0.1/24"}}
		}
		return 0, 0, "", nil
	}
	liveXfrmNetdevs = func() (map[string]bool, error) { return nil, nil }
	linkByNameFn = func(string) (netlink.Link, error) { return nil, nil }
	userspaceRXQueueCountFn = func(string) int { return 0 }
	directVIPStampDumpFn = func() ([]vipstamp.Row, error) { return nil, nil }

	cfg := routingDomainCfg7160(t,
		"set interfaces fxp0 unit 0 family inet address 192.168.1.10/24",
		"set interfaces em0 unit 0 family inet address 169.254.0.1/24",
		"set interfaces fab0 unit 0 family inet address 10.99.1.1/30",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.10.0.1/24",
		"set interfaces ge-0/0/2 unit 0 family inet address 10.20.0.1/24",
		"set routing-instances tenant-a instance-type virtual-router",
		"set routing-instances tenant-a interface ge-0/0/2.0",
	)

	rows := buildInterfaceSnapshotsFrom(cfg, nil)
	wantMgmtDomain := uint32(config.ManagementVRFTableID)
	for _, name := range []string{"fxp0", "fxp0.0", "em0", "em0.0", "fab0", "fab0.0"} {
		row := snapshotByName9132(t, rows, name)
		if row.RoutingInstance != config.ManagementVRFInstanceName || row.RoutingDomain != wantMgmtDomain {
			t.Errorf("%s: got (RI=%q, domain=%d), want (%q, %d)",
				name, row.RoutingInstance, row.RoutingDomain, config.ManagementVRFInstanceName, wantMgmtDomain)
		}
	}
	transit := snapshotByName9132(t, rows, "ge-0/0/1.0")
	if transit.RoutingInstance != "" || transit.RoutingDomain != 0 {
		t.Errorf("ge-0/0/1.0: got (RI=%q, domain=%d), want (\"\", 0)", transit.RoutingInstance, transit.RoutingDomain)
	}
	tenant := snapshotByName9132(t, rows, "ge-0/0/2.0")
	wantTenantDomain := uint32(config.StableRoutingInstanceTableID("tenant-a"))
	if tenant.RoutingInstance != "tenant-a" || tenant.RoutingDomain != wantTenantDomain {
		t.Errorf("ge-0/0/2.0: got (RI=%q, domain=%d), want (\"tenant-a\", %d)",
			tenant.RoutingInstance, tenant.RoutingDomain, wantTenantDomain)
	}
}

// TestFabricParentWithInterfaceStanzaNotPoisoned19308 pins Fold Cycle 1
// Finding #1: an HA cluster carrying `set interfaces ge-0/0/0 description/mtu`
// alongside `fab0 fabric-options member-interfaces ge-0/0/0` (even with a
// kernel IPv6 link-local on ge-0-0-0) must map {fab.ParentIfindex, untagged}
// to ManagementVRFTableID (999) rather than poisoning it to
// userspaceIngressDomainFailClosed (0xffffffff), and must not leak ge-0-0-0's
// link-local address into Domain 0. A genuinely zoned transit row on the same
// ifindex still fails closed.
func TestFabricParentWithInterfaceStanzaNotPoisoned19308(t *testing.T) {
	prevBuild, prevXfrm := buildLinkSnapshot, liveXfrmNetdevs
	prevLookup, prevNeighbours := linkByNameFn, fabricNeighListFn
	prevRules, prevDSCPSelectors := ruleListFn, ruleDSCPSelectorsFn
	prevNeighLink, prevNeighList := neighborLinkByNameFn, neighborListFn
	prevRXQueues := userspaceRXQueueCountFn
	prevVIPDump := directVIPStampDumpFn
	t.Cleanup(func() {
		buildLinkSnapshot, liveXfrmNetdevs = prevBuild, prevXfrm
		linkByNameFn, fabricNeighListFn = prevLookup, prevNeighbours
		ruleListFn, ruleDSCPSelectorsFn = prevRules, prevDSCPSelectors
		neighborLinkByNameFn, neighborListFn = prevNeighLink, prevNeighList
		userspaceRXQueueCountFn = prevRXQueues
		directVIPStampDumpFn = prevVIPDump
	})
	buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
		switch linuxName {
		case "fab0":
			return 31, 9000, "02:00:00:00:00:31", []InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.99.1.1/30"},
			}
		case "ge-0-0-0":
			// Realistic Linux fabric parent: carries kernel IPv6 link-local only.
			return 40, 9000, "02:00:00:00:00:40", []InterfaceAddressSnapshot{
				{Family: "inet6", Address: "fe80::40/64", Scope: int(netlink.SCOPE_LINK)},
			}
		case "ge-0-0-1":
			return 42, 1500, "02:00:00:00:00:42", []InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.0.60.2/24"},
			}
		}
		return 0, 0, "", nil
	}
	liveXfrmNetdevs = func() (map[string]bool, error) { return nil, nil }
	linkByNameFn = func(string) (netlink.Link, error) { return nil, nil }
	fabricNeighListFn = func(int, int) ([]netlink.Neigh, error) { return nil, nil }
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }
	ruleDSCPSelectorsFn = func(int) ([]routing.RuleDSCPSelector, error) { return nil, nil }
	neighborLinkByNameFn = func(string) (netlink.Link, error) { return nil, nil }
	neighborListFn = func(int, int) ([]netlink.Neigh, error) { return nil, nil }
	userspaceRXQueueCountFn = func(string) int { return 0 }
	directVIPStampDumpFn = func() ([]vipstamp.Row, error) { return nil, nil }

	cfg := routingDomainCfg7160(t,
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster node 0",
		"set chassis cluster fabric-interface fab0",
		"set chassis cluster fabric-peer-address 10.99.1.2",
		"set interfaces ge-0/0/0 description fabric-member",
		"set interfaces ge-0/0/0 mtu 9000",
		"set interfaces fab0 unit 0 family inet address 10.99.1.1/30",
		"set interfaces fab0 fabric-options member-interfaces ge-0/0/0",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.60.2/24",
		"set security zones security-zone control interfaces fab0",
		"set security zones security-zone lan interfaces ge-0/0/1.0",
	)

	snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
	if err != nil {
		t.Fatalf("buildSnapshot: %v", err)
	}
	mgmtDomain := uint32(config.ManagementVRFTableID)
	fabricKey := userspaceIngressDomainKey{
		Ifindex: 40,
		VLANID:  userspaceIngressDomainUntaggedVLANID,
	}
	domains := buildUserspaceIngressDomainEntries(snap)
	if got, ok := domains[fabricKey]; !ok || got != mgmtDomain {
		t.Fatalf("fabric parent ingress domain with ge-0/0/0 stanza = (%#x, %v), want (%#x, true) (not fail-closed %#x); all=%v",
			got, ok, mgmtDomain, userspaceIngressDomainFailClosed, domains)
	}

	var llAddr [16]byte
	copy(llAddr[:], net.ParseIP("fe80::40").To16())
	for _, entry := range buildLocalAddressEntriesWithExclusions(snap, nil, nil) {
		if !entry.v4 && entry.domain == 0 && entry.v6Key.Addr == llAddr {
			t.Fatalf("fabric parent link-local fe80::40 leaked into Domain 0 via buildLocalAddressEntriesWithExclusions")
		}
	}
	m := &Manager{
		addrListForLocalSyncHook: func(_ netlink.Link, family int) ([]netlink.Addr, error) {
			if family == netlink.FAMILY_V6 {
				return []netlink.Addr{
					{LinkIndex: 40, IPNet: &net.IPNet{IP: net.ParseIP("fe80::40"), Mask: net.CIDRMask(64, 128)}},
				}, nil
			}
			return nil, nil
		},
	}
	_, desiredV6, complete := m.buildDesiredLocalAddressSetsWithExclusions(snap, nil, nil)
	if !complete {
		t.Fatal("expected complete netlink enumeration")
	}
	if _, leaked := desiredV6[userspaceShimLocalV6Key{Domain: 0, Addr: llAddr}]; leaked {
		t.Fatalf("fabric parent link-local fe80::40 leaked into Domain 0 via netlink AddrList")
	}

	// Negative control: if ge-0/0/0 is ALSO a genuinely zoned transit interface
	// on the same ifindex, the conflict MUST still fail closed.
	contested := *snap
	contested.Interfaces = append([]InterfaceSnapshot(nil), snap.Interfaces...)
	for i := range contested.Interfaces {
		if contested.Interfaces[i].Ifindex == 40 {
			contested.Interfaces[i].Zone = "lan"
		}
	}
	contestedDomains := buildUserspaceIngressDomainEntries(&contested)
	if got, ok := contestedDomains[fabricKey]; !ok || got != userspaceIngressDomainFailClosed {
		t.Fatalf("contested zoned fabric parent domain = (%#x, %v), want fail-closed sentinel %#x",
			got, ok, userspaceIngressDomainFailClosed)
	}
}

// TestForwardingGatewayInterfaceSkipsManagementVRF19308 verifies that
// forwardingGatewayInterface never selects fxp*/em*/fab* for either IPv4 bare
// gateways or IPv6 link-local bare gateways.
func TestForwardingGatewayInterfaceSkipsManagementVRF19308(t *testing.T) {
	interfaces := []InterfaceSnapshot{
		{
			Name:      "fxp0.0",
			LinuxName: "fxp0",
			Ifindex:   2,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "192.168.1.10/24"},
				{Family: "inet6", Address: "2001:db8:1::10/64"},
			},
		},
		{
			Name:      "em0.0",
			LinuxName: "em0",
			Ifindex:   3,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "169.254.0.1/24"},
				{Family: "inet6", Address: "fd00:10::1/64"},
			},
		},
		{
			Name:      "fab0.0",
			LinuxName: "fab0",
			Ifindex:   4,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.99.1.1/30"},
				{Family: "inet6", Address: "fd00:fab::1/64"},
			},
		},
		{
			Name:      "ge-0/0/1.0",
			LinuxName: "ge-0-0-1",
			Zone:      "wan",
			Ifindex:   11,
			IsUnit:    true,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.10.0.1/24"},
				{Family: "inet6", Address: "2001:db8:10::1/64"},
			},
		},
	}

	// IPv4 gateways overlapping fxp0/em0/fab0 must remain unresolved (never select management NIC).
	for _, gw := range []string{"192.168.1.1", "169.254.0.2", "10.99.1.2"} {
		if got := forwardingGatewayInterface("fwd-inst", "inet", net.ParseIP(gw), interfaces); got != "" {
			t.Errorf("forwardingGatewayInterface(inet, %s) = %q, want empty (must skip management VRF)", gw, got)
		}
	}
	// Transit IPv4 gateway still resolves to ge-0/0/1.0.
	if got := forwardingGatewayInterface("fwd-inst", "inet", net.ParseIP("10.10.0.254"), interfaces); got != "ge-0/0/1.0" {
		t.Errorf("forwardingGatewayInterface(inet, 10.10.0.254) = %q, want ge-0/0/1.0", got)
	}
	// IPv6 link-local gateway must ignore fxp0/em0/fab0 so ge-0/0/1.0 is the unique candidate.
	if got := forwardingGatewayInterface("fwd-inst", "inet6", net.ParseIP("fe80::1"), interfaces); got != "ge-0/0/1.0" {
		t.Errorf("forwardingGatewayInterface(inet6, fe80::1) = %q, want ge-0/0/1.0 (management rows must not make link-local ambiguous)", got)
	}
}
