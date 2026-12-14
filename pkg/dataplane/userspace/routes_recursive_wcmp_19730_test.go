package userspace

import (
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Regression tests for #19730 (PR41):
// When an all-recursive bare-gateway static route is withheld from config
// snapshots so FRR's kernel-resolved multipath route fills the gap, authored
// WCMP weights must be joined onto the resolved kernel legs (and reflect a
// weight-only 3:1 -> 1:3 swap with unchanged gateway addresses) without
// affecting non-static routes.
func TestRecursiveStaticWCMPPreservesWeightsAcrossSwap19730(t *testing.T) {
	origImport := learnedRouteImportFn
	t.Cleanup(func() { learnedRouteImportFn = origImport })

	interfaces := []InterfaceSnapshot{
		{
			Name:      "ge-0/0/0.0",
			LinuxName: "ge-0-0-0",
			Ifindex:   10,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "192.0.2.1/24", Primary: true},
				{Family: "inet6", Address: "2001:db8:1::1/64", Primary: true},
			},
		},
		{
			Name:      "ge-0/0/1.0",
			LinuxName: "ge-0-0-1",
			Ifindex:   11,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "198.51.100.1/24", Primary: true},
				{Family: "inet6", Address: "2001:db8:2::1/64", Primary: true},
			},
		},
	}

	// FRR staticd resolves the two bare recursive gateways (10.10.0.1 and
	// 10.20.0.1) via separate transit subnets into two equal-weight kernel legs
	// (returned in reverse order to prove positional matching by resolved leg,
	// not slice index).
	learnedRouteImportFn = func([]int) ([]routing.LearnedRoute, error) {
		return []routing.LearnedRoute{
			// Transit routes learned via OSPF.
			{
				TableID:        unix.RT_TABLE_MAIN,
				Family:         netlink.FAMILY_V4,
				Destination:    "10.10.0.0/24",
				NextHops:       []string{"192.0.2.254@ge-0-0-0"},
				NextHopWeights: []uint32{1},
				Protocol:       "ospf",
			},
			{
				TableID:        unix.RT_TABLE_MAIN,
				Family:         netlink.FAMILY_V4,
				Destination:    "10.20.0.0/24",
				NextHops:       []string{"198.51.100.254@ge-0-0-1"},
				NextHopWeights: []uint32{1},
				Protocol:       "ospf",
			},
			// FRR staticd resolved copy for 203.0.113.0/24 with flat 1:1 kernel weights.
			{
				TableID:        unix.RT_TABLE_MAIN,
				Family:         netlink.FAMILY_V4,
				Destination:    "203.0.113.0/24",
				NextHops:       []string{"198.51.100.254@ge-0-0-1", "192.0.2.254@ge-0-0-0"},
				NextHopWeights: []uint32{1, 1},
				Protocol:       "static",
			},
			// IPv6 transit routes + FRR staticd resolved copy.
			{
				TableID:        unix.RT_TABLE_MAIN,
				Family:         netlink.FAMILY_V6,
				Destination:    "2001:db8:10::/48",
				NextHops:       []string{"2001:db8:1::fe@ge-0-0-0"},
				NextHopWeights: []uint32{1},
				Protocol:       "ospf",
			},
			{
				TableID:        unix.RT_TABLE_MAIN,
				Family:         netlink.FAMILY_V6,
				Destination:    "2001:db8:20::/48",
				NextHops:       []string{"2001:db8:2::fe@ge-0-0-1"},
				NextHopWeights: []uint32{1},
				Protocol:       "ospf",
			},
			{
				TableID:        unix.RT_TABLE_MAIN,
				Family:         netlink.FAMILY_V6,
				Destination:    "2001:db8:200::/48",
				NextHops:       []string{"2001:db8:1::fe@ge-0-0-0", "2001:db8:2::fe@ge-0-0-1"},
				NextHopWeights: []uint32{1, 1},
				Protocol:       "static",
			},
			// Control: non-static BGP route at another prefix must NOT be rewritten.
			{
				TableID:        unix.RT_TABLE_MAIN,
				Family:         netlink.FAMILY_V4,
				Destination:    "198.18.0.0/24",
				NextHops:       []string{"192.0.2.254@ge-0-0-0", "198.51.100.254@ge-0-0-1"},
				NextHopWeights: []uint32{1, 1},
				Protocol:       "bgp",
			},
		}, nil
	}

	makeCfg := func(wA, wB int) *config.Config {
		return &config.Config{
			RoutingOptions: config.RoutingOptionsConfig{
				StaticRoutes: []*config.StaticRoute{
					{
						Destination: "203.0.113.0/24",
						NextHops: []config.NextHopEntry{
							{Address: "10.10.0.1", Weight: wA},
							{Address: "10.20.0.1", Weight: wB},
						},
					},
					{
						Destination: "198.18.0.0/24",
						NextHops: []config.NextHopEntry{
							{Address: "10.10.0.1", Weight: 9},
							{Address: "10.20.0.1", Weight: 1},
						},
					},
				},
				Inet6StaticRoutes: []*config.StaticRoute{
					{
						Destination: "2001:db8:200::/48",
						NextHops: []config.NextHopEntry{
							{Address: "2001:db8:10::1", Weight: wA},
							{Address: "2001:db8:20::1", Weight: wB},
						},
					},
				},
			},
		}
	}

	findRoute := func(routes []RouteSnapshot, dst string) *RouteSnapshot {
		for i := range routes {
			if routes[i].Destination == dst {
				return &routes[i]
			}
		}
		return nil
	}

	// Step 1: 3:1 split -> 10.10.0.1 (192.0.2.254) gets 3, 10.20.0.1 (198.51.100.254) gets 1.
	routes31, _, err := buildRouteSnapshots(makeCfg(3, 1), interfaces, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots(3:1) failed: %v", err)
	}
	v4_31 := findRoute(routes31, "203.0.113.0/24")
	if v4_31 == nil {
		t.Fatal("missing IPv4 recursive static route 203.0.113.0/24")
	}
	// Kernel legs are [198.51.100.254@ge-0-0-1, 192.0.2.254@ge-0-0-0] -> weights must be [1, 3].
	if !reflect.DeepEqual(v4_31.NextHopWeights, []uint32{1, 3}) {
		t.Fatalf("IPv4 3:1 weights = %v for legs %v, want [1 3]", v4_31.NextHopWeights, v4_31.NextHops)
	}
	v6_31 := findRoute(routes31, "2001:db8:200::/48")
	if v6_31 == nil {
		t.Fatal("missing IPv6 recursive static route 2001:db8:200::/48")
	}
	if !reflect.DeepEqual(v6_31.NextHopWeights, []uint32{3, 1}) {
		t.Fatalf("IPv6 3:1 weights = %v for legs %v, want [3 1]", v6_31.NextHopWeights, v6_31.NextHops)
	}
	// BGP route at 198.18.0.0/24 must NOT inherit static weights.
	bgp := findRoute(routes31, "198.18.0.0/24")
	if bgp == nil || len(bgp.NextHopWeights) != 0 {
		t.Fatalf("non-static BGP route must retain default equal weights, got %+v", bgp)
	}

	// Step 2: weight-only swap 3:1 -> 1:3 with unchanged gateway addresses.
	routes13, _, err := buildRouteSnapshots(makeCfg(1, 3), interfaces, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots(1:3) failed: %v", err)
	}
	v4_13 := findRoute(routes13, "203.0.113.0/24")
	if v4_13 == nil {
		t.Fatal("missing IPv4 recursive static route after swap")
	}
	if !reflect.DeepEqual(v4_13.NextHopWeights, []uint32{3, 1}) {
		t.Fatalf("IPv4 1:3 weights = %v for legs %v, want [3 1]", v4_13.NextHopWeights, v4_13.NextHops)
	}
	v6_13 := findRoute(routes13, "2001:db8:200::/48")
	if v6_13 == nil {
		t.Fatal("missing IPv6 recursive static route after swap")
	}
	if !reflect.DeepEqual(v6_13.NextHopWeights, []uint32{1, 3}) {
		t.Fatalf("IPv6 1:3 weights = %v for legs %v, want [1 3]", v6_13.NextHopWeights, v6_13.NextHops)
	}
}
