package routing

import (
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestImportLearnedEphemeralDevOnlyRoutes19988 verifies that single-path and
// ECMP interface-only RTProtoEphemeral (0x59) routes (CNI pod /32s, Tailscale
// dev-only routes) import as `@<netdev>` device-bound next hops while ordinary
// gateway-less connected/static routes remain excluded (#19988).
func TestImportLearnedEphemeralDevOnlyRoutes19988(t *testing.T) {
	origList := learnedRouteListFn
	origLink := learnedRouteLinkNameFn
	t.Cleanup(func() {
		learnedRouteListFn = origList
		learnedRouteLinkNameFn = origLink
	})

	linkNames := map[int]string{
		41: "veth_pod0",
		42: "tailscale0",
		43: "veth_ecmp0",
		44: "veth_ecmp1",
	}
	learnedRouteLinkNameFn = func(index int) (string, error) {
		if name, ok := linkNames[index]; ok {
			return name, nil
		}
		return "", errors.New("no such link")
	}

	_, pod4, _ := net.ParseCIDR("10.244.1.7/32")
	_, ecmp4, _ := net.ParseCIDR("10.244.2.0/24")
	_, dead4, _ := net.ParseCIDR("10.244.3.7/32")
	_, unres4, _ := net.ParseCIDR("10.244.4.7/32")
	_, conn4, _ := net.ParseCIDR("10.244.0.0/24")
	_, static4, _ := net.ParseCIDR("198.51.100.0/24")
	_, ts6, _ := net.ParseCIDR("fd7a:115c:a1e0::42/128")

	learnedRouteListFn = func(family int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
		if filter.Table != unix.RT_TABLE_MAIN {
			return nil, nil
		}
		switch family {
		case netlink.FAMILY_V4:
			return []netlink.Route{
				// Single-path CNI pod /32 (proto 0x59, Gw nil, LinkIndex 41).
				{
					Table:     unix.RT_TABLE_MAIN,
					Type:      unix.RTN_UNICAST,
					Protocol:  netlink.RouteProtocol(RTProtoEphemeral),
					Priority:  EphemeralRoutePriority(15, 0),
					Dst:       pod4,
					LinkIndex: 41,
				},
				// ECMP dev-only ephemeral route with 2 live legs and 1 dead leg.
				{
					Table:    unix.RT_TABLE_MAIN,
					Type:     unix.RTN_UNICAST,
					Protocol: netlink.RouteProtocol(RTProtoEphemeral),
					Priority: EphemeralRoutePriority(20, 0),
					Dst:      ecmp4,
					MultiPath: []*netlink.NexthopInfo{
						{LinkIndex: 43, Hops: 1}, // weight 2
						{LinkIndex: 44, Hops: 0}, // weight 1
						{LinkIndex: 41, Flags: unix.RTNH_F_LINKDOWN},
					},
				},
				// Link-down single-path ephemeral route: MUST be dropped.
				{
					Table:     unix.RT_TABLE_MAIN,
					Type:      unix.RTN_UNICAST,
					Protocol:  netlink.RouteProtocol(RTProtoEphemeral),
					Priority:  EphemeralRoutePriority(15, 0),
					Dst:       dead4,
					LinkIndex: 41,
					Flags:     unix.RTNH_F_LINKDOWN,
				},
				// Unresolvable LinkIndex ephemeral route: MUST be dropped.
				{
					Table:     unix.RT_TABLE_MAIN,
					Type:      unix.RTN_UNICAST,
					Protocol:  netlink.RouteProtocol(RTProtoEphemeral),
					Priority:  EphemeralRoutePriority(15, 0),
					Dst:       unres4,
					LinkIndex: 999,
				},
				// Ordinary connected route (RTPROT_KERNEL, Gw nil): MUST stay excluded.
				{
					Table:     unix.RT_TABLE_MAIN,
					Type:      unix.RTN_UNICAST,
					Protocol:  unix.RTPROT_KERNEL,
					Dst:       conn4,
					LinkIndex: 41,
				},
				// Ordinary static dev-only route (RTPROT_STATIC, Gw nil): MUST stay excluded.
				{
					Table:     unix.RT_TABLE_MAIN,
					Type:      unix.RTN_UNICAST,
					Protocol:  unix.RTPROT_STATIC,
					Dst:       static4,
					LinkIndex: 41,
				},
			}, nil
		case netlink.FAMILY_V6:
			return []netlink.Route{
				// Single-path Tailscale IPv6 /128 (proto 0x59, Gw nil, LinkIndex 42).
				{
					Table:     unix.RT_TABLE_MAIN,
					Type:      unix.RTN_UNICAST,
					Protocol:  netlink.RouteProtocol(RTProtoEphemeral),
					Priority:  EphemeralRoutePriority(15, 0),
					Dst:       ts6,
					LinkIndex: 42,
				},
			}, nil
		}
		return nil, nil
	}

	got, err := ImportLearnedRoutes([]int{unix.RT_TABLE_MAIN})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes: %v", err)
	}
	byDst := make(map[string]LearnedRoute, len(got))
	for _, lr := range got {
		byDst[lr.Destination] = lr
	}

	if len(byDst) != 3 {
		t.Fatalf("expected exactly 3 imported routes (pod4, ecmp4, ts6), got %d: %+v", len(byDst), got)
	}
	podRoute, ok := byDst["10.244.1.7/32"]
	if !ok || !slices.Equal(podRoute.NextHops, []string{"@veth_pod0"}) || podRoute.Protocol != "ephemeral" {
		t.Fatalf("pod /32 route = %+v, want NextHops=[@veth_pod0] proto=ephemeral", podRoute)
	}
	ecmpRoute, ok := byDst["10.244.2.0/24"]
	if !ok || !slices.Equal(ecmpRoute.NextHops, []string{"@veth_ecmp0", "@veth_ecmp1"}) || !slices.Equal(ecmpRoute.NextHopWeights, []uint32{2, 1}) {
		t.Fatalf("ecmp route = %+v, want NextHops=[@veth_ecmp0 @veth_ecmp1] weights=[2 1]", ecmpRoute)
	}
	tsRoute, ok := byDst["fd7a:115c:a1e0::42/128"]
	if !ok || !slices.Equal(tsRoute.NextHops, []string{"@tailscale0"}) || tsRoute.Family != netlink.FAMILY_V6 {
		t.Fatalf("tailscale v6 route = %+v, want NextHops=[@tailscale0] v6", tsRoute)
	}
}
