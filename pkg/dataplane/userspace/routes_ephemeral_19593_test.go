package userspace

import (
	"net"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestEphemeralRoutesConvergeInHelperFIBSnapshot19593 exercises the full
// production importer chain (routing.ImportLearnedRoutes -> buildRouteSnapshots)
// across add, preference arbitration against configured routes, replacement,
// fallback, discard, weighted ECMP, IPv6, and expiry withdrawal.
//
// RED on revert:
//   - dropping RTProtoEphemeral from learnedRouteProtocols removes all routes;
//   - dropping EphemeralPreferenceFromPriority resets preference to 200 and
//     lets a pref-150 configured route suppress a pref-120 ephemeral route.
func TestEphemeralRoutesConvergeInHelperFIBSnapshot19593(t *testing.T) {
	mustCIDR := func(s string) *net.IPNet {
		t.Helper()
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("parse CIDR %q: %v", s, err)
		}
		return n
	}

	var kernelV4, kernelV6 []netlink.Route
	t.Cleanup(routing.SetLearnedRouteListFnForTest(func(family int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
		if filter != nil && filter.Table != unix.RT_TABLE_MAIN {
			return nil, nil
		}
		if family == netlink.FAMILY_V6 {
			return append([]netlink.Route(nil), kernelV6...), nil
		}
		return append([]netlink.Route(nil), kernelV4...), nil
	}))
	withLearnedRoutes(t, routing.ImportLearnedRoutes)

	cfg := &config.Config{}
	cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{
		// Worse configured route (pref 150) — an ephemeral pref-120 route must outrank it.
		{
			Destination: "198.51.100.10/32",
			Preference:  150,
			NextHops:    []config.NextHopEntry{{Address: "10.0.0.99"}},
		},
		// Standard static route (pref 5) — an ephemeral pref-150 route must yield to it.
		{
			Destination: "198.51.100.50/32",
			Preference:  5,
			NextHops:    []config.NextHopEntry{{Address: "10.0.0.5"}},
		},
	}

	// Phase 1: Add IPv4 unicast (pref 120), IPv4 losing unicast (pref 150),
	// IPv4 weighted ECMP (pref 110), IPv6 unicast (pref 95), IPv6 discard (pref 180).
	kernelV4 = []netlink.Route{
		{
			Dst:      mustCIDR("198.51.100.10/32"),
			Gw:       net.ParseIP("10.0.0.2"),
			Type:     unix.RTN_UNICAST,
			Protocol: netlink.RouteProtocol(routing.RTProtoEphemeral),
			Priority: routing.EphemeralRoutePriority(120, 0),
		},
		{
			Dst:      mustCIDR("198.51.100.50/32"),
			Gw:       net.ParseIP("10.0.0.50"),
			Type:     unix.RTN_UNICAST,
			Protocol: netlink.RouteProtocol(routing.RTProtoEphemeral),
			Priority: routing.EphemeralRoutePriority(150, 0),
		},
		{
			Dst:      mustCIDR("198.51.100.20/32"),
			Type:     unix.RTN_UNICAST,
			Protocol: netlink.RouteProtocol(routing.RTProtoEphemeral),
			Priority: routing.EphemeralRoutePriority(110, 0),
			MultiPath: []*netlink.NexthopInfo{
				{Gw: net.ParseIP("10.0.0.11"), Hops: 3}, // weight 4
				{Gw: net.ParseIP("10.0.0.12"), Hops: 1}, // weight 2
			},
		},
	}
	kernelV6 = []netlink.Route{
		{
			Dst:      mustCIDR("2001:db8:10::/48"),
			Gw:       net.ParseIP("2001:db8::10"),
			Type:     unix.RTN_UNICAST,
			Protocol: netlink.RouteProtocol(routing.RTProtoEphemeral),
			Priority: routing.EphemeralRoutePriority(95, 2),
		},
		{
			Dst:      mustCIDR("2001:db8:bad::/48"),
			Type:     unix.RTN_BLACKHOLE,
			Protocol: netlink.RouteProtocol(routing.RTProtoEphemeral),
			Priority: routing.EphemeralRoutePriority(180, 0),
		},
	}

	snaps, _, err := buildRouteSnapshots(cfg, nil, nil)
	if err != nil {
		t.Fatalf("phase 1 buildRouteSnapshots: %v", err)
	}

	// 198.51.100.10/32: both ephemeral (pref 120) and configured fallback (pref 150) present.
	hits10 := snapshotFor(t, "inet.0", "inet", "198.51.100.10/32", snaps)
	var sawEph10, sawCfg10 bool
	for _, h := range hits10 {
		if h.Preference == 120 && reflect.DeepEqual(h.NextHops, []string{"10.0.0.2"}) {
			sawEph10 = true
		}
		if h.Preference == 150 && reflect.DeepEqual(h.NextHops, []string{"10.0.0.99"}) {
			sawCfg10 = true
		}
	}
	if !sawEph10 || !sawCfg10 {
		t.Fatalf("198.51.100.10/32 snapshots = %+v, want ephemeral pref 120 (10.0.0.2) + static pref 150 (10.0.0.99)", hits10)
	}

	// 198.51.100.50/32: static pref 5 suppresses ephemeral pref 150.
	hits50 := snapshotFor(t, "inet.0", "inet", "198.51.100.50/32", snaps)
	if len(hits50) != 1 || hits50[0].Preference != 5 || !reflect.DeepEqual(hits50[0].NextHops, []string{"10.0.0.5"}) {
		t.Fatalf("198.51.100.50/32 snapshots = %+v, want sole static pref 5", hits50)
	}

	// 198.51.100.20/32: weighted ECMP preserved with pref 110.
	hits20 := snapshotFor(t, "inet.0", "inet", "198.51.100.20/32", snaps)
	if len(hits20) != 1 || hits20[0].Preference != 110 ||
		!reflect.DeepEqual(hits20[0].NextHops, []string{"10.0.0.11", "10.0.0.12"}) ||
		!reflect.DeepEqual(hits20[0].NextHopWeights, []uint32{4, 2}) {
		t.Fatalf("198.51.100.20/32 ECMP snapshots = %+v", hits20)
	}

	// IPv6 unicast + discard preserved with their decoded preferences.
	hitsV6 := snapshotFor(t, "inet6.0", "inet6", "2001:db8:10::/48", snaps)
	if len(hitsV6) != 1 || hitsV6[0].Preference != 95 || !reflect.DeepEqual(hitsV6[0].NextHops, []string{"2001:db8::10"}) {
		t.Fatalf("2001:db8:10::/48 snapshots = %+v", hitsV6)
	}
	hitsV6Drop := snapshotFor(t, "inet6.0", "inet6", "2001:db8:bad::/48", snaps)
	if len(hitsV6Drop) != 1 || !hitsV6Drop[0].Discard || hitsV6Drop[0].Preference != 180 {
		t.Fatalf("2001:db8:bad::/48 snapshots = %+v", hitsV6Drop)
	}

	// Phase 2: Replacement & fallback — 198.51.100.10/32 falls back to a worse
	// ephemeral source (pref 135, next-hop 10.0.0.3), and 198.51.100.20/32 expires.
	kernelV4 = []netlink.Route{
		{
			Dst:      mustCIDR("198.51.100.10/32"),
			Gw:       net.ParseIP("10.0.0.3"),
			Type:     unix.RTN_UNICAST,
			Protocol: netlink.RouteProtocol(routing.RTProtoEphemeral),
			Priority: routing.EphemeralRoutePriority(135, 0),
		},
	}
	kernelV6 = nil

	snaps, _, err = buildRouteSnapshots(cfg, nil, nil)
	if err != nil {
		t.Fatalf("phase 2 buildRouteSnapshots: %v", err)
	}
	hits10 = snapshotFor(t, "inet.0", "inet", "198.51.100.10/32", snaps)
	var sawFallback10 bool
	for _, h := range hits10 {
		if h.Preference == 120 {
			t.Fatalf("stale pref-120 ephemeral route survived replacement: %+v", hits10)
		}
		if h.Preference == 135 && reflect.DeepEqual(h.NextHops, []string{"10.0.0.3"}) {
			sawFallback10 = true
		}
	}
	if !sawFallback10 {
		t.Fatalf("fallback ephemeral route missing after replacement: %+v", hits10)
	}
	if hits20 = snapshotFor(t, "inet.0", "inet", "198.51.100.20/32", snaps); len(hits20) != 0 {
		t.Fatalf("expired ECMP route survived withdrawal: %+v", hits20)
	}
	if hitsV6 = snapshotFor(t, "inet6.0", "inet6", "2001:db8:10::/48", snaps); len(hitsV6) != 0 {
		t.Fatalf("expired v6 route survived withdrawal: %+v", hitsV6)
	}
}
