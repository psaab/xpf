package routing

import (
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestImportAdoptsEphemeralRoutes19593 proves that kernel routes stamped with
// RTProtoEphemeral (0x59) are admitted by ImportLearnedRoutes across IPv4
// unicast, IPv6 unicast, IPv4/IPv6 discard (including priority 4242, which must
// not collide with the HA inactive-RG sentinel), and weighted ECMP.
//
// RED on revert: removing RTProtoEphemeral from learnedRouteProtocols drops all
// five routes below.
func TestImportAdoptsEphemeralRoutes19593(t *testing.T) {
	v4Unicast := unicast(mustCIDR(t, "198.51.100.10/32"), "10.0.0.2", RTProtoEphemeral)
	v4Unicast.Priority = EphemeralRoutePriority(120, 15)

	v4ECMP := netlink.Route{
		Dst:      mustCIDR(t, "198.51.100.20/32"),
		Type:     unix.RTN_UNICAST,
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		Priority: EphemeralRoutePriority(130, 0),
		MultiPath: []*netlink.NexthopInfo{
			{Gw: net.ParseIP("10.0.0.2"), Hops: 2}, // weight 3
			{Gw: net.ParseIP("10.0.0.3"), Hops: 0}, // weight 1
		},
	}

	// Priority 4242 (pref=4, metric=242) must NOT be misclassified as the HA
	// inactive-RG sentinel blackhole because its protocol is RTProtoEphemeral.
	v4Discard4242 := netlink.Route{
		Dst:      mustCIDR(t, "198.51.100.30/32"),
		Type:     unix.RTN_BLACKHOLE,
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		Priority: EphemeralRoutePriority(4, 242),
	}

	v6Unicast := unicast(mustCIDR(t, "2001:db8:1::/48"), "2001:db8::2", RTProtoEphemeral)
	v6Unicast.Priority = EphemeralRoutePriority(90, 5)

	v6Discard := netlink.Route{
		Dst:      mustCIDR(t, "2001:db8:dead::/48"),
		Type:     unix.RTN_BLACKHOLE,
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		Priority: EphemeralRoutePriority(200, 0),
	}

	withRouteLister(t, staticLister(map[[2]int][]netlink.Route{
		{netlink.FAMILY_V4, mainTableID}: {v4Unicast, v4ECMP, v4Discard4242},
		{netlink.FAMILY_V6, mainTableID}: {v6Unicast, v6Discard},
	}))

	got, err := ImportLearnedRoutes([]int{mainTableID})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("imported %d routes, want 5: %+v", len(got), got)
	}

	byDst := make(map[string]LearnedRoute, len(got))
	for _, lr := range got {
		if lr.Protocol != "ephemeral" {
			t.Errorf("route %s protocol = %q, want ephemeral", lr.Destination, lr.Protocol)
		}
		byDst[lr.Destination] = lr
	}

	if r := byDst["198.51.100.10/32"]; r.Metric != 120015 || !reflect.DeepEqual(r.NextHops, []string{"10.0.0.2"}) {
		t.Errorf("v4 unicast = %+v, want metric=120015 nh=[10.0.0.2]", r)
	}
	if r := byDst["198.51.100.20/32"]; r.Metric != 130000 ||
		!reflect.DeepEqual(r.NextHops, []string{"10.0.0.2", "10.0.0.3"}) ||
		!reflect.DeepEqual(r.NextHopWeights, []uint32{3, 1}) {
		t.Errorf("v4 ECMP = %+v, want metric=130000 nh=[10.0.0.2 10.0.0.3] weights=[3 1]", r)
	}
	if r := byDst["198.51.100.30/32"]; !r.Discard || r.Metric != 4242 {
		t.Errorf("v4 discard 4242 = %+v, want Discard=true metric=4242", r)
	}
	if r := byDst["2001:db8:1::/48"]; r.Family != netlink.FAMILY_V6 || r.Metric != 90005 || !reflect.DeepEqual(r.NextHops, []string{"2001:db8::2"}) {
		t.Errorf("v6 unicast = %+v, want v6 metric=90005 nh=[2001:db8::2]", r)
	}
	if r := byDst["2001:db8:dead::/48"]; r.Family != netlink.FAMILY_V6 || !r.Discard || r.Metric != 200000 {
		t.Errorf("v6 discard = %+v, want v6 Discard=true metric=200000", r)
	}
}

func TestEphemeralPreferenceFromPriority19593(t *testing.T) {
	for _, tc := range []struct {
		pref   int
		metric uint32
	}{
		{1, 0},
		{4, 242},
		{120, 15},
		{DefaultEphemeralPreference, 999},
		{255, 999},
	} {
		prio := EphemeralRoutePriority(tc.pref, tc.metric)
		got, ok := EphemeralPreferenceFromPriority(prio)
		if !ok || got != tc.pref {
			t.Errorf("EphemeralPreferenceFromPriority(%d) = (%d, %v), want (%d, true)", prio, got, ok, tc.pref)
		}
	}
	for _, bad := range []int{-1, 0, 999, 256000} {
		if got, ok := EphemeralPreferenceFromPriority(bad); ok {
			t.Errorf("EphemeralPreferenceFromPriority(%d) = (%d, true), want (_, false)", bad, got)
		}
	}
}

func TestNetlinkEphemeralApplierRoundTripThroughImportLearnedRoutes19593(t *testing.T) {
	// Verify that what netlinkEphemeralApplier writes into netlink is accepted
	// verbatim by ImportLearnedRoutes.
	fake := &fakeEphemeralNetlink{links: map[string]int{"eth0": 7}}
	applier := &netlinkEphemeralApplier{handle: fake}

	err := applier.ApplyEphemeralRoute(EphemeralFIBOp{
		Kind:    EphemeralOpInstall,
		Table:   "main",
		TableID: mainTableID,
		Route: EphemeralRouteCandidate{
			Prefix:     netip.MustParsePrefix("198.51.100.77/32"),
			Preference: 110,
			Metric:     7,
			NextHops:   []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.9")}},
		},
	})
	if err != nil {
		t.Fatalf("ApplyEphemeralRoute: %v", err)
	}
	if len(fake.replaced) != 1 {
		t.Fatalf("replaced = %d, want 1", len(fake.replaced))
	}
	installed := *fake.replaced[0]
	// Linux stamps RTN_UNICAST on unicast routes returned in route dumps.
	installed.Type = unix.RTN_UNICAST

	withRouteLister(t, staticLister(v4Main(installed)))
	got, err := ImportLearnedRoutes([]int{mainTableID})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes: %v", err)
	}
	if len(got) != 1 || got[0].Protocol != "ephemeral" || got[0].Destination != "198.51.100.77/32" || got[0].Metric != 110007 {
		t.Fatalf("round-trip import mismatch: %+v", got)
	}
}
