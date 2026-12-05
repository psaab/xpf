package userspace

import (
	"net"
	"reflect"
	"syscall"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func mustMappedV6IPNet19219(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", cidr, err)
	}
	return dst
}

func TestLearnedIPv4MappedIPv6RouteSnapshots19219(t *testing.T) {
	oldRuleList := ruleListFn
	t.Cleanup(func() { ruleListFn = oldRuleList })
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }

	restoreNetlink := routing.SetLearnedRouteListFnForTest(func(family int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
		if family != netlink.FAMILY_V6 || filter == nil || filter.Table != 254 {
			return nil, nil
		}
		return []netlink.Route{
			{
				Dst:      mustMappedV6IPNet19219(t, "::ffff:192.0.2.0/120"),
				Type:     unix.RTN_BLACKHOLE,
				Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
			},
			{
				Dst:      mustMappedV6IPNet19219(t, "::ffff:198.51.100.0/120"),
				Gw:       net.ParseIP("2001:db8::1"),
				Type:     unix.RTN_UNICAST,
				Protocol: netlink.RouteProtocol(unix.RTPROT_BGP),
			},
			{
				Dst:      mustMappedV6IPNet19219(t, "::ffff:0:0/96"),
				Type:     unix.RTN_BLACKHOLE,
				Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
				Priority: 20,
			},
		}, nil
	})
	t.Cleanup(restoreNetlink)
	withLearnedRoutes(t, routing.ImportLearnedRoutes)

	out, _, err := buildRouteSnapshots(&config.Config{}, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}

	bh := snapshotFor(t, "inet6.0", "inet6", "::ffff:192.0.2.0/120", out)
	if len(bh) != 1 || !bh[0].Discard || bh[0].ClusterTerminal {
		t.Fatalf("mapped v6 blackhole snapshot = %+v (all=%+v), want 1 discard non-cluster-terminal row", bh, out)
	}

	uc := snapshotFor(t, "inet6.0", "inet6", "::ffff:198.51.100.0/120", out)
	if len(uc) != 1 || !reflect.DeepEqual(uc[0].NextHops, []string{"2001:db8::1"}) {
		t.Fatalf("mapped v6 unicast snapshot = %+v (all=%+v), want 1 row with nexthop 2001:db8::1", uc, out)
	}

	m96 := snapshotFor(t, "inet6.0", "inet6", "::ffff:0.0.0.0/96", out)
	if len(m96) != 1 || !m96[0].Discard || m96[0].ClusterTerminal {
		t.Fatalf("mapped v6 /96 snapshot = %+v (all=%+v), want 1 discard ClusterTerminal=false row", m96, out)
	}
}

func TestCanonicalRoutePrefixAndOverlayPreserveIPv4MappedIPv619219(t *testing.T) {
	if got := canonicalRoutePrefix("::ffff:192.0.2.5/120"); got != "::ffff:192.0.2.0/120" {
		t.Fatalf("canonicalRoutePrefix(::ffff:192.0.2.5/120) = %q, want ::ffff:192.0.2.0/120", got)
	}
	if got := canonicalRoutePrefix("::ffff:0:0/96"); got != "::ffff:0.0.0.0/96" {
		t.Fatalf("canonicalRoutePrefix(::ffff:0:0/96) = %q, want ::ffff:0.0.0.0/96", got)
	}

	base := []RouteSnapshot{
		{Table: "inet.0", Family: "inet", Destination: "192.0.2.0/24", NextHops: []string{"192.0.2.1"}, Preference: 5},
		{Table: "inet6.0", Family: "inet6", Destination: "::ffff:192.0.2.0/120", NextHops: []string{"2001:db8::1"}, Preference: 5},
	}
	overlay := []config.RouteOverlayEntry{
		{Destination: "::ffff:192.0.2.5/120", NextHop: "2001:db8::2"},
	}
	got := applyRouteOverlay(&config.Config{}, base, overlay)

	v4 := snapshotFor(t, "inet.0", "inet", "192.0.2.0/24", got)
	if len(v4) != 1 || !reflect.DeepEqual(v4[0].NextHops, []string{"192.0.2.1"}) {
		t.Fatalf("native v4 route altered by mapped v6 overlay: %+v", got)
	}
	v6 := snapshotFor(t, "inet6.0", "inet6", "::ffff:192.0.2.0/120", got)
	if len(v6) != 1 || !reflect.DeepEqual(v6[0].NextHops, []string{"2001:db8::2"}) || v6[0].Preference != 1 {
		t.Fatalf("mapped v6 overlay route = %+v (all=%+v), want ::ffff:192.0.2.0/120 via 2001:db8::2 pref 1", v6, got)
	}
}

func TestIPRuleMirrorPreservesIPv4MappedIPv619219(t *testing.T) {
	oldRuleList := ruleListFn
	t.Cleanup(func() { ruleListFn = oldRuleList })

	cfg := &config.Config{
		RoutingOptions: config.RoutingOptionsConfig{
			RibGroups: map[string]*config.RibGroup{
				"rg-b-to-a": {
					Name:       "rg-b-to-a",
					ImportRibs: []string{"alpha.inet6.0"},
				},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "alpha", TableID: 101},
			{Name: "beta", TableID: 102, InterfaceRoutesRibGroupV6: "rg-b-to-a"},
		},
	}

	mappedDst := mustMappedV6IPNet19219(t, "::ffff:192.0.2.0/120")
	ruleListFn = func(family int) ([]netlink.Rule, error) {
		if family != syscall.AF_INET6 {
			return nil, nil
		}
		return []netlink.Rule{
			{
				Family:   syscall.AF_INET6,
				Priority: 2100,
				Table:    102,
				Dst:      mappedDst,
				Goto:     -1, Flow: -1, SuppressIfgroup: -1, SuppressPrefixlen: -1,
			},
			{
				Family:   syscall.AF_INET6,
				Priority: routing.RibGroupReturnRulePriority,
				Table:    102,
				IifName:  "vrf-alpha",
				Dst:      mappedDst,
				Goto:     -1, Flow: -1, SuppressIfgroup: -1, SuppressPrefixlen: -1,
			},
		}, nil
	}

	out, _, err := buildRouteSnapshots(cfg, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}

	mainLeak := snapshotFor(t, "inet6.0", "inet6", "::ffff:192.0.2.0/120", out)
	if len(mainLeak) != 1 || mainLeak[0].NextTable != "beta.inet6.0" {
		t.Fatalf("main->beta leak = %+v (all=%+v), want ::ffff:192.0.2.0/120 -> beta.inet6.0", mainLeak, out)
	}
	retLeak := snapshotFor(t, "alpha.inet6.0", "inet6", "::ffff:192.0.2.0/120", out)
	if len(retLeak) != 1 || retLeak[0].NextTable != "beta.inet6.0" {
		t.Fatalf("alpha->beta return leak = %+v (all=%+v), want ::ffff:192.0.2.0/120 -> beta.inet6.0", retLeak, out)
	}
}

func TestLearnedRouteFamilyMismatchDroppedDefenseInDepth19219(t *testing.T) {
	oldRuleList := ruleListFn
	t.Cleanup(func() { ruleListFn = oldRuleList })
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }

	withLearnedRoutes(t, fixedLearned(
		routing.LearnedRoute{
			TableID:     254,
			Family:      netlink.FAMILY_V6,
			Destination: "192.0.2.0/24", // v4 literal tagged FAMILY_V6
			Discard:     true,
			Protocol:    "static",
		},
		routing.LearnedRoute{
			TableID:     254,
			Family:      netlink.FAMILY_V4,
			Destination: "::ffff:192.0.2.0/120", // v6 literal tagged FAMILY_V4
			Discard:     true,
			Protocol:    "static",
		},
		routing.LearnedRoute{
			TableID:     254,
			Family:      netlink.FAMILY_V6,
			Destination: "2001:db8:cafe::/48",
			Discard:     true,
			Protocol:    "static",
		},
	))

	out, _, err := buildRouteSnapshots(&config.Config{}, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}
	if bad := snapshotFor(t, "inet6.0", "inet6", "192.0.2.0/24", out); len(bad) != 0 {
		t.Fatalf("mismatched v4-in-inet6 row was not dropped: %+v", bad)
	}
	if bad := snapshotFor(t, "inet.0", "inet", "::ffff:192.0.2.0/120", out); len(bad) != 0 {
		t.Fatalf("mismatched v6-in-inet row was not dropped: %+v", bad)
	}
	if good := snapshotFor(t, "inet6.0", "inet6", "2001:db8:cafe::/48", out); len(good) != 1 || !good[0].Discard {
		t.Fatalf("valid sibling route missing after dropping mismatched rows: %+v", out)
	}
}

func TestRouteDestinationMatchesFamily19219(t *testing.T) {
	cases := []struct {
		name   string
		dest   string
		family string
		want   bool
	}{
		{"v4 matches inet", "192.0.2.0/24", "inet", true},
		{"v4 contradicts inet6", "192.0.2.0/24", "inet6", false},
		{"mapped v6 matches inet6", "::ffff:192.0.2.0/120", "inet6", true},
		{"mapped v6 contradicts inet", "::ffff:192.0.2.0/120", "inet", false},
		{"padded v4 #12507 matches inet", "10.0.0.0/008", "inet", true},
		{"padded v4 #12507 contradicts inet6", "10.0.0.0/008", "inet6", false},
		{"padded v6 #12507 matches inet6", "2001:db8::/0032", "inet6", true},
		{"padded v6 #12507 contradicts inet", "2001:db8::/0032", "inet", false},
		{"padded mapped v6 #12507 matches inet6", "::ffff:192.0.2.0/0120", "inet6", true},
		{"padded mapped v6 #12507 contradicts inet", "::ffff:192.0.2.0/0120", "inet", false},
		{"empty family unconstrained v4", "192.0.2.0/24", "", true},
		{"empty family unconstrained mapped v6", "::ffff:192.0.2.0/120", "", true},
		{"unknown family rejected", "192.0.2.0/24", "mpls", false},
		{"unknown family rejected v6", "::ffff:192.0.2.0/120", "mpls", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := routeDestinationMatchesFamily(tc.dest, tc.family); got != tc.want {
				t.Fatalf("routeDestinationMatchesFamily(%q, %q) = %v, want %v", tc.dest, tc.family, got, tc.want)
			}
		})
	}
}

func TestValidateRouteSnapshotForWireDropsFamilyMismatch19219(t *testing.T) {
	if _, ok := validateRouteSnapshotForWire(RouteSnapshot{
		Table: "inet6.0", Family: "inet6", Destination: "192.0.2.0/24", Discard: true,
	}); ok {
		t.Fatal("expected v4 destination in inet6 snapshot to be dropped")
	}
	if _, ok := validateRouteSnapshotForWire(RouteSnapshot{
		Table: "inet.0", Family: "inet", Destination: "::ffff:192.0.2.0/120", Discard: true,
	}); ok {
		t.Fatal("expected mapped v6 destination in inet snapshot to be dropped")
	}
	if _, ok := validateRouteSnapshotForWire(RouteSnapshot{
		Table: "inet.0", Family: "mpls", Destination: "192.0.2.0/24", Discard: true,
	}); ok {
		t.Fatal("expected unknown family snapshot to be dropped")
	}
	got, ok := validateRouteSnapshotForWire(RouteSnapshot{
		Table: "inet6.0", Family: "inet6", Destination: "::ffff:192.0.2.0/120", Discard: true,
	})
	if !ok || got.Destination != "::ffff:192.0.2.0/120" {
		t.Fatalf("mapped v6 snapshot = (%+v, %v), want preserved", got, ok)
	}
	// #12507 helper-refused padded mask must still pass through for fail-closed Rust refusal.
	padded, ok := validateRouteSnapshotForWire(RouteSnapshot{
		Table: "inet.0", Family: "inet", Destination: "10.0.0.0/008", Discard: true,
	})
	if !ok || padded.Destination != "10.0.0.0/008" {
		t.Fatalf("#12507 padded v4 snapshot = (%+v, %v), want preserved verbatim", padded, ok)
	}
}

func TestCanonicalRoutePrefixAndOverlayPaddedMasks19219(t *testing.T) {
	if got := canonicalRoutePrefix("10.0.0.0/08"); got != "10.0.0.0/8" {
		t.Fatalf("canonicalRoutePrefix(10.0.0.0/08) = %q, want 10.0.0.0/8", got)
	}
	if got := canonicalRoutePrefix("2001:db8::/064"); got != "2001:db8::/64" {
		t.Fatalf("canonicalRoutePrefix(2001:db8::/064) = %q, want 2001:db8::/64", got)
	}

	base := []RouteSnapshot{
		{Table: "inet.0", Family: "inet", Destination: "10.0.0.0/8", NextHops: []string{"192.0.2.1"}, Preference: 5},
		{Table: "inet6.0", Family: "inet6", Destination: "2001:db8::/64", NextHops: []string{"2001:db8::1"}, Preference: 5},
	}
	overlay := []config.RouteOverlayEntry{
		{Destination: "10.0.0.0/08", NextHop: "192.0.2.2"},
		{Destination: "2001:db8::/064", NextHop: "2001:db8::2"},
	}
	got := applyRouteOverlay(&config.Config{}, base, overlay)
	if v4 := snapshotFor(t, "inet.0", "inet", "10.0.0.0/8", got); len(v4) != 1 || !reflect.DeepEqual(v4[0].NextHops, []string{"192.0.2.2"}) {
		t.Fatalf("padded v4 overlay result = %+v (all=%+v)", v4, got)
	}
	if v6 := snapshotFor(t, "inet6.0", "inet6", "2001:db8::/64", got); len(v6) != 1 || !reflect.DeepEqual(v6[0].NextHops, []string{"2001:db8::2"}) {
		t.Fatalf("padded v6 overlay result = %+v (all=%+v)", v6, got)
	}
}

func TestPmechRoutePrefixPreservesIPv4MappedIPv619219(t *testing.T) {
	mapped120 := mustMappedV6IPNet19219(t, "::ffff:192.0.2.0/120")
	mapped96 := mustMappedV6IPNet19219(t, "::ffff:0:0/96")
	_, nativeV4, _ := net.ParseCIDR("192.0.2.0/24")

	pfx, fam, ok := pmechRoutePrefix(netlink.Route{Family: unix.AF_INET6, Dst: mapped120})
	if !ok || fam != "inet6" || pfx.String() != "::ffff:192.0.2.0/120" {
		t.Fatalf("pmech AF_INET6 ::ffff:/120 = (%v, %q, %v), want ::ffff:192.0.2.0/120 inet6", pfx, fam, ok)
	}
	pfx, fam, ok = pmechRoutePrefix(netlink.Route{Family: 0, Dst: mapped120})
	if !ok || fam != "inet6" || pfx.String() != "::ffff:192.0.2.0/120" {
		t.Fatalf("pmech family=0 ::ffff:/120 = (%v, %q, %v), want ::ffff:192.0.2.0/120 inet6", pfx, fam, ok)
	}
	pfx, fam, ok = pmechRoutePrefix(netlink.Route{Family: unix.AF_INET6, Dst: mapped96})
	if !ok || fam != "inet6" || pfx.String() != "::ffff:0.0.0.0/96" {
		t.Fatalf("pmech AF_INET6 ::ffff:/96 = (%v, %q, %v), want ::ffff:0.0.0.0/96 inet6", pfx, fam, ok)
	}
	pfx, fam, ok = pmechRoutePrefix(netlink.Route{Family: unix.AF_INET, Dst: nativeV4})
	if !ok || fam != "inet" || pfx.String() != "192.0.2.0/24" {
		t.Fatalf("pmech AF_INET 192.0.2.0/24 = (%v, %q, %v), want 192.0.2.0/24 inet", pfx, fam, ok)
	}
	if _, _, ok := pmechRoutePrefix(netlink.Route{Family: unix.AF_INET6, Dst: nativeV4}); ok {
		t.Fatal("pmech AF_INET6 with 32-bit v4 dst should be rejected")
	}
}
