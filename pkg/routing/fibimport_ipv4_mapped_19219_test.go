package routing

import (
	"net"
	"os/exec"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #19219: kernel-learned IPv6 routes whose destination is in ::ffff:0:0/96
// (IPv4-mapped IPv6) must retain their IPv6 CIDR spelling. Go's
// net.IPNet.String() calls IP.To4() and slices Mask[12:], folding
// ::ffff:192.0.2.0/120 into "192.0.2.0/24" and ::ffff:0:0/96 into "0.0.0.0/0".
// Tagged as inet6/inet6.0, that poisoned the userspace helper snapshot with
// RouteFamilyMismatch and falsely marked ::ffff:0:0/96 as ClusterTerminal.

func mappedV6Dst(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", cidr, err)
	}
	if len(dst.IP) != net.IPv6len || len(dst.Mask) != net.IPv6len {
		t.Fatalf("ParseCIDR(%q) produced len(IP)=%d len(Mask)=%d, want 16/16", cidr, len(dst.IP), len(dst.Mask))
	}
	return dst
}

func TestImportLearnedRoutesPreservesIPv4MappedIPv619219(t *testing.T) {
	t.Cleanup(SetClusterNull0VerifierForTest(func(int) (bool, error) { return true, nil }))
	restore := SetLearnedRouteListFnForTest(staticLister(map[[2]int][]netlink.Route{
		{netlink.FAMILY_V6, mainTableID}: {
			{
				Dst:      mappedV6Dst(t, "::ffff:192.0.2.0/120"),
				Type:     unix.RTN_BLACKHOLE,
				Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
			},
			{
				Dst:      mappedV6Dst(t, "::ffff:198.51.100.0/120"),
				Gw:       net.ParseIP("2001:db8::1"),
				Type:     unix.RTN_UNICAST,
				Protocol: netlink.RouteProtocol(unix.RTPROT_BGP),
			},
			{
				Dst:      mappedV6Dst(t, "::ffff:0:0/96"),
				Type:     unix.RTN_BLACKHOLE,
				Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
				Priority: clusterNull0KernelPriority,
			},
			{
				Dst:      nil, // real IPv6 default ::/0
				Type:     unix.RTN_UNREACHABLE,
				Protocol: netlink.RouteProtocol(rtprotZStatic),
				Priority: clusterNull0KernelPriority,
			},
		},
		{netlink.FAMILY_V4, mainTableID}: {
			{
				Dst:      nil, // real IPv4 default 0.0.0.0/0
				Type:     unix.RTN_UNREACHABLE,
				Protocol: netlink.RouteProtocol(rtprotZStatic),
				Priority: clusterNull0KernelPriority,
			},
		},
	}))
	t.Cleanup(restore)

	got, err := ImportLearnedRoutes([]int{mainTableID})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes: %v", err)
	}

	byDest := make(map[string]LearnedRoute, len(got))
	for _, lr := range got {
		byDest[lr.Destination] = lr
	}

	blackhole, ok := byDest["::ffff:192.0.2.0/120"]
	if !ok {
		t.Fatalf("missing ::ffff:192.0.2.0/120 in imported routes: %+v", got)
	}
	if blackhole.Family != netlink.FAMILY_V6 || !blackhole.Discard || blackhole.ClusterTerminal {
		t.Errorf("mapped blackhole = %+v, want FAMILY_V6 discard ClusterTerminal=false", blackhole)
	}

	unicastRoute, ok := byDest["::ffff:198.51.100.0/120"]
	if !ok {
		t.Fatalf("missing ::ffff:198.51.100.0/120 in imported routes: %+v", got)
	}
	if unicastRoute.Family != netlink.FAMILY_V6 || len(unicastRoute.NextHops) != 1 || unicastRoute.NextHops[0] != "2001:db8::1" {
		t.Errorf("mapped unicast = %+v, want FAMILY_V6 nexthop [2001:db8::1]", unicastRoute)
	}

	mapped96, ok := byDest["::ffff:0.0.0.0/96"]
	if !ok {
		t.Fatalf("missing ::ffff:0.0.0.0/96 in imported routes: %+v", got)
	}
	if mapped96.Family != netlink.FAMILY_V6 || !mapped96.Discard {
		t.Errorf("mapped /96 = %+v, want FAMILY_V6 discard", mapped96)
	}
	if mapped96.ClusterTerminal {
		t.Errorf("mapped /96 falsely flagged ClusterTerminal=true: %+v", mapped96)
	}

	defV6, ok := byDest["::/0"]
	if !ok || defV6.Family != netlink.FAMILY_V6 || !defV6.ClusterTerminal {
		t.Errorf("real v6 default = %+v (ok=%v), want FAMILY_V6 ClusterTerminal=true", defV6, ok)
	}

	defV4, ok := byDest["0.0.0.0/0"]
	if !ok || defV4.Family != netlink.FAMILY_V4 || !defV4.ClusterTerminal {
		t.Errorf("real v4 default = %+v (ok=%v), want FAMILY_V4 ClusterTerminal=true", defV4, ok)
	}
}

func TestRouteToEntryPreservesIPv4MappedIPv619219(t *testing.T) {
	rr := &routeReader{}
	entry := rr.routeToEntryWithLinkName(netlink.Route{
		Dst:      mappedV6Dst(t, "::ffff:192.0.2.0/120"),
		Type:     unix.RTN_BLACKHOLE,
		Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
	}, netlink.FAMILY_V6, func(int) string { return "" })

	if entry.Destination != "::ffff:192.0.2.0/120" {
		t.Fatalf("routeToEntry Destination = %q, want ::ffff:192.0.2.0/120", entry.Destination)
	}
}

func TestFormatIPNetForFamilyEdgeCases19219(t *testing.T) {
	cases := []struct {
		name   string
		dst    *net.IPNet
		family int
		want   string
		ok     bool
	}{
		{
			name:   "v6 mapped /120 masks host bits",
			dst:    &net.IPNet{IP: net.ParseIP("::ffff:192.0.2.5"), Mask: net.CIDRMask(120, 128)},
			family: netlink.FAMILY_V6,
			want:   "::ffff:192.0.2.0/120",
			ok:     true,
		},
		{
			name:   "v6 mapped /96 stays v6",
			dst:    &net.IPNet{IP: net.ParseIP("::ffff:0.0.0.0"), Mask: net.CIDRMask(96, 128)},
			family: netlink.FAMILY_V6,
			want:   "::ffff:0.0.0.0/96",
			ok:     true,
		},
		{
			name:   "v6 native prefix accepted",
			dst:    mappedV6Dst(t, "2001:db8::/32"),
			family: netlink.FAMILY_V6,
			want:   "2001:db8::/32",
			ok:     true,
		},
		{
			name:   "v4 4-byte IP accepted and masked",
			dst:    &net.IPNet{IP: net.IP{192, 0, 2, 5}, Mask: net.CIDRMask(24, 32)},
			family: netlink.FAMILY_V4,
			want:   "192.0.2.0/24",
			ok:     true,
		},
		{
			name:   "v6 rejects 4-byte IP",
			dst:    &net.IPNet{IP: net.IP{192, 0, 2, 0}, Mask: net.CIDRMask(120, 128)},
			family: netlink.FAMILY_V6,
			ok:     false,
		},
		{
			name:   "v6 rejects 32-bit mask",
			dst:    &net.IPNet{IP: net.ParseIP("::ffff:192.0.2.0"), Mask: net.CIDRMask(24, 32)},
			family: netlink.FAMILY_V6,
			ok:     false,
		},
		{
			name:   "v4 accepts 16-byte ParseIP with 32-bit mask",
			dst:    &net.IPNet{IP: net.ParseIP("192.0.2.5"), Mask: net.CIDRMask(24, 32)},
			family: netlink.FAMILY_V4,
			want:   "192.0.2.0/24",
			ok:     true,
		},
		{
			name:   "v4 rejects 128-bit mask",
			dst:    &net.IPNet{IP: net.ParseIP("::ffff:192.0.2.0"), Mask: net.CIDRMask(120, 128)},
			family: netlink.FAMILY_V4,
			ok:     false,
		},
		{
			name:   "v4 rejects native v6 IP",
			dst:    &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(24, 32)},
			family: netlink.FAMILY_V4,
			ok:     false,
		},
		{
			name:   "nil dst rejected",
			dst:    nil,
			family: netlink.FAMILY_V6,
			ok:     false,
		},
		{
			name:   "non-contiguous mask rejected",
			dst:    &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.IPMask{0xff, 0x00, 0xff, 0x00}},
			family: netlink.FAMILY_V4,
			ok:     false,
		},
		{
			name:   "unknown family rejected",
			dst:    &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.CIDRMask(24, 32)},
			family: 99,
			ok:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := FormatIPNetForFamily(tc.dst, tc.family)
			if ok != tc.ok {
				t.Fatalf("ok = %v (got=%q), want %v", ok, got, tc.ok)
			}
			if ok && got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestImportLearnedRoutesKernelIPv4MappedIPv619219 proves against a real Linux
// kernel netns that `ip -6 route add blackhole ::ffff:192.0.2.0/120 proto static`
// and `::ffff:0:0/96 proto static metric 20` round-trip through netlink and
// ImportLearnedRoutes without folding to IPv4 or falsely setting ClusterTerminal.
func TestImportLearnedRoutesKernelIPv4MappedIPv619219(t *testing.T) {
	_ = enterPrivateNetns7796(t)
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("ip link set lo up: %s: %v", out, err)
	}
	for _, args := range [][]string{
		{"-6", "route", "add", "blackhole", "::ffff:192.0.2.0/120", "proto", "static"},
		{"-6", "route", "add", "blackhole", "::ffff:0:0/96", "proto", "static", "metric", "20"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, out, err)
		}
	}

	got, err := ImportLearnedRoutes([]int{mainTableID})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes: %v", err)
	}
	byDest := make(map[string]LearnedRoute, len(got))
	for _, lr := range got {
		if lr.Family == netlink.FAMILY_V6 {
			byDest[lr.Destination] = lr
		}
	}
	bh, ok := byDest["::ffff:192.0.2.0/120"]
	if !ok || !bh.Discard || bh.ClusterTerminal {
		t.Fatalf("kernel ::ffff:192.0.2.0/120 = %+v (ok=%v, all=%+v), want discard ClusterTerminal=false", bh, ok, got)
	}
	m96, ok := byDest["::ffff:0.0.0.0/96"]
	if !ok || !m96.Discard || m96.ClusterTerminal {
		t.Fatalf("kernel ::ffff:0.0.0.0/96 = %+v (ok=%v, all=%+v), want discard ClusterTerminal=false", m96, ok, got)
	}
}

func TestNextTableDynamicCarveoutPreservesIPv4MappedIPv619219(t *testing.T) {
	admitted := []*config.StaticRoute{
		{Destination: "::/0", NextTable: "red"},
		{Destination: "0.0.0.0/0", NextTable: "red"},
	}
	learned := []LearnedRoute{
		{
			TableID:     mainTableID,
			Family:      unix.AF_INET6,
			Destination: "::ffff:192.0.2.0/120",
			Discard:     true,
			Protocol:    "static",
		},
		{
			TableID:     mainTableID,
			Family:      unix.AF_INET6,
			Destination: "::ffff:198.51.100.0/120",
			NextHops:    []string{"2001:db8::1"},
			Protocol:    "bgp",
		},
		{
			TableID:     mainTableID,
			Family:      unix.AF_INET,
			Destination: "192.0.2.0/24",
			Discard:     true,
			Protocol:    "static",
		},
	}

	mgr := &nextTableManager{
		mainRoutes: func() ([]LearnedRoute, error) { return learned, nil },
	}
	rules, err := mgr.desiredMainCarveoutRules(
		nil,
		admitted,
		map[string]struct{}{"red": {}},
		[]string{"xwan"},
	)
	if err != nil {
		t.Fatalf("desiredMainCarveoutRules: %v", err)
	}

	type wantKey struct {
		family int
		prefix string
		sup    int
	}
	got := make(map[wantKey]bool, len(rules))
	for _, r := range rules {
		pfx, ok := FormatIPNetForFamily(r.Dst, r.Family)
		if !ok {
			t.Fatalf("invalid carve-out rule dst=%v family=%d", r.Dst, r.Family)
		}
		got[wantKey{family: r.Family, prefix: pfx, sup: r.SuppressPrefixlen}] = true
	}

	for _, want := range []wantKey{
		{family: unix.AF_INET6, prefix: "::ffff:192.0.2.0/120", sup: 119},
		{family: unix.AF_INET6, prefix: "::ffff:198.51.100.0/120", sup: 119},
		{family: unix.AF_INET, prefix: "192.0.2.0/24", sup: 23},
	} {
		if !got[want] {
			t.Errorf("missing carve-out %+v in %+v", want, got)
		}
	}
}

// TestNextTableDynamicCarveoutKernelIPv4MappedIPv619219 proves against a real
// Linux kernel netns that dscpRuleOps.RuleAdd, RuleList, and RuleDel round-trip
// AF_INET6 ::ffff:192.0.2.0/120 carve-outs without vishvananda/netlink's
// nl.GetIPFamily EINVAL (which otherwise rolls back the entire carve-out band).
func TestNextTableDynamicCarveoutKernelIPv4MappedIPv619219(t *testing.T) {
	_ = enterPrivateNetns7796(t)
	h, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("netlink handle: %v", err)
	}
	defer h.Close()

	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", "xwan", "type", "dummy"},
		{"link", "set", "xwan", "up"},
		{"route", "add", "blackhole", "192.0.2.0/24", "proto", "static"},
		{"-6", "route", "add", "blackhole", "::ffff:192.0.2.0/120", "proto", "static"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, out, err)
		}
	}

	routes := []*config.StaticRoute{
		{Destination: "::/0", NextTable: "red"},
		{Destination: "0.0.0.0/0", NextTable: "red"},
	}
	instances := []*config.RoutingInstanceConfig{
		{Name: "red", TableID: 100},
	}
	mgr := &nextTableManager{ops: dscpRuleOps{h}, mainRoutes: importMainLearnedRoutes}
	if err := mgr.Apply(routes, instances, []string{"xwan"}); err != nil {
		t.Fatalf("Apply with ::ffff:192.0.2.0/120 learned route: %v", err)
	}

	hasCarveout := func(family int, wantPrefix string, wantSup int) bool {
		rules, err := h.RuleList(family)
		if err != nil {
			t.Fatalf("RuleList(%d): %v", family, err)
		}
		for _, r := range rules {
			if !isNextTableMainCarveoutShape(r) || r.IifName != "xwan" {
				continue
			}
			pfx, ok := FormatIPNetForFamily(r.Dst, family)
			if ok && pfx == wantPrefix && r.SuppressPrefixlen == wantSup {
				return true
			}
		}
		return false
	}

	if !hasCarveout(unix.AF_INET6, "::ffff:192.0.2.0/120", 119) {
		t.Fatal("kernel AF_INET6 rule table missing ::ffff:192.0.2.0/120 carve-out after Apply")
	}
	if !hasCarveout(unix.AF_INET, "192.0.2.0/24", 23) {
		t.Fatal("kernel AF_INET rule table missing sibling 192.0.2.0/24 carve-out after Apply")
	}

	// Idempotent RefreshCarveouts must delete and reinstall both rules without EINVAL.
	if err := mgr.RefreshCarveouts(routes, instances, []string{"xwan"}); err != nil {
		t.Fatalf("RefreshCarveouts while ::ffff:192.0.2.0/120 present: %v", err)
	}
	if !hasCarveout(unix.AF_INET6, "::ffff:192.0.2.0/120", 119) {
		t.Fatal("kernel AF_INET6 rule table missing ::ffff:192.0.2.0/120 carve-out after RefreshCarveouts")
	}

	// Withdrawing the ::ffff:192.0.2.0/120 route must cleanly RuleDel its IPv6
	// carve-out while keeping the sibling IPv4 carve-out installed.
	if out, err := exec.Command("ip", "-6", "route", "del", "blackhole", "::ffff:192.0.2.0/120", "proto", "static").CombinedOutput(); err != nil {
		t.Fatalf("ip -6 route del ::ffff:192.0.2.0/120: %s: %v", out, err)
	}
	if err := mgr.RefreshCarveouts(routes, instances, []string{"xwan"}); err != nil {
		t.Fatalf("RefreshCarveouts after deleting ::ffff:192.0.2.0/120: %v", err)
	}
	if hasCarveout(unix.AF_INET6, "::ffff:192.0.2.0/120", 119) {
		t.Fatal("stale ::ffff:192.0.2.0/120 carve-out survived RefreshCarveouts after route withdrawal")
	}
	if !hasCarveout(unix.AF_INET, "192.0.2.0/24", 23) {
		t.Fatal("sibling 192.0.2.0/24 carve-out missing after ::ffff:192.0.2.0/120 withdrawal")
	}
}
