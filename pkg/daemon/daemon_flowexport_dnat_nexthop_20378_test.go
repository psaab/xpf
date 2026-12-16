package daemon

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/routing"
)

// TestFlowExportNextHopUsesPostNATDestination20378 pins #20378:
// inbound DNAT, static-NAT, and NPTv6 flows forward along the post-NAT
// destination route, so both cached FIB lookup and snapshot fallback must key
// IE 15/62 on NATDstIP when present, while non-NAT flows keep using DstIP.
func TestFlowExportNextHopUsesPostNATDestination20378(t *testing.T) {
	origLookup := flowRouteMetaLookup
	origImport := flowLearnedRouteImport
	t.Cleanup(func() {
		flowRouteMetaLookup = origLookup
		flowLearnedRouteImport = origImport
	})
	flowLearnedRouteImport = func([]int) ([]routing.LearnedRoute, error) { return nil, nil }

	cfg := &config.Config{
		RoutingOptions: config.RoutingOptionsConfig{
			StaticRoutes: []*config.StaticRoute{
				{Destination: "203.0.113.0/24", NextHops: []config.NextHopEntry{{Address: "192.0.2.1"}}},
				{Destination: "10.50.0.0/24", NextHops: []config.NextHopEntry{{Address: "10.50.0.254"}}},
			},
			Inet6StaticRoutes: []*config.StaticRoute{
				{Destination: "2001:db8:100::/48", NextHops: []config.NextHopEntry{{Address: "2001:db8:fe::1"}}},
				{Destination: "fd00:50::/48", NextHops: []config.NextHopEntry{{Address: "fd00:50::fe"}}},
			},
		},
	}

	d := newFlowTestDaemon()
	d.updateFlowRoutingSnapshot(cfg)

	// 1. Cold cache (snapshot fallback): IPv4 DNAT VIP -> backend resolves backend gateway.
	var queriedIPs []net.IP
	flowRouteMetaLookup = func(ip net.IP, _ int) (net.IP, uint32, bool) {
		queriedIPs = append(queriedIPs, append(net.IP(nil), ip...))
		return nil, 0, false
	}
	frV4DNAT := flowexport.FlowRecord{
		SrcIP:    net.IPv4(198, 51, 100, 7),
		DstIP:    net.IPv4(203, 0, 113, 10), // public VIP
		NATDstIP: net.IPv4(10, 50, 0, 10),   // translated internal server
	}
	d.enrichFlowRoutingMetadata(&frV4DNAT)
	if !frV4DNAT.NextHopIP.Equal(net.IPv4(10, 50, 0, 254)) {
		t.Fatalf("cold-cache IPv4 DNAT NextHopIP = %v, want backend hop 10.50.0.254", frV4DNAT.NextHopIP)
	}
	if len(queriedIPs) != 1 || !queriedIPs[0].Equal(net.IPv4(10, 50, 0, 10)) {
		t.Fatalf("FIB cache lookup key = %v, want post-NAT 10.50.0.10", queriedIPs)
	}

	// 2. Warm cache: FIB cache returns backend next hop for post-NAT IP and VIP
	// hop for pre-NAT IP — enrichment must query post-NAT IP and emit backend hop.
	flowRouteMetaLookup = func(ip net.IP, _ int) (net.IP, uint32, bool) {
		if ip.Equal(net.IPv4(10, 50, 0, 10)) {
			return net.IPv4(10, 50, 0, 253), 0, true
		}
		return net.IPv4(192, 0, 2, 1), 0, true
	}
	frV4Warm := flowexport.FlowRecord{
		SrcIP:    net.IPv4(198, 51, 100, 7),
		DstIP:    net.IPv4(203, 0, 113, 10),
		NATDstIP: net.IPv4(10, 50, 0, 10),
	}
	d.enrichFlowRoutingMetadata(&frV4Warm)
	if !frV4Warm.NextHopIP.Equal(net.IPv4(10, 50, 0, 253)) {
		t.Fatalf("warm-cache IPv4 DNAT NextHopIP = %v, want 10.50.0.253", frV4Warm.NextHopIP)
	}

	// 3. IPv6 NPTv6 / DNAT cold cache: uses post-NAT IPv6 destination.
	flowRouteMetaLookup = func(net.IP, int) (net.IP, uint32, bool) { return nil, 0, false }
	frV6DNAT := flowexport.FlowRecord{
		IsIPv6:   true,
		SrcIP:    net.ParseIP("2001:db8:200::7"),
		DstIP:    net.ParseIP("2001:db8:100::10"),
		NATDstIP: net.ParseIP("fd00:50::10"),
	}
	d.enrichFlowRoutingMetadata(&frV6DNAT)
	if !frV6DNAT.NextHopIP.Equal(net.ParseIP("fd00:50::fe")) {
		t.Fatalf("cold-cache IPv6 DNAT NextHopIP = %v, want fd00:50::fe", frV6DNAT.NextHopIP)
	}

	// 4. Non-NAT flow (NATDstIP nil): unchanged DstIP resolution.
	frPlain := flowexport.FlowRecord{
		SrcIP: net.IPv4(198, 51, 100, 7),
		DstIP: net.IPv4(203, 0, 113, 10),
	}
	d.enrichFlowRoutingMetadata(&frPlain)
	if !frPlain.NextHopIP.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("non-NAT flow NextHopIP = %v, want 192.0.2.1", frPlain.NextHopIP)
	}
}
