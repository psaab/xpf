package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/routing"
	"golang.org/x/sync/semaphore"
)

// TestFlowExportCacheMissDoesNotEmitShadowedStaticOverDynamic20347 pins #20347:
//  1. When a more-specific dynamic BGP/OSPF route exists in the learned RIB,
//     a cold FIB-cache miss emits the dynamic route's next hop — never the
//     shadowed static /0 gateway.
//  2. When dynamic routing (e.g. BGP) is configured or dynamic import fails,
//     a cold FIB-cache miss with no matching dynamic snapshot entry omits
//     NextHopIP (nil) rather than asserting an unverified static /0 gateway;
//     once the async FIB cache warms, the cached next hop is emitted.
func TestFlowExportCacheMissDoesNotEmitShadowedStaticOverDynamic20347(t *testing.T) {
	origLookup := flowRouteMetaLookup
	origImport := flowLearnedRouteImport
	t.Cleanup(func() {
		flowRouteMetaLookup = origLookup
		flowLearnedRouteImport = origImport
	})

	flowRouteMetaLookup = func(net.IP, int) (net.IP, uint32, bool) {
		return nil, 0, false // cold FIB cache miss
	}

	cfg := &config.Config{
		RoutingOptions: config.RoutingOptionsConfig{
			StaticRoutes: []*config.StaticRoute{
				{Destination: "0.0.0.0/0", NextHops: []config.NextHopEntry{{Address: "192.0.2.1"}}},
			},
		},
		Protocols: config.ProtocolsConfig{
			BGP: &config.BGPConfig{LocalAS: 65001},
		},
	}

	// Case 1: BGP /24 present in learned RIB -> cold cache uses BGP hop, not static /0.
	flowLearnedRouteImport = func([]int) ([]routing.LearnedRoute, error) {
		return []routing.LearnedRoute{
			{
				TableID:     254,
				Destination: "203.0.113.0/24",
				NextHops:    []string{"198.51.100.99"},
				Protocol:    "bgp",
			},
		}, nil
	}
	d := newFlowTestDaemon()
	d.updateFlowRoutingSnapshot(cfg)

	frDynamic := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 0, 0, 10),
		DstIP: net.IPv4(203, 0, 113, 9),
	}
	d.enrichFlowRoutingMetadata(&frDynamic)
	if !frDynamic.NextHopIP.Equal(net.IPv4(198, 51, 100, 99)) {
		t.Fatalf("cold-cache BGP /24 NextHopIP = %v, want 198.51.100.99 (not static /0 192.0.2.1)", frDynamic.NextHopIP)
	}

	// Destination only covered by static /0 while BGP is configured: must omit
	// NextHopIP on cold cache rather than risking a wrong static gateway.
	frStaticOnly := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 0, 0, 10),
		DstIP: net.IPv4(198, 18, 0, 5),
	}
	d.enrichFlowRoutingMetadata(&frStaticOnly)
	if frStaticOnly.NextHopIP != nil {
		t.Fatalf("cold-cache static /0 under active BGP emitted NextHopIP = %v, want nil until FIB cache warms", frStaticOnly.NextHopIP)
	}

	// Case 2: Dynamic import fails -> cold cache fails closed (nil NextHopIP).
	flowLearnedRouteImport = func([]int) ([]routing.LearnedRoute, error) {
		return nil, errors.New("injected netlink dump error")
	}
	d.updateFlowRoutingSnapshot(cfg)

	frErr := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 0, 0, 10),
		DstIP: net.IPv4(203, 0, 113, 9),
	}
	d.enrichFlowRoutingMetadata(&frErr)
	if frErr.NextHopIP != nil {
		t.Fatalf("cold-cache on dynamic import failure emitted NextHopIP = %v, want nil", frErr.NextHopIP)
	}

	// Case 3: Once the async FIB cache warms, the cached dynamic gateway is emitted.
	flowRouteMetaLookup = func(net.IP, int) (net.IP, uint32, bool) {
		return net.IPv4(198, 51, 100, 99), 0, true
	}
	frWarm := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 0, 0, 10),
		DstIP: net.IPv4(203, 0, 113, 9),
	}
	d.enrichFlowRoutingMetadata(&frWarm)
	if !frWarm.NextHopIP.Equal(net.IPv4(198, 51, 100, 99)) {
		t.Fatalf("warm-cache BGP NextHopIP = %v, want 198.51.100.99", frWarm.NextHopIP)
	}
}

// TestFlowExportDynamicSnapshotParsesScopedNextHopsAndEphemeral20347 pins
// Seat 2's #20347 finding: routing.ImportLearnedRoutes emits kernel unicast
// next-hops with an "@<netdev>" scope suffix (both IPv4 "198.51.100.1@ge-0-0-0"
// and IPv6 link-local "fe80::1@ge-0-0-0"). parseFamilyIP must strip "@<netdev>"
// so real kernel BGP routes enter the snapshot and beat a less-specific
// ephemeral /0 in the same VRF on a cold FIB cache.
func TestFlowExportDynamicSnapshotParsesScopedNextHopsAndEphemeral20347(t *testing.T) {
	origLookup := flowRouteMetaLookup
	origImport := flowLearnedRouteImport
	t.Cleanup(func() {
		flowRouteMetaLookup = origLookup
		flowLearnedRouteImport = origImport
	})
	flowRouteMetaLookup = func(net.IP, int) (net.IP, uint32, bool) {
		return nil, 0, false
	}

	fakeNL := newDaemonFakeEphemeralNetlink()
	rm := routing.NewManagerWithEphemeralNetlinkForTest(fakeNL, func() {
		fakeNL.closed.Store(true)
	})
	t.Cleanup(func() { rm.Close() })
	rib := rm.EphemeralRIB()
	if _, err := rib.RegisterSource("ctrl", 10, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	if _, err := rib.UpsertRoutes("ctrl", []routing.EphemeralRoute{{
		Prefix:     netip.MustParsePrefix("0.0.0.0/0"),
		Preference: 10,
		NextHops:   []routing.EphemeralNextHop{{Address: netip.MustParseAddr("10.10.0.2"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes ephemeral /0: %v", err)
	}

	flowLearnedRouteImport = func([]int) ([]routing.LearnedRoute, error) {
		return []routing.LearnedRoute{
			{
				TableID:     254,
				Destination: "203.0.113.0/24",
				NextHops:    []string{"198.51.100.1@ge-0-0-0"},
				Protocol:    "bgp",
			},
			{
				TableID:     254,
				Destination: "2001:db8:300::/48",
				NextHops:    []string{"fe80::1@ge-0-0-0"},
				Protocol:    "bgp",
			},
		}, nil
	}

	d := newFlowTestDaemon()
	d.routing = rm
	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			BGP: &config.BGPConfig{LocalAS: 65001},
		},
	}
	d.updateFlowRoutingSnapshot(cfg)

	// IPv4: real kernel BGP /24 ("198.51.100.1@ge-0-0-0") beats ephemeral /0 (10.10.0.2).
	frV4 := flowexport.FlowRecord{
		SrcIP: net.IPv4(10, 0, 0, 1),
		DstIP: net.IPv4(203, 0, 113, 42),
	}
	d.enrichFlowRoutingMetadata(&frV4)
	if !frV4.NextHopIP.Equal(net.IPv4(198, 51, 100, 1)) {
		t.Fatalf("IPv4 scoped BGP next-hop = %v, want 198.51.100.1 (not ephemeral /0 10.10.0.2)", frV4.NextHopIP)
	}

	// IPv6 link-local scoped BGP route ("fe80::1@ge-0-0-0") parses cleanly.
	frV6 := flowexport.FlowRecord{
		IsIPv6: true,
		SrcIP:  net.ParseIP("2001:db8:1::10"),
		DstIP:  net.ParseIP("2001:db8:300::42"),
	}
	d.enrichFlowRoutingMetadata(&frV6)
	if !frV6.NextHopIP.Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("IPv6 scoped link-local BGP next-hop = %v, want fe80::1", frV6.NextHopIP)
	}
}

// TestActuateLearnedRouteRefreshBuildsFlowSnapshotOutsideApplySem20347 pins
// the Seat 2 #19426 lock-discipline invariant:
//  1. When flow export is NOT configured, actuateLearnedRouteRefresh does NOT
//     invoke flowLearnedRouteImport.
//  2. When flow export IS configured, actuateLearnedRouteRefresh invokes
//     flowLearnedRouteImport OUTSIDE applySem so large routing tables never
//     starve HA transfer pre-activation's 500ms applySem wait budget.
func TestActuateLearnedRouteRefreshBuildsFlowSnapshotOutsideApplySem20347(t *testing.T) {
	origImport := flowLearnedRouteImport
	t.Cleanup(func() { flowLearnedRouteImport = origImport })

	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.Load(); err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet("set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1\n"); err != nil {
		t.Fatalf("LoadSet(no flowexport): %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit(no flowexport): %v", err)
	}

	d := newFlowTestDaemon()
	d.store = store
	d.applySem = semaphore.NewWeighted(1)

	importCalls := 0
	flowLearnedRouteImport = func([]int) ([]routing.LearnedRoute, error) {
		importCalls++
		return nil, nil
	}
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("actuateLearnedRouteRefresh (unconfigured flow export) returned false")
	}
	if importCalls != 0 {
		t.Fatalf("flowLearnedRouteImport called %d time(s) when flow export is unconfigured, want 0", importCalls)
	}

	// Enable flow export (already in configure mode after Commit) and verify
	// flowLearnedRouteImport runs OUTSIDE applySem.
	if _, err := store.LoadSet("set services flow-monitoring version-ipfix template t flow-active-timeout 60\n"); err != nil {
		t.Fatalf("LoadSet(flowexport): %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit(flowexport): %v", err)
	}

	var ranOutsideApplySem bool
	flowLearnedRouteImport = func([]int) ([]routing.LearnedRoute, error) {
		importCalls++
		if d.applySem.TryAcquire(1) {
			ranOutsideApplySem = true
			d.applySem.Release(1)
		}
		return nil, nil
	}
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("actuateLearnedRouteRefresh (configured flow export) returned false")
	}
	if importCalls != 1 {
		t.Fatalf("flowLearnedRouteImport calls = %d, want 1", importCalls)
	}
	if !ranOutsideApplySem {
		t.Fatal("flowLearnedRouteImport ran while applySem was held (violates #19426 500ms budget)")
	}
}
