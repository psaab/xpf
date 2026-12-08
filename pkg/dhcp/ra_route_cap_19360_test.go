package dhcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/net/ipv6"
)

func testRIOPrefix(i int) netip.Prefix {
	return netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", i+1))
}

func testLinkLocalAddr(i int) netip.Addr {
	return netip.MustParseAddr(fmt.Sprintf("fe80::%x", i+1))
}

func fileInode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat %s sys type = %T, want *syscall.Stat_t", path, fi.Sys())
	}
	return st.Ino
}

// TestRouteInformationOptionsCapsAndFiltersUnsafe19360 pins Leg A + Leg C in
// routeInformationOptions: unsafe martian/broad RIOs are dropped before
// consuming cap slots (when trust override is unset), duplicate destinations
// update in place even at cap, excess RIOs are bounded by maxRARoutesPerRA,
// and 0xFFFFFFFF-second lifetimes are clamped to maxRARouteLifetime.
func TestRouteInformationOptionsCapsAndFiltersUnsafe19360(t *testing.T) {
	t.Setenv(ClasslessTrustOverrideEnv, "")
	now := time.Unix(1700000000, 0)

	var opts []ndp.Option
	// Prepend broad and martian prefixes that must NOT consume cap slots.
	for _, raw := range []struct {
		addr string
		len  uint8
	}{
		{"::", 0},
		{"::", 1},
		{"8000::", 1},
		{"fe80::", 10},
		{"ff00::", 8},
		{"::1", 128},
		{"::ffff:0:0", 96},
	} {
		opts = append(opts, &ndp.RouteInformation{
			PrefixLength:  raw.len,
			Prefix:        netip.MustParseAddr(raw.addr),
			RouteLifetime: time.Hour,
		})
	}
	// Add 200 valid prefixes, with the first using the RFC 4191 0xFFFFFFFF
	// (136-year) lifetime to verify clamping.
	for i := 0; i < 200; i++ {
		lt := time.Hour
		if i == 0 {
			lt = infiniteLifetime
		}
		p := testRIOPrefix(i)
		opts = append(opts, &ndp.RouteInformation{
			PrefixLength:  uint8(p.Bits()),
			Prefix:        p.Addr(),
			RouteLifetime: lt,
		})
	}
	// Duplicate update and withdrawal for already-tracked prefixes AFTER cap.
	p1 := testRIOPrefix(1)
	opts = append(opts, &ndp.RouteInformation{
		PrefixLength:  uint8(p1.Bits()),
		Prefix:        p1.Addr(),
		RouteLifetime: 2 * time.Hour,
	})
	p2 := testRIOPrefix(2)
	opts = append(opts, &ndp.RouteInformation{
		PrefixLength:  uint8(p2.Bits()),
		Prefix:        p2.Addr(),
		RouteLifetime: 0,
	})

	got := routeInformationOptions(opts, now)
	if len(got) != maxRARoutesPerRA {
		t.Fatalf("routeInformationOptions len = %d, want capped %d", len(got), maxRARoutesPerRA)
	}
	if got[0].destination != testRIOPrefix(0) {
		t.Fatalf("got[0].destination = %v, want %v (unsafe prefixes must not consume slots)", got[0].destination, testRIOPrefix(0))
	}
	if got[0].lifetime != maxRARouteLifetime {
		t.Fatalf("got[0].lifetime = %v, want clamped %v", got[0].lifetime, maxRARouteLifetime)
	}
	if got[1].destination != p1 || got[1].lifetime != 2*time.Hour {
		t.Fatalf("duplicate update at cap = %+v, want %v with 2h", got[1], p1)
	}
	if got[2].destination != p2 || got[2].lifetime != 0 {
		t.Fatalf("withdrawal at cap = %+v, want %v with lifetime 0", got[2], p2)
	}
}

// TestRouteInformationOptionsSeparateLiveAndWithdrawalBudgets19360 pins
// Seat 1 Blocking #1: lifetime-0 martian floods use a separate withdrawal
// budget so they cannot starve live RIOs, a 65th lifetime-0 withdrawal passes
// through at the live cap, and live<->withdrawal transitions update both
// budgets in mergeObservedRouteInformation.
func TestRouteInformationOptionsSeparateLiveAndWithdrawalBudgets19360(t *testing.T) {
	t.Setenv(ClasslessTrustOverrideEnv, "")
	now := time.Unix(1700000000, 0)

	// (a) 64 martian lifetime-0 RIOs followed by 64 valid live RIOs + 1 excess
	// martian withdrawal + 1 excess live RIO.
	var opts []ndp.Option
	for i := 0; i < maxRARoutesPerRA+1; i++ {
		opts = append(opts, &ndp.RouteInformation{
			PrefixLength:  128,
			Prefix:        testLinkLocalAddr(i),
			RouteLifetime: 0,
		})
	}
	for i := 0; i < maxRARoutesPerRA+1; i++ {
		p := testRIOPrefix(i)
		opts = append(opts, &ndp.RouteInformation{
			PrefixLength:  uint8(p.Bits()),
			Prefix:        p.Addr(),
			RouteLifetime: time.Hour,
		})
	}
	got, dropped := parseRouteInformationOptions(opts, now)
	if dropped != 2 {
		t.Fatalf("dropped = %d, want 2 (1 excess withdrawal + 1 excess live)", dropped)
	}
	var liveCount, withdrawCount int
	for _, r := range got {
		if r.lifetime > 0 {
			liveCount++
		} else {
			withdrawCount++
		}
	}
	if liveCount != maxRARoutesPerRA || withdrawCount != maxRARoutesPerRA {
		t.Fatalf("budgets = live:%d withdraw:%d, want %d/%d", liveCount, withdrawCount, maxRARoutesPerRA, maxRARoutesPerRA)
	}

	// (b) 64 live RIOs + a 65th lifetime-0 withdrawal for a previously
	// installed route must NOT be dropped by the live cap.
	var optsWithWithdraw []ndp.Option
	for i := 0; i < maxRARoutesPerRA; i++ {
		p := testRIOPrefix(i)
		optsWithWithdraw = append(optsWithWithdraw, &ndp.RouteInformation{
			PrefixLength:  uint8(p.Bits()),
			Prefix:        p.Addr(),
			RouteLifetime: time.Hour,
		})
	}
	heldDest := testRIOPrefix(1000)
	optsWithWithdraw = append(optsWithWithdraw, &ndp.RouteInformation{
		PrefixLength:  uint8(heldDest.Bits()),
		Prefix:        heldDest.Addr(),
		RouteLifetime: 0,
	})
	gotB := routeInformationOptions(optsWithWithdraw, now)
	if len(gotB) != maxRARoutesPerRA+1 {
		t.Fatalf("64 live + 1 withdrawal len = %d, want %d", len(gotB), maxRARoutesPerRA+1)
	}
	if last := gotB[len(gotB)-1]; last.destination != heldDest || last.lifetime != 0 {
		t.Fatalf("65th withdrawal = %+v, want %v lifetime 0", last, heldDest)
	}

	// (c) Transitioning an existing live RIO to lifetime=0 in
	// mergeObservedRouteInformation frees its live slot for a new live RIO.
	var batchA []observedRouteInformation
	for i := 0; i < maxRARoutesPerRA; i++ {
		batchA = append(batchA, observedRouteInformation{destination: testRIOPrefix(i), lifetime: time.Hour, observed: now})
	}
	idx := newRAObservedIndex(batchA)
	replacement := testRIOPrefix(2000)
	merged, dropC := mergeObservedRouteInformation(batchA, idx, []observedRouteInformation{
		{destination: testRIOPrefix(0), lifetime: 0, observed: now.Add(time.Second)},
		{destination: replacement, lifetime: time.Hour, observed: now.Add(time.Second)},
	})
	if dropC != 0 || idx.live != maxRARoutesPerRA || idx.withdraw != 1 {
		t.Fatalf("transition merge drop=%d live=%d withdraw=%d, want 0/%d/1", dropC, idx.live, idx.withdraw, maxRARoutesPerRA)
	}
	if merged[0].lifetime != 0 || merged[len(merged)-1].destination != replacement {
		t.Fatalf("transition merge result: [0]=%+v [last]=%+v", merged[0], merged[len(merged)-1])
	}
}

// TestCollectRouterAdvertisementsCapsSourcesAndRIOs19360 pins Leg A in
// collectRouterAdvertisements: a flood of spoofed fe80:: sources and RIOs is
// strictly capped at maxObservedRARouters and maxRARoutesPerRA while updates
// and withdrawals for already-tracked sources still apply deterministically.
func TestCollectRouterAdvertisementsCapsSourcesAndRIOs19360(t *testing.T) {
	t.Setenv(ClasslessTrustOverrideEnv, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ifi := &net.Interface{Name: "wan0", Index: 7}
	cm := &ipv6.ControlMessage{IfIndex: ifi.Index, HopLimit: ndp.HopLimit}

	var reads []routerAdvertisementRead
	// 120 distinct spoofed link-local sources, each advertising 100 RIOs.
	for s := 0; s < 120; s++ {
		var opts []ndp.Option
		for r := 0; r < 100; r++ {
			p := testRIOPrefix(s*100 + r)
			opts = append(opts, &ndp.RouteInformation{
				PrefixLength:  uint8(p.Bits()),
				Prefix:        p.Addr(),
				RouteLifetime: time.Hour,
			})
		}
		reads = append(reads, routerAdvertisementRead{
			message: &ndp.RouterAdvertisement{
				RouterLifetime:            time.Hour,
				RouterSelectionPreference: ndp.Medium,
				Options:                   opts,
			},
			cm:     cm,
			source: testLinkLocalAddr(s).WithZone("wan0"),
		})
	}
	// Follow-up RA from the first tracked source while at both router and RIO
	// caps: must still update existing RIO, withdraw an existing RIO (freeing
	// one live slot into the separate withdrawal budget), admit one replacement
	// into the freed live slot, drop a second excess live RIO, and withdraw the
	// default router (RouterLifetime=0).
	existing0 := testRIOPrefix(0)
	existing1 := testRIOPrefix(1)
	replacement := testRIOPrefix(0xf000)
	excessDrop := testRIOPrefix(0xf001)
	reads = append(reads, routerAdvertisementRead{
		message: &ndp.RouterAdvertisement{
			RouterLifetime:            0,
			RouterSelectionPreference: ndp.Medium,
			Options: []ndp.Option{
				&ndp.RouteInformation{PrefixLength: uint8(existing0.Bits()), Prefix: existing0.Addr(), RouteLifetime: 3 * time.Hour},
				&ndp.RouteInformation{PrefixLength: uint8(existing1.Bits()), Prefix: existing1.Addr(), RouteLifetime: 0},
				&ndp.RouteInformation{PrefixLength: uint8(replacement.Bits()), Prefix: replacement.Addr(), RouteLifetime: time.Hour},
				&ndp.RouteInformation{PrefixLength: uint8(excessDrop.Bits()), Prefix: excessDrop.Addr(), RouteLifetime: time.Hour},
			},
		},
		cm:     cm,
		source: testLinkLocalAddr(0).WithZone("wan0"),
	})

	readCount := 0
	conn := &fakeRouterDiscoveryConn{
		reads: reads,
		onRead: func() {
			readCount++
			if readCount == len(reads) {
				cancel()
			}
		},
	}

	observed := collectRouterAdvertisements(ctx, ifi, conn)
	if len(observed) != maxObservedRARouters {
		t.Fatalf("observed routers = %d, want capped %d", len(observed), maxObservedRARouters)
	}
	for i, r := range observed {
		var live, withdraw int
		for _, rt := range r.routes {
			if rt.lifetime > 0 {
				live++
			} else {
				withdraw++
			}
		}
		if live != maxRARoutesPerRA {
			t.Fatalf("router[%d] (%v) live routes = %d, want capped %d", i, r.addr, live, maxRARoutesPerRA)
		}
		wantWithdraw := 0
		if i == 0 {
			wantWithdraw = 1
		}
		if withdraw != wantWithdraw {
			t.Fatalf("router[%d] (%v) withdrawal routes = %d, want %d", i, r.addr, withdraw, wantWithdraw)
		}
	}
	if observed[0].addr != testLinkLocalAddr(0) || observed[0].lifetime != 0 {
		t.Fatalf("tracked router[0] update at cap = %+v, want addr=%v lifetime=0", observed[0], testLinkLocalAddr(0))
	}
	if observed[0].routes[0].destination != existing0 || observed[0].routes[0].lifetime != 3*time.Hour {
		t.Fatalf("tracked router[0] updated route[0] = %+v, want %v lifetime=3h", observed[0].routes[0], existing0)
	}
	if observed[0].routes[1].destination != existing1 || observed[0].routes[1].lifetime != 0 {
		t.Fatalf("tracked router[0] withdrawn route[1] = %+v, want %v lifetime=0", observed[0].routes[1], existing1)
	}
	var sawReplacement bool
	for _, r := range observed[0].routes {
		if r.destination == replacement && r.lifetime == time.Hour {
			sawReplacement = true
		}
		if r.destination == excessDrop {
			t.Fatalf("excess route %v was admitted past per-router live cap", excessDrop)
		}
	}
	if !sawReplacement {
		t.Fatalf("replacement route %v did not occupy slot freed by withdrawal", replacement)
	}

	// Empty-slot displacement: 16 spoofed empty RAs (RouterLifetime=0, no
	// RIOs) followed by a 17th live router must let the live router displace
	// an empty slot instead of locking out default-router discovery.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	var emptyReads []routerAdvertisementRead
	for s := 0; s < maxObservedRARouters; s++ {
		emptyReads = append(emptyReads, routerAdvertisementRead{
			message: &ndp.RouterAdvertisement{RouterLifetime: 0, RouterSelectionPreference: ndp.Low},
			cm:      cm,
			source:  testLinkLocalAddr(s).WithZone("wan0"),
		})
	}
	realGW := testLinkLocalAddr(maxObservedRARouters + 5)
	emptyReads = append(emptyReads, routerAdvertisementRead{
		message: &ndp.RouterAdvertisement{RouterLifetime: time.Hour, RouterSelectionPreference: ndp.High},
		cm:      cm,
		source:  realGW.WithZone("wan0"),
	})
	count2 := 0
	conn2 := &fakeRouterDiscoveryConn{
		reads: emptyReads,
		onRead: func() {
			count2++
			if count2 == len(emptyReads) {
				cancel2()
			}
		},
	}
	obs2 := collectRouterAdvertisements(ctx2, ifi, conn2)
	if len(obs2) != maxObservedRARouters {
		t.Fatalf("empty-displacement observed routers = %d, want %d", len(obs2), maxObservedRARouters)
	}
	if best := bestObservedRouter(obs2); best < 0 || obs2[best].addr != realGW {
		t.Fatalf("bestObservedRouter after empty-slot flood = %d (%+v), want %v", best, obs2, realGW)
	}
}

// TestApplyIPv6RouterAdvertisementsCapsLeaseRoutesAndPreservesUpdates19360
// pins Legs B & C: a multi-source RIO flood stays strictly capped at
// maxRARoutesPerLease, non-admitted broad/martian prefixes cannot consume cap
// slots, updates and withdrawals for tracked routes still succeed at cap, and
// a withdrawal immediately frees a slot for a legitimate new route.
func TestApplyIPv6RouterAdvertisementsCapsLeaseRoutesAndPreservesUpdates19360(t *testing.T) {
	t.Setenv(ClasslessTrustOverrideEnv, "")
	now := time.Unix(1700000000, 0)

	// 8 routers each advertising 20 valid RIOs (160 total) plus martian/broad
	// RIOs that must not consume cap slots.
	var routers []observedRouter
	for s := 0; s < 8; s++ {
		var routes []observedRouteInformation
		routes = append(routes,
			observedRouteInformation{destination: netip.MustParsePrefix("::/0"), lifetime: time.Hour, observed: now},
			observedRouteInformation{destination: netip.MustParsePrefix("fe80::/10"), lifetime: time.Hour, observed: now},
			observedRouteInformation{destination: netip.MustParsePrefix("ff00::/8"), lifetime: time.Hour, observed: now},
		)
		for r := 0; r < 20; r++ {
			routes = append(routes, observedRouteInformation{
				destination: testRIOPrefix(s*20 + r),
				lifetime:    time.Hour,
				observed:    now,
			})
		}
		routers = append(routers, observedRouter{
			addr:     testLinkLocalAddr(s),
			lifetime: time.Hour,
			pref:     raPrefMedium,
			observed: now,
			routes:   routes,
		})
	}

	lease := applyIPv6RouterAdvertisements(nil, raLease(netip.Addr{}, now, 4*time.Hour), routers, now)
	if len(lease.ClasslessRoutes) != maxRARoutesPerLease {
		t.Fatalf("ClasslessRoutes len = %d, want capped %d", len(lease.ClasslessRoutes), maxRARoutesPerLease)
	}
	if len(lease.raRouteExpires) != maxRARoutesPerLease {
		t.Fatalf("raRouteExpires len = %d, want capped %d", len(lease.raRouteExpires), maxRARoutesPerLease)
	}
	for _, r := range lease.ClasslessRoutes {
		if ClasslessRouteIsTooBroad(r.Destination) || ClasslessRouteIsMartian(r.Destination) {
			t.Fatalf("unsafe prefix %v leaked into lease.ClasslessRoutes", r.Destination)
		}
	}

	// At cap: update route[0], withdraw route[1], attempt to insert two new
	// routes (only the first fits into the freed slot; the second is dropped).
	r0 := lease.ClasslessRoutes[0]
	r1 := lease.ClasslessRoutes[1]
	newFit := testRIOPrefix(50000)
	newDrop := testRIOPrefix(50001)
	t1 := now.Add(time.Minute)
	updated := applyIPv6RouterAdvertisements(lease, lease, []observedRouter{{
		addr:     r0.Gateway,
		lifetime: time.Hour,
		pref:     raPrefMedium,
		observed: t1,
		routes: []observedRouteInformation{
			{destination: r0.Destination, lifetime: 2 * time.Hour, observed: t1},
			{destination: r1.Destination, lifetime: 0, observed: t1},
			{destination: newFit, lifetime: time.Hour, observed: t1},
			{destination: newDrop, lifetime: time.Hour, observed: t1},
		},
	}}, t1)

	if len(updated.ClasslessRoutes) != maxRARoutesPerLease {
		t.Fatalf("post-withdraw/insert len = %d, want %d", len(updated.ClasslessRoutes), maxRARoutesPerLease)
	}
	if len(updated.raRouteExpires) != maxRARoutesPerLease {
		t.Fatalf("post-withdraw/insert raRouteExpires len = %d, want %d", len(updated.raRouteExpires), maxRARoutesPerLease)
	}
	if updated.ClasslessRoutes[0] != r0 {
		t.Fatalf("route[0] order shifted = %+v, want %+v", updated.ClasslessRoutes[0], r0)
	}
	if gotExp := updated.raRouteExpires[leaseRouteKey(r0)]; !gotExp.Equal(t1.Add(2 * time.Hour)) {
		t.Fatalf("updated route[0] expiry = %v, want %v", gotExp, t1.Add(2*time.Hour))
	}
	if _, stillPresent := updated.raRouteExpires[leaseRouteKey(r1)]; stillPresent {
		t.Fatalf("withdrawn route %+v still present in raRouteExpires", r1)
	}
	if _, hasFit := updated.raRouteExpires[leaseRouteKey(LeaseRoute{Destination: newFit, Gateway: r0.Gateway})]; !hasFit {
		t.Fatalf("new route %v did not take slot freed by withdrawal", newFit)
	}
	if _, hasDrop := updated.raRouteExpires[leaseRouteKey(LeaseRoute{Destination: newDrop, Gateway: r0.Gateway})]; hasDrop {
		t.Fatalf("excess route %v was admitted past cap", newDrop)
	}
}

// TestApplyIPv6RouterAdvertisementsWithdrawalsBeforeUpsertsAtCap19360 pins
// Seat 1 Blocking #2: resolved final withdrawals run before resolved final
// live upserts so a replacement route at cap succeeds regardless of whether
// the withdrawal appears after the new route in one RA or on a second router
// in the same discovery window, while preserving last-wins semantics.
func TestApplyIPv6RouterAdvertisementsWithdrawalsBeforeUpsertsAtCap19360(t *testing.T) {
	t.Setenv(ClasslessTrustOverrideEnv, "")
	now := time.Unix(1700000000, 0)
	gw1 := testLinkLocalAddr(0)
	gw2 := testLinkLocalAddr(1)

	var initRoutes []observedRouteInformation
	for i := 0; i < maxRARoutesPerLease; i++ {
		initRoutes = append(initRoutes, observedRouteInformation{
			destination: testRIOPrefix(i),
			lifetime:    time.Hour,
			observed:    now,
		})
	}
	atCap := applyIPv6RouterAdvertisements(nil, raLease(netip.Addr{}, now, 4*time.Hour), []observedRouter{{
		addr: gw1, lifetime: time.Hour, pref: raPrefMedium, observed: now, routes: initRoutes,
	}}, now)
	if len(atCap.ClasslessRoutes) != maxRARoutesPerLease {
		t.Fatalf("initial at-cap routes = %d, want %d", len(atCap.ClasslessRoutes), maxRARoutesPerLease)
	}

	// Single router: new route P64 appears BEFORE withdrawal of P0.
	p0 := testRIOPrefix(0)
	p64 := testRIOPrefix(maxRARoutesPerLease)
	t1 := now.Add(time.Minute)
	single := applyIPv6RouterAdvertisements(atCap, atCap, []observedRouter{{
		addr: gw1, lifetime: time.Hour, pref: raPrefMedium, observed: t1,
		routes: []observedRouteInformation{
			{destination: p64, lifetime: time.Hour, observed: t1},
			{destination: p0, lifetime: 0, observed: t1},
		},
	}}, t1)
	if len(single.ClasslessRoutes) != maxRARoutesPerLease {
		t.Fatalf("single-router replacement len = %d, want %d", len(single.ClasslessRoutes), maxRARoutesPerLease)
	}
	if _, hasP0 := single.raRouteExpires[raRouteKey{destination: p0, gateway: gw1}]; hasP0 {
		t.Fatalf("single-router withdrawal did not remove %v", p0)
	}
	if _, hasP64 := single.raRouteExpires[raRouteKey{destination: p64, gateway: gw1}]; !hasP64 {
		t.Fatalf("single-router replacement %v dropped when appearing before withdrawal at cap", p64)
	}

	// Two routers: gw2 inserts P65 BEFORE gw1 withdraws P1.
	p1 := testRIOPrefix(1)
	p65 := testRIOPrefix(maxRARoutesPerLease + 1)
	t2 := t1.Add(time.Minute)
	twoRouter := applyIPv6RouterAdvertisements(single, single, []observedRouter{
		{
			addr: gw2, lifetime: time.Hour, pref: raPrefMedium, observed: t2,
			routes: []observedRouteInformation{{destination: p65, lifetime: time.Hour, observed: t2}},
		},
		{
			addr: gw1, lifetime: time.Hour, pref: raPrefMedium, observed: t2,
			routes: []observedRouteInformation{{destination: p1, lifetime: 0, observed: t2}},
		},
	}, t2)
	if len(twoRouter.ClasslessRoutes) != maxRARoutesPerLease {
		t.Fatalf("two-router replacement len = %d, want %d", len(twoRouter.ClasslessRoutes), maxRARoutesPerLease)
	}
	if _, hasP1 := twoRouter.raRouteExpires[raRouteKey{destination: p1, gateway: gw1}]; hasP1 {
		t.Fatalf("two-router withdrawal did not remove %v", p1)
	}
	if _, hasP65 := twoRouter.raRouteExpires[raRouteKey{destination: p65, gateway: gw2}]; !hasP65 {
		t.Fatalf("two-router replacement %v dropped when appearing before withdrawal at cap", p65)
	}

	// Last-wins per (destination, gateway): [P2(3600), P2(0)] withdraws P2;
	// [P3(0), P3(3600)] keeps P3 live.
	p2 := testRIOPrefix(2)
	p3 := testRIOPrefix(3)
	t3 := t2.Add(time.Minute)
	lastWins := applyIPv6RouterAdvertisements(twoRouter, twoRouter, []observedRouter{{
		addr: gw1, lifetime: time.Hour, pref: raPrefMedium, observed: t3,
		routes: []observedRouteInformation{
			{destination: p2, lifetime: time.Hour, observed: t3},
			{destination: p2, lifetime: 0, observed: t3},
			{destination: p3, lifetime: 0, observed: t3},
			{destination: p3, lifetime: time.Hour, observed: t3},
		},
	}}, t3)
	if _, hasP2 := lastWins.raRouteExpires[raRouteKey{destination: p2, gateway: gw1}]; hasP2 {
		t.Fatalf("last-wins [live, withdraw] left %v installed", p2)
	}
	if _, hasP3 := lastWins.raRouteExpires[raRouteKey{destination: p3, gateway: gw1}]; !hasP3 {
		t.Fatalf("last-wins [withdraw, live] dropped %v", p3)
	}
}

// TestApplyIPv6RouterAdvertisementsCapsStatelessRIOLifetime19360 pins Leg C's
// RIO lifetime ceiling: an attacker's 0xFFFFFFFF-second (136-year) stateless
// RIO is capped at maxRARouteLifetime (24h) and expires deterministically.
func TestApplyIPv6RouterAdvertisementsCapsStatelessRIOLifetime19360(t *testing.T) {
	now := time.Unix(1700000000, 0)
	stateless := raLease(netip.Addr{}, now, time.Hour)
	stateless.leaseExpiryApplies = false

	gw := testLinkLocalAddr(0)
	dest := testRIOPrefix(0)
	state := applyIPv6RouterAdvertisements(nil, stateless, []observedRouter{{
		addr:     gw,
		lifetime: infiniteLifetime,
		pref:     raPrefMedium,
		observed: now,
		routes: []observedRouteInformation{{
			destination: dest,
			lifetime:    infiniteLifetime,
			observed:    now,
		}},
	}}, now)

	key := raRouteKey{destination: dest, gateway: gw}
	wantExp := now.Add(maxRARouteLifetime)
	if got := state.raRouteExpires[key]; !got.Equal(wantExp) {
		t.Fatalf("stateless 0xFFFFFFFF RIO expiry = %v, want capped %v", got, wantExp)
	}
	if !state.raGatewayExpiresAt.Equal(wantExp) {
		t.Fatalf("stateless gateway expiry = %v, want capped %v", state.raGatewayExpiresAt, wantExp)
	}

	expireIPv6RouterState(state, wantExp.Add(-time.Second))
	if len(state.ClasslessRoutes) != 1 || state.Gateway != gw {
		t.Fatalf("route/gateway expired before cap: routes=%+v gateway=%v", state.ClasslessRoutes, state.Gateway)
	}
	expireIPv6RouterState(state, wantExp)
	if len(state.ClasslessRoutes) != 0 || state.Gateway.IsValid() || len(state.raRouteExpires) != 0 {
		t.Fatalf("route/gateway survived past capped lifetime: routes=%+v gateway=%v expires=%+v",
			state.ClasslessRoutes, state.Gateway, state.raRouteExpires)
	}
}

// TestMergeAndApplyIPv6RouterAdvertisementsLinearSteadyState19360 pins Leg B:
// mergeObservedRouteInformation preserves order and caps in linear time both
// with and without a persistent index, and steady-state apply with
// prior == next == lease preserves deterministic route order and expires
// elapsed routes without resurrection.
func TestMergeAndApplyIPv6RouterAdvertisementsLinearSteadyState19360(t *testing.T) {
	now := time.Unix(1700000000, 0)

	// Merge with nil index: dedups, updates in place, caps at maxRARoutesPerRA.
	var batchA, batchB []observedRouteInformation
	for i := 0; i < maxRARoutesPerRA; i++ {
		batchA = append(batchA, observedRouteInformation{destination: testRIOPrefix(i), lifetime: time.Hour, observed: now})
	}
	batchB = append(batchB,
		observedRouteInformation{destination: testRIOPrefix(5), lifetime: 3 * time.Hour, observed: now.Add(time.Second)},
		observedRouteInformation{destination: testRIOPrefix(9999), lifetime: time.Hour, observed: now.Add(time.Second)},
	)
	merged, dropped := mergeObservedRouteInformation(batchA, nil, batchB)
	if len(merged) != maxRARoutesPerRA || dropped != 1 {
		t.Fatalf("mergeObservedRouteInformation len=%d dropped=%d, want %d/1", len(merged), dropped, maxRARoutesPerRA)
	}
	if merged[5].destination != testRIOPrefix(5) || merged[5].lifetime != 3*time.Hour {
		t.Fatalf("merged[5] = %+v, want %v updated to 3h", merged[5], testRIOPrefix(5))
	}

	// Steady-state apply with prior == next == lease: one expired route drops,
	// remaining routes keep exact order.
	gw := testLinkLocalAddr(0)
	var routes []observedRouteInformation
	for i := 0; i < maxRARoutesPerLease; i++ {
		lt := time.Hour
		if i == 10 {
			lt = 30 * time.Second
		}
		routes = append(routes, observedRouteInformation{destination: testRIOPrefix(i), lifetime: lt, observed: now})
	}
	lease := applyIPv6RouterAdvertisements(nil, raLease(netip.Addr{}, now, 4*time.Hour), []observedRouter{{
		addr: gw, lifetime: time.Hour, pref: raPrefMedium, observed: now, routes: routes,
	}}, now)

	refreshed := applyIPv6RouterAdvertisements(lease, lease, nil, now.Add(30*time.Second))
	if len(refreshed.ClasslessRoutes) != maxRARoutesPerLease-1 {
		t.Fatalf("steady-state refreshed routes = %d, want %d", len(refreshed.ClasslessRoutes), maxRARoutesPerLease-1)
	}
	if _, ok := refreshed.raRouteExpires[raRouteKey{destination: testRIOPrefix(10), gateway: gw}]; ok {
		t.Fatalf("expired route %v resurrected on prior==next refresh", testRIOPrefix(10))
	}
	if refreshed.ClasslessRoutes[0].Destination != testRIOPrefix(0) ||
		refreshed.ClasslessRoutes[10].Destination != testRIOPrefix(11) {
		t.Fatalf("route ordering broken after steady-state expiry: [0]=%v [10]=%v",
			refreshed.ClasslessRoutes[0].Destination, refreshed.ClasslessRoutes[10].Destination)
	}
}

// TestPersistedIPv6LeaseRoundTripsRARouteExpiriesAndCapsOnLoad19360 pins Leg D:
// persisted IPv6 leases preserve raRouteExpires across restart (pruning
// already-expired RIOs on load, expiring remaining RIOs deterministically
// afterwards, clamping oversized lifetimes), gracefully load legacy v1 files
// without ra_expires_unix, and enforce maxRARoutesPerLease on load.
func TestPersistedIPv6LeaseRoundTripsRARouteExpiriesAndCapsOnLoad19360(t *testing.T) {
	dir := t.TempDir()
	loadNow := time.Now()
	now := loadNow.Add(-2 * time.Minute).Truncate(time.Second)
	key := clientKey{iface: "wan0", family: AFInet6}
	gw := testLinkLocalAddr(0)
	expiredDest := testRIOPrefix(0)
	liveDest := testRIOPrefix(1)

	m1 := persistTestManager(t, dir)
	lease := &Lease{
		Interface:           "wan0",
		Family:              AFInet6,
		Address:             netip.MustParsePrefix("2001:db8::50/128"),
		Gateway:             gw,
		LeaseTime:           4 * time.Hour,
		Obtained:            now,
		raGatewayExpiresAt:  now.Add(2 * time.Hour),
		raGatewayPreference: raPrefHigh,
		ClasslessRoutes: []LeaseRoute{
			{Destination: expiredDest, Gateway: gw},
			{Destination: liveDest, Gateway: gw},
		},
		raRouteExpires: map[raRouteKey]time.Time{
			{destination: expiredDest, gateway: gw}: now.Add(time.Minute),
			{destination: liveDest, gateway: gw}:    now.Add(10 * time.Minute),
		},
		leaseExpiryApplies: true,
	}
	if err := m1.commitLease(key, lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}

	// Simulate restart 2 minutes later: expiredDest must be pruned on load,
	// liveDest must remain with ~8m remaining (monotonically anchored) and
	// expire at now+10m even when leaseExpiryApplies is false (stateless).
	m2 := persistTestManager(t, dir)
	loaded, _, ok := m2.loadPersistedLease(key, "", loadNow)
	if !ok {
		t.Fatal("loadPersistedLease returned ok=false")
	}
	if len(loaded.ClasslessRoutes) != 1 || loaded.ClasslessRoutes[0].Destination != liveDest {
		t.Fatalf("loaded routes = %+v, want only live route %v", loaded.ClasslessRoutes, liveDest)
	}
	liveKey := raRouteKey{destination: liveDest, gateway: gw}
	gotExp, hasExp := loaded.raRouteExpires[liveKey]
	if !hasExp {
		t.Fatalf("re-adopted route %v lost raRouteExpires entry", liveDest)
	}
	if !config.HasMonotonic(gotExp) {
		t.Fatal("re-adopted raRouteExpires entry lacks monotonic clock reading")
	}
	if gotExp.Unix() != now.Add(10*time.Minute).Unix() {
		t.Fatalf("re-adopted raRouteExpires = %d, want %d", gotExp.Unix(), now.Add(10*time.Minute).Unix())
	}
	if loaded.raGatewayPreference != raPrefHigh || loaded.raGatewayExpiresAt.Unix() != now.Add(2*time.Hour).Unix() {
		t.Fatalf("re-adopted RA gateway metadata = pref:%d exp:%d, want pref:%d exp:%d",
			loaded.raGatewayPreference, loaded.raGatewayExpiresAt.Unix(), raPrefHigh, now.Add(2*time.Hour).Unix())
	}
	// Stateless mode after restart must retain the route before its persisted
	// expiry and expire it once the persisted expiry elapses.
	loaded.leaseExpiryApplies = false
	expireIPv6RouterState(loaded, loadNow.Add(7*time.Minute))
	if len(loaded.ClasslessRoutes) != 1 {
		t.Fatalf("re-adopted stateless RIO expired early: %+v", loaded.ClasslessRoutes)
	}
	expireIPv6RouterState(loaded, loadNow.Add(8*time.Minute+time.Second))
	if len(loaded.ClasslessRoutes) != 0 {
		t.Fatalf("re-adopted stateless RIO survived past its persisted expiry: %+v", loaded.ClasslessRoutes)
	}

	// Legacy v1 file without ra_expires_unix + oversized (200 routes) + huge
	// 136-year expiry on one route: loads cleanly, caps to maxRARoutesPerLease,
	// clamps huge expiry to maxRARouteLifetime, and assigns bounded fallback
	// expiry to legacy routes lacking ra_expires_unix.
	legacyRoutes := make([]persistedRoute, 0, 202)
	legacyRoutes = append(legacyRoutes,
		persistedRoute{Destination: testRIOPrefix(100).String(), Gateway: gw.String()}, // legacy: no ra_expires_unix
		persistedRoute{Destination: testRIOPrefix(100).String(), Gateway: gw.String()}, // duplicate
		persistedRoute{Destination: testRIOPrefix(101).String(), Gateway: gw.String(), RAExpiresUnix: loadNow.Add(infiniteLifetime).Unix()},
	)
	for i := 0; i < 200; i++ {
		legacyRoutes = append(legacyRoutes, persistedRoute{
			Destination:   testRIOPrefix(200 + i).String(),
			Gateway:       gw.String(),
			RAExpiresUnix: loadNow.Add(time.Hour).Unix(),
		})
	}
	pl := persistedLease{
		Version:      leaseStateVersion,
		Interface:    "wan0",
		Family:       int(AFInet6),
		Address:      "2001:db8::50/128",
		Gateway:      gw.String(),
		LeaseTimeNs:  int64(4 * time.Hour),
		ObtainedUnix: loadNow.Unix(),
		Routes:       legacyRoutes,
	}
	raw, err := json.Marshal(pl)
	if err != nil {
		t.Fatalf("marshal legacy lease: %v", err)
	}
	path := filepath.Join(dir, "dhcp-lease-wan0-v6")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write legacy lease: %v", err)
	}

	m3 := persistTestManager(t, dir)
	capped, _, ok := m3.loadPersistedLease(key, "", loadNow)
	if !ok {
		t.Fatal("legacy/oversized persisted lease failed to load")
	}
	if len(capped.ClasslessRoutes) != maxRARoutesPerLease {
		t.Fatalf("loaded oversized routes = %d, want capped %d", len(capped.ClasslessRoutes), maxRARoutesPerLease)
	}
	if capped.ClasslessRoutes[1].Destination != testRIOPrefix(101) {
		t.Fatalf("loaded route[1] = %v, want %v (duplicate route[0] must be deduplicated)",
			capped.ClasslessRoutes[1].Destination, testRIOPrefix(101))
	}
	if capped.raGatewayExpiresAt.IsZero() || capped.raGatewayExpiresAt.Sub(loadNow) > maxRARouteLifetime {
		t.Fatalf("legacy IPv6 gateway fallback expiry = %v (rem=%v), want bounded <= %v",
			capped.raGatewayExpiresAt, capped.raGatewayExpiresAt.Sub(loadNow), maxRARouteLifetime)
	}
	if !capped.raPersistDirty {
		t.Fatal("legacy/capped IPv6 lease load did not set raPersistDirty for on-disk upgrade")
	}
	legacyKey := raRouteKey{destination: testRIOPrefix(100), gateway: gw}
	if exp := capped.raRouteExpires[legacyKey]; exp.IsZero() || exp.Sub(loadNow) > maxRARouteLifetime {
		t.Fatalf("legacy route fallback expiry = %v (rem=%v), want bounded <= %v", exp, exp.Sub(loadNow), maxRARouteLifetime)
	}
	clampedKey := raRouteKey{destination: testRIOPrefix(101), gateway: gw}
	if exp := capped.raRouteExpires[clampedKey]; exp.IsZero() || exp.Sub(loadNow) > maxRARouteLifetime {
		t.Fatalf("tampered 136y persisted route expiry = %v (rem=%v), want non-zero clamped <= %v",
			exp, exp.Sub(loadNow), maxRARouteLifetime)
	}

	// DHCPv4 non-interference: IPv4 persisted JSON omits RA expiry fields,
	// round-trips ClasslessRoutes cleanly, and leaves raRouteExpires nil.
	v4Key := clientKey{iface: "wan0", family: AFInet}
	v4Lease := &Lease{
		Interface: "wan0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
		LeaseTime: 2 * time.Hour,
		Obtained:  now,
		ClasslessRoutes: []LeaseRoute{{
			Destination: netip.MustParsePrefix("10.20.0.0/16"),
			Gateway:     netip.MustParseAddr("192.0.2.1"),
		}},
		serverID: netip.MustParseAddr("192.0.2.1"),
	}
	if err := m1.commitLease(v4Key, v4Lease, nil, nil, nil, false); err != nil {
		t.Fatalf("v4 commitLease: %v", err)
	}
	v4Bytes, err := os.ReadFile(filepath.Join(dir, "dhcp-lease-wan0-v4"))
	if err != nil {
		t.Fatalf("read v4 persisted lease: %v", err)
	}
	if strings.Contains(string(v4Bytes), "ra_expires_unix") || strings.Contains(string(v4Bytes), "ra_gateway_expires_unix") {
		t.Fatalf("IPv4 persisted lease unexpectedly contains IPv6 RA fields: %s", string(v4Bytes))
	}
	v4Loaded, _, ok := m3.loadPersistedLease(v4Key, "", loadNow)
	if !ok || len(v4Loaded.ClasslessRoutes) != 1 || v4Loaded.raRouteExpires != nil || v4Loaded.raPersistDirty {
		t.Fatalf("IPv4 reload mismatch: ok=%v routes=%+v raRouteExpires=%+v dirty=%v",
			ok, v4Loaded.ClasslessRoutes, v4Loaded.raRouteExpires, v4Loaded.raPersistDirty)
	}
}

// TestCommitRouterAdvertisementStateSkipsUnchangedPersistAndRecompile19360
// pins Leg E: steady-state 30s RA refreshes (both silence and unchanged
// re-advertisements within half-life, plus rejected unsafe/excess RIOs) cause
// ZERO durable persistLease disk rewrites and ZERO scheduleRecompile callbacks,
// while half-life expiry renewals persist without recompiling, lifetime
// shortenings persist immediately without recompiling, and genuine route or
// gateway changes both persist and recompile.
func TestCommitRouterAdvertisementStateSkipsUnchangedPersistAndRecompile19360(t *testing.T) {
	t.Setenv(ClasslessTrustOverrideEnv, "")
	dir := t.TempDir()
	key := clientKey{iface: "wan0", family: AFInet6}
	path := filepath.Join(dir, "dhcp-lease-wan0-v6")
	gw := testLinkLocalAddr(0)
	gw2 := testLinkLocalAddr(1)
	dest1 := testRIOPrefix(0)
	dest2 := testRIOPrefix(1)

	clockNow := time.Unix(1700000000, 0)
	gwChanges := 0
	m := NewManagerForTestingWithHooks(nil, func() { gwChanges++ })
	m.SetStateDirForTesting(dir)
	m.nowForTest = func() time.Time { return clockNow }
	defer disarmRecompile(m)

	var nextRouters []observedRouter
	m.routerAdvertisementsForTest = func(context.Context, string) []observedRouter {
		return nextRouters
	}

	initial := applyIPv6RouterAdvertisements(nil, raLease(netip.Addr{}, clockNow, 4*time.Hour), []observedRouter{{
		addr:     gw,
		lifetime: 1800 * time.Second,
		pref:     raPrefMedium,
		observed: clockNow,
		routes:   []observedRouteInformation{{destination: dest1, lifetime: 1800 * time.Second, observed: clockNow}},
	}}, clockNow)
	if err := m.commitLease(key, initial, nil, nil, nil, false); err != nil {
		t.Fatalf("initial commitLease: %v", err)
	}
	disarmRecompile(m)
	gwChanges = 0
	ino0 := fileInode(t, path)

	lease := initial
	ctx := context.Background()

	// 1. Steady-state 30s RA silence: zero disk writes, zero recompile.
	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = nil
	var ok bool
	lease, ok = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	if !ok {
		t.Fatal("refreshIPv6RouterState returned ok=false on silence")
	}
	if ino := fileInode(t, path); ino != ino0 {
		t.Fatalf("RA silence rewrote lease file (inode %d -> %d)", ino0, ino)
	}
	if recompileArmed(m) || gwChanges != 0 {
		t.Fatalf("RA silence fired recompile=%v gwChanges=%d, want false/0", recompileArmed(m), gwChanges)
	}

	// 2. Steady-state 30s RA refreshes with identical gateway + RIO (within
	// half-life) AND rejected martian/broad RIOs: zero disk writes, zero
	// recompile, while in-memory expiry advances.
	for step := 0; step < 5; step++ {
		clockNow = clockNow.Add(30 * time.Second)
		nextRouters = []observedRouter{{
			addr:     gw,
			lifetime: 1800 * time.Second,
			pref:     raPrefMedium,
			observed: clockNow,
			routes: []observedRouteInformation{
				{destination: dest1, lifetime: 1800 * time.Second, observed: clockNow},
				{destination: netip.MustParsePrefix("fe80::/10"), lifetime: time.Hour, observed: clockNow},
				{destination: netip.MustParsePrefix("::/0"), lifetime: time.Hour, observed: clockNow},
			},
		}}
		lease, ok = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
		if !ok {
			t.Fatalf("refreshIPv6RouterState step %d returned ok=false", step)
		}
		if ino := fileInode(t, path); ino != ino0 {
			t.Fatalf("steady-state 30s RA refresh step %d rewrote lease file (inode %d -> %d)", step, ino0, ino)
		}
		if recompileArmed(m) || gwChanges != 0 {
			t.Fatalf("steady-state 30s RA refresh step %d fired recompile=%v gwChanges=%d, want false/0", step, recompileArmed(m), gwChanges)
		}
	}
	wantInMemExp := clockNow.Add(1800 * time.Second)
	if got := lease.raRouteExpires[raRouteKey{destination: dest1, gateway: gw}]; !got.Equal(wantInMemExp) {
		t.Fatalf("in-memory RA expiry = %v, want refreshed %v", got, wantInMemExp)
	}

	// 3. Crossing half-life (t0 + 900s) with refreshed 1800s RA persists once
	// to keep on-disk expiry fresh for graceful restart, without recompiling.
	clockNow = time.Unix(1700000000, 0).Add(900 * time.Second)
	nextRouters = []observedRouter{{
		addr:     gw,
		lifetime: 1800 * time.Second,
		pref:     raPrefMedium,
		observed: clockNow,
		routes:   []observedRouteInformation{{destination: dest1, lifetime: 1800 * time.Second, observed: clockNow}},
	}}
	lease, ok = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	if !ok {
		t.Fatal("half-life refreshIPv6RouterState returned ok=false")
	}
	ino1 := fileInode(t, path)
	if ino1 == ino0 {
		t.Fatal("half-life expiry refresh did not persist updated RA expiry to disk")
	}
	if recompileArmed(m) || gwChanges != 0 {
		t.Fatalf("half-life expiry-only refresh fired recompile=%v gwChanges=%d, want false/0", recompileArmed(m), gwChanges)
	}

	// 4. Immediately subsequent 30s refresh after half-life persist is silent
	// on disk again.
	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = []observedRouter{{
		addr:     gw,
		lifetime: 1800 * time.Second,
		pref:     raPrefMedium,
		observed: clockNow,
		routes:   []observedRouteInformation{{destination: dest1, lifetime: 1800 * time.Second, observed: clockNow}},
	}}
	lease, _ = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	if ino := fileInode(t, path); ino != ino1 {
		t.Fatalf("post-half-life 30s refresh unexpectedly rewrote lease file (inode %d -> %d)", ino1, ino)
	}

	// 5. Router shortens RIO lifetime: persists immediately without recompiling.
	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = []observedRouter{{
		addr:     gw,
		lifetime: 1800 * time.Second,
		pref:     raPrefMedium,
		observed: clockNow,
		routes:   []observedRouteInformation{{destination: dest1, lifetime: 120 * time.Second, observed: clockNow}},
	}}
	lease, _ = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	ino2 := fileInode(t, path)
	if ino2 == ino1 {
		t.Fatal("shortened RIO lifetime did not persist immediately")
	}
	if recompileArmed(m) {
		t.Fatal("shortened RIO lifetime triggered unnecessary recompile")
	}

	// 6. Genuine new RIO route persists AND triggers recompile (no gateway change).
	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = []observedRouter{{
		addr:     gw,
		lifetime: 1800 * time.Second,
		pref:     raPrefMedium,
		observed: clockNow,
		routes:   []observedRouteInformation{{destination: dest2, lifetime: 1800 * time.Second, observed: clockNow}},
	}}
	lease, _ = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	ino3 := fileInode(t, path)
	if ino3 == ino2 {
		t.Fatal("new RIO route did not persist to disk")
	}
	if !recompileArmed(m) {
		t.Fatal("new RIO route did not trigger scheduleRecompile")
	}
	if gwChanges != 0 {
		t.Fatalf("new RIO route without gateway change fired gwChanges=%d, want 0", gwChanges)
	}
	disarmRecompile(m)

	// 7. Genuine higher-preference gateway change persists, recompiles, and
	// fires gateway hook.
	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = []observedRouter{{
		addr:     gw2,
		lifetime: 1800 * time.Second,
		pref:     raPrefHigh,
		observed: clockNow,
	}}
	lease, _ = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	ino4 := fileInode(t, path)
	if ino4 == ino3 {
		t.Fatal("gateway change did not persist to disk")
	}
	if !recompileArmed(m) || gwChanges != 1 {
		t.Fatalf("gateway change recompile=%v gwChanges=%d, want true/1", recompileArmed(m), gwChanges)
	}
	if lease.Gateway != gw2 {
		t.Fatalf("lease.Gateway = %v, want %v", lease.Gateway, gw2)
	}
}

// TestCommitRouterAdvertisementStateRetriesPersistAfterFailure19360 pins
// Seat 2 Blocking #1: when persistLease fails (e.g. persistFenced or transient
// write failure), neither commitLease nor commitRouterAdvertisementState
// prematurely advances persisted watermarks; both mark raPersistDirty=true and
// retry cleanly on the very next 30s tick (even under RA silence) once
// persistence recovers, while keeping exact m.leases[key] pointer identity.
func TestCommitRouterAdvertisementStateRetriesPersistAfterFailure19360(t *testing.T) {
	t.Setenv(ClasslessTrustOverrideEnv, "")
	dir := t.TempDir()
	key := clientKey{iface: "wan0", family: AFInet6}
	path := filepath.Join(dir, "dhcp-lease-wan0-v6")
	gw := testLinkLocalAddr(0)
	dest1 := testRIOPrefix(0)
	dest2 := testRIOPrefix(1)

	clockNow := time.Unix(1700000000, 0)
	m := NewManagerForTesting(nil)
	m.SetStateDirForTesting(dir)
	m.nowForTest = func() time.Time { return clockNow }
	defer disarmRecompile(m)

	var nextRouters []observedRouter
	m.routerAdvertisementsForTest = func(context.Context, string) []observedRouter {
		return nextRouters
	}

	// Part 1: commitLease hits transient persist failure -> pointer identity
	// preserved, raPersistDirty=true, and next RA tick persists on silence.
	m.persistMu.Lock()
	m.persistFenced = true
	m.persistMu.Unlock()

	initial := applyIPv6RouterAdvertisements(nil, raLease(netip.Addr{}, clockNow, 4*time.Hour), []observedRouter{{
		addr:     gw,
		lifetime: 1800 * time.Second,
		pref:     raPrefMedium,
		observed: clockNow,
		routes:   []observedRouteInformation{{destination: dest1, lifetime: 1800 * time.Second, observed: clockNow}},
	}}, clockNow)
	if err := m.commitLease(key, initial, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)
	m.mu.Lock()
	storedPtr := m.leases[key]
	m.mu.Unlock()
	if storedPtr != initial {
		t.Fatal("commitLease did not preserve exact lease pointer identity")
	}
	if !initial.raPersistDirty {
		t.Fatal("failed persistLease in commitLease did not set raPersistDirty=true")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("fenced commitLease unexpectedly wrote lease file: stat err=%v", err)
	}

	// Unfence and run a silent 30s tick: must retry persist and clear dirty.
	m.persistMu.Lock()
	m.persistFenced = false
	m.persistMu.Unlock()

	ctx := context.Background()
	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = nil
	lease, ok := m.refreshIPv6RouterState(ctx, key, "wan0", initial)
	if !ok {
		t.Fatal("refreshIPv6RouterState returned ok=false")
	}
	ino1 := fileInode(t, path)
	if lease.raPersistDirty {
		t.Fatal("successful retry persist did not clear raPersistDirty")
	}
	if recompileArmed(m) {
		t.Fatal("dirty-retry persist on silent RA fired unnecessary recompile")
	}
	m.mu.Lock()
	ptrAfterRetry := m.leases[key]
	m.mu.Unlock()
	if ptrAfterRetry != lease {
		t.Fatal("commitRouterAdvertisementState did not return exact pointer stored in m.leases[key]")
	}

	// Part 2: commitRouterAdvertisementState adds dest2 while persistFenced ->
	// in-memory state updates, file untouched, raPersistDirty=true; once
	// unfenced, next silent tick persists dest2 to disk, clears dirty, and the
	// following silent tick performs zero disk writes.
	m.persistMu.Lock()
	m.persistFenced = true
	m.persistMu.Unlock()

	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = []observedRouter{{
		addr:     gw,
		lifetime: 1800 * time.Second,
		pref:     raPrefMedium,
		observed: clockNow,
		routes:   []observedRouteInformation{{destination: dest2, lifetime: 1800 * time.Second, observed: clockNow}},
	}}
	lease, ok = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	if !ok {
		t.Fatal("fenced refreshIPv6RouterState returned ok=false")
	}
	disarmRecompile(m)
	if ino := fileInode(t, path); ino != ino1 {
		t.Fatalf("fenced RA refresh unexpectedly wrote lease file (inode %d -> %d)", ino1, ino)
	}
	if !lease.raPersistDirty {
		t.Fatal("failed persistLease in commitRouterAdvertisementState did not leave raPersistDirty=true")
	}

	m.persistMu.Lock()
	m.persistFenced = false
	m.persistMu.Unlock()

	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = nil
	lease, ok = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	if !ok {
		t.Fatal("retry refreshIPv6RouterState returned ok=false")
	}
	ino2 := fileInode(t, path)
	if ino2 == ino1 {
		t.Fatal("next 30s tick after fence cleared did not retry persistLease")
	}
	if lease.raPersistDirty {
		t.Fatal("retry persistLease did not clear raPersistDirty")
	}
	if recompileArmed(m) {
		t.Fatal("retry persistLease on unchanged routes fired unnecessary recompile")
	}
	// Verify dest2 is actually present on disk now.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read retried persisted lease: %v", err)
	}
	if !strings.Contains(string(raw), dest2.String()) {
		t.Fatalf("retried persisted lease missing %s: %s", dest2, string(raw))
	}

	// Next silent tick after clean persist does zero disk writes.
	clockNow = clockNow.Add(30 * time.Second)
	nextRouters = nil
	_, _ = m.refreshIPv6RouterState(ctx, key, "wan0", lease)
	if ino := fileInode(t, path); ino != ino2 {
		t.Fatalf("steady-state tick after dirty-retry rewrote lease file (inode %d -> %d)", ino2, ino)
	}
}
