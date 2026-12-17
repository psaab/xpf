package routing

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestEphemeralOutOfBandKernelRemovalReinstallsOnRenewal20055 verifies that
// when Linux removes an installed RTProtoEphemeral route out of band (for
// example on device deletion/recreation), Active flips false until the route
// is actually present again and unchanged lease renewals or upserts reinstall
// it via RouteReplace (#20055).
func TestEphemeralOutOfBandKernelRemovalReinstallsOnRenewal20055(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	fake := newStatefulFakeNetlink(map[string]int{"veth0": 11})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Minute,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("pod-agent", 120, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	podPfx := netip.MustParsePrefix("10.244.10.5/32")
	if _, err := rib.UpsertRoutes("pod-agent", []EphemeralRoute{{
		Prefix:   podPfx,
		NextHops: []EphemeralNextHop{{Interface: "veth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}
	prio := EphemeralRoutePriority(120, 0)
	if _, ok := fake.get(mainTableID, podPfx.String(), prio); !ok {
		t.Fatalf("expected initial route in fake kernel")
	}

	isActive := func() bool {
		_, routes, ok := rib.Source("pod-agent")
		if !ok || len(routes) != 1 {
			t.Fatalf("Source(pod-agent) = (%d routes, ok=%v), want 1", len(routes), ok)
		}
		return routes[0].Active
	}
	if !isActive() {
		t.Fatalf("expected Active=true after initial install")
	}

	// 1. Delete veth0 + its kernel route out of band and deliver RTM_DELROUTE.
	fake.mu.Lock()
	delete(fake.links, "veth0")
	delete(fake.routes, statefulKernelRouteKey{table: mainTableID, dst: podPfx.String(), priority: prio})
	fake.mu.Unlock()

	nlDel := netlink.Route{
		Table:    mainTableID,
		Family:   netlink.FAMILY_V4,
		Dst:      prefixToIPNet(podPfx),
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		Priority: prio,
	}
	if !rib.HandleKernelRouteDelete(nlDel) {
		t.Fatalf("HandleKernelRouteDelete returned false for matching programmed route")
	}
	// Coalesced batch verification (#20796) drains on sweep without dumping
	// synchronously inside the listener callback.
	rib.ExpireNow(now)
	if isActive() {
		t.Fatalf("expected Active=false after batched kernel route deletion verify")
	}

	// Unchanged lease renewal while veth0 is still absent keeps Active=false.
	now = now.Add(5 * time.Second)
	if _, err := rib.RegisterSource("pod-agent", 120, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource while link absent should still renew lease, got: %v", err)
	}
	if isActive() {
		t.Fatalf("expected Active=false while link is absent and RouteReplace fails")
	}

	// Recreate veth0 with a new ifindex and renew lease with unchanged preference:
	// MUST reinstall in Linux and restore Active=true.
	fake.mu.Lock()
	fake.links["veth0"] = 22
	fake.mu.Unlock()
	now = now.Add(5 * time.Second)
	if _, err := rib.RegisterSource("pod-agent", 120, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource after link recreate: %v", err)
	}
	r, ok := fake.get(mainTableID, podPfx.String(), prio)
	if !ok || r.LinkIndex != 22 {
		t.Fatalf("expected reinstalled route on recreated veth0 (ifindex 22), got ok=%v route=%+v", ok, r)
	}
	if !isActive() {
		t.Fatalf("expected Active=true after successful reinstallation")
	}

	// 2. Out-of-band removal WITHOUT RTM_DELROUTE (missed netlink event):
	// kernel readback on unchanged RegisterSource renewal must detect absence
	// and reinstall cleanly.
	fake.mu.Lock()
	delete(fake.routes, statefulKernelRouteKey{table: mainTableID, dst: podPfx.String(), priority: prio})
	fake.links["veth0"] = 33
	fake.mu.Unlock()
	now = now.Add(5 * time.Second)
	if _, err := rib.RegisterSource("pod-agent", 120, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource missed-event recovery: %v", err)
	}
	r, ok = fake.get(mainTableID, podPfx.String(), prio)
	if !ok || r.LinkIndex != 33 {
		t.Fatalf("expected readback-triggered reinstall on ifindex 33, got ok=%v route=%+v", ok, r)
	}
	if !isActive() {
		t.Fatalf("expected Active=true after missed-event reinstall")
	}

	// 3. RequestKernelVerify + ExpireNow (route-listener gap catch-up) recovers
	// missing routes even without an API renewal.
	fake.mu.Lock()
	delete(fake.routes, statefulKernelRouteKey{table: mainTableID, dst: podPfx.String(), priority: prio})
	fake.links["veth0"] = 44
	fake.mu.Unlock()
	rib.RequestKernelVerify()
	now = now.Add(5 * time.Second)
	rib.ExpireNow(now)
	r, ok = fake.get(mainTableID, podPfx.String(), prio)
	if !ok || r.LinkIndex != 44 {
		t.Fatalf("expected RequestKernelVerify+ExpireNow reinstall on ifindex 44, got ok=%v route=%+v", ok, r)
	}
	if !isActive() {
		t.Fatalf("expected Active=true after RequestKernelVerify reinstall")
	}
}

// TestEphemeralDeviceDeleteRecreateReinstallNetns20055 exercises real Linux
// kernel behavior in an isolated netns: install a proto-0x59 dev-only route,
// delete the device (Linux flushes the route), verify renewal reports Active=false
// while absent, recreate the device, renew unchanged, and assert Linux has the
// route reinstalled with Active=true (#20055).
func TestEphemeralDeviceDeleteRecreateReinstallNetns20055(t *testing.T) {
	if _, err := testguard.EnterNewNetns(t); err != nil {
		t.Fatalf("create private netns (run under testguard-run.sh or unshare -rn): %v", err)
	}
	ephemeralDeviceRecreateNetnsChild20055(t)
}

func ephemeralDeviceRecreateNetnsChild20055(t *testing.T) {
	createUp := func(name string) netlink.Link {
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("lookup %s: %v", name, err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatalf("set %s up: %v", name, err)
		}
		return l
	}

	handle, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("netlink.NewHandle: %v", err)
	}
	defer handle.Close()

	l1 := createUp("ephv0")
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Hour,
		Applier:       &netlinkEphemeralApplier{handle: handle},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("cni-test", 120, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	podPfx := netip.MustParsePrefix("10.244.99.1/32")
	if _, err := rib.UpsertRoutes("cni-test", []EphemeralRoute{{
		Prefix:   podPfx,
		NextHops: []EphemeralNextHop{{Interface: "ephv0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}

	hasKernelRoute := func() (int, bool) {
		routes, err := handle.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{
			Table:    unix.RT_TABLE_MAIN,
			Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			t.Fatalf("RouteListFiltered: %v", err)
		}
		for _, r := range routes {
			if pfx, ok := residualRoutePrefix(r, netlink.FAMILY_V4); ok && pfx == podPfx {
				return r.LinkIndex, true
			}
		}
		return 0, false
	}

	if idx, ok := hasKernelRoute(); !ok || idx != l1.Attrs().Index {
		t.Fatalf("initial kernel route = (idx=%d, ok=%v), want idx=%d", idx, ok, l1.Attrs().Index)
	}

	// Delete ephv0: Linux flushes the proto-0x59 route.
	if err := netlink.LinkDel(l1); err != nil {
		t.Fatalf("LinkDel ephv0: %v", err)
	}
	if _, ok := hasKernelRoute(); ok {
		t.Fatalf("precondition failed: route still present after LinkDel")
	}

	// Renewal while device is absent must report Active=false.
	if _, err := rib.RegisterSource("cni-test", 120, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource while absent: %v", err)
	}
	if _, routes, _ := rib.Source("cni-test"); len(routes) != 1 || routes[0].Active {
		t.Fatalf("expected Active=false while ephv0 absent, got %+v", routes)
	}

	// Recreate ephv0 and renew with unchanged preference: route must return to Linux and Active=true.
	l2 := createUp("ephv0")
	if _, err := rib.RegisterSource("cni-test", 120, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource after recreate: %v", err)
	}
	if idx, ok := hasKernelRoute(); !ok || idx != l2.Attrs().Index {
		t.Fatalf("post-recreate kernel route = (idx=%d, ok=%v), want idx=%d", idx, ok, l2.Attrs().Index)
	}
	if _, routes, _ := rib.Source("cni-test"); len(routes) != 1 || !routes[0].Active {
		t.Fatalf("expected Active=true after reinstall, got %+v", routes)
	}
}

// TestEphemeralDelayedSelfRTMDelRouteDoesNotDropLiveProgrammed20055 proves that
// a delayed RTM_DELROUTE arriving after a delete+readd (or IPv6 RouteReplace)
// verifies kernel presence under applyMu and refuses to drop a live programmed
// route (#20055).
func TestEphemeralDelayedSelfRTMDelRouteDoesNotDropLiveProgrammed20055(t *testing.T) {
	fake := newStatefulFakeNetlink(map[string]int{"veth0": 11})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Hour,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("pod-agent", 120, time.Hour); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	podPfx := netip.MustParsePrefix("2001:db8:2005::5/128")
	if _, err := rib.UpsertRoutes("pod-agent", []EphemeralRoute{{
		Prefix:   podPfx,
		NextHops: []EphemeralNextHop{{Interface: "veth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}

	// Simulate delete+readd (e.g. IPv6 RouteReplace or quick SyncRoutes) where
	// the route is live in Linux, followed by a delayed RTM_DELROUTE for the
	// same prefix and priority.
	if err := rib.DeleteRoute("pod-agent", "", podPfx); err != nil {
		t.Fatalf("DeleteRoute: %v", err)
	}
	if _, err := rib.UpsertRoutes("pod-agent", []EphemeralRoute{{
		Prefix:   podPfx,
		NextHops: []EphemeralNextHop{{Interface: "veth0"}},
	}}); err != nil {
		t.Fatalf("re-UpsertRoutes: %v", err)
	}

	prio := EphemeralRoutePriority(120, 0)
	delayedDel := netlink.Route{
		Table:    mainTableID,
		Family:   netlink.FAMILY_V6,
		Dst:      prefixToIPNet(podPfx),
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		Priority: prio,
	}
	// HandleKernelRouteDelete queues verification without dumping on the
	// listener goroutine (#20796); the batch sweep verifies Linux still holds
	// the route and refuses to drop it or queue repair debt.
	rib.HandleKernelRouteDelete(delayedDel)
	rib.ExpireNow(time.Now())
	if _, routes, ok := rib.Source("pod-agent"); !ok || len(routes) != 1 || !routes[0].Active {
		t.Fatalf("expected Active=true after delayed RTM_DELROUTE, got ok=%v routes=%+v", ok, routes)
	}
	if debts := rib.PendingRepairs(); len(debts) != 0 {
		t.Fatalf("expected zero PendingRepairs after delayed RTM_DELROUTE, got %+v", debts)
	}
}

// TestEphemeralHandleKernelRouteDeleteRaceWithTransactions20055 races
// HandleKernelRouteDelete against concurrent UpsertRoutes/SyncRoutes and
// verifies applyMu serialization and clean final convergence (#20055).
func TestEphemeralHandleKernelRouteDeleteRaceWithTransactions20055(t *testing.T) {
	fake := newStatefulFakeNetlink(map[string]int{"veth0": 11, "veth1": 12})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Hour,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("pod-agent", 120, time.Hour); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	podPfx := netip.MustParsePrefix("10.244.77.5/32")
	prio := EphemeralRoutePriority(120, 0)
	delMsg := netlink.Route{
		Table:    mainTableID,
		Family:   netlink.FAMILY_V4,
		Dst:      prefixToIPNet(podPfx),
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		Priority: prio,
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			iface := "veth0"
			if i%2 == 1 {
				iface = "veth1"
			}
			_, _ = rib.UpsertRoutes("pod-agent", []EphemeralRoute{{
				Prefix:   podPfx,
				NextHops: []EphemeralNextHop{{Interface: iface}},
			}})
			_, _ = rib.SyncRoutes("pod-agent", []EphemeralRoute{{
				Prefix:   podPfx,
				NextHops: []EphemeralNextHop{{Interface: iface}},
			}})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if i%3 == 0 {
				fake.mu.Lock()
				delete(fake.routes, statefulKernelRouteKey{table: mainTableID, dst: podPfx.String(), priority: prio})
				fake.mu.Unlock()
			}
			rib.HandleKernelRouteDelete(delMsg)
		}
	}()
	wg.Wait()

	// Final SyncRoutes + ExpireNow must converge to Active=true with route in Linux.
	if _, err := rib.SyncRoutes("pod-agent", []EphemeralRoute{{
		Prefix:   podPfx,
		NextHops: []EphemeralNextHop{{Interface: "veth0"}},
	}}); err != nil {
		t.Fatalf("final SyncRoutes: %v", err)
	}
	rib.ExpireNow(time.Now().Add(time.Second))
	if _, ok := fake.get(mainTableID, podPfx.String(), prio); !ok {
		t.Fatalf("expected converged route in fake kernel")
	}
	if _, routes, ok := rib.Source("pod-agent"); !ok || len(routes) != 1 || !routes[0].Active {
		t.Fatalf("expected Active=true after convergence, got ok=%v routes=%+v", ok, routes)
	}
}
