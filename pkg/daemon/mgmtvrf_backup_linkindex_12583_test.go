package daemon

import (
	"errors"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #12583: the kernel lists a gateway route with the output link it chose.
// mgmtBackupRouterRoute leaves LinkIndex 0, so the desired backup-router key
// (...|0|...) never matched the listed key (...|9|...) and every management
// reconcile replaced the installed route again. The #11449 fake stores the
// requested route verbatim; seedKernelReadback12583 writes the kernel's choice
// into it.
//
// The backup-router takes its gateway's management link like an interface-less
// static next-hop. Since #19438, an unresolved gateway is refused (never sent
// with LinkIndex 0 so the kernel cannot bind table 999 to a non-management
// port), any stale table-999 backup-router route is deleted, and ENETUNREACH
// is returned so management-route debt retries until a management interface
// carries the gateway subnet.

// backupRouterLink12583 returns the LinkIndex of the listed IPv4 backup-router
// route, and whether it is listed.
func backupRouterLink12583(fake *mgmtStaticRouteFake11449) (int, bool) {
	for _, route := range fake.routes {
		if route.Table == mgmtVRFTableID && route.Priority == 250 &&
			route.Protocol == config.ManagementVRFMultipathStaticProtocol && route.Realm == mgmtStaticRouteRealm11449 &&
			route.Gw.Equal(net.ParseIP("192.0.2.1")) &&
			routeDst11449(route, netlink.FAMILY_V4) == "0.0.0.0/0" {
			return route.LinkIndex, true
		}
	}
	return 0, false
}

func seedKernelReadback12583(fake *mgmtStaticRouteFake11449, linkIndex int) {
	for i := range fake.routes {
		if fake.routes[i].Priority == 250 {
			fake.routes[i].LinkIndex = linkIndex
		}
	}
}

// moveConnected12583 moves the kernel's table-999 connected routes to
// linkIndex.
func moveConnected12583(fake *mgmtStaticRouteFake11449, linkIndex int) {
	for i := range fake.routes {
		if fake.routes[i].Protocol == unix.RTPROT_KERNEL {
			fake.routes[i].LinkIndex = linkIndex
		}
	}
}

func backupSetup12583(t *testing.T) (*Daemon, *mgmtStaticRouteFake11449, map[string]bool) {
	t.Helper()
	store := testStoreWithSetConfig(t, []string{
		"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
		"set system backup-router 192.0.2.1",
	})
	fake := &mgmtStaticRouteFake11449{
		links: map[string]int{"fxp0": 9},
		routes: []netlink.Route{{
			Family:    netlink.FAMILY_V4,
			Dst:       mustRoute11449(t, "192.0.2.0/24"),
			LinkIndex: 9,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_LINK,
		}},
	}
	return &Daemon{store: store}, fake, map[string]bool{"fxp0": true}
}

// Two applies starting empty must leave the backup-router route present after
// both, with no redundant replace on apply 2 or apply 3.
func TestBackupRouterReconcileStableWithKernelLinkIndex12583(t *testing.T) {
	d, fake, mgmtSet := backupSetup12583(t)

	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 1: %v", err)
	}
	if _, ok := backupRouterLink12583(fake); !ok {
		t.Fatalf("after apply 1: backup-router route absent: %+v", fake.routes)
	}
	seedKernelReadback12583(fake, 9)

	replacedBefore := len(fake.replaced)
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if _, ok := backupRouterLink12583(fake); !ok {
		t.Fatalf("after apply 2: backup-router route absent: routes=%+v deleted=%+v", fake.routes, fake.deleted)
	}
	if len(fake.deleted) != 0 {
		t.Fatalf("apply 2 deleted routes, want none: %+v", fake.deleted)
	}
	if len(fake.replaced) != replacedBefore {
		t.Fatalf("apply 2 churned routes: RouteReplace count %d -> %d", replacedBefore, len(fake.replaced))
	}

	seedKernelReadback12583(fake, 9)
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 3: %v", err)
	}
	if _, ok := backupRouterLink12583(fake); !ok || len(fake.deleted) != 0 || len(fake.replaced) != replacedBefore {
		t.Fatalf("apply 3 churned: present=%v deleted=%+v replaced=%d want %d routes=%+v", ok, fake.deleted, len(fake.replaced), replacedBefore, fake.routes)
	}
}

// A backup-router listed on another link than its gateway's management link
// (ifindex 42 is not fxp0, e.g. a link the kernel chose before fxp0 was
// connected) is not the desired route: the reconcile moves it to fxp0 in place
// and deletes nothing.
func TestBackupRouterForeignKernelLinkIndexRepinned12583(t *testing.T) {
	d, fake, mgmtSet := backupSetup12583(t)
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 1: %v", err)
	}
	seedKernelReadback12583(fake, 42)
	replacedBefore := len(fake.replaced)
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if got := len(fake.replaced) - replacedBefore; got != 1 {
		t.Fatalf("apply 2 issued %d replaces for a backup-router listed on ifindex 42, want 1", got)
	}
	if link, ok := backupRouterLink12583(fake); !ok || link != 9 || len(fake.deleted) != 0 {
		t.Fatalf("after apply 2: backup-router link=%d present=%v deleted=%+v, want fxp0 (9) in place", link, ok, fake.deleted)
	}
}

// A stale route with a different gateway must still be replaced.
func TestBackupRouterStaleGatewayStillReplaced12583(t *testing.T) {
	d, fake, mgmtSet := backupSetup12583(t)
	fake.routes = append(fake.routes, netlink.Route{
		Family:    netlink.FAMILY_V4,
		Dst:       mustRoute11449(t, "0.0.0.0/0"),
		Gw:        net.ParseIP("192.0.2.99"),
		LinkIndex: 9,
		Table:     mgmtVRFTableID,
		Type:      unix.RTN_UNICAST,
		Protocol:  unix.RTPROT_STATIC,
		Realm:     mgmtStaticRouteRealm11449,
		Priority:  250,
	})
	fake.routes = append(fake.routes, netlink.Route{
		Family:    netlink.FAMILY_V4,
		Dst:       mustRoute11449(t, "203.0.113.0/24"),
		Gw:        net.ParseIP("192.0.2.1"),
		LinkIndex: 9,
		Table:     mgmtVRFTableID,
		Type:      unix.RTN_UNICAST,
		Protocol:  unix.RTPROT_STATIC,
		Realm:     mgmtStaticRouteRealm11449,
		Priority:  250,
	})
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, ok := backupRouterLink12583(fake); !ok {
		t.Fatalf("correct backup-router not installed: %+v", fake.routes)
	}
	for _, r := range fake.routes {
		if r.Table == mgmtVRFTableID && r.Priority == 250 &&
			(r.Gw.Equal(net.ParseIP("192.0.2.99")) ||
				routeDst11449(r, netlink.FAMILY_V4) == "203.0.113.0/24") {
			t.Fatalf("stale gateway or prefix route survived: %+v", fake.routes)
		}
	}
}

// When the gateway's connected route moves from fxp0 (9) to fxp1 (11), the
// route listed on fxp0 no longer matches and the reconcile moves it to fxp1.
func TestBackupRouterFollowsGatewayMove12583(t *testing.T) {
	d, fake, mgmtSet := backupSetup12583(t)
	fake.links["fxp1"] = 11
	mgmtSet["fxp1"] = true
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 1: %v", err)
	}
	moveConnected12583(fake, 11)
	replacedBefore := len(fake.replaced)
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if link, ok := backupRouterLink12583(fake); !ok || link != 11 ||
		len(fake.replaced)-replacedBefore != 1 || len(fake.deleted) != 0 {
		t.Fatalf("after the gateway moved: backup-router link=%d present=%v replaces=%d deleted=%+v, want fxp1 (11) after one replace",
			link, ok, len(fake.replaced)-replacedBefore, fake.deleted)
	}
	replacedBefore = len(fake.replaced)
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 3: %v", err)
	}
	if len(fake.replaced) != replacedBefore {
		t.Fatalf("apply 3 churned: RouteReplace count %d -> %d", replacedBefore, len(fake.replaced))
	}
}

// #19438: without a table-999 connected route for the gateway, the
// backup-router must NOT be sent with LinkIndex 0 (which lets Linux install
// table 999 onto a non-management main-table port). Every reconcile refuses
// installation with ENETUNREACH, issues zero RouteReplace calls, and deletes
// any pre-existing foreign-link route (ifindex 42).
func TestBackupRouterUnresolvedGatewayRecheckedEveryReconcile12583(t *testing.T) {
	d, fake, mgmtSet := backupSetup12583(t)
	fake.routes = []netlink.Route{{
		Family:    netlink.FAMILY_V4,
		Dst:       mustRoute11449(t, "0.0.0.0/0"),
		Gw:        net.ParseIP("192.0.2.1"),
		LinkIndex: 42, // non-management link from a stale/older install
		Table:     mgmtVRFTableID,
		Type:      unix.RTN_UNICAST,
		Protocol:  config.ManagementVRFMultipathStaticProtocol,
		Realm:     mgmtStaticRouteRealm11449,
		Priority:  250,
	}}
	for pass := 1; pass <= 3; pass++ {
		err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet)
		if !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("apply %d: err = %v, want ENETUNREACH", pass, err)
		}
		if len(fake.replaced) != 0 {
			t.Fatalf("apply %d issued RouteReplace (%+v), want zero unpinned installs", pass, fake.replaced)
		}
		if _, present := backupRouterLink12583(fake); present {
			t.Fatalf("apply %d left backup-router route in table 999: %+v", pass, fake.routes)
		}
	}
	if len(fake.deleted) != 1 {
		t.Fatalf("stale foreign-link backup-router delete count = %d (%+v), want 1", len(fake.deleted), fake.deleted)
	}
}

// When the gateway's subnet is gone, the kernel still lists the old route on
// fxp0. Because no management interface carries the gateway, the reconcile
// refuses installation without sending an unpinned RouteReplace, returns
// ENETUNREACH, and deletes the stale route instead of acknowledging it
// (#5867, #19438).
func TestBackupRouterUnreachableGatewayFailsClosed12583(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{"set system backup-router 192.0.2.1"})
	fake := &fakeMgmtProgrammer{
		links:      map[string]int{"fxp0": 9},
		replaceErr: unix.ENETUNREACH,
		v4: []netlink.Route{{
			Family:    netlink.FAMILY_V4,
			Dst:       mustRoute11449(t, "0.0.0.0/0"),
			Gw:        net.ParseIP("192.0.2.1"),
			LinkIndex: 9,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_STATIC,
			Realm:     mgmtStaticRouteRealm11449,
			Priority:  250,
		}},
	}
	err := (&Daemon{store: store}).applyMgmtVRFRoutesTo(fake, nil, map[string]bool{"fxp0": true})
	if !errors.Is(err, unix.ENETUNREACH) {
		t.Fatalf("apply error = %v, want ENETUNREACH", err)
	}
	if len(fake.replaced) != 0 {
		t.Fatalf("replaces = %+v, want zero unpinned backup-router installs", fake.replaced)
	}
	if len(fake.deleted) != 1 || len(fake.v4) != 0 {
		t.Fatalf("stale backup-router kept: deleted=%v listed=%+v", fake.deleted, fake.v4)
	}
}

// An explicit next-hop interface stays part of the identity at the reconcile
// call site: an xpf-owned route in the same slot (destination, priority,
// gateway) on fxp1 is replaced in place by the configured fxp0 route.
func TestMgmtStaticExplicitInterfacePinReplacesSameSlot12583(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
		"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1 interface fxp0",
	})
	fake := &mgmtStaticRouteFake11449{
		links: map[string]int{"fxp0": 9, "fxp1": 11},
		routes: []netlink.Route{{
			Family:    netlink.FAMILY_V4,
			Dst:       mustRoute11449(t, "198.51.100.0/24"),
			Gw:        net.ParseIP("192.0.2.1"),
			LinkIndex: 11,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_STATIC,
			Realm:     mgmtStaticRouteRealm11449,
			Priority:  5,
		}},
	}
	d := &Daemon{store: store}
	mgmtSet := map[string]bool{"fxp0": true, "fxp1": true}
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(fake.replaced) != 1 || fake.replaced[0].LinkIndex != 9 || len(fake.deleted) != 0 ||
		len(fake.routes) != 1 || fake.routes[0].LinkIndex != 9 {
		t.Fatalf("fxp1 route not replaced in place by the fxp0 pin: replaced=%+v deleted=%+v routes=%+v",
			fake.replaced, fake.deleted, fake.routes)
	}
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	if len(fake.replaced) != 1 {
		t.Fatalf("re-apply churned: RouteReplace count = %d, want 1", len(fake.replaced))
	}
}

// The kernel lists IPv6 connected routes with universe scope, so an IPv6
// backup-router gateway takes the static next-hop inference from the
// configured fxp0 prefix. The listed route then matches the desired one.
func TestBackupRouterIPv6InferredLinkStable12583(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set interfaces fxp0 unit 0 family inet6 address 2001:db8:10::2/64",
		"set system backup-router 2001:db8:10::1",
	})
	fake := &mgmtStaticRouteFake11449{
		links: map[string]int{"fxp0": 7},
		routes: []netlink.Route{{
			Family:    netlink.FAMILY_V6,
			Dst:       mustRoute11449(t, "2001:db8:10::/64"),
			LinkIndex: 7,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_UNIVERSE,
		}},
	}
	d := &Daemon{store: store}
	mgmtSet := map[string]bool{"fxp0": true}
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 1: %v", err)
	}
	if len(fake.replaced) != 1 || fake.replaced[0].LinkIndex != 7 {
		t.Fatalf("apply 1 replaced %+v, want one IPv6 backup-router pinned to fxp0 (7)", fake.replaced)
	}
	seedKernelReadback12583(fake, 7)
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if len(fake.replaced) != 1 || len(fake.deleted) != 0 {
		t.Fatalf("apply 2 churned: replaced=%+v deleted=%+v", fake.replaced, fake.deleted)
	}
}

// #19438: an IPv6 backup-router with no configured prefix on fxp0 (non-inferred)
// refuses installation when no live table-999 connected route carries the
// gateway, ignores connected routes belonging to non-management link indexes,
// and installs cleanly onto fxp0 once fxp0's live SCOPE_UNIVERSE connected
// route appears in table 999.
func TestBackupRouterIPv6NonInferredRefusesUntilMgmtConnected19438(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set system backup-router 2001:db8:10::1",
	})
	fake := &mgmtStaticRouteFake11449{
		links: map[string]int{"fxp0": 7, "ge-0-0-0": 42},
		routes: []netlink.Route{{
			// Even if a non-management link index appeared in connected routes,
			// mgmtLinkIndexInSet must reject it.
			Family:    netlink.FAMILY_V6,
			Dst:       mustRoute11449(t, "2001:db8:10::/64"),
			LinkIndex: 42,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_UNIVERSE,
		}},
	}
	d := &Daemon{store: store}
	mgmtSet := map[string]bool{"fxp0": true}
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); !errors.Is(err, unix.ENETUNREACH) {
		t.Fatalf("apply without fxp0 connected route: err = %v, want ENETUNREACH", err)
	}
	if len(fake.replaced) != 0 {
		t.Fatalf("non-inferred IPv6 backup-router issued RouteReplace without fxp0 connected route: %+v", fake.replaced)
	}

	// Now fxp0 acquires the subnet at runtime (SCOPE_UNIVERSE connected route).
	fake.routes = []netlink.Route{{
		Family:    netlink.FAMILY_V6,
		Dst:       mustRoute11449(t, "2001:db8:10::/64"),
		LinkIndex: 7,
		Table:     mgmtVRFTableID,
		Type:      unix.RTN_UNICAST,
		Protocol:  unix.RTPROT_KERNEL,
		Scope:     netlink.SCOPE_UNIVERSE,
	}}
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("apply with fxp0 connected route: %v", err)
	}
	if len(fake.replaced) != 1 || fake.replaced[0].LinkIndex != 7 {
		t.Fatalf("replaced = %+v, want one IPv6 backup-router pinned to fxp0 (7)", fake.replaced)
	}
	if err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet); err != nil {
		t.Fatalf("steady-state apply: %v", err)
	}
	if len(fake.replaced) != 1 {
		t.Fatalf("steady-state churned: replaces=%d, want 1", len(fake.replaced))
	}
}

// #19438: when the backup-router is refused because fxp0 does not carry the
// gateway subnet yet, latching the error into management-route debt drives the
// retry owner until fxp0 acquires the subnet and installs cleanly.
func TestBackupRouterUnresolvedLatchesMgmtDebtAndRecovers19438(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set system backup-router 192.0.2.1",
	})
	fake := &mgmtStaticRouteFake11449{
		links: map[string]int{"fxp0": 9},
	}
	mgmtSet := map[string]bool{"fxp0": true}
	d := &Daemon{store: store}

	err := d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet)
	if !errors.Is(err, unix.ENETUNREACH) {
		t.Fatalf("initial apply err = %v, want ENETUNREACH", err)
	}
	d.noteMgmtRouteReconcileResult(err)
	if owed, failures, _ := d.RoutingReconcileDebt(); !owed || failures != 1 {
		t.Fatalf("debt after unresolved backup-router = owed:%v failures:%d, want true/1", owed, failures)
	}

	// Once fxp0 acquires 192.0.2.0/24, the next reconcile succeeds and discharges debt.
	fake.routes = append(fake.routes, netlink.Route{
		Family:    netlink.FAMILY_V4,
		Dst:       mustRoute11449(t, "192.0.2.0/24"),
		LinkIndex: 9,
		Table:     mgmtVRFTableID,
		Type:      unix.RTN_UNICAST,
		Protocol:  unix.RTPROT_KERNEL,
		Scope:     netlink.SCOPE_LINK,
	})
	err = d.applyMgmtVRFRoutesTo(fake, nil, mgmtSet)
	if err != nil {
		t.Fatalf("recovery apply err = %v, want nil", err)
	}
	d.noteMgmtRouteReconcileResult(err)
	if owed, _, _ := d.RoutingReconcileDebt(); owed {
		t.Fatal("management-route debt did not clear after backup-router installed on fxp0")
	}
	if link, ok := backupRouterLink12583(fake); !ok || link != 9 {
		t.Fatalf("recovered backup-router link=%d present=%v, want fxp0 (9)", link, ok)
	}
}

// #19438: mgmtStaticConnectedLinkIndex uses order-independent longest-prefix
// match (LPM) and refuses equal-length ambiguity across distinct links and
// /0 routes. mgmtStaticImplicitLinkIndex validates the LPM winner against
// mgmtSet (and config.IsManagementIfName), so a more-specific non-management
// prefix fails closed while a more-specific management prefix wins in either
// route slice order.
func TestMgmtStaticConnectedLinkIndexLPMAndOrderIndependence19438(t *testing.T) {
	mkConn := func(family int, cidr string, linkIdx int, scope netlink.Scope) netlink.Route {
		return netlink.Route{
			Family:    family,
			Dst:       mustRoute11449(t, cidr),
			LinkIndex: linkIdx,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     scope,
		}
	}
	v4GW := net.ParseIP("192.0.2.5")
	v6GW := net.ParseIP("2001:db8:10::5")

	// Overlapping management prefixes: /28 beats /24 (IPv4) and /128 beats /64
	// (IPv6) regardless of route slice order.
	v4Wide := mkConn(netlink.FAMILY_V4, "192.0.2.0/24", 9, netlink.SCOPE_LINK)
	v4Spec := mkConn(netlink.FAMILY_V4, "192.0.2.0/28", 11, netlink.SCOPE_LINK)
	for name, routes := range map[string][]netlink.Route{
		"v4 wide then specific": {v4Wide, v4Spec},
		"v4 specific then wide": {v4Spec, v4Wide},
	} {
		if got, ok := mgmtStaticConnectedLinkIndex(v4GW, routes); !ok || got != 11 {
			t.Fatalf("%s: mgmtStaticConnectedLinkIndex = (%d, %v), want (11, true)", name, got, ok)
		}
	}

	v6Wide := mkConn(netlink.FAMILY_V6, "2001:db8:10::/64", 7, netlink.SCOPE_UNIVERSE)
	v6Spec := mkConn(netlink.FAMILY_V6, "2001:db8:10::5/128", 12, netlink.SCOPE_UNIVERSE)
	for name, routes := range map[string][]netlink.Route{
		"v6 wide then specific": {v6Wide, v6Spec},
		"v6 specific then wide": {v6Spec, v6Wide},
	} {
		if got, ok := mgmtStaticConnectedLinkIndex(v6GW, routes); !ok || got != 12 {
			t.Fatalf("%s: mgmtStaticConnectedLinkIndex = (%d, %v), want (12, true)", name, got, ok)
		}
	}

	// Equal-length ambiguity on distinct links must fail closed in both families.
	if got, ok := mgmtStaticConnectedLinkIndex(v4GW, []netlink.Route{
		mkConn(netlink.FAMILY_V4, "192.0.2.0/24", 9, netlink.SCOPE_LINK),
		mkConn(netlink.FAMILY_V4, "192.0.2.0/24", 11, netlink.SCOPE_LINK),
	}); ok {
		t.Fatalf("v4 equal-length ambiguity resolved to %d, want (0, false)", got)
	}
	if got, ok := mgmtStaticConnectedLinkIndex(v6GW, []netlink.Route{
		mkConn(netlink.FAMILY_V6, "2001:db8:10::/64", 7, netlink.SCOPE_UNIVERSE),
		mkConn(netlink.FAMILY_V6, "2001:db8:10::/64", 12, netlink.SCOPE_UNIVERSE),
	}); ok {
		t.Fatalf("v6 equal-length ambiguity resolved to %d, want (0, false)", got)
	}
	// A /0 default route is never a valid connected prefix.
	if got, ok := mgmtStaticConnectedLinkIndex(v4GW, []netlink.Route{
		mkConn(netlink.FAMILY_V4, "0.0.0.0/0", 9, netlink.SCOPE_LINK),
	}); ok {
		t.Fatalf("v4 /0 route resolved to %d, want (0, false)", got)
	}
	if got, ok := mgmtStaticConnectedLinkIndex(v6GW, []netlink.Route{
		mkConn(netlink.FAMILY_V6, "::/0", 7, netlink.SCOPE_UNIVERSE),
	}); ok {
		t.Fatalf("v6 /0 route resolved to %d, want (0, false)", got)
	}

	// LPM interaction with mgmtLinkIndexInSet in mgmtStaticImplicitLinkIndex:
	// - non-mgmt more-specific (/28 or /128) wins LPM and fails closed in both orders
	// - fxp0 more-specific (/28 or /128) beats non-mgmt less-specific in both orders
	fake := &mgmtStaticRouteFake11449{links: map[string]int{"fxp0": 9, "ge-0-0-0": 42}}
	mgmtSet := map[string]bool{"fxp0": true}
	resolve := mgmtStaticKernelIfNameResolver(&config.Config{})

	nonMgmtSpecV4 := mkConn(netlink.FAMILY_V4, "192.0.2.0/28", 42, netlink.SCOPE_LINK)
	fxpWideV4 := mkConn(netlink.FAMILY_V4, "192.0.2.0/24", 9, netlink.SCOPE_LINK)
	for name, routes := range map[string][]netlink.Route{
		"v4 non-mgmt /28 then fxp0 /24": {nonMgmtSpecV4, fxpWideV4},
		"v4 fxp0 /24 then non-mgmt /28": {fxpWideV4, nonMgmtSpecV4},
	} {
		if got, ok := mgmtStaticImplicitLinkIndex(fake, mgmtSet, v4GW, netlink.FAMILY_V4, routes, "", resolve); ok {
			t.Fatalf("%s: resolved to %d, want refusal (0, false)", name, got)
		}
	}

	fxpSpecV4 := mkConn(netlink.FAMILY_V4, "192.0.2.0/28", 9, netlink.SCOPE_LINK)
	nonMgmtWideV4 := mkConn(netlink.FAMILY_V4, "192.0.2.0/24", 42, netlink.SCOPE_LINK)
	for name, routes := range map[string][]netlink.Route{
		"v4 fxp0 /28 then non-mgmt /24": {fxpSpecV4, nonMgmtWideV4},
		"v4 non-mgmt /24 then fxp0 /28": {nonMgmtWideV4, fxpSpecV4},
	} {
		if got, ok := mgmtStaticImplicitLinkIndex(fake, mgmtSet, v4GW, netlink.FAMILY_V4, routes, "", resolve); !ok || got != 9 {
			t.Fatalf("%s: resolved to (%d, %v), want fxp0 (9, true)", name, got, ok)
		}
	}

	nonMgmtSpecV6 := mkConn(netlink.FAMILY_V6, "2001:db8:10::5/128", 42, netlink.SCOPE_UNIVERSE)
	fxpWideV6 := mkConn(netlink.FAMILY_V6, "2001:db8:10::/64", 9, netlink.SCOPE_UNIVERSE)
	for name, routes := range map[string][]netlink.Route{
		"v6 non-mgmt /128 then fxp0 /64": {nonMgmtSpecV6, fxpWideV6},
		"v6 fxp0 /64 then non-mgmt /128": {fxpWideV6, nonMgmtSpecV6},
	} {
		if got, ok := mgmtStaticImplicitLinkIndex(fake, mgmtSet, v6GW, netlink.FAMILY_V6, routes, "", resolve); ok {
			t.Fatalf("%s: resolved to %d, want refusal (0, false)", name, got)
		}
	}

	fxpSpecV6 := mkConn(netlink.FAMILY_V6, "2001:db8:10::5/128", 9, netlink.SCOPE_UNIVERSE)
	nonMgmtWideV6 := mkConn(netlink.FAMILY_V6, "2001:db8:10::/64", 42, netlink.SCOPE_UNIVERSE)
	for name, routes := range map[string][]netlink.Route{
		"v6 fxp0 /128 then non-mgmt /64": {fxpSpecV6, nonMgmtWideV6},
		"v6 non-mgmt /64 then fxp0 /128": {nonMgmtWideV6, fxpSpecV6},
	} {
		if got, ok := mgmtStaticImplicitLinkIndex(fake, mgmtSet, v6GW, netlink.FAMILY_V6, routes, "", resolve); !ok || got != 9 {
			t.Fatalf("%s: resolved to (%d, %v), want fxp0 (9, true)", name, got, ok)
		}
	}

	// Defense-in-depth: even if a non-management interface name appeared in
	// mgmtSet, mgmtLinkIndexInSet must reject it via config.IsManagementIfName.
	pollutedSet := map[string]bool{"fxp0": true, "ge-0-0-0": true}
	if mgmtLinkIndexInSet(fake, pollutedSet, 42) {
		t.Fatal("mgmtLinkIndexInSet accepted non-management interface ge-0-0-0 (42)")
	}
	if !mgmtLinkIndexInSet(fake, pollutedSet, 9) {
		t.Fatal("mgmtLinkIndexInSet rejected management interface fxp0 (9)")
	}
}

// #19438: mgmtRouteIsConnected rejects non-unicast kernel route types so local,
// broadcast, anycast, multicast, unreachable, and blackhole rows in table 999
// cannot hijack LPM or poison ambiguity.
func TestMgmtRouteIsConnectedRejectsNonUnicastTypes19438(t *testing.T) {
	badTypes := []struct {
		name string
		typ  int
	}{
		{"RTN_LOCAL", unix.RTN_LOCAL},
		{"RTN_BROADCAST", unix.RTN_BROADCAST},
		{"RTN_ANYCAST", unix.RTN_ANYCAST},
		{"RTN_MULTICAST", unix.RTN_MULTICAST},
		{"RTN_UNREACHABLE", unix.RTN_UNREACHABLE},
		{"RTN_BLACKHOLE", unix.RTN_BLACKHOLE},
	}
	for _, bt := range badTypes {
		v4 := netlink.Route{
			Family:    netlink.FAMILY_V4,
			Dst:       mustRoute11449(t, "192.0.2.1/32"),
			LinkIndex: 42,
			Table:     mgmtVRFTableID,
			Type:      bt.typ,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_LINK,
		}
		if mgmtRouteIsConnected(v4, netlink.FAMILY_V4) {
			t.Fatalf("mgmtRouteIsConnected accepted IPv4 %s route", bt.name)
		}
		v6 := netlink.Route{
			Family:    netlink.FAMILY_V6,
			Dst:       mustRoute11449(t, "2001:db8:10::1/128"),
			LinkIndex: 42,
			Table:     mgmtVRFTableID,
			Type:      bt.typ,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_UNIVERSE,
		}
		if mgmtRouteIsConnected(v6, netlink.FAMILY_V6) {
			t.Fatalf("mgmtRouteIsConnected accepted IPv6 %s route", bt.name)
		}
		// Must not hijack a valid fxp0 connected route via longer prefix (/32 or /128).
		fxpV4 := netlink.Route{
			Family:    netlink.FAMILY_V4,
			Dst:       mustRoute11449(t, "192.0.2.0/24"),
			LinkIndex: 9,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_LINK,
		}
		if got, ok := mgmtStaticConnectedLinkIndex(net.ParseIP("192.0.2.1"), []netlink.Route{v4, fxpV4}); !ok || got != 9 {
			t.Fatalf("IPv4 %s hijacked LPM: got (%d, %v), want fxp0 (9, true)", bt.name, got, ok)
		}
		fxpV6 := netlink.Route{
			Family:    netlink.FAMILY_V6,
			Dst:       mustRoute11449(t, "2001:db8:10::/64"),
			LinkIndex: 7,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_UNIVERSE,
		}
		if got, ok := mgmtStaticConnectedLinkIndex(net.ParseIP("2001:db8:10::1"), []netlink.Route{v6, fxpV6}); !ok || got != 7 {
			t.Fatalf("IPv6 %s hijacked LPM: got (%d, %v), want fxp0 (7, true)", bt.name, got, ok)
		}
	}
}

// #19438: direct RED-on-revert unit test for mgmtStaticRouteHasPinnedLinks
// across single-path and multipath shapes.
func TestMgmtStaticRouteHasPinnedLinks19438(t *testing.T) {
	cases := []struct {
		name  string
		route netlink.Route
		want  bool
	}{
		{"single-path LinkIndex 0", netlink.Route{LinkIndex: 0}, false},
		{"single-path negative LinkIndex", netlink.Route{LinkIndex: -1}, false},
		{"single-path positive LinkIndex", netlink.Route{LinkIndex: 9}, true},
		{"multipath nil hop", netlink.Route{MultiPath: []*netlink.NexthopInfo{{LinkIndex: 9}, nil}}, false},
		{"multipath zero leg", netlink.Route{MultiPath: []*netlink.NexthopInfo{{LinkIndex: 9}, {LinkIndex: 0}}}, false},
		{"multipath negative leg", netlink.Route{MultiPath: []*netlink.NexthopInfo{{LinkIndex: -2}, {LinkIndex: 9}}}, false},
		{"multipath all positive legs", netlink.Route{MultiPath: []*netlink.NexthopInfo{{LinkIndex: 9}, {LinkIndex: 11}}}, true},
	}
	for _, tc := range cases {
		if got := mgmtStaticRouteHasPinnedLinks(tc.route); got != tc.want {
			t.Errorf("%s: mgmtStaticRouteHasPinnedLinks = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// #19438: direct RED-on-revert unit test pinning that connected routes with
// LinkIndex <= 0 are rejected by mgmtStaticConnectedLinkIndex and never cause
// mgmtStaticRoutesForFRR / mgmtStaticRouteIsManagementScoped to exclude a
// static route from FRR.
func TestMgmtStaticConnectedLinkIndexRejectsNonPositiveLinkIndex19438(t *testing.T) {
	for _, badIdx := range []int{0, -1} {
		v4Conn := netlink.Route{
			Family:    netlink.FAMILY_V4,
			Dst:       mustRoute11449(t, "192.0.2.0/24"),
			LinkIndex: badIdx,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_LINK,
		}
		if got, ok := mgmtStaticConnectedLinkIndex(net.ParseIP("192.0.2.1"), []netlink.Route{v4Conn}); ok {
			t.Fatalf("v4 LinkIndex=%d resolved to (%d, true), want (0, false)", badIdx, got)
		}
		v6Conn := netlink.Route{
			Family:    netlink.FAMILY_V6,
			Dst:       mustRoute11449(t, "2001:db8:10::/64"),
			LinkIndex: badIdx,
			Table:     mgmtVRFTableID,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			Scope:     netlink.SCOPE_UNIVERSE,
		}
		if got, ok := mgmtStaticConnectedLinkIndex(net.ParseIP("2001:db8:10::1"), []netlink.Route{v6Conn}); ok {
			t.Fatalf("v6 LinkIndex=%d resolved to (%d, true), want (0, false)", badIdx, got)
		}

		store := testStoreWithSetConfig(t, []string{
			"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1",
			"set routing-options rib inet6.0 static route 2001:db8:100::/64 next-hop 2001:db8:10::1",
		})
		current := [2][]netlink.Route{{v4Conn}, {v6Conn}}
		v4FRR, v6FRR := mgmtStaticRoutesForFRR(store.ActiveConfig(), map[string]bool{"fxp0": true}, nil, current)
		if len(v4FRR) != 1 || v4FRR[0].Destination != "198.51.100.0/24" {
			t.Fatalf("LinkIndex=%d falsely excluded v4 static from FRR: %+v", badIdx, v4FRR)
		}
		if len(v6FRR) != 1 || v6FRR[0].Destination != "2001:db8:100::/64" {
			t.Fatalf("LinkIndex=%d falsely excluded v6 static from FRR: %+v", badIdx, v6FRR)
		}
	}
}
