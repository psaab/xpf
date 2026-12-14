package routing

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestManagerCloseWithdrawsEphemeralRoutesBeforeClosingHandle19596 proves that
// Manager.Close() drains ephemeral routes while its netlink handle is still
// live, rejects subsequent mutations, and releases the handle afterward.
func TestManagerCloseWithdrawsEphemeralRoutesBeforeClosingHandle19596(t *testing.T) {
	var handleClosed atomic.Bool
	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	fake.onDel = func(*netlink.Route) error {
		if handleClosed.Load() {
			return errors.New("use-after-close: RouteDel called after handle closed")
		}
		return nil
	}

	rm := NewManagerWithEphemeralNetlinkForTest(fake, func() {
		handleClosed.Store(true)
	})
	rib := rm.EphemeralRIB()
	if _, err := rib.RegisterSource("anycast", 120, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	if _, err := rib.UpsertRoutes("anycast", []EphemeralRoute{{
		Prefix:   netip.MustParsePrefix("198.51.100.10/32"),
		NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}
	if fake.count() != 1 {
		t.Fatalf("pre-Close kernel count = %d, want 1", fake.count())
	}

	// BeginEphemeralShutdown immediately blocks new API mutations.
	rm.BeginEphemeralShutdown()
	if _, err := rib.UpsertRoutes("anycast", []EphemeralRoute{{
		Prefix:  netip.MustParsePrefix("198.51.100.11/32"),
		Discard: true,
	}}); !errors.Is(err, ErrEphemeralClosed) {
		t.Fatalf("mutation after BeginEphemeralShutdown = %v, want ErrEphemeralClosed", err)
	}

	if err := rm.Close(); err != nil {
		t.Fatalf("Manager.Close: %v", err)
	}
	if !handleClosed.Load() {
		t.Fatal("Manager.Close did not release netlink handle")
	}
	if fake.count() != 0 {
		t.Fatalf("leased kernel route survived Manager.Close: count=%d", fake.count())
	}
}

// TestEphemeralReconcileResidualRoutesPreservesForeignAndRetriesFailures19596
// proves startup residual sweep removes orphaned IPv4/IPv6 RTProtoEphemeral
// routes across main and VRF tables, never deletes foreign routes or reserved
// tables, and queues transiently failed residual deletes for reaper retry.
func TestEphemeralReconcileResidualRoutesPreservesForeignAndRetriesFailures19596(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	seedRoute := func(table int, cidr string, proto int, prio int) {
		_, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("parse %q: %v", cidr, err)
		}
		if err := fake.RouteReplace(&netlink.Route{
			Table:    table,
			Dst:      dst,
			Protocol: netlink.RouteProtocol(proto),
			Priority: prio,
			Gw:       net.ParseIP("10.0.0.1"),
		}); err != nil {
			t.Fatalf("seedRoute %s: %v", cidr, err)
		}
	}

	// Seed orphaned protocol-0x59 routes in main (v4+v6) and VRF table 100.
	seedRoute(mainTableID, "198.51.100.10/32", RTProtoEphemeral, 120000)
	seedRoute(100, "198.51.100.20/32", RTProtoEphemeral, 150000)
	seedRoute(mainTableID, "2001:db8:1::/48", RTProtoEphemeral, 140000)

	// Seed foreign routes + a reserved table 999 entry that MUST be preserved.
	seedRoute(mainTableID, "192.0.2.0/24", unix.RTPROT_STATIC, 10)
	seedRoute(mainTableID, "203.0.113.0/24", unix.RTPROT_BGP, 20)
	seedRoute(999, "10.99.0.0/24", RTProtoEphemeral, 150000)

	// Fail deleting the VRF residual transiently on the first attempt.
	fake.mu.Lock()
	fake.onDel = func(r *netlink.Route) error {
		if r.Table == 100 {
			return unix.ENOBUFS
		}
		return nil
	}
	fake.mu.Unlock()

	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Second,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	removed, err := rib.ReconcileResidualRoutes()
	if err == nil {
		t.Fatal("expected error when table-100 residual delete failed transiently")
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2 (main v4 + main v6)", removed)
	}
	// Main residuals gone.
	if _, ok := fake.get(mainTableID, "198.51.100.10/32", 120000); ok {
		t.Fatal("main v4 residual was not deleted")
	}
	if _, ok := fake.get(mainTableID, "2001:db8:1::/48", 140000); ok {
		t.Fatal("main v6 residual was not deleted")
	}
	// Foreign routes and reserved table 999 MUST survive untouched.
	if _, ok := fake.get(mainTableID, "192.0.2.0/24", 10); !ok {
		t.Fatal("foreign static route was wrongly deleted")
	}
	if _, ok := fake.get(mainTableID, "203.0.113.0/24", 20); !ok {
		t.Fatal("foreign BGP route was wrongly deleted")
	}
	if _, ok := fake.get(999, "10.99.0.0/24", 150000); !ok {
		t.Fatal("reserved table 999 route was wrongly deleted")
	}
	// Failed table-100 residual must be tracked in PendingRepairs and retried.
	debts := rib.PendingRepairs()
	if len(debts) != 1 || debts[0].TableID != 100 || debts[0].PendingOp != EphemeralOpWithdraw {
		t.Fatalf("PendingRepairs = %+v, want 1 table-100 withdraw debt", debts)
	}

	fake.mu.Lock()
	fake.onDel = nil
	fake.mu.Unlock()

	now = now.Add(time.Second)
	rib.ExpireNow(now)
	if _, ok := fake.get(100, "198.51.100.20/32", 150000); ok {
		t.Fatal("failed startup residual was not deleted on retry sweep")
	}
	if debts := rib.PendingRepairs(); len(debts) != 0 {
		t.Fatalf("PendingRepairs after retry = %+v, want empty", debts)
	}
	// Foreign routes still intact.
	if fake.count() != 3 {
		t.Fatalf("remaining kernel routes = %d, want 3 (static + BGP + table 999)", fake.count())
	}
}

// TestEphemeralBeginShutdownFencesExpireNowAndConcurrentCloseBarrier19596
// proves:
//  1. BeginShutdown() immediately fences ExpireNow() so no fallback
//     RouteReplace or onChange executes once shutdown begins.
//  2. Concurrent CloseWithError() calls wait on a shared completion barrier so
//     the second caller never returns before withdrawals complete.
func TestEphemeralBeginShutdownFencesExpireNowAndConcurrentCloseBarrier19596(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	var fallbackInstalled atomic.Bool
	var onChangeFired atomic.Bool

	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Minute,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
		OnChange: func(source string, _ []EphemeralFIBOp) {
			if source != "shutdown" {
				onChangeFired.Store(true)
			}
		},
	})

	pfx := netip.MustParsePrefix("198.51.100.70/32")
	if _, err := rib.RegisterSource("sdn", 150, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource sdn: %v", err)
	}
	if _, err := rib.RegisterSource("anycast", 120, 10*time.Second); err != nil {
		t.Fatalf("RegisterSource anycast: %v", err)
	}
	if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{{
		Prefix:   pfx,
		NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes sdn: %v", err)
	}
	if _, err := rib.UpsertRoutes("anycast", []EphemeralRoute{{
		Prefix:   pfx,
		NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes anycast: %v", err)
	}
	onChangeFired.Store(false)

	fake.mu.Lock()
	fake.onAdd = func(*netlink.Route) error {
		fallbackInstalled.Store(true)
		return nil
	}
	fake.mu.Unlock()

	// Latch BeginShutdown and advance past anycast TTL: ExpireNow MUST be a no-op.
	rib.BeginShutdown()
	now = now.Add(15 * time.Second)
	if expired := rib.ExpireNow(now); len(expired) != 0 {
		t.Fatalf("ExpireNow after BeginShutdown = %v, want nil", expired)
	}
	if fallbackInstalled.Load() || onChangeFired.Load() {
		t.Fatalf("ExpireNow ran fallback/onChange after BeginShutdown: fallback=%v onChange=%v",
			fallbackInstalled.Load(), onChangeFired.Load())
	}

	// Concurrent CloseWithError() barrier: block the first RouteDel until we
	// verify the second caller is parked waiting on closeDone.
	delEntered := make(chan struct{})
	releaseDel := make(chan struct{})
	fake.mu.Lock()
	fake.onDel = func(*netlink.Route) error {
		close(delEntered)
		<-releaseDel
		return nil
	}
	fake.mu.Unlock()

	errCh1 := make(chan error, 1)
	go func() { errCh1 <- rib.CloseWithError() }()
	<-delEntered

	errCh2 := make(chan error, 1)
	go func() { errCh2 <- rib.CloseWithError() }()

	select {
	case <-errCh2:
		t.Fatal("concurrent CloseWithError returned before withdrawals finished")
	case <-time.After(30 * time.Millisecond):
	}

	close(releaseDel)
	if err := <-errCh1; err != nil {
		t.Fatalf("CloseWithError #1: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("CloseWithError #2: %v", err)
	}
	if fake.count() != 0 {
		t.Fatalf("route survived CloseWithError: count=%d", fake.count())
	}
}

// TestEphemeralReconcileResidualMultiPriorityAndOutOfBand19596 proves that
// ReconcileResidualRoutes preserves exact (table, prefix, priority) tuples in
// residualDirty when multiple priorities exist for one prefix or when a
// residual carries an out-of-band priority outside [1000, 255999], retrying
// every one accurately on subsequent sweeps and on CloseWithError().
func TestEphemeralReconcileResidualMultiPriorityAndOutOfBand19596(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	seed := func(table int, cidr string, prio int) {
		_, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("parse %q: %v", cidr, err)
		}
		_ = fake.RouteReplace(&netlink.Route{
			Table:    table,
			Dst:      dst,
			Protocol: netlink.RouteProtocol(RTProtoEphemeral),
			Priority: prio,
			Gw:       net.ParseIP("10.0.0.1"),
		})
	}

	// Same prefix at TWO priorities + one out-of-band priority (500).
	seed(mainTableID, "198.51.100.80/32", 120000)
	seed(mainTableID, "198.51.100.80/32", 150000)
	seed(mainTableID, "198.51.100.81/32", 500)

	fake.mu.Lock()
	fake.onDel = func(*netlink.Route) error { return unix.ENOBUFS }
	fake.mu.Unlock()

	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Second,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if removed, err := rib.ReconcileResidualRoutes(); err == nil || removed != 0 {
		t.Fatalf("ReconcileResidualRoutes = (%d, %v), want (0, non-nil)", removed, err)
	}

	debts := rib.PendingRepairs()
	if len(debts) != 3 {
		t.Fatalf("PendingRepairs = %+v, want 3 distinct residual debts", debts)
	}
	wantPrios := map[int]bool{500: true, 120000: true, 150000: true}
	for _, d := range debts {
		if !wantPrios[d.Priority] {
			t.Errorf("unexpected residual debt priority: %+v", d)
		}
		delete(wantPrios, d.Priority)
	}
	if len(wantPrios) != 0 {
		t.Fatalf("missing residual priorities in PendingRepairs: %v", wantPrios)
	}

	// Clear fault and advance past backoff: all three exact priorities deleted!
	fake.mu.Lock()
	fake.onDel = nil
	fake.mu.Unlock()

	now = now.Add(time.Second)
	rib.ExpireNow(now)
	if fake.count() != 0 {
		t.Fatalf("failed multi-priority/out-of-band residuals survived retry: count=%d", fake.count())
	}
	if debts := rib.PendingRepairs(); len(debts) != 0 {
		t.Fatalf("PendingRepairs after retry = %+v, want empty", debts)
	}

	// Also verify CloseWithError drains lingering residualDirty entries directly.
	seed(mainTableID, "198.51.100.82/32", 300000)
	fake.mu.Lock()
	fake.onDel = func(*netlink.Route) error { return unix.ENOBUFS }
	fake.mu.Unlock()
	_, _ = rib.ReconcileResidualRoutes()

	fake.mu.Lock()
	fake.onDel = nil
	fake.mu.Unlock()
	if err := rib.CloseWithError(); err != nil {
		t.Fatalf("CloseWithError: %v", err)
	}
	if fake.count() != 0 {
		t.Fatalf("out-of-band residual survived CloseWithError: count=%d", fake.count())
	}
}
