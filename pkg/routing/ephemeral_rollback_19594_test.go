package routing

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type statefulKernelRouteKey struct {
	table    int
	dst      string
	priority int
}

// statefulFakeNetlink models a Linux routing table keyed by (table, dst, priority)
// with programmable per-call fault injection so tests prove exact RIB<->kernel
// agreement after partial failures and compensation (#19594, #19595, #19596).
type statefulFakeNetlink struct {
	mu      sync.Mutex
	routes  map[statefulKernelRouteKey]netlink.Route
	links   map[string]int
	onAdd   func(r *netlink.Route) error
	onDel   func(r *netlink.Route) error
	listErr error
}

func newStatefulFakeNetlink(links map[string]int) *statefulFakeNetlink {
	return &statefulFakeNetlink{
		routes: make(map[statefulKernelRouteKey]netlink.Route),
		links:  links,
	}
}

func (f *statefulFakeNetlink) keyFor(r *netlink.Route) statefulKernelRouteKey {
	dst := ""
	if r.Dst != nil {
		dst = r.Dst.String()
	}
	return statefulKernelRouteKey{table: r.Table, dst: dst, priority: r.Priority}
}

func (f *statefulFakeNetlink) RouteReplace(r *netlink.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onAdd != nil {
		if err := f.onAdd(r); err != nil {
			return err
		}
	}
	cp := *r
	if r.Dst != nil {
		dstCopy := *r.Dst
		dstCopy.IP = append(net.IP(nil), r.Dst.IP...)
		dstCopy.Mask = append(net.IPMask(nil), r.Dst.Mask...)
		cp.Dst = &dstCopy
	}
	if r.Gw != nil {
		cp.Gw = append(net.IP(nil), r.Gw...)
	}
	f.routes[f.keyFor(&cp)] = cp
	return nil
}

func (f *statefulFakeNetlink) RouteDel(r *netlink.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onDel != nil {
		if err := f.onDel(r); err != nil {
			return err
		}
	}
	k := f.keyFor(r)
	if _, ok := f.routes[k]; !ok {
		return unix.ESRCH
	}
	delete(f.routes, k)
	return nil
}

func (f *statefulFakeNetlink) LinkByName(name string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if idx, ok := f.links[name]; ok {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
	}
	return nil, unix.ENODEV
}

func (f *statefulFakeNetlink) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []netlink.Route
	for _, r := range f.routes {
		isV6 := r.Dst != nil && r.Dst.IP.To4() == nil
		if family == netlink.FAMILY_V4 && isV6 {
			continue
		}
		if family == netlink.FAMILY_V6 && !isV6 {
			continue
		}
		if filter != nil {
			if mask&netlink.RT_FILTER_TABLE != 0 && filter.Table != unix.RT_TABLE_UNSPEC && r.Table != filter.Table {
				continue
			}
			if mask&netlink.RT_FILTER_PROTOCOL != 0 && r.Protocol != filter.Protocol {
				continue
			}
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *statefulFakeNetlink) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.routes)
}

func (f *statefulFakeNetlink) get(table int, dst string, priority int) (netlink.Route, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.routes[statefulKernelRouteKey{table: table, dst: dst, priority: priority}]
	return r, ok
}

// TestEphemeralRollbackCompensatesWithdrawSuccessInstallFailure19594 proves
// that when a priority transition withdraws the old kernel route and then fails
// to install the replacement (e.g., LinkByName ENODEV), rollback re-installs
// the previous kernel route so kernel and RIB agree, and a subsequent no-change
// refresh preserves that kernel route.
//
// RED on revert: without compensation, RouteDel removes prio 150000, rollback
// restores only maps, kernel has 0 routes, and identical retry emits 0 ops.
func TestEphemeralRollbackCompensatesWithdrawSuccessInstallFailure19594(t *testing.T) {
	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:  time.Second,
		MaxTTL:  time.Hour,
		Applier: &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("sdn", 150, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	pfx := netip.MustParsePrefix("198.51.100.10/32")
	orig := EphemeralRoute{
		Prefix:     pfx,
		Preference: 150,
		NextHops:   []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}},
	}
	if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{orig}); err != nil {
		t.Fatalf("initial upsert: %v", err)
	}
	if _, ok := fake.get(mainTableID, "198.51.100.10/32", 150000); !ok {
		t.Fatal("initial route missing from fake kernel")
	}

	// Change priority to 120 pointing at a missing interface: Withdraw(150000)
	// succeeds, then LinkByName("eth-gone") fails before Install(120000).
	_, err := rib.UpsertRoutes("sdn", []EphemeralRoute{{
		Prefix:     pfx,
		Preference: 120,
		NextHops:   []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth-gone"}},
	}})
	if !errors.Is(err, ErrEphemeralFIBApply) {
		t.Fatalf("expected ErrEphemeralFIBApply, got %v", err)
	}

	// Compensation must have restored the original pref-150 route in the kernel.
	if fake.count() != 1 {
		t.Fatalf("fake kernel route count = %d, want 1", fake.count())
	}
	r, ok := fake.get(mainTableID, "198.51.100.10/32", 150000)
	if !ok || r.Gw.String() != "10.0.0.1" || r.LinkIndex != 7 {
		t.Fatalf("prior kernel route not compensated back: ok=%v route=%+v", ok, r)
	}
	if debts := rib.PendingRepairs(); len(debts) != 0 {
		t.Fatalf("expected 0 pending repairs after successful compensation, got %+v", debts)
	}

	// Identical no-change refresh succeeds and keeps kernel & RIB aligned.
	if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{orig}); err != nil {
		t.Fatalf("no-change refresh failed: %v", err)
	}
	if _, ok := fake.get(mainTableID, "198.51.100.10/32", 150000); !ok {
		t.Fatal("kernel route missing after no-change refresh")
	}
}

// TestEphemeralRollbackCompensatesPartialMultiKeyBatch19594 proves that an
// earlier successful install or update in a multi-key batch is compensated back
// to its pre-transaction kernel state when a later key in the batch fails.
func TestEphemeralRollbackCompensatesPartialMultiKeyBatch19594(t *testing.T) {
	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:  time.Second,
		MaxTTL:  time.Hour,
		Applier: &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("sdn", 150, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}

	kExisting := netip.MustParsePrefix("198.51.100.1/32")
	kNewOK := netip.MustParsePrefix("198.51.100.2/32")
	kNewBad := netip.MustParsePrefix("198.51.100.3/32")

	if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{{
		Prefix:   kExisting,
		NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("seed existing route: %v", err)
	}

	// Batch updates kExisting (succeeds), installs kNewOK (succeeds), then fails
	// on kNewBad (missing interface).
	_, err := rib.UpsertRoutes("sdn", []EphemeralRoute{
		{Prefix: kExisting, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.9"), Interface: "eth0"}}},
		{Prefix: kNewOK, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}}},
		{Prefix: kNewBad, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.3"), Interface: "eth-gone"}}},
	})
	if !errors.Is(err, ErrEphemeralFIBApply) {
		t.Fatalf("expected ErrEphemeralFIBApply, got %v", err)
	}

	// Kernel must contain ONLY kExisting with its original next-hop 10.0.0.1;
	// kNewOK must have been withdrawn and never left untracked.
	if fake.count() != 1 {
		t.Fatalf("fake kernel count = %d, want 1 (orphan leaked)", fake.count())
	}
	r, ok := fake.get(mainTableID, "198.51.100.1/32", 150000)
	if !ok || r.Gw.String() != "10.0.0.1" {
		t.Fatalf("kExisting not restored to original next-hop: ok=%v route=%+v", ok, r)
	}
	if _, leaked := fake.get(mainTableID, "198.51.100.2/32", 150000); leaked {
		t.Fatal("kNewOK survived failed batch as an untracked kernel route")
	}
}

// TestEphemeralRollbackFailedCompensationRetainsRepairDebt19594 proves that
// when rollback compensation itself fails (both the priority-transition
// restore case and the orphan-install withdraw case), repair debt is retained,
// ActiveRoutes does not lie about kernel state, identical no-change retries
// fail while the fault persists, and recovery repairs & converges once healthy.
func TestEphemeralRollbackFailedCompensationRetainsRepairDebt19594(t *testing.T) {
	t.Run("missing-prior-winner", func(t *testing.T) {
		fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
		rib := NewEphemeralRIB(EphemeralRIBOptions{
			MinTTL:  time.Second,
			MaxTTL:  time.Hour,
			Applier: &netlinkEphemeralApplier{handle: fake},
		})
		defer rib.Close()

		if _, err := rib.RegisterSource("sdn", 150, 30*time.Second); err != nil {
			t.Fatalf("RegisterSource: %v", err)
		}
		pfx := netip.MustParsePrefix("198.51.100.10/32")
		orig := EphemeralRoute{
			Prefix:     pfx,
			Preference: 150,
			NextHops:   []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}},
		}
		if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{orig}); err != nil {
			t.Fatalf("initial upsert: %v", err)
		}

		// Fail ALL RouteReplace calls so Withdraw(150000) succeeds, Install(120000)
		// fails, AND compensating Install(150000) ALSO fails.
		fake.mu.Lock()
		fake.onAdd = func(*netlink.Route) error { return unix.ENOBUFS }
		fake.mu.Unlock()

		_, err := rib.UpsertRoutes("sdn", []EphemeralRoute{{
			Prefix:     pfx,
			Preference: 120,
			NextHops:   []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}},
		}})
		if !errors.Is(err, ErrEphemeralFIBApply) {
			t.Fatalf("expected ErrEphemeralFIBApply, got %v", err)
		}
		if fake.count() != 0 {
			t.Fatalf("fake kernel count = %d, want 0 after failed compensation", fake.count())
		}
		if active := rib.ActiveRoutes("main"); len(active) != 0 {
			t.Fatalf("ActiveRoutes falsely claimed missing route active: %+v", active)
		}
		debts := rib.PendingRepairs()
		if len(debts) != 1 || debts[0].Prefix != pfx || debts[0].PendingOp != EphemeralOpInstall {
			t.Fatalf("PendingRepairs = %+v, want 1 install debt for %s", debts, pfx)
		}

		// Identical no-change refresh while outage persists MUST fail (never 200 OK).
		if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{orig}); !errors.Is(err, ErrEphemeralFIBApply) {
			t.Fatalf("no-change retry during persistent outage = %v, want ErrEphemeralFIBApply", err)
		}

		// Clear fault: identical no-change refresh repairs the kernel and clears debt.
		fake.mu.Lock()
		fake.onAdd = nil
		fake.mu.Unlock()

		sum, err := rib.UpsertRoutes("sdn", []EphemeralRoute{orig})
		if err != nil {
			t.Fatalf("no-change retry after recovery failed: %v", err)
		}
		if sum.Installed != 1 {
			t.Fatalf("summary.Installed = %d, want 1 (repaired route)", sum.Installed)
		}
		if _, ok := fake.get(mainTableID, "198.51.100.10/32", 150000); !ok {
			t.Fatal("kernel route not repaired on recovery")
		}
		if len(rib.ActiveRoutes("main")) != 1 {
			t.Fatalf("ActiveRoutes after recovery = %+v, want 1", rib.ActiveRoutes("main"))
		}
		if debts := rib.PendingRepairs(); len(debts) != 0 {
			t.Fatalf("PendingRepairs after recovery = %+v, want empty", debts)
		}
	})

	t.Run("orphan-partial-install", func(t *testing.T) {
		fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
		rib := NewEphemeralRIB(EphemeralRIBOptions{
			MinTTL:  time.Second,
			MaxTTL:  time.Hour,
			Applier: &netlinkEphemeralApplier{handle: fake},
		})
		defer rib.Close()

		if _, err := rib.RegisterSource("sdn", 150, 30*time.Second); err != nil {
			t.Fatalf("RegisterSource: %v", err)
		}
		k0 := netip.MustParsePrefix("198.51.100.20/32")
		k1 := netip.MustParsePrefix("198.51.100.21/32")

		// Allow k0 install, fail k1 via missing iface, AND fail compensating RouteDel.
		fake.mu.Lock()
		fake.onDel = func(*netlink.Route) error { return unix.ENOBUFS }
		fake.mu.Unlock()

		_, err := rib.UpsertRoutes("sdn", []EphemeralRoute{
			{Prefix: k0, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}}},
			{Prefix: k1, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth-gone"}}},
		})
		if !errors.Is(err, ErrEphemeralFIBApply) {
			t.Fatalf("expected ErrEphemeralFIBApply, got %v", err)
		}
		if fake.count() != 1 {
			t.Fatalf("fake kernel count = %d, want 1 orphan pending withdraw", fake.count())
		}
		debts := rib.PendingRepairs()
		if len(debts) != 1 || debts[0].Prefix != k0 || debts[0].PendingOp != EphemeralOpWithdraw {
			t.Fatalf("PendingRepairs = %+v, want 1 withdraw debt for %s", debts, k0)
		}

		// Empty SyncRoutes from same source while RouteDel still fails must fail closed.
		if _, err := rib.SyncRoutes("sdn", nil); !errors.Is(err, ErrEphemeralFIBApply) {
			t.Fatalf("SyncRoutes(nil) during orphan withdraw outage = %v, want ErrEphemeralFIBApply", err)
		}

		// Once RouteDel recovers, same source's follow-up withdraws the orphan cleanly.
		fake.mu.Lock()
		fake.onDel = nil
		fake.mu.Unlock()

		sum, err := rib.SyncRoutes("sdn", nil)
		if err != nil {
			t.Fatalf("SyncRoutes(nil) after recovery failed: %v", err)
		}
		if sum.Withdrawn != 1 {
			t.Fatalf("summary.Withdrawn = %d, want 1", sum.Withdrawn)
		}
		if fake.count() != 0 {
			t.Fatalf("orphan route still present after recovery: count=%d", fake.count())
		}
		if debts := rib.PendingRepairs(); len(debts) != 0 {
			t.Fatalf("PendingRepairs after recovery = %+v, want empty", debts)
		}
	})
}

// TestEphemeralMultiSourceDirtyOwnershipAndLeaseRenewalIsolation19594 proves:
//  1. A failed cross-source override attributes repair debt to the restored
//     owner (srcA), never hijacking ownership onto the failing caller (srcB).
//  2. Pure lease renewals (RegisterSource with unchanged preference) and
//     unrelated DeleteRoute calls are not poisoned by an unrelated dirty key.
func TestEphemeralMultiSourceDirtyOwnershipAndLeaseRenewalIsolation19594(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Minute,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("srcA", 150, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource srcA: %v", err)
	}
	if _, err := rib.RegisterSource("srcB", 120, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource srcB: %v", err)
	}

	k1 := netip.MustParsePrefix("198.51.100.10/32")
	k2 := netip.MustParsePrefix("198.51.100.20/32")
	if _, err := rib.UpsertRoutes("srcA", []EphemeralRoute{
		{Prefix: k1, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}}},
		{Prefix: k2, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}}},
	}); err != nil {
		t.Fatalf("seed srcA: %v", err)
	}

	// Fail all RouteReplace calls so srcB overriding k1 withdraws srcA(150000),
	// fails Install(srcB 120000), AND fails compensating Install(srcA 150000).
	fake.mu.Lock()
	fake.onAdd = func(*netlink.Route) error { return unix.ENOBUFS }
	fake.mu.Unlock()

	if _, err := rib.UpsertRoutes("srcB", []EphemeralRoute{
		{Prefix: k1, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}}},
	}); !errors.Is(err, ErrEphemeralFIBApply) {
		t.Fatalf("srcB override = %v, want ErrEphemeralFIBApply", err)
	}

	// Repair debt owner must be the restored winner srcA, NOT srcB.
	debts := rib.PendingRepairs()
	if len(debts) != 1 || debts[0].Prefix != k1 || debts[0].Source != "srcA" {
		t.Fatalf("PendingRepairs = %+v, want owner srcA for %s", debts, k1)
	}

	// srcB is NOT poisoned by srcA's dirty k1: srcB's SyncRoutes(nil) succeeds.
	if _, err := rib.SyncRoutes("srcB", nil); err != nil {
		t.Fatalf("srcB SyncRoutes(nil) poisoned by srcA dirty key: %v", err)
	}

	// srcA pure lease renewal (same preference) MUST succeed despite dirty k1!
	now = now.Add(10 * time.Second)
	renewed, err := rib.RegisterSource("srcA", 150, 45*time.Second)
	if err != nil {
		t.Fatalf("srcA pure lease renewal poisoned by dirty k1: %v", err)
	}
	if !renewed.ExpiresAt.Equal(now.Add(45 * time.Second)) {
		t.Fatalf("renewed ExpiresAt = %v, want %v", renewed.ExpiresAt, now.Add(45*time.Second))
	}

	// srcA deleting unrelated healthy k2 MUST succeed despite dirty k1!
	if err := rib.DeleteRoute("srcA", "main", k2); err != nil {
		t.Fatalf("srcA DeleteRoute(k2) poisoned by unrelated dirty k1: %v", err)
	}
	if _, ok := fake.get(mainTableID, "198.51.100.20/32", 150000); ok {
		t.Fatal("k2 still present in fake kernel after DeleteRoute")
	}
}

// TestEphemeralCapacityBoundsOrphansAndOnChangeReleasesApplyMu19594 proves:
//  1. Orphaned programmed keys count against maxRoutes so failed withdrawals
//     cannot grow dirty/programmed unboundedly past maxRoutes.
//  2. onChange receives exact net kernel deltas on failure (no phantom ops
//     when compensation restored kernel state; exact Withdraw when kernel
//     changed) and runs AFTER applyMu is released (re-entrant safe).
func TestEphemeralCapacityBoundsOrphansAndOnChangeReleasesApplyMu19594(t *testing.T) {
	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	var (
		changeMu  sync.Mutex
		changeOps []EphemeralFIBOp
		reentered bool
	)
	var rib *EphemeralRIB
	rib = NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		MaxRoutes:     1,
		SweepInterval: time.Minute,
		Applier:       &netlinkEphemeralApplier{handle: fake},
		OnChange: func(source string, ops []EphemeralFIBOp) {
			// Re-entering a mutating method requiring applyMu proves applyMu
			// was released BEFORE onChange ran (would deadlock otherwise).
			if source == "sdn" {
				_, _ = rib.RegisterSource("sdn", 150, 30*time.Second)
				changeMu.Lock()
				reentered = true
				changeMu.Unlock()
			}
			changeMu.Lock()
			changeOps = append(changeOps, ops...)
			changeMu.Unlock()
		},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("sdn", 150, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}

	// Install k1 (uses 1/1 capacity).
	k1 := netip.MustParsePrefix("198.51.100.1/32")
	k2 := netip.MustParsePrefix("198.51.100.2/32")
	if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{
		{Prefix: k1, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}}},
	}); err != nil {
		t.Fatalf("UpsertRoutes k1: %v", err)
	}
	changeMu.Lock()
	if !reentered {
		changeMu.Unlock()
		t.Fatal("onChange did not re-enter applyMu-protected method")
	}
	changeOps = nil
	changeMu.Unlock()

	// Priority change where Withdraw succeeds, Install fails, and compensation
	// SUCCEEDS -> net kernel change is empty, so onChange must NOT fire.
	if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{
		{Prefix: k1, Preference: 120, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth-gone"}}},
	}); !errors.Is(err, ErrEphemeralFIBApply) {
		t.Fatalf("expected ErrEphemeralFIBApply, got %v", err)
	}
	changeMu.Lock()
	if len(changeOps) != 0 {
		changeMu.Unlock()
		t.Fatalf("onChange fired despite full compensation restoring kernel state: %+v", changeOps)
	}
	changeMu.Unlock()

	// Now fail RouteDel on expiry so k1 becomes an orphaned programmed route.
	fake.mu.Lock()
	fake.onDel = func(*netlink.Route) error { return unix.ENOBUFS }
	fake.mu.Unlock()
	rib.ExpireNow(time.Now().Add(time.Hour))

	// Re-register sdn and try to install a DIFFERENT route k2: must fail with
	// ErrEphemeralCapacityExceeded because the orphaned programmed k1 still
	// occupies the 1-route cap!
	if _, err := rib.RegisterSource("sdn", 150, 30*time.Second); err != nil {
		t.Fatalf("re-register sdn: %v", err)
	}
	if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{
		{Prefix: k2, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}}},
	}); !errors.Is(err, ErrEphemeralCapacityExceeded) {
		t.Fatalf("expected ErrEphemeralCapacityExceeded with orphan occupying cap, got %v", err)
	}
}
