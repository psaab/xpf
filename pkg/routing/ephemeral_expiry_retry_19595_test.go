package routing

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestEphemeralExpiryRetainsAndRetriesFailedWithdrawal19595 proves that when a
// transient netlink error fails an expiry-time withdrawal, the reaper retains
// repair debt after the expired source is removed, honors bounded backoff,
// suppresses false onChange notifications, and withdraws the stale kernel route
// on a subsequent sweep once the fault clears.
//
// RED on revert: discarding applyFIBOps errors in ExpireNow forgets the key
// once the source is removed from r.sources, leaving the stale kernel route
// behind forever.
func TestEphemeralExpiryRetainsAndRetriesFailedWithdrawal19595(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	var changeMu sync.Mutex
	var changeEvents []EphemeralFIBOp

	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: 2 * time.Second,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
		OnChange: func(_ string, ops []EphemeralFIBOp) {
			changeMu.Lock()
			changeEvents = append(changeEvents, ops...)
			changeMu.Unlock()
		},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("anycast", 120, 10*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	pfx := netip.MustParsePrefix("198.51.100.10/32")
	if _, err := rib.UpsertRoutes("anycast", []EphemeralRoute{{
		Prefix:   pfx,
		NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}
	changeMu.Lock()
	changeEvents = nil
	changeMu.Unlock()

	// Inject transient RouteDel failure during the only expiry sweep that sees anycast.
	fake.mu.Lock()
	fake.onDel = func(*netlink.Route) error { return unix.ENOBUFS }
	fake.mu.Unlock()

	now = now.Add(11 * time.Second)
	expired := rib.ExpireNow(now)
	if len(expired) != 1 || expired[0] != "anycast" {
		t.Fatalf("ExpireNow = %v, want [anycast]", expired)
	}
	if len(rib.Sources()) != 0 {
		t.Fatalf("expected 0 sources after expiry, got %+v", rib.Sources())
	}
	if fake.count() != 1 {
		t.Fatalf("fake kernel route should still exist while RouteDel fails, count=%d", fake.count())
	}
	changeMu.Lock()
	gotChanges := len(changeEvents)
	changeMu.Unlock()
	if gotChanges != 0 {
		t.Fatalf("onChange falsely fired on failed withdrawal: %d ops", gotChanges)
	}

	debts := rib.PendingRepairs()
	if len(debts) != 1 || debts[0].Prefix != pfx || debts[0].PendingOp != EphemeralOpWithdraw || debts[0].Attempts != 1 {
		t.Fatalf("PendingRepairs = %+v, want 1 withdraw debt with attempts=1", debts)
	}

	// Clear fault, but sweep BEFORE the 2s backoff deadline: must not hot-loop.
	fake.mu.Lock()
	fake.onDel = nil
	fake.mu.Unlock()

	now = now.Add(time.Second)
	rib.ExpireNow(now)
	if fake.count() != 1 {
		t.Fatalf("retry fired before backoff elapsed; kernel count=%d", fake.count())
	}

	// Advance past backoff deadline: retry withdraws stale kernel route despite
	// zero registered sources!
	now = now.Add(time.Second)
	rib.ExpireNow(now)
	if fake.count() != 0 {
		t.Fatalf("stale kernel route was not withdrawn on retry sweep; count=%d", fake.count())
	}
	if debts := rib.PendingRepairs(); len(debts) != 0 {
		t.Fatalf("PendingRepairs after convergence = %+v, want empty", debts)
	}
	changeMu.Lock()
	gotOps := append([]EphemeralFIBOp(nil), changeEvents...)
	changeMu.Unlock()
	if len(gotOps) != 1 || gotOps[0].Kind != EphemeralOpWithdraw || gotOps[0].Route.Prefix != pfx {
		t.Fatalf("onChange after retry = %+v, want 1 withdraw for %s", gotOps, pfx)
	}
}

// TestEphemeralExpiryRetainsAndRetriesFailedFallbackInstall19595 proves that
// when an expiry withdrawal succeeds but installing the backup source fails,
// the backup is NOT falsely reported active, onChange receives only the
// confirmed withdrawal, and a later sweep installs and activates the backup.
func TestEphemeralExpiryRetainsAndRetriesFailedFallbackInstall19595(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	var changeMu sync.Mutex
	var changeEvents []EphemeralFIBOp

	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Second,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
		OnChange: func(_ string, ops []EphemeralFIBOp) {
			changeMu.Lock()
			changeEvents = append(changeEvents, ops...)
			changeMu.Unlock()
		},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("sdn", 150, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource sdn: %v", err)
	}
	if _, err := rib.RegisterSource("anycast", 120, 10*time.Second); err != nil {
		t.Fatalf("RegisterSource anycast: %v", err)
	}

	pfx := netip.MustParsePrefix("198.51.100.20/32")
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
	changeMu.Lock()
	changeEvents = nil
	changeMu.Unlock()

	// Allow RouteDel(anycast) to succeed, but fail RouteReplace(sdn fallback).
	fake.mu.Lock()
	fake.onAdd = func(*netlink.Route) error { return unix.ENOBUFS }
	fake.mu.Unlock()

	now = now.Add(11 * time.Second)
	expired := rib.ExpireNow(now)
	if len(expired) != 1 || expired[0] != "anycast" {
		t.Fatalf("ExpireNow = %v, want [anycast]", expired)
	}
	if fake.count() != 0 {
		t.Fatalf("fake kernel count = %d, want 0 (anycast withdrawn, sdn install failed)", fake.count())
	}
	if active := rib.ActiveRoutes("main"); len(active) != 0 {
		t.Fatalf("ActiveRoutes falsely reported uninstalled fallback active: %+v", active)
	}
	allRoutes := rib.Routes("main")
	if len(allRoutes) != 1 || allRoutes[0].Source != "sdn" || allRoutes[0].Active {
		t.Fatalf("Routes = %+v, want sdn with Active=false", allRoutes)
	}
	debts := rib.PendingRepairs()
	if len(debts) != 1 || debts[0].Prefix != pfx || debts[0].PendingOp != EphemeralOpInstall || debts[0].Source != "sdn" {
		t.Fatalf("PendingRepairs = %+v, want 1 install debt for sdn", debts)
	}
	changeMu.Lock()
	afterFailOps := append([]EphemeralFIBOp(nil), changeEvents...)
	changeEvents = nil
	changeMu.Unlock()
	if len(afterFailOps) != 1 || afterFailOps[0].Kind != EphemeralOpWithdraw || afterFailOps[0].Route.Source != "anycast" {
		t.Fatalf("onChange after partial expiry = %+v, want sole confirmed withdraw(anycast)", afterFailOps)
	}

	// Clear fault and advance past backoff: fallback sdn installs and becomes active.
	fake.mu.Lock()
	fake.onAdd = nil
	fake.mu.Unlock()

	now = now.Add(time.Second)
	rib.ExpireNow(now)

	r, ok := fake.get(mainTableID, "198.51.100.20/32", 150000)
	if !ok || r.Gw.String() != "10.0.0.1" {
		t.Fatalf("fallback sdn not installed in kernel on retry: ok=%v route=%+v", ok, r)
	}
	active := rib.ActiveRoutes("main")
	if len(active) != 1 || active[0].Source != "sdn" || !active[0].Active {
		t.Fatalf("ActiveRoutes after fallback recovery = %+v, want active sdn", active)
	}
	if debts := rib.PendingRepairs(); len(debts) != 0 {
		t.Fatalf("PendingRepairs after fallback recovery = %+v, want empty", debts)
	}
	changeMu.Lock()
	afterRetryOps := append([]EphemeralFIBOp(nil), changeEvents...)
	changeMu.Unlock()
	if len(afterRetryOps) != 1 || afterRetryOps[0].Kind != EphemeralOpInstall || afterRetryOps[0].Route.Source != "sdn" {
		t.Fatalf("onChange after retry = %+v, want 1 install(sdn)", afterRetryOps)
	}
}

// TestEphemeralCloseWithdrawsForgottenFailedExpiryRoute19595 proves that even
// if an expired source's withdrawal failed and no retry sweep ran before
// shutdown, Close() still withdraws the orphaned kernel route.
func TestEphemeralCloseWithdrawsForgottenFailedExpiryRoute19595(t *testing.T) {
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

	if _, err := rib.RegisterSource("anycast", 120, 10*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	if _, err := rib.UpsertRoutes("anycast", []EphemeralRoute{{
		Prefix:   netip.MustParsePrefix("198.51.100.30/32"),
		NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}

	fake.mu.Lock()
	fake.onDel = func(*netlink.Route) error { return unix.ENOBUFS }
	fake.mu.Unlock()

	now = now.Add(11 * time.Second)
	rib.ExpireNow(now)
	if fake.count() != 1 || len(rib.Sources()) != 0 {
		t.Fatalf("unexpected pre-Close state: kernel=%d sources=%d", fake.count(), len(rib.Sources()))
	}

	// Fault clears before process Close(): Close() must withdraw the orphaned route.
	fake.mu.Lock()
	fake.onDel = nil
	fake.mu.Unlock()

	rib.Close()
	if fake.count() != 0 {
		t.Fatalf("Close() failed to withdraw orphaned failed-expiry route: kernel count=%d", fake.count())
	}
}

// TestEphemeralExpiryRetryDoesNotDoubleDeleteReinstalledPrefix19595 proves that
// when a prefix with a failed expiry withdrawal is re-installed before the next
// reaper sweep (either by a new source/priority or the same source/priority),
// the subsequent sweep does NOT delete the newly installed route.
func TestEphemeralExpiryRetryDoesNotDoubleDeleteReinstalledPrefix19595(t *testing.T) {
	for _, sameSource := range []bool{false, true} {
		name := "new-source-priority"
		if sameSource {
			name = "same-source-priority"
		}
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			getNow := func() time.Time { return now }

			fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
			rib := NewEphemeralRIB(EphemeralRIBOptions{
				MinTTL:        time.Second,
				MaxTTL:        time.Hour,
				SweepInterval: time.Second,
				Now:           getNow,
				Applier:       &netlinkEphemeralApplier{handle: fake},
			})
			defer rib.Close()

			pfx := netip.MustParsePrefix("198.51.100.40/32")
			if _, err := rib.RegisterSource("anycast", 120, 10*time.Second); err != nil {
				t.Fatalf("RegisterSource: %v", err)
			}
			if _, err := rib.UpsertRoutes("anycast", []EphemeralRoute{{
				Prefix:   pfx,
				NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}},
			}}); err != nil {
				t.Fatalf("UpsertRoutes: %v", err)
			}

			// Fail expiry withdrawal so pfx enters r.dirty.
			fake.mu.Lock()
			fake.onDel = func(*netlink.Route) error { return unix.ENOBUFS }
			fake.mu.Unlock()

			now = now.Add(11 * time.Second)
			rib.ExpireNow(now)
			if len(rib.PendingRepairs()) != 1 {
				t.Fatalf("expected 1 pending repair, got %+v", rib.PendingRepairs())
			}

			// Clear fault and re-install pfx before the retry sweep fires.
			fake.mu.Lock()
			fake.onDel = nil
			fake.mu.Unlock()

			wantPrio := 150000
			src := "sdn"
			pref := 150
			if sameSource {
				wantPrio = 120000
				src = "anycast"
				pref = 120
			}
			if _, err := rib.RegisterSource(src, pref, 60*time.Second); err != nil {
				t.Fatalf("RegisterSource %s: %v", src, err)
			}
			if _, err := rib.UpsertRoutes(src, []EphemeralRoute{{
				Prefix:   pfx,
				NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}},
			}}); err != nil {
				t.Fatalf("re-install %s: %v", src, err)
			}
			if len(rib.PendingRepairs()) != 0 {
				t.Fatalf("PendingRepairs not cleared after re-install: %+v", rib.PendingRepairs())
			}

			// Next sweep after backoff must NOT delete the newly installed route.
			now = now.Add(5 * time.Second)
			rib.ExpireNow(now)
			if fake.count() != 1 {
				t.Fatalf("re-installed route was double-deleted on retry sweep; kernel count=%d", fake.count())
			}
			if _, ok := fake.get(mainTableID, "198.51.100.40/32", wantPrio); !ok {
				t.Fatalf("expected route at priority %d to remain installed", wantPrio)
			}
		})
	}
}

// TestEphemeralReaperTickBoundedWork19595 proves that a single ExpireNow sweep
// retries at most maxEphemeralRepairsPerSweep dirty keys so large failure
// bursts cannot starve applyMu, and subsequent sweeps drain the remainder.
func TestEphemeralReaperTickBoundedWork19595(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	total := maxEphemeralRepairsPerSweep + 10
	fake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		MaxRoutes:     total + 10,
		SweepInterval: time.Second,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("burst", 120, 10*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	routes := make([]EphemeralRoute, 0, total)
	base := netip.MustParseAddr("198.18.0.0").As4()
	for i := 0; i < total; i++ {
		addr := base
		addr[2] = byte(i >> 8)
		addr[3] = byte(i & 0xff)
		routes = append(routes, EphemeralRoute{
			Prefix:   netip.PrefixFrom(netip.AddrFrom4(addr), 32),
			NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0"}},
		})
	}
	if _, err := rib.UpsertRoutes("burst", routes); err != nil {
		t.Fatalf("UpsertRoutes burst: %v", err)
	}

	fake.mu.Lock()
	fake.onDel = func(*netlink.Route) error { return unix.ENOBUFS }
	fake.mu.Unlock()

	now = now.Add(11 * time.Second)
	rib.ExpireNow(now)
	if got := len(rib.PendingRepairs()); got != total {
		t.Fatalf("PendingRepairs = %d, want %d", got, total)
	}

	fake.mu.Lock()
	fake.onDel = nil
	fake.mu.Unlock()

	// First retry sweep must cap work at maxEphemeralRepairsPerSweep.
	now = now.Add(time.Second)
	rib.ExpireNow(now)
	if remaining := len(rib.PendingRepairs()); remaining != 10 {
		t.Fatalf("PendingRepairs after 1st bounded sweep = %d, want 10", remaining)
	}
	// Second sweep drains the remaining 10.
	rib.ExpireNow(now)
	if remaining := len(rib.PendingRepairs()); remaining != 0 || fake.count() != 0 {
		t.Fatalf("PendingRepairs=%d kernel=%d after 2nd sweep, want 0/0", remaining, fake.count())
	}
}
