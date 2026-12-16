package routing

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type familyListFailFakeNetlink20276 struct {
	*statefulFakeNetlink
	hookMu     sync.Mutex
	failFamily map[int]error
	onRouteDel func()
}

func (f *familyListFailFakeNetlink20276) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	f.hookMu.Lock()
	err := f.failFamily[family]
	f.hookMu.Unlock()
	if err != nil {
		return nil, err
	}
	return f.statefulFakeNetlink.RouteListFiltered(family, filter, mask)
}

func (f *familyListFailFakeNetlink20276) RouteDel(r *netlink.Route) error {
	err := f.statefulFakeNetlink.RouteDel(r)
	f.hookMu.Lock()
	cb := f.onRouteDel
	f.onRouteDel = nil
	f.hookMu.Unlock()
	if cb != nil {
		cb()
	}
	return err
}

// TestEphemeralFailedStartupFamilyDumpRetriesAndWithdrawsOrphans20276 proves
// that a transient family-dump failure during ReconcileResidualRoutes records
// per-family sweep-incomplete debt, retries with bounded backoff via ExpireNow,
// withdraws the previously hidden crash-orphaned routes while preserving newly
// owned live routes and foreign routes, and clears the debt upon convergence (#20276).
func TestEphemeralFailedStartupFamilyDumpRetriesAndWithdrawsOrphans20276(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	baseFake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	fake := &familyListFailFakeNetlink20276{
		statefulFakeNetlink: baseFake,
		failFamily:          map[int]error{netlink.FAMILY_V6: unix.ENOBUFS},
	}

	seed := func(cidr string, proto int, prio int) {
		_, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("parse %q: %v", cidr, err)
		}
		if err := baseFake.RouteReplace(&netlink.Route{
			Table:    mainTableID,
			Dst:      dst,
			Protocol: netlink.RouteProtocol(proto),
			Priority: prio,
		}); err != nil {
			t.Fatalf("seed %s: %v", cidr, err)
		}
	}

	seed("198.51.100.10/32", RTProtoEphemeral, 120000)
	seed("2001:db8:dead::1/128", RTProtoEphemeral, 140000)
	seed("2001:db8:beef::/48", unix.RTPROT_STATIC, 10)

	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Second,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	// Initial startup sweep: IPv4 succeeds (removes v4 orphan), IPv6 fails.
	removed, err := rib.ReconcileResidualRoutes()
	if err == nil {
		t.Fatalf("expected error on failed IPv6 startup dump, got nil")
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1 (IPv4 orphan)", removed)
	}
	if _, ok := baseFake.get(mainTableID, "198.51.100.10/32", 120000); ok {
		t.Fatalf("IPv4 orphan survived initial sweep")
	}
	if _, ok := baseFake.get(mainTableID, "2001:db8:dead::1/128", 140000); !ok {
		t.Fatalf("expected IPv6 orphan still present while v6 dump fails")
	}

	debts := rib.PendingRepairs()
	if len(debts) != 1 || debts[0].Prefix != netip.MustParsePrefix("::/0") || debts[0].Source != "startup-residual-sweep" {
		t.Fatalf("PendingRepairs = %+v, want 1 IPv6 startup-residual-sweep debt", debts)
	}

	// Register a live IPv6 ephemeral route before the retry succeeds: the retry
	// must withdraw the crash orphan WITHOUT touching the live owned route.
	if _, err := rib.RegisterSource("live-v6", 120, 60*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	if _, err := rib.UpsertRoutes("live-v6", []EphemeralRoute{{
		Prefix:  netip.MustParsePrefix("2001:db8:cafe::1/128"),
		Discard: true,
	}}); err != nil {
		t.Fatalf("UpsertRoutes live-v6: %v", err)
	}

	// Clear v6 dump error; before backoff deadline ExpireNow must not retry yet.
	delete(fake.failFamily, netlink.FAMILY_V6)
	rib.ExpireNow(now)
	if _, ok := baseFake.get(mainTableID, "2001:db8:dead::1/128", 140000); !ok {
		t.Fatalf("expected retry to respect bounded backoff before NextRetryAt")
	}

	// Advance past backoff: ExpireNow must retry IPv6 dump, delete the orphan,
	// preserve the live owned route and static route, and clear PendingRepairs.
	now = now.Add(2 * time.Second)
	rib.ExpireNow(now)

	if _, ok := baseFake.get(mainTableID, "2001:db8:dead::1/128", 140000); ok {
		t.Fatalf("IPv6 crash orphan survived after dump recovered and ExpireNow ran")
	}
	if _, ok := baseFake.get(mainTableID, "2001:db8:cafe::1/128", EphemeralRoutePriority(120, 0)); !ok {
		t.Fatalf("retry sweep wrongly deleted live owned IPv6 route")
	}
	if _, ok := baseFake.get(mainTableID, "2001:db8:beef::/48", 10); !ok {
		t.Fatalf("retry sweep wrongly deleted foreign static IPv6 route")
	}
	if debts := rib.PendingRepairs(); len(debts) != 0 {
		t.Fatalf("expected PendingRepairs empty after recovery, got %+v", debts)
	}
}

// TestEphemeralShutdownMidRetryDrainsRemainingOrphans20276 proves that if
// shutdown interrupts a residual-sweep retry loop after the family dump
// succeeded but before every discovered orphan was withdrawn, the family
// remains in r.residualSweepDirty so CloseWithError drains all remaining
// orphans (#20276).
func TestEphemeralShutdownMidRetryDrainsRemainingOrphans20276(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	baseFake := newStatefulFakeNetlink(map[string]int{"eth0": 7})
	fake := &familyListFailFakeNetlink20276{
		statefulFakeNetlink: baseFake,
		failFamily:          map[int]error{netlink.FAMILY_V6: unix.ENOBUFS},
	}

	seed := func(cidr string, prio int) {
		_, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("parse %q: %v", cidr, err)
		}
		if err := baseFake.RouteReplace(&netlink.Route{
			Table:    mainTableID,
			Dst:      dst,
			Protocol: netlink.RouteProtocol(RTProtoEphemeral),
			Priority: prio,
		}); err != nil {
			t.Fatalf("seed %s: %v", cidr, err)
		}
	}
	seed("2001:db8:dead::1/128", 140000)
	seed("2001:db8:dead::2/128", 140001)

	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Second,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})

	if _, err := rib.ReconcileResidualRoutes(); err == nil {
		t.Fatalf("expected initial v6 dump error")
	}

	// Recover the v6 dump, and trigger CloseWithError mid-loop right after the
	// first discovered orphan is withdrawn. Wait until CloseWithError sets
	// r.shuttingDown so the next loop iteration returns early before deleting
	// the second orphan.
	closeErrCh := make(chan error, 1)
	fake.hookMu.Lock()
	delete(fake.failFamily, netlink.FAMILY_V6)
	fake.onRouteDel = func() {
		go func() {
			closeErrCh <- rib.CloseWithError()
		}()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			rib.mu.Lock()
			sd := rib.shuttingDown
			rib.mu.Unlock()
			if sd {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	fake.hookMu.Unlock()

	now = now.Add(2 * time.Second)
	rib.ExpireNow(now)

	select {
	case err := <-closeErrCh:
		if err != nil {
			t.Fatalf("CloseWithError: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("CloseWithError did not complete (onRouteDel hook did not fire)")
	}
	if _, ok := baseFake.get(mainTableID, "2001:db8:dead::1/128", 140000); ok {
		t.Fatalf("first IPv6 orphan survived shutdown mid-retry")
	}
	if _, ok := baseFake.get(mainTableID, "2001:db8:dead::2/128", 140001); ok {
		t.Fatalf("second IPv6 orphan leaked when shutdown interrupted retry loop mid-family")
	}
}
