package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type daemonFakeEphemeralRouteKey struct {
	table    int
	dst      string
	priority int
}

type daemonFakeEphemeralNetlink struct {
	mu     sync.Mutex
	routes map[daemonFakeEphemeralRouteKey]netlink.Route
	links  map[string]int
	closed atomic.Bool
}

func newDaemonFakeEphemeralNetlink() *daemonFakeEphemeralNetlink {
	return &daemonFakeEphemeralNetlink{
		routes: make(map[daemonFakeEphemeralRouteKey]netlink.Route),
		links:  map[string]int{"eth0": 7},
	}
}

func (f *daemonFakeEphemeralNetlink) RouteReplace(r *netlink.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *r
	f.routes[daemonFakeEphemeralRouteKey{table: r.Table, dst: r.Dst.String(), priority: r.Priority}] = cp
	return nil
}

func (f *daemonFakeEphemeralNetlink) RouteDel(r *netlink.Route) error {
	if f.closed.Load() {
		return errors.New("use-after-close: RouteDel after handle closed")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	k := daemonFakeEphemeralRouteKey{table: r.Table, dst: r.Dst.String(), priority: r.Priority}
	if _, ok := f.routes[k]; !ok {
		return unix.ESRCH
	}
	delete(f.routes, k)
	return nil
}

func (f *daemonFakeEphemeralNetlink) LinkByName(name string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if idx, ok := f.links[name]; ok {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
	}
	return nil, unix.ENODEV
}

func (f *daemonFakeEphemeralNetlink) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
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

func (f *daemonFakeEphemeralNetlink) hasRoute(table int, dst string, priority int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.routes[daemonFakeEphemeralRouteKey{table: table, dst: dst, priority: priority}]
	return ok
}

// TestDaemonShutdownClosesRoutingManagerAndWithdrawsEphemeralRoutes19596 drives
// the production runShutdownSequence and verifies that:
//  1. Normal daemon shutdown drains the routing manager while its netlink handle
//     is still live, withdrawing leased protocol-0x59 routes and preserving
//     unrelated foreign routes.
//  2. If shutdown cleanup fails (or the previous daemon crashed), the restarted
//     daemon's startup residual sweep removes orphaned 0x59 routes without
//     controller renewal while preserving unrelated foreign routes.
//
// RED on revert: removing d.routing.Close() from runShutdownSequence leaves the
// leased route in the fake kernel and leaves the netlink handle unclosed.
func TestDaemonShutdownClosesRoutingManagerAndWithdrawsEphemeralRoutes19596(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.Load(); err != nil {
		t.Fatalf("store.Load: %v", err)
	}

	fake := newDaemonFakeEphemeralNetlink()
	// Seed an unrelated foreign static route that must NEVER be deleted.
	_, foreignDst, _ := net.ParseCIDR("192.0.2.0/24")
	_ = fake.RouteReplace(&netlink.Route{
		Table:    unix.RT_TABLE_MAIN,
		Dst:      foreignDst,
		Protocol: unix.RTPROT_STATIC,
		Priority: 10,
		Gw:       net.ParseIP("10.0.0.254"),
	})

	rm := routing.NewManagerWithEphemeralNetlinkForTest(fake, func() {
		fake.closed.Store(true)
	})
	rib := rm.EphemeralRIB()
	if _, err := rib.RegisterSource("anycast", 120, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	if _, err := rib.UpsertRoutes("anycast", []routing.EphemeralRoute{{
		Prefix:   netip.MustParsePrefix("198.51.100.10/32"),
		NextHops: []routing.EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}
	if !fake.hasRoute(unix.RT_TABLE_MAIN, "198.51.100.10/32", 120000) {
		t.Fatal("leased route missing before shutdown")
	}

	d := &Daemon{
		store:   store,
		routing: rm,
	}

	// Fail-on-revert for Tier-0 BeginEphemeralShutdown(): mutations attempted
	// during Tier-1 stop (before Tier-3 routing-close runs) must already fail
	// closed with ErrEphemeralClosed.
	var tier1MutErr error
	var wg sync.WaitGroup
	_ = d.runShutdownSequence(context.Background(), &wg, func() {
		_, tier1MutErr = rib.UpsertRoutes("anycast", []routing.EphemeralRoute{{
			Prefix:  netip.MustParsePrefix("198.51.100.11/32"),
			Discard: true,
		}})
	}, nil)

	if !errors.Is(tier1MutErr, routing.ErrEphemeralClosed) {
		t.Fatalf("Tier-1 mutation during shutdown = %v, want ErrEphemeralClosed", tier1MutErr)
	}

	if fake.hasRoute(unix.RT_TABLE_MAIN, "198.51.100.10/32", 120000) {
		t.Fatal("leased ephemeral route survived normal daemon shutdown")
	}
	if !fake.closed.Load() {
		t.Fatal("daemon shutdown did not close routing manager handle")
	}
	if !fake.hasRoute(unix.RT_TABLE_MAIN, "192.0.2.0/24", 10) {
		t.Fatal("foreign static route was wrongly removed during shutdown")
	}

	// Simulate restart after a shutdown cleanup failure: leased route survived
	// in the kernel while controller stays disconnected.
	fake.closed.Store(false)
	_, leakedDst, _ := net.ParseCIDR("198.51.100.55/32")
	_ = fake.RouteReplace(&netlink.Route{
		Table:    unix.RT_TABLE_MAIN,
		Dst:      leakedDst,
		Protocol: netlink.RouteProtocol(routing.RTProtoEphemeral),
		Priority: 150000,
		Gw:       net.ParseIP("10.0.0.9"),
	})

	rm2 := routing.NewManagerWithEphemeralNetlinkForTest(fake, func() {
		fake.closed.Store(true)
	})
	d2 := &Daemon{store: store, routing: rm2}
	defer rm2.Close()

	removed, err := d2.clearStaleEphemeralRoutesAtStartup()
	if err != nil {
		t.Fatalf("clearStaleEphemeralRoutesAtStartup: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if fake.hasRoute(unix.RT_TABLE_MAIN, "198.51.100.55/32", 150000) {
		t.Fatal("orphaned protocol-0x59 route survived daemon restart")
	}
	if !fake.hasRoute(unix.RT_TABLE_MAIN, "192.0.2.0/24", 10) {
		t.Fatal("foreign static route was wrongly removed at startup")
	}

	// Verify early startup phase failure (non-signal) closes d.routing so its
	// netlink handle does not leak.
	fake3 := newDaemonFakeEphemeralNetlink()
	d3 := &Daemon{
		store:   store,
		routing: routing.NewManagerWithEphemeralNetlinkForTest(fake3, func() { fake3.closed.Store(true) }),
	}
	boom := errors.New("simulated startup failure")
	if err := d3.runStartupOrAbort(context.Background(), []startupPhase{
		{name: "fail", run: func(context.Context) error { return boom }},
	}, func(e error) error { return e }); !errors.Is(err, boom) {
		t.Fatalf("runStartupOrAbort = %v, want %v", err, boom)
	}
	if !fake3.closed.Load() || d3.routing != nil {
		t.Fatalf("early startup failure leaked routing manager: closed=%v routing=%v", fake3.closed.Load(), d3.routing)
	}
}
