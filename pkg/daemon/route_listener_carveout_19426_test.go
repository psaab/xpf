package daemon

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/coalesce"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// #19426 daemon hermetic RED-on-revert tests:
//   1. PrepareNextTableCarveouts (the live learned-route dump) runs OUTSIDE
//      applySem so HA transfer pre-activation's 500ms lock wait is never
//      starved by a large main-table dump.
//   2. Zero-leak configs and non-main / non-overlapping route events skip the
//      carve-out dump and rule list while keeping helper FIB refreshes live;
//      zero-leak transitions with lingering carve-outs tear them down once.
//   3. Mid-prepare config swaps (N->0 and 0->N), same-pointer routingApplyEpoch
//      bumps, prepare/reconcile/acquire errors, and bidirectional #8355 cap
//      crossings all re-arm routeListenerCarveoutDirty and retry cleanly.

type daemonFakeRuleOps19426 struct {
	mu      sync.Mutex
	rules   map[int][]netlink.Rule
	lists   int
	adds    int
	dels    int
	addErr  error
	listErr error
}

func newDaemonFakeRuleOps19426() *daemonFakeRuleOps19426 {
	return &daemonFakeRuleOps19426{
		rules: map[int][]netlink.Rule{
			unix.AF_INET:  {},
			unix.AF_INET6: {},
		},
	}
}

func (f *daemonFakeRuleOps19426) RuleList(family int) ([]netlink.Rule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	if f.listErr != nil {
		return nil, f.listErr
	}
	return append([]netlink.Rule(nil), f.rules[family]...), nil
}

func (f *daemonFakeRuleOps19426) RuleAdd(r *netlink.Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addErr != nil {
		return f.addErr
	}
	clone := *r
	if clone.Type == 0 {
		clone.Type = unix.RTN_UNICAST
	}
	f.adds++
	f.rules[clone.Family] = append(f.rules[clone.Family], clone)
	return nil
}

func (f *daemonFakeRuleOps19426) RuleDel(r *netlink.Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dels++
	list := f.rules[r.Family]
	out := list[:0:0]
	found := false
	want := *r
	if want.Type == 0 {
		want.Type = unix.RTN_UNICAST
	}
	for _, e := range list {
		stored := e
		if stored.Type == 0 {
			stored.Type = unix.RTN_UNICAST
		}
		if !found && reflect.DeepEqual(stored, want) {
			found = true
			continue
		}
		out = append(out, e)
	}
	f.rules[r.Family] = out
	if !found {
		return unix.ENOENT
	}
	return nil
}

func (f *daemonFakeRuleOps19426) RuleAddDSCP(r *netlink.Rule, _ uint8) error {
	return f.RuleAdd(r)
}

func (f *daemonFakeRuleOps19426) stats() (lists, adds, dels int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lists, f.adds, f.dels
}

func (f *daemonFakeRuleOps19426) ruleCount(family int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rules[family])
}

func (f *daemonFakeRuleOps19426) resetStats() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists, f.adds, f.dels = 0, 0, 0
}

type fakeCapReportingOverlayDP19426 struct {
	*fakeOverlayDP
	mu      sync.Mutex
	shedKey string
	known   bool
}

func (f *fakeCapReportingOverlayDP19426) setShedState(key string, known bool) {
	f.mu.Lock()
	f.shedKey = key
	f.known = known
	f.mu.Unlock()
}

func (f *fakeCapReportingOverlayDP19426) LearnedRouteCapShedKey() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.shedKey, f.known
}

const nextTableLeakConfig19426 = `
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.1/24;
            }
            family inet6 {
                address 2001:db8:ff::1/64;
            }
        }
    }
}
routing-options {
    static {
        route 10.0.0.0/8 next-table red.inet.0;
    }
    rib inet6.0 {
        static {
            route 2001:db8::/32 next-table red.inet6.0;
        }
    }
}
routing-instances {
    red {
        instance-type virtual-router;
    }
}
`

func TestRouteListenerCarveoutPrepareRunsOutsideApplySem19426(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := store.SyncApply(nextTableLeakConfig19426, nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}

	dumpStarted := make(chan struct{})
	releaseDump := make(chan struct{})
	ops := newDaemonFakeRuleOps19426()
	rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
		close(dumpStarted)
		<-releaseDump
		return []routing.LearnedRoute{
			{
				TableID:     254,
				Family:      unix.AF_INET,
				Destination: "10.1.0.0/16",
				NextHops:    []string{"192.0.2.2"},
				Protocol:    "bgp",
			},
		}, nil
	})
	dp := &fakeOverlayDP{}
	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    store,
		routing:  rm,
	}
	d.setDataplane(dp)

	done := make(chan bool, 1)
	go func() {
		done <- d.actuateLearnedRouteRefresh(context.Background())
	}()

	select {
	case <-dumpStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("main-table dump never started")
	}

	// While the live main-table dump is blocked in flight, applySem MUST be
	// free so HA transfer pre-activation (500ms budget) can acquire it.
	acqCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := d.applySem.Acquire(acqCtx, 1); err != nil {
		close(releaseDump)
		t.Fatalf("applySem was held during live main-table dump (#19426): %v", err)
	}
	d.applySem.Release(1)

	close(releaseDump)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("actuateLearnedRouteRefresh did not converge")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("actuateLearnedRouteRefresh timed out after releasing dump")
	}

	lists, adds, dels := ops.stats()
	if lists != 2 || adds != 1 || dels != 0 {
		t.Fatalf("rule ops after converge = (lists=%d adds=%d dels=%d), want (2, 1, 0)", lists, adds, dels)
	}
	requireRouteListenerCalls11565(t, dp.callsSnapshot(), "publish", "bump")
}

func TestRouteListenerSkipsCarveoutForNonOverlappingAndZeroLeakEvents19426(t *testing.T) {
	t.Run("zero-leak config skips dump and rule list", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if _, err := store.SyncApply("system { host-name no-leaks-19426; }", nil); err != nil {
			t.Fatalf("SyncApply: %v", err)
		}
		dumps := 0
		ops := newDaemonFakeRuleOps19426()
		rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
			dumps++
			return nil, nil
		})
		dp := &fakeOverlayDP{}
		d := &Daemon{applySem: semaphore.NewWeighted(1), store: store, routing: rm}
		d.setDataplane(dp)

		if !d.actuateLearnedRouteRefresh(context.Background()) {
			t.Fatal("zero-leak actuateLearnedRouteRefresh did not converge")
		}
		lists, adds, dels := ops.stats()
		if dumps != 0 || lists != 0 || adds != 0 || dels != 0 {
			t.Fatalf("zero-leak refresh touched carve-outs: dumps=%d lists=%d adds=%d dels=%d",
				dumps, lists, adds, dels)
		}
		requireRouteListenerCalls11565(t, dp.callsSnapshot(), "publish", "bump")
	})

	t.Run("non-main and outside-leak events skip carve-out reconcile while inside-leak triggers it", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if _, err := store.SyncApply(nextTableLeakConfig19426, nil); err != nil {
			t.Fatalf("SyncApply: %v", err)
		}
		dumps := 0
		ops := newDaemonFakeRuleOps19426()
		rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
			dumps++
			return []routing.LearnedRoute{
				{
					TableID:     254,
					Family:      unix.AF_INET,
					Destination: "10.2.0.0/16",
					NextHops:    []string{"192.0.2.2"},
					Protocol:    "bgp",
				},
			}, nil
		})
		dp := &fakeOverlayDP{}
		d := &Daemon{applySem: semaphore.NewWeighted(1), store: store, routing: rm}
		d.setDataplane(dp)
		d.setRouteListenerLoop(coalesce.New(func(context.Context) bool { return true }))

		mustCIDR := func(s string) *net.IPNet {
			_, n, err := net.ParseCIDR(s)
			if err != nil {
				t.Fatalf("ParseCIDR(%q): %v", s, err)
			}
			return n
		}
		// Non-main, default, outside-leak, equal/broader v4+v6 events must NOT dirty carve-outs.
		for _, upd := range []netlink.RouteUpdate{
			{Type: unix.RTM_NEWROUTE, Route: netlink.Route{Table: 100, Family: unix.AF_INET, Dst: mustCIDR("10.2.0.0/16")}},
			{Type: unix.RTM_DELROUTE, Route: netlink.Route{Table: 254, Family: unix.AF_INET, Dst: nil}},
			{Type: unix.RTM_NEWROUTE, Route: netlink.Route{Table: 254, Family: unix.AF_INET, Dst: mustCIDR("192.0.2.0/24")}},
			{Type: unix.RTM_NEWROUTE, Route: netlink.Route{Table: 254, Family: unix.AF_INET6, Dst: mustCIDR("2001:db9::/48")}},
			{Type: unix.RTM_DELROUTE, Route: netlink.Route{Table: 254, Family: unix.AF_INET6, Dst: mustCIDR("2001:db8::/32")}},
			{Type: unix.RTM_NEWROUTE, Route: netlink.Route{Table: 254, Family: unix.AF_INET6, Dst: mustCIDR("2001:db8::/16")}},
		} {
			if d.routeUpdateAffectsCarveouts(upd) {
				t.Fatalf("unexpected carve-out match for update %+v", upd)
			}
		}
		if !d.actuateLearnedRouteRefresh(context.Background()) {
			t.Fatal("non-carveout refresh did not converge")
		}
		lists, adds, dels := ops.stats()
		if dumps != 0 || lists != 0 || adds != 0 || dels != 0 {
			t.Fatalf("non-overlapping event triggered carve-out work: dumps=%d lists=%d adds=%d dels=%d",
				dumps, lists, adds, dels)
		}

		// Inside-leak v4 (RTM_NEWROUTE) and v6 with family==0 (RTM_DELROUTE) MUST match.
		insideV4 := netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: netlink.Route{Table: 254, Family: unix.AF_INET, Dst: mustCIDR("10.2.0.0/16")}}
		if !d.routeUpdateAffectsCarveouts(insideV4) {
			t.Fatal("inside-leak v4 RTM_NEWROUTE must affect next-table carve-outs")
		}
		insideV6 := netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: netlink.Route{Table: 254, Family: 0, Dst: mustCIDR("2001:db8:1::/48")}}
		if !d.routeUpdateAffectsCarveouts(insideV6) {
			t.Fatal("inside-leak v6 RTM_DELROUTE (family=0) must affect next-table carve-outs")
		}
		d.routeListenerCarveoutDirty.Store(true)
		if !d.actuateLearnedRouteRefresh(context.Background()) {
			t.Fatal("inside-leak refresh did not converge")
		}
		lists, adds, dels = ops.stats()
		if dumps != 1 || lists != 2 || adds != 1 || dels != 0 {
			t.Fatalf("inside-leak refresh ops = (dumps=%d lists=%d adds=%d dels=%d), want (1, 2, 1, 0)",
				dumps, lists, adds, dels)
		}
	})
}

func TestRouteListenerCarveoutConfigChangeAndEpochDuringPrepare19426(t *testing.T) {
	t.Run("config swap mid-prepare aborts stale apply and retries", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if _, err := store.SyncApply(nextTableLeakConfig19426, nil); err != nil {
			t.Fatalf("SyncApply initial: %v", err)
		}

		dumpStarted := make(chan struct{})
		releaseDump := make(chan struct{})
		ops := newDaemonFakeRuleOps19426()
		rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
			close(dumpStarted)
			<-releaseDump
			return []routing.LearnedRoute{
				{TableID: 254, Family: unix.AF_INET, Destination: "10.3.0.0/16", NextHops: []string{"192.0.2.2"}, Protocol: "bgp"},
			}, nil
		})
		dp := &fakeOverlayDP{}
		d := &Daemon{applySem: semaphore.NewWeighted(1), store: store, routing: rm}
		d.setDataplane(dp)

		done := make(chan bool, 1)
		go func() { done <- d.actuateLearnedRouteRefresh(context.Background()) }()

		select {
		case <-dumpStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("dump never started")
		}
		if _, err := store.SyncApply("system { host-name committed-mid-dump; }", nil); err != nil {
			close(releaseDump)
			t.Fatalf("SyncApply mid-dump: %v", err)
		}
		close(releaseDump)

		select {
		case ok := <-done:
			if ok {
				t.Fatal("actuateLearnedRouteRefresh converged despite active config changing mid-prepare")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("actuateLearnedRouteRefresh timed out")
		}
		lists, adds, dels := ops.stats()
		if lists != 0 || adds != 0 || dels != 0 {
			t.Fatalf("stale prepared carve-outs were applied after config change: lists=%d adds=%d dels=%d",
				lists, adds, dels)
		}
		if !d.routeListenerCarveoutDirty.Load() {
			t.Fatal("routeListenerCarveoutDirty was not re-armed after mid-prepare config change")
		}
	})

	t.Run("same-pointer routingApplyEpoch bump mid-prepare aborts stale apply and retries", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if _, err := store.SyncApply(nextTableLeakConfig19426, nil); err != nil {
			t.Fatalf("SyncApply: %v", err)
		}
		dumpStarted := make(chan struct{})
		releaseDump := make(chan struct{})
		ops := newDaemonFakeRuleOps19426()
		rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
			close(dumpStarted)
			<-releaseDump
			return []routing.LearnedRoute{
				{TableID: 254, Family: unix.AF_INET, Destination: "10.3.0.0/16", NextHops: []string{"192.0.2.2"}, Protocol: "bgp"},
			}, nil
		})
		dp := &fakeOverlayDP{}
		d := &Daemon{applySem: semaphore.NewWeighted(1), store: store, routing: rm}
		d.setDataplane(dp)

		done := make(chan bool, 1)
		go func() { done <- d.actuateLearnedRouteRefresh(context.Background()) }()

		select {
		case <-dumpStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("dump never started")
		}
		// Simulate applyPolicyRoutingRules re-applying the SAME config pointer.
		d.routingApplyEpoch.Add(1)
		close(releaseDump)

		select {
		case ok := <-done:
			if ok {
				t.Fatal("actuateLearnedRouteRefresh converged despite routingApplyEpoch advancing mid-prepare")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("actuateLearnedRouteRefresh timed out")
		}
		lists, adds, dels := ops.stats()
		if lists != 0 || adds != 0 || dels != 0 {
			t.Fatalf("stale prepared carve-outs were applied after epoch bump: lists=%d adds=%d dels=%d",
				lists, adds, dels)
		}
		if !d.routeListenerCarveoutDirty.Load() {
			t.Fatal("routeListenerCarveoutDirty not re-armed after epoch bump")
		}
	})

	t.Run("reverse 0->N config swap while waiting for applySem re-arms dirty", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if _, err := store.SyncApply("system { host-name zero-before-lock; }", nil); err != nil {
			t.Fatalf("SyncApply zero: %v", err)
		}
		ops := newDaemonFakeRuleOps19426()
		rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
			return nil, nil
		})
		dp := &fakeOverlayDP{}
		d := &Daemon{applySem: semaphore.NewWeighted(1), store: store, routing: rm}
		d.setDataplane(dp)

		// Hold applySem so actuateLearnedRouteRefresh skips pre-lock prepare on
		// the zero-leak config, then parks on applySem.Acquire.
		if err := d.applySem.Acquire(context.Background(), 1); err != nil {
			t.Fatalf("acquire: %v", err)
		}
		done := make(chan bool, 1)
		go func() { done <- d.actuateLearnedRouteRefresh(context.Background()) }()
		time.Sleep(20 * time.Millisecond)

		// Commit a config WITH a next-table leak before releasing applySem.
		if _, err := store.SyncApply(nextTableLeakConfig19426, nil); err != nil {
			d.applySem.Release(1)
			t.Fatalf("SyncApply with leak: %v", err)
		}
		d.applySem.Release(1)

		select {
		case ok := <-done:
			if ok {
				t.Fatal("reverse 0->N config swap converged without preparing carve-outs")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("actuateLearnedRouteRefresh timed out")
		}
		if !d.routeListenerCarveoutDirty.Load() {
			t.Fatal("routeListenerCarveoutDirty not re-armed after reverse 0->N config swap")
		}
	})
}

func TestRouteListenerCarveoutDirtyTriggersAndErrorArms19426(t *testing.T) {
	// 1. Trigger helpers: markRouteListenerImmediately, routeListenerCatchUp,
	// routeListenerErrorCallback all arm routeListenerCarveoutDirty.
	loop := coalesce.New(func(context.Context) bool { return true })
	d := &Daemon{}
	d.markRouteListenerImmediately()
	if !d.routeListenerCarveoutDirty.Swap(false) {
		t.Fatal("markRouteListenerImmediately did not arm routeListenerCarveoutDirty")
	}
	d.routeListenerCatchUp(loop)
	if !d.routeListenerCarveoutDirty.Swap(false) {
		t.Fatal("routeListenerCatchUp did not arm routeListenerCarveoutDirty")
	}
	d.routeListenerErrorCallback(loop)(errors.New("ENOBUFS"))
	if !d.routeListenerCarveoutDirty.Swap(false) {
		t.Fatal("routeListenerErrorCallback did not arm routeListenerCarveoutDirty")
	}

	// 2. hasConfiguredNextTableRoute covers nil, IPv6, NoInstall.
	if hasConfiguredNextTableRoute(nil) {
		t.Fatal("nil config reported next-table route")
	}
	cfgV6Only := &config.Config{}
	cfgV6Only.RoutingOptions.Inet6StaticRoutes = []*config.StaticRoute{
		nil,
		{Destination: "2001:db8::/32", NextTable: "red", NoInstall: true},
	}
	if hasConfiguredNextTableRoute(cfgV6Only) {
		t.Fatal("NoInstall IPv6 next-table route should not trigger carve-out refresh")
	}
	cfgV6Only.RoutingOptions.Inet6StaticRoutes = append(cfgV6Only.RoutingOptions.Inet6StaticRoutes,
		&config.StaticRoute{Destination: "2001:db8::/32", NextTable: "red"})
	if !hasConfiguredNextTableRoute(cfgV6Only) {
		t.Fatal("installable IPv6 next-table route must be detected")
	}

	// 3. Prepare error, reconcile error, and applySem.Acquire error all re-arm
	// routeListenerCarveoutDirty and return false without calling publish.
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := store.SyncApply(nextTableLeakConfig19426, nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	var dumpErr error
	ops := newDaemonFakeRuleOps19426()
	rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
		if dumpErr != nil {
			return nil, dumpErr
		}
		return []routing.LearnedRoute{
			{TableID: 254, Family: unix.AF_INET, Destination: "10.1.0.0/16", NextHops: []string{"192.0.2.2"}, Protocol: "bgp"},
		}, nil
	})
	dp := &fakeOverlayDP{}
	d2 := &Daemon{applySem: semaphore.NewWeighted(1), store: store, routing: rm}
	d2.setDataplane(dp)
	d2.setRouteListenerLoop(loop)

	// Prepare error:
	dumpErr = errors.New("injected dump failure")
	d2.routeListenerCarveoutDirty.Store(true)
	if d2.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("PrepareNextTableCarveouts error reported convergence")
	}
	if !d2.routeListenerCarveoutDirty.Load() || len(dp.callsSnapshot()) != 0 {
		t.Fatalf("prepare error state: dirty=%v calls=%v", d2.routeListenerCarveoutDirty.Load(), dp.callsSnapshot())
	}

	// Reconcile error:
	dumpErr = nil
	ops.addErr = errors.New("injected RuleAdd failure")
	d2.routeListenerCarveoutDirty.Store(true)
	if d2.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("ReconcilePreparedNextTableCarveouts error reported convergence")
	}
	if !d2.routeListenerCarveoutDirty.Load() || len(dp.callsSnapshot()) != 0 {
		t.Fatalf("reconcile error state: dirty=%v calls=%v", d2.routeListenerCarveoutDirty.Load(), dp.callsSnapshot())
	}

	// applySem.Acquire failure (held semaphore + short deadline):
	ops.addErr = nil
	if err := d2.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("hold applySem: %v", err)
	}
	shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	d2.routeListenerCarveoutDirty.Store(true)
	if d2.actuateLearnedRouteRefresh(shortCtx) {
		t.Fatal("applySem.Acquire timeout reported convergence")
	}
	d2.applySem.Release(1)
	if !d2.routeListenerCarveoutDirty.Load() {
		t.Fatal("applySem.Acquire failure did not re-arm routeListenerCarveoutDirty")
	}
}

func TestRouteListenerBidirectional8355CapCrossing19426(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := store.SyncApply(nextTableLeakConfig19426, nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	var mu sync.Mutex
	overCap := false
	ops := newDaemonFakeRuleOps19426()
	rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
		mu.Lock()
		isOver := overCap
		mu.Unlock()
		out := []routing.LearnedRoute{
			{TableID: 254, Family: unix.AF_INET, Destination: "10.1.0.0/16", NextHops: []string{"192.0.2.2"}, Protocol: "bgp"},
			{TableID: 254, Family: unix.AF_INET, Destination: "10.2.0.0/16", NextHops: []string{"192.0.2.3"}, Protocol: "ospf"},
		}
		if isOver {
			// Push BGP group past DefaultLearnedRouteCap with outside-leak prefixes.
			for i := range routing.DefaultLearnedRouteCap {
				out = append(out, routing.LearnedRoute{
					TableID:     254,
					Family:      unix.AF_INET,
					Destination: "192.0.2.1/32",
					NextHops:    []string{"192.0.2.2"},
					Protocol:    "bgp",
					Metric:      i,
				})
			}
		}
		return out, nil
	})
	dp := &fakeCapReportingOverlayDP19426{fakeOverlayDP: &fakeOverlayDP{}, known: true}
	d := &Daemon{applySem: semaphore.NewWeighted(1), store: store, routing: rm}
	d.setDataplane(dp)
	d.setRouteListenerLoop(coalesce.New(func(context.Context) bool { return true }))

	// Initial uncapped reconcile installs both BGP (10.1.0.0/16) and OSPF (10.2.0.0/16).
	d.routeListenerCarveoutDirty.Store(true)
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("initial uncapped refresh did not converge")
	}
	if got := ops.ruleCount(unix.AF_INET); got != 2 {
		t.Fatalf("uncapped AF_INET carve-outs = %d, want 2", got)
	}

	// Direction 1 (uncapped -> capped via outside-leak event, carveoutDirty=false):
	// Helper FIB sheds (254, AF_INET, bgp) -> actuateLearnedRouteRefresh must
	// detect the shed-key mismatch, arm routeListenerCarveoutDirty, and return false.
	mu.Lock()
	overCap = true
	mu.Unlock()
	dp.setShedState("254:2:bgp", true)
	if d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("cap-crossing (uncapped->capped) converged without re-arming carve-out refresh")
	}
	if !d.routeListenerCarveoutDirty.Load() {
		t.Fatal("cap-crossing (uncapped->capped) did not arm routeListenerCarveoutDirty")
	}
	// Follow-up sweep reconciles carve-outs: BGP 10.1.0.0/16 is shed, OSPF 10.2.0.0/16 survives.
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("follow-up capped refresh did not converge")
	}
	if got := ops.ruleCount(unix.AF_INET); got != 1 {
		t.Fatalf("capped AF_INET carve-outs = %d, want 1 (OSPF only)", got)
	}
	if got := rm.NextTableLearnedCapShedKey(); got != "254:2:bgp" {
		t.Fatalf("NextTableLearnedCapShedKey = %q, want %q", got, "254:2:bgp")
	}

	// Trap B: helper has NOT evaluated a route snapshot (known == false) while
	// routing holds "254:2:bgp" -> must converge in 1 pass without re-arming.
	dp.setShedState("", false)
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("unknown helper shed state (!known, Trap B) caused spurious retry loop")
	}
	if d.routeListenerCarveoutDirty.Load() {
		t.Fatal("unknown helper shed state (!known, Trap B) armed routeListenerCarveoutDirty")
	}

	// Direction 2 (capped -> uncapped via duplicate-skip publishSkipped=true):
	// Even when the helper publish duplicate-skips, a known shed-key mismatch
	// must re-arm carve-outs and return false.
	mu.Lock()
	overCap = false
	mu.Unlock()
	dp.publishSkipped = true
	dp.setShedState("", true)
	if d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("cap-crossing (capped->uncapped on duplicate-skip) converged without re-arming carve-out refresh")
	}
	if !d.routeListenerCarveoutDirty.Load() {
		t.Fatal("cap-crossing (capped->uncapped on duplicate-skip) did not arm routeListenerCarveoutDirty")
	}
	// Follow-up sweep restores BGP 10.1.0.0/16 carve-out alongside OSPF 10.2.0.0/16.
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("follow-up uncapped refresh did not converge")
	}
	if got := ops.ruleCount(unix.AF_INET); got != 2 {
		t.Fatalf("restored uncapped AF_INET carve-outs = %d, want 2", got)
	}

	// Trap A: configured next-table route with ZERO admitted leaks (unknown
	// target instance and/or zero default-instance ingress interfaces) while
	// helper reports ("254:2:bgp", true) must converge in 1 pass without looping.
	unadmittedCfg := `
routing-options {
    static {
        route 10.0.0.0/8 next-table nonexistent.inet.0;
    }
}
`
	if _, err := store.SyncApply(unadmittedCfg, nil); err != nil {
		t.Fatalf("SyncApply unadmitted leak config: %v", err)
	}
	dp.publishSkipped = false
	dp.setShedState("254:2:bgp", true)
	d.routeListenerCarveoutDirty.Store(false)
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("zero-admitted-leaks config with capped helper (Trap A) caused infinite retry loop")
	}
	if d.routeListenerCarveoutDirty.Load() {
		t.Fatal("zero-admitted-leaks config (Trap A) armed routeListenerCarveoutDirty")
	}
}

func TestRouteListenerZeroLeakTeardown19426(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := store.SyncApply(nextTableLeakConfig19426, nil); err != nil {
		t.Fatalf("SyncApply leak config: %v", err)
	}
	ops := newDaemonFakeRuleOps19426()
	rm := routing.NewManagerWithRuleAndMainRoutesForTest(ops, func() ([]routing.LearnedRoute, error) {
		return []routing.LearnedRoute{
			{TableID: 254, Family: unix.AF_INET, Destination: "10.1.0.0/16", NextHops: []string{"192.0.2.2"}, Protocol: "bgp"},
		}, nil
	})
	dp := &fakeOverlayDP{}
	d := &Daemon{applySem: semaphore.NewWeighted(1), store: store, routing: rm}
	d.setDataplane(dp)

	// Install carve-out while leak is active.
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("initial refresh did not converge")
	}
	if got := ops.ruleCount(unix.AF_INET); got != 1 || !rm.NextTableCarveoutsMayExist() {
		t.Fatalf("post-install rules=%d mayExist=%v, want 1, true", got, rm.NextTableCarveoutsMayExist())
	}

	// Swap to zero-leak config without running ApplyNextTableRules:
	// actuateLearnedRouteRefresh must tear down lingering carve-out once.
	if _, err := store.SyncApply("system { host-name zero-leak-teardown; }", nil); err != nil {
		t.Fatalf("SyncApply zero-leak: %v", err)
	}
	ops.resetStats()
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("zero-leak teardown refresh did not converge")
	}
	if got := ops.ruleCount(unix.AF_INET); got != 0 || rm.NextTableCarveoutsMayExist() {
		t.Fatalf("after teardown rules=%d mayExist=%v, want 0, false", got, rm.NextTableCarveoutsMayExist())
	}

	// Second zero-leak refresh must short-circuit with zero RuleList/RuleDel calls.
	ops.resetStats()
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("second zero-leak refresh did not converge")
	}
	lists, adds, dels := ops.stats()
	if lists != 0 || adds != 0 || dels != 0 {
		t.Fatalf("second zero-leak refresh did netlink work: lists=%d adds=%d dels=%d", lists, adds, dels)
	}
}
