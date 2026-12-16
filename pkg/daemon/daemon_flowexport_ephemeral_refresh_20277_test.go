package daemon

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/coalesce"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/routing"
	"golang.org/x/sync/semaphore"
)

// TestFlowRoutingSnapshotRefreshesOnEphemeralTransitionsAndPreference20277
// pins #20277:
//  1. Coalesced route-listener actuation (actuateLearnedRouteRefresh) refreshes
//     flowRoutingSnap without a config commit, reflecting ephemeral add,
//     replacement, and withdrawal/expiry on cold FIB-cache lookups.
//  2. Same-prefix entries are ordered by route preference (lower wins), so a
//     better-preference ephemeral route beats a same-prefix static route while
//     a worse-preference ephemeral route yields to the static route.
func TestFlowRoutingSnapshotRefreshesOnEphemeralTransitionsAndPreference20277(t *testing.T) {
	origLookup := flowRouteMetaLookup
	t.Cleanup(func() { flowRouteMetaLookup = origLookup })
	flowRouteMetaLookup = func(net.IP, int) (net.IP, uint32, bool) {
		return nil, 0, false
	}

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
	if _, err := store.LoadSet(
		"set services flow-monitoring version-ipfix template t flow-active-timeout 60\n" +
			"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1\n" +
			"set routing-options static route 198.51.100.0/24 preference 20\n",
	); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	fakeNL := newDaemonFakeEphemeralNetlink()
	rm := routing.NewManagerWithEphemeralNetlinkForTest(fakeNL, func() {
		fakeNL.closed.Store(true)
	})
	t.Cleanup(func() { rm.Close() })

	d := newFlowTestDaemon()
	d.store = store
	d.routing = rm
	d.applySem = semaphore.NewWeighted(1)

	// Seed snapshot from initial config (no ephemeral routes yet).
	d.updateFlowRoutingSnapshot(store.ActiveConfig())
	queryNextHop := func() net.IP {
		fr := flowexport.FlowRecord{
			SrcIP: net.IPv4(10, 0, 0, 1),
			DstIP: net.IPv4(198, 51, 100, 42),
		}
		d.enrichFlowRoutingMetadata(&fr)
		return fr.NextHopIP
	}
	if got := queryNextHop(); !got.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("initial static next-hop = %v, want 192.0.2.1", got)
	}

	// 1. Ephemeral add with BETTER preference (10 < static 20): coalesced
	// route-listener actuation must refresh the snapshot without any commit.
	rib := rm.EphemeralRIB()
	if _, err := rib.RegisterSource("ctrl", 10, 30*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	if _, err := rib.UpsertRoutes("ctrl", []routing.EphemeralRoute{{
		Prefix:     netip.MustParsePrefix("198.51.100.0/24"),
		Preference: 10,
		NextHops:   []routing.EphemeralNextHop{{Address: netip.MustParseAddr("10.10.0.2"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes add: %v", err)
	}
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("actuateLearnedRouteRefresh returned false on add")
	}
	if got := queryNextHop(); !got.Equal(net.IPv4(10, 10, 0, 2)) {
		t.Fatalf("after ephemeral add (pref 10 < static 20): NextHopIP = %v, want 10.10.0.2", got)
	}

	// 2. Ephemeral replacement (same prefix, new gateway 10.10.0.3, pref 10).
	if _, err := rib.UpsertRoutes("ctrl", []routing.EphemeralRoute{{
		Prefix:     netip.MustParsePrefix("198.51.100.0/24"),
		Preference: 10,
		NextHops:   []routing.EphemeralNextHop{{Address: netip.MustParseAddr("10.10.0.3"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes replace: %v", err)
	}
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("actuateLearnedRouteRefresh returned false on replace")
	}
	if got := queryNextHop(); !got.Equal(net.IPv4(10, 10, 0, 3)) {
		t.Fatalf("after ephemeral replace: NextHopIP = %v, want 10.10.0.3", got)
	}

	// 3. Same-prefix ephemeral with WORSE preference (100 > static 20) must
	// yield to the better-preference static route.
	if _, err := rib.UpsertRoutes("ctrl", []routing.EphemeralRoute{{
		Prefix:     netip.MustParsePrefix("198.51.100.0/24"),
		Preference: 100,
		NextHops:   []routing.EphemeralNextHop{{Address: netip.MustParseAddr("10.10.0.9"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes worse pref: %v", err)
	}
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("actuateLearnedRouteRefresh returned false on worse pref")
	}
	if got := queryNextHop(); !got.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("after ephemeral worse pref (100 > static 20): NextHopIP = %v, want static 192.0.2.1", got)
	}

	// 4. Restore better-preference ephemeral, then withdraw/expire source and
	// confirm stale ephemeral hop disappears after coalesced refresh.
	if _, err := rib.UpsertRoutes("ctrl", []routing.EphemeralRoute{{
		Prefix:     netip.MustParsePrefix("198.51.100.0/24"),
		Preference: 10,
		NextHops:   []routing.EphemeralNextHop{{Address: netip.MustParseAddr("10.10.0.4"), Interface: "eth0"}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes re-add: %v", err)
	}
	d.actuateLearnedRouteRefresh(context.Background())
	if got := queryNextHop(); !got.Equal(net.IPv4(10, 10, 0, 4)) {
		t.Fatalf("re-added ephemeral NextHopIP = %v, want 10.10.0.4", got)
	}

	expired := rib.ExpireNow(time.Now().Add(time.Hour))
	if len(expired) != 1 || expired[0] != "ctrl" {
		t.Fatalf("ExpireNow = %v, want [ctrl]", expired)
	}
	if !d.actuateLearnedRouteRefresh(context.Background()) {
		t.Fatal("actuateLearnedRouteRefresh returned false on expiry")
	}
	if got := queryNextHop(); !got.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("after ephemeral expiry: NextHopIP = %v, want reverted static 192.0.2.1", got)
	}
	_ = config.DefaultStaticRoutePreference
}

// TestActuateLearnedRouteRefreshFlowAbortPreservesCarveoutDirty20277 pins that
// both flow-routing race early returns in actuateLearnedRouteRefresh restore
// routeListenerCarveoutDirty so a concurrent non-routing commit cannot drop a
// pending carve-out refresh (#20277 / #19426).
func TestActuateLearnedRouteRefreshFlowAbortPreservesCarveoutDirty20277(t *testing.T) {
	waitDirtySwapped := func(t *testing.T, d *Daemon) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for d.routeListenerCarveoutDirty.Load() {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for actuateLearnedRouteRefresh to swap routeListenerCarveoutDirty")
			}
			runtime.Gosched()
		}
		// Allow prepare phase to park on applySem.Acquire before mutating config.
		time.Sleep(20 * time.Millisecond)
	}

	t.Run("preparedFlowSnap cfg mismatch restores routeListenerCarveoutDirty", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if _, err := store.SyncApply("services { flow-monitoring { version-ipfix { template t { flow-active-timeout 60; } } } }", nil); err != nil {
			t.Fatalf("SyncApply initial: %v", err)
		}
		d := newFlowTestDaemon()
		d.store = store
		d.applySem = semaphore.NewWeighted(1)
		d.routeListenerLoop.Store(new(coalesce.Loop))
		d.routeListenerCarveoutDirty.Store(true)

		if err := d.applySem.Acquire(context.Background(), 1); err != nil {
			t.Fatalf("acquire applySem: %v", err)
		}
		done := make(chan bool, 1)
		go func() { done <- d.actuateLearnedRouteRefresh(context.Background()) }()
		waitDirtySwapped(t, d)

		// Concurrent non-routing commit swaps ActiveConfig pointer before applySem is acquired.
		if _, err := store.SyncApply("system { host-name non-routing-commit; }\nservices { flow-monitoring { version-ipfix { template t { flow-active-timeout 60; } } } }", nil); err != nil {
			d.applySem.Release(1)
			t.Fatalf("SyncApply concurrent: %v", err)
		}
		d.applySem.Release(1)

		select {
		case ok := <-done:
			if ok {
				t.Fatal("actuateLearnedRouteRefresh returned true despite cfg changing mid-prepare")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("actuateLearnedRouteRefresh timed out")
		}
		if !d.routeListenerCarveoutDirty.Load() {
			t.Fatal("routeListenerCarveoutDirty was dropped on preparedFlowSnap cfg-mismatch early return")
		}
	})

	t.Run("unconfigured-to-configured flow-export swap restores routeListenerCarveoutDirty", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if _, err := store.SyncApply("system { host-name no-flow-export; }", nil); err != nil {
			t.Fatalf("SyncApply initial: %v", err)
		}
		d := newFlowTestDaemon()
		d.store = store
		d.applySem = semaphore.NewWeighted(1)
		d.routeListenerLoop.Store(new(coalesce.Loop))
		d.routeListenerCarveoutDirty.Store(true)

		if err := d.applySem.Acquire(context.Background(), 1); err != nil {
			t.Fatalf("acquire applySem: %v", err)
		}
		done := make(chan bool, 1)
		go func() { done <- d.actuateLearnedRouteRefresh(context.Background()) }()
		waitDirtySwapped(t, d)

		// Concurrent commit enables flow export while actuateLearnedRouteRefresh waited on applySem.
		if _, err := store.SyncApply("services { flow-monitoring { version-ipfix { template t { flow-active-timeout 60; } } } }", nil); err != nil {
			d.applySem.Release(1)
			t.Fatalf("SyncApply flow export: %v", err)
		}
		d.applySem.Release(1)

		select {
		case ok := <-done:
			if ok {
				t.Fatal("actuateLearnedRouteRefresh returned true despite flow export being enabled mid-wait")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("actuateLearnedRouteRefresh timed out")
		}
		if !d.routeListenerCarveoutDirty.Load() {
			t.Fatal("routeListenerCarveoutDirty was dropped on unconfigured->configured flow-export early return")
		}
	})
}
