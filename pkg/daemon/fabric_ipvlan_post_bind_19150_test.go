package daemon

import (
	"context"
	"net"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/routing"
)

// #19150: retire the pre-bind delete of configured fabric overlays (first-apply
// link flap) and the deferredIPVLAN capture (#8372 stale-list class). Keep one
// post-XSK-bind reconcile that re-reads the active config from d.store under
// applySem and preserves the #9813 vrf-mgmt bind.

type recordedFabricEnsure19150 struct {
	parent string
	name   string
	addrs  []string
	mtu    int
}

func commitFabricSet19150(t *testing.T, s *configstore.Store, setCommands string) {
	t.Helper()
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	defer s.ExitConfigure()
	if s.ActiveConfig() != nil {
		if err := s.Delete([]string{"interfaces"}); err != nil {
			t.Fatalf("Delete(interfaces): %v", err)
		}
	}
	if _, err := s.LoadSet(setCommands); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
}

func newStorePreBindDaemon19150(t *testing.T, initialSet string) (*Daemon, *fakeXSKBindingDP17343, *vrfBindRecorder9813) {
	t.Helper()
	dir := t.TempDir()
	s, err := configstore.New(filepath.Join(dir, "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if initialSet != "" {
		commitFabricSet19150(t, s, initialSet)
	}

	ops := &vrfBindRecorder9813{reconcileFakeLinkOps: newReconcileFakeLinkOps()}
	ops.links[mgmtVRFDeviceName] = &netlink.Vrf{
		LinkAttrs: netlink.LinkAttrs{Name: mgmtVRFDeviceName, Index: 77}, Table: 1000,
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	t.Cleanup(bgCancel)

	dp := &fakeXSKBindingDP17343{}
	d := &Daemon{
		store:                  s,
		applySem:               semaphore.NewWeighted(1),
		backgroundApplyContext: bgCtx,
		backgroundApplyCancel:  bgCancel,
		linkByNameFn:           ops.LinkByName,
		routing:                routing.NewManagerWithLinkOpsForTest(ops),
	}
	d.dpCell.Store(&dpSlot{v: dp})
	d.publishMgmtVRFIfaces(map[string]bool{"fab0": true, "fab1": true})
	return d, dp, ops
}

// TestApplyFabricIPVLANNoPreBindDeleteInKernel_19150 exercises the real kernel
// netlink path in a private netns: an existing configured fab0 overlay MUST NOT
// be deleted and recreated on a pre-XSK-bind apply. Its kernel ifindex stays
// identical and zero LinkDel calls occur.
//
// FAIL-ON-REVERT: restoring the pre-bind `netlink.LinkByName` +
// `deleteFabricOverlay` block in applyFabricIPVLAN deletes fab0 and allocates a
// new ifindex (and trips deleted > 0).
func TestApplyFabricIPVLANNoPreBindDeleteInKernel_19150(t *testing.T) {
	enterPrivateNetns9813(t)

	parent := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0"}}
	if err := netlink.LinkAdd(parent); err != nil {
		t.Fatalf("create dummy parent ge-0-0-0: %v", err)
	}
	if err := netlink.LinkSetUp(parent); err != nil {
		t.Fatalf("set ge-0-0-0 up: %v", err)
	}
	if err := ensureFabricIPVLAN("ge-0-0-0", "fab0", []string{"10.99.0.1/24"}, 0); err != nil {
		t.Fatalf("seed existing fab0 overlay: %v", err)
	}
	before, err := netlink.LinkByName("fab0")
	if err != nil {
		t.Fatalf("lookup seeded fab0: %v", err)
	}
	origIdx := before.Attrs().Index

	var deleted []string
	d, dp := daemonBeforeXSKBind17343()
	d.linkByNameFn = netlink.LinkByName
	d.linkDelFn = func(l netlink.Link) error {
		deleted = append(deleted, l.Attrs().Name)
		return netlink.LinkDel(l)
	}

	if err := d.applyFabricIPVLAN(fabricCfg6791()); err != nil {
		t.Fatalf("applyFabricIPVLAN on existing fab0 pre-bind: %v", err)
	}
	if len(deleted) != 0 {
		t.Fatalf("#19150: pre-bind apply deleted existing configured overlay(s) %v; want zero deletes", deleted)
	}
	after, err := netlink.LinkByName("fab0")
	if err != nil {
		t.Fatalf("lookup fab0 after pre-bind apply: %v", err)
	}
	if after.Attrs().Index != origIdx {
		t.Fatalf("#19150: fab0 ifindex changed from %d to %d on pre-bind apply (delete-then-recreate link flap)",
			origIdx, after.Attrs().Index)
	}
	if dp.onBound == nil {
		t.Fatal("no OnXSKBound callback registered on pre-bind userspace dataplane")
	}
}

// TestApplyFabricIPVLANStillSweepsDeconfiguredOverlayPreBind_19150 proves that
// retiring the pre-bind delete of CONFIGURED overlays preserves cleanup of
// DECONFIGURED (stale) fabric overlays on the same apply.
func TestApplyFabricIPVLANStillSweepsDeconfiguredOverlayPreBind_19150(t *testing.T) {
	withFabricEnsure(t, func(string, string, []string) error { return nil })

	var deleted []string
	d, _ := daemonBeforeXSKBind17343()
	d.linkByNameFn = func(name string) (netlink.Link, error) {
		if name == "fab0" || name == "fab1" {
			return ipvlan8372(name), nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	d.linkDelFn = func(l netlink.Link) error {
		deleted = append(deleted, l.Attrs().Name)
		return nil
	}

	if err := d.applyFabricIPVLAN(fabricCfg6791()); err != nil {
		t.Fatalf("applyFabricIPVLAN: %v", err)
	}
	if !reflect.DeepEqual(deleted, []string{"fab1"}) {
		t.Fatalf("deleted = %v, want [fab1] only (configured fab0 must stay; deconfigured fab1 must be swept)", deleted)
	}
}

// TestOnXSKBoundReconcilesActiveConfigAfterFabricChange_19150 is the #19150
// acceptance cell: a changed fabric is committed between the first apply and
// OnXSKBound; when OnXSKBound fires it MUST reconcile from the NEW active
// config (not the stale first-apply capture) and keep the #9813 vrf-mgmt bind.
//
// FAIL-ON-REVERT: capturing deferredOverlays at the first apply replays fab0 on
// ge-0-0-0 (10.99.0.1/24) instead of the newly committed config.
func TestOnXSKBoundReconcilesActiveConfigAfterFabricChange_19150(t *testing.T) {
	const initialFab0 = "set chassis cluster cluster-id 1\n" +
		"set chassis cluster authentication-key test-cluster-psk-19150\n" +
		"set interfaces ge-0/0/0 unit 0 family inet address 10.99.0.254/24\n" +
		"set interfaces fab0 fabric-options member-interfaces ge-0/0/0\n" +
		"set interfaces fab0 unit 0 family inet address 10.99.0.1/24\n"

	t.Run("ReplacedWithFab1", func(t *testing.T) {
		d, dp, ops := newStorePreBindDaemon19150(t, initialFab0)

		var mu sync.Mutex
		var calls []recordedFabricEnsure19150
		prevEnsure := fabricEnsureFn
		fabricEnsureFn = func(parent, name string, addrs []string, mtu int) error {
			mu.Lock()
			calls = append(calls, recordedFabricEnsure19150{
				parent: parent, name: name, addrs: append([]string(nil), addrs...), mtu: mtu,
			})
			mu.Unlock()
			ops.links[name] = &netlink.IPVlan{LinkAttrs: netlink.LinkAttrs{
				Name: name, Index: 11, Flags: net.FlagUp, MasterIndex: 0,
			}}
			return nil
		}
		t.Cleanup(func() { fabricEnsureFn = prevEnsure })

		if err := d.applyFabricIPVLAN(d.store.ActiveConfig()); err != nil {
			t.Fatalf("first applyFabricIPVLAN: %v", err)
		}
		if dp.onBound == nil {
			t.Fatal("OnXSKBound callback was not registered on first pre-bind apply")
		}

		// Commit a changed fabric BEFORE XSK bind notifies: replace fab0 with fab1 on ge-0/0/1 + custom MTU.
		commitFabricSet19150(t, d.store,
			"set chassis cluster cluster-id 1\n"+
				"set chassis cluster authentication-key test-cluster-psk-19150\n"+
				"set interfaces ge-0/0/1 unit 0 family inet address 10.99.2.254/24\n"+
				"set interfaces fab1 mtu 9216\n"+
				"set interfaces fab1 fabric-options member-interfaces ge-0/0/1\n"+
				"set interfaces fab1 unit 0 family inet address 10.99.2.1/24\n")

		mu.Lock()
		calls = nil
		mu.Unlock()

		dp.onBound()

		mu.Lock()
		got := append([]recordedFabricEnsure19150(nil), calls...)
		mu.Unlock()

		want := []recordedFabricEnsure19150{{
			parent: "ge-0-0-1",
			name:   "fab1",
			addrs:  []string{"10.99.2.1/24"},
			mtu:    9216,
		}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("#19150: OnXSKBound reconciled %+v, want %+v (must re-read active config, not replay first-apply fab0)", got, want)
		}
		if bound := ops.bound(); !reflect.DeepEqual(bound, []string{"fab1->vrf-mgmt"}) {
			t.Fatalf("#9813/#19150: post-bind reconcile made VRF binds %v, want [fab1->vrf-mgmt]", bound)
		}
	})

	t.Run("UpdatedSameFabricParentAddrAndMTU", func(t *testing.T) {
		d, dp, ops := newStorePreBindDaemon19150(t, initialFab0)

		var mu sync.Mutex
		var calls []recordedFabricEnsure19150
		prevEnsure := fabricEnsureFn
		fabricEnsureFn = func(parent, name string, addrs []string, mtu int) error {
			mu.Lock()
			calls = append(calls, recordedFabricEnsure19150{
				parent: parent, name: name, addrs: append([]string(nil), addrs...), mtu: mtu,
			})
			mu.Unlock()
			ops.links[name] = &netlink.IPVlan{LinkAttrs: netlink.LinkAttrs{
				Name: name, Index: 10, Flags: net.FlagUp, MasterIndex: 0,
			}}
			return nil
		}
		t.Cleanup(func() { fabricEnsureFn = prevEnsure })

		if err := d.applyFabricIPVLAN(d.store.ActiveConfig()); err != nil {
			t.Fatalf("first applyFabricIPVLAN: %v", err)
		}
		if dp.onBound == nil {
			t.Fatal("OnXSKBound callback was not registered")
		}

		commitFabricSet19150(t, d.store,
			"set chassis cluster cluster-id 1\n"+
				"set chassis cluster authentication-key test-cluster-psk-19150\n"+
				"set interfaces ge-0/0/1 unit 0 family inet address 10.99.3.254/24\n"+
				"set interfaces fab0 mtu 9216\n"+
				"set interfaces fab0 fabric-options member-interfaces ge-0/0/1\n"+
				"set interfaces fab0 unit 0 family inet address 10.99.3.1/24\n")

		mu.Lock()
		calls = nil
		mu.Unlock()

		dp.onBound()

		mu.Lock()
		got := append([]recordedFabricEnsure19150(nil), calls...)
		mu.Unlock()

		want := []recordedFabricEnsure19150{{
			parent: "ge-0-0-1",
			name:   "fab0",
			addrs:  []string{"10.99.3.1/24"},
			mtu:    9216,
		}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("#19150: OnXSKBound reconciled %+v, want %+v", got, want)
		}
		if bound := ops.bound(); !reflect.DeepEqual(bound, []string{"fab0->vrf-mgmt"}) {
			t.Fatalf("#9813/#19150: post-bind reconcile made VRF binds %v, want [fab0->vrf-mgmt]", bound)
		}
	})

	t.Run("FabricRemovedBeforeBindDoesNotRecreate", func(t *testing.T) {
		d, dp, _ := newStorePreBindDaemon19150(t, initialFab0)

		var calls []string
		withFabricEnsure(t, func(parent, name string, addrs []string) error {
			calls = append(calls, parent+"/"+name)
			return nil
		})

		if err := d.applyFabricIPVLAN(d.store.ActiveConfig()); err != nil {
			t.Fatalf("first applyFabricIPVLAN: %v", err)
		}
		if dp.onBound == nil {
			t.Fatal("OnXSKBound callback was not registered")
		}

		// Drop all fabric interfaces before XSK binds (#8372 class).
		commitFabricSet19150(t, d.store,
			"set chassis cluster cluster-id 1\n"+
				"set chassis cluster authentication-key test-cluster-psk-19150\n"+
				"set interfaces ge-0/0/0 unit 0 family inet address 10.99.0.254/24\n")

		calls = nil
		dp.onBound()

		if len(calls) != 0 {
			t.Fatalf("#19150/#8372: OnXSKBound recreated deconfigured fabric(s) %v; want zero ensure calls", calls)
		}
	})
}

func TestOnXSKBoundSafetyAndConcurrency_19150(t *testing.T) {
	const initialFab0 = "set chassis cluster cluster-id 1\n" +
		"set chassis cluster authentication-key test-cluster-psk-19150\n" +
		"set interfaces ge-0/0/0 unit 0 family inet address 10.99.0.254/24\n" +
		"set interfaces fab0 fabric-options member-interfaces ge-0/0/0\n" +
		"set interfaces fab0 unit 0 family inet address 10.99.0.1/24\n"

	t.Run("NilDaemonAndNilStore", func(t *testing.T) {
		var calls atomic.Int32
		withFabricEnsure(t, func(string, string, []string) error { calls.Add(1); return nil })

		var nilD *Daemon
		nilD.reconcileFabricOverlaysAfterXSKBind()
		(&Daemon{}).reconcileFabricOverlaysAfterXSKBind()

		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 ensure calls for nil daemon/store, got %d", got)
		}
	})

	t.Run("NilActiveConfig", func(t *testing.T) {
		var calls atomic.Int32
		withFabricEnsure(t, func(string, string, []string) error { calls.Add(1); return nil })

		d, _, _ := newStorePreBindDaemon19150(t, "")
		if d.store.ActiveConfig() != nil {
			t.Fatal("fixture error: expected nil ActiveConfig before first commit")
		}
		d.reconcileFabricOverlaysAfterXSKBind()
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 ensure calls when ActiveConfig is nil, got %d", got)
		}
	})

	t.Run("FencedBackgroundApplies", func(t *testing.T) {
		var calls atomic.Int32
		withFabricEnsure(t, func(string, string, []string) error { calls.Add(1); return nil })

		d, _, _ := newStorePreBindDaemon19150(t, initialFab0)
		d.fenceBackgroundApplies()

		d.reconcileFabricOverlaysAfterXSKBind()
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 ensure calls after fenceBackgroundApplies, got %d", got)
		}
	})

	t.Run("CanceledBackgroundApplyContext", func(t *testing.T) {
		var calls atomic.Int32
		withFabricEnsure(t, func(string, string, []string) error { calls.Add(1); return nil })

		d, _, _ := newStorePreBindDaemon19150(t, initialFab0)
		d.backgroundApplyCancel()

		d.reconcileFabricOverlaysAfterXSKBind()
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 ensure calls after backgroundApplyCancel, got %d", got)
		}
	})

	t.Run("ResettingDaemon", func(t *testing.T) {
		var calls atomic.Int32
		withFabricEnsure(t, func(string, string, []string) error { calls.Add(1); return nil })

		d, _, _ := newStorePreBindDaemon19150(t, initialFab0)
		d.enterResetGeneration()

		d.reconcileFabricOverlaysAfterXSKBind()
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 ensure calls while daemon is resetting, got %d", got)
		}
	})

	t.Run("BootApplyCancelContextWriteDoesNotRaceOnXSKBound", func(t *testing.T) {
		d, dp, _ := newStorePreBindDaemon19150(t, initialFab0)

		var calls atomic.Int32
		withFabricEnsure(t, func(string, string, []string) error { calls.Add(1); return nil })

		if err := d.applyFabricIPVLAN(d.store.ActiveConfig()); err != nil {
			t.Fatalf("first applyFabricIPVLAN: %v", err)
		}
		calls.Store(0)

		// Simulate daemon_run.go:337 initializing d.applyCancelContext while
		// OnXSKBound fires during phase-7 startup: reconcileFabricOverlaysAfterXSKBind
		// must use the construction-time background-apply fence, never reading
		// d.applyCancelContext.
		done := make(chan struct{})
		t.Cleanup(func() { <-done })
		go func() {
			defer close(done)
			dp.onBound()
		}()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d.applyCancelContext = ctx
		<-done

		if got := calls.Load(); got != 1 {
			t.Fatalf("expected 1 post-bind reconcile call during boot, got %d", got)
		}
	})

	t.Run("SerializesWithApplySemAndSeesCommittedConfig", func(t *testing.T) {
		d, dp, _ := newStorePreBindDaemon19150(t, initialFab0)

		var mu sync.Mutex
		var calls []string
		withFabricEnsure(t, func(parent, name string, addrs []string) error {
			mu.Lock()
			calls = append(calls, parent+"/"+name)
			mu.Unlock()
			return nil
		})

		if err := d.applyFabricIPVLAN(d.store.ActiveConfig()); err != nil {
			t.Fatalf("first applyFabricIPVLAN: %v", err)
		}
		mu.Lock()
		calls = nil
		mu.Unlock()

		// Hold applySem to simulate an in-flight apply while OnXSKBound fires.
		if err := d.applySem.Acquire(context.Background(), 1); err != nil {
			t.Fatalf("acquire applySem: %v", err)
		}
		var releaseOnce sync.Once
		releaseSem := func() { releaseOnce.Do(func() { d.applySem.Release(1) }) }
		done := make(chan struct{})
		// Registered AFTER withFabricEnsure so LIFO cleanup always joins the
		// goroutine before restoring fabricEnsureFn, even on a failure path.
		t.Cleanup(func() {
			d.fenceBackgroundApplies()
			releaseSem()
			<-done
		})
		go func() {
			defer close(done)
			dp.onBound()
		}()

		// Give the callback goroutine time to block on applySem, then verify it
		// has not run while applySem is held.
		time.Sleep(25 * time.Millisecond)
		mu.Lock()
		midCalls := len(calls)
		mu.Unlock()
		if midCalls != 0 {
			t.Fatalf("OnXSKBound ran %d ensure call(s) while applySem was held", midCalls)
		}

		// Commit a new fabric before releasing applySem.
		commitFabricSet19150(t, d.store,
			"set chassis cluster cluster-id 1\n"+
				"set chassis cluster authentication-key test-cluster-psk-19150\n"+
				"set interfaces ge-0/0/1 unit 0 family inet address 10.99.4.254/24\n"+
				"set interfaces fab1 fabric-options member-interfaces ge-0/0/1\n"+
				"set interfaces fab1 unit 0 family inet address 10.99.4.1/24\n")
		releaseSem()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("OnXSKBound did not complete after applySem release")
		}

		mu.Lock()
		got := append([]string(nil), calls...)
		mu.Unlock()
		if !reflect.DeepEqual(got, []string{"ge-0-0-1/fab1"}) {
			t.Fatalf("OnXSKBound calls after applySem release = %v, want [ge-0-0-1/fab1]", got)
		}
	})

	t.Run("AbortsApplySemWaitOnFenceBackgroundApplies", func(t *testing.T) {
		var calls atomic.Int32
		withFabricEnsure(t, func(string, string, []string) error { calls.Add(1); return nil })

		d, _, _ := newStorePreBindDaemon19150(t, initialFab0)

		if err := d.applySem.Acquire(context.Background(), 1); err != nil {
			t.Fatalf("acquire applySem: %v", err)
		}
		var releaseOnce sync.Once
		releaseSem := func() { releaseOnce.Do(func() { d.applySem.Release(1) }) }
		done := make(chan struct{})
		// Registered AFTER withFabricEnsure so LIFO cleanup always unblocks
		// and joins the goroutine before restoring fabricEnsureFn.
		t.Cleanup(func() {
			d.fenceBackgroundApplies()
			releaseSem()
			<-done
		})
		go func() {
			defer close(done)
			d.reconcileFabricOverlaysAfterXSKBind()
		}()

		time.Sleep(20 * time.Millisecond)
		d.fenceBackgroundApplies()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("reconcileFabricOverlaysAfterXSKBind did not abort applySem wait on fenceBackgroundApplies")
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 ensure calls after fenced wait, got %d", got)
		}
	})
}
