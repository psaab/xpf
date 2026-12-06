package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// #19561: SO_BINDTODEVICE-scoped web-management legs resolve the VRF name to
// its kernel ifindex at bind time. Deleting and re-creating the VRF device
// under the same name produces a new ifindex while leaving the old socket
// open in LISTEN on the dead ifindex. These cells pin the pkg/api half:
// recording bound ifindex, stale-ifindex detection, non-adoption in
// reconcileLegsLocked, retry-debt retention on bind/cert failure, transient
// error non-bounce, unknown-index recovery, and unscoped control.

type fakeVRFIfIndexTable19561 struct {
	mu      sync.Mutex
	indices map[string]int
	errs    map[string]error
	lookups atomic.Int64
}

func newFakeVRFIfIndexTable19561(initial map[string]int) *fakeVRFIfIndexTable19561 {
	cp := make(map[string]int, len(initial))
	for k, v := range initial {
		cp[k] = v
	}
	return &fakeVRFIfIndexTable19561{
		indices: cp,
		errs:    make(map[string]error),
	}
}

func (f *fakeVRFIfIndexTable19561) lookup(device string) (int, bool, error) {
	f.lookups.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.errs[device]; ok && err != nil {
		return 0, false, err
	}
	idx, ok := f.indices[device]
	if !ok || idx <= 0 {
		return 0, false, nil
	}
	return idx, true, nil
}

func (f *fakeVRFIfIndexTable19561) set(device string, idx int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.errs, device)
	if idx <= 0 {
		delete(f.indices, device)
		return
	}
	f.indices[device] = idx
}

func (f *fakeVRFIfIndexTable19561) setErr(device string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.errs, device)
		return
	}
	f.errs[device] = err
}

func stubLoopbackListener19561(t *testing.T, onBind func(addr string) error) (func(string, string) (net.Listener, error), func(addr string) []*countingLn) {
	t.Helper()
	var mu sync.Mutex
	byAddr := make(map[string][]*countingLn)
	listen := func(_, addr string) (net.Listener, error) {
		if onBind != nil {
			if err := onBind(addr); err != nil {
				return nil, err
			}
		}
		ln := newCountingLn()
		mu.Lock()
		byAddr[addr] = append(byAddr[addr], ln)
		mu.Unlock()
		return ln, nil
	}
	get := func(addr string) []*countingLn {
		mu.Lock()
		defer mu.Unlock()
		out := make([]*countingLn, len(byAddr[addr]))
		copy(out, byAddr[addr])
		return out
	}
	return listen, get
}

// TestStaleVRFIfIndexForcesRebindAndRetiresDeadLeg19561 is the primary
// pkg/api RED-on-revert cell for #19561: deleting and re-creating vrf-mgmt
// under the same name (ifindex 77 -> 99) must surface as stale via
// StaleVRFLegs/StaleVRFDevices/HasStaleVRFBinding, prevent adoption in
// reconcileLegsLocked, bind a fresh socket recording ifindex 99, retire the
// dead-ifindex leg, and settle to a no-op on the next unchanged reconcile.
func TestStaleVRFIfIndexForcesRebindAndRetiresDeadLeg19561(t *testing.T) {
	const httpAddr = "192.0.2.5:80"
	const httpsAddr = "192.0.2.5:443"
	table := newFakeVRFIfIndexTable19561(map[string]int{"vrf-mgmt": 77})
	listen, bound := stubLoopbackListener19561(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Config{
		Addr:                httpAddr,
		HTTPSAddr:           httpsAddr,
		TLS:                 true,
		TLSSelfSignedDir:    t.TempDir(),
		ListenFunc:          listen,
		BindDevices:         map[string]string{httpAddr: "vrf-mgmt", httpsAddr: "vrf-mgmt"},
		BindDeviceIfIndexFn: table.lookup,
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { cancel(); s.Wait() }()

	s.lifeMu.Lock()
	gotHTTPIdx := s.legIfIndexLocked(httpAddr)
	gotHTTPSIdx := s.legIfIndexLocked(httpsAddr)
	s.lifeMu.Unlock()
	if gotHTTPIdx != 77 || gotHTTPSIdx != 77 {
		t.Fatalf("recorded ifindexes after Start = (%d, %d), want (77, 77)", gotHTTPIdx, gotHTTPSIdx)
	}
	if s.HasStaleVRFBinding("") {
		t.Fatal("freshly bound legs reported stale before VRF change")
	}

	// Control: unchanged ifindex adopts both legs with zero new binds.
	if err := s.ReconcileHTTPAddrs([]string{httpAddr}); err != nil {
		t.Fatalf("unchanged HTTP reconcile: %v", err)
	}
	if err := s.ReconcileHTTPSAddrs(true, []string{httpsAddr}); err != nil {
		t.Fatalf("unchanged HTTPS reconcile: %v", err)
	}
	if len(bound(httpAddr)) != 1 || len(bound(httpsAddr)) != 1 {
		t.Fatalf("unchanged reconcile bounced healthy legs: http=%d https=%d, want 1/1",
			len(bound(httpAddr)), len(bound(httpsAddr)))
	}

	// Delete vrf-mgmt: confirmed absent must report stale on both planes.
	table.set("vrf-mgmt", 0)
	staleHTTP, staleHTTPS := s.StaleVRFLegs()
	if len(staleHTTP) != 1 || staleHTTP[0] != httpAddr || len(staleHTTPS) != 1 || staleHTTPS[0] != httpsAddr {
		t.Fatalf("StaleVRFLegs while vrf-mgmt absent = (%v, %v), want ([%s], [%s])",
			staleHTTP, staleHTTPS, httpAddr, httpsAddr)
	}
	if !s.HasStaleVRFBinding("vrf-mgmt") || s.HasStaleVRFBinding("vrf-other") {
		t.Fatalf("HasStaleVRFBinding(vrf-mgmt)=%v, (vrf-other)=%v; want true, false",
			s.HasStaleVRFBinding("vrf-mgmt"), s.HasStaleVRFBinding("vrf-other"))
	}
	if devs := s.StaleVRFDevices(); len(devs) != 1 || devs[0] != "vrf-mgmt" {
		t.Fatalf("StaleVRFDevices = %v, want [vrf-mgmt]", devs)
	}

	// Re-create vrf-mgmt at new ifindex 99 under the same device name.
	table.set("vrf-mgmt", 99)
	if !s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatal("HasStaleVRFBinding false after vrf-mgmt recreated at ifindex 99")
	}

	// Reconcile both planes: must NOT adopt dead-ifindex legs; must rebind and record 99.
	if err := s.ReconcileHTTPAddrs([]string{httpAddr}); err != nil {
		t.Fatalf("reconcile HTTP after VRF recreate: %v", err)
	}
	if err := s.ReconcileHTTPSAddrs(true, []string{httpsAddr}); err != nil {
		t.Fatalf("reconcile HTTPS after VRF recreate: %v", err)
	}
	if len(bound(httpAddr)) != 2 || len(bound(httpsAddr)) != 2 {
		t.Fatalf("reconcile after VRF recreate binds = (http=%d, https=%d), want (2, 2)",
			len(bound(httpAddr)), len(bound(httpsAddr)))
	}
	waitCountingLnClosed19561(t, bound(httpAddr)[0], "retired HTTP dead-ifindex listener")
	waitCountingLnClosed19561(t, bound(httpsAddr)[0], "retired HTTPS dead-ifindex listener")
	s.lifeMu.Lock()
	gotHTTPIdx = s.legIfIndexLocked(httpAddr)
	gotHTTPSIdx = s.legIfIndexLocked(httpsAddr)
	s.lifeMu.Unlock()
	if gotHTTPIdx != 99 || gotHTTPSIdx != 99 {
		t.Fatalf("recorded ifindexes after rebind = (%d, %d), want (99, 99)", gotHTTPIdx, gotHTTPSIdx)
	}
	if s.HasStaleVRFBinding("") {
		t.Fatalf("legs still reported stale after rebind to ifindex 99: %v", s.StaleVRFDevices())
	}

	// Settled: subsequent reconcile with unchanged ifindex 99 is a no-op.
	if err := s.ReconcileHTTPAddrs([]string{httpAddr}); err != nil {
		t.Fatalf("post-rebind HTTP reconcile: %v", err)
	}
	if err := s.ReconcileHTTPSAddrs(true, []string{httpsAddr}); err != nil {
		t.Fatalf("post-rebind HTTPS reconcile: %v", err)
	}
	if len(bound(httpAddr)) != 2 || len(bound(httpsAddr)) != 2 {
		t.Fatalf("post-rebind reconcile bounced legs: http=%d https=%d, want 2/2",
			len(bound(httpAddr)), len(bound(httpsAddr)))
	}
}

// TestUnscopedLegsNeverVRFStaleAndZeroLookups19561 is the non-VRF control:
// unscoped legs (device == "") record ifindex 0, perform zero VRF lookups,
// and are never treated as VRF-stale or bounced.
func TestUnscopedLegsNeverVRFStaleAndZeroLookups19561(t *testing.T) {
	const addr = "10.0.1.10:80"
	table := newFakeVRFIfIndexTable19561(map[string]int{"vrf-mgmt": 77})
	listen, bound := stubLoopbackListener19561(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Config{
		Addr:                addr,
		ListenFunc:          listen,
		BindDeviceIfIndexFn: table.lookup,
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { cancel(); s.Wait() }()

	if s.HasStaleVRFBinding("") || s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatal("unscoped leg reported VRF-stale")
	}
	if err := s.ReconcileHTTPAddrs([]string{addr}); err != nil {
		t.Fatalf("ReconcileHTTPAddrs: %v", err)
	}
	if len(bound(addr)) != 1 {
		t.Fatalf("unscoped leg was rebound (%d binds), want 1", len(bound(addr)))
	}
	if got := table.lookups.Load(); got != 0 {
		t.Fatalf("unscoped server performed %d VRF lookups, want 0", got)
	}
}

// TestTransientLookupErrorDoesNotBounceHealthyVRFLeg19561 pins the #17686
// discipline for web-management: a transient lookup error is not evidence of
// VRF deletion/re-creation and must neither mark the leg stale nor bounce it.
func TestTransientLookupErrorDoesNotBounceHealthyVRFLeg19561(t *testing.T) {
	const addr = "192.0.2.5:80"
	table := newFakeVRFIfIndexTable19561(map[string]int{"vrf-mgmt": 77})
	listen, bound := stubLoopbackListener19561(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Config{
		Addr:                addr,
		ListenFunc:          listen,
		BindDevices:         map[string]string{addr: "vrf-mgmt"},
		BindDeviceIfIndexFn: table.lookup,
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { cancel(); s.Wait() }()

	table.setErr("vrf-mgmt", errors.New("transient netlink dump interrupted"))
	if s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatal("transient lookup error marked healthy leg stale")
	}
	if err := s.ReconcileHTTPAddrs([]string{addr}); err != nil {
		t.Fatalf("reconcile during transient error: %v", err)
	}
	if len(bound(addr)) != 1 {
		t.Fatalf("transient lookup error bounced healthy leg: binds=%d, want 1", len(bound(addr)))
	}
}

// TestFailedVRFRebindRetainsOldIfIndexRetryDebt19561 pins that a failed
// bind OR failed TLS cert plan during stale-ifindex recovery retains both the
// previous leg and its stale recorded ifindex so retry debt stays alive until
// a subsequent reconcile succeeds (#7041/#17812/#19561).
func TestFailedVRFRebindRetainsOldIfIndexRetryDebt19561(t *testing.T) {
	const addr = "192.0.2.5:443"
	table := newFakeVRFIfIndexTable19561(map[string]int{"vrf-mgmt": 77})
	var failBind atomic.Bool
	listen, bound := stubLoopbackListener19561(t, func(string) error {
		if failBind.Load() {
			return errors.New("injected ENODEV bind failure")
		}
		return nil
	})

	tlsDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Config{
		HTTPSAddr:           addr,
		TLS:                 true,
		TLSSelfSignedDir:    tlsDir,
		ListenFunc:          listen,
		BindDevices:         map[string]string{addr: "vrf-mgmt"},
		BindDeviceIfIndexFn: table.lookup,
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { cancel(); s.Wait() }()

	// Recreate vrf-mgmt at 99, but fail the bind first.
	table.set("vrf-mgmt", 99)
	failBind.Store(true)
	if err := s.ReconcileHTTPSAddrs(true, []string{addr}); err == nil {
		t.Fatal("expected bind error while failBind is set")
	}
	s.lifeMu.Lock()
	gotIdx := s.legIfIndexLocked(addr)
	s.lifeMu.Unlock()
	if gotIdx != 77 || !s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatalf("failed bind lost stale retry debt: recordedIdx=%d stale=%v, want 77/true",
			gotIdx, s.HasStaleVRFBinding("vrf-mgmt"))
	}

	// Next allow bind, but break the self-signed cert dir so planHTTPSLeg fails.
	failBind.Store(false)
	savedDir := tlsDir + "-saved"
	if err := os.Rename(tlsDir, savedDir); err != nil {
		t.Fatalf("rename tlsDir: %v", err)
	}
	if err := os.WriteFile(tlsDir, []byte("not a dir"), 0o600); err != nil {
		t.Fatalf("block tlsDir: %v", err)
	}
	restoreDir := func() {
		_ = os.Remove(tlsDir)
		_ = os.Rename(savedDir, tlsDir)
	}
	t.Cleanup(restoreDir)
	if err := s.ReconcileHTTPSAddrs(true, []string{addr}); err == nil {
		t.Fatal("expected cert-plan failure with blocked tlsDir")
	}
	s.lifeMu.Lock()
	gotIdx = s.legIfIndexLocked(addr)
	s.lifeMu.Unlock()
	if gotIdx != 77 || !s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatalf("cert-plan failure advanced recorded ifindex: idx=%d stale=%v, want 77/true",
			gotIdx, s.HasStaleVRFBinding("vrf-mgmt"))
	}
	if got := bound(addr)[1].closeCount(); got != 1 {
		t.Fatalf("candidate socket on cert-plan failure closed %d times, want 1", got)
	}

	// Restore cert dir: retry succeeds and updates ifindex to 99.
	restoreDir()
	if err := s.ReconcileHTTPSAddrs(true, []string{addr}); err != nil {
		t.Fatalf("retry after cert recovery: %v", err)
	}
	s.lifeMu.Lock()
	gotIdx = s.legIfIndexLocked(addr)
	s.lifeMu.Unlock()
	if gotIdx != 99 || s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatalf("after successful retry: idx=%d stale=%v, want 99/false",
			gotIdx, s.HasStaleVRFBinding("vrf-mgmt"))
	}
}

// TestUnknownBoundIfIndexRebindsOnceLiveVRFAppears19561 pins that if a scoped
// leg recorded ifindex 0 (e.g. transient lookup failure at bind time), the
// first observable live VRF ifindex triggers one rebind to establish an
// authoritative index so future re-creates are detectable (#17686/#19561).
func TestUnknownBoundIfIndexRebindsOnceLiveVRFAppears19561(t *testing.T) {
	const addr = "192.0.2.5:80"
	table := newFakeVRFIfIndexTable19561(nil)
	table.setErr("vrf-mgmt", errors.New("transient startup lookup failure"))
	listen, bound := stubLoopbackListener19561(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Config{
		Addr:                addr,
		ListenFunc:          listen,
		BindDevices:         map[string]string{addr: "vrf-mgmt"},
		BindDeviceIfIndexFn: table.lookup,
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { cancel(); s.Wait() }()

	s.lifeMu.Lock()
	gotIdx := s.legIfIndexLocked(addr)
	s.lifeMu.Unlock()
	if gotIdx != 0 {
		t.Fatalf("recorded ifindex after transient lookup failure = %d, want 0", gotIdx)
	}

	// Live VRF becomes observable at 88 -> must detect stale and rebind once.
	table.set("vrf-mgmt", 88)
	if !s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatal("unknown recorded ifindex did not report stale when live VRF 88 became observable")
	}
	if err := s.ReconcileHTTPAddrs([]string{addr}); err != nil {
		t.Fatalf("ReconcileHTTPAddrs: %v", err)
	}
	if len(bound(addr)) != 2 {
		t.Fatalf("binds after unknown-index recovery = %d, want 2", len(bound(addr)))
	}
	s.lifeMu.Lock()
	gotIdx = s.legIfIndexLocked(addr)
	s.lifeMu.Unlock()
	if gotIdx != 88 || s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatalf("after unknown-index recovery: idx=%d stale=%v, want 88/false",
			gotIdx, s.HasStaleVRFBinding("vrf-mgmt"))
	}
}

// TestReconcileOnlyRebindsStaleVRFPlaneLeavingSiblingUntouched19561 verifies
// per-VRF isolation: recreating vrf-mgmt marks only the vrf-mgmt leg stale
// and leaves an unscoped or tenant-VRF leg untouched without a bounce.
func TestReconcileOnlyRebindsStaleVRFPlaneLeavingSiblingUntouched19561(t *testing.T) {
	const mgmtAddr = "192.0.2.5:80"
	const tenantAddr = "10.0.1.10:80"
	table := newFakeVRFIfIndexTable19561(map[string]int{"vrf-mgmt": 77, "vrf-blue": 50})
	listen, bound := stubLoopbackListener19561(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Config{
		Addrs:               []string{mgmtAddr, tenantAddr},
		ListenFunc:          listen,
		BindDevices:         map[string]string{mgmtAddr: "vrf-mgmt", tenantAddr: "vrf-blue"},
		BindDeviceIfIndexFn: table.lookup,
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { cancel(); s.Wait() }()

	// Only vrf-mgmt is recreated (77 -> 99); vrf-blue stays at 50.
	table.set("vrf-mgmt", 99)
	staleHTTP, _ := s.StaleVRFLegs()
	if len(staleHTTP) != 1 || staleHTTP[0] != mgmtAddr {
		t.Fatalf("StaleVRFLegs = %v, want only [%s]", staleHTTP, mgmtAddr)
	}
	if err := s.ReconcileHTTPAddrs([]string{mgmtAddr, tenantAddr}); err != nil {
		t.Fatalf("ReconcileHTTPAddrs: %v", err)
	}
	if len(bound(mgmtAddr)) != 2 {
		t.Fatalf("mgmtAddr binds = %d, want 2 (rebound)", len(bound(mgmtAddr)))
	}
	if len(bound(tenantAddr)) != 1 {
		t.Fatalf("healthy vrf-blue sibling was bounced: binds = %d, want 1", len(bound(tenantAddr)))
	}
}

func waitCountingLnClosed19561(t *testing.T, ln *countingLn, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ln.closeCount() >= 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s closeCount = %d, want >= 1", what, ln.closeCount())
}

// TestUnknownBoundIfIndexNoEADDRINUSELivelock19561 pins the Seat-1 MAJOR-1
// fix: when a live scoped leg recorded ifindex 0 (e.g. startup lookup failed
// and the listener does not expose SO_BINDTOIFINDEX) and the underlying socket
// still occupies the exact same (ip, port, live VRF ifindex), make-before-break
// collides EADDRINUSE. Reconcile must break the livelock by retiring and
// closing the displaced listener, retrying once, binding a fresh socket, and
// recording the authoritative live ifindex.
func TestUnknownBoundIfIndexNoEADDRINUSELivelock19561(t *testing.T) {
	const addr = "192.0.2.5:80"
	table := newFakeVRFIfIndexTable19561(nil)
	table.setErr("vrf-mgmt", errors.New("transient startup lookup failure"))

	var mu sync.Mutex
	var open *countingLn
	var all []*countingLn
	listen := func(_, bindAddr string) (net.Listener, error) {
		mu.Lock()
		defer mu.Unlock()
		if open != nil && open.closeCount() == 0 {
			return nil, fmt.Errorf("listen tcp %s: bind: address already in use", bindAddr)
		}
		ln := newCountingLn()
		open = ln
		all = append(all, ln)
		return ln, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Config{
		Addr:                addr,
		ListenFunc:          listen,
		BindDevices:         map[string]string{addr: "vrf-mgmt"},
		BindDeviceIfIndexFn: table.lookup,
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { cancel(); s.Wait() }()

	// VRF becomes observable at 88; factory enforces EADDRINUSE while first ln is open.
	table.set("vrf-mgmt", 88)
	if err := s.ReconcileHTTPAddrs([]string{addr}); err != nil {
		t.Fatalf("unknown-index recovery livelocked on EADDRINUSE: %v", err)
	}
	mu.Lock()
	binds := len(all)
	first := all[0]
	mu.Unlock()
	if binds != 2 {
		t.Fatalf("binds after EADDRINUSE recovery = %d, want 2", binds)
	}
	waitCountingLnClosed19561(t, first, "displaced unknown-index listener")
	s.lifeMu.Lock()
	gotIdx := s.legIfIndexLocked(addr)
	s.lifeMu.Unlock()
	if gotIdx != 88 || s.HasStaleVRFBinding("vrf-mgmt") {
		t.Fatalf("after EADDRINUSE recovery: idx=%d stale=%v, want 88/false",
			gotIdx, s.HasStaleVRFBinding("vrf-mgmt"))
	}
}

// TestPlaneDisablePrunesLegVRFRecords19561 pins that disabling a plane
// (ReconcileHTTPAddrs(nil)) prunes its legDevices and legIfIndexes entries
// while preserving the surviving sibling plane's entries.
func TestPlaneDisablePrunesLegVRFRecords19561(t *testing.T) {
	const httpAddr = "192.0.2.5:80"
	const httpsAddr = "192.0.2.5:443"
	table := newFakeVRFIfIndexTable19561(map[string]int{"vrf-mgmt": 77})
	listen, _ := stubLoopbackListener19561(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Config{
		Addr:                httpAddr,
		HTTPSAddr:           httpsAddr,
		TLS:                 true,
		TLSSelfSignedDir:    t.TempDir(),
		ListenFunc:          listen,
		BindDevices:         map[string]string{httpAddr: "vrf-mgmt", httpsAddr: "vrf-mgmt"},
		BindDeviceIfIndexFn: table.lookup,
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { cancel(); s.Wait() }()

	if err := s.ReconcileHTTPAddrs(nil); err != nil {
		t.Fatalf("disable HTTP plane: %v", err)
	}
	s.lifeMu.Lock()
	httpDev := s.legDeviceLocked(httpAddr)
	httpIdx := s.legIfIndexLocked(httpAddr)
	httpsDev := s.legDeviceLocked(httpsAddr)
	httpsIdx := s.legIfIndexLocked(httpsAddr)
	s.lifeMu.Unlock()
	if httpDev != "" || httpIdx != 0 {
		t.Fatalf("disabled HTTP plane retained VRF record: dev=%q idx=%d, want empty/0", httpDev, httpIdx)
	}
	if httpsDev != "vrf-mgmt" || httpsIdx != 77 {
		t.Fatalf("disabling HTTP plane erased HTTPS record: dev=%q idx=%d, want vrf-mgmt/77", httpsDev, httpsIdx)
	}
}
