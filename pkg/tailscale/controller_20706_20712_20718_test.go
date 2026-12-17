package tailscale

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type countingControlClient20706 struct {
	inner               ControlClient
	registerCalls       atomic.Int32
	updateRouteCalls    atomic.Int32
	deregisterCalls     atomic.Int32
	failNextRoutes      atomic.Int32
	failNextDereg       atomic.Int32
	failAllRegister     atomic.Bool
	failAllRoutes       atomic.Bool
	failAllDereg        atomic.Bool
	blockRoutesUntilCtx atomic.Bool
	routeErrMsg         string
}

func (c *countingControlClient20706) Register(ctx context.Context, req RegisterRequest) (*MapResponse, error) {
	c.registerCalls.Add(1)
	if c.failAllRegister.Load() {
		return nil, errors.New("injected register failure")
	}
	return c.inner.Register(ctx, req)
}

func (c *countingControlClient20706) FetchMap(ctx context.Context, pubKeyHex string) (*MapResponse, error) {
	return c.inner.FetchMap(ctx, pubKeyHex)
}

func (c *countingControlClient20706) UpdateRoutes(ctx context.Context, req RouteUpdateRequest) (*MapResponse, error) {
	c.updateRouteCalls.Add(1)
	if c.blockRoutesUntilCtx.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if c.failAllRoutes.Load() || c.failNextRoutes.Add(-1) >= 0 {
		if !c.failAllRoutes.Load() && c.failNextRoutes.Load() < 0 {
			c.failNextRoutes.Store(0)
		}
		msg := c.routeErrMsg
		if msg == "" {
			msg = "injected route update failure"
		}
		return nil, errors.New(msg)
	}
	if c.failNextRoutes.Load() < 0 {
		c.failNextRoutes.Store(0)
	}
	return c.inner.UpdateRoutes(ctx, req)
}

func (c *countingControlClient20706) Deregister(ctx context.Context, pubKeyHex string) error {
	c.deregisterCalls.Add(1)
	if c.failAllDereg.Load() || c.failNextDereg.Add(-1) >= 0 {
		if !c.failAllDereg.Load() && c.failNextDereg.Load() < 0 {
			c.failNextDereg.Store(0)
		}
		return errors.New("injected deregister failure")
	}
	if c.failNextDereg.Load() < 0 {
		c.failNextDereg.Store(0)
	}
	return c.inner.Deregister(ctx, pubKeyHex)
}

type countingDataplane20718 struct {
	fakeDataplane
	releaseCalls atomic.Int32
}

func (d *countingDataplane20718) TailscaleClaim(req dpuserspace.TailscaleClaimRequest) (*dpuserspace.TailscaleStatusWire, error) {
	if req.Release {
		d.releaseCalls.Add(1)
	}
	return d.fakeDataplane.TailscaleClaim(req)
}

type countingRouteMgr20718 struct {
	fakeRouteMgr
	withdrawCalls atomic.Int32
}

func (r *countingRouteMgr20718) SyncTailscaleRoutes(iface, ri string, prefixes []netip.Prefix) error {
	if len(prefixes) == 0 {
		r.withdrawCalls.Add(1)
	}
	return r.fakeRouteMgr.SyncTailscaleRoutes(iface, ri, prefixes)
}

func registerObserver20706(t *testing.T, srv *LocalControlServer) (*HTTPControlClient, Key) {
	t.Helper()
	_, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cli := NewHTTPControlClient(srv.URL())
	if _, err := cli.Register(context.Background(), RegisterRequest{
		Hostname:     "observer",
		PublicKeyHex: pub.Hex(),
		Ephemeral:    true,
	}); err != nil {
		t.Fatal(err)
	}
	return cli, pub
}

func TestAdvertiseRouteFailureRetryViaActiveReconcile20706(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()
	obs, obsPub := registerObserver20706(t, srv)

	cc := &countingControlClient20706{inner: NewHTTPControlClient(srv.URL())}
	ctrl := NewController(
		WithDataplane(&fakeDataplane{}),
		WithRouteManager(&fakeRouteMgr{}),
		WithControlFactory(func(string) ControlClient { return cc }),
	)

	cfgA := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "gw-routes",
		LoginServer:     srv.URL(),
		StateDir:        filepath.Join(t.TempDir(), "state"),
		AdvertiseRoutes: []string{"10.10.0.0/24"},
		ListenPort:      41641,
	}
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}
	if ctrl.NeedsActiveReconcile() {
		t.Fatal("expected NeedsActiveReconcile == false after clean initial reconcile")
	}
	regCountAfterInit := cc.registerCalls.Load()

	// Edit advertised routes A -> B and inject one UpdateRoutes failure.
	cfgB := cloneTailscaleConfig(cfgA)
	cfgB.AdvertiseRoutes = []string{"10.20.0.0/24"}
	cc.failNextRoutes.Store(1)
	if err := ctrl.Reconcile(ctx, cfgB, true); err == nil {
		t.Fatal("expected Reconcile error on failed UpdateRoutes")
	}
	if !ctrl.NeedsActiveReconcile() {
		t.Fatal("expected NeedsActiveReconcile == true after failed advertised-route update")
	}

	// RetryActiveReconcile converges routes to B without re-registering.
	if err := ctrl.RetryActiveReconcile(ctx); err != nil {
		t.Fatalf("RetryActiveReconcile: %v", err)
	}
	if cc.registerCalls.Load() != regCountAfterInit {
		t.Fatalf("registration count changed during route retry: got %d want %d", cc.registerCalls.Load(), regCountAfterInit)
	}
	if ctrl.NeedsActiveReconcile() {
		t.Fatal("expected NeedsActiveReconcile == false after successful route retry")
	}
	m, err := obs.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	wantB := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	if len(m.Peers) != 1 || !reflect.DeepEqual(m.Peers[0].AdvertisedRoutes, wantB) {
		t.Fatalf("observer sees %+v, want advertised routes %v", m.Peers, wantB)
	}

	// No-op equivalent edit (reordered/unmasked) keeps NeedsActiveReconcile == false.
	cfgBNoop := cloneTailscaleConfig(cfgB)
	cfgBNoop.AdvertiseRoutes = []string{"10.20.0.1/24"}
	if err := ctrl.Reconcile(ctx, cfgBNoop, true); err != nil {
		t.Fatalf("no-op Reconcile: %v", err)
	}
	if ctrl.NeedsActiveReconcile() {
		t.Fatal("expected NeedsActiveReconcile == false after no-op route edit")
	}
}

func TestLiveCoordinatorSwitchRetiresOldCoordinatorAndFencesReturn20712(t *testing.T) {
	ctx := context.Background()
	srvA := NewLocalControlServer("")
	defer srvA.Close()
	srvB := NewLocalControlServer("")
	defer srvB.Close()
	obsA, obsAPub := registerObserver20706(t, srvA)
	obsB, obsBPub := registerObserver20706(t, srvB)

	var mu sync.Mutex
	clients := map[string]*countingControlClient20706{}
	ctrl := NewController(
		WithDataplane(&fakeDataplane{}),
		WithRouteManager(&fakeRouteMgr{}),
		WithControlFactory(func(url string) ControlClient {
			cc := &countingControlClient20706{inner: NewHTTPControlClient(url)}
			mu.Lock()
			clients[url] = cc
			mu.Unlock()
			return cc
		}),
	)

	stateDir := filepath.Join(t.TempDir(), "state")
	cfgA := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "gw-switch",
		LoginServer:     srvA.URL(),
		StateDir:        stateDir,
		Ephemeral:       false,
		AdvertiseRoutes: []string{"10.30.0.0/24"},
		ListenPort:      41641,
	}
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("Reconcile A: %v", err)
	}

	// Switch live from A -> B: A's routes are withdrawn, B receives the registration and routes.
	cfgB := cloneTailscaleConfig(cfgA)
	cfgB.LoginServer = srvB.URL()
	if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
		t.Fatalf("Reconcile A->B: %v", err)
	}
	mA, err := obsA.FetchMap(ctx, obsAPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mA.Peers) != 1 || len(mA.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("old coordinator A still advertises stale routes after switch: %+v", mA.Peers)
	}
	mB, err := obsB.FetchMap(ctx, obsBPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mB.Peers) != 1 || len(mB.Peers[0].AdvertisedRoutes) != 1 {
		t.Fatalf("new coordinator B missing expected registration/routes: %+v", mB.Peers)
	}

	// Steady reconciles on B issue no extra deregistration on A or B.
	mu.Lock()
	clientA := clients[srvA.URL()]
	clientB := clients[srvB.URL()]
	mu.Unlock()
	deregABefore := clientA.deregisterCalls.Load()
	deregBBefore := clientB.deregisterCalls.Load()
	if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
		t.Fatalf("steady Reconcile B: %v", err)
	}
	if clientA.deregisterCalls.Load() != deregABefore || clientB.deregisterCalls.Load() != deregBBefore {
		t.Fatalf("steady reconcile on B issued unexpected deregistration: A=%d->%d B=%d->%d",
			deregABefore, clientA.deregisterCalls.Load(), deregBBefore, clientB.deregisterCalls.Load())
	}

	// Now fail B's retirement during a B->A switch; old coordinator cleanup is
	// tracked in HasPendingCoordCleanups WITHOUT setting NeedsActiveReconcile
	// (so STUN/SyncMap on healthy A are never starved!), and returning to B
	// fences the pending B cleanup ONLY after Register succeeds.
	clientB.failAllRoutes.Store(true)
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("Reconcile B->A while B unreachable: %v", err)
	}
	if ctrl.NeedsActiveReconcile() {
		t.Fatal("NeedsActiveReconcile must stay false when only old-coordinator cleanup is pending")
	}
	if !ctrl.HasPendingCoordCleanups() {
		t.Fatal("expected HasPendingCoordCleanups == true while old coordinator B cleanup is pending")
	}

	// Switch back to B while B cleanup is still pending: old pending cleanup for B MUST be fenced
	// after Register succeeds so it never withdraws the fresh registration on B once B recovers!
	clientB.failAllRoutes.Store(false)
	if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
		t.Fatalf("Reconcile back to B: %v", err)
	}
	if ctrl.HasPendingCoordCleanups() {
		t.Fatal("expected fenced pending cleanup for B cleared upon returning to B")
	}
	mB2, err := obsB.FetchMap(ctx, obsBPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mB2.Peers) != 1 || len(mB2.Peers[0].AdvertisedRoutes) != 1 {
		t.Fatalf("fenced cleanup clobbered fresh B routes: %+v", mB2.Peers)
	}
	// Ephemeral node switch A -> B deregisters from A completely.
	t.Run("ephemeral_switch_deregisters_old_coordinator", func(t *testing.T) {
		srvE1 := NewLocalControlServer("")
		defer srvE1.Close()
		srvE2 := NewLocalControlServer("")
		defer srvE2.Close()
		obsE1, obsE1Pub := registerObserver20706(t, srvE1)
		obsE2, obsE2Pub := registerObserver20706(t, srvE2)

		ctrlE := NewController(WithDataplane(&fakeDataplane{}), WithRouteManager(&fakeRouteMgr{}))
		cfgE1 := &config.TailscaleConfig{
			Interface:       "ts0",
			Hostname:        "gw-ephem-switch",
			LoginServer:     srvE1.URL(),
			Ephemeral:       true,
			AdvertiseRoutes: []string{"10.31.0.0/24"},
			ListenPort:      41641,
		}
		if err := ctrlE.Reconcile(ctx, cfgE1, true); err != nil {
			t.Fatalf("Reconcile E1: %v", err)
		}
		cfgE2 := cloneTailscaleConfig(cfgE1)
		cfgE2.LoginServer = srvE2.URL()
		if err := ctrlE.Reconcile(ctx, cfgE2, true); err != nil {
			t.Fatalf("Reconcile E1->E2: %v", err)
		}
		mE1, err := obsE1.FetchMap(ctx, obsE1Pub.Hex())
		if err != nil {
			t.Fatal(err)
		}
		if len(mE1.Peers) != 0 {
			t.Fatalf("ephemeral node not deregistered from old coordinator E1: %+v", mE1.Peers)
		}
		mE2, err := obsE2.FetchMap(ctx, obsE2Pub.Hex())
		if err != nil {
			t.Fatal(err)
		}
		if len(mE2.Peers) != 1 {
			t.Fatalf("ephemeral node missing on new coordinator E2: %+v", mE2.Peers)
		}
	})
}

func TestStopRemoteCleanupFailureRetainedRetriedAndFenced20718(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()
	obs, obsPub := registerObserver20706(t, srv)

	cc := &countingControlClient20706{
		inner:       NewHTTPControlClient(srv.URL()),
		routeErrMsg: "POST https://admin:secret123@control.example.test/routes failed\x1b[31m",
	}
	dp := &countingDataplane20718{}
	rm := &countingRouteMgr20718{}
	ctrl := NewController(
		WithDataplane(dp),
		WithRouteManager(rm),
		WithControlFactory(func(string) ControlClient { return cc }),
	)

	cfg := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "gw-stop-retry",
		LoginServer:     srv.URL(),
		StateDir:        filepath.Join(t.TempDir(), "state"),
		Ephemeral:       false,
		AdvertiseRoutes: []string{"10.40.0.0/24"},
		ListenPort:      41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// Coordinator rejects withdrawal during Stop while local DP + route releases succeed.
	cc.failAllRoutes.Store(true)
	err := ctrl.Stop(ctx)
	if err == nil {
		t.Fatal("expected Stop to return non-nil error when remote route withdrawal fails")
	}
	if strings.Contains(err.Error(), "secret123") || strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("Stop error was not sanitized: %q", err.Error())
	}
	if !ctrl.HasPendingRelease() {
		t.Fatal("expected HasPendingRelease == true while remote withdrawal is owed")
	}
	if dp.releaseCalls.Load() != 1 || rm.withdrawCalls.Load() != 1 {
		t.Fatalf("expected 1 local DP release and 1 local route withdrawal, got dp=%d rm=%d",
			dp.releaseCalls.Load(), rm.withdrawCalls.Load())
	}

	// Coordinator recovers; RetryPendingRelease finishes remote withdrawal without repeating local releases.
	cc.failAllRoutes.Store(false)
	if err := ctrl.RetryPendingRelease(ctx); err != nil {
		t.Fatalf("RetryPendingRelease: %v", err)
	}
	if ctrl.HasPendingRelease() {
		t.Fatal("expected HasPendingRelease == false after remote retry succeeded")
	}
	if dp.releaseCalls.Load() != 1 || rm.withdrawCalls.Load() != 1 {
		t.Fatalf("RetryPendingRelease repeated already-succeeded local releases: dp=%d rm=%d",
			dp.releaseCalls.Load(), rm.withdrawCalls.Load())
	}
	m, err := obs.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Peers) != 1 || len(m.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("expected remote routes withdrawn after RetryPendingRelease, got %+v", m.Peers)
	}

	// Now re-enable, fail Stop again, then start a replacement service BEFORE RetryPendingRelease:
	// the replacement service must fence stale remote cleanup.
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("re-enable Reconcile: %v", err)
	}
	cc.failAllRoutes.Store(true)
	if err := ctrl.Stop(ctx); err == nil {
		t.Fatal("expected second Stop error")
	}
	if !ctrl.HasPendingRelease() {
		t.Fatal("expected pending release after second Stop failure")
	}

	cc.failAllRoutes.Store(false)
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("replacement Reconcile: %v", err)
	}
	if ctrl.HasPendingRelease() {
		t.Fatal("expected HasPendingRelease == false after replacement service started")
	}
	if err := ctrl.RetryPendingRelease(ctx); err != nil {
		t.Fatalf("fenced RetryPendingRelease: %v", err)
	}
	m2, err := obs.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(m2.Peers) != 1 || len(m2.Peers[0].AdvertisedRoutes) != 1 {
		t.Fatalf("stale Stop cleanup clobbered replacement service routes: %+v", m2.Peers)
	}

	// Failed HA demotion followed by Stop inherits pending remote cleanup and retries it cleanly.
	cc.failAllRoutes.Store(true)
	if err := ctrl.Reconcile(ctx, cfg, false); err == nil {
		t.Fatal("expected demotion error while coordinator unreachable")
	}
	if !ctrl.HasPendingStandbyCleanup() {
		t.Fatal("expected pending standby cleanup after failed demotion")
	}
	if err := ctrl.Stop(ctx); err == nil {
		t.Fatal("expected Stop to surface retained remote cleanup failure after failed demotion")
	}
	if !ctrl.HasPendingRelease() {
		t.Fatal("expected HasPendingRelease == true after Stop inherited failed demotion cleanup")
	}
	cc.failAllRoutes.Store(false)
	if err := ctrl.RetryPendingRelease(ctx); err != nil {
		t.Fatalf("RetryPendingRelease after failed demotion+Stop: %v", err)
	}
	if ctrl.HasPendingRelease() {
		t.Fatal("expected HasPendingRelease == false after inherited demotion cleanup retried")
	}
	m3, err := obs.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(m3.Peers) != 1 || len(m3.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("expected routes withdrawn after inherited demotion+Stop retry, got %+v", m3.Peers)
	}
}

func TestCoordinatorSwitchBlackholeBudgetAndSyncMapDrain20712(t *testing.T) {
	ctx := context.Background()
	srvA := NewLocalControlServer("")
	defer srvA.Close()
	srvB := NewLocalControlServer("")
	defer srvB.Close()
	obsA, obsAPub := registerObserver20706(t, srvA)

	var mu sync.Mutex
	clients := map[string]*countingControlClient20706{}
	ctrl := NewController(
		WithDataplane(&fakeDataplane{}),
		WithRouteManager(&fakeRouteMgr{}),
		WithControlFactory(func(url string) ControlClient {
			cc := &countingControlClient20706{inner: NewHTTPControlClient(url)}
			mu.Lock()
			clients[url] = cc
			mu.Unlock()
			return cc
		}),
	)

	stateDir := filepath.Join(t.TempDir(), "state")
	cfgA := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "gw-blackhole",
		LoginServer:     srvA.URL(),
		StateDir:        stateDir,
		AdvertiseRoutes: []string{"10.50.0.0/24"},
		ListenPort:      41641,
	}
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("Reconcile A: %v", err)
	}
	mu.Lock()
	clientA := clients[srvA.URL()]
	mu.Unlock()

	// Blackhole A and switch A -> B with a bounded 600ms context:
	// 1) A's withdrawal is attempted ONCE (never double-attempted in reconcileOp).
	// 2) Healthy B still completes Register well within the remaining deadline.
	// 3) NeedsActiveReconcile stays false so STUN/SyncMap on B are never blocked.
	clientA.blockRoutesUntilCtx.Store(true)
	aCallsBefore := clientA.updateRouteCalls.Load()
	cfgB := cloneTailscaleConfig(cfgA)
	cfgB.LoginServer = srvB.URL()
	sctx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()
	if err := ctrl.Reconcile(sctx, cfgB, true); err != nil {
		t.Fatalf("Reconcile A->B with blackholed A failed: %v", err)
	}
	if got := clientA.updateRouteCalls.Load() - aCallsBefore; got != 1 {
		t.Fatalf("blackholed A UpdateRoutes attempts during switch = %d, want exactly 1", got)
	}
	if ctrl.NeedsActiveReconcile() {
		t.Fatal("NeedsActiveReconcile must stay false on healthy B despite unreachable A")
	}
	if !ctrl.HasPendingCoordCleanups() {
		t.Fatal("expected HasPendingCoordCleanups == true while A is unreachable")
	}

	// Once A recovers, periodic SyncMap on B automatically drains A without re-running B UpdateRoutes.
	mu.Lock()
	clientB := clients[srvB.URL()]
	mu.Unlock()
	bRoutesBefore := clientB.updateRouteCalls.Load()
	clientA.blockRoutesUntilCtx.Store(false)
	if err := ctrl.SyncMap(ctx); err != nil {
		t.Fatalf("SyncMap on B: %v", err)
	}
	if clientB.updateRouteCalls.Load() != bRoutesBefore {
		t.Fatalf("SyncMap unexpectedly re-ran UpdateRoutes on B")
	}
	if ctrl.HasPendingCoordCleanups() {
		t.Fatal("expected HasPendingCoordCleanups == false after SyncMap drained A")
	}
	mA, err := obsA.FetchMap(ctx, obsAPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mA.Peers) != 1 || len(mA.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("old coordinator A still advertises routes after SyncMap drain: %+v", mA.Peers)
	}
}

func TestCoordinatorSwitchWithSimultaneousIdentityChangeAndLateFence20712(t *testing.T) {
	ctx := context.Background()
	srvA := NewLocalControlServer("")
	defer srvA.Close()
	srvB := NewLocalControlServer("")
	defer srvB.Close()
	obsA, obsAPub := registerObserver20706(t, srvA)

	var mu sync.Mutex
	clients := map[string]*countingControlClient20706{}
	ctrl := NewController(
		WithDataplane(&fakeDataplane{}),
		WithRouteManager(&fakeRouteMgr{}),
		WithControlFactory(func(url string) ControlClient {
			cc := &countingControlClient20706{inner: NewHTTPControlClient(url)}
			mu.Lock()
			clients[url] = cc
			mu.Unlock()
			return cc
		}),
	)

	// Start persistent on A with stateDir1.
	cfgA := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "gw-id-switch",
		LoginServer:     srvA.URL(),
		StateDir:        filepath.Join(t.TempDir(), "state1"),
		AdvertiseRoutes: []string{"10.51.0.0/24"},
		ListenPort:      41641,
	}
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("Reconcile A: %v", err)
	}

	// Switch to B AND change StateDir (new identity!) simultaneously:
	// A MUST still be retired using the PREVIOUS node identity!
	cfgB := cloneTailscaleConfig(cfgA)
	cfgB.LoginServer = srvB.URL()
	cfgB.StateDir = filepath.Join(t.TempDir(), "state2")
	if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
		t.Fatalf("Reconcile A->B with StateDir change: %v", err)
	}
	mA, err := obsA.FetchMap(ctx, obsAPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mA.Peers) != 1 || len(mA.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("A routes not withdrawn during simultaneous coordinator+identity switch: %+v", mA.Peers)
	}

	// Now fail B's retirement while switching back to A with A's Register failing:
	// returning to B with a failed Register must NOT fence B's queued cleanup prematurely!
	mu.Lock()
	clientB := clients[srvB.URL()]
	mu.Unlock()
	clientB.failAllRoutes.Store(true)
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("Reconcile B->A: %v", err)
	}
	if !ctrl.HasPendingCoordCleanups() {
		t.Fatal("expected pending cleanup for B")
	}

	// Attempt to switch back to B while Register on B fails -> pending cleanup for B MUST survive!
	clientB.failAllRoutes.Store(false)
	ctrlFailB := func(url string) ControlClient {
		cc := &countingControlClient20706{inner: NewHTTPControlClient(url)}
		if url == srvB.URL() {
			cc.failAllRegister.Store(true)
		}
		return cc
	}
	ctrl.mu.Lock()
	ctrl.controlNewFn = ctrlFailB
	ctrl.mu.Unlock()
	if err := ctrl.Reconcile(ctx, cfgB, true); err == nil {
		t.Fatal("expected failed Register on B")
	}
	if !ctrl.HasPendingCoordCleanups() {
		t.Fatal("pending cleanup for B was prematurely fenced before Register succeeded")
	}
}

func TestPendingCoordAndReleasePreservedAcrossStopDemoteAndCrossCoordReplace20718(t *testing.T) {
	ctx := context.Background()
	srvA := NewLocalControlServer("")
	defer srvA.Close()
	srvB := NewLocalControlServer("")
	defer srvB.Close()
	obsA, obsAPub := registerObserver20706(t, srvA)

	var mu sync.Mutex
	clients := map[string]*countingControlClient20706{}
	var failNextRegOnB atomic.Bool
	ctrl := NewController(
		WithDataplane(&fakeDataplane{}),
		WithRouteManager(&fakeRouteMgr{}),
		WithControlFactory(func(url string) ControlClient {
			cc := &countingControlClient20706{inner: NewHTTPControlClient(url)}
			if url == srvB.URL() && failNextRegOnB.Load() {
				cc.failAllRegister.Store(true)
			}
			mu.Lock()
			clients[url] = cc
			mu.Unlock()
			return cc
		}),
	)

	stateDir := filepath.Join(t.TempDir(), "state")
	cfgA := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "gw-preserve",
		LoginServer:     srvA.URL(),
		StateDir:        stateDir,
		AdvertiseRoutes: []string{"10.52.0.0/24"},
		ListenPort:      41641,
	}
	cfgB := cloneTailscaleConfig(cfgA)
	cfgB.LoginServer = srvB.URL()

	// Scenario 1: A -> B with A failing, then Stop() -> A's cleanup survives in pendingRelease.
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("Reconcile A: %v", err)
	}
	mu.Lock()
	clientA := clients[srvA.URL()]
	mu.Unlock()
	clientA.failAllRoutes.Store(true)
	if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
		t.Fatalf("Reconcile A->B: %v", err)
	}
	if err := ctrl.Stop(ctx); err == nil {
		t.Fatal("expected Stop to report failed queued old-coordinator A cleanup")
	}
	if !ctrl.HasPendingRelease() {
		t.Fatal("expected HasPendingRelease == true for queued old-coordinator A cleanup after Stop")
	}

	// Scenario 2: While A is pendingRelease, a FAILED replacement Reconcile on B followed by
	// a second Stop() MUST still carry forward A's pending cleanup (not drop it!).
	failNextRegOnB.Store(true)
	if err := ctrl.Reconcile(ctx, cfgB, true); err == nil {
		t.Fatal("expected failed replacement Reconcile on B")
	}
	if err := ctrl.Stop(ctx); err == nil {
		t.Fatal("expected second Stop to keep surfacing A's pending remote cleanup")
	}
	if !ctrl.HasPendingRelease() {
		t.Fatal("A's pending remote cleanup was dropped after failed replacement + second Stop")
	}

	// Scenario 3: Replacement SUCCEEDS on DIFFERENT coordinator B -> A's pending cleanup
	// MUST transfer to pendingCoordCleanups (NOT be wiped/fenced!).
	failNextRegOnB.Store(false)
	if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
		t.Fatalf("replacement Reconcile on B: %v", err)
	}
	if !ctrl.HasPendingCoordCleanups() {
		t.Fatal("A's pending cleanup was wiped instead of preserved when replacing on different coordinator B")
	}

	// Scenario 4: Demote to standby on B while A is still pending -> A's cleanup moves to
	// standby cleanup (HasPendingStandbyCleanup == true) and drains once A recovers.
	if err := ctrl.Reconcile(ctx, cfgB, false); err == nil {
		t.Fatal("expected demotion to report A's still-failing cleanup")
	}
	if !ctrl.HasPendingStandbyCleanup() {
		t.Fatal("expected HasPendingStandbyCleanup == true for carried-forward A cleanup")
	}
	clientA.failAllRoutes.Store(false)
	if err := ctrl.RetryPendingStandbyCleanup(ctx); err != nil {
		t.Fatalf("RetryPendingStandbyCleanup: %v", err)
	}
	if ctrl.HasPendingStandbyCleanup() {
		t.Fatal("expected HasPendingStandbyCleanup == false after A recovered")
	}
	mA, err := obsA.FetchMap(ctx, obsAPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mA.Peers) != 1 || len(mA.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("A routes still stale after standby retry: %+v", mA.Peers)
	}
}

type trackedControlClient20712 struct {
	*countingControlClient20706
	mu            sync.Mutex
	closed        atomic.Bool
	nodePub       Key
	nodeKeyWrites int
}

func (c *trackedControlClient20712) Close() error {
	c.closed.Store(true)
	c.mu.Lock()
	c.nodePub.Zero()
	c.mu.Unlock()
	return nil
}

func (c *trackedControlClient20712) SetMachineKey(_, _ Key) {}

func (c *trackedControlClient20712) SetNodeKey(_, pub Key) {
	c.mu.Lock()
	c.nodePub = pub
	c.nodeKeyWrites++
	c.mu.Unlock()
}

func (c *trackedControlClient20712) UpdateRoutes(ctx context.Context, req RouteUpdateRequest) (*MapResponse, error) {
	if c.closed.Load() {
		return nil, errors.New("control client closed")
	}
	c.mu.Lock()
	pub := c.nodePub
	c.mu.Unlock()
	if !pub.IsZero() && pub.Hex() != req.PublicKeyHex {
		return nil, errors.New("control client key mismatch")
	}
	return c.countingControlClient20706.UpdateRoutes(ctx, req)
}

func TestDemotePromoteClientLifetimeAndIdentityPreservation20712(t *testing.T) {
	ctx := context.Background()

	t.Run("demote_unreachable_A_then_promote_B_keeps_ctrlA_open_and_drains", func(t *testing.T) {
		srvA := NewLocalControlServer("")
		defer srvA.Close()
		srvB := NewLocalControlServer("")
		defer srvB.Close()
		obsA, obsAPub := registerObserver20706(t, srvA)

		var mu sync.Mutex
		var clientsA []*trackedControlClient20712
		ctrl := NewController(
			WithDataplane(&fakeDataplane{}),
			WithRouteManager(&fakeRouteMgr{}),
			WithControlFactory(func(url string) ControlClient {
				tc := &trackedControlClient20712{
					countingControlClient20706: &countingControlClient20706{inner: NewHTTPControlClient(url)},
				}
				if url == srvA.URL() {
					mu.Lock()
					clientsA = append(clientsA, tc)
					mu.Unlock()
				}
				return tc
			}),
		)

		stateDir := filepath.Join(t.TempDir(), "state")
		cfgA := &config.TailscaleConfig{
			Interface:       "ts0",
			Hostname:        "gw-demote-promote-b",
			LoginServer:     srvA.URL(),
			StateDir:        stateDir,
			AdvertiseRoutes: []string{"10.60.0.0/24"},
			ListenPort:      41641,
		}
		if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
			t.Fatalf("Reconcile A: %v", err)
		}
		mu.Lock()
		ctrlA := clientsA[0]
		mu.Unlock()

		// Demote while A is unreachable -> ctrlA retained in pendingCleanup.
		ctrlA.failAllRoutes.Store(true)
		if err := ctrl.Reconcile(ctx, cfgA, false); err == nil {
			t.Fatal("expected demotion error while A unreachable")
		}
		if !ctrl.HasPendingStandbyCleanup() {
			t.Fatal("expected pending standby cleanup for A")
		}

		// Promote onto B: pendingCleanup hands ctrlA into pendingCoordCleanups;
		// ctrlA MUST NOT be closed/zeroized by the switch block!
		cfgB := cloneTailscaleConfig(cfgA)
		cfgB.LoginServer = srvB.URL()
		if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
			t.Fatalf("promote onto B: %v", err)
		}
		if ctrlA.closed.Load() {
			t.Fatal("ctrlA was prematurely closed/zeroized while still retained in pendingCoordCleanups")
		}
		if !ctrl.HasPendingCoordCleanups() {
			t.Fatal("expected A cleanup retained in pendingCoordCleanups after promoting onto B")
		}

		// Once A recovers, RetryPendingCoordCleanups drains A cleanly and closes ctrlA.
		ctrlA.failAllRoutes.Store(false)
		if err := ctrl.RetryPendingCoordCleanups(ctx); err != nil {
			t.Fatalf("RetryPendingCoordCleanups: %v", err)
		}
		if ctrl.HasPendingCoordCleanups() {
			t.Fatal("expected pendingCoordCleanups empty after draining A")
		}
		if !ctrlA.closed.Load() {
			t.Fatal("expected ctrlA closed after draining A")
		}
		mA, err := obsA.FetchMap(ctx, obsAPub.Hex())
		if err != nil {
			t.Fatal(err)
		}
		if len(mA.Peers) != 1 || len(mA.Peers[0].AdvertisedRoutes) != 0 {
			t.Fatalf("A routes not withdrawn after demote->promote-B drain: %+v", mA.Peers)
		}
	})

	t.Run("demote_unreachable_A_then_failed_promote_A_preserves_debt_for_stop", func(t *testing.T) {
		srvA := NewLocalControlServer("")
		defer srvA.Close()
		obsA, obsAPub := registerObserver20706(t, srvA)

		var mu sync.Mutex
		var clientsA []*trackedControlClient20712
		var failNewReg atomic.Bool
		ctrl := NewController(
			WithDataplane(&fakeDataplane{}),
			WithRouteManager(&fakeRouteMgr{}),
			WithControlFactory(func(url string) ControlClient {
				tc := &trackedControlClient20712{
					countingControlClient20706: &countingControlClient20706{inner: NewHTTPControlClient(url)},
				}
				if failNewReg.Load() {
					tc.failAllRegister.Store(true)
				}
				mu.Lock()
				clientsA = append(clientsA, tc)
				mu.Unlock()
				return tc
			}),
		)

		cfgA := &config.TailscaleConfig{
			Interface:       "ts0",
			Hostname:        "gw-demote-failpromote",
			LoginServer:     srvA.URL(),
			StateDir:        filepath.Join(t.TempDir(), "state"),
			AdvertiseRoutes: []string{"10.61.0.0/24"},
			ListenPort:      41641,
		}
		if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
			t.Fatalf("Reconcile A: %v", err)
		}
		mu.Lock()
		ctrlA := clientsA[0]
		mu.Unlock()

		// Demote while A is unreachable.
		ctrlA.failAllRoutes.Store(true)
		if err := ctrl.Reconcile(ctx, cfgA, false); err == nil {
			t.Fatal("expected demotion error")
		}

		// Promote back on A, but Register fails: A's owed withdrawal MUST NOT be
		// early-fenced before Register succeeds, so Stop() still reports & retains it!
		failNewReg.Store(true)
		if err := ctrl.Reconcile(ctx, cfgA, true); err == nil {
			t.Fatal("expected failed promote Register on A")
		}
		if ctrlA.closed.Load() {
			t.Fatal("ctrlA closed before replacement Register succeeded")
		}
		if err := ctrl.Stop(ctx); err == nil {
			t.Fatal("expected Stop to preserve and report A's owed withdrawal after failed promote")
		}
		if !ctrl.HasPendingRelease() {
			t.Fatal("expected HasPendingRelease == true after Stop")
		}

		ctrlA.failAllRoutes.Store(false)
		if err := ctrl.RetryPendingRelease(ctx); err != nil {
			t.Fatalf("RetryPendingRelease: %v", err)
		}
		mA, err := obsA.FetchMap(ctx, obsAPub.Hex())
		if err != nil {
			t.Fatal(err)
		}
		if len(mA.Peers) != 1 || len(mA.Peers[0].AdvertisedRoutes) != 0 {
			t.Fatalf("A routes not withdrawn after demote->failed-promote->Stop->Retry: %+v", mA.Peers)
		}
	})

	t.Run("demote_unreachable_A_P1_then_promote_A_P2_keeps_ctrlA_keys_and_withdraws_P1", func(t *testing.T) {
		srvA := NewLocalControlServer("")
		defer srvA.Close()
		obsA, obsAPub := registerObserver20706(t, srvA)

		var mu sync.Mutex
		var clientsA []*trackedControlClient20712
		ctrl := NewController(
			WithDataplane(&fakeDataplane{}),
			WithRouteManager(&fakeRouteMgr{}),
			WithControlFactory(func(url string) ControlClient {
				tc := &trackedControlClient20712{
					countingControlClient20706: &countingControlClient20706{inner: NewHTTPControlClient(url)},
				}
				mu.Lock()
				clientsA = append(clientsA, tc)
				mu.Unlock()
				return tc
			}),
		)

		cfgP1 := &config.TailscaleConfig{
			Interface:       "ts0",
			Hostname:        "gw-p1",
			LoginServer:     srvA.URL(),
			StateDir:        filepath.Join(t.TempDir(), "state1"),
			AdvertiseRoutes: []string{"10.62.0.0/24"},
			ListenPort:      41641,
		}
		if err := ctrl.Reconcile(ctx, cfgP1, true); err != nil {
			t.Fatalf("Reconcile P1: %v", err)
		}
		p1Pub, _ := ctrl.IdentityKeys()
		mu.Lock()
		ctrlP1 := clientsA[0]
		mu.Unlock()

		// Demote P1 while A is unreachable.
		ctrlP1.failAllRoutes.Store(true)
		if err := ctrl.Reconcile(ctx, cfgP1, false); err == nil {
			t.Fatal("expected demotion error for P1")
		}

		// Promote on the SAME server A with a NEW StateDir (distinct identity P2):
		// P1's client MUST NOT have its key overwritten with P2 or be dropped!
		cfgP2 := cloneTailscaleConfig(cfgP1)
		cfgP2.Hostname = "gw-p2"
		cfgP2.StateDir = filepath.Join(t.TempDir(), "state2")
		cfgP2.AdvertiseRoutes = []string{"10.63.0.0/24"}
		if err := ctrl.Reconcile(ctx, cfgP2, true); err != nil {
			t.Fatalf("Reconcile P2 on A: %v", err)
		}
		p2Pub, _ := ctrl.IdentityKeys()
		if p2Pub == p1Pub {
			t.Fatal("expected distinct identity P2")
		}
		if ctrlP1.closed.Load() {
			t.Fatal("ctrlP1 was prematurely closed while P1 withdrawal is still owed")
		}
		ctrlP1.mu.Lock()
		gotP1ClientKey := ctrlP1.nodePub
		ctrlP1.mu.Unlock()
		if gotP1ClientKey != p1Pub {
			t.Fatalf("ctrlP1 node key was overwritten to %s, want P1 %s", gotP1ClientKey.Short(), p1Pub.Short())
		}
		if !ctrl.HasPendingCoordCleanups() {
			t.Fatal("expected P1 withdrawal preserved in pendingCoordCleanups")
		}

		// Recover ctrlP1 and drain: P1's routes withdrawn while P2's routes stay live!
		ctrlP1.failAllRoutes.Store(false)
		if err := ctrl.RetryPendingCoordCleanups(ctx); err != nil {
			t.Fatalf("RetryPendingCoordCleanups: %v", err)
		}
		mA, err := obsA.FetchMap(ctx, obsAPub.Hex())
		if err != nil {
			t.Fatal(err)
		}
		foundP1, foundP2 := false, false
		for _, peer := range mA.Peers {
			switch peer.PublicKeyHex {
			case p1Pub.Hex():
				foundP1 = true
				if len(peer.AdvertisedRoutes) != 0 {
					t.Fatalf("P1 routes still advertised after P2 takeover drain: %+v", peer.AdvertisedRoutes)
				}
			case p2Pub.Hex():
				foundP2 = true
				if len(peer.AdvertisedRoutes) != 1 {
					t.Fatalf("P2 routes disturbed: %+v", peer.AdvertisedRoutes)
				}
			}
		}
		if !foundP1 || !foundP2 {
			t.Fatalf("expected both P1 and P2 visible on A, foundP1=%v foundP2=%v", foundP1, foundP2)
		}
	})

	t.Run("opportunistic_syncmap_backoff_and_explicit_retry_bypass", func(t *testing.T) {
		srvA := NewLocalControlServer("")
		defer srvA.Close()
		srvB := NewLocalControlServer("")
		defer srvB.Close()

		now := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
		var nowMu sync.Mutex
		var mu sync.Mutex
		clients := map[string]*countingControlClient20706{}
		ctrl := NewController(
			WithDataplane(&fakeDataplane{}),
			WithRouteManager(&fakeRouteMgr{}),
			WithControlFactory(func(url string) ControlClient {
				cc := &countingControlClient20706{inner: NewHTTPControlClient(url)}
				mu.Lock()
				clients[url] = cc
				mu.Unlock()
				return cc
			}),
		)
		ctrl.nowFn = func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}

		cfgA := &config.TailscaleConfig{
			Interface:       "ts0",
			Hostname:        "gw-backoff",
			LoginServer:     srvA.URL(),
			StateDir:        filepath.Join(t.TempDir(), "state"),
			AdvertiseRoutes: []string{"10.64.0.0/24"},
			ListenPort:      41641,
		}
		if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
			t.Fatalf("Reconcile A: %v", err)
		}
		mu.Lock()
		clientA := clients[srvA.URL()]
		mu.Unlock()
		clientA.failAllRoutes.Store(true)

		cfgB := cloneTailscaleConfig(cfgA)
		cfgB.LoginServer = srvB.URL()
		if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
			t.Fatalf("Reconcile A->B: %v", err)
		}
		callsAfterSwitch := clientA.updateRouteCalls.Load()

		// First SyncMap attempts A immediately (attempts: 0 -> 1, sets 10s backoff).
		if err := ctrl.SyncMap(ctx); err != nil {
			t.Fatalf("SyncMap 1: %v", err)
		}
		if got := clientA.updateRouteCalls.Load(); got != callsAfterSwitch+1 {
			t.Fatalf("first SyncMap A calls = %d, want %d", got, callsAfterSwitch+1)
		}

		// Second SyncMap 2s later MUST skip A due to 10s backoff (no stall!).
		nowMu.Lock()
		now = now.Add(2 * time.Second)
		nowMu.Unlock()
		if err := ctrl.SyncMap(ctx); err != nil {
			t.Fatalf("SyncMap 2: %v", err)
		}
		if got := clientA.updateRouteCalls.Load(); got != callsAfterSwitch+1 {
			t.Fatalf("backed-off SyncMap unexpectedly retried A: calls=%d want %d", got, callsAfterSwitch+1)
		}

		// Explicit RetryPendingCoordCleanups bypasses backoff immediately!
		clientA.failAllRoutes.Store(false)
		if err := ctrl.RetryPendingCoordCleanups(ctx); err != nil {
			t.Fatalf("explicit RetryPendingCoordCleanups: %v", err)
		}
		if ctrl.HasPendingCoordCleanups() {
			t.Fatal("expected pendingCoordCleanups cleared by explicit RetryPendingCoordCleanups")
		}
	})
}
