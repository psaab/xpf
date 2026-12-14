package tailscale

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type failingClaimDataplane struct {
	fakeDataplane
	failClaim atomic.Bool
}

func (f *failingClaimDataplane) TailscaleClaim(req dpuserspace.TailscaleClaimRequest) (*dpuserspace.TailscaleStatusWire, error) {
	if !req.Release && f.failClaim.Load() {
		return nil, errors.New("userspace dataplane helper not running")
	}
	return f.fakeDataplane.TailscaleClaim(req)
}

func TestRegisterSuccessThenClaimFailureStillDeregistersOnStop19624(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()

	// Observer peer to inspect coordinator map.
	_, obsPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	obsClient := NewHTTPControlClient(srv.URL())
	if _, err := obsClient.Register(ctx, RegisterRequest{
		Hostname:     "observer",
		PublicKeyHex: obsPub.Hex(),
		Ephemeral:    true,
	}); err != nil {
		t.Fatal(err)
	}

	dp := &failingClaimDataplane{}
	dp.failClaim.Store(true)
	ctrl := NewController(WithDataplane(dp))

	cfg := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "ephemeral-claim-fail",
		LoginServer:     srv.URL(),
		Ephemeral:       true,
		AdvertiseRoutes: []string{"10.88.0.0/24"},
		ListenPort:      41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err == nil {
		t.Fatal("expected Reconcile to return helper claim error")
	}

	// Coordinator accepted registration before helper claim failed.
	mBefore, err := obsClient.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mBefore.Peers) != 1 {
		t.Fatalf("expected ephemeral node registered on coordinator before Stop, got %+v", mBefore.Peers)
	}

	// Remove service before helper recovers: Stop MUST deregister the ephemeral node!
	if err := ctrl.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	mAfter, err := obsClient.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mAfter.Peers) != 0 {
		t.Fatalf("ephemeral node leaked on coordinator after Stop following claim failure: %+v", mAfter.Peers)
	}
}

func TestDemotionFailedRouteWithdrawalRetriesAndPromotionCancelsStale19625(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()

	_, obsPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	obsClient := NewHTTPControlClient(srv.URL())
	if _, err := obsClient.Register(ctx, RegisterRequest{
		Hostname:     "observer",
		PublicKeyHex: obsPub.Hex(),
		Ephemeral:    true,
	}); err != nil {
		t.Fatal(err)
	}

	fc := &faultControlClient{inner: NewHTTPControlClient(srv.URL())}
	dp := &fakeDataplane{}
	rm := &fakeRouteMgr{}
	ctrl := NewController(
		WithDataplane(dp),
		WithRouteManager(rm),
		WithControlFactory(func(string) ControlClient { return fc }),
	)

	cfg := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "ha-persistent-gw",
		LoginServer:     srv.URL(),
		StateDir:        filepath.Join(t.TempDir(), "state"),
		Ephemeral:       false,
		AdvertiseRoutes: []string{"10.77.0.0/24"},
		ListenPort:      41641,
		RedundancyGroup: 1,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("active Reconcile: %v", err)
	}

	// 1. Demote while coordinator UpdateRoutes fails transiently.
	fc.failNextRoutes.Store(1)
	if err := ctrl.Reconcile(ctx, cfg, false); err == nil {
		t.Fatal("expected demotion to surface failed UpdateRoutes withdrawal error")
	}
	if !ctrl.HasPendingStandbyCleanup() {
		t.Fatal("expected pending standby cleanup to remain owned after failed withdrawal")
	}
	if ctrl.Status().LastError == "" {
		t.Fatal("expected LastError to remain visible after failed withdrawal")
	}
	// Coordinator still has the advertised route until retry succeeds.
	mStale, err := obsClient.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mStale.Peers) != 1 || len(mStale.Peers[0].AdvertisedRoutes) != 1 {
		t.Fatalf("expected coordinator to still hold 1 route before retry, got %+v", mStale.Peers)
	}

	// 2. Coordinator recovers; standby reconcile retries the owed withdrawal and clears error.
	if err := ctrl.Reconcile(ctx, cfg, false); err != nil {
		t.Fatalf("standby retry Reconcile: %v", err)
	}
	if ctrl.HasPendingStandbyCleanup() {
		t.Fatal("expected pending standby cleanup cleared after successful retry")
	}
	if ctrl.Status().LastError != "" {
		t.Fatalf("expected LastError cleared after successful retry, got %q", ctrl.Status().LastError)
	}
	mCleared, err := obsClient.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mCleared.Peers) != 1 || len(mCleared.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("expected advertised routes withdrawn on coordinator after standby retry, got %+v", mCleared.Peers)
	}

	// 3. Re-promote, then fail demotion again, then PROMOTE before standby retry:
	//    promotion MUST cancel the stale pending withdrawal so RetryPendingStandbyCleanup is a no-op!
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("re-promote Reconcile: %v", err)
	}
	fc.failNextRoutes.Store(1)
	if err := ctrl.Reconcile(ctx, cfg, false); err == nil {
		t.Fatal("expected second demotion withdrawal failure")
	}
	if !ctrl.HasPendingStandbyCleanup() {
		t.Fatal("expected pending standby cleanup")
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("conflicting promotion Reconcile: %v", err)
	}
	if ctrl.HasPendingStandbyCleanup() {
		t.Fatal("promotion must cancel stale pending standby cleanup")
	}
	routesBeforeStale := fc.routesCallCount.Load()
	if err := ctrl.RetryPendingStandbyCleanup(ctx); err != nil {
		t.Fatalf("RetryPendingStandbyCleanup after promotion: %v", err)
	}
	if fc.routesCallCount.Load() != routesBeforeStale {
		t.Fatal("stale standby retry must not send UpdateRoutes after promotion")
	}
	mActive, err := obsClient.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(mActive.Peers) != 1 || len(mActive.Peers[0].AdvertisedRoutes) != 1 {
		t.Fatalf("promoted node routes must stay advertised, got %+v", mActive.Peers)
	}
}

func TestDiscoLearnedRoamingEndpointSurvivesStaleMapRefreshAndExpires19621(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()

	_, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerDiscoPriv, peerDiscoPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	epA := netip.MustParseAddrPort("198.51.100.10:41641")
	epB := netip.MustParseAddrPort("198.51.100.20:49999")
	epC := netip.MustParseAddrPort("198.51.100.30:41641")

	peerClient := NewHTTPControlClient(srv.URL())
	if _, err := peerClient.Register(ctx, RegisterRequest{
		Hostname:     "roaming-peer",
		PublicKeyHex: peerPub.Hex(),
		DiscoKeyHex:  peerDiscoPub.Hex(),
		Ephemeral:    true,
		Endpoints:    []netip.AddrPort{epA},
	}); err != nil {
		t.Fatalf("peer register A: %v", err)
	}

	now := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	dp := &fakeDataplane{}
	ctrl := NewController(
		WithDataplane(dp),
		WithDiscoSender(func(netip.AddrPort, []byte) error { return nil }),
	)
	ctrl.nowFn = func() time.Time { return now }

	cfg := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "gw-roam",
		LoginServer: srv.URL(),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// Learn roaming endpoint B via authenticated DISCO ping.
	_, localDiscoPub := ctrl.IdentityKeys()
	shared, err := DeriveSharedSecret(peerDiscoPriv, localDiscoPub)
	if err != nil {
		t.Fatal(err)
	}
	var tx [12]byte
	tx[0] = 0x42
	discoWire, err := MarshalDiscoPacket(peerDiscoPub, shared, DiscoMsgPing, tx, epB)
	if err != nil {
		t.Fatal(err)
	}
	dp.mu.Lock()
	dp.punted = append(dp.punted, dpuserspace.TailscalePuntPacketWire{
		Interface:  "ts0",
		SrcIP:      epB.Addr().String(),
		SrcPort:    epB.Port(),
		DstIP:      "203.0.113.10",
		DstPort:    41641,
		Kind:       "disco",
		PayloadHex: hex.EncodeToString(discoWire),
	})
	dp.mu.Unlock()
	if _, err := ctrl.DrainAndProcessPunts(16); err != nil {
		t.Fatalf("DrainAndProcessPunts: %v", err)
	}

	// Apply stale coordinator map (still advertising A) TWICE -> must preserve B!
	for i := range 2 {
		if err := ctrl.SyncMap(ctx); err != nil {
			t.Fatalf("SyncMap %d: %v", i, err)
		}
		if got := ctrl.Status().Peers[0].Endpoint; got != epB.String() {
			t.Fatalf("SyncMap %d reverted DISCO roaming endpoint to %q, want %q", i, got, epB.String())
		}
		lastSync := dp.peerSyncs[len(dp.peerSyncs)-1]
		if got := lastSync.Peers[0].Endpoint; got != epB.String() {
			t.Fatalf("helper sync %d reverted endpoint to %q, want %q", i, got, epB.String())
		}
	}

	// Coordinator publishes brand-new authoritative endpoint C -> must adopt C!
	if _, err := peerClient.Register(ctx, RegisterRequest{
		Hostname:     "roaming-peer",
		PublicKeyHex: peerPub.Hex(),
		DiscoKeyHex:  peerDiscoPub.Hex(),
		Ephemeral:    true,
		Endpoints:    []netip.AddrPort{epC},
	}); err != nil {
		t.Fatalf("peer register C: %v", err)
	}
	if err := ctrl.SyncMap(ctx); err != nil {
		t.Fatalf("SyncMap authoritative C: %v", err)
	}
	if got := ctrl.Status().Peers[0].Endpoint; got != epC.String() {
		t.Fatalf("authoritative endpoint C not adopted: got %q, want %q", got, epC.String())
	}

	// Learn B again, then advance time past discoEndpointTTL -> must expire back to C!
	dp.mu.Lock()
	dp.punted = append(dp.punted, dpuserspace.TailscalePuntPacketWire{
		Interface:  "ts0",
		SrcIP:      epB.Addr().String(),
		SrcPort:    epB.Port(),
		DstIP:      "203.0.113.10",
		DstPort:    41641,
		Kind:       "disco",
		PayloadHex: hex.EncodeToString(discoWire),
	})
	dp.mu.Unlock()
	if _, err := ctrl.DrainAndProcessPunts(16); err != nil {
		t.Fatalf("DrainAndProcessPunts 2: %v", err)
	}
	if got := ctrl.Status().Peers[0].Endpoint; got != epB.String() {
		t.Fatalf("expected B before expiry, got %q", got)
	}
	now = now.Add(discoEndpointTTL + time.Second)
	if err := ctrl.SyncMap(ctx); err != nil {
		t.Fatalf("SyncMap after expiry: %v", err)
	}
	if got := ctrl.Status().Peers[0].Endpoint; got != epC.String() {
		t.Fatalf("expected expired DISCO endpoint to revert to %q, got %q", epC.String(), got)
	}
}

func TestPeerConnectivityClassificationDirectDERPUnconfirmedAndSessionLoss19626(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()

	_, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerClient := NewHTTPControlClient(srv.URL())
	if _, err := peerClient.Register(ctx, RegisterRequest{
		Hostname:     "untested-peer",
		PublicKeyHex: peerPub.Hex(),
		Ephemeral:    true,
		Endpoints:    []netip.AddrPort{netip.MustParseAddrPort("198.51.100.50:41641")},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)
	dp := &fakeDataplane{}
	ctrl := NewController(
		WithDataplane(dp),
		WithDERPRelay(srv.DERP()),
	)
	ctrl.nowFn = func() time.Time { return now }

	cfg := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "metrics-gw",
		LoginServer: srv.URL(),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// 1. Newly registered endpoint-bearing peer with NO session must be unconfirmed (NOT direct!).
	st1 := ctrl.Status()
	if st1.DirectPeers != 0 || st1.DERPPeers != 0 || st1.UnconfirmedPeers != 1 {
		t.Fatalf("untested peer misclassified: direct=%d derp=%d unconfirmed=%d", st1.DirectPeers, st1.DERPPeers, st1.UnconfirmedPeers)
	}
	if st1.Peers[0].Direct || st1.Peers[0].ConnectivityState != "unconfirmed" {
		t.Fatalf("untested peer row misclassified: %+v", st1.Peers[0])
	}
	if rendered := RenderStatus(st1); !strings.Contains(rendered, "direct=0 derp=0 unconfirmed=1 offline=0") {
		t.Fatalf("RenderStatus missing unconfirmed total:\n%s", rendered)
	}

	// 2. Confirmed direct session in dataplane -> direct=1.
	dp.mu.Lock()
	dp.status.Peers[0].HasSession = true
	dp.mu.Unlock()
	st2 := ctrl.Status()
	if st2.DirectPeers != 1 || st2.UnconfirmedPeers != 0 || !st2.Peers[0].Direct || st2.Peers[0].ConnectivityState != "direct" {
		t.Fatalf("confirmed direct peer misclassified: %+v", st2)
	}

	// 3. Session loss -> returns to unconfirmed (direct=0).
	dp.mu.Lock()
	dp.status.Peers[0].HasSession = false
	dp.mu.Unlock()
	st3 := ctrl.Status()
	if st3.DirectPeers != 0 || st3.UnconfirmedPeers != 1 || st3.Peers[0].Direct || st3.Peers[0].ConnectivityState != "unconfirmed" {
		t.Fatalf("post-session-loss peer misclassified: %+v", st3)
	}

	// 4. Validated DERP relay exchange -> derp=1.
	if err := ctrl.RelayViaDERP(peerPub.Hex(), []byte("relay-frame")); err != nil {
		t.Fatalf("RelayViaDERP: %v", err)
	}
	st4 := ctrl.Status()
	if st4.DirectPeers != 0 || st4.DERPPeers != 1 || st4.UnconfirmedPeers != 0 || st4.Peers[0].ConnectivityState != "derp" {
		t.Fatalf("relay-active peer misclassified: %+v", st4)
	}

	// 5. After relay observation expires -> back to unconfirmed.
	now = now.Add(discoEndpointTTL + time.Second)
	st5 := ctrl.Status()
	if st5.DERPPeers != 0 || st5.UnconfirmedPeers != 1 || st5.Peers[0].ConnectivityState != "unconfirmed" {
		t.Fatalf("expired relay peer misclassified: %+v", st5)
	}
}

type faultControlClient struct {
	inner             ControlClient
	failNextRegister  atomic.Int32
	failNextRoutes    atomic.Int32
	registerCallCount atomic.Int32
	routesCallCount   atomic.Int32
	deregisterCalls   atomic.Int32
}

func (f *faultControlClient) Register(ctx context.Context, req RegisterRequest) (*MapResponse, error) {
	f.registerCallCount.Add(1)
	if f.failNextRegister.Load() > 0 && f.failNextRegister.Add(-1) >= 0 {
		return nil, errors.New("injected transient register failure")
	}
	return f.inner.Register(ctx, req)
}

func (f *faultControlClient) FetchMap(ctx context.Context, pubKeyHex string) (*MapResponse, error) {
	return f.inner.FetchMap(ctx, pubKeyHex)
}

func (f *faultControlClient) UpdateRoutes(ctx context.Context, req RouteUpdateRequest) (*MapResponse, error) {
	f.routesCallCount.Add(1)
	if f.failNextRoutes.Load() > 0 && f.failNextRoutes.Add(-1) >= 0 {
		return nil, errors.New("injected transient update-routes failure")
	}
	return f.inner.UpdateRoutes(ctx, req)
}

func (f *faultControlClient) Deregister(ctx context.Context, pubKeyHex string) error {
	f.deregisterCalls.Add(1)
	return f.inner.Deregister(ctx, pubKeyHex)
}

func TestFailedSameServerRegistrationRetriesRegisterNotUpdateRoutes19616(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()

	fc := &faultControlClient{inner: NewHTTPControlClient(srv.URL())}
	ctrl := NewController(WithControlFactory(func(string) ControlClient { return fc }))

	// Register peer observer so we can inspect what endpoint the coordinator publishes.
	_, obsPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	obsClient := NewHTTPControlClient(srv.URL())
	if _, err := obsClient.Register(ctx, RegisterRequest{
		Hostname:     "observer",
		PublicKeyHex: obsPub.Hex(),
		Ephemeral:    true,
	}); err != nil {
		t.Fatal(err)
	}

	cfgA := &config.TailscaleConfig{
		Interface:        "ts0",
		Hostname:         "gw-v1",
		LoginServer:      srv.URL(),
		TransportAddress: "203.0.113.10",
		ListenPort:       41641,
		Ephemeral:        true,
	}
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}
	if fc.registerCallCount.Load() != 1 {
		t.Fatalf("registerCallCount = %d, want 1", fc.registerCallCount.Load())
	}

	// Edit hostname + transport address on the same server, fail the first Register.
	cfgB := *cfgA
	cfgB.Hostname = "gw-v2"
	cfgB.TransportAddress = "203.0.113.20"
	fc.failNextRegister.Store(1)
	if err := ctrl.Reconcile(ctx, &cfgB, true); err == nil {
		t.Fatal("expected injected Register failure")
	}

	// Retry identical config B: MUST call Register (NOT UpdateRoutes) and publish new endpoint!
	routesBefore := fc.routesCallCount.Load()
	if err := ctrl.Reconcile(ctx, &cfgB, true); err != nil {
		t.Fatalf("retry Reconcile cfgB: %v", err)
	}
	if fc.registerCallCount.Load() != 3 {
		t.Fatalf("expected retry to call Register (count 3), got register=%d routes=%d",
			fc.registerCallCount.Load(), fc.routesCallCount.Load())
	}
	if fc.routesCallCount.Load() != routesBefore {
		t.Fatalf("retry must not downgrade failed Register to UpdateRoutes: routesBefore=%d after=%d",
			routesBefore, fc.routesCallCount.Load())
	}

	m, err := obsClient.FetchMap(ctx, obsPub.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Peers) != 1 || m.Peers[0].Hostname != "gw-v2" || m.Peers[0].ActiveEndpoint.String() != "203.0.113.20:41641" {
		t.Fatalf("coordinator did not publish updated hostname/endpoint: %+v", m.Peers)
	}
}

func TestLiveIdentityPersistenceAndStateDirSwitch19614(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()

	dp := &fakeDataplane{}
	ctrl := NewController(WithDataplane(dp))

	// 1. Start in ephemeral mode.
	cfgEph := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "node-id",
		LoginServer: srv.URL(),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfgEph, true); err != nil {
		t.Fatalf("Reconcile ephemeral: %v", err)
	}
	ephNodePub, ephDiscoPub := ctrl.IdentityKeys()
	if ephNodePub.IsZero() || ephDiscoPub.IsZero() {
		t.Fatal("expected non-zero ephemeral identity keys")
	}

	// 2. Live transition ephemeral -> persistent with stateDirA.
	stateDirA := filepath.Join(t.TempDir(), "state-a")
	cfgPersistA := *cfgEph
	cfgPersistA.Ephemeral = false
	cfgPersistA.StateDir = stateDirA
	if err := ctrl.Reconcile(ctx, &cfgPersistA, true); err != nil {
		t.Fatalf("Reconcile ephemeral->persistent: %v", err)
	}
	liveNodePubA, liveDiscoPubA := ctrl.IdentityKeys()
	if liveNodePubA != ephNodePub || liveDiscoPubA != ephDiscoPub {
		t.Fatalf("expected active ephemeral identity to persist unchanged: got (%s,%s) want (%s,%s)",
			liveNodePubA.Short(), liveDiscoPubA.Short(), ephNodePub.Short(), ephDiscoPub.Short())
	}
	// Fresh controller after restart MUST load the exact same identity from stateDirA.
	restartedA := NewController()
	if err := restartedA.Reconcile(ctx, &cfgPersistA, true); err != nil {
		t.Fatalf("restartedA Reconcile: %v", err)
	}
	rNodeA, rDiscoA := restartedA.IdentityKeys()
	if rNodeA != liveNodePubA || rDiscoA != liveDiscoPubA {
		t.Fatalf("restart identity mismatch for stateDirA: live=(%s,%s) restart=(%s,%s)",
			liveNodePubA.Short(), liveDiscoPubA.Short(), rNodeA.Short(), rDiscoA.Short())
	}

	// 3. Pre-populate stateDirB with a distinct identity and live-switch stateDirA -> stateDirB.
	stateDirB := filepath.Join(t.TempDir(), "state-b")
	seedB := NewController()
	cfgPersistB := cfgPersistA
	cfgPersistB.StateDir = stateDirB
	if err := seedB.Reconcile(ctx, &cfgPersistB, true); err != nil {
		t.Fatalf("seedB Reconcile: %v", err)
	}
	wantNodeB, wantDiscoB := seedB.IdentityKeys()
	if wantNodeB == liveNodePubA {
		t.Fatal("expected distinct identity in stateDirB")
	}

	if err := ctrl.Reconcile(ctx, &cfgPersistB, true); err != nil {
		t.Fatalf("live switch stateDirA->stateDirB: %v", err)
	}
	gotNodeB, gotDiscoB := ctrl.IdentityKeys()
	if gotNodeB != wantNodeB || gotDiscoB != wantDiscoB {
		t.Fatalf("live StateDir switch did not load stateDirB identity: got=(%s,%s) want=(%s,%s)",
			gotNodeB.Short(), gotDiscoB.Short(), wantNodeB.Short(), wantDiscoB.Short())
	}
	if ctrl.Status().PublicKeyHex != wantNodeB.Hex() {
		t.Fatalf("Status().PublicKeyHex = %s, want %s", ctrl.Status().PublicKeyHex, wantNodeB.Hex())
	}
}

func TestPersistentServiceStopWithdrawsAdvertisedRoutes19615(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("")
	defer srv.Close()

	// Register a persistent subnet + exit-node router.
	router := NewController()
	cfgRouter := &config.TailscaleConfig{
		Interface:         "ts0",
		Hostname:          "persistent-router",
		LoginServer:       srv.URL(),
		StateDir:          filepath.Join(t.TempDir(), "state"),
		Ephemeral:         false,
		AdvertiseRoutes:   []string{"10.77.0.0/24"},
		AdvertiseExitNode: true,
		ListenPort:        41641,
	}
	if err := router.Reconcile(ctx, cfgRouter, true); err != nil {
		t.Fatalf("router Reconcile: %v", err)
	}
	routerPub, _ := router.IdentityKeys()

	// Register a survivor peer and verify it initially sees the advertised routes.
	_, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerClient := NewHTTPControlClient(srv.URL())
	mBefore, err := peerClient.Register(ctx, RegisterRequest{
		Hostname:     "survivor",
		PublicKeyHex: peerPub.Hex(),
		Ephemeral:    true,
	})
	if err != nil {
		t.Fatalf("survivor Register: %v", err)
	}
	if len(mBefore.Peers) != 1 || len(mBefore.Peers[0].AdvertisedRoutes) != 3 {
		t.Fatalf("expected survivor to see 3 advertised routes (10.77.0.0/24, 0.0.0.0/0, ::/0), got %+v", mBefore.Peers)
	}

	// Remove/Stop the persistent router service.
	if err := router.Stop(ctx); err != nil {
		t.Fatalf("router Stop: %v", err)
	}

	// Survivor's next map MUST retain persistent node identity (not deregistered)
	// while showing zero advertised routes and no subnet/default AllowedIPs.
	mAfter, err := peerClient.FetchMap(ctx, peerPub.Hex())
	if err != nil {
		t.Fatalf("survivor FetchMap: %v", err)
	}
	if len(mAfter.Peers) != 1 || mAfter.Peers[0].PublicKeyHex != routerPub.Hex() {
		t.Fatalf("expected persistent node identity retained on coordinator, got %+v", mAfter.Peers)
	}
	if len(mAfter.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("persistent router Stop left advertised routes active: %+v", mAfter.Peers[0].AdvertisedRoutes)
	}
	for _, a := range mAfter.Peers[0].AllowedIPs {
		if a.String() == "10.77.0.0/24" || a.String() == "0.0.0.0/0" || a.String() == "::/0" {
			t.Fatalf("persistent router Stop left subnet/default route %s in AllowedIPs: %+v", a, mAfter.Peers[0].AllowedIPs)
		}
	}
}

func TestReenableOnDifferentLoginServerDoesNotReuseOldClientOrLeakAuthKey19613(t *testing.T) {
	ctx := context.Background()

	var (
		muA       sync.Mutex
		reqsA     int
		seenKeyBA bool
	)
	srvA := NewLocalControlServer("secret-key-A")
	defer srvA.Close()

	// Wrap srvA in a recording proxy so we can assert server A never receives
	// server B's registration or auth key after Stop + re-enable.
	proxyA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		muA.Lock()
		reqsA++
		if strings.Contains(r.Header.Get("Authorization"), "secret-key-B") {
			seenKeyBA = true
		}
		muA.Unlock()

		reqCopy, err := http.NewRequestWithContext(r.Context(), r.Method, srvA.URL()+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reqCopy.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(reqCopy)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		var raw map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&raw); err == nil {
			_ = json.NewEncoder(w).Encode(raw)
		}
	}))
	defer proxyA.Close()

	srvB := NewLocalControlServer("secret-key-B")
	defer srvB.Close()

	ctrl := NewController()
	cfgA := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "gw-a",
		LoginServer: proxyA.URL,
		AuthKey:     config.NewSecret("secret-key-A"),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfgA, true); err != nil {
		t.Fatalf("Reconcile A: %v", err)
	}
	if srvA.RegisterCount() != 1 {
		t.Fatalf("srvA RegisterCount = %d, want 1", srvA.RegisterCount())
	}

	if err := ctrl.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	muA.Lock()
	reqsAAfterStop := reqsA
	muA.Unlock()

	cfgB := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "gw-b",
		LoginServer: srvB.URL(),
		AuthKey:     config.NewSecret("secret-key-B"),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfgB, true); err != nil {
		t.Fatalf("Reconcile B after Stop: %v", err)
	}

	muA.Lock()
	gotReqsA := reqsA
	gotSeenKeyBA := seenKeyBA
	muA.Unlock()
	if gotReqsA != reqsAAfterStop {
		t.Fatalf("server A received %d unexpected requests after re-enable on server B", gotReqsA-reqsAAfterStop)
	}
	if gotSeenKeyBA {
		t.Fatal("SECURITY BUG: server B auth key was sent to server A")
	}
	if srvB.RegisterCount() != 1 {
		t.Fatalf("srvB RegisterCount = %d, want 1", srvB.RegisterCount())
	}
}

func TestControllerDERPPuntIsolationUnknownPeerAndHTTP404Disable19619(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("tskey-derp-sec")
	defer srv.Close()

	// Register a known peer B on srv.
	_, peerBPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPControlClient(srv.URL()).Register(ctx, RegisterRequest{
		Hostname:     "peer-b",
		PublicKeyHex: peerBPub.Hex(),
		AuthKey:      "tskey-derp-sec",
		Ephemeral:    true,
	}); err != nil {
		t.Fatalf("register peer B: %v", err)
	}

	dp := &fakeDataplane{}
	ctrl := NewController(WithDataplane(dp))
	cfg := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "node-a",
		LoginServer: srv.URL(),
		AuthKey:     config.NewSecret("tskey-derp-sec"),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("Reconcile A: %v", err)
	}

	buildDerpWire := func(dstPub [32]byte, payload []byte) string {
		buf := make([]byte, 4+32+len(payload))
		copy(buf[:4], "DERP")
		copy(buf[4:36], dstPub[:])
		copy(buf[36:], payload)
		return hex.EncodeToString(buf)
	}

	// 1. Untrusted inbound UDP packet tagged kind="derp" MUST NOT be relayed!
	dp.punted = []dpuserspace.TailscalePuntPacketWire{{
		Interface:  "ts0",
		SrcIP:      "203.0.113.99",
		SrcPort:    12345,
		Kind:       "derp",
		PayloadHex: buildDerpWire(peerBPub, []byte("untrusted-udp-spoof")),
	}}
	if _, err := ctrl.DrainAndProcessPuntsContext(ctx, 16); err != nil {
		t.Fatalf("unexpected error on ignored untrusted derp punt: %v", err)
	}
	if got := srv.derp.Recv(peerBPub.Hex(), 8); len(got) != 0 {
		t.Fatalf("SECURITY BUG: untrusted inbound UDP 'derp' punt was relayed: %+v", got)
	}

	// 2. Trusted kind="derp_egress" targeting an UNKNOWN peer MUST be rejected (no open relay)!
	unknownPub := [32]byte{0xde, 0xad, 0xbe, 0xef}
	dp.punted = []dpuserspace.TailscalePuntPacketWire{{
		Interface:  "ts0",
		SrcIP:      "0.0.0.0",
		SrcPort:    0,
		Kind:       "derp_egress",
		PayloadHex: buildDerpWire(unknownPub, []byte("open-relay-attempt")),
	}}
	if _, err := ctrl.DrainAndProcessPuntsContext(ctx, 16); err == nil {
		t.Fatal("SECURITY BUG: derp_egress targeting unknown peer was not rejected")
	}

	// 3. Trusted kind="derp_egress" targeting known peer B MUST relay cleanly!
	dp.punted = []dpuserspace.TailscalePuntPacketWire{{
		Interface:  "ts0",
		SrcIP:      "0.0.0.0",
		SrcPort:    0,
		Kind:       "derp_egress",
		PayloadHex: buildDerpWire(peerBPub, []byte("legit-derp-egress")),
	}}
	if _, err := ctrl.DrainAndProcessPuntsContext(ctx, 16); err != nil {
		t.Fatalf("legit derp_egress failed: %v", err)
	}
	relayed := srv.derp.Recv(peerBPub.Hex(), 8)
	if len(relayed) != 1 || string(relayed[0].Payload) != "legit-derp-egress" {
		t.Fatalf("expected relayed payload to peer B, got %+v", relayed)
	}
	selfPubA, _ := ctrl.IdentityKeys()
	if relayed[0].FromPubHex != selfPubA.Hex() {
		t.Fatalf("expected FromPubHex=%s, got %q", selfPubA.Hex(), relayed[0].FromPubHex)
	}

	// 4. Cancelled context MUST cancel DrainAndProcessPuntsContext immediately.
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if _, err := ctrl.DrainAndProcessPuntsContext(cctx, 16); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// 5. Coordinator returning HTTP 404 on /api/v1/derp/recv disables polling cleanly without spamming lastErr.
	var derpHits atomic.Int32
	noDerpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/derp/") {
			derpHits.Add(1)
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer noDerpSrv.Close()
	tr := NewHTTPControlClient(noDerpSrv.URL).DERPTransport()
	if ht, ok := tr.(*httpDERPTransport); ok {
		ht.SetReady(true)
	}
	ctrl2 := NewController(WithDERPTransport(tr))
	ctrl2.mu.Lock()
	ctrl2.haActive = true
	ctrl2.registered = true
	ctrl2.nodePub = selfPubA
	ctrl2.mu.Unlock()

	if _, err := ctrl2.DrainDERPRelay(ctx, 16); err != nil {
		t.Fatalf("HTTP 404 DERP recv should disable cleanly without error, got %v", err)
	}
	if ctrl2.Status().LastError != "" {
		t.Fatalf("HTTP 404 DERP recv polluted LastError: %q", ctrl2.Status().LastError)
	}
	if tr.Ready() {
		t.Fatal("HTTP 404 DERP transport must mark Ready()=false")
	}
	// Second poll must NOT hit the server again.
	_, _ = ctrl2.DrainDERPRelay(ctx, 16)
	if derpHits.Load() != 1 {
		t.Fatalf("expected 1 DERP HTTP request before disable, got %d", derpHits.Load())
	}
}

func TestControllerDrainPuntPreservesCachedPeerRows19620(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("tskey-summary")
	defer srv.Close()

	_, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPControlClient(srv.URL()).Register(ctx, RegisterRequest{
		Hostname:     "peer-1",
		PublicKeyHex: peerPub.Hex(),
		AuthKey:      "tskey-summary",
		Ephemeral:    true,
		Endpoints:    []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:41641")},
	}); err != nil {
		t.Fatal(err)
	}

	dp := &summaryFakeDP{
		fullPeers: []dpuserspace.TailscalePeerStatusWire{{
			PublicKeyHex: peerPub.Hex(),
			Endpoint:     "198.51.100.2:41641",
			HasSession:   true,
			RxPackets:    10,
			TxPackets:    20,
		}},
	}
	ctrl := NewController(WithDataplane(dp))
	if err := ctrl.Reconcile(ctx, &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "gw-summary",
		LoginServer: srv.URL(),
		AuthKey:     config.NewSecret("tskey-summary"),
		Ephemeral:   true,
		ListenPort:  41641,
	}, true); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// Drain returns compact summary (PeerCount=1, Peers=nil).
	if _, err := ctrl.DrainAndProcessPuntsContext(ctx, 64); err != nil {
		t.Fatalf("DrainAndProcessPuntsContext: %v", err)
	}
	st := ctrl.Status()
	if len(st.Peers) != 1 || !st.Peers[0].HasSession || st.Peers[0].ConnectivityState != "direct" {
		t.Fatalf("compact drain clobbered cached peer session state: %+v", st.Peers)
	}
}

type summaryFakeDP struct {
	fakeDataplane
	fullPeers []dpuserspace.TailscalePeerStatusWire
}

func (d *summaryFakeDP) TailscaleSyncPeers(req dpuserspace.TailscalePeerSyncRequest) (*dpuserspace.TailscaleStatusWire, error) {
	st, err := d.fakeDataplane.TailscaleSyncPeers(req)
	if err != nil {
		return nil, err
	}
	st.Peers = append([]dpuserspace.TailscalePeerStatusWire(nil), d.fullPeers...)
	st.PeerCount = uint32(len(st.Peers))
	return st, nil
}

func (d *summaryFakeDP) TailscaleDrainPunt(max uint32) ([]dpuserspace.TailscalePuntPacketWire, *dpuserspace.TailscaleStatusWire, error) {
	punts, st, err := d.fakeDataplane.TailscaleDrainPunt(max)
	if err != nil {
		return nil, nil, err
	}
	// Simulate compact O(1) summary returned by userspace-dp (#19620).
	st.PeerCount = uint32(len(d.fullPeers))
	st.Peers = nil
	return punts, st, nil
}

func (d *summaryFakeDP) TailscaleStatus() (*dpuserspace.TailscaleStatusWire, error) {
	// Return error so Controller.Status() falls back to its cached c.lastDPStatus,
	// proving DrainAndProcessPunts preserved the cached peer rows across compact summaries.
	return nil, errors.New("status unavailable")
}

func TestControllerSyncMapReclaimsOnLateOrRecreatedIfindex19611(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("tskey-19611")
	defer srv.Close()

	lo, err := net.InterfaceByName("lo")
	if err != nil || lo == nil || lo.Index <= 0 {
		t.Skip("loopback interface unavailable")
	}

	dp := &fakeDataplane{}
	ctrl := NewController(WithDataplane(dp))
	cfg := &config.TailscaleConfig{
		Interface:   "lo",
		Hostname:    "gw-ifindex",
		LoginServer: srv.URL(),
		AuthKey:     config.NewSecret("tskey-19611"),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	// Simulate initial claim when interface was absent (claimedLogicalIdx == 0).
	ctrl.mu.Lock()
	ctrl.claimedLogicalIdx = 0
	ctrl.mu.Unlock()
	beforeClaims := len(dp.claims)

	if err := ctrl.SyncMap(ctx); err != nil {
		t.Fatalf("SyncMap: %v", err)
	}
	if len(dp.claims) != beforeClaims+1 {
		t.Fatalf("expected SyncMap to re-claim after late interface appearance, claims=%d want=%d", len(dp.claims), beforeClaims+1)
	}
	if got := dp.claims[len(dp.claims)-1].LogicalIfindex; got != int32(lo.Index) {
		t.Fatalf("re-claim LogicalIfindex = %d, want %d", got, lo.Index)
	}

	// Simulate link recreation with a stale old ifindex -> SyncMap must re-claim with current ifindex!
	ctrl.mu.Lock()
	ctrl.claimedLogicalIdx = int32(lo.Index) + 999
	ctrl.mu.Unlock()
	if err := ctrl.SyncMap(ctx); err != nil {
		t.Fatalf("SyncMap recreated: %v", err)
	}
	if len(dp.claims) != beforeClaims+2 {
		t.Fatalf("expected SyncMap to re-claim on recreated ifindex, claims=%d want=%d", len(dp.claims), beforeClaims+2)
	}
}

func TestControllerNeedsActiveReconcileDetectsDirtyRegistrationEdit19612(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("tskey-dirty")
	defer srv.Close()

	ctrl := NewController()
	cfg := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "gw-orig",
		LoginServer: srv.URL(),
		AuthKey:     config.NewSecret("tskey-dirty"),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}
	if ctrl.NeedsActiveReconcile() {
		t.Fatal("expected NeedsActiveReconcile=false after clean Reconcile")
	}

	// Simulate a failed same-server edit (e.g., hostname change while server was down).
	ctrl.mu.Lock()
	ctrl.cfg.Hostname = "gw-renamed"
	ctrl.mu.Unlock()
	if !ctrl.NeedsActiveReconcile() {
		t.Fatal("NeedsActiveReconcile must return true when c.cfg differs from c.ackedRegCfg")
	}
	if err := ctrl.RetryActiveReconcile(ctx); err != nil {
		t.Fatalf("RetryActiveReconcile: %v", err)
	}
	if ctrl.NeedsActiveReconcile() {
		t.Fatal("expected NeedsActiveReconcile=false after retry succeeds")
	}
}
