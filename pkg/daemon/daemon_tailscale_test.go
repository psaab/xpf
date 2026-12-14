package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/tailscale"
)

func commitTestConfig(t *testing.T, setLines ...string) *configstore.Store {
	t.Helper()
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range setLines {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("SetFromInput(%q): %v", line, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return store
}

func TestDaemonTailscaleRGActiveFailsClosedWithoutCluster(t *testing.T) {
	var nilDaemon *Daemon
	if nilDaemon.isTailscaleRGActive(1) {
		t.Fatal("nil daemon with rgID > 0 must fail closed")
	}
	if !nilDaemon.isTailscaleRGActive(0) {
		t.Fatal("standalone rgID == 0 must be active")
	}
	d := &Daemon{}
	if d.isTailscaleRGActive(1) {
		t.Fatal("daemon with nil cluster and rgID > 0 must fail closed")
	}
	if !d.isTailscaleRGActive(0) {
		t.Fatal("daemon with rgID == 0 must be active")
	}
}

func TestDaemonTailscaleConcurrentReconcileStatusStopRaceFree(t *testing.T) {
	ctrlSrv := tailscale.NewLocalControlServer("tskey-daemon-test")
	defer ctrlSrv.Close()

	d := &Daemon{}
	cfg := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				Interface:   "ts0",
				Hostname:    "daemon-gw",
				AuthKey:     config.NewSecret("tskey-daemon-test"),
				LoginServer: ctrlSrv.URL(),
				Ephemeral:   true,
				ListenPort:  41641,
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 5 {
			d.reconcileTailscale(ctx, cfg)
		}
	}()
	go func() {
		defer wg.Done()
		for range 20 {
			_ = d.tailscaleStatus()
		}
	}()
	wg.Wait()

	st := d.tailscaleStatus()
	if !st.Enabled || st.State != "running" {
		t.Fatalf("expected running tailscale status, got %+v", st)
	}

	d.stopTailscale(500 * time.Millisecond)
	if st2 := d.tailscaleStatus(); st2.Enabled {
		t.Fatalf("expected disabled status after stopTailscale, got %+v", st2)
	}

	// Late reconcile after stopTailscale MUST be a no-op (stopped latch prevents respawn).
	d.reconcileTailscale(ctx, cfg)
	if st3 := d.tailscaleStatus(); st3.Enabled {
		t.Fatalf("stopTailscale latch failed: reconcile respawned tailscale: %+v", st3)
	}
}

func TestDaemonTailscaleScheduleHAReconcileNonBlocking(t *testing.T) {
	var release atomic.Bool
	unblock := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer func() {
		if release.CompareAndSwap(false, true) {
			close(unblock)
		}
		slowSrv.Close()
	}()

	store := commitTestConfig(t,
		"services tailscale hostname slow-ha-gw",
		"services tailscale login-server "+slowSrv.URL,
		"services tailscale ephemeral",
		"services tailscale listen-port 41641",
	)
	d := &Daemon{store: store}

	start := time.Now()
	d.scheduleTailscaleHAReconcile()
	d.scheduleTailscaleHAReconcile() // coalesced burst
	elapsed := time.Since(start)
	if elapsed > 50*time.Millisecond {
		t.Fatalf("scheduleTailscaleHAReconcile blocked HA path for %v (must be async!)", elapsed)
	}

	if release.CompareAndSwap(false, true) {
		close(unblock)
	}
	d.stopTailscale(500 * time.Millisecond)
}

func TestDaemonTailscalePolicyCheckerPrefixMatching(t *testing.T) {
	store := commitTestConfig(t,
		"security zones security-zone tailscale",
		"security zones security-zone trust",
		"security address-book global address ts-clients 100.64.1.0/24",
		"security address-book global address corp-lan 10.20.0.0/16",
		"security address-book global address-set allowed-dst address corp-lan",
		"security policies default-policy deny-all",
		"security policies from-zone tailscale to-zone trust policy allow-ts-to-corp match source-address ts-clients",
		"security policies from-zone tailscale to-zone trust policy allow-ts-to-corp match destination-address allowed-dst",
		"security policies from-zone tailscale to-zone trust policy allow-ts-to-corp match application any",
		"security policies from-zone tailscale to-zone trust policy allow-ts-to-corp then permit",
	)
	pc := &daemonTailscalePolicyChecker{daemon: &Daemon{store: store}}

	if !pc.AllowZoneTransit("tailscale", "trust", netip.MustParseAddr("100.64.1.10"), netip.MustParseAddr("10.20.5.5")) {
		t.Fatal("expected matching src/dst prefixes to be permitted")
	}
	if pc.AllowZoneTransit("tailscale", "trust", netip.MustParseAddr("100.64.2.10"), netip.MustParseAddr("10.20.5.5")) {
		t.Fatal("non-matching source prefix must fail closed")
	}
	if pc.AllowZoneTransit("tailscale", "trust", netip.MustParseAddr("100.64.1.10"), netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("non-matching destination prefix must fail closed")
	}
	if pc.AllowZoneTransit("tailscale", "untrust", netip.MustParseAddr("100.64.1.10"), netip.MustParseAddr("10.20.5.5")) {
		t.Fatal("unmatched zone pair must fail closed under default-policy deny")
	}
}

func TestDaemonTailscaleRetriesFailedInitialRegistration19612(t *testing.T) {
	origBase := tailscaleRetryBaseInterval
	origMax := tailscaleRetryMaxInterval
	tailscaleRetryBaseInterval = 25 * time.Millisecond
	tailscaleRetryMaxInterval = 50 * time.Millisecond
	defer func() {
		tailscaleRetryBaseInterval = origBase
		tailscaleRetryMaxInterval = origMax
	}()

	ctrlSrv := tailscale.NewLocalControlServer("tskey-retry-test")
	defer ctrlSrv.Close()

	// Seed a remote peer so we can verify initial map sync completes after recovery.
	_, peerPub, err := tailscale.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tailscale.NewHTTPControlClient(ctrlSrv.URL()).Register(context.Background(), tailscale.RegisterRequest{
		Hostname:     "remote-peer",
		PublicKeyHex: peerPub.Hex(),
		AuthKey:      "tskey-retry-test",
		Ephemeral:    true,
	}); err != nil {
		t.Fatalf("seed remote peer: %v", err)
	}

	// Fail the first Register call with HTTP 503, then forward all subsequent calls.
	var regAttempts atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/register" && regAttempts.Add(1) == 1 {
			http.Error(w, "temporary outage", http.StatusServiceUnavailable)
			return
		}
		reqCopy, err := http.NewRequestWithContext(r.Context(), r.Method, ctrlSrv.URL()+r.URL.RequestURI(), r.Body)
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
		buf := make([]byte, 64*1024)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
			}
			if rerr != nil {
				break
			}
		}
	}))
	defer proxy.Close()

	d := &Daemon{}
	defer d.stopTailscale(500 * time.Millisecond)

	cfg := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				Interface:   "ts0",
				Hostname:    "retry-gw",
				AuthKey:     config.NewSecret("tskey-retry-test"),
				LoginServer: proxy.URL,
				Ephemeral:   true,
				ListenPort:  41641,
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Single reconcile during transient outage: initial Register fails.
	d.reconcileTailscale(ctx, cfg)
	if st := d.tailscaleStatus(); st.State == "running" {
		t.Fatalf("expected initial reconcile to fail during outage, got %+v", st)
	}

	// Without any config or HA change, the autonomous loop MUST retry Register and complete map sync.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := d.tailscaleStatus()
		if st.State == "running" && len(st.Peers) == 1 && st.LastError == "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := d.tailscaleStatus()
	if st.State != "running" || len(st.Peers) != 1 || st.LastError != "" {
		t.Fatalf("autonomous registration retry did not recover on stable node: %+v", st)
	}
	if regAttempts.Load() < 2 {
		t.Fatalf("expected >= 2 Register attempts, got %d", regAttempts.Load())
	}

	// Removal cancels retry loop cleanly.
	d.reconcileTailscale(ctx, &config.Config{})
	if st2 := d.tailscaleStatus(); st2.Enabled {
		t.Fatalf("expected disabled status after removal, got %+v", st2)
	}
}

type spyTailscaleFIBApplier struct {
	mu        sync.Mutex
	installed map[string]routing.EphemeralRouteCandidate
	ops       []routing.EphemeralFIBOp
}

func (s *spyTailscaleFIBApplier) ApplyEphemeralRoute(op routing.EphemeralFIBOp) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.installed == nil {
		s.installed = make(map[string]routing.EphemeralRouteCandidate)
	}
	s.ops = append(s.ops, op)
	key := op.Table + ":" + op.Route.Prefix.String()
	if op.Kind == routing.EphemeralOpWithdraw {
		delete(s.installed, key)
	} else {
		s.installed[key] = op.Route
	}
	return nil
}

func (s *spyTailscaleFIBApplier) lookup(table string, pfx netip.Prefix) (routing.EphemeralRouteCandidate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.installed[table+":"+pfx.Masked().String()]
	return c, ok
}

func TestDaemonTailscaleRouteManagerPublishesAndWithdrawsFIBRoutes19609(t *testing.T) {
	ctx := context.Background()
	ctrlSrv := tailscale.NewLocalControlServer("")
	defer ctrlSrv.Close()

	// Register a peer advertising 10.99.0.0/24 and 10.98.0.0/24.
	_, peerPub, err := tailscale.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerClient := tailscale.NewHTTPControlClient(ctrlSrv.URL())
	if _, err := peerClient.Register(ctx, tailscale.RegisterRequest{
		Hostname:         "subnet-peer",
		PublicKeyHex:     peerPub.Hex(),
		Ephemeral:        true,
		AdvertisedRoutes: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24"), netip.MustParsePrefix("10.98.0.0/24")},
	}); err != nil {
		t.Fatalf("peer register: %v", err)
	}

	applier := &spyTailscaleFIBApplier{}
	rib := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{Applier: applier})
	defer rib.Close()

	store := commitTestConfig(t,
		"routing-instances vr-ts instance-type virtual-router",
	)
	rm := &daemonTailscaleRouteManager{
		daemon: &Daemon{store: store},
		rib:    rib,
	}
	ctrl := tailscale.NewController(tailscale.WithRouteManager(rm))

	cfg := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "gw-fib",
		LoginServer:     ctrlSrv.URL(),
		RoutingInstance: "vr-ts",
		AcceptRoutes:    true,
		Ephemeral:       true,
		ListenPort:      41641,
		RedundancyGroup: 1,
	}
	vrTable := config.StableRoutingInstanceTableID("vr-ts")
	vrTableStr := strconv.Itoa(vrTable)

	// 1. Active reconcile with AcceptRoutes=true installs TailnetV4, TailnetV6, and both accepted subnets in vr-ts FIB.
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("Reconcile active: %v", err)
	}
	activeRoutes := rib.ActiveRoutes("")
	if len(activeRoutes) != 4 {
		t.Fatalf("expected 4 active RIB/FIB routes (TailnetV4, TailnetV6, 2 accepted), got %d: %+v", len(activeRoutes), activeRoutes)
	}
	for _, wantPfx := range []netip.Prefix{
		tailscale.TailnetV4,
		tailscale.TailnetV6,
		netip.MustParsePrefix("10.99.0.0/24"),
		netip.MustParsePrefix("10.98.0.0/24"),
	} {
		if _, ok := applier.lookup(vrTableStr, wantPfx); !ok {
			t.Fatalf("expected FIB route %s in table %s", wantPfx, vrTableStr)
		}
	}
	for _, r := range activeRoutes {
		if r.TableID != vrTable {
			t.Fatalf("route %s installed in table %d, want vr-ts table %d", r.Prefix, r.TableID, vrTable)
		}
		if len(r.NextHops) != 1 || r.NextHops[0].Interface != "ts0" {
			t.Fatalf("route %s unexpected next-hops: %+v", r.Prefix, r.NextHops)
		}
	}

	// 2. Peer withdraws 10.98.0.0/24 -> FIB removes 10.98.0.0/24 and keeps 10.99.0.0/24.
	if _, err := peerClient.UpdateRoutes(ctx, tailscale.RouteUpdateRequest{
		PublicKeyHex:     peerPub.Hex(),
		AdvertisedRoutes: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")},
	}); err != nil {
		t.Fatalf("peer UpdateRoutes: %v", err)
	}
	if err := ctrl.SyncMap(ctx); err != nil {
		t.Fatalf("SyncMap after withdrawal: %v", err)
	}
	if _, ok := applier.lookup(vrTableStr, netip.MustParsePrefix("10.98.0.0/24")); ok {
		t.Fatal("withdrawn subnet 10.98.0.0/24 remained in FIB")
	}
	if _, ok := applier.lookup(vrTableStr, netip.MustParsePrefix("10.99.0.0/24")); !ok {
		t.Fatal("retained subnet 10.99.0.0/24 missing from FIB")
	}

	// 3. Disable AcceptRoutes -> only TailnetV4 and TailnetV6 remain in FIB.
	cfgNoAccept := *cfg
	cfgNoAccept.AcceptRoutes = false
	if err := ctrl.Reconcile(ctx, &cfgNoAccept, true); err != nil {
		t.Fatalf("Reconcile AcceptRoutes=false: %v", err)
	}
	if len(rib.ActiveRoutes("")) != 2 {
		t.Fatalf("expected 2 tailnet FIB routes when AcceptRoutes=false, got %+v", rib.ActiveRoutes(""))
	}

	// 4. HA demotion -> all Tailscale FIB routes withdrawn (zero stale routes).
	if err := ctrl.Reconcile(ctx, &cfgNoAccept, false); err != nil {
		t.Fatalf("Reconcile demote: %v", err)
	}
	if len(rib.ActiveRoutes("")) != 0 {
		t.Fatalf("expected 0 FIB routes after HA demotion, got %+v", rib.ActiveRoutes(""))
	}
	applier.mu.Lock()
	remainingInstalled := len(applier.installed)
	applier.mu.Unlock()
	if remainingInstalled != 0 {
		t.Fatalf("expected 0 routes remaining in FIB applier after demotion, got %d", remainingInstalled)
	}
}

type daemonTestTailscaleDP struct {
	mu     sync.Mutex
	punted []dpuserspace.TailscalePuntPacketWire
	status dpuserspace.TailscaleStatusWire
}

func (f *daemonTestTailscaleDP) TailscaleClaim(req dpuserspace.TailscaleClaimRequest) (*dpuserspace.TailscaleStatusWire, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status.Claimed = !req.Release
	f.status.Interface = req.Interface
	f.status.HAActive = req.HAActive
	cp := f.status
	return &cp, nil
}

func (f *daemonTestTailscaleDP) TailscaleSyncPeers(req dpuserspace.TailscalePeerSyncRequest) (*dpuserspace.TailscaleStatusWire, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status.PeerCount = uint32(len(req.Peers))
	cp := f.status
	return &cp, nil
}

func (f *daemonTestTailscaleDP) TailscaleDrainPunt(max uint32) ([]dpuserspace.TailscalePuntPacketWire, *dpuserspace.TailscaleStatusWire, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]dpuserspace.TailscalePuntPacketWire(nil), f.punted...)
	f.punted = nil
	cp := f.status
	return out, &cp, nil
}

func (f *daemonTestTailscaleDP) TailscaleStatus() (*dpuserspace.TailscaleStatusWire, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := f.status
	return &cp, nil
}

func TestDaemonTailscaleSendsAuthenticatedDiscoPongAndSurfacesErrors19617(t *testing.T) {
	ctx := context.Background()
	ctrlSrv := tailscale.NewLocalControlServer("")
	defer ctrlSrv.Close()

	// Real loopback UDP peer socket waiting for the daemon's DISCO pong reply.
	peerConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP peer: %v", err)
	}
	defer peerConn.Close()
	peerAddr := peerConn.LocalAddr().(*net.UDPAddr)
	peerEP := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(peerAddr.Port))

	_, peerPub, err := tailscale.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerDiscoPriv, peerDiscoPub, err := tailscale.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tailscale.NewHTTPControlClient(ctrlSrv.URL()).Register(ctx, tailscale.RegisterRequest{
		Hostname:     "disco-peer",
		PublicKeyHex: peerPub.Hex(),
		DiscoKeyHex:  peerDiscoPub.Hex(),
		Ephemeral:    true,
		Endpoints:    []netip.AddrPort{peerEP},
	}); err != nil {
		t.Fatalf("register peer: %v", err)
	}

	d := &Daemon{}
	defer d.stopTailscale(500 * time.Millisecond)

	cfg := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				Interface:   "ts0",
				Hostname:    "daemon-disco-gw",
				LoginServer: ctrlSrv.URL(),
				Ephemeral:   true,
				ListenPort:  41641,
			},
		},
	}
	d.reconcileTailscale(ctx, cfg)

	d.tailscaleMu.Lock()
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()
	if ctrl == nil {
		t.Fatal("expected daemon to construct tailscale controller")
	}

	dp := &daemonTestTailscaleDP{}
	ctrl.SetDataplane(dp)
	_, localDiscoPub := ctrl.IdentityKeys()
	shared, err := tailscale.DeriveSharedSecret(peerDiscoPriv, localDiscoPub)
	if err != nil {
		t.Fatalf("DeriveSharedSecret: %v", err)
	}

	var txID [12]byte
	txID[0] = 0x77
	pingWire, err := tailscale.MarshalDiscoPacket(peerDiscoPub, shared, tailscale.DiscoMsgPing, txID, peerEP)
	if err != nil {
		t.Fatalf("MarshalDiscoPacket: %v", err)
	}

	// Queue authenticated ping; the daemon's real UDP transport must deliver one matching pong.
	dp.mu.Lock()
	dp.punted = append(dp.punted, dpuserspace.TailscalePuntPacketWire{
		Interface:  "ts0",
		SrcIP:      peerEP.Addr().String(),
		SrcPort:    peerEP.Port(),
		DstIP:      "127.0.0.1",
		DstPort:    41641,
		Kind:       "disco",
		PayloadHex: hex.EncodeToString(pingWire),
	})
	dp.mu.Unlock()

	_ = peerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := peerConn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("expected daemon-constructed controller to deliver real UDP DISCO pong, got read err: %v", err)
	}
	pong, err := tailscale.UnmarshalDiscoPacket(buf[:n], shared)
	if err != nil {
		t.Fatalf("UnmarshalDiscoPacket(pong): %v", err)
	}
	if pong.Type != tailscale.DiscoMsgPong || pong.TxID != txID || pong.SenderKey != localDiscoPub {
		t.Fatalf("unexpected DISCO pong: %+v", pong)
	}

	// Inject a failing transport and verify send error is surfaced and recorded.
	tr := d.getOrCreateTailscaleTransport()
	tr.mu.Lock()
	tr.sendFn = func(netip.AddrPort, []byte) error { return errors.New("injected udp send failure") }
	tr.mu.Unlock()

	dp.mu.Lock()
	dp.punted = append(dp.punted, dpuserspace.TailscalePuntPacketWire{
		Interface:  "ts0",
		SrcIP:      peerEP.Addr().String(),
		SrcPort:    peerEP.Port(),
		DstIP:      "127.0.0.1",
		DstPort:    41641,
		Kind:       "disco",
		PayloadHex: hex.EncodeToString(pingWire),
	})
	dp.mu.Unlock()

	if _, err := ctrl.DrainAndProcessPunts(16); err == nil || !strings.Contains(err.Error(), "injected udp send failure") {
		t.Fatalf("expected DrainAndProcessPunts to propagate send error, got %v", err)
	}
	if lastErr := ctrl.Status().LastError; !strings.Contains(lastErr, "injected udp send failure") {
		t.Fatalf("expected Status().LastError to record DISCO send error, got %q", lastErr)
	}
}

func TestDaemonTailscaleSTUNProbeDiscoversAndPublishesReflexiveEndpoint19618(t *testing.T) {
	origPunt := tailscalePuntPollInterval
	origSTUN := tailscaleSTUNProbeInterval
	tailscalePuntPollInterval = 30 * time.Millisecond
	tailscaleSTUNProbeInterval = 50 * time.Millisecond
	defer func() {
		tailscalePuntPollInterval = origPunt
		tailscaleSTUNProbeInterval = origSTUN
	}()

	ctx := context.Background()
	ctrlSrv := tailscale.NewLocalControlServer("")
	defer ctrlSrv.Close()

	// Register an observer peer to inspect what endpoint the wildcard daemon publishes.
	_, obsPub, err := tailscale.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	obsClient := tailscale.NewHTTPControlClient(ctrlSrv.URL())
	if _, err := obsClient.Register(ctx, tailscale.RegisterRequest{
		Hostname:     "observer-stun",
		PublicKeyHex: obsPub.Hex(),
		Ephemeral:    true,
	}); err != nil {
		t.Fatalf("register observer: %v", err)
	}

	d := &Daemon{}
	defer d.stopTailscale(500 * time.Millisecond)

	// Wildcard transport (no TransportAddress / TransportAddress6 configured).
	cfg := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				Interface:   "ts0",
				Hostname:    "wildcard-stun-gw",
				LoginServer: ctrlSrv.URL(),
				Ephemeral:   true,
				ListenPort:  41641,
			},
		},
	}
	d.reconcileTailscale(ctx, cfg)

	d.tailscaleMu.Lock()
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()

	var discovered netip.AddrPort
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ep := ctrl.ReflexiveEndpoint(); ep.IsValid() {
			discovered = ep
			m, err := obsClient.FetchMap(ctx, obsPub.Hex())
			if err == nil && len(m.Peers) == 1 && m.Peers[0].ActiveEndpoint == discovered {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	m, _ := obsClient.FetchMap(ctx, obsPub.Hex())
	t.Fatalf("wildcard daemon did not discover+publish STUN reflexive endpoint: reflexive=%v peerMap=%+v", discovered, m)
}

func TestDaemonTailscaleDERPRelayBidirectionalDeliveryAndReadiness19619(t *testing.T) {
	origPunt := tailscalePuntPollInterval
	tailscalePuntPollInterval = 25 * time.Millisecond
	defer func() { tailscalePuntPollInterval = origPunt }()

	ctx := context.Background()
	ctrlSrv := tailscale.NewLocalControlServer("tskey-derp")
	defer ctrlSrv.Close()

	// Two real daemon instances talking ONLY over LoginServer (no shared in-memory DERP pointer),
	// with neither advertising a direct endpoint (relay-only peers).
	dA := &Daemon{}
	defer dA.stopTailscale(500 * time.Millisecond)
	dB := &Daemon{}
	defer dB.stopTailscale(500 * time.Millisecond)

	cfgA := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				Interface:   "ts0",
				Hostname:    "relay-node-a",
				AuthKey:     config.NewSecret("tskey-derp"),
				LoginServer: ctrlSrv.URL(),
				Ephemeral:   true,
				ListenPort:  41641,
			},
		},
	}
	cfgB := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				Interface:   "ts0",
				Hostname:    "relay-node-b",
				AuthKey:     config.NewSecret("tskey-derp"),
				LoginServer: ctrlSrv.URL(),
				Ephemeral:   true,
				ListenPort:  41641,
			},
		},
	}
	dA.reconcileTailscale(ctx, cfgA)
	dB.reconcileTailscale(ctx, cfgB)

	dA.tailscaleMu.Lock()
	ctrlA := dA.tailscale
	dA.tailscaleMu.Unlock()
	dB.tailscaleMu.Lock()
	ctrlB := dB.tailscale
	dB.tailscaleMu.Unlock()

	if !ctrlA.Status().DERPReady || !ctrlB.Status().DERPReady {
		t.Fatalf("expected DERPReady=true on coordinator-backed daemons: A=%v B=%v", ctrlA.Status().DERPReady, ctrlB.Status().DERPReady)
	}

	receivedB := make(chan []byte, 4)
	ctrlB.SetDERPRecvHandler(func(payload []byte) {
		receivedB <- append([]byte(nil), payload...)
	})

	pubB, _ := ctrlB.IdentityKeys()
	wantPayload := []byte("relay-only-payload-from-A-to-B")
	if err := ctrlA.RelayViaDERP(pubB.Hex(), wantPayload); err != nil {
		t.Fatalf("RelayViaDERP A->B: %v", err)
	}

	select {
	case got := <-receivedB:
		if string(got) != string(wantPayload) {
			t.Fatalf("DERP payload mismatch: got %q, want %q", string(got), string(wantPayload))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for daemon B to receive relayed DERP payload from daemon A")
	}

	// Explicit failure status when relay is unavailable (shutdown coordinator).
	ctrlSrv.Close()
	if err := ctrlA.RelayViaDERP(pubB.Hex(), []byte("after-relay-down")); err == nil {
		t.Fatal("expected RelayViaDERP to fail when relay is unavailable")
	}
	if ctrlA.Status().DERPReady {
		t.Fatal("expected DERPReady=false after relay transport failure")
	}
}

func TestDaemonTailscaleDisableReenableRebindsDiscoSender19617(t *testing.T) {
	ctx := context.Background()
	ctrlSrv := tailscale.NewLocalControlServer("")
	defer ctrlSrv.Close()

	peerConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP peer: %v", err)
	}
	defer peerConn.Close()
	peerAddr := peerConn.LocalAddr().(*net.UDPAddr)
	peerEP := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(peerAddr.Port))

	_, peerPub, err := tailscale.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerDiscoPriv, peerDiscoPub, err := tailscale.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tailscale.NewHTTPControlClient(ctrlSrv.URL()).Register(ctx, tailscale.RegisterRequest{
		Hostname:     "disco-peer-reenable",
		PublicKeyHex: peerPub.Hex(),
		DiscoKeyHex:  peerDiscoPub.Hex(),
		Ephemeral:    true,
		Endpoints:    []netip.AddrPort{peerEP},
	}); err != nil {
		t.Fatalf("register peer: %v", err)
	}

	d := &Daemon{}
	defer d.stopTailscale(500 * time.Millisecond)

	cfg := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				Interface:        "ts0",
				Hostname:         "gw-reenable",
				LoginServer:      ctrlSrv.URL(),
				Ephemeral:        true,
				ListenPort:       41642,
				TransportAddress: "127.0.0.1",
			},
		},
	}
	// 1. Enable -> 2. Disable (closes transport) -> 3. Re-enable (creates new transport).
	d.reconcileTailscale(ctx, cfg)
	d.reconcileTailscale(ctx, &config.Config{})
	d.reconcileTailscale(ctx, cfg)

	d.tailscaleMu.Lock()
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()
	if ctrl == nil {
		t.Fatal("expected controller after re-enable")
	}
	dp := &daemonTestTailscaleDP{}
	ctrl.SetDataplane(dp)
	if err := ctrl.SyncMap(ctx); err != nil {
		t.Fatalf("SyncMap after re-enable: %v", err)
	}

	_, daemonDiscoPub := ctrl.IdentityKeys()
	shared, err := tailscale.DeriveSharedSecret(peerDiscoPriv, daemonDiscoPub)
	if err != nil {
		t.Fatal(err)
	}
	var txID [12]byte
	txID[0] = 0x55
	pingWire, err := tailscale.MarshalDiscoPacket(peerDiscoPub, shared, tailscale.DiscoMsgPing, txID, netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	dp.mu.Lock()
	dp.punted = []dpuserspace.TailscalePuntPacketWire{{
		Interface:  "ts0",
		SrcIP:      "127.0.0.1",
		SrcPort:    peerEP.Port(),
		Kind:       "disco",
		PayloadHex: hex.EncodeToString(pingWire),
	}}
	dp.mu.Unlock()

	if _, err := ctrl.DrainAndProcessPuntsContext(ctx, 16); err != nil {
		t.Fatalf("DISCO pong after disable->re-enable failed (stale transport sender?): %v", err)
	}
	_ = peerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, _, err := peerConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peer did not receive DISCO pong after disable->re-enable: %v", err)
	}
	pong, err := tailscale.UnmarshalDiscoPacket(buf[:n], shared)
	if err != nil || pong.Type != tailscale.DiscoMsgPong || pong.TxID != txID {
		t.Fatalf("unexpected DISCO pong after re-enable: pkt=%+v err=%v", pong, err)
	}
}

func TestDaemonTailscaleRouteManagerUnregistersOldSourceOnRename19609(t *testing.T) {
	applier := &spyTailscaleFIBApplier{}
	rib := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{Applier: applier})
	rm := &daemonTailscaleRouteManager{rib: rib}

	pfx := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
	if err := rm.SyncTailscaleRoutes("ts0", "", pfx); err != nil {
		t.Fatalf("SyncTailscaleRoutes ts0: %v", err)
	}
	if len(rib.ActiveRoutes("")) != 1 {
		t.Fatalf("expected 1 active route on ts0, got %+v", rib.ActiveRoutes(""))
	}

	// Live interface rename ts0 -> ts1 MUST unregister old source "tailscale-ts0".
	if err := rm.SyncTailscaleRoutes("ts1", "", pfx); err != nil {
		t.Fatalf("SyncTailscaleRoutes ts1: %v", err)
	}
	active := rib.ActiveRoutes("")
	if len(active) != 1 {
		t.Fatalf("expected 1 active route after rename (old source unregistered), got %+v", active)
	}
	for _, r := range active {
		if len(r.NextHops) != 1 || r.NextHops[0].Interface != "ts1" {
			t.Fatalf("expected route nexthop ts1, got %+v", r.NextHops)
		}
	}
}

func TestDaemonTailscaleIdlePuntPollingThrottle19620(t *testing.T) {
	origActive := tailscalePuntPollInterval
	origIdle := tailscaleIdlePuntPollInterval
	origMap := tailscaleMapSyncInterval
	origStun := tailscaleSTUNProbeInterval
	tailscalePuntPollInterval = 100 * time.Millisecond
	tailscaleIdlePuntPollInterval = 400 * time.Millisecond
	tailscaleMapSyncInterval = time.Hour
	tailscaleSTUNProbeInterval = time.Hour
	defer func() {
		tailscalePuntPollInterval = origActive
		tailscaleIdlePuntPollInterval = origIdle
		tailscaleMapSyncInterval = origMap
		tailscaleSTUNProbeInterval = origStun
	}()

	var drainCalls atomic.Int32
	dp := &countingDrainDP{calls: &drainCalls}
	srv := tailscale.NewLocalControlServer("")
	defer srv.Close()

	d := &Daemon{}
	defer d.stopTailscale(500 * time.Millisecond)

	ctrl := tailscale.NewController(tailscale.WithDataplane(dp))
	if err := ctrl.Reconcile(context.Background(), &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "gw-idle",
		LoginServer: srv.URL(),
		Ephemeral:   true,
		ListenPort:  41643,
	}, true); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	d.tailscaleOpMu.Lock()
	d.tailscale = ctrl
	d.ensureTailscaleLoopLocked(ctrl)
	d.tailscaleOpMu.Unlock()

	// Over 650ms with 0 punted frames: first tick at 100ms resets ticker to 400ms,
	// second tick at 500ms -> should see <= 3 calls (not 6-7 unthrottled 100ms calls).
	time.Sleep(650 * time.Millisecond)
	d.tailscaleOpMu.Lock()
	d.stopTailscaleLoopLocked()
	d.tailscaleOpMu.Unlock()

	got := drainCalls.Load()
	if got < 1 || got > 3 {
		t.Fatalf("idle punt poll throttle violated: got %d drain calls in 650ms (want 1..3)", got)
	}
}

type countingDrainDP struct {
	daemonTestTailscaleDP
	calls *atomic.Int32
}

func (c *countingDrainDP) TailscaleDrainPunt(max uint32) ([]dpuserspace.TailscalePuntPacketWire, *dpuserspace.TailscaleStatusWire, error) {
	c.calls.Add(1)
	return c.daemonTestTailscaleDP.TailscaleDrainPunt(max)
}

func TestDaemonTailscaleScheduleHAReconcileStopNoRaceOrLeak(t *testing.T) {
	for iter := 0; iter < 64; iter++ {
		d := &Daemon{}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for g := 0; g < 6; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 16; i++ {
					d.scheduleTailscaleHAReconcile()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			d.stopTailscale(200 * time.Millisecond)
		}()
		close(start)
		wg.Wait()

		// Calling scheduleTailscaleHAReconcile after stopTailscale must be a no-op
		// and must never insert a new worker entry into tailscaleHAWorkers.
		d.scheduleTailscaleHAReconcile()
		if _, leaked := tailscaleHAWorkers.Load(d); leaked {
			t.Fatalf("iter %d: tailscaleHAWorkers leaked an entry after stopTailscale", iter)
		}
	}
}
