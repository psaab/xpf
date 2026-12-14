package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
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
