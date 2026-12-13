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
