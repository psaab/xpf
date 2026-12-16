package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ipsec"
)

// TestIPsecPeerFailoverTickNoRepeatedRenderSkipOrPassFailedWarn20323 pins that
// steady-state armed failover ticks reuse cached MultiAddrTargets (avoiding
// repeated full swanctl re-renders and render-skip WARNs) and deduplicate
// persistent pass-failed WARNs while still evaluating live SA health each tick.
func TestIPsecPeerFailoverTickNoRepeatedRenderSkipOrPassFailedWarn20323(t *testing.T) {
	var buf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(origLogger) })

	var mu sync.Mutex
	listSAsCalls := 0
	var listErr error
	mgr := ipsec.NewWithConfigDir(t.TempDir())
	mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(args) > 0 && args[0] == "--list-sas" {
			listSAsCalls++
			if listErr != nil {
				return nil, listErr
			}
			return []byte(""), nil
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	})

	cfg := multiAddrDaemonConfig("198.51.100.1,198.51.100.2")
	// Add a render-skipped VPN (missing gateway) that emits a render-skip WARN
	// whenever renderConfigDetailed runs.
	cfg.Security.IPsec.VPNs["vpn-skipped"] = &config.IPsecVPN{
		Name:          "vpn-skipped",
		Gateway:       "gw-missing",
		GatewayRef:    "gw-missing",
		BindInterface: "st0.1",
		IPsecPolicy:   "epol1",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Daemon{
		daemonCtx: ctx,
		ipsec:     mgr,
	}
	d.ipsecPeerFailover.interval = time.Hour

	if err := d.applyIPsecTracked(cfg); err != nil {
		t.Fatalf("applyIPsecTracked: %v", err)
	}
	buf.Reset()

	// Run 3 steady ticks: SA health must be evaluated on all 3 ticks, while
	// render-skip WARN count must be 0 because targets come from cache.
	for i := 0; i < 3; i++ {
		d.tryIPsecPeerFailoverTick(ctx)
	}
	mu.Lock()
	gotCalls := listSAsCalls
	mu.Unlock()
	if gotCalls != 3 {
		t.Fatalf("swanctl --list-sas calls = %d, want 3 (SA health must still run each tick)", gotCalls)
	}
	if got := buf.String(); strings.Contains(got, "skipping IPsec VPN") {
		t.Fatalf("steady failover ticks repeated render-skip WARN:\n%s", got)
	}

	// Persistent pass failure logs WARN once, not every tick; recovery resets it.
	mu.Lock()
	listErr = errors.New("charon socket unavailable")
	mu.Unlock()
	for i := 0; i < 4; i++ {
		d.tryIPsecPeerFailoverTick(ctx)
	}
	if got := strings.Count(buf.String(), "IPsec multi-address gateway failover pass failed"); got != 1 {
		t.Fatalf("persistent pass-failed WARN count = %d, want 1:\n%s", got, buf.String())
	}

	// Recovery clears the dedup state so a subsequent new fault warns again.
	mu.Lock()
	listErr = nil
	mu.Unlock()
	d.tryIPsecPeerFailoverTick(ctx)
	mu.Lock()
	listErr = errors.New("charon socket unavailable")
	mu.Unlock()
	d.tryIPsecPeerFailoverTick(ctx)
	if got := strings.Count(buf.String(), "IPsec multi-address gateway failover pass failed"); got != 2 {
		t.Fatalf("post-recovery pass-failed WARN count = %d, want 2:\n%s", got, buf.String())
	}
}
