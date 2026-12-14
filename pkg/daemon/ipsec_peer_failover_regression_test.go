package daemon

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ipsec"
)

func TestDaemonIdleReplacementDoesNotInheritStaleDial19627(t *testing.T) {
	dir := t.TempDir()
	mgr := ipsec.NewWithConfigDir(dir)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	mgr.ConfigurePeerFailover(ipsec.PeerFailoverConfig{
		Timeout:    10 * time.Second,
		MaxBackoff: 60 * time.Second,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})

	var scMu sync.Mutex
	var listCalls atomic.Int32
	var initiateCalls atomic.Int32
	saOut := `gw1: #1, CONNECTING, IKEv2, 8f7c1234567890ab_i* 0000000000000000_r
  local  '198.51.100.10' @ 198.51.100.10[500]
  remote '%any' @ 198.51.100.1[500]
`
	mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
		scMu.Lock()
		defer scMu.Unlock()
		if len(args) > 0 && args[0] == "--list-sas" {
			listCalls.Add(1)
			return []byte(saOut), nil
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		if len(args) > 0 && args[0] == "--initiate" {
			initiateCalls.Add(1)
		}
		return []byte("ok\n"), nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := &Daemon{
		daemonCtx: ctx,
		ipsec:     mgr,
	}
	d.ipsecPeerFailover.interval = time.Hour

	orig := multiAddrDaemonConfig("198.51.100.1,198.51.100.2")
	orig.Security.IPsec.VPNs["vpn1"].EstablishTunnels = "on-traffic"
	if err := d.applyIPsecTracked(orig); err != nil {
		t.Fatalf("apply orig: %v", err)
	}

	// Observe one CONNECTING sample on orig (sets sawConnecting without rotating).
	d.tryIPsecPeerFailoverTick(ctx)
	if initiateCalls.Load() != 0 || mgr.ActiveRemotePeer("gw1") != "" {
		t.Fatalf("unexpected rotation on initial CONNECTING sample: peer=%q init=%d", mgr.ActiveRemotePeer("gw1"), initiateCalls.Load())
	}

	// Remove the gateway -> disarms monitor loop and prunes tracker with zero polling.
	empty := &config.Config{}
	if err := d.applyIPsecTracked(empty); err != nil {
		t.Fatalf("apply empty: %v", err)
	}
	d.ipsecPeerFailover.mu.Lock()
	activeAfterRemove := d.ipsecPeerFailover.active
	d.ipsecPeerFailover.mu.Unlock()
	if activeAfterRemove {
		t.Fatal("removing last monitored gateway must disarm failover monitor")
	}
	beforeZeroTick := listCalls.Load()
	d.tryIPsecPeerFailoverTick(ctx)
	if listCalls.Load() != beforeZeroTick {
		t.Fatalf("zero-target tick must not call swanctl (#19368), calls %d -> %d", beforeZeroTick, listCalls.Load())
	}

	// Re-add a same-named idle on-traffic gateway with new peers and no live SA.
	scMu.Lock()
	saOut = ""
	scMu.Unlock()

	replacement := multiAddrDaemonConfig("203.0.113.1,203.0.113.2")
	replacement.Security.IPsec.VPNs["vpn1"].EstablishTunnels = "on-traffic"
	if err := d.applyIPsecTracked(replacement); err != nil {
		t.Fatalf("apply replacement: %v", err)
	}

	clockMu.Lock()
	now = now.Add(5 * time.Second)
	clockMu.Unlock()
	d.tryIPsecPeerFailoverTick(ctx)

	if got := mgr.ActiveRemotePeer("gw1"); got != "" {
		t.Fatalf("idle replacement rotated to %q on first tick without any dial attempt", got)
	}
	if initiateCalls.Load() != 0 {
		t.Fatalf("idle replacement initiated %d children without any dial attempt", initiateCalls.Load())
	}

	// Verify a fresh CONNECTING observation that later vanishes DOES rotate on replacement.
	scMu.Lock()
	saOut = strings.ReplaceAll(`gw1: #2, CONNECTING, IKEv2, 8f7c1234567890ab_i* 0000000000000000_r
  local  '198.51.100.10' @ 198.51.100.10[500]
  remote '%any' @ 203.0.113.1[500]
`, "\r", "")
	scMu.Unlock()
	d.tryIPsecPeerFailoverTick(ctx)
	scMu.Lock()
	saOut = ""
	scMu.Unlock()
	clockMu.Lock()
	now = now.Add(5 * time.Second)
	clockMu.Unlock()
	d.tryIPsecPeerFailoverTick(ctx)

	if got := mgr.ActiveRemotePeer("gw1"); got != "203.0.113.2" {
		t.Fatalf("expected fresh failed dial on replacement to rotate to 203.0.113.2, got %q", got)
	}
	if initiateCalls.Load() == 0 {
		t.Fatal("expected child initiation after genuine vanished dial rotation")
	}

	d.cancelIPsecPeerFailoverLoop()
	d.stopIPsecPeerFailoverLoopWithBudget(time.Second)
}
