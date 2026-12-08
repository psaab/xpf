package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ipsec"
)

func multiAddrDaemonConfig(addrs string) *config.Config {
	return &config.Config{
		Security: config.SecurityConfig{
			IPsec: config.IPsecConfig{
				IKEProposals: map[string]*config.IKEProposal{
					"p1": {
						Name:          "p1",
						AuthMethod:    "pre-shared-keys",
						EncryptionAlg: "aes-256-cbc",
						AuthAlg:       "sha-256",
						DHGroup:       14,
					},
				},
				IKEPolicies: map[string]*config.IKEPolicy{
					"pol1": {
						Name:      "pol1",
						Proposals: []string{"p1"},
						PSK:       config.NewSecret("daemon-secret-19368"),
					},
				},
				Proposals: map[string]*config.IPsecProposal{
					"esp1": {
						Name:          "esp1",
						Protocol:      "esp",
						EncryptionAlg: "aes-256-cbc",
						AuthAlg:       "hmac-sha-256-128",
					},
				},
				Policies: map[string]*config.IPsecPolicyDef{
					"epol1": {
						Name:      "epol1",
						Proposals: []string{"esp1"},
					},
				},
				Gateways: map[string]*config.IPsecGateway{
					"gw1": {
						Name:         "gw1",
						Address:      addrs,
						Addresses:    config.SplitIPsecEndpointList(addrs),
						LocalAddress: "198.51.100.10",
						IKEPolicy:    "pol1",
					},
				},
				VPNs: map[string]*config.IPsecVPN{
					"vpn1": {
						Name:             "vpn1",
						Gateway:          "gw1",
						GatewayRef:       "gw1",
						BindInterface:    "st0.0",
						IPsecPolicy:      "epol1",
						EstablishTunnels: "immediately",
					},
				},
			},
		},
	}
}

func TestDaemonIPsecPeerFailoverLifecycleAndShutdown19368(t *testing.T) {
	dir := t.TempDir()
	mgr := ipsec.NewWithConfigDir(dir)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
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
		return []byte("ok\n"), nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := &Daemon{
		daemonCtx: ctx,
		ipsec:     mgr,
	}
	d.ipsecPeerFailover.interval = time.Hour // driven deterministically via tryIPsecPeerFailoverTick

	cfg := multiAddrDaemonConfig("198.51.100.1,198.51.100.2")
	if err := d.applyIPsecTracked(cfg); err != nil {
		t.Fatalf("applyIPsecTracked: %v", err)
	}

	isMonitorActive := func() bool {
		d.ipsecPeerFailover.mu.Lock()
		defer d.ipsecPeerFailover.mu.Unlock()
		return d.ipsecPeerFailover.active
	}

	// Applying a multi-address gateway arms the single-flight monitor loop.
	if !isMonitorActive() {
		t.Fatal("applyIPsecTracked must arm IPsec peer failover monitor for multi-address gateway")
	}

	// Tick 1 starts dwell; tick 2 after timeout rotates .1 -> .2.
	d.tryIPsecPeerFailoverTick(ctx)
	clockMu.Lock()
	now = now.Add(10 * time.Second)
	clockMu.Unlock()
	d.tryIPsecPeerFailoverTick(ctx)

	raw, err := os.ReadFile(filepath.Join(dir, ipsec.BPFRXConfFile))
	if err != nil {
		t.Fatalf("read xpf.conf: %v", err)
	}
	if !strings.Contains(string(raw), "remote_addrs = 198.51.100.2,198.51.100.1") {
		t.Fatalf("expected rotated remote_addrs in xpf.conf, got:\n%s", string(raw))
	}

	// Factory reset: clearIPsecForReset disarms monitor and fences ticks;
	// failed reset restore + exitResetGeneration + resync re-arms cleanly.
	oldResetPath := resetIPsecStatePath
	resetIPsecStatePath = filepath.Join(dir, "nonexistent-state.json")
	t.Cleanup(func() { resetIPsecStatePath = oldResetPath })

	d.enterResetGeneration()
	beforeResetCalls := listCalls.Load()
	d.tryIPsecPeerFailoverTick(ctx)
	if listCalls.Load() != beforeResetCalls {
		t.Fatal("tick during reset must not invoke swanctl")
	}
	if err := d.clearIPsecForReset(); err != nil {
		t.Fatalf("clearIPsecForReset: %v", err)
	}
	if isMonitorActive() {
		t.Fatal("clearIPsecForReset must disarm peer failover monitor")
	}
	// Simulate failed factory reset restoring IPsec while resetting is still
	// latched, then exiting reset generation and re-syncing the monitor.
	if err := d.applyIPsecTracked(cfg); err != nil {
		t.Fatalf("restore IPsec during reset rollback: %v", err)
	}
	if isMonitorActive() {
		t.Fatal("monitor must stay disarmed while reset generation is still active")
	}
	d.exitResetGeneration()
	d.resyncIPsecPeerFailoverAfterFailedReset()
	if !isMonitorActive() {
		t.Fatal("failed factory reset must re-arm peer failover monitor after exitResetGeneration")
	}

	// Cancelled ctx, bootstrap mode, and Tier 0 background-apply fence all
	// suppress tryIPsecPeerFailoverTick without calling swanctl.
	cancelledCtx, cancelOne := context.WithCancel(context.Background())
	cancelOne()
	beforeFenceCalls := listCalls.Load()
	d.tryIPsecPeerFailoverTick(cancelledCtx)
	d.bootstrapMode.Store(true)
	d.tryIPsecPeerFailoverTick(ctx)
	d.bootstrapMode.Store(false)
	d.fenceBackgroundApplies()
	d.tryIPsecPeerFailoverTick(ctx)
	d.applyFenced.Store(false)
	if listCalls.Load() != beforeFenceCalls {
		t.Fatalf("fenced/cancelled/bootstrap ticks invoked swanctl (%d -> %d)", beforeFenceCalls, listCalls.Load())
	}

	// Single-address commit disarms the monitor loop.
	single := multiAddrDaemonConfig("198.51.100.1")
	if err := d.applyIPsecTracked(single); err != nil {
		t.Fatalf("apply single-address: %v", err)
	}
	if isMonitorActive() {
		t.Fatal("single-address config must disarm peer failover monitor")
	}

	// Re-arm with multi-address, then verify Tier 0 cancel + Tier 3 bounded stop latch.
	if err := d.applyIPsecTracked(cfg); err != nil {
		t.Fatalf("re-apply multi-address: %v", err)
	}
	d.cancelIPsecPeerFailoverLoop()
	if ok := d.stopIPsecPeerFailoverLoopWithBudget(time.Second); !ok {
		t.Fatal("stopIPsecPeerFailoverLoopWithBudget did not join cleanly")
	}
	// Late arm after shutdown latch must be a no-op.
	d.armIPsecPeerFailoverLoop()
	if isMonitorActive() {
		t.Fatal("failover monitor restarted after shutdown stop latched")
	}
}
