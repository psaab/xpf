package ipsec

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func multiGatewayFailoverConfig20324(gateways, childrenPerGW int, establish string) (*config.IPsecConfig, string) {
	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", establish)
	cfg.Gateways = make(map[string]*config.IPsecGateway, gateways)
	cfg.VPNs = make(map[string]*config.IPsecVPN, gateways*childrenPerGW)
	var connectingOut string
	unit := 0
	for g := 1; g <= gateways; g++ {
		gwName := fmt.Sprintf("gw%d", g)
		addrs := fmt.Sprintf("198.51.100.%d,198.51.100.%d", g*10+1, g*10+2)
		cfg.Gateways[gwName] = &config.IPsecGateway{
			Name:         gwName,
			Address:      addrs,
			Addresses:    config.SplitIPsecEndpointList(addrs),
			LocalAddress: "203.0.113.1",
			IKEPolicy:    "pol1",
			DPDEnable:    true,
			DPDInterval:  10,
			DPDThreshold: 3,
		}
		connectingOut += sampleConnectingSA(gwName, fmt.Sprintf("198.51.100.%d", g*10+1))
		for c := 1; c <= childrenPerGW; c++ {
			vpnName := fmt.Sprintf("vpn%d_%d", g, c)
			cfg.VPNs[vpnName] = &config.IPsecVPN{
				Name:             vpnName,
				Gateway:          gwName,
				GatewayRef:       gwName,
				BindInterface:    fmt.Sprintf("st0.%d", unit),
				IPsecPolicy:      "epol1",
				EstablishTunnels: establish,
			}
			unit++
		}
	}
	return cfg, connectingOut
}

// TestPeerFailoverInitiatesConcurrentlyWithinBudget20324 verifies that when
// multiple rotated gateways each have multiple children against blackholed
// peers:
//  1. Post-rotation initiations execute concurrently (shared opMu.RLock) rather
//     than serially, bounding 4 gateways x 2 children to ~1x initiate delay
//     instead of 8x;
//  2. Budget-deferred immediate children are persisted in pendingInitiateChildren,
//     suppress premature rotation off .2 while pending, and drain on the next
//     tick via DrainDeferredFailoverInitiatesContext;
//  3. Budget-deferred on-traffic children are NOT marked sawDialFailure=true,
//     do NOT rotate off an untested healthy backup .2, and drain on the next
//     tick;
//  4. Cancelled ctx aborts initiation promptly without launching swanctl or
//     poisoning sawDialFailure, and remaining budget < 1 s prevents wave
//     overhang (#20324).
func TestPeerFailoverInitiatesConcurrentlyWithinBudget20324(t *testing.T) {
	t.Run("4 gateways x 2 children initiate in parallel instead of serially", func(t *testing.T) {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout:             15 * time.Second,
			MaxBackoff:          60 * time.Second,
			InitiateBudget:      500 * time.Millisecond,
			InitiateConcurrency: 8,
			Now:                 func() time.Time { return now },
		})

		cfg, connectingOut := multiGatewayFailoverConfig20324(4, 2, "on-traffic")

		var mu sync.Mutex
		saOut := ""
		var activeInits atomic.Int32
		var peakInits atomic.Int32
		var totalInits atomic.Int32
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--initiate" {
				cur := activeInits.Add(1)
				for {
					prev := peakInits.Load()
					if cur <= prev || peakInits.CompareAndSwap(prev, cur) {
						break
					}
				}
				totalInits.Add(1)
				time.Sleep(100 * time.Millisecond)
				activeInits.Add(-1)
				return []byte("ok\n"), nil
			}
			mu.Lock()
			defer mu.Unlock()
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(saOut), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 4 of 4 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}

		mu.Lock()
		saOut = connectingOut
		mu.Unlock()
		if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
			t.Fatalf("seed tick: d=%+v err=%v", d, err)
		}

		now = now.Add(15 * time.Second)
		start := time.Now()
		decisions, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("ReconcilePeerFailover: %v", err)
		}
		if len(decisions) != 4 {
			t.Fatalf("decisions = %d, want 4", len(decisions))
		}
		if got := totalInits.Load(); got != 8 {
			t.Fatalf("total initiates = %d, want 8", got)
		}
		if peak := peakInits.Load(); peak < 2 {
			t.Fatalf("peak concurrent initiates = %d, want >= 2 (serial initiation blocks commits, #20324)", peak)
		}
		if elapsed >= 550*time.Millisecond {
			t.Fatalf("4x2 failover took %v, want parallel wave well below 800ms serial time (#20324)", elapsed)
		}
	})

	t.Run("deferred immediate children drain on next tick without premature rotation", func(t *testing.T) {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout:             15 * time.Second,
			MaxBackoff:          60 * time.Second,
			InitiateBudget:      50 * time.Millisecond,
			InitiateConcurrency: 2,
			Now:                 func() time.Time { return now },
		})

		cfg, _ := multiGatewayFailoverConfig20324(4, 1, "immediately")

		var initMu sync.Mutex
		var initiated []string
		sleepPerInit := 80 * time.Millisecond
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) >= 3 && args[0] == "--initiate" && args[1] == "--child" {
				initMu.Lock()
				initiated = append(initiated, args[2])
				d := sleepPerInit
				initMu.Unlock()
				if d > 0 {
					time.Sleep(d)
				}
				return []byte("ok\n"), nil
			}
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(""), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 4 of 4 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
			t.Fatalf("seed tick: d=%+v err=%v", d, err)
		}

		initMu.Lock()
		initiated = nil
		initMu.Unlock()
		now = now.Add(15 * time.Second)
		if _, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil {
			t.Fatalf("ReconcilePeerFailover: %v", err)
		}
		initMu.Lock()
		firstWave := slices.Clone(initiated)
		sleepPerInit = 0
		initMu.Unlock()
		if len(firstWave) != 2 {
			t.Fatalf("expected budget to cap at first wave (2 initiates), got %v (#20324)", firstWave)
		}
		if pending := m.pendingInitiateChildNames(); len(pending) != 2 {
			t.Fatalf("deferred immediate children in pendingInitiateChildren = %v, want 2 (#20324)", pending)
		}

		// Even after dwell elapses (seeded on a prior poll and then past 15s),
		// only the 2 already-initiated gateways may rotate off .2; the 2
		// gateways whose initial backup dial is still deferred must NOT rotate
		// off .2 before drain (#20324).
		targets := m.MultiAddrTargets(cfg, nil)
		now = now.Add(1 * time.Second)
		if d, err := m.EvaluatePeerFailoverForTargets(targets); err != nil || len(d) != 0 {
			t.Fatalf("post-rotation seed tick: d=%+v err=%v", d, err)
		}
		now = now.Add(20 * time.Second)
		decisions, err := m.EvaluatePeerFailoverForTargets(targets)
		if err != nil {
			t.Fatalf("EvaluatePeerFailoverForTargets: %v", err)
		}
		if len(decisions) != 2 {
			t.Fatalf("expected exactly 2 already-tried gateways to rotate after dwell while 2 deferred stay pinned, got %d (%+v)", len(decisions), decisions)
		}
		for _, d := range decisions {
			if !slices.Contains(firstWave, d.InitiateChildren[0]) {
				t.Fatalf("deferred gateway %s rotated off untested backup .2 before drain (#20324): %+v", d.ConnName, d)
			}
		}

		if err := m.DrainDeferredFailoverInitiatesContext(context.Background(), targets); err != nil {
			t.Fatalf("DrainDeferredFailoverInitiatesContext: %v", err)
		}
		initMu.Lock()
		allInits := slices.Clone(initiated)
		initMu.Unlock()
		if len(allInits) != 4 {
			t.Fatalf("after next-tick drain, total initiated children = %v, want all 4 (#20324)", allInits)
		}
		if pending := m.pendingInitiateChildNames(); len(pending) != 0 {
			t.Fatalf("pendingInitiateChildren after successful drain = %v, want empty (#20324)", pending)
		}
		tracker := m.existingFailoverTracker()
		tracker.mu.Lock()
		remDeferred := len(tracker.deferredInits)
		tracker.mu.Unlock()
		if remDeferred != 0 {
			t.Fatalf("deferredInits after successful drain = %d, want 0 (#20324)", remDeferred)
		}
	})

	t.Run("deferred on-traffic children do not set sawDialFailure and drain on next tick", func(t *testing.T) {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout:             15 * time.Second,
			MaxBackoff:          60 * time.Second,
			InitiateBudget:      50 * time.Millisecond,
			InitiateConcurrency: 2,
			Now:                 func() time.Time { return now },
		})

		cfg, connectingOut := multiGatewayFailoverConfig20324(4, 1, "on-traffic")

		var mu sync.Mutex
		saOut := ""
		var initiated []string
		sleepPerInit := 80 * time.Millisecond
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) >= 3 && args[0] == "--initiate" && args[1] == "--child" {
				mu.Lock()
				initiated = append(initiated, args[2])
				d := sleepPerInit
				mu.Unlock()
				if d > 0 {
					time.Sleep(d)
				}
				return []byte("ok\n"), nil
			}
			mu.Lock()
			defer mu.Unlock()
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(saOut), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 4 of 4 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		mu.Lock()
		saOut = connectingOut
		mu.Unlock()
		if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
			t.Fatalf("seed tick: d=%+v err=%v", d, err)
		}

		now = now.Add(15 * time.Second)
		if _, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil {
			t.Fatalf("ReconcilePeerFailover: %v", err)
		}

		mu.Lock()
		firstWave := slices.Clone(initiated)
		saOut = ""
		sleepPerInit = 0
		mu.Unlock()
		if len(firstWave) != 2 {
			t.Fatalf("first wave on-traffic initiates = %v, want 2", firstWave)
		}

		// Deferred on-traffic connections must NOT have sawDialFailure=true and
		// must NOT rotate off their untested backup .2 on the next evaluation.
		tracker := m.existingFailoverTracker()
		tracker.mu.Lock()
		for _, task := range tracker.deferredInits {
			if e := tracker.entries[task.connName]; e != nil && e.sawDialFailure {
				tracker.mu.Unlock()
				t.Fatalf("budget-deferred on-traffic gateway %s was falsely marked sawDialFailure=true (#20324)", task.connName)
			}
		}
		tracker.mu.Unlock()

		// After cooldown elapses with no SA, only the 2 already-dialed
		// firstWave gateways (which have sawConnecting=true) may rotate; the 2
		// deferred gateways must stay pinned on their untested backup .2 until
		// drained (#20324).
		now = now.Add(20 * time.Second)
		targets := m.MultiAddrTargets(cfg, nil)
		decisions, err := m.EvaluatePeerFailoverForTargets(targets)
		if err != nil {
			t.Fatalf("EvaluatePeerFailoverForTargets: %v", err)
		}
		if len(decisions) != 2 {
			t.Fatalf("expected exactly 2 already-dialed firstWave gateways to rotate while 2 deferred stay pinned, got %d (%+v)", len(decisions), decisions)
		}
		for _, d := range decisions {
			if !slices.Contains(firstWave, d.InitiateChildren[0]) {
				t.Fatalf("deferred on-traffic gateway %s rotated off untested backup .2 (#20324): %+v", d.ConnName, d)
			}
		}

		if err := m.DrainDeferredFailoverInitiatesContext(context.Background(), targets); err != nil {
			t.Fatalf("DrainDeferredFailoverInitiatesContext: %v", err)
		}
		mu.Lock()
		allInits := slices.Clone(initiated)
		mu.Unlock()
		if len(allInits) != 4 {
			t.Fatalf("after drain, on-traffic initiated children = %v, want all 4 (#20324)", allInits)
		}
		tracker.mu.Lock()
		remDeferred := len(tracker.deferredInits)
		tracker.mu.Unlock()
		if remDeferred != 0 {
			t.Fatalf("deferredInits after successful on-traffic drain = %d, want 0 (#20324)", remDeferred)
		}
	})

	t.Run("cancelled ctx aborts promptly without swanctl calls or sawDialFailure", func(t *testing.T) {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout:             15 * time.Second,
			MaxBackoff:          60 * time.Second,
			InitiateBudget:      5 * time.Second,
			InitiateConcurrency: 4,
			Now:                 func() time.Time { return now },
		})

		cfg, connectingOut := multiGatewayFailoverConfig20324(2, 1, "on-traffic")
		var initCalls atomic.Int32
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--initiate" {
				initCalls.Add(1)
				return []byte("ok\n"), nil
			}
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(connectingOut), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 2 of 2 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}
		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		targets := m.MultiAddrTargets(cfg, nil)
		if d, err := m.EvaluatePeerFailoverForTargets(targets); err != nil || len(d) != 0 {
			t.Fatalf("seed tick: d=%+v err=%v", d, err)
		}
		now = now.Add(15 * time.Second)
		decisions, err := m.EvaluatePeerFailoverForTargets(targets)
		if err != nil || len(decisions) != 2 {
			t.Fatalf("evaluate: d=%+v err=%v", decisions, err)
		}

		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err = m.ApplyPeerFailoverDecisionsContext(cctx, cfg, decisions, UnknownGeneration, ApplyHooks{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled ApplyPeerFailoverDecisionsContext err = %v, want context.Canceled (#20324)", err)
		}
		if got := initCalls.Load(); got != 0 {
			t.Fatalf("cancelled context still launched %d initiate calls, want 0 (#20324)", got)
		}
		tracker := m.existingFailoverTracker()
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		if len(tracker.deferredInits) != 2 {
			t.Fatalf("deferredInits after cancelled ctx = %d, want 2 (#20324)", len(tracker.deferredInits))
		}
		for name, entry := range tracker.entries {
			if entry != nil && entry.sawDialFailure {
				t.Fatalf("cancelled ctx falsely marked %s sawDialFailure=true (#20324)", name)
			}
		}
	})
}
