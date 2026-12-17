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

func sampleChildInstalledSA20753(conn, child, remote string) string {
	return fmt.Sprintf(`%s: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  '203.0.113.1' @ 203.0.113.1[500]
  remote '%s' @ %s[500]
  %s: #2, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
`, conn, remote, remote, child)
}

// #20597: live immediate-mode gateways with active CONNECTING SAs must NOT
// serialize eager child initiations inside settleAfterReloadWithResult before
// ApplyPeerFailoverDecisionsContext starts its bounded concurrent wave.
func TestPeerFailoverLiveImmediateChildrenUseBoundedWave_20597(t *testing.T) {
	dir := t.TempDir()
	m := NewWithConfigDir(dir)
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout:             15 * time.Second,
		MaxBackoff:          60 * time.Second,
		InitiateBudget:      500 * time.Millisecond,
		InitiateConcurrency: 8,
		Now:                 func() time.Time { return now },
	})

	cfg, connectingOut := multiGatewayFailoverConfig20324(4, 2, "immediately")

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
		if len(args) > 0 && args[0] == "--terminate" {
			// Live CONNECTING SA teardown succeeds -> triggers changed+terminated path.
			saOut = ""
			return []byte("terminate completed successfully\n"), nil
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

	totalInits.Store(0)
	peakInits.Store(0)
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
		t.Fatalf("total initiates = %d, want 8 (deduplicated once per child)", got)
	}
	if peak := peakInits.Load(); peak < 2 {
		t.Fatalf("peak concurrent initiates = %d, want >= 2 (live immediate children ran serially, #20597)", peak)
	}
	if elapsed >= 550*time.Millisecond {
		t.Fatalf("4x2 live immediate failover took %v, want bounded parallel wave << 800ms (#20597)", elapsed)
	}
}

// #20749: a launched failover initiate whose command errors right after the
// local wave deadline expires (with a live parent context) must not trap the
// connection in deferredInits forever; advancing dwell with empty SA snapshots
// must eventually select peer 3.
func TestPeerFailoverLaunchedTimeoutAdvancesToThirdPeer_20749(t *testing.T) {
	dir := t.TempDir()
	m := NewWithConfigDir(dir)
	now := time.Date(2026, 12, 16, 14, 30, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout:             15 * time.Second,
		MaxBackoff:          60 * time.Second,
		InitiateBudget:      40 * time.Millisecond,
		InitiateConcurrency: 2,
		Now:                 func() time.Time { return now },
	})

	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2,198.51.100.3", "on-traffic")
	var mu sync.Mutex
	saOut := ""
	m.swanctl = func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--initiate" {
			// Exceed the 40ms wave budget and return a timeout error while parent ctx is live.
			time.Sleep(65 * time.Millisecond)
			return []byte("initiate timed out\n"), errors.New("exit status 1")
		}
		mu.Lock()
		defer mu.Unlock()
		if len(args) > 0 && args[0] == "--list-sas" {
			return []byte(saOut), nil
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}

	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	targets := m.MultiAddrTargets(cfg, nil)
	if len(targets) != 1 {
		t.Fatalf("targets = %d, want 1", len(targets))
	}
	connName := targets[0].ConnName

	// Seed CONNECTING on peer 1 and rotate to peer 2.
	mu.Lock()
	saOut = sampleConnectingSA(connName, "198.51.100.1")
	mu.Unlock()
	if d, err := m.EvaluatePeerFailoverForTargets(targets); err != nil || len(d) != 0 {
		t.Fatalf("seed tick: d=%+v err=%v", d, err)
	}
	now = now.Add(15 * time.Second)
	decisions, err := m.EvaluatePeerFailoverForTargets(targets)
	if err != nil || len(decisions) != 1 || decisions[0].ToPeer != "198.51.100.2" {
		t.Fatalf("first rotation = (%+v, %v), want -> 198.51.100.2", decisions, err)
	}
	if _, err := m.ApplyPeerFailoverDecisionsContext(context.Background(), cfg, decisions, UnknownGeneration, ApplyHooks{}); err != nil {
		t.Fatalf("ApplyPeerFailoverDecisionsContext: %v", err)
	}

	// After the launched dial timed out on the wave budget, the connection must
	// NOT remain blocked in deferredInits.
	tracker := m.existingFailoverTracker()
	tracker.mu.Lock()
	hasDef := tracker.hasDeferredForConnLocked(connName)
	tracker.mu.Unlock()
	if hasDef {
		t.Fatal("launched-and-timed-out task remained deferred indefinitely, blocking peer 3 (#20749)")
	}

	// Advance past dwell/cooldown with empty SA snapshots: peer 3 MUST be selected.
	mu.Lock()
	saOut = ""
	mu.Unlock()
	now = now.Add(35 * time.Second)
	nextDecisions, err := m.EvaluatePeerFailoverForTargets(targets)
	if err != nil {
		t.Fatalf("EvaluatePeerFailoverForTargets after timeout: %v", err)
	}
	if len(nextDecisions) != 1 || nextDecisions[0].ToPeer != "198.51.100.3" {
		t.Fatalf("second rotation = %+v, want rotation to peer 3 (198.51.100.3) (#20749)", nextDecisions)
	}
}

// #20753: a CONNECTING or ESTABLISHED/INSTALLED sibling child A must NOT erase
// unstarted sibling child B's deferred task or persisted pendingInitiateChildren
// retry; only positive child-specific active evidence for B may settle B.
func TestPeerFailoverSiblingSADoesNotEraseUnstartedChildRetry_20753(t *testing.T) {
	dir := t.TempDir()
	m := NewWithConfigDir(dir)
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout:             15 * time.Second,
		MaxBackoff:          60 * time.Second,
		InitiateBudget:      40 * time.Millisecond,
		InitiateConcurrency: 1,
		Now:                 func() time.Time { return now },
	})

	cfg, _ := multiGatewayFailoverConfig20324(1, 2, "immediately")
	var mu sync.Mutex
	saOut := ""
	var initiated []string
	sleepPerInit := 60 * time.Millisecond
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
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}

	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	targets := m.MultiAddrTargets(cfg, nil)
	if len(targets) != 1 || len(targets[0].ImmediateChildren) != 2 {
		t.Fatalf("targets = %+v, want 1 gateway with 2 immediate children", targets)
	}
	childA := targets[0].ImmediateChildren[0]
	childB := targets[0].ImmediateChildren[1]

	// Seed rotation to .2 with concurrency=1, budget=40ms: A starts and B is deferred.
	if d, err := m.EvaluatePeerFailoverForTargets(targets); err != nil || len(d) != 0 {
		t.Fatalf("seed: d=%+v err=%v", d, err)
	}
	now = now.Add(15 * time.Second)
	decisions, err := m.EvaluatePeerFailoverForTargets(targets)
	if err != nil || len(decisions) != 1 {
		t.Fatalf("evaluate: d=%+v err=%v", decisions, err)
	}
	mu.Lock()
	initiated = nil
	mu.Unlock()
	if _, err := m.ApplyPeerFailoverDecisionsContext(context.Background(), cfg, decisions, UnknownGeneration, ApplyHooks{}); err != nil {
		t.Fatalf("ApplyPeerFailoverDecisionsContext: %v", err)
	}
	if pending := m.pendingInitiateChildNames(); !slices.Contains(pending, childB) {
		t.Fatalf("expected deferred childB %s in pendingInitiateChildren, got %v", childB, pending)
	}

	// 1. Feed CONNECTING for gw1 (no child B) and evaluate: B MUST survive!
	mu.Lock()
	saOut = sampleConnectingSA("gw1", "198.51.100.12")
	mu.Unlock()
	now = now.Add(2 * time.Second)
	if _, err := m.EvaluatePeerFailoverForTargets(targets); err != nil {
		t.Fatalf("EvaluatePeerFailoverForTargets(CONNECTING): %v", err)
	}
	// 2. Feed ESTABLISHED + INSTALLED for sibling child A ONLY: B MUST survive Evaluate!
	mu.Lock()
	saOut = sampleChildInstalledSA20753("gw1", childA, "198.51.100.12")
	sleepPerInit = 0
	initiated = nil
	mu.Unlock()
	now = now.Add(2 * time.Second)
	if _, err := m.EvaluatePeerFailoverForTargets(targets); err != nil {
		t.Fatalf("EvaluatePeerFailoverForTargets(childA INSTALLED): %v", err)
	}
	if pending := m.pendingInitiateChildNames(); !slices.Contains(pending, childB) {
		t.Fatalf("childB %s erased from pendingInitiateChildren while only sibling %s was active: %v (#20753)",
			childB, childA, pending)
	}

	// Drain with only child A installed: B MUST NOT be cleared as succeeded; it MUST initiate once!
	if err := m.DrainDeferredFailoverInitiatesContext(context.Background(), targets); err != nil {
		t.Fatalf("DrainDeferredFailoverInitiatesContext: %v", err)
	}
	mu.Lock()
	drained := slices.Clone(initiated)
	mu.Unlock()
	if !slices.Equal(drained, []string{childB}) {
		t.Fatalf("drain initiated = %v, want [%s] (#20753)", drained, childB)
	}
	if pending := m.pendingInitiateChildNames(); len(pending) != 0 {
		t.Fatalf("pendingInitiateChildren after B initiated = %v, want empty", pending)
	}

	// 3. Positive control: when snapshot explicitly contains INSTALLED child B,
	// drain settles B without another dial.
	tracker := m.existingFailoverTracker()
	tracker.mu.Lock()
	tracker.putDeferredLocked(failoverInitTask{connName: "gw1", child: childB, isImmediate: true})
	tracker.mu.Unlock()
	m.settlePendingInitiateChildren(nil, []string{childB}, nil, false)
	mu.Lock()
	saOut = sampleChildInstalledSA20753("gw1", childB, "198.51.100.12")
	initiated = nil
	mu.Unlock()
	if err := m.DrainDeferredFailoverInitiatesContext(context.Background(), targets); err != nil {
		t.Fatalf("DrainDeferredFailoverInitiatesContext (B already installed): %v", err)
	}
	mu.Lock()
	redialed := slices.Clone(initiated)
	mu.Unlock()
	if len(redialed) != 0 {
		t.Fatalf("installed childB was redialed: %v", redialed)
	}
	if pending := m.pendingInitiateChildNames(); len(pending) != 0 {
		t.Fatalf("installed childB not settled in pendingInitiateChildren: %v", pending)
	}
}

// #20792: evaluating G unrelated healthy gateways while 1 gateway has D
// deferred children must avoid O(G*D) full pending-child scans, and removing
// one gateway must clear exactly its own deferred children.
func TestPeerFailoverDeferredConnIndexLinearScaling_20792(t *testing.T) {
	measure := func(gCount, dCount int) int {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 16, 15, 30, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 15 * time.Second,
			Now:     func() time.Time { return now },
		})

		targets := make([]MultiAddrTarget, 0, gCount+1)
		var saBuf string
		for g := 1; g <= gCount; g++ {
			name := fmt.Sprintf("healthy-gw-%03d", g)
			child := fmt.Sprintf("healthy-ch-%03d", g)
			remote := fmt.Sprintf("198.51.%d.%d", g/200+1, g%200+1)
			targets = append(targets, MultiAddrTarget{
				ConnName:   name,
				Addrs:      []string{remote, "203.0.113.2"},
				ChildNames: []string{child},
			})
			saBuf += sampleChildInstalledSA20753(name, child, remote)
		}
		deferredChildren := make([]string, 0, dCount)
		for i := 1; i <= dCount; i++ {
			deferredChildren = append(deferredChildren, fmt.Sprintf("def-ch-%03d", i))
		}
		targets = append(targets, MultiAddrTarget{
			ConnName:          "deferred-gw",
			Addrs:             []string{"198.51.200.1", "198.51.200.2"},
			HasImmediate:      true,
			ChildNames:        deferredChildren,
			ImmediateChildren: deferredChildren,
		})

		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(saBuf), nil
			}
			return []byte("ok\n"), nil
		}

		// Prime tracker entries and seed D deferred tasks on deferred-gw.
		if _, err := m.EvaluatePeerFailoverForTargets(targets); err != nil {
			t.Fatalf("prime EvaluatePeerFailoverForTargets: %v", err)
		}
		tr := m.existingFailoverTracker()
		tr.mu.Lock()
		for _, ch := range deferredChildren {
			tr.putDeferredLocked(failoverInitTask{connName: "deferred-gw", child: ch, isImmediate: true})
		}
		tr.deferredVisits = 0
		tr.mu.Unlock()

		if _, err := m.EvaluatePeerFailoverForTargets(targets); err != nil {
			t.Fatalf("measured EvaluatePeerFailoverForTargets: %v", err)
		}
		tr.mu.Lock()
		visits := tr.deferredVisits
		rem := len(tr.deferredInits)
		tr.mu.Unlock()
		if rem != dCount {
			t.Fatalf("pending deferredInits = %d, want %d", rem, dCount)
		}
		return visits
	}

	smallVisits := measure(20, 20)
	largeVisits := measure(80, 80)
	// Quadratic O(G*D) would jump from >=400 to >=6400; with connection indexing
	// unrelated healthy gateways do 0 deferred scans and only the 1 deferred conn
	// is inspected in prune.
	if largeVisits > 16 || smallVisits > 16 {
		t.Fatalf("deferred visits scaled non-linearly: small(20x20)=%d large(80x80)=%d, want <=16 (#20792)",
			smallVisits, largeVisits)
	}

	// Removing one gateway with several children clears only its own children.
	m := NewWithConfigDir(t.TempDir())
	tr := m.failoverTracker()
	tr.mu.Lock()
	tr.putDeferredLocked(failoverInitTask{connName: "gwA", child: "a1", isImmediate: true})
	tr.putDeferredLocked(failoverInitTask{connName: "gwA", child: "a2", isImmediate: true})
	tr.putDeferredLocked(failoverInitTask{connName: "gwB", child: "b1", isImmediate: true})
	tr.clearDeferredForConnLocked("gwA")
	if len(tr.deferredInits) != 1 || tr.deferredInits["b1"].connName != "gwB" {
		t.Fatalf("clearDeferredForConnLocked(gwA) left %+v, want only gwB/b1", tr.deferredInits)
	}
	if tr.hasDeferredForConnLocked("gwA") || !tr.hasDeferredForConnLocked("gwB") {
		t.Fatalf("conn index inconsistent after clearDeferredForConnLocked(gwA)")
	}
	tr.mu.Unlock()
}

// #20597: promotedOverrideConns must only defer eager initiates for connections
// whose peer override actually promoted on a candidate-proven outcome; non-
// candidate partial rollbacks must NOT suppress settle-time reinitiation and
// drop deferred eager tasks.
func TestPeerFailoverDeferredEagerNotDroppedOnPartialOrUnpromoted_20597(t *testing.T) {
	// 1. Unit check of promotedOverrideConns filtering.
	overrides := map[string]string{"gw1": "198.51.100.2", "gw2": "198.51.100.4"}
	names := map[string]bool{"gw1": true, "gw2": true}
	applied := map[string]string{"gw1": "198.51.100.2", "gw2": "198.51.100.3"}
	got := promotedOverrideConns(overrides, names, applied)
	if !got["gw1"] || got["gw2"] || len(got) != 1 {
		t.Fatalf("promotedOverrideConns = %+v, want only gw1", got)
	}

	// 2. Non-candidate partial rollback (candidateSubset=false): deferredEager
	// must NOT be passed to settleAfterReloadWithResult so changed live
	// immediate survivors are still reinitiated instead of silently dropped.
	dir := t.TempDir()
	m := NewWithConfigDir(dir)
	cfg, _ := multiGatewayFailoverConfig20324(1, 1, "immediately")
	var initiated []string
	var mu sync.Mutex
	m.swanctl = func(args ...string) ([]byte, error) {
		if len(args) >= 3 && args[0] == "--initiate" && args[1] == "--child" {
			mu.Lock()
			initiated = append(initiated, args[2])
			mu.Unlock()
			return []byte("ok\n"), nil
		}
		if len(args) > 0 && args[0] == "--list-sas" {
			return []byte(sampleConnectingSA("gw1", "198.51.100.11")), nil
		}
		return []byte("ok\n"), nil
	}

	// Seed prior loaded state with gw1 hash "old".
	m.mu.Lock()
	m.prevConnNames = map[string]bool{"gw1": true}
	m.prevConnHashes = map[string]string{"gw1": "old-hash"}
	m.mu.Unlock()

	pae := &partialApplyError{
		names:           map[string]bool{"gw1": true},
		hashes:          map[string]string{"gw1": "recovered-hash"},
		appliedPeers:    map[string]string{"gw1": "198.51.100.11"},
		candidateSubset: false,
		err:             errors.New("partial reload fell back to prior peer"),
	}
	res, err := m.settleAfterReloadWithResult(reloadOutcome{
		names:           pae.names,
		hashes:          pae.hashes,
		appliedPeers:    pae.appliedPeers,
		deferEagerConns: nil, // candidateSubset=false => never defer!
		partial:         true,
		candidateProven: false,
		err:             pae,
	}, cfg, ApplyHooks{})
	if err == nil {
		t.Fatal("expected partialApplyError to propagate")
	}
	if len(res.deferredEagerTasks) != 0 {
		t.Fatalf("non-candidate partial outcome deferred tasks = %+v, want empty", res.deferredEagerTasks)
	}
	mu.Lock()
	gotInits := slices.Clone(initiated)
	mu.Unlock()
	if len(gotInits) != 1 || gotInits[0] != "vpn1_1" {
		t.Fatalf("non-candidate partial outcome initiated = %v, want [vpn1_1] (must not drop eager initiate, #20597)", gotInits)
	}
}

var _ = config.IPsecConfig{}
