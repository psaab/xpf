package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/configstore/journal"
	"github.com/psaab/xpf/pkg/eventengine"
	"github.com/psaab/xpf/pkg/rpm"
)

type testClusterAuthProvider19452 struct {
	mu      sync.RWMutex
	key     []byte
	node    int
	cluster int
}

func (p *testClusterAuthProvider19452) ControlLinkAuthKey() []byte {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.key) == 0 {
		return nil
	}
	return append([]byte(nil), p.key...)
}

func (p *testClusterAuthProvider19452) ControlLinkAcceptedKeys() [][]byte {
	k := p.ControlLinkAuthKey()
	if len(k) == 0 {
		return nil
	}
	return [][]byte{k}
}

func (p *testClusterAuthProvider19452) NodeID() int {
	return p.node
}

func (p *testClusterAuthProvider19452) ClusterID() int {
	return p.cluster
}

func (p *testClusterAuthProvider19452) SetKey(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if key == "" {
		p.key = nil
		return
	}
	p.key = []byte(key)
}

func buildUnkeyedClusterConfig19452(hostName string) string {
	return `chassis {
 cluster {
  cluster-id 1;
  control-interface em0;
  peer-address 10.99.0.2;
  node 0;
  configuration-synchronize;
  redundancy-group 0 {
   node 0 priority 200;
   node 1 priority 100;
  }
 }
}
interfaces {
 em0 {
  unit 0 {
   family inet {
    address 10.99.0.1/24;
   }
  }
 }
}
system {
 host-name ` + hostName + `;
}
`
}

func countConfigSyncJournalRows19452(t *testing.T, configPath string) int {
	t.Helper()
	j := journal.New(filepath.Join(filepath.Dir(configPath), ".config.journal"))
	rows, err := j.Tail(0)
	if err != nil {
		t.Fatalf("journal.Tail(0): %v", err)
	}
	n := 0
	for _, r := range rows {
		if r != nil && r.Action == "config_sync" {
			n++
		}
	}
	return n
}

func commitLinesAsSuperuser19452(t *testing.T, d *Daemon, lines ...string) {
	t.Helper()
	if err := d.store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	defer d.store.ExitConfigure()
	for _, line := range lines {
		if err := d.store.SetFromInputAsPlantClass("", config.EventPlantClassSuperuser, line); err != nil {
			t.Fatalf("SetFromInputAsPlantClass(%q): %v", line, err)
		}
	}
	if _, err := d.store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	d.store.MarkActiveApplied()
}

// TestHandleConfigSyncWithProvenanceDeferredAndRealErrors19452 is RED on
// revert of the deferred ConfigApplyPendingError.PostApplyErr wrapping or
// non-nil error preservation in handleConfigSyncWithProvenance:
//   - Unauthenticated super-user config on a deferred-publication userspace
//     dataplane MUST return *cluster.ConfigApplyPendingError carrying
//     PostApplyErr == cluster.ErrConfigSyncQuarantined.
//   - A real non-nil error (RG0 authority refusal or compile/apply error) MUST
//     be returned verbatim and never masked as ErrConfigSyncQuarantined.
func TestHandleConfigSyncWithProvenanceDeferredAndRealErrors19452(t *testing.T) {
	isolateAuthorityAnchors16016(t)
	superUserCfg := renderSyncedConfigText(t,
		append(append([]string(nil), clusterLines9530...),
			"system host-name deferred-quarantine-19452",
			`event-options policy p events ping_test_failed`,
			`event-options policy p plant-class super-user`,
			`event-options policy p then change-configuration commands "set system host-name sync-fired"`,
		)...,
	)

	t.Run("deferred publication attaches PostApplyErr", func(t *testing.T) {
		d, dp := deferredDriftDaemon12235(t)
		standbyMgr := newClusterManager(false)
		t.Cleanup(standbyMgr.Stop)
		d.cluster = standbyMgr

		err := d.handleConfigSyncWithProvenance(superUserCfg, nil, false)
		var pending *cluster.ConfigApplyPendingError
		if !errors.As(err, &pending) || pending.Completion == nil {
			t.Fatalf("handleConfigSyncWithProvenance = %v, want *ConfigApplyPendingError with Completion", err)
		}
		if !errors.Is(pending.PostApplyErr, cluster.ErrConfigSyncQuarantined) {
			t.Fatalf("pending.PostApplyErr = %v, want %v", pending.PostApplyErr, cluster.ErrConfigSyncQuarantined)
		}
		if got := d.store.ActiveConfig().EventOptions[0].PlantClass; got != "" {
			t.Fatalf("quarantined deferred config retained PlantClass=%q, want empty", got)
		}
		d.policyInvalidationSnapshotPublished(dp.lastApply.Generation)
		if compErr, ok := deferredDriftAwait12235(t, pending.Completion); !ok || compErr != nil {
			t.Fatalf("deferred completion = (%v, ok=%v), want (nil, true)", compErr, ok)
		}
	})

	t.Run("RG0 authority refusal is not masked by quarantine", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "primary.db"))
		primaryMgr := newClusterManager(true)
		t.Cleanup(primaryMgr.Stop)
		d := &Daemon{
			store:            store,
			cluster:          primaryMgr,
			applySem:         semaphore.NewWeighted(1),
			applyBodyForTest: func(*config.Config) {},
		}
		err := d.handleConfigSyncWithProvenance(superUserCfg, nil, false)
		if !errors.Is(err, cluster.ErrConfigSyncRejectedAuthority) {
			t.Fatalf("handleConfigSyncWithProvenance on RG0 primary = %v, want %v", err, cluster.ErrConfigSyncRejectedAuthority)
		}
		if errors.Is(err, cluster.ErrConfigSyncQuarantined) {
			t.Fatalf("RG0 authority refusal was masked as ErrConfigSyncQuarantined: %v", err)
		}
	})

	t.Run("real apply error is not masked by quarantine", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "standby.db"))
		standbyMgr := newClusterManager(false)
		t.Cleanup(standbyMgr.Stop)
		applyBoom := errors.New("synthetic dataplane apply failure")
		d := &Daemon{
			store:            store,
			cluster:          standbyMgr,
			applySem:         semaphore.NewWeighted(1),
			applyBodyForTest: func(*config.Config) {},
			applyErrForTest:  applyBoom,
		}
		err := d.handleConfigSyncWithProvenance(superUserCfg, nil, false)
		if !errors.Is(err, applyBoom) {
			t.Fatalf("handleConfigSyncWithProvenance with apply error = %v, want %v", err, applyBoom)
		}
		if errors.Is(err, cluster.ErrConfigSyncQuarantined) {
			t.Fatalf("real apply error was masked as ErrConfigSyncQuarantined: %v", err)
		}
	})
}

// TestRepushAfterConnectionAuthUpgradeStaleSessionAndFallback19452 covers:
//   - stale-SessionSync guard: a retired SessionSync invoking
//     repushAfterConnectionAuthUpgrade (or OnConnectionAuthUpgraded) cannot
//     invalidate the successor SessionSync's push marker.
//   - fallback path: when resendPushedConfig returns false (no matching
//     recorded push digest), repushAfterConnectionAuthUpgrade invalidates the
//     push marker and drives reconcileConfigSyncToPeer.
func TestRepushAfterConnectionAuthUpgradeStaleSessionAndFallback19452(t *testing.T) {
	isolateAuthorityAnchors16016(t)
	d, pushes := newReconcileDaemon(t, true /*primary*/, 60*time.Second)
	d.configPeerStateForTest = func() (bool, bool) { return true, true }

	ssOld := cluster.NewSessionSync(":0", "10.0.0.2:4785", nil)
	ssNew := cluster.NewSessionSync(":0", "10.0.0.2:4785", nil)
	d.publishSessionSyncIfCurrent(0, ssOld)
	d.wireSessionSyncConfigCallbacks(ssOld)
	d.publishSessionSyncIfCurrent(0, ssNew)
	d.wireSessionSyncConfigCallbacks(ssNew)

	// Record a completed push for ssNew.
	d.syncPeerConnected.Store(true)
	epoch := d.syncPeerConnEpoch.Add(1)
	d.markConfigSyncPushedAtEpochGen(d.store.ShowActive(), epoch, 1)
	// Invoke stale ssOld callback directly: must be a no-op and preserve ssNew's push marker.
	ssOld.OnConnectionAuthUpgraded()
	d.configSyncMu.Lock()
	stillPushed := d.configSyncHasPushed
	d.configSyncMu.Unlock()
	if !stillPushed {
		t.Fatal("stale ssOld.OnConnectionAuthUpgraded cleared ssNew's push marker")
	}

	// Now exercise the fallback path on the live SessionSync: seed an unacked
	// send debt on liveA (over a real loopback socket), keep
	// configSyncPushedDigest empty so resendPushedConfig returns false, and
	// verify both the stale-ss re-check before invalidation and the fallback
	// invalidateConfigSyncPushedKeepWireGen + reconcileConfigSyncToPeer path.
	localAddr := freeTCPAddr18648(t)
	peerAddr := freeTCPAddr18648(t)
	liveA := cluster.NewSessionSync(localAddr, peerAddr, nil)
	liveA.SetRuntimeDomains(newClusterStubSessionStore18648(), nil)
	liveA.IsPrimaryFn = func() bool { return true }
	liveA.SetLocalSnapshotProtocolVersion(8)
	liveA.LocalBootEpochFn = func() uint64 { return 1 }
	liveA.LocalProcessTokenFn = func() uint64 { return 101 }
	liveB := cluster.NewSessionSync(peerAddr, localAddr, nil)
	liveB.SetRuntimeDomains(newClusterStubSessionStore18648(), nil)
	liveB.IsPrimaryFn = func() bool { return false }
	liveB.SetLocalSnapshotProtocolVersion(8)
	liveB.LocalBootEpochFn = func() uint64 { return 2 }
	liveB.LocalProcessTokenFn = func() uint64 { return 202 }
	liveB.OnConfigReceivedWithProvenance = func(string, []configstore.RenameDescriptor, bool) error {
		return cluster.ErrConfigSyncQuarantined
	}
	d.publishSessionSyncIfCurrent(0, liveA)
	d.wireSessionSyncConfigCallbacks(liveA)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := liveA.Start(ctx); err != nil {
		t.Fatalf("liveA.Start: %v", err)
	}
	defer liveA.Stop()
	if err := liveB.Start(ctx); err != nil {
		t.Fatalf("liveB.Start: %v", err)
	}
	defer liveB.Stop()
	waitUntil18648(t, 5*time.Second, "liveA connected to liveB", func() bool {
		return liveA.IsConnected() && liveB.IsConnected() && liveA.ConfigApplyAckCapable()
	})
	if !liveA.QueueConfigWithAncestryAtGeneration(d.store.ShowActive(), nil, liveA.ReserveConfigGen()) {
		t.Fatal("liveA failed to queue config for debt setup")
	}
	if stale, _ := liveA.PeerConfigStale(); !stale {
		t.Fatal("setup: liveA.PeerConfigStale() = false, want true")
	}
	// Mark pushed with empty configSyncPushedDigest so resendPushedConfig returns false.
	d.configSyncMu.Lock()
	d.configSyncHasPushed = true
	d.configSyncPushedEpoch = epoch
	d.configSyncPushedGen = configGenerationHash(d.store.ShowActive())
	d.configSyncPushedDigest = ""
	d.configSyncPushedWireGen = 0
	d.configSyncMu.Unlock()

	// Stale-ss re-check right before invalidateConfigSyncPushedKeepWireGen:
	// publish a successor ssNew while liveA still carries unacked debt and
	// invoke repushAfterConnectionAuthUpgrade(liveA). It must NOT clear ssNew's
	// push marker or trigger a reconcile push.
	d.publishSessionSyncIfCurrent(0, ssNew)
	beforeStale := pushes.Load()
	d.repushAfterConnectionAuthUpgrade(liveA)
	d.configSyncMu.Lock()
	stillPushedAfterStale := d.configSyncHasPushed
	d.configSyncMu.Unlock()
	if !stillPushedAfterStale || pushes.Load() != beforeStale {
		t.Fatalf("stale liveA repushAfterConnectionAuthUpgrade mutated successor state: pushed=%v pushes=%d (want true, %d)",
			stillPushedAfterStale, pushes.Load(), beforeStale)
	}

	// Re-publish liveA as current and verify the fallback path invalidates and reconciles.
	d.publishSessionSyncIfCurrent(0, liveA)
	beforePushes := pushes.Load()
	d.repushAfterConnectionAuthUpgrade(liveA)
	if got := pushes.Load(); got != beforePushes+1 {
		t.Fatalf("fallback repushAfterConnectionAuthUpgrade pushes = %d, want %d", got, beforePushes+1)
	}
}

// TestUnkeyedSuperuserPlantClassQuarantineNoAckAndRoleFlipSafety19452 is RED on
// revert of #19452:
//  1. Primary commits an event-policy with super-user plant-class and pushes
//     over an unauthenticated SessionSync stream.
//  2. Standby quarantines/strips plant-class locally (#10870), applies the rest
//     of the config, and WITHHOLDS syncMsgConfigApplyAck + keeps
//     lastAppliedConfigGen pinned.
//  3. Primary stays PeerConfigStale (refusing manual failover) and retains its
//     #9530/#15212 unshared-commit mark.
//  4. Repeated overdue-ACK re-pushes while still unkeyed take the standby's
//     already-applied shortcut (exact 1 config_sync journal row, #19486)
//     and still withhold ACK.
//  5. If RG0 flips while still unkeyed and the former standby pushes its
//     stripped tree back, the former primary raises a #9530 ConfigSyncDivergence
//     alarm (preserving its authentic tree in rollback 1) instead of silently
//     destroying automation on both nodes.
func TestUnkeyedSuperuserPlantClassQuarantineNoAckAndRoleFlipSafety19452(t *testing.T) {
	isolateAuthorityAnchors16016(t)
	baseLines := []string{
		"chassis cluster cluster-id 1",
		"chassis cluster authentication-key test-cluster-psk-19452-unkeyed",
		"chassis cluster control-interface em0",
		"chassis cluster peer-address 10.99.0.2",
		"interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"chassis cluster node 0",
		"chassis cluster redundancy-group 0 node 0 priority 200",
		"chassis cluster redundancy-group 0 node 1 priority 100",
		"chassis cluster configuration-synchronize",
		"system host-name fw-primary-19452",
		`event-options policy p events ping_test_failed`,
		`event-options policy p then change-configuration commands "set system host-name sync-fired"`,
	}

	primaryStore := newConfigStore(t, filepath.Join(t.TempDir(), "primary.db"))
	primaryStore.SetPeerReachableFn(func() bool { return true })
	primaryMgr := newClusterManager(true)
	t.Cleanup(primaryMgr.Stop)
	primaryDaemon := &Daemon{
		store:            primaryStore,
		cluster:          primaryMgr,
		startTime:        time.Now().Add(-60 * time.Second),
		applySem:         semaphore.NewWeighted(1),
		applyBodyForTest: func(*config.Config) {},
	}
	primaryDaemon.configPeerStateForTest = func() (bool, bool) { return true, true }
	commitLinesAsSuperuser19452(t, primaryDaemon, baseLines...)
	if got := primaryStore.ActiveConfig().EventOptions[0].PlantClass; got != config.EventPlantClassSuperuser {
		t.Fatalf("setup: primary PlantClass = %q, want %q", got, config.EventPlantClassSuperuser)
	}

	standbyConfigPath := filepath.Join(t.TempDir(), "standby.db")
	standbyStore := newConfigStore(t, standbyConfigPath)
	standbyMgr := newClusterManager(false)
	t.Cleanup(standbyMgr.Stop)
	standbyDaemon := &Daemon{
		store:            standbyStore,
		cluster:          standbyMgr,
		startTime:        time.Now().Add(-60 * time.Second),
		applySem:         semaphore.NewWeighted(1),
		applyBodyForTest: func(*config.Config) {},
	}
	standbyDaemon.configPeerStateForTest = func() (bool, bool) { return true, true }

	primaryAddr := freeTCPAddr18648(t)
	standbyAddr := freeTCPAddr18648(t)

	primarySS := cluster.NewSessionSync(primaryAddr, standbyAddr, nil)
	primarySS.SetRuntimeDomains(newClusterStubSessionStore18648(), nil)
	primarySS.IsPrimaryFn = func() bool { return true }
	primarySS.SetLocalSnapshotProtocolVersion(8)
	primarySS.LocalBootEpochFn = func() uint64 { return 1 }
	primarySS.LocalProcessTokenFn = func() uint64 { return 101 }
	primaryDaemon.publishSessionSyncIfCurrent(0, primarySS)
	primaryDaemon.wireSessionSyncConfigCallbacks(primarySS)
	primarySS.OnPeerConnected = func() {
		primaryDaemon.onSessionSyncPeerConnected()
		primaryDaemon.reconcileConfigSyncToPeer("peer-connect")
	}

	standbySS := cluster.NewSessionSync(standbyAddr, primaryAddr, nil)
	standbySS.SetRuntimeDomains(newClusterStubSessionStore18648(), nil)
	standbySS.IsPrimaryFn = func() bool { return false }
	standbySS.SetLocalSnapshotProtocolVersion(8)
	standbySS.LocalBootEpochFn = func() uint64 { return 2 }
	standbySS.LocalProcessTokenFn = func() uint64 { return 202 }
	standbyDaemon.publishSessionSyncIfCurrent(0, standbySS)
	standbyDaemon.wireSessionSyncConfigCallbacks(standbySS)

	var standbyCallbacksDone atomic.Int32
	origStandbyHandler := standbySS.OnConfigReceivedWithProvenance
	standbySS.OnConfigReceivedWithProvenance = func(text string, ancestry []configstore.RenameDescriptor, authed bool) error {
		defer standbyCallbacksDone.Add(1)
		return origStandbyHandler(text, ancestry, authed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := primarySS.Start(ctx); err != nil {
		t.Fatalf("primarySS.Start: %v", err)
	}
	stopped := false
	stopBoth := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		standbySS.Stop()
		primarySS.Stop()
	}
	defer stopBoth()
	if err := standbySS.Start(ctx); err != nil {
		t.Fatalf("standbySS.Start: %v", err)
	}

	waitUntil18648(t, 5*time.Second, "standby applied quarantined config", func() bool {
		cfg := standbyStore.ActiveConfig()
		return standbyCallbacksDone.Load() >= 1 &&
			cfg != nil && cfg.System.HostName == "fw-primary-19452" &&
			standbyStore.ActiveApplied() &&
			standbySS.ApplyingConfigGen() == 0 &&
			standbySS.TransferReadiness().PeerConfigGen != 0
	})

	// #10870 intact: standby stripped plant-class super-user locally.
	standbyCfg := standbyStore.ActiveConfig()
	if len(standbyCfg.EventOptions) != 1 || standbyCfg.EventOptions[0].PlantClass != "" {
		t.Fatalf("standby EventOptions = %+v, want stripped empty PlantClass", standbyCfg.EventOptions)
	}

	// #19452: standby MUST NOT have ACKed or advanced AppliedConfigGen;
	// primary MUST remain PeerConfigStale.
	time.Sleep(150 * time.Millisecond)
	if got := standbySS.Stats().ConfigApplyAcksSent; got != 0 {
		t.Fatalf("standby ConfigApplyAcksSent = %d, want 0 while quarantined", got)
	}
	if !standbySS.TransferReadiness().ConfigStale() {
		t.Fatal("standby TransferReadiness().ConfigStale() = false, want true while quarantined")
	}
	if stale, _ := primarySS.PeerConfigStale(); !stale {
		t.Fatal("primary PeerConfigStale() = false, want true while standby is quarantined")
	}
	if got := primarySS.PeerAppliedConfigGen(); got != 0 {
		t.Fatalf("primary PeerAppliedConfigGen = %d, want 0", got)
	}

	// Repeated overdue-ACK re-push while still unkeyed must NOT append extra
	// config_sync journal rows (#19486) and must still withhold ACK.
	journalBefore := countConfigSyncJournalRows19452(t, standbyConfigPath)
	if journalBefore != 1 {
		t.Fatalf("standby config_sync journal rows after initial quarantined apply = %d, want 1", journalBefore)
	}
	callbacksBefore := standbyCallbacksDone.Load()
	debtGen := primarySS.PendingPeerConfigAckGen()
	if debtGen == 0 {
		t.Fatal("primary PendingPeerConfigAckGen() = 0, want nonzero debt")
	}
	if !primaryDaemon.resendPushedConfig(primarySS, debtGen) {
		t.Fatal("resendPushedConfig returned false for pending unacked generation")
	}
	waitUntil18648(t, 5*time.Second, "standby completed repeated unkeyed re-push callback", func() bool {
		return standbyCallbacksDone.Load() > callbacksBefore && standbySS.ApplyingConfigGen() == 0
	})
	if got := countConfigSyncJournalRows19452(t, standbyConfigPath); got != 1 {
		t.Fatalf("unkeyed re-push appended journal rows: got %d, want 1", got)
	}
	if got := standbySS.Stats().ConfigApplyAcksSent; got != 0 {
		t.Fatalf("standby ConfigApplyAcksSent after unkeyed re-push = %d, want 0", got)
	}

	// Stop live TCP loops cleanly before mutating primaryDaemon.cluster for the
	// simulated unplanned RG0 role flip.
	stopBoth()

	// Unplanned RG0 role flip while STILL unkeyed: former standby pushes its
	// stripped tree back to former primary. Because primary's #9530 unshared
	// mark was NOT cleared by a false ACK, former primary MUST raise
	// ConfigSyncDivergence and retain the authentic tree in rollback 1.
	demotedPrimaryMgr := newClusterManager(false)
	t.Cleanup(demotedPrimaryMgr.Stop)
	primaryDaemon.cluster = demotedPrimaryMgr
	standbyStrippedText := standbyStore.ShowActive()
	if err := primaryDaemon.handleConfigSyncWithProvenance(standbyStrippedText, nil, false); err != nil {
		t.Fatalf("former primary applying stripped back-push: %v", err)
	}
	div, slot, ok := primaryStore.ConfigSyncDivergence()
	if !ok {
		t.Fatal("former primary silently accepted stripped tree after role flip with NO #9530 ConfigSyncDivergence alarm")
	}
	if slot != 1 {
		t.Fatalf("discarded authentic config rollback slot = %d, want 1 (div=%+v)", slot, div)
	}
}

// TestKeyIntroducingPushUpgradesInPlaceAndRestoresPlantClass19452 is RED on
// revert of either #19452's no-ACK quarantine OR OnConnectionAuthUpgraded
// immediate re-push:
//   - Primary and standby start connected on an unauthenticated stream (same
//     TCP connection / syncPeerConnEpoch).
//   - Primary commits chassis cluster authentication-key alongside an
//     event-options super-user policy.
//   - First push crosses unauthenticated -> standby strips plant-class and
//     withholds ACK, applies the key locally, and triggers #6628 in-place auth
//     upgrade on the SAME connection.
//   - OnConnectionAuthUpgraded fires on primary -> primary re-pushes over the
//     now-authenticated stream -> standby restores plant-class super-user and
//     sends ConfigApplyAck -> primary clears PeerConfigStale and #9530 mark.
//   - Subsequent RG0 failover pushes the full authentic tree back with ZERO
//     divergence alarm, and eventengine executes the super-user policy on the
//     standby.
//
// Tested for BOTH node-0 primary (upgrade initiator) and node-1 primary
// (upgrade responder).
func TestKeyIntroducingPushUpgradesInPlaceAndRestoresPlantClass19452(t *testing.T) {
	for _, tc := range []struct {
		name        string
		primaryNode int
		standbyNode int
	}{
		{name: "primary-node0-initiator", primaryNode: 0, standbyNode: 1},
		{name: "primary-node1-responder", primaryNode: 1, standbyNode: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateAuthorityAnchors16016(t)
			const psk = "cluster-key-introduce-19452"

			primaryAuth := &testClusterAuthProvider19452{cluster: 1, node: tc.primaryNode}
			standbyAuth := &testClusterAuthProvider19452{cluster: 1, node: tc.standbyNode}

			primaryStore := newConfigStore(t, filepath.Join(t.TempDir(), "primary.db"))
			primaryStore.SetPeerReachableFn(func() bool { return true })
			standbyStore := newConfigStore(t, filepath.Join(t.TempDir(), "standby.db"))

			primaryMgr := newClusterManager(true)
			t.Cleanup(primaryMgr.Stop)
			primaryDaemon := &Daemon{
				store:            primaryStore,
				cluster:          primaryMgr,
				startTime:        time.Now().Add(-60 * time.Second),
				applySem:         semaphore.NewWeighted(1),
				applyBodyForTest: func(*config.Config) {},
			}
			primaryDaemon.configPeerStateForTest = func() (bool, bool) { return true, true }

			var standbySS *cluster.SessionSync
			standbyMgr := newClusterManager(false)
			t.Cleanup(standbyMgr.Stop)
			standbyDaemon := &Daemon{
				store:     standbyStore,
				cluster:   standbyMgr,
				startTime: time.Now().Add(-60 * time.Second),
				applySem:  semaphore.NewWeighted(1),
				applyBodyForTest: func(cfg *config.Config) {
					// Mirror daemon_apply_tail.go:546: install the synced key
					// and trigger #6628 in-place auth upgrade.
					if cfg != nil && cfg.Chassis.Cluster != nil && cfg.Chassis.Cluster.ControlLinkAuthKey.Reveal() != "" {
						standbyAuth.SetKey(cfg.Chassis.Cluster.ControlLinkAuthKey.Reveal())
						if standbySS != nil {
							standbySS.ReconcileConnectionAuth("config-apply")
						}
					}
				},
			}
			standbyDaemon.configPeerStateForTest = func() (bool, bool) { return true, true }

			// Seed an initial unkeyed config (tolerant load, no super-user
			// event-policy) so both peers start connected and converged on an
			// unauthenticated link before the operator commits a key.
			seedText := buildUnkeyedClusterConfig19452("fw-seed-19452")
			if _, err := primaryStore.SyncApply(seedText, nil); err != nil {
				t.Fatalf("seed primary unkeyed config: %v", err)
			}
			primaryStore.MarkActiveApplied()

			primaryAddr := freeTCPAddr18648(t)
			standbyAddr := freeTCPAddr18648(t)

			primarySS := cluster.NewSessionSync(primaryAddr, standbyAddr, nil)
			primarySS.SetRuntimeDomains(newClusterStubSessionStore18648(), nil)
			primarySS.SetAuthProvider(primaryAuth)
			primarySS.IsPrimaryFn = func() bool { return true }
			primarySS.SetLocalSnapshotProtocolVersion(8)
			primarySS.LocalBootEpochFn = func() uint64 { return 1 }
			primarySS.LocalProcessTokenFn = func() uint64 { return 101 }
			primaryDaemon.publishSessionSyncIfCurrent(0, primarySS)
			primaryDaemon.wireSessionSyncConfigCallbacks(primarySS)
			primarySS.OnPeerConnected = func() {
				primaryDaemon.onSessionSyncPeerConnected()
				primaryDaemon.reconcileConfigSyncToPeer("peer-connect")
			}

			standbySS = cluster.NewSessionSync(standbyAddr, primaryAddr, nil)
			standbySS.SetRuntimeDomains(newClusterStubSessionStore18648(), nil)
			standbySS.SetAuthProvider(standbyAuth)
			standbySS.IsPrimaryFn = func() bool { return false }
			standbySS.SetLocalSnapshotProtocolVersion(8)
			standbySS.LocalBootEpochFn = func() uint64 { return 2 }
			standbySS.LocalProcessTokenFn = func() uint64 { return 202 }
			standbyDaemon.publishSessionSyncIfCurrent(0, standbySS)
			standbyDaemon.wireSessionSyncConfigCallbacks(standbySS)

			ctx, cancel := context.WithCancel(context.Background())
			stopped := false
			stopBoth := func() {
				if stopped {
					return
				}
				stopped = true
				cancel()
				standbySS.Stop()
				primarySS.Stop()
			}
			defer stopBoth()
			if err := primarySS.Start(ctx); err != nil {
				t.Fatalf("primarySS.Start: %v", err)
			}
			if err := standbySS.Start(ctx); err != nil {
				t.Fatalf("standbySS.Start: %v", err)
			}

			// Negative control: initial unkeyed config WITHOUT super-user
			// plant-class MUST apply, ACK, and converge cleanly.
			waitUntil18648(t, 5*time.Second, "initial unkeyed config converged and ACKed", func() bool {
				stale, _ := primarySS.PeerConfigStale()
				cfg := standbyStore.ActiveConfig()
				return primarySS.IsConnected() && standbySS.IsConnected() &&
					primarySS.ConfigApplyAckCapable() &&
					cfg != nil && cfg.System.HostName == "fw-seed-19452" &&
					!standbySS.TransferReadiness().ConfigStale() &&
					!stale
			})
			epochBeforeKey := primaryDaemon.syncPeerConnEpoch.Load()

			// Now primary commits BOTH the control-link authentication-key AND
			// a super-user event-policy on the existing unauthenticated stream.
			commitLinesAsSuperuser19452(t, primaryDaemon,
				"chassis cluster authentication-key "+psk,
				`event-options policy p events ping_test_failed`,
				`event-options policy p then change-configuration commands "set system host-name sync-fired"`,
			)
			primaryAuth.SetKey(psk)
			primarySS.ReconcileConnectionAuth("config-apply")
			if err := primaryDaemon.syncConfigToPeerWithAuthorization(nil); err != nil {
				t.Fatalf("syncConfigToPeerWithAuthorization: %v", err)
			}

			// Expect automatic convergence WITHOUT reconnect and WITHOUT
			// waiting for any 30s periodic tick:
			//  - first push crosses unauthenticated -> standby applies key,
			//    strips plant-class, withholds ACK, drives #6628 upgrade
			//  - OnConnectionAuthUpgraded re-pushes over the authenticated
			//    stream -> standby restores plant-class super-user & ACKs
			//  - primary clears PeerConfigStale and #9530 unshared mark.
			waitUntil18648(t, 5*time.Second, "in-place auth upgrade restored super-user plant-class and converged", func() bool {
				stale, _ := primarySS.PeerConfigStale()
				cfg := standbyStore.ActiveConfig()
				return cfg != nil && len(cfg.EventOptions) == 1 &&
					cfg.EventOptions[0].PlantClass == config.EventPlantClassSuperuser &&
					!standbySS.TransferReadiness().ConfigStale() &&
					!stale
			})

			// Connection upgraded IN PLACE (same syncPeerConnEpoch, no reconnect).
			if got := primaryDaemon.syncPeerConnEpoch.Load(); got != epochBeforeKey {
				t.Fatalf("syncPeerConnEpoch changed %d -> %d, expected in-place #6628 upgrade without reconnect",
					epochBeforeKey, got)
			}

			// Stop live TCP loops cleanly before running eventengine and
			// mutating primaryDaemon.cluster for the post-convergence role flip.
			stopBoth()

			// Verify standby's restored super-user event-policy actually fires.
			engine := eventengine.New(standbyStore, nil)
			defer engine.Close()
			cfg := standbyStore.ActiveConfig()
			engine.ApplyWithConfig(cfg.EventOptions, cfg)
			engine.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "owner", TestName: "probe"})
			waitUntil18648(t, 5*time.Second, "standby super-user event-policy fired", func() bool {
				return engine.Stats().Committed > 0
			})
			if got := standbyStore.ActiveConfig().System.HostName; got != "sync-fired" {
				t.Fatalf("standby event-policy host-name = %q, want sync-fired", got)
			}

			// Role flip back: standby's converged tree pushed to primary has
			// plant-class super-user intact and raises ZERO divergence alarm.
			demotedMgr := newClusterManager(false)
			t.Cleanup(demotedMgr.Stop)
			primaryDaemon.cluster = demotedMgr
			if err := primaryDaemon.handleConfigSyncWithProvenance(standbyStore.ShowActive(), nil, true); err != nil {
				t.Fatalf("post-convergence role flip apply: %v", err)
			}
			if div, slot, ok := primaryStore.ConfigSyncDivergence(); ok {
				t.Fatalf("unexpected divergence after converged role flip: slot=%d div=%+v", slot, div)
			}
			if got := primaryStore.ActiveConfig().EventOptions[0].PlantClass; got != config.EventPlantClassSuperuser {
				t.Fatalf("primary PlantClass after role flip = %q, want %q", got, config.EventPlantClassSuperuser)
			}
		})
	}
}

// TestUnkeyedConfigWithoutSuperuserPlantClassStillAcksAndConverges19452 is the
// negative control: unkeyed config sync carrying normal config or a non-super-
// user event-policy plant-class MUST NOT trigger quarantine and MUST still ACK
// and clear PeerConfigStale + #9530 unshared mark.
func TestUnkeyedConfigWithoutSuperuserPlantClassStillAcksAndConverges19452(t *testing.T) {
	isolateAuthorityAnchors16016(t)
	primaryStore := newConfigStore(t, filepath.Join(t.TempDir(), "primary.db"))
	primaryStore.SetPeerReachableFn(func() bool { return true })
	primaryMgr := newClusterManager(true)
	t.Cleanup(primaryMgr.Stop)
	primaryDaemon := &Daemon{
		store:            primaryStore,
		cluster:          primaryMgr,
		startTime:        time.Now().Add(-60 * time.Second),
		applySem:         semaphore.NewWeighted(1),
		applyBodyForTest: func(*config.Config) {},
	}
	primaryDaemon.configPeerStateForTest = func() (bool, bool) { return true, true }

	// Commit config with a non-superuser plant-class event-policy and push it
	// over an unauthenticated link (same posture as the key-introducing push).
	if err := primaryStore.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range []string{
		"chassis cluster cluster-id 1",
		"chassis cluster authentication-key test-cluster-psk-19452-nonsuper",
		"chassis cluster control-interface em0",
		"chassis cluster peer-address 10.99.0.2",
		"interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"chassis cluster node 0",
		"chassis cluster redundancy-group 0 node 0 priority 200",
		"chassis cluster redundancy-group 0 node 1 priority 100",
		"chassis cluster configuration-synchronize",
		"system host-name fw-nonsuper-19452",
		`event-options policy op events ping_test_failed`,
		`event-options policy op then change-configuration commands "set system host-name op-fired"`,
	} {
		if err := primaryStore.SetFromInputAsPlantClass("", "operator", line); err != nil {
			t.Fatalf("SetFromInputAsPlantClass(%q): %v", line, err)
		}
	}
	if _, err := primaryStore.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	primaryStore.ExitConfigure()
	primaryStore.MarkActiveApplied()

	standbyStore := newConfigStore(t, filepath.Join(t.TempDir(), "standby.db"))
	standbyMgr := newClusterManager(false)
	t.Cleanup(standbyMgr.Stop)
	standbyDaemon := &Daemon{
		store:            standbyStore,
		cluster:          standbyMgr,
		startTime:        time.Now().Add(-60 * time.Second),
		applySem:         semaphore.NewWeighted(1),
		applyBodyForTest: func(*config.Config) {},
	}

	primaryAddr := freeTCPAddr18648(t)
	standbyAddr := freeTCPAddr18648(t)

	primarySS := cluster.NewSessionSync(primaryAddr, standbyAddr, nil)
	primarySS.SetRuntimeDomains(newClusterStubSessionStore18648(), nil)
	primarySS.IsPrimaryFn = func() bool { return true }
	primarySS.SetLocalSnapshotProtocolVersion(8)
	primarySS.LocalBootEpochFn = func() uint64 { return 1 }
	primarySS.LocalProcessTokenFn = func() uint64 { return 101 }
	primaryDaemon.publishSessionSyncIfCurrent(0, primarySS)
	primaryDaemon.wireSessionSyncConfigCallbacks(primarySS)
	primarySS.OnPeerConnected = func() {
		primaryDaemon.onSessionSyncPeerConnected()
		primaryDaemon.reconcileConfigSyncToPeer("peer-connect")
	}

	standbySS := cluster.NewSessionSync(standbyAddr, primaryAddr, nil)
	standbySS.SetRuntimeDomains(newClusterStubSessionStore18648(), nil)
	standbySS.IsPrimaryFn = func() bool { return false }
	standbySS.SetLocalSnapshotProtocolVersion(8)
	standbySS.LocalBootEpochFn = func() uint64 { return 2 }
	standbySS.LocalProcessTokenFn = func() uint64 { return 202 }
	standbyDaemon.publishSessionSyncIfCurrent(0, standbySS)
	standbyDaemon.wireSessionSyncConfigCallbacks(standbySS)

	ctx, cancel := context.WithCancel(context.Background())
	stopped := false
	stopBoth := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		standbySS.Stop()
		primarySS.Stop()
	}
	defer stopBoth()
	if err := primarySS.Start(ctx); err != nil {
		t.Fatalf("primarySS.Start: %v", err)
	}
	if err := standbySS.Start(ctx); err != nil {
		t.Fatalf("standbySS.Start: %v", err)
	}

	waitUntil18648(t, 5*time.Second, "unkeyed non-superuser config converged and ACKed", func() bool {
		stale, _ := primarySS.PeerConfigStale()
		cfg := standbyStore.ActiveConfig()
		return cfg != nil && cfg.System.HostName == "fw-nonsuper-19452" &&
			len(cfg.EventOptions) == 1 && cfg.EventOptions[0].PlantClass == "operator" &&
			!standbySS.TransferReadiness().ConfigStale() &&
			!stale &&
			standbySS.Stats().ConfigApplyAcksSent > 0
	})

	// Stop live TCP loops cleanly before mutating primaryDaemon.cluster.
	stopBoth()

	// Primary's #9530 unshared mark MUST have been cleared by the ACK.
	demotedMgr := newClusterManager(false)
	t.Cleanup(demotedMgr.Stop)
	primaryDaemon.cluster = demotedMgr
	altCfg := buildUnkeyedClusterConfig19452("role-flipped-alt")
	if err := primaryDaemon.handleConfigSyncWithProvenance(altCfg, nil, false); err != nil {
		t.Fatalf("apply altCfg after ACK: %v", err)
	}
	if div, slot, ok := primaryStore.ConfigSyncDivergence(); ok {
		t.Fatalf("unshared mark was not cleared by ACK for non-superuser unkeyed config: slot=%d div=%+v", slot, div)
	}
}

// TestWireSessionSyncConfigCallbacksInstallsAuthUpgradeHook19452 pins that
// wireSessionSyncConfigCallbacks installs ss.OnConnectionAuthUpgraded.
func TestWireSessionSyncConfigCallbacksInstallsAuthUpgradeHook19452(t *testing.T) {
	d := newWiringTestDaemon()
	ss := newWiringTestSessionSync()
	d.wireSessionSyncConfigCallbacks(ss)
	if ss.OnConnectionAuthUpgraded == nil {
		t.Fatal("wireSessionSyncConfigCallbacks did not install ss.OnConnectionAuthUpgraded")
	}
}
