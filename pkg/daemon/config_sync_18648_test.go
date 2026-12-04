package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpruntime "github.com/psaab/xpf/pkg/dataplane/runtime"
)

func freeTCPAddr18648(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func newAuthorityReconcileFixture18648(t *testing.T) (*Daemon, *cluster.SessionSync, func() []queuedConfig18648) {
	t.Helper()
	d, _ := newReconcileDaemon(t, true /*RG0 primary*/, 60*time.Second)
	d.configSyncPushForTest = nil
	ss := cluster.NewSessionSync(":0", "10.99.0.2:4785", nil)
	ss.SetConnectedForTesting(true)
	d.clusterCommsMu.Lock()
	d.sessionSync = ss
	d.clusterCommsMu.Unlock()
	d.wireSessionSyncConfigCallbacks(ss)
	d.configPeerStateForTest = func() (bool, bool) { return true, true }

	var mu sync.Mutex
	var queued []queuedConfig18648
	d.configSyncQueueForTest = func(text string, gen uint64) bool {
		mu.Lock()
		queued = append(queued, queuedConfig18648{text: text, gen: gen})
		mu.Unlock()
		return true
	}
	return d, ss, func() []queuedConfig18648 {
		mu.Lock()
		defer mu.Unlock()
		return append([]queuedConfig18648(nil), queued...)
	}
}

type queuedConfig18648 struct {
	text string
	gen  uint64
}

// TestAuthorityReusesConfigGenAcrossReconnectAndCapabilities18648 pins the
// #18648 root-cause fix on the RG0 authority: when the active config has not
// changed, peer-connect, peer-capabilities discovery, and subsequent reconnects
// MUST reuse the bound authoritative generation (leaving configGenCounter — and
// therefore concurrent cold-prime bulk session stamps — unchanged).
func TestAuthorityReusesConfigGenAcrossReconnectAndCapabilities18648(t *testing.T) {
	d, ss, queued := newAuthorityReconcileFixture18648(t)
	initialGen := ss.CurrentConfigGen()
	if initialGen == 0 {
		t.Fatal("fixture: SessionSync CurrentConfigGen must be nonzero")
	}

	// 1. Peer connects -> binds active config to initialGen without bumping counter.
	d.reconcileConfigSyncToPeer("peer-connect")
	if got := ss.CurrentConfigGen(); got != initialGen {
		t.Fatalf("peer-connect bumped configGenCounter from %d to %d", initialGen, got)
	}

	// 2. Peer capabilities learned (production OnPeerCapabilitiesChanged handler)
	//    -> re-pushes the SAME generation without bumping counter.
	ss.OnPeerCapabilitiesChanged()
	if got := ss.CurrentConfigGen(); got != initialGen {
		t.Fatalf("OnPeerCapabilitiesChanged bumped configGenCounter from %d to %d", initialGen, got)
	}

	// 3. Peer disconnects and reconnects -> STILL reuses initialGen.
	d.onSessionSyncPeerDisconnected()
	d.onSessionSyncPeerConnected()
	d.reconcileConfigSyncToPeer("peer-connect")
	if got := ss.CurrentConfigGen(); got != initialGen {
		t.Fatalf("reconnect bumped configGenCounter from %d to %d", initialGen, got)
	}

	got := queued()
	if len(got) != 3 {
		t.Fatalf("queued pushes = %d, want 3 (peer-connect, capabilities, reconnect)", len(got))
	}
	for i, q := range got {
		if q.gen != initialGen {
			t.Fatalf("push #%d carried gen=%d, want unchanged bound gen=%d", i+1, q.gen, initialGen)
		}
	}
}

// TestAuthorityCommitAndABARollbackAllocateStrictlyNewerConfigGen18648 proves
// that any real config change — including an A -> B -> A rollback where the
// config text returns to policy-A — advances store activeGen and allocates a
// strictly newer wire generation on BOTH operator push and reconcile paths.
func TestAuthorityCommitAndABARollbackAllocateStrictlyNewerConfigGen18648(t *testing.T) {
	d, ss, queued := newAuthorityReconcileFixture18648(t)
	textA := d.store.ShowActive()

	// Initial push of policy-A via reconcile.
	d.reconcileConfigSyncToPeer("peer-connect")
	q := queued()
	if len(q) != 1 {
		t.Fatalf("initial pushes = %d, want 1", len(q))
	}
	genA1 := q[0].gen

	// Commit policy-B and push via reconcile (models commit push missed/deferred).
	commitHostName(t, d.store, "policy-B-host")
	d.reconcileConfigSyncToPeer("reconcile-loop")
	q = queued()
	if len(q) != 2 {
		t.Fatalf("pushes after policy-B commit = %d, want 2", len(q))
	}
	genB := q[1].gen
	if genB <= genA1 {
		t.Fatalf("policy-B gen=%d must be strictly greater than policy-A gen=%d", genB, genA1)
	}
	if got := ss.CurrentConfigGen(); got != genB {
		t.Fatalf("configGenCounter = %d, want %d after policy-B", got, genB)
	}

	// Roll back policy-B -> policy-A (exact same config text as initial A!).
	// newConfigSyncStore stays in configure mode across Commits.
	if err := d.store.Rollback(1); err != nil {
		t.Fatalf("Rollback(1): %v", err)
	}
	if _, err := d.store.Commit(); err != nil {
		t.Fatalf("Commit rollback: %v", err)
	}
	if got := d.store.ShowActive(); got != textA {
		t.Fatalf("fixture: rollback text mismatch:\ngot:\n%s\nwant:\n%s", got, textA)
	}

	// Reconcile after rollback MUST allocate a strictly newer generation even
	// though the active text returned to textA.
	d.reconcileConfigSyncToPeer("reconcile-loop")
	q = queued()
	if len(q) != 3 {
		t.Fatalf("pushes after A->B->A rollback = %d, want 3", len(q))
	}
	genA2 := q[2].gen
	if genA2 <= genB {
		t.Fatalf("rollback policy-A gen=%d must be strictly greater than policy-B gen=%d (fail-closed A->B->A)", genA2, genB)
	}
	if got := ss.CurrentConfigGen(); got != genA2 {
		t.Fatalf("configGenCounter = %d, want %d after rollback", got, genA2)
	}

	// Subsequent reconnect with unchanged rolled-back A reuses genA2.
	d.onSessionSyncPeerDisconnected()
	d.onSessionSyncPeerConnected()
	d.reconcileConfigSyncToPeer("peer-connect")
	q = queued()
	if len(q) != 4 || q[3].gen != genA2 {
		t.Fatalf("post-rollback reconnect push = %+v, want reused genA2=%d", q, genA2)
	}
}

// TestAuthorityNackRefusalAndDemotionForceFreshConfigGen18648 verifies that
// peer NACK (#7328), dual-active authority refusal (#18610), and RG0 demotion
// + re-promotion all force a strictly newer wire generation.
func TestAuthorityNackRefusalAndDemotionForceFreshConfigGen18648(t *testing.T) {
	t.Run("peer NACK forces fresh generation", func(t *testing.T) {
		d, _, queued := newAuthorityReconcileFixture18648(t)
		d.reconcileConfigSyncToPeer("peer-connect")
		gen1 := queued()[0].gen

		d.notePeerConfigApplyFailed(gen1)
		d.reconcileConfigSyncToPeer("reconcile-loop")
		q := queued()
		if len(q) != 2 || q[1].gen <= gen1 {
			t.Fatalf("post-NACK push = %+v, want strictly newer gen > %d", q, gen1)
		}
	})

	t.Run("dual-active authority refusal forces fresh generation", func(t *testing.T) {
		d, _, queued := newAuthorityReconcileFixture18648(t)
		d.reconcileConfigSyncToPeer("peer-connect")
		gen1 := queued()[0].gen

		if err := d.handleConfigSync("system { host-name split-peer; }"); !errors.Is(err, cluster.ErrConfigSyncRejectedAuthority) {
			t.Fatalf("expected ErrConfigSyncRejectedAuthority, got %v", err)
		}
		waitUntil18648(t, 5*time.Second, "authority-refusal re-push", func() bool {
			return len(queued()) >= 2
		})
		q := queued()
		if q[1].gen <= gen1 {
			t.Fatalf("post-authority-refusal push gen=%d must be strictly greater than gen1=%d", q[1].gen, gen1)
		}
	})

	t.Run("RG0 demotion and re-promotion forces fresh generation", func(t *testing.T) {
		d, _, queued := newAuthorityReconcileFixture18648(t)
		d.reconcileConfigSyncToPeer("peer-connect")
		gen1 := queued()[0].gen

		// Demote to secondary, then re-promote to primary (same SessionSync,
		// same active config).
		d.applyRG0OwnershipTransition(cluster.StateSecondary, true)
		d.onSessionSyncPeerDisconnected()
		d.onSessionSyncPeerConnected()
		d.applyRG0OwnershipTransition(cluster.StatePrimary, false)

		q := queued()
		if len(q) != 2 || q[1].gen <= gen1 {
			t.Fatalf("post-repromotion push = %+v, want strictly newer gen > %d", q, gen1)
		}
	})
}

// TestStartupPromotionBetweenWiringAndFirstReconcileAllocatesFreshGen18648
// pins Seat 1 P1: wireSessionSyncConfigCallbacks binds initial store activeGen
// to ss.CurrentConfigGen() before ss.Start() can stamp any session, and
// activeConfigSnapshotAndReserveForPeer has NO blind first-use CurrentConfigGen
// fallback. If store.activeGen advances during the startup stability window
// (via a local commit or DNS refresh) before the first reconcile push, that
// first reconcile MUST allocate a strictly newer ReserveConfigGen().
func TestStartupPromotionBetweenWiringAndFirstReconcileAllocatesFreshGen18648(t *testing.T) {
	t.Run("local commit before first reconcile", func(t *testing.T) {
		d, ss, queued := newAuthorityReconcileFixture18648(t)
		initialGen := ss.CurrentConfigGen()

		// Store advances after wireSessionSyncConfigCallbacks and before first reconcile.
		commitHostName(t, d.store, "startup-window-commit")

		d.reconcileConfigSyncToPeer("peer-connect")
		q := queued()
		if len(q) != 1 || q[0].gen <= initialGen {
			t.Fatalf("first reconcile after startup-window commit = %+v, want strictly newer gen > %d", q, initialGen)
		}
		if got := ss.CurrentConfigGen(); got != q[0].gen {
			t.Fatalf("configGenCounter = %d, want %d", got, q[0].gen)
		}
	})

	t.Run("DNS refresh publication before first reconcile", func(t *testing.T) {
		d, ss, queued := newAuthorityReconcileFixture18648(t)
		initialGen := ss.CurrentConfigGen()

		base := d.store.ActiveConfig()
		refreshed := *base
		if !d.store.PublishRefreshedDNS(base, &refreshed) {
			t.Fatal("fixture: PublishRefreshedDNS did not publish new activeGen")
		}

		d.reconcileConfigSyncToPeer("peer-connect")
		q := queued()
		if len(q) != 1 || q[0].gen <= initialGen {
			t.Fatalf("first reconcile after startup-window DNS refresh = %+v, want strictly newer gen > %d", q, initialGen)
		}
	})
}

// TestOverdueResendRefusesStaleStoreGenAfterABARollback18648 pins Seat 1 P2:
// if policy-A (storeGen 1, wireGen G1) has an overdue ACK and the authority
// promotes policy-B (storeGen 2, unpushed) then rolls back to policy-A
// (storeGen 3, identical text), resendPushedConfig MUST reject the stale
// storeGen so configSyncReconcileTick falls through to reconcileConfigSyncToPeer
// and pushes a strictly newer wire generation > G1.
func TestOverdueResendRefusesStaleStoreGenAfterABARollback18648(t *testing.T) {
	d, ss, queued := newAuthorityReconcileFixture18648(t)
	textA := d.store.ShowActive()

	var resendMu sync.Mutex
	var resends []queuedConfig18648
	d.configResendForTest = func(text string, gen uint64) {
		resendMu.Lock()
		resends = append(resends, queuedConfig18648{text: text, gen: gen})
		resendMu.Unlock()
	}

	// Push policy-A (storeGen 1) at G1 and mark its ACK overdue.
	d.reconcileConfigSyncToPeer("peer-connect")
	q := queued()
	if len(q) != 1 {
		t.Fatalf("fixture: initial pushes = %d, want 1", len(q))
	}
	g1 := q[0].gen
	ss.SetOverdueConfigApplyDebtForTesting(g1, 2*time.Minute)

	// Commit policy-B (unpushed) and roll back to policy-A (identical text, new storeGen).
	commitHostName(t, d.store, "policy-B-unpushed")
	if err := d.store.Rollback(1); err != nil {
		t.Fatalf("Rollback(1): %v", err)
	}
	if _, err := d.store.Commit(); err != nil {
		t.Fatalf("Commit rollback: %v", err)
	}
	if got := d.store.ShowActive(); got != textA {
		t.Fatalf("fixture: rollback text mismatch")
	}

	// Reconcile tick must NOT re-send G1; it must fall through and push a
	// strictly newer generation > G1.
	d.configSyncReconcileTick()
	resendMu.Lock()
	gotResends := len(resends)
	resendMu.Unlock()
	if gotResends != 0 {
		t.Fatalf("resendPushedConfig re-sent old wireGen after A->B->A rollback (resends=%d, want 0)", gotResends)
	}
	q = queued()
	if len(q) != 2 || q[1].gen <= g1 {
		t.Fatalf("reconcile tick after A->B->A rollback = %+v, want strictly newer gen > %d", q, g1)
	}
}

// TestDaemonSplitBrainLocalCommitAndDualActiveReusedGen18648 exercises the
// real daemon-wired LocalConfigDivergedFromPeerApply + handleConfigSyncWithAncestry
// contract (Seat 2 P1):
//   - Normal converged standby: duplicate G0 skips apply (applies unchanged).
//   - Partition promotion + local commit + demotion: LocalConfigDivergedFromPeerApply
//     returns true -> reused G0 runs handleConfigSyncWithAncestry, overwrites
//     the split-brain local commit back to authority's policy-A, and restores
//     LocalConfigDivergedFromPeerApply == false.
//   - Dual-active RG0 primary holding lastAppliedConfigGen == G0: reused G0
//     falls through to handleConfigSyncWithAncestry -> ErrConfigSyncRejectedAuthority
//     and NACKs G0 instead of falsely ACKing it.
func TestDaemonSplitBrainLocalCommitAndDualActiveReusedGen18648(t *testing.T) {
	const policyA = `chassis {
 cluster {
  cluster-id 1;
  authentication-key test-cluster-psk-18648;
  node 0;
  reth-count 1;
  control-interface em0;
  peer-address 10.99.0.2;
  configuration-synchronize;
  redundancy-group 0 {
   node 0 priority 100;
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
 host-name split-policy-a;
}
`
	store := newConfigStore(t, filepath.Join(t.TempDir(), "split.db"))
	var applyCount int
	var applyMu sync.Mutex
	d := &Daemon{
		store:    store,
		cluster:  newClusterManager(false),
		applySem: semaphore.NewWeighted(1),
		applyBodyForTest: func(*config.Config) {
			applyMu.Lock()
			applyCount++
			applyMu.Unlock()
		},
	}

	ss := cluster.NewSessionSync(":0", "10.0.0.2:4785", nil)
	ss.IsPrimaryFn = func() bool { return d.cluster.IsLocalPrimary(0) }
	d.clusterCommsMu.Lock()
	d.sessionSync = ss
	d.clusterCommsMu.Unlock()
	d.wireSessionSyncConfigCallbacks(ss)

	// 1. Initial peer apply of policy-A establishes configSyncLastPeerAppliedStoreGen.
	if err := d.handleConfigSync(policyA); err != nil {
		t.Fatalf("initial handleConfigSync(policyA): %v", err)
	}
	if ss.LocalConfigDivergedFromPeerApply() {
		t.Fatal("LocalConfigDivergedFromPeerApply = true immediately after peer apply, want false")
	}

	// 2. Partition promotion + local commit of policy-X + demotion.
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.SetFromInput("system host-name split-policy-x"); err != nil {
		t.Fatalf("SetFromInput: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit policy-X: %v", err)
	}
	store.ExitConfigure()
	store.MarkActiveApplied()

	if !ss.LocalConfigDivergedFromPeerApply() {
		t.Fatal("LocalConfigDivergedFromPeerApply = false after split-brain local commit, want true")
	}

	// Authority re-pushes policy-A (reused generation G0) -> daemon converges
	// back to policy-A and clears LocalConfigDivergedFromPeerApply.
	if err := d.handleConfigSync(policyA); err != nil {
		t.Fatalf("convergence handleConfigSync(policyA): %v", err)
	}
	if got := store.ActiveConfig().System.HostName; got != "split-policy-a" {
		t.Fatalf("after convergence host-name = %q, want split-policy-a", got)
	}
	if ss.LocalConfigDivergedFromPeerApply() {
		t.Fatal("LocalConfigDivergedFromPeerApply = true after converging back to policy-A, want false")
	}
	applyMu.Lock()
	gotApplies := applyCount
	applyMu.Unlock()
	if gotApplies != 2 {
		t.Fatalf("apply calls = %d, want 2 (initial policy-A + convergence from policy-X)", gotApplies)
	}

	// 3. Dual-active RG0 primary rejects peer push with ErrConfigSyncRejectedAuthority.
	d.cluster = newClusterManager(true)
	if err := d.handleConfigSync(policyA); !errors.Is(err, cluster.ErrConfigSyncRejectedAuthority) {
		t.Fatalf("dual-active RG0 primary handleConfigSync = %v, want ErrConfigSyncRejectedAuthority", err)
	}
}

// TestDaemonColdPrimeBulkAndABARollbackEndToEnd18648 exercises the full live
// TCP SessionSync pair wired through production wireSessionSyncConfigCallbacks:
//   - Authority has active policy-A and fresh SessionSync (counter = genA1).
//   - Crashed/rejoined standby (lastAppliedConfigGen == 0) connects with the
//     same applied config on disk.
//   - Authority runs reconcileConfigSyncToPeer("peer-connect"),
//     OnPeerCapabilitiesChanged, AND concurrent BulkSyncSnapshot.
//   - Verifies ZERO stale-config refusals, BulkEverCompleted() == true,
//     standby ConfigStale() == false, authority PeerConfigStale() == false,
//     and authority CurrentConfigGen() stayed steady at genA1.
//   - Then authority commits policy-B (genB > genA1, missed by standby),
//     rolls back policy-B -> policy-A (genA2 > genB), pushes policy-A@genA2,
//     and verifies standby takes the identical-text skip path while STILL
//     advancing its fail-closed barrier AppliedConfigGen to genA2 (> genB) and
//     admitting genA2-stamped sessions on the live wire (direct refusal of a
//     genB-stamped session against genA2 is pinned in
//     pkg/cluster.TestRollbackABAStillRefusesMissedPolicyBSessions18648).
func TestDaemonColdPrimeBulkAndABARollbackEndToEnd18648(t *testing.T) {
	const policyACfg = `chassis {
 cluster {
  cluster-id 1;
  authentication-key test-cluster-psk-18648;
  node 0;
  reth-count 1;
  configuration-synchronize;
  redundancy-group 0 {
   node 0 priority 200;
  }
 }
}
system {
 host-name fw-policy-a;
}
`
	const policyBCfg = `chassis {
 cluster {
  cluster-id 1;
  authentication-key test-cluster-psk-18648;
  node 0;
  reth-count 1;
  configuration-synchronize;
  redundancy-group 0 {
   node 0 priority 200;
  }
 }
}
system {
 host-name fw-policy-b;
}
`

	// Authority daemon.
	authStore := newConfigStore(t, filepath.Join(t.TempDir(), "auth.db"))
	if _, err := authStore.SyncApply(policyACfg, nil); err != nil {
		t.Fatalf("auth SyncApply policyA: %v", err)
	}
	if cfg := authStore.ActiveConfig(); cfg == nil || cfg.Chassis.Cluster == nil || !cfg.Chassis.Cluster.ConfigSync {
		t.Fatalf("fixture: authority config-sync not enabled: %#v", cfg)
	}
	authStore.MarkActiveApplied()
	authDaemon := &Daemon{
		store:     authStore,
		cluster:   newClusterManager(true),
		startTime: time.Now().Add(-60 * time.Second),
		applySem:  semaphore.NewWeighted(1),
	}
	authDaemon.configPeerStateForTest = func() (bool, bool) { return true, true }

	// Standby daemon (crashed/rejoined with policy-A already applied on disk).
	standbyStore := newConfigStore(t, filepath.Join(t.TempDir(), "standby.db"))
	var standbyApplies int
	var standbyApplyMu sync.Mutex
	standbyDaemon := &Daemon{
		store:    standbyStore,
		cluster:  newClusterManager(false),
		applySem: semaphore.NewWeighted(1),
		applyBodyForTest: func(*config.Config) {
			standbyApplyMu.Lock()
			standbyApplies++
			standbyApplyMu.Unlock()
		},
	}
	if err := standbyDaemon.handleConfigSync(authStore.ShowActive()); err != nil {
		t.Fatalf("seed standby policyA: %v", err)
	}
	if !standbyStore.ActiveApplied() {
		t.Fatal("fixture: standby store must be ActiveApplied after seed")
	}

	authAddr := freeTCPAddr18648(t)
	standbyAddr := freeTCPAddr18648(t)

	authDP := newClusterStubSessionStore18648()
	standbyDP := newClusterStubSessionStore18648()

	authority := cluster.NewSessionSync(authAddr, standbyAddr, nil)
	authority.SetRuntimeDomains(authDP, nil)
	authority.IsPrimaryFn = func() bool { return true }
	authority.SetZoneRGMap(map[uint16]int{1: 1, 2: 2})
	authority.SetLocalSnapshotProtocolVersion(8)
	authority.LocalBootEpochFn = func() uint64 { return 1 }
	authority.LocalProcessTokenFn = func() uint64 { return 101 }
	authDaemon.clusterCommsMu.Lock()
	authDaemon.sessionSync = authority
	authDaemon.clusterCommsMu.Unlock()
	authDaemon.wireSessionSyncConfigCallbacks(authority)

	standby := cluster.NewSessionSync(standbyAddr, authAddr, nil)
	standby.SetRuntimeDomains(standbyDP, nil)
	standby.IsPrimaryFn = func() bool { return false }
	standby.SetZoneRGMap(map[uint16]int{1: 1, 2: 2})
	standby.SetLocalSnapshotProtocolVersion(8)
	standby.LocalBootEpochFn = func() uint64 { return 2 }
	standby.LocalProcessTokenFn = func() uint64 { return 202 }
	standbyDaemon.clusterCommsMu.Lock()
	standbyDaemon.sessionSync = standby
	standbyDaemon.clusterCommsMu.Unlock()
	standbyDaemon.wireSessionSyncConfigCallbacks(standby)

	// Wire authority's OnPeerConnected reconnect trigger like production.
	authority.OnPeerConnected = func() {
		authDaemon.onSessionSyncPeerConnected()
		authDaemon.reconcileConfigSyncToPeer("peer-connect")
	}

	initialGen := authority.CurrentConfigGen()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := authority.Start(ctx); err != nil {
		t.Fatalf("authority.Start: %v", err)
	}
	defer authority.Stop()
	if err := standby.Start(ctx); err != nil {
		t.Fatalf("standby.Start: %v", err)
	}
	defer standby.Stop()

	waitUntil18648(t, 5*time.Second, "peers connected and capabilities learned", func() bool {
		return authority.IsConnected() && standby.IsConnected() && authority.ConfigApplyAckCapable()
	})
	waitUntil18648(t, 5*time.Second, fmt.Sprintf("standby applied initialGen=%d and authority received ACK", initialGen), func() bool {
		stale, _ := authority.PeerConfigStale()
		return standby.TransferReadiness().AppliedConfigGen == initialGen &&
			!standby.TransferReadiness().ConfigStale() &&
			!stale
	})

	// Authority MUST NOT have bumped configGenCounter across OnPeerConnected +
	// OnPeerCapabilitiesChanged.
	if got := authority.CurrentConfigGen(); got != initialGen {
		t.Fatalf("authority CurrentConfigGen = %d after connect + capabilities, want unchanged %d", got, initialGen)
	}

	// Trigger another explicit OnPeerCapabilitiesChanged re-push concurrently
	// with cold-prime bulk sync; bulk sessions stamped at initialGen MUST land
	// with ZERO refusals.
	authority.OnPeerCapabilitiesChanged()

	coldKey := dataplane.SessionKey{
		Protocol: 6,
		SrcIP:    [4]byte{10, 0, 1, 10},
		DstIP:    [4]byte{10, 0, 2, 20},
		SrcPort:  44444,
		DstPort:  443,
	}
	coldVal := dataplane.SessionValue{
		State:       dataplane.SessStateEstablished,
		IngressZone: 1,
		EgressZone:  2,
	}
	if err := authority.BulkSyncSnapshot(cluster.BulkSnapshot{
		V4: []dataplane.SessionEntryV4{{Key: coldKey, Value: coldVal}},
	}); err != nil {
		t.Fatalf("authority.BulkSyncSnapshot: %v", err)
	}
	waitUntil18648(t, 5*time.Second, "standby installed cold bulk session", func() bool {
		return standbyDP.hasV4(coldKey)
	})
	waitUntil18648(t, 5*time.Second, "standby completed bulk", func() bool {
		return standby.BulkEverCompleted()
	})
	if got := standby.Stats().SessionsStaleConfigIgnored; got != 0 {
		t.Fatalf("SessionsStaleConfigIgnored = %d after unchanged reconnect/capability pushes, want 0", got)
	}
	if stale, reason := authority.PeerConfigStale(); stale {
		t.Fatalf("authority PeerConfigStale = true (%q), want false", reason)
	}
	if got := authority.CurrentConfigGen(); got != initialGen {
		t.Fatalf("authority CurrentConfigGen = %d after bulk + capability repush, want unchanged %d", got, initialGen)
	}

	// Now prove A -> B (missed on standby) -> A rollback stays STRICTLY
	// FAIL-CLOSED:
	// 1. Authority promotes policy-B locally (without pushing to standby) and
	//    reserves genB for it (modeling a push dropped/failed on standby).
	if _, err := authStore.SyncApply(policyBCfg, nil); err != nil {
		t.Fatalf("auth SyncApply policyB: %v", err)
	}
	_, _, _, genB, _ := authDaemon.activeConfigSnapshotAndReserveForPeer(authority, 0, true)
	if genB <= initialGen {
		t.Fatalf("policy-B genB=%d must exceed initialGen=%d", genB, initialGen)
	}

	// 2. Authority rolls back to policy-A (exact same text as standby's active
	//    config!) and pushes via reconcileConfigSyncToPeer -> allocates genA2 > genB.
	if _, err := authStore.SyncApply(policyACfg, nil); err != nil {
		t.Fatalf("auth SyncApply rollback policyA: %v", err)
	}
	if strings.TrimSpace(authStore.ShowActive()) != strings.TrimSpace(standbyStore.ShowActive()) {
		t.Fatal("fixture: rolled-back authority text must match standby's active policy-A text")
	}
	authDaemon.reconcileConfigSyncToPeer("reconcile-after-rollback")
	genA2 := authority.CurrentConfigGen()
	if genA2 <= genB {
		t.Fatalf("rollback genA2=%d must strictly exceed genB=%d", genA2, genB)
	}
	waitUntil18648(t, 5*time.Second, fmt.Sprintf("standby applied rollback genA2=%d", genA2), func() bool {
		return standby.TransferReadiness().AppliedConfigGen >= genA2
	})

	// Standby took the identical-text skip path (no extra dataplane apply),
	// yet its strictly fail-closed barrier STILL advanced to genA2 (> genB),
	// so any missed policy-B session stamped genB is refused while genA2
	// sessions are admitted.
	standbyApplyMu.Lock()
	gotStandbyApplies := standbyApplies
	standbyApplyMu.Unlock()
	if gotStandbyApplies != 1 {
		t.Fatalf("standby apply calls = %d, want 1 (seed only; identical-text rollback still raises AppliedConfigGen)", gotStandbyApplies)
	}
	if got := standby.TransferReadiness().AppliedConfigGen; got != genA2 {
		t.Fatalf("standby AppliedConfigGen = %d, want %d (> genB=%d)", got, genA2, genB)
	}

	okPolicyAKey := dataplane.SessionKey{
		Protocol: 6,
		SrcIP:    [4]byte{10, 0, 1, 12},
		DstIP:    [4]byte{10, 0, 2, 22},
		SrcPort:  44446,
		DstPort:  443,
	}
	authority.QueueSessionV4(okPolicyAKey, coldVal)
	waitUntil18648(t, 5*time.Second, "standby admitted genA2 session after rollback", func() bool {
		return standbyDP.hasV4(okPolicyAKey)
	})
}

func waitUntil18648(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

type clusterStubSessionStore18648 struct {
	dataplane.SessionStore
	mu sync.Mutex
	v4 map[dataplane.SessionKey]dataplane.SessionValue
	v6 map[dataplane.SessionKeyV6]dataplane.SessionValueV6
}

func newClusterStubSessionStore18648() *clusterStubSessionStore18648 {
	return &clusterStubSessionStore18648{
		v4: make(map[dataplane.SessionKey]dataplane.SessionValue),
		v6: make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
	}
}

func (c *clusterStubSessionStore18648) hasV4(k dataplane.SessionKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.v4[k]
	return ok
}

func (c *clusterStubSessionStore18648) PutClusterSyncedV4(k dataplane.SessionKey, v dataplane.SessionValue) error {
	c.mu.Lock()
	c.v4[k] = v
	c.mu.Unlock()
	return nil
}
func (c *clusterStubSessionStore18648) PutClusterSyncedV6(k dataplane.SessionKeyV6, v dataplane.SessionValueV6) error {
	c.mu.Lock()
	c.v6[k] = v
	c.mu.Unlock()
	return nil
}
func (c *clusterStubSessionStore18648) DeleteWithCompanionsV4(k dataplane.SessionKey, _ dataplane.DeleteReason, _ bool) error {
	c.mu.Lock()
	delete(c.v4, k)
	c.mu.Unlock()
	return nil
}
func (c *clusterStubSessionStore18648) DeleteWithCompanionsV6(k dataplane.SessionKeyV6, _ dataplane.DeleteReason, _ bool) error {
	c.mu.Lock()
	delete(c.v6, k)
	c.mu.Unlock()
	return nil
}
func (c *clusterStubSessionStore18648) DeleteClusterScopedV4(k dataplane.SessionKey, _ uint32, _ uint64) error {
	c.mu.Lock()
	delete(c.v4, k)
	c.mu.Unlock()
	return nil
}
func (c *clusterStubSessionStore18648) DeleteClusterScopedV6(k dataplane.SessionKeyV6, _ uint32, _ uint64) error {
	c.mu.Lock()
	delete(c.v6, k)
	c.mu.Unlock()
	return nil
}
func (c *clusterStubSessionStore18648) GetV4(k dataplane.SessionKey) (dataplane.SessionValue, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.v4[k], nil
}
func (c *clusterStubSessionStore18648) GetV6(k dataplane.SessionKeyV6) (dataplane.SessionValueV6, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.v6[k], nil
}
func (c *clusterStubSessionStore18648) ForEachV4(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	c.mu.Lock()
	cp := make(map[dataplane.SessionKey]dataplane.SessionValue, len(c.v4))
	for k, v := range c.v4 {
		cp[k] = v
	}
	c.mu.Unlock()
	for k, v := range cp {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (c *clusterStubSessionStore18648) ForEachV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	c.mu.Lock()
	cp := make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6, len(c.v6))
	for k, v := range c.v6 {
		cp[k] = v
	}
	c.mu.Unlock()
	for k, v := range cp {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (c *clusterStubSessionStore18648) ReconcileClusterBulk(dataplane.ClusterBulkReconcileInput) (dataplane.ClusterBulkReconcileResult, error) {
	return dataplane.ClusterBulkReconcileResult{}, nil
}
func (c *clusterStubSessionStore18648) SessionDeltas() dpruntime.SessionDeltaSource { return nil }
