package daemon

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

func (d *Daemon) stopSyncReadyTimer() {
	d.syncReadyTimerMu.Lock()
	defer d.syncReadyTimerMu.Unlock()
	d.syncReadyTimerGen.Add(1)
	if d.syncReadyTimer != nil {
		d.syncReadyTimer.Stop()
		d.syncReadyTimer = nil
	}
}

func (d *Daemon) armSyncReadyTimer() {
	if d.cluster == nil || d.syncReadyTimeout <= 0 {
		return
	}
	timerGen := d.syncReadyTimerGen.Add(1)
	d.syncReadyTimerMu.Lock()
	defer d.syncReadyTimerMu.Unlock()
	if d.syncReadyTimer != nil {
		d.syncReadyTimer.Stop()
	}
	timeout := d.syncReadyTimeout
	d.syncReadyTimer = time.AfterFunc(timeout, func() {
		if d.syncReadyTimerGen.Load() != timerGen || !d.syncPeerConnected.Load() {
			return
		}
		if d.cluster != nil && !d.cluster.IsSyncReady() {
			slog.Info("cluster: sync readiness timeout, releasing hold")
			d.cluster.SetSyncReady(true)
		}
	})
}

func (d *Daemon) onSessionSyncPeerConnected() {
	d.configSyncMu.Lock()
	d.syncPeerConnected.Store(true)
	// #5863: a fresh connection is a new epoch. The config-sync reconciler
	// keys its "already pushed" marker on this epoch, so bumping it here forces
	// a re-push to the reconnected peer even if the prior connection had
	// already been satisfied.
	d.syncPeerConnEpoch.Add(1)
	d.configSyncHasPushed = false
	d.configSyncPushedEpoch = 0
	d.configSyncPushedGen = 0
	d.configSyncPushedStoreGen = 0
	d.configSyncPushedMarkerGen = 0
	d.configSyncPushedClaimToken = 0
	d.configSyncMu.Unlock()
	// #17056: the suppression cap stamp now lives in pkg/cluster under
	// Manager.mu. Publishing this connection's sync object via
	// SetPeerSyncSource (wireClusterPeerFailoverHooks) resets it, and the
	// per-connection binding that publish installs on the SessionSync
	// resets it again on every reconnect dispatch of this handler's
	// caller (OnPeerConnected), so no reset is needed here.

	// Determine whether this is a true cold start or a routine reconnect.
	// A cold start means no bulk sync has ever completed during this
	// daemon's lifetime — the peer (or we) genuinely started from scratch.
	// On a routine reconnect after a brief network blip, the sessions are
	// already synced; preserve the primed state and sync readiness (#466).
	ss := d.getSessionSync()
	coldStart := ss == nil || !ss.BulkEverCompleted()
	if coldStart {
		d.syncBulkPrimed.Store(false)
		d.syncPeerBulkPrimed.Store(false)
		if d.cluster != nil {
			d.cluster.SetSyncBulkPrimed(false)
		}
	}

	gen := d.syncPrimeRetryGen.Add(1)
	slog.Info("cluster: session sync peer connected",
		"retry_gen", gen,
		"cold_start", coldStart,
		"bulk_primed", d.syncBulkPrimed.Load(),
		"peer_bulk_primed", d.syncPeerBulkPrimed.Load(),
		"cluster_sync_ready", d.cluster != nil && d.cluster.IsSyncReady())

	// #19489: latch any newly learned peer incarnation onto pinned fabric slots
	// and trigger a refresh if the reconnected peer proves a new incarnation.
	d.observeFabricPeerIncarnation()
	// #18621: push locally-primary RETH neighbors to the reconnected peer.
	d.nudgeRethNeighborSyncImmediate()
	// #20724: push initialized GRE TX sequence watermarks to the reconnected peer.
	d.nudgeGreTxSeqSyncImmediate()

	if coldStart {
		if d.cluster != nil {
			d.cluster.SetSyncReady(false)
		}
		d.armSyncReadyTimer()
		d.startSessionSyncPrimeRetry(gen)
	}
}

func (d *Daemon) onSessionSyncBulkReceived() {
	d.syncBulkPrimed.Store(true)
	if d.cluster != nil {
		d.cluster.SetSyncBulkPrimed(true)
	}
	slog.Info("cluster: session sync bulk received",
		"retry_gen", d.syncPrimeRetryGen.Load())
	d.stopSyncReadyTimer()
	if d.vrrpMgr != nil {
		d.vrrpMgr.ReleaseSyncHold()
		// #7162: the VRRP hold has recorded a reason since #466 and surfaced it
		// nowhere. Mirror it so an operator can tell a normal startup from one
		// that promoted degraded because sync never arrived.
		if d.cluster != nil {
			if r := d.vrrpMgr.SyncHoldReason(); r != "" {
				d.cluster.SetStartupSyncHoldStatus("reth-vrrp", d.vrrpMgr.InSyncHold(), r)
			}
			// #16741: bulk sync done — clear the rejoiner's election debt so
			// ordinary preempt hands the RG over.
			d.cluster.SetStartupSyncHold(false)
		}
	}
	// #7162: the no-RETH sibling release. Unconditional, exactly like the VRRP
	// one above — a hold that is only released when some other subsystem is
	// present is a hold that outlives its purpose in the configuration that
	// needs it most.
	d.releaseNoRethSyncHold("bulk-sync-complete")
	if d.cluster != nil {
		d.cluster.SetSyncReady(true)
	}
}

func (d *Daemon) onSessionSyncBulkAckReceived() {
	d.syncPeerBulkPrimed.Store(true)
	slog.Info("cluster: session sync bulk ack received",
		"retry_gen", d.syncPrimeRetryGen.Load())
	// #18621: peer finished cold-prime bulk sync — push RETH neighbors now.
	d.nudgeRethNeighborSyncImmediate()
	// #20724: peer finished cold-prime bulk sync — push GRE TX sequence watermarks.
	d.nudgeGreTxSeqSyncImmediate()
}

func (d *Daemon) onSessionSyncPeerDisconnected() {
	d.configSyncMu.Lock()
	d.syncPeerConnected.Store(false)
	d.configSyncAppliedGen = 0
	d.configSyncPushedDigest = ""
	d.configSyncPushedWireGen = 0
	d.configSyncPushedMarkerGen = 0
	d.configSyncPushedClaimToken = 0
	d.configSyncMu.Unlock()
	// #18621: drop cached peer standby RETH neighbors on disconnect so a later
	// helper apply_snapshot or restart cannot resurrect stale MACs.
	d.clearStandbyNeighborsCache()
	// #20724: clear last-sent GRE TX seq fingerprint so a reconnected peer
	// receives the full current watermark frontier even if counters are idle.
	d.resetGreTxSeqSyncSent()
	gen := d.syncPrimeRetryGen.Add(1)

	// On disconnect after a completed bulk exchange, preserve primed state
	// and sync readiness. The sessions are still in the BPF maps — a
	// subsequent reconnect will resume incremental sync without needing a
	// full bulk transfer (#466).
	ss := d.getSessionSync()
	wasEverPrimed := ss != nil && ss.BulkEverCompleted()
	if !wasEverPrimed {
		d.syncBulkPrimed.Store(false)
		d.syncPeerBulkPrimed.Store(false)
		if d.cluster != nil {
			d.cluster.SetSyncBulkPrimed(false)
		}
	}

	slog.Info("cluster: session sync peer disconnected",
		"retry_gen", gen,
		"was_ever_primed", wasEverPrimed,
		"bulk_primed", d.syncBulkPrimed.Load(),
		"peer_bulk_primed", d.syncPeerBulkPrimed.Load(),
		"cluster_sync_ready", d.cluster != nil && d.cluster.IsSyncReady())
	d.stopSyncReadyTimer()

	if !wasEverPrimed {
		if d.cluster != nil {
			d.cluster.SetSyncReady(false)
		}
	}
}

func syncPrimeProgressObserved(current, baseline cluster.SyncStatsSnapshot) bool {
	return current.SessionsReceived > baseline.SessionsReceived ||
		current.SessionsInstalled > baseline.SessionsInstalled ||
		current.DeletesReceived > baseline.DeletesReceived
}

// syncPrimeRetryIntervals is the bulk-prime retry schedule: the waits before
// each attempt, so the last attempt is at their sum (150s). The HA rolling
// upgrade's rejoin deadline is derived from that total
// (upgrade.PeerBulkPrimeRetryWindow, #18415), and
// TestSyncPrimeRetryWindowBoundsRollingRejoin18415 pins the two together.
var syncPrimeRetryIntervals = []time.Duration{10 * time.Second, 20 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second}

// syncPrimeRetryIntervalsForTest overrides the prime-retry sleep schedule
// so the #15686 regression can fire the first attempt without waiting out
// the production 10s first interval. Nil in production.
var syncPrimeRetryIntervalsForTest []time.Duration

func (d *Daemon) startSessionSyncPrimeRetry(gen uint64) {
	ss := d.getSessionSync()
	if ss == nil || d.dataplane() == nil {
		return
	}
	go func() {
		intervals := syncPrimeRetryIntervals
		if syncPrimeRetryIntervalsForTest != nil {
			intervals = syncPrimeRetryIntervalsForTest
		}
		// #9626: the same bound the sweep's owed cold-prime re-drive waits for.
		retryWhileAckPendingAfter := cluster.BulkAckPendingRetryAfter
		maxAttempts := len(intervals)
		baseline := ss.Stats()
		slog.Info("cluster: starting session sync bulk-prime retry loop",
			"retry_gen", gen,
			"max_attempts", maxAttempts,
			"intervals", intervals)
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			if wait := intervals[attempt-1]; wait > 0 {
				if hook := d.syncPrimeRetryBeforeSleepForTest; hook != nil {
					hook()
				}
				time.Sleep(wait)
			}
			if d.syncPrimeRetryGen.Load() != gen {
				slog.Info("cluster: stopping session sync bulk-prime retry loop",
					"retry_gen", gen,
					"attempt", attempt,
					"reason", "generation advanced")
				return
			}
			if d.syncPeerBulkPrimed.Load() {
				slog.Info("cluster: stopping session sync bulk-prime retry loop",
					"retry_gen", gen,
					"attempt", attempt,
					"reason", "peer bulk ack received")
				return
			}
			if cur := d.getSessionSync(); cur != ss || !ss.IsConnected() {
				reason := "session sync replaced"
				if cur == ss && !ss.IsConnected() {
					reason = "session sync disconnected"
				}
				slog.Info("cluster: stopping session sync bulk-prime retry loop",
					"retry_gen", gen,
					"attempt", attempt,
					"reason", reason)
				return
			}
			if pendingEpoch, pendingAge, ok := ss.PendingBulkAck(); ok && pendingAge < retryWhileAckPendingAfter {
				slog.Info("cluster: deferring session sync bulk-prime retry",
					"retry_gen", gen,
					"attempt", attempt,
					"reason", "outbound bulk still awaiting ack",
					"pending_epoch", pendingEpoch,
					"pending_age", pendingAge.Round(10*time.Millisecond),
					"retry_after", retryWhileAckPendingAfter)
				continue
			}
			current := ss.Stats()
			if syncPrimeProgressObserved(current, baseline) {
				slog.Info("cluster: deferring session sync bulk-prime retry",
					"retry_gen", gen,
					"attempt", attempt,
					"reason", "peer sync progress observed",
					"sessions_received", current.SessionsReceived,
					"sessions_installed", current.SessionsInstalled,
					"deletes_received", current.DeletesReceived,
					"baseline_sessions_received", baseline.SessionsReceived,
					"baseline_sessions_installed", baseline.SessionsInstalled,
					"baseline_deletes_received", baseline.DeletesReceived)
				baseline = current
				continue
			}
			slog.Info("cluster: retrying session sync bulk prime",
				"retry_gen", gen,
				"attempt", attempt,
				"connected", ss.IsConnected(),
				"sessions_received", current.SessionsReceived,
				"sessions_installed", current.SessionsInstalled,
				"deletes_received", current.DeletesReceived,
				"baseline_sessions_received", baseline.SessionsReceived,
				"baseline_sessions_installed", baseline.SessionsInstalled,
				"baseline_deletes_received", baseline.DeletesReceived)
			if err := d.bulkSyncViaEventStreamOrFallback(ss); err != nil {
				slog.Warn("cluster: session sync bulk prime retry failed",
					"retry_gen", gen,
					"attempt", attempt,
					"err", err)
				continue
			}
			if d.syncPeerBulkPrimed.Load() {
				slog.Info("cluster: session sync bulk prime retry loop observed bulk ack",
					"retry_gen", gen,
					"attempt", attempt)
				return
			}
		}
		slog.Warn("cluster: session sync bulk-prime retry loop exhausted",
			"retry_gen", gen,
			"attempts", maxAttempts)
	}()
}

// bulkSyncViaEventStreamOrFallback runs the authoritative bulk window for
// a prime-retry attempt (#15686).
//
// It MUST NOT take the legacy event-stream export
// (ExportAllSessionsViaEventStream): that path pushes unframed,
// non-owner-filtered Open deltas through the incremental stream, so it
// produces no BulkStart/BulkEnd, no BulkAck, and therefore never sets
// syncPeerBulkPrimed nor discharges the cold-prime debt — the retry loop
// would burn every attempt and exhaust with the peer still unprimed.
// wireSessionSyncPeerCallbacks retired that path for cold-prime in
// #5085/#6031 and wires BulkSnapshotSource instead; the retry must go
// through the same authoritative window (DoBulkSync), which frames
// BulkStart + the BulkSnapshotSource (or store-walk) sessions + BulkEnd
// and whose matching BulkAck discharges ColdPrimeOwed.
//
// The name is retained because the retry call site and its tests name
// it; it no longer probes userspaceEventStreamExporter at all.
func (d *Daemon) bulkSyncViaEventStreamOrFallback(ss *cluster.SessionSync) error {
	if ss == nil {
		return fmt.Errorf("session sync not initialized")
	}
	// #19115: admitted under the session sync's bulk lock, and skipped when a
	// bulk sent since this retry was decided (the sweep's owed re-drive, a
	// connect-time cold prime) is still young and awaiting its ack.
	sent, err := ss.DoPrimeBulkSync()
	if err == nil && !sent {
		slog.Info("cluster: session sync bulk prime retry skipped: a bulk sent meanwhile is still awaiting its ack")
	}
	return err
}

// rg0ConfigSyncAuthority is the SINGLE, transport-independent rule for whether
// this node should push its committed config to the cluster peer (#5054): the
// node must be the RG0 (config-ownership group) PRIMARY of a configured cluster.
// It depends only on cluster/RG0 state — never on which management transport
// (gRPC, REST, or the local interactive shell) delivered the commit — so every
// operator commit path resolves the peer-sync decision identically and the two
// nodes cannot diverge by transport.
//
// A nil manager (a standalone, non-cluster node) is never an authority, so a
// standalone node never attempts a peer push. Kept as a small pure function so
// the decision is unit-testable in isolation and is reused by BOTH the operator
// commit entry points (commitAndApplyOperator / commitConfirmedAndApplyOperator)
// and the actual push site (syncConfigToPeer below), so the attempt-time and
// push-time gates cannot drift.
func rg0ConfigSyncAuthority(cl *cluster.Manager) bool {
	return cl != nil && cl.IsLocalPrimary(0)
}

// peerSyncPolicy is what a COMMITTER wants done about the cluster peer. It is
// deliberately not a bool, because the two false-ish answers a bool conflates
// are the whole of #5962:
//
//   - peerSyncNever — "this commit must never reach the peer". The autonomous
//     event-options engine means this: each node fires its own remediation from
//     its own RPM events, and pushing that node-local state would overwrite the
//     peer's. It is a POLICY, and it is true whatever this node owns.
//   - peerSyncIfRG0Authority — "push it if this node is the RG0 config
//     authority". That is a fact about the CURRENT cluster state, and it can
//     change under the committer's feet.
//
// #5054 collapsed both into a bool by evaluating rg0ConfigSyncAuthority in
// commitAndApplyOperator, at ATTEMPT time — before store.Commit's
// ensureWritableLocked. A node promoted to RG0 primary between those two points
// committed successfully and then skipped the push, because the attempt-time
// answer had already been frozen into `false`. The pre-#5058 gRPC path did not
// have that window: it passed an unconditional true and let the push site
// decide. Carrying the POLICY rather than its resolved value restores that —
// wantsPush is evaluated once, after the commit succeeded, at the point the
// push is actually made.
//
// peerSyncAlways exists for tests and for a caller that has already established
// authority; production has no such caller today.
type peerSyncPolicy uint8

const (
	peerSyncNever peerSyncPolicy = iota
	peerSyncAlways
	peerSyncIfRG0Authority
)

// wantsPush resolves the policy against the cluster state AT THE MOMENT OF
// ASKING. Call it at the push decision point, never earlier: an
// authority-gated policy resolved early is exactly the #5962 TOCTOU.
func (p peerSyncPolicy) wantsPush(cl *cluster.Manager) bool {
	switch p {
	case peerSyncAlways:
		return true
	case peerSyncIfRG0Authority:
		return rg0ConfigSyncAuthority(cl)
	default:
		return false
	}
}

// syncConfigToPeer sends the active config to the cluster peer if this node is
// the RG0 config-sync authority and config sync is enabled.
func (d *Daemon) syncConfigToPeer() {
	_ = d.syncConfigToPeerWithAuthorization(nil)
}

func (d *Daemon) syncConfigToPeerWithAuthorization(
	auth *peerSnapshotProtocolAuthorization,
) error {
	if d.getSessionSync() == nil {
		return nil
	}
	// Only sync if this node is the RG0 (config ownership group) primary — the
	// same rule the operator commit entry points use to decide whether to
	// attempt a push (#5054).
	if !rg0ConfigSyncAuthority(d.cluster) {
		return nil
	}
	return d.pushConfigToPeerWithAuthorization(auth)
}

// activeConfigSnapshotForPeer samples the active tree and its rename lineage
// under pendingRenameMu, without consuming a wire generation.
func (d *Daemon) activeConfigSnapshotForPeer() (*config.Config, string, []configstore.RenameDescriptor) {
	cfg, configText, ancestry, _ := d.activeConfigSnapshotWithGenForPeer()
	return cfg, configText, ancestry
}

func (d *Daemon) activeConfigSnapshotWithGenForPeer() (*config.Config, string, []configstore.RenameDescriptor, uint64) {
	if d == nil || d.store == nil {
		return nil, "", nil, 0
	}
	d.pendingRenameMu.Lock()
	defer d.pendingRenameMu.Unlock()
	cfg, configText, activeGen := d.store.ActiveConfigAndText()
	if cfg == nil {
		return nil, "", nil, 0
	}
	pending := d.pendingRenameApplies[activeGen]
	ancestry := append([]configstore.RenameDescriptor(nil), pending.descriptors...)
	return cfg, configText, ancestry, activeGen
}

// bindInitialConfigSyncWireGen records the initial active store publication
// against ss.CurrentConfigGen() at wiring time — before ss.Start() can stamp
// any outbound session (#18648). Preserves configSyncForceFreshWireGen if
// already armed (for example, by a prior RG0 demotion).
func (d *Daemon) bindInitialConfigSyncWireGen(ss *cluster.SessionSync) {
	if d == nil || d.store == nil || ss == nil {
		return
	}
	d.pendingRenameMu.Lock()
	defer d.pendingRenameMu.Unlock()
	cur := ss.CurrentConfigGen()
	if cur == 0 {
		return
	}
	cfg, configText, activeGen := d.store.ActiveConfigAndText()
	if cfg == nil || configText == "" || activeGen == 0 {
		return
	}
	d.configSyncActiveWireSS = ss
	d.configSyncActiveStoreGen = activeGen
	d.configSyncActiveTextHash = configGenerationHash(configText)
	d.configSyncActiveWireGen = cur
}

// activeConfigSnapshotAndReserveForPeer samples the active tree and selects
// its wire generation while pendingRenameMu is held.
//
// When forceFresh is true (operator commit/rollback push) — or when the active
// store publication generation or text changed, or ss was not bound at wiring
// time, or a prior failure/authority refusal/RG0 demotion armed
// configSyncForceFreshWireGen — it allocates a strictly newer generation via
// ss.ReserveConfigGen(). That guarantees every policy change (including
// startup-window promotions before the first reconcile, and A -> B -> A
// rollbacks where activeGen advances) raises the non-authority's strictly
// fail-closed stale-config barrier.
//
// When forceFresh is false (reconcile on peer-connect, peer-capabilities
// discovery, or periodic tick) and the active store publication still matches
// the exact (ss, activeGen, textHash) bound by bindInitialConfigSyncWireGen or
// a prior push on this SessionSync, it reuses that generation instead of
// minting spurious higher generations that would cause the non-authority to
// refuse concurrent cold-prime bulk session installs stamped at the current
// counter (#18648). expectedHash, when nonzero, must match the sampled text
// before a generation is consumed.
func (d *Daemon) activeConfigSnapshotAndReserveForPeer(
	ss *cluster.SessionSync,
	expectedHash uint64,
	forceFresh bool,
) (*config.Config, string, []configstore.RenameDescriptor, uint64, uint64) {
	if d == nil || d.store == nil || ss == nil {
		return nil, "", nil, 0, 0
	}
	d.pendingRenameMu.Lock()
	defer d.pendingRenameMu.Unlock()
	cfg, configText, activeGen := d.store.ActiveConfigAndText()
	if cfg == nil || cfg.Chassis.Cluster == nil || !cfg.Chassis.Cluster.ConfigSync ||
		configText == "" {
		return nil, "", nil, 0, 0
	}
	textHash := configGenerationHash(configText)
	if expectedHash != 0 && textHash != expectedHash {
		return nil, "", nil, 0, 0
	}
	pending := d.pendingRenameApplies[activeGen]
	ancestry := append([]configstore.RenameDescriptor(nil), pending.descriptors...)

	if !forceFresh && !d.configSyncForceFreshWireGen && activeGen != 0 &&
		d.configSyncActiveWireSS == ss &&
		d.configSyncActiveStoreGen == activeGen &&
		d.configSyncActiveTextHash == textHash &&
		d.configSyncActiveWireGen != 0 &&
		ss.CurrentConfigGen() == d.configSyncActiveWireGen {
		return cfg, configText, ancestry, d.configSyncActiveWireGen, activeGen
	}

	wireGen := ss.ReserveConfigGen()
	d.configSyncActiveWireSS = ss
	d.configSyncActiveStoreGen = activeGen
	d.configSyncActiveTextHash = textHash
	d.configSyncActiveWireGen = wireGen
	d.configSyncForceFreshWireGen = false
	return cfg, configText, ancestry, wireGen, activeGen
}

// pushConfigToPeerWithAuthorization applies the commit's captured peer token,
// or captures a fresh token for rollback/reconcile callers, before queueing.

func (d *Daemon) pushConfigToPeerWithAuthorization(
	auth *peerSnapshotProtocolAuthorization,
) error {
	ss := d.getSessionSync()
	if ss == nil {
		return nil
	}
	var cfg *config.Config
	var configText string
	var ancestry []configstore.RenameDescriptor
	var reservedGen uint64
	var activeStoreGen uint64
	if d.configSyncPushForTest != nil {
		cfg, configText, ancestry, activeStoreGen = d.activeConfigSnapshotWithGenForPeer()
	} else {
		cfg, configText, ancestry, reservedGen, activeStoreGen =
			d.activeConfigSnapshotAndReserveForPeer(ss, 0, true)
	}
	if cfg == nil || configText == "" {
		return nil
	}
	if auth == nil {
		var err error
		auth, err = d.peerSnapshotProtocolAuthorizationForConfig(cfg)
		if err != nil {
			reportEpoch, reportState := d.currentPeerSnapshotObservation()
			if auth != nil {
				reportEpoch, reportState = auth.peerConnEpoch, auth.state
			}
			d.reportPeerSnapshotConfigSyncDeferred(configText, reportEpoch, reportState, err.Error())
			return err
		}
	}
	if auth != nil {
		allowed, err := d.revalidatePeerSnapshotAuthorization(auth, configText)
		if err != nil {
			return err
		}
		if !allowed {
			return nil
		}
	}
	epoch, attemptState := d.currentPeerSnapshotObservation()
	if auth != nil {
		epoch, attemptState = auth.peerConnEpoch, auth.state
	}
	if d.configSyncPushForTest != nil {
		d.configSyncPushMu.Lock()
		d.configSyncPushForTest()
		if auth != nil {
			allowed, err := d.revalidatePeerSnapshotAuthorization(auth, configText)
			if err != nil {
				d.configSyncPushMu.Unlock()
				return err
			}
			if !allowed {
				d.configSyncPushMu.Unlock()
				return nil
			}
		}
		if !d.noteConfigSharedWithPeerAtEpoch(configText, epoch) {
			d.configSyncPushMu.Unlock()
			return nil
		}
		if d.syncPeerConnected.Load() && !d.markConfigSyncPushedAtEpochGenStore(configText, epoch, 0, activeStoreGen) {
			d.configSyncPushMu.Unlock()
			d.reportPeerSnapshotConfigSyncDeferred(configText, epoch, attemptState,
				"peer connection changed while recording a config push; reconciliation will retry")
			return ErrPeerSnapshotProtocolAuthorizationStale
		}
		var successState *cluster.PeerSnapshotState
		if auth != nil {
			successState = &auth.state
		}
		d.clearPeerSnapshotConfigSyncDeferred(configText, epoch, successState)
		d.configSyncPushMu.Unlock()
		return nil
	}
	if reservedGen == 0 {
		return nil
	}

	// Reservations may be made concurrently, but the final generation check,
	// write, and marker publication must preserve wire order. A newer push that
	// completed while this snapshot waited for the write lock owns the marker.
	d.configSyncPushMu.Lock()
	d.configSyncMu.Lock()
	canQueue := d.syncPeerConnEpoch.Load() == epoch && d.syncPeerConnected.Load() &&
		(d.configSyncPushedEpoch != epoch || d.configSyncPushedMarkerGen < reservedGen)
	d.configSyncMu.Unlock()
	if !canQueue {
		d.configSyncPushMu.Unlock()
		return nil
	}
	var queued bool
	if d.configSyncQueueForTest != nil {
		queued = d.configSyncQueueForTest(configText, reservedGen)
	} else if auth != nil {
		queued = ss.QueueConfigWithPeerSnapshotProtocolAtGeneration(
			configText, ancestry, reservedGen, auth.state,
			auth.minProtocol, auth.peerConnEpoch,
			func() uint64 { return d.syncPeerConnEpoch.Load() })
	} else {
		queued = ss.QueueConfigWithAncestryAtGeneration(configText, ancestry, reservedGen)
	}
	if !queued {
		d.configSyncPushMu.Unlock()
		if auth != nil {
			_, err := d.revalidatePeerSnapshotAuthorization(auth, configText)
			if err != nil {
				return err
			}
		}
		return nil
	}
	if auth != nil {
		allowed, err := d.revalidatePeerSnapshotAuthorization(auth, configText)
		if err != nil {
			d.configSyncPushMu.Unlock()
			return err
		}
		if !allowed {
			d.configSyncPushMu.Unlock()
			return nil
		}
	}
	if !d.noteConfigSharedWithPeerAtEpochGen(configText, epoch, reservedGen) {
		d.configSyncPushMu.Unlock()
		if auth != nil {
			d.reportPeerSnapshotConfigSyncDeferred(configText, epoch, attemptState,
				"peer connection changed after the config write; reconciliation will retry")
		}
		return nil
	}
	if d.syncPeerConnected.Load() && !d.markConfigSyncPushedAtEpochGenStore(configText, epoch, reservedGen, activeStoreGen) {
		d.configSyncPushMu.Unlock()
		if auth != nil {
			d.reportPeerSnapshotConfigSyncDeferred(configText, epoch, attemptState,
				"peer connection changed while recording a config push; reconciliation will retry")
			return ErrPeerSnapshotProtocolAuthorizationStale
		}
		return nil
	}
	var successState *cluster.PeerSnapshotState
	if auth != nil {
		successState = &auth.state
	}
	d.clearPeerSnapshotConfigSyncDeferred(configText, epoch, successState)
	d.configSyncPushMu.Unlock()
	return nil
}

// configGenerationHash reduces the active config text to a compact generation
// token (#5863). The reconciler pushes at most once per (peer-connection-epoch
// × generation); a new commit changes the text and therefore the generation,
// so a config change while a peer stays connected re-pushes exactly once.
func configGenerationHash(configText string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(configText))
	return h.Sum64()
}

// configSyncStableAfter is the uptime a node must have before it is trusted to
// push its on-disk config to a peer (#5863). A freshly booted node must not
// overwrite the peer with stale config before it has settled; the default
// mirrors the historical 30s connect-edge gate. Overridable for tests.
func (d *Daemon) configSyncStableAfter() time.Duration {
	if d.configSyncStable > 0 {
		return d.configSyncStable
	}
	return 30 * time.Second
}

// markConfigSyncPushedAtEpoch records a push with unknown wire generation (the
// generation-aware production path uses markConfigSyncPushedAtEpochGen).
func (d *Daemon) markConfigSyncPushedAtEpoch(configText string, epoch uint64) bool {
	return d.markConfigSyncPushedAtEpochGen(configText, epoch, 0)
}

// nextConfigSyncClaimTokenLocked returns a never-reused marker identity. Zero
// is reserved for "no claim"; reaching MaxUint64 fails closed rather than
// wrapping and allowing an ancient in-flight claim to alias a new one.
func (d *Daemon) nextConfigSyncClaimTokenLocked() uint64 {
	if d.configSyncClaimSequence == ^uint64(0) {
		return 0
	}
	d.configSyncClaimSequence++
	return d.configSyncClaimSequence
}

func (d *Daemon) markConfigSyncPushedAtEpochGen(configText string, epoch, wireGen uint64) bool {
	return d.markConfigSyncPushedAtEpochGenStore(configText, epoch, wireGen, 0)
}

func (d *Daemon) markConfigSyncPushedAtEpochGenStore(configText string, epoch, wireGen, storeGen uint64) bool {
	gen := configGenerationHash(configText)
	d.configSyncMu.Lock()
	defer d.configSyncMu.Unlock()
	if d.syncPeerConnEpoch.Load() != epoch || !d.syncPeerConnected.Load() ||
		(wireGen != 0 && d.configSyncPushedEpoch == epoch && d.configSyncPushedMarkerGen > wireGen) {
		return false
	}
	claimToken := d.nextConfigSyncClaimTokenLocked()
	if claimToken == 0 {
		return false
	}
	d.configSyncHasPushed = true
	d.configSyncPushedEpoch = epoch
	d.configSyncPushedGen = gen
	d.configSyncPushedStoreGen = storeGen
	d.configSyncPushedClaimToken = claimToken
	d.configSyncPushedMarkerGen = wireGen
	return true
}

func (d *Daemon) clearConfigSyncPushedAtEpoch(epoch, gen, markerGen, claimToken uint64) {
	d.configSyncMu.Lock()
	if claimToken != 0 && d.configSyncPushedEpoch == epoch &&
		d.configSyncPushedGen == gen && d.configSyncPushedMarkerGen == markerGen &&
		d.configSyncPushedClaimToken == claimToken {
		d.configSyncHasPushed = false
		d.configSyncPushedEpoch = 0
		d.configSyncPushedGen = 0
		d.configSyncPushedStoreGen = 0
		d.configSyncPushedClaimToken = 0
		d.configSyncPushedMarkerGen = 0
	}
	d.configSyncMu.Unlock()
}

// invalidateConfigSyncPushed clears the #5863 (epoch x generation) push marker
// so the next reconcile trigger re-pushes the active config to the peer
// (#7328).
//
// The marker is claimed BEFORE the push and nothing else ever clears it, so a
// generation the peer refused or failed to apply is otherwise never sent again
// on the live connection — convergence would wait for a new commit (new
// generation) or a reconnect (new epoch). That silently defeats the M-2/#4151
// contract, which pins the peer's high-water on a failed apply SPECIFICALLY to
// keep it eligible for a re-push of the same generation.
//
// It deliberately does NOT push inline. Clearing the marker and letting the
// ordinary reconcile tick do the work bounds the retry to the reconciler's
// cadence, so a failure that recurs immediately cannot become a
// push/fail/nack tight loop on the shared control path. The peer's next nack
// re-arms it again, so a persistent failure retries at that cadence
// indefinitely rather than converging silently or storming.
func (d *Daemon) invalidateConfigSyncPushed() {
	d.invalidateConfigSyncPushedWithFreshGen(true)
}

// invalidateConfigSyncPushedKeepWireGen clears the #5863 push marker so a
// peer-capability change or boot-id switch re-pushes the active config, while
// preserving the #18648 bound wire generation when the active store
// publication is unchanged.
func (d *Daemon) invalidateConfigSyncPushedKeepWireGen() {
	d.invalidateConfigSyncPushedWithFreshGen(false)
}

func (d *Daemon) invalidateConfigSyncPushedWithFreshGen(forceFreshWireGen bool) {
	if forceFreshWireGen {
		d.invalidateConfigSyncWireGen()
	}
	d.configSyncMu.Lock()
	d.configSyncHasPushed = false
	d.configSyncPushedEpoch = 0
	d.configSyncPushedGen = 0
	d.configSyncPushedStoreGen = 0
	d.configSyncPushedMarkerGen = 0
	d.configSyncPushedClaimToken = 0
	d.configSyncMu.Unlock()
}

// invalidateConfigSyncWireGen forces the next authority config push to
// allocate a strictly newer wire generation via ReserveConfigGen (#18648).
// Called on peer NACK (#7328), dual-active authority refusal (#18610), and
// RG0 demotion so a subsequent re-push or re-promotion always advances past
// any generation the peer previously applied or NACKed.
func (d *Daemon) invalidateConfigSyncWireGen() {
	d.pendingRenameMu.Lock()
	d.configSyncForceFreshWireGen = true
	d.pendingRenameMu.Unlock()
}

// reconcileConfigSyncToPeer is the level-triggered config-sync reconciler
// (#5863). It re-evaluates the desired invariant — "if I am the RG0 config
// authority AND stable (uptime ≥ stability threshold) AND a peer is connected
// AND config sync is enabled AND I have not already pushed my current config
// generation on this peer's current connection, then push it (once)" — and
// pushes ONLY when desired-vs-actual diverges.
//
// It replaces the old edge-triggered OnPeerConnected-only push, which evaluated
// the primary/stability gates solely at connect time: a later RG0 promotion or
// the crossing of the stability threshold never re-pushed, so a peer that
// connected while this node was secondary (or freshly booted) could stay
// INDEFINITELY divergent until an unrelated commit/reconnect. The reconciler is
// invoked on every input change (peer (re)connect, RG0 promotion, stability
// timer, and a low-frequency safety-net tick).
//
// Control-socket safety (CLAUDE.md): the config push is heavy and the userspace
// control socket is shared. The (epoch × generation) marker guarantees AT MOST
// ONE push per connection per config generation — once satisfied every further
// call is a cheap no-op (state gates + one hash, no QueueConfig), so a
// safety-net tick or a burst of triggers cannot storm the socket or starve
// session installs during bulk sync. It stays RG0-primary-gated exactly like
// the old connect edge, so a reconnecting SECONDARY never overwrites the
// authoritative primary's config (#2239/#4385).
func (d *Daemon) reconcileConfigSyncToPeer(reason string) {
	ss := d.getSessionSync()
	if ss == nil && d.configSyncPushForTest == nil {
		return
	}
	if !d.syncPeerConnected.Load() {
		slog.Debug("cluster: config-sync reconcile skip (no peer connection)", "reason", reason)
		return
	}
	if !rg0ConfigSyncAuthority(d.cluster) {
		slog.Debug("cluster: config-sync reconcile skip (not RG0 primary)", "reason", reason)
		return
	}
	cfg, configText, ancestry, activeStoreGen := d.activeConfigSnapshotWithGenForPeer()
	if cfg == nil || cfg.Chassis.Cluster == nil || !cfg.Chassis.Cluster.ConfigSync {
		slog.Debug("cluster: config-sync reconcile skip (config sync disabled)", "reason", reason)
		return
	}
	if configText == "" {
		return
	}
	gen := configGenerationHash(configText)
	auth, err := d.peerSnapshotProtocolAuthorizationForConfig(cfg)
	if err != nil {
		reportEpoch, reportState := d.currentPeerSnapshotObservation()
		if auth != nil {
			reportEpoch, reportState = auth.peerConnEpoch, auth.state
		}
		d.reportPeerSnapshotConfigSyncDeferred(configText, reportEpoch, reportState, err.Error())
		return
	}
	if time.Since(d.startTime) < d.configSyncStableAfter() {
		slog.Debug("cluster: config-sync reconcile skip (uptime below stability threshold)", "reason", reason)
		return
	}
	epoch, attemptState := d.currentPeerSnapshotObservation()
	if auth != nil {
		epoch, attemptState = auth.peerConnEpoch, auth.state
		allowed, authErr := d.revalidatePeerSnapshotAuthorization(auth, configText)
		if authErr != nil {
			return
		}
		if !allowed {
			return
		}
	}

	// #18644: atomically check and claim the (epoch x generation) marker before
	// reserving a wire generation. Each claim gets a never-reused token, so an
	// invalidated (epoch, hash, zero-wire-gen) claim cannot alias its retry.
	d.configSyncMu.Lock()
	if d.syncPeerConnEpoch.Load() != epoch || !d.syncPeerConnected.Load() {
		d.configSyncMu.Unlock()
		if auth != nil {
			d.reportPeerSnapshotConfigSyncDeferred(configText, epoch, attemptState,
				"peer connection changed before config queueing; reconciliation will retry")
		}
		return
	}
	if d.configSyncHasPushed && d.configSyncPushedEpoch == epoch && d.configSyncPushedGen == gen &&
		(d.configSyncPushedStoreGen == 0 || activeStoreGen == 0 || d.configSyncPushedStoreGen == activeStoreGen) {
		d.configSyncMu.Unlock()
		slog.Debug("cluster: config-sync reconcile no-op (already pushed for epoch/generation)",
			"reason", reason, "epoch", epoch, "generation", gen)
		return
	}
	claimedToken := d.nextConfigSyncClaimTokenLocked()
	if claimedToken == 0 {
		d.configSyncMu.Unlock()
		slog.Error("cluster: config-sync reconcile claim-token sequence exhausted", "reason", reason, "epoch", epoch)
		return
	}
	d.configSyncHasPushed = true
	d.configSyncPushedEpoch = epoch
	d.configSyncPushedGen = gen
	d.configSyncPushedStoreGen = activeStoreGen
	d.configSyncPushedClaimToken = claimedToken
	d.configSyncPushedMarkerGen = 0
	d.configSyncMu.Unlock()
	claimedGen := gen
	claimedWireGen := uint64(0)

	var reservedGen uint64
	if d.configSyncPushForTest == nil {
		latestCfg, latestText, latestAncestry, latestReservedGen, latestStoreGen :=
			d.activeConfigSnapshotAndReserveForPeer(ss, gen, false)
		if latestCfg == nil {
			d.clearConfigSyncPushedAtEpoch(epoch, claimedGen, claimedWireGen, claimedToken)
			return
		}
		cfg, configText, ancestry, reservedGen, activeStoreGen =
			latestCfg, latestText, latestAncestry, latestReservedGen, latestStoreGen
		if d.configSyncAfterReserveForTest != nil && reservedGen != 0 {
			d.configSyncAfterReserveForTest(reservedGen)
		}
		gen = configGenerationHash(configText)
		auth, err = d.peerSnapshotProtocolAuthorizationForConfig(cfg)
		if err != nil {
			d.clearConfigSyncPushedAtEpoch(epoch, claimedGen, claimedWireGen, claimedToken)
			reportEpoch, reportState := d.currentPeerSnapshotObservation()
			if auth != nil {
				reportEpoch, reportState = auth.peerConnEpoch, auth.state
			}
			d.reportPeerSnapshotConfigSyncDeferred(configText, reportEpoch, reportState, err.Error())
			return
		}
		if auth != nil {
			if auth.peerConnEpoch != epoch {
				d.clearConfigSyncPushedAtEpoch(epoch, claimedGen, claimedWireGen, claimedToken)
				return
			}
			allowed, authErr := d.revalidatePeerSnapshotAuthorization(auth, configText)
			if authErr != nil || !allowed {
				d.clearConfigSyncPushedAtEpoch(epoch, claimedGen, claimedWireGen, claimedToken)
				return
			}
			attemptState = auth.state
		}
	}

	// The epoch/hash/generation tuple alone cannot distinguish a later claim
	// for the same config text after invalidation. Serialize the final check and
	// write with other senders, and require this exact claim token to still own it.
	d.configSyncPushMu.Lock()
	d.configSyncMu.Lock()
	stillClaimed := d.syncPeerConnEpoch.Load() == epoch && d.syncPeerConnected.Load() &&
		d.configSyncHasPushed && d.configSyncPushedEpoch == epoch &&
		d.configSyncPushedGen == claimedGen &&
		d.configSyncPushedClaimToken == claimedToken &&
		d.configSyncPushedMarkerGen == claimedWireGen
	if stillClaimed && reservedGen != 0 {
		d.configSyncPushedMarkerGen = reservedGen
		d.configSyncPushedStoreGen = activeStoreGen
		claimedWireGen = reservedGen
	}
	d.configSyncMu.Unlock()
	if !stillClaimed {
		d.clearConfigSyncPushedAtEpoch(epoch, claimedGen, claimedWireGen, claimedToken)
		d.configSyncPushMu.Unlock()
		if auth != nil {
			d.reportPeerSnapshotConfigSyncDeferred(configText, epoch, attemptState,
				"peer connection or pushed generation changed before config queueing; reconciliation will retry")
		}
		return
	}
	slog.Info("cluster: config-sync reconcile pushing config to peer",
		"reason", reason, "epoch", epoch, "generation", gen, "size", len(configText))
	if d.configSyncPushForTest != nil {
		d.configSyncPushForTest()
	} else {
		var queued bool
		if d.configSyncQueueForTest != nil {
			queued = d.configSyncQueueForTest(configText, reservedGen)
		} else if auth != nil {
			queued = ss.QueueConfigWithPeerSnapshotProtocolAtGeneration(
				configText, ancestry, reservedGen, auth.state,
				auth.minProtocol, auth.peerConnEpoch,
				func() uint64 { return d.syncPeerConnEpoch.Load() })
		} else {
			queued = ss.QueueConfigWithAncestryAtGeneration(configText, ancestry, reservedGen)
		}
		if !queued {
			d.clearConfigSyncPushedAtEpoch(epoch, claimedGen, claimedWireGen, claimedToken)
			d.configSyncPushMu.Unlock()
			if auth != nil {
				_, authErr := d.revalidatePeerSnapshotAuthorization(auth, configText)
				if authErr != nil {
					return
				}
			}
			return
		}
	}
	if auth != nil {
		allowed, authErr := d.revalidatePeerSnapshotAuthorization(auth, configText)
		if authErr != nil || !allowed {
			d.clearConfigSyncPushedAtEpoch(epoch, claimedGen, claimedWireGen, claimedToken)
			d.configSyncPushMu.Unlock()
			return
		}
	}
	if !d.noteConfigSharedWithPeerAtEpochGen(configText, epoch, reservedGen) {
		d.clearConfigSyncPushedAtEpoch(epoch, claimedGen, claimedWireGen, claimedToken)
		d.configSyncPushMu.Unlock()
		if auth != nil {
			d.reportPeerSnapshotConfigSyncDeferred(configText, epoch, attemptState,
				"peer connection changed after config queueing; reconciliation will retry")
		}
		return
	}
	var successState *cluster.PeerSnapshotState
	if auth != nil {
		successState = &auth.state
	}
	d.clearPeerSnapshotConfigSyncDeferred(configText, epoch, successState)
	d.configSyncPushMu.Unlock()
}

// configSyncReconcileLoop is the low-frequency level-triggered safety net for
// config sync (#5863). It wakes at the stability threshold (so a node that was
// too young to push at connect time reconciles the moment it crosses the
// threshold) and thereafter on a coarse periodic tick that recovers any dropped
// promotion/connect edge. Every wake is a no-op once the (epoch × generation)
// marker is satisfied, so it never adds sustained control-socket traffic.
func (d *Daemon) configSyncReconcileLoop(ctx context.Context) {
	const periodic = 30 * time.Second
	for {
		// Wake at the stability threshold while still too young to push, else
		// on the coarse periodic tick.
		delay := periodic
		if until := d.configSyncStableAfter() - time.Since(d.startTime); until > 0 {
			delay = until
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			d.configSyncReconcileTick()
		}
	}
}

// configSyncReconcileTick is one reconcile-loop wake. An ACK-capable peer
// that has not acknowledged the newest send for configAckOverdueAfter gets a
// re-push (#18521); otherwise the ordinary level-triggered reconcile runs.
func (d *Daemon) configSyncReconcileTick() {
	if d.repushIfConfigAckOverdue("reconcile-loop") {
		return
	}
	d.reconcileConfigSyncToPeer("reconcile-loop")
}

// configAckOverdueAfter is how long an ACK-capable peer may leave the newest
// config send unacknowledged before the authority re-pushes it (#18521). A
// standby holding the config answers a duplicate push in milliseconds; the
// bound is generous so a deferred publication still in flight is not crowded,
// and it is also the minimum spacing between re-pushes.
const configAckOverdueAfter = 10 * time.Second

// repushIfConfigAckOverdue re-sends the last pushed config when the peer has
// not positively acknowledged it (#18521). Before this, the stale-config gate
// could only be satisfied by that one ACK, and nothing re-pushed an in-sync
// config except a NACK, a reconnect or a new commit — so an ACK that was never
// credited (skipped on the standby because its delivering connection was
// replaced, lost with a torn-down connection, or discarded by a reboot reset)
// refused every failover onto an in-sync standby until the next commit.
//
// The re-send carries the SAME text at the SAME wire generation. That is what
// the standby's duplicate path exists for: a payload whose generation equals
// its applied high-water is not applied again, it is re-ACKed (configApplyLoop);
// one not yet applied is applied once and ACKed. A NEW generation (the first
// cut of this fix) made the standby apply again and moved its config-epoch
// barrier on every re-push, and the epoch guard then refuses synced session
// installs stamped with the older epoch — churn that can leave the standby
// without sessions at a crash takeover. If the config moved on since the push,
// or the push was not recorded, nothing is re-sent here: the ordinary
// reconcile owns a changed config.
//
// Bounded: only for a connected ACK-capable peer, only once the send is
// configAckOverdueAfter old, at most once per configAckOverdueAfter, and only
// as RG0 authority. Reports whether it re-sent.
func (d *Daemon) repushIfConfigAckOverdue(trigger string) bool {
	ss := d.getSessionSync()
	if ss == nil {
		return false
	}
	gen, age, overdue := ss.PeerConfigAckOverdue(configAckOverdueAfter)
	if !overdue {
		return false
	}
	if !rg0ConfigSyncAuthority(d.cluster) {
		return false
	}
	now := cluster.MonotonicNanos()
	last := d.configAckRepushAtMono.Load()
	if last != 0 && time.Duration(now-last) < configAckOverdueAfter {
		return false
	}
	if !d.configAckRepushAtMono.CompareAndSwap(last, now) {
		return false
	}
	resent := d.resendPushedConfig(ss, gen)
	if resent {
		slog.Warn("cluster: peer has not acknowledged applying the newest config generation; re-sent it unchanged so it can ACK (#18521)",
			"gen", gen, "unacked_for", age.Round(time.Second).String(), "trigger", trigger)
		return true
	}
	// Review of #18525 round 2: this line used to say "re-sending" here too.
	// Nothing was sent: the recorded push no longer matches the owed
	// generation, the connection or the active config, and the ordinary
	// reconcile owns a changed config.
	slog.Info("cluster: peer has not acknowledged applying the newest config generation, but the recorded push no longer matches it; not re-sent (#18521)",
		"gen", gen, "unacked_for", age.Round(time.Second).String(), "trigger", trigger)
	return false
}

// resendPushedConfig re-queues the last pushed config text at its own wire
// generation, when that is still the generation the peer owes an ACK for, the
// push belongs to the current peer connection, and the active config has not
// moved on. Reports whether it queued.
func (d *Daemon) resendPushedConfig(ss *cluster.SessionSync, debtGen uint64) bool {
	d.configSyncPushMu.Lock()
	defer d.configSyncPushMu.Unlock()

	d.configSyncMu.Lock()
	text, wireGen, epoch, pushedStoreGen := d.configSyncPushedDigest, d.configSyncPushedWireGen, d.configSyncPushedEpoch, d.configSyncPushedStoreGen
	d.configSyncMu.Unlock()
	if text == "" || wireGen == 0 || wireGen != debtGen ||
		epoch != d.syncPeerConnEpoch.Load() || !d.syncPeerConnected.Load() {
		return false
	}
	cfg, activeText, ancestry, activeStoreGen := d.activeConfigSnapshotWithGenForPeer()
	if cfg == nil || activeText != text ||
		(pushedStoreGen != 0 && activeStoreGen != 0 && pushedStoreGen != activeStoreGen) {
		return false
	}
	if d.configResendForTest != nil {
		d.configResendForTest(text, wireGen)
		return true
	}
	auth, err := d.peerSnapshotProtocolAuthorizationForConfig(cfg)
	if err != nil {
		return false
	}
	if auth != nil {
		return ss.QueueConfigWithPeerSnapshotProtocolAtGeneration(
			text, ancestry, wireGen, auth.state, auth.minProtocol, auth.peerConnEpoch,
			func() uint64 { return d.syncPeerConnEpoch.Load() })
	}
	return ss.QueueConfigWithAncestryAtGeneration(text, ancestry, wireGen)
}

// repushAfterConnectionAuthUpgrade re-pushes an unacknowledged config
// generation immediately after an unauthenticated session-sync stream promotes
// in place to authenticated (#6628, #19452). A standby that received the
// key-introducing push while unauthenticated had to strip super-user
// event-policy plant-class markers and withhold its apply ACK; re-sending over
// the newly authenticated stream restores full authority and converges without
// waiting for the periodic reconcile tick or a reconnect.
func (d *Daemon) repushAfterConnectionAuthUpgrade(ss *cluster.SessionSync) {
	if ss == nil || !rg0ConfigSyncAuthority(d.cluster) {
		return
	}
	stale, _ := ss.PeerConfigStale()
	if !stale {
		return
	}
	if debtGen := ss.PendingPeerConfigAckGen(); debtGen != 0 && d.resendPushedConfig(ss, debtGen) {
		slog.Info("cluster: re-sent unacknowledged config generation after in-place connection auth upgrade (#19452)",
			"gen", debtGen)
		return
	}
	if d.getSessionSync() != ss {
		return
	}
	d.invalidateConfigSyncPushedKeepWireGen()
	d.reconcileConfigSyncToPeer("connection auth upgraded")
}

// errConfigSyncRejectedPrimary is returned by handleConfigSync when this node
// believes it is the RG0 primary (config authority) and therefore refuses the
// peer's config. It is NOT an apply failure per se, but the config was not
// applied, so the caller (configApplyLoop) must NOT advance the config
// high-water mark — the transient dual-active window must heal via the peer's
// re-push once this node settles into secondary (M-2/#4151).
//
// #18610: it IS cluster.ErrConfigSyncRejectedAuthority, so configApplyLoop can
// tell this refusal from a failed apply: it does not arm CF, it counts
// ConfigsRejectedAsAuthority rather than ConfigsApplyFailed, and the refused
// generation does not make this node read config-stale while it stays the
// authority. If this node stays primary, no re-push follows and none is needed.
var errConfigSyncRejectedPrimary = cluster.ErrConfigSyncRejectedAuthority

// logConfigSyncRefusedAsAuthority is the one Warn for a peer push refused
// because this node is the RG0 config authority (#18610). The peer pushes only
// while it believes itself primary, so a refusal means both nodes claimed RG0
// at once. When the refused text differs from this node's active config, the
// peer's version is discarded here, including any commit made on the peer in
// that window; the operator has to re-apply it on the primary, or demote this
// node so the peer's push applies.
func (d *Daemon) logConfigSyncRefusedAsAuthority(configText string) {
	var gen uint64
	if ss := d.getSessionSync(); ss != nil {
		gen = ss.ApplyingConfigGen()
	}
	differs := false
	if d.store != nil {
		differs = strings.TrimSpace(d.store.ShowActive()) != strings.TrimSpace(configText)
	}
	if differs {
		slog.Warn("cluster: rejecting config sync (this node is RG0 primary); the peer's config differs from the active config and is discarded here — re-apply any change committed on the peer, or demote this node so its push applies",
			"gen", gen, "size", len(configText), "differs_from_active", true)
		return
	}
	slog.Warn("cluster: rejecting config sync (this node is RG0 primary)",
		"gen", gen, "size", len(configText), "differs_from_active", false)
}

// repushAfterAuthorityRefusal re-pushes this node's config to a peer whose
// push it just refused as RG0 authority (#18610 review T2). The peer pushed
// because it believed itself primary. This node's own push to it is
// deduplicated per (connection epoch x generation), and the overdue re-push
// fires only for an unacknowledged send, so on a connection where the peer had
// already ACKed this node's config nothing would ever send it again. The peer
// would keep any commit it made during the split, stay divergent, and keep its
// own #9569 send debt (it never receives an ACK, and never applies a pushed
// config that would supersede it), so its gate keeps refusing the handovers it
// starts. Clearing the marker lets the ordinary reconcile push the active
// config under a NEW wire generation, which the peer applies (or takes the
// "already matches" path for), ACKs, and supersedes its debt with; a discarded
// unshared commit on the peer is then reported there (#9530).
//
// Paced like the overdue re-push: at most once per configAckOverdueAfter. A
// peer still in its dual-active view refuses the re-push and nacks it, and
// #7328 then retries at the reconcile cadence, so repeated refusals cannot
// turn into a push loop. Async: this runs inside the config apply callback.
// Reports whether it scheduled a re-push.
func (d *Daemon) repushAfterAuthorityRefusal() bool {
	now := cluster.MonotonicNanos()
	last := d.configAuthorityRepushAtMono.Load()
	if last != 0 && time.Duration(now-last) < configAckOverdueAfter {
		return false
	}
	if !d.configAuthorityRepushAtMono.CompareAndSwap(last, now) {
		return false
	}
	d.invalidateConfigSyncPushed()
	go d.reconcileConfigSyncToPeer("peer config refused as RG0 authority")
	return true
}

// localConfigDivergedFromPeerApply reports whether the daemon's active store
// publication has moved away from the store generation converged by the last
// successful peer config-sync apply (or is not marked applied). Used by
// SessionSync.configApplyLoop to gate the #18521 duplicate re-ACK fast path so
// a standby that promoted and committed locally during a partition never skips
// convergence when the authority reuses the same wire generation (#18648).
func (d *Daemon) localConfigDivergedFromPeerApply() bool {
	if d == nil || d.store == nil {
		return false
	}
	if !d.store.ActiveApplied() {
		return true
	}
	lastPeerGen := d.configSyncLastPeerAppliedStoreGen.Load()
	if lastPeerGen == 0 {
		return true
	}
	curGen, _ := d.store.ActiveSnapshot()
	return curGen == 0 || curGen != lastPeerGen
}

// handleConfigSync keeps the legacy callback shape for tests and old peers.
func (d *Daemon) handleConfigSync(configText string) error {
	return d.handleConfigSyncWithAncestry(configText, nil)
}

func (d *Daemon) recheckConfigSyncAuthorityAtApply(ctx context.Context) error {
	unauthenticated, ok := ctx.Value(configSyncApplyAdmissionContextKey{}).(bool)
	if !ok {
		unauthenticated = true
	}
	if !unauthenticated || d.cluster == nil {
		return nil
	}
	var err error
	switch {
	case d.cluster.UnkeyedAuthorityExpired():
		err = fmt.Errorf("cluster: refusing config sync at apply after unkeyed-authority grace expired (#16016)")
	case d.cluster.ControlLinkAuthConfigured():
		err = fmt.Errorf("cluster: refusing unauthenticated config sync at apply after local control-link keying (#16016)")
	default:
		return nil
	}
	d.cluster.RecordEvent(cluster.EventConfigSync, -1, "Refused unauthenticated config sync at promotion: "+err.Error())
	return err
}

func (d *Daemon) handleConfigSyncWithAncestry(
	configText string,
	ancestry []configstore.RenameDescriptor,
	peerAuthenticated ...bool,
) error {
	if d.cluster != nil && d.cluster.IsLocalPrimary(0) {
		d.logConfigSyncRefusedAsAuthority(configText)
		d.repushAfterAuthorityRefusal()
		return errConfigSyncRejectedPrimary
	}
	// Missing provenance is unauthenticated on the peer path. Check it before
	// convergence shortcuts, then carry the same classification through the
	// final store-promotion gate.
	unauthenticated := len(peerAuthenticated) == 0 || !peerAuthenticated[0]
	applyCtx := context.WithValue(context.Background(), configSyncApplyAdmissionContextKey{}, unauthenticated)
	if err := d.recheckConfigSyncAuthorityAtApply(applyCtx); err != nil {
		return err
	}
	if d.store != nil {
		_, activeTextRaw, activeGen := d.store.ActiveConfigAndText()
		if activeTextRaw == "" {
			activeTextRaw = d.store.ShowActive()
			activeGen = 0
		}
		activeText := strings.TrimSpace(activeTextRaw)
		incomingText := strings.TrimSpace(configText)
		// #4957: the shortcut requires BOTH that the incoming config is the active
		// tree AND that the active tree actually completed its apply. SyncApply
		// promotes s.active BEFORE applyConfigLocked and (per the #1799
		// degrade-not-fail doctrine) does NOT roll it back on a non-fatal apply
		// failure, so active-text equality alone would treat a promoted-but-
		// UNAPPLIED config as converged: the primary's same-generation re-push
		// would take this fast path, return nil, and advance the config high-water
		// past a config whose dataplane never converged (a stale/disarmed standby
		// that reports the generation applied — visible at failover). Gating on
		// ActiveApplied() lets a re-push of a config whose prior apply failed fall
		// through to syncAndApply and RE-ATTEMPT the apply instead.
		if activeText == incomingText && d.store.ActiveApplied() {
			slog.Info("cluster: skipping config sync apply (config already matches active and is applied)",
				"size", len(configText))
			if activeGen != 0 {
				d.configSyncLastPeerAppliedStoreGen.Store(activeGen)
			}
			// A daemon restart can have applied this config before sessionSync
			// existed; restore its ownership snapshot even though policy apply
			// itself is already converged.
			d.installActiveSessionSyncZoneOwnership(d.getSessionSync())
			return nil
		}
		// #10825: an old (pre-migration) primary pushes api-auth credentials
		// in cleartext, while SyncApply (#10826) persists this node's active
		// with salted $xpf-bcrypt$ verifiers — so the raw text comparison
		// above NEVER matches a duplicate re-push and every delivery rehashes
		// with a fresh salt and re-applies. Compare schema-scoped credential
		// equivalence instead: identical non-credential content with each
		// incoming cleartext verifying against the active verifier means the
		// live config already enforces the pushed intent, and the re-push is
		// correctly skipped. Still gated on ActiveApplied() (the #4957
		// invariant): a promoted-but-unapplied config must fall through and
		// retry, never skip. A parse failure or a non-equivalent tree falls
		// through to the normal sync apply path below; the matcher hashes
		// nothing and mutates neither tree.
		// Avoid speculative parsing when SyncApply's size gate will reject it.
		if d.store.ActiveApplied() && len(configText) <= configstore.MaxConfigSize {
			preGen, _ := d.store.ActiveSnapshot()
			if activeTree := d.store.ActiveTree(); activeTree != nil {
				if incomingTree, errs := config.NewParser(configText).Parse(); len(errs) == 0 && incomingTree != nil {
					if config.ConfigTreesEquivalentForSync(activeTree, incomingTree) {
						slog.Info("cluster: skipping config sync apply (config equivalent to applied active; credential verifiers match)",
							"size", len(configText))
						if afterGen, _ := d.store.ActiveSnapshot(); preGen != 0 && afterGen == preGen {
							d.configSyncLastPeerAppliedStoreGen.Store(preGen)
						}
						// The credential-equivalent fast path also skips apply,
						// so it must repair the same session ownership snapshot.
						d.installActiveSessionSyncZoneOwnership(d.getSessionSync())
						return nil
					}
				}
			}
		}
	}
	slog.Info("cluster: accepting config sync from peer", "size", len(configText))

	// #846: route through syncAndApply so the peer's
	// SyncApply(active promotion) + applyConfig run atomically
	// under d.applySem. Without this, a local commitAndApply could
	// interleave between the two and briefly leave store and kernel
	// disagreeing.
	// #7441: pin this node's node-local chassis leaves across the peer's push.
	// An unauthenticated session-sync stream reaches this function on a STANDBY
	// (the guard above refuses only on the RG0 primary), so a hostile admitted
	// connection could otherwise push a tree that clears the very posture that
	// exists to evict it — #5078's "an admitted peer must not re-arm the
	// window". The hook is shared with #6629's eventual node-local posture; see
	// preserveNodeLocalChassis for the contract.
	// The context above carries default-deny provenance for both convergence
	// shortcuts and the eventual promotion recheck.
	appliedCfg, err := d.syncAndApplyWithAncestry(applyCtx, configText,
		preserveNodeLocalChassis(d.activeTreeForNodeLocal()), ancestry)
	if err != nil {
		var pending *cluster.ConfigApplyPendingError
		if errors.As(err, &pending) {
			slog.Info("cluster: config sync apply pending publication", "err", err)
			d.reportConfigSyncDivergence()
			return err
		}
		slog.Error("cluster: config sync apply failed", "err", err)
		return err
	}
	if d.store != nil && appliedCfg != nil {
		if curGen, curCfg := d.store.ActiveSnapshot(); curGen != 0 && curCfg == appliedCfg {
			d.configSyncLastPeerAppliedStoreGen.Store(curGen)
		}
	}
	// #4957/#6296: on full success syncAndApply itself stamps the applied marker
	// — from a digest captured for the config it applied, while still holding
	// applySem — so a duplicate re-push takes the converged shortcut above, and a
	// config that only PROMOTED active but failed to apply does NOT (keeping the
	// high-water pinned until a retry lands). The stamp moved INTO syncAndApply
	// (from a post-applySem-release MarkActiveApplied here) so a concurrent
	// secondary-side promoter mutating s.active in the release window can no
	// longer make the marker key the wrong, unapplied active digest (#6296).
	slog.Info("cluster: config sync applied successfully")
	// #9530: raise a divergence this sync caused (a discarded unshared commit).
	d.reportConfigSyncDivergence()
	return nil
}

// getSessionSync returns the currently-published cluster session-sync object
// without acquiring d.clusterCommsMu (#4958, #19209). It is nil when cluster
// comms are stopped or still constructing. Every reader outside clusterCommsMu
// MUST go through this accessor rather than touching d.sessionSync directly.
// Acquiring only d.sessionSyncPtrMu keeps callbacks invoked under
// userspace.Manager.mu (such as appliedConfigCommitter ->
// updateSessionSyncTimeoutProfile or sessionInventoryRequester) from inverting
// against clusterCommsMu -> cluster.Manager.mu -> userspace.Manager.mu.
//
// Callers capture the returned pointer once and operate on it — no lock is
// ever held across general calls into SessionSync.
func (d *Daemon) getSessionSync() *cluster.SessionSync {
	d.sessionSyncPtrMu.Lock()
	ss := d.sessionSync
	d.sessionSyncPtrMu.Unlock()
	return ss
}

// setSessionSyncLocked updates d.sessionSync while holding d.clusterCommsMu
// (caller's responsibility) and d.sessionSyncPtrMu (#19209). Readers holding
// d.clusterCommsMu are serialized by d.clusterCommsMu; lock-free-of-
// clusterCommsMu readers in getSessionSync and updateSessionSyncTimeoutProfile
// are serialized by d.sessionSyncPtrMu.
//
// When publishing a non-nil ss, the cached #16880 timeout profile is loaded
// and applied under d.sessionSyncPtrMu before storing d.sessionSync = ss so a
// concurrent updateSessionSyncTimeoutProfile cannot store a newer profile,
// observe nil, and have publication overwrite ss with a stale profile.
func (d *Daemon) setSessionSyncLocked(ss *cluster.SessionSync) {
	d.sessionSyncPtrMu.Lock()
	if ss != nil {
		if profile := d.sessionSyncTimeoutProfile.Load(); profile != nil {
			ss.SetReceiverSessionTimeoutProfile(*profile)
		}
	}
	d.sessionSync = ss
	d.sessionSyncPtrMu.Unlock()
}

// normalizeFab1Host returns a comparable host representation for a resolved
// fab1 bind address. Resolver output is an IP literal; netip canonicalizes
// equivalent spellings and unmaps IPv4-mapped IPv6 addresses.
func normalizeFab1Host(host string) string {
	addr, err := netip.ParseAddr(host)
	if err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(strings.TrimSpace(host))
}

// publishFab1LocalHostIfCurrent records the secondary-fabric address captured
// by the SessionSync constructor. The nested lock order matches fabric-slot
// publication: clusterCommsMu fences the generation before fabricMu writes.
func (d *Daemon) publishFab1LocalHostIfCurrent(gen uint64, syncLocal1 string) {
	host := ""
	if syncLocal1 != "" {
		host, _, _ = net.SplitHostPort(syncLocal1)
		host = normalizeFab1Host(host)
	}

	d.clusterCommsMu.Lock()
	if d.clusterCommsGen != gen {
		d.clusterCommsMu.Unlock()
		return
	}
	d.fabricMu.Lock()
	d.fab1LocalHost = host
	d.fab1LocalGen = gen
	d.fab1LocalWarnedGen = 0
	d.fabricMu.Unlock()
	d.clusterCommsMu.Unlock()
}

// warnFab1LocalAddressMismatch warns once when the active config resolves a
// different fab1 local address from the one captured by this epoch's dual
// SessionSync. It deliberately does not turn the mismatch into transport debt:
// the existing SessionSync remains intact until an ordinary config change
// restarts comms.
func (d *Daemon) warnFab1LocalAddressMismatch(cfg *config.Config) {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return
	}
	cc := cfg.Chassis.Cluster
	_, _, transport := clusterSyncTransport(cc)
	if transport != "fabric" || cc.Fabric1Interface == "" || cc.Fabric1PeerAddress == "" {
		return
	}

	// Only resolve while this generation has a published dual SessionSync and
	// the local address captured for it. In particular, a fab1-debt epoch has
	// no secondary listener; its existing readiness gate owns that resolution.
	d.clusterCommsMu.Lock()
	ss := d.sessionSync
	gen := d.clusterCommsGen
	if ss == nil || !ss.IsDualFabric() {
		d.clusterCommsMu.Unlock()
		return
	}
	d.fabricMu.RLock()
	epochHost := d.fab1LocalHost
	eligible := d.fab1LocalGen == gen && epochHost != "" && d.fab1LocalWarnedGen != gen
	d.fabricMu.RUnlock()
	d.clusterCommsMu.Unlock()
	if !eligible {
		return
	}
	epochHost = normalizeFab1Host(epochHost)

	// Resolve silently (Sol #18613): the shared resolver logs its own
	// WARN per failed lookup, which would storm every 30 s tick while
	// an eligible epoch's fab1 is unresolvable. The mismatch watcher
	// needs only the address (empty on any failure); bind paths keep
	// the resolver's diagnostics.
	currentHost := ""
	if addrs, err := clusterInterfaceAddrsByName(cfg, cc.Fabric1Interface); err == nil && len(addrs) > 0 {
		currentHost = normalizeFab1Host(selectClusterBindAddr(orderLiveAddrsByConfig(cfg, cc.Fabric1Interface, addrs), cc.Fabric1PeerAddress, ""))
	}

	// The resolver ran without either lock. A stop/restart may have replaced
	// the epoch meanwhile, so do not report its result against a successor.
	d.clusterCommsMu.Lock()
	if d.clusterCommsGen != gen || d.sessionSync != ss {
		d.clusterCommsMu.Unlock()
		return
	}
	d.fabricMu.Lock()
	if d.fab1LocalGen != gen || d.fab1LocalHost != epochHost || d.fab1LocalWarnedGen == gen {
		d.fabricMu.Unlock()
		d.clusterCommsMu.Unlock()
		return
	}
	if currentHost == "" || currentHost == epochHost {
		d.fabricMu.Unlock()
		d.clusterCommsMu.Unlock()
		return
	}
	d.fab1LocalWarnedGen = gen
	d.fabricMu.Unlock()
	d.clusterCommsMu.Unlock()

	slog.Warn("cluster: fab1 local address differs from the active session-sync epoch; session sync remains bound to the epoch address",
		"interface", cc.Fabric1Interface,
		"epoch_local", epochHost,
		"current_local", currentHost,
		"epoch", gen)
}

// getClusterCommsCtx returns the live cluster-comms sub-context under
// clusterCommsMu (#4958). Nil when comms are stopped. Comms-scoped loops that
// (re)launch from the apply path (e.g. the DHCP lease-sync loop) read it here
// so a concurrent stopClusterComms nilling the field does not race them.
func (d *Daemon) getClusterCommsCtx() context.Context {
	d.clusterCommsMu.Lock()
	ctx := d.clusterCommsCtx
	d.clusterCommsMu.Unlock()
	return ctx
}

// snapshotFabricRefreshChans returns the current fabric refresh channels
// under clusterCommsMu (#4958), indexed by fabric slot. The
// populateFabricFwdSlot loops receive their channel by value at launch;
// only the sender (triggerFabricRefresh) reads the live slot fields, so
// this snapshot is the single synchronized read point.
func (d *Daemon) snapshotFabricRefreshChans() [2]chan struct{} {
	d.clusterCommsMu.Lock()
	chans := [2]chan struct{}{d.fabricSlots[0].refreshCh, d.fabricSlots[1].refreshCh}
	d.clusterCommsMu.Unlock()
	return chans
}

// beginClusterCommsEpoch opens a new cluster-comms epoch (#4958): it bumps
// clusterCommsGen, installs a fresh independently-cancellable sub-context, and
// creates a fresh clusterCommsEpoch join group for its constructor and fabric
// populate loops. It returns the context plus the epoch generation the
// constructor goroutine must present at publish time. Bumping the counter here
// means a constructor from a prior epoch (still resolving addresses) is already
// superseded before this call returns, so its later publish is dropped.
//
// #7071: the cancel func is returned as well, so a caller that discovers its
// epoch was superseded before it wired anything can release the sub-context it
// just created. It cannot reach that cancel through the field: a newer epoch has
// by then overwritten `clusterCommsCancel` with its OWN, and calling that would
// tear down the live epoch instead.
func (d *Daemon) beginClusterCommsEpoch(
	parent context.Context,
) (context.Context, uint64, context.CancelFunc) {
	commsCtx, commsCancel := context.WithCancel(parent)
	d.clusterCommsLifecycleMu.Lock()
	d.clusterCommsMu.Lock()
	d.clusterCommsGen++
	gen := d.clusterCommsGen
	d.clusterCommsEpoch = &clusterCommsEpoch{generation: gen}
	d.clusterCommsCancel = commsCancel
	d.clusterCommsCtx = commsCtx
	d.clusterCommsMu.Unlock()
	d.clusterCommsLifecycleMu.Unlock()
	return commsCtx, gen, commsCancel
}

// prepareClusterCommsEpoch retires resources left by any prior epoch before
// the new epoch launches its loops. It shares the lifecycle claim with
// stopClusterComms: if a stop is already tearing down the previous epoch,
// preparation waits; if that stop was superseded during its join, preparation
// first joins every registered predecessor constructor, then retires the
// predecessor session and subsystem handles and clears its fabric slots,
// refresh channels, and peer-MAC constraints before the successor constructor
// publishes or wires its session.
func (d *Daemon) prepareClusterCommsEpoch(gen uint64) bool {
	d.clusterCommsLifecycleMu.Lock()
	defer d.clusterCommsLifecycleMu.Unlock()
	d.clusterCommsMu.Lock()
	current := d.clusterCommsGen == gen
	d.clusterCommsMu.Unlock()
	if !current {
		return false
	}
	// A predecessor can be paused after publishing its SessionSync and still
	// reach Start. Join constructors before retiring that object; registration
	// takes this same lifecycle lock, so Add cannot race this Wait.
	d.clusterCommsConstructorsWG.Wait()
	d.clusterCommsMu.Lock()
	current = d.clusterCommsGen == gen
	predecessorSession := d.sessionSync
	d.clusterCommsMu.Unlock()
	if !current {
		return false
	}
	d.retirePredecessorSessionSync(predecessorSession)
	d.resetDHCPLeaseSyncLoop()
	d.resetIPsecSASyncLoop()
	if d.cluster != nil {
		d.cluster.StopHeartbeat()
	}
	// Stop may have advanced the generation while subsystem teardown ran.
	// Only the still-current successor owns the predecessor's fabric cleanup.
	// Keep the channel reset and slot clear in one clusterCommsMu critical
	// section; clearFabricSlots then takes fabricMu in the established order.
	d.clusterCommsMu.Lock()
	if d.clusterCommsGen != gen {
		d.clusterCommsMu.Unlock()
		return false
	}
	for slot := range d.fabricSlots {
		d.fabricSlots[slot].refreshCh = nil
	}
	d.clearFabricSlots()
	d.clusterCommsMu.Unlock()
	return true
}

// addClusterCommsConstructor registers a constructor on its current epoch.
// The lifecycle lock serializes its Add with successor preflight's global join;
// clusterCommsMu also keeps stop from detaching an epoch before this Add.
func (d *Daemon) addClusterCommsConstructor(gen uint64) *clusterCommsEpoch {
	d.clusterCommsLifecycleMu.Lock()
	defer d.clusterCommsLifecycleMu.Unlock()
	d.clusterCommsMu.Lock()
	defer d.clusterCommsMu.Unlock()
	epoch := d.clusterCommsEpoch
	if epoch == nil || epoch.generation != gen || d.clusterCommsGen != gen {
		return nil
	}
	epoch.constructorWG.Add(1)
	d.clusterCommsConstructorsWG.Add(1)
	return epoch
}

// publishSessionSyncIfCurrent installs ss as the live session-sync object iff
// gen still matches the current cluster-comms epoch (#4958). It returns false —
// dropping the publish — when a restart (stopClusterComms / a newer
// startClusterComms) has advanced the generation since this constructor started,
// so a late constructor from a superseded epoch never overwrites the newer
// epoch's session/endpoints or resurrects a session that stop is tearing down.
// The generation check and store happen under the same lock so they cannot
// interleave with a concurrent stop.
func (d *Daemon) publishSessionSyncIfCurrent(gen uint64, ss *cluster.SessionSync) bool {
	d.clusterCommsMu.Lock()
	defer d.clusterCommsMu.Unlock()
	if gen != d.clusterCommsGen {
		slog.Debug("cluster: dropping stale session-sync publish (comms epoch superseded)",
			"publish_gen", gen, "current_gen", d.clusterCommsGen)
		return false
	}
	// #6650: stamp this node's config-snapshot protocol version onto every
	// session-sync instance as it is published, so the peer's commit path can
	// refuse to push a config this node cannot represent. Done HERE rather than
	// at the construction site because publishSessionSyncIfCurrent is the one
	// generation-gated point every live instance passes through -- a stamp at
	// construction would also stamp instances a superseded epoch drops.
	ss.SetLocalSnapshotProtocolVersion(userspace.ProtocolVersion)
	// #16880 + #19209: setSessionSyncLocked reconciles the cached timeout
	// profile and publishes d.sessionSync = ss atomically under
	// d.sessionSyncPtrMu so any concurrent updateSessionSyncTimeoutProfile
	// either runs before publication (and is loaded here) or waits on
	// d.sessionSyncPtrMu and updates the newly-published ss.
	d.setSessionSyncLocked(ss)
	return true
}

// genGuardCapacityForRuntime resolves the replicated node session ceiling for
// sync guard sizing (#9915 F-044): helper-backed runtimes report their
// per-table logical capacity via cached status; anything else is a kernel/
// legacy backend whose BPF tables are addressed to dataplane.MaxSessions
// (forward sessions = half). Second return is false only when neither applies
// (nil or unknown status).
func genGuardCapacityForRuntime(rt dataplane.RuntimeDataPlane) (uint64, bool) {
	if rt == nil {
		return 0, false
	}
	if probe, ok := rt.(userspaceCachedStatusProbe); ok {
		if st, ok := probe.CachedStatus(); ok && st.MaxSessions > 0 {
			return st.MaxSessions, true
		}
		return 0, false
	}
	return dataplane.MaxSessions / 2, true
}

// publishFabricRefreshChansIfCurrent installs the fabric refresh channels iff
// gen still matches the current epoch (#4958), mirroring
// publishSessionSyncIfCurrent so a superseded constructor does not replace a
// newer epoch's channels.
func (d *Daemon) publishFabricRefreshChansIfCurrent(gen uint64, chans [2]chan struct{}) bool {
	d.clusterCommsMu.Lock()
	defer d.clusterCommsMu.Unlock()
	if gen != d.clusterCommsGen {
		slog.Debug("cluster: dropping stale fabric-refresh channel publish (comms epoch superseded)",
			"publish_gen", gen, "current_gen", d.clusterCommsGen)
		return false
	}
	for slot := range chans {
		d.fabricSlots[slot].refreshCh = chans[slot]
	}
	return true
}

// unpublishSessionSyncIfCurrent removes ss from the published slot iff it is
// still the live object of epoch gen (#13545). It returns false when a newer
// epoch has already replaced ss (or stopClusterComms already cleared it), so
// the caller must not Stop() an object it no longer owns — the newer epoch's
// teardown owns that instance.
func (d *Daemon) unpublishSessionSyncIfCurrent(gen uint64, ss *cluster.SessionSync) bool {
	d.clusterCommsMu.Lock()
	removed := gen == d.clusterCommsGen && d.sessionSync == ss
	if removed {
		d.setSessionSyncLocked(nil)
	}
	d.clusterCommsMu.Unlock()
	if removed && d.cluster != nil {
		// #17056: the Manager must stop reading recency from a sync object
		// this epoch no longer owns.
		d.cluster.ClearPeerSyncSourceIfCurrent(ss)
	}
	return removed
}

// syncAddressPollAttempts / syncAddressPollDelay bound the primary sync
// address wait, and fab1AddressPollAttempts the shorter secondary wait.
// Package vars only so tests can exhaust the polls instantly (#15687);
// production keeps 30x2s / 15x2s.
var (
	syncAddressPollAttempts = 30
	syncAddressPollDelay    = 2 * time.Second
	fab1AddressPollAttempts = 15
)

// markClusterTransportBindingChanged sets the epoch's sticky
// BindingChanged flag iff gen is still current (#15687). Unlike
// noteClusterTransportBinding it is unconditional: the caller is not
// reporting an off-key socket bind but an epoch that finished
// degraded, so there is no device to compare against. Step 20 compares
// the live key (flag set) against a freshly computed key (flag clear),
// so the mark makes the next apply restart comms; the #11448 reassert
// restarts on the same flag when its gate fires. Only a new epoch
// clears it. Fab1 debt deliberately does NOT use this marker (#16842):
// see markClusterCommsFab1Debt.
func (d *Daemon) markClusterTransportBindingChanged(gen uint64) {
	if gen == 0 {
		return
	}
	active := d.activeTransport()
	if active.BindingChanged {
		return
	}
	active.BindingChanged = true
	d.setActiveTransportIfCurrent(gen, active)
}

// markClusterCommsAddressDebt records that the constructor's primary
// address poll exhausted without binding session sync (#15687). Such
// an epoch never built a SessionSync, so a later address arrival is
// invisible to step 20 unless it is recorded as transport debt.
func (d *Daemon) markClusterCommsAddressDebt(gen uint64) {
	d.markClusterTransportBindingChanged(gen)
}

// markClusterCommsFab1Debt records that fab1 had no usable address when
// its poll exhausted (#15687): the epoch comes up single-fabric and
// wireSessionSyncTransportRefs latches syncPeerAddr1Disabled for it.
//
// #16842 narrows the #15687 mechanism: the debt no longer rides on
// BindingChanged. BindingChanged is consumed unconditionally by step 20
// and by the #11448 30 s reassert, so a fab1-debt epoch was torn down
// and rebuilt every tick for as long as fab1 stayed unaddressed — the
// re-marked debt made every cycle identical, indefinitely. Instead the
// debt travels on Fab1Debt, which neither restart path treats as a
// mismatch on its own. Reconcile restarts the epoch only once
// fab1UpgradeReady reports fab1 resolvable, so a late fab1 address
// still upgrades SessionSync to NewDualSessionSync exactly once, and a
// working single-fabric epoch is otherwise left alone. Only a new
// epoch may clear the flag (startClusterComms publishes a fresh key).
func (d *Daemon) markClusterCommsFab1Debt(gen uint64) {
	if gen == 0 {
		return
	}
	active := d.activeTransport()
	if active.Fab1Debt {
		return
	}
	active.Fab1Debt = true
	d.setActiveTransportIfCurrent(gen, active)
}

// fab1UpgradeReady reports whether the fab1 leg of cfg now resolves to a
// usable address, i.e. whether restarting a fab1-debt epoch would
// actually upgrade it to dual fabric (#16842). It mirrors the
// constructor's own gate: fabric transport only (a fully configured
// control link makes fab1 irrelevant to session sync), fab1 configured,
// and resolveClusterInterfaceAddr non-empty — the same resolution the
// new epoch's poll would perform. A config whose fab1 was removed is
// not "ready": its key differs from the active key, so the ordinary
// config-change comparison restarts comms on that commit anyway.
func fab1UpgradeReady(cfg *config.Config) bool {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return false
	}
	cc := cfg.Chassis.Cluster
	if _, _, transport := clusterSyncTransport(cc); transport != "fabric" {
		return false
	}
	if cc.Fabric1Interface == "" || cc.Fabric1PeerAddress == "" {
		return false
	}
	return resolveClusterInterfaceAddr(cfg, cc.Fabric1Interface, cc.Fabric1PeerAddress, "") != ""
}

// sessionSyncStartAttempts / sessionSyncStartRetryDelay bound the Start retry
// loop in startClusterComms. They are package vars only so tests can exhaust
// the loop instantly (#13545); production keeps 30 attempts x 2s.
var (
	sessionSyncStartAttempts   = 30
	sessionSyncStartRetryDelay = 2 * time.Second
)

// retireUnstartedSessionSync withdraws and stops a session-sync object whose
// Start never succeeded. The identity/epoch check ensures this constructor
// cannot stop an object that a newer comms epoch published.
func (d *Daemon) retireUnstartedSessionSync(gen uint64, ss *cluster.SessionSync) {
	if d.unpublishSessionSyncIfCurrent(gen, ss) {
		ss.Stop()
	}
}

// startClusterComms starts heartbeat and session sync after VRF membership is
// applied, then binds each socket only to the VRF of its selected transport.
//
// The sub-constructions were extracted into focused builders in #6428
// (daemon_ha_comms_wiring.go); what remains here is the control-flow spine,
// because the ORDER below is the contract:
//
//   - beginClusterCommsEpoch runs FIRST: it bumps clusterCommsGen and installs
//     the cancellable sub-context every goroutine spawned below captures and
//     every publish presents.
//   - each socket path resolves its own transport interface membership on
//     each bind attempt. The active key remains the epoch-start snapshot; any
//     attempt that resolves a different device marks that epoch's binding
//     changed so the next commit or reassert replaces every socket together.
//     Heartbeat restarts after apply step 2.7 also resolve afresh.
//   - syncRGStrictVIPOwnershipMode runs before the heartbeat goroutine: once
//     VRRP starts driving rg_active it must already follow VIP ownership.
//   - addClusterCommsConstructor registers the constructor in its current
//     epoch while holding clusterCommsMu, before the goroutine starts. A
//     concurrent stop detaches and waits only on that epoch's join group.
//   - inside the constructor goroutine: address resolution -> ss construction ->
//     publishSessionSyncIfCurrent -> ALL wiring -> ss.Start. Every ss.On*
//     callback, cluster-Manager hook and SetVRFDevice must be installed before
//     Start, which spawns the accept/connect goroutines whose first connection
//     runs the authoritative cold-prime bulk.
//   - wireUserspaceEventStreamForSync runs before the Start retry loop: its
//     result selects which drain loop that loop launches.
//   - the fabric refresh channels are published before startFabricForwardingLoops
//     hands each loop its own channel by value.
func (d *Daemon) startClusterComms(ctx context.Context) {
	cfg := d.store.ActiveConfig()
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return
	}
	cc := cfg.Chassis.Cluster
	// Stamp before opening any HA listeners. UpdateConfig has the same
	// idempotent touch; this boot belt also covers an already-published
	// manager whose config has not changed during this process.
	if d.cluster != nil {
		d.cluster.StampUnkeyedAuthorityAnchor(cc)
	}
	// Create an independently-cancellable sub-context so cluster comms can be
	// restarted on config change (#87) without cancelling the daemon ctx.
	// beginClusterCommsEpoch bumps the epoch generation under clusterCommsMu so
	// a constructor goroutine from a superseded epoch (still resolving its sync
	// address) drops its publish instead of clobbering the existing epoch's state
	// (#4958).
	commsCtx, commsGen, commsCancel := d.beginClusterCommsEpoch(ctx)
	// #7071: consume the drop signal, as both sibling publishers already do
	// (`publishSessionSyncIfCurrent`, `publishFabricRefreshChansIfCurrent`).
	//
	// A false return means this epoch was superseded between the line above and
	// this one, so everything below would wire a DEAD epoch: the VRF resolve,
	// the HA watchdog heartbeat, the control heartbeat goroutine and the
	// session-sync constructor. Their own publishes are epoch-gated and would
	// drop, so nothing incorrect is installed — but the goroutines are not
	// merely wasted work. They run on `commsCtx`, whose cancel the newer epoch
	// has already overwritten in `clusterCommsCancel`, so nothing can cancel
	// them: `stopClusterComms` would call the NEWER epoch's cancel. They would
	// live until the daemon context dies, i.e. for the life of the process.
	//
	// Cancelling our own sub-context on the way out is the other half. Returning
	// without it leaks the context itself (nothing else holds that cancel), and
	// cancelling here is safe precisely because we have launched nothing on it
	// yet — this is the first statement after the epoch opens.
	if !d.setActiveTransportIfCurrent(commsGen, d.clusterTransportForConfig(cfg)) {
		commsCancel()
		return
	}
	if !d.prepareClusterCommsEpoch(commsGen) {
		commsCancel()
		return
	}

	if d.cluster != nil {
		// Do not let a superseded concurrent start overwrite the live
		// heartbeat resolver with a closure for its stale comms generation.
		d.clusterCommsMu.Lock()
		if commsGen == d.clusterCommsGen {
			d.cluster.SetHeartbeatVRFDeviceFunc(func(controlIface string) string {
				device := d.resolveClusterVRFDevice(controlIface)
				d.noteClusterTransportBinding(commsGen, device)
				return device
			})
			d.cluster.SetHeartbeatControlKernelNameFunc(func(controlIface string) string {
				var activeCfg *config.Config
				if d.store != nil {
					activeCfg = d.store.ActiveConfig()
				}
				return resolveClusterKernelIfName(activeCfg, controlIface)
			})
		}
		d.clusterCommsMu.Unlock()
	}
	d.startHAWatchdogHeartbeat(commsCtx, cc)

	// In VRRP mode, make strict VIP ownership the runtime default so
	// rg_active follows VIP/MAC ownership rather than cluster-primary
	// intent. Direct/no-reth-vrrp mode and private-rg-election mode
	// still use cluster state because there are no VRRP instances to
	// gate on.
	d.syncRGStrictVIPOwnershipMode(cc)

	// Start heartbeat if control-interface and peer-address are configured.
	// The retry loop resolves VRF membership on each attempt; a failed boot
	// apply can publish management-VRF membership after comms start.
	if cc.ControlInterface != "" && cc.PeerAddress != "" {
		go d.startHeartbeatWithRetryForEpoch(commsCtx, cc.ControlInterface, cc.PeerAddress, commsGen)
	}

	syncIface, syncPeerAddr, syncTransport := clusterSyncTransport(cc)
	if syncIface != "" && syncPeerAddr != "" {
		// Track the constructor goroutine so stopClusterComms can join it
		// before tearing the epoch down (#4958): a cancelled constructor must
		// finish (or drop its publish) before stop nils the shared state.
		epoch := d.addClusterCommsConstructor(commsGen)
		if epoch == nil {
			return
		}
		go func() {
			defer func() {
				epoch.constructorWG.Done()
				d.clusterCommsConstructorsWG.Done()
			}()
			var syncIP string
			for i := range syncAddressPollAttempts {
				syncIP = resolveClusterInterfaceAddr(cfg, syncIface, syncPeerAddr, "")
				if syncIP != "" {
					break
				}
				if i == 0 {
					slog.Info("cluster: sync interface has no usable address yet, waiting",
						"interface", syncIface, "transport", syncTransport)
				}
				select {
				case <-commsCtx.Done():
					return
				case <-time.After(syncAddressPollDelay):
				}
			}
			if syncIP == "" {
				// #15687: do NOT return here without launching the loops
				// below. startClusterSyncAuxLoops' loops are commsCtx-scoped
				// and no-op until a peer/session exists, and
				// populateFabricFwdSlot resolves neighbours independently of a
				// session-sync socket. Returning skipped them for the life
				// of this comms epoch, so a node whose sync address arrived
				// after the poll window lost config/DHCP/IPsec/NAT aux sync
				// and cross-chassis redirect until an unrelated comms
				// restart. Launch the context-scoped loops, then record
				// transport debt (BindingChanged) so the next apply -- or
				// the #11448 reassert when its gate fires -- restarts comms
				// and re-resolves the address; only a new epoch can clear
				// the sticky flag.
				slog.Error("cluster: sync interface address not available after retries; "+
					"starting aux/fabric loops and marking comms for restart on next apply",
					"interface", syncIface)
				d.startClusterSyncAuxLoops(commsCtx, cc)
				fabRefreshChans := [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}
				if d.publishFabricRefreshChansIfCurrent(commsGen, fabRefreshChans) {
					d.startFabricForwardingLoops(commsCtx, commsGen, cc, fabRefreshChans)
				}
				d.markClusterCommsAddressDebt(commsGen)
				return
			}

			syncLocal := net.JoinHostPort(syncIP, "4785")
			syncPeer := net.JoinHostPort(syncPeerAddr, "4785")
			slog.Info("cluster: session sync transport", "mode", syncTransport,
				"local", syncLocal, "peer", syncPeer)

			// Resolve secondary fabric (fab1) for dual transport failover.
			// Only applicable when using fabric transport (not control-link).
			var syncLocal1, syncPeer1 string
			if syncTransport == "fabric" && cc.Fabric1Interface != "" && cc.Fabric1PeerAddress != "" {
				var fab1IP string
				for i := range fab1AddressPollAttempts {
					fab1IP = resolveClusterInterfaceAddr(cfg, cc.Fabric1Interface, cc.Fabric1PeerAddress, "")
					if fab1IP != "" {
						break
					}
					if i == 0 {
						slog.Info("cluster: fabric1 interface has no usable address yet, waiting",
							"interface", cc.Fabric1Interface)
					}
					select {
					case <-commsCtx.Done():
						return
					case <-time.After(syncAddressPollDelay):
					}
				}
				if fab1IP != "" {
					syncLocal1 = net.JoinHostPort(fab1IP, "4785")
					syncPeer1 = net.JoinHostPort(cc.Fabric1PeerAddress, "4785")
					slog.Info("cluster: dual fabric transport configured",
						"fab0_local", syncLocal, "fab1_local", syncLocal1)
				} else {
					// #15687/#16842: single-fabric for THIS epoch. Record
					// fab1 debt so a late fab1 address upgrades to dual
					// exactly once (next apply, or the #11448 reassert
					// once fab1 resolves) instead of being locked out —
					// and, per #16842, without churning this working
					// epoch every 30 s while fab1 stays unaddressed.
					slog.Warn("cluster: fabric1 address not available, using single fabric only; "+
						"will upgrade to dual when fabric1 resolves",
						"interface", cc.Fabric1Interface)
					d.markClusterCommsFab1Debt(commsGen)
				}
			}

			// Build the session-sync object in a LOCAL variable and publish it
			// only if this constructor still owns the current comms epoch
			// (#4958). Everything below wires callbacks and cluster references
			// against this local `ss` — never re-reading d.sessionSync — so a
			// concurrent stopClusterComms that nils the field cannot turn a
			// re-dereference into a nil-deref panic, and a superseded epoch's
			// late publish is dropped rather than clobbering the live epoch.
			selectedSyncIface := clusterSyncVRFTransportIface(cc)
			// The transport key and each session/gRPC bind use this exact
			// primary interface; device membership is refreshed per attempt.

			var ss *cluster.SessionSync
			if syncLocal1 != "" {
				ss = cluster.NewDualSessionSync(syncLocal, syncPeer, syncLocal1, syncPeer1, nil)
			} else {
				ss = cluster.NewSessionSync(syncLocal, syncPeer, nil)
			}
			// Seed from an already-applied config before the new object becomes
			// observable to concurrent sync and apply paths.
			d.seedActiveSessionSyncZoneOwnership(ss)
			d.seedActiveSessionSyncTimeoutProfile(ss)
			if !d.publishSessionSyncIfCurrent(commsGen, ss) {
				// A restart superseded this epoch while we were resolving the
				// sync address; abort before wiring cluster state or binding.
				return
			}
			d.publishFab1LocalHostIfCurrent(commsGen, syncLocal1)
			d.wireSessionSyncTransportRefs(ss, cc, syncTransport, syncPeerAddr, syncLocal1)

			d.startFabricGRPCListeners(commsCtx, syncIP, syncLocal1, func() string {
				device := d.transportVRFBinding(true, selectedSyncIface)
				d.noteClusterTransportBinding(commsGen, device)
				return device
			})

			// Wire sync stats into cluster manager for CLI display.
			d.cluster.SetSyncStats(ss)

			d.wireSessionSyncConfigCallbacks(ss)
			d.wireGreTxSeqSyncCallbacks(ss)

			d.wireSessionSyncPeerCallbacks(ss)

			d.wireSessionSyncFailoverCallbacks(ss)

			d.wireClusterPeerFailoverHooks(ss)

			d.wireClusterFenceCallbacks(commsCtx, ss)

			// (SetVRFDevice runs per attempt below because kernel membership
			// may converge while the constructor is retrying.)

			wiredStream := d.wireUserspaceEventStreamForSync(commsCtx)

			// Retry sync start: the VRF device and address binding may not
			// be ready during daemon startup (networkd race).
			started := false
			for i := 0; i < sessionSyncStartAttempts; i++ {
				// #82: wire the runtime and the ownership predicates BEFORE
				// Start opens the listeners and dialers, not after it returns.
				//
				// Start spawns the accept/connect goroutines, and the first
				// connection they establish runs the authoritative cold-prime
				// bulk inside handleNewConnection. Wiring afterwards left a
				// window in which that bulk ran against a nil session store:
				// BulkSync returns "session store not ready" before it writes a
				// byte, so no disconnect follows and — before the sweep
				// re-drive added alongside this — nothing re-drove the owed
				// prime for the life of that connection. It also made
				// SetRuntime an unsynchronized write to fields the goroutines
				// Start had already spawned were reading. Assigning before the
				// goroutines exist gives the writes a happens-before edge and
				// removes the race outright.
				//
				// ONE snapshot of the published dataplane per iteration feeds
				// both this wiring and the post-Start sweep launch, so a
				// setDataplane(nil) landing mid-retry cannot be seen as non-nil
				// by one site and nil by the other (#2114 / #6743 rule).
				rt := d.dataplane()
				if rt != nil {
					ss.SetRuntime(rt)
					// #9915 F-044: seed guard sizing from backend capacity at
					// construction (helper provisioned, else kernel addressed-max;
					// the fallback tick refreshes the helper value as status arrives).
					if capacity, ok := genGuardCapacityForRuntime(rt); ok {
						ss.SetGenGuardSessionCap(capacity)
					}
					ss.IsPrimaryFn = func() bool {
						return d.cluster != nil && d.cluster.IsLocalPrimary(0)
					}
					ss.IsPrimaryForRGFn = func(rgID int) bool {
						return d.cluster != nil && d.cluster.IsLocalPrimary(rgID)
					}
					ss.RGMastershipSnapshotFn = func(rgID int) (bool, uint64) {
						if d.cluster == nil {
							return false, 0
						}
						return d.cluster.LocalMastershipSnapshot(rgID)
					}
					ss.WithRGMastershipSnapshotFn = func(snapshot map[int]uint64, apply func() error) (bool, error) {
						if d.cluster == nil {
							return false, nil
						}
						return d.cluster.WithLocalMastershipSnapshot(snapshot, apply)
					}
					ss.RGIneligibleForBulkOwnershipFn = func(rgID int) bool {
						return d.cluster != nil && d.cluster.IsRGIneligibleForBulkOwnership(rgID)
					}
					// #7762: the peer boot epoch reaches the connection
					// classifier through this callback, NOT through
					// clusterRuntime. clusterRuntime is the dataplane-backend
					// surface (Sessions()/Telemetry(), implemented by the eBPF
					// Manager and the userspace adapter); the epoch is cluster
					// state on d.cluster, which no dataplane backend can see.
					// Wiring it here — beside the two siblings above, over the
					// object that actually holds it — keeps that boundary
					// intact. Nil-safe like they are: an unwired daemon leaves
					// the classifier on its pre-#7762 behaviour rather than
					// reading a fabricated zero.
					ss.PeerBootEpochFn = func() (uint64, bool) {
						if d.cluster == nil {
							return 0, false
						}
						return d.cluster.PeerBootEpoch()
					}
					// #9818: the sender's own ordered daemon boot epoch
					// accompanies its boot id on every installed sync
					// connection, so a peer can retain a new process's
					// pre-evidence fabric during later retirement.
					ss.LocalBootEpochFn = func() uint64 {
						if d.cluster == nil {
							return 0
						}
						return d.cluster.LocalBootEpoch()
					}
					ss.LocalProcessTokenFn = func() uint64 {
						if d.cluster == nil {
							return 0
						}
						return d.cluster.LocalProcessToken()
					}
				}
				syncVRFDevice := d.transportVRFBinding(true, selectedSyncIface)
				d.noteClusterTransportBinding(commsGen, syncVRFDevice)
				ss.SetVRFDevice(syncVRFDevice)
				if err := ss.Start(commsCtx); err != nil {
					if i < 5 {
						slog.Info("cluster: sync bind not ready, retrying",
							"err", err, "attempt", i+1)
					} else {
						slog.Warn("failed to start session sync, retrying",
							"err", err, "attempt", i+1)
					}
					select {
					case <-commsCtx.Done():
						return
					case <-time.After(sessionSyncStartRetryDelay):
					}
					continue
				}
				started = true
				slog.Info("cluster session sync started",
					"local", syncLocal, "peer", syncPeer, "vrf", syncVRFDevice)

				// Start the sweep and the event-stream drain now that the
				// listeners are up. The runtime itself was wired above, before
				// Start (#82). All of it must happen here (not in Run) because
				// the session-sync object `ss` is created asynchronously in
				// this goroutine. The published dataplane is a
				// dataplane.RuntimeDataPlane; both the legacy *Manager and the
				// userspace LegacyDataPlaneAdapter implement
				// Sessions()/Telemetry() so they satisfy the cluster package's
				// narrow clusterRuntime contract directly (#1518).
				if rt != nil {
					ss.StartSyncSweep(commsCtx)
					if wiredStream != nil {
						go d.eventStreamFallbackLoop(commsCtx, wiredStream)
					} else {
						go d.runUserspaceEventStream(commsCtx)
					}
				}

				break
			}

			if !started {
				// No retry owner remains after bounded exhaustion. Withdraw the
				// published object and stop any partial resources from failed
				// Start attempts before the auxiliary loops continue.
				d.retireUnstartedSessionSync(commsGen, ss)
			}

			d.startClusterSyncAuxLoops(commsCtx, cc)
			go d.runGreTxSeqSyncLoop(commsCtx)
			go d.runGreTxSeqApplyLoop(commsCtx)

			// Initialize per-fabric refresh channels for event-driven
			// updates (#124). Each fabric owns its own channel so a
			// single netlink-triggered refresh wakes both the fab0 and
			// fab1 loops rather than only whichever won a shared-channel
			// receive (#4038). #4958: build them locally, hand each loop its
			// OWN channel by value, and publish the slot fields only if this
			// epoch is still current — so a superseded constructor neither
			// replaces a newer epoch's channels nor lets its loops receive on
			// a stale field. The loops read the value they were launched with,
			// never the published slot channel, so the sender-side field swap
			// on restart cannot race them.
			fabRefreshChans := [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}
			if !d.publishFabricRefreshChansIfCurrent(commsGen, fabRefreshChans) {
				return
			}

			d.startFabricForwardingLoops(commsCtx, commsGen, cc, fabRefreshChans)
		}()
	}
}

// currentRedundancyGroups returns the redundancy-groups from the CURRENT
// active configuration (d.store.ActiveConfig()) rather than a snapshot
// captured earlier. #3917: long-lived HA goroutines wired in
// startClusterComms (peer-fence handling, watchdog heartbeat) must read
// live config at every event/tick. startClusterComms is only restarted on a
// transport-field change (clusterTransportKey), so a redundancy-group added
// by a day-2 commit never reaches a closure that captured the startup `cfg`.
// Returns nil when there is no store, no compiled config, or the config is
// not in cluster mode — every caller must tolerate an empty slice.
func (d *Daemon) currentRedundancyGroups() []*config.RedundancyGroup {
	if d.store == nil {
		return nil
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	return cfg.Chassis.Cluster.RedundancyGroups
}

// fenceAllRedundancyGroups disables rg_active for every redundancy-group in
// the CURRENT active config. It is the peer-fence handler: when a fence
// message arrives the local node attempts to suppress forwarding for every
// group, reducing dual-active forwarding risk at that instant; it does not
// demote the peer or release VIPs. #3917: reading the live config here (via
// currentRedundancyGroups) ensures day-2 RGs are fenced too. Safe when the
// dataplane is nil (config-only mode) or the config has no cluster/RGs.
//
// #7147: it now REPORTS what it achieved so a sequenced fence can be
// acknowledged truthfully. The counts are what the peer's confirmed-fence gate
// consults, so "fenced" means every RG in this node's live config was actually
// driven to rg_active=false — not merely that the fence message arrived.
func (d *Daemon) fenceAllRedundancyGroups(ctx context.Context) cluster.FenceResult {
	// Guard the published dataplane: the daemon can run in config-only mode
	// (no published dataplane)
	// when the runtime dataplane factory rejects the configured backend —
	// for example, a stale "system dataplane-type dpdk" config triggers
	// dataplane.ErrDPDKBackendRetired and daemon_run.go falls back to no
	// dataplane. Without this guard a peer fence would panic on a nil pointer
	// dereference. The same applies to any future Start() failure that
	// leaves the dataplane unpublished.
	rt := d.dataplane()
	if rt == nil {
		slog.Warn("cluster: fence received but dataplane is nil; skipping RG deactivation",
			"mode", "config-only",
			"action", "skip_rg_deactivation",
			"remediation", "set system dataplane-type userspace and restart xpfd",
		)
		// #7147: DataplaneAvailable stays false, which the peer reads as
		// FenceAckUnavailable. Reporting a vacuous "0 of 0 fenced, OK" here
		// would tell the surviving node this peer is safely dark when in fact
		// nothing was even attempted.
		return cluster.FenceResult{}
	}
	rgs := d.currentRedundancyGroups()
	res := cluster.FenceResult{RGsTotal: len(rgs), DataplaneAvailable: true}
	slog.Warn("cluster: fence: disabling all RGs", "rg_count", len(rgs))
	for _, rg := range rgs {
		if err := rt.HA().SetRGActive(ctx, rg.ID, false); err != nil {
			slog.Warn("cluster: fence: failed to disable rg_active",
				"rg", rg.ID, "err", err)
		} else {
			// #7147: counted only on a CLEAN write. A failed SetRGActive may
			// have partially landed, and the honest reading of "not known to
			// have converged" is that this RG is not confirmed fenced — the
			// same posture the InvalidateApplied call below takes.
			res.RGsFenced++
		}
		// #6530: this write bypasses the RG state machine's transition
		// path, so without re-arming, reconcileRGState's desired-vs-applied
		// retry sees desired == applied and never re-drives the apply — a
		// fenced-then-recovered primary would stay dark forever. Re-arm
		// AFTER the write (success or failure: a failed write may still have
		// partially landed, so "not known to have converged" is the only
		// honest reading) so the next reconcile pass restores forwarding
		// once the cluster state says this node owns the RG again.
		d.getOrCreateRGState(rg.ID).InvalidateApplied()
	}
	return res
}

// runForCurrentClusterCommsEpoch serializes effects that may install or
// replace heartbeat state with comms teardown and successor creation.
func (d *Daemon) runForCurrentClusterCommsEpoch(ctx context.Context, generation uint64, effect func()) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d.clusterCommsLifecycleMu.Lock()
	defer d.clusterCommsLifecycleMu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	d.clusterCommsMu.Lock()
	current := d.clusterCommsGen == generation && d.clusterCommsCtx == ctx
	d.clusterCommsMu.Unlock()
	if !current {
		return false
	}
	effect()
	return true
}

// startHeartbeatForCommsEpoch installs the heartbeat only while its owning
// epoch remains current under the lifecycle claim.
func (d *Daemon) startHeartbeatForCommsEpoch(ctx context.Context, generation uint64, localIP, peerAddr, vrfDevice, controlIface string) error {
	var startErr error
	if !d.runForCurrentClusterCommsEpoch(ctx, generation, func() {
		startErr = d.cluster.StartHeartbeat(localIP, peerAddr, vrfDevice, controlIface)
	}) {
		return cluster.ErrHeartbeatStartSuperseded
	}
	return startErr
}

func (d *Daemon) restartHeartbeatAfterRebindForEpoch(ctx context.Context, generation uint64) error {
	if d.cluster == nil {
		return nil
	}
	var restartErr error
	d.runForCurrentClusterCommsEpoch(ctx, generation, func() {
		restartErr = restartHeartbeatAfterRebind(d.cluster)
	})
	return restartErr
}

func (d *Daemon) restartHeartbeatAfterRebindForCurrentCommsEpoch() error {
	d.clusterCommsMu.Lock()
	ctx, generation := d.clusterCommsCtx, d.clusterCommsGen
	d.clusterCommsMu.Unlock()
	return d.restartHeartbeatAfterRebindForEpoch(ctx, generation)
}

func (d *Daemon) applyCommittedHeartbeatTimingForCurrentCommsEpoch() {
	if d.cluster == nil {
		return
	}
	d.clusterCommsMu.Lock()
	ctx, generation := d.clusterCommsCtx, d.clusterCommsGen
	d.clusterCommsMu.Unlock()
	d.runForCurrentClusterCommsEpoch(ctx, generation, func() {
		d.cluster.ApplyCommittedHeartbeatTiming()
	})
}

// startHeartbeatWithRetryForEpoch resolves the control-link local address and
// VRF device on every attempt, then starts the cluster heartbeat. Both the
// address and management-VRF membership may become ready during the startup
// retry window. Production runs it in its own goroutine, owned by the comms
// sub-context.
//
// It exits immediately when ctx is cancelled (#4033): stopClusterComms cancels
// the comms context before installing new comms, so without this the old retry
// goroutine would survive teardown and keep looping — up to 30 * 2s = 60s —
// and could call StartHeartbeat AFTER stopClusterComms, installing a heartbeat
// into a torn-down comms lifecycle and racing the replacement goroutine. Every
// iteration (and every retry sleep) observes ctx so a comms restart leaves
// exactly one retry goroutine and one heartbeat.
//
// A resolved attempt in a current, nonzero comms generation records an off-key
// VRF binding as sticky for the epoch; a later on-key retry cannot restore
// sockets already opened with another device. Superseded epochs cannot update
// the active transport key.
func (d *Daemon) startHeartbeatWithRetryForEpoch(ctx context.Context, controlIface, peerAddr string, commsGen uint64) {
	for i := 0; i < 30; i++ {
		if ctx.Err() != nil {
			slog.Info("cluster: heartbeat start aborted, comms context cancelled")
			return
		}
		var activeCfg *config.Config
		if d.store != nil {
			activeCfg = d.store.ActiveConfig()
		}
		localIP := resolveClusterInterfaceAddr(activeCfg, controlIface, peerAddr, "")
		if localIP == "" {
			if i == 0 {
				slog.Info("cluster: control interface has no usable address yet, waiting",
					"interface", controlIface)
			}
			if !sleepCtx(ctx, 2*time.Second) {
				return
			}
			continue
		}
		vrfDevice := d.resolveClusterVRFDevice(controlIface)
		d.noteClusterTransportBinding(commsGen, vrfDevice)
		if err := d.startHeartbeatForCommsEpoch(ctx, commsGen, localIP, peerAddr, vrfDevice, controlIface); err != nil {
			// #7257: a start the teardown superseded is terminal, not a bind
			// failure. Retrying would race the same teardown again and, on
			// success, resurrect the heartbeat stopClusterComms exists to
			// remove. The ctx.Err() check at the top of the next iteration
			// would catch it too — stopClusterComms cancels before it calls
			// StopHeartbeat — but returning on the verdict we were actually
			// given beats relying on a second signal to arrive in time.
			if errors.Is(err, cluster.ErrHeartbeatStartSuperseded) {
				slog.Info("cluster: heartbeat start superseded by comms teardown, not retrying")
				return
			}
			if i < 5 {
				slog.Info("cluster: heartbeat bind not ready, retrying",
					"err", err, "attempt", i+1)
			} else {
				slog.Warn("failed to start cluster heartbeat, retrying",
					"err", err, "attempt", i+1)
			}
			if !sleepCtx(ctx, 2*time.Second) {
				return
			}
			continue
		}
		return
	}
	slog.Error("cluster heartbeat failed after retries")
}

// sleepCtx blocks for d or until ctx is cancelled, whichever comes first. It
// returns true if the full duration elapsed and false if ctx was cancelled —
// a false result tells a retry loop to stop rather than continue.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// stopClusterComms tears down heartbeat and session sync so they can be
// restarted with new transport settings (#87). Cancels the comms sub-context
// (which stops retry loops, fabric peer refresh, IPsec SA sync, sync sweep)
// and explicitly stops heartbeat + session sync listeners/connections.
//
// The teardown advances the generation under clusterCommsMu and detaches the
// epoch's join groups. The epoch's constructor and populate-loop Adds are
// performed under that same lock, so Wait can only join work registered to
// the captured epoch; a concurrent beginClusterCommsEpoch installs an entirely
// separate group. Wait runs outside the lock because both constructors and
// populate loops may need it to finish publishing or updating fabric state.
func (d *Daemon) stopClusterComms() {
	d.stopClusterCommsWithFinalizer(nil)
}

// stopClusterCommsWithFinalizer joins the detached epoch and, if it still
// owns teardown under clusterCommsLifecycleMu, runs finalize before a successor
// can create an epoch or publish fabric state.
func (d *Daemon) stopClusterCommsWithFinalizer(finalize func()) bool {
	d.clusterCommsStopMu.Lock()
	defer d.clusterCommsStopMu.Unlock()

	d.clusterCommsMu.Lock()
	d.clusterCommsGen++
	stopGen := d.clusterCommsGen
	cancel := d.clusterCommsCancel
	d.clusterCommsCancel = nil
	d.clusterCommsCtx = nil
	epoch := d.clusterCommsEpoch
	stoppingSession := d.sessionSync
	d.clusterCommsEpoch = nil
	d.clusterCommsMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if epoch != nil {
		epoch.constructorWG.Wait()
		epoch.fabricPopulateWG.Wait()
	}

	// Serialize shared teardown effects with successor epoch creation and
	// heartbeat restarts from apply. Do not hold clusterCommsMu while resetting
	// subsystem loops: their ensure paths take their own loop mutex before
	// reading comms state.
	d.clusterCommsLifecycleMu.Lock()
	// Re-capture the session with the generation check. Teardown below owns
	// only this pointer and stops if either identity or generation changes.
	d.clusterCommsMu.Lock()
	current := d.clusterCommsGen == stopGen && d.sessionSync == stoppingSession
	ss := d.sessionSync
	d.clusterCommsMu.Unlock()
	if !current {
		d.retirePredecessorSessionSync(stoppingSession)
		d.clusterCommsLifecycleMu.Unlock()
		return false
	}

	stopStillCurrent := func() bool {
		d.clusterCommsMu.Lock()
		current := d.clusterCommsGen == stopGen && d.sessionSync == ss
		d.clusterCommsMu.Unlock()
		return current
	}
	if !stopStillCurrent() {
		d.retirePredecessorSessionSync(stoppingSession)
		d.clusterCommsLifecycleMu.Unlock()
		return false
	}
	d.resetDHCPLeaseSyncLoop()
	if !stopStillCurrent() {
		d.retirePredecessorSessionSync(stoppingSession)
		d.clusterCommsLifecycleMu.Unlock()
		return false
	}
	d.resetIPsecSASyncLoop()
	if !stopStillCurrent() {
		d.retirePredecessorSessionSync(stoppingSession)
		d.clusterCommsLifecycleMu.Unlock()
		return false
	}
	if d.cluster != nil {
		d.cluster.StopHeartbeat()
	}

	d.clusterCommsMu.Lock()
	if d.clusterCommsGen != stopGen || d.sessionSync != ss {
		d.clusterCommsMu.Unlock()
		d.retirePredecessorSessionSync(stoppingSession)
		d.clusterCommsLifecycleMu.Unlock()
		return false
	}
	d.setSessionSyncLocked(nil)
	for slot := range d.fabricSlots {
		d.fabricSlots[slot].refreshCh = nil
	}
	// The captured epoch's populate loops are joined above. Checking the
	// generation under this lock makes the clear the final slot-state write
	// only when no successor epoch has replaced it.
	d.clearFabricSlots()
	d.cleanupGreTxSeqState()
	// #7072: activeClusterTransport is DELIBERATELY NOT cleared here, and the
	// issue that asked for it is refuted by measurement rather than argument.
	//
	// Its premise was that the stale value is unreachable because the only
	// stopClusterComms call site is step 20's, which starts comms again on the
	// next line. There is a SECOND site: bootstrap.go's rollback teardown stops
	// comms and RETURNS. That path is real, and on it this field is the only
	// memory of which transport comms were using.
	//
	// Measured on the bootstrap-rollback shape — stop, then a corrected commit
	// carrying a DIFFERENT transport key — by driving the real applyTailReconciles
	// with a counting startClusterCommsFn:
	//
	//     field retained (today):  restarts=1  -> comms recover
	//     field cleared:           restarts=0  -> comms stay down
	//
	// Step 20's guard is `active != zero && newTransport != active`. Clearing
	// makes the FIRST conjunct false, so it fails in both directions, and the only
	// other production startClusterComms call site is daemon_run.go's boot path —
	// so the node would hold a valid cluster config with no heartbeat, no session
	// sync and no fabric refresh until the process restarts.
	//
	// The field therefore carries TWO meanings, and the name only says one:
	// "which transport the running comms use", and "comms have run at least once,
	// so step 20 may act". The second is load-bearing in the other direction too —
	// the boot applyConfig runs BEFORE daemon_run.go:405's startClusterComms, so
	// `active != zero` is what keeps step 20 out of the boot window that line is
	// deliberately positioned after. Read it as LAST PUBLISHED transport, not as
	// "comms are up"; `sessionSync == nil` is what says comms are down.
	//
	// Bound by TestBootstrapRollbackThenCorrectedCommitRecovers_7072 (this is the
	// cell a clear fails) and TestStepTwentyIgnoresANeverStartedNode_7072.
	d.clusterCommsMu.Unlock()

	// #17056: stop the session before unpublishing its callback binding. The
	// listener's handlers read that binding, so it must not be mutated while
	// an accepted connection can still use it.
	if ss != nil {
		d.stopSyncReadyTimer()
		ss.Stop()
		d.noteSessionSyncRetired()
	}
	if d.cluster != nil && ss != nil {
		d.cluster.ClearPeerSyncSourceIfCurrent(ss)
	}
	if finalize != nil {
		// #19067: this stop cleared d.sessionSync above, so "no successor
		// published since" means the generation is unchanged AND the session
		// slot is still EMPTY. Comparing with the captured ss was false for
		// every running epoch (ss != nil), so the finalizer never ran and
		// step 20 (reconcileClusterTransportBinding) never restarted comms on
		// a fabric-less cluster after a transport change.
		//
		// Under the current locking this guard is invariantly TRUE when
		// reached. This stop holds clusterCommsLifecycleMu from its re-capture
		// through here, and beginClusterCommsEpoch (the only other generation
		// writer) takes that lock. Only publishSessionSyncIfCurrent, which is
		// gen-gated, stores a non-nil session. The guard is defense in depth
		// should that serialization ever break; TestStopWindowSerializesSuccessor19067
		// pins the serialization itself.
		d.clusterCommsMu.Lock()
		stillCurrent := d.clusterCommsGen == stopGen && d.sessionSync == nil
		d.clusterCommsMu.Unlock()
		if !stillCurrent {
			d.clusterCommsLifecycleMu.Unlock()
			return false
		}
		finalize()
	}
	d.clusterCommsLifecycleMu.Unlock()
	return true
}

// noteSessionSyncRetired records the peer as disconnected when the published
// SessionSync is retired (#18521, review at 5af11e4593). The instance's own
// OnPeerDisconnected may arrive late — queued behind its own slow connect — and
// is dropped once a successor is published (peerCallbackSuperseded), and
// onSessionSyncPeerDisconnected is the only writer of syncPeerConnected=false.
// Recording it here, at the moment the instance stops being the daemon's sync
// object, means a successor always starts from "disconnected" whatever the
// old instance's callbacks do, and re-derives the state from its own. Runs
// with nothing published, so the disconnect bookkeeping sees no instance (as
// the old callback would have during a teardown).
func (d *Daemon) noteSessionSyncRetired() {
	if d.syncPeerConnected.Load() {
		d.onSessionSyncPeerDisconnected()
	}
}

// retirePredecessorSessionSync detaches and stops a captured session without
// disturbing a successor. It closes the listener before removing the Manager
// callback binding, then uses compare-and-clear so a successor's source
// survives if it was already published.
func (d *Daemon) retirePredecessorSessionSync(ss *cluster.SessionSync) {
	if ss == nil {
		return
	}
	d.clusterCommsMu.Lock()
	removed := d.sessionSync == ss
	if removed {
		d.setSessionSyncLocked(nil)
	}
	d.clusterCommsMu.Unlock()
	if removed {
		d.stopSyncReadyTimer()
	}
	ss.Stop()
	if removed {
		d.noteSessionSyncRetired()
	}
	if d.cluster != nil {
		d.cluster.ClearPeerSyncSourceIfCurrent(ss)
	}
}

// clusterTransportKey extracts the cluster endpoints and kernel-evidenced VRF
// binding that determine heartbeat and session sync sockets. Used to detect
// config and kernel-membership changes that require restarting cluster comms:
// step 20 compares the WHOLE struct, so every field here participates.
//
// The `log` tag is the key suffix step 20 uses when it reports that decision.
// It exists so transportChangeLogArgs can derive the line from the struct
// rather than from a hand-maintained argument list that has to be remembered
// separately (#7073).
type clusterTransportKey struct {
	ControlInterface   string `log:"control"`
	PeerAddress        string `log:"peer"`
	FabricInterface    string `log:"fabric"`
	FabricPeerAddress  string `log:"fabric_peer"`
	Fabric1Interface   string `log:"fabric1"`
	Fabric1PeerAddress string `log:"fabric1_peer"`
	VRFDevice          string `log:"vrf"`
	// BindingChanged remains true for this epoch once a retry resolves a
	// different device than VRFDevice; only a new epoch may clear it.
	BindingChanged bool `log:"binding_changed"`
	// Fab1Debt records that this epoch exhausted its fab1 address poll
	// and came up single-fabric (#15687, narrowed by #16842). Unlike
	// BindingChanged it does NOT by itself force a comms restart: the
	// working single-fabric epoch is torn down only once fab1 actually
	// resolves (see fab1UpgradeReady). Only a new epoch may clear it.
	Fab1Debt bool `log:"fab1_debt"`
}

// transportChangeLogArgs builds the key/value pairs for step 20's
// "cluster: transport config changed, restarting comms" line: one old_/new_
// pair per clusterTransportKey field, in declaration order.
//
// Derived from the struct by reflection rather than written out by hand,
// because the two had already drifted: the comparison that decides the restart
// used every field while the line that reported it printed only four, so a
// commit changing only fab1 correctly restarted comms and then logged four
// identical old/new pairs — a line asserting a change and showing none, which
// reads as a spurious restart (#7073). Deriving it makes that drift
// unrepresentable: a field added to the struct joins the comparison and the
// line together.
//
// A field with no `log` tag still gets logged, under its Go name; the tag is
// for a readable key, not for inclusion. Omission is not a reachable state.
// Reflection is affordable here — this runs only on a commit that actually
// changed the transport, never per packet or per session.
func transportChangeLogArgs(active, next clusterTransportKey) []any {
	rt := reflect.TypeOf(clusterTransportKey{})
	av := reflect.ValueOf(active)
	nv := reflect.ValueOf(next)
	args := make([]any, 0, 4*rt.NumField())
	for i := range rt.NumField() {
		name := rt.Field(i).Tag.Get("log")
		if name == "" {
			name = rt.Field(i).Name
		}
		// Pass typed values through to the structured logger; the key can
		// include bool and future non-string fields. Keeping this generic
		// makes comparison and reporting stay aligned as fields are added.
		args = append(args,
			"old_"+name, av.Field(i).Interface(),
			"new_"+name, nv.Field(i).Interface())
	}
	return args
}

func clusterTransportFromConfig(cfg *config.Config) clusterTransportKey {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return clusterTransportKey{}
	}
	cc := cfg.Chassis.Cluster
	return clusterTransportKey{
		ControlInterface:   cc.ControlInterface,
		PeerAddress:        cc.PeerAddress,
		FabricInterface:    cc.FabricInterface,
		FabricPeerAddress:  cc.FabricPeerAddress,
		Fabric1Interface:   cc.Fabric1Interface,
		Fabric1PeerAddress: cc.Fabric1PeerAddress,
	}
}

// clusterTransportForConfig computes the configured transport endpoints and
// the current VRF device from the same primary-interface set used by
// session-sync, fabric gRPC and peer dials. Each comms epoch publishes this
// device as its start-time snapshot; an off-key socket bind marks that epoch
// sticky-changed so a later apply or reassert replaces all sockets together.
func (d *Daemon) clusterTransportForConfig(cfg *config.Config) clusterTransportKey {
	key := clusterTransportFromConfig(cfg)
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return key
	}
	key.VRFDevice = d.resolveClusterSyncVRFDevice(cfg.Chassis.Cluster)
	return key
}

// setActiveTransportIfCurrent publishes the transport key of the comms epoch
// that startClusterComms is bringing up, and activeTransport reads it back —
// both under clusterCommsMu (#6290).
//
// The lock is required, not decorative. The field is written by
// startClusterComms, which runs on the boot path (daemon_run.go) holding
// NEITHER applySem NOR this mutex, and read by applyTailReconciles step 20,
// which runs under applySem. A semaphore only excludes participants that take
// it, so applySem orders the readers against each other and not against the
// boot writer.
//
// The boot ordering does not close the gap either. The boot applyConfig
// (daemon_run_bringup.go) starts the DHCP clients via reconcileDHCPClients
// (daemon_apply_routing.go) with onDHCPAddressChange already wired
// (daemon_run_bringup.go), and that callback re-enters applyConfig — hence
// step 20 — on its own goroutine. Those goroutines are created BEFORE the boot
// startClusterComms write, so goroutine creation orders them the wrong way and
// establishes no happens-before from the write to their reads. A lease
// arriving in that window is an unsynchronized concurrent read/write of a
// six-string struct: a real Go data race, not a theoretical one. The same
// hazard on mgmtVRFInterfaces (#5113, see daemon.go) has the mirror shape —
// written under applySem, read by the same callback without it — and was fixed
// the same way.
//
// activeTransport also returns ONE snapshot, so step 20's comparison and every
// old_* pair it logs all describe a single epoch rather than up to six separate
// reads that a concurrent restart could interleave. Deliberately not a count:
// the previous wording said "eight fields", which was wrong when written (four
// of step 20's eight pairs came from the locally-computed newTransport, not
// from the snapshot) and would have gone wrong again when #7073 added the two
// fab1 pairs. The invariant is "every old_* pair", which does not rot (#7070).
//
// setActiveTransportIfCurrent is epoch-gated rather than a bare locked store,
// mirroring publishSessionSyncIfCurrent. The same window that makes the race
// reachable also admits two concurrent startClusterComms calls (the boot one
// and a DHCP-callback-driven restart from step 20). Both would bump the epoch
// and both would publish; with an ungated store the LOSER of that ordering can
// land last, leaving the transport key describing a superseded epoch while
// clusterCommsGen names the live one. Step 20 would then compare the next
// commit against the wrong baseline and either skip a needed comms restart or
// perform a spurious one. Gating on gen makes a superseded publish drop
// instead, exactly as the #4958 fields do.
func (d *Daemon) setActiveTransportIfCurrent(gen uint64, k clusterTransportKey) bool {
	d.clusterCommsMu.Lock()
	defer d.clusterCommsMu.Unlock()
	if gen != d.clusterCommsGen {
		slog.Debug("cluster: dropping stale transport publish (comms epoch superseded)",
			"publish_gen", gen, "current_gen", d.clusterCommsGen)
		return false
	}
	d.activeClusterTransport = k
	// Heartbeat starts only when both control-link fields are configured.
	// In the accepted fabric epoch there is no heartbeat to report peer loss;
	// clear prior heartbeat-derived liveness here, before address resolution
	// can take the degraded early-return path. Do this inside the generation
	// fence so a superseded fabric epoch cannot clear the live epoch's state.
	if d.cluster != nil && (k.ControlInterface == "" || k.PeerAddress == "") {
		d.cluster.ClearPeerHeartbeatLiveness()
	}
	return true
}

// noteClusterTransportBinding makes an off-key bind attempt sticky for its
// comms epoch. A successful bind on a later retry cannot restore sockets that
// already bound with the other device, so only a new epoch may clear the flag.
func (d *Daemon) noteClusterTransportBinding(gen uint64, device string) {
	if gen == 0 {
		return
	}
	active := d.activeTransport()
	if active.VRFDevice == device {
		return
	}
	active.BindingChanged = true
	d.setActiveTransportIfCurrent(gen, active)
}

func (d *Daemon) activeTransport() clusterTransportKey {
	d.clusterCommsMu.Lock()
	defer d.clusterCommsMu.Unlock()
	return d.activeClusterTransport
}

// activeTreeForNodeLocal returns this node's active config tree for the #7441
// node-local preservation hook, or nil when nothing is committed yet.
//
// A nil store, or a node that has never committed, yields nil — and
// preserveNodeLocalChassis treats nil as "no local value to defend", which is
// correct: a node with no committed config has no posture, and the leaf is
// inert until it does.
func (d *Daemon) activeTreeForNodeLocal() *config.ConfigTree {
	if d.store == nil {
		return nil
	}
	return d.store.ActiveTree()
}
