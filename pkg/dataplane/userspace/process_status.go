package userspace

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
)

type deferredPolicySnapshotIdentity struct {
	DefaultPolicy          string
	Zones                  []ZoneSnapshot
	AddressBooks           []AddressBookSnapshot
	Policies               []PolicyRuleSnapshot
	PolicyRematchExtensive bool
	PolicyRenameAncestry   []PolicyRenameAncestry
	PolicySessionRebinds   []PolicySessionRebind
}

func policySnapshotIdentity(snap *ConfigSnapshot) ([32]byte, bool) {
	if snap == nil {
		return [32]byte{}, false
	}
	if snap.policySnapshotIdentityValid {
		return snap.policySnapshotIdentity, true
	}
	return refreshPolicySnapshotIdentity(snap)
}

func refreshPolicySnapshotIdentity(snap *ConfigSnapshot) ([32]byte, bool) {
	if snap == nil {
		return [32]byte{}, false
	}
	data, err := json.Marshal(deferredPolicySnapshotIdentity{
		DefaultPolicy:          snap.DefaultPolicy,
		Zones:                  snap.Zones,
		AddressBooks:           snap.AddressBooks,
		Policies:               snap.Policies,
		PolicyRematchExtensive: snap.PolicyRematchExtensive,
		PolicyRenameAncestry:   snap.PolicyRenameAncestry,
		PolicySessionRebinds:   snap.PolicySessionRebinds,
	})
	if err != nil {
		return [32]byte{}, false
	}
	snap.policySnapshotIdentity = sha256.Sum256(data)
	snap.policySnapshotIdentityValid = true
	return snap.policySnapshotIdentity, true
}

func invalidatePolicySnapshotIdentity(snap *ConfigSnapshot) {
	if snap != nil {
		snap.policySnapshotIdentityValid = false
	}
}

// syncSnapshotLocked converges m.lastSnapshot onto the running helper when
// m.publishedSnapshot lags behind (deferred XSK-startup publishes, retry debt,
// binding-plan restarts, or helper crash restarts). Caller holds m.mu.
func (m *Manager) syncSnapshotLocked() error {
	if m.proc == nil || m.proc.Process == nil || m.lastSnapshot == nil {
		return nil
	}
	// The successful publish below clears applySnapshotOutcomeUnknown. Keep
	// this episode bit before entering it so only retry-debt convergence
	// replays the HA tail; an ordinary deferred publish must keep its existing
	// ordering and consumers.
	retryDebtConvergence := m.snapshotRetryDebtLocked()

	if m.publishedSnapshot >= m.lastSnapshot.Generation {
		if m.publishedSnapshot != 0 && m.publishedSnapshot == m.lastSnapshot.Generation &&
			!m.applySnapshotOutcomeUnknown && m.partialOutcomeUnknown == 0 {
			m.notifyPolicySnapshotCommitterLocked(m.lastSnapshot.Generation)
		}
		m.runSteadyStateReplaysLocked()
		return nil
	}
	// #8597 K82: the catch-up below presupposes the helper is holding a snapshot
	// THIS Manager published. `m.generation` is per-incarnation and lives only
	// in memory (manager.go), so a generation number from a helper that
	// outlived a daemon restart is not comparable to this incarnation's at all:
	// a retained helper (process.go returns without restarting when the config
	// is equal and the ping succeeds) keeps reporting the OLD incarnation's
	// LastSnapshotGeneration, which is >= this Manager's first snapshot for any
	// prior value. The branch would then mark that first snapshot published AND
	// applied without ever sending it, and suppress the publish until the next
	// commit moved the generation past the stale one.
	//
	// `publishedSnapshot != 0` is the evidence the branch was always missing:
	// until this Manager has published something, no generation the helper
	// reports says anything about what it holds. A fresh Manager therefore
	// falls through to the publish path below, which is what the fresh-Manager
	// path in manager_compile.go already does unconditionally.
	// #9520: a generation proves nothing about content while an earlier apply's
	// outcome is unknown, so the catch-up stands down and the publish below runs.
	// #9684: nor while a partial update's outcome is.
	if m.publishedSnapshot != 0 && m.lastStatus.LastSnapshotGeneration >= m.lastSnapshot.Generation &&
		!m.applySnapshotOutcomeUnknown && m.partialOutcomeUnknown == 0 {
		// #1197 v7 (Codex code-review v6): status-loop catch-up
		// path. Helper has the snapshot; mirror the FULL
		// successful-apply_snapshot bookkeeping, otherwise
		// downstream paths see stale publishedPlanKey /
		// lastSnapshotHash and may force unnecessary refreshes
		// or break the same-plan-during-XSK-startup exception.
		hash, hashOK := snapshotContentHash(m.lastSnapshot)
		m.publishedSnapshot = m.lastSnapshot.Generation
		m.publishXSKLivenessProvenLocked()
		m.pendingFullSnapshotMetadata = false
		m.publishedPlanKey = snapshotBindingPlanKey(m.lastSnapshot)
		// #2079: the helper already reports this generation as applied
		// (status.LastSnapshotGeneration >= m.lastSnapshot.Generation
		// gated this branch), so it IS the applied snapshot.
		m.commitPolicySchedulerActiveStateFromSnapshotLocked(m.lastSnapshot)
		m.markAppliedSnapshotLocked()
		// #15937 round-4: the helper provably holds the retained build —
		// the stamp follows its reported policy count even when the
		// original Compile returned a tail error or lost its response.
		m.reconcileExpectedPolicyCountFromStatusLocked()
		m.commitHostDivergenceIfCurrentLocked(m.lastSnapshot)
		if hashOK {
			m.lastSnapshotHash = hash
		}
		m.rebuildNeighborIndex()
		m.rebuildMonitoredIfindexes()
		m.replayPendingForwardingGroupsLocked()
		return nil
	}
	// Keep the retained authority detached until the publish is acknowledged.
	retained := *m.lastSnapshot
	if m.lastGeoIP != nil {
		retained.GeoIP = m.lastGeoIP
	}
	if !m.pendingFullSnapshotMetadata {
		stripSingleUseCommitMetadata(&retained)
	}
	// Publish the initial snapshot immediately so the helper can plan its
	// bindings. After that, defer newer snapshots until the first XSK
	// liveness outcome is known. HA startup can emit several snapshots in
	// quick succession as VIPs and routes converge; pushing every one of
	// them forces back-to-back full AF_XDP reconciles and self-collides.
	//
	// EXCEPTION: allow same-plan refreshes (FIB-only updates) through even
	// during XSK startup. These don't trigger XSK rebinding — they only
	// update routes and neighbors. Blocking them creates a deadlock: XSK
	// liveness needs RX traffic, but transit traffic needs FIB data that
	// hasn't been published yet.
	xskStartup := m.publishedSnapshot != 0 && !m.xskLivenessProven && !m.xskLivenessFailed
	// #9642: indebted publishes are exempt from the new-plan deferral. The
	// deferral avoids helper churn while HA startup converges, but retry debt
	// holds ctrl at 0 via the latch — and ctrl-0 blocks the RX progress
	// liveness needs — so deferring a changed-plan debt waits for liveness the
	// debt itself prevents. Non-debt publishes are unaffected (predicate false
	// ⇒ condition bit-identical).
	deferPlan := func(key string) bool {
		return xskStartup && !m.snapshotRetryDebtLocked() && (m.publishedPlanKey == "" || m.publishedPlanKey != key)
	}
	// #9684: deferred ticks gate on the retained rows first, which Compile
	// already revalidated. An admitted publish then samples once and re-gates
	// so its plan decision and send use the same interface rows.
	if deferPlan(snapshotBindingPlanKey(&retained)) {
		return nil
	}
	m.prepareSnapshotForApply(&retained)
	planKey := snapshotBindingPlanKey(&retained)
	if deferPlan(planKey) {
		return nil
	}
	// #9684: re-sample unresolved sections only after the plan gate admits this
	// publish. Fabric resampling keeps its plan half, and interface rows were
	// already detached and revalidated for the same-plan decision.
	resampled := m.resampleUnresolvedSectionsLocked(&retained)
	m.refreshCaptureAuthorityLocked(&retained)
	if xskStartup {
		slog.Info("userspace: publishing deferred same-plan snapshot during XSK startup",
			"generation", m.lastSnapshot.Generation,
			"fib_generation", m.lastSnapshot.FIBGeneration,
			"published", m.publishedSnapshot)
	}
	if m.publishedSnapshot != 0 && m.publishedPlanKey != "" && m.publishedPlanKey != planKey {
		slog.Info(
			"userspace: restarting helper for binding plan change",
			"generation", m.lastSnapshot.Generation,
			"fib_generation", m.lastSnapshot.FIBGeneration,
		)
		cfg := m.cfg
		m.stopForRestartLocked()
		bringup := m.ensureProcessLocked
		if m.restartBringupHook != nil {
			bringup = m.restartBringupHook
		}
		if err := bringup(cfg); err != nil {
			// #19267: do not ensureStatusLoopLocked with m.proc == nil (its
			// immediate exit never clears syncCancel and would wedge every
			// future ensure), but arm a bounded supervisor bring-up retry and
			// publish HA election debt immediately so the node neither sits
			// helper-down with no recovery owner nor holds HA weight 255 with
			// transit closed.
			m.armBringUpRetryLocked(err)
			slog.Warn("userspace: helper restart for binding plan change failed; no status-loop consumer until bring-up is retried",
				"retry_debt", m.snapshotRetryDebtLocked(),
				"retry_attempt", m.bringUpRetry.attempts,
				"next_retry", m.bringUpRetry.nextRetry,
				"err", err)
			return fmt.Errorf("restart userspace helper for binding plan change: %w", err)
		}
		// #9642: stopLocked tore the status loop down and the respawn does not
		// restart it — without this, a changed-plan debt never retries again
		// (respawn+failed republish) or never re-proves liveness (respawn+
		// success, ctrl pinned at 0). Idempotent.
		m.ensureStatusLoopLocked()
	}
	// #15937: re-mark a retained clear from its OWN provenance — it is a
	// full build (retained.fullBuild) carrying an empty policy set — in
	// BOTH landing states (round-4):
	//   - landed: status proves the cleared set is installed (count 0 at
	//     a generation >= retained); the retry is an idempotent
	//     landing-confirmation;
	//   - NOT landed: status still reports the old non-empty set (or an
	//     older generation); the retained snapshot IS the Compile's own
	//     clear attempt in retry debt, so re-authorizing ITS retry is
	//     restoring the original authorization, not minting a new one.
	// A retained snapshot WITHOUT full-build provenance (partial that
	// became retained another way) never re-marks here: provenance for
	// a genuinely new clear comes only from Manager.Compile, and
	// partial clones had both bits stripped at clone time.
	// #15955: one hash over the final publish snapshot drives the dedup
	// compare, the digest stamp, and the post-publish bookkeeping below
	// (the `hash`/`hashOK` locals this function already threads to its
	// tail). retained was prepared and resampled above and nothing after
	// this point mutates its hashed content before the send:
	// ensureRequiredSnapshotProtocolLocked and
	// disarmBeforeUnsupportedPublishLocked only read it. `preSendClear`
	// captures whether any clear marker (ClearPolicies, ClearZones,
	// ClearInterfaces) was in force before the send spends them, so the tail's
	// postPublishHash recomputes once over the spent struct when needed.
	// Merge cached dynamic EVPN/MPLS state into retained BEFORE cloning
	// publishSnap so both ContentDigest (#15955/#19810) and retained write-back
	// (*m.lastSnapshot = retained, #20165) carry live dynamic seeds.
	m.mergeCachedEVPNIntoSnapshotLocked(&retained)
	m.mergeCachedMPLSIntoSnapshotLocked(&retained)
	publishSnap := retained
	publishSnap.Neighbors = filterPublishableNeighbors(retained.Neighbors)
	if retained.fullBuild {
		// #19349: re-mark each authorized-clear marker ONLY when the
		// original Manager.Compile full build recorded build-origin
		// authorization (`clear*Authorized`) AND both the prepared copy
		// and retained full build still have zero rows. A transient
		// netlink vanish during prepareSnapshotForApply (which never sets
		// clearInterfacesAuthorized) can therefore never falsely mint
		// ClearInterfaces=true and bypass #16056.
		if retained.clearPoliciesAuthorized && len(retained.Policies) == 0 && len(m.lastSnapshot.Policies) == 0 {
			publishSnap.ClearPolicies = true
		}
		if retained.clearZonesAuthorized && len(retained.Zones) == 0 && len(m.lastSnapshot.Zones) == 0 {
			publishSnap.ClearZones = true
		}
		if retained.clearInterfacesAuthorized && len(retained.Interfaces) == 0 && len(m.lastSnapshot.Interfaces) == 0 {
			publishSnap.ClearInterfaces = true
		}
	}
	publishHash, publishHashOK := snapshotContentHash(&publishSnap)
	preSendClear := snapshotHasClearMarker(&publishSnap)
	// The re-mark above must also land on the retained copy the tail
	// retains: pre-#15955 it was applied to `retained` before the dedup
	// hash, so a dedup skip retained the marked struct. Keep that.
	if publishSnap.ClearPolicies {
		retained.ClearPolicies = true
	}
	if publishSnap.ClearZones {
		retained.ClearZones = true
	}
	if publishSnap.ClearInterfaces {
		retained.ClearInterfaces = true
	}
	hash, hashOK := publishHash, publishHashOK
	// #9520 / #9684: not while an earlier apply's or partial update's outcome is
	// unknown; see the catch-up above.
	if hashOK && hash == m.lastSnapshotHash && m.publishedSnapshot != 0 && !m.applySnapshotOutcomeUnknown &&
		m.partialOutcomeUnknown == 0 {
		m.consumeRevalidateAttachLocked(&retained)
		// Still update the published generation so subsequent checks pass.
		m.pendingFullSnapshotMetadata = false
		m.publishedSnapshot = m.lastSnapshot.Generation
		m.publishXSKLivenessProvenLocked()
		// The retained snapshot is content-equivalent to the helper's already
		// published state, so this is a successful convergence boundary for its
		// scheduler metadata even though no control request is needed.
		m.commitPolicySchedulerActiveStateFromSnapshotLocked(m.lastSnapshot)
		m.commitHostDivergenceIfCurrentLocked(m.lastSnapshot)
		m.notifyPolicySnapshotCommitterLocked(m.lastSnapshot.Generation)
		m.replayPendingForwardingGroupsLocked()
		return nil
	}
	// #5488 (F7): mapsMutatedInPlace is unconditionally true here for the same
	// reason the publishPreparedSnapshotFailClosedLocked call below passes true — the
	// only producer of an unpublished lastSnapshot is Compile's pendingXSKStartup
	// branch, which ALWAYS mutated the classifier maps in place first. So a
	// failed disarm here must also drive ctrl to 0 rather than leave the shim
	// running maps a generation ahead of the applied snapshot.
	if err := m.ensureRequiredSnapshotProtocolLocked(&publishSnap); err != nil {
		return m.disarmSnapshotProtocolFailClosedLocked(&publishSnap, err, true)
	}
	// #2124: this is the XSK-startup deferred same-plan publish path, which
	// publishes apply_snapshot independently of Compile(). Disarm before
	// publishing an unsupported-config snapshot here too, so an old
	// same-protocol-version helper that drops the `__unsupported__` sentinel
	// cannot process the resulting match-any rule while still armed.
	if err := m.disarmBeforeUnsupportedPublishLocked(&publishSnap); err != nil {
		return err
	}
	var status ProcessStatus
	// #4959: this deferred-publish resume path only ever publishes an
	// m.lastSnapshot that the pendingXSKStartup branch of Compile left ahead of
	// m.publishedSnapshot — and that branch ALWAYS mutated the ingress/local/
	// interface-NAT classifier BPF maps IN PLACE first
	// (syncUserspaceClassifierMapsFailClosedLocked(snap)) with ctrl still
	// enabled. Besides the deferral above, the retry-debt adopt arm in
	// publishPreparedSnapshotFailClosedLocked (#9642) is the only other producer of an
	// unpublished lastSnapshot — and on both arms the maps are likewise already
	// at the attempted plan (mutated in place on the same-plan arm, freshly
	// programmed on the bootstrap arm), so the conclusion below stands for
	// debt retries too: every other publish site (Compile normal path,
	// route-overlay, policy-scheduler, deferred-worker-arm) advances
	// m.publishedSnapshot only AFTER a successful publish, so none can strand
	// a same-plan refresh here. An address-only
	// commit landing during the XSK-startup liveness-probe window (ctrl flipped
	// to Enabled=1 to probe) is exactly that case. Therefore mapsMutatedInPlace
	// is unconditionally true here: if the helper REJECTS this publish it keeps
	// enforcing the previous-good snapshot, so leaving ctrl enabled would run
	// the shim against classifier maps a generation ahead of the applied Rust
	// snapshot (fail OPEN). publishPreparedSnapshotFailClosedLocked disables ctrl on a
	// rejection so transit drops to the kernel-only fail-closed posture.
	if err := m.publishPreparedSnapshotPrehashedLocked(&publishSnap, &status, true, publishHash, publishHashOK); err != nil {
		if errors.Is(err, errHelperRejected) && m.policySnapshotPublishFailure != nil {
			m.policySnapshotPublishFailure(m.lastSnapshot.Generation, err)
		}
		return err
	}
	// #15043: retained was prepared before the send (its interface rows
	// were revalidated and every derived section rebuilt, #14209), so
	// retain the whole prepared struct — not just publishSnap.Interfaces,
	// which left the stale mirror/tunnel/route rows in m.lastSnapshot
	// while hash below was taken from retained. Neighbors/Fabrics keep
	// the resampled-only write-back below: publishSnap.Neighbors is the
	// publishable-only filter, not the retained set.
	spendClearMarkers(&retained)
	*m.lastSnapshot = retained
	m.publishBindingIfindexViewLocked()
	// The deferred snapshot has now landed in the helper. Commit its scheduler
	// state only after the successful request; all failure returns above retain
	// the prior applied/show cache.
	m.commitPolicySchedulerActiveStateFromSnapshotLocked(m.lastSnapshot)
	// #15937 round-5: stamp accounting for this acceptance already ran
	// at the send-site choke (the publish above funnels through it);
	// the status reconciler in the catch-up remains the backstop for
	// landings no response ever confirmed.
	// #1197 v5 (Codex code-review v4 #1): rebuild listener
	// caches AFTER successful publish on the deferred-publish
	// path too. Compile() defers when XSK is starting up; this
	// is where the snapshot actually lands in userspace-dp.
	m.logWgEndpointSetTransitionLocked(&publishSnap, "deferred-sync")
	if resampled != 0 {
		// #9684: record the re-sampled sections the helper now holds. hash and
		// planKey were already taken from this copy.
		m.lastSnapshot.Neighbors = retained.Neighbors
		m.lastSnapshot.Fabrics = retained.Fabrics
		m.resolvePartialOutcomesLocked(resampled)
	}
	// #9520: a content-conflict republish moves the snapshot to a fresh generation.
	m.adoptPublishedGenerationLocked(m.lastSnapshot, publishSnap.Generation)
	m.rebuildNeighborIndex()
	m.pendingFullSnapshotMetadata = false
	m.rebuildMonitoredIfindexes()
	freshHelperPublish := m.publishedSnapshot == 0
	m.publishedSnapshot = m.lastSnapshot.Generation
	m.noteSnapshotGeoIPAckedLocked(publishSnap.GeoIP)
	// #20912: forwarding-group post-snapshot replay is owned solely by
	// runPostSnapshotReplaysLocked() below so a failed RPC is attempted once
	// per snapshot completion rather than retried twice immediately.
	m.publishXSKLivenessProvenLocked()
	m.publishedPlanKey = snapshotBindingPlanKey(&publishSnap)
	// #2079: deferred full apply_snapshot succeeded — record applied.
	m.markAppliedSnapshotLocked()
	// #15955/#19349: `publishHash` is the single pre-send hash over
	// publishSnap. When no clear marker was in force before the send,
	// postPublishHash reuses it directly; when any clear marker
	// (ClearPolicies, ClearZones, ClearInterfaces) was spent by the send,
	// postPublishHash recomputes once over the spent publishSnap so
	// subsequent stripped partial clones match m.lastSnapshotHash on dedup.
	if h, ok := postPublishHash(&publishSnap, publishHash, publishHashOK, preSendClear); ok {
		m.lastSnapshotHash = h
	}

	// Arm this obligation immediately after apply_snapshot succeeds. The
	// subsequent helper-status reconcile can fail too, and the snapshot gate
	// is already settled by then; setting it earlier keeps the inventory retry
	// reachable on the next status tick.
	// #19354: a freshly started or restarted clustered helper (publishedSnapshot
	// was 0 before this publish) starts with an empty HA inventory even when
	// retryDebtConvergence is false and this node owns zero active RGs. Arm the
	// replay obligation whenever the helper has not yet acknowledged an HA
	// inventory so statusLoop replays update_ha_state on the same tick and
	// unblocks the #7465 arm gate, #18791 readiness clearing, and #12160
	// peer session-inventory bulk sync.
	m.armPendingHAStateReplayLocked(retryDebtConvergence || (freshHelperPublish && !m.helperHAStatePublished && len(m.haGroups) > 0))

	statusErr := m.applyHelperStatusLocked(&status)
	m.runPostSnapshotReplaysLocked()
	if statusErr != nil {
		return fmt.Errorf("sync helper status: %w", statusErr)
	}
	// #10034: Compile's successful apply tail also replays the HA inventory.
	// A timeout-but-landed apply_snapshot is adopted as retry debt and
	// converges through this function, so repeat that tail here before
	// returning. Keep clustered replay outstanding independently of the
	// snapshot generation gate: the snapshot RPC can succeed while the
	// inventory RPC fails.
	replayedStandbyNeighbors := false
	if retryDebtConvergence {
		if m.clusterHA {
			if err := m.retryPendingHAStateReplayLocked(); err != nil {
				return fmt.Errorf("replay userspace HA state: %w", err)
			}
			replayedStandbyNeighbors = true
		} else {
			m.pendingHAStateReplay = false
			m.clearStandbyNeighborsCacheLocked()
			if err := m.clearHelperHAStateWithDebtEnsureRetryLocked(); err != nil {
				return fmt.Errorf("clear userspace HA state: %w", err)
			}
		}
	}
	if m.clusterHA && !m.pendingHAStateReplay && !replayedStandbyNeighbors {
		m.replayStandbyNeighborsLocked()
	}

	return nil
}

// notifyPolicySnapshotCommitterLocked repeats the completion notification for
// a reconciled full snapshot, allowing consumers with retained completion debt
// to retry on the existing status loop. Caller holds m.mu. Do not use this to
// advance appliedSnapshot: content-equivalent dedup can settle a newer
// published generation that the helper has not echoed. Deferred workers have
// accepted but not reconciled the snapshot yet.
func (m *Manager) notifyPolicySnapshotCommitterLocked(generation uint64) {
	if m.deferWorkers {
		return
	}
	if committer := m.policySnapshotCommitter; committer != nil {
		committer(generation)
	}
}

func (m *Manager) ensureStatusLoopLocked() {
	m.startStatusLoopLocked(false)
}

// ensureStatusLoopFirstPassNowLocked is ensureStatusLoopLocked for a loop whose
// first reconcile pass must run NOW instead of one statusLoopInterval later
// (#18707). The supervisor's crash restart uses it: resetAfterHelperGoneLocked
// cleared the published snapshot, and nothing republishes it — so no worker
// binds and ctrl cannot re-enable — until the loop's first pass. A plain
// ticker made that pass wait a full second after the replacement helper was
// already proven ready, every one of it transit outage on the node that
// crashed. The pass is the ordinary tick body (same fences, same order); it
// only moves earlier, and later passes keep the 1s cadence the control-socket
// budget is written against.
func (m *Manager) ensureStatusLoopFirstPassNowLocked() {
	m.startStatusLoopLocked(true)
}

func (m *Manager) startStatusLoopLocked(firstPassNow bool) {
	if m.syncCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.syncCancel = cancel
	m.syncDone = done
	// Close-on-exit (not a signature change on statusLoop): a joiner holding
	// neither the context nor the mutex can still observe the true worker
	// exit for BOTH statusLoop and the dedicated #19207 memberObsLoop. The
	// closures escape, so the #7930 lock analyzer exempts their bodies
	// (goroutine context, like the pre-existing bare go statement).
	// Sample memberObsInterval synchronously before spawning memberObsLoop so
	// test cleanups that restore the seam after canceling syncCancel without
	// joining syncDone cannot race the goroutine's startup read (#19207).
	obsInterval := memberObsInterval
	var remaining atomic.Int32
	remaining.Store(2)
	finish := func() {
		if remaining.Add(-1) == 0 {
			close(done)
		}
	}
	go func() {
		defer finish()
		m.statusLoop(ctx, firstPassNow)
	}()
	go func() {
		defer finish()
		m.memberObsLoop(ctx, firstPassNow, obsInterval)
	}()
}

// statusLoopInterval is the reconcile-tick period. It is a package var, not a
// literal, purely so a concurrency test can drive many real ticks against a real
// link cycle in a fraction of a second instead of one tick per wall-clock second
// (#6871). Production never reassigns it; the value is the 1s the control-socket
// contention budget in CLAUDE.md is written against. Mirrors the
// linkCycleRebindSleep seam in process_linkcycle.go.
var statusLoopInterval = time.Second

// statusLoopFirstPassRetry / statusLoopFirstPassRetries bound the retry of a
// crash restart's first status pass when the body discards it (#18707, see
// statusLoop): at most 10 extra polls, 100 ms apart, and only while the
// first pass has not yet run to the end. Vars for the same test-seam reason
// as statusLoopInterval; production never reassigns them.
var (
	statusLoopFirstPassRetry   = 100 * time.Millisecond
	statusLoopFirstPassRetries = 10
)

// prepareDeferredPolicySnapshotLocked runs the daemon's candidate capture
// outside Manager.mu immediately before a deferred full snapshot publish.
// It returns false if capture fails or the target changed while the callback
// ran, so this tick leaves the snapshot for the next status pass rather than
// publishing stale rename or session-invalidation metadata. Caller holds m.mu.
func (m *Manager) prepareDeferredPolicySnapshotLocked() bool {
	if !m.pendingFullSnapshotMetadata || m.lastSnapshot == nil || m.policySnapshotPrePublisher == nil {
		return true
	}
	generation := m.lastSnapshot.Generation
	if m.applySnapshotOutcomeUnknown && m.policySnapshotPrepublishGeneration != 0 {
		if identity, ok := policySnapshotIdentity(m.lastSnapshot); ok &&
			identity == m.policySnapshotPrepublishIdentity {
			// This policy/rename identity already passed the pre-publish capture
			// before its first send. Its ACK was lost, so a partial neighbor,
			// fabric, or FIB update may advance Generation without invalidating
			// the proof. Never take a fresh positional-ID capture while authority
			// is unknown; changed policy/rename identity does not match this stamp.
			return true
		}
	}
	callback := m.policySnapshotPrePublisher
	m.mu.Unlock()
	err := callback(generation)
	m.mu.Lock()
	if err != nil {
		slog.Warn("userspace deferred snapshot pre-publish capture failed; will retry",
			"generation", generation, "err", err)
		return false
	}
	ready := m.pendingFullSnapshotMetadata && m.publishedSnapshot < generation &&
		m.lastSnapshot != nil && m.lastSnapshot.Generation == generation
	if ready {
		identity, ok := policySnapshotIdentity(m.lastSnapshot)
		if !ok {
			slog.Warn("userspace deferred snapshot policy identity could not be stamped; will retry",
				"generation", generation)
			return false
		}
		m.policySnapshotPrepublishGeneration = generation
		m.policySnapshotPrepublishIdentity = identity
	}
	return ready
}

// requestHelperStatusAtSocket reads a full helper status using the same
// socket/hook path as the periodic poll. The hook path mirrors statusLoop's
// round-trip liveness accounting; production requests are accounted for by
// requestDetailedAtSocket.
func (m *Manager) requestHelperStatusAtSocket(controlSocket string, requestHook func(ControlRequest, *ProcessStatus) error) (ProcessStatus, error) {
	var status ProcessStatus
	req := ControlRequest{Type: "status", ConsumeCoSSojournWindow: true}
	if requestHook != nil {
		m.controlReqMu.Lock()
		hookStart, hookGen := time.Now(), m.liveTrack.generation()
		err := requestHook(req, &status)
		m.liveTrack.noteRoundTrip(hookGen, hookStart, time.Now(), err, errors.Is(err, errStatusDecode))
		m.controlReqMu.Unlock()
		return status, err
	}
	response, err := m.requestDetailedAtSocket(req, controlSocket)
	if err != nil {
		if isResponseCapError(err) {
			return ProcessStatus{}, &statusDecodeError{cause: err}
		}
		return ProcessStatus{}, err
	}
	if verr := validateRequiredStatusReply("status", response.Status); verr != nil {
		return ProcessStatus{}, &statusDecodeError{cause: verr}
	}
	if response.Status != nil {
		status = *response.Status
	}
	return status, nil
}

func hasAnyEventStreamSessionDeltaLossCounter(status *ProcessStatus) bool {
	return status != nil && (status.EventStreamSessionDeltaLostOpen != nil ||
		status.EventStreamSessionDeltaLostClose != nil ||
		status.EventStreamSessionDeltaLostUpdate != nil)
}

func hasAllEventStreamSessionDeltaLossCounters(status *ProcessStatus) bool {
	return status != nil && status.EventStreamSessionDeltaLostOpen != nil &&
		status.EventStreamSessionDeltaLostClose != nil &&
		status.EventStreamSessionDeltaLostUpdate != nil
}

// refreshEventStreamSessionDeltaLossStatusAtSocket prevents a status response
// projected before an enqueue failure from becoming fresh manager evidence
// after that failure. The returned status is the second, post-response read;
// no counters from the pre-captured status are published as current.
func (m *Manager) refreshEventStreamSessionDeltaLossStatusAtSocket(status ProcessStatus, controlSocket string, requestHook func(ControlRequest, *ProcessStatus) error) (ProcessStatus, error) {
	refreshed, err := m.requestHelperStatusAtSocket(controlSocket, requestHook)
	if err != nil {
		return ProcessStatus{}, fmt.Errorf("refresh event-stream HA session-delta loss status: %w", err)
	}
	if !hasAllEventStreamSessionDeltaLossCounters(&refreshed) {
		return ProcessStatus{}, &statusDecodeError{cause: fmt.Errorf(
			"status refresh omitted event-stream HA session-delta loss counters")}
	}
	if status.HelperStatusMeasurementSequence == nil ||
		refreshed.HelperStatusMeasurementSequence == nil {
		return ProcessStatus{}, &statusDecodeError{cause: fmt.Errorf(
			"status refresh omitted helper status measurement sequence")}
	}
	if *refreshed.HelperStatusMeasurementSequence <= *status.HelperStatusMeasurementSequence {
		return ProcessStatus{}, &statusDecodeError{cause: fmt.Errorf(
			"helper status measurement sequence did not advance across confirmation read")}
	}
	if status.PID != refreshed.PID {
		return ProcessStatus{}, &statusDecodeError{cause: fmt.Errorf(
			"status refresh helper PID changed from %d to %d", status.PID, refreshed.PID)}
	}
	// #19470: RPC #1 already consumed and acknowledged worker sojourn window
	// peaks; merge them into the confirmation snapshot so RPC #2 never wipes
	// spikes from the preceding 1 s interval back to 0.
	mergeCoSSojournWindowPeaks(&refreshed, &status)
	return refreshed, nil
}

func (m *Manager) statusLoop(ctx context.Context, firstPassNow bool) {
	// Read the seams once: the loop must not re-read the package vars while
	// running (tests restore them at cleanup).
	interval, firstPassRetry := statusLoopInterval, statusLoopFirstPassRetry
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	startTime := time.Now()
	// #18707: firstPassNow runs the first pass immediately, then hands the
	// cadence back to the ticker (see ensureStatusLoopFirstPassNowLocked).
	// Until one pass runs to the end, a pass the body discards (any
	// `continue` below — most often the #16653 stale-poll fence, when a
	// concurrent status apply lands while the poll is off-lock, as the
	// daemon's own reaction to the restart does) is retried after
	// statusLoopFirstPassRetry rather than a whole tick later, at most
	// statusLoopFirstPassRetries times. A discarded first pass otherwise
	// cost a full second of outage (measured on udp: helper ready -> first
	// apply_snapshot 1.005 s instead of ~6 ms).
	tick := ticker.C
	firstPassRetries := 0
	if firstPassNow {
		now := make(chan time.Time, 1)
		now <- startTime
		tick = now
		firstPassRetries = statusLoopFirstPassRetries
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			if firstPassRetries > 0 {
				firstPassRetries--
				tick = time.After(firstPassRetry)
			} else {
				tick = ticker.C
			}
			m.mu.Lock()
			if m.proc == nil {
				m.mu.Unlock()
				return
			}
			// Quiet-window expiry is observed on the existing periodic health
			// tick. A recovered episode is journaled and cleared even when no
			// later crash arrives to trigger the next episode boundary.
			if m.helperCrash.RecoveredSinceCrash &&
				m.resetQuietHelperCrashEpisodeLocked(time.Now()) {
				m.notifyHelperSupervisorLocked()
			}
			// #6871: a RETH MAC link cycle owns the dataplane between
			// PrepareLinkCycle and NotifyLinkCycle, and this tick is the busiest
			// producer in that window. Skip the WHOLE body, not one publish:
			// four separate paths below restart the workers PrepareLinkCycle
			// just joined, and a fifth re-enables ctrl on XSK sockets whose
			// queues the cycle is destroying —
			//
			//   - syncSnapshotLocked's plan-key branch stopLocked()s and
			//     respawns the helper PROCESS;
			//   - retryDeferredWorkerArmLocked republishes DeferWorkers=false;
			//   - maybeAutoRebindBusyBindingsLocked sends "rebind" directly;
			//   - verifyBindingsMapLocked repopulates the very binding rows a
			//     fail-closed ctrl disable may have just cleared;
			//   - applyHelperStatusLocked writes the ctrl gate.
			//
			// Nothing is lost by skipping: every action in this body is
			// LEVEL-triggered on persistent manager state (publishedSnapshot vs
			// lastSnapshot.Generation, pendingWorkerArm, pendingHAStateClear,
			// lastStatus.ForwardingArmed vs desired), so the next tick after the
			// lease ends re-evaluates the same conditions and services whatever
			// is still outstanding. The one per-tick value, prevActiveSig, is
			// only ever consulted alongside helperActiveSig, which is read fresh
			// from the helper's own status.
			if m.linkCycleInFlight() {
				m.mu.Unlock()
				slog.Debug("userspace: status tick skipped; RETH MAC link cycle in flight")
				continue
			}
			prevActiveSig := activeHAGroupSignature(m.haGroups)
			// A successful debt convergence clears pendingHAStateReplay before
			// this tick reaches the periodic HA backstop. Preserve the episode
			// bit locally so that backstop cannot republish the same inventory,
			// and use it to avoid a second retry after an HA RPC failure.
			haReplayAttemptedThisTick := false
			var status ProcessStatus
			pollProc, pollProcGen := m.proc, m.procGen
			// #16653: snapshot the helper-status publication sequence
			// before dropping m.mu. Any status applied while the poll RPC
			// is off-lock (disarm, RG update, snapshot apply — all bump
			// lastStatusSeq via setLastStatusLocked) makes this reply
			// older than the cached truth; applying it would resurrect
			// ctrl/bindings/ForwardingArmed over a newer disarm for up
			// to one tick. The pager sibling (R3-B16-02) is already
			// closed by #16518 SuppressStatus.
			pollStatusSeq := m.lastStatusSeq
			controlSocket, requestHook := m.cfg.ControlSocket, m.controlRequestHook
			m.mu.Unlock()
			var pollErr error
			status, pollErr = m.requestHelperStatusAtSocket(controlSocket, requestHook)
			firstStatus, firstPollErr := status, pollErr
			// The first helper response projects the event-stream counters
			// before it is encoded. A worker may record loss while that
			// response is in flight to this manager; do not attach a fresh
			// Go publication sequence to that stale zero. For helpers that
			// advertise these counters, use a second status read as the
			// published snapshot. Old helpers omit all keys and remain
			// unknown to the idle predicate.
			if pollErr == nil && hasAnyEventStreamSessionDeltaLossCounter(&status) {
				status, pollErr = m.refreshEventStreamSessionDeltaLossStatusAtSocket(status, controlSocket, requestHook)
			}
			// #18685 (review): the heartbeat-age reference is when the round
			// trip RETURNED, taken before re-acquiring m.mu. The reply's
			// heartbeats were converted against the helper's clock when it
			// built the reply; any later wait on m.mu would be added to every
			// worker's age, so two polls finishing behind a long m.mu holder
			// would make a healthy helper's workers look frozen.
			pollReturnedAt := time.Now()
			// #18689/#19492: record answered-status poll liveness from the
			// reply-return timestamp before acquiring m.mu. The tracker checks
			// generation so an old poll cannot refresh a replacement. Cache
			// publication freshness (HelperStatusAgeAndStale) stays separate
			// and only advances when recordHelperStatusLocked publishes an
			// applied status.
			if pollErr == nil || errors.Is(pollErr, errStatusDecode) {
				m.liveTrack.noteAnsweredStatus(pollProcGen, pollReturnedAt)
			}
			m.mu.Lock()
			// A helper restart or replacement may have happened while the poll
			// was off-lock. Its response belongs to the old process and must not
			// mutate the new generation's maps or cached state.
			if m.proc != pollProc || m.procGen != pollProcGen {
				m.mu.Unlock()
				continue
			}
			// #19470: preserve any consumed CoS sojourn window peaks from this
			// live helper generation before link-cycle, #16653 stale-poll, or
			// RPC #2 error discards can drop them unread.
			if pollErr == nil {
				m.observeSameGenerationConsumedStatusLocked(pollProc, pollProcGen, pollReturnedAt, &status)
			} else if firstPollErr == nil {
				m.observeSameGenerationConsumedStatusLocked(pollProc, pollProcGen, pollReturnedAt, &firstStatus)
			}
			// PrepareLinkCycle can acquire the lease while this status RPC is
			// off-lock. Do not apply its stale status or service any level-triggered
			// worker/rebind debt after the cycle has stopped workers.
			if m.linkCycleInFlight() {
				m.mu.Unlock()
				slog.Debug("userspace: status poll discarded; RETH MAC link cycle started during helper RPC")
				continue
			}
			// #9651: account for this same-process poll before the status
			// sequence fence. A concurrent status apply makes the reply stale
			// for publication, but does not undo the fact that the helper
			// answered (or failed to answer).
			pollResultTime := time.Now()
			if pollErr == nil {
				m.noteStatusPollResultLocked(nil, pollResultTime)
				// #18685/#19032: worker heartbeats, RX-poll progress epochs, and the
				// arm state feed the frozen-worker, RX-stall, and post-kill parts of
				// the wedge verdict.
				m.noteHelperStatusWithRXEpochs(pollProcGen, pollReturnedAt, status.WorkerHeartbeats, status.WorkerRXPollEpochs, status.ForwardingArmed)
			} else if errors.Is(pollErr, errStatusDecode) {
				// #18293: answered but undecodable. Surface it as a decode
				// error and never kill: the helper provably answered.
				slog.Warn("userspace dataplane status poll decode failed; helper answered but its status could not be decoded (#18293)", "err", pollErr)
				_ = m.noteStatusPollResultLocked(pollErr, pollResultTime)
			} else {
				slog.Warn("userspace dataplane status poll failed", "err", pollErr)
				// #9651/#18685: a helper that answers nothing for long enough is
				// killed, and the supervisor fails closed and restarts it. The
				// per-generation watchdog normally gets there first; this is the
				// same decision from the poll path.
				if m.noteStatusPollResultLocked(pollErr, pollResultTime) {
					m.killWedgedHelperLocked(pollResultTime)
				}
			}

			// #16653: a concurrent mutator applied a newer helper status
			// while this poll was off-lock. The stale reply must not overwrite
			// that state or service status-dependent work. Poll-health
			// accounting has already run above because this poll still belongs
			// to the same helper generation and link-cycle lease.
			if m.lastStatusSeq != pollStatusSeq {
				// #19103: an expiry owed to the helper does not wait for a
				// poll reply the fence accepts. A concurrent publisher that
				// keeps winning this race would otherwise starve it. It is
				// serviced from the CURRENT status that publisher applied.
				m.serviceOwedPreActivationExpiryLocked(m.lastStatus.HAGroups, haReplayAttemptedThisTick)
				m.mu.Unlock()
				slog.Debug("userspace: status poll discarded; newer helper status applied during helper RPC")
				continue
			}
			if pollErr == nil {
				// #6034: the helper's replace-generation fence can outlive this
				// Manager (for example across a future reconnect/ISSU). Resume from
				// its applied generation before any reconciliation on this tick can
				// publish another neighbor replace. m.mu is held for the whole poll.
				m.seedNeighborReplaceGenerationLocked(status.ManagerNeighborGeneration)
				if err := m.applyHelperStatusAtLocked(&status, pollReturnedAt); err != nil {
					slog.Warn("userspace dataplane status sync failed", "err", err)
				} else {
					// Bindings watchdog (#473): verify the BPF map matches
					// the helper's reported state. Only run after a successful
					// status update — stale m.lastStatus could cause incorrect
					// repairs.
					repaired := m.verifyBindingsMapLocked()
					m.maybeAutoRebindBusyBindingsLocked(time.Now(), repaired)
					if m.lastSnapshot != nil && m.prepareDeferredPolicySnapshotLocked() {
						haReplayAttemptedThisTick = m.clusterHA && m.snapshotRetryDebtLocked()
						// #20609: reserve standby PBA replay under m.mu without
						// dropping m.mu mid-tick so stale-status, procGen, and
						// #6871 link-cycle fences hold across lines 857-933.
						m.pbaReplay.deferToTickEnd = true
						syncErr := m.syncSnapshotLocked()
						m.pbaReplay.deferToTickEnd = false
						if syncErr != nil {
							err := syncErr
							// #9642: an indebted failure retries next tick. Warn
							// on the transition and at most once a minute while
							// the debt persists (recurring, rate-limited — a
							// silently wedged debt is an outage with no signal);
							// Debug in between. Non-debt failures Warn always.
							now := time.Now()
							if m.retryDebtWarnDueLocked(now) {
								m.lastRetryDebtWarn = now
								slog.Warn("userspace dataplane snapshot sync failed; retry debt outstanding",
									"generation", m.lastSnapshot.Generation,
									"published", m.publishedSnapshot,
									"indebted_for", now.Sub(m.retryDebtSince).Round(time.Second).String(),
									"err", err)
							} else if m.snapshotRetryDebtLocked() {
								slog.Debug("userspace dataplane snapshot sync failed; retry debt outstanding", "err", err)
							} else {
								slog.Warn("userspace dataplane snapshot sync failed", "err", err)
							}
						}
					}
				}
				// virtual-MAC change with no link cycle publishes a workerless
				// DeferWorkers=true snapshot; the daemon's mandatory re-apply
				// arms the workers. If that re-apply failed, the daemon recorded
				// generation debt here — retry the DeferWorkers=false publish
				// until the workers bind, instead of leaving a non-forwarding
				// snapshot with the commit reported successful.
				if m.pendingWorkerArm {
					if err := m.retryDeferredWorkerArmLocked(); err != nil {
						slog.Warn("userspace: deferred-worker arm retry failed; will retry", "err", err)
					}
				}
				// #5487: settle a stranded standalone HA-state clear. The
				// clusterHA-gated HA sync below never retries the empty
				// update_ha_state on a standalone node, so a transient failure
				// during a cluster->standalone reconfig would leave stale helper
				// HA groups that keep owner-RG-0 transit HAInactive (drop). Retry
				// the idempotent clear here (ungated by clusterHA, but only while
				// standalone) until it succeeds.
				m.retryPendingHAStateClearLocked()
				pendingHAReplay := m.pendingHAStateReplay && m.clusterHA
				if pendingHAReplay && !haReplayAttemptedThisTick {
					haReplayAttemptedThisTick = true
					if err := m.retryPendingHAStateReplayLocked(); err != nil {
						slog.Warn("userspace dataplane HA inventory replay failed; will retry next tick", "err", err)
					}
				}
				if m.clusterHA && !haReplayAttemptedThisTick {
					_ = m.refreshHAStateFromMapsLocked()
				}
				m.pollHABackstopLocked(status.HAGroups, prevActiveSig, haReplayAttemptedThisTick)
				if m.pendingHAStateReplay {
					slog.Debug("userspace dataplane forwarding sync deferred; HA inventory replay pending")
				} else if err := m.syncDesiredForwardingStateLocked(); err != nil {
					slog.Warn("userspace dataplane forwarding sync failed", "err", err)
				}
			}
			// Keep the targeted kernel prewarm during initial startup. After
			// startup, continue a throttled standby-only neighbor prewarm so HA
			// standby nodes already have WAN next-hop resolution before the
			// first redirected packets arrive.
			now := time.Now()
			if now.Sub(startTime) < 60*time.Second && m.lastSnapshot != nil && m.lastSnapshot.Config != nil {
				m.proactiveNeighborResolveAsyncLocked()
			} else if m.shouldStandbyNeighborPrewarmLocked(now) {
				m.lastStandbyNeighResolve = now
				m.proactiveNeighborResolveAsyncLocked()
			}
			if tick != ticker.C {
				// #18707: the owed first pass ran to the end. Back to the
				// ticker, restarted so the next pass is a full interval away.
				firstPassRetries = 0
				tick = ticker.C
				ticker.Reset(interval)
			}
			pbaPlan := m.pbaReplay.pendingPlan
			m.pbaReplay.pendingPlan = nil
			m.pbaReplay.deferToTickEnd = false
			m.mu.Unlock()
			if pbaPlan != nil {
				m.executePBASyncReplayOffLock(pbaPlan)
			}
			// #19207: observeDataMembers runs on its own dedicated
			// memberObsLoop goroutine (started by startStatusLoopLocked) off
			// m.mu so helper round-trip stalls and statusLoop early-continues
			// never delay XDP shim observations past memberVerdictMaxAge.
		}
	}
}

func (m *Manager) shouldStandbyNeighborPrewarmLocked(now time.Time) bool {
	if m.lastSnapshot == nil || m.lastSnapshot.Config == nil {
		return false
	}
	if !m.clusterHA || !m.configHasDataRGLocked() || m.hasActiveDataRGLocked() {
		return false
	}
	if m.proc == nil || m.proc.Process == nil {
		return false
	}
	if !m.lastStatus.Enabled || !m.lastStatus.ForwardingArmed || !m.lastStatus.Capabilities.ForwardingSupported {
		return false
	}
	if !m.lastStandbyNeighResolve.IsZero() && now.Sub(m.lastStandbyNeighResolve) < 10*time.Second {
		return false
	}
	return true
}

// pollHABackstopLocked is the status poll's HA backstop, extracted from
// statusLoop (#19103) so a cell can drive one tick. helperGroups is the
// helper's own HA inventory from this tick's status; prevActiveSig is the
// cluster-truth active signature at the start of the tick. Caller holds m.mu.
//
// #19103: it publishes on ANY signature difference, including a change to an
// empty signature. Before, it required a non-empty effective signature, so a
// transfer pre-activation that was the only effective-active RG and ended by
// its deadline was never published inactive. An expiry the helper has not yet
// seen (preActivationExpiryOwedLocked) is also exempt from the 5 s sync
// throttle, so the helper hears it on the next tick, not up to 5 s later.
func (m *Manager) pollHABackstopLocked(helperGroups []HAGroupStatus, prevActiveSig string, haReplayAttemptedThisTick bool) {
	helperActiveSig := activeHAGroupSignatureSlice(helperGroups)
	newActiveSig := activeHAGroupSignature(m.effectiveHAGroupMapLocked())
	// #19354: a clustered helper holding a published snapshot that has never
	// acknowledged an HA inventory still needs update_ha_state even when this
	// node owns zero active RGs (all three active signatures are ""). Exempt it
	// from the post-activate and 5s steady-state throttles so a passive standby
	// after helper restart or a failed Compile HA tail converges on the next
	// status tick instead of staying blocked at the #7465 arm gate.
	initialInventoryOwed := !m.helperHAStatePublished && m.publishedSnapshot > 0 && len(m.haGroups) > 0
	if m.clusterHA && !haReplayAttemptedThisTick && (initialInventoryOwed || time.Since(m.lastRGActivateTime) >= 2*time.Second) {
		// Only sync watchdog updates to the helper from the poll.
		// Do NOT sync active/inactive transitions here — that's
		// handled by UpdateRGActive which must be the sole source
		// of demotion/activation deltas. If the poll syncs first,
		// the helper sees no delta and skips FlushFlowCaches.
		// Skip entirely for 2s after UpdateRGActive to avoid
		// control socket contention during post-transition work.
		if initialInventoryOwed || helperActiveSig != newActiveSig || newActiveSig != prevActiveSig {
			// Sync watchdog timestamps only (HA state update
			// without active/inactive change detection).
			// Throttle to every 5s to avoid control socket
			// contention with session installs during bulk sync.
			if initialInventoryOwed || time.Since(m.lastHASyncTime) >= 5*time.Second || m.preActivationExpiryOwedLocked(helperGroups, time.Now()) {
				if err := m.syncHAWatchdogOnlyLocked(); err != nil {
					slog.Warn("userspace dataplane HA watchdog sync failed", "err", err)
				}
				m.lastHASyncTime = time.Now()
			}
		}
		// Do not bootstrap NAPI queues or kick neighbor repair on
		// HA ownership changes. By the time UpdateRGActive runs, the
		// standby must already be forwarding-ready; otherwise
		// TakeoverReady() should have blocked the handoff earlier.
	}
}

// preActivationExpiryOwedLocked reports whether the helper still reports
// active an RG that only a transfer pre-activation authorized, and that
// pre-activation no longer authorizes the helper: its deadline passed, or
// (#19167 fold 2) it was made ready under a helper since replaced. The cluster
// truth has the RG inactive and nothing else authorizes it (#19103). Caller
// holds m.mu.
func (m *Manager) preActivationExpiryOwedLocked(helperGroups []HAGroupStatus, now time.Time) bool {
	if len(m.transferPreActive) == 0 {
		return false
	}
	for _, g := range helperGroups {
		if !g.Active {
			continue
		}
		if _, ok := m.transferPreActive[g.RGID]; !ok {
			continue
		}
		if m.haGroups[g.RGID].Active || m.transferPreActiveForHelperLocked(g.RGID, now) {
			continue
		}
		return true
	}
	return false
}

// serviceOwedPreActivationExpiryLocked publishes the effective inventory when
// the helper still reports active an RG whose pre-activation no longer
// authorizes it (#19103). It applies the poll backstop's gates (cluster HA, no
// replay this tick, the 2 s skip after an UpdateRGActive), but not its 5 s
// throttle. Caller holds m.mu.
func (m *Manager) serviceOwedPreActivationExpiryLocked(helperGroups []HAGroupStatus, haReplayAttemptedThisTick bool) {
	if !m.clusterHA || haReplayAttemptedThisTick || time.Since(m.lastRGActivateTime) < 2*time.Second {
		return
	}
	if !m.preActivationExpiryOwedLocked(helperGroups, time.Now()) {
		return
	}
	if err := m.syncHAWatchdogOnlyLocked(); err != nil {
		slog.Warn("userspace dataplane owed pre-activation expiry publish failed", "err", err)
	}
	m.lastHASyncTime = time.Now()
}
