package vrrp

import (
	"errors"
	"log/slog"
	"time"
)

// vrrpInstance state transitions: the state accessors, become-master and
// become-backup, the retry re-arm, and the VIP family predicates they consult.
//
// becomeMaster is load-bearing beyond its size: its critical path is
// addVIPs -> sendAdvert -> emitEvent SYNCHRONOUSLY, then go sendGARP(false)
// asynchronously, and the #2081 GARP suppression gates (garpEpoch/lastGARPEpoch
// dedup plus the 500ms lastGARPTime dampener) interact with ReconcileVIPs
// calling sendGARP(true) after a MAC change. Moving it is safe; REORDERING
// anything inside it is not.
//
// Split out of instance.go for the #8090 modularity floor. Pure move.

func (vi *vrrpInstance) getState() VRRPState {
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	return vi.state
}

func (vi *vrrpInstance) setState(s VRRPState) {
	vi.mu.Lock()
	changed := vi.state != s
	vi.state = s
	vi.mu.Unlock()
	// A real state change starts a new ownership tenure. Bump the generation
	// so any in-flight VIP actuation (becomeMaster/ReconcileVIPs) that captured
	// the prior generation revalidates as stale and rolls back instead of
	// advertising/GARPing for a tenure we have left (#5082). ownerGen is atomic
	// and independent of vi.mu, so a concurrent ReconcileVIPs holding vipMu
	// still observes this bump when it rechecks after its netlink add.
	if changed {
		vi.ownerGen.Add(1)
	}
}

// hasIPv4VIP reports whether this instance advertises at least one IPv4 virtual
// address (dual-stack or IPv4-only). It anchors the equal-priority MASTER-MASTER
// tie-break to the v4 family so both nodes decide off the same ordering (#4376).
func (vi *vrrpInstance) hasIPv4VIP() bool {
	hasIPv4, _ := vi.vipFamilies()
	return hasIPv4
}

// vipFamilies reports which IP families have at least one parseable virtual
// address. VIP sets can change in place at config commit (#10780), so inspect
// the mutable slice under vi.mu. The parse itself is vipFamiliesIn
// (config.ParseVRRPVIP, #17150).
func (vi *vrrpInstance) vipFamilies() (hasIPv4, hasIPv6 bool) {
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	return vipFamiliesIn(vi.cfg.VirtualAddresses)
}

// becomeMaster transitions to Master state: add VIPs, and — only if the
// required VIP set actually actuated in the kernel — send advert, emit event,
// then send GARP/NA asynchronously. The critical path is addVIPs (kernel needs
// VIP addresses for bpf_fib_lookup) + sendAdvert (tells peer to step down).
// GARP only updates L2 switch/router MAC tables and runs in the background.
//
// Fail-closed ownership (#5082): a transient netlink failure must NOT let the
// peer and dependent services trust an owner that cannot receive VIP traffic.
// addVIPs now returns a structured result; if any required VIP failed to
// actuate (or a concurrent demotion superseded this tenure), becomeMaster rolls
// back any partial adds, reverts to BACKUP, and returns false WITHOUT
// advertising or emitting a MASTER event. The caller re-arms the master-down
// timer so the election retries on the next horizon. On the clean success path
// nothing is added versus before (the vipMu lock is uncontended), so the ~60ms
// failover timing is preserved.
//
// Returns true iff ownership was claimed (VIP set actuated and advert/event
// published).
func (vi *vrrpInstance) becomeMaster() bool {
	// #14404: refuse MASTER while the kernel-upgrade hold is armed (RETH
	// only; kernelUpgradeHeld gates on Family). A held candidate must not
	// forward on an unverified kernel even with zero peer adverts — the
	// dead-master timer expiry that reaches here is not preemption, so the
	// sync-hold preempt suppression cannot stop it. Before setState/addVIPs
	// so there is nothing to roll back; callers re-arm the master-down
	// timer (rearmForRetry), so promotion retries on the next horizon once
	// the hold clears.
	if vi.kernelUpgradeHeld() {
		// #15213 A25-03: this refusal repeats on every master-down
		// horizon (~8/s) for the whole hold episode. Log INFO once per
		// episode (cleared when the hold clears); repeats are Debug so
		// the journal is not flooded and real diagnostics stay visible.
		if vi.kernelHoldRefusalLogged.CompareAndSwap(false, true) {
			slog.Info("vrrp: refusing MASTER while kernel-upgrade hold is armed (#14404)",
				"key", vi.key())
		} else {
			slog.Debug("vrrp: refusing MASTER while kernel-upgrade hold is armed (#14404)",
				"key", vi.key())
		}
		return false
	}
	if vi.isTrackWithdrawn() {
		slog.Debug("vrrp: refusing MASTER while withdraw-tracked interface is down (#20933)",
			"key", vi.key())
		return false
	}
	// #6779: refuse ownership we cannot advertise — #5082's "do not claim what
	// you cannot back" applied to the advert. Before setState/addVIPs so there
	// is nothing to roll back. Rationale + log-rate note: advert_capacity.go.
	capErr := vi.getAdvertCapacityErr()
	if capErr != nil {
		slog.Debug("vrrp: cannot build a legal advertisement, not claiming ownership (fail-closed)",
			"key", vi.key(), "err", capErr)
		return false
	}
	pri := vi.getPriority()
	slog.Info("vrrp: transitioning to MASTER",
		"key", vi.key(), "priority", pri)
	vi.setState(StateMaster)
	// #16766: entering MASTER invalidates any already-queued one-shot
	// preempt kick/force. It must not survive this tenure into the next
	// BACKUP, where stepBackup could consume it as a fresh "preempt now"
	// and re-promote a just-resigned node. Drain before claiming ownership
	// so no later BACKUP iteration can see it.
	vi.discardPendingPreemptNow()
	gen := vi.ownerGen.Load()

	vi.vipMu.Lock()
	// Re-check advert capacity under vipMu to close the TOCTOU window against a
	// concurrent updateInterfaceMTU / updateVIPsWithMTU demotion (#19453).
	if capErr := vi.getAdvertCapacityErr(); capErr != nil {
		vi.setState(StateBackup)
		vi.vipMu.Unlock()
		slog.Debug("vrrp: advert capacity invalidated during promotion, not claiming ownership (fail-closed)",
			"key", vi.key(), "err", capErr)
		vi.emitEvent()
		return false
	}
	res := vi.addVIPsLocked()
	superseded := vi.ownerGen.Load() != gen
	if !res.ok() || superseded {
		// Fail-closed: the required VIP set did not actuate, or a newer
		// transition superseded this one while we were in netlink. Roll back
		// any partially-added VIPs, revert to a BACKUP tenure, and do NOT claim
		// ownership. Reverting to StateBackup (an existing state) integrates
		// with the run-loop's masterDownTimer retry — no parallel state system.
		// (superseded is captured before the setState bump below so the log
		// reflects the true reason, not the revert's own generation bump.)
		// #9509: a failed rollback leaves a VIP on a node that is about to publish
		// BACKUP, a duplicate-address hazard against the peer. Nothing else sweeps
		// it: the master-down retry never fires while a healthy peer adverts. It is
		// surfaced below exactly as becomeBackup surfaces its removal: after BACKUP
		// is set (the reconcile's generation fence names this tenure) and vipMu is
		// released (the reconcile takes it). The Error log's applied/failed lists
		// describe the ADD, not this removal, so they could never report it.
		rollbackErr := vi.removeVIPsLocked(res.applied)
		vi.setState(StateBackup)
		vi.vipMu.Unlock()
		slog.Error("vrrp: VIP actuation failed, not claiming ownership (fail-closed)",
			"key", vi.key(), "failed", res.failed, "applied", res.applied,
			"link_err", res.linkErr, "superseded", superseded, "rollback_err", rollbackErr)
		// Unconditional, like becomeBackup: a clean rollback clears a divergence
		// flag an earlier, now-superseded reconcile could no longer clear.
		vi.surfaceStaleVIP(rollbackErr, "becomeMaster-rollback")
		// Publish the honest BACKUP state so dependent services never trust an
		// ownership we could not back.
		vi.emitEvent()
		return false
	}
	vi.clearReconcileRepairDebtLocked()
	vi.garpEpoch.Add(1)
	// Record the actuated set as pending BEFORE releasing vipMu (#14155).
	// The deferred sendGARP goroutine has not yet reserved or announced
	// anything; if a concurrent updateVIPs publishes a new epoch first, it
	// carries these still-unannounced VIPs forward into its bounded
	// announcement instead of seeing an empty pending set and announcing
	// only the added VIPs (whose reservation then epoch-dedupes the
	// failover sender and strands the pre-existing VIPs unannounced).
	// res.applied is canonical kernel truth, including EEXIST actuation.
	// Unconditional of suppressGARP: a suppressed tenure that is later
	// unsuppressed while MASTER is then entitled to announce the full set.
	vi.addPendingGARPVIPsLocked(res.applied)
	vi.vipMu.Unlock()

	// #15929 gap 2: this promotion put `pri` on the wire, so baseline
	// the pending priority record to the SENT value (mirrors the
	// periodic/consumer/peer-resign sends, #15927). A later revert
	// then reads as a delta and the MASTER consumer corrects it;
	// without the note the two net to no-change and the peer keeps
	// the promotion priority until the periodic timer. The interval
	// is deliberately NOT baselined here (nothing was re-armed).
	seq := vi.sendSeqNow()
	vi.sendAdvert(pri)
	vi.noteAdvertPrioritySeq(seq, pri)
	vi.emitEvent()
	if !vi.suppressGARP.Load() {
		// Non-forced: a routine MASTER transition is rate-limited by the
		// 500ms dampener (the epoch dedup still guarantees one burst per
		// transition). Post-MAC-change reconcile uses the forced path.
		go vi.sendGARP(false)
	} else {
		slog.Info("vrrp: GARP suppressed (strict-vip-ownership)",
			"key", vi.key())
	}
	return true
}

// rearmForRetry re-arms the master-down timer after a failed Master promotion
// (VIP actuation failure in becomeMaster reverted us to BACKUP) so the election
// retries on the next master-down horizon instead of leaving the instance idle.
// Used by the run-loop's becomeMaster call sites (#5082).
func (vi *vrrpInstance) rearmForRetry(masterDownTimer *time.Timer) {
	stopAndDrainTimer(masterDownTimer)
	vi.armMasterDownTimer(masterDownTimer)
}

// becomeBackup transitions to Backup state after removing the VIPs. Holding
// vipMu across removal and publication prevents ReconcileVIP from re-adding a
// VIP in the gap between those operations. It settles every armed resign
// barrier with the removal outcome.
func (vi *vrrpInstance) becomeBackup(masterDownTimer, advertTimer *time.Timer) error {
	removeErr := vi.becomeBackupNoResignAck(masterDownTimer, advertTimer)
	// #6177 item 1: a waiter observes the completed VIP removal, not merely
	// "resignation signalled + priority 0".
	vi.notifyResigned(removeErr)
	return removeErr
}

// becomeBackupNoResignAck is becomeBackup without settling the armed resign
// barriers. The forced-resign arm uses it so it can settle them only after its
// priority-0 burst is on the wire (#18716): a barrier waiter (the daemon) may
// then remove the stable router link-local, which is this node's IPv6 advert
// source and the master source the peer learned. Removing it before the burst
// would send the burst from a deleted address, or from a source the peer's
// #16018 gate drops as unknown.
func (vi *vrrpInstance) becomeBackupNoResignAck(masterDownTimer, advertTimer *time.Timer) error {
	slog.Info("vrrp: transitioning to BACKUP",
		"key", vi.key())
	vi.vipMu.Lock()
	vi.clearReconcileRepairDebtLocked()
	removeErr := vi.removeVIPsLocked(nil)
	vi.setState(StateBackup)
	vi.vipMu.Unlock()
	// #15213 A25-06: the VIPs are now off the wire, so the stashed
	// resigning priority may take effect. Until this point cfg.Priority
	// kept the pre-resign value and routine adverts never carried 0.
	vi.applyPendingResign()
	vi.surfaceStaleVIP(removeErr, "becomeBackup")
	advertTimer.Stop()
	vi.armMasterDownTimer(masterDownTimer)
	// A MASTER stepping down to a worthy higher/tie-break master begins a
	// fresh BACKUP tenure with no pending resign decision — clear the
	// one-shot preempt-hold bypass so a stale flag from an earlier resign
	// cannot leak into the next masterDownTimer expiry (#2850).
	vi.mu.Lock()
	vi.skipNextPreemptHold = false
	vi.mu.Unlock()
	// #17842: the just-ended MASTER tenure invalidates any already-queued
	// one-shot preempt kick/force, exactly as MASTER entry does. Otherwise
	// a pending token could fire in the first stepBackup of the tenure
	// peer-demotion just started (force would bypass the priority gate
	// against the very master that demoted us).
	vi.discardPendingPreemptNow()
	vi.emitEvent()
	return removeErr
}

// errForcedResignIncomplete is the resign verdict when a forced resignation
// exits before becomeBackupNoResignAck returned (a panic): nothing proves the
// VIPs are off.
var errForcedResignIncomplete = errors.New("vrrp: forced resignation did not complete")

// resignWithBurst is the forced-resign arm: remove the VIPs and publish BACKUP,
// then send the three priority-0 adverts the peer takes over on, then settle
// the armed resign barriers (#18716). Settling after the burst means a barrier
// waiter (the daemon) may remove the stable router link-local, the burst's IPv6
// source, without stripping it from the burst.
//
// The settle is deferred, so it runs on EVERY exit: a failed VIP removal (no
// burst, the removal error), a send failure (sendAdvert only logs it; the VIPs
// are off, so nil), or a panic while sending (nil, the VIPs are off) or while
// removing (errForcedResignIncomplete). A waiter can never be left hanging on
// a resign that ended.
func (vi *vrrpInstance) resignWithBurst(masterDownTimer, advertTimer *time.Timer) {
	err := errForcedResignIncomplete
	defer func() { vi.notifyResigned(err) }()
	err = vi.becomeBackupNoResignAck(masterDownTimer, advertTimer)
	if err != nil {
		// A failed removal is surfaced by becomeBackupNoResignAck and
		// deliberately sends no priority zero.
		return
	}
	for range 3 {
		vi.sendAdvert(0)
	}
}
