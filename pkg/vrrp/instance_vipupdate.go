package vrrp

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// In-place VIP-set update (#10780).
//
// A commit that changes a RETH unit's address set used to rebuild the VRRP
// instance: UpdateInstances built a replacement and stopped the old one with
// vi.stop(). On a MASTER that teardown resigns — 3x priority-0 adverts plus
// VIP removal — so the peer takes over in ~1ms (handleBackupRx) and the RG
// bounces out and back (via preempt or the 2s posture reconcile) on an
// ordinary day-2 edit, with a dual-rg_active window (single-unit) or a
// split-RG window (multi-unit VLAN). updateVIPs applies the delta to the
// RUNNING instance instead: the MASTER arm is never stopped, no priority-0 is
// ever sent, and only the delta VIPs are actuated and announced.

// vipsSnapshot returns a deep copy of the instance's configured VIP set.
//
// The VIP set is MUTABLE: UpdateInstances applies address-set commits in
// place via updateVIPs instead of rebuilding the instance, so every reader
// outside the manager's m.mu critical section snapshots under vi.mu.RLock.
// The copy keeps advert construction, VIP actuation, GARP, and emitted events
// off a stable slice even if a commit swaps the configured set mid-read. Lock
// order is vipMu → mu (never the reverse): the low-level actuation helpers
// snapshot through here while holding vipMu, and updateVIPs takes vipMu
// before mu.
func (vi *vrrpInstance) vipsSnapshot() []string {
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	return append([]string(nil), vi.cfg.VirtualAddresses...)
}

// getAdvertCapacityErr reports whether the CURRENT configured VIP set can
// produce a legal VRRPv3 advertisement (#6779, #19453). Mu-guarded: updateVIPs
// and updateInterfaceMTU recompute it; becomeMaster consults it before
// claiming ownership.
func (vi *vrrpInstance) getAdvertCapacityErr() error {
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	return vi.advertCapacityErr
}

// getIfaceMTU returns the instance's cached interface L3 MTU (0 when unknown).
func (vi *vrrpInstance) getIfaceMTU() int {
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	return vi.ifaceMTU
}

// notifyMTUStateChange wakes run() non-blockingly after an out-of-band MTU
// demotion or capacity recovery (#19453).
func (vi *vrrpInstance) notifyMTUStateChange() {
	if vi.mtuStateCh == nil {
		return
	}
	select {
	case vi.mtuStateCh <- struct{}{}:
	default:
	}
}

// reconcileDemotedMasterTimers cleans up MASTER timers if an out-of-band
// capacity demotion transitioned this instance out of StateMaster while
// stepMaster was blocked in select (#19453). Returns true when no longer MASTER.
func (vi *vrrpInstance) reconcileDemotedMasterTimers(masterDownTimer, advertTimer *time.Timer) bool {
	if vi.getState() == StateMaster {
		return false
	}
	stopAndDrainTimer(advertTimer)
	stopAndDrainTimer(masterDownTimer)
	vi.armMasterDownTimer(masterDownTimer)
	return true
}

// reconcileMTUStateTimers handles an mtuStateCh wake in stepBackup: stops any
// lingering advertTimer and re-arms masterDownTimer so a recovered BACKUP
// re-enters election cleanly without wedging (#19453).
func (vi *vrrpInstance) reconcileMTUStateTimers(masterDownTimer, advertTimer *time.Timer) {
	stopAndDrainTimer(advertTimer)
	stopAndDrainTimer(masterDownTimer)
	vi.armMasterDownTimer(masterDownTimer)
}

// demoteMasterForCapacityLocked removes VIPs BEFORE publishing StateBackup
// (matching becomeBackupNoResignAck), applies any stashed resignation and
// discards one-shot preempt tokens, and wakes run() via mtuStateCh (#19453).
// Caller MUST hold vi.vipMu and NOT vi.mu.
func (vi *vrrpInstance) demoteMasterForCapacityLocked() error {
	vi.clearReconcileRepairDebtLocked()
	cleanupErr := vi.removeVIPsLocked(nil)
	vi.setState(StateBackup)
	vi.applyPendingResign()
	vi.mu.Lock()
	vi.skipNextPreemptHold = false
	vi.mu.Unlock()
	vi.discardPendingPreemptNow()
	vi.notifyMTUStateChange()
	return cleanupErr
}

// updateInterfaceMTU refreshes the cached interface L3 MTU and re-evaluates
// advert capacity (#19453). When a live MTU drop makes an active MASTER's VIP
// set exceed the unfragmented advert size, it demotes to BACKUP and withdraws
// VIPs fail-closed rather than emitting fragmented adverts that peers drop.
func (vi *vrrpInstance) updateInterfaceMTU(mtu int) error {
	if mtu <= 0 {
		return nil
	}
	vi.mu.RLock()
	same := vi.ifaceMTU == mtu
	existingErr := vi.advertCapacityErr
	stateNow := vi.state
	vi.mu.RUnlock()
	if same && !(existingErr != nil && stateNow == StateMaster) {
		return existingErr
	}

	vi.vipMu.Lock()
	vi.mu.Lock()
	vi.ifaceMTU = mtu
	prevErr := vi.advertCapacityErr
	capErr := checkAdvertCapacityForMTU(vi.cfg.VirtualAddresses, mtu)
	vi.advertCapacityErr = capErr
	state := vi.state
	vipCount := len(vi.cfg.VirtualAddresses)
	vi.mu.Unlock()

	var cleanupErr error
	if capErr != nil && state == StateMaster {
		cleanupErr = vi.demoteMasterForCapacityLocked()
	}
	vi.vipMu.Unlock()

	if capErr != nil {
		if prevErr == nil {
			slog.Error("vrrp: interface MTU change makes configured virtual addresses "+
				"exceed unfragmented advertisement size; refusing MASTER (fail-closed)",
				"key", vi.key(), "vip_count", vipCount, "mtu", mtu, "err", capErr)
		}
		if state == StateMaster {
			vi.surfaceStaleVIP(cleanupErr, "mtu-capacity-fail-closed")
			vi.emitEvent()
		}
	} else if prevErr != nil {
		// Capacity recovered after an MTU restore: wake stepBackup so
		// masterDownTimer re-arms cleanly (#19453).
		vi.notifyMTUStateChange()
	}
	return capErr
}

// vipSetDelta partitions a desired VIP set against the current one by parsed
// address and prefix identity. Added entries follow want order; removed entries
// follow old order. Textual spelling and order differences alone produce an
// empty delta, so they never touch the kernel or advance the GARP epoch.
func vipSetDelta(old, want []string) (added, removed []string) {
	oldSet := make(map[string]struct{}, len(old))
	for _, vip := range old {
		oldSet[config.VRRPVIPIdentity(vip)] = struct{}{}
	}
	wantSet := make(map[string]struct{}, len(want))
	for _, vip := range want {
		wantSet[config.VRRPVIPIdentity(vip)] = struct{}{}
	}
	seenAdded := make(map[string]struct{}, len(want))
	for _, vip := range want {
		id := config.VRRPVIPIdentity(vip)
		if _, ok := oldSet[id]; !ok {
			if _, seen := seenAdded[id]; !seen {
				added = append(added, vip)
				seenAdded[id] = struct{}{}
			}
		}
	}
	seenRemoved := make(map[string]struct{}, len(old))
	for _, vip := range old {
		id := config.VRRPVIPIdentity(vip)
		if _, ok := wantSet[id]; !ok {
			if _, seen := seenRemoved[id]; !seen {
				removed = append(removed, vip)
				seenRemoved[id] = struct{}{}
			}
		}
	}
	return added, removed
}

// updateVIPs applies a new VIP set to a RUNNING instance without restarting
// it. Called on the manager goroutine (which holds m.mu) from the in-place
// arm of UpdateInstances. The instance keeps its sockets, its timers, and its
// state: a MASTER stays MASTER throughout, so no priority-0 resignation and
// no takeover window.
//
//   - MASTER: normally add the added VIPs first, then remove the removed VIPs.
//     If the old+added union exceeds advert capacity, remove first and defer
//     additions until every removal succeeds; a failed delete therefore leaves
//     the old legal set rather than an unadvertisable union. Then announce the
//     stored set; GARP/NA is normally limited to newly added VIPs, but any
//     still-current VIP whose synchronous first frame was interrupted by an
//     older epoch is carried forward. A pure-add with no pending send remains
//     added-only. Membership changes advance the burst epoch, invalidating
//     callbacks for withdrawn addresses — and the epoch is fenced BEFORE the
//     first netlink delete, so a detached follow-up cannot re-announce a VIP
//     mid-withdrawal.
//   - BACKUP (or INIT): added VIPs need no actuation (promotion adds the stored
//     set); removed VIPs are swept best-effort in case a stale address lingers.
//     If a failed removal would make the stored union over-capacity, defer the
//     new set until removal succeeds.
//
// Failure semantics are kernel-truth (#5082 fail-closed doctrine): a VIP
// whose add failed or was deferred is EXCLUDED from the stored set, and a VIP
// whose remove failed is KEPT (it remains on the wire). The next ~2s reconcile
// observes desired != stored and retries. Incomplete deltas are surfaced on
// the instance and gate RGVRRPReady until a successful retry.
//
// Locking: vipMu is held across the state read, the delta actuation, and the
// snapshot swap, so a demotion either completes fully before this section (we
// see BACKUP and add nothing) or after it (it removes the new configured
// set). Socket I/O (advert, GARP) and the state event run AFTER the unlock,
// matching becomeMaster.
func (vi *vrrpInstance) updateVIPs(desired []string) error {
	return vi.updateVIPsWithMTU(desired, 0)
}

func (vi *vrrpInstance) updateVIPsWithMTU(desired []string, newMTU int) error {
	want := config.DedupeVRRPVIPs(append([]string(nil), desired...))

	vi.vipMu.Lock()

	vi.mu.Lock()
	old := append([]string(nil), vi.cfg.VirtualAddresses...)
	state := vi.state
	gen := vi.ownerGen.Load()
	if newMTU > 0 {
		vi.ifaceMTU = newMTU
	}
	mtu := vi.ifaceMTU
	vi.mu.Unlock()

	added, removed := vipSetDelta(old, want)
	if len(added) == 0 && len(removed) == 0 {
		// Canonical-equivalent spellings, duplicate aliases, or order-only
		// changes need no netlink churn or new epoch. Keep canonical pending
		// identities bounded to current membership so in-flight completions
		// survive representation changes.
		vi.pendingGARPForSetLocked(want, nil, false)
		vi.mu.Lock()
		if !vipsEqual(old, want) {
			vi.cfg.VirtualAddresses = want
		}
		// A dedupe or MTU change can alter capacity without changing
		// vipSetDelta. Recompute capacity and demote fail-closed if invalid.
		prevErr := vi.advertCapacityErr
		capErr := checkAdvertCapacityForMTU(want, mtu)
		vi.advertCapacityErr = capErr
		if capErr == nil {
			vi.vipUpdateDiverged.Store(false)
		} else {
			vi.vipUpdateDiverged.Store(true)
		}
		curState := vi.state
		vi.mu.Unlock()
		vi.pruneReconcileRepairDebtLocked(want, nil)

		var capCleanupErr error
		if capErr != nil && curState == StateMaster {
			capCleanupErr = vi.demoteMasterForCapacityLocked()
		}
		vi.vipMu.Unlock()

		if capErr != nil {
			slog.Error("vrrp: virtual addresses cannot produce an unfragmented "+
				"advertisement; refusing MASTER ownership and withdrawing VIPs",
				"key", vi.key(), "vip_count", len(want), "mtu", mtu, "err", capErr)
			if curState == StateMaster {
				vi.surfaceStaleVIP(capCleanupErr, "update-capacity-fail-closed")
			}
		} else if prevErr != nil {
			vi.notifyMTUStateChange()
		}
		vi.emitEvent()
		if capErr != nil || capCleanupErr != nil {
			return fmt.Errorf("vrrp: VIP set update capacity failure on %s: capacity_err=%v cleanup_err=%v",
				vi.key(), capErr, capCleanupErr)
		}
		return nil
	}

	// If the old+added union cannot fit on the wire, delete first. A failed
	// removal then leaves a legal subset of the old set and defers additions;
	// no address-owning MASTER is published with an over-capacity union.
	union := make([]string, 0, len(old)+len(added))
	union = append(union, old...)
	union = append(union, added...)
	deleteFirst := checkAdvertCapacityForMTU(union, mtu) != nil

	var addRes vipActuationResult
	var removeErr error
	var removedFailed map[string]struct{}
	// F1 residual fence: detached burst callbacks validate StateMaster,
	// ownerGen, and garpEpoch WITHOUT vipMu (sendGARPFor), while this update
	// holds vipMu across all netlink deletes. Advancing the epoch only after
	// the deletes (post-publish) leaves a window where a deleted VIP's
	// callback still sees the old epoch and emits follow-ups while later
	// deletes are pending. Fence before the first delete instead: under the
	// already-held vipMu, so no in-flight callback can announce a VIP once
	// its withdrawal has begun. Gated on MASTER with pending removals —
	// BACKUP callbacks are already invalid via the state check, and add-only
	// updates keep their single post-publish bump. Single bump total: when
	// fenced, post-publish reuses this epoch instead of bumping again.
	withdrawalFenced := false
	fenceWithdrawals := func() {
		if !withdrawalFenced && state == StateMaster && len(removed) > 0 {
			vi.garpEpoch.Add(1)
			withdrawalFenced = true
		}
	}
	remove := func() {
		if len(removed) == 0 {
			return
		}
		fenceWithdrawals()
		failed, err := vi.removeVIPsResultLocked(removed)
		removeErr = err
		if len(failed) > 0 {
			removedFailed = make(map[string]struct{}, len(failed))
			for _, vip := range failed {
				removedFailed[vip] = struct{}{}
			}
		}
	}
	add := func() {
		if state == StateMaster && len(added) > 0 {
			addRes = vi.addVIPsListLocked(added)
		}
	}
	if deleteFirst {
		remove()
		if len(removed) > 0 && removeErr == nil {
			add()
		} else if len(added) > 0 {
			// These additions were not attempted. Mark them unapplied so the
			// stored kernel-truth set remains within the old legal capacity.
			addRes.failed = append(addRes.failed, added...)
		}
	} else {
		add()
		remove()
	}

	// Build the stored set in want order, minus failed/deferred adds, plus
	// failed removes (kept: still on the wire). On BACKUP, added VIPs are
	// configured but not actuated unless an over-capacity failed removal
	// requires deferring them to keep the stored set advertisable.
	// Exclude every spelling of a failed binary address from kernel truth.
	failedAdd := make(map[string]struct{}, len(addRes.failed))
	for _, vip := range addRes.failed {
		failedAdd[config.VRRPVIPIdentity(vip)] = struct{}{}
	}
	var addedOK []string
	if state == StateMaster {
		for _, vip := range added {
			if _, bad := failedAdd[config.VRRPVIPIdentity(vip)]; !bad {
				addedOK = append(addedOK, vip)
			}
		}
	}
	vi.mu.Lock()
	newSet := make([]string, 0, len(want)+len(removedFailed))
	for _, vip := range want {
		if _, bad := failedAdd[config.VRRPVIPIdentity(vip)]; !bad {
			newSet = append(newSet, vip)
		}
	}
	for _, vip := range removed {
		if _, bad := removedFailed[vip]; bad {
			newSet = append(newSet, vip)
		}
	}
	vi.cfg.VirtualAddresses = newSet
	prevCapErr := vi.advertCapacityErr
	capErr := checkAdvertCapacityForMTU(newSet, mtu)
	vi.advertCapacityErr = capErr
	addedSet, removedSet := vipSetDelta(old, newSet)
	updateGarpEpoch := vi.garpEpoch.Load()
	if !withdrawalFenced && (len(addedSet) > 0 || len(removedSet) > 0) {
		updateGarpEpoch = vi.garpEpoch.Add(1)
	}
	// When withdrawalFenced, the pre-delete bump already names the new VIP
	// membership (one bump total, no second post-publish bump), so the
	// pending-survivor/new-addition send below validates against the fenced epoch.
	// If every removal failed the stored set equals the old set yet the epoch
	// still advanced — intentional: withdrawal was attempted, so prior
	// callbacks must not continue announcing through the retry window.
	actuationIncomplete := len(addRes.failed) > 0 || addRes.linkErr != nil || removeErr != nil
	if actuationIncomplete || capErr != nil {
		vi.vipUpdateFailures.Add(1)
		vi.vipUpdateDiverged.Store(true)
	} else {
		vi.vipUpdateDiverged.Store(false)
	}
	curState := vi.state
	curGen := vi.ownerGen.Load()
	vi.mu.Unlock()

	var capCleanupErr error
	if capErr != nil && state == StateMaster {
		// Defensive fail-closed path. The capacity-aware ordering above keeps
		// every validated old/new transition legal, but a future bypass must
		// never leave an address-owning MASTER that cannot serialize adverts.
		capCleanupErr = vi.demoteMasterForCapacityLocked()
		curState = vi.getState()
		curGen = vi.ownerGen.Load()
	}

	announce := state == StateMaster && capErr == nil
	if announce && (curState != StateMaster || curGen != gen) {
		// #9509 rationale, same as the superseded-reconcile path: the only
		// transition that can supersede an update holding vipMu is
		// becomeBackup, which removes the full configured set behind this
		// rollback — so a failed rollback here is logged, not surfaced.
		if rbErr := vi.removeVIPsLocked(addedOK); rbErr != nil {
			slog.Warn("vrrp: VIP set update superseded by demotion; rollback incomplete, covered by becomeBackup sweep",
				"key", vi.key(), "rolled_back", addedOK, "rollback_err", rbErr)
		} else {
			slog.Info("vrrp: VIP set update superseded by demotion; rolled back added VIPs, announcement suppressed",
				"key", vi.key(), "rolled_back", addedOK)
		}
		announce = false
	}
	vi.pruneReconcileRepairDebtLocked(newSet, addedOK)
	announcementVIPs := vi.pendingGARPForSetLocked(newSet, addedOK, announce)
	vi.vipMu.Unlock()

	if capErr != nil {
		slog.Error("vrrp: updated virtual addresses cannot produce a legal "+
			"advertisement; refusing MASTER ownership and withdrawing VIPs",
			"key", vi.key(), "vip_count", len(newSet), "err", capErr)
		if state == StateMaster {
			vi.surfaceStaleVIP(capCleanupErr, "update-capacity-fail-closed")
		}
	} else if prevCapErr != nil {
		vi.notifyMTUStateChange()
	}

	// A new VIP can coincide with the cached advert source (e.g. the VIP
	// set grows over the former primary): re-resolve the send source and
	// the self-check sets against the new exclusion set now, rather than
	// waiting for the addr-watcher's async event, so the immediate advert
	// below already leaves from a valid non-VIP source.
	vi.reresolveLocalAddrs()

	// Announce only for a surviving MASTER tenure: re-check state after the
	// unlock so a demotion that completed behind us suppresses the
	// announcement. The residual check-to-send window matches becomeMaster's
	// inherent exposure (one stale advert/GARP at most, superseded by the
	// demotion's own resignation).
	if announce && vi.getState() == StateMaster {
		// #15929 gap 2: the announce's priority is baselined to the
		// SENT value (noteAdvertPriority below), so a later priority
		// revert reads as a delta and the MASTER consumer corrects it.
		// The INTERVAL is deliberately NOT baselined: this path does
		// not reset advertTimer, so claiming it was armed under this
		// cfg would suppress a needed re-arm (#15922 round-2 review).
		// The queued config token remains for stepMaster to advertise
		// and re-arm at final cfg.
		sentPriority := vi.getPriority()
		seq := vi.sendSeqNow()
		vi.sendAdvert(sentPriority)
		vi.noteAdvertPrioritySeq(seq, sentPriority)
		if len(announcementVIPs) > 0 && !vi.suppressGARP.Load() {
			// Carry only still-current VIPs whose prior synchronous first
			// frame was interrupted by the membership epoch change, plus
			// new additions. Already-announced survivors stay quiet.
			vi.sendGARPFor(announcementVIPs, updateGarpEpoch, gen, true)
		}
	}
	vi.emitEvent()

	if actuationIncomplete || capErr != nil || capCleanupErr != nil {
		return fmt.Errorf("vrrp: VIP set update incomplete on %s: %d/%d adds failed/deferred (link_err=%v) remove_err=%v capacity_err=%v cleanup_err=%v; stored set holds kernel truth, reconcile will retry",
			vi.key(), len(addRes.failed), len(added), addRes.linkErr, removeErr, capErr, capCleanupErr)
	}
	return nil
}
