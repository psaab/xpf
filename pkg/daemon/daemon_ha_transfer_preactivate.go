package daemon

// Make-before-break transfer pre-activation, daemon side (#18559). The
// mechanism and its invariants are documented with the overlay in
// pkg/dataplane/userspace/manager_ha_preactivate.go; this file only decides
// which RGs qualify and sequences the route republish before the helper
// publish, mirroring the promotion path (#16270).

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

// transferPreActivateTTL bounds a pre-activation that is never released (a
// bug, or a requester that stalls inside the request). A normal transfer
// releases it within about a second; the owner's request-ACK timeout is 20s,
// so a barrier slower than this TTL simply falls back to break-before-make.
// It also bounds how long both helpers can forward the RG at once.
const transferPreActivateTTL = 5 * time.Second

// transferPreActivator is the userspace dataplane surface the hook drives.
type transferPreActivator interface {
	BeginTransferPreActivation(rgIDs []int, until time.Time) uint64
	PublishTransferPreActivation(rgIDs []int, epoch uint64) error
	EndTransferPreActivation(rgIDs []int) (bool, error)
}

var errTransferPreActivationUnsupported = errors.New("dataplane has no transfer pre-activation")

// transferPreActivateLockWait bounds how long the pre-activation waits for
// applySem before it gives up and lets the transfer run break-before-make
// (#18569). The request has not been sent yet, so this wait is added to the
// operator's failover command; a commit in flight may hold the semaphore for
// seconds, and an apply that is stuck would otherwise hang the request.
//
// COUPLED to the pkg/nftables host-input overlay readback (#18721, #18758).
// That readback runs under applySem and is exactly one pass (no retries). Its
// worst case is the two readbacks reconcileIpsecHostInputFence can make in one
// hold, at the 168 ms measured-maximum pass (canonical HA config, loadavg ~40),
// and it must leave this wait 100 ms of headroom: 2 x 168 + 100 = 436 < 500.
// That 100 ms headroom also covers the reconcile hold's two InstallHostInbound
// commits and spec rendering, which were not measured in the #18721 loadavg ~40
// readback pass (#18758). TestOverlayReadbackFitsTransferPreActivateWait18721
// enforces it, so lowering this wait fails the test.
const transferPreActivateLockWait = 500 * time.Millisecond

var errTransferPreActivationLockBusy = errors.New("apply semaphore busy")

var errTransferPreActivationElectionHold = errors.New("transfer pre-activation refused: node-wide election hold active")

// transferPreActivationHeld reports whether a node-wide election hold
// (cluster kernel-upgrade hold, #16016 election hold, or a mirrored per-RG
// rgStateMachine kernel-upgrade hold) forbids opening local forwarding for
// rgIDs (#19490, #1930 INC-2 defense in depth). Safe to call without applySem
// or cluster.mu.
func (d *Daemon) transferPreActivationHeld(rgIDs []int) bool {
	if d.cluster != nil && (d.cluster.KernelUpgradeHeld() || d.cluster.ElectionHoldActive()) {
		return true
	}
	for _, rgID := range rgIDs {
		if rgID <= 0 {
			continue
		}
		if s := d.lookupRGState(rgID); s != nil && s.KernelUpgradeHeld() {
			return true
		}
	}
	return false
}

// transferPreActivationEligible filters rgIDs to the RGs that may open early.
// Strict VIP ownership (#104) exists to forbid a dual-active window, so it
// keeps the old sequence.
func (d *Daemon) transferPreActivationEligible(rgIDs []int) []int {
	out := make([]int, 0, len(rgIDs))
	for _, rgID := range rgIDs {
		if rgID <= 0 {
			continue
		}
		if d.getOrCreateRGState(rgID).IsStrictVIPOwnership() {
			continue
		}
		out = append(out, rgID)
	}
	return out
}

// beginTransferPreActivation is the cluster Manager's transfer pre-activate
// hook. It runs on the requesting node before the request is sent.
func (d *Daemon) beginTransferPreActivation(rgIDs []int) error {
	pre, ok := d.dataplane().(transferPreActivator)
	if !ok || pre == nil {
		return errTransferPreActivationUnsupported
	}
	if d.transferPreActivationHeld(rgIDs) {
		return errTransferPreActivationElectionHold
	}
	ids := d.transferPreActivationEligible(rgIDs)
	if len(ids) == 0 {
		return nil
	}
	// #18569: the applySem wait is bounded, and the TTL starts once the lock
	// is held. An unbounded wait under the daemon-lifetime context hung the
	// failover request behind a stuck apply, and a wait longer than the TTL
	// published an overlay that had already expired (make-before-break lost
	// with no log line).
	var epoch uint64
	if err := func() error {
		if !d.hasApplyLock() {
			if d.transferPreActivationHeld(ids) {
				return errTransferPreActivationElectionHold
			}
			epoch = pre.BeginTransferPreActivation(ids, time.Now().Add(transferPreActivateTTL))
			return d.preActivationRoutesPublished()
		}
		if d.testBeforeTransferPreActivateAcquire != nil {
			d.testBeforeTransferPreActivateAcquire()
		}
		ctx, cancel := context.WithTimeout(d.applyCancelCtx(), transferPreActivateLockWait)
		permit, err := d.acquireApplyForRequest(ctx, false)
		cancel()
		if err != nil {
			slog.Warn("cluster: transfer pre-activation skipped, apply semaphore busy; the transfer runs break-before-make",
				"rgs", ids, "wait", transferPreActivateLockWait, "err", err)
			return errTransferPreActivationLockBusy
		}
		defer permit.Release()
		if d.transferPreActivationHeld(ids) {
			return errTransferPreActivationElectionHold
		}
		epoch = pre.BeginTransferPreActivation(ids, time.Now().Add(transferPreActivateTTL))
		// Routes first: the connected prefixes of the RG must be in the
		// helper FIB before its forwarding opens, or the first redirected
		// packet resolves to the cluster terminal (#16270).
		// republishConnectedRG reads the overlay just marked.
		return d.preActivationRoutesPublished()
	}(); err != nil {
		return err
	}
	if d.transferPreActivationHeld(ids) {
		d.endTransferPreActivation(ids)
		return errTransferPreActivationElectionHold
	}
	// #19167: this call is what lets the helper see the RGs active, so it
	// must stay after the successful republish above. It is refused if the
	// helper was reset or replaced since the Begin (fold 1): the routes may
	// have gone to a helper that no longer exists. The cluster's release then
	// runs and the transfer falls back to break-before-make.
	if err := pre.PublishTransferPreActivation(ids, epoch); err != nil {
		return err
	}
	slog.Info("cluster: transfer pre-activation opened local forwarding", "rgs", ids)
	return nil
}

// endTransferPreActivation is the matching release. After a successful
// transfer the promotion already superseded the overlay and this is free.
// After a failed one the helper is told the cluster truth again, and the
// connected prefixes the pre-activation published are withdrawn.
func (d *Daemon) endTransferPreActivation(rgIDs []int) {
	pre, ok := d.dataplane().(transferPreActivator)
	if !ok || pre == nil {
		return
	}
	reverted, err := pre.EndTransferPreActivation(rgIDs)
	if err != nil {
		slog.Warn("cluster: transfer pre-activation release failed; status poll retries",
			"rgs", rgIDs, "err", err)
	}
	if reverted {
		slog.Info("cluster: transfer pre-activation released without promotion", "rgs", rgIDs)
		d.scheduleConnectedRGRepublish("transfer-preactivate-release")
	}
}

// preActivationRoutesPublished runs the connected-RG republish for a transfer
// pre-activation and reports whether the helper now holds the routes (#19167
// review): published, or unchanged against the current helper's last
// publication. A SKIPPED republish (resetting, no config, no overlay
// publisher) published nothing, so it must not open forwarding either.
func (d *Daemon) preActivationRoutesPublished() error {
	switch outcome := d.republishConnectedRGOutcome("transfer-preactivate"); outcome {
	case connectedRGRepublished, connectedRGRepublishUnchanged:
		return nil
	case connectedRGRepublishSkipped:
		return errors.New("connected-route republish published nothing (daemon resetting, no active config, or no route publisher); transfer pre-activation aborted")
	default:
		return errors.New("connected-route republish failed; transfer pre-activation aborted")
	}
}
