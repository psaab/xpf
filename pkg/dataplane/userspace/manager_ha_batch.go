package userspace

import (
	"log/slog"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

// UpdateRGsActive applies one or more redundancy-group forwarding-active
// transitions under a single m.mu -> sessionMu hold and publishes the full
// updated HA inventory in ONE update_ha_state IPC to the helper (#18641).
//
// Preserves every invariant of UpdateRGActive:
//   - pending demotions are published before taking m.mu so watchdog ticks
//     cannot renew an old Active snapshot;
//   - BPF rg_active writes and #19093 boundary marks happen under m.mu +
//     sessionMu before the helper IPC so status polling cannot eat the delta;
//   - #18559 transfer pre-activation overlays are superseded per RG;
//   - #457 rgTransitionInFlight is set only when at least one RG activates;
//   - #19103 haActiveUntil deadlines travel into the control queue;
//   - #10034 full-inventory ACK clears pendingHAStateReplay and updates the
//     watchdog IPC throttle baseline.
func (m *Manager) UpdateRGsActive(updates []dataplane.RGActiveUpdate) error {
	if len(updates) == 0 {
		return nil
	}

	// Publish pending demotions before waiting for m.mu so watchdog ticks
	// blocked by another manager operation cannot renew an old Active snapshot.
	var pendingDemotions []int
	for _, u := range updates {
		if !u.Active {
			m.haWatchdogPendingDemotions.add(u.RGID)
			pendingDemotions = append(pendingDemotions, u.RGID)
		}
	}
	finishPendingDemotions := func() {
		for _, rgID := range pendingDemotions {
			m.haWatchdogPendingDemotions.done(rgID)
		}
		pendingDemotions = nil
	}
	defer finishPendingDemotions()

	m.mu.Lock()
	defer m.mu.Unlock()

	type rgTransitionLog struct {
		rgID   int
		active bool
	}

	// Serialize the ownership linearization with the watchdog's final intent
	// fence (canonical m.mu -> sessionMu order).
	m.sessionMu.Lock()
	if m.haRGActiveSessionHoldHook != nil {
		m.haRGActiveSessionHoldHook()
	}
	var updateRGActive func(int, bool) error
	if m.haRGActiveMapWrite != nil {
		updateRGActive = m.haRGActiveMapWrite
	} else {
		updateRGActive = m.bpfShim.UpdateRGActive
	}

	var transitions []rgTransitionLog
	anyTransition := false
	finalActiveByRG := make(map[int]bool, len(updates))
	for _, u := range updates {
		if err := updateRGActive(u.RGID, u.Active); err != nil {
			// Preserve consistency for any earlier RGs in this batch whose BPF
			// map writes already landed before returning the error.
			if anyTransition {
				m.haWatchdogIntentGen.Add(1)
			}
			if len(finalActiveByRG) > 0 {
				m.publishHAWatchdogSnapshotLocked()
			}
			m.sessionMu.Unlock()
			for _, tr := range transitions {
				slog.Info("userspace: RG state updated (helper stays in control)",
					"rg", tr.rgID, "active", tr.active)
			}
			return err
		}
		// #19093: the write landed, so slot u.RGID now holds THIS process's
		// value. Mark inside the same m.mu+sessionMu hold.
		m.markRGActiveWrittenLocked(u.RGID)
		if m.haRGActiveAfterMapWriteHook != nil {
			m.haRGActiveAfterMapWriteHook()
		}

		prior, known := m.haGroups[u.RGID]
		// #18559: a real promotion or demotion supersedes a transfer
		// pre-activation for this RG.
		m.supersedeTransferPreActiveLocked(u.RGID, prior, known, u.Active)
		group := prior
		group.RGID = u.RGID
		group.Active = u.Active
		m.haGroups[u.RGID] = group
		finalActiveByRG[u.RGID] = u.Active
		if !known || prior.Active != u.Active {
			anyTransition = true
			transitions = append(transitions, rgTransitionLog{rgID: u.RGID, active: u.Active})
		}
	}
	if anyTransition {
		m.haWatchdogIntentGen.Add(1)
	}
	// #20178: once this node becomes forwarding-active (master) for any RG,
	// standby-era PBA imports are no longer authoritative; clear the cached
	// standby snapshot immediately so a later helper crash/restart never
	// replays old subscriber leases into a fresh empty allocator grid.
	if m.hasActiveRGMasterLocked() {
		m.clearStandbyPBASyncCacheLocked()
	}
	// Keep the degraded path suppressed until the matching snapshot is ready.
	m.publishHAWatchdogSnapshotLocked()
	finishPendingDemotions()
	m.sessionMu.Unlock()

	for _, tr := range transitions {
		slog.Info("userspace: RG state updated (helper stays in control)",
			"rg", tr.rgID, "active", tr.active)
	}

	// Only suppress ctrl during ACTIVATION transitions (#457). During pure
	// demotion, ctrl stays enabled so other active RGs keep forwarding.
	anyActive := false
	for _, active := range finalActiveByRG {
		if active {
			anyActive = true
			break
		}
	}
	if anyActive {
		m.rgTransitionInFlight.Store(true)
		defer m.rgTransitionInFlight.Store(false)
	}

	// #20724: ensure any cached peer GRE TX sequence watermarks reach the
	// current helper generation BEFORE batched update_ha_state activates RGs.
	m.replayPendingGreTxSeqsLocked()
	// #18559: other RGs may be pre-active for a transfer in flight.
	groups := m.effectiveHAGroupsLocked()
	var status ProcessStatus
	req := ControlRequest{
		Type: "update_ha_state",
		HAState: &HAStateUpdateRequest{
			Groups: groups,
		},
		haActiveUntil: m.haWatchdogDeadlinesLocked(groups), // #19103 fold 2
	}
	for _, g := range groups {
		if g.RGID >= 0 && g.RGID <= 3 {
			slog.Debug("userspace: syncHAState sending", "rg", g.RGID, "active", g.Active, "watchdog", g.WatchdogTimestamp)
		}
	}
	if err := m.requestLocked(req, &status); err != nil {
		return err
	}
	// #10034: full-inventory ACK through the same contract as syncHAStateLocked.
	m.pendingHAStateReplay = false
	groups = req.HAState.Groups // what was SENT, after the queue's re-expiry
	m.adoptHelperInventoryLocked(groups)
	m.publishHAWatchdogSnapshotLocked()
	if anyActive {
		// The helper has already acknowledged the RG activation update.
		// Clear the transition guard before applying the returned status so
		// the acked activation does not force one global ctrl-disabled cycle.
		m.rgTransitionInFlight.Store(false)
	}
	m.lastRGActivateTime = time.Now()
	m.liveTrack.noteRGActivate(m.lastRGActivateTime)
	// Record the throttle baseline so UpdateHAWatchdog does not immediately
	// re-fire a redundant update_ha_state right after failover.
	m.markHAWatchdogIPCSyncedLocked()
	if err := m.applyHelperStatusLocked(&status); err != nil {
		return err
	}
	return nil
}
