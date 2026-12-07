package cluster

// upgrade_drain.go fences the operator-facing "in-service upgrade" (ISSU)
// drain report on an OBSERVED peer handoff instead of on desired state alone
// (#5039). ForceSecondary (failover.go) only mutates desired manager state and
// enqueues a droppable election event — the real demotion / VRRP resignation /
// VIP handoff happens asynchronously and can lag or be dropped. The ISSU
// command must therefore never certify "traffic drained — you may stop this
// node" straight off ForceSecondary's return; it waits (bounded) to see the
// peer actually take over, and otherwise warns and withholds the stop
// instruction. The observer + the honest report live together here so the
// "message fenced on applied+acked state, not on a heartbeat" invariant is
// answerable by reading one file.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"
)

// ErrPeerNotTakeoverReady is returned by ForceSecondary when the peer cannot
// safely hold or take over at least one active redundancy group (missing from
// the peer's heartbeat, stale peer heartbeat or expired echo lease, peer weight
// <= 0, non-eligible peer wire state such as disabled/lost/secondary-hold, or
// peer takeoverReady == false) (#19451).
var ErrPeerNotTakeoverReady = errors.New("peer is not ready to take over redundancy group")

// forcedSecondaryPriorPin snapshots any pre-drain operator ManualFailover or
// committed-transfer role pin on an RG right before ForceSecondary installs
// the weight-0 drain pin (#19451). RollbackForcedSecondaryGen restores it when
// rolling back an unconfirmed drain so a pre-existing operator decision is
// never wiped (which under Preempt: true would yank an already-moved RG back
// to this node).
type forcedSecondaryPriorPin struct {
	manualFailover           bool
	manualFailoverAt         time.Time
	state                    NodeState
	transferCommitRolePinned bool
	transferCommitRole       NodeState
}

// peerHeartbeatFreshForDrainLocked reports under m.mu (read or write) whether
// the latest peer heartbeat is within liveHeartbeatTimingLocked()
// interval*threshold. Shared by peerReadyForForceSecondaryLocked and HAState
// so pre-demotion admission and typed status agree on peer freshness (#19451,
// #19396).
func (m *Manager) peerHeartbeatFreshForDrainLocked(now time.Time) (bool, time.Duration, time.Duration) {
	interval, threshold := m.liveHeartbeatTimingLocked()
	limit := interval * time.Duration(threshold)
	if limit <= 0 {
		limit = DefaultHeartbeatInterval * DefaultHeartbeatThreshold
	}
	if m.hbReceiver != nil && m.lastPeerHeartbeatAt.IsZero() {
		return false, 0, limit
	}
	if !m.lastPeerHeartbeatAt.IsZero() {
		if age := now.Sub(m.lastPeerHeartbeatAt); age > limit {
			return false, age, limit
		}
	}
	return true, 0, limit
}

// peerHasFailedMonitorLocked reports under m.mu (read or write) whether the
// peer's latest heartbeat reported any failed monitor (interface down,
// member-shim debt, or planned-shutdown resign) for rgID (#19396).
func (m *Manager) peerHasFailedMonitorLocked(rgID int) bool {
	for _, mon := range m.peerMonitors {
		if !mon.Up && mon.RedundancyGroup == rgID {
			return true
		}
	}
	return false
}

// peerGroupTakeoverReadyAt computes whether a received PeerGroupState is ready
// to take over or serve cleanly at now, given heartbeat freshness and whether
// the peer has any failed monitors for the RG (#19396).
func peerGroupTakeoverReadyAt(pg PeerGroupState, hbFresh, monitorsClean bool, now time.Time) bool {
	if !hbFresh || !monitorsClean || !pg.takeoverReady || pg.Weight <= ArmFloorWeight {
		return false
	}
	effectiveState := pg.State
	if pg.StateOverriddenLocally {
		effectiveState = pg.wireState
	}
	if effectiveState != StateSecondary && effectiveState != StatePrimary {
		return false
	}
	if effectiveState != StatePrimary && !pg.heartbeatEchoLeaseUntil.IsZero() && !now.Before(pg.heartbeatEchoLeaseUntil) {
		return false
	}
	return true
}

// peerReadyForForceSecondaryLocked verifies under m.mu that the peer is fresh
// and can safely hold or take over every active redundancy group in ids before
// ForceSecondary pins this node to weight 0 / secondary (#19451, #19396).
//
// Admission and confirmation (upgradeHandoffComplete / HAState) share ONE
// unified policy so ForceSecondary never demotes local RGs into a peer state
// that WaitForUpgradeHandoff / DrainComplete would immediately reject:
//   - Freshness: peerHeartbeatFreshForDrainLocked(now) must hold.
//   - For every active RG, the peer must report the group with Weight above
//     ArmFloorWeight (rejecting weight 0 and the weight-1 arm-debt floor),
//     takeoverReady == true (rejecting unready/election-held secondaries and
//     #9452 DEGRADED primaries while permitting cleanly promoted healthy
//     primaries), and no failed peer monitors.
//   - Effective wire state (pg.wireState when StateOverriddenLocally is true,
//     else pg.State) must be StatePrimary or StateSecondary.
//   - For non-primary peer RGs, heartbeatEchoLeaseUntil must be unexpired when
//     echo leases are active.
func (m *Manager) peerReadyForForceSecondaryLocked(ids []int) error {
	now := time.Now()
	if fresh, age, limit := m.peerHeartbeatFreshForDrainLocked(now); !fresh {
		if age == 0 {
			return fmt.Errorf("%w: no peer heartbeat received yet", ErrPeerNotTakeoverReady)
		}
		return fmt.Errorf("%w: peer heartbeat is stale (age=%s, limit=%s)",
			ErrPeerNotTakeoverReady, age.Round(time.Millisecond), limit)
	}
	for _, rgID := range ids {
		pg, ok := m.peerGroups[rgID]
		if !ok {
			return fmt.Errorf("%w %d: group not reported in peer heartbeat", ErrPeerNotTakeoverReady, rgID)
		}
		if pg.Weight <= ArmFloorWeight {
			return fmt.Errorf("%w %d: peer weight is %d (<= arm floor %d)", ErrPeerNotTakeoverReady, rgID, pg.Weight, ArmFloorWeight)
		}
		effectiveState := pg.State
		if pg.StateOverriddenLocally {
			effectiveState = pg.wireState
		}
		if effectiveState != StatePrimary && effectiveState != StateSecondary {
			return fmt.Errorf("%w %d: peer state is %s", ErrPeerNotTakeoverReady, rgID, effectiveState)
		}
		if !pg.takeoverReady {
			return fmt.Errorf("%w %d: peer takeover-ready is false (state=%s weight=%d)", ErrPeerNotTakeoverReady, rgID, effectiveState, pg.Weight)
		}
		if m.peerHasFailedMonitorLocked(rgID) {
			return fmt.Errorf("%w %d: peer has failed monitor(s)", ErrPeerNotTakeoverReady, rgID)
		}
		if effectiveState != StatePrimary && !pg.heartbeatEchoLeaseUntil.IsZero() && !now.Before(pg.heartbeatEchoLeaseUntil) {
			return fmt.Errorf("%w %d: peer heartbeat echo lease expired", ErrPeerNotTakeoverReady, rgID)
		}
	}
	return nil
}

// RollbackForcedSecondary clears any active ISSU ForceSecondary drain pin
// regardless of generation (#19451). Callers that initiated the drain should
// prefer RollbackForcedSecondaryGen with the token returned by
// ForceSecondaryWithGen so a delayed timeout can never clear a newer drain.
func (m *Manager) RollbackForcedSecondary() error {
	return m.RollbackForcedSecondaryGen(0)
}

// RollbackForcedSecondaryGen atomically rolls back an active ISSU
// ForceSecondary drain pin under a single m.mu hold (#19451). When gen != 0,
// only RGs still pinned by that exact ForceSecondaryWithGen generation are
// touched, preventing a stale timeout/cancel from rolling back a newer drain.
// Unlike ResetAllFailover, it NEVER clears a node-global kernel-upgrade
// election hold (#15239/#19519). Any pre-drain operator ManualFailover hold
// or transferCommitRolePinned pin captured before the drain is restored
// (preserving already-pinned peer ownership even under Preempt: true) before
// running a single election pass across all RGs.
func (m *Manager) RollbackForcedSecondaryGen(gen uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]int, 0, len(m.groups))
	for id, rg := range m.groups {
		if !rg.forcedSecondary {
			continue
		}
		if gen != 0 && rg.forcedSecondaryGen != gen {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Ints(ids)
	var lastRG *RedundancyGroupState
	for _, id := range ids {
		rg := m.groups[id]
		prior := rg.forcedSecondaryPrior
		m.noteOperatorFailoverLocked(id)
		rg.clearForcedSecondary()
		rg.manualFailoverDemotedFromPrimary = false
		rg.clearDualActiveHold()
		m.clearRemoteTransferOutLeaseLocked(id)
		delete(m.ownerlessPriorHolds, id)
		m.failoverGen[id]++
		if prior != nil && prior.manualFailover {
			oldState := rg.State
			rg.ManualFailover = true
			rg.ManualFailoverAt = prior.manualFailoverAt
			rg.transferCommitRolePinned = prior.transferCommitRolePinned
			rg.transferCommitRole = prior.transferCommitRole
			if prior.state == StateSecondaryHold {
				m.setLocalRGStateLocked(rg, StateSecondaryHold)
				if oldState != rg.State {
					m.sendEvent(rg.GroupID, oldState, rg.State, "ISSU drain rolled back; prior manual hold restored")
				}
			}
		} else {
			rg.ManualFailover = false
			rg.ManualFailoverAt = time.Time{}
			if prior != nil && prior.transferCommitRolePinned {
				rg.transferCommitRolePinned = true
				rg.transferCommitRole = prior.transferCommitRole
			} else {
				rg.transferCommitRolePinned = false
			}
			m.releaseHeldUnmeasurableIPDebtsLocked(rg)
		}
		m.manualFailoverRestoreWeightLocked(rg)
		lastRG = rg
	}
	if lastRG != nil {
		// Single election pass after all matching RGs have had their pins
		// and debt-derived weights restored atomically under m.mu.
		m.recalcWeight(lastRG)
	}
	slog.Info("cluster: rolled back ISSU force-secondary drain pin", "gen", gen, "rgs", ids)
	return nil
}

// DefaultUpgradeHandoffTimeout bounds how long the ISSU command waits to
// observe that the peer has actually taken over primary ownership after
// ForceSecondary before it reports the outcome. Observed VRRP failover plus
// the heartbeat re-report of the peer's primary state completes in ~1-2s; 10s
// is a generous ceiling that still returns promptly when the handoff never
// happens (e.g. a dropped election event — the exact desired-vs-applied gap
// #5039 is about).
const DefaultUpgradeHandoffTimeout = 10 * time.Second

// DefaultUpgradeHandoffPoll is the observation interval used while waiting for
// the ISSU handoff.
const DefaultUpgradeHandoffPoll = 200 * time.Millisecond

// upgradeHandoffComplete reports whether the ISSU drain has actually taken
// effect: the peer is alive, this node no longer owns ANY non-disabled RG as
// primary, and EVERY non-disabled RG this node relinquished is now owned by the
// peer as primary. It is a read-only snapshot taken under a single RLock so
// there is no torn view across the RG/peer maps.
//
// The all-RGs requirement is load-bearing (#5039): ForceSecondary drains every
// RG, but the peer's takeover of each is asynchronous and its election events
// on this node can be dropped. In the default multi-RG config, confirming on
// the FIRST peer-primary RG (e.g. control-plane RG0, which carries no data VIP)
// would report "drained — safe to stop" while a still-locally-relevant data RG
// remains un-transferred — blackholing it. The drain is complete only when the
// peer owns primary for every RG this node gave up.
func (m *Manager) upgradeHandoffComplete() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.peerAlive {
		return false
	}
	if fresh, _, _ := m.peerHeartbeatFreshForDrainLocked(time.Now()); !fresh {
		return false
	}
	relinquished := 0
	for gid, rg := range m.groups {
		if rg.State == StateDisabled {
			continue // administratively disabled — nothing to hand off
		}
		if rg.State == StatePrimary {
			return false // still own an RG locally — not drained
		}
		relinquished++
		pg, ok := m.peerGroups[gid]
		if !ok || pg.State != StatePrimary {
			return false // peer has not (yet) taken this RG as primary
		}
		// #19396: reject a #9452 fail-open DEGRADED peer promotion where the
		// peer claimed PRIMARY while its readiness gate was closed, weight was
		// at/below the arm floor, or a peer monitor was failed.
		if pg.takeoverReadyKnown && (!pg.takeoverReady || pg.Weight <= ArmFloorWeight) {
			return false
		}
		if m.peerHasFailedMonitorLocked(gid) {
			return false
		}
	}
	// Confirm only once every non-disabled RG we relinquished is peer-primary.
	// A node with no enabled RGs has nothing to drain and must not confirm.
	return relinquished > 0
}

// WaitForUpgradeHandoff blocks until the peer has acknowledged primary
// ownership after an ISSU ForceSecondary drain (see upgradeHandoffComplete) or
// until ctx is done, whichever comes first. It returns true only when the
// handoff was actually observed.
//
// This is a READ-ONLY observer: it mutates no cluster, VRRP, or dataplane
// state and therefore does not change the drain behavior itself. Its sole
// purpose is to let the ISSU command fence its "traffic drained — you may stop
// this node" message on an OBSERVED peer takeover rather than on desired state
// alone (#5039).
func (m *Manager) WaitForUpgradeHandoff(ctx context.Context, poll time.Duration) bool {
	if poll <= 0 {
		poll = DefaultUpgradeHandoffPoll
	}
	for {
		if m.upgradeHandoffComplete() {
			return true
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			// Final observation: the handoff may have completed in the same
			// instant the deadline elapsed.
			return m.upgradeHandoffComplete()
		case <-timer.C:
		}
	}
}

// UpgradeDrainReport returns the operator-facing lines the ISSU command prints
// after a ForceSecondary drain. The report is fenced on whether the peer
// takeover was actually observed (handoffConfirmed):
//
//   - confirmed:     report the drain complete and that it is safe to stop this
//     node and swap the binary.
//   - NOT confirmed: WARN that the drain did not complete, report that the
//     local weight-0 drain pin was rolled back, DO NOT instruct the operator to
//     stop the only forwarding owner, direct them to verify with
//     `show chassis cluster status`, and name the per-RG failover reset command
//     for manual recovery (#5039, #19451).
func UpgradeDrainReport(handoffConfirmed bool) []string {
	return UpgradeDrainReportWithRollback(handoffConfirmed, nil)
}

// UpgradeDrainReportWithRollback returns the operator-facing ISSU drain report
// when the caller attempted RollbackForcedSecondary after an unconfirmed
// handoff (#19451). When rollbackErr is non-nil, the report warns explicitly
// that automatic rollback failed and directs the operator to clear the pin
// manually with per-RG failover reset.
func UpgradeDrainReportWithRollback(handoffConfirmed bool, rollbackErr error) []string {
	if handoffConfirmed {
		return []string{
			"Node is now secondary for all redundancy groups.",
			"Peer has taken over as primary — traffic drained to peer.",
			"You may now replace the binary and restart the service:",
			"  systemctl stop xpfd && <replace binary> && systemctl start xpfd",
		}
	}
	// Deliberately NO copy-pasteable `systemctl stop` command here: a hurried
	// operator could paste it despite the warning and blackhole traffic. The
	// stop/swap instruction is printed ONLY on the confirmed path above.
	lines := []string{
		"WARNING: peer takeover was NOT confirmed — traffic may NOT be drained.",
	}
	if rollbackErr != nil {
		lines = append(lines,
			fmt.Sprintf("WARNING: automatic rollback of the local ISSU force-secondary pin FAILED (%v).", rollbackErr),
			"Do NOT stop xpfd yet: this node may be pinned secondary with no confirmed primary.",
			"Inspect 'show chassis cluster status' and clear any remaining hold with:",
			"  request chassis cluster failover reset redundancy-group <id>",
		)
		return lines
	}
	lines = append(lines,
		"The local ISSU force-secondary drain pin has been rolled back (normal election restored).",
		"Do NOT stop xpfd yet: this node may still be the only forwarding owner.",
		"Verify with 'show chassis cluster status' that the peer is primary and",
		"this node is secondary for ALL redundancy groups before replacing the",
		"binary and restarting the service. If any redundancy group remains held",
		"secondary, run 'request chassis cluster failover reset redundancy-group <id>'.",
	)
	return lines
}
