package cluster

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// EffectivePriority calculates the effective priority for a node.
// effective = base_priority * (weight / 255)
// Returns an integer value scaled to avoid floating-point issues.
// Higher value = higher priority = more likely to be primary.
//
// The scaled value orders candidates only in the election arms that opt
// into weight-decisiveness: the #12164 dataplane-arm-debt yield / pin
// release (where a fresh node at the weight-1 floor must lose) and the
// unmanaged cold-start / split-brain arms below. Preempt itself does NOT
// use it while both weights are above zero (#16739): Junos fails an RG
// over only when its monitor threshold reaches zero, so a partial
// monitor loss must not move a preempt RG whose raw priority still wins.
func EffectivePriority(basePriority, weight int) int {
	if weight <= 0 {
		return 0
	}
	return basePriority * weight / 255
}

// preemptEffectivePriority is the ordering electRG uses under preempt
// while both weights are above zero (#16739). It returns the RAW base
// priority: Junos "Interface failover occurs only when the redundancy
// group's threshold reaches zero", so partial monitor debt (weight > 0)
// must not demote a node whose configured priority still wins — a
// Junos-sized config (e.g. two monitors of weight 128, priorities
// 200/100) would otherwise fail over AND back on a single tolerated
// link flap. Weight stays decisive exactly where it must:
//
//   - weight 0 is handled before the preempt arm (local weight 0 is
//     always secondary; peer weight 0 hands us primary), so neither
//     side reaches here at 0;
//   - the #12164 dataplane-arm-debt yield and committed-pin release,
//     which compare the SCALED EffectivePriority so a fresh node at
//     the weight-1 arm floor (EffectivePriority truncates to 0 for
//     small priorities) still loses to a healthy peer. The yield
//     fires in BOTH modes now: the non-preempt yield and the #16739
//     arm-debt exception under preempt (verifiedArmDebtPeer below),
//     and the preempt pin-release conjunct shares the same scaled
//     comparison, so all three must keep it.
//
// Both callers must therefore keep using EffectivePriority for the
// arm-debt ordering and this helper only for the preempt comparison.
func preemptEffectivePriority(basePriority, weight int) int {
	if weight <= 0 {
		return 0
	}
	return basePriority
}

// electionResult is the outcome of a per-RG election.
type electionResult int

const armDebtYieldReason = "Local dataplane not ready; verified peer takes over"

const (
	electLocalPrimary   electionResult = iota // local node should be primary
	electLocalSecondary                       // local node should be secondary
	electNoChange                             // no state change needed
)

// elect performs election for a single RG considering peer state.
// It implements the full Junos-style election logic:
//   - If peer is lost, local becomes primary (if weight > 0)
//   - If peer is alive, compare priorities
//   - Preempt: higher RAW priority wins while weight > 0 (#16739);
//     weight is decisive only at 0 and in the #12164 arm-debt rule
//   - Non-preempt: incumbent stays, except a dataplane-unready data-RG
//     incumbent (RG0 excluded) yields to a healthier peer
//   - Split-brain (both primary): lower node ID wins
func (m *Manager) electRG(rg *RedundancyGroupState, peerGroup *PeerGroupState) (electionResult, string) {
	// Skip disabled groups entirely.
	if rg.State == StateDisabled {
		return electNoChange, ""
	}

	// #1930 INC-2: a node booted as a kernel-upgrade CANDIDATE holds SECONDARY
	// unconditionally until the promotion gate verifies the dataplane. Unlike
	// ManualFailover (which the isolated-node path below auto-clears after 2s so
	// a lone node can reclaim primary), this hold is NOT auto-cleared — a
	// candidate with a broken dataplane must NEVER become primary even if it
	// can't see the peer, or it would blackhole traffic (r2 AGY Critical). It is
	// cleared only by promote/rejoin/revert (KernelUpgradeHoldClear).
	if m.kernelUpgradeHold {
		return electNoChange, ""
	}
	// A break-glass force-primary pin is an explicit local operator decision.
	// It survives heartbeat elections until ResetFailover clears the pin.
	if rg.forcedPrimary {
		return electLocalPrimary, "Force-primary recovery (#16016)"
	}

	// #16592: an aborted transfer is not authority to promote through ANY
	// election arm. Skipping only "Peer transfer out" lets a higher-priority
	// non-preempt requester win the subsequent "neither is primary" election
	// on the same stale hold. Failed pre-commit fences (#17713) survive owner
	// restoration heartbeats that report ordinary secondary and resolve only
	// when a newer owner-primary heartbeat follows an observed hold, a later
	// transfer commits, or an explicit reset/peer loss/RG removal ends epoch.
	if _, aborted := m.abortedPeerTransferReqID[rg.GroupID]; aborted {
		if rg.State == StatePrimary {
			return electLocalSecondary, "Peer transfer aborted"
		}
		return electNoChange, ""
	}
	// The reservation spans the entire request, but the override is installed
	// only after the applied ACK. Until then, a hold heartbeat cannot authorize
	// promotion, including via weight-zero or dual-resign recovery.
	if peerGroup != nil && peerGroup.State == StateSecondaryHold &&
		m.failoverInProgress[rg.GroupID] != 0 {
		if _, acknowledged := m.transferOverrides[rg.GroupID]; !acknowledged {
			return electNoChange, ""
		}
	}

	clearedManualFailover := false

	// ManualFailover normally blocks election (stays secondary-hold until
	// reset). Exception: if the peer has also explicitly transferred out or
	// already resigned with weight 0, both nodes can end up parked as
	// non-owners. Clear ManualFailover and restore normal election after a
	// short guard window so one node can reclaim primary.
	//
	// Time guard: only clear after 2s to prevent re-promoting a node that
	// JUST transferred out. Without this, the resigned node sees stale peer
	// transfer-out or weight=0 state and immediately re-elects itself as
	// primary, defeating the handoff.
	if rg.ManualFailover {
		// Owner-side transfer-out lease (#5079). A peer-requested transfer-out
		// demoted us BEFORE the requester ran its own post-ACK commit checks. If
		// the requester aborted after the ACK — or crashed / lost the fabric — it
		// sent no commit AND no abort, and it may have rolled back to a HEALTHY
		// secondary, a state the dual-resign guard below never rescues (that guard
		// needs the peer resigned or itself in secondary-hold). Once the lease
		// expires with no commit, restore ourselves so a failed coordinated
		// failover cannot leave both nodes secondary. A committed transfer clears
		// the lease first (reqID-bound), so this never fires on a real handoff.
		if until, leased := m.remoteTransferOutLeaseUntil[rg.GroupID]; leased && !time.Now().Before(until) {
			leaseReqID := m.remoteTransferOutLeaseReqID[rg.GroupID]
			slog.Warn("cluster: remote transfer-out lease expired without commit, restoring",
				"rg", rg.GroupID, "req_id", leaseReqID)
			prior, hasPrior := m.takeOwnerlessPriorHoldLocked(rg.GroupID, leaseReqID)
			postAck := m.remoteTransferOutLeaseAcked[rg.GroupID]
			wasIncumbentPrimary := rg.manualFailoverDemotedFromPrimary
			m.clearRemoteTransferOutLeaseLocked(rg.GroupID)
			rg.ManualFailover = false
			rg.clearForcedSecondary()
			rg.manualFailoverDemotedFromPrimary = false
			rg.ManualFailoverAt = time.Time{}
			m.manualFailoverRestoreWeightLocked(rg)
			clearedManualFailover = true
			if hasPrior {
				// #18715: an ownerless accept parked an RG that was already
				// held (operator Manual, or the ISSU drain pin). The lapsed
				// transfer gives that hold back, not ordinary election.
				m.restoreOperatorHoldLocked(rg.GroupID, prior, "Prior hold restored after a lapsed ownerless transfer")
				if rg.ManualFailover {
					return electNoChange, ""
				}
			} else if wasIncumbentPrimary {
				rg.restoringAbortedTransferPrimary = true
				rg.restoringPostAckTransferPrimary = postAck
			}
			// Fall through to normal priority/tie-break election below.
		} else if leased && m.transferChannelIntactLocked(rg.GroupID) &&
			!m.peerLeavingForPlannedShutdownLocked(rg.GroupID, peerGroup) {
			// #18521: a LIVE lease means a peer-requested transfer this node
			// demoted for is still in flight: the requester has not yet sent
			// its commit or abort. That hold belongs to the transfer protocol,
			// and only the protocol releases it — the matching commit
			// (FinalizePeerTransferOut), the matching abort
			// (AbortRemoteTransferOut), the lease expiry above, peer loss, or
			// an operator reset. The 2s dual-resign timer below must not:
			// it is measured from OUR demotion, while the requester can
			// legitimately advertise secondary-hold (its own pre-request hold
			// is released only after our applied-ACK, which waits on our
			// demotion actuation) and then spends up to its local
			// commit-ready window (localFailoverCommitTimeout, 3s) before the
			// commit. A demotion that took >2s to actuate, or a commit window
			// >2s, cleared this hold mid-transfer and let normal election
			// re-promote the owner the requester was about to commit away
			// from. The lease is sized above the requester's whole post-ACK
			// window (SetRemoteTransferOutLeaseDuration), so it is the
			// "outlives the commit window" bound, and the abort frame is the
			// prompt path when the requester gives up.
			//
			// ONLY while the session-sync connection set that carried the
			// request is still installed (transferChannelIntactLocked). Commit
			// and abort both travel on sync and are written once: with sync
			// down (review of #18525), or after the request's connection was
			// torn down and a fresh one came up (round 2), a frame lost with
			// the old connection can never arrive, and holding here would
			// leave the RG with no primary for the rest of the lease. Then the
			// pre-#18521 2s rescue below applies again. A requester that is
			// still mid-commit has already promoted itself (it advertises
			// primary, not hold or weight 0), so that rescue does not fire
			// against it, and its commit on the new connection still lands.
			// The rescue CAN fire while the requester still advertises its
			// pre-request hold because it is waiting for our applied-ACK; the
			// ACK is then refused (RemoteTransferOutStillHeld, review round
			// 3), so the requester never promotes beside us. What remains is
			// the ACK's own flight: a binding that breaks after "applied" is
			// sent, before the requester has promoted, lets the rescue run
			// while the requester promotes, until its commit is refused
			// ("still primary locally") and it aborts.
			return electNoChange, ""
		} else {
			peerResigned := peerGroup != nil && peerGroup.Weight <= 0
			peerTransferOut := peerGroup != nil && peerGroup.State == StateSecondaryHold
			// #15734: the peer is PRIMARY and holds a committed transfer
			// AWAY from us (we are the committed secondary). That is the
			// failback-stranding shape: the gate's plain failback request
			// demoted the peer into secondary-hold, the dual-resign guard
			// above cleared OUR hold for ~2s, but the peer then committed
			// itself back to primary (transferCommitRolePinned) — after
			// which our re-armed ManualFailover could never clear again,
			// because the peer is neither resigned nor transferred out.
			// The hold must not outlive the peer's committed ownership:
			// once the peer is stably primary under the commit pin, our
			// hold is spent — clear it (after the same 2s guard) so a
			// later targeted `... node <local>` failback, which clears
			// the hold itself, is a decision rather than a rescue, and
			// so plain election never sees a phantom hold. Clearing here
			// does NOT promote us: the peer-primary arms below keep us
			// secondary while the peer holds primary.
			peerCommittedPrimary := peerGroup != nil && peerGroup.State == StatePrimary &&
				rg.transferCommitRolePinned && rg.transferCommitRole == StateSecondary
			if !peerResigned && !peerTransferOut && !peerCommittedPrimary {
				return electNoChange, ""
			}
			// #18540: a peer that resigned this RG for a planned shutdown is
			// LEAVING. The 2s guard protects a handoff this node just made from
			// being undone by stale peer state, and the #18521 lease hold above
			// protects a transfer the peer requested; a leaving peer will
			// complete neither, so holding only stretches the outage to
			// heartbeat loss. Release now, and end the lease with the hold —
			// the transfer it bounded has been abandoned by its requester.
			peerLeaving := m.peerLeavingForPlannedShutdownLocked(rg.GroupID, peerGroup)
			if time.Since(rg.ManualFailoverAt) < 2*time.Second && !peerLeaving {
				return electNoChange, ""
			}
			reason := "cluster: clearing manual failover (peer also yielded)"
			if peerLeaving {
				reason = "cluster: clearing manual failover (peer resigned for a planned shutdown)"
			}
			// #19344: clear any remote transfer-out lease whenever the rescue
			// clears ManualFailover so no dormant lease remains to swallow a
			// later reused reqID abort.
			m.clearRemoteTransferOutLeaseLocked(rg.GroupID)
			// #18715: this rescue ends every hold, as it did before #18715,
			// so no ownerless prior hold is left to give back.
			delete(m.ownerlessPriorHolds, rg.GroupID)
			// The peer has also yielded (for >2s, or is leaving). Clear manual
			// failover and restore weight so normal election can promote one
			// node.
			slog.Info(reason,
				"rg", rg.GroupID,
				"peer_state", peerGroup.State.String(),
				"peer_weight", peerGroup.Weight)
			rg.ManualFailover = false
			rg.clearForcedSecondary()
			rg.manualFailoverDemotedFromPrimary = false
			rg.ManualFailoverAt = time.Time{}
			// Recalculate weight (recalcWeight calls runElection which would
			// recurse back to electRG).
			m.manualFailoverRestoreWeightLocked(rg)
			clearedManualFailover = true
		}
	}

	localWeight := rg.Weight
	localPriority := rg.LocalPriority

	// No peer info — single-node election.
	if peerGroup == nil {
		if !m.peerAlive {
			// Non-preempt in cluster mode: don't claim primary on fresh
			// boot before hearing from the peer. Wait for heartbeat
			// timeout to confirm peer is truly down.
			if !rg.Preempt && !m.peerEverSeen && !m.peerConfirmedAbsent && rg.State == StateSecondary && m.controlInterface != "" {
				return electNoChange, ""
			}
			// Peer lost (was alive, now timed out) or preempt mode.
			if localWeight > 0 && rg.State != StatePrimary {
				return electLocalPrimary, "Peer lost"
			}
			if localWeight <= 0 && rg.State != StateSecondary {
				return electLocalSecondary, "Local weight 0"
			}
			return electNoChange, ""
		}
		// Peer alive but no group info for this RG — we take primary.
		if localWeight > 0 && rg.State != StatePrimary {
			return electLocalPrimary, "Peer has no RG info"
		}
		return electNoChange, ""
	}

	peerWeight := peerGroup.Weight
	peerPriority := peerGroup.Priority

	localEff := EffectivePriority(localPriority, localWeight)
	peerEff := EffectivePriority(peerPriority, peerWeight)

	// #16736: both weights 0 from monitor debt — Junos keeps exactly one
	// owner: "If the monitored interfaces of a redundancy group on both
	// nodes reach their thresholds at the same time, the redundancy group
	// becomes primary on the node with the lower node ID"
	// (Juniper, Monitoring Chassis Cluster Interfaces). Without this,
	// each node takes "Local weight 0" below and the RG is owned by
	// NEITHER node for the duration of the fault.
	//
	// This arm MUST distinguish monitor debt from the other weight-0
	// shapes, because electing on those would resurrect a node that
	// deliberately resigned:
	//
	//   - Local explicit resignation: rg.ManualFailover (ManualFailover /
	//     ForceSecondary). Local weight is then pinned 0 or the state is
	//     secondary-hold; the ManualFailover block above has already
	//     returned for a plain hold, and ForceSecondary also sets
	//     ManualFailover, so reaching here with ManualFailover set means
	//     the dual-resign guard just cleared it for THIS election —
	//     that path already intends normal election (its restore puts
	//     back the monitor-derived weight, so localWeight is the debt
	//     weight, not a pin). The explicit !rg.ManualFailover check
	//     below is therefore belt-and-braces for any future producer
	//     that pins weight 0 without the flag.
	//   - Local kernel-upgrade hold: electRG returned at the top
	//     (m.kernelUpgradeHold); a held node never reaches here.
	//   - Peer explicit resignation: the peer reports
	//     StateSecondaryHold (ManualFailover) — excluded below; the
	//     existing "Peer transfer out" arm owns that case.
	//   - Peer kernel-upgrade hold: a held node keeps its local weight
	//     but buildHeartbeat clamps its advertised weight to 0 and
	//     perpetually reports StateSecondary (the hold blocks its
	//     election; SetKernelUpgradeHold also demotes). That wire shape
	//     is INDISTINGUISHABLE from a peer whose monitors took it to
	//     weight 0 and which is likewise secondary. No in-band signal
	//     separates them today (see peerYieldedOwnership). [INFERENCE]
	//     The harm is bounded: if the peer is in fact held, the lower
	//     node taking primary is exactly what the existing #9452
	//     held-peer degraded promotion already does (availability
	//     over ownerlessness), the held node itself never promotes
	//     (its own electRG returns first), and when it clears the
	//     hold ordinary election resumes. The alternative — treating
	//     every both-zero peer as held — restores the defect.
	//
	// Monitor debt is positively identified locally: weight 0 is
	// debt-derived iff rg.Weight equals the debt-derived weight AND
	// that derivation actually consumed debt (totalLost > 0). A
	// ForceSecondary pin (Weight=0 with no debt, or with debt smaller
	// than 255) fails the equality/debt test. Debts >= 255 from
	// helper-crash-loop cost (HelperCrashLoopMonitorCost) also read as
	// debt here — deliberately: that producer resigns so a HEALTHIER
	// peer takes over, and when both nodes are at 0 neither is
	// healthier, so the Junos lower-ID owner is the availability-
	// preserving outcome rather than an ownerless RG. [INFERENCE]
	//
	// Duplicate node ID (m.nodeID == m.peerNodeID) is INVALID
	// (#4549 F11): no asymmetric tie-break exists, so fail closed to
	// secondary and surface it, exactly as the preempt tie arm does.
	// A peer reporting StatePrimary at weight 0 is left to the
	// dual-active / peer-primary arms below rather than resolved
	// here — this arm only fires when BOTH sides report non-primary.
	if localWeight <= 0 && peerWeight <= 0 &&
		peerGroup.State != StateSecondaryHold && peerGroup.State != StatePrimary &&
		!rg.ManualFailover && m.localWeightIsMonitorDebtLocked(rg) {
		if m.nodeID == m.peerNodeID {
			m.warnDuplicateNodeIDLocked()
			if rg.State != StateSecondary {
				return electLocalSecondary, "Both weights 0: duplicate node-id yields (invalid config)"
			}
			return electNoChange, ""
		}
		if m.nodeID < m.peerNodeID {
			if rg.State != StatePrimary {
				return electLocalPrimary, "Both weights 0: lower node ID wins tie"
			}
			return electNoChange, ""
		}
		if rg.State != StateSecondary {
			return electLocalSecondary, "Both weights 0: higher node ID loses tie"
		}
		return electNoChange, ""
	}

	// Weight 0 → always secondary.
	if localWeight <= 0 {
		if rg.State != StateSecondary {
			return electLocalSecondary, "Local weight 0"
		}
		return electNoChange, ""
	}

	// Peer weight 0 → we should be primary.
	if peerWeight <= 0 {
		if rg.State != StatePrimary {
			return electLocalPrimary, "Peer weight 0"
		}
		return electNoChange, ""
	}
	// Once the peer's echo lease expires, its PRIMARY reports are not proof
	// of bidirectional reachability. Keep yielding (or stay secondary) until a
	// fresh echo arrives; otherwise preempt mode would re-promote the winner on
	// the next stale PRIMARY heartbeat.
	if peerGroup.State == StatePrimary &&
		!peerGroup.heartbeatEchoLeaseUntil.IsZero() &&
		!time.Now().Before(peerGroup.heartbeatEchoLeaseUntil) {
		if rg.State != StateSecondary {
			return electLocalSecondary, "Dual-active: peer heartbeat echo expired"
		}
		return electNoChange, ""
	}

	if rg.dualActiveHoldToken != 0 && !time.Now().Before(rg.dualActiveHoldUntil) {
		rg.clearDualActiveHold()
	}

	// An explicit peer transfer-out should hand ownership to us without
	// mutating the peer's monitor-derived weight. If both sides had been in
	// manual transfer-out and we just cleared our own guard, fall through to
	// normal priority/tie-break election instead of unconditionally claiming
	// primary on both nodes.
	if peerGroup.State == StateSecondaryHold && !clearedManualFailover {
		if rg.dualActiveHoldConfirmed && !peerGroup.StateOverriddenLocally {
			// #19029: a genuine peer SecondaryHold heartbeat (not a local
			// transfer-out/grace override) has arrived; the coordinated
			// dual-active handoff has converged to single ownership.
			rg.clearDualActiveHold()
		}
		if rg.State != StatePrimary {
			return electLocalPrimary, "Peer transfer out"
		}
		return electNoChange, ""
	}

	// A completed operator transfer pins both ownership roles until the
	// committed target yields or the operator resets the old owner. Keep the
	// new owner primary against ordinary preempt; keep the old owner secondary
	// while the peer claims primary, and through its local transfer grace when
	// the peer heartbeat may still be stale. Weight-zero and explicit
	// transfer-out decisions have already taken precedence above.
	if rg.transferCommitRolePinned {
		switch rg.transferCommitRole {
		case StatePrimary:
			// Arm-debt exception (F3): a committed owner that lost its
			// dataplane must hand back to a healthy old owner instead of
			// blackholing behind the pin. Same gate as the non-preempt
			// yield below (positive local arm debt + takeover-ready peer +
			// greater peer weight + a peer that wins the receiver ordering +
			// live echo lease, #18731): fall through to normal election so the
			// yield rule can fire, keeping the pin only while no verified peer
			// exists. The ordering conjunct is load-bearing: without it
			// the pin drops on an effective tie the yield refuses, and
			// with preempt the recovered old owner then retakes an
			// operator-committed RG (F1).
			// RG0 (config authority, no data VIP) is excluded: demoting
			// it would move config authority and auto-confirm a pending
			// commit (#12164 N5).
			if rg.GroupID != 0 && m.dataplaneArmDebtLocked(rg.GroupID) > 0 &&
				peerGroup.State == StateSecondary &&
				peerGroup.takeoverReady &&
				peerWeight > localWeight &&
				(peerEff > localEff || (peerEff == localEff && m.peerNodeID < m.nodeID)) &&
				peerGroup.heartbeatEchoSession == m.LocalProcessToken() &&
				peerGroup.heartbeatEchoSequence > 0 &&
				time.Now().Before(peerGroup.heartbeatEchoLeaseUntil) {
				rg.transferCommitRolePinned = false
			} else if peerGroup.State == StatePrimary {
				// The peer has explicitly reclaimed primary. Return to normal
				// election so the requester can yield.
				rg.transferCommitRolePinned = false
			} else {
				if rg.State != StatePrimary {
					return electLocalPrimary, "Committed transfer keeps primary"
				}
				return electNoChange, ""
			}
		case StateSecondary:
			// Arm-debt handover inside the grace (MINOR-1): the committed
			// new owner unpins and yields when its dataplane fails. If it
			// is now offering the RG back from the arm-debt floor, the
			// grace has served its purpose (suppressing stale-heartbeat
			// flaps, not blocking a live handover) — release it and let
			// normal election reclaim, instead of sitting the grace out
			// ownerless. The floor + observed-primary shape is the same
			// one peerYieldedOwnership trusts, so a cold-booting peer
			// (never observed primary) still holds the grace.
			if peerGroup.State == StateSecondary && peerGroup.Weight == 1 &&
				peerGroup.peerWasPrimaryThisSession &&
				peerGroup.heartbeatEchoSession == m.LocalProcessToken() &&
				time.Now().Before(peerGroup.heartbeatEchoLeaseUntil) {
				rg.transferCommitRolePinned = false
			} else if peerGroup.State == StatePrimary || time.Now().Before(m.localTransferOutHoldUntil[rg.GroupID]) {
				if rg.State != StateSecondary {
					return electLocalSecondary, "Committed transfer keeps secondary"
				}
				return electNoChange, ""
			} else {
				rg.transferCommitRolePinned = false
			}
		}
	}
	// #16741: a preempt incumbent must not yield to a higher-priority
	// peer that is still at the dataplane-arm floor. Every fresh HA RG
	// starts SECONDARY at weight 1 until XDP is proven, so weight 1 is
	// a peer that has not finished arming and cannot claim the RG is
	// forwarding-ready; demoting to it leaves the RG owned by neither
	// node. A weight-0 peer is this shape too (an unready node that had
	// resigning monitor debt clamps at 0 the same way). The carve-out
	// is deliberately narrow: the peer must not be PRIMARY (a live
	// primary is a dual-active to resolve) and the local node must
	// currently own the RG. When the peer arms it advertises its real
	// weight again and ordinary preempt ordering resumes, so the
	// higher-priority rejoiner still takes over — just without the
	// ownerless window in between. This is also the shape
	// peerYieldedOwnership already trusts for the reverse direction
	// (#12164's arm-debt yield), so both sides agree on what weight 1
	// means.
	peerCannotTakeOver := peerGroup.State != StatePrimary && !peerGroup.takeoverReady
	// A verified healthier peer that won the #12164 arm-debt handoff must
	// retain ownership while this node remains at the arm floor. Readiness
	// and arm debt are independent signals: rg.Ready may still be true even
	// though the dataplane arm monitor keeps this node at weight 1. Without
	// this receiver-side hold, the raw-priority preempt arm below immediately
	// re-promotes the yielded higher-priority node on the next heartbeat,
	// causing a primary/secondary flap and dual-primary window.
	//
	// #18731: a secondary peer must also advertise takeoverReady — yielding to
	// a healthy-weighted peer whose readiness gate is closed (startup/sync
	// hold, takeover-hold-time, fabric-convergence hold, etc.) drops the RG
	// into an ownerless window until the hold clears. An already-PRIMARY peer
	// owns the RG and stays eligible so dual-active resolution still converges.
	verifiedArmDebtPeer := rg.GroupID != 0 &&
		m.dataplaneArmDebtLocked(rg.GroupID) > 0 &&
		(peerGroup.State == StatePrimary || (peerGroup.State == StateSecondary && peerGroup.takeoverReady)) &&
		peerWeight > localWeight &&
		(peerEff > localEff || (peerEff == localEff && m.peerNodeID < m.nodeID)) &&
		peerGroup.heartbeatEchoSession == m.LocalProcessToken() &&
		peerGroup.heartbeatEchoSequence > 0 &&
		time.Now().Before(peerGroup.heartbeatEchoLeaseUntil)

	// #12164 arm-debt exception under preempt: a primary whose dataplane
	// is not ready (positive arm debt, weight at the floor) must yield
	// to a verified healthier peer even though its RAW priority still
	// wins — otherwise the #16739 raw-priority rule would let an
	// unready node blackhole the RG it just claimed. This mirrors the
	// non-preempt yield below (RG0 excluded, positive arm debt only,
	// greater peer raw weight, peer wins the SCALED receiver ordering,
	// live echo lease) and is the "keep weight decisive in the #12164
	// arm-debt rule" half of #16739. Ordinary monitor debt (partial
	// loss, weight > 1) does NOT fire here: that is exactly the Junos
	// partial-loss case that must keep the incumbent.
	if rg.Preempt && rg.State == StatePrimary && verifiedArmDebtPeer {
		return electLocalSecondary, armDebtYieldReason
	}

	// Symmetric takeover: the peer has yielded at the arm-debt floor
	// (secondary at weight 1, observed primary earlier this session,
	// live echo). Promote over it even though the peer's raw priority
	// might still win on paper — it has told us it cannot serve. The
	// readiness gate's peerYieldedOwnership arm uses the same shape.
	// Without this the promotion depends solely on the peer node's own
	// yield firing; a wedged peer would strand the RG.
	if rg.Preempt && rg.GroupID != 0 && rg.State != StatePrimary &&
		peerGroup.State == StateSecondary && peerGroup.Weight == 1 &&
		peerGroup.peerWasPrimaryThisSession &&
		peerGroup.heartbeatEchoSession == m.LocalProcessToken() &&
		peerGroup.heartbeatEchoSequence > 0 &&
		time.Now().Before(peerGroup.heartbeatEchoLeaseUntil) {
		return electLocalPrimary, "Peer yielded at arm-debt floor; taking over"
	}

	// A preempt arm-debt handoff must survive the cross-over between the
	// owner's SECONDARY heartbeat and the peer's first PRIMARY heartbeat.
	// Keep the sticky hold only while current bidirectional proof exists.
	// Weight zero and a peer's explicit yield have already been handled
	// above. If both nodes fall to the arm floor, raw preempt resumes rather
	// than pinning the lower-priority peer indefinitely.
	armDebtPeerLive := peerGroup.heartbeatSession == rg.armDebtYieldPeerSession &&
		peerGroup.heartbeatEchoSession == m.LocalProcessToken() &&
		peerGroup.heartbeatEchoSequence > 0 &&
		time.Now().Before(peerGroup.heartbeatEchoLeaseUntil)
	if rg.Preempt && rg.State != StatePrimary && rg.armDebtYielded && armDebtPeerLive {
		if peerGroup.State == StatePrimary &&
			(m.dataplaneArmDebtLocked(rg.GroupID) == 0 || peerWeight > localWeight) {
			return electNoChange, "Arm-debt yield holds while peer remains primary"
		}
		// Until a PRIMARY frame newer than the handoff watermark has been
		// observed, a fresh SECONDARY frame may still be in flight from
		// before the peer consumed our demotion. A later SECONDARY frame
		// (strictly newer than its last PRIMARY) proves a real relinquish.
		// Keep the floor-tie and cold/unready-peer cases eligible for ordinary
		// election.
		if peerGroup.State == StateSecondary && peerGroup.takeoverReady &&
			(rg.armDebtYieldPeerPrimarySequence == 0 ||
				peerGroup.heartbeatSequence <= rg.armDebtYieldPeerPrimarySequence) &&
			peerWeight > localWeight {
			return electNoChange, "Arm-debt yield awaits peer ownership heartbeat"
		}
	}

	// A fresh peer session invalidates the old arm-debt ownership history.
	// Preserve the verified-primary hold for a fresh PRIMARY report, but do
	// not pin against a new session's SECONDARY startup frames.
	if rg.Preempt && rg.State != StatePrimary && verifiedArmDebtPeer &&
		peerGroup.State == StatePrimary {
		return electNoChange, "Verified peer owns while local dataplane is not ready"
	}

	// #19208: when neither node is primary, a healthy, armed, takeover-ready
	// local node must not defer into an ownerless blackhole behind a higher-
	// priority (or lower-node-ID) secondary peer whose heartbeat explicitly
	// advertises !takeoverReady (#18731). Requiring localTakeoverReady keeps
	// simultaneous cold boots safe: when both nodes are still unready, the
	// lower-priority node stays secondary rather than arming a competing
	// degraded-promotion timer.
	peerExplicitlyNotTakeoverReady := peerGroup.State != StatePrimary &&
		peerGroup.takeoverReadyKnown && !peerGroup.takeoverReady
	localTakeoverReady := localWeight > maxRedundancyGroupWeight-DataplaneArmMonitorCost &&
		(m.controlInterface == "" || rg.IsReadyForTakeover(m.takeoverHoldTime))

	// #19208: an incumbent primary that demoted solely for a peer-requested
	// outbound transfer and whose transfer was aborted (AbortRemoteTransferOut)
	// or whose transfer-out lease lapsed without a peer takeover MUST restore
	// ownership immediately when:
	//   - the lease was already ACKed applied (restoringPostAckTransferPrimary):
	//     a requester-side post-ACK rollback (lost readiness, localCommitReadyFn
	//     or commit failure, crash) must restore at t=0ms without waiting for the
	//     requester's next 200ms UDP !takeoverReady heartbeat, even on a #19140
	//     degraded rollback or against a legacy pre-#18731 peer; OR
	//   - pre-ACK, the peer explicitly advertises !takeoverReady (#18731).
	//
	// Keeping the pre-ACK path gated on peerExplicitlyNotTakeoverReady and
	// requiring dataplaneArmDebt == 0 preserves #17713 and #18715: when a
	// healthy, takeover-ready higher-priority requester aborted because the
	// owner's fence failed pre-ACK (or the owner incurred dataplane-arm debt),
	// the lower-priority/sick owner stays Secondary so #18715's retry loop
	// hands ownership cleanly to the healthy requester. Guarded on neither side
	// primary (no dual-active) and non-duplicate node-id (#4549 F11).
	if rg.restoringAbortedTransferPrimary && localWeight > 0 &&
		m.dataplaneArmDebtLocked(rg.GroupID) == 0 &&
		rg.State != StatePrimary && peerGroup.State != StatePrimary &&
		(rg.restoringPostAckTransferPrimary || peerExplicitlyNotTakeoverReady) {
		if m.nodeID == m.peerNodeID {
			m.warnDuplicateNodeIDLocked()
			if rg.State != StateSecondary {
				return electLocalSecondary, "Restoring primary: duplicate node-id yields (invalid config)"
			}
			return electNoChange, ""
		}
		return electLocalPrimary, "Restoring primary after aborted transfer"
	}

	// Preempt enabled: higher priority wins. While both weights are
	// above zero the comparison is on RAW priority (#16739): Junos
	// fails over only at threshold 0, so partial monitor debt must not
	// move the RG. Weight 0 never reaches here (handled above), and
	// the #12164 arm-debt ordering keeps the scaled values computed at
	// the top of this function. This takes priority over split-brain
	// detection since preempt explicitly requests priority election.
	// The lower-priority and tie-loss yield arms below are suppressed
	// while peerCannotTakeOver and this node already owns the RG
	// (#16741 above); a node that does not own the RG still
	// yields/stands down exactly as before.
	if rg.Preempt {
		localPreemptEff := preemptEffectivePriority(localPriority, localWeight)
		peerPreemptEff := preemptEffectivePriority(peerPriority, peerWeight)
		if localPreemptEff > peerPreemptEff {
			if rg.State != StatePrimary {
				return electLocalPrimary, "Preempt: higher priority"
			}
			if peerGroup.State == StatePrimary {
				// A preempt-enabled dual-active winner can already be
				// primary, so there is no state transition to trigger the
				// direct-VIP GARP/NA refresh. Reuse the reaffirm reason used
				// by the non-preempt dual-active path.
				return electNoChange, "Dual-active: winner stays"
			}
		} else if localPreemptEff < peerPreemptEff {
			if rg.State == StatePrimary && peerGroup.State == StatePrimary &&
				(!m.peerEverSeen || m.nodeID != m.peerNodeID) && rg.hasActiveDualActiveHold(time.Now()) {
				return electNoChange, "Dual-active: holding primary for coordinated handoff"
			}
			if rg.State == StatePrimary && peerCannotTakeOver {
				return electNoChange, ""
			}
			if rg.State != StatePrimary && peerExplicitlyNotTakeoverReady && localTakeoverReady {
				if m.nodeID == m.peerNodeID {
					m.warnDuplicateNodeIDLocked()
					if rg.State != StateSecondary {
						return electLocalSecondary, "Preempt: duplicate node-id yields (invalid config)"
					}
					return electNoChange, ""
				}
				return electLocalPrimary, "Peer not takeover-ready"
			}
			if rg.State != StateSecondary {
				return electLocalSecondary, "Preempt: lower priority"
			}
		} else {
			// Tie: lower node ID wins.
			if m.nodeID < m.peerNodeID {
				if rg.State != StatePrimary {
					return electLocalPrimary, "Lower node ID wins tie"
				}
				if peerGroup.State == StatePrimary {
					return electNoChange, "Dual-active: winner stays"
				}
			} else if m.nodeID > m.peerNodeID {
				if rg.State == StatePrimary && peerGroup.State == StatePrimary &&
					rg.hasActiveDualActiveHold(time.Now()) {
					return electNoChange, "Dual-active: holding primary for coordinated handoff"
				}
				if rg.State == StatePrimary && peerCannotTakeOver {
					return electNoChange, ""
				}
				if rg.State != StatePrimary && peerExplicitlyNotTakeoverReady && localTakeoverReady {
					return electLocalPrimary, "Peer not takeover-ready"
				}
				if rg.State != StateSecondary {
					return electLocalSecondary, "Higher node ID loses tie"
				}
			} else {
				// Same node ID → INVALID cluster (duplicate node-id, #4549
				// F11). No asymmetric tie-break exists, so fail CLOSED to
				// SECONDARY rather than leaving the incumbent primary — if
				// both nodes are primary the previous "no change" left the
				// split-brain unresolved. Surfaced loudly for the operator.
				m.warnDuplicateNodeIDLocked()
				if rg.State != StateSecondary {
					return electLocalSecondary, "Preempt: duplicate node-id yields (invalid config)"
				}
			}
		}
		return electNoChange, ""
	}

	// Non-preempt: incumbent stays, except an unready data-RG incumbent
	// (RG0 excluded) yields on arm debt only when the peer has greater raw
	// weight AND wins receiver effective-priority/node-ID ordering
	// (greater effective priority or a tie won by the lower peer node ID).
	// A raw-weight-only yield hands the RG to a peer whose electRG
	// returns NoChange on an effective tie it loses — the yielder re-promotes
	// on the tie and yields again next frame, flapping at heartbeat rate
	// (MAJOR-1). Ties the peer wins (lower peer node ID) also yield. The frame
	// must echo this node's current incarnation (fresh bidirectional proof —
	// a stale or replayed announcement, or one from a peer that failed after
	// announcing, must not strand the RG ownerless, F1). The arm debt remains
	// above zero so an isolated node keeps management/VIP ownership; with a
	// healthier peer present, retaining a blackholed RG is worse than the
	// usual non-preempt priority rule (#12164).
	if rg.State == StatePrimary {
		// Only the reserved arm-debt marker carries this exception. Ordinary
		// monitor debt retains the established non-preempt behavior.
		// A kernel-hold peer (MAJOR-3) advertises weight 0 and is handled
		// by the earlier Peer weight 0 branch, before this yield block.
		// This arm-debt rule therefore applies only to positive-weight peers.
		// RG0 is excluded: demotion would move config authority and
		// auto-confirm a pending commit (#12164 N5).
		// #18731: a secondary peer must also be takeoverReady; otherwise keep
		// the RG at weight 1 instead of yielding into an ownerless window.
		if rg.GroupID != 0 && m.dataplaneArmDebtLocked(rg.GroupID) > 0 &&
			(peerGroup.State == StatePrimary || (peerGroup.State == StateSecondary && peerGroup.takeoverReady)) &&
			peerWeight > localWeight &&
			(peerEff > localEff || (peerEff == localEff && m.peerNodeID < m.nodeID)) &&
			peerGroup.heartbeatEchoSession == m.LocalProcessToken() &&
			peerGroup.heartbeatEchoSequence > 0 &&
			time.Now().Before(peerGroup.heartbeatEchoLeaseUntil) {
			return electLocalSecondary, armDebtYieldReason
		}
		if peerGroup.State == StatePrimary {
			// DUAL-ACTIVE: resolve by effective priority, then node ID.
			if localEff < peerEff {
				if (!m.peerEverSeen || m.nodeID != m.peerNodeID) && rg.hasActiveDualActiveHold(time.Now()) {
					return electNoChange, "Dual-active: holding primary for coordinated handoff"
				}
				return electLocalSecondary, "Dual-active: lower priority yields"
			}
			if localEff == peerEff && m.nodeID > m.peerNodeID {
				if rg.hasActiveDualActiveHold(time.Now()) {
					return electNoChange, "Dual-active: holding primary for coordinated handoff"
				}
				return electLocalSecondary, "Dual-active: higher node ID yields"
			}
			// Same effective priority AND same node ID is an INVALID cluster
			// (two chassis sharing a node-id, #4549 F11). No asymmetric
			// discriminator remains — both nodes run this identical code and
			// would compute the same result, so no single primary can be
			// deterministically elected. Fail CLOSED: yield to SECONDARY so we
			// never leave both nodes primary (a dual-primary split-brain =
			// duplicate VIP / ARP conflict). Surfaced loudly so the operator
			// fixes the duplicate node-id.
			if localEff == peerEff && m.nodeID == m.peerNodeID {
				m.warnDuplicateNodeIDLocked()
				return electLocalSecondary, "Dual-active: duplicate node-id yields (invalid config)"
			}
			return electNoChange, "Dual-active: winner stays"
		}
		return electNoChange, "" // non-preempt: incumbent stays
	}

	if peerGroup.State == StatePrimary {
		// Peer is primary and we're not — stay secondary.
		if rg.State != StateSecondary {
			return electLocalSecondary, "Peer is primary"
		}
		return electNoChange, ""
	}

	// Neither is primary (initial state) — use effective priority to decide.
	if localEff > peerEff {
		return electLocalPrimary, "Higher priority"
	} else if localEff < peerEff {
		if peerExplicitlyNotTakeoverReady && localTakeoverReady {
			if m.nodeID == m.peerNodeID {
				m.warnDuplicateNodeIDLocked()
			} else {
				return electLocalPrimary, "Peer not takeover-ready"
			}
		}
		if rg.State != StateSecondary {
			return electLocalSecondary, "Lower priority"
		}
	} else {
		// Tie: lower node ID wins.
		if m.nodeID < m.peerNodeID {
			return electLocalPrimary, "Lower node ID wins tie"
		}
		// Same node ID → duplicate-node-id misconfig (#4549 F11). The
		// higher-node-ID-loses fall-through already yields to SECONDARY here
		// (fail closed — both nodes stay secondary, no split-brain), but the
		// misconfig is otherwise silent, so surface it.
		if m.nodeID == m.peerNodeID {
			m.warnDuplicateNodeIDLocked()
		} else if peerExplicitlyNotTakeoverReady && localTakeoverReady {
			return electLocalPrimary, "Peer not takeover-ready"
		}
		if rg.State != StateSecondary {
			return electLocalSecondary, "Higher node ID loses tie"
		}
	}
	return electNoChange, ""
}

// duplicateNodeIDWarningDueLocked is the shared >=30s rate limiter for both
// duplicate-node-id warnings (the election tie-break and heartbeat join point).
// A 5/s heartbeat stream must not flood the log however the condition is
// observed. Reports whether the caller may emit. Must be called with m.mu held.
func (m *Manager) duplicateNodeIDWarningDueLocked() bool {
	now := time.Now()
	if !m.lastDupNodeIDWarn.IsZero() && now.Sub(m.lastDupNodeIDWarn) < 30*time.Second {
		return false
	}
	m.lastDupNodeIDWarn = now
	return true
}

// warnDuplicateNodeIDLocked emits the ELECTION-path duplicate-node-id error: a
// same-node-id peer state that reached electRG (the direct API / tests, or any
// future path that does not go through the heartbeat join point). Here
// fail-closed-to-SECONDARY is what electRG implements at every same-node-id tie
// (#4549 F11), so the message names it. Must be called with m.mu held.
//
// The heartbeat join point (NoteDuplicateNodeIDHeartbeat) has its own message:
// the frame there is discarded before election, so the outcome is different
// and sharing this text lied to the operator (#10772 x2-F2). Keep the two
// messages path-accurate; share only the limiter.
func (m *Manager) warnDuplicateNodeIDLocked() {
	if !m.duplicateNodeIDWarningDueLocked() {
		return
	}
	slog.Error("cluster: duplicate node-id detected — the peer advertises the "+
		"same node-id as this node; this is an INVALID cluster configuration "+
		"(two chassis cannot share a node-id). Election has no way to resolve "+
		"it, so both nodes fail closed to SECONDARY. Correct /etc/xpf/node-id "+
		"on one node.",
		"node_id", m.nodeID)
	if m.history != nil {
		m.history.Record(EventRG, -1, "duplicate node-id: invalid cluster configuration")
	}
}

// NoteDuplicateNodeIDHeartbeat records that a heartbeat arrived carrying the
// local node's own node-id. On a unicast point-to-point control link a node
// never receives its own frame, so a same-cluster frame with our node-id is a
// peer misconfigured with a duplicate node-id — an invalid cluster (#4549 F11).
// The receiver still discards the frame (it cannot be told apart from a stray
// loopback and a duplicate-node-id cluster is unresolvable at runtime), so the
// peer is treated as absent: lastSeen is untouched. After the startup
// peer-absent grace, each enabled and eligible RG can promote independently via
// single-node election; if both nodes are eligible, both claim PRIMARY with
// duplicate VIPs on the segment. This warning names THAT outcome, not the
// election tie-break's fail-closed-to-SECONDARY, which this path never reaches
// (#10772 x2-F2). Takes m.mu.
func (m *Manager) NoteDuplicateNodeIDHeartbeat() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.duplicateNodeIDWarningDueLocked() {
		return
	}
	slog.Error("cluster: duplicate node-id detected — received a heartbeat "+
		"carrying this node's own node-id; this is an INVALID cluster "+
		"configuration (two chassis cannot share a node-id). The frame is "+
		"discarded and the peer is treated as absent, so each eligible RG can "+
		"promote via single-node election once the startup peer-absent grace "+
		"elapses; if both nodes are eligible, both claim PRIMARY with duplicate "+
		"VIPs on the segment. Correct /etc/xpf/node-id on one node.",
		"node_id", m.nodeID)
	if m.history != nil {
		m.history.Record(EventRG, -1, "duplicate node-id: invalid cluster configuration")
	}
}

// runElection evaluates all RGs using current peer state and applies transitions.
// Must be called with m.mu held.
func (m *Manager) runElection() {
	// #16016 holds every current role at grace expiry and the recovery
	// boundary. Centralizing here covers config, readiness, monitor, and
	// future election callers without demoting an existing primary.
	if m.electionHoldActiveLocked() {
		return
	}
	for _, rg := range m.groups {
		var peerGroup *PeerGroupState
		if pg, ok := m.peerGroups[rg.GroupID]; ok {
			peerGroup = &pg
		}

		// #19265: once a live peer owns this RG (StatePrimary), any cold-boot
		// degraded-promotion timer or NotReadySince window armed while the RG
		// was ownerless is obsolete regardless of whether electRG returns
		// electLocalPrimary or electNoChange (e.g. Preempt==false, or
		// Preempt==true under an arm-debt/transfer hold). Disarming here
		// prevents a stale timer from firing later or carrying over an
		// already-expired NotReadySince window if the peer later restarts.
		if m.peerAlive && peerGroup != nil && peerGroup.State == StatePrimary {
			m.disarmDegradedFallbackLocked(rg)
		}

		// A peer restart invalidates the old handoff history. In particular,
		// do not keep holding on fresh SECONDARY startup frames: the peer has
		// not claimed ownership in its new session.
		if rg.armDebtYielded && peerGroup != nil &&
			peerGroup.heartbeatSession != rg.armDebtYieldPeerSession {
			rg.armDebtYielded = false
			rg.armDebtYieldPeerSession = 0
			rg.armDebtYieldPeerSequence = 0
			rg.armDebtYieldPeerPrimarySequence = 0
		} else if rg.armDebtYielded && peerGroup != nil &&
			peerGroup.State == StatePrimary &&
			peerGroup.heartbeatSequence > rg.armDebtYieldPeerSequence {
			rg.armDebtYieldPeerPrimarySequence = peerGroup.heartbeatSequence
		}
		result, reason := m.electRG(rg, peerGroup)
		restoringAbortedPrimary := rg.restoringAbortedTransferPrimary
		rg.restoringAbortedTransferPrimary = false
		rg.restoringPostAckTransferPrimary = false

		// Readiness gate: block NEW promotions to primary if the RG
		// hasn't been ready for takeoverHoldTime. This does NOT demote
		// an already-primary node. Only applies in cluster mode
		// (controlInterface configured) — standalone nodes skip the gate.
		degradedReason := ""
		if result == electLocalPrimary && rg.State != StatePrimary && m.controlInterface != "" {
			// #7939: through the SHARED verdict, so this path gets the degraded
			// fallback electSingleNode already had. Before this, a stuck
			// readiness term here left the RG secondary on both nodes with no
			// way out — see readinessGateVerdictLocked.
			promote, degReason := m.readinessGateVerdictLocked(rg)
			if promote {
				degradedReason = degReason
			} else if yieldReason, unowned := peerYieldedOwnership(peerGroup); unowned {
				// #9452: the peer is ALIVE and reports it is NOT the owner, so
				// holding this RG secondary leaves it owned by NEITHER node.
				// Promote DEGRADED and say so loudly — see
				// peerYieldedOwnership for why this is not the cold-boot case
				// the gate exists for.
				degradedReason = fmt.Sprintf(
					"Promoted DEGRADED: %s while this node is not ready (%s); "+
						"holding secondary would leave redundancy group %d owned by neither node",
					yieldReason, readinessReasonText(rg), rg.GroupID)
			} else if restoringAbortedPrimary && (peerGroup == nil || peerGroup.State != StatePrimary) {
				// #19140: incumbent primary demoted solely for an outbound
				// transfer that aborted (or whose lease expired) without a
				// peer takeover. Resuming ownership is a rollback, not a cold
				// boot or peer takeover; stranding it in secondary-hold behind
				// the cold-boot readiness gate (e.g. #19110 missing shim on
				// one member) would black-hole the whole RG for
				// DefaultDegradedPromoteTimeout (2 minutes).
				if rg.degradedTimer != nil {
					rg.degradedTimer.Stop()
					rg.degradedTimer = nil
				}
				degradedReason = fmt.Sprintf(
					"Promoted DEGRADED: restoring incumbent primary after aborted outbound transfer "+
						"while this node is not ready (%s); holding secondary would strand redundancy group %d",
					readinessReasonText(rg), rg.GroupID)
			} else {
				slog.Info("cluster: election blocked by readiness gate",
					"rg", rg.GroupID, "ready", rg.Ready,
					"readySince", rg.ReadySince,
					"holdTime", m.takeoverHoldTime,
					"reasons", rg.ReadinessReasons)
				continue
			}
		}

		// Record the preempt arm-debt yield only when it is actually applied.
		// The sticky bit remains through no-change elections until a promoted
		// local node, a new demotion cause, or the single-node path releases it.
		if rg.Preempt && result == electLocalSecondary && reason == armDebtYieldReason {
			rg.armDebtYielded = true
			rg.armDebtYieldPeerSession = 0
			rg.armDebtYieldPeerSequence = 0
			rg.armDebtYieldPeerPrimarySequence = 0
			if peerGroup != nil {
				rg.armDebtYieldPeerSession = peerGroup.heartbeatSession
				rg.armDebtYieldPeerSequence = peerGroup.heartbeatSequence
				if peerGroup.State == StatePrimary {
					rg.armDebtYieldPeerPrimarySequence = peerGroup.heartbeatSequence
				}
			}
		} else if result != electNoChange || !rg.Preempt {
			rg.armDebtYielded = false
			rg.armDebtYieldPeerSession = 0
			rg.armDebtYieldPeerSequence = 0
			rg.armDebtYieldPeerPrimarySequence = 0
		}

		oldState := rg.State

		switch result {
		case electLocalPrimary:
			m.setLocalRGStateLocked(rg, StatePrimary)
		case electLocalSecondary:
			m.setLocalRGStateLocked(rg, StateSecondary)
		case electNoChange:
			// Dual-active winner: state unchanged but emit ownership
			// reaffirm event so daemon can send GARPs to refresh
			// upstream ARP/NDP caches.
			if reason == "Dual-active: winner stays" {
				select {
				case m.eventCh <- ClusterEvent{
					GroupID:       rg.GroupID,
					OldState:      StatePrimary,
					NewState:      StatePrimary,
					DualActiveWin: true,
				}:
				default:
					// Full channel. The dual-active reaffirm is the ONLY
					// signal that drives the daemon's post-split-brain
					// GARP/NA refresh (daemon_ha.go: DualActiveWin ->
					// scheduleDirectAnnounce). A silent drop here blackholes
					// that refresh — peers keep the losing node's MAC in their
					// ARP/NDP caches after the winner is elected (#4867).
					//
					// Match sendEvent's reliable drop handling: log and fire
					// the generic reconcile fallback (onEventDrop ->
					// triggerReconcile). But the reconcile alone does NOT
					// cover this event — the direct-VIP ownership reconcile
					// only re-announces on an ownership CHANGE
					// (announce = !prev || added>0), and a dual-active winner
					// is already the steady owner, so triggerReconcile would
					// not re-drive the announce. Also invoke the dedicated
					// reaffirm-drop callback (onDualActiveWinDrop ->
					// scheduleDirectAnnounce) so the GARP/NA refresh genuinely
					// survives the drop. Both callbacks run with m.mu held and
					// must not re-enter the manager lock or block inline.
					slog.Warn("cluster: event channel full, dropping dual-active reaffirm event; invoking reconcile + re-announce fallback",
						"rg", rg.GroupID)
					if m.onEventDrop != nil {
						m.onEventDrop()
					}
					if m.onDualActiveWinDrop != nil {
						m.onDualActiveWinDrop(rg.GroupID)
					}
				}
				m.history.Record(EventRG, rg.GroupID, "dual-active resolved: winner reaffirm")
			}
			continue
		}

		if oldState != rg.State {
			// Track failover count for primary→non-primary transitions.
			if oldState == StatePrimary {
				rg.FailoverCount++
			}
			// #7939: a promotion that only happened because the degraded
			// timeout expired must be MARKED and said loudly, exactly as
			// electSingleNode does. The RG is forwarding while not ready, which
			// is the right trade against both nodes staying secondary — but it
			// is not a normal promotion and must not read as one in the event
			// stream or in `show chassis cluster status`.
			if degradedReason != "" && rg.State == StatePrimary {
				rg.DegradedPromoted = true
				reason = degradedReason
				// #9452: NOT "after degraded timeout". This site now has two
				// causes — the #7161/#7939 timeout, and a live peer that has
				// yielded the RG — and naming one of them in the message makes
				// the message wrong half the time. The CAUSE is in `reason`,
				// which is the field that actually varies. electSingleNode's
				// twin still has exactly one cause and still names it.
				slog.Warn("cluster: promoting NOT-READY RG",
					"rg", rg.GroupID, "reason", degradedReason)
			}
			m.sendEvent(rg.GroupID, oldState, rg.State, reason)
		}
	}
}

// electSingleNode performs election when no heartbeat peer is present.
// In single-node mode, the local node is always primary if weight > 0.
// Non-preempt exception: if the peer has never been seen (fresh boot),
// stay secondary and wait for the heartbeat timeout to confirm the peer
// is truly absent before claiming primary.
func (m *Manager) electSingleNode() {
	// #16016 holds existing roles until the cluster is keyed and, after
	// keying, until a fresh authenticated heartbeat installs peer posture.
	if m.electionHoldActiveLocked() {
		return
	}
	// #1930 INC-2 r2 AGY Critical: a kernel-upgrade candidate boot holds
	// SECONDARY unconditionally — and the single-node path is exactly where an
	// isolated candidate would otherwise auto-promote (no peer to hold it back).
	// The hold is NOT auto-cleared (unlike ManualFailover), so an isolated
	// candidate with a broken dataplane never claims primary. Cleared only by
	// promote/rejoin/revert.
	if m.kernelUpgradeHold {
		return
	}
	changed := false
	for _, rg := range m.groups {
		if rg.State == StateDisabled || rg.ManualFailover {
			continue
		}
		// No peer remains to prove the previous arm-debt handoff; do not let
		// its preempt hold survive a single-node election.
		rg.armDebtYielded = false
		rg.armDebtYieldPeerSession = 0
		rg.armDebtYieldPeerSequence = 0
		rg.armDebtYieldPeerPrimarySequence = 0

		// Non-preempt in cluster mode: don't claim primary on fresh boot
		// before hearing from the peer. The peer may be running as
		// primary — wait for heartbeat timeout to confirm it's truly
		// down. controlInterface != "" indicates cluster mode (heartbeat
		// configured); standalone nodes always elect immediately.
		if !rg.Preempt && !m.peerEverSeen && !m.peerConfirmedAbsent && rg.State == StateSecondary && m.controlInterface != "" {
			continue
		}
		// Readiness gate: block new promotions in cluster mode until
		// interfaces + VRRP are confirmed ready for holdTime. Does not gate
		// standalone mode (no controlInterface).
		//
		// #7161: the gate applies on a COLD BOOT (`!peerEverSeen`) but is
		// bypassed on a genuine peer LOSS (`peerEverSeen && !peerAlive`). The
		// two cases differ for a real reason:
		//
		//   - peer LOSS: an established cluster had a working primary and it
		//     died. A survivor that refuses takeover is a TOTAL OUTAGE, and it
		//     may be the only node that can forward. Fail open.
		//   - cold BOOT: there is no established forwarding to preserve, and a
		//     not-ready node that promotes FORWARDS NOTHING ANYWAY — it claims
		//     the VIPs and the RG while unable to serve them, and denies the
		//     peer a clean takeover. Promoting buys nothing.
		//
		// The prior rationale here read "sync readiness is impossible without a
		// peer". That argued for bypassing a term that is not in this
		// conjunction: `IsReadyForTakeover` consults local interfaces
		// (Monitor.RGInterfaceReady), local VRRP (RGVRRPReady /
		// checkNoRethTakeoverReadiness) and the local userspace dataplane
		// (checkUserspaceTakeoverReadinessFor) — and `fabricReady` is already
		// forced true when the peer is down.
		//
		// #16844: that last premise has a second half inside the userspace
		// term. The #15918 fabric-installability clause (no installable
		// fabric link / PeerMAC="") was NOT peer-aware when added, so on a
		// confirmed-absent cold boot it alone held every data RG secondary
		// until the degraded fallback — fabric readiness was being demanded
		// of a node with no peer to reach. The userspace query now takes
		// peer liveness (TakeoverReadyForPeer) and applies that clause only
		// while the peer is alive, exactly like `fabricReady`. The remaining
		// userspace terms (helper, arming, XSK, mirror, inventory, snapshot)
		// are all local and determinable with no peer, so the cold-boot
		// gate's premise stands.
		//
		// peerEverSeen remains false on a confirmed-absent cold boot, so this
		// gate still applies after the non-preempt hold is released. Only a
		// genuine peer loss (ever seen, now dead) bypasses readiness.
		degradedReason := ""
		if rg.State != StatePrimary && rg.Weight > 0 && m.controlInterface != "" &&
			(m.peerAlive || !m.peerEverSeen) {
			// #7939: the same shared verdict runElection uses. Written out
			// separately here before, which is how the two drifted apart.
			promote, reason := m.readinessGateVerdictLocked(rg)
			if !promote {
				continue
			}
			degradedReason = reason
		}
		oldState := rg.State
		if rg.Weight > 0 {
			m.setLocalRGStateLocked(rg, StatePrimary)
		} else {
			m.setLocalRGStateLocked(rg, StateSecondary)
		}
		if oldState != rg.State {
			changed = true
			reason := "Only node present"
			if degradedReason != "" && rg.State == StatePrimary {
				rg.DegradedPromoted = true
				reason = degradedReason
				slog.Warn("cluster: promoting NOT-READY RG after degraded timeout",
					"rg", rg.GroupID, "reason", degradedReason)
			}
			m.sendEvent(rg.GroupID, oldState, rg.State, reason)
		}
	}
	if changed {
		// #19116: immediately persist/refresh on lone-owner promotion, or
		// immediately unlink on demotion leaving zero local primary RGs.
		m.maybeSyncPeerKnownDownLocked(true)
	}
}

// SetMonitorWeight updates the weight contribution of an interface monitor.
// down=true subtracts weight; down=false restores it.
//
// #6549: this is the CHOKEPOINT that bounds election debt. Together with
// reconcileMonitorDebtsLocked it owns both of the only two writes into
// m.monitorWeights, so clamping here closes the debt domain against EVERY
// producer — including one added later that forgets to bound its own value.
//
// Each producer ALSO bounds the weight where it computes it, because each
// reports that weight somewhere the chokepoint cannot reach (a heartbeat
// monitor entry, a rendered status, an event ledger) and a producer-side
// clamp is the only way the reported value matches the applied one. So this
// is a genuine second belt, not the sole defense:
//
//   - pkg/cluster/monitor.go pollInterfaceMonitors — interface-monitor link
//     transitions. Clamps its own copy, which also feeds the heartbeat
//     monitor section.
//   - pkg/cluster/monitor.go ipTargetWeight / desiredRGIPDebts —
//     ip-monitoring target and aggregate debts. Those bound the value before
//     it reaches the cumulative global-threshold sum, which this chokepoint
//     could not protect: a masked threshold installs NO debt, so
//     SetMonitorWeight is never called at all.
//
// #17132 removed the second producer (pkg/routing's per-apply raw sample
// fed back in by the daemon apply tail): the dampened Monitor is now the
// ONLY interface-monitor producer, so a raw sample can no longer overwrite
// or clear dampened debt between transitions.
func (m *Manager) SetMonitorWeight(rgID int, iface string, down bool, weight int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rg, ok := m.groups[rgID]
	if !ok {
		return
	}

	// Bound the debt to the [0,255] domain the heartbeat weight fields carry.
	// A negative weight is negative DEBT: it credits weight back and cancels a
	// sibling monitor's real failure (fail-open); an over-255 one diverges the
	// local weight from the advertised one (dual primary). Both reach runtime
	// because the tolerant load / peer-sync compile path downgrades the commit
	// gate to a warning (#1960 no-brick).
	//
	// CLAMP DIRECTION — negative maps to 0, deliberately. This was contested in
	// review (clamping to 255 was argued as the fail-CLOSED choice, since an
	// inert monitor can leave a node primary behind a dead link) and settled on
	// 0. Recorded here so it is not re-litigated:
	//
	//   - 0 is an already-legal, operator-reachable state. An interface-monitor
	//     with no `weight` token compiles to exactly 0 and means "monitor this,
	//     contribute no debt". Clamping onto 0 maps invalid input onto an
	//     existing semantic; clamping onto 255 maps it onto a DIFFERENT existing
	//     semantic ("maximally fatal") that the operator never asked for.
	//   - The decisive asymmetry is the peer-push path. The reason this class is
	//     hardened at runtime at all is that configs arrive over HA config-sync.
	//     Under clamp-255, a typo'd `-100` pushed from the peer makes the
	//     RECEIVING node instantly resign its redundancy group the moment that
	//     link flaps — turning the config-sync channel into a remote HA
	//     denial-of-service. Inert-plus-WARN beats auto-resignation there.
	//   - The local authoring path can never produce this at all
	//     (validateChassisClusterStrict hard-rejects it at commit), so the only
	//     ways here are a pre-fix persisted config or a peer push — exactly the
	//     cases where the above holds.
	//
	// Over-255 saturates to 255: that preserves operator intent, and 255 is
	// already the maximum meaningful debt since the group starts there.
	requested := weight
	weight, clamped := config.ClampInterfaceMonitorWeight(weight)

	key := monitorKey{rgID: rgID, iface: iface}

	if down {
		if clamped {
			// Debt-install frequency (a dampened transition, an ip-debt diff,
			// or a config apply), not per-poll-tick — safe at Warn.
			//
			// In practice every current producer bounds the weight before it
			// gets here, so reaching this branch means a producer skipped its
			// own clamp — which is exactly what makes it worth logging. Do NOT
			// read a missing warning here as "no out-of-range weight was
			// configured": the interface-monitor class is reported by
			// reconcileMonitorDebtsLocked against the config that carried it,
			// and the ip-monitoring class is bounded upstream in ipTargetWeight
			// / desiredRGIPDebts. Those are the places to look first.
			slog.Warn("cluster: monitor debt weight out of range, clamped",
				"rg", rgID, "interface", iface,
				"requested", requested, "effective", weight,
				"issue", "#6549")
		}
		// Record the monitor weight and add to failure list.
		m.monitorWeights[key] = weight
		found := false
		for _, f := range rg.MonitorFails {
			if f == iface {
				found = true
				break
			}
		}
		if !found {
			rg.MonitorFails = append(rg.MonitorFails, iface)
			sort.Strings(rg.MonitorFails)
			slog.Warn("cluster: interface monitor failure",
				"rg", rgID, "interface", iface, "weight", weight)
		}
	} else {
		// Remove from failures and delete stored weight.
		delete(m.monitorWeights, key)
		for i, f := range rg.MonitorFails {
			if f == iface {
				rg.MonitorFails = append(rg.MonitorFails[:i], rg.MonitorFails[i+1:]...)
				slog.Info("cluster: interface monitor recovered",
					"rg", rgID, "interface", iface)
				break
			}
		}
	}

	m.recalcWeight(rg)
}

// HasMonitorDebt reports whether rgID currently carries a positive debt on
// iface. It reads only the monitor weights, never the transfer-readiness
// callback. The #19140 member-shim producer uses it to re-assert a charge a
// cluster-side purge dropped (an RG removed and re-added in one commit).
func (m *Manager) HasMonitorDebt(rgID int, iface string) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.monitorWeights[monitorKey{rgID: rgID, iface: iface}] > 0
}

// memberShimDebtLocked reports whether this node carries the #19140 RETH
// member-shim debt on rgID. Caller holds m.mu.
func (m *Manager) memberShimDebtLocked(rgID int) bool {
	return m.monitorWeights[monitorKey{rgID: rgID, iface: RethMemberShimMonitorIface}] > 0
}

// dataplaneArmDebtLocked returns the authoritative arm-monitor debt. Marker
// presence in MonitorFails is not sufficient because a configured cost may be 0.
func (m *Manager) dataplaneArmDebtLocked(rgID int) int {
	return m.monitorWeights[monitorKey{rgID: rgID, iface: DataplaneArmMonitorIface}]
}

// SetStartupSyncHold installs or clears the #16741 startup-sync-hold
// election debt on every RG. While held, the RG's weight sits at the
// arm floor (weight 1): a preempt incumbent on the peer reads that shape
// as "cannot take over" and keeps the RG, so the rejoiner's hold delays
// its takeover without removing the current owner. Clearing the hold
// restores the debt-derived weight and re-runs election, so a
// higher-priority rejoiner takes over through ordinary preempt ordering.
// The cost never reaches weight 0 (it composes with the arm debt at the
// same floor), so a lone held node retains VIP ownership.
func (m *Manager) SetStartupSyncHold(held bool) {
	m.mu.RLock()
	ids := make([]int, 0, len(m.groups))
	for id := range m.groups {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	for _, id := range ids {
		m.SetMonitorWeight(id, startupSyncHoldMonitorIface, held, startupSyncHoldMonitorCost)
	}
}

// maxRedundancyGroupWeight is the full (no-debt) redundancy-group weight AND
// the largest value the weight domain admits. It is both the Junos starting
// weight and the ceiling of the single-byte heartbeat weight field
// (HeartbeatGroup.Weight is uint8, heartbeat.go).
const maxRedundancyGroupWeight = 255

// DataplaneArmMonitorIface is the synthetic interface-monitor name the daemon
// uses to express "this node's dataplane is not ready to serve" as
// redundancy-group weight debt (#7178, #9842).
//
// It is deliberately not a legal Junos or Linux interface name, so it can never
// collide with a configured `track-interface` entry, and it is exported so the
// daemon writes ONE agreed key rather than a string literal on each side.
const DataplaneArmMonitorIface = "__dataplane-arm__"

// DataplaneArmMonitorCost is the weight debt a dataplane that is not ready to
// serve contributes: enough to lose to a healthier peer, but NOT enough to
// reach weight 0.
//
// #7178/#9842: the floor is intentional. An unready node closes kernel transit
// but keeps management reachable; with no peer, it must retain primary/VIP
// ownership rather than resign. For data RGs only (RG0 excluded), the arm-debt
// exception yields only to a peer with greater raw weight that wins the
// receiver's effective-priority/node-ID ordering, even in non-preempt mode
// (#12164). Other monitor debt follows the normal non-preempt rule.
//
// The floor of 1 also mirrors the VRRP `track-interface priority-cost` clamp of
// [1,254]: that machinery already settled that "demoted" means the bottom of
// the range, never out of it.
const DataplaneArmMonitorCost = maxRedundancyGroupWeight - 1

// ArmFloorWeight is the effective RG weight of a node carrying a floor debt
// (dataplane-arm or startup-sync hold). Any weight at or below this floor
// indicates the node is unarmed, drained, or monitor-failed and is NOT
// takeover-ready (#16741, #19396).
const ArmFloorWeight = maxRedundancyGroupWeight - DataplaneArmMonitorCost

// startupSyncHoldMonitorIface is the election-debt key for the startup
// session-sync hold (#16741). It carries the same floor-1 cost as the
// dataplane-arm debt: they compose to weight 1 rather than stacking to
// 0, so a held node with no peer still retains primary/VIP ownership,
// and a held node's heartbeat advertises the arm floor — the shape a
// preempt incumbent must not yield to.
const startupSyncHoldMonitorIface = "__session-sync-startup-hold__"

// startupSyncHoldMonitorCost is the election debt a startup sync hold
// contributes while it is active. Same value as the arm cost by design:
// both bottom out at weight 1 and neither may resign a standalone node.
const startupSyncHoldMonitorCost = maxRedundancyGroupWeight - 1

// RethMemberShimMonitorIface is the election-debt key for a node whose RETH
// data member has positively lost its XDP shim (#19140). The link stays up, so
// the interface monitor sees nothing, and #19110 readiness gates only a
// STANDBY's promotion. Meanwhile the #10302 fence drops that member's
// transit and AF_XDP never sees it, so a primary keeping full weight would
// black-hole the RG's traffic on that RETH indefinitely (#19110 removed the
// background re-attach). The daemon's transit-gate tick sets this per RG after
// a grace (pkg/daemon, member_shim_debt_19140.go).
//
// The debt moves nothing by itself: it carries NO weight, and the owner never
// yields on it. It is listed with the RG's monitor failures and rides the
// heartbeat as a reserved monitor marker (memberShimWireMonitorsLocked). A
// HEALTHY peer that sees the marker requests the RG through the ordinary
// transfer protocol on its own live readiness (member_shim_takeover_19140.go).
const RethMemberShimMonitorIface = "__reth-member-shim__"

// RethMemberShimMonitorCost is the value stored for the debt. It only marks
// the debt present: monitorDebtTotalLocked skips this key, so the RG's weight
// is unchanged (a lone owner keeps the RG at its weight).
const RethMemberShimMonitorCost = 1

// HelperCrashLoopMonitorIface is the election-debt key for a userspace helper
// that has exhausted its restart backoff. Unlike ordinary dataplane-arm debt,
// a persistent helper crash loop resigns the RG so a non-preempt incumbent
// cannot retain ownership while its attached shim drops transit.
const HelperCrashLoopMonitorIface = "__userspace-helper-crash-loop__"

// HelperCrashLoopMonitorCost drives the effective weight to zero. A zero
// weight is required to demote a non-preempt incumbent; the dataplane-arm debt
// intentionally bottoms out at 1 to keep standalone nodes eligible.
const HelperCrashLoopMonitorCost = maxRedundancyGroupWeight

// rgWeightFromDebt converts a redundancy group's accumulated monitor debt into
// its effective weight, bounded to [0, maxRedundancyGroupWeight].
//
// The floor has always been enforced (a debt larger than 255 resigns the group
// at weight 0). #6549 adds the CEILING, which is what keeps the local weight
// and the advertised weight from diverging: buildHeartbeat marshals the weight
// as `uint8(rg.Weight)` while the local election reads the raw int, so a weight
// above 255 truncates on the wire (355 -> 99) and the two nodes compute
// different effective priorities from identical state — both can elect primary,
// putting a duplicate VIP and duplicate RETH virtual MAC on the LAN. A NEGATIVE
// debt is the way that happens in practice: an interface-monitor weight is
// operator-supplied and the tolerant load / peer-sync compile path only WARNS
// on an out-of-range one (#1960 no-brick), so `weight -100` on a down monitor
// reaches here as totalLost == -100.
//
// Bounding here rather than only at the marshal boundary is deliberate: a
// marshal-side clamp would still leave the local view (355) disagreeing with
// the advertised one (255). The weight domain itself has to be closed, and it
// is closed for EVERY debt source — interface monitors, ip-monitoring targets,
// and any future SetMonitorWeight caller — not just the configured one.
func rgWeightFromDebt(totalLost int) int {
	w := maxRedundancyGroupWeight - totalLost
	if w < 0 {
		return 0
	}
	if w > maxRedundancyGroupWeight {
		return maxRedundancyGroupWeight
	}
	return w
}

// recalcWeight recalculates the effective weight for a redundancy group
// and triggers re-election if needed.
//
// #16743: while the ISSU drain pin (forcedSecondary) is set, the weight
// stays 0. Without this, any recalc — e.g. the daemon apply tail feeding
// every interface monitor through SetMonitorWeight on every commit or peer
// config sync — recomputes 255 from (empty) monitor debt and silently
// un-drains the node: its heartbeat then advertises weight 255 at the
// higher priority, the peer preempt-yields, and this node's ManualFailover
// arm parks it secondary, leaving no owner.
func (m *Manager) recalcWeight(rg *RedundancyGroupState) {
	oldWeight := rg.Weight
	if rg.forcedSecondary {
		rg.Weight = 0
	} else {
		rg.Weight = rgWeightFromDebt(m.monitorDebtTotalLocked(rg))
	}
	if oldWeight != rg.Weight {
		slog.Info("cluster: weight changed",
			"rg", rg.GroupID, "old", oldWeight, "new", rg.Weight)
	}
	if m.peerAlive {
		m.runElection()
	} else {
		m.electSingleNode()
	}
}

// monitorDebtTotalLocked returns effective monitor debt for an RG. The
// dataplane-arm and startup-sync holds share the larger of their debts instead
// of adding together: their normal floor-sized costs bottom out at weight 1,
// while an explicit full debt (255) on either reserved key still resigns the
// RG. Every other monitor debt remains additive. Caller must hold m.mu.
func (m *Manager) monitorDebtTotalLocked(rg *RedundancyGroupState) int {
	totalLost, holdLost := 0, 0
	for _, iface := range rg.MonitorFails {
		weight := m.monitorWeights[monitorKey{rgID: rg.GroupID, iface: iface}]
		switch iface {
		case DataplaneArmMonitorIface, startupSyncHoldMonitorIface:
			if weight > holdLost {
				holdLost = weight
			}
		case RethMemberShimMonitorIface:
			// #19140: a marker the peer reads, never weight. At the arm
			// floor (weight 1) it would inherit the election paths that
			// promote a peer at that floor whatever the peer's readiness,
			// and the RG could move outside the transfer protocol.
		default:
			totalLost += weight
		}
	}
	return totalLost + holdLost
}

// reconcileMonitorDebtsLocked realigns each RG's installed interface-monitor
// debt with the COMPLETE current desired monitor set (#5080). It is the
// stale-debt half of the reconcile invariant: UpdateConfig otherwise only
// swaps the desired monitor slice, so a debt installed for a monitor that the
// operator later REMOVES or CHANGES (interface renamed) would persist,
// stranding a healthy node secondary even though the failed monitor is gone.
//
// Two corrections are applied against m.monitorWeights (which holds exactly the
// set of currently-failed monitors, kept in sync with each RG's MonitorFails):
//
//   - Removed/changed keys — a monitor whose (rgID, iface) is no longer desired
//     has its debt cleared (weight deleted, name dropped from MonitorFails).
//   - Changed weights — a still-failed monitor whose configured weight changed
//     has its debt re-derived to the new weight. The interface stays down, so
//     no dampening transition would re-fire SetMonitorWeight; the reconcile
//     must apply it here.
//
// Each affected RG's effective weight is then recomputed from its now-current
// debt set. The caller (UpdateConfig) re-runs the election after this returns,
// so no election is triggered here. Must be called with m.mu held.
//
// This reconcile touches INTERFACE-monitor debt ONLY. IP-monitoring debt lives
// in the same m.monitorWeights / rg.MonitorFails structure (installed by
// SetMonitorWeight from the ip-monitor path under "ip:<addr>" and the aggregate
// ipAggregateMonitorName) but is owned by the Monitor's reconcileRGIPDebts,
// which drives it to the desired set every poll. `desired` here is built only
// from InterfaceMonitors, so ip keys are skipped in the removal loop
// (isIPMonitorName) — deleting them would wipe LIVE ip-monitoring debt on any
// unrelated config change and fail open (#5080 fold).
func (m *Manager) reconcileMonitorDebtsLocked(cfg *config.ClusterConfig) {
	// Build the complete desired interface-monitor key→weight map.
	desired := make(map[monitorKey]int)
	for _, rg := range cfg.RedundancyGroups {
		for _, im := range rg.InterfaceMonitors {
			// #6549: bound the configured debt. The strict commit path already
			// rejected an out-of-range weight (validateChassisClusterStrict);
			// the tolerant load / peer-sync path only WARNS (#1960 no-brick),
			// so a persisted or peer-pushed config can still carry one here.
			w, clamped := config.ClampInterfaceMonitorWeight(im.Weight)
			if clamped {
				// Config-apply frequency, not per-poll — safe at Warn.
				slog.Warn("cluster: interface-monitor weight out of range, clamped",
					"rg", rg.ID, "interface", im.Interface,
					"configured", im.Weight, "effective", w,
					"issue", "#6549")
			}
			desired[monitorKey{rgID: rg.ID, iface: im.Interface}] = w
		}
	}

	affected := make(map[int]struct{})

	// Clear debt for monitors no longer desired (removed, or the monitored
	// interface was changed to a different name).
	for key := range m.monitorWeights {
		// IP-monitor debts share monitorWeights / MonitorFails with
		// interface-monitor debts but are OWNED by reconcileRGIPDebts, which
		// drives them to the desired set on every poll and clears removed ones
		// (whole-RG teardown at RG removal handles a dropped RG). `desired`
		// here is built only from InterfaceMonitors, so an ip key would always
		// look "no longer desired" — deleting it would wipe a LIVE ip-monitoring
		// debt on any unrelated config change, recompute the RG weight without
		// it, and fail open (a node with a dead monitored uplink could win
		// election). Skip every ip key (#5080 fold).
		// #8338: skip every key this reconciler does not OWN, not just the IP
		// class. The previous shape exempted only `isIPMonitorName`, so the
		// reserved `__dataplane-arm__` debt — which is never in `desired`,
		// because `desired` is built solely from InterfaceMonitors — was
		// deleted by every commit that reached here. The daemon's
		// `applyTransitElectionDebt` is edge-triggered from readiness and
		// supervisor transitions, so a commit taken while unready could lose
		// the penalty and let a blackholed node win the RG.
		//
		// Ownership is now POSITIVE. Reserved debts are safe by default rather
		// than requiring someone to remember each exemption here.
		if isReservedMonitorName(key.iface) {
			continue
		}
		if _, ok := desired[key]; ok {
			continue
		}
		delete(m.monitorWeights, key)
		if rg, ok := m.groups[key.rgID]; ok {
			for i, f := range rg.MonitorFails {
				if f == key.iface {
					rg.MonitorFails = append(rg.MonitorFails[:i], rg.MonitorFails[i+1:]...)
					break
				}
			}
			affected[key.rgID] = struct{}{}
		}
	}

	// Reapply a changed weight for a monitor that is still failed.
	for key, w := range desired {
		if cur, ok := m.monitorWeights[key]; ok && cur != w {
			m.monitorWeights[key] = w
			affected[key.rgID] = struct{}{}
		}
	}

	// Recompute the effective weight of each affected RG from its now-current
	// debt set (mirrors recalcWeight's arithmetic without re-electing).
	// #16743: a forced-secondary RG keeps weight 0 here too — UpdateConfig
	// runs this on every commit, so recomputing from debt would un-drain it
	// exactly as recalcWeight would.
	for rgID := range affected {
		rg, ok := m.groups[rgID]
		if !ok {
			continue
		}
		oldWeight := rg.Weight
		if rg.forcedSecondary {
			rg.Weight = 0
		} else {
			rg.Weight = rgWeightFromDebt(m.monitorDebtTotalLocked(rg))
		}
		if oldWeight != rg.Weight {
			slog.Info("cluster: monitor debt reconciled on config change",
				"rg", rgID, "old", oldWeight, "new", rg.Weight)
		}
	}
}

// localWeightIsMonitorDebtLocked reports whether rg.Weight is the
// monitor-debt-derived weight AND that derivation consumed real debt
// (#16736). It positively separates monitor debt (interface monitors,
// ip-monitoring, helper-crash-loop cost — all installed through
// SetMonitorWeight into monitorWeights/MonitorFails) from a weight
// pinned to 0 by ForceSecondary, which sets Weight=0 directly without
// installing debt of 255: with no debt the derived weight is 255, and
// with partial debt it is >0, so a pinned 0 fails the equality. A
// kernel-upgrade hold never reaches the caller (electRG returns
// first) and does not touch Weight at all. Caller must hold m.mu.
func (m *Manager) localWeightIsMonitorDebtLocked(rg *RedundancyGroupState) bool {
	totalLost := m.monitorDebtTotalLocked(rg)
	return totalLost > 0 && rg.Weight == rgWeightFromDebt(totalLost)
}

// readinessGateVerdictLocked is the ONE readiness-gate decision, shared by both
// election paths.
//
// #7939: it exists because the two paths had separate copies and they diverged.
// #7161 put the degraded-promotion fallback in electSingleNode only. runElection
// — the path taken whenever `peerAlive` is true, which is where a cluster spends
// its life — kept a bare gate with no fallback, so #7161's guarantee that "a
// readiness bug can never cost the cluster both nodes" held on the path a
// cluster is almost never on and not on the path it is almost always on.
//
// That was observed live, not derived: after a routine cluster-deploy, RG1 sat
// SECONDARY ON BOTH NODES indefinitely with `userspace XSK liveness not proven`,
// logging twice a second for minutes. It could not self-heal, because proving
// XSK liveness requires traffic and traffic requires a primary — the gate was
// holding shut the only thing that could open it. It recovered only when traffic
// was driven through the cluster by hand.
//
// Note what the divergence did to the fallback's own contract. #7161 required a
// fallback NOT gated on any peer condition, precisely so it would fire when the
// peer situation is what is wrong. Living only in electSingleNode gated it on a
// peer condition anyway — just at the placement level rather than inside the
// timer — which is the #110 shape one layer up: a fallback that cannot fire in
// the case it exists for.
//
// #19265: the degraded-promotion fallback exists to prevent an ownerless RG
// (both nodes secondary or single-node cold boot) — NEVER to steal ownership
// from a live peer that already reports StatePrimary. Under preempt, a
// higher-priority (or tie-winning) standby that is not takeover-ready due to a
// non-arm blocker (weight 255, arm-debt 0, !rg.Ready) still receives
// electLocalPrimary from electRG while the peer is healthy PRIMARY. Arming the
// degraded timer there would promote the unready standby DEGRADED after
// degradedPromoteTimeout and force the healthy incumbent primary to yield.
// When a live peer owns the RG (StatePrimary), hold secondary without arming
// the degraded timer and clear any timer/window previously armed while the peer
// was secondary; runElection's peerYieldedOwnership arm still fails open if
// that peer reports Weight <= 0 (#9452).
//
// Returns (promote, degradedReason). promote=false means hold this RG secondary
// and the caller must not advance it. A non-empty degradedReason means promote
// ANYWAY and say so loudly — the RG is not ready, and staying secondary is worse.
//
// Caller must hold m.mu.
func (m *Manager) readinessGateVerdictLocked(rg *RedundancyGroupState) (bool, string) {
	if rg.IsReadyForTakeover(m.takeoverHoldTime) {
		return true, ""
	}
	if m.peerAlive {
		if pg, ok := m.peerGroups[rg.GroupID]; ok && pg.State == StatePrimary {
			m.disarmDegradedFallbackLocked(rg)
			return false, ""
		}
	}
	if reason, ok := m.degradedPromoteDueLocked(rg); ok {
		return true, reason
	}
	m.armDegradedTimerLocked(rg)
	return false, ""
}

// peerYieldedOwnership reports whether the peer is ALIVE and telling us it is
// NOT the owner of this redundancy group, plus the operator-facing phrasing for
// why. When it is true, holding the local node secondary leaves the RG owned by
// NEITHER node.
//
// #9452: this is the THIRD case in the readiness gate's taxonomy and it was
// missing. electSingleNode's own comment already distinguishes the two the gate
// knew about, and the distinction is sound:
//
//   - peer LOSS: fail OPEN. An established cluster had a working primary and it
//     died; a survivor that refuses takeover is a total outage.
//   - cold BOOT: HOLD. There is no established forwarding to preserve, and a
//     not-ready node that promotes forwards nothing anyway while denying the
//     peer a clean takeover.
//
// Neither describes a peer that is up, reachable, and has just DEMOTED ITSELF.
// The cold-boot argument does not apply — there IS established forwarding, and
// it stops the instant the peer steps down. And unlike peer LOSS there is no
// split-brain hazard to weigh against promoting: the peer is not claiming the
// RG, it is telling us it gave it up. So this case fails OPEN like peer loss,
// not shut like a cold boot.
//
// MEASURED, not derived. `request chassis cluster failover redundancy-group N`
// demotes the local primary immediately and the peer's promotion then went
// through the bare gate. Issued inside the bounded #7162 30s startup promotion
// hold on a node that had just rejoined after a crash, that left RG0/RG1/RG2
// owned by NEITHER node for the REMAINDER of the hold — 19s on the #9452
// reproduction, and up to the full 30s — while the CLI had already reported
// "Manual failover triggered for redundancy group N". Nothing answered
// proxy-ARP for the pool-NAT address in that window.
//
// The iperf3 average over the same run also fell from 22.5 to 18.1 Gbit/s, and
// that is NOT this defect. The arithmetic invited the conclusion — ~25s of a
// 120s stream carrying nothing is about the right shortfall — and the fix
// refuted it: with the ownership gap closed to 0-1s, two runs came back at 18.9
// and 20.3 against a [21.4, 23.6] green band. Closing the gap bought well under
// what the theory predicted, and the 1.4 spread between two identical runs is
// itself a third of the remaining gap. A separate signal, tracked as #9484,
// and recorded here because the coincidence is convincing.
//
// Note the arms are ways a live peer can report non-ownership. StateSecondaryHold
// is an explicit transfer-out. Weight 0 is a wire non-owner shape: it can be
// an explicit resignation or a kernel-upgrade hold's advertisement clamp. An
// explicitly zero-weight local node is forced SECONDARY unconditionally by
// electRG. A held node keeps its local weight; its hold blocks election before
// readiness gates, while buildHeartbeat advertises weight 0. A not-ready
// receiver therefore fails open and may promote DEGRADED from a held peer
// (F4), improving availability over remaining ownerless. The unchanged wire
// format cannot distinguish the clamp from explicit resignation, so the
// reported reason names the peer's weight rather than claiming it chose to
// resign.
//
// A secondary peer at the intentional arm-debt floor (weight 1, #12164) is the
// third arm when this node observed it PRIMARY earlier in the peer's current
// session. This history bit is not a proof of a particular transition; the
// current secondary/floor state is consistent with a holder that has yielded.
// The observed-primary gate is load-bearing: every fresh HA RG starts
// SECONDARY at weight 1 until XDP is proven, so without it a cold-booting peer
// would read as "yielded" and a not-ready node would promote DEGRADED
// immediately, skipping the #7161/#9452 cold-boot and #7162 startup holds
// (MAJOR-2). A secondary peer never observed primary — cold boot, or a standby
// that never held the RG — is NOT included.
func peerYieldedOwnership(peerGroup *PeerGroupState) (string, bool) {
	if peerGroup == nil {
		// No peer group info is peer LOSS or a peer that has not reported this
		// RG. Both are the electSingleNode / degraded-timer domain, not this
		// one — and a partitioned peer may still be forwarding as primary, so
		// promoting a not-ready node here would risk a dual-active.
		return "", false
	}
	if peerGroup.State == StateSecondaryHold {
		return "peer transferred out (secondary-hold)", true
	}
	if peerGroup.Weight <= 0 {
		return "peer reports weight 0", true
	}
	// #12164 F1: a live secondary at the arm-debt floor, observed PRIMARY
	// earlier in this peer session, has yielded. The yield rule that
	// produced this shape requires a live echo lease, so a stale frame
	// cannot fabricate it.
	if peerGroup.State == StateSecondary && peerGroup.Weight == 1 && peerGroup.peerWasPrimaryThisSession {
		return "peer yielded at the arm-debt floor (weight 1)", true
	}
	return "", false
}

// readinessReasonText renders an RG's readiness reasons for an operator-facing
// message, with a non-empty fallback so a promotion reason never reads as an
// empty parenthesis when readiness was never reported at all.
func readinessReasonText(rg *RedundancyGroupState) string {
	if len(rg.ReadinessReasons) > 0 {
		return strings.Join(rg.ReadinessReasons, ", ")
	}
	return "readiness not reported"
}

// degradedPromoteDueLocked reports whether the #7161 cold-boot readiness gate
// has held this RG secondary for longer than degradedPromoteTimeout, and the
// operator-facing reason if so.
//
// It reads only rg.NotReadySince and the clock. It consults NO peer condition —
// that is the point. #110's armSyncReadyTimer bails its callback on
// !d.syncPeerConnected, so its fallback never fires in exactly the peer-absent
// case it exists for; a fallback gated on the condition it compensates for is
// not a fallback.
//
// Caller must hold m.mu.
func (m *Manager) degradedPromoteDueLocked(rg *RedundancyGroupState) (string, bool) {
	if m.degradedPromoteTimeout <= 0 || rg.NotReadySince.IsZero() {
		return "", false
	}
	held := time.Since(rg.NotReadySince)
	if held < m.degradedPromoteTimeout {
		return "", false
	}
	why := readinessReasonText(rg)
	return fmt.Sprintf(
		"Promoted DEGRADED after %s not ready (%s); forwarding may be impaired",
		held.Round(time.Second), why), true
}

// armDegradedTimerLocked stamps when the cold-boot gate first declined this RG
// and schedules the wakeup that lets the degraded fallback actually fire.
//
// Both halves live HERE, at the decline site, rather than in SetRGReady. A
// cold-boot RG starts not-ready and may never see a readiness TRANSITION, so
// arming from SetRGReady's transition branch would leave the fallback unarmed in
// precisely the case it exists for. The decline site, by construction, runs
// exactly when the fallback is needed.
//
// Caller must hold m.mu.
func (m *Manager) armDegradedTimerLocked(rg *RedundancyGroupState) {
	if m.degradedPromoteTimeout <= 0 {
		return
	}
	if rg.NotReadySince.IsZero() {
		rg.NotReadySince = time.Now()
	}
	if rg.degradedTimer != nil {
		return
	}
	remaining := m.degradedPromoteTimeout - time.Since(rg.NotReadySince)
	if remaining < 0 {
		remaining = 0
	}
	rgID := rg.GroupID
	var timer *time.Timer
	timer = time.AfterFunc(remaining, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		// Quiesced manager (#4716) and stale-RG (#5245) guards, matching
		// holdTimer: a timer that had already fired races config teardown.
		if m.stopped {
			return
		}
		cur, ok := m.groups[rgID]
		if !ok || cur != rg {
			return
		}
		if rg.degradedTimer != timer {
			return
		}
		rg.degradedTimer = nil
		if rg.Ready || rg.NotReadySince.IsZero() {
			return
		}
		slog.Warn("cluster: degraded-promotion timeout expired, re-evaluating election",
			"rg", rgID, "not_ready_for", time.Since(rg.NotReadySince).Round(time.Second))
		// Deliberately NOT branched on m.peerAlive. This fallback exists for the
		// peer-absent case; routing it through runElection when a peer appeared
		// meanwhile is still correct, because runElection has its own gate.
		if m.peerAlive {
			m.runElection()
		} else {
			m.electSingleNode()
		}
	})
	rg.degradedTimer = timer
}

// disarmDegradedFallbackLocked stops any pending degraded-promotion timer and
// clears NotReadySince without resetting DegradedPromoted. Used when a live
// peer already owns the RG (StatePrimary), so a previously armed cold-boot
// fallback cannot fire noisily or leave a stale NotReadySince window that would
// trigger immediate degraded promotion if the peer later restarts (#19265).
// Caller must hold m.mu.
func (m *Manager) disarmDegradedFallbackLocked(rg *RedundancyGroupState) {
	if rg.degradedTimer != nil {
		rg.degradedTimer.Stop()
		rg.degradedTimer = nil
	}
	rg.NotReadySince = time.Time{}
}

// clearDegradedStateLocked cancels the fallback once the RG is ready again, so a
// later decline starts a fresh continuous-not-ready window rather than inheriting
// a stale one. Caller must hold m.mu.
func (m *Manager) clearDegradedStateLocked(rg *RedundancyGroupState) {
	rg.NotReadySince = time.Time{}
	// #7942: DegradedPromoted had TWO setters (electSingleNode and, since
	// #7939, runElection) and NO clearer, so once an RG was promoted while not
	// ready it reported that for the life of the process — including after it
	// became ready and was re-promoted normally. The flag answers "is this RG
	// forwarding while not ready", which is a statement about NOW, not a
	// permanent record of something that once happened.
	//
	// This is the natural home for the reset: this function already runs on the
	// become-ready edge, which is exactly when the claim stops being true.
	//
	// Latent rather than live when found — the field has no production reader
	// yet, only tests — but that is precisely why it needed fixing now. A field
	// with two setters and no reset is correct only until someone renders it,
	// and then it reads "degraded" on a healthy cluster.
	rg.DegradedPromoted = false
	if rg.degradedTimer != nil {
		rg.degradedTimer.Stop()
		rg.degradedTimer = nil
	}
}
