package cluster

import (
	"fmt"
	"log/slog"
	"time"
)

// Confirmed peer fencing policy (#7147).

const (
	// PeerFencingDisableRG is the original best-effort fence: send
	// syncMsgFence and take over regardless. Behaviour is unchanged by #7147.
	PeerFencingDisableRG = "disable-rg"

	// PeerFencingDisableRGConfirmed sends a SEQUENCED fence before the
	// single-node election and waits, bounded, for the peer to confirm that it
	// disabled every redundancy group in its live config.
	//
	// It is strictly an ORDERING guarantee for the reachable-peer case, never
	// an availability risk — every failure path proceeds with the takeover.
	PeerFencingDisableRGConfirmed = "disable-rg-confirmed"
)

// FenceConfirmTimeout bounds the wait for a peer fence acknowledgement.
//
// HOW THIS NUMBER WAS CHOSEN, and why it is a constant rather than a knob.
//
// The wait can only be entered when the session-sync socket is live
// (SendFenceAwait returns immediately with "peer not connected" otherwise), so
// the ordinary dead-peer takeover never spends any of it.
//
// WHAT THE PEER ACTUALLY DOES BEFORE IT CAN ANSWER. This was mis-sized at
// first, on the assumption that the receiver's fence is a fabric round trip
// plus "a handful of dataplane writes". It is not. Each RG's
// SetRGActive(false) reaches userspace Manager.UpdateRGActive, which takes the
// helper manager's OWN mutex — shared with the 1/s status poll, session
// installs and snapshot apply — and issues an `update_ha_state` request on the
// shared control socket, whose base deadline is controlBaseDeadline = 3s
// (pkg/dataplane/userspace/process_control.go). That happens once per RG,
// sequentially, and the reply then queues behind s.writeMu, which a stalled
// send loop can hold for syncWriteDeadline = 2s. A peer loss frequently
// follows a fabric reconnect, i.e. exactly when that socket is most contended.
//
// So no bound short enough to sit in a takeover path can GUARANTEE the ack
// arrives. This value is therefore a POLICY bound, not a derivation of the
// peer's worst case: wait long enough that an uncontended cluster — where the
// round trip is milliseconds — actually gets its confirmation, and fail open
// rather than let a contended control socket hold the takeover.
//
// 1s is that compromise. It comfortably covers several control round trips on
// an idle helper, it is bounded well below a single 3s control deadline so a
// genuinely wedged socket fails open instead of stalling, and it is on the
// order of the ~1s heartbeat detection (200ms interval x threshold 5) that
// already elapsed before this code runs — not the ~60ms VRRP number, which
// this path is not on. FenceAcksTimedOut is what tells an operator the bound
// is being exceeded in practice.
//
// It is not configurable because there is no operator input that would improve
// it: shorter stops the gate ever engaging on a loaded fabric, longer extends
// an outage window in the only case that reaches it, and the policy leaf
// already expresses the one decision an operator actually has (gate, or do
// not).
const FenceConfirmTimeout = 1 * time.Second

func (m *Manager) markFenceUnconfirmedLocked(reason string) {
	m.fenceUnconfirmedReason = reason
	m.fenceUnconfirmedAt = time.Now()
	if !m.peerAlive {
		slog.Warn("cluster: dual-primary risk: peer-loss decision lacks confirmed fencing",
			"reason", reason)
	}
}

func (m *Manager) clearFenceUnconfirmedLocked() {
	m.fenceUnconfirmedReason = ""
	m.fenceUnconfirmedAt = time.Time{}
}

func formatFenceUnconfirmedStatus(reason string, at time.Time) string {
	return fmt.Sprintf("Peer-loss decision: UNCONFIRMED (peer fence unconfirmed: %s, since %s)",
		reason, at.Format("Jan 02 15:04:05"))
}

// formatFenceUnconfirmedAlarm reports active risk when a peer-loss decision is
// not backed by peer-fence confirmation. Readiness may keep an RG secondary:
// this alarm describes unresolved peer ownership, not a local promotion.
func formatFenceUnconfirmedAlarm(reason string, at time.Time) string {
	return fmt.Sprintf("dual-primary risk: Peer-loss decision: UNCONFIRMED (peer fence unconfirmed: %s, since %s)",
		reason, at.Format("Jan 02 15:04:05"))
}

// UnconfirmedTakeoverAlarm returns the active dual-primary-risk alarm when a
// peer-loss decision lacks fence confirmation, regardless of whether local
// readiness permits promotion. A live-peer abort remains silent.
func (m *Manager) UnconfirmedTakeoverAlarm() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.peerAlive || m.fenceUnconfirmedReason == "" {
		return ""
	}
	return formatFenceUnconfirmedAlarm(m.fenceUnconfirmedReason, m.fenceUnconfirmedAt)
}

// awaitPeerFenceLocked runs the confirmed peer fence.
//
// Called with m.mu HELD; it releases the lock across the network wait and
// re-acquires it before returning, exactly as the `disable-rg` fence branch in
// handlePeerTimeout does. handlePeerTimeout holds m.mu via defer, so the caller
// keeps the lock afterwards either way.
//
// It reports whether handlePeerTimeout may proceed with the peer-loss
// takeover. It returns false only when a peer heartbeat arrived during the
// wait AND the fence did not confirm (#14158): the peer proved itself alive
// on the control link but was never told to relinquish, so promoting here
// would be dual-active. Every other outcome returns true.
//
// IT ALWAYS RETURNS AND NEVER BLOCKS THE TAKEOVER INDEFINITELY (the single
// abort above is not a block: it defers to the live peer, whose next
// heartbeat timeout re-runs this path if it then goes silent). That is the
// central safety property, so it is worth stating what each path costs:
//
//   - no confirm function armed: returns immediately.
//   - peer not connected: SendFenceAwait returns immediately. This is the
//     ordinary dead-peer takeover and it is why the policy does not slow it
//     down — with no socket there is nothing to wait on.
//   - peer predates #7147: SendFenceAwait returns immediately on the missing
//     capability, so a rolling upgrade never pays the timeout.
//   - write failed: returns immediately.
//   - peer answered: the common reachable-peer case, one fabric round trip.
//   - peer silent with a live socket: bounded by FenceConfirmTimeout, then
//     proceeds anyway.
//   - heartbeat arrived during the wait and the fence did NOT confirm:
//     abort the takeover (#14158, below).
//
// A takeover that proceeded WITHOUT confirmation is recorded to the EventFence
// history with the reason and rendered as degraded in both status views. Even
// a positive ack is only a point-in-time dataplane-suppression receipt; it is
// not dual-primary exclusion or proof that the peer released its VIPs. Timeout
// outcomes are also counted in SyncStats.FenceAcksTimedOut.
//
// TWO CONSEQUENCES OF RELEASING m.mu HERE.
//
// First, this widens a window that `disable-rg` does not have. Under
// `disable-rg` the peer-loss decision and electSingleNode run under one
// unbroken hold of m.mu; here the lock is released between them, so a peer
// heartbeat can land during the wait and set peerAlive back to true before
// the election runs. What happens then depends on the fence outcome
// (#14158):
//
//   - Fence CONFIRMED: the peer has relinquished, so the takeover commits
//     (and must, or the readiness gate strands both nodes secondary — see
//     the re-assertion comment in the body).
//   - Fence NOT confirmed (error or negative ack) and a heartbeat landed:
//     the peer is alive and was never told to relinquish. Committing to
//     the takeover would promote this node alongside a live primary —
//     transient dual-active. So this aborts: the heartbeat's peer state
//     stands, its election already ran, and no electSingleNode follows.
//     If the peer then truly dies, the next heartbeat timeout re-runs the
//     whole path. Unconfirmed outcomes are still marked degraded.
//   - Fence not confirmed and NO heartbeat landed: fail open as before —
//     the peer is silent, so there is no live primary to collide with.
//     (The #2080 pre-guard re-check at the top of handlePeerTimeout still
//     applies; it runs BEFORE a fence attempt and the takeover decision.)
//
// Second, on WHICH goroutine this blocks — the answer matters, because
// believing it was the receive path is what made the hazard above look
// impossible. handlePeerTimeout runs on heartbeatReceiver.timeoutLoop, a
// dedicated ticker goroutine (heartbeat.go), NOT on the frame-receive path
// that runs handlePeerHeartbeat. Those are different goroutines, so the
// receive path keeps running for the whole wait — which is precisely how a
// late heartbeat gets in to flip peerAlive.
//
// The cost of the wait itself is therefore only a delayed next timeout tick,
// which is harmless: the re-entry hits handlePeerTimeout's `!m.peerAlive`
// early return. The wait is not moved to a goroutine because a fence that
// completed asynchronously could not gate the election it exists to precede.
func (m *Manager) awaitPeerFenceLocked() bool {
	fn := m.peerFenceConfirmFn
	if fn == nil {
		reason := "sync not available"
		slog.Warn("cluster: fence: sync not available, taking over without peer confirmation")
		m.history.Record(EventFence, -1, "Fence skipped: sync not available")
		m.markFenceUnconfirmedLocked(reason)
		return true
	}

	// Release the lock for the network call + bounded wait.
	m.mu.Unlock()
	ack, err := fn(FenceConfirmTimeout)
	m.mu.Lock()
	// #19181: Manager.Stop() may have run while m.mu was released across the
	// fence wait; bail before mutating peerAlive/fenceUnconfirmedReason or
	// recording EventFence history on a quiesced manager.
	if m.stopped {
		return false
	}
	// THE SAME WINDOW, READ IN THE OPPOSITE DIRECTION (#14158).
	//
	// A heartbeat that landed during the wait set peerAlive=true and rebuilt
	// peerGroups for a live peer, and handlePeerHeartbeat already ran the
	// peer-aware election against it. If the fence did NOT confirm — it
	// errored (e.g. fabric sync down while the control link lives) or the
	// peer reported an incomplete fence — the peer was never told to
	// relinquish and may still be primary. Re-asserting peerAlive=false and
	// electing single-node would promote this node alongside it:
	// transient dual-active. So detection is peerAlive ITSELF: it was false
	// when the wait was entered (handlePeerTimeout cleared it) and only
	// handlePeerHeartbeat sets it, so peerAlive==true on re-lock means
	// exactly "a heartbeat landed during the wait". Abort the takeover:
	// leave the heartbeat's state and election outcome standing.
	if m.peerAlive && (err != nil || !ack.Confirmed()) {
		if err != nil {
			m.markFenceUnconfirmedLocked(err.Error())
		} else {
			m.markFenceUnconfirmedLocked(ack.Reason())
		}
		slog.Warn("cluster: fence: aborting takeover, peer heartbeat arrived during fence wait and fence was not confirmed")
		m.history.Record(EventFence, -1, "Fence not confirmed and peer heartbeat arrived during wait, takeover aborted")
		return false
	}
	// RE-ESTABLISH THE PEER-LOST DECISION. This is not defensive tidying; it
	// repairs an atomicity that releasing m.mu above breaks, and getting it
	// wrong strands the cluster with NO primary.
	//
	// handlePeerTimeout sets m.peerAlive = false specifically so that
	// electSingleNode's #7161 readiness gate — armed only when
	// `m.controlInterface != "" && (m.peerAlive || !m.peerEverSeen)`
	// (election.go) — is BYPASSED on a genuine peer loss. Pre-#7147 that write
	// and the election ran under one unbroken hold, so nothing could flip it in
	// between. The wait above opens exactly that window, and
	// handlePeerHeartbeat runs on a DIFFERENT goroutine that is blocked on
	// m.mu: the moment we release it, a late heartbeat frame can set
	// peerAlive = true.
	//
	// The consequence is not a stale field. It re-arms the readiness gate, so
	// electSingleNode reaches `if !promote { continue }` and declines to
	// promote — AFTER the fence has already driven every RG on the peer to
	// rg_active=false. Peer dark, this node passive: the total outage this
	// policy exists to avoid, produced by the policy itself.
	//
	// So when the fence CONFIRMED (the only way to reach here with
	// peerAlive set), the peer-loss decision, which was made and acted on
	// before the fence went out, is re-asserted. It is honest as well as
	// necessary: we have just told the peer to relinquish everything, so
	// "the peer does not own its groups" is exactly the state we created. A
	// genuinely-recovered peer re-establishes peerAlive on its next
	// heartbeat (<= one interval) and the normal election reconverges — the
	// same recovery path as before #7147.
	//
	// Only peerAlive is restored: it is the sole field in the peer-loss block
	// that electSingleNode's promotion decision reads. peerGroups/peerMonitors
	// are rebuilt by whichever heartbeat won the window and do not gate
	// promotion.
	m.peerAlive = false

	if err != nil {
		m.markFenceUnconfirmedLocked(err.Error())
		slog.Warn("cluster: fence: taking over WITHOUT peer confirmation", "err", err)
		m.history.Record(EventFence, -1, fmt.Sprintf("Fence unconfirmed, took over anyway: %v", err))
		return true
	}
	if ack.Confirmed() {
		m.clearFenceUnconfirmedLocked()
		slog.Info("cluster: fence: peer confirmed fence",
			"rgs_fenced", ack.RGsFenced, "rgs_total", ack.RGsTotal)
		m.history.Record(EventFence, -1, fmt.Sprintf("Fence confirmed by peer (%s)", ack.Reason()))
		return true
	}

	// A negative ack is not retried: the peer has already told us it could not
	// fully comply, and repeating the request cannot change that within the
	// takeover window. Fail open, loudly.
	reason := ack.Reason()
	m.markFenceUnconfirmedLocked(reason)
	slog.Warn("cluster: fence: peer reported an INCOMPLETE fence, taking over anyway",
		"status", ack.Status, "rgs_fenced", ack.RGsFenced, "rgs_total", ack.RGsTotal)
	m.history.Record(EventFence, -1, fmt.Sprintf("Fence NOT confirmed (%s), took over anyway", reason))
	return true
}
