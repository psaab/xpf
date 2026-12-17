package cluster

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

func shouldInitiateFabricDial(localAddr, peerAddr string) bool {
	local, err := netip.ParseAddrPort(localAddr)
	if err != nil {
		return true
	}
	peer, err := netip.ParseAddrPort(peerAddr)
	if err != nil {
		return true
	}
	if cmp := local.Addr().Compare(peer.Addr()); cmp != 0 {
		return cmp < 0
	}
	return local.Port() < peer.Port()
}

// preferredFabricLocked returns the fabric index whose connection should carry
// outbound sync traffic, or -1 when nothing is installed. The caller must hold
// s.mu.
//
// #5718 fold r4 BLOCKER 1: a CURRENT-incarnation connection wins over a stale
// one, and only then does the historical fab0-before-fab1 preference apply.
// Slot preference alone is wrong once a slot can hold a connection to a peer
// process that no longer exists: when the peer reboots and its replacement
// dials FABRIC 1, conn0 still holds the dead incarnation's socket (no FIN/RST
// on a hard reboot) while conn1 holds the live one. Picking conn0 because it
// is non-nil hands every sender — bulk sync, config sync, failover requests and
// acks, session writes; 18 call sites through getActiveConn — a socket
// connected to nothing. doBulkSync pins it once and streams the entire session
// table into it.
//
// The r2 stamp made "installed" and "current" different things for the ack
// path; this is the same distinction on the SEND path, which was left behind.
//
// When no installed connection is current the old slot preference still applies
// rather than returning nil: writing to a stale socket fails and drives
// handleDisconnect, which cleans it up. That is the pre-existing
// self-correcting behaviour, and this change does not alter it.
//
// #5718 fold r4b: since installConn now EVICTS a retired incarnation's
// connections at the moment the incarnation advances, a slot can no longer hold
// a stale-stamped connection, so the generation test above is a fail-closed
// belt rather than the load-bearing gate — it keeps an install path added later
// that forgets to evict from silently handing the senders a dead socket. The
// belt is deliberately not sufficient on its own: it governs SELECTION only,
// and the readers that made eviction necessary (handleDisconnect's connectivity
// test, fabricConnectLoop's redial gate, d.wasDisconnected) all read raw slot
// occupancy and never come through here.
func (s *SessionSync) preferredFabricLocked() int {
	if s.conn0 != nil && s.conn0Gen == s.peerIncarnation {
		return 0
	}
	if s.conn1 != nil && s.conn1Gen == s.peerIncarnation {
		return 1
	}
	if s.conn0 != nil {
		return 0
	}
	if s.conn1 != nil {
		return 1
	}
	return -1
}

// activeConnLocked returns the preferred active connection: a
// current-incarnation connection first, fab0 before fab1. The caller must hold
// s.mu.
func (s *SessionSync) activeConnLocked() net.Conn {
	switch s.preferredFabricLocked() {
	case 0:
		return s.conn0
	case 1:
		return s.conn1
	}
	return nil
}

// getActiveConn returns the connection WRITERS use while taking s.mu: the
// active connection, skipping one the peer reset that is only being drained
// (#18521 review round 2; writableConnLocked).
func (s *SessionSync) getActiveConn() net.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writableConnLocked()
}

// noteHeartbeatAck latches the peer heartbeat-ack capability for the CURRENT
// peer incarnation (#5718 C01a fold F1).
//
// The membership test and the store both run under s.mu, so they are atomic
// with installConn's supersession clear and handleDisconnect's full-disconnect
// clear. That ordering is the point: an ack frame already read off a
// connection that is being superseded would otherwise re-arm the latch for the
// incoming incarnation between the clear and the store, re-creating the stale
// capability the clear just removed.
//
// A conn that is not (or is no longer) installed in a fabric slot cannot speak
// for the current incarnation, so its ack is ignored. That also covers the
// pre-install handshake-pending frame in handleNewConnection: an ack can never
// legitimately be a peer's FIRST frame (we send syncMsgHeartbeat only on an
// installed connection: once at install, #18561's sendInstallHeartbeat after
// the receive loop is started, then after a read deadline elapses or as a
// liveness probe), so an unsolicited ack arriving before the connection is
// wired in must not arm an enforcement path.
//
// #5718 fold F1b: being installed is NOT sufficient — the slot's incarnation
// stamp must also be current. `s.conn0 == conn || s.conn1 == conn` asks only
// whether the connection sits in EITHER slot, and with two fabric links the
// rebooted peer's other connection is still sitting in the other one: a hard
// reboot sends no FIN/RST, so both of its sockets stay ESTABLISHED while its
// new process supersedes just the slot it dialled. A membership-only test
// accepts an in-flight ack off that survivor and re-arms the capability the
// supersession cleared — the previous incarnation enforced against the current
// one, the exact defect C01a exists to prevent, one level up. Comparing the
// slot's stamp to peerIncarnation binds the ack to the incarnation that owns
// the connection rather than to slot membership.
func (s *SessionSync) noteHeartbeatAck(conn net.Conn) bool {
	// #16041: reports whether the ack was accepted for the current
	// incarnation, so handleHeartbeatAck can report semantic acceptance.
	if conn == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connIsCurrentIncarnationLocked(conn) {
		return false
	}
	if hook := noteHeartbeatAckMidpointHook.Load(); hook != nil {
		(*hook)()
	}
	s.peerIncarnationState().peerHeartbeatAckEver.Store(true)
	return true
}

// noteHeartbeatAckMidpointHook is a test seam invoked between the incarnation
// check and the capability store in noteHeartbeatAck, WHILE s.mu is held. It is
// nil in production.
//
// It exists because the atomicity above is otherwise only a claim: a test that
// calls installConn and handleMessage in sequence never opens the window the
// lock is there to close, so "check and store are atomic" would hold no matter
// how the function was written. Widening the observation point is the only way
// to distinguish this implementation from one that checks under the lock,
// releases it, and then stores — which lets a supersession land in between and
// resurrect a capability that was just cleared.
//
// A test installs a hook that starts a competing installConn and waits for it:
// under this implementation the competitor BLOCKS on s.mu until noteHeartbeatAck
// returns, so it can never interleave; under the released-early shape it
// completes inside the window and the stale ack overwrites its clear.
var noteHeartbeatAckMidpointHook atomic.Pointer[func()]

// connIsCurrentIncarnationLocked reports whether conn is installed in a fabric
// slot AND that slot was stamped by the incarnation currently in force. The
// caller must hold s.mu.
//
// #5718 fold r4b: with installConn evicting stale-stamped slots, membership now
// IMPLIES a current stamp, so the comparison below is a fail-closed belt rather
// than the sole gate. It is kept deliberately — an install path added later
// that forgets to evict would otherwise silently re-admit a retired
// incarnation's acks — and pinned directly by
// TestConnIsCurrentIncarnationRejectsAStaleStamp_5718, which builds that state
// by hand because the production path can no longer reach it.
func (s *SessionSync) connIsCurrentIncarnationLocked(conn net.Conn) bool {
	switch {
	case conn == nil:
		return false
	case s.conn0 == conn:
		return s.conn0Gen == s.peerIncarnation
	case s.conn1 == conn:
		return s.conn1Gen == s.peerIncarnation
	default:
		return false
	}
}

// applyPeerIncarnationSwitchLocked retires the previous peer incarnation when
// the peer's own BOOT ID proves it rebooted (#6910, on #5084's signal).
//
// WHY THIS EXISTS SEPARATELY FROM installConn's supersededCurrent. That
// classification is LOCAL: it infers a reboot from slot occupancy, and it is
// blind whenever the replacement lands in the empty alternate slot beside a
// corpse. This one is not an inference — `notePeerBootIncarnation` reports that
// the boot id on the wire CHANGED, which only a genuinely new peer boot can
// produce. So where the local classification must not guess, this may act.
//
// WHAT IT DOES NOT CLOSE, stated so the two are not confused: a replacement
// connection that never PRIMES carries no boot id at all (connBootIncarnation
// returns zero for it, deliberately fail-open), so this path never runs for it.
// The empty-slot case in installConn's LIMIT comment is therefore still open and
// still needs the heartbeat epoch — see #7762. This closes the reboot-that-primes
// half only.
//
// The remedy mirrors the supersession path exactly rather than inventing one:
// advance the incarnation, drop the previous incarnation's ack capability, evict
// the connections still stamped with it, then re-stamp the priming connection so
// it belongs to the incarnation it actually established. Keeping the two paths
// identical is deliberate — a second, subtly different notion of "retire the old
// peer" is how the readers listed on evictStaleIncarnationConnsLocked come to
// disagree about which process is live.
//
// keepIdx names the priming connection's slot; it is re-stamped and never
// evicted. Returns whether anything was evicted, for the caller's log.
func (s *SessionSync) applyPeerIncarnationSwitchLocked(keepIdx int, retiredOverride ...peerProcessIdentity) bool {
	// #10782: this alternate-fabric boot-id edge also retires the learned
	// snapshot version. Serialize the incarnation advance and clear against an
	// outgoing queue that already passed its final authorization check.
	s.peerSnaps.peerSnapshotProtocolWriteMu.Lock()
	s.peerIncarnation++
	// #17097: the one retirement reset. The priming connection's capability
	// frame belongs to the same peer process as its changed-boot BulkStart,
	// so retirePeerIncarnationLocked seeds the fresh state from it alone
	// (#14161 provenance); every latch, debt, and learned capability of the
	// retired incarnation goes with it, not only the capability triple.
	var primingConn net.Conn
	switch keepIdx {
	case 0:
		primingConn = s.conn0
	case 1:
		primingConn = s.conn1
	}
	s.retirePeerIncarnationLocked(primingConn)
	s.peerSnaps.peerSnapshotProtocolWriteMu.Unlock()
	// #14951: retiredIdentity is the process this switch retires.
	// classifyPrimeLocked passes it explicitly, captured before it advances
	// s.peerIdentity to the priming connection's proven identity; direct
	// callers fall back to the current authoritative identity.
	retiredIdentity := s.peerIdentity
	if len(retiredOverride) != 0 {
		retiredIdentity = retiredOverride[0]
	}
	// Clock provenance (fold-2 HIGH-1): the kept conn primed the new boot —
	// its BulkStart carried the changed id that triggered this switch (the
	// sole caller passes the priming slot) — so any ClockSync it carried
	// came over its own socket from the NEW boot, including ClockSyncs
	// accepted before the switch: handleNewConnection sends ClockSync
	// before the cold-prime bulk, and ClockSync is never re-sent, so
	// erasure would be unbounded. Preserve a proven-new offset and bind
	// the global to it, so unsynced/new conns fall back to new-boot truth.
	// Only a kept conn that never primed the new boot (unprimed direct
	// switch: test-only shape) takes the clear path — the pre-existing
	// unknown-posture. One socket carries exactly one boot, so a primed
	// kept conn's offset cannot be dead-boot state.
	var kept net.Conn
	switch keepIdx {
	case 0:
		kept = s.conn0
	case 1:
		kept = s.conn1
	}
	if ac, ok := kept.(*authConn); ok && ac.clockSynced.Load() && ac.bootIncarnation.known() && ac.bootIncarnation == s.peerBootIncarnation {
		s.peerIncarnationState().peerClockOffset.Store(ac.clockOffset.Load())
	} else {
		clearConnClockState(kept)
		// The retirement above already zeroed peerClockOffset (#9915
		// F-118: the old offset must not rebase the new one).
	}
	// #7762: rebase the boot-epoch baseline onto THIS incarnation.
	//
	// This path retires an incarnation on #5084 boot-id evidence without going
	// through installConn, so without the rebase it leaves the baseline holding
	// the PREVIOUS floor. The peer's second fabric coming up afterwards then
	// reads a raise that was already consumed here, advances the incarnation a
	// SECOND time, and evicts the connection this switch just established —
	// turning a healthy second fabric into an eviction of the first, which is
	// the very thing installConn's comment says must not happen for "a fabric
	// link coming up into an EMPTY slot beside a surviving one".
	//
	// The two reboot signals must therefore share one baseline: whichever
	// observes the reboot first consumes it.
	//
	// #9636: the rebase reconciles the two only when the heartbeat has ALREADY
	// raised the epoch. A replacement that primes before its heartbeat lands
	// leaves the floor where the retired incarnation had it, and the next
	// install reads the late raise as a second reboot. So a switch that has
	// not seen the raise leaves the new incarnation awaiting its epoch, and
	// installConn consumes that raise instead of retiring it again.
	epochSeen := s.peerEpochRaisedLocked()
	s.rebaseEpochBaselineLocked()
	if !epochSeen {
		s.awaitRebootEvidenceLocked(rebootAwaitingEpoch)
	}
	evicted := s.evictStaleIncarnationConnsLocked(keepIdx, retiredIdentity)
	if installed := s.installedPeerIdentityLocked(retiredIdentity); installed.known() {
		s.peerIdentity = installed
	}
	// #9618: retiring an incarnation on boot-id evidence OWES the replacement a
	// cold prime, exactly as installConn's epoch arm does since #9174 V014. The
	// two classifiers see the same reboot in opposite orders, and #9174 armed
	// the obligation on only one of them. A rebooted peer's session table is
	// EMPTY; this path has just evicted the corpse, so no later install
	// consumes the obligation, and the prior incarnation's sticky
	// outboundBulkAcked suppresses the ordinary resend. Without the latch the
	// survivor never sends its authoritative table, and the next failover to
	// the replacement blackholes every established flow: the #5480 blackhole,
	// reached through the boot-id edge. The sweep's owed-cold-prime re-drive
	// sends it, and the matching BulkAck discharges it (#9626). When both
	// signals observe one reboot, the second consumes the first's record and
	// arms nothing (#9636). The arm is deliberately NOT
	// gated on having evicted something: the corpse's own receive loop can
	// remove it after the replacement installed on the empty slot, and this
	// switch is then the only classifier that ever sees the reboot while
	// evicting nothing.
	s.armColdPrimeLocked()
	// Stamp AFTER the advance, exactly as installConn does, so the priming
	// connection belongs to the incarnation it established rather than to the
	// one just retired. Its clock state was handled at the top of this function
	// according to its provenance (preserved only for the new boot).
	switch keepIdx {
	case 0:
		s.conn0Gen = s.peerIncarnation
	case 1:
		s.conn1Gen = s.peerIncarnation
	}
	return evicted
}

// rebootEvidence is the half of a peer reboot's evidence that an incarnation is
// still waiting for (#9636).
type rebootEvidence uint8

const (
	rebootAwaitingNothing rebootEvidence = iota
	// rebootAwaitingBootID: installConn retired the prior incarnation on a
	// raised boot epoch. If the reboot was an OS boot, the new process's
	// BulkStart carries a changed boot id, and that change is this reboot.
	rebootAwaitingBootID
	// rebootAwaitingEpoch: the BulkStart switch retired the prior incarnation on
	// a changed boot id before the heartbeat raised the epoch. The raise that
	// lands later is this reboot's.
	rebootAwaitingEpoch
)

func (s *SessionSync) awaitRebootEvidenceLocked(ev rebootEvidence) {
	s.rebootAwaiting = ev
	s.rebootAwaitingInc = s.peerIncarnation
}

// rebootAwaitingLocked reports whether the CURRENT incarnation still awaits ev.
// A record made for an earlier incarnation is void: a later advance retired the
// incarnation it belonged to.
func (s *SessionSync) rebootAwaitingLocked(ev rebootEvidence) bool {
	return s.rebootAwaiting == ev && s.rebootAwaitingInc == s.peerIncarnation
}

func (s *SessionSync) settleRebootEvidenceLocked() {
	s.rebootAwaiting = rebootAwaitingNothing
}

// peerEpochRaisedLocked reports what peerEpochRebootLocked would, without
// recording the observation (#9636): whether the peer's boot epoch has raised
// past the floor recorded for the current incarnation.
func (s *SessionSync) peerEpochRaisedLocked() bool {
	if s.PeerBootEpochFn == nil {
		return false
	}
	epoch, latched := s.PeerBootEpochFn()
	return latched && s.peerEpochAtIncarnation != 0 && epoch > s.peerEpochAtIncarnation
}

// primeClassification is what one accepted BulkStart did to the peer
// incarnation (#6910, #9636).
type primeClassification struct {
	retired  bool // it retired the prior incarnation on a changed boot id
	evicted  bool // and that evicted a connection of the retired incarnation
	consumed bool // the change belonged to a reboot installConn had already retired
	announce bool // the caller must dispatch OnPeerConnected for the new process
}

// classifyPrimeLocked is the BulkStart half of peer-reboot classification.
// switched and priorKnown are notePeerBootIncarnation's result and whether a
// boot id had been recorded before it.
//
// #9636. One reboot reaches installConn's epoch arm and this switch in either
// order, and each used to act on its own evidence:
//   - epoch first: installConn retired the incarnation, and the BulkStart that
//     followed retired it AGAIN. The peer's second fabric, installed in between
//     and stamped with the first advance, was left one incarnation behind, and
//     evictStaleIncarnationConnsLocked dropped it as a corpse;
//   - boot id first: the switch retired it and dispatched nothing, so the new
//     process got no OnPeerConnected (DHCP-lease and IPsec-SA sync nudges,
//     config reconcile).
//
// The discriminator is the reboot's identity, recorded by whichever classifier
// retires the incarnation (rebootAwaiting), not a side effect of the switch.
// Gating on an eviction was refuted both ways: the corpse can leave on its own
// before the BulkStart (a false negative), and the eviction can be of the
// healthy sibling (a false positive).
//
// An epoch retirement waits for a boot-id change that may never come: a daemon
// restart raises the epoch and keeps the boot id, which changes only on an OS
// boot. So a prime with an UNCHANGED boot id settles the record, if it comes
// from an installed connection. Every installed connection belongs to the
// current incarnation, because the retirement evicted the rest. A BulkStart
// the evicted corpse had already read carries the old boot id too, but it is
// not installed and settles nothing.
//
// The record is consumed only while the epoch has not raised again since the
// retirement. A raise since then says a newer process exists, so the boot-id
// change is retired as a new reboot.
func (s *SessionSync) classifyPrimeLocked(conn net.Conn, switched, priorKnown bool) primeClassification {
	var c primeClassification
	idx := s.fabricIdxForConnLocked(conn)
	if idx < 0 {
		return c
	}
	if !switched || !priorKnown {
		// The boot id is unchanged, or this is the first incarnated prime. Either
		// way the recorded boot id is now the current incarnation's, and no
		// boot-id change is coming for it.
		//
		// #15274 C03-02: record the priming connection's proven identity on
		// EVERY accepted prime with a known identity, not only the first
		// incarnated prime. When a restarted process's heartbeat epoch lands
		// before its first install, the install retires via the epoch arm
		// (recording rebootAwaitingBootID) while peerIdentity still names
		// the previous process; a same-boot-id prime (daemon restart) then
		// took this arm and left the stale identity in place, so the next
		// retirement ran its #9818 predicate against the wrong retired
		// process. The priming connection belongs to the current
		// incarnation by construction (it is installed), so its proven
		// identity is authoritative here.
		if id, known := s.connPeerIdentityLocked(conn); known {
			s.peerIdentity = id
		}
		if s.rebootAwaitingLocked(rebootAwaitingBootID) {
			s.settleRebootEvidenceLocked()
		}
		return c
	}
	if s.rebootAwaitingLocked(rebootAwaitingBootID) && !s.peerEpochRaisedLocked() {
		s.settleRebootEvidenceLocked()
		// #15274 C03-02: the consumed prime still belongs to the process
		// the epoch arm established; adopt its proven identity so
		// peerIdentity names that process, not the one it retired.
		if id, known := s.connPeerIdentityLocked(conn); known {
			s.peerIdentity = id
		}
		c.consumed = true
		return c
	}
	c.retired = true
	// #14951: advance the authoritative peerIdentity to the priming
	// connection's proven identity BEFORE the switch evicts, passing the
	// pre-advance value as the retired identity. If a previous
	// installConn retirement already advanced peerIdentity to an
	// intermediate process B, the switch would otherwise capture B as
	// both the authoritative and the retired identity, preserve B's
	// sibling as proven-newer (staleConnPreserve), and leave
	// peerIdentity at B — so B's own later reboot preserves its corpses
	// forever. The priming connection's BulkStart boot id just switched,
	// so its capabilities identity is the new authoritative process.
	retiredBeforeAdvance := s.peerIdentity
	if primingID, primingKnown := s.connPeerIdentityLocked(conn); primingKnown {
		s.peerIdentity = primingID
	}
	c.evicted = s.applyPeerIncarnationSwitchLocked(idx, retiredBeforeAdvance)
	// A connection whose own install drove an owed cold prime has already had
	// its OnPeerConnected, and the callback is not idempotent: on a cold start
	// it bumps the readiness-timer generation outside the timer mutex.
	announced := s.conn0Announced
	if idx == 1 {
		announced = s.conn1Announced
	}
	c.announce = !announced
	return c
}

// rebaseEpochBaselineLocked records the current boot-epoch floor as the baseline
// for the incarnation now current (#7762). A no-op when the source is unwired or
// the floor is not yet latched — an unlatched floor is 0 and recording it would
// poison the comparison, exactly as in peerEpochRebootLocked. Caller holds s.mu.
func (s *SessionSync) rebaseEpochBaselineLocked() {
	if s.PeerBootEpochFn == nil {
		return
	}
	if epoch, latched := s.PeerBootEpochFn(); latched {
		s.peerEpochAtIncarnation = epoch
	}
}

// peerEpochRebootLocked reports whether the peer's boot epoch has RAISED since
// the current peerIncarnation was established, and records the observation
// (#7762). Caller must hold s.mu.
//
// This is the evidence the EMPTY-alternate-slot reboot otherwise leaves no local
// trace of. It is NOT a heuristic — the installConn comment's prohibition stands
// and this does not violate it. A heuristic would guess a reboot from local slot
// shape, which cannot separate a replacement from the same peer bringing up its
// second fabric. The boot epoch is positive PEER-SUPPLIED evidence carried on an
// independent channel (the authenticated UDP heartbeat), and it is ORDERED,
// which #5084's equality-only boot id is not.
//
// THREE states, each named, because collapsing any two is the defect this
// guards against:
//
//   - PeerBootEpochFn == nil — not wired (test doubles, and any embedder that
//     does not run a heartbeat). Behaves exactly as before this change.
//   - latched == false — wired, but the peer has not yet proved it emits
//     epochs. This is the RACE WINDOW: on a peer reboot its heartbeat and its
//     fabric connect race, and until the heartbeat lands the floor is 0 and
//     means nothing. Report no reboot AND record nothing — recording an
//     unlatched floor would poison the baseline the next comparison uses.
//   - latched == true — the ordered floor is usable. Record it, and report a
//     reboot only on a STRICT raise above a previously recorded non-zero
//     baseline. The first observation records without classifying: there is
//     nothing to compare against, and treating "first ever epoch" as a reboot
//     would evict a healthy peer's second fabric on the first heartbeat.
func (s *SessionSync) peerEpochRebootLocked() bool {
	if s.PeerBootEpochFn == nil {
		return false
	}
	epoch, latched := s.PeerBootEpochFn()
	if !latched {
		return false
	}
	prev := s.peerEpochAtIncarnation
	s.peerEpochAtIncarnation = epoch
	return prev != 0 && epoch > prev
}

// fabricIdxForConnLocked reports which slot holds conn, or -1.
func (s *SessionSync) fabricIdxForConnLocked(conn net.Conn) int {
	switch {
	case conn != nil && s.conn0 == conn:
		return 0
	case conn != nil && s.conn1 == conn:
		return 1
	default:
		return -1
	}
}
func (s *SessionSync) connPeerIdentityLocked(conn net.Conn) (peerProcessIdentity, bool) {
	ac, ok := conn.(*authConn)
	if !ok || !ac.peerIdentity.known() {
		return peerProcessIdentity{}, false
	}
	return ac.peerIdentity, true
}
func (s *SessionSync) markPeerCapabilitiesInFlight(conn net.Conn) {
	ac, ok := conn.(*authConn)
	if !ok {
		return
	}
	s.mu.Lock()
	ac.peerCapabilitiesExpected = true
	s.mu.Unlock()
}

func (s *SessionSync) noteConnPeerCapabilities(conn net.Conn, id peerProcessIdentity) {
	ac, ok := conn.(*authConn)
	if !ok {
		return
	}
	s.mu.Lock()
	ac.peerCapabilitiesSeen = true
	ac.peerCapabilitiesExpected = false
	if id.known() {
		ac.peerIdentity = id
	}
	drop := s.resolvePendingPeerIdentityLocked(ac)
	s.mu.Unlock()
	if drop {
		s.disconnectConnNow(ac, "capabilities identified a retired peer process", nil)
	}
}

func (s *SessionSync) resolvePendingPeerIdentityLocked(ac *authConn) bool {
	if !ac.pendingRetirement {
		return false
	}
	ac.pendingRetirement = false
	if ac.pendingRetirementTimer != nil {
		ac.pendingRetirementTimer.Stop()
		ac.pendingRetirementTimer = nil
	}
	if ac.pendingRetirementGen != s.peerIncarnation {
		return true
	}
	idKnown := ac.peerIdentity.known()
	if idKnown && (!ac.retiredIdentity.known() || !ac.peerIdentity.sameProcess(ac.retiredIdentity)) {
		switch {
		case s.conn0 == ac:
			s.peerIdentity = ac.peerIdentity
			s.conn0Gen = s.peerIncarnation
		case s.conn1 == ac:
			s.peerIdentity = ac.peerIdentity
			s.conn1Gen = s.peerIncarnation
		default:
			return false
		}
		return false
	}
	return true
}

func (s *SessionSync) expirePendingPeerIdentity(ac *authConn, gen uint64) {
	s.mu.Lock()
	if !ac.pendingRetirement || ac.pendingRetirementGen != gen ||
		s.peerIncarnation != gen {
		s.mu.Unlock()
		return
	}
	ac.pendingRetirement = false
	ac.pendingRetirementTimer = nil
	s.mu.Unlock()
	syncConnDiagFor(ac).noteDrop("pending peer identity expired", nil)
	abortSyncConn(ac)
	s.handleDisconnect(ac)
}

const peerIdentityGrace = 750 * time.Millisecond

type staleConnDisposition uint8

const (
	staleConnEvict staleConnDisposition = iota
	staleConnPreserve
	staleConnPending
)

// installedPeerIdentityLocked chooses the known identity that remains after a
// retirement. It deliberately scans both slots: the keep connection may have
// installed before its capabilities frame arrived, while its sibling may
// already have announced the replacement identity.
func (s *SessionSync) installedPeerIdentityLocked(retired peerProcessIdentity) peerProcessIdentity {
	for _, conn := range []net.Conn{s.conn0, s.conn1} {
		id, known := s.connPeerIdentityLocked(conn)
		if known && (!retired.known() || !id.sameProcess(retired)) {
			return id
		}
	}
	return peerProcessIdentity{}
}

// evictStaleIncarnationConnsLocked closes and clears every fabric slot other
// than keepIdx whose incarnation stamp is no longer current, and reports whether
// it evicted anything. The caller must hold s.mu and must have already advanced
// peerIncarnation; keepIdx is the slot holding the connection that caused the
// advance, which has not been stamped yet.
//
// #5718 fold r4b. preferredFabricLocked fixed which connection outbound traffic
// SELECTS. It did not change what is installed, and three other paths read raw
// slot occupancy — so the retired incarnation's socket, ESTABLISHED forever
// because a hard reboot sends no FIN/RST, keeps speaking for a dead process:
//
//   - handleDisconnect computes `connected := s.conn0 != nil || s.conn1 != nil`.
//     When the one LIVE connection later drops it therefore takes the "still
//     connected" branch: stats.Connected stays true (so PeerHealthy reports a
//     healthy peer with zero live connections, since the incarnation advance
//     already cleared the capability latch that gates its silence check),
//     barrier and failover waiters are never released with
//     failoverAckDisconnected and block until their own timeouts,
//     OnPeerDisconnected never fires, and the in-progress bulk receive is never
//     reset.
//   - fabricConnectLoop skips a fabric whose slot is non-nil, so the link to
//     the new peer process is never redialled there and the cluster silently
//     runs on one fabric.
//   - installConn's d.wasDisconnected needs BOTH slots nil, so the
//     full-disconnect cold-prime edge cannot be reached while the corpse sits
//     in a slot.
//
// Nothing else removes it either: receiveLoop's missed-heartbeat teardown is
// gated on peerHeartbeatAckEver, which the incarnation advance just cleared, so
// identifying the connection as retired is precisely what disarmed its only
// eviction path. Evicting here restores the invariant all three readers already
// assume — installed means "belongs to the peer incarnation in force" — in one
// place, instead of teaching each reader separately to consult a generation.
//
// The evicted connection's receiveLoop wakes on the closed socket and calls
// handleDisconnect, which finds the slot already cleared and returns down its
// stale-disconnect branch, so the eviction is not double-counted.
//
// Cost of a false positive: a supersession that is really the same peer process
// re-dialling a half-open socket also drops the other fabric, which
// fabricConnectLoop redials within a second, plus one redundant authoritative
// bulk. That is the same "correctness over the optimization" trade #5480 already
// took, and it CONVERGES — the pre-eviction shape did not, because the retired
// socket stayed installed and un-evictable until TCP finally gave up
// retransmitting, which is minutes.
//
// KNOWN-INCOMPLETE (#6910, blocked on #6669): this only fires when installConn
// classifies a SUPERSESSION, and occupancy-based classification cannot see a
// reboot whose replacement enters through an EMPTY alternate slot — the target
// slot is empty, so supersededCurrent is false, nothing is evicted and no
// cold-prime is armed. That shape is observationally identical to the routine
// case (the same process bringing up its second fabric), so it is not fixable
// here: it needs the peer-supplied boot epoch #6669 signs into the heartbeat.
// See pkg/cluster/README.md for the full sequence and which half self-heals.
//
// Process-identity preservation (#9818): retires stale slots while preserving a
// connection that announced a DIFFERENT process identity before the retirement
// evidence arrived. An unattributed connection keeps the old stamp-based
// behavior and is evicted as a genuine corpse.
func (s *SessionSync) evictStaleIncarnationConnsLocked(keepIdx int, identities ...peerProcessIdentity) bool {
	retiredIdentity := s.peerIdentity
	if len(identities) != 0 {
		retiredIdentity = identities[0]
	}

	// #5718 fold r6: "this can never empty the registry" is the ENTIRE
	// justification for exempting this function from
	// TestOnlyHandleDisconnectEmptiesTheRegistry_5718, so it has to be a
	// property of this function and not of the one caller that happens to
	// satisfy it today. installConn installs before it evicts, so keepIdx
	// currently always names an occupied slot — but that is a call-site
	// accident. A future caller passing an out-of-range keepIdx, or naming a
	// slot it has not filled yet, could evict every OTHER slot and leave the
	// registry empty. Neither guard would fire: the AST guard allowlists this
	// function by NAME, and TestInstallConnNeverLeavesTheRegistryEmpty_5718
	// drives the existing call site, so a new one is invisible to both.
	//
	// Make the precondition intrinsic instead. Refuse to evict unless the keep
	// slot actually holds a connection; then whatever else is evicted, that
	// connection is still installed on return, and the registry is non-empty by
	// construction for EVERY caller.
	//
	// The exact property is "cannot cause the nonempty-to-empty TRANSITION",
	// not "always returns a nonempty registry": an already-empty registry stays
	// empty, which is fine, because installConn's proof only reads the
	// transition. And an empty keep slot does not by itself mean eviction WOULD
	// empty the registry — with an empty conn0 and a CURRENT conn1 nothing is
	// stale, so nothing would be evicted anyway. The refusal is not a
	// prediction about this particular call; it is a refusal to proceed when
	// the postcondition cannot be established.
	var keep net.Conn
	switch keepIdx {
	case 0:
		keep = s.conn0
	case 1:
		keep = s.conn1
	}
	if keep == nil {
		slog.Error("cluster sync: refusing to evict retired-incarnation connections — "+
			"the keep slot holds nothing, so this call cannot guarantee it leaves a "+
			"connection installed (this is a caller bug: install before evicting)",
			"keep_idx", keepIdx, "peer_incarnation", s.peerIncarnation)
		return false
	}
	shouldEvict := func(conn net.Conn) staleConnDisposition {
		id, known := s.connPeerIdentityLocked(conn)
		if !known {
			if ac, ok := conn.(*authConn); ok &&
				ac.peerCapabilitiesExpected && !ac.peerCapabilitiesSeen {
				ac.pendingRetirement = true
				ac.pendingRetirementGen = s.peerIncarnation
				ac.retiredIdentity = retiredIdentity
				gen := s.peerIncarnation
				ac.pendingRetirementTimer = time.AfterFunc(peerIdentityGrace, func() {
					s.expirePendingPeerIdentity(ac, gen)
				})
				return staleConnPending
			}
			return staleConnEvict
		}
		if retiredIdentity.known() && id.sameProcess(retiredIdentity) {
			return staleConnEvict
		}
		return staleConnPreserve
	}
	evicted := false
	if keepIdx != 0 && s.conn0 != nil && s.conn0Gen != s.peerIncarnation {
		switch shouldEvict(s.conn0) {
		case staleConnEvict:
			slog.Warn("cluster sync: evicting fabric 0 connection from a retired peer incarnation",
				"remote", connRemoteAddrString(s.conn0), "conn_incarnation", s.conn0Gen, "peer_incarnation", s.peerIncarnation)
			syncConnDiagFor(s.conn0).noteDrop("evicted: retired peer incarnation", nil)
			abortSyncConn(s.conn0)
			s.setConnSlotLocked(0, nil)
			s.conn0Gen = 0
			evicted = true
		case staleConnPreserve:
			s.conn0Gen = s.peerIncarnation
		}
	}
	if keepIdx != 1 && s.conn1 != nil && s.conn1Gen != s.peerIncarnation {
		switch shouldEvict(s.conn1) {
		case staleConnEvict:
			slog.Warn("cluster sync: evicting fabric 1 connection from a retired peer incarnation",
				"remote", connRemoteAddrString(s.conn1), "conn_incarnation", s.conn1Gen, "peer_incarnation", s.peerIncarnation)
			syncConnDiagFor(s.conn1).noteDrop("evicted: retired peer incarnation", nil)
			abortSyncConn(s.conn1)
			s.setConnSlotLocked(1, nil)
			s.conn1Gen = 0
			evicted = true
		case staleConnPreserve:
			s.conn1Gen = s.peerIncarnation
		}
	}
	// #9915 F-116: waiters tied to evicted conns can never be answered (their
	// loops' late disconnects take the stale branch and release nothing) —
	// abort the not-installed ones now. Caller holds s.mu.
	//
	// Review note: this holds with or without reboot evidence. An evicted
	// socket is closed, and the peer answers a fence on the conn that carried
	// it, so an ack (if the peer ever sends one) arrives on a socket this node
	// closed and no receive loop reads. Prompt abort equals the timeout
	// outcome, faster. Waiters on still-installed fabrics are untouched —
	// that scoping is the F-116 fix.
	s.abortFenceAckWaitersFor(nil, true)
	return evicted
}

func connRemoteAddrString(conn net.Conn) (remote string) {
	if conn == nil {
		return "<nil>"
	}
	defer func() {
		if recover() != nil {
			remote = "<unavailable>"
		}
	}()
	addr := conn.RemoteAddr()
	if addr == nil {
		return "<nil>"
	}
	return addr.String()
}
func connLocalAddrString(conn net.Conn) (local string) {
	if conn == nil {
		return "<nil>"
	}
	defer func() {
		if recover() != nil {
			local = "<unavailable>"
		}
	}()
	addr := conn.LocalAddr()
	if addr == nil {
		return "<nil>"
	}
	return addr.String()
}
func configureSessionSyncConn(conn net.Conn) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	if err := tcpConn.SetNoDelay(true); err != nil {
		slog.Warn("cluster sync: failed to enable TCP_NODELAY", "local", connLocalAddrString(conn), "remote", connRemoteAddrString(conn), "err", err)
	}
	if err := tcpConn.SetWriteBuffer(256 * 1024); err != nil {
		slog.Warn("cluster sync: failed to set write buffer", "local", connLocalAddrString(conn), "err", err)
	}
	if err := tcpConn.SetReadBuffer(256 * 1024); err != nil {
		slog.Warn("cluster sync: failed to set read buffer", "local", connLocalAddrString(conn), "err", err)
	}
}

// initiator is the #7163 role input, and it comes from the TRANSPORT: the side
// that dialed is the Noise initiator, the side that accepted is the responder.
// That is the only role source the peer cannot assert — a role carried on the
// wire would be an attacker-chosen input to our own key derivation, which is
// the mistake the pre-#7163 proof made with its nonce.
func (s *SessionSync) handleNewConnection(ctx context.Context, fabricIdx int, conn net.Conn, initiator bool) {
	// #5303: the caller (acceptLoop / fabricConnectLoop) already admitted this
	// connection into its pre-auth setup window via beginSetup. NOTE: the large
	// 256 KiB socket buffers are NOT sized here — the buffer sizing is deferred
	// until AFTER the handshake succeeds so a connection flood cannot pin socket
	// memory before proving possession of the PSK.

	// Reject before the handshake can establish a connection from an
	// unauthenticated host after the set-once grace has expired.
	if s.unkeyedAuthorityExpired() {
		s.finishSetup(conn)
		s.noteUnkeyedAuthorityRefusal(conn, "connection admission")
		s.stats.Errors.Add(1)
		_ = conn.Close()
		return
	}
	// #4107 F23: authenticate the stream at connection setup before any session
	// frame flows. A dropped handshake (bad PSK proof / downgrade attempt / I/O)
	// closes the connection; the accept/connect loops retry, so this never
	// bricks a keyed↔keyed reconnect during failover (both nodes are up and
	// keyed → the handshake completes in milliseconds).
	mode, keys, err := s.performSyncHandshake(conn, initiator, fabricIdx)
	// the moment the handshake resolves — an admitted slot must cover only the
	// brief pre-auth window, never the subsequent bulk sync. Post-auth the
	// connection is tracked for shutdown by conn0/conn1 instead.
	s.finishSetup(conn)
	if err != nil {
		s.notePreAuthHandshakeFailed(fabricIdx, conn, err)
		conn.Close()
		return
	}
	// #5303: only NOW, after auth succeeds, size the large (256 KiB) socket
	// buffers on the raw TCP connection (before it is wrapped in *authConn, which
	// would defeat the *net.TCPConn type assertion inside configureSessionSyncConn).
	s.configureSyncConn(conn)
	// Wrap so writeFull seals and receiveLoop verifies per-frame auth when the
	// connection authenticated; an unauthenticated wrapper is a pass-through.
	conn = s.wrapSyncConn(fabricIdx, conn, mode, keys)
	if s.testBeforeInstallConn != nil {
		s.testBeforeInstallConn()
	}
	s.markPeerCapabilitiesInFlight(conn)
	// #4962: install the connection and DECIDE cold-prime atomically under
	// s.mu. Computing the decision after unlock (the pre-#4962 shape) let a
	// racing same-fabric accept supersede this connection between the unlock and
	// the decision's use, so the surviving connection could DROP cold-prime (see
	// installConn / the needColdPrime doc in sync.go).
	d := s.installConn(fabricIdx, conn)
	if !d.installed {
		return
	}
	slog.Info("cluster sync: handling new connection", "fabric", fabricIdx, "remote", connRemoteAddrString(conn), "was_disconnected", d.wasDisconnected, "active_before", d.activeBefore, "active_after", d.activeAfter, "became_active", d.becameActive, "should_cold_prime", d.shouldColdPrime, "had_conn0", d.hadConn0, "had_conn1", d.hadConn1)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.receiveLoop(ctx, conn)
	}()
	s.sendClockSync(conn)
	// #18561: one sync-level heartbeat per installed connection, so the peer's
	// HeartbeatAck latches peerHeartbeatAckEver early. Otherwise a node that
	// keeps receiving frames never sends one (the read deadline never fires),
	// the latch stays false, and the heartbeat-timeout liveness probe never
	// engages for a hard-killed peer.
	s.sendInstallHeartbeat(conn)
	// #6650: advertise our config-snapshot protocol version on every installed
	// connection, so the peer's commit path can refuse to push a config this
	// node cannot represent. Beside the clock sync because it has the same
	// lifetime: per-incarnation, cleared on full disconnect.
	s.sendCapabilities(conn)
	// #6629: advertise this connection's ephemeral public key so the peer can
	// encrypt the config payload to us. Beside sendCapabilities because it has
	// the same lifetime (per installed connection) and the same failure
	// posture: advisory, never escalated to a disconnect. Sent BEFORE the
	// OnPeerConnected dispatch below, which is what drives the first config
	// push, so the common case never reaches awaitConfigKey's timeout.
	s.sendConfigKeyExchange(conn)
	coldStart := !s.bulkEverCompleted.Load()
	if d.shouldColdPrime {
		slog.Info("cluster sync: driving authoritative cold-prime bulk on active connection", "fabric", fabricIdx, "remote", connRemoteAddrString(conn), "cold_start", coldStart, "was_disconnected", d.wasDisconnected)
		s.flushDeleteJournal()
		if s.OnPeerConnected != nil {
			slog.Info("cluster sync: scheduling OnPeerConnected callback", "fabric", fabricIdx)
			s.dispatchPeerEvent(s.OnPeerConnected)
		}
		// #17056: this dispatch is a (re)connect on this SessionSync
		// object. Reset the Manager's suppression cap stamp for it, so a
		// reconnect gets a fresh 5s window instead of inheriting the prior
		// connection's (possibly expired) continuous-suppression interval.
		// Fired at exactly this dispatch point (shouldColdPrime only) to
		// match the pre-move daemon reset in onSessionSyncPeerConnected.
		if s.OnPeerReconnected != nil {
			go s.OnPeerReconnected()
		}
		// Re-read the resync arm AFTER flushDeleteJournal: a rejournalTail
		// eviction during that flush (or a journalDelete drop while we were
		// disconnected) arms forceResync, and dropped deletes are only
		// recoverable via a full authoritative bulk snapshot (#5450).
		// Consume the resync arm with CAS (symmetric with syncSweep) BEFORE the
		// bulk, so a NEW overflow that arms forceResync DURING this bulk survives
		// to trigger the next resync instead of being cleared by an unconditional
		// Store(false) (#5450 MINOR 1); a consumed arm is re-armed on bulk
		// failure so a later sweep/reconnect retries.
		forcedConsumed := s.forceResync.CompareAndSwap(true, false)
		// #5480: ALWAYS re-push our authoritative session table on a fresh
		// connection after a full (both-fabric) disconnect — not only on a
		// first-ever cold start (bulkEverCompleted false) or a #5450
		// delete-journal-overflow forced resync. bulkEverCompleted is a sticky,
		// process-local flag: once the survivor completes one bulk it stays true
		// forever, so the old `coldStart || forcedConsumed` reconnect gate wrongly
		// SKIPPED the re-push when the PEER rebooted and lost its session table
		// (the peer's own flag reset to false, but ours stayed true). The rebooted
		// peer then sends only its own empty bulk and OnPeerConnected re-pushes
		// non-session state, so the standby ends up with NO synced sessions — and
		// blackholes every established flow on the next failover to it.
		//
		// The survivor cannot locally tell a rebooted peer (empty table, needs
		// priming) from a pure fabric flap (peer kept its table): the sync
		// handshake carries no peer-cold / boot-incarnation / table-count signal,
		// and an unkeyed dual-accept peer sends no HELLO at all. So it re-primes
		// unconditionally. Re-priming is safe and idempotent — the receiver
		// upserts every session and reconcileStaleSessions on the peer prunes what
		// we no longer own — and a both-fabric disconnect means incremental deltas
		// may have been missed during the outage, so the "already primed"
		// assumption no longer holds even for a peer that never rebooted.
		//
		// Cost: one redundant full bulk on a genuine both-fabric flap. It is
		// bounded — this arm fires ONLY on a both-fabric down->up transition, never
		// on a routine single-fabric flip (those hit the becameActive/else branches
		// below and still do NOT re-bulk). The blackhole it prevents is far worse
		// than the redundant transfer (correctness over the optimization). A more
		// surgical fix that keeps the #466 flap-suppression optimization needs a
		// peer boot-incarnation field in the sync handshake — a wire change tracked
		// on #5480 and deferred here.
		switch {
		case forcedConsumed && !coldStart:
			slog.Warn("cluster sync: forcing full bulk resync on reconnect after delete-journal overflow (standby may retain stale sessions)", "fabric", fabricIdx, "remote", connRemoteAddrString(conn))
		case coldStart:
			slog.Info("cluster sync: starting bulk sync on cold start", "fabric", fabricIdx, "remote", connRemoteAddrString(conn))
		default:
			slog.Info("cluster sync: re-priming bulk sync on reconnect (peer may have rebooted and lost its session table, #5480)", "fabric", fabricIdx, "remote", connRemoteAddrString(conn))
		}
		// #19115 (Codex finding 4 on design v3): admission by THIS caller's
		// own obligation, rechecked under bulkSendMu. Between installConn's
		// decision and here the connection setup writes can be slow; the
		// sweep's owed re-drive may have sent the qualifying bulk meanwhile,
		// and a second full snapshot for the same debt is redundant. A
		// consumed forced resync is new work and always goes.
		if hook := s.testBeforeConnectColdPrime; hook != nil {
			hook()
		}
		sent, err := s.doBulkSyncAdmitted(func() bool { return forcedConsumed || !s.coldPrimeCovered() })
		if err != nil {
			slog.Warn("cluster sync: bulk sync failed", "err", err, "fabric", fabricIdx)
			if forcedConsumed {
				s.forceResync.Store(true)
			}
		} else if !sent {
			slog.Info("cluster sync: connect-time cold prime already covered by a pending bulk for this debt; not sending another", "fabric", fabricIdx)
		}
		// #9626: no discharge here. A nil doBulkSync means the frames through
		// BulkEnd were WRITTEN, not that the peer holds them. The matching BulkAck
		// discharges the latch (dischargeColdPrime), so routine single-fabric flips
		// stop re-bulking only once the peer has the table. On FAILURE the latch
		// stays armed, so the next accept that becomes active re-drives the bulk
		// instead of dropping it (#4962).
	} else if d.becameActive {
		slog.Info("cluster sync: active fabric changed, resuming incremental sync", "fabric", fabricIdx, "remote", connRemoteAddrString(conn), "active_before", d.activeBefore, "active_after", d.activeAfter)
	} else {
		slog.Info("cluster sync: connection added without bulk sync", "fabric", fabricIdx, "remote", connRemoteAddrString(conn))
	}
}

// connColdPrimeDecision is the atomically-computed outcome of installing a sync
// connection into a fabric slot (#4962): which fabric was active before/after,
// whether this connection became the active fabric, and whether it must drive
// the authoritative cold-prime bulk. All fields are derived under s.mu together
// with the conn0/conn1 install so the decision is consistent with the registry
// state it was computed from — a racing supersession cannot invalidate it.
type connColdPrimeDecision struct {
	installed       bool
	wasDisconnected bool
	becameActive    bool
	shouldColdPrime bool
	activeBefore    int
	activeAfter     int
	hadConn0        bool
	hadConn1        bool
}

// installConn wires conn into the fabric slot (superseding and closing any
// existing same-fabric connection) and returns the cold-prime decision computed
// ATOMICALLY with that install under s.mu (#4962).
//
// The needColdPrime latch is armed here on a full disconnect -> connect edge
// (both slots were empty) and consumed by handleNewConnection only when a
// cold-prime bulk SUCCEEDS. shouldColdPrime is therefore true whenever THIS
// connection is the active fabric AND a cold-prime is still owed for the current
// connected epoch — so a second same-fabric accept that supersedes an in-flight
// cold-prime INHERITS the obligation rather than dropping it. Computing the
// decision under the same lock that installs the connection is the fix's core:
// the pre-#4962 code read wasDisconnected under the lock but USED it after
// unlock, where a concurrent accept could already have changed the registry.
func (s *SessionSync) installConn(fabricIdx int, conn net.Conn) connColdPrimeDecision {
	// #16016: refuse only a remote that PROVABLY is not the peer (a valid
	// IP outside the configured set). A non-IP remote (pipe/in-memory
	// transports in tests) is not evidence of a foreign host; refusing it
	// would break every hermetic fixture without any security gain.
	if s.peerIPPinRequired() && remoteIPOf(conn).IsValid() && !s.isPeerRemote(conn) {
		conn.Close()
		return connColdPrimeDecision{activeBefore: -1, activeAfter: -1}
	}
	s.retirePeerClosedSlot(fabricIdx, conn)
	retired := false
	defer func() {
		if retired {
			s.notifyLBAgentPeerReset()
		}
	}()
	s.mu.Lock()
	if s.unkeyedAuthorityExpired() {
		s.mu.Unlock()
		s.noteUnkeyedAuthorityRefusal(conn, "connection install")
		s.stats.Errors.Add(1)
		_ = conn.Close()
		return connColdPrimeDecision{activeBefore: -1, activeAfter: -1}
	}
	defer s.mu.Unlock()
	s.peerSnaps.peerSnapshotProtocolWriteMu.Lock()
	defer s.peerSnaps.peerSnapshotProtocolWriteMu.Unlock()
	d := connColdPrimeDecision{activeBefore: -1, activeAfter: -1}
	d.installed = true
	d.wasDisconnected = s.conn0 == nil && s.conn1 == nil
	d.activeBefore = s.preferredFabricLocked()
	d.hadConn0 = s.conn0 != nil
	d.hadConn1 = s.conn1 != nil
	retiredIdentityForInstall := s.peerIdentity
	if !retiredIdentityForInstall.known() {
		var old net.Conn
		if fabricIdx == 0 {
			old = s.conn0
		} else if fabricIdx == 1 {
			old = s.conn1
		}
		if id, known := s.connPeerIdentityLocked(old); known {
			retiredIdentityForInstall = id
		}
	}
	// #5718 C01a (fold F1): a SUPERSESSION is the incarnation edge
	// handleDisconnect structurally cannot see. Classify it here, where the
	// slot still holds the outgoing connection AND its incarnation stamp.
	//
	// supersededCurrent means the replaced connection belonged to the CURRENT
	// incarnation — evidence that a new peer process took over. Replacing an
	// ALREADY-STALE connection is the new incarnation reclaiming its second
	// slot, not a further incarnation change (fold F1b): treating it as one
	// would strand the connection that legitimately proved the capability at a
	// stale stamp, so it could never re-arm.
	//
	// A replacement entering the EMPTY alternate slot still cannot be
	// classified from local slot shape alone: the same shape is a routine
	// second-fabric link after a flap. That remains deliberately non-heuristic.
	//
	// #9818 closes the consequence once either positive reboot signal arrives.
	// Every installed connection advertises the peer process identity in the
	// capabilities exchange before that process's BulkStart. Retirement uses
	// the identity attached to each slot: a connection from the retired process
	// (or one that announced nothing) is a corpse, while a connection proving a
	// different process is re-stamped into the new incarnation and kept.
	// The sender carries both its boot id and ordered daemon boot epoch, so a
	// daemon restart that keeps the OS boot id remains distinguishable.
	//
	// The identity is advisory for old peers: a legacy connection has no
	// identity and therefore follows the old stamp-based eviction rule. This
	// preserves corpse eviction rather than making absence of the new field an
	// exemption.
	supersededCurrent := false
	switch fabricIdx {
	case 0:
		if s.conn0 != nil {
			supersededCurrent = s.conn0Gen == s.peerIncarnation
			syncConnDiagFor(s.conn0).noteDrop("superseded by a new fabric 0 connection", nil)
			abortSyncConn(s.conn0)
		}
		s.setConnSlotLocked(0, conn)
		// #6629: a FRESH ephemeral keypair per install. Replacing (never
		// reusing) the slot's state is what gives the config payload forward
		// secrecy across reconnects — the superseded connection's key is
		// dropped here with its connection.
		s.configCrypto0 = newConfigCryptoState()
	case 1:
		if s.conn1 != nil {
			supersededCurrent = s.conn1Gen == s.peerIncarnation
			syncConnDiagFor(s.conn1).noteDrop("superseded by a new fabric 1 connection", nil)
			abortSyncConn(s.conn1)
		}
		s.setConnSlotLocked(1, conn)
		s.configCrypto1 = newConfigCryptoState()
	}
	s.stats.Connected.Store(true)
	s.lastPeerRxMono.Store(MonotonicNanos())
	// #5718 C01a (fold F1): end the previous peer INCARNATION's heartbeat-ack
	// capability at the one edge handleDisconnect structurally cannot see.
	// When a peer reboots hard its TCP connection stays ESTABLISHED on our side
	// (no FIN/RST), our fabricConnectLoop will not redial while it believes the
	// slot is connected, and the peer's NEW process dials in and lands here. We
	// close the old connection above, so its receiveLoop wakes and calls
	// handleDisconnect — which finds the slot already holding the NEW conn and
	// returns down the "ignoring stale disconnect" default branch WITHOUT
	// clearing anything. The latch earned by the previous incarnation would
	// otherwise be enforced against this one, which is exactly the peer
	// DOWNGRADE failure C01a exists to prevent (see handleDisconnect).
	//
	// Scoped to SUPERSESSION only, deliberately:
	//   - a full-disconnect -> connect edge (d.wasDisconnected) needs nothing
	//     here; going to zero connections ran handleDisconnect's clear already,
	//     and re-clearing would discard a capability nothing could have set.
	//     Observing an EMPTY registry proves that clear already ran (or that no
	//     connection ever existed), so the redundancy is structural, not
	//     incidental. Note the proof is NOT "only handleDisconnect nils a slot"
	//     — since fold r4b, evictStaleIncarnationConnsLocked nils slots too.
	//     It is that eviction cannot leave the registry EMPTY: it never touches
	//     the keep slot, and it refuses to run at all unless that slot is
	//     occupied. So an empty registry still implicates handleDisconnect
	//     alone. TestOnlyHandleDisconnectEmptiesTheRegistry_5718 pins that any
	//     THIRD slot-nilling site re-opens this, and the refusal above keeps
	//     the eviction exemption true for callers that do not exist yet.
	//   - a fabric link coming up into an EMPTY slot beside a surviving one is
	//     not a supersession and must NOT clear: same peer process, the mirror
	//     of the partial-disconnect scope control in handleDisconnect.
	// Only a connection REPLACING a live one in its own slot ends an
	// incarnation without a disconnect to observe.
	//
	// #5718 fold F1b: advancing peerIncarnation is what actually retires the
	// old incarnation, because clearing the flag alone is not enough with TWO
	// fabric slots. The rebooted peer's OTHER connection is still installed and
	// still ESTABLISHED; an in-flight ack off it would re-arm the capability
	// microseconds after this clear if acceptance were decided by slot
	// membership. Stamping the incoming connection with the NEW incarnation
	// leaves the survivor at the OLD one, so noteHeartbeatAck rejects it.
	//
	// #5718 fold r4b: refusing its acks and out-ranking it in
	// preferredFabricLocked still leaves it INSTALLED, and slot occupancy is
	// what several other paths read. Evict it — see
	// evictStaleIncarnationConnsLocked for the three readers that otherwise
	// keep believing in a process that no longer exists.
	//
	// #7762: supersededCurrent is not the only evidence any more. A replacement
	// dialling the EMPTY alternate slot supersedes nothing and leaves the
	// registry non-empty, so it satisfies neither that flag nor
	// d.wasDisconnected — the residual documented above. A RAISED peer boot
	// epoch is independent evidence of the same event, arriving on the
	// heartbeat rather than on this socket, and it fires the identical
	// retirement: advance the incarnation, drop the ack capability, evict the
	// corpse. Evaluated unconditionally (not short-circuited behind
	// supersededCurrent) so the observation is RECORDED on every install,
	// which is what keeps the next comparison's baseline current.
	epochReboot := s.peerEpochRebootLocked()
	// #9636: a raise the BulkStart switch is awaiting belongs to the reboot it
	// already retired, whose replacement primed before its heartbeat landed.
	// Consume it rather than retire the incarnation a second time, which would
	// evict the connection that switch established. A supersession is
	// independent evidence and still advances on its own.
	if epochReboot && s.rebootAwaitingLocked(rebootAwaitingEpoch) {
		s.settleRebootEvidenceLocked()
		epochReboot = false
	}
	if supersededCurrent || epochReboot {
		retiredIdentity := retiredIdentityForInstall
		s.peerIncarnation++
		// #17097: the one retirement reset — learned capability state,
		// heartbeat-ack latch, clock offset, warn latches, bulk fences,
		// PBR latch, and suppress debts all belong to the superseded
		// incarnation (#10512: a same-slot replacement that skips full
		// disconnect would otherwise inherit them and pass gates before
		// advertising). No seed: the new incarnation starts unlearned.
		s.retirePeerIncarnationLocked(nil)
		retired = true
		s.evictStaleIncarnationConnsLocked(fabricIdx, retiredIdentity)
		if installed := s.installedPeerIdentityLocked(retiredIdentity); installed.known() {
			s.peerIdentity = installed
		}
		if epochReboot {
			// A changed boot id on this reboot's BulkStart is this reboot too.
			s.awaitRebootEvidenceLocked(rebootAwaitingBootID)
		}
	}
	// Stamp the slot AFTER any advance, so this connection belongs to the
	// incarnation it actually established.
	switch fabricIdx {
	case 0:
		s.conn0Gen = s.peerIncarnation
	case 1:
		s.conn1Gen = s.peerIncarnation
	}
	// #5718 fold r4 BLOCKER 1: compute the post-install preference AFTER the
	// advance and the stamp, so it agrees with what getActiveConn will hand the
	// senders. Computing it from raw slot occupancy made the cold-prime
	// decision disagree with where the data would actually go: on a fabric-1
	// supersession the stale conn0 kept activeAfter at 0, becameActive went
	// false, and the bulk was skipped for a peer that had just replaced itself.
	d.activeAfter = s.preferredFabricLocked()
	// #4962: arm the cold-prime obligation on a full-disconnect -> connect edge.
	// The latch outlives this goroutine so a superseding same-fabric accept
	// still sees the obligation even though it observes a non-empty registry.
	//
	// #5718 fold r4 BLOCKER 1: a supersession of a CURRENT connection arms it
	// too. That edge is positive evidence of a new peer process — the thing
	// #5480 says the survivor cannot otherwise detect ("the sync handshake
	// carries no peer-cold / boot-incarnation / table-count signal"), which is
	// why it re-primes unconditionally on the full-disconnect edge. A rebooted
	// peer has an EMPTY session table, so without re-arming here the standby
	// ends up with no synced sessions and blackholes every established flow on
	// the next failover to it — the #5480 blackhole, reached through the
	// supersession edge instead of the disconnect edge. Re-priming is
	// idempotent (the receiver upserts and prunes), so the cost of being wrong
	// is one redundant bulk.
	// #9174 V014: `epochReboot` belongs here too, and its absence was the gap.
	// installConn already ACTS on that evidence forty lines above — it advances
	// the incarnation and evicts the corpse — but the obligation to REFILL the
	// replacement's empty table was still gated on the two signals a
	// dial-into-the-empty-alternate-slot reboot does not produce. #7762's own
	// text names the residual: such a connection "supersedes nothing and leaves
	// the registry non-empty, so it satisfies neither that flag nor
	// d.wasDisconnected". A rebooted peer's session table is EMPTY, so without
	// this the standby holds nothing and the next failover to it blackholes
	// every established flow — the #5480 blackhole, reached through the epoch
	// edge instead of the disconnect edge.
	//
	// epochReboot is peer-supplied ORDERED evidence (a raised boot epoch on the
	// authenticated heartbeat), not a local inference from slot shape, and it is
	// already computed above rather than re-derived: re-calling
	// peerEpochRebootLocked here would consume the observation a second time and
	// compare against the baseline this call already advanced.
	if d.wasDisconnected || supersededCurrent || epochReboot {
		s.armColdPrimeLocked()
	}
	d.becameActive = d.activeAfter == fabricIdx
	// #4962: commit the decision under the lock. becameActive means this
	// connection is now the active fabric; needColdPrime means the cold-prime
	// for this connected epoch has not yet succeeded. Both are read here, atomic
	// with the install above.
	d.shouldColdPrime = d.becameActive && s.needColdPrime.Load()
	// #9636: handleNewConnection dispatches OnPeerConnected exactly when
	// shouldColdPrime is true. Record it for classifyPrimeLocked.
	switch fabricIdx {
	case 0:
		s.conn0Announced = d.shouldColdPrime
	case 1:
		s.conn1Announced = d.shouldColdPrime
	}
	// #9915 F-116: a supersession replaced a live conn without any disconnect,
	// so waiters tagged with the removed conn would otherwise survive to a
	// full-timeout burn. Abort the not-installed ones now; still under s.mu.
	//
	// Review note: this holds even for a spurious (same-process) supersession.
	// The replacement closes the old socket above, destroying its ACK path —
	// the peer answers on the receiving conn, so the ack can only return to
	// the closed socket. Prompt abort equals the timeout outcome, faster;
	// waiters on the surviving fabric are untouched.
	s.abortFenceAckWaitersFor(nil, true)
	return d
}

func (s *SessionSync) Start(ctx context.Context) error {
	ctx, s.cancel = context.WithCancel(ctx)
	s.runDone = ctx.Done()
	lc := vrfListenConfig(s.vrfDevice)
	ln, err := lc.Listen(ctx, "tcp", s.localAddr)
	if err != nil {
		return fmt.Errorf("sync listen: %w", err)
	}
	s.listener = ln
	slog.Info("cluster sync: listening", "addr", s.localAddr)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.acceptLoop(ctx, ln, 0)
	}()
	if s.localAddr1 != "" {
		lc1 := vrfListenConfig(s.vrfDevice)
		ln1, err := lc1.Listen(ctx, "tcp", s.localAddr1)
		if err != nil {
			slog.Warn("cluster sync: secondary fabric listen failed, using primary only", "addr", s.localAddr1, "err", err)
		} else {
			s.listener1 = ln1
			slog.Info("cluster sync: listening on secondary fabric", "addr", s.localAddr1)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.acceptLoop(ctx, ln1, 1)
			}()
		}
	}
	if shouldInitiateFabricDial(s.localAddr, s.peerAddr) {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.fabricConnectLoop(ctx, 0, s.peerAddr)
		}()
	}
	if s.peerAddr1 != "" && shouldInitiateFabricDial(s.localAddr1, s.peerAddr1) {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.fabricConnectLoop(ctx, 1, s.peerAddr1)
		}()
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.sendLoop(ctx)
	}()
	// #3931: single ordered consumer for config-sync apply. Started once here
	// so it lives for the whole sync lifetime; it drains configApplyCh in
	// receive order and enforces the monotonic config-generation guard.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.configApplyLoop(ctx)
	}()
	// #10717: periodically enforce the default lifetime for pre-key
	// connections. A tick is required because the grace expires strictly
	// AFTER the commit that armed it, so a commit-time evaluation alone cannot
	// close a connection whose grace expires later.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.strictSessionAuthLoop(ctx)
	}()
	return nil
}

func (s *SessionSync) Stop() {
	// #18521 review round 2: hand the installed connections to the graceful
	// flush BEFORE the cancel, so a receive loop woken by it cannot abort a
	// socket that still holds bytes for the peer.
	s.mu.Lock()
	var flush []net.Conn
	for _, c := range []net.Conn{s.conn0, s.conn1} {
		if c != nil && beginStopFlushLocked(c) {
			flush = append(flush, c)
		}
	}
	s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	// #6387: stop the config-apply grace-expiry timer and invalidate any
	// in-flight callback so no timer survives this SessionSync's teardown (a
	// comms transport change tears down this instance and creates a fresh one).
	s.stopConfigApplyGraceTimer()
	if s.listener != nil {
		s.listener.Close()
	}
	if s.listener1 != nil {
		s.listener1.Close()
	}
	// #18521 review round 2: a bounded graceful flush, not an abort. The
	// bytes already written are addressed to a live peer that processes them,
	// and when this daemon stops for good (or a comms-transport change replaces
	// this instance, #6387) nothing reconnects to re-send them. A peer that is
	// not taking bytes is still aborted, after stopFlushTimeout, so it is not
	// left ESTABLISHED behind the unsent tail (the half-open shape the first
	// round fixed with an unconditional abort).
	//
	// #5303: first close every connection still in its pre-auth setup window
	// so a stalled handshake read unblocks and its setup goroutine exits —
	// otherwise a flooder's abandoned pre-auth connections would hold setup
	// goroutines until their handshake deadlines and make Stop wait out the
	// full 5s budget. Nothing they carry is worth flushing.
	s.closeSetupConns()
	s.flushOnStop(flush)
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		slog.Warn("cluster sync: Stop timed out waiting for goroutines, proceeding with shutdown")
	}
}

func (s *SessionSync) acceptLoop(ctx context.Context, ln net.Listener, fabricIdx int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				slog.Warn("cluster sync: accept error", "err", err)
				time.Sleep(time.Second)
				continue
			}
		}
		// #16748: pre-auth, so Debug only — an unauthenticated host on
		// the sync segment must not drive one INFO per connection
		// ahead of the #5303 rate limiter. The post-auth
		// "handling new connection" INFO (and, when keyed, the
		// "connection authenticated" INFO) remains the operator
		// signal that a peer actually connected.
		slog.Debug("cluster sync: peer connected", "remote", conn.RemoteAddr(), "fabric", fabricIdx)
		// #5303: admit the connection into the bounded pre-auth setup pool BEFORE
		// spawning a setup goroutine, so a connection flood that stalls before
		// authentication cannot exhaust FDs/goroutines/socket-memory. Excess
		// connections (pool saturated) are closed immediately without allocating
		// the large socket buffers; a reserved tail keeps the legitimate peer
		// able to reconnect (see beginSetup). This does NOT revert #4370 — an
		// admitted connection still runs its handshake in its own goroutine.
		if !s.beginSetup(conn, true) {
			s.notePreAuthRejected(conn)
			conn.Close()
			continue
		}
		// #4370: run connection setup (the auth handshake + wire-up + cold-start
		// bulk sync inside handleNewConnection) in a per-connection goroutine so
		// a slow or hung handshake on ONE connection cannot stall accepting the
		// NEXT for up to syncHandshakeTimeout. An active control-link attacker
		// could otherwise open connections that each serially block the accept
		// loop for the full handshake bound. The auth gate is preserved because
		// the connection is not wired into conn0/conn1 (and no session frame is
		// read from it) until performSyncHandshake succeeds INSIDE the goroutine;
		// a failed handshake closes the connection and returns. The goroutine is
		// tracked by s.wg (this loop already holds a wg token, so Add is safe)
		// so Stop() waits for in-flight setup. The outbound fabricConnectLoop
		// stays synchronous — it is a dedicated per-fabric dialer that must not
		// redial while a connection is being handled.
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			// Accepted: this node is the Noise RESPONDER.
			s.handleNewConnection(ctx, fabricIdx, conn, false)
		}()
	}
}

func (s *SessionSync) fabricConnectLoop(ctx context.Context, fabricIdx int, peerAddr string) {
	// #18939: dial failures are rate-limited news, not silence: this
	// loop-local limiter (one goroutine per fabric — see
	// sync_conn_dial_warn_18939.go) logs the first failure and then one
	// summary per 30s carrying the current error, counting what it
	// suppressed.
	var dialWarn fabricDialWarnLimiter
	for first := true; ; // fabricConnectLoop retries outbound connection on a single fabric link.
	// Each fabric gets its own loop so fab0 reconnects independently of fab1.
	first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-time.After(1 * time.Second):
			}
		}
		s.mu.Lock()
		// #18521 review round 2: a slot holding a connection the peer closed
		// is dialable while its receive loop drains the backlog; a live peer
		// answers, and the redial retires the drained connection through
		// handleDisconnect before it installs (retirePeerClosedSlot, round 3).
		connected := !s.fabricSlotNeedsDialLocked(fabricIdx)
		s.mu.Unlock()
		if connected {
			select {
			case <-ctx.Done():
				return
			case <-time.After(1 * time.Second):
			}
			continue
		}
		dialer := net.Dialer{Timeout: 3 * time.Second}
		if s.vrfDevice != "" {
			dialer.Control = vrfListenConfig(s.vrfDevice).Control
		}
		conn, err := dialer.DialContext(ctx, "tcp", peerAddr)
		if err != nil {
			// #18939: this used to be a bare continue, so a peer that could
			// never be dialed retried invisibly every second. Retry cadence
			// and error-swallow semantics are otherwise unchanged. A dial
			// failing because OUR context was cancelled (Stop/session
			// restart) is not a peer failure and stays silent.
			if ctx.Err() == nil {
				if emit, suppressed := dialWarn.admit(); emit {
					slog.Warn(fabricDialFailMsg18939, "addr", peerAddr, "fabric", fabricIdx,
						"err", err, "suppressed_since_last", suppressed)
				}
			}
			continue
		}
		slog.Info("cluster sync: connected to peer", "addr", peerAddr, "fabric", fabricIdx)
		// #5303: register our own outbound dial for shutdown cleanup (so Stop()
		// closes it if it stalls in the handshake). Outbound dials are bounded to
		// one per fabric and initiated by us, so they are NOT subject to the
		// inbound admission cap — beginSetup(inbound=false) never rejects and does
		// not consume a counted slot.
		s.beginSetup(conn, false)
		// Dialed: this node is the Noise INITIATOR.
		s.handleNewConnection(ctx, fabricIdx, conn, true)
	}
}
func (s *SessionSync) handleDisconnect(conn net.Conn) {
	retired := false
	defer func() {
		if retired {
			s.notifyLBAgentPeerReset()
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerSnaps.peerSnapshotProtocolWriteMu.Lock()
	defer s.peerSnaps.peerSnapshotProtocolWriteMu.Unlock()
	if ac, ok := conn.(*authConn); ok {
		ac.pendingRetirement = false
		ac.peerCapabilitiesExpected = false
		if ac.pendingRetirementTimer != nil {
			ac.pendingRetirementTimer.Stop()
			ac.pendingRetirementTimer = nil
		}
	}
	switch {
	case s.conn0 != nil && s.conn0 == conn:
		// #18521: abortive, so the peer's kernel learns at once even when its
		// receive window is closed; a graceful FIN queues behind every unsent
		// byte and reached a stalled peer ~56 s late.
		abortSyncConn(s.conn0)
		s.setConnSlotLocked(0, nil)
		// #6629: drop the connection's ephemeral config key with the
		// connection. Nothing may seal or open a payload with a key that
		// outlived the exchange that produced it.
		s.configCrypto0 = nil
		// #5718 fold F1b: retire the slot's incarnation stamp with the
		// connection it described. The nil slot already makes
		// connIsCurrentIncarnationLocked reject, so this is hygiene — it keeps
		// a stale generation from being resurrected by a future edit that
		// reuses the field before re-stamping it.
		s.conn0Gen = 0
		// #9915 F-118 review: the offset belongs to the connection's
		// incarnation — a dead conn keeps no clock state behind.
		clearConnClockState(conn)
		// #18521: name the cause. This line used to be bare, so a teardown
		// driven by a writer's Debug-only error was indistinguishable from
		// one the receive loop detected.
		slog.Info("cluster sync: fabric 0 disconnected", disconnectAttrs(conn)...)
	case s.conn1 != nil && s.conn1 == conn:
		abortSyncConn(s.conn1)
		s.setConnSlotLocked(1, nil)
		s.configCrypto1 = nil
		s.conn1Gen = 0
		clearConnClockState(conn)
		slog.Info("cluster sync: fabric 1 disconnected", disconnectAttrs(conn)...)
	default:
		// #18521: a stale disconnect still owns a socket. Every path that
		// empties a slot closes the conn it removes, so this is normally a
		// no-op on an already-closed socket — but "normally" is a property of
		// today's callers, and a stale branch that returns with the socket
		// open is exactly a half-open connection: this node no longer counts
		// it while the peer's kernel still believes it is ESTABLISHED.
		abortSyncConn(conn)
		slog.Debug("cluster sync: ignoring stale disconnect", append([]any{"stale", fmt.Sprintf("%p", conn)}, disconnectAttrs(conn)...)...)
		return
	}
	connected := s.conn0 != nil || s.conn1 != nil
	s.stats.Connected.Store(connected)
	// #9915 F-116: release only the fence-ack waiters the dropped fabric can
	// no longer answer (scoped, not abort-all): the peer answers a fence on
	// the connection it RECEIVED it on, so waiters sent on the surviving
	// fabric — whose ack path is healthy — stay registered across an idle
	// fabric flap instead of degrading a CONFIRMED fence to the fail-open
	// path. A full disconnect still releases everything, immediately.
	s.abortFenceAckWaitersFor(conn, connected)
	if !connected {
		pendingBarriers := s.barrierSeq.Load()
		ackedBarriers := s.barrierAckSeq.Load()
		s.barrierWaitMu.Lock()
		clearedWaiters := len(s.barrierWaiters)
		staleWaiters := s.barrierWaiters
		s.barrierWaiters = nil
		s.barrierWaitMu.Unlock()
		// Not marked fenced: this IS a disconnect, and the barrier should say so.
		for _, w := range staleWaiters {
			close(w.ch)
		}
		failoverDrained, counts := s.drainAllFailoverWaits()
		clearedFailoverWaiters := counts[0]
		clearedFailoverCommitWaiters := counts[1]
		clearedFailoverBatchWaiters := counts[2]
		clearedFailoverBatchCommitWaiters := counts[3]
		for _, waiter := range failoverDrained {
			select {
			case waiter.ch <- failoverAck{status: failoverAckDisconnected, detail: "peer disconnected"}:
			default:
			}
			close(waiter.ch)
		}
		s.clockSynced.Store(false)
		// #19348: retire connection-scoped fabric peer signing key observation
		// on full sync disconnect so a later reconnect (e.g. as initiator under
		// a new key) never inherits a stale responder key ID.
		s.recordDisconnectedPeer()
		// #17097: the one retirement reset. A full disconnect ends the peer
		// incarnation: the learned capability triple (#6650/#7147/#7990 —
		// a retained fence-ack bit would make every confirmed-fence
		// takeover wait out its full timeout against a downgraded peer that
		// cannot answer, and a retained wire version would certify
		// compatibility the reconnected peer no longer speaks), the
		// heartbeat-ack probe (#5718 C01a), the clock offset (#9915 F-118),
		// the four suppression warn latches (#9714 F5/#9752/#10512 — a
		// latch kept would silence the alarm through exactly the reconnect
		// that matters), the bulk-fence latches, the PBR-announced latch,
		// and both suppress debts all retire with it. Before #17097 this
		// list lived only here; the supersession and boot-ID-switch
		// advances inherited everything below the capability triple.
		s.retirePeerIncarnationLocked(nil)
		retired = true
		// #15274 C03-02: the authoritative peer process identity is
		// incarnation-scoped exactly like the capability set above. A full
		// disconnect ends the incarnation; leaving the identity latched
		// makes the next process's first retirement run the #9818
		// predicate against this dead process. Partial disconnects take
		// the other branch: the survivor is the same process.
		s.peerIdentity = peerProcessIdentity{}
		s.clearPendingBulkAck()
		s.bulkMu.Lock()
		hadBulkInProgress := s.bulkInProgress
		abortedInventory := s.inventoryActive
		abortedInventoryGeneration := s.inventoryActiveGeneration
		abortedInventoryToken := s.inventoryActiveRequestToken
		abortedInventorySerial := s.bulkRecvSerial
		s.bulkInProgress = false
		s.bulkRecvEpoch = 0
		// #9174: the epoch high-water and the incarnation that set it are one
		// fact; clearing one without the other would leave a stale boot id
		// gating the next peer's end markers.
		s.bulkRecvIncarnation = bootIncarnation{}
		s.bulkRecvConn = nil // #9716: the connection that started the bulk is part of the same fact.
		s.bulkRecvV4 = nil
		s.bulkRecvV6 = nil
		s.bulkRecvStartedAt = time.Time{}
		s.bulkRecvInvalid = false
		s.bulkIncomplete = false
		s.bulkInstallFailedV4 = nil
		s.bulkInstallFailedV6 = nil
		s.bulkStaleConfigRefused = 0
		s.bulkZoneSnapshot = nil
		s.inventoryPending = false
		s.inventoryPendingGeneration = 0
		s.inventoryPendingRequestToken = 0
		s.inventoryPendingRequestAt = time.Time{}
		s.inventoryActive = false
		s.inventoryActiveGeneration = 0
		s.inventoryActiveRequestToken = 0
		s.bulkMu.Unlock()
		if abortedInventory {
			if cb := s.OnSessionInventoryBulkAborted; cb != nil {
				cb(abortedInventoryGeneration, abortedInventoryToken, abortedInventorySerial)
			}
		}
		if hadBulkInProgress {
			// #15254 (A82-03): an accepted BulkStart stamped
			// BulkSyncStartTime and zeroed BulkSyncEndTime (#9177 V052 —
			// the stores sit on the accepted path), and the BulkEnd that
			// would set an end now belongs to a peer that is gone. Close
			// the telemetry window the start opened, or status reports
			// "Bulk sync in progress since ..." for the whole outage and
			// the session handlers' telemetry-pair test counts early
			// post-reconnect incrementals as bulk (they also key on
			// bulkInProgress now; this stamp is what status reads).
			// This is NOT a completion: BulkSyncs, bulkEverCompleted and
			// OnBulkSyncReceived belong to BulkEnd alone (#5272), and an
			// abandoned bulk must not release the failover hold. Gated on
			// hadBulkInProgress so a later idle disconnect never
			// re-stamps a genuinely completed bulk's end/duration.
			s.stats.BulkSyncEndTime.Store(time.Now().UnixNano())
			slog.Info("cluster sync: reset in-progress bulk receive on disconnect")
		}
		slog.Info("cluster sync: peer disconnected (all fabrics down)")
		if pendingBarriers != 0 || ackedBarriers != 0 || clearedWaiters != 0 || clearedFailoverWaiters != 0 || clearedFailoverCommitWaiters != 0 || clearedFailoverBatchWaiters != 0 || clearedFailoverBatchCommitWaiters != 0 {
			slog.Info("cluster sync: reset barrier state after disconnect", "pending_seq", pendingBarriers, "acked_seq", ackedBarriers, "cleared_waiters", clearedWaiters, "cleared_failover_waiters", clearedFailoverWaiters, "cleared_failover_commit_waiters", clearedFailoverCommitWaiters, "cleared_failover_batch_waiters", clearedFailoverBatchWaiters, "cleared_failover_batch_commit_waiters", clearedFailoverBatchCommitWaiters)
		}
		if s.OnPeerDisconnected != nil {
			s.dispatchPeerEvent(s.OnPeerDisconnected)
		}
	} else if !s.outboundBulkAcked.Load() || s.needColdPrime.Load() {
		// #4090: a survivor fabric is still up but the cold-start bulk
		// never completed. The bulk streams over a SINGLE connection
		// (BulkSync pins s.getActiveConn once); if that
		// connection dropped mid-stream the bulk is stranded — it is not
		// retried on the survivor and handleNewConnection will not
		// re-trigger it (its wasDisconnected gate needs BOTH fabrics to
		// have dropped). Re-drive doBulkSync over the survivor.
		//
		// #4360: this gates on outboundBulkAcked, NOT bulkEverCompleted.
		// The re-drive's job is to get OUR outbound bulk to the peer; a
		// small INBOUND bulk (peer->us) completing first sets
		// bulkEverCompleted but says nothing about whether the peer
		// received our table, so keying on the shared flag would wrongly
		// suppress the re-drive of a stranded outbound bulk.
		//
		// #5718 fold r7 BLOCKER 2: `|| needColdPrime`, because an obligation
		// whose firing edge is an event that has ALREADY PASSED is not
		// deferred — it is lost. `needColdPrime` had exactly one consumer,
		// `shouldColdPrime` in installConn, so its only edge was a connection
		// INSTALL that becomes active. Reach the state where the obligation is
		// armed and every connection that could fire it is already installed
		// and there is nothing left to trigger it, ever.
		//
		// `outboundBulkAcked` is what removes the edge, because it is sticky
		// for the life of the PROCESS: written true once (sync_conn_read.go)
		// and cleared nowhere — not on a full disconnect, not on a
		// supersession. So an ack earned by a PRIOR peer incarnation suppresses
		// this re-drive for the CURRENT one. Concretely: a new incarnation
		// supersedes fabric 0, which arms needColdPrime and starts a bulk;
		// fabric 1 of the same new peer joins passively while that bulk runs;
		// fabric 0's write then fails and BulkSync disconnects it. The
		// obligation stays armed, the survivor is already installed, the old
		// incarnation's ack suppresses this branch — and the incremental sweep
		// only ships sessions newer than its watermark, so established flows
		// are never repaired. Failover to that peer blackholes them.
		//
		// Keying on the OBLIGATION rather than on the staleness is deliberate.
		// Clearing `outboundBulkAcked` on supersession would also close this
		// path, but only this path: an owed cold-prime armed by the
		// full-disconnect edge and then failed, with a survivor installed, is
		// the same lost-edge shape with no supersession anywhere in it.
		//
		// This MUST be a goroutine, not inline: handleDisconnect holds
		// s.mu, and doBulkSync -> BulkSync -> getActiveConn
		// re-locks s.mu (self-deadlock if run inline). The CAS guard bounds
		// re-drives to one in-flight at a time so a survivor that also flaps
		// (its own write failure re-entering handleDisconnect) cannot spawn a
		// storm; the flag is reset when the re-drive goroutine returns.
		if s.bulkRedriveInFlight.CompareAndSwap(false, true) {
			slog.Info("cluster sync: scheduling cold-start bulk re-drive on survivor fabric",
				"had_conn0", s.conn0 != nil, "had_conn1", s.conn1 != nil)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer s.bulkRedriveInFlight.Store(false)
				// A concurrent reconnect (both-fabric drop then reconnect)
				// may have already re-primed via handleNewConnection.
				// #4360: re-check the SAME outbound-only flag the gate above
				// used — bulkEverCompleted may be true from an inbound bulk
				// while our outbound bulk is still un-acked, and bailing on
				// it here would make the fix inert.
				// #5718 fold r7 BLOCKER 2: mirror the widened gate. Bailing on
				// outboundBulkAcked alone would make the `|| needColdPrime`
				// above inert for exactly the case it was added for — the
				// prior incarnation's sticky ack is true in both places.
				if s.outboundBulkAcked.Load() && !s.needColdPrime.Load() {
					return
				}
				// Reset the stranded pending-ack epoch and keep the same
				// bulk-send admission across the replacement. Otherwise a
				// barrier can observe the old pending bulk, queue its marker,
				// then let this clear+BulkStart run after it (#10387).
				s.bulkSendMu.Lock()
				s.clearPendingBulkAck()
				err := s.doBulkSyncWithBulkSend(true)
				s.bulkSendMu.Unlock()
				if err != nil {
					slog.Warn("cluster sync: cold-start bulk re-drive failed", "err", err)
				}
				// #5718 fold r7 BLOCKER 2 required a discharge for this path, so a
				// satisfied obligation does not re-bulk a primed peer on every later
				// survivor disconnect. #9626 moves that discharge to the peer's
				// BulkAck (dischargeColdPrime): a written BulkEnd is not a received
				// one.
			}()
		}
	}
}
