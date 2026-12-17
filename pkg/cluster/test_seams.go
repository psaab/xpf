// Test-only helpers for pkg/cluster. They live in the PRODUCTION package so
// external packages (pkg/daemon's HA cells) can drive them without
// internal-export tricks — the same arrangement as pkg/dhcp/test_seams.go.
// Not for production callers.
//
// They live in their OWN FILE because sync.go sits at the 2000-LOC modularity
// floor (pkg/refactoraudit): adding this seam there crossed it. A new file is
// the honest answer rather than an entry in docs/refactoring-audit-accepted.txt
// — the guard was right that sync.go should not keep growing, and a test seam
// is the least load-bearing thing in it. Put the next one here too.

package cluster

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/vishvananda/netlink"
)

// SetUnconfirmedTakeoverForTesting arms the alarm state without driving the
// heartbeat timeout path. It lets external-package CLI and gRPC cells pin
// alarm rendering against the Manager's live status.
func (m *Manager) SetUnconfirmedTakeoverForTesting(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peerEverSeen = true
	m.peerAlive = false
	m.markFenceUnconfirmedLocked(reason)
}

// SetPeerIPsecSAsForTesting installs the peer's advertised IPsec
// connection-name set without a wire round trip, mirroring
// SetPeerDHCPLeasesForTesting.
//
// #9139: it exists so the TAKEOVER LEGS can be driven. Both halves of that fix
// are wiring — an advertise gate and a per-RG re-initiate call site — and a
// unit test of the filter function alone leaves them unguarded, which is
// exactly how the defect survived: the filter was never the broken part.
func (s *SessionSync) SetPeerIPsecSAsForTesting(names []string) {
	s.peerSnaps.peerIPsecSAsMu.Lock()
	defer s.peerSnaps.peerIPsecSAsMu.Unlock()
	s.peerSnaps.peerIPsecSAs = append([]string(nil), names...)
}

// SetConnectedForTesting sets the connected flag every queue producer checks,
// without a peer. With no Start there is no writer either, so the send queue
// holds exactly what the producers under test enqueued (#9767).
func (s *SessionSync) SetConnectedForTesting(connected bool) {
	s.stats.Connected.Store(connected)
}

// ReceiverSessionTimeoutProfileForTesting reads the profile currently used
// by liveness cadence, for daemon publication-handoff tests.
func (s *SessionSync) ReceiverSessionTimeoutProfileForTesting() ReceiverSessionTimeoutProfile {
	return s.receiverSessionTimeoutProfile()
}

// SetPeerReceiveAgeForTesting injects the last inbound sync receive age
// without a wire round trip. It lets daemon hook tests exercise the real
// receive-recency predicate at controlled ages (#11682).
func (s *SessionSync) SetPeerReceiveAgeForTesting(age time.Duration, received bool) {
	if !received {
		s.lastPeerRxMono.Store(0)
		return
	}
	s.lastPeerRxMono.Store(MonotonicNanos() - int64(age))
}

// fakePeerSyncSource17056 is a test fake for peerSyncSource. silenceFresh
// models PeerRecentlyActiveWithinSilenceWindow independently so the
// never-seen window and the 2s suppression window stay distinguishable.
type fakePeerSyncSource17056 struct {
	connected    bool
	age          time.Duration
	received     bool
	silenceFresh bool
}

func (f *fakePeerSyncSource17056) IsConnected() bool { return f.connected }
func (f *fakePeerSyncSource17056) LastPeerReceiveAge() (time.Duration, bool) {
	return f.age, f.received
}
func (f *fakePeerSyncSource17056) PeerRecentlyActiveWithinSilenceWindow() bool {
	return f.silenceFresh
}

// TransferChannelGen is constant: every SetFakePeerSyncSourceForTesting call
// publishes a NEW fake, which is how a cell models a reconnect.
func (f *fakePeerSyncSource17056) TransferChannelGen() uint64 { return 0 }

// setPeerSyncSourceForTesting injects a fake sync source (tests only).
func (m *Manager) setPeerSyncSourceForTesting(src peerSyncSource) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peerSync = src
	m.resetSyncSuppressionLocked()
}

// PeerNeverSeenSyncFreshForTesting evaluates the published sync source's
// never-seen freshness proof (#17056: no hook remains; the Manager reads
// the source it owns under its own lock).
func (m *Manager) PeerNeverSeenSyncFreshForTesting() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.peerSyncFreshLocked()
}

// SetFakePeerSyncSourceForTesting injects a fake sync source with explicit
// connected / receive-age / silence-window state (#17056 cells).
func (m *Manager) SetFakePeerSyncSourceForTesting(connected bool, age time.Duration, received, silenceFresh bool) {
	m.setPeerSyncSourceForTesting(&fakePeerSyncSource17056{
		connected: connected, age: age, received: received, silenceFresh: silenceFresh,
	})
}

// HBSuppressStartForTesting returns the continuous-suppression cap stamp
// (CLOCK_MONOTONIC nanos, 0 = inactive) under m.mu.
func (m *Manager) HBSuppressStartForTesting() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hbSuppressStart
}

// SetHBSuppressStartForTesting backdates the suppression cap stamp so a
// cell can expire the current continuous window without sleeping (#12165).
func (m *Manager) SetHBSuppressStartForTesting(mono int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hbSuppressStart = mono
}

// HandlePeerTimeoutForTesting runs the real peer-timeout path without a
// heartbeat receiver or timer.
func (m *Manager) HandlePeerTimeoutForTesting() {
	m.handlePeerTimeout()
}

// TriggerPeerNeverSeenForTesting runs the real never-seen peer-absence
// confirmation path without sleeping out heartbeatStartupGrace (#19116).
func (m *Manager) TriggerPeerNeverSeenForTesting() {
	m.handlePeerNeverSeen()
}

// HandlePeerHeartbeatForTesting runs a heartbeat through the real admission
// handler without a UDP socket. It lets external-package tests exercise
// heartbeat-driven hooks and state transitions.
func (m *Manager) HandlePeerHeartbeatForTesting(pkt *HeartbeatPacket) {
	m.handlePeerHeartbeat(pkt)
}

// BuildHeartbeatForTesting returns the heartbeat this node would send now
// (the real buildHeartbeat), so an external-package cell can exchange real
// frames between two in-process managers with HandlePeerHeartbeatForTesting
// and watch the election settle (#18559's dual-active residual cell).
func (m *Manager) BuildHeartbeatForTesting() *HeartbeatPacket {
	return m.buildHeartbeat()
}

// SetPeerSnapshotProtocolVersionForTesting injects the peer's advertised
// config-snapshot version without a capability-frame exchange.
func (s *SessionSync) SetPeerSnapshotProtocolVersionForTesting(v uint16) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerSnaps.peerSnapshotProtocolWriteMu.Lock()
	if s.peerSnaps.peerSnapshotProtocol.Load() != uint32(v) {
		s.peerSnaps.peerSnapshotProtocolGeneration++
	}
	s.peerSnaps.peerSnapshotProtocol.Store(uint32(v))
	s.peerSnaps.peerSnapshotProtocolWriteMu.Unlock()
}

// PrimePeerSnapshotIncarnationForTesting installs a production authConn,
// delivers its real capability and BulkStart handler messages, and allows a
// test to pause between them. The prior boot id models an already-known peer;
// the new id drives the same switch classifier as receiveLoop.
func (s *SessionSync) PrimePeerSnapshotIncarnationForTesting(
	conn net.Conn,
	peerVersion uint16,
	priorBoot, newBoot [bootIncarnationLen]byte,
	afterCapabilities func(),
) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.peerBootIncarnation = bootIncarnation(priorBoot)
	s.mu.Unlock()
	ac := &authConn{Conn: conn}
	s.installConn(0, ac)
	s.stats.Connected.Store(true)
	s.markPeerCapabilitiesInFlight(ac)

	capabilities := make([]byte, 2)
	binary.LittleEndian.PutUint16(capabilities, peerVersion)
	s.handleMessage(ac, syncMsgPeerCapabilities, capabilities)
	if afterCapabilities != nil {
		afterCapabilities()
	}
	bulkStart := make([]byte, 8+bootIncarnationLen)
	binary.LittleEndian.PutUint64(bulkStart, 1)
	copy(bulkStart[8:], newBoot[:])
	s.handleMessage(ac, syncMsgBulkStart, bulkStart)
}

// DischargeColdPrimeForTesting discharges the currently owed cold-prime debt,
// if any, through the production BulkAck discharge path. It is a no-op with
// nothing owed.
//
// #10387: it exists so daemon-level drain cells can reach the PRIMED state
// without a wire round trip. The owed state is the natural post-connect
// state, and only a matching BulkAck clears it.
func (s *SessionSync) DischargeColdPrimeForTesting() {
	s.dischargeColdPrime(s.coldPrimeOwedGen())
}

// SetPendingColdPrimeForTesting publishes a generation-matching pending bulk
// acknowledgement without a wire round trip. The daemon-level #10387 cell
// uses it to prove an owed debt with a qualifying bulk keeps the demotion
// barrier path.
func (s *SessionSync) SetPendingColdPrimeForTesting() bool {
	owed := s.coldPrimeOwedGen()
	if owed == 0 {
		return false
	}
	epoch := s.bulkSendNext.Add(1)
	s.pendingBulkOwed.Store(owed)
	s.pendingBulkAckEpoch.Store(epoch)
	// The clock PendingBulkAck reads (review of #18525 round 2).
	s.pendingBulkAckSince.Store(s.nowMono())
	return true
}

// FillSendQueueForTesting fills the send queue with placeholder messages and
// returns how many it added.
func (s *SessionSync) FillSendQueueForTesting() int {
	n := 0
	for {
		select {
		case s.sendCh <- nil:
			n++
		default:
			return n
		}
	}
}

// TakeQueuedMessageTypeForTesting removes the oldest queued message, waiting up
// to wait for one, and names its type: "session_v4", "session_v6",
// "delete_v4", "delete_v6", "filler" for a FillSendQueueForTesting placeholder,
// or "other". ok is false when the queue stayed empty.
func (s *SessionSync) TakeQueuedMessageTypeForTesting(wait time.Duration) (typ string, ok bool) {
	select {
	case msg := <-s.sendCh:
		return queuedMessageTypeForTesting(msg), true
	default:
	}
	if wait <= 0 {
		return "", false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case msg := <-s.sendCh:
		return queuedMessageTypeForTesting(msg), true
	case <-timer.C:
		return "", false
	}
}

// SentInstallGenerationV4ForTesting returns the sender-side generation stamp
// for key. It is used by daemon-level admission cells to prove that the
// daemon reached QueueSessionV4; a zero result means no install was stamped.
func (s *SessionSync) SentInstallGenerationV4ForTesting(key dataplane.SessionKey) uint64 {
	s.genState.genSentMu.Lock()
	defer s.genState.genSentMu.Unlock()
	return s.genState.genSentV4[key]
}

// DeleteJournalGenerationV4ForTesting returns the newest journaled v4 delete
// generation for key, parsing the same delete wire payload used by the reader.
func (s *SessionSync) DeleteJournalGenerationV4ForTesting(key dataplane.SessionKey) (uint64, bool) {
	s.deleteJournalMu.Lock()
	defer s.deleteJournalMu.Unlock()
	for i := len(s.deleteJournal.entries) - 1; i >= 0; i-- {
		raw := s.deleteJournal.entries[i]
		if len(raw) < syncHeaderSize || raw[4] != syncMsgDeleteV4 {
			continue
		}
		got, gen, _, _, _, _, ok := parseDeleteV4Wire(raw[syncHeaderSize:])
		if ok && got == key {
			return gen, true
		}
	}
	return 0, false
}

// ApplyQueuedMessagesForTesting drains this sender's queued wire frames in
// FIFO order and feeds each frame through the receiver's real handleMessage
// path. It is intentionally a receiver seam rather than a boolean model:
// decoding, generation guards, install-table identity, and dataplane helper
// vetoes remain production behavior. The returned types are the exact wire
// order observed by the receiver.
func (s *SessionSync) ApplyQueuedMessagesForTesting(receiver *SessionSync) ([]string, error) {
	if receiver == nil {
		return nil, fmt.Errorf("receiver session sync is nil")
	}
	var types []string
	for {
		select {
		case msg := <-s.sendCh:
			if len(msg) < syncHeaderSize {
				return types, fmt.Errorf("queued message too short: %d", len(msg))
			}
			types = append(types, queuedMessageTypeForTesting(msg))
			receiver.handleMessage(nil, msg[4], msg[syncHeaderSize:])
		default:
			return types, nil
		}
	}
}

func queuedMessageTypeForTesting(msg []byte) string {
	if msg == nil {
		return "filler"
	}
	if len(msg) < syncHeaderSize {
		return "other"
	}
	switch msg[4] {
	case syncMsgSessionV4:
		return "session_v4"
	case syncMsgSessionV6:
		return "session_v6"
	case syncMsgDeleteV4:
		return "delete_v4"
	case syncMsgDeleteV6:
		return "delete_v6"
	}
	return "other"
}

// SetScopedPolicyDeleteCapableForTesting arms learned capability state
// for the current peer incarnation without a wire round trip: nonzero
// snapshot protocol (learned) plus a realistic modern flag set, with
// the scoped bit iff capable. Lets daemon HA cells drive the
// scoped/bare close routing (#10512 P1).
func (s *SessionSync) SetScopedPolicyDeleteCapableForTesting(capable bool) {
	s.peerSnaps.peerSnapshotProtocol.Store(1)
	flags := uint32(capFlagFenceAck | capFlagPeerDeleteOwnership |
		capFlagPurgeRetirementForwardOnly | capFlagInstallTableIdentity)
	if capable {
		flags |= uint32(capFlagScopedPolicyDelete)
	}
	s.peerIncarnationState().peerCapabilityFlags.Store(flags)
	// A realistic modern peer also advertises config-apply ACK (#16756) and flags3 (#20645).
	s.peerIncarnationState().peerCapabilityFlags2.Store(uint32(localCapabilityFlags2))
	s.peerIncarnationState().peerCapabilityFlags3.Store(uint32(localCapabilityFlags3))
}

// ScopedDeleteJournalEntryForTesting returns the newest journaled scoped
// v4 delete's (domain, expectedID) for key, parsing the same scoped wire
// payload used by the reader.
func (s *SessionSync) ScopedDeleteJournalEntryForTesting(key dataplane.SessionKey) (uint32, uint64, bool) {
	s.deleteJournalMu.Lock()
	defer s.deleteJournalMu.Unlock()
	for i := len(s.scopedDeleteJournal.entries) - 1; i >= 0; i-- {
		raw := s.scopedDeleteJournal.entries[i]
		if len(raw) < syncHeaderSize || raw[4] != syncMsgDeleteV4 {
			continue
		}
		got, _, _, domain, expectedID, scoped, ok := parseDeleteV4Wire(raw[syncHeaderSize:])
		if ok && scoped && got == key {
			return domain, expectedID, true
		}
	}
	return 0, 0, false
}

// ScopedDeleteJournalEntryV6ForTesting is the IPv6 twin of
// ScopedDeleteJournalEntryForTesting.
func (s *SessionSync) ScopedDeleteJournalEntryV6ForTesting(key dataplane.SessionKeyV6) (uint32, uint64, bool) {
	s.deleteJournalMu.Lock()
	defer s.deleteJournalMu.Unlock()
	for i := len(s.scopedDeleteJournal.entries) - 1; i >= 0; i-- {
		raw := s.scopedDeleteJournal.entries[i]
		if len(raw) < syncHeaderSize || raw[4] != syncMsgDeleteV6 {
			continue
		}
		got, _, _, domain, expectedID, scoped, ok := parseDeleteV6Wire(raw[syncHeaderSize:])
		if ok && scoped && got == key {
			return domain, expectedID, true
		}
	}
	return 0, 0, false
}

// DeleteJournalGenerationV6ForTesting returns the newest journaled v6
// delete generation for key (bare journal; the V6 twin of
// DeleteJournalGenerationV4ForTesting).
func (s *SessionSync) DeleteJournalGenerationV6ForTesting(key dataplane.SessionKeyV6) (uint64, bool) {
	s.deleteJournalMu.Lock()
	defer s.deleteJournalMu.Unlock()
	for i := len(s.deleteJournal.entries) - 1; i >= 0; i-- {
		raw := s.deleteJournal.entries[i]
		if len(raw) < syncHeaderSize || raw[4] != syncMsgDeleteV6 {
			continue
		}
		got, gen, _, _, _, _, ok := parseDeleteV6Wire(raw[syncHeaderSize:])
		if ok && got == key {
			return gen, true
		}
	}
	return 0, false
}

// StampIngressFoldForTesting stamps a local {ifindex, vlan} through the
// currently installed ingress fold resolver, exactly as the send path does.
// It lets daemon-level cells observe that a link-refresh rebuild
// (#15263) replaced the apply-time closure without a wire round trip.
func (s *SessionSync) StampIngressFoldForTesting(ifindex uint32, vlan uint16) uint32 {
	return s.stampIngressIfaceFold(ifindex, vlan)
}

// StampNatScopeFoldForTesting stamps a NAT-scope logical ifindex through
// the currently installed scope fold, exactly as stampInstallGen does
// (#16826). It lets daemon/cluster cells observe the pair fold without a
// wire round trip.
func (s *SessionSync) StampNatScopeFoldForTesting(ifindex int32) uint32 {
	return s.stampNatScopeFold(ifindex)
}

// SetOverdueConfigApplyDebtForTesting models a connected, ACK-capable peer
// that has not acknowledged config generation gen, sent age ago (#18521).
func (s *SessionSync) SetOverdueConfigApplyDebtForTesting(gen uint64, age time.Duration) {
	if s == nil {
		return
	}
	s.stats.Connected.Store(true)
	s.peerSnaps.peerSnapshotProtocol.Store(8)
	s.peerIncarnationState().peerCapabilityFlags2.Store(uint32(capFlag2ConfigApplyAck))
	s.configApplyDebtMu.Lock()
	s.lastSentConfigDebt16756 = configApplyDebt16756{
		generation: gen, capabilityKnown: true, ackCapable: true,
		sentMono: s.nowMono() - int64(age),
	}
	s.configApplyDebtMu.Unlock()
}

// AckConfigApplyForTesting credits a positive config-apply ACK for gen as
// the receive path would on the active connection (#18521).
func (s *SessionSync) AckConfigApplyForTesting(gen uint64) {
	if s == nil {
		return
	}
	var p [8]byte
	binary.LittleEndian.PutUint64(p[:], gen)
	s.handleConfigApplyAck(nil, p[:])
}

// ConfigGenCounterForTesting reports the next wire-generation reservation
// state so daemon reconciler tests can prove no-op ticks consume no generations.
func (s *SessionSync) ConfigGenCounterForTesting() uint64 {
	if s == nil {
		return 0
	}
	return s.configGenCounter.Load()
}

// SetHeartbeatRestartRetryDelayForTesting caps every RestartHeartbeat retry
// pause at d and returns the restore function. #18597: pkg/daemon's cells
// drive a restart that fails every bind attempt (an owed restart, #9751)
// without sleeping through the ~5s production schedule.
func SetHeartbeatRestartRetryDelayForTesting(d time.Duration) func() {
	old := heartbeatRestartRetryDelay
	heartbeatRestartRetryDelay = d
	return func() { heartbeatRestartRetryDelay = old }
}

// NotePeerWallClockForTesting records a peer clock sample peerMinusLocal away
// from this node's clock, as an admitted heartbeat would (#18585). For tests
// in other packages (grpcapi, cli, daemon) that drive the read surfaces.
func (m *Manager) NotePeerWallClockForTesting(peerMinusLocal time.Duration) {
	now := time.Now()
	m.notePeerWallClock(now.Add(peerMinusLocal).UnixNano(), now)
}

type funcNlLinkGetter func(name string) (netlink.Link, error)

func (f funcNlLinkGetter) LinkByName(name string) (netlink.Link, error) {
	return f(name)
}

// SetMonitorForTesting installs mon as the manager's active Monitor and, when
// linkByName is non-nil, overrides its netlink lookup seam before publishing
// mon on the manager. Precondition: when linkByName is non-nil, mon must not
// have been started or polled yet (getNlHandle reads mon.nlHandle lock-free).
// For cross-package tests (grpcapi, cli) that drive live cluster.Monitor
// polling against a fake link surface (#19495).
func (m *Manager) SetMonitorForTesting(mon *Monitor, linkByName func(name string) (netlink.Link, error)) {
	if m == nil {
		return
	}
	if mon != nil && linkByName != nil {
		mon.nlHandle = funcNlLinkGetter(linkByName)
	}
	m.mu.Lock()
	m.monitor = mon
	m.mu.Unlock()
}

const unkeyedGraceLeakSlack = time.Hour

// UnkeyedGraceRecordLeakForTesting reports a leak into the CURRENT unkeyed-grace
// record path (#19161): a record no Manager on the real clocks could have
// written since runStart. A package TestMain that redirects the state dir calls
// it after its tests. It returns "" when there is no record or it is consistent.
func UnkeyedGraceRecordLeakForTesting(runStart time.Time) string {
	path := unkeyedAuthorityGraceStatePath
	now := time.Now()
	earliest, highWater, elapsed, present, corrupt, clamped := loadUnkeyedAuthorityRecord(path, now.Add(unkeyedGraceLeakSlack))
	if !present && !corrupt {
		return ""
	}
	if corrupt {
		return fmt.Sprintf("the run-shared grace record %s is corrupt or legacy: something other than a run Manager wrote it", path)
	}
	if clamped {
		return fmt.Sprintf("the run-shared grace record %s carries a future earliest timestamp (more than %s ahead of %s): a fixture wall clock leaked out of its test",
			path, unkeyedGraceLeakSlack, now.UTC().Format(time.RFC3339))
	}
	if why := graceRecordLeakReason(earliest, highWater, elapsed, runStart, now); why != "" {
		return fmt.Sprintf("the run-shared grace record %s %s", path, why)
	}
	return ""
}

// graceRecordLeakReason says why a grace record (its earliest anchor,
// high-water wall stamp, and elapsed grace) cannot come from a Manager on the
// real clocks since runStart, or "" when it can (#19161). A real-clock Manager
// anchors no earlier than the run, never stamps wall times past now, and
// accrues no more grace than the run has lasted, so an out-of-window earliest
// or highWater is a fixture WALL clock and a longer elapsed is a fixture
// MONOTONIC clock: a test's Manager outliving the restores of its injected
// clocks. The hour of slack absorbs a clock step; fixture values are days away.
func graceRecordLeakReason(earliest, highWater time.Time, elapsed time.Duration, runStart, now time.Time) string {
	const slack = unkeyedGraceLeakSlack
	if earliest.Before(runStart.Add(-slack)) {
		return fmt.Sprintf("carries earliest=%s, before this run started (%s): a fixture wall clock leaked out of its test",
			earliest.UTC().Format(time.RFC3339), runStart.UTC().Format(time.RFC3339))
	}
	if earliest.After(now.Add(slack)) {
		return fmt.Sprintf("carries earliest=%s, in the future relative to now (%s): a fixture wall clock leaked out of its test",
			earliest.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if highWater.After(now.Add(slack)) {
		return fmt.Sprintf("carries highWater=%s, in the future relative to now (%s): a fixture wall clock leaked out of its test",
			highWater.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if ran := now.Sub(runStart); elapsed > ran+slack {
		return fmt.Sprintf("carries elapsed=%s, more than this run has lasted (%s): a fixture monotonic clock leaked out of its test",
			elapsed, ran.Round(time.Second))
	}
	return ""
}
