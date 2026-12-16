package cluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// NodeState represents the HA state of a node for a redundancy group.
type NodeState int

const (
	StateSecondary     NodeState = iota // backup/standby
	StatePrimary                        // active/master
	StateSecondaryHold                  // waiting before claiming primary
	StateLost                           // peer unreachable
	StateDisabled                       // administratively disabled
)

func (s NodeState) String() string {
	switch s {
	case StateSecondary:
		return "secondary"
	case StatePrimary:
		return "primary"
	case StateSecondaryHold:
		return "secondary-hold"
	case StateLost:
		return "lost"
	case StateDisabled:
		return "disabled"
	default:
		return fmt.Sprintf("unknown(%d)", int(s))
	}
}

// RedundancyGroupState holds the runtime state of a single redundancy group.
type RedundancyGroupState struct {
	GroupID          int
	LocalPriority    int
	PeerPriority     int
	State            NodeState
	mastershipGen    uint64
	Preempt          bool
	ManualFailover   bool      // true if manually forced
	ManualFailoverAt time.Time // when ManualFailover was set (for deadlock detection)
	// forcedSecondary is the ISSU drain pin (#16743): ForceSecondary sets it
	// alongside ManualFailover, and it pins Weight to 0 as a state fact. While
	// set, recalcWeight / debtDerivedWeightLocked / reconcile keep Weight=0
	// instead of recomputing it from monitor debt — otherwise any commit or
	// peer config sync with interface monitors (which feeds every monitor
	// through SetMonitorWeight -> recalcWeight) silently un-drains the node,
	// and under preempt the peer then yields to the still-parked node,
	// leaving no owner. Cleared wherever ManualFailover is deliberately
	// cleared: ResetFailover (hence ResetAllFailover), peer loss in
	// handlePeerTimeout, the electRG dual-resign/lease restores, a peer-
	// transfer request consuming the hold, FinalizePeerTransferOut, and the
	// AbortRemoteTransferOut restore. ManualFailover alone (operator
	// `request chassis cluster failover`) does NOT set it — that path
	// preserves monitor-derived weight. A stacked ManualFailover after
	// ForceSecondary inherits the pin (State becomes SecondaryHold, weight
	// stays 0) until one of the clears above.
	forcedSecondary bool
	// forcedSecondaryGen tags which ForceSecondaryWithGen invocation installed
	// the active forcedSecondary pin so a delayed RollbackForcedSecondaryGen
	// from an earlier timed-out call can never clear a newer drain (#19451).
	forcedSecondaryGen uint64
	// forcedSecondaryPrior snapshots any pre-drain operator ManualFailover or
	// transferCommitRolePinned pin overwritten by ForceSecondary so an
	// unconfirmed-handoff rollback restores it instead of yanking an already
	// moved RG back under preempt (#19451).
	forcedSecondaryPrior *forcedSecondaryPriorPin
	// manualFailoverDemotedFromPrimary records that the current ManualFailover
	// hold demoted an incumbent StatePrimary RG (via ManualFailover or
	// ManualFailoverBatch). Used exclusively when an outbound remote transfer
	// aborts or its lease expires without a peer takeover so runElection can
	// immediately restore the incumbent instead of stranding it in
	// StateSecondaryHold behind the cold-boot readiness gate (#19140).
	manualFailoverDemotedFromPrimary bool
	// restoringAbortedTransferPrimary is a one-shot handoff from
	// AbortRemoteTransferOut or electRG lease expiry into the immediately
	// following electRG / readiness-gate check in runElection, cleared
	// unconditionally on consumption. restoringPostAckTransferPrimary records
	// that the aborted/lapsed lease had already sent failoverAckApplied
	// (#19208), distinguishing a post-ACK requester-side rollback from a
	// pre-ACK owner-side failed fence (#17713/#18715).
	restoringAbortedTransferPrimary bool
	restoringPostAckTransferPrimary bool
	// forcedPrimary pins the break-glass #16016 recovery ownership until an
	// explicit ResetFailover establishes a new operator decision.
	forcedPrimary bool
	Weight        int // current effective weight (255 - sum of down monitor weights)
	FailoverCount int
	MonitorFails  []string // names of currently-failed monitors
	// transferCommitRolePinned preserves the role granted by the last completed
	// transfer against ordinary election until peer state or operator action
	// establishes a new ownership decision.
	transferCommitRolePinned bool
	transferCommitRole       NodeState
	// #19029: bounded, token-bound primaryship pin installed during a
	// peer-coordinated untargeted dual-active handoff. While active, electRG
	// suppresses dual-active lower-priority/tie/preempt yields so the peer's
	// still-PRIMARY heartbeats cannot demote this node between Phase 1 (pin),
	// Phase 2 (confirm), and arrival of the peer's SecondaryHold heartbeat.
	// Cleared on leaving StatePrimary, ResetFailover, explicit release,
	// confirmed peer SecondaryHold arrival, or expiry (no dual-active deadlock).
	dualActiveHoldToken         uint64
	dualActiveHoldMastershipGen uint64
	dualActiveHoldUntil         time.Time
	dualActiveHoldConfirmed     bool
	// armDebtYielded pins a preempt-enabled owner secondary across the
	// ownership handoff. The peer heartbeat sequence watermarks distinguish
	// in-flight pre-handoff SECONDARY frames from a later relinquish.
	armDebtYielded                  bool
	armDebtYieldPeerSession         uint64
	armDebtYieldPeerSequence        uint64
	armDebtYieldPeerPrimarySequence uint64

	// Readiness gate: blocks promotion to primary until interfaces + VRRP
	// are confirmed ready. TakeoverHoldTime is an optional extra delay.
	Ready            bool        // true if all local prerequisites are satisfied
	ReadySince       time.Time   // when Ready transitioned to true (zero if not ready)
	ReadinessReasons []string    // reasons why not ready (empty when ready)
	holdTimer        *time.Timer // fires at ReadySince+holdTime to re-trigger election

	// #7161 degraded-promotion fallback. NotReadySince is when the COLD-BOOT
	// readiness gate first declined to promote this RG; degradedTimer fires at
	// NotReadySince+degradedPromoteTimeout to re-run the election so the
	// fallback has something to wake it. DegradedPromoted records that the RG
	// was promoted through the fallback rather than by becoming ready, so the
	// status render and the election event can say so.
	//
	// Both are stamped at the DECLINE SITE in electSingleNode, not in
	// SetRGReady. A cold-boot RG starts not-ready and may never see a readiness
	// TRANSITION, so arming from SetRGReady's transition branch would leave the
	// fallback unarmed in exactly the case it exists for — the #110 shape this
	// fallback is written to avoid repeating.
	NotReadySince    time.Time
	degradedTimer    *time.Timer
	DegradedPromoted bool
	// readinessGateBlockedLogged and readinessGateBlockedSig transition-latch
	// the "cluster: election blocked by readiness gate" Info log (#20337).
	readinessGateBlockedLogged bool
	readinessGateBlockedSig    string

	// Transfer readiness is the stricter explicit-manual-failover readiness.
	// It intentionally stays separate from takeover readiness so operators can
	// distinguish election readiness from transfer protocol readiness.
	TransferReady            bool
	TransferReadinessReasons []string
}

// IsReadyForTakeover returns true if the RG has been ready for at least
// the specified hold time duration. Used by election to gate promotion.
func (rg *RedundancyGroupState) IsReadyForTakeover(holdTime time.Duration) bool {
	return rg.Ready && !rg.ReadySince.IsZero() && time.Since(rg.ReadySince) >= holdTime
}

func (rg *RedundancyGroupState) clearDualActiveHold() {
	rg.dualActiveHoldToken = 0
	rg.dualActiveHoldMastershipGen = 0
	rg.dualActiveHoldUntil = time.Time{}
	rg.dualActiveHoldConfirmed = false
}

func (rg *RedundancyGroupState) clearForcedSecondary() {
	rg.forcedSecondary = false
	rg.forcedSecondaryGen = 0
	rg.forcedSecondaryPrior = nil
}

func (rg *RedundancyGroupState) hasActiveDualActiveHold(now time.Time) bool {
	return rg.dualActiveHoldToken != 0 && now.Before(rg.dualActiveHoldUntil)
}

// TakeoverHoldRemaining returns how much of holdTime is still to run before
// IsReadyForTakeover(holdTime) can return true, or 0 when the hold is not what
// is holding this RG back — either it is not Ready at all (ReadinessReasons
// carries the real cause) or the hold has already elapsed.
//
// This exists because Ready and takeover-ELIGIBLE are different properties and
// the status render must not report the first as if it were the second (#103
// item 5). Between SetRGReady(ready) and ReadySince+holdTime the election gates
// at election.go/failover.go all refuse to promote, so an operator reading a
// bare "Takeover ready: yes" would see a status line that contradicts an
// election that is actively declining to promote, with nothing naming the hold.
func (rg *RedundancyGroupState) TakeoverHoldRemaining(holdTime time.Duration) time.Duration {
	if !rg.Ready || rg.ReadySince.IsZero() || holdTime <= 0 {
		return 0
	}
	remaining := holdTime - time.Since(rg.ReadySince)
	if remaining <= 0 {
		return 0
	}
	return remaining
}

// TakeoverHoldTime returns the configured minimum ready duration an RG must
// sustain before election will promote it (`set chassis cluster
// takeover-hold-time`). Zero — the default — means the hold adds nothing and
// Ready alone decides.
func (m *Manager) TakeoverHoldTime() time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.takeoverHoldTime
}

// ClusterEvent signals a state change in the cluster.
type ClusterEvent struct {
	GroupID       int
	OldState      NodeState
	NewState      NodeState
	DualActiveWin bool // true when dual-active resolved with local node as winner (no state change)
}

// RetryablePreFailoverError marks a pre-manual-failover hook error as
// transient. ManualFailover retries these for a bounded window instead of
// failing the operator request immediately.
type RetryablePreFailoverError struct {
	Err error
}

func (e *RetryablePreFailoverError) Error() string { return e.Err.Error() }
func (e *RetryablePreFailoverError) Unwrap() error { return e.Err }

func IsRetryablePreFailoverError(err error) bool {
	var target *RetryablePreFailoverError
	return errors.As(err, &target)
}

// monitorKey uniquely identifies a monitor within a redundancy group.
type monitorKey struct {
	rgID  int
	iface string
}

// abortedPeerTransferFence holds the latest owner heartbeat watermark seen
// while a failed transfer epoch remains fenced.
//
// #19345: ackedFailure distinguishes an explicit owner refusal/failure ACK
// (failoverAckRejected or failoverAckFailed, meaning the owner finished
// handling the request before replying) from an ambiguous timeout or
// disconnect (owner state unknown, may still demote). While sawHold is false:
//   - ackedFailure==false stays fail-closed until sawHold->StatePrimary (or
//     commit/reset/peer-loss/RG-removal).
//   - ackedFailure==true resolves once the owner proves it is stably
//     StatePrimary after the refusal (either an echo of a local heartbeat
//     in (armedLocalSeq, hbCounter], or >=2 strictly newer StatePrimary frames
//     received after the UDP-vs-TCP settle window when heartbeat transport was
//     or is active).
type abortedPeerTransferFence struct {
	heartbeatSession     uint64
	heartbeatSequence    uint64
	sawHold              bool
	ackedFailure         bool
	armedWithSender      bool
	armedAt              time.Time
	armedLocalSession    uint64
	armedLocalSeq        uint64
	primaryConfirmations int
}

// Manager manages cluster redundancy group states.
type Manager struct {
	// peerClock is the #18585 peer wall-clock offset measured from admitted
	// heartbeats (peer_clock_skew_18585.go). Its own mutex; never under mu.
	peerClock peerClockState
	// unkeyedGrace is the persisted #16016 authority window. Its atomic
	// posture words are read by the frame gates and elections; record
	// bookkeeping is internally locked by the state.
	unkeyedGrace unkeyedGraceState
	// peerProofGen publishes authenticated heartbeat evidence only after the
	// peer's RG/election claims have been installed.
	peerProofGen     atomic.Uint64
	unkeyedAlarmMu   sync.Mutex
	unkeyedAlarmHook func(rung string, raised bool, expiry time.Time)
	unkeyedAuditHook func(action, operator string, rgID, nodeID int, at time.Time, reason string)

	nodeID    int
	clusterID int
	groups    map[int]*RedundancyGroupState
	// localPrimarySnap is an immutable, atomically published projection of
	// m.groups membership and StatePrimary flags (#19209). Updated under
	// m.mu.Lock() via publishLocalPrimarySnapLocked on every m.groups or
	// rg.State mutation so LocalGroupPrimary / IsLocalPrimary /
	// IsLocalPrimaryAny are wait-free and allocation-free without acquiring mu.
	localPrimarySnap atomic.Pointer[localGroupPrimarySnap]
	monitorWeights   map[monitorKey]int // per-RG per-interface monitor weights
	// Advances on local RG creation and every primary-role transition; guarded by mu.
	mastershipGen uint64
	mu            sync.RWMutex
	eventCh       chan ClusterEvent
	// eventEmitMu is a leaf mutex held ONLY around non-blocking sends into
	// eventCh so multi-RG election bursts land atomically before
	// DrainReadyEvents drains them (#18641). Never acquire any other lock
	// inside eventEmitMu.
	eventEmitMu sync.Mutex
	monitor     *Monitor
	// monStartMu serializes Start's stop-previous + swap + start-new monitor
	// sequence. It is a SEPARATE lock from m.mu because Start must NOT hold
	// m.mu across the old monitor's Stop(): Stop() joins the poll goroutine
	// (mon.wg.Wait()), and that goroutine calls back into SetMonitorWeight,
	// which takes m.mu — holding m.mu across Stop() is a classic AB-BA
	// deadlock (#4828). monStartMu serializes concurrent Start calls without
	// participating in that ordering (no goroutine Stop() waits on ever takes
	// monStartMu), mirroring hbStartMu / StartHeartbeat (#4033).
	monStartMu sync.Mutex
	history    *EventHistory

	// kernelUpgradeHold, when set, unconditionally holds this node SECONDARY in
	// election (#1930 INC-2): a kernel-upgrade candidate boot must not become
	// primary until the promotion gate verifies the dataplane. Set BEFORE
	// Start() on a candidate boot; cleared by the promotion-marker reconcile,
	// by ResetAllFailover (orchestrator rejoin), or by the reboot to
	// known-good. NOT cleared by a single-RG ResetFailover (#15239, A56-01).
	kernelUpgradeHold bool
	// kernelUpgradeHoldReason is WHY the hold is set — one of the
	// KernelUpgradeHold* constants (#6495). The flag alone cannot tell an
	// operator whether they are waiting on a promotion gate or looking at an
	// unreadable journal, and those have different remedies.
	kernelUpgradeHoldReason string

	// Peer state tracking (heartbeat).
	peerAlive    bool
	peerEverSeen bool // true once first heartbeat received; distinguishes "never heard" from "lost"
	// peerConfirmedAbsent is set by handlePeerNeverSeen once the cold-boot
	// grace has elapsed without a heartbeat or fresh session-sync proof. It
	// releases the non-preempt hold WITHOUT rewriting peerEverSeen, so the
	// #7161 readiness gate still sees a cold boot (gated) rather than a peer
	// loss (fail-open). Cleared when a peer heartbeat arrives. See #10697.
	peerConfirmedAbsent bool
	// #16751: Manager-owned never-seen clock. Armed by UpdateConfig while a
	// control link is configured and no peer has ever been seen, so peer
	// absence is confirmed after heartbeatStartupGrace even when the
	// heartbeat receiver never starts (e.g. the control interface has no
	// address because a direct control cable has no carrier and networkd
	// does not configure it). Previously the only driver of
	// handlePeerNeverSeen was the receiver's checkTimeout, so a failed
	// heartbeat start held every non-preempt RG secondary forever with no
	// degraded fallback. Guarded by m.mu; neverSeenTimerGen invalidates a
	// timer callback that raced a disarm.
	neverSeenSince    time.Time
	neverSeenTimer    *time.Timer
	neverSeenTimerGen uint64
	// #19116: callback fired asynchronously when peerConfirmedAbsent edges
	// false -> true, plus the same-boot lone-owner peer-known-down lease state
	// (peer_known_down_19116.go). The boot/metadata fields are guarded by m.mu;
	// the async worker fields are guarded by peerKnownDownWorkMu (lock order:
	// m.mu -> peerKnownDownWorkMu).
	onPeerConfirmedAbsent           func()
	peerKnownDownBootChecked        bool
	peerKnownDownAtBoot             bool
	peerKnownDownBootKind           peerKnownDownKind
	peerKnownDownBootRecordedMono   int64
	peerKnownDownBootIface          string
	peerKnownDownBootKeyDigest      string
	peerKnownDownOnDisk             bool
	peerKnownDownLastWriteMono      int64
	peerKnownDownLastWriteKind      peerKnownDownKind
	peerKnownDownLastWriteIface     string
	peerKnownDownLastWriteKeyDigest string
	peerKnownDownWorkMu             sync.Mutex
	peerKnownDownStopped            bool
	peerKnownDownGen                uint64
	peerKnownDownWantWrite          bool
	peerKnownDownWantClear          bool
	peerKnownDownClearPending       bool
	peerKnownDownLastClearMono      int64
	peerKnownDownPendingSnap        peerKnownDownSnapshot
	peerKnownDownLastWriteOK        bool
	peerKnownDownWorker             *peerKnownDownWorkerHandle
	peerNodeID                      int
	peerGroups                      map[int]PeerGroupState
	// latestPeerHeartbeatSession/Sequence are the session/sequence of the
	// most recent peer heartbeat frame accepted by handlePeerHeartbeat
	// (zero when none, or when that frame carried no echo-capable
	// identity). buildHeartbeat echoes exactly this pair (#14163): the
	// echo is a property of the last received FRAME, not of any one RG.
	// Selecting it from peerGroups let a transfer-restore that puts an
	// older PeerGroupState back for one RG (failover.go
	// restorePeerTransferOutOverrideLocked) make a transmit echo a stale
	// sequence the peer's strict freshness check then refuses, so its
	// echo lease was not renewed for that frame. Guarded by m.mu.
	latestPeerHeartbeatSession  uint64
	latestPeerHeartbeatSequence uint64
	// Optional software version metadata advertised via heartbeat.
	localSoftwareVersion string
	peerSoftwareVersion  string
	// Explicit HA/session-transfer compatibility version carried in heartbeat.
	// Unlike software version strings, this is a deliberate interoperability
	// contract and is what userspace transfer readiness gates on.
	localHAProtocolVersion uint16
	peerHAProtocolVersion  uint16
	// transferOverrides preserves an explicitly acknowledged peer
	// transfer-out across heartbeat refreshes until the transfer is either
	// committed or aborted locally. Each entry carries the reqID and the
	// pre-override peer snapshot together, so clearing an entry can never
	// leave a stale snapshot behind (#17125).
	transferOverrides map[int]transferOverride
	// peerTransferCommitGraceUntil keeps the peer in secondary-hold for a
	// short window after a transfer commit so a transient stale heartbeat
	// cannot immediately steal the RG back from the new primary.
	peerTransferCommitGraceUntil map[int]time.Time
	// localTransferOutHoldUntil keeps a just-demoted local RG parked in
	// secondary during the same window so a transient heartbeat gap cannot
	// immediately re-promote the old primary.
	localTransferOutHoldUntil map[int]time.Time
	// remoteTransferOutLeaseUntil bounds how long a peer-REQUESTED transfer-out
	// keeps this node parked in secondary-hold without a commit. It is armed
	// (ArmRemoteTransferOutLease) when a remote failover request demotes an RG
	// via ManualFailover, and cleared on the matching commit
	// (ClearRemoteTransferOutLease, reqID-bound). If the lease expires with no
	// commit — a requester-side post-ACK abort/crash/partition that never sent
	// (or could not send) the commit — electRG auto-restores this node so a
	// failed coordinated failover cannot strand the cluster with both nodes
	// secondary (#5079). Only a REMOTE transfer-out arms a lease; a local
	// operator ManualFailover / ISSU ForceSecondary clears any stale entry so
	// their deliberate holds are never auto-restored. Read/written under m.mu.
	remoteTransferOutLeaseUntil map[int]time.Time
	remoteTransferOutLeaseReqID map[int]uint64
	// remoteTransferOutLeaseChannel binds each live lease to the session-sync
	// connection set that was installed when the request demoted us (#18521
	// review round 2). The leased hold outlives the 2s dual-resign rescue
	// only while that binding is intact; see transferChannelIntactLocked.
	remoteTransferOutLeaseChannel map[int]transferChannelBinding
	// remoteTransferOutLeaseAcked records per RG that failoverAckApplied was
	// sent for the currently armed remote transfer-out lease (#19208). Cleared
	// whenever the lease is re-armed, cleared, or the RG is removed.
	remoteTransferOutLeaseAcked map[int]bool
	// inFlightRemoteTransferOut tracks the live remote transfer-out request
	// holding failoverInProgress[rgID] while its pre-hook runs unlocked
	// (#19344). AbortRemoteTransferOut latches aborted=true directly on this
	// entry when reqID matches, immune to TTL expiry and bogus-reqID floods.
	// Read/written under m.mu.
	inFlightRemoteTransferOut map[int]*inFlightRemoteTransfer
	// preAbortedRemoteTransferOut remembers bounded, TTL-pruned aborted reqIDs
	// per RG for AbortRemoteTransferOut frames that arrived before the
	// corresponding remote request entered ManualFailoverForRemoteTransfer
	// (unordered goroutines in sync_failover_recv.go) (#19344). Read/written
	// under m.mu.
	preAbortedRemoteTransferOut    map[int][]preAbortedRemoteTransferOutEntry
	preAbortedRemoteTransferOutTTL time.Duration
	// remoteTransferOutLease is how long an armed lease survives without a
	// commit before electRG restores the owner. Sized above the requester's
	// worst-case post-ACK commit latency; see DefaultRemoteTransferOutLease and
	// SetRemoteTransferOutLeaseDuration.
	remoteTransferOutLease time.Duration
	// abortedPeerTransferReqID records, per RG, the reqID of a peer-transfer
	// request this node aborted, including failed/timed-out ACKs (#16592).
	// While present, electRG blocks all promotion paths: skipping only
	// "Peer transfer out" would let a higher-priority requester promote
	// through ordinary election. It is cleared on transfer-epoch resolution,
	// commit, ResetFailover, peer loss, and RG removal. Read/written under m.mu.
	abortedPeerTransferReqID map[int]uint64
	// abortedPeerTransferFence stores the owner's session/sequence watermark
	// for failed pre-commit requests. Their abort marker survives ordinary-
	// secondary restoration heartbeats and resolves only after a newer PRIMARY
	// heartbeat follows an observed hold. Post-commit aborts retain non-hold-
	// heartbeat expiry. Read under m.mu.
	abortedPeerTransferFence map[int]abortedPeerTransferFence
	peerMonitors             []InterfaceMonitorInfo

	// lastDupNodeIDWarn rate-limits the duplicate-node-id warning (#4549 F11).
	// A peer advertising the local node's own node-id is an invalid cluster
	// (two chassis cannot share a node-id); the warning fires at most once per
	// 30s so a 5/s heartbeat stream cannot flood the log. Read/written under
	// m.mu.
	lastDupNodeIDWarn time.Time
	// lastBeaconHealthWarn rate-limits best-effort beacon health warnings,
	// including unavailable IPv4 broadcast and replay-cache saturation. Read/
	// written under m.mu; distinct from the duplicate-identity warning budget.
	lastBeaconHealthWarn time.Time

	// Heartbeat goroutines (nil when not started).
	hbSender   *heartbeatSender
	hbReceiver *heartbeatReceiver
	// duplicateIdentityWatcher sends/receives authenticated identity beacons
	// on the control-link broadcast address (#10745). It shares the heartbeat
	// tenure and is stopped/replaced with the receiver.
	duplicateIdentityWatcher *duplicateIdentityWatcher
	// beaconReplay is the process-lifetime record of observed duplicate-
	// identity beacon nonces (#10745). It deliberately OUTLIVES the watcher:
	// a heartbeat restart must not forget replays. By value so the zero
	// Manager is ready; guarded by its own mutex, never m.mu.
	beaconReplay duplicateIdentityReplayCache
	// beaconSenderIDValue is this node's stable duplicate-identity beacon
	// sender ID (#10745). Stable per MANAGER, not per watcher: the ID is the
	// only self-vs-peer discriminator (identity and PSK are identical by
	// design), so a replacement watcher minted a fresh ID would read this
	// node's own in-flight beacons — sent just before the restart — as a
	// foreign duplicate. Guarded by m.mu; beaconSenderIDSet distinguishes
	// "minted" from the zero value so struct-literal Managers work.
	beaconSenderIDValue [16]byte
	beaconSenderIDSet   bool
	// hbStartInWindowHook, when non-nil, is invoked by StartHeartbeat INSIDE the
	// window the #7257 epoch guard covers — after the tenure is captured, before
	// the sockets are created. Production leaves it nil; a test sets it to land a
	// StopHeartbeat exactly there, which is the only way to drive the
	// start-after-stop ordering deterministically. Without it the ordering can
	// only be approached with a sleep, and a sleep samples whichever side wins
	// on the day: the first version of that test passed against a build with the
	// guard removed. Set once before StartHeartbeat; read on that path only.
	hbStartInWindowHook func()
	// hbEpoch identifies the current heartbeat lifecycle tenure (#7257).
	// StopHeartbeat bumps it under mu; StartHeartbeat captures it on entry and
	// refuses to publish if it moved while the sockets were being created. That
	// is what makes a start that a teardown already superseded fail instead of
	// installing a sender/receiver pair nothing holds a handle to. Guarded by mu.
	hbEpoch uint64

	// hbAuth is the #4107 control-channel authentication state for the peer:
	// the anti-replay watermarks plus the sticky peer-authenticated flag. It
	// deliberately hangs off the Manager rather than the heartbeatReceiver so
	// it survives every StartHeartbeat/RestartHeartbeat — a heartbeat restart
	// must not hand an attacker a fresh, empty replay tracker that re-admits
	// captured heartbeats from retired peer incarnations (#5086). Fixed size
	// (~1 KiB), allocated once, never reset for the life of the process. Its
	// own locking makes it safe to touch without m.mu.
	hbAuth heartbeatAuthState

	// hbNonceOnce/hbSession/hbCounter are the SENDER half of the control-channel
	// anti-replay nonce, scoped to the Manager — i.e. to one daemon incarnation.
	//
	// #6169: this used to be per-heartbeatSender, so every StartHeartbeat minted
	// a fresh random session and restarted the counter. That made the receiver's
	// bounded ring (heartbeatReplaySessions) a bound on peer SESSIONS rather
	// than on peer daemon incarnations, and routine events mint sessions —
	// RestartHeartbeat on a DHCP-triggered VRF rebind, the HA comms restart. A
	// single long-lived daemon could therefore emit more than a ringful of
	// distinct sessions under ONE boot epoch, and an attacker could churn the
	// ring among them without the epoch floor ever rejecting anything.
	//
	// One incarnation now emits exactly one session with a counter that is
	// monotonic across heartbeat restarts, so the epoch floor leaves an attacker
	// at most heartbeatEpochSessionsPerEpoch sessions to replay PER EPOCH VALUE
	// (heartbeatAuthState.highEpochSessions) and the ring rejects those on the
	// watermark.
	// Nothing regresses on the receiver: a heartbeat restart keeps the session
	// and advances the counter, which the ring admits; a daemon restart builds a
	// new Manager and so draws a fresh random session, which the ring admits as
	// never-seen exactly as before.
	hbNonceOnce sync.Once
	hbSession   atomic.Uint64
	hbCounter   atomic.Uint64

	// bootEpochOnce/bootEpoch/bootEpochReady hold this daemon incarnation's
	// #6169 boot epoch: a persisted, increasing-across-restart counter carried
	// in the signed heartbeat so the peer can order incarnations. NOT strictly
	// increasing in every case — the persisted term is bounded, so a backward
	// clock step larger than bootEpochMaxSkew regresses it (#6711). See the
	// header comment in heartbeat_epoch.go.
	//
	// bootEpoch is published SYNCHRONOUSLY from the wall clock on first use,
	// before any file is touched, so it is never 0 for a node that has asked
	// for it — a storage fault cannot make this node emit epoch-less frames and
	// be declared dead by a latched peer. Persistence is a refinement that runs
	// off the send path (an fsync must never stall the 100ms send loop) and only
	// ever RAISES the value, its one job being to survive a backward clock step.
	// See Manager.heartbeatBootEpoch and refineBootEpoch.
	//
	// bootEpochReady is closed once the first refinement attempt finishes.
	// NOTHING in production waits on it — StartHeartbeat used to, which stalled
	// a node whose heartbeat was already stopped, and that wait was removed
	// (initHeartbeatEpochState).
	//
	// IT IS NOT A JOIN, and this comment used to offer it to tests as one. The
	// worker closes it from INSIDE its loop and then still calls
	// releaseBootEpochRefine — which reads a package-var test seam — and may run
	// further coalesced passes before returning, so a test that stops here
	// returns with a live worker that the next test's seam assignment races.
	// Tests join with awaitFirstRefine or waitBootEpochIdle. See
	// Manager.heartbeatBootEpoch, whose comment is the long form.
	//
	// bootEpochWrote is the epoch this incarnation last persisted. Refinement is
	// RE-RUN on every later heartbeat start (Manager.refreshBootEpoch), because
	// the epoch is resolved against a file other incarnations also write: one
	// that takes withEpochFileLock after us can raise the file above what we
	// published and park us below the peer's floor. Behind the boot-time
	// sync.Once alone that lasted for the life of the process. bootEpochWrote is
	// what keeps the re-run idempotent — a file still holding our own value is
	// left alone rather than chained from, which would ratchet the epoch by one
	// per pass.
	//
	// bootEpochRefine is ONE WORD holding TWO bits — bootEpochRefiningBit admits
	// one refine worker at a time, bootEpochPendingBit COALESCES a request that
	// arrives while that worker is in flight — and their being one word is a
	// correctness requirement, not packing. Two separate atomic.Bools could be
	// observed torn: a requester that read "a worker is in flight" and then
	// stored the pending bit after that worker's last check had nobody left to
	// serve it. Every transition is a CAS on the pair, so a requester whose
	// observation went stale fails its CAS and takes the in-flight slot itself.
	// See Manager.startBootEpochRefine.
	//
	// Dropping the request instead of coalescing it lost exactly the request
	// that was needed: the in-flight worker may already have completed its
	// locked READ, so an update that lands after it is invisible to that pass,
	// and the caller who lost the claim is the one asking for the re-read. It is
	// a BIT, not a queue: at most one extra pass is ever outstanding, so a
	// caller that must not block cannot build an unbounded backlog of fsync-ing
	// workers.
	//
	// bootEpochWorker is the CURRENT refine worker's exit handle — nil when none
	// is running — so Manager.Stop can join it with a bound and WITHOUT spawning
	// a waiter of its own. A per-call `go func() { wg.Wait(); close(done) }()`
	// helper is not cancelled by the caller's timeout, so every timed-out join
	// left one goroutine parked for as long as the worker was wedged, which is
	// forever.
	//
	// It is an atomic.Pointer, NOT a field under bootEpochRefineMu: that mutex
	// is held across claimBootEpochRefine (and so across its
	// epochRefineAfterLostClaim seam, where a requester can park indefinitely),
	// while the join and the worker's exit are precisely the two operations that
	// must not block. It is PUBLISHED under the mutex all the same, which is
	// what keeps Stop's refuse-then-join ordering airtight; bootEpochStopped,
	// under that mutex, refuses a spawn once Stop has begun.
	// See Manager.joinBootEpochRefine.
	bootEpochOnce  sync.Once
	bootEpoch      atomic.Uint64
	bootEpochReady chan struct{}
	bootEpochWrote atomic.Uint64
	// localIdentityEpochOnce/localIdentityEpoch preserve the immutable process
	// identity exposed to session-sync connections. The heartbeat epoch may be
	// refined upward later in this daemon, and SessionSync instances can be
	// recreated during comms restart; both must continue identifying this same
	// process with the first published value.
	localIdentityEpochOnce sync.Once
	localIdentityEpoch     atomic.Uint64
	// bootEpochPersistOwed is set when a refine pass ended with the published
	// epoch not known to be on disk because something FAILED or was SKIPPED
	// (the dir create, the lock, the read, or the write) — never because a
	// pass decided not to write. It is the #6724 retry trigger's only input;
	// see Manager.retryOwedBootEpochPersist and refineBootEpochReporting.
	bootEpochPersistOwed atomic.Bool
	bootEpochRefine      atomic.Uint32
	bootEpochRefineMu    sync.Mutex
	bootEpochStopped     bool
	bootEpochWorker      atomic.Pointer[bootEpochRefineWorker]

	// lastEpochDowngradeWarn rate-limits the epoch-downgrade rejection warning.
	// The rejection is operator-actionable — a peer rolled back to a pre-#6169
	// build stays refused until the control-link PSK is rotated on BOTH nodes
	// and xpfd is then restarted on this one; a bare restart is not reliable
	// recovery, because an archived epoch-bearing frame replayed into the empty
	// post-restart state re-arms the latch (see the arming site in
	// admitAuthed) — so it must be visible. But the peer sends at 5-10/s,
	// so an unguarded log would flood journald. Read/written under m.mu.
	lastEpochDowngradeWarn time.Time

	// hbStartMu serializes StartHeartbeat's stop-previous + socket-create +
	// install sequence so two concurrent StartHeartbeat calls (e.g. a
	// comms-restart bind-retry goroutine racing RestartHeartbeat) cannot
	// interleave and leave two live heartbeat goroutine sets running. It is a
	// separate lock from m.mu because StartHeartbeat calls StopHeartbeat
	// (which acquires m.mu and joins goroutines that also take m.mu). See
	// StartHeartbeat (#4033).
	hbStartMu sync.Mutex

	// Heartbeat config.
	controlInterface string
	// controlAuthKey is the #4107 shared PSK authenticating cluster
	// control-channel messages (chassis cluster authentication-key). Empty =
	// no auth (legacy dual-accept). Raw key bytes; NEVER logged. Replaced (not
	// mutated in place) under m.mu on config apply; read via
	// controlLinkAuthKey().
	controlAuthKey []byte

	// controlAuthKeyAlt is the #6630 ADDITIONAL accepted key. Frames are
	// verified against controlAuthKey first and this second; nothing is ever
	// SIGNED with it. Nil when no rotation is in progress. Replaced, never
	// mutated in place, so the RLock read stays race-free.
	controlAuthKeyAlt []byte
	// controlLinkKeyGeneration changes with the accepted-key set and fences
	// heartbeat proof snapshots from a key transition between verification
	// and recovery-hold publication. Guarded by m.mu.
	controlLinkKeyGeneration uint64
	// controlAuthKeyConfiguredAt records the keyed transition time used by
	// fabric's bounded rollout grace. Zero means no accepted key is set.
	// #15262: it is anchored to the FIRST keying of the current accepted-key
	// set (see controlAuthKeySetDigest / fabric_auth_grace.go) and restored
	// from durable node state on a restart under an unchanged key, so a
	// daemon restart does not re-open the grace.
	controlAuthKeyConfiguredAt time.Time
	// controlAuthKeySetDigest is the digest of the accepted-key set that
	// controlAuthKeyConfiguredAt was anchored for (#15262). A different set
	// (new/rotated key) re-anchors; the identical set does not. Guarded by
	// m.mu; controlAuthKeySetDigestAtomic mirrors every UpdateConfig write
	// so reconcilePeerEpochState can check staleness without taking m.mu
	// (#20458).
	controlAuthKeySetDigest       string
	controlAuthKeySetDigestAtomic atomic.Pointer[string]
	// controlLinkUnkeyedAlarmLogged bounds the #16016 missing-key alarm to
	// one emission per continuous unkeyed posture. Guarded by m.mu.
	controlLinkUnkeyedAlarmLogged bool

	// peerEpochReconcileMu serializes the full #16022 reconcile cycle
	// (mark/load/install) across UpdateConfig, StartHeartbeat and tests.
	// It is never held across heartbeat admission filesystem I/O; the
	// durable write path has its own worker lock below.
	peerEpochReconcileMu sync.Mutex
	// peerEpochWorkMu guards the asynchronous persistence worker. Workers
	// are coalesced: at most one runs, requests collapse to a boolean, and
	// flushNow requests a final snapshot without joining the worker.
	// peerEpochLastFlush/OK record the latest worker attempt and outcome
	// for cadence/retry decisions. Guarded by peerEpochWorkMu.
	peerEpochWorkMu           sync.Mutex
	peerEpochWorkerRunning    bool
	peerEpochWorkerDone       chan struct{}
	peerEpochPersistRequested bool
	peerEpochFlushNow         bool
	peerEpochLastFlush        time.Time
	peerEpochLastFlushOK      bool

	// controlLinkRotationOpenedAt is the #16029 wall-clock instant the
	// current additional-key window opened (the additional key's identity
	// last changed from absent/different to present). Zero when no window
	// is open. Re-applying the identical additional key does NOT move it,
	// so a routine commit cannot launder the age of a forgotten rotation;
	// changing or clearing the additional key re-anchors/clears it. It is
	// in-memory only: a daemon restart re-anchors at the first apply that
	// sees the window open (see control_key_rotation.go).
	controlLinkRotationOpenedAt time.Time
	// controlLinkRotationAltDigest identifies WHICH additional key
	// controlLinkRotationOpenedAt was anchored for, so swapping the
	// additional key (a new rotation) re-anchors while an unchanged
	// re-apply does not. A digest, never key bytes; "" when closed.
	controlLinkRotationAltDigest string

	// peerControlKeyID is the #6630 id of the accepted key that last verified
	// a peer control frame — the running-system evidence that makes
	// finalizing a rotation safe. An ID, never a key; see controlLinkKeyID.
	peerControlKeyID string
	// syncPeerControlKeyID is the #19348 derived key ID verified from the peer
	// on the current live session-sync epoch (populated only by responder-side
	// Noise_NNpsk0 handshakes/upgrades where matchedPSK proves the peer's
	// signing key). Cleared on full sync disconnect, SetSyncTransport("fabric"),
	// SetSyncStats replacement, and initiator-side handshakes/upgrades (where
	// Noise_NNpsk0 proves only peer acceptance, not peer signing choice), so
	// an unrefreshable stale ID from a prior connection or prior key epoch
	// never locks out Step-5 finalize in fabric-transport mode.
	syncPeerControlKeyID  string
	hbInterval            time.Duration
	hbThreshold           int
	hbLocalAddr           string // last StartHeartbeat localAddr (for restart)
	hbPeerAddr            string // last StartHeartbeat peerAddr (for restart)
	hbVRFDevice           string // last StartHeartbeat vrfDevice (for status/direct callers)
	hbVRFDeviceFn         func(controlIface string) string
	hbControlKernelNameFn func(controlIface string) string
	// hbControlIface is the control INTERFACE this heartbeat was started on
	// (#8987). Recorded alongside the other StartHeartbeat args so a restart
	// carries it unchanged and it can never describe a different heartbeat than
	// hbLocalAddr/hbPeerAddr do.
	hbControlIface string // last StartHeartbeat controlIface (for restart)
	// hbRestartOwed records that a RestartHeartbeat exhausted its bind retries
	// and left the heartbeat stopped (#9751). Before it, a later
	// RestartHeartbeat saw "not running" and returned at once, so one failed
	// restart latched the heartbeat dead until comms restarted; a later
	// RestartHeartbeat now retries while this is set. hbRestartOwedSeed keeps
	// the last heartbeat the stopped receiver had seen, so the retry's
	// replacement still detects a peer that died in the meantime (armRestart,
	// #9722). A deliberate StopHeartbeat clears both, and so does a start that
	// publishes.
	hbRestartOwed     bool
	hbRestartOwedSeed int64
	// hbRestartOwedHold is the grace end the failed restart was carrying
	// (#9722): the retry's replacement inherits it.
	hbRestartOwedHold time.Time
	// hbCommsRestartSeed / hbCommsRestartHold carry the outgoing receiver's
	// peer-liveness seed across a deliberate StopHeartbeat -> StartHeartbeat
	// comms restart in the same Manager lifetime (#16745). StopHeartbeat
	// stashes them (only when that receiver had seen the peer); the next
	// published StartHeartbeat consumes them so its receiver is armed as a
	// restart (armRestart, #9722) instead of a cold start. A start that
	// publishes for any other reason also consumes/clears them, and a fresh
	// Manager (daemon restart) has none — cold-boot semantics unchanged.
	// Guarded by mu.
	hbCommsRestartSeed int64
	hbCommsRestartHold time.Time
	// hbDeliberateStops counts exported StopHeartbeat calls. A failed restart
	// records its debt only if none landed while it retried: a comms teardown
	// in that window stopped the heartbeat on purpose (#9751).
	hbDeliberateStops uint64

	// Sync stats provider (set by daemon after sessionSync creation).
	syncStats SyncStatsProvider

	// peerFailoverFn sends a remote failover request to the peer and returns
	// sent request ID even on an ACK error/timeout, so aborts can be bound.
	peerFailoverFn func(rgID int) (uint64, error)

	// peerFailoverCommitFn sends the transfer-commit message after the local
	// node has explicitly assumed primary ownership.
	peerFailoverCommitFn func(rgID int, reqID uint64) error

	// peerFailoverAbortFn sends a reqID-bound abort for a requested
	// transfer-out this node is abandoning (#15164/#16592).
	// Best-effort and fire-and-forget: the owner lease remains the crash
	// fallback when it cannot be delivered.
	peerFailoverAbortFn func(rgID int, reqID uint64) error

	// peerFailoverBatchFn sends an explicit transfer-out request for multiple
	// redundancy groups that must move together in one handoff unit.
	peerFailoverBatchFn func(rgIDs []int) (uint64, error)

	// peerFailoverCommitBatchFn sends the ownership-commit message for a
	// previously acknowledged multi-RG transfer.
	peerFailoverCommitBatchFn func(rgIDs []int, reqID uint64) error

	// peerFailoverAbortBatchFn is the batch form of peerFailoverAbortFn.
	peerFailoverAbortBatchFn func(rgIDs []int, reqID uint64) error

	// peerFenceFn sends a fence (disable-rg) message to the peer.
	// Set by daemon after sessionSync creation.
	peerFenceFn func() error

	// peerFenceConfirmFn sends a SEQUENCED fence and waits for the peer to
	// report what it disabled (#7147). Used only by the
	// `disable-rg-confirmed` policy; `disable-rg` keeps peerFenceFn's
	// fire-and-forget behaviour unchanged.
	peerFenceConfirmFn func(timeout time.Duration) (FenceAck, error)

	// peerSync is the published session-sync receive-recency source for the
	// heartbeat-timeout suppression and never-seen policies, which are owned
	// by heartbeat_suppress.go under this same lock (#17056). Nil when
	// cluster comms are stopped. Reads through it are lock-free atomics on
	// SessionSync, safe under m.mu.
	peerSync peerSyncSource

	// hbSuppressStart is the CLOCK_MONOTONIC nanos stamp of the first
	// heartbeat suppression in the current continuous window; 0 = inactive
	// (#1792). A plain field under m.mu, cleared by heartbeat admission in
	// the same critical section (#12165, #17056).
	hbSuppressStart int64

	// hbLivenessProbeMono is the CLOCK_MONOTONIC nanos stamp of the
	// outstanding sync-channel liveness probe sent while peer heartbeats are
	// late or suppressed (#18561); 0 = none. Under m.mu, cleared with
	// hbSuppressStart.
	hbLivenessProbeMono int64
	// hbLivenessProbeAnswerBy is when the outstanding probe's silence starts
	// to count: minLivenessProbeAnswer after a pre-armed probe, the full
	// (threshold - 1.5) x interval after one sent on the timeout tick.
	hbLivenessProbeAnswerBy int64
	// hbLivenessProven latches, for the current suppression window, that the
	// peer answered the probe (#18561): the window then falls back to the
	// recency rule and the 5s cap, with no further probes.
	hbLivenessProven bool
	// livenessProbesSent / livenessProbeTimeouts count the #18561 probes and
	// the unanswered ones a timeout tick acted on (LivenessProbeStats).
	livenessProbesSent    uint64
	livenessProbeTimeouts uint64

	// peerHeartbeatFreshFn reports whether a peer heartbeat is currently
	// within the timeout window (i.e. NOT stale). handlePeerTimeout consults
	// it under m.mu before the suppression decision so a fresh heartbeat
	// aborts the spurious peer-lost transition. Defaults to
	// the live receiver-backed check via peerHeartbeatFresh; overridable in
	// tests to inject a fresh/stale heartbeat without a real socket.
	peerHeartbeatFreshFn func() bool

	// hbRestartNotifyFn is invoked around RestartHeartbeat's socket
	// teardown/rebind window (once before teardown, once after each failed
	// bind retry). The daemon wires it to SessionSync.SendLivenessKeepalive
	// so the peer's heartbeat-timeout suppression guard keeps seeing fresh
	// sync traffic while our UDP heartbeats are silent (#1792).
	hbRestartNotifyFn func()

	// preManualFailoverFn runs before the local node resigns an RG.
	// The daemon uses this to pre-stage userspace continuity before
	// weight/state changes let the peer take over.
	preManualFailoverFn func(rgID int) error
	// transferReadinessFn reports whether explicit manual failover can be
	// attempted for the local RG right now and, if not, why.
	transferReadinessFn func(rgID int) (bool, []string)
	// peerConfigStaleFn reports whether the peer has not positively acknowledged
	// applying the newest config generation this node sent (#9569). Evaluated
	// outside mu.
	peerConfigStaleFn func() (bool, string)
	// informationExtraFn renders daemon-owned lines appended to
	// FormatInformation (#18625). Set once; called without m.mu held.
	informationExtraFn func() string

	// rgForwardingFn reports the DATAPLANE-side view of a redundancy group —
	// applied rg_active and VRRP mastership. Supplied by the daemon, which owns
	// the rgStateMachine; nil in tests and before wiring, in which case the
	// forwarding sub-line is omitted entirely rather than rendered as a guess.
	rgForwardingFn func(rgID int) (RGForwarding, bool)
	// fabricSegmentAlarmsFn returns the #18719 fabric-segment watcher's raised
	// alarm lines (pkg/fabricsegment). Nil until the daemon wires it.
	fabricSegmentAlarmsFn func() []string
	// localTransferCommitReadyFn runs on the requesting node after local
	// ownership has been committed but before the final peer-demotion
	// commit is sent. The daemon uses this to ensure the target node has
	// actually applied its local failover side effects before the old
	// owner is told to stand down.
	localTransferCommitReadyFn func(rgIDs []int) error
	// transferPreActivateFn / transferPreReleaseFn bracket a requested
	// transfer on the REQUESTING node (#18559): before the owner is asked to
	// demote, the daemon opens this node's dataplane forwarding for the
	// transferring data RGs, so traffic the owner fabric-redirects after its
	// demotion is forwarded instead of dropped (make-before-break). The
	// release runs on every exit, success or failure. A failed pre-activation
	// is not fatal: the transfer proceeds break-before-make, as before.
	transferPreActivateFn func(rgIDs []int) error
	transferPreReleaseFn  func(rgIDs []int)
	// Retry policy for transient pre-failover prepare failures.
	preManualFailoverRetryTimeout  time.Duration
	preManualFailoverRetryInterval time.Duration
	// peerFencing holds the configured fencing action (e.g. "disable-rg").
	peerFencing string

	// fenceUnconfirmedReason records why peer-fence confirmation was absent
	// on the latest peer-loss decision (#10701/#14158). Empty means no
	// unconfirmed result is outstanding: a confirmed fence succeeded or a
	// peer heartbeat cleared the mark. Default/disable mark each peer-loss
	// decision; confirmed policy marks fail-open paths and aborted waits.
	// A never-seen peer-loss decision is unconfirmed too: silence is not proof
	// the other node is absent. Status views expose degraded state and raise
	// dual-primary risk while the peer is not alive. Guarded by mu.
	fenceUnconfirmedReason string
	// fenceUnconfirmedAt is when the unconfirmed peer-loss decision was recorded.
	// Meaningless while fenceUnconfirmedReason is empty. Guarded by mu.
	fenceUnconfirmedAt time.Time

	// onEventDrop is called when a cluster event is dropped due to a full
	// channel. The daemon uses this to trigger immediate reconciliation.
	onEventDrop func()

	// onDualActiveWinDrop is called when the dual-active "winner stays"
	// reaffirm event is dropped due to a full channel. The generic
	// onEventDrop reconcile is NOT sufficient for this event: the direct-VIP
	// ownership reconcile only re-announces on an ownership CHANGE, and a
	// dual-active winner is already the steady owner, so a plain reconcile
	// would not re-drive the post-split-brain GARP/NA refresh. The daemon
	// wires this to re-drive scheduleDirectAnnounce directly (#4867).
	onDualActiveWinDrop func(groupID int)

	// takeoverHoldTime is the minimum duration an RG must be ready before
	// election will promote it to primary. Zero means immediate takeover
	// once readiness is established.
	takeoverHoldTime time.Duration

	// #7162 startup sync-hold status, fed by the daemon. The hold itself lives
	// in the daemon (no-RETH) or in vrrp.Manager (RETH); this is the reporting
	// mirror so `show chassis cluster information` can say why promotion was
	// suppressed at startup and how the suppression ended. Before #7162 the
	// VRRP hold recorded a reason (`bulk-sync-complete` / `timeout-degraded`)
	// and surfaced it NOWHERE.
	startupHoldMode   string // "reth-vrrp" | "no-reth" | ""
	startupHoldActive bool
	startupHoldReason string // set once the hold ends

	// degradedPromoteTimeout bounds how long the #7161 cold-boot readiness gate
	// may hold an RG secondary. After this much CONTINUOUS not-readiness the RG
	// promotes anyway, with the reason surfaced, so a readiness bug can never
	// cost the cluster both nodes.
	//
	// It is deliberately NOT gated on any peer condition — not peerAlive, not
	// peerEverSeen, not sync connectivity. A fallback whose firing depends on
	// the condition it compensates for is not a fallback (#110:
	// armSyncReadyTimer's callback bails on !d.syncPeerConnected, so its
	// fallback never fires in exactly the peer-absent case it was written for).
	degradedPromoteTimeout time.Duration

	// syncReady is true once bulk session sync has been received (or the
	// readiness timeout released the hold). See SetSyncReady in sync_state.go for
	// the full account of what it does and does not gate.
	//
	// #7162: startup promotion in no-RETH / private-rg-election mode IS now
	// gated — by Daemon.armNoRethSyncHold's BOUNDED hold, not by this flag.
	// This flag remains unbounded while the sync channel is down and must not
	// become a readiness conjunct (#110).
	syncReady bool

	// syncBulkPrimed records completion of the inbound bulk session snapshot
	// for the current session-sync epoch. Unlike syncReady, this bit is never
	// released by a timeout: rolling rejoin must not promote a restarted node
	// until it has actually received the peer's complete session state (#10261).
	syncBulkPrimed bool
	// syncBulkPrimedAtMono is the CLOCK_MONOTONIC stamp of syncBulkPrimed's
	// false->true edge (0 while unprimed). #18549: one half of the proof
	// that ends the cold-boot heartbeat floor early (bootFloorProvenOver).
	syncBulkPrimedAtMono int64

	// peerHBSteadySinceMono / peerHBLastAdmitMono track the current run of
	// admitted peer heartbeats with no gap of interval*threshold or more:
	// when the run began and its latest frame (CLOCK_MONOTONIC, 0 = none).
	// #18549: the other half of the boot-floor proof. Reset on peer loss.
	peerHBSteadySinceMono int64
	peerHBLastAdmitMono   int64

	// syncTransport records whether session sync uses "fabric" or
	// "control-link" transport. Displayed in CLI status.
	syncTransport string

	// failoverInProgress tracks the owner token for each per-RG failover
	// reservation. A non-zero token means a ManualFailover or peer-transfer
	// request owns the RG. Cleanup is token-matched so an old request cannot
	// delete a newer request's reservation after a same-id remove+re-add.
	failoverInProgress map[int]uint64

	// failoverOwnerSeq monotonically allocates failoverInProgress owner tokens
	// under m.mu. The sequence is separate from failoverGen because config
	// removal purges the generation and allocates a fresh RG incarnation.
	failoverOwnerSeq uint64

	// dualActiveHoldSeq monotonically allocates non-zero #19029 dual-active
	// primaryship hold tokens under m.mu. dualActiveHoldDuration, when > 0,
	// overrides the default hold lifetime (transferCommitGracePeriodLocked)
	// for deterministic expiry tests.
	dualActiveHoldSeq      uint64
	dualActiveHoldDuration time.Duration

	// failoverGen is a per-RG monotonic generation bumped by ResetFailover
	// (#5246). ManualFailover / ManualFailoverBatch snapshot it under m.mu
	// before releasing the lock to run the retryable pre-failover hook, and
	// re-check it after re-acquiring m.mu. A ResetFailover that lands in that
	// unlocked window bumps the generation; the re-check then detects the
	// supersede and abandons its trailing SecondaryHold write so the
	// operator's reset is not silently clobbered. Guarded by m.mu.
	failoverGen map[int]uint64

	// abortedTransferRetries is the requester-side retry of an aborted
	// transfer whose old owner never re-promoted (#18715), one chain per RG.
	// operatorEpoch is bumped by every operator failover/reset entry point
	// for an RG; a chain started under an older epoch never fires.
	// lastPeerHeartbeatAt is when the last peer heartbeat was admitted (the
	// freshness the owner-side ownerless accept needs). All under m.mu.
	abortedTransferRetries map[int]*abortedTransferRetry
	operatorEpoch          map[int]uint64
	forceSecondaryGen      uint64
	lastPeerHeartbeatAt    time.Time
	// ownerlessPriorHolds is the hold (operator Manual, or the ISSU drain
	// pin) an ownerless accept found in place, given back when that transfer
	// ends without a commit; a commit keeps only the drain pin (#18715). Any
	// newer decision (a failover, reset or drain), the dual-resign rescue,
	// peer loss and RG removal drop it. Under m.mu.
	ownerlessPriorHolds map[int]ownerlessPriorHold
	// abortedTransferRetryLaunchFn starts one retry attempt; nil runs it on
	// its own goroutine. Tests capture it to run attempts deterministically.
	abortedTransferRetryLaunchFn func(func())
	// memberShimTakeovers is the requester-side #19140 chain, one per RG:
	// this healthy node requests an RG its peer owns with RETH member-shim
	// debt (member_shim_takeover_19140.go). Under m.mu.
	memberShimTakeovers map[int]*memberShimTakeover
	// memberShimTakeoverLaunchFn starts one attempt; nil runs it on its own
	// goroutine. Tests capture it to run attempts deterministically.
	memberShimTakeoverLaunchFn func(func())

	// stopped is set by Stop() to mark the manager quiesced. It guards the
	// per-RG hold-timer closure (readiness.go) so a takeover-hold timer that
	// had already fired and is blocked on m.mu when Stop() runs cannot run an
	// election on a stopped manager (#4716). Guarded by m.mu.
	stopped bool

	// configSyncFailing is a node-global DIAGNOSTIC health annotation raised
	// when a received config-sync generation has stayed un-applied past the
	// stale-duration grace (#6387). Config-sync apply hard-fails on the standby
	// (e.g. a missing host-inbound enforcement dependency) leave the config
	// high-water pinned (M-2/#4151), so the node is stuck `Transfer ready: no`
	// with `applied gen=0` while looking "healthy" in the summary. This flag
	// renders `CF` in the Monitor-failures column and flips Node health →
	// degraded so the stranded standby is operator-visible.
	//
	// It is deliberately a DEDICATED manager-level field, NOT a "CF"-in-
	// rg.MonitorFails sentinel: reconcileMonitorDebtsLocked (election.go) DELETES
	// any MonitorFails entry that is neither a configured interface-monitor nor
	// isIPMonitorName-true on EVERY UpdateConfig, so a sentinel would be wiped on
	// the next commit. A dedicated field also can NEVER perturb
	// Weight/monitorWeights/readiness/election — a config-apply failure is
	// node-global and must only annotate health, never demote priority or gate
	// failover (manual failover stays gated solely by ConfigStale(); crash
	// takeover stays ungated). Set via SetConfigSyncHealth; guarded by m.mu.
	configSyncFailing    bool
	configSyncFailReason string // bounded/sanitized, never a raw apply error
}

type peerGroupSnapshot struct {
	state   PeerGroupState
	present bool
}

// transferOverride is one acknowledged peer transfer-out: the request ID
// that armed it and the peer-group snapshot taken just before the override
// rewrote the peer view, restored by a reqID-matched abort. Kept as a
// single map value so the pair cannot be half-cleared (#17125).
type transferOverride struct {
	reqID    uint64
	previous peerGroupSnapshot
}

// DefaultTakeoverHoldTime is the default additional delay after an RG becomes
// ready before election promotes it to primary. Zero means promote as soon as
// readiness is established.
const DefaultTakeoverHoldTime = 0

// DefaultDegradedPromoteTimeout bounds the #7161 cold-boot readiness gate: after
// this much continuous not-readiness a single node promotes anyway rather than
// leaving the cluster with no primary.
//
// 2 minutes is chosen against the two failures it sits between. Too SHORT and it
// defeats the gate on a node that is legitimately still coming up — interface
// enumeration, VRRP settling and the userspace dataplane load are all on the
// cold-boot path. Too LONG and a readiness bug strands a single-node cluster for
// the length of an outage. A node that is not ready two minutes after boot is
// not "still starting"; something is wrong, and forwarding degraded beats
// forwarding nothing once there is no peer to take over instead.
// #7962 COUPLING — read this before changing the value. The cluster deploy's
// post-deploy primary reassert WAITS on this fallback: on an idle cluster it is
// the only path to convergence, because XSK liveness cannot self-prove on a node
// holding a data RG (shouldAutoProveIdleStandbyXSKLocked requires
// !hasActiveDataRGLocked, and node0 holds RG1) and nothing is driving traffic.
//
// So `DEPLOY_REASSERT_FALLBACK_BUDGET_S` in test/incus/deploy-lib.sh must exceed
// this. It did not — 30s against 120s — and the gate therefore failed BY
// CONSTRUCTION on a restarted idle cluster, with both its passes and its
// failures being timing artifacts indistinguishable from an HA regression in
// whatever branch deployed next (#7688, #7939, #7962).
//
// TestDeployReassertBudgetExceedsDegradedFallback7962 reads that shell default
// and asserts the relationship, so raising this value fails a test rather than
// silently reopening the gap.
const DefaultDegradedPromoteTimeout = 2 * time.Minute
const DefaultPreManualFailoverRetryTimeout = 5 * time.Second
const DefaultPreManualFailoverRetryInterval = 500 * time.Millisecond
const minTransferCommitGracePeriod = 10 * time.Second
const transferCommitHeartbeatSlack = 5 * time.Second

// DefaultRemoteTransferOutLease bounds how long a peer-requested transfer-out
// keeps a demoted owner in secondary-hold without a commit before electRG
// auto-restores it (#5079). The requester commits within its local
// commit-ready settle window (localFailoverCommitTimeout, default 3s) plus the
// commit round-trip, so 30s leaves ~10x headroom for a legitimate slow commit
// while bounding a stranded-secondary outage to tens of seconds instead of
// forever. The daemon raises this via SetRemoteTransferOutLeaseDuration when a
// larger commit timeout is configured so the lease never fires on an in-flight
// commit.
const DefaultRemoteTransferOutLease = 30 * time.Second

// minRemoteTransferOutLease floors SetRemoteTransferOutLeaseDuration so a
// misconfigured tiny value cannot abort a legitimate in-flight commit.
const minRemoteTransferOutLease = 15 * time.Second

// NewManager creates a new cluster manager.
func NewManager(nodeID, clusterID int) *Manager {
	return &Manager{
		nodeID:                         nodeID,
		clusterID:                      clusterID,
		groups:                         make(map[int]*RedundancyGroupState),
		monitorWeights:                 make(map[monitorKey]int),
		eventCh:                        make(chan ClusterEvent, 64),
		peerGroups:                     make(map[int]PeerGroupState),
		transferOverrides:              make(map[int]transferOverride),
		peerTransferCommitGraceUntil:   make(map[int]time.Time),
		localTransferOutHoldUntil:      make(map[int]time.Time),
		remoteTransferOutLeaseUntil:    make(map[int]time.Time),
		remoteTransferOutLeaseReqID:    make(map[int]uint64),
		remoteTransferOutLeaseChannel:  make(map[int]transferChannelBinding),
		remoteTransferOutLeaseAcked:    make(map[int]bool),
		inFlightRemoteTransferOut:      make(map[int]*inFlightRemoteTransfer),
		preAbortedRemoteTransferOut:    make(map[int][]preAbortedRemoteTransferOutEntry),
		preAbortedRemoteTransferOutTTL: DefaultPreAbortedRemoteTransferOutTTL,
		abortedPeerTransferReqID:       make(map[int]uint64),
		abortedPeerTransferFence:       make(map[int]abortedPeerTransferFence),
		remoteTransferOutLease:         DefaultRemoteTransferOutLease,
		localHAProtocolVersion:         CurrentHAProtocolVersion,
		hbInterval:                     DefaultHeartbeatInterval,
		hbThreshold:                    DefaultHeartbeatThreshold,
		history:                        NewEventHistory(64),
		takeoverHoldTime:               DefaultTakeoverHoldTime,
		degradedPromoteTimeout:         DefaultDegradedPromoteTimeout,
		preManualFailoverRetryTimeout:  DefaultPreManualFailoverRetryTimeout,
		preManualFailoverRetryInterval: DefaultPreManualFailoverRetryInterval,
		failoverInProgress:             make(map[int]uint64),
		failoverGen:                    make(map[int]uint64),
		abortedTransferRetries:         make(map[int]*abortedTransferRetry),
		operatorEpoch:                  make(map[int]uint64),
		ownerlessPriorHolds:            make(map[int]ownerlessPriorHold),
		bootEpochReady:                 make(chan struct{}),
	}
}

// NoteEpochDowngradeHeartbeat surfaces a #6169 epoch-downgrade rejection.
//
// The peer previously proved it runs a build that signs a boot epoch, and is
// now sending frames without one. That is either a replay of pre-upgrade
// captures (the attack this closes) or a genuine rollback of the peer to a
// pre-#6169 build — which is operator-actionable. Rate-limited to once per 30s
// so a 5-10/s heartbeat stream cannot flood the log.
//
// THE RECOVERY THIS NAMES IS THE COMPLETE ONE. Since #16022 the latch is
// durable and key-set-scoped, so a bare restart no longer clears it — and
// an attacker holding one archived epoch-bearing frame re-arms it against
// any empty state anyway (see the arming site in admitAuthed). Rotating
// the control-link PSK on both nodes retires every capture taken under
// the old key (they fail MAC verification) AND, because the durable
// record is scoped to the accepted key set, clears the latch on the next
// config apply. An operator told only "restart" would loop.
func (m *Manager) NoteEpochDowngradeHeartbeat() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.lastEpochDowngradeWarn) < 30*time.Second {
		return
	}
	m.lastEpochDowngradeWarn = time.Now()
	slog.Warn("cluster: heartbeat refused — peer stopped signing a boot epoch it previously signed. " +
		"This is a replayed pre-upgrade capture, or the peer was rolled back to a build older than #6169. " +
		"If the rollback was intentional: rotate the control-link PSK on BOTH nodes FIRST, then restart " +
		"xpfd on THIS node. Restarting alone no longer clears it (the latch is durable since #16022) — " +
		"and a replayed archived epoch frame re-arms it in any case; only rotating the PSK retires that capture")
}

// NodeID returns the local node ID.
func (m *Manager) NodeID() int { return m.nodeID }

// ClusterID returns the cluster ID.
func (m *Manager) ClusterID() int { return m.clusterID }

// HeartbeatPeerAddr returns the peer control-link address the RUNNING heartbeat
// is using -- the value last handed to StartHeartbeat, which is what the node
// actually dials, as distinct from whatever the candidate config says.
//
// It exists for the #8965 commit preflight: moving the control endpoint live
// restarts local comms on the new address and only then tries to push the
// config to a peer still listening on the old one, so the two nodes are
// durably partitioned. Deciding that at commit time needs the RUNNING value,
// not the active config, for the same reason the identity gate uses NodeID() /
// ClusterID(): the transport was built from what the manager was given, and
// the config can have moved on.
func (m *Manager) HeartbeatPeerAddr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hbPeerAddr
}

// HeartbeatLocalAddr returns the local address supplied to the last
// successfully published heartbeat start: the address RestartHeartbeat will
// reuse (#18597). pkg/daemon's cells read it to prove a control-link renumber
// moved the heartbeat to the new address.
func (m *Manager) HeartbeatLocalAddr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hbLocalAddr
}

// HeartbeatControlInterface returns the control-link INTERFACE the RUNNING
// heartbeat was started on -- the value last handed to StartHeartbeat, as
// distinct from whatever the candidate config, or the last UpdateConfig, says.
//
// It exists for the #8987 commit preflight, and the distinction is the whole
// point of it. m.controlInterface is ALSO an interface name, and using that
// would have been the natural-looking mistake: UpdateConfig overwrites it on
// every config apply, so it tracks the CONFIG rather than the running bind and
// a gate on it would compare config to config -- exactly the trap #8987 records
// as the reason the interface half was not fixed with the address half.
//
// hbLocalAddr is not a substitute either. It is the address resolved ON the
// control interface, so it usually moves when the interface does -- but an
// operator who moves the control link to another interface and carries the same
// address across leaves hbLocalAddr unchanged, and a gate keyed on it would
// wave through precisely the move that partitions the cluster.
func (m *Manager) HeartbeatControlInterface() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hbControlIface
}

// HeartbeatVRFDevice returns the VRF device supplied to the last successfully
// published heartbeat start. A non-empty value means its sockets were created
// with SO_BINDTODEVICE for that device.
func (m *Manager) HeartbeatVRFDevice() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hbVRFDevice
}

// controlLinkAuthKey returns the configured cluster control-channel PSK (raw
// bytes), or nil when no key is configured. The value is a secret and must
// never be logged. The slice is only ever replaced (never mutated in place),
// so returning the header under RLock is race-free for the read-only HMAC use.
func (m *Manager) controlLinkAuthKey() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.controlAuthKey
}

// controlLinkAcceptedKeys returns every key this node will VERIFY a control
// frame against (#6630): the signing key first, then the additional rotation
// key when one is configured. Empty when the cluster is unkeyed.
//
// Order is significant only as an optimisation — the signing key is the one
// the peer uses outside a rotation window, so it matches first — and both are
// tried, so a caller must not read "verified" as "verified with the signing
// key". Callers that need to know WHICH key verified take it from the return
// of controlLinkVerify.
//
// Nothing is ever SIGNED with the additional key. A rotation therefore never
// has two signers: each node keeps signing with its own `authentication-key`
// and merely widens what it accepts, which is what lets the two commits be
// separated in time without either end seeing a present-but-invalid HMAC.
func (m *Manager) controlLinkAcceptedKeys() [][]byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.controlLinkAcceptedKeysLocked()
}

// controlLinkAcceptedKeysSnapshot binds heartbeat verification to the
// accepted-key generation it observed. A key transition before proof
// publication invalidates the snapshot even if the same key is later restored.
func (m *Manager) controlLinkAcceptedKeysSnapshot() ([][]byte, uint64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.controlLinkAcceptedKeysLocked(), m.controlLinkKeyGeneration
}

// controlLinkAcceptedKeysLocked is controlLinkAcceptedKeys for callers
// already holding m.mu (read or write). StartHeartbeat uses it to make
// its key snapshot explicit before the #16022 reconcile generation guard.
func (m *Manager) controlLinkAcceptedKeysLocked() [][]byte {
	if len(m.controlAuthKey) == 0 && len(m.controlAuthKeyAlt) == 0 {
		return nil
	}
	out := make([][]byte, 0, 2)
	if len(m.controlAuthKey) > 0 {
		out = append(out, m.controlAuthKey)
	}
	if len(m.controlAuthKeyAlt) > 0 {
		out = append(out, m.controlAuthKeyAlt)
	}
	return out
}

// ControlLinkAcceptedKeys exposes controlLinkAcceptedKeys to the in-process
// gRPC fabric listener (pkg/grpcapi), which authenticates a DIFFERENT control
// surface with the same shared secret and must widen its acceptance during a
// rotation for the same reason the heartbeat does. The returned slices are
// secrets, must not be mutated, and must never be logged.
func (m *Manager) ControlLinkAcceptedKeys() [][]byte {
	return m.controlLinkAcceptedKeys()
}

// ControlLinkAuthKey exposes the #4107 cluster control-channel PSK to
// in-process callers that authenticate a DIFFERENT control surface with the
// same shared secret — specifically the gRPC fabric listener (pkg/grpcapi),
// which HMAC-authenticates peer-proxied RPCs so the network-exposed fabric IP
// is not an unauthenticated management channel. Returns nil when no key is
// configured (legacy / dual-accept). The returned slice is a secret, must not
// be mutated, and must never be logged.
func (m *Manager) ControlLinkAuthKey() []byte {
	return m.controlLinkAuthKey()
}

// ControlLinkAuthConfigured reports whether any accepted control-link PSK is
// configured without returning or copying secret material.
func (m *Manager) ControlLinkAuthConfigured() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.controlAuthKey) > 0 || len(m.controlAuthKeyAlt) > 0
}

// ControlLinkAuthKeyConfiguredAt reports when the current accepted
// control-link key set was FIRST keyed (#15262: restored from durable
// node state across restarts under an unchanged set; see
// fabric_auth_grace.go). It is zero while the accepted-key set is empty.
func (m *Manager) ControlLinkAuthKeyConfiguredAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.controlAuthKeyConfiguredAt
}

// Events returns the event channel for state change notifications.
func (m *Manager) Events() <-chan ClusterEvent { return m.eventCh }

// Monitor returns the cluster interface/IP monitor, or nil if not set.
func (m *Manager) Monitor() *Monitor {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.monitor
}

// LocalMonitorStatuses returns the latest live snapshot of local interface
// monitor states from the cluster Monitor, or nil if no monitor is attached
// or no poll cycle has recorded local statuses yet (#19495).
//
// Follows buildHeartbeat's lock order: snapshot m.monitor under m.mu.RLock(),
// release m.mu, then read mon.LocalInterfaceStatuses() under mon.mu so mon.mu
// is never nested under m.mu.
func (m *Manager) LocalMonitorStatuses() []InterfaceMonitorInfo {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	mon := m.monitor
	m.mu.RUnlock()
	if mon == nil {
		return nil
	}
	return mon.LocalInterfaceStatuses()
}

// SetMonitorConfig records the full compiled config on the monitor so
// ip-monitor probe source resolution (#15038) can map target interfaces
// to unit addresses and RG VIPs. No-op before Start creates a monitor.
func (m *Manager) SetMonitorConfig(cfg *config.Config) {
	if mon := m.Monitor(); mon != nil {
		mon.SetConfig(cfg)
	}
}

// SetOnEventDrop registers a callback invoked when a cluster event is
// dropped due to a full channel. The daemon uses this to schedule an
// immediate reconciliation pass.
func (m *Manager) SetOnEventDrop(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onEventDrop = fn
}

// SetOnDualActiveWinDrop registers a callback invoked when the dual-active
// "winner stays" reaffirm event is dropped due to a full channel. The daemon
// wires this to re-drive the direct-mode GARP/NA announce so the
// post-split-brain refresh survives a saturated event channel — a plain
// reconcile does not re-announce for a steady VIP owner (#4867). The callback
// runs with m.mu held during runElection and must not re-enter the manager
// lock or perform blocking work inline.
func (m *Manager) SetOnDualActiveWinDrop(fn func(groupID int)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onDualActiveWinDrop = fn
}

func (m *Manager) sendEvent(groupID int, oldState, newState NodeState, reason string) {
	m.emitEventBatchLocked([]pendingClusterEvent{{
		ev:     ClusterEvent{GroupID: groupID, OldState: oldState, NewState: newState},
		reason: reason,
	}})
}

// Start begins periodic interface/IP monitoring.
//
// The stop-previous + swap + start-new sequence is serialized by monStartMu,
// but m.mu is released before the blocking calls: holding m.mu across the old
// monitor's Stop() deadlocks (#4828). Stop() joins the poll goroutine via
// wg.Wait(), and an in-flight SetMonitorWeight callback on that goroutine takes
// m.mu — so m.mu held here (AB) vs. m.mu wanted by the poll callback while
// Start waits on wg (BA) is a lock-order inversion. Only the m.monitor pointer
// swap needs m.mu; Stop()/Start() on the Monitor objects are self-synchronized
// (mon.mu + mon.wg), so they run outside m.mu. monStartMu keeps two concurrent
// Start calls from stopping/starting each other's monitors.
func (m *Manager) Start(ctx context.Context) {
	m.monStartMu.Lock()
	defer m.monStartMu.Unlock()

	m.mu.Lock()
	old := m.monitor
	mon := NewMonitor(m, nil) // groups set via UpdateConfig
	m.monitor = mon
	m.mu.Unlock()

	if old != nil {
		old.Stop()
	}
	mon.Start(ctx)
}

// Stop halts monitoring and heartbeat goroutines.
//
// It also joins the boot-epoch refine worker, which nothing used to wait for.
// That worker is spawned from StartHeartbeat (initHeartbeatEpochState) or from
// the first signed send (heartbeatBootEpoch, under bootEpochOnce), and it is
// allowed to park indefinitely inside a flock or an fsync — so it OUTLIVING
// Stop needs no race at all: a single sequential shutdown over a wedged store
// reaches it. It would then still be storing to m.bootEpoch / m.bootEpochWrote
// and writing the state file on a manager the daemon has finished tearing down,
// and in tests it outlives the t.Cleanup that restores bootEpochPath / the
// epochFlock and epochNowNanos seams it reads.
//
// The join is BOUNDED for the reason the wait in initHeartbeatEpochState had to
// go: a storage fault must never stall the HA path, and this one runs directly
// after VRRP priority-0. See Manager.joinBootEpochRefine for what a timeout
// leaves behind.
//
// Stop is terminal, exactly like m.stopped: the flag is never cleared, so a
// manager that has been stopped starts no further refinement. A late
// heartbeatBootEpoch on a sender still winding down therefore still publishes
// its wall-clock epoch — that store is synchronous and ahead of any I/O — and
// simply skips the persistence refinement, which is the same degradation a
// wedged store produces and which the design already treats as survivable.
func (m *Manager) Stop() {
	// Refuse new refine workers BEFORE joining the one already running, so a
	// spawn cannot slip in behind the join and outlive it. startBootEpochRefine
	// claims the slot and publishes the worker's exit channel under this same
	// lock, so the two orders cannot interleave.
	m.bootEpochRefineMu.Lock()
	m.bootEpochStopped = true
	m.bootEpochRefineMu.Unlock()

	m.mu.Lock()
	mon := m.monitor
	sender := m.hbSender
	receiver := m.hbReceiver
	m.hbSender = nil
	m.hbReceiver = nil
	// Mark the manager stopped and cancel every armed per-RG takeover-hold
	// timer (#4716). A timer armed while rg.Ready was true would otherwise
	// fire after Stop(), take m.mu, and run an election on a quiesced manager
	// — pinning the Manager in memory until takeoverHoldTime elapses. The
	// stopped flag additionally covers the race where a timer had already
	// fired and its closure is parked on m.mu: it acquires the lock after this
	// section releases it, observes m.stopped, and returns without electing.
	m.stopped = true
	// #19140/#19181: cancel any pending or in-flight peer-driven takeover
	// chains before releasing m.mu so a stopped manager neither launches new
	// requests nor mutates state on a returning goroutine.
	m.cancelAllMemberShimTakeoversLocked("manager stopped")
	// #19344: drop any remembered pre-arrival remote transfer-out aborts and
	// latch every live in-flight remote transfer-out aborted on teardown (map
	// deletion remains with releaseReservationLocked).
	clear(m.preAbortedRemoteTransferOut)
	for _, inFlight := range m.inFlightRemoteTransferOut {
		if inFlight != nil {
			inFlight.aborted = true
		}
	}
	// #16751: the Manager-owned never-seen clock is torn down with the
	// manager; confirmNeverSeenIfDue also checks m.stopped for a callback
	// already parked on m.mu.
	m.disarmNeverSeenClockLocked()
	for _, rg := range m.groups {
		if rg.holdTimer != nil {
			rg.holdTimer.Stop()
			rg.holdTimer = nil
		}
		// #7161: the degraded fallback is torn down with the hold timer —
		// both pin the Manager until they fire.
		if rg.degradedTimer != nil {
			rg.degradedTimer.Stop()
			rg.degradedTimer = nil
		}
	}
	m.mu.Unlock()

	if mon != nil {
		mon.Stop()
	}
	if sender != nil {
		sender.stop()
	}
	if receiver != nil {
		receiver.stop()
	}
	// #16022: queue a final durable latch/floor snapshot on terminal
	// teardown, but do not join or perform persistence. Shutdown must not
	// inherit flock/fsync latency; a crash or SIGKILL before the worker
	// lands it can restore the previous generation on next boot.
	m.flushPeerEpochState(true)
	if !m.joinBootEpochRefine(bootEpochStopJoinBudget) {
		slog.Warn("cluster: HA boot-epoch refinement still in flight after teardown; "+
			"proceeding without it (its store is probably wedged — the shutdown path "+
			"must not block on one)", "waited", bootEpochStopJoinBudget)
	}
	// #19116: finalize peer-known-down lease teardown AFTER sender/receiver
	// have stopped so any heartbeat admitted during Stop() still enqueued its
	// clear, enqueue one last clear if no longer an eligible lone owner, then
	// refuse new workers and join bounded.
	m.finalizePeerKnownDownStop()
}

// SetHeartbeatEndpointForTesting records the running heartbeat's local/peer
// addresses and control interface WITHOUT starting a heartbeat. Test-only,
// mirroring SetGroupStateForTesting; not for production callers.
//
// It exists because the #8965 / #8987 / #9178 commit preflights compare the
// CANDIDATE config against the RUNNING endpoint, and the only production writer
// of that endpoint is StartHeartbeat — which opens two UDP sockets on a real
// interface. A daemon-side cell therefore could not drive the preflight at all,
// only the decision function underneath it, which left the call site's own
// arguments unbound: a mutation replacing one of them with a constant failed
// nothing. That is the shape those gates exist to prevent, so leaving it
// untestable was the wrong trade.
func (m *Manager) SetHeartbeatEndpointForTesting(localAddr, peerAddr, controlIface string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hbLocalAddr = localAddr
	m.hbPeerAddr = peerAddr
	m.hbControlIface = controlIface
}
