package userspace

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// #18685: decide that the helper is wedged on TIME, measured across every
// control round trip, not on a count of status polls.
//
// The #9651 detector counted 30 consecutive unanswered STATUS polls and assumed
// they arrive once a second. They do not when it matters. Every control round
// trip serialises on controlReqMu with at least a 3 s deadline, and when the
// helper stops answering, each queued caller (HA sync, NAT-lease export,
// neighbour regeneration, ...) burns its full deadline before the status poll
// gets a turn. On loss (#18658) polls then landed about every 90 s: 26 failures
// in 37 minutes and no kill, with transit dead and the node still primary.
//
// So the evidence is taken at the single round-trip site
// (requestDetailedAtSocket), for EVERY verb:
//   - an answer (a decoded reply or an in-band refusal) clears the silence;
//   - an undecodable reply (#18293: the helper wrote bytes) neither advances
//     nor clears it;
//   - anything else (a deadline, an EOF with no bytes, a full backlog, a
//     reset) is SILENCE, the same conservative rule #9651 used. The silence
//     starts at the START of the first such round trip after the last answer,
//     because the helper has answered nothing since then.
//
// Two verdicts come out of it, and neither needs m.mu or controlReqMu:
//   - wedge SUSPECTED (cheap, reversible): two silent round trips spanning at
//     least helperWedgeDemoteSpan, or a worker whose heartbeat has not moved
//     for helperWorkerFrozenAfter. The daemon turns it into election debt so a
//     healthy peer takes the data RGs (see HelperWedgeSuspected).
//   - kill DUE (irreversible): two silent round trips spanning at least
//     helperWedgeMinSpan (30 s), outside the RG-activation grace. A per-
//     generation watchdog goroutine checks it every second and SIGKILLs the
//     generation's own process handle, so a caller blocked in a round trip
//     while holding m.mu cannot delay the kill. The #5838 supervisor reaps
//     and restarts it.
//
// Bounds, from the measured healthy population (#18658 cells, 2026-11-01): the
// helper status round trip stayed under 31 ms on udp and tcp through 16k-
// session bursts, including during the #18655 convoy, on every build measured.
// A silent round trip needs > 3 s (the base deadline), so two of them spanning
// 5 s are more than two orders of magnitude outside healthy behaviour. Worker
// heartbeats are published about once a second; in the #18655 convoy the oldest
// reached 16-22 s while transit was dead and the control thread still answered
// in 2 ms, which is exactly the state that must demote.
const (
	// helperWedgeDemoteSpan is the minimum silence span that raises the
	// suspected verdict (with at least helperWedgeMinSilentTrips).
	helperWedgeDemoteSpan = 5 * time.Second
	// helperWedgeMinSilentTrips is how many silent round trips either verdict
	// needs. One timeout alone is not a wedge.
	helperWedgeMinSilentTrips = 2
	// helperWedgeClearAfter is how long the helper must look healthy (answering,
	// no frozen worker) before a suspected verdict clears, and helperWedgeClear
	// Trips how many answers that span must contain. Without it a helper that
	// answers every other round trip would flap the RGs.
	helperWedgeClearAfter = 5 * time.Second
	helperWedgeClearTrips = 3
	// helperWorkerFrozenKillAfter is how long a worker may stay frozen, with
	// the control thread still answering, before the helper is killed. A
	// frozen worker alone first only DEMOTES (reversible): the #18655 busy
	// convoy froze heartbeats for 16-22 s and then cleared by itself, and a
	// kill throws away every session. Two minutes is several times the longest
	// convoy measured; a worker frozen that long is not coming back.
	helperWorkerFrozenKillAfter = 2 * time.Minute
	// helperWatchdogTick is the watchdog goroutine's cadence.
	helperWatchdogTick = time.Second
)

// helperStatusClock is generation-local and independently readable without
// acquiring Manager.mu or helperLivenessTracker.mu.
//
// It separates two distinct clocks (#18689, #19492):
//   - answered/answeredAt: reply-return time of the latest status poll the
//     helper answered (decoded or errStatusDecode), updated before acquiring
//     Manager.mu or passing the #16653 publication fence.
//   - published/publishedAt: observation time of the latest decoded helper
//     status actually published into Manager.lastStatus / helperStatusView via
//     recordHelperStatusLocked. Answered-but-unapplied polls (errStatusDecode,
//     #16653-fenced replies, or applyHelperStatusLocked errors that fail
//     userspace_ctrl closed) do not advance this clock.
type helperStatusClock struct {
	gen         uint64
	startedAt   time.Time
	answered    atomic.Bool
	answeredAt  atomic.Int64
	published   atomic.Bool
	publishedAt atomic.Int64
}

// workerRXPollTrack tracks one worker's monotonic RX-poll progress epoch
// across answered statuses (#19032). A healthy idle worker still sweeps
// poll_binding at least once per millisecond (~1000x/s), so its epoch advances
// between every status poll even with 0 RX packets. A worker that keeps
// stamping heartbeat while skipping poll_binding (e.g., via a pre-sweep
// continue) holds a constant epoch while heartbeat stays fresh.
type workerRXPollTrack struct {
	initialized  bool
	lastEpoch    uint64
	stalledSince time.Time
}

// helperLivenessTracker holds the round-trip and heartbeat evidence for ONE
// helper generation. Its mutex is a leaf: nothing else is locked under it.
type helperLivenessTracker struct {
	mu  sync.Mutex
	gen uint64
	// retired is set by an intentional stop and cleared by the next reset;
	// while set, no evidence is recorded and no verdict is raised.
	retired     bool
	statusClock atomic.Pointer[helperStatusClock]

	lastAnswer     time.Time
	silentSince    time.Time
	silentTrips    int
	lastRGActivate time.Time

	// heartbeat freeze, from answered statuses. A worker is judged by the
	// AGE of its heartbeat at the moment a status was answered (status time
	// minus heartbeat), the same quantity fwdstatus.heartbeatsHealthy reads
	// from the same field. It is NOT judged by whether the value changed:
	// the helper re-derives every heartbeat on every status call from two
	// fresh clock reads (coordinator/status.rs worker_heartbeats), so a
	// frozen worker's heartbeat still wobbles by microseconds from poll to
	// poll (#18704 review: 1207 distinct values in 2000 conversions of one
	// fixed heartbeat), and change detection never fires.
	// Freeze is evaluated only at answered statuses, never against the wall
	// clock, so a stretch with no polls at all (a RETH MAC link cycle skips
	// the status loop and parks the workers) can never age a worker into
	// "frozen"; and it needs helperWorkerFrozenStatuses consecutive statuses
	// to agree, so the first status after such a stretch cannot either.
	hbOldest     time.Duration // oldest worker heartbeat age at lastStatusAt
	hbOldestIdx  int
	frozenStreak int
	lastStatusAt time.Time

	// #19032: per-worker RX-poll progress epoch stall tracking, evaluated only
	// at answered statuses while forwarding is armed and the helper publishes
	// worker_rx_poll_epochs. Uses the same confirmation streak and duration
	// bounds as heartbeat freeze so a polling gap or transient blip cannot
	// false-trigger, while an RX-starved worker with a fresh heartbeat demotes
	// at helperWorkerFrozenAfter and kills at helperWorkerFrozenKillAfter.
	rxPollWorkers []workerRXPollTrack
	rxStallOldest time.Duration
	rxStallIdx    int
	rxStallEpoch  uint64
	rxStallStreak int

	// suspected verdict with hysteresis
	reason         string // why the verdict is raised, for the transition log
	suspected      bool
	suspectedSince time.Time
	healthySince   time.Time
	healthyTrips   int
	// inherited is set on a generation started after an UNEXPECTED exit (a
	// crash, or a wedge kill): the verdict stays raised until the Go ctrl gate
	// successfully applies an armed helper status, all live bindings have
	// BPF READY, and XSK liveness is proven (#18697/#18794).
	inherited bool
	// forwardingReadySeen separates the helper's report from the dataplane
	// being allowed to forward. It is set only after ctrl=1, XSK proof, and
	// BPF-ready binding rows have all been applied.
	forwardingReadySeen bool
	// graceUntil (#18791) is the unexpected-exit grace deadline an inherited
	// generation still runs under: until then the verdict is NOT raised, and
	// applied forwarding readiness before it ends the episode with no debt.
	// Zero once decided.
	graceUntil time.Time

	kills atomic.Uint64

	// pendingLogs holds the transition log records built under mu. They are
	// emitted by unlockAndFlush AFTER mu is released, so a blocked stderr or
	// journald can never hold the tracker mutex, which the transit tick reads
	// through HelperElectionNotReady (#18704 review).
	pendingLogs []trackerLog
}

// trackerLog is one deferred transition log line.
type trackerLog struct {
	warn bool
	msg  string
	args []any
}

// unlockAndFlush releases mu and then emits the log records built under it.
func (t *helperLivenessTracker) unlockAndFlush() {
	logs := t.pendingLogs
	t.pendingLogs = nil
	t.mu.Unlock()
	for _, l := range logs {
		if l.warn {
			slog.Warn(l.msg, l.args...)
		} else {
			slog.Info(l.msg, l.args...)
		}
	}
}

// reset starts a new generation. inheritNotReady carries a raised verdict
// across an unexpected exit.
func (t *helperLivenessTracker) reset(gen uint64, now time.Time, inheritNotReady bool) {
	t.resetWithGrace(gen, now, inheritNotReady, time.Time{})
}

// resetWithGrace is reset with the #18791 unexpected-exit grace: when
// inheritNotReady and graceUntil is still ahead, the inherited verdict is held
// back until graceUntil, and applied forwarding readiness before it ends the
// episode with no debt. A zero or past graceUntil raises it at once, as reset
// does.
func (t *helperLivenessTracker) resetWithGrace(gen uint64, now time.Time, inheritNotReady bool, graceUntil time.Time) {
	t.resetWithGraceReason(gen, now, inheritNotReady, graceUntil, "", "")
}

func (t *helperLivenessTracker) resetWithGraceReason(gen uint64, now time.Time, inheritNotReady bool, graceUntil time.Time, inheritedReason, inheritedLog string) {
	t.mu.Lock()
	defer t.unlockAndFlush()
	t.gen = gen
	t.retired = false
	t.statusClock.Store(&helperStatusClock{gen: gen, startedAt: now})
	t.lastAnswer = now
	t.silentTrips = 0
	t.silentSince = time.Time{}
	t.hbOldest, t.hbOldestIdx, t.frozenStreak, t.lastStatusAt = 0, -1, 0, time.Time{}
	t.rxPollWorkers = nil
	t.rxStallOldest, t.rxStallIdx, t.rxStallEpoch, t.rxStallStreak = 0, -1, 0, 0
	t.inherited = inheritNotReady
	t.forwardingReadySeen = false
	t.suspected = inheritNotReady
	t.suspectedSince = time.Time{}
	t.reason = ""
	t.graceUntil = time.Time{}
	if inheritNotReady && graceUntil.After(now) {
		t.suspected = false
		t.graceUntil = graceUntil
		t.pendingLogs = append(t.pendingLogs, trackerLog{warn: true,
			msg:  "userspace: helper restarted after an unexpected exit; keeping the RGs locally while it becomes forwarding-ready, up to the restart grace (#18791)",
			args: []any{"generation", gen, "grace_left", graceUntil.Sub(now).Round(10 * time.Millisecond).String()}})
	} else if inheritNotReady {
		t.suspectedSince = now
		if inheritedReason == "" {
			inheritedReason = "first helper generation after an unexpected exit, not yet forwarding-ready and healthy"
		}
		if inheritedLog == "" {
			inheritedLog = "userspace: helper restarted after an unexpected exit; holding election debt until it is forwarding-ready and healthy (#18697)"
		}
		t.reason = inheritedReason
		t.pendingLogs = append(t.pendingLogs, trackerLog{warn: true,
			msg:  inheritedLog,
			args: []any{"generation", gen}})
	}
	t.healthySince, t.healthyTrips = time.Time{}, 0
}

// retire ends the generation at an intentional stop (stopLocked). Evidence
// recorded against the stopped process must not keep accruing: a stop-to-
// respawn longer than the demote span would otherwise turn a planned restart
// into a wedge verdict (#18704 review). The suspected verdict is dropped too,
// which matches F2 for an intentional stop: the transit gate then leaves the
// arm bit exactly as it is.
func (t *helperLivenessTracker) retire() {
	t.retireGeneration(false)
}

// retireAfterFailedCrashRetry ends a retry generation whose readiness wait
// failed, while retaining an inherited unexpected-exit episode that has not
// proved forwarding-ready. The next retry needs that verdict even though the
// failed process's generation-local evidence is retired.
func (t *helperLivenessTracker) retireAfterFailedCrashRetry() bool {
	return t.retireGeneration(true)
}

func (t *helperLivenessTracker) retireGeneration(keepInherited bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	preserveInherited := keepInherited && t.inherited && !t.forwardingReadySeen
	t.retired = true
	t.statusClock.Store(nil)
	t.lastAnswer = time.Time{} // no live generation: the answer age is undefined, not growing
	t.silentSince, t.silentTrips = time.Time{}, 0
	t.hbOldest, t.hbOldestIdx, t.frozenStreak = 0, -1, 0
	t.rxPollWorkers = nil
	t.rxStallOldest, t.rxStallIdx, t.rxStallEpoch, t.rxStallStreak = 0, -1, 0, 0
	if !preserveInherited {
		t.suspected, t.inherited = false, false
		t.graceUntil = time.Time{}
	}
	t.healthySince, t.healthyTrips = time.Time{}, 0
	return preserveInherited
}

func (t *helperLivenessTracker) generation() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.gen
}

// resetWorkerRXPollTracking clears per-worker RX-poll epoch baselines and
// stall streaks after an in-place worker teardown or rebind (stop_workers /
// rebind) where the worker count may remain unchanged (#19032).
func (t *helperLivenessTracker) resetWorkerRXPollTracking() {
	t.mu.Lock()
	t.rxPollWorkers = nil
	t.rxStallOldest, t.rxStallIdx, t.rxStallEpoch, t.rxStallStreak = 0, -1, 0, 0
	t.mu.Unlock()
}

// noteRGActivate records an update_ha_state; kills wait out helperWedgeRGGrace
// after it, so a failover's own control-socket load is never a restart.
func (t *helperLivenessTracker) noteRGActivate(now time.Time) {
	t.mu.Lock()
	t.lastRGActivate = now
	t.mu.Unlock()
}

// noteAnswered records a round trip the helper answered, ended at end.
func (t *helperLivenessTracker) noteAnswered(gen uint64, end time.Time) {
	t.mu.Lock()
	defer t.unlockAndFlush()
	if gen != t.gen || t.retired {
		return
	}
	t.lastAnswer = end
	t.silentSince = time.Time{}
	t.silentTrips = 0
	// #19032: non-status RPC answers must not pre-arm clear hysteresis while a
	// worker is still frozen or RX-stalled; hysteresis begins only once status
	// confirms the worker recovered.
	if t.frozenWorkerLocked() < 0 && t.rxStalledWorkerLocked() < 0 {
		if t.healthySince.IsZero() {
			t.healthySince = end
		}
		t.healthyTrips++
	}
	t.evaluateLocked(end)
}

// noteSilent records a round trip that got no answer, started at start.
func (t *helperLivenessTracker) noteSilent(gen uint64, start, end time.Time) {
	t.mu.Lock()
	defer t.unlockAndFlush()
	if gen != t.gen || t.retired {
		return
	}
	if t.silentSince.IsZero() {
		t.silentSince = start
	}
	t.silentTrips++
	t.healthySince, t.healthyTrips = time.Time{}, 0
	t.evaluateLocked(end)
}

// noteRoundTrip classifies one control round trip and records it.
func (t *helperLivenessTracker) noteRoundTrip(gen uint64, start, end time.Time, err error, receivedBytes bool) {
	switch answered, silent := classifyControlRoundTrip(err, receivedBytes); {
	case answered:
		t.noteAnswered(gen, end)
	case silent:
		t.noteSilent(gen, start, end)
	}
}

// noteStatus records an answered status and its worker heartbeats. A raw
// ForwardingArmed report does not prove dataplane forwarding readiness.
func (t *helperLivenessTracker) noteStatus(gen uint64, now time.Time, heartbeats []time.Time, forwardingArmed bool) {
	t.noteStatusWithRXEpochs(gen, now, heartbeats, nil, forwardingArmed)
}

// noteStatusWithRXEpochs records an answered status, its worker heartbeats,
// and (when published by the helper) its per-worker RX-poll progress epochs
// (#19032). Older helpers omit rxPollEpochs (empty/nil); RX-stall tracking
// stays dormant in that case.
func (t *helperLivenessTracker) noteStatusWithRXEpochs(gen uint64, now time.Time, heartbeats []time.Time, rxPollEpochs []uint64, forwardingArmed bool) {
	t.mu.Lock()
	defer t.unlockAndFlush()
	if gen != t.gen || t.retired {
		return
	}
	// Raw ForwardingArmed is not enough to end the inherited exit episode:
	// applyHelperStatusLocked records readiness only after ctrl.Enabled=1 is
	// written, XSK liveness is proven, and all addressable rows are BPF READY.
	t.lastStatusAt = now
	t.hbOldest, t.hbOldestIdx = 0, -1
	// Worker heartbeats only mean "this worker is looping" while forwarding
	// is armed; a disarmed or not-yet-armed helper parks its workers.
	if forwardingArmed {
		for i, hb := range heartbeats {
			if hb.IsZero() {
				continue // not yet published
			}
			// A heartbeat ahead of the status time is a torn conversion;
			// it is no evidence of a freeze (fwdstatus treats it as not
			// healthy for its own display, which is the fail-closed choice
			// THERE; here the fail-closed choice is not to demote on it).
			if age := now.Sub(hb); age > t.hbOldest {
				t.hbOldest, t.hbOldestIdx = age, i
			}
		}
	}
	if t.hbOldest >= helperWorkerFrozenAfter {
		t.frozenStreak++
	} else {
		t.frozenStreak = 0
	}

	// #19032: per-worker RX-poll progress tracking. Disarmed workers are parked
	// and legacy helpers omit worker_rx_poll_epochs — both reset stall state.
	if !forwardingArmed || len(rxPollEpochs) == 0 {
		t.rxPollWorkers = nil
		t.rxStallOldest, t.rxStallIdx, t.rxStallEpoch, t.rxStallStreak = 0, -1, 0, 0
	} else {
		if len(t.rxPollWorkers) != len(rxPollEpochs) {
			t.rxPollWorkers = make([]workerRXPollTrack, len(rxPollEpochs))
		}
		t.rxStallOldest, t.rxStallIdx, t.rxStallEpoch = 0, -1, 0
		for i, epoch := range rxPollEpochs {
			if i < len(heartbeats) && heartbeats[i].IsZero() {
				// Worker has not yet published a heartbeat; reset its baseline.
				t.rxPollWorkers[i] = workerRXPollTrack{}
				continue
			}
			w := &t.rxPollWorkers[i]
			if !w.initialized || epoch != w.lastEpoch {
				w.initialized = true
				w.lastEpoch = epoch
				w.stalledSince = now
				continue
			}
			if age := now.Sub(w.stalledSince); age > t.rxStallOldest {
				t.rxStallOldest, t.rxStallIdx, t.rxStallEpoch = age, i, epoch
			}
		}
		if t.rxStallOldest >= helperWorkerFrozenAfter {
			t.rxStallStreak++
		} else {
			t.rxStallStreak = 0
		}
	}

	if t.frozenWorkerLocked() >= 0 || t.rxStalledWorkerLocked() >= 0 {
		t.healthySince, t.healthyTrips = time.Time{}, 0
	}
	t.evaluateLocked(now)
}

// noteAnsweredStatus records the status-specific poll-answer clock. It is
// called by statusLoop for successful and answered-but-undecodable replies
// before acquiring Manager.mu or passing the #16653 publication fence. It does
// not advance cache-publication freshness (#19492).
func (t *helperLivenessTracker) noteAnsweredStatus(gen uint64, at time.Time) {
	clock := t.statusClock.Load()
	if clock == nil || clock.gen != gen {
		return
	}
	clock.answeredAt.Store(int64(at.Sub(clock.startedAt)))
	clock.answered.Store(true)
}

// notePublishedStatus records the cache-publication freshness clock when a
// decoded helper status is actually published into Manager.lastStatus /
// helperStatusView (#19492). Answered-but-unapplied polls (errStatusDecode,
// #16653-fenced replies, or status-apply failures that fail userspace_ctrl
// closed) do not call this, so a frozen cached status ages to STALE on
// schedule even while statusAnswerAge remains fresh.
func (t *helperLivenessTracker) notePublishedStatus(gen uint64, at time.Time) {
	clock := t.statusClock.Load()
	if clock == nil || clock.gen != gen {
		return
	}
	clock.publishedAt.Store(int64(at.Sub(clock.startedAt)))
	clock.published.Store(true)
}

// clearPublishedStatus drops the cache-publication anchor when cached status
// is cleared without retiring the generation (#19492).
func (t *helperLivenessTracker) clearPublishedStatus(gen uint64) {
	clock := t.statusClock.Load()
	if clock == nil || clock.gen != gen {
		return
	}
	clock.published.Store(false)
}

// noteAppliedForwardingReady records that an armed status has passed all
// dataplane-forwarding gates at apply time: ctrl.Enabled=1 was written,
// XSK liveness was proven, and each live binding was BPF-ready. The inherited
// healthy hysteresis starts here, not when the helper merely reports armed.
func (t *helperLivenessTracker) noteAppliedForwardingReady(gen uint64, now time.Time) bool {
	t.mu.Lock()
	defer t.unlockAndFlush()
	if gen != t.gen || t.retired {
		return false
	}
	if !t.forwardingReadySeen {
		t.forwardingReadySeen = true
		if t.inherited {
			t.healthySince, t.healthyTrips = now, 0
		}
	}
	t.evaluateLocked(now)
	return true
}

// helperWorkerFrozenAfter is how old a worker heartbeat may be at an answered
// status before the worker counts as frozen. A var only so a cell can shrink
// it; production never changes it.
var helperWorkerFrozenAfter = 10 * time.Second

// helperWorkerFrozenStatuses is how many consecutive answered statuses must
// show a worker heartbeat at least helperWorkerFrozenAfter old.
const helperWorkerFrozenStatuses = 2

// frozenWorkerLocked returns the index of the worker whose heartbeat was at
// least helperWorkerFrozenAfter old at the latest answered status, confirmed
// by helperWorkerFrozenStatuses consecutive statuses, or -1.
func (t *helperLivenessTracker) frozenWorkerLocked() int {
	if t.frozenStreak < helperWorkerFrozenStatuses {
		return -1
	}
	return t.hbOldestIdx
}

// rxStalledWorkerLocked returns the index of the worker whose RX-poll progress
// epoch has not advanced for at least helperWorkerFrozenAfter across
// helperWorkerFrozenStatuses consecutive answered statuses (#19032), or -1.
func (t *helperLivenessTracker) rxStalledWorkerLocked() int {
	if t.rxStallStreak < helperWorkerFrozenStatuses {
		return -1
	}
	return t.rxStallIdx
}

func (t *helperLivenessTracker) silenceSpanLocked(now time.Time) time.Duration {
	if t.silentSince.IsZero() || t.silentTrips < helperWedgeMinSilentTrips {
		return 0
	}
	return now.Sub(t.silentSince)
}

// evaluateLocked raises or clears the suspected verdict. The raise and the
// clear are state transitions and are logged once each, naming the input, so
// an operator can tell this debt from a kernel or fence arm failure (the debt
// itself lands on the shared dataplane-arm monitor).
func (t *helperLivenessTracker) evaluateLocked(now time.Time) {
	t.evaluateExitGraceLocked(now)
	reason := ""
	if span := t.silenceSpanLocked(now); span >= helperWedgeDemoteSpan {
		reason = fmt.Sprintf("no control request answered for %s over %d round trips", span.Round(100*time.Millisecond), t.silentTrips)
	} else if i := t.frozenWorkerLocked(); i >= 0 {
		reason = fmt.Sprintf("worker %d heartbeat %s old", i, t.hbOldest.Round(100*time.Millisecond))
	} else if i := t.rxStalledWorkerLocked(); i >= 0 {
		reason = fmt.Sprintf("worker %d rx poll epoch stalled at %d for %s (heartbeat fresh)", i, t.rxStallEpoch, t.rxStallOldest.Round(100*time.Millisecond))
	}
	if reason != "" {
		if !t.suspected {
			t.suspected = true
			t.suspectedSince = now
			t.reason = reason
			t.pendingLogs = append(t.pendingLogs, trackerLog{warn: true,
				msg:  "userspace: helper looks wedged; raising election debt so a healthy peer takes the data RGs (#18685)",
				args: []any{"reason", reason, "generation", t.gen}})
		}
		return
	}
	if !t.suspected {
		return
	}
	if t.inherited && !t.forwardingReadySeen {
		return
	}
	if !t.silentSince.IsZero() || t.healthySince.IsZero() {
		return
	}
	if now.Sub(t.healthySince) >= helperWedgeClearAfter && t.healthyTrips >= helperWedgeClearTrips {
		t.pendingLogs = append(t.pendingLogs, trackerLog{
			msg: "userspace: helper healthy again; clearing the wedge election debt (#18685)",
			args: []any{"was", t.reason, "raised_for", now.Sub(t.suspectedSince).Round(time.Second).String(),
				"generation", t.gen}})
		t.suspected = false
		t.inherited = false
		t.reason = ""
	}
}

// wedgeSuspected reports the suspected verdict, re-evaluated at now so a
// silence that is not followed by another round trip still ages into it.
func (t *helperLivenessTracker) wedgeSuspected(now time.Time) bool {
	t.mu.Lock()
	defer t.unlockAndFlush()
	t.evaluateLocked(now)
	return t.suspected
}

// killDue reports whether the generation has answered nothing for
// helperWedgeMinSpan, or kept a worker frozen for helperWorkerFrozenKillAfter,
// outside the RG-activation grace. The duration returned is the longer of the
// two, for the log line.
func (t *helperLivenessTracker) killDue(now time.Time) (bool, time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	span := t.silenceSpanLocked(now)
	frozen := time.Duration(0)
	if t.frozenWorkerLocked() >= 0 {
		frozen = t.hbOldest
	}
	if t.rxStalledWorkerLocked() >= 0 && t.rxStallOldest > frozen {
		frozen = t.rxStallOldest
	}
	if span < helperWedgeMinSpan && frozen < helperWorkerFrozenKillAfter {
		return false, max(span, frozen)
	}
	span = max(span, frozen)
	if !t.lastRGActivate.IsZero() && now.Sub(t.lastRGActivate) < helperWedgeRGGrace {
		return false, span
	}
	return true, span
}

// killReason names what made the kill due, for the kill log line.
func (t *helperLivenessTracker) killReason(now time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if span := t.silenceSpanLocked(now); span >= helperWedgeMinSpan {
		return fmt.Sprintf("no control request answered for %s over %d round trips", span.Round(time.Second), t.silentTrips)
	}
	hbIdx := t.frozenWorkerLocked()
	hbDue := hbIdx >= 0 && t.hbOldest >= helperWorkerFrozenKillAfter
	rxIdx := t.rxStalledWorkerLocked()
	rxDue := rxIdx >= 0 && t.rxStallOldest >= helperWorkerFrozenKillAfter
	switch {
	case hbDue && rxDue:
		if t.rxStallOldest > t.hbOldest {
			return fmt.Sprintf("worker %d rx poll epoch stalled at %d for %s (heartbeat fresh)", rxIdx, t.rxStallEpoch, t.rxStallOldest.Round(time.Second))
		}
		return fmt.Sprintf("worker %d heartbeat %s old", hbIdx, t.hbOldest.Round(time.Second))
	case hbDue:
		return fmt.Sprintf("worker %d heartbeat %s old", hbIdx, t.hbOldest.Round(time.Second))
	case rxDue:
		return fmt.Sprintf("worker %d rx poll epoch stalled at %d for %s (heartbeat fresh)", rxIdx, t.rxStallEpoch, t.rxStallOldest.Round(time.Second))
	}
	return "unknown"
}

// answerAge is the time since the generation's last answered round trip. It
// is negative when there is no live generation (none started yet, or one
// retired by an intentional stop), so the metric can say "undefined" rather
// than read 0 as if the helper had just answered.
func (t *helperLivenessTracker) answerAge(now time.Time) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lastAnswer.IsZero() || t.retired {
		return -1
	}
	return now.Sub(t.lastAnswer)
}

// statusAnswerAge is the age of the most recent status poll answered by this
// generation (decoded or errStatusDecode). If it has not answered a status
// poll yet, a published cached status uses the generation-start time as its
// conservative freshness anchor.
func (t *helperLivenessTracker) statusAnswerAge(now time.Time, hasCachedStatus bool) time.Duration {
	clock := t.statusClock.Load()
	if clock == nil {
		return -1
	}
	elapsedSinceStart := now.Sub(clock.startedAt)
	var age time.Duration
	if clock.answered.Load() {
		age = elapsedSinceStart - time.Duration(clock.answeredAt.Load())
	} else if !hasCachedStatus {
		return -1
	} else {
		age = elapsedSinceStart
	}
	// A concurrent noteAnsweredStatus or reset with a newer timestamp than the
	// caller's sampled now must clamp to 0 rather than returning a negative
	// duration that collides with the <0 undefined sentinel (#19492).
	if age < 0 {
		return 0
	}
	return age
}

// statusPublishAge is the age of the cached helper status currently served by
// Status()/CachedStatus()/metrics (#19492). With no cached status or no live
// generation it is undefined (-1). Before the first full publication via
// recordHelperStatusLocked (e.g. startup ping cached via setLastStatusLocked),
// generation-start time is used as the conservative freshness anchor (#18689).
func (t *helperLivenessTracker) statusPublishAge(now time.Time, hasCachedStatus bool) time.Duration {
	if !hasCachedStatus {
		return -1
	}
	clock := t.statusClock.Load()
	if clock == nil {
		return -1
	}
	elapsedSinceStart := now.Sub(clock.startedAt)
	age := elapsedSinceStart
	if clock.published.Load() {
		age = elapsedSinceStart - time.Duration(clock.publishedAt.Load())
	}
	// Clamp concurrent-timestamp skew to 0 so a defined cache age never
	// collides with the <0 undefined sentinel (#19492).
	if age < 0 {
		return 0
	}
	return age
}

// classifyControlRoundTrip maps a requestDetailedAtSocket outcome onto the
// tracker, in the same order requestDetailedAtSocket classifies its own errors
// (#18293):
//   - answered: the helper replied (success or in-band refusal);
//   - neither: the request was provably never sent (encode, size, no socket
//     configured);
//   - silent: a deadline expiry or an EOF, EVEN after a partial prefix: a
//     helper that wrote "{" and stalled has not answered;
//   - neither: any other failure after bytes arrived (an undecodable or
//     over-cap reply: the helper answered);
//   - silent: everything else, the same conservative rule #9651 used (a full
//     backlog, a reset, a refused connect).
func classifyControlRoundTrip(err error, receivedBytes bool) (answered, silent bool) {
	if err == nil || errors.Is(err, errHelperRejected) || errors.Is(err, errHelperPostTeardown) {
		return true, false
	}
	var unsent *knownUnsentError
	if errors.As(err, &unsent) {
		return false, false
	}
	if isStatusReadTimeout(err) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false, true
	}
	if receivedBytes || errors.Is(err, errStatusDecode) {
		return false, false
	}
	return false, true
}

// HelperWedgeSuspected reports whether the current helper looks wedged or not
// forwarding (#18685), or is the first generation after an unexpected exit and
// has not become forwarding-ready and healthy (#18697). It never takes m.mu.
func (m *Manager) HelperWedgeSuspected() bool {
	if m == nil {
		return false
	}
	return m.liveTrack.wedgeSuspected(time.Now())
}

// HelperElectionNotReady reports that this node's helper must not hold the RGs
// at full weight (#18697, #18685): it exited unexpectedly and has not come back,
// or it is back but not yet forwarding-ready and healthy, or it is running but
// wedged.
// An intentional stop or respawn (a plan-key change, an operator stop) is NOT
// reported: that keeps the F2 rule, so a config commit does not move the RGs.
// It never takes m.mu, so the daemon's transit tick can read it while a caller
// is blocked in a control round trip holding m.mu.
func (m *Manager) HelperElectionNotReady() bool {
	if m == nil {
		return false
	}
	now := time.Now()
	// #18791: inside the unexpected-exit grace the exit alone raises nothing;
	// the replacement may still become forwarding-ready in time. The wedge
	// verdict is unchanged.
	// #19267: a failed bring-up after an intentional stop raises debt at once
	// with no grace because bring-up has already failed and transit is closed.
	return m.helperDownBringUpFailed.Load() ||
		(m.helperDownUnexpected.Load() && !m.exitGraceOpen(now)) ||
		m.liveTrack.wedgeSuspected(now)
}

// HelperElectionReason explains HelperElectionNotReady for log lines (#18701).
// Empty when the helper is ready. Never takes m.mu.
func (m *Manager) HelperElectionReason() string {
	if m == nil {
		return ""
	}
	if m.helperDownBringUpFailed.Load() {
		return "helper bring-up failed after intentional stop; replacement not yet forwarding-ready"
	}
	if m.helperDownUnexpected.Load() && !m.exitGraceOpen(time.Now()) {
		if why := m.exitGraceWaiveReason.Load(); why != nil {
			return "helper exited unexpectedly and its replacement has not become forwarding-ready yet (no restart grace: " + *why + ")"
		}
		return "helper exited unexpectedly and its replacement did not become forwarding-ready within the " + helperExitGrace.String() + " restart grace"
	}
	return m.liveTrack.currentReason(time.Now())
}

// HelperControlUnresponsive reports that the helper's control socket is not
// answering: the unexpected-exit or failed-bring-up generation is absent or
// has not answered yet, or control requests have gone unanswered for the
// demote span. An unarmed but responsive replacement still takes the VIP-first
// path without being mistaken for a silent control socket. Never takes m.mu.
func (m *Manager) HelperControlUnresponsive() bool {
	if m == nil {
		return false
	}
	if m.helperDownUnexpected.Load() || m.helperDownBringUpFailed.Load() {
		g := m.helperControlGeneration.Load()
		if g == nil || g.departed.Load() || !g.answered.Load() {
			return true
		}
	}
	return m.liveTrack.controlSilent(time.Now())
}

// controlSilent is the silence half of the verdict on its own.
func (t *helperLivenessTracker) controlSilent(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.silenceSpanLocked(now) >= helperWedgeDemoteSpan
}

// currentReason is the reason for a raised verdict, or "".
func (t *helperLivenessTracker) currentReason(now time.Time) string {
	t.mu.Lock()
	defer t.unlockAndFlush()
	t.evaluateLocked(now)
	if !t.suspected {
		return ""
	}
	return t.reason
}

// HelperAnswerAge is the time since the helper last answered any control
// round trip (#18685), for the status-age gauge.
func (m *Manager) HelperAnswerAge() time.Duration {
	if m == nil {
		return 0
	}
	return m.liveTrack.answerAge(time.Now())
}

// HelperWedgeKills counts helpers the #18685 watchdog killed.
func (m *Manager) HelperWedgeKills() uint64 {
	if m == nil {
		return 0
	}
	return m.liveTrack.kills.Load()
}

// watchHelperLiveness is the per-generation watchdog. It runs until the
// generation exits and kills the generation's own process once killDue holds.
// It takes neither m.mu nor controlReqMu, so a caller blocked in a round trip
// while holding m.mu cannot delay it.
func (m *Manager) watchHelperLiveness(g *helperGeneration, tick time.Duration) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-g.exited:
			return
		case now := <-ticker.C:
			if m.liveTrack.generation() != g.gen {
				return
			}
			due, span := m.liveTrack.killDue(now)
			if !due {
				continue
			}
			if g.cmd == nil || g.cmd.Process == nil {
				return
			}
			if m.wedgeKilledGen.Swap(g.gen+1) == g.gen+1 {
				return // the status-loop path already killed this generation
			}
			m.liveTrack.kills.Add(1)
			slog.Error("userspace dataplane helper is wedged; killing it so the supervisor fails closed and restarts it (#18685)",
				"reason", m.liveTrack.killReason(now), "for", span.Round(time.Second).String(),
				"pid", g.cmd.Process.Pid, "generation", g.gen)
			_ = g.cmd.Process.Kill()
			return
		}
	}
}
