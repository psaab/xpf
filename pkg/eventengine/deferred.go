package eventengine

import (
	"log/slog"
	"sort"
	"time"
)

// deferred.go — DEFERRED REPLAY WORKER & GLOBAL-BUDGET DRAIN (#15021, #19382).
//
// Owns the parked cooldown/budget deferral maps, the single deferredWorker
// wake loop (#16658, #17727), and bounded cursor-rotated budget draining
// (#19382).
//
// LOCK ORDER (must stay consistent with engine.go, evaluate.go, and queue.go):
//   - deferredWorker / drainDeferred take pendingMu -> {e.mu, budgetMu}.
//   - Budget drain unlocks pendingMu BEFORE calling enqueue (enqueueMu) or
//     releaseEdgeLatch (e.mu).
//   - enqueue / supersede (under enqueueMu, queue.go) NEVER acquire pendingMu
//     or e.mu; in-flight budget-replay accounting (pending.budgetInFlight) is
//     atomic and wakes deferredWorker via the non-blocking pendingWake channel.

func (e *Engine) startDeferredWorker() {
	e.deferredOnce.Do(func() {
		e.deferredWorkerWG.Add(1)
		go e.deferredWorker()
	})
}

// deferredWorker replays parked budget/cooldown actions (#15021).
//
// The wake time is recomputed from CURRENT parked state on every
// iteration (#16658): the minimum over the cooldown anchors of the
// cooldown holds actually in the map plus the budget wake state when
// a budget hold is present. It is never seeded from the previous
// iteration's stored wakeAt — that value survived a full drain, lay in
// the past on the next iteration, clamped the timer delay to zero, and
// spun the worker (taking pendingMu+e.mu on every pass via
// drainDeferred) for the rest of the daemon's life. With both maps
// empty, wake stays zero, pending.wakeAt is stored zero, and no timer
// is armed at all: the worker blocks on pendingWake/stopCh until the
// next park nudges it.
func (e *Engine) deferredWorker() {
	defer e.deferredWorkerWG.Done()
	for {
		e.pendingMu.Lock()
		now := e.now()
		var wake time.Time
		for _, de := range e.pending.cooldown {
			e.mu.Lock()
			rt := e.runtime[de.action.policyName]
			var anchor time.Time
			if rt != nil {
				anchor = rt.lastTrigger()
			}
			e.mu.Unlock()
			if !anchor.IsZero() {
				cand := anchor.Add(policyCooldown)
				if wake.IsZero() || cand.Before(wake) {
					wake = cand
				}
			}
		}
		if len(e.pending.budget) > 0 {
			// Prefer the test override so a deferred budget hold wakes
			// when the test asked it to, mirroring deferBudget's use
			// of the same seam; production computes the wake from the
			// rolling budget ring minus in-flight budget replays.
			if e.budgetWakeAtFn != nil {
				if cand := e.budgetWakeAtFn(now); wake.IsZero() || cand.Before(wake) {
					wake = cand
				}
			} else if cand, ok := e.budgetWakeLocked(now); ok {
				if wake.IsZero() || cand.Before(wake) {
					wake = cand
				}
			}
		}
		e.pending.wakeAt = wake
		e.pendingMu.Unlock()
		var timerC <-chan time.Time
		var stopTimer func() bool
		if !wake.IsZero() {
			// Real-time timer: with an injected fake clock, still wake
			// periodically (bounded) so tests advancing the fake clock see
			// the replay; production clocks coincide.
			d := wake.Sub(now)
			if d < 0 {
				d = 0
			}
			if e.nowFn != nil {
				if d > 20*time.Millisecond {
					d = 20 * time.Millisecond
				}
			} else if d > globalActionBudgetWindow {
				d = globalActionBudgetWindow
			}
			timerC, stopTimer = e.newRetryTimer(d)
		}
		select {
		case <-e.stopCh:
			if stopTimer != nil {
				stopTimer()
			}
			return
		case <-e.pendingWake:
			if stopTimer != nil {
				stopTimer()
			}
			e.drainDeferred()
		case <-timerC:
			e.drainDeferred()
		}
		if stopTimer != nil {
			stopTimer()
		}
	}
}

// budgetWakeLocked computes the next wake time for parked budget actions at now.
// When at least one free slot is unclaimed by in-flight budget replays
// (freeSlots > inFlight), it returns (now, true) so deferredWorker immediately
// runs another drain pass without waiting for a new external nudge (#17727,
// #19382). When all currently free slots are already spoken for by in-flight
// replays:
//   - if committed slots exist in the rolling ring, it returns the oldest slot
//     expiry so the worker wakes when the next slot ages out;
//   - if the rolling ring is empty (e.g. all 4 slots just expired and 4
//     replays are committing right now), it returns (zero, false) so the worker
//     blocks on pendingWake with zero timer spin; each in-flight replay nudges
//     pendingWake via finishBudgetReplays when it completes (#19382).
func (e *Engine) budgetWakeLocked(now time.Time) (time.Time, bool) {
	e.budgetMu.Lock()
	e.pruneGlobalBudgetLocked(now)
	freeSlots := globalActionBudget - e.budgetCount
	inFlight := int(e.pending.budgetInFlight.Load())
	var exp time.Time
	hasOldest := e.budgetCount > 0
	if hasOldest {
		exp = e.budgetTimes[e.budgetStart].Add(globalActionBudgetWindow)
	}
	e.budgetMu.Unlock()

	if freeSlots > inFlight {
		return now, true
	}
	if hasOldest {
		return exp, true
	}
	return time.Time{}, false
}

func (e *Engine) oldestBudgetExpiryLocked(now time.Time) (time.Time, bool) {
	e.budgetMu.Lock()
	defer e.budgetMu.Unlock()
	e.pruneGlobalBudgetLocked(now)
	if e.budgetCount == 0 {
		return time.Time{}, false
	}
	return e.budgetTimes[e.budgetStart].Add(globalActionBudgetWindow), true
}

func (e *Engine) wakeAtLocked() time.Time {
	e.pendingMu.Lock()
	defer e.pendingMu.Unlock()
	return e.pending.wakeAt
}

func (e *Engine) nudgePending() {
	select {
	case e.pendingWake <- struct{}{}:
	default:
	}
}

// finishBudgetReplays releases n in-flight budget-replay slot claims and nudges
// deferredWorker so remaining parked budget actions either claim an unspent
// slot immediately (when the replay dropped stale, skipped no-change, failed,
// or was evicted) or re-arm against the newly recorded slot expiry (#19382).
// Lock-free: safe to call after enqueueMu.Unlock() or from runAction defer.
func (e *Engine) finishBudgetReplays(n int64) {
	if n <= 0 {
		return
	}
	e.pending.budgetInFlight.Add(-n)
	e.nudgePending()
}

func (e *Engine) drainDeferred() {
	for {
		drained := false
		e.pendingMu.Lock()
		e.mu.Lock()
		now := e.now()
		// Cooldown first.
		for key, de := range e.pending.cooldown {
			rt := e.runtime[de.action.policyName]
			var anchor time.Time
			if rt != nil {
				anchor = rt.lastTrigger()
			}
			if anchor.IsZero() || now.Sub(anchor) >= policyCooldown {
				delete(e.pending.cooldown, key)
				if rt != nil {
					delete(rt.suppressedDirection, de.evName)
				}
				e.counters.pendingDeferred.Add(-1)
				// #16848 (R3-F16-01): replay the crossing verdict
				// recorded at park time; do NOT re-decide it with
				// withinMatches at drain time. A genuine crossing
				// parked early in the cooldown with a `within`
				// window shorter than the 30 s cooldown decayed
				// below its trigger-on threshold before the drain
				// and was silently discarded (#16848). But while
				// events windowed during parking preserve a trigger-until
				// ceiling (#16641), a recorded crossing cannot replay
				// once the live window has crossed that ceiling (#17708).
				// The drain preserves the recorded verdict except for
				// that upper-bound check; synthetic edges with no
				// recorded verdict (hasMatched=false, test-only) keep the
				// full #15945 live-window re-check.
				replay := false
				if rt != nil && e.semRev[de.action.policyName] == de.action.semRev {
					if pol := e.policyByNameLocked(de.action.policyName); pol != nil {
						if de.hasMatched {
							replay = de.matched && e.withinUntilCeilingsMatch(pol, rt, de.evName, now)
						} else {
							replay = e.withinMatches(pol, rt, de.evName, now)
						}
					}
				}
				e.mu.Unlock()
				drained = true
				if replay {
					if !e.enqueue(de.action) {
						e.releaseEdgeLatch(de.action.policyName, de.action.event, de.action.semRev)
					} else if de.triggers {
						e.mu.Lock()
						// Only latch the generation that authorized the
						// action; a redefined successor owns its own latch.
						if e.semRev[de.action.policyName] == de.action.semRev {
							if rt2 := e.runtime[de.action.policyName]; rt2 != nil {
								if rt2.onLatched == nil {
									rt2.onLatched = make(map[string]bool)
								}
								rt2.onLatched[de.evName] = true
							}
						}
						e.mu.Unlock()
					}
				}
				e.mu.Lock()
			}
		}
		e.mu.Unlock()
		e.pendingMu.Unlock()

		if e.drainBudgetDeferred() {
			drained = true
		}
		if !drained {
			break
		}
	}
}

// drainBudgetDeferred releases at most (available budget slots - in-flight
// budget replays) parked actions from e.pending.budget, rotated from
// e.budgetCursor so fairness matches HandleEvent (#10871, #19382).
//
// Selecting, popping, and incrementing pending.budgetInFlight all happen under
// pendingMu so concurrent drainDeferred callers (deferredWorker + tests) cannot
// over-release past the free slot count. Enqueue runs after pendingMu is
// dropped, preserving the lock-order invariant.
func (e *Engine) drainBudgetDeferred() bool {
	e.pendingMu.Lock()
	hasBudget := len(e.pending.budget) > 0
	e.pendingMu.Unlock()
	if !hasBudget {
		return false
	}
	if e.budgetSlotAvailableFn != nil && !e.budgetSlotAvailableFn() {
		return false
	}

	e.pendingMu.Lock()
	select {
	case <-e.stopCh:
		e.pendingMu.Unlock()
		return false
	default:
	}
	// Discard entries whose policy was removed or redefined (e.g. caught in
	// Apply's unlock-before-purge window) before claiming any budget slot,
	// matching cooldown drain's revision check (#19382).
	e.mu.Lock()
	var purged int64
	for key, a := range e.pending.budget {
		if rev, ok := e.semRev[a.policyName]; !ok || rev != a.semRev {
			delete(e.pending.budget, key)
			purged++
		}
	}
	e.mu.Unlock()
	if purged > 0 {
		e.counters.pendingDeferred.Add(-purged)
	}
	if len(e.pending.budget) == 0 {
		e.pendingMu.Unlock()
		return false
	}

	// Read budgetCount and atomic budgetInFlight together under budgetMu so
	// the snapshot is totally ordered against reserveGlobalCommit() +
	// finishBudgetReplays(), preventing over-release when a replay commits
	// and releases its claim concurrently (#19382).
	e.budgetMu.Lock()
	e.pruneGlobalBudgetLocked(e.now())
	avail := globalActionBudget - e.budgetCount
	inFlight := int(e.pending.budgetInFlight.Load())
	cursor := e.budgetCursor
	e.budgetMu.Unlock()
	if e.budgetSlotAvailableFn != nil && avail == 0 {
		avail = 1
	}
	limit := avail - inFlight
	if limit <= 0 {
		e.pendingMu.Unlock()
		return false
	}

	type cand struct {
		key string
		a   plannedAction
	}
	cands := make([]cand, 0, len(e.pending.budget))
	for key, a := range e.pending.budget {
		cands = append(cands, cand{key, a})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].a.policyOrder != cands[j].a.policyOrder {
			return cands[i].a.policyOrder < cands[j].a.policyOrder
		}
		return cands[i].key < cands[j].key
	})
	start := 0
	for i, c := range cands {
		if c.a.policyOrder >= cursor {
			start = i
			break
		}
	}
	n := limit
	if n > len(cands) {
		n = len(cands)
	}
	release := make([]plannedAction, 0, n)
	for offset := range n {
		c := cands[(start+offset)%len(cands)]
		cur := e.pending.budget[c.key]
		delete(e.pending.budget, c.key)
		cur.budgetReplay = true
		release = append(release, cur)
	}
	e.counters.pendingDeferred.Add(-int64(len(release)))
	e.pending.budgetInFlight.Add(int64(len(release)))
	e.pendingMu.Unlock()

	enqueued := 0
	for _, cur := range release {
		if e.enqueue(cur) {
			enqueued++
			continue
		}
		e.finishBudgetReplays(1)
		select {
		case <-e.stopCh:
			e.counters.droppedShutdown.Add(1)
		default:
			e.releaseEdgeLatch(cur.policyName, cur.event, cur.semRev)
		}
	}
	return enqueued > 0
}

func (e *Engine) dropGlobalBudget(a plannedAction) {
	e.counters.droppedGlobalBudget.Add(1)
	e.releaseEdgeLatch(a.policyName, a.event, a.semRev)
}

// deferBudget parks a pre-commit budget-denied action until the oldest slot
// expires (#15021, #19382). Returns false if already parked for this policy.
// The stored wakeAt is only a hint of this hold's expiry for
// wakeAtLocked observers; deferredWorker recomputes the real wake from
// current parked state each iteration and overwrites it (#16658), so a
// stale hint can never seed a zero-length timer after the hold drains.
func (e *Engine) deferBudget(a plannedAction) bool {
	a.budgetReplay = false
	e.pendingMu.Lock()
	replacingStale := false
	if existing, ok := e.pending.budget[a.policyName]; ok {
		// #17709 parity: during Apply's unlock-before-purge window, a
		// successor generation's budget denial may arrive before Apply purges
		// the predecessor's entry. Replace the stale predecessor cleanly
		// without double-counting pendingDeferred; reject duplicates within
		// the same live revision.
		e.mu.Lock()
		liveRev, live := e.semRev[a.policyName]
		e.mu.Unlock()
		if !live || existing.semRev == liveRev || a.semRev != liveRev {
			e.pendingMu.Unlock()
			return false
		}
		replacingStale = true
	}
	if e.budgetWakeAtFn != nil {
		e.pending.wakeAt = e.budgetWakeAtFn(e.now())
	} else if exp, ok := e.oldestBudgetExpiryLocked(e.now()); ok {
		e.pending.wakeAt = exp
	}
	e.pending.budget[a.policyName] = a
	if !replacingStale {
		e.counters.pendingDeferred.Add(1)
	}
	e.counters.deferredBudget.Add(1)
	e.pendingMu.Unlock()
	e.startDeferredWorker()
	e.nudgePending()
	slog.Info("event-options: remediation deferred (global budget)", "policy", a.policyName)
	return true
}
