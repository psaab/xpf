// #19026 / #19064 — the bounded close-permit barrier, split out of
// housekeeping.rs.
//
// A Close delta that cannot take its tuple install permits is a teardown
// barrier: `run_session_housekeeping` retries it before command/control work
// and before `poll_binding` (the #10419 teardown-before-poll order). Before
// #19026 that barrier was unbounded: housekeeping returned "skip the tick" on
// every pass, the loop `continue`d before `poll_binding`, and because the
// heartbeat is stored before housekeeping the worker stayed "healthy" while it
// polled no RX at all. This module owns the bound:
//
// - ONE RX bound per run (R13 N1): a run is the consecutive ticks that skipped
//   RX for a blocked Close, whichever Closes they were. Inside
//   `CLOSE_PERMIT_BARRIER_NS` of the run's start the tick skips RX; only a
//   tick that polls RX ends the run.
// - Cross-run RX share floor (#19064, R13 D8): a hold-debt accumulator with
//   cooldown hysteresis charges `CLOSE_PERMIT_BARRIER_RX_FLOOR_RATIO` ns of RX
//   cooldown debt per 1 ns of held time (3:1 => 75% steady-state RX share on
//   parking runs, and ~73–75% minus clamp quantization on adversarial sub-ms
//   non-parking runs, even when every RX tick queues a fresh blocked Close).
//   Once a run hits the 1 ms bound or hold debt hits
//   `CLOSE_PERMIT_BARRIER_MAX_DEBT_NS`, cooldown stays active and newly blocked
//   Closes park immediately until RX wall time pays down the debt to zero,
//   after which the next blocked episode gets a full 1 ms window.
// - Park at the bound (R13 F1, R1(b)): past it the blocked Close leaves the
//   FIFO for a side slot (`parked`), and the drain continues in the same
//   tick. The deltas behind it (the other Closes, every session's HA
//   open/close, RT_FLOW, the RPC mirror) retire before RX polls, up to the
//   pass budget `CLOSE_PARK_PASS_BUDGET`. Past the budget, the Closes left in
//   the ring wait for a later pass; the deferred overflow suffix waits behind
//   any ring delta older than its watermark, and once every older ring delta
//   has drained or parked (#19064, Codex residual 3) receives a bounded
//   fairness slice (`CLOSE_OVERFLOW_FAIR_SLICE`, capped by ring room so a lost
//   flush race never drops) even when sustained refills keep the ring non-empty.
// - Bounded, per-key FIFO, starvation-free parked retry (#19064, R13-N8 & R14):
//   `ParkedCloseQueue` groups parked Closes by exact `SessionKey` in per-key
//   FIFO `VecDeque`s linked in an intrusive doubly-linked ring of active keys.
//   Each housekeeping pass inspects at most `CLOSE_PARKED_RETRY_BUDGET` entries
//   (independent of total parked count), checking permits first through the
//   zero-allocation read-only `TupleGate::install_claim_would_refuse` pre-check
//   before calling `try_acquire_installs`. Blocked or partially-retired keys
//   rotate to the tail in O(1) with zero hash lookups and zero allocations, so
//   newer arrivals never starve older eligible Closes and same-key Closes
//   strictly preserve FIFO age order even under changing permit availability.
//   A same-tuple reincarnation that overtakes a parked Close is safe: the
//   flush's stale-incarnation fence (`session_delta.rs::close_delta_is_stale_incarnation`)
//   makes the old Close's local teardown id-conditional, and an old Close whose
//   EXACT key now holds the reincarnation skips its HA legs (the binary HA
//   Close carries no id; Codex R16 F1, `close_delta_is_superseded_on_exact_key`).
// - Head-blocked bit (R13 F2/F3): `SessionTable::close_head_blocked` makes
//   the next drain re-test the head's permits with one zero-alloc read-only
//   check instead of a 256-delta drain/requeue, and makes the post-RX
//   export/recovery slices leave the ring alone instead of re-draining it and
//   `continue`ing past the rest of the tick.
// - Park log (R13 F5/F6): one rate-limited line per park naming the blocked
//   tuple and a `TupleGate::probe()` of its holder class.
//
// #19047: while a Close waits across an RX poll (a parked Close, a Close a
// budget exit left in the ring, or a deferred overflow suffix), a packet of
// its tuple can re-materialize a same-id row from the still-published shared
// copy and briefly forward until the Close retires. When the Close takes its
// tuple permits and flushes (`session_delta.rs::flush_session_deltas`), it
// synchronously retires any matching same-id local forward/reverse rows on
// THIS worker (identity-conditional, silent, with NAT/steering/flow-cache
// cleanup and same-id Open/Update cancellation), so the re-materialized row
// never outlives its Close and any replacement incarnation stays untouched.

use super::*;

/// #19026: the longest one worker may withhold its RX poll for blocked
/// Closes, per run of held ticks (R13 N1). 1 ms matches the idle path's own
/// `INTERRUPT_POLL_TIMEOUT_MS` block: short enough that a permit that never
/// returns costs one tuple's teardown ordering, never the worker's RX; long
/// enough to keep the #10419 teardown-before-poll order for ordinary
/// contention (permits are held for microseconds).
pub(super) const CLOSE_PERMIT_BARRIER_NS: u64 = 1_000_000;

/// #19064 (R13 D8): nanoseconds of RX-polling wall time owed per nanosecond of
/// held-RX time across runs. A 3:1 ratio gives 75% steady-state RX share on
/// sustained parking runs (and ~73–75% minus clamp quantization on adversarial
/// sub-ms non-parking runs) while still giving isolated contention episodes a
/// full 1 ms hold window.
pub(super) const CLOSE_PERMIT_BARRIER_RX_FLOOR_RATIO: u64 = 3;

/// #19064 (R13 D8): ceiling on accumulated cross-run hold debt (= 3 ms of RX
/// cooldown after a full 1 ms hold). Clamping prevents an OS preemption stall
/// during a single held tick from locking out teardown-before-poll for seconds.
pub(super) const CLOSE_PERMIT_BARRIER_MAX_DEBT_NS: u64 =
    CLOSE_PERMIT_BARRIER_NS * CLOSE_PERMIT_BARRIER_RX_FLOOR_RATIO;

/// #19026 (Codex review of af0ea8415c): parking work allowed in ONE
/// housekeeping pass, in deltas moved: ring deltas re-drained behind a
/// newly blocked head, plus overflow suffix deltas copied around a parked
/// overflow head. The 1 ms bound limits skipped TICKS, not the work of one
/// pass. One ring's worth (`MAX_SESSION_DELTAS`) keeps a pass within the cost
/// of draining one full ring. Past it the pass returns to RX and the run
/// carries over, so the next pass parks at once.
pub(super) const CLOSE_PARK_PASS_BUDGET: usize = crate::session::MAX_SESSION_DELTAS;

/// #19064 (R13-N8 & R14): maximum parked Closes inspected across ONE
/// housekeeping pass (shared between pre-drain and post-drain retries),
/// independent of total parked count. Keeps 16,000 parked Closes orders of
/// magnitude below the 1 ms RX bound both while blocked (256 zero-alloc
/// read-only probes) and when a clear fence lifts (256 retirements/pass).
pub(super) const CLOSE_PARKED_RETRY_BUDGET: usize = 256;

/// #19064 (Codex residual 3): maximum eligible deferred #10309 overflow Closes
/// flushed in one fairness slice when the ring remains non-empty under
/// sustained budget-exhausting refills. Further capped by `delta_ring_room()`
/// so a flush that loses the permit race never drops deltas on requeue.
pub(super) const CLOSE_OVERFLOW_FAIR_SLICE: usize = 256;

/// #19026: process-wide rate limit for the barrier journal lines (one line
/// per interval across ALL workers, the #1760 CAS-throttle pattern), so a
/// recurring permit stall cannot flood journald. Suppressed lines are counted
/// and reported on the next emitted line.
pub(super) const CLOSE_PERMIT_BARRIER_WARN_INTERVAL_NS: u64 = 10_000_000_000;
static CLOSE_PERMIT_BARRIER_WARN_LAST_NS: AtomicU64 = AtomicU64::new(0);
static CLOSE_PERMIT_BARRIER_WARN_SUPPRESSED: AtomicU64 = AtomicU64::new(0);

/// Pure throttle predicate (pinned by a cell): `last == 0` means never
/// emitted.
pub(super) fn close_barrier_warn_due(last_ns: u64, now_ns: u64) -> bool {
    last_ns == 0 || now_ns.saturating_sub(last_ns) >= CLOSE_PERMIT_BARRIER_WARN_INTERVAL_NS
}

fn try_claim_close_permit_barrier_warn(now_ns: u64) -> bool {
    let last = CLOSE_PERMIT_BARRIER_WARN_LAST_NS.load(Ordering::Acquire);
    if !close_barrier_warn_due(last, now_ns) {
        return false;
    }
    CLOSE_PERMIT_BARRIER_WARN_LAST_NS
        .compare_exchange(last, now_ns.max(1), Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// #19026 (R13 F3) / #19064 (R14): read-only, zero-allocation advisory probe
/// of whether a Close's tuple install permits appear free right now, using
/// `TupleGate::install_claim_would_refuse` instead of allocating/mutating via
/// `try_acquire_installs`. Non-Close deltas need no permits.
///
/// `true` is advisory only: `purge_queued_flows_for_closed_deltas` and
/// `flush_session_deltas` remain the authoritative `try_acquire_installs`
/// callers.
#[inline]
pub(super) fn close_permits_available(delta: &SessionDelta) -> bool {
    close_permits_available_on(&crate::afxdp::bpf_map::global_tuple_gate(), delta)
}

#[inline]
pub(super) fn close_permits_available_on(
    gate: &crate::afxdp::bpf_map::TupleGate,
    delta: &SessionDelta,
) -> bool {
    if delta.kind != SessionDeltaKind::Close {
        return true;
    }
    if delta.purge_retirement {
        !gate.install_claim_would_refuse(&[&delta.key])
    } else {
        let reverse = crate::session::reverse_session_key(&delta.key, delta.decision.nat);
        !gate.install_claim_would_refuse(&[&delta.key, &reverse])
    }
}

/// #19026 (R13 F2/F3): the ring's head is a Close that a previous attempt
/// found blocked AND whose permits are still busy. One read-only probe; no
/// drain, no allocation.
pub(super) fn front_close_still_blocked(sessions: &crate::session::SessionTable) -> bool {
    sessions.close_head_blocked()
        && sessions
            .front_pending_delta()
            .is_some_and(|front| !close_permits_available(front))
}

/// Where the blocked Close sits when an attempt fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BlockedAt {
    /// The session delta ring's head.
    Ring,
    /// The head of the deferred expiry-overflow suffix (#10309).
    Overflow,
}

/// What the tick does about a blocked Close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BlockedVerdict {
    /// Inside the run's RX bound and cross-run RX floor: skip the rest of the
    /// tick (teardown first).
    HoldRx,
    /// Past the bound (or in cross-run RX cooldown): the Close was moved to
    /// the side slot; drain on.
    Parked,
    /// Nothing identifiable is blocked (the delta retired between the
    /// attempt and the check): let the tick run.
    PollRx,
}

#[derive(Debug)]
struct ParkedKeySlot {
    key: SessionKey,
    deltas: VecDeque<SessionDelta>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// #19064 (R13-N8): bounded-retry, per-key FIFO, starvation-free parked Close
/// queue. Active keys form an intrusive doubly-linked ring inside `slots`,
/// indexed by `by_key` for O(1) push and O(1) pressure-shed cancellation.
/// Rotating a blocked or partially-retired key from head to tail is 4 integer
/// updates with zero hash lookups and zero heap allocations.
#[derive(Debug, Default)]
pub(super) struct ParkedCloseQueue {
    by_key: FastMap<SessionKey, usize>,
    slots: Vec<Option<ParkedKeySlot>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

#[cfg(test)]
pub(super) struct ParkedCloseIter<'a> {
    slots: &'a [Option<ParkedKeySlot>],
    current: Option<usize>,
    inner_idx: usize,
}

#[cfg(test)]
impl<'a> Iterator for ParkedCloseIter<'a> {
    type Item = &'a SessionDelta;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(idx) = self.current {
            let slot = self.slots[idx].as_ref()?;
            if let Some(delta) = slot.deltas.get(self.inner_idx) {
                self.inner_idx += 1;
                return Some(delta);
            }
            self.current = slot.next;
            self.inner_idx = 0;
        }
        None
    }
}

impl ParkedCloseQueue {
    #[cfg(test)]
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(super) fn key_count(&self) -> usize {
        self.by_key.len()
    }

    pub(super) fn push(&mut self, delta: SessionDelta) {
        if let Some(&idx) = self.by_key.get(&delta.key) {
            self.slots[idx]
                .as_mut()
                .expect("indexed parked key slot must be occupied")
                .deltas
                .push_back(delta);
            self.len += 1;
            return;
        }
        let key = delta.key.clone();
        let mut deltas = VecDeque::with_capacity(1);
        deltas.push_back(delta);
        let idx = if let Some(free) = self.free_slots.pop() {
            self.slots[free] = Some(ParkedKeySlot {
                key: key.clone(),
                deltas,
                prev: None,
                next: None,
            });
            free
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(ParkedKeySlot {
                key: key.clone(),
                deltas,
                prev: None,
                next: None,
            }));
            idx
        };
        self.link_tail(idx);
        self.by_key.insert(key, idx);
        self.len += 1;
    }

    #[cfg(test)]
    pub(super) fn extend(&mut self, iter: impl IntoIterator<Item = SessionDelta>) {
        for delta in iter {
            self.push(delta);
        }
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> ParkedCloseIter<'_> {
        ParkedCloseIter {
            slots: &self.slots,
            current: self.head,
            inner_idx: 0,
        }
    }

    /// The oldest parked Close of the queue's current head key.
    #[inline]
    pub(super) fn front_delta(&self) -> Option<&SessionDelta> {
        let idx = self.head?;
        self.slots[idx].as_ref()?.deltas.front()
    }

    /// Move the head key to the tail in O(1) (no hash lookup, no allocation).
    #[inline]
    pub(super) fn rotate_front_to_back(&mut self) {
        let Some(idx) = self.head else {
            return;
        };
        if self.tail == Some(idx) {
            return;
        }
        let next = self.slots[idx]
            .as_ref()
            .expect("head slot occupied")
            .next
            .expect("multi-key head has next");
        self.head = Some(next);
        self.slots[next].as_mut().expect("next slot occupied").prev = None;
        let old_tail = self.tail.expect("non-empty list has tail");
        self.slots[old_tail]
            .as_mut()
            .expect("tail slot occupied")
            .next = Some(idx);
        let slot = self.slots[idx].as_mut().expect("rotated slot occupied");
        slot.prev = Some(old_tail);
        slot.next = None;
        self.tail = Some(idx);
    }

    /// Pop the oldest Close of the current head key for a retirement attempt.
    /// Caller MUST finish with either [`restore_front_delta_and_rotate`] (if
    /// the attempt failed or lost the flush race) or [`finish_head_retirement`]
    /// (if the Close retired).
    pub(super) fn pop_front_delta_of_head_key(&mut self) -> Option<(usize, SessionDelta)> {
        let idx = self.head?;
        let delta = self.slots[idx].as_mut()?.deltas.pop_front()?;
        self.len -= 1;
        Some((idx, delta))
    }

    /// Put a failed/requeued Close back at the FRONT of its key's FIFO (keeping
    /// strict per-key age order) and rotate that key to the tail of the active
    /// key ring so other keys make fair progress.
    pub(super) fn restore_front_delta_and_rotate(&mut self, idx: usize, delta: SessionDelta) {
        debug_assert_eq!(self.head, Some(idx));
        self.slots[idx]
            .as_mut()
            .expect("head slot occupied during restore")
            .deltas
            .push_front(delta);
        self.len += 1;
        self.rotate_front_to_back();
    }

    /// Finalize a successful retirement of the head key's oldest Close.
    /// Returns `true` when that key still has another parked Close (and was
    /// rotated to the tail for round-robin fairness), or `false` when the key
    /// is now empty and was unlinked.
    pub(super) fn finish_head_retirement(&mut self, idx: usize) -> bool {
        debug_assert_eq!(self.head, Some(idx));
        let has_more = !self.slots[idx]
            .as_ref()
            .expect("head slot occupied during finish")
            .deltas
            .is_empty();
        if has_more {
            self.rotate_front_to_back();
            true
        } else {
            self.unlink_and_free(idx);
            false
        }
    }

    /// Apply pressure-shed reply-evidence cancellations in O(cancelled.len()).
    pub(super) fn cancel(&mut self, cancelled: &[(SessionKey, u64)]) {
        if cancelled.is_empty() || self.len == 0 {
            return;
        }
        for (key, session_id) in cancelled {
            let Some(&idx) = self.by_key.get(key) else {
                continue;
            };
            let became_empty = {
                let slot = self.slots[idx]
                    .as_mut()
                    .expect("indexed parked key slot occupied");
                let before = slot.deltas.len();
                slot.deltas.retain(|delta| {
                    !(delta.kind == SessionDeltaKind::Close && delta.session_id == *session_id)
                });
                let removed = before.saturating_sub(slot.deltas.len());
                self.len = self.len.saturating_sub(removed);
                slot.deltas.is_empty()
            };
            if became_empty {
                self.unlink_and_free(idx);
            }
        }
    }

    fn link_tail(&mut self, idx: usize) {
        match self.tail {
            Some(old_tail) => {
                self.slots[old_tail]
                    .as_mut()
                    .expect("tail slot occupied")
                    .next = Some(idx);
                let slot = self.slots[idx].as_mut().expect("new tail slot occupied");
                slot.prev = Some(old_tail);
                slot.next = None;
                self.tail = Some(idx);
            }
            None => {
                let slot = self.slots[idx].as_mut().expect("only slot occupied");
                slot.prev = None;
                slot.next = None;
                self.head = Some(idx);
                self.tail = Some(idx);
            }
        }
    }

    fn unlink_and_free(&mut self, idx: usize) {
        let slot = self.slots[idx]
            .take()
            .expect("unlinking occupied parked slot");
        self.by_key.remove(&slot.key);
        match slot.prev {
            Some(prev) => {
                self.slots[prev]
                    .as_mut()
                    .expect("prev parked slot occupied")
                    .next = slot.next;
            }
            None => {
                self.head = slot.next;
            }
        }
        match slot.next {
            Some(next) => {
                self.slots[next]
                    .as_mut()
                    .expect("next parked slot occupied")
                    .prev = slot.prev;
            }
            None => {
                self.tail = slot.prev;
            }
        }
        if self.len == 0 {
            self.slots.clear();
            self.free_slots.clear();
            if self.slots.capacity() > 1024 {
                self.slots.shrink_to(1024);
            }
            if self.free_slots.capacity() > 1024 {
                self.free_slots.shrink_to(1024);
            }
            if self.by_key.capacity() > 1024 {
                self.by_key.shrink_to(1024);
            }
        } else {
            self.free_slots.push(idx);
        }
    }
}

impl FromIterator<SessionDelta> for ParkedCloseQueue {
    fn from_iter<T: IntoIterator<Item = SessionDelta>>(iter: T) -> Self {
        let mut q = Self::default();
        for delta in iter {
            q.push(delta);
        }
        q
    }
}

/// #19026 / #19064: per-worker state of the close-permit barrier (worker-loop
/// local).
#[derive(Debug, Default)]
pub(super) struct ClosePermitBarrier {
    /// Loop time the current run of RX-skipping ticks began; 0 = the last
    /// tick polled RX.
    run_since_ns: u64,
    /// #19064 (R13 D8): timestamp of the previous `begin_pass`, for cross-run
    /// RX-share accounting; 0 = first tick.
    last_tick_ns: u64,
    /// #19064 (R13 D8): whether the previous tick withheld RX (`HoldRx`).
    last_tick_held_rx: bool,
    /// #19064 (R13 D8): RX cooldown debt in nanoseconds (charges
    /// `CLOSE_PERMIT_BARRIER_RX_FLOOR_RATIO` ns per 1 ns held, drains 1:1
    /// during RX-polling time, clamped to `CLOSE_PERMIT_BARRIER_MAX_DEBT_NS`).
    hold_debt_ns: u64,
    /// #19064 (R13 D8): hysteresis latch — once a hold hits the barrier or
    /// max debt, newly blocked Closes park immediately until RX wall time
    /// drains `hold_debt_ns` back to 0.
    rx_cooldown_active: bool,
    /// Closes parked at the RX bound, per-key FIFO in round-robin key order.
    pub(super) parked: ParkedCloseQueue,
    /// Closes ever parked (diagnostic).
    pub(super) parked_total: u64,
    /// Parking work spent in this housekeeping pass (`CLOSE_PARK_PASS_BUDGET`).
    pass_work: usize,
    /// Parked retry inspections spent in this housekeeping pass
    /// (`CLOSE_PARKED_RETRY_BUDGET`).
    parked_retry_work: usize,
    /// Diagnostic: parked entries inspected in the most recent pass.
    pub(super) last_pass_parked_inspected: usize,
    /// The budget ran out this pass: the run carries over the RX tick.
    budget_exhausted: bool,
    /// #19064 (Codex residual 3): ring sequence watermark for each entry in
    /// `deferred_expiry_overflow_deltas` (1:1 parallel). An overflow Close is
    /// eligible to retire even while the ring is non-empty once every ring
    /// delta with `seq <= watermark` has drained or parked.
    overflow_watermarks: VecDeque<u64>,
}

impl ClosePermitBarrier {
    /// An attempt to retire a Close failed on its tuple permit. Locates the
    /// blocked delta (`at`); inside the run's RX bound and cross-run RX floor
    /// holds the tick, past it (or during RX cooldown) parks the delta.
    pub(super) fn on_blocked(
        &mut self,
        sessions: &mut crate::session::SessionTable,
        overflow: &mut Vec<SessionDelta>,
        at: BlockedAt,
        worker_id: u32,
        now_ns: u64,
    ) -> BlockedVerdict {
        let blocked = match at {
            BlockedAt::Ring => sessions.front_pending_delta(),
            BlockedAt::Overflow => overflow.first(),
        };
        if blocked.is_none() {
            return BlockedVerdict::PollRx;
        }
        // Every Ring caller reports a block that `drain_and_flush_all_impl`
        // found, and it set the head bit when it did.
        debug_assert!(
            at != BlockedAt::Ring || sessions.close_head_blocked(),
            "a blocked ring head carries the head-blocked bit"
        );
        let held_ns = if self.rx_cooldown_active {
            if self.run_since_ns == 0 {
                0
            } else {
                now_ns.saturating_sub(self.run_since_ns)
            }
        } else {
            if self.run_since_ns == 0 {
                self.run_since_ns = now_ns.max(1);
            }
            now_ns.saturating_sub(self.run_since_ns)
        };
        if !self.rx_cooldown_active
            && held_ns < CLOSE_PERMIT_BARRIER_NS
            && self.hold_debt_ns < CLOSE_PERMIT_BARRIER_MAX_DEBT_NS
        {
            self.last_tick_held_rx = true;
            return BlockedVerdict::HoldRx;
        }
        self.rx_cooldown_active = true;
        emit_barrier_line(sessions, at, overflow, worker_id, held_ns, now_ns, "parked after");
        let parked = match at {
            BlockedAt::Ring => sessions.pop_front_delta(),
            BlockedAt::Overflow => {
                self.consume_overflow_watermarks(1);
                Some(overflow.remove(0))
            }
        };
        if let Some(parked) = parked {
            self.parked.push(parked);
            self.parked_total = self.parked_total.saturating_add(1);
        }
        if at == BlockedAt::Ring {
            sessions.set_close_head_blocked(false);
        }
        BlockedVerdict::Parked
    }

    /// The tick polls RX: the run of held ticks ends, unless this pass
    /// stopped parking at its work budget. Then the run carries over, so the
    /// next pass parks the remaining blocked heads at once instead of
    /// holding RX for a fresh bound.
    pub(super) fn clear(&mut self, sessions: &mut crate::session::SessionTable) {
        sessions.set_close_head_blocked(false);
        self.last_tick_held_rx = false;
        if !std::mem::take(&mut self.budget_exhausted) {
            self.run_since_ns = 0;
        }
    }

    /// A housekeeping pass starts: account elapsed wall time since the
    /// previous tick into the cross-run RX floor debt, and reset per-pass
    /// work budgets.
    pub(super) fn begin_pass(&mut self, now_ns: u64) {
        let stamp = now_ns.max(1);
        if self.last_tick_ns != 0 {
            let dt = stamp.saturating_sub(self.last_tick_ns);
            if self.last_tick_held_rx {
                self.hold_debt_ns = self
                    .hold_debt_ns
                    .saturating_add(dt.saturating_mul(CLOSE_PERMIT_BARRIER_RX_FLOOR_RATIO))
                    .min(CLOSE_PERMIT_BARRIER_MAX_DEBT_NS);
                if self.hold_debt_ns >= CLOSE_PERMIT_BARRIER_MAX_DEBT_NS {
                    self.rx_cooldown_active = true;
                }
            } else {
                self.hold_debt_ns = self.hold_debt_ns.saturating_sub(dt);
                if self.hold_debt_ns == 0 {
                    self.rx_cooldown_active = false;
                }
            }
        }
        self.last_tick_ns = stamp;
        self.pass_work = 0;
        self.parked_retry_work = 0;
        self.last_pass_parked_inspected = 0;
    }

    /// Account `work` deltas of parking work. Returns `true` (and marks the
    /// run to carry over) once this pass is over `CLOSE_PARK_PASS_BUDGET`.
    pub(super) fn spend(&mut self, work: usize) -> bool {
        self.pass_work = self.pass_work.saturating_add(work);
        if self.pass_work >= CLOSE_PARK_PASS_BUDGET {
            self.budget_exhausted = true;
        }
        self.budget_exhausted
    }

    #[inline]
    pub(super) fn is_idle(&self) -> bool {
        self.parked.is_empty()
            && self.run_since_ns == 0
            && !self.last_tick_held_rx
            && self.hold_debt_ns == 0
            && !self.rx_cooldown_active
            && !self.budget_exhausted
            && self.overflow_watermarks.is_empty()
            && self.last_pass_parked_inspected == 0
    }

    #[inline]
    pub(super) fn is_budget_exhausted(&self) -> bool {
        self.budget_exhausted
    }

    #[inline]
    pub(super) fn remaining_parked_retry_budget(&self) -> usize {
        CLOSE_PARKED_RETRY_BUDGET.saturating_sub(self.parked_retry_work)
    }

    #[inline]
    pub(super) fn record_parked_retry_work(&mut self, inspected: usize) {
        self.parked_retry_work = self.parked_retry_work.saturating_add(inspected);
        self.last_pass_parked_inspected =
            self.last_pass_parked_inspected.saturating_add(inspected);
    }

    /// #19064 (Codex residual 3): keep `overflow_watermarks` 1:1 with
    /// `deferred_expiry_overflow_deltas`. Newly observed overflow entries get
    /// `current_seq` so they wait for every delta already in the ring, while
    /// future refills (with `seq > current_seq`) cannot starve them.
    pub(super) fn sync_overflow_watermarks(&mut self, overflow_len: usize, current_seq: u64) {
        if self.overflow_watermarks.len() > overflow_len {
            self.overflow_watermarks.truncate(overflow_len);
        }
        while self.overflow_watermarks.len() < overflow_len {
            self.overflow_watermarks.push_back(current_seq);
        }
    }

    /// Leading count of deferred overflow Closes whose ring watermark has
    /// already been passed by `front_ring_seq` (or all of them when the ring
    /// is empty).
    pub(super) fn eligible_overflow_prefix(&self, front_ring_seq: Option<u64>) -> usize {
        match front_ring_seq {
            None => self.overflow_watermarks.len(),
            Some(front_seq) => self
                .overflow_watermarks
                .iter()
                .take_while(|&&wm| wm < front_seq)
                .count(),
        }
    }

    pub(super) fn consume_overflow_watermarks(&mut self, count: usize) {
        let n = count.min(self.overflow_watermarks.len());
        self.overflow_watermarks.drain(..n);
    }
}

/// #19026 (R13 F6): the barrier journal line, pure so a cell can pin it.
pub(super) fn format_close_barrier_line(
    worker_id: u32,
    what: &str,
    held_ns: u64,
    delta: &SessionDelta,
    probe_forward: crate::afxdp::bpf_map::TupleGateProbe,
    probe_reverse: crate::afxdp::bpf_map::TupleGateProbe,
    queued: usize,
    suppressed: u64,
) -> String {
    format!(
        "xpf-dp: w{worker_id}: #19026 session close {what} {} us for its tuple permit; \
         RX polling continues. close proto={} {}:{} -> {}:{} id={:#x} origin={} \
         gate fwd={:?} rev={:?} queued={} (other parks since last line: {})",
        held_ns / 1_000,
        delta.key.protocol,
        delta.key.src_ip,
        delta.key.src_port,
        delta.key.dst_ip,
        delta.key.dst_port,
        delta.session_id,
        delta.origin.as_str(),
        probe_forward,
        probe_reverse,
        queued,
        suppressed,
    )
}

/// Once per park, rate-limited process-wide (cold). Returns whether a line
/// was printed.
#[cold]
#[inline(never)]
fn emit_barrier_line(
    sessions: &crate::session::SessionTable,
    at: BlockedAt,
    overflow: &[SessionDelta],
    worker_id: u32,
    held_ns: u64,
    now_ns: u64,
    what: &str,
) -> bool {
    let delta = match at {
        BlockedAt::Ring => sessions.front_pending_delta(),
        BlockedAt::Overflow => overflow.first(),
    };
    let Some(delta) = delta else {
        return false;
    };
    if !try_claim_close_permit_barrier_warn(now_ns) {
        CLOSE_PERMIT_BARRIER_WARN_SUPPRESSED.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let gate = crate::afxdp::bpf_map::global_tuple_gate();
    let [forward, reverse] = crate::afxdp::session_delta::close_install_keys(delta);
    eprintln!(
        "{}",
        format_close_barrier_line(
            worker_id,
            what,
            held_ns,
            delta,
            gate.probe(&forward),
            gate.probe(&reverse),
            sessions.pending_delta_count() + overflow.len(),
            CLOSE_PERMIT_BARRIER_WARN_SUPPRESSED.swap(0, Ordering::Relaxed),
        )
    );
    true
}
