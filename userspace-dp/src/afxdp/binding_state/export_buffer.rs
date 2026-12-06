//! #9856: dedicated per-worker owner-RG export buffer.
//!
//! The incremental RPC-fallback buffer (`BindingLiveState::pending_session_deltas`,
//! 4096 slots) cannot carry an export: past the cap the push drops and the
//! `more` bit cannot see the drop, so a FullResync ACKs a partial window.
//! The export rides here instead — one page-sized FIFO per worker, keyed by
//! worker (not binding: binding-less workers must still export, W-F10),
//! drained incrementally by the control thread while workers produce.
//!
//! Entries are `(token, info)` tuples: the token stays OUTSIDE
//! `SessionDeltaInfo` (W-F12 — no serde wire change, no fingerprint trip).
//! Full policy is UNIFIED backpressure (#19223): both export OPENS and export
//! TOMBSTONES report `Err(ExportBufferFull)` without counting a drop — the
//! worker pauses without advancing its cursor, retains refused tombstones in
//! `SessionTable::tombstone_log`, and retries next pass. `export_dropped`
//! records only genuine tombstone loss (when `tombstone_log` itself overflows
//! `MAX_TOMBSTONES_FOR_EXPORT`, transferred via
//! `note_export_tombstone_drops`).

use super::*;

/// #9856 / #19223: Full signal for export pushes (opens and tombstones) —
/// pause and retry, never a drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::afxdp) struct ExportBufferFull;

/// #19224: atomic terminal probe result from [`ExportBufferState::probe_pending_export_for`].
/// Checked under `self.pending` so a concurrent `cancel_window` purging
/// remaining entries can NEVER look like an empty terminal buffer (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::afxdp) enum PendingExportProbe {
    HasEntries,
    Empty,
    Cancelled,
}

/// #19224: cache-line-isolated coordinator-written / worker-read control
/// atomics. Isolated from `pending` / `pending_len` so high-rate push/drain
/// traffic never false-shares the worker's per-tick cancellation/liveness line.
#[repr(align(64))]
struct ExportBufferControl {
    /// Highest export window token cancelled/abandoned/expired on this worker
    /// buffer. Monotonic (`fetch_max`), so a late cancel can never affect a
    /// newer window (`token > cancelled_through`), and checked under `pending`
    /// in `push_export_entry`, `note_export_tombstone_drops_for`, and
    /// `probe_pending_export_for`.
    cancelled_through: AtomicU64,
    /// Monotonic timestamp (ns) of the last coordinator liveness event (kick,
    /// continuation adopt, or page refresh) for this worker's export buffer.
    /// `0` when no coordinator timestamp has been recorded (direct unit tests).
    /// Paired with `WorkerExportState::adopted_at_ns` so an un-abandoned window
    /// whose client vanished self-expires on the worker after
    /// `EXPORT_WINDOW_IDLE_EXPIRY_NS` even when no later kick arrives.
    last_activity_ns: AtomicU64,
}

/// #19224: cache-line-isolated lock-free occupancy and drop-counter probes.
#[repr(align(64))]
struct ExportBufferHotProbes {
    /// Lock-free mirror of `pending.len()`, updated under `pending`. Lets
    /// `run_export_slice` short-circuit full-buffer ticks with zero mutex
    /// acquisitions, zero heap allocations, and zero O(N) tombstone scans.
    pending_len: AtomicUsize,
    /// Genuine tombstone drops (`tombstone_log` overflow), written with
    /// `Release` under `pending` via `note_export_tombstone_drops_for` and read
    /// with `Acquire` by the collector.
    export_dropped: AtomicU64,
}

/// #9856: cache-line-isolated export FIFO and cumulative telemetry counters.
#[repr(align(64))]
struct ExportBufferQueue {
    pending: Mutex<VecDeque<(u64, SessionDeltaInfo)>>,
    export_generated: AtomicU64,
    export_drained: AtomicU64,
    export_high_water: AtomicU64,
    export_discarded_foreign: AtomicU64,
}

const _: () = assert!(std::mem::align_of::<ExportBufferControl>() == 64);
const _: () = assert!(std::mem::align_of::<ExportBufferHotProbes>() == 64);
const _: () = assert!(std::mem::align_of::<ExportBufferQueue>() == 64);

/// #9856: dedicated per-worker export FIFO. See module docs.
pub(in crate::afxdp) struct ExportBufferState {
    control: ExportBufferControl,
    hot: ExportBufferHotProbes,
    queue: ExportBufferQueue,
}

impl ExportBufferState {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            control: ExportBufferControl {
                cancelled_through: AtomicU64::new(0),
                last_activity_ns: AtomicU64::new(0),
            },
            hot: ExportBufferHotProbes {
                pending_len: AtomicUsize::new(0),
                export_dropped: AtomicU64::new(0),
            },
            queue: ExportBufferQueue {
                pending: Mutex::new(VecDeque::new()),
                export_generated: AtomicU64::new(0),
                export_drained: AtomicU64::new(0),
                export_high_water: AtomicU64::new(0),
                export_discarded_foreign: AtomicU64::new(0),
            },
        }
    }

    /// Push an export OPEN for `token`. Full → `Err(Full)`, uncounted: the
    /// worker pauses without advancing its cursor and retries — never a drop.
    pub(in crate::afxdp) fn push_export_open(
        &self,
        token: u64,
        info: SessionDeltaInfo,
    ) -> Result<(), ExportBufferFull> {
        self.push_export_entry(token, info)
    }

    /// Push an export TOMBSTONE for `token`. Full → `Err(Full)`, uncounted
    /// (#19223): `SessionTable::take_tombstones_for_export` retains every
    /// refused tombstone in `tombstone_log` and pauses the export cursor
    /// until the control thread drains room — never a drop. Genuine
    /// tombstone loss is recorded via [`Self::note_export_tombstone_drops_for`]
    /// only when `tombstone_log` overflows `MAX_TOMBSTONES_FOR_EXPORT`.
    pub(in crate::afxdp) fn push_export_tombstone(
        &self,
        token: u64,
        info: SessionDeltaInfo,
    ) -> Result<(), ExportBufferFull> {
        self.push_export_entry(token, info)
    }

    fn push_export_entry(
        &self,
        token: u64,
        info: SessionDeltaInfo,
    ) -> Result<(), ExportBufferFull> {
        let mut pending = self.queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        if token != 0 && token <= self.control.cancelled_through.load(Ordering::Acquire) {
            return Err(ExportBufferFull);
        }
        if pending.len() >= EXPORT_BUFFER_CAP_ENTRIES {
            return Err(ExportBufferFull);
        }
        self.queue.export_generated.fetch_add(1, Ordering::Relaxed);
        pending.push_back((token, info));
        let len = pending.len();
        self.hot.pending_len.store(len, Ordering::Release);
        self.queue
            .export_high_water
            .fetch_max(len as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Drain up to `max` entries oldest-first. Token-filtered collection
    /// lands with M2c; this raw drain serves tests and transitional callers.
    pub(in crate::afxdp) fn drain_export(&self, max: usize) -> Vec<(u64, SessionDeltaInfo)> {
        let drain = max.max(1);
        let mut pending = self.queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        let count = drain.min(pending.len());
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(entry) = pending.pop_front() {
                out.push(entry);
            }
        }
        self.hot.pending_len.store(pending.len(), Ordering::Release);
        self.queue
            .export_drained
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        out
    }

    /// #9856: drop every buffered entry NOT tagged `token` (superseded-window
    /// leftovers after a timeout-then-rekick; the worker calls this on accept).
    /// Uncounted: these belong to a dead window, and M3 terminal accounting
    /// attributes them there. Returns the purged count.
    pub(in crate::afxdp) fn purge_foreign(&self, token: u64) -> usize {
        let mut pending = self.queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        let before = pending.len();
        pending.retain(|(t, _)| *t == token);
        let after = pending.len();
        self.hot.pending_len.store(after, Ordering::Release);
        before - after
    }

    /// #19224: cancel `token` (and any older window) on this worker buffer and
    /// immediately free all buffered entries tagged `<= token`.
    ///
    /// Monotonic (`fetch_max`) so a late cancel can never affect a newer window
    /// (`t > token`), and linearizable with `push_export_entry`,
    /// `note_export_tombstone_drops_for`, and `probe_pending_export_for` under
    /// `self.queue.pending`: no entry tagged `<= token` can remain buffered
    /// once this returns. Uncounted (dead-window discard, never
    /// `export_dropped`).
    pub(in crate::afxdp) fn cancel_window(&self, token: u64) -> usize {
        if token == 0 {
            return 0;
        }
        self.control
            .cancelled_through
            .fetch_max(token, Ordering::AcqRel);
        let mut pending = self.queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        let before = pending.len();
        pending.retain(|(t, _)| *t > token);
        let after = pending.len();
        self.hot.pending_len.store(after, Ordering::Release);
        before - after
    }

    /// #19224: purge buffered entries tagged `<= token` from the single
    /// producer thread after it observed cancellation. Fast-paths with zero
    /// mutex lock when `pending_len == 0`.
    pub(in crate::afxdp) fn purge_through(&self, token: u64) -> usize {
        if token == 0 || self.hot.pending_len.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let mut pending = self.queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        let before = pending.len();
        pending.retain(|(t, _)| *t > token);
        let after = pending.len();
        self.hot.pending_len.store(after, Ordering::Release);
        before - after
    }

    /// #19224: true once `token` (or a newer window) has been cancelled.
    pub(in crate::afxdp) fn is_cancelled(&self, token: u64) -> bool {
        token != 0 && token <= self.control.cancelled_through.load(Ordering::Acquire)
    }

    /// #19224: lock-free check for whether the export FIFO is currently at cap.
    pub(in crate::afxdp) fn is_full(&self) -> bool {
        self.hot.pending_len.load(Ordering::Acquire) >= EXPORT_BUFFER_CAP_ENTRIES
    }

    /// #19224: current buffered entry count (lock-free mirror).
    #[cfg(test)]
    pub(in crate::afxdp) fn pending_len(&self) -> usize {
        self.hot.pending_len.load(Ordering::Acquire)
    }

    /// #19224: record coordinator liveness activity (kick, continuation adopt,
    /// or page refresh) on this buffer. Monotonic so concurrent readers never
    /// observe time moving backwards.
    pub(in crate::afxdp) fn note_window_activity(&self, now_ns: u64) {
        self.control
            .last_activity_ns
            .fetch_max(now_ns, Ordering::Release);
    }

    /// #19224: last coordinator liveness timestamp (ns), or `0` if unstamped.
    pub(in crate::afxdp) fn last_activity_ns(&self) -> u64 {
        self.control.last_activity_ns.load(Ordering::Acquire)
    }

    /// Test seam matching `SessionManager::open_export_set_since_for_test` so
    /// idle-expiry cells can backdate coordinator activity without sleeping.
    #[cfg(test)]
    pub(in crate::afxdp) fn set_window_activity_for_test(&self, now_ns: u64) {
        self.control
            .last_activity_ns
            .store(now_ns, Ordering::Release);
    }

    /// Genuine tombstone drops (session-side `tombstone_log` overflow).
    /// Full-buffer backpressure pauses both opens and tombstones without
    /// incrementing this counter (#19223).
    pub(in crate::afxdp) fn export_dropped(&self) -> u64 {
        self.hot.export_dropped.load(Ordering::Acquire)
    }

    /// #16584: cumulative entries drained from this buffer. The owner-RG
    /// collector diffs it around a collect to attribute the page to the
    /// buffers (hence workers) that actually contributed.
    pub(in crate::afxdp) fn export_drained(&self) -> u64 {
        self.queue.export_drained.load(Ordering::Relaxed)
    }

    /// Record tombstones that overflowed the bounded session-side harvest
    /// before they could reach this buffer. The active export fails closed on
    /// this cumulative drop metric.
    #[cfg(test)]
    pub(in crate::afxdp) fn note_export_tombstone_drops(&self, drops: u64) {
        self.hot.export_dropped.fetch_add(drops, Ordering::Release);
    }

    /// #19224: token-gated tombstone-drop transfer (cold path; called only
    /// when `drops != 0`). Serializes against `cancel_window(token)` under
    /// `self.queue.pending`: drops belonging to an already-cancelled window are
    /// ignored so they cannot increment `export_dropped` after a newer window
    /// `token + 1` has captured its `dropped_at_begin` baseline.
    pub(in crate::afxdp) fn note_export_tombstone_drops_for(&self, token: u64, drops: u64) -> bool {
        if drops == 0 {
            return false;
        }
        let _pending = self.queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        if token != 0 && token <= self.control.cancelled_through.load(Ordering::Acquire) {
            return false;
        }
        self.hot.export_dropped.fetch_add(drops, Ordering::Release);
        true
    }

    /// #19224: atomic non-popping probe for the collect-loop terminal check.
    /// Checks cancellation under `self.queue.pending` before inspecting buffered
    /// entries so a concurrent `cancel_window(token)` purging undrained entries
    /// reports `PendingExportProbe::Cancelled` and can NEVER masquerade as
    /// `PendingExportProbe::Empty` (closing the fail-open TOCTOU).
    pub(in crate::afxdp) fn probe_pending_export_for(&self, token: u64) -> PendingExportProbe {
        let pending = self.queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        if token != 0 && token <= self.control.cancelled_through.load(Ordering::Acquire) {
            return PendingExportProbe::Cancelled;
        }
        if pending.iter().any(|(t, _)| *t == token) {
            PendingExportProbe::HasEntries
        } else {
            PendingExportProbe::Empty
        }
    }

    /// Drain up to `max` entries tagged `token`, skipping any stale
    /// (foreign-token) prefix WITHOUT charging it against `max`, so a
    /// superseded window's leftovers can neither starve the current page
    /// nor fake an empty round. Foreign is always a prefix, never
    /// interleaved (single-producer FIFO order + purge-on-accept); the
    /// per-pop match below is defense-in-depth that stops rather than
    /// consuming past an unexpected boundary. Discards count in
    /// `export_discarded_foreign` — NEVER in `export_dropped`, which is
    /// the current-window fail-closed signal.
    pub(in crate::afxdp) fn drain_export_skipping_foreign(
        &self,
        token: u64,
        max: usize,
    ) -> Vec<SessionDeltaInfo> {
        let mut pending = self.queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        // #19224: a cancelled collector racing a newer window must neither
        // drain nor discard buffered entries belonging to a newer token.
        if token != 0 && token <= self.control.cancelled_through.load(Ordering::Acquire) {
            return Vec::new();
        }
        while matches!(pending.front(), Some((t, _)) if *t < token) {
            pending.pop_front();
            self.queue
                .export_discarded_foreign
                .fetch_add(1, Ordering::Relaxed);
        }
        let mut out = Vec::new();
        for _ in 0..max {
            let front_matches = matches!(pending.front(), Some((t, _)) if *t == token);
            if !front_matches {
                break;
            }
            // Front is `token` (checked just above); the held lock means the
            // pop cannot fail.
            let (_, info) = pending.pop_front().expect("front checked above");
            out.push(info);
        }
        self.hot.pending_len.store(pending.len(), Ordering::Release);
        self.queue
            .export_drained
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        out
    }

    /// Superseded-window entries discarded by filtering (timeout-then-rekick
    /// leftovers). Distinct from `export_dropped` (current-window tombstone
    /// drops): only the latter fails an export closed.
    pub(in crate::afxdp) fn export_discarded_foreign(&self) -> u64 {
        self.queue.export_discarded_foreign.load(Ordering::Relaxed)
    }
}

impl Default for ExportBufferState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opens report Full WITHOUT counting a drop (pause, never drop).
    #[test]
    fn export_opens_pause_without_counting_drops_9856() {
        let b = ExportBufferState::new();
        for i in 0..EXPORT_BUFFER_CAP_ENTRIES {
            assert!(
                b.push_export_open(7, SessionDeltaInfo::default()).is_ok(),
                "slot {i} must accept"
            );
        }
        assert_eq!(
            b.push_export_open(7, SessionDeltaInfo::default()),
            Err(ExportBufferFull)
        );
        assert_eq!(
            b.export_dropped(),
            0,
            "Full opens pause; nothing is dropped"
        );
        assert_eq!(b.drain_export(usize::MAX).len(), EXPORT_BUFFER_CAP_ENTRIES);
    }

    /// #19223: tombstones report Full WITHOUT counting a drop (retained in
    /// `SessionTable::tombstone_log` and retried on the next tick).
    #[test]
    fn export_tombstones_pause_without_counting_drops_on_full_19223() {
        let b = ExportBufferState::new();
        for _ in 0..EXPORT_BUFFER_CAP_ENTRIES {
            b.push_export_open(7, SessionDeltaInfo::default())
                .expect("fixture fits");
        }
        assert_eq!(
            b.push_export_tombstone(7, SessionDeltaInfo::default()),
            Err(ExportBufferFull)
        );
        assert_eq!(
            b.export_dropped(),
            0,
            "Full tombstones pause and retry; nothing is dropped"
        );
    }

    /// #19223: genuine session-side tombstone harvest overflow must still
    /// increment `export_dropped` so the export fails closed.
    #[test]
    fn note_export_tombstone_drops_increments_export_dropped_19223() {
        let b = ExportBufferState::new();
        assert_eq!(b.export_dropped(), 0);
        b.note_export_tombstone_drops(3);
        assert_eq!(b.export_dropped(), 3);
    }

    /// Stale-prefix/current-suffix: foreign-tagged leftovers are skipped
    /// WITHOUT charging the quantum and WITHOUT touching `export_dropped`
    /// (that counter is the current-window fail-closed signal).
    #[test]
    fn drain_export_skips_foreign_prefix_without_charging_quantum_9856() {
        let b = ExportBufferState::new();
        for _ in 0..3 {
            b.push_export_open(7, SessionDeltaInfo::default())
                .expect("fixture fits");
        }
        for _ in 0..5 {
            b.push_export_open(9, SessionDeltaInfo::default())
                .expect("fixture fits");
        }
        let got = b.drain_export_skipping_foreign(9, 8);
        assert_eq!(got.len(), 5, "all current-token entries collected");
        assert_eq!(
            b.export_discarded_foreign(),
            3,
            "stale prefix counted separately"
        );
        assert_eq!(
            b.export_dropped(),
            0,
            "foreign discards must never trip the fail-closed drop counter"
        );
        assert!(
            b.drain_export(usize::MAX).is_empty(),
            "buffer fully drained — nothing left behind"
        );
    }

    /// #19224: cancelling `token` purges all entries `<= token`, rejects late
    /// pushes for `<= token`, leaves newer windows (`> token`) untouched, and
    /// never touches `export_dropped`.
    #[test]
    fn cancel_window_purges_old_rejects_late_and_preserves_newer_19224() {
        let b = ExportBufferState::new();
        for _ in 0..4 {
            b.push_export_open(5, SessionDeltaInfo::default())
                .expect("token 5 fits");
        }
        for _ in 0..3 {
            b.push_export_open(6, SessionDeltaInfo::default())
                .expect("token 6 fits");
        }
        assert_eq!(b.pending_len(), 7);
        assert_eq!(b.cancel_window(5), 4, "must purge all 4 token-5 entries");
        assert!(b.is_cancelled(5), "token 5 must report cancelled");
        assert!(b.is_cancelled(4), "older token 4 must report cancelled");
        assert!(!b.is_cancelled(6), "newer token 6 must remain live");
        assert_eq!(
            b.pending_len(),
            3,
            "newer token-6 entries must remain buffered"
        );
        assert_eq!(
            b.push_export_open(5, SessionDeltaInfo::default()),
            Err(ExportBufferFull),
            "late push for cancelled token must be rejected"
        );
        assert_eq!(
            b.push_export_tombstone(5, SessionDeltaInfo::default()),
            Err(ExportBufferFull),
            "late tombstone push for cancelled token must be rejected"
        );
        assert_eq!(
            b.export_dropped(),
            0,
            "window cancellation must never pollute export_dropped"
        );
        let drained = b.drain_export_skipping_foreign(6, 16);
        assert_eq!(drained.len(), 3, "token-6 entries must drain intact");
        assert_eq!(b.pending_len(), 0);
    }

    /// #19224: a stale collector for an older/cancelled token must never
    /// discard buffered entries belonging to a newer window (`*t > token`).
    #[test]
    fn drain_export_skipping_foreign_never_discards_newer_window_19224() {
        let b = ExportBufferState::new();
        for _ in 0..4 {
            b.push_export_open(10, SessionDeltaInfo::default())
                .expect("token 10 fits");
        }
        // Stale uncancelled collector with older token 9 must not discard token 10.
        assert!(b.drain_export_skipping_foreign(9, 8).is_empty());
        assert_eq!(b.pending_len(), 4);
        assert_eq!(b.export_discarded_foreign(), 0);

        // Cancelled collector with token 9 must also leave token 10 untouched.
        assert_eq!(b.cancel_window(9), 0);
        assert!(b.drain_export_skipping_foreign(9, 8).is_empty());
        assert_eq!(b.pending_len(), 4);

        let live = b.drain_export_skipping_foreign(10, 8);
        assert_eq!(live.len(), 4);
        assert_eq!(b.pending_len(), 0);
    }

    /// #19224: lock-free `is_full` tracks capacity across push, drain, and cancel.
    #[test]
    fn export_buffer_is_full_tracks_cap_across_push_drain_and_cancel_19224() {
        let b = ExportBufferState::new();
        assert!(!b.is_full());
        for _ in 0..EXPORT_BUFFER_CAP_ENTRIES {
            b.push_export_open(3, SessionDeltaInfo::default())
                .expect("fits");
        }
        assert!(b.is_full(), "buffer at cap must report is_full");
        assert_eq!(b.pending_len(), EXPORT_BUFFER_CAP_ENTRIES);

        let _ = b.drain_export_skipping_foreign(3, 1);
        assert!(!b.is_full(), "draining one slot must clear is_full");
        b.push_export_open(3, SessionDeltaInfo::default())
            .expect("refill");
        assert!(b.is_full());

        assert_eq!(b.cancel_window(3), EXPORT_BUFFER_CAP_ENTRIES);
        assert!(!b.is_full(), "cancel_window must immediately clear is_full");
        assert_eq!(b.pending_len(), 0);
    }

    /// #19224: `probe_pending_export_for` checks cancellation atomically under
    /// `pending`, so purging undrained entries via `cancel_window` reports
    /// `Cancelled` and can NEVER masquerade as `Empty`.
    #[test]
    fn probe_pending_export_for_reports_cancelled_not_empty_19224() {
        let b = ExportBufferState::new();
        assert_eq!(b.probe_pending_export_for(7), PendingExportProbe::Empty);
        b.push_export_open(7, SessionDeltaInfo::default())
            .expect("fits");
        assert_eq!(
            b.probe_pending_export_for(7),
            PendingExportProbe::HasEntries
        );
        assert_eq!(b.cancel_window(7), 1);
        assert_eq!(
            b.probe_pending_export_for(7),
            PendingExportProbe::Cancelled,
            "#19224: cancelled buffer with purged remainder must never report Empty"
        );
        assert_eq!(
            b.probe_pending_export_for(8),
            PendingExportProbe::Empty,
            "newer uncancelled token 8 remains Empty"
        );
    }

    /// #19224: `note_export_tombstone_drops_for` ignores drops belonging to a
    /// cancelled window so they cannot abort a subsequent window.
    #[test]
    fn note_export_tombstone_drops_for_ignores_cancelled_window_19224() {
        let b = ExportBufferState::new();
        assert_eq!(b.cancel_window(5), 0);
        assert!(
            !b.note_export_tombstone_drops_for(5, 3),
            "late drops from cancelled token 5 must be ignored"
        );
        assert_eq!(b.export_dropped(), 0);
        assert!(
            b.note_export_tombstone_drops_for(6, 2),
            "drops from live token 6 must be recorded"
        );
        assert_eq!(b.export_dropped(), 2);
    }

    /// #19224: pin cache-line separation between control, hot probes, and queue
    /// to prevent false sharing across coordinator/worker boundaries.
    #[test]
    fn export_buffer_cache_line_separation_19224() {
        let off_control = std::mem::offset_of!(ExportBufferState, control);
        let off_hot = std::mem::offset_of!(ExportBufferState, hot);
        let off_queue = std::mem::offset_of!(ExportBufferState, queue);
        assert_eq!(off_control % 64, 0);
        assert_eq!(off_hot % 64, 0);
        assert_eq!(off_queue % 64, 0);
        assert!(
            off_hot.abs_diff(off_control) >= 64,
            "control and hot probes must sit on distinct 64B cache lines"
        );
        assert!(
            off_queue.abs_diff(off_hot) >= 64,
            "hot probes and queue must sit on distinct 64B cache lines"
        );
    }
}
