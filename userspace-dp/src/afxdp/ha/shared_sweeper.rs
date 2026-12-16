//! #18792 Phase 1 (Component 4): budgeted low-priority sweeper (`xpf-shared-gc`)
//! for un-materialized shared sessions in `ShardedSharedSessions`.
//!
//! Because P1/P3/P4 no longer eagerly fan out `WorkerCommand::UpsertSynced` /
//! `PrewarmKeys` to every worker, peer-synced standby rows and post-respawn
//! `unowned_local_authority` rows live solely in `ShardedSharedSessions` until
//! a packet hits. This sweeper enforces the exact `#2120` 3-way lifecycle
//! (HOLD -> `ReapStaleSynced` on standby; SELF-HEAL -> AGE with HA Close +
//! `RT_FLOW SESSION_CLOSE` on locally forwarding-active RGs) without ever
//! blocking the packet path or issuing BPF syscalls under any shard lock.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::afxdp::ha::SessionDomain;
use crate::afxdp::shared_ops::{
    SHARED_SESSION_SHARDS, SharedRemoval, find_shared_bare_tuple_survivor,
    remove_shared_session_if,
};
use crate::afxdp::worker::SyncedSessionEntry;
use crate::afxdp::*;
use crate::session::{
    STALE_SYNCED_CEILING_ABS_NS, STALE_SYNCED_CEILING_MULT, SessionKey, SessionTimeouts,
    reverse_session_key, synced_entry_timeout_ns_with_timeouts,
};

/// Base per-slice action budget (self-healed, held-stamped, aged, or
/// stale-reaped logical session pairs) for one `SharedSessionSweeper` pass.
pub(crate) const SHARED_SWEEP_REAP_BUDGET: usize = 64;

/// #20092: upper bound on one slice's action budget when draining a large
/// inherited cohort, keeping each shard-lock scan short while draining 50k–100k
/// rows within seconds instead of tens of minutes.
pub(crate) const SHARED_SWEEP_MAX_SLICE_BUDGET: usize = 256;

/// Idle background sweep cadence (1 Hz). Shutdown wakes immediately via `Condvar`.
pub(in crate::afxdp) const SHARED_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// #20092: backlog continuation pause when a sweep slice saturated its action
/// budget (`report.actions() >= budget`). Yields between bounded slices so
/// packet workers keep priority while draining 100k inherited rows promptly.
pub(crate) const SHARED_SWEEP_BACKLOG_INTERVAL: Duration = Duration::from_millis(10);

/// #20305: maximum deferred sweeper Close deltas buffered for post-stall
/// retry before falling back to a full owner-RG shared bulk export.
pub(in crate::afxdp) const MAX_DEFERRED_SWEEPER_CLOSES: usize = 256;

/// #20305: bounded per-tick push budget when draining an overflow bulk-resync
/// snapshot so `> CHANNEL_CAPACITY` live rows page forward cleanly from a
/// durable cursor without restarting from index 0 or starving the event stream.
pub(in crate::afxdp) const SWEEPER_RESYNC_OVERFLOW_SLICE_BUDGET: usize = 256;

#[derive(Debug, Default)]
struct OverflowExportCursor {
    active: bool,
    snap_epoch: u64,
    snap_mask: u64,
    deltas: VecDeque<crate::session::SessionDelta>,
}

/// #20305: resync obligation latched whenever `SharedSessionSweeper`
/// removes an aged row whose HA Close delta could not be enqueued losslessly
/// (connected-full timeout or disconnected stream). Mirrors the worker
/// `event_stream_out_of_sync` -> `set_delta_loss()` contract (#2874):
/// - `rg_mask` records the affected owner RGs (bits `0..63` for exact RG IDs
///   `0..63`, bit `63` as the overflow bucket for `< 0 || >= 63`) until a
///   subsequent resync/close retry or full export succeeds without intervening
///   epoch advancement;
/// - `worker_bits_{lo,hi}` wakes every worker's `delta_recovery` loop to run
///   the exact same `sessions.set_delta_loss()` owner-RG resync machinery;
/// - `deferred_closes` retains a bounded FIFO of failed Close deltas (marked
///   `bulk_resync = true` so retries do not double-count `session_delta_lost_close`)
///   so even an RG whose last session aged out converges on reconnect/drain;
/// - `overflow_export` holds a durable paged cursor when `deferred_closes`
///   overflows so `> CHANNEL_CAPACITY` live rows never restart from index 0.
#[derive(Debug, Default)]
pub(in crate::afxdp) struct SweeperResyncLatch {
    rg_mask: AtomicU64,
    epoch: AtomicU64,
    worker_bits_lo: AtomicU64,
    worker_bits_hi: AtomicU64,
    deferred_overflow: AtomicBool,
    deferred_closes: Mutex<VecDeque<crate::session::SessionDelta>>,
    overflow_export: Mutex<OverflowExportCursor>,
}

impl SweeperResyncLatch {
    #[inline]
    fn rg_bit(owner_rg_id: i32) -> u64 {
        let idx = if owner_rg_id >= 0 && (owner_rg_id as u32) < 63 {
            owner_rg_id as u32
        } else {
            63
        };
        1u64 << idx
    }

    pub(in crate::afxdp) fn record_close_loss(
        &self,
        owner_rg_id: i32,
        failed_close: &crate::session::SessionDelta,
    ) {
        // Hold `deferred_closes` across queue + mask + epoch updates so
        // `clear_all_if_epoch` / `clear_mask_if_epoch` cannot race past a
        // newly recorded close loss.
        let mut q = crate::sync_util::lock_tolerant(&self.deferred_closes);
        if q.len() < MAX_DEFERRED_SWEEPER_CLOSES {
            let mut retry = failed_close.clone();
            // Retry frames must not inflate `session_delta_lost_close` if
            // the consumer is still full/disconnected on the next probe.
            retry.bulk_resync = true;
            q.push_back(retry);
        } else {
            self.deferred_overflow.store(true, Ordering::Release);
        }
        self.rg_mask
            .fetch_or(Self::rg_bit(owner_rg_id), Ordering::Release);
        self.worker_bits_lo.store(u64::MAX, Ordering::Release);
        self.worker_bits_hi.store(u64::MAX, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::Release);
    }

    #[inline]
    pub(in crate::afxdp) fn pending_rg_mask(&self) -> u64 {
        self.rg_mask.load(Ordering::Acquire)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn is_pending_for_rg(&self, owner_rg_id: i32) -> bool {
        (self.rg_mask.load(Ordering::Acquire) & Self::rg_bit(owner_rg_id)) != 0
    }

    #[inline]
    pub(in crate::afxdp) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Clear all latched resync state ONLY if no new close loss advanced
    /// `epoch` since `expected_epoch` (captured before snapshotting a full
    /// `AllSessionsExport`). Returns `true` when cleared.
    pub(in crate::afxdp) fn clear_all_if_epoch(&self, expected_epoch: u64) -> bool {
        let mut q = crate::sync_util::lock_tolerant(&self.deferred_closes);
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        q.clear();
        let mut overflow = crate::sync_util::lock_tolerant(&self.overflow_export);
        overflow.active = false;
        overflow.snap_epoch = 0;
        overflow.snap_mask = 0;
        overflow.deltas.clear();
        self.deferred_overflow.store(false, Ordering::Release);
        self.rg_mask.store(0, Ordering::Release);
        true
    }

    fn clear_mask_if_epoch(
        &self,
        mask_to_clear: u64,
        expected_epoch: u64,
        clear_overflow: bool,
    ) -> bool {
        let q = crate::sync_util::lock_tolerant(&self.deferred_closes);
        if self.epoch.load(Ordering::Acquire) != expected_epoch || !q.is_empty() {
            return false;
        }
        if clear_overflow {
            self.deferred_overflow.store(false, Ordering::Release);
        }
        self.rg_mask.fetch_and(!mask_to_clear, Ordering::AcqRel);
        true
    }

    #[inline]
    pub(in crate::afxdp) fn has_worker_pending(&self, worker_id: u32) -> bool {
        if worker_id < 64 {
            (self.worker_bits_lo.load(Ordering::Relaxed) & (1u64 << worker_id)) != 0
        } else if worker_id < 128 {
            (self.worker_bits_hi.load(Ordering::Relaxed) & (1u64 << (worker_id - 64))) != 0
        } else {
            false
        }
    }

    #[inline]
    pub(in crate::afxdp) fn take_worker_pending(&self, worker_id: u32) -> bool {
        if !self.has_worker_pending(worker_id) {
            return false;
        }
        if worker_id < 64 {
            let bit = 1u64 << worker_id;
            (self.worker_bits_lo.fetch_and(!bit, Ordering::AcqRel) & bit) != 0
        } else if worker_id < 128 {
            let bit = 1u64 << (worker_id - 64);
            (self.worker_bits_hi.fetch_and(!bit, Ordering::AcqRel) & bit) != 0
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResyncFlushStep {
    Complete,
    MorePages,
    Backpressured,
}

/// #20305: advance any pending sweeper-close resync obligation by retrying
/// deferred Close deltas and, if overflow occurred, draining a durable paged
/// snapshot of remaining live shared rows (at most
/// `SWEEPER_RESYNC_OVERFLOW_SLICE_BUDGET` deltas per tick, never restarting
/// from index 0 on `CHANNEL_CAPACITY` saturation). Bit 63 (overflow bucket for
/// RGs `< 0` or `>= 63`) triggers an unfiltered all-RG snapshot (`None`).
fn try_flush_sweeper_resync_step(
    domain: &SessionDomain,
    forwarding: &ForwardingState,
) -> ResyncFlushStep {
    let latch = &domain.sessions.owner_rg_indexes.sweeper_resync;
    let start_epoch = latch.epoch();
    let mask = latch.pending_rg_mask();
    if mask == 0 {
        return ResyncFlushStep::Complete;
    }
    let Some(es) = domain.event_stream.load_full() else {
        return ResyncFlushStep::Backpressured;
    };
    loop {
        let next = crate::sync_util::lock_tolerant(&latch.deferred_closes).pop_front();
        let Some(delta) = next else {
            break;
        };
        if es
            .push_delta_lossless_within(
                &delta,
                &forwarding.zone_name_to_id,
                std::time::Duration::ZERO,
            )
            .is_err()
        {
            crate::sync_util::lock_tolerant(&latch.deferred_closes).push_front(delta);
            return ResyncFlushStep::Backpressured;
        }
    }
    if latch.deferred_overflow.load(Ordering::Acquire) {
        let mut cursor = crate::sync_util::lock_tolerant(&latch.overflow_export);
        if !cursor.active {
            let snap_epoch = latch.epoch();
            let snap_mask = latch.pending_rg_mask();
            let ha_state = domain.rg_runtime.load();
            let all_rgs = (snap_mask & (1u64 << 63)) != 0;
            let rg_ids: Vec<i32> = if all_rgs {
                Vec::new()
            } else {
                (0..63u32)
                    .filter(|bit| (snap_mask & (1u64 << bit)) != 0)
                    .map(|bit| bit as i32)
                    .collect()
            };
            let rg_filter = if all_rgs {
                None
            } else {
                Some(rg_ids.as_slice())
            };
            let deltas = super::export::collect_shared_export_deltas(
                &domain.sessions.synced,
                &domain.sessions.forward_wire,
                ha_state.as_ref(),
                rg_filter,
            );
            cursor.deltas = VecDeque::from(deltas);
            cursor.snap_epoch = snap_epoch;
            cursor.snap_mask = snap_mask;
            cursor.active = true;
        }
        let mut pushed = 0usize;
        while pushed < SWEEPER_RESYNC_OVERFLOW_SLICE_BUDGET {
            let Some(delta) = cursor.deltas.pop_front() else {
                break;
            };
            if es
                .push_delta_lossless_within(
                    &delta,
                    &forwarding.zone_name_to_id,
                    std::time::Duration::ZERO,
                )
                .is_err()
            {
                cursor.deltas.push_front(delta);
                return ResyncFlushStep::Backpressured;
            }
            pushed += 1;
        }
        if !cursor.deltas.is_empty() {
            return ResyncFlushStep::MorePages;
        }
        let snap_mask = cursor.snap_mask;
        let snap_epoch = cursor.snap_epoch;
        cursor.active = false;
        cursor.snap_mask = 0;
        cursor.snap_epoch = 0;
        drop(cursor);
        let _ = latch.clear_mask_if_epoch(snap_mask, snap_epoch, true);
        if latch.pending_rg_mask() == 0 {
            ResyncFlushStep::Complete
        } else {
            ResyncFlushStep::MorePages
        }
    } else {
        let _ = latch.clear_mask_if_epoch(mask, start_epoch, false);
        if latch.pending_rg_mask() == 0 {
            ResyncFlushStep::Complete
        } else {
            ResyncFlushStep::MorePages
        }
    }
}

/// Deterministic report of one `SharedSessionSweeper` pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SharedSweepReport {
    pub scanned: usize,
    pub self_healed: usize,
    pub held: usize,
    /// #20092: subset of `held` where `first_held_ns` transitioned `0 -> now_ns`
    /// in this slice (steady-state already-held no-ops increment `held` for
    /// observability but NOT `held_stamped`, preventing standby 100 Hz spins).
    pub held_stamped: usize,
    pub aged: usize,
    pub reaped_stale_synced: usize,
    pub skipped_materialized: usize,
    pub skipped_local_owned: usize,
    pub skipped_live_served: usize,
    pub skipped_gate_busy: usize,
    /// #20305: `true` when an overflow resync pushed a full page and more pages
    /// remain ready to drain on the next backlog tick.
    pub resync_more_pages: bool,
}

impl SharedSweepReport {
    /// Total mutating actions taken (self-heal, initial hold-stamp, age, or
    /// stale-reap) in this slice. Excludes steady-state already-held no-ops.
    #[inline]
    pub fn actions(&self) -> usize {
        self.self_healed
            .saturating_add(self.held_stamped)
            .saturating_add(self.aged)
            .saturating_add(self.reaped_stale_synced)
    }
}

/// #20092: compute per-slice action budget proportionate to admitted shared
/// state, clamped to `[SHARED_SWEEP_REAP_BUDGET, SHARED_SWEEP_MAX_SLICE_BUDGET]`.
#[inline]
pub(crate) fn sweeper_slice_budget(shared_len: usize) -> usize {
    (shared_len / 256).clamp(SHARED_SWEEP_REAP_BUDGET, SHARED_SWEEP_MAX_SLICE_BUDGET)
}

/// #20092 / #20305: select the next `Condvar` wait interval. Continue at
/// `SHARED_SWEEP_BACKLOG_INTERVAL` (10 ms) when this slice saturated its
/// mutating action budget or has another paged resync slice ready; sleep 1 s
/// when idle or steady-state standby.
#[inline]
pub(crate) fn sweeper_next_wait_interval(report: &SharedSweepReport, budget: usize) -> Duration {
    if report.resync_more_pages || (budget > 0 && report.actions() >= budget) {
        SHARED_SWEEP_BACKLOG_INTERVAL
    } else {
        SHARED_SWEEP_INTERVAL
    }
}

struct SharedSweeperState {
    stop_lock: Mutex<bool>,
    stop_flag: AtomicBool,
    wake: Condvar,
    shard_cursor: AtomicUsize,
}

/// Low-priority supervised aux thread (`xpf-shared-gc`) running
/// [`sweep_shared_sessions_slice`] at 1 Hz. Joined cleanly in
/// `Coordinator::stop_inner` and `Drop`.
pub(in crate::afxdp) struct SharedSessionSweeper {
    shared: Arc<SharedSweeperState>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl SharedSessionSweeper {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            shared: Arc::new(SharedSweeperState {
                stop_lock: Mutex::new(false),
                stop_flag: AtomicBool::new(false),
                wake: Condvar::new(),
                shard_cursor: AtomicUsize::new(0),
            }),
            thread: Mutex::new(None),
        }
    }

    /// Start (or keep running) the `xpf-shared-gc` supervised aux thread.
    pub(in crate::afxdp) fn start(&self, domain: SessionDomain) {
        let mut thread_slot = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let needs_spawn = match thread_slot.as_ref() {
            None => true,
            Some(handle) => handle.is_finished(),
        };
        if !needs_spawn {
            return;
        }
        if let Some(old) = thread_slot.take() {
            let _ = old.join();
        }
        {
            let mut stop = self
                .shared
                .stop_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stop = false;
            self.shared.stop_flag.store(false, Ordering::Release);
        }
        let shared = Arc::clone(&self.shared);
        match crate::afxdp::coordinator::spawn_supervised_aux("xpf-shared-gc", move || {
            shared_sweeper_loop(shared, domain);
        }) {
            Ok(handle) => {
                *thread_slot = Some(handle);
            }
            Err(err) => {
                eprintln!("xpf-userspace-dp: shared session sweeper spawn failed: {err}");
            }
        }
    }

    /// Stop and synchronously join `xpf-shared-gc`. Wakes immediately via
    /// `Condvar` so shutdown latency is sub-millisecond.
    pub(in crate::afxdp) fn stop_and_join(&self, restartable: bool) {
        {
            let mut stop = self
                .shared
                .stop_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stop = true;
            self.shared.stop_flag.store(true, Ordering::Release);
            self.shared.wake.notify_all();
        }
        let handle = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        if restartable {
            let mut stop = self
                .shared
                .stop_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stop = false;
            self.shared.stop_flag.store(false, Ordering::Release);
        }
    }
}

impl Drop for SharedSessionSweeper {
    fn drop(&mut self) {
        self.stop_and_join(false);
    }
}

fn shared_sweeper_loop(shared: Arc<SharedSweeperState>, domain: SessionDomain) {
    let mut wait_interval = SHARED_SWEEP_INTERVAL;
    loop {
        {
            let stop = shared
                .stop_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *stop {
                break;
            }
            let (stop, _) = shared
                .wake
                .wait_timeout(stop, wait_interval)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *stop {
                break;
            }
        }
        if shared.stop_flag.load(Ordering::Acquire) {
            break;
        }
        let now_ns = monotonic_nanos();
        let budget = sweeper_slice_budget(domain.sessions.synced.len());
        let report = sweep_shared_sessions_slice(
            &domain,
            now_ns,
            &shared.shard_cursor,
            budget,
            Some(&shared.stop_flag),
        );
        wait_interval = sweeper_next_wait_interval(&report, budget);
    }
}

#[inline]
fn effective_expires_after_ns(entry: &SyncedSessionEntry, timeouts: &SessionTimeouts) -> u64 {
    if entry.expires_after_ns != 0 {
        entry.expires_after_ns
    } else {
        synced_entry_timeout_ns_with_timeouts(
            timeouts,
            entry.protocol,
            entry.tcp_flags,
            entry.metadata.inactivity_timeout_ns,
            entry.tcp_close_class,
            entry.tcp_handshake_state,
            entry.rev_packets,
        )
    }
}

#[inline]
fn effective_last_activity_ns(
    entry: &SyncedSessionEntry,
    live_served_ns: u64,
) -> u64 {
    entry
        .last_activity_ns
        .max(entry.last_served_ns)
        .max(entry.sibling_last_seen_ns)
        .max(live_served_ns)
}

/// Deterministic full-table sweep entry point for tests (drives exact `now_ns`
/// across all 64 shards without sleeps).
#[cfg(test)]
pub(crate) fn sweep_shared_sessions_once_at(
    domain: &SessionDomain,
    now_ns: u64,
) -> SharedSweepReport {
    let cursor = AtomicUsize::new(0);
    sweep_shared_sessions_slice(domain, now_ns, &cursor, usize::MAX, None)
}

/// Walk `ShardedSharedSessions` shard-by-shard starting from `cursor`, taking
/// at most `reap_budget` actions across up to 64 shards in this slice.
///
/// Strict lock discipline (#19145/#19147/#18658):
/// - Locks at most ONE shard at a time and releases it before acquiring
///   `TupleGate`, performing NAT release, or issuing any BPF syscall.
/// - Never issues any BPF syscall while holding any shared-map shard lock.
pub(crate) fn sweep_shared_sessions_slice(
    domain: &SessionDomain,
    now_ns: u64,
    cursor: &AtomicUsize,
    reap_budget: usize,
    stop_flag: Option<&AtomicBool>,
) -> SharedSweepReport {
    let mut report = SharedSweepReport::default();
    let view = domain.runtime_view();
    let forwarding = view.forwarding();
    let session_timeouts = &forwarding.session_timeouts;
    // #20305: if a prior sweeper AGE close could not be queued losslessly on
    // the event stream, attempt a non-blocking bulk owner-RG resync once the
    // stream drains/reconnects (even if the shared table is now empty!).
    if domain
        .sessions
        .owner_rg_indexes
        .sweeper_resync
        .pending_rg_mask()
        != 0
    {
        if matches!(
            try_flush_sweeper_resync_step(domain, forwarding),
            ResyncFlushStep::MorePages
        ) {
            report.resync_more_pages = true;
        }
    }
    if domain.sessions.synced.is_empty() || reap_budget == 0 {
        return report;
    }
    let start_shard = cursor.load(Ordering::Relaxed) % SHARED_SESSION_SHARDS;
    let mut actions = 0usize;
    let mut shards_visited = 0usize;

    for offset in 0..SHARED_SESSION_SHARDS {
        if actions >= reap_budget || stop_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            break;
        }
        let shard_idx = (start_shard + offset) % SHARED_SESSION_SHARDS;
        shards_visited += 1;

        // Phase 1: scan ONE shard under its shard lock; collect only idle-crossed
        // un-materialized candidate keys, then release the shard lock immediately.
        let mut candidates: Vec<(SessionKey, SessionKey, u64)> = Vec::new();
        {
            let shard = domain.sessions.synced.lock_shard(shard_idx);
            for entry in shard.values() {
                if entry.metadata.is_reverse {
                    continue;
                }
                report.scanned += 1;
                if entry.materialized_workers != 0 {
                    report.skipped_materialized += 1;
                    continue;
                }
                if !entry.origin.is_peer_synced()
                    && !domain
                        .sessions
                        .owner_rg_indexes
                        .unowned_local_authority
                        .contains_under_shared_lock(&entry.key)
                {
                    report.skipped_local_owned += 1;
                    continue;
                }
                let timeout_ns = effective_expires_after_ns(entry, session_timeouts);
                let last_act = effective_last_activity_ns(entry, 0);
                if now_ns.saturating_sub(last_act) <= timeout_ns {
                    continue;
                }
                let rev_key = reverse_session_key(&entry.key, entry.decision.nat);
                candidates.push((entry.key.clone(), rev_key, entry.session_id));
            }
        }

        if candidates.is_empty() {
            continue;
        }

        // Phase 2: evaluate each candidate outside the shard lock under
        // TupleGate lease, re-verifying all invariants before acting.
        let now_secs = now_ns / 1_000_000_000;

        for (fwd_key, rev_key, snap_session_id) in candidates {
            if actions >= reap_budget || stop_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                break;
            }
            // Fast pre-gate check against live-served clocks so active traffic
            // served by any worker never contends on TupleGate.
            let pre_live_served = read_pair_live_served(domain, &fwd_key, &rev_key, snap_session_id);
            if pre_live_served != 0 {
                if let Some(cur_timeout) = domain.sessions.synced.with_entry(&fwd_key, |opt| {
                    opt.and_then(|e| {
                        (e.session_id == snap_session_id)
                            .then(|| effective_expires_after_ns(e, session_timeouts))
                    })
                }) {
                    if now_ns.saturating_sub(pre_live_served) <= cur_timeout {
                        report.skipped_live_served += 1;
                        continue;
                    }
                }
            }

            let lease_keys: Vec<SessionKey> = if rev_key != fwd_key {
                vec![fwd_key.clone(), rev_key.clone()]
            } else {
                vec![fwd_key.clone()]
            };
            let lease = match crate::afxdp::bpf_map::global_tuple_gate().acquire_lease(lease_keys) {
                Ok(lease) => lease,
                Err(_) => {
                    report.skipped_gate_busy += 1;
                    continue;
                }
            };
            if lease.begin_finalizing().is_err() {
                report.skipped_gate_busy += 1;
                continue;
            }

            // Authoritative re-read under TupleGate lease.
            let Some(entry) = domain.sessions.synced.get_cloned(&fwd_key) else {
                continue;
            };
            if entry.metadata.is_reverse || entry.session_id != snap_session_id {
                continue;
            }
            if entry.materialized_workers != 0 {
                report.skipped_materialized += 1;
                continue;
            }
            if !entry.origin.is_peer_synced()
                && !domain
                    .sessions
                    .owner_rg_indexes
                    .unowned_local_authority
                    .contains_fast(&fwd_key)
            {
                report.skipped_local_owned += 1;
                continue;
            }
            // If NAT changed concurrently, rev_key might not be covered by lease.
            let current_rev_key = reverse_session_key(&entry.key, entry.decision.nat);
            if !lease.covers(&current_rev_key) {
                report.skipped_gate_busy += 1;
                continue;
            }
            // #18792 (reverse-companion protection): if a worker materialized
            // or locally owns the reverse companion (e.g. reply-first hit on
            // split-RG or zero-id skip), skip the entire pair so we never rip
            // the forward row out from under a live reverse worker!
            if current_rev_key != fwd_key
                && let Some(rev_entry) = domain.sessions.synced.get_cloned(&current_rev_key)
                && rev_entry.metadata.is_reverse
                && rev_entry.session_id == entry.session_id
            {
                if rev_entry.materialized_workers != 0 {
                    report.skipped_materialized += 1;
                    continue;
                }
                if !rev_entry.origin.is_peer_synced()
                    && !domain
                        .sessions
                        .owner_rg_indexes
                        .unowned_local_authority
                        .contains_fast(&current_rev_key)
                {
                    report.skipped_local_owned += 1;
                    continue;
                }
            }

            let timeout_ns = effective_expires_after_ns(&entry, session_timeouts);
            let live_served_ns =
                read_pair_live_served(domain, &fwd_key, &current_rev_key, entry.session_id);
            let last_act = effective_last_activity_ns(&entry, live_served_ns);
            if now_ns.saturating_sub(last_act) <= timeout_ns {
                if live_served_ns > entry.last_activity_ns.max(entry.last_served_ns) {
                    report.skipped_live_served += 1;
                }
                continue;
            }

            // #2120 / #19065 3-way classification matching
            // `SessionTable::standby_gate_decision` verbatim:
            let peer_synced = entry.origin.is_peer_synced();
            let is_shared_promote = entry.origin == SessionOrigin::SharedPromote;
            if entry.metadata.fabric_ingress && peer_synced {
                // Peer-synced fabric-ingress rows skip HOLD and age silently
                // (no HA Close, no RT_FLOW Close; matches `session/expire.rs`).
                if remove_and_teardown_shared_pair(
                    domain,
                    forwarding,
                    &fwd_key,
                    &current_rev_key,
                    snap_session_id,
                )
                .is_some()
                {
                    report.reaped_stale_synced += 1;
                    actions += 1;
                }
                continue;
            }

            let ha_state = domain.rg_runtime.load();
            let locally_forwarding = crate::afxdp::session_glue::node_forwards_session_rg(
                ha_state.as_ref(),
                entry.metadata.owner_rg_id,
                now_secs,
            );
            let node_active = ha_state
                .values()
                .any(|group| group.is_forwarding_active(now_secs));

            if locally_forwarding {
                let current_rg_epoch = domain.rg_epochs
                    [crate::afxdp::flow_cache::rg_epoch_index(entry.metadata.owner_rg_id)]
                .load(Ordering::Acquire);
                // Only peer-synced (or a `SharedPromote` row that was actually
                // held off-RG, #19065) self-heals on an epoch edge; unheld
                // local / respawned `unowned_local_authority` rows age in one
                // timeout window without doubling their lifetime.
                if (peer_synced || (is_shared_promote && entry.first_held_ns != 0))
                    && current_rg_epoch != entry.seen_rg_epoch
                {
                    // Case 2a: SELF-HEAL on RG activation epoch edge — refresh
                    // `seen_rg_epoch` and `last_activity_ns = now_ns`, preserving
                    // `first_held_ns` for future demotion accountability.
                    let healed = domain.sessions.synced.with_entry_mut(&fwd_key, |opt| {
                        if let Some(cur) = opt
                            && cur.session_id == snap_session_id
                            && cur.materialized_workers == 0
                        {
                            cur.seen_rg_epoch = current_rg_epoch;
                            cur.last_activity_ns = cur.last_activity_ns.max(now_ns);
                            true
                        } else {
                            false
                        }
                    });
                    if healed {
                        report.self_healed += 1;
                        actions += 1;
                    }
                    continue;
                }

                // Case 2b: AGE — active-RG un-materialized idle session expires
                // with full HA Close + RT_FLOW SESSION_CLOSE + NAT/BPF teardown.
                if let Some(removed_fwd) = remove_and_teardown_shared_pair(
                    domain,
                    forwarding,
                    &fwd_key,
                    &current_rev_key,
                    snap_session_id,
                ) {
                    domain.emit_shared_sweeper_close(forwarding, &removed_fwd);
                    report.aged += 1;
                    actions += 1;
                }
            } else if peer_synced || is_shared_promote || node_active {
                // Case 3: Off-RG (Standby / Demoted) — HOLD until
                // STALE_SYNCED_CEILING (`min(3 * timeout, 7d)`), then
                // `ReapStaleSynced` silently (no HA Close, no RT_FLOW Close).
                if entry.first_held_ns == 0 {
                    let stamped = domain.sessions.synced.with_entry_mut(&fwd_key, |opt| {
                        if let Some(cur) = opt
                            && cur.session_id == snap_session_id
                            && cur.materialized_workers == 0
                            && cur.first_held_ns == 0
                        {
                            cur.first_held_ns = now_ns;
                            true
                        } else {
                            false
                        }
                    });
                    if stamped {
                        report.held += 1;
                        report.held_stamped += 1;
                        actions += 1;
                    }
                    continue;
                }
                let ceiling = timeout_ns
                    .saturating_mul(STALE_SYNCED_CEILING_MULT)
                    .min(STALE_SYNCED_CEILING_ABS_NS);
                if now_ns.saturating_sub(entry.first_held_ns) <= ceiling {
                    report.held += 1;
                    continue;
                }
                if remove_and_teardown_shared_pair(
                    domain,
                    forwarding,
                    &fwd_key,
                    &current_rev_key,
                    snap_session_id,
                )
                .is_some()
                {
                    report.reaped_stale_synced += 1;
                    actions += 1;
                }
            } else {
                // Standalone node (`!node_active`) aging an unowned local row:
                // age cleanly with Close emission.
                if let Some(removed_fwd) = remove_and_teardown_shared_pair(
                    domain,
                    forwarding,
                    &fwd_key,
                    &current_rev_key,
                    snap_session_id,
                ) {
                    domain.emit_shared_sweeper_close(forwarding, &removed_fwd);
                    report.aged += 1;
                    actions += 1;
                }
            }
        }
    }

    cursor.store(
        (start_shard + shards_visited) % SHARED_SESSION_SHARDS,
        Ordering::Relaxed,
    );
    report
}

#[inline]
fn read_pair_live_served(
    domain: &SessionDomain,
    fwd_key: &SessionKey,
    rev_key: &SessionKey,
    session_id: u64,
) -> u64 {
    let clocks = &domain.sessions.owner_rg_indexes.live_served_clocks;
    let fwd_ts = clocks.read_for_incarnation(fwd_key, session_id);
    if rev_key != fwd_key {
        fwd_ts.max(clocks.read_for_incarnation(rev_key, session_id))
    } else {
        fwd_ts
    }
}

/// Remove forward + companion reverse from `ShardedSharedSessions`, tear down
/// BPF steering & conntrack (outside all shard locks, respecting `#19217`),
/// and release `NatHolder::SharedAuthority` + `CoordinatorImported` hold.
fn remove_and_teardown_shared_pair(
    domain: &SessionDomain,
    forwarding: &ForwardingState,
    fwd_key: &SessionKey,
    rev_key: &SessionKey,
    expected_session_id: u64,
) -> Option<SyncedSessionEntry> {
    // Re-verify reverse companion is still un-materialized BEFORE removing the
    // forward row (under TupleGate lease, no concurrent materialization can race).
    if rev_key != fwd_key {
        let rev_materialized = domain.sessions.synced.with_entry(rev_key, |opt| {
            opt.is_some_and(|cur| {
                cur.metadata.is_reverse
                    && cur.session_id == expected_session_id
                    && cur.materialized_workers != 0
            })
        });
        if rev_materialized {
            return None;
        }
    }
    let removed_fwd = match remove_shared_session_if(
        &domain.sessions.synced,
        &domain.sessions.nat,
        &domain.sessions.forward_wire,
        &domain.sessions.owner_rg_indexes,
        fwd_key,
        |cur| {
            !cur.metadata.is_reverse
                && cur.session_id == expected_session_id
                && cur.materialized_workers == 0
        },
    ) {
        SharedRemoval::Removed(entry) => *entry,
        SharedRemoval::Absent | SharedRemoval::Declined => return None,
    };

    let removed_rev = if rev_key != fwd_key {
        match remove_shared_session_if(
            &domain.sessions.synced,
            &domain.sessions.nat,
            &domain.sessions.forward_wire,
            &domain.sessions.owner_rg_indexes,
            rev_key,
            |cur| {
                cur.metadata.is_reverse
                    && cur.session_id == removed_fwd.session_id
                    && cur.materialized_workers == 0
            },
        ) {
            SharedRemoval::Removed(entry) => Some(*entry),
            SharedRemoval::Absent | SharedRemoval::Declined => None,
        }
    } else {
        None
    };

    // BPF steering & conntrack teardown runs strictly outside every shard lock.
    let maps = domain.bpf_maps.load();
    let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
    let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
    let repair_or_delete = |target: &SessionKey| {
        if let Some(survivor) = find_shared_bare_tuple_survivor(
            &domain.sessions.synced,
            &domain.sessions.owner_rg_indexes,
            target,
            Some(&removed_fwd.key),
        ) {
            let _ = domain.publish_mirror_only(&survivor);
        } else {
            let _ = crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(
                v4_fd, v6_fd, target,
            );
        }
    };
    repair_or_delete(&removed_fwd.key);
    if rev_key != fwd_key {
        repair_or_delete(rev_key);
    }
    if let Some(session_map_fd) = maps.session_map_fd.as_ref() {
        let steering_map = SteeringMap {
            fd: session_map_fd.fd,
            owners: &domain.steering_owners,
            holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
        };
        delete_session_map_entry_for_removed_session(
            steering_map,
            &removed_fwd.key,
            removed_fwd.decision,
            &removed_fwd.metadata,
        );
        if rev_key != fwd_key {
            let rev_decision = removed_rev
                .as_ref()
                .map(|r| r.decision)
                .unwrap_or(removed_fwd.decision);
            let rev_metadata = removed_rev
                .as_ref()
                .map(|r| r.metadata.clone())
                .unwrap_or_else(|| {
                    let mut m = removed_fwd.metadata.clone();
                    m.is_reverse = true;
                    m
                });
            delete_session_map_entry_for_removed_session(
                steering_map,
                rev_key,
                rev_decision,
                &rev_metadata,
            );
        }
    }

    // Release NatHolder::SharedAuthority (+ CoordinatorImported persistent hold).
    let _ = domain.release_shared_authority_reservation(forwarding, &removed_fwd, &removed_fwd.key);

    Some(removed_fwd)
}
