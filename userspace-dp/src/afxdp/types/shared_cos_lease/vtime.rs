// #2158 (P2): cross-worker MQFQ V_min coordination, extracted from
// shared_cos_lease/mod.rs as a pure code-motion split. The
// `SharedCoSQueueVtimeFloor` / `PaddedVtimeSlot` cluster is self-contained
// (it reaches no sibling-submodule item), so this move requires NO
// visibility widening. Type/impl bodies are byte-identical to the
// pre-split form; atomic orderings are preserved exactly.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// #917 / #20196 — cross-worker MQFQ V_min synchronization. Per-worker
/// slot of the most recent committed `queue_vtime` for a
/// shared_exact CoS queue. Each worker is the single writer to its OWN slot
/// (Release store on `vtime`, single-writer Relaxed `active_runtimes` count
/// across sibling bindings on that worker per #20196) and reads peers' slots
/// (Acquire load) on each scheduling decision (subject to
/// the K-cadence throttle in `cos/queue_ops/v_min.rs`). The minimum across
/// participating workers' slots is the cross-worker V_min;
/// a worker whose local `queue_vtime` advances more than
/// `LAG_THRESHOLD` past V_min throttles itself for one
/// timer-wheel tick to let slower peers catch up.
///
/// Sentinel value `NOT_PARTICIPATING = u64::MAX` means the
/// slot's worker has no flows on this queue. Peers skip
/// `NOT_PARTICIPATING` slots in the V_min reduction so an
/// idle worker doesn't peg V_min near zero.
///
/// Memory ordering (plan §3.4): `publish` and `vacate` use
/// Release stores; readers use Acquire loads. This
/// establishes a happens-before ordering so any observed
/// vtime is paired with the corresponding pre-vtime queue
/// state mutations.
///
/// Cache layout: each `PaddedVtimeSlot` is 64-byte aligned
/// to prevent false sharing across the worker writers; reads
/// pull each peer's line into Shared once per K-cadence
/// check. See plan §3.3 for the cost analysis.
#[repr(align(64))]
pub(in crate::afxdp) struct PaddedVtimeSlot {
    pub(in crate::afxdp) vtime: AtomicU64,
    /// #20196: worker-local single-writer count of sibling `CoSQueueRuntime`
    /// instances on this worker currently holding active buckets against this
    /// shared slot. Only vacating the LAST active sibling transitions `vtime`
    /// back to `NOT_PARTICIPATING`, preventing one sibling's drain from
    /// clearing an active sibling's participation.
    active_runtimes: AtomicU32,
    _pad: [u8; 52],
}

const _: () = assert!(std::mem::size_of::<PaddedVtimeSlot>() == 64);

pub(in crate::afxdp) const NOT_PARTICIPATING: u64 = u64::MAX;

impl PaddedVtimeSlot {
    pub(in crate::afxdp) const fn not_participating() -> Self {
        Self {
            vtime: AtomicU64::new(NOT_PARTICIPATING),
            active_runtimes: AtomicU32::new(0),
            _pad: [0; 52],
        }
    }

    /// Worker calls this on commit boundary publish. Production writers
    /// (#20441 inventory — no fragile line numbers):
    ///   - Post-settle TX-ring commit sites in `cos/queue_service/service.rs`,
    ///     `cos/queue_service/service_prepared.rs`,
    ///     `cos/queue_service/submit_local.rs`, and
    ///     `cos/queue_service/submit_prepared.rs`, via
    ///     `cos/queue_ops/v_min.rs::publish_committed_queue_vtime`.
    ///   - Demote-restore in `tx/cos_classify.rs`
    ///     (`restore_flow_fair_frontier`, called by
    ///     `demote_prepared_cos_queue_to_local`) and floor-refresh republish in
    ///     `cos/builders.rs` (`refresh_cos_runtime_shared_root_leases`),
    ///     via `publish_committed_queue_vtime`.
    ///   - Direct rollback republish in `cos/queue_ops/push.rs`
    ///     (`republish_worker_vtime_slot`) restoring the pre-pop `queue_vtime`
    ///     so peers do not observe a speculative value.
    ///   - Vacate / participation-release writers:
    ///     `cos/queue_ops/accounting.rs` (last-bucket drain),
    ///     `cos/queue_ops/v_min.rs` (`publish_committed_queue_vtime` when no
    ///     buckets/siblings remain active), `cos/builders.rs`
    ///     (`refresh_cos_runtime_shared_root_leases` old-floor release),
    ///     `worker/cos/mod.rs` (`vacate_all_shared_exact_slots_for_binding`),
    ///     `cos/queue_ops/mod.rs` (`Drop for CoSQueueRuntime`), and
    ///     `coordinator/status.rs` (`vacate_worker_v_min_slots` for dead workers).
    ///
    /// Release ordering ensures any prior writes to
    /// `flow_bucket_*_finish_bytes` and `queue_vtime` are
    /// visible to peers that observe this slot Acquire.
    ///
    /// **No first-enqueue publish.** #941 Work item A's "symmetric
    /// publish on bucket-count 0 → ≥1 transition" was deliberately
    /// dropped during implementation. Rationale: a freshly-enqueued
    /// (or freshly-vacated-then-re-entering) worker has no committed
    /// vtime to broadcast, and peers correctly skip its slot via
    /// `slot.read() == None` (NOT_PARTICIPATING) in the V_min
    /// reduction (see `participating_v_min_snapshot` and its caller
    /// `cos_queue_v_min_continue`). Publishing the stale
    /// pre-vacate `queue_vtime` would broadcast a value that does
    /// NOT correspond to committed work, falsely throttling peers.
    /// The test `vmin_no_first_enqueue_publish` enforces this
    /// invariant.
    pub(in crate::afxdp) fn publish(&self, vtime: u64) {
        // #4269 (R-8b) / #20441: clamp a live vtime strictly below the
        // NOT_PARTICIPATING sentinel. On the hot MQFQ pop path (`pop.rs`,
        // `push_snapshot == true`, #913) `queue_vtime` tracks served-finish
        // virtual time (`vtime = max(vtime, served_finish)`); only the
        // no-snapshot drain-all/teardown path uses additive `vtime += bytes`.
        // In either mode, if it ever saturated to u64::MAX it would alias the
        // sentinel and peers would skip a genuinely-participating worker.
        // The clamp is a one-instruction defense keeping live and sentinel
        // domains disjoint in release builds too.
        let vtime = vtime.min(NOT_PARTICIPATING - 1);
        debug_assert_ne!(
            vtime, NOT_PARTICIPATING,
            "live vtime must not equal sentinel"
        );
        self.vtime.store(vtime, Ordering::Release);
    }

    /// #20196: Single-writer increment when a binding-local runtime on this
    /// worker transitions from 0 -> >=1 active buckets.
    #[inline]
    pub(in crate::afxdp) fn acquire_participation(&self) {
        let prev = self.active_runtimes.load(Ordering::Relaxed);
        self.active_runtimes
            .store(prev.saturating_add(1), Ordering::Relaxed);
    }

    /// #20196: Single-writer decrement when a binding-local runtime on this
    /// worker drains its last active bucket (or resets/drops). Vacates the
    /// shared V_min slot ONLY when the last active sibling on this worker
    /// releases participation.
    #[inline]
    pub(in crate::afxdp) fn release_participation_and_maybe_vacate(&self) {
        let prev = self.active_runtimes.load(Ordering::Relaxed);
        let next = prev.saturating_sub(1);
        self.active_runtimes.store(next, Ordering::Relaxed);
        if next == 0 {
            self.vtime.store(NOT_PARTICIPATING, Ordering::Release);
        }
    }

    /// #20196: Whether at least one sibling runtime on this worker currently
    /// holds active buckets against this slot (single-writer Relaxed read).
    #[inline]
    pub(in crate::afxdp) fn has_active_runtimes(&self) -> bool {
        self.active_runtimes.load(Ordering::Relaxed) > 0
    }

    /// Unconditionally vacate this slot (dead-worker coordinator cleanup,
    /// full reset, or last-runtime vacate).
    pub(in crate::afxdp) fn vacate(&self) {
        self.active_runtimes.store(0, Ordering::Relaxed);
        self.vtime.store(NOT_PARTICIPATING, Ordering::Release);
    }

    /// Peer reads. Returns `Some(vtime)` if the slot's
    /// worker is participating, `None` otherwise (skip in
    /// the V_min reduction).
    pub(in crate::afxdp) fn read(&self) -> Option<u64> {
        let v = self.vtime.load(Ordering::Acquire);
        if v == NOT_PARTICIPATING {
            None
        } else {
            Some(v)
        }
    }
}

/// #917 V_min coordination structure for a shared_exact CoS
/// queue. Allocated lazily on shared_exact promotion (see
/// `coordinator.rs`). The slot count is fixed at construction
/// time and matches the configured worker count. Holding an
/// `Arc` of this structure pins it across HA / config-commit
/// transitions.
pub(in crate::afxdp) struct SharedCoSQueueVtimeFloor {
    /// One slot per worker. Index by the worker's
    /// 0-based id.
    pub(in crate::afxdp) slots: Box<[PaddedVtimeSlot]>,
    /// #2624 test seam: counts how many times the expensive
    /// `participating_v_min_snapshot` peer-slot scan actually ran.
    /// This is the exact cost the V_MIN_READ_CADENCE filter throttles,
    /// so tests assert the cadence (1st pop, then every Kth) is honored
    /// ACROSS drain calls by reading this counter. Test-only; no
    /// hot-path cost in release builds.
    #[cfg(test)]
    pub(in crate::afxdp) snapshot_calls: std::sync::atomic::AtomicU64,
}

impl SharedCoSQueueVtimeFloor {
    pub(in crate::afxdp) fn new(num_workers: usize) -> Self {
        let slots = (0..num_workers)
            .map(|_| PaddedVtimeSlot::not_participating())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots,
            #[cfg(test)]
            snapshot_calls: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Single-pass snapshot of the participating peers' V_min
    /// state, excluding `worker_id`'s own slot.
    ///
    /// Returns `(participating_count, Some(v_min))` if at least
    /// one peer is participating, `(0, None)` if every peer is
    /// `NOT_PARTICIPATING` (caller treats the queue as unthrottled).
    /// `v_min` is the minimum across only participating peers.
    ///
    /// **Memory ordering**: each `slot.read()` is an independent
    /// `Ordering::Acquire` load, paired with the corresponding
    /// `Ordering::Release` store inside `PaddedVtimeSlot::publish` /
    /// `vacate`. The iteration is **non-atomic across slots** —
    /// a slot can transition `vtime → NOT_PARTICIPATING` (or
    /// vice versa) between two reads in the same iteration. There
    /// is no lock, seqlock, retry, or epoch; the result is the set
    /// of values observed during the scan, where each individual
    /// value is a valid Acquire-load of that slot at some moment
    /// within the scan window. Cross-slot atomicity is not
    /// provided. The throttle decision is a hint with staleness
    /// bounded by the K-cadence read interval, not a hard barrier.
    /// Introducing a global lock or seqlock would re-introduce
    /// the contention the algorithm was designed to eliminate.
    ///
    /// Single-pass helper that `cos_queue_v_min_continue` calls
    /// for the (count, v_min) pair on each cadence tick.
    /// Centralizes the memory-ordering contract in one place.
    #[inline]
    pub(in crate::afxdp) fn participating_v_min_snapshot(
        &self,
        worker_id: u32,
    ) -> (u32, Option<u64>) {
        #[cfg(test)]
        self.snapshot_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut participating = 0u32;
        let mut v_min = u64::MAX;
        for (idx, slot) in self.slots.iter().enumerate() {
            if idx == worker_id as usize {
                continue;
            }
            if let Some(peer) = slot.read() {
                participating += 1;
                v_min = v_min.min(peer);
            }
        }
        if participating == 0 {
            (0, None)
        } else {
            (participating, Some(v_min))
        }
    }

    /// #4254 (R-7) — peer virtual-time **frontier** for seeding a
    /// (re)joining worker's fresh `queue_vtime`. Returns the MAX
    /// committed vtime across participating peers (excluding
    /// `worker_id`'s own slot), or `None` if no peer participates.
    ///
    /// `queue_vtime` is a monotonic served-finish virtual-time frontier
    /// (`vtime = max(vtime, served_finish)` on hot MQFQ pops per #913, with
    /// additive `vtime += bytes` only on no-snapshot teardown/drain-all) with
    /// no shared epoch, so a worker whose runtime was just rebuilt (config
    /// commit / XDP rebind / per-binding reset) restarts at 0 on a baseline
    /// that no longer matches its surviving peers. Publishing that near-zero
    /// value pins the cross-worker V_min to ~0 and traps every survivor
    /// in the throttle → hard-cap → suspend duty cycle. Seeding the
    /// rejoiner to this frontier re-anchors it on the survivors'
    /// baseline before its first publish.
    ///
    /// Why MAX (not the participating V_min): the frontier is the
    /// do-no-harm seed — a rejoiner placed at the max can never become a
    /// NEW cross-worker V_min below any existing peer, so it does not
    /// alter the survivors' throttle decisions at the join instant, and
    /// it still defers to a genuine laggard (whose real, lower slot
    /// remains the V_min everyone obeys). Same Acquire-load,
    /// non-atomic-across-slots contract as `participating_v_min_snapshot`.
    #[inline]
    pub(in crate::afxdp) fn peer_frontier_vtime(&self, worker_id: u32) -> Option<u64> {
        let mut frontier: Option<u64> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if idx == worker_id as usize {
                continue;
            }
            if let Some(peer) = slot.read() {
                frontier = Some(frontier.map_or(peer, |f| f.max(peer)));
            }
        }
        frontier
    }

    /// #20196: MAX committed vtime across ALL participating slots — including
    /// this worker's own slot when a sibling binding on the same worker is
    /// already active. Used by an idle runtime re-entering `0 -> 1` active
    /// buckets so a sibling's publication never suppresses its reseed or lets
    /// it overwrite the slot with a stale-low clock.
    #[inline]
    pub(in crate::afxdp) fn all_participating_frontier_vtime(&self) -> Option<u64> {
        let mut frontier: Option<u64> = None;
        for slot in self.slots.iter() {
            if let Some(v) = slot.read() {
                frontier = Some(frontier.map_or(v, |f| f.max(v)));
            }
        }
        frontier
    }
}
