//! #959 Phase 3 — extracts the per-binding `cos_*` CoS-engine state
//! out of `BindingWorker` into a dedicated `WorkerCos` sub-struct.
//!
//! Pure structural extraction: capacities and access semantics
//! unchanged from master pre-Phase-3. Field names preserved so the
//! `binding.cos.cos_X` access pattern keeps the same grep-friendly
//! suffix as the original `binding.cos_X`.
//!
//! Filename is `cos_state.rs`, not `cos.rs`, because the
//! `worker::cos` module already exists (it holds the worker-side
//! CoS runtime helpers). This module exclusively defines the data-
//! holding sub-struct.

use super::*;

/// Per-binding CoS scheduling state. Owned by the worker that owns
/// this binding.
///
/// **Intentionally NOT `Default`** — for consistency with the
/// `WorkerScratch` decomposition pattern (#1168), where Default
/// would have silently regressed Vec capacity. A `WorkerCos::default()`
/// would technically produce the same state as the explicit literal
/// in `BindingWorker::create` (FastMaps are equally `default()`'d
/// there) — but blocking it forces all construction through the
/// explicit literal so any future field with non-trivial init
/// requirements can't accidentally bypass it.
pub(in crate::afxdp) struct WorkerCos {
    pub(in crate::afxdp) cos_fast_interfaces: FastMap<i32, WorkerCoSInterfaceFastPath>,
    pub(in crate::afxdp) cos_interfaces: FastMap<i32, CoSInterfaceRuntime>,
    pub(crate) cos_interface_order: Vec<i32>,
    pub(crate) cos_interface_rr: usize,
    pub(crate) cos_nonempty_interfaces: usize,
    /// #1240: cumulative worker-owned v8 queue-lease acquire calls
    /// observed while draining this binding's CoS queues.
    pub(crate) cos_queue_lease_acquire_v8_calls: u64,
    /// #1240: cumulative bytes granted by v8 queue-lease acquire calls.
    pub(crate) cos_queue_lease_acquire_v8_granted_bytes: u64,
    /// #1782 Step-1 (§5.2 mechanism (i)): cumulative CoS timer-wheel
    /// ticks advanced by `advance_cos_timer_wheel` while priming this
    /// binding's CoS roots, plus the largest single-call advance ever
    /// observed (monotonic high-water mark). Kept on `WorkerCos` (not
    /// `CoSInterfaceRuntime`) so a config-apply runtime rebuild does
    /// not reset the published counters.
    pub(crate) cos_wheel_ticks_advanced_total: u64,
    pub(crate) cos_wheel_ticks_advanced_max: u64,
    /// #1782 Step-1 (§5.2 mechanism (ii)): per-cause v8 queue-lease
    /// under-grant attribution flushed from the guarantee-selector
    /// telemetry (`record_cos_queue_lease_acquire`).
    pub(crate) cos_queue_lease_undergrants: CoSQueueLeaseUndergrantCounters,
    /// #4972: reusable scratch buffer for `refresh_cos_interface_activity`
    /// deferred queue-lease returns `(queue_idx, worker_id, released_bytes)`.
    /// The deferral is a borrow-order requirement (the returns run after the
    /// `cos_interfaces` mutable borrow ends), but the buffer itself must not
    /// heap-allocate per settle — it is `mem::take`n out, filled, drained by
    /// reference, and stored back to retain capacity across calls.
    pub(crate) released_queue_leases_scratch: Vec<(usize, usize, u64)>,
    /// #4973: reusable per-worker Local/Prepared batch deques for the shaped-TX
    /// path. `build_cos_batch_from_queue` used to `VecDeque::new()` a fresh
    /// deque per selected batch, so `drain_shaped_tx` heap-allocated on every
    /// non-exact drain. These two scratch deques are `mem::take`n out at batch
    /// build (cleared, filled with the selected items, moved into the
    /// `CoSBatch`), then drained empty by the submit handler and stored back so
    /// the ring-buffer allocation is retained across drains. Only ONE of the
    /// two is consumed per batch (the head item's variant decides), so the
    /// other keeps its capacity untouched. Allocation-free after warmup.
    pub(in crate::afxdp) cos_local_batch_scratch: std::collections::VecDeque<TxRequest>,
    pub(in crate::afxdp) cos_prepared_batch_scratch: std::collections::VecDeque<PreparedTxRequest>,
    /// Phase 3: armed across `ingest_cos_pending_tx_with_provenance` so
    /// `enqueue_cos_item` records dirty exact-backlog egress ifindexes and
    /// flushes `publish_cos_exact_backlog` once per dirty interface at ingest
    /// exit instead of once per enqueued packet.
    pub(crate) defer_exact_backlog_publish: bool,
    pub(crate) dirty_exact_backlog_ifindexes: Vec<i32>,
}
