// CoS dispatch / drain / submit subsystem. Hot-path call chain:
//
//   drain_shaped_tx
//    -> select_cos_*_batch (guarantee / nonexact / surplus)
//      -> service_exact_*_queue_direct(_flow_fair)
//        -> drain_exact_*_to_scratch
//          -> submit_cos_batch + cos_batch_tx_made_progress
//            -> settle_exact_*_submission*
//
// All per-byte / per-batch hot-path fns carry `#[inline]` to
// preserve cross-module inlining at the `pub(in crate::afxdp)`
// boundary. Larger drain/settle bodies skip `#[inline]` — LLVM's
// heuristic threshold covers them.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::afxdp::frame::{apply_dscp_rewrite_to_frame, frame_has_tcp_rst};
use crate::afxdp::mirror::MIRROR_TX_FRAME_RESERVE;
#[cfg(test)]
use crate::afxdp::types::PreparedTxRecycle;
use crate::afxdp::types::{
    CoSInterfaceRuntime, CoSOversubscriptionPolicy, CoSPendingTxItem, CoSQueueRuntime,
    ExactDemandQueueMask, ExactLocalScratchTxRequest, ExactPreparedScratchTxRequest,
    InFlightPreparedRecycles, PreparedTxRequest, ResidualSurplusReservation, SharedCoSExactBacklog,
    SharedCoSRootLease, TxRequest, WorkerCoSQueueFastPath, COS_PRIORITY_LEVELS,
};
use crate::afxdp::umem::MmapArea;
use crate::afxdp::worker::BindingWorker;
use crate::afxdp::{tx_frame_capacity, FastSet, TX_BATCH_SIZE};

use super::{
    account_cos_queue_fill_frame_remove, compute_drain_target_bps, cos_effective_burst_bytes,
    cos_item_len,
    cos_queue_clear_orphan_snapshot_after_drop, cos_queue_front_with_cap, cos_queue_is_empty,
    cos_queue_peek_min_bucket, cos_queue_pop_known_bucket, cos_queue_push_front,
    cos_queue_remove_orphan_snapshot_at, cos_queue_v_min_consume_suspension,
    cos_queue_v_min_continue, cos_queue_v_min_peer_caught_up, cos_refill_ns_until,
    maybe_top_up_cos_queue_lease,
    publish_committed_queue_vtime, refill_cos_tokens, CoSQueueLeaseAcquireTelemetry,
    COS_MIN_BURST_BYTES,
};
#[cfg(test)]
use super::cos_queue_front;
// #1229 v7 per-bucket TX accounting + threshold-gated EWMA.
use super::exact_demand::{exact_demand_rate_bytes_consumable, record_exact_consumable_drain};
#[cfg(test)]
use super::exact_demand::{exact_demand_rate_bytes_for_mask, local_exact_demand_mask};
use super::fairness::account_flow_bucket_tx;
use super::flow_hash::cos_flow_bucket_index;

// #1035 P2: drain stage of the queue service pipeline split into
// a sibling submodule.
mod drain;
#[cfg(test)]
pub(in crate::afxdp) use drain::{
    drain_exact_local_fifo_items_to_scratch, drain_exact_local_items_to_scratch_flow_fair,
};
pub(in crate::afxdp) use drain::{
    drain_exact_local_fifo_items_to_scratch_with_gre_seq,
    drain_exact_local_items_to_scratch_flow_fair_with_gre_seq,
    drain_exact_prepared_fifo_items_to_scratch, drain_exact_prepared_items_to_scratch_flow_fair,
};
use drain::pop_committed_flow_bucket;
mod exact_oversub;
use exact_oversub::{exact_oversub_surplus_excluded_mask, record_exact_oversub_commit};

// #1035 P3 / #18803: service stage of the queue service pipeline (the four
// service_exact_*_queue_direct fns) split into local (`service.rs`) and
// prepared (`service_prepared.rs`) sibling submodules to stay below the
// #13065 800-LOC production-file ceiling, mirroring `submit_local.rs` /
// `submit_prepared.rs`.
mod service;
mod service_prepared;
#[cfg(test)]
use service::service_exact_local_queue_direct;
use service::service_exact_local_queue_direct_with_wfq;
#[cfg(test)]
use service_prepared::service_exact_prepared_queue_direct;
use service_prepared::service_exact_prepared_queue_direct_with_wfq;

// #1331: per-variant submit handlers split into flat sibling files,
// mirroring drain.rs / service.rs. submit_cos_batch below stays a
// thin match shim that dispatches to these handlers.
mod submit_local;
mod submit_prepared;
use submit_local::submit_local;
use submit_prepared::submit_prepared;

// #13065 (D1-14): selection, waterfill, and settlement stages split
// into flat sibling files, mirroring drain.rs / service.rs /
// submit_*.rs. mod.rs keeps the shared batch/selection types and the
// drain_shaped_tx orchestration. Pure code motion: no logic changed.
mod residual;
pub(in crate::afxdp) use residual::{v61_accrue_turn_credit, v61_settle_turn};
#[cfg(test)]
pub(in crate::afxdp) use residual::{
    V61_CREDIT_SHIFT, v61_funded_credits, v61_minimum_credits, v61_pace_share,
};
mod root_fair_acquire;
mod selectors;
mod settle;
mod waterfill;
mod waterfill_epoch;
use residual::{
    build_colocated_nonexact_turn_batch, nonexact_surplus_budget_under_exact_demand,
    reserve_nonexact_surplus_for_candidate, NonExactSurplusBudget,
};
#[cfg(test)]
pub(in crate::afxdp) use root_fair_acquire::publish_cos_nonexact_root_active_flows;
pub(in crate::afxdp) use root_fair_acquire::{
    publish_cos_nonexact_root_active_flows_at, select_nonexact_cos_guarantee_batch_into,
};
use root_fair_acquire::{
    NonExactRootOutcome, acquire_exact_visit_root, acquire_nonexact_batch_root,
    handle_nonexact_root_shortfall,
};
#[cfg(test)]
use residual::residual_rate_and_burst;

use selectors::{
    SurplusPass, exact_builder_head, nonexact_builder_head, select_cos_surplus_batch_filtered,
    select_exact_cos_guarantee_queue_with_context,
};
#[cfg(test)]
use selectors::select_exact_cos_guarantee_queue_with_lease_telemetry;
#[cfg(test)]
pub(in crate::afxdp) use settle::{
    estimate_cos_queue_wakeup_tick as estimate_cos_queue_wakeup_tick_for_test,
    estimate_cos_queue_wakeup_tick_with_epoch_end as estimate_cos_queue_wakeup_tick_with_epoch_end_for_test,
};
use settle::{
    COS_GUARANTEE_QUANTUM_MIN_BYTES, COS_GUARANTEE_VISIT_NS, build_cos_batch_from_queue,
    build_cos_batch_from_queue_capped, cos_batch_tx_made_progress, cos_guarantee_quantum_bytes,
    cos_surplus_quantum_bytes, cos_surplus_quantum_bytes_scaled, estimate_cos_queue_wakeup_tick,
    estimate_cos_queue_wakeup_tick_with_epoch_end, release_exact_local_scratch_frames,
    release_exact_prepared_scratch, restore_exact_local_scratch_to_queue_head_flow_fair,
    restore_exact_local_scratch_to_queue_head_flow_fair_queue_gone,
    restore_exact_prepared_scratch_to_queue_head_flow_fair,
    settle_exact_local_fifo_submission_queue_gone,
    settle_exact_local_scratch_submission_flow_fair_queue_gone,
    settle_exact_prepared_fifo_submission_queue_gone,
    settle_exact_prepared_scratch_submission_flow_fair,
    settle_exact_prepared_scratch_submission_flow_fair_queue_gone, submit_cos_batch,
    subtract_direct_cos_queue_bytes,
};
#[cfg(test)]
use settle::{COS_GUARANTEE_QUANTUM_MAX_BYTES, COS_SURPLUS_ROUND_QUANTUM_BYTES};
pub(in crate::afxdp) use settle::{
    cos_guarantee_visit_cap_bytes, settle_exact_local_fifo_submission,
    settle_exact_local_scratch_submission_flow_fair, settle_exact_prepared_fifo_submission,
};
use waterfill::select_exact_cos_guarantee_queue_waterfill;
use waterfill_epoch::{defer_v_min_skipped_waterfill_queue, refund_phase1_waterfill_honor};

#[cfg(test)]
pub(in crate::afxdp) use selectors::{
    select_cos_guarantee_batch, select_cos_guarantee_batch_with_fast_path,
    select_exact_cos_guarantee_queue_with_fast_path,
};
#[cfg(test)]
use selectors::{select_cos_surplus_batch, select_nonexact_cos_guarantee_batch};
#[cfg(test)]
use waterfill_epoch::apply_phase1_waterfill_honor_refund;

use super::tx_completion::{
    COS_TIMER_WHEEL_TICK_NS, acquire_root_for_batch, apply_cos_prepared_result,
    apply_cos_send_result, apply_direct_exact_send_result_fields, cos_exact_class_has_work,
    cos_exact_floor_on, cos_root_can_service_after_prime, cos_root_credit_per_batch,
    cos_tick_for_ns, count_park_reason, count_tx_ring_full_submit_stall,
    count_tx_ring_full_submit_stall_on_interfaces, park_cos_queue, prime_cos_root_for_service,
    publish_cos_exact_backlog_on_cos, record_exact_park_demand,
    record_exact_v8_undergrant_park_demand, refresh_cos_interface_activity,
    refresh_cos_interface_activity_on_cos, refund_unused_residual_surplus,
    republish_cos_exact_demand_if_changed, restore_cos_local_items_inner,
    restore_cos_prepared_items_inner, return_unspent_batch_root_credit, CoSServicePhase,
    ParkReason, RootGrantLimit,
};
// Back-edges to crate::afxdp::tx are XSK-ring / worker-binding /
// prepared-frame primitives — primitives that own the kernel ring
// state and are hosted there for that reason.
use crate::afxdp::tx::{
    TxError, TxRetryReason, maybe_wake_tx_fields, maybe_wake_tx_or_defer_fields,
    reap_tx_completions_fields, recycle_cancelled_prepared_offset_with_shared,
    remember_prepared_recycle, transmit_batch, transmit_prepared_queue,
};

pub(in crate::afxdp) enum CoSBatch {
    Local {
        queue_idx: usize,
        phase: CoSServicePhase,
        batch_bytes: u64,
        /// #19144: pre-submit reservation taken from `SharedCoSExactBacklog`
        /// (0 bytes unless this is an ordinary non-exact surplus batch under
        /// shared exact demand). Settled on transmit/retry/drop.
        residual_reservation: ResidualSurplusReservation,
        items: VecDeque<TxRequest>,
    },
    Prepared {
        queue_idx: usize,
        phase: CoSServicePhase,
        batch_bytes: u64,
        /// #19144: pre-submit reservation taken from `SharedCoSExactBacklog`
        /// (0 bytes unless this is an ordinary non-exact surplus batch under
        /// shared exact demand). Settled on transmit/retry/drop.
        residual_reservation: ResidualSurplusReservation,
        items: VecDeque<PreparedTxRequest>,
    },
}

impl CoSBatch {
    #[inline]
    pub(super) fn batch_bytes(&self) -> u64 {
        match self {
            Self::Local { batch_bytes, .. } | Self::Prepared { batch_bytes, .. } => *batch_bytes,
        }
    }

    #[inline]
    pub(super) fn set_residual_reservation(&mut self, reservation: ResidualSurplusReservation) {
        match self {
            Self::Local {
                residual_reservation,
                ..
            }
            | Self::Prepared {
                residual_reservation,
                ..
            } => *residual_reservation = reservation,
        }
    }
}

#[derive(Clone, Copy)]
enum ExactCoSQueueKind {
    Local,
    Prepared,
}

#[derive(Clone, Copy)]
pub(in crate::afxdp) struct ExactCoSQueueSelection {
    pub(in crate::afxdp) queue_idx: usize,
    pub(in crate::afxdp) secondary_budget: u64,
    kind: ExactCoSQueueKind,
    /// hb166 T-2: `Some` only for a Phase-1 HONORED waterfill selection,
    /// carrying the epoch honor that must be UNDONE if the service call
    /// makes zero TX progress. The waterfill selector debits the Phase-1
    /// budget and sets the honored-epoch bit at selection time; a
    /// zero-byte TX (ring full / no free frame / build Drop) must not
    /// burn the small class's 200 us epoch guarantee, so the service
    /// wrapper refunds the debit + clears the bit on `progress == false`.
    /// `None` for fast-path, Phase-2, and legacy-RR selections (which set
    /// no honor bit and debit no budget), so they refund nothing.
    phase1_honor: Option<Phase1HonorRefund>,
    /// True when selected by `waterfill_phase1_select` (for `VMinSkipped` telemetry).
    pub(in crate::afxdp) is_phase1: bool,
    /// #19091: true in spare-root mode (`spare_vtime_ns` only).
    pub(in crate::afxdp) wfq_spare: bool,
    /// #19091: rebase floor (`>= 1`) when oversub WFQ active; `0` when inactive.
    pub(in crate::afxdp) wfq_rebase_floor_ns: u64,
}

/// hb166 T-2: the Phase-1 waterfill honor to refund on a zero-byte-TX
/// service failure. Captured at selection so the service wrapper can undo
/// exactly what the selector committed, without re-deriving it.
#[derive(Clone, Copy)]
struct Phase1HonorRefund {
    /// Bytes debited from `waterfill_pass1_remaining_bytes` at selection
    /// (the queue's stable `phase1_cost`), to add back on no-progress.
    cost_bytes: u64,
    /// Ascending-vec ordinal `i` whose bit was set in
    /// `waterfill_honored_epoch_bits`; used to clear that honor on refund.
    bit_ordinal: usize,
}

pub(in crate::afxdp) enum ExactCoSScratchBuild {
    Ready,
    Drop {
        error: String,
        dropped_bytes: u64,
    },
    /// The first pop was withheld by the queue-local cross-worker brake;
    /// unlike `Ready` with empty scratch, another queue may still send.
    VMinSkipped,
    MirrorTxFrameReserve {
        dropped_bytes: u64,
    },
}

/// A queue-local V_min brake or empty build is not an interface-wide TX failure.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExactServiceOutcome {
    Sent,
    VMinSkipped,
    /// #19227: exact scratch build produced zero frames without TX backpressure
    /// (free TX frames remained available on Local, or Prepared build was empty).
    /// Refund any Phase-1 honor and fall through to non-exact service.
    EmptyBuild,
    NoProgress,
}

impl From<bool> for ExactServiceOutcome {
    #[inline]
    fn from(progress: bool) -> Self {
        if progress {
            Self::Sent
        } else {
            Self::NoProgress
        }
    }
}

/// #751: one drain pass through the binding's CoS interfaces. Returns
/// the (root_ifindex, queue_idx, queue_id) that was actually serviced
/// so the caller can attribute the drain latency to the specific
/// queue's per-queue atomics without walking the queues vec a second
/// time.
///
/// `queue_idx` is the stable position within `root.queues` captured
/// at selection time. The drain path mutates queue state (tokens,
/// queued_bytes) but does not reorder or reshape `root.queues`
/// within a single drain pass, so using the idx for direct indexed
/// access is safe and avoids the O(#queues) linear scan by
/// `queue_id` that the first revision of this PR used (Copilot
/// review).
///
/// `queue_id` is retained as a stable 8-bit identifier for the
/// snapshot and telemetry paths which key on id, not idx.
pub(in crate::afxdp) struct DrainedQueueRef {
    pub(in crate::afxdp) root_ifindex: i32,
    pub(in crate::afxdp) queue_idx: usize,
    pub(in crate::afxdp) queue_id: u8,
}

#[inline]
fn record_cos_queue_lease_acquire(
    binding: &mut BindingWorker,
    telemetry: CoSQueueLeaseAcquireTelemetry,
) {
    binding.cos.cos_queue_lease_acquire_v8_calls = binding
        .cos
        .cos_queue_lease_acquire_v8_calls
        .wrapping_add(telemetry.v8_calls);
    binding.cos.cos_queue_lease_acquire_v8_granted_bytes = binding
        .cos
        .cos_queue_lease_acquire_v8_granted_bytes
        .wrapping_add(telemetry.v8_granted_bytes);
    // #1782 Step-1 (ii): flush the selector-attributed per-cause
    // under-grant counts into the worker-local accumulator published
    // at the ~1s runtime tick.
    binding
        .cos
        .cos_queue_lease_undergrants
        .add_assign(&telemetry.v8_undergrants);
}

#[inline]
pub(in crate::afxdp) fn drain_shaped_tx(
    binding: &mut BindingWorker,
    now_ns: u64,
    shared_recycles: &mut Vec<(u32, u64)>,
) -> Option<DrainedQueueRef> {
    if binding.cos.cos_nonempty_interfaces == 0 || binding.cos.cos_interface_order.is_empty() {
        return None;
    }
    let start = binding.cos.cos_interface_rr % binding.cos.cos_interface_order.len();
    for offset in 0..binding.cos.cos_interface_order.len() {
        let root_ifindex = binding.cos.cos_interface_order
            [(start + offset) % binding.cos.cos_interface_order.len()];
        let Some(root) = binding.cos.cos_interfaces.get(&root_ifindex) else {
            continue;
        };
        if root.nonempty_queues == 0 {
            continue;
        }
        if !cos_root_can_service_after_prime(root, now_ns) {
            continue;
        }
        if !prime_cos_root_for_service(binding, root_ifindex, now_ns) {
            continue;
        }
        let step = drain_primed_cos_root(binding, root_ifindex, now_ns, shared_recycles);
        // #18748 review cycle 3 (Rule 2) + #19075: a per-batch shaped root
        // holds no root credit between drains; whatever this drain acquired
        // and did not spend goes back now, on every exit.
        return_unspent_batch_root_credit(&mut binding.cos, root_ifindex);
        match step {
            PrimedRootStep::Nothing => continue,
            PrimedRootStep::Serviced(serviced) => {
                binding.cos.cos_interface_rr =
                    (start + offset + 1) % binding.cos.cos_interface_order.len();
                return serviced;
            }
        }
    }
    None
}

/// What one drain pass over a primed root did.
enum PrimedRootStep {
    /// Nothing selected; the drain moves on to the next root.
    Nothing,
    /// A batch was selected on this root (sent or not); the drain returns.
    Serviced(Option<DrainedQueueRef>),
}

#[inline]
fn drain_primed_cos_root(
    binding: &mut BindingWorker,
    root_ifindex: i32,
    now_ns: u64,
    shared_recycles: &mut Vec<(u32, u64)>,
) -> PrimedRootStep {
    // #19025: after this binding's exact class has been served, its
    // colocated non-exact queue gets one turn ahead of the next exact
    // service (`build_colocated_nonexact_turn_batch`).
    if let Some(batch) = build_colocated_nonexact_turn_batch(binding, root_ifindex, now_ns) {
        let located = cos_batch_queue_ref(binding, root_ifindex, &batch);
        #[cfg(test)]
        if let Some(root) = binding.cos.cos_interfaces.get_mut(&root_ifindex) {
            root.v61_test.turn_submits += 1;
        }
        let sent = submit_cos_batch(binding, root_ifindex, batch, now_ns, shared_recycles);
        if let Some(root) = binding.cos.cos_interfaces.get_mut(&root_ifindex) {
            root.nonexact_turn = false;
        }
        if sent {
            return PrimedRootStep::Serviced(located.map(|(queue_idx, queue_id)| {
                DrainedQueueRef {
                    root_ifindex,
                    queue_idx,
                    queue_id,
                }
            }));
        }
        // #19025 review (Codex F2): the turn sent nothing (a Local batch
        // with no free TX frame, for one); exact service must not wait
        // behind it, so fall through to the exact pass.
    }
    let mut lease_telemetry = CoSQueueLeaseAcquireTelemetry::default();
    if let Some(serviced) = service_exact_guarantee_queue_direct_with_info(
        binding,
        root_ifindex,
        now_ns,
        shared_recycles,
        &mut lease_telemetry,
    ) {
        record_cos_queue_lease_acquire(binding, lease_telemetry);
        if serviced.is_some()
            && let Some(root) = binding.cos.cos_interfaces.get_mut(&root_ifindex)
        {
            root.nonexact_turn = true;
        }
        return PrimedRootStep::Serviced(serviced);
    }
    record_cos_queue_lease_acquire(binding, lease_telemetry);
    // #18748 (Codex P2 on 2c985b38fa): an exact selection that did not send
    // (a V_min skip, a short own-token or TX-frame pass) may still hold the
    // root credit it acquired for its visit with the whole pool. Give it back
    // before the non-exact fallback, which must acquire under its own limit
    // (the pool floor) instead of spending credit acquired for exact service.
    return_unspent_batch_root_credit(&mut binding.cos, root_ifindex);
    // #18748 review (R6 P2): the exact pass made no progress, but its
    // selector may have topped an exact queue up and parked it on root;
    // peers must see that demand now, not at the next enqueue.
    let local_exact_demand =
        republish_cos_exact_demand_if_changed(&binding.cos, binding.slot, root_ifindex);
    let Some(batch) =
        build_nonexact_cos_batch_with_demand(binding, root_ifindex, now_ns, local_exact_demand)
    else {
        return PrimedRootStep::Nothing;
    };
    // #751: capture both queue_idx (stable Vec position) and
    // queue_id (stable u8 identifier) BEFORE submit_cos_batch
    // takes ownership of the batch. Pre-Copilot-review this
    // resolved only queue_id and the outer loop did a linear
    // scan by id; now we carry the idx through for direct
    // indexed access.
    let located = cos_batch_queue_ref(binding, root_ifindex, &batch);
    if submit_cos_batch(binding, root_ifindex, batch, now_ns, shared_recycles) {
        return PrimedRootStep::Serviced(located.map(|(queue_idx, queue_id)| DrainedQueueRef {
            root_ifindex,
            queue_idx,
            queue_id,
        }));
    }
    PrimedRootStep::Serviced(None)
}

#[inline]
fn cos_batch_queue_ref(
    binding: &BindingWorker,
    root_ifindex: i32,
    batch: &CoSBatch,
) -> Option<(usize, u8)> {
    let queue_idx = match batch {
        CoSBatch::Local { queue_idx, .. } | CoSBatch::Prepared { queue_idx, .. } => *queue_idx,
    };
    binding
        .cos
        .cos_interfaces
        .get(&root_ifindex)
        .and_then(|root| root.queues.get(queue_idx))
        .map(|queue| (queue_idx, queue.queue_id()))
}

/// The non-exact batch build as the unit tests drive it: the local demand
/// mask computed here instead of handed over by the drain pass.
#[cfg(test)]
#[inline]
fn build_nonexact_cos_batch(
    binding: &mut BindingWorker,
    root_ifindex: i32,
    now_ns: u64,
) -> Option<CoSBatch> {
    let local_exact_demand = binding
        .cos
        .cos_interfaces
        .get(&root_ifindex)
        .map(local_exact_demand_mask)
        .unwrap_or(ExactDemandQueueMask::EMPTY);
    build_nonexact_cos_batch_with_demand(binding, root_ifindex, now_ns, local_exact_demand)
}

/// `local_exact_demand` is this binding's local demand mask for the root,
/// computed once per drain pass (`republish_cos_exact_demand_if_changed`).
#[inline]
fn build_nonexact_cos_batch_with_demand(
    binding: &mut BindingWorker,
    root_ifindex: i32,
    now_ns: u64,
    local_exact_demand: ExactDemandQueueMask,
) -> Option<CoSBatch> {
    // #4972: borrow the shared exact-backlog `Arc` from the disjoint
    // `cos_fast_interfaces` field rather than cloning it per non-exact
    // batch build. It coexists with the `cos_interfaces` mutable borrow
    // below — the same borrow-split `queue_fast_path` (a few lines down)
    // already relies on.
    let shared_exact_backlog = binding
        .cos
        .cos_fast_interfaces
        .get(&root_ifindex)
        .and_then(|iface_fast| iface_fast.shared_exact_backlog.as_ref());
    let binding_slot = binding.slot;
    // #4265 (R-2): the non-exact guarantee refill now routes through the
    // shared queue lease (when the coordinator built one for a sharded
    // non-exact guaranteed queue) so admission is metered class-wide
    // instead of per-worker. The fast-path slice reads the disjoint
    // `cos_fast_interfaces` field, so it coexists with the `cos_interfaces`
    // mutable borrow below (same borrow-split the exact direct path uses).
    let queue_fast_path = binding
        .cos
        .cos_fast_interfaces
        .get(&root_ifindex)
        .map(|iface_fast| iface_fast.queue_fast_path.as_slice())
        .unwrap_or(&[]);
    // #4973: split-borrow the per-worker reusable Local/Prepared batch deques
    // from their disjoint `WorkerCos` fields alongside the `cos_interfaces`
    // mutable borrow (the same disjoint-field borrow-split `queue_fast_path` /
    // `shared_exact_backlog` above already rely on). The selected batch build
    // `mem::take`s the matching deque into the `CoSBatch`; the submit handler
    // drains it empty and stores it back, so the shaped-TX drain reuses the
    // ring-buffer allocation instead of `VecDeque::new()`ing per batch.
    // Borrow the fields directly (not through an intermediate `&mut
    // binding.cos`, which would conflict with the still-live shared borrow of
    // `binding.cos.cos_fast_interfaces` held by `queue_fast_path`). An explicit
    // `match` (not `.or_else`) keeps the surplus fallback out of a closure that
    // would try to re-capture the scratch references.
    let selected = {
        let local_scratch = &mut binding.cos.cos_local_batch_scratch;
        let prepared_scratch = &mut binding.cos.cos_prepared_batch_scratch;
        let root = binding.cos.cos_interfaces.get_mut(&root_ifindex)?;
        publish_cos_nonexact_root_active_flows_at(root, now_ns);
        // #19023: on private single-worker roots (`shared_exact_backlog == None`),
        // clear the estimator whenever local exact demand empties so the next
        // exact wake-up always starts in cold start at configured rate.
        if shared_exact_backlog.is_none() && local_exact_demand.is_empty() {
            root.exact_consumable.reset();
        }
        // #19023: reserve each demanding slot's consumable exact rate
        // (`min(configured, measured * headroom)`, falling back to configured
        // during cold start), clamped per-class and by union configured rate.
        let exact_demand_rate = exact_demand_rate_bytes_consumable(
            root,
            local_exact_demand,
            shared_exact_backlog.map(|backlog| &**backlog),
            binding_slot,
            now_ns,
        );
        // #18748 (the demand-gated pool floor) + #19075: every shaped root
        // with a shared lease acquires root per batch (Rule 2). Only a root
        // with an exact class evaluates the exact-demand pool floor (leaving
        // one frame of the root lease's available pool while an exact class
        // has work and for a hold after it); roots without an exact class
        // skip the queue walk and take `RootGrantLimit::FULL`.
        let (floor_on, exact_has_work) = if cos_root_credit_per_batch(root)
            && !root.exact_queues_by_rate_ascending.is_empty()
        {
            let has_work = cos_exact_class_has_work(
                root,
                shared_exact_backlog.map(|backlog| &**backlog),
                binding.slot,
            );
            (cos_exact_floor_on(root, has_work, now_ns), has_work)
        } else {
            (false, false)
        };
        let root_limit = match root.shared_root_lease.as_ref() {
            Some(lease) if floor_on && exact_has_work => {
                RootGrantLimit::nonexact(lease.max_total_leased())
            }
            Some(lease) if floor_on => RootGrantLimit::nonexact_in_hold(lease.max_total_leased()),
            _ => RootGrantLimit::FULL,
        };
        match select_nonexact_cos_guarantee_batch_into(
            root,
            queue_fast_path,
            now_ns,
            root_limit,
            local_scratch,
            prepared_scratch,
        ) {
            Some(batch) => {
                // #19100 v6.1 (Codex v6 P1-5): every non-exact build states
                // whether its batch is a turn, so a turn left unsettled by
                // Retry/Drop can never exempt this batch at settlement.
                root.v6_inflight_turn = false;
                Some(batch)
            }
            None => {
                let nonexact_budget = nonexact_surplus_budget_under_exact_demand(
                    root,
                    now_ns,
                    exact_demand_rate,
                    shared_exact_backlog.map(|backlog| &**backlog),
                );
                let surplus_excluded = exact_oversub_surplus_excluded_mask(
                    root,
                    shared_exact_backlog.map(|backlog| &**backlog),
                    binding_slot,
                    now_ns,
                );
                let surplus_pass = if surplus_excluded.is_empty() {
                    SurplusPass::Ordinary
                } else {
                    SurplusPass::OrdinaryExcluding(surplus_excluded)
                };
                let batch = select_cos_surplus_batch_filtered(
                    root,
                    now_ns,
                    surplus_pass,
                    nonexact_budget,
                    root_limit,
                    local_scratch,
                    prepared_scratch,
                );
                root.v6_inflight_turn = false;
                batch
            }
        }
    };
    // #19073: do NOT call `refresh_cos_interface_activity` here before
    // `submit_cos_batch` settles the built batch. When `selected` popped the
    // last resident items from the worker's queue(s), a pre-submit refresh
    // saw `old_nonempty > 0 && new_nonempty == 0` and immediately ran
    // `release_cos_root_lease_on_cos` (and `release_unused_v8` on any empty
    // guaranteed queue), refunding the in-flight batch's root credit back to
    // `SharedCoSRootLease::available_tokens` before transmit; `submit_cos_batch`
    // then transmitted the batch unshaped and `consume(sent_bytes)` subtracted
    // from concurrent peers' `outstanding_leased_tokens`. Every exit arm of
    // `submit_local` / `submit_prepared` (Ok / Retry / Drop) already calls
    // `refresh_cos_interface_activity` at the true post-submit settle boundary,
    // matching `build_colocated_nonexact_turn_batch`.
    selected
}

/// The root lease a selector acquires from per batch: `Some` only on a root
/// that takes root credit per batch (`per_batch`, from
/// `cos_root_credit_per_batch`). Takes the one field so a selector can call
/// it while it holds a queue of the same root.
#[inline]
fn per_batch_root_lease(
    per_batch: bool,
    lease: &Option<Arc<SharedCoSRootLease>>,
) -> Option<&SharedCoSRootLease> {
    if per_batch {
        lease.as_deref()
    } else {
        None
    }
}

/// #751: variant that additionally reports which queue was actually
/// serviced so the caller can attribute per-queue drain latency.
///   * `Some(Some(ref))` — exact-guarantee selection made TX progress.
///   * `Some(None)` — an exact service attempt hit interface-wide TX
///     backpressure or a build drop (`ExactServiceOutcome::NoProgress`;
///     Phase-1 honor is refunded).
///   * `None` — no exact selection, all selected queues were V_min
///     throttled, or an exact build was empty without TX backpressure
///     (`ExactServiceOutcome::EmptyBuild`, Phase-1 honor refunded);
///     caller returns unspent root credit and falls through to non-exact
///     service.
#[inline]
fn service_exact_guarantee_queue_direct_with_info(
    binding: &mut BindingWorker,
    root_ifindex: i32,
    now_ns: u64,
    shared_recycles: &mut Vec<(u32, u64)>,
    lease_telemetry: &mut CoSQueueLeaseAcquireTelemetry,
) -> Option<Option<DrainedQueueRef>> {
    // A V_min skip affects only the selected queue. Try at most one visit
    // per queue, then allow non-exact queues (and other interfaces) to run.
    for _ in 0..binding.cos.cos_interfaces.get(&root_ifindex)?.queues.len() {
        let selection = {
            let iface_fast = binding.cos.cos_fast_interfaces.get(&root_ifindex)?;
            let queue_fast_path = iface_fast.queue_fast_path.as_slice();
            let shared_exact_backlog = iface_fast.shared_exact_backlog.as_deref();
            let binding_slot = binding.slot;
            let root = binding.cos.cos_interfaces.get_mut(&root_ifindex)?;
            select_exact_cos_guarantee_queue_with_context(
                root,
                queue_fast_path,
                shared_exact_backlog,
                binding_slot,
                now_ns,
                lease_telemetry,
            )?
        };
        let queue_id = binding
            .cos
            .cos_interfaces
            .get(&root_ifindex)
            .and_then(|root| root.queues.get(selection.queue_idx))
            .map(|queue| queue.queue_id());

        let outcome = match selection.kind {
            ExactCoSQueueKind::Local => service_exact_local_queue_direct_with_wfq(
                binding,
                root_ifindex,
                selection.queue_idx,
                selection.secondary_budget,
                selection.wfq_spare,
                selection.wfq_rebase_floor_ns,
                now_ns,
                shared_recycles,
            ),
            ExactCoSQueueKind::Prepared => service_exact_prepared_queue_direct_with_wfq(
                binding,
                root_ifindex,
                selection.queue_idx,
                selection.secondary_budget,
                selection.wfq_spare,
                selection.wfq_rebase_floor_ns,
                now_ns,
                shared_recycles,
            ),
        };
        match outcome {
            ExactServiceOutcome::Sent => {
                return Some(queue_id.map(|queue_id| DrainedQueueRef {
                    root_ifindex,
                    queue_idx: selection.queue_idx,
                    queue_id,
                }));
            }
            ExactServiceOutcome::EmptyBuild => {
                if let Some(refund) = selection.phase1_honor {
                    refund_phase1_waterfill_honor(
                        binding,
                        root_ifindex,
                        selection.queue_idx,
                        refund,
                    );
                }
                return None;
            }
            ExactServiceOutcome::NoProgress => {
                if let Some(refund) = selection.phase1_honor {
                    refund_phase1_waterfill_honor(
                        binding,
                        root_ifindex,
                        selection.queue_idx,
                        refund,
                    );
                }
                return Some(None);
            }
            ExactServiceOutcome::VMinSkipped => {
                if let Some(root) = binding.cos.cos_interfaces.get_mut(&root_ifindex) {
                    defer_v_min_skipped_waterfill_queue(root, &selection);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests;
