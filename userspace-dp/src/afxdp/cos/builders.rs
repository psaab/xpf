// CoS interface-runtime construction. `ensure_cos_interface_runtime`
// sits on the steady-state enqueue path (every enqueue checks
// whether the runtime exists for the egress ifindex) and carries
// `#[inline]`.

use std::collections::VecDeque;

use super::cos_effective_burst_bytes;
#[cfg(test)]
use super::COS_MIN_BURST_BYTES;
use super::admission::apply_cos_queue_flow_fair_promotion;
use super::tx_completion::cos_tick_for_ns;
use crate::afxdp::types::{
    COS_PRIORITY_LEVELS, CoSInterfaceConfig, CoSInterfaceRuntime, CoSOversubscriptionPolicy,
    CoSQueueConfigState, CoSQueueDropCounters, CoSQueueHotState, CoSQueueOwnerProfile,
    CoSQueueRuntime, CoSQueueSojourn, CoSQueueTelemetry, CoSQueueWaterfillCounters,
    CoSTimerWheelRuntime, ExactConsumableEstimator, ExactDemandQueueMask,
    ForwardingState, VMinQueueState,
};
use crate::afxdp::worker::BindingWorker;
#[allow(unused_imports)]
use CoSOversubscriptionPolicy as _;

#[inline]
pub(in crate::afxdp) fn ensure_cos_interface_runtime(
    binding: &mut BindingWorker,
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    now_ns: u64,
) -> bool {
    if egress_ifindex <= 0 {
        return false;
    }
    // #774 fast path: if the runtime is already materialised,
    // that's the dominant case on steady state. A single
    // `contains_key` on the cos_interfaces hot map skips the two
    // forwarding.cos.interfaces + cos_fast_interfaces lookups
    // and the later-pass duplicate. Profiled at 0.9% CPU before
    // this fix.
    if binding.cos.cos_interfaces.contains_key(&egress_ifindex) {
        return true;
    }
    // #1755: the build/insert tail materialises a ~36 KB `CoSInterfaceRuntime`
    // by value, which forces a `__rust_probestack` 36 KB-frame loop. With
    // this `#[inline]` outer fn doing only the two early-exits above, that
    // probe ran on EVERY ingress packet before the `contains_key` hot exit.
    // Out-line the cold tail so the 36 KB frame lives only in the callee,
    // which fires at most once per (binding, egress-ifindex).
    ensure_cos_interface_runtime_cold(binding, forwarding, egress_ifindex, now_ns)
}

#[cold]
#[inline(never)]
fn ensure_cos_interface_runtime_cold(
    binding: &mut BindingWorker,
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    now_ns: u64,
) -> bool {
    let Some(config) = forwarding.cos.interfaces.get(&egress_ifindex) else {
        return false;
    };
    if !binding
        .cos
        .cos_fast_interfaces
        .contains_key(&egress_ifindex)
    {
        return false;
    }
    let mut runtime = build_cos_interface_runtime(config, now_ns);
    // #19311: attach the worker-local UMEM CoS fill-frame ledger to every
    // materialized queue so all push/pop/settle/demote/reset/drop transitions
    // maintain exact per-ingress-slot pinned fill-frame counts.
    let fill_ledger = binding.umem.fill_ledger();
    for queue in &mut runtime.queues {
        queue.fill_ledger = Some(std::rc::Rc::clone(&fill_ledger));
        queue.egress_ifindex = egress_ifindex;
    }
    if let Some(iface_fast) = binding.cos.cos_fast_interfaces.get(&egress_ifindex) {
        // #13073: snapshot the root lease onto the runtime so shared_exact
        // admission never needs the fast map again (refreshed on swap by
        // `refresh_cos_runtime_shared_root_leases`).
        runtime.shared_root_lease = iface_fast.shared_root_lease.clone();
        apply_cos_queue_flow_fair_promotion(
            &mut runtime,
            &iface_fast.queue_fast_path,
            binding.worker_id,
        );
    }
    binding.cos.cos_interfaces.insert(egress_ifindex, runtime);
    binding.cos.cos_interface_order.push(egress_ifindex);
    binding.cos.cos_interface_order.sort_unstable();
    true
}

pub(in crate::afxdp) fn build_cos_interface_runtime(
    config: &CoSInterfaceConfig,
    now_ns: u64,
) -> CoSInterfaceRuntime {
    let mut queue_indices_by_priority: [Vec<usize>; COS_PRIORITY_LEVELS] =
        std::array::from_fn(|_| Vec::new());
    for (idx, queue) in config.queues.iter().enumerate() {
        let priority = usize::from(queue.priority).min(COS_PRIORITY_LEVELS - 1);
        queue_indices_by_priority[priority].push(idx);
    }
    // #1614 A1: pre-sort exact queues by ascending `transmit_rate_bytes`
    // for the GuaranteeRate waterfill phase-1 greedy honor loop. Built
    // once at config-apply time; runtime is read-only. Stable sort so
    // queues with identical rates retain their original (queue_id)
    // order, eliminating AGY r2 #1's equal-rate starvation concern.
    let mut exact_queues_by_rate_ascending: Vec<usize> = (0..config.queues.len())
        .filter(|&idx| config.queues[idx].exact && config.queues[idx].guarantee_enabled)
        .collect();
    exact_queues_by_rate_ascending
        .sort_by_key(|&idx| config.queues[idx].transmit_rate_bytes);
    // #9365: the exact-demand mask (`ExactDemandQueueMask`) has one bit per
    // index into `queues`, sized for every u8 queue id. More queues than that
    // can only come from a tolerated config that breaks the strict
    // forwarding-class <-> queue bijection. Past it the mask saturates: exact
    // queues beyond the tracked range count as demanding whenever any exact
    // queue does, and a backlog on one of them reserves every exact queue's
    // rate. This warning is emitted only during runtime construction.
    if config.queues.len() > ExactDemandQueueMask::BITS {
        eprintln!(
            "xpf-userspace-dp: CoS interface has {} queues (>{}); exact-demand \
             tracking is capped there, so exact queues past it are reserved \
             whenever any exact queue is backlogged",
            config.queues.len(),
            ExactDemandQueueMask::BITS
        );
    }
    // #916: transparent root. When `shaping_rate_bytes == 0` the root
    // bucket is bypassed by `maybe_top_up_cos_root_lease`; pre-fill
    // tokens to the burst cap so the very first packet doesn't see
    // an empty bucket on the cold path before the first top-up call.
    let initial_root_tokens = if config.shaping_rate_bytes == 0 {
        cos_effective_burst_bytes(config.burst_bytes)
    } else {
        0
    };
    let waterfill_honored_epoch_bits =
        vec![0; exact_queues_by_rate_ascending.len().div_ceil(u64::BITS as usize)];
    let waterfill_v_min_deferred_bits = vec![0; waterfill_honored_epoch_bits.len()];

    CoSInterfaceRuntime {
        shaping_rate_bytes: config.shaping_rate_bytes,
        burst_bytes: cos_effective_burst_bytes(config.burst_bytes),
        tokens: initial_root_tokens,
        nonexact_surplus_under_exact_tokens: 0,
        nonexact_surplus_under_exact_last_refill_ns: 0,
        parked_exact_demand: ExactDemandQueueMask::EMPTY,
        parked_v8_undergrant_demand: ExactDemandQueueMask::EMPTY,
        exact_consumable: ExactConsumableEstimator::default(),
        exact_work_seen_ns: 0,
        next_root_retry_ns: 0,
        next_root_retry_priority: u8::MAX,
        next_root_retry_head_len: 0,
        nonexact_root_fair_tag: 0,
        nonexact_root_fair_reserved: 0,
        published_nonexact_active_flows: 0,
        nonexact_turn: false,
        v6_epoch: 0,
        v61_byte_credit: 0,
        v61_opp_credit: 0,
        v61_pace_share: 0,
        v6_anchor_ns: 0,
        v6_exact_at_epoch_start: 0,
        v6_turn_sent: 0,
        v6_credit_rem: 0,
        v6_credit_den: 0,
        v6_min_turn_done: false,
        v6_inflight_turn: false,
        v61_opp_rem: 0,
        v61_pace_valid: false,
        #[cfg(test)]
        v61_test: Default::default(),
        default_queue: config.default_queue,
        nonempty_queues: 0,
        runnable_queues: 0,
        shared_root_lease: None,
        oversubscription_policy: config.oversubscription_policy,
        oversubscription_guarantee_fraction: config.oversubscription_guarantee_fraction,
        priority_low_min_share_bytes: config.priority_low_min_share_bytes,
        priority_low_reserved_tokens: 0,
        priority_low_last_refill_ns: now_ns,
        exact_queues_by_rate_ascending,
        waterfill_pass1_remaining_bytes: 0,
        waterfill_phase2_cursor: 0,
        waterfill_honored_epoch_bits,
        waterfill_v_min_deferred_bits,
        waterfill_epochs: 0,
        waterfill_phase1_budget_breaks: 0,
        // #1743: 0 forces the first selector call to take the budget-spent
        // refill path (pass1 starts at 0) which seeds epoch_start_ns to
        // the live now_ns; from then on the time-based refresh drives it.
        waterfill_epoch_start_ns: 0,
        // #1743 (Codex r3): true forces the first refill to also clear the
        // honored bitset (a clean first epoch); the Phase-2 wrap path
        // re-arms it on each genuine epoch boundary.
        waterfill_epoch_wrap_pending: true,
        waterfill_v_min_skipped_epoch: false,
        exact_guarantee_rr: 0,
        nonexact_guarantee_rr: 0,
        #[cfg(test)]
        legacy_guarantee_rr: 0,
        queues: config
            .queues
            .iter()
            .map(|queue| CoSQueueRuntime {
                config: CoSQueueConfigState {
                    queue_id: queue.queue_id,
                    priority: queue.priority,
                    transmit_rate_bytes: queue.transmit_rate_bytes,
                    guarantee_enabled: queue.guarantee_enabled,
                    exact: queue.exact,
                    // #915: copy the opt-in flag from the intermediate
                    // CoSQueueConfig (populated in forwarding_build.rs
                    // from CoSSchedulerSnapshot.surplus_sharing).
                    surplus_sharing: queue.surplus_sharing,
                    equal_flow_enforcement: queue.equal_flow_enforcement,
                    // #1735: set by `promote_cos_queue_flow_fair`. The
                    // runtime flow-fair gate is `flow_fair_state.is_some()`;
                    // this bit only marks eligibility for lazy promotion.
                    flow_fair_eligible: false,
                    // Populated by `promote_cos_queue_flow_fair` from the
                    // live `WorkerCoSQueueFastPath.shared_exact` signal.
                    shared_exact: false,
                    surplus_weight: queue.surplus_weight,
                    buffer_bytes: cos_effective_burst_bytes(queue.buffer_bytes),
                    // #1614 A3: copy CoDel target from intermediate
                    // CoSQueueConfig (populated in forwarding_build
                    // /cos.rs from CoSSchedulerSnapshot.codel_target_ns).
                    codel_target_ns: queue.codel_target_ns,
                },
                hot: CoSQueueHotState {
                    surplus_deficit: 0,
                    // #916: transparent queue (no scheduler rate AND
                    // no parent shaping rate). Pre-fill tokens to the
                    // buffer cap; otherwise an exact queue starts at 0
                    // and waits forever for a top-up that never arrives.
                    //
                    // #5156 (init half): a non-exact LEASE-METERED queue
                    // (`is_shared_lease_metered`) also starts at 0, exactly
                    // like exact. Its buffer_bytes are then acquired through
                    // the shared queue lease at runtime
                    // (`maybe_top_up_cos_queue_lease` -> `acquire_via_lease`),
                    // charging the lease's `outstanding` word. Pre-filling
                    // it un-metered (the old `else` arm) put buffer_bytes ×
                    // N_workers into circulation with no matching shared
                    // charge, defeating the #4265 metering at startup and
                    // leaving the teardown give-back nothing consistent to
                    // return. Only a truly un-leased non-exact queue
                    // (single-owner low-rate: a private per-worker bucket,
                    // no shared lease) keeps pre-filling its burst.
                    tokens: if queue.transmit_rate_bytes == 0 {
                        cos_effective_burst_bytes(queue.buffer_bytes)
                    } else if queue.exact || queue.is_shared_lease_metered() {
                        0
                    } else {
                        cos_effective_burst_bytes(queue.buffer_bytes)
                    },
                    last_refill_ns: if queue.exact && queue.transmit_rate_bytes != 0 {
                        0
                    } else {
                        now_ns
                    },
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
                    local_item_count: 0,
                    pinned_fill_frames: 0,
                    cos_demote_empty_settles: 0,
                },
                flow_fair_state: None,
                v_min: VMinQueueState {
                    vtime_floor: None,
                    worker_id: 0,
                    slot_participating: false,
                    consecutive_v_min_skips: 0,
                    v_min_suspended_remaining: 0,
                    v_min_hard_cap_overrides_scratch: 0,
                    v_min_throttles_scratch: 0,
                    v_min_suspended_batches_scratch: 0,
                    v_min_suspension_window: super::queue_ops::V_MIN_SUSPENSION_BATCHES,
                    v_min_pop_count: 0,
                },
                telemetry: CoSQueueTelemetry {
                    drop_counters: CoSQueueDropCounters::default(),
                    waterfill_counters: CoSQueueWaterfillCounters::default(),
                    owner_profile: CoSQueueOwnerProfile::new(),
                    sojourn: CoSQueueSojourn::default(),
                },
                queue_lease_v8: None,
                fill_ledger: None,
                egress_ifindex: 0,
            })
            .collect(),
        queue_indices_by_priority,
        rr_index_by_priority: [0; COS_PRIORITY_LEVELS],
        timer_wheel: CoSTimerWheelRuntime {
            current_tick: cos_tick_for_ns(now_ns),
            level0: std::array::from_fn(|_| Vec::new()),
            level1: std::array::from_fn(|_| Vec::new()),
            scratch: Default::default(),
        },
    }
}

/// #13073: re-snapshot every materialized interface runtime's root lease
/// from a freshly assigned `cos_fast_interfaces` map. Lease-set changes
/// (worker join/leave) arrive as a whole-map swap on the worker loop; a
/// runtime that kept its materialization-time lease would keep admitting
/// shared_exact traffic at a stale shard count. Must be called after every
/// `binding.cos.cos_fast_interfaces = ...` assignment. Cold path.
pub(in crate::afxdp) fn refresh_cos_runtime_shared_root_leases(binding: &mut BindingWorker) {
    // #15949 (H35-02): collect (queue, fast-path) pairs first so the root
    // lease refresh and the per-queue vtime_floor/shared_exact refresh share
    // one fast-map lookup per interface. Materialized queues cached their
    // floor Arc + shared_exact at promotion; without this they keep
    // publishing into the dead pre-swap Arc while peers read the new one.
    let mut updates: Vec<(
        i32,
        usize,
        Option<std::sync::Arc<crate::afxdp::types::SharedCoSQueueVtimeFloor>>,
        bool,
    )> = Vec::new();
    for (root_ifindex, root) in binding.cos.cos_interfaces.iter_mut() {
        root.shared_root_lease = binding
            .cos
            .cos_fast_interfaces
            .get(root_ifindex)
            .and_then(|iface_fast| iface_fast.shared_root_lease.clone());
        if let Some(iface_fast) = binding.cos.cos_fast_interfaces.get(root_ifindex) {
            for (idx, queue) in root.queues.iter().enumerate() {
                if let Some(qf) = iface_fast.queue_fast_path.get(idx) {
                    // Only queues already promoted (flow-fair state present)
                    // carry a cached floor; never-promoted queues must not
                    // gain one here (publish path expects flow_fair).
                    if queue.flow_fair_state.is_some() {
                        updates.push((*root_ifindex, idx, qf.vtime_floor.clone(), qf.shared_exact));
                    }
                }
            }
        }
    }
    for (root_ifindex, idx, floor, shared_exact) in updates {
        if let Some(queue) = binding
            .cos
            .cos_interfaces
            .get_mut(&root_ifindex)
            .and_then(|root| root.queues.get_mut(idx))
        {
            if queue.v_min.slot_participating {
                if let Some(old_floor) = queue.v_min.vtime_floor.as_ref() {
                    if let Some(slot) = old_floor.slots.get(queue.v_min.worker_id as usize) {
                        slot.release_participation_and_maybe_vacate();
                    }
                }
                queue.v_min.slot_participating = false;
            }
            queue.v_min.vtime_floor = floor;
            queue.config.shared_exact = shared_exact;
            if shared_exact
                && queue
                    .flow_fair_state
                    .as_ref()
                    .is_some_and(|ff| ff.active_flow_buckets > 0)
            {
                if let Some(new_floor) = queue.v_min.vtime_floor.as_ref() {
                    if let Some(slot) = new_floor.slots.get(queue.v_min.worker_id as usize) {
                        slot.acquire_participation();
                        queue.v_min.slot_participating = true;
                    }
                }
            }
            // Republish backlogged slot into the NEW floor immediately,
            // mirroring the exact-backlog republish in the loop body;
            // publish_committed_queue_vtime vacates when no active buckets.
            super::queue_ops::publish_committed_queue_vtime(Some(queue));
        }
    }
}

#[cfg(test)]
#[path = "builders_tests.rs"]
mod tests;
