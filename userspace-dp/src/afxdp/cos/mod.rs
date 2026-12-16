pub(super) mod admission;
pub(super) mod builders;
pub(super) mod cross_binding;
pub(super) mod ecn;
pub(super) mod exact_demand;
pub(super) mod fairness;
pub(super) mod fill_budget;
pub(super) mod flow_hash;
pub(super) mod queue_ops;
pub(super) mod queue_service;
pub(crate) mod redirect_pool;
pub(super) mod token_bucket;
pub(super) mod tx_completion;

pub(super) use admission::{
    apply_cos_admission_ecn_policy_with_fill_pressure, cos_admission_limits_fused,
};
pub(super) use builders::{ensure_cos_interface_runtime, refresh_cos_runtime_shared_root_leases};
pub(super) use cross_binding::{
    PreparedRoutingDecision, Step1Action,
    redirect_prepared_cos_request_to_owner, redirect_prepared_cos_request_to_owner_binding,
    resolve_local_routing_decision, resolve_prepared_routing_decision,
};
pub(super) use fill_budget::{
    cos_fill_frame_admission_exceeded_for_class, cos_fill_frame_ecn_pressure_for_class,
};
#[cfg(test)]
pub(super) use fill_budget::{
    cos_fill_frame_admission_exceeded, cos_fill_frame_best_effort_quiet_ceiling,
    cos_fill_frame_best_effort_slot_cap, cos_fill_frame_ecn_pressure,
    cos_fill_frame_non_strict_high_ceiling, cos_fill_frame_queue_cap,
    cos_fill_frame_queue_headroom_min, cos_fill_frame_slot_budget,
    cos_fill_frame_slot_shared_limit, cos_fill_frame_strict_high_reserve,
};
pub(super) use flow_hash::{cos_flow_bucket_index, cos_item_flow_key};
pub(super) use queue_ops::{
    account_cos_queue_fill_frame_remove, compute_drain_target_bps, cos_item_fill_slot,
    cos_item_len, cos_queue_clear_orphan_snapshot_after_drop,
    cos_queue_drain_all, cos_queue_front_with_cap, cos_queue_is_empty, cos_queue_len,
    cos_queue_peek_min_bucket, cos_queue_pop_front_no_snapshot, cos_queue_pop_known_bucket,
    cos_queue_push_back, cos_queue_push_back_with_bucket, cos_queue_push_front,
    cos_queue_remove_orphan_snapshot_at,
    cos_queue_restore_front, cos_queue_v_min_consume_suspension, cos_queue_v_min_continue,
    cos_queue_v_min_peer_caught_up, publish_committed_queue_vtime,
};
#[cfg(test)]
pub(super) use queue_ops::cos_queue_front;

pub(super) use queue_service::drain_shaped_tx;
pub(super) use token_bucket::{
    COS_MIN_BURST_BYTES, CoSQueueLeaseAcquireTelemetry, cos_effective_burst_bytes,
    cos_refill_ns_until, maybe_top_up_cos_queue_lease, refill_cos_tokens,
    release_all_cos_queue_leases, release_all_cos_root_leases,
};
pub(super) use tx_completion::{
    clear_all_cos_exact_backlogs_for_binding, mark_cos_queue_runnable, publish_cos_exact_backlog,
};
#[cfg(test)]
pub(crate) use ecn::cos_l2_view_for_test;
