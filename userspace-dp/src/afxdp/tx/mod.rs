use super::*;

pub(super) mod stats;
pub(in crate::afxdp) use stats::record_tx_commit;
#[cfg(test)]
pub(in crate::afxdp) use stats::{
    record_kick_latency, record_tx_completions_with_stamp, stamp_submits,
};

pub(super) mod rings;
pub(super) use rings::{drain_pending_fill, maybe_wake_rx};
pub(in crate::afxdp) use rings::{
    maybe_wake_tx, maybe_wake_tx_fields, maybe_wake_tx_or_defer_fields, reap_tx_completions,
    reap_tx_completions_fields,
};
#[cfg(test)]
pub(in crate::afxdp) use rings::recycle_completed_tx_offset;

pub(super) mod transmit;
use transmit::transmit_prepared_batch;
pub(in crate::afxdp) use transmit::{
    ExactLocalPublish, ExactPreparedPublish, LocalPublish, PreparedPublish, TxDropReason, TxError,
    TxRetryReason, publish_tx_scratch_batch, recycle_cancelled_prepared_offset_with_shared,
    recycle_prepared_immediately_with_shared, remember_prepared_recycle, transmit_batch,
    transmit_prepared_queue,
};

pub(super) mod drain;
pub(super) use drain::{
    bound_pending_tx_local, bound_pending_tx_prepared, drain_pending_tx, pending_tx_capacity,
};

pub(super) mod cos_classify;
pub(super) mod dispatch;
pub(super) mod tcp_segmentation;
pub(in crate::afxdp) use cos_classify::record_filter_forwarding_class_fallback;
pub(super) use cos_classify::{
    CoSTxSelection, classify_generated_reply_deferred, enqueue_local_into_cos,
    reclassify_cached_ba_queue_and_lp_rewrite_with_logical,
    reclassify_cached_cos_lp_rewrite_with_logical, resolve_cached_cos_tx_queue_id_with_logical,
    resolve_cached_cos_tx_selection_prenat_with_logical, resolve_cos_tx_selection_at,
    resolve_cos_tx_selection_at_prenat, resolve_cos_tx_selection_at_prenat_with_logical,
};
pub(in crate::afxdp) use dispatch::{
    flow_cache_hit_requires_pending_forward_with_features, forwarded_egress_mtu,
    recycle_ingress_source_frame,
};
#[cfg(test)]
pub(super) use cos_classify::{
    classify_generated_reply, resolve_cached_cos_tx_queue_id, resolve_cached_cos_tx_selection,
    resolve_cached_cos_tx_selection_flowless, resolve_cos_queue_id,
};
// Private use, not a re-export: a `pub(super) use` of a `pub(super)`
// item triggers E0364. The drain submodule reaches this through `use super::*;`.
use cos_classify::{enqueue_prepared_into_cos, enqueue_prepared_local_run_ensured};

#[cfg(test)]
pub(in crate::afxdp) mod test_support;
#[cfg(test)]
mod cos_dpi_filter_20063_tests;

#[cfg(test)]
use super::cos::COS_MIN_BURST_BYTES;
use super::cos::{
    PreparedRoutingDecision, Step1Action,
    apply_cos_admission_ecn_policy_with_fill_pressure, cos_admission_limits_fused,
    cos_fill_frame_admission_exceeded_for_class, cos_fill_frame_ecn_pressure_for_class,
    cos_flow_bucket_index,
    cos_item_fill_slot, cos_item_flow_key, cos_queue_drain_all, cos_queue_is_empty,
    cos_queue_push_back, cos_queue_restore_front, drain_shaped_tx, ensure_cos_interface_runtime,
    mark_cos_queue_runnable, publish_committed_queue_vtime, publish_cos_exact_backlog,
    redirect_prepared_cos_request_to_owner, redirect_prepared_cos_request_to_owner_binding,
    resolve_local_routing_decision, resolve_prepared_routing_decision,
};
