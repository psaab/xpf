// #9365: the one fold from exact guarantee queues to an exact-demand mask, and
// the one consumer that turns a mask back into a reserved rate.
//
// Two call sites reserve best-effort surplus for exact demand (#hb166 T-6(b)):
// the non-exact batch build in `queue_service` and the send-result settlement
// in `tx_completion`. Each ORs its own mask with the one peer workers publish
// through `SharedCoSExactBacklog`. Before #9365 each file carried its own copy
// of both functions over a `u64`, with the same broken past-index-63 arms; see
// `ExactDemandQueueMask` for that defect and for the overflow policy.

use crate::afxdp::types::{CoSInterfaceRuntime, ExactDemandQueueMask};

use super::queue_ops::{
    cos_exact_queue_demands_reservation, cos_exact_queue_runnable_v8_demands_reservation,
    cos_exact_queue_v8_undergrant_demands_reservation,
};

/// Mask of the exact guarantee queues that DEMAND their reserved rate:
/// backlogged, with their own token bucket covering the head
/// (`cos_exact_queue_demands_reservation`), OR runnable with an attached v8
/// lease that still has aggregate class-cap room in the current epoch
/// (`cos_exact_queue_runnable_v8_demands_reservation`), OR parked on a
/// per-worker v8 fair-share under-grant while the class still has aggregate
/// configured-rate headroom (`cos_exact_queue_v8_undergrant_demands_reservation`,
/// #19031).
/// A queue limited by its own configured rate (empty, parked on `ClassCap` or
/// non-v8 own tokens, or `EqualFlowSuppress`-enforced) releases its rate to
/// best-effort (#hb166 T-6(b)); a queue short only of ROOT tokens, including
/// one parked on root, keeps it (#18748), because the root is what the
/// reservation protects and dropping it there starved the exact class and the
/// non-exact queue on its worker. Used for the local reservation and published
/// for peer workers by `publish_cos_exact_backlog`.
#[inline]
pub(in crate::afxdp) fn local_exact_demand_mask(
    root: &CoSInterfaceRuntime,
) -> ExactDemandQueueMask {
    let parked_demand = root.parked_exact_demand;
    let parked_v8_undergrant = root.parked_v8_undergrant_demand;
    root.queues
        .iter()
        .enumerate()
        .filter(|(queue_idx, queue)| {
            queue.config.exact
                && queue.config.guarantee_enabled
                && (cos_exact_queue_demands_reservation(parked_demand, *queue_idx, queue)
                    || cos_exact_queue_runnable_v8_demands_reservation(queue)
                    || cos_exact_queue_v8_undergrant_demands_reservation(
                        parked_v8_undergrant,
                        *queue_idx,
                        queue,
                    ))
        })
        .fold(ExactDemandQueueMask::EMPTY, |mask, (queue_idx, _)| {
            mask.with_queue(queue_idx)
        })
}

/// Own-token-only subset of `local_exact_demand_mask` for `#19100` colocated
/// funded turns (`residual.rs`): a funded turn pace window opens only when a
/// local exact queue actually holds own tokens covering its head (not merely
/// newly enqueued before its first selector top-up).
#[inline]
pub(in crate::afxdp) fn local_exact_own_token_demand_mask(
    root: &CoSInterfaceRuntime,
) -> ExactDemandQueueMask {
    let parked_demand = root.parked_exact_demand;
    root.queues
        .iter()
        .enumerate()
        .filter(|(queue_idx, queue)| {
            queue.config.exact
                && queue.config.guarantee_enabled
                && cos_exact_queue_demands_reservation(parked_demand, *queue_idx, queue)
        })
        .fold(ExactDemandQueueMask::EMPTY, |mask, (queue_idx, _)| {
            mask.with_queue(queue_idx)
        })
}

/// Sum of the guarantee rates of the exact queues `mask` counts.
#[inline]
pub(in crate::afxdp) fn exact_demand_rate_bytes_for_mask(
    root: &CoSInterfaceRuntime,
    mask: ExactDemandQueueMask,
) -> u64 {
    if mask.is_empty() {
        return 0;
    }
    root.queues
        .iter()
        .enumerate()
        .filter(|(queue_idx, queue)| {
            queue.config.exact && queue.config.guarantee_enabled && mask.counts(*queue_idx)
        })
        .fold(0u64, |acc, (_, queue)| {
            acc.saturating_add(queue.transmit_rate_bytes())
        })
}
