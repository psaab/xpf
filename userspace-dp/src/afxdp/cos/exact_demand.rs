// #9365: the one fold from exact guarantee queues to an exact-demand mask, and
// the one consumer that turns a mask back into a reserved rate.
//
// Two call sites reserve best-effort surplus for exact demand (#hb166 T-6(b)):
// the non-exact batch build in `queue_service` and the send-result settlement
// in `tx_completion`. Each ORs its own mask with the one peer workers publish
// through `SharedCoSExactBacklog`. Before #9365 each file carried its own copy
// of both functions over a `u64`, with the same broken past-index-63 arms; see
// `ExactDemandQueueMask` for that defect and for the overflow policy.

use crate::afxdp::types::{
    CONSUMABLE_RATE_COLD_START, CONSUMABLE_RATE_WARMING, CoSInterfaceRuntime,
    EXACT_CONSUMABLE_MAX_GAP_NS, EXACT_RECENT_RATE_STALE_NS, ExactConsumableEstimator,
    ExactDemandQueueMask, RECENT_QUEUE_MULTI, RECENT_QUEUE_NONE, RecentExactActivity,
    SharedCoSExactBacklog,
};

use super::queue_ops::{
    cos_exact_queue_demands_reservation, cos_exact_queue_demands_reservation_fused,
};

/// Mask of the exact guarantee queues that DEMAND their reserved rate:
/// backlogged, with their own token bucket covering the head
/// (`cos_exact_queue_demands_reservation`), OR runnable with an attached v8
/// lease that still has aggregate class-cap room in the current epoch,
/// OR parked on a per-worker v8 fair-share under-grant while the class still
/// has aggregate configured-rate headroom (#19031).
/// Uses a single fused check per queue so runnable queues scan MQFQ buckets
/// at most once.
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
                && cos_exact_queue_demands_reservation_fused(
                    parked_demand,
                    parked_v8_undergrant,
                    *queue_idx,
                    queue,
                )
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

/// #19023: minimum continuous-demand measurement window (1 ms) before exiting
/// cold start or rolling the consumable-rate EWMA.
///
/// Long enough to span multiple polls of a slow-polled worker (400 us poll ->
/// 3 polls in 1.2 ms) and keep waking exact classes at full configured rate
/// across their initial 1 ms wake-up window, while short enough to reclaim
/// idle root within ~1-2 ms on TX-capped workers.
pub(in crate::afxdp) const EXACT_CONSUMABLE_WINDOW_NS: u64 = 1_000_000;

/// #19023: apply multiplicative headroom (`19/16 = +18.75%`) to a measured
/// exact drain rate using shift-and-add only (zero division).
///
/// Positive headroom guarantees an unstable fixed point below true capacity:
/// if a worker's TX cap lifts or a burst ramps up, `18.75%` spare root is
/// already reserved above its current drain rate, so measured rate climbs
/// exponentially to the new ceiling instead of stalling.
#[inline]
pub(in crate::afxdp) const fn exact_consumable_with_headroom(rate_bytes: u64) -> u64 {
    rate_bytes
        .saturating_add(rate_bytes >> 3)
        .saturating_add(rate_bytes >> 4)
}

/// #19023: outcome of advancing the demanding consumable-rate EWMA window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum ExactCommitStep {
    /// Still accumulating within the current 1 ms window.
    Accumulating,
    /// Completed a window; carries the updated EWMA drain rate (bytes/s).
    Rolled(u64),
    /// Inter-commit gap exceeded `EXACT_CONSUMABLE_MAX_GAP_NS` (e.g., OS
    /// preemption pause or private-root idle gap): window and EWMA were
    /// re-anchored to cold start so a single post-stall frame is never divided
    /// by a long pause.
    StaleGapReset,
}

impl ExactConsumableEstimator {
    #[inline]
    pub(in crate::afxdp) fn reset(&mut self) {
        self.window_start_ns = 0;
        self.window_bytes = 0;
        self.ewma_rate_bytes = 0;
        self.last_commit_ns = 0;
        self.private_demanding = false;
    }

    #[inline]
    pub(in crate::afxdp) fn start_window(&mut self, now_ns: u64) {
        self.window_start_ns = now_ns;
        self.window_bytes = 0;
        self.ewma_rate_bytes = 0;
        self.last_commit_ns = now_ns;
    }

    /// Accumulate `sent_bytes` at `now_ns` into the demanding-episode window.
    /// Bounds inter-commit gaps by `EXACT_CONSUMABLE_MAX_GAP_NS` (4 ms) so a
    /// long stall re-anchors a fresh cold-start window instead of collapsing
    /// the EWMA. Uses immediate upward attack (`inst_rate >= ewma => inst_rate`)
    /// so `+18.75%` headroom yields full `+18.75%/ms` recovery, and smooth 1/4
    /// decay on drops.
    #[inline]
    pub(in crate::afxdp) fn record_commit(&mut self, sent_bytes: u64, now_ns: u64) -> ExactCommitStep {
        self.last_commit_ns = now_ns;
        Self::step_ewma(
            &mut self.window_start_ns,
            &mut self.window_bytes,
            &mut self.ewma_rate_bytes,
            sent_bytes,
            now_ns,
            EXACT_CONSUMABLE_MAX_GAP_NS,
        )
    }

    /// Accumulate `sent_bytes` for `queue_idx` at `now_ns` into the continuous
    /// class-tagged exact drain-rate tracker (survives brief queue-empty gaps
    /// between packets; resets across idle gaps exceeding
    /// `EXACT_RECENT_RATE_STALE_NS`).
    #[inline]
    pub(in crate::afxdp) fn record_recent_commit(
        &mut self,
        queue_idx: usize,
        sent_bytes: u64,
        now_ns: u64,
    ) -> Option<RecentExactActivity> {
        if self.recent_window_start_ns == 0 || now_ns < self.recent_window_start_ns {
            self.recent_window_start_ns = now_ns;
            self.recent_window_bytes = 0;
            self.recent_ewma_rate_bytes = 0;
            self.recent_window_qid = RECENT_QUEUE_NONE;
            self.recent_last_qid = RECENT_QUEUE_NONE;
            self.recent_window_mask_lo16 = 0;
            return None;
        }
        let dt_ns = now_ns - self.recent_window_start_ns;
        if dt_ns > EXACT_RECENT_RATE_STALE_NS {
            self.recent_window_start_ns = now_ns;
            self.recent_window_bytes = 0;
            self.recent_ewma_rate_bytes = 0;
            self.recent_window_qid = RECENT_QUEUE_NONE;
            self.recent_last_qid = RECENT_QUEUE_NONE;
            self.recent_window_mask_lo16 = 0;
            return None;
        }
        let qtag = if queue_idx < ExactDemandQueueMask::BITS {
            queue_idx as u16
        } else {
            RECENT_QUEUE_MULTI
        };
        if self.recent_window_qid == RECENT_QUEUE_NONE {
            self.recent_window_qid = qtag;
        } else if self.recent_window_qid != qtag {
            self.recent_window_qid = RECENT_QUEUE_MULTI;
        }
        if queue_idx < 16 {
            self.recent_window_mask_lo16 |= 1u16 << queue_idx;
        } else {
            self.recent_window_mask_lo16 = u16::MAX;
        }
        self.recent_window_bytes = self.recent_window_bytes.saturating_add(sent_bytes);
        if dt_ns < EXACT_CONSUMABLE_WINDOW_NS {
            return None;
        }
        let inst_rate = ((self.recent_window_bytes as u128)
            .saturating_mul(1_000_000_000u128)
            / (dt_ns as u128))
            .min(u64::MAX as u128) as u64;
        // If the worker switched exact classes between recent windows, reset
        // the prior class's EWMA so it never bleeds into the new class.
        if self.recent_last_qid != self.recent_window_qid {
            self.recent_ewma_rate_bytes = 0;
        }
        let next = if self.recent_ewma_rate_bytes == 0 || inst_rate >= self.recent_ewma_rate_bytes {
            inst_rate
        } else {
            ((self.recent_ewma_rate_bytes as u128 * 3 + inst_rate as u128) >> 2) as u64
        };
        let out_qid = self.recent_window_qid;
        let out_mask_lo16 = self.recent_window_mask_lo16;
        self.recent_last_qid = out_qid;
        self.recent_ewma_rate_bytes = next;
        self.recent_window_start_ns = now_ns;
        self.recent_window_bytes = 0;
        self.recent_window_qid = RECENT_QUEUE_NONE;
        self.recent_window_mask_lo16 = 0;
        Some(RecentExactActivity {
            rate_bytes: exact_consumable_with_headroom(next),
            single_queue_idx: (out_qid < ExactDemandQueueMask::BITS as u16)
                .then_some(usize::from(out_qid)),
            multi_mask_lo16: out_mask_lo16,
        })
    }

    #[inline]
    fn step_ewma(
        window_start_ns: &mut u64,
        window_bytes: &mut u64,
        ewma_rate_bytes: &mut u64,
        sent_bytes: u64,
        now_ns: u64,
        max_gap_ns: u64,
    ) -> ExactCommitStep {
        if *window_start_ns == 0 || now_ns < *window_start_ns {
            *window_start_ns = now_ns;
            *window_bytes = 0;
            *ewma_rate_bytes = 0;
            return ExactCommitStep::Accumulating;
        }
        let dt_ns = now_ns - *window_start_ns;
        if dt_ns > max_gap_ns {
            *window_start_ns = now_ns;
            *window_bytes = 0;
            *ewma_rate_bytes = 0;
            return ExactCommitStep::StaleGapReset;
        }
        *window_bytes = window_bytes.saturating_add(sent_bytes);
        if dt_ns < EXACT_CONSUMABLE_WINDOW_NS {
            return ExactCommitStep::Accumulating;
        }
        let inst_rate = ((*window_bytes as u128)
            .saturating_mul(1_000_000_000u128)
            / (dt_ns as u128))
            .min(u64::MAX as u128) as u64;
        // Asymmetric EWMA:
        // - Cold start -> warm or upward attack (`inst_rate >= ewma`): jump
        //   immediately to `inst_rate` so `+18.75%` headroom yields full
        //   `+18.75%/ms` closed-loop ramp with zero starvation.
        // - Decay (`inst_rate < ewma`): smooth 1/4 decay so transient jitter
        //   never collapses an exact class's reservation.
        let next = if *ewma_rate_bytes == 0 || inst_rate >= *ewma_rate_bytes {
            inst_rate
        } else {
            ((*ewma_rate_bytes as u128 * 3 + inst_rate as u128) >> 2) as u64
        };
        *ewma_rate_bytes = next;
        *window_start_ns = now_ns;
        *window_bytes = 0;
        ExactCommitStep::Rolled(next)
    }
}

/// #19023: update this binding's consumable exact drain-rate estimator after
/// committing `sent_bytes` on exact queue `queue_idx` at `now_ns`, and publish
/// the headroom-adjusted rate into `SharedCoSExactBacklog` once warmed up.
///
/// Single-writer, zero locks, zero C2C: updates only this binding's local
/// `CoSInterfaceRuntime` and its own cache-line-isolated `PaddedBacklogSlot`.
#[inline]
pub(in crate::afxdp) fn record_exact_consumable_drain(
    cos: &mut crate::afxdp::worker::WorkerCos,
    binding_slot: u32,
    root_ifindex: i32,
    queue_idx: usize,
    sent_bytes: u64,
    now_ns: u64,
) {
    if sent_bytes == 0 || now_ns == 0 {
        return;
    }
    let Some(root) = cos.cos_interfaces.get_mut(&root_ifindex) else {
        return;
    };
    if root.shaping_rate_bytes == 0 {
        return;
    }
    let shared_backlog = cos
        .cos_fast_interfaces
        .get(&root_ifindex)
        .and_then(|iface_fast| iface_fast.shared_exact_backlog.as_deref());

    if let Some(backlog) = shared_backlog {
        // Always track class-tagged continuous exact drain rate across
        // queue-empty gaps so non-backlogged sibling workers (e.g. V8UNDER-20g)
        // account for their live exact consumption on the matching class.
        if let Some(activity) =
            root.exact_consumable
                .record_recent_commit(queue_idx, sent_bytes, now_ns)
        {
            backlog.publish_recent_exact_activity(binding_slot, activity, now_ns);
        }

        let published_mask = backlog.published_demand_queue_mask(binding_slot);
        if published_mask.is_empty() {
            root.exact_consumable.reset();
            return;
        }
        let published_rate = backlog.published_consumable_rate_bytes(binding_slot);
        if published_rate == CONSUMABLE_RATE_COLD_START {
            // Demand just opened from empty: anchor the cold-start stopwatch on
            // this commit and mark the slot WARMING (peers still reserve full
            // configured rate until the first full window completes).
            root.exact_consumable.start_window(now_ns);
            backlog.publish_consumable_rate(binding_slot, CONSUMABLE_RATE_WARMING);
            return;
        }
        match root.exact_consumable.record_commit(sent_bytes, now_ns) {
            ExactCommitStep::Rolled(ewma_rate) => {
                let published =
                    exact_consumable_with_headroom(ewma_rate).max(CONSUMABLE_RATE_WARMING + 1);
                backlog.publish_consumable_rate(binding_slot, published);
            }
            ExactCommitStep::StaleGapReset => {
                backlog.publish_consumable_rate(binding_slot, CONSUMABLE_RATE_WARMING);
            }
            ExactCommitStep::Accumulating => {}
        }
    } else {
        let local_mask = local_exact_demand_mask(root);
        if local_mask.is_empty() {
            root.exact_consumable.reset();
            return;
        }
        if !root.exact_consumable.private_demanding || root.exact_consumable.window_start_ns == 0 {
            root.exact_consumable.private_demanding = true;
            root.exact_consumable.start_window(now_ns);
            return;
        }
        let _ = root.exact_consumable.record_commit(sent_bytes, now_ns);
    }
}

#[inline]
fn exact_queue_configured_rate(root: &CoSInterfaceRuntime, queue_idx: usize) -> u64 {
    root.queues
        .get(queue_idx)
        .filter(|q| q.config.exact && q.config.guarantee_enabled)
        .map(|q| q.transmit_rate_bytes())
        .unwrap_or(0)
}

#[inline]
fn add_single_class_rate<const N: usize>(
    single_classes: &mut [(usize, u64); N],
    single_len: &mut usize,
    multi_sum: &mut u64,
    queue_idx: usize,
    rate_bytes: u64,
) {
    for entry in &mut single_classes[..*single_len] {
        if entry.0 == queue_idx {
            entry.1 = entry.1.saturating_add(rate_bytes);
            return;
        }
    }
    if *single_len < N {
        single_classes[*single_len] = (queue_idx, rate_bytes);
        *single_len += 1;
    } else {
        *multi_sum = multi_sum.saturating_add(rate_bytes);
    }
}

/// #19023: compute the total exact reservation (bytes/s) across this worker's
/// local demand and all peer slots in `shared_exact_backlog`.
///
/// Each demanding slot contributes `min(configured_rate(slot_mask), slot_consumable)`
/// once warmed up, or `configured_rate(slot_mask)` during cold start
/// (`slot_consumable <= CONSUMABLE_RATE_WARMING`). Non-demanding slots that are
/// actively draining exact traffic (within `EXACT_RECENT_RATE_STALE_NS`) add
/// their live drain rate ONLY when their class/queue identity overlaps
/// `union_mask`. Single-queue slots (demanding and matching recent) are clamped
/// per-class on the stack (`<= configured(q)`) so a small class active on
/// multiple workers can never overflow into another TX-capped class's unused
/// configured headroom, and multi-queue totals are additionally capped by
/// `configured_rate(union_mask)`.
///
/// Zero heap allocations, zero locks, and zero hot-path overhead when exact
/// demand is idle (`demanding_slots == 0` returns `0` immediately without
/// walking `root.queues`).
#[inline]
pub(in crate::afxdp) fn exact_demand_rate_bytes_consumable(
    root: &CoSInterfaceRuntime,
    local_mask: ExactDemandQueueMask,
    shared_exact_backlog: Option<&SharedCoSExactBacklog>,
    binding_slot: u32,
    now_ns: u64,
) -> u64 {
    const MAX_SINGLE_CLASS_ACC: usize = 16;
    const MAX_RECENT_BUF: usize = 16;

    let mut union_mask = ExactDemandQueueMask::EMPTY;
    let mut single_classes = [(0usize, 0u64); MAX_SINGLE_CLASS_ACC];
    let mut single_len = 0usize;
    let mut multi_sum = 0u64;
    let mut demanding_slots = 0u32;

    let mut recent_buf = [RecentExactActivity::default(); MAX_RECENT_BUF];
    let mut recent_len = 0usize;
    let mut overflow_recent_rate = 0u64;
    let mut overflow_recent_mask_lo16 = 0u16;

    let mut record_demanding = |mask: ExactDemandQueueMask, consumable: u64| {
        demanding_slots += 1;
        union_mask = union_mask | mask;
        if let Some(qid) = mask.single_queue_idx() {
            let configured = exact_queue_configured_rate(root, qid);
            let eff = if consumable <= CONSUMABLE_RATE_WARMING {
                configured
            } else {
                configured.min(consumable)
            };
            add_single_class_rate(
                &mut single_classes,
                &mut single_len,
                &mut multi_sum,
                qid,
                eff,
            );
        } else {
            let configured = exact_demand_rate_bytes_for_mask(root, mask);
            let eff = if consumable <= CONSUMABLE_RATE_WARMING {
                configured
            } else {
                configured.min(consumable)
            };
            multi_sum = multi_sum.saturating_add(eff);
        }
    };

    let mut record_recent = |activity: RecentExactActivity| {
        if recent_len < MAX_RECENT_BUF {
            recent_buf[recent_len] = activity;
            recent_len += 1;
        } else {
            overflow_recent_rate = overflow_recent_rate.saturating_add(activity.rate_bytes);
            overflow_recent_mask_lo16 |= match activity.single_queue_idx {
                Some(qid) if qid < 16 => 1u16 << qid,
                Some(_) => u16::MAX,
                None => activity.multi_mask_lo16,
            };
        }
    };

    if !local_mask.is_empty() {
        let local_consumable = match shared_exact_backlog {
            Some(backlog) => backlog.published_consumable_rate_bytes(binding_slot),
            None => {
                let est = &root.exact_consumable;
                if est.ewma_rate_bytes > 0
                    && est.last_commit_ns != 0
                    && now_ns.saturating_sub(est.last_commit_ns) <= EXACT_CONSUMABLE_MAX_GAP_NS
                {
                    exact_consumable_with_headroom(est.ewma_rate_bytes)
                        .max(CONSUMABLE_RATE_WARMING + 1)
                } else {
                    CONSUMABLE_RATE_COLD_START
                }
            }
        };
        record_demanding(local_mask, local_consumable);
    } else if let Some(backlog) = shared_exact_backlog
        && let Some(local_recent) = backlog.published_recent_exact_activity(binding_slot, now_ns)
    {
        record_recent(local_recent);
    }

    if let Some(backlog) = shared_exact_backlog {
        backlog.for_each_peer_exact_demand(
            binding_slot,
            now_ns,
            |peer_mask, peer_consumable| record_demanding(peer_mask, peer_consumable),
            |peer_recent| record_recent(peer_recent),
        );
    }

    if demanding_slots == 0 {
        return 0;
    }
    if demanding_slots == 1 && recent_len == 0 && overflow_recent_rate == 0 {
        return if single_len == 1 {
            single_classes[0].1
        } else {
            multi_sum
        };
    }

    let union_lo16 = union_mask.low16();
    for activity in &recent_buf[..recent_len] {
        if let Some(qid) = activity.single_queue_idx {
            if union_mask.counts(qid) {
                add_single_class_rate(
                    &mut single_classes,
                    &mut single_len,
                    &mut multi_sum,
                    qid,
                    activity.rate_bytes,
                );
            }
        } else if activity.multi_mask_lo16 == u16::MAX
            || (union_lo16 & activity.multi_mask_lo16) != 0
        {
            multi_sum = multi_sum.saturating_add(activity.rate_bytes);
        }
    }
    if overflow_recent_rate > 0
        && (overflow_recent_mask_lo16 == u16::MAX
            || (union_lo16 & overflow_recent_mask_lo16) != 0)
    {
        multi_sum = multi_sum.saturating_add(overflow_recent_rate);
    }

    let mut total = multi_sum;
    for &(qid, sum) in &single_classes[..single_len] {
        let cap = exact_queue_configured_rate(root, qid);
        total = total.saturating_add(sum.min(cap));
    }
    if multi_sum == 0 {
        total
    } else {
        total.min(exact_demand_rate_bytes_for_mask(root, union_mask))
    }
}
