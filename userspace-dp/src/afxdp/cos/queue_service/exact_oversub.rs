// #19091: Global two-phase partition and multi-tier congestion-gated WFQ for
// oversubscribed exact guarantee classes under `oversubscription-policy
// guarantee-rate <fraction>`.
//
// Zero-C2C fast path when statically non-oversubscribed (`sum(configured_R_i)
// <= shaping_rate_bytes`), `Proportional` mode, `fraction <= 0`, transparent
// root, `< 2` exact classes, or `shared_root_lease.is_none()`.

use crate::afxdp::types::{
    CONSUMABLE_RATE_COLD_START, EXACT_OVERSUB_FAIR_SLOTS, EXACT_WFQ_LAG_NS, EXACT_WFQ_STALE_NS,
    ExactDemandQueueMask, SharedCoSExactBacklog, SharedCoSRootLease,
};

use super::super::exact_demand::local_exact_demand_mask;
use super::root_fair_acquire::acquire_exact_visit_root_capped;
use super::*;

#[derive(Clone, Copy)]
pub(super) struct ExactOversubPlan {
    active: bool,
    /// Classes past the global Phase-1 budget (`fraction * shaping_rate`).
    /// Skipped by `waterfill_phase1_select` and excluded from `surplus_sharing`
    /// non-WFQ bypass in `select_cos_surplus_batch_filtered`.
    phase2_overflow_mask: ExactDemandQueueMask,
    /// Contending Phase-2 classes (`phase2_overflow_mask & demand_union`,
    /// `queue_idx < EXACT_OVERSUB_FAIR_SLOTS`). Used for `global_v_min`,
    /// `waiting_spare_v_min`, and `tier2_spare_v_min`.
    phase2_mask: ExactDemandQueueMask,
    high_water: u64,
    low_water: u64,
    tier1_floor: u64,
    overflow_water: u64,
    burst: u64,
    c: u64,
}

impl ExactOversubPlan {
    pub(super) const INACTIVE: Self = Self {
        active: false,
        phase2_overflow_mask: ExactDemandQueueMask::EMPTY,
        phase2_mask: ExactDemandQueueMask::EMPTY,
        high_water: 0,
        low_water: 0,
        tier1_floor: 0,
        overflow_water: 0,
        burst: 0,
        c: 0,
    };

    #[inline]
    pub(super) fn evaluate(
        root: &CoSInterfaceRuntime,
        shared_exact_backlog: Option<&SharedCoSExactBacklog>,
        binding_slot: u32,
        now_ns: u64,
    ) -> Self {
        // Zero-C2C fast path: pure worker-local L1 checks before any atomic or
        // peer backlog scan.
        if !matches!(
            root.oversubscription_policy,
            CoSOversubscriptionPolicy::GuaranteeRate
        ) || root.oversubscription_guarantee_fraction <= 0.0
            || root.shaping_rate_bytes == 0
            || root.exact_queues_by_rate_ascending.len() < 2
        {
            return Self::INACTIVE;
        }
        let Some(root_lease) = root.shared_root_lease.as_deref() else {
            return Self::INACTIVE;
        };
        if root_lease.exact_oversub_fair().is_none() {
            return Self::INACTIVE;
        }
        let shaping_rate = root.shaping_rate_bytes;
        // Static L1 fast exit: if all configured exact classes on this
        // interface sum to `<= shaping_rate`, oversubscription is impossible;
        // return INACTIVE with zero C2C and zero MQFQ bucket scans.
        let mut configured_exact_sum: u64 = 0;
        for &qi in &root.exact_queues_by_rate_ascending {
            let queue = &root.queues[qi];
            if queue.config.exact && queue.config.guarantee_enabled {
                configured_exact_sum =
                    configured_exact_sum.saturating_add(queue.transmit_rate_bytes());
            }
        }
        if configured_exact_sum <= shaping_rate {
            return Self::INACTIVE;
        }

        let local_demand = local_exact_demand_mask(root);
        let mut local_active = local_demand;
        for &qi in &root.exact_queues_by_rate_ascending {
            let queue = &root.queues[qi];
            if !cos_queue_is_empty(queue) && queue.config.guarantee_enabled && queue.config.exact {
                local_active = local_active.with_queue(qi);
            }
        }
        let (peer_demand, peer_recent) = match shared_exact_backlog {
            Some(backlog) => {
                if let Some(local_recent) =
                    backlog.published_recent_exact_activity(binding_slot, now_ns)
                {
                    if let Some(qid) = local_recent.single_queue_idx {
                        local_active = local_active.with_queue(qid);
                    } else if local_recent.multi_mask_lo16 != 0
                        && local_recent.multi_mask_lo16 != u16::MAX
                    {
                        local_active = local_active
                            | ExactDemandQueueMask::from_low16(local_recent.multi_mask_lo16);
                    }
                }
                backlog.peer_exact_demand_and_recent_masks(binding_slot, now_ns)
            }
            None => (ExactDemandQueueMask::EMPTY, ExactDemandQueueMask::EMPTY),
        };

        let demand_union = local_demand | peer_demand;
        let all_active = local_active | peer_demand | peer_recent;

        let phase1_budget_rate =
            ((shaping_rate as f64) * root.oversubscription_guarantee_fraction).floor() as u64;
        let mut active_rate_sum: u64 = 0;
        let mut phase1_cum_rate: u64 = 0;
        let mut phase1_closed = false;
        let mut phase2_overflow_mask = ExactDemandQueueMask::EMPTY;
        let mut phase2_mask = ExactDemandQueueMask::EMPTY;
        let mut phase2_count: usize = 0;

        for &qi in &root.exact_queues_by_rate_ascending {
            if !all_active.counts(qi) {
                continue;
            }
            let queue = &root.queues[qi];
            if !queue.config.exact || !queue.config.guarantee_enabled {
                continue;
            }
            let rate = queue.transmit_rate_bytes();
            active_rate_sum = active_rate_sum.saturating_add(rate);
            if !phase1_closed && phase1_cum_rate.saturating_add(rate) <= phase1_budget_rate {
                phase1_cum_rate = phase1_cum_rate.saturating_add(rate);
            } else {
                phase1_closed = true;
                phase2_overflow_mask = phase2_overflow_mask.with_queue(qi);
                if qi < EXACT_OVERSUB_FAIR_SLOTS && demand_union.counts(qi) {
                    phase2_mask = phase2_mask.with_queue(qi);
                    phase2_count += 1;
                }
            }
        }

        if active_rate_sum <= shaping_rate || phase2_count < 2 {
            return Self::INACTIVE;
        }

        let burst = root_lease.burst_bytes();
        let c = root_lease.max_total_leased();
        let frame_cap = tx_frame_capacity() as u64;
        let one_epoch = ((shaping_rate as u128).saturating_mul(COS_GUARANTEE_VISIT_NS as u128)
            / 1_000_000_000u128) as u64;
        let high_water = (burst.saturating_mul(3) / 4)
            .min(one_epoch / 2)
            .max(frame_cap.saturating_mul(2))
            .min(burst);
        let low_water = high_water.saturating_sub(
            c.saturating_mul(2)
                .min(high_water.saturating_mul(2) / 3),
        );
        let tier1_floor = low_water.saturating_add(high_water.saturating_sub(low_water) / 2);
        let overflow_water = high_water
            .saturating_add(burst.saturating_sub(high_water) / 2)
            .min(burst);

        Self {
            active: true,
            phase2_overflow_mask,
            phase2_mask,
            high_water,
            low_water,
            tier1_floor,
            overflow_water,
            burst,
            c,
        }
    }

    #[inline]
    pub(super) fn is_active(&self) -> bool {
        self.active
    }

    #[inline]
    pub(super) fn is_phase2_overflow(&self, queue_idx: usize) -> bool {
        self.active && self.phase2_overflow_mask.counts(queue_idx)
    }

    #[inline]
    pub(super) fn clear_spare_if_congested(
        &self,
        root_lease: Option<&SharedCoSRootLease>,
        now_ns: u64,
    ) {
        if !self.active {
            return;
        }
        let Some(lease) = root_lease else {
            return;
        };
        let Some(fair) = lease.exact_oversub_fair() else {
            return;
        };
        if fair.spare_armed() {
            fair.clear_spare_if_below(
                lease.projected_available_tokens(now_ns),
                self.low_water,
                now_ns,
            );
        }
    }
}

/// #19091: mask of oversubscribed Phase-2 exact queues that must be excluded
/// from `select_cos_surplus_batch_filtered` (preventing `surplus_sharing`
/// exact classes from bypassing Phase-2 WFQ and committing without advancing
/// `vtime_ns`). Returns `EMPTY` immediately on any root with no runnable
/// `surplus_sharing` exact queue.
#[inline]
pub(super) fn exact_oversub_surplus_excluded_mask(
    root: &CoSInterfaceRuntime,
    shared_exact_backlog: Option<&SharedCoSExactBacklog>,
    binding_slot: u32,
    now_ns: u64,
) -> ExactDemandQueueMask {
    let any_surplus_exact = root.exact_queues_by_rate_ascending.iter().any(|&qi| {
        let q = &root.queues[qi];
        q.config.surplus_sharing && !cos_queue_is_empty(q)
    });
    if !any_surplus_exact {
        return ExactDemandQueueMask::EMPTY;
    }
    let plan = ExactOversubPlan::evaluate(root, shared_exact_backlog, binding_slot, now_ns);
    if plan.is_active() {
        plan.phase2_overflow_mask
    } else {
        ExactDemandQueueMask::EMPTY
    }
}

#[derive(Clone, Copy)]
struct Phase2WfqCandidate {
    /// 0 = primary WFQ, 1 = tier-1 spare WFQ, 2 = tier-2 overflow-spare WFQ,
    /// 3 = untracked overflow (`queue_idx >= 64`).
    tier: u8,
    sort_key: u64,
    ordinal: usize,
    queue_idx: usize,
    wfq_active: bool,
    wfq_spare: bool,
    rebase_floor_ns: u64,
}

impl Phase2WfqCandidate {
    const EMPTY: Self = Self {
        tier: 0,
        sort_key: 0,
        ordinal: 0,
        queue_idx: 0,
        wfq_active: false,
        wfq_spare: false,
        rebase_floor_ns: 0,
    };
}

#[inline]
fn reset_consumable_for_wfq_throttle(
    shared_exact_backlog: Option<&SharedCoSExactBacklog>,
    binding_slot: u32,
) {
    if let Some(backlog) = shared_exact_backlog
        && backlog.published_consumable_rate_bytes(binding_slot) != CONSUMABLE_RATE_COLD_START
    {
        backlog.publish_consumable_rate(binding_slot, CONSUMABLE_RATE_COLD_START);
    }
}

/// #19091: multi-tier congestion-gated WFQ Phase-2 selection.
///
/// - Skips `!plan.is_phase2_overflow(queue_idx)` so unparked Phase-1 queues
///   are never double-tried in Phase 2.
/// - Gates WFQ membership on `queue_idx < EXACT_OVERSUB_FAIR_SLOTS` for all
///   Phase-2 overflow queues (so pre-topup queues cannot bypass WFQ).
/// - Demotes `queue_idx >= 64` behind all WFQ tiers (`tier: 3`, scanned only
///   after all `0..64` WFQ candidates).
/// - Tier-1 spare (`sustained_spare`) shares spare root above `spare_floor`
///   via `spare_vtime_ns`; Tier-2 overflow-spare (`sustained_tier2_spare`)
///   shares remaining overflow above `overflow_water` when >= 2 Phase-2
///   classes are TX-capped, and stops resetting `#19023`'s `consumable_rate`
///   so BE reclaims idle root when all exact classes are TX-capped.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn waterfill_phase2_select_oversub(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    shared_exact_backlog: Option<&SharedCoSExactBacklog>,
    binding_slot: u32,
    now_ns: u64,
    lease_telemetry: &mut CoSQueueLeaseAcquireTelemetry,
    queue_count: usize,
    ascending_len: usize,
    plan: &ExactOversubPlan,
    deferred_by_oversub_wfq: &mut bool,
) -> Option<ExactCoSQueueSelection> {
    let Some(root_lease) = root.shared_root_lease.as_deref() else {
        return None;
    };
    let Some(exact_fair) = root_lease.exact_oversub_fair() else {
        return None;
    };
    let proj_avail = root_lease.projected_available_tokens(now_ns);
    let spare_mode = exact_fair.observe_spare_root(
        proj_avail,
        plan.high_water,
        plan.low_water,
        plan.overflow_water,
        now_ns,
    );
    let global_v_min = exact_fair.global_v_min(plan.phase2_mask, now_ns);
    let waiting_spare_v_min = if spare_mode.sustained_spare {
        global_v_min.and_then(|gv| exact_fair.waiting_spare_v_min(plan.phase2_mask, gv, now_ns))
    } else {
        None
    };
    let tier2_spare_v_min = if spare_mode.sustained_tier2_spare {
        global_v_min.zip(waiting_spare_v_min).and_then(|(gv, sv)| {
            exact_fair.tier2_spare_v_min(plan.phase2_mask, gv, sv, now_ns)
        })
    } else {
        None
    };

    // Guaranteed to fit every `queue_idx < EXACT_OVERSUB_FAIR_SLOTS` (64).
    let mut candidates = [Phase2WfqCandidate::EMPTY; EXACT_OVERSUB_FAIR_SLOTS];
    let mut cand_len: usize = 0;
    let mut deferred_any = false;
    let mut has_high_idx_phase2 = false;

    for i in 0..ascending_len {
        let word = i / u64::BITS as usize;
        let bit = i % u64::BITS as usize;
        if (root.waterfill_honored_epoch_bits[word] & (1u64 << bit)) != 0 {
            continue;
        }
        let queue_idx = root.exact_queues_by_rate_ascending[i];
        if !plan.is_phase2_overflow(queue_idx) {
            continue;
        }
        let queue = &root.queues[queue_idx];
        if cos_queue_is_empty(queue)
            || !queue.hot.runnable
            || !queue.config.guarantee_enabled
            || !queue.config.exact
        {
            continue;
        }
        if queue_idx >= EXACT_OVERSUB_FAIR_SLOTS {
            has_high_idx_phase2 = true;
            continue;
        }
        let (v_q, last_active_q) = exact_fair.vtime_snapshot(queue_idx);
        let stale = v_q == 0
            || last_active_q == 0
            || now_ns.saturating_sub(last_active_q) > EXACT_WFQ_STALE_NS;
        let cand = if stale || global_v_min.is_none_or(|gv| v_q <= gv.saturating_add(EXACT_WFQ_LAG_NS))
        {
            Phase2WfqCandidate {
                tier: 0,
                sort_key: if stale { 0 } else { v_q },
                ordinal: i,
                queue_idx,
                wfq_active: true,
                wfq_spare: false,
                rebase_floor_ns: global_v_min.unwrap_or(1).max(1),
            }
        } else if spare_mode.sustained_spare {
            let (sv_q, last_spare_q) = exact_fair.spare_vtime_snapshot(queue_idx);
            let spare_stale = sv_q == 0
                || last_spare_q == 0
                || now_ns.saturating_sub(last_spare_q) > EXACT_WFQ_STALE_NS;
            if spare_stale
                || waiting_spare_v_min
                    .is_none_or(|sv| sv_q <= sv.saturating_add(EXACT_WFQ_LAG_NS))
            {
                Phase2WfqCandidate {
                    tier: 1,
                    sort_key: if spare_stale { 0 } else { sv_q },
                    ordinal: i,
                    queue_idx,
                    wfq_active: true,
                    wfq_spare: true,
                    rebase_floor_ns: waiting_spare_v_min.unwrap_or(1).max(1),
                }
            } else if spare_mode.sustained_tier2_spare
                && tier2_spare_v_min.is_none_or(|t2| sv_q <= t2.saturating_add(EXACT_WFQ_LAG_NS))
            {
                Phase2WfqCandidate {
                    tier: 2,
                    sort_key: sv_q,
                    ordinal: i,
                    queue_idx,
                    wfq_active: true,
                    wfq_spare: true,
                    rebase_floor_ns: tier2_spare_v_min
                        .or(waiting_spare_v_min)
                        .unwrap_or(1)
                        .max(1),
                }
            } else {
                deferred_any = true;
                continue;
            }
        } else {
            deferred_any = true;
            continue;
        };
        if cand_len < EXACT_OVERSUB_FAIR_SLOTS {
            candidates[cand_len] = cand;
            cand_len += 1;
        }
    }

    // Suppress `#19023` consumable-rate surplus opening while any local Phase-2
    // class is WFQ-deferred and the root is NOT in Tier-2 overflow-spare
    // (including colocated workers where another local class gets selected).
    if deferred_any && !spare_mode.sustained_tier2_spare {
        reset_consumable_for_wfq_throttle(shared_exact_backlog, binding_slot);
    }

    if cand_len > 1 {
        candidates[..cand_len]
            .sort_unstable_by_key(|c| (c.tier, c.sort_key, std::cmp::Reverse(c.ordinal)));
    }

    let per_batch = cos_root_credit_per_batch(root);
    for cand in &candidates[..cand_len] {
        if let Some(sel) = try_admit_oversub_phase2_candidate(
            root,
            queue_fast_path,
            shared_exact_backlog,
            binding_slot,
            now_ns,
            lease_telemetry,
            queue_count,
            per_batch,
            plan,
            proj_avail,
            spare_mode.sustained_tier2_spare,
            *cand,
            &mut deferred_any,
        ) {
            return Some(sel);
        }
    }

    // Demoted fallback for `queue_idx >= EXACT_OVERSUB_FAIR_SLOTS` (scanned in
    // descending-rate order only after all `0..64` WFQ candidates).
    if has_high_idx_phase2 {
        for i in (0..ascending_len).rev() {
            let word = i / u64::BITS as usize;
            let bit = i % u64::BITS as usize;
            if (root.waterfill_honored_epoch_bits[word] & (1u64 << bit)) != 0 {
                continue;
            }
            let queue_idx = root.exact_queues_by_rate_ascending[i];
            if queue_idx < EXACT_OVERSUB_FAIR_SLOTS || !plan.is_phase2_overflow(queue_idx) {
                continue;
            }
            let queue = &root.queues[queue_idx];
            if cos_queue_is_empty(queue)
                || !queue.hot.runnable
                || !queue.config.guarantee_enabled
                || !queue.config.exact
            {
                continue;
            }
            let cand = Phase2WfqCandidate {
                tier: 3,
                sort_key: 0,
                ordinal: i,
                queue_idx,
                wfq_active: false,
                wfq_spare: false,
                rebase_floor_ns: 0,
            };
            if let Some(sel) = try_admit_oversub_phase2_candidate(
                root,
                queue_fast_path,
                shared_exact_backlog,
                binding_slot,
                now_ns,
                lease_telemetry,
                queue_count,
                per_batch,
                plan,
                proj_avail,
                spare_mode.sustained_tier2_spare,
                cand,
                &mut deferred_any,
            ) {
                return Some(sel);
            }
        }
    }

    if deferred_any && !spare_mode.sustained_tier2_spare {
        reset_consumable_for_wfq_throttle(shared_exact_backlog, binding_slot);
    }
    *deferred_by_oversub_wfq = deferred_any;
    None
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn try_admit_oversub_phase2_candidate(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    shared_exact_backlog: Option<&SharedCoSExactBacklog>,
    binding_slot: u32,
    now_ns: u64,
    lease_telemetry: &mut CoSQueueLeaseAcquireTelemetry,
    queue_count: usize,
    per_batch: bool,
    plan: &ExactOversubPlan,
    proj_avail: u64,
    sustained_tier2_spare: bool,
    cand: Phase2WfqCandidate,
    deferred_any: &mut bool,
) -> Option<ExactCoSQueueSelection> {
    let queue_idx = cand.queue_idx;
    let queue = &mut root.queues[queue_idx];
    let head = exact_builder_head(queue)?;
    let head_len = cos_item_len(head);
    let kind = match head {
        CoSPendingTxItem::Local(_) => ExactCoSQueueKind::Local,
        CoSPendingTxItem::Prepared(_) => ExactCoSQueueKind::Prepared,
    };
    let max_root_need = if cand.wfq_active {
        let rate_bytes = queue.transmit_rate_bytes();
        let wfq_batch_cap = ((rate_bytes as u128).saturating_mul((2 * EXACT_WFQ_LAG_NS) as u128)
            / 1_000_000_000u128) as u64;
        if cand.wfq_spare {
            let floor = plan
                .tier1_floor
                .min(plan.burst.saturating_sub(plan.c.max(head_len)))
                .max(plan.low_water);
            let has_headroom_band = plan.burst.saturating_sub(floor) >= head_len;
            let avail_above = proj_avail.saturating_sub(floor);
            if has_headroom_band && avail_above < head_len {
                // A spare-tier worker blocked by the root headroom floor wants
                // MORE root than the floor allows — it is root-bound, not
                // TX-cap-bound. Reset `#19023` consumable rate unless this is a
                // Tier-1 class under `sustained_tier2_spare` (where brief BE
                // surplus bursts on an all-TX-capped root like `24@4+18@4+3+BE`
                // can transiently dip below `tier1_floor` without starving exact).
                if !sustained_tier2_spare || cand.tier >= 2 {
                    reset_consumable_for_wfq_throttle(shared_exact_backlog, binding_slot);
                }
                *deferred_any = true;
                return None;
            }
            let raw_spare = if has_headroom_band {
                avail_above
            } else {
                proj_avail.saturating_sub(plan.low_water).max(head_len)
            };
            Some(raw_spare.min(wfq_batch_cap.max(head_len)).max(head_len))
        } else {
            Some(wfq_batch_cap.max(head_len))
        }
    } else {
        None
    };

    let top_up = maybe_top_up_cos_queue_lease(
        queue,
        queue_fast_path
            .get(queue_idx)
            .and_then(|queue_fast| queue_fast.shared_queue_lease.as_ref()),
        now_ns,
    );
    lease_telemetry.add_assign(top_up);
    queue.telemetry.waterfill_counters.eligible_visits = queue
        .telemetry
        .waterfill_counters
        .eligible_visits
        .wrapping_add(1);
    let wake_root_tokens = acquire_exact_visit_root_capped(
        &mut root.tokens,
        per_batch_root_lease(per_batch, &root.shared_root_lease),
        queue.hot.tokens,
        queue.hot.queued_bytes,
        head_len,
        max_root_need,
        now_ns,
    );
    plan.clear_spare_if_congested(root.shared_root_lease.as_deref(), now_ns);
    if let Some(wake_root_tokens) = wake_root_tokens
        && root.tokens < head_len
    {
        if !sustained_tier2_spare {
            reset_consumable_for_wfq_throttle(shared_exact_backlog, binding_slot);
        }
        let parks_with_demand = queue.hot.tokens >= head_len;
        queue
            .telemetry
            .owner_profile
            .drain_park_root_tokens
            .fetch_add(1, Ordering::Relaxed);
        if !queue.config.surplus_sharing
            && let Some(wake_tick) = estimate_cos_queue_wakeup_tick(
                wake_root_tokens,
                root.shaping_rate_bytes,
                queue.hot.tokens,
                queue.transmit_rate_bytes(),
                head_len,
                now_ns,
                true,
            )
        {
            count_park_reason(root, queue_idx, ParkReason::RootTokenStarvation);
            record_exact_park_demand(root, queue_idx, parks_with_demand);
            park_cos_queue(root, queue_idx, wake_tick);
        }
        return None;
    }
    if queue.hot.tokens < head_len {
        let has_shared_lease = queue.queue_lease_v8.is_some()
            || queue_fast_path
                .get(queue_idx)
                .and_then(|queue_fast| queue_fast.shared_queue_lease.as_ref())
                .is_some();
        if has_shared_lease {
            queue
                .telemetry
                .owner_profile
                .drain_park_queue_tokens
                .fetch_add(1, Ordering::Relaxed);
            lease_telemetry.count_v8_undergrant(top_up.v8_shortfall_cause);
            if !queue.config.surplus_sharing
                && let Some(wake_tick) = estimate_cos_queue_wakeup_tick_with_epoch_end(
                    root.tokens,
                    root.shaping_rate_bytes,
                    queue.hot.tokens,
                    queue.transmit_rate_bytes(),
                    head_len,
                    now_ns,
                    true,
                    top_up.v8_shortfall_epoch_end_ns,
                )
            {
                count_park_reason(root, queue_idx, ParkReason::QueueTokenStarvation);
                record_exact_v8_undergrant_park_demand(
                    root,
                    queue_idx,
                    top_up.v8_share_under_granted_room >= head_len,
                );
                park_cos_queue(root, queue_idx, wake_tick);
            }
        }
        return None;
    }

    let mut candidate_budget = queue
        .hot
        .tokens
        .min(cos_guarantee_visit_cap_bytes())
        .max(head_len);
    if let Some(cap) = max_root_need {
        candidate_budget = candidate_budget.min(cap).max(head_len);
    }
    root.exact_guarantee_rr = (queue_idx + 1) % queue_count;
    if let Some(queue) = root.queues.get_mut(queue_idx) {
        queue.telemetry.waterfill_counters.phase2_admissions = queue
            .telemetry
            .waterfill_counters
            .phase2_admissions
            .wrapping_add(1);
    }
    Some(ExactCoSQueueSelection {
        queue_idx,
        secondary_budget: candidate_budget,
        kind,
        phase1_honor: None,
        is_phase1: false,
        wfq_spare: cand.wfq_spare,
        wfq_rebase_floor_ns: cand.rebase_floor_ns,
    })
}

/// #19091: batch-settle commit hook called at all 4 direct-service commit sites
/// (`service.rs` × 2, `service_prepared.rs` × 2). Zero overhead when inactive
/// (`wfq_rebase_floor_ns == 0`).
#[inline]
pub(super) fn record_exact_oversub_commit(
    cos: &crate::afxdp::worker::WorkerCos,
    root_ifindex: i32,
    queue_idx: usize,
    sent_bytes: u64,
    wfq_spare: bool,
    wfq_rebase_floor_ns: u64,
    now_ns: u64,
) {
    if wfq_rebase_floor_ns == 0 || sent_bytes == 0 {
        return;
    }
    let Some(root) = cos.cos_interfaces.get(&root_ifindex) else {
        return;
    };
    let Some(root_lease) = root.shared_root_lease.as_deref() else {
        return;
    };
    let Some(exact_fair) = root_lease.exact_oversub_fair() else {
        return;
    };
    let Some(queue) = root.queues.get(queue_idx) else {
        return;
    };
    let rate_bytes = queue.transmit_rate_bytes();
    if rate_bytes == 0 {
        return;
    }
    exact_fair.record_commit(
        queue_idx,
        sent_bytes,
        rate_bytes,
        wfq_spare,
        wfq_rebase_floor_ns,
        now_ns,
    );
}
