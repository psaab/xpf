// Selection stage of the worker CoS service pipeline: the guarantee,
// exact, non-exact, and surplus selectors that pick the next queue (or
// batch) for service. Extracted from queue_service/mod.rs (#13065,
// source finding D1-14), mirroring the drain.rs / service.rs /
// submit_*.rs layout (#1035 / #1331). The GuaranteeRate waterfill walk
// lives in waterfill.rs; batch building and settlement live in
// settle.rs. Pure code motion: no logic changed.

use super::settle::COS_SURPLUS_ROUND_QUANTUM_BYTES;
use super::*;

/// #19098 / #19227: the head a non-exact batch build will actually take. The
/// builder (`build_cos_batch_from_queue`) pops through the cap-aware
/// `cos_queue_peek_min_bucket` at `compute_drain_target_bps`, which skips
/// buckets above their per-flow target. A selector that budgeted the
/// uncapped `cos_queue_front` head instead could cover a head the builder
/// does not take; when the capped head was larger, the build returned
/// nothing, nothing was sent, the over-target bucket's observed rate never
/// decayed, and the queue stopped for good. The selectors that feed that
/// builder budget this head. Unshaped or non-flow-fair queues get
/// `u64::MAX` as the target, so their head is unchanged.
#[inline]
pub(super) fn nonexact_builder_head(queue: &CoSQueueRuntime) -> Option<&CoSPendingTxItem> {
    cos_queue_peek_min_bucket(queue, compute_drain_target_bps(queue)).map(|(_, head)| head)
}

/// #19227: the cap-aware head an exact flow-fair drain will actually take
/// (`drain_exact_{local,prepared}_items_to_scratch_flow_fair` pop via
/// `cos_queue_peek_min_bucket(queue, compute_drain_target_bps(queue))`).
/// Uses `cos_queue_front_with_cap` (byte-identical bucket selection, zero
/// extra allocations/locks) so exact selectors agree with both exact drains
/// on head length and Local/Prepared variant, and test-only `front_scan_probe`
/// continues to count exact-queue bucket scans.
#[inline]
pub(super) fn exact_builder_head(queue: &CoSQueueRuntime) -> Option<&CoSPendingTxItem> {
    cos_queue_front_with_cap(queue, compute_drain_target_bps(queue))
}

#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn select_cos_guarantee_batch(
    root: &mut CoSInterfaceRuntime,
    now_ns: u64,
) -> Option<CoSBatch> {
    select_cos_guarantee_batch_with_fast_path(root, &[], now_ns)
}

// Legacy single-pass guarantee selector that walks both classes in one
// iteration. The production path in `drain_shaped_tx` no longer calls this
// (it uses the two specialized selectors for strict-priority exact-over-
// nonexact service); `select_cos_guarantee_batch_with_fast_path` is retained
// solely for unit-test coverage of the batch-build mechanics and is
// compiled out of non-test builds along with its `legacy_guarantee_rr`
// cursor. Uses its own cursor so test harnesses that call this do not
// corrupt the production `exact_guarantee_rr` / `nonexact_guarantee_rr`
// cursors and vice versa.
#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn select_cos_guarantee_batch_with_fast_path(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    now_ns: u64,
) -> Option<CoSBatch> {
    let queue_count = root.queues.len();
    if queue_count == 0 {
        return None;
    }
    let start = root.legacy_guarantee_rr % queue_count;
    // #4973: this legacy test-only selector does not thread worker scratch, so
    // it uses throwaway batch deques. Production reuse lives on the
    // `_into` / `_filtered` selectors driven by `build_nonexact_cos_batch`.
    let mut local_scratch = VecDeque::new();
    let mut prepared_scratch = VecDeque::new();
    for offset in 0..queue_count {
        let queue_idx = (start + offset) % queue_count;
        let queue = &mut root.queues[queue_idx];
        if cos_queue_is_empty(queue) || !queue.hot.runnable || !queue.config.guarantee_enabled {
            continue;
        }
        let top_up = if queue.config.exact {
            maybe_top_up_cos_queue_lease(
                queue,
                queue_fast_path
                    .get(queue_idx)
                    .and_then(|queue_fast| queue_fast.shared_queue_lease.as_ref()),
                now_ns,
            )
        } else {
            let transmit_rate_bytes = queue.transmit_rate_bytes();
            let buffer_bytes = cos_effective_burst_bytes(queue.config.buffer_bytes);
            refill_cos_tokens(
                &mut queue.hot.tokens,
                transmit_rate_bytes,
                buffer_bytes,
                &mut queue.hot.last_refill_ns,
                now_ns,
            );
            CoSQueueLeaseAcquireTelemetry::default()
        };
        let Some(head) = exact_builder_head(queue) else {
            continue;
        };
        let head_len = cos_item_len(head);
        if root.tokens < head_len {
            // #18748: whether this queue parks still demanding its reservation.
            let parks_with_demand = queue.config.exact && queue.hot.tokens >= head_len;
            if let Some(wake_tick) = estimate_cos_queue_wakeup_tick(
                root.tokens,
                root.shaping_rate_bytes,
                queue.hot.tokens,
                queue.transmit_rate_bytes(),
                head_len,
                now_ns,
                queue.config.exact,
            ) {
                count_park_reason(root, queue_idx, ParkReason::RootTokenStarvation);
                record_exact_park_demand(root, queue_idx, parks_with_demand);
                park_cos_queue(root, queue_idx, wake_tick);
            }
            continue;
        }
        if queue.hot.tokens < head_len {
            if queue.config.exact {
                if let Some(wake_tick) = estimate_cos_queue_wakeup_tick_with_epoch_end(
                    root.tokens,
                    root.shaping_rate_bytes,
                    queue.hot.tokens,
                    queue.transmit_rate_bytes(),
                    head_len,
                    now_ns,
                    true,
                    top_up.v8_shortfall_epoch_end_ns,
                ) {
                    count_park_reason(root, queue_idx, ParkReason::QueueTokenStarvation);
                    record_exact_v8_undergrant_park_demand(
                        root,
                        queue_idx,
                        top_up.v8_share_under_granted_room >= head_len,
                    );
                    park_cos_queue(root, queue_idx, wake_tick);
                }
            }
            continue;
        }
        root.legacy_guarantee_rr = (start + offset + 1) % queue_count;
        // #1630 (P2): per-visit FRAME-count cap, not the rate-scaled
        // quantum (which discarded the sub-frame remainder each visit).
        let guarantee_budget = queue
            .hot
            .tokens
            .min(cos_guarantee_visit_cap_bytes())
            .max(head_len);
        if let Some(batch) = build_cos_batch_from_queue(
            queue,
            queue_idx,
            root.tokens,
            guarantee_budget,
            CoSServicePhase::Guarantee,
            &mut local_scratch,
            &mut prepared_scratch,
        ) {
            return Some(batch);
        }
    }
    None
}

// Selects the next exact-class guarantee queue for service. Rotates
// independently of the non-exact pass via `exact_guarantee_rr` — the two
// classes are scheduled with strict-priority exact-over-nonexact and
// class-independent RR within each class.
#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn select_exact_cos_guarantee_queue_with_fast_path(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    now_ns: u64,
) -> Option<ExactCoSQueueSelection> {
    let mut lease_telemetry = CoSQueueLeaseAcquireTelemetry::default();
    select_exact_cos_guarantee_queue_with_lease_telemetry(
        root,
        queue_fast_path,
        now_ns,
        &mut lease_telemetry,
    )
}

#[inline]
#[cfg(test)]
pub(super) fn select_exact_cos_guarantee_queue_with_lease_telemetry(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    now_ns: u64,
    lease_telemetry: &mut CoSQueueLeaseAcquireTelemetry,
) -> Option<ExactCoSQueueSelection> {
    select_exact_cos_guarantee_queue_with_context(
        root,
        queue_fast_path,
        None,
        0,
        now_ns,
        lease_telemetry,
    )
}

#[inline]
pub(super) fn select_exact_cos_guarantee_queue_with_context(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    shared_exact_backlog: Option<&SharedCoSExactBacklog>,
    binding_slot: u32,
    now_ns: u64,
    lease_telemetry: &mut CoSQueueLeaseAcquireTelemetry,
) -> Option<ExactCoSQueueSelection> {
    // #1614 A1: in GuaranteeRate mode (operator opt-in), dispatch to
    // the small-first waterfill selector. The default Proportional
    // mode falls through to the legacy round-robin selector below.
    //
    // NOTE (#4220): priority_low_min_share_bytes is WIRE-SURFACE ONLY
    // and is NOT enforced by this or any other selector — no cap_eff
    // subtraction exists anywhere in the tree (matching the honest
    // field note at afxdp/types/cos.rs, "Currently UNUSED"). The
    // intended per-pass reservation of the priority-low min-share
    // before the A1 selector is deferred research. Because no code
    // consults the field, the Proportional fall-through is bit-for-bit
    // unchanged for ANY value of priority_low_min_share_bytes, not just
    // 0.
    if matches!(
        root.oversubscription_policy,
        CoSOversubscriptionPolicy::GuaranteeRate
    ) && root.oversubscription_guarantee_fraction > 0.0
    {
        return select_exact_cos_guarantee_queue_waterfill(
            root,
            queue_fast_path,
            shared_exact_backlog,
            binding_slot,
            now_ns,
            lease_telemetry,
        );
    }
    let queue_count = root.queues.len();
    if queue_count == 0 {
        return None;
    }
    let per_batch = cos_root_credit_per_batch(root);
    let start = root.exact_guarantee_rr % queue_count;
    for offset in 0..queue_count {
        let queue_idx = (start + offset) % queue_count;
        let queue = &mut root.queues[queue_idx];
        if cos_queue_is_empty(queue)
            || !queue.hot.runnable
            || !queue.config.guarantee_enabled
            || !queue.config.exact
        {
            continue;
        }
        let top_up = maybe_top_up_cos_queue_lease(
            queue,
            queue_fast_path
                .get(queue_idx)
                .and_then(|queue_fast| queue_fast.shared_queue_lease.as_ref()),
            now_ns,
        );
        lease_telemetry.add_assign(top_up);
        let Some(head) = exact_builder_head(queue) else {
            continue;
        };
        let head_len = cos_item_len(head);
        // #18748 review cycle 3 (Rule 2): on a per-batch root, root credit
        // for this visit only once the queue's own tokens cover its head.
        let wake_root_tokens = acquire_exact_visit_root(
            &mut root.tokens,
            per_batch_root_lease(per_batch, &root.shared_root_lease),
            queue.hot.tokens,
            queue.hot.queued_bytes,
            head_len,
            now_ns,
        );
        if let Some(wake_root_tokens) = wake_root_tokens
            && root.tokens < head_len
        {
            // #18748: whether this queue parks still demanding its reservation.
            let parks_with_demand = queue.hot.tokens >= head_len;
            // #760 instrumentation: record the per-queue observation
            // that the interface shaper held it back. Written
            // regardless of whether the wakeup-tick estimator
            // succeeds in parking it, because "gate fired" is the
            // signal we care about, not "queue successfully
            // scheduled". Same Relaxed reasoning as drain_invocations.
            queue
                .telemetry
                .owner_profile
                .drain_park_root_tokens
                .fetch_add(1, Ordering::Relaxed);
            // #915 (Codex code-review MAJOR): surplus-sharing exact
            // queues stay runnable on root-token starvation too —
            // surplus eligibility waits ONLY on root tokens, never
            // on queue tokens. If we park here with
            // `require_queue_tokens=true`, a low-rate
            // surplus-sharing queue with empty queue.hot.tokens would
            // be put to sleep until BOTH buckets refill, even
            // though `select_cos_surplus_batch` would have been
            // happy to send as soon as root tokens recover (it
            // calls `estimate_cos_queue_wakeup_tick(..., false)`).
            // Falling through to the surplus selector lets that
            // selector handle the root-only park with
            // `require_queue_tokens=false`.
            if queue.config.surplus_sharing {
                continue;
            }
            if let Some(wake_tick) = estimate_cos_queue_wakeup_tick(
                wake_root_tokens,
                root.shaping_rate_bytes,
                queue.hot.tokens,
                queue.transmit_rate_bytes(),
                head_len,
                now_ns,
                true,
            ) {
                count_park_reason(root, queue_idx, ParkReason::RootTokenStarvation);
                record_exact_park_demand(root, queue_idx, parks_with_demand);
                park_cos_queue(root, queue_idx, wake_tick);
            }
            continue;
        }
        if queue.hot.tokens < head_len {
            // #760 instrumentation: the per-queue token gate held
            // this queue back. A queue that sustains throughput
            // above its configured rate with this counter near zero
            // is direct evidence the gate never fired.
            queue
                .telemetry
                .owner_profile
                .drain_park_queue_tokens
                .fetch_add(1, Ordering::Relaxed);
            // #1782 Step-1 (ii): the plan r2-F1 selector-site
            // comparison — post-top-up tokens still below head_len —
            // attributed to the v8 shortfall cause this pass's
            // `maybe_top_up_cos_queue_lease` reported (`None` causes,
            // e.g. legacy lease or full grant, are not counted).
            lease_telemetry.count_v8_undergrant(top_up.v8_shortfall_cause);
            // #915: surplus-sharing exact queues stay runnable when
            // queue.hot.tokens runs out — do NOT park. This lets the
            // queue fall through to `select_cos_surplus_batch` on
            // the same drain pass (root tokens permitting). The
            // `drain_park_queue_tokens` counter still increments
            // because the per-queue bucket DID starve; that's
            // diagnostic parity, not a bug. Without this branch
            // the queue would be parked here, marked
            // `runnable = false`, and skipped by the surplus
            // selector — defeating the whole point of #915.
            if queue.config.surplus_sharing {
                continue;
            }
            if let Some(wake_tick) = estimate_cos_queue_wakeup_tick_with_epoch_end(
                root.tokens,
                root.shaping_rate_bytes,
                queue.hot.tokens,
                queue.transmit_rate_bytes(),
                head_len,
                now_ns,
                true,
                top_up.v8_shortfall_epoch_end_ns,
            ) {
                count_park_reason(root, queue_idx, ParkReason::QueueTokenStarvation);
                record_exact_v8_undergrant_park_demand(
                    root,
                    queue_idx,
                    top_up.v8_share_under_granted_room >= head_len,
                );
                park_cos_queue(root, queue_idx, wake_tick);
            }
            continue;
        }
        root.exact_guarantee_rr = (start + offset + 1) % queue_count;
        // #1630 (P2): per-visit FRAME-count cap, not the rate-scaled
        // quantum. Combined with #1630 (P1)'s N-frame token bank, a
        // low-rate exact class can now drain its banked frames whole
        // instead of losing the sub-frame remainder each visit.
        let secondary_budget = queue
            .hot
            .tokens
            .min(cos_guarantee_visit_cap_bytes())
            .max(head_len);
        let kind = match head {
            CoSPendingTxItem::Local(_) => ExactCoSQueueKind::Local,
            CoSPendingTxItem::Prepared(_) => ExactCoSQueueKind::Prepared,
        };
        return Some(ExactCoSQueueSelection {
            queue_idx,
            secondary_budget,
            kind,
            // Legacy Proportional RR selector: no Phase-1 waterfill honor
            // to refund (it debits no budget and sets no honored bit).
            phase1_honor: None,
            is_phase1: false,
            wfq_spare: false,
            wfq_rebase_floor_ns: 0,
        });
    }
    None
}

// Selects the next non-exact guarantee queue for service. Rotates
// independently of the exact pass via `nonexact_guarantee_rr` — a service
// event on an exact queue does not advance this cursor, so non-exact RR
// order is stable across bursts of exact-queue activity.
//
// #4973: the production drain (`build_nonexact_cos_batch`) calls
// `select_nonexact_cos_guarantee_batch_into` with the per-worker reusable batch
// deques so `build_cos_batch_from_queue` does not `VecDeque::new()` per batch.
// This thin wrapper preserves the original allocating signature for unit tests
// that do not thread worker scratch.
#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn select_nonexact_cos_guarantee_batch(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    now_ns: u64,
) -> Option<CoSBatch> {
    let mut local_scratch = VecDeque::new();
    let mut prepared_scratch = VecDeque::new();
    select_nonexact_cos_guarantee_batch_into(
        root,
        queue_fast_path,
        now_ns,
        RootGrantLimit::FULL,
        &mut local_scratch,
        &mut prepared_scratch,
    )
}

// #4973: unit-test-facing surplus selector. The production drain calls
// `select_cos_surplus_batch_filtered` directly with the per-worker reusable
// batch deques; this wrapper allocates throwaway deques so tests keep the
// original allocating signature.
#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn select_cos_surplus_batch(
    root: &mut CoSInterfaceRuntime,
    now_ns: u64,
) -> Option<CoSBatch> {
    let mut local_scratch = VecDeque::new();
    let mut prepared_scratch = VecDeque::new();
    select_cos_surplus_batch_filtered(
        root,
        now_ns,
        SurplusPass::Ordinary,
        NonExactSurplusBudget::Unbounded,
        RootGrantLimit::FULL,
        &mut local_scratch,
        &mut prepared_scratch,
    )
}

/// Which surplus pass is selecting (#19025, #19100).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SurplusPass {
    /// The ordinary surplus pass: every eligible queue, and a root shortfall
    /// parks the queue until the root can cover its head.
    Ordinary,
    /// #19091: ordinary surplus excluding oversubscribed Phase-2 exact queues
    /// so `surplus_sharing` exact classes cannot bypass Phase-2 WFQ.
    OrdinaryExcluding(ExactDemandQueueMask),
    /// A colocated turn (`residual::build_colocated_nonexact_turn_batch`):
    /// non-exact queues only; a root shortfall skips without parking; uses
    /// `max(surplus_deficit, turn_budget)` without mutating DRR deficit
    /// (#19143); and enforces `max_packets` in `build_cos_batch_from_queue_capped`.
    Colocated { max_packets: u64 },
}

impl SurplusPass {
    #[inline]
    pub(super) fn colocated(self) -> bool {
        matches!(self, SurplusPass::Colocated { .. })
    }

    #[inline]
    pub(super) fn excludes_exact_queue(self, queue_idx: usize) -> bool {
        matches!(self, SurplusPass::OrdinaryExcluding(mask) if mask.counts(queue_idx))
    }
}

#[inline]
pub(super) fn select_cos_surplus_batch_filtered(
    root: &mut CoSInterfaceRuntime,
    now_ns: u64,
    pass: SurplusPass,
    nonexact_surplus_budget: NonExactSurplusBudget<'_>,
    root_limit: RootGrantLimit,
    local_scratch: &mut VecDeque<TxRequest>,
    prepared_scratch: &mut VecDeque<PreparedTxRequest>,
) -> Option<CoSBatch> {
    let per_batch = cos_root_credit_per_batch(root);
    // Scale non-exact DRR surplus quantum by active flows whenever exact demand
    // is runtime-idle (pool floor off and surplus unbounded), including on
    // production roots that have configured-but-idle exact classes (`Q1..Q10`),
    // capped at `C / 4` when a shared root lease exists so micro-burst roots
    // (`12k..32k`) keep 1-frame granularity while 25G roots (`312.5k`) batch up
    // to 13 frames per drain pass.
    let scale_nonexact_quantum = !pass.colocated()
        && root_limit.pool_floor == 0
        && matches!(nonexact_surplus_budget, NonExactSurplusBudget::Unbounded);
    let max_scaled_quantum = {
        let lease_cap = root
            .shared_root_lease
            .as_ref()
            .map_or(u64::MAX, |lease| lease.max_total_leased() / 4);
        if root.exact_queues_by_rate_ascending.is_empty() {
            lease_cap
        } else {
            // #18748: when exact classes are configured on this root (even
            // while runtime-idle), cap solo non-exact bursts to 8 MTU frames
            // (12 KB) so a waking exact class is never head-of-line blocked
            // behind a 64-frame best-effort burst on the same worker.
            lease_cap.min(COS_SURPLUS_ROUND_QUANTUM_BYTES.saturating_mul(8))
        }
    };
    let nonexact_retry_pending = root.next_root_retry_ns > now_ns;
    for priority in 0..COS_PRIORITY_LEVELS {
        let indices_len = root.queue_indices_by_priority[priority].len();
        if indices_len == 0 {
            continue;
        }
        // When exact demand is runtime-idle and only a single non-exact queue
        // is runnable at this priority (no sibling DRR contention), allow a
        // full bounded batch quantum instead of small per-flow DRR slices.
        let solo_at_priority = scale_nonexact_quantum
            && root.shared_root_lease.is_some()
            && root.queue_indices_by_priority[priority]
                .iter()
                .filter(|&&idx| {
                    let q = &root.queues[idx];
                    (!q.config.exact || q.config.surplus_sharing)
                        && !cos_queue_is_empty(q)
                        && q.hot.runnable
                })
                .take(2)
                .count()
                == 1;
        let start = root.rr_index_by_priority[priority] % indices_len;
        for offset in 0..indices_len {
            let queue_idx =
                root.queue_indices_by_priority[priority][(start + offset) % indices_len];
            let head_len = {
                let queue = &root.queues[queue_idx];
                if cos_queue_is_empty(queue) || !queue.hot.runnable {
                    continue;
                }
                // #19025: the owed-share pass serves non-exact queues only.
                if pass.colocated() && queue.config.exact {
                    continue;
                }
                if !queue.config.exact
                    && ((nonexact_retry_pending && !pass.colocated())
                        || matches!(nonexact_surplus_budget, NonExactSurplusBudget::Local(0)))
                {
                    continue;
                }
                // #915: exact queues are excluded from surplus by default
                // (preserves Junos `transmit-rate exact` hard-cap
                // semantics). When `surplus_sharing` is set, the queue
                // is allowed to participate in surplus and consumes
                // root.tokens + surplus_deficit + shared_root_lease only;
                // its per-queue rate cap stays a Guarantee-phase concept
                // (see tx_completion::apply_cos_*_result phase gate).
                if queue.config.exact
                    && (!queue.config.surplus_sharing || pass.excludes_exact_queue(queue_idx))
                {
                    continue;
                }
                let Some(head) = nonexact_builder_head(queue) else {
                    continue;
                };
                cos_item_len(head)
            };

            // #19144: reserve-before-submit for ordinary non-exact surplus
            // under shared exact demand. `residual_guard` refunds 100% on any
            // early exit (`continue` / empty build) and immediately refunds
            // unbuilt excess via `commit_built`.
            let Some((residual_guard, effective_nonexact_budget)) =
                reserve_nonexact_surplus_for_candidate(
                    root,
                    queue_idx,
                    head_len,
                    now_ns,
                    per_batch,
                    pass,
                    nonexact_surplus_budget,
                )
            else {
                continue;
            };
            if pass.colocated()
                && effective_nonexact_budget.is_some_and(|budget| budget < head_len)
            {
                continue;
            }
            let mut nonexact_root_outcome = None;
            let wake_root_tokens = if per_batch {
                let (is_exact, worker_id, need) = {
                    let queue = &mut root.queues[queue_idx];
                    let solo_visit_cap = if !pass.colocated()
                        && solo_at_priority
                        && !queue.config.exact
                    {
                        let cap = queue.hot.surplus_deficit.max(cos_surplus_quantum_bytes_scaled(
                            queue,
                            true,
                            true,
                            max_scaled_quantum,
                        ));
                        (cap >= head_len).then_some(cap)
                    } else {
                        None
                    };
                    let base_deficit = if pass.colocated() {
                        queue
                            .hot
                            .surplus_deficit
                            .max(effective_nonexact_budget.unwrap_or(0))
                    } else if let Some(cap) = solo_visit_cap {
                        cap
                    } else {
                        queue.hot.surplus_deficit
                    };
                    let deficit = if base_deficit < head_len {
                        base_deficit.saturating_add(cos_surplus_quantum_bytes_scaled(
                            queue,
                            scale_nonexact_quantum,
                            false,
                            max_scaled_quantum,
                        ))
                    } else {
                        base_deficit
                    };
                    if deficit < head_len {
                        if !pass.colocated() && solo_visit_cap.is_none() {
                            queue.hot.surplus_deficit = deficit;
                        }
                        continue;
                    }
                    let budget = if queue.config.exact {
                        deficit
                    } else {
                        deficit.min(effective_nonexact_budget.unwrap_or(u64::MAX))
                    };
                    (
                        queue.config.exact,
                        queue.v_min.worker_id as usize,
                        budget
                            .min(queue.hot.queued_bytes)
                            .min(cos_guarantee_visit_cap_bytes())
                            .max(head_len),
                    )
                };
                if !pass.colocated() && !is_exact {
                    let effective_rate = match nonexact_surplus_budget {
                        NonExactSurplusBudget::Shared { rate_bytes, .. } if rate_bytes > 0 => {
                            rate_bytes
                        }
                        _ => root.shaping_rate_bytes,
                    };
                    let outcome = acquire_nonexact_batch_root(
                        root,
                        worker_id,
                        effective_rate,
                        need,
                        head_len,
                        root_limit,
                        now_ns,
                    );
                    nonexact_root_outcome = Some(outcome);
                    root.tokens
                } else {
                    acquire_root_for_batch(
                        &mut root.tokens,
                        root.shared_root_lease.as_deref(),
                        need,
                        head_len,
                        root_limit,
                        now_ns,
                    )
                }
            } else {
                root.tokens
            };
            if let Some(outcome) = nonexact_root_outcome {
                if !matches!(outcome, NonExactRootOutcome::Granted) {
                    handle_nonexact_root_shortfall(
                        root, queue_idx, head_len, now_ns, root_limit, outcome,
                    );
                    continue;
                }
            } else if root.tokens < head_len {
                if pass.colocated() {
                    continue;
                }
                let queue = &root.queues[queue_idx];
                let parks_with_demand = queue.config.exact && queue.hot.tokens >= head_len;
                if let Some(wake_tick) = estimate_cos_queue_wakeup_tick(
                    wake_root_tokens,
                    root.shaping_rate_bytes,
                    queue.hot.tokens,
                    queue.transmit_rate_bytes(),
                    head_len,
                    now_ns,
                    false,
                ) {
                    count_park_reason(root, queue_idx, ParkReason::RootTokenStarvation);
                    record_exact_park_demand(root, queue_idx, parks_with_demand);
                    park_cos_queue(root, queue_idx, wake_tick);
                }
                continue;
            }
            let queue = &mut root.queues[queue_idx];
            let visit_deficit = if pass.colocated() {
                // #19143: colocated turns read `max(surplus_deficit, turn_budget)`
                // without banking or mutating `queue.hot.surplus_deficit`.
                let base = queue
                    .hot
                    .surplus_deficit
                    .max(effective_nonexact_budget.unwrap_or(0));
                if base < head_len {
                    let banked = base.saturating_add(cos_surplus_quantum_bytes(queue));
                    if banked < head_len {
                        continue;
                    }
                    banked
                } else {
                    base
                }
            } else if let Some(solo_cap) = (solo_at_priority && !queue.config.exact).then(|| {
                let cap = queue.hot.surplus_deficit.max(cos_surplus_quantum_bytes_scaled(
                    queue,
                    true,
                    true,
                    max_scaled_quantum,
                ));
                (cap >= head_len).then_some(cap)
            }).flatten() {
                // Visit-local solo batch cap: never bank the solo cap into
                // `surplus_deficit`, so waking exact classes or newly
                // contending DRR siblings never inherit stale surplus credit
                // across regime transitions. Falls back to normal DRR banking
                // below when `solo_cap < head_len` (e.g. jumbo frame on tiny
                // root).
                solo_cap
            } else {
                if queue.hot.surplus_deficit < head_len {
                    queue.hot.surplus_deficit = queue.hot.surplus_deficit.saturating_add(
                        cos_surplus_quantum_bytes_scaled(
                            queue,
                            scale_nonexact_quantum,
                            false,
                            max_scaled_quantum,
                        ),
                    );
                    if queue.hot.surplus_deficit < head_len {
                        continue;
                    }
                }
                queue.hot.surplus_deficit
            };
            root.rr_index_by_priority[priority] = (start + offset + 1) % indices_len;
            let secondary_budget = if !queue.config.exact {
                visit_deficit.min(effective_nonexact_budget.unwrap_or(u64::MAX))
            } else {
                visit_deficit
            };
            let max_packets = match pass {
                SurplusPass::Colocated { max_packets } => usize::try_from(max_packets).unwrap_or(usize::MAX),
                SurplusPass::Ordinary | SurplusPass::OrdinaryExcluding(_) => TX_BATCH_SIZE,
            };
            if let Some(mut batch) = build_cos_batch_from_queue_capped(
                queue,
                queue_idx,
                root.tokens,
                secondary_budget,
                max_packets,
                CoSServicePhase::Surplus,
                local_scratch,
                prepared_scratch,
            ) {
                let batch_reservation = residual_guard.commit_built(batch.batch_bytes());
                batch.set_residual_reservation(batch_reservation);
                return Some(batch);
            }
        }
    }
    None
}
