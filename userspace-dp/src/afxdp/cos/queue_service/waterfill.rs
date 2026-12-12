// Two-phase `GuaranteeRate` waterfill scheduler for the exact-guarantee
// selection path (#1614 A1), plus the Phase-1 honor refund that undoes a
// selection which transmitted zero bytes (hb166 T-2). Extracted from
// queue_service/mod.rs (#13065, source finding D1-14) so the refund and
// the Phase-1 walk that commits the honor cannot drift apart; the
// selector dispatch that calls into here lives in selectors.rs, the
// settlement helpers in settle.rs. Pure code motion: no logic changed.

use super::exact_oversub::{ExactOversubPlan, waterfill_phase2_select_oversub};
use super::waterfill_epoch::{
    refill_waterfill_epoch, waterfill_non_oversubscribed_fast_path_active,
};
use super::*;

// #1614 A1: two-phase waterfill selector for `guarantee-rate`
// oversubscription policy. Activated when the interface's
// `oversubscription_policy == GuaranteeRate` AND `guarantee_fraction
// > 0`. Implements an operator-tunable budget split between Phase 1
// (small-first honored set) and Phase 2 (residual distributed
// across larger queues).
//
// Per-call state (carried on `CoSInterfaceRuntime`):
//   - `waterfill_pass1_remaining_bytes`: Phase 1 budget remaining
//     in the current epoch. #1743: refilled to
//     `(shaping_rate_bytes × COS_GUARANTEE_VISIT_NS / 1e9 ×
//     guarantee_fraction)` for a SHAPED root (the documented
//     "fraction × cap" contract), or the legacy
//     `(quantum_sum × guarantee_fraction)` for a transparent
//     (unshaped) root, clamped to ≥ one min-quantum. Refilled on
//     EITHER the exhausted (`pass1 == 0`) path OR the time-based
//     path (`elapsed ≥ COS_GUARANTEE_VISIT_NS`).
//   - `waterfill_phase2_cursor`: where Phase 2's descending walk
//     last stopped; lets the selector resume on subsequent calls.
//     Reset to 0 ONLY on a genuine Phase-2 WRAP (the end-of-function
//     `None` path); NEITHER refill path touches it, so the descending
//     walk advances continuously across epochs (#1743 Hunk C / r2).
//   - `waterfill_epoch_start_ns`: last time boundary; a bare budget
//     refill while a V_min skip is pending does not postpone it.
//   - `waterfill_epoch_wrap_pending`: set by a Phase-2 wrap only when
//     no V_min skip is pending; gates the honored-bitset clear so a
//     bare mid-walk `pass1 == 0` refill does not re-honor an exact-fit
//     queue (#1743 r3 livelock fix).
//   - `waterfill_v_min_skipped_epoch`: defers queue-local skips until
//     the time boundary, instead of treating an empty Phase-2 walk
//     as a TX-progress epoch.
//
// Each call returns ONE queue selection. The selector first tries
// Phase 1 (ascending walk; each Phase-1 honor decrements
// `pass1_remaining` by the chosen queue's STABLE configured
// quantum `phase1_cost`, #1743 Hunk B — NOT the token-clamped
// send budget). When Phase 1 has insufficient budget for the next
// ascending queue, the selector enters Phase 2 (descending walk
// through queues NOT honored in Phase 1; Phase 2 does NOT debit
// `pass1`). When Phase 2 exhausts, it ends the epoch unless a
// V_min skip is pending; in that case only the 200 µs tick ends it.
//
// AGY r2 #1's equal-rate starvation concern is bounded by
// stable sort (queues with identical rates retain queue_id
// order). Codex code-r1 #1's fraction-honoring contract is
// preserved: `fraction = 0.4` and `fraction = 0.7` produce
// measurably different Phase 1 budgets and therefore different
// distributions.
#[inline]
pub(super) fn select_exact_cos_guarantee_queue_waterfill(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    shared_exact_backlog: Option<&SharedCoSExactBacklog>,
    binding_slot: u32,
    now_ns: u64,
    lease_telemetry: &mut CoSQueueLeaseAcquireTelemetry,
) -> Option<ExactCoSQueueSelection> {
    let queue_count = root.queues.len();
    if queue_count == 0 || root.exact_queues_by_rate_ascending.is_empty() {
        return None;
    }
    let oversub_plan = ExactOversubPlan::evaluate(root, shared_exact_backlog, binding_slot, now_ns);
    // Phase 1 epoch refill (#4408 Increment 3a). See
    // `refill_waterfill_epoch` for the two refill triggers, the
    // epoch-boundary gate on the honored bitset, and the #1743 r2/r3
    // ordering hazard that keeps that block atomic.
    refill_waterfill_epoch(root, now_ns, oversub_plan.is_active());
    let ascending_len = root.exact_queues_by_rate_ascending.len();
    debug_assert_eq!(
        root.waterfill_honored_epoch_bits.len(),
        ascending_len.div_ceil(u64::BITS as usize),
        "waterfill honored bitset must cover every exact guarantee ordinal"
    );
    // Phase 1: ascending-rate walk (#4408 Increment 3b). `None` means
    // "budget exhausted or nothing eligible" — both of the original body's
    // non-selecting Phase-1 exits — and falls through to Phase 2.
    if let Some(selection) = waterfill_phase1_select(
        root,
        queue_fast_path,
        now_ns,
        lease_telemetry,
        queue_count,
        ascending_len,
        &oversub_plan,
    ) {
        return Some(selection);
    }
    // Phase 2: descending-rate residual walk (#4408 Increment 3b), or
    // congestion-gated two-level WFQ when oversubscribed (#19091).
    let mut deferred_by_oversub_wfq = false;
    if let Some(selection) = waterfill_phase2_select(
        root,
        queue_fast_path,
        shared_exact_backlog,
        binding_slot,
        now_ns,
        lease_telemetry,
        queue_count,
        ascending_len,
        &oversub_plan,
        &mut deferred_by_oversub_wfq,
    ) {
        return Some(selection);
    }
    // A V_min-throttled queue is deferred while its peer floor remains behind
    // (preserving #13063's single-skip-per-epoch guard against burning the #941
    // hard cap inside one epoch). If the peer has already caught up mid-epoch,
    // immediately un-defer that queue instead of freezing for the remaining
    // 200 us epoch.
    if root.waterfill_v_min_skipped_epoch {
        let mut undeferred_any = false;
        let mut any_still_lagging = false;
        for i in 0..ascending_len {
            let word = i / u64::BITS as usize;
            let bit = i % u64::BITS as usize;
            if (root
                .waterfill_v_min_deferred_bits
                .get(word)
                .copied()
                .unwrap_or(0)
                & (1u64 << bit))
                == 0
            {
                continue;
            }
            let qi = root.exact_queues_by_rate_ascending[i];
            let queue = &root.queues[qi];
            if cos_queue_v_min_peer_caught_up(queue) {
                root.waterfill_v_min_deferred_bits[word] &= !(1u64 << bit);
                root.waterfill_honored_epoch_bits[word] &= !(1u64 << bit);
                undeferred_any = true;
            } else {
                any_still_lagging = true;
            }
        }
        if !any_still_lagging {
            root.waterfill_v_min_skipped_epoch = false;
        }
        if undeferred_any {
            if let Some(selection) = waterfill_phase1_select(
                root,
                queue_fast_path,
                now_ns,
                lease_telemetry,
                queue_count,
                ascending_len,
                &oversub_plan,
            ) {
                return Some(selection);
            }
            if let Some(selection) = waterfill_phase2_select(
                root,
                queue_fast_path,
                shared_exact_backlog,
                binding_slot,
                now_ns,
                lease_telemetry,
                queue_count,
                ascending_len,
                &oversub_plan,
                &mut deferred_by_oversub_wfq,
            ) {
                return Some(selection);
            }
        }
        if root.waterfill_v_min_skipped_epoch {
            return None;
        }
    }
    if deferred_by_oversub_wfq {
        return None;
    }
    let had_honored_before_wrap = root.waterfill_honored_epoch_bits.iter().any(|&w| w != 0);
    root.waterfill_pass1_remaining_bytes = 0;
    root.waterfill_phase2_cursor = 0;
    root.waterfill_epoch_wrap_pending = true;
    // When the shaped root's currently active exact queues are NOT
    // oversubscribing the shaper (so our Phase-1 fast path admitted them above
    // `nominal_pass1`) and at least one queue was honored in the finished
    // epoch, immediately roll into the next epoch instead of returning a
    // spurious `None` on every second drain pass (which would hand alternating
    // drain opportunities to non-exact surplus and halve solo exact throughput).
    // Under oversubscription or transparent roots (and all unit tests pinning
    // the #6958 / #11680 Phase-2 wrap tail), keep returning `None`.
    if had_honored_before_wrap
        && !oversub_plan.is_active()
        && waterfill_non_oversubscribed_fast_path_active(root)
    {
        refill_waterfill_epoch(root, now_ns, false);
        if let Some(selection) = waterfill_phase1_select(
            root,
            queue_fast_path,
            now_ns,
            lease_telemetry,
            queue_count,
            ascending_len,
            &oversub_plan,
        ) {
            return Some(selection);
        }
        if let Some(selection) = waterfill_phase2_select(
            root,
            queue_fast_path,
            shared_exact_backlog,
            binding_slot,
            now_ns,
            lease_telemetry,
            queue_count,
            ascending_len,
            &oversub_plan,
            &mut deferred_by_oversub_wfq,
        ) {
            return Some(selection);
        }
    }
    None
}

// Phase 1: ascending-rate walk. Pick the first runnable queue
// whose secondary_budget ≤ pass1_remaining that has NOT already been
// honored this epoch.
//
// #1732: the honored set is the persistent `waterfill_honored_epoch_bits`
// on `root`, keyed by the ASCENDING-VEC ORDINAL `i` (NOT `queue_idx`).
// It is read by BOTH phases and cleared at the epoch refill above, so
// each queue is honored at most once per epoch: without the Phase-1 skip
// the smallest-rate queue would be re-honored on every selector call and
// monopolise the Phase-1 budget (the lowest-rate skew this fix targets).
// Iterating by index over the persistent vec avoids the per-call heap
// clone the old code used solely to dodge the `&mut root.queues` borrow
// conflict; `queue_idx` is copied out (a `Copy` `usize`) before the
// `&mut` borrow, so borrow-split holds with no allocation.
//
// #4408 Increment 3b: lifted verbatim out of
// `select_exact_cos_guarantee_queue_waterfill`. Every non-selecting exit of
// this walk — the `break` and loop exhaustion alike — already converged on
// the SAME successor in the original body, so `None` encodes them faithfully
// rather than inventing an outcome protocol. `#[inline(always)]` +
// same-module keeps the post-inline IR the shape it was (plan §2d); no
// coldness claim is made or needed.
//
// The interior of this walk is NOT further decomposable: `queue`'s `&mut`
// borrow of `root.queues` coexists with reads of the disjoint `root.tokens`
// and then ends so `count_park_reason`/`park_cos_queue` can take `&mut root`
// whole. That is NLL-precise; splitting inside would have to re-derive it.
#[inline(always)]
fn waterfill_phase1_select(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    now_ns: u64,
    lease_telemetry: &mut CoSQueueLeaseAcquireTelemetry,
    queue_count: usize,
    ascending_len: usize,
    oversub_plan: &ExactOversubPlan,
) -> Option<ExactCoSQueueSelection> {
    let per_batch = cos_root_credit_per_batch(root);
    let oversub_active = oversub_plan.is_active();
    // Under #19091 active oversubscription WFQ, rotate across colocated
    // Phase-1 queues via `exact_guarantee_rr` so two Phase-1 classes sharing a
    // TX-capped worker (e.g. 10G + 6G on a 10G worker) split fairly instead of
    // ordinal 0 starving ordinal 1.
    let start_ord = if oversub_active {
        root.exact_queues_by_rate_ascending
            .iter()
            .position(|&qi| qi == root.exact_guarantee_rr)
            .unwrap_or(0)
    } else {
        0
    };
    let mut saw_phase2_overflow = false;
    for step in 0..ascending_len {
        let i = if oversub_active {
            (start_ord + step) % ascending_len
        } else {
            step
        };
        let queue_idx = root.exact_queues_by_rate_ascending[i];
        // #1732: at-most-once Phase-1 honor per epoch. Skip a queue already
        // honored this epoch (by ORDINAL `i`) so the ascending walk advances
        // to the next-smallest queue instead of re-honoring the smallest one
        // every call. The bitset is sized for every exact-queue ordinal.
        let word = i / u64::BITS as usize;
        let bit = i % u64::BITS as usize;
        if (root.waterfill_honored_epoch_bits[word] & (1u64 << bit)) != 0 {
            continue;
        }
        let queue = &mut root.queues[queue_idx];
        if cos_queue_is_empty(queue)
            || !queue.hot.runnable
            || !queue.config.guarantee_enabled
            || !queue.config.exact
        {
            continue;
        }
        // Hoist the pure-config Phase-1 budget gate BEFORE `maybe_top_up_cos_queue_lease`
        // and `acquire_exact_visit_root` so a queue that cannot fit in Phase 1
        // breaks straight into Phase 2 without a duplicate v8/root acquire.
        // Under #19091 active oversubscription WFQ, global Phase-1 membership is
        // already verified (`sum(P1) <= fraction * shaping_rate`) and each
        // Phase-1 class is metered by its own exact token bucket/v8 ClassCap,
        // so do not cap it to a single per-batch `C` visit per 200 us epoch
        // when colocated with a Phase-2 class.
        let quantum = cos_guarantee_quantum_bytes(queue);
        if oversub_plan.is_phase2_overflow(queue_idx) {
            saw_phase2_overflow = true;
            continue;
        }
        if !oversub_active && quantum > root.waterfill_pass1_remaining_bytes {
            root.waterfill_phase1_budget_breaks =
                root.waterfill_phase1_budget_breaks.wrapping_add(1);
            break;
        }
        let Some(head) = exact_builder_head(queue) else {
            continue;
        };
        let head_len = cos_item_len(head);
        // #1628 (r4 AGY): hoist `kind` next to `head_len` so `head`'s
        // immutable borrow of `queue` ends HERE — both are `Copy`.
        let kind = match head {
            CoSPendingTxItem::Local(_) => ExactCoSQueueKind::Local,
            CoSPendingTxItem::Prepared(_) => ExactCoSQueueKind::Prepared,
        };
        let phase1_cost = quantum.max(head_len);
        if !oversub_active && phase1_cost > root.waterfill_pass1_remaining_bytes {
            root.waterfill_phase1_budget_breaks =
                root.waterfill_phase1_budget_breaks.wrapping_add(1);
            break;
        }
        let top_up = maybe_top_up_cos_queue_lease(
            queue,
            queue_fast_path
                .get(queue_idx)
                .and_then(|queue_fast| queue_fast.shared_queue_lease.as_ref()),
            now_ns,
        );
        lease_telemetry.add_assign(top_up);
        // #1628 site 2: Phase-1 eligible visit — counted after the
        // eligibility gate + head-present + Phase-1 budget gate, BEFORE the
        // token gate, so a token-starved-but-owned queue is still a visit.
        queue.telemetry.waterfill_counters.eligible_visits = queue
            .telemetry
            .waterfill_counters
            .eligible_visits
            .wrapping_add(1);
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
            queue
                .telemetry
                .owner_profile
                .drain_park_root_tokens
                .fetch_add(1, Ordering::Relaxed);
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
            queue
                .telemetry
                .owner_profile
                .drain_park_queue_tokens
                .fetch_add(1, Ordering::Relaxed);
            // #1782 Step-1 (ii): waterfill selector-site under-grant
            // attribution — same contract as the legacy RR site above.
            lease_telemetry.count_v8_undergrant(top_up.v8_shortfall_cause);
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
        let send_budget = queue
            .hot
            .tokens
            .min(cos_guarantee_visit_cap_bytes())
            .max(head_len);
        // Phase 1 honor: consume the budget, mark honored, return.
        let phase1_honor = if oversub_active {
            None
        } else {
            root.waterfill_pass1_remaining_bytes = root
                .waterfill_pass1_remaining_bytes
                .saturating_sub(phase1_cost);
            // #1732: mark this queue honored for the rest of the epoch by its
            // ASCENDING-VEC ORDINAL `i` (persists into later selector calls; both
            // phases skip it). The pre-sized word vector covers all ordinals.
            let word = i / u64::BITS as usize;
            let bit = i % u64::BITS as usize;
            root.waterfill_honored_epoch_bits[word] |= 1u64 << bit;
            // hb166 T-2: carry the epoch honor just committed above
            // (budget debit, honored bit) so the service wrapper can REFUND
            // it if this queue transmits zero bytes.
            Some(Phase1HonorRefund {
                cost_bytes: phase1_cost,
                bit_ordinal: i,
            })
        };
        root.exact_guarantee_rr = if oversub_active {
            root.exact_queues_by_rate_ascending[(i + 1) % ascending_len]
        } else {
            (queue_idx + 1) % queue_count
        };
        // #1628 site 4: Phase-1 honor admission. `head` already dropped
        // (kind hoisted above), so this `&mut queue` write compiles.
        if let Some(queue) = root.queues.get_mut(queue_idx) {
            queue.telemetry.waterfill_counters.phase1_admissions = queue
                .telemetry
                .waterfill_counters
                .phase1_admissions
                .wrapping_add(1);
        }
        return Some(ExactCoSQueueSelection {
            queue_idx,
            secondary_budget: send_budget,
            kind,
            phase1_honor,
            is_phase1: true,
            wfq_spare: false,
            wfq_rebase_floor_ns: 0,
        });
    }
    if saw_phase2_overflow {
        root.waterfill_phase1_budget_breaks = root.waterfill_phase1_budget_breaks.wrapping_add(1);
    }
    None
}

// Phase 2: descending-rate walk over queues NOT honored in Phase 1
// this epoch.
//
// #1732: this reads the SAME persistent `waterfill_honored_epoch_bits`
// that Phase 1 sets, keyed by the ascending-vec ORDINAL `pos_from_end`,
// so it correctly skips queues that already took their Phase-1 guarantee
// this epoch and serves the residual to the larger un-honored queues —
// the documented descending-residual intent. (Previously this checked an
// empty function-local `honored_mask`, which is why the old comment here
// admitted it only "approximated".) Iterating `exact_queues_by_rate_
// ascending` by index avoids the heap clone the old code used.
//
// #4408 Increment 3b: lifted verbatim out of
// `select_exact_cos_guarantee_queue_waterfill`. Every non-selecting exit of
// this walk — the `break` and loop exhaustion alike — already converged on
// the SAME successor in the original body, so `None` encodes them faithfully
// rather than inventing an outcome protocol. `#[inline(always)]` +
// same-module keeps the post-inline IR the shape it was (plan §2d); no
// coldness claim is made or needed.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn waterfill_phase2_select(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    shared_exact_backlog: Option<&SharedCoSExactBacklog>,
    binding_slot: u32,
    now_ns: u64,
    lease_telemetry: &mut CoSQueueLeaseAcquireTelemetry,
    queue_count: usize,
    ascending_len: usize,
    oversub_plan: &ExactOversubPlan,
    deferred_by_oversub_wfq: &mut bool,
) -> Option<ExactCoSQueueSelection> {
    if oversub_plan.is_active() {
        return waterfill_phase2_select_oversub(
            root,
            queue_fast_path,
            shared_exact_backlog,
            binding_slot,
            now_ns,
            lease_telemetry,
            queue_count,
            ascending_len,
            oversub_plan,
            deferred_by_oversub_wfq,
        );
    }
    let per_batch = cos_root_credit_per_batch(root);
    let mut phase2_idx = root.waterfill_phase2_cursor;
    if phase2_idx >= ascending_len {
        phase2_idx = 0;
    }
    let start_phase2 = phase2_idx;
    // Walk descending starting from the cursor position
    // (interpreted as "position in the descending walk"). Use a
    // bounded loop to avoid scanning forever.
    for _step in 0..ascending_len {
        // Map cursor → descending iteration: the ascending vec is
        // ascending, so index from the END. `pos_from_end` is the
        // ascending-vec ORDINAL of the queue visited here — the same key
        // Phase 1 set.
        let pos_from_end = ascending_len - 1 - phase2_idx;
        let queue_idx = root.exact_queues_by_rate_ascending[pos_from_end];
        // Skip queues honored in Phase 1 this epoch (persistent bitset,
        // keyed by ordinal). The word vector covers every exact ordinal.
        let word = pos_from_end / u64::BITS as usize;
        let bit = pos_from_end % u64::BITS as usize;
        if (root.waterfill_honored_epoch_bits[word] & (1u64 << bit)) != 0 {
            phase2_idx = (phase2_idx + 1) % ascending_len;
            if phase2_idx == start_phase2 {
                break;
            }
            continue;
        }
        let queue = &mut root.queues[queue_idx];
        if cos_queue_is_empty(queue)
            || !queue.hot.runnable
            || !queue.config.guarantee_enabled
            || !queue.config.exact
        {
            phase2_idx = (phase2_idx + 1) % ascending_len;
            if phase2_idx == start_phase2 {
                break;
            }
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
            phase2_idx = (phase2_idx + 1) % ascending_len;
            if phase2_idx == start_phase2 {
                break;
            }
            continue;
        };
        let head_len = cos_item_len(head);
        // #1628 (r4 AGY): hoist `kind` so `head`'s borrow of `queue` ends
        // here (both `Copy`), allowing the per-queue telemetry writes
        // below to compile.
        let kind = match head {
            CoSPendingTxItem::Local(_) => ExactCoSQueueKind::Local,
            CoSPendingTxItem::Prepared(_) => ExactCoSQueueKind::Prepared,
        };
        // #1628 site 5: Phase-2 eligible visit — counted after the
        // eligibility gate + head-present, BEFORE the token gate.
        queue.telemetry.waterfill_counters.eligible_visits = queue
            .telemetry
            .waterfill_counters
            .eligible_visits
            .wrapping_add(1);
        // #18748 review cycle 3 (Rule 2): root for this visit only once the
        // queue's own tokens cover its head (a no-op off a per-batch root).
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
            // Preserve Phase-1 root-exhaustion backoff symmetry after hoisting
            // `phase1_cost > pass1_remaining` ahead of `acquire_exact_visit_root`:
            // if Phase 2 skipped parking on root exhaustion while Phase 1 parked,
            // large Phase-2 classes would poll 50x faster than Phase-1 classes on
            // small-burst roots (e.g. 16 KB root with 15G + 10G exact classes).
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
            phase2_idx = (phase2_idx + 1) % ascending_len;
            if phase2_idx == start_phase2 {
                break;
            }
            continue;
        }
        if queue.hot.tokens < head_len {
            // Preserve Phase-1 QueueTokenStarvation parking and #1782
            // telemetry symmetry for shared-lease exact queues after hoisting
            // `phase1_cost > pass1_remaining` ahead of
            // `maybe_top_up_cos_queue_lease`: otherwise oversubscribed
            // Phase-2-bound shared_exact queues hot-spin `acquire_v8` and
            // prematurely wrap waterfill epochs without parking. Owner-local
            // queues (no shared lease) keep the #19227 skip-without-parking
            // contract.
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
            phase2_idx = (phase2_idx + 1) % ascending_len;
            if phase2_idx == start_phase2 {
                break;
            }
            continue;
        }
        // Phase 2 selection: return and advance cursor. #1630 (P2):
        // per-visit FRAME-count cap (Phase 2 has no Phase-1 budget
        // accounting, so there is no rate-scaled cost to preserve here).
        let candidate_budget = queue
            .hot
            .tokens
            .min(cos_guarantee_visit_cap_bytes())
            .max(head_len);
        root.waterfill_phase2_cursor = (phase2_idx + 1) % ascending_len;
        root.exact_guarantee_rr = (queue_idx + 1) % queue_count;
        // #1628 site 6: Phase-2 admission. `head` already dropped (kind
        // hoisted above), so this `&mut queue` write compiles.
        if let Some(queue) = root.queues.get_mut(queue_idx) {
            queue.telemetry.waterfill_counters.phase2_admissions = queue
                .telemetry
                .waterfill_counters
                .phase2_admissions
                .wrapping_add(1);
        }
        return Some(ExactCoSQueueSelection {
            queue_idx,
            secondary_budget: candidate_budget,
            kind,
            // Phase 2 debits no Phase-1 budget and sets no honored bit, so
            // a zero-byte TX here loses nothing — nothing to refund.
            phase1_honor: None,
            is_phase1: false,
            wfq_spare: false,
            wfq_rebase_floor_ns: 0,
        });
    }
    None
}
