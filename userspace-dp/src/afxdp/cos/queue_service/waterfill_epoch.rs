// Waterfill epoch-refill, V_min deferral, and Phase-1 honor refund helpers.
// Extracted from `waterfill.rs` to keep every `queue_service/` production file
// well below the 800-LOC ceiling (#13065).

use super::*;

/// A queue ahead of its peer V_min must be bypassed for this waterfill
/// epoch, not refunded and immediately reselected. Phase-1 already set
/// the ordinal bit; Phase-2 did not, so mark it for the same epoch here.
/// Do not count either as a TX admission; the V_min throttle has its
/// own telemetry. Neither path allocates or scans on a successful TX.
#[inline]
pub(super) fn defer_v_min_skipped_waterfill_queue(
    root: &mut CoSInterfaceRuntime,
    selection: &ExactCoSQueueSelection,
) {
    if !matches!(
        root.oversubscription_policy,
        CoSOversubscriptionPolicy::GuaranteeRate
    ) || root.oversubscription_guarantee_fraction <= 0.0
    {
        return;
    }
    root.waterfill_v_min_skipped_epoch = true;
    if let Some(refund) = selection.phase1_honor {
        // Return the unspent Phase-1 byte budget so a V_min skip does not
        // steal budget from other small exact classes, while keeping the
        // honored bit set and recording explicit V_min deferral so this lagged
        // queue is not retried inside the same poll until either its peer
        // catches up or the 200 us boundary arrives.
        let word = refund.bit_ordinal / u64::BITS as usize;
        let bit = refund.bit_ordinal % u64::BITS as usize;
        if let Some(slot) = root.waterfill_v_min_deferred_bits.get_mut(word) {
            *slot |= 1u64 << bit;
        }
        root.waterfill_pass1_remaining_bytes = root
            .waterfill_pass1_remaining_bytes
            .saturating_add(refund.cost_bytes);
        let counters = &mut root.queues[selection.queue_idx]
            .telemetry
            .waterfill_counters;
        counters.phase1_admissions = counters.phase1_admissions.saturating_sub(1);
    } else if let Some(ordinal) = root
        .exact_queues_by_rate_ascending
        .iter()
        .position(|&idx| idx == selection.queue_idx)
    {
        let word = ordinal / u64::BITS as usize;
        let bit = ordinal % u64::BITS as usize;
        root.waterfill_honored_epoch_bits[word] |= 1u64 << bit;
        if let Some(slot) = root.waterfill_v_min_deferred_bits.get_mut(word) {
            *slot |= 1u64 << bit;
        }
        let counters = &mut root.queues[selection.queue_idx]
            .telemetry
            .waterfill_counters;
        if selection.is_phase1 {
            counters.phase1_admissions = counters.phase1_admissions.saturating_sub(1);
        } else {
            counters.phase2_admissions = counters.phase2_admissions.saturating_sub(1);
        }
    }
}

/// hb166 T-2: undo the Phase-1 waterfill honor for a queue that was
/// SELECTED via the Phase-1 honored walk but transmitted zero bytes (TX
/// ring full / no free UMEM frame / frame-build Drop / empty build ->
/// `ExactServiceOutcome::NoProgress` or `ExactServiceOutcome::EmptyBuild`).
#[inline]
pub(super) fn refund_phase1_waterfill_honor(
    binding: &mut BindingWorker,
    root_ifindex: i32,
    queue_idx: usize,
    refund: Phase1HonorRefund,
) {
    if let Some(root) = binding.cos.cos_interfaces.get_mut(&root_ifindex) {
        apply_phase1_waterfill_honor_refund(root, queue_idx, refund);
    }
}

/// Root-scoped body of the Phase-1 honor refund (see
/// `refund_phase1_waterfill_honor`), split out so it is exercisable
/// without a full `BindingWorker`. Restores the debited budget, clears
/// the honored-epoch bit, and corrects the telemetry.
#[inline]
pub(super) fn apply_phase1_waterfill_honor_refund(
    root: &mut CoSInterfaceRuntime,
    queue_idx: usize,
    refund: Phase1HonorRefund,
) {
    root.waterfill_pass1_remaining_bytes = root
        .waterfill_pass1_remaining_bytes
        .saturating_add(refund.cost_bytes);
    let word = refund.bit_ordinal / u64::BITS as usize;
    let bit = refund.bit_ordinal % u64::BITS as usize;
    root.waterfill_honored_epoch_bits[word] &= !(1u64 << bit);
    if let Some(queue) = root.queues.get_mut(queue_idx) {
        let counters = &mut queue.telemetry.waterfill_counters;
        counters.phase1_admissions = counters.phase1_admissions.saturating_sub(1);
        counters.phase1_selected_no_progress = counters.phase1_selected_no_progress.wrapping_add(1);
    }
}

// Phase 1 epoch refill (#4408 Increment 3a, #1743 r2/r3).
#[inline(always)]
pub(super) fn refill_waterfill_epoch(
    root: &mut CoSInterfaceRuntime,
    now_ns: u64,
    disable_non_oversub_fast_path: bool,
) {
    let elapsed_since_refresh = now_ns.saturating_sub(root.waterfill_epoch_start_ns);
    let time_refresh = elapsed_since_refresh >= COS_GUARANTEE_VISIT_NS;
    let exhausted = root.waterfill_pass1_remaining_bytes == 0;
    if time_refresh || exhausted {
        let frac = root.oversubscription_guarantee_fraction;
        let raw_pass1 = if root.shaping_rate_bytes == 0 {
            let mut quantum_sum: u64 = 0;
            for &qi in &root.exact_queues_by_rate_ascending {
                quantum_sum =
                    quantum_sum.saturating_add(cos_guarantee_quantum_bytes(&root.queues[qi]));
            }
            ((quantum_sum as f64) * frac).floor() as u64
        } else {
            let cap_per_epoch = ((root.shaping_rate_bytes as u128)
                * (COS_GUARANTEE_VISIT_NS as u128)
                / 1_000_000_000u128) as u64;
            let nominal_pass1 = ((cap_per_epoch as f64) * frac).floor() as u64;
            if !disable_non_oversub_fast_path && waterfill_non_oversubscribed_fast_path_active(root)
            {
                cap_per_epoch
            } else {
                nominal_pass1
            }
        };
        let pass1 = raw_pass1.max(COS_GUARANTEE_QUANTUM_MIN_BYTES);
        root.waterfill_pass1_remaining_bytes = pass1;
        if time_refresh || !root.waterfill_v_min_skipped_epoch {
            root.waterfill_epoch_start_ns = now_ns;
        }
        let epoch_boundary = time_refresh || root.waterfill_epoch_wrap_pending;
        if epoch_boundary {
            root.waterfill_honored_epoch_bits.fill(0);
            root.waterfill_v_min_deferred_bits.fill(0);
            root.waterfill_v_min_skipped_epoch = false;
        }
        root.waterfill_epoch_wrap_pending = false;
        root.waterfill_epochs = root.waterfill_epochs.wrapping_add(1);
    }
}

/// Non-oversubscribed Phase-1 fast path predicate: true when a shaped root's
/// currently non-empty exact guarantee queues do not oversubscribe the shaper
/// (e.g. solo Q8 18g / Q9 21g / Q10 24g under a 25G shaper with guarantee-rate
/// 0.7), while preserving `guarantee_fraction` splitting under true
/// oversubscription or tiny fractions.
#[inline(always)]
pub(super) fn waterfill_non_oversubscribed_fast_path_active(root: &CoSInterfaceRuntime) -> bool {
    if root.shaping_rate_bytes == 0 {
        return false;
    }
    let cap_per_epoch = ((root.shaping_rate_bytes as u128) * (COS_GUARANTEE_VISIT_NS as u128)
        / 1_000_000_000u128) as u64;
    let nominal_pass1 = ((cap_per_epoch as f64) * root.oversubscription_guarantee_fraction).floor()
        as u64;
    if nominal_pass1 < COS_GUARANTEE_QUANTUM_MIN_BYTES {
        return false;
    }
    let mut active_exact_quantum_sum: u64 = 0;
    let mut active_exact_rate_sum: u64 = 0;
    let mut active_exact_count: usize = 0;
    for &qi in &root.exact_queues_by_rate_ascending {
        let queue = &root.queues[qi];
        if !cos_queue_is_empty(queue) && queue.config.guarantee_enabled && queue.config.exact {
            active_exact_quantum_sum =
                active_exact_quantum_sum.saturating_add(cos_guarantee_quantum_bytes(queue));
            active_exact_rate_sum =
                active_exact_rate_sum.saturating_add(queue.transmit_rate_bytes());
            active_exact_count += 1;
        }
    }
    // Check both quantum sum AND un-clamped transmit_rate_bytes sum:
    // `cos_guarantee_quantum_bytes` clamps at 512 KiB (~20.97 Gbps), which
    // would otherwise misclassify oversubscribed mixes like 1G+3G+24G=28G on
    // 25G (or 4x40G=160G on 100G) as non-oversubscribed.
    active_exact_quantum_sum > nominal_pass1
        && ((active_exact_count == 1
            && active_exact_quantum_sum <= cap_per_epoch
            && active_exact_rate_sum <= root.shaping_rate_bytes)
            || (active_exact_quantum_sum < cap_per_epoch
                && active_exact_rate_sum < root.shaping_rate_bytes))
}
