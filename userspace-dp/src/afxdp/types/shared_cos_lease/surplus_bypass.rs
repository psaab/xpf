// Fair-bounded bypass surplus claim helper for `SharedCoSQueueLease` v8.
//
// Extracted into a sibling submodule so `lease.rs` stays under the 2000-LOC
// modularity ceiling while keeping the exact lock-free CAS + rollback path
// inlined at the call site.

use std::sync::atomic::Ordering;

use super::epoch::{AcquireV8ShortfallCause, FRAME_BYTES, PackedEpochGrant, V8State};
use super::lease::{
    SharedCoSLeaseState, tag_checked_rollback, try_bump_outstanding, worker_grant_bump,
};

/// Claim surplus bytes during an armed CPU-bound bypass while strictly
/// protecting peers' primary shares:
/// - Per-worker ceiling: `my_effective_share + max(my_effective_share / 5, FRAME_BYTES)`
///   (at most 1.20x fair share + 1 frame, clamped to `cap`).
/// - Shared surplus pool: bounded by `bypass_surplus_budget` (`prev_cap - prev_granted`
///   from the prior epoch; `u64::MAX` sentinel skips the pool cap for manual test pokes).
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn claim_v8_bypass_surplus(
    v8: &V8State,
    state: &SharedCoSLeaseState,
    max_total_leased: u64,
    worker_id: usize,
    my_tag: u32,
    cap: u64,
    my_effective_share: u64,
    still_needed: &mut u64,
    total_granted: &mut u64,
    shortfall: &mut AcquireV8ShortfallCause,
) {
    const BYPASS_SUSTAINED_STREAK_THRESHOLD: u32 = 3;
    let budget = v8.epoch.bypass_surplus_budget.load(Ordering::Acquire);
    let excess_cap = v8.epoch.bypass_worker_excess_cap.load(Ordering::Acquire);
    let streak = v8.epoch.bypass_sustained_streak.load(Ordering::Acquire);
    let fair_excess_cap = (my_effective_share / 5).max(FRAME_BYTES);
    let bounded_excess_cap = if excess_cap == u64::MAX {
        fair_excess_cap
    } else if streak >= BYPASS_SUSTAINED_STREAK_THRESHOLD {
        excess_cap
    } else {
        excess_cap.min(fair_excess_cap)
    };
    let worker_bypass_cap = my_effective_share
        .saturating_add(bounded_excess_cap)
        .min(cap);
    loop {
        if *still_needed == 0 {
            break;
        }
        let class_curr = v8.epoch.packed_granted.0.load(Ordering::Acquire);
        let (class_tag, class_granted) = PackedEpochGrant::unpack(class_curr);
        if class_tag != my_tag {
            *shortfall = AcquireV8ShortfallCause::EpochRotated;
            break;
        }
        if (class_granted as u64) >= cap {
            *shortfall = AcquireV8ShortfallCause::ClassCap;
            break;
        }
        let my_curr = v8.worker_grants[worker_id].0.load(Ordering::Acquire);
        let (my_curr_tag, my_consumed) = PackedEpochGrant::unpack(my_curr);
        if my_curr_tag != my_tag {
            *shortfall = AcquireV8ShortfallCause::EpochRotated;
            break;
        }
        let worker_room = worker_bypass_cap.saturating_sub(u64::from(my_consumed));
        if worker_room == 0 {
            *shortfall = AcquireV8ShortfallCause::ShareExhausted;
            break;
        }
        let class_room = cap - u64::from(class_granted);
        let (pool_room, used_curr, used_bytes) = if budget == u64::MAX {
            (class_room, 0u64, 0u32)
        } else {
            let uc = v8.epoch.bypass_surplus_used.0.load(Ordering::Acquire);
            let (utag, ubytes) = PackedEpochGrant::unpack(uc);
            if utag != my_tag {
                *shortfall = AcquireV8ShortfallCause::EpochRotated;
                break;
            }
            let pr = budget.saturating_sub(u64::from(ubytes));
            if pr == 0 {
                *shortfall = AcquireV8ShortfallCause::ShareExhausted;
                break;
            }
            (pr, uc, ubytes)
        };
        let take = (*still_needed)
            .min(class_room)
            .min(worker_room)
            .min(pool_room)
            .min(u32::MAX as u64);
        if take == 0 {
            *shortfall = AcquireV8ShortfallCause::ShareExhausted;
            break;
        }
        if budget != u64::MAX {
            let used_new = PackedEpochGrant::pack(my_tag, used_bytes + take as u32);
            if v8
                .epoch
                .bypass_surplus_used
                .0
                .compare_exchange_weak(used_curr, used_new, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
        }
        let class_new = PackedEpochGrant::pack(class_tag, class_granted + take as u32);
        if v8
            .epoch
            .packed_granted
            .0
            .compare_exchange_weak(class_curr, class_new, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            if budget != u64::MAX {
                tag_checked_rollback(
                    &v8.epoch.bypass_surplus_used,
                    my_tag,
                    take as u32,
                    &v8.epoch.rollback_retry_exceeded,
                );
            }
            continue;
        }
        if !try_bump_outstanding(state, take, max_total_leased) {
            tag_checked_rollback(
                &v8.epoch.packed_granted,
                my_tag,
                take as u32,
                &v8.epoch.rollback_retry_exceeded,
            );
            if budget != u64::MAX {
                tag_checked_rollback(
                    &v8.epoch.bypass_surplus_used,
                    my_tag,
                    take as u32,
                    &v8.epoch.rollback_retry_exceeded,
                );
            }
            *shortfall = AcquireV8ShortfallCause::OutstandingCap;
            break;
        }
        let _ = worker_grant_bump(&v8.worker_grants[worker_id], my_tag, take as u32);
        *total_granted += take;
        *still_needed -= take;
    }
}
