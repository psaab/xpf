// Fail-on-revert unit tests for 25G CoS lease fixes (Phase 1 & Phase 2).

use super::*;
use std::sync::atomic::Ordering;

#[test]
fn v8_cross_epoch_release_folds_into_next_rotation_carry() {
    // Worker 0 acquires in epoch 1; epoch 2 rotates before worker 0 calls
    // release_unused_v8. Cross-epoch return must be absorbed into
    // pending_cross_epoch_return and folded into bounded carry at epoch 3
    // rotation instead of vaporizing.
    const RATE_10G: u64 = 10_000_000_000 / 8;
    let lease = SharedCoSQueueLease::new_v8(RATE_10G, 4 * 1024 * 1024, 2, 1);
    lease.rehydrate_worker_active_count(0, 1);
    lease.rehydrate_worker_active_count(1, 1);

    let t0 = 1_000_000_000u64;
    let g0 = lease.acquire_v8(0, t0, 100_000);
    assert_eq!(g0, 100_000, "epoch 1 must grant 100 KB");
    let g1 = lease.acquire_v8(1, t0, 150_000);
    assert!(g1 > 0, "epoch 1 peer grant");

    // Advance into epoch 2 via worker 1 ONLY so worker 0's epoch-1 grant is now
    // cross-epoch (my_pg tag != epoch 2 tag), and have worker 1 exhaust epoch 2's cap.
    let t1 = t0 + EPOCH_DURATION_NS;
    let _ = lease.acquire_v8(1, t1, 500_000);
    let _ = lease.acquire_v8(1, t1 + EPOCH_DURATION_NS / 2 + 1, 500_000);

    // Worker 0 releases 80,000 B of stale epoch-1 tokens during epoch 2.
    lease.release_unused_v8(0, 80_000);
    let pending = lease
        .v8
        .as_ref()
        .expect("v8")
        .epoch
        .pending_cross_epoch_return
        .0
        .load(Ordering::Relaxed);
    assert_eq!(
        pending, 80_000,
        "cross-epoch release must stage into pending_cross_epoch_return"
    );

    // Rotate into epoch 3: staged cross-epoch bytes must fold into epoch_cap
    // via carry (exceeding base 250,000 B epoch cap).
    let t2 = t1 + EPOCH_DURATION_NS;
    let _ = lease.acquire_v8(0, t2, 1_500);
    let v8 = lease.v8.as_ref().expect("v8");
    let epoch3_cap = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
    let base_cap = ((RATE_10G as u128) * (EPOCH_DURATION_NS as u128) / 1_000_000_000u128) as u64;
    assert!(
        epoch3_cap >= base_cap + 80_000,
        "epoch 3 cap ({epoch3_cap}) must include folded cross-epoch return (>= {})",
        base_cap + 80_000
    );
    assert_eq!(
        v8.epoch.pending_cross_epoch_return.0.load(Ordering::Relaxed),
        0,
        "rotation must drain pending_cross_epoch_return"
    );
}

#[test]
fn v8_sticky_max_active_flows_prevents_transient_zero_fair_share() {
    // Worker 0 demands bytes with 2 active flows in epoch 1, then momentarily
    // drains to 0 right before epoch 2 rotation while worker 1 holds 2 flows.
    // 1-epoch sticky-max must preserve worker 0's non-zero fair share in epoch 2,
    // and only drop it to 0 in epoch 3 if worker 0 stays idle with 0 demand.
    const RATE_10G: u64 = 10_000_000_000 / 8;
    let lease = SharedCoSQueueLease::new_v8(RATE_10G, 4 * 1024 * 1024, 2, 1);
    lease.rehydrate_worker_active_count(0, 2);
    lease.rehydrate_worker_active_count(1, 2);

    let t0 = 1_000_000_000u64;
    assert!(lease.acquire_v8(0, t0, 10_000) > 0);
    assert!(lease.acquire_v8(1, t0, 10_000) > 0);

    // Worker 0 momentarily drains empty just before epoch 2 rotation.
    lease
        .v8
        .as_ref()
        .expect("v8")
        .worker_active_flow_buckets[0]
        .0
        .store(0, Ordering::Relaxed);
    let t1 = t0 + EPOCH_DURATION_NS;
    let _ = lease.acquire_v8(1, t1, 10_000);

    let v8 = lease.v8.as_ref().expect("v8");
    let share0_e2 = v8.worker_fair_share[0].load(Ordering::Relaxed);
    let share1_e2 = v8.worker_fair_share[1].load(Ordering::Relaxed);
    assert!(
        share0_e2 > 0 && share0_e2 == share1_e2,
        "1-epoch sticky-max must preserve worker 0 fair share after transient empty \
         (w0={share0_e2}, w1={share1_e2})"
    );
    assert_eq!(
        lease.v8_global_active_flows(),
        4,
        "global sticky-max active flows must include worker 0's prior-epoch flows"
    );

    // If worker 0 stays idle with 0 demand through epoch 2, epoch 3 drops its share to 0.
    let t2 = t1 + EPOCH_DURATION_NS;
    let _ = lease.acquire_v8(1, t2, 10_000);
    assert_eq!(
        v8.worker_fair_share[0].load(Ordering::Relaxed),
        0,
        "sustained idle worker must drop fair share to 0 after 1 sticky epoch"
    );
    assert_eq!(lease.v8_global_active_flows(), 2);
}
