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

#[test]
fn root_nonexact_fair_allocates_proportional_to_sticky_flows_1_2_3() {
    // 3 workers carrying [1, 2, 3] active non-exact flows on a 25 Gbps shaped
    // root lease: across 50 epochs (10 ms), each worker's reserved non-exact
    // share must track 1:2:3 (per-flow JFI >= 0.99), while exact
    // `acquire_per_batch` stays completely unthrottled by non-exact shares.
    const RATE_25G: u64 = 25_000_000_000 / 8;
    let lease = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 3, 2);
    let flows = [1u32, 2, 3];
    for (w, &f) in flows.iter().enumerate() {
        lease.publish_nonexact_active_flows(w, f);
    }

    let mut totals = [0u64; 3];
    let t0 = 1_000_000_000u64;
    for epoch in 0..50u64 {
        let now = t0 + epoch * EPOCH_DURATION_NS;
        // Multiple drains per epoch per worker until each worker hits its share.
        for _ in 0..64 {
            let mut progressed = false;
            for w in 0..3 {
                if let Ok((cap, _tag)) =
                    lease.reserve_nonexact_share(w, RATE_25G, now, 12_000, 1_500)
                {
                    totals[w] += cap;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }
    assert_eq!(lease.nonexact_global_active_flows(), 6);
    let per_flow: Vec<f64> = (0..3)
        .map(|w| totals[w] as f64 / flows[w] as f64)
        .collect();
    let sum: f64 = per_flow.iter().sum();
    let sum_sq: f64 = per_flow.iter().map(|v| v * v).sum();
    let jfi = (sum * sum) / (per_flow.len() as f64 * sum_sq);
    assert!(
        jfi >= 0.99,
        "1:2:3 flow-weighted non-exact root JFI {jfi:.4} < 0.99 (totals={totals:?}, per_flow={per_flow:.0?})"
    );
    // Exact acquire_per_batch must remain completely unthrottled even after
    // worker 0 exhausted its non-exact epoch share.
    let exact_now = t0 + 50 * EPOCH_DURATION_NS;
    let exact_ok = lease.acquire_per_batch(exact_now, 12_000, 1_500, 0);
    assert!(
        exact_ok.is_ok(),
        "exact acquire_per_batch must never be blocked by non-exact shares"
    );
}

#[test]
fn root_nonexact_fair_work_conserving_bypass_when_peer_cpu_capped() {
    // 2 workers with [1, 1] flows on 25 Gbps root. In epoch 1, worker 0
    // consumes 100% of its 50% share while worker 1 is CPU-bound and uses only
    // 10% of its share. In epoch 2 after the 100 us grace window, bypass_grace
    // must arm so worker 0 can claim work-conserving surplus beyond 50%.
    const RATE_25G: u64 = 25_000_000_000 / 8;
    let lease = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 2, 1);
    lease.publish_nonexact_active_flows(0, 1);
    lease.publish_nonexact_active_flows(1, 1);

    let t0 = 1_000_000_000u64;
    // Epoch 1: worker 0 exhausts its 50% share; worker 1 takes only 15,000 B.
    let _ = lease.reserve_nonexact_share(1, RATE_25G, t0, 15_000, 1_500);
    let mut e1_w0 = 0u64;
    while let Ok((cap, _)) = lease.reserve_nonexact_share(0, RATE_25G, t0, 32_000, 1_500) {
        e1_w0 += cap;
    }
    assert!(
        e1_w0 <= 320_000,
        "epoch 1 worker 0 must stay bounded near its 50% share (got {e1_w0})"
    );

    // Epoch 2: rotate at t1, then after grace (+100 us) bypass_grace must let
    // worker 0 exceed its 50% share.
    let t1 = t0 + EPOCH_DURATION_NS;
    let mut e2_w0 = 0u64;
    if let Ok((cap, _)) = lease.reserve_nonexact_share(0, RATE_25G, t1, 32_000, 1_500) {
        e2_w0 += cap;
    }
    while let Ok((cap, _)) =
        lease.reserve_nonexact_share(0, RATE_25G, t1 + EPOCH_DURATION_NS / 2 + 1, 32_000, 1_500)
    {
        e2_w0 += cap;
    }
    assert!(
        e2_w0 >= 550_000,
        "work-conserving bypass_grace must let worker 0 claim peer's unused capacity after grace (got {e2_w0})"
    );
}
