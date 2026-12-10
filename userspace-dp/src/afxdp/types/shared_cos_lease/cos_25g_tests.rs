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
    // 25G * 200 us = 625,000 B -> base share = 312,500 B; worker 1 only used
    // 15,000 B (stranding 297,500 B). Fair-bounded bypass protects worker 1's
    // 15,000 B while letting worker 0 claim up to the stranded 297,500 B
    // (total <= 610,000 B, > 550,000 B).
    assert!(
        e2_w0 >= 550_000 && e2_w0 <= 610_000,
        "work-conserving bypass_grace must grant peer's stranded capacity while protecting peer's consumed bytes (got {e2_w0})"
    );
}

#[test]
fn v8_cold_resume_clears_stale_prior_demand_flows() {
    // Seat 1 A4: Worker 0 runs 10 active flows, then goes idle for 200 ms
    // (Regime 3 cold-resume). Worker 1 wakes with 1 active flow -> must receive
    // 100% of the class share (v8_global_active_flows == 1), NOT 1/11.
    const RATE_10G: u64 = 10_000_000_000 / 8;
    let lease = SharedCoSQueueLease::new_v8(RATE_10G, 4 * 1024 * 1024, 2, 1);
    let t0 = 1_000_000_000u64;
    lease.rehydrate_worker_active_count(0, 10);
    let _ = lease.acquire_v8(0, t0, 16_000);
    assert_eq!(lease.v8_global_active_flows(), 10);

    // Worker 0 drains to 0 flows and the class sits idle for 200 ms.
    lease
        .worker_active_flow_buckets_for(0)
        .expect("worker 0 slot")
        .store(0, std::sync::atomic::Ordering::Relaxed);
    lease.rehydrate_worker_active_count(1, 1);
    let t_resume = t0 + 200_000_000;
    let g1 = lease.acquire_v8(1, t_resume, 300_000);
    assert_eq!(
        lease.v8_global_active_flows(),
        1,
        "cold-resume must clear stale pre-idle prior_demand_max_flows"
    );
    // 10 Gbps * 200 us = 250,000 B; worker 1 must get the full ~250 KB share,
    // NOT 250 KB / 11 (~22.7 KB).
    assert!(
        g1 >= 240_000,
        "resuming solo worker 1 must get full share, not diluted 1/11 (got {g1})"
    );
}

#[test]
fn root_nonexact_fair_concurrent_rotation_never_rewinds_worker_grants() {
    // Seat 2 B2: Concurrent reservations across epoch rotations must keep
    // worker_grants tags monotonically non-decreasing (no backward rewind).
    use std::sync::Arc;
    const RATE_25G: u64 = 25_000_000_000 / 8;
    let lease = Arc::new(SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 4, 3));
    for w in 0..4 {
        lease.publish_nonexact_active_flows(w, 1);
    }
    let t0 = 1_000_000_000u64;
    let mut handles = Vec::new();
    for w in 0..4 {
        let lease = Arc::clone(&lease);
        handles.push(std::thread::spawn(move || {
            let mut max_tag_seen = 0u32;
            for step in 0..400u64 {
                let now = t0 + step * 50_000; // rotates every 4 steps
                if let Ok((_cap, tag)) =
                    lease.reserve_nonexact_share(w, RATE_25G, now, 12_000, 1_500)
                {
                    if tag != 0 {
                        assert!(
                            tag >= max_tag_seen,
                            "worker {w} observed tag rewind {tag} < {max_tag_seen}"
                        );
                        max_tag_seen = tag;
                    }
                }
                let (slot_tag, _slot_bytes) = lease.nonexact_worker_grant_for_test(w);
                assert!(
                    slot_tag >= max_tag_seen,
                    "worker {w} grant slot rewound to {slot_tag} < {max_tag_seen}"
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("thread finished cleanly");
    }
}

#[test]
fn root_nonexact_fair_3_condition_bypass_avoids_jitter_and_exact_false_arm() {
    // Seat 2 B4:
    // (i) [1, 2, 3] with 80% transient utilization on worker 2 (>= 60% threshold)
    //     must NOT arm bypass_grace;
    // (ii) active exact class reducing effective_rate to 5G on a 25G root where
    //     non-exact workers consume their 5G residual must NOT arm bypass_grace.
    const RATE_25G: u64 = 25_000_000_000 / 8;
    const RATE_5G: u64 = 5_000_000_000 / 8;
    let t0 = 1_000_000_000u64;

    // (i) 80% jitter on worker 2 (not CPU-bound < 60%).
    let lease_jitter = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 3, 2);
    lease_jitter.publish_nonexact_active_flows(0, 1);
    lease_jitter.publish_nonexact_active_flows(1, 2);
    lease_jitter.publish_nonexact_active_flows(2, 3);
    // Epoch 1: workers 0 & 1 exhaust shares (starvation signal), worker 2 uses
    // 80% of its 3/6 share (~250 KB out of 312.5 KB).
    let mut w2 = 0u64;
    while w2 < 250_000 {
        let (c, _) = lease_jitter
            .reserve_nonexact_share(2, RATE_25G, t0, 25_000, 1_500)
            .expect("w2 within share");
        w2 += c;
    }
    while lease_jitter
        .reserve_nonexact_share(0, RATE_25G, t0, 25_000, 1_500)
        .is_ok()
    {}
    while lease_jitter
        .reserve_nonexact_share(1, RATE_25G, t0, 25_000, 1_500)
        .is_ok()
    {}
    // Rotate to Epoch 2: bypass_grace must stay OFF.
    let _ = lease_jitter.reserve_nonexact_share(0, RATE_25G, t0 + EPOCH_DURATION_NS, 12_000, 1_500);
    assert!(
        !lease_jitter.nonexact_bypass_grace_active_for_test(),
        "80% peer utilization (>= 60%) must NOT false-arm bypass_grace"
    );

    // (ii) Active exact class leaves 5G residual on 25G root; both workers consume
    // 100% of their 2.5G residual share -> aggregate is 100% of effective cap (5G),
    // so bypass_grace must stay OFF even though 5G << 25G.
    let lease_exact = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 2, 1);
    lease_exact.publish_nonexact_active_flows(0, 1);
    lease_exact.publish_nonexact_active_flows(1, 1);
    while lease_exact
        .reserve_nonexact_share(0, RATE_5G, t0, 16_000, 1_500)
        .is_ok()
    {}
    while lease_exact
        .reserve_nonexact_share(1, RATE_5G, t0, 16_000, 1_500)
        .is_ok()
    {}
    let _ = lease_exact.reserve_nonexact_share(0, RATE_5G, t0 + EPOCH_DURATION_NS, 12_000, 1_500);
    assert!(
        !lease_exact.nonexact_bypass_grace_active_for_test(),
        "active exact class using 20G of 25G root must NOT false-arm non-exact bypass_grace"
    );
}

#[test]
fn root_nonexact_fair_disabled_on_single_shard_lease() {
    // Seat 2 B8: single-shard interfaces (active_shards < 2) must not construct
    // RootNonExactFairState even when max_worker_id >= 1.
    const RATE_25G: u64 = 25_000_000_000 / 8;
    let solo = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 1, 5);
    assert!(
        !solo.has_nonexact_fair_for_test(),
        "single-shard root lease must omit RootNonExactFairState"
    );
    let multi = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 2, 5);
    assert!(multi.has_nonexact_fair_for_test());
}

#[test]
fn v8_bypass_protects_peer_primary_share_and_bounds_worker_excess() {
    // 20 Gbps exact class -> 500,000 B per 200 us epoch.
    // 3 active workers:
    //   worker 0: 4 flows (4/6 share = 333,333 B) — temporarily uses 150,000 B (< 60%)
    //   worker 1: 1 flow  (1/6 share =  83,333 B) — exhausts share + starves
    //   worker 2: 1 flow  (1/6 share =  83,333 B) — exhausts share + starves
    // Stranded bytes from worker 0 = 183,333 B; split across 2 claiming workers
    // (~91,666 B each). Neither claiming worker can drain class_cap into worker 0's
    // protected 150,000 B, and if worker 0 recovers and hits ClassCap before its
    // primary share, bypass immediately disarms on the very next rotation.
    const RATE_20G: u64 = 20_000_000_000 / 8;
    let lease = SharedCoSQueueLease::new_v8(RATE_20G, 8 * 1024 * 1024, 3, 2);
    lease.rehydrate_worker_active_count(0, 4);
    lease.rehydrate_worker_active_count(1, 1);
    lease.rehydrate_worker_active_count(2, 1);

    let t0 = 1_000_000_000u64;
    let _ = lease.acquire_v8(1, t0, 100_000);
    assert_eq!(lease.acquire_v8(1, t0, 16_000), 0);
    let _ = lease.acquire_v8(2, t0, 100_000);
    assert_eq!(lease.acquire_v8(2, t0, 16_000), 0);
    assert_eq!(lease.acquire_v8(0, t0, 150_000), 150_000);

    let t1 = t0 + EPOCH_DURATION_NS;
    let (g1_e2, cause_w1) = lease.acquire_v8_with_cause(1, t1, u64::MAX);
    assert!(lease.v8_bypass_grace_active(), "bypass must arm in epoch 2");
    assert_eq!(
        cause_w1,
        AcquireV8ShortfallCause::ShareExhausted,
        "worker 1 must stop at its fair share of stranded bytes, not ClassCap"
    );
    let v8 = lease.v8.as_ref().expect("v8");
    let cap_e2 = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
    let w1_share_e2 = v8.worker_fair_share[1].load(Ordering::Relaxed);
    let excess_cap_e2 = v8.epoch.bypass_worker_excess_cap.load(Ordering::Relaxed);
    assert!(
        g1_e2 > w1_share_e2 && g1_e2 <= w1_share_e2.saturating_add(excess_cap_e2),
        "worker 1 grant ({g1_e2}) must stay within share ({w1_share_e2}) + fair excess ({excess_cap_e2})"
    );
    assert!(
        g1_e2 < cap_e2 / 2,
        "1-flow worker 1 must NEVER drain class_cap ({g1_e2} vs cap {cap_e2})"
    );

    // Worker 2 also takes its fair slice; worker 0's 150,000 B remains protected.
    let _ = lease.acquire_v8(2, t1, u64::MAX);
    let g0_e2 = lease.acquire_v8(0, t1, 500_000);
    assert!(
        g0_e2 >= 150_000,
        "4-flow peer's prior consumed share must remain protected during bypass (got {g0_e2})"
    );
    // If worker 0 wanted more than remained and hit ClassCap below its primary
    // share, the next rotation MUST immediately disarm bypass.
    let w0_share_e2 = v8.worker_fair_share[0].load(Ordering::Relaxed);
    if g0_e2 < w0_share_e2 {
        let _ = lease.acquire_v8(0, t1, 16_000);
        let t2 = t1 + EPOCH_DURATION_NS;
        let _ = lease.acquire_v8(0, t2, 16_000);
        assert!(
            !lease.v8_bypass_grace_active(),
            "ClassCap primary-share robbery must immediately disarm bypass on next rotation"
        );
    }
}

#[test]
fn root_nonexact_fair_bypass_bounds_worker_excess_and_protects_peers() {
    // 25 Gbps root -> 625,000 B per 200 us epoch.
    // 3 workers: [1, 1, 4] flows -> shares [104,166, 104,166, 416,666].
    // Epoch 1: worker 2 consumes 150,000 B (< 60% of 416,666 B -> 266,666 B stranded);
    // workers 0 and 1 exhaust their shares and signal starvation.
    // In epoch 2 after grace, stranded bytes (266,666 B) split evenly across
    // the 2 claiming workers (~133,333 B each), so worker 0 cannot hog all
    // 625,000 B and worker 2's 150,000 B stays protected.
    const RATE_25G: u64 = 25_000_000_000 / 8;
    let lease = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 3, 2);
    lease.publish_nonexact_active_flows(0, 1);
    lease.publish_nonexact_active_flows(1, 1);
    lease.publish_nonexact_active_flows(2, 4);

    let t0 = 1_000_000_000u64;
    let mut w2_e1 = 0u64;
    while w2_e1 < 150_000 {
        let (c, _) = lease
            .reserve_nonexact_share(2, RATE_25G, t0, 30_000, 1_500)
            .expect("w2 within share");
        w2_e1 += c;
    }
    while lease
        .reserve_nonexact_share(0, RATE_25G, t0, 32_000, 1_500)
        .is_ok()
    {}
    while lease
        .reserve_nonexact_share(1, RATE_25G, t0, 32_000, 1_500)
        .is_ok()
    {}

    let t1 = t0 + EPOCH_DURATION_NS;
    let mut w0_e2 = 0u64;
    if let Ok((c, _)) = lease.reserve_nonexact_share(0, RATE_25G, t1, 32_000, 1_500) {
        w0_e2 += c;
    }
    assert!(
        lease.nonexact_bypass_grace_active_for_test(),
        "bypass must arm in epoch 2"
    );
    while let Ok((c, _)) =
        lease.reserve_nonexact_share(0, RATE_25G, t1 + EPOCH_DURATION_NS / 2 + 1, 32_000, 1_500)
    {
        w0_e2 += c;
    }
    // Base share ~104 KB + fair 1/2 split of ~266 KB stranded (~133 KB) = ~237 KB,
    // strictly below 300 KB (cannot hog 625 KB effective_cap!).
    assert!(
        w0_e2 > 104_166 && w0_e2 <= 250_000,
        "1-flow worker 0 must stay bounded at base_share + fair split of stranded bytes (got {w0_e2})"
    );
    // Worker 2 (4 flows) must still retain its full primary share in epoch 2.
    let mut w2_e2 = 0u64;
    while let Ok((c, _)) =
        lease.reserve_nonexact_share(2, RATE_25G, t1 + EPOCH_DURATION_NS / 2 + 1, 64_000, 1_500)
    {
        w2_e2 += c;
        if w2_e2 >= 400_000 {
            break;
        }
    }
    assert!(
        w2_e2 >= 400_000,
        "4-flow peer must retain its primary share during armed bypass (got {w2_e2})"
    );
}
