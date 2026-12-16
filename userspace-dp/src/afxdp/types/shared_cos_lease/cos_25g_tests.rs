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

    let v8 = lease.v8.as_ref().expect("v8");
    let epoch2_cap = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
    let (_, epoch2_granted) = PackedEpochGrant::unpack(v8.epoch.packed_granted.0.load(Ordering::Relaxed));
    let epoch2_unclaimed = epoch2_cap.saturating_sub(u64::from(epoch2_granted));
    let carry_before_e3 = super::tests::published_carry(&lease);

    // Rotate into epoch 3: staged cross-epoch bytes must fold into carry,
    // drawing up to base_cap / 4 for 2 active workers and conserving the
    // remainder in banked carry (exact conservation, zero orphaned bytes).
    let t2 = t1 + EPOCH_DURATION_NS;
    let _ = lease.acquire_v8(0, t2, 1_500);
    let epoch3_cap = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
    let base_cap = ((RATE_10G as u128) * (EPOCH_DURATION_NS as u128) / 1_000_000_000u128) as u64;
    let carry_after_e3 = super::tests::published_carry(&lease);
    assert_eq!(
        epoch3_cap,
        base_cap + base_cap / 4,
        "epoch 3 multi-worker cap must equal base + bounded 25% carry draw"
    );
    let expected_pool = carry_before_e3
        .saturating_add(epoch2_unclaimed)
        .saturating_add(80_000)
        .min(v8.carry_max_bytes);
    assert_eq!(
        (epoch3_cap - base_cap) + carry_after_e3,
        expected_pool,
        "cross-epoch 80 KB return must be conserved across epoch 3 draw + remaining carry"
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
    // 15,000 B (stranding 297,500 B). Fair-bounded bypass grants work-conserving
    // surplus beyond 50% while enforcing the 1.20x per-worker ceiling
    // (312,500 + 62,500 = 375,000 B) so one worker can never hog the class.
    assert!(
        e2_w0 > 312_500 && e2_w0 <= 375_000,
        "work-conserving bypass_grace must grant surplus beyond 50% within 1.20x ceiling (got {e2_w0})"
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
    let fair_excess_e2 = (w1_share_e2 / 5).max(FRAME_BYTES);
    let bounded_excess_e2 = excess_cap_e2.min(fair_excess_e2);
    assert!(
        g1_e2 > w1_share_e2 && g1_e2 <= w1_share_e2.saturating_add(bounded_excess_e2),
        "worker 1 grant ({g1_e2}) must stay within share ({w1_share_e2}) + 1.20x fair excess ({bounded_excess_e2})"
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
    // Base share ~104,166 B + 1.20x fair-excess ceiling (~20,833 B) = ~125,000 B
    // (cannot hog 625 KB effective_cap or 5.4x fair share!).
    assert!(
        w0_e2 > 104_166 && w0_e2 <= 126_000,
        "1-flow worker 0 must stay bounded at <= 1.20x base_share during armed bypass (got {w0_e2})"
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

#[test]
fn root_nonexact_fair_is_residual_bypass_enforces_pool_and_fair_excess_cap() {
    // 25 Gbps root, 3 workers [1, 1, 4]. Epoch 1 runs at full 25G while worker 2
    // consumes only 150,000 B (< 60% of 416,666 B) and workers 0 & 1 starve ->
    // arms bypass. Epoch 2 runs under active exact traffic (`is_residual == true`,
    // effective_rate = 5 Gbps = 1/5 of shaping rate -> effective_cap = 125,000 B,
    // base_share for w0/w1 = 20,833 B). Both w0 and w1 must:
    // (i) stay bounded by base_share + min(scaled_worker_excess, fair_excess_cap),
    // (ii) debit the shared `epoch_bypass_surplus_used` pool (<= scaled_surplus_budget).
    const RATE_25G: u64 = 25_000_000_000 / 8;
    const RATE_5G: u64 = 5_000_000_000 / 8;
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
    let mut w0_surplus = 0u64;
    // Rotate into epoch 2 at exact t1 (200 us elapsed), then claim past grace.
    if let Ok((c, _tag, s)) =
        lease.reserve_nonexact_share_with_flows(0, RATE_5G, t1, 8_000, 1_500, 1)
    {
        w0_e2 += c;
        w0_surplus += s;
    }
    let post_grace = t1 + EPOCH_DURATION_NS / 2 + 1;
    while let Ok((c, _tag, s)) =
        lease.reserve_nonexact_share_with_flows(0, RATE_5G, post_grace, 8_000, 1_500, 1)
    {
        w0_e2 += c;
        w0_surplus += s;
    }
    assert!(lease.nonexact_bypass_grace_active_for_test());
    // base_share = 20,833 B; 1.20x fair excess = 4,166 B -> max ~25,000 B.
    assert!(
        w0_e2 > 20_833 && w0_e2 <= 25_500,
        "is_residual bypass must cap worker 0 at <= 1.20x residual base_share (got {w0_e2})"
    );
    assert!(
        w0_surplus > 0,
        "is_residual bypass must track excess in shared pool accounting"
    );
    let fair = lease.nonexact_fair.as_ref().expect("nonexact fair");
    let (_tag, pool_used_after_w0) =
        PackedEpochGrant::unpack(fair.epoch_bypass_surplus_used.0.load(Ordering::Acquire));
    assert_eq!(
        u64::from(pool_used_after_w0),
        w0_surplus,
        "is_residual bypass must charge shared epoch_bypass_surplus_used"
    );
}

#[test]
fn root_nonexact_fair_refund_surplus_empty_and_repeated_safe() {
    // Regression for Seat 1 HIGH-2: refunding when `worker_surplus_grants` is
    // empty (or refunding twice) must NEVER double-subtract from another
    // worker's live reservation in shared `epoch_bypass_surplus_used`.
    const RATE_25G: u64 = 25_000_000_000 / 8;
    let lease = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 3, 2);
    lease.publish_nonexact_active_flows(0, 1);
    lease.publish_nonexact_active_flows(1, 1);
    lease.publish_nonexact_active_flows(2, 4);

    let t0 = 1_000_000_000u64;
    let _ = lease.reserve_nonexact_share(2, RATE_25G, t0, 60_000, 1_500);
    while lease
        .reserve_nonexact_share(0, RATE_25G, t0, 32_000, 1_500)
        .is_ok()
    {}
    while lease
        .reserve_nonexact_share(1, RATE_25G, t0, 32_000, 1_500)
        .is_ok()
    {}

    let t1 = t0 + EPOCH_DURATION_NS;
    // Rotate into epoch 2 at exact t1, then claim past grace.
    let mut w0_tag = 0u32;
    let mut w0_surplus = 0u64;
    if let Ok((_c, tag, s)) =
        lease.reserve_nonexact_share_with_flows(0, RATE_25G, t1, 20_000, 1_500, 1)
    {
        w0_tag = tag;
        w0_surplus += s;
    }
    let post_grace = t1 + EPOCH_DURATION_NS / 2 + 1;
    // Worker 0 claims its primary share plus bypass surplus.
    while let Ok((_c, tag, s)) =
        lease.reserve_nonexact_share_with_flows(0, RATE_25G, post_grace, 20_000, 1_500, 1)
    {
        w0_tag = tag;
        w0_surplus += s;
    }
    assert!(w0_surplus > 0 && w0_tag > 0);
    // Worker 1 also claims bypass surplus.
    let mut w1_surplus = 0u64;
    while let Ok((_c, _tag, s)) =
        lease.reserve_nonexact_share_with_flows(1, RATE_25G, post_grace, 20_000, 1_500, 1)
    {
        w1_surplus += s;
    }
    assert!(w1_surplus > 0);

    let fair = lease.nonexact_fair.as_ref().expect("nonexact fair");
    let (_t, used_before) =
        PackedEpochGrant::unpack(fair.epoch_bypass_surplus_used.0.load(Ordering::Acquire));
    assert_eq!(u64::from(used_before), w0_surplus + w1_surplus);

    // Refund worker 0's surplus ONCE -> shared pool drops by w0_surplus only.
    lease.refund_nonexact_share_with_surplus(0, w0_tag, w0_surplus, w0_surplus);
    let (_t, used_after_first) =
        PackedEpochGrant::unpack(fair.epoch_bypass_surplus_used.0.load(Ordering::Acquire));
    assert_eq!(u64::from(used_after_first), w1_surplus);

    // Refund worker 0 a SECOND time (worker_surplus_grants is now 0) -> MUST be a
    // no-op on `epoch_bypass_surplus_used`, preserving worker 1's `w1_surplus`!
    lease.refund_nonexact_share_with_surplus(0, w0_tag, w0_surplus, w0_surplus);
    let (_t, used_after_second) =
        PackedEpochGrant::unpack(fair.epoch_bypass_surplus_used.0.load(Ordering::Acquire));
    assert_eq!(
        u64::from(used_after_second),
        w1_surplus,
        "repeated/empty surplus refund must NEVER corrupt peer surplus accounting"
    );
}

#[test]
fn v8_and_root_fair_carry_bounds_multi_worker_fair_share() {
    // Regression for Commit 4 carry conservation: when 2+ workers are active,
    // Regime-1 carry draw itself is bounded (<= 25% healthy, <= 10% under an
    // under-utilized peer) so `epoch_total_grant_cap == share_budget == sum(worker_fair_share)`
    // with ZERO orphaned cap bytes, while excess carry stays banked in the carry
    // reservoir. Solo 1-worker retains full carry recovery.
    const RATE_10G: u64 = 10_000_000_000 / 8; // 250,000 B / 200 us epoch
    let base_epoch = 250_000u64;
    let lease = SharedCoSQueueLease::new_v8(RATE_10G, 8 * 1024 * 1024, 2, 1);
    lease.rehydrate_worker_active_count(0, 1);
    lease.rehydrate_worker_active_count(1, 3);

    // Bank 3 epochs of unclaimed credit via minimal worker-0 claims (< 60% of
    // share -> `any_peer_cpu_bound_under_util == true`, bounding draw to base/10).
    for i in 1..=3u64 {
        let _ = lease.acquire_v8(0, i * EPOCH_DURATION_NS, 1_500);
    }
    let _ = lease.acquire_v8(0, 4 * EPOCH_DURATION_NS, 1_500);
    let v8 = lease.v8.as_ref().expect("v8");
    let cap_e4 = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
    let (_, share_budget_e4) =
        PackedEpochGrant::unpack(v8.epoch.epoch_share_budget.0.load(Ordering::Relaxed));
    let w0_share = v8.worker_fair_share[0].load(Ordering::Relaxed);
    let w1_share = v8.worker_fair_share[1].load(Ordering::Relaxed);
    let cpu_bound_cap = base_epoch + base_epoch / 10; // 275,000 B
    assert_eq!(
        cap_e4, cpu_bound_cap,
        "multi-worker CPU-bound Regime-1 carry draw must bound cap to 1.10x nominal"
    );
    assert_eq!(
        u64::from(share_budget_e4),
        cap_e4,
        "share_budget must exactly equal epoch_total_grant_cap (zero orphaned bytes)"
    );
    assert_eq!(w0_share, cpu_bound_cap / 4);
    assert_eq!(w1_share, (cpu_bound_cap * 3) / 4);
    assert_eq!(w0_share + w1_share, cap_e4);
    assert!(
        super::tests::published_carry(&lease) > base_epoch,
        "un-drawn banked carry must remain conserved in the carry reservoir"
    );

    // Healthy multi-worker rotation: worker 0 exhausts its share while worker 1
    // misses the epoch (sampling loss, `!any_peer_cpu_bound_under_util`) ->
    // draw bounds to base/4 (1.25x nominal) with exact conservation.
    let _ = lease.acquire_v8(0, 4 * EPOCH_DURATION_NS, u64::MAX);
    let _ = lease.acquire_v8(0, 5 * EPOCH_DURATION_NS, 1_500);
    let cap_e5 = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
    let healthy_cap = base_epoch + base_epoch / 4; // 312,500 B
    assert_eq!(
        cap_e5, healthy_cap,
        "healthy multi-worker Regime-1 carry draw must bound cap to 1.25x nominal"
    );
    assert_eq!(
        v8.worker_fair_share[0].load(Ordering::Relaxed)
            + v8.worker_fair_share[1].load(Ordering::Relaxed),
        cap_e5,
        "healthy multi-worker shares must sum to epoch_total_grant_cap"
    );

    // Solo active worker (worker 1 vacates): worker 0 keeps full carry recovery.
    v8.worker_active_flow_buckets[1]
        .0
        .store(0, Ordering::Relaxed);
    let _ = lease.acquire_v8(0, 6 * EPOCH_DURATION_NS, 1_500);
    let _ = lease.acquire_v8(0, 7 * EPOCH_DURATION_NS, 1_500);
    let cap_e7 = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
    let w0_solo_share = v8.worker_fair_share[0].load(Ordering::Relaxed);
    assert!(
        cap_e7 > base_epoch * 2,
        "solo active worker must draw full banked carry (got {cap_e7})"
    );
    assert_eq!(
        w0_solo_share, cap_e7,
        "solo active worker must retain full carry recovery"
    );

    // RootNonExactFairState parity: multi-worker lag carry bounds Regime-1 draw
    // so `epoch_cap_bytes == sum(worker_fair_share)` and excess carry stays banked.
    let root = SharedCoSRootLease::new_with_workers(RATE_10G, 256 * 1024, 2, 1);
    root.publish_nonexact_active_flows(0, 1);
    root.publish_nonexact_active_flows(1, 3);
    let t0 = 1_000_000_000u64;
    let _ = root.reserve_nonexact_share(0, RATE_10G, t0, 1_500, 1_500);
    // 10-epoch lag -> regime 2 banks 2 epochs (500,000 B) into nonexact_carry_bytes.
    let t1 = t0 + 10 * EPOCH_DURATION_NS;
    // Exhaust worker 0's share in the lagged epoch so `!any_peer_cpu_bound_under_util`.
    while root
        .reserve_nonexact_share(0, RATE_10G, t1, 64_000, 1_500)
        .is_ok()
    {}
    // Next normal 1-epoch visit draws base/4 (62,500 B), leaving 437,500 B banked.
    let t2 = t1 + EPOCH_DURATION_NS;
    let _ = root.reserve_nonexact_share(0, RATE_10G, t2, 1_500, 1_500);
    let fair = root.nonexact_fair.as_ref().expect("root fair");
    let root_cap = fair.epoch_cap_bytes.load(Ordering::Relaxed);
    let root_w0_share = fair.worker_fair_share[0].0.load(Ordering::Relaxed);
    let root_w1_share = fair.worker_fair_share[1].0.load(Ordering::Relaxed);
    assert_eq!(
        root_cap, healthy_cap,
        "root multi-worker Regime-1 draw must bound epoch_cap_bytes to 1.25x nominal"
    );
    assert_eq!(root_w0_share, healthy_cap / 4);
    assert_eq!(root_w1_share, (healthy_cap * 3) / 4);
    assert_eq!(root_w0_share + root_w1_share, root_cap);
    assert_eq!(
        fair.nonexact_carry_bytes_for_test(),
        500_000 - base_epoch / 4,
        "un-drawn root carry must stay conserved in nonexact_carry_bytes"
    );
}

#[test]
fn v8_sustained_bypass_bounds_backlogged_cpu_bound_peer_and_unlocks_source_limited_peer() {
    // Part A: Backlogged CPU-bound peer (45% utilized, `live == sticky`, matching
    // live `loss` Q9/Q10 4-flow cores): even after 5+ consecutive bypass epochs,
    // claiming 1-flow worker stays strictly <= 1.20x primary share AND structural
    // CPU-bound peer shortfall (`stranded_peer_bytes`) is NOT double-banked into carry.
    const RATE_20G: u64 = 20_000_000_000 / 8; // 500,000 B / 200 us epoch
    let base_cap = 500_000u64;
    let lease_cpu = SharedCoSQueueLease::new_v8(RATE_20G, 8 * 1024 * 1024, 2, 1);
    lease_cpu.rehydrate_worker_active_count(0, 1);
    lease_cpu.rehydrate_worker_active_count(1, 4);

    let t0 = 1_000_000_000u64;
    for ep in 0..6u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let g0 = lease_cpu.acquire_v8(0, now, u64::MAX);
        // Backlogged worker 1 consumes 45% (180,000 B) of its 400,000 B share.
        let g1 = lease_cpu.acquire_v8(1, now, 180_000);
        assert_eq!(g1, 180_000);
        lease_cpu.consume(g0);
        lease_cpu.consume(g1);
        if ep >= 1 {
            assert!(
                lease_cpu.v8_bypass_grace_active(),
                "epoch {ep}: bypass must arm for 45%-utilized peer"
            );
            let v8 = lease_cpu.v8.as_ref().expect("v8");
            let cap = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
            let w0_share = v8.worker_fair_share[0].load(Ordering::Relaxed);
            let max_allowed = w0_share + (w0_share / 5).max(FRAME_BYTES);
            assert!(
                g0 <= max_allowed,
                "epoch {ep}: backlogged CPU-bound peer must NEVER unlock > 1.20x \
                 (g0={g0}, max_allowed={max_allowed}, share={w0_share})"
            );
            assert!(
                cap <= base_cap + base_cap / 10,
                "epoch {ep}: CPU-bound stranded_peer_bytes must not inflate cap past 1.10x (cap={cap})"
            );
            assert!(
                super::tests::published_carry(&lease_cpu) < 20_000,
                "epoch {ep}: structural CPU-bound peer shortfall must not double-bank into carry \
                 (carry={})",
                super::tests::published_carry(&lease_cpu)
            );
        }
    }

    // Part B: Source-limited peer (< 33.3% utilized AND unbacklogged `live * 2 < sticky`,
    // matching #18748/#19031 `V8UNDER` 15-flow light peer): transient epochs (< 3)
    // stay <= 1.20x, while sustained source-limited streak (>= 3) unlocks peer-protected
    // stranded bytes so the 1-flow worker reclaims the full unused class rate.
    let lease_src = SharedCoSQueueLease::new_v8(RATE_20G, 8 * 1024 * 1024, 2, 1);
    lease_src.rehydrate_worker_active_count(0, 1);
    lease_src.rehydrate_worker_active_count(1, 15);
    // Worker 1 starts with 15 flows in epoch 0, then drains empty (`live == 0`)
    // before every subsequent rotation while still reporting 15 recent flows.
    let v8_src = lease_src.v8.as_ref().expect("v8");
    let mut g0_by_epoch = [0u64; 6];
    let mut share0_by_epoch = [0u64; 6];
    for ep in 0..6u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        // Worker 1 arrives with 15 recent flows (`observed_flows = 15`) and takes
        // 125,000 B (26.7% of 468,750 B share), leaving `live = 0` at rotation.
        let (g1, _, _, _) =
            lease_src.acquire_v8_with_room_epoch_and_flows(1, now, 125_000, 15);
        assert_eq!(g1, 125_000);
        if ep == 0 {
            v8_src.worker_active_flow_buckets[1]
                .0
                .store(0, Ordering::Relaxed);
        }
        let (g0, _, _, _) =
            lease_src.acquire_v8_with_room_epoch_and_flows(0, now, u64::MAX, 1);
        lease_src.consume(g1);
        lease_src.consume(g0);
        g0_by_epoch[ep as usize] = g0;
        share0_by_epoch[ep as usize] = v8_src.worker_fair_share[0].load(Ordering::Relaxed);
    }
    // Epochs 1..=2 (`streak = 1, 2`): strictly <= 1.20x primary share.
    for ep in 1..=2usize {
        let max_transient = share0_by_epoch[ep] + (share0_by_epoch[ep] / 5).max(FRAME_BYTES);
        assert!(
            g0_by_epoch[ep] <= max_transient,
            "epoch {ep}: transient source-limited bypass must stay <= 1.20x \
             (got {}, max {max_transient})",
            g0_by_epoch[ep]
        );
    }
    // Epoch 4..=5 (`streak >= 3`): sustained source-limited peer unlocks full stranded surplus.
    assert!(
        g0_by_epoch[5] > share0_by_epoch[5] * 5,
        "epoch 5: sustained source-limited peer must unlock stranded surplus \
         (got {}, share {})",
        g0_by_epoch[5],
        share0_by_epoch[5]
    );
}

#[test]
fn root_nonexact_fair_sustained_bypass_bounds_full_rate_and_unlocks_residual() {
    // Part A (`!is_residual` full-rate 25G root, e.g. solo Q0/Q11 on `loss`):
    // even after 5+ consecutive bypass epochs, per-worker excess stays strictly
    // <= 1.20x primary share (no sustained-streak unlock on pure non-exact).
    const RATE_25G: u64 = 25_000_000_000 / 8; // 625,000 B / 200 us epoch
    const RATE_5G: u64 = 5_000_000_000 / 8; // 125,000 B / 200 us epoch
    let lease_full = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 3, 2);
    lease_full.publish_nonexact_active_flows(0, 1);
    lease_full.publish_nonexact_active_flows(1, 1);
    lease_full.publish_nonexact_active_flows(2, 4);

    let t0 = 1_000_000_000u64;
    for ep in 0..6u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let post_grace = now + EPOCH_DURATION_NS / 2 + 1;
        // Worker 2 uses 150,000 B (36% < 60% of 416,666 B share).
        let mut w2 = 0u64;
        while w2 < 150_000 {
            let (c, _) = lease_full
                .reserve_nonexact_share(2, RATE_25G, now, 30_000, 1_500)
                .expect("w2 within share");
            w2 += c;
        }
        let mut w0 = 0u64;
        while let Ok((c, _)) = lease_full.reserve_nonexact_share(0, RATE_25G, post_grace, 32_000, 1_500)
        {
            w0 += c;
        }
        while lease_full
            .reserve_nonexact_share(1, RATE_25G, post_grace, 32_000, 1_500)
            .is_ok()
        {}
        if ep >= 1 {
            assert!(lease_full.nonexact_bypass_grace_active_for_test());
            // base_share = 104,166 B; 1.20x ceiling = 124,999 B.
            assert!(
                w0 > 104_166 && w0 <= 126_000,
                "epoch {ep}: pure non-exact (!is_residual) must stay <= 1.20x even at streak >= 3 (got {w0})"
            );
        }
    }

    // Part B (`is_residual == true`, 5G residual on 25G root, matching #19073 SIM-NE1st):
    // transient epochs (< 3) stay <= 1.20x residual share, while sustained streak (>= 3)
    // unlocks peer-protected scaled stranded surplus within `scaled_surplus_budget`.
    let lease_res = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 3, 2);
    lease_res.publish_nonexact_active_flows(0, 1);
    lease_res.publish_nonexact_active_flows(1, 1);
    lease_res.publish_nonexact_active_flows(2, 4);

    let mut w0_res_by_epoch = [0u64; 6];
    for ep in 0..6u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let post_grace = now + EPOCH_DURATION_NS / 2 + 1;
        // Worker 2 uses 25,000 B (30% < 60% of 83,333 B residual share -> 58,333 B stranded).
        let mut w2 = 0u64;
        while w2 < 25_000 {
            let (c, _) = lease_res
                .reserve_nonexact_share(2, RATE_5G, now, 5_000, 1_500)
                .expect("w2 within residual share");
            w2 += c;
        }
        let mut w0 = 0u64;
        while let Ok((c, _)) = lease_res.reserve_nonexact_share(0, RATE_5G, post_grace, 8_000, 1_500)
        {
            w0 += c;
        }
        while lease_res
            .reserve_nonexact_share(1, RATE_5G, post_grace, 8_000, 1_500)
            .is_ok()
        {}
        w0_res_by_epoch[ep as usize] = w0;
    }
    // Epoch 1 (`streak == 1 < 3`): capped at <= 1.20x residual base_share (~25,000 B).
    assert!(
        w0_res_by_epoch[1] > 20_833 && w0_res_by_epoch[1] <= 25_500,
        "epoch 1: transient is_residual bypass must stay <= 1.20x (got {})",
        w0_res_by_epoch[1]
    );
    // Epoch 5 (`streak >= 3`): unlocks scaled stranded surplus (~20,833 + ~29,166 = ~50,000 B).
    assert!(
        w0_res_by_epoch[5] > 35_000,
        "epoch 5: sustained is_residual bypass must unlock scaled stranded surplus (got {})",
        w0_res_by_epoch[5]
    );
}

#[test]
fn v8_three_worker_robbed_backlogged_peer_disarms_bypass_despite_source_limited_peer() {
    // Regression for Seat 1 HIGH-1: 3-worker class with W0 greedy (1 flow),
    // W1 source-limited (8 recent flows, live == 0, < 33.3% utilization), and
    // W2 backlogged (1 flow, live == 1). When W0's unlocked bypass + W1's
    // arrival jitter rob W2 below its primary share (`ClassCap` ->
    // `robbed_primary`), the very next rotation MUST disarm bypass immediately
    // even though W1 is still source-limited, allowing W2 to recover.
    const RATE_20G: u64 = 20_000_000_000 / 8; // 500,000 B / 200 us epoch
    let lease = SharedCoSQueueLease::new_v8(RATE_20G, 8 * 1024 * 1024, 3, 2);
    lease.rehydrate_worker_active_count(0, 1);
    lease.rehydrate_worker_active_count(1, 8);
    lease.rehydrate_worker_active_count(2, 1);
    let v8 = lease.v8.as_ref().expect("v8");

    let t0 = 1_000_000_000u64;
    // Epochs 0..=2: W1 stays source-limited (20,000 B = 5% of 400 KB, live == 0),
    // W2 takes its full 1/10 share, W0 starves -> ramps sustained streak to 3.
    for ep in 0..=2u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let (g1, _, _, _) =
            lease.acquire_v8_with_room_epoch_and_flows(1, now, 20_000, 8);
        assert_eq!(g1, 20_000);
        if ep == 0 {
            v8.worker_active_flow_buckets[1]
                .0
                .store(0, Ordering::Relaxed);
        }
        let (g2, _, _, _) =
            lease.acquire_v8_with_room_epoch_and_flows(2, now, 50_000, 1);
        let (g0, _, _, _) =
            lease.acquire_v8_with_room_epoch_and_flows(0, now, u64::MAX, 1);
        lease.consume(g0);
        lease.consume(g1);
        lease.consume(g2);
    }

    // Epoch 3 (`streak == 3`, unlocked): W0 grabs primary + large stranded surplus;
    // W1 takes 60,000 B (still < 33.3% of ~440 KB and live == 0 -> source-limited);
    // W2 (backlogged `live == 1`) hits ClassCap well below its ~55 KB primary share.
    let t3 = t0 + 3 * EPOCH_DURATION_NS;
    let (g0_e3, _, _, _) =
        lease.acquire_v8_with_room_epoch_and_flows(0, t3, u64::MAX, 1);
    let cap_e3 = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
    let w2_share_e3 = v8.worker_fair_share[2].load(Ordering::Relaxed);
    assert!(
        lease.v8_bypass_grace_active() && g0_e3 > w2_share_e3 * 5,
        "premise: epoch 3 must unlock sustained source-limited bypass (g0={g0_e3}, cap={cap_e3})"
    );
    // Have W1 consume enough (while staying < 33.3% of its share) to leave
    // only 15,000 B (< 60% of W2's ~55 KB share) in the class cap for W2.
    let w1_ask = cap_e3.saturating_sub(g0_e3).saturating_sub(15_000);
    let w1_share_e3 = v8.worker_fair_share[1].load(Ordering::Relaxed);
    assert!(
        w1_ask.saturating_mul(3) < w1_share_e3,
        "premise: W1 must remain source-limited (< 33.3%) in epoch 3 (ask={w1_ask}, share={w1_share_e3})"
    );
    let (g1_e3, _, _, _) =
        lease.acquire_v8_with_room_epoch_and_flows(1, t3, w1_ask, 8);
    assert_eq!(g1_e3, w1_ask);
    let (g2_e3, cause_w2, _, _) =
        lease.acquire_v8_with_room_epoch_and_flows(2, t3, w2_share_e3, 1);
    assert_eq!(
        cause_w2,
        AcquireV8ShortfallCause::ClassCap,
        "premise: backlogged W2 must hit ClassCap below its primary share"
    );
    assert!(
        g2_e3.saturating_mul(5) < w2_share_e3.saturating_mul(3),
        "premise: W2 was robbed below 60% of primary share (g2={g2_e3}, share={w2_share_e3})"
    );
    lease.consume(g0_e3);
    lease.consume(g1_e3);
    lease.consume(g2_e3);

    // Epoch 4: rotation must disarm bypass immediately despite W1 still being
    // source-limited, and W2 must recover its full primary share.
    let t4 = t0 + 4 * EPOCH_DURATION_NS;
    let (g2_e4, _, _, _) =
        lease.acquire_v8_with_room_epoch_and_flows(2, t4, 50_000, 1);
    assert!(
        !lease.v8_bypass_grace_active(),
        "robbed backlogged W2 must disarm bypass immediately even alongside source-limited W1"
    );
    assert_eq!(
        g2_e4, 50_000,
        "W2 must recover its full primary share once bypass disarms"
    );
}

#[test]
fn v8_low_rate_64kbps_multi_worker_drains_banked_carry_without_blackhole() {
    // Regression for Seat 1 HIGH-2 (#15100): on a 64 kbps (8,000 B/s) 2-worker
    // v8 lease visited on a 200 us cadence, `base_cap_raw` is 1 B (< 4,096 B).
    // Regime-1 multi-worker carry draw must NOT clamp to `base_cap_raw / 4` (0),
    // which would freeze banked carry forever and blackhole both workers.
    const RATE_64K: u64 = 8_000; // 64 kbps = 8,000 B/s
    let lease = SharedCoSQueueLease::new_v8(RATE_64K, 16_384, 2, 1);
    lease.rehydrate_worker_active_count(0, 1);
    lease.rehydrate_worker_active_count(1, 1);

    // Epoch 1: cold-resume at t0.
    let t0 = 1_000_000_000u64;
    let _ = lease.acquire_v8(0, t0, 1_500);

    // Epoch 2: 600 ms park (> lag_window 512 ms, <= stall_window 1,024 ms ->
    // Regime 2) grants 4,096 B cap and banks (600 - 512) ms * 8,000 B/s = 704 B
    // into carry; W0 claims 1,500 B.
    let t1 = t0 + 600_000_000;
    let g0_e2 = lease.acquire_v8(0, t1, 1_500);
    assert!(g0_e2 >= 1_500);
    lease.consume(g0_e2);
    assert!(
        super::tests::published_carry(&lease) >= 700,
        "premise: Regime 2 must bank overshoot carry (got {})",
        super::tests::published_carry(&lease)
    );

    // Epoch 3: normal 200 us visit (Regime 1, `base_cap_raw = 1 B < FRAME_BYTES`).
    // Banked carry MUST drain via `carry_drain_max` so both workers make
    // forward progress instead of freezing at 0 B.
    let t2 = t1 + EPOCH_DURATION_NS;
    let g0_e3 = lease.acquire_v8(0, t2, 4_096);
    let g1_e3 = lease.acquire_v8(1, t2, 4_096);
    assert!(
        g0_e3 >= 1_000 && g1_e3 >= 1_000,
        "both workers on 64 kbps lease must drain banked carry and progress (g0={g0_e3}, g1={g1_e3})"
    );
    assert_eq!(
        super::tests::published_carry(&lease),
        0,
        "banked carry must drain cleanly on 200 us cadence rather than freezing"
    );
}

#[test]
fn root_nonexact_fair_early_disarm_resets_sustained_bypass_streak() {
    // Regression for Seat 1 LOW-3: when `RootNonExactFairState` disarms early
    // because `!bypass_armed && bypass_grace && surplus_budget == 0`, it must
    // also reset `bypass_sustained_streak` to 0 so a subsequent re-arm starts
    // fresh from streak 1 (capped at <= 1.20x) instead of resuming at >= 3.
    const RATE_25G: u64 = 25_000_000_000 / 8;
    const RATE_5G: u64 = 5_000_000_000 / 8;
    let lease = SharedCoSRootLease::new_with_workers(RATE_25G, 256 * 1024, 3, 2);
    lease.publish_nonexact_active_flows(0, 1);
    lease.publish_nonexact_active_flows(1, 1);
    lease.publish_nonexact_active_flows(2, 4);
    let fair = lease.nonexact_fair.as_ref().expect("root fair");

    let t0 = 1_000_000_000u64;
    // Epochs 0..=4: W2 under-utilizes (25,000 B < 60% of 83,333 B residual share),
    // W0 & W1 starve -> bypass arms consecutively until streak >= 3.
    for ep in 0..=4u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let post_grace = now + EPOCH_DURATION_NS / 2 + 1;
        let mut w2 = 0u64;
        while w2 < 25_000 {
            let (c, _) = lease
                .reserve_nonexact_share(2, RATE_5G, now, 5_000, 1_500)
                .expect("w2 within residual share");
            w2 += c;
        }
        while lease
            .reserve_nonexact_share(0, RATE_5G, post_grace, 8_000, 1_500)
            .is_ok()
        {}
        while lease
            .reserve_nonexact_share(1, RATE_5G, post_grace, 8_000, 1_500)
            .is_ok()
        {}
    }
    assert!(
        fair.bypass_sustained_streak_for_test() >= 3,
        "premise: sustained residual bypass must reach streak >= 3 (got {})",
        fair.bypass_sustained_streak_for_test()
    );

    // Epoch 5: W2 recovers and consumes its full 83,333 B residual share ->
    // `stranded_peer_bytes == 0`.
    let t5 = t0 + 5 * EPOCH_DURATION_NS;
    while lease
        .reserve_nonexact_share(2, RATE_5G, t5, 8_000, 1_500)
        .is_ok()
    {}
    while lease
        .reserve_nonexact_share(0, RATE_5G, t5, 8_000, 1_500)
        .is_ok()
    {}
    while lease
        .reserve_nonexact_share(1, RATE_5G, t5, 8_000, 1_500)
        .is_ok()
    {}

    // Epoch 6 rotation: `!bypass_armed && bypass_grace && surplus_budget == 0`
    // triggers early disarm and MUST reset `bypass_sustained_streak` to 0.
    let t6 = t0 + 6 * EPOCH_DURATION_NS;
    let _ = lease.reserve_nonexact_share(2, RATE_5G, t6, 25_000, 1_500);
    assert!(
        !lease.nonexact_bypass_grace_active_for_test(),
        "early disarm on surplus_budget == 0 must clear bypass_grace"
    );
    assert_eq!(
        fair.bypass_sustained_streak_for_test(),
        0,
        "early disarm on surplus_budget == 0 must reset bypass_sustained_streak to 0"
    );

    // Have W0 & W1 starve in Epoch 6 while W2 only took 25,000 B -> Epoch 7
    // re-arms at streak 1 (< 3), so W0 MUST stay capped at <= 1.20x residual share.
    let post_grace_6 = t6 + EPOCH_DURATION_NS / 2 + 1;
    while lease
        .reserve_nonexact_share(0, RATE_5G, post_grace_6, 8_000, 1_500)
        .is_ok()
    {}
    while lease
        .reserve_nonexact_share(1, RATE_5G, post_grace_6, 8_000, 1_500)
        .is_ok()
    {}

    let t7 = t0 + 7 * EPOCH_DURATION_NS;
    let post_grace_7 = t7 + EPOCH_DURATION_NS / 2 + 1;
    let mut w0_e7 = 0u64;
    if let Ok((c, _)) = lease.reserve_nonexact_share(0, RATE_5G, t7, 8_000, 1_500) {
        w0_e7 += c;
    }
    while let Ok((c, _)) = lease.reserve_nonexact_share(0, RATE_5G, post_grace_7, 8_000, 1_500) {
        w0_e7 += c;
    }
    assert_eq!(
        fair.bypass_sustained_streak_for_test(),
        1,
        "re-arm after early disarm must start fresh at streak 1"
    );
    assert!(
        w0_e7 > 20_833 && w0_e7 <= 25_500,
        "re-armed epoch 7 must enforce 1.20x transient ceiling (got {w0_e7})"
    );
}

#[test]
fn v8_cpu_saturated_empty_queue_peer_stays_bounded_q10_1_2_3_6() {
    // Reproduces `loss` Q10 24 Gbps exact with 12 flows hashed [1, 2, 3, 6, 0, 0]
    // across 6 Xeon-D cores (~4.0 Gbps/core ceiling):
    //   - W0: 1 flow  (2.0G share =  50,000 B) — greedy
    //   - W1: 2 flows (4.0G share = 100,000 B) — full share
    //   - W2: 3 flows (6.0G share = 150,000 B) — CPU-saturated ~3.86G (96,500 B, live == 0)
    //   - W3: 6 flows (12.0G share = 300,000 B) — CPU-saturated ~3.86G (96,500 B = 32.1% < 33.3%, live == 0)
    // Because W3 runs flat-out at core ceiling (`cpu_saturated == true`), its
    // CoS queue drains empty every tick (`live == 0`). Rotation must classify
    // W3 as CPU-bound, keep `bypass_sustained_streak == 0`, keep W0 strictly
    // <= 1.20x primary share, and NOT double-bank W3's stranded bytes into carry.
    const RATE_24G: u64 = 24_000_000_000 / 8; // 600,000 B / 200 us epoch
    let base_cap = 600_000u64;
    let lease = SharedCoSQueueLease::new_v8(RATE_24G, 8 * 1024 * 1024, 6, 5);
    lease.rehydrate_worker_active_count(0, 1);
    lease.rehydrate_worker_active_count(1, 2);
    lease.rehydrate_worker_active_count(2, 3);
    lease.rehydrate_worker_active_count(3, 6);
    let v8 = lease.v8.as_ref().expect("v8");

    let t0 = 1_000_000_000u64;
    for ep in 0..8u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let (g3, _, _, _) =
            lease.acquire_v8_with_room_epoch_flows_and_cpu_sat(3, now, 96_500, 6, true);
        assert_eq!(g3, 96_500);
        // W2 takes its full 3/12 share so W3 is the sole under-utilized peer
        // (making carry tightness directly test W3's stranded subtraction).
        let (g2, _, _, _) =
            lease.acquire_v8_with_room_epoch_flows_and_cpu_sat(2, now, 150_000, 3, false);
        if ep == 0 {
            // CPU-saturated W3 drains its CoS queue empty every tick because
            // core_ceiling (3.86G) << share (12G).
            v8.worker_active_flow_buckets[3]
                .0
                .store(0, Ordering::Relaxed);
        }
        let (g1, _, _, _) =
            lease.acquire_v8_with_room_epoch_flows_and_cpu_sat(1, now, 100_000, 2, false);
        let (g0, _, _, _) =
            lease.acquire_v8_with_room_epoch_flows_and_cpu_sat(0, now, u64::MAX, 1, false);
        lease.consume(g3);
        lease.consume(g2);
        lease.consume(g1);
        lease.consume(g0);

        assert_eq!(
            lease.v8_global_active_flows(),
            12,
            "epoch {ep}: bit 31 CPU-saturation flag must never corrupt active flow count"
        );
        if ep >= 1 {
            assert!(
                lease.v8_bypass_grace_active(),
                "epoch {ep}: bypass must arm when CPU-saturated peer uses < 60% of share"
            );
            assert_eq!(
                v8.epoch.bypass_sustained_streak.load(Ordering::Relaxed),
                0,
                "epoch {ep}: CPU-saturated peer with live == 0 must NEVER ramp bypass_sustained_streak"
            );
            let w0_share = v8.worker_fair_share[0].load(Ordering::Relaxed);
            let max_allowed = w0_share + (w0_share / 5).max(FRAME_BYTES);
            assert!(
                g0 <= max_allowed,
                "epoch {ep}: 1-flow W0 must stay <= 1.20x primary share when 6-flow peer is CPU-saturated \
                 (g0={g0}, max_allowed={max_allowed}, share={w0_share})"
            );
            let cap = v8.epoch.epoch_total_grant_cap.load(Ordering::Relaxed);
            assert!(
                cap <= base_cap + 20_000,
                "epoch {ep}: subtracting W3 stranded_peer_bytes must keep cap near nominal (cap={cap}, base={base_cap})"
            );
            let carry = super::tests::published_carry(&lease);
            assert!(
                carry < 20_000,
                "epoch {ep}: stranded_peer_bytes (~203.5 KB/epoch) must NOT double-bank into carry (carry={carry})"
            );
        }
    }

    // Positive control: identical 6-flow peer with `cpu_saturated == false`
    // (genuinely source-limited, < 33.3% and live == 0) ramps streak >= 3 and
    // unlocks full peer-protected surplus.
    let lease_src = SharedCoSQueueLease::new_v8(RATE_24G, 8 * 1024 * 1024, 6, 5);
    lease_src.rehydrate_worker_active_count(0, 1);
    lease_src.rehydrate_worker_active_count(1, 2);
    lease_src.rehydrate_worker_active_count(2, 3);
    lease_src.rehydrate_worker_active_count(3, 6);
    let v8_src = lease_src.v8.as_ref().expect("v8");
    let mut g0_last = 0u64;
    let mut share0_last = 0u64;
    for ep in 0..6u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let (g3, _, _, _) =
            lease_src.acquire_v8_with_room_epoch_flows_and_cpu_sat(3, now, 96_500, 6, false);
        if ep == 0 {
            v8_src.worker_active_flow_buckets[3]
                .0
                .store(0, Ordering::Relaxed);
        }
        let (g2, _, _, _) =
            lease_src.acquire_v8_with_room_epoch_flows_and_cpu_sat(2, now, 150_000, 3, false);
        let (g1, _, _, _) =
            lease_src.acquire_v8_with_room_epoch_flows_and_cpu_sat(1, now, 100_000, 2, false);
        let (g0, _, _, _) =
            lease_src.acquire_v8_with_room_epoch_flows_and_cpu_sat(0, now, u64::MAX, 1, false);
        lease_src.consume(g3);
        lease_src.consume(g2);
        lease_src.consume(g1);
        lease_src.consume(g0);
        g0_last = g0;
        share0_last = v8_src.worker_fair_share[0].load(Ordering::Relaxed);
    }
    assert!(
        v8_src.epoch.bypass_sustained_streak.load(Ordering::Relaxed) >= 3,
        "positive control: genuinely source-limited peer (cpu_saturated=false) must reach streak >= 3"
    );
    assert!(
        g0_last > share0_last * 3,
        "positive control: sustained source-limited peer must unlock surplus (g0={g0_last}, share={share0_last})"
    );
}

#[test]
fn v8_mixed_peer_cpu_saturated_and_source_limited_never_ramps_streak() {
    // Mixed-peer case on 24 Gbps exact (600,000 B / 200 us epoch):
    //   - W0: 1 flow  ( 50,000 B) — greedy claiming worker
    //   - W1: 5 flows (250,000 B) — genuinely source-limited (20,000 B = 8%, live == 0, cpu_sat=false)
    //   - W2: 6 flows (300,000 B) — CPU-saturated peer (96,500 B = 32.1%, live == 0, cpu_sat=true)
    // Even though W1 sets `any_peer_source_limited == true`, W2 sets
    // `any_backlogged_peer_under_util == true`, so `purely_source_limited == false`:
    // streak must stay 0, W0 must stay <= 1.20x, and stranded bytes must NOT
    // double-bank into carry.
    const RATE_24G: u64 = 24_000_000_000 / 8;
    let t0 = 1_000_000_000u64;

    // Part A: source-limited W1 + CPU-saturated empty-queue W2.
    let lease_mixed = SharedCoSQueueLease::new_v8(RATE_24G, 8 * 1024 * 1024, 3, 2);
    lease_mixed.rehydrate_worker_active_count(0, 1);
    lease_mixed.rehydrate_worker_active_count(1, 5);
    lease_mixed.rehydrate_worker_active_count(2, 6);
    let v8_m = lease_mixed.v8.as_ref().expect("v8");

    for ep in 0..6u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let (g1, _, _, _) =
            lease_mixed.acquire_v8_with_room_epoch_flows_and_cpu_sat(1, now, 20_000, 5, false);
        let (g2, _, _, _) =
            lease_mixed.acquire_v8_with_room_epoch_flows_and_cpu_sat(2, now, 96_500, 6, true);
        if ep == 0 {
            v8_m.worker_active_flow_buckets[1]
                .0
                .store(0, Ordering::Relaxed);
            v8_m.worker_active_flow_buckets[2]
                .0
                .store(0, Ordering::Relaxed);
        }
        let (g0, _, _, _) =
            lease_mixed.acquire_v8_with_room_epoch_flows_and_cpu_sat(0, now, u64::MAX, 1, false);
        lease_mixed.consume(g1);
        lease_mixed.consume(g2);
        lease_mixed.consume(g0);
        if ep >= 1 {
            assert_eq!(
                v8_m.epoch.bypass_sustained_streak.load(Ordering::Relaxed),
                0,
                "epoch {ep}: mixed CPU-saturated + source-limited peers must keep streak == 0"
            );
            let w0_share = v8_m.worker_fair_share[0].load(Ordering::Relaxed);
            let max_allowed = w0_share + (w0_share / 5).max(FRAME_BYTES);
            assert!(
                g0 <= max_allowed,
                "epoch {ep}: mixed peers must keep W0 <= 1.20x (g0={g0}, max={max_allowed})"
            );
            let carry = super::tests::published_carry(&lease_mixed);
            assert!(
                carry < 20_000,
                "epoch {ep}: mixed peers must subtract stranded_peer_bytes instead of double-banking (carry={carry})"
            );
        }
    }

    // Part B: source-limited W1 + backlogged under-util W2 (`live == 6`, 45% util, cpu_sat=false).
    let lease_bl = SharedCoSQueueLease::new_v8(RATE_24G, 8 * 1024 * 1024, 3, 2);
    lease_bl.rehydrate_worker_active_count(0, 1);
    lease_bl.rehydrate_worker_active_count(1, 5);
    lease_bl.rehydrate_worker_active_count(2, 6);
    let v8_bl = lease_bl.v8.as_ref().expect("v8");

    for ep in 0..6u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let (g1, _, _, _) =
            lease_bl.acquire_v8_with_room_epoch_flows_and_cpu_sat(1, now, 20_000, 5, false);
        let (g2, _, _, _) =
            lease_bl.acquire_v8_with_room_epoch_flows_and_cpu_sat(2, now, 135_000, 6, false);
        if ep == 0 {
            v8_bl.worker_active_flow_buckets[1]
                .0
                .store(0, Ordering::Relaxed);
        }
        let (g0, _, _, _) =
            lease_bl.acquire_v8_with_room_epoch_flows_and_cpu_sat(0, now, u64::MAX, 1, false);
        lease_bl.consume(g1);
        lease_bl.consume(g2);
        lease_bl.consume(g0);
        if ep >= 1 {
            assert_eq!(
                v8_bl.epoch.bypass_sustained_streak.load(Ordering::Relaxed),
                0,
                "epoch {ep}: backlogged + source-limited mixed peers must keep streak == 0"
            );
            let w0_share = v8_bl.worker_fair_share[0].load(Ordering::Relaxed);
            let max_allowed = w0_share + (w0_share / 5).max(FRAME_BYTES);
            assert!(
                g0 <= max_allowed,
                "epoch {ep}: backlogged + source-limited mixed peers must keep W0 <= 1.20x (g0={g0}, max={max_allowed})"
            );
        }
    }

    // Part C (decay site): a sustained pure-source-limited streak >= 3 must
    // drop immediately to 0 (not decrement by 1) when a CPU-saturated peer
    // becomes under-utilized on a decay epoch (`!any_active_worker_signaled`).
    let lease_decay = SharedCoSQueueLease::new_v8(RATE_24G, 8 * 1024 * 1024, 3, 2);
    lease_decay.rehydrate_worker_active_count(0, 1);
    lease_decay.rehydrate_worker_active_count(1, 5);
    lease_decay.rehydrate_worker_active_count(2, 6);
    let v8_d = lease_decay.v8.as_ref().expect("v8");

    // Epochs 0..=4: W1 source-limited, W2 healthy (takes full 300 KB), W0 starves -> streak hits 4.
    for ep in 0..=4u64 {
        let now = t0 + ep * EPOCH_DURATION_NS;
        let (g1, _, _, _) =
            lease_decay.acquire_v8_with_room_epoch_flows_and_cpu_sat(1, now, 20_000, 5, false);
        if ep == 0 {
            v8_d.worker_active_flow_buckets[1]
                .0
                .store(0, Ordering::Relaxed);
        }
        let (g2, _, _, _) =
            lease_decay.acquire_v8_with_room_epoch_flows_and_cpu_sat(2, now, 300_000, 6, false);
        let (g0, _, _, _) =
            lease_decay.acquire_v8_with_room_epoch_flows_and_cpu_sat(0, now, u64::MAX, 1, false);
        lease_decay.consume(g1);
        lease_decay.consume(g2);
        lease_decay.consume(g0);
    }
    assert!(
        v8_d.epoch.bypass_sustained_streak.load(Ordering::Relaxed) >= 3,
        "premise: pure source-limited epochs must reach streak >= 3"
    );

    // Epoch 5: W0 does NOT starve (triggers decay branch on epoch 6 rotation),
    // W1 stays source-limited, AND W2 becomes CPU-saturated (< 33.3%, live == 0, cpu_sat=true).
    let t5 = t0 + 5 * EPOCH_DURATION_NS;
    let (g1_e5, _, _, _) =
        lease_decay.acquire_v8_with_room_epoch_flows_and_cpu_sat(1, t5, 20_000, 5, false);
    let (g2_e5, _, _, _) =
        lease_decay.acquire_v8_with_room_epoch_flows_and_cpu_sat(2, t5, 96_500, 6, true);
    v8_d.worker_active_flow_buckets[2]
        .0
        .store(0, Ordering::Relaxed);
    let (g0_e5, _, _, _) =
        lease_decay.acquire_v8_with_room_epoch_flows_and_cpu_sat(0, t5, 10_000, 1, false);
    lease_decay.consume(g1_e5);
    lease_decay.consume(g2_e5);
    lease_decay.consume(g0_e5);

    // Epoch 6 rotation enters decay branch (`prev_bypass_rem == 2 -> next == 1`)
    // and MUST zero `bypass_sustained_streak` because `!purely_source_limited`.
    let t6 = t0 + 6 * EPOCH_DURATION_NS;
    let _ = lease_decay.acquire_v8_with_room_epoch_flows_and_cpu_sat(0, t6, 10_000, 1, false);
    assert_eq!(
        v8_d.epoch.bypass_sustained_streak.load(Ordering::Relaxed),
        0,
        "decay branch must reset bypass_sustained_streak to 0 whenever any CPU-saturated peer is present"
    );
}

#[test]
fn v8_demand_cpu_saturated_bit_sticky_and_isolated_from_equal_flow_samples() {
    use super::epoch::{DEMAND_CPU_SATURATED_BIT, DEMAND_FLOW_MASK};

    // Direct slot semantics: flow mask clamps u32::MAX without touching bit 31,
    // bit 31 is sticky within an epoch, and flow sticky-max continues updating.
    let slot = PackedEpochGrant::new();
    slot.0
        .store(PackedEpochGrant::pack(7, 0), Ordering::Release);
    slot.record_demand_sample(7, u32::MAX, false);
    let (tag, val) = PackedEpochGrant::unpack(slot.0.load(Ordering::Acquire));
    assert_eq!(tag, 7);
    assert_eq!(
        val, DEMAND_FLOW_MASK,
        "u32::MAX flows must clamp to 31-bit mask"
    );
    assert_eq!(val & DEMAND_CPU_SATURATED_BIT, 0);

    slot.0
        .store(PackedEpochGrant::pack(8, 0), Ordering::Release);
    slot.record_demand_sample(8, 4, true);
    slot.record_demand_sample(8, 6, false);
    let (tag, val) = PackedEpochGrant::unpack(slot.0.load(Ordering::Acquire));
    assert_eq!(tag, 8);
    assert_eq!(
        val & DEMAND_FLOW_MASK,
        6,
        "sticky-max flow count must update to 6"
    );
    assert_ne!(
        val & DEMAND_CPU_SATURATED_BIT,
        0,
        "bit 31 must remain sticky within the epoch after cpu_saturated=true"
    );

    // Reverse CAS order: (6, false) followed by (4, true) must preserve flows == 6
    // AND OR in bit 31.
    slot.0
        .store(PackedEpochGrant::pack(9, 0), Ordering::Release);
    slot.record_demand_sample(9, 6, false);
    slot.record_demand_sample(9, 4, true);
    let (tag, val) = PackedEpochGrant::unpack(slot.0.load(Ordering::Acquire));
    assert_eq!(tag, 9);
    assert_eq!(
        val & DEMAND_FLOW_MASK,
        6,
        "reverse CAS order must preserve higher sticky-max flow count 6"
    );
    assert_ne!(
        val & DEMAND_CPU_SATURATED_BIT,
        0,
        "reverse CAS order must OR in bit 31 when cpu_saturated=true arrives later"
    );

    // Zero-flow guard and stale-tag rejection: neither may mutate the slot.
    slot.0
        .store(PackedEpochGrant::pack(10, 0), Ordering::Release);
    slot.record_demand_sample(10, 0, true);
    assert_eq!(
        PackedEpochGrant::unpack(slot.0.load(Ordering::Acquire)),
        (10, 0),
        "active_flows == 0 must not write bit 31"
    );
    slot.record_demand_sample(9, 5, true);
    assert_eq!(
        PackedEpochGrant::unpack(slot.0.load(Ordering::Acquire)),
        (10, 0),
        "stale epoch tag must be rejected without mutating slot"
    );

    // EqualFlowSuppress isolation: bit 31 MUST NOT leak into
    // `worker_equal_flow_active_samples`.
    let lease = SharedCoSQueueLease::new_v8_with_rate_mode(
        10_000_000_000 / 8,
        4 * 1024 * 1024,
        2,
        1,
        V8RateMode::EqualFlowSuppress,
    );
    lease.rehydrate_worker_active_count(0, 6);
    let _ =
        lease.acquire_v8_with_room_epoch_flows_and_cpu_sat(0, EPOCH_DURATION_NS, 16_000, 6, true);
    let v8 = lease.v8.as_ref().expect("v8");
    let (_, demand_val) =
        PackedEpochGrant::unpack(v8.worker_demand_events[0].0.load(Ordering::Acquire));
    let (_, eq_sample_val) = PackedEpochGrant::unpack(
        v8.worker_equal_flow_active_samples[0]
            .0
            .load(Ordering::Acquire),
    );
    assert_eq!(demand_val & DEMAND_FLOW_MASK, 6);
    assert_ne!(demand_val & DEMAND_CPU_SATURATED_BIT, 0);
    assert_eq!(
        eq_sample_val, 6,
        "worker_equal_flow_active_samples must NEVER receive DEMAND_CPU_SATURATED_BIT"
    );

    // Worker per-(ifindex, queue) TLS set default & RAII-guarded round-trip check (#20223).
    use crate::afxdp::cos::token_bucket::{
        SaturatedQueueSet, is_worker_iface_queue_cpu_saturated, set_worker_saturated_queues,
    };
    struct TlsMaskResetGuard;
    impl Drop for TlsMaskResetGuard {
        fn drop(&mut self) {
            set_worker_saturated_queues(SaturatedQueueSet::EMPTY);
        }
    }
    let _tls_guard = TlsMaskResetGuard;
    assert!(!is_worker_iface_queue_cpu_saturated(101, 10));
    let mut set = SaturatedQueueSet::EMPTY;
    set.push(101, 10);
    set_worker_saturated_queues(set);
    assert!(is_worker_iface_queue_cpu_saturated(101, 10));
    assert!(!is_worker_iface_queue_cpu_saturated(202, 10));
    assert!(!is_worker_iface_queue_cpu_saturated(101, 2));
}
