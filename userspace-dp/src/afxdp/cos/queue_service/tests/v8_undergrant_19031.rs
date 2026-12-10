//! #19031: exact class whose v8 lease under-grants a worker (`ShareExhausted`
//! while aggregate class cap remains) retains its reservation across the
//! own-token park, and releases live once aggregate `ClassCap` binds (preserving
//! T-6(b) even under multi-worker flow skew with floor-division rounding dust).

use super::cos_drain_sim::*;
use super::*;

const EXACT_QUEUE: u8 = EXACT_QUEUE_IDS[0];
const EXACT_IDX: usize = 0;

fn exact_guarantee(arm: &Arm) -> impl Fn(&Outcome) -> Result<(), String> + '_ {
    move |o: &Outcome| {
        for (c, class) in arm.exact.iter().enumerate() {
            let offered: u64 = class.offered_bytes.iter().sum();
            let want = class.rate_bytes.min(offered) as f64 * 8.0 / 1e9;
            if o.exact_class_gbps(c) < 0.95 * want {
                return Err(format!(
                    "exact class {c}: {:.2} Gb/s < 95% of min(configured, offered) = {want:.2}",
                    o.exact_class_gbps(c)
                ));
            }
        }
        Ok(())
    }
}

fn link_full(o: &Outcome) -> Result<(), String> {
    if o.total_gbps() < 0.95 * SHAPING_GBIT {
        return Err(format!(
            "{:.2} Gb/s of a {SHAPING_GBIT:.0} Gb/s root used: the reservation idled the link",
            o.total_gbps()
        ));
    }
    Ok(())
}

/// #19031: when an exact class occupies most of the root (here 20 of 25 Gb/s,
/// leaving a 5 Gb/s residual) and its v8 lease under-grants worker 0
/// (`ShareExhausted`), dropping the exact reservation during those own-token
/// parks lets non-exact blast unconstrained past the 5 Gb/s residual (before
/// #19031: 100-seed exact 18.17-20.00 median 18.72 Gb/s, non-exact 5.00-6.83
/// median 6.28 Gb/s, with median 1.92 Gb/s sent while exact demand had lapsed).
/// Keeping the reservation across `ShareExhausted` parks while the class still
/// has aggregate cap headroom restores the full 20 Gb/s guarantee and keeps
/// non-exact within the 5 Gb/s residual.
#[test]
fn exact_class_with_small_residual_keeps_rate_across_v8_undergrant_parks_19031() {
    let mut arm = Arm::new(4, 15, 20, &[15, 5]);
    arm.exact[0].flows = vec![1, 15, 1, 1];
    arm.nonexact_backlogged = vec![false, false, true, true];
    let guarantee = exact_guarantee(&arm);
    assert_every_seed("V8UNDER-20g cfg20 w0 1x15 w1 15x0.33", &arm, |o| {
        link_full(o)?;
        guarantee(o)?;
        if o.nonexact_total_gbps() > 5.25 {
            return Err(format!(
                "non-exact {:.2} Gb/s exceeded the 5.0 Gb/s residual (+5% tolerance)",
                o.nonexact_total_gbps()
            ));
        }
        let ne_no_dem_bytes: u64 = o.diag.iter().map(|d| d.nonexact_bytes_without_demand).sum();
        let ne_no_dem_gbps = Outcome::gbps(ne_no_dem_bytes);
        if ne_no_dem_gbps > 0.25 {
            return Err(format!(
                "non-exact sent {ne_no_dem_gbps:.2} Gb/s while exact demand had lapsed"
            ));
        }
        Ok(())
    });
}

/// #19031 T-6(b) preservation guard under multi-worker flow skew: a 3 Gb/s
/// exact class offered 6 Gb/s across TWO workers with 1:15 flow skew (3 Gb/s
/// each) beside a 24 Gb/s exact class offered 14 Gb/s on a 25 Gb/s root. Even
/// though the skewed workers exhaust their per-worker shares leaving 1 B of
/// floor-division rounding dust (`74,999 < 75,000`), the class is held by its
/// own aggregate configured rate and must still release its reservation so
/// best-effort takes the 8 Gb/s remainder and the link stays full.
#[test]
fn multi_worker_skewed_self_limited_exact_class_releases_residual_19031() {
    let mut arm = Arm::new(5, 15, 24, &[14]);
    arm.exact.push(ExactClass {
        rate_bytes: 3 * GBIT,
        offered_bytes: vec![0, 3 * GBIT, 3 * GBIT, 0, 0],
        flows: vec![1, 1, 15, 1, 1],
        buffer_bytes: None,
    });
    arm.nonexact_backlogged = vec![false, false, false, true, true];
    let guarantee = exact_guarantee(&arm);
    assert_every_seed("MULTI-2W-skew 24g off14 + 3g off3+3 (1v15)", &arm, |o| {
        guarantee(o)?;
        link_full(o)?;
        let left = SHAPING_GBIT - o.exact_gbps();
        if o.nonexact_total_gbps() < 0.95 * left {
            return Err(format!(
                "best-effort {:.2} Gb/s < 95% of the {left:.2} Gb/s left by exact classes",
                o.nonexact_total_gbps()
            ));
        }
        Ok(())
    });
}

/// Shared helper for #19031 mechanism unit tests across both exact selectors
/// (`GuaranteeRate` -> `waterfill.rs` and `Proportional` -> `selectors.rs`): a
/// v8 `ShareExhausted` park on a flow-fair exact queue with >= 1,024 active
/// buckets keeps its demand in both `local_exact_demand_mask` and
/// `SharedCoSExactBacklog` with ZERO flow-bucket rescans, does NOT mark
/// `cos_exact_queue_demands_reservation` (so `#19100` colocated funded turns
/// still require unspent own tokens), releases demand immediately when a peer
/// exhausts the class cap (live T-6(b) release without waking the parked
/// queue), and withdraws cached v8-undergrant demand on
/// `release_all_cos_queue_leases` even when `hot.tokens == 0`.
fn assert_v8_undergrant_park_keeps_demand_and_releases(policy: CoSOversubscriptionPolicy) {
    let now = 2_000_000_000u64;
    let backlog = Arc::new(SharedCoSExactBacklog::new(1));
    let exact_lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        3 * GBIT,
        4 * 1024 * 1024,
        2,
        1,
        V8RateMode::CstructDefault,
        EqualFlowTargetPolicy::Slowest,
    ));
    // Pre-populate peer worker 1 with 30,000 active flow buckets so worker 0's
    // ~1,580 buckets (from 2,000 flows, >40 sigma above 1,024 while fitting
    // inside the 2,500-frame queue buffer) get ~3,750 B (< 3 frames), leaving
    // > 71,000 B of class headroom when worker 0 parks on ShareExhausted.
    exact_lease.rehydrate_worker_active_count(1, 30_000);
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![
            (
                EXACT_QUEUE,
                test_queue_fast_path(true, 0, None, Some(exact_lease.clone())),
            ),
            (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
        ],
        None,
        None,
    );
    fast.get_mut(&IFX).expect("fast path").shared_exact_backlog = Some(backlog.clone());
    let fast_path = fast.get(&IFX).expect("fast path").clone();
    let mut runtime = lab_runtime(&[3 * GBIT], SHAPING_BYTES / 100);
    runtime.oversubscription_policy = policy;
    runtime.tokens = 1_000_000;
    runtime.queues[EXACT_IDX].hot.tokens = 0;
    apply_cos_queue_flow_fair_promotion(&mut runtime, &fast_path.queue_fast_path, 0);
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, runtime, fast_path);
    for flow in 0..2_000u16 {
        assert!(
            sim_enqueue(
                &mut binding,
                EXACT_QUEUE,
                sim_item(EXACT_QUEUE, 10_000 + flow, now)
            ),
            "premise: enqueue flow {flow}"
        );
    }
    let active = binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
        .flow_fair_state
        .as_ref()
        .map(|ff| ff.flow_rr_buckets.len())
        .unwrap_or(0);
    assert!(
        active >= 1_024,
        "premise: {active} active buckets, want >= 1,024"
    );

    // Drain until worker 0 exhausts its small v8 share and parks on
    // QueueTokenStarvation while > 70 KB of aggregate class cap remains.
    let mut recycles = Vec::new();
    let mut descs = Vec::new();
    for _ in 0..8 {
        let _ = drain_shaped_tx(&mut binding, now, &mut recycles);
        descs.clear();
        binding.xsk.tx.take_submitted_for_test(&mut descs);
        for d in &descs {
            binding.xsk.device.push_comp_for_test(d.addr);
        }
        let _ = crate::afxdp::tx::reap_tx_completions(&mut binding, &mut recycles);
        recycles.clear();
        if binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
            .hot
            .parked
        {
            break;
        }
    }
    {
        let root = &binding.cos.cos_interfaces[&IFX];
        let queue = &root.queues[EXACT_IDX];
        assert!(
            queue.hot.parked && queue.hot.tokens < FRAME as u64,
            "premise: queue must be parked on QueueTokenStarvation (parked={}, tokens={})",
            queue.hot.parked,
            queue.hot.tokens
        );
        assert!(
            !crate::afxdp::cos::queue_ops::cos_exact_queue_demands_reservation(
                root.parked_exact_demand,
                EXACT_IDX,
                queue,
            ),
            "a ShareExhausted park without spendable own tokens must not count as token-holding demand for #19100 funded turns"
        );

        crate::afxdp::cos::queue_ops::front_scan_probe::reset();
        let demand = local_exact_demand_mask(root).counts(EXACT_IDX);
        crate::afxdp::cos::publish_cos_exact_backlog(&binding, IFX);
        assert_eq!(
            crate::afxdp::cos::queue_ops::front_scan_probe::count(),
            0,
            "v8-undergrant parked demand check must be O(1) with zero flow-bucket scans"
        );
        assert!(
            demand,
            "v8 ShareExhausted park with class headroom must keep local demand"
        );
        assert!(
            backlog.peer_exact_demand_queue_mask(1).counts(EXACT_IDX),
            "v8 ShareExhausted park with class headroom must publish peer demand"
        );
    }

    // Now peer worker 1 exhausts the rest of the class's epoch cap. Without
    // waking worker 0, demand must release immediately on the next check.
    let _ = exact_lease.acquire_v8_with_room(1, now, 100_000);
    {
        let root = &binding.cos.cos_interfaces[&IFX];
        crate::afxdp::cos::queue_ops::front_scan_probe::reset();
        let demand_after_cap = local_exact_demand_mask(root).counts(EXACT_IDX);
        crate::afxdp::cos::publish_cos_exact_backlog(&binding, IFX);
        assert_eq!(
            crate::afxdp::cos::queue_ops::front_scan_probe::count(),
            0,
            "live ClassCap release check must remain O(1)"
        );
        assert!(
            !demand_after_cap,
            "once peers exhaust ClassCap, parked v8-undergrant demand must release immediately"
        );
        assert!(
            !backlog.peer_exact_demand_queue_mask(1).counts(EXACT_IDX),
            "republished peer demand must also drop once ClassCap is reached"
        );
    }

    // Finally, verify lease teardown withdraws cached v8-undergrant demand even
    // when the parked queue holds `hot.tokens == 0`.
    let next_epoch = now + 200_000;
    let _ = exact_lease.acquire_v8_with_room(1, next_epoch, 1);
    binding
        .cos
        .cos_interfaces
        .get_mut(&IFX)
        .expect("root")
        .queues[EXACT_IDX]
        .hot
        .tokens = 0;
    assert!(
        local_exact_demand_mask(&binding.cos.cos_interfaces[&IFX]).counts(EXACT_IDX),
        "premise: fresh epoch restores room while still parked with hot.tokens == 0"
    );
    crate::afxdp::cos::token_bucket::release_all_cos_queue_leases(&mut binding);
    assert!(
        !local_exact_demand_mask(&binding.cos.cos_interfaces[&IFX]).counts(EXACT_IDX),
        "release_all_cos_queue_leases must clear cached v8-undergrant demand even when hot.tokens == 0"
    );
}

#[test]
fn v8_undergrant_park_keeps_demand_without_rescan_and_releases_on_class_cap_19031() {
    assert_v8_undergrant_park_keeps_demand_and_releases(CoSOversubscriptionPolicy::GuaranteeRate);
}

/// #19031: pin the default `Proportional` exact selector (`selectors.rs:327`)
/// alongside the `GuaranteeRate` waterfill selector (`waterfill.rs`).
#[test]
fn v8_undergrant_park_keeps_demand_under_proportional_policy_19031() {
    assert_v8_undergrant_park_keeps_demand_and_releases(CoSOversubscriptionPolicy::Proportional);
}

#[test]
fn runnable_v8_exact_queue_with_zero_own_tokens_keeps_demand_until_class_cap_exhausted() {
    // Runnable backlogged exact queue with hot.tokens == 0 and attached v8
    // lease with aggregate class room must keep demand in local_exact_demand_mask
    // (closing the Q11 Unbounded 25G flicker window), stay false in
    // cos_exact_queue_demands_reservation (preserving #19100 colocated turns),
    // and release immediately once peers exhaust ClassCap (#hb166 T-6(b)).
    let now = 2_000_000_000u64;
    let exact_lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        3 * GBIT,
        4 * 1024 * 1024,
        2,
        1,
        V8RateMode::CstructDefault,
        EqualFlowTargetPolicy::Slowest,
    ));
    exact_lease.rehydrate_worker_active_count(0, 1);
    exact_lease.rehydrate_worker_active_count(1, 1);
    let _ = exact_lease.acquire_v8_with_room(1, now, 1_500);

    let mut root = lab_runtime(&[3 * GBIT], 96_000);
    root.queues[EXACT_IDX].v_min.worker_id = 0;
    root.queues[EXACT_IDX].queue_lease_v8 = Some(exact_lease.clone());
    root.queues[EXACT_IDX].hot.tokens = 0;
    root.queues[EXACT_IDX].hot.runnable = true;
    root.queues[EXACT_IDX].hot.parked = false;
    root.queues[EXACT_IDX]
        .hot
        .items
        .push_back(sim_item(EXACT_QUEUE, 30_001, now));
    root.queues[EXACT_IDX].hot.queued_bytes = FRAME as u64;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    assert!(
        local_exact_demand_mask(&root).counts(EXACT_IDX),
        "runnable v8 exact queue with hot.tokens == 0 and class room must keep exact demand"
    );
    assert!(
        !crate::afxdp::cos::queue_ops::cos_exact_queue_demands_reservation(
            ExactDemandQueueMask::EMPTY,
            EXACT_IDX,
            &root.queues[EXACT_IDX],
        ),
        "own-token predicate must remain false while hot.tokens == 0 (preserves #19100 turns)"
    );

    // Exhaust aggregate ClassCap across both active workers -> demand releases immediately.
    let _ = exact_lease.acquire_v8_with_room(0, now, 1_000_000);
    let _ = exact_lease.acquire_v8_with_room(1, now, 1_000_000);
    assert!(
        !local_exact_demand_mask(&root).counts(EXACT_IDX),
        "once ClassCap is exhausted, runnable v8 demand must release immediately"
    );
}
