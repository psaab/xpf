//! Phase 2 fail-on-revert tests: flow-weighted multi-worker non-exact root
//! fairness (`JFI >= 0.97`), sub-tick non-parking root yield (zero 50 us wheel
//! parks on transient pool misses), `#1183` zero-`FlowFairState` single-flow
//! publication, and global-flow admission/target scaling.

use super::cos_drain_sim::*;
use super::*;
use crate::afxdp::cos::admission::cos_shared_exact_buffer_limit;
use crate::afxdp::cos::queue_ops::compute_drain_target_bps;
use std::sync::atomic::Ordering as AtomicOrdering;

#[test]
fn multi_worker_flow_weighted_nonexact_root_achieves_high_jfi() {
    // 3 workers carrying [1, 2, 3] distinct TCP flows (6 flows total) on a
    // 25 Gbps shaped root with NO exact classes (mirrors Q0 / Q11). Without
    // flow-weighted RootNonExactFairState, FCFS gives each worker ~1/3 of 25G
    // -> 3.0x per-flow spread (JFI ~0.84). With Phase 2, per-flow JFI must be
    // >= 0.97 and total throughput >= 22 Gbps.
    let flows_per_worker = [1usize, 2, 3];
    let root_burst = 256 * 1024u64;
    let root_lease = Arc::new(SharedCoSRootLease::new_with_workers(
        SHAPING_BYTES,
        root_burst,
        3,
        2,
    ));
    let mut bindings: Vec<BindingWorker> = (0..3)
        .map(|w| {
            let mut fast = test_cos_fast_interfaces(
                IFX,
                IFX,
                NONEXACT_QUEUE,
                vec![(NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None))],
                None,
                Some(root_lease.clone()),
            );
            let fast = fast.remove(&IFX).expect("fast");
            let mut root = lab_runtime(&[], root_burst);
            root.queues[0].config.surplus_weight = 16;
            root.shared_root_lease = Some(root_lease.clone());
            apply_cos_queue_flow_fair_promotion(&mut root, &fast.queue_fast_path, w as u32);
            BindingWorker::new_for_cos_drain_test(w as u32, w as u32, IFX, root, fast)
        })
        .collect();

    let start_ns = 2_000_000_000u64;
    let warmup_ns = 5_000_000u64;
    let window_ns = 25_000_000u64;
    let mut base_bytes = [0u64; 3];
    let mut descs = Vec::new();
    let mut recycles = Vec::new();
    let mut rng = 0x25_6000_0001u64;
    let mut order = [0usize, 1, 2];

    for step in 0..((warmup_ns + window_ns) / 1_000) {
        let now = start_ns + step * 1_000;
        for (w, binding) in bindings.iter_mut().enumerate() {
            let nflows = flows_per_worker[w];
            let target = (nflows * 16 * FRAME) as u64;
            let mut idx = 0usize;
            while queued_bytes(binding, 0) < target {
                let port = 40_000 + (w as u16) * 100 + (idx % nflows) as u16;
                idx += 1;
                if !sim_enqueue(binding, NONEXACT_QUEUE, sim_item(NONEXACT_QUEUE, port, now)) {
                    break;
                }
            }
        }
        // Shuffle worker drain order per microsecond to avoid static ordering bias.
        for i in (1..order.len()).rev() {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            order.swap(i, (rng as usize) % (i + 1));
        }
        for &w in &order {
            let binding = &mut bindings[w];
            for _ in 0..4 {
                if drain_shaped_tx(binding, now, &mut recycles).is_none() {
                    break;
                }
                descs.clear();
                binding.xsk.tx.take_submitted_for_test(&mut descs);
                for desc in &descs {
                    binding.xsk.device.push_comp_for_test(desc.addr);
                }
                let _ = crate::afxdp::tx::reap_tx_completions(binding, &mut recycles);
                recycles.clear();
            }
        }
        if step * 1_000 == warmup_ns {
            for (w, binding) in bindings.iter().enumerate() {
                base_bytes[w] = binding.live.tx_bytes.load(AtomicOrdering::Relaxed);
            }
        }
    }

    let worker_gbps: Vec<f64> = (0..3)
        .map(|w| {
            let bytes = bindings[w].live.tx_bytes.load(AtomicOrdering::Relaxed) - base_bytes[w];
            (bytes as f64) * 8.0 / (window_ns as f64)
        })
        .collect();
    let total_gbps: f64 = worker_gbps.iter().sum();
    let per_flow_gbps: Vec<f64> = (0..3)
        .flat_map(|w| std::iter::repeat_n(worker_gbps[w] / flows_per_worker[w] as f64, flows_per_worker[w]))
        .collect();
    let sum: f64 = per_flow_gbps.iter().sum();
    let sum_sq: f64 = per_flow_gbps.iter().map(|v| v * v).sum();
    let jfi = (sum * sum) / (per_flow_gbps.len() as f64 * sum_sq);
    let min_f = per_flow_gbps.iter().copied().fold(f64::INFINITY, f64::min);
    let max_f = per_flow_gbps.iter().copied().fold(0.0_f64, f64::max);

    assert!(
        total_gbps >= 22.0,
        "total non-exact throughput {total_gbps:.2} Gb/s < 22.0 Gb/s (workers={worker_gbps:.2?})"
    );
    assert!(
        jfi >= 0.97,
        "flow-weighted [1,2,3] non-exact root JFI {jfi:.4} < 0.97 \
         (workers={worker_gbps:.2?}, spread={:.2}x)",
        max_f / min_f.max(1e-6)
    );
    assert!(
        max_f / min_f.max(1e-6) <= 1.35,
        "per-flow spread {:.2}x > 1.35x (workers={worker_gbps:.2?})",
        max_f / min_f.max(1e-6)
    );
}

#[test]
fn sub_tick_non_parking_root_yield_avoids_wheel_parks_on_pool_miss() {
    // On a 25 Gbps shaped root with NO exact floor active, a transient root
    // pool miss (< 1500 B available, refill wait <= 480 ns < 50 us wheel tick)
    // while the worker still has epoch fair-share remaining must yield via
    // worker-local `next_root_retry_ns` WITHOUT parking on the 50 us wheel.
    let now = 2_000_000_000u64;
    let root_lease = Arc::new(SharedCoSRootLease::new_with_workers(
        SHAPING_BYTES,
        64 * 1024,
        2,
        1,
    ));
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![(NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None))],
        None,
        Some(root_lease.clone()),
    );
    let fast = fast.remove(&IFX).expect("fast");
    let mut root = lab_runtime(&[], 64 * 1024);
    root.shared_root_lease = Some(root_lease.clone());
    apply_cos_queue_flow_fair_promotion(&mut root, &fast.queue_fast_path, 0);
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, root, fast);
    assert!(sim_enqueue(
        &mut binding,
        NONEXACT_QUEUE,
        sim_item(NONEXACT_QUEUE, 40_001, now)
    ));

    // Drain the shared root pool down to 500 B (< 1500 B frame -> refill ~320 ns < 50 us).
    while root_lease.available_for_test(now) > 500 {
        let take = root_lease.available_for_test(now) - 500;
        let g = root_lease.acquire(now, take);
        if g == 0 {
            break;
        }
        root_lease.consume(g);
    }

    let mut recycles = Vec::new();
    let res = drain_shaped_tx(&mut binding, now, &mut recycles);
    assert!(res.is_none(), "pool miss must yield without transmitting");
    let root = &binding.cos.cos_interfaces[&IFX];
    assert!(
        root.next_root_retry_ns > now && root.next_root_retry_ns < now + COS_TIMER_WHEEL_TICK_NS,
        "sub-tick pool miss must record next_root_retry_ns within 1 wheel tick (got {})",
        root.next_root_retry_ns.saturating_sub(now)
    );
    assert!(
        !root.queues[0].hot.parked,
        "sub-tick root yield must NOT park the queue on the 50 us timer wheel"
    );
    assert_eq!(
        root.queues[0].telemetry.drop_counters.root_token_starvation_parks, 0,
        "sub-tick root yield must incur zero wheel parks"
    );
}

#[test]
fn single_flow_fifo_nonexact_publishes_one_active_flow_without_flow_fair_alloc() {
    // #1183 preservation: a non-exact single-flow FIFO queue (flow_fair_state
    // == None) must still publish active_flows = 1 to SharedCoSRootLease when
    // backlogged (and 0 when empty) without allocating FlowFairState.
    let now = 2_000_000_000u64;
    let root_lease = Arc::new(SharedCoSRootLease::new_with_workers(
        SHAPING_BYTES,
        64 * 1024,
        2,
        1,
    ));
    let mut root = lab_runtime(&[], 64 * 1024);
    root.shared_root_lease = Some(root_lease.clone());
    assert!(
        root.queues[0].flow_fair_state.is_none(),
        "premise: FIFO non-exact queue has no FlowFairState (#1183)"
    );
    root.queues[0].hot.items.push_back(sim_item(NONEXACT_QUEUE, 40_001, now));
    root.queues[0].hot.queued_bytes = FRAME as u64;
    publish_cos_nonexact_root_active_flows(&mut root);
    assert_eq!(root.published_nonexact_active_flows, 1);
    assert!(
        root.queues[0].flow_fair_state.is_none(),
        "publishing non-exact active flow count must not allocate FlowFairState"
    );

    root.queues[0].hot.items.clear();
    root.queues[0].hot.queued_bytes = 0;
    publish_cos_nonexact_root_active_flows(&mut root);
    assert_eq!(root.published_nonexact_active_flows, 0);
}

#[test]
fn global_flow_share_scales_admission_buffer_and_drain_target_bps() {
    // 2 workers sharing a 10 Gbps v8 shared_exact queue with [1, 3] active
    // flows (global_flows == 4). Both cos_shared_exact_buffer_limit and
    // compute_drain_target_bps must scale by global flow share (1/4 vs 3/4)
    // instead of fixed 1/active_shards (1/2) and local-only flow counts.
    const RATE_10G: u64 = 10_000_000_000 / 8;
    const BUF: u64 = 4 * 1024 * 1024;
    let now = 2_000_000_000u64;
    let lease = Arc::new(SharedCoSQueueLease::new_v8(RATE_10G, BUF, 2, 1));
    lease.rehydrate_worker_active_count(0, 1);
    lease.rehydrate_worker_active_count(1, 3);
    // Trigger initial rotation so total_active_flows == 4 is published.
    let _ = lease.acquire_v8(0, now, 1_500);
    assert_eq!(lease.v8_global_active_flows(), 4);

    let mut q_w0 = lab_runtime(&[RATE_10G], 256 * 1024).queues.remove(0);
    q_w0.config.buffer_bytes = BUF;
    q_w0.config.shared_exact = true;
    q_w0.config.flow_fair_eligible = true;
    q_w0.v_min.worker_id = 0;
    q_w0.queue_lease_v8 = Some(lease.clone());
    let mut ff0 = crate::afxdp::types::FlowFairState::new_boxed(1);
    ff0.active_flow_buckets = 1;
    ff0.flow_bucket_bytes[0] = 1500;
    q_w0.flow_fair_state = Some(ff0);

    let mut q_w1 = lab_runtime(&[RATE_10G], 256 * 1024).queues.remove(0);
    q_w1.config.buffer_bytes = BUF;
    q_w1.config.shared_exact = true;
    q_w1.config.flow_fair_eligible = true;
    q_w1.v_min.worker_id = 1;
    q_w1.queue_lease_v8 = Some(lease.clone());
    let mut ff1 = crate::afxdp::types::FlowFairState::new_boxed(1);
    ff1.active_flow_buckets = 3;
    ff1.flow_bucket_bytes[0] = 1500;
    q_w1.flow_fair_state = Some(ff1);

    // Buffer limit: worker 0 (1/4 of 4 MiB = 1 MiB) < worker 1 (3/4 of 4 MiB = 3 MiB).
    let buf_w0 = cos_shared_exact_buffer_limit(&q_w0, 0, 2);
    let buf_w1 = cos_shared_exact_buffer_limit(&q_w1, 0, 2);
    assert_eq!(buf_w0, BUF / 4, "1-flow worker must receive 1/4 of shared buffer");
    assert_eq!(buf_w1, BUF * 3 / 4, "3-flow worker must receive 3/4 of shared buffer");

    // Drain target bps: both workers see global target = 10 Gbps / 4 = 2.5 Gbps/flow.
    let target_w0 = compute_drain_target_bps(&q_w0);
    let target_w1 = compute_drain_target_bps(&q_w1);
    let expected = 10_000_000_000u64 / 4;
    assert_eq!(target_w0, expected, "worker 0 drain target must divide by global_flows (4)");
    assert_eq!(target_w1, expected, "worker 1 drain target must divide by global_flows (4)");
}

#[test]
fn return_unspent_batch_root_credit_clears_fair_tracking_when_tokens_zero() {
    // Seat 2 B1: After a non-exact batch spends 100% of its root tokens
    // (`root.tokens == 0`), `return_unspent_batch_root_credit` must STILL clear
    // `nonexact_root_fair_tag`/`nonexact_root_fair_reserved` so a subsequent
    // exact/colocated bailout with unspent `root.tokens > 0` does NOT refund
    // the prior non-exact batch's `worker_grants`.
    let now = 2_000_000_000u64;
    let root_lease = Arc::new(SharedCoSRootLease::new_with_workers(
        SHAPING_BYTES,
        256 * 1024,
        2,
        1,
    ));
    root_lease.publish_nonexact_active_flows(0, 1);
    root_lease.publish_nonexact_active_flows(1, 1);
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![(NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None))],
        None,
        Some(root_lease.clone()),
    );
    let fast = fast.remove(&IFX).expect("fast");
    let mut root = lab_runtime(&[], 256 * 1024);
    root.shared_root_lease = Some(root_lease.clone());
    apply_cos_queue_flow_fair_promotion(&mut root, &fast.queue_fast_path, 0);
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, root, fast);

    // Reserve a non-exact share and spend all `root.tokens` (`root.tokens == 0`).
    let (granted, tag) = root_lease
        .reserve_nonexact_share(0, SHAPING_BYTES, now, 12_000, 1_500)
        .expect("non-exact reserve");
    let (_, before_bytes) = root_lease.nonexact_worker_grant_for_test(0);
    assert_eq!(u64::from(before_bytes), granted);
    {
        let r = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
        r.tokens = 0;
        r.nonexact_root_fair_tag = tag;
        r.nonexact_root_fair_reserved = granted;
    }
    return_unspent_batch_root_credit(&mut binding.cos, IFX);
    let r = &binding.cos.cos_interfaces[&IFX];
    assert_eq!(r.nonexact_root_fair_tag, 0);
    assert_eq!(r.nonexact_root_fair_reserved, 0);

    // Subsequent exact/colocated bailout returns unspent `root.tokens` without
    // refunding the previously spent non-exact `worker_grants`.
    let exact_take = root_lease.acquire(now, 6_000);
    binding.cos.cos_interfaces.get_mut(&IFX).expect("root").tokens = exact_take;
    return_unspent_batch_root_credit(&mut binding.cos, IFX);
    let (_, after_bytes) = root_lease.nonexact_worker_grant_for_test(0);
    assert_eq!(
        u64::from(after_bytes),
        granted,
        "spent non-exact batch must not be refunded by a later exact bailout"
    );
}

#[test]
fn nonexact_quantum_scales_above_one_frame_with_configured_idle_exact_queues() {
    // Seat 2 B3: On a production-like 25G root with configured-but-idle exact
    // queues (Q10 24G) and a 4-flow non-exact queue (Q11), `select_cos_surplus_batch_filtered`
    // must scale quantum above 1500 B and build a multi-frame batch instead of
    // 1 packet per drain invocation.
    let now = 2_000_000_000u64;
    let root_burst = 256 * 1024u64;
    let root_lease = Arc::new(SharedCoSRootLease::new_with_workers(
        SHAPING_BYTES,
        root_burst,
        2,
        1,
    ));
    let mut root = lab_runtime(&[24 * GBIT], root_burst);
    root.shared_root_lease = Some(root_lease.clone());
    let fast_queues = vec![
        test_queue_fast_path(true, 0, None, None),
        test_queue_fast_path(true, 0, None, None),
    ];
    apply_cos_queue_flow_fair_promotion(&mut root, &fast_queues, 0);
    // Queue 0 (exact 24G) stays EMPTY (idle); Queue 1 (Q11) has 4 distinct flows.
    let q_nonexact = &mut root.queues[1];
    q_nonexact.hot.runnable = true;
    for i in 0..8u16 {
        let item = sim_item(NONEXACT_QUEUE, 40_000 + (i % 4), now);
        q_nonexact.hot.queued_bytes += FRAME as u64;
        cos_queue_push_back(q_nonexact, item);
    }
    root.nonempty_queues = 1;
    root.runnable_queues = 1;
    let mut local_scratch = VecDeque::new();
    let mut prepared_scratch = VecDeque::new();
    let batch = select_cos_surplus_batch_filtered(
        &mut root,
        now,
        SurplusPass::Ordinary,
        NonExactSurplusBudget::Unbounded,
        RootGrantLimit::FULL,
        &mut local_scratch,
        &mut prepared_scratch,
    )
    .expect("non-exact batch selected");
    assert!(
        batch.batch_bytes() >= 4 * FRAME as u64,
        "4-flow Q11 beside idle Q10 must scale quantum above 1 frame (got {} B)",
        batch.batch_bytes()
    );
}

#[test]
fn release_cos_root_lease_clears_nonexact_active_flows_even_when_tokens_zero() {
    // Seat 2 B5: On HA demote/rebind/teardown (`release_cos_root_lease_on_cos`),
    // `worker_active_flows[worker_id]` must be zeroed even when `root.tokens == 0`.
    let now = 2_000_000_000u64;
    let root_lease = Arc::new(SharedCoSRootLease::new_with_workers(
        SHAPING_BYTES,
        256 * 1024,
        2,
        1,
    ));
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![(NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None))],
        None,
        Some(root_lease.clone()),
    );
    let fast = fast.remove(&IFX).expect("fast");
    let mut root = lab_runtime(&[], 256 * 1024);
    root.shared_root_lease = Some(root_lease.clone());
    apply_cos_queue_flow_fair_promotion(&mut root, &fast.queue_fast_path, 1);
    let mut binding = BindingWorker::new_for_cos_drain_test(1, 1, IFX, root, fast);
    assert!(sim_enqueue(
        &mut binding,
        NONEXACT_QUEUE,
        sim_item(NONEXACT_QUEUE, 40_001, now)
    ));
    assert_eq!(root_lease.nonexact_worker_active_flows_for_test(1), 1);
    binding.cos.cos_interfaces.get_mut(&IFX).expect("root").tokens = 0;

    crate::afxdp::cos::token_bucket::release_cos_root_lease_on_cos(&mut binding.cos, IFX);
    assert_eq!(
        root_lease.nonexact_worker_active_flows_for_test(1),
        0,
        "teardown must zero worker_active_flows even when root.tokens == 0"
    );
    assert_eq!(
        binding.cos.cos_interfaces[&IFX].published_nonexact_active_flows,
        0
    );
}

#[test]
fn next_root_retry_exempts_waking_parked_exact_and_clears_on_small_or_high_prio_arrival() {
    // Seat 2 B6:
    // (i) `cos_root_can_service_after_prime` must return true when
    //     `next_root_retry_ns > now_ns` and a parked exact queue's wakeup tick
    //     is due (`<= now_tick`).
    // (ii) A smaller (64 B ACK) or higher-priority non-exact arrival must clear
    //      `next_root_retry_ns = 0` immediately so it is not blocked behind a
    //      stalled 1500 B low-priority retry wait.
    let now = 2_000_000_000u64;
    let mut root = lab_runtime(&[8 * GBIT], 64 * 1024);
    let fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![
            (EXACT_QUEUE_IDS[0], test_queue_fast_path(true, 0, None, None)),
            (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
        ],
        None,
        None,
    )
    .remove(&IFX)
    .expect("fast");
    // Seed a parked exact queue whose wakeup tick is now due.
    root.queues[0].hot.items.push_back(sim_item(EXACT_QUEUE_IDS[0], 30_001, now));
    root.queues[0].hot.queued_bytes = FRAME as u64;
    root.queues[0].hot.parked = true;
    root.queues[0].hot.runnable = false;
    root.queues[0].hot.next_wakeup_tick = cos_tick_for_ns(now);
    root.nonempty_queues = 1;
    root.next_root_retry_ns = now + 25_000;
    root.next_root_retry_priority = 5;
    root.next_root_retry_head_len = 1500;
    assert!(
        cos_root_can_service_after_prime(&root, now),
        "waking parked exact queue must bypass non-exact next_root_retry_ns"
    );

    // Arriving 64 B non-exact packet clears `next_root_retry_ns` set by 1500 B wait.
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, root, fast);
    assert!(sim_enqueue(
        &mut binding,
        NONEXACT_QUEUE,
        sim_item_len(NONEXACT_QUEUE, 40_001, now, 64)
    ));
    assert_eq!(
        binding.cos.cos_interfaces[&IFX].next_root_retry_ns, 0,
        "smaller non-exact arrival (64 B < 1500 B) must clear next_root_retry_ns"
    );

    // Re-arm retry wait at priority 5, head_len 64, and lower queue 1 priority to 1:
    // higher-priority arrival must also clear `next_root_retry_ns`.
    {
        let r = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
        r.next_root_retry_ns = now + 25_000;
        r.next_root_retry_priority = 5;
        r.next_root_retry_head_len = 64;
        r.queues[1].config.priority = 1;
    }
    assert!(sim_enqueue(
        &mut binding,
        NONEXACT_QUEUE,
        sim_item_len(NONEXACT_QUEUE, 40_002, now, 1500)
    ));
    assert_eq!(
        binding.cos.cos_interfaces[&IFX].next_root_retry_ns, 0,
        "higher-priority non-exact arrival must clear next_root_retry_ns"
    );
}

#[test]
fn solo_nonexact_scales_to_batch_cap_while_contending_siblings_keep_flow_drr() {
    // Fold Cycle 2 B2: a solo runnable non-exact queue at its priority (exact
    // demand runtime-idle) scales directly to `max_scaled_quantum` (~78 KB on
    // 25G), whereas two contending non-exact queues at the same priority keep
    // exact flow-weighted DRR `base * local_flows`.
    use crate::afxdp::cos::builders::build_cos_interface_runtime;
    use crate::afxdp::CoSInterfaceConfig;
    const RATE_25G: u64 = 25_000_000_000 / 8;
    const NOW: u64 = 3_000_000_000;
    let lease = Arc::new(SharedCoSRootLease::new_with_workers(
        RATE_25G,
        312_500,
        6,
        5,
    ));
    let expected_pure_cap = (lease.max_total_leased() / 4).min(cos_guarantee_visit_cap_bytes() / 2);
    let expected_mixed_cap = expected_pure_cap.min(COS_SURPLUS_ROUND_QUANTUM_BYTES * 8);

    // Case 1a: Pure non-exact root (no configured exact classes), solo queue q0.
    let cfg_pure = CoSInterfaceConfig {
        queue_id_bitmap: [(1u64 << 0) | (1u64 << 1), 0, 0, 0],
        shaping_rate_bytes: RATE_25G,
        burst_bytes: 312_500,
        default_queue: 0,
        dscp_classifier: String::new(),
        ieee8021_classifier: String::new(),
        inet_precedence_classifier: String::new(),
        dscp_queue_by_dscp: [u8::MAX; 64],
        ieee8021_queue_by_pcp: [u8::MAX; 8],
        inet_precedence_queue_by_prec: [u8::MAX; 8],
        queue_by_forwarding_class: FastMap::default(),
        queues: vec![queue_config(0, 0, false), queue_config(1, 0, false)],
        oversubscription_policy: CoSOversubscriptionPolicy::GuaranteeRate,
        oversubscription_guarantee_fraction: 0.7,
        priority_low_min_share_bytes: 0,
    };
    let mut root_pure_solo = build_cos_interface_runtime(&cfg_pure, NOW);
    root_pure_solo.shared_root_lease = Some(lease.clone());
    root_pure_solo.tokens = 312_500;
    for i in 0..64u16 {
        cos_queue_push_back(&mut root_pure_solo.queues[0], sim_item(0, 50_000, NOW + i as u64));
        root_pure_solo.queues[0].hot.queued_bytes += FRAME as u64;
    }
    root_pure_solo.queues[0].hot.runnable = true;
    root_pure_solo.nonempty_queues = 1;
    root_pure_solo.runnable_queues = 1;
    let mut local_scratch = VecDeque::new();
    let mut prepared_scratch = VecDeque::new();
    let batch_pure_solo = select_cos_surplus_batch_filtered(
        &mut root_pure_solo,
        NOW,
        SurplusPass::Ordinary,
        NonExactSurplusBudget::Unbounded,
        RootGrantLimit::FULL,
        &mut local_scratch,
        &mut prepared_scratch,
    )
    .expect("pure solo non-exact batch");
    let pure_solo_bytes = batch_pure_solo.batch_bytes();
    assert!(
        pure_solo_bytes >= expected_pure_cap - FRAME as u64,
        "pure solo non-exact must scale near batch cap ({expected_pure_cap} B), got {pure_solo_bytes} B"
    );
    assert_eq!(
        root_pure_solo.queues[0].hot.surplus_deficit, 0,
        "visit-local solo batch cap must not bank leftover surplus_deficit"
    );

    let cfg = CoSInterfaceConfig {
        queue_id_bitmap: [(1u64 << 0) | (1u64 << 1) | (1u64 << 10), 0, 0, 0],
        shaping_rate_bytes: RATE_25G,
        burst_bytes: 312_500,
        default_queue: 0,
        dscp_classifier: String::new(),
        ieee8021_classifier: String::new(),
        inet_precedence_classifier: String::new(),
        dscp_queue_by_dscp: [u8::MAX; 64],
        ieee8021_queue_by_pcp: [u8::MAX; 8],
        inet_precedence_queue_by_prec: [u8::MAX; 8],
        queue_by_forwarding_class: FastMap::default(),
        queues: vec![
            queue_config(10, 10_000_000_000 / 8, true),
            queue_config(0, 0, false),
            queue_config(1, 0, false),
        ],
        oversubscription_policy: CoSOversubscriptionPolicy::GuaranteeRate,
        oversubscription_guarantee_fraction: 0.7,
        priority_low_min_share_bytes: 0,
    };

    // Case 1b: Mixed root with configured-but-idle exact q10, solo runnable q0.
    let mut root_solo = build_cos_interface_runtime(&cfg, NOW);
    root_solo.shared_root_lease = Some(lease.clone());
    root_solo.tokens = 312_500;
    for i in 0..64u16 {
        cos_queue_push_back(&mut root_solo.queues[1], sim_item(0, 50_000, NOW + i as u64));
        root_solo.queues[1].hot.queued_bytes += FRAME as u64;
    }
    root_solo.queues[1].hot.runnable = true;
    root_solo.nonempty_queues = 1;
    root_solo.runnable_queues = 1;
    let batch_solo = select_cos_surplus_batch_filtered(
        &mut root_solo,
        NOW,
        SurplusPass::Ordinary,
        NonExactSurplusBudget::Unbounded,
        RootGrantLimit::FULL,
        &mut local_scratch,
        &mut prepared_scratch,
    )
    .expect("mixed solo non-exact batch");
    let solo_bytes = batch_solo.batch_bytes();
    assert_eq!(
        solo_bytes, expected_mixed_cap,
        "mixed-root solo non-exact must scale to 8-frame cap ({expected_mixed_cap} B), got {solo_bytes} B"
    );

    // Case 2: Two contending non-exact queues at same priority (q0 + q1, 1 flow each).
    let mut root_drr = build_cos_interface_runtime(&cfg, NOW);
    root_drr.shared_root_lease = Some(lease);
    root_drr.tokens = 312_500;
    for idx in [1usize, 2usize] {
        let qid = if idx == 1 { 0 } else { 1 };
        for i in 0..16u16 {
            cos_queue_push_back(
                &mut root_drr.queues[idx],
                sim_item(qid, 51_000 + idx as u16, NOW + i as u64),
            );
            root_drr.queues[idx].hot.queued_bytes += FRAME as u64;
        }
        root_drr.queues[idx].hot.runnable = true;
    }
    root_drr.nonempty_queues = 2;
    root_drr.runnable_queues = 2;
    let batch_drr = select_cos_surplus_batch_filtered(
        &mut root_drr,
        NOW,
        SurplusPass::Ordinary,
        NonExactSurplusBudget::Unbounded,
        RootGrantLimit::FULL,
        &mut local_scratch,
        &mut prepared_scratch,
    )
    .expect("contending DRR batch");
    assert_eq!(
        batch_drr.batch_bytes(),
        FRAME as u64,
        "contending sibling non-exact queues must keep 1-flow DRR quantum ({} B), got {} B",
        FRAME,
        batch_drr.batch_bytes()
    );
}
