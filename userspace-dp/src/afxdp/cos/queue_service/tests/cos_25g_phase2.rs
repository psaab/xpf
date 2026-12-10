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
