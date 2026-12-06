//! #19073: Concurrent in-flight investigation & regression harness for exact
//! class protection on `SharedCoSRootLease` outstanding credit.
//!
//! Unlike the serial drain simulation in `cos_drain_sim.rs` (where each worker
//! runs acquire -> build -> submit -> settle atomically before the next worker
//! touches the root lease, so at most one batch is ever in flight), this module
//! drives:
//! 1. A deterministic interleaved acquire / build / settle simulation using the
//!    production queue-service functions (`prime_cos_root_for_service`,
//!    `select_exact_cos_guarantee_queue_with_lease_telemetry`,
//!    `service_exact_local_queue_direct`, `build_nonexact_cos_batch_with_demand`,
//!    `submit_cos_batch`, `return_unspent_batch_root_credit`) with two or more
//!    batches genuinely in flight on one `SharedCoSRootLease` simultaneously
//!    (both simultaneous same-tick acquire races and staggered acquire-hold-settle
//!    interleavings).
//! 2. Real multi-threaded concurrency (`std::thread::spawn`) with 1-2 exact
//!    workers and 4-5 non-exact workers contending on one `SharedCoSRootLease`,
//!    one v8 `SharedCoSQueueLease`, and one `SharedCoSExactBacklog`.

use super::cos_drain_sim::*;
use super::*;
use crate::afxdp::cos::tx_completion::{
    prime_cos_root_for_service, republish_cos_exact_demand_if_changed,
};
use crate::afxdp::tx::reap_tx_completions;
use crate::xsk_ffi::XdpDesc;
use std::sync::atomic::Ordering as AtomicOrdering;

const EXACT_QUEUE: u8 = EXACT_QUEUE_IDS[0];
const EXACT_IDX: usize = 0;
const NONEXACT_IDX: usize = 1;

enum InFlightBatch {
    NonExact {
        batch: CoSBatch,
        is_turn: bool,
        finish_ns: u64,
    },
    Exact {
        selection: ExactCoSQueueSelection,
        finish_ns: u64,
    },
}

#[derive(Clone, Copy, Debug)]
enum InterleaveMode {
    /// All ready workers acquire+build in the same step before ANY settles;
    /// non-exact workers acquire first (worst-case same-step race).
    SimultaneousNonExactFirst,
    /// All ready workers acquire+build in shuffled order before ANY settles.
    SimultaneousShuffled,
    /// Workers hold acquired root credit for `hold_ns` (modeling UMEM copy +
    /// TX ring submit) before settling, while peers continue polling and
    /// acquiring on subsequent ticks.
    StaggeredHold { hold_ns: u64 },
}

#[derive(Clone, Debug)]
struct ConcurrentShape {
    label: String,
    workers: usize,
    exact_rate_gbit: u64,
    /// Offered exact Gb/s per worker (length == workers).
    exact_offered_gbit: Vec<u64>,
    nonexact_backlogged: Vec<bool>,
    nonexact_guarantee_gbit: Option<u64>,
    nonexact_surplus_weight: u32,
    nonexact_len: usize,
    exact_len: usize,
    root_burst_bytes: u64,
    /// Poll period in microseconds per worker.
    poll_us: Vec<u64>,
    /// Per-worker TX cap in Gb/s.
    worker_tx_cap_gbit: u64,
    mode: InterleaveMode,
    window_ns: u64,
}

#[derive(Debug)]
struct ConcurrentOutcome {
    exact_gbps: f64,
    nonexact_gbps: f64,
    total_gbps: f64,
    exact_root_parks: u64,
    longest_exact_stall_us: u64,
    max_inflight_batches: usize,
    /// Exact start attempts where `available >= exact_len` yet
    /// `cap - outstanding < exact_len` (blocked purely by concurrent
    /// outstanding credit, NOT pool exhaustion).
    exact_blocked_by_outstanding: u64,
    /// Exact start attempts where `available < exact_len` (pool short).
    exact_blocked_by_pool: u64,
    root_end_outstanding: u64,
}

fn complete_tx_19073(
    binding: &mut BindingWorker,
    descs: &mut Vec<XdpDesc>,
    recycles: &mut Vec<(u32, u64)>,
) {
    descs.clear();
    binding.xsk.tx.take_submitted_for_test(descs);
    for desc in descs.iter() {
        binding.xsk.device.push_comp_for_test(desc.addr);
    }
    let _ = reap_tx_completions(binding, recycles);
    recycles.clear();
}

fn queue_sent_19073(binding: &BindingWorker, queue_idx: usize) -> u64 {
    binding.cos.cos_interfaces[&IFX].queues[queue_idx]
        .telemetry
        .owner_profile
        .drain_sent_bytes
        .load(AtomicOrdering::Relaxed)
}

fn tx_total_19073(binding: &BindingWorker) -> u64 {
    binding.live.tx_bytes.load(AtomicOrdering::Relaxed)
}

fn start_worker_batch(
    binding: &mut BindingWorker,
    now: u64,
    hold_ns: u64,
) -> Option<InFlightBatch> {
    if !prime_cos_root_for_service(binding, IFX, now) {
        return None;
    }
    if let Some(batch) = build_colocated_nonexact_turn_batch(binding, IFX, now) {
        return Some(InFlightBatch::NonExact {
            batch,
            is_turn: true,
            finish_ns: now.saturating_add(hold_ns),
        });
    }
    let mut lease_telemetry = CoSQueueLeaseAcquireTelemetry::default();
    let exact_sel = {
        let queue_fast_path = binding
            .cos
            .cos_fast_interfaces
            .get(&IFX)?
            .queue_fast_path
            .as_slice();
        let root = binding.cos.cos_interfaces.get_mut(&IFX)?;
        select_exact_cos_guarantee_queue_with_lease_telemetry(
            root,
            queue_fast_path,
            now,
            &mut lease_telemetry,
        )
    };
    record_cos_queue_lease_acquire(binding, lease_telemetry);
    if let Some(selection) = exact_sel {
        return Some(InFlightBatch::Exact {
            selection,
            finish_ns: now.saturating_add(hold_ns),
        });
    }
    return_unspent_batch_root_credit(&mut binding.cos, IFX);
    let local_exact_demand = republish_cos_exact_demand_if_changed(&binding.cos, binding.slot, IFX);
    if let Some(batch) = build_nonexact_cos_batch_with_demand(binding, IFX, now, local_exact_demand)
    {
        return Some(InFlightBatch::NonExact {
            batch,
            is_turn: false,
            finish_ns: now.saturating_add(hold_ns),
        });
    }
    return_unspent_batch_root_credit(&mut binding.cos, IFX);
    None
}

fn finish_worker_batch(
    binding: &mut BindingWorker,
    inflight: InFlightBatch,
    now: u64,
    descs: &mut Vec<XdpDesc>,
    recycles: &mut Vec<(u32, u64)>,
) -> u64 {
    let before = tx_total_19073(binding);
    match inflight {
        InFlightBatch::NonExact { batch, is_turn, .. } => {
            let _ = submit_cos_batch(binding, IFX, batch, now, recycles);
            if is_turn {
                if let Some(root) = binding.cos.cos_interfaces.get_mut(&IFX) {
                    root.nonexact_turn = false;
                }
            }
            return_unspent_batch_root_credit(&mut binding.cos, IFX);
        }
        InFlightBatch::Exact { selection, .. } => {
            let outcome = match selection.kind {
                ExactCoSQueueKind::Local => service_exact_local_queue_direct(
                    binding,
                    IFX,
                    selection.queue_idx,
                    selection.secondary_budget,
                    now,
                    recycles,
                ),
                ExactCoSQueueKind::Prepared => service_exact_prepared_queue_direct(
                    binding,
                    IFX,
                    selection.queue_idx,
                    selection.secondary_budget,
                    now,
                    recycles,
                ),
            };
            match outcome {
                ExactServiceOutcome::Sent => {
                    if let Some(root) = binding.cos.cos_interfaces.get_mut(&IFX) {
                        root.nonexact_turn = true;
                    }
                }
                ExactServiceOutcome::NoProgress | ExactServiceOutcome::EmptyBuild => {
                    if let Some(refund) = selection.phase1_honor {
                        refund_phase1_waterfill_honor(binding, IFX, selection.queue_idx, refund);
                    }
                }
                ExactServiceOutcome::VMinSkipped => {
                    if let Some(root) = binding.cos.cos_interfaces.get_mut(&IFX) {
                        defer_v_min_skipped_waterfill_queue(root, &selection);
                    }
                }
            }
            return_unspent_batch_root_credit(&mut binding.cos, IFX);
        }
    }
    complete_tx_19073(binding, descs, recycles);
    tx_total_19073(binding) - before
}

fn simulate_concurrent(shape: &ConcurrentShape, seed: u64) -> ConcurrentOutcome {
    const STEP_NS: u64 = 1_000;
    const WARMUP_NS: u64 = 10_000_000;
    const EXACT_MAX_DEPTH: u64 = 2_000 * FRAME as u64;
    const NONEXACT_DEPTH_FRAMES: usize = 72;
    const TX_CREDIT_MAX: i64 = 64 * 4096;

    let workers = shape.workers;
    let start_ns = 1_000_000_000u64;
    let measure_ns = start_ns + WARMUP_NS;
    let end_ns = measure_ns + shape.window_ns;

    let root_lease = Arc::new(SharedCoSRootLease::new(
        SHAPING_BYTES,
        shape.root_burst_bytes,
        workers,
    ));
    loop {
        let g = root_lease.acquire(start_ns, u64::MAX);
        if g == 0 {
            break;
        }
        root_lease.consume(g);
    }
    let exact_rate_bytes = shape.exact_rate_gbit * GBIT;
    let exact_lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        exact_rate_bytes,
        exact_rate_bytes / 100,
        workers,
        workers - 1,
        V8RateMode::CstructDefault,
        EqualFlowTargetPolicy::Slowest,
    ));
    let backlog = Arc::new(SharedCoSExactBacklog::new(workers - 1));
    let mut bindings: Vec<BindingWorker> = (0..workers)
        .map(|w| {
            let entries = vec![
                (
                    EXACT_QUEUE,
                    test_queue_fast_path(true, 0, None, Some(exact_lease.clone())),
                ),
                (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
            ];
            let mut fast = test_cos_fast_interfaces(
                IFX,
                IFX,
                NONEXACT_QUEUE,
                entries,
                None,
                Some(root_lease.clone()),
            );
            fast.get_mut(&IFX).expect("fast path").shared_exact_backlog = Some(backlog.clone());
            let fast_path = fast.get(&IFX).expect("fast path").clone();
            let mut runtime = lab_runtime(&[exact_rate_bytes], shape.root_burst_bytes);
            runtime.queues[NONEXACT_IDX].config.surplus_weight = shape.nonexact_surplus_weight;
            if let Some(g_gbit) = shape.nonexact_guarantee_gbit {
                let g_bytes = g_gbit * GBIT;
                let cfg = &mut runtime.queues[NONEXACT_IDX].config;
                cfg.guarantee_enabled = true;
                cfg.transmit_rate_bytes = g_bytes;
                cfg.buffer_bytes = g_bytes / 100;
            }
            runtime.shared_root_lease = Some(root_lease.clone());
            apply_cos_queue_flow_fair_promotion(&mut runtime, &fast_path.queue_fast_path, w as u32);
            BindingWorker::new_for_cos_drain_test(w as u32, w as u32, IFX, runtime, fast_path)
        })
        .collect();

    let mut inflight: Vec<Option<InFlightBatch>> = (0..workers).map(|_| None).collect();
    let mut recycles = Vec::new();
    let mut descs = Vec::new();
    let mut exact_credit = vec![0u64; workers];
    let mut tx_credit = vec![0i64; workers];
    let cap_per_step = (shape.worker_tx_cap_gbit * GBIT * STEP_NS / 1_000_000_000) as i64;
    let mut order: Vec<usize> = (0..workers).collect();
    let mut rng = seed | 1;

    let mut base_exact = 0u64;
    let mut base_nonexact = 0u64;
    let mut base_root_parks = 0u64;
    let mut max_inflight_batches = 0usize;
    let mut exact_blocked_by_outstanding = 0u64;
    let mut exact_blocked_by_pool = 0u64;
    let mut last_exact_sent = 0u64;
    let mut last_exact_progress = measure_ns;
    let mut longest_exact_stall_ns = 0u64;

    let hold_ns = match shape.mode {
        InterleaveMode::SimultaneousNonExactFirst | InterleaveMode::SimultaneousShuffled => 0,
        InterleaveMode::StaggeredHold { hold_ns } => hold_ns,
    };

    let mut now = start_ns;
    while now < end_ns {
        let step = (now - start_ns) / STEP_NS;
        let in_window = now >= measure_ns;

        // 1. Arrivals
        for w in 0..workers {
            let offered = shape.exact_offered_gbit[w] * GBIT;
            if offered > 0 {
                exact_credit[w] += offered * STEP_NS / 1_000_000_000;
                while exact_credit[w] >= shape.exact_len as u64 {
                    exact_credit[w] -= shape.exact_len as u64;
                    if queued_bytes(&bindings[w], EXACT_IDX) < EXACT_MAX_DEPTH {
                        let _ = sim_enqueue(
                            &mut bindings[w],
                            EXACT_QUEUE,
                            sim_item_len(EXACT_QUEUE, 30_000 + w as u16, now, shape.exact_len),
                        );
                    }
                }
            }
            if shape.nonexact_backlogged[w] {
                let target = (NONEXACT_DEPTH_FRAMES * shape.nonexact_len) as u64;
                while queued_bytes(&bindings[w], NONEXACT_IDX) < target {
                    if !sim_enqueue(
                        &mut bindings[w],
                        NONEXACT_QUEUE,
                        sim_item_len(NONEXACT_QUEUE, 40_000 + w as u16, now, shape.nonexact_len),
                    ) {
                        break;
                    }
                }
            }
        }

        // 2. Finish any in-flight batches due at `now`
        for w in 0..workers {
            if let Some(ref f) = inflight[w] {
                let due = match f {
                    InFlightBatch::NonExact { finish_ns, .. }
                    | InFlightBatch::Exact { finish_ns, .. } => *finish_ns <= now,
                };
                if due {
                    let batch = inflight[w].take().unwrap();
                    let sent = finish_worker_batch(
                        &mut bindings[w],
                        batch,
                        now,
                        &mut descs,
                        &mut recycles,
                    );
                    tx_credit[w] -= sent as i64;
                }
            }
        }

        // 3. Determine start order for this step
        match shape.mode {
            InterleaveMode::SimultaneousNonExactFirst => {
                // Non-exact workers first, then exact workers
                order.clear();
                for w in 0..workers {
                    if shape.exact_offered_gbit[w] == 0 {
                        order.push(w);
                    }
                }
                for w in 0..workers {
                    if shape.exact_offered_gbit[w] > 0 {
                        order.push(w);
                    }
                }
            }
            InterleaveMode::SimultaneousShuffled | InterleaveMode::StaggeredHold { .. } => {
                for i in (1..workers).rev() {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    order.swap(i, (rng % (i as u64 + 1)) as usize);
                }
            }
        }

        // 4. Start phase (acquire + build) across all polled idle workers BEFORE settling
        for &w in &order {
            let period = shape.poll_us[w].max(1);
            // For SimultaneousNonExactFirst with unequal periods, align phase 0 so
            // exact polls collide with non-exact polls.
            let phase = match shape.mode {
                InterleaveMode::SimultaneousNonExactFirst => 0,
                _ => (w as u64 * 7) % period,
            };
            if (step + phase) % period != 0 {
                continue;
            }
            let poll_cap = cap_per_step * period as i64;
            tx_credit[w] = (tx_credit[w] + poll_cap).min(TX_CREDIT_MAX.max(poll_cap));
            if inflight[w].is_some() || tx_credit[w] <= 0 {
                continue;
            }

            let is_exact_worker = shape.exact_offered_gbit[w] > 0;
            let pre_avail = if in_window && is_exact_worker {
                root_lease.available_for_test(now)
            } else {
                0
            };
            let pre_out = if in_window && is_exact_worker {
                root_lease.outstanding_for_test()
            } else {
                0
            };
            let pre_parks = if in_window && is_exact_worker {
                bindings[w].cos.cos_interfaces[&IFX].queues[EXACT_IDX]
                    .telemetry
                    .drop_counters
                    .root_token_starvation_parks
            } else {
                0
            };

            if let Some(batch) = start_worker_batch(&mut bindings[w], now, hold_ns) {
                inflight[w] = Some(batch);
            } else if in_window && is_exact_worker {
                let post_parks = bindings[w].cos.cos_interfaces[&IFX].queues[EXACT_IDX]
                    .telemetry
                    .drop_counters
                    .root_token_starvation_parks;
                if post_parks > pre_parks {
                    let cap = root_lease.max_total_leased();
                    let headroom = cap.saturating_sub(pre_out);
                    if pre_avail >= shape.exact_len as u64 && headroom < shape.exact_len as u64 {
                        exact_blocked_by_outstanding += 1;
                    } else if pre_avail < shape.exact_len as u64 {
                        exact_blocked_by_pool += 1;
                    }
                }
            }
        }

        if in_window {
            let cur_inflight = inflight.iter().filter(|f| f.is_some()).count();
            if cur_inflight > max_inflight_batches {
                max_inflight_batches = cur_inflight;
            }
        }

        // 5. If hold_ns == 0, finish all batches started in this step NOW
        //    (after ALL workers in this step had a chance to concurrently acquire!)
        if hold_ns == 0 {
            for w in 0..workers {
                if let Some(batch) = inflight[w].take() {
                    let sent = finish_worker_batch(
                        &mut bindings[w],
                        batch,
                        now,
                        &mut descs,
                        &mut recycles,
                    );
                    tx_credit[w] -= sent as i64;
                }
            }
        }

        // 6. Measurement window start reset (drain pools cleanly)
        if now == measure_ns {
            for w in 0..workers {
                if let Some(batch) = inflight[w].take() {
                    let _ = finish_worker_batch(
                        &mut bindings[w],
                        batch,
                        now,
                        &mut descs,
                        &mut recycles,
                    );
                }
                return_unspent_batch_root_credit(&mut bindings[w].cos, IFX);
            }
            loop {
                let g = root_lease.acquire(now, u64::MAX);
                if g == 0 {
                    break;
                }
                root_lease.consume(g);
            }
            backlog.reset_residual_surplus_budget(now);
            base_exact = bindings
                .iter()
                .map(|b| queue_sent_19073(b, EXACT_IDX))
                .sum();
            base_nonexact = bindings
                .iter()
                .map(|b| queue_sent_19073(b, NONEXACT_IDX))
                .sum();
            base_root_parks = bindings
                .iter()
                .map(|b| {
                    b.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
                        .telemetry
                        .drop_counters
                        .root_token_starvation_parks
                })
                .sum();
            last_exact_sent = base_exact;
            last_exact_progress = now;
        } else if now > measure_ns {
            let cur_exact: u64 = bindings
                .iter()
                .map(|b| queue_sent_19073(b, EXACT_IDX))
                .sum();
            let exact_queued = bindings.iter().any(|b| queued_bytes(b, EXACT_IDX) > 0);
            if cur_exact > last_exact_sent || !exact_queued {
                last_exact_sent = cur_exact;
                last_exact_progress = now;
            } else {
                longest_exact_stall_ns = longest_exact_stall_ns.max(now - last_exact_progress);
            }
        }

        now += STEP_NS;
    }

    // Drain remaining in-flight batches at window end
    for w in 0..workers {
        if let Some(batch) = inflight[w].take() {
            let _ = finish_worker_batch(&mut bindings[w], batch, end_ns, &mut descs, &mut recycles);
        }
        return_unspent_batch_root_credit(&mut bindings[w].cos, IFX);
    }

    let exact_bytes: u64 = bindings
        .iter()
        .map(|b| queue_sent_19073(b, EXACT_IDX))
        .sum::<u64>()
        - base_exact;
    let nonexact_bytes: u64 = bindings
        .iter()
        .map(|b| queue_sent_19073(b, NONEXACT_IDX))
        .sum::<u64>()
        - base_nonexact;
    let exact_root_parks: u64 = bindings
        .iter()
        .map(|b| {
            b.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
                .telemetry
                .drop_counters
                .root_token_starvation_parks
        })
        .sum::<u64>()
        - base_root_parks;

    let to_gbps = |b: u64| b as f64 * 8.0 / shape.window_ns as f64;
    ConcurrentOutcome {
        exact_gbps: to_gbps(exact_bytes),
        nonexact_gbps: to_gbps(nonexact_bytes),
        total_gbps: to_gbps(exact_bytes + nonexact_bytes),
        exact_root_parks,
        longest_exact_stall_us: longest_exact_stall_ns / 1_000,
        max_inflight_batches,
        exact_blocked_by_outstanding,
        exact_blocked_by_pool,
        root_end_outstanding: root_lease.outstanding_for_test(),
    }
}

#[test]
fn concurrent_interleaved_nonexact_batches_do_not_starve_exact_19073() {
    let default_burst = SHAPING_BYTES / 100;
    struct Case {
        shape: ConcurrentShape,
        min_exact_gbps: f64,
        min_nonexact_gbps: f64,
        max_exact_root_parks: u64,
        seeds: &'static [u64],
    }

    let mut cases: Vec<Case> = vec![
        // 16 KB simultaneous non-exact-first (1500 B BE w=1 and w=64):
        // on e82b0353d5 exact collapses to 0.62 and 0.40 Gb/s with 599-600 OUT_BLK.
        Case {
            shape: ConcurrentShape {
                label: "SIM-NE1st 16KB E=12G BE1500 w1 1us".into(),
                workers: 6,
                exact_rate_gbit: 12,
                exact_offered_gbit: vec![12, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 1,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 16_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousNonExactFirst,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 11.4,
            min_nonexact_gbps: 10.0,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        Case {
            shape: ConcurrentShape {
                label: "SIM-NE1st 16KB E=12G BE1500 w64 1us".into(),
                workers: 6,
                exact_rate_gbit: 12,
                exact_offered_gbit: vec![12, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 64,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 16_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousNonExactFirst,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 11.0,
            min_nonexact_gbps: 5.5,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        // 16 KB shuffled simultaneous race (w=64 BE):
        // on e82b0353d5 exact collapses to 3.41 Gb/s with 431 OUT_BLK.
        Case {
            shape: ConcurrentShape {
                label: "SIM-SHUF 16KB E=12G BE1500 w64 1us".into(),
                workers: 6,
                exact_rate_gbit: 12,
                exact_offered_gbit: vec![12, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 64,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 16_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousShuffled,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 11.4,
            min_nonexact_gbps: 2.5,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001, 0x1907_3003, 0x1907_3005],
        },
        // 16 KB non-exact guarantees 2G x 4 vs 16G exact:
        // on e82b0353d5 exact collapses to 0.00 Gb/s with 600 OUT_BLK.
        Case {
            shape: ConcurrentShape {
                label: "SIM-NE1st 16KB E=16G NEGuar2Gx4 1us".into(),
                workers: 5,
                exact_rate_gbit: 16,
                exact_offered_gbit: vec![16, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true],
                nonexact_guarantee_gbit: Some(2),
                nonexact_surplus_weight: 1,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 16_000,
                poll_us: vec![1; 5],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousNonExactFirst,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 11.0,
            min_nonexact_gbps: 8.0,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        // 24 KB simultaneous + staggered 3 us holds (BE w=64, 3000 B BE, NEGuar 2G x 4):
        // on e82b0353d5 exact collapses to 1.68, 2.16, and 0.97 Gb/s (384-566 OUT_BLK).
        Case {
            shape: ConcurrentShape {
                label: "HOLD-3us 24KB E=12G BE1500 w64 1us".into(),
                workers: 6,
                exact_rate_gbit: 12,
                exact_offered_gbit: vec![12, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 64,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 24_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::StaggeredHold { hold_ns: 3_000 },
                window_ns: 30_000_000,
            },
            min_exact_gbps: 11.5,
            min_nonexact_gbps: 12.0,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        Case {
            shape: ConcurrentShape {
                label: "HOLD-3us 24KB E=12G BE3000 w1 1us".into(),
                workers: 6,
                exact_rate_gbit: 12,
                exact_offered_gbit: vec![12, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 1,
                nonexact_len: 3000,
                exact_len: 1500,
                root_burst_bytes: 24_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::StaggeredHold { hold_ns: 3_000 },
                window_ns: 30_000_000,
            },
            min_exact_gbps: 11.5,
            min_nonexact_gbps: 11.0,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        Case {
            shape: ConcurrentShape {
                label: "SIM-NE1st 24KB E=16G NEGuar2Gx4 1us".into(),
                workers: 5,
                exact_rate_gbit: 16,
                exact_offered_gbit: vec![16, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true],
                nonexact_guarantee_gbit: Some(2),
                nonexact_surplus_weight: 1,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 24_000,
                poll_us: vec![1; 5],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousNonExactFirst,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 15.5,
            min_nonexact_gbps: 3.0,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        // 96 KB non-exact guarantees 2G x 4 vs 16G exact & staggered BE w=64:
        // on e82b0353d5 exact drops to 12.40 Gb/s (283 OUT_BLK) and BE drops to 7.65.
        Case {
            shape: ConcurrentShape {
                label: "SIM-NE1st 96KB E=16G NEGuar2Gx4 1us".into(),
                workers: 5,
                exact_rate_gbit: 16,
                exact_offered_gbit: vec![16, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true],
                nonexact_guarantee_gbit: Some(2),
                nonexact_surplus_weight: 1,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 96_000,
                poll_us: vec![1; 5],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousNonExactFirst,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 15.8,
            min_nonexact_gbps: 8.0,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        Case {
            shape: ConcurrentShape {
                label: "HOLD-3us 96KB E=12G BE1500 w64 1us".into(),
                workers: 6,
                exact_rate_gbit: 12,
                exact_offered_gbit: vec![12, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 64,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 96_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::StaggeredHold { hold_ns: 3_000 },
                window_ns: 30_000_000,
            },
            min_exact_gbps: 11.8,
            min_nonexact_gbps: 12.5,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        // High exact share (20G on 12 KB, 24G on 16 KB & default) + 2 exact workers on 24 KB.
        Case {
            shape: ConcurrentShape {
                label: "SIM-NE1st 12KB E=20G BE1500 w64 1us".into(),
                workers: 6,
                exact_rate_gbit: 20,
                exact_offered_gbit: vec![20, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 64,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 12_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousNonExactFirst,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 19.5,
            min_nonexact_gbps: 4.0,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        Case {
            shape: ConcurrentShape {
                label: "SIM-NE1st 16KB E=24G BE1500 w64 1us".into(),
                workers: 6,
                exact_rate_gbit: 24,
                exact_offered_gbit: vec![24, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 64,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 16_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousNonExactFirst,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 23.5,
            min_nonexact_gbps: 0.8,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        Case {
            shape: ConcurrentShape {
                label: "SIM-NE1st def E=24G BE1500 w64 1us".into(),
                workers: 6,
                exact_rate_gbit: 24,
                exact_offered_gbit: vec![24, 0, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, true, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 64,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: default_burst,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::SimultaneousNonExactFirst,
                window_ns: 30_000_000,
            },
            min_exact_gbps: 23.5,
            min_nonexact_gbps: 0.8,
            max_exact_root_parks: 5,
            seeds: &[0x1907_3001],
        },
        Case {
            shape: ConcurrentShape {
                label: "HOLD-3us 24KB 2E=20G 4BE w64 1us".into(),
                workers: 6,
                exact_rate_gbit: 20,
                exact_offered_gbit: vec![10, 10, 0, 0, 0, 0],
                nonexact_backlogged: vec![false, false, true, true, true, true],
                nonexact_guarantee_gbit: None,
                nonexact_surplus_weight: 64,
                nonexact_len: 1500,
                exact_len: 1500,
                root_burst_bytes: 24_000,
                poll_us: vec![1; 6],
                worker_tx_cap_gbit: 25,
                mode: InterleaveMode::StaggeredHold { hold_ns: 3_000 },
                window_ns: 30_000_000,
            },
            min_exact_gbps: 19.0,
            min_nonexact_gbps: 2.5,
            // 2 exact workers sharing 24 KB with 3 us hold can occasionally hit pool exhaustion (PL_BLK),
            // never OUT_BLK.
            max_exact_root_parks: 150,
            seeds: &[0x1907_3001],
        },
    ];

    for case in cases.drain(..) {
        for &seed in case.seeds {
            let o = simulate_concurrent(&case.shape, seed);
            assert!(
                o.max_inflight_batches >= 2,
                "{} (seed {seed:#x}): harness premise failed, max_inflight_batches={} < 2",
                case.shape.label,
                o.max_inflight_batches,
            );
            assert_eq!(
                o.exact_blocked_by_outstanding,
                0,
                "{} (seed {seed:#x}): exact was blocked {} times purely by concurrent outstanding credit (E={:.2}, NE={:.2}, rp={})",
                case.shape.label,
                o.exact_blocked_by_outstanding,
                o.exact_gbps,
                o.nonexact_gbps,
                o.exact_root_parks,
            );
            assert!(
                o.exact_gbps >= case.min_exact_gbps,
                "{} (seed {seed:#x}): exact {:.2} Gb/s < {:.2} Gb/s (NE={:.2}, rp={}, pl_blk={}, stall={}us)",
                case.shape.label,
                o.exact_gbps,
                case.min_exact_gbps,
                o.nonexact_gbps,
                o.exact_root_parks,
                o.exact_blocked_by_pool,
                o.longest_exact_stall_us,
            );
            assert!(
                o.nonexact_gbps >= case.min_nonexact_gbps,
                "{} (seed {seed:#x}): non-exact {:.2} Gb/s < {:.2} Gb/s (E={:.2})",
                case.shape.label,
                o.nonexact_gbps,
                case.min_nonexact_gbps,
                o.exact_gbps,
            );
            assert!(
                o.exact_root_parks <= case.max_exact_root_parks,
                "{} (seed {seed:#x}): exact root parks {} > {}",
                case.shape.label,
                o.exact_root_parks,
                case.max_exact_root_parks,
            );
            assert!(
                o.total_gbps <= SHAPING_GBIT + 0.35,
                "{} (seed {seed:#x}): total {:.2} Gb/s exceeded 25 Gb/s root shaper",
                case.shape.label,
                o.total_gbps,
            );
            assert_eq!(
                o.root_end_outstanding, 0,
                "{} (seed {seed:#x}): root lease leaked {} outstanding bytes at window end",
                case.shape.label, o.root_end_outstanding,
            );
        }
    }
}

#[test]
fn concurrent_exact_preserves_g1a_and_p1_nonexact_guarantees_19073() {
    // Regression guard against Rule 1's two failure modes under concurrent
    // in-flight batches:
    // 1. Codex P1: 3,000 B best-effort frames on a 16 KB root beside 12 Gb/s
    //    exact (Rule 1 delivered 0 bytes; #18748 e82b0353d5 starved exact to
    //    2.16 Gb/s under concurrent batches; #19073 holds BOTH exact at 12 Gb/s
    //    and best-effort >= 9.5 Gb/s).
    // 2. R4 G1a: 3 x 2 Gb/s non-exact guarantees beside an exact class
    //    configured at 25 Gb/s (offered 8 Gb/s on a 6 Gb/s worker) on 16 KB,
    //    24 KB, and 96 KB roots (Rule 1 gave guarantees 0.00 Gb/s; asymmetric
    //    acquire_exact dropped 16 KB G1a to 2.83 Gb/s; #19073 preserves both).
    let p1_shape = ConcurrentShape {
        label: "SIM-SHUF 16KB E=12G BE3000 w1 1us (P1)".into(),
        workers: 6,
        exact_rate_gbit: 12,
        exact_offered_gbit: vec![12, 0, 0, 0, 0, 0],
        nonexact_backlogged: vec![false, true, true, true, true, true],
        nonexact_guarantee_gbit: None,
        nonexact_surplus_weight: 1,
        nonexact_len: 3000,
        exact_len: 1500,
        root_burst_bytes: 16_000,
        poll_us: vec![1; 6],
        worker_tx_cap_gbit: 25,
        mode: InterleaveMode::SimultaneousShuffled,
        window_ns: 30_000_000,
    };
    for &seed in &[0x1907_3001, 0x1907_3003, 0x1907_3005] {
        let o = simulate_concurrent(&p1_shape, seed);
        assert!(o.max_inflight_batches >= 2);
        assert_eq!(o.exact_blocked_by_outstanding, 0);
        assert!(
            o.exact_gbps >= 11.5,
            "P1 16KB seed {seed:#x}: exact {:.2} < 11.5 (NE={:.2}, rp={})",
            o.exact_gbps,
            o.nonexact_gbps,
            o.exact_root_parks,
        );
        assert!(
            o.nonexact_gbps >= 9.5,
            "P1 16KB seed {seed:#x}: 3000B best-effort {:.2} < 9.5 (E={:.2})",
            o.nonexact_gbps,
            o.exact_gbps,
        );
        assert_eq!(o.root_end_outstanding, 0);
    }

    for &(burst, blabel, min_ne) in &[
        (16_000u64, "16KB", 5.0),
        (24_000, "24KB", 5.0),
        (96_000, "96KB", 5.8),
    ] {
        let g1a = ConcurrentShape {
            label: format!("SIM-SHUF {blabel} G1a E25off8/cap6 2Gx3"),
            workers: 4,
            exact_rate_gbit: 25,
            exact_offered_gbit: vec![8, 0, 0, 0],
            nonexact_backlogged: vec![false, true, true, true],
            nonexact_guarantee_gbit: Some(2),
            nonexact_surplus_weight: 1,
            nonexact_len: 1500,
            exact_len: 1500,
            root_burst_bytes: burst,
            poll_us: vec![1; 4],
            worker_tx_cap_gbit: 6,
            mode: InterleaveMode::SimultaneousShuffled,
            window_ns: 30_000_000,
        };
        for &seed in &[0x1907_3001, 0x1907_3003] {
            let o = simulate_concurrent(&g1a, seed);
            assert!(o.max_inflight_batches >= 2);
            assert_eq!(o.exact_blocked_by_outstanding, 0);
            assert!(
                o.exact_gbps >= 5.8,
                "G1a {blabel} seed {seed:#x}: exact {:.2} < 5.8",
                o.exact_gbps
            );
            assert!(
                o.nonexact_gbps >= min_ne,
                "G1a {blabel} seed {seed:#x}: non-exact guarantees {:.2} < {min_ne:.2}",
                o.nonexact_gbps
            );
            assert_eq!(o.root_end_outstanding, 0);
        }
    }
}

#[test]
fn nonexact_batch_emptying_queue_conserves_root_lease_shaping_19073() {
    // Fail-on-revert regression test for the pre-submit
    // `refresh_cos_interface_activity` bug in `build_nonexact_cos_batch_with_demand`:
    // when a non-exact batch pops the last resident items from a worker's queue,
    // `root.tokens` and `SharedCoSRootLease::outstanding` MUST remain charged
    // until `submit_cos_batch` settles the batch (not released back to
    // `available_tokens` before transmit).
    let burst = SHAPING_BYTES / 100;
    let root_lease = Arc::new(SharedCoSRootLease::new(SHAPING_BYTES, burst, 2));
    let backlog = Arc::new(SharedCoSExactBacklog::new(1));
    let exact_lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        12 * GBIT,
        (12 * GBIT) / 100,
        2,
        1,
        V8RateMode::CstructDefault,
        EqualFlowTargetPolicy::Slowest,
    ));
    let entries = vec![
        (
            EXACT_QUEUE,
            test_queue_fast_path(true, 0, None, Some(exact_lease)),
        ),
        (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
    ];
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        entries,
        None,
        Some(root_lease.clone()),
    );
    fast.get_mut(&IFX).expect("fast path").shared_exact_backlog = Some(backlog);
    let fast_path = fast.remove(&IFX).expect("fast path");
    let mut root = lab_runtime(&[12 * GBIT], burst);
    root.tokens = 0;
    root.queues[NONEXACT_IDX].config.surplus_weight = 64;
    root.shared_root_lease = Some(root_lease.clone());
    apply_cos_queue_flow_fair_promotion(&mut root, &fast_path.queue_fast_path, 1);
    let mut binding = BindingWorker::new_for_cos_drain_test(1, 1, IFX, root, fast_path);
    binding.telemetry.dbg_sendto_err = 100;

    let now = 1_000_000_000u64;
    let batch_len = 64 * FRAME as u64;
    for _ in 0..64 {
        assert!(sim_enqueue(
            &mut binding,
            NONEXACT_QUEUE,
            sim_item_len(NONEXACT_QUEUE, 40_001, now, FRAME),
        ));
    }
    assert!(prime_cos_root_for_service(&mut binding, IFX, now));
    let local_exact = republish_cos_exact_demand_if_changed(&binding.cos, binding.slot, IFX);
    let batch = build_nonexact_cos_batch_with_demand(&mut binding, IFX, now, local_exact)
        .expect("64-frame surplus batch must build");
    assert_eq!(batch.batch_bytes(), batch_len);

    // Queue is now empty, but the batch has NOT been submitted yet: root credit
    // must still be held in `root.tokens` and `root_lease.outstanding`!
    assert_eq!(
        binding.cos.cos_interfaces[&IFX].tokens, batch_len,
        "pre-submit build must NOT release in-flight root.tokens when the batch empties the queue"
    );
    assert_eq!(
        root_lease.outstanding_for_test(),
        batch_len,
        "root lease outstanding credit must stay held until post-submit settle"
    );
    assert_eq!(
        root_lease.available_for_test(now),
        burst - batch_len,
        "root lease available pool must NOT be prematurely refunded before submit"
    );

    let mut recycles = Vec::new();
    assert!(submit_cos_batch(
        &mut binding,
        IFX,
        batch,
        now,
        &mut recycles
    ));
    return_unspent_batch_root_credit(&mut binding.cos, IFX);
    assert_eq!(binding.cos.cos_interfaces[&IFX].tokens, 0);
    assert_eq!(root_lease.outstanding_for_test(), 0);
    assert_eq!(
        root_lease.available_for_test(now),
        burst - batch_len,
        "consumed bytes must remain debited from the root lease pool after submit"
    );
}

struct MtResult19073 {
    exact_bytes: u64,
    nonexact_bytes: u64,
    exact_gbps: f64,
    nonexact_gbps: f64,
    exact_root_parks: u64,
    end_outstanding: u64,
}

fn run_mt_19073(
    root_rate: u64,
    exact_rate: u64,
    root_burst: u64,
    ne_weight: u32,
    ne_len: usize,
    warmup: std::time::Duration,
    measure: std::time::Duration,
) -> MtResult19073 {
    use std::sync::Barrier;
    use std::time::Instant;

    const WORKERS: usize = 6;
    let root_lease = Arc::new(SharedCoSRootLease::new(root_rate, root_burst, WORKERS));
    let exact_lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        exact_rate,
        (exact_rate / 100).max(64 * 1024),
        WORKERS,
        WORKERS - 1,
        V8RateMode::CstructDefault,
        EqualFlowTargetPolicy::Slowest,
    ));
    let backlog = Arc::new(SharedCoSExactBacklog::new(WORKERS - 1));
    let barrier = Arc::new(Barrier::new(WORKERS));
    let start_cell = Arc::new(std::sync::OnceLock::<Instant>::new());
    let handles: Vec<_> = (0..WORKERS)
        .map(|w| {
            let root_lease = root_lease.clone();
            let exact_lease = exact_lease.clone();
            let backlog = backlog.clone();
            let barrier = barrier.clone();
            let start_cell = start_cell.clone();
            std::thread::spawn(move || {
                let entries = vec![
                    (
                        EXACT_QUEUE,
                        test_queue_fast_path(true, 0, None, Some(exact_lease)),
                    ),
                    (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
                ];
                let mut fast = test_cos_fast_interfaces(
                    IFX,
                    IFX,
                    NONEXACT_QUEUE,
                    entries,
                    None,
                    Some(root_lease.clone()),
                );
                fast.get_mut(&IFX).expect("fast path").shared_exact_backlog = Some(backlog);
                let fast_path = fast.remove(&IFX).expect("fast path");
                let mut root = lab_runtime(&[exact_rate], root_burst);
                root.shaping_rate_bytes = root_rate;
                root.tokens = 0;
                root.queues[EXACT_IDX].config.buffer_bytes = (exact_rate / 100).max(64 * 1024);
                root.queues[NONEXACT_IDX].config.transmit_rate_bytes = root_rate;
                root.queues[NONEXACT_IDX].config.buffer_bytes = (root_rate / 100).max(256 * 1024);
                root.queues[NONEXACT_IDX].config.surplus_weight = ne_weight;
                root.shared_root_lease = Some(root_lease.clone());
                apply_cos_queue_flow_fair_promotion(
                    &mut root,
                    &fast_path.queue_fast_path,
                    w as u32,
                );
                let mut binding =
                    BindingWorker::new_for_cos_drain_test(w as u32, w as u32, IFX, root, fast_path);
                binding.telemetry.dbg_sendto_err = 100;
                let mut descs = Vec::new();
                let mut recycles = Vec::new();
                barrier.wait();
                let t0 = *start_cell.get_or_init(Instant::now);
                let mut measured_start = false;
                let mut base_e = 0u64;
                let mut base_ne = 0u64;
                let mut base_rp = 0u64;
                let total_dur = warmup + measure;
                loop {
                    let elapsed = t0.elapsed();
                    if elapsed >= total_dur {
                        break;
                    }
                    if !measured_start && elapsed >= warmup {
                        measured_start = true;
                        base_e = queue_sent_19073(&binding, EXACT_IDX);
                        base_ne = queue_sent_19073(&binding, NONEXACT_IDX);
                        base_rp = binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
                            .telemetry
                            .drop_counters
                            .root_token_starvation_parks;
                    }
                    let now = 1_000_000_000 + elapsed.as_nanos() as u64;
                    if w == 0 {
                        while queued_bytes(&binding, EXACT_IDX) < 48 * FRAME as u64 {
                            if !sim_enqueue(
                                &mut binding,
                                EXACT_QUEUE,
                                sim_item(EXACT_QUEUE, 30_000, now),
                            ) {
                                break;
                            }
                        }
                    } else {
                        while queued_bytes(&binding, NONEXACT_IDX) < 64 * ne_len as u64 {
                            if !sim_enqueue(
                                &mut binding,
                                NONEXACT_QUEUE,
                                sim_item_len(NONEXACT_QUEUE, 40_000 + w as u16, now, ne_len),
                            ) {
                                break;
                            }
                        }
                    }
                    let _ = drain_shaped_tx(&mut binding, now, &mut recycles);
                    complete_tx_19073(&mut binding, &mut descs, &mut recycles);
                }
                let end_e = queue_sent_19073(&binding, EXACT_IDX);
                let end_ne = queue_sent_19073(&binding, NONEXACT_IDX);
                let e_sent = if measured_start { end_e - base_e } else { 0 };
                let ne_sent = if measured_start { end_ne - base_ne } else { 0 };
                let rp = if measured_start {
                    binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
                        .telemetry
                        .drop_counters
                        .root_token_starvation_parks
                        - base_rp
                } else {
                    0
                };
                (e_sent, ne_sent, rp)
            })
        })
        .collect();
    let (exact_bytes, nonexact_bytes, exact_root_parks) = handles
        .into_iter()
        .map(|h| h.join().expect("mt worker"))
        .fold((0u64, 0u64, 0u64), |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2));
    let secs = measure.as_secs_f64();
    MtResult19073 {
        exact_bytes,
        nonexact_bytes,
        exact_gbps: exact_bytes as f64 * 8.0 / (secs * 1e9),
        nonexact_gbps: nonexact_bytes as f64 * 8.0 / (secs * 1e9),
        exact_root_parks,
        end_outstanding: root_lease.outstanding_for_test(),
    }
}

#[test]
fn concurrent_real_threads_protect_exact_and_conserve_root_19073() {
    // Preemption-safe real 6-thread concurrency check for default CI runs:
    // asserts liveness (both exact and non-exact progress concurrently), zero
    // leaked outstanding credit, and strict root-shaper conservation (including
    // the w=64 queue-emptying shape that previously bypassed to ~320 Gb/s)
    // without wall-clock throughput floors or park ceilings that can flake
    // under parallel `cargo test` CPU oversubscription. Full 25 Gb/s wall-clock
    // throughput and park-count bounds live in the ignored stress test below.
    use std::time::Duration;

    let (root_rate, exact_rate) = if cfg!(debug_assertions) {
        (GBIT, (GBIT * 12) / 25) // 1 Gb/s root, 480 Mb/s exact
    } else {
        (SHAPING_BYTES, 12 * GBIT) // 25 Gb/s root, 12 Gb/s exact
    };
    let root_gbps = root_rate as f64 * 8.0 / 1e9;
    let warmup = Duration::from_millis(20);
    let measure = Duration::from_millis(100);
    let def = (root_rate / 100).max(512 * 1024);

    for (label, burst, ne_weight, ne_len) in [
        ("MT 16KB BE3000 w1", 16_000u64, 1u32, 3000usize),
        ("MT 16KB BE1500 w1", 16_000, 1, 1500),
        ("MT def BE1500 w64", def, 64, 1500),
    ] {
        let r = run_mt_19073(
            root_rate, exact_rate, burst, ne_weight, ne_len, warmup, measure,
        );
        assert!(
            r.exact_bytes > 0,
            "{label}: exact worker made zero progress under 6-thread contention"
        );
        assert!(
            r.nonexact_bytes > 0,
            "{label}: non-exact workers made zero progress under 6-thread contention"
        );
        assert!(
            r.exact_gbps + r.nonexact_gbps <= root_gbps * 1.15,
            "{label}: total {:.2} Gb/s exceeded {:.2} Gb/s root shaper (E={:.2}, NE={:.2})",
            r.exact_gbps + r.nonexact_gbps,
            root_gbps,
            r.exact_gbps,
            r.nonexact_gbps,
        );
        assert_eq!(
            r.end_outstanding, 0,
            "{label}: root lease leaked {} outstanding bytes",
            r.end_outstanding,
        );
    }
}

#[test]
#[ignore = "MEASUREMENT: wall-clock 6-thread stress; run explicitly in a runner VM"]
fn concurrent_real_threads_25g_stress_19073() {
    use std::time::Duration;

    let root_rate = SHAPING_BYTES;
    let exact_rate = 12 * GBIT;
    let root_gbps = root_rate as f64 * 8.0 / 1e9;
    let exact_target_gbps = exact_rate as f64 * 8.0 / 1e9;
    let warmup = Duration::from_millis(50);
    let measure = Duration::from_millis(200);

    // 1. 16 KB + 3,000 B best-effort: collapses to 4.92/12 Gb/s (4,158 parks) on e82b0353d5.
    let r_be3000 = run_mt_19073(root_rate, exact_rate, 16_000, 1, 3000, warmup, measure);
    assert!(
        r_be3000.exact_gbps >= exact_target_gbps * 0.80,
        "MT 16KB BE3000: exact {:.2} Gb/s < {:.2} (NE={:.2}, rp={})",
        r_be3000.exact_gbps,
        exact_target_gbps * 0.80,
        r_be3000.nonexact_gbps,
        r_be3000.exact_root_parks,
    );
    assert!(
        r_be3000.exact_root_parks <= 50,
        "MT 16KB BE3000: exact root parks {} > 50 (E={:.2}, NE={:.2})",
        r_be3000.exact_root_parks,
        r_be3000.exact_gbps,
        r_be3000.nonexact_gbps,
    );
    assert!(
        r_be3000.exact_gbps + r_be3000.nonexact_gbps <= root_gbps * 1.08,
        "MT 16KB BE3000: total {:.2} Gb/s exceeded {:.2} Gb/s root shaper",
        r_be3000.exact_gbps + r_be3000.nonexact_gbps,
        root_gbps,
    );
    assert_eq!(r_be3000.end_outstanding, 0);

    // 2. 16 KB + 1,500 B best-effort w=1: exact stays at rate and best-effort
    //    does not regress below #18748.
    let r_be1500 = run_mt_19073(root_rate, exact_rate, 16_000, 1, 1500, warmup, measure);
    assert!(
        r_be1500.exact_gbps >= exact_target_gbps * 0.80,
        "MT 16KB BE1500 w1: exact {:.2} Gb/s < {:.2} (NE={:.2}, rp={})",
        r_be1500.exact_gbps,
        exact_target_gbps * 0.80,
        r_be1500.nonexact_gbps,
        r_be1500.exact_root_parks,
    );
    assert!(
        r_be1500.nonexact_gbps >= root_gbps * 0.24,
        "MT 16KB BE1500 w1: best-effort {:.2} Gb/s regressed below {:.2} (E={:.2})",
        r_be1500.nonexact_gbps,
        root_gbps * 0.24,
        r_be1500.exact_gbps,
    );
    assert!(
        r_be1500.exact_gbps + r_be1500.nonexact_gbps <= root_gbps * 1.08,
        "MT 16KB BE1500 w1: total {:.2} Gb/s exceeded {:.2} Gb/s root shaper",
        r_be1500.exact_gbps + r_be1500.nonexact_gbps,
        root_gbps,
    );
    assert_eq!(r_be1500.end_outstanding, 0);

    // 3. Default burst + 64-frame best-effort batches emptying the queue:
    //    pins the pre-submit activity-refresh fix so aggregate rate stays
    //    bounded by the 25 Gb/s root shaper (previously bypassed to ~320 Gb/s).
    let def = SHAPING_BYTES / 100;
    let r_def_w64 = run_mt_19073(root_rate, exact_rate, def, 64, 1500, warmup, measure);
    assert!(
        r_def_w64.exact_gbps >= exact_target_gbps * 0.80,
        "MT def BE1500 w64: exact {:.2} Gb/s < {:.2} (NE={:.2}, rp={})",
        r_def_w64.exact_gbps,
        exact_target_gbps * 0.80,
        r_def_w64.nonexact_gbps,
        r_def_w64.exact_root_parks,
    );
    assert!(
        r_def_w64.exact_gbps + r_def_w64.nonexact_gbps <= root_gbps * 1.15,
        "MT def BE1500 w64: total {:.2} Gb/s exceeded {:.2} Gb/s root shaper (E={:.2}, NE={:.2})",
        r_def_w64.exact_gbps + r_def_w64.nonexact_gbps,
        root_gbps,
        r_def_w64.exact_gbps,
        r_def_w64.nonexact_gbps,
    );
    assert_eq!(r_def_w64.end_outstanding, 0);
}
