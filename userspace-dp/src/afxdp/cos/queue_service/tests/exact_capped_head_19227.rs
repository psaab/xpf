//! #19227: CoS exact selectors (`selectors.rs` legacy RR, `waterfill.rs`
//! Phase 1 and Phase 2) previously budgeted the UNCAPPED MQFQ head
//! (`cos_queue_front`), while both exact flow-fair drains pop the CAP-AWARE
//! head (`cos_queue_peek_min_bucket(queue, compute_drain_target_bps(queue))`).
//!
//! When an over-target small-packet flow (64 B, earliest finish) sits beside
//! an under-target large-packet flow (1500 B) and
//! `len(uncapped) <= queue.hot.tokens < len(capped)`:
//! 1. The selector admitted the exact queue without parking and passed
//!    `secondary_budget < len(capped)` to the drain.
//! 2. The exact drain broke with an empty scratch and returned
//!    `ExactCoSScratchBuild::Ready`.
//! 3. `service.rs` woke TX, stamped spurious `TxRetryReason::NoFreeTxFrame`,
//!    and returned `ExactServiceOutcome::NoProgress` (and `service_prepared.rs`
//!    likewise returned `NoProgress`).
//! 4. `service_exact_guarantee_queue_direct_with_info` mapped `NoProgress` to
//!    `Some(None)`, so `drain_primed_cos_root` returned `Serviced(None)` and
//!    skipped the non-exact fallback until exact tokens accumulated to 1500 B.

use super::cos_drain_sim::*;
use super::*;
use crate::afxdp::cos::builders::build_cos_interface_runtime;
use crate::afxdp::cos::queue_ops::cos_exact_queue_demands_reservation;
use crate::afxdp::types::CoSInterfaceConfig;

const EXACT_IDX: usize = 0;
const BE_IDX: usize = 1;
const EXACT_QUEUE_ID: u8 = EXACT_QUEUE_IDS[0];

fn one_worker_exact_and_be_root(
    shaping_bytes: u64,
    root_burst: u64,
    exact_rate_bytes: u64,
    exact_buffer_bytes: u64,
    policy: CoSOversubscriptionPolicy,
    guarantee_fraction: f64,
) -> (BindingWorker, Arc<SharedCoSQueueLease>) {
    let root_lease = Arc::new(SharedCoSRootLease::new(shaping_bytes, root_burst, 1));
    let exact_lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        exact_rate_bytes,
        exact_buffer_bytes,
        1,
        0,
        V8RateMode::CstructDefault,
        EqualFlowTargetPolicy::Slowest,
    ));
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![
            (
                EXACT_QUEUE_ID,
                test_queue_fast_path(true, 0, None, Some(exact_lease.clone())),
            ),
            (NONEXACT_QUEUE, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        Some(root_lease.clone()),
    );
    let fast = fast.remove(&IFX).expect("fast path");
    let mut exact_cfg = queue_config(EXACT_QUEUE_ID, exact_rate_bytes, true);
    exact_cfg.buffer_bytes = exact_buffer_bytes;
    let be_cfg = queue_config(NONEXACT_QUEUE, shaping_bytes, false);
    let mut root = build_cos_interface_runtime(
        &CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: shaping_bytes,
            burst_bytes: root_burst,
            default_queue: NONEXACT_QUEUE,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            inet_precedence_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            inet_precedence_queue_by_prec: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![exact_cfg, be_cfg],
            oversubscription_policy: policy,
            oversubscription_guarantee_fraction: guarantee_fraction,
            priority_low_min_share_bytes: 0,
        },
        0,
    );
    root.shared_root_lease = Some(root_lease);
    apply_cos_queue_flow_fair_promotion(&mut root, &fast.queue_fast_path, 0);
    (
        BindingWorker::new_for_cos_drain_test(0, 0, IFX, root, fast),
        exact_lease,
    )
}

/// Find a second source port that hashes to a distinct MQFQ flow bucket from
/// `port_a` under `queue`'s random OS-seeded `flow_hash_seed`.
fn distinct_port_for_queue(queue: &CoSQueueRuntime, queue_id: u8, port_a: u16) -> u16 {
    let seed = queue
        .flow_fair_state
        .as_ref()
        .expect("flow_fair queue")
        .flow_hash_seed;
    let dst_port = 5200 + u16::from(queue_id);
    let bucket_a = cos_flow_bucket_index(seed, Some(&test_session_key(port_a, dst_port)));
    let mut port_b = port_a.wrapping_add(1);
    loop {
        let bucket_b = cos_flow_bucket_index(seed, Some(&test_session_key(port_b, dst_port)));
        if bucket_b != bucket_a {
            return port_b;
        }
        port_b = port_b.wrapping_add(1);
    }
}

/// Acceptance test for #19227: one low-rate exact class (64 B over-target flow
/// + 1500 B under-target flow) and one backlogged best-effort class on the
/// same shaped root, exercised under both `Proportional` (legacy RR) and
/// `GuaranteeRate` (waterfill Phase 1).
///
/// Property: once flow B (1500 B) joins beside over-target flow A (64 B):
/// - best-effort keeps receiving continuous service (no multi-ms suppression),
/// - the exact queue parks on `ParkReason::QueueTokenStarvation`,
/// - `TxRetryReason::NoFreeTxFrame` is NEVER recorded, and
/// - flow B is actually served.
#[test]
fn exact_capped_head_larger_than_uncapped_keeps_best_effort_served_19227() {
    const SHAPING: u64 = GBIT;
    const EXACT_RATE: u64 = 2_000_000 / 8; // 2 Mb/s = 250_000 B/s (1500 B takes 6 ms)
    const EXACT_BURST: u64 = 64 * 1024;
    const A_LEN: usize = 64;
    const B_LEN: usize = FRAME;
    const BE_LEN: usize = 1_400; // distinct from A_LEN and B_LEN for unambiguous accounting

    for (label, policy, frac) in [
        ("proportional", CoSOversubscriptionPolicy::Proportional, 0.0),
        (
            "waterfill-phase1",
            CoSOversubscriptionPolicy::GuaranteeRate,
            1.0,
        ),
    ] {
        let (mut binding, exact_lease) =
            one_worker_exact_and_be_root(SHAPING, 96_000, EXACT_RATE, EXACT_BURST, policy, frac);
        let port_a = 41_001u16;
        let port_b = distinct_port_for_queue(
            &binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX],
            EXACT_QUEUE_ID,
            port_a,
        );
        let port_be = 42_001u16;

        let start = 2_000_000_000u64;
        let b_joins = start + 15_000_000;
        let end = b_joins + 30_000_000;
        // Drain the lease's initial burst so the exact class paces strictly at
        // `EXACT_RATE` from `start` without a giant burst spike.
        let _ = exact_lease.acquire_v8_with_room(0, start, u64::MAX);
        {
            let q = &mut binding
                .cos
                .cos_interfaces
                .get_mut(&IFX)
                .expect("root")
                .queues[EXACT_IDX];
            q.hot.tokens = 0;
            q.hot.last_refill_ns = start;
        }

        let mut descs: Vec<crate::xsk_ffi::XdpDesc> = Vec::new();
        let mut recycles = Vec::new();
        let mut b_sent = 0u64;
        let mut be_sent_after = 0u64;
        let mut last_be_send = b_joins;
        let mut longest_be_gap = 0u64;
        let mut premise: Option<(u16, u64, u64, u64, u64)> = None;
        let mut parks_before_b = 0u64;
        let mut now = start;

        while now < end {
            // Keep flow A (64 B) continuously backlogged above the exact burst
            // so its bucket never drains to empty (which would reset its EWMA).
            while queued_bytes(&binding, EXACT_IDX) < 128 * A_LEN as u64 {
                let item = sim_item_len(EXACT_QUEUE_ID, port_a, now, A_LEN);
                if !sim_enqueue(&mut binding, EXACT_QUEUE_ID, item) {
                    break;
                }
            }
            // Once B joins, enqueue a steady backlog of 1500 B packets on flow B
            // and keep best-effort backlogged on queue 1.
            if now >= b_joins {
                if premise.is_none() {
                    for _ in 0..16 {
                        let item = sim_item_len(EXACT_QUEUE_ID, port_b, now, B_LEN);
                        if !sim_enqueue(&mut binding, EXACT_QUEUE_ID, item) {
                            break;
                        }
                    }
                    // Clear any prior retry status and snapshot parks before the
                    // measurement window starts.
                    binding
                        .live
                        .last_tx_retry_status
                        .store(0, std::sync::atomic::Ordering::Relaxed);
                    let queue = &binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX];
                    parks_before_b = queue.telemetry.drop_counters.queue_token_starvation_parks;
                    let ff = queue
                        .flow_fair_state
                        .as_ref()
                        .expect("premise: exact queue is flow-fair");
                    let target = super::super::drain::compute_drain_target_bps(queue);
                    let uncapped_len = cos_queue_front(queue).map(cos_item_len).unwrap_or(0);
                    let capped_len = cos_queue_peek_min_bucket(queue, target)
                        .map(|(_, item)| cos_item_len(item))
                        .unwrap_or(0);
                    let max_observed = ff
                        .flow_bucket_observed_bps
                        .iter()
                        .copied()
                        .max()
                        .unwrap_or(0);
                    premise = Some((
                        ff.active_flow_buckets,
                        max_observed,
                        target,
                        uncapped_len,
                        capped_len,
                    ));
                }
                while queued_bytes(&binding, BE_IDX) < 16 * BE_LEN as u64 {
                    let item = sim_item_len(NONEXACT_QUEUE, port_be, now, BE_LEN);
                    if !sim_enqueue(&mut binding, NONEXACT_QUEUE, item) {
                        break;
                    }
                }
            }

            for _ in 0..8 {
                let _ = drain_shaped_tx(&mut binding, now, &mut recycles);
                descs.clear();
                binding.xsk.tx.take_submitted_for_test(&mut descs);
                let sent_now: u64 = descs.iter().map(|d| u64::from(d.len)).sum();
                for desc in &descs {
                    if now >= b_joins {
                        if desc.len as usize == B_LEN {
                            b_sent += u64::from(desc.len);
                        } else if desc.len as usize == BE_LEN {
                            be_sent_after += u64::from(desc.len);
                            last_be_send = now;
                        }
                    }
                    binding.xsk.device.push_comp_for_test(desc.addr);
                }
                let _ = crate::afxdp::tx::reap_tx_completions(&mut binding, &mut recycles);
                recycles.clear();
                if sent_now == 0 {
                    break;
                }
            }
            if now >= b_joins {
                longest_be_gap = longest_be_gap.max(now - last_be_send);
            }
            now += 10_000; // 10 us steps
        }

        let (buckets, observed, target, uncapped_len, capped_len) = premise.expect("B joined");
        let queue = &binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX];
        let queue_parks = queue
            .telemetry
            .drop_counters
            .queue_token_starvation_parks
            .saturating_sub(parks_before_b);
        let retry_raw = binding
            .live
            .last_tx_retry_status
            .load(std::sync::atomic::Ordering::Relaxed);
        let retry_reason = TxRetryReason::from_u8(retry_raw);
        let summary = format!(
            "[{label}] buckets={buckets}, observed={observed} b/s, target={target} b/s, \
             uncapped_len={uncapped_len}, capped_len={capped_len}, b_sent={b_sent}, \
             be_sent_after={be_sent_after}, longest_be_gap_us={}, queue_parks={queue_parks}, \
             retry_reason={retry_reason:?}",
            longest_be_gap / 1_000,
        );

        assert!(buckets >= 2, "premise: 2 active exact buckets; {summary}");
        assert!(
            observed > target,
            "premise: flow A over per-bucket target; {summary}"
        );
        assert_eq!(
            uncapped_len, A_LEN as u64,
            "premise: uncapped head is 64 B flow A; {summary}"
        );
        assert_eq!(
            capped_len, B_LEN as u64,
            "premise: capped head is 1500 B flow B; {summary}"
        );
        assert!(
            longest_be_gap <= 1_000_000,
            "best-effort was suppressed for {} us while exact tokens refilled to 1500 B; {summary}",
            longest_be_gap / 1_000
        );
        assert!(
            be_sent_after > 1_000_000,
            "best-effort must sustain service beside low-rate exact class; {summary}"
        );
        assert!(
            queue_parks > 0,
            "exact class must park on QueueTokenStarvation when tokens < 1500 B; {summary}"
        );
        assert_ne!(
            retry_reason,
            Some(TxRetryReason::NoFreeTxFrame),
            "must never stamp spurious NoFreeTxFrame when free TX frames exist; {summary}"
        );
        assert!(b_sent > 0, "under-target flow B must be served; {summary}");
    }
}

/// Build a two-exact-queue (`q0` lower rate, `q1` higher rate) + best-effort
/// `GuaranteeRate` root so Phase 1 breaks on `q0`'s `phase1_cost` BEFORE ever
/// visiting `q1`, leaving `q1` unparked for Phase 2 (`waterfill.rs:525`) to
/// visit first in its descending walk.
fn two_exact_waterfill_phase2_root(q0_rate_bytes: u64, q1_rate_bytes: u64) -> BindingWorker {
    let q0_id = EXACT_QUEUE_IDS[0];
    let q1_id = EXACT_QUEUE_IDS[1];
    let root_lease = Arc::new(SharedCoSRootLease::new(GBIT, 96_000, 1));
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![
            (q0_id, test_queue_fast_path(false, 0, None, None)),
            (q1_id, test_queue_fast_path(false, 0, None, None)),
            (NONEXACT_QUEUE, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        Some(root_lease.clone()),
    );
    let fast = fast.remove(&IFX).expect("fast path");
    let mut q0_cfg = queue_config(q0_id, q0_rate_bytes, true);
    q0_cfg.buffer_bytes = 64 * 1024;
    let mut q1_cfg = queue_config(q1_id, q1_rate_bytes, true);
    q1_cfg.buffer_bytes = 64 * 1024;
    let be_cfg = queue_config(NONEXACT_QUEUE, GBIT, false);
    let mut root = build_cos_interface_runtime(
        &CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: GBIT,
            burst_bytes: 96_000,
            default_queue: NONEXACT_QUEUE,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            inet_precedence_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            inet_precedence_queue_by_prec: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![q0_cfg, q1_cfg, be_cfg],
            oversubscription_policy: CoSOversubscriptionPolicy::GuaranteeRate,
            oversubscription_guarantee_fraction: 0.001,
            priority_low_min_share_bytes: 0,
        },
        0,
    );
    root.shared_root_lease = Some(root_lease);
    apply_cos_queue_flow_fair_promotion(&mut root, &fast.queue_fast_path, 0);
    BindingWorker::new_for_cos_drain_test(0, 0, IFX, root, fast)
}

/// Regression pin for `waterfill_phase2_select` (`waterfill.rs:525`):
/// Two exact queues (`q0` at 50 MB/s, `q1` at 100 MB/s) where `q0` has
/// abundant tokens and breaks the Phase-1 budget (`phase1_cost = 10_000 B >
/// pass1 = 1500 B`) before Phase 1 ever visits `q1`. Phase 2's descending
/// walk therefore visits `q1` FIRST, unparked and unvisited by Phase 1:
///
/// - Subcase A (`uncapped 64 B <= tokens 500 < capped 1500 B`): Phase 2 must
///   price the 1500 B capped head, skip `q1` without admitting or parking it,
///   and serve `q0` on the same drain pass without stamping `NoFreeTxFrame`.
/// - Subcase B (`capped 400 B <= tokens 500 < uncapped 1500 B`): Phase 2 must
///   price the 400 B capped head and admit + transmit `q1`'s under-target
///   400 B packet instead of skipping `q1` behind its 1500 B over-target head.
///
/// Reverting `waterfill.rs:525` alone (keeping `waterfill.rs:280` fixed) fails
/// BOTH subcases.
#[test]
fn waterfill_phase2_exact_selector_uses_capped_head_19227() {
    const Q0_IDX: usize = 0;
    const Q1_IDX: usize = 1;
    let q0_id = EXACT_QUEUE_IDS[0];
    let q1_id = EXACT_QUEUE_IDS[1];
    let now = 2_000_000_000u64;

    // Subcase A: uncapped over-target 64 B <= tokens (500) < capped under-target 1500 B.
    {
        let mut binding = two_exact_waterfill_phase2_root(50_000_000, 100_000_000);
        let port_a = 43_001u16;
        let port_b = distinct_port_for_queue(
            &binding.cos.cos_interfaces[&IFX].queues[Q1_IDX],
            q1_id,
            port_a,
        );
        assert!(sim_enqueue(
            &mut binding,
            q0_id,
            sim_item_len(q0_id, 43_100, now, FRAME),
        ));
        assert!(sim_enqueue(
            &mut binding,
            q1_id,
            sim_item_len(q1_id, port_a, now, 64),
        ));
        assert!(sim_enqueue(
            &mut binding,
            q1_id,
            sim_item_len(q1_id, port_b, now, FRAME),
        ));
        assert!(sim_enqueue(
            &mut binding,
            NONEXACT_QUEUE,
            sim_item_len(NONEXACT_QUEUE, 44_001, now, 1_400),
        ));

        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            assert_eq!(root.exact_queues_by_rate_ascending, vec![Q0_IDX, Q1_IDX]);
            root.waterfill_epoch_start_ns = now;
            root.waterfill_pass1_remaining_bytes = COS_GUARANTEE_QUANTUM_MIN_BYTES;
            root.queues[Q0_IDX].hot.tokens = 64 * 1024;
            root.queues[Q0_IDX].hot.last_refill_ns = now;
            let q1 = &mut root.queues[Q1_IDX];
            q1.hot.tokens = 500; // 64 <= 500 < 1500
            q1.hot.last_refill_ns = now;
            let seed = q1.flow_fair_state.as_ref().expect("ff").flow_hash_seed;
            let dst = 5200 + u16::from(q1_id);
            let bucket_a = cos_flow_bucket_index(seed, Some(&test_session_key(port_a, dst)));
            let bucket_b = cos_flow_bucket_index(seed, Some(&test_session_key(port_b, dst)));
            let target = super::super::drain::compute_drain_target_bps(q1);
            let ff = q1.flow_fair_state.as_mut().expect("ff");
            ff.flow_bucket_observed_bps[bucket_a] = target.saturating_add(1_000_000);
            ff.flow_bucket_observed_bps[bucket_b] = 0;
            assert_eq!(cos_queue_front(q1).map(cos_item_len), Some(64));
            assert_eq!(
                cos_queue_peek_min_bucket(q1, target).map(|(_, it)| cos_item_len(it)),
                Some(FRAME as u64)
            );
        }

        let mut recycles = Vec::new();
        let drained = drain_shaped_tx(&mut binding, now, &mut recycles)
            .expect("#19227 subcase A: Phase-2 skip on q1 capped head must serve q0");
        assert_eq!(
            drained.queue_idx, Q0_IDX,
            "Phase 2 must skip q1 (tokens 500 < capped 1500 B) and serve q0"
        );
        let root = &binding.cos.cos_interfaces[&IFX];
        assert_eq!(
            root.waterfill_phase1_budget_breaks, 1,
            "premise: Phase 1 broke on q0 before reaching q1"
        );
        let q1 = &root.queues[Q1_IDX];
        assert!(
            !q1.hot.parked,
            "premise: Phase 1 never visited/parked q1 (only Phase 2 visited q1)"
        );
        assert_eq!(
            q1.telemetry.waterfill_counters.eligible_visits, 1,
            "premise: q1 must be visited exclusively by Phase 2 (1 visit, 0 in Phase 1)"
        );
        assert_eq!(
            q1.telemetry.waterfill_counters.phase2_admissions, 0,
            "Phase 2 must not admit q1 when capped head (1500 B) exceeds tokens (500)"
        );
        assert_eq!(
            root.queues[Q0_IDX]
                .telemetry
                .waterfill_counters
                .phase2_admissions,
            1,
            "Phase 2 must advance past q1 and admit q0"
        );
        assert_eq!(
            TxRetryReason::from_u8(
                binding
                    .live
                    .last_tx_retry_status
                    .load(std::sync::atomic::Ordering::Relaxed)
            ),
            None,
            "Phase-2 capped-head skip must not stamp spurious NoFreeTxFrame"
        );
    }

    // Subcase B: capped under-target 400 B <= tokens (500) < uncapped over-target 1500 B.
    {
        let mut binding = two_exact_waterfill_phase2_root(50_000_000, 100_000_000);
        let port_a = 43_201u16;
        let port_b = distinct_port_for_queue(
            &binding.cos.cos_interfaces[&IFX].queues[Q1_IDX],
            q1_id,
            port_a,
        );
        assert!(sim_enqueue(
            &mut binding,
            q0_id,
            sim_item_len(q0_id, 43_300, now, FRAME),
        ));
        // Enqueue flow A (1500 B) first, then flow B (400 B), then adjust
        // head-finish so over-target flow A has the earlier uncapped finish
        // while under-target flow B is the 400 B capped head.
        assert!(sim_enqueue(
            &mut binding,
            q1_id,
            sim_item_len(q1_id, port_a, now, FRAME),
        ));
        assert!(sim_enqueue(
            &mut binding,
            q1_id,
            sim_item_len(q1_id, port_b, now, 400),
        ));

        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            assert_eq!(root.exact_queues_by_rate_ascending, vec![Q0_IDX, Q1_IDX]);
            root.waterfill_epoch_start_ns = now;
            root.waterfill_pass1_remaining_bytes = COS_GUARANTEE_QUANTUM_MIN_BYTES;
            root.queues[Q0_IDX].hot.tokens = 64 * 1024;
            root.queues[Q0_IDX].hot.last_refill_ns = now;
            let q1 = &mut root.queues[Q1_IDX];
            q1.hot.tokens = 500; // 400 <= 500 < 1500
            q1.hot.last_refill_ns = now;
            let seed = q1.flow_fair_state.as_ref().expect("ff").flow_hash_seed;
            let dst = 5200 + u16::from(q1_id);
            let bucket_a = cos_flow_bucket_index(seed, Some(&test_session_key(port_a, dst)));
            let bucket_b = cos_flow_bucket_index(seed, Some(&test_session_key(port_b, dst)));
            let target = super::super::drain::compute_drain_target_bps(q1);
            let ff = q1.flow_fair_state.as_mut().expect("ff");
            // Ensure flow A (1500 B) is strictly the uncapped min-finish head
            // and over-target, while flow B (400 B) is under-target.
            ff.flow_bucket_head_finish_bytes[bucket_a] = 1_500;
            ff.flow_bucket_head_finish_bytes[bucket_b] = 2_000;
            ff.flow_bucket_observed_bps[bucket_a] = target.saturating_add(1_000_000);
            ff.flow_bucket_observed_bps[bucket_b] = 0;
            assert_eq!(cos_queue_front(q1).map(cos_item_len), Some(FRAME as u64));
            assert_eq!(
                cos_queue_peek_min_bucket(q1, target).map(|(_, it)| cos_item_len(it)),
                Some(400)
            );
        }

        let mut recycles = Vec::new();
        let drained = drain_shaped_tx(&mut binding, now, &mut recycles)
            .expect("#19227 subcase B: Phase 2 must admit q1 on its 400 B capped head");
        assert_eq!(
            drained.queue_idx, Q1_IDX,
            "Phase 2 must select q1 (capped 400 B <= tokens 500) rather than skipping on uncapped 1500 B"
        );
        let mut descs = Vec::new();
        binding.xsk.tx.take_submitted_for_test(&mut descs);
        assert_eq!(descs.len(), 1);
        assert_eq!(
            descs[0].len, 400,
            "submitted frame must be q1's 400 B capped head"
        );
        let root = &binding.cos.cos_interfaces[&IFX];
        assert_eq!(
            root.waterfill_phase1_budget_breaks, 1,
            "premise: Phase 1 broke on q0 before reaching q1"
        );
        let q1 = &root.queues[Q1_IDX];
        assert!(!q1.hot.parked, "premise: Phase 1 never visited/parked q1");
        assert_eq!(
            q1.telemetry.waterfill_counters.eligible_visits, 1,
            "premise: q1 must be visited exclusively by Phase 2"
        );
        assert_eq!(
            q1.telemetry.waterfill_counters.phase2_admissions, 1,
            "Phase 2 must admit q1 on its 400 B capped head"
        );
    }
}

/// Mixed Local/Prepared exact queue head-agreement pin (exact-path mirror of
/// #15187): over-target Local flow A (64 B, earliest finish) beside under-target
/// Prepared flow B (1500 B). All three exact selectors must choose
/// `ExactCoSQueueKind::Prepared` from the capped head so the exact drain
/// succeeds instead of breaking on arm mismatch with spurious `NoFreeTxFrame`.
#[test]
fn exact_selector_mixed_local_prepared_capped_head_19227() {
    for (label, policy, frac, pass1_budget) in [
        (
            "proportional",
            CoSOversubscriptionPolicy::Proportional,
            0.0,
            0u64,
        ),
        (
            "waterfill-phase1",
            CoSOversubscriptionPolicy::GuaranteeRate,
            1.0,
            100_000u64,
        ),
        (
            "waterfill-phase2",
            CoSOversubscriptionPolicy::GuaranteeRate,
            0.001,
            COS_GUARANTEE_QUANTUM_MIN_BYTES,
        ),
    ] {
        let exact_rate = 100_000_000u64;
        let (mut binding, _exact_lease) =
            one_worker_exact_and_be_root(GBIT, 96_000, exact_rate, 64 * 1024, policy, frac);
        let now = 2_000_000_000u64;
        let port_a = 45_001u16;
        let port_b = distinct_port_for_queue(
            &binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX],
            EXACT_QUEUE_ID,
            port_a,
        );
        let prepared_offset = binding
            .tx_pipeline
            .free_tx_frames
            .pop_front()
            .expect("free frame for prepared item");
        let dst = 5200 + u16::from(EXACT_QUEUE_ID);
        let prepared_item = CoSPendingTxItem::Prepared(PreparedTxRequest {
            offset: prepared_offset,
            len: FRAME as u32,
            recycle: PreparedTxRecycle::FreeTxFrame,
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: PROTO_TCP,
            flow_key: Some(test_session_key(port_b, dst)),
            egress_ifindex: IFX,
            cos_queue_id: Some(EXACT_QUEUE_ID),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: now,
        });
        assert!(sim_enqueue(
            &mut binding,
            EXACT_QUEUE_ID,
            sim_item_len(EXACT_QUEUE_ID, port_a, now, 64),
        ));
        assert!(sim_enqueue(&mut binding, EXACT_QUEUE_ID, prepared_item));

        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.waterfill_epoch_start_ns = now;
            root.waterfill_pass1_remaining_bytes = pass1_budget;
            let q = &mut root.queues[EXACT_IDX];
            q.hot.tokens = 64 * 1024;
            q.hot.last_refill_ns = now;
            let seed = q.flow_fair_state.as_ref().expect("ff").flow_hash_seed;
            let bucket_a = cos_flow_bucket_index(seed, Some(&test_session_key(port_a, dst)));
            let bucket_b = cos_flow_bucket_index(seed, Some(&test_session_key(port_b, dst)));
            let target = super::super::drain::compute_drain_target_bps(q);
            let ff = q.flow_fair_state.as_mut().expect("ff");
            ff.flow_bucket_observed_bps[bucket_a] = target.saturating_add(1_000_000);
            ff.flow_bucket_observed_bps[bucket_b] = 0;
        }

        let mut recycles = Vec::new();
        let drained = drain_shaped_tx(&mut binding, now, &mut recycles).unwrap_or_else(|| {
            panic!("[{label}] mixed Local/Prepared exact queue must drain under-cap Prepared head")
        });
        assert_eq!(drained.queue_idx, EXACT_IDX, "[{label}]");
        let mut descs = Vec::new();
        binding.xsk.tx.take_submitted_for_test(&mut descs);
        assert_eq!(
            descs.len(),
            1,
            "[{label}] must submit the 1500 B Prepared head"
        );
        assert_eq!(
            descs[0].len, FRAME as u32,
            "[{label}] submitted frame must be the under-cap Prepared head"
        );
        assert_eq!(
            TxRetryReason::from_u8(
                binding
                    .live
                    .last_tx_retry_status
                    .load(std::sync::atomic::Ordering::Relaxed)
            ),
            None,
            "[{label}] must not record spurious NoFreeTxFrame"
        );
    }
}

/// Defensive boundary pin: an empty exact build when free TX frames ARE
/// available (Local) or on Prepared (which does not consume free TX frames)
/// must NOT stamp spurious `TxRetryReason::NoFreeTxFrame` and must NOT return
/// `ExactServiceOutcome::NoProgress` (which suppresses non-exact fallback).
/// Genuine `free_tx_frames.is_empty()` on Local MUST still stamp
/// `NoFreeTxFrame` and return `NoProgress`.
#[test]
fn empty_exact_build_does_not_stamp_retry_or_suppress_fallback_19227() {
    let now = 2_000_000_000u64;

    // 1. Local flow-fair empty build with free TX frames available (budget < head_len).
    {
        let (mut binding, _exact_lease) = one_worker_exact_and_be_root(
            GBIT,
            96_000,
            10_000_000,
            64 * 1024,
            CoSOversubscriptionPolicy::Proportional,
            0.0,
        );
        assert!(sim_enqueue(
            &mut binding,
            EXACT_QUEUE_ID,
            sim_item_len(EXACT_QUEUE_ID, 46_001, now, FRAME),
        ));
        binding
            .cos
            .cos_interfaces
            .get_mut(&IFX)
            .expect("root")
            .tokens = 64 * 1024;
        assert!(
            !binding.tx_pipeline.free_tx_frames.is_empty(),
            "premise: free TX frames are available"
        );

        let mut recycles = Vec::new();
        let outcome = service_exact_local_queue_direct(
            &mut binding,
            IFX,
            EXACT_IDX,
            64, // < FRAME -> empty build despite available free_tx_frames
            now,
            &mut recycles,
        );
        assert!(
            outcome == ExactServiceOutcome::EmptyBuild,
            "empty Local build with free TX frames available must return EmptyBuild, not NoProgress"
        );
        assert_eq!(
            TxRetryReason::from_u8(
                binding
                    .live
                    .last_tx_retry_status
                    .load(std::sync::atomic::Ordering::Relaxed)
            ),
            None,
            "empty Local build with free TX frames available must not set NoFreeTxFrame"
        );

        // Contrast: genuine free_tx_frames exhaustion MUST still report NoFreeTxFrame + NoProgress.
        binding.tx_pipeline.free_tx_frames.clear();
        let backpressure_outcome = service_exact_local_queue_direct(
            &mut binding,
            IFX,
            EXACT_IDX,
            64 * 1024,
            now,
            &mut recycles,
        );
        assert!(
            backpressure_outcome == ExactServiceOutcome::NoProgress,
            "genuine free_tx_frames exhaustion must still return NoProgress"
        );
        assert_eq!(
            TxRetryReason::from_u8(
                binding
                    .live
                    .last_tx_retry_status
                    .load(std::sync::atomic::Ordering::Relaxed)
            ),
            Some(TxRetryReason::NoFreeTxFrame),
            "genuine free_tx_frames exhaustion must still record NoFreeTxFrame"
        );
    }

    // 2. Prepared flow-fair empty build (budget < head_len).
    {
        let (mut binding, _exact_lease) = one_worker_exact_and_be_root(
            GBIT,
            96_000,
            10_000_000,
            64 * 1024,
            CoSOversubscriptionPolicy::Proportional,
            0.0,
        );
        let offset = binding
            .tx_pipeline
            .free_tx_frames
            .pop_front()
            .expect("free frame");
        let dst = 5200 + u16::from(EXACT_QUEUE_ID);
        assert!(sim_enqueue(
            &mut binding,
            EXACT_QUEUE_ID,
            CoSPendingTxItem::Prepared(PreparedTxRequest {
                offset,
                len: FRAME as u32,
                recycle: PreparedTxRecycle::FreeTxFrame,
                expected_ports: None,
                expected_addr_family: libc::AF_INET as u8,
                expected_protocol: PROTO_TCP,
                flow_key: Some(test_session_key(46_002, dst)),
                egress_ifindex: IFX,
                cos_queue_id: Some(EXACT_QUEUE_ID),
                dscp_rewrite: None,
                mirror_clone: false,
                overlap_admissions: None,
                enqueue_ns: now,
            }),
        ));
        binding
            .cos
            .cos_interfaces
            .get_mut(&IFX)
            .expect("root")
            .tokens = 64 * 1024;
        let mut recycles = Vec::new();
        let outcome = service_exact_prepared_queue_direct(
            &mut binding,
            IFX,
            EXACT_IDX,
            64, // < FRAME -> empty Prepared build
            now,
            &mut recycles,
        );
        assert!(
            outcome == ExactServiceOutcome::EmptyBuild,
            "empty Prepared build must return EmptyBuild, not NoProgress"
        );
    }
}

/// Demand-check head agreement pin: a runnable exact queue whose own tokens
/// cover only the over-target uncapped head (64 B) and NOT the under-target
/// capped head (1500 B) must NOT claim reservation demand, matching the exact
/// selectors that will park it on `QueueTokenStarvation`.
#[test]
fn runnable_exact_demand_check_uses_capped_head_19227() {
    let (mut binding, _exact_lease) = one_worker_exact_and_be_root(
        GBIT,
        96_000,
        10_000_000,
        64 * 1024,
        CoSOversubscriptionPolicy::Proportional,
        0.0,
    );
    let now = 2_000_000_000u64;
    let port_a = 47_001u16;
    let port_b = distinct_port_for_queue(
        &binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX],
        EXACT_QUEUE_ID,
        port_a,
    );
    assert!(sim_enqueue(
        &mut binding,
        EXACT_QUEUE_ID,
        sim_item_len(EXACT_QUEUE_ID, port_a, now, 64),
    ));
    assert!(sim_enqueue(
        &mut binding,
        EXACT_QUEUE_ID,
        sim_item_len(EXACT_QUEUE_ID, port_b, now, FRAME),
    ));

    let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
    let q = &mut root.queues[EXACT_IDX];
    let seed = q.flow_fair_state.as_ref().expect("ff").flow_hash_seed;
    let dst = 5200 + u16::from(EXACT_QUEUE_ID);
    let bucket_a = cos_flow_bucket_index(seed, Some(&test_session_key(port_a, dst)));
    let bucket_b = cos_flow_bucket_index(seed, Some(&test_session_key(port_b, dst)));
    let target = super::super::drain::compute_drain_target_bps(q);
    let ff = q.flow_fair_state.as_mut().expect("ff");
    ff.flow_bucket_observed_bps[bucket_a] = target.saturating_add(1_000_000);
    ff.flow_bucket_observed_bps[bucket_b] = 0;

    q.hot.tokens = 500; // 64 <= 500 < 1500
    assert!(
        !cos_exact_queue_demands_reservation(ExactDemandQueueMask::EMPTY, EXACT_IDX, q),
        "runnable exact queue with tokens < capped head (1500 B) must not claim reservation demand"
    );

    q.hot.tokens = FRAME as u64;
    assert!(
        cos_exact_queue_demands_reservation(ExactDemandQueueMask::EMPTY, EXACT_IDX, q),
        "runnable exact queue with tokens >= capped head (1500 B) must claim reservation demand"
    );
}
