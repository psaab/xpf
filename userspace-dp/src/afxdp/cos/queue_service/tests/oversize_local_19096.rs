//! #19096 (Codex 3 on the #19075 design): a local CoS item longer than a UMEM
//! frame (`tx_frame_capacity()`, 4,096 bytes) and longer than the root lease's
//! outstanding cap `C` (e.g. locally originated oversize GRE on a 12 KB burst
//! root) must be rejected/dropped at CoS enqueue instead of entering the queue.
//!
//! If it enters the queue, no root grant can ever cover its head length, so it
//! sits at the head of its queue, root-parks on every visit, and blocks every
//! valid item queued behind it indefinitely — the transmit-path
//! `LocalFrameExceedsCapacity` guard is never reached because the head is never
//! selected.

use std::sync::atomic::Ordering;

use super::cos_drain_sim::*;
use super::*;
use crate::afxdp::cos::builders::build_cos_interface_runtime;
use crate::afxdp::tx_frame_capacity;
use crate::afxdp::types::CoSInterfaceConfig;

/// A shaped root at `shaping_bytes` / `burst` with no exact class and one
/// best-effort queue, one worker, and its own shared root lease.
fn one_worker_best_effort_root_19096(
    shaping_bytes: u64,
    burst: u64,
) -> (BindingWorker, Arc<SharedCoSRootLease>) {
    let root_lease = Arc::new(SharedCoSRootLease::new(shaping_bytes, burst, 1));
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![(NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None))],
        None,
        Some(root_lease.clone()),
    );
    let fast = fast.remove(&IFX).expect("fast path");
    let mut root = build_cos_interface_runtime(
        &CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: shaping_bytes,
            burst_bytes: burst,
            default_queue: NONEXACT_QUEUE,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            inet_precedence_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            inet_precedence_queue_by_prec: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![queue_config(NONEXACT_QUEUE, shaping_bytes, false)],
            oversubscription_policy: CoSOversubscriptionPolicy::GuaranteeRate,
            oversubscription_guarantee_fraction: 0.7,
            priority_low_min_share_bytes: 0,
        },
        0,
    );
    root.shared_root_lease = Some(root_lease.clone());
    apply_cos_queue_flow_fair_promotion(&mut root, &fast.queue_fast_path, 0);
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, root, fast);
    binding.telemetry.dbg_sendto_err = 100;
    (binding, root_lease)
}

/// Drive shaped TX drain across simulated 1 us ticks until `duration_ns`
/// elapses, completing and reaping every submitted descriptor. Returns
/// `(submitted_lengths)`.
fn run_drain_window(binding: &mut BindingWorker, start_ns: u64, duration_ns: u64) -> Vec<u32> {
    let mut submitted = Vec::new();
    let mut descs: Vec<crate::xsk_ffi::XdpDesc> = Vec::new();
    let mut recycles = Vec::new();
    let end = start_ns + duration_ns;
    let mut now = start_ns;
    while now < end {
        for _ in 0..8 {
            let _ = drain_shaped_tx(binding, now, &mut recycles);
            descs.clear();
            binding.xsk.tx.take_submitted_for_test(&mut descs);
            let sent_now = descs.len();
            for desc in &descs {
                submitted.push(desc.len);
                binding.xsk.device.push_comp_for_test(desc.addr);
            }
            let _ = crate::afxdp::tx::reap_tx_completions(binding, &mut recycles);
            recycles.clear();
            if sent_now == 0 {
                break;
            }
        }
        now += 1_000;
    }
    submitted
}

/// #19096 acceptance test:
/// A no-exact shaped root at a 12 KB burst with a 5,000-byte local item
/// enqueued ahead of valid 1,500-byte items on its best-effort queue.
///
/// Pre-fix (RED): the 5,000-byte item enters the queue, exceeds `C`, root-parks
/// on every visit, and blocks every 1,500-byte item behind it (0 sent).
/// Post-fix (GREEN): the 5,000-byte item is dropped at CoS enqueue with
/// `LocalFrameExceedsCapacity` / `tx_submit_error_drops` + `tx_errors`, `C`
/// remains `<= tx_frame_capacity()`, and all 1,500-byte items drain and
/// transmit cleanly.
#[test]
fn oversize_local_item_at_small_burst_does_not_block_queue_19096() {
    const SHAPING: u64 = GBIT;
    const BURST: u64 = 12_000;
    const OVERSIZE_LEN: usize = 5_000;
    const VALID_LEN: usize = 1_500;
    const VALID_COUNT: usize = 8;

    let (mut binding, root_lease) = one_worker_best_effort_root_19096(SHAPING, BURST);
    assert!(
        root_lease.max_total_leased() <= tx_frame_capacity() as u64,
        "premise: root cap C ({}) must never exceed tx_frame_capacity ({})",
        root_lease.max_total_leased(),
        tx_frame_capacity(),
    );
    assert!(
        OVERSIZE_LEN > tx_frame_capacity(),
        "premise: oversize item ({OVERSIZE_LEN}) must exceed tx_frame_capacity ({})",
        tx_frame_capacity(),
    );

    let start = 2_000_000_000u64;
    assert!(
        sim_enqueue(
            &mut binding,
            NONEXACT_QUEUE,
            sim_item_len(NONEXACT_QUEUE, 41_001, start, OVERSIZE_LEN),
        ),
        "CoS must consume (drop) oversize local item rather than returning Err to bypass CoS",
    );
    let queued_after_oversize = queued_bytes(&binding, 0);
    let drops_after_oversize = binding.live.tx_submit_error_drops.load(Ordering::Relaxed);
    let errors_after_oversize = binding.live.tx_errors.load(Ordering::Relaxed);

    for _ in 0..VALID_COUNT {
        assert!(sim_enqueue(
            &mut binding,
            NONEXACT_QUEUE,
            sim_item_len(NONEXACT_QUEUE, 41_001, start, VALID_LEN),
        ));
    }
    let queued_before_drain = queued_bytes(&binding, 0);

    let submitted = run_drain_window(&mut binding, start, 20_000_000);
    let valid_sent = submitted
        .iter()
        .filter(|&&len| len as usize == VALID_LEN)
        .count();
    let oversize_sent = submitted
        .iter()
        .filter(|&&len| len as usize > tx_frame_capacity())
        .count();
    let queue_parked = binding.cos.cos_interfaces[&IFX].queues[0].hot.parked;
    let remaining_queued = queued_bytes(&binding, 0);
    eprintln!(
        "OVERSIZE-LOCAL-19096 | C={} queued_after_oversize={} queued_before_drain={} \
         valid_sent={}/{} oversize_sent={} remaining_queued={} parked={} drops={} errors={}",
        root_lease.max_total_leased(),
        queued_after_oversize,
        queued_before_drain,
        valid_sent,
        VALID_COUNT,
        oversize_sent,
        remaining_queued,
        queue_parked,
        drops_after_oversize,
        errors_after_oversize,
    );

    assert_eq!(
        oversize_sent, 0,
        "no oversize descriptor may ever be transmitted"
    );
    assert_eq!(
        valid_sent, VALID_COUNT,
        "all {VALID_COUNT} valid 1,500-byte items behind the oversize item must transmit; \
         got {valid_sent}, remaining queued_bytes={remaining_queued}, parked={queue_parked}",
    );
    assert_eq!(
        remaining_queued, 0,
        "queue must drain completely empty after transmitting valid items",
    );
    assert_eq!(
        queued_after_oversize, 0,
        "oversize item must never occupy queue bytes",
    );
    assert_eq!(
        queued_before_drain,
        (VALID_COUNT * VALID_LEN) as u64,
        "only the valid 1,500-byte items should have been admitted",
    );
    assert_eq!(
        drops_after_oversize, 1,
        "oversize CoS enqueue drop must increment tx_submit_error_drops",
    );
    assert_eq!(
        errors_after_oversize, 1,
        "oversize CoS enqueue drop must increment tx_errors",
    );
    let last_error = binding.live.snapshot().last_error;
    assert!(
        last_error.contains(&format!(
            "local tx frame exceeds UMEM frame capacity: len={OVERSIZE_LEN} cap={}",
            tx_frame_capacity()
        )),
        "last_error should report LocalFrameExceedsCapacity; got {last_error:?}",
    );
}

/// #19096 boundary test:
/// - `len == tx_frame_capacity()` (4,096) IS admitted and transmitted cleanly.
/// - `len == tx_frame_capacity() + 1` (4,097) IS dropped at enqueue without
///   blocking subsequent valid items.
#[test]
fn local_item_at_capacity_boundary_admitted_and_plus_one_dropped_19096() {
    const SHAPING: u64 = GBIT;
    // 16,384-byte burst gives C = 16,384 / 4 = 4,096 == tx_frame_capacity().
    let cap = tx_frame_capacity();
    let burst = (cap as u64) * 4;
    let (mut binding, root_lease) = one_worker_best_effort_root_19096(SHAPING, burst);
    assert_eq!(
        root_lease.max_total_leased(),
        cap as u64,
        "premise: root cap C must equal tx_frame_capacity() ({cap})",
    );

    let start = 2_000_000_000u64;
    // Exact boundary (len == tx_frame_capacity()): admitted and transmitted.
    assert!(sim_enqueue(
        &mut binding,
        NONEXACT_QUEUE,
        sim_item_len(NONEXACT_QUEUE, 42_001, start, cap),
    ));
    assert_eq!(
        queued_bytes(&binding, 0),
        cap as u64,
        "item with len == tx_frame_capacity() must be admitted",
    );
    assert_eq!(binding.live.tx_submit_error_drops.load(Ordering::Relaxed), 0);
    assert_eq!(binding.live.tx_errors.load(Ordering::Relaxed), 0);

    let submitted_exact = run_drain_window(&mut binding, start, 10_000_000);
    assert_eq!(
        submitted_exact,
        vec![cap as u32],
        "exact-capacity local item must transmit cleanly",
    );
    assert_eq!(queued_bytes(&binding, 0), 0);

    // One byte over capacity (len == tx_frame_capacity() + 1): dropped at
    // enqueue, leaving queue occupancy at 0 and allowing subsequent items to
    // drain.
    let phase2_start = start + 10_000_000;
    assert!(sim_enqueue(
        &mut binding,
        NONEXACT_QUEUE,
        sim_item_len(NONEXACT_QUEUE, 42_002, phase2_start, cap + 1),
    ));
    assert_eq!(
        queued_bytes(&binding, 0),
        0,
        "item with len == tx_frame_capacity() + 1 must not enter the queue",
    );
    assert_eq!(binding.live.tx_submit_error_drops.load(Ordering::Relaxed), 1);
    assert_eq!(binding.live.tx_errors.load(Ordering::Relaxed), 1);

    const FOLLOW_LEN: usize = 1_500;
    const FOLLOW_COUNT: usize = 4;
    for i in 0..FOLLOW_COUNT {
        assert!(sim_enqueue(
            &mut binding,
            NONEXACT_QUEUE,
            sim_item_len(NONEXACT_QUEUE, 42_010 + i as u16, phase2_start, FOLLOW_LEN),
        ));
    }
    let submitted_follow = run_drain_window(&mut binding, phase2_start, 10_000_000);
    assert_eq!(
        submitted_follow,
        vec![FOLLOW_LEN as u32; FOLLOW_COUNT],
        "all items after the +1 oversize drop must drain cleanly",
    );
    assert_eq!(queued_bytes(&binding, 0), 0);
}
