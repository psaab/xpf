//! #19311: two-dimensional (byte + UMEM fill-frame) CoS admission tests.
//!
//! Verifies that backlogged shaped CoS queues on the zero-copy / in-place
//! (`PreparedTxRecycle::FillOnSlot*`) path cannot pin more RX fill frames than
//! the ingress binding can safely spare, preventing fill-ring exhaustion
//! (`rx_xsk_buff_alloc_err`) and cross-class starvation of strict-high /
//! control traffic, while giving ECN-capable flows smooth CE backoff before
//! hitting the fill-frame drop cliff.

use super::*;
use crate::afxdp::bind::rx_fill_frames_for_driver;
use crate::afxdp::cos::queue_ops::cos_queue_pop_front;
use crate::afxdp::cos::queue_service::{
    drain_exact_prepared_fifo_items_to_scratch, settle_exact_prepared_fifo_submission,
};
use crate::afxdp::cos::{
    cos_fill_frame_admission_exceeded, cos_fill_frame_ecn_pressure,
    cos_fill_frame_non_strict_high_ceiling, cos_fill_frame_queue_cap,
    cos_fill_frame_queue_headroom_min, cos_fill_frame_slot_budget,
    cos_fill_frame_slot_shared_limit, cos_fill_frame_strict_high_reserve, cos_queue_len,
    cos_queue_push_front,
};
use crate::afxdp::test_support::{
    build_ipv4_test_packet, compute_ipv4_header_checksum, enable_test_flow_fair, ipv4_checksum,
    ipv4_tos, test_cos_fast_interfaces, test_cos_runtime_with_queues, test_queue_fast_path,
    test_session_key,
};
use crate::afxdp::umem::CosFillFrameLedger;
use crate::afxdp::worker::{reset_binding_cos_runtime, rx_backpressure_backlog};

fn test_10g_shared_exact_queue_config(queue_id: u8, name: &str, priority: u8) -> CoSQueueConfig {
    CoSQueueConfig {
        queue_id,
        forwarding_class: name.into(),
        priority,
        transmit_rate_bytes: 10_000_000_000 / 8,
        guarantee_enabled: true,
        exact: true,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: 12_500_000,
        codel_target_ns: 0,
    }
}

fn test_nonexact_queue_config(queue_id: u8, name: &str, priority: u8) -> CoSQueueConfig {
    CoSQueueConfig {
        queue_id,
        forwarding_class: name.into(),
        priority,
        transmit_rate_bytes: 1_000_000_000 / 8,
        guarantee_enabled: false,
        exact: false,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: 2_000_000,
        codel_target_ns: 0,
    }
}

fn make_fill_on_slot_prepared_60b(
    egress_ifindex: i32,
    queue_id: u8,
    fill_slot: u32,
    offset: u64,
    src_port: u16,
) -> PreparedTxRequest {
    PreparedTxRequest {
        offset,
        len: 60,
        recycle: PreparedTxRecycle::FillOnSlot(fill_slot),
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_UDP,
        flow_key: Some(test_session_key(src_port, 5201)),
        egress_ifindex,
        cos_queue_id: Some(queue_id),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    }
}

fn make_local_tx_request(
    egress_ifindex: i32,
    queue_id: u8,
    len: usize,
    src_port: u16,
) -> TxRequest {
    TxRequest {
        bytes: vec![0x45u8; len].into(),
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_UDP,
        flow_key: Some(test_session_key(src_port, 5201)),
        egress_ifindex,
        cos_queue_id: Some(queue_id),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    }
}

/// #19311 RED->GREEN regression:
/// Enqueuing 60-byte `Prepared` + `FillOnSlot` items into a 10G `shared_exact`
/// queue must bound held fill frames strictly to `rx_fill_frames / 4`,
/// recycling excess frames and counting CoS admission buffer drops instead of
/// pinning >100% of the RX fill pool.
#[test]
fn small_packet_prepared_fill_on_slot_bounded_by_rx_fill_budget_19311() {
    const IFINDEX: i32 = 42;
    const QUEUE_ID: u8 = 0;

    let mut root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![test_10g_shared_exact_queue_config(QUEUE_ID, "be", 5)],
    );
    enable_test_flow_fair(&mut root.queues[0]);
    root.queues[0].config.shared_exact = true;

    let fast_interfaces = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        QUEUE_ID,
        vec![(QUEUE_ID, test_queue_fast_path(true, 0, None, None))],
        None,
        None,
    );
    let fast_path = fast_interfaces.get(&IFINDEX).expect("fast").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast_path);
    let forwarding = ForwardingState::default();

    let rx_fill_frames = binding.umem.total_frames();
    let attempts = (rx_fill_frames as usize) + 64;
    let mut shared_recycles = Vec::new();
    for i in 0..attempts {
        let req = make_fill_on_slot_prepared_60b(
            IFINDEX,
            QUEUE_ID,
            binding.slot,
            ((i % rx_fill_frames as usize) as u64) << UMEM_FRAME_SHIFT,
            10_000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                1_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }

    let queue = &binding.cos.cos_interfaces[&IFINDEX].queues[0];
    let held_frames = cos_queue_len(queue);
    let expected_cap = cos_fill_frame_queue_cap(rx_fill_frames) as usize;
    assert_eq!(
        held_frames, expected_cap,
        "#19311: 60B Prepared+FillOnSlot backlog pinned {held_frames} frames \
         (rx_fill_frames={rx_fill_frames}, expected cap == {expected_cap})"
    );
    assert_eq!(queue.hot.pinned_fill_frames as usize, expected_cap);
    assert_eq!(
        binding.umem.cos_pinned_fill_frames(binding.slot) as usize,
        expected_cap
    );
    assert_eq!(
        queue.telemetry.drop_counters.admission_buffer_drops,
        (attempts - held_frames) as u64,
        "every UMEM-fill-budget refusal must count as a CoS admission buffer drop"
    );
    assert_eq!(
        binding.tx_pipeline.pending_fill_frames.len(),
        attempts - held_frames,
        "every refused same-slot FillOnSlot frame must be immediately recycled"
    );
    assert_eq!(
        binding.telemetry.dbg_cos_queue_overflow,
        (attempts - held_frames) as u64,
    );
    assert_eq!(
        binding.live.tx_errors.load(Ordering::Relaxed),
        0,
        "designed CoS admission drops must not inflate tx_errors"
    );
}

/// #19311 Fix Acceptance Criterion at production ring=1024:
/// Enqueuing 3,000 x 60B `Prepared` + `FillOnSlot` items into a 10G
/// `shared_exact` queue on a `ring_entries = 1024` binding
/// (`rx_fill_frames_for_driver(None, 1024) == 2048`) bounds admitted
/// `FillOnSlot` frames strictly to 512 (25% of fill pool), immediately
/// recycles all 2,488 excess frames, and leaves 1,536 frames (75%) free for
/// RX/TX circulation.
#[test]
fn small_packet_ring1024_shared_exact_bounds_fill_frames_and_recycles_19311() {
    const IFINDEX: i32 = 42;
    const QUEUE_ID: u8 = 0;
    const RING_ENTRIES: u32 = 1024;
    let rx_fill = rx_fill_frames_for_driver(None, RING_ENTRIES);
    assert_eq!(rx_fill, 2048);

    let mut root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![test_10g_shared_exact_queue_config(QUEUE_ID, "be", 5)],
    );
    enable_test_flow_fair(&mut root.queues[0]);
    root.queues[0].config.shared_exact = true;

    let fast_interfaces = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        QUEUE_ID,
        vec![(QUEUE_ID, test_queue_fast_path(true, 0, None, None))],
        None,
        None,
    );
    let fast_path = fast_interfaces.get(&IFINDEX).expect("fast").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast_path);
    binding.set_rx_fill_frames_for_test(RING_ENTRIES, rx_fill);
    let forwarding = ForwardingState::default();

    const ATTEMPTS: usize = 3000;
    let mut shared_recycles = Vec::new();
    for i in 0..ATTEMPTS {
        let req = make_fill_on_slot_prepared_60b(
            IFINDEX,
            QUEUE_ID,
            binding.slot,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            20_000 + (i % 32) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                10_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }

    let queue = &binding.cos.cos_interfaces[&IFINDEX].queues[0];
    assert_eq!(cos_queue_len(queue), 512);
    assert_eq!(queue.hot.pinned_fill_frames, 512);
    assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 512);
    assert_eq!(
        queue.telemetry.drop_counters.admission_buffer_drops,
        (ATTEMPTS - 512) as u64
    );
    assert_eq!(binding.tx_pipeline.pending_fill_frames.len(), ATTEMPTS - 512);
    assert!(shared_recycles.is_empty());
    assert_eq!(binding.live.tx_errors.load(Ordering::Relaxed), 0);
}

/// #19311 cross-class isolation & reservation headroom:
/// Saturating TWO low-priority queues (`best-effort` + `assured-forwarding`)
/// on a ring=1024 binding stops them at `shared_limit = 896`, leaving:
/// - 64 frames of quiet-queue headroom (up to `non_strict_high_ceiling = 960`),
/// - 64 frames of priority-exclusive strict-high reserve (up to `slot_budget = 1024`),
/// - >= 1,024 frames (50% of the RX fill pool) permanently unpinned for RX.
#[test]
fn cross_class_headroom_preserves_strict_high_under_saturated_be_and_af_19311() {
    const IFINDEX: i32 = 42;
    const Q_BE: u8 = 0;
    const Q_AF: u8 = 1;
    const Q_NC: u8 = 3;
    const RING_ENTRIES: u32 = 1024;
    let rx_fill = rx_fill_frames_for_driver(None, RING_ENTRIES);

    let mut root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![
            test_10g_shared_exact_queue_config(Q_BE, "best-effort", 5),
            test_10g_shared_exact_queue_config(Q_AF, "assured-forwarding", 4),
            test_nonexact_queue_config(Q_NC, "network-control", 0),
        ],
    );
    enable_test_flow_fair(&mut root.queues[0]);
    root.queues[0].config.shared_exact = true;
    enable_test_flow_fair(&mut root.queues[1]);
    root.queues[1].config.shared_exact = true;

    let fast_interfaces = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        Q_BE,
        vec![
            (Q_BE, test_queue_fast_path(true, 0, None, None)),
            (Q_AF, test_queue_fast_path(true, 0, None, None)),
            (Q_NC, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    let fast_path = fast_interfaces.get(&IFINDEX).expect("fast").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast_path);
    binding.set_rx_fill_frames_for_test(RING_ENTRIES, rx_fill);
    let forwarding = ForwardingState::default();

    let mut shared_recycles = Vec::new();
    for i in 0..800 {
        let be = make_fill_on_slot_prepared_60b(
            IFINDEX,
            Q_BE,
            binding.slot,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            30_000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                be,
                i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    for i in 0..800 {
        let af = make_fill_on_slot_prepared_60b(
            IFINDEX,
            Q_AF,
            binding.slot,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            40_000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                af,
                1_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }

    assert_eq!(
        binding.cos.cos_interfaces[&IFINDEX].queues[0]
            .hot
            .pinned_fill_frames,
        512
    );
    assert_eq!(
        binding.cos.cos_interfaces[&IFINDEX].queues[1]
            .hot
            .pinned_fill_frames,
        384
    );
    assert_eq!(
        binding.umem.cos_pinned_fill_frames(binding.slot),
        cos_fill_frame_slot_shared_limit(rx_fill),
        "two saturated low-priority queues must stop at shared_limit (896)"
    );

    // Enqueue 64 strict-high / network-control probes: ALL 64 must be admitted
    // with 0 drops.
    let reserve = cos_fill_frame_strict_high_reserve(rx_fill) as usize;
    assert_eq!(reserve, 64);
    for i in 0..reserve {
        let nc = make_fill_on_slot_prepared_60b(
            IFINDEX,
            Q_NC,
            binding.slot,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            50_000 + i as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                nc,
                2_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    let nc_queue = &binding.cos.cos_interfaces[&IFINDEX].queues[2];
    assert_eq!(nc_queue.hot.pinned_fill_frames as usize, reserve);
    assert_eq!(
        nc_queue.telemetry.drop_counters.admission_buffer_drops, 0,
        "strict-high probes must suffer zero admission drops"
    );
    assert!(
        binding.umem.cos_pinned_fill_frames(binding.slot) <= cos_fill_frame_slot_budget(rx_fill),
        "total pinned frames across all classes must never exceed slot_budget (1024)"
    );
}

/// #19311 priority-exclusive strict-high reserve under 8-queue saturation:
/// Even when 7 distinct non-`strict-high` queues (`priority = 1..=5`) saturate
/// simultaneously and exhaust BOTH `slot_shared_limit` (896) AND the entire
/// quiet-queue headroom up to `non_strict_high_ceiling` (960), NO non-strict-high
/// queue can consume the top 64-frame `strict-high` exclusive reserve, so
/// `strict-high` (`priority == 0`) still admits all 64 probes with 0 drops!
#[test]
fn strict_high_exclusive_reserve_survives_eight_saturated_low_priority_queues_19311() {
    const IFINDEX: i32 = 42;
    const RING_ENTRIES: u32 = 1024;
    let rx_fill = rx_fill_frames_for_driver(None, RING_ENTRIES);

    let queue_configs = vec![
        test_10g_shared_exact_queue_config(0, "be", 5),
        test_10g_shared_exact_queue_config(1, "af1", 4),
        test_nonexact_queue_config(2, "af2", 4),
        test_nonexact_queue_config(3, "af3", 2),
        test_nonexact_queue_config(4, "af4", 2),
        test_nonexact_queue_config(5, "scav1", 5),
        test_nonexact_queue_config(6, "ef-high", 1),
        test_nonexact_queue_config(7, "network-control", 0),
    ];
    let mut root = test_cos_runtime_with_queues(10_000_000_000 / 8, queue_configs);
    enable_test_flow_fair(&mut root.queues[0]);
    root.queues[0].config.shared_exact = true;
    enable_test_flow_fair(&mut root.queues[1]);
    root.queues[1].config.shared_exact = true;

    let fast = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        0,
        (0u8..8)
            .map(|qid| (qid, test_queue_fast_path(qid < 2, 0, None, None)))
            .collect(),
        None,
        None,
    )
    .remove(&IFINDEX)
    .unwrap();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
    binding.set_rx_fill_frames_for_test(RING_ENTRIES, rx_fill);
    let forwarding = ForwardingState::default();
    let mut shared_recycles = Vec::new();

    // Flood all 7 non-strict-high queues (priorities 5, 4, 4, 2, 2, 5, 1).
    for qid in 0u8..7 {
        for i in 0..600usize {
            let req = make_fill_on_slot_prepared_60b(
                IFINDEX,
                qid,
                binding.slot,
                ((i % 64) as u64) << UMEM_FRAME_SHIFT,
                10_000 + (qid as u16) * 100 + (i % 16) as u16,
            );
            assert!(
                enqueue_prepared_into_cos(
                    &mut binding,
                    &forwarding,
                    req,
                    (qid as u64) * 1_000 + i as u64,
                    Some(&mut shared_recycles),
                )
                .is_ok()
            );
        }
    }

    assert_eq!(
        binding.umem.cos_pinned_fill_frames(binding.slot),
        cos_fill_frame_non_strict_high_ceiling(rx_fill),
        "7 saturated non-strict-high queues must stop strictly at non_strict_high_ceiling (960)"
    );

    // Strict-high (priority == 0, qid 7) must still admit ALL 64 exclusive frames
    // with ZERO admission drops.
    let reserve = cos_fill_frame_strict_high_reserve(rx_fill) as usize;
    assert_eq!(reserve, 64);
    for i in 0..reserve {
        let req = make_fill_on_slot_prepared_60b(
            IFINDEX,
            7,
            binding.slot,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            60_000 + i as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                50_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }

    let sh_queue = &binding.cos.cos_interfaces[&IFINDEX].queues[7];
    assert_eq!(sh_queue.hot.pinned_fill_frames as usize, reserve);
    assert_eq!(
        sh_queue.telemetry.drop_counters.admission_buffer_drops, 0,
        "strict-high must NEVER be starved by any number of saturated low-priority queues"
    );
    assert_eq!(
        binding.umem.cos_pinned_fill_frames(binding.slot),
        cos_fill_frame_slot_budget(rx_fill),
        "total pinned frames must equal hard slot_budget (1024), leaving 1024 fill frames free"
    );

    // One more strict-high frame past hard slot_budget IS dropped & recycled so
    // the RX fill ring still retains >= 50% (1,024 frames).
    let extra = make_fill_on_slot_prepared_60b(IFINDEX, 7, binding.slot, 0, 61_000);
    assert!(
        enqueue_prepared_into_cos(
            &mut binding,
            &forwarding,
            extra,
            60_000,
            Some(&mut shared_recycles),
        )
        .is_ok()
    );
    assert_eq!(
        binding.cos.cos_interfaces[&IFINDEX].queues[7]
            .telemetry
            .drop_counters
            .admission_buffer_drops,
        1
    );
    assert_eq!(
        binding.umem.cos_pinned_fill_frames(binding.slot),
        cos_fill_frame_slot_budget(rx_fill)
    );
}

/// #19311 fill-frame ECN marking on large-buffer `shared_exact` queues:
/// On a 25 Gbps `shared_exact` queue (`buffer_bytes = 31_250_000`, so byte ECN
/// threshold `buffer_limit / 3` is >10 MB >> `512 * 1500B = 768 KB`):
/// - Admitted ECT(0) `FillOnSlot` frames below `queue_ecn` (341 at ring=1024)
///   remain unmarked (`TOS & 0x03 == 0x02`).
/// - Admitted ECT(0) `FillOnSlot` frames at/above `queue_ecn` ARE CE-marked
///   (`TOS & 0x03 == 0x03`, valid recomputed IPv4 header checksum,
///   `admission_ecn_marked` increments).
/// - A doomed ECT(0) `FillOnSlot` frame hitting `queue_cap` (512) is dropped
///   (`admission_buffer_drops == 1`) and is NOT ECN-marked (UMEM TOS byte stays
///   ECT(0), `admission_ecn_marked` does not increment).
#[test]
fn fill_frame_ecn_marks_admitted_ect_and_skips_doomed_drop_19311() {
    const IFINDEX: i32 = 42;
    const Q0: u8 = 0;
    const RING_ENTRIES: u32 = 1024;
    let rx_fill = rx_fill_frames_for_driver(None, RING_ENTRIES);
    let queue_cap = cos_fill_frame_queue_cap(rx_fill) as usize;
    let queue_ecn = (queue_cap * 2) / 3;
    assert_eq!(queue_cap, 512);
    assert_eq!(queue_ecn, 341);

    let mut cfg = test_10g_shared_exact_queue_config(Q0, "bulk-25g", 5);
    cfg.transmit_rate_bytes = 25_000_000_000 / 8;
    cfg.buffer_bytes = 31_250_000;
    let mut root = test_cos_runtime_with_queues(25_000_000_000 / 8, vec![cfg]);
    enable_test_flow_fair(&mut root.queues[0]);
    root.queues[0].config.shared_exact = true;

    let fast = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        Q0,
        vec![(Q0, test_queue_fast_path(true, 0, None, None))],
        None,
        None,
    )
    .remove(&IFINDEX)
    .unwrap();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
    binding.set_rx_fill_frames_for_test(RING_ENTRIES, rx_fill);
    let forwarding = ForwardingState::default();
    let mut shared_recycles = Vec::new();

    // Write valid ECT(0) IPv4 packet bytes (DSCP 0x10, ECN = ECT(0) = 0b10)
    // into dedicated UMEM slots so we can inspect exact wire TOS + checksum.
    let ect0_tos = (0x10u8 << 2) | 0b10;
    let ect0_pkt = build_ipv4_test_packet(ect0_tos);
    let pkt_len = ect0_pkt.len() as u32;
    let write_ect0_at = |binding: &BindingWorker, frame_idx: u64| -> u64 {
        let off = frame_idx << UMEM_FRAME_SHIFT;
        let dst = unsafe {
            binding
                .umem
                .area()
                .slice_mut_unchecked(off as usize, ect0_pkt.len())
                .expect("test umem frame")
        };
        dst.copy_from_slice(&ect0_pkt);
        off
    };

    // 1. Enqueue `queue_ecn - 1` (340) non-ECT filler frames (offset 0, zeroed
    //    bytes) so byte occupancy (~20 KB) is tiny compared to 31.25 MB buffer.
    for i in 0..(queue_ecn - 1) {
        let req = make_fill_on_slot_prepared_60b(
            IFINDEX,
            Q0,
            binding.slot,
            0,
            10_000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }

    // 2. Frame #340 (queue_pinned == 340 < 341): admitted, NOT CE-marked.
    let off_below = write_ect0_at(&binding, 1);
    let req_below = PreparedTxRequest {
        offset: off_below,
        len: pkt_len,
        recycle: PreparedTxRecycle::FillOnSlot(binding.slot),
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_TCP,
        flow_key: Some(test_session_key(20_001, 443)),
        egress_ifindex: IFINDEX,
        cos_queue_id: Some(Q0),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    };
    assert!(
        enqueue_prepared_into_cos(
            &mut binding,
            &forwarding,
            req_below,
            1_000,
            Some(&mut shared_recycles),
        )
        .is_ok()
    );
    let below_wire = binding
        .umem
        .area()
        .slice(off_below as usize, ect0_pkt.len())
        .unwrap();
    assert_eq!(ipv4_tos(below_wire), ect0_tos, "below queue_ecn must stay ECT(0)");
    assert_eq!(
        binding.cos.cos_interfaces[&IFINDEX].queues[0]
            .telemetry
            .drop_counters
            .admission_ecn_marked,
        0
    );

    // 3. Frame #341 (queue_pinned == 341 == queue_ecn): admitted AND CE-marked!
    let off_mark = write_ect0_at(&binding, 2);
    let req_mark = PreparedTxRequest {
        offset: off_mark,
        len: pkt_len,
        recycle: PreparedTxRecycle::FillOnSlot(binding.slot),
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_TCP,
        flow_key: Some(test_session_key(20_002, 443)),
        egress_ifindex: IFINDEX,
        cos_queue_id: Some(Q0),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    };
    assert!(
        enqueue_prepared_into_cos(
            &mut binding,
            &forwarding,
            req_mark,
            1_001,
            Some(&mut shared_recycles),
        )
        .is_ok()
    );
    let marked_wire = binding
        .umem
        .area()
        .slice(off_mark as usize, ect0_pkt.len())
        .unwrap();
    assert_eq!(
        ipv4_tos(marked_wire) & 0b11,
        0b11,
        "admitted ECT(0) frame at fill-frame ECN threshold must be CE-marked"
    );
    assert_eq!(ipv4_tos(marked_wire) >> 2, 0x10, "DSCP bits must be preserved");
    assert_eq!(
        ipv4_checksum(marked_wire),
        compute_ipv4_header_checksum(&marked_wire[14..34]),
        "incremental IPv4 header checksum must remain valid after CE mark"
    );
    assert_eq!(
        binding.cos.cos_interfaces[&IFINDEX].queues[0]
            .telemetry
            .drop_counters
            .admission_ecn_marked,
        1
    );

    // 4. Fill remaining non-ECT frames up to queue_cap (512), then send an
    //    ECT(0) frame that hits `fill_frame_exceeded`: must drop WITHOUT CE-marking.
    while binding.cos.cos_interfaces[&IFINDEX].queues[0]
        .hot
        .pinned_fill_frames
        < queue_cap as u32
    {
        let idx = binding.cos.cos_interfaces[&IFINDEX].queues[0]
            .hot
            .pinned_fill_frames as u16;
        let req = make_fill_on_slot_prepared_60b(IFINDEX, Q0, binding.slot, 0, 30_000 + idx % 16);
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                2_000 + idx as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    let marks_before_drop = binding.cos.cos_interfaces[&IFINDEX].queues[0]
        .telemetry
        .drop_counters
        .admission_ecn_marked;
    let off_drop = write_ect0_at(&binding, 3);
    let req_drop = PreparedTxRequest {
        offset: off_drop,
        len: pkt_len,
        recycle: PreparedTxRecycle::FillOnSlot(binding.slot),
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_TCP,
        flow_key: Some(test_session_key(20_003, 443)),
        egress_ifindex: IFINDEX,
        cos_queue_id: Some(Q0),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    };
    assert!(
        enqueue_prepared_into_cos(
            &mut binding,
            &forwarding,
            req_drop,
            3_000,
            Some(&mut shared_recycles),
        )
        .is_ok()
    );
    let dropped_wire = binding
        .umem
        .area()
        .slice(off_drop as usize, ect0_pkt.len())
        .unwrap();
    assert_eq!(
        ipv4_tos(dropped_wire),
        ect0_tos,
        "doomed fill-frame-dropped ECT(0) frame must NOT be ECN-marked"
    );
    let q = &binding.cos.cos_interfaces[&IFINDEX].queues[0];
    assert_eq!(q.telemetry.drop_counters.admission_ecn_marked, marks_before_drop);
    assert_eq!(q.telemetry.drop_counters.admission_buffer_drops, 1);
    assert_eq!(binding.tx_pipeline.pending_fill_frames.back(), Some(&off_drop));
}

/// #19311 `PreparedTxRecycle::FillOnSlotWithOffset` coverage:
/// Verifies both same-slot and cross-slot `FillOnSlotWithOffset { slot, offset }`
/// (VLAN push/pop headroom shift where `tx_offset != recycle_offset`) account
/// pinned fill frames identically and recycle the custom `recycle_offset` (not
/// `tx_offset`) upon fill-frame admission refusal.
#[test]
fn fill_on_slot_with_offset_refusal_preserves_custom_recycle_offset_19311() {
    const IFINDEX: i32 = 42;
    const Q0: u8 = 0;

    let root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![test_10g_shared_exact_queue_config(Q0, "be", 5)],
    );
    let fast = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        Q0,
        vec![(Q0, test_queue_fast_path(false, 0, None, None))],
        None,
        None,
    )
    .remove(&IFINDEX)
    .unwrap();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
    let forwarding = ForwardingState::default();
    let mut shared_recycles = Vec::new();
    let queue_cap = cos_fill_frame_queue_cap(binding.rx_fill_frames) as usize;
    assert_eq!(queue_cap, 16);

    // Fill queue to cap using FillOnSlotWithOffset (same-slot).
    for i in 0..queue_cap {
        let recycle_off = (i as u64) << UMEM_FRAME_SHIFT;
        let tx_off = recycle_off + 4; // VLAN pop shift
        let req = PreparedTxRequest {
            offset: tx_off,
            len: 60,
            recycle: PreparedTxRecycle::fill_on_slot(binding.slot, tx_off, recycle_off),
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: PROTO_UDP,
            flow_key: Some(test_session_key(10_000 + i as u16, 5201)),
            egress_ifindex: IFINDEX,
            cos_queue_id: Some(Q0),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: 0,
        };
        assert!(matches!(
            req.recycle,
            PreparedTxRecycle::FillOnSlotWithOffset { .. }
        ));
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot) as usize, queue_cap);

    // Refused same-slot FillOnSlotWithOffset must recycle `recycle_off`, NOT `tx_off`.
    let same_recycle_off = 20u64 << UMEM_FRAME_SHIFT;
    let same_tx_off = same_recycle_off + 4;
    let same_refused = PreparedTxRequest {
        offset: same_tx_off,
        len: 60,
        recycle: PreparedTxRecycle::fill_on_slot(binding.slot, same_tx_off, same_recycle_off),
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_UDP,
        flow_key: Some(test_session_key(19_999, 5201)),
        egress_ifindex: IFINDEX,
        cos_queue_id: Some(Q0),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    };
    assert!(
        enqueue_prepared_into_cos(
            &mut binding,
            &forwarding,
            same_refused,
            100,
            Some(&mut shared_recycles),
        )
        .is_ok()
    );
    assert_eq!(
        binding.tx_pipeline.pending_fill_frames,
        VecDeque::from([same_recycle_off]),
        "same-slot FillOnSlotWithOffset refusal must recycle custom recycle_offset"
    );

    // Refused cross-slot FillOnSlotWithOffset must push `(foreign_slot, recycle_off)`
    // into `shared_recycles`.
    let foreign_slot = binding.slot + 5;
    let cross_recycle_off = 25u64 << UMEM_FRAME_SHIFT;
    let cross_tx_off = cross_recycle_off + 4;
    let cross_refused = PreparedTxRequest {
        offset: cross_tx_off,
        len: 60,
        recycle: PreparedTxRecycle::fill_on_slot(foreign_slot, cross_tx_off, cross_recycle_off),
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_UDP,
        flow_key: Some(test_session_key(19_998, 5201)),
        egress_ifindex: IFINDEX,
        cos_queue_id: Some(Q0),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    };
    assert!(
        enqueue_prepared_into_cos(
            &mut binding,
            &forwarding,
            cross_refused,
            101,
            Some(&mut shared_recycles),
        )
        .is_ok()
    );
    assert_eq!(
        shared_recycles,
        vec![(foreign_slot, cross_recycle_off)],
        "cross-slot FillOnSlotWithOffset refusal must recycle custom recycle_offset to foreign slot"
    );
}

/// #19311 cross-NIC shared-UMEM multi-egress test:
/// Two egress bindings (`untrust0` slot 1 and `dmz0` slot 2) sharing one
/// `WorkerUmem` with ingress binding `trust0` (slot 0, ring=1024, rx_fill=2048).
/// Saturating queues on BOTH egress bindings with `FillOnSlot(0)` frames must
/// share the single `CosFillFrameLedger` for slot 0, capping total pinned
/// frames of slot 0 strictly `<= 1024` (and `<= 960` for non-strict-high) and
/// pushing every dropped cross-slot frame into `shared_recycles` for slot 0.
#[test]
fn cross_nic_shared_umem_ledger_bounds_ingress_slot_across_egress_bindings_19311() {
    const IF_UNTRUST: i32 = 101;
    const IF_DMZ: i32 = 102;
    const SLOT_TRUST: u32 = 0;
    const SLOT_UNTRUST: u32 = 1;
    const SLOT_DMZ: u32 = 2;
    const RING_ENTRIES: u32 = 1024;
    let rx_fill = rx_fill_frames_for_driver(None, RING_ENTRIES);

    let make_egress_binding = |slot: u32, ifindex: i32| {
        let mut root = test_cos_runtime_with_queues(
            10_000_000_000 / 8,
            vec![
                test_10g_shared_exact_queue_config(0, "be", 5),
                test_10g_shared_exact_queue_config(1, "af", 4),
            ],
        );
        enable_test_flow_fair(&mut root.queues[0]);
        root.queues[0].config.shared_exact = true;
        enable_test_flow_fair(&mut root.queues[1]);
        root.queues[1].config.shared_exact = true;
        let fast = test_cos_fast_interfaces(
            ifindex,
            ifindex,
            0,
            vec![
                (0, test_queue_fast_path(true, 0, None, None)),
                (1, test_queue_fast_path(true, 0, None, None)),
            ],
            None,
            None,
        )
        .remove(&ifindex)
        .unwrap();
        let mut b = BindingWorker::new_for_cos_drain_test(slot, 0, ifindex, root, fast);
        b.set_rx_fill_frames_for_test(RING_ENTRIES, rx_fill);
        b
    };

    let mut untrust = make_egress_binding(SLOT_UNTRUST, IF_UNTRUST);
    let mut dmz = make_egress_binding(SLOT_DMZ, IF_DMZ);
    untrust.umem.register_fill_slot(SLOT_TRUST, rx_fill);
    dmz.attach_shared_umem_for_test(untrust.umem.clone());
    assert!(untrust.umem.shares_allocation_with(&dmz.umem));

    let forwarding = ForwardingState::default();
    let mut shared_recycles = Vec::new();
    for i in 0..700 {
        let req = make_fill_on_slot_prepared_60b(
            IF_UNTRUST,
            0,
            SLOT_TRUST,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            10_000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut untrust,
                &forwarding,
                req,
                i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    for i in 0..700 {
        let req = make_fill_on_slot_prepared_60b(
            IF_DMZ,
            0,
            SLOT_TRUST,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            20_000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut dmz,
                &forwarding,
                req,
                1_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }

    let untrust_pinned = untrust.cos.cos_interfaces[&IF_UNTRUST].queues[0]
        .hot
        .pinned_fill_frames;
    let dmz_pinned = dmz.cos.cos_interfaces[&IF_DMZ].queues[0]
        .hot
        .pinned_fill_frames;
    assert_eq!(untrust_pinned, 512);
    assert_eq!(dmz_pinned, 384);
    assert_eq!(untrust.umem.cos_pinned_fill_frames(SLOT_TRUST), 896);
    assert_eq!(dmz.umem.cos_pinned_fill_frames(SLOT_TRUST), 896);
    assert_eq!(shared_recycles.len(), (700 - 512) + (700 - 384));
    assert!(
        shared_recycles
            .iter()
            .all(|&(slot, _)| slot == SLOT_TRUST),
        "all cross-slot admission drops must recycle back to ingress SLOT_TRUST"
    );

    // Even saturating a 3rd non-strict-high queue (dmz q1) stays within
    // `non_strict_high_ceiling` (960) < `slot_budget` (1024).
    for i in 0..200 {
        let req = make_fill_on_slot_prepared_60b(
            IF_DMZ,
            1,
            SLOT_TRUST,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            30_000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut dmz,
                &forwarding,
                req,
                2_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    assert!(
        untrust.umem.cos_pinned_fill_frames(SLOT_TRUST)
            <= cos_fill_frame_non_strict_high_ceiling(rx_fill),
        "aggregate non-strict-high pinned frames across egress bindings must never exceed non_strict_high_ceiling"
    );
}

/// #19311 counter lifecycle test:
/// Verifies zero leaks and zero underflows across EVERY queue transition:
/// enqueue, pop + `push_front` rollback, lazy `promote_to_flow_fair`, direct
/// FIFO settle (`settle_exact_prepared_fifo_submission`), direct FIFO drop
/// (`drain_exact_prepared_fifo_items_to_scratch`), `demote_prepared_cos_queue_to_local`
/// (BOTH failure rollback AND success demote), `reset_binding_cos_runtime`, and
/// direct `Drop` of `CoSInterfaceRuntime`.
#[test]
fn fill_frame_counter_lifecycle_push_pop_rollback_promote_demote_reset_drop_19311() {
    const IFINDEX: i32 = 42;
    const Q0: u8 = 0;

    // 1. Lazy flow-fair promotion (non-exact FIFO -> flow-fair on 2nd flow)
    //    + pop + push_front rollback + reset_binding_cos_runtime.
    {
        let mut root = test_cos_runtime_with_queues(
            1_000_000_000 / 8,
            vec![test_nonexact_queue_config(Q0, "be", 5)],
        );
        root.queues[0].config.flow_fair_eligible = true;
        let fast = test_cos_fast_interfaces(
            IFINDEX,
            IFINDEX,
            Q0,
            vec![(Q0, test_queue_fast_path(false, 0, None, None))],
            None,
            None,
        )
        .remove(&IFINDEX)
        .unwrap();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
        let forwarding = ForwardingState::default();
        let mut shared_recycles = Vec::new();

        for i in 0..3 {
            let req = make_fill_on_slot_prepared_60b(
                IFINDEX,
                Q0,
                binding.slot,
                (i as u64) << UMEM_FRAME_SHIFT,
                1001,
            );
            assert!(
                enqueue_prepared_into_cos(
                    &mut binding,
                    &forwarding,
                    req,
                    i as u64,
                    Some(&mut shared_recycles),
                )
                .is_ok()
            );
        }
        assert!(!binding.cos.cos_interfaces[&IFINDEX].queues[0].flow_fair());
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            3
        );
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 3);

        // Second distinct flow triggers lazy `promote_to_flow_fair` — count must be exact (4).
        let req2 = make_fill_on_slot_prepared_60b(
            IFINDEX,
            Q0,
            binding.slot,
            3 << UMEM_FRAME_SHIFT,
            1002,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req2,
                10,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
        assert!(binding.cos.cos_interfaces[&IFINDEX].queues[0].flow_fair());
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            4
        );
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 4);

        let popped =
            cos_queue_pop_front(&mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0])
                .expect("popped");
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            3
        );
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 3);
        cos_queue_push_front(
            &mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0],
            popped,
        );
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            4
        );
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 4);

        reset_binding_cos_runtime(&mut binding, Some(&mut shared_recycles));
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 0);
    }

    // 2. Direct FIFO exact settle + direct FIFO drop (`drain_exact_prepared_fifo_items_to_scratch`).
    {
        let root = test_cos_runtime_with_queues(
            10_000_000_000 / 8,
            vec![test_10g_shared_exact_queue_config(Q0, "exact-fifo", 1)],
        );
        let fast = test_cos_fast_interfaces(
            IFINDEX,
            IFINDEX,
            Q0,
            vec![(Q0, test_queue_fast_path(false, 0, None, None))],
            None,
            None,
        )
        .remove(&IFINDEX)
        .unwrap();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
        let forwarding = ForwardingState::default();
        let mut shared_recycles = Vec::new();

        for i in 0..3 {
            let req = make_fill_on_slot_prepared_60b(
                IFINDEX,
                Q0,
                binding.slot,
                (i as u64) << UMEM_FRAME_SHIFT,
                2000 + i as u16,
            );
            assert!(
                enqueue_prepared_into_cos(
                    &mut binding,
                    &forwarding,
                    req,
                    i as u64,
                    Some(&mut shared_recycles),
                )
                .is_ok()
            );
        }
        let bad_offset = (binding.umem.total_frames() as u64 + 8) << UMEM_FRAME_SHIFT;
        let bad_req = make_fill_on_slot_prepared_60b(IFINDEX, Q0, binding.slot, bad_offset, 2999);
        cos_queue_push_back(
            &mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0],
            CoSPendingTxItem::Prepared(bad_req),
        );
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 4);

        let mut scratch = Vec::new();
        let mut in_flight_recycles = crate::afxdp::InFlightPreparedRecycles::default();
        let mut in_flight_untracked = FastSet::default();
        let build = drain_exact_prepared_fifo_items_to_scratch(
            &mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0],
            &mut scratch,
            binding.umem.area(),
            &mut binding.tx_pipeline.free_tx_frames,
            &mut binding.tx_pipeline.pending_fill_frames,
            binding.slot,
            &mut shared_recycles,
            u64::MAX,
            u64::MAX,
        );
        assert!(matches!(
            build,
            crate::afxdp::cos::queue_service::ExactCoSScratchBuild::Drop { .. }
        ));
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 3);
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            3
        );
        let (pkts, _bytes) = settle_exact_prepared_fifo_submission(
            &mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0],
            &mut scratch,
            &mut in_flight_recycles,
            &mut in_flight_untracked,
            3,
        );
        assert_eq!(pkts, 3);
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 0);
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            0
        );
    }

    // 3. `demote_prepared_cos_queue_to_local` FAILURE rollback + SUCCESS demote
    //    + abrupt Drop of `CoSInterfaceRuntime`.
    {
        let mut root = test_cos_runtime_with_queues(
            10_000_000_000 / 8,
            vec![test_10g_shared_exact_queue_config(Q0, "exact", 1)],
        );
        enable_test_flow_fair(&mut root.queues[0]);
        let fast = test_cos_fast_interfaces(
            IFINDEX,
            IFINDEX,
            Q0,
            vec![(Q0, test_queue_fast_path(true, 0, None, None))],
            None,
            None,
        )
        .remove(&IFINDEX)
        .unwrap();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
        let forwarding = ForwardingState::default();
        let mut shared_recycles = Vec::new();

        for i in 0..5 {
            let req = make_fill_on_slot_prepared_60b(
                IFINDEX,
                Q0,
                binding.slot,
                (i as u64) << UMEM_FRAME_SHIFT,
                3000 + i as u16,
            );
            assert!(
                enqueue_prepared_into_cos(
                    &mut binding,
                    &forwarding,
                    req,
                    i as u64,
                    Some(&mut shared_recycles),
                )
                .is_ok()
            );
        }
        // Inject one out-of-range Prepared FillOnSlot item so
        // `clone_prepared_request_for_cos` returns `None`, forcing the
        // failure-rollback (`cos_queue_restore_front`) exit of demote.
        let bad_offset = (binding.umem.total_frames() as u64 + 16) << UMEM_FRAME_SHIFT;
        let bad_req = make_fill_on_slot_prepared_60b(IFINDEX, Q0, binding.slot, bad_offset, 3999);
        cos_queue_push_back(
            &mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0],
            CoSPendingTxItem::Prepared(bad_req),
        );
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 6);
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            6
        );
        {
            let area = binding.umem.area();
            let slot = binding.slot;
            let root_mut = binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap();
            assert!(
                !demote_prepared_cos_queue_to_local(
                    area,
                    &mut binding.tx_pipeline.free_tx_frames,
                    &mut binding.tx_pipeline.pending_fill_frames,
                    slot,
                    root_mut,
                    Some(Q0),
                    Some(&mut shared_recycles),
                ),
                "out-of-range prepared frame must trigger demote failure rollback"
            );
        }
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            6,
            "failed demote rollback must restore exact pre-demote pinned_fill_frames"
        );
        assert_eq!(
            binding.umem.cos_pinned_fill_frames(binding.slot),
            6,
            "failed demote rollback must restore exact pre-demote ledger count"
        );

        // Drain the bad item out (leaving 5 valid Prepared items), then run
        // the SUCCESS demote path.
        let mut all = cos_queue_drain_all(
            &mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0],
        );
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 0);
        all.retain(|item| !matches!(item, CoSPendingTxItem::Prepared(r) if r.offset == bad_offset));
        assert_eq!(all.len(), 5);
        for item in all {
            cos_queue_push_back(
                &mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0],
                item,
            );
        }
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 5);

        let area = binding.umem.area();
        let slot = binding.slot;
        let root_mut = binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap();
        assert!(demote_prepared_cos_queue_to_local(
            area,
            &mut binding.tx_pipeline.free_tx_frames,
            &mut binding.tx_pipeline.pending_fill_frames,
            slot,
            root_mut,
            Some(Q0),
            Some(&mut shared_recycles),
        ));
        assert_eq!(
            binding.cos.cos_interfaces[&IFINDEX].queues[0]
                .hot
                .pinned_fill_frames,
            0
        );
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 0);

        // Drain demoted Local items, re-enqueue Prepared items, and drop the
        // CoSInterfaceRuntime directly without calling reset_binding_cos_runtime.
        let _ = cos_queue_drain_all(
            &mut binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0],
        );
        binding.cos.cos_interfaces.get_mut(&IFINDEX).unwrap().queues[0]
            .hot
            .queued_bytes = 0;
        for i in 0..4 {
            let req = make_fill_on_slot_prepared_60b(
                IFINDEX,
                Q0,
                binding.slot,
                (i as u64) << UMEM_FRAME_SHIFT,
                4000 + i as u16,
            );
            assert!(
                enqueue_prepared_into_cos(
                    &mut binding,
                    &forwarding,
                    req,
                    100 + i as u64,
                    Some(&mut shared_recycles),
                )
                .is_ok()
            );
        }
        assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 4);
        binding.cos.cos_interfaces.remove(&IFINDEX);
        assert_eq!(
            binding.umem.cos_pinned_fill_frames(binding.slot),
            0,
            "dropping CoSQueueRuntime must release all remaining pinned fill frames from ledger"
        );
    }
}

/// #19311 non-interference under saturation:
/// Even AFTER `FillOnSlot` frames have saturated the queue/slot cap, BOTH
/// `PreparedTxRecycle::FreeTxFrame` AND `CoSPendingTxItem::Local` items must
/// still admit with 0 UMEM fill-frame drops and without changing
/// `pinned_fill_frames` or `cos_pinned_fill_frames`.
#[test]
fn local_and_free_tx_frame_items_do_not_consume_rx_fill_frame_budget_19311() {
    const IFINDEX: i32 = 42;
    const Q_PREP: u8 = 0;
    const Q_LOCAL: u8 = 1;
    let root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![
            test_10g_shared_exact_queue_config(Q_PREP, "be", 5),
            test_nonexact_queue_config(Q_LOCAL, "local-q", 4),
        ],
    );
    let fast = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        Q_PREP,
        vec![
            (Q_PREP, test_queue_fast_path(false, 0, None, None)),
            (Q_LOCAL, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    )
    .remove(&IFINDEX)
    .unwrap();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
    let forwarding = ForwardingState::default();
    let mut shared_recycles = Vec::new();

    // 1. Saturate Q_PREP to its FillOnSlot queue_cap (16 on 64-frame test pool).
    let queue_cap = cos_fill_frame_queue_cap(binding.rx_fill_frames) as usize;
    assert_eq!(queue_cap, 16);
    for i in 0..queue_cap {
        let req = make_fill_on_slot_prepared_60b(
            IFINDEX,
            Q_PREP,
            binding.slot,
            (i as u64) << UMEM_FRAME_SHIFT,
            5000 + i as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    assert_eq!(
        binding.cos.cos_interfaces[&IFINDEX].queues[0]
            .hot
            .pinned_fill_frames as usize,
        queue_cap
    );
    assert_eq!(
        binding.umem.cos_pinned_fill_frames(binding.slot) as usize,
        queue_cap
    );

    // 2. While Q_PREP is AT its FillOnSlot cap, enqueue 8 FreeTxFrame items:
    //    all 8 must be admitted with 0 drops and unchanged pinned_fill_frames.
    for i in 0..8 {
        let req = PreparedTxRequest {
            offset: ((20 + i) as u64) << UMEM_FRAME_SHIFT,
            len: 60,
            recycle: PreparedTxRecycle::FreeTxFrame,
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: PROTO_UDP,
            flow_key: Some(test_session_key(6000 + i as u16, 5201)),
            egress_ifindex: IFINDEX,
            cos_queue_id: Some(Q_PREP),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: 0,
        };
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                100 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    let q_prep = &binding.cos.cos_interfaces[&IFINDEX].queues[0];
    assert_eq!(cos_queue_len(q_prep), queue_cap + 8);
    assert_eq!(q_prep.hot.pinned_fill_frames as usize, queue_cap);
    assert_eq!(q_prep.telemetry.drop_counters.admission_buffer_drops, 0);
    assert_eq!(
        binding.umem.cos_pinned_fill_frames(binding.slot) as usize,
        queue_cap
    );

    // 3. Also saturate Q_LOCAL's FillOnSlot budget to hit slot_shared_limit (28),
    //    then enqueue CoSPendingTxItem::Local items directly via enqueue_cos_item:
    //    all Local items must be admitted with 0 drops and unchanged ledger count.
    for i in 0..12 {
        let req = make_fill_on_slot_prepared_60b(
            IFINDEX,
            Q_LOCAL,
            binding.slot,
            ((30 + i) as u64) << UMEM_FRAME_SHIFT,
            6500 + i as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                200 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    let pinned_before_local = binding.umem.cos_pinned_fill_frames(binding.slot);
    assert_eq!(
        pinned_before_local,
        cos_fill_frame_slot_shared_limit(binding.rx_fill_frames)
    );
    for i in 0..8 {
        let local = make_local_tx_request(IFINDEX, Q_LOCAL, 60, 7000 + i as u16);
        assert!(
            enqueue_cos_item_for_test(
                &mut binding,
                IFINDEX,
                Q_LOCAL,
                CoSPendingTxItem::Local(local),
                300 + i as u64,
            )
            .is_ok()
        );
    }
    let q_local = &binding.cos.cos_interfaces[&IFINDEX].queues[1];
    assert_eq!(q_local.hot.local_item_count, 8);
    assert_eq!(q_local.telemetry.drop_counters.admission_buffer_drops, 0);
    assert_eq!(
        binding.umem.cos_pinned_fill_frames(binding.slot),
        pinned_before_local,
        "Local items must never consume RX fill-frame budget"
    );
}

/// #19311 `worker/lifecycle.rs` RX backpressure accounting:
/// `rx_backpressure_backlog` includes CoS-pinned fill frames for `binding.slot`,
/// yet stays strictly below `max_pending_tx` under pure CoS saturation (so
/// strict-high RX polling is never paused), while combined pre-CoS + CoS
/// pressure reaches `max_pending_tx`.
#[test]
fn rx_backpressure_backlog_includes_cos_pinned_without_hol_blocking_19311() {
    const IFINDEX: i32 = 42;
    const Q0: u8 = 0;
    const RING_ENTRIES: u32 = 1024;
    let rx_fill = rx_fill_frames_for_driver(None, RING_ENTRIES);

    let mut root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![test_10g_shared_exact_queue_config(Q0, "be", 5)],
    );
    enable_test_flow_fair(&mut root.queues[0]);
    root.queues[0].config.shared_exact = true;
    let fast = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        Q0,
        vec![(Q0, test_queue_fast_path(true, 0, None, None))],
        None,
        None,
    )
    .remove(&IFINDEX)
    .unwrap();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
    binding.set_rx_fill_frames_for_test(RING_ENTRIES, rx_fill);
    let forwarding = ForwardingState::default();
    let mut shared_recycles = Vec::new();

    for i in 0..600 {
        let req = make_fill_on_slot_prepared_60b(
            IFINDEX,
            Q0,
            binding.slot,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            7000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }

    assert_eq!(rx_backpressure_backlog(&binding), 512);
    assert!(
        rx_backpressure_backlog(&binding) < binding.tx_pipeline.max_pending_tx,
        "CoS saturation alone must NOT pause RX polling and HOL-block strict-high traffic"
    );

    let needed = binding.tx_pipeline.max_pending_tx - 512;
    for i in 0..needed {
        binding
            .tx_pipeline
            .pending_tx_prepared
            .push_back(make_fill_on_slot_prepared_60b(
                IFINDEX,
                Q0,
                binding.slot,
                0,
                8000 + (i % 16) as u16,
            ));
    }
    assert_eq!(
        rx_backpressure_backlog(&binding),
        binding.tx_pipeline.max_pending_tx
    );
}

/// #19311 pure budget helpers, tiny-pool headroom, ECN pressure, and
/// `CosFillFrameLedger` overflow (>16 slots) + unset-capacity sentinel (`0`).
#[test]
fn cos_fill_frame_budget_helpers_and_ledger_overflow_invariants_19311() {
    for &ring in &[64u32, 128, 1024, 2048, 4096, 8192] {
        let rx_fill = rx_fill_frames_for_driver(None, ring);
        let slot_budget = cos_fill_frame_slot_budget(rx_fill);
        let non_sh = cos_fill_frame_non_strict_high_ceiling(rx_fill);
        let sh_reserve = cos_fill_frame_strict_high_reserve(rx_fill);
        let queue_cap = cos_fill_frame_queue_cap(rx_fill);
        let shared = cos_fill_frame_slot_shared_limit(rx_fill);
        let headroom_min = cos_fill_frame_queue_headroom_min(rx_fill);
        assert!(slot_budget < rx_fill, "ring={ring}: must keep fill headroom");
        assert!(queue_cap < shared, "ring={ring}: single queue cannot consume shared pool");
        assert!(shared < non_sh, "ring={ring}: must reserve quiet-queue headroom");
        assert!(non_sh < slot_budget, "ring={ring}: must reserve strict-high tail");
        assert_eq!(non_sh + sh_reserve, slot_budget);
        assert!(headroom_min >= 1 && headroom_min < queue_cap);
        assert!(!cos_fill_frame_admission_exceeded(rx_fill, 5, 0, 0));
        assert!(cos_fill_frame_admission_exceeded(rx_fill, 5, queue_cap, queue_cap));
        assert!(cos_fill_frame_admission_exceeded(rx_fill, 5, headroom_min, shared));
        assert!(!cos_fill_frame_admission_exceeded(rx_fill, 5, headroom_min - 1, shared));
        assert!(cos_fill_frame_admission_exceeded(rx_fill, 5, 0, non_sh));
        assert!(!cos_fill_frame_admission_exceeded(rx_fill, 0, 0, non_sh));
        assert!(cos_fill_frame_admission_exceeded(rx_fill, 0, 0, slot_budget));
        // ECN pressure: quiet strict-high ignores low-priority shared-pool saturation.
        assert!(!cos_fill_frame_ecn_pressure(rx_fill, 0, 0, shared));
        assert!(cos_fill_frame_ecn_pressure(rx_fill, 5, 0, shared));
    }

    // Tiny pools (rx_fill_frames = 4..=16) reserve strict-high headroom cleanly
    // whenever slot_budget >= 2, and degenerate 0..=3 never panic or divide by 0.
    for rx_fill in 0..=16 {
        assert!(!cos_fill_frame_admission_exceeded(rx_fill, 5, 0, 0));
        assert!(!cos_fill_frame_admission_exceeded(rx_fill, 0, 0, 0));
        let budget = cos_fill_frame_slot_budget(rx_fill);
        let non_sh = cos_fill_frame_non_strict_high_ceiling(rx_fill);
        if budget >= 2 {
            assert!(
                non_sh < budget,
                "rx_fill={rx_fill}: tiny pool with slot_budget={budget} must keep strict-high reserve"
            );
            assert!(cos_fill_frame_admission_exceeded(rx_fill, 5, 0, non_sh));
            assert!(!cos_fill_frame_admission_exceeded(rx_fill, 0, 0, non_sh));
        }
        assert!(cos_fill_frame_admission_exceeded(rx_fill, 0, 0, budget));
    }

    // Ledger inline + overflow (>16 slots) and `inc_pinned` unset-capacity sentinel (`0`):
    // pushing before `ensure_slot_state` must NOT pin slot capacity at `1`.
    let ledger = CosFillFrameLedger::new();
    ledger.inc_pinned(99);
    assert_eq!(ledger.ensure_slot_state(99, 2048), (2048, 1));
    ledger.dec_pinned(99);
    assert_eq!(ledger.pinned_frames(99), 0);

    for slot in 0..24u32 {
        ledger.register_slot(slot, 2048);
        assert_eq!(ledger.rx_fill_frames(slot), Some(2048));
        ledger.inc_pinned(slot);
        ledger.inc_pinned(slot);
        assert_eq!(ledger.pinned_frames(slot), 2);
    }
    // Also exercise overflow unset-capacity sentinel (>16 inline slots already full).
    ledger.inc_pinned(777);
    assert_eq!(ledger.ensure_slot_state(777, 4096), (4096, 1));
    ledger.dec_pinned(777);
    assert_eq!(ledger.pinned_frames(777), 0);

    for slot in 0..24u32 {
        ledger.dec_pinned(slot);
        ledger.dec_pinned(slot);
        assert_eq!(ledger.pinned_frames(slot), 0);
    }
}
