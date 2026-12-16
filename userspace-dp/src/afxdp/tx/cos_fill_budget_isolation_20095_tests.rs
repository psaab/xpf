//! Regression tests for #20095: best-effort fill-budget backlog must not
//! starve guaranteed/exact non-strict-high queues down to the 16-item quiet
//! headroom or falsely CE-mark their ECT packets.

use super::*;
use crate::afxdp::bind::rx_fill_frames_for_driver;
use crate::afxdp::cos::{
    cos_fill_frame_admission_exceeded_for_class, cos_fill_frame_best_effort_quiet_ceiling,
    cos_fill_frame_best_effort_slot_cap, cos_fill_frame_ecn_pressure_for_class,
    cos_fill_frame_queue_headroom_min, cos_fill_frame_slot_budget,
    cos_fill_frame_slot_shared_limit, cos_fill_frame_strict_high_reserve, cos_queue_len,
};
use crate::afxdp::test_support::{
    build_ipv4_test_packet, enable_test_flow_fair, ipv4_tos, test_cos_fast_interfaces,
    test_cos_runtime_with_queues, test_queue_fast_path, test_session_key,
};
use crate::afxdp::worker::reset_binding_cos_runtime;

fn make_be_queue(queue_id: u8, name: &str, priority: u8) -> CoSQueueConfig {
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
        buffer_bytes: 4 * 1024 * 1024,
        codel_target_ns: 0,
    }
}

fn make_exact_queue(queue_id: u8, name: &str, priority: u8) -> CoSQueueConfig {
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

fn make_prepared_60b(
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

#[test]
fn best_effort_flood_does_not_starve_non_strict_high_exact_queue_20095() {
    const IFINDEX: i32 = 42;
    const RING_ENTRIES: u32 = 1024;
    let rx_fill = rx_fill_frames_for_driver(None, RING_ENTRIES);
    assert_eq!(rx_fill, 2048);

    // Two best-effort queues (prio 5) + one non-strict-high guaranteed exact
    // queue (prio 5) + one strict-high queue (prio 0).
    let mut root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![
            make_be_queue(0, "be-a", 5),
            make_be_queue(1, "be-b", 5),
            make_exact_queue(2, "exact-prio5", 5),
            make_be_queue(3, "network-control", 0),
        ],
    );
    enable_test_flow_fair(&mut root.queues[2]);
    root.queues[2].config.shared_exact = true;

    let fast = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(true, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    )
    .remove(&IFINDEX)
    .unwrap();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
    binding.set_rx_fill_frames_for_test(RING_ENTRIES, rx_fill);
    let forwarding = ForwardingState::default();
    let mut shared_recycles = Vec::new();

    // Flood BOTH best-effort queues well past queue_cap.
    for qid in [0u8, 1u8] {
        for i in 0..700usize {
            let req = make_prepared_60b(
                IFINDEX,
                qid,
                binding.slot,
                ((i % 64) as u64) << UMEM_FRAME_SHIFT,
                10_000 + u16::from(qid) * 100 + (i % 16) as u16,
            );
            assert!(
                enqueue_prepared_into_cos(
                    &mut binding,
                    &forwarding,
                    req,
                    (u64::from(qid) * 1000) + i as u64,
                    Some(&mut shared_recycles),
                )
                .is_ok()
            );
        }
    }

    let be_total = binding.umem.cos_pinned_fill_frames(binding.slot);
    assert!(
        be_total <= cos_fill_frame_best_effort_quiet_ceiling(rx_fill),
        "flooded best-effort queues pinned {be_total}, exceeding best_effort_quiet_ceiling ({})",
        cos_fill_frame_best_effort_quiet_ceiling(rx_fill),
    );
    assert!(
        be_total < cos_fill_frame_slot_shared_limit(rx_fill),
        "best-effort flood must leave substantial headroom below slot_shared_limit"
    );

    // Now enqueue 256 packets into the non-strict-high guaranteed/exact queue
    // (16x larger than the broken 16-item quiet headroom). ALL 256 must admit
    // with ZERO admission drops.
    const EXACT_BURST: usize = 256;
    for i in 0..EXACT_BURST {
        let req = make_prepared_60b(
            IFINDEX,
            2,
            binding.slot,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            20_000 + (i % 16) as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                5_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }

    let exact_q = &binding.cos.cos_interfaces[&IFINDEX].queues[2];
    assert_eq!(
        cos_queue_len(exact_q),
        EXACT_BURST,
        "non-strict-high exact queue must admit all {EXACT_BURST} packets under best-effort flood"
    );
    assert_eq!(
        exact_q.telemetry.drop_counters.admission_buffer_drops, 0,
        "exact queue must suffer 0 admission drops under best-effort flood"
    );

    // Strict-high reserve (64) and total slot budget (1024) remain intact.
    let reserve = cos_fill_frame_strict_high_reserve(rx_fill) as usize;
    for i in 0..reserve {
        let req = make_prepared_60b(
            IFINDEX,
            3,
            binding.slot,
            ((i % 64) as u64) << UMEM_FRAME_SHIFT,
            30_000 + i as u16,
        );
        assert!(
            enqueue_prepared_into_cos(
                &mut binding,
                &forwarding,
                req,
                9_000 + i as u64,
                Some(&mut shared_recycles),
            )
            .is_ok()
        );
    }
    assert_eq!(
        binding.cos.cos_interfaces[&IFINDEX].queues[3]
            .telemetry
            .drop_counters
            .admission_buffer_drops,
        0
    );
    assert!(binding.umem.cos_pinned_fill_frames(binding.slot) <= cos_fill_frame_slot_budget(rx_fill));

    // Reset releases both total and best-effort ledger counters cleanly.
    reset_binding_cos_runtime(&mut binding, Some(&mut shared_recycles));
    assert_eq!(binding.umem.cos_pinned_fill_frames(binding.slot), 0);
}

#[test]
fn best_effort_occupancy_does_not_false_ecn_mark_quiet_exact_queue_20095() {
    const IFINDEX: i32 = 42;
    const RING_ENTRIES: u32 = 1024;
    let rx_fill = rx_fill_frames_for_driver(None, RING_ENTRIES);

    // Pure predicate checks: 528 best-effort frames pinned (well past 512*2/3=341,
    // even if combined with 70 guaranteed frames to exceed 597):
    // - quiet exact queue (queue_pinned=10, guaranteed_pinned=10) -> NO ECN
    // - best-effort queue -> ECN fires
    assert!(
        !cos_fill_frame_ecn_pressure_for_class(rx_fill, 5, true, true, 10, 620, 560),
        "best-effort backlog must not trigger ECN pressure on a quiet guaranteed/exact queue"
    );
    assert!(
        cos_fill_frame_ecn_pressure_for_class(rx_fill, 5, false, false, 10, 620, 560),
        "best-effort queue must still experience fill-budget ECN pressure"
    );
    assert!(
        cos_fill_frame_ecn_pressure_for_class(rx_fill, 5, true, true, 341, 341, 0),
        "exact queue must still ECN-mark based on its own occupancy"
    );
    assert!(
        cos_fill_frame_admission_exceeded_for_class(
            rx_fill,
            5,
            false,
            false,
            cos_fill_frame_queue_headroom_min(rx_fill),
            cos_fill_frame_best_effort_slot_cap(rx_fill),
            cos_fill_frame_best_effort_slot_cap(rx_fill),
        ),
        "backlogged best-effort queue must stop at best_effort_slot_cap"
    );

    // End-to-end ECT(0) enqueue into a quiet exact queue while best-effort is flooded:
    // packet IPv4 TOS must stay ECT(0) (0x02), NOT CE (0x03).
    let mut root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![
            make_be_queue(0, "be-a", 5),
            make_be_queue(1, "be-b", 5),
            make_exact_queue(2, "exact-prio5", 5),
        ],
    );
    enable_test_flow_fair(&mut root.queues[2]);
    root.queues[2].config.shared_exact = true;

    let fast = test_cos_fast_interfaces(
        IFINDEX,
        IFINDEX,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(true, 0, None, None)),
        ],
        None,
        None,
    )
    .remove(&IFINDEX)
    .unwrap();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFINDEX, root, fast);
    binding.set_rx_fill_frames_for_test(RING_ENTRIES, rx_fill);
    let forwarding = ForwardingState::default();
    let mut shared_recycles = Vec::new();

    for qid in [0u8, 1u8] {
        for i in 0..600usize {
            let req = make_prepared_60b(
                IFINDEX,
                qid,
                binding.slot,
                ((i % 64) as u64) << UMEM_FRAME_SHIFT,
                10_000 + u16::from(qid) * 100 + (i % 16) as u16,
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
    }

    // Write a valid IPv4 ECT(0) packet into UMEM slot 5 and enqueue into exact queue 2.
    let offset = 5u64 << UMEM_FRAME_SHIFT;
    let mut pkt = build_ipv4_test_packet(64);
    pkt[15] = (pkt[15] & !0x03) | 0x02; // ECT(0)
    let len = pkt.len() as u32;
    binding
        .umem
        .area_mut()
        .expect("unique test umem")
        .slice_mut(offset as usize, pkt.len())
        .expect("umem slice")
        .copy_from_slice(&pkt);
    let mut req = make_prepared_60b(IFINDEX, 2, binding.slot, offset, 44_444);
    req.len = len;
    assert!(
        enqueue_prepared_into_cos(
            &mut binding,
            &forwarding,
            req,
            9_999,
            Some(&mut shared_recycles),
        )
        .is_ok()
    );
    let after = binding
        .umem
        .area()
        .slice(offset as usize, pkt.len())
        .expect("umem slice after");
    assert_eq!(
        ipv4_tos(after) & 0x03,
        0x02,
        "quiet guaranteed/exact ECT(0) packet must NOT be CE-marked due to best-effort backlog"
    );
}
