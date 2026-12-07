use super::umem_accounting::{
    BindingDebugFrameSample, BindingUmemSample, apportion_largest_remainder_for_test,
    binding_umem_total_frames, compute_debug_frame_verdicts, compute_umem_inflight_frames,
    compute_umem_inflight_frames_into, debug_frame_verdicts_for_bindings,
    publish_umem_inflight_frames,
};
use super::*;

fn make_private_binding(
    slot: u32,
    ifindex: i32,
    total_frames: u32,
    kernel_fill_count: u32,
    pending_fill_count: u32,
    free_tx_count: u32,
) -> BindingWorker {
    let mut b = BindingWorker::new_for_mirror_test(slot, 0, ifindex, 0);
    let umem = WorkerUmem::new_for_test(total_frames).expect("private test umem");
    b.umem = umem;
    b.live
        .umem_total_frames
        .store(total_frames, Ordering::Relaxed);
    b.tx_pipeline.free_tx_frames.clear();
    b.tx_pipeline.pending_fill_frames.clear();

    let mut next_idx = 0u32;
    for _ in 0..free_tx_count {
        b.tx_pipeline
            .free_tx_frames
            .push_back((next_idx as u64) << UMEM_FRAME_SHIFT);
        next_idx += 1;
    }
    for _ in 0..pending_fill_count {
        b.tx_pipeline
            .pending_fill_frames
            .push_back((next_idx as u64) << UMEM_FRAME_SHIFT);
        next_idx += 1;
    }
    if kernel_fill_count > 0 {
        let mut fill = b.xsk.device.fill(kernel_fill_count);
        let inserted = fill.insert(
            (next_idx..next_idx + kernel_fill_count)
                .map(|idx| (idx as u64) << UMEM_FRAME_SHIFT),
        );
        fill.commit();
        assert_eq!(inserted, kernel_fill_count);
    }
    b
}

fn make_shared_group(per_binding: &[(u32, i32, u32, u32, u32, u32)]) -> Vec<BindingWorker> {
    let group_total: u32 = per_binding.iter().map(|t| t.2).sum();
    let shared_umem = WorkerUmem::new_for_test(group_total).expect("shared group test umem");
    let mut next_idx = 0u32;
    per_binding
        .iter()
        .map(
            |&(slot, ifindex, carve_out, kernel_fill_count, pending_fill_count, free_tx_count)| {
                let mut b = BindingWorker::new_for_mirror_test(slot, 0, ifindex, 0);
                b.umem = shared_umem.clone();
                b.live
                    .umem_total_frames
                    .store(carve_out, Ordering::Relaxed);
                b.tx_pipeline.free_tx_frames.clear();
                b.tx_pipeline.pending_fill_frames.clear();
                b.tx_pipeline.tx_submit_ns =
                    vec![TX_SIDECAR_UNSTAMPED; group_total as usize].into_boxed_slice();
                for _ in 0..free_tx_count {
                    b.tx_pipeline
                        .free_tx_frames
                        .push_back((next_idx as u64) << UMEM_FRAME_SHIFT);
                    next_idx += 1;
                }
                for _ in 0..pending_fill_count {
                    b.tx_pipeline
                        .pending_fill_frames
                        .push_back((next_idx as u64) << UMEM_FRAME_SHIFT);
                    next_idx += 1;
                }
                if kernel_fill_count > 0 {
                    let mut fill = b.xsk.device.fill(kernel_fill_count);
                    let inserted = fill.insert(
                        (next_idx..next_idx + kernel_fill_count)
                            .map(|idx| (idx as u64) << UMEM_FRAME_SHIFT),
                    );
                    fill.commit();
                    assert_eq!(inserted, kernel_fill_count);
                }
                // Advance past any unplaced frames reserved for this binding's carve-out.
                let placed = free_tx_count + pending_fill_count + kernel_fill_count;
                if carve_out > placed {
                    next_idx += carve_out - placed;
                }
                b
            },
        )
        .collect()
}

#[test]
fn private_umem_idle_and_active_inflight_accounting_19419() {
    // 64 total = 32 kernel_fill + 16 pending_fill + 16 free_tx -> 0 inflight.
    let idle = make_private_binding(0, 4, 64, 32, 16, 16);
    // 64 total = 20 kernel_fill + 10 pending_fill + 16 free_tx -> 18 inflight.
    let active = make_private_binding(1, 5, 64, 20, 10, 16);
    let bindings = vec![idle, active];

    publish_umem_inflight_frames(&bindings);

    assert_eq!(
        bindings[0].live.umem_inflight_frames.load(Ordering::Relaxed),
        0,
        "idle private UMEM binding must report 0 inflight frames"
    );
    assert_eq!(
        bindings[1].live.umem_inflight_frames.load(Ordering::Relaxed),
        18,
        "active private UMEM binding must report exact non-idle frame count"
    );
}

#[test]
fn two_nic_shared_umem_idle_reports_zero_inflight_19419() {
    // Two bindings share one 128-frame UMEM (64 carve-out each).
    // Pre-fix bug computed 128 - 64 = 64 (>= umem_total_frames = 64 -> 100%).
    let bindings = make_shared_group(&[
        (0, 6, 64, 32, 16, 16),
        (1, 5, 64, 32, 16, 16),
    ]);
    assert_eq!(bindings[0].umem.total_frames(), 128);
    assert_eq!(bindings[1].umem.total_frames(), 128);
    assert!(bindings[0].umem.shares_allocation_with(&bindings[1].umem));

    publish_umem_inflight_frames(&bindings);

    assert_eq!(
        bindings[0].live.umem_inflight_frames.load(Ordering::Relaxed),
        0,
        "idle 2-NIC shared-UMEM binding 0 must report 0 inflight (not group_total - own_idle)"
    );
    assert_eq!(
        bindings[1].live.umem_inflight_frames.load(Ordering::Relaxed),
        0,
        "idle 2-NIC shared-UMEM binding 1 must report 0 inflight"
    );
}

#[test]
fn three_nic_shared_umem_idle_and_mixed_private_19419() {
    // 3-NIC shared group (64 each = 192 region) + 1 private binding (64, 12 inflight).
    let mut bindings = make_shared_group(&[
        (0, 5, 64, 32, 16, 16),
        (1, 6, 64, 32, 16, 16),
        (2, 7, 64, 32, 16, 16),
    ]);
    bindings.push(make_private_binding(3, 4, 64, 20, 16, 16));

    publish_umem_inflight_frames(&bindings);

    for (idx, b) in bindings[..3].iter().enumerate() {
        assert_eq!(
            b.live.umem_inflight_frames.load(Ordering::Relaxed),
            0,
            "idle 3-NIC shared-UMEM member {idx} must report 0 inflight"
        );
    }
    assert_eq!(
        bindings[3].live.umem_inflight_frames.load(Ordering::Relaxed),
        12,
        "private sibling on the same worker must keep independent accounting"
    );
}

#[test]
fn shared_umem_cross_nic_inflight_and_no_false_leak_19419() {
    // Binding 0 (slot 0) received 10 frames from its fill ring and forwarded
    // them zero-copy to binding 1 (slot 1): 4 queued in binding 1's
    // pending_tx_prepared and 6 submitted on binding 1's TX ring
    // (outstanding_tx = 6, in_flight_prepared_recycles = 6).
    let mut bindings = make_shared_group(&[
        (0, 5, 64, 22, 16, 16), // 54 idle (10 out on cross-NIC forward)
        (1, 6, 64, 32, 16, 16), // 64 idle of its own
    ]);

    for i in 0..4u64 {
        bindings[1]
            .tx_pipeline
            .pending_tx_prepared
            .push_back(PreparedTxRequest {
                offset: (i + 54) << UMEM_FRAME_SHIFT,
                len: 64,
                recycle: PreparedTxRecycle::FillOnSlot(0),
                expected_ports: None,
                expected_addr_family: libc::AF_INET as u8,
                expected_protocol: PROTO_TCP,
                flow_key: None,
                egress_ifindex: 6,
                cos_queue_id: None,
                dscp_rewrite: None,
                mirror_clone: false,
                overlap_admissions: None,
                enqueue_ns: 0,
            });
    }
    bindings[1].tx_pipeline.outstanding_tx = 6;
    for i in 4..10u64 {
        bindings[1].tx_pipeline.in_flight_prepared_recycles.insert(
            (i + 54) << UMEM_FRAME_SHIFT,
            PreparedTxRecycle::FillOnSlot(0),
        );
    }

    publish_umem_inflight_frames(&bindings);

    assert_eq!(
        bindings[0].live.umem_inflight_frames.load(Ordering::Relaxed),
        10,
        "ingress binding whose 10 frames are in flight on peer must report 10 inflight"
    );
    assert_eq!(
        bindings[1].live.umem_inflight_frames.load(Ordering::Relaxed),
        0,
        "egress peer with all 64 own idle frames intact must report 0 inflight (sum == 10, no double-count)"
    );

    // Debug frame-leak verdict must recognize all 128 frames across the shared
    // group (54 on slot 0 + 74 on slot 1 = 128/128, leak = 0) and must NOT
    // double-count outstanding_tx + in_flight_prepared_recycles.
    let verdicts = debug_frame_verdicts_for_bindings(&bindings);
    assert_eq!(verdicts.len(), 2);
    for (idx, v) in verdicts.iter().enumerate() {
        assert_eq!(v.binding_expected, 64, "member {idx} expected carve-out");
        assert_eq!(v.group_members, 2, "member {idx} group size");
        assert_eq!(v.group_expected, 128, "member {idx} group expected");
        assert_eq!(v.group_accounted, 128, "member {idx} group accounted");
        assert_eq!(
            v.group_leak, 0,
            "cross-NIC zero-copy in-flight frames must NOT trigger FRAME_LEAK"
        );
    }
}

#[test]
fn shared_umem_real_leak_is_detected_in_inflight_and_debug_verdict_19419() {
    // 5 frames genuinely leaked from binding 0, 3 frames leaked from binding 1.
    let bindings = make_shared_group(&[
        (0, 5, 64, 27, 16, 16), // 59 idle (5 leaked)
        (1, 6, 64, 29, 16, 16), // 61 idle (3 leaked)
    ]);

    publish_umem_inflight_frames(&bindings);

    let inf0 = bindings[0].live.umem_inflight_frames.load(Ordering::Relaxed);
    let inf1 = bindings[1].live.umem_inflight_frames.load(Ordering::Relaxed);
    assert_eq!(inf0, 5);
    assert_eq!(inf1, 3);
    assert_eq!(inf0 + inf1, 8, "group sum must equal exact total leaked frames");

    let verdicts = debug_frame_verdicts_for_bindings(&bindings);
    assert_eq!(verdicts[0].group_accounted, 120);
    assert_eq!(verdicts[0].group_expected, 128);
    assert_eq!(verdicts[0].group_leak, 8);
    assert_eq!(verdicts[1].group_leak, 8);
}

#[test]
fn shared_umem_idle_migration_and_partial_leak_conservation_19419() {
    // Case A: Idle 2-NIC group after 500 frames migrated from binding 0 to
    // binding 1's idle pool (e.g., cross-slot fallback / F-149 backstop).
    let idle_migrated = vec![
        BindingUmemSample {
            allocation_id: 1,
            region_total_frames: 81_920,
            binding_total_frames: 40_960,
            idle_frames: 40_460,
        },
        BindingUmemSample {
            allocation_id: 1,
            region_total_frames: 81_920,
            binding_total_frames: 40_960,
            idle_frames: 41_460,
        },
    ];
    assert_eq!(
        compute_umem_inflight_frames(&idle_migrated),
        vec![0, 0],
        "inter-binding idle migration with 0 group inflight must report 0 on all members"
    );

    // Case B: 500 frames migrated 0 -> 1 AND 1000 genuinely inflight/leaked from 0.
    let migrated_plus_leak = vec![
        BindingUmemSample {
            allocation_id: 1,
            region_total_frames: 81_920,
            binding_total_frames: 40_960,
            idle_frames: 39_460, // raw deficit 1500
        },
        BindingUmemSample {
            allocation_id: 1,
            region_total_frames: 81_920,
            binding_total_frames: 40_960,
            idle_frames: 41_460, // surplus 500
        },
    ];
    assert_eq!(
        compute_umem_inflight_frames(&migrated_plus_leak),
        vec![1000, 0],
        "surplus on peer must cancel migrated deficit so exact true inflight 1000 is published"
    );

    // Case C: 3-NIC group with 200 migrated 0 -> 2, 300 leaked on 0, 100 leaked on 1.
    // Raw deficits: [500, 100, 0] (sum 600), group_inflight = 3000 - 2600 = 400.
    let three_nic_migrated = vec![
        BindingUmemSample {
            allocation_id: 7,
            region_total_frames: 3000,
            binding_total_frames: 1000,
            idle_frames: 500,
        },
        BindingUmemSample {
            allocation_id: 7,
            region_total_frames: 3000,
            binding_total_frames: 1000,
            idle_frames: 900,
        },
        BindingUmemSample {
            allocation_id: 7,
            region_total_frames: 3000,
            binding_total_frames: 1000,
            idle_frames: 1200,
        },
    ];
    let got = compute_umem_inflight_frames(&three_nic_migrated);
    assert_eq!(got, vec![333, 67, 0]);
    assert_eq!(
        got.iter().copied().sum::<u32>(),
        400,
        "Hamilton apportionment must conserve group_inflight exactly"
    );

    // Case D: Real snap-split-fw0.json mlx5 zero-copy idle profile:
    // two 40960-frame shared bindings (81920 group total) with ~8190 HW RQ WQEs
    // posted on each NIC (32770 and 32771 idle) + one 40960 private virtio NIC.
    let fw0_profile = vec![
        BindingUmemSample {
            allocation_id: 10,
            region_total_frames: 81_920,
            binding_total_frames: 40_960,
            idle_frames: 32_770,
        },
        BindingUmemSample {
            allocation_id: 10,
            region_total_frames: 81_920,
            binding_total_frames: 40_960,
            idle_frames: 32_771,
        },
        BindingUmemSample {
            allocation_id: 20,
            region_total_frames: 40_960,
            binding_total_frames: 40_960,
            idle_frames: 40_960,
        },
    ];
    assert_eq!(
        compute_umem_inflight_frames(&fw0_profile),
        vec![8_190, 8_189, 0],
        "mlx5 zero-copy shared bindings must report ~20% HW RQ depth, not 49150/49149 (>=100%)"
    );
}

#[test]
fn debug_verdicts_separate_private_and_shared_groups_19419() {
    let verdicts = compute_debug_frame_verdicts(&[
        BindingDebugFrameSample {
            allocation_id: 1,
            region_total_frames: 81_920,
            binding_total_frames: 40_960,
            fill_pending: 30_000,
            rx_avail: 0,
            accounted_frames: 40_000,
        },
        BindingDebugFrameSample {
            allocation_id: 1,
            region_total_frames: 81_920,
            binding_total_frames: 40_960,
            fill_pending: 32_768,
            rx_avail: 0,
            accounted_frames: 41_920,
        },
        BindingDebugFrameSample {
            allocation_id: 2,
            region_total_frames: 40_960,
            binding_total_frames: 40_960,
            fill_pending: 32_763,
            rx_avail: 0,
            accounted_frames: 40_955,
        },
    ]);
    assert_eq!(verdicts[0].binding_expected, 40_960);
    assert_eq!(verdicts[0].binding_accounted, 40_000);
    assert_eq!(verdicts[0].fill_pending, 30_000);
    assert_eq!(verdicts[0].rx_avail, 0);
    assert_eq!(verdicts[0].group_members, 2);
    assert_eq!(verdicts[0].group_leak, 0);
    assert_eq!(verdicts[1].group_leak, 0);
    assert_eq!(verdicts[2].group_members, 1);
    assert_eq!(verdicts[2].group_leak, 5);
}

#[test]
fn shared_umem_excess_headroom_overflow_and_zero_weight_19419() {
    // (a) sum_deficit < group_inflight with excess <= sum(T_b - d_b):
    // region=250, carve-outs=[100, 100], idle=[20, 100] -> deficits=[80, 0],
    // group_inflight=130, excess=50, remaining headroom=[20, 100] (sum=120 >= 50).
    // Headroom-weighted excess gives [8, 42] -> [88, 42], preserving u_b <= T_b
    // (weighting by T_b=[100, 100] would have given [105, 25], violating u_0 <= 100).
    let headroom_bounded = vec![
        BindingUmemSample {
            allocation_id: 1,
            region_total_frames: 250,
            binding_total_frames: 100,
            idle_frames: 20,
        },
        BindingUmemSample {
            allocation_id: 1,
            region_total_frames: 250,
            binding_total_frames: 100,
            idle_frames: 100,
        },
    ];
    let got = compute_umem_inflight_frames(&headroom_bounded);
    assert_eq!(got, vec![88, 42]);
    assert_eq!(got.iter().copied().sum::<u32>(), 130);
    assert!(got[0] <= 100 && got[1] <= 100);

    // (b) sum_deficit < group_inflight with excess > sum(T_b - d_b):
    // region=300, carve-outs=[100, 100], idle=[20, 20] -> deficits=[80, 80],
    // group_inflight=260, excess=100 > sum_headroom=40 -> falls back to T_b
    // weights [100, 100] -> shares=[50, 50] -> [130, 130] (exact sum 260).
    let overflow = vec![
        BindingUmemSample {
            allocation_id: 2,
            region_total_frames: 300,
            binding_total_frames: 100,
            idle_frames: 20,
        },
        BindingUmemSample {
            allocation_id: 2,
            region_total_frames: 300,
            binding_total_frames: 100,
            idle_frames: 20,
        },
    ];
    let got_overflow = compute_umem_inflight_frames(&overflow);
    assert_eq!(got_overflow, vec![130, 130]);
    assert_eq!(got_overflow.iter().copied().sum::<u32>(), 260);

    // (c) sum_deficit < group_inflight with all binding_total_frames == 0:
    // triggers weight_sum == 0 equal-split fallback (5 across 3 -> [2, 2, 1]).
    let zero_weights = vec![
        BindingUmemSample {
            allocation_id: 3,
            region_total_frames: 5,
            binding_total_frames: 0,
            idle_frames: 0,
        },
        BindingUmemSample {
            allocation_id: 3,
            region_total_frames: 5,
            binding_total_frames: 0,
            idle_frames: 0,
        },
        BindingUmemSample {
            allocation_id: 3,
            region_total_frames: 5,
            binding_total_frames: 0,
            idle_frames: 0,
        },
    ];
    assert_eq!(compute_umem_inflight_frames(&zero_weights), vec![2, 2, 1]);
}

#[test]
fn hamilton_apportionment_ties_multi_leftover_and_empty_guards_19419() {
    // Empty and zero-total guards.
    assert_eq!(apportion_largest_remainder_for_test(10, &[]), Vec::<u64>::new());
    assert_eq!(
        apportion_largest_remainder_for_test(0, &[3, 5, 7]),
        vec![0, 0, 0]
    );
    // leftover == 2 with exact 3-way remainder tie: deterministic lowest-index tie-break.
    assert_eq!(
        apportion_largest_remainder_for_test(2, &[1, 1, 1]),
        vec![1, 1, 0]
    );
    assert_eq!(
        apportion_largest_remainder_for_test(5, &[1, 1, 1]),
        vec![2, 2, 1]
    );
    // weight_sum == 0 equal-split fallback with remainder.
    assert_eq!(
        apportion_largest_remainder_for_test(5, &[0, 0, 0]),
        vec![2, 2, 1]
    );
}

#[test]
fn shared_umem_over_64_bindings_heap_fallback_19419() {
    // 66-member shared group exceeds STACK_BINDING_FAST_CAP (64), exercising
    // heap fallback paths in compute_umem_inflight_frames_into,
    // compute_group_inflight, apportion_largest_remainder, and
    // publish_umem_inflight_frames.
    let count = 66usize;
    let carve_out = 10u32;
    let region_total = (count as u32) * carve_out; // 660

    // Pure sample test with migration (binding 65 holds +10 surplus; bindings
    // 0..65 each have raw deficit 2 -> sum_deficit=130, group_inflight=120).
    let mut samples = Vec::with_capacity(count);
    for i in 0..count {
        let idle = if i == count - 1 {
            carve_out + 10
        } else {
            carve_out - 2
        };
        samples.push(BindingUmemSample {
            allocation_id: 99,
            region_total_frames: region_total,
            binding_total_frames: carve_out,
            idle_frames: idle,
        });
    }
    let mut out = vec![0u32; count];
    compute_umem_inflight_frames_into(&samples, &mut out);
    assert_eq!(out[count - 1], 0, "surplus member must report 0 inflight");
    assert_eq!(
        out.iter().copied().sum::<u32>(),
        120,
        "heap-fallback Hamilton apportionment must conserve group_inflight exactly"
    );
    assert!(out[..count - 1].iter().all(|&v| v <= 2));

    // Real 66-binding BindingWorker slice exercising publish_umem_inflight_frames
    // heap path: 1 frame each (region=66), binding 0 missing 1 frame, rest idle.
    let shared_umem = WorkerUmem::new_for_test(count as u32).expect("66-member test umem");
    let bindings: Vec<BindingWorker> = (0..count)
        .map(|i| {
            let mut b = BindingWorker::new_for_mirror_test(i as u32, 0, (10 + i) as i32, 0);
            b.umem = shared_umem.clone();
            b.live.umem_total_frames.store(1, Ordering::Relaxed);
            b.tx_pipeline.free_tx_frames.clear();
            b.tx_pipeline.pending_fill_frames.clear();
            if i > 0 {
                b.tx_pipeline
                    .free_tx_frames
                    .push_back((i as u64) << UMEM_FRAME_SHIFT);
            }
            b
        })
        .collect();
    publish_umem_inflight_frames(&bindings);
    assert_eq!(
        bindings[0].live.umem_inflight_frames.load(Ordering::Relaxed),
        1
    );
    for (i, b) in bindings.iter().enumerate().skip(1) {
        assert_eq!(
            b.live.umem_inflight_frames.load(Ordering::Relaxed),
            0,
            "idle member {i} in 66-binding shared group must report 0"
        );
    }
}

#[test]
fn zero_binding_total_falls_back_to_region_total_19419() {
    let b = make_private_binding(0, 4, 64, 0, 0, 64);
    b.live.umem_total_frames.store(0, Ordering::Relaxed);
    assert_eq!(
        binding_umem_total_frames(&b),
        64,
        "binding_umem_total_frames must fall back to b.umem.total_frames() when live gauge is 0"
    );

    let verdicts = compute_debug_frame_verdicts(&[BindingDebugFrameSample {
        allocation_id: 42,
        region_total_frames: 64,
        binding_total_frames: 0,
        fill_pending: 0,
        rx_avail: 0,
        accounted_frames: 60,
    }]);
    assert_eq!(verdicts[0].binding_expected, 64);
    assert_eq!(verdicts[0].group_leak, 4);
}

#[test]
fn interleaved_shared_groups_and_private_binding_19419() {
    // [groupA, groupB, groupA, groupB, private] interleaved on one worker.
    let samples = vec![
        BindingUmemSample {
            allocation_id: 100, // groupA[0]: 10 inflight
            region_total_frames: 200,
            binding_total_frames: 100,
            idle_frames: 90,
        },
        BindingUmemSample {
            allocation_id: 200, // groupB[0]: idle (with +5 surplus from groupB[1])
            region_total_frames: 400,
            binding_total_frames: 200,
            idle_frames: 205,
        },
        BindingUmemSample {
            allocation_id: 100, // groupA[1]: 5 inflight
            region_total_frames: 200,
            binding_total_frames: 100,
            idle_frames: 95,
        },
        BindingUmemSample {
            allocation_id: 200, // groupB[1]: -5 migrated (0 true groupB inflight)
            region_total_frames: 400,
            binding_total_frames: 200,
            idle_frames: 195,
        },
        BindingUmemSample {
            allocation_id: 300, // private: 7 inflight
            region_total_frames: 50,
            binding_total_frames: 50,
            idle_frames: 43,
        },
    ];
    assert_eq!(
        compute_umem_inflight_frames(&samples),
        vec![10, 0, 5, 0, 7],
        "interleaved shared groups and private binding must account independently"
    );

    let verdicts = compute_debug_frame_verdicts(&[
        BindingDebugFrameSample {
            allocation_id: 100,
            region_total_frames: 200,
            binding_total_frames: 100,
            fill_pending: 0,
            rx_avail: 0,
            accounted_frames: 90,
        },
        BindingDebugFrameSample {
            allocation_id: 200,
            region_total_frames: 400,
            binding_total_frames: 200,
            fill_pending: 0,
            rx_avail: 0,
            accounted_frames: 205,
        },
        BindingDebugFrameSample {
            allocation_id: 100,
            region_total_frames: 200,
            binding_total_frames: 100,
            fill_pending: 0,
            rx_avail: 0,
            accounted_frames: 107,
        },
        BindingDebugFrameSample {
            allocation_id: 200,
            region_total_frames: 400,
            binding_total_frames: 200,
            fill_pending: 0,
            rx_avail: 0,
            accounted_frames: 195,
        },
        BindingDebugFrameSample {
            allocation_id: 300,
            region_total_frames: 50,
            binding_total_frames: 50,
            fill_pending: 0,
            rx_avail: 0,
            accounted_frames: 50,
        },
    ]);
    assert_eq!(verdicts[0].group_members, 2);
    assert_eq!(verdicts[0].group_leak, 3); // 200 - (90 + 107)
    assert_eq!(verdicts[2].group_leak, 3);
    assert_eq!(verdicts[1].group_members, 2);
    assert_eq!(verdicts[1].group_leak, 0); // 400 - (205 + 195)
    assert_eq!(verdicts[3].group_leak, 0);
    assert_eq!(verdicts[4].group_members, 1);
    assert_eq!(verdicts[4].group_leak, 0);
}

#[test]
fn worker_loop_publishes_umem_inflight_via_shared_group_helper_19419() {
    let src = include_str!("mod.rs");
    let code_only: String = src
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        code_only.contains("umem_accounting::publish_umem_inflight_frames(&bindings);"),
        "loop_body/mod.rs must publish umem_inflight_frames through the shared-UMEM-aware helper (#19419)"
    );
    assert!(
        !code_only.contains("let total = b.umem.total_frames();"),
        "loop_body/mod.rs must not regress to subtracting single-binding idle frames from b.umem.total_frames() (#19419)"
    );
    assert!(
        !code_only.contains(".umem_inflight_frames"),
        "loop_body/mod.rs must not bypass publish_umem_inflight_frames with an inline .umem_inflight_frames store (#19419)"
    );
}
