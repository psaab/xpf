//! #19091: oversubscribed exact-class root sharing under
//! `oversubscription-policy guarantee-rate`.
//!
//! Under `GuaranteeRate` when active exact `transmit-rate` values sum past the
//! interface `shaping-rate`:
//! - Phase 1 honors small exact classes ascending by configured rate up to
//!   `fraction * shaping_rate` (e.g. `3G` keeps `3.00 Gb/s`).
//! - Phase 2 shares the remaining root capacity across contending larger exact
//!   classes in proportion to configured `transmit-rate` (not equally per
//!   worker), invariant to worker placement and work-conserving when a peer is
//!   TX-capped.

use super::cos_drain_sim::*;
use super::service_prepared::service_exact_prepared_queue_direct_with_wfq;
use super::*;
use crate::afxdp::cos::admission::apply_cos_queue_flow_fair_promotion;
use crate::afxdp::cos::builders::build_cos_interface_runtime;
use crate::afxdp::tx::cos_classify::enqueue_cos_item_for_test;
use crate::afxdp::types::{
    CoSInterfaceConfig, CoSOversubscriptionPolicy, CoSPendingTxItem, ExactDemandQueueMask,
    PreparedTxRecycle, PreparedTxRequest, SharedCoSExactBacklog, SharedCoSQueueLease,
    SharedCoSRootLease, V8RateMode,
};
use crate::afxdp::worker::BindingWorker;
use std::sync::Arc;

fn maybe_print_outcome(label: &str, o: &Outcome) {
    if std::env::var_os("XPF_COS_PRINT_19091").is_some() {
        eprintln!("{}", o.report(label));
    }
}

fn g2_base_arm() -> Arm {
    let mut arm = Arm::new(6, 10, 24, &[12]);
    arm.exact = [24u64, 21, 18, 3]
        .iter()
        .enumerate()
        .map(|(c, rate)| {
            let mut offered = vec![0; 6];
            offered[c] = 12 * GBIT;
            ExactClass {
                rate_bytes: rate * GBIT,
                offered_bytes: offered,
                flows: vec![1; 6],
                buffer_bytes: None,
            }
        })
        .collect();
    arm.nonexact_backlogged = vec![false, false, false, false, true, true];
    arm.nonexact_guarantee_bytes = Some(2 * GBIT);
    arm.root_burst_bytes = 96_000;
    arm
}

fn check_within_pct(label: &str, actual: f64, target: f64, pct: f64) -> Result<(), String> {
    let lo = target * (1.0 - pct);
    let hi = target * (1.0 + pct);
    if actual < lo || actual > hi {
        return Err(format!(
            "{label}: {actual:.2} Gb/s outside [{lo:.2}, {hi:.2}] (target {target:.2} ±{:.0}%)",
            pct * 100.0
        ));
    }
    Ok(())
}

fn check_ratio(label: &str, a: f64, b: f64, target_ratio: f64, tol: f64) -> Result<(), String> {
    let ratio = a / b.max(1e-6);
    if (ratio - target_ratio).abs() > tol * target_ratio {
        return Err(format!(
            "{label}: ratio {ratio:.3} ({a:.2}/{b:.2}) outside target {target_ratio:.3} ±{:.0}%",
            tol * 100.0
        ));
    }
    Ok(())
}

fn check_g2_nonexact_guarantees(o: &Outcome) -> Result<(), String> {
    for w in 4..6 {
        if o.nonexact_gbps(w) < 0.90 * 2.0 {
            return Err(format!(
                "worker {w}: 2G non-exact guarantee carried {:.2} Gb/s",
                o.nonexact_gbps(w)
            ));
        }
    }
    if o.nonexact_total_gbps() < 0.95 * 4.0 {
        return Err(format!(
            "two 2G non-exact guarantees carried {:.2} Gb/s total",
            o.nonexact_total_gbps()
        ));
    }
    // Each 2G non-exact guarantee starts with a 2.5 MB (`2G / 100`) token
    // bucket burst; under heavy root contention during the 10 ms warmup, up to
    // ~0.40 Gb/s of that initial guarantee burst can still amortize into the
    // 60 ms window with zero residual surplus (verified `residual_rate == 0`).
    // Cap at 4.50 Gb/s to catch any genuine surplus leak (RED leaked 4.71-9.96).
    if o.nonexact_total_gbps() > 4.50 {
        return Err(format!(
            "non-exact leaked surplus: {:.2} Gb/s > 4.50 Gb/s ceiling",
            o.nonexact_total_gbps()
        ));
    }
    Ok(())
}

fn check_g2_proportional(label: &str, o: &Outcome, tol: f64) -> Result<(), String> {
    maybe_print_outcome(label, o);
    check_g2_nonexact_guarantees(o)?;
    if o.total_gbps() < 0.95 * SHAPING_GBIT {
        return Err(format!(
            "work conservation: total {:.2} Gb/s < 95% of {SHAPING_GBIT:.0}",
            o.total_gbps()
        ));
    }
    let r24 = o.exact_class_gbps(0);
    let r21 = o.exact_class_gbps(1);
    let r18 = o.exact_class_gbps(2);
    let r3 = o.exact_class_gbps(3);
    if r3 < 0.95 * 3.0 {
        return Err(format!("3G Phase-1 class dropped to {r3:.2} Gb/s"));
    }
    check_within_pct("24G", r24, 18.0 * 24.0 / 63.0, tol)?;
    check_within_pct("21G", r21, 18.0 * 21.0 / 63.0, tol)?;
    check_within_pct("18G", r18, 18.0 * 18.0 / 63.0, tol)?;
    check_ratio("24G/21G", r24, r21, 24.0 / 21.0, 0.05)?;
    check_ratio("21G/18G", r21, r18, 21.0 / 18.0, 0.05)?;
    check_ratio("24G/18G", r24, r18, 24.0 / 18.0, 0.05)?;
    if !(r24 > r21 && r21 > r18 && r18 > r3) {
        return Err(format!(
            "expected strict 24G > 21G > 18G > 3G, got {r24:.2} / {r21:.2} / {r18:.2} / {r3:.2}"
        ));
    }
    Ok(())
}

/// Shape 1 (R4 G2): 24/21/18/3G exact on separate 10G workers + two 2G
/// non-exact guarantees @ 96 KB burst -> 6.86 / 6.00 / 5.14 / 3.00 Gb/s (±8%),
/// strict 24 > 21 > 18 > 3.
#[test]
fn g2_oversubscribed_exact_classes_split_rate_proportionally_19091() {
    let arm = g2_base_arm();
    assert_every_seed("G2 24/21/18/3 + 2x2G @ 96KB", &arm, |o| {
        check_g2_proportional("shape1_g2_96k", o, 0.08)
    });
}

/// Shape 2: 24G + 18G colocated on a 10G-capped worker (w0), 21G alone on 10G
/// w1, 3G on w3, two 2G guarantees on w4..w5 @ 96 KB burst.
/// w0 splits its 10G cap 24:18 (5.71 : 4.29 Gb/s); 21G work-conserves the
/// remaining 8.00 Gb/s.
#[test]
fn g2_placement_two_large_classes_on_one_worker_19091() {
    let mut arm = g2_base_arm();
    arm.exact[2].offered_bytes = vec![12 * GBIT, 0, 0, 0, 0, 0];
    assert_every_seed("G2 24+18 on 10G w0, 21 on w1 @ 96KB", &arm, |o| {
        maybe_print_outcome("shape2_24_18_w0", o);
        check_g2_nonexact_guarantees(o)?;
        let r24 = o.exact_class_gbps(0);
        let r21 = o.exact_class_gbps(1);
        let r18 = o.exact_class_gbps(2);
        let r3 = o.exact_class_gbps(3);
        if r3 < 0.95 * 3.0 {
            return Err(format!("3G Phase-1 class dropped to {r3:.2} Gb/s"));
        }
        check_within_pct("24G (w0 cap10)", r24, 10.0 * 24.0 / 42.0, 0.08)?;
        check_within_pct("18G (w0 cap10)", r18, 10.0 * 18.0 / 42.0, 0.08)?;
        check_within_pct("21G (work-conserve)", r21, 8.0, 0.08)?;
        check_ratio("24G/18G on w0", r24, r18, 24.0 / 18.0, 0.05)?;
        if o.total_gbps() < 0.97 * SHAPING_GBIT {
            return Err(format!("work conservation: total {:.2} Gb/s", o.total_gbps()));
        }
        if !(r21 > r24 && r24 > r18 && r18 > r3) {
            return Err(format!(
                "expected 21G > 24G > 18G > 3G, got {r21:.2} / {r24:.2} / {r18:.2} / {r3:.2}"
            ));
        }
        Ok(())
    });
}

/// Shape 3 (placement invariance when workers are uncapped):
/// - Arm A: 21G + 3G colocated on 10G w1 (demand 9G <= 10G).
/// - Arm B: 24G + 18G colocated on 15G w0 (demand 12G <= 15G).
/// Both must produce the same 6.86 / 6.00 / 5.14 / 3.00 Gb/s split as
/// one-class-per-worker G2.
#[test]
fn g2_placement_invariance_uncapped_worker_19091() {
    let mut arm_a = g2_base_arm();
    arm_a.exact[3].offered_bytes = vec![0, 12 * GBIT, 0, 0, 0, 0];

    let mut arm_b = g2_base_arm();
    arm_b.exact[2].offered_bytes = vec![12 * GBIT, 0, 0, 0, 0, 0];
    arm_b.worker_tx_cap_override[0] = Some(15 * GBIT);

    let mut failures = Vec::new();
    for (tag, label, arm) in [
        ("shape3a_21_3_w1", "G2 uncapped 21+3 on 10G w1", &arm_a),
        ("shape3b_24_18_15g_w0", "G2 uncapped 24+18 on 15G w0", &arm_b),
    ] {
        if let Err(err) = check_every_seed(label, arm, |o| check_g2_proportional(tag, o, 0.08)) {
            failures.push(err);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Shape 4:
/// - LAB4 (24/21/18/3G + BE surplus on w4..w5, default burst):
///   8.38 / 7.33 / 6.29 / 3.00 Gb/s (±8%) and BE <= 1% of root.
/// - Multi-worker class invariance (24G split across w0+w1 vs 18G on w2, plus
///   3G on w3 and two 2G guarantees on w4..w5 @ 96 KB):
///   24G and 18G split 18G in 24:18 (10.29 : 7.71 Gb/s), NOT 2:1 per worker.
#[test]
fn lab4_and_multi_worker_class_invariance_19091() {
    let mut lab4 = Arm::new(6, 10, 24, &[12]);
    for (rate, worker) in [(21u64, 1usize), (18, 2), (3, 3)] {
        let mut offered = vec![0; 6];
        offered[worker] = 12 * GBIT;
        lab4.exact.push(ExactClass {
            rate_bytes: rate * GBIT,
            offered_bytes: offered,
            flows: vec![1; 6],
            buffer_bytes: None,
        });
    }
    lab4.nonexact_backlogged = vec![false, false, false, false, true, true];

    let mut multi_w = Arm::new(6, 10, 24, &[12, 12]);
    multi_w.exact = vec![
        ExactClass {
            rate_bytes: 24 * GBIT,
            offered_bytes: vec![12 * GBIT, 12 * GBIT, 0, 0, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 18 * GBIT,
            offered_bytes: vec![0, 0, 12 * GBIT, 0, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 3 * GBIT,
            offered_bytes: vec![0, 0, 0, 12 * GBIT, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
    ];
    multi_w.nonexact_backlogged = vec![false, false, false, false, true, true];
    multi_w.nonexact_guarantee_bytes = Some(2 * GBIT);
    multi_w.root_burst_bytes = 96_000;

    let mut failures = Vec::new();
    if let Err(err) = check_every_seed("LAB4 24/21/18/3 + BE", &lab4, |o| {
        maybe_print_outcome("shape4a_lab4", o);
        let r24 = o.exact_class_gbps(0);
        let r21 = o.exact_class_gbps(1);
        let r18 = o.exact_class_gbps(2);
        let r3 = o.exact_class_gbps(3);
        if r3 < 0.95 * 3.0 {
            return Err(format!("3G Phase-1 class dropped to {r3:.2} Gb/s"));
        }
        if o.nonexact_total_gbps() > 0.01 * SHAPING_GBIT {
            return Err(format!(
                "best-effort {:.2} Gb/s > 1% of root",
                o.nonexact_total_gbps()
            ));
        }
        check_within_pct("LAB4 24G", r24, 22.0 * 24.0 / 63.0, 0.08)?;
        check_within_pct("LAB4 21G", r21, 22.0 * 21.0 / 63.0, 0.08)?;
        check_within_pct("LAB4 18G", r18, 22.0 * 18.0 / 63.0, 0.08)?;
        check_ratio("LAB4 24G/21G", r24, r21, 24.0 / 21.0, 0.05)?;
        check_ratio("LAB4 21G/18G", r21, r18, 21.0 / 18.0, 0.05)?;
        if o.total_gbps() < 0.97 * SHAPING_GBIT {
            return Err(format!("LAB4 total {:.2} Gb/s < 97%", o.total_gbps()));
        }
        if !(r24 > r21 && r21 > r18 && r18 > r3) {
            return Err(format!(
                "expected strict 24 > 21 > 18 > 3, got {r24:.2} / {r21:.2} / {r18:.2} / {r3:.2}"
            ));
        }
        Ok(())
    }) {
        failures.push(err);
    }

    if let Err(err) = check_every_seed("Multi-worker 24G(w0+w1) vs 18G(w2)", &multi_w, |o| {
        maybe_print_outcome("shape4b_multi_w", o);
        check_g2_nonexact_guarantees(o)?;
        let r24 = o.exact_class_gbps(0);
        let r18 = o.exact_class_gbps(1);
        let r3 = o.exact_class_gbps(2);
        if r3 < 0.95 * 3.0 {
            return Err(format!("3G Phase-1 class dropped to {r3:.2} Gb/s"));
        }
        check_within_pct("24G (w0+w1)", r24, 18.0 * 24.0 / 42.0, 0.08)?;
        check_within_pct("18G (w2)", r18, 18.0 * 18.0 / 42.0, 0.08)?;
        check_ratio("24G/18G class weight", r24, r18, 24.0 / 18.0, 0.05)?;
        if o.total_gbps() < 0.95 * SHAPING_GBIT {
            return Err(format!("multi-w total {:.2} Gb/s < 95%", o.total_gbps()));
        }
        Ok(())
    }) {
        failures.push(err);
    }

    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Shape 5 (spare-root proportionality across uncapped peers):
/// 24G on 4G-capped w0 -> 21G and 18G share the remaining 14G proportionally
/// (~7.54 : 6.46 Gb/s), 24G keeps 4.00 Gb/s, 3G keeps 3.00 Gb/s.
#[test]
fn oversubscribed_spare_root_stays_proportional_across_uncapped_peers_19091() {
    let mut arm = g2_base_arm();
    arm.worker_tx_cap_override[0] = Some(4 * GBIT);
    assert_every_seed("G2 24G on 4G-capped w0, 21G:18G spare @ 96KB", &arm, |o| {
        maybe_print_outcome("shape5_spare_4g_w0", o);
        check_g2_nonexact_guarantees(o)?;
        let r24 = o.exact_class_gbps(0);
        let r21 = o.exact_class_gbps(1);
        let r18 = o.exact_class_gbps(2);
        let r3 = o.exact_class_gbps(3);
        if r3 < 0.95 * 3.0 {
            return Err(format!("3G Phase-1 class dropped to {r3:.2} Gb/s"));
        }
        check_within_pct("24G (4G-capped w0)", r24, 4.0, 0.08)?;
        check_within_pct("21G (spare)", r21, 14.0 * 21.0 / 39.0, 0.08)?;
        check_within_pct("18G (spare)", r18, 14.0 * 18.0 / 39.0, 0.08)?;
        check_ratio("21G/18G spare", r21, r18, 21.0 / 18.0, 0.05)?;
        if o.total_gbps() < 0.97 * SHAPING_GBIT {
            return Err(format!("spare total {:.2} Gb/s < 97%", o.total_gbps()));
        }
        if !(r21 > r18 && r18 > r24 && r24 > r3) {
            return Err(format!(
                "expected 21G > 18G > 24G(4G-cap) > 3G, got {r21:.2} / {r18:.2} / {r24:.2} / {r3:.2}"
            ));
        }
        Ok(())
    });
}

/// Shape 6: G2 at 50 us poll period on both 96 KB and default root burst.
/// Verifies Schmitt-trigger spare-root hold (100 us) is immune to 50 us poll
/// refills and preserves rate-proportional sharing on both burst sizes.
#[test]
fn g2_at_50us_poll_and_default_burst_19091() {
    let mut arm_96k = g2_base_arm();
    arm_96k.poll_period_steps = vec![50; 6];

    let mut arm_default = g2_base_arm();
    arm_default.poll_period_steps = vec![50; 6];
    arm_default.root_burst_bytes = SHAPING_BYTES / 100;

    let mut failures = Vec::new();
    for (tag, label, arm) in [
        ("shape6a_50us_96k", "G2 50us poll @ 96KB", &arm_96k),
        (
            "shape6b_50us_default",
            "G2 50us poll @ default burst",
            &arm_default,
        ),
    ] {
        if let Err(err) = check_every_seed(label, arm, |o| check_g2_proportional(tag, o, 0.10)) {
            failures.push(err);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// #19091: `Proportional` mode must remain bit-for-bit untouched — the exact
/// oversubscription WFQ arbiter is inactive and never writes `vtime_ns` or
/// `spare_vtime_ns`.
#[test]
fn proportional_mode_leaves_oversub_wfq_untouched_19091() {
    let root_lease = Arc::new(SharedCoSRootLease::new(SHAPING_BYTES, 96_000, 2));
    let backlog = Arc::new(SharedCoSExactBacklog::new(1));
    let q0_lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        24 * GBIT,
        24 * GBIT / 100,
        2,
        1,
        V8RateMode::CstructDefault,
        EqualFlowTargetPolicy::Slowest,
    ));
    let q1_lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        18 * GBIT,
        18 * GBIT / 100,
        2,
        1,
        V8RateMode::CstructDefault,
        EqualFlowTargetPolicy::Slowest,
    ));

    let queues = vec![
        queue_config(10, 24 * GBIT, true),
        queue_config(8, 18 * GBIT, true),
        queue_config(NONEXACT_QUEUE, SHAPING_BYTES, false),
    ];
    let mut runtime = build_cos_interface_runtime(
        &CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: SHAPING_BYTES,
            burst_bytes: 96_000,
            default_queue: NONEXACT_QUEUE,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            inet_precedence_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            inet_precedence_queue_by_prec: [u8::MAX; 8],
            queue_by_forwarding_class: crate::afxdp::FastMap::default(),
            queues,
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
        },
        0,
    );
    let mut fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![
            (10, test_queue_fast_path(true, 0, None, Some(q0_lease))),
            (8, test_queue_fast_path(true, 0, None, Some(q1_lease))),
            (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
        ],
        None,
        Some(root_lease.clone()),
    );
    fast.get_mut(&IFX).expect("fast").shared_exact_backlog = Some(backlog.clone());
    let fast_path = fast.get(&IFX).expect("fast").clone();
    runtime.shared_root_lease = Some(root_lease.clone());
    apply_cos_queue_flow_fair_promotion(&mut runtime, &fast_path.queue_fast_path, 0);
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, runtime, fast_path);

    let now = 1_000_000_000u64;
    assert!(sim_enqueue(&mut binding, 10, sim_item(10, 40000, now)));
    assert!(sim_enqueue(&mut binding, 8, sim_item(8, 40001, now)));
    backlog.publish_demand(1, 3000, ExactDemandQueueMask::EMPTY.with_queue(1));

    let mut recycles = Vec::new();
    assert!(drain_shaped_tx(&mut binding, now, &mut recycles).is_some());
    assert!(drain_shaped_tx(&mut binding, now + 1_000, &mut recycles).is_some());

    let fair = root_lease
        .exact_oversub_fair()
        .expect("shaped root has exact_fair");
    assert_eq!(fair.vtime_snapshot(0), (0, 0));
    assert_eq!(fair.vtime_snapshot(1), (0, 0));
    assert_eq!(fair.spare_vtime_snapshot(0), (0, 0));
    assert_eq!(fair.spare_vtime_snapshot(1), (0, 0));
    assert!(!fair.spare_armed());
}

/// #19091: `service_prepared.rs` parity — verify both Prepared FIFO and
/// Prepared flow-fair direct exact service commit hooks update primary
/// `vtime_ns` and isolated `spare_vtime_ns` identically to `service.rs`.
#[test]
fn service_prepared_exact_oversub_commit_parity_19091() {
    for flow_fair in [false, true] {
        let root_lease = Arc::new(SharedCoSRootLease::new(SHAPING_BYTES, 96_000, 2));
        let backlog = Arc::new(SharedCoSExactBacklog::new(1));
        let mut runtime = lab_runtime(&[24 * GBIT, 18 * GBIT], 96_000);
        let mut fast = test_cos_fast_interfaces(
            IFX,
            IFX,
            NONEXACT_QUEUE,
            vec![
                (10, test_queue_fast_path(true, 0, None, None)),
                (9, test_queue_fast_path(true, 0, None, None)),
                (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
            ],
            None,
            Some(root_lease.clone()),
        );
        fast.get_mut(&IFX).expect("fast").shared_exact_backlog = Some(backlog.clone());
        let fast_path = fast.get(&IFX).expect("fast").clone();
        runtime.shared_root_lease = Some(root_lease.clone());
        if flow_fair {
            apply_cos_queue_flow_fair_promotion(&mut runtime, &fast_path.queue_fast_path, 0);
        }
        for q in &mut runtime.queues[..2] {
            q.hot.tokens = 64 * 1024;
        }
        runtime.tokens = 64 * 1024;
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, runtime, fast_path);
        let now = 2_000_000_000u64;

        let make_prepared = |b: &mut BindingWorker, qid: u8, port: u16, ts: u64| {
            let offset = b
                .tx_pipeline
                .free_tx_frames
                .pop_front()
                .expect("free tx frame");
            CoSPendingTxItem::Prepared(PreparedTxRequest {
                offset,
                len: FRAME as u32,
                expected_ports: None,
                expected_addr_family: libc::AF_INET as u8,
                expected_protocol: crate::afxdp::PROTO_TCP,
                flow_key: Some(test_session_key(port, 5200 + u16::from(qid))),
                egress_ifindex: IFX,
                cos_queue_id: Some(qid),
                dscp_rewrite: None,
                mirror_clone: false,
                recycle: PreparedTxRecycle::FreeTxFrame,
                overlap_admissions: None,
                enqueue_ns: ts,
            })
        };

        // Enqueue 1 prepared frame for primary commit, 1 for spare commit.
        let p1 = make_prepared(&mut binding, 10, 41000, now);
        assert!(enqueue_cos_item_for_test(&mut binding, IFX, 10, p1, now).is_ok());
        let mut recycles = Vec::new();
        let out1 = service_exact_prepared_queue_direct_with_wfq(
            &mut binding,
            IFX,
            0,
            FRAME as u64,
            false,
            10_000,
            now,
            &mut recycles,
        );
        assert!(matches!(out1, ExactServiceOutcome::Sent));
        let fair = root_lease.exact_oversub_fair().expect("exact_fair");
        // 1500 B at 24G (3e9 B/s) = 500 ns above rebase floor 10_000.
        assert_eq!(fair.vtime_snapshot(0), (10_500, now));
        assert_eq!(fair.spare_vtime_snapshot(0), (0, 0));

        // Spare-mode prepared commit advances ONLY spare_vtime_ns.
        let p2 = make_prepared(&mut binding, 10, 41001, now + 100_000);
        assert!(enqueue_cos_item_for_test(&mut binding, IFX, 10, p2, now + 100_000).is_ok());
        binding.cos.cos_interfaces.get_mut(&IFX).expect("root").tokens = 64 * 1024;
        let out2 = service_exact_prepared_queue_direct_with_wfq(
            &mut binding,
            IFX,
            0,
            FRAME as u64,
            true,
            20_000,
            now + 100_000,
            &mut recycles,
        );
        assert!(matches!(out2, ExactServiceOutcome::Sent));
        assert_eq!(fair.vtime_snapshot(0).0, 10_500);
        assert_eq!(fair.spare_vtime_snapshot(0), (20_500, now + 100_000));
    }
}

/// #19091 review (Seat 2 #1 Mechanism A): >= 2 TX-capped Phase-2 classes
/// (`24G@4G` on w0, `21G@4G` on w1) must NOT stall uncapped `18G` on w2
/// (`10G` worker) behind w1's `waiting_spare_v_min` — Tier-2 overflow-spare
/// lets w2 reclaim the remaining idle root up to its full ~10 Gb/s cap.
#[test]
fn two_capped_phase2_classes_work_conserve_uncapped_peer_19091() {
    let mut arm = g2_base_arm();
    arm.worker_tx_cap_override[0] = Some(4 * GBIT);
    arm.worker_tx_cap_override[1] = Some(4 * GBIT);
    assert_every_seed("G2 24G@4G + 21G@4G + 18G@10G @ 96KB", &arm, |o| {
        maybe_print_outcome("review_two_capped", o);
        check_within_pct("24G@4G", o.exact_class_gbps(0), 4.0, 0.08)?;
        check_within_pct("21G@4G", o.exact_class_gbps(1), 4.0, 0.08)?;
        if o.exact_class_gbps(2) < 9.0 {
            return Err(format!(
                "uncapped 18G stalled at {:.2} Gb/s behind two 4G-capped peers (expected >= 9.0)",
                o.exact_class_gbps(2)
            ));
        }
        if o.exact_class_gbps(3) < 0.95 * 3.0 {
            return Err(format!("3G dropped to {:.2} Gb/s", o.exact_class_gbps(3)));
        }
        if o.total_gbps() < 0.96 * SHAPING_GBIT {
            return Err(format!("total {:.2} Gb/s < 96% of root", o.total_gbps()));
        }
        Ok(())
    });
}

/// #19091 review (Seat 2 #1 Mechanism B): when ALL oversubscribed exact
/// classes are TX-capped below the root, `#19023` consumable-rate reclamation
/// must let BE surplus reclaim the idle ~10–13 Gb/s instead of starving BE.
#[test]
fn all_exact_capped_reclaims_be_surplus_19091() {
    let mut arm_a = Arm::new(6, 10, 24, &[12]);
    arm_a.exact = vec![
        ExactClass {
            rate_bytes: 24 * GBIT,
            offered_bytes: vec![12 * GBIT, 0, 0, 0, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 18 * GBIT,
            offered_bytes: vec![0, 12 * GBIT, 0, 0, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 3 * GBIT,
            offered_bytes: vec![0, 0, 12 * GBIT, 0, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
    ];
    arm_a.nonexact_backlogged = vec![false, false, false, false, true, true];
    arm_a.worker_tx_cap_override[0] = Some(4 * GBIT);
    arm_a.worker_tx_cap_override[1] = Some(4 * GBIT);
    arm_a.root_burst_bytes = 96_000;

    let mut arm_b = Arm::new(6, 10, 24, &[12]);
    arm_b.exact = vec![
        ExactClass {
            rate_bytes: 24 * GBIT,
            offered_bytes: vec![12 * GBIT, 0, 0, 0, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 21 * GBIT,
            offered_bytes: vec![0, 12 * GBIT, 0, 0, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 18 * GBIT,
            offered_bytes: vec![0, 0, 12 * GBIT, 0, 0, 0],
            flows: vec![1; 6],
            buffer_bytes: None,
        },
    ];
    arm_b.nonexact_backlogged = vec![false, false, false, false, true, true];
    arm_b.worker_tx_cap_override[0] = Some(4 * GBIT);
    arm_b.worker_tx_cap_override[1] = Some(4 * GBIT);
    arm_b.worker_tx_cap_override[2] = Some(4 * GBIT);
    arm_b.root_burst_bytes = 96_000;

    let mut failures = Vec::new();
    if let Err(err) = check_every_seed("24G@4G + 18G@4G + 3G + BE", &arm_a, |o| {
        maybe_print_outcome("review_be_2capped", o);
        check_within_pct("24G@4G", o.exact_class_gbps(0), 4.0, 0.08)?;
        check_within_pct("18G@4G", o.exact_class_gbps(1), 4.0, 0.08)?;
        if o.exact_class_gbps(2) < 0.95 * 3.0 {
            return Err(format!("3G dropped to {:.2} Gb/s", o.exact_class_gbps(2)));
        }
        // `#19023` reserves `19/16` headroom on each TX-capped exact worker
        // (`4.75 + 4.75 + 3.00 = 12.50 Gb/s`), capping theoretical BE surplus
        // at `12.50 Gb/s` (actual ~9.6-10.6 Gb/s at 96 KB burst vs 0.00 when
        // WFQ throttle resets wiped consumable rates).
        if o.nonexact_total_gbps() < 9.0 {
            return Err(format!(
                "BE only reclaimed {:.2} Gb/s of ~12.5G #19023 surplus",
                o.nonexact_total_gbps()
            ));
        }
        Ok(())
    }) {
        failures.push(err);
    }
    if let Err(err) = check_every_seed("24G@4G + 21G@4G + 18G@4G + BE", &arm_b, |o| {
        maybe_print_outcome("review_be_3capped", o);
        check_within_pct("24G@4G", o.exact_class_gbps(0), 4.0, 0.08)?;
        check_within_pct("21G@4G", o.exact_class_gbps(1), 4.0, 0.08)?;
        check_within_pct("18G@4G", o.exact_class_gbps(2), 4.0, 0.08)?;
        if o.nonexact_total_gbps() < 9.5 {
            return Err(format!(
                "BE only reclaimed {:.2} Gb/s of ~13G idle root",
                o.nonexact_total_gbps()
            ));
        }
        Ok(())
    }) {
        failures.push(err);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// #19091 review (Seat 2 #3): two colocated Phase-1 classes (`10G + 6G`,
/// sum `16G <= 17.5G = 0.7 * 25G`) on a 10G-capped worker under active
/// oversubscription (`24G + 21G` on peers) must rotate fairly rather than
/// ordinal 0 starving ordinal 1 to 0 Gb/s.
#[test]
fn colocated_phase1_classes_share_fairly_under_oversub_19091() {
    let mut arm = Arm::new(4, 10, 24, &[0]);
    arm.exact = vec![
        ExactClass {
            rate_bytes: 10 * GBIT,
            offered_bytes: vec![12 * GBIT, 0, 0, 0],
            flows: vec![1; 4],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 6 * GBIT,
            offered_bytes: vec![12 * GBIT, 0, 0, 0],
            flows: vec![1; 4],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 24 * GBIT,
            offered_bytes: vec![0, 12 * GBIT, 0, 0],
            flows: vec![1; 4],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 21 * GBIT,
            offered_bytes: vec![0, 0, 12 * GBIT, 0],
            flows: vec![1; 4],
            buffer_bytes: None,
        },
    ];
    arm.nonexact_backlogged = vec![false; 4];
    arm.root_burst_bytes = 96_000;
    assert_every_seed("Colocated Phase-1 10G+6G on 10G w0 + 24G/21G", &arm, |o| {
        maybe_print_outcome("review_coloc_p1", o);
        let r10 = o.exact_class_gbps(0);
        let r6 = o.exact_class_gbps(1);
        if r10 < 4.0 || r6 < 4.0 {
            return Err(format!(
                "colocated Phase-1 classes starved: 10G={r10:.2}, 6G={r6:.2} Gb/s"
            ));
        }
        check_ratio("24G/21G Phase-2", o.exact_class_gbps(2), o.exact_class_gbps(3), 24.0 / 21.0, 0.06)?;
        Ok(())
    });
}

/// #19091 review (Seat 2 #4, Seat 3 B1/B3/B4, Seat 1 NB2):
/// 1. Exact boundary `sum(R_i) == S` triggers static L1 fast exit (`INACTIVE`).
/// 2. `surplus_sharing` Phase-2 exact class deferred by WFQ is excluded from
///    `select_cos_surplus_batch_filtered` (`SurplusPass::OrdinaryExcluding`).
/// 3. `queue_idx >= 64` is demoted behind `0..64` WFQ candidates.
/// 4. Phase-1 `VMinSkipped` under `oversub_active` decrements `phase1_admissions`.
#[test]
fn boundary_surplus_nonbypass_high_idx_and_vmin_telemetry_19091() {
    use super::exact_oversub::{ExactOversubPlan, exact_oversub_surplus_excluded_mask};
    use super::waterfill_epoch::defer_v_min_skipped_waterfill_queue;

    let now = 3_000_000_000u64;

    // 1. Exact boundary sum(R_i) == S (10G + 15G == 25G) -> INACTIVE (static L1 fast exit).
    {
        let root_lease = Arc::new(SharedCoSRootLease::new(SHAPING_BYTES, 96_000, 2));
        let backlog = Arc::new(SharedCoSExactBacklog::new(1));
        let mut root = lab_runtime(&[15 * GBIT, 10 * GBIT], 96_000);
        root.shared_root_lease = Some(root_lease.clone());
        backlog.publish_demand(
            1,
            3000,
            ExactDemandQueueMask::EMPTY.with_queue(0).with_queue(1),
        );
        let plan = ExactOversubPlan::evaluate(&root, Some(&backlog), 0, now);
        assert!(
            !plan.is_active(),
            "sum(R_i) == S (25G == 25G) must remain INACTIVE"
        );
    }

    // 2. `surplus_sharing` Phase-2 exact queue deferred by WFQ cannot bypass via surplus.
    {
        let root_lease = Arc::new(SharedCoSRootLease::new(SHAPING_BYTES, 96_000, 2));
        let backlog = Arc::new(SharedCoSExactBacklog::new(1));
        let mut runtime = lab_runtime(&[24 * GBIT, 18 * GBIT], 96_000);
        runtime.queues[0].config.surplus_sharing = true;
        runtime.shared_root_lease = Some(root_lease.clone());
        for q in &mut runtime.queues[..2] {
            q.hot.tokens = 64 * 1024;
        }
        let mut fast = test_cos_fast_interfaces(
            IFX,
            IFX,
            NONEXACT_QUEUE,
            vec![
                (10, test_queue_fast_path(true, 0, None, None)),
                (9, test_queue_fast_path(true, 0, None, None)),
                (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
            ],
            None,
            Some(root_lease.clone()),
        );
        fast.get_mut(&IFX).expect("fast").shared_exact_backlog = Some(backlog.clone());
        let fast_path = fast.get(&IFX).expect("fast").clone();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, runtime, fast_path);
        assert!(sim_enqueue(&mut binding, 10, sim_item(10, 42000, now)));
        backlog.publish_demand(1, 3000, ExactDemandQueueMask::EMPTY.with_queue(1));
        // Push class 0 ahead of class 1 by > 20 us so WFQ defers class 0.
        let fair = root_lease.exact_oversub_fair().expect("exact_fair");
        fair.record_commit(1, 18_000, 18 * GBIT, false, 10_000, now);
        fair.record_commit(0, 300_000, 24 * GBIT, false, 10_000, now);
        // Drain root pool below low_water so spare mode is inactive.
        loop {
            let g = root_lease.acquire(now, u64::MAX);
            if g == 0 {
                break;
            }
            root_lease.consume(g);
        }
        let excluded = exact_oversub_surplus_excluded_mask(
            &binding.cos.cos_interfaces[&IFX],
            Some(&backlog),
            0,
            now,
        );
        assert!(
            excluded.counts(0),
            "oversubscribed surplus_sharing Phase-2 queue must be excluded from surplus pass"
        );
        let mut recycles = Vec::new();
        assert!(
            drain_shaped_tx(&mut binding, now, &mut recycles).is_none(),
            "WFQ-deferred surplus_sharing Phase-2 queue must NOT bypass via surplus pass"
        );
    }

    // 3. `queue_idx >= 64` is demoted behind `0..64` WFQ candidates (cannot starve them).
    {
        let root_lease = Arc::new(SharedCoSRootLease::new(SHAPING_BYTES, 96_000, 2));
        let mut queues: Vec<CoSQueueConfig> = (0..64u8)
            .map(|id| queue_config(id, if id < 2 { 24 * GBIT } else { GBIT }, id < 2))
            .collect();
        queues.push(queue_config(64, 24 * GBIT, true));
        let mut root = build_cos_interface_runtime(
            &CoSInterfaceConfig {
                queue_id_bitmap: [0; 4],
                shaping_rate_bytes: SHAPING_BYTES,
                burst_bytes: 96_000,
                default_queue: 2,
                dscp_classifier: String::new(),
                ieee8021_classifier: String::new(),
                inet_precedence_classifier: String::new(),
                dscp_queue_by_dscp: [u8::MAX; 64],
                ieee8021_queue_by_pcp: [u8::MAX; 8],
                inet_precedence_queue_by_prec: [u8::MAX; 8],
                queue_by_forwarding_class: crate::afxdp::FastMap::default(),
                queues,
                oversubscription_policy: CoSOversubscriptionPolicy::GuaranteeRate,
                oversubscription_guarantee_fraction: 0.7,
                priority_low_min_share_bytes: 0,
            },
            0,
        );
        root.shared_root_lease = Some(root_lease.clone());
        for idx in [0usize, 1, 64] {
            root.queues[idx].hot.tokens = 64 * 1024;
            root.queues[idx].hot.runnable = true;
            cos_queue_push_back(&mut root.queues[idx], sim_item(idx as u8, 45000 + idx as u16, now));
        }
        let mut tel = CoSQueueLeaseAcquireTelemetry::default();
        let sel = selectors::select_exact_cos_guarantee_queue_with_context(
            &mut root,
            &[],
            None,
            0,
            now,
            &mut tel,
        )
        .expect("must select a Phase-2 queue");
        assert!(
            sel.queue_idx < 64,
            "0..64 WFQ candidate must win ahead of demoted queue_idx >= 64 (got {})",
            sel.queue_idx
        );
    }

    // 4. Phase-1 `VMinSkipped` under `oversub_active` decrements `phase1_admissions`.
    {
        let mut root = lab_runtime(&[24 * GBIT, 18 * GBIT, 3 * GBIT], 96_000);
        root.queues[2].telemetry.waterfill_counters.phase1_admissions = 3;
        root.queues[2].telemetry.waterfill_counters.phase2_admissions = 5;
        let sel = ExactCoSQueueSelection {
            queue_idx: 2,
            secondary_budget: 1500,
            kind: ExactCoSQueueKind::Local,
            phase1_honor: None,
            is_phase1: true,
            wfq_spare: false,
            wfq_rebase_floor_ns: 0,
        };
        defer_v_min_skipped_waterfill_queue(&mut root, &sel);
        assert_eq!(root.queues[2].telemetry.waterfill_counters.phase1_admissions, 2);
        assert_eq!(root.queues[2].telemetry.waterfill_counters.phase2_admissions, 5);
    }
}

/// #19091 review: single-worker multi-class oversubscription (`24G + 18G` on
/// 1 worker with `shared_root_lease`) and dynamic OnOff peer join/leave.
#[test]
fn single_worker_oversub_and_dynamic_join_leave_19091() {
    let mut single_w = Arm::new(1, 25, 24, &[25]);
    single_w.exact = vec![
        ExactClass {
            rate_bytes: 24 * GBIT,
            offered_bytes: vec![25 * GBIT],
            flows: vec![1],
            buffer_bytes: None,
        },
        ExactClass {
            rate_bytes: 18 * GBIT,
            offered_bytes: vec![25 * GBIT],
            flows: vec![1],
            buffer_bytes: None,
        },
    ];
    single_w.nonexact_backlogged = vec![false];
    single_w.root_burst_bytes = 96_000;

    let mut onoff = g2_base_arm();
    onoff.exact_arrivals = Arrivals::OnOff {
        on_ns: 10_000_000,
        off_ns: 5_000_000,
    };

    let mut failures = Vec::new();
    if let Err(err) = check_every_seed("Single-worker 24G+18G on 25G root", &single_w, |o| {
        maybe_print_outcome("review_single_w", o);
        check_within_pct("24G", o.exact_class_gbps(0), 25.0 * 24.0 / 42.0, 0.08)?;
        check_within_pct("18G", o.exact_class_gbps(1), 25.0 * 18.0 / 42.0, 0.08)?;
        check_ratio("24G/18G", o.exact_class_gbps(0), o.exact_class_gbps(1), 24.0 / 18.0, 0.05)?;
        Ok(())
    }) {
        failures.push(err);
    }
    if let Err(err) = check_every_seed("Dynamic OnOff 10ms/5ms G2", &onoff, |o| {
        maybe_print_outcome("review_onoff", o);
        check_ratio("OnOff 24G/21G", o.exact_class_gbps(0), o.exact_class_gbps(1), 24.0 / 21.0, 0.06)?;
        check_ratio("OnOff 21G/18G", o.exact_class_gbps(1), o.exact_class_gbps(2), 21.0 / 18.0, 0.06)?;
        if o.exact_class_gbps(0) < 4.0 {
            return Err(format!("OnOff 24G stalled at {:.2} Gb/s", o.exact_class_gbps(0)));
        }
        Ok(())
    }) {
        failures.push(err);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
