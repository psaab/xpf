//! #19023: an exact CoS class held below its configured rate by its worker's
//! TX cap (Shape A, R2) or by its poll period against a small root burst
//! (Shape B, Comment 2 / R4 V3-2) previously reserved its full configured rate,
//! leaving the non-exact residual at `shaping - configured` and idling the rest
//! of the root.
//!
//! With consumable-rate exact reservation (`min(configured, measured * headroom)`
//! per demanding binding slot, plus fresh live drain rates of non-demanding
//! active exact siblings, summed across slots and capped by the configured rate
//! over the union demand mask, with cold-start fallback to configured rate until
//! the measurement window warms up), idle root beyond what exact workers can
//! actually consume is reclaimed for non-exact surplus while waking, bursting,
//! TX-capped, and v8-undergranted exact classes remain fully protected.

use super::cos_drain_sim::*;
use super::service_prepared::service_exact_prepared_queue_direct;
use super::{ExactServiceOutcome, cos_queue_push_back};
use crate::afxdp::cos::exact_demand::{
    EXACT_CONSUMABLE_WINDOW_NS, ExactCommitStep, exact_consumable_with_headroom,
    exact_demand_rate_bytes_consumable,
};
use crate::afxdp::tx::test_support::{
    enable_test_flow_fair, test_cos_fast_interfaces, test_queue_fast_path,
};
use crate::afxdp::types::{
    CONSUMABLE_RATE_COLD_START, CONSUMABLE_RATE_WARMING, CoSPendingTxItem,
    EXACT_CONSUMABLE_MAX_GAP_NS, EXACT_RECENT_RATE_STALE_NS, ExactConsumableEstimator,
    ExactDemandQueueMask, PreparedTxRecycle, PreparedTxRequest, RecentExactActivity,
    SharedCoSExactBacklog,
};
use crate::afxdp::worker::BindingWorker;
use std::sync::Arc;

/// Shape A (issue #19023 R2): four 10 Gb/s workers, 24 Gb/s exact offered
/// 14 Gb/s on worker 0 (capped at 10 Gb/s by worker 0's TX capacity), 25 Gb/s
/// root, always-backlogged non-exact on workers 1..3 (and separately on all
/// four workers with colocated turns on worker 0).
///
/// Unfixed: worker 0 reserves the full 24 Gb/s configured rate, holding
/// non-exact to the 1 Gb/s residual and idling 14 Gb/s of the 25 Gb/s root
/// (`total ~10.90 Gb/s`).
///
/// Fixed: worker 0's consumable reservation tracks its 10 Gb/s TX-capped drain
/// rate (with +18.75% headroom), reclaiming idle root for peer non-exact
/// workers (`>= 22.0 Gb/s` peers-only, `>= 20.0 Gb/s` colocated) while worker 0
/// holds its full TX-capped exact rate.
#[test]
fn tx_capped_exact_class_reclaims_idle_root_shape_a_19023() {
    for (label, nonexact_backlogged, min_exact_gbps, min_total_gbps) in [
        // Pure peer non-exact (w1..w3): w0 exact takes full 10 Gb/s, total ~23.12 Gb/s.
        (
            "R2 peers-only cfg24 off14 cap10",
            vec![false, true, true, true],
            9.5,
            22.0,
        ),
        // Colocated non-exact on w0 too (#19100 turn takes <= 1/32 of w0 = 0.31 Gb/s,
        // total ~20.62 Gb/s).
        (
            "R2 colocated cfg24 off14 cap10",
            vec![true, true, true, true],
            9.2,
            20.0,
        ),
    ] {
        let mut arm = Arm::new(4, 10, 24, &[14]);
        arm.nonexact_backlogged = nonexact_backlogged;
        assert_every_seed(label, &arm, |o| {
            eprintln!("19023-SHAPE-A {}", o.report(label));
            if o.exact_gbps() < min_exact_gbps {
                return Err(format!(
                    "exact class {:.2} Gb/s < {min_exact_gbps:.2} Gb/s floor",
                    o.exact_gbps()
                ));
            }
            if o.total_gbps() < min_total_gbps {
                return Err(format!(
                    "total link {:.2} Gb/s < {min_total_gbps:.2} Gb/s of 25 Gb/s root: \
                     TX-capped exact class over-reserved the root (non-exact {:.2} Gb/s)",
                    o.total_gbps(),
                    o.nonexact_total_gbps()
                ));
            }
            Ok(())
        });
    }
}

/// Shape A at explicit root bursts (96 KB) and G1-style 6 Gb/s TX-capped
/// workers (Comment 2: exact TX-capped at 6 Gb/s of 24 Gb/s on a 25 Gb/s root).
#[test]
fn tx_capped_exact_class_reclaims_idle_root_at_explicit_bursts_19023() {
    for (label, cap_gbit, offered_gbit, root_burst, min_total_gbps) in [
        ("R2 cap10 off12 burst96k", 10u64, 12u64, 96_000u64, 22.0),
        ("G1-cap6 off8 burst96k", 6, 8, 96_000, 22.0),
    ] {
        let mut arm = Arm::new(4, cap_gbit, 24, &[offered_gbit]);
        arm.root_burst_bytes = root_burst;
        arm.nonexact_backlogged = vec![false, true, true, true];
        let min_exact = 0.95 * cap_gbit as f64;
        assert_every_seed(label, &arm, |o| {
            eprintln!("19023-SHAPE-A-BURST {}", o.report(label));
            if o.exact_gbps() < min_exact {
                return Err(format!(
                    "exact class {:.2} Gb/s < {min_exact:.2} Gb/s floor",
                    o.exact_gbps()
                ));
            }
            if o.total_gbps() < min_total_gbps {
                return Err(format!(
                    "total link {:.2} Gb/s < {min_total_gbps:.2} Gb/s (non-exact {:.2} Gb/s)",
                    o.total_gbps(),
                    o.nonexact_total_gbps()
                ));
            }
            Ok(())
        });
    }
}

/// Shape B (issue #19023 Comment 2 — R4 V3-2): exact worker polled every
/// 400 us, on/off 100/1,100 us (offered 8 Gb/s during on-phase = 0.67 Gb/s
/// mean), configured at 24 Gb/s on a 25 Gb/s root with explicit root bursts
/// (12 KB, 16 KB, 24 KB, 96 KB).
///
/// Unfixed: exact drains one root burst per 400 us poll and stays backlogged,
/// holding the 24 Gb/s reservation so residual stays at 1 Gb/s and total link
/// collapses to ~0.93-1.30 Gb/s at every burst.
///
/// Fixed: consumable-rate tracking sees exact's sub-Gb/s drain rate and
/// reclaims idle root across every burst while the demand-gated pool floor
/// keeps exact protected (above master's 0.06 Gb/s starvation).
#[test]
fn slow_polled_exact_worker_at_small_burst_does_not_collapse_link_shape_b_19023() {
    let mut failures = Vec::new();
    for (root_burst, label, min_total_gbps, min_exact_gbps) in [
        // At 12 KB burst with the #18748 pool floor (F = 2048 B) active while
        // `exact_has_work == true` (recall #19074's sub-tick floor-hold yield
        // applies strictly to `!exact_has_work`), usable pool per 50 us wheel
        // tick is 9,952 B (6 frames, ~1.44 Gb/s physical ceiling). Reclaiming
        // the 24 Gb/s over-reservation lifts total from 0.93 -> 1.50 Gb/s.
        (12_000u64, "V3-2 poll400us on100/off1100us burst12k", 1.40, 0.08),
        // At 16 KB and 24 KB bursts, reclaiming the over-reservation lifts link
        // utilization from the ~1.2-1.3 Gb/s collapse to ~16-17 Gb/s while
        // keeping exact well above master's 0.06 Gb/s starvation.
        (16_000u64, "V3-2 poll400us on100/off1100us burst16k", 14.0, 0.10),
        (24_000u64, "V3-2 poll400us on100/off1100us burst24k", 14.0, 0.25),
        // At 96 KB burst, exact drains its full 100 KB on-phase burst in 2
        // polls (800 us < 1 ms cold-start window) delivering ~0.65 of 0.67 Gb/s
        // offered, and releases demand during the 400 us idle phase (~9.5 Gb/s).
        (96_000u64, "V3-2 poll400us on100/off1100us burst96k", 8.0, 0.55),
    ] {
        let mut arm = Arm::new(4, 10, 24, &[8]);
        arm.root_burst_bytes = root_burst;
        arm.poll_period_steps = vec![400, 1, 1, 1];
        arm.exact_arrivals = Arrivals::OnOff {
            on_ns: 100_000,
            off_ns: 1_100_000,
        };
        let res = check_every_seed(label, &arm, |o| {
            eprintln!("19023-SHAPE-B {}", o.report(label));
            if o.total_gbps() < min_total_gbps {
                return Err(format!(
                    "total link {:.2} Gb/s < {min_total_gbps:.2} Gb/s: \
                     slow-polled exact worker collapsed link (exact {:.2}, non-exact {:.2})",
                    o.total_gbps(),
                    o.exact_gbps(),
                    o.nonexact_total_gbps()
                ));
            }
            if o.exact_gbps() < min_exact_gbps {
                return Err(format!(
                    "exact class {:.2} Gb/s < {min_exact_gbps:.2} Gb/s floor (starved like master's 0.06 Gb/s)",
                    o.exact_gbps()
                ));
            }
            Ok(())
        });
        if let Err(err) = res {
            failures.push(err);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// #19023 mechanism invariants:
/// 1. Cold start (`CONSUMABLE_RATE_COLD_START` / `CONSUMABLE_RATE_WARMING`)
///    always falls back to the slot's configured rate.
/// 2. Warmed-up slot reserves `min(configured, consumable_rate)`.
/// 3. Multiple demanding slots on the same exact class are summed and capped
///    by the configured rate per class (no double reservation).
/// 4. Adding a second demanding queue to an ALREADY-demanding slot keeps
///    `consumable_rate_bytes` intact (so a cycling second queue cannot
///    permanently reset the 1 ms measurement window), while clearing to empty
///    and reopening from empty resets back to `CONSUMABLE_RATE_COLD_START`.
/// 5. A non-demanding active sibling's fresh class-tagged `RecentExactActivity`
///    counts ONLY when its class overlaps `union_mask`, drops once stale past
///    `EXACT_RECENT_RATE_STALE_NS`, and never reserves anything when no slot
///    is demanding.
/// 6. `clear_slot` / `publish(slot, 0)` clears both consumable and recent state.
#[test]
fn consumable_exact_demand_cold_start_union_cap_and_sibling_recent_19023() {
    let now = 5_000_000_000u64;
    let root = lab_runtime(&[24 * GBIT, 6 * GBIT], SHAPING_BYTES / 100);
    let backlog = SharedCoSExactBacklog::new(3);
    let q0 = ExactDemandQueueMask::EMPTY.with_queue(0);
    let q0_q1 = q0.with_queue(1);

    // Idle: zero demand everywhere.
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        0
    );

    // Slot 0 opens demand for q0 (24G): cold start -> full configured 24G.
    backlog.publish_demand(0, 1500, q0);
    assert_eq!(
        backlog.published_consumable_rate_bytes(0),
        CONSUMABLE_RATE_COLD_START
    );
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        24 * GBIT
    );

    // Slot 0 enters WARMING -> still falls back to full configured 24G.
    backlog.publish_consumable_rate(0, CONSUMABLE_RATE_WARMING);
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        24 * GBIT
    );

    // Slot 0 warms up at 11.875G (< 24G configured) -> reserves 11.875G.
    let w0_rate = exact_consumable_with_headroom(10 * GBIT);
    backlog.publish_consumable_rate(0, w0_rate);
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        w0_rate
    );

    // Slot 1 also demands q0 at 15G -> summed (11.875 + 15 = 26.875G), capped
    // by q0's configured rate (24G).
    backlog.publish_demand(1, 1500, q0);
    backlog.publish_consumable_rate(1, 15 * GBIT);
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        24 * GBIT
    );

    // Slot 1 empties demand, but has a fresh non-demanding recent rate of 5G
    // on the SAME class q0: total = min(24G, w0_rate + 5G).
    backlog.publish_demand(1, 0, ExactDemandQueueMask::EMPTY);
    backlog.publish_recent_exact_activity(
        1,
        RecentExactActivity {
            rate_bytes: 5 * GBIT,
            single_queue_idx: Some(0),
            multi_mask_lo16: 1,
        },
        now,
    );
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        w0_rate + 5 * GBIT
    );

    // Past EXACT_RECENT_RATE_STALE_NS, slot 1's recent rate expires cleanly.
    let after_stale = now + EXACT_RECENT_RATE_STALE_NS + 1;
    assert_eq!(
        exact_demand_rate_bytes_consumable(
            &root,
            ExactDemandQueueMask::EMPTY,
            Some(&backlog),
            3,
            after_stale
        ),
        w0_rate
    );

    // Adding a second demanding queue (q1, 6G) to ALREADY-demanding slot 0
    // MUST NOT wipe `consumable_rate_bytes` back to COLD_START (prevents a
    // ClassCap-cycling second queue from permanently resetting the 1 ms window).
    backlog.publish_demand(0, 3000, q0_q1);
    assert_eq!(backlog.published_consumable_rate_bytes(0), w0_rate);
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        w0_rate + 5 * GBIT
    );

    // When slot 0 clears demand, slot 1's fresh recent rate alone must NOT
    // trigger any reservation (idle demand -> 0), and reopening from empty
    // resets slot 0 to COLD_START (full configured 30G for q0_q1).
    backlog.publish_demand(0, 0, ExactDemandQueueMask::EMPTY);
    assert_eq!(
        backlog.published_consumable_rate_bytes(0),
        CONSUMABLE_RATE_COLD_START
    );
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        0
    );
    backlog.publish_demand(0, 3000, q0_q1);
    assert_eq!(
        backlog.published_consumable_rate_bytes(0),
        CONSUMABLE_RATE_COLD_START
    );
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 3, now),
        30 * GBIT
    );

    // `clear_slot` zeroes recent activity and reports `held == true`.
    assert_eq!(
        backlog
            .published_recent_exact_activity(1, now)
            .map(|a| a.rate_bytes),
        Some(5 * GBIT)
    );
    assert!(backlog.clear_slot(1));
    assert_eq!(backlog.published_recent_exact_activity(1, now), None);
}

/// #19023 estimator unit test: cold-start window, exact rate with zero
/// fencepost bias, immediate upward attack / smooth 1/4 decay, bounded
/// stale-gap reset (no 2 B/s collapse after a 5-64 ms stall), and shift-only
/// +18.75% headroom.
#[test]
fn consumable_estimator_window_ewma_and_headroom_19023() {
    let mut est = ExactConsumableEstimator::default();
    let t0 = 1_000_000_000u64;
    est.start_window(t0);
    // Sub-window commits accumulate without rolling.
    assert_eq!(est.record_commit(500_000, t0 + 400_000), ExactCommitStep::Accumulating);
    assert_eq!(est.record_commit(500_000, t0 + 800_000), ExactCommitStep::Accumulating);
    // At dt = 1.0 ms with 1,250,000 B total -> exact 1,250,000,000 B/s = 10 Gb/s.
    assert_eq!(
        est.record_commit(250_000, t0 + EXACT_CONSUMABLE_WINDOW_NS),
        ExactCommitStep::Rolled(10 * GBIT)
    );

    // Immediate upward attack: jump to 20 Gb/s -> immediately 20 Gb/s (full
    // +18.75%/ms closed-loop recovery, not halved by 1/2 smoothing).
    assert_eq!(
        est.record_commit(2_500_000, t0 + 2 * EXACT_CONSUMABLE_WINDOW_NS),
        ExactCommitStep::Rolled(20 * GBIT)
    );

    // Smooth decay: drop to 8 Gb/s -> (3 * 20 + 8) / 4 = 17 Gb/s.
    assert_eq!(
        est.record_commit(1_000_000, t0 + 3 * EXACT_CONSUMABLE_WINDOW_NS),
        ExactCommitStep::Rolled(17 * GBIT)
    );

    // Preemption/stall gap (> EXACT_CONSUMABLE_MAX_GAP_NS, e.g. 50 ms) with a
    // single 1,500 B frame MUST return StaleGapReset (re-anchoring to cold
    // start) rather than dividing 1,500 B by 50 ms and collapsing EWMA!
    let t_after_stall = t0 + 3 * EXACT_CONSUMABLE_WINDOW_NS + 50_000_000;
    assert_eq!(
        est.record_commit(1_500, t_after_stall),
        ExactCommitStep::StaleGapReset
    );
    assert_eq!(est.ewma_rate_bytes, 0);
    assert_eq!(est.window_start_ns, t_after_stall);
    // Subsequent normal 1 ms window immediately recovers true rate.
    assert_eq!(
        est.record_commit(1_250_000, t_after_stall + EXACT_CONSUMABLE_WINDOW_NS),
        ExactCommitStep::Rolled(10 * GBIT)
    );

    // Cold-start stall (> 4 ms between start_window and first commit) must also
    // stay in cold start (StaleGapReset) instead of skip-ramping to 2 B/s!
    let mut cold = ExactConsumableEstimator::default();
    cold.start_window(t0);
    assert_eq!(
        cold.record_commit(1_500, t0 + EXACT_CONSUMABLE_MAX_GAP_NS + 1_000_000),
        ExactCommitStep::StaleGapReset
    );
    assert_eq!(cold.ewma_rate_bytes, 0);

    // Headroom is exact 19/16 (+18.75%).
    assert_eq!(
        exact_consumable_with_headroom(16_000_000),
        19_000_000
    );
}

/// #19023 review (Seat 1 HIGH #2):
/// (a) A non-demanding sibling's `RecentExactActivity` on class `q1` (or
///     multi-queue `{q1, q2}`) MUST NOT pollute reservation when `w0` demands
///     unrelated class `q0` (preserving T-6(b) and avoiding ghost inflation).
/// (b) Single-queue demanding slots are clamped per-class on the stack:
///     `{q0 = 24G @ 1G cap on w0}` (`eff = 1.1875G`) + `{q1 = 2G on w1..w4}`
///     (`4 × 2G = 8G`, clamped to `2G`) MUST reserve `~3.1875G`, NOT `9.1875G`!
#[test]
fn cross_class_recent_non_pollution_and_per_class_clamping_19023() {
    let now = 5_000_000_000u64;
    let root = lab_runtime(&[24 * GBIT, 2 * GBIT, 4 * GBIT], SHAPING_BYTES / 100);
    let backlog = SharedCoSExactBacklog::new(5);
    let q0 = ExactDemandQueueMask::EMPTY.with_queue(0);
    let q1 = ExactDemandQueueMask::EMPTY.with_queue(1);

    // (a) Cross-class non-pollution: w0 TX-capped at 10G on q0 (24G).
    let w0_10g = exact_consumable_with_headroom(10 * GBIT);
    backlog.publish_demand(0, 1500, q0);
    backlog.publish_consumable_rate(0, w0_10g);

    // Sibling w1 is non-demanding (ClassCap-parked / newly idle) with fresh
    // recent activity on UNRELATED class q1 (8G): must NOT inflate q0!
    backlog.publish_recent_exact_activity(
        1,
        RecentExactActivity {
            rate_bytes: 8 * GBIT,
            single_queue_idx: Some(1),
            multi_mask_lo16: 1 << 1,
        },
        now,
    );
    // Sibling w2 is non-demanding with multi-queue recent activity on {q1, q2}:
    // also disjoint from {q0}, so must NOT inflate q0!
    backlog.publish_recent_exact_activity(
        2,
        RecentExactActivity {
            rate_bytes: 6 * GBIT,
            single_queue_idx: None,
            multi_mask_lo16: (1 << 1) | (1 << 2),
        },
        now,
    );
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 5, now),
        w0_10g,
        "non-demanding siblings on q1 / {{q1, q2}} must not pollute q0's reservation"
    );

    // (b) Per-class clamping: q0=24G TX-capped at 1G on w0 (1.1875G) +
    // q1=2G demanding on four workers w1..w4 (each cold-start at 2G = 8G raw).
    let w0_1g = exact_consumable_with_headroom(GBIT);
    backlog.publish_consumable_rate(0, w0_1g);
    for slot in 1..=4u32 {
        backlog.publish_demand(slot, 1500, q1);
    }
    let reserved =
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 5, now);
    assert_eq!(
        reserved,
        w0_1g + 2 * GBIT,
        "4 workers demanding q1 (2G) must clamp to 2G per-class, not overflow into q0's 24G headroom"
    );

    // Same when w4 empties q1 demand but keeps fresh recent activity on q1 (2G):
    // q1 is still capped at 2G, not 2G + 2G.
    backlog.publish_demand(4, 0, ExactDemandQueueMask::EMPTY);
    backlog.publish_recent_exact_activity(
        4,
        RecentExactActivity {
            rate_bytes: 2 * GBIT,
            single_queue_idx: Some(1),
            multi_mask_lo16: 1 << 1,
        },
        now,
    );
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, ExactDemandQueueMask::EMPTY, Some(&backlog), 5, now),
        w0_1g + 2 * GBIT,
        "matching recent activity on q1 must also clamp within q1's configured rate"
    );
}

/// #19023 review (Seat 1 HIGH #1, Case a): multi-exact-queue worker where `q0`
/// (24G) is TX-capped at 10G on `w0` and a second exact queue `q1` (3G, offered
/// 6G on `w0`) continuously cycles `ClassCap` on the same worker. Because
/// `publish_demand` no longer wipes `consumable_rate_bytes` when an already-
/// demanding slot gains a bit, `w0`'s 1 ms measurement window completes cleanly
/// and peer non-exact workers reclaim idle root (`total >= 21.5 Gb/s`) while
/// `w0`'s exact classes hold its full 10 Gb/s TX cap.
#[test]
fn multi_exact_queue_tx_capped_plus_cycling_classcap_reclaims_residual_19023() {
    let mut arm = Arm::new(4, 10, 24, &[14]);
    arm.exact.push(ExactClass {
        rate_bytes: 3 * GBIT,
        offered_bytes: vec![6 * GBIT, 0, 0, 0],
        flows: vec![1; 4],
        buffer_bytes: None,
    });
    arm.nonexact_backlogged = vec![false, true, true, true];
    assert_every_seed("multi-exact TX-capped q0 + ClassCap-cycling q1", &arm, |o| {
        eprintln!(
            "19023-MULTI-EXACT-CYCLING {}",
            o.report("q0=24G+q1=3G cap10")
        );
        if o.exact_gbps() < 9.5 {
            return Err(format!(
                "exact total {:.2} Gb/s < 9.50 Gb/s floor (q0={:.2}, q1={:.2})",
                o.exact_gbps(),
                Outcome::gbps(o.exact_class_bytes[0]),
                Outcome::gbps(o.exact_class_bytes[1]),
            ));
        }
        if o.total_gbps() < 21.5 {
            return Err(format!(
                "total link {:.2} Gb/s < 21.50 Gb/s: ClassCap-cycling q1 pinned w0 in cold start \
                 (exact {:.2}, non-exact {:.2})",
                o.total_gbps(),
                o.exact_gbps(),
                o.nonexact_total_gbps()
            ));
        }
        Ok(())
    });
}

/// #19023 review (Seat 1 HIGH #1, Case b): uncapped worker (`cap = 20G`)
/// running `q0` (1G) alongside a waking `q1` (10G) on the same worker while
/// three peer workers saturate non-exact surplus. Even without resetting the
/// running window on `!old_empty && gained_queue`, immediate upward EWMA attack
/// + exact root priority let `q1` ramp smoothly with zero starvation.
#[test]
fn multi_exact_queue_uncapped_waking_second_class_does_not_starve_19023() {
    let mut arm = Arm::new(4, 20, 1, &[1]);
    arm.exact.push(ExactClass {
        rate_bytes: 10 * GBIT,
        offered_bytes: vec![10 * GBIT, 0, 0, 0],
        flows: vec![1; 4],
        buffer_bytes: None,
    });
    arm.exact_arrivals = Arrivals::FromWindowStart;
    arm.nonexact_backlogged = vec![false, true, true, true];
    assert_every_seed("multi-exact uncapped q0=1G + waking q1=10G", &arm, |o| {
        let q0_gbps = Outcome::gbps(o.exact_class_bytes[0]);
        let q1_gbps = Outcome::gbps(o.exact_class_bytes[1]);
        eprintln!(
            "19023-MULTI-EXACT-WAKE q0={q0_gbps:.2} q1={q1_gbps:.2} nonexact={:.2} total={:.2}",
            o.nonexact_total_gbps(),
            o.total_gbps(),
        );
        if q0_gbps < 0.95 {
            return Err(format!("q0 {q0_gbps:.2} Gb/s < 0.95 Gb/s floor"));
        }
        if q1_gbps < 9.5 {
            return Err(format!(
                "waking q1 {q1_gbps:.2} Gb/s < 9.50 Gb/s floor (starved beside q0 + peer BE)"
            ));
        }
        if o.total_gbps() < 23.5 {
            return Err(format!("total {:.2} Gb/s < 23.50 Gb/s", o.total_gbps()));
        }
        Ok(())
    });
}

/// #19023 review (Seat 1 MEDIUM #4 + Seat 3 #1 & #3):
/// - Private single-worker root (`shared_exact_backlog == None`): cold start ->
///   warm -> stale-gap fallback -> idle reset -> burst cold-start recovery.
/// - Edge masks: zero-rate queue, non-exact queue bit, `guarantee_enabled == false`,
///   out-of-range queue index, and `ExactDemandQueueMask::ALL` overflow mask.
#[test]
fn private_root_fallback_edge_cases_and_idle_burst_recovery_19023() {
    let t0 = 5_000_000_000u64;
    let mut root = lab_runtime(&[24 * GBIT, 0], SHAPING_BYTES / 100);
    // Queue 0 = 24G exact, Queue 1 = 0 B/s exact, Queue 2 = non-exact (SHAPING_BYTES).
    let q0 = ExactDemandQueueMask::EMPTY.with_queue(0);
    let q1_zero = ExactDemandQueueMask::EMPTY.with_queue(1);
    let q2_nonexact = ExactDemandQueueMask::EMPTY.with_queue(2);
    let q99_oob = ExactDemandQueueMask::EMPTY.with_queue(99);
    let q300_overflow = ExactDemandQueueMask::EMPTY.with_queue(300);

    // Edge masks: zero-rate, non-exact, and out-of-range indices reserve 0.
    assert_eq!(exact_demand_rate_bytes_consumable(&root, q1_zero, None, 0, t0), 0);
    assert_eq!(exact_demand_rate_bytes_consumable(&root, q2_nonexact, None, 0, t0), 0);
    assert_eq!(exact_demand_rate_bytes_consumable(&root, q99_oob, None, 0, t0), 0);
    // Overflow index >= 256 saturates to ALL and reserves sum of exact queues (24G).
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, q300_overflow, None, 0, t0),
        24 * GBIT
    );

    // Private root (`shared_exact_backlog == None`) cold start -> configured 24G.
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, q0, None, 0, t0),
        24 * GBIT
    );

    // Warm private estimator at 10G -> reserves 11.875G while fresh.
    root.exact_consumable.private_demanding = true;
    root.exact_consumable.start_window(t0);
    assert_eq!(
        root.exact_consumable
            .record_commit(1_250_000, t0 + EXACT_CONSUMABLE_WINDOW_NS),
        ExactCommitStep::Rolled(10 * GBIT)
    );
    let t_warm = t0 + EXACT_CONSUMABLE_WINDOW_NS;
    let expect_10g = exact_consumable_with_headroom(10 * GBIT);
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, q0, None, 0, t_warm),
        expect_10g
    );

    // Past EXACT_CONSUMABLE_MAX_GAP_NS without commits (e.g. idle gap without
    // intervening non-exact drain): private fallback returns configured 24G!
    assert_eq!(
        exact_demand_rate_bytes_consumable(
            &root,
            q0,
            None,
            0,
            t_warm + EXACT_CONSUMABLE_MAX_GAP_NS + 1
        ),
        24 * GBIT
    );

    // Explicit idle reset (as done in build_nonexact_cos_batch_with_demand when
    // local_exact_demand is empty) -> next burst starts in cold start at 24G!
    root.exact_consumable.reset();
    assert!(!root.exact_consumable.private_demanding);
    assert_eq!(
        exact_demand_rate_bytes_consumable(&root, q0, None, 0, t_warm + 1_000),
        24 * GBIT
    );
}

/// #19023 review (Seat 3 #3): directly exercise `service_exact_prepared_queue_direct`
/// (both FIFO and MQFQ flow-fair paths in `service_prepared.rs`) and assert
/// that both `consumable_rate_bytes` and class-tagged `recent_exact_*` update
/// on `SharedCoSExactBacklog` across a > 1 ms measurement window.
#[test]
fn service_exact_prepared_queue_direct_updates_consumable_and_recent_rates_19023() {
    for flow_fair in [false, true] {
        let now_start = 10_000_000_000u64;
        let backlog = Arc::new(SharedCoSExactBacklog::new(1));
        let mut root = lab_runtime(&[24 * GBIT], SHAPING_BYTES / 100);
        root.tokens = 10_000_000;
        root.queues[0].hot.tokens = 10_000_000;
        root.queues[0].hot.runnable = true;
        root.nonempty_queues = 1;
        root.runnable_queues = 1;
        if flow_fair {
            enable_test_flow_fair(&mut root.queues[0]);
        }
        let mut fast_interfaces = test_cos_fast_interfaces(
            IFX,
            IFX,
            NONEXACT_QUEUE,
            vec![
                (EXACT_QUEUE_IDS[0], test_queue_fast_path(true, 0, None, None)),
                (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
            ],
            None,
            None,
        );
        fast_interfaces
            .get_mut(&IFX)
            .expect("fast iface")
            .shared_exact_backlog = Some(backlog.clone());
        let fast_path = fast_interfaces.get(&IFX).expect("fast iface").clone();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, root, fast_path);
        let q0_mask = ExactDemandQueueMask::EMPTY.with_queue(0);
        backlog.publish_demand(0, 4_500, q0_mask);

        let enqueue_prepared = |b: &mut BindingWorker, ts: u64| {
            let offset = b
                .tx_pipeline
                .free_tx_frames
                .pop_front()
                .expect("free UMEM offset");
            let req = PreparedTxRequest {
                offset,
                len: FRAME as u32,
                recycle: PreparedTxRecycle::FreeTxFrame,
                expected_ports: None,
                expected_addr_family: 0,
                expected_protocol: 0,
                flow_key: None,
                overlap_admissions: None,
                egress_ifindex: IFX,
                cos_queue_id: Some(EXACT_QUEUE_IDS[0]),
                dscp_rewrite: None,
                mirror_clone: false,
                enqueue_ns: ts,
            };
            let root = b.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.tokens = 10_000_000;
            root.queues[0].hot.tokens = 10_000_000;
            root.queues[0].hot.queued_bytes += FRAME as u64;
            root.queues[0].hot.runnable = true;
            root.nonempty_queues = 1;
            root.runnable_queues = 1;
            cos_queue_push_back(&mut root.queues[0], CoSPendingTxItem::Prepared(req));
        };

        // Keep at least 2 frames queued so q0 stays demanding after commit 1
        // and transitions COLD_START -> WARMING -> measured rate across 1 ms.
        let mut shared_recycles = Vec::new();
        enqueue_prepared(&mut binding, now_start);
        enqueue_prepared(&mut binding, now_start);
        let out1 = service_exact_prepared_queue_direct(
            &mut binding,
            IFX,
            0,
            FRAME as u64,
            now_start,
            &mut shared_recycles,
        );
        assert!(
            matches!(out1, ExactServiceOutcome::Sent),
            "flow_fair={flow_fair}: first prepared commit must send"
        );
        assert_eq!(
            backlog.published_consumable_rate_bytes(0),
            CONSUMABLE_RATE_WARMING,
            "flow_fair={flow_fair}: first commit anchors window and publishes WARMING"
        );

        let t_roll = now_start + EXACT_CONSUMABLE_WINDOW_NS;
        enqueue_prepared(&mut binding, t_roll);
        let out2 = service_exact_prepared_queue_direct(
            &mut binding,
            IFX,
            0,
            FRAME as u64,
            t_roll,
            &mut shared_recycles,
        );
        assert!(
            matches!(out2, ExactServiceOutcome::Sent),
            "flow_fair={flow_fair}: second prepared commit must send"
        );
        let expected_rate =
            exact_consumable_with_headroom((FRAME as u64) * 1_000); // 1,500 B / 1 ms = 1,500,000 B/s
        assert_eq!(
            backlog.published_consumable_rate_bytes(0),
            expected_rate,
            "flow_fair={flow_fair}: prepared path must publish warmed consumable_rate_bytes"
        );
        let recent = backlog
            .published_recent_exact_activity(0, t_roll)
            .expect("prepared path must publish class-tagged recent_exact_activity");
        assert_eq!(recent.rate_bytes, expected_rate);
        assert_eq!(recent.single_queue_idx, Some(0));
    }
}
