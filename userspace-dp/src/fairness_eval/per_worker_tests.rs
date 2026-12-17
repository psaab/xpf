//! Codex round-5 finding #1: these tests exercise the
//! production aggregation helper and the direction multiplier
//! gate end-to-end, not just the parser shape. They will
//! catch:
//!   - per-worker grouping replaced by per-binding grouping;
//!   - direction_multiplier reverted from 1 → 2 when iface
//!     filter is active;
//!   - iface_filter_active misclassifying legacy 3-col input;
//!   - sum-then-median replaced by raw count.
use super::*;

fn row(ts: u64, slot: u32, qid: u32, wid: u32, iface: &str, count: u32) -> BindingFlowsRow {
    BindingFlowsRow {
        timestamp: ts,
        binding_slot: slot,
        queue_id: qid,
        worker_id: wid,
        iface: iface.to_string(),
        count,
    }
}

fn cos_row(ts: u64, ifindex: i32, qid: u32, wid: u32, count: u32) -> CosFlowsRow {
    CosFlowsRow {
        timestamp: ts,
        ifindex,
        queue_id: qid,
        worker_id: wid,
        count,
    }
}

#[test]
fn aggregate_per_worker_filters_iface_and_groups_by_worker() {
    // 3 timestamps × 6 workers, one row per worker per ts on
    // ge-0-0-2 with count = worker_id+1, plus noise on ge-0-0-3
    // with very large counts that MUST NOT contaminate the
    // filtered distribution.
    let mut rows = Vec::new();
    for ts in 1000u64..1003 {
        for w in 0u32..6 {
            rows.push(row(ts, w, 0, w, "ge-0-0-2", w + 1));
            rows.push(row(ts, 100 + w, 0, w, "ge-0-0-3", 999));
        }
    }
    let r = aggregate_per_worker(&rows, "ge-0-0-2", 6, 0, 0, 0, 0).unwrap();
    assert!(r.iface_filter_active);
    assert_eq!(r.distribution_a_i, vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn aggregate_per_worker_sums_multiple_queues_per_worker() {
    // Same worker has 2 queue bindings on the same iface — the
    // per-(ts,worker) accumulator must SUM those, not replace.
    let mut rows = Vec::new();
    for ts in 1000u64..1003 {
        // worker 0: q0 contributes 2, q1 contributes 3 → expect 5
        rows.push(row(ts, 0, 0, 0, "ge-0-0-2", 2));
        rows.push(row(ts, 1, 1, 0, "ge-0-0-2", 3));
        // workers 1..5: single queue, count=1
        for w in 1u32..6 {
            rows.push(row(ts, w + 1, 0, w, "ge-0-0-2", 1));
        }
    }
    let r = aggregate_per_worker(&rows, "ge-0-0-2", 6, 0, 0, 0, 0).unwrap();
    assert_eq!(r.distribution_a_i, vec![5, 1, 1, 1, 1, 1]);
}

#[test]
fn aggregate_per_worker_legacy_3col_disables_filter() {
    // Legacy parser produces iface="" and worker_id == binding_slot.
    // Even with --iface set, iface_filter_active should be false
    // because no row carries a non-empty iface label.
    let rows: Vec<_> = (0u32..6)
        .flat_map(|w| (1000u64..1003).map(move |ts| row(ts, w, 0, w, "", 7)))
        .collect();
    let r = aggregate_per_worker(&rows, "ge-0-0-2", 6, 0, 0, 0, 0).unwrap();
    assert!(!r.iface_filter_active, "legacy 3-col must collapse filter");
    // Each worker still appears at its slot/wid index with count 7.
    assert_eq!(r.distribution_a_i, vec![7, 7, 7, 7, 7, 7]);
}

#[test]
fn aggregate_per_worker_missing_workers_default_to_zero() {
    // Only workers 0, 2, 4 produce samples; workers 1, 3, 5 are
    // expected to report 0 in the output Vec at indices 1, 3, 5.
    let rows: Vec<_> = (1000u64..1003)
        .flat_map(|ts| {
            [0u32, 2, 4]
                .iter()
                .map(move |&w| row(ts, w, 0, w, "ge-0-0-2", 4))
        })
        .collect();
    let r = aggregate_per_worker(&rows, "ge-0-0-2", 6, 0, 0, 0, 0).unwrap();
    assert_eq!(r.distribution_a_i, vec![4, 0, 4, 0, 4, 0]);
}

#[test]
fn aggregate_per_worker_median_smooths_jitter() {
    // worker 0 sees counts 1, 5, 5 over 3 ts → median 5.
    // worker 1 sees 5, 1, 1 → median 1. (Filters out single
    // outliers on either side.)
    let rows = vec![
        row(1000, 0, 0, 0, "ge-0-0-2", 1),
        row(1001, 0, 0, 0, "ge-0-0-2", 5),
        row(1002, 0, 0, 0, "ge-0-0-2", 5),
        row(1000, 1, 0, 1, "ge-0-0-2", 5),
        row(1001, 1, 0, 1, "ge-0-0-2", 1),
        row(1002, 1, 0, 1, "ge-0-0-2", 1),
    ];
    let r = aggregate_per_worker(&rows, "ge-0-0-2", 2, 0, 0, 0, 0).unwrap();
    assert_eq!(r.distribution_a_i, vec![5, 1]);
}

#[test]
fn aggregate_per_worker_rejects_out_of_range_worker_id() {
    // A row with worker_id >= n_total_workers must produce Err, not
    // silently produce a zero entry. Silently ignoring would allow a
    // misconfigured --n-workers to yield a false PASS verdict.
    let rows = vec![
        row(1000, 0, 0, 0, "ge-0-0-2", 3),
        row(1000, 1, 0, 6, "ge-0-0-2", 5), // worker_id=6 out of range for n=6
    ];
    let result = aggregate_per_worker(&rows, "ge-0-0-2", 6, 0, 0, 0, 0);
    assert!(result.is_err(), "out-of-range worker_id should return Err");
    let msg = result.unwrap_err();
    assert!(
        msg.contains("worker_id=6"),
        "error should mention the bad worker_id: {msg}"
    );
}

#[test]
fn aggregate_per_worker_anchors_window_to_iperf_epoch_not_scrape_extent() {
    // V-6: the scrape file spans ts 900..1060, but the iperf run is
    // epoch=1000, duration=60 → run interval [1000, 1060]. Stale
    // pre-run samples (worker 0 pile-up at ts 900..999) must be
    // excluded by epoch anchoring. On the min/max scrape-extent
    // fallback (the bug) they would enter the window and inflate
    // worker 0's median.
    let mut rows = Vec::new();
    for ts in 900u64..1000 {
        rows.push(row(ts, 0, 0, 0, "ge-0-0-2", 99));
    }
    for ts in 1000u64..1061 {
        for w in 0u32..6 {
            rows.push(row(ts, w, 0, w, "ge-0-0-2", 1));
        }
    }
    let r = aggregate_per_worker(&rows, "ge-0-0-2", 6, 0, 0, 1000, 60).unwrap();
    assert_eq!(
        r.distribution_a_i,
        vec![1, 1, 1, 1, 1, 1],
        "stale pre-run worker-0 pile-up must be excluded by iperf-epoch anchoring"
    );
}

#[test]
fn aggregate_cos_per_worker_filters_ifindex_and_queue() {
    let mut rows = Vec::new();
    for ts in 1000u64..1003 {
        rows.push(cos_row(ts, 80, 4, 0, 3));
        rows.push(cos_row(ts, 80, 4, 1, 5));
        rows.push(cos_row(ts, 80, 5, 0, 99));
        rows.push(cos_row(ts, 81, 4, 1, 99));
    }
    let r = aggregate_cos_per_worker(&rows, 80, 4, 3, 0, 0, 0, 0).unwrap();
    assert!(r.has_in_window_samples);
    assert_eq!(r.distribution_a_i, vec![3, 5, 0]);
}

#[test]
fn aggregate_cos_per_worker_zero_fills_dead_worker_across_window() {
    // V-5: worker 0's flows die after the first 10 of 100 scrapes;
    // workers 1-5 stay live on the same queue for the whole window.
    // Median over PRESENT samples (the bug) keeps worker 0 at 2;
    // zero-filling across the full scrape universe correctly reports
    // it inactive (median 0).
    let mut rows = Vec::new();
    for ts in 1000u64..1100 {
        if ts < 1010 {
            rows.push(cos_row(ts, 80, 4, 0, 2));
        }
        for w in 1u32..6 {
            rows.push(cos_row(ts, 80, 4, w, 2));
        }
    }
    let r = aggregate_cos_per_worker(&rows, 80, 4, 6, 0, 0, 0, 0).unwrap();
    assert!(r.has_in_window_samples);
    assert_eq!(
        r.distribution_a_i[0], 0,
        "dead worker must be seen as inactive (median 0), not its stale live value"
    );
    assert_eq!(&r.distribution_a_i[1..], &[2, 2, 2, 2, 2]);
}

#[test]
fn direction_multiplier_iface_filter_active_is_one() {
    assert_eq!(direction_multiplier(true), 1);
}

#[test]
fn direction_multiplier_no_iface_filter_is_two() {
    assert_eq!(direction_multiplier(false), 2);
}

#[test]
fn guard_sum_tolerances_are_asymmetric_for_stale_overcount() {
    assert_eq!(guard_sum_tolerances(12), (2, 3));
    assert_eq!(guard_sum_tolerances(2), (2, 2));
    assert_eq!(guard_sum_tolerances(40), (4, 10));
}

#[test]
fn normalize_distribution_min_cstruct_handles_overcount_and_undercount() {
    // Legitimate #1281 overcount on loaded buckets: ties with [4,4,4,0,0,0] at
    // Cstruct=0, tie-breaker preserves observed active worker count (z=0).
    assert_eq!(
        normalize_distribution_min_cstruct(&[4, 4, 4, 3, 0, 0], 12),
        vec![3, 3, 3, 3, 0, 0]
    );
    // #19557: phantom +1 on idle/light worker must be zeroed (z=1) to reach
    // Cstruct=0 rather than trimming a loaded bucket to [3,3,3,2,1,0].
    assert_eq!(
        normalize_distribution_min_cstruct(&[3, 3, 3, 3, 1, 0], 12),
        vec![3, 3, 3, 3, 0, 0]
    );
    // Unsorted / interleaved worker-index preservation.
    assert_eq!(
        normalize_distribution_min_cstruct(&[0, 1, 3, 3, 3, 3], 12),
        vec![0, 0, 3, 3, 3, 3]
    );
    assert_eq!(
        normalize_distribution_min_cstruct(&[2, 5, 2, 5], 10),
        vec![0, 5, 0, 5]
    );
    assert_eq!(
        normalize_distribution_min_cstruct(&[1, 2, 2, 2, 2, 2], 12),
        vec![2, 2, 2, 2, 2, 2]
    );
    // Rank-preserving remainder assignment ([6, 4] -> [4, 3], not [3, 4]).
    assert_eq!(normalize_distribution_min_cstruct(&[6, 4], 7), vec![4, 3]);
    // Non-unimodal overcount: z=0 gives [3,3,2,2] (0.204), z=1 gives [4,4,2,0]
    // (0.333, goes UP), z=2 gives [5,5,0,0] (0.0, global min).
    assert_eq!(
        normalize_distribution_min_cstruct(&[5, 5, 2, 2], 10),
        vec![5, 5, 0, 0]
    );
    // Asymmetric multi-zero overcount ([10,10,2,1] target 15 zeroes both light
    // workers -> [7,8,0,0]) and split_j > 0 overcount where delta < min active
    // bucket ([10,10,5,5] target 28 keeps both 5s untouched -> [9,9,5,5]).
    assert_eq!(
        normalize_distribution_min_cstruct(&[10, 10, 2, 1], 15),
        vec![7, 8, 0, 0]
    );
    assert_eq!(
        normalize_distribution_min_cstruct(&[10, 10, 5, 5], 28),
        vec![9, 9, 5, 5]
    );
    // #19557: accepted undercount restores missing count onto lightest active worker.
    assert_eq!(
        normalize_distribution_min_cstruct(&[2, 2, 2, 2, 2, 1], 12),
        vec![2, 2, 2, 2, 2, 2]
    );
    // Undercount where activating an apparently-idle worker beats keeping it at 0:
    // 13 twos + one 1 + one 0 (sum 27, target 30) -> all 15 workers at 2 (Cstruct 0).
    let mut dist_15 = vec![2u32; 13];
    dist_15.push(1);
    dist_15.push(0);
    assert_eq!(
        normalize_distribution_min_cstruct(&dist_15, 30),
        vec![2u32; 15]
    );
    // Multi-zero undercount optimum (m=2 strictly beats m=0 [4,0,3,0,3,0] and
    // m=1 [3,2,3,0,2,0] to reach Cstruct=0.0 at [2,2,2,2,2,0]).
    assert_eq!(
        normalize_distribution_min_cstruct(&[2, 0, 2, 0, 2, 0], 10),
        vec![2, 2, 2, 2, 2, 0]
    );
    // Exact match, empty, zero target, all-zero input.
    assert_eq!(
        normalize_distribution_min_cstruct(&[1, 2, 3], 6),
        vec![1, 2, 3]
    );
    assert_eq!(
        normalize_distribution_min_cstruct(&[1, 2, 3], 3),
        vec![1, 1, 1]
    );
    assert_eq!(
        normalize_distribution_min_cstruct(&[0, 0, 0], 0),
        vec![0, 0, 0]
    );
    assert_eq!(
        normalize_distribution_min_cstruct(&[2, 1, 0], 0),
        vec![0, 0, 0]
    );
    assert_eq!(
        normalize_distribution_min_cstruct(&[], 5),
        Vec::<u32>::new()
    );
    let all_zero_up = normalize_distribution_min_cstruct(&[0, 0, 0, 0], 2);
    assert_eq!(all_zero_up.iter().sum::<u32>(), 2);
    assert!(compute_cstruct(&all_zero_up) <= 1e-12);
}

#[test]
fn normalize_distribution_min_and_max_cstruct_match_bruteforce_oracle() {
    fn brute_overcount(
        orig: &[u32],
        idx: usize,
        rem_sum: u32,
        cur: &mut Vec<u32>,
        best_min: &mut f64,
        best_max: &mut f64,
    ) {
        if idx == orig.len() {
            if rem_sum == 0 {
                let c = compute_cstruct(cur);
                if c < *best_min {
                    *best_min = c;
                }
                if c > *best_max {
                    *best_max = c;
                }
            }
            return;
        }
        let max_v = orig[idx].min(rem_sum);
        for v in 0..=max_v {
            cur.push(v);
            brute_overcount(orig, idx + 1, rem_sum - v, cur, best_min, best_max);
            cur.pop();
        }
    }

    fn brute_undercount(
        orig: &[u32],
        idx: usize,
        rem_add: u32,
        cur: &mut Vec<u32>,
        best_min: &mut f64,
        best_max: &mut f64,
    ) {
        if idx == orig.len() {
            if rem_add == 0 {
                let c = compute_cstruct(cur);
                if c < *best_min {
                    *best_min = c;
                }
                if c > *best_max {
                    *best_max = c;
                }
            }
            return;
        }
        for add in 0..=rem_add {
            cur.push(orig[idx] + add);
            brute_undercount(orig, idx + 1, rem_add - add, cur, best_min, best_max);
            cur.pop();
        }
    }

    let cases: &[&[u32]] = &[
        &[3, 3, 3, 1, 0],
        &[0, 1, 3, 3, 3],
        &[5, 5, 2, 2],
        &[2, 5, 2, 5],
        &[4, 3, 2, 1, 0],
        &[0, 1, 2, 3, 4],
        &[2, 2, 2, 1, 0],
        &[6, 1, 1, 0],
        &[1, 0, 6, 1],
        &[10, 10, 2, 1],
        &[3, 3, 0, 0],
        &[3, 0, 3, 0],
        &[4, 0, 4, 4, 0],
        &[1, 1, 1, 1],
        &[4, 2, 0, 0],
        &[5, 3, 1, 0],
        &[0, 0, 0, 0],
    ];
    for &orig in cases {
        let sum: u32 = orig.iter().sum();
        // Full overcount range down to target == 0.
        for delta in 1..=sum {
            let target = sum - delta;
            let got_min = normalize_distribution_min_cstruct(orig, target);
            let got_max = normalize_distribution_max_cstruct(orig, target);
            for (label, got) in [("min", &got_min), ("max", &got_max)] {
                assert_eq!(got.len(), orig.len());
                assert_eq!(got.iter().sum::<u32>(), target);
                for (&g, &o) in got.iter().zip(orig.iter()) {
                    assert!(
                        g <= o,
                        "overcount {label} violated g <= o: orig={orig:?} target={target} got={got:?}"
                    );
                }
            }
            let mut oracle_min = f64::INFINITY;
            let mut oracle_max = -1.0_f64;
            let mut cur = Vec::with_capacity(orig.len());
            brute_overcount(orig, 0, target, &mut cur, &mut oracle_min, &mut oracle_max);
            let got_min_c = compute_cstruct(&got_min);
            let got_max_c = compute_cstruct(&got_max);
            assert!(
                (got_min_c - oracle_min).abs() < 1e-11,
                "overcount min mismatch for orig={orig:?} target={target}: got={got_min:?} (c={got_min_c}) vs oracle={oracle_min}"
            );
            assert!(
                (got_max_c - oracle_max).abs() < 1e-11,
                "overcount max mismatch for orig={orig:?} target={target}: got={got_max:?} (c={got_max_c}) vs oracle={oracle_max}"
            );
        }
        // Undercount range up to +8 for multi-zero shapes so m >= 2 optima are covered.
        let max_delta = if orig.len() <= 4 { 8 } else { 6 };
        for delta in 1..=max_delta {
            let target = sum + delta;
            let got_min = normalize_distribution_min_cstruct(orig, target);
            let got_max = normalize_distribution_max_cstruct(orig, target);
            for (label, got) in [("min", &got_min), ("max", &got_max)] {
                assert_eq!(got.len(), orig.len());
                assert_eq!(got.iter().sum::<u32>(), target);
                for (&g, &o) in got.iter().zip(orig.iter()) {
                    assert!(
                        g >= o,
                        "undercount {label} violated g >= o: orig={orig:?} target={target} got={got:?}"
                    );
                }
            }
            let mut oracle_min = f64::INFINITY;
            let mut oracle_max = -1.0_f64;
            let mut cur = Vec::with_capacity(orig.len());
            brute_undercount(orig, 0, delta, &mut cur, &mut oracle_min, &mut oracle_max);
            let got_min_c = compute_cstruct(&got_min);
            let got_max_c = compute_cstruct(&got_max);
            assert!(
                (got_min_c - oracle_min).abs() < 1e-11,
                "undercount min mismatch for orig={orig:?} target={target}: got={got_min:?} (c={got_min_c}) vs oracle={oracle_min}"
            );
            assert!(
                (got_max_c - oracle_max).abs() < 1e-11,
                "undercount max mismatch for orig={orig:?} target={target}: got={got_max:?} (c={got_max_c}) vs oracle={oracle_max}"
            );
        }
    }
}

#[test]
fn normalize_distribution_handles_64_workers_efficiently() {
    let mut dist = Vec::with_capacity(64);
    dist.resize(48, 4u32);
    dist.resize(52, 1u32);
    dist.resize(64, 0u32);
    // Sum = 196, target = 192 (4 phantoms on light workers).
    let got_over = normalize_distribution_min_cstruct(&dist, 192);
    let mut want_over = Vec::with_capacity(64);
    want_over.resize(48, 4u32);
    want_over.resize(64, 0u32);
    assert_eq!(got_over, want_over);
    assert!(compute_cstruct(&got_over) <= 1e-12);

    let got_over_max = normalize_distribution_max_cstruct(&dist, 192);
    assert_eq!(got_over_max.iter().sum::<u32>(), 192);
    for (&g, &o) in got_over_max.iter().zip(dist.iter()) {
        assert!(g <= o);
    }
    assert!(compute_cstruct(&got_over_max) > 0.4);

    // Undercount: 60 fours + 4 ones = 244, target = 256 (+12).
    let mut dist_u = Vec::with_capacity(64);
    dist_u.resize(60, 4u32);
    dist_u.resize(64, 1u32);
    let got_under = normalize_distribution_min_cstruct(&dist_u, 256);
    assert_eq!(got_under, vec![4u32; 64]);
    assert!(compute_cstruct(&got_under) <= 1e-12);

    let got_under_max = normalize_distribution_max_cstruct(&dist_u, 256);
    assert_eq!(got_under_max.iter().sum::<u32>(), 256);
    for (&g, &o) in got_under_max.iter().zip(dist_u.iter()) {
        assert!(g >= o);
    }
    assert!(compute_cstruct(&got_under_max) > 0.4);
}
