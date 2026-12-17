use std::collections::BTreeMap;

use crate::fairness::compute_cstruct;

use super::inputs::{BindingFlowsRow, CosFlowsRow};
use super::verdict::{GUARD_ABSOLUTE, GUARD_OVERCOUNT_DIVISOR, GUARD_RELATIVE};

/// Floating-point tie tolerance when comparing `compute_cstruct` across
/// stream-consistent candidate normalizations. Absorbs 1-ULP rounding noise
/// on mathematically equal distributions (e.g., all-equal buckets at Cstruct 0)
/// while remaining orders of magnitude below any distinct integer distribution
/// delta.
pub(crate) const CSTRUCT_TIE_EPS: f64 = 1e-12;

#[cfg_attr(test, derive(Debug))]
pub(crate) struct AggregateResult {
    pub(crate) distribution_a_i: Vec<u32>,
    pub(crate) iface_filter_active: bool,
    /// True iff at least one in-window, source-matched worker row existed (#20617).
    pub(crate) has_in_window_samples: bool,
}

#[cfg_attr(test, derive(Debug))]
pub(crate) struct CosAggregateResult {
    pub(crate) distribution_a_i: Vec<u32>,
    /// True iff at least one in-window, queue-matched CoS row existed (#20617).
    pub(crate) has_in_window_samples: bool,
}

/// Per-worker {a_i} aggregation over the steady-state window.
///
/// - filter rows by `iface_arg` when iface labels are present;
/// - sum counts per `(timestamp, worker_id)`;
/// - take the median of those sums per worker over the window;
/// - return one entry per `0..n_total_workers` (workers with no
///   matching samples report 0).
///
/// Returns `Err(msg)` immediately if any in-window, in-iface row
/// carries `worker_id >= n_total_workers`. Silently dropping such
/// rows would skew `{a_i}` and produce a false PASS if `--n-workers`
/// is misconfigured; failing fast forces the operator to correct it.
///
/// Returns `iface_filter_active=true` only when the user supplied an
/// iface AND at least one TSV row carried a non-empty iface label.
/// Legacy 3-column input (all `iface == ""`) collapses the filter to
/// inactive even when `iface_arg` is non-empty, matching the
/// bidirectional-2× guard fall-through in `main()`.
pub(crate) fn aggregate_per_worker(
    binding_flows: &[BindingFlowsRow],
    iface_arg: &str,
    n_total_workers: u32,
    warmup_secs: u64,
    final_burst_secs: u64,
    iperf_epoch: u64,
    iperf_total_dur: u64,
) -> Result<AggregateResult, String> {
    let any_iface_label_present = binding_flows.iter().any(|r| !r.iface.is_empty());
    if !iface_arg.is_empty() && !any_iface_label_present && !binding_flows.is_empty() {
        eprintln!(
            "fairness-eval: WARNING — --iface={iface_arg} supplied but TSV rows have no iface label \
             (legacy 3-column input). Filter will drop ALL rows; treating --iface as unset.",
        );
    }
    let iface_filter_active = !iface_arg.is_empty() && any_iface_label_present;

    let (ss_start_ts, ss_end_ts) = steady_window_bounds(
        binding_flows.iter().map(|r| r.timestamp),
        warmup_secs,
        final_burst_secs,
        iperf_epoch,
        iperf_total_dur,
    );

    let mut per_ts_worker: BTreeMap<(u64, u32), u32> = BTreeMap::new();
    for row in binding_flows {
        if row.timestamp < ss_start_ts || row.timestamp > ss_end_ts {
            continue;
        }
        if iface_filter_active && row.iface != iface_arg {
            continue;
        }
        if row.worker_id >= n_total_workers {
            // Silently dropping out-of-range worker IDs would skew {a_i}
            // and produce a false PASS if --n-workers is misconfigured.
            return Err(format!(
                "worker_id={} in TSV exceeds --n-workers={n_total_workers}; \
                 re-run with the correct --n-workers value",
                row.worker_id
            ));
        }
        *per_ts_worker
            .entry((row.timestamp, row.worker_id))
            .or_insert(0) += row.count;
    }

    let has_in_window_samples = !per_ts_worker.is_empty();
    let distribution_a_i = median_per_worker_zero_filled(&per_ts_worker, n_total_workers);

    Ok(AggregateResult {
        distribution_a_i,
        iface_filter_active,
        has_in_window_samples,
    })
}

pub(crate) fn aggregate_cos_per_worker(
    cos_flows: &[CosFlowsRow],
    cos_ifindex: i32,
    cos_queue_id: u32,
    n_total_workers: u32,
    warmup_secs: u64,
    final_burst_secs: u64,
    iperf_epoch: u64,
    iperf_total_dur: u64,
) -> Result<CosAggregateResult, String> {
    let (ss_start_ts, ss_end_ts) = steady_window_bounds(
        cos_flows.iter().map(|r| r.timestamp),
        warmup_secs,
        final_burst_secs,
        iperf_epoch,
        iperf_total_dur,
    );

    let mut per_ts_worker: BTreeMap<(u64, u32), u32> = BTreeMap::new();
    for row in cos_flows {
        if row.timestamp < ss_start_ts || row.timestamp > ss_end_ts {
            continue;
        }
        if row.ifindex != cos_ifindex || row.queue_id != cos_queue_id {
            continue;
        }
        if row.worker_id >= n_total_workers {
            return Err(format!(
                "worker_id={} in CoS TSV exceeds --n-workers={n_total_workers}; \
                 re-run with the correct --n-workers value",
                row.worker_id
            ));
        }
        *per_ts_worker
            .entry((row.timestamp, row.worker_id))
            .or_insert(0) += row.count;
    }

    let has_in_window_samples = !per_ts_worker.is_empty();
    Ok(CosAggregateResult {
        distribution_a_i: median_per_worker_zero_filled(&per_ts_worker, n_total_workers),
        has_in_window_samples,
    })
}

/// Per-worker median of the summed active-flow count, zero-filling
/// absent worker samples across the full in-window scrape-timestamp
/// universe (V-5).
///
/// The universe is the set of timestamps present in `per_ts_worker`
/// (the in-window, source-matched rows). A worker with no entry at a
/// timestamp where the source WAS scraped genuinely had 0 active flows
/// there. Median-over-present-samples-only kept a worker whose flows
/// died mid-window "active" (it retained the median of its live head
/// samples), inflating Nₐ and distorting Cstruct. The CoS exporter emits
/// rows only for live flows, so it is the vulnerable source; the binding
/// exporter zero-fills every worker every scrape, so for that source the
/// universe already contains every (ts, worker) and this is a no-op.
///
/// Missing whole scrapes (a Prometheus scrape gap where NO worker on the
/// source emitted) do not appear in the universe, so a scrape gap is not
/// fabricated into spurious zeros.
fn median_per_worker_zero_filled(
    per_ts_worker: &BTreeMap<(u64, u32), u32>,
    n_total_workers: u32,
) -> Vec<u32> {
    let timestamps: std::collections::BTreeSet<u64> =
        per_ts_worker.keys().map(|(ts, _)| *ts).collect();
    (0..n_total_workers)
        .map(|w| {
            if timestamps.is_empty() {
                return 0;
            }
            let mut samples: Vec<u32> = timestamps
                .iter()
                .map(|ts| per_ts_worker.get(&(*ts, w)).copied().unwrap_or(0))
                .collect();
            samples.sort_unstable();
            samples[samples.len() / 2]
        })
        .collect()
}

/// Steady-state window bounds (inclusive, epoch seconds) for the scrape
/// aggregation.
///
/// When the iperf JSON carries a run epoch (`start.timestamp.timesecs`)
/// and a usable duration, the window is anchored to the ACTUAL run
/// interval `[epoch + warmup, epoch + duration - final_burst]`. This
/// excludes stale pre-run / cooldown-era scrapes that sit inside the
/// scrape file but outside the run (V-6). The scrape TSV timestamps and
/// `timesecs` share the same epoch-seconds clock.
///
/// Fallback (no `timesecs`, e.g. synthetic or legacy hand-built input):
/// the scrape-file extent `[min + warmup, max - final_burst]`. This is
/// the pre-V-6 heuristic and can admit stale head samples, but the
/// production harness always emits `timesecs`, so the fallback is only
/// reached by artifacts that never had a run epoch to anchor to.
pub(crate) fn steady_window_bounds(
    timestamps: impl Iterator<Item = u64>,
    warmup_secs: u64,
    final_burst_secs: u64,
    iperf_epoch: u64,
    iperf_total_dur: u64,
) -> (u64, u64) {
    if iperf_epoch > 0 && iperf_total_dur > warmup_secs + final_burst_secs {
        let start = iperf_epoch.saturating_add(warmup_secs);
        let end = iperf_epoch
            .saturating_add(iperf_total_dur)
            .saturating_sub(final_burst_secs);
        return (start, end);
    }
    let mut min_ts = u64::MAX;
    let mut max_ts = 0u64;
    for ts in timestamps {
        min_ts = min_ts.min(ts);
        max_ts = max_ts.max(ts);
    }
    if min_ts == u64::MAX {
        // No rows: degenerate empty window (start > end filters nothing
        // in, matching the pre-V-6 unwrap_or(0) behavior for empty input).
        return (warmup_secs, 0u64.saturating_sub(final_burst_secs));
    }
    (
        min_ts.saturating_add(warmup_secs),
        max_ts.saturating_sub(final_burst_secs),
    )
}

pub(crate) fn max_worker_flow_share(distribution_a_i: &[u32]) -> f64 {
    let total: u32 = distribution_a_i.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let max = distribution_a_i.iter().copied().max().unwrap_or(0);
    max as f64 / total as f64
}

pub(crate) fn direction_multiplier(iface_filter_active: bool) -> u32 {
    if iface_filter_active {
        1
    } else {
        2
    }
}

pub(crate) fn guard_sum_tolerances(expected_sum: u32) -> (u32, u32) {
    let under = ((GUARD_RELATIVE * expected_sum as f64) as u32).max(GUARD_ABSOLUTE);
    let over = expected_sum.saturating_add(GUARD_OVERCOUNT_DIVISOR - 1) / GUARD_OVERCOUNT_DIVISOR;
    (under, over.max(GUARD_ABSOLUTE))
}

/// Find a stream-consistent per-worker distribution summing to `target_sum`
/// that globally minimizes `compute_cstruct`.
///
/// - Overcount (`sum > target_sum`): feasible distributions satisfy
///   `0 <= a'_i <= a_i` and `sum(a') == target_sum` (removing `sum - target_sum`
///   stale/phantom entries from any workers, including zeroing light/idle
///   workers).
/// - Undercount (`sum < target_sum`): feasible distributions satisfy
///   `a'_i >= a_i` and `sum(a') == target_sum` (restoring `target_sum - sum`
///   recency-expired flows onto any workers in `0..distribution.len()`,
///   including apparently-idle workers).
/// - Exact match (`sum == target_sum`): returns `distribution.to_vec()`.
///
/// Exact O(W^2) optimality proof (#19557):
/// `compute_cstruct(a')^2 + 1 = N * H(a') / K^2`, where `N = target_sum` is
/// fixed, `K = |{i : a'_i > 0}|`, and `H(a') = sum_{a'_i > 0} (1 / a'_i)`.
///
/// 1. Overcount: fix `z` initially-active workers to zero out (`K = K_0 - z`).
///    By an exchange argument, if a feasible `a'` zeroes a worker `j` with
///    `a_j > a_i` while keeping `a'_i >= 1`, swapping to `a''_i = 0`,
///    `a''_j = a'_i` preserves feasibility (`1 <= a'_i <= a_i < a_j`), sum,
///    `K`, and `H`. Hence zeroing the `z` smallest initially-active workers is
///    always optimal for that `z`. On the surviving `K` workers
///    (`1 <= a'_i <= a_i`, `sum = N`), `1/x` is strictly convex on `x >= 1`,
///    so top-down water-filling (capping the largest buckets) is the unique
///    minimizer of `H`. Enumerating all feasible `z in 0..K_0` is exact.
/// 2. Undercount: fix `m` zero-count workers to activate (`K = K_0 + m`).
///    Zero workers are symmetric, so activating `m` of them to 1 and
///    distributing the remaining `D - m` counts across all `K` active workers
///    minimizes strictly convex `sum 1/x` via bottom-up water-filling
///    (raising the smallest active buckets). Enumerating all feasible
///    `m in min_m..=min(Z_0, D)` is exact.
///
/// Tie-breaking iterates `z` / `m` ascending and updates the incumbent only on
/// a strict `Cstruct` improvement (`cand_cstruct + CSTRUCT_TIE_EPS < best`),
/// preserving the observed active-worker count on ties (e.g. `[4,4,4,3,0,0]`
/// at target 12 selects `[3,3,3,3,0,0]` over `[4,4,4,0,0,0]`, both Cstruct 0).
pub(crate) fn normalize_distribution_min_cstruct(
    distribution: &[u32],
    target_sum: u32,
) -> Vec<u32> {
    if distribution.is_empty() {
        return Vec::new();
    }
    let observed_sum: u64 = distribution.iter().map(|&c| c as u64).sum();
    let target = target_sum as u64;
    if observed_sum == target {
        return distribution.to_vec();
    }
    if target == 0 {
        return vec![0u32; distribution.len()];
    }

    if observed_sum > target {
        normalize_overcount_min_cstruct(distribution, observed_sum, target)
    } else {
        normalize_undercount_min_cstruct(distribution, observed_sum, target)
    }
}

fn normalize_overcount_min_cstruct(
    distribution: &[u32],
    observed_sum: u64,
    target: u64,
) -> Vec<u32> {
    let excess = observed_sum - target;
    let mut active: Vec<(usize, u32)> = distribution
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, c)| c > 0)
        .collect();
    active.sort_unstable_by_key(|&(idx, c)| (c, idx));

    let k0 = active.len();
    let mut zeroed_sum = 0u64;
    let mut best_dist: Option<Vec<u32>> = None;
    let mut best_cstruct = f64::INFINITY;

    for z in 0..k0 {
        if z > 0 {
            zeroed_sum += active[z - 1].1 as u64;
        }
        if zeroed_sum > excess {
            break;
        }
        let surv = &active[z..];
        let k = surv.len();
        if (k as u64) > target {
            continue;
        }

        // Top-down water-fill `surv` (sorted ascending, each >= 1) down to `target`.
        // Find the smallest `j` with `prefix[j] + (k - j) * surv[j].1 >= target`.
        let mut prefix = 0u64;
        let mut split_j = k - 1;
        for (j, &(_, c)) in surv.iter().enumerate() {
            let cap_sum = prefix.saturating_add(((k - j) as u64).saturating_mul(c as u64));
            if cap_sum >= target {
                split_j = j;
                break;
            }
            prefix += c as u64;
        }

        let rem = target - prefix;
        let cnt = (k - split_j) as u64;
        let base = rem / cnt;
        let extra = (rem % cnt) as usize;

        let mut cand = vec![0u32; distribution.len()];
        for &(idx, c) in &surv[..split_j] {
            cand[idx] = c;
        }
        let base_count = (cnt as usize) - extra;
        for (offset, &(idx, _)) in surv[split_j..].iter().enumerate() {
            cand[idx] = if offset >= base_count { base + 1 } else { base } as u32;
        }

        let c = compute_cstruct(&cand);
        if best_dist.is_none() || c + CSTRUCT_TIE_EPS < best_cstruct {
            best_cstruct = c;
            best_dist = Some(cand);
        }
    }

    best_dist.unwrap_or_else(|| distribution.to_vec())
}

fn normalize_undercount_min_cstruct(
    distribution: &[u32],
    observed_sum: u64,
    target: u64,
) -> Vec<u32> {
    let deficit = target - observed_sum;
    let mut active: Vec<(usize, u32)> = Vec::new();
    let mut zeros: Vec<usize> = Vec::new();
    for (idx, &c) in distribution.iter().enumerate() {
        if c > 0 {
            active.push((idx, c));
        } else {
            zeros.push(idx);
        }
    }
    active.sort_unstable_by_key(|&(idx, c)| (c, idx));

    let k0 = active.len();
    let max_m = zeros.len().min(deficit as usize);
    let min_m = usize::from(k0 == 0);

    let mut best_dist: Option<Vec<u32>> = None;
    let mut best_cstruct = f64::INFINITY;

    let mut work: Vec<(usize, u32)> = Vec::with_capacity(k0 + max_m);
    for m in min_m..=max_m {
        work.clear();
        for &z_idx in &zeros[..m] {
            work.push((z_idx, 1));
        }
        work.extend_from_slice(&active);
        let k = work.len();
        if k == 0 {
            continue;
        }

        // Bottom-up water-fill `work` (sorted ascending, each >= 1) up to `target`.
        // Find the largest `j in 1..=k` with `j * work[j - 1].1 + suffix[j] <= target`.
        let mut suffix_sum = observed_sum + m as u64;
        let mut split_j = 1usize;
        let mut split_suffix = suffix_sum - work[0].1 as u64;
        for (idx, &(_, c)) in work.iter().enumerate() {
            let j = idx + 1;
            suffix_sum -= c as u64;
            let floor_sum = ((j as u64).saturating_mul(c as u64)).saturating_add(suffix_sum);
            if floor_sum <= target {
                split_j = j;
                split_suffix = suffix_sum;
            } else {
                break;
            }
        }

        let rem = target - split_suffix;
        let cnt = split_j as u64;
        let base = rem / cnt;
        let extra = (rem % cnt) as usize;

        let mut cand = vec![0u32; distribution.len()];
        let base_count = split_j - extra;
        for (offset, &(idx, _)) in work[..split_j].iter().enumerate() {
            cand[idx] = if offset >= base_count { base + 1 } else { base } as u32;
        }
        for &(idx, c) in &work[split_j..] {
            cand[idx] = c;
        }

        let c = compute_cstruct(&cand);
        if best_dist.is_none() || c + CSTRUCT_TIE_EPS < best_cstruct {
            best_cstruct = c;
            best_dist = Some(cand);
        }
    }

    best_dist.unwrap_or_else(|| distribution.to_vec())
}

/// Find a stream-consistent per-worker distribution summing to `target_sum`
/// that globally MAXIMIZES `compute_cstruct`.
///
/// Exact O(W^2) optimality proof via Karamata's majorization inequality:
/// `compute_cstruct(a')^2 + 1 = N * H(a') / K^2`, where `N = target_sum` is
/// fixed, `K = |{i : a'_i > 0}|`, and `H(a') = sum_{a'_i > 0} (1 / a'_i)`.
/// Because `1/x` is strictly convex on `x >= 1`, for any fixed `K`:
///
/// 1. Overcount (`sum > target_sum`, feasible `0 <= a'_i <= a_i`, `sum = N`):
///    A subset `A` of size `K` is feasible iff `K <= N <= sum_{i in A} a_i`.
///    For any feasible `A` ordered descending `a_(1) >= ... >= a_(K)`, the
///    greedy boundary allocation `(a_(1), ..., a_(p), q, 1, ..., 1)` hits the
///    simultaneous upper bound `min(sum_{i=1..t} a_(i), N - (K - t))` on
///    every prefix sum `t = 1..K`, so it majorizes every feasible allocation
///    on `A` and maximizes `H` by Karamata's inequality. Choosing the `K`
///    largest initially-active workers maximizes every prefix sum
///    `sum_{i=1..t} a_(i)` simultaneously, so zeroing the `K_0 - K` smallest
///    initially-active workers is globally optimal for that `K`. Enumerating
///    all feasible `K in 1..=min(K_0, N)` finds the exact global maximum.
/// 2. Undercount (`sum < target_sum`, feasible `a'_i >= a_i`, `sum = N`):
///    Fix `m in min_m..=min(Z_0, D)` zero-count workers activated to `1`
///    (`K = K_0 + m`). Pushing all remaining additions `R = D - m` onto the
///    single largest active worker strictly maximizes `sum 1/x` by convexity.
///    Enumerating all feasible `m` finds the exact global maximum.
pub(crate) fn normalize_distribution_max_cstruct(
    distribution: &[u32],
    target_sum: u32,
) -> Vec<u32> {
    if distribution.is_empty() {
        return Vec::new();
    }
    let observed_sum: u64 = distribution.iter().map(|&c| c as u64).sum();
    let target = target_sum as u64;
    if observed_sum == target {
        return distribution.to_vec();
    }
    if target == 0 {
        return vec![0u32; distribution.len()];
    }

    if observed_sum > target {
        normalize_overcount_max_cstruct(distribution, target)
    } else {
        normalize_undercount_max_cstruct(distribution, observed_sum, target)
    }
}

fn normalize_overcount_max_cstruct(distribution: &[u32], target: u64) -> Vec<u32> {
    let mut active: Vec<(usize, u32)> = distribution
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, c)| c > 0)
        .collect();
    active.sort_unstable_by(|&(idx_a, c_a), &(idx_b, c_b)| {
        c_b.cmp(&c_a).then_with(|| idx_a.cmp(&idx_b))
    });

    let k_max = active.len().min(target as usize);
    let mut best_dist: Option<Vec<u32>> = None;
    let mut best_cstruct = -1.0_f64;

    let mut prefix_cap = 0u64;
    for k in 1..=k_max {
        prefix_cap += active[k - 1].1 as u64;
        if prefix_cap < target {
            continue;
        }
        let mut rem = target - (k as u64);
        let mut cand = vec![0u32; distribution.len()];
        for &(idx, cap) in &active[..k] {
            let add = rem.min((cap - 1) as u64);
            cand[idx] = (1 + add) as u32;
            rem -= add;
        }
        let c = compute_cstruct(&cand);
        if best_dist.is_none() || c > best_cstruct + CSTRUCT_TIE_EPS {
            best_cstruct = c;
            best_dist = Some(cand);
        }
    }

    best_dist.unwrap_or_else(|| distribution.to_vec())
}

fn normalize_undercount_max_cstruct(
    distribution: &[u32],
    observed_sum: u64,
    target: u64,
) -> Vec<u32> {
    let deficit = target - observed_sum;
    let mut max_active: Option<(usize, u32)> = None;
    let mut zeros: Vec<usize> = Vec::new();
    for (idx, &c) in distribution.iter().enumerate() {
        if c > 0 {
            if max_active.is_none_or(|(_, best_c)| c > best_c) {
                max_active = Some((idx, c));
            }
        } else {
            zeros.push(idx);
        }
    }

    let max_m = zeros.len().min(deficit as usize);
    let min_m = usize::from(max_active.is_none());

    let mut best_dist: Option<Vec<u32>> = None;
    let mut best_cstruct = -1.0_f64;

    for m in min_m..=max_m {
        let mut cand = distribution.to_vec();
        for &z_idx in &zeros[..m] {
            cand[z_idx] = 1;
        }
        let rem = deficit - (m as u64);
        let target_idx = match max_active {
            Some((idx, _)) => idx,
            None => zeros[0],
        };
        cand[target_idx] = ((cand[target_idx] as u64) + rem) as u32;

        let c = compute_cstruct(&cand);
        if best_dist.is_none() || c > best_cstruct + CSTRUCT_TIE_EPS {
            best_cstruct = c;
            best_dist = Some(cand);
        }
    }

    best_dist.unwrap_or_else(|| distribution.to_vec())
}

#[cfg(test)]
#[path = "per_worker_tests.rs"]
mod tests;
