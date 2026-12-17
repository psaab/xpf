//! Fairness regime computations per `docs/fairness-regimes.md`.
//!
//! These are pure functions (no I/O, no global state) used by:
//! - the production harness `fairness-eval` binary that consumes
//!   iperf3 JSON + scraped Prometheus metrics and emits the
//!   contract gates' verdict
//! - tests that pin the contract's worked-example table to its
//!   numeric values (single source of truth for the math)
//!
//! See `docs/pr/1219-fairness-harness/plan.md` for design.

/// Compute the structural CoV ceiling `Cstruct` for an observed
/// per-worker active-flow distribution.
///
/// `distribution[i]` = active flow count on worker i. Idle workers
/// (`a_i == 0`) are excluded from the per-flow set per the contract:
/// "the idle worker is excluded from the per-flow set (it has zero
/// flows), not 'compensating' for anything".
///
/// Returns the population CoV: `stddev / mean` across the per-flow
/// share multiset `{1/a_i : repeated a_i times for each active worker
/// i}`. The `S/N_v` cluster-aggregate scaling factor cancels because
/// CoV is dimensionless.
pub fn compute_cstruct(distribution: &[u32]) -> f64 {
    let mut n = 0u64;
    let mut k = 0u64;
    let mut min_a = u32::MAX;
    let mut max_a = 0u32;
    for &a_i in distribution {
        if a_i == 0 {
            continue;
        }
        n += a_i as u64;
        k += 1;
        min_a = min_a.min(a_i);
        max_a = max_a.max(a_i);
    }
    if n == 0 || k <= 1 || min_a == max_a {
        return 0.0;
    }
    let n_f = n as f64;
    let mean = (k as f64) / n_f;
    let mut var_sum = 0.0_f64;
    for &a_i in distribution {
        if a_i == 0 {
            continue;
        }
        let a_f = a_i as f64;
        let diff = (1.0_f64 / a_f) - mean;
        var_sum += a_f * diff * diff;
    }
    (var_sum / n_f).sqrt() / mean
}

/// Compute observed CoV across the per-flow throughput vector
/// from the steady-state window. Returns the sample/population CoV
/// (`stddev / mean` over the input vector).
pub fn compute_observed_cov(per_flow_throughputs: &[u64]) -> f64 {
    if per_flow_throughputs.is_empty() {
        return 0.0;
    }
    let mean = per_flow_throughputs
        .iter()
        .map(|&x| x as f64)
        .sum::<f64>()
        / (per_flow_throughputs.len() as f64);
    if mean == 0.0 {
        return 0.0;
    }
    let var = per_flow_throughputs
        .iter()
        .map(|&x| (x as f64 - mean).powi(2))
        .sum::<f64>()
        / (per_flow_throughputs.len() as f64);
    var.sqrt() / mean
}

/// Count flows whose throughput stayed `< 1%` of mean per-flow
/// throughput for the **entire** steady-state window. Per the
/// contract: "A flow that drops below 1% transiently but recovers
/// does not count."
///
/// Zero-throughput window (#16540): when `total_bytes == 0` every
/// flow delivered nothing for the whole window. That is the
/// canonical starved case — the contract names the metric
/// "starved" rather than "zero-throughput" only to avoid implying
/// strict 0 Mb/s, which makes 0 the extreme of the `< 1% of mean`
/// rule, not an exception to it. The arithmetic threshold cannot
/// express it (mean is 0, and `0 < 0` is false), so it is handled
/// explicitly: every flow counts as starved. Without this, a run
/// that blackholes the class scores CoV 0 / 0 starved and PASSes
/// the merge gate — a false green automation keyed on `verdict`
/// would accept. Streams seeded with an empty bucket vec (never
/// present in any steady-state interval) delivered zero bytes too
/// and likewise count. An empty flow set (`&[]`) still returns 0:
/// there is no flow to starve.
///
/// `per_flow_buckets[i]` is flow i's per-second-bucket throughput
/// vector across the steady-state window.
pub fn starved_flow_count(per_flow_buckets: &[Vec<u64>]) -> u32 {
    if per_flow_buckets.is_empty() {
        return 0;
    }
    let total_cells: u64 = per_flow_buckets.iter().map(|v| v.len() as u64).sum();
    let total_bytes: u128 = per_flow_buckets
        .iter()
        .flat_map(|v| v.iter().map(|&b| b as u128))
        .sum();
    if total_bytes == 0 {
        return per_flow_buckets.len() as u32;
    }
    if total_cells == 0 {
        return 0;
    }
    let mean_per_cell = total_bytes as f64 / total_cells as f64;
    let starved_threshold = 0.01_f64 * mean_per_cell;
    let mut starved = 0u32;
    for flow_buckets in per_flow_buckets {
        let always_below = flow_buckets
            .iter()
            .all(|&b| (b as f64) < starved_threshold);
        if always_below {
            starved += 1;
        }
    }
    starved
}

/// Determine saturation per the contract: aggregate `≥ 95%` of
/// `(N_a / N_v) × shaper_rate` for `≥ 80%` of 1-second buckets.
///
/// `aggregate_buckets_bps[t]` = aggregate throughput at bucket t.
/// `structural_cap_bps` = `(N_a / N_v) × shaper_rate` precomputed
/// by the caller (the harness reads `N_a` from the binding metric
/// and `N_v` + `shaper_rate` from the queue config).
pub fn is_saturated(aggregate_buckets_bps: &[u64], structural_cap_bps: u64) -> bool {
    if aggregate_buckets_bps.is_empty() || structural_cap_bps == 0 {
        return false;
    }
    let threshold = (structural_cap_bps as f64 * 0.95) as u64;
    let above_count = aggregate_buckets_bps
        .iter()
        .filter(|&&b| b >= threshold)
        .count();
    let ratio = above_count as f64 / aggregate_buckets_bps.len() as f64;
    ratio >= 0.80
}

/// Duration-weighted fraction of observed steady-state time spent at or above
/// 95% of `structural_cap_bps` (#20624), so unequal interval durations cannot
/// distort the saturation gate relative to an equivalent 1-second partition.
pub fn saturated_time_fraction(
    aggregate_buckets_bps: &[u64],
    bucket_durations_secs: &[f64],
    structural_cap_bps: u64,
) -> f64 {
    if aggregate_buckets_bps.is_empty()
        || aggregate_buckets_bps.len() != bucket_durations_secs.len()
        || structural_cap_bps == 0
    {
        return 0.0;
    }
    let threshold = (structural_cap_bps as f64 * 0.95) as u64;
    let mut total_dur = 0.0_f64;
    let mut above_dur = 0.0_f64;
    for (&bps, &dur) in aggregate_buckets_bps
        .iter()
        .zip(bucket_durations_secs.iter())
    {
        if !dur.is_finite() || dur <= 0.0 {
            continue;
        }
        total_dur += dur;
        if bps >= threshold {
            above_dur += dur;
        }
    }
    if total_dur <= 0.0 {
        return 0.0;
    }
    above_dur / total_dur
}

/// Duration-weighted saturation predicate (`>= 80%` of observed steady-state
/// time at `>= 95%` of `structural_cap_bps`, #20624).
pub fn is_saturated_weighted(
    aggregate_buckets_bps: &[u64],
    bucket_durations_secs: &[f64],
    structural_cap_bps: u64,
) -> bool {
    saturated_time_fraction(
        aggregate_buckets_bps,
        bucket_durations_secs,
        structural_cap_bps,
    ) >= 0.80
}

#[cfg(test)]
#[path = "fairness_tests.rs"]
mod tests;
