use crate::fairness::{
    compute_cstruct, is_saturated, is_saturated_weighted, saturated_time_fraction,
};

use super::per_worker::{
    CSTRUCT_TIE_EPS, direction_multiplier, guard_sum_tolerances, max_worker_flow_share,
    normalize_distribution_max_cstruct, normalize_distribution_min_cstruct,
};
use super::rss::{RssExpectation, evaluate_rss_expectation};

pub(crate) const EPSILON: f64 = 0.05;
// Tolerance for the harness fail-fast guard per Codex round-4
// finding #3: sum(per_binding_active_flow_count) should stay near
// expected_sum, where
// expected_sum = non-starved_streams × direction_multiplier
// (direction_multiplier=1 when iface_filter_active=true, 2 for
// legacy/bidirectional input).
//
// #1281 / #19557: active-flow gauges can report recently-active/stale
// flow-cache entries (overcount) or drop slow/heavily-shaped streams
// between packets (undercount) persistently enough to survive the
// steady-state median. Preserve the stricter undercount guard because
// missing telemetry masks real flow loss, allow a bounded one-sided
// overcount window, and normalize BOTH accepted overcounts and accepted
// undercounts fail-closed before computing Cstruct bounds (lower bound
// for Gate 2, upper bound for cstruct-max).
pub(crate) const GUARD_RELATIVE: f64 = 0.10;
pub(crate) const GUARD_OVERCOUNT_DIVISOR: u32 = 4;
pub(crate) const GUARD_ABSOLUTE: u32 = 2;

pub(crate) struct VerdictInput<'a> {
    pub(crate) observed_cov: f64,
    pub(crate) aggregate_buckets_bps: &'a [u64],
    /// Optional 1:1 clipped interval durations in seconds for duration-weighted
    /// saturation (#20624). When empty, falls back to unit-weight buckets.
    pub(crate) aggregate_bucket_durations_secs: &'a [f64],
    pub(crate) shaper_rate_bps: u64,
    pub(crate) distribution_a_i: &'a [u32],
    pub(crate) binding_distribution_a_i: &'a [u32],
    pub(crate) cstruct_source: &'static str,
    /// True iff the selected worker source (`binding` or `cos_queue`) had at
    /// least one in-window matched observation (#20617).
    pub(crate) has_worker_samples: bool,
    pub(crate) starved: u32,
    pub(crate) n_iperf_streams: u32,
    pub(crate) n_total_workers: u32,
    pub(crate) iface_filter_active: bool,
    pub(crate) rss_expectation: &'a RssExpectation,
    /// Operator declaration that the offered load is >= the structural
    /// cap, so the observed aggregate is REQUIRED to reach it (Gate 3).
    /// This is the independent input that breaks the V-3 circularity:
    /// the `saturated` label is descriptive, but enforcement is driven
    /// by this declaration, not by re-reading the same is_saturated
    /// predicate.
    pub(crate) expect_saturation: bool,
}

pub(crate) struct VerdictDecision {
    pub(crate) cstruct_distribution_a_i: Vec<u32>,
    pub(crate) cstruct_adjusted_for_a_i_overcount: bool,
    pub(crate) cstruct_adjusted_for_a_i_undercount: bool,
    pub(crate) cstruct_raw: f64,
    pub(crate) cstruct_max_consistent: f64,
    pub(crate) cstruct_upper: f64,
    pub(crate) rss_expectation_pass: bool,
    pub(crate) rss_expectation_reason: String,
    pub(crate) max_worker_flow_share: f64,
    pub(crate) n_active: u32,
    pub(crate) cstruct: f64,
    pub(crate) gap: f64,
    pub(crate) saturated: bool,
    pub(crate) structural_cap_bps: u64,
    pub(crate) saturated_bucket_fraction: f64,
    pub(crate) aggregate_throughput_gate_enforced: bool,
    pub(crate) a_i_sum_check_ok: bool,
    pub(crate) a_i_sum: u32,
    pub(crate) iperf_non_starved_streams: u32,
    pub(crate) a_i_sum_under_tolerance: u32,
    pub(crate) a_i_sum_over_tolerance: u32,
    pub(crate) a_i_sum_tolerance: u32,
    pub(crate) verdict: &'static str,
    pub(crate) failure_reasons: Vec<String>,
}

pub(crate) fn evaluate(input: VerdictInput<'_>) -> VerdictDecision {
    // Harness fail-fast guard: sum(a_i) vs non-starved iperf stream count.
    //
    // Codex round-4 finding: with --iface filtering (the per-worker
    // contract introduced in round-3) we are looking at a single
    // direction's flow_cache only. The sum is therefore ~n_streams,
    // NOT 2×n_streams (which was correct only for the legacy
    // unfiltered/cross-iface aggregation that round-3 killed).
    //
    // Backward-compat: if the harness is run without --iface (legacy
    // 3-column TSV), rows are accepted across all interfaces and the
    // bidirectional 2× assumption still holds. We pick the multiplier
    // based on whether iface filtering is in effect.
    let a_i_sum: u32 = input.distribution_a_i.iter().sum();
    let binding_a_i_sum: u32 = input.binding_distribution_a_i.iter().sum();
    let n_non_starved = input.n_iperf_streams.saturating_sub(input.starved);
    // iface filter active => single-direction flow_cache, ~1×; otherwise
    // ~2× for bidirectional (both ingress and egress) entries. Use
    // iface_filter_active (not raw args.iface) so the legacy-input
    // fallback path uses the bidirectional multiplier as well.
    let dir_mult = direction_multiplier(input.iface_filter_active);
    let expected_sum = n_non_starved.saturating_mul(dir_mult);
    let (under_tolerance, over_tolerance) = guard_sum_tolerances(expected_sum);
    let a_i_delta = a_i_sum as i64 - expected_sum as i64;
    let a_i_abs_delta = a_i_delta.unsigned_abs() as u32;
    let tolerance = if a_i_delta > 0 {
        over_tolerance
    } else {
        under_tolerance
    };
    let a_i_sum_check_ok = input.has_worker_samples && a_i_abs_delta <= tolerance;

    // Candidate stream-consistent normalization (#19557, superseding #4274's
    // largest-bucket-only trim): when sum(a_i) != expected_sum within the
    // accepted guard tolerances, telemetry alone cannot pinpoint which
    // workers carried the stale (+delta) or recency-expired (-delta) counts.
    // Compute the exact stream-consistent interval
    // [cstruct_min_consistent, cstruct_max_consistent] over all distributions
    // summing to expected_sum (removing delta counts from any workers for
    // overcount — including zeroing phantoms on light/idle workers — or
    // restoring -delta counts to any workers for undercount).
    //
    // Gate 2 (`observed_cov - cstruct <= EPSILON`) and RSS `cstruct-max`
    // (`cstruct_upper <= max_allowed`) have OPPOSITE monotonicity in Cstruct:
    // - Gate 2 gates fail-closed on the LOWER bound
    //   `cstruct = min(cstruct_raw, cstruct_min_consistent)` (normalization
    //   may only tighten Gate 2, never loosen it, preserving V-4).
    // - `cstruct-max` gates fail-closed on the UPPER bound
    //   `cstruct_upper = max(cstruct_raw, cstruct_max_consistent)` (cannot
    //   use the lowered Gate-2 bound or an overcount/undercount would make
    //   `cstruct-max` fail-open).
    let cstruct_raw = compute_cstruct(input.distribution_a_i);
    let (candidate_min_dist, cstruct_min_consistent, cstruct_max_consistent) =
        if a_i_delta != 0 && a_i_sum_check_ok {
            let min_dist = normalize_distribution_min_cstruct(input.distribution_a_i, expected_sum);
            let max_dist = normalize_distribution_max_cstruct(input.distribution_a_i, expected_sum);
            let min_c = compute_cstruct(&min_dist);
            let max_c = compute_cstruct(&max_dist);
            (min_dist, min_c, max_c)
        } else {
            (input.distribution_a_i.to_vec(), cstruct_raw, cstruct_raw)
        };
    let cstruct_adjusted = cstruct_min_consistent + CSTRUCT_TIE_EPS < cstruct_raw;
    let (cstruct_distribution_a_i, cstruct) = if cstruct_adjusted {
        (candidate_min_dist, cstruct_min_consistent)
    } else {
        (input.distribution_a_i.to_vec(), cstruct_raw)
    };
    let cstruct_upper = cstruct_raw.max(cstruct_max_consistent);
    let cstruct_adjusted_for_a_i_overcount = cstruct_adjusted && a_i_delta > 0;
    let cstruct_adjusted_for_a_i_undercount = cstruct_adjusted && a_i_delta < 0;

    let n_active: u32 = input.distribution_a_i.iter().filter(|&&a| a > 0).count() as u32;
    let max_worker_flow_share = max_worker_flow_share(input.distribution_a_i);
    // Distribution-based RSS expectations describe actual RSS placement and
    // therefore use observed `a_i`. `cstruct-max` is an upper-bound check
    // (opposite monotonicity to Gate 2) and therefore gates fail-closed on
    // `cstruct_upper = max(cstruct_raw, cstruct_max_consistent)`, which is
    // exported alongside `cstruct`, `cstruct_raw`, and `cstruct_max_consistent`
    // in Report so the gate never depends on an unprinted number (#13658/#19557).
    let (rss_expectation_pass, mut rss_expectation_reason) = evaluate_rss_expectation(
        input.rss_expectation,
        input.distribution_a_i,
        cstruct_upper,
        input.n_total_workers,
    );
    if matches!(input.rss_expectation, RssExpectation::CstructMax(_))
        && ((cstruct_upper - cstruct).abs() > CSTRUCT_TIE_EPS
            || (cstruct_max_consistent - cstruct_raw).abs() > CSTRUCT_TIE_EPS)
    {
        rss_expectation_reason.push_str(&format!(
            " (fail-closed cstruct_upper={cstruct_upper:.4}: raw={cstruct_raw:.4}, \
             max_consistent={cstruct_max_consistent:.4}; gate2 cstruct={cstruct:.4})"
        ));
    }
    let gap = input.observed_cov - cstruct;

    // Saturation: structural cap = (n_active / n_total_workers) × shaper_rate.
    // shaper_rate provided via --shaper-rate-bps; if zero, the cap is
    // unknown (0) and saturation cannot be determined.
    let structural_cap_bps = if input.shaper_rate_bps > 0 && input.n_total_workers > 0 {
        (input.shaper_rate_bps as u128 * n_active as u128 / input.n_total_workers as u128) as u64
    } else {
        0
    };
    // `saturated` stays a report-only descriptive LABEL (duration-weighted
    // when interval durations are supplied, #20624). It does NOT drive Gate 3 —
    // enforcing the aggregate gate off this same label is vacuous (V-3).
    let use_weighted =
        input.aggregate_bucket_durations_secs.len() == input.aggregate_buckets_bps.len()
            && !input.aggregate_bucket_durations_secs.is_empty();
    let saturated = if use_weighted {
        is_saturated_weighted(
            input.aggregate_buckets_bps,
            input.aggregate_bucket_durations_secs,
            structural_cap_bps,
        )
    } else {
        is_saturated(input.aggregate_buckets_bps, structural_cap_bps)
    };
    let saturated_bucket_fraction = if structural_cap_bps > 0
        && !input.aggregate_buckets_bps.is_empty()
    {
        if use_weighted {
            saturated_time_fraction(
                input.aggregate_buckets_bps,
                input.aggregate_bucket_durations_secs,
                structural_cap_bps,
            )
        } else {
            let threshold = (structural_cap_bps as f64 * 0.95) as u64;
            let above = input
                .aggregate_buckets_bps
                .iter()
                .filter(|&&b| b >= threshold)
                .count();
            above as f64 / input.aggregate_buckets_bps.len() as f64
        }
    } else {
        0.0
    };

    let mut failure_reasons: Vec<String> = Vec::new();
    if input.starved > 0 {
        if input.n_iperf_streams > 0 && input.starved >= input.n_iperf_streams {
            // #16540: every seeded flow starved can only mean the
            // window delivered no throughput at all (starved_flow_count
            // returns the full flow count exactly when total_bytes==0;
            // a partial-starvation run always leaves a non-starved
            // survivor by the `< 1% of mean` definition when any bytes
            // flowed). Name the outage shape so an operator reading
            // the reason does not have to infer it from avg_mbps ~ 0.
            failure_reasons.push(format!(
                "Gate 1 (starved flows): no throughput in steady-state window: all {} flow(s) delivered zero bytes (starved_flow_count == n_iperf_streams)",
                input.starved
            ));
        } else {
            failure_reasons.push(format!(
                "Gate 1 (starved flows): {} flow(s) below 1% of mean per-flow throughput for the entire steady-state window",
                input.starved
            ));
        }
    }
    if gap > EPSILON {
        let mut reason =
            format!("Gate 2 (per-flow CoV): observed_cov - cstruct = {gap:.4} > epsilon {EPSILON}");
        if a_i_sum_check_ok
            && a_i_delta != 0
            && input.observed_cov - cstruct_max_consistent <= EPSILON
        {
            let direction = if a_i_delta > 0 {
                "overcount"
            } else {
                "undercount"
            };
            reason.push_str(&format!(
                " (telemetry ambiguity: {direction} sum(a_i)={a_i_sum} vs expected={expected_sum} \
                 gives stream-consistent cstruct in [{cstruct_min_consistent:.4}, {cstruct_max_consistent:.4}], \
                 raw={cstruct_raw:.4}, fail-closed gate={cstruct:.4}; re-run with exact active-flow telemetry \
                 if RSS was genuinely skewed)"
            ));
        }
        failure_reasons.push(reason);
    }
    if !input.has_worker_samples {
        failure_reasons.push(format!(
            "Harness guard: zero in-window worker samples for selected source={} \
             (expected={expected_sum}, non-starved={n_non_starved} × dir_mult={dir_mult}); \
             refusing to pass without worker observations",
            input.cstruct_source
        ));
    } else if !a_i_sum_check_ok {
        let direction = if a_i_delta > 0 { "above" } else { "below" };
        failure_reasons.push(format!(
            "Harness guard: sum(a_i)={a_i_sum} vs expected={expected_sum} \
             (non-starved={n_non_starved} × dir_mult={dir_mult}) \
             is {a_i_abs_delta} {direction} expected, exceeding tolerance={tolerance} \
             (under_tolerance={under_tolerance}, over_tolerance={over_tolerance})"
        ));
    }
    if !rss_expectation_pass {
        failure_reasons.push(format!("RSS expectation: {rss_expectation_reason}"));
    }
    if input.cstruct_source == "cos_queue" && binding_a_i_sum + tolerance < a_i_sum {
        failure_reasons.push(format!(
            "Harness guard: selected CoS sum(a_i)={a_i_sum} exceeds binding sum(a_i)={binding_a_i_sum} by more than tolerance={tolerance}; check --iface/--cos-ifindex/--cos-queue-id"
        ));
    }

    // Gate 3 (aggregate throughput). Enforced only when the operator
    // declares the offered load is expected to saturate the structural
    // cap (--expect-saturation). This breaks the V-3 circularity: the
    // `saturated` LABEL above is is_saturated over observed data, so
    // gating off it can never FAIL (a run that misses the cap is simply
    // labeled non-saturated and exempted). The operator declaration is an
    // INDEPENDENT input observed data cannot launder — the run OUGHT to
    // reach the cap, so the observed aggregate is required to actually
    // hit >=95% of the Nₐ/Nᵥ-scaled cap for >=80% of buckets.
    if input.expect_saturation {
        if structural_cap_bps == 0 {
            failure_reasons.push(
                "Gate 3 (aggregate throughput): --expect-saturation requires --shaper-rate-bps and --n-workers>0 to compute the Nₐ/Nᵥ-scaled structural cap".to_string(),
            );
        } else if !saturated {
            failure_reasons.push(format!(
                "Gate 3 (aggregate throughput): offered load declared saturating (--expect-saturation) but observed aggregate stayed below 95% of the Nₐ/Nᵥ-scaled cap ({:.1} Mb/s, Nₐ={}/Nᵥ={}) for >20% of steady-state buckets (saturated_bucket_fraction={:.2})",
                structural_cap_bps as f64 / 1_000_000.0,
                n_active,
                input.n_total_workers,
                saturated_bucket_fraction,
            ));
        }
    }

    let verdict = if failure_reasons.is_empty() {
        "PASS"
    } else {
        "FAIL"
    };

    VerdictDecision {
        cstruct_distribution_a_i,
        cstruct_adjusted_for_a_i_overcount,
        cstruct_adjusted_for_a_i_undercount,
        cstruct_raw,
        cstruct_max_consistent,
        cstruct_upper,
        rss_expectation_pass,
        rss_expectation_reason,
        max_worker_flow_share,
        n_active,
        cstruct,
        gap,
        saturated,
        structural_cap_bps,
        saturated_bucket_fraction,
        aggregate_throughput_gate_enforced: input.expect_saturation,
        a_i_sum_check_ok,
        a_i_sum,
        iperf_non_starved_streams: n_non_starved,
        a_i_sum_under_tolerance: under_tolerance,
        a_i_sum_over_tolerance: over_tolerance,
        a_i_sum_tolerance: tolerance,
        verdict,
        failure_reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input<'a>(
        distribution_a_i: &'a [u32],
        rss: &'a RssExpectation,
        observed_cov: f64,
        n_iperf_streams: u32,
        n_total_workers: u32,
    ) -> VerdictInput<'a> {
        VerdictInput {
            observed_cov,
            aggregate_buckets_bps: &[],
            aggregate_bucket_durations_secs: &[],
            shaper_rate_bps: 0,
            distribution_a_i,
            binding_distribution_a_i: distribution_a_i,
            cstruct_source: "binding",
            has_worker_samples: true,
            starved: 0,
            n_iperf_streams,
            n_total_workers,
            iface_filter_active: true,
            rss_expectation: rss,
            expect_saturation: false,
        }
    }

    #[test]
    fn overcount_trim_never_loosens_gate2() {
        // V-4: {3,3} observed with an accepted overcount whose expected
        // sum is 5 trims to {2,3}: raw Cstruct 0.00, trimmed Cstruct
        // ~0.204. The gate must use the TIGHTER raw ceiling (fail-closed)
        // so observed_cov=0.10 exceeds Cstruct+epsilon and Gate 2 FAILS.
        // The buggy trim would raise Cstruct to ~0.204, making the gap
        // negative and PASSing an unfair run.
        let dist = [3u32, 3];
        let rss = RssExpectation::Any;
        // n_iperf_streams=5, iface filter active → dir_mult=1 →
        // expected_sum=5; a_i_sum=6 → +1 overcount inside tolerance → the
        // trim path is exercised.
        let d = evaluate(base_input(&dist, &rss, 0.10, 5, 2));
        assert!(
            d.cstruct <= 1e-9,
            "Cstruct must use the tighter raw ceiling (0.0), got {}",
            d.cstruct
        );
        assert_eq!(d.cstruct_distribution_a_i, vec![3, 3]);
        assert!(!d.cstruct_adjusted_for_a_i_overcount);
        assert!(!d.cstruct_adjusted_for_a_i_undercount);
        assert!(d.cstruct_raw <= 1e-9);
        assert_eq!(d.verdict, "FAIL");
        assert!(
            d.failure_reasons.iter().any(|r| r.contains("Gate 2")),
            "must fail Gate 2: {:?}",
            d.failure_reasons
        );
    }

    #[test]
    fn overcount_trim_still_normalizes_when_it_tightens() {
        // The legitimate #1281 case: {4,4,4,3,0,0} with expected_sum=12
        // trims to {3,3,3,3,0,0}. Raw Cstruct ~0.125, trimmed 0.0 → the
        // trim LOWERS the ceiling, so it is applied (fail-closed keeps
        // the min).
        let dist = [4u32, 4, 4, 3, 0, 0];
        let rss = RssExpectation::Any;
        let d = evaluate(base_input(&dist, &rss, 0.0, 12, 6));
        assert_eq!(d.cstruct_distribution_a_i, vec![3, 3, 3, 3, 0, 0]);
        assert!(d.cstruct_adjusted_for_a_i_overcount);
        assert!(!d.cstruct_adjusted_for_a_i_undercount);
        assert!(d.cstruct_raw > 0.12);
        assert!(
            d.cstruct <= 1e-9,
            "trimmed Cstruct is 0.0, got {}",
            d.cstruct
        );
    }

    #[test]
    fn overcount_phantom_on_idle_worker_fails_closed_gate2() {
        // #19557: {3,3,3,3,1,0} with expected_sum=12 (+1 within over_tolerance=3).
        // Stream-consistent {3,3,3,3,0,0} has Cstruct=0.0, max-consistent
        // {3,3,3,2,1,0} has Cstruct=0.4472, so observed_cov=0.4885 MUST fail
        // Gate 2 with an overcount telemetry-ambiguity diagnostic note.
        let dist = [3u32, 3, 3, 3, 1, 0];
        let rss = RssExpectation::Any;
        let d = evaluate(base_input(&dist, &rss, 0.4885, 12, 6));
        assert_eq!(d.cstruct_distribution_a_i, vec![3, 3, 3, 3, 0, 0]);
        assert!(d.cstruct_adjusted_for_a_i_overcount);
        assert!(!d.cstruct_adjusted_for_a_i_undercount);
        assert!(d.cstruct <= 1e-9);
        assert!((d.cstruct_raw - 4.0 / (5.0 * 3.0_f64.sqrt())).abs() < 1e-9);
        assert!((d.cstruct_max_consistent - 1.0 / 5.0_f64.sqrt()).abs() < 1e-9);
        assert!((d.cstruct_upper - d.cstruct_raw).abs() < 1e-9);
        assert_eq!(d.verdict, "FAIL");
        assert!(
            d.failure_reasons.iter().any(|r| {
                r.contains("Gate 2")
                    && r.contains("telemetry ambiguity")
                    && r.contains("overcount")
                    && r.contains("sum(a_i)=13 vs expected=12")
            }),
            "must fail Gate 2 with overcount ambiguity note: {:?}",
            d.failure_reasons
        );
    }

    #[test]
    fn accepted_undercount_normalizes_and_fails_closed_gate2() {
        // #19557: {2,2,2,2,2,1} with expected_sum=12 (-1 within under_tolerance=2).
        // Stream-consistent {2,2,2,2,2,2} has Cstruct=0.0, max-consistent
        // {3,2,2,2,2,1} has Cstruct=1/3, so observed_cov=0.30 MUST fail Gate 2.
        let dist = [2u32, 2, 2, 2, 2, 1];
        let rss = RssExpectation::Any;
        let d = evaluate(base_input(&dist, &rss, 0.30, 12, 6));
        assert_eq!(d.cstruct_distribution_a_i, vec![2, 2, 2, 2, 2, 2]);
        assert!(!d.cstruct_adjusted_for_a_i_overcount);
        assert!(d.cstruct_adjusted_for_a_i_undercount);
        assert!(d.cstruct <= 1e-9);
        assert!((d.cstruct_raw - 10.0_f64.sqrt() / 12.0).abs() < 1e-9);
        assert!((d.cstruct_max_consistent - 1.0 / 3.0).abs() < 1e-9);
        assert!((d.cstruct_upper - 1.0 / 3.0).abs() < 1e-9);
        assert_eq!(d.verdict, "FAIL");
        assert!(
            d.failure_reasons.iter().any(|r| {
                r.contains("Gate 2")
                    && r.contains("telemetry ambiguity")
                    && r.contains("undercount")
                    && r.contains("sum(a_i)=11 vs expected=12")
            }),
            "must fail Gate 2 with undercount ambiguity note: {:?}",
            d.failure_reasons
        );
    }

    #[test]
    fn genuinely_skewed_run_with_stale_entry_fails_closed_and_surfaces_ambiguity() {
        // Lens 3 caveat: true [3,3,3,2,1,0] (Cstruct=0.4472) + 1 stale entry on
        // worker 3 -> observed [3,3,3,3,1,0]. Fail-closed gating refuses to PASS
        // when telemetry cannot distinguish [3,3,3,2,1,0] from [3,3,3,3,0,0],
        // and surfaces cstruct_raw + ambiguity note in the Gate 2 reason.
        let dist = [3u32, 3, 3, 3, 1, 0];
        let rss = RssExpectation::Any;
        let d = evaluate(base_input(&dist, &rss, 0.4472, 12, 6));
        assert_eq!(d.verdict, "FAIL");
        assert!(d.cstruct <= 1e-9);
        assert!(d.cstruct_raw > 0.46);
        assert!(
            d.failure_reasons.iter().any(|r| {
                r.contains("Gate 2") && r.contains("telemetry ambiguity") && r.contains("overcount")
            }),
            "must explain telemetry ambiguity: {:?}",
            d.failure_reasons
        );
    }

    #[test]
    fn telemetry_ambiguity_gates_on_cstruct_max_consistent_not_raw() {
        let rss = RssExpectation::Any;

        // Witness 1: [3,3,3,3,1,0] (+1, expected 12) has cstruct_raw=0.4619 but
        // cstruct_max_consistent=0.4472 ([3,3,3,2,1,0]). observed_cov=0.5050
        // fails for EVERY stream-consistent distribution (0.5050 - 0.4472 = 0.0578 > 0.05),
        // so it must NOT spuriously blame telemetry ambiguity even though
        // 0.5050 - 0.4619 = 0.0431 <= 0.05.
        let d_uncond = evaluate(base_input(&[3, 3, 3, 3, 1, 0], &rss, 0.5050, 12, 6));
        assert_eq!(d_uncond.verdict, "FAIL");
        assert!(
            d_uncond
                .failure_reasons
                .iter()
                .any(|r| r.contains("Gate 2"))
        );
        assert!(
            !d_uncond
                .failure_reasons
                .iter()
                .any(|r| r.contains("telemetry ambiguity")),
            "0.5050 fails for all stream-consistent trims; must not blame telemetry: {:?}",
            d_uncond.failure_reasons
        );

        // Witness 2: [2,2,2,2,2,1] (-1, expected 12) has cstruct_raw=0.2635 and
        // cstruct_max_consistent=0.3333 ([3,2,2,2,2,1]). observed_cov=0.3333
        // exceeds cstruct_raw+0.05 but IS passable under a stream-consistent
        // completion, so it MUST report telemetry ambiguity.
        let d_under = evaluate(base_input(&[2, 2, 2, 2, 2, 1], &rss, 0.3333, 12, 6));
        assert_eq!(d_under.verdict, "FAIL");
        assert!(
            d_under.failure_reasons.iter().any(|r| {
                r.contains("Gate 2")
                    && r.contains("telemetry ambiguity")
                    && r.contains("undercount")
                    && r.contains("sum(a_i)=11 vs expected=12")
            }),
            "0.3333 is within stream-consistent [0, 0.3333]; must flag ambiguity: {:?}",
            d_under.failure_reasons
        );

        // Witness 3: V-4 non-adjusted overcount [3,3] (expected 5, +1) has
        // cstruct_raw=0.0, cstruct=0.0 (cstruct_adjusted=false), and
        // cstruct_max_consistent=0.2041 ([3,2]). observed_cov=0.2041 fails
        // Gate 2 fail-closed and MUST report telemetry ambiguity.
        let d_v4 = evaluate(base_input(&[3, 3], &rss, 0.2041, 5, 2));
        assert_eq!(d_v4.verdict, "FAIL");
        assert!(!d_v4.cstruct_adjusted_for_a_i_overcount);
        assert!(
            d_v4.failure_reasons.iter().any(|r| {
                r.contains("Gate 2")
                    && r.contains("telemetry ambiguity")
                    && r.contains("overcount")
                    && r.contains("sum(a_i)=6 vs expected=5")
            }),
            "V-4 [3,3]->[3,2] at 0.2041 must flag telemetry ambiguity: {:?}",
            d_v4.failure_reasons
        );
    }

    #[test]
    fn unconditional_gate2_failure_omits_telemetry_ambiguity_note() {
        let dist = [3u32, 3, 3, 3, 1, 0];
        let rss = RssExpectation::Any;
        let d = evaluate(base_input(&dist, &rss, 0.80, 12, 6));
        assert_eq!(d.verdict, "FAIL");
        assert!(d.failure_reasons.iter().any(|r| r.contains("Gate 2")));
        assert!(
            !d.failure_reasons
                .iter()
                .any(|r| r.contains("telemetry ambiguity")),
            "unconditional failure must not add ambiguity note: {:?}",
            d.failure_reasons
        );
    }

    #[test]
    fn undercount_normalization_never_loosens_gate2() {
        // V-4 dual for undercount: [2,2] observed with expected_sum=5 (-1 within
        // under_tolerance=2). Only stream-consistent completion is [3,2] (Cstruct
        // ~0.2041 > raw 0.0). Gate 2 must keep the tighter raw ceiling (0.0) so
        // observed_cov=0.10 FAILS Gate 2.
        let dist = [2u32, 2];
        let rss = RssExpectation::Any;
        let d = evaluate(base_input(&dist, &rss, 0.10, 5, 2));
        assert!(
            d.cstruct <= 1e-9,
            "must keep tighter raw ceiling 0.0, got {}",
            d.cstruct
        );
        assert_eq!(d.cstruct_distribution_a_i, vec![2, 2]);
        assert!(!d.cstruct_adjusted_for_a_i_undercount);
        assert!(!d.cstruct_adjusted_for_a_i_overcount);
        assert!((d.cstruct_max_consistent - 1.0 / 24.0_f64.sqrt()).abs() < 1e-9);
        assert_eq!(d.verdict, "FAIL");
        assert!(
            d.failure_reasons
                .iter()
                .any(|r| r.contains("Gate 2") && r.contains("undercount")),
            "must fail Gate 2 with undercount ambiguity: {:?}",
            d.failure_reasons
        );
    }

    #[test]
    fn out_of_tolerance_undercount_skips_normalization() {
        // [2,2,2,2,1,0] has sum=9 vs expected=12 (-3 exceeds under_tolerance=2).
        // Sum guard fails and normalization must be skipped completely.
        let dist = [2u32, 2, 2, 2, 1, 0];
        let rss = RssExpectation::Any;
        let d = evaluate(base_input(&dist, &rss, 0.0, 12, 6));
        assert!(!d.a_i_sum_check_ok);
        assert_eq!(d.cstruct_distribution_a_i, vec![2, 2, 2, 2, 1, 0]);
        assert!(!d.cstruct_adjusted_for_a_i_undercount);
        assert!(!d.cstruct_adjusted_for_a_i_overcount);
        assert!((d.cstruct - d.cstruct_raw).abs() < 1e-12);
        assert!((d.cstruct_max_consistent - d.cstruct_raw).abs() < 1e-12);
        assert!((d.cstruct_upper - d.cstruct_raw).abs() < 1e-12);
        assert_eq!(d.verdict, "FAIL");
        assert!(
            d.failure_reasons
                .iter()
                .any(|r| r.contains("Harness guard"))
        );
    }

    #[test]
    fn cstruct_max_rss_expectation_uses_fail_closed_upper_bound() {
        // Opposite monotonicity to Gate 2: cstruct-max checks `cstruct_upper <= max`,
        // so it must NEVER gate on the lowered Gate-2 min-consistent bound.
        let cases: &[(&[u32], f64, &str)] = &[
            (&[3, 3, 3, 3, 1, 0], 0.10, "+1 phantom on idle worker"),
            (&[4, 4, 4, 1, 1, 1], 0.01, "+3 overcount on 3 singletons"),
            (&[3, 3, 3, 1, 0, 0], 0.01, "-2 undercount with singleton"),
            (&[2, 2, 2, 2, 1, 1], 0.05, "-2 undercount on 6 workers"),
            (&[4, 4, 4, 3, 0, 0], 0.01, "+3 overcount (#13658 shape)"),
        ];
        for &(dist, max_allowed, label) in cases {
            let rss = RssExpectation::CstructMax(max_allowed);
            let d = evaluate(base_input(dist, &rss, 0.0, 12, 6));
            assert!(
                !d.rss_expectation_pass,
                "{label}: cstruct-max:{max_allowed} must FAIL fail-closed on cstruct_upper={} (raw={}, max_consistent={})",
                d.cstruct_upper, d.cstruct_raw, d.cstruct_max_consistent,
            );
            assert_eq!(d.verdict, "FAIL", "{label} must FAIL verdict");
            assert!(
                d.rss_expectation_reason.contains("cstruct_upper="),
                "{label}: reason must expose cstruct_upper: {}",
                d.rss_expectation_reason
            );
        }

        // Passing bound above cstruct_upper succeeds cleanly.
        let rss_ok = RssExpectation::CstructMax(0.65);
        let d_ok = evaluate(base_input(&[4, 4, 4, 3, 0, 0], &rss_ok, 0.0, 12, 6));
        assert!(d_ok.rss_expectation_pass);
        assert_eq!(d_ok.verdict, "PASS");
    }

    #[test]
    fn expect_saturation_below_cap_fails_gate3() {
        // V-3: aggregate ~6 Gbps against a 20 Gbps scaled cap is NOT
        // saturated. Without --expect-saturation the aggregate leg is
        // diagnostic and the run PASSes; with it, Gate 3 FAILS.
        let dist = [1u32, 1, 1, 1, 1, 1];
        let rss = RssExpectation::Any;
        let buckets = vec![6_000_000_000u64; 60];
        let mut input = base_input(&dist, &rss, 0.0, 6, 6);
        input.aggregate_buckets_bps = &buckets;
        input.shaper_rate_bps = 20_000_000_000;
        // Diagnostic-only default: no gate.
        let diag = evaluate(input);
        assert_eq!(diag.verdict, "PASS");
        assert!(!diag.saturated);
        assert!(!diag.aggregate_throughput_gate_enforced);

        let mut input = base_input(&dist, &rss, 0.0, 6, 6);
        input.aggregate_buckets_bps = &buckets;
        input.shaper_rate_bps = 20_000_000_000;
        input.expect_saturation = true;
        let enforced = evaluate(input);
        assert_eq!(enforced.verdict, "FAIL");
        assert!(enforced.aggregate_throughput_gate_enforced);
        assert!(
            enforced
                .failure_reasons
                .iter()
                .any(|r| r.contains("Gate 3")),
            "must fail Gate 3: {:?}",
            enforced.failure_reasons
        );
    }

    #[test]
    fn expect_saturation_at_cap_passes_gate3() {
        // Aggregate at the scaled cap (>=95%) with --expect-saturation
        // must PASS — the gate is enforceable, not always-firing.
        let dist = [1u32, 1, 1, 1, 1, 1];
        let rss = RssExpectation::Any;
        let buckets = vec![6_000_000_000u64; 60];
        let mut input = base_input(&dist, &rss, 0.0, 6, 6);
        input.aggregate_buckets_bps = &buckets;
        input.shaper_rate_bps = 6_000_000_000;
        input.expect_saturation = true;
        let d = evaluate(input);
        assert!(d.saturated);
        assert_eq!(d.verdict, "PASS");
        assert!(d.aggregate_throughput_gate_enforced);
    }
}
