pub(crate) mod args;
pub(crate) mod inputs;
pub(crate) mod per_worker;
pub(crate) mod report;
pub(crate) mod rss;
pub(crate) mod verdict;
pub(crate) mod windowing;

use crate::fairness::{compute_observed_cov, starved_flow_count};

use self::args::Args;
use self::inputs::Inputs;
use self::per_worker::{aggregate_cos_per_worker, aggregate_per_worker};
use self::report::{per_flow_quantiles_mbps, Report, SaturationSeries, SteadyStateWindow};
use self::rss::parse_rss_expectation;
use self::verdict::{evaluate, VerdictInput, EPSILON};
use self::windowing::extract_window;

pub(crate) fn run_evaluation(args: &Args, inputs: Inputs) -> Result<Report, String> {
    let window = extract_window(&inputs.iperf, args.warmup_secs, args.final_burst_secs)?;
    let n_total_workers = args.n_workers;

    // Anchor the per-worker scrape aggregation to the actual iperf run
    // interval (V-6): the binding/CoS TSV timestamps share the same
    // epoch-seconds clock as start.timestamp.timesecs, so stale pre-run /
    // cooldown scrapes that sit inside the scrape file but outside the run
    // are excluded. When timesecs is absent the aggregation falls back to
    // the scrape-file extent.
    let iperf_epoch = inputs.iperf.start.timestamp.timesecs;
    let iperf_total_dur = inputs.iperf.start.test_start.duration;

    let observed_cov = compute_observed_cov(&window.per_flow_throughputs);

    let starved = starved_flow_count(&window.per_stream_buckets);

    // {a_i}: per-WORKER active flow count for the test's data-
    // direction interface. The TSV has 6 columns (timestamp,
    // binding_slot, queue_id, worker_id, iface, count); we filter to
    // --iface and aggregate by worker_id at each timestamp before
    // taking the median over the steady-state window.
    //
    // This addresses Codex round-3 + Gemini round-1 fatal: per-binding
    // counts spread across multiple interfaces (each TCP flow generates
    // entries on BOTH ingress AND egress bindings, plus one per queue)
    // produced a meaningless 18-element distribution. The contract's
    // {a_i} is per-worker on the bottleneck-direction interface; this
    // is what fairness-eval now computes.
    let agg = aggregate_per_worker(
        &inputs.binding_flows,
        &args.iface,
        n_total_workers,
        args.warmup_secs,
        args.final_burst_secs,
        iperf_epoch,
        iperf_total_dur,
    )?;
    let binding_distribution_a_i = agg.distribution_a_i;
    let mut iface_filter_active = agg.iface_filter_active;
    let mut has_worker_samples = agg.has_in_window_samples;
    let mut distribution_a_i = binding_distribution_a_i.clone();
    let mut cstruct_source = "binding";
    let mut selected_cos_ifindex = None;
    let mut selected_cos_queue_id = None;

    if let Some(cos_flows) = &inputs.cos_flows {
        let cos_ifindex = args
            .cos_ifindex
            .ok_or_else(|| "--cos-flows requires --cos-ifindex".to_string())?;
        let cos_queue_id = args
            .cos_queue_id
            .ok_or_else(|| "--cos-flows requires --cos-queue-id".to_string())?;
        let cos_agg = aggregate_cos_per_worker(
            cos_flows,
            cos_ifindex,
            cos_queue_id,
            n_total_workers,
            args.warmup_secs,
            args.final_burst_secs,
            iperf_epoch,
            iperf_total_dur,
        )?;
        distribution_a_i = cos_agg.distribution_a_i;
        has_worker_samples = cos_agg.has_in_window_samples;
        iface_filter_active = true;
        cstruct_source = "cos_queue";
        selected_cos_ifindex = Some(cos_ifindex);
        selected_cos_queue_id = Some(cos_queue_id);
    }

    let rss_expectation = parse_rss_expectation(&args.rss_expectation)?;

    // #20624: duration-weight aggregate throughput across clipped steady-state
    // interval durations so mixed sampling intervals produce the exact same
    // aggregate rate as an equivalent 1-second trace (consistent with the
    // duration-weighted per-flow means in windowing.rs).
    let total_dur_secs: f64 = window
        .aggregate_bucket_durations_secs
        .iter()
        .copied()
        .filter(|d| d.is_finite() && *d > 0.0)
        .sum();
    let aggregate_mbps = if total_dur_secs <= 0.0 {
        0.0
    } else {
        let weighted_bits: f64 = window
            .aggregate_buckets_bps
            .iter()
            .zip(window.aggregate_bucket_durations_secs.iter())
            .filter(|(_, d)| d.is_finite() && **d > 0.0)
            .map(|(&b, &d)| (b as f64) * d)
            .sum();
        (weighted_bits / total_dur_secs) / 1_000_000.0
    };
    let iperf_retransmits = inputs
        .iperf
        .end
        .as_ref()
        .map(|end| end.sum_sent.retransmits)
        .unwrap_or(0);
    let iperf_reverse = inputs.iperf.start.test_start.reverse != 0;
    let iperf_cpu = inputs
        .iperf
        .end
        .as_ref()
        .and_then(|end| end.cpu_utilization_percent.as_ref());
    let (
        iperf_cpu_host_total_percent,
        iperf_cpu_host_user_percent,
        iperf_cpu_host_system_percent,
        iperf_cpu_remote_total_percent,
        iperf_cpu_remote_user_percent,
        iperf_cpu_remote_system_percent,
        iperf_sender_cpu_total_percent,
        iperf_sender_cpu_user_percent,
        iperf_sender_cpu_system_percent,
    ) = if let Some(cpu) = iperf_cpu {
        let sender_total = if iperf_reverse {
            cpu.remote_total
        } else {
            cpu.host_total
        };
        let sender_user = if iperf_reverse {
            cpu.remote_user
        } else {
            cpu.host_user
        };
        let sender_system = if iperf_reverse {
            cpu.remote_system
        } else {
            cpu.host_system
        };
        (
            Some(cpu.host_total),
            Some(cpu.host_user),
            Some(cpu.host_system),
            Some(cpu.remote_total),
            Some(cpu.remote_user),
            Some(cpu.remote_system),
            Some(sender_total),
            Some(sender_user),
            Some(sender_system),
        )
    } else {
        (None, None, None, None, None, None, None, None, None)
    };

    // Stream count: unified with extract_window's stream population
    // (seeded from start.connected[] when present, or extended to
    // declared test_start.num_streams when connected is absent — #19786)
    // so Gate 1, V-9 per_flow_throughput_mbps, and the a_i sum guard
    // always agree on the exact same stream population.
    let n_iperf_streams = window.stream_population;

    let decision = evaluate(VerdictInput {
        observed_cov,
        aggregate_buckets_bps: &window.aggregate_buckets_bps,
        aggregate_bucket_durations_secs: &window.aggregate_bucket_durations_secs,
        shaper_rate_bps: args.shaper_rate_bps,
        distribution_a_i: &distribution_a_i,
        binding_distribution_a_i: &binding_distribution_a_i,
        cstruct_source,
        has_worker_samples,
        starved,
        n_iperf_streams,
        n_total_workers,
        iface_filter_active,
        rss_expectation: &rss_expectation,
        expect_saturation: args.expect_saturation,
    });

    // Required metrics (docs/fairness-regimes.md): per-flow throughput
    // quantiles (item 1), the steady-state window timestamps (item 12),
    // and the saturation determination time-series (item 6). A routine
    // verdict must carry these to satisfy the MUST list without a
    // separate artifact dump (V-9). The per-flow quantiles use the FULL
    // stream set (starved streams counted as 0), NOT the active-only
    // per_flow_throughputs that feeds observed_cov — otherwise a
    // starved-at-0 flow (the fairness violation a failing run must
    // surface) would be silently dropped and stream_count would
    // undercount (Copilot #1).
    let per_flow_throughput_mbps = per_flow_quantiles_mbps(&window.per_flow_throughputs_all);
    let steady_state_window = SteadyStateWindow {
        iperf_epoch_start: if iperf_epoch > 0 {
            iperf_epoch.saturating_add(args.warmup_secs)
        } else {
            0
        },
        iperf_epoch_end: if iperf_epoch > 0 {
            iperf_epoch
                .saturating_add(iperf_total_dur)
                .saturating_sub(args.final_burst_secs)
        } else {
            0
        },
        relative_start_sec: args.warmup_secs as f64,
        relative_end_sec: iperf_total_dur.saturating_sub(args.final_burst_secs) as f64,
    };
    let saturation_series = SaturationSeries {
        structural_cap_bps: decision.structural_cap_bps,
        saturated_bucket_fraction: decision.saturated_bucket_fraction,
        aggregate_buckets_bps: window.aggregate_buckets_bps.clone(),
    };

    Ok(Report {
        cstruct_source,
        cos_ifindex: selected_cos_ifindex,
        cos_queue_id: selected_cos_queue_id,
        distribution_a_i,
        binding_distribution_a_i: (cstruct_source == "cos_queue")
            .then_some(binding_distribution_a_i),
        cstruct_distribution_a_i: decision.cstruct_distribution_a_i,
        cstruct_adjusted_for_a_i_overcount: decision.cstruct_adjusted_for_a_i_overcount,
        cstruct_adjusted_for_a_i_undercount: decision.cstruct_adjusted_for_a_i_undercount,
        cstruct_raw: decision.cstruct_raw,
        cstruct_max_consistent: decision.cstruct_max_consistent,
        cstruct_upper: decision.cstruct_upper,
        rss_expectation: args.rss_expectation.clone(),
        rss_expectation_pass: decision.rss_expectation_pass,
        rss_expectation_reason: decision.rss_expectation_reason,
        max_worker_flow_share: decision.max_worker_flow_share,
        n_active: decision.n_active,
        n_total_workers,
        cstruct: decision.cstruct,
        observed_cov,
        gap: decision.gap,
        epsilon: EPSILON,
        saturated: decision.saturated,
        aggregate_throughput_gate_enforced: decision.aggregate_throughput_gate_enforced,
        per_flow_throughput_mbps,
        steady_state_window,
        saturation_series,
        aggregate_mbps,
        iperf_retransmits,
        iperf_reverse,
        iperf_cpu_host_total_percent,
        iperf_cpu_host_user_percent,
        iperf_cpu_host_system_percent,
        iperf_cpu_remote_total_percent,
        iperf_cpu_remote_user_percent,
        iperf_cpu_remote_system_percent,
        iperf_sender_cpu_total_percent,
        iperf_sender_cpu_user_percent,
        iperf_sender_cpu_system_percent,
        starved_flow_count: starved,
        a_i_sum_check_ok: decision.a_i_sum_check_ok,
        a_i_sum: decision.a_i_sum,
        iperf_non_starved_streams: decision.iperf_non_starved_streams,
        a_i_sum_under_tolerance: decision.a_i_sum_under_tolerance,
        a_i_sum_over_tolerance: decision.a_i_sum_over_tolerance,
        a_i_sum_tolerance: decision.a_i_sum_tolerance,
        verdict: decision.verdict,
        failure_reasons: decision.failure_reasons,
    })
}
