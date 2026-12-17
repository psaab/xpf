use std::collections::{BTreeMap, BTreeSet};

use super::inputs::Iperf3Output;

/// Explicit upper bound on declared/connected iperf3 streams to prevent
/// unbounded `Vec` allocation from untrusted JSON (`num_streams: u32`).
const MAX_DECLARED_STREAMS: u32 = 65_536;

#[cfg_attr(test, derive(Debug))]
pub(crate) struct Window {
    /// Per-stream steady-state bucket throughput vectors (bytes/sec),
    /// covering every connected/observed stream plus any declared-but-
    /// unobserved streams (empty vecs) when `start.connected` is absent.
    pub(crate) per_stream_buckets: Vec<Vec<u64>>,
    pub(crate) aggregate_buckets_bps: Vec<u64>,
    /// Clipped steady-state duration (seconds) corresponding 1:1 to
    /// `aggregate_buckets_bps` (#20624), so aggregate rate and saturation
    /// fraction are duration-weighted across unequal intervals.
    pub(crate) aggregate_bucket_durations_secs: Vec<f64>,
    /// Per-stream window-mean throughput (bytes/sec) over the ACTIVE flow
    /// set only — streams that produced no steady-state samples are
    /// dropped. This feeds the observed-CoV / Gate-2 input, whose
    /// contract is defined over the active flow set (a starved flow is
    /// caught by Gate 1, not folded into the CoV).
    pub(crate) per_flow_throughputs: Vec<u64>,
    /// Per-stream window-mean throughput (bytes/sec) over EVERY stream
    /// in the run's full stream population, mapping a stream absent from
    /// the steady window to 0. Seeded from `start.connected[]` when
    /// present, or extended to `test_start.num_streams` when `connected`
    /// is absent (#19786 / SYS-50), so Gate 1, the V-9 required per-flow
    /// quantiles + stream_count, and the `a_i` sum guard all agree on
    /// one stream population.
    pub(crate) per_flow_throughputs_all: Vec<u64>,
    /// Total stream population shared consistently across Gate 1,
    /// `per_flow_throughputs_all`, and the `a_i` sum guard.
    pub(crate) stream_population: u32,
}

pub(crate) fn extract_window(
    iperf: &Iperf3Output,
    warmup_secs: u64,
    final_burst_secs: u64,
) -> Result<Window, String> {
    // Determine the steady-state window: skip first warmup_secs and
    // last final_burst_secs of iperf3 intervals.
    let total_dur = iperf.start.test_start.duration;
    let excluded_dur = warmup_secs.saturating_add(final_burst_secs);
    if total_dur <= excluded_dur {
        return Err(format!(
            "test duration {total_dur}s ≤ warmup {warmup_secs} + final-burst {final_burst_secs}"
        ));
    }
    let ss_dur = total_dur.saturating_sub(excluded_dur);
    // The fairness contract requires a ≥60s steady-state window to
    // produce a statistically meaningful CoV measurement. Shorter
    // runs would give a verdict on too few per-second buckets.
    const MIN_STEADY_STATE_SECS: u64 = 60;
    // Boundary/jitter slack for the OBSERVED-sample check below: a run
    // whose declared window is exactly the minimum can lose a bucket or
    // two to mid-point boundary exclusion and sub-second interval
    // alignment.
    const STEADY_STATE_SAMPLE_SLACK_SECS: u64 = 5;
    if ss_dur < MIN_STEADY_STATE_SECS {
        return Err(format!(
            "steady-state window {ss_dur}s < {MIN_STEADY_STATE_SECS}s minimum; use a longer -t or reduce --warmup-secs/--final-burst-secs"
        ));
    }
    let ss_start = warmup_secs as f64;
    let ss_end = total_dur.saturating_sub(final_burst_secs) as f64;

    if iperf.start.test_start.num_streams > MAX_DECLARED_STREAMS {
        return Err(format!(
            "declared test_start.num_streams {} exceeds maximum supported {MAX_DECLARED_STREAMS}",
            iperf.start.test_start.num_streams
        ));
    }
    if iperf.start.connected.len() > MAX_DECLARED_STREAMS as usize {
        return Err(format!(
            "start.connected length {} exceeds maximum supported {MAX_DECLARED_STREAMS}",
            iperf.start.connected.len()
        ));
    }

    // Per-stream per-bucket throughput in bytes/sec. Seed the map from
    // `start.connected[]` so streams that contributed zero throughput
    // for the entire steady-state window are still represented (with
    // an empty bucket vec) and correctly counted as starved by
    // starved_flow_count. Reject duplicate socket IDs in `connected[]`
    // so duplicates cannot mask missing streams.
    let mut per_stream_buckets: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut per_stream_total_bytes: BTreeMap<u64, f64> = BTreeMap::new();
    for c in &iperf.start.connected {
        if per_stream_buckets.contains_key(&c.socket) {
            return Err(format!(
                "duplicate socket {} in iperf3 start.connected",
                c.socket
            ));
        }
        per_stream_buckets.insert(c.socket, Vec::new());
        per_stream_total_bytes.insert(c.socket, 0.0);
    }
    let mut aggregate_buckets_bps: Vec<u64> = Vec::new();
    let mut aggregate_bucket_durations_secs: Vec<f64> = Vec::new();
    let mut accepted_spans: Vec<(f64, f64)> = Vec::new();

    for interval in &iperf.intervals {
        // Skip iperf3 `-O` omitted (warmup) intervals; they are not
        // steady-state data (V-7). The harness does not pass -O today,
        // but fairness-eval is a general CLI and must not fold omitted
        // buckets into the CoV window.
        if interval.sum.omitted {
            continue;
        }
        if interval.streams.is_empty() {
            continue;
        }
        let mut iv_start = f64::INFINITY;
        let mut iv_end = f64::NEG_INFINITY;
        let mut max_s_start = f64::NEG_INFINITY;
        let mut min_s_end = f64::INFINITY;
        let mut min_s_dur = f64::INFINITY;
        let mut seen_sockets: BTreeSet<u64> = BTreeSet::new();
        for s in &interval.streams {
            if !s.start.is_finite() || !s.end.is_finite() || s.start < 0.0 || s.end <= s.start {
                return Err(format!(
                    "invalid iperf3 stream interval bounds [{}, {}] for socket {}",
                    s.start, s.end, s.socket
                ));
            }
            if !s.bits_per_second.is_finite()
                || s.bits_per_second < 0.0
                || s.bits_per_second > (u64::MAX as f64)
            {
                return Err(format!(
                    "invalid iperf3 stream bits_per_second {} for socket {}",
                    s.bits_per_second, s.socket
                ));
            }
            if !seen_sockets.insert(s.socket) {
                return Err(format!(
                    "duplicate socket {} within a single iperf3 interval",
                    s.socket
                ));
            }
            iv_start = iv_start.min(s.start);
            iv_end = iv_end.max(s.end);
            max_s_start = max_s_start.max(s.start);
            min_s_end = min_s_end.min(s.end);
            min_s_dur = min_s_dur.min(s.end - s.start);
        }
        // All streams in a single iperf3 interval must share coherent
        // [start, end] bounds (within multi-stream jitter tolerance),
        // preventing a disjoint pair like [0, 1] + [59, 60] from
        // fabricating 60s of steady-state coverage.
        let allowed_spread = (0.05 * min_s_dur).min(0.1);
        if (max_s_start - iv_start) > allowed_spread + 1e-6
            || (iv_end - min_s_end) > allowed_spread + 1e-6
        {
            return Err(format!(
                "incoherent stream interval bounds within a single iperf3 interval: \
                 starts [{iv_start:.3}, {max_s_start:.3}], ends [{min_s_end:.3}, {iv_end:.3}]"
            ));
        }
        let mid = (iv_start + iv_end) * 0.5;
        if mid < ss_start || mid >= ss_end {
            continue;
        }
        let clipped_start = iv_start.max(ss_start);
        let clipped_end = iv_end.min(ss_end);
        if clipped_end <= clipped_start {
            continue;
        }
        let mut iv_total_bps = 0.0_f64;
        let mut any_stream_overlap = false;
        for s in &interval.streams {
            let s_clipped_dur = (s.end.min(ss_end) - s.start.max(ss_start)).max(0.0);
            if s_clipped_dur <= 0.0 {
                continue;
            }
            any_stream_overlap = true;
            let bytes_per_sec = (s.bits_per_second / 8.0) as u64;
            per_stream_buckets
                .entry(s.socket)
                .or_default()
                .push(bytes_per_sec);
            *per_stream_total_bytes.entry(s.socket).or_default() +=
                (s.bits_per_second / 8.0) * s_clipped_dur;
            iv_total_bps += s.bits_per_second;
        }
        if !any_stream_overlap {
            continue;
        }
        accepted_spans.push((clipped_start, clipped_end));
        aggregate_buckets_bps.push(iv_total_bps.min(u64::MAX as f64) as u64);
        aggregate_bucket_durations_secs.push(clipped_end - clipped_start);
    }

    // Reject on OBSERVED disjoint elapsed coverage, not self-reported
    // duration or raw interval object count (V-7, #19785 / SYS-49).
    // Sixty 0.1s intervals span only 6.0s of steady-state coverage and
    // must be rejected regardless of object count; duplicate or heavily
    // overlapping ranges must neither inflate coverage nor double-count
    // throughput; conversely, a complete lower-frequency series covering
    // >=60s (e.g. six 10s intervals) passes elapsed coverage.
    accepted_spans.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    let mut observed_secs = 0.0_f64;
    let mut overlap_err: Option<String> = None;
    if let Some(&(mut cur_start, mut cur_end)) = accepted_spans.first() {
        let mut prev_dur = cur_end - cur_start;
        for &(s, e) in &accepted_spans[1..] {
            let dur = e - s;
            if s < cur_end {
                let overlap = (cur_end - s).min(dur);
                // Tolerate tiny multi-stream iperf3 timestamp jitter
                // (<=5% of the shorter interval, capped at 0.1s), but
                // reject duplicate or substantively overlapping ranges.
                let allowed_jitter = (0.05 * dur.min(prev_dur)).min(0.1);
                if overlap > allowed_jitter + 1e-6 && overlap_err.is_none() {
                    overlap_err = Some(format!(
                        "overlapping or duplicate steady-state intervals detected \
                         (overlap {overlap:.3}s between [{cur_start:.3}, {cur_end:.3}] and \
                         [{s:.3}, {e:.3}]); steady-state intervals must be disjoint"
                    ));
                }
                cur_end = cur_end.max(e);
                prev_dur = dur;
            } else {
                observed_secs += cur_end - cur_start;
                cur_start = s;
                cur_end = e;
                prev_dur = dur;
            }
        }
        observed_secs += cur_end - cur_start;
    }

    let min_required_secs = (MIN_STEADY_STATE_SECS - STEADY_STATE_SAMPLE_SLACK_SECS) as f64;
    if observed_secs + 1e-6 < min_required_secs {
        let overlap_note = if overlap_err.is_some() {
            " (with overlapping/duplicate ranges deduplicated)"
        } else {
            ""
        };
        return Err(format!(
            "observed {observed_secs:.2}s of steady-state coverage across {} in-window intervals{overlap_note} \
             < {MIN_STEADY_STATE_SECS}s minimum 1s buckets (slack {STEADY_STATE_SAMPLE_SLACK_SECS}s; \
             declared duration {total_dur}s, but the iperf JSON carries insufficient non-omitted \
             steady-state coverage — truncated, sub-second, or heavily-omitted run); a meaningful \
             CoV needs a full steady-state window",
            aggregate_buckets_bps.len()
        ));
    }
    if let Some(err) = overlap_err {
        return Err(err);
    }

    // Per-stream window-mean throughput for the per-flow CoV input.
    //
    // #7206 A1-b5-F3 & #19785 SYS-49: the divisor is the WINDOW's actual
    // measured steady-state duration (`observed_secs`), not the count of
    // intervals THIS stream happened to appear in, with each stream's
    // interval contribution weighted by its actual in-window duration.
    //
    // observed_secs is >= min_required_secs (> 0) here, so this cannot
    // divide by zero.
    let per_flow_throughputs: Vec<u64> = per_stream_buckets
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(sock, _)| {
            let total_bytes = per_stream_total_bytes.get(sock).copied().unwrap_or(0.0);
            (total_bytes / observed_secs).round() as u64
        })
        .collect();

    // Full-stream-set variant for the V-9 required metric: every stream
    // in the population contributes, with an empty (absent-from-window)
    // stream counted as 0 rather than dropped, and every partially-
    // present stream normalized by the same `observed_secs` window
    // duration as `per_flow_throughputs` above (#19784 / SYS-48,
    // #19785 / SYS-49).
    //
    // #19786 (SYS-50): `test_start.num_streams` declares the expected
    // stream population. Any declared stream missing from both
    // `start.connected` (whether absent or partial) and steady-state
    // intervals must be represented as an unobserved zero-throughput
    // stream in BOTH `per_stream_buckets` (Gate 1) and
    // `per_flow_throughputs_all` (V-9 quantiles + stream_count), so
    // Gate 1, the report, and the `a_i` sum guard share one consistent
    // stream population instead of allowing a missing stream to PASS.
    let missing_declared =
        (iperf.start.test_start.num_streams as usize).saturating_sub(per_stream_buckets.len());
    let mut per_flow_throughputs_all: Vec<u64> = per_stream_buckets
        .iter()
        .map(|(sock, v)| {
            if v.is_empty() {
                0
            } else {
                let total_bytes = per_stream_total_bytes.get(sock).copied().unwrap_or(0.0);
                (total_bytes / observed_secs).round() as u64
            }
        })
        .collect();
    per_flow_throughputs_all.resize(per_flow_throughputs_all.len() + missing_declared, 0);

    let mut per_stream_buckets_vec: Vec<Vec<u64>> = per_stream_buckets.into_values().collect();
    per_stream_buckets_vec.resize_with(per_stream_buckets_vec.len() + missing_declared, Vec::new);
    let stream_population = per_stream_buckets_vec.len() as u32;

    Ok(Window {
        per_stream_buckets: per_stream_buckets_vec,
        aggregate_buckets_bps,
        aggregate_bucket_durations_secs,
        per_flow_throughputs,
        per_flow_throughputs_all,
        stream_population,
    })
}

#[cfg(test)]
mod tests {
    use super::super::inputs::{
        Iperf3Interval, Iperf3IntervalSum, Iperf3Output, Iperf3Start, Iperf3StreamInterval,
        Iperf3TestStart, Iperf3Timestamp,
    };
    use super::extract_window;

    fn interval(socket: u64, start: f64, bps: f64, omitted: bool) -> Iperf3Interval {
        Iperf3Interval {
            streams: vec![Iperf3StreamInterval {
                socket,
                start,
                end: start + 1.0,
                bits_per_second: bps,
            }],
            sum: Iperf3IntervalSum { omitted },
        }
    }

    fn output(duration: u64, intervals: Vec<Iperf3Interval>) -> Iperf3Output {
        Iperf3Output {
            start: Iperf3Start {
                connected: vec![],
                timestamp: Iperf3Timestamp { timesecs: 0 },
                test_start: Iperf3TestStart {
                    duration,
                    num_streams: 1,
                    reverse: 0,
                },
            },
            intervals,
            end: None,
        }
    }

    #[test]
    fn extract_window_skips_omitted_intervals() {
        // V-7: 65 one-second intervals, first 5 flagged omitted. With
        // warmup 0 / final-burst 0 all 65 mid-points fall in [0, 65), but
        // the 5 omitted intervals must not contribute buckets — leaving
        // exactly 60 steady-state buckets.
        let mut intervals = Vec::new();
        for i in 0..65u64 {
            intervals.push(interval(5, i as f64, 1.0e9, i < 5));
        }
        let iperf = output(65, intervals);
        let w = extract_window(&iperf, 0, 0).expect("window");
        assert_eq!(
            w.aggregate_buckets_bps.len(),
            60,
            "omitted intervals must be filtered from the steady-state window"
        );
    }

    #[test]
    fn extract_window_rejects_truncated_interval_set() {
        // V-7: declared 120s clears the ss_dur>=60 declared gate, but
        // only 10 non-omitted intervals are present → observed buckets
        // far below the 60s minimum → explicit reject.
        let mut intervals = Vec::new();
        for i in 0..10u64 {
            intervals.push(interval(5, i as f64, 1.0e9, false));
        }
        let iperf = output(120, intervals);
        let err = extract_window(&iperf, 0, 0).expect_err("truncated run must be rejected");
        assert!(
            err.contains("buckets"),
            "error must cite the observed bucket count: {err}"
        );
    }

    /// One interval carrying MULTIPLE streams, so a per-stream density gap can
    /// be modelled. The single-socket `interval` helper above cannot express
    /// "socket A present, socket B absent" in the same interval, which is the
    /// only shape that reproduces #7206 A1-b5-F3.
    fn multi_interval(entries: &[(u64, f64)], start: f64, omitted: bool) -> Iperf3Interval {
        Iperf3Interval {
            streams: entries
                .iter()
                .map(|(socket, bps)| Iperf3StreamInterval {
                    socket: *socket,
                    start,
                    end: start + 1.0,
                    bits_per_second: *bps,
                })
                .collect(),
            sum: Iperf3IntervalSum { omitted },
        }
    }

    /// #7206 A1-b5-F3 fail-on-revert: a stream present in ONE of sixty accepted
    /// intervals must not be scored at its full instantaneous rate.
    ///
    /// Dividing by the stream's own sample count made its single sample its own
    /// mean, so a near-total outage produced per-flow throughputs that all
    /// looked equal, a CoV near zero, and a PASS on the CoS fairness gate. That
    /// is a FALSE PASS that can carry a merge decision, which is why this row
    /// is worth more than its LOW severity label.
    ///
    /// The assertion is on the RATIO, not on an absolute number: what the fix
    /// establishes is that a 1-of-60 stream scores about 1/60 of a
    /// continuously-present stream at the same instantaneous rate. Pinning a
    /// byte count instead would break on any unrelated change to the window
    /// bounds and would not say what went wrong.
    ///
    /// Revert `sum / observed_buckets` to `sum / v.len() as u64` and the two
    /// means become EQUAL, which is exactly the defect.
    #[test]
    fn extract_window_scores_a_one_of_sixty_stream_by_the_window_7206() {
        const RATE: f64 = 1.0e9;
        let mut intervals = Vec::new();
        for i in 0..60u64 {
            if i == 0 {
                // Socket 7 appears ONCE, at the same instantaneous rate as the
                // always-present socket 5.
                intervals.push(multi_interval(&[(5, RATE), (7, RATE)], i as f64, false));
            } else {
                intervals.push(multi_interval(&[(5, RATE)], i as f64, false));
            }
        }
        let iperf = output(60, intervals);
        let w = extract_window(&iperf, 0, 0).expect("window");

        assert_eq!(
            w.aggregate_buckets_bps.len(),
            60,
            "precondition: the window must hold 60 accepted intervals, or the \
             1-of-60 ratio below is not the ratio being asserted"
        );
        assert_eq!(
            w.per_flow_throughputs.len(),
            2,
            "precondition: both streams must reach the per-flow CoV input; if the \
             sparse stream were dropped the assertion below would compare one \
             stream against itself"
        );

        let mut means = w.per_flow_throughputs.clone();
        means.sort_unstable();
        let (sparse, dense) = (means[0], means[1]);
        assert!(
            sparse * 10 < dense,
            "a stream present in 1 of 60 accepted intervals scored {sparse} against \
             the always-present stream's {dense} at the SAME instantaneous rate. \
             Its single sample was taken as its own mean, so a near-total outage \
             yields a CoV near zero and the CoS fairness gate PASSES on it \
             (#7206 A1-b5-F3)"
        );
    }

    /// CONTROL. Two streams that are BOTH continuously present at the same rate
    /// must still score equal. Without this, a "fix" that scored every stream
    /// at 1/60 would satisfy the cell above and destroy every real comparison.
    #[test]
    fn extract_window_scores_equally_present_streams_equally_7206() {
        const RATE: f64 = 1.0e9;
        let mut intervals = Vec::new();
        for i in 0..60u64 {
            intervals.push(multi_interval(&[(5, RATE), (7, RATE)], i as f64, false));
        }
        let iperf = output(60, intervals);
        let w = extract_window(&iperf, 0, 0).expect("window");
        assert_eq!(w.per_flow_throughputs.len(), 2);
        assert_eq!(
            w.per_flow_throughputs[0], w.per_flow_throughputs[1],
            "two continuously-present streams at the same rate must score equally; \
             a divisor change must not perturb the ordinary case"
        );
        assert_eq!(
            w.per_flow_throughputs_all, w.per_flow_throughputs,
            "when all streams are continuously present, both populations must match"
        );
    }

    /// #19784 (SYS-48): `per_flow_throughputs_all` (feeding the V-9 JSON
    /// quantiles) must normalize partially-present streams against the full
    /// observed window, matching `per_flow_throughputs`, while retaining 0
    /// for wholly absent connected streams.
    #[test]
    fn extract_window_normalizes_per_flow_throughputs_all_by_window_19784() {
        use super::super::inputs::Iperf3Connected;

        const RATE: f64 = 1.0e9;
        let mut intervals = Vec::new();
        for i in 0..60u64 {
            if i == 0 {
                // Socket 5: continuous (60/60), socket 7: sparse (1/60),
                // socket 9: wholly absent (0/60, connected only).
                intervals.push(multi_interval(&[(5, RATE), (7, RATE)], i as f64, false));
            } else {
                intervals.push(multi_interval(&[(5, RATE)], i as f64, false));
            }
        }
        let mut iperf = output(60, intervals);
        iperf.start.connected = vec![
            Iperf3Connected {
                socket: 5,
                local_port: 50000,
            },
            Iperf3Connected {
                socket: 7,
                local_port: 50001,
            },
            Iperf3Connected {
                socket: 9,
                local_port: 50002,
            },
        ];
        iperf.start.test_start.num_streams = 3;

        let w = extract_window(&iperf, 0, 0).expect("window");
        assert_eq!(w.per_flow_throughputs.len(), 2, "active-only set");
        assert_eq!(w.per_flow_throughputs_all.len(), 3, "full seeded set");

        let mut all = w.per_flow_throughputs_all.clone();
        all.sort_unstable();
        let expected_dense: u64 = (RATE / 8.0) as u64; // 125_000_000 bytes/s (1000 Mb/s)
        let expected_sparse: u64 = expected_dense / 60; // ~2_083_333 bytes/s (~16.67 Mb/s)
        assert_eq!(all[0], 0, "wholly absent stream must remain 0");
        assert_eq!(
            all[1], expected_sparse,
            "1-of-60 stream must be normalized by window (not own sample count): got {}, want {}",
            all[1], expected_sparse
        );
        assert_eq!(
            all[2], expected_dense,
            "continuous stream must remain at full rate"
        );
    }

    fn interval_span(socket: u64, start: f64, end: f64, bps: f64, omitted: bool) -> Iperf3Interval {
        Iperf3Interval {
            streams: vec![Iperf3StreamInterval {
                socket,
                start,
                end,
                bits_per_second: bps,
            }],
            sum: Iperf3IntervalSum { omitted },
        }
    }

    /// #19785 (SYS-49): 60 non-omitted 0.1s intervals after warmup span only
    /// 6.0 measured seconds and must be rejected regardless of object count.
    #[test]
    fn extract_window_rejects_subsecond_high_frequency_truncation_19785() {
        let mut intervals = Vec::new();
        for i in 0..60u64 {
            let start = 5.0 + (i as f64) * 0.1;
            intervals.push(interval_span(5, start, start + 0.1, 1.0e9, false));
        }
        let iperf = output(70, intervals);
        let err = extract_window(&iperf, 5, 1)
            .expect_err("60 x 0.1s (= 6s) must not satisfy 60s coverage");
        assert!(
            err.contains("6.00s") && err.contains("buckets"),
            "error must report measured elapsed seconds and buckets: {err}"
        );
    }

    /// #19785 (SYS-49): duplicate/overlapping ranges must not inflate elapsed
    /// coverage or double-count throughput.
    #[test]
    fn extract_window_rejects_duplicate_and_overlapping_ranges_19785() {
        // 60 duplicate copies of [5.0, 6.0) cover only 1.0s of disjoint time.
        let dups: Vec<Iperf3Interval> = (0..60)
            .map(|_| interval_span(5, 5.0, 6.0, 1.0e9, false))
            .collect();
        let err = extract_window(&output(70, dups), 5, 1)
            .expect_err("60 duplicate [5,6) intervals cover 1s and must fail");
        assert!(
            err.contains("1.00s"),
            "duplicate ranges must deduplicate to 1.00s: {err}"
        );

        // 60 real 1s intervals plus 5 overlapping duplicates must also reject.
        let mut with_extra_dups: Vec<Iperf3Interval> = (5..65u64)
            .map(|i| interval_span(5, i as f64, (i + 1) as f64, 1.0e9, false))
            .collect();
        for i in 5..10u64 {
            with_extra_dups.push(interval_span(5, i as f64, (i + 1) as f64, 1.0e9, false));
        }
        let err = extract_window(&output(70, with_extra_dups), 5, 1)
            .expect_err("overlapping duplicate intervals must be rejected");
        assert!(
            err.contains("overlapping or duplicate"),
            "expected overlap rejection: {err}"
        );
    }

    /// #19785 (SYS-49): complete lower-frequency series (6 x 10s = 60s) and
    /// standard 1s intervals with minor multi-stream timestamp jitter pass.
    #[test]
    fn extract_window_accepts_complete_low_freq_and_jittered_1s_controls_19785() {
        // Complete 10s-cadence series covering [5.0, 65.0) = 60s.
        let low_freq: Vec<Iperf3Interval> = (0..6u64)
            .map(|i| {
                let start = 5.0 + (i as f64) * 10.0;
                interval_span(5, start, start + 10.0, 1.0e9, false)
            })
            .collect();
        let w = extract_window(&output(70, low_freq), 5, 1)
            .expect("complete 6 x 10s = 60s series must pass extraction");
        assert_eq!(w.per_flow_throughputs, vec![125_000_000]);
        assert_eq!(w.per_flow_throughputs_all, vec![125_000_000]);

        // Standard 1s series with 1ms multi-stream overlap jitter must pass.
        let jittered: Vec<Iperf3Interval> = (5..65u64)
            .map(|i| interval_span(5, i as f64, i as f64 + 1.001, 1.0e9, false))
            .collect();
        let w_jit = extract_window(&output(70, jittered), 5, 1)
            .expect("1ms timestamp jitter on 1s intervals must pass");
        assert_eq!(w_jit.aggregate_buckets_bps.len(), 60);

        // Zero-length or reversed interval bounds must be rejected.
        let bad = vec![interval_span(5, 6.0, 6.0, 1.0e9, false)];
        let err = extract_window(&output(70, bad), 5, 1)
            .expect_err("zero-duration interval must be rejected");
        assert!(
            err.contains("invalid iperf3 stream interval bounds"),
            "{err}"
        );
    }

    /// #19786 (SYS-50): when `start.connected` is absent (legacy JSON),
    /// declared `num_streams` exceeding observed unique sockets must produce
    /// zero-throughput / empty-bucket entries so Gate 1 and V-9 quantiles
    /// agree with the declared stream population.
    #[test]
    fn extract_window_represents_missing_declared_streams_without_connected_19786() {
        let intervals: Vec<Iperf3Interval> = (0..60u64)
            .map(|i| interval(5, i as f64, 1.0e9, false))
            .collect();
        let mut iperf = output(60, intervals);
        assert!(iperf.start.connected.is_empty());
        iperf.start.test_start.num_streams = 2;

        let w = extract_window(&iperf, 0, 0).expect("window");
        assert_eq!(w.stream_population, 2);
        assert_eq!(w.per_stream_buckets.len(), 2);
        assert_eq!(
            w.per_stream_buckets.iter().filter(|v| v.is_empty()).count(),
            1,
            "missing declared stream must have an empty bucket vec for Gate 1"
        );
        assert_eq!(w.per_flow_throughputs.len(), 1, "active-only CoV input");
        let mut all = w.per_flow_throughputs_all.clone();
        all.sort_unstable();
        assert_eq!(all, vec![0, 125_000_000]);
    }

    /// Review fold (#19786): reject untrusted huge `num_streams` (OOM/DoS),
    /// reject duplicate sockets in `start.connected`, and materialize
    /// `missing_declared` even when `start.connected` is partial (non-empty).
    #[test]
    fn extract_window_bounds_num_streams_and_hardens_connected_19786() {
        use super::super::inputs::Iperf3Connected;

        let make_intervals = || -> Vec<Iperf3Interval> {
            (0..60u64)
                .map(|i| interval(5, i as f64, 1.0e9, false))
                .collect()
        };

        // 1. Untrusted u32::MAX num_streams must fail fast before allocation.
        let mut huge = output(60, make_intervals());
        huge.start.test_start.num_streams = u32::MAX;
        let err = extract_window(&huge, 0, 0).expect_err("huge num_streams must be rejected");
        assert!(err.contains("exceeds maximum supported"), "{err}");

        // 2. Duplicate socket IDs in start.connected must be rejected.
        let mut dup_conn = output(60, make_intervals());
        dup_conn.start.connected = vec![
            Iperf3Connected {
                socket: 5,
                local_port: 50000,
            },
            Iperf3Connected {
                socket: 5,
                local_port: 50001,
            },
        ];
        dup_conn.start.test_start.num_streams = 2;
        let err =
            extract_window(&dup_conn, 0, 0).expect_err("duplicate connected socket must fail");
        assert!(err.contains("duplicate socket 5"), "{err}");

        // 3. Partial start.connected ([5]) with declared num_streams=2 must still
        //    materialize the missing declared stream as starved / 0 throughput.
        let mut partial_conn = output(60, make_intervals());
        partial_conn.start.connected = vec![Iperf3Connected {
            socket: 5,
            local_port: 50000,
        }];
        partial_conn.start.test_start.num_streams = 2;
        let w = extract_window(&partial_conn, 0, 0).expect("window");
        assert_eq!(w.stream_population, 2);
        assert_eq!(
            w.per_stream_buckets.iter().filter(|v| v.is_empty()).count(),
            1
        );
        let mut all = w.per_flow_throughputs_all.clone();
        all.sort_unstable();
        assert_eq!(all, vec![0, 125_000_000]);
    }

    /// Review fold (#19784/#19785): reject negative start, >u64::MAX bps,
    /// duplicate socket in one interval, incoherent stream bounds in one
    /// interval, overflowing warmup+final_burst, and skip zero-overlap streams.
    #[test]
    fn extract_window_rejects_malformed_interval_edge_cases_19785() {
        // 1. Negative s.start rejected.
        let neg_start = vec![interval_span(5, -1.0, 0.5, 1.0e9, false)];
        let err = extract_window(&output(70, neg_start), 0, 0)
            .expect_err("negative start must be rejected");
        assert!(
            err.contains("invalid iperf3 stream interval bounds"),
            "{err}"
        );

        // 2. bits_per_second > u64::MAX as f64 rejected.
        let huge_bps = vec![interval_span(5, 0.0, 1.0, 1.0e30, false)];
        let err = extract_window(&output(70, huge_bps), 0, 0)
            .expect_err("huge bits_per_second must be rejected");
        assert!(
            err.contains("invalid iperf3 stream bits_per_second"),
            "{err}"
        );

        // 3. Duplicate socket within a single interval rejected.
        let dup_sock = vec![Iperf3Interval {
            streams: vec![
                Iperf3StreamInterval {
                    socket: 5,
                    start: 5.0,
                    end: 6.0,
                    bits_per_second: 1.0e9,
                },
                Iperf3StreamInterval {
                    socket: 5,
                    start: 5.0,
                    end: 6.0,
                    bits_per_second: 1.0e9,
                },
            ],
            sum: Iperf3IntervalSum { omitted: false },
        }];
        let err = extract_window(&output(70, dup_sock), 5, 1)
            .expect_err("duplicate socket in interval must be rejected");
        assert!(err.contains("duplicate socket 5"), "{err}");

        // 4. Disjoint [0, 1] + [59, 60] inside one interval must NOT fabricate 60s coverage.
        let disjoint = vec![Iperf3Interval {
            streams: vec![
                Iperf3StreamInterval {
                    socket: 5,
                    start: 0.0,
                    end: 1.0,
                    bits_per_second: 1.0e9,
                },
                Iperf3StreamInterval {
                    socket: 7,
                    start: 59.0,
                    end: 60.0,
                    bits_per_second: 1.0e9,
                },
            ],
            sum: Iperf3IntervalSum { omitted: false },
        }];
        let err = extract_window(&output(60, disjoint), 0, 0)
            .expect_err("disjoint stream bounds in one interval must be rejected");
        assert!(err.contains("incoherent stream interval bounds"), "{err}");

        // 5. Overflowing warmup_secs + final_burst_secs returns Err instead of panicking.
        let err = extract_window(&output(70, vec![]), u64::MAX, 1)
            .expect_err("overflowing warmup+final_burst must return Err");
        assert!(err.contains("test duration"), "{err}");

        // 6. Legitimate multi-stream jittered boundary interval passes coherence
        //    and clips accurately, whereas an incoherent warmup+steady pair fails.
        let incoherent_boundary = vec![Iperf3Interval {
            streams: vec![
                Iperf3StreamInterval {
                    socket: 7,
                    start: 4.0,
                    end: 5.0,
                    bits_per_second: 1.0e9,
                },
                Iperf3StreamInterval {
                    socket: 5,
                    start: 5.0,
                    end: 6.0,
                    bits_per_second: 1.0e9,
                },
            ],
            sum: Iperf3IntervalSum { omitted: false },
        }];
        let err = extract_window(&output(70, incoherent_boundary), 5, 1)
            .expect_err("incoherent warmup+steady pair in one interval must be rejected");
        assert!(err.contains("incoherent stream interval bounds"), "{err}");

        let mut jittered_boundary: Vec<Iperf3Interval> = vec![Iperf3Interval {
            streams: vec![
                Iperf3StreamInterval {
                    socket: 5,
                    start: 4.50,
                    end: 5.50,
                    bits_per_second: 1.0e9,
                },
                Iperf3StreamInterval {
                    socket: 7,
                    start: 4.51,
                    end: 5.51,
                    bits_per_second: 1.0e9,
                },
            ],
            sum: Iperf3IntervalSum { omitted: false },
        }];
        for i in 0..60u64 {
            let s = 5.51 + i as f64;
            jittered_boundary.push(multi_interval(&[(5, 1.0e9), (7, 1.0e9)], s, false));
        }
        let w = extract_window(&output(70, jittered_boundary), 5, 1)
            .expect("legitimate 10ms-jittered boundary interval must pass");
        assert_eq!(w.stream_population, 2);
        assert_eq!(w.per_flow_throughputs.len(), 2);
    }

    /// Review fold (#19785): large u64 throughput values must not overflow u64 sums
    /// in starved_flow_count.
    #[test]
    fn starved_flow_count_does_not_overflow_u64_sum() {
        let huge = u64::MAX / 2;
        let buckets = vec![vec![huge, huge, huge], vec![huge, huge, huge]];
        assert_eq!(crate::fairness::starved_flow_count(&buckets), 0);
    }
}
