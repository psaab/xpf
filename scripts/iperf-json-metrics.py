#!/usr/bin/env python3
import argparse
import datetime
import json
import math
import statistics
import sys
from pathlib import Path


def interval_bps(interval):
    summary = interval.get("sum")
    if isinstance(summary, dict) and summary.get("bits_per_second") is not None:
        return float(summary.get("bits_per_second") or 0.0), float(summary.get("start") or 0.0), float(summary.get("end") or 0.0)
    total = 0.0
    start = None
    end = None
    for stream in interval.get("streams", []):
        total += float(stream.get("bits_per_second") or 0.0)
        if start is None:
            start = float(stream.get("start") or 0.0)
        end = float(stream.get("end") or 0.0)
    return total, float(start or 0.0), float(end or 0.0)


def load_iperf_payload(path):
    text = path.read_text(encoding="utf-8")
    try:
        return {"format": "json", "data": json.loads(text)}
    except Exception:
        pass

    events = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            events.append(json.loads(raw))
        except Exception as exc:
            raise ValueError(f"failed to parse iperf JSON stream line {lineno}: {exc}") from exc
    return {"format": "json-stream", "data": events}


def collect_intervals(payload):
    if payload["format"] == "json":
        return [interval_bps(interval) for interval in payload["data"].get("intervals", [])], payload["data"].get("end", {})

    intervals = []
    end = {}
    for event in payload["data"]:
        if event.get("event") == "interval":
            intervals.append(interval_bps(event.get("data") or {}))
        elif event.get("event") == "end":
            end = event.get("data") or {}
    return intervals, end


def stream_client_error(payload):
    """Return the text of a json-stream `error` event, or "".

    A client that is interrupted (the harness SIGTERMs one that has not exited
    on its own) emits an `error` event and then an `end` block it builds
    locally. That block is not a completion. Its `sum_received` is all zeros
    because the server's results never arrived, and its `seconds` run to the
    signal rather than the configured duration. Plain `-J` output reports the
    same condition as a top-level `error` key, which `summarize` handles.
    """
    if payload["format"] != "json-stream":
        return ""
    for event in payload["data"]:
        if event.get("event") == "error":
            return str(event.get("data") or "iperf3 error event without text")
    return ""


# An interval that ends this far past the configured duration is the
# interrupt's closing report (the time the client spent hung before the
# signal), not a measured reporting interval.
POST_DURATION_SLACK_SEC = 1.0
MAX_OUTSIDE_ZERO_EVENTS = 64
TRANSITION_COLLAPSE_POLICY = (
    "With transition windows configured, the transition-window policy is selected whenever "
    "--event-sec or --planned-move is supplied, even if no full interval is excluded. A "
    "zero-triggered aggregate collapse is any full interval outside those windows at or "
    "below --zero-gbps that follows an earlier full interval outside those windows above "
    "--stall-gbps; zeros before that throughput evidence do not count. In transition mode, "
    "tail/peak ratio uses the eligible peak as its denominator while reported peak fields "
    "stay raw, and post-activity counters use *_after_activity. Without transition windows, "
    "collapse metrics and verdicts retain their original behavior."
)


def end_throughput_summary(end):
    for name in ("sum_received", "sum", "sum_sent"):
        candidate = end.get(name) or {}
        if isinstance(candidate, dict) and candidate.get("bits_per_second") is not None:
            return candidate
    return {}


def merge_windows(windows):
    """Union of [lo, hi] windows, so an interval inside two overlapping
    anchors' windows (a request and a landing 1-2 s apart) is inside."""
    merged = []
    for lo, hi in sorted(windows):
        if merged and lo <= merged[-1][1] + 1e-9:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def parse_planned_move(spec, width):
    """LABEL=T1[,T2...]: one move anchored at every instant given (the
    request and the observed landing), each with a [T, T+width] window."""
    label, sep, anchors = spec.partition("=")
    if not sep or not label or not anchors:
        raise SystemExit(f"--planned-move {spec!r}: expected LABEL=T1[,T2...]")
    try:
        times = [float(t) for t in anchors.split(",") if t != ""]
    except ValueError:
        raise SystemExit(f"--planned-move {spec!r}: anchors must be numbers")
    if not times:
        raise SystemExit(f"--planned-move {spec!r}: no anchors")
    return {
        "label": label,
        "anchors": times,
        "windows": merge_windows((t, t + width) for t in times),
    }


def parse_resume_event(spec, default_uncertainty=0.0):
    """T[,U]: crash anchor seconds T with optional uncertainty U (>= 0).

    Matches iperf3_sum_parse.py's EventAnchor(seconds=T, uncertainty=U),
    where anchor.latest = T + U is the earliest start time guaranteed free
    of pre-event bytes (#19188). Bare T keeps U=default_uncertainty (0.0).
    """
    parts = str(spec).split(",")
    if len(parts) > 2 or any(part == "" for part in parts):
        raise SystemExit(f"--resume-event-sec {spec!r}: expected T[,U]")
    try:
        event_sec = float(parts[0])
        uncertainty = float(parts[1]) if len(parts) == 2 else float(default_uncertainty)
    except ValueError:
        raise SystemExit(f"--resume-event-sec {spec!r}: anchor and uncertainty must be numbers")
    if not math.isfinite(event_sec) or not math.isfinite(uncertainty) or uncertainty < 0.0:
        raise SystemExit(
            f"--resume-event-sec {spec!r}: anchor must be finite and uncertainty must be finite and >= 0"
        )
    return event_sec, uncertainty


def score_planned_move(move, rows, args, inside):
    """Score one planned move by H11's rules at iperf3's 1 s resolution.

    Sessions are on both nodes before a planned move, so a zero interval in
    its window is a transition cost, not an excused outage (H10: a planned
    single-RG move loses at most 3 pings, and any stall of 300 ms or more
    fails; one 1 s zero interval is already over that).
    - PASS: no stream had a zero interval in the window.
    - COST: exactly ONE stream stalled, its stall (the whole consecutive zero
      run that touches the window, inside or past it) lasted at most
      --planned-max-stall-sec, and it carried data again afterwards.
    - FAIL: every stream zero in one interval (an aggregate outage over H11's
      1 s), more than one stream stalled, a stall longer than the bound, or a
      stream that never carried data again (it died).
    """
    in_window = [i for i, (lo, hi, _, _, _, _) in enumerate(rows) if inside(move["windows"], lo, hi)]
    # rows[i][3]: stalled (under --planned-stall-gbps, H11's 1 Mbit/s);
    # rows[i][4]: "zero" by the run's --zero-gbps (0.05 Gbit/s). A stream
    # between the two is a transition DIP (low-share), not a stall: it does
    # not change the verdict, and is recorded per move (count, minimum
    # per-stream rate, in-window aggregate rate) for the master-relative
    # comparison.
    stalled = sorted({sid for i in in_window for sid, z in rows[i][3].items() if z})
    zero_count = sum(1 for i in in_window for z in rows[i][3].values() if z)
    low_share = sorted({sid for i in in_window for sid, z in rows[i][4].items() if z} - set(stalled))
    aggregate_zero = sum(1 for i in in_window if rows[i][3] and all(rows[i][3].values()))
    rates = [bps for i in in_window for bps in rows[i][5].values()]
    min_stream_gbps = round(min(rates) / 1e9, 6) if rates else None
    window_aggregate_gbps = (
        round(sum(rows[i][2] for i in in_window) / len(in_window) / 1e9, 6) if in_window else None
    )
    stalls = {}
    died = []
    for sid in stalled:
        best = 0.0
        recovered_all = True
        for i in in_window:
            if not rows[i][3].get(sid):
                continue
            lo_i = i
            while lo_i > 0 and rows[lo_i - 1][3].get(sid):
                lo_i -= 1
            hi_i = i
            while hi_i + 1 < len(rows) and rows[hi_i + 1][3].get(sid):
                hi_i += 1
            best = max(best, rows[hi_i][1] - rows[lo_i][0])
            if not any(rows[j][3].get(sid) is False for j in range(hi_i + 1, len(rows))):
                recovered_all = False
        stalls[sid] = round(best, 3)
        if not recovered_all:
            died.append(sid)
    reasons = []
    if aggregate_zero:
        reasons.append(
            f"every stream stalled (under {args.planned_stall_gbps * 1000:g} Mbit/s) in {aggregate_zero} interval(s): "
            "an aggregate outage over 1 s"
        )
    if len(stalled) > 1:
        reasons.append(f"{len(stalled)} streams stalled ({', '.join(stalled)})")
    over = [sid for sid, sec in stalls.items() if sec > args.planned_max_stall_sec + 1e-9]
    if over:
        reasons.append(
            "stall over the %g s bound: %s" % (args.planned_max_stall_sec, ", ".join(f"stream {s} {stalls[s]:g} s" for s in over))
        )
    if died:
        reasons.append(f"stream(s) {', '.join(died)} never carried data again")
    anchors = ", ".join(f"{t:g}" for t in move["anchors"])
    share_note = (
        f"; {len(low_share)} more stream(s) at or below {args.zero_gbps:g} Gbit/s but not stalled ({', '.join(low_share)})"
        if low_share else ""
    )
    if not stalled and not aggregate_zero:
        verdict, text = "PASS", f"no stream stalled within [T, T+{args.event_window_sec:g}] of {anchors} s"
    elif reasons:
        verdict, text = "FAIL", "; ".join(reasons)
    else:
        sid = stalled[0]
        verdict, text = "COST", f"stream {sid} stalled {stalls[sid]:g} s at the move and recovered"
    text += share_note
    return {
        "label": move["label"],
        "anchors": move["anchors"],
        "low_share_streams": low_share,
        "min_stream_gbps": min_stream_gbps,
        "window_aggregate_gbps": window_aggregate_gbps,
        "windows": [list(w) for w in move["windows"]],
        "stalled_streams": stalled,
        "stall_sec": stalls,
        "aggregate_zero_intervals": aggregate_zero,
        "zero_stream_intervals": zero_count,
        "verdict": verdict,
        "text": text,
    }


def _extract_start_ms(start_obj):
    """#19168: return the client's test-start timestamp in milliseconds since
    Unix epoch from start.timestamp (timemillisecs, falling back to timesecs),
    or None when absent or malformed."""
    if not isinstance(start_obj, dict):
        return None
    ts_obj = start_obj.get("timestamp")
    if not isinstance(ts_obj, dict):
        return None
    raw_ms = ts_obj.get("timemillisecs")
    if raw_ms is not None and not isinstance(raw_ms, bool):
        try:
            ms = float(raw_ms)
        except (TypeError, ValueError, OverflowError):
            ms = None
        if ms is not None and math.isfinite(ms):
            return ms
    raw_sec = ts_obj.get("timesecs")
    if raw_sec is not None and not isinstance(raw_sec, bool):
        try:
            sec = float(raw_sec)
        except (TypeError, ValueError, OverflowError):
            sec = None
        if sec is not None and math.isfinite(sec):
            ms = sec * 1000.0
            if math.isfinite(ms):
                return ms
    return None


def _wall_start_utc(start_ms, offset_sec):
    """#19168: format client test-start timestamp + per-stream interval offset
    as ISO-8601 UTC with millisecond precision, or "" when unavailable/invalid."""
    if start_ms is None:
        return ""
    try:
        epoch_sec = float(start_ms) / 1000.0 + float(offset_sec)
        if not math.isfinite(epoch_sec):
            return ""
        return (
            datetime.datetime.fromtimestamp(epoch_sec, datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%f"
            )[:-3]
            + "Z"
        )
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def summarize(path, args):
    transition_mode = bool(args.event_sec or args.planned_move)
    summary = {
        "path": str(path),
        "ok": False,
        "error": "",
        "format": "",
        "protocol": "",
        "completed": False,
        "observed_end_sec": 0.0,
        "avg_gbps": 0.0,
        "retransmits": 0,
        "udp_loss_percent": 0.0,
        "udp_jitter_ms": 0.0,
        "interval_gbps": [],
        "peak_gbps": 0.0,
        "peak_interval_index": -1,
        "tail_gbps": [],
        "tail_median_gbps": 0.0,
        "tail_min_gbps": 0.0,
        "tail_peak_ratio": 0.0,
        "zero_gbps_threshold": float(args.zero_gbps),
        "zero_intervals_total": 0,
        "stream_zero_intervals_total": 0,
        "stream_zero_intervals_outside_events_total": 0,
        "stream_zero_intervals_outside_events": [],
        "zero_streams_outside_events_total": 0,
        "zero_streams_total": 0,
        "planned_moves": [],
        "planned_move_cost_total": 0,
        "planned_move_fail_total": 0,
        "planned_move_zero_intervals_total": 0,
        ("zero_intervals_after_activity" if transition_mode else "zero_intervals_after_peak"): 0,
        ("stalled_intervals_after_activity" if transition_mode else "stalled_intervals_after_peak"): 0,
        "collapse_detected": False,
        "collapse_reason": "",
    }
    try:
        payload = load_iperf_payload(path)
    except Exception as exc:
        summary["error"] = f"failed to parse iperf JSON: {exc}"
        return summary

    summary["format"] = payload["format"]
    data = payload["data"]
    if payload["format"] == "json" and data.get("error"):
        summary["error"] = str(data["error"])
        return summary

    intervals, end = collect_intervals(payload)
    client_error = stream_client_error(payload)
    summary["client_error"] = client_error
    # An interrupted client's `end` block is a local stub, not a completion.
    summary["completed"] = bool(end) and not client_error
    start_obj = {}
    if payload["format"] == "json":
        raw_start = data.get("start") if isinstance(data, dict) else None
        start_obj = raw_start if isinstance(raw_start, dict) else {}
    elif payload["format"] == "json-stream":
        raw_start = next(
            (event.get("data") for event in data if isinstance(event, dict) and event.get("event") == "start"),
            None,
        )
        start_obj = raw_start if isinstance(raw_start, dict) else {}
    raw_test_start = start_obj.get("test_start")
    test_start = raw_test_start if isinstance(raw_test_start, dict) else {}
    summary["protocol"] = str(test_start.get("protocol") or "").upper()
    start_ms = _extract_start_ms(start_obj)
    sum_sent = end.get("sum_sent") or end.get("sum") or {}
    sum_received = end.get("sum_received") or {}
    throughput_summary = end_throughput_summary(end)
    summary["avg_gbps"] = float(throughput_summary.get("bits_per_second") or 0.0) / 1e9
    summary["avg_source"] = "end" if throughput_summary else "none"
    summary["retransmits"] = int(sum_sent.get("retransmits") or 0)
    # Use `is not None` instead of `or` chaining — 0.0 is a valid value
    # that `or` would treat as falsy, falling through to the wrong source.
    def _first_defined(*sources):
        for v in sources:
            if v is not None:
                return float(v)
        return 0.0

    summary["udp_loss_percent"] = _first_defined(
        sum_received.get("lost_percent"),
        sum_sent.get("lost_percent"),
        end.get("sum", {}).get("lost_percent"),
    )
    summary["udp_jitter_ms"] = _first_defined(
        sum_received.get("jitter_ms"),
        sum_sent.get("jitter_ms"),
        end.get("sum", {}).get("jitter_ms"),
    )

    full_intervals = []
    observed_end = 0.0
    normalized_intervals = []
    if payload["format"] == "json":
        normalized_intervals = list(data.get("intervals", []))
    else:
        normalized_intervals = [
            (event.get("data") or {}) for event in payload["data"] if event.get("event") == "interval"
        ]
    # An interrupted client closes with one report covering the time it spent
    # hung before the signal, after the configured duration. Every stream reads
    # zero in it, so counting it would add a phantom zero interval and mark
    # every stream as affected. Drop only intervals that END past the
    # configured duration, and only when the client was interrupted.
    configured_duration = float(test_start.get("duration") or 0.0)
    summary["post_duration_intervals_excluded"] = 0
    if client_error and configured_duration > 0 and len(normalized_intervals) == len(intervals):
        limit = configured_duration + POST_DURATION_SLACK_SEC
        kept = [
            (parsed, raw)
            for parsed, raw in zip(intervals, normalized_intervals)
            if parsed[2] <= limit
        ]
        summary["post_duration_intervals_excluded"] = len(intervals) - len(kept)
        intervals = [parsed for parsed, _ in kept]
        normalized_intervals = [raw for _, raw in kept]
    # EXCUSED windows (--event-sec): transitions whose outage is by design,
    # i.e. the crash: in the lab peer-loss detection takes about 0.8-1.05 s
    # from the crash when the #18570 probe goes unanswered (about 1.2 s more
    # for a peer without ack support), then activation 0.34-0.44 s. Their
    # zero intervals are not counted anywhere.
    exclude_windows = merge_windows(
        (float(event_sec), float(event_sec) + args.event_window_sec)
        for event_sec in args.event_sec
    )
    # PLANNED moves (--planned-move): moves the harness itself makes, with
    # sessions already on both nodes, so every lost packet is a transition
    # cost (#18617 review, matrix H10/H11). Their zero intervals are NOT
    # excused: each move is scored PASS/COST/FAIL below, and they are kept out
    # of the "outside" counter only so they are not counted twice.
    planned = [parse_planned_move(spec, args.event_window_sec) for spec in args.planned_move]

    def is_full(start, end_s):
        return end_s - start >= args.min_full_interval_sec - 1e-9

    def inside(windows, start, end_s):
        # Only a full-length interval lying wholly inside one window counts
        # as inside. Partial/straddling intervals stay counted outside: the
        # calibration issue requires "count only full intervals" outside
        # [T, T+3], so an interval that is not fully inside the window is
        # not fully explained by the transition.
        if not is_full(start, end_s):
            return False
        return any(start >= lo - 1e-9 and end_s <= hi + 1e-9 for lo, hi in windows)

    def fully_excluded(start, end_s):
        return inside(exclude_windows, start, end_s) or any(
            inside(move["windows"], start, end_s) for move in planned
        )

    # #18692 RESUME windows (--resume-event-sec): the crash stream cell scores
    # a later resume as a COST; those zeros are not an "outside" outage.
    # Excusal uses only streams carrying data in the five full seconds before
    # the event, exactly the set the crash cell judges (#18708).
    default_uncertainty = float(getattr(args, "resume_event_uncertainty", 0.0))
    if not math.isfinite(default_uncertainty) or default_uncertainty < 0.0:
        raise SystemExit(
            f"--resume-event-uncertainty {default_uncertainty!r}: must be finite and >= 0"
        )
    resume_events = [
        parse_resume_event(spec, default_uncertainty)
        for spec in args.resume_event_sec
    ]
    # Match the crash cell's judged set: only streams carrying data in a full
    # interval whose start is in [event-5, event) are eligible for resume-zero
    # excusal. A stream already stalled before that window is not judged by the
    # crash cell, even if it resumes later (#18708).
    # #19188: align resume_first_data_start with anchor.latest (T + U, matching
    # iperf3_sum_parse.py:642, 833) so pre-crash bytes in [T, T+U) cannot mark
    # a stream as already resumed, and with is_zero (bps > args.zero_gbps * 1e9)
    # so a low/zero recovery interval cannot terminate its own resume excusal.
    resume_pre_streams = [set() for _ in resume_events]
    resume_first_data_start = [{} for _ in resume_events]
    zero_bps = args.zero_gbps * 1e9
    last_data_start = {}
    for interval in normalized_intervals:
        _, interval_start, interval_end = interval_bps(interval)
        for stream in interval.get("streams", []):
            stream_id = str(stream.get("socket") or stream.get("id") or "?")
            raw_start = stream.get("start")
            raw_end = stream.get("end")
            stream_start = interval_start if raw_start is None else float(raw_start)
            stream_end = interval_end if raw_end is None else float(raw_end)
            bps = float(stream.get("bits_per_second") or 0.0)
            if bps > zero_bps:
                last_data_start[stream_id] = max(last_data_start.get(stream_id, interval_start), interval_start)
            if 0.5 <= stream_end - stream_start <= 1.5:
                for idx, (event_sec, uncertainty) in enumerate(resume_events):
                    if bps > 0 and event_sec - 5 <= stream_start < event_sec:
                        resume_pre_streams[idx].add(stream_id)
                    if bps > zero_bps and stream_start >= event_sec + uncertainty - 1e-9:
                        prev = resume_first_data_start[idx].get(stream_id)
                        if prev is None or stream_start < prev:
                            resume_first_data_start[idx][stream_id] = stream_start
    # Keep each window paired with its own pre-event set and first post-event
    # > zero_gbps data interval (starting at or after anchor.latest = T + U).
    # Once a stream resumes above zero_gbps, a later pause is not part of that
    # event's resume gap and must remain charged (#18708, #19188).
    resume_window_streams = [
        (
            event_sec,
            event_sec + args.resume_window_sec,
            resume_pre_streams[idx],
            resume_first_data_start[idx],
        )
        for idx, (event_sec, _uncertainty) in enumerate(resume_events)
    ]

    def resume_excused(stream_id, start, end_s):
        return last_data_start.get(stream_id, -1.0) >= end_s - 1e-9 and any(
            stream_id in eligible_streams
            and start < first_data_start.get(stream_id, float("inf"))
            and inside(((lo, hi),), start, end_s)
            for lo, hi, eligible_streams, first_data_start in resume_window_streams
        )

    stream_zero_resume_excused = 0

    stream_zero_total = 0
    stream_zero_outside_total = 0
    stream_zero_outside_events = []
    zero_stream_ids = set()
    zero_stream_ids_outside = set()
    # Per-interval rows for the planned-move scoring: bounds, aggregate rate,
    # and each stream's zero flag.
    rows = []
    for interval in normalized_intervals:
        streams = interval.get("streams", [])
        # Interval bounds from the interval sum when present, else the
        # first/last stream bounds (mirrors interval_bps).
        interval_total, interval_start, interval_end = interval_bps(interval)
        excluded = fully_excluded(interval_start, interval_end)
        zero_by_stream = {}
        stall_by_stream = {}
        rate_by_stream = {}
        for stream in streams:
            stream_id = str(stream.get("socket") or stream.get("id") or "?")
            raw_start = stream.get("start")
            raw_end = stream.get("end")
            stream_start = interval_start if raw_start is None else float(raw_start)
            stream_end = interval_end if raw_end is None else float(raw_end)
            bps = float(stream.get("bits_per_second") or 0.0)
            is_zero = bps <= zero_bps
            zero_by_stream[stream_id] = is_zero
            stall_by_stream[stream_id] = bps < args.planned_stall_gbps * 1e9
            rate_by_stream[stream_id] = bps
            if is_zero:
                stream_zero_total += 1
                zero_stream_ids.add(stream_id)
                if not excluded and resume_excused(stream_id, interval_start, interval_end):
                    stream_zero_resume_excused += 1
                elif not excluded:
                    stream_zero_outside_total += 1
                    zero_stream_ids_outside.add(stream_id)
                    if len(stream_zero_outside_events) < MAX_OUTSIDE_ZERO_EVENTS:
                        stream_zero_outside_events.append(
                            {
                                "stream": stream_id,
                                "start": round(stream_start, 3),
                                "end": round(stream_end, 3),
                                "gbps": round(bps / 1e9, 6),
                                "wall_start_utc": _wall_start_utc(start_ms, stream_start),
                            }
                        )
        rows.append((interval_start, interval_end, interval_total, stall_by_stream, zero_by_stream, rate_by_stream))
    moves_out = [score_planned_move(move, rows, args, inside) for move in planned]
    summary["planned_moves"] = moves_out
    summary["planned_move_cost_total"] = sum(1 for m in moves_out if m["verdict"] == "COST")
    summary["planned_move_fail_total"] = sum(1 for m in moves_out if m["verdict"] == "FAIL")
    summary["planned_move_zero_intervals_total"] = sum(m["zero_stream_intervals"] for m in moves_out)
    full_interval_excluded = []
    for bps, start, end_s in intervals:
        observed_end = max(observed_end, end_s)
        duration = end_s - start
        if duration >= args.min_full_interval_sec:
            full_intervals.append(bps / 1e9)
            # #19021: reuse the per-stream full-window exclusion for
            # transition-mode aggregate tail and post-activity scans.
            # Reported peak fields remain raw for diagnostics.
            full_interval_excluded.append(fully_excluded(start, end_s))
    if client_error or not end:
        # An interrupted client's stub has zero sum_received and a sum_sent
        # diluted by the hung time. A client killed outright (SIGKILL after the
        # TERM grace) leaves no end block at all. Either way, the measured
        # intervals are the only honest rate.
        measured_seconds = sum(max(0.0, end_s - start) for _, start, end_s in intervals)
        if measured_seconds > 0:
            summary["avg_gbps"] = (
                sum(bps * max(0.0, end_s - start) for bps, start, end_s in intervals)
                / measured_seconds
                / 1e9
            )
            summary["avg_source"] = "intervals"
    if end and not client_error:
        observed_end = max(
            observed_end,
            float((throughput_summary.get("end") or sum_sent.get("end") or 0.0)),
        )
    summary["observed_end_sec"] = observed_end
    summary["stream_zero_intervals_total"] = stream_zero_total
    summary["stream_zero_intervals_outside_events_total"] = stream_zero_outside_total
    summary["stream_zero_intervals_outside_events"] = stream_zero_outside_events
    summary["stream_zero_intervals_resume_excused_total"] = stream_zero_resume_excused
    summary["zero_streams_outside_events_total"] = len(zero_stream_ids_outside)
    summary["zero_streams_total"] = len(zero_stream_ids)
    summary["zero_intervals_total"] = (
        sum(1 for value in full_intervals if value <= args.zero_gbps) + stream_zero_total
    )

    summary["interval_gbps"] = full_intervals
    if not full_intervals:
        summary["ok"] = True
        return summary

    # Preserve the original aggregate metrics and verdict byte-for-byte when
    # neither --event-sec nor --planned-move is supplied.
    if not transition_mode:
        peak_gbps = max(full_intervals)
        peak_index = full_intervals.index(peak_gbps)
        tail = (
            full_intervals[-args.tail_window:]
            if len(full_intervals) >= args.tail_window
            else list(full_intervals)
        )
        tail_median = statistics.median(tail)
        tail_min = min(tail)
        after_peak = full_intervals[peak_index + 1 :]
        zero_after_peak = sum(1 for value in after_peak if value <= args.zero_gbps)
        stalled_after_peak = sum(1 for value in after_peak if value <= args.stall_gbps)
        tail_peak_ratio = tail_median / peak_gbps if peak_gbps > 0 else 0.0

        summary.update(
            {
                "ok": True,
                "peak_gbps": peak_gbps,
                "peak_interval_index": peak_index,
                "tail_gbps": tail,
                "tail_median_gbps": tail_median,
                "tail_min_gbps": tail_min,
                "tail_peak_ratio": tail_peak_ratio,
                "zero_intervals_after_peak": zero_after_peak,
                "stalled_intervals_after_peak": stalled_after_peak,
            }
        )

        if peak_gbps >= args.min_peak_gbps:
            reasons = []
            if zero_after_peak > 0:
                reasons.append(f"{zero_after_peak} zero interval(s) after peak")
            if len(after_peak) >= 2 and stalled_after_peak >= 2:
                reasons.append(f"{stalled_after_peak} stalled interval(s) after peak")
            if tail_peak_ratio < args.min_tail_ratio:
                reasons.append(
                    f"tail/peak ratio {tail_peak_ratio:.3f} below {args.min_tail_ratio:.3f}"
                )
            if reasons:
                summary["collapse_detected"] = True
                summary["collapse_reason"] = "; ".join(reasons)
        return summary

    peak_gbps = max(full_intervals)
    peak_index = full_intervals.index(peak_gbps)
    summary.update(
        {
            "ok": True,
            "peak_gbps": peak_gbps,
            "peak_interval_index": peak_index,
        }
    )
    tail_intervals = [
        value
        for value, excluded in zip(full_intervals, full_interval_excluded)
        if not excluded
    ]
    if not tail_intervals:
        return summary
    eligible_peak_gbps = max(tail_intervals)
    tail = (
        tail_intervals[-args.tail_window:]
        if len(tail_intervals) >= args.tail_window
        else list(tail_intervals)
    )
    tail_median = statistics.median(tail)
    tail_min = min(tail)

    demonstrated = False
    post_activity_intervals = 0
    zero_after_activity = 0
    stalled_after_activity = 0
    for value, excluded in zip(full_intervals, full_interval_excluded):
        if excluded:
            continue
        if value > args.stall_gbps:
            if demonstrated:
                post_activity_intervals += 1
            else:
                demonstrated = True
            continue
        if demonstrated:
            post_activity_intervals += 1
            if value <= args.zero_gbps:
                zero_after_activity += 1
            if value <= args.stall_gbps:
                stalled_after_activity += 1
    tail_peak_ratio = tail_median / eligible_peak_gbps if eligible_peak_gbps > 0 else 0.0

    summary.update(
        {
            "tail_gbps": tail,
            "tail_median_gbps": tail_median,
            "tail_min_gbps": tail_min,
            "tail_peak_ratio": tail_peak_ratio,
            "zero_intervals_after_activity": zero_after_activity,
            "stalled_intervals_after_activity": stalled_after_activity,
        }
    )

    reasons = []
    if zero_after_activity > 0:
        reasons.append(
            f"{zero_after_activity} zero interval(s) after demonstrated throughput"
        )
    if eligible_peak_gbps >= args.min_peak_gbps:
        if post_activity_intervals >= 2 and stalled_after_activity >= 2:
            reasons.append(
                f"{stalled_after_activity} stalled interval(s) after demonstrated throughput"
            )
        if tail_peak_ratio < args.min_tail_ratio:
            reasons.append(
                f"tail/peak ratio {tail_peak_ratio:.3f} below {args.min_tail_ratio:.3f}"
            )
    if reasons:
        summary["collapse_detected"] = True
        summary["collapse_reason"] = "; ".join(reasons)

    return summary


def main():
    parser = argparse.ArgumentParser(
        description="Summarize and flag iperf3 JSON interval collapse.",
        epilog=TRANSITION_COLLAPSE_POLICY,
    )
    parser.add_argument("json_path", help="Path to an iperf3 -J output file")
    parser.add_argument("--tail-window", type=int, default=2)
    parser.add_argument("--min-full-interval-sec", type=float, default=0.95)
    parser.add_argument("--min-peak-gbps", type=float, default=2.0)
    parser.add_argument("--min-tail-ratio", type=float, default=0.35)
    parser.add_argument("--zero-gbps", type=float, default=0.05)
    parser.add_argument("--stall-gbps", type=float, default=0.25)
    parser.add_argument(
        "--event-sec",
        type=float,
        action="append",
        default=[],
        help="transition instant (seconds from iperf start); may repeat. "
        "Full intervals wholly inside [T, T+--event-window-sec] are excluded "
        "from stream_zero_intervals_outside_events_total and aggregate collapse scans.",
    )
    parser.add_argument(
        "--planned-move",
        action="append",
        default=[],
        metavar="LABEL=T1[,T2...]",
        help="a move the harness itself makes, anchored at each instant given "
        "(the request and the observed landing); may repeat. Its zero intervals "
        "are scored PASS/COST/FAIL in planned_moves, not excused from that score; "
        "its windows are excluded from stream_zero_intervals_outside_events_total "
        "and aggregate collapse scans.",
    )
    parser.add_argument(
        "--planned-stall-gbps",
        type=float,
        default=0.001,
        help="a stream under this rate in a planned move's interval is STALLED "
        "(H11's 1 Mbit/s stall threshold); --zero-gbps (0.05) stays the "
        "zero-interval definition of the other counters",
    )
    parser.add_argument(
        "--planned-max-stall-sec",
        type=float,
        default=10.0,
        help="longest single-stream stall a planned move may cost before it "
        "FAILs (H11's SOAK_MAX_COST_STALL_MS, 10 s)",
    )
    parser.add_argument(
        "--event-window-sec",
        type=float,
        default=3.0,
        help="width of each transition exclusion window (default 3s; #12618)",
    )
    parser.add_argument(
        "--resume-event-sec",
        action="append",
        default=[],
        metavar="T[,U]",
        help="#18692/#19188: a crash instant whose per-stream cell scores a late resume as "
        "a COST; may repeat. Accepts T or T,U where U is anchor uncertainty in seconds "
        "(default --resume-event-uncertainty, 0). Full zero/low (<= --zero-gbps) intervals "
        "in [T, T+--resume-window-sec] are excluded from "
        "stream_zero_intervals_outside_events_total only for a pre-event carrier whose "
        "zero/low interval precedes its first > --zero-gbps interval starting at or after "
        "anchor.latest = T + U.",
    )
    parser.add_argument(
        "--resume-event-uncertainty",
        type=float,
        default=0.0,
        help="default anchor uncertainty U (seconds, >= 0) for --resume-event-sec entries "
        "without an explicit ',U' suffix (default 0.0; #19188)",
    )
    parser.add_argument(
        "--resume-window-sec",
        type=float,
        default=10.0,
        help="the stream cell's FAIL line, the width of each --resume-event-sec "
        "window (default 10 s)",
    )
    args = parser.parse_args()

    summary = summarize(Path(args.json_path), args)
    json.dump(summary, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
