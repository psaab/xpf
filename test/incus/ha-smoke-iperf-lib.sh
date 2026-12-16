#!/usr/bin/env bash
# Shared JSON-stream client verdicts for multi-transition HA smoke tests.

HA_SMOKE_IPERF_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/failover-client-lib.sh
source "${HA_SMOKE_IPERF_LIB_DIR}/failover-client-lib.sh"
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${HA_SMOKE_IPERF_LIB_DIR}/ha-assurance-lib.sh"
# shellcheck source=test/incus/iperf-throughput-lib.sh
source "${HA_SMOKE_IPERF_LIB_DIR}/iperf-throughput-lib.sh"

# ha_smoke_wall_now: sample wall clock on CLUSTER_LAN_HOST so transition epoch
# brackets share iperf3's own clock (start.timestamp.timemillisecs) with zero
# cross-host skew (#19400, #20154).
ha_smoke_wall_now() {
	local now=""
	if [[ -n "${CLUSTER_LAN_HOST:-}" ]]; then
		now=$(incus exec "$CLUSTER_LAN_HOST" -- date +%s.%N 2>/dev/null || true)
	fi
	if [[ "$now" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
		printf '%s\n' "$now"
		return 0
	fi
	now=$(date +%s.%N 2>/dev/null || true)
	if [[ "$now" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
		printf '%s\n' "$now"
	else
		date +%s
	fi
}

# _ha_smoke_epoch_to_rel <local-jsonl> <epoch> [fallback]: convert a LAN-host
# wall-clock epoch to seconds relative to the JSONL start.timestamp.
_ha_smoke_epoch_to_rel() {
	python3 - "$1" "$2" "${3:-}" <<'PY'
import json, sys
path, ep_s, fb = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    ep = float(ep_s)
except ValueError:
    print(fb)
    raise SystemExit(0)
start_epoch = None
try:
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ev = json.loads(line)
            if ev.get("event") == "start":
                ts = ev.get("data", {}).get("timestamp", {})
                if isinstance(ts.get("timemillisecs"), (int, float)):
                    start_epoch = float(ts["timemillisecs"]) / 1000.0
                elif isinstance(ts.get("timesecs"), (int, float)):
                    start_epoch = float(ts["timesecs"])
                break
except Exception:
    pass
if start_epoch is None:
    print(fb)
else:
    print(f"{max(0.0, ep - start_epoch):.3f}")
PY
}

# ha_smoke_iperf_verdicts <remote-log> <duration> <streams> <min-gbps> <event-1-sec> <event-2-sec>
# Capture the tracked client's JSON stream once, then emit one anchored
# throughput cell, one collapse cell, one whole-run interval verdict, and one
# stream verdict per recorded transition. Each output line starts with PASS,
# COST, VOID, or FAIL for the caller's result-cell adapter.
#
# #20154: when HA_SMOKE_TRANSITION_POLICY is set (`crash` for double-failover
# and chained-crash; `planned` for active-active), transitions are judged with
# wall-clock-bracketed same-clock anchors (HA_SMOKE_EVENT{1,2}_EPOCH_{BEFORE,AFTER})
# and --straggler-cost (3s COST / 10s FAIL + --resume-event-sec for crashes;
# explicit --planned-move scoring for planned moves) instead of the retired
# integer [T+1, T+3] crash oracle.
# shellcheck disable=SC2154 # ha_metrics_gate assignments are materialized by eval below.
ha_smoke_iperf_verdicts() {
	if [[ $# -ne 6 ]]; then
		printf 'FAIL iperf3 oracle: expected a log, duration, stream count, floor, and exactly two transition times\n'
		return 0
	fi

	local remote_log="$1" duration="$2" streams="$3" min_gbps="$4"
	local work_dir local_log metrics_file producer gate_output gate_error
	local capture_error metrics_error verdict reason event_number stream_zero_budget
	local oracle_output oracle_error line status message
	local policy="${HA_SMOKE_TRANSITION_POLICY:-}"
	local clock_off="${HA_SMOKE_CLIENT_CLOCK_OFFSET:-0}"
	local clock_rtt="${HA_SMOKE_CLIENT_CLOCK_RTT:-0.05}"
	local -a oracle_lines=()
	local -a events=("$5" "$6")
	local -a ep_before=("${HA_SMOKE_EVENT1_EPOCH_BEFORE:-}" "${HA_SMOKE_EVENT2_EPOCH_BEFORE:-}")
	local -a ep_after=("${HA_SMOKE_EVENT1_EPOCH_AFTER:-}" "${HA_SMOKE_EVENT2_EPOCH_AFTER:-}")
	local -a prod_args=()
	local -a t_interval_lines=()
	local -a t_stream_lines=()
	local -a t_anchor_at=("" "")
	local -a t_anchor_unc=("" "")
	local -a parse_args=()

	work_dir=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/ha-smoke-iperf.XXXXXX") || {
		printf 'FAIL iperf3 throughput: cannot create temporary metrics directory\n'
		printf 'FAIL iperf3 interval collapse: cannot create temporary metrics directory\n'
		printf 'FAIL iperf3 completion: cannot create temporary metrics directory\n'
		printf 'FAIL iperf3 intervals: cannot create temporary metrics directory\n'
		printf 'FAIL iperf3 transition 1 streams: cannot create temporary metrics directory\n'
		printf 'FAIL iperf3 transition 2 streams: cannot create temporary metrics directory\n'
		return 0
	}
	local_log="${work_dir}/iperf.jsonl"
	metrics_file="${work_dir}/metrics.json"
	gate_error="${work_dir}/gate.err"
	oracle_error="${work_dir}/oracle.err"
	producer="${HA_SMOKE_IPERF_LIB_DIR}/../../scripts/iperf-json-metrics.py"

	if ! failover_wait_main_iperf_result "$remote_log" "$duration"; then
		:
	fi

	capture_error=""
	if ! incus exec "$CLUSTER_LAN_HOST" -- cat "$remote_log" >"$local_log" 2>"${work_dir}/capture.err"; then
		capture_error=$(tail -n 1 "${work_dir}/capture.err")
		[[ -n "$capture_error" ]] || capture_error="remote iperf3 log capture failed"
		: >"$local_log"
	fi

	# Run per-transition oracle first so crash-mode resolved anchors feed the
	# metrics producer's --event-sec and --resume-event-sec windows (#19206, #20154).
	for event_number in 1 2; do
		local idx=$((event_number - 1))
		: >"$oracle_error"
		parse_args=(--failover-check --json-stream --streams "$streams"
			--min-throughput-gbps "$min_gbps" --crash-at "${events[$((event_number - 1))]}")
		if [[ "$policy" == crash || "$policy" == planned ]]; then
			parse_args+=(--straggler-cost --emit-metrics)
			if [[ -n "${ep_before[$idx]}" ]]; then
				parse_args+=(--crash-epoch "${ep_before[$idx]}"
					--client-clock-offset "$clock_off"
					--client-clock-rtt "$clock_rtt")
				if [[ -n "${ep_after[$idx]}" ]]; then
					parse_args+=(--crash-epoch-after "${ep_after[$idx]}")
				fi
			fi
		fi
		oracle_lines=()
		if oracle_output=$(python3 "${HA_SMOKE_IPERF_LIB_DIR}/iperf3_sum_parse.py" \
			"${parse_args[@]}" <"$local_log" 2>"$oracle_error"); then
			while IFS= read -r line; do
				[[ -n "$line" ]] || continue
				case "$line" in
				METRIC\ crash_at_s=*)
					t_anchor_at[$idx]="${line#METRIC crash_at_s=}"
					;;
				METRIC\ crash_anchor_uncertainty_s=*)
					t_anchor_unc[$idx]="${line#METRIC crash_anchor_uncertainty_s=}"
					;;
				METRIC\ *) ;;
				*) oracle_lines+=("$line") ;;
				esac
			done <<<"$oracle_output"
		fi

		if (( ${#oracle_lines[@]} != 2 )); then
			message=$(tail -n 1 "$oracle_error")
			[[ -n "$message" ]] || message="failover oracle did not return both verdicts"
			t_interval_lines[$idx]="FAIL ${message}"
			t_stream_lines[$idx]="FAIL ${message}"
		else
			t_interval_lines[$idx]="${oracle_lines[0]}"
			t_stream_lines[$idx]="${oracle_lines[1]}"
		fi
	done

	if [[ "$policy" == crash ]]; then
		local ev_sec unc_val
		for event_number in 1 2; do
			local idx=$((event_number - 1))
			if [[ -n "${t_anchor_at[$idx]}" ]]; then
				unc_val="${t_anchor_unc[$idx]:-0}"
				ev_sec=$(ha_crash_event_sec "${t_anchor_at[$idx]},${unc_val}" "$local_log" "${events[$idx]}")
				prod_args+=(--event-sec "$ev_sec" --resume-event-sec "${t_anchor_at[$idx]},${unc_val}")
			else
				prod_args+=(--event-sec "${events[$idx]}")
			fi
		done
		prod_args+=(--event-window-sec 3)
	elif [[ "$policy" == planned ]]; then
		local p_b p_a p_spec
		for event_number in 1 2; do
			local idx=$((event_number - 1))
			if [[ -n "${ep_before[$idx]}" ]]; then
				p_b=$(_ha_smoke_epoch_to_rel "$local_log" "${ep_before[$idx]}" "${events[$idx]}")
				if [[ -n "${ep_after[$idx]}" ]]; then
					p_a=$(_ha_smoke_epoch_to_rel "$local_log" "${ep_after[$idx]}" "$p_b")
					p_spec="${p_b},${p_a}"
				else
					p_spec="$p_b"
				fi
			else
				p_spec="${events[$idx]}"
			fi
			prod_args+=(--planned-move "transition${event_number}=${p_spec}")
		done
		prod_args+=(--event-window-sec 3)
	else
		prod_args=(--event-sec "${events[0]}" --event-sec "${events[1]}" --event-window-sec 3)
	fi

	metrics_error=""
	if ! python3 "$producer" "$local_log" "${prod_args[@]}" >"$metrics_file" 2>"${work_dir}/producer.err"; then
		metrics_error=$(tail -n 1 "${work_dir}/producer.err")
		[[ -n "$metrics_error" ]] || metrics_error="JSON metrics producer failed"
	fi

	if [[ -z "$capture_error" && -z "$metrics_error" ]] \
		&& gate_output=$(ha_metrics_gate "$metrics_file" 2>"$gate_error"); then
		eval "$gate_output"
		verdict=$(iperf_throughput_json_verdict "$min_gbps" "$avg_gbps" \
			"json-stream avg_gbps from iperf3 metrics; ${full_interval_count} full intervals")
		printf '%s\n' "$verdict"
		stream_zero_budget="${HA_SMOKE_MAX_STREAM_ZERO_INTERVALS:-0}"
		if ha_counter_at_most_verdict "$stream_zero_intervals_outside_events_total" "$stream_zero_budget" \
			"whole-run per-stream zero intervals outside [T, T+3] windows (HA_SMOKE_MAX_STREAM_ZERO_INTERVALS)" 2>"$gate_error"; then
			printf 'PASS iperf3 whole-run per-stream zero intervals outside transition windows (%s, limit %s via HA_SMOKE_MAX_STREAM_ZERO_INTERVALS; %s affected stream(s); %s total)\n' \
				"$stream_zero_intervals_outside_events_total" "$stream_zero_budget" "$zero_streams_outside_events_total" "$stream_zero_intervals_total"
		else
			reason=$(tail -n 1 "$gate_error")
			printf 'FAIL iperf3 whole-run per-stream zero intervals (%s, limit %s via HA_SMOKE_MAX_STREAM_ZERO_INTERVALS; %s affected stream(s); %s total): %s\n' \
				"$stream_zero_intervals_outside_events_total" "$stream_zero_budget" "$zero_streams_outside_events_total" "$stream_zero_intervals_total" "$reason"
		fi
		# #20256: judge collapse_detected identically to test-failover.sh so a
		# post-transition sustained tail collapse cannot pass all three sibling smokes.
		if [[ "$collapse_detected" == true ]]; then
			printf 'FAIL iperf3 interval collapse detected: %s\n' "${collapse_reason:-collapse_detected=true}"
		else
			printf 'PASS iperf3 interval collapse not detected\n'
		fi
		# #20154: explicit planned-move scoring (H11) for planned-move smokes
		# (e.g. test-active-active.sh) rather than inheriting crash-straggler assumptions.
		if [[ "$policy" == planned ]]; then
			local pm_lines pm_line
			if pm_lines=$(python3 - "$metrics_file" <<'PY'
import json, sys
moves = json.load(open(sys.argv[1], encoding="utf-8")).get("planned_moves")
if not isinstance(moves, list) or len(moves) != 2:
    raise SystemExit(2)
for i, m in enumerate(moves, 1):
    v = m.get("verdict", "FAIL")
    r = m.get("text") or m.get("reason") or "planned move verdict missing"
    print(f"{v} iperf3 planned transition {i}: {r}")
PY
			); then
				while IFS= read -r pm_line; do
					[[ -n "$pm_line" ]] && printf '%s\n' "$pm_line"
				done <<<"$pm_lines"
			else
				printf 'FAIL iperf3 planned transition 1: planned-move metrics missing or malformed\n'
				printf 'FAIL iperf3 planned transition 2: planned-move metrics missing or malformed\n'
			fi
		fi
		if [[ "$completed" == true ]]; then
			printf 'PASS iperf3 completed successfully\n'
		elif awk -v observed="$observed_end_sec" -v duration="$duration" -v avg="$avg_gbps" -v min="$min_gbps" \
			'BEGIN { exit !(observed >= duration - 2 && avg >= min) }'; then
			printf 'PASS iperf3 data transfer completed (%.3f Gbps) — JSON duration reached\n' "$avg_gbps"
		else
			printf 'FAIL iperf3 completion: JSON stream ended at %.3fs of %ss without a valid end event\n' \
				"$observed_end_sec" "$duration"
		fi
		# #18543: callers accept only PASS/FAIL, so missing evidence fails closed.
		interrupt_verdict=$(iperf_client_interrupt_verdict "$metrics_file")
		printf '%s\n' "${interrupt_verdict/#VOID /FAIL }"
	else
		reason="$capture_error"
		if [[ -z "$reason" ]]; then
			reason="$metrics_error"
		fi
		if [[ -z "$reason" ]]; then
			reason=$(tail -n 1 "$gate_error")
		fi
		[[ -n "$reason" ]] || reason="JSON-stream metrics were unavailable or invalid"
		printf 'FAIL iperf3 throughput: JSON metrics unavailable: %s\n' "$reason"
		printf 'FAIL iperf3 interval collapse: JSON metrics unavailable: %s\n' "$reason"
		printf 'FAIL iperf3 completion: JSON metrics unavailable: %s\n' "$reason"
		printf 'FAIL iperf3 client interrupt: JSON metrics unavailable: %s\n' "$reason"
	fi

	for event_number in 1 2; do
		local idx=$((event_number - 1))
		if (( event_number == 1 )); then
			line="${t_interval_lines[$idx]}"
			status="${line%% *}"
			message="${line#* }"
			if [[ "$status" != PASS && "$status" != FAIL && "$status" != VOID ]]; then
				status=FAIL
				message="unrecognized failover interval verdict: $line"
			fi
			printf '%s iperf3 intervals: %s\n' "$status" "$message"
		fi
		line="${t_stream_lines[$idx]}"
		status="${line%% *}"
		message="${line#* }"
		if [[ "$status" != PASS && "$status" != COST && "$status" != VOID && "$status" != FAIL ]]; then
			status=FAIL
			message="unrecognized transition stream verdict: $line"
		fi
		printf '%s iperf3 transition %s streams: %s\n' "$status" "$event_number" "$message"
	done

	rm -rf "$work_dir"
}

# ha_crash_streams_log_verdict <local-log> <streams> <min-gbps> <event-sec> [recovery-window-sec] [max-zero-outside] [max-consecutive-low] [event-epoch-before] [event-epoch-after]
#   Pure, fail-closed per-stream survival verdict for a single-transition HA
#   crash/daemon-stop iperf3 capture (#19400). Accepts either `--json-stream`
#   (JSON Lines) or legacy text `iperf3 -P <streams>` interval output, and
#   prints exactly one line: "PASS <message>" or "FAIL <message>".
#
#   Enforces:
#     1. Non-empty, parseable, error-free telemetry (no JSON error events, no
#        text `iperf3: error` lines, strict JSON numbers, no malformed/non-finite
#        text fields, true summaries filtered only by sender/receiver or JSON
#        event=="end", omitted intervals permitted only as a contiguous whole-
#        interval warmup prefix).
#     2. Contiguous non-overlapping intervals (no gaps or overlaps > 0.25s),
#        no stretched (>1.5s) intervals outside the transition window, and
#        duration-accounted consecutive low-rate aggregate outage <=
#        <max-consecutive-low> seconds (default 2s).
#     3. Event anchoring on iperf3's own clock via start.timestamp + wall-clock
#        brackets and bounded data-stop refinement (so pre-crash bytes never
#        satisfy resume and fractional anchors never shrink the window).
#     4. All <streams> streams active in the pre-event baseline [pre_end-5, pre_end).
#     5. Post-recovery coverage (>= 0.5s after transition window), every
#        pre-event stream resumed strictly post-event within the recovery
#        window, every stream ID present in every interval outside [win_lo, win_hi],
#        zero-interval budget outside [win_lo, win_hi] <= <max-zero-outside>
#        (default 0), and latest post-recovery interval has all <streams>
#        streams alive and aggregate rate >= <min-gbps>.
ha_crash_streams_log_verdict() {
	if [[ $# -lt 4 || $# -gt 9 ]]; then
		printf 'FAIL established streams oracle: expected <local-log> <streams> <min-gbps> <event-sec> [recovery-window-sec] [max-zero-outside] [max-consecutive-low] [event-epoch-before] [event-epoch-after]\n'
		return 0
	fi
	local local_log="$1"
	local streams="$2"
	local min_gbps="$3"
	local event_sec="$4"
	local recovery_window="${5:-3}"
	local max_zero_outside="${6:-0}"
	local max_consecutive_low="${7:-2}"
	local event_epoch_before="${8:-}"
	local event_epoch_after="${9:-}"

	python3 - "$local_log" "$streams" "$min_gbps" "$event_sec" \
		"$recovery_window" "$max_zero_outside" "$max_consecutive_low" \
		"$event_epoch_before" "$event_epoch_after" <<'PY'
import json
import math
import os
import pathlib
import re
import statistics
import sys

_INTERVAL_RE = re.compile(
    r"^\[\s*(SUM|[0-9]+)\s*\]\s+(\S+)\s+sec\s+"
    r"\S+\s+\S+\s+(\S+)\s+([KMGT]?)bits/sec(.*)$",
    re.IGNORECASE,
)
_BOUNDS_RE = re.compile(r"^([+-]?[^-\s]+)-([+-]?[^-\s]+)$")
_UNIT_MULT = {
    "": 1.0,
    "K": 1e3,
    "M": 1e6,
    "G": 1e9,
    "T": 1e12,
}
_SUMMARY_TAIL_RE = re.compile(r"\b(sender|receiver)\b", re.IGNORECASE)
_OMITTED_TAIL_RE = re.compile(r"\(omitted\)", re.IGNORECASE)
_TEXT_ERROR_RE = re.compile(r"iperf3:\s*(error|interrupt)\b", re.IGNORECASE)
_JITTER_TOL = 0.05
_STOP_SEARCH_SLACK = 2.0
_STOP_EMPTY_FRACTION = 0.05
_STREAMS_STOP_AGG_FRACTION = 0.5


def fail(msg: str) -> None:
    print(f"FAIL {msg}")
    raise SystemExit(0)


def reject_constant(value: str):
    raise ValueError(f"non-standard JSON constant: {value}")


def parse_finite_arg(raw: str, name: str) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{name} is not numeric") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} is not finite")
    return val


def parse_json_number(raw, name: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"{name} is not a JSON number")
    try:
        val = float(raw)
    except OverflowError as exc:
        raise ValueError(f"{name} is out of range") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} is not finite")
    return val


def parse_nonneg_int(raw: str, name: str, minimum: int = 0) -> int:
    if not re.fullmatch(r"[0-9]+", raw):
        fail(f"established streams oracle: {name} '{raw}' is not a valid integer")
    val = int(raw)
    if val < minimum:
        fail(f"established streams oracle: {name} must be >= {minimum}, got {val}")
    return val


def parse_args():
    log_path = pathlib.Path(sys.argv[1])
    expected_streams = parse_nonneg_int(sys.argv[2], "streams", minimum=1)
    try:
        min_gbps = parse_finite_arg(sys.argv[3], "min_gbps")
        event_sec = parse_finite_arg(sys.argv[4], "event_sec")
        recovery_window = parse_finite_arg(sys.argv[5], "recovery_window")
    except ValueError as exc:
        fail(f"established streams oracle: {exc}")
    if min_gbps <= 0.0:
        fail(f"established streams oracle: min_gbps must be > 0, got {min_gbps}")
    if event_sec < 0.0:
        fail(f"established streams oracle: event_sec must be >= 0, got {event_sec}")
    if recovery_window < 1.0:
        fail(f"established streams oracle: recovery_window must be >= 1, got {recovery_window}")
    max_zero_outside = parse_nonneg_int(sys.argv[6], "max_zero_outside", minimum=0)
    max_consecutive_low = parse_nonneg_int(sys.argv[7], "max_consecutive_low", minimum=0)

    raw_before = sys.argv[8].strip() if len(sys.argv) > 8 else ""
    raw_after = sys.argv[9].strip() if len(sys.argv) > 9 else ""
    epoch_before = None
    epoch_after = None
    if raw_before or raw_after:
        if not (raw_before and raw_after):
            fail("established streams oracle: both event_epoch_before and event_epoch_after are required when bracketing")
        try:
            epoch_before = parse_finite_arg(raw_before, "event_epoch_before")
            epoch_after = parse_finite_arg(raw_after, "event_epoch_after")
        except ValueError as exc:
            fail(f"established streams oracle: {exc}")
        if epoch_after < epoch_before:
            fail("established streams oracle: event_epoch_after precedes event_epoch_before")

    return (
        log_path,
        expected_streams,
        min_gbps,
        event_sec,
        recovery_window,
        max_zero_outside,
        max_consecutive_low,
        epoch_before,
        epoch_after,
    )


def _extract_start_epoch(start_data):
    if not isinstance(start_data, dict):
        return None
    ts = start_data.get("timestamp")
    if not isinstance(ts, dict):
        return None
    raw_ms = ts.get("timemillisecs")
    if not isinstance(raw_ms, bool) and isinstance(raw_ms, (int, float)) and raw_ms > 0:
        ms = float(raw_ms)
        if math.isfinite(ms):
            return ms / 1000.0
    raw_sec = ts.get("timesecs")
    if not isinstance(raw_sec, bool) and isinstance(raw_sec, (int, float)) and raw_sec > 0:
        sec = float(raw_sec)
        if math.isfinite(sec):
            return sec
    return None


def parse_json_stream(text: str):
    buckets = []
    start_epoch = None
    seen_measured = False
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line, parse_constant=reject_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            fail(f"corrupt JSON-stream iperf3 log at line {lineno}: {exc}")
        if not isinstance(event, dict):
            fail(f"corrupt JSON-stream iperf3 log at line {lineno}: event is not an object")
        ev_name = event.get("event")
        if not isinstance(ev_name, str) or not ev_name:
            fail(f"corrupt JSON-stream iperf3 log at line {lineno}: missing event name")
        if ev_name == "error":
            detail = str(event.get("data") or "unknown error").strip()
            fail(f"iperf3 reported error event: {detail}")
        if ev_name == "start":
            if start_epoch is None:
                start_epoch = _extract_start_epoch(event.get("data"))
            continue
        if ev_name != "interval":
            continue

        data = event.get("data")
        if not isinstance(data, dict):
            fail(f"corrupt JSON-stream interval at line {lineno}: data is not an object")
        streams_list = data.get("streams")
        if not isinstance(streams_list, list):
            fail(f"corrupt JSON-stream interval at line {lineno}: streams is missing or not a list")

        summary = data.get("sum")
        if "sum" in data and summary is not None and not isinstance(summary, dict):
            fail(f"corrupt JSON-stream interval at line {lineno}: sum is not an object")
        if not streams_list and summary is None:
            fail(f"corrupt JSON-stream interval at line {lineno}: empty interval with no streams and no sum")

        for idx, st in enumerate(streams_list, start=1):
            if not isinstance(st, dict):
                fail(f"corrupt JSON-stream interval at line {lineno}: stream[{idx}] is not an object")

        stream_omitted = [st.get("omitted") is True for st in streams_list]
        sum_omitted = isinstance(summary, dict) and summary.get("omitted") is True
        any_omitted = sum_omitted or any(stream_omitted)
        all_omitted = (not streams_list or all(stream_omitted)) and (summary is None or sum_omitted)
        if any_omitted and not all_omitted:
            fail(f"corrupt JSON-stream interval at line {lineno}: mixed omitted and non-omitted streams/sum")
        if any_omitted:
            if seen_measured:
                fail(f"corrupt JSON-stream interval at line {lineno}: omitted interval appears after measured telemetry began")
            continue
        seen_measured = True

        stream_map = {}
        for idx, st in enumerate(streams_list, start=1):
            sid = st.get("socket", st.get("id"))
            if isinstance(sid, bool) or not isinstance(sid, int):
                fail(f"corrupt JSON-stream interval at line {lineno}: malformed stream id {sid!r}")
            try:
                s_start = parse_json_number(st.get("start"), "stream start")
                s_end = parse_json_number(st.get("end"), "stream end")
                s_bps = parse_json_number(st.get("bits_per_second"), "stream bits_per_second")
            except ValueError as exc:
                fail(f"corrupt JSON-stream interval at line {lineno}: {exc}")
            if s_start < 0.0 or s_end <= s_start or s_bps < 0.0:
                fail(f"corrupt JSON-stream interval at line {lineno}: invalid stream bounds/rate")
            if sid in stream_map:
                fail(f"corrupt JSON-stream interval at line {lineno}: duplicate stream id {sid}")
            stream_map[sid] = (s_start, s_end, s_bps)

        if isinstance(summary, dict):
            try:
                agg_start = parse_json_number(summary.get("start"), "sum start")
                agg_end = parse_json_number(summary.get("end"), "sum end")
                agg_bps = parse_json_number(summary.get("bits_per_second"), "sum bits_per_second")
            except ValueError as exc:
                fail(f"corrupt JSON-stream interval at line {lineno}: {exc}")
            if agg_start < 0.0 or agg_end <= agg_start or agg_bps < 0.0:
                fail(f"corrupt JSON-stream interval at line {lineno}: invalid sum bounds/rate")
        else:
            agg_start = min(v[0] for v in stream_map.values())
            agg_end = max(v[1] for v in stream_map.values())
            agg_bps = sum(v[2] for v in stream_map.values())

        buckets.append((agg_start, agg_end, agg_bps, stream_map))
    return buckets, start_epoch


def parse_text_output(text: str):
    raw_buckets = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if _TEXT_ERROR_RE.search(line):
            fail(f"iperf3 reported error: {line.strip()}")
        match = _INTERVAL_RE.match(line)
        if not match:
            continue
        tail = match.group(5) or ""
        if _SUMMARY_TAIL_RE.search(tail):
            continue
        is_omitted = bool(_OMITTED_TAIL_RE.search(tail))
        who = match.group(1).upper()
        bounds = _BOUNDS_RE.match(match.group(2))
        if not bounds:
            fail(f"corrupt text iperf3 interval at line {lineno}: malformed bounds {match.group(2)!r}")
        try:
            start = parse_finite_arg(bounds.group(1), "interval start")
            end = parse_finite_arg(bounds.group(2), "interval end")
            rate = parse_finite_arg(match.group(3), "interval rate")
        except ValueError as exc:
            fail(f"corrupt text iperf3 interval at line {lineno}: {exc}")
        if start < 0.0 or end <= start or rate < 0.0:
            fail(f"corrupt text iperf3 interval at line {lineno}: invalid bounds/rate ({start}-{end}s, rate={rate})")
        bps = rate * _UNIT_MULT[match.group(4).upper()]

        # Cluster rows of the same reporting interval by proximity (<= 0.2s) so
        # per-stream timestamp jitter across .x5 boundaries never splits a bucket.
        entry = None
        for candidate in reversed(raw_buckets):
            if abs(start - candidate["ref_start"]) <= 0.2 and abs(end - candidate["ref_end"]) <= 0.2:
                entry = candidate
                break
        if entry is None:
            entry = {
                "ref_start": start,
                "ref_end": end,
                "sum": None,
                "streams": {},
                "omitted": [],
            }
            raw_buckets.append(entry)

        entry["omitted"].append(is_omitted)
        if who == "SUM":
            if entry["sum"] is not None:
                fail(f"corrupt text iperf3 log at line {lineno}: duplicate [SUM] line in [{start:.2f}-{end:.2f}s]")
            entry["sum"] = (start, end, bps)
        else:
            sid = int(who)
            if sid in entry["streams"]:
                fail(f"corrupt text iperf3 log at line {lineno}: duplicate stream id {sid} in [{start:.2f}-{end:.2f}s]")
            entry["streams"][sid] = (start, end, bps)

    raw_buckets.sort(key=lambda e: (e["ref_start"], e["ref_end"]))
    buckets = []
    seen_measured = False
    for entry in raw_buckets:
        om_flags = entry["omitted"]
        if any(om_flags) and not all(om_flags):
            fail(
                f"corrupt text iperf3 log: mixed (omitted) and non-omitted rows in "
                f"[{entry['ref_start']:.2f}-{entry['ref_end']:.2f}s]"
            )
        if om_flags and all(om_flags):
            if seen_measured:
                fail(
                    f"corrupt text iperf3 log: (omitted) interval "
                    f"[{entry['ref_start']:.2f}-{entry['ref_end']:.2f}s] appears after measured telemetry began"
                )
            continue
        seen_measured = True
        stream_map = entry["streams"]
        if entry["sum"] is not None:
            agg_start, agg_end, agg_bps = entry["sum"]
        elif stream_map:
            agg_start = min(v[0] for v in stream_map.values())
            agg_end = max(v[1] for v in stream_map.values())
            agg_bps = sum(v[2] for v in stream_map.values())
        else:
            fail("corrupt text iperf3 log: empty interval bucket")
        buckets.append((agg_start, agg_end, agg_bps, stream_map))
    return buckets, None


def find_data_stop(buckets, search_lo: float, search_hi: float, expected_streams: int, zero_bps: float):
    """Locate the crash/stop instant on iperf3's own clock inside [search_lo, search_hi]."""
    # 1. Aggregate-empty signature (interval k holds pre-crash rate, k+1 empties).
    for j in range(1, len(buckets)):
        k = j - 1
        start_k, end_k, bps_k, _ = buckets[k]
        start_j, end_j, bps_j, _ = buckets[j]
        if end_k < search_lo - 0.5 or start_k > search_hi + 0.5:
            continue
        pre = [b[2] for b in buckets if start_k - 5.0 - _JITTER_TOL <= b[0] < start_k - _JITTER_TOL]
        if len(pre) < 2:
            continue
        rate = statistics.mean(pre)
        if rate <= 0.0 or bps_j >= _STOP_EMPTY_FRACTION * rate or bps_k <= _STOP_EMPTY_FRACTION * rate:
            continue
        stop = (
            start_k
            + (end_k - start_k) * min(1.0, bps_k / rate)
            + (end_j - start_j) * (bps_j / rate)
        )
        if search_lo <= stop <= search_hi:
            return stop

    # 2. Partial-group stream stop signature (fast takeover where aggregate never emptied
    #    but dropped below 50% while a group of streams stopped simultaneously).
    need = max(2, (expected_streams + 3) // 4)
    for j in range(1, len(buckets)):
        k = j - 1
        start_k, end_k, _, sm_k = buckets[k]
        _, _, bps_j, sm_j = buckets[j]
        if end_k < search_lo - 0.5 or start_k > search_hi + 0.5:
            continue
        agg_pre = [b[2] for b in buckets if start_k - 5.0 - _JITTER_TOL <= b[0] < start_k - _JITTER_TOL]
        if len(agg_pre) < 2:
            continue
        agg_rate = statistics.mean(agg_pre)
        if agg_rate <= 0.0 or bps_j >= _STREAMS_STOP_AGG_FRACTION * agg_rate:
            continue
        fractions = []
        for sid, (_, _, s_bps_k) in sm_k.items():
            if s_bps_k <= zero_bps:
                continue
            s_next = sm_j.get(sid)
            if s_next is None or s_next[2] > zero_bps:
                continue
            s_pre = [
                b[3][sid][2]
                for b in buckets
                if start_k - 5.0 - _JITTER_TOL <= b[0] < start_k - _JITTER_TOL and sid in b[3]
            ]
            if len(s_pre) < 2:
                continue
            s_rate = statistics.mean(s_pre)
            if s_rate > 0.0:
                fractions.append((end_k - start_k) * min(1.0, s_bps_k / s_rate))
        if len(fractions) >= need:
            stop = start_k + statistics.median(fractions)
            if search_lo <= stop <= search_hi:
                return stop
    return None


def main() -> None:
    (
        log_path,
        expected_streams,
        min_gbps,
        event_sec,
        recovery_window,
        max_zero_outside,
        max_consecutive_low,
        epoch_before,
        epoch_after,
    ) = parse_args()

    try:
        text = log_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        fail(f"established streams log unreadable ({log_path}): {exc}")

    stripped = text.lstrip()
    if not stripped:
        fail("established streams log is empty")

    if stripped[0] == "{":
        buckets, start_epoch = parse_json_stream(text)
    else:
        buckets, start_epoch = parse_text_output(text)

    buckets.sort(key=lambda b: (b[0], b[1]))
    if not buckets:
        fail("no interval measurements in iperf3 log")

    min_bps = min_gbps * 1e9
    zero_bps = min(1_000_000.0, min_bps / max(expected_streams * 4, 1))

    # Resolve nominal bracket on iperf3's interval clock.
    if epoch_before is not None and epoch_after is not None and start_epoch is not None:
        nom_lo = epoch_before - start_epoch
        nom_hi = epoch_after - start_epoch
        if nom_lo < -0.5:
            fail(
                f"event wall-clock bracket precedes iperf3 start timestamp "
                f"(offset {nom_lo:.3f}s)"
            )
        nom_lo = max(0.0, nom_lo)
        nom_hi = max(nom_lo, nom_hi)
    else:
        nom_lo = event_sec
        nom_hi = event_sec

    search_lo = max(0.0, nom_lo - _STOP_SEARCH_SLACK)
    search_hi = nom_hi + _STOP_SEARCH_SLACK
    stop = find_data_stop(buckets, search_lo, search_hi, expected_streams, zero_bps)
    if stop is not None:
        anchor = stop
        stop_found = True
    else:
        anchor = nom_lo
        stop_found = False

    hold = next(
        (b for b in buckets if b[0] - _JITTER_TOL <= anchor < b[1] - _JITTER_TOL),
        None,
    )
    win_lo = hold[0] if hold is not None else anchor
    win_hi = max(
        win_lo + recovery_window,
        (anchor if stop_found else nom_hi) + recovery_window,
    )
    pre_end = hold[0] if hold is not None else anchor
    if stop_found:
        if hold is not None and anchor > hold[0] + _JITTER_TOL:
            resume_lo = hold[1] - _JITTER_TOL
        else:
            resume_lo = anchor - _JITTER_TOL
    else:
        resume_lo = nom_hi + 1.0 - _JITTER_TOL

    reasons = []

    # 1. Contiguous non-overlapping telemetry & duration-accounted outage bound.
    longest_low_sec = 0.0
    streak_sec = 0.0
    prev_end = None
    for start, end, agg_bps, _ in buckets:
        if prev_end is not None:
            if start < prev_end - 0.25:
                reasons.append(
                    f"overlapping or duplicate interval [{start:.2f}-{end:.2f}s] "
                    f"overlaps previous end {prev_end:.2f}s"
                )
                break
            if start - prev_end > 0.25:
                reasons.append(
                    f"missing interval telemetry after {prev_end:.2f}s (gap to {start:.2f}s)"
                )
                break
        dur = end - start
        if agg_bps < min_bps:
            streak_sec += dur
            if streak_sec > longest_low_sec:
                longest_low_sec = streak_sec
        else:
            streak_sec = 0.0
        prev_end = end

    max_low_sec = 0.0 if max_consecutive_low == 0 else float(max_consecutive_low) + _JITTER_TOL
    if longest_low_sec > max_low_sec:
        reasons.append(
            f"aggregate outage lasted {longest_low_sec:.2f}s below "
            f"{min_gbps:g} Gbps (limit {max_consecutive_low}s)"
        )

    # 2. Pre-event baseline [pre_end-5, pre_end): all expected_streams established.
    before_streams = {
        sid
        for start, _, _, stream_map in buckets
        if pre_end - 5.0 - _JITTER_TOL <= start < pre_end - _JITTER_TOL
        for sid, (_, _, bps) in stream_map.items()
        if bps > zero_bps
    }
    if len(before_streams) != expected_streams:
        observed = ", ".join(map(str, sorted(before_streams))) or "none"
        reasons.append(
            f"expected {expected_streams} active streams before event at {anchor:.2f}s, "
            f"observed {len(before_streams)} ({observed})"
        )

    judged_streams = before_streams if len(before_streams) == expected_streams else {
        sid for _, _, _, sm in buckets for sid in sm
    }

    # 3. Post-recovery coverage: non-empty intervals extending past max(win_hi, nom_hi)
    #    (>= 0.5s total) and starting at or after the upper event bound when no data
    #    stop was observed, so a long stop RPC cannot pass on pre-completion telemetry.
    last_end = max(end for _, end, _, _ in buckets)
    post_end_floor = win_hi if stop_found else max(win_hi, nom_hi)
    post_start_floor = anchor if stop_found else nom_hi
    post_buckets = [
        b for b in buckets
        if b[1] > post_end_floor + _JITTER_TOL and b[0] >= post_start_floor - _JITTER_TOL
    ]
    post_cov = sum(b[1] - b[0] for b in post_buckets)
    if not post_buckets or post_cov < 0.5 - 1e-6:
        reasons.append(
            f"no post-recovery interval coverage after {post_end_floor:.2f}s "
            f"(telemetry ended at {last_end:.2f}s)"
        )

    # 4. Per-stream resume strictly after event: <= recovery_window (3s) is PASS,
    #    (recovery_window, resume_fail_sec] (3-10s RTO straggler band, #18692/#20156)
    #    is COST, and > resume_fail_sec (10s) or never resumed is FAIL.
    try:
        resume_fail_sec = float(os.environ.get("HA_CRASH_RESUME_FAIL_SEC", "10"))
    except ValueError:
        resume_fail_sec = 10.0
    if not math.isfinite(resume_fail_sec) or resume_fail_sec < recovery_window:
        resume_fail_sec = max(10.0, recovery_window)
    fail_hi = max(
        win_lo + resume_fail_sec,
        (anchor if stop_found else nom_hi) + resume_fail_sec,
    )
    straggler_resume_start = {}
    straggler_desc = []
    if judged_streams:
        unresumed = []
        for sid in sorted(judged_streams):
            first_b = next(
                (
                    b for b in buckets
                    if b[0] >= resume_lo
                    and sid in b[3]
                    and b[3][sid][2] > zero_bps
                ),
                None,
            )
            if first_b is None or first_b[0] > fail_hi + _JITTER_TOL:
                unresumed.append(sid)
            elif first_b[0] > win_hi + _JITTER_TOL:
                straggler_resume_start[sid] = first_b[0]
                lat = max(0.0, first_b[0] - anchor)
                straggler_desc.append(f"s{sid} +{lat:.2f}s")
        if unresumed:
            reasons.append(
                f"stream(s) {', '.join(map(str, unresumed))} did not resume within "
                f"{resume_fail_sec:g}s of event at {anchor:.2f}s"
            )

    # 5. Stretched intervals (capped inside [win_lo, win_hi] at max(1.5, max_low_sec)
    #    and outside at 1.5s), stream ID completeness across ALL outside intervals
    #    (pre- and post-event), and zero-interval budget outside [win_lo, win_hi].
    #    For a stream that resumed inside the (recovery_window, resume_fail_sec]
    #    RTO straggler band (#20156), its pre-resume backoff zeros before
    #    straggler_resume_start[sid] are excused; any post-resume or non-straggler
    #    zero interval outside [win_lo, win_hi] still counts and FAILS.
    max_in_window_dur = max(1.5, max_low_sec)
    stretched_in_window = []
    stretched_outside = []
    missing_outside = []
    outside_zero_count = 0
    outside_zero_streams = set()
    for start, end, _, sm in buckets:
        dur = end - start
        in_window = start >= win_lo - _JITTER_TOL and end <= win_hi + _JITTER_TOL
        if in_window:
            if dur > max_in_window_dur:
                stretched_in_window.append(f"[{start:.2f}-{end:.2f}s: {dur:.2f}s]")
            continue
        if dur > 1.5:
            stretched_outside.append(f"[{start:.2f}-{end:.2f}s: {dur:.2f}s]")
        if judged_streams:
            missing_here = sorted(judged_streams - set(sm.keys()))
            if missing_here:
                missing_outside.append(
                    f"[{start:.2f}-{end:.2f}s: missing {', '.join(map(str, missing_here))}]"
                )
        for sid, (_, _, bps) in sm.items():
            if bps <= zero_bps:
                if (
                    sid in straggler_resume_start
                    and start >= win_lo - _JITTER_TOL
                    and end <= straggler_resume_start[sid] + _JITTER_TOL
                ):
                    continue
                outside_zero_count += 1
                outside_zero_streams.add(sid)

    if stretched_in_window:
        sample = "; ".join(stretched_in_window[:3])
        if len(stretched_in_window) > 3:
            sample += f"; +{len(stretched_in_window) - 3} more"
        reasons.append(
            f"stretched interval(s) (>{max_in_window_dur:.2f}s) inside "
            f"[{win_lo:.2f}, {win_hi:.2f}]s: {sample}"
        )
    if stretched_outside:
        sample = "; ".join(stretched_outside[:3])
        if len(stretched_outside) > 3:
            sample += f"; +{len(stretched_outside) - 3} more"
        reasons.append(f"stretched interval(s) (>1.5s) outside [{win_lo:.2f}, {win_hi:.2f}]s: {sample}")
    if missing_outside:
        sample = "; ".join(missing_outside[:3])
        if len(missing_outside) > 3:
            sample += f"; +{len(missing_outside) - 3} more"
        reasons.append(f"missing stream ID(s) outside transition window: {sample}")
    if outside_zero_count > max_zero_outside:
        reasons.append(
            f"{outside_zero_count} per-stream zero/stalled interval(s) outside "
            f"[{win_lo:.2f}, {win_hi:.2f}]s (limit {max_zero_outside}; affected stream(s): "
            f"{', '.join(map(str, sorted(outside_zero_streams)))})"
        )

    # 6. Latest post-recovery interval: all streams alive & aggregate >= min_gbps.
    last_gbps = 0.0
    if post_buckets:
        last_start, last_end_s, last_agg_bps, last_sm = post_buckets[-1]
        last_gbps = last_agg_bps / 1e9
        live_last = sorted(
            sid for sid in judged_streams
            if sid in last_sm and last_sm[sid][2] > zero_bps
        )
        dead_last = sorted(judged_streams - set(live_last))
        if dead_last or len(live_last) != expected_streams:
            reasons.append(
                f"only {len(live_last)}/{expected_streams} streams alive in latest interval "
                f"[{last_start:.2f}-{last_end_s:.2f}s] (dead/missing: "
                f"{', '.join(map(str, dead_last)) or 'none'}; aggregate {last_gbps:.3f} Gbps)"
            )
        if last_gbps < min_gbps:
            reasons.append(
                f"latest interval aggregate {last_gbps:.3f} Gbps below floor {min_gbps:g} Gbps"
            )

    if reasons:
        fail("established streams failed survival check: " + "; ".join(reasons))

    ids_text = ", ".join(map(str, sorted(before_streams)))
    if straggler_desc:
        print(
            f"COST all {expected_streams}/{expected_streams} established streams ({ids_text}) "
            f"survived takeover at {anchor:.2f}s with RTO straggler(s) ({', '.join(straggler_desc)}; "
            f"resumed within {resume_fail_sec:g}s fail bound, >{recovery_window:g}s cost line; "
            f"{outside_zero_count} non-straggler zero interval(s), max outage {longest_low_sec:.2f}s, "
            f"latest {last_gbps:.2f} Gbps >= {min_gbps:g} Gbps)"
        )
    else:
        print(
            f"PASS all {expected_streams}/{expected_streams} established streams ({ids_text}) "
            f"survived takeover at {anchor:.2f}s ({outside_zero_count} zero interval(s) outside "
            f"[{win_lo:.2f}, {win_hi:.2f}]s, limit {max_zero_outside}, max outage {longest_low_sec:.2f}s, "
            f"latest {last_gbps:.2f} Gbps >= {min_gbps:g} Gbps)"
        )


if __name__ == "__main__":
    main()
PY
}

# ha_crash_established_streams_verdict <pidfile> <remote-log> <target> <port> <streams> <min-gbps> <event-sec> [recovery-window-sec] [max-zero-outside] [max-consecutive-low] [event-epoch-before] [event-epoch-after]
#   Tracked-PID liveness + remote JSON-stream/text log capture (with one retry
#   on unterminated live trailing line) + per-stream survival oracle for
#   single-transition crash/daemon-stop phases (#19400).
#   Prints exactly one line: "PASS <message>" or "FAIL <message>".
ha_crash_established_streams_verdict() {
	if [[ $# -lt 7 || $# -gt 12 ]]; then
		printf 'FAIL established streams oracle: expected <pidfile> <remote-log> <target> <port> <streams> <min-gbps> <event-sec> [recovery-window-sec] [max-zero-outside] [max-consecutive-low] [event-epoch-before] [event-epoch-after]\n'
		return 0
	fi
	local pidfile="$1" remote_log="$2" target="$3" port="$4" streams="$5"
	local min_gbps="$6" event_sec="$7"
	local recovery_window="${8:-3}"
	local max_zero_outside="${9:-0}"
	local max_consecutive_low="${10:-2}"
	local event_epoch_before="${11:-}"
	local event_epoch_after="${12:-}"
	local work_dir local_log retry_log capture_err reason diag rc=0

	if ! failover_main_iperf_running "$pidfile" "$target" "$port" "$streams"; then
		diag=$(incus exec "$CLUSTER_LAN_HOST" -- tail -n 5 "$remote_log" 2>/dev/null | tr '\n' ' ' | cut -c1-240 || true)
		if [[ -n "$diag" ]]; then
			printf 'FAIL tracked iperf3 client died across the takeover (pidfile=%s target=%s:%s -P %s; log tail: %s)\n' \
				"$pidfile" "$target" "$port" "$streams" "$diag"
		else
			printf 'FAIL tracked iperf3 client died across the takeover (pidfile=%s target=%s:%s -P %s)\n' \
				"$pidfile" "$target" "$port" "$streams"
		fi
		return 0
	fi

	mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" 2>/dev/null || true
	work_dir=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/ha-crash-iperf.XXXXXX") || {
		printf 'FAIL established streams oracle: cannot create temporary capture directory\n'
		return 0
	}
	local_log="${work_dir}/iperf.log"
	retry_log="${work_dir}/iperf.retry.log"
	capture_err="${work_dir}/capture.err"

	if ! incus exec "$CLUSTER_LAN_HOST" -- cat "$remote_log" >"$local_log" 2>"$capture_err"; then
		reason=$(tail -n 1 "$capture_err")
		[[ -n "$reason" ]] || reason="remote iperf3 log capture failed"
		rm -rf "$work_dir"
		printf 'FAIL established streams oracle: cannot capture %s: %s\n' "$remote_log" "$reason"
		return 0
	fi

	# Retry capture once if a live non-empty capture caught an unterminated
	# trailing line while iperf3 was still flushing. Static truncated files
	# still fail closed inside ha_crash_streams_log_verdict.
	if [[ -s "$local_log" && "$(tail -c 1 "$local_log" | wc -l)" -eq 0 ]]; then
		sleep 0.2
		if incus exec "$CLUSTER_LAN_HOST" -- cat "$remote_log" >"$retry_log" 2>"$capture_err" && [[ -s "$retry_log" ]]; then
			mv "$retry_log" "$local_log"
		fi
	fi

	ha_crash_streams_log_verdict "$local_log" "$streams" "$min_gbps" "$event_sec" \
		"$recovery_window" "$max_zero_outside" "$max_consecutive_low" \
		"$event_epoch_before" "$event_epoch_after" || rc=$?
	rm -rf "$work_dir"
	return "$rc"
}
