#!/usr/bin/env bash
#
# #6897 — parsing and verdict for the iperf3 [SUM] sender throughput cell.
#
# Extracted from test-failover.sh so the decision is HERMETICALLY TESTABLE.
# The bug this exists to prevent was not a wrong number, it was NO CELL AT
# ALL: the old inline block matched only "Gbits", so a sub-Gbit run set the
# throughput to the literal "0" and then matched neither the pass branch nor
# the fail branch. There was no else. The run emitted nothing for that gate
# and still summarised as "0 failed".
#
# That is the failure mode the harness exists to catch, wearing the harness's
# own clothes: iperf3 reports Mbits/sec precisely when throughput has
# collapsed — a real regression, or a CoS-shaped class. Measured: one local
# run summarised "13 passed, 0 failed" where every sibling run reported 14
# cells, with the throughput cell absent rather than failed.
#
# Two rules follow, and both are asserted by iperf-throughput-selftest.sh:
#   1. normalise the UNIT, so a sub-Gbit result is a measurement rather than
#      a hole;
#   2. the verdict is TOTAL — every input class yields exactly one cell,
#      including "no [SUM] line" and "unparseable".

# iperf_sum_rate_gbps <sum_line>
#   Print the [SUM] sender rate in Gbits/sec, or nothing if the line carries
#   no recognisable "<number> <K|M|G>bits/sec" pair.
#
#   iperf3 chooses the unit by magnitude, so all three must be accepted. The
#   rate and its unit are ADJACENT fields, which is what makes this parseable
#   without depending on column positions that differ between iperf3 versions
#   and between the interval and summary lines.
iperf_sum_rate_gbps() {
	local line="$1"
	[[ -n "$line" ]] || return 0
	awk '{
		for (i = 2; i <= NF; i++) {
			if ($i ~ /^[KMG]bits\/sec$/ && $(i-1) ~ /^[0-9]+(\.[0-9]+)?$/) {
				unit = substr($i, 1, 1)
				val = $(i-1) + 0
				if (unit == "G") { printf "%.4f", val }
				else if (unit == "M") { printf "%.4f", val / 1000 }
				else { printf "%.6f", val / 1000000 }
				exit
			}
		}
	}' <<<"$line"
}

# iperf_throughput_verdict <min_gbps> <sum_line>
#   Print exactly one verdict line: "PASS <message>" or "FAIL <message>".
#
#   TOTAL BY CONSTRUCTION — every path prints. That totality is the fix; the
#   normalisation above only decides which branch is taken. A caller must map
#   the verdict onto its own pass/fail counters with a catch-all default, so a
#   future unhandled status still emits a cell.
iperf_throughput_verdict() {
	local min="$1" line="$2" gbps
	if [[ -z "$line" ]]; then
		printf 'FAIL %s\n' "iperf3 throughput: no [SUM] sender line in the iperf3 log — the run produced no measurement at all"
		return 0
	fi
	gbps="$(iperf_sum_rate_gbps "$line")"
	if [[ -z "$gbps" ]]; then
		printf 'FAIL %s\n' "iperf3 throughput unparseable — no '<rate> <K|M|G>bits/sec' pair in the [SUM] sender line: ${line}"
		return 0
	fi
	if awk "BEGIN{exit !($gbps >= $min)}"; then
		printf 'PASS %s\n' "iperf3 throughput: ${gbps} Gbps (>= ${min} Gbps)"
	else
		printf 'FAIL %s\n' "iperf3 throughput too low: ${gbps} Gbps (expected >= ${min} Gbps) — [SUM] line: ${line}"
	fi
}
# iperf_throughput_json_verdict <min_gbps> <avg_gbps> <evidence_note>
#   Verdict a validated JSON-stream average without parsing the source file.
#   Compare the raw scalar against the existing floor; round only its display.
iperf_throughput_json_verdict() {
	local min="$1" avg="$2" note="$3" display
	printf -v display '%.3f' "$avg"
	if awk "BEGIN{exit !($avg >= $min)}"; then
		printf 'PASS iperf3 throughput: %s Gbps (>= %s Gbps) — %s\n' "$display" "$min" "$note"
	else
		printf 'FAIL iperf3 throughput too low: %s Gbps (expected >= %s Gbps) — %s\n' "$display" "$min" "$note"
	fi
}

# iperf_client_interrupt_verdict <metrics_json>
#   #18543: one TOTAL cell for "the client did not exit on its own". A client
#   with a blackholed stream cannot finish its end-of-test exchange, so the
#   harness SIGTERMs it. iperf3-json-metrics.py records the resulting
#   json-stream `error` event as `client_error`, and no longer scores the run
#   as a completed 0.0 Gbps collapse. That old score was a FAIL under the
#   wrong name, and this cell is what keeps the run red. A client killed
#   outright (SIGKILL after the TERM grace) leaves neither an `error` event nor
#   an `end` block, so only a COMPLETED run passes. It reads the producer's
#   fields and does not re-derive the condition from the raw log.
#   Prints exactly one PASS, FAIL or VOID line.
iperf_client_interrupt_verdict() {
	local metrics="$1" detail rc=0
	detail=$(python3 - "$metrics" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        metrics = json.load(handle)
except (OSError, ValueError) as exc:
    print(f"metrics unreadable: {exc}")
    sys.exit(2)
if not isinstance(metrics, dict) or "client_error" not in metrics:
    print("metrics carry no client_error field")
    sys.exit(2)
value = metrics["client_error"]
if not isinstance(value, str):
    print("client_error is malformed")
    sys.exit(2)
completed = metrics.get("completed")
if type(completed) is not bool:
    print("completed is absent or malformed")
    sys.exit(2)
if value:
    print(value)
    sys.exit(1)
sys.exit(0 if completed else 3)
PY
) || rc=$?
	case "$rc" in
	0) printf 'PASS iperf3 client exited on its own (end event, no interrupt)\n' ;;
	1) printf 'FAIL iperf3 client did not exit on its own and was interrupted (%s): its end-of-test exchange never completed — a stuck stream holds it; throughput is the measured-interval mean (#18543)\n' "$detail" ;;
	3) printf 'FAIL iperf3 client left no end event: it was killed outright (SIGKILL after the TERM grace) or had not finished when its log was captured; throughput is the measured-interval mean (#18543)\n' ;;
	*) printf 'VOID iperf3 client interrupt evidence unavailable: %s\n' "${detail:-metrics check failed}" ;;
	esac
}

# ha_crash_event_sec <resume_spec> [iperf_log] [fallback] -- #19206/#20154:
# derive --event-sec from a T[,U] crash anchor while keeping the 3 s excused
# window unwidened. When [iperf_log] is readable, aligns E to the iperf3
# reporting bucket containing T: first half of [s_k, e_k) -> s_k (covers a
# straddling crash bucket even with +/- phase jitter), second half -> s_{k+1}
# (avoids masking a majority pre-crash bucket and preserves full post-crash
# coverage). Without a matching bucket/log, falls back to half-up round(T)
# clamped >= 0; on invalid spec, falls back to [fallback] or ${failover_at_seconds:-}.
ha_crash_event_sec() {
	local spec="${1:-}" log_path="${2:-}" fallback="${3:-${failover_at_seconds:-}}" aligned
	if aligned=$(python3 -c '
import json, math, sys

parts = sys.argv[1].strip().split(",")
if len(parts) > 2 or any(part == "" for part in parts):
    raise SystemExit(1)
t_lo = float(parts[0])
unc = float(parts[1]) if len(parts) == 2 else 0.0
if not math.isfinite(t_lo) or not math.isfinite(unc) or unc < 0.0:
    raise SystemExit(1)

log_path = sys.argv[2] if len(sys.argv) > 2 else ""

def _bounds(iv):
    if not isinstance(iv, dict):
        return None
    try:
        s = iv.get("sum")
        if isinstance(s, dict) and s.get("start") is not None and s.get("end") is not None:
            a, b = float(s["start"]), float(s["end"])
        else:
            st = iv.get("streams")
            if not isinstance(st, list) or not st:
                return None
            a = float(st[0].get("start") or 0.0)
            b = float(st[-1].get("end") or 0.0)
    except (TypeError, ValueError, AttributeError):
        return None
    if math.isfinite(a) and math.isfinite(b) and b > a:
        return (a, b)
    return None

intervals = []
if log_path:
    try:
        with open(log_path, encoding="utf-8") as fh:
            text = fh.read()
        parsed_json = None
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and isinstance(obj.get("intervals"), list):
                parsed_json = obj["intervals"]
        except Exception:
            pass
        if parsed_json is not None:
            for iv in parsed_json:
                b = _bounds(iv)
                if b is not None:
                    intervals.append(b)
        else:
            for raw in text.splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    ev = json.loads(raw)
                except Exception:
                    continue
                if isinstance(ev, dict) and ev.get("event") == "interval":
                    b = _bounds(ev.get("data"))
                    if b is not None:
                        intervals.append(b)
    except Exception:
        intervals = []

chosen = None
if intervals:
    intervals.sort()
    for idx, (s_k, e_k) in enumerate(intervals):
        if s_k <= t_lo < e_k:
            if (t_lo - s_k) < 0.5 * (e_k - s_k):
                chosen = max(0.0, s_k)
            else:
                chosen = max(0.0, intervals[idx + 1][0] if idx + 1 < len(intervals) else e_k)
            break
        if t_lo < s_k:
            if s_k - t_lo <= 1.0:
                chosen = max(0.0, s_k)
            break

if chosen is not None:
    print(repr(chosen))
else:
    print(max(0, int(math.floor(t_lo + 0.5))))
' "$spec" "$log_path" 2>/dev/null) && [[ "$aligned" =~ ^[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$ ]]; then
		printf '%s\n' "$aligned"
	else
		printf '%s\n' "$fallback"
	fi
}
