#!/usr/bin/env bash
# Hermetic self-test for test/incus/test-ha-crash.sh and the per-stream
# survival oracle in test/incus/ha-smoke-iperf-lib.sh (#19400).
#
# Drives:
#   1. ha_crash_streams_log_verdict over JSON-stream and legacy text iperf3 -P 4
#      fixtures (healthy 4/4 survival, 1-of-4 dead stream with aggregate >= 0.5
#      Gbps, 3-of-4 dead streams with 1 active 4 Gbps stream, post-window stall,
#      multi-second outage, missing stream IDs, early exit, trailing summary
#      lines, iperf3 error events, empty/corrupt/non-finite logs, interval gaps,
#      and aggregate below floor).
#   2. ha_crash_established_streams_verdict over mocked incus (tracked PID
#      alive vs early exit/crash vs remote capture error).
#   3. Real test/incus/test-ha-crash.sh end-to-end across Phase 1 (hard-stop)
#      and Phase 2 (daemon-stop) under deterministic fake incus/sleep/date.
#   4. Structural wiring pins on test/incus/test-ha-crash.sh.
#
# Hermetic: no Incus daemon, cluster, network, or real sleep.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/ha-smoke-iperf-lib.sh
source "${SCRIPT_DIR}/ha-smoke-iperf-lib.sh"

PASS=0
FAIL=0

ok()  { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$*"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$*" >&2; }

mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}"
WORK=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/test-ha-crash-selftest.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

# ── Fixture generators ────────────────────────────────────────────────

make_json_fixture() {
	local out="$1" mode="$2" event_sec="${3:-10}"
	python3 - "$out" "$mode" "$event_sec" <<'PY'
import json, pathlib, sys

out = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
t = int(sys.argv[3])
sids = [5, 7, 9, 11]

def write_events(events):
    out.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

def iv(start, end, rates, include_sum=True):
    streams = [
        {"socket": sid, "start": start, "end": end, "bits_per_second": bps}
        for sid, bps in rates
    ]
    data = {"streams": streams}
    if include_sum:
        data["sum"] = {
            "start": start,
            "end": end,
            "bits_per_second": sum(bps for _, bps in rates),
        }
    return {"event": "interval", "data": data}

if mode == "empty":
    out.write_text("", encoding="utf-8")
elif mode == "corrupt_json":
    out.write_text('{"event":"start","data":{}}\n{"event":"interval","data":\n', encoding="utf-8")
elif mode == "nonfinite_json":
    out.write_text(
        '{"event":"interval","data":{"streams":[{"socket":5,"start":0,"end":1,"bits_per_second":NaN}],"sum":{"start":0,"end":1,"bits_per_second":4000000000}}}\n',
        encoding="utf-8",
    )
elif mode == "healthy_dip":
    events = [{"event": "start", "data": {"connected": [{"socket": s} for s in sids]}}]
    for sec in range(25):
        bps = 0 if sec in (t + 1, t + 2) else 4_000_000_000
        events.append(iv(sec, sec + 1, [(s, bps) for s in sids]))
    write_events(events)
elif mode == "healthy_fast":
    events = [{"event": "start", "data": {"connected": [{"socket": s} for s in sids]}}]
    for sec in range(25):
        events.append(iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]))
    write_events(events)
elif mode == "healthy_drift":
    events = [{"event": "start", "data": {"connected": [{"socket": s} for s in sids]}}]
    for sec in range(25):
        s0 = sec + sec * 0.0001
        s1 = (sec + 1) + (sec + 1) * 0.0001
        bps = 0 if sec == t + 2 else 4_000_000_000
        events.append(iv(s0, s1, [(s, bps) for s in sids]))
    write_events(events)
elif mode == "one_dead":
    events = []
    for sec in range(25):
        rates = []
        for s in sids:
            if sec >= t and s == 11:
                rates.append((s, 0))
            elif sec == t + 1:
                rates.append((s, 0))
            else:
                rates.append((s, 4_000_000_000))
        events.append(iv(sec, sec + 1, rates))
    write_events(events)
elif mode == "three_dead":
    events = []
    for sec in range(25):
        rates = []
        for s in sids:
            if sec >= t and s != 5:
                rates.append((s, 0))
            elif sec == t + 1:
                rates.append((s, 0))
            else:
                rates.append((s, 4_000_000_000))
        events.append(iv(sec, sec + 1, rates))
    write_events(events)
elif mode == "late_stall":
    events = []
    for sec in range(25):
        rates = []
        for s in sids:
            if sec == t + 1 or (sec >= t + 6 and s == 9):
                rates.append((s, 0))
            else:
                rates.append((s, 4_000_000_000))
        events.append(iv(sec, sec + 1, rates))
    write_events(events)
elif mode == "long_outage":
    events = []
    for sec in range(25):
        bps = 0 if t <= sec < t + 4 else 4_000_000_000
        events.append(iv(sec, sec + 1, [(s, bps) for s in sids]))
    write_events(events)
elif mode == "missing_pre":
    events = []
    for sec in range(25):
        bps = 0 if sec == t + 1 else 4_000_000_000
        events.append(iv(sec, sec + 1, [(s, bps) for s in sids[:3]]))
    write_events(events)
elif mode == "missing_post":
    events = []
    for sec in range(25):
        active_sids = sids if sec < t + 3 else sids[:3]
        bps = 0 if sec == t + 1 else 4_000_000_000
        events.append(iv(sec, sec + 1, [(s, bps) for s in active_sids]))
    write_events(events)
elif mode == "early_exit":
    events = []
    for sec in range(t + 2):
        events.append(iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]))
    write_events(events)
elif mode == "error_event":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(20)]
    events.append({"event": "error", "data": "the client has unexpectedly closed the connection"})
    write_events(events)
elif mode == "below_floor":
    events = []
    for sec in range(25):
        bps = 4_000_000_000 if sec < t else 50_000_000  # 0.20 Gbps aggregate < 0.5
        events.append(iv(sec, sec + 1, [(s, bps) for s in sids]))
    write_events(events)
elif mode == "gap":
    events = []
    for sec in range(25):
        if sec == t + 5:
            continue
        events.append(iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]))
    write_events(events)
elif mode == "trailing_stretched_dead":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(15)]
    events.append(iv(15.0, 18.5, [(5, 4_000_000_000), (7, 0), (9, 0), (11, 0)]))
    write_events(events)
elif mode == "trailing_short_dead":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(15)]
    events.append(iv(15.0, 15.3, [(5, 4_000_000_000), (7, 0), (9, 0), (11, 0)]))
    write_events(events)
elif mode == "empty_interval":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(20)]
    events.append({"event": "interval", "data": {"streams": []}})
    write_events(events)
elif mode == "healthy_stretched_failover":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(10)]
    events.append(iv(10.0, 11.7, [(s, 2_500_000_000) for s in sids]))
    for i in range(13):
        s0 = 11.7 + i
        events.append(iv(s0, s0 + 1.0, [(s, 4_000_000_000) for s in sids]))
    write_events(events)
elif mode == "two_stretched_zeros":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(10)]
    events.append(iv(10.0, 11.49, [(s, 0) for s in sids]))
    events.append(iv(11.49, 12.98, [(s, 0) for s in sids]))
    for i in range(12):
        s0 = 12.98 + i
        events.append(iv(s0, s0 + 1.0, [(s, 4_000_000_000) for s in sids]))
    write_events(events)
elif mode == "warmup_omitted_prefix":
    events = []
    for sec in range(2):
        e = iv(sec, sec + 1, [(s, 0) for s in sids])
        for st in e["data"]["streams"]:
            st["omitted"] = True
        e["data"]["sum"]["omitted"] = True
        events.append(e)
    for sec in range(2, 25):
        bps = 0 if sec == t + 1 else 4_000_000_000
        events.append(iv(sec, sec + 1, [(s, bps) for s in sids]))
    write_events(events)
elif mode == "trailing_omitted":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(20)]
    e = iv(20, 21, [(s, 0) for s in sids])
    for st in e["data"]["streams"]:
        st["omitted"] = True
    e["data"]["sum"]["omitted"] = True
    events.append(e)
    write_events(events)
elif mode == "mixed_omitted_stream":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(20)]
    e = iv(20, 21, [(5, 4_000_000_000), (7, 4_000_000_000), (9, 4_000_000_000), (11, 0)])
    e["data"]["streams"][3]["omitted"] = True
    events.append(e)
    write_events(events)
elif mode == "overlapping_intervals":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(15)]
    events.append(iv(14.5, 15.5, [(s, 4_000_000_000) for s in sids]))
    for sec in range(15, 25):
        events.append(iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]))
    write_events(events)
elif mode == "json_string_rate":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(20)]
    events[15]["data"]["streams"][0]["bits_per_second"] = "4000000000"
    write_events(events)
elif mode == "missing_pre_early":
    events = []
    for sec in range(25):
        active_sids = sids[:3] if sec == 2 else sids
        bps = 0 if sec == t + 1 else 4_000_000_000
        events.append(iv(sec, sec + 1, [(s, bps) for s in active_sids]))
    write_events(events)
elif mode == "healthy_fast_ts":
    events = [{
        "event": "start",
        "data": {
            "connected": [{"socket": s} for s in sids],
            "timestamp": {"timesecs": 1700000000, "timemillisecs": 1700000000000},
        },
    }]
    for sec in range(25):
        events.append(iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]))
    write_events(events)
elif mode == "one_dead_fast_ts":
    events = [{
        "event": "start",
        "data": {
            "connected": [{"socket": s} for s in sids],
            "timestamp": {"timesecs": 1700000000, "timemillisecs": 1700000000000},
        },
    }]
    for sec in range(25):
        rates = [
            (s, 0 if (sec >= t and s == 11) else 4_000_000_000)
            for s in sids
        ]
        events.append(iv(sec, sec + 1, rates))
    write_events(events)
elif mode == "masked_3s_in_window_stall":
    events = [iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]) for sec in range(10)]
    # 3.0s write() stall inside [10.0, 13.0] masked by 0.6 Gbps pre-crash bytes (150 Mbps/stream).
    events.append(iv(10.0, 13.0, [(s, 150_000_000) for s in sids]))
    for sec in range(13, 25):
        events.append(iv(sec, sec + 1, [(s, 4_000_000_000) for s in sids]))
    write_events(events)
else:
    raise SystemExit(f"unknown json mode: {mode}")
PY
}

make_text_fixture() {
	local out="$1" mode="$2" event_sec="${3:-10}"
	python3 - "$out" "$mode" "$event_sec" <<'PY'
import pathlib, sys

out = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
t = int(sys.argv[3])
sids = [5, 7, 9, 11]

def fmt_rate(bps):
    if bps == 0:
        return "0.00 Bytes", "0.00 bits/sec"
    if bps >= 1e9:
        return f"{bps / 8e6:.0f} MBytes", f"{bps / 1e9:.2f} Gbits/sec"
    if bps >= 1e6:
        return f"{bps / 8e6:.1f} MBytes", f"{bps / 1e6:.1f} Mbits/sec"
    return "1.00 KBytes", f"{bps / 1e3:.1f} Kbits/sec"

lines = ["Connecting to host 172.16.80.202, port 5211"]
if mode == "garbage":
    out.write_text("not an iperf3 output\nrandom line 2\n", encoding="utf-8")
    raise SystemExit(0)
if mode == "text_error":
    lines.append("iperf3: error - unable to connect to server: Connection refused")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    raise SystemExit(0)
if mode == "early_1s_summary":
    for s in sids:
        lines.append(f"[{s:3d}]   0.00-1.00   sec   500 MBytes  4.00 Gbits/sec    0    1.00 MBytes")
    lines.append("[SUM]   0.00-1.00   sec  2.00 GBytes  16.0 Gbits/sec    0")
    lines.append("- - - - - - - - - - - - - - - - - - - - - - - - -")
    for s in sids:
        lines.append(f"[{s:3d}]   0.00-1.00   sec   500 MBytes  4.00 Gbits/sec    0             sender")
        lines.append(f"[{s:3d}]   0.00-1.00   sec   500 MBytes  4.00 Gbits/sec                  receiver")
    lines.append("[SUM]   0.00-1.00   sec  2.00 GBytes  16.0 Gbits/sec    0             sender")
    lines.append("[SUM]   0.00-1.00   sec  2.00 GBytes  16.0 Gbits/sec                  receiver")
    lines.append("iperf Done.")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    raise SystemExit(0)

if mode == "headerless":
    lines = ["[ ID] Interval           Transfer     Bitrate         Retr  Cwnd"]
else:
    for s in sids:
        lines.append(f"[{s:3d}] local 10.0.61.102 port {45000 + s} connected to 172.16.80.202 port 5211")
    lines.append("[ ID] Interval           Transfer     Bitrate         Retr  Cwnd")

for sec in range(25):
    tot = 0
    active_sids = sids if not (mode == "missing_post" and sec >= t + 3) else sids[:3]
    for s in active_sids:
        if mode in ("healthy", "headerless", "jitter_x5", "nan_rate", "reversed_bounds", "dup_sum", "trailing_omitted_text"):
            bps = 0 if sec == t + 1 else 4_000_000_000
        elif mode == "one_dead":
            bps = 0 if (sec == t + 1 or (sec >= t and s == 11)) else 4_000_000_000
        elif mode == "three_dead":
            bps = 0 if (sec == t + 1 or (sec >= t and s != 5)) else 4_000_000_000
        elif mode == "missing_post":
            bps = 0 if sec == t + 1 else 4_000_000_000
        else:
            raise SystemExit(f"unknown text mode: {mode}")
        tot += bps
        xfer, rate = fmt_rate(bps)
        s0 = float(sec)
        s1 = float(sec + 1)
        if mode == "jitter_x5":
            off = 0.04 if s in (5, 11) else 0.05
            s0 += off
            s1 += off
        if mode == "nan_rate" and sec == 16 and s == 11:
            lines.append(f"[{s:3d}]  {s0:5.2f}-{s1:5.2f}  sec  {xfer:>10s}    -nan bits/sec    0    1.10 MBytes")
            continue
        if mode == "reversed_bounds" and sec == 16 and s == 11:
            lines.append(f"[{s:3d}]  {s1:5.2f}-{s0:5.2f}  sec  {xfer:>10s}  {rate:>14s}    0    1.10 MBytes")
            continue
        lines.append(f"[{s:3d}]  {s0:5.2f}-{s1:5.2f}  sec  {xfer:>10s}  {rate:>14s}    0    1.10 MBytes")
    sxfer, srate = fmt_rate(tot)
    ss0 = float(sec) + (0.04 if mode == "jitter_x5" else 0.0)
    ss1 = float(sec + 1) + (0.04 if mode == "jitter_x5" else 0.0)
    lines.append(f"[SUM]  {ss0:5.2f}-{ss1:5.2f}  sec  {sxfer:>10s}  {srate:>14s}    0")
    if mode == "dup_sum" and sec == 16:
        lines.append(f"[SUM]  {ss0:5.2f}-{ss1:5.2f}  sec  {sxfer:>10s}  {srate:>14s}    0")
if mode == "trailing_omitted_text":
    for s in sids:
        lines.append(f"[{s:3d}]  25.00-26.00  sec  0.00 Bytes  0.00 bits/sec    0    (omitted)")
    lines.append("[SUM]  25.00-26.00  sec  0.00 Bytes  0.00 bits/sec    0    (omitted)")

lines.append("- - - - - - - - - - - - - - - - - - - - - - - - -")
for s in sids:
    lines.append(f"[{s:3d}]   0.00-25.00  sec  12.0 GBytes  4.00 Gbits/sec    0             sender")
    lines.append(f"[{s:3d}]   0.00-25.00  sec  12.0 GBytes  4.00 Gbits/sec                  receiver")
lines.append("[SUM]   0.00-25.00  sec  48.0 GBytes  16.0 Gbits/sec    0             sender")
lines.append("[SUM]   0.00-25.00  sec  48.0 GBytes  16.0 Gbits/sec                  receiver")
lines.append("")
lines.append("iperf Done.")
out.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
}

assert_log_verdict() {
	local desc="$1" want="$2" file="$3" want_substr="${4:-}"
	local out lines status
	out=$(ha_crash_streams_log_verdict "$file" 4 0.5 10 3 0 2)
	lines=$(printf '%s\n' "$out" | grep -c . || true)
	status="${out%% *}"
	if [[ "$lines" != "1" || "$status" != "$want" ]]; then
		bad "$desc: want 1 line starting with $want, got ($lines lines): $out"
		return
	fi
	if [[ -n "$want_substr" && "$out" != *"$want_substr"* ]]; then
		bad "$desc: output missing '$want_substr': $out"
		return
	fi
	ok "$desc -> $status"
}

# ── 1. Pure oracle: JSON-stream fixtures ──────────────────────────────
echo "== 1. ha_crash_streams_log_verdict (JSON-stream) =="

make_json_fixture "$WORK/j-healthy-dip.jsonl" healthy_dip 10
assert_log_verdict "JSON healthy 4/4 with 2s takeover dip" PASS "$WORK/j-healthy-dip.jsonl" "4/4 established streams"

make_json_fixture "$WORK/j-healthy-fast.jsonl" healthy_fast 10
assert_log_verdict "JSON healthy 4/4 fast takeover (0s dip)" PASS "$WORK/j-healthy-fast.jsonl" "max outage 0.00s"

make_json_fixture "$WORK/j-healthy-drift.jsonl" healthy_drift 10
assert_log_verdict "JSON healthy 4/4 with sub-ms interval drift" PASS "$WORK/j-healthy-drift.jsonl" "4/4 established streams"

make_json_fixture "$WORK/j-one-dead.jsonl" one_dead 10
assert_log_verdict "JSON 1-of-4 dead stream (aggregate 12 Gbps >= 0.5 Gbps) FAILS" FAIL "$WORK/j-one-dead.jsonl" "11"

make_json_fixture "$WORK/j-three-dead.jsonl" three_dead 10
assert_log_verdict "JSON 3-of-4 dead streams (1 active 4 Gbps >= 0.5 Gbps) FAILS" FAIL "$WORK/j-three-dead.jsonl" "7, 9, 11"

make_json_fixture "$WORK/j-late-stall.jsonl" late_stall 10
assert_log_verdict "JSON stream resumes briefly then stalls post-window FAILS" FAIL "$WORK/j-late-stall.jsonl" "zero/stalled interval"

make_json_fixture "$WORK/j-long-outage.jsonl" long_outage 10
assert_log_verdict "JSON 4s aggregate blackout (> 2s budget) FAILS" FAIL "$WORK/j-long-outage.jsonl" "aggregate outage lasted 4"

make_json_fixture "$WORK/j-missing-pre.jsonl" missing_pre 10
assert_log_verdict "JSON only 3/4 streams pre-event FAILS" FAIL "$WORK/j-missing-pre.jsonl" "expected 4 active streams before event"

make_json_fixture "$WORK/j-missing-post.jsonl" missing_post 10
assert_log_verdict "JSON missing stream ID in post-recovery intervals FAILS" FAIL "$WORK/j-missing-post.jsonl" "missing stream ID"

make_json_fixture "$WORK/j-early-exit.jsonl" early_exit 10
assert_log_verdict "JSON early exit before recovery window FAILS" FAIL "$WORK/j-early-exit.jsonl" "no post-recovery interval"

make_json_fixture "$WORK/j-error.jsonl" error_event 10
assert_log_verdict "JSON error event FAILS" FAIL "$WORK/j-error.jsonl" "error event"

make_json_fixture "$WORK/j-empty.jsonl" empty 10
assert_log_verdict "JSON empty log FAILS" FAIL "$WORK/j-empty.jsonl" "empty"

make_json_fixture "$WORK/j-corrupt.jsonl" corrupt_json 10
assert_log_verdict "JSON truncated/corrupt log FAILS" FAIL "$WORK/j-corrupt.jsonl" "corrupt JSON-stream"

make_json_fixture "$WORK/j-nonfinite.jsonl" nonfinite_json 10
assert_log_verdict "JSON non-finite NaN value FAILS" FAIL "$WORK/j-nonfinite.jsonl" "corrupt JSON-stream"

make_json_fixture "$WORK/j-below-floor.jsonl" below_floor 10
assert_log_verdict "JSON aggregate below 0.5 Gbps floor FAILS" FAIL "$WORK/j-below-floor.jsonl" "below floor 0.5 Gbps"

make_json_fixture "$WORK/j-gap.jsonl" gap 10
assert_log_verdict "JSON missing interval gap FAILS" FAIL "$WORK/j-gap.jsonl" "missing interval telemetry"

assert_log_verdict "missing file FAILS closed" FAIL "$WORK/does-not-exist.jsonl" "unreadable"

# R2 hardening regressions (JSON-stream): stretched/short intervals, omitted
# prefix vs trailing/mixed, overlaps, JSON string numbers, pre-event stream
# completeness, fractional event_sec, and real straggler capture anchor skew.
make_json_fixture "$WORK/j-trailing-stretched-dead.jsonl" trailing_stretched_dead 10
assert_log_verdict "JSON trailing stretched [15,18.5] dead interval FAILS" FAIL "$WORK/j-trailing-stretched-dead.jsonl" "stretched interval"

make_json_fixture "$WORK/j-trailing-short-dead.jsonl" trailing_short_dead 10
assert_log_verdict "JSON trailing short [15,15.3] dead interval FAILS" FAIL "$WORK/j-trailing-short-dead.jsonl" "only 1/4 streams alive"

make_json_fixture "$WORK/j-empty-iv.jsonl" empty_interval 10
assert_log_verdict "JSON empty interval (streams:[], no sum) FAILS" FAIL "$WORK/j-empty-iv.jsonl" "empty interval"

make_json_fixture "$WORK/j-healthy-stretched.jsonl" healthy_stretched_failover 10
assert_log_verdict "JSON healthy stretched [10,11.7] failover interval PASSES (no fake gap)" PASS "$WORK/j-healthy-stretched.jsonl" "4/4 established streams"

make_json_fixture "$WORK/j-two-stretched-zeros.jsonl" two_stretched_zeros 10
assert_log_verdict "JSON two 1.49s zero intervals (2.98s > 2s budget) FAILS" FAIL "$WORK/j-two-stretched-zeros.jsonl" "aggregate outage lasted 2.98s"

make_json_fixture "$WORK/j-warmup-omitted.jsonl" warmup_omitted_prefix 10
assert_log_verdict "JSON contiguous warmup omitted:true prefix PASSES" PASS "$WORK/j-warmup-omitted.jsonl" "4/4 established streams"

make_json_fixture "$WORK/j-trailing-omitted.jsonl" trailing_omitted 10
assert_log_verdict "JSON trailing omitted:true interval FAILS" FAIL "$WORK/j-trailing-omitted.jsonl" "after measured telemetry"

make_json_fixture "$WORK/j-mixed-omitted.jsonl" mixed_omitted_stream 10
assert_log_verdict "JSON mixed omitted:true stream inside measured interval FAILS" FAIL "$WORK/j-mixed-omitted.jsonl" "mixed omitted"

make_json_fixture "$WORK/j-overlap.jsonl" overlapping_intervals 10
assert_log_verdict "JSON overlapping/duplicate intervals FAIL" FAIL "$WORK/j-overlap.jsonl" "overlapping or duplicate"

make_json_fixture "$WORK/j-string-rate.jsonl" json_string_rate 10
assert_log_verdict "JSON string bits_per_second FAILS" FAIL "$WORK/j-string-rate.jsonl" "not a JSON number"

make_json_fixture "$WORK/j-missing-pre-early.jsonl" missing_pre_early 10
assert_log_verdict "JSON missing stream ID in pre-event interval FAILS" FAIL "$WORK/j-missing-pre-early.jsonl" "missing stream ID"

# Fractional event_sec=10.5 must not shrink the 3-bucket transition window to 2.
out=$(ha_crash_streams_log_verdict "$WORK/j-healthy-dip.jsonl" 4 0.5 10.5 3 0 2)
if [[ "$out" == PASS\ * ]]; then
	ok "JSON fractional event_sec=10.5 keeps full 3s transition window -> PASS"
else
	bad "JSON fractional event_sec=10.5 failed: $out"
fi

# Real lab crash capture (8 streams, crash ~57.6s, stream 11 resumes in [60,61]):
# must PASS under +-1s wall-clock skew and under start.timestamp wall brackets,
# and FAIL if stream 11 never resumes (proving pre-crash [57,58] cannot fake resume).
STRAGGLER="${SCRIPT_DIR}/failover-crash-straggler-2s91.jsonl"
for ev in 56 57 57.6 58; do
	out=$(ha_crash_streams_log_verdict "$STRAGGLER" 8 0.5 "$ev" 3 0 2)
	if [[ "$out" == PASS\ * ]]; then
		ok "real capture failover-crash-straggler-2s91.jsonl at event_sec=${ev} PASSES"
	else
		bad "real capture failover-crash-straggler-2s91.jsonl at event_sec=${ev} unexpected: $out"
	fi
done

out=$(ha_crash_streams_log_verdict "$STRAGGLER" 8 0.5 0 3 0 2 1793501746.500 1793501748.200)
if [[ "$out" == PASS\ * ]]; then
	ok "real capture failover-crash-straggler-2s91.jsonl with start.timestamp wall bracket PASSES"
else
	bad "real capture wall-bracket anchoring unexpected: $out"
fi

python3 - "$STRAGGLER" "$WORK/straggler-s11-dead.jsonl" <<'PY'
import json, pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
out = []
for raw in lines:
    ev = json.loads(raw)
    if ev.get("event") == "interval":
        d = ev["data"]
        if d["sum"]["start"] >= 58.0:
            for st in d["streams"]:
                if st["socket"] == 11:
                    st["bits_per_second"] = 0
            d["sum"]["bits_per_second"] = sum(st["bits_per_second"] for st in d["streams"])
    out.append(json.dumps(ev))
pathlib.Path(sys.argv[2]).write_text("\n".join(out) + "\n", encoding="utf-8")
PY
out=$(ha_crash_streams_log_verdict "$WORK/straggler-s11-dead.jsonl" 8 0.5 56 3 0 2)
if [[ "$out" == FAIL\ * && "$out" == *"11"* ]]; then
	ok "real capture with stream 11 dead at event_sec=56 (1s early) FAILS (pre-crash [57,58] does not fake resume)"
else
	bad "real capture mutated stream 11 dead unexpected: $out"
fi

# #20156: 3-10s TCP RTO straggler band scored COST (aligned with #18692),
# >10s or unresumed or post-resume stalls still FAIL.
STRAGGLER_4S05="${SCRIPT_DIR}/failover-crash-straggler-4s05.jsonl"
out=$(ha_crash_streams_log_verdict "$STRAGGLER_4S05" 8 0.5 54 3 0 2)
if [[ "$out" == COST\ * && "$out" == *"s11"* ]]; then
	ok "#20156 real capture failover-crash-straggler-4s05.jsonl scores COST (naming s11), not FAIL"
else
	bad "#20156 failover-crash-straggler-4s05.jsonl unexpected: $out"
fi

# Mutate 4s05 capture: stream 11 resumes at [62,63] (~8.06s, inside 10s) -> COST;
# resumes at [65,66] (~11.06s, >10s) -> FAIL;
# resumes at [57,58] (4s straggler) then stalls again at [70,71] (post-resume stall) -> FAIL.
python3 - "$STRAGGLER_4S05" "$WORK/straggler-9s.jsonl" "$WORK/straggler-11s.jsonl" "$WORK/straggler-post-stall.jsonl" <<'PY'
import json, pathlib, sys
src_lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()

def emit(dst, zero_fn):
    out = []
    for raw in src_lines:
        ev = json.loads(raw)
        if ev.get("event") == "interval":
            d = ev["data"]
            s = d["sum"]["start"]
            for st in d["streams"]:
                if st["socket"] == 11 and zero_fn(s):
                    st["bits_per_second"] = 0
            d["sum"]["bits_per_second"] = sum(st["bits_per_second"] for st in d["streams"])
        out.append(json.dumps(ev))
    pathlib.Path(dst).write_text("\n".join(out) + "\n", encoding="utf-8")

emit(sys.argv[2], lambda s: 54.0 <= s < 62.0)   # resumes at [62,63] -> ~8.06s -> COST
emit(sys.argv[3], lambda s: 54.0 <= s < 65.0)   # resumes at [65,66] -> ~11.06s -> FAIL
emit(sys.argv[4], lambda s: 70.0 <= s < 71.0)   # resumes at [57,58] then stalls at [70,71] -> FAIL
PY

out=$(ha_crash_streams_log_verdict "$WORK/straggler-9s.jsonl" 8 0.5 54 3 0 2)
if [[ "$out" == COST\ * && "$out" == *"s11"* ]]; then
	ok "#20156 straggler resuming inside (3s, 10s] (~8s) scores COST"
else
	bad "#20156 ~8s straggler unexpected: $out"
fi

out=$(ha_crash_streams_log_verdict "$WORK/straggler-11s.jsonl" 8 0.5 54 3 0 2)
if [[ "$out" == FAIL\ * && "$out" == *"did not resume within 10s"* ]]; then
	ok "#20156 stream absent past 10s (~11s) still FAILS"
else
	bad "#20156 >10s stream unexpected: $out"
fi

out=$(ha_crash_streams_log_verdict "$WORK/straggler-post-stall.jsonl" 8 0.5 54 3 0 2)
if [[ "$out" == FAIL\ * && "$out" == *"zero/stalled interval"* ]]; then
	ok "#20156 straggler with unrelated post-resume stall still FAILS"
else
	bad "#20156 post-resume stall on straggler unexpected: $out"
fi

if grep -q 'COST\\ \*)' "${SCRIPT_DIR}/test-ha-crash.sh" &&
	grep -Fq 'cost_suffix=", ${COST} cost"' "${SCRIPT_DIR}/test-ha-crash.sh" &&
	grep -Fq 'passed, $FAIL failed${cost_suffix:-}' "${SCRIPT_DIR}/test-ha-crash.sh"; then
	ok "#20156 test-ha-crash.sh wires COST verdicts into cost() and summary cells_cost"
else
	bad "#20156 test-ha-crash.sh missing COST handling in established_streams_recovered or print_results"
fi

# R3 regressions: stop_found==False with realistic >1.1s stop-RPC brackets,
# long-RPC post-coverage guard, and in-window stretched-interval cap.
make_json_fixture "$WORK/j-healthy-fast-ts.jsonl" healthy_fast_ts 10
out=$(ha_crash_streams_log_verdict "$WORK/j-healthy-fast-ts.jsonl" 4 0.5 8.9 3 0 2 1700000008.900 1700000010.200)
if [[ "$out" == PASS\ * ]]; then
	ok "JSON zero-drop fast takeover with 1.3s RPC bracket [8.9, 10.2] PASSES"
else
	bad "JSON zero-drop fast takeover with 1.3s RPC bracket unexpected: $out"
fi

out=$(ha_crash_streams_log_verdict "$WORK/j-healthy-fast-ts.jsonl" 4 0.5 8.0 3 0 2 1700000008.000 1700000010.500)
if [[ "$out" == PASS\ * ]]; then
	ok "JSON zero-drop fast takeover with 2.5s RPC bracket [8.0, 10.5] PASSES"
else
	bad "JSON zero-drop fast takeover with 2.5s RPC bracket unexpected: $out"
fi

make_json_fixture "$WORK/j-one-dead-fast-ts.jsonl" one_dead_fast_ts 10
out=$(ha_crash_streams_log_verdict "$WORK/j-one-dead-fast-ts.jsonl" 4 0.5 8.0 3 0 2 1700000008.000 1700000010.500)
if [[ "$out" == FAIL\ * && "$out" == *"11"* ]]; then
	ok "JSON 1-of-4 dead stream under 2.5s RPC bracket [8.0, 10.5] FAILS"
else
	bad "JSON 1-of-4 dead stream under 2.5s RPC bracket unexpected: $out"
fi

out=$(ha_crash_streams_log_verdict "$WORK/j-healthy-fast-ts.jsonl" 4 0.5 8.0 3 0 2 1700000008.000 1700000026.000)
if [[ "$out" == FAIL\ * && "$out" == *"no post-recovery interval coverage"* ]]; then
	ok "JSON long stop-RPC bracket ending after telemetry FAILS closed"
else
	bad "JSON long stop-RPC bracket post-coverage guard unexpected: $out"
fi

make_json_fixture "$WORK/j-masked-3s-stall.jsonl" masked_3s_in_window_stall 10
assert_log_verdict "JSON masked 3.0s [10.0, 13.0] write() stall at 0.6 Gbps inside transition window FAILS" FAIL "$WORK/j-masked-3s-stall.jsonl" "stretched interval(s) (>2.05s) inside"

# ── 2. Pure oracle: real text iperf3 -P 4 fixtures ────────────────────
echo "== 2. ha_crash_streams_log_verdict (text iperf3 -P 4) =="

make_text_fixture "$WORK/t-healthy.log" healthy 10
assert_log_verdict "text healthy 4/4 with trailing sender/receiver summaries PASSES" PASS "$WORK/t-healthy.log" "4/4 established streams"

make_text_fixture "$WORK/t-one-dead.log" one_dead 10
assert_log_verdict "text 1-of-4 dead (0.00 bits/sec, [SUM] 12 Gbps) FAILS" FAIL "$WORK/t-one-dead.log" "11"

make_text_fixture "$WORK/t-three-dead.log" three_dead 10
assert_log_verdict "text 3-of-4 dead (0.00 bits/sec, [SUM] 4 Gbps) FAILS" FAIL "$WORK/t-three-dead.log" "7, 9, 11"

make_text_fixture "$WORK/t-missing-post.log" missing_post 10
assert_log_verdict "text missing stream ID post-recovery FAILS" FAIL "$WORK/t-missing-post.log" "missing stream ID"

make_text_fixture "$WORK/t-early-1s.log" early_1s_summary 10
assert_log_verdict "text early 1s exit with sender/receiver summary FAILS" FAIL "$WORK/t-early-1s.log" "no post-recovery interval"

make_text_fixture "$WORK/t-error.log" text_error 10
assert_log_verdict "text iperf3: error line FAILS" FAIL "$WORK/t-error.log" "reported error"

make_text_fixture "$WORK/t-garbage.log" garbage 10
assert_log_verdict "text garbage/corrupt log FAILS" FAIL "$WORK/t-garbage.log" "no interval"

make_text_fixture "$WORK/t-headerless.log" headerless 10
assert_log_verdict "text headerless log starting with [ ID] PASSES (not misrouted to JSON)" PASS "$WORK/t-headerless.log" "4/4 established streams"

make_text_fixture "$WORK/t-jitter-x5.log" jitter_x5 10
assert_log_verdict "text .x5 boundary jitter (14.04 vs 14.05) stays in one bucket -> PASS" PASS "$WORK/t-jitter-x5.log" "4/4 established streams"

make_text_fixture "$WORK/t-nan.log" nan_rate 10
assert_log_verdict "text -nan rate FAILS closed" FAIL "$WORK/t-nan.log" "corrupt text iperf3 interval"

make_text_fixture "$WORK/t-reversed.log" reversed_bounds 10
assert_log_verdict "text reversed bounds (end < start) FAILS closed" FAIL "$WORK/t-reversed.log" "corrupt text iperf3 interval"

make_text_fixture "$WORK/t-dup-sum.log" dup_sum 10
assert_log_verdict "text duplicate [SUM] in one interval FAILS closed" FAIL "$WORK/t-dup-sum.log" "duplicate [SUM]"

make_text_fixture "$WORK/t-trailing-omitted.log" trailing_omitted_text 10
assert_log_verdict "text trailing (omitted) interval FAILS closed" FAIL "$WORK/t-trailing-omitted.log" "after measured telemetry"

# Negative controls: prove the pre-fix [SUM]-only oracle (last [SUM] >= 0.5 Gbps)
# falsely passes both 1-of-4 dead (12 Gbps) and 3-of-4 dead (4 Gbps) logs.
for pair in "t-one-dead.log:1-of-4 dead (12 Gbps)" "t-three-dead.log:3-of-4 dead (4 Gbps)"; do
	fname="${pair%%:*}"
	label="${pair#*:}"
	legacy_sum=$(grep '\[SUM\]' "$WORK/$fname" | grep -v 'sender\|receiver' | tail -1)
	legacy_gbps=$(iperf_sum_rate_gbps "$legacy_sum")
	if [[ -n "$legacy_gbps" ]] && awk "BEGIN{exit !($legacy_gbps >= 0.5)}"; then
		ok "negative control: legacy [SUM]-only oracle FALSE-PASSES on ${label} (${legacy_gbps} Gbps >= 0.5)"
	else
		bad "negative control broken: expected legacy [SUM]-only oracle >= 0.5 Gbps on ${label}, got '${legacy_gbps:-empty}'"
	fi
done

# ── 3. Remote wrapper: ha_crash_established_streams_verdict ───────────
echo "== 3. ha_crash_established_streams_verdict (mocked incus) =="

CLUSTER_LAN_HOST="lan-fixture"
export CLUSTER_LAN_HOST
MOCK_RUNNING=1
MOCK_CAPTURE_RC=0
MOCK_FIXTURE="$WORK/j-healthy-dip.jsonl"
MOCK_PARTIAL_MODE="none"
MOCK_CAT_COUNT_FILE="$WORK/mock-cat-count"

incus() {
	local sub="${1:-}" count
	shift || true
	[[ "$sub" == "exec" ]] || return 99
	shift # host
	[[ "${1:-}" == "--" ]] && shift
	case "${1:-}" in
	bash)
		[[ "$MOCK_RUNNING" == "1" ]] && return 0
		return 1
		;;
	cat)
		[[ "$MOCK_CAPTURE_RC" == "0" ]] || { echo "cat: remote read failed" >&2; return 1; }
		count=$(cat "$MOCK_CAT_COUNT_FILE" 2>/dev/null || echo 0)
		count=$((count + 1))
		echo "$count" >"$MOCK_CAT_COUNT_FILE"
		if [[ "$MOCK_PARTIAL_MODE" == "once" && "$count" -eq 1 ]]; then
			cat "$MOCK_FIXTURE"
			printf '{"event":"interval","data":{"str'
			return 0
		elif [[ "$MOCK_PARTIAL_MODE" == "always" ]]; then
			cat "$MOCK_FIXTURE"
			printf '{"event":"interval","data":{"str'
			return 0
		fi
		cat "$MOCK_FIXTURE"
		;;
	tail)
		echo '{"event":"error","data":"connection reset"}'
		;;
	*)
		return 0
		;;
	esac
}

out=$(ha_crash_established_streams_verdict /tmp/p.pid /tmp/p.log 172.16.80.202 5211 4 0.5 10 3 0 2)
if [[ "$out" == PASS\ * ]]; then
	ok "remote wrapper: alive PID + healthy 4/4 log PASSES"
else
	bad "remote wrapper: alive PID + healthy 4/4 log unexpected: $out"
fi

MOCK_PARTIAL_MODE="once"
echo 0 >"$MOCK_CAT_COUNT_FILE"
out=$(ha_crash_established_streams_verdict /tmp/p.pid /tmp/p.log 172.16.80.202 5211 4 0.5 10 3 0 2)
if [[ "$out" == PASS\ * && "$(cat "$MOCK_CAT_COUNT_FILE")" == "2" ]]; then
	ok "remote wrapper: retries once on unterminated live trailing line -> PASS"
else
	bad "remote wrapper: live partial trailing line retry unexpected (cats=$(cat "$MOCK_CAT_COUNT_FILE")): $out"
fi

MOCK_PARTIAL_MODE="always"
echo 0 >"$MOCK_CAT_COUNT_FILE"
out=$(ha_crash_established_streams_verdict /tmp/p.pid /tmp/p.log 172.16.80.202 5211 4 0.5 10 3 0 2)
if [[ "$out" == FAIL\ * && "$out" == *"corrupt JSON-stream"* && "$(cat "$MOCK_CAT_COUNT_FILE")" == "2" ]]; then
	ok "remote wrapper: persistently truncated file still FAILS closed after single retry"
else
	bad "remote wrapper: persistent truncation unexpected (cats=$(cat "$MOCK_CAT_COUNT_FILE")): $out"
fi
MOCK_PARTIAL_MODE="none"

MOCK_FIXTURE="$WORK/j-three-dead.jsonl"
out=$(ha_crash_established_streams_verdict /tmp/p.pid /tmp/p.log 172.16.80.202 5211 4 0.5 10 3 0 2)
if [[ "$out" == FAIL\ * && "$out" == *"7, 9, 11"* ]]; then
	ok "remote wrapper: alive PID + 3-of-4 dead log FAILS naming dead streams"
else
	bad "remote wrapper: alive PID + 3-of-4 dead log unexpected: $out"
fi

MOCK_FIXTURE="$WORK/j-healthy-dip.jsonl"
MOCK_RUNNING=0
out=$(ha_crash_established_streams_verdict /tmp/p.pid /tmp/p.log 172.16.80.202 5211 4 0.5 10 3 0 2)
if [[ "$out" == FAIL\ * && "$out" == *"tracked iperf3 client died"* ]]; then
	ok "remote wrapper: dead tracked PID FAILS even when log had healthy intervals"
else
	bad "remote wrapper: dead tracked PID unexpected: $out"
fi

MOCK_RUNNING=1
MOCK_CAPTURE_RC=1
out=$(ha_crash_established_streams_verdict /tmp/p.pid /tmp/p.log 172.16.80.202 5211 4 0.5 10 3 0 2)
if [[ "$out" == FAIL\ * && "$out" == *"cannot capture"* ]]; then
	ok "remote wrapper: remote log capture failure FAILS closed"
else
	bad "remote wrapper: remote log capture failure unexpected: $out"
fi
unset -f incus

# ── 4. End-to-end real test-ha-crash.sh across Phase 1 & Phase 2 ─────
echo "== 4. End-to-end real test-ha-crash.sh (Phase 1 & Phase 2) =="

E2E="$WORK/e2e"
mkdir -p "$E2E/bin"

cat >"$E2E/bin/sleep" <<'STUB_SLEEP'
#!/usr/bin/env bash
state="${E2E_STATE:-}"
if [[ -n "$state" && -f "$state/clock" ]]; then
	sec="${1:-1}"
	sec="${sec%%.*}"
	case "$sec" in ''|*[!0-9]*) sec=1 ;; esac
	cur=$(cat "$state/clock")
	echo $((cur + sec)) >"$state/clock"
fi
exit 0
STUB_SLEEP
chmod +x "$E2E/bin/sleep"

cat >"$E2E/bin/date" <<'STUB_DATE'
#!/usr/bin/env bash
state="${E2E_STATE:-}"
if [[ -n "$state" && -f "$state/clock" ]]; then
	cur=$(cat "$state/clock")
	case "${1:-}" in
	+%s) printf '%s\n' "$cur"; exit 0 ;;
	+%s.%N) printf '%s.000000000\n' "$cur"; exit 0 ;;
	esac
fi
exec /bin/date "$@"
STUB_DATE
chmod +x "$E2E/bin/date"

cat >"$E2E/bin/incus" <<'STUB_INCUS'
#!/usr/bin/env bash
set -euo pipefail
state="${E2E_STATE:?}"
scenario="${E2E_SCENARIO:?}"
sub="${1:-}"
shift || true
case "$sub" in
list) exit 0 ;;
info)
	inst="${1:-}"
	if [[ -f "$state/fw0.stopped" && "$inst" == "fw0" ]]; then
		echo "Status: STOPPED"
	else
		echo "Status: RUNNING"
	fi
	exit 0
	;;
stop)
	: >"$state/fw0.stopped"
	: >"$state/phase1.crashed"
	echo "fw1" >"$state/owner"
	exit 0
	;;
start)
	rm -f "$state/fw0.stopped"
	exit 0
	;;
exec)
	inst="${1:-}"
	shift || true
	[[ "${1:-}" == "--" ]] && shift
	cmd="${1:-}"
	case "$cmd" in
	sh)
		printf 'UNIT|apt-daily.service|3|inactive\nUNIT|apt-daily-upgrade.service|3|inactive\nPS_OK\n'
		exit 0
		;;
	systemctl)
		if [[ "${2:-}" == "stop" && "${3:-}" == "xpfd" ]]; then
			: >"$state/phase2.stopped"
			echo "fw1" >"$state/owner"
		fi
		exit 0
		;;
	date)
		cur=$(cat "$state/clock" 2>/dev/null || echo 1700000000)
		printf '%s.000000000\n' "$cur"
		exit 0
		;;
	timeout)
		if [[ "${3:-}" == "chronyc" ]]; then
			printf 'Reference ID    : 01020304 (1.2.3.4)\nLeap status     : Normal\n'
		fi
		exit 0
		;;
	chronyc)
		printf 'Reference ID    : 01020304 (1.2.3.4)\nLeap status     : Normal\n'
		exit 0
		;;
	awk)
		printf '100.0\n'
		exit 0
		;;
	cli)
		cli_cmd="${3:-}"
		owner=$(cat "$state/owner" 2>/dev/null || echo fw0)
		case "$cli_cmd" in
		"show configuration system ntp") printf 'server 1.2.3.4;\n' ;;
		"show chassis cluster status")
			if [[ "$owner" == "fw0" ]]; then r0=primary; r1=secondary
			else r0=secondary; r1=primary; fi
			for rg in 0 1 2; do
				printf 'Redundancy group: %d , Failover count: 1\n' "$rg"
				printf 'node0  200      %-14s no       no       None\n' "$r0"
				printf 'node1  100      %-14s no       no       None\n' "$r1"
			done
			;;
		"request chassis cluster failover redundancy-group "*)
			echo "fw0" >"$state/owner"
			printf 'Initiated manual failover\n'
			;;
		"show security flow session "*)
			printf 'Session ID: 1\nSession ID: 2\nSession ID: 3\nSession ID: 4\n'
			;;
		esac
		exit 0
		;;
	cat)
		if [[ "${2:-}" == "/proc/uptime" ]]; then
			printf '100.0 100.0\n'
		elif [[ "${2:-}" == "/tmp/iperf3-ha-crash.log" ]]; then
			phase=1
			[[ -f "$state/phase2.stopped" ]] && phase=2
			fixture="$state/p${phase}.jsonl"
			cat "$fixture"
		fi
		exit 0
		;;
	tail)
		echo '{"event":"error","data":"client crashed"}'
		exit 0
		;;
	bash)
		body="${3:-}"
		if [[ "$body" == *"--json-stream"* ]]; then
			rm -f "$state/phase1.crashed"
			: >"$state/iperf.running"
			exit 0
		fi
		if [[ "$body" == *"kill -0"* && "$body" == *"/proc/"* ]]; then
			if [[ "$scenario" == "phase1-early-exit" && -f "$state/phase1.crashed" ]]; then
				exit 1
			fi
			[[ -f "$state/iperf.running" ]] && exit 0
			exit 1
		fi
		if [[ "$body" == *"pkill -TERM"* ]]; then
			rm -f "$state/iperf.running"
			exit 0
		fi
		exit 0
		;;
	*)
		exit 0
		;;
	esac
	;;
esac
exit 0
STUB_INCUS
chmod +x "$E2E/bin/incus"

cat >"$E2E/cluster.env" <<'ENVEOF'
INCUS_REMOTE=""
FW0=fw0
FW1=fw1
CLUSTER_LAN_HOST=lan-host
IPERF_TARGET4=172.16.80.202
ENVEOF

run_e2e() {
	local scenario="$1" p1_mode="$2" p2_mode="$3"
	local st="$E2E/state-$scenario" out_file="$E2E/out-$scenario.log" lock="$E2E/lock-$scenario"
	rm -rf "$st"
	mkdir -p "$st"
	echo "fw0" >"$st/owner"
	echo "1700000000" >"$st/clock"
	: >"$lock"
	# Phase 1 sleeps 8s + 5s = 13s before incus stop --force.
	# Phase 2 sleeps 8s before systemctl stop xpfd.
	make_json_fixture "$st/p1.jsonl" "$p1_mode" 13
	make_json_fixture "$st/p2.jsonl" "$p2_mode" 8
	local rc=0
	(
		export PATH="$E2E/bin:$PATH"
		export E2E_STATE="$st"
		export E2E_SCENARIO="$scenario"
		export BPFRX_CLUSTER_ENV="$E2E/cluster.env"
		export XPF_CLUSTER_LOCK="$lock"
		export XPF_CLUSTER_OWNER="$E2E/owner-$scenario"
		export XPF_CLUSTER_EPOCH="$E2E/epoch-$scenario"
		export XPF_CLUSTER_LOCK_HELD="${lock}:$$"
		export XPF_CLUSTER_APT_QUIET=0
		export XPF_REQUIRE_HUGEPAGES=0
		export XPF_FAILOVER_CLOCK_SAMPLES=1
		export XPF_FAILOVER_CLOCK_BUDGET_S=1
		export RESTORE_FW0_WAIT=5
		export CRASH_CYCLES=1
		bash "${SCRIPT_DIR}/test-ha-crash.sh"
	) >"$out_file" 2>&1 || rc=$?
	E2E_RC="$rc"
	E2E_LOG="$out_file"
}

run_e2e "healthy" healthy_dip healthy_dip
if [[ "$E2E_RC" == "0" ]] &&
	grep -q '  PASS  phase1: all 4/4 established streams' "$E2E_LOG" &&
	grep -q '  PASS  phase2: all 4/4 established streams' "$E2E_LOG" &&
	grep -q 'HA crash test: .* passed, 0 failed' "$E2E_LOG"; then
	ok "e2e test-ha-crash.sh: both Phase 1 and Phase 2 healthy 4/4 PASS (rc=0)"
else
	bad "e2e test-ha-crash.sh healthy failed: rc=$E2E_RC tail=$(tail -n 15 "$E2E_LOG" | tr '\n' '|')"
fi

run_e2e "phase1-one-dead" one_dead healthy_dip
if [[ "$E2E_RC" == "1" ]] &&
	grep -q '  FAIL  phase1: established streams failed survival check:.*11' "$E2E_LOG" &&
	grep -q '  PASS  phase2: all 4/4 established streams' "$E2E_LOG" &&
	grep -q 'HA crash test: .* passed, 1 failed' "$E2E_LOG"; then
	ok "e2e test-ha-crash.sh: Phase 1 1-of-4 dead stream (12 Gbps aggregate) FAILS (rc=1)"
else
	bad "e2e test-ha-crash.sh phase1-one-dead unexpected: rc=$E2E_RC tail=$(tail -n 15 "$E2E_LOG" | tr '\n' '|')"
fi

run_e2e "phase2-three-dead" healthy_dip three_dead
if [[ "$E2E_RC" == "1" ]] &&
	grep -q '  PASS  phase1: all 4/4 established streams' "$E2E_LOG" &&
	grep -q '  FAIL  phase2: established streams failed survival check:.*7, 9, 11' "$E2E_LOG" &&
	grep -q 'HA crash test: .* passed, 1 failed' "$E2E_LOG"; then
	ok "e2e test-ha-crash.sh: Phase 2 3-of-4 dead streams (4 Gbps aggregate) FAILS (rc=1)"
else
	bad "e2e test-ha-crash.sh phase2-three-dead unexpected: rc=$E2E_RC tail=$(tail -n 15 "$E2E_LOG" | tr '\n' '|')"
fi

run_e2e "phase1-early-exit" healthy_dip healthy_dip
if [[ "$E2E_RC" == "1" ]] &&
	grep -q '  FAIL  phase1: tracked iperf3 client died across the takeover' "$E2E_LOG" &&
	grep -q '  PASS  phase2: all 4/4 established streams' "$E2E_LOG" &&
	grep -q 'HA crash test: .* passed, 1 failed' "$E2E_LOG"; then
	ok "e2e test-ha-crash.sh: Phase 1 tracked client early exit FAILS (rc=1)"
else
	bad "e2e test-ha-crash.sh phase1-early-exit unexpected: rc=$E2E_RC tail=$(tail -n 15 "$E2E_LOG" | tr '\n' '|')"
fi

# ── 5. Structural wiring pins on test-ha-crash.sh ─────────────────────
echo "== 5. Structural wiring pins on test-ha-crash.sh =="

TARGET="${SCRIPT_DIR}/test-ha-crash.sh"
code=$(grep -v '^[[:space:]]*#' "$TARGET")

if grep -qE 'pgrep.*iperf3|pkill.*iperf3' <<<"$code"; then
	bad "test-ha-crash.sh retains unscoped pgrep/pkill iperf3"
else
	ok "test-ha-crash.sh has no unscoped pgrep/pkill iperf3"
fi

if grep -q 'failover_start_main_iperf' <<<"$code" &&
	grep -q 'failover_main_iperf_running' <<<"$code" &&
	grep -q 'failover_stop_main_iperf' <<<"$code" &&
	grep -q 'ha_crash_established_streams_verdict' <<<"$code"; then
	ok "test-ha-crash.sh wires tracked PID client lifecycle and per-stream survival oracle"
else
	bad "test-ha-crash.sh missing tracked client or per-stream survival oracle wiring"
fi

if grep -qE 'iperf_throughput_(json_)?verdict|ha_smoke_iperf_verdicts' "$TARGET"; then
	bad "test-ha-crash.sh mentions ha-smoke verdict symbol (would trip smoke-cells adapter census)"
else
	ok "test-ha-crash.sh preserves smoke-cells adapter census compatibility"
fi

if grep -qF 'incus exec "$CLUSTER_LAN_HOST" -- date +%s.%N' <<<"$code"; then
	ok "test-ha-crash.sh samples event wall clock on CLUSTER_LAN_HOST (zero cross-host skew)"
else
	bad "test-ha-crash.sh does not sample event wall clock on CLUSTER_LAN_HOST"
fi

# ── 6. #20714 (monotonic recovery time) & #20843 (selected IPERF_PORT) ─
echo "== 6. Monotonic recovery timing (#20714) & selected IPERF_PORT (#20843) =="

# Extract helper functions from test-ha-crash.sh cleanly (up to cleanup()).
HC_FUNCS="$WORK/hc_funcs.sh"
awk '/^ha_crash_mono_now\(\)/{p=1} /^cleanup\(\)/{p=0} p{print}' "$TARGET" >"$HC_FUNCS"

# 6a. #20714: 3 failed 3s probes + 1s sleeps = 12s > CONN_TIMEOUT=10s -> MUST FAIL
#     (previously counted attempt index 4 <= 10 and falsely passed as 4s!).
tc20714_fail=$(bash -c '
	set -euo pipefail
	source "$1"
	CLOCK=100.0
	HA_CRASH_MONO_NOW_CMD="printf \"%s\n\" \"\$CLOCK\""
	PASS=0; FAIL=0; LAST_MSG=""
	pass() { PASS=$((PASS+1)); LAST_MSG="PASS:$*"; }
	fail() { FAIL=$((FAIL+1)); LAST_MSG="FAIL:$*"; }
	CLUSTER_LAN_HOST=lan; IPERF_TARGET=10.0.0.1
	TRIES=0
	sleep() { CLOCK=$(awk -v c="$CLOCK" -v d="$1" "BEGIN{printf \"%.3f\", c+d}"); }
	incus() {
		TRIES=$((TRIES+1))
		if (( TRIES <= 3 )); then
			CLOCK=$(awk -v c="$CLOCK" "BEGIN{printf \"%.3f\", c+3.0}")
			return 1
		fi
		return 0
	}
	rc=0; test_new_tcp "p1" 10 || rc=$?
	printf "rc=%d pass=%d fail=%d msg=%s\n" "$rc" "$PASS" "$FAIL" "$LAST_MSG"
' _ "$HC_FUNCS")
if [[ "$tc20714_fail" == *"rc=1 pass=0 fail=1"* ]]; then
	ok "#20714: three 3s probe failures + sleeps exceed 10s deadline and FAIL ($tc20714_fail)"
else
	bad "#20714: expected 10s deadline failure, got: $tc20714_fail"
fi

# 6b. #20714: a 9s recovery (two 3s failures + sleeps + 1s probe = 9s) passes and reports 9.0s.
tc20714_pass=$(bash -c '
	set -euo pipefail
	source "$1"
	CLOCK=100.0
	HA_CRASH_MONO_NOW_CMD="printf \"%s\n\" \"\$CLOCK\""
	PASS=0; FAIL=0; LAST_MSG=""
	pass() { PASS=$((PASS+1)); LAST_MSG="PASS:$*"; }
	fail() { FAIL=$((FAIL+1)); LAST_MSG="FAIL:$*"; }
	CLUSTER_LAN_HOST=lan; IPERF_TARGET=10.0.0.1
	TRIES=0
	sleep() { CLOCK=$(awk -v c="$CLOCK" -v d="$1" "BEGIN{printf \"%.3f\", c+d}"); }
	incus() {
		TRIES=$((TRIES+1))
		if (( TRIES <= 2 )); then
			CLOCK=$(awk -v c="$CLOCK" "BEGIN{printf \"%.3f\", c+3.0}")
			return 1
		fi
		CLOCK=$(awk -v c="$CLOCK" "BEGIN{printf \"%.3f\", c+1.0}")
		return 0
	}
	rc=0; test_new_tcp "p1" 10 || rc=$?
	printf "rc=%d pass=%d fail=%d msg=%s\n" "$rc" "$PASS" "$FAIL" "$LAST_MSG"
' _ "$HC_FUNCS")
if [[ "$tc20714_pass" == *"rc=0 pass=1 fail=0"* && "$tc20714_pass" == *"(9.0s)"* ]]; then
	ok "#20714: 9.0s recovery passes and reports measured 9.0s, not attempt index 3"
else
	bad "#20714: expected 9.0s pass, got: $tc20714_pass"
fi

# 6c. #20843: wait_for_iperf_ready probes ONLY the selected IPERF_PORT (5211), not 5201.
tc20843=$(bash -c '
	set -euo pipefail
	source "$1"
	CLOCK=100.0
	HA_CRASH_MONO_NOW_CMD="printf \"%s\n\" \"\$CLOCK\""
	info() { :; }
	CLUSTER_LAN_HOST=lan
	sleep() { CLOCK=$(awk -v c="$CLOCK" -v d="$1" "BEGIN{printf \"%.3f\", c+d}"); }
	# Case 1: 5201 ready, 5211 busy -> waiting on 5211 must fail when budget expires.
	incus() {
		local body="${6:-}"
		if [[ "$body" == *"/5201"* ]]; then return 0; fi
		CLOCK=$(awk -v c="$CLOCK" "BEGIN{printf \"%.3f\", c+2.0}")
		return 1
	}
	rc1=0; wait_for_iperf_ready "P1->2" "10.0.0.1" "5211" 4 >/dev/null 2>&1 || rc1=$?
	# Case 2: 5211 ready, 5201 busy -> waiting on 5211 must pass immediately.
	CLOCK=100.0
	incus() {
		local body="${6:-}"
		if [[ "$body" == *"/5211"* ]]; then return 0; fi
		return 1
	}
	rc2=0; wait_for_iperf_ready "P1->2" "10.0.0.1" "5211" 4 >/dev/null 2>&1 || rc2=$?
	printf "rc1=%d rc2=%d\n" "$rc1" "$rc2"
' _ "$HC_FUNCS")
if [[ "$tc20843" == "rc1=1 rc2=0" ]]; then
	ok "#20843: wait_for_iperf_ready checks selected IPERF_PORT (5211), ignoring 5201"
else
	bad "#20843: wait_for_iperf_ready unexpected result: $tc20843"
fi
if grep -q 'waiting for iperf3 server at \${IPERF_TARGET}:5201' "$TARGET"; then
	bad "#20843: test-ha-crash.sh still hardcodes port 5201 in phase transition wait"
else
	ok "#20843: test-ha-crash.sh has no hardcoded 5201 phase transition wait"
fi

# ── Summary ───────────────────────────────────────────────────────────
echo
echo "test-ha-crash-selftest: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" -eq 0 ]] || exit 1
[[ "$PASS" -gt 0 ]] || { echo "FAIL: zero cells ran" >&2; exit 1; }
