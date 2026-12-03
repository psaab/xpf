#!/usr/bin/env bash
# test/incus/failover-evidence-selftest.sh -- #19168 (unified with #19188):
# test-failover.sh archives its iperf3 evidence PASS or FAIL and includes
# wall_start_utc alongside gbps in stream_zero_intervals_outside_events and
# ha_zero_interval_details. Hermetic: fixture json-stream/json logs go through
# the real producer (scripts/iperf-json-metrics.py) and the real
# ha_zero_interval_details and failover_archive_evidence functions extracted
# from test/incus/test-failover.sh, executed under `set -euo pipefail`.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
producer="$root/scripts/iperf-json-metrics.py"
failover="$here/test-failover.sh"

scratch_root="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$scratch_root" || { echo "FATAL: cannot create scratch root ${scratch_root}" >&2; exit 1; }
tmp=$(mktemp -d "${scratch_root}/failover-evidence-selftest.XXXXXX") || { echo "FATAL: cannot create work dir under ${scratch_root}" >&2; exit 1; }
trap 'chmod -R u+rwx "$tmp" 2>/dev/null || true; rm -rf "$tmp"' EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }

# Primary fixture: start stamp 2026-11-01T13:33:55.762Z; stream 5 is zero in
# [1,2] (inside the crash window [1,4]); stream 7 is zero in [5,6] (outside).
python3 - "$tmp/run.json-stream.log" <<'PY'
import json, sys

GBIT = 1e9
lines = [
    {
        "event": "start",
        "data": {
            "connected": [{"socket": 5}, {"socket": 7}],
            "timestamp": {
                "time": "Sun, 01 Nov 2026 13:33:55 GMT",
                "timesecs": 1793540035,
                "timemillisecs": 1793540035762,
            },
            "test_start": {"protocol": "TCP", "num_streams": 2, "duration": 7},
        },
    }
]
for i in range(7):
    rates = {5: 0.0 if i == 1 else 5 * GBIT, 7: 0.0 if i == 5 else 5 * GBIT}
    streams = [
        {
            "socket": s,
            "start": float(i),
            "end": float(i + 1),
            "seconds": 1.0,
            "bytes": int(r / 8),
            "bits_per_second": r,
            "retransmits": 0,
        }
        for s, r in rates.items()
    ]
    total = sum(rates.values())
    lines.append(
        {
            "event": "interval",
            "data": {
                "streams": streams,
                "sum": {
                    "start": float(i),
                    "end": float(i + 1),
                    "seconds": 1.0,
                    "bytes": int(total / 8),
                    "bits_per_second": total,
                    "retransmits": 0,
                },
            },
        }
    )
summ = {"start": 0.0, "end": 7.0, "seconds": 7.0, "bytes": 1, "bits_per_second": 8 * GBIT, "retransmits": 0}
lines.append({"event": "end", "data": {"sum_sent": summ, "sum_received": summ, "streams": []}})
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    fh.write("".join(json.dumps(line) + "\n" for line in lines))
PY

# extract <script> <out>: the unified #19188+#19168 helpers from test-failover.sh.
extract() {
	python3 - "$1" "$2" <<'PY'
import re, sys

text = open(sys.argv[1], encoding="utf-8").read()
out = []
for name in ("ha_zero_interval_details", "failover_archive_evidence"):
    m = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    if not m:
        raise SystemExit(f"cannot extract {name}")
    out.append(m.group(0))
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    fh.write("".join(out))
PY
}

# check_wiring <test-failover.sh>: returns "ok" when all unified #19188+#19168
# placement and verdict invariants hold.
check_wiring() {
	python3 - "$1" <<'PY'
import sys

t = open(sys.argv[1], encoding="utf-8").read()
begin = t.find("# M1 JSON capture/gate fixture begin")
end = t.find("# M1 JSON capture/gate fixture end")
if begin < 0 or end <= begin:
    print(f"missing-fixture-markers begin={begin} end={end}")
    sys.exit(0)
fixture = t[begin:end]
if "FAILOVER_ARTIFACT_DIR" in fixture or "failover_archive_evidence" in fixture:
    print("inside-m1-fixture")
    sys.exit(0)
if "failover_outside_zero_detail" in t:
    print("duplicate-helper-present")
    sys.exit(0)
guard = t.find('if [[ "$iperf_gate_ok" == true ]]; then', end)
call = t.find('failover_archive_evidence "$FAILOVER_ARTIFACT_DIR"', end)
ev_gate = t.find('FAILOVER_EVIDENCE_ARCHIVED:-0', guard)
ev_ptr = t.find('; evidence ${FAILOVER_ARTIFACT_DIR}', guard)
verdict = t.find('<= ${zero_gbps_threshold} Gbit/s) intervals outside the crash and planned-move windows', guard)
note_ref = t.find('${outside_events_note}', guard)
ok = (
    end >= 0
    and guard > end
    and end < call < guard
    and ev_gate > guard
    and ev_ptr > ev_gate
    and verdict > ev_ptr
    and note_ref > guard
)
print("ok" if ok else f"end={end} call={call} guard={guard} ev_gate={ev_gate} ev_ptr={ev_ptr} verdict={verdict} note_ref={note_ref}")
PY
}

# run_core_cells <producer> <test-failover.sh> <workdir>
run_core_cells() {
	local p=$1 f=$2 d=$3
	mkdir -p "$d"
	python3 "$p" "$tmp/run.json-stream.log" --event-sec 1 --event-window-sec 3 \
		>"$d/metrics.json" 2>"$d/producer.err"
	printf 'producer stderr sample line\n' >>"$d/producer.err"
	printf 'gate stderr sample line\n' >"$d/gate.err"
	echo "producer $(python3 - "$d/metrics.json" <<'PY'
import json, sys

m = json.load(open(sys.argv[1], encoding="utf-8"))
rows = m.get("stream_zero_intervals_outside_events") or []
keys_ok = all(set(r) == {"stream", "start", "end", "gbps", "wall_start_utc"} for r in rows)
print(
    m.get("stream_zero_intervals_outside_events_total"),
    "keys_ok=" + str(keys_ok),
    " ".join("%s:%s-%s:%s@%s" % (r["stream"], r["start"], r["end"], r["gbps"], r["wall_start_utc"]) for r in rows),
)
PY
)"
	if ! extract "$f" "$d/fns.sh" 2>"$d/extract.err"; then
		echo "archive extract-failed"
		echo "detail extract-failed"
	else
		(
			set -euo pipefail
			# shellcheck source=/dev/null
			source "$d/fns.sh"
			# shellcheck disable=SC2034 # read by sourced functions
			LOCAL_IPERF_LOG="$tmp/run.json-stream.log"
			# shellcheck disable=SC2034
			LOCAL_IPERF_METRICS="$d/metrics.json"
			# shellcheck disable=SC2034
			LOCAL_IPERF_PRODUCER_ERR="$d/producer.err"
			# shellcheck disable=SC2034
			LOCAL_IPERF_GATE_ERR="$d/gate.err"
			# shellcheck disable=SC2034
			FAILOVER_ARTIFACT_CUSTOM=1
			failover_archive_evidence "$d/evidence" >"$d/archive.out" 2>"$d/archive.err"
			out_banner=$(<"$d/archive.out")
			cmp_ok=1
			for pair in \
				"$LOCAL_IPERF_LOG:$d/evidence/run.json-stream.log" \
				"$LOCAL_IPERF_METRICS:$d/evidence/metrics.json" \
				"$LOCAL_IPERF_PRODUCER_ERR:$d/evidence/producer.err" \
				"$LOCAL_IPERF_GATE_ERR:$d/evidence/gate.err"; do
				src="${pair%%:*}"
				dst="${pair#*:}"
				if ! cmp -s "$src" "$dst"; then
					cmp_ok=0
				fi
			done
			tsv_ok=$(python3 - "$d/evidence/outside-zero-intervals.tsv" <<'PY'
import sys

lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
ok = (
    len(lines) == 2
    and lines[0] == "stream\tstart_s\tend_s\tgbps\twall_start_utc"
    and lines[1] == "7\t5.0\t6.0\t0.0\t2026-11-01T13:34:00.762Z"
)
print("1" if ok else "0:" + repr(lines))
PY
)
			banner_ok=0
			if [[ "$out_banner" == "==> failover iperf3 evidence archived to $d/evidence (#19168)" ]]; then
				banner_ok=1
			fi
			echo "archive archived=${FAILOVER_EVIDENCE_ARCHIVED} cmp_ok=${cmp_ok} tsv_ok=${tsv_ok} banner_ok=${banner_ok}"
			echo "detail $(ha_zero_interval_details "$d/metrics.json")"
		)
	fi
	echo "wiring $(check_wiring "$f")"
}
result() { sed -n "s/^$1 //p" "$2"; }

# 1. Core positive cells: producer 5-key schema, archive cmp -s + TSV, unified detail, wiring.
want_producer='1 keys_ok=True 7:5.0-6.0:0.0@2026-11-01T13:34:00.762Z'
run_core_cells "$producer" "$failover" "$tmp/real" >"$tmp/real.txt"
if [[ "$(result producer "$tmp/real.txt")" == "$want_producer" ]]; then
	ok "producer emits unified 5-key outside-event row (stream 7, gbps, wall_start_utc) without excused stream 5"
else
	bad "producer: got '$(result producer "$tmp/real.txt")', want '$want_producer'"
fi

if [[ "$(result archive "$tmp/real.txt")" == "archived=1 cmp_ok=1 tsv_ok=1 banner_ok=1" ]]; then
	ok "archive preserves exact bytes (log, metrics, producer.err, gate.err), atomic 5-col TSV, banner, and FAILOVER_EVIDENCE_ARCHIVED=1 under set -euo pipefail"
else
	bad "archive: got '$(result archive "$tmp/real.txt")'"
fi

want_detail=$'0.05\t0\ts7 [5.000-6.000s @2026-11-01T13:34:00.762Z]=0.0000G'
if [[ "$(result detail "$tmp/real.txt")" == "$want_detail" ]]; then
	ok "ha_zero_interval_details formats unified threshold, excused count, stream, range, @wall_start_utc, and gbps"
else
	bad "detail: got '$(result detail "$tmp/real.txt")', want '$want_detail'"
fi

if [[ "$(result wiring "$tmp/real.txt")" == "ok" ]]; then
	ok "test-failover.sh keeps archive outside M1 fixture, invokes it before verdicts, and gates evidence pointer on FAILOVER_EVIDENCE_ARCHIVED"
else
	bad "wiring: got '$(result wiring "$tmp/real.txt")'"
fi

# Extract real functions once for targeted edge-case tests below.
extract "$failover" "$tmp/real-fns.sh"

# 2. ha_zero_interval_details overflow count preservation (>16 events -> +N more).
python3 - "$tmp/overflow.metrics.json" <<'PY'
import json, sys

events = [
    {"stream": str(i), "start": float(i), "end": float(i + 1), "gbps": 0.0, "wall_start_utc": f"2026-11-01T13:34:{i:02d}.000Z"}
    for i in range(1, 21)
]
m = {
    "ok": True,
    "zero_gbps_threshold": 0.05,
    "stream_zero_intervals_resume_excused_total": 3,
    "stream_zero_intervals_outside_events_total": 25,
    "stream_zero_intervals_outside_events": events,
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(m, fh)
PY
overflow_detail=$(
	set -euo pipefail
	# shellcheck source=/dev/null
	source "$tmp/real-fns.sh"
	ha_zero_interval_details "$tmp/overflow.metrics.json"
)
if [[ "$overflow_detail" == $'0.05\t3\ts1 [1.000-2.000s @2026-11-01T13:34:01.000Z]=0.0000G,'*", +9 more" ]]; then
	ok "ha_zero_interval_details preserves outside_total - len(parts) overflow count (+9 more for 25 total, 16 shown)"
else
	bad "ha_zero_interval_details overflow: got '$overflow_detail'"
fi

# 3. Producer timestamp edge cases: timesecs-only, missing, "start": null, non-numeric, overflow.
if python3 - "$producer" "$tmp/ts-cases" <<'PY'
import json, os, subprocess, sys

producer, outdir = sys.argv[1], sys.argv[2]
os.makedirs(outdir, exist_ok=True)
GBIT = 1e9

def make_json_payload(start_field):
    intervals = []
    for i in range(3):
        bps = 0.0 if i == 1 else 5 * GBIT
        intervals.append({
            "streams": [{"socket": 7, "start": float(i), "end": float(i + 1), "seconds": 1.0, "bytes": int(bps / 8), "bits_per_second": bps}],
            "sum": {"start": float(i), "end": float(i + 1), "seconds": 1.0, "bytes": int(bps / 8), "bits_per_second": bps},
        })
    summ = {"start": 0.0, "end": 3.0, "seconds": 3.0, "bytes": 1, "bits_per_second": 5 * GBIT}
    payload = {"intervals": intervals, "end": {"sum_sent": summ, "sum_received": summ, "streams": []}}
    if start_field is not ...:
        payload["start"] = start_field
    return payload

cases = [
    ("timesecs-only", {"timestamp": {"timesecs": 1793540035}, "test_start": {"protocol": "TCP", "duration": 3}}, "2026-11-01T13:33:56.000Z"),
    ("missing-timestamp", {"test_start": {"protocol": "TCP", "duration": 3}}, ""),
    ("start-null", None, ""),
    ("timestamp-null", {"timestamp": None, "test_start": {"protocol": "TCP", "duration": 3}}, ""),
    ("non-numeric", {"timestamp": {"timemillisecs": "not-a-num", "timesecs": "also-bad"}, "test_start": {"protocol": "TCP", "duration": 3}}, ""),
    ("bool-timestamp", {"timestamp": {"timemillisecs": True, "timesecs": False}, "test_start": {"protocol": "TCP", "duration": 3}}, ""),
    ("overflow-timestamp", {"timestamp": {"timemillisecs": 1e30}, "test_start": {"protocol": "TCP", "duration": 3}}, ""),
]
for name, start_val, want_utc in cases:
    p = os.path.join(outdir, f"{name}.json")
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(make_json_payload(start_val), fh)
    res = subprocess.run([sys.executable, producer, p], capture_output=True, text=True, check=False)
    assert res.returncode == 0, (name, res.returncode, res.stderr)
    m = json.loads(res.stdout)
    assert m["ok"] is True, (name, m)
    rows = m["stream_zero_intervals_outside_events"]
    assert len(rows) == 1, (name, rows)
    assert set(rows[0]) == {"stream", "start", "end", "gbps", "wall_start_utc"}, (name, rows[0])
    assert rows[0]["wall_start_utc"] == want_utc, (name, rows[0], want_utc)
PY
then
	ok "producer handles timesecs-only, missing, start:null, non-numeric, bool, and overflow timestamps without crashing"
else
	bad "producer timestamp edge cases failed"
fi

# 4. ok:false metrics archives raw files cleanly and skips misleading empty TSV.
ok_false_res=$(
	set -euo pipefail
	# shellcheck source=/dev/null
	source "$tmp/real-fns.sh"
	d="$tmp/ok-false"
	mkdir -p "$d"
	printf 'raw log\n' >"$d/run.log"
	printf '{"ok":false,"error":"metrics_parse_failed"}\n' >"$d/metrics.json"
	printf 'parse err\n' >"$d/producer.err"
	printf 'gate err\n' >"$d/gate.err"
	# shellcheck disable=SC2034
	LOCAL_IPERF_LOG="$d/run.log" LOCAL_IPERF_METRICS="$d/metrics.json"
	# shellcheck disable=SC2034
	LOCAL_IPERF_PRODUCER_ERR="$d/producer.err" LOCAL_IPERF_GATE_ERR="$d/gate.err"
	# shellcheck disable=SC2034
	FAILOVER_ARTIFACT_CUSTOM=1
	failover_archive_evidence "$d/ev" >"$d/out" 2>"$d/err"
	banner=$(<"$d/out")
	tsv_absent=0
	[[ ! -e "$d/ev/outside-zero-intervals.tsv" ]] && tsv_absent=1
	cmp_ok=0
	if cmp -s "$d/run.log" "$d/ev/run.log" && cmp -s "$d/metrics.json" "$d/ev/metrics.json" && cmp -s "$d/producer.err" "$d/ev/producer.err" && cmp -s "$d/gate.err" "$d/ev/gate.err"; then
		cmp_ok=1
	fi
	warn_ok=0
	grep -q 'skipping outside-zero-intervals.tsv' "$d/err" && warn_ok=1
	banner_ok=0
	[[ "$banner" == "==> failover iperf3 evidence archived to $d/ev (#19168)" ]] && banner_ok=1
	echo "archived=${FAILOVER_EVIDENCE_ARCHIVED} tsv_absent=${tsv_absent} cmp_ok=${cmp_ok} warn_ok=${warn_ok} banner_ok=${banner_ok}"
)
if [[ "$ok_false_res" == "archived=1 tsv_absent=1 cmp_ok=1 warn_ok=1 banner_ok=1" ]]; then
	ok "ok:false metrics archives raw files, warns, and does not write a misleading empty TSV"
else
	bad "ok:false metrics handling: got '$ok_false_res'"
fi

# 5. Failure / safety edge paths under set -euo pipefail (never abort, never claim archived, clean up partials).
# 5a. Read-only $dir
ro_res=$(
	set -euo pipefail
	# shellcheck source=/dev/null
	source "$tmp/real-fns.sh"
	d="$tmp/ro-case"
	mkdir -p "$d/ro"
	chmod 0555 "$d/ro"
	# shellcheck disable=SC2034
	LOCAL_IPERF_LOG="$tmp/run.json-stream.log" LOCAL_IPERF_METRICS="$tmp/real/metrics.json"
	# shellcheck disable=SC2034
	LOCAL_IPERF_PRODUCER_ERR="$tmp/real/producer.err" LOCAL_IPERF_GATE_ERR="$tmp/real/gate.err"
	# shellcheck disable=SC2034
	FAILOVER_ARTIFACT_CUSTOM=1
	failover_archive_evidence "$d/ro" >"$d/out" 2>"$d/err"
	banner=$(<"$d/out")
	warn_ok=0
	grep -q 'WARNING:' "$d/err" && warn_ok=1
	note=""
	if [[ "${FAILOVER_EVIDENCE_ARCHIVED:-0}" -eq 1 ]]; then
		note="; evidence $d/ro"
	fi
	echo "archived=${FAILOVER_EVIDENCE_ARCHIVED} banner_empty=$([[ -z "$banner" ]] && echo 1 || echo 0) warn_ok=${warn_ok} note_empty=$([[ -z "$note" ]] && echo 1 || echo 0)"
)
if [[ "$ro_res" == "archived=0 banner_empty=1 warn_ok=1 note_empty=1" ]]; then
	ok "read-only evidence dir warns without aborting under set -euo pipefail and omits banner/evidence pointer"
else
	bad "read-only dir case: got '$ro_res'"
fi

# 5b. Symlinked $dir (with and without trailing slash)
symdir_res=$(
	set -euo pipefail
	# shellcheck source=/dev/null
	source "$tmp/real-fns.sh"
	d="$tmp/symdir-case"
	mkdir -p "$d/real-target"
	ln -s "$d/real-target" "$d/link-dir"
	# shellcheck disable=SC2034
	LOCAL_IPERF_LOG="$tmp/run.json-stream.log" LOCAL_IPERF_METRICS="$tmp/real/metrics.json"
	# shellcheck disable=SC2034
	LOCAL_IPERF_PRODUCER_ERR="$tmp/real/producer.err" LOCAL_IPERF_GATE_ERR="$tmp/real/gate.err"
	# shellcheck disable=SC2034
	FAILOVER_ARTIFACT_CUSTOM=1
	failover_archive_evidence "$d/link-dir" >"$d/out1" 2>"$d/err1"
	b1=$(<"$d/out1")
	a1="$FAILOVER_EVIDENCE_ARCHIVED"
	failover_archive_evidence "$d/link-dir/" >"$d/out2" 2>"$d/err2"
	b2=$(<"$d/out2")
	a2="$FAILOVER_EVIDENCE_ARCHIVED"
	target_empty=$([[ -z "$(ls -A "$d/real-target")" ]] && echo 1 || echo 0)
	w1=$(grep -q 'refusing symlinked evidence dir' "$d/err1" && echo 1 || echo 0)
	w2=$(grep -q 'refusing symlinked evidence dir' "$d/err2" && echo 1 || echo 0)
	echo "a1=${a1} a2=${a2} b_empty=$([[ -z "$b1" && -z "$b2" ]] && echo 1 || echo 0) target_empty=${target_empty} w1=${w1} w2=${w2}"
)
if [[ "$symdir_res" == "a1=0 a2=0 b_empty=1 target_empty=1 w1=1 w2=1" ]]; then
	ok "symlinked evidence dir (bare and trailing-slash) is refused cleanly without writing through symlink"
else
	bad "symlinked dir case: got '$symdir_res'"
fi

# 5c. FAILOVER_ARTIFACT_DIR=$TMPDIR (same-file src == dst)
samedir_res=$(
	set -euo pipefail
	# shellcheck source=/dev/null
	source "$tmp/real-fns.sh"
	d="$tmp/samedir-case"
	mkdir -p "$d"
	cp "$tmp/run.json-stream.log" "$d/run.json-stream.log"
	cp "$tmp/real/metrics.json" "$d/metrics.json"
	# shellcheck disable=SC2034
	LOCAL_IPERF_LOG="$d/run.json-stream.log" LOCAL_IPERF_METRICS="$d/metrics.json"
	# shellcheck disable=SC2034
	LOCAL_IPERF_PRODUCER_ERR="" LOCAL_IPERF_GATE_ERR=""
	# shellcheck disable=SC2034
	FAILOVER_ARTIFACT_CUSTOM=1
	failover_archive_evidence "$d" >"$d/out" 2>"$d/err"
	banner=$(<"$d/out")
	src_intact=0
	if cmp -s "$tmp/run.json-stream.log" "$d/run.json-stream.log" && cmp -s "$tmp/real/metrics.json" "$d/metrics.json"; then
		src_intact=1
	fi
	warn_ok=$(grep -q 'refusing evidence archive into source dir' "$d/err" && echo 1 || echo 0)
	tsv_absent=$([[ ! -e "$d/outside-zero-intervals.tsv" ]] && echo 1 || echo 0)
	echo "archived=${FAILOVER_EVIDENCE_ARCHIVED} banner_empty=$([[ -z "$banner" ]] && echo 1 || echo 0) src_intact=${src_intact} warn_ok=${warn_ok} tsv_absent=${tsv_absent}"
)
if [[ "$samedir_res" == "archived=0 banner_empty=1 src_intact=1 warn_ok=1 tsv_absent=1" ]]; then
	ok "FAILOVER_ARTIFACT_DIR==source dir warns, preserves source files intact, and omits banner/evidence pointer"
else
	bad "same-dir case: got '$samedir_res'"
fi

# 5d. Symlinked source file triggers failure and cleans up partial files + newly created dir
symsrc_res=$(
	set -euo pipefail
	# shellcheck source=/dev/null
	source "$tmp/real-fns.sh"
	d="$tmp/symsrc-case"
	mkdir -p "$d"
	printf 'secret\n' >"$d/secret.txt"
	ln -s "$d/secret.txt" "$d/bad-producer.err"
	# shellcheck disable=SC2034
	LOCAL_IPERF_LOG="$tmp/run.json-stream.log" LOCAL_IPERF_METRICS="$tmp/real/metrics.json"
	# shellcheck disable=SC2034
	LOCAL_IPERF_PRODUCER_ERR="$d/bad-producer.err" LOCAL_IPERF_GATE_ERR="$tmp/real/gate.err"
	# shellcheck disable=SC2034
	FAILOVER_ARTIFACT_CUSTOM=1
	failover_archive_evidence "$d/new-ev" >"$d/out" 2>"$d/err"
	banner=$(<"$d/out")
	dir_gone=$([[ ! -e "$d/new-ev" ]] && echo 1 || echo 0)
	warn_ok=$(grep -q 'refusing symlinked evidence source' "$d/err" && echo 1 || echo 0)
	echo "archived=${FAILOVER_EVIDENCE_ARCHIVED} banner_empty=$([[ -z "$banner" ]] && echo 1 || echo 0) dir_gone=${dir_gone} warn_ok=${warn_ok}"
)
if [[ "$symsrc_res" == "archived=0 banner_empty=1 dir_gone=1 warn_ok=1" ]]; then
	ok "symlinked source file is refused and cleans up partial copies and newly created dir"
else
	bad "symlinked source case: got '$symsrc_res'"
fi

# 5e. Symlinked destination TSV triggers failure and cleans up copied files without touching symlink target
symtsv_res=$(
	set -euo pipefail
	# shellcheck source=/dev/null
	source "$tmp/real-fns.sh"
	d="$tmp/symtsv-case"
	mkdir -p "$d/ev"
	printf 'untouched\n' >"$d/victim.txt"
	ln -s "$d/victim.txt" "$d/ev/outside-zero-intervals.tsv"
	# shellcheck disable=SC2034
	LOCAL_IPERF_LOG="$tmp/run.json-stream.log" LOCAL_IPERF_METRICS="$tmp/real/metrics.json"
	# shellcheck disable=SC2034
	LOCAL_IPERF_PRODUCER_ERR="$tmp/real/producer.err" LOCAL_IPERF_GATE_ERR="$tmp/real/gate.err"
	# shellcheck disable=SC2034
	FAILOVER_ARTIFACT_CUSTOM=1
	failover_archive_evidence "$d/ev" >"$d/out" 2>"$d/err"
	banner=$(<"$d/out")
	victim_ok=$([[ "$(cat "$d/victim.txt")" == "untouched" ]] && echo 1 || echo 0)
	cleaned_ok=$([[ ! -e "$d/ev/run.json-stream.log" && ! -e "$d/ev/metrics.json" ]] && echo 1 || echo 0)
	warn_ok=$(grep -q 'refusing symlinked TSV destination' "$d/err" && echo 1 || echo 0)
	echo "archived=${FAILOVER_EVIDENCE_ARCHIVED} banner_empty=$([[ -z "$banner" ]] && echo 1 || echo 0) victim_ok=${victim_ok} cleaned_ok=${cleaned_ok} warn_ok=${warn_ok}"
)
if [[ "$symtsv_res" == "archived=0 banner_empty=1 victim_ok=1 cleaned_ok=1 warn_ok=1" ]]; then
	ok "symlinked outside-zero-intervals.tsv is refused, target stays untouched, and partial copies are cleaned up"
else
	bad "symlinked TSV case: got '$symtsv_res'"
fi

# 6. Retention pruning under default root vs never pruning custom FAILOVER_ARTIFACT_DIR.
retain_res=$(
	set -euo pipefail
	# shellcheck source=/dev/null
	source "$tmp/real-fns.sh"
	d="$tmp/retain-case"
	mkdir -p "$d/scratch/failover-evidence/20261101T000001Z-101" \
		"$d/scratch/failover-evidence/20261101T000002Z-102" \
		"$d/scratch/failover-evidence/unrelated-dir"
	mkdir -p "$d/custom-parent/20261101T000001Z-201" \
		"$d/custom-parent/20261101T000002Z-202"
	# shellcheck disable=SC2034
	LOCAL_IPERF_LOG="$tmp/run.json-stream.log" LOCAL_IPERF_METRICS="$tmp/real/metrics.json"
	# shellcheck disable=SC2034
	LOCAL_IPERF_PRODUCER_ERR="$tmp/real/producer.err" LOCAL_IPERF_GATE_ERR="$tmp/real/gate.err"
	# 6a. Default root with FAILOVER_ARTIFACT_KEEP=2 prunes oldest run dir only.
	# shellcheck disable=SC2034
	TMPDIR="$d/scratch" FAILOVER_ARTIFACT_KEEP=2 FAILOVER_ARTIFACT_CUSTOM=0
	failover_archive_evidence "$d/scratch/failover-evidence/20261101T000003Z-103" >/dev/null
	def_ok=0
	if [[ ! -d "$d/scratch/failover-evidence/20261101T000001Z-101" \
		&& -d "$d/scratch/failover-evidence/20261101T000002Z-102" \
		&& -d "$d/scratch/failover-evidence/20261101T000003Z-103" \
		&& -d "$d/scratch/failover-evidence/unrelated-dir" ]]; then
		def_ok=1
	fi
	# 6b. Custom FAILOVER_ARTIFACT_DIR with FAILOVER_ARTIFACT_KEEP=1 never prunes siblings.
	# shellcheck disable=SC2034
	TMPDIR="$d/scratch" FAILOVER_ARTIFACT_KEEP=1 FAILOVER_ARTIFACT_CUSTOM=1
	failover_archive_evidence "$d/custom-parent/20261101T000003Z-203" >/dev/null
	cust_ok=0
	if [[ -d "$d/custom-parent/20261101T000001Z-201" \
		&& -d "$d/custom-parent/20261101T000002Z-202" \
		&& -d "$d/custom-parent/20261101T000003Z-203" ]]; then
		cust_ok=1
	fi
	echo "def_ok=${def_ok} cust_ok=${cust_ok}"
)
if [[ "$retain_res" == "def_ok=1 cust_ok=1" ]]; then
	ok "retention cap prunes oldest default-root run dirs (preserving unrelated dirs) and never prunes custom FAILOVER_ARTIFACT_DIR"
else
	bad "retention cap case: got '$retain_res'"
fi

# 7. Fail-on-revert mutations against unified #19188+#19168 producer/archive/verdict wiring.
# Mutation 1: producer drops wall_start_utc field value (reverts to empty string).
sed 's/"wall_start_utc": _wall_start_utc(start_ms, stream_start)/"wall_start_utc": ""/' "$producer" >"$tmp/m1.py"
if cmp -s "$producer" "$tmp/m1.py"; then
	bad "mutation drop-wall-utc: anchor not found"
else
	run_core_cells "$tmp/m1.py" "$failover" "$tmp/m1" >"$tmp/m1.txt"
	if [[ "$(result producer "$tmp/m1.txt")" != "$want_producer" && "$(result detail "$tmp/m1.txt")" != "$want_detail" ]]; then
		ok "mutation drop-wall-utc: producer and ha_zero_interval_details cells fail"
	else
		bad "mutation drop-wall-utc: cells unexpectedly passed"
	fi
fi

# Mutation 2: archive skips LOCAL_IPERF_LOG.
# shellcheck disable=SC2016
sed 's/"\${LOCAL_IPERF_LOG:-}" //' "$failover" >"$tmp/m2.sh"
if cmp -s "$failover" "$tmp/m2.sh"; then
	bad "mutation archive-skips-log: anchor not found"
else
	run_core_cells "$producer" "$tmp/m2.sh" "$tmp/m2" >"$tmp/m2.txt"
	if [[ "$(result archive "$tmp/m2.txt")" != "archived=1 cmp_ok=1 tsv_ok=1 banner_ok=1" ]]; then
		ok "mutation archive-skips-log: archive cell fails"
	else
		bad "mutation archive-skips-log: archive cell unexpectedly passed"
	fi
fi

# Mutation 3: archive call removed from test-failover.sh.
# shellcheck disable=SC2016
sed '/^failover_archive_evidence "\$FAILOVER_ARTIFACT_DIR"$/d' "$failover" >"$tmp/m3.sh"
if cmp -s "$failover" "$tmp/m3.sh"; then
	bad "mutation archive-not-called: anchor not found"
else
	if [[ "$(check_wiring "$tmp/m3.sh")" != "ok" ]]; then
		ok "mutation archive-not-called: wiring cell fails"
	else
		bad "mutation archive-not-called: wiring cell unexpectedly passed"
	fi
fi

# Mutation 4: verdict evidence pointer removed from test-failover.sh.
# shellcheck disable=SC2016
sed '/; evidence \${FAILOVER_ARTIFACT_DIR}/d' "$failover" >"$tmp/m4.sh"
if cmp -s "$failover" "$tmp/m4.sh"; then
	bad "mutation drop-evidence-pointer: anchor not found"
else
	if [[ "$(check_wiring "$tmp/m4.sh")" != "ok" ]]; then
		ok "mutation drop-evidence-pointer: wiring cell fails"
	else
		bad "mutation drop-evidence-pointer: wiring cell unexpectedly passed"
	fi
fi

echo "failover-evidence selftest: ${pass} passed, ${fail} failed"
[[ "$fail" -eq 0 ]]
