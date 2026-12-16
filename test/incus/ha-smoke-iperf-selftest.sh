#!/usr/bin/env bash
# Hermetic self-test for ha-smoke-iperf-lib.sh and multi-transition HA smokes
# (#20256, #20154, #20404).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE"
WORK=$(mktemp -d "${TMP_BASE}/xpf-ha-smoke-iperf-selftest.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*" >&2; FAIL=$((FAIL + 1)); }

# shellcheck source=test/incus/ha-smoke-iperf-lib.sh
source "${SCRIPT_DIR}/ha-smoke-iperf-lib.sh"

CLUSTER_LAN_HOST="mock-lan"
failover_wait_main_iperf_result() { return 0; }
incus() {
	if [[ "$1" == "exec" && "$*" == *" cat "* ]]; then
		cat "${MOCK_CAPTURE_FILE:?}"
		return 0
	fi
	return 91
}

# ── #20256: collapse_detected MUST emit a FAIL cell in ha_smoke_iperf_verdicts ──

collapse_fixture="${WORK}/collapse.jsonl"
healthy_fixture="${WORK}/healthy.jsonl"

python3 - "$collapse_fixture" "$healthy_fixture" <<'PY'
import json, sys

def write_jsonl(path, per_sec_gbps):
    start_ts = 1700000000
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps({
            "event": "start",
            "data": {
                "timestamp": {"timesecs": start_ts, "timemillisecs": start_ts * 1000},
                "test_start": {"num_streams": 4, "duration": len(per_sec_gbps)},
            },
        }) + "\n")
        total_bytes = 0
        for sec, gbps in enumerate(per_sec_gbps):
            agg_bps = gbps * 1e9
            per_s_bps = agg_bps / 4.0
            per_s_bytes = int(per_s_bps / 8.0)
            total_bytes += int(agg_bps / 8.0)
            streams = [
                {"socket": sid, "start": float(sec), "end": float(sec + 1), "bytes": per_s_bytes, "bits_per_second": per_s_bps}
                for sid in (5, 7, 9, 11)
            ]
            f.write(json.dumps({
                "event": "interval",
                "data": {
                    "streams": streams,
                    "sum": {"start": float(sec), "end": float(sec + 1), "bytes": int(agg_bps / 8.0), "bits_per_second": agg_bps},
                },
            }) + "\n")
        avg_bps = (total_bytes * 8.0) / len(per_sec_gbps)
        f.write(json.dumps({
            "event": "end",
            "data": {
                "sum_sent": {"seconds": float(len(per_sec_gbps)), "bytes": total_bytes, "bits_per_second": avg_bps, "retransmits": 0},
                "sum_received": {"seconds": float(len(per_sec_gbps)), "bytes": total_bytes, "bits_per_second": avg_bps},
            },
        }) + "\n")

# Collapse shape: high 12 Gbps early peak, then post-transition sustained tail at 2.0 Gbps
# (above 1.0 Gbps floor, 0 zero intervals, but tail/peak = 2/12 = 0.167 < 0.35 -> collapse_detected=true!)
write_jsonl(sys.argv[1], [12.0] * 15 + [2.0] * 15)
# Healthy steady shape: steady 8.0 Gbps throughout
write_jsonl(sys.argv[2], [8.0] * 30)
PY

verdicts_collapse=$(MOCK_CAPTURE_FILE="$collapse_fixture" ha_smoke_iperf_verdicts /fixture/collapse.jsonl 30 4 1 10 20)
if grep -q '^PASS iperf3 throughput:' <<<"$verdicts_collapse" &&
	grep -q '^FAIL iperf3 interval collapse detected:' <<<"$verdicts_collapse"; then
	ok "#20256 ha_smoke_iperf_verdicts FAILs sustained tail/peak collapse even when avg_gbps passes and zero-intervals=0"
else
	bad "#20256 collapse fixture did not emit FAIL collapse cell: $verdicts_collapse"
fi

verdicts_healthy=$(MOCK_CAPTURE_FILE="$healthy_fixture" ha_smoke_iperf_verdicts /fixture/healthy.jsonl 30 4 1 10 20)
if grep -q '^PASS iperf3 interval collapse not detected$' <<<"$verdicts_healthy" &&
	! grep -q '^FAIL ' <<<"$verdicts_healthy"; then
	ok "#20256 healthy steady capture passes collapse check with zero FAIL cells"
else
	bad "#20256 healthy steady capture unexpected: $verdicts_healthy"
fi

# ── #20154: crash vs planned policy with same-clock wall-clock brackets ──

# Build a two-transition crash JSONL fixture:
#   - Transition 1 at 10.2s (epoch 1700000010.2): stream 11 is a 4.0s RTO straggler
#     (zero in [10,11], [11,12], [12,13], [13,14]; resumes in [14,15] -> COST, NOT FAIL!)
#   - Transition 2 at 30.2s (epoch 1700000030.2): all 4 streams resume cleanly in [31,32] -> PASS.
crash_straggler_2t="${WORK}/crash-straggler-2t.jsonl"
crash_pre_bytes_dead="${WORK}/crash-pre-bytes-dead.jsonl"
planned_2t_ok="${WORK}/planned-2t-ok.jsonl"
planned_2t_stall2="${WORK}/planned-2t-stall2.jsonl"
crash_shifted_anchor="${WORK}/crash-shifted-anchor.jsonl"

python3 - "$crash_straggler_2t" "$crash_pre_bytes_dead" "$planned_2t_ok" "$planned_2t_stall2" "$crash_shifted_anchor" <<'PY'
import json, sys

def emit(path, duration, stream_bps_fn):
    start_ts = 1700000000
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps({
            "event": "start",
            "data": {
                "timestamp": {"timesecs": start_ts, "timemillisecs": start_ts * 1000},
                "test_start": {"num_streams": 4, "duration": duration},
            },
        }) + "\n")
        total_bytes = 0
        for sec in range(duration):
            streams = []
            agg = 0.0
            for sid in (5, 7, 9, 11):
                bps = stream_bps_fn(sec, sid)
                agg += bps
                streams.append({
                    "socket": sid,
                    "start": float(sec),
                    "end": float(sec + 1),
                    "bytes": int(bps / 8.0),
                    "bits_per_second": bps,
                })
            total_bytes += int(agg / 8.0)
            f.write(json.dumps({
                "event": "interval",
                "data": {
                    "streams": streams,
                    "sum": {"start": float(sec), "end": float(sec + 1), "bytes": int(agg / 8.0), "bits_per_second": agg},
                },
            }) + "\n")
        avg = (total_bytes * 8.0) / duration
        f.write(json.dumps({
            "event": "end",
            "data": {
                "sum_sent": {"seconds": float(duration), "bytes": total_bytes, "bits_per_second": avg, "retransmits": 0},
                "sum_received": {"seconds": float(duration), "bytes": total_bytes, "bits_per_second": avg},
            },
        }) + "\n")

def fn_straggler(sec, sid):
    if sec == 10:
        return 0.0
    if sec in (11, 12, 13) and sid == 11:
        return 0.0
    if sec == 30:
        return 0.0
    return 2_000_000_000.0

def fn_pre_bytes_dead(sec, sid):
    # Crash actually occurs at 10.6s (interval [10,11] has pre-crash bytes!).
    # Stream 11 dies at the crash and NEVER resumes from [11,12] onward.
    # Under an early integer anchor T=9, [10,11] pre-crash bytes would falsely pass [T+1,T+3]!
    if sec == 10:
        return 1_200_000_000.0  # 0.6s of pre-crash data in [10,11]
    if sec >= 11 and sid == 11:
        return 0.0
    return 2_000_000_000.0

def fn_planned_ok(sec, sid):
    return 2_000_000_000.0

def fn_planned_stall2(sec, sid):
    # Two streams stall during planned transition 1 [11,12] -> FAIL under planned-move policy
    if sec == 11 and sid in (9, 11):
        return 0.0
    return 2_000_000_000.0

def fn_shifted_anchor(sec, sid):
    # Integer anchor passed is events[0]=9, but crash occurs at 10.6s with a
    # healthy 2s outage in [11,12] and [12,13]. Only when ha_crash_event_sec
    # aligns 10.6 -> 11.0 (not falling back to 9) does [12,13] stay inside [E,E+3].
    if sec in (11, 12):
        return 0.0
    if sec == 30:
        return 0.0
    return 2_000_000_000.0

emit(sys.argv[1], 45, fn_straggler)
emit(sys.argv[2], 45, fn_pre_bytes_dead)
emit(sys.argv[3], 45, fn_planned_ok)
emit(sys.argv[4], 45, fn_planned_stall2)
emit(sys.argv[5], 45, fn_shifted_anchor)
PY

# (1) Crash policy: 4s RTO straggler at transition 1 scores COST (NOT FAIL), zero-interval budget PASSes
v_strag=$(
	MOCK_CAPTURE_FILE="$crash_straggler_2t" \
	HA_SMOKE_TRANSITION_POLICY=crash \
	HA_SMOKE_EVENT1_EPOCH_BEFORE="1700000010.000" \
	HA_SMOKE_EVENT1_EPOCH_AFTER="1700000010.400" \
	HA_SMOKE_EVENT2_EPOCH_BEFORE="1700000030.000" \
	HA_SMOKE_EVENT2_EPOCH_AFTER="1700000030.400" \
	ha_smoke_iperf_verdicts /fixture/straggler.jsonl 45 4 1 10 30
)
if grep -q '^COST iperf3 transition 1 streams:' <<<"$v_strag" &&
	grep -q '^PASS iperf3 transition 2 streams:' <<<"$v_strag" &&
	grep -q '^PASS iperf3 whole-run per-stream zero intervals' <<<"$v_strag" &&
	! grep -q '^FAIL ' <<<"$v_strag"; then
	ok "#20154 crash policy scores 4s RTO straggler COST (zero FAILs, zero-interval budget aligned)"
else
	bad "#20154 crash policy straggler unexpected: $v_strag"
fi

# (2) Crash policy: pre-event bytes in [10,11] before crash at [10.6,10.8] CANNOT fake recovery when stream 11 dies
v_predead=$(
	MOCK_CAPTURE_FILE="$crash_pre_bytes_dead" \
	HA_SMOKE_TRANSITION_POLICY=crash \
	HA_SMOKE_EVENT1_EPOCH_BEFORE="1700000010.600" \
	HA_SMOKE_EVENT1_EPOCH_AFTER="1700000010.800" \
	HA_SMOKE_EVENT2_EPOCH_BEFORE="1700000030.000" \
	HA_SMOKE_EVENT2_EPOCH_AFTER="1700000030.200" \
	ha_smoke_iperf_verdicts /fixture/predead.jsonl 45 4 1 9 30
)
if grep -q '^FAIL iperf3 transition 1 streams:' <<<"$v_predead"; then
	ok "#20154 crash policy with wall-clock bracket rejects pre-crash bytes as recovery when stream 11 dies"
else
	bad "#20154 crash policy pre-crash-bytes dead stream did not FAIL: $v_predead"
fi

# (2b) Shifted-integer-anchor regression: events[0]=9, actual crash at 10.6s with 2s outage [11,13].
# Proves ha_crash_event_sec is defined and aligns 10.6 -> 11.0 instead of falling back to 9.
v_shifted=$(
	MOCK_CAPTURE_FILE="$crash_shifted_anchor" \
	HA_SMOKE_TRANSITION_POLICY=crash \
	HA_SMOKE_EVENT1_EPOCH_BEFORE="1700000010.600" \
	HA_SMOKE_EVENT1_EPOCH_AFTER="1700000010.800" \
	HA_SMOKE_EVENT2_EPOCH_BEFORE="1700000030.000" \
	HA_SMOKE_EVENT2_EPOCH_AFTER="1700000030.200" \
	ha_smoke_iperf_verdicts /fixture/shifted.jsonl 45 4 1 9 30
)
if grep -q '^PASS iperf3 transition 1 streams:' <<<"$v_shifted" &&
	grep -q '^PASS iperf3 whole-run per-stream zero intervals' <<<"$v_shifted" &&
	! grep -q '^FAIL ' <<<"$v_shifted"; then
	ok "#20154 shifted-integer-anchor (events[0]=9, crash at 10.6s, 2s outage) aligns via ha_crash_event_sec and PASSes with 0 FAILs"
else
	bad "#20154 shifted-integer-anchor regression failed: $v_shifted"
fi

# (3) Planned policy (test-active-active.sh): healthy 0-stall planned transitions PASS; 2-stream stall FAILs
v_plan_ok=$(
	MOCK_CAPTURE_FILE="$planned_2t_ok" \
	HA_SMOKE_TRANSITION_POLICY=planned \
	HA_SMOKE_EVENT1_EPOCH_BEFORE="1700000010.100" \
	HA_SMOKE_EVENT1_EPOCH_AFTER="1700000010.400" \
	HA_SMOKE_EVENT2_EPOCH_BEFORE="1700000030.100" \
	HA_SMOKE_EVENT2_EPOCH_AFTER="1700000030.400" \
	ha_smoke_iperf_verdicts /fixture/plan-ok.jsonl 45 4 1 10 30
)
if grep -q '^PASS iperf3 planned transition 1: no stream stalled within' <<<"$v_plan_ok" &&
	grep -q '^PASS iperf3 planned transition 2: no stream stalled within' <<<"$v_plan_ok" &&
	! grep -Fq 'planned move verdict missing' <<<"$v_plan_ok" &&
	! grep -q '^FAIL ' <<<"$v_plan_ok"; then
	ok "#20154 planned policy PASSes zero-stall planned transitions with real diagnostic text"
else
	bad "#20154 planned policy healthy fixture unexpected: $v_plan_ok"
fi

v_plan_bad=$(
	MOCK_CAPTURE_FILE="$planned_2t_stall2" \
	HA_SMOKE_TRANSITION_POLICY=planned \
	HA_SMOKE_EVENT1_EPOCH_BEFORE="1700000010.100" \
	HA_SMOKE_EVENT1_EPOCH_AFTER="1700000010.400" \
	HA_SMOKE_EVENT2_EPOCH_BEFORE="1700000030.100" \
	HA_SMOKE_EVENT2_EPOCH_AFTER="1700000030.400" \
	ha_smoke_iperf_verdicts /fixture/plan-bad.jsonl 45 4 1 10 30
)
if grep -q '^FAIL iperf3 planned transition 1:' <<<"$v_plan_bad" &&
	! grep -Fq 'planned move verdict missing' <<<"$v_plan_bad"; then
	ok "#20154 planned policy FAILs two-stream stall during planned move with real diagnostic text"
else
	bad "#20154 planned policy 2-stream stall did not FAIL with diagnostic text: $v_plan_bad"
fi

# (4) Structural wiring check across all three callers
for spec in \
	"test-double-failover.sh:crash" \
	"test-chained-crash.sh:crash" \
	"test-active-active.sh:planned"; do
	f="${SCRIPT_DIR}/${spec%%:*}"
	pol="${spec##*:}"
	if grep -q "HA_SMOKE_TRANSITION_POLICY=${pol}" "$f" &&
		grep -q 'EVENT1_EPOCH_BEFORE=$(ha_smoke_wall_now)' "$f" &&
		grep -q 'EVENT1_EPOCH_AFTER=$(ha_smoke_wall_now)' "$f" &&
		grep -q 'EVENT2_EPOCH_BEFORE=$(ha_smoke_wall_now)' "$f" &&
		grep -q 'EVENT2_EPOCH_AFTER=$(ha_smoke_wall_now)' "$f" &&
		grep -q 'COST\\ \*)' "$f"; then
		ok "#20154 ${spec%%:*} wires same-clock epoch brackets and policy=${pol}"
	else
		bad "#20154 ${spec%%:*} missing epoch bracket or policy=${pol} wiring"
	fi
done

# ── #20404: test-chained-crash.sh Phase 4 invokes check_session_sync for fw1 takeover-ready ──

run_20404_phase4() {
	local mode="$1"
	local d="$WORK/20404-$mode"
	mkdir -p "$d"
	printf '0\n' >"$d/polls"
	local out rc=0
	out=$(
		exec 2>&1
		source "${SCRIPT_DIR}/deploy-lib.sh"
		eval "$(awk '/^check_session_sync\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "${SCRIPT_DIR}/test-chained-crash.sh")"
		PASS=0; FAIL=0; ERRORS=()
		info() { echo "INFO: $*"; }
		pass() { echo "PASS_CELL: $*"; PASS=$((PASS + 1)); }
		fail() { echo "FAIL_CELL: $*"; FAIL=$((FAIL + 1)); ERRORS+=("$*"); }
		sleep() { :; }
		FW0="fw0"; FW1="fw1"; CLUSTER_LAN_HOST="lan"; IPERF_TARGET="172.16.80.200"
		VM_RESTART_WAIT=1; TAKEOVER_WAIT=2
		wait_for_xpfd() { echo 1; }
		fw0_is_primary() { return 0; }
		check_no_dual_active() { pass "$1: no dual-active"; }
		instance_running() { return 0; }
		incus() {
			local inst="$2"
			if [[ "$*" == *"show chassis cluster status"* ]]; then
				local p
				p=$(cat "$d/polls")
				p=$((p + 1))
				printf '%s\n' "$p" >"$d/polls"
				local tr1="yes"
				if [[ "$mode" == "rg1_not_ready" ]]; then
					tr1="no (session sync startup hold)"
				elif [[ "$mode" == "converges_on_poll2" && "$p" -le 2 ]]; then
					tr1="no (bulk sync in progress)"
				fi
				cat <<EOF
Redundancy group: 0 , Failover count: 0
node1  100      secondary      no       no       None
  Takeover ready: yes
node0  200      primary        no       no       None
Redundancy group: 1 , Failover count: 0
node1  100      secondary      no       no       None
  Takeover ready: ${tr1}
node0  200      primary        no       no       None
Redundancy group: 2 , Failover count: 0
node1  100      secondary      no       no       None
  Takeover ready: yes
node0  200      primary        no       no       None
EOF
				return 0
			fi
			return 0
		}
		phase4_code=$(awk '/^# Phase 4: Restart fw1/,/^# ── Wait for iperf3/{if (!/^# ── Wait for iperf3/) print}' "${SCRIPT_DIR}/test-chained-crash.sh")
		eval "$phase4_code"
		echo "SUMMARY PASS=$PASS FAIL=$FAIL"
	) || rc=$?
	CASE_OUT_20404="$out"
}

run_20404_phase4 rg1_not_ready
if grep -Fq 'FAIL_CELL: phase4: fw1: not takeover-ready for every RG' <<<"$CASE_OUT_20404" &&
	grep -Fq 'SUMMARY PASS=' <<<"$CASE_OUT_20404" &&
	grep -Fq 'FAIL=1' <<<"$CASE_OUT_20404"; then
	ok "#20404 test-chained-crash Phase 4 fails when fw1 RG0=yes but RG1=no (sync hold)"
else
	bad "#20404 Phase 4 rg1_not_ready unexpected: $CASE_OUT_20404"
fi

run_20404_phase4 converges_on_poll2
if grep -Fq 'PASS_CELL: phase4: fw1: takeover ready for every RG (sync established)' <<<"$CASE_OUT_20404" &&
	grep -Fq 'FAIL=0' <<<"$CASE_OUT_20404"; then
	ok "#20404 test-chained-crash Phase 4 waits and passes once fw1 is takeover-ready for every RG"
else
	bad "#20404 Phase 4 converges_on_poll2 unexpected: $CASE_OUT_20404"
fi

echo "----------------------------------------"
echo "ha-smoke-iperf selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
