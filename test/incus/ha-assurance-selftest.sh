#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP_DIR="$(mktemp -d "${ROOT}/.ha-assurance-selftest.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
OUT="${TMP_DIR}/stdout"
ERR="${TMP_DIR}/stderr"
GATE_ERR="${TMP_DIR}/gate-stderr"
ACCESSOR_OUT="${TMP_DIR}/accessor-stdout"
ACCESSOR_ERR="${TMP_DIR}/accessor-stderr"
LOCAL_IPERF_METRICS="${TMP_DIR}/metrics.json"
ARTIFACT_DIR="${TMP_DIR}/artifacts"
BPFRX_CLUSTER_ENV="${ROOT}/test/incus/loss-userspace-cluster.env"
HA_ASSURANCE_SOURCE_ONLY=1
export ARTIFACT_DIR BPFRX_CLUSTER_ENV HA_ASSURANCE_SOURCE_ONLY
# Source the actual legacy consumers and their actual shared gate without
# entering the script's runtime path (which would query a cluster).
# shellcheck disable=SC1091
source "${ROOT}/scripts/userspace-ha-failover-validation.sh"
unset HA_ASSURANCE_SOURCE_ONLY

SAMPLED_WRAPPERS="${TMP_DIR}/sampled-wrappers.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "$SAMPLED_WRAPPERS" <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
blocks = []
for name in (
    "ha_rg1_sampled_counter_delta",
    "ha_rg1_sampled_interface_delta",
    "ha_rg1_report_sample_max",
):
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    if not match:
        raise SystemExit(f"cannot extract {name} for phase-pre rewind coverage")
    blocks.append(match.group(0))
pathlib.Path(sys.argv[2]).write_text("".join(blocks), encoding="utf-8")
PY
# Execute the actual consumers without sourcing test-failover.sh's destructive
# cluster runtime.
source "$SAMPLED_WRAPPERS"

LOCAL_IPERF_METRICS="${TMP_DIR}/metrics.json"

IPERF_DURATION=60
IPERF_COMPLETION_GRACE_SEC=2

fail_test() {
	printf 'FAIL ha-assurance-selftest: %s\n' "$*" >&2
	exit 1
}

assert_eq() {
	local actual="$1"
	local expected="$2"
	local context="$3"
	[[ "$actual" == "$expected" ]] || fail_test "${context}: expected '${expected}', got '${actual}'"
}

PARSED_DURATION="$(TOTAL_CYCLES=1 IPERF_DURATION= BPFRX_CLUSTER_ENV="${ROOT}/test/incus/loss-userspace-cluster.env" \
	HA_ASSURANCE_SOURCE_ONLY=1 bash -c 'source "$1" --cycles 3; printf "%s" "$IPERF_DURATION"' _ \
	"${ROOT}/scripts/userspace-ha-failover-validation.sh")"
assert_eq "$PARSED_DURATION" 185 'default duration uses parsed cycle count'

assert_contains() {
	local text="$1"
	local needle="$2"
	local context="$3"
	[[ "$text" == *"$needle"* ]] || fail_test "${context}: missing '${needle}'"
}

assert_not_contains() {
	local text="$1"
	local needle="$2"
	local context="$3"
	[[ "$text" != *"$needle"* ]] || fail_test "${context}: unexpectedly contains '${needle}'"
}
if ! ha_u64_greater 9223372036854775808 9223372036854775807; then
	fail_test 'u64 measurement comparison overflowed signed Bash arithmetic'
fi
if ! ha_u64_less 1 9223372036854775808 || ! ha_u64_equal 00042 42; then
	fail_test 'u64 measurement comparison mishandled decimal ordering or leading zeros'
fi

reset_verdict() {
	FAILED=0
	VOIDS=0
	METRIC_RESULT=""
	: >"${OUT}"
	: >"${ERR}"
	: >"${GATE_ERR}"
}

write_metrics() {
	python3 - "${LOCAL_IPERF_METRICS}" "$@" <<'PY'
import json
import pathlib
import sys

metrics = {
    "ok": True,
    "error": "",
    "interval_gbps": [1.0],
    "avg_gbps": 1.0,
    "zero_intervals_total": 1,
    "stream_zero_intervals_total": 0,
    "stream_zero_intervals_outside_events_total": 0,
    "zero_streams_outside_events_total": 0,
    "zero_streams_total": 0,
    "retransmits": 7,
    "collapse_detected": False,
    "collapse_reason": "",
    "completed": True,
    "observed_end_sec": 60.0,
}
for argument in sys.argv[2:]:
    if argument.startswith("omit:"):
        del metrics[argument[5:]]
        continue
    name, separator, raw_value = argument.partition("=")
    if not separator:
        raise SystemExit(f"invalid fixture override: {argument}")
    metrics[name] = json.loads(raw_value)
pathlib.Path(sys.argv[1]).write_text(json.dumps(metrics), encoding="utf-8")
PY
}

write_raw_avg() {
	printf '{"ok":true,"error":"","interval_gbps":[1.0],"avg_gbps":%s,"zero_intervals_total":0,"stream_zero_intervals_total":0,"stream_zero_intervals_outside_events_total":0,"zero_streams_outside_events_total":0,"zero_streams_total":0,"retransmits":0,"collapse_detected":false,"collapse_reason":"","completed":true,"observed_end_sec":60}\n' "$1" >"${LOCAL_IPERF_METRICS}"
}

write_raw_interval() {
	printf '{"ok":true,"error":"","interval_gbps":[%s],"avg_gbps":1.0,"zero_intervals_total":0,"stream_zero_intervals_total":0,"stream_zero_intervals_outside_events_total":0,"zero_streams_outside_events_total":0,"zero_streams_total":0,"retransmits":0,"collapse_detected":false,"collapse_reason":"","completed":true,"observed_end_sec":60}\n' "$1" >"${LOCAL_IPERF_METRICS}"
}

assert_helper_status() {
	local expected="$1"
	shift
	local actual
	: >"${OUT}"
	: >"${ERR}"
	if "$@" >"${OUT}" 2>"${ERR}"; then
		actual=0
	else
		actual=$?
	fi
	if [[ "$actual" != "$expected" ]]; then
		fail_test "$* status: expected ${expected}, got ${actual}; stdout=$(<"${OUT}"); stderr=$(<"${ERR}")"
	fi
}

assert_helper_value() {
	local expected="$1"
	shift
	assert_helper_status 0 "$@"
	assert_eq "$(<"${OUT}")" "$expected" "$* value"
}

write_interface_snapshot() {
	python3 - "$1" "$2" "$3" "$4" <<'PY'
import pathlib
import sys

path, interface, rx, tx = sys.argv[1:]
columns = ["0"] * 20
columns[10] = rx
columns[11] = tx
columns[19] = interface
pathlib.Path(path).write_text(
    "Userspace bindings:" + chr(10) + "Slot Queue Header" + chr(10) + " ".join(columns) + chr(10),
    encoding="utf-8",
)
PY
}

run_gate_reject() {
	local expected_reason="$1"
	local gate_output gate_status
	if gate_output="$(ha_metrics_gate "${LOCAL_IPERF_METRICS}" 2>"${GATE_ERR}")"; then
		gate_status=0
	else
		gate_status=$?
	fi
	assert_eq "$gate_status" 2 "gate status for ${expected_reason}"
	assert_eq "$gate_output" "" "gate stdout on VOID"
	assert_contains "$(<"${GATE_ERR}")" "$expected_reason" "gate reason"
}

run_whole_run_consumer() {
	validate_whole_run_metrics >"${OUT}" 2>"${ERR}"
}

run_fabric_path_consumer() {
	validate_phase_fabric_path 1 failover "$FW0" node0 "$FW1" node1 >"${OUT}" 2>"${ERR}"
}

assert_void_consumer() {
	local expected_reason="$1"
	reset_verdict
	run_gate_reject "$expected_reason"
	run_whole_run_consumer
	assert_eq "$FAILED" 0 "${expected_reason}: no measured metric FAIL"
	assert_eq "$VOIDS" 1 "${expected_reason}: one VOID cause"
	assert_eq "$(<"${OUT}")" "" "${expected_reason}: no metric verdict output"
	assert_contains "$(<"${ERR}")" 'VOID iperf3 metrics:' "${expected_reason}: consumer VOID status"
	assert_contains "$(<"${ERR}")" "$expected_reason" "${expected_reason}: consumer VOID reason"
	if legacy_verdict_status; then
		fail_test "${expected_reason}: VOID-only final status returned PASS"
	else
		assert_eq "$?" 77 "${expected_reason}: VOID-only exit status"
	fi
}

assert_all_whole_run_accessors_void() {
	local accessor status
	local -a accessors=(
		count_zero_intervals
		count_stream_zero_intervals
		count_zero_streams
		extract_sender_throughput
		extract_retransmits
		iperf_collapse_detected
		iperf_collapse_reason
		iperf_completed_local
		iperf_effectively_completed_local
	)
	for accessor in "${accessors[@]}"; do
		: >"${ACCESSOR_OUT}"
		: >"${ACCESSOR_ERR}"
		if "$accessor" >"${ACCESSOR_OUT}" 2>"${ACCESSOR_ERR}"; then
			status=0
		else
			status=$?
		fi
		assert_eq "$status" 2 "${accessor} gate status"
		assert_eq "$(<"${ACCESSOR_OUT}")" "" "${accessor} stdout on VOID"
		assert_contains "${IPERF_METRICS_GATE_REASON}" "metrics ok=false" "${accessor} gate reason"
	done
}

printf 'M2.4 (1/8) ok:false fail-closed + sticky FAIL\n'
write_metrics 'ok=false' 'error="metrics_parse_failed"' 'zero_intervals_total=0' 'collapse_detected=false' 'completed=true'
reset_verdict
run_gate_reject 'metrics ok=false: metrics_parse_failed'
assert_all_whole_run_accessors_void
fail 'prior measured FAIL' 2>>"${ERR}"
run_whole_run_consumer
assert_eq "$FAILED" 1 'ok:false must preserve prior measured FAIL'
assert_eq "$VOIDS" 1 'ok:false ordinary VOID count'
assert_eq "$(<"${OUT}")" "" 'ok:false suppresses all metric comparisons'
assert_contains "$(<"${ERR}")" 'VOID iperf3 metrics: metrics ok=false: metrics_parse_failed' 'ok:false VOID evidence'
if legacy_verdict_status; then
	fail_test 'FAIL followed by metrics VOID returned PASS'
else
	assert_eq "$?" 1 'FAIL followed by metrics VOID must remain FAIL'
fi

printf 'M2.4 (2/8) truncated JSON is rule-1 VOID\n'
reset_verdict
printf '{"ok":true,"interval_gbps":[' >"${LOCAL_IPERF_METRICS}"
assert_void_consumer 'invalid JSON'

printf 'M2.4 (3/8) missing metrics file is rule-1 VOID\n'
reset_verdict
LOCAL_IPERF_METRICS="${TMP_DIR}/missing-metrics.json"
assert_void_consumer "metrics file ${LOCAL_IPERF_METRICS}: absent"
LOCAL_IPERF_METRICS="${TMP_DIR}/metrics.json"

printf 'M2.4 (4/8) ok:true with empty intervals is rule-4 VOID\n'
write_metrics 'interval_gbps=[]' 'zero_intervals_total=0' 'collapse_detected=false' 'completed=true'
assert_void_consumer 'no full iperf3 intervals'

printf 'M2.4 (5/8) non-empty error is rule-3 VOID\n'
write_metrics 'error="producer reported an error"'
assert_void_consumer 'metrics error: producer reported an error'

printf 'M2.4 (6/8) wrong scalar types, omissions, and N12 JSON numbers\n'
write_metrics 'avg_gbps="0"'
assert_void_consumer 'metrics field avg_gbps: malformed'
write_metrics 'omit:collapse_detected'
assert_void_consumer 'metrics field collapse_detected: absent'
for field in avg_gbps zero_intervals_total stream_zero_intervals_total stream_zero_intervals_outside_events_total zero_streams_outside_events_total retransmits observed_end_sec; do
	write_metrics "${field}=true"
	assert_void_consumer "metrics field ${field}: malformed"
done
write_metrics 'zero_intervals_total=0.0'
assert_void_consumer 'metrics field zero_intervals_total: malformed'
for constant in NaN Infinity -Infinity; do
	write_raw_avg "$constant"
	assert_void_consumer 'invalid JSON'
done
write_raw_avg '1e999'
assert_void_consumer 'metrics JSON: non-finite number at $.avg_gbps'
write_metrics 'interval_gbps=[true]'
assert_void_consumer 'metrics field interval_gbps[0]: malformed'
for constant in NaN Infinity -Infinity; do
	write_raw_interval "$constant"
	assert_void_consumer 'invalid JSON'
done
write_raw_interval '1e999'
assert_void_consumer 'metrics JSON: non-finite number at $.interval_gbps[0]'
write_metrics 'avg_gbps=1' 'observed_end_sec=60.25'
if ! gate_output="$(ha_metrics_gate "${LOCAL_IPERF_METRICS}" 2>"${GATE_ERR}")"; then
	fail_test "finite JSON integer/decimal fields rejected: $(<"${GATE_ERR}")"
fi
assert_contains "$gate_output" 'avg_gbps=1' 'finite integer average'
assert_contains "$gate_output" 'observed_end_sec=60.25' 'finite decimal observed end'

printf 'M2.4 (7/8) legacy threshold and completion boundary parity\n'
check_boundary() {
	local failed="$1"
	local output_text="$2"
	shift 2
	reset_verdict
	write_metrics "$@"
	run_whole_run_consumer
	assert_eq "$VOIDS" 0 "boundary ${output_text}: no VOID"
	assert_eq "$FAILED" "$failed" "boundary ${output_text}: measured status"
	assert_contains "$(<"${OUT}")"$'\n'"$(<"${ERR}")" "$output_text" "boundary output"
}
check_boundary 0 'PASS  1 zero-throughput intervals' 'zero_intervals_total=1'
check_boundary 0 'PASS  2 zero-throughput intervals' 'zero_intervals_total=2'
check_boundary 1 'FAIL  3 zero-throughput intervals' 'zero_intervals_total=3'
check_boundary 0 'PASS  -1 per-stream zero-throughput intervals' 'stream_zero_intervals_total=-1'
check_boundary 0 'PASS  0 per-stream zero-throughput intervals' 'stream_zero_intervals_total=0'
check_boundary 1 'FAIL  1 per-stream zero-throughput intervals' 'stream_zero_intervals_total=1' 'zero_streams_total=1'
check_boundary 1 'FAIL  sender throughput too low: 0.999 Gbps' 'avg_gbps=0.999'
check_boundary 0 'PASS  sender throughput 1.000 Gbps' 'avg_gbps=1.0'
check_boundary 0 'PASS  sender throughput 1.001 Gbps' 'avg_gbps=1.001'
check_boundary 1 'FAIL  iperf3 interval collapse detected' 'collapse_detected=true' 'collapse_reason="fixture collapse"'
check_boundary 0 'PASS  iperf3 interval collapse not detected' 'collapse_detected=false'
check_boundary 0 'PASS  iperf3 completed successfully' 'completed=true'
check_boundary 0 'PASS  iperf3 data transfer completed with adequate throughput' 'completed=false' 'observed_end_sec=58' 'avg_gbps=1.0'
check_boundary 1 'FAIL  iperf3 did not complete successfully' 'completed=false' 'observed_end_sec=2' 'avg_gbps=5.0'

write_metrics 'completed=false' 'observed_end_sec=58'
if iperf_effectively_completed_local; then
	fallback_status=0
else
	fallback_status=$?
fi
assert_eq "$fallback_status" 0 'observed-end fallback at duration minus grace'
write_metrics 'completed=false' 'observed_end_sec=57'
if iperf_effectively_completed_local; then
	fallback_status=0
else
	fallback_status=$?
fi
assert_eq "$fallback_status" 1 'observed-end fallback below duration minus grace'

printf 'M2.4 (8/8) recent-stream blind markers are VOID, valid intervals compare\n'
RECENT_FIXTURE=""
run_host() { printf '%s' "$RECENT_FIXTURE"; }
assert_blind_recent() {
	local description="$1"
	local marker_output marker_status
	if marker_output="$(recent_dead_streams 2>"${GATE_ERR}")"; then
		marker_status=0
	else
		marker_status=$?
	fi
	assert_eq "$marker_status" 2 "${description}: blind marker status"
	assert_eq "$marker_output" "" "${description}: blind marker stdout"
	reset_verdict
	validate_recent_dead_streams "recent selftest" >"${OUT}" 2>"${ERR}"
	assert_eq "$FAILED" 0 "${description}: blind evidence is not FAIL"
	assert_eq "$VOIDS" 1 "${description}: one VOID cause"
	assert_eq "$(<"${OUT}")" "" "${description}: comparison suppressed"
	assert_contains "$(<"${ERR}")" 'VOID recent selftest: recent iperf3 interval evidence is blind' "${description}: consumer VOID"
}
assert_blind_recent 'empty event stream'
RECENT_VALID='{"event":"interval","data":{"sum":{"start":0,"end":1,"bits_per_second":1000},"streams":[{"socket":1,"bits_per_second":1000},{"socket":2,"bits_per_second":1000},{"socket":3,"bits_per_second":1000},{"socket":4,"bits_per_second":1000}]}}'
RECENT_FIXTURE='not json'
assert_blind_recent 'malformed JSON line'
RECENT_FIXTURE='{"event":"interval","data":{"sum":{},"streams":[]}}'
assert_blind_recent 'malformed interval event'
RECENT_FIXTURE='{"event":"interval","data":{"sum":{"bits_per_second":1000},"streams":[]}}'
assert_blind_recent 'empty interval stream list'
RECENT_FIXTURE="${RECENT_VALID}"$'\ntruncated'
assert_blind_recent 'valid event followed by malformed line'
RECENT_FIXTURE="$RECENT_VALID"
reset_verdict
validate_recent_dead_streams 'recent selftest' >"${OUT}" 2>"${ERR}"
assert_eq "$FAILED" 0 'valid interval measured status'
assert_eq "$VOIDS" 0 'valid interval no VOID'
assert_contains "$(<"${OUT}")" 'PASS  recent selftest: all 4 streams carrying traffic' 'valid interval comparison'
validate_recent_preflight_metrics 1 >"${OUT}" 2>"${ERR}"
assert_eq "$FAILED" 0 'valid preflight interval measured status'
assert_eq "$VOIDS" 0 'valid preflight interval no VOID'
assert_contains "$(<"${OUT}")" 'PASS  steady-state preflight: 0 zero-throughput intervals' 'valid preflight comparison'

printf 'N6 gate count handoff equals fixture interval_gbps length\n'
write_metrics 'interval_gbps=[0.25,1.25,2.5]'
if ! gate_output="$(ha_metrics_gate "${LOCAL_IPERF_METRICS}" 2>"${GATE_ERR}")"; then
	fail_test "N6 valid fixture rejected: $(<"${GATE_ERR}")"
fi
# This eval is the documented M1 caller transport: use stdout only on status 0.
eval "$gate_output"
fixture_count="$(python3 - "${LOCAL_IPERF_METRICS}" <<'PY'
import json
import pathlib
import sys
print(len(json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))["interval_gbps"]))
PY
)"
assert_eq "$full_interval_count" "$fixture_count" 'N6 full_interval_count handoff'
evidence_note="json-stream avg_gbps from ${LOCAL_IPERF_METRICS}; ${full_interval_count} full intervals"
assert_contains "$evidence_note" "; ${fixture_count} full intervals" 'N6 evidence-note interval count'
printf 'Shared pure HA helper API fixtures\n'

printf 'Full production renderer goldens feed the shell parser API\n'
STATISTICS_GOLDEN="${ROOT}/pkg/grpcapi/testdata/show_chassis_cluster_data_plane_statistics_11581.golden"
INTERFACES_GOLDEN="${ROOT}/pkg/grpcapi/testdata/show_chassis_cluster_data_plane_interfaces_11581.golden"
STATISTICS_RENDERED="${TMP_DIR}/production-statistics.txt"
INTERFACES_RENDERED="${TMP_DIR}/production-interfaces.txt"
python3 - "$STATISTICS_GOLDEN" "$INTERFACES_GOLDEN" \
	"$STATISTICS_RENDERED" "$INTERFACES_RENDERED" <<'PY'
import pathlib
import sys

statistics_golden, interfaces_golden, statistics_out, interfaces_out = map(pathlib.Path, sys.argv[1:])
for source, output, method in (
    (statistics_golden, statistics_out, "Server.showChassisClusterDataPlaneStatistics"),
    (interfaces_golden, interfaces_out, "Server.showChassisClusterDataPlaneInterfaces"),
):
    lines = source.read_text(encoding="utf-8").splitlines()
    expected = [
        f"# #11581 full-renderer fixture: {method}",
        "# transcript:",
        "# consumer: test/incus/ha-assurance-selftest.sh (assertion-groups slice)",
    ]
    if len(lines) < 4 or lines[0] != expected[0] or not lines[1].startswith(expected[1]) or lines[2] != expected[2]:
        raise SystemExit(f"{source}: missing or incorrect full-renderer producer/consumer header")
    output.write_text("\n".join(lines[3:]) + "\n", encoding="utf-8")
PY
assert_helper_value 321 ha_sync_stats_value "${STATISTICS_RENDERED}" 'Session create' sent
assert_helper_value 321 ha_sync_stats_value "${STATISTICS_RENDERED}" 'Session create' received
assert_helper_value 0 ha_status_summary_value "${STATISTICS_RENDERED}" 'Session delta pending'
assert_helper_value 5 ha_status_summary_value "${STATISTICS_RENDERED}" 'Session delta drained'
assert_helper_status 0 ha_session_sync_idle_sample fw0 fw1 "${STATISTICS_RENDERED}" "${STATISTICS_RENDERED}" 321 321 0 0 0
assert_helper_value 18 ha_status_summary_value "${STATISTICS_RENDERED}" 'Session misses'
assert_helper_value 9000 ha_interface_packets_value "${INTERFACES_RENDERED}" 'ge-[0-9]+-0-1' rx
assert_helper_value 2600 ha_interface_packets_value "${INTERFACES_RENDERED}" 'ge-[0-9]+-0-2' tx
assert_helper_value 4800 ha_status_fabric_tx_packets "${INTERFACES_RENDERED}"

SYNC_SOURCE="${TMP_DIR}/sync-source.txt"
SYNC_TARGET="${TMP_DIR}/sync-target.txt"
cat >"${SYNC_SOURCE}" <<'EOF'
Services Synchronized:
Service Sent Received
Session create 5 5

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 12
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_TARGET}" <<'EOF'
Services Synchronized:
Service Sent Received
Session create 5 5

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_value 0 ha_status_summary_value "${SYNC_TARGET}" 'Session delta pending'
assert_helper_value 19 ha_status_summary_value "${SYNC_TARGET}" 'Session delta drained'
assert_helper_status 2 ha_status_summary_value "${SYNC_TARGET}" 'Missing label'
assert_helper_value 5 ha_sync_stats_value "${SYNC_SOURCE}" 'Session create' sent
assert_helper_value 5 ha_sync_stats_value "${SYNC_TARGET}" 'Session create' received
assert_helper_status 0 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SOURCE}" "${SYNC_TARGET}" 5 5 0 0 0

SYNC_REVERSE_SOURCE="${TMP_DIR}/sync-reverse-source.txt"
SYNC_REVERSE_TARGET="${TMP_DIR}/sync-reverse-target.txt"
cat >"${SYNC_REVERSE_SOURCE}" <<'EOF'
Services Synchronized:
Session create 7 7

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 0
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_REVERSE_TARGET}" <<'EOF'
Services Synchronized:
Session create 7 7

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 0
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 0 ha_session_sync_idle_sample fw1 fw0 "${SYNC_REVERSE_SOURCE}" "${SYNC_REVERSE_TARGET}" 7 7 0 0 0
SYNC_NOT_IDLE="${TMP_DIR}/sync-not-idle.txt"
cat >"${SYNC_NOT_IDLE}" <<'EOF'
Services Synchronized:
Session create 4 5

Session delta pending: 1
Session delta dropped: 0
Session delta drained: 0
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 1 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SOURCE}" "${SYNC_NOT_IDLE}" 5 5 0 0 0
SYNC_MISSING_DRAINED="${TMP_DIR}/sync-missing-drained.txt"
cat >"${SYNC_MISSING_DRAINED}" <<'EOF'
Services Synchronized:
Session create 5 5

Session delta pending: 0
Session delta dropped: 0
EOF
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SOURCE}" "${SYNC_MISSING_DRAINED}" 5 5 0 0 0

# #16289: offset baselines. The tcp-cluster failure was source sent=15 vs
# target received=174 (delta 159 from a previous counting epoch) with
# pending=0: absolute equality can never hold, yet sync is caught up.
# Baseline-relative idle must judge the pair idle when nothing sent since
# the baseline is unreceived, and never idle while sends go unreceived.
SYNC_OFFSET_SOURCE="${TMP_DIR}/sync-offset-source.txt"
SYNC_OFFSET_TARGET="${TMP_DIR}/sync-offset-target.txt"
cat >"${SYNC_OFFSET_SOURCE}" <<'EOF'
Services Synchronized:
Session create 15 0

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 12
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_OFFSET_TARGET}" <<'EOF'
Services Synchronized:
Session create 0 174

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
# First sample only establishes the baseline: never idle by itself.
assert_helper_status 1 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}" '' '' '' 0 0
# Static offset pair (the cell3.log evidence shape) is idle vs baseline.
assert_helper_status 0 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}" 15 174 0 0 0
# Lockstep advance since baseline (15->74, 174->233) stays idle.
SYNC_OFFSET_SOURCE_LATE="${TMP_DIR}/sync-offset-source-late.txt"
SYNC_OFFSET_TARGET_LATE="${TMP_DIR}/sync-offset-target-late.txt"
cat >"${SYNC_OFFSET_SOURCE_LATE}" <<'EOF'
Services Synchronized:
Session create 74 0

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 12
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_OFFSET_TARGET_LATE}" <<'EOF'
Services Synchronized:
Session create 0 233

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 0 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE_LATE}" "${SYNC_OFFSET_TARGET_LATE}" 15 174 0 0 0
# Received stalls while sent grows since baseline: not idle.
SYNC_OFFSET_TARGET_STALLED="${TMP_DIR}/sync-offset-target-stalled.txt"
cat >"${SYNC_OFFSET_TARGET_STALLED}" <<'EOF'
Services Synchronized:
Session create 0 174

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 1 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE_LATE}" "${SYNC_OFFSET_TARGET_STALLED}" 15 174 0 0 0
# Offset pair with pending nonzero: not idle even with equal deltas.
SYNC_OFFSET_TARGET_PENDING="${TMP_DIR}/sync-offset-target-pending.txt"
cat >"${SYNC_OFFSET_TARGET_PENDING}" <<'EOF'
Services Synchronized:
Session create 0 174

Session delta pending: 3
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 1 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET_PENDING}" 15 174 0 0 0
# #16500 -> #18632: shrinking gap since baseline. In-flight creates at the
# first sample (baseline 20/17) are delivered (20/20): D falls 3 -> 0. That
# is a NEW FLOOR (verdict 4: re-baseline and restart the streak), not an
# idle sample, so a backlog still draining never reads idle. Received
# ahead at the baseline (20/22) then 22/22 is NOT idle any more: with the
# target read first, D cannot read below the floor through capture skew,
# so D rising -2 -> 0 means two creates are outstanding beyond the floor
# (the dropped sent == received escape would have masked them). A gap
# that grows since baseline (20/20 -> 25/20) stays not idle, and a new
# floor with pending nonzero still re-baselines.
SYNC_SHRINK_BASE_SOURCE="${TMP_DIR}/sync-shrink-base-source.txt"
SYNC_SHRINK_BASE_TARGET="${TMP_DIR}/sync-shrink-base-target.txt"
cat >"${SYNC_SHRINK_BASE_SOURCE}" <<'EOF'
Services Synchronized:
Session create 20 0

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 12
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_SHRINK_BASE_TARGET}" <<'EOF'
Services Synchronized:
Session create 0 17

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
SYNC_SHRUNK_SOURCE="${TMP_DIR}/sync-shrunk-source.txt"
SYNC_SHRUNK_TARGET="${TMP_DIR}/sync-shrunk-target.txt"
cat >"${SYNC_SHRUNK_SOURCE}" <<'EOF'
Services Synchronized:
Session create 20 0

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 12
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_SHRUNK_TARGET}" <<'EOF'
Services Synchronized:
Session create 0 20

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 4 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SHRUNK_SOURCE}" "${SYNC_SHRUNK_TARGET}" 20 17 0 0 0
# The same pair re-baselined onto itself is idle at the floor.
assert_helper_status 0 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SHRUNK_SOURCE}" "${SYNC_SHRUNK_TARGET}" 20 20 0 0 0
# Received ahead at the baseline, then sent catches up: 20/22 -> 22/22.
SYNC_AHEAD_BASE_SOURCE="${TMP_DIR}/sync-ahead-base-source.txt"
SYNC_AHEAD_BASE_TARGET="${TMP_DIR}/sync-ahead-base-target.txt"
cat >"${SYNC_AHEAD_BASE_SOURCE}" <<'EOF'
Services Synchronized:
Session create 20 0

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 12
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_AHEAD_BASE_TARGET}" <<'EOF'
Services Synchronized:
Session create 0 22

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
SYNC_AHEAD_SOURCE="${TMP_DIR}/sync-ahead-source.txt"
SYNC_AHEAD_TARGET="${TMP_DIR}/sync-ahead-target.txt"
cat >"${SYNC_AHEAD_SOURCE}" <<'EOF'
Services Synchronized:
Session create 22 0

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 12
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_AHEAD_TARGET}" <<'EOF'
Services Synchronized:
Session create 0 22

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 1 ha_session_sync_idle_sample fw0 fw1 "${SYNC_AHEAD_SOURCE}" "${SYNC_AHEAD_TARGET}" 20 22 0 0 0
# #18632 at the unit level, on the #18627 loss numbers (floor
# sent-received = -107439). Lockstep advance at the floor is idle. A
# baseline taken one BELOW the floor (the source-first capture race:
# 22048/129488 = -107440) reads every later floor sample as one create
# outstanding, which is why the callers read the target first. One create
# genuinely outstanding beyond the floor is not idle; a bulk sync mid-wait
# (received jumps, sent does not) is a new floor; pending > 0 at the floor
# is not idle.
SYNC_LOSS_SOURCE="${TMP_DIR}/sync-loss-source.txt"
SYNC_LOSS_TARGET="${TMP_DIR}/sync-loss-target.txt"
write_unit_sync_pair() {
	# $1=sent $2=received $3=pending
	printf 'Services Synchronized:\nSession create %s 0\n\nSession delta pending: 0\nSession delta dropped: 0\nSession delta drained: 0\nEvent stream HA session delta lost: 0\nHelper status measurement sequence: 1\n' "$1" >"${SYNC_LOSS_SOURCE}"
	printf 'Services Synchronized:\nSession create 0 %s\n\nSession delta pending: %s\nSession delta dropped: 0\nSession delta drained: 0\nEvent stream HA session delta lost: 0\nHelper status measurement sequence: 1\n' "$2" "$3" >"${SYNC_LOSS_TARGET}"
}
write_unit_sync_pair 22049 129488 0
assert_helper_status 0 ha_session_sync_idle_sample node0 node1 "${SYNC_LOSS_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 0 0 0
assert_helper_status 1 ha_session_sync_idle_sample node0 node1 "${SYNC_LOSS_SOURCE}" "${SYNC_LOSS_TARGET}" 22048 129488 0 0 0
write_unit_sync_pair 22050 129488 0
assert_helper_status 1 ha_session_sync_idle_sample node0 node1 "${SYNC_LOSS_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 0 0 0
write_unit_sync_pair 22049 131000 0
assert_helper_status 4 ha_session_sync_idle_sample node0 node1 "${SYNC_LOSS_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 0 0 0
write_unit_sync_pair 22049 129488 2
assert_helper_status 1 ha_session_sync_idle_sample node0 node1 "${SYNC_LOSS_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 0 0 0
# Gap grows since baseline: 20/20 -> 25/20 stays not idle.
SYNC_GROWN_SOURCE="${TMP_DIR}/sync-grown-source.txt"
SYNC_GROWN_TARGET="${TMP_DIR}/sync-grown-target.txt"
cat >"${SYNC_GROWN_SOURCE}" <<'EOF'
Services Synchronized:
Session create 25 0

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 12
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
cat >"${SYNC_GROWN_TARGET}" <<'EOF'
Services Synchronized:
Session create 0 20

Session delta pending: 0
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 1 ha_session_sync_idle_sample fw0 fw1 "${SYNC_GROWN_SOURCE}" "${SYNC_GROWN_TARGET}" 20 20 0 0 0
# Shrunk gap with pending nonzero stays not idle.
SYNC_SHRUNK_TARGET_PENDING="${TMP_DIR}/sync-shrunk-target-pending.txt"
cat >"${SYNC_SHRUNK_TARGET_PENDING}" <<'EOF'
Services Synchronized:
Session create 0 20

Session delta pending: 3
Session delta dropped: 0
Session delta drained: 19
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
assert_helper_status 4 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SHRUNK_SOURCE}" "${SYNC_SHRUNK_TARGET_PENDING}" 20 17 0 0 0
# Counter rewind since baseline (daemon restart / epoch reset) is the
# distinct re-baseline verdict 3, never idle and never VOID.
assert_helper_status 3 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SOURCE}" "${SYNC_TARGET}" 15 174 0 0 0
# Blind evidence stays VOID even on a rewound sample and even on the
# baseline-establishing sample (parse precedes every baseline branch).
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SOURCE}" "${SYNC_MISSING_DRAINED}" 15 174 0 0 0
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_SOURCE}" "${SYNC_MISSING_DRAINED}" '' '' '' '' 0
# Malformed / half-empty baselines are VOID; older argument shapes that omit
# the source event-stream-lost baseline are gone.
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}" malformed 174 0 0 0
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}" 15 '' 0 0 0
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}"
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}" 15 174
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}" 15 174 '' 0 0
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}" '' '' 0 0 0
assert_helper_status 2 ha_session_sync_idle_sample fw0 fw1 "${SYNC_OFFSET_SOURCE}" "${SYNC_OFFSET_TARGET}" 15 174 x 0 0
# #18632 source side (AD seat): the source's helper delta buffer. A delta
# it still holds, or has dropped, never becomes a sent create, so neither
# D nor the target's pending count can see it. At the floor with source
# pending > 0 is not idle; a drop since the baseline is not idle (and the
# caller keeps the baseline, so it never recovers); a dropped counter
# below its baseline is a helper restart (rewind, 3); a source capture
# without the dropped line is blind (VOID).
SYNC_SRC_SIDE_SOURCE="${TMP_DIR}/sync-src-side-source.txt"
SYNC_EVENT_LOSS_MISSING="${TMP_DIR}/sync-event-loss-missing.txt"
write_src_side_source() {
	# $1=sent $2=source pending $3=source dropped
	printf 'Services Synchronized:\nSession create %s 0\n\nSession delta pending: %s\nSession delta dropped: %s\nSession delta drained: 0\nEvent stream HA session delta lost: %s\nHelper status measurement sequence: 1\n' "$1" "$2" "$3" "${4:-0}" >"${SYNC_SRC_SIDE_SOURCE}"
}
write_unit_sync_pair 22049 129488 0
write_src_side_source 22049 0 4
assert_helper_status 0 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 0
write_src_side_source 22049 2 4
assert_helper_status 1 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 0
write_src_side_source 22049 0 5
assert_helper_status 1 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 0
assert_contains "$(<"${ERR}")" 'the source dropped session deltas since the baseline (dropped=5 baseline=4)' 'source drop diagnostic'
# A drop wins over a new floor: the baseline must not move onto it.
write_unit_sync_pair 22049 131000 0
assert_helper_status 1 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 0
write_unit_sync_pair 22049 129488 0
write_src_side_source 22049 0 3
assert_helper_status 3 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 0
# #18635: stale ordinary projections (including a cached zero) are ignored.
# The helper-side since-baseline answer is the evidence, and a positive
# answer is the loss-of-sync mutant this sample must catch.
write_src_side_source 22049 0 4 1
assert_helper_status 1 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 1
assert_contains "$(<"${ERR}")" 'helper reports 1 HA event-stream session delta loss since wait-start baseline total=0' 'event-stream helper loss-since diagnostic'
assert_helper_status 2 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 ''
# A missing cached status loss line does not affect the probe predicate:
# only the dedicated helper answer can establish or void its baseline.
printf 'Services Synchronized:\nSession create 22049 0\n\nSession delta pending: 0\nSession delta dropped: 4\nSession delta drained: 0\nHelper status measurement sequence: 1\n' >"${SYNC_EVENT_LOSS_MISSING}"
assert_helper_status 0 ha_session_sync_idle_sample node0 node1 "${SYNC_EVENT_LOSS_MISSING}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 0
assert_helper_status 2 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 ''
assert_helper_status 2 ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" '' '' '' '' 0

# #16289 stateful wait loops: an observed unreceived send must NOT be
# absorbed by re-baselining. Both production wait loops are extracted
# verbatim and driven offline (stubbed capture/sleep/pass/fail/void):
# 15/174 -> 16/174 repeated must never idle; only 16/175 idles. The old
# re-baseline-on-every-non-idle loop absorbed the 16 and PASSed.
LOOP_DIR="${TMP_DIR}/sync-idle-loops"
mkdir -p "$LOOP_DIR"
LOOP_HELPERS="${LOOP_DIR}/wait-loops.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "${ROOT}/scripts/userspace-ha-failover-validation.sh" "$LOOP_HELPERS" <<'PY'
import pathlib
import re
import sys

failover_text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
userspace_text = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
blocks = []
for text, name in (
    (failover_text, "ha_wait_for_session_sync_idle"),
    (userspace_text, "wait_for_session_sync_idle"),
    (userspace_text, "node_name"),
    (userspace_text, "vm_artifact_suffix"),
    (userspace_text, "sync_snapshot_path"),
    (userspace_text, "capture_sync_snapshot"),
):
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    if not match:
        raise SystemExit(f"cannot extract {name} for #16289 loop coverage")
    blocks.append(match.group(0))
pathlib.Path(sys.argv[3]).write_text("".join(blocks), encoding="utf-8")
PY

write_sync_fixture() {
	# $1=path $2=sent $3=received $4=pending
	cat >"$1" <<EOF
Services Synchronized:
Session create $2 $3

Session delta pending: $4
Session delta dropped: 0
Session delta drained: 0
Event stream HA session delta lost: 0
Helper status measurement sequence: 1
EOF
}

LOOP_RUNNER_FILE="${LOOP_DIR}/runner.sh"
cat >"${LOOP_RUNNER_FILE}" <<'RUNNER_EOF'
IFS="," read -r -a SEQ <<< "$SEQ_CSV"
source "$1"
source "$2"
PASS=0 FAIL=0 VOID=0
printf '0\n' > "${SEQ_INDEX_FILE}"
printf '0\n' > "${SEQ_CALLS_FILE}"
pass() { PASS=$((PASS + 1)); printf "PASS-MARK %s\n" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf "FAIL-MARK %s\n" "$*"; }
void() { VOID=$((VOID + 1)); printf "VOID-MARK %s\n" "$*"; }
sleep() { :; }
run_vm() { :; }
write_runner_fixture() {
	# $1=path $2=sent $3=received $4=pending [$5=dropped $6=event-lost $7=manager-sequence $8=helper-measurement-sequence]
	local measurement_sequence="${8:-${7:-0}}"
	cat >"$1" <<EOF
Services Synchronized:
Session create $2 $3

Session delta pending: $4
Session delta dropped: ${5:-0}
Session delta drained: 0
Event stream HA session delta lost: ${6:-0}
Helper status observation sequence: ${7:-0}
Helper status measurement sequence: ${measurement_sequence}
EOF
}
write_seq_pair() {
	# Index/calls live in files: captures run inside $(...) subshells in
	# the failover loop, so shell variables would reset every attempt.
	# sent/recv/target-pending[/source-pending/source-dropped/source-event-loss/manager-source-seq/manager-target-seq/helper-source-seq/helper-target-seq/sample-loss-since/final-loss-since].
	local idx pair sent recv pending src_pending src_dropped src_event_lost source_status_seq target_status_seq source_measurement_seq target_measurement_seq sample_loss_since confirm_loss_since calls
	idx="$(cat "${SEQ_INDEX_FILE}")"
	pair="${SEQ[$idx]}"
	IFS=/ read -r sent recv pending src_pending src_dropped src_event_lost source_status_seq target_status_seq source_measurement_seq target_measurement_seq sample_loss_since confirm_loss_since <<< "$pair"
	calls="$(cat "${SEQ_CALLS_FILE}")"
	source_status_seq="${source_status_seq:-$((calls + 1))}"
	target_status_seq="${target_status_seq:-$source_status_seq}"
	source_measurement_seq="${source_measurement_seq:-$source_status_seq}"
	write_runner_fixture "$SEQ_SOURCE" "$sent" 0 "${src_pending:-0}" "${src_dropped:-0}" "${src_event_lost:-0}" "$source_status_seq" "$source_measurement_seq"
	write_runner_fixture "$SEQ_TARGET" 0 "$recv" "$pending" 0 0 "$target_status_seq" "$target_measurement_seq"
	printf '%s\n' "${sample_loss_since:-0}" >"${SEQ_LOSS_SAMPLE_FILE}"
	printf '%s\n' "${confirm_loss_since:-0}" >"${SEQ_LOSS_CONFIRM_FILE}"
	if (( idx < ${#SEQ[@]} - 1 )); then printf '%s\n' "$((idx + 1))" > "${SEQ_INDEX_FILE}"; fi
	printf '%s\n' "$((calls + 1))" > "${SEQ_CALLS_FILE}"
}
ha_capture_sync_stats() {
	# #18632: the failover loop captures TARGET then source per attempt;
	# advance the sequence only on the target capture (one pair per
	# attempt). Capture timing itself is exercised by the timeline cells.
	local label="$1" node_id="$2"
	if [[ "$node_id" == "$SEQ_TARGET_ID" ]]; then write_seq_pair; printf "%s\n" "$SEQ_TARGET"; else printf "%s\n" "$SEQ_SOURCE"; fi
}
capture_sync_snapshot() {
	# #18632: the userspace loop captures TARGET then source per
	# iteration; advance only on the target capture (one pair per
	# iteration).
	local label="$2" path
	path="$(sync_snapshot_path "$label" "$1")"
	if [[ "$1" == "$TARGET_VM" ]]; then write_seq_pair; cp "$SEQ_TARGET" "$path"; else cp "$SEQ_SOURCE" "$path"; fi
}
write_loss_probe_fixture() {
	local label="$1" token="$2" value
	if [[ -z "$token" ]]; then
		printf 'Event stream HA session delta loss baseline token: testbaseline\nEvent stream HA session delta lost total: 0\n' >"${SEQ_LOSS_PROBE_FILE}"
	else
		if [[ "$label" == *confirmation* ]]; then
			value="$(cat "${SEQ_LOSS_CONFIRM_FILE}")"
		else
			value="$(cat "${SEQ_LOSS_SAMPLE_FILE}")"
		fi
		printf 'Event stream HA session delta lost since baseline: %s\n' "$value" >"${SEQ_LOSS_PROBE_FILE}"
	fi
	printf '%s\n' "${SEQ_LOSS_PROBE_FILE}"
}
ha_capture_session_delta_loss_probe() {
	write_loss_probe_fixture "$1" "$4"
}
capture_session_delta_loss_probe() {
	write_loss_probe_fixture "$2" "$3"
}
run_failover_loop() {
	SEQ_TARGET_ID=node1
	if ha_wait_for_session_sync_idle loop node0 fw0 node1 fw1; then printf "LOOPRC=0\n"; else printf "LOOPRC=%s\n" "$?"; fi
	printf "VERDICTS PASS=%s FAIL=%s VOID=%s CALLS=%s\n" "$PASS" "$FAIL" "$VOID" "$(cat "${SEQ_CALLS_FILE}")"
}
run_userspace_loop() {
	SOURCE_VM="$FW0" TARGET_VM="$FW1"
	if wait_for_session_sync_idle loop; then printf "LOOPRC=0\n"; else printf "LOOPRC=%s\n" "$?"; fi
	printf "VERDICTS PASS=%s FAIL=%s VOID=%s CALLS=%s\n" "$PASS" "$FAIL" "$VOID" "$(cat "${SEQ_CALLS_FILE}")"
}
# #18632: an unknown helper verdict must VOID in both loops.
if [[ -n "${FORCE_SAMPLE_RC:-}" ]]; then
	ha_session_sync_idle_sample() { return "$FORCE_SAMPLE_RC"; }
fi
case "$3" in
failover) run_failover_loop ;;
userspace) run_userspace_loop ;;
*) printf "unknown loop %s\n" "$3" >&2; exit 2 ;;
esac
RUNNER_EOF

run_sync_loop_case() {
	# $1=loop(failover|userspace) $2=timeout $3=expected full output $4=context; rest: sent/recv/pending sequence
	local loop="$1" timeout="$2" expected="$3" context="$4"
	shift 4
	local seq_csv out
	seq_csv="$(IFS=,; printf '%s' "$*")"
	cp "${ROOT}/test/incus/ha-assurance-lib.sh" "$LOOP_DIR/lib.sh"
	out="$(SEQ_CSV="$seq_csv" SESSION_SYNC_IDLE_TIMEOUT="$timeout" SESSION_SYNC_IDLE_STABLE_SAMPLES=3 \
		SEQ_SOURCE="${LOOP_DIR}/seq-source.txt" SEQ_TARGET="${LOOP_DIR}/seq-target.txt" SEQ_INDEX_FILE="${LOOP_DIR}/seq-index" SEQ_CALLS_FILE="${LOOP_DIR}/seq-calls" \
		SEQ_LOSS_SAMPLE_FILE="${LOOP_DIR}/seq-loss-sample" SEQ_LOSS_CONFIRM_FILE="${LOOP_DIR}/seq-loss-confirm" SEQ_LOSS_PROBE_FILE="${LOOP_DIR}/seq-loss-probe" \
		ARTIFACT_DIR="$LOOP_DIR" SOURCE_NODE=0 TARGET_NODE=1 FW0=fw0 FW1=fw1 SEQ_EXPORT=1 FORCE_SAMPLE_RC="${FORCE_SAMPLE_RC:-}" \
		bash -euo pipefail "$LOOP_RUNNER_FILE" "$LOOP_DIR/lib.sh" "$LOOP_HELPERS" "$loop" 2>&1)"
	# The failover timeout reports its elapsed seconds; normalise them.
	out="$(sed -E 's/attempts \([0-9]+s(;|\))/attempts (Ns\1/' <<< "$out")"
	assert_eq "$out" "$expected" "$context"
}

# Stuck: baseline 15/174, one unreceived send 16/174 repeated forever.
# Timeout 8 = baseline + 6 stuck repeats + FAIL; never PASS.
run_sync_loop_case failover 8 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
FAIL-MARK loop: session sync did not become idle within 8 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=8' 'failover loop: unreceived send is never absorbed' '15/174/0' '16/174/0'
run_sync_loop_case userspace 8 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=16 target_recv=174 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=8' 'userspace loop: unreceived send is never absorbed' '15/174/0' '16/174/0'
	# Catch-up: three fresh helper-measurement projections reach the floor;
	# another fresh source+target projection is required for final confirmation.
	run_sync_loop_case failover 30 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
PASS-MARK loop: session sync idle (node0->node1, 3 samples at the floor)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=6' 'failover loop: received catch-up requires final publication' '15/174/0/0/0/0/1' '16/174/0/0/0/0/2' '16/175/0/0/0/0/3' '16/175/0/0/0/0/4' '16/175/0/0/0/0/5' '16/175/0/0/0/0/6'
	run_sync_loop_case userspace 30 'PASS-MARK loop: session sync idle (source_sent=16 target_recv=175 target_delta_pending=0 target_delta_drained=0)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=6' 'userspace loop: received catch-up requires final publication' '15/174/0/0/0/0/1' '16/174/0/0/0/0/2' '16/175/0/0/0/0/3' '16/175/0/0/0/0/4' '16/175/0/0/0/0/5' '16/175/0/0/0/0/6'

# A late helper loss-since answer is authoritative even when ordinary cached
# status still says zero; the loss keeps the sample out of the stable window.
run_sync_loop_case failover 7 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: helper reports 1 HA event-stream session delta loss since wait-start baseline total=0
session sync node0->node1 not idle: helper reports 1 HA event-stream session delta loss since wait-start baseline total=0
FAIL-MARK loop: session sync did not become idle within 7 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=7' 'failover loop: helper loss-since blocks idle' '15/174/0/0/0/0/1' '16/174/0/0/0/0/2' '16/175/0/0/0/0/3' '16/175/0/0/0/0/4' '16/175/0/0/0/0/5' '16/175/0/0/0/0/6/6/6/7/1/0' '16/175/0/0/0/0/7/7/7/8/1/0'
run_sync_loop_case userspace 7 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=16 target_recv=175 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=7' 'userspace loop: helper loss-since blocks idle' '15/174/0/0/0/0/1' '16/174/0/0/0/0/2' '16/175/0/0/0/0/3' '16/175/0/0/0/0/4' '16/175/0/0/0/0/5' '16/175/0/0/0/0/6/6/6/7/1/0' '16/175/0/0/0/0/7/7/7/8/1/0'
# Hold an ordinary zero-loss projection, then let loss land. The final
# helper-since query is a new request after the stable window and must see it.
run_sync_loop_case failover 7 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 final helper confirmation reports 1 HA event-stream session delta loss since baseline total=0
session sync node0->node1 not idle: helper reports 1 HA event-stream session delta loss since wait-start baseline total=0
FAIL-MARK loop: session sync did not become idle within 7 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=7' 'failover loop: held ordinary status cannot hide loss from fresh confirmation' '15/174/0/0/0/0/1' '16/174/0/0/0/0/2' '16/175/0/0/0/0/3' '16/175/0/0/0/0/4' '16/175/0/0/0/0/5' '16/175/0/0/0/0/6/6/6/7/0/1' '16/175/0/0/0/0/7/7/7/8/1/0'
run_sync_loop_case userspace 7 'session sync node0->node1 final helper confirmation reports 1 HA event-stream session delta loss since baseline total=0
FAIL-MARK loop: session sync did not become idle before timeout (source_sent=16 target_recv=175 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=7' 'userspace loop: held ordinary status cannot hide loss from fresh confirmation' '15/174/0/0/0/0/1' '16/174/0/0/0/0/2' '16/175/0/0/0/0/3' '16/175/0/0/0/0/4' '16/175/0/0/0/0/5' '16/175/0/0/0/0/6/6/6/7/0/1' '16/175/0/0/0/0/7/7/7/8/1/0'
# A ClearFilterCounters-shaped Go-only publication advances manager sequence
# but not the helper measurement stamp; it cannot count on either side.
run_sync_loop_case failover 6 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 cached helper status measurement sequence did not advance (source fresh=0 target fresh=1)
session sync node0->node1 cached helper status measurement sequence did not advance (source fresh=0 target fresh=1)
session sync node0->node1 cached helper status measurement sequence did not advance (source fresh=0 target fresh=1)
session sync node0->node1 cached helper status measurement sequence did not advance (source fresh=0 target fresh=1)
FAIL-MARK loop: session sync did not become idle within 6 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=6' 'failover loop: direct Go publisher cannot impersonate a helper projection' '15/174/0/0/0/0/1' '16/174/0/0/0/0/2' '16/175/0/0/0/0/3/3/2/3' '16/175/0/0/0/0/4/4/2/4' '16/175/0/0/0/0/5/5/2/5' '16/175/0/0/0/0/6/6/2/6'
run_sync_loop_case userspace 6 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=16 target_recv=175 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=6' 'userspace loop: direct Go publisher cannot impersonate a helper projection' '15/174/0/0/0/0/1' '16/174/0/0/0/0/2' '16/175/0/0/0/0/3/3/2/3' '16/175/0/0/0/0/4/4/2/4' '16/175/0/0/0/0/5/5/2/5' '16/175/0/0/0/0/6/6/2/6'
run_sync_loop_case failover 6 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 cached helper status measurement sequence did not advance (source fresh=1 target fresh=0)
FAIL-MARK loop: session sync did not become idle within 6 attempts (Ns; 3 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=6' 'failover loop: source fresh and target stale sample does not count' '15/174/0/0/0/0/1/1' '16/174/0/0/0/0/2/2' '16/175/0/0/0/0/3/3' '16/175/0/0/0/0/4/3' '16/175/0/0/0/0/5/4' '16/175/0/0/0/0/6/5'
run_sync_loop_case userspace 6 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=16 target_recv=175 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=6' 'userspace loop: source fresh and target stale sample does not count' '15/174/0/0/0/0/1/1' '16/174/0/0/0/0/2/2' '16/175/0/0/0/0/3/3' '16/175/0/0/0/0/4/3' '16/175/0/0/0/0/5/4' '16/175/0/0/0/0/6/5'
# A stale target on the final confirmation also blocks PASS, even when the
# source publishes a new sequence for that read.
run_sync_loop_case failover 6 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
session sync node0->node1 not idle: source sent=16 (baseline 15), target received=174 (baseline 174), outstanding beyond floor=1, pending=0
session sync node0->node1 cached helper status measurement sequence did not advance (source fresh=1 target fresh=0)
FAIL-MARK loop: session sync did not become idle within 6 attempts (Ns; 3 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=6' 'failover loop: target cache cannot confirm idle' '15/174/0/0/0/0/1/1' '16/174/0/0/0/0/2/2' '16/175/0/0/0/0/3/3' '16/175/0/0/0/0/4/4' '16/175/0/0/0/0/5/5' '16/175/0/0/0/0/6/5'
run_sync_loop_case userspace 6 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=16 target_recv=175 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=6' 'userspace loop: target cache cannot confirm idle' '15/174/0/0/0/0/1/1' '16/174/0/0/0/0/2/2' '16/175/0/0/0/0/3/3' '16/175/0/0/0/0/4/4' '16/175/0/0/0/0/5/5' '16/175/0/0/0/0/6/5'
# Rewind-only re-baseline: 15/174 -> restart 2/3 -> 2/3 x3 -> PASS sample 6.
run_sync_loop_case failover 30 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
session sync node0->node1 not idle: counters rewound since baseline (source sent=2 baseline=15, target received=3 baseline=174, pending=0); re-baseline required
PASS-MARK loop: session sync idle (node0->node1, 3 samples at the floor)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=6' 'failover loop: rewind re-baselines then idles' '15/174/0' '2/3/0'
run_sync_loop_case userspace 30 'PASS-MARK loop: session sync idle (source_sent=2 target_recv=3 target_delta_pending=0 target_delta_drained=0)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=6' 'userspace loop: rewind re-baselines then idles' '15/174/0' '2/3/0'
# First sample establishes the baseline (minimum 5 fresh samples to PASS).
run_sync_loop_case failover 30 'session sync node0->node1 baseline: source sent=15, target received=174, pending=0
PASS-MARK loop: session sync idle (node0->node1, 3 samples at the floor)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=5' 'failover loop: first sample is never idle alone' '15/174/0'
run_sync_loop_case userspace 30 'PASS-MARK loop: session sync idle (source_sent=15 target_recv=174 target_delta_pending=0 target_delta_drained=0)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=5' 'userspace loop: first sample is never idle alone' '15/174/0'
# #16500 -> #18632 shrinking gap: baseline 20/17 with 3 in flight,
# delivered to 20/20 (repeated). Sample 2 is a NEW FLOOR (re-baseline,
# streak restarts), then 3 idle samples plus the final confirmation -> sample 6.
run_sync_loop_case failover 30 'session sync node0->node1 baseline: source sent=20, target received=17, pending=0
session sync node0->node1 new floor: source sent=20, target received=20 is 3 below the baseline (sent=20 received=17), pending=0; re-baseline
PASS-MARK loop: session sync idle (node0->node1, 3 samples at the floor)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=6' 'failover loop: shrinking in-flight gap re-baselines then idles' '20/17/0' '20/20/0'
run_sync_loop_case userspace 30 'PASS-MARK loop: session sync idle (source_sent=20 target_recv=20 target_delta_pending=0 target_delta_drained=0)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=6' 'userspace loop: shrinking in-flight gap re-baselines then idles' '20/17/0' '20/20/0'
# #18632: a backlog still DRAINING never reads idle. Sent holds at 30
# while received climbs 20, 21, ... one per sample: every sample is a new
# floor, so the streak never builds; timeout 8 FAILs. (The old fixed
# baseline read 21, 22, 23 as idle and PASSed with 7 still outstanding.)
run_sync_loop_case failover 8 'session sync node0->node1 baseline: source sent=30, target received=20, pending=0
session sync node0->node1 new floor: source sent=30, target received=21 is 1 below the baseline (sent=30 received=20), pending=0; re-baseline
session sync node0->node1 new floor: source sent=30, target received=22 is 1 below the baseline (sent=30 received=21), pending=0; re-baseline
session sync node0->node1 new floor: source sent=30, target received=23 is 1 below the baseline (sent=30 received=22), pending=0; re-baseline
session sync node0->node1 new floor: source sent=30, target received=24 is 1 below the baseline (sent=30 received=23), pending=0; re-baseline
session sync node0->node1 new floor: source sent=30, target received=25 is 1 below the baseline (sent=30 received=24), pending=0; re-baseline
session sync node0->node1 new floor: source sent=30, target received=26 is 1 below the baseline (sent=30 received=25), pending=0; re-baseline
session sync node0->node1 new floor: source sent=30, target received=27 is 1 below the baseline (sent=30 received=26), pending=0; re-baseline
FAIL-MARK loop: session sync did not become idle within 8 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=8' 'failover loop: a draining backlog never reads idle' '30/20/0' '30/21/0' '30/22/0' '30/23/0' '30/24/0' '30/25/0' '30/26/0' '30/27/0'
run_sync_loop_case userspace 8 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=30 target_recv=27 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=8' 'userspace loop: a draining backlog never reads idle' '30/20/0' '30/21/0' '30/22/0' '30/23/0' '30/24/0' '30/25/0' '30/26/0' '30/27/0'
# #18632: a new floor mid-streak RESTARTS the streak. Two idle samples
# at 20/20, then 20/21 (a bulk frame or a delivered in-flight create):
# the earlier "idle" samples sat above the real floor, so they do not
# count. PASS needs 3 more samples at the new floor plus confirmation: sample 8.
run_sync_loop_case failover 30 'session sync node0->node1 baseline: source sent=20, target received=20, pending=0
session sync node0->node1 new floor: source sent=20, target received=21 is 1 below the baseline (sent=20 received=20), pending=0; re-baseline
PASS-MARK loop: session sync idle (node0->node1, 3 samples at the floor)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=8' 'failover loop: a new floor mid-streak restarts the streak' '20/20/0' '20/20/0' '20/20/0' '20/21/0'
run_sync_loop_case userspace 30 'PASS-MARK loop: session sync idle (source_sent=20 target_recv=21 target_delta_pending=0 target_delta_drained=0)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=8' 'userspace loop: a new floor mid-streak restarts the streak' '20/20/0' '20/20/0' '20/20/0' '20/21/0'
# #18632 source side: the source drops a session delta after the floor
# (dropped 0 -> 1). Every later sample stays not idle (the baseline keeps
# the old dropped count), so the wait FAILs at its timeout.
run_sync_loop_case failover 5 'session sync node0->node1 baseline: source sent=20, target received=20, pending=0
session sync node0->node1 not idle: the source dropped session deltas since the baseline (dropped=1 baseline=0); a dropped delta never becomes a sent create
session sync node0->node1 not idle: the source dropped session deltas since the baseline (dropped=1 baseline=0); a dropped delta never becomes a sent create
session sync node0->node1 not idle: the source dropped session deltas since the baseline (dropped=1 baseline=0); a dropped delta never becomes a sent create
session sync node0->node1 not idle: the source dropped session deltas since the baseline (dropped=1 baseline=0); a dropped delta never becomes a sent create
FAIL-MARK loop: session sync did not become idle within 5 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=5' 'failover loop: a source delta drop is never absorbed' '20/20/0/0/0' '20/20/0/0/1'
run_sync_loop_case userspace 5 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=20 target_recv=20 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=5' 'userspace loop: a source delta drop is never absorbed' '20/20/0/0/0' '20/20/0/0/1'
# #18632 source side: a delta the source still holds keeps the pair not
# idle until it drains (source pending 2, 2, then 0 x3): confirmation at sample 7.
run_sync_loop_case failover 30 'session sync node0->node1 baseline: source sent=20, target received=20, pending=0
session sync node0->node1 not idle: at the floor, but the source holds 2 undrained session delta(s)
session sync node0->node1 not idle: at the floor, but the source holds 2 undrained session delta(s)
PASS-MARK loop: session sync idle (node0->node1, 3 samples at the floor)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=7' 'failover loop: an undrained source delta holds the wait until it drains' '20/20/0/2/0' '20/20/0/2/0' '20/20/0/2/0' '20/20/0/0/0'
run_sync_loop_case userspace 30 'PASS-MARK loop: session sync idle (source_sent=20 target_recv=20 target_delta_pending=0 target_delta_drained=0)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=7' 'userspace loop: an undrained source delta holds the wait until it drains' '20/20/0/2/0' '20/20/0/2/0' '20/20/0/2/0' '20/20/0/0/0'
# #18632 (AC seat): an UNKNOWN helper verdict VOIDs in BOTH loops.
FORCE_SAMPLE_RC=7 run_sync_loop_case failover 5 'VOID-MARK loop: session sync sample verdict 7 unknown (node0->node1)
LOOPRC=2
VERDICTS PASS=0 FAIL=0 VOID=1 CALLS=1' 'failover loop: an unknown verdict is VOID' '20/20/0'
FORCE_SAMPLE_RC=7 run_sync_loop_case userspace 5 'VOID-MARK loop: session sync sample verdict 7 unknown: 
LOOPRC=0
VERDICTS PASS=0 FAIL=0 VOID=1 CALLS=1' 'userspace loop: an unknown verdict is VOID' '20/20/0'
# #18632: the N floor samples need NOT be consecutive. An above-floor
# sample (a create landing between the reads) neither counts nor resets
# the count: floor, above, floor, above, floor -> stable streak at sample 6,
# then one fresh source+target helper projection confirms PASS at sample 7 (a consecutive rule
# would need samples 6-8).
run_sync_loop_case failover 30 'session sync node0->node1 baseline: source sent=20, target received=20, pending=0
session sync node0->node1 not idle: source sent=21 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=22 (baseline 20), target received=21 (baseline 20), outstanding beyond floor=1, pending=0
PASS-MARK loop: session sync idle (node0->node1, 3 samples at the floor)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=7' 'failover loop: floor samples need not be consecutive' '20/20/0' '20/20/0' '21/20/0' '21/21/0' '22/21/0' '22/22/0'
run_sync_loop_case userspace 30 'PASS-MARK loop: session sync idle (source_sent=22 target_recv=22 target_delta_pending=0 target_delta_drained=0)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=7' 'userspace loop: floor samples need not be consecutive' '20/20/0' '20/20/0' '21/20/0' '21/21/0' '22/21/0' '22/22/0'
# #18632 LIVE REPLAY: the 30 samples of loss run 2's "before fw0 crash"
# wait (0.0.26680, mirror sweep ~4 creates/s), read target first. Floor
# readings came in pairs and never 3 in a row, so the consecutive rule
# FAILed this healthy pair; counting floor samples reaches the stable streak
# at sample 8, then one fresh source+target helper projection confirms PASS at sample 9.
run_sync_loop_case failover 30 'session sync node0->node1 baseline: source sent=51312, target received=68284, pending=0
session sync node0->node1 not idle: source sent=51323 (baseline 51312), target received=68292 (baseline 68284), outstanding beyond floor=3, pending=0
session sync node0->node1 not idle: source sent=51332 (baseline 51312), target received=68301 (baseline 68284), outstanding beyond floor=3, pending=0
session sync node0->node1 not idle: source sent=51356 (baseline 51312), target received=68326 (baseline 68284), outstanding beyond floor=2, pending=0
session sync node0->node1 not idle: source sent=51365 (baseline 51312), target received=68333 (baseline 68284), outstanding beyond floor=4, pending=0
PASS-MARK loop: session sync idle (node0->node1, 3 samples at the floor)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=9' 'failover loop: the loss run-2 sweep sequence PASSes by sample 9' '51312/68284/0/0/0' '51323/68292/0/0/0' '51332/68301/0/0/0' '51337/68309/0/0/0' '51347/68319/0/0/0' '51356/68326/0/0/0' '51365/68333/0/0/0' '51370/68342/0/0/0' '51387/68359/0/0/0' '51395/68364/0/0/0' '51404/68376/0/0/0' '51412/68384/0/0/0' '51421/68390/0/0/0' '51439/68404/0/0/0' '51442/68414/0/0/0' '51450/68422/0/0/0' '51459/68427/0/0/0' '51471/68438/0/0/0' '51474/68446/0/0/0' '51482/68454/0/0/0' '51494/68464/0/0/0' '51503/68469/0/0/0' '51506/68478/0/0/0' '51514/68486/0/0/0' '51526/68493/0/0/0' '51535/68502/0/0/0' '51539/68511/0/0/0' '51551/68523/0/0/0' '51565/68532/0/0/0' '51568/68540/0/0/0'
run_sync_loop_case userspace 30 'PASS-MARK loop: session sync idle (source_sent=51387 target_recv=68359 target_delta_pending=0 target_delta_drained=0)
LOOPRC=0
VERDICTS PASS=1 FAIL=0 VOID=0 CALLS=9' 'userspace loop: the loss run-2 sweep sequence PASSes by sample 9' '51312/68284/0/0/0' '51323/68292/0/0/0' '51332/68301/0/0/0' '51337/68309/0/0/0' '51347/68319/0/0/0' '51356/68326/0/0/0' '51365/68333/0/0/0' '51370/68342/0/0/0' '51387/68359/0/0/0' '51395/68364/0/0/0' '51404/68376/0/0/0' '51412/68384/0/0/0' '51421/68390/0/0/0' '51439/68404/0/0/0' '51442/68414/0/0/0' '51450/68422/0/0/0' '51459/68427/0/0/0' '51471/68438/0/0/0' '51474/68446/0/0/0' '51482/68454/0/0/0' '51494/68464/0/0/0' '51503/68469/0/0/0' '51506/68478/0/0/0' '51514/68486/0/0/0' '51526/68493/0/0/0' '51535/68502/0/0/0' '51539/68511/0/0/0' '51551/68523/0/0/0' '51565/68532/0/0/0' '51568/68540/0/0/0'
# #18632: the LATEST sample must be one of the counted. The count reaches
# N-1 (2), then a create is lost and D never returns to the floor: no
# later sample can complete the count, so the wait FAILs ("2 of 3").
run_sync_loop_case failover 8 'session sync node0->node1 baseline: source sent=20, target received=20, pending=0
session sync node0->node1 not idle: source sent=21 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=21 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=21 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=21 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=1, pending=0
session sync node0->node1 not idle: source sent=21 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=1, pending=0
FAIL-MARK loop: session sync did not become idle within 8 attempts (Ns; 2 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=8' 'failover loop: a loss after N-1 floor samples is never completed' '20/20/0' '20/20/0' '20/20/0' '21/20/0'
run_sync_loop_case userspace 8 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=21 target_recv=20 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=8' 'userspace loop: a loss after N-1 floor samples is never completed' '20/20/0' '20/20/0' '20/20/0' '21/20/0'
# #18632: a sample at the floor with the target's delta queue pending is
# never counted: pending 3 throughout -> FAIL ("0 of 3").
run_sync_loop_case failover 5 'session sync node0->node1 baseline: source sent=20, target received=20, pending=0
session sync node0->node1 not idle: source sent=20 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=0, pending=3
session sync node0->node1 not idle: source sent=20 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=0, pending=3
session sync node0->node1 not idle: source sent=20 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=0, pending=3
session sync node0->node1 not idle: source sent=20 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=0, pending=3
FAIL-MARK loop: session sync did not become idle within 5 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=5' 'failover loop: a pending sample at the floor is never counted' '20/20/0' '20/20/3'
run_sync_loop_case userspace 5 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=20 target_recv=20 target_delta_pending=3 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=5' 'userspace loop: a pending sample at the floor is never counted' '20/20/0' '20/20/3'
# #18632: received ahead at the baseline (20/22) then 22/22 repeated is
# NOT idle any more. With the target read first, capture skew cannot put
# D below the floor, so D rising from -2 to 0 is two creates outstanding
# beyond it; the dropped (sent == received) escape masked exactly this.
run_sync_loop_case failover 4 'session sync node0->node1 baseline: source sent=20, target received=22, pending=0
session sync node0->node1 not idle: source sent=22 (baseline 20), target received=22 (baseline 22), outstanding beyond floor=2, pending=0
session sync node0->node1 not idle: source sent=22 (baseline 20), target received=22 (baseline 22), outstanding beyond floor=2, pending=0
session sync node0->node1 not idle: source sent=22 (baseline 20), target received=22 (baseline 22), outstanding beyond floor=2, pending=0
FAIL-MARK loop: session sync did not become idle within 4 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=4' 'failover loop: counters meeting above the floor are outstanding' '20/22/0' '22/22/0'
run_sync_loop_case userspace 4 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=22 target_recv=22 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=4' 'userspace loop: counters meeting above the floor are outstanding' '20/22/0' '22/22/0'
# #16500 growing gap never idles: 20/20 -> 25/20 repeated -> timeout.
run_sync_loop_case failover 8 'session sync node0->node1 baseline: source sent=20, target received=20, pending=0
session sync node0->node1 not idle: source sent=25 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=5, pending=0
session sync node0->node1 not idle: source sent=25 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=5, pending=0
session sync node0->node1 not idle: source sent=25 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=5, pending=0
session sync node0->node1 not idle: source sent=25 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=5, pending=0
session sync node0->node1 not idle: source sent=25 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=5, pending=0
session sync node0->node1 not idle: source sent=25 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=5, pending=0
session sync node0->node1 not idle: source sent=25 (baseline 20), target received=20 (baseline 20), outstanding beyond floor=5, pending=0
FAIL-MARK loop: session sync did not become idle within 8 attempts (Ns; 0 of 3 samples at the floor) (node0->node1)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=8' 'failover loop: growing gap never idles' '20/20/0' '25/20/0'
run_sync_loop_case userspace 8 'FAIL-MARK loop: session sync did not become idle before timeout (source_sent=25 target_recv=20 target_delta_pending=0 target_delta_drained=0)
LOOPRC=1
VERDICTS PASS=0 FAIL=1 VOID=0 CALLS=8' 'userspace loop: growing gap never idles' '20/20/0' '25/20/0'

# #18632 TIMELINE cells: capture ORDER is the fix, so the counters must be
# a function of WHEN each capture reads them, not a canned pair. A virtual
# clock (tenths of a second) advances 5 per capture and 10 per sleep, so
# attempt k reads at 20(k-1) and 20(k-1)+5. Each event "E:R" is one
# create counted as sent at E and as received at R ("never" = lost). The
# source reads sent = base + #(E <= now); the target reads received =
# base + #(R <= now). ORDER records T/S per capture, one word per attempt.
TIMELINE_RUNNER_FILE="${LOOP_DIR}/timeline-runner.sh"
cat >"${TIMELINE_RUNNER_FILE}" <<'RUNNER_EOF'
source "$1"
source "$2"
PASS=0 FAIL=0 VOID=0
printf '0\n' >"${TL_CLOCK_FILE}"
: >"${TL_ORDER_FILE}"
printf '0\n' >"${TL_CAPTURES_FILE}"
pass() { PASS=$((PASS + 1)); printf "PASS-MARK %s\n" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf "FAIL-MARK %s\n" "$*"; }
void() { VOID=$((VOID + 1)); printf "VOID-MARK %s\n" "$*"; }
run_vm() { :; }
sleep() {
	printf '%s\n' "$(( $(cat "${TL_CLOCK_FILE}") + 10 ))" >"${TL_CLOCK_FILE}"
	printf ' ' >>"${TL_ORDER_FILE}"
}
tl_capture() {
	# $1=role (S|T) $2=path
	local now sent="$TL_SENT_BASE" received="$TL_RECV_BASE" ev enq rcv n
	local -a events=()
	now="$(cat "${TL_CLOCK_FILE}")"
	n="$(cat "${TL_CAPTURES_FILE}")"
	IFS="," read -r -a events <<< "$TL_EVENTS"
	for ev in "${events[@]}"; do
		[[ -n "$ev" ]] || continue
		enq="${ev%%:*}"; rcv="${ev#*:}"
		if (( enq <= now )); then sent=$((sent + 1)); fi
		if [[ "$rcv" != never ]] && (( rcv <= now )); then received=$((received + 1)); fi
	done
	if [[ "$1" == S ]]; then
		printf 'Services Synchronized:\nSession create %s 0\n\nSession delta pending: 0\nSession delta dropped: 0\nSession delta drained: 0\nEvent stream HA session delta lost: 0\nHelper status observation sequence: %s\nHelper status measurement sequence: %s\n' "$sent" "$n" "$n" >"$2"
	else
		printf 'Services Synchronized:\nSession create 0 %s\n\nSession delta pending: 0\nSession delta dropped: 0\nSession delta drained: 0\nEvent stream HA session delta lost: 0\nHelper status observation sequence: %s\nHelper status measurement sequence: %s\n' "$received" "$n" "$n" >"$2"
	fi
	printf '%s' "$1" >>"${TL_ORDER_FILE}"
	printf '%s\n' "$(( now + 5 ))" >"${TL_CLOCK_FILE}"
	n="$(cat "${TL_CAPTURES_FILE}")"; printf '%s\n' "$((n + 1))" >"${TL_CAPTURES_FILE}"
}
ha_capture_sync_stats() {
	# Runs inside $(...) in the failover loop: all state lives in files.
	local label="$1" node_id="$2" path role=T n
	n="$(cat "${TL_CAPTURES_FILE}")"
	path="${TL_DIR}/capture-${n}.txt"
	if [[ "$node_id" == node0 ]]; then role=S; fi
	tl_capture "$role" "$path"
	printf '%s\n' "$path"
}
capture_sync_snapshot() {
	local path role=T
	path="$(sync_snapshot_path "$2" "$1")"
	if [[ "$1" == "$SOURCE_VM" ]]; then role=S; fi
	tl_capture "$role" "$path"
}
tl_loss_probe() {
	local token="$1" path="${TL_DIR}/loss-probe.txt"
	if [[ -z "$token" ]]; then
		printf 'Event stream HA session delta loss baseline token: testbaseline\nEvent stream HA session delta lost total: 0\n' >"$path"
	else
		printf 'Event stream HA session delta lost since baseline: 0\n' >"$path"
	fi
	printf '%s\n' "$path"
}
ha_capture_session_delta_loss_probe() { tl_loss_probe "$4"; }
capture_session_delta_loss_probe() { tl_loss_probe "$3"; }
case "$3" in
failover)
	if ha_wait_for_session_sync_idle loop node0 fw0 node1 fw1 2>/dev/null; then rc=0; else rc=$?; fi ;;
userspace)
	SOURCE_VM="$FW0" TARGET_VM="$FW1"
	if wait_for_session_sync_idle loop 2>/dev/null; then rc=0; else rc=$?; fi ;;
*) printf "unknown loop %s\n" "$3" >&2; exit 2 ;;
esac
printf 'TIMELINE rc=%s PASS=%s FAIL=%s VOID=%s ORDER=%s\n' "$rc" "$PASS" "$FAIL" "$VOID" "$(cat "${TL_ORDER_FILE}")"
RUNNER_EOF

run_timeline_case() {
	# $1=loop $2=timeout $3=events csv $4=expected TIMELINE line $5=context
	local out tl_dir="${LOOP_DIR}/timeline-$1"
	rm -rf "$tl_dir"; mkdir -p "$tl_dir"
	cp "${ROOT}/test/incus/ha-assurance-lib.sh" "$LOOP_DIR/lib.sh"
	out="$(TL_EVENTS="$3" TL_SENT_BASE=22047 TL_RECV_BASE=129487 TL_DIR="$tl_dir" \
		TL_CLOCK_FILE="$tl_dir/clock" TL_ORDER_FILE="$tl_dir/order" TL_CAPTURES_FILE="$tl_dir/captures" \
		SESSION_SYNC_IDLE_TIMEOUT="$2" SESSION_SYNC_IDLE_STABLE_SAMPLES=3 \
		ARTIFACT_DIR="$tl_dir" SOURCE_NODE=0 TARGET_NODE=1 FW0=fw0 FW1=fw1 \
		bash -euo pipefail "$TIMELINE_RUNNER_FILE" "$LOOP_DIR/lib.sh" "$LOOP_HELPERS" "$1" 2>&1 | grep '^TIMELINE')"
	assert_eq "$out" "$4" "$5"
}
for tl_loop in failover userspace; do
	# Quiet pair: the floor is the first sample; 3 fresh idle samples and
	# a final fresh helper projection PASSes on attempt 5.
	run_timeline_case "$tl_loop" 30 '' \
		'TIMELINE rc=0 PASS=1 FAIL=0 VOID=0 ORDER=TS TS TS TS TS' \
		"${tl_loop} timeline: quiet pair idles, target read first"
	# THE #18632 SHAPE: a create sent at 0.2 s and received at 0.3 s, i.e.
	# BETWEEN the first attempt's two reads. Target-first reads it as sent
	# but not yet received (D one high), attempt 2 is a new floor, and the
	# wait PASSes on attempt 6 including its final fresh helper projection.
	# Source-first read it as received but not sent: a baseline one BELOW
	# the floor, then FAIL for the whole wait.
	run_timeline_case "$tl_loop" 30 '2:3' \
		'TIMELINE rc=0 PASS=1 FAIL=0 VOID=0 ORDER=TS TS TS TS TS TS' \
		"${tl_loop} timeline: a create between the first two reads cannot lock in a phantom deficit"
	# POSITIVE CONTROL for loss: a create sent at 2.5 s (attempt 2) and
	# NEVER received. D stays one above the floor forever: FAIL, never
	# PASS. A baseline allowed to move UP would absorb it and PASS.
	run_timeline_case "$tl_loop" 8 '25:never' \
		'TIMELINE rc=1 PASS=0 FAIL=1 VOID=0 ORDER=TS TS TS TS TS TS TS TS ' \
		"${tl_loop} timeline: a lost create is never absorbed"
	# Loss AFTER the streak began: attempt 1 is inflated (a create at
	# 0.2 s), attempt 2 a new floor, attempt 3 idle (streak 1), then a
	# create sent at 6.5 s is never received, among delivered creates at
	# 6.1 s and 8.3 s: still FAIL.
	run_timeline_case "$tl_loop" 10 '2:3,61:62,65:never,83:84' \
		'TIMELINE rc=1 PASS=0 FAIL=1 VOID=0 ORDER=TS TS TS TS TS TS TS TS TS TS ' \
		"${tl_loop} timeline: a create lost mid-streak among delivered creates is never absorbed"
	# KNOWN BLIND SPOT, PINNED (AC and AD seats): drain plus loss. Two
	# creates sent at 0.1 s and 0.2 s, received at 1.5 s, are in flight at
	# the first sample; a third sent at 1.0 s is never received. When the
	# two land, D falls to one above the true floor; that becomes the new
	# floor and the wait PASSes with the lost create absorbed. The
	# pre-#18632 fixed baseline PASSes it too; closing it needs a
	# per-create epoch, not counters. This cell pins the limitation, so a
	# change to it is a deliberate, reviewed one.
	run_timeline_case "$tl_loop" 30 '1:15,2:15,10:never' \
		'TIMELINE rc=0 PASS=1 FAIL=0 VOID=0 ORDER=TS TS TS TS TS TS' \
		"${tl_loop} timeline: KNOWN LIMIT a create lost while others are still in flight is absorbed"
	# Its control without the lost create, and its sibling with the loss
	# AFTER the two landed (3.0 s; attempt 2 already saw the true floor),
	# which is NOT absorbed: FAIL.
	run_timeline_case "$tl_loop" 30 '1:15,2:15' \
		'TIMELINE rc=0 PASS=1 FAIL=0 VOID=0 ORDER=TS TS TS TS TS TS' \
		"${tl_loop} timeline: two creates in flight at the first sample land, then idle"
	run_timeline_case "$tl_loop" 8 '1:15,2:15,30:never' \
		'TIMELINE rc=1 PASS=0 FAIL=1 VOID=0 ORDER=TS TS TS TS TS TS TS TS ' \
		"${tl_loop} timeline: a create lost after the true floor was seen is never absorbed"
done
printf '#18632 target-first capture + downward-only floor: phantom deficit cleared, lost create FAILs\n'
printf '#16500 shrinking-gap samples idle; growing gap never idles\n'
printf '#16289 stateful wait loops keep outstanding deltas until received\n'

assert_helper_value 5 ha_nondecreasing_delta 10 15
assert_helper_status 2 ha_nondecreasing_delta 15 10
assert_helper_status 2 ha_nondecreasing_delta malformed 10

INTERFACES="${TMP_DIR}/interfaces.txt"
write_interface_snapshot "${INTERFACES}" ge-0-0-2 5 7
assert_helper_value 5 ha_interface_packets_value "${INTERFACES}" 'ge-[0-9]+-0-2' rx
assert_helper_value 7 ha_interface_packets_value "${INTERFACES}" 'ge-[0-9]+-0-2' tx
assert_helper_status 2 ha_interface_packets_value "${INTERFACES}" 'ge-[0-9]+-0-1' rx
MALFORMED_INTERFACES="${TMP_DIR}/malformed-interfaces.txt"
printf 'Userspace bindings:\nheader\nshort row\n' >"${MALFORMED_INTERFACES}"
assert_helper_status 2 ha_interface_packets_value "${MALFORMED_INTERFACES}" 'ge-[0-9]+-0-2' tx

FABRIC_INTERFACES="${TMP_DIR}/fabric-interfaces.txt"
python3 - "${FABRIC_INTERFACES}" <<'PY'
import pathlib
import sys
row = ["0"] * 20
row[10] = "8"
row[11] = "13"
row[19] = "ge-0-0-0"
pathlib.Path(sys.argv[1]).write_text(
    "Userspace fabric links:\nSlot Parent State\n0 ge-0-0-0 up\n\n"
    "Userspace bindings:\nSlot Queue Header\n" + " ".join(row) + "\n",
    encoding="utf-8",
)
PY
assert_helper_value 13 ha_status_fabric_tx_packets "${FABRIC_INTERFACES}"
assert_helper_status 2 ha_status_fabric_tx_packets "${TMP_DIR}/missing-fabric.txt"

# #18686: the standby parser is fed the production renderer's golden, not
# hand-written lines. The fixtures this replaced put `rg1 active=false` on a
# line of its own, which matched the parser and never the product: the
# summary joins every group onto ONE `HA groups:` line. Against real
# captures the verdict was therefore VOID on every run. The golden carries
# `rg0 active=true` and `rg1 active=false` on that one line, so selecting
# the RG out of the line is what these rows prove. The real-capture rows
# are in the Group 7 block below.
assert_helper_status 0 ha_standby_status_verdict "${STATISTICS_RENDERED}" 1
assert_helper_status 1 ha_standby_status_verdict "${STATISTICS_RENDERED}" 0
assert_contains "$(<"${ERR}")" 'rg0 is active' 'golden standby status selects rg0 out of the HA groups line'

assert_helper_status 0 ha_ttl_output_verdict 1 'Time exceeded: Hop limit'
assert_helper_status 1 ha_ttl_output_verdict 0 '64 bytes from 1.1.1.1: icmp_seq=1 ttl=64'
assert_helper_status 2 ha_ttl_output_verdict 2 'ping exited with status 2'
assert_helper_status 2 ha_ttl_output_verdict 1 ''
PING_GOOD='1 packets transmitted, 1 received, 0% packet loss'
PING_ZERO='2 packets transmitted, 0 received, 100% packet loss'
assert_helper_status 0 ha_ping_reply_verdict 0 "${PING_GOOD}"
assert_helper_status 1 ha_ping_reply_verdict 1 "${PING_ZERO}"
assert_helper_status 2 ha_ping_reply_verdict 1 'ping output without a count'
assert_helper_status 0 ha_target_reachability_verdict 0 "64 bytes from 172.16.80.200\n${PING_GOOD}" 127 ''
assert_helper_status 0 ha_target_reachability_verdict 1 "${PING_ZERO}" 0 ''
assert_helper_status 1 ha_target_reachability_verdict 1 "${PING_ZERO}" 1 'Connection refused'
assert_helper_status 1 ha_target_reachability_verdict 1 "${PING_ZERO}" 124 ''
assert_helper_status 2 ha_target_reachability_verdict 1 '' 0 ''

assert_helper_status 0 ha_external_ping_verdict 0 '64 bytes from 1.1.1.1: icmp_seq=1 ttl=56'
assert_helper_status 1 ha_external_ping_verdict 1 '4 packets transmitted, 0 received, 100% packet loss'
assert_helper_status 2 ha_external_ping_verdict 2 'ping exited with status 2'
assert_helper_status 2 ha_external_ping_verdict 1 ''

# #18558: the WAN-address duplicate check. The probe lines below are the
# shape ha_wan_claim_probe prints. The foreign MAC is the lab device that
# answered for tcp's 172.16.50.10 on every one of 512 probes, and the
# "probe" flag reflects the measured fact that the lab gateway and that device
# both answer an RFC 5227 probe addressed to us with target IP 0.0.0.0
# (2026-10-31).
OWN=02:bf:72:17:
GWP=$'reply 172.16.50.1 00:10:db:ff:10:01 probe'
CLAIM_CLEAN=$'iface ge-0-0-2.50 02:bf:72:17:01:00\n'"$GWP"$'\n'"$GWP"
CLAIM_DUP=$'iface ge-0-0-2.50 02:bf:72:17:01:00\nreply 172.16.50.10 18:e8:29:2c:13:7a probe\n'"$GWP"$'\nreply 172.16.50.10 18:E8:29:2C:13:7A probe'
CLAIM_PEER=$'iface ge-7-0-2.50 02:bf:72:17:01:01\nreply 172.16.50.10 02:bf:72:17:01:00 probe\n'"$GWP"
CLAIM_OTHER_CLUSTER=$'iface ge-0-0-2.50 02:bf:72:17:01:00\nreply 172.16.50.10 02:bf:72:18:01:00 probe\n'"$GWP"
CLAIM_OTHER_AND_FOREIGN=$'iface ge-0-0-2.50 02:bf:72:17:01:00\nreply 172.16.50.10 18:e8:29:2c:13:7a probe\nreply 172.16.50.10 02:bf:72:16:01:00 probe\n'"$GWP"
CLAIM_PHYS=$'iface ge-0-0-2.50 02:bf:72:17:01:00\nreply 172.16.50.10 10:66:6a:f6:c3:d2 probe\n'"$GWP"
CLAIM_GW_OTHER=$'iface ge-0-0-2.50 02:bf:72:17:01:00\nreply 172.16.50.1 00:10:db:ff:10:01 other'
CLAIM_GW_WRONGFIELD=$'iface ge-0-0-2.50 02:bf:72:17:01:00\nreply 172.16.50.1 02:bf:72:17:01:00 probe'
CLAIM_DRIFT=$'iface ge-0-0-2.50 02:bf:72:18:01:00\n'"$GWP"
CLAIM_NORETH=$'iface ge-0-0-2.50 10:66:6a:f6:c3:d2\n'"$GWP"
CLAIM_BLIND=$'iface ge-0-0-2.50 02:bf:72:17:01:00'
CLAIM_DUP_BLIND=$'iface ge-0-0-2.50 02:bf:72:17:01:00\nreply 172.16.50.10 18:e8:29:2c:13:7a probe'
wcv() { ha_wan_claim_verdict "$@"; }
# Only the gateway answered, or our own RETH MAC (either node): unique.
assert_helper_status 0 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_CLEAN"
assert_helper_status 0 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_PEER"
# A non-xpf MAC answers for the address: duplicate. Upper and lower case are
# one MAC, so it is named exactly once in ANY case.
assert_helper_status 1 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_DUP"
assert_contains "$(<"${ERR}")" '172.16.50.10 is also answered for by 18:e8:29:2c:13:7a, a duplicate' \
	'duplicate WAN claim names the foreign MAC'
assert_eq "$(grep -io '18:e8:29:2c:13:7a' "${ERR}" | wc -l)" 1 'duplicate WAN claim names the MAC once, case-insensitively'
# Another xpf cluster's RETH MAC is an XPF defect (status 3), never the
# excusable status 1, and it wins over a co-present foreign claimant.
assert_helper_status 3 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_OTHER_CLUSTER"
assert_contains "$(<"${ERR}")" 'another xpf cluster (cluster-id 24, 02:bf:72:18:01:00)' \
	'other-cluster claim names the other cluster id'
assert_helper_status 3 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_OTHER_AND_FOREIGN"
assert_contains "$(<"${ERR}")" 'cluster-id 22' 'xpf claim wins over the foreign one and names cluster 22'
# A physical (non-RETH) MAC of one of OUR nodes is own once listed; unlisted
# it would be foreign.
assert_helper_status 0 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_PHYS"$'\nown 10:66:6a:f6:c3:d2'
assert_helper_status 0 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_PHYS"$'\nown 10:66:6A:F6:C3:D2'
assert_helper_status 1 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_PHYS"
# The gateway control counts only an answer to OUR probe.
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_GW_OTHER"
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_GW_WRONGFIELD"
assert_contains "$(<"${ERR}")" 'probe read the wrong field' \
	'a gateway-only wrong-field reply is VOID, never a PASS'
# A foreign claim is positive evidence even when the gateway was silent.
assert_helper_status 1 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_DUP_BLIND"
# Identity: conf vs live RETH MAC disagree -> VOID; no conf -> the live
# RETH MAC decides; neither -> VOID.
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_DRIFT"
assert_contains "$(<"${ERR}")" 'live RETH MAC says 02:bf:72:18:' 'conf/live cluster-id drift is named'
assert_helper_status 0 wcv '' 172.16.50.10 172.16.50.1 "$CLAIM_CLEAN"
assert_helper_status 1 wcv '' 172.16.50.10 172.16.50.1 "$CLAIM_DUP"
assert_helper_status 0 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_NORETH"
assert_helper_status 2 wcv '' 172.16.50.10 172.16.50.1 "$CLAIM_NORETH"
# No gateway answer and no claimant: the probe heard nothing, so VOID.
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_BLIND"
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 ''
assert_helper_status 2 wcv 02:bf:72:17 172.16.50.10 172.16.50.1 "$CLAIM_CLEAN"
assert_helper_status 2 wcv "$OWN" 172.16.50.1 172.16.50.1 "$CLAIM_CLEAN"
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1

# The conf's cluster-id gives the prefix (tcp is 23 = 0x17).
printf 'chassis {\n    cluster {\n        cluster-id 23;\n    }\n}\n' >"${TMP_DIR}/claim-23.conf"
printf 'chassis {\n    cluster {\n        cluster-id 300;\n    }\n}\n' >"${TMP_DIR}/claim-300.conf"
printf 'chassis { }\n' >"${TMP_DIR}/claim-none.conf"
assert_helper_value '02:bf:72:17:' ha_wan_own_mac_prefix "${TMP_DIR}/claim-23.conf"
assert_helper_status 2 ha_wan_own_mac_prefix "${TMP_DIR}/claim-300.conf"
assert_helper_status 2 ha_wan_own_mac_prefix "${TMP_DIR}/claim-none.conf"
assert_helper_status 2 ha_wan_own_mac_prefix "${TMP_DIR}/claim-missing.conf"

# ha_wan_claim_check drives the probe, the node-MAC collection and the
# verdict. Both helpers are stubbed; they run inside command substitutions, so
# they record their argv in files.
ha_wan_claim_probe_real="$(declare -f ha_wan_claim_probe)"
ha_wan_node_macs_real="$(declare -f ha_wan_node_macs)"
CLAIM_STUB_OUT="" CLAIM_STUB_RC=0 CLAIM_STUB_OWN=""
ha_wan_claim_probe() { printf '%s' "$*" >"${TMP_DIR}/claim-stub-args"; printf '%s\n' "$CLAIM_STUB_OUT"; return "$CLAIM_STUB_RC"; }
ha_wan_node_macs() { printf '%s\n' "$1" >>"${TMP_DIR}/claim-stub-nodes"; [[ -n "$CLAIM_STUB_OWN" ]] && printf 'own %s\n' "$CLAIM_STUB_OWN"; return 0; }
claim_check_case() { # <expected-status> <reason-substring> <conf> <stub-out> <stub-rc> [own-mac]
	CLAIM_STUB_OUT="$4" CLAIM_STUB_RC="$5" CLAIM_STUB_OWN="${6:-}"
	rm -f "${TMP_DIR}/claim-stub-args" "${TMP_DIR}/claim-stub-nodes"
	if ! ha_wan_claim_check "$3" 172.16.50.10 172.16.50.1 tcp:fw0 tcp:fw1; then
		fail_test "ha_wan_claim_check returned nonzero (it must always return 0)"
	fi
	assert_eq "$HA_WAN_CLAIM_STATUS" "$1" "ha_wan_claim_check status for ${2}"
	assert_contains "$HA_WAN_CLAIM_REASON" "$2" "ha_wan_claim_check reason for ${2}"
}
claim_check_case 1 'also answered for by 18:e8:29:2c:13:7a' "${TMP_DIR}/claim-23.conf" "$CLAIM_DUP" 0
assert_eq "$(<"${TMP_DIR}/claim-stub-args")" '172.16.50.10 172.16.50.1 tcp:fw0 tcp:fw1' 'claim check passes address, gateway and nodes to the probe'
assert_eq "$(tr '\n' ' ' <"${TMP_DIR}/claim-stub-nodes")" 'tcp:fw0 tcp:fw1 ' 'claim check collects own MACs from BOTH nodes'
claim_check_case 0 '' "${TMP_DIR}/claim-23.conf" "$CLAIM_CLEAN" 0
claim_check_case 0 '' "${TMP_DIR}/claim-23.conf" "$CLAIM_PHYS" 0 10:66:6a:f6:c3:d2
claim_check_case 2 'did not answer the same probe' "${TMP_DIR}/claim-23.conf" "$CLAIM_BLIND" 0
claim_check_case 2 'holds 172.16.50.10' "${TMP_DIR}/claim-23.conf" '' 2
claim_check_case 2 'no cluster identity' "${TMP_DIR}/claim-none.conf" "$CLAIM_NORETH" 0
claim_check_case 2 'live RETH MAC says' "${TMP_DIR}/claim-23.conf" "$CLAIM_DRIFT" 0
claim_check_case 3 'cluster-id 24' "${TMP_DIR}/claim-23.conf" "$CLAIM_OTHER_CLUSTER" 0
eval "$ha_wan_claim_probe_real"
eval "$ha_wan_node_macs_real"

# #18580: a reply naming the probing interface's own MAC is the wrong-field
# shape (target MAC printed instead of sender). It must VOID, never PASS.
CLAIM_WRONGFIELD=$'iface ge-0-0-2.50 02:bf:72:17:01:00\nreply 172.16.50.10 02:bf:72:17:01:00 probe\nreply 172.16.50.1 02:bf:72:17:01:00 probe'
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_WRONGFIELD"
assert_contains "$(<"${ERR}")" 'probe read the wrong field' 'a wrong-field WAN probe is VOID, never a PASS'
# Our own MAC is VOID whatever the reply's target fields say: an ETH_P_ARP
# socket never sees our own transmitted replies, so the flag cannot excuse it.
CLAIM_SELF_OTHER=$'iface ge-0-0-2.50 02:bf:72:17:01:00\n'"$GWP"$'\nreply 172.16.50.10 02:bf:72:17:01:00 other'
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_SELF_OTHER"
assert_contains "$(<"${ERR}")" 'probe read the wrong field' 'our own MAC in a reply is VOID even when it is not flagged as our probe'
# Replies without the probe's iface line: the guard above cannot run, so VOID.
CLAIM_NOIFACE="$GWP"$'\nreply 172.16.50.10 18:e8:29:2c:13:7a probe'
assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 "$CLAIM_NOIFACE"
assert_contains "$(<"${ERR}")" 'without the probe interface line' 'replies without the probe iface line are VOID, never judged'

# #18580: the REAL ha_wan_claim_probe, run hermetically in three
# unprivileged netns on one bridge: "fw" holds the WAN address with a RETH
# MAC, "x" is a foreign host also holding it, "gw" is the gateway. The probe
# must report three rounds from each, flag them as answers to OUR probe,
# never report fw's own MAC, and refuse when no node holds the address. A
# second run has the gateway answer only with UNSOLICITED broadcast replies,
# which must be flagged "other" and cannot satisfy the control. SKIP where
# user namespaces are unavailable.
WAN_NETNS_OUT="${TMP_DIR}/wan-netns.out"
if unshare -rnm true 2>/dev/null; then
	declare -f ha_wan_claim_probe >"${TMP_DIR}/wan-probe-fn.sh"
	unshare -rnm bash -c '
		set -u
		export PATH=/usr/sbin:/sbin:$PATH
		mount -t tmpfs none /run && mkdir -p /run/netns
		ip link add name br0 type bridge && ip link set br0 up
		mk() {
			ip netns add "$1"
			ip link add name "$1-br" type veth peer name "$1-in"
			ip link set "$1-in" netns "$1"
			ip link set "$1-br" master br0 up
			ip netns exec "$1" ip link set lo up
			ip netns exec "$1" ip link set "$1-in" address "$2" up
			ip netns exec "$1" ip addr add "$3" dev "$1-in"
		}
		mk peer 02:bf:72:17:01:01 169.254.1.2/32
		mk fw 02:bf:72:17:01:00 172.16.50.10/24
		mk x 18:e8:29:2c:13:7a 172.16.50.10/24
		mk gw 00:10:db:ff:10:01 172.16.50.1/24
		sleep 1
		# tcp:fw0 is the peer (does not hold the address), tcp:fw1 the owner:
		# the probe must try past the first node.
		incus() {
			local node="$2"
			shift 3
			case "$node" in
			tcp:fw0) ip netns exec peer "$@" ;;
			*) ip netns exec fw "$@" ;;
			esac
		}
		source "$1"
		ha_wan_claim_probe 172.16.50.10 172.16.50.1 tcp:fw0 tcp:fw1
		echo "PROBE_RC $?"
		ha_wan_claim_probe 172.16.50.99 172.16.50.1 tcp:fw0 tcp:fw1 >/dev/null
		echo "UNHELD_RC $?"
		ip netns exec x ip addr del 172.16.50.10/24 dev x-in
		ip netns exec gw ip addr del 172.16.50.1/24 dev gw-in
		ip netns exec gw python3 -c "
import socket, struct, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((\"gw-in\", 0))
m = bytes.fromhex(\"0010dbff1001\")
f = b\"\xff\" * 6 + m + b\"\x08\x06\" + struct.pack(\"!HHBBH6s4s6s4s\", 1, 0x800, 6, 4, 2, m, socket.inet_aton(\"172.16.50.1\"), b\"\xff\" * 6, socket.inet_aton(\"172.16.50.1\")) + bytes(18)
end = time.time() + 4.5
while time.time() < end:
    s.send(f); time.sleep(0.2)
" &
		sleep 0.3
		ha_wan_claim_probe 172.16.50.10 172.16.50.1 tcp:fw0 tcp:fw1 | sed "s/^/UNSOL /"
		wait
		# ASKED: the gateway asks who-has the WAN address while the probe
		# runs, so fw'"'"'s own kernel sends ARP replies carrying fw'"'"'s MAC.
		# The probe must never hear them (its socket is ETH_P_ARP-bound);
		# the gateway counts them as the positive control.
		ip netns exec gw python3 -c "
import select, socket, struct, time
tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); tx.bind((\"gw-in\", 0))
rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)); rx.bind((\"gw-in\", 0x0806))
m = bytes.fromhex(\"0010dbff1001\")
f = b\"\xff\" * 6 + m + b\"\x08\x06\" + struct.pack(\"!HHBBH6s4s6s4s\", 1, 0x800, 6, 4, 1, m, socket.inet_aton(\"172.16.50.1\"), bytes(6), socket.inet_aton(\"172.16.50.10\")) + bytes(18)
n = 0
end = time.time() + 4.5
while time.time() < end:
    tx.send(f)
    stop = time.time() + 0.2
    while (left := stop - time.time()) > 0 and select.select([rx], [], [], left)[0]:
        r = rx.recv(2048)
        if r[20:22] == b\"\x00\x02\" and r[22:28] == bytes.fromhex(\"02bf72170100\") and r[28:32] == socket.inet_aton(\"172.16.50.10\"):
            n += 1
print(\"ASKED_CONTROL\", n, flush=True)
" &
		sleep 0.3
		ha_wan_claim_probe 172.16.50.10 172.16.50.1 tcp:fw0 tcp:fw1 | sed "s/^/ASKED /"
		wait
	' _ "${TMP_DIR}/wan-probe-fn.sh" >"$WAN_NETNS_OUT" 2>&1 || true
	assert_contains "$(<"$WAN_NETNS_OUT")" 'PROBE_RC 0' 'wan netns: the real probe runs'
	assert_contains "$(<"$WAN_NETNS_OUT")" 'iface fw-in 02:bf:72:17:01:00' 'wan netns: the probe reports its own interface'
	assert_eq "$(grep -c '^reply 172.16.50.10 18:e8:29:2c:13:7a probe$' "$WAN_NETNS_OUT")" 3 \
		'wan netns: the foreign holder answers each of three rounds, sender MAC parsed, flagged as our probe'
	assert_eq "$(grep -c '^reply 172.16.50.1 00:10:db:ff:10:01 probe$' "$WAN_NETNS_OUT")" 3 \
		'wan netns: the gateway control answers each of three rounds'
	assert_eq "$(grep -c '^reply .* 02:bf:72:17:01:00 ' "$WAN_NETNS_OUT")" 0 'wan netns: no reply ever names the prober itself'
	assert_contains "$(<"$WAN_NETNS_OUT")" 'UNHELD_RC 2' 'wan netns: a probe on nodes that do not hold the address refuses (status 2)'
	assert_eq "$(grep -c '^UNSOL reply 172.16.50.1 00:10:db:ff:10:01 probe$' "$WAN_NETNS_OUT")" 0 \
		'wan netns: an unsolicited broadcast gateway reply is never flagged as an answer to our probe'
	_unsol_other=$(grep -c '^UNSOL reply 172.16.50.1 00:10:db:ff:10:01 other$' "$WAN_NETNS_OUT" || true)
	(( _unsol_other >= 1 )) || fail_test 'wan netns: the unsolicited gateway replies were not heard at all (the flag cell measured nothing)'
	# The ASKED phase: fw's kernel answered (control), and the probe never
	# heard those replies, so the self-MAC guard's ETH_P_ARP premise holds.
	_asked=$(sed -n 's/^ASKED_CONTROL //p' "$WAN_NETNS_OUT")
	[[ "${_asked:-0}" =~ ^[0-9]+$ ]] && (( _asked >= 1 )) \
		|| fail_test "wan netns: fw's kernel never answered the gateway's who-has (the ASKED cell measured nothing): ${_asked:-<none>}"
	assert_eq "$(grep -c '^ASKED reply 172.16.50.10 02:bf:72:17:01:00 ' "$WAN_NETNS_OUT")" 0 \
		"wan netns: the probe never hears fw's own kernel replies for the WAN address (ETH_P_ARP-bound)"
	assert_helper_status 1 wcv "$OWN" 172.16.50.10 172.16.50.1 "$(grep -v '^UNSOL\|^ASKED\|_RC' "$WAN_NETNS_OUT")"
	assert_contains "$(<"${ERR}")" 'also answered for by 18:e8:29:2c:13:7a' 'wan netns: the real probe output convicts the foreign holder'
	assert_helper_status 2 wcv "$OWN" 172.16.50.10 172.16.50.1 "$(sed -n 's/^UNSOL //p' "$WAN_NETNS_OUT")"
	printf 'netns WAN claim probe cell ran\n'
else
	printf 'SKIP netns WAN claim probe cell: unprivileged user/net namespaces unavailable\n'
fi

# The external IPv4 verdict: a FAIL becomes VOID only beside a NON-xpf claim.
PING_LOST='4 packets transmitted, 0 received, 100% packet loss'
PING_OK='64 bytes from 1.1.1.1: icmp_seq=1 ttl=56'
DUP_REASON='wan claim: 172.16.50.10 is also answered for by 18:e8:29:2c:13:7a'
XPF_REASON='wan claim: 172.16.50.10 is also answered for by another xpf cluster (cluster-id 24, 02:bf:72:18:01:00)'
assert_helper_status 2 ha_external_ping_claim_verdict 1 "$PING_LOST" 1 "$DUP_REASON"
assert_contains "$(<"${ERR}")" 'not attributable to the firewall: wan claim: 172.16.50.10' \
	'claim-voided external ping keeps the claimant in its reason'
assert_contains "$(<"${ERR}")" 'valid capture contains no bytes' \
	'claim-voided external ping keeps the ping reason'
assert_helper_status 1 ha_external_ping_claim_verdict 1 "$PING_LOST" 3 "$XPF_REASON"
assert_contains "$(<"${ERR}")" 'another xpf cluster (cluster-id 24' 'an xpf claim keeps the FAIL and says why'
assert_helper_status 1 ha_external_ping_claim_verdict 1 "$PING_LOST" 0 ''
assert_helper_status 1 ha_external_ping_claim_verdict 1 "$PING_LOST" 2 'wan claim: gateway silent'
assert_helper_status 1 ha_external_ping_claim_verdict 1 "$PING_LOST" '' ''
assert_helper_status 0 ha_external_ping_claim_verdict 0 "$PING_OK" 1 "$DUP_REASON"
assert_helper_status 2 ha_external_ping_claim_verdict 2 'ping exited with status 2' 1 "$DUP_REASON"
assert_helper_status 2 ha_external_ping_claim_verdict 1 "$PING_LOST" 1

# Wiring: the REAL ha_external_sweep / ha_emit_verdict (test-failover.sh) and
# wan_claim_cell (test-connectivity.sh), extracted by name and run against
# stubs, so a call that is dropped, reordered or re-routed fails a cell.
CLAIM_WIRING="${TMP_DIR}/claim-wiring.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "${ROOT}/test/incus/test-connectivity.sh" "$CLAIM_WIRING" <<'PY'
import pathlib
import re
import sys

tf = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
tc = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
blocks = []
for text, name in ((tf, "ha_emit_verdict"), (tf, "ha_external_sweep"), (tc, "wan_claim_cell")):
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    if not match:
        raise SystemExit(f"cannot extract {name} for #18558 wiring coverage")
    blocks.append(match.group(0))
match = re.search(r"^test_cluster\(\) \{\n.*?^\}\n", tc, re.M | re.S)
if not match:
    raise SystemExit("cannot extract test_cluster for #18558 wiring coverage")
pathlib.Path(sys.argv[3]).write_text("".join(blocks), encoding="utf-8")
# #18580: test_cluster goes to its own file and is RUN for the reachability
# count below; counting call text let a call in a dead branch or after an
# early return survive.
pathlib.Path(sys.argv[3] + ".test_cluster").write_text(match.group(0), encoding="utf-8")
PY
claim_wiring_run() { # <v4-rc> <v4-out> <v6-rc> <v6-out> <claim-status> -> "V4=.. V6=.. CALLED=.."
	(
		S_V4_RC="$1" S_V4_OUT="$2" S_V6_RC="$3" S_V6_OUT="$4" S_CLAIM="$5"
		W_LOG="" CALLED=0
		pass() { W_LOG+="PASS|$*"$'\n'; }
		fail() { W_LOG+="FAIL|$*"$'\n'; }
		void() { W_LOG+="VOID|$*"$'\n'; }
		info() { :; }
		main_iperf_running() { return 0; }
		ha_external_ping_capture() {
			if [[ "$1" == 6 ]]; then
				HA_EXTERNAL_RC="$S_V6_RC" HA_EXTERNAL_OUTPUT="$S_V6_OUT"
			else
				HA_EXTERNAL_RC="$S_V4_RC" HA_EXTERNAL_OUTPUT="$S_V4_OUT"
			fi
		}
		ha_wan_claim_check() { CALLED=1; HA_WAN_CLAIM_STATUS="$S_CLAIM"; HA_WAN_CLAIM_REASON="wan claim: stub status ${S_CLAIM}"; }
		# shellcheck disable=SC1090
		source "$CLAIM_WIRING"
		EXTERNAL_V4_TARGET=1.1.1.1 EXTERNAL_V6_TARGET=2606:4700:4700::1111
		CLUSTER_CONF=/nonexistent WAN_VIP4=172.16.50.10 WAN_GW4=172.16.50.1 FW0=tcp:fw0 FW1=tcp:fw1
		ha_external_sweep wiring
		v4=$(grep 'external IPv4' <<<"$W_LOG" | cut -d'|' -f1)
		v6=$(grep 'external IPv6' <<<"$W_LOG" | cut -d'|' -f1)
		printf 'V4=%s V6=%s CALLED=%s\n' "$v4" "$v6" "$CALLED"
	)
}
assert_eq "$(claim_wiring_run 1 "$PING_LOST" 0 "$PING_OK" 1)" 'V4=VOID V6=PASS CALLED=1' \
	'sweep: failing IPv4 runs the claim check, and a foreign claim VOIDs it'
assert_eq "$(claim_wiring_run 1 "$PING_LOST" 1 "$PING_LOST" 1)" 'V4=VOID V6=FAIL CALLED=1' \
	'sweep: IPv6 is never converted by the IPv4 address claim'
assert_eq "$(claim_wiring_run 0 "$PING_OK" 0 "$PING_OK" 1)" 'V4=PASS V6=PASS CALLED=0' \
	'sweep: a passing IPv4 sweep does not pay for the claim probe'
assert_eq "$(claim_wiring_run 1 "$PING_LOST" 0 "$PING_OK" 0)" 'V4=FAIL V6=PASS CALLED=1' \
	'sweep: a unique address leaves the IPv4 FAIL standing'
assert_eq "$(claim_wiring_run 1 "$PING_LOST" 0 "$PING_OK" 3)" 'V4=FAIL V6=PASS CALLED=1' \
	'sweep: another xpf cluster claiming the address leaves the FAIL standing'
claim_cell_run() { # <claim-status> -> PASS|FAIL|VOID
	(
		W_LOG=""
		pass() { W_LOG+="PASS|$*"$'\n'; }
		fail() { W_LOG+="FAIL|$*"$'\n'; }
		void() { W_LOG+="VOID|$*"$'\n'; }
		S_CLAIM="$1"
		# shellcheck disable=SC1090
		source "$CLAIM_WIRING"
		ha_wan_claim_check() { HA_WAN_CLAIM_STATUS="$S_CLAIM"; HA_WAN_CLAIM_REASON="wan claim: stub"; }
		CLUSTER_CONF=/nonexistent WAN_VIP4=172.16.50.10 WAN_GW4=172.16.50.1 FW0=tcp:fw0 FW1=tcp:fw1
		wan_claim_cell
		printf '%s\n' "${W_LOG%%|*}"
	)
}
assert_eq "$(claim_cell_run 0)" PASS 'test-connectivity claim cell: unique address PASSes'
assert_eq "$(claim_cell_run 1)" FAIL 'test-connectivity claim cell: a non-xpf claimant FAILs'
assert_eq "$(claim_cell_run 3)" FAIL 'test-connectivity claim cell: another xpf cluster FAILs'
assert_eq "$(claim_cell_run 2)" VOID 'test-connectivity claim cell: an unmeasured probe is VOID'
# #18580: reachability, not text. Keep the original failure-rich run: all
# helpers fail as an unknown command would, but its permissive shell still
# reaches the cell. A separate strict run below uses successful no-op helpers
# so set -eu specifically catches an early abort before the call.
reach_count() { # <wiring-file> <cell> <lan-running|lan-stopped>
	(
		set +eu
		CALLS="${TMP_DIR}/reach-calls-permissive-${2}-${3}"
		: >"$CALLS"
		# shellcheck disable=SC1090
		source "$1"
		command_not_found_handle() { return 127; }
		incus() { return 1; }
		xpf_assert_cluster_lock_idle() { return 127; }
		service_check() { return 127; }
		failover_clock_ntp_cell() { return 127; }
		ping_test() { return 127; }
		ping6_test() { return 127; }
		mtr_test() { return 127; }
		internet_test() { return 127; }
		target_neighbor_identity_cell() { return 127; }
		LAN_STATE="$3"
		instance_running() {
			[[ "$1" == "$FW0" || "$1" == "$FW1" ]] && return 0
			[[ "$1" == "$CLUSTER_LAN_HOST" && "$LAN_STATE" == lan-running ]]
		}
		wan_claim_cell() { printf 'wan_claim_cell\n' >>"$CALLS"; }
		iperf_target_claim_cell() { printf 'iperf_target_claim_cell\n' >>"$CALLS"; }
		FW0=loss:fw0 FW1=loss:fw1 CLUSTER_LAN_HOST=loss:lan CLUSTER_CONF="${ROOT}/docs/ha-cluster.conf" PROJECT_ROOT="$ROOT"
		SCRIPT_DIR="${ROOT}/test/incus"
		WAN_GW4=10.0.0.1 LAN_HOST_IP=172.16.80.10 LAN_VIP4=172.16.80.1
		LAN_VIP6=2001:559:8585:80::1 IPERF_TARGET4=172.16.80.211
		IPERF_TARGET6=2001:559:8585:80::211 WAN_GW80_4=172.16.80.10
		test_cluster >/dev/null 2>&1
		grep -cxF "$2" "$CALLS"
	)
}
# This companion preserves the same real-cell count while making the call run
# under strict mode. Its no-op helpers prevent intentional fixture failures
# from masking the specific errexit/nounset guard this cell is for.
reach_count_strict() { # <wiring-file> <cell> <lan-running|lan-stopped>
	(
		set -eu
		CALLS="${TMP_DIR}/reach-calls-strict-${2}-${3}"
		: >"$CALLS"
		# shellcheck disable=SC1090
		source "$1"
		command_not_found_handle() { return 0; }
		incus() { return 0; }
		pass() { :; }
		fail() { :; }
		void() { :; }
		info() { :; }
		skip() { :; }
		assurance_verdict() { :; }
		xpf_assert_cluster_lock_idle() { :; }
		service_check() { :; }
		failover_clock_ntp_cell() { :; }
		ping_test() { :; }
		ping6_test() { :; }
		mtr_test() { :; }
		internet_test() { :; }
		target_neighbor_identity_cell() { :; }
		LAN_STATE="$3"
		instance_running() {
			[[ "$1" == "$FW0" || "$1" == "$FW1" ]] && return 0
			[[ "$1" == "$CLUSTER_LAN_HOST" && "$LAN_STATE" == lan-running ]]
		}
		wan_claim_cell() { printf 'wan_claim_cell\n' >>"$CALLS"; }
		iperf_target_claim_cell() { printf 'iperf_target_claim_cell\n' >>"$CALLS"; }
		FW0=loss:fw0 FW1=loss:fw1 CLUSTER_LAN_HOST=loss:lan CLUSTER_CONF="${ROOT}/docs/ha-cluster.conf" PROJECT_ROOT="$ROOT"
		SCRIPT_DIR="${ROOT}/test/incus"
		WAN_GW4=10.0.0.1 LAN_HOST_IP=172.16.80.10 LAN_VIP4=172.16.80.1
		LAN_VIP6=2001:559:8585:80::1 IPERF_TARGET4=172.16.80.211
		IPERF_TARGET6=2001:559:8585:80::211 WAN_GW80_4=172.16.80.10
		test_cluster >/dev/null 2>&1
		grep -cxF "$2" "$CALLS"
	)
}
for lan_state in lan-running lan-stopped; do
	assert_eq "$(reach_count "${CLAIM_WIRING}.test_cluster" wan_claim_cell "$lan_state")" 1 \
		"test-connectivity test_cluster reaches wan_claim_cell with failing helpers (${lan_state})"
	assert_eq "$(reach_count_strict "${CLAIM_WIRING}.test_cluster" wan_claim_cell "$lan_state")" 1 \
		"test-connectivity test_cluster reaches wan_claim_cell under set -eu (${lan_state})"
done
RECENT_JSON="${TMP_DIR}/recent-metrics.jsonl"
cat >"$RECENT_JSON" <<'JSON'
{"event":"interval","data":{"sum":{"start":0,"end":1,"bits_per_second":0},"streams":[{"socket":1,"bits_per_second":0},{"socket":2,"bits_per_second":100}]}}
{"event":"interval","data":{"sum":{"start":1,"end":2,"bits_per_second":100},"streams":[{"socket":1,"bits_per_second":50},{"socket":2,"bits_per_second":100}]}}
JSON
assert_helper_value 2 ha_recent_interval_metric "$RECENT_JSON" 2 zero_intervals 2
assert_helper_value 1 ha_recent_interval_metric "$RECENT_JSON" 2 stream_zero_intervals 2
assert_helper_value 1 ha_recent_interval_metric "$RECENT_JSON" 2 zero_streams 2
assert_helper_value 0 ha_recent_interval_metric "$RECENT_JSON" 1 dead_streams 2
assert_helper_status 2 ha_recent_interval_metric "$RECENT_JSON" 3 dead_streams 2
printf '{"event":"interval","data":{"sum":{},"streams":[]}}\n' >"${TMP_DIR}/recent-malformed.jsonl"
assert_helper_status 2 ha_recent_interval_metric "${TMP_DIR}/recent-malformed.jsonl" 1 dead_streams 2
printf 'not json\n' >"${TMP_DIR}/recent-truncated.jsonl"
assert_helper_status 2 ha_recent_interval_metric "${TMP_DIR}/recent-truncated.jsonl" 1 dead_streams 2
printf '%s\n' '{"event":"interval","data":{"sum":{"start":0,"end":1,"bits_per_second":1},"streams":[{"socket":1,"bits_per_second":1}]}}' \
	>"${TMP_DIR}/recent-missing-stream.jsonl"
assert_helper_status 2 ha_recent_interval_metric "${TMP_DIR}/recent-missing-stream.jsonl" 1 dead_streams 2
printf '%s\n' '{"event":"interval","data":{"sum":{"start":0,"end":1,"bits_per_second":1},"streams":[{"socket":1,"bits_per_second":1},{"socket":1,"bits_per_second":1}]}}' \
	>"${TMP_DIR}/recent-duplicate-stream.jsonl"
assert_helper_status 2 ha_recent_interval_metric "${TMP_DIR}/recent-duplicate-stream.jsonl" 1 dead_streams 2
assert_helper_status 2 ha_recent_interval_metric "${TMP_DIR}/recent-missing.jsonl" 1 dead_streams 2
printf '%s\n' '{"event":"interval","data":{"sum":{"start":0,"end":1,"bits_per_second":1e999},"streams":[{"socket":1,"bits_per_second":1},{"socket":2,"bits_per_second":1}]}}' \
	>"${TMP_DIR}/recent-nonfinite.jsonl"
assert_helper_status 2 ha_recent_interval_metric "${TMP_DIR}/recent-nonfinite.jsonl" 1 dead_streams 2
printf '%s\n' '{"event":"interval","event":"end","data":{}}' >"${TMP_DIR}/recent-duplicate-member.jsonl"
assert_helper_status 2 ha_recent_interval_metric "${TMP_DIR}/recent-duplicate-member.jsonl" 1 dead_streams 2
printf '%s\n' '{"event":"interval","data":{"sum":{"start":0,"end":1,"bits_per_second":true},"streams":[{"socket":1,"bits_per_second":1},{"socket":2,"bits_per_second":1}]}}' \
	>"${TMP_DIR}/recent-bool-number.jsonl"
assert_helper_status 2 ha_recent_interval_metric "${TMP_DIR}/recent-bool-number.jsonl" 1 dead_streams 2

ROUTE_GOOD='172.16.80.200 dev eth0 src 10.0.0.1'
ROUTE_LOCAL='local 172.16.80.200 dev lo src 172.16.80.200'
assert_helper_value eth0 ha_route_device "${ROUTE_GOOD}"
assert_helper_status 0 ha_route_lookup_verdict 0 "${ROUTE_GOOD}"
assert_helper_status 1 ha_route_lookup_verdict 0 "${ROUTE_LOCAL}"
# #16307: `ip route get` may append a trailing `cache` continuation line
# (optionally flagged) for the one route entry; both parsers must accept
# it, while a second route line or a non-trailing cache line stays VOID.
ROUTE_CACHE=$'172.16.80.211 via 10.0.63.1 dev eth0 src 10.0.63.102 uid 0\n    cache'
ROUTE_CACHE_FLAGS=$'172.16.80.211 via 10.0.63.1 dev eth0 src 10.0.63.102 uid 0\n    cache <mc>'
ROUTE_CACHE6=$'2001:559:8585:80::211 via fe80::1 dev eth0 src 2001:db8::1\n    cache'
ROUTE_CACHE_LOCAL=$'local 172.16.80.211 dev lo src 172.16.80.211\n    cache'
for route in "$ROUTE_CACHE" "$ROUTE_CACHE_FLAGS" "$ROUTE_CACHE6"; do
	assert_helper_value eth0 ha_route_device "$route"
	assert_helper_status 0 ha_route_lookup_verdict 0 "$route"
done
assert_helper_status 1 ha_route_lookup_verdict 0 "$ROUTE_CACHE_LOCAL"
assert_helper_status 2 ha_route_lookup_verdict 0 $'cache\n172.16.80.211 dev eth0 src 10.0.63.102'
assert_helper_status 2 ha_route_device $'cache\n172.16.80.211 dev eth0 src 10.0.63.102'
assert_helper_status 2 ha_route_lookup_verdict 0 "${ROUTE_CACHE}"$'\n172.16.80.200 dev eth1'
assert_helper_status 2 ha_route_device "${ROUTE_CACHE}"$'\n172.16.80.200 dev eth1'
assert_helper_status 2 ha_route_lookup_verdict 1 'route query failed'
assert_helper_status 2 ha_route_lookup_verdict 0 'unparseable route output'
ROUTE_DEVICE_MISSING='172.16.80.200 src 10.0.0.1'
ROUTE_DEVICE_DUPLICATE='172.16.80.200 dev eth0 src 10.0.0.1 dev eth1'
ROUTE_DEVICE_MULTILINE=$'172.16.80.200 dev eth0\n172.16.80.200 dev eth1'
ROUTE_DEVICE_NAME_MISSING='172.16.80.200 dev'
ROUTE_DEVICE_NAME_MALFORMED='172.16.80.200 dev eth/0'
for route in "$ROUTE_DEVICE_MISSING" "$ROUTE_DEVICE_DUPLICATE" "$ROUTE_DEVICE_MULTILINE" "$ROUTE_DEVICE_NAME_MISSING" "$ROUTE_DEVICE_NAME_MALFORMED"; do
	assert_helper_status 2 ha_route_device "$route"
	assert_eq "$(<"${OUT}")" "" 'invalid route has no device stdout'
done
NEIGHBOR_V4='172.16.80.200 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE'
NEIGHBOR_V6='2001:559:8585:80::200 dev eth0 lladdr aa:bb:cc:dd:ee:ff STALE'
assert_helper_status 0 ha_neighbor_identity_verdict eth0 "${NEIGHBOR_V4}" eth0 "${NEIGHBOR_V6}"
assert_helper_status 0 ha_neighbor_identity_verdict eth0 '172.16.80.200 lladdr aa:bb:cc:dd:ee:ff REACHABLE' eth0 '2001:559:8585:80::200 lladdr aa:bb:cc:dd:ee:ff STALE'
assert_helper_status 1 ha_neighbor_identity_verdict eth0 "${NEIGHBOR_V4}" eth0 '2001:559:8585:80::200 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE'
assert_helper_status 1 ha_neighbor_identity_verdict eth0 "${NEIGHBOR_V4}" eth0 '2001:559:8585:80::200 dev eth1 lladdr aa:bb:cc:dd:ee:ff REACHABLE'
assert_helper_status 1 ha_neighbor_identity_verdict eth0 "${NEIGHBOR_V4}" eth0 '2001:559:8585:80::200 dev eth0 INCOMPLETE'
assert_helper_status 2 ha_neighbor_identity_verdict eth0 "${NEIGHBOR_V4}" eth0 ''
assert_helper_status 2 ha_neighbor_identity_verdict eth0 "${NEIGHBOR_V4}" eth0 '2001:559:8585:80::200 dev eth0 lladdr aa:bb:cc:dd:ee:ff UNKNOWN'


write_ha_status_snapshot() {
	local path="$1" phase="$2" node="$3" rg="$4"
	local session="$5" neighbor="$6" route="$7" denied="$8"
	local kernel="${9:-0}" noframe="${10:-0}" pending="${11:-0}" outstanding="${12:-0}"
	local screen="${13:-0}" creates="${14:-0}"
	{
		printf 'HA capture identity: slice=manual-rg1-failback phase=%s node=%s rg=%s\n' "$phase" "$node" "$rg"
		printf 'Session misses: %s\nSession creates: %s\nScreen drops: %s\nNeighbor misses: %s\nRoute misses: %s\nPolicy denied packets: %s\n' \
			"$session" "$creates" "$screen" "$neighbor" "$route" "$denied"
		printf 'Kernel RX dropped: %s\nDirect TX no-frame fb: %s\nPending TX local: %s\nOutstanding TX: %s\n' \
			"$kernel" "$noframe" "$pending" "$outstanding"
	} >"$path"
}

write_ha_owner_snapshot() {
	local path="$1" phase="$2" node="$3" rg="$4" node0_role="$5" node1_role="$6"
	{
		printf 'HA capture identity: slice=manual-rg1-failback phase=%s node=%s rg=%s\n' "$phase" "$node" "$rg"
		printf 'Redundancy group: %s , Failover count: 1\n' "$rg"
		printf 'node0   200       %s        no       no       None\n' "$node0_role"
		printf 'node1   100       %s        no       no       None\n' "$node1_role"
	} >"$path"
}

write_ha_interface_snapshot() {
	python3 - "$@" <<'PY'
import pathlib
import sys

path, phase, node, rg, iface, rx, tx = sys.argv[1:]
row = ["0"] * 20
row[10], row[11], row[19] = rx, tx, iface
fabric_row = ["0"] * 20
fabric_row[10], fabric_row[11], fabric_row[19] = rx, tx, "ge-0-0-0"
pathlib.Path(path).write_text(
    f"HA capture identity: slice=manual-rg1-failback phase={phase} node={node} rg={rg}\n"
    "Userspace fabric links:\nSlot Parent State\n0 ge-0-0-0 up\n\n"
    "Userspace bindings:\nSlot Queue Header\n" + " ".join(row) + "\n" + " ".join(fabric_row) + "\n",
    encoding="utf-8",
)
PY
}

printf 'RG1 snapshot identity and exact owner evidence\n'
RG1_DIR="${TMP_DIR}/rg1-predicates"
mkdir -p "$RG1_DIR"
OWNER0="${RG1_DIR}/owner-node0.status"
OWNER1="${RG1_DIR}/owner-node1.status"
write_ha_owner_snapshot "$OWNER0" owner-poll-01 node0 1 primary secondary
write_ha_owner_snapshot "$OWNER1" owner-poll-01 node1 1 primary secondary
assert_helper_status 0 ha_snapshot_identity_verdict "$OWNER0" manual-rg1-failback owner-poll-01 node0 1
assert_helper_status 2 ha_snapshot_identity_verdict "$OWNER0" manual-rg1-failback phase-pre node0 1
assert_helper_status 0 ha_rg_owner_verdict node0 1 owner-poll-01 "$OWNER0" "$OWNER1"
# An untargeted manual failover parks the old owner in secondary-hold
# (Manual yes) until reset; that is the correct non-committal end-state,
# not an unsettled stall (#18503).
write_ha_owner_snapshot "$OWNER1" owner-poll-01 node1 1 primary secondary-hold
assert_helper_status 0 ha_rg_owner_verdict node0 1 owner-poll-01 "$OWNER0" "$OWNER1"
write_ha_owner_snapshot "$OWNER1" owner-poll-01 node1 1 primary primary
assert_helper_status 1 ha_rg_owner_verdict node0 1 owner-poll-01 "$OWNER0" "$OWNER1"
write_ha_owner_snapshot "$OWNER0" owner-poll-01 node0 1 secondary secondary-hold
write_ha_owner_snapshot "$OWNER1" owner-poll-01 node1 1 secondary secondary-hold
assert_helper_status 1 ha_rg_owner_verdict node0 1 owner-poll-01 "$OWNER0" "$OWNER1"
write_ha_owner_snapshot "$OWNER0" owner-poll-01 node0 1 primary secondary
write_ha_owner_snapshot "$OWNER1" owner-poll-01 node1 1 primary secondary
assert_helper_status 0 ha_rg_owner_verdict node0 1 owner-poll-01 "$OWNER0" "$OWNER1"
write_ha_owner_snapshot "$OWNER1" owner-poll-01 node1 1 secondary primary
assert_helper_status 1 ha_rg_owner_verdict node0 1 owner-poll-01 "$OWNER0" "$OWNER1"
printf 'Redundancy group: 1 , Failover count: 1\nnode0 200 primary no no None\n' >>"$OWNER1"
assert_helper_status 2 ha_rg_owner_verdict node0 1 owner-poll-01 "$OWNER0" "$OWNER1"

printf 'Groups 1-4 paired counter budgets and fail-closed evidence\n'
PAIR_PRE0="${RG1_DIR}/phase-pre-node0.stats"
PAIR_PRE1="${RG1_DIR}/phase-pre-node1.stats"
PAIR_POST0="${RG1_DIR}/phase-post-node0.stats"
PAIR_POST1="${RG1_DIR}/phase-post-node1.stats"
write_ha_status_snapshot "$PAIR_PRE0" phase-pre node0 1 10 20 30 0
write_ha_status_snapshot "$PAIR_PRE1" phase-pre node1 1 100 200 300 0
write_ha_status_snapshot "$PAIR_POST0" phase-post node0 1 42 50 42 0
write_ha_status_snapshot "$PAIR_POST1" phase-post node1 1 132 230 320 0
assert_helper_status 0 ha_pair_counter_budget_verdict 64 'Session misses' manual-rg1-failback 1 phase-pre phase-post \
	"$PAIR_PRE0" "$PAIR_PRE1" "$PAIR_POST0" "$PAIR_POST1"
write_ha_status_snapshot "$PAIR_POST1" phase-post node1 1 133 231 321 0
assert_helper_status 1 ha_pair_counter_budget_verdict 64 'Session misses' manual-rg1-failback 1 phase-pre phase-post \
	"$PAIR_PRE0" "$PAIR_PRE1" "$PAIR_POST0" "$PAIR_POST1"
assert_helper_status 1 ha_pair_counter_budget_verdict 60 'Neighbor misses' manual-rg1-failback 1 phase-pre phase-post \
	"$PAIR_PRE0" "$PAIR_PRE1" "$PAIR_POST0" "$PAIR_POST1"
assert_helper_status 1 ha_pair_counter_budget_verdict 32 'Route misses' manual-rg1-failback 1 phase-pre phase-post \
	"$PAIR_PRE0" "$PAIR_PRE1" "$PAIR_POST0" "$PAIR_POST1"
assert_helper_status 0 ha_pair_counter_budget_verdict 0 'Policy denied packets' manual-rg1-failback 1 phase-pre phase-post \
	"$PAIR_PRE0" "$PAIR_PRE1" "$PAIR_POST0" "$PAIR_POST1"
assert_helper_status 0 ha_counter_at_most_verdict 64 64 'session miss delta'
assert_helper_status 1 ha_counter_at_most_verdict 65 64 'session miss delta'
assert_helper_status 2 ha_counter_at_most_verdict malformed 64 'session miss delta'
assert_helper_status 1 ha_counter_at_most_verdict 1 0 'policy denied delta'
write_ha_status_snapshot "$PAIR_POST1" phase-post node1 1 99 230 320 0
assert_helper_status 2 ha_pair_counter_budget_verdict 64 'Session misses' manual-rg1-failback 1 phase-pre phase-post \
	"$PAIR_PRE0" "$PAIR_PRE1" "$PAIR_POST0" "$PAIR_POST1"
assert_helper_status 2 ha_pair_counter_budget_verdict 64 'Missing metric' manual-rg1-failback 1 phase-pre phase-post \
	"$PAIR_PRE0" "$PAIR_PRE1" "$PAIR_POST0" "$PAIR_POST1"
assert_helper_status 2 ha_pair_counter_budget_verdict 64 'Session misses' manual-rg1-failback 1 phase-pre phase-post \
	"$PAIR_PRE0" "$PAIR_PRE1" "$PAIR_POST0" "$OWNER1"

printf 'Group 1a session-miss drops, 1b raw session-miss floor, helper-identity guard (#18670)\n'
# Fixture rows are DELTAS over the RG1 failback window (phase-pre -> phase-post)
# on a fixed per-node baseline. 1a judges `Screen drops` (the aggregate the
# SYN-first transit miss gate feeds) against 4; 1b judges raw `Session misses`
# against a coarse floor of 256 (it sees misses 1a cannot, e.g. a lost SNAT
# reply half that resolves to LocalDelivery and is denied host-inbound).
write_ha_g1_snapshot() { # <path> <phase> <node> <misses> <creates> <screen> <pid>; '-' omits a line
	local path="$1" phase="$2" node="$3" misses="$4" creates="$5" screen="$6" pid="$7"
	{
		printf 'HA capture identity: slice=manual-rg1-failback phase=%s node=%s rg=1\n' "$phase" "$node"
		[[ "$pid" == '-' ]] || printf '  PID:                       %s\n' "$pid"
		[[ "$misses" == '-' ]] || printf '  Session misses:            %s\n' "$misses"
		[[ "$creates" == '-' ]] || printf '  Session creates:           %s\n' "$creates"
		[[ "$screen" == '-' ]] || printf '  Screen drops:              %s\n' "$screen"
	} >"$path"
}
G1_PRE0="${RG1_DIR}/g1-pre-node0.stats"
G1_PRE1="${RG1_DIR}/g1-pre-node1.stats"
G1_POST0="${RG1_DIR}/g1-post-node0.stats"
G1_POST1="${RG1_DIR}/g1-post-node1.stats"
# g1_row <m0> <c0> <s0> <m1> <c1> <s1> [pid0-post] [pid1-post]: post = baseline
# + delta. Baselines: misses 100/200, creates 50/80, screen 3/4 (overridden by
# G1_S0_BASE / G1_S1_BASE), PIDs 111/222. A literal '-' omits that post line;
# 'x' writes a malformed value.
g1_val() { case "$1" in -) printf -- '-' ;; x) printf 'n/a' ;; *) printf '%s' "$(($1 + $2))" ;; esac; }
g1_row() {
	local s0="${G1_S0_BASE:-3}" s1="${G1_S1_BASE:-4}"
	write_ha_g1_snapshot "$G1_PRE0" phase-pre node0 100 50 "$s0" 111
	write_ha_g1_snapshot "$G1_PRE1" phase-pre node1 200 80 "$s1" 222
	write_ha_g1_snapshot "$G1_POST0" phase-post node0 "$(g1_val "$1" 100)" "$(g1_val "$2" 50)" "$(g1_val "$3" "$s0")" "${7:-111}"
	write_ha_g1_snapshot "$G1_POST1" phase-post node1 "$(g1_val "$4" 200)" "$(g1_val "$5" 80)" "$(g1_val "$6" "$s1")" "${8:-222}"
}
g1a_verdict() {
	ha_pair_counter_budget_verdict 4 'Screen drops' manual-rg1-failback 1 phase-pre phase-post \
		"$G1_PRE0" "$G1_PRE1" "$G1_POST0" "$G1_POST1"
}
g1b_verdict() {
	ha_pair_counter_budget_verdict 256 'Session misses' manual-rg1-failback 1 phase-pre phase-post \
		"$G1_PRE0" "$G1_PRE1" "$G1_POST0" "$G1_POST1"
}
g1_old_raw_verdict() {
	ha_pair_counter_budget_verdict 64 'Session misses' manual-rg1-failback 1 phase-pre phase-post \
		"$G1_PRE0" "$G1_PRE1" "$G1_POST0" "$G1_POST1"
}
# Row A, master-like (tcp master run 1: misses 20/41, creates 15/39, no drops).
g1_row 20 15 0 41 39 0
assert_helper_status 0 g1a_verdict
assert_helper_status 0 g1b_verdict
# Row B, PR-like (#18656 tcp run 1: misses 26/45, creates 19/42, no drops):
# the old raw cell (64) FAILed it at 71; both new checks PASS.
g1_row 26 19 0 45 42 0
assert_helper_status 1 g1_old_raw_verdict
assert_helper_status 0 g1a_verdict
assert_helper_status 0 g1b_verdict
# Row C, established-flow loss on node1: 40 non-SYN misses dropped by the
# SYN-first gate. 1a FAILs; 1b's coarse floor still PASSes (101).
g1_row 20 15 0 81 39 40
assert_helper_status 1 g1a_verdict
assert_contains "$(<"${ERR}")" 'Screen drops paired delta 40 (node0=0 node1=40) exceeds limit 4' 'group 1a row C detail'
assert_helper_status 0 g1b_verdict
# Row D, 5 drops on node0 only: both nodes count. 1a FAIL.
g1_row 20 15 5 41 39 0
assert_helper_status 1 g1a_verdict
# Row E, probe-blind: node1's post capture has no `Screen drops` line (on a 0
# baseline, so a missing value read as 0 would PASS, not read as a rewind).
G1_S1_BASE=0 g1_row 20 15 0 41 39 -
assert_helper_status 2 g1a_verdict
# Row F, malformed `Screen drops` on node0 (0 baseline, same reason). VOID.
G1_S0_BASE=0 g1_row 20 15 x 41 39 0
assert_helper_status 2 g1a_verdict
# Row G, a rewound `Screen drops` counter on node0. VOID.
g1_row 20 15 -2 41 39 0
assert_helper_status 2 g1a_verdict
# Row H, a helper restart inside the window on node0 (PID 111 -> 999). VOID,
# for both checks and for any other paired delta.
g1_row 20 15 0 41 39 0 999
assert_helper_status 2 g1a_verdict
assert_contains "$(<"${ERR}")" 'node0: helper restarted inside the window (PID 111 -> 999)' 'group 1 row H detail'
assert_helper_status 2 g1b_verdict
assert_helper_status 2 ha_snapshot_counter_delta manual-rg1-failback 1 node0 'Session misses' \
	phase-pre "$G1_PRE0" phase-post "$G1_POST0"
# Row I, a PID line in the pre capture only (node1's post capture lost it). VOID.
g1_row 20 15 0 41 39 0 111 -
assert_helper_status 2 g1a_verdict
# Row J, the 1a boundary at 4: 2+1 = 3 PASS, exactly 4 PASS, 3+2 = 5 FAIL.
g1_row 20 15 2 41 39 1
assert_helper_status 0 g1a_verdict
g1_row 20 15 2 41 39 2
assert_helper_status 0 g1a_verdict
g1_row 20 15 3 41 39 2
assert_helper_status 1 g1a_verdict
# Row K, a lost SNAT reply half: its misses resolve to LocalDelivery (exempt
# from the SYN-first gate, denied host-inbound), so 0 screen drops, but every
# ACK/data packet misses. 1a PASSes; the 1b floor FAILs at 2000 > 256.
g1_row 1000 15 0 1000 39 0
assert_helper_status 0 g1a_verdict
assert_helper_status 1 g1b_verdict
assert_contains "$(<"${ERR}")" 'Session misses paired delta 2000 (node0=1000 node1=1000) exceeds limit 256' 'group 1b row K detail'
# Row L, the 1b floor probe-blind: node0's post capture has no `Session
# misses` line. VOID.
g1_row - 15 0 41 39 0
assert_helper_status 2 g1b_verdict
printf 'Group 1c continuous UDP session continuity (#18679)\n'
UDP_PROBE_CHECKPOINT="${RG1_DIR}/udp-after-landing.log"
UDP_PROBE_SURVIVED="${RG1_DIR}/udp-survived.log"
UDP_PROBE_RECREATED="${RG1_DIR}/udp-recreated.log"
UDP_PROBE_LOST="${RG1_DIR}/udp-lost.log"
UDP_PROBE_PRE="${RG1_DIR}/udp-before-cli.log"
cat >"$UDP_PROBE_PRE" <<'UDP'
BOOT 0123456789abcdef0123456789abcdef
SOCKET 10.33.0.5 39000 172.16.80.202 6201
SENT 100
REPLY 100 172.16.80.7 41000
UDP
cat >"$UDP_PROBE_CHECKPOINT" <<'UDP'
BOOT 0123456789abcdef0123456789abcdef
SOCKET 10.33.0.5 39000 172.16.80.202 6201
SENT 100
REPLY 100 172.16.80.7 41000
SENT 101
REPLY 101 172.16.80.7 41000
SENT 102
REPLY 102 172.16.80.7 41000
SENT 103
REPLY 103 172.16.80.7 41000
UDP
# Sequence 103 is a realistic reply after the no-target CLI says "triggered"
# but before the owner poll sees landing. It must be in the checkpoint; only
# later sends can prove survival.
cat >"$UDP_PROBE_SURVIVED" <<'UDP'
BOOT 0123456789abcdef0123456789abcdef
SOCKET 10.33.0.5 39000 172.16.80.202 6201
SENT 100
REPLY 100 172.16.80.7 41000
SENT 101
REPLY 101 172.16.80.7 41000
SENT 102
REPLY 102 172.16.80.7 41000
SENT 103
REPLY 103 172.16.80.7 41000
SENT 104
REPLY 104 172.16.80.7 41000
SENT 105
REPLY 105 172.16.80.7 41000
UDP
assert_helper_status 0 ha_udp_probe_survival_verdict \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_SURVIVED" 71 71
assert_contains "$(<"${OUT}")" 'SURVIVED: firewall Session ID 71 persisted; sequence advanced 103->105' \
	'UDP survived fixture proves post-landing sequence and stable firewall session identity'
assert_contains "$(<"${OUT}")" 'lost=0 reordered=0' 'UDP survived fixture counts post-landing replies'
assert_helper_status 2 ha_udp_probe_survival_verdict \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_SURVIVED" "" 71
assert_contains "$(<"${ERR}")" 'no matching firewall session in the synced pre-move baseline' \
	'missing synced standby session identity is per-cell VOID'
cat >"$UDP_PROBE_LOST" <<'UDP'
BOOT 0123456789abcdef0123456789abcdef
SOCKET 10.33.0.5 39000 172.16.80.202 6201
SENT 100
REPLY 100 172.16.80.7 41000
SENT 101
REPLY 101 172.16.80.7 41000
SENT 102
REPLY 102 172.16.80.7 41000
SENT 103
REPLY 103 172.16.80.7 41000
SENT 104
SENT 105
SENT 106
UDP
assert_helper_status 1 ha_udp_probe_survival_verdict \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_LOST" 71 71
assert_contains "$(<"${ERR}")" 'UDP probe LOST: confirmed 3 post-move datagrams (seq 104..106) but received no replies' \
	'a reply after CLI return but before owner landing cannot satisfy the post-landing window'
cat >"$UDP_PROBE_RECREATED" <<'UDP'
BOOT 0123456789abcdef0123456789abcdef
SOCKET 10.33.0.5 39000 172.16.80.202 6201
SENT 100
REPLY 100 172.16.80.7 41000
SENT 101
REPLY 101 172.16.80.7 41000
SENT 102
REPLY 102 172.16.80.7 41000
SENT 103
REPLY 103 172.16.80.7 41000
SENT 104
REPLY 104 172.16.80.7 41000
SENT 105
REPLY 105 172.16.80.7 41000
UDP
assert_helper_status 1 ha_udp_probe_survival_verdict \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_RECREATED" 71 84
assert_contains "$(<"${ERR}")" 'RECREATED: firewall Session ID changed 71->84' \
	'recreated fixture is caught despite the same client socket and preserved translated tuple'
# The real CLI writes the local node header before its rows. Ignore that first
# header and stop before the peer block to select the local flow's stable ID.
UDP_PROBE_SESSIONS="${RG1_DIR}/udp-sessions.txt"
cat >"$UDP_PROBE_SESSIONS" <<'CLI'
node0:
--------------------------------------------------------------------------
Session ID: 71, Policy name: allow/1, Timeout: 30, Origin: USERSPACE, Session State: Unknown
  In: 10.33.0.5/39000 --> 172.16.80.202/6201;udp, Conn Tag: 0x0, If: ge-0/0/1.80

node1:
--------------------------------------------------------------------------
Session ID: 84, Policy name: allow/1, Timeout: 30, Origin: USERSPACE, Session State: Unknown
  In: 10.33.0.5/39000 --> 172.16.80.202/6201;udp, Conn Tag: 0x0, If: ge-0/0/1.80
CLI
assert_helper_status 0 python3 "${ROOT}/test/incus/udp_session_probe.py" session-id \
	"$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_SESSIONS"
assert_contains "$(<"${OUT}")" '71' 'session-id parser selects the local header row, not the peer copy'
# #19038: the remote `cli` answers a bare `show security flow session` with at
# most 100 rows per node, in BPF hash order (cmd/cli/show_flow.go Limit: 100;
# pkg/grpcapi getSessionsLegacy), while Total still counts every match. The
# stub models that over a 151-session table, with the probe at row 121 on the
# queried node and at row 5 on the peer. ha_udp_probe_session_id must name the
# probe's tuple and an explicit limit. Before the fix the bare query showed
# rows 1-100 only, and the helper printed NONE: "UDP flow was not present on
# synced standby".
UDP_PROBE_CAP_QUERIES="${RG1_DIR}/udp-cap-queries.txt"
UDP_PROBE_CAP_CLI="${RG1_DIR}/udp-cap-cli.py"
cat >"$UDP_PROBE_CAP_CLI" <<'PY'
import ipaddress
import sys

PROBE = ("10.33.0.5", 39000, "172.16.80.202", 6201, "udp")


def table(probe_row):
    rows = []
    for k in range(150):
        if k % 10 == 0:  # earlier probe sockets: same client/target/port
            rows.append((1000 + k, "10.33.0.5", 30000 + k, "172.16.80.202", 6201, "udp"))
        else:
            rows.append((1000 + k, f"10.33.0.{10 + k % 200}", 40000 + k, "172.16.80.202", 5211, "tcp"))
    rows.insert(probe_row, (71,) + PROBE)
    return rows


words = sys.argv[1].split()
if words[:4] != ["show", "security", "flow", "session"]:
    sys.exit(f"error: unexpected command {sys.argv[1]!r}")
limit, preds, args = 100, [], words[4:]
if len(args) % 2:
    sys.exit(f'error: missing value for "{args[-1]}"')
for key, val in zip(args[::2], args[1::2]):
    if key == "limit":
        limit = int(val)
    elif key in ("source-prefix", "destination-prefix"):
        net, col = ipaddress.ip_network(val if "/" in val else val + "/32"), 1 if key[0] == "s" else 3
        preds.append(lambda r, net=net, col=col: ipaddress.ip_address(r[col]) in net)
    elif key in ("source-port", "destination-port"):
        port, col = int(val), 2 if key[0] == "s" else 4
        preds.append(lambda r, port=port, col=col: r[col] == port)
    elif key == "protocol":
        preds.append(lambda r, proto=val.lower(): r[5] == proto)
    else:
        sys.exit(f'error: unknown session filter "{key}"')
for node, probe_row in ((0, 120), (1, 4)):  # queried node first, then its peer
    matched = [r for r in table(probe_row) if all(pred(r) for pred in preds)]
    print(f"node{node}:\n" + "-" * 74)
    for sid, src, sport, dst, dport, proto in matched[:limit]:
        print(f"Session ID: {sid}, Policy name: allow/1, HA State: Backup, Timeout: 60, "
              "Session State: Unknown (validity not tracked)")
        print(f"  In: {src}/{sport} --> {dst}/{dport};{proto}, Conn Tag: 0x0, If: reth1.0, Zone: trust,")
        print(f"  Out: {dst}/{dport} --> 172.16.80.7/{sport};{proto}, Conn Tag: 0x0, If: reth0.80, Zone: untrust,")
        print()
    print(f"Total sessions: {len(matched)}")
    if node == 0:
        print()
PY
: >"$UDP_PROBE_CAP_QUERIES"
if ! (
	incus() { # incus exec <node> -- cli -c <command>
		[[ "$#" -eq 6 && "$1" == exec && "$3" == -- && "$4" == cli && "$5" == -c ]] || return 1
		printf '%s\t%s\n' "$2" "$6" >>"$UDP_PROBE_CAP_QUERIES"
		python3 "$UDP_PROBE_CAP_CLI" "$6"
	}
	ha_udp_probe_session_id loss:xpf-userspace-fw0 "$UDP_PROBE_CHECKPOINT" "${RG1_DIR}/udp-cap-capture.txt"
) >"${OUT}" 2>"${ERR}"; then
	fail_test "#19038 capped listing: ha_udp_probe_session_id failed: stdout=$(<"${OUT}") stderr=$(<"${ERR}")"
fi
assert_eq "$(<"${OUT}")" '71' '#19038 ha_udp_probe_session_id finds the probe beyond row 100 of the bare listing'
assert_eq "$(<"$UDP_PROBE_CAP_QUERIES")" \
	"$(printf 'loss:xpf-userspace-fw0\tshow security flow session source-prefix 10.33.0.5/32 source-port 39000 destination-prefix 172.16.80.202/32 destination-port 6201 protocol udp limit 10000')" \
	'#19038 ha_udp_probe_session_id queries the probe tuple with an explicit limit'
# The bare listing the old helper read: 100 rows, Total 151, probe absent. The
# parser must call that unreadable (exit 2), not absent (NONE, exit 0).
python3 "$UDP_PROBE_CAP_CLI" 'show security flow session' >"${RG1_DIR}/udp-cap-bare.txt"
assert_contains "$(<"${RG1_DIR}/udp-cap-bare.txt")" 'Total sessions: 151' '#19038 bare listing model counts every session'
assert_helper_status 2 python3 "${ROOT}/test/incus/udp_session_probe.py" session-id \
	"$UDP_PROBE_CHECKPOINT" "${RG1_DIR}/udp-cap-bare.txt"
assert_contains "$(<"${ERR}")" "shows 100 rows but reports 'Total sessions: 151'" \
	'#19038 a truncated local listing cannot prove the probe flow absent'
# #19038 (R18 F1): Group 1c's VOID reason must carry the session query's
# cause, not only a fixed "query failed". Run the actual
# ha_rg1_udp_before_move and ha_rg1_udp_finish from test-failover.sh, with a
# CLI stub that answers every query with the bare 100-row listing (as a
# filter-dropping CLI would), and require the reason to name the truncation.
UDP_REASON_FNS="${RG1_DIR}/udp-reason-fns.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "$UDP_REASON_FNS" <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
blocks = []
for name in ("ha_rg1_udp_before_move", "ha_rg1_udp_finish"):
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    if not match:
        raise SystemExit(f"cannot extract {name} for the #19038 reason cell")
    blocks.append(match.group(0))
pathlib.Path(sys.argv[2]).write_text("".join(blocks), encoding="utf-8")
PY
for UDP_REASON_STEP in before finish; do
	(
		incus() { # incus exec <node> -- cli -c <query>: the bare capped listing, whatever the query
			[[ "$#" -eq 6 && "$1" == exec && "$3" == -- && "$4" == cli && "$5" == -c ]] || return 1
			python3 "$UDP_PROBE_CAP_CLI" 'show security flow session'
		}
		ha_udp_probe_snapshot() { cp "$UDP_PROBE_CHECKPOINT" "$3"; }
		ha_udp_probe_stop() { :; }
		# shellcheck source=/dev/null
		source "$UDP_REASON_FNS"
		FW0=loss:xpf-userspace-fw0
		CLUSTER_LAN_HOST=loss:cluster-userspace-host
		RG1_UDP_REMOTE_DIR=/tmp/r-soak-selftest.udp
		HA_CAPTURE_DIR="${RG1_DIR}/udp-reason-${UDP_REASON_STEP}"
		mkdir -p "$HA_CAPTURE_DIR"
		RG1_UDP_STARTED=true
		RG1_UDP_READY=true
		RG1_UDP_REASON=
		RG1_UDP_SESSION_PROBE="${HA_CAPTURE_DIR}/probe.log"
		RG1_UDP_BEFORE="${HA_CAPTURE_DIR}/before.log"
		RG1_UDP_AFTER="${HA_CAPTURE_DIR}/after.log"
		if [[ "$UDP_REASON_STEP" == before ]]; then
			if ha_rg1_udp_before_move; then step_rc=0; else step_rc=$?; fi
		else
			if ha_rg1_udp_finish; then step_rc=0; else step_rc=$?; fi
		fi
		printf 'rc=%s ready=%s reason=%s\n' "$step_rc" "$RG1_UDP_READY" "$RG1_UDP_REASON"
	) >"${OUT}" 2>"${ERR}" || fail_test "#19038 ${UDP_REASON_STEP} reason cell did not run: $(<"${ERR}")"
	case "$UDP_REASON_STEP" in
	before) UDP_REASON_WANT="rc=2 ready=false reason=pre-move UDP Session ID query on standby/fw0 failed: " ;;
	finish) UDP_REASON_WANT="rc=1 ready=false reason=final post-window UDP Session ID query on primary/fw0 failed: " ;;
	esac
	assert_contains "$(<"${OUT}")" "$UDP_REASON_WANT" "#19038 ${UDP_REASON_STEP}: Group 1c VOID prefix"
	assert_contains "$(<"${OUT}")" "shows 100 rows but reports 'Total sessions: 151'" \
		"#19038 ${UDP_REASON_STEP}: Group 1c VOID reason names the truncated listing"
done
UDP_PROBE_RESET="${RG1_DIR}/udp-reset.log"
cat >"$UDP_PROBE_RESET" <<'UDP'
BOOT fedcba9876543210fedcba9876543210
SOCKET 10.33.0.5 39000 172.16.80.202 6201
SENT 0
REPLY 0 172.16.80.7 41000
UDP
assert_helper_status 0 python3 "${ROOT}/test/incus/udp_session_probe.py" same-client \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT"
assert_contains "$(<"${OUT}")" 'client identity persisted' 'same-client accepts adjacent snapshots of one sender'
assert_helper_status 2 python3 "${ROOT}/test/incus/udp_session_probe.py" same-client \
	"$UDP_PROBE_PRE" "$UDP_PROBE_RESET"
assert_contains "$(<"${ERR}")" 'boot nonce changed' 'same-client refuses a restarted probe sender'
assert_helper_status 2 ha_udp_probe_survival_verdict \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_RESET" 71 71
assert_contains "$(<"${ERR}")" 'sender restarted (boot nonce' \
	'a sender restart without firewall session change is VOID'
assert_helper_status 2 ha_udp_probe_survival_verdict \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_RESET" 71 84
assert_contains "$(<"${ERR}")" 'sender restarted (boot nonce' \
	'changed Session ID cannot override a restarted sender'
UDP_PROBE_EMPTY="${RG1_DIR}/udp-empty-baseline.log"
cat >"$UDP_PROBE_EMPTY" <<'UDP'
BOOT 0123456789abcdef0123456789abcdef
SOCKET 10.33.0.5 39000 172.16.80.202 6201
SENT 100
UDP
assert_helper_status 2 ha_udp_probe_survival_verdict \
	"$UDP_PROBE_EMPTY" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_RECREATED" 71 84
assert_contains "$(<"${ERR}")" 'no pre-move sent-and-answered baseline' \
	'changed Session ID cannot override a missing pre-move reply baseline'
UDP_PROBE_SENDERR="${RG1_DIR}/udp-senderr.log"
cat "$UDP_PROBE_CHECKPOINT" >"$UDP_PROBE_SENDERR"
printf 'SENDERR 104\n' >>"${UDP_PROBE_SENDERR}"
assert_helper_status 2 ha_udp_probe_survival_verdict \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_SENDERR" 71 71
assert_contains "$(<"${ERR}")" 'made no confirmed sends after the transition checkpoint' \
	'a failed UDP send is not counted as post-landing traffic'
# Fail-on-revert: removing the firewall Session ID comparison makes the
# same-tuple recreated fixture PASS, so this exact assertion kills the revert.
UDP_PROBE_SESSION_MUTANT="${RG1_DIR}/udp-session-probe-session-id-reverted.py"
python3 - "${ROOT}/test/incus/udp_session_probe.py" "$UDP_PROBE_SESSION_MUTANT" <<'PY'
import pathlib
import sys

source, output = map(pathlib.Path, sys.argv[1:])
text = source.read_text(encoding="utf-8")
anchor = "if after_session_id and before_session_id != after_session_id:"
if text.count(anchor) != 1:
    raise SystemExit(f"UDP Session ID mutant anchor count is {text.count(anchor)}, want 1")
output.write_text(text.replace(anchor, "if False:"), encoding="utf-8")
PY
if ( assert_helper_status 1 python3 "$UDP_PROBE_SESSION_MUTANT" classify \
	"$UDP_PROBE_PRE" "$UDP_PROBE_CHECKPOINT" "$UDP_PROBE_RECREATED" \
	--before-session-id 71 --after-session-id 84 ) >"${OUT}" 2>"${ERR}"; then
	fail_test 'same-tuple recreated fixture did not fail its survived assertion under Session ID comparison revert'
fi
assert_contains "$(<"${ERR}")" 'expected 1, got 0' 'recreated fixture kills the Session ID comparison revert'

printf 'Group 1d host-inbound denies and xpfd identity guard (#18681)\n'
# #18681: Group 1d judges paired `Host-inbound denies` (phase-pre -> phase-post)
# against MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA (default 16), guarded by xpfd's
# own systemd identity (`MainPID`, `ExecMainStartTimestamp`, `InvocationID`).
write_ha_flowstats() {
	# <path> <phase> <node> <denies|'-'> [xpfd_pid] [xpfd_start] [xpfd_inv] [helper_pid] [extra_line]
	local path="$1" phase="$2" node="$3" denies="$4"
	local xpid="${5:-1001}" xstart="${6:-Wed 2026-12-09 07:00:00 UTC}" xinv="${7:-inv000000000000000000000000000001}"
	local hpid="${8:--}" extra="${9:-}"
	{
		printf 'HA capture identity: slice=manual-rg1-failback phase=%s node=%s rg=1\n' "$phase" "$node"
		printf 'Flow statistics:\n  Screen drops:                  7\n'
		[[ "$denies" == '-' ]] || printf '  Host-inbound denies:           %s\n' "$denies"
		[[ -z "$extra" ]] || printf '%s\n' "$extra"
		[[ "$hpid" == '-' ]] || printf '  PID:                       %s\n' "$hpid"
		[[ "$xpid" == '-' ]] || printf 'XPFD MainPID: %s\n' "$xpid"
		[[ "$xstart" == '-' ]] || printf 'XPFD ExecMainStartTimestamp: %s\n' "$xstart"
		[[ "$xinv" == '-' ]] || printf 'XPFD InvocationID: %s\n' "$xinv"
	} >"$path"
}
FS_PRE0="${RG1_DIR}/fs-pre-node0.flowstats"; FS_PRE1="${RG1_DIR}/fs-pre-node1.flowstats"
FS_POST0="${RG1_DIR}/fs-post-node0.flowstats"; FS_POST1="${RG1_DIR}/fs-post-node1.flowstats"
fs_row() {
	# <n0-delta|'-'|'x'|'u'> <n1-delta|'-'|'x'|'u'> [n0-post-xpid] [n0-post-xstart] [n0-post-xinv] [n0-post-hpid] [n0-post-extra]
	local b0="${FS_B0_BASE:-10}" b1="${FS_B1_BASE:-4}" v0 v1
	case "$1" in -) v0='-' ;; x) v0='n/a' ;; u) v0='unavailable' ;; *) v0="$((b0 + $1))" ;; esac
	case "$2" in -) v1='-' ;; x) v1='n/a' ;; u) v1='unavailable' ;; *) v1="$((b1 + $2))" ;; esac
	write_ha_flowstats "$FS_PRE0" phase-pre node0 "$b0" \
		1001 'Wed 2026-12-09 07:00:00 UTC' 'inv000000000000000000000000000001' 111
	write_ha_flowstats "$FS_PRE1" phase-pre node1 "$b1" \
		2001 'Wed 2026-12-09 07:00:00 UTC' 'inv000000000000000000000000000002' 222
	write_ha_flowstats "$FS_POST0" phase-post node0 "$v0" \
		"${3:-1001}" "${4:-Wed 2026-12-09 07:00:00 UTC}" "${5:-inv000000000000000000000000000001}" "${6:-111}" "${7:-}"
	write_ha_flowstats "$FS_POST1" phase-post node1 "$v1" \
		2001 'Wed 2026-12-09 07:00:00 UTC' 'inv000000000000000000000000000002' 222
}
g1d_verdict() {
	ha_pair_xpfd_counter_budget_verdict "${G1D_LIMIT:-16}" 'Host-inbound denies' \
		manual-rg1-failback 1 phase-pre phase-post \
		"$FS_PRE0" "$FS_PRE1" "$FS_POST0" "$FS_POST1"
}

# ha_write_flowstats_snapshot: valid bracketed capture and fail-closed rejections.
FS_WRITTEN="${RG1_DIR}/fs-written.flowstats"
RAW_VALID="$(printf 'Flow statistics:\n  Host-inbound denies:           0\n---XPFD-IDENTITY---\nMainPID=1423\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=0123456789abcdef0123456789abcdef\n')"
assert_helper_status 0 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 "$RAW_VALID"
assert_contains "$(<"$FS_WRITTEN")" 'HA capture identity: slice=manual-rg1-failback phase=phase-pre node=node0 rg=1' 'flowstats writer emits provenance header'
assert_contains "$(<"$FS_WRITTEN")" 'XPFD MainPID: 1423' 'flowstats writer emits XPFD MainPID'
assert_contains "$(<"$FS_WRITTEN")" 'XPFD ExecMainStartTimestamp: Wed 2026-12-09 07:00:00 UTC' 'flowstats writer emits XPFD start timestamp'
assert_contains "$(<"$FS_WRITTEN")" 'XPFD InvocationID: 0123456789abcdef0123456789abcdef' 'flowstats writer emits XPFD InvocationID'
# Missing separator, duplicate separator, empty body, spoofed XPFD line, incomplete warning, MainPID=0, empty start/inv, extra key -> VOID.
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf 'Flow statistics:\n  Host-inbound denies: 0\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf 'Flow statistics:\n---XPFD-IDENTITY---\n---XPFD-IDENTITY---\nMainPID=1\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=abc\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf '\n---XPFD-IDENTITY---\nMainPID=1\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=abc\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf 'Flow statistics:\nXPFD MainPID: 1\n---XPFD-IDENTITY---\nMainPID=1\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=abc\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf 'Flow statistics:\n  Host-inbound denies: 0\nwarning: global counter read failed (statistics may be incomplete): boom\n---XPFD-IDENTITY---\nMainPID=1\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=abc\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf 'Flow statistics:\n  Host-inbound denies: 0\n---XPFD-IDENTITY---\nMainPID=0\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=abc\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf 'Flow statistics:\n  Host-inbound denies: 0\n---XPFD-IDENTITY---\nMainPID=1423\nExecMainStartTimestamp=\nInvocationID=abc\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf 'Flow statistics:\n  Host-inbound denies: 0\n---XPFD-IDENTITY---\nMainPID=1423\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN" manual-rg1-failback phase-pre node0 1 \
	"$(printf 'Flow statistics:\n  Host-inbound denies: 0\n---XPFD-IDENTITY---\nMainPID=1423\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=abc\nExtra=1\n')"
assert_helper_status 2 ha_write_flowstats_snapshot "$FS_WRITTEN"

# Row D-A: master-like 0/0 (37/37 post-#19214 master population). PASS with per-node diagnostic.
fs_row 0 0
assert_helper_status 0 g1d_verdict
assert_contains "$(<"${OUT}")" 'node0=0 node1=0 (total 0)' 'group 1d row D-A diagnostic stdout'
# Row D-B: exact boundary at 16 (10+6=16 PASS, 10+7=17 FAIL).
fs_row 10 6
assert_helper_status 0 g1d_verdict
assert_contains "$(<"${OUT}")" 'node0=10 node1=6 (total 16)' 'group 1d row D-B boundary PASS detail'
fs_row 10 7
assert_helper_status 1 g1d_verdict
assert_contains "$(<"${ERR}")" 'Host-inbound denies paired delta 17 (node0=10 node1=7) exceeds limit 16' 'group 1d row D-B boundary FAIL detail'
# Row D-C: single-node bursts count on both node0 and node1 (e.g. #19214-scale 26/0 or SNAT-loss LocalDelivery burst).
fs_row 26 0
assert_helper_status 1 g1d_verdict
assert_contains "$(<"${ERR}")" 'Host-inbound denies paired delta 26 (node0=26 node1=0) exceeds limit 16' 'group 1d row D-C node0 FAIL detail'
fs_row 0 17
assert_helper_status 1 g1d_verdict
assert_contains "$(<"${ERR}")" 'Host-inbound denies paired delta 17 (node0=0 node1=17) exceeds limit 16' 'group 1d row D-C node1 FAIL detail'
# Row D-D: leading-zero base-10 limit (016) and malformed limit (bogus).
fs_row 10 6
G1D_LIMIT=016 assert_helper_status 0 g1d_verdict
fs_row 10 7
G1D_LIMIT=016 assert_helper_status 1 g1d_verdict
G1D_LIMIT=bogus assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" 'Host-inbound denies counter limit is malformed: bogus' 'group 1d row D-D malformed limit detail'
# Row D-E: helper restart (PID 111 -> 999) with UNCHANGED xpfd identity PASSes
# because GlobalCtrHostInboundDeny is xpfd's mirror and safeDelta absorbs helper resets.
fs_row 2 1 1001 'Wed 2026-12-09 07:00:00 UTC' 'inv000000000000000000000000000001' 999
assert_helper_status 0 g1d_verdict
assert_contains "$(<"${OUT}")" 'node0=2 node1=1 (total 3)' 'group 1d row D-E helper restart does not VOID xpfd mirror'
# Row D-F: xpfd MainPID changed (1001 -> 9001). VOID.
fs_row 0 0 9001
assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" 'node0: xpfd restarted inside the window (MainPID 1001 -> 9001)' 'group 1d row D-F xpfd MainPID mismatch'
# Row D-G: xpfd ExecMainStartTimestamp changed (recycled MainPID 1001). VOID.
fs_row 0 0 1001 'Wed 2026-12-09 07:00:05 UTC'
assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" 'node0: xpfd restarted inside the window (ExecMainStartTimestamp' 'group 1d row D-G xpfd start timestamp mismatch'
# Row D-H: xpfd InvocationID changed (same PID, same second timestamp). VOID.
fs_row 0 0 1001 'Wed 2026-12-09 07:00:00 UTC' 'inv999999999999999999999999999999'
assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" 'node0: xpfd restarted inside the window (InvocationID' 'group 1d row D-H xpfd InvocationID mismatch'
# Row D-I: missing xpfd identity on post only -> VOID; missing on BOTH pre and post -> VOID (fail-closed!).
fs_row 0 0 - - -
assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" "'XPFD MainPID' missing" 'group 1d row D-I one-sided missing xpfd identity'
write_ha_flowstats "$FS_PRE0" phase-pre node0 10 - - -
write_ha_flowstats "$FS_POST0" phase-post node0 10 - - -
assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" "'XPFD MainPID' missing" 'group 1d row D-I both-sided missing xpfd identity is fail-closed VOID'
# Row D-J: XPFD MainPID=0 or duplicated XPFD MainPID -> VOID.
fs_row 0 0 0
assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" "invalid XPFD MainPID '0'" 'group 1d row D-J MainPID=0 VOID'
fs_row 0 0 1001 'Wed 2026-12-09 07:00:00 UTC' 'inv000000000000000000000000000001' 111 'XPFD MainPID: 1001'
assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" "'XPFD MainPID' ambiguous" 'group 1d row D-J duplicate MainPID VOID'
# Row D-K: missing / malformed / unavailable / rewound counter and incomplete warning -> VOID.
FS_B0_BASE=0 fs_row - 0
assert_helper_status 2 g1d_verdict
FS_B0_BASE=0 fs_row x 0
assert_helper_status 2 g1d_verdict
FS_B0_BASE=0 fs_row u 0
assert_helper_status 2 g1d_verdict
fs_row -2 0
assert_helper_status 2 g1d_verdict
fs_row 0 0 1001 'Wed 2026-12-09 07:00:00 UTC' 'inv000000000000000000000000000001' 111 \
	'warning: global counter read failed (statistics may be incomplete): map read failed'
assert_helper_status 2 g1d_verdict
assert_contains "$(<"${ERR}")" 'incomplete global counter read warning' 'group 1d row D-K warning VOID'
assert_helper_status 2 ha_pair_xpfd_counter_budget_verdict 16 'Host-inbound denies' \
	manual-rg1-failback 1 phase-pre phase-post "${RG1_DIR}/absent.flowstats" "$FS_PRE1" "$FS_POST0" "$FS_POST1"
assert_helper_status 2 ha_pair_xpfd_counter_budget_verdict 16

# Behavioral check of ha_capture_rg1_flowstats_node and ha_capture_rg1_pair from
# test-failover.sh: phase-post sleeps RG1_FLOWSTATS_POLL_SETTLE_SEC before
# capturing flowstats; phase-pre/mid do not sleep; mid does not capture
# flowstats; an xpfd mid-capture restart (rc=14) removes the file and VOIDs
# Group 1d without making ha_capture_rg1_pair fail (so Groups 1a-8 stay judged).
G1D_CAP_FNS="${RG1_DIR}/g1d-capture-fns.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "$G1D_CAP_FNS" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
blocks = []
for name in ("ha_ensure_capture_dir", "ha_capture_rg1_flowstats_node", "ha_capture_rg1_pair"):
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    if not match:
        raise SystemExit(f"cannot extract {name} for #18681 behavioral test")
    blocks.append(match.group(0))
pathlib.Path(sys.argv[2]).write_text("".join(blocks), encoding="utf-8")
PY
G1D_CAP_EVENTS="${RG1_DIR}/g1d-capture-events.log"
: >"$G1D_CAP_EVENTS"
(
	HA_CAPTURE_DIR="${RG1_DIR}/g1d-cap-clean"
	# shellcheck disable=SC2034
	FW0=fw0 FW1=fw1 RG1_FLOWSTATS_POLL_SETTLE_SEC=2
	declare -A RG1_FLOWSTATS=()
	ha_capture_rg1_node() { printf 'node:%s:%s\n' "$1" "$2" >>"$G1D_CAP_EVENTS"; return 0; }
	sleep() { printf 'sleep:%s\n' "$1" >>"$G1D_CAP_EVENTS"; }
	incus() {
		printf 'flowstats:%s\n' "$2" >>"$G1D_CAP_EVENTS"
		printf 'Flow statistics:\n  Host-inbound denies:           0\n---XPFD-IDENTITY---\nMainPID=4100\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=deadbeef000000000000000000000001\n'
	}
	# shellcheck source=/dev/null
	source "$G1D_CAP_FNS"
	ha_capture_rg1_pair phase-pre
	ha_capture_rg1_pair mid
	ha_capture_rg1_pair phase-post
	ha_pair_xpfd_counter_budget_verdict 16 'Host-inbound denies' \
		manual-rg1-failback 1 phase-pre phase-post \
		"${RG1_FLOWSTATS[phase-pre:node0]}" "${RG1_FLOWSTATS[phase-pre:node1]}" \
		"${RG1_FLOWSTATS[phase-post:node0]}" "${RG1_FLOWSTATS[phase-post:node1]}"
) >"${OUT}" 2>"${ERR}" || fail_test "#18681 behavioral clean capture failed: $(<"${ERR}")"
assert_contains "$(<"${OUT}")" 'node0=0 node1=0 (total 0)' '#18681 behavioral clean capture PASSes Group 1d'
assert_eq "$(tr '\n' ',' <"$G1D_CAP_EVENTS")" \
	'node:phase-pre:node0,node:phase-pre:node1,flowstats:fw0,flowstats:fw1,node:mid:node0,node:mid:node1,node:phase-post:node0,node:phase-post:node1,sleep:2,flowstats:fw0,flowstats:fw1,' \
	'#18681 capture order: phase-post sleeps 2s after dp stats and before flowstats; mid skips flowstats'
# Simulated mid-capture xpfd restart (exit 14) on fw0 at phase-post:
# ha_capture_rg1_pair still returns 0 (Groups 1a-8 unaffected), while Group 1d VOIDs.
(
	HA_CAPTURE_DIR="${RG1_DIR}/g1d-cap-restart"
	# shellcheck disable=SC2034
	FW0=fw0 FW1=fw1 RG1_FLOWSTATS_POLL_SETTLE_SEC=2
	declare -A RG1_FLOWSTATS=()
	ha_capture_rg1_node() { return 0; }
	sleep() { :; }
	CAP_CALL_FILE="${HA_CAPTURE_DIR}/calls"
	mkdir -p "$HA_CAPTURE_DIR"
	: >"$CAP_CALL_FILE"
	incus() {
		printf 'x\n' >>"$CAP_CALL_FILE"
		local call_count
		call_count=$(wc -l <"$CAP_CALL_FILE")
		if (( call_count == 3 )); then
			return 14
		fi
		printf 'Flow statistics:\n  Host-inbound denies:           0\n---XPFD-IDENTITY---\nMainPID=4100\nExecMainStartTimestamp=Wed 2026-12-09 07:00:00 UTC\nInvocationID=deadbeef000000000000000000000001\n'
	}
	# shellcheck source=/dev/null
	source "$G1D_CAP_FNS"
	ha_capture_rg1_pair phase-pre || exit 91
	# Pre-seed a stale phase-post artifact to prove rm -f clears it on capture failure.
	printf 'stale\n' >"${HA_CAPTURE_DIR}/manual-rg1-failback-phase-post-node0-rg1.flowstats"
	ha_capture_rg1_pair phase-post || exit 92
	[[ ! -e "${RG1_FLOWSTATS[phase-post:node0]}" ]] || exit 93
	if ha_pair_xpfd_counter_budget_verdict 16 'Host-inbound denies' \
		manual-rg1-failback 1 phase-pre phase-post \
		"${RG1_FLOWSTATS[phase-pre:node0]}" "${RG1_FLOWSTATS[phase-pre:node1]}" \
		"${RG1_FLOWSTATS[phase-post:node0]}" "${RG1_FLOWSTATS[phase-post:node1]}" >/dev/null 2>&1; then
		exit 94
	else
		rc=$?
		[[ "$rc" -eq 2 ]] || exit "$rc"
	fi
) >"${OUT}" 2>"${ERR}" || fail_test "#18681 mid-capture xpfd restart test failed (rc=$?): $(<"${ERR}")"
assert_contains "$(<"${ERR}")" 'flowstats/xpfd capture failed (rc=14): phase=phase-post node=node0 rg=1' \
	'#18681 mid-capture xpfd restart preserves exact rc=14 diagnostic'

# Mutation cells: each defence above must be load-bearing. A mutant is one lib
# function's own text with one edit, sourced in a subshell over the real lib;
# the named row must FLIP.
#
# lib_fn_mutant <fn> <name> <old> <new> -> path of the mutated function text.
# It REFUSES (returns 1, reason on stderr) rather than hand back a mutant
# that could score for the wrong reason (#18694):
#   - <old> does not occur exactly once in the function. A no-op mutant
#     would score as an escape for the wrong reason.
#   - The extracted text is not the WHOLE function. The cut ends at the first
#     column-0 `}`, which a heredoc inside the function can contain (a Python
#     dict, say: #18690 hit it). A cut-short mutant fails to source, so a row
#     expecting a non-zero status would be "killed" by the breakage rather
#     than by the edit. Checked by comparing `declare -f <fn>` of the
#     extracted text with `declare -f <fn>` after sourcing the unmodified lib,
#     each in its own subshell.
#   - The edited text does not parse (`bash -n`) or no longer defines <fn>.
# Every built mutant's name is recorded in lib-fn-mutants.built, which the
# end-of-file census reconciles by name against LIB_FN_EXPECTED.
# LIB_FN_MUTANT_LIB overrides the lib (the refusal fixture below).
lib_fn_mutant() {
	local fn="$1" name="$2" old="$3" new="$4"
	local lib="${LIB_FN_MUTANT_LIB:-${ROOT}/test/incus/ha-assurance-lib.sh}"
	local orig="${TMP_DIR}/lib-fn-mutant-${name}.orig.sh" out="${TMP_DIR}/lib-fn-mutant-${name}.sh" want got
	python3 - "$lib" "$fn" "$orig" "$out" "$old" "$new" <<'PY' || return 1
import pathlib, re, sys
lib, fn, orig, out, old, new = sys.argv[1:]
text = pathlib.Path(lib).read_text(encoding="utf-8")
m = re.search(r"^" + re.escape(fn) + r"\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not m:
    print(f"lib_fn_mutant: no function {fn} in {lib}", file=sys.stderr)
    raise SystemExit(1)
body = m.group(0)
if body.count(old) != 1:
    print(f"lib_fn_mutant: the edit occurs {body.count(old)} times in {fn}, want exactly once", file=sys.stderr)
    raise SystemExit(1)
pathlib.Path(orig).write_text(body, encoding="utf-8")
pathlib.Path(out).write_text(body.replace(old, new), encoding="utf-8")
PY
	want="$(bash -c 'source "$1" >/dev/null 2>&1; declare -f "$2"' _ "$lib" "$fn" 2>/dev/null)" || want=""
	got="$(bash -c 'source "$1" >/dev/null 2>&1 && declare -f "$2"' _ "$orig" "$fn" 2>/dev/null)" || got=""
	if [[ -z "$want" || "$got" != "$want" ]]; then
		printf 'lib_fn_mutant %s: the extracted %s is not the whole function (cut short, e.g. at a column-0 } inside a heredoc)\n' \
			"$name" "$fn" >&2
		return 1
	fi
	if ! bash -n "$out" 2>/dev/null; then
		printf 'lib_fn_mutant %s: the edited %s does not parse\n' "$name" "$fn" >&2
		return 1
	fi
	if ! bash -c 'source "$1" >/dev/null 2>&1 && declare -F "$2" >/dev/null' _ "$out" "$fn"; then
		printf 'lib_fn_mutant %s: the edited text no longer defines %s\n' "$name" "$fn" >&2
		return 1
	fi
	printf '%s\n' "$name" >>"${TMP_DIR}/lib-fn-mutants.built"
	printf '%s' "$out"
}
# lib_fn_noop_control <fn> <name> <anchor> -> path of an UNEDITED mutant: the
# same extract, check and source path, with <anchor> replaced by itself.
lib_fn_noop_control() { lib_fn_mutant "$1" "$2" "$3" "$3"; }
# assert_lib_fn_control_holds <name> <fn> <anchor> <want-rc> <reason or ''> <cmd...>
# Any mutant family runs one of its rows under the no-op control and requires
# the row to hold, so a flip under a real mutant is the edit, not the path.
assert_lib_fn_control_holds() {
	local name="$1" fn="$2" anchor="$3" want="$4" needle="$5" control got
	shift 5
	control="$(lib_fn_noop_control "$fn" "control-${name}" "$anchor")" ||
		fail_test "no-op control ${name}: lib_fn_mutant refused ${fn} (see stderr)"
	# shellcheck source=/dev/null
	if ( source "$control"; "$@" ) >"${OUT}" 2>"${ERR}"; then got=0; else got=$?; fi
	[[ "$got" == "$want" ]] || fail_test "no-op control ${name}: unedited ${fn} scored ${got}, want ${want}"
	if [[ -n "$needle" ]]; then
		assert_contains "$(<"${ERR}")" "$needle" "no-op control ${name}"
	fi
}
printf '#18635 event-stream HA session-delta loss gates idle\n'
write_unit_sync_pair 22049 129488 0
write_src_side_source 22049 0 4 1
run_event_stream_loss_sample() {
	ha_session_sync_idle_sample node0 node1 "${SYNC_SRC_SIDE_SOURCE}" "${SYNC_LOSS_TARGET}" 22047 129486 4 0 1
}
assert_lib_fn_control_holds sync-event-stream-loss ha_session_sync_idle_sample \
	'if ha_u64_greater "$event_stream_lost_since" 0; then' 1 \
	'helper reports 1 HA event-stream session delta loss since wait-start baseline total=0' run_event_stream_loss_sample
sync_event_stream_loss_mutant="$(lib_fn_mutant ha_session_sync_idle_sample sync-event-stream-loss \
	'if ha_u64_greater "$event_stream_lost_since" 0; then' 'if false; then')" ||
	fail_test 'lib_fn_mutant refused the event-stream loss comparison mutant'
if ( source "$sync_event_stream_loss_mutant"; run_event_stream_loss_sample ); then
	sync_event_stream_loss_mutant_rc=0
else
	sync_event_stream_loss_mutant_rc=$?
fi
[[ "$sync_event_stream_loss_mutant_rc" == 0 ]] ||
	fail_test "event-stream loss comparison mutant scored ${sync_event_stream_loss_mutant_rc}, want idle escape 0"

# #18635: repeated cached helper measurement epochs cannot build the stable streak.
SYNC_MEASUREMENT_SEQUENCE='15/174/0/0/0/0/1,16/174/0/0/0/0/2,16/175/0/0/0/0/3,16/175/0/0/0/0/3,16/175/0/0/0/0/3,16/175/0/0/0/0/4'
LOOP_CASE_HELPERS="${LOOP_HELPERS}"
run_sync_measurement_case() {
	local out current_wait current_helpers
	if ! declare -F ha_wait_for_session_sync_idle >/dev/null; then
		source "$LOOP_CASE_HELPERS"
	fi
	current_wait="${LOOP_DIR}/current-wait-for-session-sync-idle.sh"
	current_helpers="${LOOP_DIR}/current-wait-loop-helpers.sh"
	declare -f ha_wait_for_session_sync_idle >"$current_wait"
	python3 - "$LOOP_CASE_HELPERS" "$current_wait" "$current_helpers" <<'PY'
import pathlib, re, sys
base, current, output = map(pathlib.Path, sys.argv[1:])
text = base.read_text(encoding="utf-8")
replacement = current.read_text(encoding="utf-8")
pattern = re.compile(r"^ha_wait_for_session_sync_idle\(\) \{\n.*?^\}\n", re.M | re.S)
match = pattern.search(text)
if not match:
    raise SystemExit("cannot install current failover wait function in loop fixture")
output.write_text(text[:match.start()] + replacement + text[match.end():], encoding="utf-8")
PY
	out="$(SEQ_CSV="$SYNC_MEASUREMENT_SEQUENCE" SESSION_SYNC_IDLE_TIMEOUT=6 SESSION_SYNC_IDLE_STABLE_SAMPLES=3 \
		SEQ_SOURCE="${LOOP_DIR}/seq-source-measurement.txt" SEQ_TARGET="${LOOP_DIR}/seq-target-measurement.txt" \
		SEQ_INDEX_FILE="${LOOP_DIR}/seq-index-measurement" SEQ_CALLS_FILE="${LOOP_DIR}/seq-calls-measurement" \
		SEQ_LOSS_SAMPLE_FILE="${LOOP_DIR}/seq-loss-sample-measurement" \
		SEQ_LOSS_CONFIRM_FILE="${LOOP_DIR}/seq-loss-confirm-measurement" \
		SEQ_LOSS_PROBE_FILE="${LOOP_DIR}/seq-loss-probe-measurement" \
		ARTIFACT_DIR="$LOOP_DIR" SOURCE_NODE=0 TARGET_NODE=1 FW0=fw0 FW1=fw1 SEQ_EXPORT=1 \
		bash -euo pipefail "$LOOP_RUNNER_FILE" "$LOOP_DIR/lib.sh" "$current_helpers" failover 2>&1)"
	[[ "$out" == *"PASS-MARK loop: session sync idle"* ]]
}
LIB_FN_MUTANT_LIB="$LOOP_HELPERS" assert_lib_fn_control_holds sync-helper-measurement-epoch \
	ha_wait_for_session_sync_idle \
	'if (( source_measurement_fresh == 0 || target_measurement_fresh == 0 )); then' \
	1 '' run_sync_measurement_case
sync_helper_measurement_epoch_mutant="$(LIB_FN_MUTANT_LIB="$LOOP_HELPERS" lib_fn_mutant \
	ha_wait_for_session_sync_idle sync-helper-measurement-epoch \
	'if (( source_measurement_fresh == 0 || target_measurement_fresh == 0 )); then' \
	'if (( 0 )); then')" ||
	fail_test 'lib_fn_mutant refused the helper measurement freshness mutant'
LOOP_MUTANT_HELPERS="${LOOP_DIR}/wait-loops-helper-measurement-mutant.sh"
python3 - "${LOOP_HELPERS}" "$sync_helper_measurement_epoch_mutant" "$LOOP_MUTANT_HELPERS" <<'PY'
import pathlib, re, sys
base, mutant, output = map(pathlib.Path, sys.argv[1:])
text = base.read_text(encoding="utf-8")
replacement = mutant.read_text(encoding="utf-8")
pattern = re.compile(r"^ha_wait_for_session_sync_idle\(\) \{\n.*?^\}\n", re.M | re.S)
match = pattern.search(text)
if not match:
    raise SystemExit("cannot replace failover wait function with freshness mutant")
text = text[:match.start()] + replacement + text[match.end():]
output.write_text(text, encoding="utf-8")
PY
LOOP_CASE_HELPERS="$LOOP_MUTANT_HELPERS"
if run_sync_measurement_case; then
	sync_helper_measurement_epoch_mutant_rc=0
else
	sync_helper_measurement_epoch_mutant_rc=$?
fi
[[ "$sync_helper_measurement_epoch_mutant_rc" == 0 ]] ||
	fail_test "helper measurement freshness mutant scored ${sync_helper_measurement_epoch_mutant_rc}, want cached-status idle escape 0"

printf 'lib_fn_mutant refuses extractions that could score for the wrong reason (#18694)\n'
LIB_FN_FIXTURE="${TMP_DIR}/lib-fn-mutant-fixture.sh"
cat >"$LIB_FN_FIXTURE" <<'FIXTURE'
fixture_heredoc_brace() {
	python3 - <<'PY'
values = {
    "answer": 1,
}
print(values["answer"])
PY
	return 0
}

fixture_plain() {
	local answer=1
	return "$((answer - 1))"
}

fixture_redefined() {
	return 0
}

fixture_redefined() {
	return 1
}
FIXTURE
# A mis-cut that PARSES, so only the extent check can refuse it (bash -n
# cannot): the cut takes the FIRST
# definition, but the sourced lib keeps the LAST, so a mutant of the stale
# copy would be scored against behaviour the lib never runs.
if LIB_FN_MUTANT_LIB="$LIB_FN_FIXTURE" lib_fn_mutant fixture_redefined stale \
	'return 0' 'return 2' >"${OUT}" 2>"${ERR}"; then
	fail_test 'lib_fn_mutant accepted a stale first definition of a redefined function'
fi
assert_contains "$(<"${ERR}")" 'is not the whole function' 'stale duplicate definition refused by the extent check'
# The cut stops at the dict's column-0 `}`. The anchor sits INSIDE the cut,
# so the exactly-once check passes and only the extent check can refuse it.
if LIB_FN_MUTANT_LIB="$LIB_FN_FIXTURE" lib_fn_mutant fixture_heredoc_brace truncated \
	'"answer": 1' '"answer": 2' >"${OUT}" 2>"${ERR}"; then
	fail_test 'lib_fn_mutant accepted an extraction cut short at a column-0 } inside a heredoc'
fi
assert_contains "$(<"${ERR}")" 'is not the whole function' 'truncated extraction refused by the extent check'
# An edit that breaks the syntax is refused, not scored.
if LIB_FN_MUTANT_LIB="$LIB_FN_FIXTURE" lib_fn_mutant fixture_plain unparsable \
	'return "$((answer - 1))"' 'return "$((answer - 1)"' >"${OUT}" 2>"${ERR}"; then
	fail_test 'lib_fn_mutant accepted a mutant that does not parse'
fi
assert_contains "$(<"${ERR}")" 'does not parse' 'unparsable mutant refused'
# A whole function is accepted, its mutant flips, and its no-op control holds.
LIB_FN_PLAIN="$(LIB_FN_MUTANT_LIB="$LIB_FN_FIXTURE" lib_fn_mutant fixture_plain plain 'answer - 1' 'answer')" ||
	fail_test 'lib_fn_mutant refused a whole fixture function'
# shellcheck source=/dev/null
if ( source "$LIB_FN_PLAIN"; fixture_plain ); then
	fail_test 'the fixture_plain mutant did not flip its result'
fi
# shellcheck source=/dev/null
LIB_FN_MUTANT_LIB="$LIB_FN_FIXTURE" assert_lib_fn_control_holds fixture-plain fixture_plain 'answer - 1' 0 '' \
	fixture_plain
# assert_g1_mutant_flips <name> <want-status-under-mutant> <verdict-fn> <lib-fn> <old> <new> <row...>
assert_g1_mutant_flips() {
	local name="$1" want="$2" verdict="$3" fn="$4" old="$5" new="$6" mutant got
	shift 6
	mutant="$(lib_fn_mutant "$fn" "g1-$name" "$old" "$new")" ||
		fail_test "group 1 mutant ${name}: lib_fn_mutant refused ${fn} (see stderr)"
	[[ -s "$mutant" ]] || fail_test "group 1 mutant ${name}: no mutant text"
	g1_row "$@"
	# shellcheck source=/dev/null
	if ( source "$mutant"; "$verdict" ) >/dev/null 2>&1; then got=0; else got=$?; fi
	[[ "$got" == "$want" ]] || fail_test "group 1 mutant ${name} ESCAPED: row $* scored ${got}, want ${want}"
}
# No-op controls: the guarded path leaves a PASS and a FAIL row as they are.
g1_row 20 15 0 41 39 0
assert_lib_fn_control_holds g1-pass ha_pair_counter_budget_verdict '(( total <= limit ))' 0 '' g1a_verdict
g1_row 20 15 0 81 39 40
assert_lib_fn_control_holds g1-fail ha_pair_counter_budget_verdict '(( total <= limit ))' 1 '' g1a_verdict
# Strict bound: row J at exactly 4 flips PASS -> FAIL.
assert_g1_mutant_flips strict 1 g1a_verdict ha_pair_counter_budget_verdict '(( total <= limit ))' '(( total < limit ))' 20 15 2 41 39 2
# node1 ignored: row C (40 drops on node1) flips FAIL -> PASS.
assert_g1_mutant_flips node0only 0 g1a_verdict ha_pair_counter_budget_verdict 'total=$((node0_delta + node1_delta))' 'total=$node0_delta' 20 15 0 81 39 40
# node0 ignored: row D (5 drops on node0) flips FAIL -> PASS.
assert_g1_mutant_flips node1only 0 g1a_verdict ha_pair_counter_budget_verdict 'total=$((node0_delta + node1_delta))' 'total=$node1_delta' 20 15 5 41 39 0
# 1b shares ha_pair_counter_budget_verdict with 1a, so the three mutants above
# cover its arithmetic too; its own rows K and L, and its call site (pinned
# below), cover what is specific to it.
# Missing value read as 0: row E flips VOID -> PASS.
G1_S1_BASE=0 assert_g1_mutant_flips missing 0 g1a_verdict ha_status_summary_value 'if len(matches) != 1:' 'if not matches:
    print(0)
    raise SystemExit(0)
if len(matches) != 1:' 20 15 0 41 39 -
# Malformed value read as 0: row F flips VOID -> PASS.
G1_S0_BASE=0 assert_g1_mutant_flips malformed 0 g1a_verdict ha_status_summary_value 'match = re.match(r"^(\d+)(?:\s|$)", matches[0])' 'match = re.match(r"^(\d+)(?:\s|$)", matches[0]) or re.match(r"(0)", "0")' 20 15 x 41 39 0
# Rewound counter accepted: row G flips VOID -> PASS.
assert_g1_mutant_flips rewound 0 g1a_verdict ha_nondecreasing_delta 'if post < baseline:' 'if False:' 20 15 -2 41 39 0
# PID mismatch ignored: row H flips VOID -> PASS.
assert_g1_mutant_flips pidmismatch 0 g1a_verdict ha_snapshot_same_helper_verdict 'if [[ "$before_pid" != "$after_pid" ]]; then' 'if false; then' 20 15 0 41 39 0 999
# One-sided PID line skipped: row I flips VOID -> PASS.
assert_g1_mutant_flips pidonesided 0 g1a_verdict ha_snapshot_same_helper_verdict \
	"if ! grep -Eq '^[[:space:]]*PID:' \"\$before_file\" 2>/dev/null \\
		&& ! grep" \
	"if ! grep -Eq '^[[:space:]]*PID:' \"\$before_file\" 2>/dev/null \\
		|| ! grep" 20 15 0 41 39 0 111 -
# Guard unwired from the shared delta: row H flips VOID -> PASS.
assert_g1_mutant_flips pidunwired 0 g1a_verdict ha_snapshot_counter_delta \
	'if ! ha_snapshot_same_helper_verdict "$before_file" "$after_file" "$node"; then return 2; fi' ':' 20 15 0 41 39 0 999
# Group 1d mutation cells (#18681): each defence in the xpfd-guarded counter
# budget and xpfd identity guard must flip its row when mutated.
assert_g1d_mutant_flips() {
	local name="$1" want="$2" fn="$3" old="$4" new="$5" mutant got
	shift 5
	mutant="$(lib_fn_mutant "$fn" "g1d-$name" "$old" "$new")" ||
		fail_test "group 1d mutant ${name}: lib_fn_mutant refused ${fn} (see stderr)"
	[[ -s "$mutant" ]] || fail_test "group 1d mutant ${name}: no mutant text"
	fs_row "$@"
	# shellcheck source=/dev/null
	if ( source "$mutant"; g1d_verdict ) >/dev/null 2>&1; then got=0; else got=$?; fi
	[[ "$got" == "$want" ]] || fail_test "group 1d mutant ${name} ESCAPED: row $* scored ${got}, want ${want}"
}
# No-op controls for Group 1d.
fs_row 0 0
assert_lib_fn_control_holds g1d-pass ha_pair_xpfd_counter_budget_verdict '(( total <= 10#$limit ))' 0 '' g1d_verdict
fs_row 26 0
assert_lib_fn_control_holds g1d-fail ha_pair_xpfd_counter_budget_verdict '(( total <= 10#$limit ))' 1 '' g1d_verdict
# Strict bound: boundary 10+6=16 flips PASS -> FAIL.
assert_g1d_mutant_flips strict 1 ha_pair_xpfd_counter_budget_verdict '(( total <= 10#$limit ))' '(( total < 10#$limit ))' 10 6
# node1 ignored: 0+17 flips FAIL -> PASS.
assert_g1d_mutant_flips node0only 0 ha_pair_xpfd_counter_budget_verdict 'total=$((10#$node0_delta + 10#$node1_delta))' 'total=$((10#$node0_delta))' 0 17
# node0 ignored: 26+0 flips FAIL -> PASS.
assert_g1d_mutant_flips node1only 0 ha_pair_xpfd_counter_budget_verdict 'total=$((10#$node0_delta + 10#$node1_delta))' 'total=$((10#$node1_delta))' 26 0
# xpfd MainPID mismatch ignored: row D-F flips VOID -> PASS.
assert_g1d_mutant_flips xpfdpid 0 ha_snapshot_same_xpfd_verdict 'if before["MainPID"] != after["MainPID"]:' 'if False:' 0 0 9001
# xpfd ExecMainStartTimestamp mismatch ignored: row D-G flips VOID -> PASS.
assert_g1d_mutant_flips xpfdstart 0 ha_snapshot_same_xpfd_verdict 'if before["ExecMainStartTimestamp"] != after["ExecMainStartTimestamp"]:' 'if False:' 0 0 1001 'Wed 2026-12-09 07:00:05 UTC'
# xpfd InvocationID mismatch ignored: row D-H flips VOID -> PASS.
assert_g1d_mutant_flips xpfdinv 0 ha_snapshot_same_xpfd_verdict 'if before["InvocationID"] != after["InvocationID"]:' 'if False:' 0 0 1001 'Wed 2026-12-09 07:00:00 UTC' 'inv999999999999999999999999999999'
# xpfd guard unwired from ha_snapshot_xpfd_counter_delta: row D-F flips VOID -> PASS.
assert_g1d_mutant_flips xpfdunwired 0 ha_snapshot_xpfd_counter_delta \
	'if ! ha_snapshot_same_xpfd_verdict "$before_file" "$after_file" "$node"; then return 2; fi' ':' 0 0 9001
# incomplete global counter read warning ignored: row D-K warning flips VOID -> PASS.
assert_g1d_mutant_flips warning 0 ha_snapshot_same_xpfd_verdict \
	'if "warning: global counter read failed" in line:' 'if False:' \
	0 0 1001 'Wed 2026-12-09 07:00:00 UTC' 'inv000000000000000000000000000001' 111 \
	'warning: global counter read failed (statistics may be incomplete): map read failed'
# Fail-closed absence guard mutated to allow missing xpfd identity on both sides:
# both-missing row flips VOID -> PASS.
G1D_ABSENT_MUTANT="$(lib_fn_mutant ha_snapshot_same_xpfd_verdict g1d-xpfdabsent \
	'before = read_xpfd_identity(before_path)
after = read_xpfd_identity(after_path)' \
	'if not any("XPFD MainPID:" in pathlib.Path(p).read_text(encoding="utf-8") for p in (before_path, after_path)):
    raise SystemExit(0)
before = read_xpfd_identity(before_path)
after = read_xpfd_identity(after_path)')" || fail_test 'group 1d mutant xpfdabsent: lib_fn_mutant refused ha_snapshot_same_xpfd_verdict'
fs_row 0 0
write_ha_flowstats "$FS_PRE0" phase-pre node0 10 - - -
write_ha_flowstats "$FS_POST0" phase-post node0 10 - - -
# shellcheck source=/dev/null
if ( source "$G1D_ABSENT_MUTANT"; g1d_verdict ) >/dev/null 2>&1; then g1d_absent_rc=0; else g1d_absent_rc=$?; fi
[[ "$g1d_absent_rc" == 0 ]] || fail_test "group 1d mutant xpfdabsent ESCAPED: both-missing row scored ${g1d_absent_rc}, want 0"
# The consumer emits all four judged checks (1a/1b/1c/1d) with their own
# evidence and budgets, keeps the UDP probe fail-closed on unusable evidence,
# removes the retired #18681 report-only marker, and refuses the retired knob
# (a call-site revert must fail this source-level pin).
python3 - "${ROOT}/test/incus/test-failover.sh" <<'PY' || fail_test 'test-failover.sh Group 1a/1b/1c/1d are not wired as judged checks'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
body = re.search(r"^ha_rg1_evaluate\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not body:
    raise SystemExit(1)
b = body.group(0)
a = re.findall(r'ha_emit_verdict "RG1 Group 1a [^"]*"\s*\\\n\s*ha_pair_counter_budget_verdict "\$MAX_FAILOVER_SESSION_MISS_DROP_DELTA" "Screen drops"', b)
f = re.findall(r'ha_emit_verdict "RG1 Group 1b [^"]*"\s*\\\n\s*ha_pair_counter_budget_verdict "\$MAX_FAILOVER_RAW_SESSION_MISS_FLOOR" "Session misses"', b)
udp = re.findall(r'ha_emit_diagnostic_verdict "RG1 Group 1c [^"]*"\s*\\\n\s*ha_udp_probe_survival_verdict "\$RG1_UDP_BEFORE" "\$RG1_UDP_AFTER_LANDING" "\$RG1_UDP_AFTER" \\\n\s*"\$RG1_UDP_SESSION_BEFORE" "\$RG1_UDP_SESSION_AFTER"', b)
hid = re.findall(r'ha_emit_diagnostic_verdict "RG1 Group 1d [^"]*"\s*\\\n\s*ha_pair_xpfd_counter_budget_verdict "\$MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA" "Host-inbound denies"', b)
if len(a) != 1 or len(f) != 1 or len(udp) != 1 or len(hid) != 1:
    raise SystemExit(1)
if 'MAX_FAILOVER_SESSION_MISS_DELTA+x' not in text:
    raise SystemExit(1)
if not re.search(r'^MAX_FAILOVER_SESSION_MISS_DROP_DELTA="\$\{MAX_FAILOVER_SESSION_MISS_DROP_DELTA:-4\}"$', text, re.M):
    raise SystemExit(1)
if not re.search(r'^MAX_FAILOVER_RAW_SESSION_MISS_FLOOR="\$\{MAX_FAILOVER_RAW_SESSION_MISS_FLOOR:-256\}"$', text, re.M):
    raise SystemExit(1)
if not re.search(r'^MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA="\$\{MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA:-16\}"$', text, re.M):
    raise SystemExit(1)
if not re.search(r'^RG1_FLOWSTATS_POLL_SETTLE_SEC="\$\{RG1_FLOWSTATS_POLL_SETTLE_SEC:-2\}"$', text, re.M):
    raise SystemExit(1)
if not re.search(r'^IPERF_DURATION_MIN=\$\(\(.*RG1_FLOWSTATS_POLL_SETTLE_SEC', text, re.M):
    raise SystemExit(1)
if ('Expires' + '-when: #18681') in text or 'report-only host-inbound denies' in text:
    raise SystemExit(1)
if 'ha_flowstats_append_helper_pid' in text or 'ha_host_inbound_denies_report' in text:
    raise SystemExit(1)
voids = re.search(r"^ha_rg1_mark_groups_void\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not voids or 'void "RG1 Group 1d host-inbound denies: ${reason}"' not in voids.group(0):
    raise SystemExit(1)
run = re.search(r"^ha_run_rg1_failback_slice\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not run or "ha_rg1_udp_begin" not in run.group(0) or "ha_rg1_udp_finish" not in run.group(0):
    raise SystemExit(1)
move_body = run.group(0)
request = move_body.find('request_output=$(incus exec "$FW1"')
landing_checkpoint = move_body.find("ha_rg1_udp_after_landing")
owner_poll = move_body.find('ha_wait_rg1_owner node0')
if ("ha_rg1_udp_before_move" not in move_body or min(request, landing_checkpoint, owner_poll) < 0
        or not request < owner_poll < landing_checkpoint):
    raise SystemExit(1)
owner_success = re.search(r'if ha_wait_rg1_owner node0 .+?; then\n(.*?)^\telse', move_body, re.M | re.S)
if not owner_success or "ha_rg1_udp_after_landing" not in owner_success.group(1):
    raise SystemExit(1)
finish = re.search(r"^ha_rg1_udp_finish\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not finish:
    raise SystemExit(1)
finish_body = finish.group(0)
final_snapshot = finish_body.find('ha_udp_probe_snapshot "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" "$RG1_UDP_AFTER"')
final_session = finish_body.find('ha_udp_probe_session_id "$FW0" "$RG1_UDP_AFTER"')
if min(final_snapshot, final_session) < 0 or not final_snapshot < final_session:
    raise SystemExit(1)
checkpoint = re.search(r"^ha_rg1_udp_before_move\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not checkpoint or "ha_udp_probe_session_id" not in checkpoint.group(0):
    raise SystemExit(1)
checkpoint_body = checkpoint.group(0)
first_snapshot = checkpoint_body.find('ha_udp_probe_snapshot "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" "$RG1_UDP_SESSION_PROBE"')
session_query = checkpoint_body.find("ha_udp_probe_session_id")
pre_cli_snapshot = checkpoint_body.find('ha_udp_probe_snapshot "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" "$RG1_UDP_BEFORE"')
if (min(first_snapshot, session_query, pre_cli_snapshot) < 0
        or not first_snapshot < session_query < pre_cli_snapshot
        or "same-client" not in checkpoint_body
        or 'baseline "$RG1_UDP_BEFORE"' not in checkpoint_body):
    raise SystemExit(1)
if 'void "RG1 Group 1c UDP session continuity: ${RG1_UDP_REASON}"' not in b:
    raise SystemExit(1)
PY

printf 'Groups 5-6 exact mid-post and fabric trigger decisions\n'
WAN_PRE="${RG1_DIR}/wan-pre.interfaces"
WAN_MID="${RG1_DIR}/wan-mid.interfaces"
WAN_POST="${RG1_DIR}/wan-post.interfaces"
write_ha_interface_snapshot "$WAN_PRE" phase-pre node1 1 ge-0-0-2 10 100
write_ha_interface_snapshot "$WAN_MID" phase-mid node1 1 ge-0-0-2 10 150
write_ha_interface_snapshot "$WAN_POST" phase-post node1 1 ge-0-0-2 10 150
assert_helper_status 0 ha_snapshot_interface_budget_verdict 0 'ge-[0-9]+-0-2' tx 'standby WAN TX' \
	manual-rg1-failback 1 node1 phase-mid "$WAN_MID" phase-post "$WAN_POST"
write_ha_interface_snapshot "$WAN_POST" phase-post node1 1 ge-0-0-2 10 151
assert_helper_status 1 ha_snapshot_interface_budget_verdict 0 'ge-[0-9]+-0-2' tx 'standby WAN TX' \
	manual-rg1-failback 1 node1 phase-mid "$WAN_MID" phase-post "$WAN_POST"
assert_helper_status 2 ha_snapshot_interface_budget_verdict 0 'ge-[0-9]+-0-2' tx 'standby WAN TX' \
	manual-rg1-failback 1 node1 phase-pre "$WAN_MID" phase-post "$WAN_POST"
assert_helper_status 0 ha_fabric_activity_verdict 1 8 1 8 1
assert_helper_status 1 ha_fabric_activity_verdict 0 8 1 8 1
assert_helper_status 0 ha_fabric_activity_verdict 0 7 1 8 1
assert_helper_status 0 ha_transition_path_verdict 999 0 0 0 1000 1 32 32
assert_helper_status 0 ha_transition_path_verdict 1000 1 32 32 1000 1 32 32
for path_case in '1000 0 32 32' '1000 1 31 32' '1000 1 32 31'; do
	read -r lan fabric rx tx <<<"$path_case"
	assert_helper_status 1 ha_transition_path_verdict "$lan" "$fabric" "$rx" "$tx" 1000 1 32 32
done

rewind_failures=()
PRE_FIRST_REWIND_SHAPE_ONE=(50 110 150 200 250 300 350 450 500 600)
PRE_FIRST_REWIND_SHAPE_TWO=(50 600 600 600 600 600 600 600 600 600)
PRE_FIRST_REWIND_SHAPE_THREE=(110 500 50 150 160 170 180 190 195 600)
for rewind_case in shape-one shape-two shape-three; do
	case "$rewind_case" in
	shape-one)
		rewind_baseline=100
		rewind_expected='rewound from 100 to 50 at sample-01'
		rewind_values=("${PRE_FIRST_REWIND_SHAPE_ONE[@]}")
		;;
	shape-two)
		rewind_baseline=500
		rewind_expected='rewound from 500 to 50 at sample-01'
		rewind_values=("${PRE_FIRST_REWIND_SHAPE_TWO[@]}")
		;;
	shape-three)
		rewind_baseline=100
		rewind_expected='rewound from 500 to 50 at sample-03'
		rewind_values=("${PRE_FIRST_REWIND_SHAPE_THREE[@]}")
		;;
	esac
	rewind_pre_stats="${RG1_DIR}/${rewind_case}-phase-pre.stats"
	rewind_pre_interfaces="${RG1_DIR}/${rewind_case}-phase-pre.interfaces"
	write_ha_status_snapshot "$rewind_pre_stats" phase-pre node0 1 0 0 0 0 \
		"$rewind_baseline" "$rewind_baseline" "$rewind_baseline" "$rewind_baseline"
	write_ha_interface_snapshot "$rewind_pre_interfaces" phase-pre node0 1 ge-0-0-1 \
		"$rewind_baseline" "$rewind_baseline"
	rewind_stats=()
	rewind_interfaces=()
	for rewind_index in "${!rewind_values[@]}"; do
		rewind_sample=$(printf 'sample-%02d' "$((rewind_index + 1))")
		rewind_stats_path="${RG1_DIR}/${rewind_case}-${rewind_sample}-node0.stats"
		rewind_interfaces_path="${RG1_DIR}/${rewind_case}-${rewind_sample}-node0.interfaces"
		rewind_value="${rewind_values[$rewind_index]}"
		write_ha_status_snapshot "$rewind_stats_path" "$rewind_sample" node0 1 0 0 0 0 \
			"$rewind_value" "$rewind_value" "$rewind_value" "$rewind_value"
		write_ha_interface_snapshot "$rewind_interfaces_path" "$rewind_sample" node0 1 ge-0-0-1 \
			"$rewind_value" "$rewind_value"
		rewind_stats+=("$rewind_stats_path")
		rewind_interfaces+=("$rewind_interfaces_path")
	done
	if ha_rg1_sampled_counter_delta node0 'Kernel RX dropped' "$rewind_pre_stats" \
		"${rewind_stats[@]}" >"${OUT}" 2>"${ERR}"; then
		rewind_status=0
	else
		rewind_status=$?
	fi
	if [[ "$rewind_status" != 2 ]]; then
		rewind_failures+=("${rewind_case} counter expected rc=2, got rc=${rewind_status}, delta=$(<"${OUT}")")
	elif [[ "$(<"${ERR}")" != *"$rewind_expected"* ]]; then
		rewind_failures+=("${rewind_case} counter rc=2 without expected rewind evidence: $(<"${ERR}")")
	fi
	if ha_rg1_sampled_interface_delta node0 'ge-[0-9]+-0-1' rx "$rewind_pre_interfaces" \
		"${rewind_interfaces[@]}" >"${OUT}" 2>"${ERR}"; then
		rewind_status=0
	else
		rewind_status=$?
	fi
	if [[ "$rewind_status" != 2 ]]; then
		rewind_failures+=("${rewind_case} interface expected rc=2, got rc=${rewind_status}, delta=$(<"${OUT}")")
	elif [[ "$(<"${ERR}")" != *"$rewind_expected"* ]]; then
		rewind_failures+=("${rewind_case} interface rc=2 without expected rewind evidence: $(<"${ERR}")")
	fi
done
if (( ${#rewind_failures[@]} != 0 )); then
	fail_test "${rewind_failures[*]}"
fi
printf 'Groups 7-8 RG readiness and exact ten-sample maxima\n'
# #18686: Group 7's rows are the REAL capture test-failover took on tcp
# (run test-failover-ha-2269141, build
# userspace-forwarding-ok-20260402-bfb00432-24934-gd340b1bf46,
# `show chassis cluster data-plane statistics` on the former owner at
# phase=mid), each row changing exactly ONE line of it.
# The hand-written fixtures these replaced matched the parser rather than the
# product, which is how the verdict stayed VOID on every live run.
STANDBY_REAL_STATS="${ROOT}/test/fixtures/ha-assurance/rg1-failback-mid-node1-18686.stats"
STANDBY_REAL_STATUS="${ROOT}/test/fixtures/ha-assurance/rg1-failback-mid-node1-18686.status"
STANDBY_ID="${RG1_DIR}/standby.stats"
STANDBY_HA_GROUPS='  HA groups:                 rg0 active=true watchdog=136578; rg1 active=false watchdog=136578; rg2 active=true watchdog=136578'

# derive_standby <dst> [<old> <new>]...: the real capture with each <old>
# line-fragment replaced by <new>. Each <old> must occur exactly once, so a
# fixture that drifts fails here instead of turning a row into a no-op.
derive_standby() {
	python3 - "$STANDBY_REAL_STATS" "$@" <<'PY'
import pathlib
import sys

source, destination, *pairs = sys.argv[1:]
text = pathlib.Path(source).read_text(encoding="utf-8")
for old, new in zip(pairs[0::2], pairs[1::2]):
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"derive_standby: {old!r} occurs {count} times in {source}")
    text = text.replace(old, new, 1)
pathlib.Path(destination).write_text(text, encoding="utf-8")
PY
}

# standby_row <rc> <stderr substring or ''> <row> <file> [<phase>]
standby_row() {
	local expected="$1" needle="$2" row="$3" file="$4" phase="${5:-mid}"
	assert_helper_status "$expected" ha_rg_standby_status_verdict "$file" manual-rg1-failback "$phase" node1 1
	if [[ -n "$needle" ]]; then
		assert_contains "$(<"${ERR}")" "$needle" "Group 7 row ${row}"
	fi
}

derive_standby "$STANDBY_ID"
standby_row 0 '' 'PASS real capture (enabled, armed, rg1 inactive, 30/30 ready)' "$STANDBY_ID"

derive_standby "$STANDBY_ID" '  Enabled:                   true' '  Enabled:                   false'
standby_row 1 'Enabled is not true' 'FAIL enabled=false' "$STANDBY_ID"
derive_standby "$STANDBY_ID" '  Forwarding armed:          true' '  Forwarding armed:          false'
standby_row 1 'Forwarding armed is not true' 'FAIL armed=false' "$STANDBY_ID"
derive_standby "$STANDBY_ID" 'rg1 active=false' 'rg1 active=true'
standby_row 1 'rg1 is active' 'FAIL rg1 active' "$STANDBY_ID"
derive_standby "$STANDBY_ID" '  Ready bindings:            30/30' '  Ready bindings:            0/30'
standby_row 1 'no ready bindings' 'FAIL no ready bindings' "$STANDBY_ID"

derive_standby "$STANDBY_ID" $'  Enabled:                   true\n' ''
standby_row 2 'Enabled field missing' 'VOID Enabled missing' "$STANDBY_ID"
derive_standby "$STANDBY_ID" 'rg1 active=false watchdog=136578; ' ''
standby_row 2 'rg1 active field missing' 'VOID rg1 entry missing' "$STANDBY_ID"
derive_standby "$STANDBY_ID" "${STANDBY_HA_GROUPS}"$'\n' ''
standby_row 2 'HA groups field missing' 'VOID HA groups line missing' "$STANDBY_ID"
derive_standby "$STANDBY_ID" 'rg1 active=false watchdog=136578' \
	'rg1 active=false watchdog=136578; rg1 active=true watchdog=136578'
standby_row 2 'rg1 active field ambiguous' 'VOID rg1 entry ambiguous' "$STANDBY_ID"
derive_standby "$STANDBY_ID" "${STANDBY_HA_GROUPS}" "${STANDBY_HA_GROUPS}"$'\n'"${STANDBY_HA_GROUPS}"
standby_row 2 'HA groups field ambiguous' 'VOID HA groups line ambiguous' "$STANDBY_ID"
derive_standby "$STANDBY_ID" 'rg1 active=false' 'rg1 active=maybe'
standby_row 2 'rg1 active field malformed' 'VOID rg1 entry malformed' "$STANDBY_ID"
# The id is a whole token: an rg10 entry is neither rg1 nor an rg1 duplicate.
derive_standby "$STANDBY_ID" 'rg2 active=true watchdog=136578' \
	'rg2 active=true watchdog=136578; rg10 active=true watchdog=136578'
standby_row 0 '' 'PASS rg10 is not rg1' "$STANDBY_ID"
# The capture Group 7 used to be handed: no readiness fields at all.
standby_row 2 'this looks like a `show chassis cluster status` capture' 'VOID .status passed by mistake' \
	"$STANDBY_REAL_STATUS"
# Identity: a capture from another phase is never judged.
derive_standby "$STANDBY_ID"
standby_row 2 'phase' 'VOID identity phase mismatch' "$STANDBY_ID" phase-post

# Group 7 mutation cells (#18686), on the #18676 machinery: each mutant is one
# lib function's text with one exactly-once edit (lib_fn_mutant), sourced in a
# subshell over the real lib. The named row's own assertion (status AND
# reason) must stop holding under it.
# g7_row_holds_under <name> <lib-fn> <old> <new> <row-rc> <row-reason or ''> <file> [<phase>]
# Returns 0 when the row's assertion still holds with the edited function.
# lib_fn_mutant refuses a cut-short or unparsable mutant (#18694).
g7_row_holds_under() {
	local name="$1" fn="$2" old="$3" new="$4" rc="$5" needle="$6" file="$7" phase="${8:-mid}" mutant got
	mutant="$(lib_fn_mutant "$fn" "g7-$name" "$old" "$new")" ||
		fail_test "group 7 mutant ${name}: lib_fn_mutant refused ${fn} (see stderr)"
	[[ -s "$mutant" ]] || fail_test "group 7 mutant ${name}: no mutant text"
	# shellcheck source=/dev/null
	if ( source "$mutant"; ha_rg_standby_status_verdict "$file" manual-rg1-failback "$phase" node1 1 ) >"${OUT}" 2>"${ERR}"; then got=0; else got=$?; fi
	[[ "$got" == "$rc" ]] && { [[ -z "$needle" ]] || [[ "$(<"${ERR}")" == *"$needle"* ]]; }
}
# assert_g7_mutant_flips <name> <lib-fn> <old> <new> <row-rc> <row-reason or ''> <file> [<phase>]
assert_g7_mutant_flips() {
	if g7_row_holds_under "$@"; then
		fail_test "group 7 mutant ${1} ESCAPED: its row still scored ${5}${6:+ with '${6}'}"
	fi
}
# No-op controls: the guarded path leaves the PASS and the identity rows
# holding, so a flip below is the edit itself.
derive_standby "$STANDBY_ID"
assert_lib_fn_control_holds g7-pass ha_standby_status_verdict 'if ready <= 0:' 0 '' \
	ha_rg_standby_status_verdict "$STANDBY_ID" manual-rg1-failback mid node1 1
assert_lib_fn_control_holds g7-identity ha_rg_standby_status_verdict 'ha_standby_status_verdict "$1" "$5"' 2 'phase' \
	ha_rg_standby_status_verdict "$STANDBY_ID" manual-rg1-failback phase-post node1 1
# R2: the pre-#18686 own-line parser. The real capture PASS row goes VOID.
derive_standby "$STANDBY_ID"
assert_g7_mutant_flips ownline ha_standby_status_verdict \
	'mine = [entry for entry in entries if re.match(rf"^rg{rg}(?:\s|$)", entry)]' \
	'mine = [line.strip() for line in lines if re.match(rf"^\s*rg{rg} active=(true|false)\s*$", line)]' \
	0 '' "$STANDBY_ID"
# M07: a duplicated HA groups line is read first-wins instead of VOID.
derive_standby "$STANDBY_ID" "${STANDBY_HA_GROUPS}" "${STANDBY_HA_GROUPS}"$'\n'"${STANDBY_HA_GROUPS}"
assert_g7_mutant_flips linefirstwins ha_standby_status_verdict \
	'    if len(matches) != 1:
        void(key, "missing" if not matches else "ambiguous")' \
	'    if not matches:
        void(key, "missing")' \
	2 'HA groups field ambiguous' "$STANDBY_ID"
# M08: a duplicated rg1 entry is read first-wins instead of VOID.
derive_standby "$STANDBY_ID" 'rg1 active=false watchdog=136578' \
	'rg1 active=false watchdog=136578; rg1 active=true watchdog=136578'
assert_g7_mutant_flips entryfirstwins ha_standby_status_verdict \
	'if len(mine) != 1:
    void(f"rg{rg} active", "missing" if not mine else "ambiguous")' \
	'if not mine:
    void(f"rg{rg} active", "missing")' \
	2 'rg1 active field ambiguous' "$STANDBY_ID"
# M10: the rg id prefix-matches, so rg10 counts as an rg1 entry.
derive_standby "$STANDBY_ID" 'rg2 active=true watchdog=136578' \
	'rg2 active=true watchdog=136578; rg10 active=true watchdog=136578'
assert_g7_mutant_flips prefix ha_standby_status_verdict \
	're.match(rf"^rg{rg}(?:\s|$)", entry)' 're.match(rf"^rg{rg}", entry)' \
	0 '' "$STANDBY_ID"
# M12: the wrong-capture hint is dropped (still VOID, but the reason no
# longer says which capture this is).
assert_g7_mutant_flips nohint ha_standby_status_verdict \
	'if reason == "missing" and any(re.match(r"^Redundancy group:", line) for line in lines):' 'if False:' \
	2 'this looks like a `show chassis cluster status` capture' "$STANDBY_REAL_STATUS"
# M16: the identity check is dropped, so a phase-post capture is judged.
derive_standby "$STANDBY_ID"
assert_g7_mutant_flips noidentity ha_rg_standby_status_verdict \
	'	if ! ha_snapshot_identity_verdict "$1" "$2" "$3" "$4" "$5"; then return 2; fi
' '' \
	2 'phase' "$STANDBY_ID" phase-post

printf 'Group 7 call site is handed the data-plane statistics capture (#18686)\n'
# group7_call_site_pin <test-failover.sh>: 0 when Group 7 is wired to the
# data-plane statistics capture. It is run on the real file, and on a copy
# with the call reverted to RG1_STATUS, which it must refuse.
group7_call_site_pin() {
	python3 - "$1" <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
calls = re.findall(r'ha_rg_standby_status_verdict "([^"]+)" \\\n\s*(\S+) (\S+) (\S+) (\S+)\n', text)
want = ("${RG1_STATS[mid:node1]}", "manual-rg1-failback", "mid", "node1", "1")
if calls != [want]:
    raise SystemExit(f"Group 7 call sites are {calls}, want exactly [{want}]")
# RG1_STATS must name the data-plane statistics capture.
binding = re.search(r'RG1_STATS\["\$\{phase\}:\$\{node_id\}"\]="\$\{base\}\.stats"\n', text)
capture = re.search(r"ha_capture_cli \"\$node\" 'show chassis cluster data-plane statistics' \\\n"
                    r'\s*manual-rg1-failback "\$phase" "\$node_id" 1 "\$\{RG1_STATS\["\$\{phase\}:\$\{node_id\}"\]\}"', text)
if not binding or not capture:
    raise SystemExit("RG1_STATS is no longer the `show chassis cluster data-plane statistics` capture")
PY
}
group7_call_site_pin "${ROOT}/test/incus/test-failover.sh" ||
	fail_test 'Group 7 must be handed RG1_STATS[mid:node1], the data-plane statistics capture'
GROUP7_REVERTED="${TMP_DIR}/test-failover-group7-reverted.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "$GROUP7_REVERTED" <<'PY' ||
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old = 'ha_rg_standby_status_verdict "${RG1_STATS[mid:node1]}"'
if text.count(old) != 1:
    raise SystemExit(1)
pathlib.Path(sys.argv[2]).write_text(
    text.replace(old, 'ha_rg_standby_status_verdict "${RG1_STATUS[mid:node1]}"'), encoding="utf-8")
PY
	fail_test 'group 7 call-site revert: anchor matched nothing in test-failover.sh'
if group7_call_site_pin "$GROUP7_REVERTED" 2>/dev/null; then
	fail_test 'group 7 call-site pin ESCAPED: it accepts the pre-#18686 RG1_STATUS call'
fi

SAMPLE_STATS=()
SAMPLE_INTERFACES=()
for sample in $(seq -w 1 10); do
	stats="${RG1_DIR}/sample-${sample}-node0.stats"
	ifaces="${RG1_DIR}/sample-${sample}-node0.interfaces"
	value=$((100 + 10#$sample))
	write_ha_status_snapshot "$stats" "sample-${sample}" node0 1 0 0 0 0 "$value" "$value" "$value" "$value"
	write_ha_interface_snapshot "$ifaces" "sample-${sample}" node0 1 ge-0-0-1 "$value" "$value"
	SAMPLE_STATS+=("$stats")
	SAMPLE_INTERFACES+=("$ifaces")
done
assert_helper_value 110 ha_sample_window_max manual-rg1-failback 1 node0 'Kernel RX dropped' "${SAMPLE_STATS[@]}" 100
assert_helper_value 110 ha_sample_window_interface_max manual-rg1-failback 1 node0 'ge-[0-9]+-0-1' rx "${SAMPLE_INTERFACES[@]}" 100
MONOTONIC_PRE_STATS="${RG1_DIR}/monotonic-phase-pre-node0.stats"
MONOTONIC_PRE_INTERFACES="${RG1_DIR}/monotonic-phase-pre-node0.interfaces"
write_ha_status_snapshot "$MONOTONIC_PRE_STATS" phase-pre node0 1 0 0 0 0 100
write_ha_interface_snapshot "$MONOTONIC_PRE_INTERFACES" phase-pre node0 1 ge-0-0-1 100 100
assert_helper_value 10 ha_rg1_sampled_counter_delta node0 'Kernel RX dropped' \
	"$MONOTONIC_PRE_STATS" "${SAMPLE_STATS[@]}"
assert_helper_value 10 ha_rg1_sampled_interface_delta node0 'ge-[0-9]+-0-1' rx \
	"$MONOTONIC_PRE_INTERFACES" "${SAMPLE_INTERFACES[@]}"
EQUAL_PRE_STATS="${RG1_DIR}/equal-phase-pre-node0.stats"
EQUAL_PRE_INTERFACES="${RG1_DIR}/equal-phase-pre-node0.interfaces"
write_ha_status_snapshot "$EQUAL_PRE_STATS" phase-pre node0 1 0 0 0 0 101
write_ha_interface_snapshot "$EQUAL_PRE_INTERFACES" phase-pre node0 1 ge-0-0-1 101 101
assert_helper_value 9 ha_rg1_sampled_counter_delta node0 'Kernel RX dropped' \
	"$EQUAL_PRE_STATS" "${SAMPLE_STATS[@]}"
assert_helper_value 9 ha_rg1_sampled_interface_delta node0 'ge-[0-9]+-0-1' rx \
	"$EQUAL_PRE_INTERFACES" "${SAMPLE_INTERFACES[@]}"
report_output=$(
	(
		info() { printf 'INFO %s\n' "$*"; }
		void() { printf 'VOID %s\n' "$*"; }
		ha_rg1_report_sample_max "Kernel RX dropped" node0 "Kernel RX dropped" \
			"$MONOTONIC_PRE_STATS" "${SAMPLE_STATS[@]}"
	)
)
assert_contains "$report_output" 'INFO RG1 Group 8 report-only Kernel RX dropped max (node0): 110' \
	'report-only sampled maximum uses phase-pre baseline'
printf 'RG1 Group 8 report-only maxima use the production gauge mapping\n'
python3 - "${ROOT}/test/incus/test-failover.sh" <<'PY' || fail_test 'RG1 report-only maxima are not wired to the expected reducers and samples'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
calls = re.findall(
    r'ha_rg1_report_sample_max "([^"]+)" (node[01]) "([^"]+)" \\\n'
    r'\s*"\$\{RG1_STATS\[phase-pre:(node[01])\]\}" "\$\{(node[01])_stats\[@\]\}"',
    text,
)
want = [
    ("Pending TX local", "node0", "Pending TX local", "node0", "node0"),
    ("Pending TX local", "node1", "Pending TX local", "node1", "node1"),
    ("Outstanding TX", "node0", "Outstanding TX", "node0", "node0"),
    ("Outstanding TX", "node1", "Outstanding TX", "node1", "node1"),
]
if calls != want:
    raise SystemExit(f"report-only call mapping is {calls}, want {want}")
wrapper = re.search(r"^ha_rg1_report_sample_max\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not wrapper:
    raise SystemExit("ha_rg1_report_sample_max wrapper is missing")
body = wrapper.group(0)
if "sample_max_fn=ha_sample_window_max" not in body or not re.search(
    r'case "\$metric" in\n\s*"Pending TX local"\|"Outstanding TX"\) '
    r'sample_max_fn=ha_sample_window_gauge_max ;;\n\s*esac\n\s*'
    r'if result=\$\("\$sample_max_fn"',
    body,
):
    raise SystemExit("report-only metrics do not route gauges to the max-only reducer")
PY
GAUGE_PRE_STATS="${RG1_DIR}/gauge-phase-pre-node0.stats"
write_ha_status_snapshot "$GAUGE_PRE_STATS" phase-pre node0 1 0 0 0 0 100 0 20 30
PENDING_GAUGE_VALUES=(14 6 8 9 11 7 8 8 4 5)
OUTSTANDING_GAUGE_VALUES=(23 4 18 9 2 11 7 5 8 0)
GAUGE_STATS=()
for gauge_index in "${!PENDING_GAUGE_VALUES[@]}"; do
	gauge_phase=$(printf 'sample-%02d' "$((gauge_index + 1))")
	gauge_stats="${RG1_DIR}/gauge-${gauge_phase}-node0.stats"
	pending_value="${PENDING_GAUGE_VALUES[$gauge_index]}"
	outstanding_value="${OUTSTANDING_GAUGE_VALUES[$gauge_index]}"
	write_ha_status_snapshot "$gauge_stats" "$gauge_phase" node0 1 0 0 0 0 100 0 \
		"$pending_value" "$outstanding_value"
	GAUGE_STATS+=("$gauge_stats")
done
assert_helper_value 14 ha_sample_window_gauge_max manual-rg1-failback 1 node0 \
	'Pending TX local' "${GAUGE_STATS[@]}" 20
assert_helper_value 23 ha_sample_window_gauge_max manual-rg1-failback 1 node0 \
	'Outstanding TX' "${GAUGE_STATS[@]}" 30
for gauge_metric in 'Pending TX local' 'Outstanding TX'; do
	case "$gauge_metric" in
	'Pending TX local') gauge_expected=14 ;;
	'Outstanding TX') gauge_expected=23 ;;
	esac
	report_output=$(
		(
			info() { printf 'INFO %s\n' "$*"; }
			void() { printf 'VOID %s\n' "$*"; }
			ha_rg1_report_sample_max "$gauge_metric" node0 "$gauge_metric" \
				"$GAUGE_PRE_STATS" "${GAUGE_STATS[@]}"
		)
	)
	assert_contains "$report_output" "INFO RG1 Group 8 report-only ${gauge_metric} max (node0): ${gauge_expected}" \
		"falling ${gauge_metric} gauge reports its distinct sample maximum"
	assert_not_contains "$report_output" 'VOID ' \
		"falling ${gauge_metric} gauge does not increment VOID"
done
GAUGE_ZERO_PRE_STATS="${RG1_DIR}/gauge-zero-phase-pre-node0.stats"
write_ha_status_snapshot "$GAUGE_ZERO_PRE_STATS" phase-pre node0 1 0 0 0 0 100 0 20 20
for gauge_index in "${!GAUGE_STATS[@]}"; do
	gauge_phase=$(printf 'sample-%02d' "$((gauge_index + 1))")
	write_ha_status_snapshot "${GAUGE_STATS[$gauge_index]}" "$gauge_phase" node0 1 \
		0 0 0 0 100 0 0 0
done
assert_helper_value 0 ha_sample_window_gauge_max manual-rg1-failback 1 node0 \
	'Pending TX local' "${GAUGE_STATS[@]}" 20
for gauge_metric in 'Pending TX local' 'Outstanding TX'; do
	report_output=$(
		(
			info() { printf 'INFO %s\n' "$*"; }
			void() { printf 'VOID %s\n' "$*"; }
			ha_rg1_report_sample_max "$gauge_metric" node0 "$gauge_metric" \
				"$GAUGE_ZERO_PRE_STATS" "${GAUGE_STATS[@]}"
		)
	)
	assert_contains "$report_output" "INFO RG1 Group 8 report-only ${gauge_metric} max (node0): 0" \
		"all-zero ${gauge_metric} samples ignore the higher pre baseline"
	assert_not_contains "$report_output" 'VOID ' \
		"all-zero ${gauge_metric} gauge does not increment VOID"
done
report_output=$(
	(
		info() { printf 'INFO %s\n' "$*"; }
		void() { printf 'VOID %s\n' "$*"; }
		ha_rg1_report_sample_max "Kernel RX dropped" node0 "Kernel RX dropped" \
			"$rewind_pre_stats" "${rewind_stats[@]}"
	)
)
assert_contains "$report_output" 'VOID RG1 Group 8 report-only Kernel RX dropped max unavailable (node0):' \
	'report-only sampled counter rewind remains VOID'
assert_contains "$report_output" 'rewound from 500 to 50 at sample-03' \
	'report-only sampled maximum identifies intermediate rewind'
SAMPLE_STATS[9]="${RG1_DIR}/missing-sample.stats"
assert_helper_status 2 ha_sample_window_max manual-rg1-failback 1 node0 'Kernel RX dropped' "${SAMPLE_STATS[@]}" 100
SAMPLE_STATS[9]="${RG1_DIR}/sample-09-node0.stats"
assert_helper_status 2 ha_sample_window_max manual-rg1-failback 1 node0 'Kernel RX dropped' "${SAMPLE_STATS[@]}" 100
REWIND_COUNTERS=(110 500 50 150 160 170 180 190 195 600)
REWIND_STATS=()
REWIND_INTERFACES=()
for rewind_index in "${!REWIND_COUNTERS[@]}"; do
	rewind_sample=$(printf 'sample-%02d' "$((rewind_index + 1))")
	rewind_stats="${RG1_DIR}/rewind-${rewind_sample}-node0.stats"
	rewind_ifaces="${RG1_DIR}/rewind-${rewind_sample}-node0.interfaces"
	rewind_value="${REWIND_COUNTERS[$rewind_index]}"
	write_ha_status_snapshot "$rewind_stats" "$rewind_sample" node0 1 0 0 0 0 "$rewind_value" "$rewind_value" "$rewind_value" "$rewind_value"
	write_ha_interface_snapshot "$rewind_ifaces" "$rewind_sample" node0 1 ge-0-0-1 "$rewind_value" "$rewind_value"
	REWIND_STATS+=("$rewind_stats")
	REWIND_INTERFACES+=("$rewind_ifaces")
done
assert_helper_status 2 ha_sample_window_max manual-rg1-failback 1 node0 'Kernel RX dropped' "${REWIND_STATS[@]}" 100
assert_contains "$(<"${ERR}")" 'rewound from 500 to 50' 'counter window rewind evidence'
assert_helper_status 2 ha_sample_window_interface_max manual-rg1-failback 1 node0 'ge-[0-9]+-0-1' rx "${REWIND_INTERFACES[@]}" 100
assert_contains "$(<"${ERR}")" 'rewound from 500 to 50' 'interface window rewind evidence'
assert_helper_value 500 ha_nondecreasing_delta 100 600
assert_helper_status 0 ha_nondecreasing_delta 100 612
assert_helper_status 1 ha_counter_at_most_verdict 513 512 'new-owner kernel RX dropped'

printf 'RG1 Group 8b copy-path fallback scores COST while Group 8a loss still hard-FAILs (#19069)\n'
G8B_WIRING="${TMP_DIR}/group8b-wiring.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "$G8B_WIRING" <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
blocks = []
for name in (
    "ha_emit_verdict",
    "ha_emit_cost_verdict",
    "ha_emit_diagnostic_verdict",
    "ha_rg1_mark_groups_void",
    "ha_rg1_validate_samples",
    "ha_rg1_sampled_counter_delta",
    "ha_rg1_sampled_interface_delta",
    "ha_rg1_report_sample_max",
    "ha_rg1_evaluate",
):
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    if not match:
        raise SystemExit(f"cannot extract {name} for #19069 Group 8b coverage")
    blocks.append(match.group(0))
pathlib.Path(sys.argv[2]).write_text("".join(blocks), encoding="utf-8")
PY

run_g8b_case() {
	# Args: <n0-krx-delta> <n1-noframe-delta> <noframe-limit> <rewind-n1-noframe:0|1>
	local krx_delta="$1" noframe_delta="$2" noframe_limit="$3" rewind_noframe="${4:-0}"
	local case_dir="${TMP_DIR}/g8b-${krx_delta}-${noframe_delta}-${noframe_limit}-${rewind_noframe}"
	mkdir -p "$case_dir"
	local pre0="${case_dir}/pre-node0.stats" pre1="${case_dir}/pre-node1.stats"
	local post0="${case_dir}/post-node0.stats" post1="${case_dir}/post-node1.stats"
	local ipre0="${case_dir}/pre-node0.if" ipre1="${case_dir}/pre-node1.if"
	write_ha_status_snapshot "$pre0" phase-pre node0 1 0 0 0 0 100 100 0 0
	write_ha_status_snapshot "$pre1" phase-pre node1 1 0 0 0 0 100 100 0 0
	write_ha_status_snapshot "$post0" phase-post node0 1 0 0 0 0 $((100 + krx_delta)) 100 0 0
	write_ha_status_snapshot "$post1" phase-post node1 1 0 0 0 0 100 $((100 + noframe_delta)) 0 0
	write_ha_interface_snapshot "$ipre0" phase-pre node0 1 ge-0-0-1 100 100
	write_ha_interface_snapshot "$ipre1" phase-pre node1 1 ge-0-0-1 100 100
	local idx phase s0 s1 i0 i1 k_val nf_val
	for idx in $(seq -w 1 10); do
		phase="sample-${idx}"
		s0="${case_dir}/${phase}-node0.stats"
		s1="${case_dir}/${phase}-node1.stats"
		i0="${case_dir}/${phase}-node0.if"
		i1="${case_dir}/${phase}-node1.if"
		if [[ "$idx" == "10" ]]; then
			k_val=$((100 + krx_delta))
			nf_val=$((100 + noframe_delta))
		elif [[ "$rewind_noframe" == 1 && "$idx" == "05" ]]; then
			k_val=100
			nf_val=50
		else
			k_val=100
			nf_val=$((100 + (noframe_delta > 0 ? 1 : 0)))
		fi
		write_ha_status_snapshot "$s0" "$phase" node0 1 0 0 0 0 "$k_val" 100 0 0
		write_ha_status_snapshot "$s1" "$phase" node1 1 0 0 0 0 100 "$nf_val" 0 0
		write_ha_interface_snapshot "$i0" "$phase" node0 1 ge-0-0-1 100 100
		write_ha_interface_snapshot "$i1" "$phase" node1 1 ge-0-0-1 100 100
	done
	(
		set -euo pipefail
		# shellcheck disable=SC1090
		source "$G8B_WIRING"
		PASS=0 COST=0 FAIL=0 VOID=0
		info() { :; }
		pass() { PASS=$((PASS + 1)); printf 'PASS %s\n' "$*"; }
		cost() { PASS=$((PASS + 1)); COST=$((COST + 1)); printf 'COST %s\n' "$*"; }
		fail() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$*"; }
		void() { VOID=$((VOID + 1)); printf 'VOID %s\n' "$*"; }
		# Stub Groups 1-7 so only Group 8a/8b/8c and maxima evaluate real snapshots.
		ha_pair_counter_budget_verdict() { return 0; }
		ha_pair_xpfd_counter_budget_verdict() { return 0; }
		ha_udp_probe_survival_verdict() { return 0; }
		ha_snapshot_interface_budget_verdict() { return 0; }
		ha_snapshot_fabric_tx_delta() { printf '100\n'; }
		ha_fabric_activity_verdict() { return 0; }
		ha_rg_standby_status_verdict() { return 0; }
		# Variables consumed by sourced ha_rg1_evaluate from test-failover.sh.
		# shellcheck disable=SC2034
		{
			HA_CAPTURE_DIR="$case_dir"
			RG1_UDP_READY=true
			RG1_UDP_BEFORE="" RG1_UDP_AFTER_LANDING="" RG1_UDP_AFTER=""
			RG1_UDP_SESSION_BEFORE="" RG1_UDP_SESSION_AFTER=""
			MAX_FAILOVER_SESSION_MISS_DROP_DELTA=4
			MAX_FAILOVER_RAW_SESSION_MISS_FLOOR=256
			MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA=16
			MAX_FAILOVER_NEIGHBOR_MISS_DELTA=60
			MAX_FAILOVER_ROUTE_MISS_DELTA=32
			MAX_FAILOVER_POLICY_DENIED_DELTA=0
			MAX_STANDBY_WAN_TX_DELTA=0
			STANDBY_WAN_IFACE_REGEX='ge-[0-9]+-0-2'
			MIN_FABRIC_TX_DELTA=1
			FABRIC_ACTIVITY_TRIGGER_DELTA=8
			REQUIRE_FABRIC_ACTIVITY=1
			MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA=512
			MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA="$noframe_limit"
			TRANSITION_PATH_TRIGGER_PKTS=1000
			MIN_TRANSITION_FABRIC_RX_DELTA=32
			MIN_TRANSITION_WAN_TX_DELTA=32
			declare -A RG1_STATS=(
				[phase-pre:node0]="$pre0"
				[phase-pre:node1]="$pre1"
				[phase-post:node0]="$post0"
				[phase-post:node1]="$post1"
				[mid:node1]="$post1"
			)
			declare -A RG1_INTERFACES=(
				[phase-pre:node0]="$ipre0"
				[phase-pre:node1]="$ipre1"
				[mid:node1]="$ipre1"
				[phase-post:node1]="$ipre1"
			)
			declare -A RG1_FLOWSTATS=()
			declare -A RG1_SAMPLE_STATS=()
			declare -A RG1_SAMPLE_INTERFACES=()
			for idx in $(seq -w 1 10); do
				phase="sample-${idx}"
				RG1_SAMPLE_STATS["${phase}:node0"]="${case_dir}/${phase}-node0.stats"
				RG1_SAMPLE_STATS["${phase}:node1"]="${case_dir}/${phase}-node1.stats"
				RG1_SAMPLE_INTERFACES["${phase}:node0"]="${case_dir}/${phase}-node0.if"
				RG1_SAMPLE_INTERFACES["${phase}:node1"]="${case_dir}/${phase}-node1.if"
			done
		}
		ha_rg1_evaluate true ""
		printf 'COUNTS PASS=%s COST=%s FAIL=%s VOID=%s\n' "$PASS" "$COST" "$FAIL" "$VOID"
	)
}

# Direct ha_emit_cost_verdict status contract (0->PASS, 1->COST, 2/other->VOID).
g8b_direct=$(
	(
		set -euo pipefail
		# shellcheck disable=SC1090
		source "$G8B_WIRING"
		PASS=0 COST=0 FAIL=0 VOID=0
		pass() { PASS=$((PASS + 1)); printf 'PASS %s\n' "$*"; }
		cost() { PASS=$((PASS + 1)); COST=$((COST + 1)); printf 'COST %s\n' "$*"; }
		fail() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$*"; }
		void() { VOID=$((VOID + 1)); printf 'VOID %s\n' "$*"; }
		ret3() { printf 'boom' >&2; return 3; }
		ha_emit_cost_verdict "at-limit" ha_counter_at_most_verdict 512 512 "Direct TX no-frame fb"
		ha_emit_cost_verdict "over-limit" ha_counter_at_most_verdict 513 512 "Direct TX no-frame fb"
		ha_emit_cost_verdict "bad-limit" ha_counter_at_most_verdict 10 bad "Direct TX no-frame fb"
		ha_emit_cost_verdict "unexpected-rc" ret3
		printf 'COUNTS PASS=%s COST=%s FAIL=%s VOID=%s\n' "$PASS" "$COST" "$FAIL" "$VOID"
	)
)
assert_contains "$g8b_direct" 'PASS at-limit' 'ha_emit_cost_verdict passes at ceiling'
assert_contains "$g8b_direct" 'COST over-limit: Direct TX no-frame fb delta 513 exceeds limit 512' \
	'ha_emit_cost_verdict scores COST above ceiling'
assert_contains "$g8b_direct" 'VOID bad-limit:' 'ha_emit_cost_verdict voids on malformed limit'
assert_contains "$g8b_direct" 'VOID unexpected-rc: helper returned unexpected status 3: boom' \
	'ha_emit_cost_verdict voids on unexpected status'
assert_contains "$g8b_direct" 'COUNTS PASS=2 COST=1 FAIL=0 VOID=2' \
	'ha_emit_cost_verdict increments PASS+COST on status 1 and never FAIL'

# Case 1: Group 8a=512 and Group 8b=512 -> both PASS, metric emitted, COST=0 FAIL=0.
g8b_pass="$(run_g8b_case 512 512 512 0)"
assert_contains "$g8b_pass" 'PASS RG1 Group 8a new-owner Kernel RX dropped delta 512 (limit 512)' \
	'Group 8a passes at limit 512'
assert_contains "$g8b_pass" 'HARNESS_METRIC: rg1_direct_tx_noframe_fb_delta=512' \
	'Group 8b emits HARNESS_METRIC at limit 512'
assert_contains "$g8b_pass" 'PASS RG1 Group 8b former-owner Direct TX no-frame fb delta 512 (cost limit 512;' \
	'Group 8b passes at cost limit 512'
assert_contains "$g8b_pass" 'COST=0 FAIL=0 VOID=0' 'Group 8a/8b at-limit run has zero COST/FAIL/VOID'

# Case 2: Group 8b=956 (>512) -> COST (never FAIL), metric emitted, Group 8a PASS.
g8b_cost="$(run_g8b_case 0 956 512 0)"
assert_contains "$g8b_cost" 'PASS RG1 Group 8a new-owner Kernel RX dropped delta 0 (limit 512)' \
	'Group 8a passes when only Group 8b exceeds ceiling'
assert_contains "$g8b_cost" 'HARNESS_METRIC: rg1_direct_tx_noframe_fb_delta=956' \
	'Group 8b records delta=956 in HARNESS_METRIC'
assert_contains "$g8b_cost" 'COST RG1 Group 8b former-owner Direct TX no-frame fb delta 956 (cost limit 512;' \
	'Group 8b scores COST when copy-path fallback exceeds 512'
assert_not_contains "$g8b_cost" 'FAIL RG1 Group 8b' 'Group 8b copy-path fallback must never hard-FAIL'
assert_contains "$g8b_cost" 'COST=1 FAIL=0 VOID=0' 'Group 8b over-ceiling scores COST=1 FAIL=0 VOID=0'

# Case 3: Group 8a=513 (>512) -> real loss counter STILL hard-FAILs, Group 8b PASS.
g8a_fail="$(run_g8b_case 513 0 512 0)"
assert_contains "$g8a_fail" 'FAIL RG1 Group 8a new-owner Kernel RX dropped delta 513 (limit 512)' \
	'Group 8a real loss counter still hard-FAILs above 512'
assert_contains "$g8a_fail" 'HARNESS_METRIC: rg1_direct_tx_noframe_fb_delta=0' \
	'Group 8b records delta=0 in HARNESS_METRIC'
assert_contains "$g8a_fail" 'PASS RG1 Group 8b former-owner Direct TX no-frame fb delta 0 (cost limit 512;' \
	'Group 8b passes at 0 while Group 8a fails'
assert_contains "$g8a_fail" 'COST=0 FAIL=1 VOID=0' 'Group 8a over-ceiling scores COST=0 FAIL=1 VOID=0'

# Case 4: Malformed MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA -> VOID (fail-closed).
g8b_bad_limit="$(run_g8b_case 0 10 bad 0)"
assert_contains "$g8b_bad_limit" 'VOID RG1 Group 8b former-owner Direct TX no-frame fb delta 10 (cost limit bad;' \
	'Group 8b voids on malformed cost ceiling'
assert_contains "$g8b_bad_limit" 'COST=0 FAIL=0 VOID=1' 'Group 8b malformed ceiling scores VOID=1'

# Case 5: Rewound Direct TX no-frame fb sample -> VOID (fail-closed, no bogus metric).
g8b_rewind="$(run_g8b_case 0 10 512 1)"
assert_contains "$g8b_rewind" 'VOID RG1 Group 8b former-owner Direct TX no-frame fb:' \
	'Group 8b voids on rewound counter sample'
assert_not_contains "$g8b_rewind" 'HARNESS_METRIC: rg1_direct_tx_noframe_fb_delta=' \
	'Group 8b does not emit HARNESS_METRIC when counter evidence is blind'
assert_contains "$g8b_rewind" 'COST=0 FAIL=0 VOID=1' 'Group 8b rewind scores VOID=1'

# Source-level pin + mutation check: Group 8b uses ha_emit_cost_verdict +
# HARNESS_METRIC while Group 8a stays on hard ha_emit_verdict.
group8b_wiring_pin() {
	python3 - "$1" <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
body_m = re.search(r"^ha_rg1_evaluate\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not body_m:
    raise SystemExit("ha_rg1_evaluate missing")
body = body_m.group(0)
g8a = re.findall(
    r'ha_emit_verdict "RG1 Group 8a new-owner Kernel RX dropped delta \$\{delta\} \(limit \$\{MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA\}\)"\s*\\\n'
    r'\s*ha_counter_at_most_verdict "\$delta" "\$MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA" "Kernel RX dropped"',
    body,
)
g8b = re.findall(
    r'echo "HARNESS_METRIC: rg1_direct_tx_noframe_fb_delta=\$\{delta\}"\n'
    r'\s*ha_emit_cost_verdict "RG1 Group 8b former-owner Direct TX no-frame fb delta \$\{delta\} \(cost limit \$\{MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA\};[^"]*\)"\s*\\\n'
    r'\s*ha_counter_at_most_verdict "\$delta" "\$MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA" "Direct TX no-frame fb"',
    body,
)
if len(g8a) != 1 or len(g8b) != 1:
    raise SystemExit(f"Group 8a/8b wiring mismatch: g8a={len(g8a)} g8b={len(g8b)}")
PY
}
group8b_wiring_pin "${ROOT}/test/incus/test-failover.sh" ||
	fail_test 'Group 8b must emit HARNESS_METRIC and use ha_emit_cost_verdict while Group 8a stays on ha_emit_verdict'
G8B_REVERTED="${TMP_DIR}/test-failover-g8b-reverted.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "$G8B_REVERTED" <<'PY' ||
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old = 'ha_emit_cost_verdict "RG1 Group 8b former-owner Direct TX no-frame fb delta ${delta}'
if text.count(old) != 1:
    raise SystemExit(1)
pathlib.Path(sys.argv[2]).write_text(
    text.replace(old, 'ha_emit_verdict "RG1 Group 8b former-owner Direct TX no-frame fb delta ${delta}'),
    encoding="utf-8",
)
PY
	fail_test 'Group 8b revert mutant: anchor matched nothing in test-failover.sh'
if group8b_wiring_pin "$G8B_REVERTED" 2>/dev/null; then
	fail_test 'Group 8b wiring pin ESCAPED: it accepts ha_emit_verdict (hard FAIL) for Group 8b'
fi

printf 'RG1 pre-max transition path trigger is exact\n'
assert_helper_status 0 ha_transition_path_verdict 999 0 0 0 1000 1 32 32
assert_helper_status 0 ha_transition_path_verdict 1000 1 32 32 1000 1 32 32
assert_helper_status 1 ha_transition_path_verdict 1000 0 32 32 1000 1 32 32
assert_helper_status 1 ha_transition_path_verdict 1000 1 31 32 1000 1 32 32
assert_helper_status 1 ha_transition_path_verdict 1000 1 32 31 1000 1 32 32

printf 'Gate-dominance same-function ordering grep\n'
python3 - "${ROOT}/scripts/userspace-ha-failover-validation.sh" "${ROOT}/test/incus/test-failover.sh" <<'PY'
import pathlib
import re
import sys

legacy_path, reached_path = map(pathlib.Path, sys.argv[1:])
legacy = legacy_path.read_text(encoding="utf-8")
accessors = {
    "count_zero_intervals": "zero_intervals_total",
    "count_stream_zero_intervals": "stream_zero_intervals_total",
    "count_zero_streams": "zero_streams_total",
    "extract_sender_throughput": "avg_gbps",
    "extract_retransmits": "retransmits",
    "iperf_collapse_detected": "collapse_detected",
    "iperf_collapse_reason": "collapse_reason",
    "iperf_completed_local": "completed",
    "iperf_effectively_completed_local": "observed_end_sec",
}
for name, scalar in accessors.items():
    match = re.search(rf"^{name}\(\) \{{\n(.*?)^\}}$", legacy, re.M | re.S)
    if not match:
        raise SystemExit(f"{legacy_path}: required legacy accessor {name} is absent")
    body = match.group(1)
    gate_at = body.find("legacy_metrics_gate")
    scalar_match = re.search(rf"\$\{{?{re.escape(scalar)}\}}?", body)
    scalar_at = scalar_match.start() if scalar_match else -1
    if gate_at < 0 or scalar_at < 0 or gate_at > scalar_at:
        raise SystemExit(f"{legacy_path}: {name} reads ${scalar} before legacy_metrics_gate")

reached = reached_path.read_text(encoding="utf-8")
start_marker = "# M1 JSON capture/gate fixture begin"
end_marker = "# M1 JSON capture/gate fixture end"
start = reached.find(start_marker)
end = reached.find(end_marker)
if start < 0 or end <= start:
    raise SystemExit(f"{reached_path}: missing reached JSON capture/gate block")
gate_block = reached[start:end]
gate_at = gate_block.find('ha_metrics_gate "$LOCAL_IPERF_METRICS"')
eval_at = gate_block.find('eval "$gate_output"')
if gate_at < 0 or eval_at < 0 or gate_at > eval_at:
    raise SystemExit(f"{reached_path}: gate must precede consumption of its scalar assignments")
post_gate = reached[end + len(end_marker):]
guard_at = post_gate.find('if [[ "$iperf_gate_ok" == true ]]; then')
if guard_at < 0:
    raise SystemExit(f"{reached_path}: no reached whole-run scalar guard follows the gate")
reached_scalars = (
    "zero_intervals_total", "stream_zero_intervals_total", "zero_streams_total",
    "stream_zero_intervals_outside_events_total", "zero_streams_outside_events_total",
    "retransmits", "avg_gbps", "collapse_detected", "collapse_reason",
    "completed", "observed_end_sec", "full_interval_count",
)
for scalar in reached_scalars:
    scalar_match = re.search(rf"\$\{{?{re.escape(scalar)}\}}?", post_gate)
    scalar_at = scalar_match.start() if scalar_match else -1
    if scalar_at < 0 or guard_at > scalar_at:
        raise SystemExit(f"{reached_path}: ${scalar} is absent or precedes the gate-success guard")
print(f"{legacy_path.name}: {len(accessors)} actual metrics accessors gate-dominated")
print(f"{reached_path.name}: reached gate precedes eval and all {len(reached_scalars)} guarded scalar reads")
PY

OBS_DIR="${TMP_DIR}/pre-failover-observation"
mkdir -p "$OBS_DIR"
OBS_EXTRACTED="${OBS_DIR}/observation.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "$OBS_EXTRACTED" <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
blocks = []
for name in ("ha_preflight_json_metrics", "ha_pre_failover_observation"):
    match = re.search(rf"^{name}\(\) \{{$\n(.*?)^\}}$\n", text, re.M | re.S)
    if not match:
        raise SystemExit(f"cannot extract {name} for the set-e guard case")
    blocks.append(f"{name}() {{\n{match.group(1)}}}\n")
pathlib.Path(sys.argv[2]).write_text("".join(blocks), encoding="utf-8")
PY
OBS_OUT="${OBS_DIR}/stdout"
if PRE_FAILOVER_OBSERVE=0 HA_CAPTURE_DIR="$OBS_DIR" CLUSTER_LAN_HOST=stub-lan \
    bash -euo pipefail -c '
        source "$1"
        PASS=0; FAIL=1; VOID=0
        info() { :; }
        pass() { PASS=$((PASS + 1)); }
        fail() { FAIL=$((FAIL + 1)); }
        void() { VOID=$((VOID + 1)); }
        sleep() { :; }
        main_iperf_running() { return 0; }
        ha_external_sweep() { printf "SWEEP-CALLED %s\n" "$*"; }
        incus() { return 1; }
        ha_pre_failover_observation
        printf "LATER-CHECKS-RAN VOID=%s FAIL=%s\n" "$VOID" "$FAIL"
    ' _ "$OBS_EXTRACTED" >"$OBS_OUT" 2>&1; then
    OBS_RC=0
else
    OBS_RC=$?
fi
assert_eq "$OBS_RC" 0 'observation continues past metrics VOID under set -e'
assert_contains "$(<"$OBS_OUT")" 'SWEEP-CALLED pre-failure steady' 'later sweep runs after VOID'
OBS_STATE="$(<"$OBS_OUT")"
if [[ ! "$OBS_STATE" =~ LATER-CHECKS-RAN[[:space:]]VOID=[1-9][0-9]*[[:space:]]FAIL=1 ]]; then
	fail_test "later checks did not run with a recorded VOID and sticky FAIL: ${OBS_STATE}"
fi

OWNER_CELL="${TMP_DIR}/rg1-owner-status-cell.sh"
python3 - "${ROOT}/test/incus/test-failover.sh" "$OWNER_CELL" <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
match = re.search(r"^ha_rg1_owner_status_cell\(\) \{\n.*?^\}\n", text, re.M | re.S)
if not match:
    raise SystemExit("cannot extract ha_rg1_owner_status_cell")
pathlib.Path(sys.argv[2]).write_text(match.group(0), encoding="utf-8")
PY
OWNER_RUNNER='
source "$1"
PASS=0 FAIL=0 VOID=0
pass() { PASS=$((PASS + 1)); }
fail() { FAIL=$((FAIL + 1)); }
void() { VOID=$((VOID + 1)); }
ha_rg1_owner_verdict() { printf "fixture owner evidence"; return "$OWNER_STATUS"; }
if ha_rg1_owner_status_cell fw0 phase-mid fixture; then RC=0; else RC=$?; fi
printf "RC=%s PASS=%s FAIL=%s VOID=%s\n" "$RC" "$PASS" "$FAIL" "$VOID"
'
OWNER_OUT="$(OWNER_STATUS=0 bash -euo pipefail -c "$OWNER_RUNNER" _ "$OWNER_CELL")"
assert_eq "$OWNER_OUT" 'RC=0 PASS=1 FAIL=0 VOID=0' 'RG1 owner wrapper PASS mapping'
OWNER_OUT="$(OWNER_STATUS=1 bash -euo pipefail -c "$OWNER_RUNNER" _ "$OWNER_CELL")"
assert_eq "$OWNER_OUT" 'RC=1 PASS=0 FAIL=1 VOID=0' 'RG1 owner wrapper measured FAIL status'
OWNER_OUT="$(OWNER_STATUS=2 bash -euo pipefail -c "$OWNER_RUNNER" _ "$OWNER_CELL")"
assert_eq "$OWNER_OUT" 'RC=2 PASS=0 FAIL=0 VOID=1' 'RG1 owner wrapper VOID status'
printf 'RG1 owner cell wrapper preserves PASS/FAIL/VOID status under set -e\n'

# #18576: an iperf target answered for by two hosts. The shapes are what the
# off-firewall probe prints. The DUP set is what an off-firewall vantage
# (tcp:xpf-tcp-target) heard for loss's 172.16.80.200 (2026-10-31); "probe"
# marks a reply addressed to us with target IP 0.0.0.0. "fw" lines carry the
# node's role: owner = holds the control (WAN_GW80_4), peer = does not.
KNOWN200='10:66:6a:8b:91:a4 f6:f0:06:10:77:d5'
CMAC=10:66:6a:8b:91:a4
XMAC=f6:f0:06:10:77:d5
CTL=$'reply 172.16.80.8 02:bf:72:16:01:00 probe'
OWNER_SELF=$'fw loss:fw0 before '"$CMAC"$' REACHABLE owner\nfw loss:fw0 after '"$CMAC"$' REACHABLE owner'
TGT_ONE=$'iface eth0 10:66:6a:5c:f2:b8\nself 10:66:6a:5c:f2:b8\n'"$CTL"$'\nfw tcp:fw0 before 10:66:6a:5c:f2:b8 REACHABLE owner\nfw tcp:fw0 after 10:66:6a:5c:f2:b8 REACHABLE owner'
TGT_DUP=$'iface eth0 10:66:6a:5c:f2:b8\nreply 172.16.80.200 '"$CMAC"$' probe\nreply 172.16.80.200 '"$XMAC"$' probe\nreply 172.16.80.200 F6:F0:06:10:77:D5 probe\n'"$CTL"
TGT_SELFDUP=$'iface eth0 '"$CMAC"$'\nself '"$CMAC"$'\nreply 172.16.80.200 '"$XMAC"$' probe\n'"$CTL"
TGT_THIRD="$TGT_SELFDUP"$'\nreply 172.16.80.200 aa:bb:cc:dd:ee:ff probe'
TGT_RETH=$'iface eth0 '"$CMAC"$'\nself '"$CMAC"$'\nreply 172.16.80.200 02:bf:72:16:01:00 probe\n'"$CTL"
TGT_OTHER=$'iface eth0 '"$CMAC"$'\nreply 172.16.80.201 10:66:6a:8b:91:a5 probe\n'"$CTL"
TGT_SELF_NOCTL=$'iface eth0 '"$CMAC"$'\nself '"$CMAC"
TGT_SELF_CTL_OTHER=$'iface eth0 '"$CMAC"$'\nself '"$CMAC"$'\nreply 172.16.80.8 02:bf:72:16:01:00 other'
TGT_WRONGFIELD=$'iface eth0 '"$CMAC"$'\nself '"$CMAC"$'\nreply 172.16.80.200 '"$CMAC"$' probe\nreply 172.16.80.8 '"$CMAC"$' probe'
TGT_SELF_ONLY=$'iface eth0 '"$CMAC"$'\nself '"$CMAC"$'\n'"$CTL"
TGT_X_ONLY=$'iface eth0 '"$CMAC"$'\nreply 172.16.80.200 '"$XMAC"$' probe\n'"$CTL"
tcv() { ha_target_claim_verdict "$@"; }
assert_helper_status 0 tcv 172.16.80.210 172.16.80.8 '' "$TGT_ONE"
assert_contains "$(<"${OUT}")" 'answered for only by 10:66:6a:5c:f2:b8' 'unique target names its one holder'
# Status 4: exactly the known set, the vantage holds the target, and the RG
# owner resolves it to that vantage before AND after (the same-run control).
assert_helper_status 4 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_SELFDUP"$'\n'"$OWNER_SELF"
assert_contains "$(<"${ERR}")" 'EXCUSED #18576' 'the excused state is labelled with its issue'
assert_contains "$(<"${ERR}")" 'expires when one holder drops it' 'the excused state names its expiry'
assert_helper_status 4 tcv 172.16.80.200 172.16.80.8 'self f6:f0:06:10:77:d5' "$TGT_SELFDUP"$'\n'"$OWNER_SELF"
# A recreated container (new volatile hwaddr) still matches through "self".
RECREATED="${TGT_SELFDUP//$CMAC/10:66:6a:00:00:01}"$'\n'"${OWNER_SELF//$CMAC/10:66:6a:00:00:01}"
assert_helper_status 4 tcv 172.16.80.200 172.16.80.8 'SELF F6:F0:06:10:77:D5' "$RECREATED"
# E1: the known set answers but the RG owner already resolves to the OTHER
# holder: never excused; this run's v4 iperf numbers are invalid.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\nfw loss:fw0 before '"$XMAC"$' REACHABLE owner\nfw loss:fw0 after '"$XMAC"$' REACHABLE owner'
assert_contains "$(<"${ERR}")" "v4 iperf numbers measured the wrong host" 'E1: owner on the other holder invalidates the run'
# Known set but the owner's choice is not established (no entry, or it only
# appears mid-window): VOID, not excused and not a FAIL.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_SELFDUP"
assert_contains "$(<"${ERR}")" 'not certifiable' 'no owner view is not certifiable'
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\nfw loss:fw0 before - NONE owner\nfw loss:fw0 after '"$CMAC"$' REACHABLE owner'
# Known set heard from a vantage that does not hold the target: no self, so
# the excuse cannot be granted.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_DUP"$'\n'"$OWNER_SELF"
assert_contains "$(<"${ERR}")" 'the vantage does not hold it' 'the excuse requires the self line'
# Two holders and no documented set: FAIL naming both, each once in any case.
assert_helper_status 1 tcv 172.16.80.200 172.16.80.8 '' "$TGT_SELFDUP"
assert_contains "$(<"${ERR}")" 'more than one host (10:66:6a:8b:91:a4 f6:f0:06:10:77:d5)' \
	'dual-held target names both holders'
assert_helper_status 1 tcv 172.16.80.200 172.16.80.8 '' "$TGT_DUP"
assert_eq "$(grep -io 'f6:f0:06:10:77:d5' "${ERR}" | wc -l)" 1 'dual-held target names each holder once, case-insensitively'
# Any other set FAILs: a third MAC (1), or an xpf RETH MAC (3, product).
assert_helper_status 1 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_THIRD"$'\n'"$OWNER_SELF"
assert_helper_status 3 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_RETH"$'\n'"$OWNER_SELF"
assert_contains "$(<"${ERR}")" 'xpf RETH MAC (02:bf:72:16:01:00)' 'an xpf RETH holder is a product failure'
assert_helper_status 1 tcv 172.16.80.200 172.16.80.8 'f6:f0:06:10:77:d5' "$TGT_SELFDUP"
# E2: only the external box answers (the container lost its alias): never a
# PASS; the v4 target is misplaced.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 '' "$TGT_X_ONLY"
assert_contains "$(<"${ERR}")" 'not by the intended holder' 'E2: a holder that is not the vantage is misplaced'
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_X_ONLY"
# The expiry: one holder (the container) while the known set is still
# configured is a certifiable run, so it PASSes, and the reason tells the
# operator to delete the stale line. The excuse is owner-gated, so a stale set
# can only ever re-excuse the identical benign state.
assert_helper_status 0 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_SELF_ONLY"$'\n'"$OWNER_SELF"
assert_contains "$(<"${OUT}")" 'configured but not observed: delete IPERF_TARGET4_KNOWN_HOLDERS (#18576)' \
	'a stale known set tells the operator to delete it'
assert_helper_status 0 tcv 172.16.80.200 172.16.80.8 'self f6:f0:06:10:77:d5' "$TGT_SELF_ONLY"
assert_contains "$(<"${OUT}")" 'delete IPERF_TARGET4_KNOWN_HOLDERS' 'the delete note survives the self token'
assert_helper_status 0 tcv 172.16.80.200 172.16.80.8 '' "$TGT_SELF_ONLY"
assert_not_contains_delete=$(grep -c 'delete IPERF_TARGET4_KNOWN_HOLDERS' "${OUT}" || true)
assert_eq "$assert_not_contains_delete" 0 'no delete note without a configured set'
assert_helper_status 0 tcv 172.16.80.200 172.16.80.8 '' "$TGT_SELF_ONLY"$'\n'"$OWNER_SELF"
# A lone holder needs the control, answered to OUR probe.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 '' "$TGT_SELF_NOCTL"
assert_contains "$(<"${ERR}")" 'control 172.16.80.8 did not answer' 'a lone holder without the control is VOID, not PASS'
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 '' "$TGT_SELF_CTL_OTHER"
# A reply naming the prober's own MAC means the probe read the wrong field.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_WRONGFIELD"
assert_contains "$(<"${ERR}")" "names the prober's own MAC" 'a wrong-field probe is VOID, never a PASS'
# The RG OWNER's entry: FAILED, a REACHABLE entry on an unclaimed MAC, or a
# change between two present snapshots is a product neighbor fault.
assert_helper_status 1 tcv 172.16.80.200 172.16.80.8 '' \
	"$TGT_SELF_ONLY"$'\nfw loss:fw0 before - FAILED owner\nfw loss:fw0 after - FAILED owner'
assert_contains "$(<"${ERR}")" 'FAILED (before)' 'a FAILED owner entry is a product neighbor fault'
for st in REACHABLE DELAY PROBE PERMANENT; do
	assert_helper_status 1 tcv 172.16.80.200 172.16.80.8 '' \
		"$TGT_SELF_ONLY"$'\nfw loss:fw0 before - NONE owner\nfw loss:fw0 after 11:22:33:44:55:66 '"$st"$' owner'
done
assert_helper_status 1 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\nfw loss:fw0 before '"$CMAC"$' REACHABLE owner\nfw loss:fw0 after '"$XMAC"$' STALE owner'
assert_contains "$(<"${ERR}")" "changed from $CMAC to $XMAC" 'an owner flip during the probe is reported'
# E3-E5: none of these is a product fault. An entry appearing mid-window, a
# FAILED entry on the PEER, and a STALE owner entry on an old MAC (container
# recreate) are judged only by the owner rules, which re-validate on use.
assert_helper_status 0 tcv 172.16.80.200 172.16.80.8 '' \
	"$TGT_SELF_ONLY"$'\nfw loss:fw0 before - NONE owner\nfw loss:fw0 after '"$CMAC"$' REACHABLE owner'
assert_helper_status 4 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\n'"$OWNER_SELF"$'\nfw loss:fw1 before - FAILED peer\nfw loss:fw1 after 11:22:33:44:55:66 REACHABLE peer'
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 '' \
	"$TGT_SELF_ONLY"$'\nfw loss:fw0 before 10:66:6a:00:00:09 STALE owner\nfw loss:fw0 after 10:66:6a:00:00:09 STALE owner'
assert_contains "$(<"${ERR}")" "names another MAC" 'E5: a STALE owner entry on an old MAC is not a FAIL, but not a PASS either'
# Seat X's false PASS: only self answers, no known set, and the owner is
# still STALE on the external box. Its next v4 packet goes there: VOID.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 '' \
	"$TGT_SELF_ONLY"$'\nfw loss:fw0 before '"$XMAC"$' STALE owner\nfw loss:fw0 after '"$XMAC"$' STALE owner'
assert_contains "$(<"${ERR}")" "entries $XMAC" 'a lone holder with the owner on another MAC is not certifiable'
# The owner gate: exactly one owner, the same node in both snapshots.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\n'"$OWNER_SELF"$'\nfw loss:fw1 before '"$XMAC"$' REACHABLE owner\nfw loss:fw1 after '"$XMAC"$' REACHABLE owner'
assert_contains "$(<"${ERR}")" 'not one stable node' 'a dual-active owner pair is never excused'
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\nfw loss:fw0 before '"$CMAC"$' REACHABLE owner\nfw loss:fw0 after '"$CMAC"$' REACHABLE peer\nfw loss:fw1 before - NONE peer\nfw loss:fw1 after '"$XMAC"$' REACHABLE owner'
assert_contains "$(<"${ERR}")" 'not one stable node' 'ownership moving mid-probe is never excused'
# Q02: the owner TAG decides which node is judged, not node order. fw0 is a
# peer on the container, fw1 owns and resolves to the external box: E1.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\nfw loss:fw0 before '"$CMAC"$' REACHABLE peer\nfw loss:fw0 after '"$CMAC"$' REACHABLE peer\nfw loss:fw1 before '"$XMAC"$' REACHABLE owner\nfw loss:fw1 after '"$XMAC"$' REACHABLE owner'
assert_contains "$(<"${ERR}")" 'RG owner loss:fw1' 'Q02: the tagged owner, not the first node, is judged'
assert_contains "$(<"${ERR}")" "measured the wrong host" 'Q02: the owner on the external box invalidates the run'
# Q01: an excuse needs BOTH snapshots; a missing after-snapshot is VOID.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\nfw loss:fw0 before '"$CMAC"$' REACHABLE owner'
assert_contains "$(<"${ERR}")" 'not one stable node' 'Q01: a missing after-snapshot is never excused'
# The excuse needs the owner on the container AFTER the probe too: an entry
# that vanished during the probe (owner unchanged) is not certifiable.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\nfw loss:fw0 before '"$CMAC"$' REACHABLE owner\nfw loss:fw0 after - NONE owner'
assert_contains "$(<"${ERR}")" 'not certifiable' 'an owner entry vanishing mid-probe is never excused'
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" \
	"$TGT_SELFDUP"$'\nfw loss:fw0 before 10:66:6a:00:00:09 STALE owner\nfw loss:fw0 after 10:66:6a:00:00:09 STALE owner'
assert_contains "$(<"${ERR}")" 'not certifiable' 'a stale owner entry on an old MAC is not certifiable, not a FAIL'
# Replies for OTHER addresses are not claims on the target; nobody = VOID.
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$TGT_OTHER"
assert_contains "$(<"${ERR}")" 'nobody answered ARP for 172.16.80.200 although control' 'an unheld target with a live control is VOID'
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 '' ''
assert_helper_status 2 tcv '' 172.16.80.8 '' "$TGT_DUP"
assert_helper_status 2 tcv 172.16.80.200 172.16.80.200 '' "$TGT_DUP"
assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 ''
# ha_target_claim_check: probe and firewall snapshots stubbed; argv must reach
# them unchanged and the snapshots must bracket the probe.
ha_target_claim_probe_real="$(declare -f ha_target_claim_probe)"
ha_target_fw_neigh_real="$(declare -f ha_target_fw_neigh)"
TGT_STUB_OUT="" TGT_STUB_RC=0
ha_target_claim_probe() { printf 'probe %s\n' "$*" >>"${TMP_DIR}/tgt-stub-calls"; printf '%s\n' "$TGT_STUB_OUT"; return "$TGT_STUB_RC"; }
ha_target_fw_neigh() { printf 'neigh %s\n' "$*" >>"${TMP_DIR}/tgt-stub-calls"; local p="$1" n r=owner; shift 3; for n in "$@"; do printf 'fw %s %s 10:66:6a:8b:91:a4 REACHABLE %s\n' "$n" "$p" "$r"; r=peer; done; }
tgt_check_case() { # <expected-status> <reason-substring> <stub-out> <stub-rc> [known]
	TGT_STUB_OUT="$3" TGT_STUB_RC="$4"
	rm -f "${TMP_DIR}/tgt-stub-calls"
	if ! ha_target_claim_check loss:mouse 172.16.80.200 172.16.80.8 "${5:-}" loss:fw0 loss:fw1; then
		fail_test "ha_target_claim_check returned nonzero (it must always return 0)"
	fi
	assert_eq "$HA_TARGET_CLAIM_STATUS" "$1" "ha_target_claim_check status for ${2}"
	assert_contains "$HA_TARGET_CLAIM_REASON" "$2" "ha_target_claim_check reason for ${2}"
}
tgt_check_case 4 'EXCUSED #18576' "$TGT_SELFDUP" 0 "$KNOWN200"
assert_eq "$(tr '\n' '|' <"${TMP_DIR}/tgt-stub-calls")" \
	'neigh before 172.16.80.200 172.16.80.8 loss:fw0 loss:fw1|probe loss:mouse 172.16.80.200 172.16.80.8|neigh after 172.16.80.200 172.16.80.8 loss:fw0 loss:fw1|' \
	'target claim check snapshots both firewalls before and after an off-firewall probe'
tgt_check_case 1 'more than one host' "$TGT_SELFDUP" 0
tgt_check_case 0 'answered for only by' "$TGT_SELF_ONLY" 0
tgt_check_case 3 'xpf RETH MAC' "$TGT_RETH" 0 "$KNOWN200"
tgt_check_case 2 'not on-link' '' 3
tgt_check_case 2 'could not run (status 1)' '' 1
eval "$ha_target_claim_probe_real"
eval "$ha_target_fw_neigh_real"

# The REAL probe, run hermetically: three unprivileged netns on one bridge.
# "c" is the vantage and holds the target (loss's container), "x" is a
# second holder, and "fw" holds the control address and carries a cached
# neighbor entry for the target. The probe must report both holders and the
# control, three rounds each, and must not move fw's entry. SKIP where user
# namespaces are unavailable.
TGT_NETNS_OUT="${TMP_DIR}/tgt-netns.out"
if unshare -rnm true 2>/dev/null; then
	declare -f ha_target_claim_probe >"${TMP_DIR}/tgt-probe-fn.sh"
	unshare -rnm bash -c '
		set -u
		export PATH=/usr/sbin:/sbin:$PATH
		mount -t tmpfs none /run && mkdir -p /run/netns
		ip link add name br0 type bridge && ip link set br0 up
		mk() {
			ip netns add "$1"
			ip link add name "$1-br" type veth peer name "$1-in"
			ip link set "$1-in" netns "$1"
			ip link set "$1-br" master br0 up
			ip netns exec "$1" ip link set lo up
			ip netns exec "$1" ip link set "$1-in" address "$2" up
			ip netns exec "$1" ip addr add "$3" dev "$1-in"
		}
		mk fw 02:bf:72:16:01:00 172.16.80.8/24
		mk c 10:66:6a:8b:91:a4 172.16.80.200/24
		mk x f6:f0:06:10:77:d5 172.16.80.200/24
		sleep 1
		ip netns exec fw ip neigh replace 172.16.80.200 lladdr 10:66:6a:8b:91:a4 dev fw-in nud stale
		incus() { shift 3; ip netns exec c "$@"; }
		source "$1"
		echo "FW_BEFORE $(ip netns exec fw ip neigh show 172.16.80.200 | awk "{print \$5}")"
		ha_target_claim_probe xpf-mouse-target 172.16.80.200 172.16.80.8
		echo "PROBE_RC $?"
		echo "FW_AFTER $(ip netns exec fw ip neigh show 172.16.80.200 | awk "{print \$5}")"
		# A control heard only as UNSOLICITED broadcast replies (fw no longer
		# holds .8 but announces it) must be flagged "other", never "probe".
		ip netns exec fw ip addr del 172.16.80.8/24 dev fw-in
		ip netns exec fw python3 -c "
import socket, struct, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((\"fw-in\", 0))
m = bytes.fromhex(\"02bf72160100\")
f = b\"\xff\" * 6 + m + b\"\x08\x06\" + struct.pack(\"!HHBBH6s4s6s4s\", 1, 0x800, 6, 4, 2, m, socket.inet_aton(\"172.16.80.8\"), b\"\xff\" * 6, socket.inet_aton(\"172.16.80.8\")) + bytes(18)
end = time.time() + 4.5
while time.time() < end:
    s.send(f); time.sleep(0.2)
" &
		sleep 0.3
		ha_target_claim_probe xpf-mouse-target 172.16.80.200 172.16.80.8 | sed "s/^/UNSOL /"
		wait
		# A target reached only via a gateway is not on-link: status 3, no probe.
		ip netns exec c ip route add default via 172.16.80.8
		ha_target_claim_probe xpf-mouse-target 10.9.9.9 172.16.80.8 >/dev/null
		echo "OFFLINK_RC $?"
	' _ "${TMP_DIR}/tgt-probe-fn.sh" >"$TGT_NETNS_OUT" 2>&1 || true
	assert_contains "$(<"$TGT_NETNS_OUT")" 'PROBE_RC 0' 'netns: the real probe runs'
	assert_contains "$(<"$TGT_NETNS_OUT")" 'self 10:66:6a:8b:91:a4' 'netns: a vantage holding the target reports itself'
	assert_eq "$(grep -c '^reply 172.16.80.200 f6:f0:06:10:77:d5 probe$' "$TGT_NETNS_OUT")" 3 \
		'netns: the second holder answers each of three rounds, sender MAC parsed, flagged as our probe'
	assert_eq "$(grep -c '^reply 172.16.80.8 02:bf:72:16:01:00 probe$' "$TGT_NETNS_OUT")" 3 \
		'netns: the control answers each of three rounds'
	assert_eq "$(grep -c '10:66:6a:8b:91:a4 probe$' "$TGT_NETNS_OUT")" 0 'netns: no reply ever names the prober itself'
	assert_contains "$(<"$TGT_NETNS_OUT")" 'FW_AFTER 10:66:6a:8b:91:a4' \
		"netns: probing from the target's holder leaves the firewall's entry where it was"
	assert_contains "$(<"$TGT_NETNS_OUT")" 'OFFLINK_RC 3' 'netns: an off-link (via-gateway) target is refused, status 3'
	assert_eq "$(grep -c '^UNSOL reply 172.16.80.8 02:bf:72:16:01:00 probe$' "$TGT_NETNS_OUT")" 0 \
		'netns: an unsolicited broadcast reply for the control is never flagged as an answer to our probe'
	assert_ne_zero_unsol=$(grep -c '^UNSOL reply 172.16.80.8 02:bf:72:16:01:00 other$' "$TGT_NETNS_OUT" || true)
	if (( assert_ne_zero_unsol < 1 )); then
		fail_test 'netns: the unsolicited control replies were not heard at all (the flag cell measured nothing)'
	fi
	assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 "$KNOWN200" "$(<"$TGT_NETNS_OUT")"
	assert_helper_status 2 tcv 172.16.80.200 172.16.80.8 'self f6:f0:06:10:77:d5' "$(<"$TGT_NETNS_OUT")"
	assert_helper_status 1 tcv 172.16.80.200 172.16.80.8 '' "$(<"$TGT_NETNS_OUT")"
	printf 'netns target-claim probe cell ran\n'
else
	printf 'SKIP netns target-claim probe cell: unprivileged user/net namespaces unavailable\n'
fi
# Wiring: the REAL iperf_target_claim_cell and test_cluster
# (test-connectivity.sh), extracted by name and run against stubs.
TGT_WIRING="${TMP_DIR}/target-claim-wiring.sh"
python3 - "${ROOT}/test/incus/test-connectivity.sh" "$TGT_WIRING" <<'PY'
import pathlib
import re
import sys

tc = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
blocks = []
for name in ("assurance_verdict", "iperf_target_claim_cell", "test_cluster"):
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", tc, re.M | re.S)
    if not match:
        raise SystemExit(f"cannot extract {name} for #18576 wiring coverage")
    blocks.append(match.group(0))
pathlib.Path(sys.argv[2]).write_text("".join(blocks), encoding="utf-8")
PY
tgt_cell_run() { # <check-status> -> PASS|FAIL|VOID|SKIP
	(
		W_LOG="" S_TGT="$1"
		skip() { W_LOG+="SKIP|$*"$'\n'; }
		pass() { W_LOG+="PASS|$*"$'\n'; }
		fail() { W_LOG+="FAIL|$*"$'\n'; }
		void() { W_LOG+="VOID|$*"$'\n'; }
		# shellcheck disable=SC1090
		source "$TGT_WIRING"
		ha_target_claim_check() { printf '%s' "$*" >"${TMP_DIR}/tgt-cell-args"; HA_TARGET_CLAIM_STATUS="$S_TGT"; HA_TARGET_CLAIM_REASON="target claim: stub"; }
		MOUSE_TARGET_REF=loss:xpf-mouse-target IPERF_TARGET4=172.16.80.200 WAN_GW80_4=172.16.80.8 FW0=loss:fw0 FW1=loss:fw1
		IPERF_TARGET4_KNOWN_HOLDERS="10:66:6a:8b:91:a4 f6:f0:06:10:77:d5"
		iperf_target_claim_cell
		printf '%s\n' "${W_LOG%%|*}"
	)
}
assert_eq "$(tgt_cell_run 0)" PASS 'iperf target cell: one holder PASSes'
assert_eq "$(tgt_cell_run 1)" FAIL 'iperf target cell: two holders FAIL'
assert_eq "$(tgt_cell_run 3)" FAIL 'iperf target cell: an xpf RETH holder (status 3) FAILs'
assert_eq "$(tgt_cell_run 2)" VOID 'iperf target cell: an uncertifiable or unmeasured probe is VOID'
assert_eq "$(tgt_cell_run 4)" SKIP 'iperf target cell: the excused known duplicate (status 4) is a SKIP, never VOID or PASS'
assert_eq "$(<"${TMP_DIR}/tgt-cell-args")" 'loss:xpf-mouse-target 172.16.80.200 172.16.80.8 10:66:6a:8b:91:a4 f6:f0:06:10:77:d5 loss:fw0 loss:fw1' \
	'iperf target cell probes IPERF_TARGET4 from the off-firewall target container, WAN_GW80_4 as control, both nodes'
# Reachability, not text (#18580's reach_count above): the cell must be
# reached once with the LAN host running and once with it stopped.
for lan_state in lan-running lan-stopped; do
	assert_eq "$(reach_count "$TGT_WIRING" iperf_target_claim_cell "$lan_state")" 1 \
		"test-connectivity test_cluster reaches iperf_target_claim_cell exactly once (${lan_state})"
done

# lib_fn_mutant census (#18694): every mutant and no-op control above was
# built through the guarded path, no two cells share a name (a reused name
# would overwrite another cell's mutant file), and the built set equals the
# expected set BY NAME, so a cell that is silently skipped or deleted fails
# here instead of shrinking the count. Adding a cell means adding its name.
LIB_FN_EXPECTED='plain control-fixture-plain
control-g1-pass control-g1-fail g1-strict g1-node0only g1-node1only
g1-missing g1-malformed g1-rewound g1-pidmismatch g1-pidonesided
g1-pidunwired control-g1d-pass control-g1d-fail g1d-strict g1d-node0only
g1d-node1only g1d-xpfdpid g1d-xpfdstart g1d-xpfdinv g1d-xpfdunwired
g1d-warning g1d-xpfdabsent control-sync-event-stream-loss
sync-event-stream-loss control-sync-helper-measurement-epoch
sync-helper-measurement-epoch control-g7-pass control-g7-identity g7-ownline
g7-linefirstwins g7-entryfirstwins g7-prefix g7-nohint g7-noidentity'
LIB_FN_BUILT="${TMP_DIR}/lib-fn-mutants.built"
[[ -s "$LIB_FN_BUILT" ]] || fail_test 'lib_fn_mutant census: no mutant was built'
LIB_FN_DUPLICATES="$(sort "$LIB_FN_BUILT" | uniq -d)"
[[ -z "$LIB_FN_DUPLICATES" ]] || fail_test "lib_fn_mutant census: reused cell names: ${LIB_FN_DUPLICATES//$'\n'/ }"
LIB_FN_MISSING="$(comm -23 <(tr ' ' '\n' <<<"$LIB_FN_EXPECTED" | sed '/^$/d' | sort -u) <(sort -u "$LIB_FN_BUILT"))"
LIB_FN_UNEXPECTED="$(comm -13 <(tr ' ' '\n' <<<"$LIB_FN_EXPECTED" | sed '/^$/d' | sort -u) <(sort -u "$LIB_FN_BUILT"))"
[[ -z "$LIB_FN_MISSING" ]] || fail_test "lib_fn_mutant census: expected cells not built: ${LIB_FN_MISSING//$'\n'/ }"
[[ -z "$LIB_FN_UNEXPECTED" ]] || fail_test "lib_fn_mutant census: cells built but not in LIB_FN_EXPECTED: ${LIB_FN_UNEXPECTED//$'\n'/ }"
printf 'lib_fn_mutant census: %s cells built through the guarded path: %s\n' \
	"$(wc -l <"$LIB_FN_BUILT")" "$(tr '\n' ' ' <"$LIB_FN_BUILT")"

printf 'PASS ha-assurance-selftest: M2.4, RG1 Groups 1-8, N6/N12 pins, sticky FAIL, blind markers, gate dominance, set-e VOID guard\n'

printf 'Fabric-path blind counters produce VOID under set -e\n'
PHASE_DIR="${TMP_DIR}/phase-fabric-void"
mkdir -p "$PHASE_DIR"
ARTIFACT_DIR="$PHASE_DIR"
write_ha_status_snapshot "$(cycle_stats_path 1 failover-pre "$FW0")" failover-pre node0 1 10 20 30 0
write_ha_status_snapshot "$(cycle_stats_path 1 failover-post "$FW0")" failover-post node0 1 10 20 30 0
write_ha_status_snapshot "$(cycle_stats_path 1 failover-pre "$FW1")" failover-pre node1 1 10 20 30 0
write_ha_status_snapshot "$(cycle_stats_path 1 failover-post "$FW1")" failover-post node1 1 10 20 30 0
write_ha_interface_snapshot "$(cycle_interfaces_path 1 failover "$FW0")" failover node0 1 ge-0-0-2 10 10
write_ha_interface_snapshot "$(cycle_interfaces_path 1 failover-post "$FW0")" failover-post node0 1 ge-0-0-2 10 10
write_ha_interface_snapshot "$(cycle_interfaces_path 1 failover "$FW1")" failover node1 1 ge-0-0-2 10 10
write_ha_interface_snapshot "$(cycle_interfaces_path 1 failover-post "$FW1")" failover-post node1 1 ge-0-0-2 10 10
sed -i '/^Session misses:/d' "$(cycle_stats_path 1 failover-post "$FW0")"
reset_verdict
if run_fabric_path_consumer; then
	fabric_path_status=0
else
	fabric_path_status=$?
fi
assert_eq "$fabric_path_status" 0 'blind fabric-path counters return normally'
assert_eq "$FAILED" 0 'blind fabric-path counters are not FAIL'
assert_eq "$VOIDS" 1 'blind fabric-path counters increment VOID'
assert_contains "$(<"${ERR}")" 'VOID status summary' 'fabric-path VOID diagnostic'
assert_contains "$(<"${ERR}")" 'cycle 1 failover: node0: unable to read post Session misses' 'fabric-path VOID context'

printf 'Manual validator per-cycle Screen drops, report-only misses/creates, PID guard (#18680)\n'
MANUAL_PHASE_DIR="${TMP_DIR}/manual-phase-18680"
mkdir -p "$MANUAL_PHASE_DIR"
ARTIFACT_DIR="$MANUAL_PHASE_DIR"
write_manual_stats_snapshot() { # <path> <pid> <misses> <creates> <screen> <neighbor> <route> <denied>; '-' omits line
	local path="$1" pid="$2" misses="$3" creates="$4" screen="$5" neighbor="$6" route="$7" denied="$8"
	{
		[[ "$pid" == '-' ]] || printf '  PID:                       %s\n' "$pid"
		[[ "$misses" == '-' ]] || printf '  Session misses:            %s\n' "$misses"
		[[ "$creates" == '-' ]] || printf '  Session creates:           %s\n' "$creates"
		[[ "$screen" == '-' ]] || printf '  Screen drops:              %s\n' "$screen"
		printf '  Neighbor misses:           %s\n' "$neighbor"
		printf '  Route misses:              %s\n' "$route"
		printf '  Policy denied packets:     %s\n' "$denied"
	} >"$path"
}
setup_manual_phase_fixtures() {
	# Args: <n0_post_pid> <n1_post_pid> <n0_post_misses> <n0_post_creates> <n0_post_screen>
	#       <n1_post_misses> <n1_post_creates> <n1_post_screen> [n0_pre_screen=3] [n1_pre_screen=4] [n0_pre_pid=111] [n1_pre_pid=222]
	local n0_pid="$1" n1_pid="$2" n0_m="$3" n0_c="$4" n0_s="$5"
	local n1_m="$6" n1_c="$7" n1_s="$8"
	local n0_s_pre="${9:-3}" n1_s_pre="${10:-4}" n0_pid_pre="${11:-111}" n1_pid_pre="${12:-222}"
	write_manual_stats_snapshot "$(cycle_stats_path 1 failover-pre "$FW0")" "$n0_pid_pre" 100 50 "$n0_s_pre" 10 20 0
	write_manual_stats_snapshot "$(cycle_stats_path 1 failover-post "$FW0")" "$n0_pid" "$n0_m" "$n0_c" "$n0_s" 10 20 0
	write_manual_stats_snapshot "$(cycle_stats_path 1 failover-pre "$FW1")" "$n1_pid_pre" 200 80 "$n1_s_pre" 10 20 0
	write_manual_stats_snapshot "$(cycle_stats_path 1 failover-post "$FW1")" "$n1_pid" "$n1_m" "$n1_c" "$n1_s" 10 20 0
	write_ha_interface_snapshot "$(cycle_interfaces_path 1 failover "$FW0")" failover node0 1 ge-0-0-2 10 10
	write_ha_interface_snapshot "$(cycle_interfaces_path 1 failover-post "$FW0")" failover-post node0 1 ge-0-0-2 10 10
	# Give fabric TX positive delta (+5 on ge-0-0-0) while WAN TX (ge-0-0-2) stays flat (+0).
	python3 - "$(cycle_interfaces_path 1 failover-post "$FW0")" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = p.read_text(encoding="utf-8").splitlines()
out = []
for line in lines:
    parts = line.split()
    if len(parts) >= 20 and parts[19] == "ge-0-0-0":
        parts[11] = "15"
        out.append(" ".join(parts))
    else:
        out.append(line)
p.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
}
run_manual_fabric_path() {
	reset_verdict
	REQUIRE_STANDBY_READY=0 validate_phase_fabric_path 1 failover "$FW0" node0 "$FW1" node1 >"${OUT}" 2>"${ERR}"
}

# Row 1: high raw Session misses (total 100 > old 64), Screen drops 0/0, stable PIDs -> PASS, report-only line printed.
setup_manual_phase_fixtures 111 222 140 80 3 260 130 4
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 1: high raw session misses with 0/0 screen drops must PASS'
assert_eq "$VOIDS" 0 '#18680 row 1: no VOID'
assert_contains "$(<"${OUT}")" 'report-only session counters (phase-pre->phase-post): node0 misses=40 creates=30 node1 misses=60 creates=50' '#18680 row 1: report-only counters'
assert_contains "$(<"${OUT}")" 'PASS  cycle 1 failover: screen drops delta 0 (source=0 target=0, limit 4)' '#18680 row 1: screen drops PASS'

# Row 2: Screen drops boundary = 4 (2 + 2) -> PASS.
setup_manual_phase_fixtures 111 222 110 55 5 210 85 6
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 2: screen drops delta 4 <= 4 PASS'
assert_eq "$VOIDS" 0 '#18680 row 2: no VOID'
assert_contains "$(<"${OUT}")" 'PASS  cycle 1 failover: screen drops delta 4 (source=2 target=2, limit 4)' '#18680 row 2: boundary PASS'

# Row 3: Screen drops = 5 (3 + 2) -> FAIL.
setup_manual_phase_fixtures 111 222 110 55 6 210 85 6
run_manual_fabric_path
assert_eq "$FAILED" 1 '#18680 row 3: screen drops delta 5 > 4 FAIL'
assert_eq "$VOIDS" 0 '#18680 row 3: no VOID'
assert_contains "$(<"${ERR}")" 'FAIL  cycle 1 failover: screen drops delta 5 (source=3 target=2) exceeds 4' '#18680 row 3: FAIL message'

# Row 4: Screen drops single-node FAIL (source=0 target=5 and source=5 target=0 both count).
setup_manual_phase_fixtures 111 222 110 55 3 210 85 9
run_manual_fabric_path
assert_eq "$FAILED" 1 '#18680 row 4a: target-only screen drops 5 FAIL'
assert_eq "$VOIDS" 0 '#18680 row 4a: no VOID'
setup_manual_phase_fixtures 111 222 110 55 8 210 85 4
run_manual_fabric_path
assert_eq "$FAILED" 1 '#18680 row 4b: source-only screen drops 5 FAIL'
assert_eq "$VOIDS" 0 '#18680 row 4b: no VOID'

# Row 5: Missing, malformed, or rewound Screen drops -> VOID (never PASS/FAIL).
setup_manual_phase_fixtures 111 222 110 55 0 210 85 - 0 0
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 5a: missing Screen drops is not FAIL'
assert_eq "$VOIDS" 1 '#18680 row 5a: missing Screen drops is VOID'
assert_contains "$(<"${ERR}")" 'cycle 1 failover: node1: unable to read post Screen drops' '#18680 row 5a: VOID detail'

setup_manual_phase_fixtures 111 222 110 55 n/a 210 85 0 0 0
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 5b: malformed Screen drops is not FAIL'
assert_eq "$VOIDS" 1 '#18680 row 5b: malformed Screen drops is VOID'
assert_contains "$(<"${ERR}")" 'cycle 1 failover: node0: unable to read post Screen drops' '#18680 row 5b: VOID detail'

setup_manual_phase_fixtures 111 222 110 55 1 210 85 4 3 4
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 5c: rewound Screen drops is not FAIL'
assert_eq "$VOIDS" 1 '#18680 row 5c: rewound Screen drops is VOID'
assert_contains "$(<"${ERR}")" 'Screen drops counter evidence blind (rewind or malformed pre=3 post=1)' '#18680 row 5c: VOID detail'

# Row 6: Helper-PID guard -> VOID on restart (source or target), one-sided PID, or malformed PID, with no PASS emitted.
setup_manual_phase_fixtures 999 222 100 50 3 200 80 4
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 6a: source helper restart is not FAIL'
assert_eq "$VOIDS" 1 '#18680 row 6a: source helper restart is VOID'
assert_eq "$(<"${OUT}")" "" '#18680 row 6a: no PASS emitted after source helper restart'
assert_contains "$(<"${ERR}")" 'VOID cycle 1 failover: node0: helper restarted inside the window (PID 111 -> 999)' '#18680 row 6a: VOID detail'

setup_manual_phase_fixtures 111 888 100 50 3 200 80 4
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 6b: target helper restart is not FAIL'
assert_eq "$VOIDS" 1 '#18680 row 6b: target helper restart is VOID'
assert_eq "$(<"${OUT}")" "" '#18680 row 6b: no PASS emitted after target helper restart'
assert_contains "$(<"${ERR}")" 'VOID cycle 1 failover: node1: helper restarted inside the window (PID 222 -> 888)' '#18680 row 6b: VOID detail'

setup_manual_phase_fixtures - 222 100 50 3 200 80 4
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 6c: one-sided PID line is not FAIL'
assert_eq "$VOIDS" 1 '#18680 row 6c: one-sided PID line is VOID'
assert_contains "$(<"${ERR}")" 'VOID cycle 1 failover: node0: helper PID evidence blind:' '#18680 row 6c: VOID context'
assert_contains "$(<"${ERR}")" "'PID' missing" '#18680 row 6c: VOID detail'

setup_manual_phase_fixtures n/a 222 100 50 3 200 80 4
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 6d: malformed PID line is not FAIL'
assert_eq "$VOIDS" 1 '#18680 row 6d: malformed PID line is VOID'
assert_contains "$(<"${ERR}")" 'VOID cycle 1 failover: node0: helper PID evidence blind:' '#18680 row 6d: VOID context'
assert_contains "$(<"${ERR}")" "'PID' malformed" '#18680 row 6d: VOID detail'

# Direct status_summary_delta / phase_status_delta PID guard coverage (standalone).
setup_manual_phase_fixtures 999 222 100 50 3 200 80 4
assert_helper_status 2 status_summary_delta \
	"$(cycle_stats_path 1 failover-post "$FW0")" "$(cycle_stats_path 1 failover-pre "$FW0")" \
	"Screen drops" "cycle 1 failover: node0"
assert_contains "$(<"${ERR}")" 'helper restarted inside the window (PID 111 -> 999)' '#18680 row 6e: standalone status_summary_delta PID guard'

# Row 7: Missing Session creates is report-only 'unavailable', never FAIL or VOID.
setup_manual_phase_fixtures 111 222 120 60 3 230 - 4
run_manual_fabric_path
assert_eq "$FAILED" 0 '#18680 row 7: missing Session creates is report-only PASS'
assert_eq "$VOIDS" 0 '#18680 row 7: missing Session creates is not VOID'
assert_contains "$(<"${OUT}")" 'report-only session counters (phase-pre->phase-post): node0 misses=20 creates=10 node1 unavailable' '#18680 row 7: report-only unavailable'
assert_contains "$(<"${OUT}")" 'PASS  cycle 1 failover: screen drops delta 0 (source=0 target=0, limit 4)' '#18680 row 7: screen drops PASS'

# Row 8: Malformed MAX_FAILOVER_SCREEN_DROPS_DELTA -> VOID; leading-zero base-10 (08) -> PASS.
setup_manual_phase_fixtures 111 222 110 55 3 210 85 4
reset_verdict
MAX_FAILOVER_SCREEN_DROPS_DELTA=bogus REQUIRE_STANDBY_READY=0 \
	validate_phase_fabric_path 1 failover "$FW0" node0 "$FW1" node1 >"${OUT}" 2>"${ERR}"
assert_eq "$FAILED" 0 '#18680 row 8: malformed Screen drops limit is not FAIL'
assert_eq "$VOIDS" 1 '#18680 row 8: malformed Screen drops limit is VOID'
assert_contains "$(<"${ERR}")" 'VOID cycle 1 failover: MAX_FAILOVER_SCREEN_DROPS_DELTA is malformed (bogus)' '#18680 row 8: malformed limit detail'

setup_manual_phase_fixtures 111 222 110 55 6 210 85 6
reset_verdict
MAX_FAILOVER_SCREEN_DROPS_DELTA=08 REQUIRE_STANDBY_READY=0 \
	validate_phase_fabric_path 1 failover "$FW0" node0 "$FW1" node1 >"${OUT}" 2>"${ERR}"
assert_eq "$FAILED" 0 '#18680 row 8b: leading-zero MAX_FAILOVER_SCREEN_DROPS_DELTA=08 parsed base-10 PASS'
assert_eq "$VOIDS" 0 '#18680 row 8b: leading-zero MAX_FAILOVER_SCREEN_DROPS_DELTA=08 no VOID'
assert_contains "$(<"${OUT}")" 'PASS  cycle 1 failover: screen drops delta 5 (source=3 target=2, limit 08)' '#18680 row 8b: base-10 PASS detail'

# Row 9: Retired MAX_FAILOVER_SESSION_MISS_DELTA env var (non-empty or empty) is refused at start.
if MAX_FAILOVER_SESSION_MISS_DELTA=64 BPFRX_CLUSTER_ENV="${ROOT}/test/incus/loss-userspace-cluster.env" \
	HA_ASSURANCE_SOURCE_ONLY=1 bash -c 'p="$1"; shift; source "$p"' _ "${ROOT}/scripts/userspace-ha-failover-validation.sh" >"${OUT}" 2>"${ERR}"; then
	retired_rc=0
else
	retired_rc=$?
fi
assert_eq "$retired_rc" 1 '#18680 row 9a: retired MAX_FAILOVER_SESSION_MISS_DELTA=64 must be refused'
assert_contains "$(<"${ERR}")" 'MAX_FAILOVER_SESSION_MISS_DELTA no longer applies (#18680)' '#18680 row 9a: refusal message'

if MAX_FAILOVER_SESSION_MISS_DELTA="" BPFRX_CLUSTER_ENV="${ROOT}/test/incus/loss-userspace-cluster.env" \
	HA_ASSURANCE_SOURCE_ONLY=1 bash -c 'p="$1"; shift; source "$p"' _ "${ROOT}/scripts/userspace-ha-failover-validation.sh" >"${OUT}" 2>"${ERR}"; then
	retired_rc=0
else
	retired_rc=$?
fi
assert_eq "$retired_rc" 1 '#18680 row 9b: retired MAX_FAILOVER_SESSION_MISS_DELTA="" must be refused'
assert_contains "$(<"${ERR}")" 'MAX_FAILOVER_SESSION_MISS_DELTA no longer applies (#18680)' '#18680 row 9b: empty refusal message'

# Row 10: Source-level wiring pin on scripts/userspace-ha-failover-validation.sh.
python3 - "${ROOT}/scripts/userspace-ha-failover-validation.sh" <<'PY' || fail_test 'userspace-ha-failover-validation.sh #18680 wiring pin failed'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
if not re.search(r'^MAX_FAILOVER_SCREEN_DROPS_DELTA="\$\{MAX_FAILOVER_SCREEN_DROPS_DELTA:-4\}"$', text, re.M):
    raise SystemExit("missing default MAX_FAILOVER_SCREEN_DROPS_DELTA=4")
if 'MAX_FAILOVER_SESSION_MISS_DELTA+x' not in text:
    raise SystemExit("missing MAX_FAILOVER_SESSION_MISS_DELTA refusal")
if re.search(r'^MAX_FAILOVER_SESSION_MISS_DELTA=', text, re.M):
    raise SystemExit("retired MAX_FAILOVER_SESSION_MISS_DELTA assignment still present")
body_m = re.search(r'^validate_phase_fabric_path\(\) \{\n.*?^\}\n', text, re.M | re.S)
if not body_m:
    raise SystemExit("missing validate_phase_fabric_path")
body = body_m.group(0)
if body.count('phase_helper_identity_check ') < 2:
    raise SystemExit("validate_phase_fabric_path must guard both nodes with phase_helper_identity_check")
if 'phase_status_delta from_screen_delta "$from_post" "$from_pre" "Screen drops"' not in body:
    raise SystemExit("validate_phase_fabric_path missing from_screen_delta check")
if 'phase_status_delta to_screen_delta "$to_post" "$to_pre" "Screen drops"' not in body:
    raise SystemExit("validate_phase_fabric_path missing to_screen_delta check")
if 'MAX_FAILOVER_SCREEN_DROPS_DELTA' not in body:
    raise SystemExit("validate_phase_fabric_path does not judge MAX_FAILOVER_SCREEN_DROPS_DELTA")
if 'MAX_FAILOVER_SESSION_MISS_DELTA' in body:
    raise SystemExit("validate_phase_fabric_path must not reference MAX_FAILOVER_SESSION_MISS_DELTA")
delta_m = re.search(r'^status_summary_delta\(\) \{\n.*?^\}\n', text, re.M | re.S)
if not delta_m or 'status_summary_same_helper ' not in delta_m.group(0):
    raise SystemExit("status_summary_delta must guard with status_summary_same_helper")
PY

# ── #19114: measured-cell apt-quiet preflight (ha_assert_no_apt_activity) ──
printf 'Measured-cell apt-quiet preflight (#19114)\n'
APT_TMP="${TMP_DIR}/apt-quiet-19114"
mkdir -p "${APT_TMP}/bin"
cat >"${APT_TMP}/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "is-active" ]] || exit 2
unit="${2:?}"
node="${APT_MOCK_NODE:?}"
case "${APT_MOCK_MODE:?}:${node}:${unit}" in
	quiet:*:*|proc-*:*:*)
		if [[ "$unit" == "apt-daily-upgrade.service" && "${APT_MOCK_UNKNOWN:-0}" == 1 ]]; then
			echo "unknown"
			exit 4
		fi
		echo "inactive"
		exit 3
		;;
	daily-activating:tcp:fw0:apt-daily.service)
		echo "activating"
		exit 3
		;;
	upgrade-active:tcp:fw1:apt-daily-upgrade.service)
		echo "active"
		exit 0
		;;
	systemctl-shim-fail:tcp:fw0:apt-daily.service)
		echo "host-tool-shim: refusing systemctl without a current root-owned VM boot-ID proof" >&2
		exit 125
		;;
	*:*:*)
		echo "inactive"
		exit 3
		;;
esac
STUB
cat >"${APT_TMP}/bin/ps" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ " $* " == *" -ww "* ]] || { echo "ps must pass -ww to avoid 80-col truncation: $*" >&2; exit 2; }
node="${APT_MOCK_NODE:?}"
if [[ "${APT_MOCK_MODE:?}" == "ps-fail" && "$node" == "tcp:fw1" ]]; then
	echo "ps: /proc unavailable" >&2
	exit 1
fi
cat <<'PS'
    1 /sbin/init
  200 /usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal
  210 /usr/bin/tcpdump -w /tmp/capture.pcap
  220 /usr/local/bin/xpf-adapter --run
  230 /bin/bash -c echo apt-get update is mentioned only in a string
PS
case "${APT_MOCK_MODE}:${node}" in
	proc-unattended:tcp:fw0)
		echo " 4102 /usr/bin/python3 -Es /usr/bin/unattended-upgrade"
		;;
	proc-apt-get:tcp:fw1)
		echo " 4201 /usr/bin/apt-get -y install foo"
		;;
	proc-dpkg:tcp:fw0)
		echo " 4301 /usr/bin/dpkg --configure -a"
		;;
	proc-daily-script:tcp:fw1)
		echo " 4401 /bin/sh /usr/lib/apt/apt.systemd.daily update"
		;;
	proc-env-apt:tcp:fw0)
		echo " 4501 /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get update"
		;;
esac
STUB
chmod +x "${APT_TMP}/bin/systemctl" "${APT_TMP}/bin/ps"

run_apt_quiet_case() {
	local mode="$1" out_file="${APT_TMP}/out" err_file="${APT_TMP}/err" rc=0
	shift
	: >"$out_file"
	: >"$err_file"
	set +e
	(
		incus() {
			[[ "${1:-}" == "exec" ]] || return 1
			local n="$2"
			shift 2
			[[ "${1:-}" == "--" ]] && shift
			if [[ "$mode" == "exec-fail" && "$n" == "tcp:fw1" ]]; then
				echo "Error: websocket: close 1006" >&2
				return 1
			fi
			PATH="${APT_TMP}/bin:$PATH" APT_MOCK_MODE="$mode" APT_MOCK_NODE="$n" "$@"
		}
		ha_assert_no_apt_activity "$@"
	) >"$out_file" 2>"$err_file"
	rc=$?
	set -e
	APT_LAST_RC="$rc"
	APT_LAST_OUT="$(<"$out_file")"
	APT_LAST_ERR="$(<"$err_file")"
}

# 1. Quiet cluster (including benign unattended-upgrade-shutdown, capture, adapter, bash -c): PASS (rc 0).
run_apt_quiet_case quiet tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 0 'apt-quiet: quiet cluster returns 0'
assert_eq "$APT_LAST_OUT" '' 'apt-quiet: quiet cluster produces no stdout'
assert_eq "$APT_LAST_ERR" '' 'apt-quiet: quiet cluster produces no stderr'

# 2. Unknown unit state (unit absent) is also quiet: PASS (rc 0).
APT_MOCK_UNKNOWN=1 run_apt_quiet_case quiet tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 0 'apt-quiet: unknown (absent) unit state is treated as quiet'

# 3. Type=oneshot apt-daily.service in activating state (rc=3) on fw0: VOID (rc 2) naming node and unit.
run_apt_quiet_case daily-activating tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: activating apt-daily.service VOIDs with rc 2'
assert_eq "$APT_LAST_OUT" '' 'apt-quiet: VOID produces empty stdout'
assert_contains "$APT_LAST_ERR" 'tcp:fw0' 'apt-quiet: activating apt-daily diagnostic names tcp:fw0'
assert_contains "$APT_LAST_ERR" 'active units: apt-daily.service=activating' 'apt-quiet: activating apt-daily diagnostic classifies unit as active'
assert_contains "$APT_LAST_ERR" 'ABORT_CAUSE=apt-quiet:' 'apt-quiet: emits ABORT_CAUSE for harness-result.sh'

# 4. Active apt-daily-upgrade.service on fw1 only: VOID (rc 2) naming fw1 and unit, not fw0.
run_apt_quiet_case upgrade-active tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: active apt-daily-upgrade.service VOIDs with rc 2'
assert_contains "$APT_LAST_ERR" 'tcp:fw1' 'apt-quiet: active upgrade diagnostic names tcp:fw1'
assert_contains "$APT_LAST_ERR" 'active units: apt-daily-upgrade.service=active' 'apt-quiet: active upgrade diagnostic classifies unit as active'
[[ "$APT_LAST_ERR" != *"tcp:fw0"* ]] || fail_test "apt-quiet: unexpectedly blamed quiet tcp:fw0: $APT_LAST_ERR"

# 5. Active unattended-upgrade Python script, apt-get, dpkg, apt.systemd.daily, env+apt-get: VOID (rc 2).
run_apt_quiet_case proc-unattended tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: running unattended-upgrade process VOIDs with rc 2'
assert_contains "$APT_LAST_ERR" 'unattended-upgrade(pid=4102)' 'apt-quiet: diagnostic names unattended-upgrade pid'

run_apt_quiet_case proc-apt-get tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: running apt-get process VOIDs with rc 2'
assert_contains "$APT_LAST_ERR" 'apt-get(pid=4201)' 'apt-quiet: diagnostic names apt-get pid'

run_apt_quiet_case proc-dpkg tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: running dpkg process VOIDs with rc 2'
assert_contains "$APT_LAST_ERR" 'dpkg(pid=4301)' 'apt-quiet: diagnostic names dpkg pid'

run_apt_quiet_case proc-daily-script tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: running apt.systemd.daily script VOIDs with rc 2'
assert_contains "$APT_LAST_ERR" 'apt.systemd.daily(pid=4401)' 'apt-quiet: diagnostic names apt.systemd.daily pid'

run_apt_quiet_case proc-env-apt tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: env-wrapped apt-get VOIDs with rc 2'
assert_contains "$APT_LAST_ERR" 'apt-get(pid=4501)' 'apt-quiet: diagnostic names env-wrapped apt-get pid'

# 6. Fail-closed on unreachable node, refused systemctl shim, failed ps, or zero arguments.
run_apt_quiet_case exec-fail tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: incus exec failure fails closed with rc 2'
assert_contains "$APT_LAST_ERR" 'tcp:fw1: probe failed' 'apt-quiet: exec failure names node'

run_apt_quiet_case systemctl-shim-fail tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: unreadable systemctl fails closed with rc 2'
assert_contains "$APT_LAST_ERR" 'unreadable units:' 'apt-quiet: systemctl failure names unreadable unit'

run_apt_quiet_case ps-fail tcp:fw0 tcp:fw1
assert_eq "$APT_LAST_RC" 2 'apt-quiet: ps failure fails closed with rc 2'
assert_contains "$APT_LAST_ERR" 'ps failed:' 'apt-quiet: ps failure names reason'

run_apt_quiet_case quiet
assert_eq "$APT_LAST_RC" 2 'apt-quiet: zero arguments fails closed with rc 2'

# 7. Measured-cell wiring checks.
for wired in \
	"${ROOT}/test/incus/with-cluster.sh" \
	"${ROOT}/test/incus/test-failover.sh" \
	"${ROOT}/test/incus/rg-move-soak.sh" \
	"${ROOT}/test/incus/iperf-matrix.sh" \
	"${ROOT}/test/incus/test-ha-crash.sh"; do
	grep -q 'ha_assert_no_apt_activity' "$wired" \
		|| fail_test "apt-quiet wiring missing in ${wired}"
done

# ── #18757: HA smoke teardown manual-hold reset + verify + structural census ──
printf '#18757 HA smoke teardown reset and verify Manual failover holds\n'

TD_DIR="${TMP_DIR}/teardown-18757"
mkdir -p "${TD_DIR}/bin" "${TD_DIR}/state"
cat >"${TD_DIR}/bin/incus" <<'STUB_INCUS'
#!/usr/bin/env bash
set -euo pipefail
state="${TD_STATE:?}"
[[ "$1" == exec ]] || exit 2
node="$2"
shift 2
[[ "${1:-}" == -- ]] && shift
cli_bin="$1"
shift
[[ "$1" == -c ]] && shift
cmd="$1"
printf '%s|%s|%s\n' "$node" "$cli_bin" "$cmd" >>"${state}/calls.log"
reset_pat='^request chassis cluster failover reset redundancy-group ([0-9]+)$'
if [[ "$cmd" =~ $reset_pat ]]; then
	rg="${BASH_REMATCH[1]}"
	if [[ ! -f "${state}/stuck.${node}.${rg}" ]]; then
		rm -f "${state}/hold.${node}.${rg}"
	fi
	printf 'Manual failover reset for redundancy group %s\n' "$rg"
	exit 0
fi
if [[ "$cmd" == "show chassis cluster status" ]]; then
	if [[ -f "${state}/fail_status.${node}" ]]; then
		exit 1
	fi
	if [[ -f "${state}/empty_status.${node}" ]]; then
		exit 0
	fi
	local_node=node0 peer_node=node1
	[[ "$node" == *fw1 ]] && { local_node=node1; peer_node=node0; }
	printf 'Cluster ID: 22\nNode name: %s\n\n' "$local_node"
	printf 'Node   Priority Status         Preempt  Manual   Monitor-failures\n\n'
	for rg in 0 1 2; do
		printf 'Redundancy group: %s , Failover count: 4\n' "$rg"
		if [[ -f "${state}/hold.${node}.${rg}" ]]; then
			printf '%-6s %-8s %-14s %-8s %-8s %s\n' "$local_node" 100 secondary-hold no yes None
		else
			role=primary
			[[ "$local_node" == node1 ]] && role=secondary
			printf '%-6s %-8s %-14s %-8s %-8s %s\n' "$local_node" 200 "$role" no no None
		fi
		printf '  Takeover ready: yes\n  Transfer ready: yes\n  Forwarding: rg-active=active\n'
		# Peer row always prints Manual=no in production (unsynced local state).
		printf '%-6s %-8s %-14s %-8s %-8s %s\n\n' "$peer_node" 100 secondary no no None
	done
	exit 0
fi
exit 0
STUB_INCUS
chmod +x "${TD_DIR}/bin/incus"

td_reset_state() {
	rm -rf "${TD_DIR}/state"
	mkdir -p "${TD_DIR}/state"
	: >"${TD_DIR}/state/calls.log"
	: >"${OUT}"
	: >"${ERR}"
}

# Case 1: holds on BOTH nodes (fw1 RG0 secondary-hold + fw0 RG1) are cleared
# and verified clean after reset.
td_reset_state
touch "${TD_DIR}/state/hold.loss:fw1.0" "${TD_DIR}/state/hold.loss:fw0.1"
if PATH="${TD_DIR}/bin:$PATH" TD_STATE="${TD_DIR}/state" \
	ha_teardown_reset_manual_holds loss:fw0 loss:fw1 0 1 2 >"${OUT}" 2>"${ERR}"; then
	td_rc=0
else
	td_rc=$?
fi
assert_eq "$td_rc" 0 '#18757 teardown passes when both nodes clear Manual=yes'
assert_eq "$(<"${ERR}")" "" '#18757 clean teardown emits no warning'
for rg in 0 1 2; do
	for node in loss:fw0 loss:fw1; do
		grep -qxF "${node}|cli|request chassis cluster failover reset redundancy-group ${rg}" "${TD_DIR}/state/calls.log" ||
			fail_test "#18757 missing reset for ${node} RG${rg}"
	done
done
# Verify status reads happened AFTER all 6 resets on both nodes.
last_reset_ln="$(grep -n 'failover reset redundancy-group' "${TD_DIR}/state/calls.log" | tail -1 | cut -d: -f1)"
first_status_ln="$(grep -n 'show chassis cluster status' "${TD_DIR}/state/calls.log" | head -1 | cut -d: -f1)"
[[ -n "$last_reset_ln" && -n "$first_status_ln" && "$first_status_ln" -gt "$last_reset_ln" ]] ||
	fail_test "#18757 status verification must run after all resets (last_reset=${last_reset_ln:-none}, first_status=${first_status_ln:-none})"
grep -qxF 'loss:fw0|cli|show chassis cluster status' "${TD_DIR}/state/calls.log" ||
	fail_test '#18757 missing status verification on fw0'
grep -qxF 'loss:fw1|cli|show chassis cluster status' "${TD_DIR}/state/calls.log" ||
	fail_test '#18757 missing status verification on fw1'

# Case 2: stuck Manual=yes on peer (fw1 RG0) is reported clearly with node+RG
# and never silently hidden or retried into hiding.
td_reset_state
touch "${TD_DIR}/state/hold.loss:fw1.0" "${TD_DIR}/state/stuck.loss:fw1.0"
if PATH="${TD_DIR}/bin:$PATH" TD_STATE="${TD_DIR}/state" \
	ha_teardown_reset_manual_holds loss:fw0 loss:fw1 0 1 2 >"${OUT}" 2>"${ERR}"; then
	td_rc=0
else
	td_rc=$?
fi
assert_eq "$td_rc" 1 '#18757 stuck Manual=yes on peer returns status 1'
assert_contains "$(<"${ERR}")" 'loss:fw1' '#18757 stuck diagnostic names peer instance'
assert_contains "$(<"${ERR}")" 'node1 RG0' '#18757 stuck diagnostic names node and RG'
assert_contains "$(<"${ERR}")" 'Manual=yes' '#18757 stuck diagnostic names Manual=yes'
assert_eq "$(grep -c 'loss:fw1|cli|request chassis cluster failover reset redundancy-group 0' "${TD_DIR}/state/calls.log")" 1 \
	'#18757 stuck hold is reported, not silently repaired in a retry loop'

# Case 3: unreadable status on peer fails closed (status 2, names node).
td_reset_state
touch "${TD_DIR}/state/fail_status.loss:fw1"
if PATH="${TD_DIR}/bin:$PATH" TD_STATE="${TD_DIR}/state" \
	ha_teardown_reset_manual_holds loss:fw0 loss:fw1 0 1 2 >"${OUT}" 2>"${ERR}"; then
	td_rc=0
else
	td_rc=$?
fi
assert_eq "$td_rc" 2 '#18757 unreadable peer status returns status 2'
assert_contains "$(<"${ERR}")" 'loss:fw1' '#18757 unreadable status diagnostic names node'

# Case 4: SIGTERM routes through EXIT trap and clears both nodes' holds.
td_reset_state
touch "${TD_DIR}/state/hold.loss:fw0.1" "${TD_DIR}/state/hold.loss:fw1.1"
PATH="${TD_DIR}/bin:$PATH" TD_STATE="${TD_DIR}/state" bash -c '
	set -euo pipefail
	source "$1"
	cleanup() {
		local rc=$?
		trap - EXIT INT TERM
		ha_teardown_reset_manual_holds loss:fw0 loss:fw1 1 || true
		exit "$rc"
	}
	trap cleanup EXIT
	trap "exit 130" INT
	trap "exit 143" TERM
	kill -TERM "$$"
' _ "${ROOT}/test/incus/ha-assurance-lib.sh" >"${OUT}" 2>"${ERR}" && td_rc=0 || td_rc=$?
assert_eq "$td_rc" 143 '#18757 SIGTERM preserves exit 143 after teardown'
[[ ! -e "${TD_DIR}/state/hold.loss:fw0.1" && ! -e "${TD_DIR}/state/hold.loss:fw1.1" ]] ||
	fail_test '#18757 SIGTERM teardown did not clear Manual holds on both nodes'

# Case 4b: parser edge cases — (local: ...) peer rows, missing RG (rc=2),
# RG 1 vs RG 10 non-collision, invalid RG rejected before any CLI reset, and
# HA_TEARDOWN_CLI_RUNNER custom runner dispatch (with closed stdin).
TD_EDGE_STATUS='Cluster ID: 22
Node name: node0

Node   Priority Status         Preempt  Manual   Monitor-failures

Redundancy group: 1 , Failover count: 2
node0  200      primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=active
node1  100      secondary-hold (local: peer override) no       no       None

Redundancy group: 10 , Failover count: 1
node0  100      secondary-hold no       yes      None
node1  200      primary        no       no       None
'
assert_helper_status 0 bash -c 'source "$1"; printf "%s" "$2" | ha_status_manual_holds_for_rgs 1' _ \
	"${ROOT}/test/incus/ha-assurance-lib.sh" "$TD_EDGE_STATUS"
assert_helper_status 1 bash -c 'source "$1"; printf "%s" "$2" | ha_status_manual_holds_for_rgs 10' _ \
	"${ROOT}/test/incus/ha-assurance-lib.sh" "$TD_EDGE_STATUS"
assert_contains "$(<"${OUT}")" 'node0 RG10 status=secondary-hold Manual=yes' '#18757 RG 10 hold detected without colliding with RG 1'
assert_helper_status 2 bash -c 'source "$1"; printf "%s" "$2" | ha_status_manual_holds_for_rgs 2' _ \
	"${ROOT}/test/incus/ha-assurance-lib.sh" "$TD_EDGE_STATUS"
assert_contains "$(<"${ERR}")" 'lacking local node0 row in status output: 2' '#18757 missing RG returns rc=2'

# Case 4c: local-node row verification & combined hold+missing reporting (#18757).
# (a) Peer-only row (Node name: node0 present, only node1 row present) fails closed rc=2.
TD_PEER_ONLY_STATUS='Cluster ID: 22
Node name: node0

Node   Priority Status         Preempt  Manual   Monitor-failures

Redundancy group: 1 , Failover count: 2
node1  200      primary        no       no       None
'
assert_helper_status 2 bash -c 'source "$1"; printf "%s" "$2" | ha_status_manual_holds_for_rgs 1' _ \
	"${ROOT}/test/incus/ha-assurance-lib.sh" "$TD_PEER_ONLY_STATUS"
assert_contains "$(<"${ERR}")" 'lacking local node0 row in status output: 1' '#18757 peer-only row fails closed rc=2'

# (a2) Duplicate local-node row in same RG fails closed rc=2.
TD_DUP_LOCAL_STATUS='Cluster ID: 22
Node name: node0

Redundancy group: 1 , Failover count: 2
node0  200      primary        no       no       None
node0  100      secondary      no       no       None
'
assert_helper_status 2 bash -c 'source "$1"; printf "%s" "$2" | ha_status_manual_holds_for_rgs 1' _ \
	"${ROOT}/test/incus/ha-assurance-lib.sh" "$TD_DUP_LOCAL_STATUS"
assert_contains "$(<"${ERR}")" 'lacking local node0 row in status output: 1' '#18757 duplicate local row fails closed rc=2'

# (b) RG0 Manual=yes + RG2 missing STILL prints RG0 hold on stdout AND returns rc=2.
TD_HOLD_AND_MISSING='Cluster ID: 22
Node name: node0

Redundancy group: 0 , Failover count: 3
node0  100      secondary-hold no       yes      None
node1  200      primary        no       no       None
'
assert_helper_status 2 bash -c 'source "$1"; printf "%s" "$2" | ha_status_manual_holds_for_rgs 0 2' _ \
	"${ROOT}/test/incus/ha-assurance-lib.sh" "$TD_HOLD_AND_MISSING"
assert_contains "$(<"${OUT}")" 'node0 RG0 status=secondary-hold Manual=yes' '#18757 combined hold+missing still emits RG0 hold'
assert_contains "$(<"${ERR}")" 'lacking local node0 row in status output: 2' '#18757 combined hold+missing still reports missing RG2'

# Verify ha_verify_no_manual_holds surfaces BOTH hold and unreadable warnings when combined.
td_reset_state
td_combined_runner() {
	local node="$1" cmd="$2"
	if [[ "$cmd" == "show chassis cluster status" ]]; then
		if [[ "$node" == "comb-fw0" ]]; then
			printf '%s\n' "$TD_HOLD_AND_MISSING"
		else
			printf 'Cluster ID: 22\nNode name: node1\n\nRedundancy group: 0 , Failover count: 1\nnode1 200 primary no no None\nRedundancy group: 2 , Failover count: 1\nnode1 200 primary no no None\n'
		fi
	fi
}
if HA_TEARDOWN_CLI_RUNNER=td_combined_runner \
	ha_verify_no_manual_holds comb-fw0 comb-fw1 0 2 >"${OUT}" 2>"${ERR}"; then
	td_rc=0
else
	td_rc=$?
fi
assert_eq "$td_rc" 2 '#18757 combined hold+missing in verify returns rc=2'
assert_contains "$(<"${ERR}")" 'comb-fw0 still reports node0 RG0 status=secondary-hold Manual=yes' '#18757 verify surfaces RG0 hold even when RG2 missing'
assert_contains "$(<"${ERR}")" 'comb-fw0 status unreadable for RG(s) 0 2' '#18757 verify also surfaces missing RG2'

td_reset_state
if PATH="${TD_DIR}/bin:$PATH" TD_STATE="${TD_DIR}/state" \
	ha_teardown_reset_manual_holds loss:fw0 loss:fw1 "1;bad" >"${OUT}" 2>"${ERR}"; then
	td_rc=0
else
	td_rc=$?
fi
assert_eq "$td_rc" 2 '#18757 non-numeric RG id rejected with rc=2'
assert_eq "$(wc -l <"${TD_DIR}/state/calls.log")" 0 '#18757 invalid RG id rejected before issuing any CLI reset'

# Glob pattern "*" must not expand via unquoted word splitting.
td_reset_state
if PATH="${TD_DIR}/bin:$PATH" TD_STATE="${TD_DIR}/state" \
	ha_teardown_reset_manual_holds loss:fw0 loss:fw1 "*" >"${OUT}" 2>"${ERR}"; then
	td_rc=0
else
	td_rc=$?
fi
assert_eq "$td_rc" 2 '#18757 glob pattern RG id rejected with rc=2 without globbing'
assert_eq "$(wc -l <"${TD_DIR}/state/calls.log")" 0 '#18757 glob pattern rejected before issuing any CLI reset'

td_reset_state
td_custom_runner() {
	local node="$1" cmd="$2"
	# Verify stdin is redirected from /dev/null (no outer stdin drained).
	local extra=""
	IFS= read -r extra || true
	printf 'RUNNER|%s|%s|stdin=%s\n' "$node" "$cmd" "$extra" >>"${TD_DIR}/state/calls.log"
	if [[ "$cmd" == "show chassis cluster status" ]]; then
		printf 'Redundancy group: 1 , Failover count: 1\nnode0 200 primary no no None\nnode1 100 secondary no no None\n'
	fi
}
if printf 'MUST_NOT_DRAIN\n' | HA_TEARDOWN_CLI_RUNNER=td_custom_runner \
	ha_teardown_reset_manual_holds custom-fw0 custom-fw1 1 >"${OUT}" 2>"${ERR}"; then
	td_rc=0
else
	td_rc=$?
fi
assert_eq "$td_rc" 0 '#18757 HA_TEARDOWN_CLI_RUNNER dispatches reset and verify cleanly'
grep -qxF 'RUNNER|custom-fw0|request chassis cluster failover reset redundancy-group 1|stdin=' "${TD_DIR}/state/calls.log" ||
	fail_test '#18757 custom runner missing fw0 reset or drained stdin'
grep -qxF 'RUNNER|custom-fw1|show chassis cluster status|stdin=' "${TD_DIR}/state/calls.log" ||
	fail_test '#18757 custom runner missing fw1 status check or drained stdin'

# Case 4d: custom HA_TEARDOWN_CLI_RUNNER timeout enforcement (behavioral).
# Stub `sg` to hang; userspace_teardown_cli (sourced from userspace-ha-failover-validation.sh)
# must time out with rc=124 under HA_TEARDOWN_CLI_TIMEOUT=1.
mkdir -p "${TD_DIR}/hangbin"
cat >"${TD_DIR}/hangbin/sg" <<'STUB_SG'
#!/usr/bin/env bash
sleep 30
STUB_SG
chmod +x "${TD_DIR}/hangbin/sg"
if PATH="${TD_DIR}/hangbin:$PATH" HA_TEARDOWN_CLI_TIMEOUT=1 \
	userspace_teardown_cli loss:fw0 "show chassis cluster status" >"${OUT}" 2>"${ERR}"; then
	td_rc=0
else
	td_rc=$?
fi
assert_eq "$td_rc" 124 '#18757 userspace_teardown_cli enforces HA_TEARDOWN_CLI_TIMEOUT via timeout'

# Case 4e: wg-interop.sh wg_record_failover_rgs + wg_reset_manual_holds union
# both WG_FAILOVER_RGS and ${EVID}/failover-rgs without shadowing, and preserve
# multiline RG lists (e.g., ensure_wg_mastership()'s sed output $'0\n1\n2').
WG_HELPERS="${TD_DIR}/wg-helpers.sh"
python3 - "${ROOT}/test/incus/wg-interop.sh" "$WG_HELPERS" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
blocks = []
for name in ("wg_record_failover_rgs", "wg_reset_manual_holds"):
    m = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    assert m, f"cannot extract {name} from wg-interop.sh"
    blocks.append(m.group(0))
pathlib.Path(sys.argv[2]).write_text("".join(blocks), encoding="utf-8")
PY
td_reset_state
mkdir -p "${TD_DIR}/wg-evid"
printf '1\n2\n' >"${TD_DIR}/wg-evid/failover-rgs"
bash -c '
	set -euo pipefail
	source "$1"
	source "$2"
	EVID="$3"
	WG_STATE="$4"
	FW0="wg-fw0"
	FW1="wg-fw1"
	WG_FAILOVER_RGS="0"
	wg_teardown_cli() {
		printf "%s|%s\n" "$1" "$2" >>"${WG_STATE}/calls.log"
		if [[ "$2" == "show chassis cluster status" ]]; then
			local ln=node0
			[[ "$1" == wg-fw1 ]] && ln=node1
			printf "Cluster ID: 22\nNode name: %s\n\n" "$ln"
			for rg in 0 1 2; do
				printf "Redundancy group: %s , Failover count: 1\n%s 200 primary no no None\n" "$rg" "$ln"
			done
		fi
	}
	wg_reset_manual_holds
' _ "${ROOT}/test/incus/ha-assurance-lib.sh" "$WG_HELPERS" "${TD_DIR}/wg-evid" "${TD_DIR}/state" >"${OUT}" 2>"${ERR}"
assert_eq "$(<"${ERR}")" "" '#18757 wg_reset_manual_holds union+multiline verify clean'
for rg in 0 1 2; do
	for node in wg-fw0 wg-fw1; do
		grep -qxF "${node}|request chassis cluster failover reset redundancy-group ${rg}" "${TD_DIR}/state/calls.log" ||
			fail_test "#18757 wg_reset_manual_holds union+multiline missed ${node} RG${rg}"
	done
done
grep -qxF 'wg-fw0|show chassis cluster status' "${TD_DIR}/state/calls.log" ||
	fail_test '#18757 wg_reset_manual_holds union+multiline missed fw0 verify'
grep -qxF 'wg-fw1|show chassis cluster status' "${TD_DIR}/state/calls.log" ||
	fail_test '#18757 wg_reset_manual_holds union+multiline missed fw1 verify'

# Multiline wg_record_failover_rgs $'0\n1\n2' (ensure_wg_mastership sed output).
td_reset_state
rm -rf "${TD_DIR}/wg-evid-ml"
mkdir -p "${TD_DIR}/wg-evid-ml"
bash -c '
	set -euo pipefail
	source "$1"
	source "$2"
	EVID="$3"
	WG_STATE="$4"
	FW0="wg-fw0"
	FW1="wg-fw1"
	WG_FAILOVER_RGS=""
	wg_teardown_cli() {
		printf "%s|%s\n" "$1" "$2" >>"${WG_STATE}/calls.log"
		if [[ "$2" == "show chassis cluster status" ]]; then
			local ln=node0
			[[ "$1" == wg-fw1 ]] && ln=node1
			printf "Cluster ID: 22\nNode name: %s\n\n" "$ln"
			for rg in 0 1 2; do
				printf "Redundancy group: %s , Failover count: 1\n%s 200 primary no no None\n" "$rg" "$ln"
			done
		fi
	}
	wg_record_failover_rgs $'\''0\n1\n2'\''
	wg_reset_manual_holds
' _ "${ROOT}/test/incus/ha-assurance-lib.sh" "$WG_HELPERS" "${TD_DIR}/wg-evid-ml" "${TD_DIR}/state" >"${OUT}" 2>"${ERR}"
assert_eq "$(<"${ERR}")" "" '#18757 wg_record_failover_rgs multiline verify clean'
for rg in 0 1 2; do
	for node in wg-fw0 wg-fw1; do
		grep -qxF "${node}|request chassis cluster failover reset redundancy-group ${rg}" "${TD_DIR}/state/calls.log" ||
			fail_test "#18757 wg_record_failover_rgs multiline missed ${node} RG${rg}"
	done
done
grep -qxF 'wg-fw0|show chassis cluster status' "${TD_DIR}/state/calls.log" ||
	fail_test '#18757 wg_record_failover_rgs multiline missed fw0 verify'
grep -qxF 'wg-fw1|show chassis cluster status' "${TD_DIR}/state/calls.log" ||
	fail_test '#18757 wg_record_failover_rgs multiline missed fw1 verify'

# Case 5: static/structural census — EVERY HA smoke harness issuing an operator
# `request chassis cluster failover redundancy-group ...` (non-reset) or calling
# `deploy_restore_fw0_primary` invokes `ha_teardown_reset_manual_holds` from an
# EXIT/INT/TERM trap (and rg_move_soak.py calls reset_manual_holds in finally),
# every custom HA_TEARDOWN_CLI_RUNNER enforces HA_TEARDOWN_CLI_TIMEOUT, and the
# stale comment is gone.
python3 - "${ROOT}" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])

def check_shell_harness(path: pathlib.Path, text: str):
    """Return list of structural violations for a shell harness that issues
    an operator failover redundancy-group command or calls deploy_restore_fw0_primary."""
    issues_failover = False
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        if "failover reset redundancy-group" in line:
            continue
        if re.search(r"request chassis cluster failover redundancy-group\b", line):
            issues_failover = True
            break
        if re.search(r"\bdeploy_restore_fw0_primary\b", line):
            issues_failover = True
            break
    if not issues_failover:
        return []
    violations = []
    if "ha_teardown_reset_manual_holds" not in text:
        violations.append("missing ha_teardown_reset_manual_holds teardown call")
    if "ha-assurance-lib.sh" not in text:
        violations.append("missing ha-assurance-lib.sh source")
    # Library-only fixture (ipsec-9506-fixture.sh) is invoked by caller traps;
    # every runnable harness must trap EXIT (and INT/TERM).
    if path.name != "ipsec-9506-fixture.sh":
        if not re.search(r"^\s*trap\b.*\bEXIT\b", text, re.M):
            violations.append("missing EXIT trap")
        if not re.search(r"^\s*trap\b.*\bINT\b", text, re.M) or not re.search(r"^\s*trap\b.*\bTERM\b", text, re.M):
            violations.append("missing INT/TERM trap routing to teardown")
    return violations

def check_custom_runners(path: pathlib.Path, text: str):
    """Every custom HA_TEARDOWN_CLI_RUNNER function must bound sg incus-admin
    with timeout \"${HA_TEARDOWN_CLI_TIMEOUT:-15}\"."""
    runners = sorted(set(re.findall(r"HA_TEARDOWN_CLI_RUNNER=([A-Za-z_][A-Za-z0-9_]*)", text)))
    violations = []
    for fn in runners:
        m = re.search(rf"^{fn}\(\)\s*\{{\n(.*?)^\}}\n", text, re.M | re.S)
        if not m:
            violations.append(f"cannot locate custom runner definition {fn}()")
            continue
        body = m.group(1)
        if 'timeout "${HA_TEARDOWN_CLI_TIMEOUT:-15}"' not in body:
            violations.append(f"custom runner {fn}() missing bounded timeout \"${{HA_TEARDOWN_CLI_TIMEOUT:-15}}\"")
        if "sg incus-admin" in body and not re.search(r'timeout\s+"\$\{HA_TEARDOWN_CLI_TIMEOUT:-15\}"[^\n]*sg incus-admin', body):
            violations.append(f"custom runner {fn}() does not wrap sg incus-admin with HA_TEARDOWN_CLI_TIMEOUT")
    return runners, violations

# Positive controls: synthetic bad harnesses MUST be caught so this census can
# never pass vacuously.
synthetic_bad = """#!/usr/bin/env bash
incus exec "$FW0" -- cli -c 'request chassis cluster failover redundancy-group 1 node 0'
"""
ctrl_violations = check_shell_harness(pathlib.Path("synthetic-bad.sh"), synthetic_bad)
assert len(ctrl_violations) == 4, f"positive control did not flag all 4 defects: {ctrl_violations}"

synthetic_bad_restore = """#!/usr/bin/env bash
deploy_restore_fw0_primary "preflight"
"""
ctrl_restore_violations = check_shell_harness(pathlib.Path("synthetic-restore.sh"), synthetic_bad_restore)
assert len(ctrl_restore_violations) == 4, f"deploy_restore_fw0_primary positive control failed: {ctrl_restore_violations}"

synthetic_bad_runner = """#!/usr/bin/env bash
bad_teardown_cli() {
    sg incus-admin -c "incus exec $1 -- cli -c $2"
}
HA_TEARDOWN_CLI_RUNNER=bad_teardown_cli ha_teardown_reset_manual_holds fw0 fw1 0
"""
_, ctrl_runner_violations = check_custom_runners(pathlib.Path("synthetic-runner.sh"), synthetic_bad_runner)
assert ctrl_runner_violations, "custom runner positive control did not catch unbounded sg incus-admin"

skip_names = {"deploy-lib.sh", "ha-assurance-lib.sh"}
candidates = sorted(root.glob("test/incus/*.sh")) + sorted(root.glob("scripts/userspace-*.sh"))
checked = []
checked_runners = []
failures = []
for path in candidates:
    if path.name.endswith("-selftest.sh") or path.name in skip_names:
        continue
    text = path.read_text(encoding="utf-8")
    runners, rv = check_custom_runners(path, text)
    if rv:
        failures.append(f"{path.relative_to(root)}: {'; '.join(rv)}")
    for fn in runners:
        checked_runners.append(f"{path.relative_to(root)}:{fn}")
    # Also check ipsec-9506-fixture.sh callers that invoke fix9506_rg_failover or fix9506_setup.
    if ("fix9506_rg_failover" in text or "fix9506_setup" in text) and path.name != "ipsec-9506-fixture.sh":
        if "fix9506_teardown" not in text:
            failures.append(f"{path.relative_to(root)}: calls fix9506_rg_failover/fix9506_setup without fix9506_teardown")
        if not re.search(r"^\s*trap\b.*\bEXIT\b", text, re.M) or not re.search(r"^\s*trap\b.*\bTERM\b", text, re.M):
            failures.append(f"{path.relative_to(root)}: calls fix9506_rg_failover/fix9506_setup without EXIT/INT/TERM trap")
        checked.append(str(path.relative_to(root)))
        continue
    v = check_shell_harness(path, text)
    if v:
        failures.append(f"{path.relative_to(root)}: {'; '.join(v)}")
    else:
        for line in text.splitlines():
            if not line.lstrip().startswith("#") and "failover reset redundancy-group" not in line and (
                re.search(r"request chassis cluster failover redundancy-group\b", line)
                or re.search(r"\bdeploy_restore_fw0_primary\b", line)
            ):
                checked.append(str(path.relative_to(root)))
                break

# Check rg_move_soak.py too.
soak_path = root / "test/incus/rg_move_soak.py"
soak_text = soak_path.read_text(encoding="utf-8")
if "def reset_manual_holds(" not in soak_text or "self.reset_manual_holds(" not in soak_text:
    failures.append("test/incus/rg_move_soak.py: missing reset_manual_holds teardown")
checked.append("test/incus/rg_move_soak.py")

# Stale comment must be gone from test-failover.sh and deploy-lib.sh (#18757).
for rel in ("test/incus/test-failover.sh", "test/incus/deploy-lib.sh"):
    t = (root / rel).read_text(encoding="utf-8")
    if "ManualFailover blocks election even when the peer is lost" in t:
        failures.append(f"{rel}: stale comment 'ManualFailover blocks election even when the peer is lost' still present")

assert len(checked) >= 17, f"expected >= 17 audited HA harnesses, found only {len(checked)}: {checked}"
assert len(checked_runners) >= 5, f"expected >= 5 custom HA_TEARDOWN_CLI_RUNNERs, found only {len(checked_runners)}: {checked_runners}"
if failures:
    for item in failures:
        print(f"FAIL #18757 census: {item}", file=sys.stderr)
    raise SystemExit(1)
print(f"#18757 structural census: {len(checked)} HA harnesses and {len(checked_runners)} custom runners verified clean")
PY
