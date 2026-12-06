#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ORIG_ARGS=("$@")
ENV_FILE="${BPFRX_CLUSTER_ENV:-${PROJECT_ROOT}/test/incus/loss-userspace-cluster.env}"
OUTPUT_DIR="${OUTPUT_DIR:-/var/worktrees/.cache/tmpdir/userspace-perf-compare}"
IPERF_METRICS="${PROJECT_ROOT}/scripts/iperf-json-metrics.py"

CLI_ENV_FILE_SET=0
CLI_ENV_FILE=""
CLI_IPERF_DURATION_SET=0
CLI_IPERF_DURATION=""
CLI_IPERF_PARALLEL_SET=0
CLI_IPERF_PARALLEL=""
CLI_IPERF_PORT_SET=0
CLI_IPERF_PORT=""
CLI_ALLOW_SHAPED_PORT_SET=0
CLI_ALLOW_SHAPED_PORT=""

require_arg_value() {
	local flag="$1"
	local remaining="$2"
	if (( remaining < 2 )); then
		echo "error: ${flag} requires a value" >&2
		exit 2
	fi
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--env)
		require_arg_value "$1" "$#"
		CLI_ENV_FILE_SET=1
		CLI_ENV_FILE="$2"
		shift
		;;
	--env=*)
		CLI_ENV_FILE_SET=1
		CLI_ENV_FILE="${1#*=}"
		;;
	--duration)
		require_arg_value "$1" "$#"
		CLI_IPERF_DURATION_SET=1
		CLI_IPERF_DURATION="$2"
		shift
		;;
	--duration=*)
		CLI_IPERF_DURATION_SET=1
		CLI_IPERF_DURATION="${1#*=}"
		;;
	--parallel)
		require_arg_value "$1" "$#"
		CLI_IPERF_PARALLEL_SET=1
		CLI_IPERF_PARALLEL="$2"
		shift
		;;
	--parallel=*)
		CLI_IPERF_PARALLEL_SET=1
		CLI_IPERF_PARALLEL="${1#*=}"
		;;
	--port)
		require_arg_value "$1" "$#"
		CLI_IPERF_PORT_SET=1
		CLI_IPERF_PORT="$2"
		shift
		;;
	--port=*)
		CLI_IPERF_PORT_SET=1
		CLI_IPERF_PORT="${1#*=}"
		;;
	--allow-shaped-port)
		CLI_ALLOW_SHAPED_PORT_SET=1
		CLI_ALLOW_SHAPED_PORT=1
		;;
	*)
		echo "unknown arg: $1" >&2
		exit 2
		;;
	esac
	shift
done

if (( CLI_ENV_FILE_SET == 1 )); then
	ENV_FILE="${CLI_ENV_FILE}"
fi

if [[ -z "${ENV_FILE}" || ! -f "${ENV_FILE}" ]]; then
	echo "missing env file: ${ENV_FILE}" >&2
	exit 1
fi

# Source ENV_FILE BEFORE applying defaults, CLI overrides, validation,
# normalization, and the CoS exact-port guard so an env file cannot override
# explicit CLI flags or smuggle an unvalidated / leading-zero shaped port.
# shellcheck disable=SC1090
source "${ENV_FILE}"
# #13070 (D10-15): the incus CLI wrapper and canonical CoS port schedule come
# from the shared library (test/incus/cos-apply-lib.sh) instead of a
# script-local copy.
# shellcheck source=test/incus/cos-apply-lib.sh
source "${PROJECT_ROOT}/test/incus/cos-apply-lib.sh"

IPERF_DURATION="${IPERF_DURATION:-8}"
IPERF_PARALLEL="${IPERF_PARALLEL:-4}"
# #19542 (sibling of #9691/#7673): default to the canonical unshaped CoS class
# port 5211 (iperf-uncapped / scheduler-uncapped in
# test/incus/cos-iperf-config.set on both inet and inet6). Omitting -p defaults
# iperf3 to port 5201, which cos-iperf-config.set shapes to 100m exact on
# reth0.80, silently profiling a ~96 Mb/s shaper instead of the dataplane.
IPERF_PORT="${IPERF_PORT:-5211}"
ALLOW_SHAPED_PORT="${ALLOW_SHAPED_PORT:-0}"
IPERF_MIN_PEAK_GBPS="${IPERF_MIN_PEAK_GBPS:-2.0}"

if (( CLI_IPERF_DURATION_SET == 1 )); then
	IPERF_DURATION="${CLI_IPERF_DURATION}"
fi
if (( CLI_IPERF_PARALLEL_SET == 1 )); then
	IPERF_PARALLEL="${CLI_IPERF_PARALLEL}"
fi
if (( CLI_IPERF_PORT_SET == 1 )); then
	IPERF_PORT="${CLI_IPERF_PORT}"
fi
if (( CLI_ALLOW_SHAPED_PORT_SET == 1 )); then
	ALLOW_SHAPED_PORT="${CLI_ALLOW_SHAPED_PORT}"
fi

validate_port() {
	local name="$1" value="$2"
	if ! [[ "$value" =~ ^[0-9]+$ ]] ||
		((${#value} > 5)) ||
		((10#$value < 1 || 10#$value > 65535)); then
		echo "error: ${name} must be a numeric TCP port (1-65535), got: ${value}" >&2
		exit 2
	fi
}

validate_positive_int() {
	local name="$1" value="$2"
	if ! [[ "$value" =~ ^[0-9]+$ ]] ||
		((${#value} > 9)) ||
		((10#$value < 1)); then
		echo "error: ${name} must be a positive integer, got: ${value}" >&2
		exit 2
	fi
}

validate_nonneg_float() {
	local name="$1" value="$2"
	if ! [[ "$value" =~ ^[0-9]+(\.[0-9]+)?$ ]] ||
		! python3 -c 'import math, sys; v = float(sys.argv[1]); raise SystemExit(0 if (math.isfinite(v) and v >= 0.0) else 1)' "$value"; then
		echo "error: ${name} must be a finite non-negative number, got: ${value}" >&2
		exit 2
	fi
}

validate_positive_int IPERF_DURATION "${IPERF_DURATION}"
validate_positive_int IPERF_PARALLEL "${IPERF_PARALLEL}"
validate_port IPERF_PORT "${IPERF_PORT}"
validate_nonneg_float IPERF_MIN_PEAK_GBPS "${IPERF_MIN_PEAK_GBPS}"
case "${ALLOW_SHAPED_PORT}" in
0 | 1) ;;
*)
	echo "error: ALLOW_SHAPED_PORT must be 0 or 1, got: ${ALLOW_SHAPED_PORT}" >&2
	exit 2
	;;
esac
# Normalize leading zeros so canonical CoS port lookups cannot be bypassed.
IPERF_DURATION=$((10#${IPERF_DURATION}))
IPERF_PARALLEL=$((10#${IPERF_PARALLEL}))
IPERF_PORT=$((10#${IPERF_PORT}))
PERF_SECONDS=$((IPERF_DURATION + 4))

cos_port_class() {
	local port="$1"
	local fc=""
	if fc="$(cos_port_to_class "${port}" 2>/dev/null)"; then
		printf '%s\n' "${fc}"
	else
		printf 'unclassified\n'
	fi
}

check_iperf_port_cos_guard() {
	local exact_rc=0
	cos_port_is_exact "${IPERF_PORT}" || exact_rc=$?
	if (( exact_rc == 0 )); then
		PORT_COS_EXACT="yes"
		PORT_COS_RATE_BPS="$(cos_port_to_rate_bps "${IPERF_PORT}")"
		if [[ "${ALLOW_SHAPED_PORT}" != "1" ]]; then
			echo "error: IPERF_PORT=${IPERF_PORT} maps to transmit-rate exact CoS class '${PORT_COS_CLASS}' (${PORT_COS_RATE_BPS} bps) in test/incus/cos-iperf-config.set" >&2
			echo "error: refusing to silently profile a shaper; use unshaped port 5211 (iperf-uncapped) or pass --allow-shaped-port / ALLOW_SHAPED_PORT=1" >&2
			exit 2
		fi
	else
		PORT_COS_EXACT="no"
		PORT_COS_RATE_BPS=""
	fi
}

PORT_COS_CLASS="$(cos_port_class "${IPERF_PORT}")"
PORT_COS_EXACT="no"
PORT_COS_RATE_BPS=""
check_iperf_port_cos_guard

# #1875/#19559: serialize shared-cluster perf capture and iperf3 load under
# the canonical cluster lock and attest build identity before measuring.
export BPFRX_CLUSTER_ENV="${ENV_FILE}"
_CELL_DIR="${PROJECT_ROOT}/test/incus"
# shellcheck source=test/incus/cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
# shellcheck source=test/incus/cluster-build-identity.sh
source "${_CELL_DIR}/cluster-build-identity.sh"
xpf_enter_destructive_cluster_cell "userspace-perf-compare ${ORIG_ARGS[*]:-}" "${SCRIPT_DIR}/userspace-perf-compare.sh" "${ORIG_ARGS[@]}"

FW0="${INCUS_REMOTE}:${VM0}"
FW1="${INCUS_REMOTE}:${VM1}"
HOST="${INCUS_REMOTE}:${LAN_HOST}"
V4_TARGET="${V4_TARGET:-${IPERF_TARGET4:-172.16.80.202}}"
V6_TARGET="${V6_TARGET:-${IPERF_TARGET6:-2001:559:8585:80::200}}"

mkdir -p "${OUTPUT_DIR}"

ACTIVE_PERF_PID=""
kill_tree() {
	local pid="$1"
	local child
	for child in $(ps -o pid= --ppid "${pid}" 2>/dev/null || true); do
		kill_tree "${child}"
	done
	kill -TERM "${pid}" 2>/dev/null || true
}
cleanup_perf() {
	if [[ -n "${ACTIVE_PERF_PID}" ]]; then
		kill_tree "${ACTIVE_PERF_PID}"
		wait "${ACTIVE_PERF_PID}" 2>/dev/null || true
		ACTIVE_PERF_PID=""
	fi
}
trap cleanup_perf EXIT
trap 'cleanup_perf; exit 130' INT
trap 'cleanup_perf; exit 143' TERM

# #13070 (D10-15): delegates to the shared wrapper; INCUS_FORCE_SG keeps
# this script's always-through-sg operator contract exactly as before.
run_incus() {
	local vm="$1"
	local cmd="$2"
	INCUS_FORCE_SG=1 incus_exec_shell "$vm" "$cmd" </dev/null
}

wait_cli() {
	local vm="$1"
	for _ in $(seq 1 60); do
		if run_incus "${vm}" "cli -c 'show chassis cluster data-plane statistics' >/dev/null 2>&1"; then
			return 0
		fi
		sleep 1
	done
	echo "cli not ready on ${vm}" >&2
	return 1
}

stats_file() {
	local vm="$1"
	local out="$2"
	run_incus "${vm}" "cli -c 'show chassis cluster data-plane statistics'" >"${out}"
}

# Deliberately NOT the lib's detect_active_primary (#13070 / D10-15): that
# one answers "who holds RG0" with a tolerant fallback. THIS detector
# answers "whose data plane is forwarding" and always picks a node (fw1 as
# the last resort) so the comparison always runs — a hard fail here would
# abort a diagnostic, not gate a qualification.
detect_active_fw() {
	local fw0_stats fw1_stats
	fw0_stats="${OUTPUT_DIR}/fw0.stats.txt"
	fw1_stats="${OUTPUT_DIR}/fw1.stats.txt"
	stats_file "${FW0}" "${fw0_stats}"
	stats_file "${FW1}" "${fw1_stats}"

	if grep -q 'Forwarding armed:[[:space:]]*true' "${fw0_stats}" && grep -Eq 'rg(1|2) active=true' "${fw0_stats}"; then
		echo "${FW0}"
	elif grep -q 'Forwarding armed:[[:space:]]*true' "${fw1_stats}" && grep -Eq 'rg(1|2) active=true' "${fw1_stats}"; then
		echo "${FW1}"
	elif grep -Eq 'rg(1|2) active=true' "${fw0_stats}"; then
		echo "${FW0}"
	else
		echo "${FW1}"
	fi

}

# Parse FormatCoSInterfaceSummary output (pkg/dataplane/userspace/format/cos.go
# and cos_sections.go):
# - non-zero CLI rc, empty output, "No active configuration", or unrecognized
#   output -> unknown
# - "No class-of-service interfaces configured" -> inactive
# - any Interface block that is NOT "Dataplane: not applied" and carries a
#   non-"-" Scheduler map or non-"-" Shaping rate -> active; otherwise inactive
capture_cos_state() {
	local fw="$1"
	local out="${OUTPUT_DIR}/cos.txt"
	if ! run_incus "${fw}" "cli -c 'show class-of-service interface'" >"${out}" 2>&1; then
		printf 'unknown\n'
		return 0
	fi
	python3 - "${out}" <<'PY'
import re
import sys

with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    text = fh.read()

stripped = text.strip()
if not stripped or "No active configuration" in stripped:
    print("unknown")
    raise SystemExit(0)
if "No class-of-service interfaces configured" in stripped:
    print("inactive")
    raise SystemExit(0)

blocks = []
cur = None
for raw_line in text.splitlines():
    if raw_line.startswith("Interface:"):
        cur = []
        blocks.append(cur)
    elif cur is not None:
        cur.append(raw_line)

if not blocks:
    print("unknown")
    raise SystemExit(0)

for block in blocks:
    if any(re.match(r"^\s*Dataplane:\s*not applied\b", ln) for ln in block):
        continue
    has_sched = False
    has_shape = False
    for ln in block:
        m = re.match(r"^\s*Scheduler map:\s*(.+?)\s*$", ln)
        if m and m.group(1) != "-":
            has_sched = True
        m = re.match(r"^\s*Shaping rate:\s*(.+?)\s*$", ln)
        if m and m.group(1) != "-":
            has_shape = True
    if has_sched or has_shape:
        print("active")
        raise SystemExit(0)

print("inactive")
PY
}

ensure_ipv6_route() {
	run_incus "${HOST}" "sysctl -q net.ipv6.conf.eth0.accept_ra=2; ip -6 route | grep -q '^default ' || (command -v rdisc6 >/dev/null 2>&1 && rdisc6 -1 eth0 >/dev/null 2>&1 || true)"
}

reachability_check() {
	local family="$1"
	local target="$2"
	local out="${OUTPUT_DIR}/${family}-reachability.txt"
	if [[ "${family}" == "ipv4" ]]; then
		run_incus "${HOST}" "ping -c 2 -W 1 ${target}" >"${out}" 2>&1 || true
	else
		run_incus "${HOST}" "ping -6 -c 2 -W 1 ${target}" >"${out}" 2>&1 || true
	fi
}

run_case() {
	local family="$1"
	local target="$2"
	local fw="$3"
	local iperf_json="${OUTPUT_DIR}/${family}.json"
	local iperf_err="${OUTPUT_DIR}/${family}.err"
	local perf_data="/tmp/${family}-userspace-perf.data"
	local perf_report="${OUTPUT_DIR}/${family}.perf.txt"
	local perf_log="${OUTPUT_DIR}/${family}.perf.log"

	run_incus "${fw}" "rm -f ${perf_data}"
	INCUS_FORCE_SG=1 incus_exec "${fw}" sh -lc "timeout ${PERF_SECONDS} perf record -F 997 -a -g -o ${perf_data} -- sleep ${PERF_SECONDS}" \
		</dev/null >"${perf_log}" 2>&1 &
	ACTIVE_PERF_PID=$!
	sleep 1

	if [[ "${family}" == "ipv4" ]]; then
		run_incus "${HOST}" "timeout $((IPERF_DURATION + 8)) iperf3 -J -c ${target} -p ${IPERF_PORT} -P ${IPERF_PARALLEL} -t ${IPERF_DURATION}" >"${iperf_json}" 2>"${iperf_err}" || true
	else
		run_incus "${HOST}" "timeout $((IPERF_DURATION + 8)) iperf3 -J -6 -c ${target} -p ${IPERF_PORT} -P ${IPERF_PARALLEL} -t ${IPERF_DURATION}" >"${iperf_json}" 2>"${iperf_err}" || true
	fi

	wait "${ACTIVE_PERF_PID}" || true
	ACTIVE_PERF_PID=""
	run_incus "${fw}" "perf report --stdio --no-children -i ${perf_data} --sort dso,symbol | sed -n '1,160p'" >"${perf_report}" 2>>"${perf_log}" || true
}

json_field() {
	local file="$1"
	local expr="$2"
	python3 - "$file" "$expr" <<'PY'
import json
import sys
path, expr = sys.argv[1], sys.argv[2]
try:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception:
    print("")
    raise SystemExit(0)
cur = data
for part in expr.split("."):
    if not part:
        continue
    if isinstance(cur, dict):
        cur = cur.get(part)
    else:
        cur = None
        break
if cur is None:
    print("")
elif isinstance(cur, (int, float, str)):
    print(cur)
else:
    print(json.dumps(cur))
PY
}

iperf_metrics() {
	local path="$1"
	if [[ ! -s "${path}" ]]; then
		echo ""
		return 0
	fi
	python3 "${IPERF_METRICS}" "${path}" --min-peak-gbps "${IPERF_MIN_PEAK_GBPS}" 2>/dev/null || true
}

format_sustain() {
	local metrics="$1"
	python3 - "${metrics}" "${IPERF_MIN_PEAK_GBPS}" <<'PY'
import json
import math
import sys

m = json.loads(sys.argv[1])
min_peak = float(sys.argv[2])
if not math.isfinite(min_peak) or min_peak < 0.0:
    raise SystemExit(2)


def _num(val):
    try:
        f = float(val)
        return f if math.isfinite(f) else 0.0
    except (TypeError, ValueError):
        return 0.0


def _fmt_floor(val):
    if math.isclose(val, round(val, 1), rel_tol=0.0, abs_tol=1e-9):
        return f"{val:.1f}"
    return f"{val:g}"


peak = _num(m.get("peak_gbps"))
tail = _num(m.get("tail_median_gbps"))
ratio = _num(m.get("tail_peak_ratio"))
intervals = m.get("interval_gbps")

if m.get("error") or not m.get("ok"):
    err = m.get("error")
    status = f"error ({err})" if err else "error"
elif not isinstance(intervals, list) or len(intervals) == 0:
    status = "no-intervals"
elif m.get("collapse_detected"):
    status = "collapse"
elif peak < min_peak:
    status = f"below-collapse-floor (<{_fmt_floor(min_peak)} Gbps)"
else:
    status = "steady"
print(f"{status}; peak={peak:.3f} tail={tail:.3f} ratio={ratio:.3f}")
PY
}

top_symbols() {
	local report="$1"
	grep -E 'xpf-userspace-dp|mlx5e_xsk|bpf_prog_|xsk_|htab_map_hash|lookup_nulls_elem_raw' "${report}" | head -n 12 || true
}

write_summary() {
	local fw="$1"
	local cos_state="$2"
	local out="${OUTPUT_DIR}/summary.md"
	local v4_bps v6_bps v4_err v6_err v4_metrics v6_metrics
	v4_bps="$(json_field "${OUTPUT_DIR}/ipv4.json" "end.sum_sent.bits_per_second")"
	v6_bps="$(json_field "${OUTPUT_DIR}/ipv6.json" "end.sum_sent.bits_per_second")"
	v4_err="$(json_field "${OUTPUT_DIR}/ipv4.json" "error")"
	v6_err="$(json_field "${OUTPUT_DIR}/ipv6.json" "error")"
	v4_metrics="$(iperf_metrics "${OUTPUT_DIR}/ipv4.json")"
	v6_metrics="$(iperf_metrics "${OUTPUT_DIR}/ipv6.json")"

	{
		echo "# Userspace Perf Compare"
		echo
		echo "- Active firewall: \`${fw}\`"
		echo "- Host: \`${HOST}\`"
		echo "- IPv4 target: \`${V4_TARGET}\`"
		echo "- IPv6 target: \`${V6_TARGET}\`"
		echo "- iperf3 port: \`${IPERF_PORT}\` (canonical CoS class: \`${PORT_COS_CLASS}\`, exact-shaped: \`${PORT_COS_EXACT}\`)"
		echo "- Active firewall CoS state: \`${cos_state}\`"
		if [[ "${PORT_COS_EXACT}" == "yes" ]]; then
			echo "- Shaped-port override: \`ALLOW_SHAPED_PORT=${ALLOW_SHAPED_PORT}\` (canonical cap: \`${PORT_COS_RATE_BPS} bps\`)"
		fi
		echo "- Duration: \`${IPERF_DURATION}s\`"
		echo "- Parallel streams: \`${IPERF_PARALLEL}\`"
		echo
		echo "## Reachability"
		echo
		echo "### IPv4"
		echo '```text'
		sed -n '1,80p' "${OUTPUT_DIR}/ipv4-reachability.txt"
		echo '```'
		echo
		echo "### IPv6"
		echo '```text'
		sed -n '1,80p' "${OUTPUT_DIR}/ipv6-reachability.txt"
		echo '```'
		echo
		echo "## iperf3"
		echo
		echo "- IPv4 bps: \`${v4_bps:-0}\`"
		if [[ -n "${v4_err}" ]]; then
			echo "- IPv4 error: \`${v4_err}\`"
		fi
		if [[ -n "${v4_metrics}" ]]; then
			echo "- IPv4 sustain: \`$(format_sustain "${v4_metrics}")\`"
			echo "- IPv4 intervals: \`$(python3 - <<'PY' "$v4_metrics"
import json, sys
m = json.loads(sys.argv[1])
print(",".join(f"{v:.2f}" for v in m.get("interval_gbps", [])))
PY
)\`"
		fi
		echo "- IPv6 bps: \`${v6_bps:-0}\`"
		if [[ -n "${v6_err}" ]]; then
			echo "- IPv6 error: \`${v6_err}\`"
		fi
		if [[ -n "${v6_metrics}" ]]; then
			echo "- IPv6 sustain: \`$(format_sustain "${v6_metrics}")\`"
			echo "- IPv6 intervals: \`$(python3 - <<'PY' "$v6_metrics"
import json, sys
m = json.loads(sys.argv[1])
print(",".join(f"{v:.2f}" for v in m.get("interval_gbps", [])))
PY
)\`"
		fi
		echo
		echo "## Perf Hot Symbols"
		echo
		echo "### IPv4"
		echo '```text'
		top_symbols "${OUTPUT_DIR}/ipv4.perf.txt"
		echo '```'
		echo
		echo "### IPv6"
		echo '```text'
		top_symbols "${OUTPUT_DIR}/ipv6.perf.txt"
		echo '```'
		echo
		echo "## Helper State At Capture"
		echo
		echo "### fw0"
		echo '```text'
		sed -n '1,120p' "${OUTPUT_DIR}/fw0.stats.txt"
		echo '```'
		echo
		echo "### fw1"
		echo '```text'
		sed -n '1,120p' "${OUTPUT_DIR}/fw1.stats.txt"
		echo '```'
		echo
		echo "## Raw Artifacts"
		echo
		echo "- ${OUTPUT_DIR}/cos.txt"
		echo "- ${OUTPUT_DIR}/ipv4.json"
		echo "- ${OUTPUT_DIR}/ipv4.err"
		echo "- ${OUTPUT_DIR}/ipv4.perf.txt"
		echo "- ${OUTPUT_DIR}/ipv6.json"
		echo "- ${OUTPUT_DIR}/ipv6.err"
		echo "- ${OUTPUT_DIR}/ipv6.perf.txt"
	} >"${out}"
}

wait_cli "${FW0}"
wait_cli "${FW1}"
ensure_ipv6_route
ACTIVE_FW="$(detect_active_fw)"
COS_STATE="$(capture_cos_state "${ACTIVE_FW}")"
xpf_assert_cluster_build_unchanged

reachability_check ipv4 "${V4_TARGET}"
reachability_check ipv6 "${V6_TARGET}"
run_case ipv4 "${V4_TARGET}" "${ACTIVE_FW}"
run_case ipv6 "${V6_TARGET}" "${ACTIVE_FW}"
write_summary "${ACTIVE_FW}" "${COS_STATE}"

echo "summary: ${OUTPUT_DIR}/summary.md"
sed -n '1,220p' "${OUTPUT_DIR}/summary.md"
