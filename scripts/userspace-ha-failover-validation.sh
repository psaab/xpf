#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ORIG_ARGS=("$@")
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${PROJECT_ROOT}/test/incus/ha-assurance-lib.sh"
IPERF_METRICS="${PROJECT_ROOT}/scripts/iperf-json-metrics.py"
ENV_FILE="${BPFRX_CLUSTER_ENV:-${PROJECT_ROOT}/test/incus/loss-userspace-cluster.env}"
RG="${RG:-1}"
SOURCE_NODE="${SOURCE_NODE:-0}"
TARGET_NODE="${TARGET_NODE:-1}"
IPERF_TARGET="${IPERF_TARGET:-}"
EXTERNAL_V4_TARGET="${EXTERNAL_V4_TARGET:-1.1.1.1}"
EXTERNAL_V6_TARGET="${EXTERNAL_V6_TARGET:-2606:4700:4700::1111}"
EXTERNAL_PING_COUNT="${EXTERNAL_PING_COUNT:-4}"
CHECK_EXTERNAL_REACHABILITY="${CHECK_EXTERNAL_REACHABILITY:-1}"
TOTAL_CYCLES="${TOTAL_CYCLES:-1}"
CYCLE_INTERVAL="${CYCLE_INTERVAL:-10}"
SYNC_WAIT="${SYNC_WAIT:-5}"
FAILOVER_WAIT="${FAILOVER_WAIT:-30}"
PRE_FAILOVER_OBSERVE="${PRE_FAILOVER_OBSERVE:-10}"
IPERF_STREAMS="${IPERF_STREAMS:-4}"
MIN_SESSIONS="${MIN_SESSIONS:-4}"
CHECK_KERNEL_SESSION_TABLE="${CHECK_KERNEL_SESSION_TABLE:-0}"
SESSION_SYNC_IDLE_TIMEOUT="${SESSION_SYNC_IDLE_TIMEOUT:-30}"
SESSION_SYNC_IDLE_STABLE_SAMPLES="${SESSION_SYNC_IDLE_STABLE_SAMPLES:-3}"
MIN_THROUGHPUT="${MIN_THROUGHPUT:-1.0}"
MAX_ZERO_INTERVALS="${MAX_ZERO_INTERVALS:-2}"
MAX_STREAM_ZERO_INTERVALS="${MAX_STREAM_ZERO_INTERVALS:-0}"
MAX_PREFLIGHT_ZERO_INTERVALS="${MAX_PREFLIGHT_ZERO_INTERVALS:-0}"
MAX_PREFLIGHT_STREAM_ZERO_INTERVALS="${MAX_PREFLIGHT_STREAM_ZERO_INTERVALS:-0}"
REQUIRE_FABRIC_ACTIVITY="${REQUIRE_FABRIC_ACTIVITY:-1}"
REQUIRE_STANDBY_READY="${REQUIRE_STANDBY_READY:-1}"
MIN_FABRIC_TX_DELTA="${MIN_FABRIC_TX_DELTA:-1}"
FABRIC_ACTIVITY_TRIGGER_DELTA="${FABRIC_ACTIVITY_TRIGGER_DELTA:-8}"
# #18680: match test-failover.sh Group 1a (#18670). Judge per-cycle failover on
# paired `Screen drops` (SYN-first drops of non-SYN TCP session misses) instead
# of raw `Session misses`, which count every new-flow SYN and background probe.
# Live master 0.0.30577 (e82b0353d5) measured 8/8 manual-cycle phases at 0/0
# Screen drops across loss (4 phases at 11.047 Gbps) and tcp (4 phases at
# 20.276 Gbps), all PID-stable.
MAX_FAILOVER_SCREEN_DROPS_DELTA="${MAX_FAILOVER_SCREEN_DROPS_DELTA:-4}"
MAX_FAILOVER_NEIGHBOR_MISS_DELTA="${MAX_FAILOVER_NEIGHBOR_MISS_DELTA:-60}"
MAX_FAILOVER_ROUTE_MISS_DELTA="${MAX_FAILOVER_ROUTE_MISS_DELTA:-32}"
MAX_FAILOVER_POLICY_DENIED_DELTA="${MAX_FAILOVER_POLICY_DENIED_DELTA:-0}"
MAX_RETRANSMITS="${MAX_RETRANSMITS:-}"
MAX_RETRANSMITS_PER_GBPS="${MAX_RETRANSMITS_PER_GBPS:-}"
POST_FAILOVER_OBSERVE="${POST_FAILOVER_OBSERVE:-10}"
AGED_FAILOVER=0
AGED_AGE="${AGED_AGE:-30}"
IPERF_PORT="${IPERF_PORT:-5201}"
AGED_STREAM_STARTED_AT=""
AGED_FAILOVER_AT_AGE=""
AGED_SNAT_START_FW0=""
AGED_SNAT_START_FW1=""
AGED_SNAT_POST_FW0=""
AGED_SNAT_POST_FW1=""
TRANSITION_SAMPLE_SECONDS="${TRANSITION_SAMPLE_SECONDS:-10}"
MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA="${MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA:-512}"
MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA="${MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA:-512}"
TRANSITION_PATH_TRIGGER_PKTS="${TRANSITION_PATH_TRIGGER_PKTS:-1000}"
MIN_TRANSITION_FABRIC_RX_DELTA="${MIN_TRANSITION_FABRIC_RX_DELTA:-32}"
MIN_TRANSITION_WAN_TX_DELTA="${MIN_TRANSITION_WAN_TX_DELTA:-32}"
MAX_STANDBY_WAN_TX_DELTA="${MAX_STANDBY_WAN_TX_DELTA:-0}"
STANDBY_WAN_IFACE_REGEX="${STANDBY_WAN_IFACE_REGEX:-ge-[0-9]+-0-2}"
RESTORE_SOURCE_NODE="${RESTORE_SOURCE_NODE:-1}"
ALLOW_STALE_SESSIONS="${ALLOW_STALE_SESSIONS:-0}"
IPERF_COMPLETION_GRACE_SEC="${IPERF_COMPLETION_GRACE_SEC:-2}"
STEADY_ONLY=0
DEPLOY=0

while [[ $# -gt 0 ]]; do
	case "$1" in
	--deploy) DEPLOY=1 ;;
	--env) ENV_FILE="$2"; shift ;;
	--rg) RG="$2"; shift ;;
	--source-node) SOURCE_NODE="$2"; shift ;;
	--target-node) TARGET_NODE="$2"; shift ;;
	--target) IPERF_TARGET="$2"; shift ;;
	--duration) IPERF_DURATION="$2"; shift ;;
	--parallel) IPERF_STREAMS="$2"; shift ;;
	--cycles) TOTAL_CYCLES="$2"; shift ;;
	--interval) CYCLE_INTERVAL="$2"; shift ;;
	--sync-wait) SYNC_WAIT="$2"; shift ;;
	--failover-wait) FAILOVER_WAIT="$2"; shift ;;
	--steady-only) STEADY_ONLY=1 ;;
	--aged-failover) AGED_FAILOVER=1 ;;
	*)
		echo "unknown arg: $1" >&2
		exit 2
		;;
	esac
	shift
done
if [[ -z "${IPERF_DURATION:-}" ]]; then
	if (( TOTAL_CYCLES > 1 )); then
		IPERF_DURATION="$(( PRE_FAILOVER_OBSERVE + SYNC_WAIT + TOTAL_CYCLES * (CYCLE_INTERVAL * 2 + FAILOVER_WAIT) + 20 ))"
	else
		IPERF_DURATION=60
	fi
fi
# Aged acceptance is NO zeros anywhere (the #16217 cells failed at
# 25 SUM zero intervals); do not let a caller's looser default pass.
if (( AGED_FAILOVER == 1 )); then
	MAX_ZERO_INTERVALS=0
fi
if (( AGED_FAILOVER == 1 )); then
	IPERF_PORT=5211
fi

if [[ -z "${ENV_FILE}" || ! -f "${ENV_FILE}" ]]; then
	echo "error: missing or empty cluster env file: ${ENV_FILE}" >&2
	exit 2
fi
# shellcheck disable=SC1090
source "$ENV_FILE"
IPERF_TARGET="${IPERF_TARGET:-${IPERF_TARGET4:-172.16.80.202}}"

REMOTE_PREFIX="${INCUS_REMOTE:+${INCUS_REMOTE}:}"
FW0="${REMOTE_PREFIX}${VM0}"
FW1="${REMOTE_PREFIX}${VM1}"
HOST="${REMOTE_PREFIX}${LAN_HOST}"
ARTIFACT_DIR="${ARTIFACT_DIR:-/var/worktrees/.cache/tmpdir/userspace-ha-failover-rg${RG}-$(date +%Y%m%d-%H%M%S)}"
REMOTE_IPERF_LOG="/tmp/userspace-iperf-rg${RG}-failover.log"
REMOTE_IPERF_UNIT="userspace-ha-rg${RG}-iperf3.service"
LOCAL_IPERF_LOG="${ARTIFACT_DIR}/iperf3.log"
LOCAL_IPERF_METRICS="${ARTIFACT_DIR}/iperf3.metrics.json"
FAILED=0
VOIDS=0
IPERF_WAIT_TIMEOUT_HIT=0
PHASE_TRAFFIC_CROSSED_MOVE=0

info() { printf '==> %s\n' "$*"; }
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*" >&2; FAILED=1; }
void() { printf 'VOID %s\n' "$*" >&2; VOIDS=$((VOIDS + 1)); }
legacy_verdict_status() {
	if (( FAILED != 0 )); then return 1; fi
	if (( VOIDS != 0 )); then return 77; fi
	return 0
}
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
# #18680: the old raw session-miss budget (64) is gone; an override of it
# would be silently ignored, so refuse it (matching test-failover.sh #18670).
if [[ -n "${MAX_FAILOVER_SESSION_MISS_DELTA+x}" ]]; then
	die "MAX_FAILOVER_SESSION_MISS_DELTA no longer applies (#18680): per-cycle validation judges Screen drops against MAX_FAILOVER_SCREEN_DROPS_DELTA (default 4) and reports raw Session misses and Session creates as report-only"
fi

required_iperf_duration() {
	local cycles="$1"
	local interval="$2"
	if (( AGED_FAILOVER == 1 )); then
		printf '%s\n' "$(( AGED_AGE + 30 ))"
		return 0
	fi
	if (( STEADY_ONLY == 1 )); then
		printf '%s\n' "$(( PRE_FAILOVER_OBSERVE + SYNC_WAIT + 10 ))"
		return 0
	fi
	if (( cycles > 1 )); then
		printf '%s\n' "$(( PRE_FAILOVER_OBSERVE + SYNC_WAIT + cycles * (interval * 2 + FAILOVER_WAIT) + 20 ))"
		return 0
	else
		# #20576: include the full pre-transition budget (8s start settle,
		# SYNC_WAIT, sync-idle samples, PRE_FAILOVER_OBSERVE, external pings)
		# plus transition interval and POST_FAILOVER_OBSERVE so a single-cycle
		# run cannot exhaust iperf3 before the RG transition even occurs.
		local ext_budget=0
		if (( CHECK_EXTERNAL_REACHABILITY == 1 )); then
			ext_budget=$(( EXTERNAL_PING_COUNT * 2 ))
		fi
		local pre_budget=$(( 8 + SYNC_WAIT + SESSION_SYNC_IDLE_STABLE_SAMPLES + PRE_FAILOVER_OBSERVE + ext_budget ))
		printf '%s\n' "$(( pre_budget + interval + POST_FAILOVER_OBSERVE + 6 ))"
		return 0
	fi
}

run_host() {
	sg incus-admin -c "incus exec ${HOST} -- bash -lc $(printf %q "$1")"
}

run_vm() {
	local vm="$1"
	shift
	sg incus-admin -c "incus exec ${vm} -- bash -lc $(printf %q "$1")"
}

node_name() {
	case "$1" in
	0) printf 'node0\n' ;;
	1) printf 'node1\n' ;;
	*) die "unsupported node id: $1" ;;
	esac
}

vm_for_node() {
	case "$1" in
	0 | node0) printf '%s\n' "$FW0" ;;
	1 | node1) printf '%s\n' "$FW1" ;;
	*) die "unsupported node selector: $1" ;;
	esac
}

wait_for_vm_cli() {
	local vm="$1"
	local tries=45
	while (( tries > 0 )); do
		if run_vm "$vm" 'cli -c "show chassis cluster data-plane statistics" >/tmp/userspace-cli-ready.out 2>/dev/null'; then
			return 0
		fi
		sleep 1
		tries=$((tries - 1))
	done
	return 1
}

rg_primary_node_name() {
	local rg="$1"
	local status
	status="$(run_vm "$FW0" 'cli -c "show chassis cluster status"' 2>/dev/null || true)"
	if ! grep -Eq "Redundancy group: ${rg} " <<<"$status"; then
		return 1
	fi
	awk -v rg="$rg" '
		$0 ~ ("Redundancy group: " rg " ") { in_rg=1; next }
		in_rg && /^Redundancy group:/ { in_rg=0 }
		in_rg && /primary/ { print $1; exit }
	' <<<"$status"
}

wait_for_rg_owner() {
	local rg="$1"
	local expected
	expected="$(node_name "$2")"
	local tries="${3:-$FAILOVER_WAIT}"
	while (( tries > 0 )); do
		local current=""
		current="$(rg_primary_node_name "$rg" || true)"
		if [[ "$current" == "$expected" ]]; then
			return 0
		fi
		sleep 1
		tries=$((tries - 1))
	done
	return 1
}

MOVED_RGS=""
userspace_teardown_cli() {
	local inner q
	inner="$(printf 'cli -c %q' "$2")"
	q="$(printf '%q ' incus exec "$1" -- bash -lc "$inner")"
	timeout "${HA_TEARDOWN_CLI_TIMEOUT:-15}" sg incus-admin -c "$q" </dev/null
}

enabled_userspace_rg_vm() {
	local vm="$1"
	local rg="$2"
	local stats
	stats="$(run_vm "$vm" 'cli -c "show chassis cluster data-plane statistics"' 2>/dev/null || true)"
	grep -Eq 'Enabled:[[:space:]]+true' <<<"$stats" &&
		grep -Eq 'Forwarding supported:[[:space:]]+true' <<<"$stats" &&
		grep -Eq "rg${rg} active=true" <<<"$stats" &&
		grep -Eq 'Ready bindings:[[:space:]]+[1-9][0-9]*/[0-9]+' <<<"$stats"
}

wait_for_userspace_rg_owner() {
	local rg="$1"
	local expected_vm="${2:-}"
	local tries=45
	while (( tries > 0 )); do
		local active=()
		local owner_vm stats query_failed=0
		for owner_vm in "$FW0" "$FW1"; do
			if ! stats="$(run_vm "$owner_vm" 'cli -c "show chassis cluster data-plane statistics"' 2>/dev/null)"; then
				query_failed=1
				continue
			fi
			if grep -Eq 'Enabled:[[:space:]]+true' <<<"$stats" &&
				grep -Eq 'Forwarding supported:[[:space:]]+true' <<<"$stats" &&
				grep -Eq "rg${rg} active=true" <<<"$stats" &&
				grep -Eq 'Ready bindings:[[:space:]]+[1-9][0-9]*/[0-9]+' <<<"$stats"; then
				active+=("$owner_vm")
			fi
		done
		if (( ${#active[@]} > 1 )); then
			printf 'split-brain userspace RG%s owners: %s\n' "$rg" "${active[*]}" >&2
			return 2
		fi
		if (( query_failed == 0 && ${#active[@]} == 1 )); then
			if [[ -z "$expected_vm" || "${active[0]}" == "$expected_vm" ]]; then
				printf '%s\n' "${active[0]}"
				return 0
			fi
		fi
		sleep 1
		tries=$((tries - 1))
	done
	return 1
}

capture_vm_state() {
	local vm="$1"
	local label="$2"
	run_vm "$vm" 'cli -c "show chassis cluster status"' >"${ARTIFACT_DIR}/${label}-status.txt" 2>&1 || true
	run_vm "$vm" 'cli -c "show chassis cluster data-plane statistics"' >"${ARTIFACT_DIR}/${label}-dp-stats.txt" 2>&1 || true
	run_vm "$vm" 'cli -c "show chassis cluster data-plane interfaces"' >"${ARTIFACT_DIR}/${label}-dp-interfaces.txt" 2>&1 || true
	run_vm "$vm" "cli -c \"show security flow session destination-prefix ${IPERF_TARGET}\"" >"${ARTIFACT_DIR}/${label}-sessions.txt" 2>&1 || true
}

capture_cycle_state() {
	local cycle="$1"
	local phase="$2"
	capture_vm_state "$FW0" "cycle${cycle}-${phase}-fw0"
	capture_vm_state "$FW1" "cycle${cycle}-${phase}-fw1"
}

vm_artifact_suffix() {
	case "$1" in
	"$FW0") printf 'fw0\n' ;;
	"$FW1") printf 'fw1\n' ;;
	*) die "unsupported vm for artifact path: $1" ;;
	esac
}

cycle_stats_path() {
	local cycle="$1"
	local phase="$2"
	local vm="$3"
	printf '%s/cycle%s-%s-%s-dp-stats.txt\n' "${ARTIFACT_DIR}" "${cycle}" "${phase}" "$(vm_artifact_suffix "$vm")"
}

cycle_interfaces_path() {
	local cycle="$1"
	local phase="$2"
	local vm="$3"
	printf '%s/cycle%s-%s-%s-dp-interfaces.txt\n' "${ARTIFACT_DIR}" "${cycle}" "${phase}" "$(vm_artifact_suffix "$vm")"
}

sync_snapshot_path() {
	local label="$1"
	local vm="$2"
	printf '%s/%s-%s-sync.txt\n' "${ARTIFACT_DIR}" "${label}" "$(vm_artifact_suffix "$vm")"
}

transition_stats_path() {
	local cycle="$1"
	local phase="$2"
	local sample="$3"
	local vm="$4"
	printf '%s/cycle%s-%s-watch%02d-%s-dp-stats.txt\n' "${ARTIFACT_DIR}" "${cycle}" "${phase}" "${sample}" "$(vm_artifact_suffix "$vm")"
}

transition_interfaces_path() {
	local cycle="$1"
	local phase="$2"
	local sample="$3"
	local vm="$4"
	printf '%s/cycle%s-%s-watch%02d-%s-dp-interfaces.txt\n' "${ARTIFACT_DIR}" "${cycle}" "${phase}" "${sample}" "$(vm_artifact_suffix "$vm")"
}


# Pure helper-PID identity check over a pre/post dp-stats capture pair.
# Returns 0 if both captures belong to the same helper process (or neither
# carries a PID: line, matching ha_snapshot_same_helper_verdict). Returns 2
# with a VOID reason on stderr if the helper restarted, PID changed, or PID
# was unreadable/one-sided.
status_summary_same_helper() {
	local pre_path="$1"
	local post_path="$2"
	local context="$3"
	local pid_err

	if pid_err="$(ha_snapshot_same_helper_verdict "$pre_path" "$post_path" "$context" 2>&1)"; then
		return 0
	fi
	if [[ "$pid_err" == *"$context"* ]]; then
		printf '%s\n' "$pid_err" >&2
	else
		printf '%s: helper PID evidence blind: %s\n' "$context" "$pid_err" >&2
	fi
	return 2
}

phase_helper_identity_check() {
	local pre_path="$1"
	local post_path="$2"
	local context="$3"
	local reason

	if reason="$(status_summary_same_helper "$pre_path" "$post_path" "$context" 2>&1)"; then
		return 0
	fi
	void "$reason"
	return 1
}

# Pure delta of a status-summary counter. Prints the delta on stdout and
# returns 0, or prints a VOID reason on stderr and returns 2. Never touches
# FAILED/VOIDS: every caller runs this inside $(...) where flag updates would
# be lost in the subshell, so callers must map status 2 to void() themselves.
# Counter rewind and helper-PID mismatch are VOID per plan §2/§4 and
# #18670/#18680, not FAIL, so all blind/invalid-evidence failures share status 2.
status_summary_delta() {
	local post_path="$1"
	local pre_path="$2"
	local label="$3"
	local context="$4"
	local pre post delta

	if ! status_summary_same_helper "$pre_path" "$post_path" "$context"; then
		return 2
	fi
	if ! pre="$(ha_status_summary_value "$pre_path" "$label")"; then
		printf '%s: unable to read pre %s\n' "$context" "$label" >&2
		return 2
	fi
	if ! post="$(ha_status_summary_value "$post_path" "$label")"; then
		printf '%s: unable to read post %s\n' "$context" "$label" >&2
		return 2
	fi
	if ! delta="$(ha_nondecreasing_delta "$pre" "$post")"; then
		printf '%s: %s counter evidence blind (rewind or malformed pre=%s post=%s)\n' "$context" "$label" "$pre" "$post" >&2
		return 2
	fi
	printf '%s\n' "$delta"
}

phase_status_delta() {
	local output_name="$1"
	local post_path="$2"
	local pre_path="$3"
	local label="$4"
	local context="$5"
	local value

	if value="$(status_summary_delta "$post_path" "$pre_path" "$label" "$context" 2>&1)"; then
		printf -v "$output_name" '%s' "$value"
		return 0
	fi
	void "$value"
	return 1
}


capture_sync_snapshot() {
	local vm="$1"
	local label="$2"
	run_vm "$vm" 'cli -c "show chassis cluster data-plane statistics"' >"$(sync_snapshot_path "$label" "$vm")" 2>&1 || true
}

capture_session_delta_loss_probe() {
	local vm="$1" label="$2" baseline_token="$3" path command
	path="$(sync_snapshot_path "${label}-loss" "$vm")"
	if [[ -z "$baseline_token" ]]; then
		command='cli -c "show chassis cluster data-plane statistics loss-baseline"'
	else
		command="cli -c \"show chassis cluster data-plane statistics loss-since ${baseline_token}\""
	fi
	if ! run_vm "$vm" "$command" >"$path" 2>&1; then
		return 2
	fi
	printf '%s\n' "$path"
}

# #18632/#18635: idle = N paired fresh helper-measured SOURCE and TARGET
# status projections at an unchanged floor, with no create outstanding beyond
# that floor and nothing pending at those reads, followed by one more fresh
# projection from both endpoints. Go publication counters are not freshness proof.
wait_for_session_sync_idle() {
	local label="$1"
	local stable_needed="$SESSION_SYNC_IDLE_STABLE_SAMPLES"
	local stable=0
	local tries="$SESSION_SYNC_IDLE_TIMEOUT"
	local source_node target_node
	source_node="$(node_name "$SOURCE_NODE")"
	target_node="$(node_name "$TARGET_NODE")"
	local prev_source_sent="" prev_target_recv="" prev_target_pending="" prev_target_drained=""
	local baseline_sent="" baseline_received="" baseline_dropped=""
	local baseline_event_stream_lost baseline_event_stream_lost_token
	local last_source_measurement_sequence="" last_target_measurement_sequence=""
	local final_source_confirmation_measurement_sequence="" final_target_confirmation_measurement_sequence=""
	local baseline_loss_probe_path

	if ! baseline_loss_probe_path="$(capture_session_delta_loss_probe "$SOURCE_VM" "${label}-baseline" "")" ||
		! baseline_event_stream_lost_token="$(ha_session_delta_loss_baseline_token "$baseline_loss_probe_path")" ||
		! baseline_event_stream_lost="$(ha_status_summary_value "$baseline_loss_probe_path" "Event stream HA session delta lost total")"; then
		void "${label}: helper loss baseline unavailable or malformed (${source_node}->${target_node})"
		return 0
	fi

	while (( tries > 0 )); do
		# TARGET first, then source: a create counted as received is counted as
		# sent immediately afterward, so sent - received reads high, not low.
		capture_sync_snapshot "$TARGET_VM" "${label}-target"
		capture_sync_snapshot "$SOURCE_VM" "${label}-source"
		local source_path target_path
		source_path="$(sync_snapshot_path "${label}-source" "$SOURCE_VM")"
		target_path="$(sync_snapshot_path "${label}-target" "$TARGET_VM")"
		local loss_path event_stream_lost_since
		if ! loss_path="$(capture_session_delta_loss_probe "$SOURCE_VM" "${label}-sample" "$baseline_event_stream_lost_token")" ||
			! event_stream_lost_since="$(ha_session_delta_loss_since_value "$loss_path")"; then
			void "${label}: helper loss-since query unavailable or malformed (${source_node}->${target_node})"
			return 0
		fi
		local next_source_measurement_sequence next_target_measurement_sequence
		local source_measurement_fresh=1 target_measurement_fresh=1
		if ! next_source_measurement_sequence="$(ha_status_summary_value "$source_path" "Helper status measurement sequence")" ||
			[[ ! "$next_source_measurement_sequence" =~ ^[0-9]+$ ]] ||
			! next_target_measurement_sequence="$(ha_status_summary_value "$target_path" "Helper status measurement sequence")" ||
			[[ ! "$next_target_measurement_sequence" =~ ^[0-9]+$ ]]; then
			void "${label}: helper status measurement sequence malformed"
			return 0
		fi
		if [[ -n "$last_source_measurement_sequence" ]]; then
			if ha_u64_less "$next_source_measurement_sequence" "$last_source_measurement_sequence"; then
				stable=0
				final_source_confirmation_measurement_sequence=""
				source_measurement_fresh=0
			fi
			if ha_u64_less "$next_target_measurement_sequence" "$last_target_measurement_sequence"; then
				stable=0
				final_target_confirmation_measurement_sequence=""
				target_measurement_fresh=0
			fi
			if ha_u64_equal "$next_source_measurement_sequence" "$last_source_measurement_sequence"; then
				source_measurement_fresh=0
			fi
			if ha_u64_equal "$next_target_measurement_sequence" "$last_target_measurement_sequence"; then
				target_measurement_fresh=0
			fi
		fi
		last_source_measurement_sequence="$next_source_measurement_sequence"
		last_target_measurement_sequence="$next_target_measurement_sequence"
		local sample_status sample_diagnostic
		if sample_diagnostic="$(ha_session_sync_idle_sample "$source_node" "$target_node" "$source_path" "$target_path" "$baseline_sent" "$baseline_received" "$baseline_dropped" "$baseline_event_stream_lost" "$event_stream_lost_since" 2>&1)"; then
			sample_status=0
		else
			sample_status=$?
		fi
		if (( (source_measurement_fresh == 0 || target_measurement_fresh == 0) && sample_status == 0 )); then
			sample_status=1
			sample_diagnostic="cached source or target helper status measurement sequence did not advance"
		fi
		if (( sample_status == 2 )); then
			void "${label}: session sync evidence blind: ${sample_diagnostic}"
			return 0
		fi
		if (( sample_status != 0 && sample_status != 1 && sample_status != 3 && sample_status != 4 )); then
			void "${label}: session sync sample verdict ${sample_status} unknown: ${sample_diagnostic}"
			return 0
		fi
		local source_sent target_recv target_pending target_drained source_dropped
		source_sent="$(ha_sync_stats_value "$source_path" "Session create" sent)"
		source_dropped="$(ha_status_summary_value "$source_path" "Session delta dropped")"
		target_recv="$(ha_sync_stats_value "$target_path" "Session create" received)"
		target_pending="$(ha_status_summary_value "$target_path" "Session delta pending")"
		target_drained="$(ha_status_summary_value "$target_path" "Session delta drained")"
		if ha_u64_greater "$event_stream_lost_since" 0; then
			stable=0
			final_source_confirmation_measurement_sequence=""
			final_target_confirmation_measurement_sequence=""
		fi
		if (( sample_status == 0 )); then
			if (( source_measurement_fresh != 0 && target_measurement_fresh != 0 &&
				stable < stable_needed )); then
				stable=$((stable + 1))
			fi
			if (( source_measurement_fresh != 0 && target_measurement_fresh != 0 &&
				stable >= stable_needed )); then
				if [[ -z "$final_source_confirmation_measurement_sequence" ||
					-z "$final_target_confirmation_measurement_sequence" ]]; then
					final_source_confirmation_measurement_sequence="$next_source_measurement_sequence"
					final_target_confirmation_measurement_sequence="$next_target_measurement_sequence"
				elif ha_u64_greater "$next_source_measurement_sequence" "$final_source_confirmation_measurement_sequence" &&
					ha_u64_greater "$next_target_measurement_sequence" "$final_target_confirmation_measurement_sequence"; then
					# The helper answers this query against the immutable wait-start
					# baseline on a fresh round trip after the stable window.
					if ! loss_path="$(capture_session_delta_loss_probe "$SOURCE_VM" "${label}-confirmation" "$baseline_event_stream_lost_token")" ||
						! event_stream_lost_since="$(ha_session_delta_loss_since_value "$loss_path")"; then
						void "${label}: helper loss confirmation unavailable or malformed (${source_node}->${target_node})"
						return 0
					fi
					if ha_u64_greater "$event_stream_lost_since" 0; then
						printf 'session sync %s->%s final helper confirmation reports %s HA event-stream session delta loss since baseline total=%s\n' \
							"$source_node" "$target_node" "$event_stream_lost_since" "$baseline_event_stream_lost" >&2
						stable=0
						final_source_confirmation_measurement_sequence=""
						final_target_confirmation_measurement_sequence=""
					else
						pass "${label}: session sync idle (source_sent=${source_sent} target_recv=${target_recv} target_delta_pending=${target_pending} target_delta_drained=${target_drained})"
						return 0
					fi
				fi
			fi
		elif (( sample_status == 3 || sample_status == 4 )); then
			# Rewind/floor changes rebaseline only sync counts. The event-stream
			# loss token remains fixed; helper identity changes VOID the proof.
			stable=0
			final_source_confirmation_measurement_sequence=""
			final_target_confirmation_measurement_sequence=""
			baseline_sent="$source_sent"
			baseline_received="$target_recv"
			baseline_dropped="$source_dropped"
		else
			if (( stable >= stable_needed )); then
				final_source_confirmation_measurement_sequence=""
				final_target_confirmation_measurement_sequence=""
			fi
			if [[ -z "$baseline_sent" ]]; then
				baseline_sent="$source_sent"
				baseline_received="$target_recv"
				baseline_dropped="$source_dropped"
			fi
		fi
		prev_source_sent="$source_sent"
		prev_target_recv="$target_recv"
		prev_target_pending="$target_pending"
		prev_target_drained="$target_drained"
		sleep 1
		tries=$((tries - 1))
	done
	fail "${label}: session sync did not become idle before timeout (source_sent=${prev_source_sent:-0} target_recv=${prev_target_recv:-0} target_delta_pending=${prev_target_pending:-0} target_delta_drained=${prev_target_drained:-0})"
	return 1
}




# #20578: delegate standby readiness to shared tri-state ha_standby_status_verdict
# (0 = ready/PASS, 1 = measured not-ready/FAIL, 2 = capture/parse blind/VOID).
standby_userspace_ready_vm() {
	local vm="$1"
	local rg="$2"
	local tmp_dir="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
	local tmp_stats rc=0
	mkdir -p "$tmp_dir" 2>/dev/null || true
	tmp_stats="$(mktemp "${tmp_dir}/standby-stats.XXXXXX")" || {
		printf 'standby status %s: failed to allocate capture file\n' "$vm" >&2
		return 2
	}
	if ! run_vm "$vm" 'cli -c "show chassis cluster data-plane statistics"' >"$tmp_stats" 2>/dev/null; then
		rm -f "$tmp_stats"
		printf 'standby status %s: CLI capture failed\n' "$vm" >&2
		return 2
	fi
	ha_standby_status_verdict "$tmp_stats" "$rg" || rc=$?
	rm -f "$tmp_stats"
	return "$rc"
}

validate_target_connectivity() {
	local label="$1"
	if validate_target_reachability; then
		pass "${label}: target ${IPERF_TARGET} reachable"
	else
		fail "${label}: target ${IPERF_TARGET} unreachable"
	fi
}

validate_phase_fabric_path() {
	local cycle="$1"
	local phase="$2"
	local from_vm="$3"
	local from_name="$4"
	local to_vm="$5"
	local to_name="$6"
	local from_pre from_post to_pre to_post
	local from_if_baseline from_if_post
	local from_fabric_pre from_fabric_post from_fabric_delta
	local from_wan_tx_base from_wan_tx_post from_wan_tx_delta
	local from_screen_delta to_screen_delta screen_delta
	local report_line report_misses report_creates
	local from_session_delta
	local from_neighbor_delta to_neighbor_delta neighbor_delta
	local from_route_delta to_route_delta route_delta
	local from_policy_delta to_policy_delta policy_delta
	local from_churn

	from_pre="$(cycle_stats_path "$cycle" "${phase}-pre" "$from_vm")"
	from_post="$(cycle_stats_path "$cycle" "${phase}-post" "$from_vm")"
	to_pre="$(cycle_stats_path "$cycle" "${phase}-pre" "$to_vm")"
	to_post="$(cycle_stats_path "$cycle" "${phase}-post" "$to_vm")"
	from_if_baseline="$(cycle_interfaces_path "$cycle" "$phase" "$from_vm")"
	from_if_post="$(cycle_interfaces_path "$cycle" "${phase}-post" "$from_vm")"

	# #18680: verify helper process identity on both nodes before computing any
	# phase deltas (same PID guard as test-failover.sh #18670).
	if ! phase_helper_identity_check "$from_pre" "$from_post" "cycle ${cycle} ${phase}: ${from_name}"; then return 0; fi
	if ! phase_helper_identity_check "$to_pre" "$to_post" "cycle ${cycle} ${phase}: ${to_name}"; then return 0; fi

	if ! from_fabric_pre="$(ha_status_fabric_tx_packets "$from_if_baseline" 2>&1)"; then
		void "cycle ${cycle} ${phase}: ${from_name} fabric TX evidence blind: ${from_fabric_pre}"
		return 0
	fi
	if ! from_fabric_post="$(ha_status_fabric_tx_packets "$from_if_post" 2>&1)"; then
		void "cycle ${cycle} ${phase}: ${from_name} fabric TX evidence blind: ${from_fabric_post}"
		return 0
	fi
	if ! from_fabric_delta="$(ha_nondecreasing_delta "$from_fabric_pre" "$from_fabric_post" 2>&1)"; then
		void "cycle ${cycle} ${phase}: ${from_name} fabric TX evidence blind: ${from_fabric_delta}"
		return 0
	fi
	if ! from_wan_tx_base="$(ha_interface_packets_value "$from_if_baseline" "$STANDBY_WAN_IFACE_REGEX" tx 2>&1)"; then
		void "cycle ${cycle} ${phase}: standby ${from_name} WAN TX evidence blind: ${from_wan_tx_base}"
		return 0
	fi
	if ! from_wan_tx_post="$(ha_interface_packets_value "$from_if_post" "$STANDBY_WAN_IFACE_REGEX" tx 2>&1)"; then
		void "cycle ${cycle} ${phase}: standby ${from_name} WAN TX evidence blind: ${from_wan_tx_post}"
		return 0
	fi
	if ! from_wan_tx_delta="$(ha_nondecreasing_delta "$from_wan_tx_base" "$from_wan_tx_post" 2>&1)"; then
		void "cycle ${cycle} ${phase}: standby ${from_name} WAN TX counter evidence blind: ${from_wan_tx_delta}"
		return 0
	fi

	# #18680: raw Session misses and Session creates are strictly report-only
	# (matching test-failover.sh #18670); do not judge/fail on raw miss deltas.
	report_line=""
	if report_misses="$(status_summary_delta "$from_post" "$from_pre" "Session misses" "cycle ${cycle} ${phase}: ${from_name}" 2>/dev/null)" \
		&& report_creates="$(status_summary_delta "$from_post" "$from_pre" "Session creates" "cycle ${cycle} ${phase}: ${from_name}" 2>/dev/null)"; then
		report_line="${from_name} misses=${report_misses} creates=${report_creates}"
	else
		report_line="${from_name} unavailable"
	fi
	if report_misses="$(status_summary_delta "$to_post" "$to_pre" "Session misses" "cycle ${cycle} ${phase}: ${to_name}" 2>/dev/null)" \
		&& report_creates="$(status_summary_delta "$to_post" "$to_pre" "Session creates" "cycle ${cycle} ${phase}: ${to_name}" 2>/dev/null)"; then
		report_line+=" ${to_name} misses=${report_misses} creates=${report_creates}"
	else
		report_line+=" ${to_name} unavailable"
	fi
	info "cycle ${cycle} ${phase}: report-only session counters (phase-pre->phase-post): ${report_line}"

	if [[ ! "$MAX_FAILOVER_SCREEN_DROPS_DELTA" =~ ^[0-9]+$ ]]; then
		void "cycle ${cycle} ${phase}: MAX_FAILOVER_SCREEN_DROPS_DELTA is malformed (${MAX_FAILOVER_SCREEN_DROPS_DELTA})"
		return 0
	fi
	if ! phase_status_delta from_screen_delta "$from_post" "$from_pre" "Screen drops" "cycle ${cycle} ${phase}: ${from_name}"; then return 0; fi
	if ! phase_status_delta to_screen_delta "$to_post" "$to_pre" "Screen drops" "cycle ${cycle} ${phase}: ${to_name}"; then return 0; fi
	screen_delta=$(( from_screen_delta + to_screen_delta ))
	if (( screen_delta <= 10#$MAX_FAILOVER_SCREEN_DROPS_DELTA )); then
		pass "cycle ${cycle} ${phase}: screen drops delta ${screen_delta} (source=${from_screen_delta} target=${to_screen_delta}, limit ${MAX_FAILOVER_SCREEN_DROPS_DELTA})"
	else
		fail "cycle ${cycle} ${phase}: screen drops delta ${screen_delta} (source=${from_screen_delta} target=${to_screen_delta}) exceeds ${MAX_FAILOVER_SCREEN_DROPS_DELTA}"
	fi

	if ! phase_status_delta from_neighbor_delta "$from_post" "$from_pre" "Neighbor misses" "cycle ${cycle} ${phase}: ${from_name}"; then return 0; fi
	if ! phase_status_delta to_neighbor_delta "$to_post" "$to_pre" "Neighbor misses" "cycle ${cycle} ${phase}: ${to_name}"; then return 0; fi
	neighbor_delta=$(( from_neighbor_delta + to_neighbor_delta ))
	if (( neighbor_delta <= MAX_FAILOVER_NEIGHBOR_MISS_DELTA )); then
		pass "cycle ${cycle} ${phase}: neighbor miss delta ${neighbor_delta} (source=${from_neighbor_delta} target=${to_neighbor_delta})"
	else
		fail "cycle ${cycle} ${phase}: neighbor miss delta ${neighbor_delta} (source=${from_neighbor_delta} target=${to_neighbor_delta}) exceeds ${MAX_FAILOVER_NEIGHBOR_MISS_DELTA}"
	fi

	if ! phase_status_delta from_route_delta "$from_post" "$from_pre" "Route misses" "cycle ${cycle} ${phase}: ${from_name}"; then return 0; fi
	if ! phase_status_delta to_route_delta "$to_post" "$to_pre" "Route misses" "cycle ${cycle} ${phase}: ${to_name}"; then return 0; fi
	route_delta=$(( from_route_delta + to_route_delta ))
	if (( route_delta <= MAX_FAILOVER_ROUTE_MISS_DELTA )); then
		pass "cycle ${cycle} ${phase}: route miss delta ${route_delta} (source=${from_route_delta} target=${to_route_delta})"
	else
		fail "cycle ${cycle} ${phase}: route miss delta ${route_delta} (source=${from_route_delta} target=${to_route_delta}) exceeds ${MAX_FAILOVER_ROUTE_MISS_DELTA}"
	fi

	if ! phase_status_delta from_policy_delta "$from_post" "$from_pre" "Policy denied packets" "cycle ${cycle} ${phase}: ${from_name}"; then return 0; fi
	if ! phase_status_delta to_policy_delta "$to_post" "$to_pre" "Policy denied packets" "cycle ${cycle} ${phase}: ${to_name}"; then return 0; fi
	policy_delta=$(( from_policy_delta + to_policy_delta ))
	if (( policy_delta <= MAX_FAILOVER_POLICY_DENIED_DELTA )); then
		pass "cycle ${cycle} ${phase}: policy denied delta ${policy_delta} (source=${from_policy_delta} target=${to_policy_delta})"
	else
		fail "cycle ${cycle} ${phase}: policy denied delta ${policy_delta} (source=${from_policy_delta} target=${to_policy_delta}) exceeds ${MAX_FAILOVER_POLICY_DENIED_DELTA}"
	fi

	if [[ "${REQUIRE_FABRIC_ACTIVITY}" == "1" ]]; then
		if ! phase_status_delta from_session_delta "$from_post" "$from_pre" "Session misses" "cycle ${cycle} ${phase}: ${from_name}"; then return 0; fi
		from_churn=$(( from_session_delta + from_neighbor_delta + from_route_delta + from_policy_delta ))
		if (( from_fabric_delta >= MIN_FABRIC_TX_DELTA )); then
			pass "cycle ${cycle} ${phase}: ${from_name} fabric TX delta ${from_fabric_delta}"
		elif (( from_churn >= FABRIC_ACTIVITY_TRIGGER_DELTA )); then
			fail "cycle ${cycle} ${phase}: ${from_name} fabric TX delta ${from_fabric_delta} with old-owner churn ${from_churn} (>= ${FABRIC_ACTIVITY_TRIGGER_DELTA})"
		else
			pass "cycle ${cycle} ${phase}: ${from_name} fabric TX delta ${from_fabric_delta}; old-owner churn ${from_churn} below trigger ${FABRIC_ACTIVITY_TRIGGER_DELTA}"
		fi
	else
		pass "cycle ${cycle} ${phase}: ${from_name} fabric TX delta ${from_fabric_delta}"
	fi

	if [[ "${REQUIRE_STANDBY_READY}" == "1" ]]; then
		local standby_rc=0 standby_diag=""
		standby_diag="$(standby_userspace_ready_vm "$from_vm" "$RG" 2>&1)" || standby_rc=$?
		if (( standby_rc == 0 )); then
			pass "cycle ${cycle} ${phase}: standby ${from_name} remained armed with ready bindings"
		elif (( standby_rc == 1 )); then
			fail "cycle ${cycle} ${phase}: standby ${from_name} lost userspace readiness (${standby_diag})"
		else
			void "cycle ${cycle} ${phase}: standby ${from_name} readiness evidence blind (${standby_diag})"
		fi
	fi

	if (( from_wan_tx_delta <= MAX_STANDBY_WAN_TX_DELTA )); then
		pass "cycle ${cycle} ${phase}: standby ${from_name} WAN TX delta ${from_wan_tx_delta}"
	else
		fail "cycle ${cycle} ${phase}: standby ${from_name} WAN TX delta" \
			"${from_wan_tx_delta} exceeds ${MAX_STANDBY_WAN_TX_DELTA}"
	fi
}

capture_transition_window() {
	local cycle="$1"
	local phase="$2"
	local seconds="$3"
	local sample stats_path interfaces_path
	for (( sample = 1; sample <= seconds; sample++ )); do
		if ! cycle_sleep 1 0; then
			fail "cycle ${cycle} ${phase}: iperf3 exited during transition sample ${sample}/${seconds}"
			break
		fi
		stats_path="$(transition_stats_path "$cycle" "$phase" "$sample" "$FW0")"
		if ! run_vm "$FW0" 'cli -c "show chassis cluster data-plane statistics"' >"$stats_path" 2>&1; then
			fail "cycle ${cycle} ${phase}: failed to capture ${FW0} transition statistics sample ${sample}"
		fi
		stats_path="$(transition_stats_path "$cycle" "$phase" "$sample" "$FW1")"
		if ! run_vm "$FW1" 'cli -c "show chassis cluster data-plane statistics"' >"$stats_path" 2>&1; then
			fail "cycle ${cycle} ${phase}: failed to capture ${FW1} transition statistics sample ${sample}"
		fi
		interfaces_path="$(transition_interfaces_path "$cycle" "$phase" "$sample" "$FW0")"
		if ! run_vm "$FW0" 'cli -c "show chassis cluster data-plane interfaces"' >"$interfaces_path" 2>&1; then
			fail "cycle ${cycle} ${phase}: failed to capture ${FW0} transition interface sample ${sample}"
		fi
		interfaces_path="$(transition_interfaces_path "$cycle" "$phase" "$sample" "$FW1")"
		if ! run_vm "$FW1" 'cli -c "show chassis cluster data-plane interfaces"' >"$interfaces_path" 2>&1; then
			fail "cycle ${cycle} ${phase}: failed to capture ${FW1} transition interface sample ${sample}"
		fi
	done
}

sample_window_interface_packets() {
	local cycle="$1"
	local phase="$2"
	local seconds="$3"
	local vm="$4"
	local iface_regex="$5"
	local direction="$6"
	local agg="${7:-last}"
	python3 - "$ARTIFACT_DIR" "$cycle" "$phase" "$seconds" "$(vm_artifact_suffix "$vm")" "$iface_regex" "$direction" "$agg" <<'PY'
import pathlib
import re
import sys

artifact_dir = pathlib.Path(sys.argv[1])
cycle = sys.argv[2]
phase = sys.argv[3]
seconds = int(sys.argv[4])
suffix = sys.argv[5]
iface_regex = re.compile(sys.argv[6])
direction = sys.argv[7]
agg = sys.argv[8]
if direction not in {"rx", "tx"}:
    print(f"invalid packet direction: {direction}", file=sys.stderr)
    raise SystemExit(2)
idx = 10 if direction == "rx" else 11
values = []

for sample in range(1, seconds + 1):
    path = artifact_dir / f"cycle{cycle}-{phase}-watch{sample:02d}-{suffix}-dp-interfaces.txt"
    if not path.exists():
        print(f"missing transition interface snapshot: {path}", file=sys.stderr)
        raise SystemExit(2)
    total = 0
    in_bindings = False
    skip_header = False
    matched = False
    bindings_rows = 0
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = raw_line.strip()
        if stripped == "Userspace bindings:":
            in_bindings = True
            skip_header = True
            continue
        if in_bindings and not stripped:
            break
        if not in_bindings:
            continue
        if skip_header:
            skip_header = False
            continue
        bindings_rows += 1
        parts = stripped.split()
        if len(parts) < 20:
            continue
        iface = parts[19]
        if not iface_regex.fullmatch(iface):
            continue
        matched = True
        try:
            total += int(parts[idx])
        except (IndexError, ValueError):
            print(f"invalid {direction} counter for {iface} in {path}", file=sys.stderr)
            raise SystemExit(2)
    if not in_bindings:
        print(f"userspace bindings section not found in {path}", file=sys.stderr)
        raise SystemExit(2)
    if not matched:
        if bindings_rows == 0:
            print(f"userspace bindings section empty in {path}", file=sys.stderr)
        else:
            print(f"no interfaces matching /{iface_regex.pattern}/ in {path}", file=sys.stderr)
        raise SystemExit(2)
    values.append(total)

if not values:
    print("no transition interface samples collected", file=sys.stderr)
    raise SystemExit(2)
elif agg == "max":
    print(max(values))
else:
    print(values[-1])
PY
}

sample_window_value() {
	local cycle="$1"
	local phase="$2"
	local seconds="$3"
	local vm="$4"
	local label="$5"
	local agg="${6:-last}"
	python3 - "$ARTIFACT_DIR" "$cycle" "$phase" "$seconds" "$(vm_artifact_suffix "$vm")" "$label" "$agg" <<'PY'
import pathlib
import re
import sys

artifact_dir = pathlib.Path(sys.argv[1])
cycle = sys.argv[2]
phase = sys.argv[3]
seconds = int(sys.argv[4])
suffix = sys.argv[5]
label = sys.argv[6]
agg = sys.argv[7]
pattern = f"  {label}:"
values = []
for sample in range(1, seconds + 1):
    path = artifact_dir / f"cycle{cycle}-{phase}-watch{sample:02d}-{suffix}-dp-stats.txt"
    if not path.exists():
        print(f"missing transition statistics snapshot: {path}", file=sys.stderr)
        raise SystemExit(2)
    found = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith(pattern):
            continue
        match = re.search(r"(-?\d+)", line.split(":", 1)[1])
        if match:
            values.append(int(match.group(1)))
            found = True
        break
    if not found:
        print(f"label {label!r} not found in {path}", file=sys.stderr)
        raise SystemExit(2)

if not values:
    print("no transition statistics samples collected", file=sys.stderr)
    raise SystemExit(2)
elif agg == "max":
    print(max(values))
else:
    print(values[-1])
PY
}

validate_transition_window() {
	local cycle="$1"
	local phase="$2"
	local from_vm="$3"
	local from_name="$4"
	local to_vm="$5"
	local to_name="$6"
	local seconds="$7"
	local from_pre to_pre
	local from_if_pre to_if_pre
	local to_kernel_rx_dropped_max from_no_frame_max
	local to_kernel_rx_dropped_pre from_no_frame_pre
	local to_kernel_rx_dropped_delta from_no_frame_delta
	local from_pending_local_max to_pending_local_max
	local from_outstanding_max to_outstanding_max
	local from_lan_rx_max from_fabric_tx_max to_fabric_rx_max to_wan_tx_max
	local from_lan_rx_pre from_fabric_tx_pre to_fabric_rx_pre to_wan_tx_pre
	local from_lan_rx_delta from_fabric_tx_delta to_fabric_rx_delta to_wan_tx_delta

	from_pre="$(cycle_stats_path "$cycle" "${phase}-pre" "$from_vm")"
	to_pre="$(cycle_stats_path "$cycle" "${phase}-pre" "$to_vm")"
	from_if_pre="$(cycle_interfaces_path "$cycle" "${phase}-pre" "$from_vm")"
	to_if_pre="$(cycle_interfaces_path "$cycle" "${phase}-pre" "$to_vm")"

	to_kernel_rx_dropped_max="$(sample_window_value "$cycle" "$phase" "$seconds" "$to_vm" "Kernel RX dropped" max)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${to_name} transition kernel RX drop samples"
		return
	}
	from_no_frame_max="$(sample_window_value "$cycle" "$phase" "$seconds" "$from_vm" "Direct TX no-frame fb" max)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${from_name} transition direct no-frame samples"
		return
	}
	from_pending_local_max="$(sample_window_value "$cycle" "$phase" "$seconds" "$from_vm" "Pending TX local" max)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${from_name} pending-local transition samples"
		return
	}
	to_pending_local_max="$(sample_window_value "$cycle" "$phase" "$seconds" "$to_vm" "Pending TX local" max)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${to_name} pending-local transition samples"
		return
	}
	from_outstanding_max="$(sample_window_value "$cycle" "$phase" "$seconds" "$from_vm" "Outstanding TX" max)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${from_name} outstanding-TX transition samples"
		return
	}
	to_outstanding_max="$(sample_window_value "$cycle" "$phase" "$seconds" "$to_vm" "Outstanding TX" max)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${to_name} outstanding-TX transition samples"
		return
	}
	from_lan_rx_max="$(
		sample_window_interface_packets "$cycle" "$phase" "$seconds" "$from_vm" \
			'ge-[0-9]+-0-1' rx max
	)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${from_name} LAN RX transition samples"
		return
	}
	from_fabric_tx_max="$(
		sample_window_interface_packets "$cycle" "$phase" "$seconds" "$from_vm" \
			'ge-[0-9]+-0-0' tx max
	)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${from_name} fabric TX transition samples"
		return
	}
	to_fabric_rx_max="$(sample_window_interface_packets "$cycle" "$phase" "$seconds" "$to_vm" 'ge-[0-9]+-0-0' rx max)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${to_name} fabric RX transition samples"
		return
	}
	to_wan_tx_max="$(sample_window_interface_packets "$cycle" "$phase" "$seconds" "$to_vm" 'ge-[0-9]+-0-2' tx max)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${to_name} WAN TX transition samples"
		return
	}

	to_kernel_rx_dropped_pre="$(ha_status_summary_value "$to_pre" "Kernel RX dropped")" || {
		fail "cycle ${cycle} ${phase}: unable to read ${to_name} pre-transition kernel RX drop baseline"
		return
	}
	from_no_frame_pre="$(ha_status_summary_value "$from_pre" "Direct TX no-frame fb")" || {
		fail "cycle ${cycle} ${phase}: unable to read ${from_name} pre-transition direct no-frame baseline"
		return
	}
	from_lan_rx_pre="$(ha_interface_packets_value "$from_if_pre" 'ge-[0-9]+-0-1' rx)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${from_name} pre-transition LAN RX baseline"
		return
	}
	from_fabric_tx_pre="$(ha_interface_packets_value "$from_if_pre" 'ge-[0-9]+-0-0' tx)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${from_name} pre-transition fabric TX baseline"
		return
	}
	to_fabric_rx_pre="$(ha_interface_packets_value "$to_if_pre" 'ge-[0-9]+-0-0' rx)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${to_name} pre-transition fabric RX baseline"
		return
	}
	to_wan_tx_pre="$(ha_interface_packets_value "$to_if_pre" 'ge-[0-9]+-0-2' tx)" || {
		fail "cycle ${cycle} ${phase}: unable to read ${to_name} pre-transition WAN TX baseline"
		return
	}

	to_kernel_rx_dropped_delta="$(
		ha_nondecreasing_delta "$to_kernel_rx_dropped_pre" \
			"$to_kernel_rx_dropped_max"
	)" || {
		fail "cycle ${cycle} ${phase}: ${to_name} transition kernel RX dropped counter decreased" \
			"from ${to_kernel_rx_dropped_pre} to ${to_kernel_rx_dropped_max}; failing closed"
		return
	}
	from_no_frame_delta="$(ha_nondecreasing_delta "$from_no_frame_pre" "$from_no_frame_max")" || {
		fail "cycle ${cycle} ${phase}: ${from_name} transition direct no-frame counter decreased" \
			"from ${from_no_frame_pre} to ${from_no_frame_max}; failing closed"
		return
	}
	from_lan_rx_delta="$(ha_nondecreasing_delta "$from_lan_rx_pre" "$from_lan_rx_max")" || {
		fail "cycle ${cycle} ${phase}: ${from_name} transition LAN RX counter decreased" \
			"from ${from_lan_rx_pre} to ${from_lan_rx_max}; failing closed"
		return
	}
	from_fabric_tx_delta="$(ha_nondecreasing_delta "$from_fabric_tx_pre" "$from_fabric_tx_max")" || {
		fail "cycle ${cycle} ${phase}: ${from_name} transition fabric TX counter decreased" \
			"from ${from_fabric_tx_pre} to ${from_fabric_tx_max}; failing closed"
		return
	}
	to_fabric_rx_delta="$(ha_nondecreasing_delta "$to_fabric_rx_pre" "$to_fabric_rx_max")" || {
		fail "cycle ${cycle} ${phase}: ${to_name} transition fabric RX counter decreased" \
			"from ${to_fabric_rx_pre} to ${to_fabric_rx_max}; failing closed"
		return
	}
	to_wan_tx_delta="$(ha_nondecreasing_delta "$to_wan_tx_pre" "$to_wan_tx_max")" || {
		fail "cycle ${cycle} ${phase}: ${to_name} transition WAN TX counter decreased" \
			"from ${to_wan_tx_pre} to ${to_wan_tx_max}; failing closed"
		return
	}

	if (( to_kernel_rx_dropped_delta <= MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA )); then
		pass "cycle ${cycle} ${phase}: ${to_name} transition kernel RX dropped delta ${to_kernel_rx_dropped_delta}"
	else
		fail "cycle ${cycle} ${phase}: ${to_name} transition kernel RX dropped delta ${to_kernel_rx_dropped_delta} exceeds ${MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA}"
	fi

	if (( from_no_frame_delta <= MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA )); then
		pass "cycle ${cycle} ${phase}: ${from_name} transition direct no-frame delta ${from_no_frame_delta}"
	else
		fail "cycle ${cycle} ${phase}: ${from_name} transition direct no-frame delta ${from_no_frame_delta} exceeds ${MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA}"
	fi

	pass "cycle ${cycle} ${phase}: path old-owner lan-rx=${from_lan_rx_delta} fabric-tx=${from_fabric_tx_delta}; new-owner fabric-rx=${to_fabric_rx_delta} wan-tx=${to_wan_tx_delta}"
	if (( from_lan_rx_delta >= TRANSITION_PATH_TRIGGER_PKTS )); then
		if (( from_fabric_tx_delta < MIN_FABRIC_TX_DELTA )); then
			fail "cycle ${cycle} ${phase}: stale-owner LAN RX delta ${from_lan_rx_delta} but old-owner fabric TX delta ${from_fabric_tx_delta} < ${MIN_FABRIC_TX_DELTA}"
		fi
		if (( to_fabric_rx_delta < MIN_TRANSITION_FABRIC_RX_DELTA )); then
			fail "cycle ${cycle} ${phase}: stale-owner LAN RX delta ${from_lan_rx_delta} but new-owner fabric RX delta ${to_fabric_rx_delta} < ${MIN_TRANSITION_FABRIC_RX_DELTA}"
		fi
		if (( to_wan_tx_delta < MIN_TRANSITION_WAN_TX_DELTA )); then
			fail "cycle ${cycle} ${phase}: stale-owner LAN RX delta ${from_lan_rx_delta} but new-owner WAN TX delta ${to_wan_tx_delta} < ${MIN_TRANSITION_WAN_TX_DELTA}"
		fi
	else
		pass "cycle ${cycle} ${phase}: old-owner LAN RX delta ${from_lan_rx_delta} below stale-owner trigger ${TRANSITION_PATH_TRIGGER_PKTS}"
	fi

	pass "cycle ${cycle} ${phase}: ${from_name} max pending-local=${from_pending_local_max} outstanding-tx=${from_outstanding_max}; ${to_name} max pending-local=${to_pending_local_max} outstanding-tx=${to_outstanding_max}"
}

zero_port_tcp_sessions() {
	local vm="$1"
	run_vm "$vm" "cli -c \"show security flow session destination-prefix ${IPERF_TARGET}\" 2>/dev/null | grep -Ec '^[[:space:]]+(In|Out): .*\\/0;tcp' || true"
}

validate_clean_session_baseline() {
	if [[ "${CHECK_KERNEL_SESSION_TABLE}" != "1" ]]; then
		pass "preflight: kernel session-table checks disabled for userspace failover validation"
		return 0
	fi
	local source_zero target_zero
	source_zero="$(zero_port_tcp_sessions "$SOURCE_VM")"
	target_zero="$(zero_port_tcp_sessions "$TARGET_VM")"
	if [[ "$source_zero" -gt 0 || "$target_zero" -gt 0 ]]; then
		capture_vm_state "$SOURCE_VM" "preflight-source"
		capture_vm_state "$TARGET_VM" "preflight-target"
		if [[ "$ALLOW_STALE_SESSIONS" == "1" ]]; then
			fail "preflight: stale zero-port TCP sessions present (source=${source_zero} target=${target_zero})"
		else
			die "preflight: stale zero-port TCP sessions present (source=${source_zero} target=${target_zero}); redeploy or clear flow state before stress testing"
		fi
	else
		pass "preflight: no stale zero-port TCP sessions on source or target owner"
	fi
}

session_count() {
	local vm="$1"
	run_vm "$vm" "cli -c \"show security flow session destination-prefix ${IPERF_TARGET}\" 2>/dev/null | grep -c '^Session ID:' || true"
}

validate_target_reachability() {
	local ping_log="/tmp/userspace-rg${RG}-ping.out"
	local tcp_log="/tmp/userspace-rg${RG}-tcp.out"
	run_host "ping -c 3 -W 1 ${IPERF_TARGET} >${ping_log} 2>&1 || true"
	if run_host "grep -q 'bytes from' ${ping_log}"; then
		return 0
	fi
	# Some targets drop the first probe while ARP/NDP settles. Fall back to a
	# TCP handshake against the iperf3 server so failover validation does not
	# fail before the actual RG transition is exercised.
	if run_host "timeout 3 bash -lc 'echo > /dev/tcp/${IPERF_TARGET}/${IPERF_PORT}' >${tcp_log} 2>&1"; then
		return 0
	fi
	return 1
}

external_ping_path() {
	local label="$1"
	printf '%s\n' "${ARTIFACT_DIR}/external-${label}.txt"
}

check_external_ping() {
	local label="$1"
	local family="$2"
	local target="$3"
	local path remote_path
	path="$(external_ping_path "${label}")"
	remote_path="/tmp/userspace-rg${RG}-${label}.txt"
	local escaped_target escaped_count escaped_remote_path
	escaped_target=$(printf '%q' "${target}")
	escaped_count=$(printf '%q' "${EXTERNAL_PING_COUNT}")
	escaped_remote_path=$(printf '%q' "${remote_path}")
	if [[ "$family" == "6" ]]; then
		run_host "ping -6 -c ${escaped_count} -W 1 ${escaped_target} >${escaped_remote_path} 2>&1 || true"
	else
		run_host "ping -c ${escaped_count} -W 1 ${escaped_target} >${escaped_remote_path} 2>&1 || true"
	fi
	run_host "cat ${escaped_remote_path} 2>/dev/null || true" >"${path}"
	run_host "grep -q 'bytes from' ${escaped_remote_path}"
}

validate_external_connectivity() {
	local label="$1"
	if [[ "${CHECK_EXTERNAL_REACHABILITY}" != "1" ]]; then
		info "${label}: external reachability checks skipped (CHECK_EXTERNAL_REACHABILITY=${CHECK_EXTERNAL_REACHABILITY})"
		return 0
	fi
	local ok=0
	if check_external_ping "${label}-ipv4" 4 "${EXTERNAL_V4_TARGET}"; then
		pass "${label}: external IPv4 reachable (${EXTERNAL_V4_TARGET})"
	else
		fail "${label}: external IPv4 unreachable (${EXTERNAL_V4_TARGET})"
		ok=1
	fi
	if check_external_ping "${label}-ipv6" 6 "${EXTERNAL_V6_TARGET}"; then
		pass "${label}: external IPv6 reachable (${EXTERNAL_V6_TARGET})"
	else
		fail "${label}: external IPv6 unreachable (${EXTERNAL_V6_TARGET})"
		ok=1
	fi
	return "$ok"
}

aged_assert_all_node0_posture() {
	local status rg owner failures=0
	if [[ "$SOURCE_NODE" != "0" || "$TARGET_NODE" != "1" ]]; then
		fail "aged-failover: all-node0 cell requires SOURCE_NODE=0 and TARGET_NODE=1 (got ${SOURCE_NODE}->${TARGET_NODE})"
		return 1
	fi
	status="$(run_vm "$FW0" 'cli -c "show chassis cluster status"' 2>/dev/null || true)"
	if [[ -z "$status" ]]; then
		fail "aged-failover: cluster status unavailable for all-node0 posture check"
		return 1
	fi
	for rg in 0 1 2; do
		owner="$(awk -v rg="$rg" '
			$0 ~ ("Redundancy group: " rg " ") { in_rg=1; next }
			in_rg && /^Redundancy group:/ { in_rg=0 }
			in_rg && /primary/ { print $1; exit }
		' <<<"$status")"
		if [[ "$owner" != "node0" ]]; then
			fail "aged-failover: RG${rg} primary is ${owner:-unknown}, expected node0 in all-node0 posture"
			failures=1
		fi
	done
	if (( failures == 0 )); then
		pass "aged-failover: RG0/RG1/RG2 all primary on node0 before traffic"
		return 0
	fi
	return 1
}

aged_snat_revoked_count() {
	local vm="$1"
	local metrics value
	metrics="$(run_vm "$vm" 'curl -s --max-time 5 http://127.0.0.1:8080/metrics' 2>/dev/null || true)"
	value="$(awk '$1 == "xpf_userspace_snat_revoked_sessions_total" { print $2; found=1 } END { if (!found) print "" }' <<<"$metrics")"
	if [[ ! "$value" =~ ^[0-9]+$ ]]; then
		return 1
	fi
	printf '%s\n' "$value"
}

aged_capture_snat_revoked() {
	local when="$1"
	local fw0_count fw1_count
	if ! fw0_count="$(aged_snat_revoked_count "$FW0")"; then
		fail "aged-failover: xpf_userspace_snat_revoked_sessions_total unavailable on fw0 (${when})"
		return 1
	fi
	if ! fw1_count="$(aged_snat_revoked_count "$FW1")"; then
		fail "aged-failover: xpf_userspace_snat_revoked_sessions_total unavailable on fw1 (${when})"
		return 1
	fi
	if [[ "$when" == "stream-start" ]]; then
		AGED_SNAT_START_FW0="$fw0_count"
		AGED_SNAT_START_FW1="$fw1_count"
	else
		AGED_SNAT_POST_FW0="$fw0_count"
		AGED_SNAT_POST_FW1="$fw1_count"
	fi
	info "aged-failover: snat_revoked ${when}: fw0=${fw0_count} fw1=${fw1_count}"
}

aged_assert_snat_revoked_zero_delta() {
	# Baseline is the STREAM-START sample, not a pre-failover sample:
	# the #16215 revocation leg fired at ~28s stream age, before the
	# failover command, so a pre-failover baseline would hide it.
	if [[ -z "$AGED_SNAT_START_FW0" || -z "$AGED_SNAT_START_FW1" || -z "$AGED_SNAT_POST_FW0" || -z "$AGED_SNAT_POST_FW1" ]]; then
		fail "aged-failover: snat_revoked samples incomplete (stream-start fw0=${AGED_SNAT_START_FW0:-?} fw1=${AGED_SNAT_START_FW1:-?}; post fw0=${AGED_SNAT_POST_FW0:-?} fw1=${AGED_SNAT_POST_FW1:-?})"
		return 1
	fi
	if [[ "$AGED_SNAT_POST_FW0" == "$AGED_SNAT_START_FW0" && "$AGED_SNAT_POST_FW1" == "$AGED_SNAT_START_FW1" ]]; then
		pass "aged-failover: snat_revoked delta 0 on both nodes since stream start (fw0 ${AGED_SNAT_START_FW0}->${AGED_SNAT_POST_FW0}, fw1 ${AGED_SNAT_START_FW1}->${AGED_SNAT_POST_FW1})"
		return 0
	fi
	fail "aged-failover: snat_revoked increased since stream start (fw0 ${AGED_SNAT_START_FW0}->${AGED_SNAT_POST_FW0}, fw1 ${AGED_SNAT_START_FW1}->${AGED_SNAT_POST_FW1}); gate requires delta 0 on both nodes"
	return 1
}

aged_stream_age_now() {
	if [[ -z "$AGED_STREAM_STARTED_AT" ]]; then
		return 1
	fi
	printf '%s\n' "$(( $(date +%s) - AGED_STREAM_STARTED_AT ))"
}

# The RG transition does not happen when the caller starts the
# failover: run_failover_phase first pays for the pre-transition CLI
# snapshots (capture_cycle_state = 8 CLI calls across both nodes)
# plus the failover command itself before RG ownership moves.
# Measure that lead ONCE, immediately before the transition, by
# timing an identical 8-call snapshot pass, then sleep only the
# remainder so the transition lands at AGED_AGE. Fail closed if the
# lead already overshoots the target age.
aged_schedule_transition_at_stream_age() {
	local lead_start lead_elapsed age remaining
	if [[ -z "$AGED_STREAM_STARTED_AT" ]]; then
		fail "aged-failover: stream start was not measured"
		return 1
	fi
	lead_start="$(date +%s)"
	capture_cycle_state 1 "failover-lead-measure"
	lead_elapsed=$(( $(date +%s) - lead_start ))
	age="$(aged_stream_age_now)" || { fail "aged-failover: stream start was not measured"; return 1; }
	remaining=$(( AGED_AGE - age - lead_elapsed ))
	if (( remaining < 0 )); then
		fail "aged-failover: measured snapshot lead ${lead_elapsed}s already overshoots target transition age ${AGED_AGE}s (stream age ${age}s); cannot land the RG transition at ${AGED_AGE}s"
		return 1
	fi
	if (( remaining > 0 )); then
		info "aged-failover: stream age ${age}s, snapshot lead ${lead_elapsed}s; waiting ${remaining}s so the RG transition lands at measured age ${AGED_AGE}s"
		if ! cycle_sleep "$remaining"; then
			fail "aged-failover: iperf3 exited before the scheduled RG transition"
			return 1
		fi
	fi
	AGED_FAILOVER_AT_AGE="$(aged_stream_age_now)" || return 1
	info "aged-failover: issuing RG transition at measured stream age ${AGED_FAILOVER_AT_AGE}s (target ${AGED_AGE}s, snapshot lead ${lead_elapsed}s)"
	return 0
}

# Record the stream age at the instant RG ownership is confirmed
# moved (the transition instant), not at command issue.
aged_note_transition_landed() {
	AGED_FAILOVER_AT_AGE="$(aged_stream_age_now)" || return 1
	if (( AGED_FAILOVER_AT_AGE < AGED_AGE )); then
		fail "aged-failover: RG transition landed at measured stream age ${AGED_FAILOVER_AT_AGE}s (< ${AGED_AGE}s target)"
		return 1
	fi
	pass "aged-failover: RG transition landed at measured stream age ${AGED_FAILOVER_AT_AGE}s (target ${AGED_AGE}s)"
	return 0
}

recent_interval_metric() {
	local intervals="$1"
	local metric="$2"
	local tail_lines=$(( intervals + 8 ))
	local recent_lines recent_file
	if ! recent_lines="$(run_host "tail -n ${tail_lines} ${REMOTE_IPERF_LOG} 2>/dev/null || true")"; then
		printf 'recent iperf3 event stream: capture unavailable\n' >&2
		return 2
	fi
	if ! recent_file=$(mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" && mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/ha-recent-iperf.XXXXXX"); then
		printf 'recent iperf3 event stream: local capture unavailable\n' >&2
		return 2
	fi
	if ! printf '%s\n' "$recent_lines" >"$recent_file"; then
		rm -f "$recent_file" 2>/dev/null || true
		printf 'recent iperf3 event stream: local capture write failed\n' >&2
		return 2
	fi
	if ha_recent_interval_metric "$recent_file" "$intervals" "$metric" "$IPERF_STREAMS"; then
		rm -f "$recent_file" 2>/dev/null || true
		return 0
	fi
	rm -f "$recent_file" 2>/dev/null || true
	return 2
}

recent_dead_streams() {
	recent_interval_metric 1 dead_streams
}

count_recent_zero_intervals() {
	local intervals="$1"
	recent_interval_metric "$intervals" zero_intervals
}

count_recent_stream_zero_intervals() {
	local intervals="$1"
	recent_interval_metric "$intervals" stream_zero_intervals
}

count_recent_zero_streams() {
	local intervals="$1"
	recent_interval_metric "$intervals" zero_streams
}

iperf_alive() {
	run_host "pgrep -x iperf3 >/dev/null"
}

iperf_completed() {
	run_host "grep -q '\"event\":\"end\"' ${REMOTE_IPERF_LOG}"
}

iperf_observed_end_remote() {
	local recent_lines
	recent_lines="$(run_host "tail -n 32 ${REMOTE_IPERF_LOG} 2>/dev/null || true")"
	python3 - "$recent_lines" <<'PY'
import json
import sys

observed = 0.0
for raw in sys.argv[1].splitlines():
    raw = raw.strip()
    if not raw:
        continue
    try:
        event = json.loads(raw)
    except Exception:
        continue
    if event.get("event") == "interval":
        observed = max(observed, float((event.get("data") or {}).get("sum", {}).get("end") or 0.0))
    elif event.get("event") == "end":
        observed = max(observed, float((event.get("data") or {}).get("sum_sent", {}).get("end") or 0.0))
print(f"{observed:.3f}" if observed > 0 else "")
PY
}

iperf_reached_expected_duration_remote() {
	local observed_end
	observed_end="$(iperf_observed_end_remote)"
	if [[ -z "${observed_end}" ]]; then
		return 1
	fi
	awk "BEGIN{exit !(${observed_end} >= (${IPERF_DURATION} - ${IPERF_COMPLETION_GRACE_SEC}))}"
}

iperf_effectively_completed_remote() {
	iperf_completed || iperf_reached_expected_duration_remote
}

wait_for_iperf_finish() {
	local tries=$((IPERF_DURATION + 20))
	while (( tries > 0 )); do
		if ! iperf_alive; then
			return 0
		fi
		sleep 1
		tries=$((tries - 1))
	done
	IPERF_WAIT_TIMEOUT_HIT=1
	run_host "pkill -TERM -x iperf3 2>/dev/null || true"
	sleep 1
	run_host "pkill -KILL -x iperf3 2>/dev/null || true"
	return 1
}

copy_artifacts() {
	mkdir -p "${ARTIFACT_DIR}"
	run_host "cat ${REMOTE_IPERF_LOG} 2>/dev/null || true" >"${LOCAL_IPERF_LOG}"
	if ! python3 "${IPERF_METRICS}" "${LOCAL_IPERF_LOG}" >"${LOCAL_IPERF_METRICS}" 2>"${ARTIFACT_DIR}/iperf3.metrics.err"; then
		printf '{"ok":false,"error":"metrics_parse_failed"}\n' >"${LOCAL_IPERF_METRICS}"
	fi
	# Validate immediately after producing the metrics document.
	if ! legacy_metrics_gate; then
		:
	fi
}

legacy_metrics_gate() {
	local gate_output
	if gate_output="$(ha_metrics_gate "${LOCAL_IPERF_METRICS}" 2>&1)"; then
		eval "$gate_output"
		IPERF_METRICS_GATE_REASON=""
		return 0
	fi
	IPERF_METRICS_GATE_REASON="$gate_output"
	return 2
}

count_zero_intervals() {
	if ! legacy_metrics_gate; then return 2; fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	METRIC_RESULT="$zero_intervals_total"
	printf '%s\n' "$METRIC_RESULT"
}

count_stream_zero_intervals() {
	if ! legacy_metrics_gate; then return 2; fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	METRIC_RESULT="$stream_zero_intervals_total"
	printf '%s\n' "$METRIC_RESULT"
}

count_zero_streams() {
	if ! legacy_metrics_gate; then return 2; fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	METRIC_RESULT="$zero_streams_total"
	printf '%s\n' "$METRIC_RESULT"
}

extract_sender_throughput() {
	if ! legacy_metrics_gate; then return 2; fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	printf -v METRIC_RESULT '%.3f' "$avg_gbps"
	printf '%s\n' "$METRIC_RESULT"
}

extract_retransmits() {
	if ! legacy_metrics_gate; then return 2; fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	METRIC_RESULT="$retransmits"
	printf '%s\n' "$METRIC_RESULT"
}

iperf_collapse_detected() {
	if ! legacy_metrics_gate; then return 2; fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	[[ "$collapse_detected" == "true" ]]
}

iperf_collapse_reason() {
	if ! legacy_metrics_gate; then return 2; fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	METRIC_RESULT="$collapse_reason"
	printf '%s\n' "$METRIC_RESULT"
}

iperf_completed_local() {
	if ! legacy_metrics_gate; then return 2; fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	[[ "$completed" == "true" ]]
}

iperf_effectively_completed_local() {
	if ! legacy_metrics_gate; then return 2; fi
	if [[ "$completed" == "true" ]]; then
		return 0
	fi
	# shellcheck disable=SC2154 # populated via eval in legacy_metrics_gate
	awk "BEGIN{exit !(${observed_end_sec} >= (${IPERF_DURATION} - ${IPERF_COMPLETION_GRACE_SEC}))}"
}

cycle_sleep() {
	local seconds="$1"
	local allow_expected_completion="${2:-0}"
	local remaining="$seconds"
	while (( remaining > 0 )); do
		if ! iperf_alive; then
			# #20576: only tolerate natural completion when the caller explicitly
			# allows it AND traffic actually crossed the confirmed RG transition.
			if [[ "$allow_expected_completion" == "1" ]] && (( PHASE_TRAFFIC_CROSSED_MOVE == 1 )); then
				if iperf_completed || iperf_reached_expected_duration_remote; then
					return 0
				fi
			fi
			return 1
		fi
		sleep 1
		remaining=$((remaining - 1))
	done
	return 0
}
validate_recent_dead_streams() {
	local label="$1"
	local dead_streams
	if ! dead_streams="$(recent_dead_streams)"; then
		void "${label}: recent iperf3 interval evidence is blind"
		return 0
	fi
	if [[ "$dead_streams" -gt 0 ]]; then
		fail "${label}: ${dead_streams}/${IPERF_STREAMS} streams at 0.00 bits/sec"
	else
		pass "${label}: all ${IPERF_STREAMS} streams carrying traffic"
	fi
}

validate_recent_preflight_metrics() {
	local intervals="$1"
	local zero_intervals stream_zero_intervals zero_streams
	if ! zero_intervals="$(count_recent_zero_intervals "$intervals")"; then
		void "steady-state preflight: recent iperf3 interval evidence is blind"
		return 0
	fi
	if ! stream_zero_intervals="$(count_recent_stream_zero_intervals "$intervals")"; then
		void "steady-state preflight: recent iperf3 interval evidence is blind"
		return 0
	fi
	if ! zero_streams="$(count_recent_zero_streams "$intervals")"; then
		void "steady-state preflight: recent iperf3 interval evidence is blind"
		return 0
	fi

	if [[ "$zero_intervals" -le "$MAX_PREFLIGHT_ZERO_INTERVALS" ]]; then
		pass "steady-state preflight: ${zero_intervals} zero-throughput intervals (<= ${MAX_PREFLIGHT_ZERO_INTERVALS})"
	else
		fail "steady-state preflight: ${zero_intervals} zero-throughput intervals (> ${MAX_PREFLIGHT_ZERO_INTERVALS})"
	fi

	if [[ "$stream_zero_intervals" -le "$MAX_PREFLIGHT_STREAM_ZERO_INTERVALS" ]]; then
		pass "steady-state preflight: ${stream_zero_intervals} per-stream zero-throughput intervals (<= ${MAX_PREFLIGHT_STREAM_ZERO_INTERVALS})"
	else
		fail "steady-state preflight: ${stream_zero_intervals} per-stream zero-throughput intervals across ${zero_streams} stream(s) (> ${MAX_PREFLIGHT_STREAM_ZERO_INTERVALS})"
	fi
}

validate_cycle_health() {
	local cycle="$1"
	local label="$2"
	local owner_vm="$3"
	local owner_name="$4"
	local final_phase="$5"
	if iperf_alive; then
		pass "cycle ${cycle} ${label}: iperf3 alive on ${owner_name}"
	elif iperf_effectively_completed_remote; then
		if [[ "$final_phase" == "1" ]] && (( PHASE_TRAFFIC_CROSSED_MOVE == 1 )); then
			pass "cycle ${cycle} ${label}: iperf3 completed during final phase after crossing RG${RG} move"
		elif [[ "$final_phase" == "1" ]]; then
			fail "cycle ${cycle} ${label}: iperf3 completed before RG${RG} transition (no traffic crossed move)"
		else
			fail "cycle ${cycle} ${label}: iperf3 completed before all failover phases finished"
		fi
	else
		fail "cycle ${cycle} ${label}: iperf3 died"
	fi
	validate_recent_dead_streams "cycle ${cycle} ${label}"
	if [[ "${CHECK_KERNEL_SESSION_TABLE}" == "1" ]]; then
		local count zero_source zero_target
		count="$(session_count "$owner_vm")"
		if [[ "$count" -lt "$MIN_SESSIONS" ]]; then
			fail "cycle ${cycle} ${label}: ${owner_name} has only ${count} sessions (expected >= ${MIN_SESSIONS})"
		else
			pass "cycle ${cycle} ${label}: ${owner_name} has ${count} sessions"
		fi
		zero_source="$(zero_port_tcp_sessions "$FW0")"
		zero_target="$(zero_port_tcp_sessions "$FW1")"
		if [[ "$zero_source" -gt 0 || "$zero_target" -gt 0 ]]; then
			fail "cycle ${cycle} ${label}: zero-port TCP sessions present (fw0=${zero_source} fw1=${zero_target})"
		else
			pass "cycle ${cycle} ${label}: no zero-port TCP sessions present"
		fi
	fi
}

validate_pre_failover_health() {
	local owner_vm="$1"
	local owner_name="$2"

	info "observing steady-state traffic for ${PRE_FAILOVER_OBSERVE}s before failover"
	if ! cycle_sleep "$PRE_FAILOVER_OBSERVE"; then
		fail "steady-state preflight: iperf3 exited before ${PRE_FAILOVER_OBSERVE}s observe window elapsed"
	fi
	capture_vm_state "$SOURCE_VM" "pre-failover-source"
	capture_vm_state "$TARGET_VM" "pre-failover-target"
	validate_cycle_health 0 "steady-state" "$owner_vm" "$owner_name" 0
	validate_external_connectivity "steady-state"
	validate_recent_preflight_metrics "$PRE_FAILOVER_OBSERVE"
}

validate_whole_run_metrics() {
	local zero_intervals stream_zero_intervals zero_streams throughput retransmits retrans_per_gb
	local collapse_status collapse_reason completion_status effective_status

	if ! legacy_metrics_gate; then
		void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"
		return 0
	fi

	# Collect every gated value before comparing any metric. If any gate rejects,
	# no partial metric PASS can escape from this verdict block.
	if ! count_zero_intervals >/dev/null; then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
	zero_intervals="$METRIC_RESULT"
	if ! count_stream_zero_intervals >/dev/null; then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
	stream_zero_intervals="$METRIC_RESULT"
	if ! count_zero_streams >/dev/null; then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
	zero_streams="$METRIC_RESULT"
	if ! extract_sender_throughput >/dev/null; then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
	throughput="$METRIC_RESULT"
	if ! extract_retransmits >/dev/null; then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
	retransmits="$METRIC_RESULT"
	if iperf_collapse_detected; then
		collapse_status=1
	else
		local gate_status=$?
		if (( gate_status == 2 )); then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
		collapse_status=0
	fi
	if ! iperf_collapse_reason >/dev/null; then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
	collapse_reason="$METRIC_RESULT"
	if iperf_completed_local; then
		completion_status=1
	else
		local gate_status=$?
		if (( gate_status == 2 )); then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
		completion_status=0
	fi
	if iperf_effectively_completed_local; then
		effective_status=1
	else
		local gate_status=$?
		if (( gate_status == 2 )); then void "iperf3 metrics: ${IPERF_METRICS_GATE_REASON}"; return 0; fi
		effective_status=0
	fi

	if [[ "$zero_intervals" -le "$MAX_ZERO_INTERVALS" ]]; then
		pass "${zero_intervals} zero-throughput intervals (<= ${MAX_ZERO_INTERVALS})"
	else
		fail "${zero_intervals} zero-throughput intervals (> ${MAX_ZERO_INTERVALS})"
	fi

	if [[ "$stream_zero_intervals" -le "$MAX_STREAM_ZERO_INTERVALS" ]]; then
		pass "${stream_zero_intervals} per-stream zero-throughput intervals (<= ${MAX_STREAM_ZERO_INTERVALS})"
	else
		fail "${stream_zero_intervals} per-stream zero-throughput intervals across ${zero_streams} stream(s) (> ${MAX_STREAM_ZERO_INTERVALS})"
	fi

	if awk "BEGIN{exit !(${throughput} >= ${MIN_THROUGHPUT})}"; then
		pass "sender throughput ${throughput} Gbps"
	else
		fail "sender throughput too low: ${throughput} Gbps"
	fi

	pass "sender retransmits ${retransmits}"
	if [[ -n "${MAX_RETRANSMITS}" ]]; then
		if [[ "${retransmits}" -le "${MAX_RETRANSMITS}" ]]; then
			pass "retransmits ${retransmits} within limit ${MAX_RETRANSMITS}"
		else
			fail "retransmits ${retransmits} exceed limit ${MAX_RETRANSMITS}"
		fi
	fi

	if [[ -n "${MAX_RETRANSMITS_PER_GBPS}" ]]; then
		retrans_per_gb="$(awk "BEGIN{if (${throughput} <= 0) {print 0} else {printf \"%.3f\", ${retransmits} / ${throughput}}}")"
		if awk "BEGIN{exit !(${retrans_per_gb} <= ${MAX_RETRANSMITS_PER_GBPS})}"; then
			pass "retransmits per Gbps ${retrans_per_gb} within limit ${MAX_RETRANSMITS_PER_GBPS}"
		else
			fail "retransmits per Gbps ${retrans_per_gb} exceed limit ${MAX_RETRANSMITS_PER_GBPS}"
		fi
	fi

	if (( collapse_status == 1 )); then
		fail "iperf3 interval collapse detected: ${collapse_reason}"
	else
		pass "iperf3 interval collapse not detected"
	fi

	if (( completion_status == 1 )); then
		pass "iperf3 completed successfully"
	elif (( effective_status == 1 )) && awk "BEGIN{exit !(${throughput} >= ${MIN_THROUGHPUT})}"; then
		pass "iperf3 data transfer completed with adequate throughput despite control socket disruption"
	else
		fail "iperf3 did not complete successfully"
	fi
}

if [[ "${HA_ASSURANCE_SOURCE_ONLY:-0}" == "1" && "${BASH_SOURCE[0]}" != "$0" ]]; then
	return 0
fi

min_duration="$(required_iperf_duration "$TOTAL_CYCLES" "$CYCLE_INTERVAL")"
if (( IPERF_DURATION < min_duration )); then
	die "iperf duration ${IPERF_DURATION}s too short for ${TOTAL_CYCLES} cycle(s); need at least ${min_duration}s"
fi

# #1875/#19559: hold ONE shared-cluster lock cell across optional --deploy,
# RG failover pinning, forwarding arm, iperf3 + failover cycles, restore, and
# manual-hold teardown. Placed after the HA_ASSURANCE_SOURCE_ONLY return so
# hermetic unit tests sourcing pure analysis helpers stay lock-free, while
# every direct execution (even with HA_ASSURANCE_SOURCE_ONLY=1) takes the lock.
export BPFRX_CLUSTER_ENV="${ENV_FILE}"
_CELL_DIR="${PROJECT_ROOT}/test/incus"
# shellcheck source=test/incus/cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
# shellcheck source=test/incus/cluster-build-identity.sh
source "${_CELL_DIR}/cluster-build-identity.sh"
xpf_enter_destructive_cluster_cell "userspace-ha-failover-validation ${ORIG_ARGS[*]:-}" "${SCRIPT_DIR}/userspace-ha-failover-validation.sh" "${ORIG_ARGS[@]}"

ensure_rg_owner() {
	local rg="$1"
	local target_node="$2"
	local current=""
	current="$(rg_primary_node_name "$rg" || true)"
	if [[ "$current" == "$(node_name "$target_node")" ]]; then
		return 0
	fi
	info "pinning RG${rg} to $(node_name "$target_node")"
	MOVED_RGS="${MOVED_RGS:+$MOVED_RGS }${rg}"
	run_vm "$FW0" "cli -c \"request chassis cluster failover redundancy-group ${rg} node ${target_node}\" >/tmp/userspace-rg${rg}-pin.out"
	wait_for_rg_owner "$rg" "$target_node" 45 || die "RG${rg} did not move to $(node_name "$target_node")"
}

arm_userspace_runtime() {
	local owner_vm
	local settle_status
	owner_vm="$(vm_for_node "$SOURCE_NODE")"
	info "waiting for userspace forwarding on RG${RG}"
	if ACTIVE_FW="$(wait_for_userspace_rg_owner "$RG")"; then
		info "active RG${RG} userspace firewall: ${ACTIVE_FW}"
		return 0
	else
		settle_status=$?
		if (( settle_status == 2 )); then
			die "userspace forwarding for RG${RG} is split-brain; refusing to arm"
		fi
	fi
	info "forcing userspace arm on ${owner_vm}"
	run_vm "$owner_vm" 'cli -c "request chassis cluster data-plane userspace forwarding arm" >/tmp/userspace-arm.out'
	if ACTIVE_FW="$(wait_for_userspace_rg_owner "$RG")"; then
		info "active RG${RG} userspace firewall: ${ACTIVE_FW}"
		return 0
	else
		settle_status=$?
		if (( settle_status == 2 )); then
			die "userspace forwarding for RG${RG} is split-brain after arm request"
		fi
	fi
	die "userspace forwarding did not become active for RG${RG}"
}

start_iperf() {
	local attempt
	for attempt in 1 2 3; do
		run_host "systemctl stop ${REMOTE_IPERF_UNIT} >/dev/null 2>&1 || true; systemctl reset-failed ${REMOTE_IPERF_UNIT} >/dev/null 2>&1 || true; pkill -9 iperf3 2>/dev/null || true; rm -f ${REMOTE_IPERF_LOG}"
		run_host "systemd-run --quiet --unit ${REMOTE_IPERF_UNIT%.service} /bin/sh -c $(printf %q "exec iperf3 --json-stream --forceflush --connect-timeout 5000 -t ${IPERF_DURATION} -c ${IPERF_TARGET} -p ${IPERF_PORT} -P ${IPERF_STREAMS} > ${REMOTE_IPERF_LOG} 2>/dev/null")"
		sleep 8
		if ! run_host "pgrep -x iperf3 >/dev/null"; then
			info "iperf3 exited on attempt ${attempt}, retrying"
			sleep $((attempt * 5))
			continue
		fi
		return 0
	done
	return 1
}

run_failover_phase() {
	local cycle="$1"
	local from_node="$2"
	local to_node="$3"
	local phase="$4"
	local final_phase="$5"
	local from_vm to_vm to_name
	from_vm="$(vm_for_node "$from_node")"
	to_vm="$(vm_for_node "$to_node")"
	to_name="$(node_name "$to_node")"
	local from_name
	from_name="$(node_name "$from_node")"

	info "cycle ${cycle}: ${phase} RG${RG} to ${to_name}"
	PHASE_TRAFFIC_CROSSED_MOVE=0
	capture_cycle_state "$cycle" "${phase}-pre"
	# #20576: traffic must still be alive when the RG transition is issued and
	# when ownership settles on the new primary; a run that ended pre-move must
	# never pass as a failover survivability result.
	if ! iperf_alive; then
		fail "cycle ${cycle} ${phase}: iperf3 already ended before RG${RG} transition was issued"
	fi
	run_vm "$from_vm" "cli -c \"request chassis cluster failover redundancy-group ${RG} node ${to_node}\" >/tmp/userspace-rg${RG}-${phase}-cycle${cycle}.out"
	wait_for_rg_owner "$RG" "$to_node" "$FAILOVER_WAIT" || die "RG${RG} did not move to ${to_name} during cycle ${cycle} ${phase}"
	if (( AGED_FAILOVER == 1 && cycle == 1 )); then
		aged_note_transition_landed || true
	fi
	pass "cycle ${cycle} ${phase}: RG${RG} moved to ${to_name}"
	if iperf_alive; then
		PHASE_TRAFFIC_CROSSED_MOVE=1
		pass "cycle ${cycle} ${phase}: iperf3 remained alive across confirmed RG${RG} transition"
	else
		fail "cycle ${cycle} ${phase}: iperf3 ended before or during RG${RG} transition (no traffic crossed move)"
	fi
	ACTIVE_FW="$(wait_for_userspace_rg_owner "$RG" "$to_vm")" ||
		die "userspace forwarding did not settle on ${to_name}" \
			"during cycle ${cycle} ${phase}"
	pass "cycle ${cycle} ${phase}: userspace forwarding active on ${ACTIVE_FW}"
	capture_cycle_state "$cycle" "$phase"
	validate_target_connectivity "cycle ${cycle} ${phase}"
	validate_external_connectivity "cycle${cycle}-${phase}"
	local transition_seconds remaining_interval
	transition_seconds="$TRANSITION_SAMPLE_SECONDS"
	if (( transition_seconds > CYCLE_INTERVAL )); then
		transition_seconds="$CYCLE_INTERVAL"
	fi
	if (( transition_seconds > 0 )); then
		capture_transition_window "$cycle" "$phase" "$transition_seconds"
		validate_transition_window "$cycle" "$phase" "$from_vm" "$from_name" "$to_vm" "$to_name" "$transition_seconds"
	fi
	remaining_interval=$(( CYCLE_INTERVAL - transition_seconds ))
	if (( remaining_interval > 0 )); then
		if ! cycle_sleep "$remaining_interval" "$final_phase"; then
			fail "cycle ${cycle} ${phase}: iperf3 exited before ${CYCLE_INTERVAL}s interval elapsed"
		fi
	fi
	capture_cycle_state "$cycle" "${phase}-post"
	validate_cycle_health "$cycle" "$phase" "$to_vm" "$to_name" "$final_phase"
	validate_phase_fabric_path "$cycle" "$phase" "$from_vm" "$from_name" "$to_vm" "$to_name"
	validate_target_connectivity "cycle ${cycle} ${phase} post"
	validate_external_connectivity "cycle${cycle}-${phase}-post"
}

restore_cluster() {
	if [[ "${RESTORE_SOURCE_NODE}" != "1" ]]; then
		return 0
	fi
	info "restoring RG${RG} to $(node_name "$SOURCE_NODE")"
	for vm in "$FW0" "$FW1"; do
		run_vm "$vm" "cli -c \"request chassis cluster failover reset redundancy-group ${RG}\" >/tmp/userspace-rg${RG}-reset.out" >/dev/null 2>&1 || true
	done
	sleep 1
	run_vm "$FW0" "cli -c \"request chassis cluster failover redundancy-group ${RG} node ${SOURCE_NODE}\" >/tmp/userspace-rg${RG}-restore.out" >/dev/null 2>&1 || true
	wait_for_rg_owner "$RG" "$SOURCE_NODE" 45 || true
}

cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	set +e
	copy_artifacts || true
	run_host "systemctl stop ${REMOTE_IPERF_UNIT} >/dev/null 2>&1 || true; systemctl reset-failed ${REMOTE_IPERF_UNIT} >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
	restore_cluster || true
	# #18757: clear ManualFailover holds left by moves/restore on both nodes
	# and verify no Manual=yes remains on either node.
	# shellcheck disable=SC2086
	HA_TEARDOWN_CLI_RUNNER=userspace_teardown_cli \
		ha_teardown_reset_manual_holds "$FW0" "$FW1" ${MOVED_RGS} "$RG" || true
	printf 'Artifacts: %s\n' "${ARTIFACT_DIR}"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "${ARTIFACT_DIR}"

if [[ $DEPLOY -eq 1 ]]; then
	info "deploying isolated userspace cluster from ${ENV_FILE}"
	BPFRX_CLUSTER_ENV="$ENV_FILE" "${PROJECT_ROOT}/test/incus/cluster-setup.sh" deploy all
fi

info "waiting for xpfd CLI readiness"
wait_for_vm_cli "$FW0" || die "fw0 CLI did not become reachable in time"
wait_for_vm_cli "$FW1" || die "fw1 CLI did not become reachable in time"

ensure_rg_owner "$RG" "$SOURCE_NODE"
arm_userspace_runtime
xpf_assert_cluster_build_unchanged

info "validating basic reachability to ${IPERF_TARGET}"
validate_target_reachability || die "cluster host cannot reach ${IPERF_TARGET}"

SOURCE_VM="$(vm_for_node "$SOURCE_NODE")"
TARGET_VM="$(vm_for_node "$TARGET_NODE")"
validate_clean_session_baseline
capture_vm_state "$SOURCE_VM" "before-source"
capture_vm_state "$TARGET_VM" "before-target"
wait_for_session_sync_idle "pre-traffic"

info "starting iperf3 ${IPERF_TARGET}:${IPERF_PORT} -P${IPERF_STREAMS} -t${IPERF_DURATION}"
if (( AGED_FAILOVER == 1 )); then
	aged_assert_all_node0_posture || true
fi
start_iperf || die "iperf3 failed to start"
if (( AGED_FAILOVER == 1 )); then
	# Actual stream start is proven by start_iperf's live-process check
	# (its 8s settle is included in the measured age). All later waits
	# are computed from this timestamp, never from fixed SYNC_WAIT /
	# PRE_FAILOVER_OBSERVE arithmetic.
	AGED_STREAM_STARTED_AT="$(date +%s)"
	aged_capture_snat_revoked "stream-start" || true
fi
pass "iperf3 started"

source_count="$(session_count "$SOURCE_VM")"
if [[ "$source_count" -lt "$MIN_SESSIONS" ]]; then
	info "source owner has only ${source_count} sessions before sync wait; continuing to steady-state validation"
else
	pass "source owner has ${source_count} sessions"
fi

info "waiting ${SYNC_WAIT}s for session sync to peer"
sleep "${SYNC_WAIT}"
wait_for_session_sync_idle "pre-failover"
if [[ "${CHECK_KERNEL_SESSION_TABLE}" == "1" ]]; then
	target_count="$(session_count "$TARGET_VM")"
	if [[ "$target_count" -lt "$MIN_SESSIONS" ]]; then
		fail "target owner has only ${target_count} synced sessions (expected >= ${MIN_SESSIONS})"
	else
		pass "target owner has ${target_count} synced sessions"
	fi
fi

validate_pre_failover_health "$SOURCE_VM" "$(node_name "$SOURCE_NODE")"

if (( AGED_FAILOVER == 1 )); then
	if (( TOTAL_CYCLES != 1 )); then
		die "--aged-failover requires a single failover cycle (TOTAL_CYCLES=1)"
	fi
	# Never-again gate for #16217: schedule the RG transition so it
	# LANDS at AGED_AGE measured stream age. The scheduler measures
	# the 8-call pre-transition snapshot lead immediately beforehand
	# and sleeps only the remainder; run_failover_phase re-pays that
	# lead, issues the command, and aged_note_transition_landed
	# stamps the age at confirmed ownership. The stream-start
	# snat_revoked baseline (captured at stream start) is compared
	# against the post-failover sample — a pre-failover baseline
	# would hide the ~28s revocation leg. Pre-failover zeros still
	# fail via validate_whole_run_metrics (MAX_PREFLIGHT_* are 0).
	aged_schedule_transition_at_stream_age || true
	run_failover_phase 1 "$SOURCE_NODE" "$TARGET_NODE" "failover" 1
	aged_capture_snat_revoked "post-failover" || true
	aged_assert_snat_revoked_zero_delta || true
elif (( STEADY_ONLY == 1 )); then
	info "steady-only mode: skipping RG${RG} failover"
elif (( TOTAL_CYCLES == 1 )); then
	run_failover_phase 1 "$SOURCE_NODE" "$TARGET_NODE" "failover" 1
else
	run_failover_phase 1 "$SOURCE_NODE" "$TARGET_NODE" "failover" 0
fi

if (( STEADY_ONLY == 1 )); then
	capture_vm_state "$SOURCE_VM" "steady-only-source"
	capture_vm_state "$TARGET_VM" "steady-only-target"
	wait_for_iperf_finish || true
	copy_artifacts
elif (( TOTAL_CYCLES == 1 )); then
	capture_vm_state "$SOURCE_VM" "after-source"
	capture_vm_state "$TARGET_VM" "after-target"

	if iperf_alive; then
		pass "iperf3 survived immediate failover"
	elif (( PHASE_TRAFFIC_CROSSED_MOVE == 1 )) && iperf_effectively_completed_remote; then
		pass "iperf3 completed during immediate post-failover window after crossing RG${RG} move"
	else
		fail "iperf3 did not survive across immediate failover"
	fi

	info "observing post-failover traffic for ${POST_FAILOVER_OBSERVE}s"
	cycle_sleep "${POST_FAILOVER_OBSERVE}" 1 || true
	if iperf_alive; then
		pass "iperf3 still alive after post-failover observe window"
	elif (( PHASE_TRAFFIC_CROSSED_MOVE == 1 )) && iperf_effectively_completed_remote; then
		pass "iperf3 completed during post-failover observe window after crossing RG${RG} move"
	else
		fail "iperf3 did not survive across post-failover observe window"
	fi
else
	for (( cycle = 1; cycle <= TOTAL_CYCLES; cycle++ )); do
		failover_final_phase=0
		if (( cycle > 1 )); then
			run_failover_phase "$cycle" "$SOURCE_NODE" "$TARGET_NODE" "failover" "$failover_final_phase"
		fi
		failback_final_phase=0
		if (( cycle == TOTAL_CYCLES )); then
			failback_final_phase=1
		fi
		run_failover_phase "$cycle" "$TARGET_NODE" "$SOURCE_NODE" "failback" "$failback_final_phase"
	done
fi

wait_for_iperf_finish || true
copy_artifacts

if (( IPERF_WAIT_TIMEOUT_HIT == 1 )); then
	fail "iperf3 did not exit within ${IPERF_DURATION}s + 20s grace; terminated remote client"
fi

validate_whole_run_metrics

if legacy_verdict_status; then
	exit 0
else
	verdict_status=$?
	exit "$verdict_status"
fi
