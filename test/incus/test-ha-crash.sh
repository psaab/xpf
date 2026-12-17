#!/usr/bin/env bash
# xpf hard-crash / hung-node HA failover test
#
# Validates that the cluster recovers from hard VM crashes and daemon
# failures — scenarios not covered by the clean-reboot failover test.
#
# Requires: cluster nodes from BPFRX_CLUSTER_ENV running (default: loss userspace cluster).
# Requires: iperf3 server reachable at IPERF_TARGET (default from IPERF_TARGET4).
#
# Tests:
#   Phase 1: Hard VM stop (incus stop --force) — simulates kernel panic / power loss
#     - Start iperf3 through fw0 (primary)
#     - Force-stop fw0
#     - Verify fw1 takes over (VRRP master) within 2s
#     - Verify new TCP connections work through fw1
#     - Verify all ESTABLISHED iperf3 streams survive the takeover and keep
#       forwarding per-stream (#9692/#19400)
#     - Restart fw0, verify it rejoins as secondary
#     - Manual failover back to fw0
#
#   Phase 2: Daemon stop — tests #68 fail-closed behavior
#     - Start iperf3 through fw0 (primary)
#     - Stop xpfd on fw0 (should clear rg_active + teardown BPF)
#     - Verify fw1 takes over within 2s
#     - Verify new TCP connections work through fw1
#     - Verify all ESTABLISHED iperf3 streams survive the takeover and keep
#       forwarding per-stream (#9692/#19400)
#     - Restart xpfd, verify recovery
#
#   Phase 3: Multi-cycle crash (3 cycles force-stop/restart)
#     - Verify cluster recovers each time
#     - Track takeover latency per cycle
#
# Usage:
#   ./test/incus/test-ha-crash.sh
#   IPERF_TARGET=10.1.2.3 CRASH_CYCLES=5 ./test/incus/test-ha-crash.sh

set -euo pipefail

# #1875/#4020: this DESTRUCTIVE smoke reboots / force-stops / fails
# over a node on the SHARED loss cluster. Re-exec under the
# incus-admin group if needed, then serialize as a #1875 lock cell
# so a concurrent deploy/smoke can't collide with our reboot (it
# queues behind the canonical cluster lock instead of colliding).
_CELL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "test-ha-crash $*" "$0" "$@"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"
# shellcheck source=test/incus/failover-clock-lib.sh
source "${SCRIPT_DIR}/failover-clock-lib.sh"
# #12203: shared scoped per-(node, RG) role reader for dual-active checks.
# shellcheck source=test/incus/deploy-lib.sh
source "${SCRIPT_DIR}/deploy-lib.sh"
# shellcheck source=test/incus/ha-smoke-iperf-lib.sh
source "${SCRIPT_DIR}/ha-smoke-iperf-lib.sh"
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${SCRIPT_DIR}/ha-assurance-lib.sh"

IPERF_TARGET="${IPERF_TARGET:-$IPERF_TARGET4}"
# #9692: the recovery cell below measures throughput, so measure the UNSHAPED
# class. Port 5201 is iperf-100m in cos-iperf-config.set (#7673/#9691).
IPERF_PORT="${IPERF_PORT:-5211}"
IPERF_DURATION="${IPERF_DURATION:-120}"
IPERF_STREAMS=4
CRASH_CYCLES="${CRASH_CYCLES:-3}"          # multi-cycle crash iterations
TAKEOVER_TIMEOUT=5                          # max seconds for fw1 to take over
CONN_TIMEOUT=10                             # max seconds for new TCP to succeed
VM_RESTART_WAIT=90                          # max seconds for fw0 VM to come back
DAEMON_RESTART_WAIT=30                      # max seconds for xpfd to restart

PASS=0
FAIL=0
COST=0
# #18614: a cell that could not be judged (the clock precondition's VOID). It
# is neither a pass nor a fail, and a run with one exits 2, so a direct run is
# as honest as the harness-result.sh row.
VOID=0
ERRORS=()
SUMMARY_PRINTED=0
LOG="/tmp/iperf3-ha-crash.log"
PIDFILE="/tmp/iperf3-ha-crash.pid"
IPERF_START_WALL=0
# #9692/#19400: how long to let the established streams settle after a takeover,
# the aggregate floor for the latest post-recovery interval, and the transition
# window + zero-interval budget enforced per stream.
RECOVERY_WAIT="${RECOVERY_WAIT:-10}"
RECOVERY_MIN_GBPS="${RECOVERY_MIN_GBPS:-0.5}"
RECOVERY_WINDOW_SEC="${RECOVERY_WINDOW_SEC:-3}"
HA_CRASH_MAX_STREAM_ZERO_INTERVALS="${HA_CRASH_MAX_STREAM_ZERO_INTERVALS:-0}"
HA_CRASH_MAX_CONSECUTIVE_LOW_SEC="${HA_CRASH_MAX_CONSECUTIVE_LOW_SEC:-2}"

info()  { echo "==> $*"; }
pass()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
# #20156: 3-10s TCP RTO straggler resume scored COST (counted as passed and
# tracked as cells_cost for master-relative comparison, matching #18692).
cost()  { echo "  COST  $*"; PASS=$((PASS + 1)); COST=$((COST + 1)); }
fail()  { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); ERRORS+=("$*"); }
void()  { echo "  VOID  $*"; VOID=$((VOID + 1)); }

print_results() {
	SUMMARY_PRINTED=1
	echo
	echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	local cost_suffix=""
	(( ${COST:-0} > 0 )) && cost_suffix=", ${COST} cost"
	echo "  HA crash test: $PASS passed, $FAIL failed${cost_suffix:-}"
	echo "  (hard-stop + daemon-stop + ${CRASH_CYCLES} crash cycles)"
	echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

	if [[ $FAIL -gt 0 ]]; then
		echo
		echo "Failures:"
		for err in "${ERRORS[@]}"; do
			echo "  - $err"
		done
	elif [[ $VOID -gt 0 ]]; then
		echo
		echo "  ${VOID} cell(s) VOID: the run is not a pass (see the VOID lines above)"
	fi
}

finish_results() {
	print_results
	if [[ $FAIL -gt 0 ]]; then
		exit 1
	fi
	if [[ $VOID -gt 0 ]]; then
		exit 2
	fi
	exit 0
}

# #19521: a mid-run phase abort after earlier measured phases must record its
# failure, emit the summary, and exit 1 rather than calling die() (exit 2
# without a summary, which demotes measured FAILs to a VOID ledger row).
abort_phase() {
	fail "$*"
	finish_results
}

die() {
	echo "FATAL: $*" >&2
	# #19521: never discard already-counted FAIL cells into a summary-less
	# exit-2 VOID. True preflight aborts before any FAIL still exit 2 (VOID).
	if [[ $FAIL -gt 0 ]]; then
		finish_results
	fi
	exit 2
}

main_iperf_running() {
	failover_main_iperf_running "$PIDFILE" "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS"
}

stop_main_iperf() {
	failover_stop_main_iperf "$PIDFILE" "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" || true
}

ha_crash_wall_now() {
	local now
	# Sample on CLUSTER_LAN_HOST so event brackets share iperf3's own clock
	# (start.timestamp.timemillisecs) with zero cross-host skew (#19400).
	now=$(incus exec "$CLUSTER_LAN_HOST" -- date +%s.%N 2>/dev/null || true)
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

ha_crash_elapsed_sec() {
	awk -v a="$1" -v b="$2" 'BEGIN { d = b - a; if (d < 0) d = 0; printf "%.3f\n", d }'
}

# established_streams_recovered <phase> <event-sec> [epoch-before] [epoch-after] — #9692/#19400.
# The tracked iperf3 client started before the failure must still be running
# after RECOVERY_WAIT, and its per-stream JSON-stream intervals anchored via
# wall-clock brackets + start.timestamp/data-stop must prove ALL IPERF_STREAMS
# streams survived the takeover with bounded outage, zero post-window stream
# stalls, and latest aggregate >= RECOVERY_MIN_GBPS.
established_streams_recovered() {
	local phase="$1" event_sec="$2" epoch_before="${3:-}" epoch_after="${4:-}" verdict
	sleep "$RECOVERY_WAIT"
	verdict=$(ha_crash_established_streams_verdict \
		"$PIDFILE" "$LOG" "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" \
		"$RECOVERY_MIN_GBPS" "$event_sec" "$RECOVERY_WINDOW_SEC" \
		"$HA_CRASH_MAX_STREAM_ZERO_INTERVALS" "$HA_CRASH_MAX_CONSECUTIVE_LOW_SEC" \
		"$epoch_before" "$epoch_after" || true)
	case "$verdict" in
	PASS\ *) pass "${phase}: ${verdict#PASS }" ;;
	COST\ *) cost "${phase}: ${verdict#COST }" ;;
	FAIL\ *) fail "${phase}: ${verdict#FAIL }" ;;
	*)       fail "${phase}: established streams oracle returned unexpected verdict '${verdict:-<empty>}'" ;;
	esac
}

instance_running() {
	local status
	status=$(incus info "$1" 2>/dev/null | grep -o "RUNNING" || true)
	[[ "$status" == "RUNNING" ]]
}

# start_instance <inst> <label> — #18523. `incus start` used to run with its
# error discarded, so a VM that could not start at all (on tcp: "All virtual
# functions on parent device mlx1 are already in use") surfaced only as
# "xpfd did not restart within 90s". Name the start failure itself. A caller
# skips the xpfd wait when this fails: a VM that did not start cannot run
# xpfd, so the 90s wait would only add a second FAIL for the same cause.
start_instance() {
	local inst="$1" label="$2" err
	if err=$(incus start "$inst" 2>&1); then
		return 0
	fi
	instance_running "$inst" && return 0
	fail "${label}: incus start ${inst} failed: $(printf '%s' "$err" | head -1)"
	return 1
}

# #20714: monotonic elapsed-time helper (seconds, float) for recovery loops.
# Uses /proc/uptime (monotonic kernel clock) by default; overridable via
# HA_CRASH_MONO_NOW_CMD in hermetic selftests so probe delays are measured by
# real elapsed time rather than loop attempt index.
ha_crash_mono_now() {
	if [[ -n "${HA_CRASH_MONO_NOW_CMD:-}" ]]; then
		eval "$HA_CRASH_MONO_NOW_CMD"
		return
	fi
	awk '{print $1}' /proc/uptime
}

ha_crash_elapsed_s() {
	awk -v a="$1" -v b="$2" 'BEGIN { d = b - a; if (d < 0) d = 0; printf "%.1f", d }'
}

ha_crash_remaining_s() {
	awk -v d="$1" -v n="$2" 'BEGIN { r = d - n; printf "%.3f", r }'
}

ha_crash_deadline_s() {
	awk -v s="$1" -v b="$2" 'BEGIN { printf "%.3f", s + b }'
}

ha_crash_gt_zero() {
	awk -v v="$1" 'BEGIN { exit !(v > 0) }'
}

ha_crash_le() {
	awk -v a="$1" -v b="$2" 'BEGIN { exit !(a <= b) }'
}

ha_crash_probe_timeout() {
	awk -v rem="$1" -v cap="$2" 'BEGIN {
		t = (rem < cap) ? rem : cap;
		if (t <= 0) { print 0; exit }
		it = int(t);
		if (t > it) it++;
		if (it < 1) it = 1;
		print it;
	}'
}

wait_for_xpfd() {
	local inst="$1" max="$2"
	local start deadline now rem elapsed
	start=$(ha_crash_mono_now)
	deadline=$(ha_crash_deadline_s "$start" "$max")
	while :; do
		now=$(ha_crash_mono_now)
		rem=$(ha_crash_remaining_s "$deadline" "$now")
		ha_crash_gt_zero "$rem" || return 1
		if incus exec "$inst" -- systemctl is-active --quiet xpfd 2>/dev/null; then
			now=$(ha_crash_mono_now)
			elapsed=$(ha_crash_elapsed_s "$start" "$now")
			ha_crash_le "$now" "$deadline" || return 1
			echo "$elapsed"
			return 0
		fi
		now=$(ha_crash_mono_now)
		rem=$(ha_crash_remaining_s "$deadline" "$now")
		ha_crash_gt_zero "$rem" || return 1
		sleep "$(awk -v r="$rem" 'BEGIN { printf "%.3f", (r < 1.0 ? r : 1.0) }')"
	done
}

# Check that fw1 is primary for all RGs (takeover detection)
fw1_is_primary() {
	local status
	status=$(incus exec "$FW1" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
	for rg in 0 1 2; do
		if [[ "$(deploy_node_rg_role node1 "$rg" <<<"$status" || true)" != primary ]]; then
			return 1
		fi
	done
	return 0
}

# Check that fw0 is primary for all RGs
# #18523: fw0 owns every RG only when both nodes' own views agree. The
# shared deploy-lib.sh helper is the one deploy-lib-selftest.sh drives.
fw0_is_primary() {
	deploy_restore_fw0_owns_all
}

# Wait for fw1 to become primary, return measured elapsed seconds (#20714)
wait_for_takeover() {
	local max="$1"
	local start deadline now rem elapsed
	start=$(ha_crash_mono_now)
	deadline=$(ha_crash_deadline_s "$start" "$max")
	while :; do
		now=$(ha_crash_mono_now)
		rem=$(ha_crash_remaining_s "$deadline" "$now")
		ha_crash_gt_zero "$rem" || return 1
		if fw1_is_primary; then
			now=$(ha_crash_mono_now)
			elapsed=$(ha_crash_elapsed_s "$start" "$now")
			ha_crash_le "$now" "$deadline" || return 1
			echo "$elapsed"
			return 0
		fi
		now=$(ha_crash_mono_now)
		rem=$(ha_crash_remaining_s "$deadline" "$now")
		ha_crash_gt_zero "$rem" || return 1
		sleep "$(awk -v r="$rem" 'BEGIN { printf "%.3f", (r < 1.0 ? r : 1.0) }')"
	done
}

# Verify no dual-active: exactly one node should be primary per RG
check_no_dual_active() {
	local label="$1" fw0_status="" fw1_status=""
	local fw0_bad=false fw1_bad=false fw0_problem fw1_problem
	if ! fw0_status=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null); then
		fw0_bad=true
		fw0_problem=unreadable
	elif [[ -z "$fw0_status" ]]; then
		fw0_bad=true
		fw0_problem=empty
	fi
	if ! fw1_status=$(incus exec "$FW1" -- cli -c 'show chassis cluster status' 2>/dev/null); then
		fw1_bad=true
		fw1_problem=unreadable
	elif [[ -z "$fw1_status" ]]; then
		fw1_bad=true
		fw1_problem=empty
	fi
	if [[ "$fw0_bad" == true ]]; then
		fail "$label: fw0 cluster status $fw0_problem"
	fi
	if [[ "$fw1_bad" == true ]]; then
		fail "$label: fw1 cluster status $fw1_problem"
	fi
	if [[ "$fw0_bad" == true || "$fw1_bad" == true ]]; then
		return 0
	fi
	local invalid_state=false rg
	for rg in 0 1 2; do
		local r0="" r1="" r0_bad=false r1_bad=false
		if ! r0=$(printf '%s\n' "$fw0_status" | deploy_node_rg_role node0 "$rg"); then
			r0_bad=true
		fi
		if ! r1=$(printf '%s\n' "$fw1_status" | deploy_node_rg_role node1 "$rg"); then
			r1_bad=true
		fi
		if [[ "$r0_bad" == true || "$r1_bad" == true ]]; then
			fail "$label: RG$rg role unreadable (fw0='${r0:-unreadable}' fw1='${r1:-unreadable}')"
			invalid_state=true
			continue
		fi
		case "$r0/$r1" in
		primary/primary)
			fail "$label: dual-active detected on RG$rg"
			invalid_state=true
			;;
		primary/* | */primary) ;;
		*)
			fail "$label: no primary detected on RG$rg (fw0=$r0 fw1=$r1)"
			invalid_state=true
			;;
		esac
	done
	if ! $invalid_state; then
		pass "$label: no dual-active"
	fi
}

# Test new TCP connection through cluster within a monotonic deadline (#20714).
# Bounds each remote probe by remaining time and reports measured elapsed seconds.
test_new_tcp() {
	local label="$1" max="$2" port="${3:-5201}"
	local start deadline now rem pto elapsed
	start=$(ha_crash_mono_now)
	deadline=$(ha_crash_deadline_s "$start" "$max")
	while :; do
		now=$(ha_crash_mono_now)
		rem=$(ha_crash_remaining_s "$deadline" "$now")
		ha_crash_gt_zero "$rem" || break
		pto=$(ha_crash_probe_timeout "$rem" 3)
		(( pto > 0 )) || break
		if incus exec "$CLUSTER_LAN_HOST" -- bash -c \
			"timeout ${pto} bash -c 'echo > /dev/tcp/${IPERF_TARGET}/${port}'" 2>/dev/null; then
			now=$(ha_crash_mono_now)
			elapsed=$(ha_crash_elapsed_s "$start" "$now")
			if ha_crash_le "$now" "$deadline"; then
				pass "$label: new TCP connection succeeded (${elapsed}s)"
				return 0
			fi
			fail "$label: new TCP connection exceeded ${max}s deadline (${elapsed}s)"
			return 1
		fi
		now=$(ha_crash_mono_now)
		rem=$(ha_crash_remaining_s "$deadline" "$now")
		ha_crash_gt_zero "$rem" || break
		sleep "$(awk -v r="$rem" 'BEGIN { printf "%.3f", (r < 1.0 ? r : 1.0) }')"
	done
	now=$(ha_crash_mono_now)
	elapsed=$(ha_crash_elapsed_s "$start" "$now")
	fail "$label: new TCP connection failed within ${max}s (elapsed ${elapsed}s)"
	return 1
}

# #20843: shared transition readiness helper probing the SELECTED iperf3 stream
# port ($IPERF_PORT) under a monotonic budget. Returns 0 when ready, 1 on budget
# exhaustion (caller aborts phase as fixture-unavailable instead of launching).
wait_for_iperf_ready() {
	local phase_label="$1" target="$2" port="$3" max="$4"
	local start deadline now rem pto elapsed
	info "${phase_label}: waiting for iperf3 server at ${target}:${port} (budget ${max}s)"
	start=$(ha_crash_mono_now)
	deadline=$(ha_crash_deadline_s "$start" "$max")
	while :; do
		now=$(ha_crash_mono_now)
		rem=$(ha_crash_remaining_s "$deadline" "$now")
		ha_crash_gt_zero "$rem" || break
		pto=$(ha_crash_probe_timeout "$rem" 3)
		(( pto > 0 )) || break
		if incus exec "$CLUSTER_LAN_HOST" -- bash -c \
			"timeout ${pto} bash -c 'echo > /dev/tcp/${target}/${port}'" 2>/dev/null; then
			now=$(ha_crash_mono_now)
			elapsed=$(ha_crash_elapsed_s "$start" "$now")
			if ha_crash_le "$now" "$deadline"; then
				info "${phase_label}: iperf3 server at ${target}:${port} ready (${elapsed}s)"
				return 0
			fi
			break
		fi
		now=$(ha_crash_mono_now)
		rem=$(ha_crash_remaining_s "$deadline" "$now")
		ha_crash_gt_zero "$rem" || break
		sleep "$(awk -v r="$rem" 'BEGIN { printf "%.3f", (r < 1.0 ? r : 1.0) }')"
	done
	now=$(ha_crash_mono_now)
	elapsed=$(ha_crash_elapsed_s "$start" "$now")
	echo "ERROR: ${phase_label}: iperf3 server at ${target}:${port} not ready within ${max}s (elapsed ${elapsed}s)" >&2
	return 1
}

# Restore fw0 as primary for all RGs.
# #18523: the polled restore and its verdict (a refused or over-budget
# restore FAILs; see deploy_restore_fw0_primary and RESTORE_FW0_WAIT /
# RESTORE_FW0_BUDGET in docs/testing-procedures.md) live in deploy-lib.sh,
# shared with the other HA smoke so the selftest drives the code run here.
restore_fw0_primary() {
	deploy_restore_fw0_primary "$1"
}

cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	set +e
	info "Cleanup: stopping tracked iperf3 client, resetting cluster state" || true
	stop_main_iperf
	# Ensure fw0 is running
	if ! instance_running "$FW0"; then
		incus start "$FW0" 2>/dev/null || true
		wait_for_xpfd "$FW0" "$VM_RESTART_WAIT" >/dev/null 2>&1 || true
	fi
	# Ensure xpfd is running on fw0
	incus exec "$FW0" -- systemctl start xpfd 2>/dev/null || true
	sleep 5 || true
	# Clear stale sessions
	incus exec "$FW0" -- cli -c "clear security flow session all" 2>/dev/null || true
	incus exec "$FW1" -- cli -c "clear security flow session all" 2>/dev/null || true
	# #18757: reset ManualFailover holds on both nodes and verify no Manual=yes remains.
	ha_teardown_reset_manual_holds "$FW0" "$FW1" 0 1 2 || true
	# #19521: if an unexpected mid-run error aborted before finish_results
	# after measured FAILs were already counted, emit the summary and exit 1
	# so harness-result.sh cannot mistake the run for a preflight VOID.
	if [[ $SUMMARY_PRINTED -eq 0 && $FAIL -gt 0 && $rc -ne 130 && $rc -ne 143 ]]; then
		print_results
		rc=1
	fi
	exit "$rc"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── Preflight ────────────────────────────────────────────────────────

info "Preflight checks"

for inst in "$FW0" "$FW1" "$CLUSTER_LAN_HOST"; do
	instance_running "$inst" || die "$inst is not running"
done

# #19114: VOID before measurement if background apt/unattended-upgrade is active.
if ! ha_assert_no_apt_activity "$FW0" "$FW1"; then
	die "background apt activity detected on firewall node(s) — measured cell is VOID (#19114)"
fi
# #18789: VOID before measurement if either node lacks 2 MiB hugepage backing.
if [[ "${XPF_REQUIRE_HUGEPAGES:-1}" != "0" ]]; then
	if ! deploy_check_hugepage_backing "$FW0" "$FW1"; then
		die "hugepage backing preflight failed on firewall node(s) — measured cell is VOID (#18789)"
	fi
fi

# Reset any stale manual failover flags
for rg in 0 1 2; do
	incus exec "$FW0" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
	incus exec "$FW1" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
done
sleep 2

# Ensure fw0 is primary for all RGs (restore if needed from previous test state)
if fw0_is_primary; then
	pass "fw0 is primary for all RGs"
else
	info "fw0 is not primary — attempting to restore"
	restore_fw0_primary "preflight" || true
	sleep 5
	if fw0_is_primary; then
		pass "fw0 restored as primary for all RGs"
	else
		die "fw0 is not primary for all RGs and could not restore"
	fi
fi

# Stop any stale tracked iperf3 client and clear stale sessions from previous test runs
stop_main_iperf
incus exec "$FW0" -- cli -c "clear security flow session all" 2>/dev/null || true
incus exec "$FW1" -- cli -c "clear security flow session all" 2>/dev/null || true
sleep 3

# Pre-warm ARP on the primary firewall — bpf_fib_lookup returns NO_NEIGH
# if no ARP entry exists, causing the first through-traffic packet to be slow
incus exec "$FW0" -- ping -c 1 -W 3 "$IPERF_TARGET" &>/dev/null || true
incus exec "$FW1" -- ping -c 1 -W 3 "$IPERF_TARGET" &>/dev/null || true
sleep 1

# Verify iperf target reachable (retry — ARP/NDP may need a few seconds after session clear)
target_ok=false
for i in $(seq 1 15); do
	if incus exec "$CLUSTER_LAN_HOST" -- ping -c 1 -W 3 "$IPERF_TARGET" &>/dev/null; then
		target_ok=true
		break
	fi
	sleep 1
done
if $target_ok; then
	pass "iperf3 target reachable ($IPERF_TARGET)"
else
	die "Cannot reach iperf3 target $IPERF_TARGET from ${CLUSTER_LAN_HOST}"
fi

# #18614: one clock reading BEFORE the first crash. If chrony is not
# synchronised here, there is no time source for a crash-rebooted node to
# converge to, and the clock cell after the crash is VOID (lab/NTP), not FAIL.
failover_clock_baseline "$FW0" "$FW1"

# ═══════════════════════════════════════════════════════════════════════
# Phase 1: Hard VM stop (kernel panic / power loss simulation)
# ═══════════════════════════════════════════════════════════════════════

info "Phase 1: Hard VM stop — simulating kernel panic / power loss"

# Start iperf3 (tracked PID, JSON-stream per-second intervals, #19400)
info "Phase 1: Starting iperf3 -P${IPERF_STREAMS} → ${IPERF_TARGET}"
stop_main_iperf
incus exec "$CLUSTER_LAN_HOST" -- rm -f -- "$LOG" "$PIDFILE" 2>/dev/null || true
failover_start_main_iperf "$IPERF_DURATION" "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" \
	"$LOG" "$PIDFILE" 1
IPERF_START_WALL=$(ha_crash_wall_now)
sleep 8

if main_iperf_running; then
	pass "phase1: iperf3 running"
else
	incus exec "$CLUSTER_LAN_HOST" -- cat "${LOG}" 2>/dev/null || true
	die "phase1: iperf3 failed to start"
fi

# Verify sessions on fw0
fw0_sessions=$(incus exec "$FW0" -- cli -c \
	"show security flow session destination-prefix ${IPERF_TARGET}" 2>/dev/null | grep -c "^Session ID:" || true)
if [[ "$fw0_sessions" -ge "$IPERF_STREAMS" ]]; then
	pass "phase1: fw0 has $fw0_sessions session entries"
else
	fail "phase1: fw0 has only $fw0_sessions sessions (expected >= $IPERF_STREAMS)"
fi

# Wait for session sync
sleep 5

# Force-stop fw0 — this is a hard kill, no graceful shutdown
info "Phase 1: Force-stopping fw0 (incus stop --force)"
phase1_epoch_before=$(ha_crash_wall_now)
incus stop --force "$FW0" 2>/dev/null || true
phase1_epoch_after=$(ha_crash_wall_now)
phase1_event_sec=$(ha_crash_elapsed_sec "$IPERF_START_WALL" "$phase1_epoch_before")

# Wait for fw1 to take over
takeover_time=$(wait_for_takeover "$TAKEOVER_TIMEOUT" || true)
if [[ -n "$takeover_time" ]]; then
	pass "phase1: fw1 took over as primary (${takeover_time}s)"
else
	fail "phase1: fw1 did not take over within ${TAKEOVER_TIMEOUT}s"
fi

# Verify new TCP connections work through fw1
test_new_tcp "phase1" "$CONN_TIMEOUT"

# Verify connectivity via ping
if incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 3 "$IPERF_TARGET" &>/dev/null; then
	pass "phase1: ping through fw1 works"
else
	fail "phase1: ping through fw1 failed"
fi

established_streams_recovered "phase1" "$phase1_event_sec" \
	"$phase1_epoch_before" "$phase1_epoch_after"

# Stop phase 1's tracked client now that its per-stream survival was measured
# (#9692/#19400; the synced sessions are expected to survive a hard stop of fw0).
stop_main_iperf
sleep 1

# Restart fw0
info "Phase 1: Restarting fw0"
if start_instance "$FW0" "phase1"; then
	restart_time=$(wait_for_xpfd "$FW0" "$VM_RESTART_WAIT" || true)
	if [[ -n "$restart_time" ]]; then
		pass "phase1: fw0 xpfd restarted (${restart_time}s)"
		# #18614: the post-crash clock state, logged before the settle, so a
		# rejoin FAIL below carries it even if chrony converges first.
		failover_clock_reading "phase1 post-restart" "$FW0" "$FW1"
	else
		fail "phase1: fw0 xpfd did not restart within ${VM_RESTART_WAIT}s"
	fi
fi

# Wait for cluster to stabilize
sleep 10

# Verify fw0 is secondary for every RG (no auto-preempt, #19522)
fw0_status=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
if printf '%s\n' "$fw0_status" | deploy_node_role_every_rg_ok node0 secondary; then
	pass "phase1: fw0 rejoined as secondary for every RG (no auto-preempt)"
elif printf '%s\n' "$fw0_status" | deploy_node_role_every_rg_ok node0 primary; then
	fail "phase1: fw0 auto-preempted to primary (should stay secondary)"
else
	fail "phase1: fw0 did not rejoin as secondary for every RG"
fi

# Check no dual-active
check_no_dual_active "phase1-rejoin"

# #18614 (was the #18523/#11872 resync, which ran right after the restart):
# the force-stopped VM comes back on its RTC, and a skew past the fabric-auth
# window breaks the failback below. Before it, wait for NTP to converge on both
# nodes and log the skew and the time it took; never set a clock. It runs HERE,
# after the rejoin checks, so those keep their 10 s settle and see the cluster
# in its real post-crash clock state; only the failback waits. fail-only:
# a converged run's cell count is unchanged (a resync still gets a PASS line
# naming it, and a VOID gets a VOID line that harness-result.sh scores).
if [[ -n "${restart_time:-}" ]]; then
	failover_clock_cell fail-only "phase1" "$FW0" "$FW1" "$FW0" || true
fi

# Restore fw0 as primary for next phase
restore_fw0_primary "phase1" || true
sleep 5

# Wait for connectivity to stabilize after phase 1
# iperf3 server is single-client: after abrupt client death (force-stop),
# server may hold the stale connection for up to 120s (TCP keepalive).
# We must wait for it to become available.
info "Phase 1→2 transition: clearing sessions, waiting for iperf3 server to be ready"
stop_main_iperf
incus exec "$FW0" -- cli -c "clear security flow session all" 2>/dev/null || true
incus exec "$FW1" -- cli -c "clear security flow session all" 2>/dev/null || true
sleep 3
# Wait for ping connectivity first
for i in $(seq 1 30); do
	if incus exec "$CLUSTER_LAN_HOST" -- ping -c 1 -W 2 "$IPERF_TARGET" &>/dev/null; then
		break
	fi
	sleep 1
done
# Then wait for iperf3 server to accept connections on the SELECTED IPERF_PORT (#20843)
if ! wait_for_iperf_ready "Phase 1→2" "$IPERF_TARGET" "$IPERF_PORT" 120; then
	abort_phase "phase1->2: iperf3 server at ${IPERF_TARGET}:${IPERF_PORT} unavailable within 120s"
fi
sleep 2

# ═══════════════════════════════════════════════════════════════════════
# Phase 2: Daemon stop — tests fail-closed behavior (#68)
# ═══════════════════════════════════════════════════════════════════════

info "Phase 2: Daemon stop — testing fail-closed shutdown behavior"

# Ensure fw0 is primary
if ! fw0_is_primary; then
	abort_phase "phase2: fw0 is not primary — cannot proceed"
fi

# Start iperf3 (tracked PID, JSON-stream per-second intervals, #19400)
info "Phase 2: Starting iperf3 -P${IPERF_STREAMS} → ${IPERF_TARGET}"
stop_main_iperf
incus exec "$CLUSTER_LAN_HOST" -- rm -f -- "$LOG" "$PIDFILE" 2>/dev/null || true
failover_start_main_iperf "$IPERF_DURATION" "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" \
	"$LOG" "$PIDFILE" 1
IPERF_START_WALL=$(ha_crash_wall_now)
sleep 8

if main_iperf_running; then
	pass "phase2: iperf3 running"
else
	# Show the log to diagnose
	incus exec "$CLUSTER_LAN_HOST" -- cat "${LOG}" 2>/dev/null || true
	die "phase2: iperf3 failed to start"
fi

# Stop xpfd on fw0 (fail-closed: clears rg_active, tears down BPF)
info "Phase 2: Stopping xpfd on fw0 (systemctl stop)"
phase2_epoch_before=$(ha_crash_wall_now)
incus exec "$FW0" -- systemctl stop xpfd 2>/dev/null || true
phase2_epoch_after=$(ha_crash_wall_now)
phase2_event_sec=$(ha_crash_elapsed_sec "$IPERF_START_WALL" "$phase2_epoch_before")

# Wait for fw1 to take over
takeover_time=$(wait_for_takeover "$TAKEOVER_TIMEOUT" || true)
if [[ -n "$takeover_time" ]]; then
	pass "phase2: fw1 took over after daemon stop (${takeover_time}s)"
else
	fail "phase2: fw1 did not take over within ${TAKEOVER_TIMEOUT}s"
fi

# Verify new TCP connections work through fw1
test_new_tcp "phase2" "$CONN_TIMEOUT"

# Verify connectivity via ping
if incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 3 "$IPERF_TARGET" &>/dev/null; then
	pass "phase2: ping through fw1 works"
else
	fail "phase2: ping through fw1 failed"
fi

established_streams_recovered "phase2" "$phase2_event_sec" \
	"$phase2_epoch_before" "$phase2_epoch_after"

# Stop phase 2's tracked client now that its per-stream survival was measured (#9692/#19400).
stop_main_iperf
sleep 1

# Restart xpfd on fw0
info "Phase 2: Restarting xpfd on fw0"
incus exec "$FW0" -- systemctl start xpfd 2>/dev/null || true

restart_time=$(wait_for_xpfd "$FW0" "$DAEMON_RESTART_WAIT" || true)
if [[ -n "$restart_time" ]]; then
	pass "phase2: xpfd restarted (${restart_time}s)"
else
	fail "phase2: xpfd did not restart within ${DAEMON_RESTART_WAIT}s"
fi

# Wait for cluster to stabilize
sleep 10

# Verify fw0 is secondary for every RG (no auto-preempt, #19522)
fw0_status=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
if printf '%s\n' "$fw0_status" | deploy_node_role_every_rg_ok node0 secondary; then
	pass "phase2: fw0 rejoined as secondary for every RG after daemon restart"
elif printf '%s\n' "$fw0_status" | deploy_node_role_every_rg_ok node0 primary; then
	fail "phase2: fw0 auto-preempted to primary after daemon restart (should stay secondary)"
else
	fail "phase2: fw0 did not rejoin as secondary for every RG after daemon restart"
fi

# Check no dual-active
check_no_dual_active "phase2-rejoin"

# Restore fw0 as primary for next phase
restore_fw0_primary "phase2" || true
sleep 5

# Wait for connectivity to stabilize after phase 2
info "Phase 2→3 transition: clearing sessions and waiting for connectivity"
stop_main_iperf
incus exec "$FW0" -- cli -c "clear security flow session all" 2>/dev/null || true
incus exec "$FW1" -- cli -c "clear security flow session all" 2>/dev/null || true
sleep 3
for i in $(seq 1 30); do
	if incus exec "$CLUSTER_LAN_HOST" -- ping -c 1 -W 2 "$IPERF_TARGET" &>/dev/null; then
		break
	fi
	sleep 1
done
# Wait for iperf3 server on the SELECTED IPERF_PORT to release stale client (#20843)
if ! wait_for_iperf_ready "Phase 2→3" "$IPERF_TARGET" "$IPERF_PORT" 120; then
	abort_phase "phase2->3: iperf3 server at ${IPERF_TARGET}:${IPERF_PORT} unavailable within 120s"
fi
sleep 2

# ═══════════════════════════════════════════════════════════════════════
# Phase 3: Multi-cycle crash (repeated force-stop/restart)
# ═══════════════════════════════════════════════════════════════════════

info "Phase 3: Multi-cycle crash test (${CRASH_CYCLES} cycles)"

# Ensure fw0 is primary
if ! fw0_is_primary; then
	abort_phase "phase3: fw0 is not primary — cannot proceed"
fi

cycle_failures=0

for cycle in $(seq 1 "$CRASH_CYCLES"); do
	info "Phase 3: Cycle ${cycle}/${CRASH_CYCLES} — force-stop fw0"

	# Verify connectivity before crash (retry a few times)
	pre_crash_ok=false
	for i in $(seq 1 10); do
		if incus exec "$CLUSTER_LAN_HOST" -- ping -c 1 -W 2 "$IPERF_TARGET" &>/dev/null; then
			pre_crash_ok=true
			break
		fi
		sleep 1
	done
	if ! $pre_crash_ok; then
		fail "phase3-cycle${cycle}: no connectivity before crash"
		cycle_failures=$((cycle_failures + 1))
		continue
	fi

	# Force-stop fw0
	incus stop --force "$FW0" 2>/dev/null || true

	# Measure takeover time
	takeover_time=$(wait_for_takeover "$TAKEOVER_TIMEOUT" || true)
	if [[ -n "$takeover_time" ]]; then
		pass "phase3-cycle${cycle}: fw1 took over (${takeover_time}s)"
	else
		fail "phase3-cycle${cycle}: fw1 did not take over within ${TAKEOVER_TIMEOUT}s"
		cycle_failures=$((cycle_failures + 1))
	fi

	# Verify new connections work
	test_new_tcp "phase3-cycle${cycle}" "$CONN_TIMEOUT" || cycle_failures=$((cycle_failures + 1))

	# Restart fw0
	if ! start_instance "$FW0" "phase3-cycle${cycle}"; then
		cycle_failures=$((cycle_failures + 1))
		continue
	fi
	restart_time=$(wait_for_xpfd "$FW0" "$VM_RESTART_WAIT" || true)
	if [[ -n "$restart_time" ]]; then
		pass "phase3-cycle${cycle}: fw0 restarted (${restart_time}s)"
		failover_clock_reading "phase3-cycle${cycle} post-restart" "$FW0" "$FW1"
	else
		fail "phase3-cycle${cycle}: fw0 did not restart within ${VM_RESTART_WAIT}s"
		cycle_failures=$((cycle_failures + 1))
		continue
	fi

	# Wait for cluster stabilization
	sleep 10

	# Check no dual-active
	check_no_dual_active "phase3-cycle${cycle}"

	# Verify fw0 is in cluster (primary or secondary for every RG — after rapid
	# force-stop cycles, election may resolve either way, #19522)
	fw0_status=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
	if printf '%s\n' "$fw0_status" | deploy_node_role_every_rg_ok node0 secondary; then
		pass "phase3-cycle${cycle}: fw0 rejoined as secondary for every RG"
	elif printf '%s\n' "$fw0_status" | deploy_node_role_every_rg_ok node0 primary; then
		pass "phase3-cycle${cycle}: fw0 rejoined as primary for every RG (preempted)"
	else
		fail "phase3-cycle${cycle}: fw0 cluster status unclear for one or more RGs"
		cycle_failures=$((cycle_failures + 1))
	fi

	# #18614: as in phase 1, after the rejoin checks and before the restore.
	# Every cycle, the last included, so no unmeasured skew is left behind.
	failover_clock_cell fail-only "phase3-cycle${cycle}" "$FW0" "$FW1" "$FW0" || true

	# Restore fw0 as primary for next cycle (except last)
	if [[ "$cycle" -lt "$CRASH_CYCLES" ]]; then
		restore_fw0_primary "phase3-cycle${cycle}" || true
		# Clear stale sessions and wait for connectivity
		incus exec "$FW0" -- cli -c "clear security flow session all" 2>/dev/null || true
		incus exec "$FW1" -- cli -c "clear security flow session all" 2>/dev/null || true
		sleep 3
		for i in $(seq 1 15); do
			if incus exec "$CLUSTER_LAN_HOST" -- ping -c 1 -W 2 "$IPERF_TARGET" &>/dev/null; then
				break
			fi
			sleep 1
		done
	fi
done

if [[ "$cycle_failures" -eq 0 ]]; then
	pass "phase3: all ${CRASH_CYCLES} crash cycles completed successfully"
else
	fail "phase3: ${cycle_failures} failures across ${CRASH_CYCLES} crash cycles"
fi

# ── Final health check ────────────────────────────────────────────────

info "Final health checks"

# Clear stale sessions before final connectivity check
incus exec "$FW0" -- cli -c "clear security flow session all" 2>/dev/null || true
incus exec "$FW1" -- cli -c "clear security flow session all" 2>/dev/null || true
sleep 3

# Ensure both nodes are running
for inst in "$FW0" "$FW1"; do
	if ! instance_running "$inst"; then
		# Try to start it.
		# #18614: a node started here also comes back on its RTC; check that
		# NTP converges rather than leaving an unmeasured skew for the next
		# harness (and never set the clock).
		if start_instance "$inst" "final" &&
			wait_for_xpfd "$inst" "$VM_RESTART_WAIT" >/dev/null 2>&1; then
			failover_clock_cell fail-only "final" "$FW0" "$FW1" "$inst" || true
		fi
	fi
	if instance_running "$inst"; then
		pass "final: $inst running"
	else
		fail "final: $inst not running"
	fi
done

# Ensure xpfd active on both (wait briefly for late starters)
for inst in "$FW0" "$FW1"; do
	xpfd_ok=false
	for i in $(seq 1 15); do
		if incus exec "$inst" -- systemctl is-active --quiet xpfd 2>/dev/null; then
			xpfd_ok=true
			break
		fi
		sleep 1
	done
	if $xpfd_ok; then
		pass "final: xpfd active on $inst"
	else
		fail "final: xpfd not active on $inst"
	fi
done

# Verify connectivity
if incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 3 "$IPERF_TARGET" &>/dev/null; then
	pass "final: connectivity OK"
else
	fail "final: connectivity lost"
fi

# ── Results ──────────────────────────────────────────────────────────

finish_results
