#!/usr/bin/env bash
# xpf restart connectivity regression test
#
# Validates that daemon restart in HA mode does not cause transient
# connectivity loss. This tests the fix for #75 — neighbor prewarm
# must run after VRRP MASTER (not before VIPs are installed).
#
# Requires: cluster nodes from BPFRX_CLUSTER_ENV running (default: loss userspace cluster).
# Requires: iperf3 server reachable at IPERF_TARGET (default from IPERF_TARGET4).
#
# Tests:
#   1. Verify baseline connectivity from cluster-lan-host → IPERF_TARGET
#   2. Restart xpfd on fw0 while continuously pinging
#   3. Assert ≤ MAX_LOST_PINGS lost during restart (default: 2)
#   4. Repeat RESTART_CYCLES times (default: 3) to catch intermittent issues
#
# Usage:
#   ./test/incus/test-restart-connectivity.sh
#   RESTART_CYCLES=5 MAX_LOST_PINGS=1 ./test/incus/test-restart-connectivity.sh

set -euo pipefail

# #1875/#4020: this DESTRUCTIVE smoke reboots / force-stops / fails
# over a node on the SHARED loss cluster. Re-exec under the
# incus-admin group if needed, then serialize as a #1875 lock cell
# so a concurrent deploy/smoke can't collide with our reboot (it
# queues behind the canonical cluster lock instead of colliding).
_CELL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "test-restart-connectivity $*" "$0" "$@"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"
# shellcheck source=test/incus/deploy-lib.sh
source "${SCRIPT_DIR}/deploy-lib.sh"
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${SCRIPT_DIR}/ha-assurance-lib.sh"
# shellcheck source=test/incus/restart-connectivity-lib.sh
source "${SCRIPT_DIR}/restart-connectivity-lib.sh"

IPERF_TARGET="${IPERF_TARGET:-$IPERF_TARGET4}"
RESTART_CYCLES="${RESTART_CYCLES:-3}"
MAX_LOST_PINGS="${MAX_LOST_PINGS:-2}"       # allow 1-2 for VRRP transition
PING_COUNT="${PING_COUNT:-40}"              # pings per cycle (0.5s interval = 20s)
PING_INTERVAL="${PING_INTERVAL:-0.5}"
PING_REPLY_TIMEOUT="${PING_REPLY_TIMEOUT:-2}"
PRE_RESTART_WAIT="${PRE_RESTART_WAIT:-3}"   # seconds of pre-restart pings (~6 probes)
if [[ -z "${PING_WAIT_TIMEOUT+x}" ]]; then
	if [[ "$PING_COUNT" =~ ^[1-9][0-9]{0,8}$ && "$PING_REPLY_TIMEOUT" =~ ^[1-9][0-9]{0,8}$ && "$PING_INTERVAL" =~ ^(0|[1-9][0-9]{0,8})(\.[0-9]{1,6})?$ ]]; then
		PING_WAIT_TIMEOUT=$(restart_default_ping_wait_timeout "$PING_COUNT" "$PING_INTERVAL" "$PING_REPLY_TIMEOUT")
	else
		PING_WAIT_TIMEOUT=35
	fi
fi
PING_WAIT_POLL="${PING_WAIT_POLL:-1}"
SETTLE_TIME="${SETTLE_TIME:-20}"            # seconds between cycles for cluster stabilization

PASS=0
FAIL=0
ERRORS=()
PING_LOG="${PING_LOG:-/tmp/xpf-restart-ping-$$.log}"
PING_PID_FILE="${PING_PID_FILE:-/tmp/xpf-restart-ping-$$.pid}"
ACTIVE_PING_PID=""

info()  { echo "==> $*"; }
pass()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
fail()  { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); ERRORS+=("$*"); }
die()   { echo "FATAL: $*" >&2; exit 2; }

if ! knob_err=$(restart_validate_knobs \
	"$IPERF_TARGET" "$RESTART_CYCLES" "$MAX_LOST_PINGS" \
	"$PING_COUNT" "$PING_INTERVAL" "$PING_REPLY_TIMEOUT" \
	"$PRE_RESTART_WAIT" "$PING_WAIT_TIMEOUT" "$PING_WAIT_POLL" "$SETTLE_TIME"); then
	die "$knob_err"
fi

instance_running() {
	local status
	status=$(incus info "$1" </dev/null 2>/dev/null | grep -o "RUNNING" || true)
	[[ "$status" == "RUNNING" ]]
}

# #18523: fw0 owns every RG only when both nodes' own views agree. The
# shared deploy-lib.sh helper is the one deploy-lib-selftest.sh drives.
fw0_is_primary() {
	deploy_restore_fw0_owns_all
}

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
	# Unconditionally stop via tracked PID or pidfile fallback so INT/TERM
	# during restart_start_ping cannot leave an orphan remote ping running.
	restart_stop_ping "$CLUSTER_LAN_HOST" "$ACTIVE_PING_PID" "$PING_PID_FILE" "$PING_LOG"
	ACTIVE_PING_PID=""
	# Ensure fw0 xpfd is running
	incus exec "$FW0" -- systemctl start xpfd </dev/null 2>/dev/null || true
	sleep 5 || true
	# #18757: reset ManualFailover holds on both nodes and verify no Manual=yes remains.
	ha_teardown_reset_manual_holds "$FW0" "$FW1" 0 1 2 || true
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

for inst in "$FW0" "$FW1"; do
	if ! incus exec "$inst" -- systemctl is-active --quiet xpfd </dev/null 2>/dev/null; then
		die "xpfd not active on $inst"
	fi
done

# Ensure fw0 is primary
if fw0_is_primary; then
	pass "fw0 is primary for all RGs"
else
	info "fw0 is not primary — restoring"
	restore_fw0_primary "preflight" || die "cannot restore fw0 as primary"
fi

# Pre-warm ARP
incus exec "$FW0" -- ping -c 1 -W 3 -- "$IPERF_TARGET" </dev/null &>/dev/null || true
sleep 1

# Verify baseline connectivity
if incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 2 -- "$IPERF_TARGET" </dev/null &>/dev/null; then
	pass "baseline connectivity OK ($IPERF_TARGET)"
else
	die "no baseline connectivity to $IPERF_TARGET from ${CLUSTER_LAN_HOST}"
fi

# ── Restart cycles ───────────────────────────────────────────────────

total_lost=0

for cycle in $(seq 1 "$RESTART_CYCLES"); do
	info "Cycle ${cycle}/${RESTART_CYCLES}: restart xpfd on fw0 while pinging"

	# Verify fw0 actually owns all RGs before restarting it (e.g. if a prior
	# restore_fw0_primary failed), rather than restarting a standby node.
	if ! fw0_is_primary; then
		fail "cycle${cycle}: fw0 is not primary before restart"
		continue
	fi

	# Clear stale sessions
	incus exec "$FW0" -- cli -c "clear security flow session all" </dev/null 2>/dev/null || true
	sleep 1

	# Record pre-restart xpfd identity on fw0 (#19461).
	pre_inv=""
	pre_pid=""
	pre_active=""
	pre_sub=""
	pre_err=""
	if pre_state=$(restart_read_unit_state "$FW0" xpfd); then
		read -r _ pre_inv pre_pid pre_active pre_sub _ <<<"$pre_state"
		if [[ "$pre_active" != "active" || "$pre_sub" != "running" ]]; then
			pre_err="xpfd not active/running on ${FW0} before restart (ActiveState=${pre_active}, SubState=${pre_sub}, MainPID=${pre_pid})"
		elif [[ -z "$pre_inv" || "$pre_inv" == "-" || ! "$pre_pid" =~ ^[1-9][0-9]{0,8}$ ]]; then
			pre_err="incomplete pre-restart xpfd identity on ${FW0} (InvocationID=${pre_inv}, MainPID=${pre_pid})"
		fi
	else
		pre_err="${pre_state#ERR }"
	fi

	if [[ -n "$pre_err" ]]; then
		fail "cycle${cycle}: cannot verify pre-restart xpfd state (${pre_err})"
	elif ! ping_start_out=$(restart_start_ping \
		"$CLUSTER_LAN_HOST" "$PING_COUNT" "$PING_INTERVAL" "$PING_REPLY_TIMEOUT" \
		"$IPERF_TARGET" "$PING_LOG" "$PING_PID_FILE"); then
		fail "cycle${cycle}: ${ping_start_out#ERR }"
	else
		read -r _ ping_pid <<<"$ping_start_out"
		ACTIVE_PING_PID="$ping_pid"

		# Wait for a few pings to succeed before restart
		sleep "$PRE_RESTART_WAIT"

		# Restart xpfd on fw0 without discarding exit status or stderr (#19461).
		restart_rc=0
		restart_err=""
		if restart_err=$(incus exec "$FW0" -- systemctl restart xpfd </dev/null 2>&1); then
			restart_rc=0
		else
			restart_rc=$?
		fi
		restart_err=$(restart_sanitize_oneline "$restart_err" 140)

		# Wait boundedly for the exact ping PID to exit before reading PING_LOG.
		# On any wait/poll failure, stop the remote ping before clearing ACTIVE_PING_PID.
		ping_wait_ok=1
		ping_wait_err=""
		if ! ping_wait_out=$(restart_wait_ping_exit \
			"$CLUSTER_LAN_HOST" "$ping_pid" "$PING_WAIT_TIMEOUT" "$PING_WAIT_POLL"); then
			ping_wait_ok=0
			ping_wait_err="${ping_wait_out#ERR }"
			restart_stop_ping "$CLUSTER_LAN_HOST" "$ping_pid" "$PING_PID_FILE" "$PING_LOG"
		fi
		ACTIVE_PING_PID=""

		# Attest that xpfd actually restarted cleanly (new InvocationID, new MainPID,
		# ActiveState=active, SubState=running, and NRestarts=0).
		restart_ok=1
		restart_fail_reason=""
		if post_state=$(restart_read_unit_state "$FW0" xpfd); then
			read -r _ post_inv post_pid post_active post_sub post_nrestarts <<<"$post_state"
			if ! trans_out=$(restart_verify_transition \
				"$pre_inv" "$pre_pid" "$pre_active" "$pre_sub" \
				"$post_inv" "$post_pid" "$post_active" "$post_sub" "$post_nrestarts" \
				"$restart_rc" "$restart_err"); then
				restart_ok=0
				restart_fail_reason="${trans_out#ERR }"
			fi
		else
			restart_ok=0
			if (( restart_rc != 0 )); then
				restart_fail_reason="systemctl restart xpfd failed (rc=${restart_rc}${restart_err:+: ${restart_err}}); post-restart check: ${post_state#ERR }"
			else
				restart_fail_reason="post-restart xpfd check failed: ${post_state#ERR }"
			fi
		fi

		# Read and strictly parse PING_LOG (fail-closed on unreadable, empty, truncated, or invalid summary).
		ping_parse_ok=0
		ping_fail_reason=""
		transmitted=0
		received=0
		lost=0
		loss_pct=""
		if (( ping_wait_ok == 0 )); then
			ping_fail_reason="$ping_wait_err"
		else
			if ping_output=$(restart_read_ping_log "$CLUSTER_LAN_HOST" "$PING_LOG" 2>&1); then
				if parse_out=$(restart_parse_ping_summary "$ping_output" "$PING_COUNT"); then
					read -r _ transmitted received lost loss_pct <<<"$parse_out"
					ping_parse_ok=1
				else
					ping_fail_reason="${parse_out#ERR }"
				fi
			else
				ping_log_err=$(restart_sanitize_oneline "$ping_output" 140)
				ping_fail_reason="unable to read ping log ${PING_LOG}: ${ping_log_err:-read failed}"
			fi
		fi

		restart_cleanup_ping_files "$CLUSTER_LAN_HOST" "$PING_PID_FILE" "$PING_LOG"

		if (( ping_parse_ok == 1 )); then
			total_lost=$((total_lost + lost))
		fi

		if (( restart_ok == 0 )); then
			if (( ping_parse_ok == 1 )); then
				fail "cycle${cycle}: xpfd restart verification failed (${restart_fail_reason}); ping ${received}/${transmitted} received, ${lost} lost (${loss_pct}% loss)"
			else
				fail "cycle${cycle}: xpfd restart verification failed (${restart_fail_reason}); ping invalid (${ping_fail_reason})"
			fi
		elif (( ping_parse_ok == 0 )); then
			fail "cycle${cycle}: ping failed closed (${ping_fail_reason})"
		elif (( lost <= 10#$MAX_LOST_PINGS )); then
			pass "cycle${cycle}: ${received}/${transmitted} received, ${lost} lost (${loss_pct}% loss, max allowed: ${MAX_LOST_PINGS})"
		else
			fail "cycle${cycle}: ${received}/${transmitted} received, ${lost} lost (${loss_pct}% loss, max allowed: ${MAX_LOST_PINGS})"
		fi
	fi

	# Wait for cluster to stabilize before next cycle
	sleep "$SETTLE_TIME"

	# Ensure fw0 is primary for next cycle
	if ! fw0_is_primary; then
		restore_fw0_primary "cycle${cycle}" || true
		sleep 5
	fi

	# Pre-warm ARP for next cycle
	incus exec "$FW0" -- ping -c 1 -W 3 -- "$IPERF_TARGET" </dev/null &>/dev/null || true
	sleep 1
done

# ── Final health check ───────────────────────────────────────────────

info "Final health checks"

for inst in "$FW0" "$FW1"; do
	if incus exec "$inst" -- systemctl is-active --quiet xpfd </dev/null 2>/dev/null; then
		pass "final: xpfd active on $inst"
	else
		fail "final: xpfd not active on $inst"
	fi
done

if incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 2 -- "$IPERF_TARGET" </dev/null &>/dev/null; then
	pass "final: connectivity OK"
else
	fail "final: connectivity lost"
fi

# ── Results ──────────────────────────────────────────────────────────

echo
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Restart connectivity: $PASS passed, $FAIL failed"
echo "  (${RESTART_CYCLES} cycles, ${total_lost} total pings lost)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if [[ $FAIL -gt 0 ]]; then
	echo
	echo "Failures:"
	for err in "${ERRORS[@]}"; do
		echo "  - $err"
	done
	exit 1
fi
