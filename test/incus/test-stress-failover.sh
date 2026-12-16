#!/usr/bin/env bash
# xpf cluster rapid failover stress test
#
# Validates that active TCP connections survive repeated rapid failover
# cycles (fw0→fw1→fw0→fw1...) without any stream death.
#
# Historically, rapid active/active failover cycles have killed TCP streams
# through dual-inactive windows, RST→CLOSED bugs, and txqueuelen drops.
# This test codifies the stress scenario as a permanent regression gate.
#
# Requires: cluster nodes from BPFRX_CLUSTER_ENV running (default: loss userspace cluster).
# Requires: iperf3 server reachable at IPERF_TARGET (default from IPERF_TARGET4).
#
# Tests:
#   1. Start iperf3 through the firewall (LAN host → WAN target)
#   2. Verify sessions sync from primary (fw0) to secondary (fw1)
#   3. Run TOTAL_CYCLES failover/failback cycles on RG1
#   4. At each half-cycle, verify 0 dead streams and iperf3 alive
#   5. Final validation: iperf3 alive, throughput above threshold
#
# Usage:
#   ./test/incus/test-stress-failover.sh
#   TOTAL_CYCLES=2 FAILOVER_INTERVAL=30 ./test/incus/test-stress-failover.sh  # quick smoke
#   TOTAL_CYCLES=60 FAILOVER_INTERVAL=180 ./test/incus/test-stress-failover.sh  # 3hr soak

set -euo pipefail

# #1875/#4020: this DESTRUCTIVE smoke reboots / force-stops / fails
# over a node on the SHARED loss cluster. Re-exec under the
# incus-admin group if needed, then serialize as a #1875 lock cell
# so a concurrent deploy/smoke can't collide with our reboot (it
# queues behind the canonical cluster lock instead of colliding).
_CELL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "test-stress-failover $*" "$0" "$@"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"
# shellcheck source=test/incus/deploy-lib.sh
source "${SCRIPT_DIR}/deploy-lib.sh"
# shellcheck source=test/incus/iperf-throughput-lib.sh
source "${SCRIPT_DIR}/iperf-throughput-lib.sh"

IPERF_TARGET="${IPERF_TARGET:-$IPERF_TARGET4}"
# #9691: measure the UNSHAPED class. iperf3 defaults to port 5201, which
# cos-iperf-config.set classifies as iperf-100m (transmit-rate 100m exact) on
# the reth0.80 path to IPERF_TARGET4, so this gate's throughput verdict depended
# on whether CoS was left applied on the shared cluster. #7673 fixed the same
# in test-failover.sh; iperf-throughput-selftest.sh asserts, for every HA smoke,
# that this port still maps to an unshaped class.
IPERF_PORT="${IPERF_PORT:-5211}"
IPERF_STREAMS="${IPERF_STREAMS:-8}"
FAILOVER_INTERVAL="${FAILOVER_INTERVAL:-60}"   # seconds between failovers
TOTAL_CYCLES="${TOTAL_CYCLES:-10}"
MIN_THROUGHPUT="${MIN_THROUGHPUT:-1.0}"         # Gbps

SYNC_WAIT=5
LOG="/tmp/iperf3-stress-failover.log"

PASS=0
FAIL=0
VOID=0
ERRORS=()
VOIDS=()

info()  { echo "==> $*"; }
pass()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
fail()  { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); ERRORS+=("$*"); }
void()  { echo "  VOID  $*"; VOID=$((VOID + 1)); VOIDS+=("$*"); }

die() { echo "FATAL: $*" >&2; exit 2; }

# #12199: the lib carries fail-closed stream reads and bounded RG1 ownership
# polling; functions call the gate's PASS/FAIL/info recorders at runtime.
# shellcheck source=test/incus/stress-failover-lib.sh
source "${SCRIPT_DIR}/stress-failover-lib.sh"
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${SCRIPT_DIR}/ha-assurance-lib.sh"

# #20251: iperf3 duration budgets pre-cycle startup, all failover sleeps, and
# per-cycle owner-poll/exec overhead so normal completion never races cycles.
IPERF_DURATION="${IPERF_DURATION:-$(stress_budget_iperf_duration "$TOTAL_CYCLES" "$FAILOVER_INTERVAL" "$STRESS_OWNER_TIMEOUT" "$SYNC_WAIT")}"

instance_running() {
	local status
	status=$(incus info "$1" 2>/dev/null | grep -o "RUNNING" || true)
	[[ "$status" == "RUNNING" ]]
}


cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	set +e
	info "Cleanup: killing iperf3, resetting failover flags" || true
	incus exec "$CLUSTER_LAN_HOST" -- pkill -9 iperf3 2>/dev/null || true
	for rg in 0 1 2; do
		incus exec "$FW0" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
		incus exec "$FW1" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
	done
	# With preempt=false, resetting the flag alone doesn't move VRRP.
	# Explicitly request RG1 back to fw0 so the next test starts clean.
	incus exec "$FW0" -- cli -c 'request chassis cluster failover redundancy-group 1 node 0' 2>/dev/null || true
	sleep 2 || true
	# #18757: clear ManualFailover holds left by the failback/preflight moves
	# on both nodes and verify no Manual=yes remains.
	ha_teardown_reset_manual_holds "$FW0" "$FW1" 0 1 2 || true
	exit "$rc"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── Preflight ────────────────────────────────────────────────────────

info "Preflight checks"
info "Config: ${TOTAL_CYCLES} cycles, ${FAILOVER_INTERVAL}s interval, ${IPERF_STREAMS} streams, ${IPERF_DURATION}s iperf3 duration"

for inst in "$FW0" "$FW1" "$CLUSTER_LAN_HOST"; do
	instance_running "$inst" || die "$inst is not running"
done

# Reset any stale manual failover flags from previous test runs.
for rg in 0 1 2; do
	incus exec "$FW0" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
	incus exec "$FW1" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
done
sleep 2

# Ensure all RGs are on fw0
fw0_status=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
for rg in 0 1 2; do
	rg_primary=$(deploy_node_rg_role node0 "$rg" <<<"$fw0_status" || true)
	if [[ "$rg_primary" != primary ]]; then
		incus exec "$FW0" -- cli -c "request chassis cluster failover redundancy-group $rg node 0" 2>/dev/null || true
	fi
done
sleep 3

# Verify fw0 is primary for all RGs
fw0_status=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
all_primary=true
for rg in 0 1 2; do
	rg_primary=$(deploy_node_rg_role node0 "$rg" <<<"$fw0_status" || true)
	if [[ "$rg_primary" != primary ]]; then
		all_primary=false
	fi
done

if $all_primary; then
	pass "fw0 is primary for all RGs"
else
	die "fw0 is not primary for all RGs — reset cluster state first"
fi

# Verify iperf target reachable
if incus exec "$CLUSTER_LAN_HOST" -- ping -c 2 -W 2 "$IPERF_TARGET" &>/dev/null; then
	pass "iperf3 target reachable ($IPERF_TARGET)"
else
	die "Cannot reach iperf3 target $IPERF_TARGET from ${CLUSTER_LAN_HOST}"
fi

# Kill any stale iperf3
incus exec "$CLUSTER_LAN_HOST" -- pkill -9 iperf3 2>/dev/null || true
sleep 1

# ── Phase 1: Start iperf3 ───────────────────────────────────────────

info "Phase 1: Starting iperf3 -P${IPERF_STREAMS} -t${IPERF_DURATION} → ${IPERF_TARGET}"

incus exec "$CLUSTER_LAN_HOST" -- bash -c \
	"iperf3 --forceflush --connect-timeout 5000 -t ${IPERF_DURATION} -c ${IPERF_TARGET} -p ${IPERF_PORT} -P ${IPERF_STREAMS} > ${LOG} 2>&1 &"

sleep 8  # all parallel streams must be fully established

# Verify iperf3 is running
if incus exec "$CLUSTER_LAN_HOST" -- pgrep -x iperf3 &>/dev/null; then
	pass "iperf3 running on ${CLUSTER_LAN_HOST}"
else
	incus exec "$CLUSTER_LAN_HOST" -- cat "$LOG" 2>/dev/null || true
	die "iperf3 failed to start"
fi

# Verify sessions exist on fw0
fw0_sessions=$(incus exec "$FW0" -- cli -c \
	"show security flow session destination-prefix ${IPERF_TARGET}" 2>/dev/null | grep -c "^Session ID:" || true)
if [[ "$fw0_sessions" -ge "$IPERF_STREAMS" ]]; then
	pass "fw0 has $fw0_sessions session entries"
else
	fail "fw0 has only $fw0_sessions session entries (expected >= $IPERF_STREAMS)"
fi

# ── Phase 2: Wait for session sync ──────────────────────────────────

info "Phase 2: Waiting ${SYNC_WAIT}s for session sync to fw1"
sleep "$SYNC_WAIT"

fw1_sessions=$(incus exec "$FW1" -- cli -c \
	"show security flow session destination-prefix ${IPERF_TARGET}" 2>/dev/null | grep -c "^Session ID:" || true)
if [[ "$fw1_sessions" -ge "$IPERF_STREAMS" ]]; then
	pass "fw1 has $fw1_sessions synced sessions"
else
	fail "fw1 has only $fw1_sessions synced sessions (expected >= $IPERF_STREAMS)"
fi

# ── Phase 3: Rapid failover cycles ──────────────────────────────────

info "Phase 3: Starting ${TOTAL_CYCLES} rapid failover cycles (${FAILOVER_INTERVAL}s interval)"

half_interval=$(( FAILOVER_INTERVAL / 2 ))
cycle_failed=false
cycle_unmeasured=false

for cycle in $(seq 1 "$TOTAL_CYCLES"); do
	info "Cycle ${cycle}/${TOTAL_CYCLES}: failover RG1 fw0→fw1"

	# The request channel is diagnostic only; both node status queries are the
	# ownership oracle. Keep the existing half-cycle interval before polling.
	stress_request "$FW0" 'request chassis cluster failover redundancy-group 1'
	sleep "$half_interval"
	if ! wait_rg1_owner node1 "cycle ${cycle} failover"; then
		cycle_failed=true
	fi

	# Check streams after failover
	if ! check_streams "cycle ${cycle} failover"; then
		cycle_failed=true
	fi

	# Check iperf3 still alive (single unified oracle with Phase 4, #20251)
	liveness_rc=0
	stress_iperf_liveness_status $(( (TOTAL_CYCLES - cycle) * 2 + 1 )) || liveness_rc=$?
	case "$liveness_rc" in
	0) ;;
	3)
		void "cycle ${cycle}: iperf3 completed normally ('iperf Done') after failover before remaining transitions; remainder not measured (increase IPERF_DURATION)"
		cycle_unmeasured=true
		break
		;;
	*)
		fail "cycle ${cycle}: iperf3 died after failover"
		cycle_failed=true
		break
		;;
	esac

	info "Cycle ${cycle}/${TOTAL_CYCLES}: failback RG1 fw1→fw0"

	stress_request "$FW0" 'request chassis cluster failover reset redundancy-group 1'
	stress_request "$FW1" 'request chassis cluster failover reset redundancy-group 1'
	stress_request "$FW0" 'request chassis cluster failover redundancy-group 1 node 0'
	sleep "$half_interval"
	if ! wait_rg1_owner node0 "cycle ${cycle} failback"; then
		cycle_failed=true
	fi

	# Check streams after failback
	if ! check_streams "cycle ${cycle} failback"; then
		cycle_failed=true
	fi

	# Check iperf3 still alive (normal completion after final failback is clean)
	liveness_rc=0
	stress_iperf_liveness_status $(( (TOTAL_CYCLES - cycle) * 2 )) || liveness_rc=$?
	case "$liveness_rc" in
	0) ;;
	2)
		pass "cycle ${cycle}: iperf3 completed cleanly after final failback"
		;;
	3)
		void "cycle ${cycle}: iperf3 completed normally ('iperf Done') after failback before remaining cycles; remainder not measured (increase IPERF_DURATION)"
		cycle_unmeasured=true
		break
		;;
	*)
		fail "cycle ${cycle}: iperf3 died after failback"
		cycle_failed=true
		break
		;;
	esac
done

# The last per-cycle observation is not a substitute for checking the final
# state: even an early break or a failed last failback must not report clean
# completion while RG1 remains on fw1 — EXCEPT when iperf3 ended normally
# mid-cycle before failback ran (cycle_unmeasured=true), in which case RG1 is
# legitimately on fw1 and the run exits 77 (VOID) rather than a product FAIL (#20251).
if [[ "$cycle_unmeasured" == true ]]; then
	info "Skipping final fw0 ownership assertion because iperf3 finished before remaining failback/cycles (VOID)"
else
	final_fw0_status=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
	final_fw1_status=$(incus exec "$FW1" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
	if final_owner_reason=$(stress_rg1_owner_verdict node0 "$final_fw0_status" "$final_fw1_status"); then
		pass "final RG1 owner is fw0 (both node queries)"
	else
		fail "final RG1 owner is not proven on fw0 (both node queries): $final_owner_reason"
		cycle_failed=true
	fi
fi


if ! $cycle_failed && ! $cycle_unmeasured; then
	pass "all ${TOTAL_CYCLES} failover cycles completed with 0 dead streams"
fi

# ── Phase 4: Final validation ────────────────────────────────────────

info "Phase 4: Final validation"

# Verify iperf3 still running or completed cleanly (same oracle as Phase 3);
# skip when Phase 3 already recorded early normal completion as VOID (#20251).
if [[ "$cycle_unmeasured" == true ]]; then
	info "Skipping Phase 4 iperf3 completion pass because early normal completion was already recorded VOID"
else
	final_liveness_rc=0
	stress_iperf_liveness_status 0 || final_liveness_rc=$?
	case "$final_liveness_rc" in
	0)
		pass "iperf3 still running after all cycles"
		;;
	2)
		pass "iperf3 completed successfully (finished during cycles)"
		;;
	*)
		fail "iperf3 died during stress test"
		;;
	esac
fi

# Count total zero-throughput intervals across the full log.
# Allow up to 1 per cycle — brief pauses during VRRP transitions are expected
# (iperf3 reports in 1s intervals; a 60ms failover can cause a 0-byte interval).
total_zero=$(incus exec "$CLUSTER_LAN_HOST" -- \
	grep -E '^\[  [0-9]|^\[ [0-9][0-9]' "$LOG" 2>/dev/null \
	| grep -c "0.00 bits/sec" || true)
max_zero="$TOTAL_CYCLES"
if [[ "$total_zero" -eq 0 ]]; then
	pass "0 zero-throughput intervals across entire run"
elif [[ "$total_zero" -le "$max_zero" ]]; then
	pass "$total_zero zero-throughput intervals across entire run (≤${max_zero} allowed)"
else
	fail "$total_zero zero-throughput intervals detected in log (>${max_zero})"
fi

# Kill iperf3 — we have all the data we need
incus exec "$CLUSTER_LAN_HOST" -- pkill -9 iperf3 2>/dev/null || true
sleep 1

# Extract throughput from the last SUM line. iperf3 was killed above, so this
# is the last interval sum rather than a sender summary.
# #9690/#9691: parsed and judged by iperf-throughput-lib.sh, the shared TOTAL
# verdict, whose cell text the ha-smoke ledger adapter reads as throughput_gbps.
sum_line=$(incus exec "$CLUSTER_LAN_HOST" -- grep 'SUM' "$LOG" 2>/dev/null | tail -1 || true)
throughput_verdict=$(iperf_throughput_verdict "$MIN_THROUGHPUT" "$sum_line")
case "$throughput_verdict" in
PASS\ *) pass "${throughput_verdict#PASS }" ;;
FAIL\ *) fail "${throughput_verdict#FAIL }" ;;
*) fail "iperf3 throughput: unexpected verdict '${throughput_verdict}'" ;;
esac

# ── Results ──────────────────────────────────────────────────────────

echo
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Stress failover: $PASS passed, $FAIL failed"
echo "  ($TOTAL_CYCLES cycles × ${FAILOVER_INTERVAL}s interval)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if [[ $FAIL -gt 0 ]]; then
	echo
	echo "Failures:"
	for err in "${ERRORS[@]}"; do
		echo "  - $err"
	done
	exit 1
fi
if [[ $VOID -gt 0 ]]; then
	echo
	echo "VOID (unmeasured):"
	for v in "${VOIDS[@]}"; do
		echo "  - $v"
	done
	exit 77
fi
