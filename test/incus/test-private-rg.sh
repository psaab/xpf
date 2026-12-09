#!/usr/bin/env bash
# test-private-rg.sh — Validate private RG election mode
#
# Tests the private-rg-election feature which eliminates VRRP on data-plane
# interfaces, using only the heartbeat control link for RG election.
#
# Prerequisites:
#   - Cluster VMs from BPFRX_CLUSTER_ENV running (make cluster-create)
#   - iperf3 server at IPERF_TARGET4
#
# Usage:
#   ./test/incus/test-private-rg.sh              # Full cycle; restore initial mode
#   ./test/incus/test-private-rg.sh enable       # Enable private-RG and test; leave enabled
#   ./test/incus/test-private-rg.sh disable      # Enable legacy VRRP and test; leave disabled
#   ./test/incus/test-private-rg.sh check        # Check current state only
#
# Full-cycle mode snapshots the selected cluster config and restores it on
# every exit. `enable` and `disable` deliberately leave their explicitly
# requested mode selected.
#
# Mode changes use the raw deploy path: the default deb deploy preserves the
# node's active config and does not push CONF, so it cannot establish the
# mode this test is meant to exercise.
#
# The full cycle tests its temporary modes and restores the saved CONF file on
# exit, then redeploys it and attests the resulting mode on both nodes. It does
# not restore node-local config databases, rollback slots, or installed binaries.

set -euo pipefail

# #1875/#4020: this DESTRUCTIVE smoke reboots / force-stops / fails
# over a node on the SHARED loss cluster. Re-exec under the
# incus-admin group if needed, then serialize as a #1875 lock cell
# so a concurrent deploy/smoke can't collide with our reboot (it
# queues behind the canonical cluster lock instead of colliding).
_CELL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "test-private-rg $*" "$0" "$@"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"

CONF="${CLUSTER_CONF:-${PROJECT_ROOT}/docs/ha-cluster.conf}"
# shellcheck source=test/incus/private-rg-lib.sh
source "${SCRIPT_DIR}/private-rg-lib.sh"
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${SCRIPT_DIR}/ha-assurance-lib.sh"

WAN_CAPTURE_IFACE=$(privrg_reth_member "$CONF" reth0) || {
	echo "FATAL: ERROR: cannot find the node0 WAN RETH (reth0) member in $CONF" >&2
	exit 1
}
LAN_CAPTURE_IFACE=$(privrg_reth_member "$CONF" reth1) || {
	echo "FATAL: ERROR: cannot find the node0 LAN RETH (reth1) member in $CONF" >&2
	exit 1
}

PRIVRG_SNAPSHOT=""
PRIVRG_SNAPSHOT_DIR=""
PRIVRG_DEPLOY_ATTEMPTED=0
PRIVRG_BASE_MODE=""
PRIVRG_CONF_TRACKED_CLEAN=0
PRIVRG_FAILOVER_MOVED=0

# Restore RG1 to node0 (Preempt=no clusters do not auto-preempt back after
# reset) and verify zero Manual=yes holds remain on both nodes (#18757, #19291).
privrg_restore_rg1_to_node0() {
	local failback_out="" failback_rc=0 restore_reason=""
	# Clear any Manual=yes holds that would block moving RG1 back to node0.
	ha_teardown_reset_manual_holds "$FW0" "$FW1" 1 || true
	if failback_out=$(timeout -k 3 15 incus exec "$FW0" -- cli -c \
		'request chassis cluster failover redundancy-group 1 node 0' </dev/null 2>&1); then
		failback_rc=0
	else
		failback_rc=$?
	fi
	if [[ $failback_rc -ne 0 ]]; then
		echo "WARN: manual failover restore: failback to node0 exited ${failback_rc}${failback_out:+: ${failback_out}}" >&2
	fi
	local settled=0
	if restore_reason=$(privrg_wait_all_node0 "$FW0" "$FW1"); then
		settled=1
	else
		echo "WARN: manual failover restore: RG0/1/2 did not return to node0: ${restore_reason}" >&2
	fi
	# Clear any Manual=yes hold left by the node0 failback and verify clean.
	local holds_clean=0
	if ha_teardown_reset_manual_holds "$FW0" "$FW1" 1; then
		holds_clean=1
	fi
	if [[ $failback_rc -eq 0 && $settled -eq 1 && $holds_clean -eq 1 ]]; then
		PRIVRG_FAILOVER_MOVED=0
		return 0
	fi
	return 1
}

privrg_teardown_manual_holds() {
	[[ "${PRIVRG_FAILOVER_MOVED:-0}" == "1" ]] || return 0
	privrg_restore_rg1_to_node0 || true
}

privrg_deploy_config() {
	PRIVRG_DEPLOY_ATTEMPTED=1
	# cluster-deploy's default deb path preserves active node config. Force the
	# raw path so the edited CONF is pushed and the tested mode actually runs.
	(cd "$PROJECT_ROOT" && XPF_DEPLOY_FAST=1 make cluster-deploy) 2>&1 | tail -5
	return "${PIPESTATUS[0]}"
}

privrg_finish_full_cycle() {
	local run_status="$1" cleanup_status=0 expected_mode restored=1
	trap - EXIT INT TERM
	# The harness pipes this script through tee; Ctrl-C can close tee before
	# cleanup writes diagnostics or completes the restore deploy.
	trap '' PIPE
	set +e

	# #18757: clear any ManualFailover hold left by check_manual_failover on
	# both nodes and verify no Manual=yes remains.
	privrg_teardown_manual_holds

	if [[ -n "$PRIVRG_SNAPSHOT" && -f "$PRIVRG_SNAPSHOT" ]]; then
		if ! privrg_restore_conf "$CONF" "$PRIVRG_SNAPSHOT"; then
			echo "FATAL: ERROR: failed to restore $CONF from the full-cycle snapshot" >&2
			cleanup_status=1
			restored=0
		fi
		if ! privrg_conf_byte_identical "$CONF" "$PRIVRG_SNAPSHOT"; then
			echo "FATAL: ERROR: restored $CONF is not byte-identical to the full-cycle snapshot" >&2
			cleanup_status=1
			restored=0
		fi
		if [[ "$PRIVRG_CONF_TRACKED_CLEAN" == 1 ]] &&
		   ! (cd "$PROJECT_ROOT" && privrg_conf_git_clean "$CONF"); then
			echo "FATAL: ERROR: tracked config remains dirty after full-cycle restore: $CONF" >&2
			cleanup_status=1
		fi

		if [[ "$restored" != 1 ]]; then
			echo "FATAL: ERROR: not redeploying an unrestored $CONF; original bytes kept at $PRIVRG_SNAPSHOT" >&2
		elif [[ "$PRIVRG_DEPLOY_ATTEMPTED" == 1 ]]; then
			if ! privrg_deploy_config; then
				echo "FATAL: ERROR: failed to redeploy restored config on the cluster" >&2
				cleanup_status=1
			elif ! wait_cluster_ready; then
				echo "FATAL: ERROR: cluster did not become ready after restoring $CONF" >&2
				cleanup_status=1
			fi
		fi

		if [[ "$restored" == 1 ]]; then
			expected_mode="$PRIVRG_BASE_MODE"
			if ! privrg_assert_both_running_modes "$FW0" "$FW1" "$expected_mode"; then
				echo "FATAL: ERROR: running config on both nodes does not match the restored $CONF mode" >&2
				cleanup_status=1
			fi
			rm -rf -- "$PRIVRG_SNAPSHOT_DIR"
			PRIVRG_SNAPSHOT=""
			PRIVRG_SNAPSHOT_DIR=""
		fi
	fi

	if [[ "$run_status" -ne 0 ]]; then
		exit "$run_status"
	elif [[ "$cleanup_status" -ne 0 ]]; then
		exit 1
	fi
}

privrg_begin_full_cycle() {
	# Keep the mode-preserving snapshot private even when CONF is world-readable.
	PRIVRG_SNAPSHOT_DIR=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/test-private-rg-conf.XXXXXX") || return 1
	PRIVRG_SNAPSHOT="${PRIVRG_SNAPSHOT_DIR}/conf"
	if ! privrg_snapshot_conf "$CONF" "$PRIVRG_SNAPSHOT"; then
		rm -rf -- "$PRIVRG_SNAPSHOT_DIR"
		PRIVRG_SNAPSHOT=""
		PRIVRG_SNAPSHOT_DIR=""
		return 1
	fi
	PRIVRG_CONF_TRACKED_CLEAN=0
	if (cd "$PROJECT_ROOT" && privrg_conf_git_clean "$CONF"); then
		PRIVRG_CONF_TRACKED_CLEAN=1
	fi
	if grep -Eq '^[[:space:]]*no-private-rg-election[[:space:];]' "$PRIVRG_SNAPSHOT"; then
		PRIVRG_BASE_MODE=legacy
	else
		PRIVRG_BASE_MODE=private
	fi
	trap 'privrg_finish_full_cycle "$?"' EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM
}

PASS=0
FAIL=0
ERRORS=()

info()  { echo "==> $*"; }
pass()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
fail()  { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); ERRORS+=("$*"); }
warn()  { echo "  WARN  $*"; }

wait_cluster_ready() {
	local max_wait=30
	local i=0
	while [[ $i -lt $max_wait ]]; do
		if timeout -k 3 15 incus exec "$FW0" -- systemctl is-active --quiet xpfd </dev/null 2>/dev/null &&
		   timeout -k 3 15 incus exec "$FW1" -- systemctl is-active --quiet xpfd </dev/null 2>/dev/null; then
			sleep 5  # Allow election to settle
			return 0
		fi
		sleep 1
		i=$((i + 1))
	done
	return 1
}

# ── Check functions ──────────────────────────────────────────────────

check_no_vrrp_multicast() {
	info "Checking for VRRP multicast on LAN and WAN RETH members..."
	local capture
	# A no-packet timeout has a tcpdump summary but a non-zero timeout status.
	# Preserve the summary so a timeout is not mistaken for a capture error.
	capture=$(timeout -k 3 15 incus exec "$FW0" -- timeout 3 tcpdump -c 1 -i "$WAN_CAPTURE_IFACE" vrrp </dev/null 2>&1 || true)
	if [[ "$capture" == *"0 packets captured"* ]]; then
		pass "No VRRP multicast on $WAN_CAPTURE_IFACE (WAN RETH member)"
	else
		fail "VRRP multicast detected or capture failed on $WAN_CAPTURE_IFACE (WAN RETH member)"
	fi

	capture=$(timeout -k 3 15 incus exec "$FW0" -- timeout 3 tcpdump -c 1 -i "$LAN_CAPTURE_IFACE" vrrp </dev/null 2>&1 || true)
	if [[ "$capture" == *"0 packets captured"* ]]; then
		pass "No VRRP multicast on $LAN_CAPTURE_IFACE (LAN RETH member)"
	else
		fail "VRRP multicast detected or capture failed on $LAN_CAPTURE_IFACE (LAN RETH member)"
	fi
}

check_vrrp_active() {
	info "Checking VRRP instances are running in the current xpfd invocation..."
	local log
	if ! log=$(privrg_xpfd_journal "$FW0"); then
		fail "Could not read fw0's current xpfd journal"
		return
	fi

	if privrg_log_has_vrrp_start "$log"; then
		pass "VRRP instances started on fw0 in this xpfd invocation"
	else
		fail "No VRRP instances on fw0 in the current xpfd invocation"
	fi

	if privrg_log_has_vrrp_master "$log"; then
		pass "VRRP MASTER state reached on fw0 in this xpfd invocation"
	else
		fail "VRRP did not reach MASTER on fw0 in the current xpfd invocation"
	fi
}

check_no_vrrp_instances() {
	info "Checking VRRP instances are NOT running in the current xpfd invocation..."
	local log
	if ! log=$(privrg_xpfd_journal "$FW0"); then
		fail "Could not read fw0's current xpfd journal"
		return
	fi

	if privrg_log_has_vrrp_start "$log"; then
		fail "VRRP instances running in private-rg mode"
	else
		pass "No VRRP instances in the current xpfd invocation (private-rg mode)"
	fi
}

check_vips_present() {
	info "Checking VIPs are present..."
	local addrs
	addrs=$(timeout -k 3 15 incus exec "$FW0" -- ip addr show </dev/null 2>/dev/null)

	if echo "$addrs" | grep -q "$WAN_VIP4"; then
		pass "WAN VIP ${WAN_VIP4} present"
	else
		fail "WAN VIP ${WAN_VIP4} missing"
	fi

	if echo "$addrs" | grep -q "$LAN_VIP4"; then
		pass "LAN VIP ${LAN_VIP4} present"
	else
		fail "LAN VIP ${LAN_VIP4} missing"
	fi

	if echo "$addrs" | grep -q "$LAN_VIP6"; then
		pass "LAN VIP IPv6 present"
	else
		fail "LAN VIP IPv6 missing"
	fi
}

check_connectivity() {
	info "Checking connectivity from LAN host..."
	if ! timeout -k 3 15 incus info "$CLUSTER_LAN_HOST" </dev/null &>/dev/null 2>&1; then
		warn "${CLUSTER_LAN_HOST} not running, skipping connectivity"
		return
	fi

	# IPv4 ping to VIP
	if timeout -k 3 15 incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 2 "$LAN_VIP4" </dev/null &>/dev/null; then
		pass "LAN host → RETH VIP ${LAN_VIP4} ping"
	else
		fail "LAN host → RETH VIP ${LAN_VIP4} ping"
	fi

	# IPv6 ping to VIP
	if timeout -k 3 15 incus exec "$CLUSTER_LAN_HOST" -- ping6 -c 3 -W 2 "$LAN_VIP6" </dev/null &>/dev/null; then
		pass "LAN host → RETH VIP IPv6 ping"
	else
		fail "LAN host → RETH VIP IPv6 ping"
	fi

	# IPv4 cross-zone
	if timeout -k 3 15 incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 2 "$WAN_GW4" </dev/null &>/dev/null; then
		pass "LAN host → WAN gateway cross-zone"
	else
		fail "LAN host → WAN gateway cross-zone"
	fi

	# Internet
	if timeout -k 3 15 incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 3 1.1.1.1 </dev/null &>/dev/null; then
		pass "LAN host → internet (1.1.1.1)"
	else
		fail "LAN host → internet (1.1.1.1)"
	fi
}

check_manual_failover() {
	info "Testing manual failover..."

	# Clear any pre-existing RG1 manual holds on both nodes before requesting
	# failover; a stale per-node Manual=yes pin on fw1 causes failover refusal
	# (#7770, #19291).
	if ! ha_teardown_reset_manual_holds "$FW0" "$FW1" 1; then
		fail "Manual failover: could not clear pre-existing RG1 manual holds on both nodes"
		return
	fi

	# Verify clean all-node0 baseline ownership on BOTH nodes before moving RG1
	# so we never silently run a split test starting from an already-split state.
	local baseline_reason=""
	if ! baseline_reason=$(privrg_wait_all_node0 "$FW0" "$FW1"); then
		fail "Manual failover: baseline ownership is not all-node0 before failover (expected RG0=node0, RG1=node0, RG2=node0): ${baseline_reason}"
		return
	fi

	# Failover RG1 to node1 via the standalone `cli` binary (never `xpfd cli`).
	PRIVRG_FAILOVER_MOVED=1
	local failover_out="" failover_rc=0
	if failover_out=$(timeout -k 3 15 incus exec "$FW0" -- cli -c \
		'request chassis cluster failover redundancy-group 1 node 1' </dev/null 2>&1); then
		failover_rc=0
	else
		failover_rc=$?
	fi
	if [[ $failover_rc -ne 0 ]]; then
		fail "Manual failover: failover command exited ${failover_rc}${failover_out:+: ${failover_out}}"
		privrg_restore_rg1_to_node0 || true
		return
	fi
	if [[ -n "${failover_out//[[:space:]]/}" ]]; then
		info "Manual failover request output: ${failover_out}"
	fi

	# Verify actual split-RG ownership on BOTH nodes (RG0=node0, RG1=node1,
	# RG2=node0) BEFORE running VIP, connectivity, or #7770 split-RG probes.
	# Never run split probes against an unsplit cluster (#19291).
	local split_reason=""
	if split_reason=$(privrg_wait_split_rg "$FW0" "$FW1"); then
		pass "Manual failover: split RG ownership verified on both nodes (RG0=node0, RG1=node1, RG2=node0)"
	else
		fail "Manual failover: split RG state did not form (expected RG0=node0, RG1=node1, RG2=node0): ${split_reason}"
		privrg_restore_rg1_to_node0 || true
		return
	fi

	# Check WAN VIP moved to fw1 and is no longer present on fw0.
	local vip_reason=""
	if vip_reason=$(privrg_wait_vip_moved "$FW0" "$FW1" "$WAN_VIP4"); then
		pass "Manual failover: VIP moved to fw1"
	else
		fail "Manual failover: VIP not on fw1 (${vip_reason})"
		privrg_restore_rg1_to_node0 || true
		return
	fi

	# Check connectivity still works
	if timeout -k 3 15 incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 2 "$WAN_GW4" </dev/null &>/dev/null 2>&1; then
		pass "Manual failover: connectivity preserved"
	else
		fail "Manual failover: connectivity lost"
	fi

	# #7770: the FIRST packet of each NEW flow, with the RG split HELD.
	#
	# The leg above cannot see this defect and never could. RG1 has moved to
	# node1 while RG2 (the LAN) stays on node0, which is the LAN/WAN split
	# #7770 is about, and the split is genuinely held here — the reset below is
	# the next statement. But `ping -c 3` is read as a BOOLEAN and `ping` exits
	# 0 if ANY reply arrives, so a probe that loses its first packet and
	# receives the other two is a PASS. The gate entered the state under test
	# and reported the healthy value from inside it.
	#
	# Three SEPARATE single-packet probes are the instrument. Each `ping`
	# invocation picks its own ICMP identifier, so each is a distinct flow and
	# each exercises the first-packet case that #7770 costs; `-c 1` leaves no
	# later packet to mask it, so the exit status is the measurement and there
	# is no output to parse (a parse that matches neither branch is how a gate
	# ends up emitting nothing while summarising "0 failed").
	#
	# Pre-fix this is 3 of 3 lost — measured on the loss userspace cluster as
	# 100% for `ping -c 1` during a held split. It is deliberately NOT tolerant
	# of one loss: one lost first packet IS the defect, and the same probe in
	# every other placement in this script is lossless.
	local newflow_lost=0 i
	for i in 1 2 3; do
		if ! timeout -k 3 15 incus exec "$CLUSTER_LAN_HOST" -- ping -c 1 -W 2 "$WAN_GW4" </dev/null &>/dev/null 2>&1; then
			newflow_lost=$((newflow_lost + 1))
		fi
	done
	if [[ $newflow_lost -eq 0 ]]; then
		pass "Manual failover: first packet of each new flow survives the RG split (#7770)"
	else
		fail "Manual failover: $newflow_lost of 3 new flows lost their FIRST packet across the held RG split (#7770 — the LAN-owning node has no session for a flow the peer adjudicated, so the peer's return hits the wan->lan default deny)"
	fi

	# Restore RG1 to node0 (Preempt=no means reset alone leaves RG1 on node1)
	# and verify zero Manual=yes holds remain on both nodes (#18757, #19291).
	if privrg_restore_rg1_to_node0; then
		pass "Manual failover: RG1 restored to node0 and manual holds cleared"
	else
		fail "Manual failover: failed to restore RG1 to node0 or clear manual holds"
	fi
	sleep 5
}

# ── Mode functions ───────────────────────────────────────────────────

enable_private_rg() {
	info "Enabling private-rg-election (default — removing no-private-rg-election if present)..."
	sed -i '/no-private-rg-election/d' "$CONF"
	privrg_deploy_config
	wait_cluster_ready
	privrg_assert_both_running_modes "$FW0" "$FW1" private
}

disable_private_rg() {
	info "Disabling private-rg-election (adding no-private-rg-election)..."
	if ! grep -q "no-private-rg-election" "$CONF"; then
		sed -i '/heartbeat-threshold/a\        no-private-rg-election;' "$CONF"
	fi
	privrg_deploy_config
	wait_cluster_ready
	privrg_assert_both_running_modes "$FW0" "$FW1" legacy
}

# ── Test sequences ───────────────────────────────────────────────────

test_private_rg_enabled() {
	echo
	info "━━━ Testing with private-rg-election ENABLED ━━━"
	check_no_vrrp_instances
	check_no_vrrp_multicast
	check_vips_present
	check_connectivity
	check_manual_failover
}

test_private_rg_disabled() {
	echo
	info "━━━ Testing with private-rg-election DISABLED (VRRP mode) ━━━"
	check_vrrp_active
	check_vips_present
	check_connectivity
}

# ── Main ─────────────────────────────────────────────────────────────

main() {
	local mode="${1:-full}"

	echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	echo "  private-rg-election test suite"
	echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

	case "$mode" in
		enable)
			trap 'rc=$?; trap - EXIT INT TERM; set +e; privrg_teardown_manual_holds; exit "$rc"' EXIT
			trap 'exit 130' INT
			trap 'exit 143' TERM
			enable_private_rg
			test_private_rg_enabled
			;;
		disable)
			disable_private_rg
			test_private_rg_disabled
			;;
		check)
			local log
			if log=$(privrg_xpfd_journal "$FW0"); then
				if privrg_log_has_vrrp_start "$log"; then
					info "Mode: VRRP (standard)"
				else
					info "Mode: private-rg-election (no VRRP)"
				fi
			else
				fail "Could not read fw0's current xpfd journal"
			fi
			check_vips_present
			check_connectivity
			;;
		full)
			# Full cycle restores the saved CONF file and redeploys its file-derived mode.
			# A failed restore keeps the snapshot and skips redeploy.
			privrg_begin_full_cycle
			enable_private_rg
			test_private_rg_enabled
			disable_private_rg
			test_private_rg_disabled
			;;
		*)
			echo "Usage: $0 [full|enable|disable|check]"
			exit 1
			;;
	esac

	echo
	echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	echo "  Results: $PASS passed, $FAIL failed"
	echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

	if [[ $FAIL -gt 0 ]]; then
		echo
		echo "Failures:"
		for err in "${ERRORS[@]}"; do
			echo "  - $err"
		done
		exit 1
	fi
}

main "$@"
