#!/usr/bin/env bash
# Self-test for test/incus/harness-result.sh. Hermetic: no incus, no cluster,
# no lock, no network. Every adapter is a pure function of (rc, log text), so
# the whole verdict matrix is drivable from fixtures.
#
# Usage: ./test/incus/harness-result-selftest.sh   (rc 0 = all pass)
#
# The load-bearing cell is the ADAPTER CENSUS. It does not invent a summary
# line; it EXTRACTS the real `echo` from each of the fourteen gates that carry the
# shape. Two consequences:
#
#   * an adapter anchored on a label prefix ("Failover test:") covers six of
#     eight and looks complete -- here it fails on the two that print a bare
#     "Results:";
#   * an adapter anchored at end of line drops test-connectivity.sh, whose
#     summary continues ", <n> skipped" after the pair;
#
# and if any of those fourteen gates changes its summary format, this reds instead
# of the ledger quietly filling with VOIDs.
#
# Falsifiability of this file: if the adapter table is wrong, the cell naming
# the affected source fails. If the census's own extraction breaks (a changed
# echo, a renamed file) the census fails rather than sweeping an empty set --
# it asserts the DISCOVERED set equals the declared set, so another gate added
# with the same shape and not declared is a red, and a declared gate that
# disappeared is also a red. On an empty glob it fails outright.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Overridable so the mutation runner can point this at a MUTATED copy of the
# library; defaults to the real one.
HARNESS_RESULT_LIB="${HARNESS_RESULT_LIB:-$SCRIPT_DIR/harness-result.sh}"

if ! command -v python3 >/dev/null 2>&1; then
	echo "SKIP: python3 not installed (the row emitter serialises with it)"
	exit 77
fi

# shellcheck source=harness-result.sh
source "$HARNESS_RESULT_LIB"

PASS=0
FAIL=0
ok() { echo "PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

# #10122: the cleanup owner selector is exercised against a captured chassis
# status, not a hand-written one-line approximation. This keeps a parser
# regression from silently restoring only RG0 or losing the manual-pin column.
dhcp_fixture_rows="$(
	bash -c '
		source "$1"
		cluster_state_rows
	' _ "$SCRIPT_DIR/dhcp-lease-failover.sh" <<'STATUS'
Monitor Failure codes:
Node   Priority Status         Preempt  Manual   Monitor-failures
Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
  Takeover ready: yes
node1  100      secondary-hold no       no       None
Redundancy group: 1 , Failover count: 0
node0  200      primary        no       no       None
  Transfer ready: yes
node1  100      secondary-hold no       no       None
Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary-hold no       no       None
STATUS
)"
dhcp_fixture_expected=$'0 node0 primary no\n0 node1 secondary-hold no\n1 node0 primary no\n1 node1 secondary-hold no\n2 node0 primary no\n2 node1 secondary-hold no'
if [[ "$dhcp_fixture_rows" == "$dhcp_fixture_expected" ]]; then
	ok "DHCP cleanup parser keeps all RG owners and manual-pin fields"
else
	bad "DHCP cleanup parser changed: expected captured all-RG status rows, got '$dhcp_fixture_rows'"
fi

# #20919: strict unique-primary selector rejects dual-primary in BOTH row orders
# and zero-primary, and agrees across rg0_primary_node, record_cluster_state,
# and cluster_primary_node_from_status.
dhcp_sel_20919="$(
	bash -c '
		source "$1"
		FW0=fw0; FW1=fw1
		ok_out=$(printf "0 node0 primary no\n0 node1 secondary no\n" | cluster_unique_primary_row 0); rc_ok=$?
		dual_a_rc=0; printf "0 node0 primary no\n0 node1 primary no\n" | cluster_unique_primary_row 0 >/dev/null || dual_a_rc=$?
		dual_b_rc=0; printf "0 node1 primary no\n0 node0 primary no\n" | cluster_unique_primary_row 0 >/dev/null || dual_b_rc=$?
		none_rc=0; printf "0 node0 secondary no\n0 node1 secondary no\n" | cluster_unique_primary_row 0 >/dev/null || none_rc=$?
		printf "ok=%d:%s dual_a=%d dual_b=%d none=%d\n" "$rc_ok" "$ok_out" "$dual_a_rc" "$dual_b_rc" "$none_rc"
	' _ "$SCRIPT_DIR/dhcp-lease-failover.sh"
)"
if [[ "$dhcp_sel_20919" == "ok=0:node0 primary no dual_a=2 dual_b=2 none=1" ]]; then
	ok "#20919: DHCP unique-primary selector rejects both dual-primary orders and no-owner"
else
	bad "#20919: DHCP unique-primary selector unexpected: $dhcp_sel_20919"
fi
if grep -q 'rx_before_grant=' "$SCRIPT_DIR/dhcp-lease-failover.sh" &&
	grep -q 'journal_snap=' "$SCRIPT_DIR/dhcp-lease-failover.sh" &&
	! grep -q 'if ssh_fw "\$STANDBY" "journalctl -u kea-dhcp4-server --since @\$since 2>/dev/null | grep -E' "$SCRIPT_DIR/dhcp-lease-failover.sh"; then
	ok "#20729/#20846: DHCP failover uses pre-grant rx baseline and single checked journal snapshot"
else
	bad "#20729/#20846: DHCP failover missing pre-grant baseline or single checked journal snapshot"
fi

# #10122: only BASH_SOURCE-vs-$0 selects the executable path. The inherited
# variable used by the old guard must not occur in the gate at all. The source
# probe also proves that the fixture functions remain available without taking
# the destructive lock or invoking main.
dhcp_gate="$SCRIPT_DIR/dhcp-lease-failover.sh"
dhcp_guard="if [[ \"\${BASH_SOURCE[0]}\" == \"\$0\" ]]; then"
dhcp_guard_count=$(grep -Fxc "$dhcp_guard" "$dhcp_gate" || true)
dhcp_selftest_refs=$(grep -Fc 'DHCP_LEASE_FAILOVER_SELFTEST' "$dhcp_gate" || true)
dhcp_source_probe="$(
	DHCP_LEASE_FAILOVER_SELFTEST=1 bash -c '
		source "$1"
		declare -F cluster_state_rows
		declare -F verify_dhcp_config
	' _ "$dhcp_gate" 2>/dev/null || true
)"
if [[ "$dhcp_guard_count" == "2" && "$dhcp_selftest_refs" == "0" &&
	"$dhcp_source_probe" == *"cluster_state_rows"* &&
	"$dhcp_source_probe" == *"verify_dhcp_config"* ]]; then
	ok "DHCP selftest mode is source-only; inherited env cannot bypass live guards"
else
	bad "DHCP selftest guard changed: guards=$dhcp_guard_count env_refs=$dhcp_selftest_refs probe='$dhcp_source_probe'"
fi

# #18667: an absent dhcp-local-server subtree is a successful empty snapshot
# so provisioning can create it; an unrelated CLI failure remains fatal.
dhcp_snapshot_absent="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		FW0=fw0; FW1=fw1
		ssh_fw() {
			case "$2" in
			*"show configuration chassis cluster | display set"*)
				printf "set chassis cluster cluster-id 1\n"
				;;
			*"show configuration system services dhcp-local-server | display set"*)
				printf "error: configuration path not found: system services dhcp-local-server\n"
				return 1
				;;
			*"show configuration chassis cluster"*)
				printf "set chassis cluster cluster-id 1\n"
				;;
			*) return 90 ;;
			esac
		}
		PROVISION_CALLED=0
		provision_dhcp() { PROVISION_CALLED=1; }
		record_dhcp_config_state
		preflight
		[[ "$CONFIG_STATE_RECORDED" == 1 && -z "${ORIGINAL_DHCP_LOCAL[0]}" &&
			-z "${ORIGINAL_DHCP_LOCAL[1]}" && "$PROVISION_CALLED" == 1 ]] || exit 1
		printf "ABSENT_PROVISION_CALLED=%s\n" "$PROVISION_CALLED"
	' _ "$dhcp_gate" 2>&1
)"
if [[ "$dhcp_snapshot_absent" == *"ABSENT_PROVISION_CALLED=1"* ]]; then
	ok "#18667: absent DHCP stanza snapshots as empty and reaches provisioning"
else
	bad "#18667: absent DHCP stanza stopped preflight: $dhcp_snapshot_absent"
fi

dhcp_snapshot_unreadable_rc=0
dhcp_snapshot_unreadable="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		FW0=fw0; FW1=fw1
		ssh_fw() {
			case "$2" in
			*"show configuration chassis cluster | display set"*)
				printf "set chassis cluster cluster-id 1\n"
				;;
			*"show configuration system services dhcp-local-server | display set"*)
				printf "error: rpc error: code = Unavailable\n"
				return 1
				;;
			*) return 90 ;;
			esac
		}
		record_dhcp_config_state
		exit 1
	' _ "$dhcp_gate" 2>&1
)" || dhcp_snapshot_unreadable_rc=$?
if [[ "$dhcp_snapshot_unreadable_rc" == 2 &&
	"$dhcp_snapshot_unreadable" == *"cannot snapshot dhcp-local-server configuration"* ]]; then
	ok "#18667: unreadable DHCP stanza snapshot remains fatal"
else
	bad "#18667: unreadable DHCP stanza was not refused (rc=$dhcp_snapshot_unreadable_rc): $dhcp_snapshot_unreadable"
fi

# #16477: create the pinned parent on clean runners; fail loudly on mktemp failure.
if [[ -z "${TMPDIR:-}" ]]; then mkdir -p /var/worktrees/.cache/tmpdir; fi
WORK=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-harness-result-selftest.XXXXXX") \
	|| { echo "FATAL: cannot create work dir under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }
[[ -n "$WORK" && -d "$WORK" ]] || { echo "FATAL: work dir not created: '$WORK'" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT
LOG="$WORK/gate.log"
LEDGER="$WORK/ledger.d"

# Restore verification is hermetic: override the SSH backend after sourcing the
# real gate, then make one poll fail before the exact snapshots become visible.
dhcp_restore_flap="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		FW0=fw0; FW1=fw1
		CONFIG_STATE_RECORDED=1
		ORIGINAL_DHCP_CHASSIS[0]=chassisfw0; ORIGINAL_DHCP_CHASSIS[1]=chassisfw1
		ORIGINAL_DHCP_LOCAL[0]=localfw0; ORIGINAL_DHCP_LOCAL[1]=localfw1
		calls_file=$(mktemp)
		printf "%s\n" 0 >"$calls_file"
		ssh_fw() {
			local calls
			calls=$(( $(cat "$calls_file") + 1 ))
			printf "%d\n" "$calls" >"$calls_file"
			if ((calls <= 4)); then
				printf mismatch
			elif [[ "$2" == *chassis* ]]; then
				printf chassis%s "$1"
			else
				printf local%s "$1"
			fi
		}
		DHCP_RESTORE_WAIT=2
		DHCP_RESTORE_POLL=0
		verify_dhcp_config
		calls=$(cat "$calls_file")
		rm -f "$calls_file"
		((calls > 4)) || exit 1
		printf "FLAP_CALLS=%d\n" "$calls"
	' _ "$dhcp_gate" 2>&1
)"
if [[ "$dhcp_restore_flap" == *"FLAP_CALLS="* ]]; then
	ok "DHCP config restore polls through a transient mismatch"
else
	bad "DHCP config restore did not poll to a successful snapshot: $dhcp_restore_flap"
fi

dhcp_restore_timeout="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		FW0=fw0; FW1=fw1
		CONFIG_STATE_RECORDED=1
		ORIGINAL_DHCP_CHASSIS[0]=chassis0; ORIGINAL_DHCP_CHASSIS[1]=chassis1
		ORIGINAL_DHCP_LOCAL[0]=local0; ORIGINAL_DHCP_LOCAL[1]=local1
		ssh_fw() { printf mismatch; }
		DHCP_RESTORE_WAIT=0
		DHCP_RESTORE_POLL=0
		if verify_dhcp_config; then exit 1; fi
		[[ "$ABORT_CAUSE" == "cleanup:config-restore-timeout" ]] || exit 1
		printf "TIMEOUT_CAUSE=%s\n" "$ABORT_CAUSE"
	' _ "$dhcp_gate" 2>&1
)"
if [[ "$dhcp_restore_timeout" == *"TIMEOUT_CAUSE=cleanup:config-restore-timeout"* ]]; then
	ok "DHCP config restore timeout emits a structured cause"
else
	bad "DHCP config restore timeout lost its cause: $dhcp_restore_timeout"
fi

dhcp_ns_transport="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		NS_A=ns-a; NS_B=ns-b; DHCP_CLIENT=client
		ssh_fw() { return 7; }
		if verify_client_namespaces; then exit 1; fi
		[[ "$ABORT_CAUSE" == "cleanup:client-namespace-unverifiable" ]] || exit 1
		printf "TRANSPORT_CAUSE=%s\n" "$ABORT_CAUSE"
	' _ "$dhcp_gate" 2>&1
)"
if [[ "$dhcp_ns_transport" == *"TRANSPORT_CAUSE=cleanup:client-namespace-unverifiable"* ]]; then
	ok "DHCP namespace transport failure is unverifiable, never absent"
else
	bad "DHCP namespace transport failure was misclassified: $dhcp_ns_transport"
fi

dhcp_ns_present="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		NS_A=ns-a; NS_B=ns-b; DHCP_CLIENT=client
		ssh_fw() { printf PRESENT; }
		if verify_client_namespaces; then exit 1; fi
		[[ "$ABORT_CAUSE" == "cleanup:client-namespace-left" ]] || exit 1
		printf "PRESENT_CAUSE=%s\n" "$ABORT_CAUSE"
	' _ "$dhcp_gate" 2>&1
)"
if [[ "$dhcp_ns_present" == *"PRESENT_CAUSE=cleanup:client-namespace-left"* ]]; then
	ok "DHCP namespace presence remains a cleanup failure"
else
	bad "DHCP namespace presence was not rejected: $dhcp_ns_present"
fi

dhcp_ns_absent="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		NS_A=ns-a; NS_B=ns-b; DHCP_CLIENT=client
		ssh_fw() { printf ABSENT; }
		verify_client_namespaces
		[[ -z "$ABORT_CAUSE" ]] || exit 1
		printf "ABSENT_OK\n"
	' _ "$dhcp_gate" 2>&1
)"
if [[ "$dhcp_ns_absent" == *"ABSENT_OK"* && "$dhcp_ns_absent" != *"ABORT_CAUSE="* ]]; then
	ok "DHCP namespace absence is verified without an abort marker"
else
	bad "DHCP namespace absence emitted an unexpected failure: $dhcp_ns_absent"
fi

dhcp_die_probe="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		die "fixture failed"
	' _ "$dhcp_gate" 2>&1 || true
)"
dhcp_die_marker_count=$(grep -Fc 'ABORT_CAUSE=' <<<"$dhcp_die_probe" || true)
if [[ "$dhcp_die_marker_count" == "1" &&
	"$dhcp_die_probe" == *"ABORT_CAUSE=gate: fixture failed"* &&
	"$dhcp_die_probe" == *"FATAL: owner=test-dhcp-lease-failover"* ]]; then
	ok "DHCP die path emits exactly one structured abort cause"
else
	bad "DHCP die path lost or duplicated its structured cause: $dhcp_die_probe"
fi

dhcp_err_probe="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		install_abort_trap
		set +e
		false
		rc=$?
		set -e
		printf "ERR_RC=%s CAUSE=%s\n" "$rc" "$ABORT_CAUSE"
	' _ "$dhcp_gate" 2>&1
)"
dhcp_err_marker_count=$(grep -Fc 'ABORT_CAUSE=' <<<"$dhcp_err_probe" || true)
dhcp_sub_err_probe="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		install_abort_trap
		set +e
		x=$(false)
		rc=$?
		set -e
		printf "SUB_RC=%s CAUSE=%s\n" "$rc" "$ABORT_CAUSE"
	' _ "$dhcp_gate" 2>&1
)"
dhcp_sub_err_marker_count=$(grep -Fc 'ABORT_CAUSE=' <<<"$dhcp_sub_err_probe" || true)
dhcp_success_probe="$(
	BPFRX_CLUSTER_ENV='' bash -c '
		source "$1"
		printf "%s\n" success
	' _ "$dhcp_gate" 2>&1
)"
dhcp_success_marker_count=$(grep -Fc 'ABORT_CAUSE=' <<<"$dhcp_success_probe" || true)
if [[ "$dhcp_err_marker_count" == "1" &&
	"$dhcp_sub_err_marker_count" == "1" &&
	"$dhcp_success_marker_count" == "0" &&
	"$dhcp_err_probe" == *"ERR_RC=1 CAUSE=ERR: false (rc=1)"* &&
	"$dhcp_sub_err_probe" == *"SUB_RC=1"* ]]; then
	ok "DHCP ERR trap emits one cause per shell and success emits none"
else
	bad "DHCP ERR/success marker contract changed: err='$dhcp_err_probe' sub='$dhcp_sub_err_probe' success='$dhcp_success_probe'"
fi
# adapt_field <adapter> <rc> <n> -- nth TAB field of the adapter's line
adapt_field() {
	local adapter="$1" rc="$2" n="$3" out
	out=$(harness_adapt "$adapter" "$rc" "$LOG") || return 1
	cut -f"$n" <<<"$out"
}

expect_field() {
	local label="$1" adapter="$2" rc="$3" n="$4" want="$5" got
	got=$(adapt_field "$adapter" "$rc" "$n")
	if [[ "$got" == "$want" ]]; then
		ok "$label"
	else
		bad "$label (field $n: want '$want', got '$got')"
	fi
}

# ── 1. The adapter census: 6 iperf smokes + 9 cells smokes ──────────
#
# #9922 F-155: ONE adapter can no longer cover both classes. The six smokes
# that emit an iperf3 throughput cell keep ha-smoke (PASS headline FIXED to
# throughput_gbps, figure required); the nine smokes that emit cells only take
# smoke-cells (PASS/FAIL headline FIXED to cells_passed). The declared sets
# below are CLAIMs; the discovery in 1b and the Makefile cross-check in 1f
# test them.
DECLARED_IPERF_SMOKES=(
	test-failover
	test-double-failover
	test-stress-failover
	test-chained-crash
	test-active-active
	test-rolling-upgrade
)
DECLARED_CELLS_SMOKES=(
	test-ha-crash
	test-restart-connectivity
	test-private-rg
	test-connectivity
	test-wire-properties
	persistent-nat-failover
	dhcp-lease-failover
	wg-interop
	member-shim-loss-failover
)

# 1a. Every declared gate exists, carries its summary echo(s), and its OWN
#     adapter scores the rendered line. Iperf fixtures carry a synthetic
#     canonical cell line because ha-smoke PASS requires a measured figure;
#     cells fixtures are the bare summary because smoke-cells must ignore
#     everything but the pair.
IPERF_FIXTURE_LINE='  PASS  iperf3 throughput: 23.1 Gbps (>= 5 Gbps)'
census_covered=0
census_total=0
score_gate() {
	local g="$1" adapter="$2"
	census_total=$((census_total + 1))
	local f="$SCRIPT_DIR/$g.sh"
	if [[ ! -f "$f" ]]; then
		bad "census: declared gate $g.sh does not exist (renamed or removed?)"
		return 0
	fi
	# dhcp-lease-failover.sh carries TWO summary echoes: an early-exit echo
	# inside the no-promotion branch plus the canonical final echo. The
	# runtime reads the LAST summary, so the census renders the LAST echo;
	# any other count anywhere is a shape change, not coverage.
	local want_echoes=1
	[[ "$g" == "dhcp-lease-failover" || "$g" == "wg-interop" ]] && want_echoes=2
	local n
	n=$(grep -cE 'echo "[^"]*passed, [^"]*failed[^"]*"' "$f")
	if [[ "$n" != "$want_echoes" ]]; then
		bad "census: $g.sh has $n summary echo lines, expected exactly $want_echoes"
		return 0
	fi
	local line rendered
	line=$(grep -oE 'echo "[^"]*passed, [^"]*failed[^"]*"' "$f" | tail -1)
	rendered=$(PASS=7 FAIL=0 SKIP=2 eval "$line")
	# Positive control on the FIXTURE itself: if the render produced something
	# that does not contain the pair, the cell below would be testing an empty
	# string and passing for the wrong reason.
	if [[ "$rendered" != *"7 passed, 0 failed"* ]]; then
		bad "census: $g.sh summary did not render the pair (got '$rendered')"
		return 0
	fi
	if [[ "$adapter" == "ha-smoke" ]]; then
		printf '%s\n%s\n' "$IPERF_FIXTURE_LINE" "$rendered" >"$LOG"
	else
		printf '%s\n' "$rendered" >"$LOG"
	fi
	local v m h
	v=$(adapt_field "$adapter" 0 1)
	m=$(adapt_field "$adapter" 0 5)
	h=$(adapt_field "$adapter" 0 3)
	if [[ "$adapter" == "ha-smoke" ]]; then
		if [[ "$v" == "PASS" && "$m" == *"cells_passed=7"* && "$m" == *"throughput_gbps=23.1"* && "$h" == "throughput_gbps" ]]; then
			census_covered=$((census_covered + 1))
		else
			bad "census: ha-smoke did not score $g.sh's real summary line '$rendered' (verdict=$v headline=$h metrics=$m)"
		fi
	else
		if [[ "$v" == "PASS" && "$m" == *"cells_passed=7"* && "$m" == *"cells_failed=0"* && "$h" == "cells_passed" ]]; then
			census_covered=$((census_covered + 1))
		else
			bad "census: smoke-cells did not score $g.sh's real summary line '$rendered' (verdict=$v headline=$h metrics=$m)"
		fi
	fi
}
# #18583: the RG-move soak's summary carries ", <k> cost"; smoke-cells records
# it as cells_cost (master-relative judging needs the number), and a COST
# never turns a 0-failed row into a FAIL. Strict mode prints COST as failed.
printf 'rg-move-soak: 4 passed, 0 failed, 2 cost (0 void)\n' >"$LOG"
if [[ "$(adapt_field smoke-cells 0 1)" == "PASS" && "$(adapt_field smoke-cells 0 5)" == *"cells_cost=2"* ]]; then
	ok "#18583: smoke-cells records the soak's cost count (cells_cost=2) on a PASS row"
else
	bad "#18583: smoke-cells did not record cost: verdict=$(adapt_field smoke-cells 0 1) metrics=$(adapt_field smoke-cells 0 5)"
fi
printf 'rg-move-soak: 2 passed, 2 failed, 2 cost (0 void)\n' >"$LOG"
if [[ "$(adapt_field smoke-cells 1 1)" == "FAIL" ]]; then
	ok "#18583: a strict-mode soak line with failures scores FAIL"
else
	bad "#18583: strict-mode soak line scored $(adapt_field smoke-cells 1 1), want FAIL"
fi
# #18614: the crash smokes' clock record. A run whose ANY clock call took the
# XPF_FAILOVER_CLOCK_RESYNC=1 escape SET the node clocks: a would-be PASS is a
# VOID (not H1-H3 evidence) carrying clock_resync=1, even when a later call
# only measured. A clock VOID (no time source) turns a would-be PASS into a
# VOID with the CLOCK_VOID reason. A clock FAIL stays FAIL, with
# clock_converged=0 clock_void=0 telling it from a dataplane FAIL. A smoke
# without the precondition carries no clock field. The producer side (the
# library's real lines) is failover-clock-selftest.sh's.
clock_rows_ok=1
M_RESYNC='CLOCK_PRECONDITION: resync=1 converged=- verdict=PASS skew_s=+72.000 converge_s=- bound_s=5 budget_s=120 label=phase1'
M_OK='CLOCK_PRECONDITION: resync=0 converged=1 verdict=PASS skew_s=+0.100 converge_s=7.4 bound_s=5 budget_s=120 label=final'
M_FAIL='CLOCK_PRECONDITION: resync=0 converged=0 verdict=FAIL skew_s=+72.000 converge_s=- bound_s=5 budget_s=120 label=phase1'
M_VOID='CLOCK_PRECONDITION: resync=0 converged=0 verdict=VOID skew_s=+0.000 converge_s=- bound_s=5 budget_s=120 label=phase1'
V_LINE='CLOCK_VOID: phase1: clock precondition VOID: no time source (lab/NTP): the un-rebooted peer fw1 is not synchronised (Not synchronised)'
for adapter in smoke-cells ha-smoke; do
	printf '%s\n' "$M_RESYNC" "$M_OK" '  PASS  iperf3 throughput 9.0 Gbps' 'HA crash test: 7 passed, 0 failed' >"$LOG"
	[[ "$(adapt_field "$adapter" 0 1)" == VOID && "$(adapt_field "$adapter" 0 2)" == *"clock_resync=1"*"cannot satisfy H1-H3"* &&
		" $(adapt_field "$adapter" 0 5) " == *" clock_resync=1 "* ]] || { clock_rows_ok=0; echo "  $adapter resync: $(harness_adapt "$adapter" 0 "$LOG")"; }
	printf '%s\n' "$M_OK" '  PASS  iperf3 throughput 9.0 Gbps' 'HA crash test: 7 passed, 0 failed' >"$LOG"
	[[ "$(adapt_field "$adapter" 0 1)" == PASS && " $(adapt_field "$adapter" 0 5) " == *" clock_resync=0 clock_converged=1 clock_void=0 "* ]] ||
		{ clock_rows_ok=0; echo "  $adapter measured: $(harness_adapt "$adapter" 0 "$LOG")"; }
	printf '%s\n' "$M_OK" "$M_FAIL" '  FAIL  iperf3 throughput 9.0 Gbps' 'HA crash test: 6 passed, 1 failed' >"$LOG"
	[[ "$(adapt_field "$adapter" 1 1)" == FAIL && " $(adapt_field "$adapter" 1 5) " == *" clock_converged=0 clock_void=0 "* ]] ||
		{ clock_rows_ok=0; echo "  $adapter clock fail: $(harness_adapt "$adapter" 1 "$LOG")"; }
	printf '%s\n' "$M_VOID" "$V_LINE" '  PASS  iperf3 throughput 9.0 Gbps' 'HA crash test: 7 passed, 0 failed' >"$LOG"
	[[ "$(adapt_field "$adapter" 0 1)" == VOID && "$(adapt_field "$adapter" 0 2)" == *"clock precondition VOID: phase1: clock precondition VOID: no time source"* &&
		" $(adapt_field "$adapter" 0 5) " == *" clock_void=1 "* ]] || { clock_rows_ok=0; echo "  $adapter clock void: $(harness_adapt "$adapter" 0 "$LOG")"; }
	printf '%s\n' "$M_VOID" "$V_LINE" >"$LOG"
	[[ "$(adapt_field "$adapter" 77 1)" == VOID && "$(adapt_field "$adapter" 77 2)" == *"CLOCK_VOID: phase1: clock precondition VOID"* ]] ||
		{ clock_rows_ok=0; echo "  $adapter clock void, no summary: $(harness_adapt "$adapter" 77 "$LOG")"; }
	printf '%s\n' '  PASS  iperf3 throughput 9.0 Gbps' 'HA crash test: 7 passed, 0 failed' >"$LOG"
	[[ "$(adapt_field "$adapter" 0 1)" == PASS && "$(adapt_field "$adapter" 0 5)" != *clock_* ]] || clock_rows_ok=0
done
if ((clock_rows_ok)); then
	ok "#18614: ha-smoke and smoke-cells: a resynced or clock-VOID would-be PASS is VOID with its reason; clock_resync/clock_converged/clock_void ride the row; none without the precondition"
else
	bad "#18614: the clock record is wrong on an HA smoke row"
fi
# #18617: HARNESS_METRIC lines ride the row (the LAST value per key); keys the
# adapter computes itself and malformed values are refused; ha-smoke records
# the ", <k> cost" count as cells_cost too (test-failover's planned moves).
hm_ok=1
for adapter in smoke-cells ha-smoke; do
	printf '%s\n' 'HARNESS_METRIC: whole_run_zero_intervals=9' 'HARNESS_METRIC: whole_run_zero_intervals=12' \
		'HARNESS_METRIC: cells_passed=999' 'HARNESS_METRIC: clock_void=1' 'HARNESS_METRIC: Bad-Key=3' \
		'HARNESS_METRIC: worst_stall_s=abc' '  PASS  iperf3 throughput 9.0 Gbps' \
		'  Failover test: 7 passed, 0 failed, 2 cost' >"$LOG"
	m=" $(adapt_field "$adapter" 0 5) "
	[[ "$m" == *" whole_run_zero_intervals=12 "* && "$m" == *" cells_passed=7 "* && "$m" == *" cells_cost=2 "* &&
		"$m" != *"999"* && "$m" != *"clock_void"* && "$m" != *"Bad-Key"* && "$m" != *"worst_stall_s"* ]] ||
		{ hm_ok=0; echo "  $adapter: $m"; }
done
if ((hm_ok)); then
	ok "#18617: HARNESS_METRIC values ride the row (last wins), reserved keys and malformed values are refused, ha-smoke records cells_cost"
else
	bad "#18617: HARNESS_METRIC recording or ha-smoke cells_cost is wrong"
fi
# #19069: Group 8b copy-path fallback COST keeps the ha-smoke row PASS while
# recording both cells_cost and rg1_direct_tx_noframe_fb_delta for
# master-relative judging.
printf '%s\n' \
	'HARNESS_METRIC: rg1_direct_tx_noframe_fb_delta=956' \
	'  COST  RG1 Group 8b former-owner Direct TX no-frame fb delta 956 (cost limit 512; copy-path fallback, judged master-relative): Direct TX no-frame fb delta 956 exceeds limit 512' \
	'  PASS  iperf3 throughput 10.5 Gbps' \
	'  Failover test: 72 passed, 0 failed, 1 cost' >"$LOG"
g8b_verdict="$(adapt_field ha-smoke 0 1)"
g8b_metrics=" $(adapt_field ha-smoke 0 5) "
if [[ "$g8b_verdict" == "PASS" && "$g8b_metrics" == *" cells_cost=1 "* && "$g8b_metrics" == *" rg1_direct_tx_noframe_fb_delta=956 "* ]]; then
	ok "#19069: ha-smoke records Group 8b copy-path fallback COST as PASS with cells_cost=1 and rg1_direct_tx_noframe_fb_delta=956"
else
	bad "#19069: ha-smoke Group 8b COST row wrong: verdict=${g8b_verdict} metrics=${g8b_metrics}"
fi
printf 'Results: 7 passed, 0 failed, 2 skipped\n' >"$LOG"
if [[ "$(adapt_field smoke-cells 0 5)" == *"cells_skipped=2"* && "$(adapt_field smoke-cells 0 5)" != *"cells_cost"* ]]; then
	ok "#18583: the skipped slot still parses with no cost field (no shift)"
else
	bad "#18583: skipped/cost slots shifted: $(adapt_field smoke-cells 0 5)"
fi
for g in "${DECLARED_IPERF_SMOKES[@]}"; do score_gate "$g" ha-smoke; done
for g in "${DECLARED_CELLS_SMOKES[@]}"; do score_gate "$g" smoke-cells; done
if ((census_covered == census_total)); then
	ok "adapter census: own adapter covers all $census_total declared gates (6 ha-smoke + 9 smoke-cells)"
else
	bad "adapter census: covered $census_covered of $census_total declared gates"
fi

# 1b. The declared set must EQUAL the discovered set. A per-member check plus a
#     count is satisfied by a NEW gate nobody declared -- the extra member a
#     lower bound cannot see. Three globs: test-*.sh, *-failover.sh, and the
#     unprefixed wg-interop.sh gate.
discovered=$(
	for f in "$SCRIPT_DIR"/test-*.sh "$SCRIPT_DIR"/*-failover.sh "$SCRIPT_DIR"/wg-interop.sh; do
		[[ -f "$f" ]] || continue
		b=$(basename "$f" .sh)
		case "$b" in *-selftest | *-lib) continue ;; esac
		grep -qE 'echo "[^"]*passed, [^"]*failed[^"]*"' "$f" && printf '%s\n' "$b"
	done | sort -u
)
if [[ -z "$discovered" ]]; then
	bad "census: the gate globs discovered ZERO gates with a summary line — the globs or the pattern are wrong (empty sweep)"
else
	want=$(printf '%s\n' "${DECLARED_IPERF_SMOKES[@]}" "${DECLARED_CELLS_SMOKES[@]}" | sort)
	if [[ "$discovered" == "$want" ]]; then
		ok "adapter census: the discovered gate set EQUALS the declared set ($(wc -l <<<"$discovered") gates)"
	else
		bad "adapter census: discovered set != declared set
  only discovered: $(comm -23 <(printf '%s\n' "$discovered") <(printf '%s\n' "$want") | tr '\n' ' ')
  only declared:   $(comm -13 <(printf '%s\n' "$discovered") <(printf '%s\n' "$want") | tr '\n' ' ')"
	fi
fi

# 1c. Every one of the 8 HA smokes named by CLAUDE.md is inside the declared
#     set. The brief's "assert all eight are covered", asserted by name.
missing8=""
for g in test-failover test-ha-crash test-double-failover test-stress-failover \
	test-chained-crash test-active-active test-restart-connectivity test-private-rg; do
	case " ${DECLARED_IPERF_SMOKES[*]} ${DECLARED_CELLS_SMOKES[*]} " in *" $g "*) ;; *) missing8="$missing8 $g" ;; esac
done
if [[ -z "$missing8" ]]; then
	ok "adapter census: all 8 destructive HA smokes are declared"
else
	bad "adapter census: HA smokes not declared:$missing8"
fi

# 1f. The Makefile mapping must match the scripts: a gate calls either
#     iperf_throughput_verdict or iperf_throughput_json_verdict IFF ha-smoke.
map_bad=""
for g in "${DECLARED_IPERF_SMOKES[@]}" "${DECLARED_CELLS_SMOKES[@]}"; do
	# The unprefixed scripts run under test- gates (Makefile wraps
	# each source as --gate test-<script-name>).
	gate="$g"
	case "$g" in persistent-nat-failover | dhcp-lease-failover | wg-interop | member-shim-loss-failover) gate="test-$g" ;; esac
	mkline=$(grep -E -- "--gate $gate " "$SCRIPT_DIR/../../Makefile" | head -1)
	case "$mkline" in
	*"--adapter ha-smoke"*) mk_adapter="ha-smoke" ;;
	*"--adapter smoke-cells"*) mk_adapter="smoke-cells" ;;
	*) map_bad="$map_bad $g(no-makefile-wrap)"; continue ;;
	esac
	if grep -qE 'iperf_throughput_(json_)?verdict|ha_smoke_iperf_verdicts' "$SCRIPT_DIR/$g.sh"; then
		[[ "$mk_adapter" == "ha-smoke" ]] || map_bad="$map_bad $g(emits-iperf-but-wrapped-$mk_adapter)"
	else
		[[ "$mk_adapter" == "smoke-cells" ]] || map_bad="$map_bad $g(no-iperf-but-wrapped-$mk_adapter)"
	fi
done
if [[ -z "$map_bad" ]]; then
	ok "adapter census: Makefile --adapter matches iperf emission for all 15 smoke gates"
else
	bad "adapter census: Makefile/script adapter mismatch:$map_bad"
fi
# Pin the JSON call shape on test-failover and its three event-driven siblings;
# test-stress-failover remains the one legacy text-SUM sibling.
if grep -q 'iperf_throughput_json_verdict "$MIN_THROUGHPUT" "$avg_gbps"' "$SCRIPT_DIR/test-failover.sh"; then
	json_call_shape_ok=1
else
	json_call_shape_ok=0
fi
for sibling in test-double-failover test-chained-crash test-active-active; do
	grep -q 'ha_smoke_iperf_verdicts "$LOG" "$IPERF_DURATION" "$IPERF_STREAMS"' "$SCRIPT_DIR/$sibling.sh" \
		|| json_call_shape_ok=0
	grep -q 'failover_start_main_iperf "$IPERF_DURATION" "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS"' "$SCRIPT_DIR/$sibling.sh" \
		|| json_call_shape_ok=0
done
grep -q 'iperf_throughput_verdict "$MIN_THROUGHPUT" "$sum_line"' "$SCRIPT_DIR/test-stress-failover.sh" \
	|| json_call_shape_ok=0
if (( json_call_shape_ok )); then
	ok "adapter census: failover and three event-driven siblings use JSON; stress retains text verdict"
else
	bad "adapter census: JSON/text throughput verdict call shapes changed"
fi


# #10122 / #17302: EVERY `harness-result.sh run ... --cluster` gate in the
# Makefile attests inside ONE #1875 lock cell because harness-result.sh itself
# re-execs through with-cluster.sh when XPF_CLUSTER_LOCK_HELD does not name a
# live ancestor cell. The old #10122 check only grepped test-dhcp-lease-failover
# for a recipe-level outer wrapper while 19 other --cluster gates ran unlocked;
# this census verifies all 31 targets (32 invocations) uniformly, checks none
# injects XPF_CLUSTER_LOCK_HELD to bypass the lock, and confirms the five
# previously-duplicated non-CoS outer wrappers were deleted.
cluster_lock_census=$(python3 - "$SCRIPT_DIR/../../Makefile" <<'PY'
import re
import sys

def audit(text):
    target = None
    recipes = {}
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+):(?![=:])", line)
        if m:
            target = m.group(1)
            recipes.setdefault(target, [])
        elif line.startswith("\t") and target is not None:
            recipes[target].append(line)

    run_re = re.compile(r"(\S*harness-result\.sh)\s+run(?P<args>.*?)(?:\s)--\s", re.S)
    targets = []
    invocations = 0
    bad_paths = []
    bypass_targets = []
    redundant_outer = []
    deduped = {
        "test-wire-conntrack-lifecycle",
        "test-wire-routing-separation",
        "test-rolling-upgrade",
        "test-fbf-steering",
        "test-dhcp-lease-failover",
    }
    for t, lines in recipes.items():
        body = "\n".join(lines)
        t_inv = 0
        for m in run_re.finditer(body):
            args = m.group("args")
            if not re.search(r"(?:^|\s)--cluster(?:\s|$)", args):
                continue
            t_inv += 1
            if m.group(1) != "./test/incus/harness-result.sh":
                bad_paths.append(f"{t}:{m.group(1)}")
        if t_inv:
            targets.append(t)
            invocations += t_inv
            if "XPF_CLUSTER_LOCK_HELD" in body:
                bypass_targets.append(t)
            if t in deduped and "with-cluster.sh" in body:
                redundant_outer.append(t)
    return targets, invocations, bad_paths, bypass_targets, redundant_outer

text = open(sys.argv[1], encoding="utf-8").read()
targets, inv, bad_paths, bypass, redundant = audit(text)
required = {
    "test-failover",
    "test-connectivity",
    "test-dhcp-lease-failover",
    "test-cc-rollback-functional",
    "test-rolling-upgrade",
    "test-fbf-steering",
    "test-wire-conntrack-lifecycle",
    "test-wire-routing-separation",
}
missing_req = sorted(required - set(targets))
print(f"TARGETS={len(targets)}")
print(f"INVOCATIONS={inv}")
print(f"BAD_PATHS={','.join(bad_paths)}")
print(f"BYPASS={','.join(bypass)}")
print(f"REDUNDANT={','.join(redundant)}")
print(f"MISSING_REQ={','.join(missing_req)}")

# Control mutation: a recipe that injects XPF_CLUSTER_LOCK_HELD or keeps an
# outer with-cluster.sh on one of the five deduped targets must be caught.
mut_bypass = text.replace(
    "\tBPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \\\n\t\t--gate test-failover ",
    "\tXPF_CLUSTER_LOCK_HELD=fake:1 BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \\\n\t\t--gate test-failover ",
    1,
)
_, _, _, mut_b, _ = audit(mut_bypass)
mut_outer = text.replace(
    "\tBPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \\\n\t\t--gate test-dhcp-lease-failover ",
    "\t./test/incus/with-cluster.sh \"dup\" -- env BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \\\n\t\t--gate test-dhcp-lease-failover ",
    1,
)
_, _, _, _, mut_r = audit(mut_outer)
print(f"CTRL_BYPASS={','.join(mut_b)}")
print(f"CTRL_REDUNDANT={','.join(mut_r)}")
PY
)
c17302_targets=$(sed -n 's/^TARGETS=//p' <<<"$cluster_lock_census")
c17302_inv=$(sed -n 's/^INVOCATIONS=//p' <<<"$cluster_lock_census")
c17302_bad=$(sed -n 's/^BAD_PATHS=//p' <<<"$cluster_lock_census")
c17302_bypass=$(sed -n 's/^BYPASS=//p' <<<"$cluster_lock_census")
c17302_redundant=$(sed -n 's/^REDUNDANT=//p' <<<"$cluster_lock_census")
c17302_missing=$(sed -n 's/^MISSING_REQ=//p' <<<"$cluster_lock_census")
c17302_ctrl_bypass=$(sed -n 's/^CTRL_BYPASS=//p' <<<"$cluster_lock_census")
c17302_ctrl_redundant=$(sed -n 's/^CTRL_REDUNDANT=//p' <<<"$cluster_lock_census")
if [[ "$c17302_targets" == "31" && "$c17302_inv" == "32" &&
	-z "$c17302_bad" && -z "$c17302_bypass" && -z "$c17302_redundant" &&
	-z "$c17302_missing" && "$c17302_ctrl_bypass" == "test-failover" &&
	"$c17302_ctrl_redundant" == "test-dhcp-lease-failover" ]]; then
	ok "#17302: all $c17302_inv/--cluster Makefile invocations across $c17302_targets targets route through harness-result.sh's #1875 lock cell (controls verified)"
else
	bad "#17302: Makefile --cluster lock census failed: targets=$c17302_targets inv=$c17302_inv bad='${c17302_bad:-none}' bypass='${c17302_bypass:-none}' redundant='${c17302_redundant:-none}' missing='${c17302_missing:-none}' ctrl_bypass='$c17302_ctrl_bypass' ctrl_redundant='$c17302_ctrl_redundant'"
fi

# 1d. The label prefix must NOT be part of the match. Same numeric tail, every
#     real prefix, plus one nobody has written yet. Both adapters: the summary
#     parse is shared, and the property belongs to it.
prefix_ok=1
for adapter in ha-smoke smoke-cells; do
	for prefix in "  Failover test:" "  HA crash test:" "  Results:" "  Stress failover:" \
		"  Restart connectivity:" "  A prefix nobody has written yet:"; do
		if [[ "$adapter" == "ha-smoke" ]]; then
			printf '%s\n%s 3 passed, 0 failed\n' "$IPERF_FIXTURE_LINE" "$prefix" >"$LOG"
		else
			printf '%s 3 passed, 0 failed\n' "$prefix" >"$LOG"
		fi
		[[ "$(adapt_field "$adapter" 0 1)" == "PASS" ]] || prefix_ok=0
	done
done
((prefix_ok)) && ok "both smoke adapters match the numeric tail, not the label prefix" ||
	bad "a smoke adapter is prefix-sensitive — it would silently cover a subset of the gates"

# 1e. The trailing ", <n> skipped" must not defeat the match (test-connectivity).
printf '%s\n  Results: 7 passed, 0 failed, 2 skipped\n' "$IPERF_FIXTURE_LINE" >"$LOG"
expect_field "ha-smoke tolerates a trailing skipped count (not anchored at EOL)" ha-smoke 0 1 PASS
printf '  Results: 7 passed, 0 failed, 2 skipped\n' >"$LOG"
expect_field "smoke-cells tolerates a trailing skipped count (not anchored at EOL)" smoke-cells 0 1 PASS
expect_field "smoke-cells records the skipped count as an invariant" smoke-cells 0 5 \
	"cells_passed=7 cells_failed=0 cells_skipped=2"

# ── 2. ha-smoke: the three states ────────────────────────────────────
printf '  PASS  iperf3 throughput: 23.1 Gbps (>= 23 Gbps)\n  Failover test: 21 passed, 0 failed\n' >"$LOG"
expect_field "ha-smoke green -> PASS" ha-smoke 0 1 PASS
expect_field "ha-smoke green headline is the continuous metric" ha-smoke 0 3 throughput_gbps
expect_field "ha-smoke green carries cell counts as invariants" ha-smoke 0 5 \
	"cells_passed=21 cells_failed=0 throughput_gbps=23.1"

printf '  Failover test: 19 passed, 2 failed\n' >"$LOG"
expect_field "ha-smoke with failed cells -> FAIL" ha-smoke 1 1 FAIL
expect_field "ha-smoke FAIL without a figure keeps the cells headline (diagnostic-only)" ha-smoke 1 3 cells_passed
printf '  FAIL  iperf3 throughput too low: 12.0 Gbps (expected >= 23 Gbps)\n  Failover test: 19 passed, 2 failed\n' >"$LOG"
expect_field "ha-smoke FAIL with a figure keeps the throughput headline" ha-smoke 1 3 throughput_gbps

# The VOID that pays for itself: a smoke that died at `set -e` before its
# summary is indistinguishable from a clean run to anything reading only the
# tail.
printf 'FATAL: first cause (superseded)\nFATAL: DHCP_CLIENT failed: owner=lab-harness\n' >"$LOG"
expect_field "ha-smoke with NO summary line -> VOID" ha-smoke 2 1 VOID
if [[ "$(adapt_field ha-smoke 2 2)" == *"FATAL: DHCP_CLIENT failed: owner=lab-harness"* ]]; then
	ok "ha-smoke VOID carries the last FATAL abort cause and owner"
else
	bad "ha-smoke VOID reason does not carry the last FATAL abort cause: $(adapt_field ha-smoke 2 2)"
fi

# A fatal line is evidence from the smoke, not a replacement for the summary.
# Ensure a tab in the cause cannot corrupt the adapter's five-field envelope.
printf 'FATAL: fixture\towner=lab-harness\n' >"$LOG"
if [[ "$(adapt_field ha-smoke 2 2)" == *"FATAL: fixture owner=lab-harness"* ]]; then
	ok "ha-smoke VOID flattens tabs in the abort cause"
else
	bad "ha-smoke VOID leaked a tab into its reason: $(adapt_field ha-smoke 2 2)"
fi

# A structured marker is the primary cause; the legacy FATAL suffix remains
# only for older logs that have no marker.
printf 'ABORT_CAUSE=gate: fixture-failed\nFATAL: cleanup: owner=lab-harness\n' >"$LOG"
if [[ "$(adapt_field ha-smoke 2 2)" == *"ABORT_CAUSE=gate: fixture-failed"* ]]; then
	ok "ha-smoke VOID carries the structured abort marker"
else
	bad "ha-smoke VOID omitted the structured abort marker: $(adapt_field ha-smoke 2 2)"
fi

printf '  Results: 0 passed, 0 failed\n' >"$LOG"
expect_field "ha-smoke with 0 passed and 0 failed -> VOID (ran no assertions)" ha-smoke 0 1 VOID

printf '  Failover test: 21 passed, 0 failed\n' >"$LOG"
expect_field "ha-smoke summary says 0 failed but rc!=0 -> VOID (they disagree)" ha-smoke 1 1 VOID

# The all-run taint path exits rc=2 after teardown. Its summary must be emitted
# BEFORE that exit so the smoke-cells adapter can classify the tainted run as
# VOID instead of a missing-result refusal. Pin the REAL harness source, not a
# synthetic log that would stay green if the summary call were deleted.
WG_SOURCE="$SCRIPT_DIR/wg-interop.sh"
WG_TAINT_LINE=$(grep -nF 'if [ "${TAINTS}" -gt 0 ]; then' "$WG_SOURCE" |
	awk -F: 'NR == 1 { print $1 }')
if [[ -z "$WG_TAINT_LINE" ]]; then
	bad "wg-interop taint source pin: TAINTS>0 block is missing"
else
	ok "wg-interop taint source pin: TAINTS>0 block exists"
	WG_SUMMARY_LINE=$(awk -v start="$WG_TAINT_LINE" '
		NR > start && NR <= start + 8 &&
		$0 ~ /^[[:space:]]+summary[[:space:]]*$/ { print NR; exit }
	' "$WG_SOURCE")
	WG_EXIT_LINE=$(awk -v start="$WG_TAINT_LINE" '
		NR > start && NR <= start + 8 &&
		$0 ~ /^[[:space:]]+exit 2[[:space:]]*$/ { print NR; exit }
	' "$WG_SOURCE")
	if [[ -n "$WG_SUMMARY_LINE" && -n "$WG_EXIT_LINE" &&
		"$WG_SUMMARY_LINE" -lt "$WG_EXIT_LINE" ]]; then
		ok "wg-interop taint source pin: summary precedes exit 2"
	else
		bad "wg-interop taint source pin: summary must precede exit 2"
	fi
fi
# P5's oversized xpf->peer echo reply can be lost as an outer fragment. Pin
# the real source oracle: the ping is deliberately non-fatal, while the peer
# capture is mandatory before the phase can pass.
if grep -Fq 'p5-fw0-oversize.txt" || true' "$WG_SOURCE"; then
	ok "wg-interop P5 source pin: oversized fw0 ping is non-fatal"
else
	bad "wg-interop P5 source pin: oversized fw0 ping must be non-fatal"
fi
if grep -Fq 'fail "P5: xpf->peer inner-fragmentation case failed"' "$WG_SOURCE"; then
	bad "wg-interop P5 source pin: stale round-trip failure oracle remains"
else
	ok "wg-interop P5 source pin: stale round-trip failure oracle is absent"
fi
if grep -Fq "'ip and src host \${WG_INNER4_XPF} and dst host \${WG_INNER4_PEER} and (ip[6:2] & 0x3fff != 0)'" "$WG_SOURCE"; then
	ok "wg-interop P5 source pin: peer filter is inner-address and fragment specific"
else
	bad "wg-interop P5 source pin: peer filter must include inner addresses and fragment mask"
fi
if grep -Fq 'p5_complete_fragment_sets()' "$WG_SOURCE" &&
	grep -Fq 'tcpdump -l -U -nn -vv -ni any' "$WG_SOURCE" &&
	grep -Fq 'if (current_id != "" && current_offset == 0)' "$WG_SOURCE" &&
	grep -Fq 'first_fragments[current_id] = 1' "$WG_SOURCE" &&
	grep -Fq 'later_fragments[current_id] = 1' "$WG_SOURCE" &&
	grep -Fq 'if (later_fragments[id]) complete++' "$WG_SOURCE" &&
	grep -Fq 'complete_fragment_sets=$(p5_complete_fragment_sets "${EVID}/p5-xpf-peer.txt")' "$WG_SOURCE" &&
	grep -Fq '"${complete_fragment_sets}" -lt 5' "$WG_SOURCE"; then
	ok "wg-interop P5 source pin: complete fragment IDs are correlated with a floor"
else
	bad "wg-interop P5 source pin: correlated complete-fragment oracle is missing"
fi
P5_FRAGMENT_FIXTURE=$(mktemp)
cat >"$P5_FRAGMENT_FIXTURE" <<'EOF'
IP (id 100, offset 0, flags [MF], proto ICMP (1), length 1500)
    10.78.0.1 > 10.78.0.2: ICMP echo request, id 1, seq 1, length 1480
IP (id 100, offset 185, flags [none], proto ICMP (1), length 100)
    10.78.0.1 > 10.78.0.2: ip-proto-1
IP (id 101, offset 0, flags [MF], proto ICMP (1), length 1500)
    10.78.0.1 > 10.78.0.2: ICMP echo request, id 2, seq 2, length 1480
IP (id 101, offset 185, flags [none], proto ICMP (1), length 100)
    10.78.0.1 > 10.78.0.2: ip-proto-1
IP (id 102, offset 0, flags [MF], proto ICMP (1), length 1500)
    10.78.0.1 > 10.78.0.2: ICMP echo request, id 3, seq 3, length 1480
IP (id 102, offset 185, flags [none], proto ICMP (1), length 100)
    10.78.0.1 > 10.78.0.2: ip-proto-1
IP (id 103, offset 0, flags [MF], proto ICMP (1), length 1500)
    10.78.0.1 > 10.78.0.2: ICMP echo request, id 4, seq 4, length 1480
IP (id 103, offset 185, flags [none], proto ICMP (1), length 100)
    10.78.0.1 > 10.78.0.2: ip-proto-1
IP (id 104, offset 0, flags [MF], proto ICMP (1), length 1500)
    10.78.0.1 > 10.78.0.2: ICMP echo request, id 5, seq 5, length 1480
IP (id 104, offset 185, flags [none], proto ICMP (1), length 100)
    10.78.0.1 > 10.78.0.2: ip-proto-1
EOF
if [[ "$("$WG_SOURCE" p5-parse "$P5_FRAGMENT_FIXTURE")" == "5" ]]; then
	ok "wg-interop P5 parser fixture: five matching IDs are complete sets"
else
	bad "wg-interop P5 parser fixture: five matching IDs were not counted"
fi
cat >"$P5_FRAGMENT_FIXTURE" <<'EOF'
IP id 200, offset 0, flags [none], proto ICMP: ICMP echo request
IP id 201, offset 0, flags [none], proto ICMP: ICMP echo request
IP id 202, offset 0, flags [none], proto ICMP: ICMP echo request
IP id 203, offset 0, flags [none], proto ICMP: ICMP echo request
IP id 204, offset 0, flags [none], proto ICMP: ICMP echo request
IP id 300, offset 185, flags [none], proto ICMP: ip-proto-1
IP id 301, offset 185, flags [none], proto ICMP: ip-proto-1
IP id 302, offset 185, flags [none], proto ICMP: ip-proto-1
IP id 303, offset 185, flags [none], proto ICMP: ip-proto-1
IP id 304, offset 185, flags [none], proto ICMP: ip-proto-1
EOF
if [[ "$("$WG_SOURCE" p5-parse "$P5_FRAGMENT_FIXTURE")" == "0" ]]; then
	ok "wg-interop P5 parser fixture: mismatched IDs cannot fake five sets"
else
	bad "wg-interop P5 parser fixture: mismatched IDs were counted as complete"
fi
rm -f "$P5_FRAGMENT_FIXTURE"
WG_P5_REQUEST_LINE=$(grep -nF 'incomplete xpf->peer fragment sets at peer' "$WG_SOURCE" |
	awk -F: 'NR == 1 { print $1 }')
WG_P5_PASS_LINE=$(grep -nF 'pass "P5 >MTU bounded' "$WG_SOURCE" |
	awk -F: 'NR == 1 { print $1 }')
if [[ -n "$WG_P5_REQUEST_LINE" && -n "$WG_P5_PASS_LINE" &&
	"$WG_P5_REQUEST_LINE" -lt "$WG_P5_PASS_LINE" ]]; then
	ok "wg-interop P5 source pin: complete fragment assertion precedes PASS"
else
	bad "wg-interop P5 source pin: complete fragment assertion must precede PASS"
fi


printf '  Results: 21 passed, 0 failed\nFATAL: cleanup failed: owner=lab-harness\n' >"$LOG"
if [[ "$(adapt_field ha-smoke 1 2)" == *"FATAL: cleanup failed: owner=lab-harness"* ]]; then
	ok "ha-smoke rc mismatch VOID carries a cleanup FATAL cause and owner"
else
	bad "ha-smoke rc mismatch VOID omitted cleanup cause: $(adapt_field ha-smoke 1 2)"
fi
printf '  Results: 21 passed, 0 failed\nFATAL: cleanup failed: owner=lab-harness\n' >"$LOG"
if [[ "$(adapt_field smoke-cells 1 2)" == *"FATAL: cleanup failed: owner=lab-harness"* ]]; then
	ok "smoke-cells rc mismatch VOID carries a cleanup FATAL cause and owner"
else
	bad "smoke-cells rc mismatch VOID omitted cleanup cause: $(adapt_field smoke-cells 1 2)"
fi


# A LAST-match, so an intermediate tally cannot be read as the result. Both
# adapters: the summary parse is shared.
printf '  interim: 1 passed, 5 failed\n  Failover test: 21 passed, 0 failed\n' >"$LOG"
expect_field "smoke-cells reads the LAST summary, not an interim tally" smoke-cells 0 1 PASS
printf '%s\n  interim: 1 passed, 5 failed\n  Failover test: 21 passed, 0 failed\n' "$IPERF_FIXTURE_LINE" >"$LOG"
expect_field "ha-smoke reads the LAST summary, not an interim tally" ha-smoke 0 1 PASS

# ── 2b. #9922 F-155: the anchored iperf extraction ─────────────────────
# Floor/threshold prose used to become a banded measurement: "iperf3
# throughput floor 5 Gbps" anywhere in the log recorded throughput_gbps=5
# on a PASS row. Gbps now comes ONLY from a pass()/fail() cell line.
printf 'applying iperf3 throughput floor 5 Gbps for this lane\n  Failover test: 14 passed, 0 failed\n' >"$LOG"
expect_field "ha-smoke: bare FLOOR prose is not a measurement -> VOID" ha-smoke 0 1 VOID
printf '  PASS  iperf3 data transfer completed (2.5 Gbps) — control socket disrupted during failover\n  Failover test: 13 passed, 0 failed\n' >"$LOG"
expect_field "ha-smoke: data-transfer prose is not a throughput cell -> VOID" ha-smoke 0 1 VOID
expect_field "smoke-cells: the same log is a cells PASS (prose ignored)" smoke-cells 0 1 PASS
expect_field "smoke-cells: headline stays cells_passed under iperf-looking prose" smoke-cells 0 3 cells_passed
# LAST anchored cell wins; the figure is the FIRST <n> Gbps on that line.
printf '  PASS  iperf3 throughput: 9.9 Gbps (>= 5 Gbps)\n  PASS  iperf3 throughput: 23.1 Gbps (>= 5 Gbps)\n  Failover test: 21 passed, 0 failed\n' >"$LOG"
expect_field "ha-smoke reads the LAST throughput cell, not the first" ha-smoke 0 5 \
	"cells_passed=21 cells_failed=0 throughput_gbps=23.1"
# A FAIL cell without a figure (no measurement) keeps the cells headline.
printf '  FAIL  iperf3 throughput: no [SUM] sender line in the iperf3 log\n  Failover test: 20 passed, 1 failed\n' >"$LOG"
expect_field "ha-smoke: unmeasured FAIL keeps the cells headline" ha-smoke 1 3 cells_passed
# smoke-cells headline constancy even when a canonical cell line IS present
# (a mis-wrapped iperf log must not silently switch headline families).
printf '%s\n  HA crash test: 7 passed, 0 failed\n' "$IPERF_FIXTURE_LINE" >"$LOG"
expect_field "smoke-cells ignores even a canonical throughput cell line" smoke-cells 0 3 cells_passed
expect_field "smoke-cells carries no throughput metric" smoke-cells 0 5 "cells_passed=7 cells_failed=0"

# ── 3. iperf-throughput: recovering the void state the source lacks ──
#
# iperf-throughput-lib.sh has PASS/FAIL only. "no measurement at all" is
# emitted as a FAIL there, and mapping it straight through would file a
# non-measurement as a regression.
printf 'FAIL iperf3 throughput: no [SUM] sender line in the iperf3 log — the run produced no measurement at all\n' >"$LOG"
expect_field "iperf FAIL 'no measurement at all' -> VOID, not FAIL" iperf-throughput 1 1 VOID
printf "FAIL iperf3 throughput unparseable — no '<rate> <K|M|G>bits/sec' pair in the [SUM] sender line: x\n" >"$LOG"
expect_field "iperf FAIL 'unparseable' -> VOID, not FAIL" iperf-throughput 1 1 VOID
printf 'FAIL iperf3 throughput too low: 12.0 Gbps (expected >= 23 Gbps) — [SUM] line: x\n' >"$LOG"
expect_field "iperf FAIL 'too low' -> FAIL (a real measured regression)" iperf-throughput 1 1 FAIL
expect_field "iperf FAIL 'too low' records the measured rate" iperf-throughput 1 5 "throughput_gbps=12.0"
printf 'PASS iperf3 throughput: 23.1 Gbps (>= 23 Gbps)\n' >"$LOG"
expect_field "iperf PASS -> PASS" iperf-throughput 0 1 PASS
expect_field "iperf PASS with rc=3 -> VOID (#20580)" iperf-throughput 3 1 VOID
expect_field "iperf PASS rc=3 VOID reason names rc (#20580)" iperf-throughput 3 2 "iperf-throughput reported PASS but the harness exited rc=3 — the summary and exit status disagree"
printf 'nothing here\n' >"$LOG"
expect_field "iperf with no verdict line -> VOID" iperf-throughput 1 1 VOID

# ── 4. newflow-ceiling: VALID/INVALID/INCONCLUSIVE ───────────────────
#
# exit 1 from this analyzer means "did not measure". Mapping it as a FAIL --
# which is what exit 1 means in mouse_latency_aggregate.py -- is the exact
# confusion the table exists to prevent.
printf '{"verdict":"VALID","reasons":[],"new_flows_per_sec":48000.0,"accept_ratio":0.98,"culprits":[],"elapsed_s":30.0,"active_workers":6}\n' >"$LOG"
expect_field "newflow VALID -> PASS" newflow-ceiling 0 1 PASS
expect_field "newflow VALID headline is the rate" newflow-ceiling 0 3 new_flows_per_sec
# #9922 F-160: VALID from a failed process is a summary the exit status
# contradicts — VOID (ha-smoke policy), never a PASS for a failed teardown.
expect_field "newflow VALID with rc=1 -> VOID, NOT PASS" newflow-ceiling 1 1 VOID
expect_field "newflow VALID rc=1 VOID reason names rc" newflow-ceiling 1 2 "analyzer reported VALID but the harness exited rc=1 — the document and the exit status disagree"
printf '{"verdict":"INVALID","reasons":["zero pool allocations in the window"],"new_flows_per_sec":0.0}\n' >"$LOG"
expect_field "newflow INVALID (exit 1) -> VOID, NOT FAIL" newflow-ceiling 1 1 VOID
printf '{"verdict":"INCONCLUSIVE","reasons":["too few RX queues"],"new_flows_per_sec":9000.0}\n' >"$LOG"
expect_field "newflow INCONCLUSIVE (exit 2) -> VOID" newflow-ceiling 2 1 VOID
printf 'traceback: the analyzer crashed\n' >"$LOG"
expect_field "newflow with no JSON document -> VOID" newflow-ceiling 1 1 VOID
printf '{"verdict":"VALID","reasons":[],"culprits":[]}\n' >"$LOG"
expect_field "newflow VALID without the headline metric -> VOID" newflow-ceiling 0 1 VOID

# ── 5. mouse-latency: the one tool whose exit 1 IS a regression ──────
printf '**Verdict:** FAIL\n  ratio = 3.40 (p99_us loaded 340 us / idle 100 us); threshold <= 2.0\n' >"$LOG"
expect_field "mouse FAIL (exit 1) -> FAIL, NOT VOID" mouse-latency 1 1 FAIL
expect_field "mouse headline is the ratio, lower-better" mouse-latency 1 4 lower-better
printf '**Verdict:** PASS\n  ratio = 1.20 (p99_us loaded 120 us / idle 100 us); threshold <= 2.0\n' >"$LOG"
expect_field "mouse PASS -> PASS" mouse-latency 0 1 PASS
expect_field "mouse PASS with rc=3 -> VOID (#20580)" mouse-latency 3 1 VOID
expect_field "mouse PASS rc=3 VOID reason names rc (#20580)" mouse-latency 3 2 "aggregate reported PASS but the harness exited rc=3 — the report and exit status disagree"
printf '**Verdict:** INSUFFICIENT-DATA\n  reason: 3 of 5 reps voided\n' >"$LOG"
expect_field "mouse INSUFFICIENT-DATA -> VOID" mouse-latency 2 1 VOID
printf 'the aggregator crashed\n' >"$LOG"
expect_field "mouse with no verdict line -> VOID" mouse-latency 1 1 VOID

# ── 6. selftest runner ───────────────────────────────────────────────
printf '  passed=41  skipped=3  failed=0\n' >"$LOG"
expect_field "selftest all-green -> PASS" selftest 0 1 PASS
expect_field "selftest all-green with rc=3 -> VOID (#20580)" selftest 3 1 VOID
expect_field "selftest all-green rc=3 VOID reason names rc (#20580)" selftest 3 2 "runner summary reported 41 passed, 0 failed but exited rc=3 — the summary and exit status disagree"
printf '  passed=39  skipped=3  failed=2\n' >"$LOG"
expect_field "selftest with failed legs -> FAIL" selftest 1 1 FAIL
printf '  passed=0  skipped=0  failed=0\n' >"$LOG"
expect_field "selftest that swept an empty set -> VOID" selftest 0 1 VOID
printf 'the runner died\n' >"$LOG"
expect_field "selftest with no summary -> VOID" selftest 1 1 VOID

# ── 7. An unknown adapter is REFUSED, never defaulted ────────────────
printf 'x\n' >"$LOG"
if harness_adapt not-a-real-adapter 0 "$LOG" >/dev/null 2>&1; then
	bad "an unknown adapter was accepted — a defaulted mapping is how a tool's vocabulary gets guessed"
else
	ok "an unknown adapter is refused (rc 2), never defaulted"
fi
if harness_adapt ha-smoke 0 "$WORK/does-not-exist.log" >/dev/null 2>&1; then
	bad "a missing log was accepted"
else
	ok "a missing log is refused, not treated as an empty (clean) run"
fi

# ── 8. exe_check: four values, because "could not check" is not "fine" ─
check() {
	local got
	got=$(harness_exe_check "$1" "$2" "$3")
	if [[ "$got" == "$4" ]]; then ok "exe_check($1,$2,$3) = $4"; else bad "exe_check($1,$2,$3): want $4 got $got"; fi
}
check aaa aaa cluster MATCH
check aaa bbb cluster MISMATCH
check aaa "" cluster UNAVAILABLE
check "" aaa cluster UNAVAILABLE
check "" "" cluster UNAVAILABLE
check "" "" hermetic NOT-APPLICABLE
check aaa bbb hermetic NOT-APPLICABLE

# ── 8b. build_git_sha: the dirty flag must be able to be OFF ─────────
#
# A throwaway git repo, because the property cannot be observed in this
# worktree: the row being written is itself what makes the tree differ, so a
# naive dirtiness test is permanently ON and the flag stops distinguishing
# anything.
if command -v git >/dev/null 2>&1; then
	REPO="$WORK/fakerepo"
	mkdir -p "$REPO/test/results"
	(
		cd "$REPO" || exit 1
		git init -q . 2>/dev/null
		git config user.email t@t && git config user.name t
		echo hello >src.txt
		git add -A && git commit -qm init
	) >/dev/null 2>&1
	if [ -d "$REPO/.git" ]; then
		clean_sha=$(harness_build_git_sha "$REPO")
		[[ "$clean_sha" != *-dirty ]] &&
			ok "build_git_sha: a pristine tree gets NO -dirty suffix" ||
			bad "build_git_sha: a pristine tree was marked dirty ($clean_sha)"

		mkdir -p "$REPO/test/results/ledger.d"
		printf '{"row":1}\n' >"$REPO/test/results/ledger.d/deadbeef.json"
		with_ledger=$(harness_build_git_sha "$REPO")
		if [[ "$with_ledger" != *-dirty ]]; then
			ok "build_git_sha: the ledger's own new row does NOT make the tree dirty"
		else
			bad "build_git_sha: writing the ledger marked the tree dirty ($with_ledger) — the flag would be permanently ON"
		fi

		# The positive control: a REAL uncommitted change must still set it.
		# Without this cell the fix above is satisfied by never setting the
		# flag at all, which is the same information loss in the other
		# direction.
		echo changed >>"$REPO/src.txt"
		really_dirty=$(harness_build_git_sha "$REPO")
		[[ "$really_dirty" == *-dirty ]] &&
			ok "build_git_sha: a genuine uncommitted change DOES set -dirty" ||
			bad "build_git_sha: a genuine uncommitted change was not marked dirty ($really_dirty)"
	else
		echo "  (skipped build_git_sha cells: git init failed in the sandbox)"
	fi
else
	echo "  (skipped build_git_sha cells: git not installed)"
fi

# ── 9. The emitter's refusals ────────────────────────────────────────
emit_base=(--ledger "$LEDGER" --build-git-sha abc123 --exe-check NOT-APPLICABLE)
refuses() {
	local label="$1"
	shift
	if harness_result_emit "${emit_base[@]}" "$@" >/dev/null 2>&1; then
		bad "emitter ACCEPTED what it must refuse: $label"
	else
		ok "emitter refuses: $label"
	fi
}
accepts() {
	local label="$1"
	shift
	if harness_result_emit "${emit_base[@]}" "$@" >/dev/null 2>&1; then
		ok "emitter accepts: $label"
	else
		bad "emitter REFUSED a valid row: $label"
	fi
}

good=(--gate g --env e --verdict PASS --headline-metric m --headline-direction higher-better --metrics "m=1 n=2")
# The positive control first. A validator that refuses everything satisfies
# every refusal cell below while being useless.
accepts "a well-formed PASS row" "${good[@]}"
accepts "a well-formed VOID row" --gate g --env e --verdict VOID --void-reason "helper restarted"
refuses "a verdict outside PASS/FAIL/VOID" --gate g --env e --verdict MAYBE
refuses "a VOID with an empty reason" --gate g --env e --verdict VOID
refuses "a PASS carrying a void reason" --gate g --env e --verdict PASS --void-reason x \
	--headline-metric m --headline-direction higher-better --metrics "m=1"
refuses "a PASS with an empty metrics map" --gate g --env e --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics ""
refuses "a headline metric absent from the row's own metrics" --gate g --env e --verdict PASS \
	--headline-metric zz --headline-direction higher-better --metrics "m=1"
refuses "a non-numeric metric value" --gate g --env e --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics "m=fast"
refuses "an unknown headline direction" --gate g --env e --verdict PASS \
	--headline-metric m --headline-direction sideways --metrics "m=1"
refuses "an empty gate name" --gate "" --env e --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics "m=1"
refuses "an empty env" --gate g --env "" --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics "m=1"
refuses "an env that is a flag token (#16288)" --gate g --env --cluster --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics "m=1"
if harness_result_emit --ledger "$LEDGER" --build-git-sha abc --exe-check MISMATCH \
	--gate g --env e --verdict PASS --headline-metric m --headline-direction higher-better \
	--metrics "m=1" >/dev/null 2>&1; then
	bad "emitter accepted a PASS with exe_check=MISMATCH — a measurement of an unnameable binary"
else
	ok "emitter refuses a PASS/FAIL with exe_check MISMATCH (#2176)"
fi
if harness_result_emit --ledger "$LEDGER" --build-git-sha abc --exe-check UNAVAILABLE \
	--gate g --env e --verdict FAIL --headline-metric m --headline-direction higher-better \
	--metrics "m=1" >/dev/null 2>&1; then
	bad "emitter accepted a FAIL with exe_check=UNAVAILABLE"
else
	ok "emitter refuses a FAIL with exe_check UNAVAILABLE"
fi
refuses "an unknown exe_check value" --gate g --env e --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics "m=1" --exe-check PROBABLY

# Exactly the two accepted rows landed: a refused row must write NOTHING.
# Counting SHARDS, not lines: under one file per run (#8346) a row is a file.
ledger_rows() { find "$LEDGER" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l; }
n=$(ledger_rows)
if [[ "$n" == "2" ]]; then
	ok "a refused row writes NOTHING (ledger has exactly the 2 accepted rows)"
else
	bad "ledger has $n rows, expected exactly 2 — a refused row was written anyway"
fi

# #16288: the run path must refuse the same flag-token env, and must refuse
# it BEFORE the gate runs — an empty Makefile expansion once made
# `--env --cluster ...` record env="--cluster" silently.
# Hermetic even if that guard regresses: stub `incus` (the cluster-mode
# attestation transport, via deploy_running_xpfd_sha256) BEFORE the run, so
# a regressed guard reaches this recording stub — never the real Incus
# binary / shared cluster. Same function-shadowing mechanism as §10 below.
rm -rf "$LEDGER"
ran_marker="$WORK/ran-flag-env.marker"
incus_marker="$WORK/incus-flag-env.marker"
rm -f "$ran_marker" "$incus_marker"
incus() { touch "$incus_marker"; return 1; }
printf '#!/usr/bin/env bash\ntouch %q\necho "2 passed, 0 failed"\n' "$ran_marker" >"$WORK/fake-flag-env.sh"
chmod +x "$WORK/fake-flag-env.sh"
if harness_result_run --ledger "$LEDGER" --cluster --env --cluster \
	--gate fake-flag-env --adapter smoke-cells -- "$WORK/fake-flag-env.sh" >/dev/null 2>&1; then
	bad "run wrapper ACCEPTED --env --cluster (flag token) instead of refusing it (#16288)"
elif [[ -e "$ran_marker" ]]; then
	bad "run wrapper refused flag-token env only AFTER running the gate (#16288)"
elif [[ -e "$incus_marker" ]]; then
	bad "run wrapper reached the (stubbed) Incus transport for a flag-token env (#16288)"
elif [[ "$(ledger_rows)" != "0" ]]; then
	bad "run wrapper wrote a row for a flag-token env (#16288)"
else
	ok "run wrapper refuses --env --cluster before running the gate or Incus, writes nothing (#16288)"
fi
# #16288: Makefile must compute HARNESS_ENV from the FINAL CLUSTER_ENV for
# every origin. The recipes are the ground truth (a make -pn database line
# would pass vacuously if the recipes stopped using $(HARNESS_ENV)).
# CLUSTER_ENV cases use TRUE make command-line form (`make CLUSTER_ENV=...`,
# origin `command line` — the issue's tcp/udp workflow), not an environment
# assignment prefix to make (origin `environment`), which would not exercise
# the reported path. Only BPFRX_CLUSTER_ENV is passed via the environment,
# which is its real origin.
repo_root="$(cd "$SCRIPT_DIR/../.." && pwd)"
_assert_harness_env() {
	local label="$1" expect="$2" recipe="$3" env_token
	case "$recipe" in
	*--env\ "$expect"\ --cluster*) ok "#16288: Makefile $label records --env $expect" ;;
	*)
		env_token=$(printf '%s' "$recipe" | sed -n 's/.*--env \([^ ]*\).*/\1/p' | head -1)
		bad "#16288: Makefile $label records --env '${env_token:-<none>}' want '$expect'"
		;;
	esac
}
check_harness_env() {
	local label="$1" expect="$2"
	shift 2
	local recipe
	recipe=$(env -u CLUSTER_ENV -u BPFRX_CLUSTER_ENV -u HARNESS_ENV \
		make --no-print-directory -C "$repo_root" -n "$@" test-failover 2>/dev/null)
	_assert_harness_env "$label" "$expect" "$recipe"
}
check_harness_env_from_env() {
	local label="$1" expect="$2"
	shift 2
	local recipe
	recipe=$(env -u CLUSTER_ENV -u BPFRX_CLUSTER_ENV -u HARNESS_ENV "$@" \
		make --no-print-directory -C "$repo_root" -n test-failover 2>/dev/null)
	_assert_harness_env "$label" "$expect" "$recipe"
}
check_harness_env "default" "loss-userspace-cluster"
check_harness_env "command-line CLUSTER_ENV (tcp)" "tcp-userspace-cluster" CLUSTER_ENV=test/incus/tcp-userspace-cluster.env
check_harness_env "command-line CLUSTER_ENV (udp)" "udp-userspace-cluster" CLUSTER_ENV=test/incus/udp-userspace-cluster.env
check_harness_env "command-line empty CLUSTER_ENV" "local-cluster" CLUSTER_ENV=
check_harness_env_from_env "environment BPFRX_CLUSTER_ENV" "custom-cluster" BPFRX_CLUSTER_ENV=test/incus/custom-cluster.env

# A row is always ONE physical line, even when the reason contains a newline.
rm -rf "$LEDGER"
shard=$(harness_result_emit "${emit_base[@]}" --gate g --env e --verdict VOID \
	--void-reason "$(printf 'line one\nline two')" 2>/dev/null)
n=$(ledger_rows)
if [[ "$n" == "1" ]] && [[ "$(wc -l <"$shard")" == "1" ]] &&
	python3 -c "import json,sys; json.loads(open(sys.argv[1]).read())" "$shard" 2>/dev/null; then
	ok "a multi-line void reason still serialises to ONE parseable JSON line"
else
	bad "a multi-line void reason broke the one-row-per-line invariant ($n shards)"
fi

# ── 9b. One file per run: two writes never touch one path (#8346) ────
rm -rf "$LEDGER"
s1=$(harness_result_emit "${emit_base[@]}" --gate g --env e --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics "m=1" 2>/dev/null)
s2=$(harness_result_emit "${emit_base[@]}" --gate g --env e --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics "m=2" 2>/dev/null)
if [[ -n "$s1" && -n "$s2" && "$s1" != "$s2" && "$(ledger_rows)" == "2" ]]; then
	ok "two runs write two DIFFERENT paths — the layout is conflict-free by construction"
else
	bad "two runs did not produce two distinct shards (s1=$s1 s2=$s2 count=$(ledger_rows))"
fi
# The filename IS the identity: it is what makes the paths distinct, and it is
# what run_ids_at_rev reads off a git tree WITHOUT parsing the file.
# Checked through the comparator's own lint_shard_names, so the self-test and
# the linter cannot disagree about what "the filename is the identity" means.
if python3 -c "
import sys
sys.path.insert(0, sys.argv[1])
import ledger_compare as lc
probs = lc.lint_shard_names(sys.argv[2])
sys.exit(1 if probs else 0)
" "$SCRIPT_DIR" "$LEDGER"; then
	ok "every shard's filename equals the run_id it contains"
else
	bad "shard filename != run_id — the tree-level run-id set would name a run the file does not describe"
fi
# ...and the control: a shard whose name and payload disagree must be REPORTED.
# Without it, a lint_shard_names that returns [] unconditionally passes above.
cp "$s1" "$LEDGER/nottheid.json"
if python3 -c "
import sys
sys.path.insert(0, sys.argv[1])
import ledger_compare as lc
sys.exit(1 if lc.lint_shard_names(sys.argv[2]) else 0)
" "$SCRIPT_DIR" "$LEDGER"; then
	bad "a shard renamed away from its run_id was NOT reported"
else
	ok "a shard renamed away from its run_id IS reported"
fi
rm -f "$LEDGER/nottheid.json"

# ── 10. The run wrapper ──────────────────────────────────────────────
mkfake() {
	cat >"$WORK/fake-gate.sh"
	chmod +x "$WORK/fake-gate.sh"
}
run_wrapper() {
	# Runs in a subshell so a `return` inside the lib cannot leak here, and so
	# the wrapper's own rc is observable.
	(harness_result_run --ledger "$LEDGER" --hermetic --env testenv "$@" >/dev/null 2>&1)
}
# Reads the SHARD DIRECTORY through the comparator's own loader, so the
# self-test cannot pass on a layout the comparator would reject.
last_row_field() { python3 -c "
import json,sys
sys.path.insert(0, sys.argv[3])
import ledger_compare as lc
rows=lc._sorted_rows([json.loads(l) for l in lc.load_ledger_text(sys.argv[1]).splitlines() if l.strip()])
print(rows[-1].get(sys.argv[2], '<missing>') if rows else '<no rows>')
" "$LEDGER" "$1" "$SCRIPT_DIR"; }

rm -rf "$LEDGER"
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  PASS  iperf3 throughput: 23.1 Gbps (>= 23 Gbps)"
echo "  Failover test: 21 passed, 0 failed"
FAKE
run_wrapper --gate fake-green --adapter ha-smoke -- "$WORK/fake-gate.sh"
rc=$?
[[ "$rc" == "0" ]] && ok "run wrapper: a green gate exits 0" || bad "run wrapper: green gate exited $rc"
[[ "$(last_row_field verdict)" == "PASS" ]] && ok "run wrapper: green gate wrote a PASS row" ||
	bad "run wrapper: green gate wrote $(last_row_field verdict)"

mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  Failover test: 19 passed, 2 failed"
exit 1
FAKE
run_wrapper --gate fake-red --adapter smoke-cells -- "$WORK/fake-gate.sh"
rc=$?
[[ "$rc" == "1" ]] && ok "run wrapper: a failing gate still exits 1 (make test-failover keeps failing)" ||
	bad "run wrapper: failing gate exited $rc, expected 1"
[[ "$(last_row_field verdict)" == "FAIL" ]] && ok "run wrapper: failing gate wrote a FAIL row" ||
	bad "run wrapper: failing gate wrote $(last_row_field verdict)"

# The behaviour CHANGE, and it is in the safe direction: a gate that exits 0
# without reaching its summary used to be indistinguishable from a clean run.
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "starting"
exit 0
FAKE
run_wrapper --gate fake-void --adapter smoke-cells -- "$WORK/fake-gate.sh"
rc=$?
[[ "$rc" == "2" ]] && ok "run wrapper: a gate that exits 0 without a summary exits 2 (VOID), not 0" ||
	bad "run wrapper: silent-exit-0 gate exited $rc, expected 2"
[[ "$(last_row_field verdict)" == "VOID" ]] && ok "run wrapper: silent gate wrote a VOID row" ||
	bad "run wrapper: silent gate wrote $(last_row_field verdict)"

# #9922 F-087: a PASS whose row cannot be written is "passed but unrecorded"
# (exit 2 + NO ROW WRITTEN), never a silent 0. The ledger path is a regular
# FILE here, so the emitter's mkdir fails deterministically and hermetically.
# selftest adapter throughout: its verdict contract is untouched by the F-155
# smoke split, so these cells are stable across it.
touch "$WORK/not-a-ledger-dir"
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  passed=3  skipped=0  failed=0"
FAKE
out=$(harness_result_run --ledger "$WORK/not-a-ledger-dir" --hermetic --env testenv --gate fake-emitfail --adapter selftest -- "$WORK/fake-gate.sh" 2>&1)
rc=$?
[[ "$rc" == "2" ]] && ok "run wrapper: PASS + emit failure exits 2 (unrecorded), not 0" ||
	bad "run wrapper: PASS + emit failure exited $rc, expected 2"
[[ "$out" == *"NO ROW WRITTEN"* ]] && ok "run wrapper: emit failure prints NO ROW WRITTEN" ||
	bad "run wrapper: emit failure printed no marker"
# A measured FAIL is never demoted by a write failure: rc preserved.
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  passed=3  skipped=0  failed=1"
exit 1
FAKE
out=$(harness_result_run --ledger "$WORK/not-a-ledger-dir" --hermetic --env testenv --gate fake-emitfail-red --adapter selftest -- "$WORK/fake-gate.sh" 2>&1)
rc=$?
[[ "$rc" == "1" ]] && ok "run wrapper: FAIL + emit failure keeps rc 1" ||
	bad "run wrapper: FAIL + emit failure exited $rc, expected 1"
[[ "$out" == *"NO ROW WRITTEN"* ]] && ok "run wrapper: FAIL + emit failure still prints the marker" ||
	bad "run wrapper: FAIL + emit failure printed no marker"
# rc preservation past 1 (the composite recipes distinguish 1/3/else): a FAIL
# verdict with a distinct non-VOID rc keeps that rc on emit failure.
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  passed=3  skipped=0  failed=1"
exit 3
FAKE
out=$(harness_result_run --ledger "$WORK/not-a-ledger-dir" --hermetic --env testenv --gate fake-emitfail-rc3 --adapter selftest -- "$WORK/fake-gate.sh" 2>&1)
rc=$?
[[ "$rc" == "3" ]] && ok "run wrapper: FAIL verdict + rc 3 + emit failure keeps rc 3" ||
	bad "run wrapper: rc-3 emit failure exited $rc, expected 3"

# #20580: PASS-shaped output with non-zero rc must record VOID (never PASS)
# across selftest, mouse-latency, and iperf-throughput adapters.
LEDGER_20580="$WORK/ledger-20580.d"
mkdir -p "$LEDGER_20580"
for case_spec in \
	"selftest|  passed=3  skipped=0  failed=0" \
	"mouse-latency|**Verdict:** PASS
  ratio = 1.05" \
	"iperf-throughput|PASS iperf3 throughput: 22.4 Gbps (>= 15.0 Gbps)"; do
	adp="${case_spec%%|*}"
	body="${case_spec#*|}"
	cat >"$WORK/fake-gate.sh" <<FAKE
#!/usr/bin/env bash
printf '%s\n' '$body'
exit 3
FAKE
	chmod +x "$WORK/fake-gate.sh"
	wrc=0
	harness_result_run --ledger "$LEDGER_20580" --hermetic --env testenv --gate "gate-20580-${adp}" --adapter "$adp" -- "$WORK/fake-gate.sh" >/dev/null 2>&1 || wrc=$?
	row_v=$(python3 -c 'import glob, json, sys
rows = [json.load(open(p)) for p in glob.glob(sys.argv[1] + "/*.json")]
m = [r for r in rows if r.get("gate") == sys.argv[2]]
print(m[-1]["verdict"] if m else "MISSING")' "$LEDGER_20580" "gate-20580-${adp}")
	if [[ "$wrc" -eq 2 && "$row_v" == "VOID" ]]; then
		ok "#20580 run wrapper: ${adp} PASS-text + rc=3 records VOID and exits 2"
	else
		bad "#20580 run wrapper: ${adp} PASS-text + rc=3 got wrc=$wrc verdict=$row_v (want wrc=2 VOID)"
	fi
done

# ── Cluster mode. `incus` is mocked as a shell function, so this stays
# hermetic: deploy_running_xpfd_sha256 calls `incus` and a function shadows the
# binary at call time (the same mechanism deploy-lib-selftest.sh uses). Without
# the mock these cells would reach the real shared cluster from a self-test.
# Section 10a-10f exercises harness_result_run in-process (sourced) so the
# bash function `incus` mock stays in scope; simulate an enclosing live #1875
# lock cell here, and test the unwrapped re-exec path end-to-end below (#17302).
_saved_xpf_lock="${XPF_CLUSTER_LOCK-__UNSET__}"
_saved_xpf_owner="${XPF_CLUSTER_OWNER-__UNSET__}"
_saved_xpf_epoch="${XPF_CLUSTER_EPOCH-__UNSET__}"
_saved_xpf_lock_held="${XPF_CLUSTER_LOCK_HELD-__UNSET__}"
_saved_xpf_apt_quiet="${XPF_CLUSTER_APT_QUIET-__UNSET__}"
export XPF_CLUSTER_LOCK="$WORK/selftest-10.lock"
export XPF_CLUSTER_OWNER="$WORK/selftest-10.owner"
export XPF_CLUSTER_EPOCH="$WORK/selftest-10.epoch"
export XPF_CLUSTER_LOCK_HELD="${XPF_CLUSTER_LOCK}:$$"
export XPF_CLUSTER_APT_QUIET=0
export XPF_EXE_READBACK_TRIES=1
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  Failover test: 21 passed, 0 failed"
FAKE

# 10a. The readback fails: the row is VOID and says why. The gate's own output
#      claimed a clean pass -- of a binary nobody can name.
incus() { return 1; }
(harness_result_run --ledger "$LEDGER" --cluster --env testenv --gate fake-cluster \
	--adapter smoke-cells --node fake:node --build-exe "$WORK/no-such-binary" \
	-- "$WORK/fake-gate.sh" >/dev/null 2>&1)
rc=$?
if [[ "$(last_row_field verdict)" == "VOID" ]]; then
	ok "run wrapper: a cluster run whose binary cannot be confirmed records a VOID row, not a PASS"
else
	bad "run wrapper: unconfirmable cluster binary recorded verdict=$(last_row_field verdict)"
fi
# ...and the GATE's own exit status is NOT degraded by it. Reddening the
# mandatory HA gate because ./xpfd was never built in this worktree would be a
# loop layer breaking the gate it exists to measure.
if [[ "$rc" == "0" ]]; then
	ok "run wrapper: an unattributable row does NOT change the gate's exit status (make test-failover still exits 0)"
else
	bad "run wrapper: an unattributable row degraded the gate's exit status to $rc"
fi
if [[ "$(last_row_field void_reason)" == *"exe_check=UNAVAILABLE"* ]]; then
	ok "run wrapper: the VOID reason names exe_check"
else
	bad "run wrapper: VOID reason does not name exe_check: $(last_row_field void_reason)"
fi
if [[ "$(last_row_field exe_check)" == "UNAVAILABLE" ]]; then
	ok "run wrapper: the row records exe_check=UNAVAILABLE"
else
	bad "run wrapper: row exe_check is $(last_row_field exe_check)"
fi

# 10b. The readback SUCCEEDS and agrees with the local build: exe_check=MATCH
#      and the row is a PASS. This is the control that proves the UNAVAILABLE
#      cells above are aimed -- a readback that could never succeed would
#      satisfy every one of them while recording VOID forever.
printf 'pretend xpfd binary\n' >"$WORK/xpfd"
fake_sha=$(sha256sum "$WORK/xpfd" | awk '{print $1}')
incus() { echo "$fake_sha  /proc/1234/exe"; }
(harness_result_run --ledger "$LEDGER" --cluster --env testenv --gate fake-cluster-ok \
	--adapter smoke-cells --node fake:node --build-exe "$WORK/xpfd" \
	-- "$WORK/fake-gate.sh" >/dev/null 2>&1)
rc=$?
if [[ "$rc" == "0" && "$(last_row_field verdict)" == "PASS" && "$(last_row_field exe_check)" == "MATCH" ]]; then
	ok "run wrapper: a readback that matches the local build records exe_check=MATCH and a PASS row"
else
	bad "run wrapper: matching readback gave rc=$rc verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check)"
fi
if [[ "$(last_row_field running_exe_sha256)" == "$fake_sha" ]]; then
	ok "run wrapper: the row carries the running_exe_sha256 read back from the node"
else
	bad "run wrapper: running_exe_sha256 is '$(last_row_field running_exe_sha256)', expected $fake_sha"
fi
# A CoS harness' local selftest mode is not a cluster measurement. Even when
# inherited by the wrapper, it must be refused before running the child,
# touching Incus, or writing a ledger row. The Incus function is an offline
# sentinel in case the refusal regresses.
selftest_wrapper_incus="$WORK/cos-selftest-wrapper-incus.marker"
rm -f "$selftest_wrapper_incus"
incus() { touch "$selftest_wrapper_incus"; return 1; }
before_cos_selftest_rows=$(ledger_rows)
cos_selftest_wrapper_bad=""
for harness_gate in \
	"cos-simul-load-smoke.sh cos-simul-load-smoke" \
	"cos-gate1-small-four-alone.sh cos-gate1-small-four-alone" \
	"cos-be-contention-harness.sh cos-be-contention-harness" \
	"fairness-cos-class-sweep.sh fairness-cos-class-sweep" \
	"fairness-cos-throughput-headroom.sh fairness-cos-throughput-headroom"; do
	read -r harness gate <<<"$harness_gate"
	COS_GATE_SELFTEST=1 BPFRX_CLUSTER_ENV="$SCRIPT_DIR/loss-userspace-cluster.env" \
		harness_result_run --ledger "$LEDGER" --cluster --env testenv \
		--gate "$gate" --adapter cos-gate --node fake:node \
		--build-exe "$WORK/xpfd" -- "$SCRIPT_DIR/$harness" \
		>/dev/null 2>&1
	rc=$?
	[[ "$rc" == 2 ]] || cos_selftest_wrapper_bad+="$harness rc=$rc "
done
after_cos_selftest_rows=$(ledger_rows)
if [[ -z "$cos_selftest_wrapper_bad" && ! -e "$selftest_wrapper_incus" &&
	"$before_cos_selftest_rows" == "$after_cos_selftest_rows" ]]; then
	ok "cluster wrapper refuses inherited COS_GATE_SELFTEST for all five CoS gates"
else
	bad "cluster selftest refusal failed: rc=$cos_selftest_wrapper_bad incus=$([[ -e "$selftest_wrapper_incus" ]] && echo called || echo untouched) rows=$before_cos_selftest_rows->$after_cos_selftest_rows"
fi
incus() { echo "$fake_sha  /proc/1234/exe"; }

# 10c. The readback succeeds but names a DIFFERENT binary: MISMATCH, the
#      stale-code condition deploy-lib.sh dies on (#2176).
incus() { echo "$(printf 'f%.0s' {1..64})  /proc/1234/exe"; }
(harness_result_run --ledger "$LEDGER" --cluster --env testenv --gate fake-cluster-stale \
	--adapter smoke-cells --node fake:node --build-exe "$WORK/xpfd" \
	-- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "VOID" && "$(last_row_field exe_check)" == "MISMATCH" ]]; then
	ok "run wrapper: a node running a DIFFERENT binary records exe_check=MISMATCH and a VOID row (#2176)"
else
	bad "run wrapper: stale-binary node gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check)"
fi
# #11765: cluster executable identity requires a deploy manifest matching this
# checkout. Missing, corrupt, or stale provenance must not fall back to a local
# rebuild, even if that file happens to match the live readback.
MANIFEST_LEDGER="$LEDGER"
LEDGER="$WORK/manifest-ledger"
MANIFEST_ROOT="$WORK/manifest-root"
mkdir -p "$MANIFEST_ROOT"
cp "$WORK/xpfd" "$MANIFEST_ROOT/xpfd"
manifest_root_sha=$(sha256sum "$MANIFEST_ROOT/xpfd" | awk '{print $1}')
incus() { echo "$manifest_root_sha  /proc/1234/exe"; }
rm -rf "$LEDGER"
(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/no-manifest.json" \
	BPFRX_CLUSTER_ENV='' harness_result_run --ledger "$LEDGER" --cluster \
	--env testenv --gate manifest-missing --adapter smoke-cells \
	--node fake:fw0 --node-peer fake:fw1 -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field exe_check)" == "UNAVAILABLE" ]]; then
	ok "#11765: missing deploy manifest fails closed despite a matching local rebuild"
else
	bad "#11765: missing manifest gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check)"
fi

# #16290: a manifest absent because a deploy was refused after
# invalidation must VOID with a reason NAMING that deploy, never a bare
# exe_check=UNAVAILABLE. The fixture records the refusal with the same
# deploy-lib helper cmd_deploy's guard uses, then runs the gate with the
# manifest still absent (fail-closed: verdict/exe_check unchanged).
printf 'target=all\nfailed_at=2026-10-22T00:00:00Z\nreason=attestation manifest absent because deploy deb rolling deploy failed (rc=1); re-stage under a DISTINCT version tag (refuse-before-PREFLIGHT)\n' \
	>"$WORK/no-manifest.json.failed"
rm -rf "$LEDGER"
(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/no-manifest.json" \
	BPFRX_CLUSTER_ENV='' harness_result_run --ledger "$LEDGER" --cluster \
	--env testenv --gate manifest-refused-deploy --adapter smoke-cells \
	--node fake:fw0 --node-peer fake:fw1 -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field exe_check)" == "UNAVAILABLE" &&
	"$(last_row_field void_reason)" == *"deploy all failed"* &&
	"$(last_row_field void_reason)" == *"refuse-before-PREFLIGHT"* ]]; then
	ok "#16290: refused deploy VOIDs naming the refused deploy, not a bare exe_check=UNAVAILABLE"
else
	bad "#16290: refused-deploy VOID gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) reason=$(last_row_field void_reason)"
fi
rm -f "$WORK/no-manifest.json.failed"

printf 'fresh local rebuild with a different buildTime\n' >"$MANIFEST_ROOT/xpfd"
local_rebuild_sha=$(sha256sum "$MANIFEST_ROOT/xpfd" | awk '{print $1}')
manifest_helper_file="$WORK/deployed-helper"
printf 'helper exactly as deployed\n' >"$manifest_helper_file"
manifest_helper_sha=$(sha256sum "$manifest_helper_file" | awk '{print $1}')
printf 'helper rebuilt after deployment\n' >"$MANIFEST_ROOT/xpf-userspace-dp"
write_manifest_fixture() {
	python3 - "$WORK/deploy-manifest.json" "$manifest_root_sha" \
		"$manifest_helper_sha" "$1" "${2:-$manifest_root_sha}" \
		"${3:-$manifest_helper_sha}" <<'PY'
import json, sys
def record(checkout, xpfd, helper):
    return {"build_git_sha": checkout, "version": "fixture",
            "build_time": "2026-10-01T00:00:00Z", "mode": "raw",
            "deb": None, "binaries": {"xpfd": xpfd, "cli": None,
                "xpf-userspace-dp": helper}}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump({"schema": 2, "nodes": {
        "0": record(sys.argv[4], sys.argv[2], sys.argv[3]),
        "1": record(sys.argv[4], sys.argv[5], sys.argv[6])}}, f)
    f.write("\n")
PY
}
write_manifest_fixture stale-checkout
rm -rf "$LEDGER"
(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
	BPFRX_CLUSTER_ENV='' harness_result_run --ledger "$LEDGER" --cluster \
	--env testenv --gate manifest-stale-checkout --adapter smoke-cells \
	--node fake:fw0 --node-peer fake:fw1 -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field exe_check)" == "UNAVAILABLE" ]]; then
	ok "#11765: a stale manifest from another checkout fails closed"
else
	bad "#11765: stale checkout manifest gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check)"
fi

write_manifest_fixture unknown
incus() {
	case "$*" in
	*'pidof xpf-userspace-dp'*) echo "$manifest_helper_sha  /proc/9876/exe" ;;
	*) echo "$manifest_root_sha  /proc/1234/exe" ;;
	esac
}
rm -rf "$LEDGER"
(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
	BPFRX_CLUSTER_ENV='' harness_result_run --ledger "$LEDGER" --cluster \
	--env testenv --gate manifest-match --adapter smoke-cells \
	--node fake:fw0 --node-peer fake:fw1 -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "PASS" &&
	"$(last_row_field exe_check)" == "MATCH" &&
	"$(last_row_field schema)" == "2" &&
	"$(last_row_field build_exe_sha256)" == "$manifest_root_sha" &&
	"$local_rebuild_sha" != "$manifest_root_sha" ]]; then
	ok "#11765: matching deploy sha yields PASS/schema 2 despite a different local rebuild"
else
	bad "#11765: manifest match gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) schema=$(last_row_field schema) build_sha=$(last_row_field build_exe_sha256)"
fi

rm -rf "$LEDGER"
(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
	BPFRX_CLUSTER_ENV='' harness_result_run --ledger "$LEDGER" --cluster \
	--require-helper-attestation --env testenv --gate manifest-helper-match \
	--adapter smoke-cells --node fake:fw0 --node-peer fake:fw1 \
	-- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "PASS" &&
	"$(last_row_field helper_exe_check)" == "MATCH" &&
	"$(last_row_field build_helper_exe_sha256)" == "$manifest_helper_sha" ]]; then
	ok "#11765: required helper attestation also uses the deploy manifest sha"
else
	bad "#11765: manifest helper match gave verdict=$(last_row_field verdict) helper_exe_check=$(last_row_field helper_exe_check)"
fi

# #11845: the two nodes may legitimately run binaries from different
# BUILD_TIME-stamped builds after `cluster-deploy NODE=0`, then NODE=1.
manifest_peer_root_sha=$(printf 'b%.0s' {1..64})
manifest_peer_helper_sha=$(printf 'c%.0s' {1..64})
write_manifest_fixture unknown "$manifest_peer_root_sha" "$manifest_peer_helper_sha"
custom_cluster_env="$WORK/rolling-cluster.env"
printf 'FW0=custom:prod-fw0-blue\nFW1=custom:prod-fw1-blue\n' >"$custom_cluster_env"
incus() {
	local arg node1=0 helper=0
	for arg in "$@"; do
		[[ "$arg" == *fw1* ]] && node1=1
		[[ "$arg" == *'pidof xpf-userspace-dp'* ]] && helper=1
	done
	if ((helper)); then
		if ((node1)); then echo "$manifest_peer_helper_sha  /proc/9876/exe"; else echo "$manifest_helper_sha  /proc/9876/exe"; fi
	elif ((node1)) && [[ "${PEER_DOWN:-0}" == 1 ]]; then
		return 1
	elif ((node1)); then
		echo "$manifest_peer_root_sha  /proc/1234/exe"
	else
		echo "$manifest_root_sha  /proc/1234/exe"
	fi
}
rm -rf "$LEDGER"
(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
	BPFRX_CLUSTER_ENV="$custom_cluster_env" harness_result_run --ledger "$LEDGER" --cluster \
	--require-helper-attestation --env testenv --gate manifest-rolling-match \
	--adapter smoke-cells --node custom:prod-fw0-blue --node-peer custom:prod-fw1-blue \
	-- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "PASS" &&
	"$(last_row_field exe_check)" == "MATCH" &&
	"$(last_row_field build_exe_sha256)" == "$manifest_root_sha" &&
	"$(last_row_field build_exe_sha256_peer)" == "$manifest_peer_root_sha" &&
	"$(last_row_field running_exe_sha256)" == "$manifest_root_sha" &&
	"$(last_row_field running_exe_sha256_peer)" == "$manifest_peer_root_sha" &&
	"$(last_row_field helper_exe_check)" == "MATCH" &&
	"$(last_row_field build_helper_exe_sha256)" == "$manifest_helper_sha" &&
	"$(last_row_field build_helper_exe_sha256_peer)" == "$manifest_peer_helper_sha" ]]; then
	ok "#11845: rolling two-node manifests preserve distinct xpfd/helper builds and both attest MATCH"
else
	bad "#11845: rolling per-node attestation gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) helper=$(last_row_field helper_exe_check) fw0=$(last_row_field build_exe_sha256) fw1=$(last_row_field build_exe_sha256_peer)"
fi

rm -rf "$LEDGER"
(PEER_DOWN=1 XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
	BPFRX_CLUSTER_ENV="$custom_cluster_env" harness_result_run --ledger "$LEDGER" --cluster \
	--env testenv --gate manifest-peer-down-valid-slot --adapter smoke-cells \
	--node custom:prod-fw0-blue --node-peer custom:prod-fw1-blue -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "PASS" &&
	"$(last_row_field exe_check)" == "MATCH" &&
	"$(last_row_field exe_scope)" == "local-only" &&
	"$(last_row_field build_exe_sha256_peer)" == "$manifest_peer_root_sha" &&
	"$(last_row_field running_exe_sha256_peer)" == "None" ]]; then
	ok "#11845: unreadable peer with valid slot keeps PASS/local-only and preserves peer deploy provenance"
else
	bad "#11845: unreadable peer with valid slot gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) scope=$(last_row_field exe_scope)"
fi

# A readable peer without a valid per-node slot is still unattributable.
python3 - "$WORK/deploy-manifest.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    doc = json.load(f)
doc["nodes"].pop("1")
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(doc, f)
    f.write("\n")
PY
rm -rf "$LEDGER"
manifest_peer_missing_warnings=$(
	(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
		BPFRX_CLUSTER_ENV="$custom_cluster_env" harness_result_run --ledger "$LEDGER" --cluster \
		--env testenv --gate manifest-peer-slot-missing --adapter smoke-cells \
		--node custom:prod-fw0-blue --node-peer custom:prod-fw1-blue -- "$WORK/fake-gate.sh" >/dev/null) 2>&1
)
if [[ "$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field exe_check)" == "UNAVAILABLE" &&
	"$manifest_peer_missing_warnings" == *"deploy attestation manifest or node 1 slot is missing; peer xpfd identity is unavailable"* ]]; then
	ok "#11858: rc=1 from the peer manifest lookup selects the missing-slot warning"
else
	bad "#11858: missing peer slot gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) warnings=$manifest_peer_missing_warnings"
fi

rm -rf "$LEDGER"
(PEER_DOWN=1 XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
	BPFRX_CLUSTER_ENV="$custom_cluster_env" harness_result_run --ledger "$LEDGER" --cluster \
	--env testenv --gate manifest-peer-down-missing-slot --adapter smoke-cells \
	--node custom:prod-fw0-blue --node-peer custom:prod-fw1-blue -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field exe_check)" == "UNAVAILABLE" &&
	"$(last_row_field exe_scope)" == "local-only" ]]; then
	ok "#11845: unreadable peer without a manifest slot fails closed while retaining local-only scope"
else
	bad "#11845: unreadable peer without slot gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) scope=$(last_row_field exe_scope)"
fi

write_manifest_fixture unknown "$manifest_peer_root_sha" "$manifest_peer_helper_sha"
python3 - "$WORK/deploy-manifest.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    doc = json.load(f)
doc["nodes"]["1"]["build_git_sha"] = "stale-checkout"
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(doc, f)
    f.write("\n")
PY
rm -rf "$LEDGER"
manifest_peer_foreign_warnings=$(
	(PEER_DOWN=1 XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
		BPFRX_CLUSTER_ENV="$custom_cluster_env" harness_result_run --ledger "$LEDGER" --cluster \
		--env testenv --gate manifest-peer-down-stale-slot --adapter smoke-cells \
		--node custom:prod-fw0-blue --node-peer custom:prod-fw1-blue -- "$WORK/fake-gate.sh" >/dev/null) 2>&1
)
if [[ "$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field exe_check)" == "UNAVAILABLE" &&
	"$(last_row_field exe_scope)" == "local-only" &&
	"$manifest_peer_foreign_warnings" == *"peer deploy attestation manifest belongs to a different checkout; xpfd identity is unavailable"* ]]; then
	ok "#11858: rc=3 from the peer manifest lookup selects the foreign-checkout warning"
else
	bad "#11858: stale peer slot gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) scope=$(last_row_field exe_scope) warnings=$manifest_peer_foreign_warnings"
fi

printf '{invalid json\n' >"$WORK/deploy-manifest.json"
rm -rf "$LEDGER"
(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
	BPFRX_CLUSTER_ENV='' harness_result_run --ledger "$LEDGER" --cluster \
	--env testenv --gate manifest-invalid --adapter smoke-cells \
	--node fake:fw0 --node-peer fake:fw1 -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field exe_check)" == "UNAVAILABLE" ]]; then
	ok "#11765: a corrupt present manifest fails closed instead of trusting a rebuild"
else
	bad "#11765: corrupt manifest gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check)"
fi

rm -rf "$LEDGER"
LEDGER="$MANIFEST_LEDGER"
unset MANIFEST_LEDGER
unset -f incus

# ── 10d-g. #9044: the attestation must cover BOTH nodes of a cluster gate ──
#
# The readback used to read node 0 only, on the ground that "both nodes carry
# the same build after a cluster-deploy". That is a property of ONE way of
# invoking the deploy, not of the system: `make cluster-deploy NODE=0` is a
# plain Makefile override, and an HA smoke FAILS OVER BY DEFINITION, so the
# node the attestation skipped is the node the result depends on.
#
# The mock answers per node, which is the only shape in which a single-node
# readback and a two-node readback give different verdicts — a mock returning
# one sha for every node would pass both the old and the new code.
_peer_incus_mock() {
	# `deploy_running_xpfd_sha256 <node>` puts the node in the argv; match on
	# it rather than on call order, so a changed retry count cannot silently
	# re-target which answer goes to which node.
	local arg
	for arg in "$@"; do
		case "$arg" in
		*fw1*) echo "$PEER_SHA  /proc/1234/exe"; return 0 ;;
		esac
	done
	echo "$fake_sha  /proc/1234/exe"
}

# 10d. THE FINDING. Node 0 matches; the peer runs a DIFFERENT build. Before
#      #9044 this row was a clean MATCH/PASS for a gate that failed over onto
#      the unattested node.
PEER_SHA=$(printf 'a%.0s' {1..64})
incus() { _peer_incus_mock "$@"; }
(harness_result_run --ledger "$LEDGER" --cluster --env testenv --gate fake-peer-stale \
	--adapter smoke-cells --node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
	-- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "VOID" && "$(last_row_field exe_check)" == "MISMATCH" ]]; then
	ok "#9044: a peer running a DIFFERENT build makes the row VOID, not a clean MATCH"
else
	bad "#9044: peer-stale run gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) — this is the shape 'cluster-deploy NODE=0 && test-failover' produces, and it must not record a clean MATCH"
fi
if [[ "$(last_row_field running_exe_sha256_peer)" == "$PEER_SHA" ]]; then
	ok "#9044: the row carries the PEER's running_exe_sha256, so what fw1 was running is recoverable"
else
	bad "#9044: running_exe_sha256_peer is '$(last_row_field running_exe_sha256_peer)', expected $PEER_SHA"
fi
if [[ "$(last_row_field void_reason)" == *"peer_running_exe_sha256"* ]]; then
	ok "#9044: the VOID reason names the peer, so the row says WHICH node was unattributable"
else
	bad "#9044: VOID reason does not name the peer: $(last_row_field void_reason)"
fi

# 10e. THE CONTROL, and it is the one that matters: a properly deployed cluster
#      (NODE=all) must still be a clean MATCH. A guard that voided every
#      cluster gate would satisfy 10d perfectly and be worthless.
PEER_SHA="$fake_sha"
incus() { _peer_incus_mock "$@"; }
(harness_result_run --ledger "$LEDGER" --cluster --env testenv --gate fake-peer-ok \
	--adapter smoke-cells --node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
	-- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "PASS" && "$(last_row_field exe_check)" == "MATCH" ]]; then
	ok "#9044: both nodes on the build under test is still a clean MATCH/PASS (the NODE=all path)"
else
	bad "#9044: a correctly deployed cluster gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) — the guard reds the ordinary path"
fi
if [[ "$(last_row_field exe_scope)" == "both" ]]; then
	ok "#9044: a two-node readback records exe_scope=both"
else
	bad "#9044: exe_scope is '$(last_row_field exe_scope)', expected both"
fi

# 10f. The peer is UNREADABLE. This must NOT be a void: test-ha-crash,
#      test-chained-crash and test-double-failover force-stop a node and may
#      leave it down when the gate ends, so voiding here would red exactly the
#      gates whose job is to kill a node. It is recorded as a SCOPE instead —
#      the fact ("I attested one of the two nodes") the row previously could
#      not express at all.
incus() {
	local arg
	for arg in "$@"; do
		case "$arg" in
		*fw1*) return 1 ;;
		esac
	done
	echo "$fake_sha  /proc/1234/exe"
}
(harness_result_run --ledger "$LEDGER" --cluster --env testenv --gate fake-peer-down \
	--adapter smoke-cells --node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
	-- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "PASS" && "$(last_row_field exe_check)" == "MATCH" ]]; then
	ok "#9044: an unreadable peer does NOT void the row (the crash gates leave a node down on purpose)"
else
	bad "#9044: an unreadable peer gave verdict=$(last_row_field verdict) — this reds every gate that force-stops a node"
fi
if [[ "$(last_row_field exe_scope)" == "local-only" ]]; then
	ok "#9044: an unreadable peer records exe_scope=local-only, so a partial attestation is visibly partial"
else
	bad "#9044: exe_scope is '$(last_row_field exe_scope)', expected local-only — without it this row is indistinguishable from a whole-cluster MATCH, which IS the finding"
fi

# #11343. The child selects a hermetic fixture despite a cluster wrapper:
# this verdict must not claim that either cluster node produced it.
wire_fixture="$WORK/wire-routing-fixture.tsv"
printf 'probe_offered=1000 probe_leaked=0 precommit_control_offered=1500 precommit_control_observed=1500 near_miss_offered=1500 near_miss_observed=1500 near_miss_tail_observed=99 populated_offered=1500 populated_observed=1500 populated_control_offered=1500 populated_control_observed=1500 removed_offered=1000 removed_observed=0 removed_control_offered=1500 removed_control_observed=1500 cksum_bad=0\n' >"$wire_fixture"
incus() { echo "$fake_sha  /proc/1234/exe"; }
(harness_result_run --ledger "$LEDGER" --cluster --env testenv --gate wire_routing_separation \
	--adapter wire-gate --node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
	-- bash "$SCRIPT_DIR/wire-routing-separation.sh" --fixture "$wire_fixture" >/dev/null 2>&1)
fixture_rc=$?
if [[ "$fixture_rc" == "0" &&
	"$(last_row_field verdict)" == "PASS" &&
	"$(last_row_field measurement_scope)" == "hermetic" &&
	"$(last_row_field exe_check)" == "NOT-APPLICABLE" &&
	"$(last_row_field exe_scope)" == "n/a" &&
	"$(last_row_field node)" == "None" ]]; then
	ok "#11343: --fixture under --cluster records a hermetic verdict, not a cluster measurement"
else
	bad "#11343: fixture rc=$fixture_rc scope=$(last_row_field measurement_scope) exe_check=$(last_row_field exe_check) exe_scope=$(last_row_field exe_scope) node=$(last_row_field node)"
fi

makefile="$SCRIPT_DIR/../../Makefile"
helper_gate_inventory=$(python3 - "$makefile" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
pattern = re.compile(
    r"(?m)^[ \t]*--gate ([a-z0-9_-]+)[^\n]*--cluster[ \t]*\\\n"
    r"((?:[ \t]+--[^\n]*\\\n)*)"
)
for gate, options in pattern.findall(text):
    print(f"{gate}\t{int('--require-helper-attestation' in options)}")
PY
)
helper_gate_count=0
missing_helper_gates=()
while IFS=$'\t' read -r gate has_helper; do
	[[ -n "$gate" ]] || continue
	helper_gate_count=$((helper_gate_count + 1))
	[[ "$has_helper" == "1" ]] || missing_helper_gates+=("$gate")
done <<<"$helper_gate_inventory"
hermetic_target=$(sed -n '/^test-wire-properties:/,/^$/p' "$makefile")
if [[ -z "$hermetic_target" ]]; then
	bad "#12140: hermetic gate lookup swept ZERO lines for test-wire-properties — the target was renamed or removed (empty sweep)"
# The pin counts every cluster --gate invocation in the Makefile: 25 on master
# at 5e3655d536, 26 with #18583's test-rg-move-soak, 31 with five #11769 CoS gates,
# and 32 with #19140's test-member-shim-loss-failover.
elif [[ "$helper_gate_count" == "32" && "${#missing_helper_gates[@]}" == "0" &&
	"$hermetic_target" != *"--require-helper-attestation"* ]]; then
	ok "#12140: all $helper_gate_count cluster gate invocations require helper provenance; hermetic gate is excluded"
else
	bad "#12140: cluster gate census found $helper_gate_count invocations, missing flags on ${missing_helper_gates[*]:-none}, hermetic flag=$([[ "$hermetic_target" == *"--require-helper-attestation"* ]] && echo present || echo absent)"
fi
# The helper readback is distinct from xpfd's readback: both node images must
# match the helper build before a PASS is attributable.
printf 'pretend userspace helper\n' >"$WORK/xpf-userspace-dp"
helper_sha=$(sha256sum "$WORK/xpf-userspace-dp" | awk '{print $1}')
incus() {
	case "$*" in
	*'pidof xpf-userspace-dp'*) echo "$helper_sha  /proc/9876/exe" ;;
	*) echo "$fake_sha  /proc/1234/exe" ;;
	esac
}
(harness_result_run --ledger "$LEDGER" --cluster --require-helper-attestation \
	--env testenv --gate fake-helper-ok --adapter smoke-cells \
	--node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
	--build-helper-exe "$WORK/xpf-userspace-dp" -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "PASS" &&
	"$(last_row_field helper_exe_check)" == "MATCH" &&
	"$(last_row_field helper_exe_scope)" == "both" ]]; then
	ok "#10467: matching helper readbacks preserve PASS and record helper_exe_check=MATCH/both"
else
	bad "#10467: matching helper readbacks gave verdict=$(last_row_field verdict) helper_exe_check=$(last_row_field helper_exe_check) helper_exe_scope=$(last_row_field helper_exe_scope)"
fi
if [[ "$(last_row_field running_helper_exe_sha256)" == "$helper_sha" &&
	"$(last_row_field running_helper_exe_sha256_peer)" == "$helper_sha" ]]; then
	ok "#10467: the row carries both running helper image SHA256 values"
else
	bad "#10467: helper SHA fields were not recorded for both nodes"
fi

helper_stale_sha=$(printf 'f%.0s' {1..64})
# shellcheck disable=SC2329  # The harness calls this mock indirectly.
incus() {
	case "$*" in
	*'pidof xpf-userspace-dp'*) echo "$helper_stale_sha  /proc/9876/exe" ;;
	*) echo "$fake_sha  /proc/1234/exe" ;;
	esac
}
while IFS=$'\t' read -r gate has_helper; do
	[[ -n "$gate" ]] || continue
	(harness_result_run --ledger "$LEDGER" --cluster --require-helper-attestation \
		--env testenv --gate "$gate" --adapter smoke-cells \
		--node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
		--build-helper-exe "$WORK/xpf-userspace-dp" -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
	if [[ "$(last_row_field gate)" == "$gate" &&
		"$(last_row_field verdict)" == "VOID" &&
		"$(last_row_field helper_exe_check)" == "MISMATCH" &&
		"$(last_row_field void_reason)" == *"helper_exe_check=MISMATCH"* ]]; then
		ok "#12140: $gate records helper MISMATCH as VOID"
	else
		bad "#12140: $gate gave verdict=$(last_row_field verdict) helper_exe_check=$(last_row_field helper_exe_check)"
	fi
done <<<"$helper_gate_inventory"

# #12140: local helper MATCH + peer READABLE-but-stale. The per-gate loop
# above forces a LOCAL mismatch first, so the peer-folding branch
# (harness-result.sh:1288-1290) never ran in-suite: a refactor putting the
# crash-gate carve-out before the mismatch elif would pass the suite while
# letting crash gates attest a stale peer. The mock answers per node (the
# #9044 fixture shape), and BOTH a crash gate and a non-crash gate must VOID:
# the crash allowlist covers DOWN peers only and must not leak to readable
# mismatches.
# shellcheck disable=SC2329  # The harness calls this mock indirectly.
incus() {
	local arg node1=0 helper=0
	for arg in "$@"; do
		[[ "$arg" == *fw1* ]] && node1=1
		[[ "$arg" == *'pidof xpf-userspace-dp'* ]] && helper=1
	done
	if ((helper)); then
		if ((node1)); then echo "$helper_stale_sha  /proc/9876/exe"; else echo "$helper_sha  /proc/9876/exe"; fi
	else
		echo "$fake_sha  /proc/1234/exe"
	fi
}
for gate in test-ha-crash test-failover; do
	(harness_result_run --ledger "$LEDGER" --cluster --require-helper-attestation \
		--env testenv --gate "$gate" --adapter smoke-cells \
		--node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
		--build-helper-exe "$WORK/xpf-userspace-dp" -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
	if [[ "$(last_row_field gate)" == "$gate" &&
		"$(last_row_field verdict)" == "VOID" &&
		"$(last_row_field exe_check)" == "MATCH" &&
		"$(last_row_field helper_exe_check)" == "MISMATCH" &&
		"$(last_row_field helper_exe_scope)" == "both" &&
		"$(last_row_field void_reason)" == *"helper_exe_check=MISMATCH"* ]]; then
		ok "#12140: $gate voids a READABLE-but-stale peer helper (crash allowlist covers down peers only)"
	else
		bad "#12140: $gate peer-stale-helper gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) helper_exe_check=$(last_row_field helper_exe_check) helper_exe_scope=$(last_row_field helper_exe_scope)"
	fi
done
if [[ "$(last_row_field running_helper_exe_sha256_peer)" == "$helper_stale_sha" ]]; then
	ok "#12140: the row carries the PEER's running helper sha, so what fw1 was running is recoverable"
else
	bad "#12140: running_helper_exe_sha256_peer is '$(last_row_field running_helper_exe_sha256_peer)', expected $helper_stale_sha"
fi
if [[ "$(last_row_field void_reason)" == *"peer_running_helper_exe_sha256"* ]]; then
	ok "#12140: the helper VOID reason names the peer readback, so the row says WHICH node was unattributable"
else
	bad "#12140: helper VOID reason does not name the peer: $(last_row_field void_reason)"
fi

# shellcheck disable=SC2329  # The harness calls this mock indirectly.
incus() {
	local arg
	for arg in "$@"; do
		case "$arg" in
			*fw1*) return 1 ;;
		esac
	done
	case "$*" in
	*'pidof xpf-userspace-dp'*) echo "$helper_sha  /proc/9876/exe" ;;
	*) echo "$fake_sha  /proc/1234/exe" ;;
	esac
}
for gate in test-ha-crash test-chained-crash test-double-failover; do
	(harness_result_run --ledger "$LEDGER" --cluster --require-helper-attestation \
		--env testenv --gate "$gate" --adapter smoke-cells \
		--node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
		--build-helper-exe "$WORK/xpf-userspace-dp" -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
	if [[ "$(last_row_field gate)" == "$gate" &&
		"$(last_row_field verdict)" == "PASS" &&
		"$(last_row_field helper_exe_check)" == "MATCH" &&
		"$(last_row_field helper_exe_scope)" == "local-only" ]]; then
		ok "#12140: $gate preserves PASS with a down peer and records local-only helper scope"
	else
		bad "#12140: $gate down-peer gave verdict=$(last_row_field verdict) helper_exe_check=$(last_row_field helper_exe_check) helper_exe_scope=$(last_row_field helper_exe_scope)"
	fi
done

(harness_result_run --ledger "$LEDGER" --cluster --require-helper-attestation \
	--env testenv --gate test-failover --adapter ha-smoke \
	--node fake:fw0 --node-peer fake:fw1 --build-exe "$WORK/xpfd" \
	--build-helper-exe "$WORK/xpf-userspace-dp" -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field helper_exe_check)" == "UNAVAILABLE" ]]; then
	ok "#12140: a down peer on a non-crash gate remains VOID"
else
	bad "#12140: non-crash down-peer gave verdict=$(last_row_field verdict) helper_exe_check=$(last_row_field helper_exe_check)"
fi
# #12140: missing PEER helper slot fails closed even on a crash gate
# (harness-result.sh:1286-1287). The --build-helper-exe path always sets the
# peer slot, and the manifest cells with missing slots never passed
# --require-helper-attestation, so this branch had no in-suite fixture. The
# peer reads back FINE here — only its deploy-time provenance is missing
# (node 1 helper JSON null) — so a VOID pins the slot guard specifically,
# not the empty-readback branch.
write_manifest_fixture unknown "$manifest_peer_root_sha" "$manifest_peer_helper_sha"
python3 - "$WORK/deploy-manifest.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    doc = json.load(f)
doc["nodes"]["1"]["binaries"]["xpf-userspace-dp"] = None
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(doc, f)
    f.write("\n")
PY
# shellcheck disable=SC2329  # The harness calls this mock indirectly.
incus() {
	local arg node1=0 helper=0
	for arg in "$@"; do
		[[ "$arg" == *fw1* ]] && node1=1
		[[ "$arg" == *'pidof xpf-userspace-dp'* ]] && helper=1
	done
	if ((helper)); then
		echo "$manifest_helper_sha  /proc/9876/exe"
	elif ((node1)); then
		echo "$manifest_peer_root_sha  /proc/1234/exe"
	else
		echo "$manifest_root_sha  /proc/1234/exe"
	fi
}
(XPF_REPO_ROOT="$MANIFEST_ROOT" XPF_DEPLOY_MANIFEST="$WORK/deploy-manifest.json" \
	BPFRX_CLUSTER_ENV="$custom_cluster_env" harness_result_run --ledger "$LEDGER" --cluster \
	--require-helper-attestation --env testenv --gate test-ha-crash --adapter smoke-cells \
	--node custom:prod-fw0-blue --node-peer custom:prod-fw1-blue -- "$WORK/fake-gate.sh" >/dev/null 2>&1)
if [[ "$(last_row_field gate)" == "test-ha-crash" &&
	"$(last_row_field verdict)" == "VOID" &&
	"$(last_row_field exe_check)" == "MATCH" &&
	"$(last_row_field helper_exe_check)" == "UNAVAILABLE" &&
	"$(last_row_field helper_exe_scope)" == "both" &&
	"$(last_row_field void_reason)" == *"helper_exe_check=UNAVAILABLE"* &&
	"$(last_row_field build_helper_exe_sha256)" == "$manifest_helper_sha" &&
	"$(last_row_field build_helper_exe_sha256_peer)" == "None" ]]; then
	ok "#12140: a missing peer helper slot voids even a crash gate (fail closed)"
else
	bad "#12140: missing peer helper slot gave verdict=$(last_row_field verdict) exe_check=$(last_row_field exe_check) helper_exe_check=$(last_row_field helper_exe_check) helper_exe_scope=$(last_row_field helper_exe_scope) peer_slot=$(last_row_field build_helper_exe_sha256_peer)"
fi
rm -f "$WORK/xpf-userspace-dp"
unset -f incus _peer_incus_mock
if [[ "$_saved_xpf_lock" == "__UNSET__" ]]; then
	unset XPF_CLUSTER_LOCK
else
	export XPF_CLUSTER_LOCK="$_saved_xpf_lock"
fi
if [[ "$_saved_xpf_owner" == "__UNSET__" ]]; then
	unset XPF_CLUSTER_OWNER
else
	export XPF_CLUSTER_OWNER="$_saved_xpf_owner"
fi
if [[ "$_saved_xpf_epoch" == "__UNSET__" ]]; then
	unset XPF_CLUSTER_EPOCH
else
	export XPF_CLUSTER_EPOCH="$_saved_xpf_epoch"
fi
if [[ "$_saved_xpf_lock_held" == "__UNSET__" ]]; then
	unset XPF_CLUSTER_LOCK_HELD
else
	export XPF_CLUSTER_LOCK_HELD="$_saved_xpf_lock_held"
fi
if [[ "$_saved_xpf_apt_quiet" == "__UNSET__" ]]; then
	unset XPF_CLUSTER_APT_QUIET
else
	export XPF_CLUSTER_APT_QUIET="$_saved_xpf_apt_quiet"
fi

# ── 10h. #17302: harness-result.sh --cluster owns its #1875 lock cell ──
#
# Stage $HARNESS_RESULT_LIB (so harness-ledger-mutation-selftest.sh drives the
# MUTATED copy here too) next to a stub with-cluster.sh and a mocked `incus`
# binary on PATH that records XPF_CLUSTER_LOCK_HELD at exe_check time. A
# recipe-shaped invocation WITHOUT an outer with-cluster.sh wrapper must
# re-exec through with-cluster.sh ONCE so measurement AND exe_check share one
# live cell; removing the re-exec reds this cell.
LOCK_WORK="$WORK/lock-cell-17302"
mkdir -p "$LOCK_WORK/bin" "$LOCK_WORK/ledger"
cp "$HARNESS_RESULT_LIB" "$LOCK_WORK/harness-result.sh"
cp "$SCRIPT_DIR/deploy-lib.sh" "$SCRIPT_DIR/cluster-env.sh" \
	"$SCRIPT_DIR/cluster-lock.sh" "$LOCK_WORK/"
chmod +x "$LOCK_WORK/harness-result.sh"
printf 'pretend xpfd for 17302\n' >"$LOCK_WORK/xpfd"
printf 'pretend helper for 17302\n' >"$LOCK_WORK/xpf-userspace-dp"
lock_xpfd_sha=$(sha256sum "$LOCK_WORK/xpfd" | awk '{print $1}')
lock_helper_sha=$(sha256sum "$LOCK_WORK/xpf-userspace-dp" | awk '{print $1}')
lock_file="$LOCK_WORK/test.lock"

cat >"$LOCK_WORK/with-cluster.sh" <<'STUB_WC'
#!/usr/bin/env bash
set -euo pipefail
purpose="$1"; shift
[[ "$1" == "--" ]] || exit 2
shift
printf '%s|%s\n' "$purpose" "${1:-}" >>"$STUB_WC_LOG"
# Mirror real with-cluster.sh: on a re-entrant call (XPF_CLUSTER_LOCK_HELD
# already names a live ancestor), run the command directly without replacing
# the outer marker; otherwise export "<lock>:<holderpid>" and run without exec
# so $$ stays alive as an ancestor for both measurement and post-run exe_check.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/cluster-lock.sh"
if xpf_cluster_lock_held; then
	exec "$@"
fi
export XPF_CLUSTER_LOCK_HELD="${XPF_CLUSTER_LOCK}:$$"
rc=0
"$@" || rc=$?
exit "$rc"
STUB_WC
chmod +x "$LOCK_WORK/with-cluster.sh"

cat >"$LOCK_WORK/bin/incus" <<'STUB_INCUS'
#!/usr/bin/env bash
set -euo pipefail
held="${XPF_CLUSTER_LOCK_HELD:-<unset>}"
alive=0
if [[ "$held" == *:* ]]; then
	mpid="${held##*:}"
	if [[ "$mpid" =~ ^[0-9]+$ ]] && kill -0 "$mpid" 2>/dev/null; then
		alive=1
	fi
fi
printf '%s alive=%s\n' "$held" "$alive" >>"$STUB_INCUS_LOG"
if [[ "${1:-}" == exec && "$*" == *"apt-daily.service"* && -n "${STUB_APT_MODE:-}" ]]; then
	node="$2"
	if [[ "$STUB_APT_MODE" == "busy" && "$node" == *"fw0"* ]]; then
		printf 'UNIT|apt-daily.service|3|activating\n'
	else
		printf 'UNIT|apt-daily.service|3|inactive\n'
	fi
	printf 'UNIT|apt-daily-upgrade.service|3|inactive\n'
	printf 'PS_OK\n'
	exit 0
fi
case "$*" in
*'pidof xpf-userspace-dp'*) printf '%s  /proc/9876/exe\n' "$STUB_HELPER_SHA" ;;
*) printf '%s  /proc/1234/exe\n' "$STUB_XPFD_SHA" ;;
esac
STUB_INCUS
chmod +x "$LOCK_WORK/bin/incus"

cat >"$LOCK_WORK/fake-gate.sh" <<'STUB_GATE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "${XPF_CLUSTER_LOCK_HELD:-<unset>}" >>"$STUB_GATE_LOG"
echo "  Failover test: 21 passed, 0 failed"
STUB_GATE
chmod +x "$LOCK_WORK/fake-gate.sh"

_17302_row_field() {
	python3 - "$LOCK_WORK/ledger" "$1" "$SCRIPT_DIR" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[3])
import ledger_compare as lc
rows = lc._sorted_rows([json.loads(l) for l in lc.load_ledger_text(sys.argv[1]).splitlines() if l.strip()])
print(rows[-1].get(sys.argv[2], "<missing>") if rows else "<no rows>")
PY
}

# 10h-1: Unwrapped recipe-shaped invocation (XPF_CLUSTER_LOCK_HELD unset) ->
# re-execs through with-cluster.sh ONCE (no double call after re-exec); gate
# AND every exe_check readback observe the exact same live cell marker.
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/wc.log" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
(
	env -u XPF_CLUSTER_LOCK_HELD -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_CLUSTER_LOCK="$lock_file" \
		XPF_EXE_READBACK_TRIES=1 \
		BPFRX_CLUSTER_ENV='' \
		STUB_WC_LOG="$LOCK_WORK/wc.log" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		STUB_XPFD_SHA="$lock_xpfd_sha" \
		STUB_HELPER_SHA="$lock_helper_sha" \
		bash "$LOCK_WORK/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env testenv --cluster \
			--require-helper-attestation \
			--node fake:fw0 --node-peer fake:fw1 \
			--build-exe "$LOCK_WORK/xpfd" --build-helper-exe "$LOCK_WORK/xpf-userspace-dp" \
			--ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >/dev/null 2>&1
)
rc_17302=$?
wc_lines=$([[ -f "$LOCK_WORK/wc.log" ]] && wc -l <"$LOCK_WORK/wc.log" || echo 0)
wc_entry=$([[ -f "$LOCK_WORK/wc.log" ]] && head -1 "$LOCK_WORK/wc.log" || echo "")
gate_held=$([[ -f "$LOCK_WORK/gate.log" ]] && head -1 "$LOCK_WORK/gate.log" || echo "")
incus_lines=$([[ -f "$LOCK_WORK/incus.log" ]] && wc -l <"$LOCK_WORK/incus.log" || echo 0)
if [[ -f "$LOCK_WORK/incus.log" ]]; then
	incus_mismatch=$(grep -cvF "${gate_held} alive=1" "$LOCK_WORK/incus.log" || true)
else
	incus_mismatch=99
fi
if [[ "$rc_17302" == "0" &&
	"$wc_lines" == "1" &&
	"$wc_entry" == "harness-result test-failover|bash" &&
	"$gate_held" == "${lock_file}:"* &&
	"$incus_lines" -ge 2 &&
	"$incus_mismatch" == "0" &&
	"$(_17302_row_field verdict)" == "PASS" &&
	"$(_17302_row_field exe_check)" == "MATCH" &&
	"$(_17302_row_field helper_exe_check)" == "MATCH" ]]; then
	ok "#17302: unwrapped --cluster run re-execs through with-cluster.sh once; measurement and exe_check share one live cell"
else
	bad "#17302: unwrapped --cluster run failed: rc=$rc_17302 wc_lines=$wc_lines entry='$wc_entry' gate_held='$gate_held' incus_lines=$incus_lines incus_mismatch=$incus_mismatch verdict=$(_17302_row_field verdict) exe=$(_17302_row_field exe_check) helper=$(_17302_row_field helper_exe_check)"
fi

# 10h-2: External re-entrant invocation (already inside a live ancestor cell) ->
# runs with-cluster.sh `-- true` preflight ONCE (zero re-exec of harness-result.sh)
# and attests directly under the outer cell's marker.
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/wc.log" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
(
	env -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_CLUSTER_LOCK="$lock_file" \
		XPF_CLUSTER_LOCK_HELD="${lock_file}:$$" \
		XPF_EXE_READBACK_TRIES=1 \
		BPFRX_CLUSTER_ENV='' \
		STUB_WC_LOG="$LOCK_WORK/wc.log" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		STUB_XPFD_SHA="$lock_xpfd_sha" \
		STUB_HELPER_SHA="$lock_helper_sha" \
		bash "$LOCK_WORK/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env testenv --cluster \
			--node fake:fw0 --node-peer fake:fw1 \
			--build-exe "$LOCK_WORK/xpfd" \
			--ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >/dev/null 2>&1
)
rc_reent=$?
wc_reent=$([[ -f "$LOCK_WORK/wc.log" ]] && wc -l <"$LOCK_WORK/wc.log" || echo 0)
wc_reent_entry=$([[ -f "$LOCK_WORK/wc.log" ]] && head -1 "$LOCK_WORK/wc.log" || echo "")
if [[ -f "$LOCK_WORK/incus.log" ]]; then
	incus_reent_mismatch=$(grep -cvF "${lock_file}:$$ alive=1" "$LOCK_WORK/incus.log" || true)
else
	incus_reent_mismatch=99
fi
if [[ "$rc_reent" == "0" && "$wc_reent" == "1" &&
	"$wc_reent_entry" == "harness-result test-failover|true" &&
	"$incus_reent_mismatch" == "0" &&
	"$(_17302_row_field verdict)" == "PASS" && "$(_17302_row_field exe_check)" == "MATCH" ]]; then
	ok "#17302: already-held live ancestor cell runs lock-free re-entrant preflight only (no nested re-exec)"
else
	bad "#17302: re-entrant run failed: rc=$rc_reent wc=$wc_reent entry='$wc_reent_entry' incus_mismatch=$incus_reent_mismatch verdict=$(_17302_row_field verdict)"
fi

# 10h-3: Stale/dead XPF_CLUSTER_LOCK_HELD marker is NOT trusted -> re-execs
# through with-cluster.sh and attests under the fresh live cell.
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/wc.log" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
true &
dead_pid=$!
wait "$dead_pid"
(
	env -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_CLUSTER_LOCK="$lock_file" \
		XPF_CLUSTER_LOCK_HELD="${lock_file}:${dead_pid}" \
		XPF_EXE_READBACK_TRIES=1 \
		BPFRX_CLUSTER_ENV='' \
		STUB_WC_LOG="$LOCK_WORK/wc.log" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		STUB_XPFD_SHA="$lock_xpfd_sha" \
		STUB_HELPER_SHA="$lock_helper_sha" \
		bash "$LOCK_WORK/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env testenv --cluster \
			--node fake:fw0 --node-peer fake:fw1 \
			--build-exe "$LOCK_WORK/xpfd" \
			--ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >/dev/null 2>&1
)
rc_stale=$?
wc_stale=$([[ -f "$LOCK_WORK/wc.log" ]] && wc -l <"$LOCK_WORK/wc.log" || echo 0)
wc_stale_entry=$([[ -f "$LOCK_WORK/wc.log" ]] && head -1 "$LOCK_WORK/wc.log" || echo "")
gate_stale_held=$([[ -f "$LOCK_WORK/gate.log" ]] && head -1 "$LOCK_WORK/gate.log" || echo "")
if [[ -f "$LOCK_WORK/incus.log" ]]; then
	incus_stale_mismatch=$(grep -cvF "${gate_stale_held} alive=1" "$LOCK_WORK/incus.log" || true)
else
	incus_stale_mismatch=99
fi
if [[ "$rc_stale" == "0" && "$wc_stale" == "1" &&
	"$wc_stale_entry" == "harness-result test-failover|bash" &&
	"$gate_stale_held" == "${lock_file}:"* &&
	"$gate_stale_held" != "${lock_file}:${dead_pid}" &&
	"$incus_stale_mismatch" == "0" ]]; then
	ok "#17302: stale/dead XPF_CLUSTER_LOCK_HELD re-execs into a live lock cell (fail-closed)"
else
	bad "#17302: stale marker failed: rc=$rc_stale wc=$wc_stale entry='$wc_stale_entry' gate_held='$gate_stale_held' dead_pid=$dead_pid incus_mismatch=$incus_stale_mismatch"
fi

# 10h-4: Negative controls — --hermetic and child --fixture do NOT acquire the
# cluster lock even when XPF_CLUSTER_LOCK_HELD is unset; verify BOTH rows.
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/wc.log" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
(
	env -u XPF_CLUSTER_LOCK_HELD -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_CLUSTER_LOCK="$lock_file" \
		STUB_WC_LOG="$LOCK_WORK/wc.log" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		bash "$LOCK_WORK/harness-result.sh" run \
			--gate test-wire-properties --adapter smoke-cells --env testenv --hermetic \
			--ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >/dev/null 2>&1
)
rc_herm=$?
(
	env -u XPF_CLUSTER_LOCK_HELD -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_CLUSTER_LOCK="$lock_file" \
		STUB_WC_LOG="$LOCK_WORK/wc.log" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		bash "$LOCK_WORK/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env testenv --cluster \
			--ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" --fixture >/dev/null 2>&1
)
rc_fix=$?
wc_neg=$([[ -f "$LOCK_WORK/wc.log" ]] && wc -l <"$LOCK_WORK/wc.log" || echo 0)
neg_scopes=$(python3 - "$LOCK_WORK/ledger" "$SCRIPT_DIR" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[2])
import ledger_compare as lc
rows = lc._sorted_rows([json.loads(l) for l in lc.load_ledger_text(sys.argv[1]).splitlines() if l.strip()])
print(",".join(f"{r.get('gate')}={r.get('measurement_scope')}" for r in rows))
PY
)
if [[ "$rc_herm" == "0" && "$rc_fix" == "0" && "$wc_neg" == "0" &&
	"$neg_scopes" == "test-wire-properties=hermetic,test-failover=hermetic" ]]; then
	ok "#17302: --hermetic and child --fixture runs do not enter with-cluster.sh (both rows hermetic)"
else
	bad "#17302: hermetic/fixture negative control failed: rc_herm=$rc_herm rc_fix=$rc_fix wc=$wc_neg scopes='$neg_scopes'"
fi

# 10h-5: Missing/non-executable with-cluster.sh fails closed (rc 2, no child,
# no incus, no ledger row).
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/wc.log" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
chmod -x "$LOCK_WORK/with-cluster.sh"
(
	env -u XPF_CLUSTER_LOCK_HELD -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_CLUSTER_LOCK="$lock_file" \
		STUB_WC_LOG="$LOCK_WORK/wc.log" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		bash "$LOCK_WORK/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env testenv --cluster \
			--ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >/dev/null 2>&1
)
rc_missing_wc=$?
chmod +x "$LOCK_WORK/with-cluster.sh"
missing_wc_rows=$(find "$LOCK_WORK/ledger" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l)
if [[ "$rc_missing_wc" == "2" && ! -e "$LOCK_WORK/gate.log" &&
	! -e "$LOCK_WORK/incus.log" && "$missing_wc_rows" == "0" ]]; then
	ok "#17302: non-executable with-cluster.sh fails closed (rc=2, no child, no incus, no row)"
else
	bad "#17302: missing/non-executable with-cluster.sh did not fail closed: rc=$rc_missing_wc gate=$([[ -e "$LOCK_WORK/gate.log" ]] && echo ran || echo untouched) incus=$([[ -e "$LOCK_WORK/incus.log" ]] && echo ran || echo untouched) rows=$missing_wc_rows"
fi

# 10h-5b: Missing/unreadable cluster-lock.sh fails closed (rc 2, no child,
# no incus, no ledger row).
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/wc.log" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
mv "$LOCK_WORK/cluster-lock.sh" "$LOCK_WORK/cluster-lock.sh.hidden"
(
	env -u XPF_CLUSTER_LOCK_HELD -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_CLUSTER_LOCK="$lock_file" \
		STUB_WC_LOG="$LOCK_WORK/wc.log" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		bash "$LOCK_WORK/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env testenv --cluster \
			--ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >/dev/null 2>&1
)
rc_missing_cl=$?
mv "$LOCK_WORK/cluster-lock.sh.hidden" "$LOCK_WORK/cluster-lock.sh"
missing_cl_rows=$(find "$LOCK_WORK/ledger" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l)
if [[ "$rc_missing_cl" == "2" && ! -e "$LOCK_WORK/gate.log" &&
	! -e "$LOCK_WORK/incus.log" && "$missing_cl_rows" == "0" ]]; then
	ok "#17302: missing/unreadable cluster-lock.sh fails closed (rc=2, no child, no incus, no row)"
else
	bad "#17302: missing cluster-lock.sh did not fail closed: rc=$rc_missing_cl gate=$([[ -e "$LOCK_WORK/gate.log" ]] && echo ran || echo untouched) incus=$([[ -e "$LOCK_WORK/incus.log" ]] && echo ran || echo untouched) rows=$missing_cl_rows"
fi

# 10h-5c: Sourcing harness-result.sh as a library and calling harness_result_run
# without a held lock must NOT replace the caller shell via exec (caller keeps
# executing after harness_result_run returns, with a single with-cluster.sh call).
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/wc.log" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
sourced_out=$(
	env -u XPF_CLUSTER_LOCK_HELD -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_CLUSTER_LOCK="$lock_file" \
		XPF_EXE_READBACK_TRIES=1 \
		BPFRX_CLUSTER_ENV='' \
		STUB_WC_LOG="$LOCK_WORK/wc.log" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		STUB_XPFD_SHA="$lock_xpfd_sha" \
		STUB_HELPER_SHA="$lock_helper_sha" \
		bash -c '
			source "$1/harness-result.sh"
			harness_result_run --gate test-failover --adapter smoke-cells --env testenv --cluster \
				--node fake:fw0 --node-peer fake:fw1 \
				--build-exe "$1/xpfd" --ledger "$1/ledger" \
				-- "$1/fake-gate.sh" >/dev/null 2>&1
			printf "CALLER_CONTINUED:%s\n" "$?"
		' _ "$LOCK_WORK"
)
wc_sourced=$([[ -f "$LOCK_WORK/wc.log" ]] && wc -l <"$LOCK_WORK/wc.log" || echo 0)
if [[ "$sourced_out" == "CALLER_CONTINUED:0" && "$wc_sourced" == "1" &&
	"$(_17302_row_field verdict)" == "PASS" && "$(_17302_row_field exe_check)" == "MATCH" ]]; then
	ok "#17302: sourced harness_result_run returns to caller instead of replacing shell via exec"
else
	bad "#17302: sourced harness_result_run failed: out='$sourced_out' wc=$wc_sourced verdict=$(_17302_row_field verdict)"
fi

# 10h-6: Real with-cluster.sh re-entrant preflight (#19165 cross-cluster refusal
# and #19114 XPF_CLUSTER_APT_QUIET=1 enforcement). Uses XPF_WITH_CLUSTER_TEST_MODE=1
# + XPF_WITH_CLUSTER_TEST_ROOT with real with-cluster.sh + staged $HARNESS_RESULT_LIB.
REAL_WC_ROOT="$LOCK_WORK/real-wc"
REAL_WC_LOCKS="$LOCK_WORK/real-wc-locks"
mkdir -p "$REAL_WC_ROOT/test/incus" "$REAL_WC_LOCKS/xpf-cluster-state"
cp "$HARNESS_RESULT_LIB" "$REAL_WC_ROOT/test/incus/harness-result.sh"
for _rf in with-cluster.sh cluster-lock.sh cluster-build-identity.sh cluster-env.sh \
	deploy-lib.sh vm-target-guard.sh ha-assurance-lib.sh \
	loss-userspace-cluster.env tcp-userspace-cluster.env; do
	cp "$SCRIPT_DIR/$_rf" "$REAL_WC_ROOT/test/incus/$_rf"
done
chmod +x "$REAL_WC_ROOT/test/incus/harness-result.sh" "$REAL_WC_ROOT/test/incus/with-cluster.sh"
real_loss_lock="$REAL_WC_LOCKS/xpf-cluster.lock"
real_loss_owner="$REAL_WC_LOCKS/xpf-cluster.owner"
real_loss_epoch="$REAL_WC_LOCKS/xpf-cluster-state/epoch"
printf 'epoch-sentinel-17302\n' >"$real_loss_epoch"

# 10h-6a: Re-entrant held loss lock + tcp BPFRX_CLUSTER_ENV -> refused rc=2 (#19165),
# gate does not run, incus does not run, no ledger row.
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
(
	cd "$REAL_WC_ROOT" && env -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_WITH_CLUSTER_TEST_MODE=1 \
		XPF_WITH_CLUSTER_TEST_ROOT="$REAL_WC_LOCKS" \
		XPF_CLUSTER_LOCK="$real_loss_lock" \
		XPF_CLUSTER_OWNER="$real_loss_owner" \
		XPF_CLUSTER_EPOCH="$real_loss_epoch" \
		XPF_CLUSTER_LOCK_HELD="${real_loss_lock}:$$" \
		XPF_CLUSTER_APT_QUIET=0 \
		XPF_EXE_READBACK_TRIES=1 \
		BPFRX_CLUSTER_ENV="test/incus/tcp-userspace-cluster.env" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		STUB_XPFD_SHA="$lock_xpfd_sha" \
		STUB_HELPER_SHA="$lock_helper_sha" \
		bash "$REAL_WC_ROOT/test/incus/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env tcp-userspace-cluster --cluster \
			--node tcp:xpf-tcp-fw0 --node-peer tcp:xpf-tcp-fw1 \
			--build-exe "$LOCK_WORK/xpfd" --ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >"$LOCK_WORK/real-19165.out" 2>&1
)
rc_19165=$?
rows_19165=$(find "$LOCK_WORK/ledger" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l)
if [[ "$rc_19165" == "2" && ! -e "$LOCK_WORK/gate.log" && ! -e "$LOCK_WORK/incus.log" &&
	"$rows_19165" == "0" ]] && grep -q 'REFUSED: BPFRX_CLUSTER_ENV=.*tcp-userspace-cluster.env is not the loss cluster' "$LOCK_WORK/real-19165.out"; then
	ok "#17302/#19165: re-entrant held loss lock refuses tcp BPFRX_CLUSTER_ENV (rc=2, no gate/incus/row)"
else
	bad "#17302/#19165: cross-cluster re-entrant check failed: rc=$rc_19165 gate=$([[ -e "$LOCK_WORK/gate.log" ]] && echo ran || echo untouched) incus=$([[ -e "$LOCK_WORK/incus.log" ]] && echo ran || echo untouched) rows=$rows_19165 out='$(tr '\n' '|' <"$LOCK_WORK/real-19165.out")'"
fi

# 10h-6b: Re-entrant held loss lock + XPF_CLUSTER_APT_QUIET=1 + busy apt -> refused rc=2 (#19114),
# gate does not run, no ledger row.
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
(
	cd "$REAL_WC_ROOT" && env -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_WITH_CLUSTER_TEST_MODE=1 \
		XPF_WITH_CLUSTER_TEST_ROOT="$REAL_WC_LOCKS" \
		XPF_CLUSTER_LOCK="$real_loss_lock" \
		XPF_CLUSTER_OWNER="$real_loss_owner" \
		XPF_CLUSTER_EPOCH="$real_loss_epoch" \
		XPF_CLUSTER_LOCK_HELD="${real_loss_lock}:$$" \
		XPF_CLUSTER_APT_QUIET=1 \
		STUB_APT_MODE=busy \
		XPF_EXE_READBACK_TRIES=1 \
		BPFRX_CLUSTER_ENV="test/incus/loss-userspace-cluster.env" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		STUB_XPFD_SHA="$lock_xpfd_sha" \
		STUB_HELPER_SHA="$lock_helper_sha" \
		bash "$REAL_WC_ROOT/test/incus/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env loss-userspace-cluster --cluster \
			--node loss:xpf-userspace-fw0 --node-peer loss:xpf-userspace-fw1 \
			--build-exe "$LOCK_WORK/xpfd" --ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >"$LOCK_WORK/real-19114-busy.out" 2>&1
)
rc_19114_busy=$?
rows_19114_busy=$(find "$LOCK_WORK/ledger" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l)
if [[ "$rc_19114_busy" == "2" && ! -e "$LOCK_WORK/gate.log" && "$rows_19114_busy" == "0" ]] &&
	grep -q 'apt-daily.service=activating' "$LOCK_WORK/real-19114-busy.out"; then
	ok "#17302/#19114: re-entrant held lock with XPF_CLUSTER_APT_QUIET=1 refuses busy apt (rc=2, no gate/row)"
else
	bad "#17302/#19114: busy apt re-entrant check failed: rc=$rc_19114_busy gate=$([[ -e "$LOCK_WORK/gate.log" ]] && echo ran || echo untouched) rows=$rows_19114_busy out='$(tr '\n' '|' <"$LOCK_WORK/real-19114-busy.out")'"
fi

# 10h-6c: Positive control — matching loss env + XPF_CLUSTER_APT_QUIET=1 + quiet apt
# passes cleanly without bumping the epoch (no second lock acquire).
rm -rf "$LOCK_WORK/ledger" "$LOCK_WORK/incus.log" "$LOCK_WORK/gate.log"
mkdir -p "$LOCK_WORK/ledger"
(
	cd "$REAL_WC_ROOT" && env -u XPF_HARNESS_RESULT_LOCK_CHECKED \
		PATH="$LOCK_WORK/bin:$PATH" \
		XPF_WITH_CLUSTER_TEST_MODE=1 \
		XPF_WITH_CLUSTER_TEST_ROOT="$REAL_WC_LOCKS" \
		XPF_CLUSTER_LOCK="$real_loss_lock" \
		XPF_CLUSTER_OWNER="$real_loss_owner" \
		XPF_CLUSTER_EPOCH="$real_loss_epoch" \
		XPF_CLUSTER_LOCK_HELD="${real_loss_lock}:$$" \
		XPF_CLUSTER_APT_QUIET=1 \
		STUB_APT_MODE=quiet \
		XPF_EXE_READBACK_TRIES=1 \
		BPFRX_CLUSTER_ENV="test/incus/loss-userspace-cluster.env" \
		STUB_INCUS_LOG="$LOCK_WORK/incus.log" \
		STUB_GATE_LOG="$LOCK_WORK/gate.log" \
		STUB_XPFD_SHA="$lock_xpfd_sha" \
		STUB_HELPER_SHA="$lock_helper_sha" \
		bash "$REAL_WC_ROOT/test/incus/harness-result.sh" run \
			--gate test-failover --adapter smoke-cells --env loss-userspace-cluster --cluster \
			--node loss:xpf-userspace-fw0 --node-peer loss:xpf-userspace-fw1 \
			--build-exe "$LOCK_WORK/xpfd" --ledger "$LOCK_WORK/ledger" \
			-- "$LOCK_WORK/fake-gate.sh" >"$LOCK_WORK/real-19114-quiet.out" 2>&1
)
rc_19114_quiet=$?
epoch_after=$(cat "$real_loss_epoch")
if [[ "$rc_19114_quiet" == "0" && "$epoch_after" == "epoch-sentinel-17302" &&
	"$(_17302_row_field verdict)" == "PASS" && "$(_17302_row_field exe_check)" == "MATCH" ]]; then
	ok "#17302/#19165/#19114: matching re-entrant cell with quiet apt passes lock-free without bumping epoch"
else
	bad "#17302/#19165/#19114: quiet re-entrant control failed: rc=$rc_19114_quiet epoch='$epoch_after' verdict=$(_17302_row_field verdict) out='$(tr '\n' '|' <"$LOCK_WORK/real-19114-quiet.out")'"
fi

# 10g. harness_exe_scope as a table. The three cells above drive it through the
#      wrapper; this pins the function so a wrapper change cannot quietly make
#      every row read `both`.
scope_is() {
	local got
	got=$(harness_exe_scope "$1" "$2" "$3")
	if [[ "$got" == "$4" ]]; then
		ok "exe_scope($1,'$2','$3') = $4"
	else
		bad "exe_scope($1,'$2','$3'): want $4 got $got"
	fi
}
scope_is hermetic "" "" "n/a"
scope_is hermetic "fake:fw1" "abc" "n/a"
scope_is cluster "fake:fw1" "abc" "both"
scope_is cluster "fake:fw1" "" "local-only"
scope_is cluster "" "" "local-only"

# A hermetic run records NOT-APPLICABLE -- distinct from UNAVAILABLE, because
# "there is no deployed binary" and "we could not read the deployed binary" are
# different facts.
[[ "$(python3 -c "
import json,sys
sys.path.insert(0, '$SCRIPT_DIR')
import ledger_compare as lc
rows=[json.loads(l) for l in lc.load_ledger_text('$LEDGER').splitlines() if l.strip()]
print([r['exe_check'] for r in rows if r['gate']=='fake-green'][0])
")" == "NOT-APPLICABLE" ]] &&
	ok "run wrapper: a hermetic run records NOT-APPLICABLE, not UNAVAILABLE" ||
	bad "run wrapper: hermetic run did not record NOT-APPLICABLE"

# Every row the wrapper wrote must satisfy the ledger contract.
if python3 "$SCRIPT_DIR/ledger_compare.py" --lint --ledger "$LEDGER" >/dev/null 2>&1; then
	ok "every row the run wrapper wrote passes ledger-lint"
else
	bad "rows written by the run wrapper do not pass ledger-lint"
	python3 "$SCRIPT_DIR/ledger_compare.py" --lint --ledger "$LEDGER" 2>&1 | sed 's/^/    /'
fi


# ── 11. wire-gate adapter (#9531) ────────────────────────────────────
#
# Canonical line: WIRE_GATE <gate> <PASS|FAIL|VOID> reason=<slug> <k=v...>.
# reason is `--` on PASS/FAIL, a design-§8 closed slug on VOID. The adapter
# transcribes; it never re-derives a verdict from metrics.
wire_log() { printf '%b' "$1" >"$LOG"; }
wire_field_is() {
	local label="$1" rc="$2" n="$3" want="$4" got
	got=$(adapt_field wire-gate "$rc" "$n")
	if [[ "$got" == "$want" ]]; then
		ok "wire-gate: $label"
	else
		bad "wire-gate: $label (field $n: want '$want', got '$got')"
	fi
}
wire_field_has() {
	local label="$1" rc="$2" n="$3" want="$4" got
	got=$(adapt_field wire-gate "$rc" "$n")
	if [[ "$got" == *"$want"* ]]; then
		ok "wire-gate: $label"
	else
		bad "wire-gate: $label (field $n does not contain '$want': '$got')"
	fi
}
DENY_OK='WIRE_GATE wire_policy_deny PASS reason=-- probe_offered=1000 probe_leaked=0 control_offered=1000 control_observed=1000\n'
wire_log "$DENY_OK"
wire_field_is "deny PASS transcribes" 0 1 "PASS"
wire_field_is "deny headline is probe_leaked" 0 3 "probe_leaked"
wire_field_is "deny direction lower-better" 0 4 "lower-better"
wire_field_has "deny metrics keep the offered counts" 0 5 "probe_offered=1000"
wire_log 'WIRE_GATE wire_policy_deny FAIL reason=-- probe_offered=1000 probe_leaked=7 control_offered=1000 control_observed=1000\n'
wire_field_is "deny FAIL transcribes" 0 1 "FAIL"
wire_field_has "deny FAIL keeps the leak count" 0 5 "probe_leaked=7"
wire_log 'WIRE_GATE wire_policy_deny VOID reason=capture-blind probe_offered=1000 probe_leaked=0 control_offered=1000 control_observed=0\n'
wire_field_is "deny VOID transcribes" 0 1 "VOID"
wire_field_is "deny VOID keeps the closed slug" 0 2 "capture-blind"
wire_field_has "deny VOID keeps measured metrics" 0 5 "control_observed=0"
wire_log 'WIRE_GATE wire_policy_deny VOID reason=env-void\n'
wire_field_is "early VOID with an empty map is legal" 0 1 "VOID"
wire_field_is "early VOID keeps env-void" 0 2 "env-void"
wire_log 'WIRE_GATE cc-rollback-arm-b VOID reason=row-timeout mid_present=0 mid_fwd_ok=0 post_gone=0 post_blocked=0 sess_gone=0\n'
wire_field_is "arm-b row-timeout VOID transcribes" 0 1 "VOID"
wire_field_is "arm-b VOID keeps row-timeout" 0 2 "row-timeout"
wire_log 'some noise, no verdict line\n'
wire_field_is "absent line is VOID, never a pass" 0 1 "VOID"
wire_field_has "absent line names the missing line" 0 2 "no \"WIRE_GATE"
ZONE_OK='WIRE_GATE wire_zone_matrix PASS reason=-- cells_measured=12 cells_failed=0 deny_cells=6 permit_cells=6 deny_leaked=0 permit_missing=0 control_missing=0 duplicate_frames=0 permit64_offered=60000 permit64_observed=60000 permit1400_offered=60000 permit1400_observed=60000 cksum_bad=0\n'
wire_log "$ZONE_OK"
wire_field_is "zone matrix PASS transcribes" 0 1 "PASS"
wire_field_is "zone matrix headline is cells_failed" 0 3 "cells_failed"
wire_field_has "zone matrix keeps duplicate metric" 0 5 "duplicate_frames=0"
wire_log 'WIRE_GATE wire_hostinbound_deny FAIL reason=-- cells_measured=2 syn_offered=2000 handshake_completed=1 refused_total=0 exposed_total=1 reply_frames=1 ctrl_offered=1500 ctrl_observed=1500 cksum_bad=0\n'
wire_field_is "host-inbound exposure FAIL transcribes" 0 1 "FAIL"
wire_field_is "host-inbound headline is exposed_total" 0 3 "exposed_total"
wire_field_has "host-inbound keeps reply frames" 0 5 "reply_frames=1"
wire_log 'WIRE_GATE wire_conntrack_lifecycle VOID reason=under-sampled created=1 witnessed=1 evicted=1 subj_absent=1 stale_present=0 exp_offered=999 exp_leaked=0 fresh_offered=1000 fresh_leaked=0 syn_offered=1500 syn_observed=1500 ctrl_sess=1 lifecycle_bad=0 cksum_bad=0\n'
wire_field_is "conntrack under-sample VOID transcribes" 0 1 "VOID"
wire_field_is "conntrack VOID keeps under-sampled" 0 2 "under-sampled"
wire_field_has "conntrack keeps lifecycle metric" 0 5 "lifecycle_bad=0"
wire_log 'WIRE_GATE wire_routing_separation PASS reason=-- probe_offered=1000 probe_leaked=0 control_offered=1500 control_observed=1500 cksum_bad=0 precommit_control_offered=1500 precommit_control_observed=1500 populated_offered=1500 populated_observed=1500 populated_control_offered=1500 populated_control_observed=1500 removed_offered=1000 removed_observed=0 removed_control_offered=1500 removed_control_observed=1500\n'
wire_field_is "routing separation PASS transcribes" 0 1 "PASS"
wire_field_is "routing separation headline is probe_leaked" 0 3 "probe_leaked"
wire_field_has "routing separation near-miss control is the scored control" 0 5 "control_offered=1500"
wire_field_has "routing separation retains precommit control as diagnostic" 0 5 "precommit_control_observed=1500"
wire_field_has "routing separation keeps populated positive leg" 0 5 "populated_observed=1500"
wire_log 'WIRE_GATE wire_routing_separation VOID reason=env-void probe_offered=0 probe_leaked=0 control_offered=0 control_observed=0 cksum_bad=0 precommit_control_offered=0 precommit_control_observed=0 populated_offered=0 populated_observed=0 populated_control_offered=0 populated_control_observed=0 removed_offered=0 removed_observed=0 removed_control_offered=0 removed_control_observed=0\n'
wire_field_is "routing separation early VOID transcribes" 0 1 "VOID"
wire_field_is "routing separation early VOID keeps env-void" 0 2 "env-void"
wire_field_has "routing separation early VOID keeps zero metrics" 0 5 "control_observed=0"
wire_log 'WIRE_GATE wire_nat_frag_needed PASS reason=-- probe_offered=3 snat_observed=3 error_generated=3 control_offered=2 control_observed=2 error_delivered=3 translated_quote=3 untranslated_leaks=0 mtu_confirmed=3 cksum_bad=0\n'
wire_field_is "nat frag-needed PASS transcribes" 0 1 "PASS"
wire_field_is "nat frag-needed headline is error_delivered" 0 3 "error_delivered"
wire_field_has "nat frag-needed keeps the quote metric" 0 5 "translated_quote=3"
wire_log 'WIRE_GATE wire_nat_frag_needed FAIL reason=-- probe_offered=3 snat_observed=3 error_generated=3 control_offered=2 control_observed=2 error_delivered=0 translated_quote=0 untranslated_leaks=0 mtu_confirmed=0 cksum_bad=0\n'
wire_field_is "nat frag-needed regression FAIL transcribes" 0 1 "FAIL"
wire_log 'WIRE_GATE wire_nat_frag_needed VOID reason=env-void probe_offered=3 snat_observed=0 error_generated=0 control_offered=2 control_observed=2 error_delivered=0 translated_quote=0 untranslated_leaks=0 mtu_confirmed=0 cksum_bad=0\n'
wire_field_is "nat frag-needed env-void transcribes" 0 1 "VOID"
wire_field_has "nat frag-needed env-void keeps the SNAT attribution leg" 0 5 "snat_observed=0"
wire_log 'WIRE_GATE wire_policy_deny PASS reason=-- probe_offered=1000 probe_leaked=0 control_offered=1000 control_observed=1000\nWIRE_GATE wire_appmatch_twins PASS reason=-- tcp80_offered=1\n'
wire_field_is "two gate IDs in one log is VOID" 0 1 "VOID"
wire_field_has "two gate IDs says why" 0 2 "distinct WIRE_GATE gate IDs"
wire_log 'WIRE_GATE wire_policy_deny PASS reason=policy_leak probe_offered=1000 probe_leaked=0 control_offered=1000 control_observed=1000\n'
wire_field_is "PASS carrying a slug is VOID" 0 1 "VOID"
wire_field_has "PASS-with-slug names the contract" 0 2 "must carry reason=--"
wire_log "$DENY_OK"
wire_field_is "PASS with rc!=0 is VOID (disagreement)" 1 1 "VOID"
wire_field_has "disagreement says so" 1 2 "disagree"
wire_log 'WIRE_GATE wire_policy_deny FAIL reason=-- probe_offered=1000 probe_leaked=7 control_offered=1000 control_observed=1000\n'
wire_field_is "FAIL stands whatever rc" 0 1 "FAIL"
wire_log 'WIRE_GATE wire_policy_deny PASS reason=-- probe_offered=1000 probe_leaked=0\n'
wire_field_is "PASS missing required keys is VOID" 0 1 "VOID"
wire_field_has "missing keys are named" 0 2 "control_offered,control_observed"
wire_log 'WIRE_GATE wire_policy_deny PASS reason=-- probe_offered=1000 probe_leaked=x control_offered=1000 control_observed=1000\n'
wire_field_is "PASS with a corrupt metric is VOID" 0 1 "VOID"
wire_log 'WIRE_GATE wire_policy_deny VOID reason=bogus\n'
wire_field_is "unknown VOID slug is VOID" 0 1 "VOID"
wire_field_has "unknown slug cites the closed taxonomy" 0 2 "closed taxonomy"
wire_log 'WIRE_GATE nope_gate PASS reason=-- a=1\n'
wire_field_is "unknown gate is refused, never defaulted" 0 1 "VOID"
wire_field_has "unknown gate says so" 0 2 "unknown gate nope_gate"
wire_log 'WIRE_GATE wire_appmatch_twins PASS reason=-- tcp80_offered=10000 tcp80_observed=10000 tcp8080_offered=1000 tcp8080_observed=0 udp53_offered=10000 udp53_observed=10000 udp5353_offered=1000 udp5353_observed=0 deny_leaked=0 permit_missing=0\n'
wire_field_is "appmatch PASS transcribes" 0 1 "PASS"
wire_field_is "appmatch headline is deny_leaked" 0 3 "deny_leaked"
wire_log 'WIRE_GATE test-host-inbound PASS reason=-- cells_passed=24 cells_failed=0 posture_passed=9 posture_failed=0\n'
wire_field_is "host-inbound PASS transcribes" 0 1 "PASS"
wire_field_is "host-inbound headline is cells_failed" 0 3 "cells_failed"
wire_field_has "host-inbound carries posture split" 0 5 "posture_passed=9"
wire_log 'WIRE_GATE test-host-inbound PASS reason=-- cells_passed=24 cells_failed=0\n'
wire_field_is "host-inbound without posture split voids" 0 1 "VOID"
wire_log 'WIRE_GATE cc-rollback-arm-b PASS reason=-- mid_present=1 mid_fwd_ok=1 post_gone=1 post_blocked=1 sess_gone=1\n'
wire_field_is "arm-b PASS transcribes" 0 1 "PASS"
wire_field_is "arm-b headline is sess_gone" 0 3 "sess_gone"
wire_log 'WIRE_GATE cc-rollback-arm-b FAIL reason=-- mid_present=1 mid_fwd_ok=1 post_gone=1 post_blocked=0 sess_gone=0\n'
wire_field_is "arm-b stale-permit shape transcribes FAIL" 0 1 "FAIL"
wire_field_is "arm-b FAIL headline is sess_gone" 0 3 "sess_gone"
wire_log 'WIRE_GATE cc-rollback-arm-b VOID reason=harness-void mid_present=1 mid_fwd_ok=1 post_gone=0 post_blocked=0 sess_gone=0\n'
wire_field_is "arm-b VOID transcribes" 0 1 "VOID"
wire_field_is "arm-b VOID keeps the closed slug" 0 2 "harness-void"
wire_field_has "arm-b VOID keeps measured stage flags" 0 5 "mid_fwd_ok=1"
wire_log 'WIRE_GATE cc-rollback-arm-a FAIL reason=-- mid_blocked=1 post_present=1 post_fwd_ok=0\n'
wire_field_is "arm-a FAIL transcribes" 0 1 "FAIL"
wire_field_is "arm-a headline is post_fwd_ok" 0 3 "post_fwd_ok"
# ── #11769: CoS gate adapter ─────────────────────────────────────────
#
# The five harnesses transcribe their native verdict into a single terminal
# COS_GATE line. These fixtures pin each headline and all fail-closed refusal
# cases without a cluster.
cos_log() { printf '%b' "$1" >"$LOG"; }
cos_field_is() {
	local label="$1" rc="$2" n="$3" want="$4" got
	got=$(adapt_field cos-gate "$rc" "$n")
	if [[ "$got" == "$want" ]]; then
		ok "cos-gate: $label"
	else
		bad "cos-gate: $label (field $n: want '$want', got '$got')"
	fi
}
cos_field_has() {
	local label="$1" rc="$2" n="$3" want="$4" got
	got=$(adapt_field cos-gate "$rc" "$n")
	if [[ "$got" == *"$want"* ]]; then
		ok "cos-gate: $label"
	else
		bad "cos-gate: $label (field $n missing '$want': '$got')"
	fi
}
COS_HEADROOM_METRICS='classes_failed_total=0 strict_sum_class_avg_mbps=3000 surplus_sum_class_avg_mbps=3100 paired_sum_class_avg_delta_mbps=100 paired_sum_class_avg_delta_pct=3.333 classes_failed_strict=0 classes_failed_surplus=0 max_gap_strict=0.01 max_gap_surplus=0.02'
cos_log 'COS_GATE cos-simul-load-smoke PASS reason=-- aggregate_gbps=22.375\n'
cos_field_is "simul-load PASS and headline" 0 1 PASS
cos_field_is "simul-load aggregate headline" 0 3 aggregate_gbps
cos_log 'COS_GATE cos-simul-load-smoke FAIL reason=-- aggregate_gbps=18.5\n'
cos_field_is "simul-load measured FAIL" 1 1 FAIL
cos_log 'COS_GATE cos-simul-load-smoke VOID reason=generator-evidence-invalid\n'
cos_field_is "simul-load missing generator evidence VOID" 2 1 VOID

cos_log 'COS_GATE cos-gate1-small-four-alone PASS reason=-- min_shape_pct=96.2\n'
cos_field_is "Gate 1 PASS headline" 0 3 min_shape_pct
cos_log 'COS_GATE cos-gate1-small-four-alone FAIL reason=-- min_shape_pct=94.9\n'
cos_field_is "Gate 1 measured FAIL" 1 1 FAIL
cos_log 'COS_GATE cos-gate1-small-four-alone VOID reason=generator-evidence-invalid\n'
cos_field_is "Gate 1 missing evidence VOID" 2 1 VOID

cos_log 'COS_GATE cos-be-contention-harness PASS reason=-- cells_failed=0\n'
cos_field_is "BE contention PASS headline" 0 3 cells_failed
cos_log 'COS_GATE cos-be-contention-harness FAIL reason=-- cells_failed=2\n'
cos_field_is "BE contention measured FAIL" 1 1 FAIL
cos_log 'COS_GATE cos-be-contention-harness VOID reason=validator-invalid\n'
cos_field_is "validator rc 2 is VOID" 2 1 VOID

cos_log 'COS_GATE fairness-cos-class-sweep PASS reason=-- max_gap=0.043\n'
cos_field_is "class sweep PASS headline" 0 3 max_gap
cos_log 'COS_GATE fairness-cos-class-sweep FAIL reason=-- max_gap=0.071\n'
cos_field_is "class sweep measured FAIL" 1 1 FAIL
cos_log 'COS_GATE fairness-cos-class-sweep VOID reason=error-row\n'
cos_field_is "sweep ERROR row is VOID" 2 1 VOID

cos_log "COS_GATE fairness-cos-throughput-headroom PASS reason=-- $COS_HEADROOM_METRICS\n"
cos_field_is "headroom PASS headline" 0 3 classes_failed_total
cos_field_has "headroom keeps paired delta diagnostic" 0 5 paired_sum_class_avg_delta_mbps=100
cos_log "COS_GATE fairness-cos-throughput-headroom FAIL reason=-- classes_failed_total=1 strict_sum_class_avg_mbps=3000 surplus_sum_class_avg_mbps=3100 paired_sum_class_avg_delta_mbps=100 paired_sum_class_avg_delta_pct=3.333 classes_failed_strict=1 classes_failed_surplus=0 max_gap_strict=0.06 max_gap_surplus=0.02\n"
cos_field_is "headroom fairness failure is FAIL" 1 1 FAIL
cos_log 'COS_GATE fairness-cos-throughput-headroom VOID reason=unpaired-rows\n'
cos_field_is "headroom unpaired rows are VOID" 2 1 VOID
cos_log 'COS_GATE fairness-cos-throughput-headroom VOID reason=scenarios-incomplete\n'
cos_field_is "headroom missing scenario is VOID" 2 1 VOID

cos_log 'no verdict line\n'
cos_field_is "missing verdict line is VOID" 0 1 VOID
cos_field_has "missing verdict names absent line" 0 2 "no COS_GATE"
cos_log 'COS_GATE nope PASS reason=-- metric=1\n'
cos_field_is "unknown gate is VOID" 0 1 VOID
cos_field_has "unknown gate refusal is explicit" 0 2 "unknown gate nope"
cos_log 'COS_GATE cos-simul-load-smoke PASS reason=-- aggregate_gbps=1\nCOS_GATE cos-simul-load-smoke FAIL reason=-- aggregate_gbps=0\n'
cos_field_is "conflicting verdict lines are VOID" 1 1 VOID
cos_log 'COS_GATE cos-simul-load-smoke PASS reason=-- aggregate_gbps=bad\n'
cos_field_is "malformed metric is VOID" 0 1 VOID
cos_log 'COS_GATE cos-simul-load-smoke PASS reason=--\n'
cos_field_is "missing headline is VOID" 0 1 VOID
cos_field_has "missing headline names required metric" 0 2 aggregate_gbps
cos_log 'COS_GATE cos-simul-load-smoke PASS reason=-- aggregate_gbps=1\n'
cos_field_is "PASS with nonzero rc is VOID" 1 1 VOID
cos_field_has "PASS rc disagreement is explicit" 1 2 disagree
cos_log 'COS_GATE cos-simul-load-smoke VOID reason=--\n'
cos_field_is "VOID without a reason slug remains VOID" 0 1 VOID

# Exercise each runnable harness' explicit no-cluster selftest path, not just
# a hand-authored adapter line. The mode exits before traffic or config changes.
for harness_gate in \
	"cos-simul-load-smoke.sh cos-simul-load-smoke" \
	"cos-gate1-small-four-alone.sh cos-gate1-small-four-alone" \
	"cos-be-contention-harness.sh cos-be-contention-harness" \
	"fairness-cos-class-sweep.sh fairness-cos-class-sweep" \
	"fairness-cos-throughput-headroom.sh fairness-cos-throughput-headroom"; do
	read -r harness gate <<<"$harness_gate"
	out=$(BPFRX_CLUSTER_ENV="$SCRIPT_DIR/loss-userspace-cluster.env" COS_GATE_SELFTEST=1 \
		"$SCRIPT_DIR/$harness" 2>&1)
	rc=$?
	if [[ "$rc" == 0 && "$out" == *"COS_GATE $gate PASS reason=--"* ]] &&
		[[ $(grep -c '^COS_GATE ' <<<"$out") == 1 ]]; then
		ok "$harness emits one well-formed COS_GATE selftest line"
	else
		bad "$harness selftest output/rc invalid: rc=$rc output='$out'"
	fi
done
headroom_env_out=$(BPFRX_CLUSTER_ENV="$SCRIPT_DIR/tcp-userspace-cluster.env" \
	COS_GATE_SELFTEST=1 "$SCRIPT_DIR/fairness-cos-throughput-headroom.sh" 2>&1)
headroom_env_rc=$?
if [[ "$headroom_env_rc" == 2 &&
	"$headroom_env_out" == "COS_GATE fairness-cos-throughput-headroom VOID reason=unsupported-cluster-env" ]]; then
	ok "headroom refuses non-loss cluster env before selftest or config changes"
else
	bad "headroom accepted non-loss cluster env: rc=$headroom_env_rc output='$headroom_env_out'"
fi

sweep_env_out=$(BPFRX_CLUSTER_ENV="$SCRIPT_DIR/tcp-userspace-cluster.env" \
	COS_GATE_SELFTEST=1 "$SCRIPT_DIR/fairness-cos-class-sweep.sh" 2>&1)
sweep_env_rc=$?
if [[ "$sweep_env_rc" == 2 &&
	"$sweep_env_out" == "COS_GATE fairness-cos-class-sweep VOID reason=unsupported-cluster-env" ]]; then
	ok "class sweep refuses non-loss cluster env before selftest or telemetry"
else
	bad "class sweep accepted non-loss cluster env: rc=$sweep_env_rc output='$sweep_env_out'"
fi

sweep_target_line=$(grep -F 'target_v4=%s' "$SCRIPT_DIR/fairness-cos-class-sweep.sh" || :)
if [[ "$sweep_target_line" == *'"$TARGET"'* ]]; then
	ok "class sweep records the actual TARGET override in measurement provenance"
else
	bad "class sweep provenance does not use actual TARGET: $sweep_target_line"
fi
headroom_target_line=$(grep -F 'target: `%s`' "$SCRIPT_DIR/fairness-cos-throughput-headroom.sh" || :)
if [[ "$headroom_target_line" == *'"$TARGET"'* ]] &&
	grep -Fq 'env TARGET="$TARGET"' "$SCRIPT_DIR/fairness-cos-throughput-headroom.sh"; then
	ok "headroom passes and records its actual TARGET override"
else
	bad "headroom does not pass and record actual TARGET: $headroom_target_line"
fi
if grep -Fq 'source "${SCRIPT_DIR}/cluster-env.sh"' "$SCRIPT_DIR/fairness-harness.sh" &&
	grep -Fq 'TARGET=${1:-${IPERF_TARGET4:-}}' "$SCRIPT_DIR/fairness-harness.sh" &&
	! grep -Fq '172.16.80.200' "$SCRIPT_DIR/fairness-harness.sh"; then
	ok "standalone fairness harness defaults to cluster-env IPERF_TARGET4"
else
	bad "standalone fairness harness retains a stale target default"
fi

# Exercise the native simul-load reducer with generator JSON/.rc artifacts.
# This bypasses only generator launch, not the reducer or its gate evaluation.
sim_reducer_root="$WORK/simul-reducer"
python3 - "$sim_reducer_root" <<'PY'
import json
import os
import sys

root = sys.argv[1]
base = {
    5201: 0.08, 5202: 0.5, 5203: 1.0, 5204: 2.0,
    5205: 0.1, 5206: 0.1, 5207: 0.1, 5208: 0.1,
    5209: 0.1, 5210: 0.1, 5211: 1.0,
}
for scenario in ("pass", "fail", "void"):
    directory = os.path.join(root, scenario)
    os.makedirs(directory)
    values = dict(base)
    if scenario == "fail":
        values[5201] = 0.05
    for port, gbps in values.items():
        if scenario == "void" and port == 5211:
            continue
        bps = round(gbps * 1_000_000_000)
        payload = {
            "end": {
                "streams": [
                    {"sender": {"bits_per_second": bps // 12}}
                    for _ in range(12)
                ],
                "sum_received": {"bits_per_second": bps},
                "sum_sent": {"bits_per_second": bps, "retransmits": 0},
            }
        }
        with open(os.path.join(directory, f"sim_{port}.json"), "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        with open(os.path.join(directory, f"sim_{port}.rc"), "w", encoding="utf-8") as fh:
            fh.write("0\n")
PY
for scenario_rc in "pass 0 PASS" "fail 1 FAIL" "void 2 VOID"; do
	read -r scenario want_rc want_verdict <<<"$scenario_rc"
	out=$(env -u COS_GATE_SELFTEST COS_GATE_REDUCER_SELFTEST=1 \
		ART="$sim_reducer_root/$scenario" \
		"$SCRIPT_DIR/cos-simul-load-smoke.sh" 2>&1)
	rc=$?
	line=$(grep '^COS_GATE cos-simul-load-smoke ' <<<"$out" || true)
	cos_log "$line"$'\n'
	got_verdict=$(adapt_field cos-gate "$rc" 1)
	if [[ "$rc" == "$want_rc" && "$got_verdict" == "$want_verdict" &&
		$(grep -c '^COS_GATE ' <<<"$out") == 1 ]]; then
		ok "simul-load native reducer $scenario fixture => $want_verdict"
	else
		bad "simul-load native reducer $scenario fixture: rc=$rc verdict=$got_verdict line='$line'"
	fi
done

# ── #18772: the deployed deb version vs the deploying checkout ───────
dbm_fails=""
for row in "0.0.29598+g36a70dfd0253|36a70dfd0253aaaaaaaaaaaaaaaaaaaaaaaaaaaa|match" \
	"0.0.29598+g36a70dfd0253|36a70dfd0253aaaaaaaaaaaaaaaaaaaaaaaaaaaa-dirty|match" \
	"0.0.29598+g36a70dfd0253|1b3c89ceb8a4aaaaaaaaaaaaaaaaaaaaaaaaaaaa|mismatch" \
	"0.0.29596|36a70dfd0253aaaaaaaaaaaaaaaaaaaaaaaaaaaa|unknown" \
	"|36a70dfd0253aaaaaaaaaaaaaaaaaaaaaaaaaaaa|unknown" \
	"0.0.29598+g36a70dfd0253|unknown|mismatch"; do
	IFS='|' read -r dv gs want <<<"$row"
	got=$(harness_deb_build_match "$dv" "$gs")
	[[ "$got" == "$want" ]] || dbm_fails+=" [$dv vs $gs: $got, want $want]"
done
rm -rf "$LEDGER"
harness_result_emit "${emit_base[@]}" --gate g --env e --verdict PASS \
	--headline-metric m --headline-direction higher-better --metrics "m=1" \
	--deb-version 0.0.29598+g36a70dfd0253 --deb-build-match mismatch >/dev/null 2>&1
[[ "$(last_row_field deb_version)" == 0.0.29598+g36a70dfd0253 && "$(last_row_field deb_build_match)" == mismatch ]] ||
	dbm_fails+=" [row fields: $(last_row_field deb_version)/$(last_row_field deb_build_match)]"
if [[ -z "$dbm_fails" ]]; then
	ok "#18772: deb_build_match compares the deb's +g<sha> with build_git_sha, and the row carries deb_version and the verdict"
else
	bad "#18772: deb version attestation wrong:$dbm_fails"
fi

# ── #19521: mid-run abort after measured FAIL must stay FAIL, not VOID ──
# Acceptance fixture: a counted `  FAIL  ` cell followed by `FATAL: phase2:
# fw0 is not primary` and no summary line (exiting rc=2 from die()). Both
# smoke adapters must classify FAIL with observed counts, and harness_result_run
# must record a FAIL row and return rc=1 (never rc=2 / VOID).
printf '%s\n' \
	'  PASS  fw0 is primary for all RGs' \
	'  PASS  phase1: fw1 took over as primary (1s)' \
	'  FAIL  phase1: could not restore fw0 as primary within 60s (last refusal: RG0: barrier fenced)' \
	'FATAL: phase2: fw0 is not primary — cannot proceed' >"$LOG"
expect_field "#19521: smoke-cells preserves FAIL on summary-less mid-run abort after FAIL cell" smoke-cells 2 1 FAIL
expect_field "#19521: smoke-cells recovered FAIL carries empty void_reason" smoke-cells 2 2 ""
expect_field "#19521: smoke-cells recovered FAIL counts observed cells" smoke-cells 2 5 "cells_passed=2 cells_failed=1"
expect_field "#19521: ha-smoke preserves FAIL on summary-less mid-run abort after FAIL cell" ha-smoke 2 1 FAIL
expect_field "#19521: ha-smoke recovered FAIL counts observed cells" ha-smoke 2 5 "cells_passed=2 cells_failed=1"
# F-158 precedence control: exit 77 is whole-run invocation VOID (e.g.
# shared-cluster lock contention invalidating the sampling window) and must
# stay VOID even when a preceding `  FAIL  ` line is in the log.
expect_field "#19521: smoke-cells keeps F-158 rc=77 invocation VOID even with a FAIL line" smoke-cells 77 1 VOID
expect_field "#19521: ha-smoke keeps F-158 rc=77 invocation VOID even with a FAIL line" ha-smoke 77 1 VOID

rm -rf "$LEDGER"
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  PASS  fw0 is primary for all RGs"
echo "  PASS  phase1: fw1 took over as primary (1s)"
echo "  FAIL  phase1: could not restore fw0 as primary within 60s (last refusal: RG0: barrier fenced)"
echo "FATAL: phase2: fw0 is not primary — cannot proceed" >&2
exit 2
FAKE
run_wrapper --gate fake-ha-crash-midabort --adapter smoke-cells -- "$WORK/fake-gate.sh"
rc=$?
if [[ "$rc" == "1" && "$(last_row_field verdict)" == "FAIL" ]]; then
	ok "#19521: run wrapper turns summary-less FAIL+FATAL (child rc=2) into FAIL row with rc=1"
else
	bad "#19521: run wrapper misclassified summary-less FAIL+FATAL: rc=$rc verdict=$(last_row_field verdict)"
fi

# Distinct non-VOID failure codes (e.g. rc=3 divergence) stay intact on FAIL.
rm -rf "$LEDGER"
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  PASS  fw0 is primary for all RGs"
echo "  FAIL  phase1: ownership divergence"
echo "FATAL[DIVERGENCE]: phase1: primary/peer mismatch" >&2
exit 3
FAKE
run_wrapper --gate fake-ha-crash-rc3 --adapter smoke-cells -- "$WORK/fake-gate.sh"
rc=$?
if [[ "$rc" == "3" && "$(last_row_field verdict)" == "FAIL" ]]; then
	ok "#19521: run wrapper preserves distinct non-VOID rc=3 on recovered FAIL"
else
	bad "#19521: run wrapper altered rc=3 on recovered FAIL: rc=$rc verdict=$(last_row_field verdict)"
fi

# Negative control: summary-less abort with PASS cells only (no FAIL cell)
# must remain VOID (rc=2) with its FATAL cause intact.
printf '%s\n' \
	'  PASS  fw0 is primary for all RGs' \
	'  PASS  iperf3 target reachable (172.16.80.202)' \
	'FATAL: phase1: iperf3 failed to start' >"$LOG"
expect_field "#19521: smoke-cells keeps VOID when summary is absent and no FAIL cell exists" smoke-cells 2 1 VOID
if [[ "$(adapt_field smoke-cells 2 2)" == *"FATAL: phase1: iperf3 failed to start"* ]]; then
	ok "#19521: smoke-cells VOID without FAIL cell keeps its FATAL abort cause"
else
	bad "#19521: smoke-cells VOID lost its FATAL abort cause: $(adapt_field smoke-cells 2 2)"
fi
expect_field "#19521: ha-smoke keeps VOID when summary is absent and no FAIL cell exists" ha-smoke 2 1 VOID

# Negative control: non-cell FAIL prose and blank `  FAIL  ` lines must NOT
# trigger FAIL recovery when no summary line exists.
printf '%s\n' \
	'  PASS  fw0 is primary for all RGs' \
	'  FAIL  ' \
	'FATAL: FAIL during preflight setup' >"$LOG"
expect_field "#19521: smoke-cells ignores non-cell FAIL prose and blank FAIL marker -> VOID" smoke-cells 2 1 VOID
expect_field "#19521: ha-smoke ignores non-cell FAIL prose and blank FAIL marker -> VOID" ha-smoke 2 1 VOID

rm -rf "$LEDGER"
mkfake <<'FAKE'
#!/usr/bin/env bash
echo "  PASS  fw0 is primary for all RGs"
echo "FATAL: phase1: iperf3 failed to start" >&2
exit 2
FAKE
run_wrapper --gate fake-ha-crash-preflight-void --adapter smoke-cells -- "$WORK/fake-gate.sh"
rc=$?
if [[ "$rc" == "2" && "$(last_row_field verdict)" == "VOID" ]]; then
	ok "#19521: run wrapper preserves VOID (rc=2) on preflight abort with no FAIL cells"
else
	bad "#19521: run wrapper misclassified preflight VOID: rc=$rc verdict=$(last_row_field verdict)"
fi

# Real test-ha-crash.sh hermetic regression: exercise
#   1. preflight die() (VOID, rc=2, no summary),
#   2. mid-run phase2 not-primary after failed restore (FAIL, rc=1, 1 summary),
#   3. mid-run phase2 iperf3 start failure with clean phase1 (VOID, rc=2, no summary),
#   4. mid-run phase2 iperf3 start failure after phase1 FAIL (die() FAIL>0 -> FAIL, rc=1, 1 summary),
#   5. unexpected set -e abort after FAIL>0 (cleanup() fallback -> FAIL, rc=1, 1 summary).
ha_crash_work="$WORK/ha-crash-19521"
mkdir -p "$ha_crash_work/bin"
cat >"$ha_crash_work/bin/sleep" <<'STUB_SLEEP'
#!/usr/bin/env bash
state="${HA_CRASH_STATE:-}"
if [[ -n "$state" && -f "$state/clock" ]]; then
	sec="${1:-1}"
	sec="${sec%%.*}"
	case "$sec" in ''|*[!0-9]*) sec=1 ;; esac
	cur=$(cat "$state/clock")
	echo $((cur + sec)) >"$state/clock"
fi
exit 0
STUB_SLEEP
chmod +x "$ha_crash_work/bin/sleep"

cat >"$ha_crash_work/bin/date" <<'STUB_DATE'
#!/usr/bin/env bash
state="${HA_CRASH_STATE:-}"
if [[ -n "$state" && -f "$state/clock" ]]; then
	cur=$(cat "$state/clock")
	case "${1:-}" in
	+%s) printf '%s\n' "$cur"; exit 0 ;;
	+%s.%N) printf '%s.000000000\n' "$cur"; exit 0 ;;
	esac
fi
exec /bin/date "$@"
STUB_DATE
chmod +x "$ha_crash_work/bin/date"

cat >"$ha_crash_work/bin/incus" <<'STUB_INCUS'
#!/usr/bin/env bash
set -euo pipefail
state="${HA_CRASH_STATE:?}"
scenario="${HA_CRASH_SCENARIO:?}"
sub="${1:-}"
shift || true
case "$sub" in
list)
	exit 0
	;;
info)
	inst="${1:-}"
	if [[ "$scenario" == "preflight-down" && "$inst" == "fw0" ]]; then
		echo "Status: STOPPED"
	elif [[ -f "$state/fw0.stopped" && "$inst" == "fw0" ]]; then
		echo "Status: STOPPED"
	else
		echo "Status: RUNNING"
	fi
	exit 0
	;;
stop)
	: >"$state/fw0.stopped"
	echo "fw1" >"$state/owner"
	exit 0
	;;
start)
	rm -f "$state/fw0.stopped"
	: >"$state/fw0.restarted"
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
	cat)
		if [[ "${2:-}" == "/proc/uptime" ]]; then
			printf '100.0 100.0\n'
		elif [[ "${2:-}" == "/tmp/iperf3-ha-crash.log" ]]; then
			for sec in $(seq 0 29); do
				nxt=$((sec + 1))
				if (( sec == 14 )); then
					bps=0
					sum_bps=0
				else
					bps=4000000000
					sum_bps=16000000000
				fi
				printf '{"event":"interval","data":{"streams":[{"socket":5,"start":%d,"end":%d,"bits_per_second":%d},{"socket":7,"start":%d,"end":%d,"bits_per_second":%d},{"socket":9,"start":%d,"end":%d,"bits_per_second":%d},{"socket":11,"start":%d,"end":%d,"bits_per_second":%d}],"sum":{"start":%d,"end":%d,"bits_per_second":%d}}}\n' \
					"$sec" "$nxt" "$bps" "$sec" "$nxt" "$bps" "$sec" "$nxt" "$bps" "$sec" "$nxt" "$bps" "$sec" "$nxt" "$sum_bps"
			done
		fi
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
		"show configuration system ntp")
			printf 'server 1.2.3.4;\n'
			;;
		"show chassis cluster status")
			if [[ "$owner" == "fw0" ]]; then
				r0=primary; r1=secondary
			else
				r0=secondary; r1=primary
			fi
			for rg in 0 1 2; do
				printf 'Redundancy group: %d , Failover count: 1\n' "$rg"
				printf 'node0  200      %-14s no       no       None\n' "$r0"
				printf 'node1  100      %-14s no       no       None\n' "$r1"
			done
			;;
		"request chassis cluster failover redundancy-group "*)
			echo "fw0" >"$state/owner"
			: >"$state/phase1.restored"
			printf 'Initiated manual failover\n'
			;;
		"show security flow session "*)
			if [[ "$scenario" == "phase2-iperf-fail-after-phase1-fail" ]]; then
				printf 'Session ID: 1\n'
			else
				printf 'Session ID: 1\nSession ID: 2\nSession ID: 3\nSession ID: 4\n'
			fi
			;;
		esac
		exit 0
		;;
	bash)
		body="${3:-}"
		if [[ "$scenario" == "phase1-tcp-set-e-fail" && -f "$state/fw0.stopped" && "$body" == *"/dev/tcp/"* ]]; then
			exit 1
		fi
		if [[ "$body" == *"--json-stream"* ]]; then
			: >"$state/iperf.running"
			exit 0
		fi
		if [[ "$body" == *"kill -0"* && "$body" == *"/proc/"* ]]; then
			if [[ ( "$scenario" == "phase2-iperf-fail-clean" || "$scenario" == "phase2-iperf-fail-after-phase1-fail" ) && -f "$state/phase1.restored" ]]; then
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
chmod +x "$ha_crash_work/bin/incus"

cat >"$ha_crash_work/cluster.env" <<'ENVEOF'
INCUS_REMOTE=""
FW0=fw0
FW1=fw1
CLUSTER_LAN_HOST=lan-host
IPERF_TARGET4=172.16.80.202
ENVEOF

run_real_ha_crash_scenario() {
	local scenario="$1" restore_wait="${2:-0}" st="$ha_crash_work/state-$1" out_file="$ha_crash_work/out-$1.log"
	rm -rf "$st"
	mkdir -p "$st"
	echo "fw0" >"$st/owner"
	echo "1700000000" >"$st/clock"
	local lock="$ha_crash_work/lock-$1"
	: >"$lock"
	(
		export PATH="$ha_crash_work/bin:$PATH"
		export HA_CRASH_STATE="$st"
		export HA_CRASH_SCENARIO="$scenario"
		export BPFRX_CLUSTER_ENV="$ha_crash_work/cluster.env"
		export XPF_CLUSTER_LOCK="$lock"
		export XPF_CLUSTER_OWNER="$ha_crash_work/owner-$1"
		export XPF_CLUSTER_EPOCH="$ha_crash_work/epoch-$1"
		export XPF_CLUSTER_LOCK_HELD="${lock}:$$"
		export XPF_CLUSTER_APT_QUIET=0
		export XPF_REQUIRE_HUGEPAGES=0
		export XPF_FAILOVER_CLOCK_SAMPLES=1
		export XPF_FAILOVER_CLOCK_BUDGET_S=1
		export RESTORE_FW0_WAIT="$restore_wait"
		export CRASH_CYCLES=1
		bash "$SCRIPT_DIR/test-ha-crash.sh"
	) >"$out_file" 2>&1
}

hc_rc=0
run_real_ha_crash_scenario "preflight-down" 0 || hc_rc=$?
cp "$ha_crash_work/out-preflight-down.log" "$LOG"
if [[ "$hc_rc" == "2" && "$(adapt_field smoke-cells "$hc_rc" 1)" == "VOID" ]] &&
	! grep -qE '[0-9]+ passed, [0-9]+ failed' "$LOG"; then
	ok "#19521: real test-ha-crash.sh preflight die() exits 2 without summary -> VOID"
else
	bad "#19521: real test-ha-crash.sh preflight die() wrong: rc=$hc_rc verdict=$(adapt_field smoke-cells "$hc_rc" 1) tail=$(tail -n 5 "$LOG" | tr '\n' '|')"
fi

hc_rc=0
run_real_ha_crash_scenario "phase2-not-primary" 0 || hc_rc=$?
cp "$ha_crash_work/out-phase2-not-primary.log" "$LOG"
if [[ "$hc_rc" == "1" && "$(adapt_field smoke-cells "$hc_rc" 1)" == "FAIL" ]] &&
	[[ $(grep -cE '[0-9]+ passed, [0-9]+ failed' "$LOG") -eq 1 ]] &&
	grep -q 'HA crash test: .* passed, 2 failed' "$LOG" &&
	grep -q '  FAIL  phase1: could not restore fw0 as primary' "$LOG" &&
	grep -q '  FAIL  phase2: fw0 is not primary' "$LOG"; then
	ok "#19521: real test-ha-crash.sh failed restore + phase2 abort emits one summary (2 failed) and exits 1 -> FAIL"
else
	bad "#19521: real test-ha-crash.sh phase2-not-primary wrong: rc=$hc_rc verdict=$(adapt_field smoke-cells "$hc_rc" 1) summaries=$(grep -cE '[0-9]+ passed, [0-9]+ failed' "$LOG" || true) tail=$(tail -n 10 "$LOG" | tr '\n' '|')"
fi

hc_rc=0
run_real_ha_crash_scenario "phase2-iperf-fail-clean" 5 || hc_rc=$?
cp "$ha_crash_work/out-phase2-iperf-fail-clean.log" "$LOG"
if [[ "$hc_rc" == "2" && "$(adapt_field smoke-cells "$hc_rc" 1)" == "VOID" ]] &&
	! grep -qE '[0-9]+ passed, [0-9]+ failed' "$LOG" &&
	grep -q 'FATAL: phase2: iperf3 failed to start' "$LOG"; then
	ok "#19521: real test-ha-crash.sh phase2 iperf3 start failure with clean phase1 stays VOID (rc=2, no summary)"
else
	bad "#19521: real test-ha-crash.sh phase2-iperf-fail-clean wrong: rc=$hc_rc verdict=$(adapt_field smoke-cells "$hc_rc" 1) tail=$(tail -n 10 "$LOG" | tr '\n' '|')"
fi

hc_rc=0
run_real_ha_crash_scenario "phase2-iperf-fail-after-phase1-fail" 5 || hc_rc=$?
cp "$ha_crash_work/out-phase2-iperf-fail-after-phase1-fail.log" "$LOG"
if [[ "$hc_rc" == "1" && "$(adapt_field smoke-cells "$hc_rc" 1)" == "FAIL" ]] &&
	[[ $(grep -cE '[0-9]+ passed, [0-9]+ failed' "$LOG") -eq 1 ]] &&
	grep -q 'HA crash test: .* passed, 1 failed' "$LOG" &&
	grep -q 'FATAL: phase2: iperf3 failed to start' "$LOG" &&
	grep -q '  FAIL  phase1: fw0 has only 1 sessions' "$LOG"; then
	ok "#19521: real test-ha-crash.sh phase2 iperf3 die() after phase1 FAIL emits one summary (1 failed) and exits 1 -> FAIL"
else
	bad "#19521: real test-ha-crash.sh phase2-iperf-fail-after-phase1-fail wrong: rc=$hc_rc verdict=$(adapt_field smoke-cells "$hc_rc" 1) summaries=$(grep -cE '[0-9]+ passed, [0-9]+ failed' "$LOG" || true) tail=$(tail -n 10 "$LOG" | tr '\n' '|')"
fi

hc_rc=0
run_real_ha_crash_scenario "phase1-tcp-set-e-fail" 0 || hc_rc=$?
cp "$ha_crash_work/out-phase1-tcp-set-e-fail.log" "$LOG"
if [[ "$hc_rc" == "1" && "$(adapt_field smoke-cells "$hc_rc" 1)" == "FAIL" ]] &&
	[[ $(grep -cE '[0-9]+ passed, [0-9]+ failed' "$LOG") -eq 1 ]] &&
	grep -q 'HA crash test: .* passed, 1 failed' "$LOG" &&
	grep -q '  FAIL  phase1: new TCP connection failed' "$LOG"; then
	ok "#19521: real test-ha-crash.sh set -e abort after FAIL triggers cleanup() summary fallback and exits 1 -> FAIL"
else
	bad "#19521: real test-ha-crash.sh phase1-tcp-set-e-fail wrong: rc=$hc_rc verdict=$(adapt_field smoke-cells "$hc_rc" 1) summaries=$(grep -cE '[0-9]+ passed, [0-9]+ failed' "$LOG" || true) tail=$(tail -n 10 "$LOG" | tr '\n' '|')"
fi

# ── #20919: dhcp-lease-failover.sh resolve_rg0_primary_node under set -euo pipefail ──
dhcp_20919_out=""
dhcp_20919_rc=0
dhcp_20919_out=$(bash -c '
set -euo pipefail
FW0=fw0-inst FW1=fw1-inst
eval "$(sed -n "/^resolve_rg0_primary_node()/,/^}/p" "'"$SCRIPT_DIR/dhcp-lease-failover.sh"'")"
die() { echo "DIE:$*" >&2; exit 9; }
rg0_primary_node() {
	if [[ "$1" == "$FW0" ]]; then return 1; fi
	echo "$FW1"
	return 0
}
resolve_rg0_primary_node
' 2>&1) || dhcp_20919_rc=$?
if [[ "$dhcp_20919_rc" == "0" && "$dhcp_20919_out" == "fw1-inst" ]]; then
	ok "#20919: resolve_rg0_primary_node falls back to FW1 when FW0 returns rc=1 under set -e"
else
	bad "#20919: resolve_rg0_primary_node FW0 rc=1 fallback failed: rc=$dhcp_20919_rc out=$dhcp_20919_out"
fi

dhcp_20919_dual_out=""
dhcp_20919_dual_rc=0
dhcp_20919_dual_out=$(bash -c '
set -euo pipefail
FW0=fw0-inst FW1=fw1-inst
eval "$(sed -n "/^resolve_rg0_primary_node()/,/^}/p" "'"$SCRIPT_DIR/dhcp-lease-failover.sh"'")"
die() { echo "DIE:$*" >&2; exit 9; }
rg0_primary_node() {
	if [[ "$1" == "$FW0" ]]; then return 2; fi
	echo "SHOULD_NOT_CALL_FW1"
	return 0
}
resolve_rg0_primary_node
' 2>&1) || dhcp_20919_dual_rc=$?
if [[ "$dhcp_20919_dual_rc" == "9" && "$dhcp_20919_dual_out" == *"dual primaries"* && "$dhcp_20919_dual_out" != *"SHOULD_NOT_CALL_FW1"* ]]; then
	ok "#20919: resolve_rg0_primary_node dies immediately on FW0 rc=2 (dual-primary) without consulting FW1"
else
	bad "#20919: resolve_rg0_primary_node FW0 rc=2 guard failed: rc=$dhcp_20919_dual_rc out=$dhcp_20919_dual_out"
fi

# ── summary ──────────────────────────────────────────────────────────
echo
echo "  harness-result selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]] || exit 1
# An empty sweep is not a pass: if the cells above stopped executing (a source
# failure, a renamed function) PASS is 0 and this is the only thing that says so.
[[ "$PASS" -gt 0 ]] || {
	echo "FAIL: the selftest ran ZERO cells" >&2
	exit 1
}
exit 0
