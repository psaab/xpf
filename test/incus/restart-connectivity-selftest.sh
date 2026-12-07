#!/usr/bin/env bash
# Hermetic self-test for test/incus/test-restart-connectivity.sh and
# test/incus/restart-connectivity-lib.sh (#19461).
#
# No live Incus, no cluster, no network, no wall-clock sleeps:
#   Part 1 exercises every pure helper and mocked boundary in
#          test/incus/restart-connectivity-lib.sh.
#   Part 2 drives the real test/incus/test-restart-connectivity.sh (overridable
#          via XPF_RESTART_CONNECTIVITY_TARGET for RED-on-revert checks) against
#          a stateful fake `incus` binary (which also `bash -n`-checks every
#          remote `bash -c` snippet and enforces launcher contract invariants)
#          and scores outputs through harness-result.sh `smoke-cells`.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1007
ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)
TARGET="${XPF_RESTART_CONNECTIVITY_TARGET:-${ROOT}/test/incus/test-restart-connectivity.sh}"

# shellcheck source=test/incus/restart-connectivity-lib.sh
source "${SCRIPT_DIR}/restart-connectivity-lib.sh"
# shellcheck source=test/incus/harness-result.sh
source "${SCRIPT_DIR}/harness-result.sh"

PASS=0
FAIL=0
ok()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL  $*" >&2; FAIL=$((FAIL + 1)); }

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE" 2>/dev/null || { echo "FATAL: cannot create $TMP_BASE" >&2; exit 2; }
WORK=$(mktemp -d "${TMP_BASE}/xpf-restart-connectivity-selftest.XXXXXX") \
	|| { echo "FATAL: mktemp failed under $TMP_BASE" >&2; exit 2; }

cleanup_selftest() {
	local rc=$?
	trap '' EXIT INT TERM
	[[ -n "${WORK:-}" && -d "$WORK" ]] && rm -rf "$WORK"
	exit "$rc"
}
trap cleanup_selftest EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── Part 1: Pure helper unit tests ───────────────────────────────────

assert_parse_ok() {
	local label="$1" raw="$2" expected="$3" want="$4" got
	if got=$(restart_parse_ping_summary "$raw" "$expected") && [[ "$got" == "$want" ]]; then
		ok "parse: $label"
	else
		bad "parse: $label (got '${got:-<empty>}', want '$want')"
	fi
}

assert_parse_err() {
	local label="$1" raw="$2" expected="$3" needle="${4:-ERR }" got rc=0
	got=$(restart_parse_ping_summary "$raw" "$expected") || rc=$?
	if (( rc != 0 )) && [[ "$got" == ERR\ * && "$got" == *"$needle"* ]]; then
		ok "parse rejects: $label"
	else
		bad "parse rejects: $label (rc=$rc, got '${got:-<empty>}', want needle '$needle')"
	fi
}

# Valid IPv4 & IPv6 summaries
assert_parse_ok "valid IPv4 40/40" \
	$'PING 172.16.80.202 (172.16.80.202) 56(84) bytes of data.\n--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 40 received, 0% packet loss, time 19530ms\nrtt min/avg/max/mdev = 0.2/0.3/0.5/0.1 ms' \
	40 "OK 40 40 0 0"

assert_parse_ok "valid IPv4 boundary 38/40 (2 lost)" \
	$'--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 38 received, 5% packet loss, time 19532ms' \
	40 "OK 40 38 2 5"

assert_parse_ok "valid IPv4 with +2 errors qualifier" \
	$'--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 38 received, +2 errors, 5% packet loss, time 19532ms' \
	40 "OK 40 38 2 5"

assert_parse_ok "valid IPv4 with +2 corrupted qualifier" \
	$'--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 38 received, +2 corrupted, 5% packet loss, time 19532ms' \
	40 "OK 40 38 2 5"

assert_parse_ok "valid IPv4 with +1 duplicates qualifier" \
	$'--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 40 received, +1 duplicates, 0% packet loss, time 19530ms' \
	40 "OK 40 40 0 0"

assert_parse_ok "valid IPv4 with +1 out of order qualifier" \
	$'--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 39 received, +1 out of order, 2.5% packet loss, time 19530ms' \
	40 "OK 40 39 1 2.5"

assert_parse_ok "valid summary with trailing whitespace and no time clause" \
	$'--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 40 received, 0% packet loss   ' \
	40 "OK 40 40 0 0"

assert_parse_ok "valid IPv6 39/40 fractional loss" \
	$'PING 2001:559:8585:80::200 56 data bytes\n--- 2001:559:8585:80::200 ping statistics ---\n40 packets transmitted, 39 received, 2.5% packet loss, time 19530ms' \
	40 "OK 40 39 1 2.5"

assert_parse_ok "valid zero-reply 100% loss blackout" \
	$'--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 0 received, 100% packet loss, time 29530ms' \
	40 "OK 40 0 40 100"

assert_parse_ok "leading-zero base-10 count (08) without octal failure" \
	$'08 packets transmitted, 08 received, 0% packet loss, time 3500ms' \
	8 "OK 8 8 0 0"

assert_parse_ok "CRLF line endings" \
	$'--- 172.16.80.202 ping statistics ---\r\n40 packets transmitted, 40 received, 0% packet loss, time 19530ms\r\n' \
	40 "OK 40 40 0 0"

# Invalid / fail-closed ping transcripts
assert_parse_err "empty output" "" 40 "empty"
assert_parse_err "whitespace-only output" $'  \n\t\r\n  ' 40 "empty"
assert_parse_err "error-only output" "ping: connect: Network is unreachable" 40 "no ping statistics summary"
assert_parse_err "truncated / still-running output without summary" \
	$'PING 172.16.80.202 (172.16.80.202) 56(84) bytes of data.\n64 bytes from 172.16.80.202: icmp_seq=1 ttl=63 time=0.250 ms\n64 bytes from 172.16.80.202: icmp_seq=2 ttl=63 time=0.240 ms' \
	40 "no ping statistics summary"
assert_parse_err "0 packets transmitted without packet loss field" \
	$'--- 172.16.80.202 ping statistics ---\n0 packets transmitted, 0 received, time 0ms' \
	40 "malformed"
assert_parse_err "0 packets transmitted with 100% loss" \
	$'--- 172.16.80.202 ping statistics ---\n0 packets transmitted, 0 received, 100% packet loss, time 0ms' \
	40 "transmitted 0 packets"
assert_parse_err "short transmitted count (12 != 40)" \
	$'--- 172.16.80.202 ping statistics ---\n12 packets transmitted, 12 received, 0% packet loss, time 5500ms' \
	40 "transmitted 12 packets, expected 40"
assert_parse_err "over transmitted count (45 != 40)" \
	$'--- 172.16.80.202 ping statistics ---\n45 packets transmitted, 45 received, 0% packet loss, time 22000ms' \
	40 "transmitted 45 packets, expected 40"
assert_parse_err "corrupted received > transmitted (42 > 40)" \
	$'--- 172.16.80.202 ping statistics ---\n40 packets transmitted, 42 received, 0% packet loss, time 19530ms' \
	40 "exceeds transmitted"
assert_parse_err "64-bit signed wraparound rx (9223372036854775808)" \
	$'40 packets transmitted, 9223372036854775808 received, 0% packet loss, time 19530ms' \
	40 "out of range"
assert_parse_err "64-bit unsigned wraparound tx (18446744073709551656)" \
	$'18446744073709551656 packets transmitted, 40 received, 0% packet loss, time 19530ms' \
	40 "out of range"
assert_parse_err "multiple concatenated summary lines" \
	$'40 packets transmitted, 40 received, 0% packet loss, time 19530ms\n40 packets transmitted, 0 received, 100% packet loss, time 29530ms' \
	40 "multiple ping statistics"
assert_parse_err "truncated summary missing % packet loss" \
	$'40 packets transmitted, 40 received, time 19530ms' \
	40 "malformed"

# Unit state parsing & restart transition verification
if out=$(restart_parse_unit_state $'MainPID=101\nActiveState=active\nSubState=running\nNRestarts=0\nInvocationID=inv001\n') &&
	[[ "$out" == "OK inv001 101 active running 0" ]]; then
	ok "unit state: parses active/running unit with arbitrary property order"
else
	bad "unit state: failed on valid active output (got '${out:-}')"
fi

if out=$(restart_parse_unit_state $'ActiveState=inactive\nSubState=dead\nMainPID=0\nNRestarts=0\nInvocationID=\n') &&
	[[ "$out" == "OK - 0 inactive dead 0" ]]; then
	ok "unit state: parses inactive unit with empty InvocationID sentinel without field shift"
else
	bad "unit state: failed on inactive unit (got '${out:-}')"
fi

for bad_unit in \
	"missing-invocation|ActiveState=active\nSubState=running\nMainPID=101\nNRestarts=0\n|incomplete systemctl show output" \
	"missing-substate|ActiveState=active\nMainPID=101\nNRestarts=0\nInvocationID=inv001\n|incomplete systemctl show output" \
	"missing-nrestarts|ActiveState=active\nSubState=running\nMainPID=101\nInvocationID=inv001\n|incomplete systemctl show output" \
	"bad-nrestarts|ActiveState=active\nSubState=running\nMainPID=101\nNRestarts=abc\nInvocationID=inv001\n|invalid NRestarts"; do
	IFS='|' read -r ulbl uraw uneedle <<<"$bad_unit"
	rc=0
	out=$(restart_parse_unit_state "$(printf '%b' "$uraw")") || rc=$?
	if (( rc != 0 )) && [[ "$out" == *"$uneedle"* ]]; then
		ok "unit state rejects: $ulbl"
	else
		bad "unit state rejects: $ulbl (rc=$rc, got '${out:-}', want '$uneedle')"
	fi
done

if out=$(restart_verify_transition inv001 101 active running inv002 202 active running 0 0 ""); then
	ok "restart transition: accepts rc=0 with new InvocationID, new MainPID, active/running, NRestarts=0"
else
	bad "restart transition: rejected valid restart (got '$out')"
fi

for bad_case in \
	"rc-nonzero|inv001|101|active|running|inv002|202|active|running|0|1|Job failed|systemctl restart xpfd failed" \
	"unchanged-inv|inv001|101|active|running|inv001|202|active|running|0|0||did not change InvocationID" \
	"unchanged-pid|inv001|101|active|running|inv002|101|active|running|0|0||did not change MainPID" \
	"post-failed|inv001|101|active|running|inv002|0|failed|failed|0|0||not active/running after restart" \
	"post-substate-exited|inv001|101|active|running|inv002|202|active|exited|0|0||not active/running after restart" \
	"post-nrestarts-nonzero|inv001|101|active|running|inv002|202|active|running|1|0||restarted unexpectedly" \
	"pre-inactive|inv001|101|inactive|dead|inv002|202|active|running|0|0||not active/running before restart" \
	"pre-substate-auto-restart|inv001|101|active|auto-restart|inv002|202|active|running|0|0||not active/running before restart" \
	"empty-post-inv|inv001|101|active|running|-|202|active|running|0|0||missing post-restart"; do
	IFS='|' read -r lbl p_inv p_pid p_act p_sub q_inv q_pid q_act q_sub q_nr r_rc r_err want_needle <<<"$bad_case"
	rc=0
	out=$(restart_verify_transition "$p_inv" "$p_pid" "$p_act" "$p_sub" "$q_inv" "$q_pid" "$q_act" "$q_sub" "$q_nr" "$r_rc" "$r_err") || rc=$?
	if (( rc != 0 )) && [[ "$out" == *"$want_needle"* ]]; then
		ok "restart transition rejects: $lbl"
	else
		bad "restart transition rejects: $lbl (rc=$rc, got '${out:-}', want '$want_needle')"
	fi
done

# Knob validation & dynamic default wait timeout
if restart_validate_knobs "172.16.80.202" 3 2 40 0.5 2 3 37 1 20 >/dev/null; then
	ok "knobs: accepts valid default IPv4 knobs"
else
	bad "knobs: rejected valid default IPv4 knobs"
fi
if restart_validate_knobs "2001:559:8585:80::200" 1 0 1 0.5 2 0 35 1 0 >/dev/null; then
	ok "knobs: accepts valid IPv6 and PRE_RESTART_WAIT=0 even with PING_COUNT=1"
else
	bad "knobs: rejected valid IPv6 / PRE_RESTART_WAIT=0 knobs"
fi
for bad_knobs in \
	"zero-cycles|172.16.80.202|0|2|40|0.5|2|3|35|1|20|RESTART_CYCLES must be a positive integer" \
	"zero-ping-count|172.16.80.202|3|2|0|0.5|2|3|35|1|20|PING_COUNT must be a positive integer" \
	"zero-interval|172.16.80.202|3|2|40|0|2|3|35|1|20|PING_INTERVAL must be a positive number" \
	"empty-target||3|2|40|0.5|2|3|35|1|20|invalid IPERF_TARGET" \
	"neg-max-lost|172.16.80.202|3|-1|40|0.5|2|3|35|1|20|MAX_LOST_PINGS must be a non-negative integer" \
	"octal-max-lost-08|172.16.80.202|3|08|40|0.5|2|3|35|1|20|without leading zeros" \
	"octal-max-lost-010|172.16.80.202|3|010|40|0.5|2|3|35|1|20|without leading zeros" \
	"octal-pre-wait-08|172.16.80.202|3|2|40|0.5|2|08|35|1|20|without leading zeros" \
	"octal-settle-09|172.16.80.202|3|2|40|0.5|2|3|35|1|09|without leading zeros" \
	"vacuous-max-lost-eq-count|172.16.80.202|3|40|40|0.5|2|3|35|1|20|must be less than PING_COUNT" \
	"vacuous-pre-wait-ge-window|172.16.80.202|3|2|40|0.5|2|20|35|1|20|ping transmit window"; do
	IFS='|' read -r klbl k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 kneedle <<<"$bad_knobs"
	rc=0
	out=$(restart_validate_knobs "$k1" "$k2" "$k3" "$k4" "$k5" "$k6" "$k7" "$k8" "$k9" "$k10") || rc=$?
	if (( rc != 0 )) && [[ "$out" == *"$kneedle"* ]]; then
		ok "knobs rejects: $klbl"
	else
		bad "knobs rejects: $klbl (rc=$rc, got '${out:-}', want '$kneedle')"
	fi
done

if [[ "$(restart_default_ping_wait_timeout 40 0.5 2)" == "37" &&
	"$(restart_default_ping_wait_timeout 5 0.5 2)" == "35" &&
	"$(restart_default_ping_wait_timeout 100 0.5 2)" == "67" ]]; then
	ok "default_ping_wait_timeout: scales with PING_COUNT and keeps floor 35"
else
	bad "default_ping_wait_timeout: unexpected values ($(restart_default_ping_wait_timeout 40 0.5 2), $(restart_default_ping_wait_timeout 5 0.5 2), $(restart_default_ping_wait_timeout 100 0.5 2))"
fi

# Mocked unit test for restart_wait_ping_exit (exit on 2nd poll, timeout-kill, transport error, EPERM, unexpected state)
WAIT_STATE="$WORK/wait-unit"
mkdir -p "$WAIT_STATE"
sleep() { :; }
incus() {
	local mode
	mode=$(cat "$WAIT_STATE/mode")
	if [[ "$*" == *"kill -TERM"* ]]; then
		echo "killed" >>"$WAIT_STATE/kills"
		return 0
	fi
	local polls=$(( $(cat "$WAIT_STATE/polls" 2>/dev/null || echo 0) + 1 ))
	echo "$polls" >"$WAIT_STATE/polls"
	case "$mode" in
	exit2)
		if (( polls < 2 )); then echo "ALIVE"; else echo "GONE"; fi
		return 0
		;;
	hang)
		echo "ALIVE"
		return 0
		;;
	eperm)
		echo "EPERM"
		return 0
		;;
	unexpected)
		echo "WEIRD_GARBAGE"
		return 0
		;;
	transport_err)
		echo "Error: instance unreachable" >&2
		return 1
		;;
	esac
}

echo exit2 >"$WAIT_STATE/mode"; : >"$WAIT_STATE/polls"
if out=$(restart_wait_ping_exit lan 4242 3 1) && [[ "$out" == "OK exited" && "$(cat "$WAIT_STATE/polls")" == "2" ]]; then
	ok "wait_ping_exit: polls until GONE"
else
	bad "wait_ping_exit: failed exit2 (out='${out:-}', polls='$(cat "$WAIT_STATE/polls")')"
fi

echo hang >"$WAIT_STATE/mode"; : >"$WAIT_STATE/polls"; rm -f "$WAIT_STATE/kills"
rc=0
out=$(restart_wait_ping_exit lan 4242 2 1) || rc=$?
if (( rc != 0 )) && [[ "$out" == *"still running after 2s (killed)"* && -s "$WAIT_STATE/kills" ]]; then
	ok "wait_ping_exit: kills hung ping and fails closed on timeout"
else
	bad "wait_ping_exit: did not fail closed on hang (rc=$rc, out='${out:-}')"
fi

echo transport_err >"$WAIT_STATE/mode"; : >"$WAIT_STATE/polls"
rc=0
out=$(restart_wait_ping_exit lan 4242 2 1) || rc=$?
if (( rc != 0 )) && [[ "$out" == *"failed to poll ping pid 4242 on lan (rc=1:"* ]]; then
	ok "wait_ping_exit: transport error fails closed with non-zero rc (not treated as GONE)"
else
	bad "wait_ping_exit: did not fail closed on transport error (rc=$rc, out='${out:-}')"
fi

echo eperm >"$WAIT_STATE/mode"; : >"$WAIT_STATE/polls"
rc=0
out=$(restart_wait_ping_exit lan 4242 2 1) || rc=$?
if (( rc != 0 )) && [[ "$out" == *"EPERM"* ]]; then
	ok "wait_ping_exit: EPERM fails closed (not treated as GONE)"
else
	bad "wait_ping_exit: did not fail closed on EPERM (rc=$rc, out='${out:-}')"
fi

echo unexpected >"$WAIT_STATE/mode"; : >"$WAIT_STATE/polls"; rm -f "$WAIT_STATE/kills"
rc=0
out=$(restart_wait_ping_exit lan 4242 2 1) || rc=$?
if (( rc != 0 )) && [[ "$out" == *"unexpected ping poll state"* && -s "$WAIT_STATE/kills" ]]; then
	ok "wait_ping_exit: unexpected poll state stops ping and fails closed"
else
	bad "wait_ping_exit: did not stop/fail closed on unexpected state (rc=$rc, out='${out:-}')"
fi
unset -f incus sleep

# ── Part 2: End-to-end script tests with stateful fake `incus` ───────

mkdir -p "$WORK/bin"

cat >"$WORK/bin/incus" <<'STUB'
#!/usr/bin/env bash
set -u

S="${FAKE_STATE:?}"
SCENARIO="${FAKE_SCENARIO:-healthy-ipv4}"
VERB="${1:-}"
shift || true

status_table() {
	local owner="${1:-node0}" n0="primary" n1="secondary"
	if [[ "$owner" == "node1" ]]; then
		n0="secondary"
		n1="primary"
	fi
	cat <<STATUS
Cluster ID: 22
Node name: node0

Node   Priority Status         Preempt  Manual   Monitor-failures

Redundancy group: 0 , Failover count: 0
node0  200      ${n0}        no       no       None
node1  100      ${n1}      no       no       None

Redundancy group: 1 , Failover count: 0
node0  200      ${n0}        no       no       None
node1  100      ${n1}      no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      ${n0}        no       no       None
node1  100      ${n1}      no       no       None
STATUS
}

write_ping_fixture() {
	local log_path="$1" cycle_num="$2" target="$3"
	case "$SCENARIO" in
	healthy-ipv4)
		if (( cycle_num == 1 )); then
			cat >"$log_path" <<EOF
PING ${target} (${target}) 56(84) bytes of data.
64 bytes from ${target}: icmp_seq=1 ttl=63 time=0.250 ms

--- ${target} ping statistics ---
40 packets transmitted, 40 received, 0% packet loss, time 19530ms
rtt min/avg/max/mdev = 0.200/0.250/0.400/0.050 ms
EOF
		else
			cat >"$log_path" <<EOF
PING ${target} (${target}) 56(84) bytes of data.

--- ${target} ping statistics ---
40 packets transmitted, 38 received, +2 errors, 5% packet loss, time 19532ms
EOF
		fi
		;;
	healthy-ipv6)
		cat >"$log_path" <<EOF
PING ${target} (${target}) 56 data bytes
64 bytes from ${target}: icmp_seq=1 ttl=63 time=0.210 ms

--- ${target} ping statistics ---
40 packets transmitted, 40 received, 0% packet loss, time 19530ms
EOF
		;;
	genuine-loss)
		cat >"$log_path" <<EOF
--- ${target} ping statistics ---
40 packets transmitted, 37 received, 7.5% packet loss, time 19532ms
EOF
		;;
	zero-reply-blackout)
		cat >"$log_path" <<EOF
--- ${target} ping statistics ---
40 packets transmitted, 0 received, 100% packet loss, time 29532ms
EOF
		;;
	empty-ping-log | stale-log-cleaned)
		: >"$log_path"
		;;
	missing-ping-log)
		rm -f "$log_path"
		;;
	truncated-ping-log | hung-ping-timeout | poll-error | sigterm-mid-cycle | sigterm-during-start)
		cat >"$log_path" <<EOF
PING ${target} (${target}) 56(84) bytes of data.
64 bytes from ${target}: icmp_seq=1 ttl=63 time=0.250 ms
64 bytes from ${target}: icmp_seq=2 ttl=63 time=0.240 ms
EOF
		;;
	error-only-ping-log)
		echo "ping: connect: Network is unreachable" >"$log_path"
		;;
	zero-transmitted-summary)
		cat >"$log_path" <<EOF
--- ${target} ping statistics ---
0 packets transmitted, 0 received, time 0ms
EOF
		;;
	short-transmitted-summary)
		cat >"$log_path" <<EOF
--- ${target} ping statistics ---
12 packets transmitted, 12 received, 0% packet loss, time 5500ms
EOF
		;;
	restart-cmd-fails | restart-noop-unchanged-id-pid | restart-unchanged-pid | \
	restart-post-failed-state | restart-substate-not-running | restart-nrestarts-nonzero | \
	cycle-not-primary)
		cat >"$log_path" <<EOF
--- ${target} ping statistics ---
40 packets transmitted, 40 received, 0% packet loss, time 19530ms
EOF
		;;
	*)
		echo "fake incus: unknown scenario $SCENARIO" >&2
		exit 99
		;;
	esac
}

case "$VERB" in
info)
	echo "Status: RUNNING"
	exit 0
	;;
exec)
	host="${1:-}"
	shift || true
	[[ "${1:-}" == "--" ]] && shift
	cmd="${1:-}"
	shift || true

	case "$cmd" in
	systemctl)
		sub="${1:-}"
		case "$sub" in
		is-active)
			if [[ "$host" == *fw0* && "$(cat "$S/active")" != "active" ]]; then
				exit 3
			fi
			exit 0
			;;
		show)
			inv=$(cat "$S/inv")
			pid=$(cat "$S/pid")
			act=$(cat "$S/active")
			substate=$(cat "$S/substate")
			nrestarts=$(cat "$S/nrestarts")
			printf 'InvocationID=%s\nMainPID=%s\nActiveState=%s\nSubState=%s\nNRestarts=%s\n' \
				"$inv" "$pid" "$act" "$substate" "$nrestarts"
			exit 0
			;;
		restart)
			if [[ "$SCENARIO" == "sigterm-mid-cycle" ]]; then
				kill -TERM "$(cat "$S/script.pid")"
				exit 143
			fi
			n=$(( $(cat "$S/restarts" 2>/dev/null || echo 0) + 1 ))
			echo "$n" >"$S/restarts"
			case "$SCENARIO" in
			restart-cmd-fails)
				echo "Job for xpfd.service failed because a fatal signal was delivered." >&2
				exit 1
				;;
			restart-noop-unchanged-id-pid)
				exit 0
				;;
			restart-unchanged-pid)
				echo "inv-after-${n}" >"$S/inv"
				exit 0
				;;
			restart-post-failed-state)
				echo "inv-after-${n}" >"$S/inv"
				echo "0" >"$S/pid"
				echo "failed" >"$S/active"
				echo "failed" >"$S/substate"
				exit 0
				;;
			restart-substate-not-running)
				echo "inv-after-${n}" >"$S/inv"
				echo "$(( 1000 + n * 100 ))" >"$S/pid"
				echo "active" >"$S/active"
				echo "exited" >"$S/substate"
				echo "0" >"$S/nrestarts"
				exit 0
				;;
			restart-nrestarts-nonzero)
				echo "inv-after-${n}" >"$S/inv"
				echo "$(( 1000 + n * 100 ))" >"$S/pid"
				echo "active" >"$S/active"
				echo "running" >"$S/substate"
				echo "1" >"$S/nrestarts"
				exit 0
				;;
			*)
				echo "inv-after-${n}" >"$S/inv"
				echo "$(( 1000 + n * 100 ))" >"$S/pid"
				echo "active" >"$S/active"
				echo "running" >"$S/substate"
				echo "0" >"$S/nrestarts"
				exit 0
				;;
			esac
			;;
		start)
			echo "started" >>"$S/cleanup_start"
			exit 0
			;;
		esac
		;;
	cli)
		if [[ "$*" == *"request chassis cluster failover reset redundancy-group"* ]]; then
			echo "$*" >>"$S/cleanup_reset"
			exit 0
		fi
		if [[ "$*" == *"show chassis cluster status"* ]]; then
			if [[ "$SCENARIO" == "cycle-not-primary" && -f "$S/preflight_done" ]]; then
				status_table node1
			else
				status_table node0
			fi
			exit 0
		fi
		exit 0
		;;
	ping)
		if [[ "$*" == *"-c 3"* ]]; then
			: >"$S/preflight_done"
		fi
		exit 0
		;;
	bash)
		if [[ "${1:-}" == "-c" ]]; then
			body="${2:-}"
			if ! bash -n -c "$body" 2>"$S/bashn.err"; then
				echo "fake incus: remote bash -c syntax error:" >&2
				cat "$S/bashn.err" >&2
				exit 2
			fi
			if [[ "$body" == *"ping -c "* ]]; then
				c=$(( $(cat "$S/ping_cycles" 2>/dev/null || echo 0) + 1 ))
				echo "$c" >"$S/ping_cycles"
				# Support both new positional-arg launcher and legacy origin/master inline launcher.
				if [[ $# -ge 9 ]]; then
					cnt="$4"
					iv="$5"
					wt="$6"
					target="$7"
					log_path="$8"
					pid_file="$9"
					# Falsifiable contract checks: partial reverts of LC_ALL=C, nohup, -W, --, or knobs must fail RED.
					if [[ "$body" != *"LC_ALL=C"* || "$body" != *"nohup"* || "$body" != *"-W"* || "$body" != *" -- "* ]]; then
						echo "launcher missing LC_ALL=C / nohup / -W / --: $body" >>"$S/mock_contract.err"
						exit 96
					fi
					if [[ ! "$cnt" =~ ^[1-9][0-9]*$ || ! "$wt" =~ ^[1-9][0-9]*$ || ! "$iv" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
						echo "launcher received invalid count/interval/reply_timeout: $cnt/$iv/$wt" >>"$S/mock_contract.err"
						exit 96
					fi
					mkdir -p "$(dirname "$S/remote_fs$log_path")"
					# Only remove pre-existing log when the remote script actually invokes rm -f!
					if [[ "$body" == *"rm -f"* ]]; then
						rm -f "$S/remote_fs$log_path" "$S/remote_fs$pid_file"
						write_ping_fixture "$S/remote_fs$log_path" "$c" "$target"
					elif [[ "$SCENARIO" == "stale-log-cleaned" && -f "$S/remote_fs$log_path" ]]; then
						:
					else
						write_ping_fixture "$S/remote_fs$log_path" "$c" "$target"
					fi
					echo "$(( 5000 + c ))" >"$S/remote_fs$pid_file"
					if [[ "$SCENARIO" == "sigterm-during-start" ]]; then
						kill -TERM "$(cat "$S/script.pid")"
						exit 143
					fi
					echo "$(( 5000 + c ))"
				else
					# Legacy origin/master inline form: `ping -c 40 -i 0.5 TARGET > /tmp/xpf-restart-ping.log 2>&1 &`
					log_path=$(printf '%s' "$body" | sed -E 's/.* > *([^ ]+) .*/\1/')
					mkdir -p "$(dirname "$S/remote_fs$log_path")"
					if [[ "$SCENARIO" == "stale-log-cleaned" && -f "$S/remote_fs$log_path" ]]; then
						:
					else
						write_ping_fixture "$S/remote_fs$log_path" "$c" "172.16.80.202"
					fi
				fi
				exit 0
			fi
			if [[ "$body" == *"echo ALIVE"* ]]; then
				case "$SCENARIO" in
				hung-ping-timeout)
					echo "ALIVE"
					exit 0
					;;
				poll-error)
					echo "Error: incus exec transport dropped" >&2
					exit 1
					;;
				*)
					echo "GONE"
					exit 0
					;;
				esac
			fi
			if [[ "$body" == *"kill -TERM"* ]]; then
				stop_pid="${4:-}"
				stop_pidfile="${5:-}"
				stop_log="${6:-}"
				if [[ -z "$stop_pid" && -n "$stop_pidfile" && -r "$S/remote_fs$stop_pidfile" ]]; then
					stop_pid=$(tr -d '[:space:]' <"$S/remote_fs$stop_pidfile")
				fi
				if [[ -n "$stop_pid" ]]; then
					echo "$stop_pid" >>"$S/stopped_pings"
				fi
				[[ -n "$stop_pidfile" ]] && rm -f "$S/remote_fs$stop_pidfile"
				[[ -n "$stop_log" ]] && rm -f "$S/remote_fs$stop_log"
				exit 0
			fi
		fi
		exit 0
		;;
	cat)
		[[ "${1:-}" == "--" ]] && shift
		log_path="${1:-}"
		if [[ -f "$S/remote_fs$log_path" ]]; then
			cat "$S/remote_fs$log_path"
			exit 0
		fi
		echo "cat: ${log_path}: No such file or directory" >&2
		exit 1
		;;
	rm)
		[[ "${1:-}" == "-f" ]] && shift
		[[ "${1:-}" == "--" ]] && shift
		for p in "$@"; do
			[[ -n "$p" ]] && rm -f "$S/remote_fs$p"
		done
		exit 0
		;;
	pkill)
		exit 0
		;;
	esac
	echo "fake incus: unhandled exec on $host: $cmd $*" >&2
	exit 97
	;;
*)
	echo "fake incus: unhandled verb $VERB" >&2
	exit 98
	;;
esac
STUB
printf '#!/bin/sh\nexit 0\n' >"$WORK/bin/sleep"
chmod +x "$WORK/bin/incus" "$WORK/bin/sleep"

run_e2e_case() {
	local scenario="$1" want_rc="$2" want_verdict="$3" want_cycle_prefix="$4" want_needle="${5:-}"
	shift 5 || true

	local T="$WORK/e2e-$scenario" S="$WORK/state-$scenario"
	mkdir -p "$T/test/incus" "$S/remote_fs/tmp"
	cp "$TARGET" "$T/test/incus/test-restart-connectivity.sh"
	cp "$ROOT/test/incus/cluster-env.sh" \
		"$ROOT/test/incus/loss-userspace-cluster.env" \
		"$ROOT/test/incus/deploy-lib.sh" \
		"$ROOT/test/incus/ha-assurance-lib.sh" \
		"$ROOT/test/incus/restart-connectivity-lib.sh" \
		"$T/test/incus/"
	echo 'xpf_enter_destructive_cluster_cell() { :; }' >"$T/test/incus/cluster-cell.sh"

	echo "inv-initial" >"$S/inv"
	echo "1000" >"$S/pid"
	echo "active" >"$S/active"
	echo "running" >"$S/substate"
	echo "0" >"$S/nrestarts"
	echo "0" >"$S/restarts"

	if [[ "$scenario" == "stale-log-cleaned" ]]; then
		cat >"$S/remote_fs/tmp/xpf-restart-ping.log" <<'STALE'
--- 172.16.80.202 ping statistics ---
40 packets transmitted, 40 received, 0% packet loss, time 19530ms
STALE
	fi

	local rc=0
	(
		cd "$T" || exit 99
		env -u BPFRX_CLUSTER_ENV -u IPERF_TARGET -u RESTART_CYCLES -u MAX_LOST_PINGS \
			-u PING_COUNT -u PING_INTERVAL -u PING_REPLY_TIMEOUT \
			-u PING_WAIT_TIMEOUT -u PING_WAIT_POLL -u PRE_RESTART_WAIT -u SETTLE_TIME \
			-u FW0 -u FW1 -u CLUSTER_LAN_HOST -u IPERF_TARGET4 -u IPERF_TARGET6 \
			-u RESTORE_FW0_WAIT -u RESTORE_FW0_BUDGET \
			PATH="$WORK/bin:$PATH" FAKE_STATE="$S" FAKE_SCENARIO="$scenario" \
			PING_LOG="/tmp/xpf-restart-ping.log" \
			PING_PID_FILE="/tmp/xpf-restart-ping.pid" \
			PING_WAIT_TIMEOUT=3 PING_WAIT_POLL=1 \
			RESTART_CYCLES="${CASE_CYCLES:-1}" \
			SETTLE_TIME=0 PRE_RESTART_WAIT=0 \
			"$@" \
			bash -c 'echo $$ >"$FAKE_STATE/script.pid"; exec bash test/incus/test-restart-connectivity.sh'
	) >"$S/out" 2>&1 || rc=$?

	local adapted verdict
	adapted=$(harness_adapt smoke-cells "$rc" "$S/out")
	verdict=${adapted%%$'\t'*}

	local errs=()
	if (( rc != want_rc )); then
		errs+=("rc=$rc want $want_rc")
	fi
	if [[ "$want_verdict" != "-" && "$verdict" != "$want_verdict" ]]; then
		errs+=("smoke-cells verdict=$verdict want $want_verdict")
	fi
	if [[ "$want_cycle_prefix" != "-" ]]; then
		if ! grep -qE "^  ${want_cycle_prefix}  cycle1:" "$S/out"; then
			errs+=("missing '^  ${want_cycle_prefix}  cycle1:' line")
		fi
		if [[ "$want_cycle_prefix" == "FAIL" ]] && grep -qE '^  PASS  cycle1:' "$S/out"; then
			errs+=("false PASS emitted for cycle1")
		fi
	fi
	if [[ -n "$want_needle" ]] && ! grep -Fq "$want_needle" "$S/out"; then
		errs+=("missing diagnostic '$want_needle'")
	fi
	if [[ "$scenario" == "healthy-ipv4" ]]; then
		if ! grep -qE '^  PASS  cycle2:' "$S/out"; then
			errs+=("missing '^  PASS  cycle2:' line")
		fi
		if ! grep -Fq "38/40 received, 2 lost" "$S/out"; then
			errs+=("missing cycle2 '38/40 received, 2 lost'")
		fi
		if [[ "$(cat "$S/restarts")" != "2" ]]; then
			errs+=("restarts=$(cat "$S/restarts") want 2")
		fi
	fi
	if [[ "$scenario" == "cycle-not-primary" && "$(cat "$S/restarts")" != "0" ]]; then
		errs+=("restarted standby node (restarts=$(cat "$S/restarts"))")
	fi
	case "$scenario" in
	hung-ping-timeout | poll-error | sigterm-mid-cycle | sigterm-during-start)
		if ! grep -qx '5001' "$S/stopped_pings" 2>/dev/null; then
			errs+=("expected stopped ping PID 5001 in stopped_pings")
		fi
		;;
	esac
	if [[ -e "$S/remote_fs/tmp/xpf-restart-ping.log" || -e "$S/remote_fs/tmp/xpf-restart-ping.pid" ]]; then
		errs+=("remote ping temp files leaked")
	fi
	if [[ ! -s "$S/cleanup_start" ]]; then
		errs+=("cleanup() did not invoke systemctl start xpfd")
	fi
	if [[ ! -s "$S/cleanup_reset" ]]; then
		errs+=("cleanup() did not invoke manual-hold reset")
	fi
	if [[ -s "$S/mock_contract.err" ]]; then
		errs+=("mock contract error: $(cat "$S/mock_contract.err")")
	fi
	if [[ -s "$S/bashn.err" ]]; then
		errs+=("remote bash -n error: $(cat "$S/bashn.err")")
	fi

	if (( ${#errs[@]} == 0 )); then
		ok "e2e[$scenario]: rc=$rc verdict=$verdict cycle1=$want_cycle_prefix"
	else
		bad "e2e[$scenario]: ${errs[*]}"
		sed 's/^/    | /' "$S/out" >&2
	fi
}

CASE_CYCLES=2 run_e2e_case healthy-ipv4 0 PASS PASS "40/40 received, 0 lost"
CASE_CYCLES=1 run_e2e_case healthy-ipv6 0 PASS PASS "40/40 received, 0 lost" IPERF_TARGET="2001:559:8585:80::200"
CASE_CYCLES=1 run_e2e_case genuine-loss 1 FAIL FAIL "37/40 received, 3 lost"
CASE_CYCLES=1 run_e2e_case zero-reply-blackout 1 FAIL FAIL "0/40 received, 40 lost"
CASE_CYCLES=1 run_e2e_case empty-ping-log 1 FAIL FAIL "ping output is empty"
CASE_CYCLES=1 run_e2e_case missing-ping-log 1 FAIL FAIL "unable to read ping log"
CASE_CYCLES=1 run_e2e_case truncated-ping-log 1 FAIL FAIL "no ping statistics summary"
CASE_CYCLES=1 run_e2e_case error-only-ping-log 1 FAIL FAIL "Network is unreachable"
CASE_CYCLES=1 run_e2e_case zero-transmitted-summary 1 FAIL FAIL "malformed ping statistics"
CASE_CYCLES=1 run_e2e_case short-transmitted-summary 1 FAIL FAIL "transmitted 12 packets, expected 40"
CASE_CYCLES=1 run_e2e_case hung-ping-timeout 1 FAIL FAIL "still running after 3s (killed)"
CASE_CYCLES=1 run_e2e_case poll-error 1 FAIL FAIL "failed to poll ping pid 5001"
CASE_CYCLES=1 run_e2e_case restart-cmd-fails 1 FAIL FAIL "systemctl restart xpfd failed (rc=1:"
CASE_CYCLES=1 run_e2e_case restart-noop-unchanged-id-pid 1 FAIL FAIL "did not change InvocationID"
CASE_CYCLES=1 run_e2e_case restart-unchanged-pid 1 FAIL FAIL "did not change MainPID"
CASE_CYCLES=1 run_e2e_case restart-post-failed-state 1 FAIL FAIL "not active/running after restart"
CASE_CYCLES=1 run_e2e_case restart-substate-not-running 1 FAIL FAIL "not active/running after restart"
CASE_CYCLES=1 run_e2e_case restart-nrestarts-nonzero 1 FAIL FAIL "restarted unexpectedly"
CASE_CYCLES=1 run_e2e_case stale-log-cleaned 1 FAIL FAIL "ping output is empty"
CASE_CYCLES=1 run_e2e_case cycle-not-primary 1 FAIL FAIL "fw0 is not primary before restart"
CASE_CYCLES=1 run_e2e_case sigterm-mid-cycle 143 VOID - ""
CASE_CYCLES=1 run_e2e_case sigterm-during-start 143 VOID - ""

echo "----------------------------------------"
echo "restart-connectivity-selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
