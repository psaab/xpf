#!/usr/bin/env bash
#
# test/incus/restart-connectivity-lib.sh — fail-closed ping-summary parser,
# bounded ping lifecycle, and systemd restart-attestation helpers for
# test/incus/test-restart-connectivity.sh (#19461).
#
# Sourced by test-restart-connectivity.sh AND restart-connectivity-selftest.sh.
# All live boundaries go through the caller-provided `incus` command/function
# and `sleep`, so the hermetic selftest drives the exact same code with mocks.

# Guard against double-sourcing.
[[ -n "${_RESTART_CONNECTIVITY_LIB_LOADED:-}" ]] && return 0 2>/dev/null
_RESTART_CONNECTIVITY_LIB_LOADED=1

# restart_sanitize_oneline <text> [max-len]
#
# Collapse CR/LF/tabs/runs of spaces into one single-line diagnostic token.
restart_sanitize_oneline() {
	local text="${1:-}" max_len="${2:-160}" cleaned
	cleaned=$(printf '%s' "$text" | tr '\r\n\t' '   ' | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//')
	if (( ${#cleaned} > max_len )); then
		cleaned="${cleaned:0:max_len}..."
	fi
	printf '%s\n' "$cleaned"
}

# restart_default_ping_wait_timeout <ping-count> <ping-interval> <reply-timeout>
#
# Compute the bounded default wait timeout for ping exit:
#   max(35, ceil((PING_COUNT - 1) * PING_INTERVAL + PING_REPLY_TIMEOUT + 15)).
restart_default_ping_wait_timeout() {
	local ping_count="$1" ping_interval="$2" reply_timeout="$3"
	LC_ALL=C awk -v cnt="$ping_count" -v iv="$ping_interval" -v wt="$reply_timeout" 'BEGIN {
		raw = (cnt - 1) * iv + wt + 15
		n = int(raw)
		if (raw > n) n++
		if (n < 35) n = 35
		printf "%d\n", n
	}'
}

# restart_validate_knobs <target> <cycles> <max-lost> <ping-count> <ping-interval> \
#                        <reply-timeout> <pre-wait> <wait-timeout> <wait-poll> <settle-time>
#
# Pure knob validator. Prints nothing and returns 0 when valid; prints an
# explicit reason on stdout and returns 1 when any knob is malformed or vacuous.
# Rejects leading zeros (octal arithmetic traps), >9-digit integers, vacuous
# MAX_LOST_PINGS >= PING_COUNT, and PRE_RESTART_WAIT >= ping transmit window.
restart_validate_knobs() {
	local target="${1:-}" cycles="${2:-}" max_lost="${3:-}" ping_count="${4:-}"
	local ping_interval="${5:-}" reply_timeout="${6:-}" pre_wait="${7:-}"
	local wait_timeout="${8:-}" wait_poll="${9:-}" settle_time="${10:-}"
	local re_pos='^[1-9][0-9]{0,8}$'
	local re_nonneg='^(0|[1-9][0-9]{0,8})$'

	if [[ -z "$target" || "$target" == *[[:space:]]* ]]; then
		printf 'invalid IPERF_TARGET: %q\n' "$target"
		return 1
	fi
	if [[ ! "$cycles" =~ $re_pos ]]; then
		printf 'RESTART_CYCLES must be a positive integer (1..999999999, got %q)\n' "$cycles"
		return 1
	fi
	if [[ ! "$max_lost" =~ $re_nonneg ]]; then
		printf 'MAX_LOST_PINGS must be a non-negative integer without leading zeros (got %q)\n' "$max_lost"
		return 1
	fi
	if [[ ! "$ping_count" =~ $re_pos ]]; then
		printf 'PING_COUNT must be a positive integer (1..999999999, got %q)\n' "$ping_count"
		return 1
	fi
	if (( 10#$max_lost >= 10#$ping_count )); then
		printf 'MAX_LOST_PINGS (%s) must be less than PING_COUNT (%s)\n' "$max_lost" "$ping_count"
		return 1
	fi
	if [[ ! "$ping_interval" =~ ^(0|[1-9][0-9]{0,8})(\.[0-9]{1,6})?$ ]] ||
		! LC_ALL=C awk -v v="$ping_interval" 'BEGIN { exit !(v + 0 > 0) }'; then
		printf 'PING_INTERVAL must be a positive number (got %q)\n' "$ping_interval"
		return 1
	fi
	if [[ ! "$reply_timeout" =~ $re_pos ]]; then
		printf 'PING_REPLY_TIMEOUT must be a positive integer (1..999999999, got %q)\n' "$reply_timeout"
		return 1
	fi
	if [[ ! "$pre_wait" =~ $re_nonneg ]]; then
		printf 'PRE_RESTART_WAIT must be a non-negative integer without leading zeros (got %q)\n' "$pre_wait"
		return 1
	fi
	if (( 10#$pre_wait > 0 )) &&
		! LC_ALL=C awk -v pre="$pre_wait" -v cnt="$ping_count" -v iv="$ping_interval" \
			'BEGIN { exit !(pre < (cnt - 1) * iv) }'; then
		printf 'PRE_RESTART_WAIT (%ss) must be less than ping transmit window (%s pings at %ss)\n' \
			"$pre_wait" "$ping_count" "$ping_interval"
		return 1
	fi
	if [[ ! "$wait_timeout" =~ $re_pos ]]; then
		printf 'PING_WAIT_TIMEOUT must be a positive integer (1..999999999, got %q)\n' "$wait_timeout"
		return 1
	fi
	if [[ ! "$wait_poll" =~ $re_pos ]]; then
		printf 'PING_WAIT_POLL must be a positive integer (1..999999999, got %q)\n' "$wait_poll"
		return 1
	fi
	if [[ ! "$settle_time" =~ $re_nonneg ]]; then
		printf 'SETTLE_TIME must be a non-negative integer without leading zeros (got %q)\n' "$settle_time"
		return 1
	fi
	return 0
}

# restart_parse_ping_summary <ping-output> <expected-count>
#
# Pure fail-closed parser for iputils ping output (IPv4 and IPv6).
# Prints on stdout and exits:
#   rc=0: "OK <transmitted> <received> <lost> <loss_pct>"
#   rc=1: "ERR <reason>"
#
# Refuses empty/whitespace logs, missing summary lines (truncated, error-only,
# or still-running logs), multiple/concatenated summaries, malformed summary
# lines, >9-digit counts (preventing 64-bit signed arithmetic wraparound),
# transmitted == 0, transmitted != expected_count, and received > transmitted.
restart_parse_ping_summary() {
	local raw="${1:-}" expected="${2:-}"
	if [[ ! "$expected" =~ ^[1-9][0-9]{0,8}$ ]]; then
		printf 'ERR invalid expected ping count: %q\n' "$expected"
		return 1
	fi
	local expected_num=$((10#$expected))

	local trimmed
	trimmed=$(printf '%s' "$raw" | tr -d '[:space:]')
	if [[ -z "$trimmed" ]]; then
		printf 'ERR ping output is empty (missing, truncated, or unreadable log)\n'
		return 1
	fi

	local summary_count=0 summary_line="" first_nonempty="" line
	while IFS= read -r line || [[ -n "$line" ]]; do
		line=${line%$'\r'}
		if [[ -z "$first_nonempty" && -n "${line//[[:space:]]/}" ]]; then
			first_nonempty="$line"
		fi
		if [[ "$line" =~ ^[[:space:]]*[0-9]+[[:space:]]+packets[[:space:]]+transmitted ]]; then
			summary_count=$((summary_count + 1))
			summary_line="$line"
		fi
	done <<<"$raw"

	if (( summary_count == 0 )); then
		local hint
		hint=$(restart_sanitize_oneline "$first_nonempty" 120)
		printf 'ERR no ping statistics summary line (still running, truncated, or error; first line: %s)\n' "$hint"
		return 1
	fi
	if (( summary_count > 1 )); then
		printf 'ERR multiple ping statistics summary lines (%d) — stale or concatenated ping log\n' "$summary_count"
		return 1
	fi

	# iputils ping statistics line (IPv4 and IPv6), e.g.:
	#   40 packets transmitted, 40 received, 0% packet loss, time 19530ms
	#   40 packets transmitted, 38 received, +2 errors, 5% packet loss, time 19532ms
	#   40 packets transmitted, 38 received, +2 corrupted, 5% packet loss, time 19532ms
	#   40 packets transmitted, 40 received, +1 duplicates, 0% packet loss, time 19530ms
	#   40 packets transmitted, 39 received, +1 out of order, 2.5% packet loss
	local re='^[[:space:]]*([0-9]+)[[:space:]]+packets transmitted,[[:space:]]+([0-9]+)[[:space:]]+received(,[[:space:]]+\+[0-9]+[[:space:]]+[A-Za-z]+([[:space:]]+[A-Za-z]+)*)*,[[:space:]]+([0-9]+(\.[0-9]+)?)%[[:space:]]+packet loss(,|[[:space:]]*$)'
	if [[ ! "$summary_line" =~ $re ]]; then
		local bad_line
		bad_line=$(restart_sanitize_oneline "$summary_line" 140)
		printf 'ERR malformed ping statistics summary line: %s\n' "$bad_line"
		return 1
	fi

	local raw_tx="${BASH_REMATCH[1]}"
	local raw_rx="${BASH_REMATCH[2]}"
	local loss_pct="${BASH_REMATCH[5]}"

	# Strip leading zeros (keeping "0") and reject >9-digit counts before bash
	# arithmetic so 64-bit wraparound cannot forge rx <= tx or tx == expected.
	local strip_tx="$raw_tx" strip_rx="$raw_rx"
	while [[ ${#strip_tx} -gt 1 && ${strip_tx:0:1} == "0" ]]; do
		strip_tx="${strip_tx:1}"
	done
	while [[ ${#strip_rx} -gt 1 && ${strip_rx:0:1} == "0" ]]; do
		strip_rx="${strip_rx:1}"
	done
	if (( ${#strip_tx} > 9 || ${#strip_rx} > 9 )); then
		printf 'ERR ping summary count out of range (transmitted=%s, received=%s)\n' "$raw_tx" "$raw_rx"
		return 1
	fi

	local tx=$((10#$strip_tx))
	local rx=$((10#$strip_rx))

	if (( tx == 0 )); then
		printf 'ERR ping transmitted 0 packets (expected %d)\n' "$expected_num"
		return 1
	fi
	if (( tx != expected_num )); then
		printf 'ERR ping transmitted %d packets, expected %d\n' "$tx" "$expected_num"
		return 1
	fi
	if (( rx < 0 || rx > tx )); then
		printf 'ERR invalid ping summary: received (%d) exceeds transmitted (%d)\n' "$rx" "$tx"
		return 1
	fi

	local lost=$((tx - rx))
	printf 'OK %d %d %d %s\n' "$tx" "$rx" "$lost" "$loss_pct"
	return 0
}

# restart_parse_unit_state <systemctl-show-output>
#
# Pure parser for:
#   systemctl show -p InvocationID -p MainPID -p ActiveState -p SubState -p NRestarts <unit>
# Prints on stdout and exits:
#   rc=0: "OK <invocation_id_or_-> <main_pid> <active_state> <sub_state> <nrestarts>"
#   rc=1: "ERR <reason>"
restart_parse_unit_state() {
	local raw="${1:-}"
	local inv="" pid="" active="" sub="" nrestarts=""
	local seen_inv=0 seen_pid=0 seen_active=0 seen_sub=0 seen_nrestarts=0 line
	while IFS= read -r line || [[ -n "$line" ]]; do
		line=${line%$'\r'}
		case "$line" in
		InvocationID=*)
			inv="${line#InvocationID=}"
			seen_inv=1
			;;
		MainPID=*)
			pid="${line#MainPID=}"
			seen_pid=1
			;;
		ActiveState=*)
			active="${line#ActiveState=}"
			seen_active=1
			;;
		SubState=*)
			sub="${line#SubState=}"
			seen_sub=1
			;;
		NRestarts=*)
			nrestarts="${line#NRestarts=}"
			seen_nrestarts=1
			;;
		esac
	done <<<"$raw"

	if (( seen_inv == 0 || seen_pid == 0 || seen_active == 0 || seen_sub == 0 || seen_nrestarts == 0 )); then
		printf 'ERR incomplete systemctl show output (InvocationID=%d MainPID=%d ActiveState=%d SubState=%d NRestarts=%d)\n' \
			"$seen_inv" "$seen_pid" "$seen_active" "$seen_sub" "$seen_nrestarts"
		return 1
	fi
	if [[ ! "$pid" =~ ^[0-9]{1,9}$ ]]; then
		printf 'ERR invalid MainPID in systemctl show output: %q\n' "$pid"
		return 1
	fi
	if [[ ! "$nrestarts" =~ ^[0-9]{1,9}$ ]]; then
		printf 'ERR invalid NRestarts in systemctl show output: %q\n' "$nrestarts"
		return 1
	fi
	if [[ -z "$active" || "$active" == *[[:space:]]* ]]; then
		printf 'ERR invalid ActiveState in systemctl show output: %q\n' "$active"
		return 1
	fi
	if [[ -z "$sub" || "$sub" == *[[:space:]]* ]]; then
		printf 'ERR invalid SubState in systemctl show output: %q\n' "$sub"
		return 1
	fi
	if [[ "$inv" == *[[:space:]]* ]]; then
		printf 'ERR invalid InvocationID in systemctl show output: %q\n' "$inv"
		return 1
	fi
	[[ -n "$inv" ]] || inv="-"
	printf 'OK %s %d %s %s %d\n' "$inv" "$((10#$pid))" "$active" "$sub" "$((10#$nrestarts))"
	return 0
}

# restart_verify_transition <pre-inv> <pre-pid> <pre-active> <pre-sub> \
#                           <post-inv> <post-pid> <post-active> <post-sub> <post-nrestarts> \
#                           <restart-rc> [restart-err]
#
# Pure verifier proving that `systemctl restart xpfd` succeeded and genuinely
# launched a new active/running daemon invocation (new InvocationID, new MainPID,
# ActiveState=active, SubState=running, and NRestarts=0 so a post-restart crash
# + auto-restart cannot pass). Prints "OK ..." (rc=0) or "ERR <reason>" (rc=1).
restart_verify_transition() {
	local pre_inv="${1:-}" pre_pid="${2:-}" pre_active="${3:-}" pre_sub="${4:-}"
	local post_inv="${5:-}" post_pid="${6:-}" post_active="${7:-}" post_sub="${8:-}"
	local post_nrestarts="${9:-}" restart_rc="${10:-1}" restart_err="${11:-}"

	if [[ ! "$restart_rc" =~ ^[0-9]{1,9}$ ]] || (( 10#$restart_rc != 0 )); then
		local detail=""
		if [[ -n "$restart_err" ]]; then
			detail=": $(restart_sanitize_oneline "$restart_err" 140)"
		fi
		printf 'ERR systemctl restart xpfd failed (rc=%s%s)\n' "$restart_rc" "$detail"
		return 1
	fi
	if [[ "$pre_active" != "active" || "$pre_sub" != "running" ]]; then
		printf 'ERR xpfd was not active/running before restart (ActiveState=%s, SubState=%s)\n' \
			"${pre_active:-<empty>}" "${pre_sub:-<empty>}"
		return 1
	fi
	if [[ -z "$pre_inv" || "$pre_inv" == "-" || ! "$pre_pid" =~ ^[1-9][0-9]{0,8}$ ]]; then
		printf 'ERR missing pre-restart xpfd identity (InvocationID=%s, MainPID=%s)\n' \
			"${pre_inv:-<empty>}" "${pre_pid:-<empty>}"
		return 1
	fi
	if [[ "$post_active" != "active" || "$post_sub" != "running" ]]; then
		printf 'ERR xpfd not active/running after restart (ActiveState=%s, SubState=%s, MainPID=%s)\n' \
			"${post_active:-<empty>}" "${post_sub:-<empty>}" "${post_pid:-<empty>}"
		return 1
	fi
	if [[ ! "$post_nrestarts" =~ ^[0-9]{1,9}$ ]] || (( 10#$post_nrestarts != 0 )); then
		printf 'ERR xpfd restarted unexpectedly after restart (NRestarts=%s)\n' "${post_nrestarts:-<empty>}"
		return 1
	fi
	if [[ -z "$post_inv" || "$post_inv" == "-" || ! "$post_pid" =~ ^[1-9][0-9]{0,8}$ ]]; then
		printf 'ERR missing post-restart xpfd identity (InvocationID=%s, MainPID=%s)\n' \
			"${post_inv:-<empty>}" "${post_pid:-<empty>}"
		return 1
	fi
	if [[ "$post_inv" == "$pre_inv" ]]; then
		printf 'ERR xpfd restart did not change InvocationID (%s)\n' "$pre_inv"
		return 1
	fi
	if (( 10#$post_pid == 10#$pre_pid )); then
		printf 'ERR xpfd restart did not change MainPID (%s)\n' "$pre_pid"
		return 1
	fi
	printf 'OK InvocationID %s -> %s, MainPID %d -> %d, NRestarts=0\n' \
		"$pre_inv" "$post_inv" "$((10#$pre_pid))" "$((10#$post_pid))"
	return 0
}

# restart_read_unit_state <instance> [unit]
#
# Query systemd properties for <unit> (default xpfd) on <instance> via incus.
restart_read_unit_state() {
	local instance="$1" unit="${2:-xpfd}" out rc=0
	if out=$(incus exec "$instance" -- systemctl show \
		-p InvocationID -p MainPID -p ActiveState -p SubState -p NRestarts "$unit" </dev/null 2>&1); then
		rc=0
	else
		rc=$?
		printf 'ERR failed to query %s state on %s (rc=%d: %s)\n' \
			"$unit" "$instance" "$rc" "$(restart_sanitize_oneline "$out" 120)"
		return 1
	fi
	restart_parse_unit_state "$out"
}

# restart_start_ping <host> <count> <interval> <reply-timeout> <target> <log-path> <pid-file>
#
# Remove any stale log/pidfile and launch a detached LC_ALL=C background iputils
# ping on <host>. Prints "OK <pid>" (rc=0) or "ERR <reason>" (rc=1).
restart_start_ping() {
	local host="$1" count="$2" interval="$3" reply_timeout="$4"
	local target="$5" log_path="$6" pid_file="$7"
	local out rc=0 pid
	if out=$(incus exec "$host" -- bash -c '
set -euo pipefail
count=$1
interval=$2
reply_timeout=$3
target=$4
log=$5
pidfile=$6
rm -f -- "$log" "$pidfile"
LC_ALL=C nohup ping -c "$count" -i "$interval" -W "$reply_timeout" -- "$target" >"$log" 2>&1 </dev/null &
pid=$!
printf "%s\n" "$pid" >"$pidfile"
printf "%s\n" "$pid"
' _ "$count" "$interval" "$reply_timeout" "$target" "$log_path" "$pid_file" </dev/null 2>&1); then
		rc=0
	else
		rc=$?
		printf 'ERR failed to start ping on %s (rc=%d: %s)\n' \
			"$host" "$rc" "$(restart_sanitize_oneline "$out" 120)"
		return 1
	fi
	pid=$(printf '%s\n' "$out" | tail -n 1 | tr -d '[:space:]')
	if [[ ! "$pid" =~ ^[1-9][0-9]{0,8}$ ]]; then
		printf 'ERR failed to capture numeric ping PID on %s (got: %s)\n' \
			"$host" "$(restart_sanitize_oneline "$out" 120)"
		return 1
	fi
	printf 'OK %s\n' "$pid"
	return 0
}

# restart_stop_ping <host> <pid> <pid-file> <log-path>
#
# Terminate the tracked ping PID on <host> (verifying comm=ping before TERM and
# again before KILL to avoid PID-reuse hazards) and remove its PID and log files.
restart_stop_ping() {
	local host="$1" pid="${2:-}" pid_file="${3:-}" log_path="${4:-}"
	incus exec "$host" -- bash -c '
pid=$1
pidfile=$2
log=$3
if [[ -z "$pid" && -n "$pidfile" && -r "$pidfile" ]]; then
	pid=$(tr -d "[:space:]" <"$pidfile" 2>/dev/null || true)
fi
if [[ "$pid" =~ ^[1-9][0-9]{0,8}$ ]] && kill -0 "$pid" 2>/dev/null; then
	comm=""
	if [[ -r "/proc/$pid/comm" ]]; then
		comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)
	fi
	if [[ -z "$comm" || "$comm" == "ping" ]]; then
		kill -TERM "$pid" 2>/dev/null || true
		sleep 1 || true
		if kill -0 "$pid" 2>/dev/null; then
			comm2=""
			if [[ -r "/proc/$pid/comm" ]]; then
				comm2=$(cat "/proc/$pid/comm" 2>/dev/null || true)
			fi
			if [[ -z "$comm2" || "$comm2" == "ping" ]]; then
				kill -KILL "$pid" 2>/dev/null || true
			fi
		fi
	fi
fi
[[ -n "$pidfile" ]] && rm -f -- "$pidfile"
[[ -n "$log" ]] && rm -f -- "$log"
' _ "$pid" "$pid_file" "$log_path" </dev/null >/dev/null 2>&1 || true
}

# restart_cleanup_ping_files <host> <pid-file> <log-path>
restart_cleanup_ping_files() {
	local host="$1" pid_file="${2:-}" log_path="${3:-}"
	incus exec "$host" -- rm -f -- "$pid_file" "$log_path" </dev/null >/dev/null 2>&1 || true
}

# restart_wait_ping_exit <host> <pid> <timeout-s> [poll-s]
#
# Bounded attempt-counted wait until the remote ping PID exits. Uses explicit
# ALIVE/GONE/EPERM output so incus exec transport failures and EPERM are never
# mistaken for process exit, and checks /proc/$pid/comm against PID reuse. On
# timeout or unexpected output, stops the remote ping and fails closed.
restart_wait_ping_exit() {
	local host="$1" pid="${2:-}" timeout_s="${3:-35}" poll_s="${4:-1}"
	if [[ ! "$pid" =~ ^[1-9][0-9]{0,8}$ ]]; then
		printf 'ERR invalid ping PID: %q\n' "$pid"
		return 1
	fi
	if [[ ! "$timeout_s" =~ ^[1-9][0-9]{0,8}$ || ! "$poll_s" =~ ^[1-9][0-9]{0,8}$ ]]; then
		printf 'ERR invalid wait budget (timeout=%q poll=%q)\n' "$timeout_s" "$poll_s"
		return 1
	fi

	local waited=0 state rc=0
	while :; do
		if state=$(incus exec "$host" -- bash -c '
pid=$1
if kill -0 "$pid" 2>/dev/null; then
	if [[ -r "/proc/$pid/comm" ]]; then
		comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)
		if [[ -n "$comm" && "$comm" != "ping" ]]; then
			echo GONE
			exit 0
		fi
	fi
	if [[ -r "/proc/$pid/stat" ]]; then
		stat_line=$(cat "/proc/$pid/stat" 2>/dev/null || true)
		proc_state=${stat_line##*) }
		proc_state=${proc_state%% *}
		if [[ "$proc_state" == "Z" ]]; then
			echo GONE
			exit 0
		fi
	fi
	echo ALIVE
elif [[ -d "/proc/$pid" ]]; then
	echo EPERM
else
	echo GONE
fi
' _ "$pid" </dev/null 2>&1); then
			rc=0
		else
			rc=$?
			printf 'ERR failed to poll ping pid %s on %s (rc=%d: %s)\n' \
				"$pid" "$host" "$rc" "$(restart_sanitize_oneline "$state" 120)"
			return 1
		fi
		state=$(printf '%s\n' "$state" | tail -n 1 | tr -d '[:space:]')
		case "$state" in
		GONE)
			printf 'OK exited\n'
			return 0
			;;
		EPERM)
			printf 'ERR cannot signal/poll ping pid %s on %s (EPERM)\n' "$pid" "$host"
			return 1
			;;
		ALIVE)
			if (( waited >= 10#$timeout_s )); then
				restart_stop_ping "$host" "$pid" "" ""
				printf 'ERR ping pid %s still running after %ds (killed)\n' "$pid" "$((10#$timeout_s))"
				return 1
			fi
			sleep "$poll_s"
			waited=$((waited + 10#$poll_s))
			;;
		*)
			restart_stop_ping "$host" "$pid" "" ""
			printf 'ERR unexpected ping poll state for pid %s: %s\n' \
				"$pid" "$(restart_sanitize_oneline "$state" 120)"
			return 1
			;;
		esac
	done
}

# restart_read_ping_log <host> <log-path>
#
# Read the ping log from <host> without swallowing read/missing-file errors.
restart_read_ping_log() {
	local host="$1" log_path="$2"
	incus exec "$host" -- cat -- "$log_path" </dev/null
}
