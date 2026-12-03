#!/usr/bin/env bash
#
# Helpers for the main iperf3 client in test-failover.sh. Its PID is recorded
# separately from the pool-mode client so a second iperf3 process cannot mask
# loss of the stream being measured.

# failover_start_main_iperf <duration> <target> <port> <streams> <log> <pidfile> [interval]
#   Optional interval preserves the default client command exactly when absent.
#   The client runs under timeout(1) with a wall clock of duration +
#   FAILOVER_IPERF_TIMEOUT_MARGIN (default 30s). --connect-timeout covers the
#   connect only, and a flaky far end can hang the final control exchange
#   forever (#11861). The pidfile records the timeout supervisor, whose cmdline
#   still carries the iperf3 match keys for failover_main_iperf_running.
failover_start_main_iperf() {
	local duration="$1" target="$2" port="$3" streams="$4" log="$5" pidfile="$6"
	local margin="${FAILOVER_IPERF_TIMEOUT_MARGIN:-30}"
	local interval="${7:-}"
	case "$margin" in ''|*[!0-9]*) margin=30 ;; esac
	local wall=$(( duration + margin ))
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		interval_args=()
		if [[ -n "$8" ]]; then interval_args=(-i "$8"); fi
		timeout -k 5 "$7" iperf3 --json-stream --forceflush --connect-timeout 5000 "${interval_args[@]}" -t "$1" -c "$2" -p "$3" -P "$4" >"$5" 2>&1 &
		echo "$!" > "$6"
	' _ "$duration" "$target" "$port" "$streams" "$log" "$pidfile" "$wall" "$interval"
}

# failover_stop_main_iperf <pidfile> <target> <port> <streams>
#   Stop only the client supervisor recorded by failover_start_main_iperf.
failover_stop_main_iperf() {
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		pid=$(cat "$1" 2>/dev/null) || exit 0
		case "$pid" in ""|*[!0-9]*) exit 0 ;; esac
		matches_iperf() {
			local proc_pid="$1" cmdline
			cmdline=$(tr "\000" " " <"/proc/$proc_pid/cmdline" 2>/dev/null) || return 1
			[[ "$cmdline" == *iperf3* && "$cmdline" == *"-c $2"* && "$cmdline" == *"-p $3"* && "$cmdline" == *"-P $4"* ]]
		}
		matches_client() {
			local cmdline
			cmdline=$(tr "\000" " " <"/proc/$pid/cmdline" 2>/dev/null) || return 1
			[[ "$cmdline" == *timeout*iperf3*"-c $2"*"-p $3"*"-P $4"* ]]
		}
		matches_client || exit 0
		children=$(pgrep -P "$pid" 2>/dev/null || true)
		pkill -TERM -P "$pid" 2>/dev/null || true
		kill -TERM "$pid" 2>/dev/null || true
		for _ in {1..5}; do
			alive=0
			if matches_client; then alive=1; fi
			for child in $children; do
				if matches_iperf "$child" "$2" "$3" "$4"; then alive=1; fi
			done
			(( alive == 0 )) && exit 0
			sleep 1
		done
		for child in $children; do
			if matches_iperf "$child" "$2" "$3" "$4"; then
				kill -KILL "$child" 2>/dev/null || true
			fi
		done
		matches_client && kill -KILL "$pid" 2>/dev/null || true
	' _ "$1" "$2" "$3" "$4" &>/dev/null
}

# failover_main_iperf_running <pidfile> <target> <port> <streams>
failover_main_iperf_running() {
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		pid=$(cat "$1" 2>/dev/null) || exit 1
		case "$pid" in ""|*[!0-9]*) exit 1 ;; esac
		kill -0 "$pid" 2>/dev/null || exit 1
		cmdline=$(tr "\000" " " <"/proc/$pid/cmdline" 2>/dev/null) || exit 1
		[[ "$cmdline" == *iperf3* && "$cmdline" == *"-c $2"* && "$cmdline" == *"-p $3"* && "$cmdline" == *"-P $4"* ]]
	' _ "$1" "$2" "$3" "$4" &>/dev/null
}
# The client emits JSON Lines. Keep these Python snippets shared by the pure
# local predicates and the remote helpers so fixture tests exercise the same
# parsing rules as the live wait/retry path.
FAILOVER_JSON_STREAM_COMPLETION_CHECK='
import json
import sys

def reject_constant(value):
    raise ValueError("non-standard JSON constant: " + value)

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        text = stream.read()
except (OSError, UnicodeError):
    raise SystemExit(1)

def completed(value):
    return isinstance(value, dict) and value.get("event") != "error" and (
        value.get("event") == "end" or value.get("completed") is True
    )

try:
    document = json.loads(text, parse_constant=reject_constant)
except (json.JSONDecodeError, ValueError):
    document = None
else:
    if completed(document):
        raise SystemExit(0)
    raise SystemExit(1)

found = False
for line in text.splitlines():
    if not line.strip():
        continue
    try:
        event = json.loads(line, parse_constant=reject_constant)
    except (json.JSONDecodeError, ValueError):
        raise SystemExit(1)
    if isinstance(event, dict) and event.get("event") == "error":
        raise SystemExit(1)
    found = completed(event) or found
raise SystemExit(0 if found else 1)
'

FAILOVER_JSON_STREAM_CONNECT_ERROR_CHECK='
import json
import sys

def reject_constant(value):
    raise ValueError("non-standard JSON constant: " + value)

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                event = json.loads(line, parse_constant=reject_constant)
            except (json.JSONDecodeError, ValueError):
                raise SystemExit(1)
            if isinstance(event, dict) and event.get("event") == "error":
                error_data = event.get("data")
                if (
                    isinstance(error_data, str)
                    and "unable to connect" in error_data.lower()
                ):
                    raise SystemExit(0)
except (OSError, UnicodeError):
    raise SystemExit(1)
raise SystemExit(1)
'

# failover_json_stream_completed <local-log>
#   Testable, local predicate shared by the remote result waiter.
failover_json_stream_completed() {
	python3 -c "$FAILOVER_JSON_STREAM_COMPLETION_CHECK" "$1" >/dev/null 2>&1
}

# failover_json_stream_connect_error <local-log>
#   True only when a valid error event carries the captured connect-failure signal.
failover_json_stream_connect_error() {
	python3 -c "$FAILOVER_JSON_STREAM_CONNECT_ERROR_CHECK" "$1" >/dev/null 2>&1
}

# failover_main_iperf_connect_failed <remote-log>
#   Check the captured connection-failure signal on the LAN host.
failover_main_iperf_connect_failed() {
	incus exec "$CLUSTER_LAN_HOST" -- python3 -c \
		"$FAILOVER_JSON_STREAM_CONNECT_ERROR_CHECK" "$1" >/dev/null 2>&1
}

# failover_main_iperf_result_complete <remote-log>
#   Check completion once without waiting; a missing marker remains false.
failover_main_iperf_result_complete() {
	incus exec "$CLUSTER_LAN_HOST" -- python3 -c \
		"$FAILOVER_JSON_STREAM_COMPLETION_CHECK" "$1" >/dev/null 2>&1
}

# failover_wait_main_iperf_result <log> <timeout>
#   Wait up to timeout seconds for a valid JSON completion event. A missing
#   end marker, malformed/truncated line, or unreadable log never implies
#   completion; expiry is a VOID for the caller to report.
failover_wait_main_iperf_result() {
	local log="$1" wait_seconds="$2"
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		log=$1
		checker=$2
		remaining=$3
		while (( remaining > 0 )); do
			if python3 -c "$checker" "$log" >/dev/null 2>&1; then
				exit 0
			fi
			sleep 1
			remaining=$((remaining - 1))
		done
		python3 -c "$checker" "$log" >/dev/null 2>&1
	' _ "$log" "$FAILOVER_JSON_STREAM_COMPLETION_CHECK" "$wait_seconds" &>/dev/null
}

# failover_start_pool_probe <src> <target> <port> <log> <pidfile> [duration] [wall_timeout]
#   Remove any prior probe log and pidfile in a separate exec (#18567), then
#   launch the #8280 post-failback pool-mode iperf3 probe under timeout(1),
#   record the supervisor PID in pidfile, and wait briefly for execve to
#   populate /proc/<pid>/cmdline so an immediate failover_wait_pool_probe call
#   cannot race fork-before-execve (#19205). Returns non-zero if either exec
#   fails so callers treat an unstarted probe as VOID and never score a stale
#   log.
failover_start_pool_probe() {
	local src="$1" target="$2" port="$3" log="$4" pidfile="$5"
	local duration="${6:-6}" wall="${7:-12}"
	case "$duration" in ''|*[!0-9]*) duration=6 ;; esac
	case "$wall" in ''|*[!0-9]*) wall=12 ;; esac
	(( 10#$duration >= 1 )) || duration=6
	(( 10#$wall > 10#$duration )) || wall=$(( 10#$duration + 6 ))
	incus exec "$CLUSTER_LAN_HOST" -- rm -f -- "$log" "$pidfile" </dev/null || return 1
	# shellcheck disable=SC2016 # positional args expand inside the remote bash -c
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		timeout -k 2 "$6" iperf3 --connect-timeout 3000 -B "$1" -t "$5" -c "$2" -p "$3" </dev/null >"$4" 2>&1 &
		pid=$!
		printf "%s\n" "$pid" > "$7" || exit 1
		for _ in {1..25}; do
			kill -0 "$pid" 2>/dev/null || exit 0
			cmdline=" $(tr "\000" " " <"/proc/$pid/cmdline" 2>/dev/null) " || exit 0
			if [[ "$cmdline" == *iperf3* && "$cmdline" == *" -B $1 "* && "$cmdline" == *" -c $2 "* && "$cmdline" == *" -p $3 "* ]]; then
				exit 0
			fi
			sleep 0.02
		done
		exit 0
	' _ "$src" "$target" "$port" "$log" "$duration" "$wall" "$pidfile" </dev/null || return 1
}

# failover_poll_pool_sessions <query_fn> <node> [max_polls] [interval_sec] [max_wall_seconds]
#   Sample <query_fn> <node> while the post-failback pool probe is actively
#   transferring (#19205). Sleeps interval_sec before each sample so a freshly
#   launched probe can finish its TCP handshake, bounds total polling by
#   max_wall_seconds so slow RPCs cannot sample after the live transfer ends,
#   breaks immediately on the first numeric count >= 1, and returns 0 only if
#   the latest in-window sample was a valid 0 (otherwise VOID). A non-zero exit
#   from query_fn is always treated as VOID regardless of stdout.
failover_poll_pool_sessions() {
	local query_fn="$1" node="$2"
	local max_polls="${3:-8}" interval="${4:-0.5}" max_wall="${5:-5}"
	case "$max_polls" in ''|*[!0-9]*) max_polls=8 ;; esac
	(( 10#$max_polls >= 1 )) || max_polls=1
	[[ "$interval" =~ ^[0-9]+(\.[0-9]+)?$ ]] || interval=0.5
	case "$max_wall" in ''|*[!0-9]*) max_wall=5 ;; esac
	local start_sec=$SECONDS deadline=0
	if (( 10#$max_wall > 0 )); then
		deadline=$(( start_sec + 10#$max_wall ))
	fi
	local attempt count last_sample=VOID
	for (( attempt = 1; attempt <= 10#$max_polls; attempt++ )); do
		if (( attempt > 1 && deadline > 0 && SECONDS >= deadline )); then
			break
		fi
		if [[ ! "$interval" =~ ^0+(\.0+)?$ ]]; then
			sleep "$interval"
		fi
		if (( attempt > 1 && deadline > 0 && SECONDS >= deadline )); then
			break
		fi
		if ! count=$("$query_fn" "$node"); then
			count=""
		fi
		case "$count" in
		''|*[!0-9]*)
			last_sample=VOID
			;;
		*)
			if (( 10#$count >= 1 )); then
				echo $(( 10#$count ))
				return 0
			fi
			if (( deadline == 0 || SECONDS < deadline )); then
				last_sample=0
			else
				break
			fi
			;;
		esac
	done
	echo "$last_sample"
}

# failover_wait_pool_probe <pidfile> <src> <target> <port> [wait_seconds] [poll_interval]
#   Wait up to wait_seconds for the post-failback pool iperf3 supervisor
#   recorded in pidfile to exit, so callers never read the probe log before
#   iperf3 finishes writing "iperf Done." and never leave a stray probe on
#   POOL_POST_PORT (#19205).
#   Exit codes:
#     0   - tracked probe exited cleanly (or no longer matches this tuple)
#     124 - probe outlived wait_seconds and was terminated (TERM -> KILL)
#     2   - inspection/transport failure (missing/corrupt pidfile or incus exec error)
failover_wait_pool_probe() {
	local pidfile="$1" src="$2" target="$3" port="$4"
	local wait_seconds="${5:-14}" poll_interval="${6:-0.5}"
	case "$wait_seconds" in ''|*[!0-9]*) wait_seconds=14 ;; esac
	[[ "$poll_interval" =~ ^[0-9]+(\.[0-9]+)?$ ]] || poll_interval=0.5
	local attempt rc=2
	for attempt in 1 2; do
		# shellcheck disable=SC2016 # positional args expand inside the remote bash -c
		if incus exec "$CLUSTER_LAN_HOST" -- bash -c '
			pidfile=$1 src=$2 target=$3 port=$4 wait_seconds=$5 poll_interval=$6
			pid=$(cat "$pidfile" 2>/dev/null) || exit 2
			case "$pid" in ""|*[!0-9]*) exit 2 ;; esac
			matches_probe() {
				local proc_pid="$1" cmdline
				kill -0 "$proc_pid" 2>/dev/null || return 1
				cmdline=" $(tr "\000" " " <"/proc/$proc_pid/cmdline" 2>/dev/null) " || return 1
				[[ "$cmdline" == *iperf3* && "$cmdline" == *" -B $src "* && "$cmdline" == *" -c $target "* && "$cmdline" == *" -p $port "* ]]
			}
			deadline=$(( SECONDS + 10#$wait_seconds ))
			while matches_probe "$pid"; do
				if (( SECONDS >= deadline )); then
					children=$(pgrep -P "$pid" 2>/dev/null || true)
					pkill -TERM -P "$pid" 2>/dev/null || true
					kill -TERM "$pid" 2>/dev/null || true
					sleep 1
					for child in $children; do
						if matches_probe "$child"; then
							kill -KILL "$child" 2>/dev/null || true
						fi
					done
					matches_probe "$pid" && kill -KILL "$pid" 2>/dev/null || true
					for _ in {1..10}; do
						still_alive=0
						matches_probe "$pid" && still_alive=1
						for child in $children; do
							matches_probe "$child" && still_alive=1
						done
						(( still_alive == 0 )) && break
						sleep 0.02
					done
					exit 124
				fi
				sleep "$poll_interval"
			done
			exit 0
		' _ "$pidfile" "$src" "$target" "$port" "$wait_seconds" "$poll_interval" </dev/null &>/dev/null; then
			return 0
		else
			rc=$?
		fi
		case "$rc" in
		124) return 124 ;;
		2)   return 2 ;;
		esac
		(( attempt == 1 )) && sleep 0.5
	done
	return 2
}

# failover_pool_probe_verdict <probe-log-text>
#   Scores the #8280 post-failback pool-mode iperf3 probe (#18567). Prints
#   `pass` when the client finished (`iperf Done`), `busy` when the server
#   answered "the server is busy", and `fail` otherwise. A busy reply crossed
#   the firewall on the probe's own TCP control connection, so the pool-NAT
#   handshake worked, but the probe measured nothing: the caller reports it
#   as VOID, never as the #8341 data-path FAIL and never as a PASS.
failover_pool_probe_verdict() {
	local log="$1"
	if grep -q 'iperf Done' <<<"$log"; then
		echo pass
	elif grep -q 'the server is busy' <<<"$log"; then
		echo busy
	else
		echo fail
	fi
}
