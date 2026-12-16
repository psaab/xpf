#!/usr/bin/env bash
# Hermetic JSON-stream client checks; the incus function below executes only
# the client lib's remote shell locally, with a fake iperf3 executable.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/failover-client-lib.sh
source "${SCRIPT_DIR}/failover-client-lib.sh"

PASS=0
FAIL=0
ok() { echo "PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $1" >&2; FAIL=$((FAIL + 1)); }

TMP_DIR=$(mktemp -d)
trap 'failover_stop_main_iperf "$TMP_DIR/main.pid" 192.0.2.1 5211 8 || true; failover_stop_main_iperf "$TMP_DIR/pool.pid" 192.0.2.1 5210 2 || true; failover_wait_pool_probe "$TMP_DIR/post-live.pid" 10.0.62.240 192.0.2.1 5209 0 0.05 || true; failover_wait_pool_probe "$TMP_DIR/post-hung.pid" 10.0.62.240 192.0.2.1 5209 0 0.05 || true; failover_wait_pool_probe "$TMP_DIR/post-other.pid" 10.0.62.240 192.0.2.1 5210 0 0.05 || true; rm -rf "$TMP_DIR"' EXIT

CONNECT_ERROR_FIXTURE="${SCRIPT_DIR}/failover-client-connect-error.jsonl"
if failover_json_stream_connect_error "$CONNECT_ERROR_FIXTURE"; then
	ok "captured iperf3 error event selects the startup retry path"
else
	bad "captured iperf3 error event selects the startup retry path"
fi

CLUSTER_LAN_HOST=local-test
incus() {
	[[ "$1" == exec && "$2" == "$CLUSTER_LAN_HOST" && "$3" == -- ]] || return 90
	shift 3
	"$@"
}
if failover_main_iperf_connect_failed "$CONNECT_ERROR_FIXTURE"; then
	ok "remote retry wrapper parses the captured JSON failure event"
else
	bad "remote retry wrapper parses the captured JSON failure event"
fi
if failover_json_stream_completed "$CONNECT_ERROR_FIXTURE"; then
	bad "failed connect with event:end is not successful completion"
else
	ok "failed connect with event:end is not successful completion"
fi
if failover_main_iperf_result_complete "$CONNECT_ERROR_FIXTURE"; then
	bad "failed connect with event:end is not rejoin/manual survival evidence"
else
	ok "failed connect with event:end is not rejoin/manual survival evidence"
fi

cat >"$TMP_DIR/healthy-completed.jsonl" <<'JSON'
{"event":"start","data":{"test_start":{"duration":120}}}
{"event":"interval","data":{"sum":{"start":0,"end":1,"bits_per_second":8000000000}}}
{"event":"end","data":{}}
JSON
if failover_json_stream_completed "$TMP_DIR/healthy-completed.jsonl"; then
	ok "healthy JSON event:end completes the result waiter"
else
	bad "healthy JSON event:end completes the result waiter"
fi
if failover_main_iperf_result_complete "$TMP_DIR/healthy-completed.jsonl"; then
	ok "healthy JSON event:end is rejoin/manual survival evidence"
else
	bad "healthy JSON event:end is rejoin/manual survival evidence"
fi
if grep -Eq 'iperf Done|\[SUM\].*sender' "$TMP_DIR/healthy-completed.jsonl"; then
	bad "legacy text-only waiter misses healthy completed JSON stream (RED-before)"
else
	ok "legacy text-only waiter misses healthy completed JSON stream (RED-before)"
fi

cat >"$TMP_DIR/healthy.jsonl" <<'JSON'
{"event":"start","data":{"test_start":{"duration":120}}}
{"event":"interval","data":{"sum":{"start":0,"end":1,"bits_per_second":8000000000}}}
JSON
if failover_json_stream_connect_error "$TMP_DIR/healthy.jsonl"; then
	bad "healthy JSON stream start does not trigger a retry"
else
	ok "healthy JSON stream start does not trigger a retry"
fi
if failover_main_iperf_connect_failed "$TMP_DIR/healthy.jsonl"; then
	bad "remote retry wrapper does not retry a healthy stream start"
else
	ok "remote retry wrapper does not retry a healthy stream start"
fi

printf '%s\n' '{"event":"error","data":"unable to open local socket"}' \
	>"$TMP_DIR/unrelated-error.jsonl"
if failover_json_stream_connect_error "$TMP_DIR/unrelated-error.jsonl"; then
	bad "unrelated JSON error event does not trigger a retry"
else
	ok "unrelated JSON error event does not trigger a retry"
fi
if failover_main_iperf_connect_failed "$TMP_DIR/unrelated-error.jsonl"; then
	bad "remote retry wrapper ignores unrelated JSON error events"
else
	ok "remote retry wrapper ignores unrelated JSON error events"
fi
if failover_json_stream_completed "$TMP_DIR/healthy.jsonl"; then
	bad "healthy stream without end event remains incomplete"
else
	ok "healthy stream without end event remains incomplete"
fi

cat >"$TMP_DIR/truncated.jsonl" <<'JSON'
{"event":"end"
JSON
if failover_json_stream_completed "$TMP_DIR/truncated.jsonl"; then
	bad "truncated JSON end line is not completion evidence"
else
	ok "truncated JSON end line is not completion evidence"
fi

printf '%s\n' '{"event":"end","nonstandard":NaN}' >"$TMP_DIR/nonstandard.jsonl"
if failover_json_stream_completed "$TMP_DIR/nonstandard.jsonl"; then
	bad "non-standard JSON constants do not count as valid completion"
else
	ok "non-standard JSON constants do not count as valid completion"
fi

printf '%s\n' '{"event":"error","data":"unable to connect","nonstandard":NaN}' \
	>"$TMP_DIR/nonstandard-error.jsonl"
if failover_json_stream_connect_error "$TMP_DIR/nonstandard-error.jsonl"; then
	bad "non-standard JSON error event does not trigger a retry"
else
	ok "non-standard JSON error event does not trigger a retry"
fi

printf '%s\n' '{"completed":true,"observed_end_sec":120}' >"$TMP_DIR/metrics.json"
if failover_json_stream_completed "$TMP_DIR/metrics.json"; then
	ok "validated metrics completed flag is accepted"
else
	bad "validated metrics completed flag is accepted"
fi

COMMAND_SHAPE_OK=0
incus() {
	[[ "$1" == exec && "$2" == "$CLUSTER_LAN_HOST" && "$3" == -- ]] || return 90
	local command="$6"
	if [[ "$command" == *"interval_args=()"* &&
	      "$command" == *'interval_args=(-i "$8")'* &&
	      "$command" == *"iperf3 --json-stream --forceflush --connect-timeout 5000 "* &&
	      "$command" == *'-t "$1" -c "$2" -p "$3" -P "$4"'* ]]; then
		COMMAND_SHAPE_OK=1
	fi
	shift 3
	"$@"
}

mkdir -p "$TMP_DIR/bin"
cat >"$TMP_DIR/bin/iperf3" <<'MOCK'
#!/usr/bin/env bash
[[ " $* " == *" --json-stream "* && " $* " == *" --forceflush "* ]] || exit 90
case " $* " in
	*" -p 5211 "*) args_file="${MOCK_ARGS_DIR}/main.args" ;;
	*" -p 5212 "*) args_file="${MOCK_ARGS_DIR}/interval.args" ;;
	*" -p 5210 "*) args_file="${MOCK_ARGS_DIR}/pool.args" ;;
	*) exit 91 ;;
esac
printf ' %s' "$@" >"$args_file"
printf '\n' >>"$args_file"
sleep 60 &
child=$!
trap 'kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true' TERM EXIT
wait "$child"
MOCK
chmod +x "$TMP_DIR/bin/iperf3"
PATH="${TMP_DIR}/bin:${PATH}"
export PATH
CLUSTER_LAN_HOST=local-test
MOCK_ARGS_DIR="$TMP_DIR"
export MOCK_ARGS_DIR
export FAILOVER_IPERF_TIMEOUT_MARGIN=30

failover_start_main_iperf 60 192.0.2.1 5211 8 "$TMP_DIR/main.log" "$TMP_DIR/main.pid"
main_pid=$(cat "$TMP_DIR/main.pid" 2>/dev/null || true)
if [[ "$COMMAND_SHAPE_OK" == 1 && "$main_pid" =~ ^[0-9]+$ ]] &&
   failover_main_iperf_running "$TMP_DIR/main.pid" 192.0.2.1 5211 8; then
	ok "JSON client command shape and main process identity are preserved"
else
	bad "JSON client command shape and main process identity are preserved"
fi
if ! grep -qE '(^| )-i( |$)' "$TMP_DIR/main.args"; then
	ok "omitted interval keeps the existing iperf3 command unchanged"
else
	bad "omitted interval keeps the existing iperf3 command unchanged"
fi

failover_start_main_iperf 60 192.0.2.1 5212 2 "$TMP_DIR/interval.log" "$TMP_DIR/interval.pid" 0.1
interval_pid=$(cat "$TMP_DIR/interval.pid" 2>/dev/null || true)
if [[ "$interval_pid" =~ ^[0-9]+$ ]] &&
   failover_main_iperf_running "$TMP_DIR/interval.pid" 192.0.2.1 5212 2 &&
   grep -qE '(^| )-i 0\.1( |$)' "$TMP_DIR/interval.args"; then
	ok "tracked client passes the configured 100-ms interval"
else
	bad "tracked client passes the configured 100-ms interval"
fi

failover_start_main_iperf 60 192.0.2.1 5210 2 "$TMP_DIR/pool.log" "$TMP_DIR/pool.pid"
pool_pid=$(cat "$TMP_DIR/pool.pid" 2>/dev/null || true)
if [[ "$pool_pid" =~ ^[0-9]+$ ]] &&
   ! failover_main_iperf_running "$TMP_DIR/pool.pid" 192.0.2.1 5211 8; then
	ok "main process identification rejects a second client tuple"
else
	bad "main process identification rejects a second client tuple"
fi

failover_stop_main_iperf "$TMP_DIR/main.pid" 192.0.2.1 5211 8
failover_stop_main_iperf "$TMP_DIR/interval.pid" 192.0.2.1 5212 2
if ! failover_main_iperf_running "$TMP_DIR/main.pid" 192.0.2.1 5211 8 &&
   ! failover_main_iperf_running "$TMP_DIR/interval.pid" 192.0.2.1 5212 2 &&
   kill -0 "$pool_pid" 2>/dev/null; then
	ok "termination stops only the tracked main JSON clients"
else
	bad "termination stops only the tracked main JSON clients"
fi
failover_stop_main_iperf "$TMP_DIR/pool.pid" 192.0.2.1 5210 2
if ! kill -0 "$pool_pid" 2>/dev/null; then
	ok "separate client termination remains scoped to its pidfile"
else
	bad "separate client termination remains scoped to its pidfile"
fi


# #18567, #20247: the post-failback pool probe verdict and its port.
for cell in \
	"pass|[  5]   0.00-2.00   sec  1.2 GBytes  5.1 Gbits/sec  receiver
iperf Done." \
	"pass|[  5]   0.00-6.00   sec   640 KBytes   874 Kbits/sec  receiver
iperf Done." \
	"pass|[SUM]   0.00-6.00   sec   100 MBytes   140 Mbits/sec  receiver
iperf Done." \
	"fail|[  5]   0.00-6.00   sec  0.00 Bytes  0.00 bits/sec    0             sender
[  5]   0.00-6.00   sec  0.00 Bytes  0.00 bits/sec                  receiver

iperf Done." \
	"fail|[  5]   0.00-6.00   sec   256 Bytes   341 bits/sec  receiver
iperf Done." \
	"fail|[  5]   0.00-6.00   sec  1.2 GBytes  5.1 Gbits/sec    0             sender
iperf Done." \
	"fail|iperf Done." \
	"busy|iperf3: error - the server is busy running a test. try again later" \
	"fail|iperf3: error - unable to connect to server - server may have stopped running or not be running: Connection timed out" \
	"fail|[  5]   0.00-1.00   sec   640 KBytes  5.24 Mbits/sec  receiver
[  5]   1.00-2.00   sec  0.00 Bytes  0.00 bits/sec" \
	"fail|" ; do
	want=${cell%%|*}
	got=$(failover_pool_probe_verdict "${cell#*|}")
	if [[ "$got" == "$want" ]]; then
		ok "pool probe verdict: ${want} for '${cell#*|}'"
	else
		bad "pool probe verdict: want ${want}, got ${got} for '${cell#*|}'"
	fi
done
# A client killed by timeout(1) prints interval and receiver lines but no
# "iperf Done"; the fixture above pins that it scores fail, not pass.
TF="${SCRIPT_DIR}/test-failover.sh"
LIB="${SCRIPT_DIR}/failover-client-lib.sh"
# shellcheck disable=SC2016 # the patterns match the script's literal ${...}
{
	pool_port=$(sed -n 's/^POOL_PORT="${POOL_PORT:-\([0-9]*\)}"$/\1/p' "$TF")
	post_port=$(sed -n 's/^POOL_POST_PORT="${POOL_POST_PORT:-\([0-9]*\)}"$/\1/p' "$TF")
	main_port=$(sed -n 's/^IPERF_PORT="${IPERF_PORT:-\([0-9]*\)}"$/\1/p' "$TF")
	post_assigns=$(grep -c '^[[:space:]]*POOL_POST_PORT=' "$TF")
	phase1b_on_pool=$(grep -c -- '-p ${POOL_PORT} -P 2 > /tmp/iperf3-pool-8280.log' "$TF")
	probe_on_post=$(grep -Pzoc 'failover_start_pool_probe "\$POOL_SRC" "\$IPERF_TARGET" "\$POOL_POST_PORT" \\\n\s*/tmp/iperf3-pool-8280-post\.log /tmp/iperf3-pool-8280-post\.pid' "$TF" || true)
}
if [[ -z "$pool_port" || -z "$post_port" || -z "$main_port" ]]; then
	bad "could not read the POOL_PORT / POOL_POST_PORT / IPERF_PORT defaults from test-failover.sh (got '${pool_port}' '${post_port}' '${main_port}'): the port cell is not measuring anything"
elif [[ "$post_assigns" == 1 && "$phase1b_on_pool" == 1 && "$probe_on_post" == 1 &&
      "$pool_port" != "$post_port" && "$main_port" != "$post_port" ]]; then
	ok "the post-failback pool probe uses its own port (${post_port}; Phase 1b runs on POOL_PORT ${pool_port}, the main client on ${main_port})"
else
	bad "the post-failback pool probe must not share a running client's port (POOL_PORT=${pool_port} IPERF_PORT=${main_port} POOL_POST_PORT=${post_port}; POOL_POST_PORT assignments=${post_assigns}, Phase 1b on POOL_PORT=${phase1b_on_pool}, probe on POOL_POST_PORT=${probe_on_post})"
fi
# The caller must route each verdict to the right counter: busy is a VOID,
# anything else that is not pass is the #8341 FAIL. Pinned on the script text,
# because the arms run only on a live cluster.
tf_case=$(awk '/case "\$\(failover_pool_probe_verdict "\$pool_log"\)" in/,/^[[:space:]]*esac/' "${SCRIPT_DIR}/test-failover.sh")
if grep -Pzq 'pass\)\n\s*pass "a pool-mode TCP flow connects' <<<"$tf_case" &&
   grep -Pzq 'busy\)\n\s*void "a pool-mode TCP flow was NOT MEASURED' <<<"$tf_case" &&
   grep -Pzq 'fail\)\n\s*fail "a pool-mode TCP flow did not complete' <<<"$tf_case" &&
   grep -Pzq '\*\)\n\s*fail "the pool probe verdict helper returned an unrecognised' <<<"$tf_case"; then
	ok "test-failover routes pool probe verdicts: pass->pass, busy->void, fail->fail, other->fail(unrecognised)"
else
	bad "test-failover must route pool probe verdicts: pass->pass, busy->void, fail->fail, other->fail(unrecognised)"
fi
# A probe whose launch failed must be a VOID, never scored from a previous
# run's log: failover_start_pool_probe removes the stale log in its own exec
# before launching, test-failover records launch failure, and the first branch
# checks it.
# shellcheck disable=SC2016 # the patterns match the script's literal text
if grep -q -- '-- rm -f -- "$log" "$pidfile" </dev/null || return 1$' "$LIB" &&
   grep -Pzq 'failover_start_pool_probe "\$POOL_SRC" "\$IPERF_TARGET" "\$POOL_POST_PORT" \\\n\s*/tmp/iperf3-pool-8280-post\.log /tmp/iperf3-pool-8280-post\.pid \\\n\s*"\$POOL_POST_DURATION" "\$POOL_POST_TIMEOUT" \|\| pool_probe_started=0' "$TF" &&
   grep -Pzq 'if \[\[ "\$pool_probe_started" != 1 \]\]; then\n\s*void "#8280/#8341: the post-failback pool probe could not be started' "$TF"; then
	ok "a pool probe that failed to launch is a VOID, not scored from a stale log"
else
	bad "a pool probe that failed to launch must be a VOID, not scored from a stale log"
fi

# #19205: post-failback pool probe timing, live-transfer polling, and completion wait.
# shellcheck disable=SC2016 # the patterns match the script's literal ${...}
{
	post_dur=$(sed -n 's/^POOL_POST_DURATION="${POOL_POST_DURATION:-\([0-9]*\)}"$/\1/p' "$TF")
	post_timeout=$(sed -n 's/^POOL_POST_TIMEOUT="${POOL_POST_TIMEOUT:-\([0-9]*\)}"$/\1/p' "$TF")
	post_polls=$(sed -n 's/^POOL_POST_POLL_COUNT="${POOL_POST_POLL_COUNT:-\([0-9]*\)}"$/\1/p' "$TF")
	post_interval=$(sed -n 's/^POOL_POST_POLL_INTERVAL="${POOL_POST_POLL_INTERVAL:-\([0-9.]*\)}"$/\1/p' "$TF")
	post_poll_wall=$(sed -n 's/^POOL_POST_POLL_WALL="${POOL_POST_POLL_WALL:-\([0-9]*\)}"$/\1/p' "$TF")
	post_wait=$(sed -n 's/^POOL_POST_WAIT="${POOL_POST_WAIT:-\([0-9]*\)}"$/\1/p' "$TF")
}
interval_ok=0
if [[ "$post_interval" =~ ^[0-9]+(\.[0-9]+)?$ ]] &&
   awk -v v="$post_interval" 'BEGIN { exit !(v > 0 && v < 2) }'; then
	interval_ok=1
fi
if [[ -n "$post_dur" && -n "$post_timeout" && -n "$post_polls" && -n "$post_poll_wall" && -n "$post_wait" &&
      "$interval_ok" == 1 &&
      "$post_dur" -ge 5 && "$post_timeout" -gt "$post_dur" && "$post_polls" -ge 2 &&
      "$post_poll_wall" -ge 1 && "$post_poll_wall" -lt "$post_dur" &&
      "$post_wait" -ge $(( post_timeout + 2 )) ]]; then
	ok "post-failback pool probe timing defaults keep transfer live during polling (duration=${post_dur}s, timeout=${post_timeout}s, polls=${post_polls}, interval=${post_interval}s, poll_wall=${post_poll_wall}s, wait=${post_wait}s)"
else
	bad "post-failback pool probe timing defaults are invalid (duration='${post_dur}' timeout='${post_timeout}' polls='${post_polls}' interval='${post_interval}' poll_wall='${post_poll_wall}' wait='${post_wait}')"
fi

post_block=$(awk '
	/^if \[\[ "\$POOL_NAT_SMOKE" == 1 && -n "\$POOL_LAN_IF" \]\]; then$/ { in_block=1 }
	in_block { print }
	in_block && /^fi$/ { exit }
' "$TF")
# shellcheck disable=SC2016 # match literal shell expressions in test-failover.sh
{
	line_clear=$(grep -n 'clear security flow session source-prefix ${POOL_SRC}' <<<"$post_block" | head -n1 | cut -d: -f1)
	line_start=$(grep -n 'failover_start_pool_probe ' <<<"$post_block" | head -n1 | cut -d: -f1)
	line_poll=$(grep -n 'failover_poll_pool_sessions pool_session_count "$FW0"' <<<"$post_block" | head -n1 | cut -d: -f1)
	line_sync=$(grep -n 'pool_query_err_sync' <<<"$post_block" | head -n1 | cut -d: -f1)
	line_wait=$(grep -n 'failover_wait_pool_probe /tmp/iperf3-pool-8280-post\.pid' <<<"$post_block" | head -n1 | cut -d: -f1)
	line_wait_guard=$(grep -n 'if \[\[ "$pool_wait_rc" != 0 && "$pool_wait_rc" != 124 \]\]; then' <<<"$post_block" | head -n1 | cut -d: -f1)
	line_read=$(grep -n 'tail -5 /tmp/iperf3-pool-8280-post\.log' <<<"$post_block" | head -n1 | cut -d: -f1)
	line_verdict=$(grep -n 'failover_pool_probe_verdict "$pool_log"' <<<"$post_block" | head -n1 | cut -d: -f1)
}
# shellcheck disable=SC2016 # literal regex matches test-failover.sh source text
if [[ -n "$line_clear" && -n "$line_start" && -n "$line_poll" && -n "$line_sync" && -n "$line_wait" && -n "$line_wait_guard" && -n "$line_read" && -n "$line_verdict" ]] &&
   (( line_clear < line_start && line_start < line_poll && line_poll < line_sync && line_sync < line_wait && line_wait < line_wait_guard && line_wait_guard < line_read && line_read < line_verdict )) &&
   grep -Pzq 'failover_poll_pool_sessions pool_session_count "\$FW0" \\\n\s*"\$POOL_POST_POLL_COUNT" "\$POOL_POST_POLL_INTERVAL" "\$POOL_POST_POLL_WALL"' <<<"$post_block" &&
   grep -Pzq 'failover_wait_pool_probe /tmp/iperf3-pool-8280-post\.pid \\\n\s*"\$POOL_SRC" "\$IPERF_TARGET" "\$POOL_POST_PORT" "\$POOL_POST_WAIT"; then' <<<"$post_block" &&
   ! grep -qE 'failover_wait_pool_probe.*\|\|[[:space:]]*true' <<<"$post_block" &&
   ! grep -qE '(^|[[:space:]])-t[[:space:]]+2([[:space:]]|$)|^[[:space:]]*sleep[[:space:]]+5([[:space:]]|$)' <<<"$post_block"; then
	ok "post-failback pool block clears, launches, polls live, syncs query stderr, checks wait rc, then scores log (no -t 2 / sleep 5 / || true)"
else
	bad "post-failback pool block ordering/race contract violated (clear=${line_clear} start=${line_start} poll=${line_poll} sync=${line_sync} wait=${line_wait} wait_guard=${line_wait_guard} read=${line_read} verdict=${line_verdict})"
fi

# #19205: pool_session_count runs a single incus exec and preserves POOL_QUERY_ERR across $(...).
psc_fn=$(awk '/^pool_session_count\(\) \{$/,/^}$/' "$TF")
psc_execs=$(grep -c 'incus exec ' <<<"$psc_fn" || true)
if [[ "$psc_execs" == 1 ]] && grep -q 'POOL_QUERY_ERR_FILE' <<<"$psc_fn"; then
	ok "pool_session_count executes incus exec once and records stderr via POOL_QUERY_ERR_FILE"
else
	bad "pool_session_count must execute incus exec once and use POOL_QUERY_ERR_FILE (execs=${psc_execs})"
fi
psc_behavior_ok=0
(
	# shellcheck disable=SC1090
	source <(awk '/^pool_query_err_sync\(\) \{$/,/^}$/' "$TF")
	# shellcheck disable=SC1090
	source <(awk '/^pool_session_count\(\) \{$/,/^}$/' "$TF")
	# shellcheck disable=SC2034 # referenced by sourced pool_session_count
	POOL_SRC=10.0.62.240
	# shellcheck disable=SC2034 # referenced by sourced pool_session_count
	POOL_NAT_ADDR=172.16.80.12
	POOL_QUERY_ERR=""
	POOL_QUERY_ERR_FILE="$TMP_DIR/pool-query.err"
	: >"$POOL_QUERY_ERR_FILE"
	psc_calls_file="$TMP_DIR/psc.calls"
	printf '0\n' >"$psc_calls_file"
	incus() {
		local n
		n=$(cat "$psc_calls_file")
		printf '%s\n' "$((n + 1))" >"$psc_calls_file"
		echo "error: admission slot budget full" >&2
		return 1
	}
	res=$(pool_session_count fw0)
	pool_query_err_sync
	[[ "$res" == VOID && "$(cat "$psc_calls_file")" == 1 && "$POOL_QUERY_ERR" == *"admission slot budget full"* ]]
) && psc_behavior_ok=1
if [[ "$psc_behavior_ok" == 1 ]]; then
	ok "pool_session_count single-exec preserves POOL_QUERY_ERR across command substitution"
else
	bad "pool_session_count failed single-exec or POOL_QUERY_ERR preservation across command substitution"
fi

# #19540: pool_session_count fallback scratch uses ${TMPDIR:-/var/worktrees/.cache/tmpdir},
# creates a fresh non-existent TMPDIR, cleans up its temp file, and fails closed if
# scratch creation fails (never defaulting to /tmp or redirecting stderr to "").
psc_fallback_ok=0
(
	# shellcheck disable=SC1090
	source <(awk '/^pool_session_count\(\) \{$/,/^}$/' "$TF")
	# shellcheck disable=SC2034 # referenced by sourced pool_session_count
	POOL_SRC=10.0.62.240
	# shellcheck disable=SC2034 # referenced by sourced pool_session_count
	POOL_NAT_ADDR=172.16.80.12
	POOL_QUERY_ERR=""
	POOL_QUERY_ERR_FILE=""
	fresh_tmpdir="$TMP_DIR/fresh-pool-tmpdir-19540"
	rm -rf "$fresh_tmpdir"
	export TMPDIR="$fresh_tmpdir"
	during_count_file="$TMP_DIR/psc-during.count"
	rm -f "$during_count_file"
	incus() {
		find "$fresh_tmpdir" -maxdepth 1 -name 'xpf-pool-query-err.*' 2>/dev/null | wc -l >"$during_count_file"
		echo "error: admission slot budget full" >&2
		return 1
	}
	res=$(pool_session_count fw0)
	during_subshell=$(cat "$during_count_file" 2>/dev/null || echo 0)
	leftovers_subshell=$(find "$fresh_tmpdir" -maxdepth 1 -name 'xpf-pool-query-err.*' 2>/dev/null | wc -l)
	pool_session_count fw0 >/dev/null
	during_direct=$(cat "$during_count_file" 2>/dev/null || echo 0)
	leftovers_direct=$(find "$fresh_tmpdir" -maxdepth 1 -name 'xpf-pool-query-err.*' 2>/dev/null | wc -l)
	[[ "$res" == VOID && -d "$fresh_tmpdir" &&
		"$during_subshell" -eq 1 && "$leftovers_subshell" -eq 0 &&
		"$during_direct" -eq 1 && "$leftovers_direct" -eq 0 &&
		"$POOL_QUERY_ERR" == *"admission slot budget full"* ]]
) && psc_fallback_ok=1
if [[ "$psc_fallback_ok" == 1 ]]; then
	ok "#19540: pool_session_count fallback creates fresh TMPDIR, writes stderr inside it, and cleans up"
else
	bad "#19540: pool_session_count fallback failed fresh TMPDIR creation, stderr capture, or cleanup"
fi

psc_failclosed_ok=0
(
	# shellcheck disable=SC1090
	source <(awk '/^pool_session_count\(\) \{$/,/^}$/' "$TF")
	# shellcheck disable=SC2034 # referenced by sourced pool_session_count
	POOL_SRC=10.0.62.240
	# shellcheck disable=SC2034 # referenced by sourced pool_session_count
	POOL_NAT_ADDR=172.16.80.12
	# shellcheck disable=SC2034 # reset before sourcing fallback failure test
	POOL_QUERY_ERR=""
	POOL_QUERY_ERR_FILE=""
	not_a_dir="$TMP_DIR/not-a-dir-19540"
	: >"$not_a_dir"
	export TMPDIR="$not_a_dir"
	incus_called="$TMP_DIR/psc-failclosed.called"
	rm -f "$incus_called"
	incus() {
		: >"$incus_called"
		echo "Total sessions: 0"
	}
	out=""
	if out=$(pool_session_count fw0 2>/dev/null); then
		exit 1
	fi
	[[ -z "$out" && ! -e "$incus_called" ]]
) && psc_failclosed_ok=1
if [[ "$psc_failclosed_ok" == 1 ]]; then
	ok "#19540: pool_session_count fallback fails closed when TMPDIR cannot be created"
else
	bad "#19540: pool_session_count fallback did not fail closed on unwritable/file TMPDIR"
fi

psc_mktemp_failclosed_ok=0
(
	# shellcheck disable=SC1090
	source <(awk '/^pool_session_count\(\) \{$/,/^}$/' "$TF")
	# shellcheck disable=SC2034 # referenced by sourced pool_session_count
	POOL_SRC=10.0.62.240
	# shellcheck disable=SC2034 # referenced by sourced pool_session_count
	POOL_NAT_ADDR=172.16.80.12
	# shellcheck disable=SC2034 # reset before sourcing fallback failure test
	POOL_QUERY_ERR=""
	POOL_QUERY_ERR_FILE=""
	valid_tmpdir="$TMP_DIR/valid-mktemp-fail-19540"
	mkdir -p "$valid_tmpdir"
	export TMPDIR="$valid_tmpdir"
	incus_called="$TMP_DIR/psc-mktemp-failclosed.called"
	rm -f "$incus_called"
	# shellcheck disable=SC2329 # invoked by sourced pool_session_count
	mktemp() { return 1; }
	incus() {
		: >"$incus_called"
		echo "Total sessions: 0"
	}
	out=""
	if out=$(pool_session_count fw0 2>/dev/null); then
		exit 1
	fi
	[[ -z "$out" && ! -e "$incus_called" ]]
) && psc_mktemp_failclosed_ok=1
if [[ "$psc_mktemp_failclosed_ok" == 1 ]]; then
	ok "#19540: pool_session_count fallback fails closed when mktemp fails under a valid TMPDIR"
else
	bad "#19540: pool_session_count fallback did not fail closed when mktemp failed"
fi

# shellcheck disable=SC2016 # literal shell expressions in test-failover.sh
if grep -Pzq '(?m)^mkdir -p "\$\{TMPDIR:-/var/worktrees/\.cache/tmpdir\}"\nPOOL_QUERY_ERR_FILE=\$\(mktemp "\$\{TMPDIR:-/var/worktrees/\.cache/tmpdir\}/xpf-pool-query-err\.XXXXXX"\)$' "$TF" &&
   grep -Pzq '(?m)^[ \t]+mkdir -p "\$\{TMPDIR:-/var/worktrees/\.cache/tmpdir\}" \|\| return 1\n[ \t]+err_tmp=\$\(mktemp "\$\{TMPDIR:-/var/worktrees/\.cache/tmpdir\}/xpf-pool-query-err\.XXXXXX"\) \|\| return 1$' <<<"$psc_fn" &&
   ! awk '!/^[[:space:]]*#/ && index($0, "TMPDIR:" "-/tmp") { found=1; exit } END { exit !found }' "$TF"; then
	ok "#19540: test-failover.sh creates and pins pool-query scratch under TMPDIR:-/var/worktrees/.cache/tmpdir"
else
	bad "#19540: test-failover.sh still uses forbidden /tmp TMPDIR fallback or lacks guarded pinned pool-query scratch"
fi

# Behavioral checks for failover_poll_pool_sessions.
poll_run_sequence() {
	local seq_file="$TMP_DIR/poll.seq" count_file="$TMP_DIR/poll.calls"
	printf '%s\n' "$@" >"$seq_file"
	printf '0\n' >"$count_file"
	# shellcheck disable=SC2329 # invoked indirectly via failover_poll_pool_sessions
	mock_pool_query() {
		local n
		n=$(cat "$count_file")
		n=$((n + 1))
		printf '%s\n' "$n" >"$count_file"
		sed -n "${n}p" "$seq_file"
	}
	failover_poll_pool_sessions mock_pool_query fw0 "$#" 0 5
}
got=$(poll_run_sequence 2 0 0)
calls=$(cat "$TMP_DIR/poll.calls")
if [[ "$got" == 2 && "$calls" == 1 ]]; then
	ok "failover_poll_pool_sessions breaks immediately on first count >= 1"
else
	bad "failover_poll_pool_sessions immediate hit: want 2 in 1 call, got '${got}' in '${calls}'"
fi

got=$(poll_run_sequence 08)
if [[ "$got" == 8 ]]; then
	ok "failover_poll_pool_sessions normalizes leading-zero counts safely in base 10"
else
	bad "failover_poll_pool_sessions octal-safe count: want 8, got '${got}'"
fi

got=$(poll_run_sequence 0 0 1 0)
calls=$(cat "$TMP_DIR/poll.calls")
if [[ "$got" == 1 && "$calls" == 3 ]]; then
	ok "failover_poll_pool_sessions tolerates transient 0 during handshake and returns 1 once established"
else
	bad "failover_poll_pool_sessions transient 0: want 1 in 3 calls, got '${got}' in '${calls}'"
fi

got=$(poll_run_sequence VOID 1 0)
calls=$(cat "$TMP_DIR/poll.calls")
if [[ "$got" == 1 && "$calls" == 2 ]]; then
	ok "failover_poll_pool_sessions recovers from transient VOID when a later poll observes a session"
else
	bad "failover_poll_pool_sessions transient VOID: want 1 in 2 calls, got '${got}' in '${calls}'"
fi

got=$(poll_run_sequence VOID VOID VOID VOID)
calls=$(cat "$TMP_DIR/poll.calls")
if [[ "$got" == VOID && "$calls" == 4 ]]; then
	ok "failover_poll_pool_sessions preserves VOID when every query returns VOID"
else
	bad "failover_poll_pool_sessions all-VOID: want VOID in 4 calls, got '${got}' in '${calls}'"
fi

got=$(poll_run_sequence 0 VOID VOID)
calls=$(cat "$TMP_DIR/poll.calls")
if [[ "$got" == VOID && "$calls" == 3 ]]; then
	ok "failover_poll_pool_sessions returns VOID when early 0 is followed by admission VOIDs"
else
	bad "failover_poll_pool_sessions 0-then-VOIDs: want VOID in 3 calls, got '${got}' in '${calls}'"
fi

got=$(poll_run_sequence VOID 0 VOID)
calls=$(cat "$TMP_DIR/poll.calls")
if [[ "$got" == VOID && "$calls" == 3 ]]; then
	ok "failover_poll_pool_sessions returns VOID when latest sample is VOID"
else
	bad "failover_poll_pool_sessions VOID/0/VOID: want VOID in 3 calls, got '${got}' in '${calls}'"
fi

got=$(poll_run_sequence VOID 0)
calls=$(cat "$TMP_DIR/poll.calls")
if [[ "$got" == 0 && "$calls" == 2 ]]; then
	ok "failover_poll_pool_sessions returns 0 when an in-window 0 follows a transient VOID"
else
	bad "failover_poll_pool_sessions VOID-then-0: want 0 in 2 calls, got '${got}' in '${calls}'"
fi

# shellcheck disable=SC2329 # invoked indirectly via failover_poll_pool_sessions
mock_pool_query_fail() { return 1; }
got=$(set -e; failover_poll_pool_sessions mock_pool_query_fail fw0 3 0 5)
if [[ "$got" == VOID ]]; then
	ok "failover_poll_pool_sessions preserves VOID without aborting under set -e when query fails"
else
	bad "failover_poll_pool_sessions failing query under set -e: want VOID, got '${got}'"
fi

# shellcheck disable=SC2329 # invoked indirectly via failover_poll_pool_sessions
mock_pool_query_stdout_on_fail() { echo 1; return 1; }
got=$(set -e; failover_poll_pool_sessions mock_pool_query_stdout_on_fail fw0 2 0 5)
if [[ "$got" == VOID ]]; then
	ok "failover_poll_pool_sessions rejects stdout when query_fn exits non-zero"
else
	bad "failover_poll_pool_sessions stdout on non-zero exit: want VOID, got '${got}'"
fi

got=$(poll_run_sequence 0 0 0 0)
calls=$(cat "$TMP_DIR/poll.calls")
if [[ "$got" == 0 && "$calls" == 4 ]]; then
	ok "failover_poll_pool_sessions returns 0 when no pool translation ever appears"
else
	bad "failover_poll_pool_sessions all-zero: want 0 in 4 calls, got '${got}' in '${calls}'"
fi

# Verify non-zero poll interval is honored and max_wall_seconds caps slow polling.
printf '0\n' >"$TMP_DIR/wall.calls"
# shellcheck disable=SC2329 # invoked indirectly via failover_poll_pool_sessions
mock_pool_query_zero_counted() {
	local n
	n=$(cat "$TMP_DIR/wall.calls")
	printf '%s\n' "$((n + 1))" >"$TMP_DIR/wall.calls"
	echo 0
}
t_start=$(python3 -c 'import time; print(time.monotonic())')
got=$(failover_poll_pool_sessions mock_pool_query_zero_counted fw0 3 0.2 5)
t_end=$(python3 -c 'import time; print(time.monotonic())')
calls=$(cat "$TMP_DIR/wall.calls")
if [[ "$got" == 0 && "$calls" == 3 ]] &&
   python3 -c "import sys; sys.exit(0 if float(sys.argv[2]) - float(sys.argv[1]) >= 0.45 else 1)" "$t_start" "$t_end"; then
	ok "failover_poll_pool_sessions honors non-zero poll interval"
else
	bad "failover_poll_pool_sessions interval check failed (got=${got} calls=${calls} dt=$(python3 -c "print(round(float('$t_end')-float('$t_start'),3))"))"
fi

printf '0\n' >"$TMP_DIR/deadline.calls"
# shellcheck disable=SC2329 # invoked indirectly via failover_poll_pool_sessions
mock_pool_query_slow_zero() {
	local n
	n=$(cat "$TMP_DIR/deadline.calls")
	printf '%s\n' "$((n + 1))" >"$TMP_DIR/deadline.calls"
	sleep 0.35
	echo 0
}
got=$(failover_poll_pool_sessions mock_pool_query_slow_zero fw0 20 0.1 2)
calls=$(cat "$TMP_DIR/deadline.calls")
if [[ "$got" == 0 && "$calls" -lt 8 ]]; then
	ok "failover_poll_pool_sessions stops at max_wall_seconds deadline (stopped after ${calls}/20 polls)"
else
	bad "failover_poll_pool_sessions max_wall_seconds deadline failed (got=${got} calls=${calls})"
fi

printf '0\n' >"$TMP_DIR/overdue.calls"
# shellcheck disable=SC2329 # invoked indirectly via failover_poll_pool_sessions
mock_pool_query_void_then_overdue_zero() {
	local n
	n=$(cat "$TMP_DIR/overdue.calls")
	n=$((n + 1))
	printf '%s\n' "$n" >"$TMP_DIR/overdue.calls"
	if (( n == 1 )); then
		echo VOID
	else
		sleep 1.2
		echo 0
	fi
}
got=$(failover_poll_pool_sessions mock_pool_query_void_then_overdue_zero fw0 4 0 1)
if [[ "$got" == VOID ]]; then
	ok "failover_poll_pool_sessions refuses an overdue 0 completed after max_wall_seconds following VOID"
else
	bad "failover_poll_pool_sessions overdue 0 after VOID: want VOID, got '${got}'"
fi

# Behavioral checks for failover_start_pool_probe failure isolation (#18567 / #19205).
printf 'stale iperf Done.\n' >"$TMP_DIR/stale-rmfail.log"
RM_FAIL_LAUNCHED=0
incus() {
	[[ "$1" == exec && "$2" == "$CLUSTER_LAN_HOST" && "$3" == -- ]] || return 90
	shift 3
	if [[ "$1" == rm ]]; then
		return 1
	fi
	RM_FAIL_LAUNCHED=1
	return 0
}
if ! failover_start_pool_probe 10.0.62.240 192.0.2.1 5209 "$TMP_DIR/stale-rmfail.log" "$TMP_DIR/stale-rmfail.pid" 6 12 &&
   [[ "$RM_FAIL_LAUNCHED" == 0 && ! -e "$TMP_DIR/stale-rmfail.pid" ]]; then
	ok "failover_start_pool_probe fails without launching when stale-log rm exec fails"
else
	bad "failover_start_pool_probe must fail without launching when rm exec fails"
fi

printf 'stale iperf Done.\n' >"$TMP_DIR/stale-launchfail.log"
incus() {
	[[ "$1" == exec && "$2" == "$CLUSTER_LAN_HOST" && "$3" == -- ]] || return 90
	shift 3
	if [[ "$1" == rm ]]; then
		"$@"
		return $?
	fi
	return 1
}
if ! failover_start_pool_probe 10.0.62.240 192.0.2.1 5209 "$TMP_DIR/stale-launchfail.log" "$TMP_DIR/stale-launchfail.pid" 6 12 &&
   [[ ! -e "$TMP_DIR/stale-launchfail.log" ]]; then
	ok "failover_start_pool_probe removes stale log before launch failure returns non-zero"
else
	bad "failover_start_pool_probe must remove stale log and return non-zero on launch failure"
fi

# Behavioral end-to-end checks for failover_start_pool_probe + live polling +
# failover_wait_pool_probe with fake iperf3 binaries.
incus() {
	[[ "$1" == exec && "$2" == "$CLUSTER_LAN_HOST" && "$3" == -- ]] || return 90
	shift 3
	"$@"
}
mkdir -p "$TMP_DIR/pool-bin"
cat >"$TMP_DIR/pool-bin/iperf3" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >"${POOL_MOCK_ARGS_FILE}"
mode="${POOL_MOCK_MODE:-live}"
case "$mode" in
live)
	echo "[  5]   0.00-0.50   sec   400 MBytes  6.85 Gbits/sec  sender"
	sleep 1.2 &
	child=$!
	trap 'kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true' TERM EXIT
	wait "$child"
	echo "[  5]   0.00-1.20   sec  1.00 GBytes  6.85 Gbits/sec  receiver"
	echo "iperf Done."
	;;
busy)
	echo "iperf3: error - the server is busy running a test. try again later"
	exit 1
	;;
hung)
	echo "[  5]   0.00-1.00   sec   0.00 Bytes  0.00 bits/sec  sender"
	sleep 60 &
	child=$!
	trap 'kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true' TERM EXIT
	wait "$child"
	;;
sigterm_ignore)
	trap '' TERM
	echo "[  5]   0.00-1.00   sec   0.00 Bytes  0.00 bits/sec  sender"
	while :; do
		sleep 0.1
	done
	;;
esac
MOCK
chmod +x "$TMP_DIR/pool-bin/iperf3"
PATH="${TMP_DIR}/pool-bin:${PATH}"
export PATH

POOL_MOCK_ARGS_FILE="$TMP_DIR/post-live.args"
POOL_MOCK_MODE=live
export POOL_MOCK_ARGS_FILE POOL_MOCK_MODE
if failover_start_pool_probe 10.0.62.240 192.0.2.1 5209 "$TMP_DIR/post-live.log" "$TMP_DIR/post-live.pid" 6 12; then
	live_pid=$(cat "$TMP_DIR/post-live.pid" 2>/dev/null || true)
	# Query returns 1 ONLY while the probe supervisor is alive, modeling clean
	# session expiry after transfer completion (#19175 / #19205).
	# shellcheck disable=SC2329 # invoked indirectly via failover_poll_pool_sessions
	mock_live_session_query() {
		if [[ -n "$live_pid" ]] && kill -0 "$live_pid" 2>/dev/null; then
			echo 1
		else
			echo 0
		fi
	}
	live_pool=$(failover_poll_pool_sessions mock_live_session_query fw0 8 0.1 5)
	done_before_wait=0
	grep -q 'iperf Done' "$TMP_DIR/post-live.log" 2>/dev/null && done_before_wait=1
	if failover_wait_pool_probe "$TMP_DIR/post-live.pid" 10.0.62.240 192.0.2.1 5209 5 0.05; then
		wait_rc=0
	else
		wait_rc=$?
	fi
	live_log=$(cat "$TMP_DIR/post-live.log" 2>/dev/null || true)
	live_verdict=$(failover_pool_probe_verdict "$live_log")
	live_args=$(cat "$TMP_DIR/post-live.args" 2>/dev/null || true)
	if [[ "$live_pool" == 1 && "$done_before_wait" == 0 && "$wait_rc" == 0 && "$live_verdict" == pass ]] &&
	   ! kill -0 "$live_pid" 2>/dev/null &&
	   [[ " $live_args " == *" --connect-timeout 3000 "* && " $live_args " == *" -B 10.0.62.240 "* &&
	      " $live_args " == *" -t 6 "* && " $live_args " == *" -c 192.0.2.1 "* && " $live_args " == *" -p 5209 "* ]]; then
		ok "live pool probe is sampled while active and waited to completion before scoring iperf Done."
	else
		bad "live pool probe lifecycle failed (pool=${live_pool} done_before_wait=${done_before_wait} wait_rc=${wait_rc} verdict=${live_verdict} args='${live_args}')"
	fi
else
	bad "failover_start_pool_probe failed to launch live mock probe"
fi

POOL_MOCK_ARGS_FILE="$TMP_DIR/post-busy.args"
POOL_MOCK_MODE=busy
export POOL_MOCK_ARGS_FILE POOL_MOCK_MODE
if failover_start_pool_probe 10.0.62.240 192.0.2.1 5209 "$TMP_DIR/post-busy.log" "$TMP_DIR/post-busy.pid" 6 12 &&
   failover_wait_pool_probe "$TMP_DIR/post-busy.pid" 10.0.62.240 192.0.2.1 5209 5 0.05 &&
   [[ "$(failover_pool_probe_verdict "$(cat "$TMP_DIR/post-busy.log")")" == busy ]]; then
	ok "failover_wait_pool_probe handles an already-exited busy probe cleanly"
else
	bad "failover_wait_pool_probe failed on an already-exited busy probe"
fi

# Missing, empty, and corrupt pidfiles must return inspection error code 2 (not 0 or 124).
: >"$TMP_DIR/empty.pid"
printf 'not-a-pid\n' >"$TMP_DIR/corrupt.pid"
pid_err_ok=1
for bad_pidfile in "$TMP_DIR/missing.pid" "$TMP_DIR/empty.pid" "$TMP_DIR/corrupt.pid"; do
	if failover_wait_pool_probe "$bad_pidfile" 10.0.62.240 192.0.2.1 5209 1 0.05; then
		rc=0
	else
		rc=$?
	fi
	if [[ "$rc" != 2 ]]; then
		pid_err_ok=0
		bad "failover_wait_pool_probe on ${bad_pidfile}: want rc=2, got rc=${rc}"
	fi
done
if [[ "$pid_err_ok" == 1 ]]; then
	ok "failover_wait_pool_probe returns rc=2 on missing, empty, and corrupt pidfiles"
fi

# Hung SIGTERM-ignoring probe timeout (rc=124) + SIGKILL child cleanup + negative-tuple isolation.
POOL_MOCK_ARGS_FILE="$TMP_DIR/post-other.args"
POOL_MOCK_MODE=hung
export POOL_MOCK_ARGS_FILE POOL_MOCK_MODE
failover_start_pool_probe 10.0.62.240 192.0.2.1 5210 "$TMP_DIR/post-other.log" "$TMP_DIR/post-other.pid" 60 90
other_pid=$(cat "$TMP_DIR/post-other.pid" 2>/dev/null || true)

# Negative-tuple test: wrong port against post-other.pid must exit 0 and leave other_pid untouched.
if failover_wait_pool_probe "$TMP_DIR/post-other.pid" 10.0.62.240 192.0.2.1 5209 1 0.05 &&
   kill -0 "$other_pid" 2>/dev/null; then
	ok "failover_wait_pool_probe ignores a mismatched port tuple without killing the other client"
else
	bad "failover_wait_pool_probe mismatched port tuple check failed"
fi

POOL_MOCK_ARGS_FILE="$TMP_DIR/post-hung.args"
POOL_MOCK_MODE=sigterm_ignore
export POOL_MOCK_ARGS_FILE POOL_MOCK_MODE
failover_start_pool_probe 10.0.62.240 192.0.2.1 5209 "$TMP_DIR/post-hung.log" "$TMP_DIR/post-hung.pid" 6 12
hung_pid=$(cat "$TMP_DIR/post-hung.pid" 2>/dev/null || true)
hung_child_pid=""
for _ in {1..20}; do
	hung_child_pid=$(pgrep -P "$hung_pid" 2>/dev/null | head -n1 || true)
	[[ -n "$hung_child_pid" ]] && break
	sleep 0.02
done

if failover_wait_pool_probe "$TMP_DIR/post-hung.pid" 10.0.62.240 192.0.2.1 5209 1 0.05; then
	hung_rc=0
else
	hung_rc=$?
fi
if [[ "$hung_rc" == 124 && -n "$hung_child_pid" ]] &&
   ! kill -0 "$hung_pid" 2>/dev/null &&
   ! kill -0 "$hung_child_pid" 2>/dev/null &&
   kill -0 "$other_pid" 2>/dev/null &&
   [[ "$(failover_pool_probe_verdict "$(cat "$TMP_DIR/post-hung.log")")" == fail ]]; then
	ok "failover_wait_pool_probe returns rc=124 and SIGKILLs a SIGTERM-ignoring probe + child without disturbing another port"
else
	bad "failover_wait_pool_probe SIGTERM-ignoring cleanup failed (rc=${hung_rc} hung_pid=${hung_pid} hung_child=${hung_child_pid})"
fi
failover_wait_pool_probe "$TMP_DIR/post-other.pid" 10.0.62.240 192.0.2.1 5210 0 0.05 || true

# Transport failure on incus exec inside failover_wait_pool_probe returns rc=2.
incus() { return 1; }
if failover_wait_pool_probe "$TMP_DIR/post-busy.pid" 10.0.62.240 192.0.2.1 5209 1 0.05; then
	transport_rc=0
else
	transport_rc=$?
fi
if [[ "$transport_rc" == 2 ]]; then
	ok "failover_wait_pool_probe returns rc=2 on incus exec transport failure"
else
	bad "failover_wait_pool_probe transport failure: want rc=2, got rc=${transport_rc}"
fi
# Restore incus mock for EXIT trap cleanup.
incus() {
	[[ "$1" == exec && "$2" == "$CLUSTER_LAN_HOST" && "$3" == -- ]] || return 90
	shift 3
	"$@"
}

# ── #19123 v4: LAN-host crash prober helpers ─────────────────────────────
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
for spec in \
	"docs/ha-cluster-userspace.conf|10.0.61.1|02:bf:72:16:02:02 02:bf:72:16:02:03" \
	"docs/ha-cluster-tcp.conf|10.0.62.1|02:bf:72:17:02:02 02:bf:72:17:02:03" \
	"docs/ha-cluster-udp.conf|10.0.63.1|02:bf:72:18:02:02 02:bf:72:18:02:03" \
	"docs/ha-cluster-loss.conf|10.0.89.1|02:bf:72:02:02:02 02:bf:72:02:02:03"; do
	IFS='|' read -r conf_rel vip want_macs <<<"$spec"
	got_macs=$(failover_lan_reth_macs "${ROOT_DIR}/${conf_rel}" "$vip" || true)
	if [[ "$got_macs" == "$want_macs" ]]; then
		ok "#19123 v4: failover_lan_reth_macs(${conf_rel}, ${vip}) -> ${got_macs}"
	else
		bad "#19123 v4: failover_lan_reth_macs(${conf_rel}, ${vip}) want '${want_macs}', got '${got_macs}'"
	fi
done
if failover_lan_reth_macs "${ROOT_DIR}/docs/ha-cluster-udp.conf" "192.0.2.254" >/dev/null 2>&1; then
	bad "#19123 v4: failover_lan_reth_macs must fail for an unknown LAN VIP"
else
	ok "#19123 v4: failover_lan_reth_macs rejects an unknown LAN VIP"
fi

n1=$(failover_crash_probe_nonce)
n2=$(failover_crash_probe_nonce)
if [[ "$n1" =~ ^[0-9a-f]{32}$ && "$n2" =~ ^[0-9a-f]{32}$ && "$n1" != "$n2" ]]; then
	ok "#19123 v4: failover_crash_probe_nonce emits unique 32-hex-char nonces"
else
	bad "#19123 v4: failover_crash_probe_nonce failed: '$n1' '$n2'"
fi

clk=$(failover_lan_clock_sample)
read -r clk_rt clk_mono clk_boot <<<"$clk"
if [[ "$clk_rt" =~ ^[0-9]+\.[0-9]+$ && "$clk_mono" =~ ^[0-9]+\.[0-9]+$ && -n "$clk_boot" ]]; then
	ok "#19123 v4: failover_lan_clock_sample reads LAN host rt/mono/boot_id"
else
	bad "#19123 v4: failover_lan_clock_sample malformed output: '$clk'"
fi

PROBE_FRESH="$TMP_DIR/probe-fresh-${n1}.jsonl"
if failover_crash_probe_init "$PROBE_FRESH" && [[ -f "$PROBE_FRESH" && ! -s "$PROBE_FRESH" ]]; then
	ok "#19123 v4: failover_crash_probe_init creates an empty exclusive capture file"
else
	bad "#19123 v4: failover_crash_probe_init failed to initialize a fresh empty capture file"
fi
if failover_crash_probe_init "$PROBE_FRESH"; then
	bad "#19123 v4: failover_crash_probe_init must refuse an already-existing path (stale reuse hazard)"
else
	ok "#19123 v4: failover_crash_probe_init refuses an already-existing capture path"
fi

PROBE_STALE="$TMP_DIR/probe-stale.jsonl"
printf '{"type":"header"}\n' >"$PROBE_STALE"
if failover_crash_probe_start "$PROBE_STALE" "$TMP_DIR/p.pid" "$TMP_DIR/p.ready" "$n1" \
	"10.0.63.1" "10.0.63.102" "02:bf:72:18:02:02" "02:bf:72:18:02:03" \
	"$clk_rt" "$clk_mono" "$clk_boot" "/dev/null" 1 >/dev/null 2>&1; then
	bad "#19123 v4: failover_crash_probe_start must refuse a non-empty stale capture path"
else
	ok "#19123 v4: failover_crash_probe_start refuses a non-empty stale capture path"
fi
if failover_crash_probe_start "$TMP_DIR/does-not-exist.jsonl" "$TMP_DIR/p.pid" "$TMP_DIR/p.ready" "$n1" \
	"10.0.63.1" "10.0.63.102" "02:bf:72:18:02:02" "02:bf:72:18:02:03" \
	"$clk_rt" "$clk_mono" "$clk_boot" "/dev/null" 1 >/dev/null 2>&1; then
	bad "#19123 v4: failover_crash_probe_start must refuse an uninitialized missing capture path"
else
	ok "#19123 v4: failover_crash_probe_start refuses an uninitialized missing capture path"
fi

# Pin CPython AF_PACKET bind() host-byte-order protocol (0x0003, NOT htons(0x0003)):
# CPython's AF_PACKET bind((ifname, proto)) applies htons() internally, so passing
# socket.htons(0x0003) double-swaps to 0x0300 and silently captures 0 frames.
if grep -qF 'pkt_sock.bind((ifname, 0x0003))' "${SCRIPT_DIR}/failover-client-lib.sh" &&
   ! grep -Eq 'pkt_sock\.bind\(.*htons' "${SCRIPT_DIR}/failover-client-lib.sh"; then
	ok "#19123 v4: AF_PACKET bind passes host-order 0x0003 (no double-htons)"
else
	bad "#19123 v4: AF_PACKET bind must pass host-order 0x0003 (not socket.htons(0x0003))"
fi

# Live kernel-BPF + AF_PACKET proof in an isolated user+net namespace when
# unshare -r -n is permitted (always runs on runner VMs; gracefully skipped if
# unprivileged user namespaces are disabled).
if command -v unshare >/dev/null 2>&1 && unshare -r -n true 2>/dev/null; then
	if unshare -r -n bash -c '
		ip link set lo up
		python3 -I - <<'\''PY'\''
import ctypes, select, socket, struct

def make_sock(bind_proto):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    bpf_insns = [
        (0x28, 0, 0, 12),
        (0x15, 0, 2, 0x0800),
        (0x30, 0, 0, 23),
        (0x15, 5, 6, 1),
        (0x15, 0, 5, 0x8100),
        (0x28, 0, 0, 16),
        (0x15, 0, 3, 0x0800),
        (0x30, 0, 0, 27),
        (0x15, 0, 1, 1),
        (0x06, 0, 0, 65535),
        (0x06, 0, 0, 0),
    ]
    bpf_raw = b"".join(struct.pack("HBBI", c, jt, jf, k) for c, jt, jf, k in bpf_insns)
    bpf_buf = ctypes.create_string_buffer(bpf_raw)
    fprog = struct.pack("HP", len(bpf_insns), ctypes.addressof(bpf_buf))
    s.setsockopt(socket.SOL_SOCKET, 26, fprog)
    s.bind(("lo", bind_proto))
    s.setblocking(False)
    return s

def icmp_csum(data):
    if len(data) & 1:
        data += b"\x00"
    t = sum((data[i] << 8) | data[i + 1] for i in range(0, len(data), 2))
    t = (t >> 16) + (t & 0xFFFF)
    t += t >> 16
    return (~t) & 0xFFFF

good = make_sock(0x0003)
bad_swapped = make_sock(socket.htons(0x0003))
icmp_tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
udp_tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_tx.sendto(b"non-icmp-noise", ("127.0.0.1", 59999))
body = b"XPF19123:test"
hdr0 = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1)
pkt = struct.pack("!BBHHH", 8, 0, icmp_csum(hdr0 + body), 0x1234, 1) + body
icmp_tx.sendto(pkt, ("127.0.0.1", 0))

good_frames = []
bad_frames = []
while select.select([good], [], [], 0.05)[0]:
    good_frames.append(good.recv(2048))
while select.select([bad_swapped], [], [], 0.02)[0]:
    bad_frames.append(bad_swapped.recv(2048))

icmp_only = all(len(f) >= 34 and f[12:14] == b"\x08\x00" and f[23] == 1 for f in good_frames)
if len(good_frames) < 2 or not icmp_only or len(bad_frames) != 0:
    raise SystemExit(f"good={len(good_frames)} icmp_only={icmp_only} bad={len(bad_frames)}")
PY
	'; then
		ok "#19123 v4: live netns AF_PACKET + BPF captures ICMP on bind(0x0003), drops UDP, and proves htons(0x0003) captures 0"
	else
		bad "#19123 v4: live netns AF_PACKET + BPF verification failed"
	fi
fi

echo "----------------------------------------"
echo "failover client selftest: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
