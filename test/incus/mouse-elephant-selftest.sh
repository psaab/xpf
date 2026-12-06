#!/usr/bin/env bash
#
# Hermetic self-test for test/incus/mouse-elephant-lib.sh (#7159, #8270).
#
# The defect under guard is INVISIBLE to any assertion on the rep
# script's exit code or artifacts: the old stop path (`kill` on the
# LOCAL incus-exec client) returned success, wrote a correct
# INVALID-cwnd-not-settled marker, and left a 90 s iperf3 running
# inside the source container. The next rep then measured a class it
# was sharing with its own predecessor and failed the same way, so a
# whole cell voided with a plausible reason and no trace of the cause.
#
# The properties, and what each one would let through if absent:
#
#   1. The pidfile names the LEAF process. Dropping `exec` from the
#      start command leaves it naming a wrapper shell whose death
#      orphans iperf3, and the cascade is back with every text-level
#      assertion still green.
#   2. The stop command actually reaps that process, and exits 0 when
#      there is nothing to stop -- it runs from an EXIT trap on every
#      rep including clean ones, so a non-zero exit there would turn a
#      valid rep into a failure.
#   3. The stale-client check answers 0 on an IDLE source. That is the
#      positive control, and it is the one that catches the obvious
#      implementation: `pgrep -f "iperf3 -c "` matches its own `sh -c`
#      cmdline, so the natural pattern reports a stale client on an
#      idle box and would abort every rep of every cell.
#
# Hermetic: a fake `iperf3` on PATH execs a uniquely-named marker
# process, and the stale-client controls run inside an unprivileged PID
# namespace so the verdict cannot be decided by an unrelated process on
# a shared dev host. Nothing here touches a cluster.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB="${SCRIPT_DIR}/mouse-elephant-lib.sh"
# shellcheck source=test/incus/mouse-elephant-lib.sh
. "$LIB"

TMP="$(mktemp -d)"
BASE="xpf-mouse-elephant-selftest-$$"
# Each fake's argv[0] embeds the program name it stands in for: the
# stop command confirms /proc/<pid>/cmdline still names that program
# before signalling (cell 5), so a stand-in that does not look like the
# program would be spared and cells 1 and 4 would fail for the wrong
# reason.
MARKER="iperf3-${BASE}"
MARKER_MPSTAT="mpstat-${BASE}"
TAG="selftest_$$"
cleanup() {
    pkill -f "$BASE" 2>/dev/null
    rm -rf "$TMP"
    rm -f "$(mouse_elephant_pidfile "$TAG")" "$(mouse_elephant_outfile "$TAG")"
}
trap cleanup EXIT
fails=0
skips=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }
pass() { echo "ok: $*"; }

# Fake iperf3: replaces itself with a uniquely-named sleep so the test
# can ask "is the LEAF still alive", not "did some shell exit".
cat > "${TMP}/iperf3" <<FAKE
#!/usr/bin/env bash
exec -a "$MARKER" sleep 4242
FAKE
chmod +x "${TMP}/iperf3"

leaf_alive() { pgrep -f "${1:-$MARKER}" >/dev/null 2>&1; }

# ---- 1. start writes a pidfile naming the LEAF; stop reaps it.
PATH="${TMP}:${PATH}" setsid sh -c \
    "$(mouse_elephant_start_cmd "$TAG" 10.0.0.1 5202 4 90)" \
    < /dev/null > /dev/null 2>&1 &
for _ in $(seq 1 50); do
    leaf_alive && break
    sleep 0.1
done
if ! leaf_alive; then
    fail "fake elephant never started; the stop path was NOT exercised"
else
    pidfile="$(mouse_elephant_pidfile "$TAG")"
    if [[ ! -s "$pidfile" ]]; then
        fail "start command wrote no pidfile at $pidfile"
    fi
    remote_pid="$(cat "$pidfile" 2>/dev/null)"
    leaf_pid="$(pgrep -f "$MARKER" | head -1)"
    if [[ "$remote_pid" != "$leaf_pid" ]]; then
        fail "pidfile names pid $remote_pid but the leaf process is $leaf_pid (missing exec?)"
    else
        pass "pidfile names the leaf process itself"
    fi

    sh -c "$(mouse_elephant_kill_cmd "$TAG")"
    kill_rc=$?
    for _ in $(seq 1 30); do
        leaf_alive || break
        sleep 0.1
    done
    if leaf_alive; then
        fail "stop command left the elephant running"
    else
        pass "stop command reaped the elephant"
    fi
    if [[ $kill_rc -ne 0 ]]; then
        fail "stop command exited $kill_rc on a live elephant"
    fi
    if [[ -e "$(mouse_elephant_pidfile "$TAG")" ]]; then
        fail "stop command left the pidfile behind"
    else
        pass "stop command removed the pidfile"
    fi
fi

# ---- 2. stop is a clean no-op when the rep already finished.
sh -c "$(mouse_elephant_kill_cmd "nonexistent_$$")"
if [[ $? -ne 0 ]]; then
    fail "stop command exits non-zero when there is nothing to stop"
else
    pass "stop command is a clean no-op on a finished rep"
fi

# ---- 3. stale-client check, inside an isolated PID namespace (#7159, #19546).
#
# The controls must run where the only visible processes are the ones
# this test started. On a shared dev host any command line that merely
# MENTIONS an iperf3 client -- an editor, a shell history line, the
# writer of this very file -- is visible to pgrep, and the idle control
# would fail for a reason that has nothing to do with the subject. For
# the same reason each stand-in command line lives in its own script
# file: putting it in the namespace driver's argv makes the driver
# match its own pattern.
have_pidns() {
    command -v unshare >/dev/null 2>&1 && unshare -Ufrp --mount-proc true 2>/dev/null
}

cat > "${TMP}/ns.sh" <<'NS'
#!/usr/bin/env bash
set -u
lib="$1"
proc_script="${2:-}"
. "$lib" || exit 90
bg=""
cleanup_ns() {
    pkill -f '[[:space:]][4]24[13]$' 2>/dev/null || true
    if [[ -n "$bg" ]]; then
        kill "$bg" 2>/dev/null || true
        wait "$bg" 2>/dev/null || true
    fi
}
trap cleanup_ns EXIT
if [[ -n "$proc_script" ]]; then
    "$proc_script" >/dev/null 2>&1 &
    bg=$!
    ready=0
    for _ in $(seq 1 50); do
        if pgrep -f '[[:space:]][4]243$' >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 0.05
    done
    if [[ "$ready" -ne 1 ]]; then
        echo "stand-in process from $proc_script never appeared" >&2
        exit 91
    fi
fi
cmd=$(mouse_elephant_stale_check_cmd) || exit 92
[[ -n "$cmd" ]] || exit 93
sh -c "$cmd"
rc=$?
printf 'RESULT=%s\n' "$rc"
exit 0
NS
chmod +x "${TMP}/ns.sh"

run_stale_ns_case() {
    local label="$1" want_rc="$2" proc_script="${3:-}"
    local out ns_rc got_rc
    out=$(unshare -Ufrp --mount-proc \
        bash "${TMP}/ns.sh" "$LIB" "$proc_script" 2>"${TMP}/ns.err")
    ns_rc=$?
    got_rc=$(printf '%s\n' "$out" | sed -n 's/^RESULT=//p' | tail -1)
    if [[ "$ns_rc" -ne 0 || ! "$got_rc" =~ ^[0-9]+$ ]]; then
        fail "stale-client ns driver failed for ${label} (ns_rc=${ns_rc}, out='${out}', err='$(cat "${TMP}/ns.err" 2>/dev/null)')"
        return
    fi
    if [[ "$got_rc" != "$want_rc" ]]; then
        fail "stale-client check (${label}): got rc=${got_rc}, want rc=${want_rc}"
    else
        pass "stale-client check (${label}): rc=${got_rc}"
    fi
}

if ! have_pidns; then
    if [[ "${XPF_REQUIRE_NETNS:-0}" == 1 ]]; then
        fail "unprivileged PID namespaces unavailable; stale-client controls NOT run (XPF_REQUIRE_NETNS=1)"
    else
        # Not a pass: record the skip so this script exits 77 (SKIP)
        # instead of 0 (PASS) in scripts/run-selftests.sh.
        echo "SKIP: unprivileged PID namespaces unavailable; stale-client controls NOT run" >&2
        skips=$((skips + 1))
    fi
else
    # 3a. Truly idle PID namespace: catches self-matching patterns.
    run_stale_ns_case "idle source" 0 ""

    # 3b. Busy and negative controls: every iperf3 client argv shape used
    # across the repo and general getopt_long forms (options before -c,
    # --client and --cl..--client prefixes, attached -c, bundled no-arg
    # short flags, full path) must exit 1; servers (including --title/-logfile
    # values starting with -c), `-- -c`, and non-iperf3 argv[0] binaries
    # (grep, vim, compound sh -c) must exit 0.
    while IFS='|' read -r label want_rc fake_argv; do
        cat > "${TMP}/proc.sh" <<PROC
#!/usr/bin/env bash
exec -a $(printf '%q' "$fake_argv") sleep 4243
PROC
        chmod +x "${TMP}/proc.sh"
        run_stale_ns_case "$label" "$want_rc" "${TMP}/proc.sh"
    done <<'CASES'
direct iperf3 -c|1|iperf3 -c 172.16.80.200 -p 5202
failover-client-lib --json-stream ... -c|1|iperf3 --json-stream --forceflush --connect-timeout 5000 -t 60 -c 172.16.80.200 -p 5201 -P 4
failover-client-lib --connect-timeout -B ... -c|1|iperf3 --connect-timeout 3000 -B 172.16.50.10 -t 30 -c 172.16.80.200
stress-failover --forceflush ... -c|1|iperf3 --forceflush --connect-timeout 5000 -t 60 -c 172.16.80.200
cos-be-contention -J --forceflush -c|1|iperf3 -J --forceflush -c 172.16.80.200 -p 5202 -P 4 -t 30
ha-validation -6 -J -c|1|iperf3 -6 -J -c 2001:db8::1 -p 5201 -P 4 -t 10
full path /usr/bin/iperf3 -J -c|1|/usr/bin/iperf3 -J -c 172.16.80.200
long option --client <host>|1|iperf3 --client 172.16.80.200 -p 5202
long option -J --client=<host>|1|iperf3 -J --client=172.16.80.200 -p 5202
getopt_long prefix --cl <host>|1|iperf3 --cl 172.16.80.200 -p 5202
getopt_long prefix -J --cli=<host>|1|iperf3 -J --cli=172.16.80.200 -p 5202
attached -c<host>|1|iperf3 -c172.16.80.200 -p 5202
bundled short flags -4c|1|iperf3 -4c 172.16.80.200 -p 5202
bundled short flags -Jc|1|iperf3 -Jc 172.16.80.200 -p 5202
client with -T -s title before -c|1|iperf3 -T -s -c 172.16.80.200
iperf3 server -s|0|iperf3 -s -p 5202
iperf3 server --server -D|0|iperf3 --server -p 5202 -D
iperf3 server with --connect-timeout/-C/-Tclient/-Icheck/client path|0|iperf3 -s --connect-timeout 5000 --logfile /tmp/iperf3-client.log -C cubic -Tclient -Icheck.pid
iperf3 server with --title -client|0|iperf3 -s --title -client -p 5202
iperf3 server with --logfile -client.log|0|iperf3 -s --logfile -client.log -p 5202
iperf3 server --client-bogus prefix|0|iperf3 -s --client-bogus 1
iperf3 end-of-options -- -c|0|iperf3 -- -c 172.16.80.200
sh -c wrapping iperf3 -s (-c before iperf3)|0|sh -c iperf3 -s -p 5202
compound sh -c with iperf3 -s and grep -c|0|sh -c iperf3 -s -p 5202 && grep -c ok /tmp/a
non-iperf3 argv[0] grep iperf3 -c|0|grep iperf3 -c /tmp/foo.log
non-iperf3 argv[0] vim iperf3 -c q|0|vim iperf3 -c q
unrelated prefix binary myiperf3 -c|0|myiperf3 -c 172.16.80.200
unrelated suffix binary iperf3-wrapper -c|0|iperf3-wrapper -c 172.16.80.200
CASES

    # 3c. Real NUL-separated multi-argv processes (argv[0] is literally
    # `.../iperf3` or `iperf3`, with separate argv[1..N] tokens):
    # (1) direct full-path iperf3 client, (2) real `timeout` spawning a child
    # iperf3 client, and (3) simultaneous iperf3 server + iperf3 client.
    cat > "${TMP}/hold.sh" <<'HOLD'
#!/usr/bin/env bash
sleep 4243
HOLD
    chmod +x "${TMP}/hold.sh"

    cat > "${TMP}/proc-multi.sh" <<MULTI_WRAP
#!/usr/bin/env bash
exec -a "${TMP}/stale-bin/iperf3" bash "${TMP}/hold.sh" --json-stream --forceflush --connect-timeout 5000 -t 60 -c 172.16.80.200 -p 5201 -P 4 4243
MULTI_WRAP
    chmod +x "${TMP}/proc-multi.sh"
    run_stale_ns_case "real multi-argv /.../iperf3 --json-stream ... -c" 1 "${TMP}/proc-multi.sh"

    cat > "${TMP}/proc-timeout.sh" <<TIMEOUT_WRAP
#!/usr/bin/env bash
exec timeout -k 5 90 bash -c 'exec -a iperf3 bash "\$1" --json-stream --forceflush -t 60 -c 172.16.80.200 4243' _ "${TMP}/hold.sh"
TIMEOUT_WRAP
    chmod +x "${TMP}/proc-timeout.sh"
    run_stale_ns_case "real timeout spawning child iperf3 --json-stream ... -c" 1 "${TMP}/proc-timeout.sh"

    cat > "${TMP}/proc-both.sh" <<'BOTH_WRAP'
#!/usr/bin/env bash
(exec -a "iperf3 -s -p 5202" sleep 4241) &
for _ in $(seq 1 50); do
    pgrep -f '[[:space:]][4]241$' >/dev/null 2>&1 && break
    sleep 0.05
done
exec -a "iperf3 --json-stream -c 172.16.80.200" sleep 4243
BOTH_WRAP
    chmod +x "${TMP}/proc-both.sh"
    run_stale_ns_case "simultaneous iperf3 server and client" 1 "${TMP}/proc-both.sh"
fi

# 3d. Fail-closed probe-error controls (no PID namespace needed): missing or
# failing pgrep must NOT report idle (rc 0); it must exit 2.
env PATH=/nonexistent /bin/sh -c "$(mouse_elephant_stale_check_cmd)"
missing_pgrep_rc=$?
if [[ "$missing_pgrep_rc" == "2" ]]; then
    pass "stale-client check fails closed (rc=2) when pgrep is unavailable"
else
    fail "stale-client check did not fail closed without pgrep (got rc=${missing_pgrep_rc}, want 2)"
fi
mkdir -p "${TMP}/bad-pgrep"
cat > "${TMP}/bad-pgrep/pgrep" <<'BADPGREP'
#!/bin/sh
exit 2
BADPGREP
chmod +x "${TMP}/bad-pgrep/pgrep"
PATH="${TMP}/bad-pgrep:${PATH}" /bin/sh -c "$(mouse_elephant_stale_check_cmd)"
bad_pgrep_rc=$?
if [[ "$bad_pgrep_rc" == "2" ]]; then
    pass "stale-client check fails closed (rc=2) when pgrep errors"
else
    fail "stale-client check did not fail closed on pgrep error (got rc=${bad_pgrep_rc}, want 2)"
fi

# ---- 4. the generic job layer, used by both mpstat samplers (#8270).
#
# Same property as the elephant: the pidfile must name the LEAF, and
# the stop command must reap it. A separate cell rather than trusting
# the elephant wrapper, because the samplers are what regressed --
# #8268 fixed one call site and left two with the old shape.
MPTAG="selftest_mpstat_$$"
cat > "${TMP}/mpstat" <<FAKE
#!/usr/bin/env bash
exec -a "$MARKER_MPSTAT" sleep 4242
FAKE
chmod +x "${TMP}/mpstat"

PATH="${TMP}:${PATH}" setsid sh -c \
    "$(mouse_remote_job_start_cmd mpstat "$MPTAG" mpstat 1 60)" \
    < /dev/null > /dev/null 2>&1 &
for _ in $(seq 1 50); do
    leaf_alive "$MARKER_MPSTAT" && break
    sleep 0.1
done
if ! leaf_alive "$MARKER_MPSTAT"; then
    fail "fake mpstat never started; the sampler stop path was NOT exercised"
else
    mp_pidfile="$(mouse_remote_job_pidfile mpstat "$MPTAG")"
    mp_recorded="$(cat "$mp_pidfile" 2>/dev/null)"
    mp_leaf="$(pgrep -f "$MARKER_MPSTAT" | head -1)"
    if [[ "$mp_recorded" != "$mp_leaf" ]]; then
        fail "sampler pidfile names $mp_recorded but the leaf is $mp_leaf (missing exec?)"
    else
        pass "sampler pidfile names the leaf process itself"
    fi
    sh -c "$(mouse_remote_job_kill_cmd mpstat "$MPTAG" mpstat)"
    for _ in $(seq 1 30); do
        leaf_alive "$MARKER_MPSTAT" || break
        sleep 0.1
    done
    if leaf_alive "$MARKER_MPSTAT"; then
        fail "sampler stop command left the process running"
    else
        pass "sampler stop command reaped the process"
    fi
fi
rm -f "$(mouse_remote_job_pidfile mpstat "$MPTAG")" \
      "$(mouse_remote_job_outfile mpstat "$MPTAG")"

# ---- 5. the stop command refuses a pid that is no longer its job.
#
# This is the control that fails on CORRECT input rather than on a
# mutant: the stop command now runs on every path, including reps that
# finished normally, so by the time it fires the recorded pid may have
# been reused by an unrelated process on the source container. A stop
# command without the /proc/<pid>/cmdline check kills that stranger and
# every other cell here still passes.
REUSE_TAG="selftest_reuse_$$"
INNOCENT="${BASE}-innocent"
setsid bash -c "exec -a '$INNOCENT' sleep 4244" < /dev/null > /dev/null 2>&1 &
for _ in $(seq 1 50); do
    pgrep -f "$INNOCENT" >/dev/null 2>&1 && break
    sleep 0.1
done
innocent_pid="$(pgrep -f "$INNOCENT" | head -1)"
if [[ -z "$innocent_pid" ]]; then
    fail "could not start the pid-reuse stand-in; reuse control NOT run"
else
    echo "$innocent_pid" > "$(mouse_remote_job_pidfile mpstat "$REUSE_TAG")"
    sh -c "$(mouse_remote_job_kill_cmd mpstat "$REUSE_TAG" mpstat)"
    sleep 0.3
    if pgrep -f "$INNOCENT" >/dev/null 2>&1; then
        pass "stop command spares a reused pid that is not its job"
    else
        fail "stop command killed an unrelated process holding a reused pid"
    fi
    if [[ -e "$(mouse_remote_job_pidfile mpstat "$REUSE_TAG")" ]]; then
        fail "stop command left the pidfile behind on the reuse path"
    fi
    pkill -f "$INNOCENT" 2>/dev/null
fi

if [[ $fails -ne 0 ]]; then
    echo "mouse-elephant-selftest: $fails failure(s)" >&2
    exit 1
fi
if [[ $skips -ne 0 ]]; then
    echo "SKIP: mouse-elephant-selftest: $skips section(s) skipped (unprivileged PID namespaces unavailable)" >&2
    exit 77
fi
echo "mouse-elephant-selftest: all checks passed"
exit 0
