#!/usr/bin/env bash
#
# #1875 — dry-run contention matrix for the shared-cluster lock cell
# (plan §9.2). Exercises with-cluster.sh + cluster-lock.sh against a
# PRIVATE lock path under /tmp — never touches the real
# `/var/worktrees/.cache/tmpdir/xpf-cluster.lock`, no cluster access, safe to run anywhere.
#
#   ./test/incus/with-cluster-selftest.sh
#
# Exits 0 with "ALL n CASES PASS" or non-zero naming the failed case.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WC="${SCRIPT_DIR}/with-cluster.sh"

T=$(mktemp -d /tmp/xpf-lock-selftest.XXXXXX)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin"
cat >"$T/bin/incus" <<'STUB'
#!/usr/bin/env bash
# #19165: when INCUS_CALL_LOG is set, record every call (which instance the
# wrapper's own guard and probe touched).
[[ -n "${INCUS_CALL_LOG:-}" ]] && printf '%s\n' "$*" >>"$INCUS_CALL_LOG"
if [[ "$1" == list ]]; then
	if [[ "${2:-}" == *: ]]; then name="${3:-}"; else name="${2#*:}"; fi
	printf '[{"name":"%s","type":"virtual-machine"}]\n' "$name"
fi
if [[ "$*" == *"/proc/sys/kernel/random/boot_id"* ]]; then
	printf '00000000-0000-0000-0000-000000000001\n'
fi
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
exit 0
STUB
chmod +x "$T/bin/incus"
PATH="$T/bin:$PATH"
export PATH
export XPF_CLUSTER_LOCK="$T/lock"
# #10126 keeps the persistent epoch sidecar separate from the lock
# inode so legacy `9>` probes cannot erase it.
export XPF_CLUSTER_EPOCH="$T/epoch"
# Hermetic: never probe a real cluster for build identity (the lock cell
# samples it at acquire/release; these cases are about the LOCK).
export XPF_CLUSTER_BUILD_PROBE=0
export XPF_CLUSTER_OWNER="$T/owner"
# #19165: a private lock tuple is refused unless the caller declares itself a
# hermetic selftest with a mock incus on PATH (the stub above).
export XPF_WITH_CLUSTER_TEST_MODE=1

PASS=0
ok()   { PASS=$((PASS + 1)); echo "PASS ($PASS): $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# Wait (bounded) for a condition.
waitfor() { # waitfor <seconds> <desc> <cmd...>
	local n=$(( $1 * 10 )) desc="$2"; shift 2
	while (( n-- > 0 )); do
		if "$@" 2>/dev/null; then return 0; fi
		sleep 0.1
	done
	fail "timeout waiting for: $desc"
}

# ── (a) holder blocks a second cell; waiter prints the named-holder report
"$WC" "case-a holder" -- bash -c 'echo started >"'"$T"'/a.start"; sleep 6' &
A_PID=$!
waitfor 5 "cell A started" test -f "$T/a.start"
set +e
XPF_CLUSTER_LOCK_TIMEOUT=1 "$WC" "case-a waiter" -- true >"$T/a.out" 2>&1
A_RC=$?
set -e
[[ $A_RC -eq 75 ]] || fail "(a) waiter expected timeout exit 75, got $A_RC"
grep -q "case-a holder" "$T/a.out" || fail "(a) waiter report missing holder purpose"
grep -q "held by pid" "$T/a.out" || fail "(a) waiter report missing holder pid"
ok "waiter blocks and reports holder pid+purpose, timeout honors XPF_CLUSTER_LOCK_TIMEOUT"
wait "$A_PID" || true

# ── (b) kill -9 of the wrapper (the SOLE fd-9 holder) plus its direct
#        children releases the lock immediately. Deeper grandchildren
#        may survive as orphans, but they run with fd 9 closed and can
#        never hold the lock — wrapper death IS lock release.
"$WC" "case-b victim" -- bash -c 'echo started >"'"$T"'/b.start"; sleep 60' &
B_PID=$!
waitfor 5 "cell B started" test -f "$T/b.start"
pkill -9 -P "$B_PID" 2>/dev/null || true
kill -9 "$B_PID" 2>/dev/null || true
wait "$B_PID" 2>/dev/null || true
XPF_CLUSTER_LOCK_TIMEOUT=35 "$WC" "case-b reclaim" -- true \
	|| fail "(b) lock not reclaimable after kill -9 of holder"
ok "kill -9 of the wrapper releases the lock (no orphan holder)"

# ── (c) nested cell is reentrant; outer owner metadata survives the
#        inner cell's exit (acquired-only trap rule)
"$WC" "case-c outer" -- bash -c '
	"'"$WC"'" "case-c inner" -- true || exit 40
	[ -f "'"$T"'/owner" ] || exit 41          # inner exit must NOT remove owner
	grep -q "case-c outer" "'"$T"'/owner" || exit 42
' || fail "(c) nested reentrancy / owner-preservation failed (rc=$?)"
[[ ! -f "$T/owner" ]] || fail "(c) outer cell did not clean owner on exit"
ok "nested cell runs lock-free; inner exit preserves outer owner metadata"

# ── (d) forged/stale markers are rejected (acquire proceeds normally)
# d1: live but non-ancestor pid
sleep 30 & NONANC=$!
XPF_CLUSTER_LOCK_HELD="$XPF_CLUSTER_LOCK:$NONANC" "$WC" "case-d1" -- true \
	|| fail "(d1) live non-ancestor marker did not degrade to acquire"
kill "$NONANC" 2>/dev/null || true
# d2: dead pid (spawn+reap a short-lived sleep)
sleep 0.01 & DEAD=$!; wait "$DEAD" || true
XPF_CLUSTER_LOCK_HELD="$XPF_CLUSTER_LOCK:$DEAD" "$WC" "case-d2" -- true \
	|| fail "(d2) dead-pid marker did not degrade to acquire"
# d3: mismatched lock path with a real ancestor pid ($$ IS our ancestor)
XPF_CLUSTER_LOCK_HELD="/tmp/some-other.lock:$$" "$WC" "case-d3" -- true \
	|| fail "(d3) wrong-path marker did not degrade to acquire"
# d4: garbage marker
XPF_CLUSTER_LOCK_HELD="garbage" "$WC" "case-d4" -- true \
	|| fail "(d4) garbage marker did not degrade to acquire"
ok "forged/stale/wrong-path/garbage markers all rejected; acquire proceeds"

# ── (e) stale + corrupt owner files never crash or block an acquire
echo "999999999 2020-01-01T00:00:00 nobody dead-branch 1:1 stale" >"$XPF_CLUSTER_OWNER"
"$WC" "case-e stale" -- true || fail "(e) stale owner file broke acquire"
printf '\0\0garbage\n' >"$XPF_CLUSTER_OWNER"
"$WC" "case-e corrupt" -- true || fail "(e) corrupt owner file broke acquire"
: >"$XPF_CLUSTER_OWNER"
"$WC" "case-e empty" -- true || fail "(e) empty owner file broke acquire"
ok "stale/corrupt/empty owner files tolerated under set -euo pipefail"

# ── (f) exit-status propagation + owner cleanup on failure
set +e
"$WC" "case-f" -- bash -c 'exit 3'
F_RC=$?
set -e
[[ $F_RC -eq 3 ]] || fail "(f) expected exit 3, got $F_RC"
[[ ! -f "$XPF_CLUSTER_OWNER" ]] || fail "(f) owner file leaked after failing cell"
ok "cell exit status propagates (3) and owner file is cleaned"

# ── (g) split-mutex: rm the lock while held → fail-closed abort naming inodes
"$WC" "case-g holder" -- bash -c 'echo started >"'"$T"'/g.start"; sleep 8' &
G_PID=$!
waitfor 5 "cell G started" test -f "$T/g.start"
OLD_INO=$(stat -c %d:%i "$XPF_CLUSTER_LOCK")
rm -f "$XPF_CLUSTER_LOCK"        # the documented NEVER-do — simulate it
set +e
"$WC" "case-g intruder" -- true >"$T/g.out" 2>&1
G_RC=$?
set -e
[[ $G_RC -eq 70 ]] || fail "(g) expected split-mutex abort 70, got $G_RC (out: $(cat "$T/g.out"))"
grep -q "SPLIT MUTEX" "$T/g.out" || fail "(g) abort missing SPLIT MUTEX diagnosis"
grep -q "$OLD_INO" "$T/g.out" || fail "(g) abort does not name the held inode"
wait "$G_PID" || true
# After the real holder exits, acquire on the new inode must succeed
# (dead recorded pid → stale metadata path).
"$WC" "case-g reclaim" -- true || fail "(g) post-holder reclaim failed"
ok "rm-while-held fails closed with SPLIT MUTEX diagnosis; reclaim works after holder exits"

# ── (h) marker + XPF_CLUSTER_SKIP_BUILD survive the EXACT
#        cluster-setup.sh sg re-exec shape: the same ${!BPFRX_@}/${!XPF_@}
#        forwarding loop, the same rebuilt-%q-command-string boundary,
#        and real `sg` when this host has the incus-admin group
#        (bash -c stands in otherwise). This pins the
#        deadlock/double-build regression path (Codex code-r1 F3).
# shellcheck disable=SC2016  # single quotes deliberate: expansion happens inside the cell
"$WC" "case-h outer" -- env XPF_CLUSTER_SKIP_BUILD=1 BPFRX_CLUSTER_ENV=/tmp/fake.env bash -c '
	# Replicate cluster-setup.sh lines 39-60 verbatim: dynamic prefix
	# forwarding + printf %q command rebuild + group re-exec.
	local_env=""
	for _v in "${!BPFRX_@}" "${!XPF_@}"; do
		local_env+="${_v}=$(printf "%q" "${!_v}") "
	done
	inner="${local_env}$(printf "%q " "'"$WC"'" case-h-inner -- bash -c "[ \"\${XPF_CLUSTER_SKIP_BUILD:-}\" = 1 ] && [ \"\${BPFRX_CLUSTER_ENV:-}\" = /tmp/fake.env ]")"
	if command -v sg >/dev/null 2>&1 && id -nG | grep -qw incus-admin; then
		sg incus-admin -c "$inner"
	else
		bash -c "$inner"
	fi
' || fail "(h) marker/skip-build/env did not survive the sg-shaped forwarding re-exec"
ok "marker + skip-build survive the real \${!XPF_@} forwarding loop across the sg boundary"

# ── (i) builtins cannot subvert the cell: `exec` is not an external
#        command, the cell fails (127) without releasing early or
#        leaking owner metadata (env -- contract, Codex code-r1 F1)
set +e
"$WC" "case-i builtin" -- exec true 2>/dev/null
I_RC=$?
set -e
[[ $I_RC -eq 127 ]] || fail "(i) builtin cell expected 127, got $I_RC"
[[ ! -f "$XPF_CLUSTER_OWNER" ]] || fail "(i) owner file leaked after builtin rejection"
"$WC" "case-i reclaim" -- true || fail "(i) lock not clean after builtin rejection"
ok "shell builtins are rejected (127) without breaking the lock or leaking owner state"

# ── (j) timeout normalization: leading-zero values are base-10, not a
#        silent octal arithmetic error (Codex code-r1 F2); absurd
#        values degrade to wait-forever instead of overflowing
"$WC" "case-j holder" -- bash -c 'echo started >"'"$T"'/j.start"; sleep 4' &
J_PID=$!
waitfor 5 "cell J started" test -f "$T/j.start"
set +e
XPF_CLUSTER_LOCK_TIMEOUT=08 "$WC" "case-j octal" -- true >"$T/j.out" 2>&1
J_RC=$?
set -e
# "08" must behave as 8 seconds: holder exits at ~4s, so the waiter
# ACQUIRES (rc 0) — an octal error would have produced arithmetic
# noise; a disabled timeout is indistinguishable here, so also check
# no arithmetic error text leaked.
[[ $J_RC -eq 0 ]] || fail "(j) leading-zero timeout broke acquire (rc=$J_RC)"
grep -qi "value too great\|arithmetic" "$T/j.out" && fail "(j) octal arithmetic error leaked"
wait "$J_PID" || true
XPF_CLUSTER_LOCK_TIMEOUT=99999999999999999999 "$WC" "case-j huge" -- true \
	|| fail "(j) absurd timeout value broke acquire"
ok "timeout env normalizes base-10 and degrades absurd values safely"

# ── (k) #19114: XPF_CLUSTER_APT_QUIET=1 runs the apt-quiet preflight before
#        the cell command; active apt-daily VOIDs (rc=2) without running it.
STUB_APT_MODE=quiet XPF_CLUSTER_APT_QUIET=1 "$WC" "case-k quiet" -- touch "$T/k.quiet.ran" \
	|| fail "(k) quiet cluster failed under XPF_CLUSTER_APT_QUIET=1"
[[ -f "$T/k.quiet.ran" ]] || fail "(k) quiet cluster did not run cell command"
set +e
STUB_APT_MODE=busy XPF_CLUSTER_APT_QUIET=1 "$WC" "case-k busy" -- touch "$T/k.busy.ran" >"$T/k.out" 2>&1
K_RC=$?
set -e
[[ $K_RC -eq 2 ]] || fail "(k) busy apt-daily expected exit 2 (VOID), got $K_RC (out: $(cat "$T/k.out"))"
[[ ! -e "$T/k.busy.ran" ]] || fail "(k) cell command ran despite active apt-daily"
grep -q "apt-daily.service=activating" "$T/k.out" || fail "(k) missing apt-daily diagnostic: $(cat "$T/k.out")"
[[ ! -f "$XPF_CLUSTER_OWNER" ]] || fail "(k) owner file leaked after apt-quiet VOID"
ok "XPF_CLUSTER_APT_QUIET=1 passes when quiet and VOIDs (rc=2) before running cell when apt-daily is active"

# ── (l) #19114: nested reentrant cell still enforces XPF_CLUSTER_APT_QUIET=1
#        even when the outer cell did not enable it (and preserves outer owner metadata).
"$WC" "case-l outer" -- bash -c '
	STUB_APT_MODE=quiet XPF_CLUSTER_APT_QUIET=1 "'"$WC"'" "case-l inner quiet" -- touch "'"$T"'/l.quiet.ran" || exit 40
	[ -f "'"$T"'/l.quiet.ran" ] || exit 41
	set +e
	STUB_APT_MODE=busy XPF_CLUSTER_APT_QUIET=1 "'"$WC"'" "case-l inner busy" -- touch "'"$T"'/l.busy.ran" >"'"$T"'/l.out" 2>&1
	inner_rc=$?
	set -e
	[ "$inner_rc" -eq 2 ] || exit 42
	[ ! -e "'"$T"'/l.busy.ran" ] || exit 43
	grep -q "apt-daily.service=activating" "'"$T"'/l.out" || exit 44
	[ -f "'"$T"'/owner" ] || exit 45
	grep -q "case-l outer" "'"$T"'/owner" || exit 46
' || fail "(l) nested reentrant XPF_CLUSTER_APT_QUIET=1 check failed (rc=$?)"
[[ ! -f "$XPF_CLUSTER_OWNER" ]] || fail "(l) outer cell did not clean owner on exit"
ok "nested reentrant cell enforces XPF_CLUSTER_APT_QUIET=1 (passes quiet, VOIDs rc=2 when busy)"

# ── #19165: the wrapper's OWN targets come from the held lock's cluster.
#    wc_cell <tag> <loss|tcp|udp> [-u VAR ...] [VAR=val ...] -- <cmd...>: one
#    cell whose lock tuple is that cluster's CANONICAL tuple laid out under the
#    private test root $T/<tag> (XPF_WITH_CLUSTER_TEST_ROOT), with the build
#    probe ON and every incus call logged to $T/<tag>/incus.log; prints the
#    status. VAR=val entries come after the default tuple, so a cell can
#    override any of its paths.
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
UDP_ENV="${REPO_ROOT}/test/incus/udp-userspace-cluster.env"
LOSS_ENV="${REPO_ROOT}/test/incus/loss-userspace-cluster.env"
LOSS_LEGACY_ENV="${REPO_ROOT}/test/incus/loss-cluster.env"
wc_cell() {
	local tag=$1 cl=$2 sfx=; shift 2
	[[ "$cl" == loss ]] || sfx="-$cl"
	local -a opts=() vars=()
	while [[ $# -gt 0 && "$1" != -- ]]; do
		if [[ "$1" == -u ]]; then opts+=("$1" "$2"); shift 2; else vars+=("$1"); shift; fi
	done
	shift
	mkdir -p "$T/$tag/xpf-cluster-state"
	set +e
	env "${opts[@]}" XPF_WITH_CLUSTER_TEST_ROOT="$T/$tag" XPF_CLUSTER_LOCK="$T/$tag/xpf-cluster${sfx}.lock" \
		XPF_CLUSTER_OWNER="$T/$tag/xpf-cluster${sfx}.owner" XPF_CLUSTER_EPOCH="$T/$tag/xpf-cluster-state/epoch${sfx}" \
		XPF_CLUSTER_BUILD_PROBE=1 INCUS_CALL_LOG="$T/$tag/incus.log" "${vars[@]}" \
		"$WC" "case-$tag" -- "$@" >"$T/$tag.out" 2>&1
	echo $?
	set -e
}
wrapper_touched() { sed -E 's/(loss|tcp|udp): /\1:/g' "$T/$1/incus.log" 2>/dev/null | grep -oE '(loss|tcp|udp):[a-z0-9-]+|xpf-fw[01]' | sort -u | tr '\n' ' '; }
# (m) the INCIDENT: a udp lock tuple with BPFRX_CLUSTER_ENV unset. The guard
#     and probe now act on udp only, and the command gets the udp env file.
rc=$(wc_cell m udp -u BPFRX_CLUSTER_ENV -- bash -c 'printf "%s\n" "$BPFRX_CLUSTER_ENV" >"$0/env"' "$T/m")
[[ $rc -eq 0 && "$(wrapper_touched m)" == "udp:xpf-udp-fw0 udp:xpf-udp-fw1 " && "$(cat "$T/m/env")" == "$UDP_ENV" ]] ||
	fail "(m) udp tuple, no env: rc=$rc touched=[$(wrapper_touched m)] env=[$(cat "$T/m/env" 2>/dev/null)]: $(tr '\n' '|' <"$T/m.out")"
# (m_nohome) stripped HOME (e.g. `env -i PATH=...` in wire-zone-matrix.sh)
#            must not abort under set -u.
rc=$(wc_cell m_nohome udp -u HOME BPFRX_CLUSTER_ENV="$UDP_ENV" -- touch "$T/m_nohome/ran")
[[ $rc -eq 0 && -e "$T/m_nohome/ran" && "$(wrapper_touched m_nohome)" == "udp:xpf-udp-fw0 udp:xpf-udp-fw1 " ]] ||
	fail "(m_nohome) unset HOME: rc=$rc touched=[$(wrapper_touched m_nohome)]: $(tr '\n' '|' <"$T/m_nohome.out")"
# (n) a mismatched env: refused before the lock, nothing run or touched.
rc=$(wc_cell n udp BPFRX_CLUSTER_ENV="$LOSS_ENV" -- touch "$T/n/ran")
[[ $rc -eq 2 && ! -e "$T/n/ran" && ! -s "$T/n/xpf-cluster-udp.owner" && ! -e "$T/n/xpf-cluster-udp.lock" && ! -e "$T/n/xpf-cluster-state/epoch-udp" && -z "$(wrapper_touched n)" ]] &&
	grep -q 'REFUSED: BPFRX_CLUSTER_ENV=.*loss-userspace-cluster.env is not the udp cluster' "$T/n.out" ||
	fail "(n) udp tuple + loss env: rc=$rc touched=[$(wrapper_touched n)]: $(tr '\n' '|' <"$T/n.out")"
# (o) inherited target overrides are IGNORED for the wrapper's own actions
#     (and not policed for the command, which still runs).
rc=$(wc_cell o udp BPFRX_CLUSTER_ENV="$UDP_ENV" INCUS_REMOTE=loss FW0=loss:xpf-userspace-fw0 FW1=xpf-fw1 \
	CLUSTER_LAN_HOST=loss:cluster-userspace-host -- touch "$T/o/ran")
[[ $rc -eq 0 && -e "$T/o/ran" && "$(wrapper_touched o)" == "udp:xpf-udp-fw0 udp:xpf-udp-fw1 " ]] ||
	fail "(o) inherited overrides: rc=$rc touched=[$(wrapper_touched o)]: $(tr '\n' '|' <"$T/o.out")"
# (o2)/(o3) #19114 + #19165: XPF_CLUSTER_APT_QUIET=1 (top-level AND reentrant)
#           also uses the held lock's cleanly-resolved wrapper targets and
#           ignores inherited FW0/FW1/INCUS_REMOTE overrides.
rc=$(wc_cell o2 udp BPFRX_CLUSTER_ENV="$UDP_ENV" STUB_APT_MODE=quiet XPF_CLUSTER_APT_QUIET=1 \
	INCUS_REMOTE=loss FW0=loss:xpf-userspace-fw0 FW1=xpf-fw1 -- touch "$T/o2/ran")
[[ $rc -eq 0 && -e "$T/o2/ran" && "$(wrapper_touched o2)" == "udp:xpf-udp-fw0 udp:xpf-udp-fw1 " ]] ||
	fail "(o2) top-level apt-quiet with inherited overrides: rc=$rc touched=[$(wrapper_touched o2)]: $(tr '\n' '|' <"$T/o2.out")"
rc=$(wc_cell o3 udp BPFRX_CLUSTER_ENV="$UDP_ENV" -- bash -c '
	INCUS_CALL_LOG="'"$T"'/o3/inner.incus.log" STUB_APT_MODE=quiet XPF_CLUSTER_APT_QUIET=1 \
		INCUS_REMOTE=loss FW0=loss:xpf-userspace-fw0 FW1=xpf-fw1 \
		"'"$WC"'" "case-o3 inner" -- touch "'"$T"'/o3/ran"
')
o3_inner_touched=$(sed -E 's/(loss|tcp|udp): /\1:/g' "$T/o3/inner.incus.log" 2>/dev/null | grep -oE '(loss|tcp|udp):[a-z0-9-]+|xpf-fw[01]' | sort -u | tr '\n' ' ')
[[ $rc -eq 0 && -e "$T/o3/ran" && "$o3_inner_touched" == "udp:xpf-udp-fw0 udp:xpf-udp-fw1 " ]] ||
	fail "(o3) reentrant apt-quiet with inherited overrides: rc=$rc inner_touched=[$o3_inner_touched]: $(tr '\n' '|' <"$T/o3.out")"
# (p) the legacy local cluster (BPFRX_CLUSTER_ENV empty) pairs with the
#     default (loss) tuple only; its own targets are the bare local names.
rc=$(wc_cell p loss BPFRX_CLUSTER_ENV= -- touch "$T/p/ran")
[[ $rc -eq 0 && -e "$T/p/ran" && "$(wrapper_touched p)" == "xpf-fw0 xpf-fw1 " ]] ||
	fail "(p) legacy empty env + loss tuple: rc=$rc touched=[$(wrapper_touched p)]: $(tr '\n' '|' <"$T/p.out")"
rc=$(wc_cell p2 udp BPFRX_CLUSTER_ENV= -- touch "$T/p2/ran")
[[ $rc -eq 2 && ! -e "$T/p2/ran" ]] && grep -q 'BPFRX_CLUSTER_ENV is empty (the legacy local cluster) but the lock tuple is the udp' "$T/p2.out" ||
	fail "(p2) legacy empty env + udp tuple: rc=$rc: $(tr '\n' '|' <"$T/p2.out")"
# (q) the lock's own env file named relatively (as the Makefile does) is the
#     same file: accepted.
rc=$(cd "$REPO_ROOT" && wc_cell q udp BPFRX_CLUSTER_ENV=test/incus/udp-userspace-cluster.env -- touch "$T/q/ran")
[[ $rc -eq 0 && -e "$T/q/ran" ]] || fail "(q) relative udp env path: rc=$rc: $(tr '\n' '|' <"$T/q.out")"
# (q2) legacy loss-cluster.env (`make loss-cluster-*`) is accepted under the
#      loss lock tuple and resolves loss:xpf-fw0/1; refused under udp.
rc=$(wc_cell q2 loss BPFRX_CLUSTER_ENV="$LOSS_LEGACY_ENV" -- touch "$T/q2/ran")
[[ $rc -eq 0 && -e "$T/q2/ran" && "$(wrapper_touched q2)" == "loss:xpf-fw0 loss:xpf-fw1 " ]] ||
	fail "(q2) loss-cluster.env + loss tuple: rc=$rc touched=[$(wrapper_touched q2)]: $(tr '\n' '|' <"$T/q2.out")"
rc=$(wc_cell q2b udp BPFRX_CLUSTER_ENV="$LOSS_LEGACY_ENV" -- touch "$T/q2b/ran")
[[ $rc -eq 2 && ! -e "$T/q2b/ran" && -z "$(wrapper_touched q2b)" ]] &&
	grep -q 'REFUSED: BPFRX_CLUSTER_ENV=.*loss-cluster.env is not the udp cluster' "$T/q2b.out" ||
	fail "(q2b) loss-cluster.env + udp tuple: rc=$rc touched=[$(wrapper_touched q2b)]: $(tr '\n' '|' <"$T/q2b.out")"
# (q3) cross-worktree absolute BPFRX_CLUSTER_ENV sharing git-common-dir is
#      accepted (top-level and nested reentrant), while wrong cluster, foreign
#      git repo, and fake subdirectories inside the same worktree are refused.
mkdir -p "$T/q3/main/test/incus" "$T/q3/main/test/support/host-bin-shims" "$T/q3/main/scripts"
for _f in with-cluster.sh cluster-lock.sh cluster-build-identity.sh cluster-env.sh \
	vm-target-guard.sh ha-assurance-lib.sh xpf-testguard-boot-proof.service \
	udp-userspace-cluster.env loss-userspace-cluster.env loss-cluster.env; do
	cp "${SCRIPT_DIR}/${_f}" "$T/q3/main/test/incus/${_f}"
done
cp "${REPO_ROOT}/test/support/host-bin-shims/"* "$T/q3/main/test/support/host-bin-shims/"
cp "${REPO_ROOT}/scripts/mark-test-vm.sh" "$T/q3/main/scripts/"
git -C "$T/q3/main" init -q
git -C "$T/q3/main" add .
git -C "$T/q3/main" -c user.name=selftest -c user.email=selftest@example.com commit -qm init
git -C "$T/q3/main" worktree add -q -b wt2 "$T/q3/wt2"
mkdir -p "$T/q3/main/sub/test/incus"
cp "${SCRIPT_DIR}/udp-userspace-cluster.env" "$T/q3/main/sub/test/incus/udp-userspace-cluster.env"
mkdir -p "$T/q3/foreign/test/incus"
cp "${SCRIPT_DIR}/udp-userspace-cluster.env" "$T/q3/foreign/test/incus/udp-userspace-cluster.env"
git -C "$T/q3/foreign" init -q
git -C "$T/q3/foreign" add .
git -C "$T/q3/foreign" -c user.name=selftest -c user.email=selftest@example.com commit -qm init
WC_WT2="$T/q3/wt2/test/incus/with-cluster.sh"
rc=$(WC="$WC_WT2" wc_cell q3a udp BPFRX_CLUSTER_ENV="$T/q3/main/test/incus/udp-userspace-cluster.env" -- bash -c '
	INCUS_CALL_LOG="'"$T"'/q3a/inner.incus.log" STUB_APT_MODE=quiet XPF_CLUSTER_APT_QUIET=1 \
		"'"$WC_WT2"'" "case-q3a inner" -- touch "'"$T"'/q3a/ran"
')
q3a_inner_touched=$(sed -E 's/(loss|tcp|udp): /\1:/g' "$T/q3a/inner.incus.log" 2>/dev/null | grep -oE '(loss|tcp|udp):[a-z0-9-]+|xpf-fw[01]' | sort -u | tr '\n' ' ')
[[ $rc -eq 0 && -e "$T/q3a/ran" && "$(wrapper_touched q3a)" == "udp:xpf-udp-fw0 udp:xpf-udp-fw1 " && "$q3a_inner_touched" == "udp:xpf-udp-fw0 udp:xpf-udp-fw1 " ]] ||
	fail "(q3a) cross-worktree udp env (top+reentrant): rc=$rc touched=[$(wrapper_touched q3a)] inner=[$q3a_inner_touched]: $(tr '\n' '|' <"$T/q3a.out")"
rc=$(WC="$WC_WT2" wc_cell q3b loss BPFRX_CLUSTER_ENV="$T/q3/main/test/incus/loss-cluster.env" -- touch "$T/q3b/ran")
[[ $rc -eq 0 && -e "$T/q3b/ran" && "$(wrapper_touched q3b)" == "loss:xpf-fw0 loss:xpf-fw1 " ]] ||
	fail "(q3b) cross-worktree loss-cluster.env: rc=$rc touched=[$(wrapper_touched q3b)]: $(tr '\n' '|' <"$T/q3b.out")"
rc=$(WC="$WC_WT2" wc_cell q3c udp BPFRX_CLUSTER_ENV="$T/q3/main/test/incus/loss-userspace-cluster.env" -- touch "$T/q3c/ran")
[[ $rc -eq 2 && ! -e "$T/q3c/ran" && -z "$(wrapper_touched q3c)" ]] ||
	fail "(q3c) cross-worktree wrong cluster must refuse: rc=$rc: $(tr '\n' '|' <"$T/q3c.out")"
rc=$(WC="$WC_WT2" wc_cell q3d udp BPFRX_CLUSTER_ENV="$T/q3/foreign/test/incus/udp-userspace-cluster.env" -- touch "$T/q3d/ran")
[[ $rc -eq 2 && ! -e "$T/q3d/ran" && -z "$(wrapper_touched q3d)" ]] ||
	fail "(q3d) foreign git repo env must refuse: rc=$rc: $(tr '\n' '|' <"$T/q3d.out")"
rc=$(WC="$WC_WT2" wc_cell q3e udp BPFRX_CLUSTER_ENV="$T/q3/main/sub/test/incus/udp-userspace-cluster.env" -- touch "$T/q3e/ran")
[[ $rc -eq 2 && ! -e "$T/q3e/ran" && -z "$(wrapper_touched q3e)" ]] ||
	fail "(q3e) non-toplevel subdir inside worktree must refuse: rc=$rc: $(tr '\n' '|' <"$T/q3e.out")"
ok "#19165: the wrapper's own guard, apt-quiet check, and probe act on the held lock's cluster only (incident shape, unset HOME, mismatched env refused, inherited overrides ignored, legacy/loss-cluster pairing, relative and cross-worktree env paths)"
# (r) a tuple that is not one of the three canonical ones names no cluster and
#     is refused before the wrapper's first incus action (codex-c: a basename
#     like xpf-cluster-loss.lock is NOT loss's mutex xpf-cluster.lock).
#     r0: outside test mode, a private path; the test root is NOT honoured
#     there, so even a canonical layout under it is refused.
#     r1: under the test root, loss's look-alike basename.
#     r2: a mixed tuple (udp lock, loss owner and epoch).
#     r3: the right basename in another directory.
#     r4: leaf symlinks on lock, owner, or epoch are refused before mapping.
r_refused() { # <tag> <rc>: refused, nothing run, no incus call, no owner
	[[ $2 -eq 2 && ! -e "$T/$1/ran" && -z "$(wrapper_touched "$1")" && ! -s "$T/$1/xpf-cluster.owner" && ! -s "$T/$1/xpf-cluster-udp.owner" ]] &&
		grep -q 'REFUSED: lock tuple .* is not one of the canonical loss/tcp/udp tuples' "$T/$1.out"
}
rc=$(wc_cell r0 loss XPF_WITH_CLUSTER_TEST_MODE= -- touch "$T/r0/ran")
r_refused r0 "$rc" || fail "(r0) canonical layout under a test root, outside test mode: rc=$rc touched=[$(wrapper_touched r0)]: $(tr '\n' '|' <"$T/r0.out")"
rc=$(wc_cell r1 loss XPF_CLUSTER_LOCK="$T/r1/xpf-cluster-loss.lock" -- touch "$T/r1/ran")
r_refused r1 "$rc" || fail "(r1) xpf-cluster-loss.lock: rc=$rc touched=[$(wrapper_touched r1)]: $(tr '\n' '|' <"$T/r1.out")"
rc=$(wc_cell r2 udp XPF_CLUSTER_OWNER="$T/r2/xpf-cluster.owner" XPF_CLUSTER_EPOCH="$T/r2/xpf-cluster-state/epoch" -- touch "$T/r2/ran")
r_refused r2 "$rc" || fail "(r2) mixed udp/loss tuple: rc=$rc touched=[$(wrapper_touched r2)]: $(tr '\n' '|' <"$T/r2.out")"
mkdir -p "$T/r3/elsewhere"
rc=$(wc_cell r3 udp XPF_CLUSTER_LOCK="$T/r3/elsewhere/xpf-cluster-udp.lock" -- touch "$T/r3/ran")
r_refused r3 "$rc" || fail "(r3) canonical basename, other directory: rc=$rc touched=[$(wrapper_touched r3)]: $(tr '\n' '|' <"$T/r3.out")"
mkdir -p "$T/r4a/xpf-cluster-state" "$T/r4b/xpf-cluster-state" "$T/r4c/xpf-cluster-state"
ln -s "$T/r4a/xpf-cluster-udp.lock" "$T/r4a/alias.lock"
rc=$(wc_cell r4a udp XPF_CLUSTER_LOCK="$T/r4a/alias.lock" -- touch "$T/r4a/ran")
[[ $rc -eq 2 && ! -e "$T/r4a/ran" && -z "$(wrapper_touched r4a)" ]] &&
	grep -q 'REFUSED: lock tuple path must not be a symlink' "$T/r4a.out" ||
	fail "(r4a) symlink lock path must refuse: rc=$rc: $(tr '\n' '|' <"$T/r4a.out")"
ln -s "$T/r4b/real.owner" "$T/r4b/xpf-cluster-udp.owner"
rc=$(wc_cell r4b udp -- touch "$T/r4b/ran")
[[ $rc -eq 2 && ! -e "$T/r4b/ran" && -z "$(wrapper_touched r4b)" ]] &&
	grep -q 'REFUSED: lock tuple path must not be a symlink' "$T/r4b.out" ||
	fail "(r4b) symlink owner path must refuse: rc=$rc: $(tr '\n' '|' <"$T/r4b.out")"
ln -s "$T/r4c/real.epoch" "$T/r4c/xpf-cluster-state/epoch-udp"
rc=$(wc_cell r4c udp -- touch "$T/r4c/ran")
[[ $rc -eq 2 && ! -e "$T/r4c/ran" && -z "$(wrapper_touched r4c)" ]] &&
	grep -q 'REFUSED: lock tuple path must not be a symlink' "$T/r4c.out" ||
	fail "(r4c) symlink epoch path must refuse: rc=$rc: $(tr '\n' '|' <"$T/r4c.out")"
# (s) test mode is accepted only with a MOCK incus: a compiled binary named
#     incus first on PATH is refused before anything runs or is locked.
mkdir -p "$T/s/bin" && cp "$(type -P true)" "$T/s/bin/incus"
rc=$(wc_cell s udp PATH="$T/s/bin:$PATH" -- touch "$T/s/ran")
[[ $rc -eq 2 && ! -e "$T/s/ran" && ! -s "$T/s/xpf-cluster-udp.owner" ]] &&
	grep -q 'incus resolves to a real binary' "$T/s.out" ||
	fail "(s) test mode with a compiled incus: rc=$rc: $(tr '\n' '|' <"$T/s.out")"
ok "#19165: only the three canonical lock tuples map to a cluster; non-canonical and symlink tuples are refused before an incus action, and test mode needs a mock incus"

# ── (t) #19559: SIGTERM and SIGINT to with-cluster.sh are forwarded to the
#        cell child with the #1875 flock held until child cleanup exits, and
#        piped stdin is preserved across the async child launch.
"$WC" "case-t sigterm" -- bash -c '
	trap "echo trapping >\"'"$T"'/t.trapping\"; sleep 1.2; echo cleaned >\"'"$T"'/t.cleaned\"; exit 143" TERM
	echo started >"'"$T"'/t.start"
	while :; do sleep 0.1; done
' &
T_PID=$!
waitfor 5 "cell T started" test -f "$T/t.start"
kill -TERM "$T_PID"
waitfor 5 "cell T entered TERM cleanup trap" test -f "$T/t.trapping"
if flock -n "$XPF_CLUSTER_LOCK" true 2>/dev/null; then
	fail "(t) lock was released prematurely while cell child was still in its SIGTERM cleanup trap (#19559)"
fi
set +e
wait "$T_PID"
T_RC=$?
set -e
[[ $T_RC -eq 143 ]] || fail "(t) SIGTERM cell expected exit 143, got $T_RC"
[[ -f "$T/t.cleaned" ]] || fail "(t) child SIGTERM cleanup trap did not finish before wrapper exited"
[[ ! -f "$XPF_CLUSTER_OWNER" ]] || fail "(t) owner file leaked after SIGTERM"
"$WC" "case-t reclaim-term" -- true || fail "(t) lock not reclaimable after SIGTERM cleanup"

# Launch with SIGINT unignored (mirroring foreground invocation; `&` in a
# non-interactive shell otherwise starts with SIG_IGN for INT).
env --default-signal=INT "$WC" "case-t sigint" -- bash -c '
	trap "echo trapping >\"'"$T"'/t-int.trapping\"; sleep 1.2; echo cleaned >\"'"$T"'/t-int.cleaned\"; exit 130" INT
	echo started >"'"$T"'/t-int.start"
	while :; do sleep 0.1; done
' &
T_INT_PID=$!
waitfor 5 "cell T-INT started" test -f "$T/t-int.start"
kill -INT "$T_INT_PID"
waitfor 5 "cell T-INT entered INT cleanup trap" test -f "$T/t-int.trapping"
if flock -n "$XPF_CLUSTER_LOCK" true 2>/dev/null; then
	fail "(t) lock was released prematurely while cell child was still in its SIGINT cleanup trap (#19559)"
fi
set +e
wait "$T_INT_PID"
T_INT_RC=$?
set -e
[[ $T_INT_RC -eq 130 ]] || fail "(t) SIGINT cell expected exit 130, got $T_INT_RC"
[[ -f "$T/t-int.cleaned" ]] || fail "(t) child SIGINT cleanup trap did not finish before wrapper exited"
[[ ! -f "$XPF_CLUSTER_OWNER" ]] || fail "(t) owner file leaked after SIGINT"
"$WC" "case-t reclaim-int" -- true || fail "(t) lock not reclaimable after SIGINT cleanup"

T_STDIN="$(printf 'hello\n' | "$WC" "case-t stdin" -- cat)"
[[ "$T_STDIN" == "hello" ]] || fail "(t) piped stdin was not preserved across with-cluster.sh (got: ${T_STDIN})"
ok "#19559: SIGTERM (143) & SIGINT (130) forward to child while holding lock until cleanup finishes, and piped stdin is preserved"

echo "ALL ${PASS} CASES PASS"
