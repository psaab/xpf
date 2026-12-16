#!/usr/bin/env bash
# Self-test for test/incus/cos-apply-lib.sh (#6440).
#
# Hermetic: no incus, no cluster, no VM, no network. `incus` is mocked as a
# shell function that replays a canned CLI transcript, so the marker gate and
# the verified-rollback helper are exercised end-to-end.
#
# The load-bearing pair is "the #6440 failure transcript" vs "the benign
# transcript": BOTH carry the same path-not-found noise from this script's
# idempotent `delete` lines, and they differ ONLY in whether the CLI reported
# its success markers. A gate that keyed on `error:` lines instead of the
# markers would reject both; a gate that keyed on the session exit status
# (the pre-fix behavior) would accept both.
#
# Usage: ./test/incus/cos-apply-lib-selftest.sh   (rc 0 = all pass)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cos-apply-lib.sh
source "${SCRIPT_DIR}/cos-apply-lib.sh"

PASS=0
FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

# ── transcript fixtures ───────────────────────────────────────────────
# The exact shape apply-cos-config.sh captures. The `error: ... path not
# found` lines are the NORMAL, benign result of the script's idempotent
# delete list on a fresh post-deploy box where CoS was already wiped
# (config.ConfigTree.DeletePath -> ErrPathNotFound).
BENIGN_NOISE='error: delete: path not found: class-of-service
error: delete: path not found: firewall family inet filter bandwidth-output'

# A healthy phase-1 (commit check) session.
transcript_check_ok() {
	cat <<EOF
$BENIGN_NOISE
load merge complete
configuration check succeeds
Exiting configuration mode
EOF
}

# The #6440 failure: `load merge` failed, so the candidate held ONLY the
# deletes. That IS a valid candidate, so `commit check` still succeeded. The
# REPL printed the error and carried on; the session exited 0.
transcript_check_load_failed() {
	cat <<EOF
$BENIGN_NOISE
error: load merge: line 12: "set class-of-service ..." is not a set/delete/deactivate/activate command
configuration check succeeds
Exiting configuration mode
EOF
}

# A healthy phase-2 (commit) session.
transcript_commit_ok() {
	cat <<EOF
$BENIGN_NOISE
load merge complete
commit complete
Exiting configuration mode
EOF
}

# Phase 2 where the commit itself failed after a good load.
transcript_commit_failed() {
	cat <<EOF
load merge complete
error: commit failed: rpc error: code = Unavailable desc = connection refused
Exiting configuration mode
EOF
}

# require_on <fixture-fn> <label> <marker>...
#
# Materialize <fixture-fn>'s transcript to a temp file and run
# cos_require_markers against it. The transcript path must land in argument
# POSITION 2 (cos_require_markers <label> <transcript> <marker>...) — an
# earlier revision of this harness appended it after the markers instead,
# which made cos_require_markers stat a marker STRING as its transcript,
# fail the [[ -f ]] guard, and report every marker missing. Every "must be
# REJECTED" cell then passed for the wrong reason (a vacuous green) while
# the "must be ACCEPTED" cells failed. Keep the position explicit.
require_on() {
	local fixture="$1" label="$2"; shift 2
	local t; t=$(mktemp)
	"$fixture" > "$t"
	cos_require_markers "$label" "$t" "$@"
	local rc=$?
	rm -f "$t"
	return $rc
}

# ── cos_transcript_has_marker ─────────────────────────────────────────
t=$(mktemp); printf 'commit complete\n' > "$t"
cos_transcript_has_marker "$t" "$COS_MARKER_COMMIT" \
	&& ok "marker found on its own line" \
	|| bad "marker found on its own line"

printf 'commit complete: 3 changes\n' > "$t"
cos_transcript_has_marker "$t" "$COS_MARKER_COMMIT" \
	&& ok "marker matches the 'commit complete: <summary>' form" \
	|| bad "marker matches the 'commit complete: <summary>' form"

# Line-anchoring: the marker text appearing INSIDE an error message must not
# satisfy the assertion. Without the ^ anchor this cell passes wrongly.
printf 'error: commit failed before commit complete could be reported\n' > "$t"
cos_transcript_has_marker "$t" "$COS_MARKER_COMMIT" \
	&& bad "marker must NOT match mid-line inside an error message" \
	|| ok "marker must NOT match mid-line inside an error message"

printf 'nothing here\n' > "$t"
cos_transcript_has_marker "$t" "$COS_MARKER_COMMIT" \
	&& bad "absent marker must not be reported present" \
	|| ok "absent marker must not be reported present"

cos_transcript_has_marker "/nonexistent/transcript" "$COS_MARKER_COMMIT" \
	&& bad "a missing transcript file must not satisfy the gate" \
	|| ok "a missing transcript file must not satisfy the gate"
rm -f "$t"

# ── cos_require_markers: the load-bearing pair ────────────────────────
# Benign noise + both markers -> ACCEPT. Proves the gate does not
# false-positive on the idempotent delete list's path-not-found errors.
if require_on transcript_check_ok "phase1" \
	"$COS_MARKER_LOAD_MERGE" "$COS_MARKER_COMMIT_CHECK" 2>/dev/null; then
	ok "healthy commit-check transcript ACCEPTED despite benign delete errors"
else
	bad "healthy commit-check transcript ACCEPTED despite benign delete errors"
fi

# Same benign noise, `load merge` marker absent -> REJECT. This is the exact
# #6440 case that the old exit-status gate could not see.
if require_on transcript_check_load_failed "phase1" \
	"$COS_MARKER_LOAD_MERGE" "$COS_MARKER_COMMIT_CHECK" 2>/dev/null; then
	bad "#6440: a silently-failed 'load merge' must be REJECTED even though commit-check passed"
else
	ok "#6440: a silently-failed 'load merge' must be REJECTED even though commit-check passed"
fi

if require_on transcript_commit_ok "phase2" \
	"$COS_MARKER_LOAD_MERGE" "$COS_MARKER_COMMIT" 2>/dev/null; then
	ok "healthy commit transcript ACCEPTED"
else
	bad "healthy commit transcript ACCEPTED"
fi

if require_on transcript_commit_failed "phase2" \
	"$COS_MARKER_LOAD_MERGE" "$COS_MARKER_COMMIT" 2>/dev/null; then
	bad "a failed commit must be REJECTED"
else
	ok "a failed commit must be REJECTED"
fi

# The failure report must NAME the missing marker, so the operator learns
# which verb failed instead of chasing the downstream symptom.
report=$(require_on transcript_check_load_failed "phase1" \
	"$COS_MARKER_LOAD_MERGE" "$COS_MARKER_COMMIT_CHECK" 2>&1)
if grep -q "never reported \"load merge complete\"" <<<"$report"; then
	ok "the failure report names the missing marker (load merge)"
else
	bad "the failure report names the missing marker (load merge)"
fi
# ...and must NOT accuse the verb that actually succeeded.
if grep -q "never reported \"configuration check succeeds\"" <<<"$report"; then
	bad "the failure report must not accuse commit-check, which succeeded"
else
	ok "the failure report must not accuse commit-check, which succeeded"
fi

# ── incus mock for the rollback / readiness helpers ───────────────────
# MOCK_ROLLBACK_TRANSCRIPT selects what the mocked CLI prints for the
# rollback session; MOCK_READY_AFTER makes the readiness probe fail N times
# before succeeding. MOCK_READY_CALLS counts probes. #13070 adds
# MOCK_INCUS_ARGS (argv recorder), MOCK_CLUSTER_STATUS (canned
# `show chassis cluster status` for detect_active_primary), and id/sg/
# getent mocks so incus_run's group-membership branches are deterministic
# in any environment — the lib helpers now route through incus_run, so
# hermeticity must not depend on the real invoking user's groups.
MOCK_ROLLBACK_TRANSCRIPT="ok"
MOCK_READY_AFTER=0
MOCK_READY_CALLS=0
MOCK_INCUS_ARGS="(none)"
MOCK_CLUSTER_STATUS="(none)"

# id/sg/getent are mocked (not stubbed out) because incus_run consults
# them to pick the direct vs sg path; flipping ID_GROUPS per cell is the
# point. Default = member, so the pre-existing rollback/readiness cells
# below keep taking the direct path they always took.
ID_GROUPS="psaab sudo incus-admin"
id() { printf '%s\n' "$ID_GROUPS"; }
SG_CMD="(none)"
sg() { SG_CMD="$*"; }
getent() { return 0; }

incus() {
	# Record the argv the wrapper actually handed to incus (#13070).
	MOCK_INCUS_ARGS="$*"
	# detect_active_primary cells: replay a canned cluster status.
	if [[ "$*" == *"show chassis cluster status"* ]]; then
		printf '%s\n' "$MOCK_CLUSTER_STATUS"
		return 0
	fi
	# cos_resolve_ifindex cells (#11769): replay a canned userspace-dp.json.
	if [[ "$*" == *"-- cat "* ]]; then
		[[ "${MOCK_DP_RC:-0}" -eq 0 ]] || return "${MOCK_DP_RC}"
		printf '%s\n' "${MOCK_DP_JSON:-}"
		return 0
	fi
	# Only `incus exec <inst> -- /usr/local/sbin/cli ...` is used by the lib.
	if [[ "$*" == *"-c show system uptime"* ]]; then
		MOCK_READY_CALLS=$((MOCK_READY_CALLS + 1))
		[[ "$MOCK_READY_CALLS" -gt "$MOCK_READY_AFTER" ]] && return 0
		return 1
	fi
	# #20253: active identity probe (`show system rollback` and
	# `show configuration | display set`) for promotion-aware recovery.
	if [[ "$*" == *"-c show system rollback"* ]]; then
		[[ "${MOCK_RB_LIST_RC:-0}" -eq 0 ]] || return "${MOCK_RB_LIST_RC}"
		printf '%s\n' "${MOCK_RB_LIST:-  rollback 1: 2026-12-16 00:00:00 UTC}"
		return 0
	fi
	if [[ "$*" == *"-c show configuration | display set"* ]]; then
		[[ "${MOCK_ACTIVE_CFG_RC:-0}" -eq 0 ]] || return "${MOCK_ACTIVE_CFG_RC}"
		printf '%s\n' "${MOCK_ACTIVE_CFG:-set system host-name fw0}"
		return 0
	fi
	# The rollback session: consume the heredoc on stdin, emit a transcript.
	MOCK_ROLLBACK_CALLS=$(( ${MOCK_ROLLBACK_CALLS:-0} + 1 ))
	cat >/dev/null
	case "$MOCK_ROLLBACK_TRANSCRIPT" in
	ok)
		echo "configuration rolled back"
		echo "commit complete"
		;;
	rollback_failed)
		echo "error: rollback: no previous configuration"
		;;
	commit_failed)
		echo "configuration rolled back"
		echo "error: commit failed: connection refused"
		;;
	esac
	return 0
}
# `sleep` is mocked away so the readiness timeout cell runs instantly.
sleep() { :; }

# ── cos_rollback_one ──────────────────────────────────────────────────
MOCK_ROLLBACK_TRANSCRIPT="ok"
if cos_rollback_one "fake:vm" 2>/dev/null; then
	ok "a rollback that reported BOTH markers is treated as landed"
else
	bad "a rollback that reported BOTH markers is treated as landed"
fi

# The #6440 reassurance: the pre-fix script announced "live state reverted"
# from the `then` branch of an `if` on the session exit status, which is 0
# even here. The helper must call this a FAILURE.
MOCK_ROLLBACK_TRANSCRIPT="rollback_failed"
if cos_rollback_one "fake:vm" 2>/dev/null; then
	bad "a rollback whose 'rollback' verb failed must NOT report 'live state reverted'"
else
	ok "a rollback whose 'rollback' verb failed must NOT report 'live state reverted'"
fi

MOCK_ROLLBACK_TRANSCRIPT="commit_failed"
if cos_rollback_one "fake:vm" 2>/dev/null; then
	bad "a rollback whose 'commit' verb failed must NOT report 'live state reverted'"
else
	ok "a rollback whose 'commit' verb failed must NOT report 'live state reverted'"
fi

# And the operator-facing text must only claim a revert when it was verified.
MOCK_ROLLBACK_TRANSCRIPT="rollback_failed"
msg=$(cos_rollback_one "fake:vm" 2>&1)
if grep -q "live state reverted" <<<"$msg"; then
	bad "an unverified rollback must not print 'live state reverted'"
else
	ok "an unverified rollback must not print 'live state reverted'"
fi
if grep -q "MANUAL INTERVENTION REQUIRED" <<<"$msg"; then
	ok "an unverified rollback escalates to MANUAL INTERVENTION REQUIRED"
else
	bad "an unverified rollback escalates to MANUAL INTERVENTION REQUIRED"
fi

# ── cos_wait_daemon_ready ─────────────────────────────────────────────
MOCK_READY_CALLS=0; MOCK_READY_AFTER=0
if cos_wait_daemon_ready "fake:vm" 10; then
	ok "readiness returns 0 when xpfd answers immediately"
else
	bad "readiness returns 0 when xpfd answers immediately"
fi

MOCK_READY_CALLS=0; MOCK_READY_AFTER=2
if cos_wait_daemon_ready "fake:vm" 30; then
	ok "readiness retries past a not-yet-listening daemon"
else
	bad "readiness retries past a not-yet-listening daemon"
fi

# A daemon that never comes up must TIME OUT rather than spin forever.
MOCK_READY_CALLS=0; MOCK_READY_AFTER=100000
if cos_wait_daemon_ready "fake:vm" 6; then
	bad "readiness times out when xpfd never answers"
else
	ok "readiness times out when xpfd never answers"
fi

# ── #13070 (D10-15): the canonical schedule helpers ───────────────────
# Spot values here; the FULL 24-port parity against cos-iperf-config.set
# lives in test_cos_apply_lib.py, which parses the fixture independently.
if [[ "$(cos_port_to_queue 5202)" == "2" && "$(cos_port_to_queue 6210)" == "10" ]]; then
	ok "cos_port_to_queue answers canonical queue ids on both port families"
else
	bad "cos_port_to_queue answers canonical queue ids on both port families"
fi
if [[ "$(cos_port_to_class 5200)" == "best-effort" && "$(cos_port_to_class 6211)" == "iperf-uncapped" ]]; then
	ok "cos_port_to_class answers canonical forwarding classes"
else
	bad "cos_port_to_class answers canonical forwarding classes"
fi
if [[ "$(cos_port_to_term 5203)" == "3" ]]; then
	ok "cos_port_to_term answers the bandwidth-output filter term"
else
	bad "cos_port_to_term answers the bandwidth-output filter term"
fi
if [[ "$(cos_port_to_rate_bps 5201)" == "100000000" && "$(cos_port_to_rate_bps 5211)" == "25000000000" ]]; then
	ok "cos_port_to_rate_bps answers exact rates and the root shape"
else
	bad "cos_port_to_rate_bps answers exact rates and the root shape"
fi
if cos_port_to_queue 5212 >/dev/null 2>&1; then
	bad "an unmapped port fails closed instead of defaulting"
else
	ok "an unmapped port fails closed instead of defaulting"
fi
cos_port_is_exact 5202; _r0=$?
cos_port_is_exact 5200; _r1=$?
cos_port_is_exact 5212; _r2=$?
if [[ "$_r0" -eq 0 && "$_r1" -eq 1 && "$_r2" -eq 2 ]]; then
	ok "cos_port_is_exact separates exact / root / unknown (0/1/2)"
else
	bad "cos_port_is_exact separates exact / root / unknown (0/1/2)"
fi
if [[ "$(printf '%s\n' "${COS_SCHEDULE_PORTS[@]}")" == "$(printf '52%02d\n' 0 1 2 3 4 5 6 7 8 9 10 11)" ]]; then
	ok "COS_SCHEDULE_PORTS lists the grid in queue order"
else
	bad "COS_SCHEDULE_PORTS lists the grid in queue order"
fi

# ── #13070 (D10-15): incus_run / incus_exec / detect_active_primary ───
# Direct path: a member of incus-admin hands argv straight to incus.
ID_GROUPS="psaab sudo incus-admin"
MOCK_INCUS_ARGS=""
incus_run exec fake:vm -- echo hi >/dev/null 2>&1
if [[ "$MOCK_INCUS_ARGS" == "exec fake:vm -- echo hi" ]]; then
	ok "incus_run passes argv through verbatim for incus-admin members"
else
	bad "incus_run passes argv through verbatim for incus-admin members"
fi

# sg path: a non-member gets ONE sg invocation with %q-safe re-quoting —
# `sg ... -c "incus $*"` collapses argv across word boundaries (R1 MED 1).
ID_GROUPS="psaab sudo"
SG_CMD=""
MOCK_INCUS_ARGS="(untouched)"
incus_run exec fake:vm -- echo "two words" >/dev/null 2>&1
if [[ "$SG_CMD" == 'incus-admin -c incus exec fake:vm -- echo two\ words ' ]]; then
	ok "incus_run re-quotes argv safely through sg for non-members"
else
	bad "incus_run re-quotes argv safely through sg for non-members"
fi
if [[ "$MOCK_INCUS_ARGS" == "(untouched)" ]]; then
	ok "incus_run does not call incus directly on the sg path"
else
	bad "incus_run does not call incus directly on the sg path"
fi

# INCUS_FORCE_SG keeps always-through-sg operator contracts (e.g.
# cos-be-contention-harness.sh's USE_SG_INCUS_ADMIN=1 default).
ID_GROUPS="psaab sudo incus-admin"
SG_CMD=""
INCUS_FORCE_SG=1 incus_run exec fake:vm -- true >/dev/null 2>&1
if [[ "$SG_CMD" == 'incus-admin -c incus exec fake:vm -- true ' ]]; then
	ok "INCUS_FORCE_SG routes members through sg as well"
else
	bad "INCUS_FORCE_SG routes members through sg as well"
fi

# Remote qualification: bare targets gain ${INCUS_REMOTE}:, qualified
# targets pass through untouched.
ID_GROUPS="psaab sudo incus-admin"
INCUS_REMOTE=""
MOCK_INCUS_ARGS=""
incus_exec xpf-userspace-fw0 cli -c show >/dev/null 2>&1
if [[ "$MOCK_INCUS_ARGS" == "exec xpf-userspace-fw0 -- cli -c show" ]]; then
	ok "incus_exec leaves bare targets alone without INCUS_REMOTE"
else
	bad "incus_exec leaves bare targets alone without INCUS_REMOTE"
fi
INCUS_REMOTE="loss"
MOCK_INCUS_ARGS=""
incus_exec xpf-userspace-fw0 cli -c show >/dev/null 2>&1
if [[ "$MOCK_INCUS_ARGS" == "exec loss:xpf-userspace-fw0 -- cli -c show" ]]; then
	ok "incus_exec qualifies bare targets with INCUS_REMOTE"
else
	bad "incus_exec qualifies bare targets with INCUS_REMOTE"
fi
MOCK_INCUS_ARGS=""
incus_exec loss:xpf-userspace-fw0 cli -c show >/dev/null 2>&1
if [[ "$MOCK_INCUS_ARGS" == "exec loss:xpf-userspace-fw0 -- cli -c show" ]]; then
	ok "incus_exec passes remote-qualified targets through"
else
	bad "incus_exec passes remote-qualified targets through"
fi
INCUS_REMOTE=""

# detect_active_primary: RG0 primary from a real cluster-status parse,
# and the documented tolerant fallback when the status is unparseable.
MOCK_CLUSTER_STATUS=$'Redundancy group: 0 , Failover count: 0\nnode0  200  secondary  no  no  None\nnode1  100  primary    no  no  None'
_node=$(detect_active_primary xpf-userspace-fw0 xpf-userspace-fw1)
if [[ "$_node" == "xpf-userspace-fw1" ]]; then
	ok "detect_active_primary follows an RG0 primary moved to node1"
else
	bad "detect_active_primary follows an RG0 primary moved to node1"
fi
MOCK_CLUSTER_STATUS="complete garbage"
_node=$(detect_active_primary xpf-userspace-fw0 xpf-userspace-fw1)
if [[ "$_node" == "xpf-userspace-fw0" ]]; then
	ok "detect_active_primary falls back to vm0 on unparseable status"
else
	bad "detect_active_primary falls back to vm0 on unparseable status"
fi

# ── wiring: apply-cos-config.sh must actually USE the gate ────────────
# The helpers above can be perfect and the script still fail open if a phase
# forgets to call them, or calls them with the wrong marker set. These cells
# bind the call sites. They are textual on purpose: the phases run only
# against a live cluster, so this is the only hermetic way to prove the
# wiring did not regress.
APPLY="${SCRIPT_DIR}/apply-cos-config.sh"

if grep -q 'source "${_LOCK_SCRIPT_DIR}/cos-apply-lib.sh"' "$APPLY"; then
	ok "apply-cos-config.sh sources the gate library"
else
	bad "apply-cos-config.sh sources the gate library"
fi

# Phase 1 must require BOTH the load and the commit-check markers. Requiring
# only commit-check is precisely the #6440 hole: a failed load leaves a
# deletes-only candidate that checks clean.
if grep -A2 'cos_require_markers "commit check' "$APPLY" \
	| grep -q 'COS_MARKER_LOAD_MERGE.*COS_MARKER_COMMIT_CHECK'; then
	ok "phase 1 requires the load-merge AND commit-check markers"
else
	bad "phase 1 requires the load-merge AND commit-check markers"
fi

if grep -A2 'cos_require_markers "commit on' "$APPLY" \
	| grep -q 'COS_MARKER_LOAD_MERGE.*COS_MARKER_COMMIT"'; then
	ok "phase 2 requires the load-merge AND commit markers"
else
	bad "phase 2 requires the load-merge AND commit markers"
fi

# No unverified rollback heredoc may survive: every rollback must go through
# cos_rollback_one, which checks the markers before claiming a revert.
if grep -q '^rollback 1$' "$APPLY"; then
	bad "no raw 'rollback 1' heredoc may remain in apply-cos-config.sh"
else
	ok "no raw 'rollback 1' heredoc may remain in apply-cos-config.sh"
fi

if grep -q 'live state reverted' "$APPLY"; then
	bad "apply-cos-config.sh must not claim 'live state reverted' itself (cos_rollback_one owns that, verified)"
else
	ok "apply-cos-config.sh must not claim 'live state reverted' itself (cos_rollback_one owns that, verified)"
fi

# The `cli -c` readback exit status must no longer be discarded.
if grep -q 'show class-of-service interface" \\$' "$APPLY" \
	&& grep -A1 'show class-of-service interface"' "$APPLY" | grep -q '|| true'; then
	bad "the 'show class-of-service interface' readback must not discard its exit status"
else
	ok "the 'show class-of-service interface' readback must not discard its exit status"
fi

if grep -q 'cos_wait_daemon_ready "\$TARGET"' "$APPLY"; then
	ok "apply-cos-config.sh waits for xpfd readiness before the first commit"
else
	bad "apply-cos-config.sh waits for xpfd readiness before the first commit"
fi

# ── #18730: refuse a CoS set whose filters lack a catch-all ─────────────
# The guard judges only filters the SET defines, by exact quoted name, from
# the target's own commit-check warnings (both the #18728 wording and the
# older #3295 wording carry `"<name>" has no terminal catch-all term`).
CA_SETS=$(mktemp)
cat >"$CA_SETS" <<'EOF'
set firewall family inet filter bandwidth-output term 0 from destination-port 5200
set firewall family inet filter bandwidth-output term 0 then accept
set firewall family inet6 filter bandwidth-output term 0 then accept
set interfaces reth0 unit 80 family inet filter output bandwidth-output
EOF
CA_SETS_BOTH=$(mktemp)
cat "$CA_SETS" >"$CA_SETS_BOTH"
echo 'set firewall family inet filter bandwidth-output-reverse term 0 then accept' >>"$CA_SETS_BOTH"
W18728='warning: interface reth0 unit 80: filter output "bandwidth-output" has no terminal catch-all term; unmatched traffic is discarded (Junos default) and counted as implicit-discard; add a final `term <name> { then accept; }` if you intended permit-by-default (#18728)'
W18728_V6='warning: interface reth0 unit 80: filter output-v6 "bandwidth-output" has no terminal catch-all term; unmatched traffic is discarded (Junos default) and counted as implicit-discard; add a final `term <name> { then accept; }` if you intended permit-by-default (#18728)'
W3295='warning: interface reth0 unit 80: filter output "bandwidth-output" has no terminal catch-all term; xpf accepts traffic matching no term (Junos stateless filters imply a final discard) — append an explicit final `term <name> { then discard; }` for Junos-style deny-by-default, or `then accept` to make permit-by-default explicit'
W_OTHER='warning: interface reth1 unit 0: filter input "sfmix-pbr" has no terminal catch-all term; unmatched traffic is discarded (Junos default) and counted as implicit-discard; add a final `term <name> { then accept; }` if you intended permit-by-default (#18728)'
W_REVERSE='warning: interface reth1 unit 0: filter output "bandwidth-output-reverse" has no terminal catch-all term; unmatched traffic is discarded (Junos default) and counted as implicit-discard; add a final `term <name> { then accept; }` if you intended permit-by-default (#18728)'

# catchall_case <label> <want-rc> <sets-file> <warning-line or "">
catchall_case() {
	local label="$1" want="$2" sets="$3" warning="$4" tr err rc
	tr=$(mktemp)
	err=$(mktemp)
	{
		printf '%s\n' "$BENIGN_NOISE" "load merge complete"
		[[ -n "$warning" ]] && printf '%s\n' "$warning"
		printf '%s\n' "configuration check succeeds"
	} >"$tr"
	cos_refuse_catchall_less "$tr" "$sets" 2>"$err"
	rc=$?
	if [[ "$rc" -eq "$want" ]]; then
		if [[ "$want" -ne 0 ]] && ! grep -q 'predates #18730; merge master' "$err"; then
			bad "$label (refused without the #18730 remedy message)"
		else
			ok "$label"
		fi
	else
		bad "$label (rc=$rc want=$want): $(cat "$err")"
	fi
	rm -f "$tr" "$err"
}

catchall_case "#18730 refuses a set filter flagged by the #18728 warning" 1 "$CA_SETS" "$W18728"
catchall_case "#18730 refuses a set filter flagged on inet6 (output-v6)" 1 "$CA_SETS" "$W18728_V6"
catchall_case "#18730 refuses on the older #3295 wording (pre-#18728 target)" 1 "$CA_SETS" "$W3295"
catchall_case "#18730 accepts a clean commit check" 0 "$CA_SETS" ""
catchall_case "#18730 ignores a flagged filter the set does not define" 0 "$CA_SETS" "$W_OTHER"
catchall_case "#18730 name match is exact: bandwidth-output is not bandwidth-output-reverse" 0 "$CA_SETS" "$W_REVERSE"
catchall_case "#18730 refuses bandwidth-output-reverse when the set defines it" 1 "$CA_SETS_BOTH" "$W_REVERSE"
# A missing transcript must fail closed, not pass.
if cos_refuse_catchall_less /nonexistent-18730 "$CA_SETS" 2>/dev/null; then
	bad "#18730 a missing transcript fails closed"
else
	ok "#18730 a missing transcript fails closed"
fi
# Every lab CoS fixture defines its filters with a catch-all; the Go cell
# TestCoSApplyLabSetsHaveCatchAll18730 proves that with the real compiler.
# Here: the guard reads the real fixtures' filter names (positive control
# that the awk extraction sees them).
for fixture in cos-iperf-config.set cos-iperf-symmetric.set cos-iperf-same-class.set; do
	tr=$(mktemp)
	printf '%s\n' 'load merge complete' \
		'warning: interface reth0 unit 80: filter output "bandwidth-output" has no terminal catch-all term; x' \
		'configuration check succeeds' >"$tr"
	if cos_refuse_catchall_less "$tr" "${SCRIPT_DIR}/${fixture}" 2>/dev/null; then
		bad "#18730 guard extracts bandwidth-output from ${fixture}"
	else
		ok "#18730 guard extracts bandwidth-output from ${fixture}"
	fi
	rm -f "$tr"
done
rm -f "$CA_SETS" "$CA_SETS_BOTH"

# Wiring: apply-cos-config.sh calls the guard on the phase-1 transcript and
# the pushed set, BEFORE the phase-2 commit session.
guard_line=$(grep -n 'cos_refuse_catchall_less "\$CHECK_OUT" "\$SETS_TMP"' "$APPLY" | head -1 | cut -d: -f1)
commit_line=$(grep -n '^# ---- Phase 2: atomic commit ----' "$APPLY" | head -1 | cut -d: -f1)
if [[ -n "$guard_line" && -n "$commit_line" && "$guard_line" -lt "$commit_line" ]]; then
	ok "#18730 apply-cos-config.sh runs the catch-all guard before the phase-2 commit"
else
	bad "#18730 apply-cos-config.sh runs the catch-all guard before the phase-2 commit (guard=${guard_line:-none} commit=${commit_line:-none})"
fi

# ── #11769: dynamic CoS egress ifindex resolution ─────────────────────
if [[ "$(cos_default_iface -R)" == "reth1.0" ]]; then
	ok "#11769 cos_default_iface selects reth1.0 for reverse (-R) traffic"
else
	bad "#11769 cos_default_iface wrong for -R: $(cos_default_iface -R)"
fi
if [[ "$(cos_default_iface "")" == "reth0.80" ]]; then
	ok "#11769 cos_default_iface selects reth0.80 for forward traffic"
else
	bad "#11769 cos_default_iface wrong for forward: $(cos_default_iface "")"
fi
if cos_ifindex_is_auto "" && cos_ifindex_is_auto "auto" && cos_ifindex_is_auto "AUTO" && ! cos_ifindex_is_auto "14"; then
	ok "#11769 cos_ifindex_is_auto accepts empty/auto and rejects explicit numbers"
else
	bad "#11769 cos_ifindex_is_auto misclassified input"
fi
if (set -u; cos_ifindex_is_auto) 2>/dev/null; then
	ok "#11769 cos_ifindex_is_auto handles 0 args safely under set -u"
else
	bad "#11769 cos_ifindex_is_auto failed with 0 args under set -u"
fi
if cos_ifindex_validate "1" && cos_ifindex_validate "14" && ! cos_ifindex_validate "0" &&
	! cos_ifindex_validate "-5" && ! cos_ifindex_validate "05" && ! cos_ifindex_validate "auto" &&
	! cos_ifindex_validate ""; then
	ok "#11769 cos_ifindex_validate enforces canonical positive integers"
else
	bad "#11769 cos_ifindex_validate accepted/rejected unexpected value"
fi

# Idle 0-packet cluster: status.cos_interfaces is empty [], snapshot.interfaces
# carries both reth0.80 (ifindex 14, CoS attached) and reth1.0 (ifindex 9,
# non-5, CoS NOT attached on forward-only fixture).
MOCK_DP_RC=0
MOCK_DP_JSON='{"status":{"cos_interfaces":[]},"snapshot":{"interfaces":[
  {"name":"ge-0/0/1","linux_name":"ge-0-0-1","ifindex":9,"cos_scheduler_map":""},
  {"name":"reth1","linux_name":"ge-0-0-1","ifindex":9,"cos_scheduler_map":""},
  {"name":"reth1.0","linux_name":"ge-0-0-1","ifindex":9,"cos_scheduler_map":""},
  {"name":"reth0.80","linux_name":"ge-0-0-2.80","ifindex":14,"cos_scheduler_map":"bandwidth-limit","cos_shaping_rate_bytes_per_sec":3125000000}
]}}'

got=$(cos_resolve_ifindex "loss:xpf-userspace-fw0" "reth0.80"); rc=$?
if [[ "$rc" -eq 0 && "$got" == "14" ]]; then
	ok "#11769 cos_resolve_ifindex resolves reth0.80 from idle snapshot.interfaces"
else
	bad "#11769 cos_resolve_ifindex reth0.80 failed: rc=$rc got='$got'"
fi
got=$(cos_resolve_ifindex "loss:xpf-userspace-fw0" "ge-0-0-2.80"); rc=$?
if [[ "$rc" -eq 0 && "$got" == "14" ]]; then
	ok "#11769 cos_resolve_ifindex resolves Linux netdev ge-0-0-2.80"
else
	bad "#11769 cos_resolve_ifindex ge-0-0-2.80 failed: rc=$rc got='$got'"
fi
got=$(cos_resolve_ifindex "loss:xpf-userspace-fw0" "reth1.0"); rc=$?
if [[ "$rc" -eq 0 && "$got" == "9" ]]; then
	ok "#11769 cos_resolve_ifindex resolves non-5 reth1.0 ifindex without --require-cos"
else
	bad "#11769 cos_resolve_ifindex reth1.0 failed: rc=$rc got='$got'"
fi
got=$(cos_resolve_ifindex --require-cos "loss:xpf-userspace-fw0" "reth0.80"); rc=$?
if [[ "$rc" -eq 0 && "$got" == "14" ]]; then
	ok "#11769 cos_resolve_ifindex --require-cos accepts configured reth0.80"
else
	bad "#11769 cos_resolve_ifindex --require-cos reth0.80 failed: rc=$rc got='$got'"
fi
got=$(cos_resolve_ifindex --require-cos "loss:xpf-userspace-fw0" "reth1.0"); rc=$?
if [[ "$rc" -eq 3 && -z "$got" ]]; then
	ok "#11769 cos_resolve_ifindex --require-cos fails closed (rc=3) on unconfigured reth1.0"
else
	bad "#11769 cos_resolve_ifindex --require-cos reth1.0 unexpected: rc=$rc got='$got'"
fi

# Symmetric fixture: ge-0-0-1 shared across ge-0/0/1, reth1, reth1.0; only
# reth1.0 carries cos_scheduler_map, and --require-cos must accept ge-0-0-1.
MOCK_DP_JSON='{"status":{"cos_interfaces":[]},"snapshot":{"interfaces":[
  {"name":"ge-0/0/1","linux_name":"ge-0-0-1","ifindex":9,"cos_scheduler_map":""},
  {"name":"reth1","linux_name":"ge-0-0-1","ifindex":9,"cos_scheduler_map":""},
  {"name":"reth1.0","linux_name":"ge-0-0-1","ifindex":9,"cos_scheduler_map":"bandwidth-limit"}
]}}'
got=$(cos_resolve_ifindex --require-cos "loss:xpf-userspace-fw0" "ge-0-0-1"); rc=$?
if [[ "$rc" -eq 0 && "$got" == "9" ]]; then
	ok "#11769 cos_resolve_ifindex --require-cos resolves shared linux_name ge-0-0-1"
else
	bad "#11769 cos_resolve_ifindex --require-cos ge-0-0-1 failed: rc=$rc got='$got'"
fi

# Status-only fallback (no .snapshot object, or empty snapshot.interfaces []).
MOCK_DP_JSON='{"status":{"cos_interfaces":[{"interface_name":"reth0.80","ifindex":22}]}}'
got=$(cos_resolve_ifindex --require-cos "loss:xpf-userspace-fw0" "reth0.80"); rc=$?
if [[ "$rc" -eq 0 && "$got" == "22" ]]; then
	ok "#11769 cos_resolve_ifindex falls back to status.cos_interfaces when snapshot absent"
else
	bad "#11769 cos_resolve_ifindex status fallback failed: rc=$rc got='$got'"
fi
MOCK_DP_JSON='{"snapshot":{"interfaces":[]},"status":{"cos_interfaces":[{"interface_name":"reth0.80","ifindex":22}]}}'
got=$(cos_resolve_ifindex --require-cos "loss:xpf-userspace-fw0" "reth0.80"); rc=$?
if [[ "$rc" -eq 0 && "$got" == "22" ]]; then
	ok "#11769 cos_resolve_ifindex falls back to status.cos_interfaces when snapshot.interfaces is empty"
else
	bad "#11769 cos_resolve_ifindex empty snapshot.interfaces fallback failed: rc=$rc got='$got'"
fi

# Fail-closed cells: missing iface, zero ifindex, ambiguous ifindex, bad JSON,
# incus error, non-empty snapshot.interfaces refusing stale status.cos_interfaces,
# and ambiguous status.cos_interfaces.
for bad_case in \
	"missing-iface|0|{\"snapshot\":{\"interfaces\":[{\"name\":\"reth0.50\",\"ifindex\":13}]}}|reth0.80" \
	"zero-ifindex|0|{\"snapshot\":{\"interfaces\":[{\"name\":\"reth0.80\",\"ifindex\":0}]}}|reth0.80" \
	"ambiguous-ifindex|0|{\"snapshot\":{\"interfaces\":[{\"name\":\"reth0.80\",\"ifindex\":14},{\"name\":\"reth0.80\",\"ifindex\":15}]}}|reth0.80" \
	"snapshot-missing-refuses-stale-status|0|{\"snapshot\":{\"interfaces\":[{\"name\":\"reth0.50\",\"ifindex\":13}]},\"status\":{\"cos_interfaces\":[{\"interface_name\":\"reth0.80\",\"ifindex\":22}]}}|reth0.80" \
	"snapshot-zero-refuses-stale-status|0|{\"snapshot\":{\"interfaces\":[{\"name\":\"reth0.80\",\"ifindex\":0}]},\"status\":{\"cos_interfaces\":[{\"interface_name\":\"reth0.80\",\"ifindex\":22}]}}|reth0.80" \
	"ambiguous-status-cos-interfaces|0|{\"status\":{\"cos_interfaces\":[{\"interface_name\":\"reth0.80\",\"ifindex\":22},{\"interface_name\":\"reth0.80\",\"ifindex\":23}]}}|reth0.80" \
	"invalid-json|0|{bad-json|reth0.80" \
	"incus-exec-error|1|{\"snapshot\":{\"interfaces\":[{\"name\":\"reth0.80\",\"ifindex\":14}]}}|reth0.80"; do
	IFS='|' read -r label mock_rc mock_json want_if <<<"$bad_case"
	MOCK_DP_RC="$mock_rc"
	MOCK_DP_JSON="$mock_json"
	got=$(cos_resolve_ifindex "loss:xpf-userspace-fw0" "$want_if"); rc=$?
	if [[ "$rc" -eq 1 && -z "$got" ]]; then
		ok "#11769 cos_resolve_ifindex fails closed on ${label}"
	else
		bad "#11769 cos_resolve_ifindex did not fail closed on ${label}: rc=$rc got='$got'"
	fi
done
MOCK_DP_RC=0

# Makefile must default COS_IFINDEX to auto (never stale 5) and forward both
# COS_IFINDEX and COS_IFACE into the two fairness gates.
MAKEFILE_PATH="${SCRIPT_DIR}/../../Makefile"
if grep -Eq '^COS_IFINDEX[[:space:]]*\?=[[:space:]]*auto$' "$MAKEFILE_PATH" &&
	! grep -Eq '^COS_IFINDEX[[:space:]]*\?=[[:space:]]*5$' "$MAKEFILE_PATH" &&
	[[ $(grep -Fc 'COS_IFINDEX="$(COS_IFINDEX)" COS_IFACE="$(COS_IFACE)"' "$MAKEFILE_PATH") -eq 2 ]]; then
	ok "#11769 Makefile defaults COS_IFINDEX ?= auto and forwards COS_IFACE to both fairness gates"
else
	bad "#11769 Makefile COS_IFINDEX/COS_IFACE wiring drifted"
fi

# ── #20253: promotion-aware Phase-2 recovery ──────────────────────────
MOCK_RB_LIST_RC=0
MOCK_ACTIVE_CFG_RC=0
MOCK_RB_LIST="  rollback 1: 2026-12-16 01:00:00 UTC"
MOCK_ACTIVE_CFG="set system host-name fw0-good"
PRE_ID=$(cos_capture_active_identity "fake:vm")
if [[ -n "$PRE_ID" && ${#PRE_ID} -eq 64 ]]; then
	ok "#20253 cos_capture_active_identity returns 64-hex digest"
else
	bad "#20253 cos_capture_active_identity returned invalid digest: '$PRE_ID'"
fi

# Case 1: Pre-promotion failure — rollback list & active config unchanged.
# Recovery MUST skip rollback 1 | commit so pre-apply active config is kept.
RECOV_MSG=$(mktemp)
MOCK_ROLLBACK_CALLS=0
MOCK_ROLLBACK_TRANSCRIPT="ok"
cos_recover_failed_phase2 "fake:vm" "$PRE_ID" >"$RECOV_MSG" 2>&1; rc=$?
msg=$(cat "$RECOV_MSG")
if [[ "$rc" -eq 0 && "$MOCK_ROLLBACK_CALLS" -eq 0 ]] && grep -q "skipping rollback 1" <<<"$msg"; then
	ok "#20253 pre-promotion failure skips rollback 1 and preserves pre-apply config"
else
	bad "#20253 pre-promotion failure mishandled: rc=$rc calls=$MOCK_ROLLBACK_CALLS msg=$msg"
fi

# Case 2: Post-promotion failure — rollback history advanced (even if config text
# were re-applied) -> recovery MUST run rollback 1 | commit.
MOCK_ROLLBACK_CALLS=0
MOCK_ROLLBACK_TRANSCRIPT="ok"
MOCK_RB_LIST="  rollback 1: 2026-12-16 01:05:00 UTC"
cos_recover_failed_phase2 "fake:vm" "$PRE_ID" >"$RECOV_MSG" 2>&1; rc=$?
msg=$(cat "$RECOV_MSG")
if [[ "$rc" -eq 0 && "$MOCK_ROLLBACK_CALLS" -eq 1 ]] && grep -q "live state reverted" <<<"$msg"; then
	ok "#20253 post-promotion failure (rollback history advanced) runs verified rollback 1"
else
	bad "#20253 post-promotion failure mishandled: rc=$rc calls=$MOCK_ROLLBACK_CALLS msg=$msg"
fi

# Case 3: Post-promotion failure where active config tree changed -> rollback 1.
MOCK_ROLLBACK_CALLS=0
MOCK_RB_LIST="  rollback 1: 2026-12-16 01:00:00 UTC"
MOCK_ACTIVE_CFG="set system host-name fw0-new-cos"
cos_recover_failed_phase2 "fake:vm" "$PRE_ID" >"$RECOV_MSG" 2>&1; rc=$?
if [[ "$rc" -eq 0 && "$MOCK_ROLLBACK_CALLS" -eq 1 ]]; then
	ok "#20253 post-promotion failure (active config changed) runs rollback 1"
else
	bad "#20253 post-promotion active-config change mishandled: rc=$rc calls=$MOCK_ROLLBACK_CALLS"
fi

# Case 4: Unreachable daemon during post-failure probe -> skip blind rollback 1
# and escalate to MANUAL INTERVENTION REQUIRED.
MOCK_ROLLBACK_CALLS=0
MOCK_RB_LIST_RC=1
cos_recover_failed_phase2 "fake:vm" "$PRE_ID" >"$RECOV_MSG" 2>&1; rc=$?
msg=$(cat "$RECOV_MSG")
if [[ "$rc" -ne 0 && "$MOCK_ROLLBACK_CALLS" -eq 0 ]] && grep -q "MANUAL INTERVENTION REQUIRED" <<<"$msg"; then
	ok "#20253 unreachable post-failure probe skips blind rollback 1 and escalates"
else
	bad "#20253 unreachable probe mishandled: rc=$rc calls=$MOCK_ROLLBACK_CALLS msg=$msg"
fi
MOCK_RB_LIST_RC=0
rm -f "$RECOV_MSG"

# Case 5: apply-cos-config.sh Phase-2 wiring pins: snapshots PRE_APPLY_IDENTITY
# before Phase 2 and routes BOTH Phase-2 failure branches via cos_recover_failed_phase2.
if grep -q 'PRE_APPLY_IDENTITY="\$(cos_capture_active_identity "\$TARGET")"' "$APPLY" &&
	[[ $(grep -Fc 'cos_recover_failed_phase2 "$TARGET" "$PRE_APPLY_IDENTITY"' "$APPLY") -eq 2 ]]; then
	ok "#20253 apply-cos-config.sh snapshots pre-apply identity and uses cos_recover_failed_phase2 in both Phase-2 failure paths"
else
	bad "#20253 apply-cos-config.sh Phase-2 recovery wiring missing or incomplete"
fi

echo
echo "cos-apply-lib-selftest: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" -eq 0 ]]
