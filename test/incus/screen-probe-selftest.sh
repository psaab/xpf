#!/usr/bin/env bash
#
# #8336 — self-test for test/incus/screen-probe-lib.sh.
#
# Hermetic: sources the lib and feeds it literal counter samples. No incus, no
# cluster, no network, no crafted frames.
#
# The load-bearing property is TOTALITY plus ORDERING.
#
# Totality, because the defect this class of harness produces is a MISSING
# CELL: two attempts at #8298 produced a flat aggregate that was reported as
# neither a pass nor a failure, and a flat number with no verdict reads as "we
# did not find anything" when the truth was "we did not measure anything".
#
# Ordering, because the VOID checks are not independent. An unarmed profile
# makes the witness meaningless and a flat witness makes the subject
# meaningless, so a layer that evaluated the subject first would report
# "PASSED" -- the frame was not dropped -- for a frame that never arrived.
# That is the exact false finding this issue exists to prevent, and it is why
# several cells below assert which VOID reason is chosen when more than one
# condition holds.

set -uo pipefail
cd "$(dirname "$0")"
# shellcheck source=screen-probe-lib.sh
source ./screen-probe-lib.sh

fails=0
check() {
	local name="$1" want="$2" got="$3"
	if [[ "$got" == "$want"* ]]; then
		printf 'ok   %s\n' "$name"
	else
		printf 'FAIL %s\n     want prefix: %s\n     got:         %s\n' "$name" "$want" "$got"
		fails=$((fails + 1))
	fi
}

# --- the three verdicts, each reachable -----------------------------------

check "a dropped subject with a live witness is DROPPED" DROPPED \
	"$(screen_probe_verdict armed 10 11 100 101)"

check "a flat subject with a live witness is PASSED, a RESULT" PASSED \
	"$(screen_probe_verdict armed 10 11 100 100)"

check "a flat witness is VOID, never PASSED" VOID \
	"$(screen_probe_verdict armed 10 10 100 100)"

# THE CELL THAT MATTERS MOST. Without the witness ordering this input reads
# as "the frame was not dropped" -- a finding -- when nothing arrived at all.
# Both earlier #8298 attempts produced exactly this shape.
got="$(screen_probe_verdict armed 10 10 100 100)"
check "a flat witness AND a flat subject is VOID, not PASSED" VOID "$got"
case "$got" in
	*PASSED*) printf 'FAIL the flat-witness case must not mention PASSED\n'; fails=$((fails + 1));;
esac

# --- trap 1: the unarmed profile ------------------------------------------

check "an unarmed profile is VOID before anything else is read" VOID \
	"$(screen_probe_verdict not-armed 10 11 100 101)"

# ORDERING: armed is checked FIRST. Here the witness is live and the subject
# moved -- every downstream signal says "dropped" -- and the verdict must
# still be VOID, because with no screen configured stage_screen_check never
# ran and whatever dropped the frame was not the code under test.
got="$(screen_probe_verdict "" 10 11 100 101)"
check "an unarmed profile beats a moving subject counter" VOID "$got"
case "$got" in
	*DROPPED*) printf 'FAIL an unarmed run must not report DROPPED\n'; fails=$((fails + 1));;
esac

# --- trap 3: unreadable samples are not zero ------------------------------

check "a missing witness sample is VOID" VOID \
	"$(screen_probe_verdict armed "" 11 100 101)"
check "a non-numeric witness sample is VOID" VOID \
	"$(screen_probe_verdict armed 10 '<html>error</html>' 100 101)"
check "a missing subject sample with a live witness is VOID" VOID \
	"$(screen_probe_verdict armed 10 11 100 "")"

# A counter that went BACKWARDS is a helper restart mid-probe: the two samples
# describe different processes, so the difference is not a drop count. Without
# this the subtraction underflows into a huge positive in some shells, or a
# negative that compares as "no drops" -- either way a fabricated result.
check "a witness counter that went backwards is VOID" VOID \
	"$(screen_probe_verdict armed 10 4 100 101)"
check "a subject counter that went backwards is VOID" VOID \
	"$(screen_probe_verdict armed 10 11 100 4)"

# --- delta helper, directly ------------------------------------------------

check_eq() {
	local name="$1" want="$2" got="$3"
	if [[ "$got" == "$want" ]]; then
		printf 'ok   %s\n' "$name"
	else
		printf 'FAIL %s: want %q got %q\n' "$name" "$want" "$got"
		fails=$((fails + 1))
	fi
}
check_eq "delta of two integers" 7 "$(screen_probe_delta 3 10)"
check_eq "delta of equal integers is 0, not empty" 0 "$(screen_probe_delta 5 5)"
check_eq "delta with a non-numeric before is empty" "" "$(screen_probe_delta x 10)"
check_eq "delta with a non-numeric after is empty" "" "$(screen_probe_delta 3 y)"
check_eq "delta of a backwards counter is empty" "" "$(screen_probe_delta 10 3)"

# The distinction the whole layer rests on: "did not move" and "cannot be
# read" are DIFFERENT, and only the first is a measurement.
if [[ "$(screen_probe_delta 5 5)" == "$(screen_probe_delta x 5)" ]]; then
	printf 'FAIL a flat counter and an unreadable one must not render alike\n'
	fails=$((fails + 1))
else
	printf 'ok   a flat counter and an unreadable one are distinguishable\n'
fi

# --- the disarm check, on a SHARED cluster --------------------------------

check "both nodes clean is PASS" PASS "$(screen_probe_disarm_verdict 0 0)"
check "a leftover on node0 is FAIL" FAIL "$(screen_probe_disarm_verdict 1 0)"
# The cell an aggregate count would fail: config syncs to the peer, so a
# profile can survive on node1 alone. A single summed check reading 0+1 as
# "mostly clean", or a check of node0 only, would pass here.
check "a leftover on node1 ALONE is FAIL" FAIL "$(screen_probe_disarm_verdict 0 1)"
check "an unreadable disarm count is FAIL, not PASS" FAIL "$(screen_probe_disarm_verdict 0 "")"

# --- #12910: the extractor must read labeled series ------------------------
#
# The exporter declares the per-reason witness family ONLY with a `reason`
# label, so every sample line's first field is the metric name WITH its
# label block attached. The live script fed that name to an exact `$1 == m`
# awk test, which can never match: every witness sample came back empty and
# every live verdict was VOID while the counter sat there counting. The
# extractor is label-aware and lives in the lib precisely so this cell can
# exist without a cluster.

PROM_BEFORE='# HELP xpf_screen_drops_total Total packets dropped by screen/IDS checks.
# TYPE xpf_screen_drops_total counter
xpf_screen_drops_total 7
# HELP xpf_screen_drops_by_reason_total Total packets dropped, by reason.
# TYPE xpf_screen_drops_by_reason_total counter
xpf_screen_drops_by_reason_total{reason="tear-drop"} 2
xpf_screen_drops_by_reason_total{reason="syn-flood"} 5
# A LONGER name sharing the prefix must not be summed into either family.
xpf_screen_drops_by_reason_total_bytes 99
'

check_eq "a labeled family is summed across its label sets" 7 \
	"$(printf '%s' "$PROM_BEFORE" | screen_probe_extract_metric xpf_screen_drops_by_reason_total)"
check_eq "an unlabeled family passes through unchanged" 7 \
	"$(printf '%s' "$PROM_BEFORE" | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "the longer prefix-sharing name is its own family, not part of ours" 99 \
	"$(printf '%s' "$PROM_BEFORE" | screen_probe_extract_metric xpf_screen_drops_by_reason_total_bytes)"
check_eq "an absent family is empty, not 0" "" \
	"$(printf 'xpf_other_total 1\n' | screen_probe_extract_metric xpf_screen_drops_by_reason_total)"
check_eq "an integral scientific-notation sample parses as an exact integer (#20214)" 42 \
	"$(printf 'xpf_screen_drops_total 4.2e+01\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "Prometheus 1e+06 counter renders exact integer 1000000 (#20214)" 1000000 \
	"$(printf 'xpf_screen_drops_total 1e+06\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "Prometheus 1.000001e+06 counter renders exact integer 1000001 (#20214)" 1000001 \
	"$(printf 'xpf_screen_drops_total 1.000001e+06\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "labeled family with one high-valued e-notation label sums accurately (#20214)" 1500007 \
	"$(printf 'xpf_screen_drops_by_reason_total{reason="syn-flood"} 1.5e+06\nxpf_screen_drops_by_reason_total{reason="tear-drop"} 7\n' | screen_probe_extract_metric xpf_screen_drops_by_reason_total)"
check_eq "delta across 1e+06 to 1.000001e+06 produces exact delta 1 (#20214)" 1 \
	"$(screen_probe_delta \
		"$(printf 'xpf_screen_drops_total 1e+06\n' | screen_probe_extract_metric xpf_screen_drops_total)" \
		"$(printf 'xpf_screen_drops_total 1.000001e+06\n' | screen_probe_extract_metric xpf_screen_drops_total)")"
check "end-to-end verdict at >=1e6 counter scale is DROPPED, not VOID (#20214)" DROPPED \
	"$(screen_probe_verdict armed \
		"$(printf 'xpf_screen_drops_by_reason_total{reason="syn-flood"} 1e+06\nxpf_screen_drops_by_reason_total{reason="tear-drop"} 2\n' | screen_probe_extract_metric xpf_screen_drops_by_reason_total)" \
		"$(printf 'xpf_screen_drops_by_reason_total{reason="syn-flood"} 1e+06\nxpf_screen_drops_by_reason_total{reason="tear-drop"} 3\n' | screen_probe_extract_metric xpf_screen_drops_by_reason_total)" \
		"$(printf 'xpf_screen_drops_total 1.000003e+06\n' | screen_probe_extract_metric xpf_screen_drops_total)" \
		"$(printf 'xpf_screen_drops_total 1.000004e+06\n' | screen_probe_extract_metric xpf_screen_drops_total)")"
check_eq "a fractional decimal sample is empty, not rounded (#20214)" "" \
	"$(printf 'xpf_screen_drops_total 4.25e+01\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "a plain fractional sample is empty, not rounded (#20214)" "" \
	"$(printf 'xpf_screen_drops_total 3.14\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "a negative-exponent fractional sample is empty (#20214)" "" \
	"$(printf 'xpf_screen_drops_total 1e-02\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "a negative sample is empty (#20214)" "" \
	"$(printf 'xpf_screen_drops_total -1\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "NaN sample is empty (#20214)" "" \
	"$(printf 'xpf_screen_drops_total NaN\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "+Inf sample is empty (#20214)" "" \
	"$(printf 'xpf_screen_drops_total +Inf\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "out-of-bounds exponent sample fails closed (#20214)" "" \
	"$(printf 'xpf_screen_drops_total 1e+20\n' | screen_probe_extract_metric xpf_screen_drops_total)"
check_eq "one malformed label still poisons the whole family (#20214)" "" \
	"$(printf 'xpf_screen_drops_by_reason_total{reason="syn-flood"} 1e+06\nxpf_screen_drops_by_reason_total{reason="tear-drop"} 1.5\n' | screen_probe_extract_metric xpf_screen_drops_by_reason_total)"
check_eq "an empty exposition is empty" "" \
	"$(printf '' | screen_probe_extract_metric xpf_screen_drops_total)"

# The decisive check from the issue: the witness moves both its per-reason
# counter and the aggregate. The live probe takes the aggregate subject
# baseline after the witness, so witness-only movement is a flat subject
# delta; one additional aggregate count means the subject was dropped.

PROM_DROPPED='xpf_screen_drops_total 9
xpf_screen_drops_by_reason_total{reason="tear-drop"} 3
xpf_screen_drops_by_reason_total{reason="syn-flood"} 5
'
PROM_PASSED='xpf_screen_drops_total 8
xpf_screen_drops_by_reason_total{reason="tear-drop"} 3
xpf_screen_drops_by_reason_total{reason="syn-flood"} 5
'

_wb="$(printf '%s' "$PROM_BEFORE" | screen_probe_extract_metric xpf_screen_drops_by_reason_total)"
_wa_d="$(printf '%s' "$PROM_DROPPED" | screen_probe_extract_metric xpf_screen_drops_by_reason_total)"
_wa_p="$(printf '%s' "$PROM_PASSED" | screen_probe_extract_metric xpf_screen_drops_by_reason_total)"
_sb="$(printf '%s' "$PROM_BEFORE" | screen_probe_extract_metric xpf_screen_drops_total)"
_sa_d="$(printf '%s' "$PROM_DROPPED" | screen_probe_extract_metric xpf_screen_drops_total)"
_sa_p="$(printf '%s' "$PROM_PASSED" | screen_probe_extract_metric xpf_screen_drops_total)"

check "a witness-only aggregate increment is PASSED" PASSED \
	"$(screen_probe_verdict armed "$_wb" "$_wa_p" 8 8)"
check "a subject increment after the witness is DROPPED" DROPPED \
	"$(screen_probe_verdict armed "$_wb" "$_wa_d" 8 9)"
check "a labeled witness family that vanishes mid-probe is VOID" VOID \
	"$(screen_probe_verdict armed "$_wb" "" "$_sb" "$_sa_d")"

# --- #12911: the process exit contract --------------------------------------
#
# rc0 belongs to DROPPED-with-clean-cleanup alone. A witnessed PASSED — the
# subject reached the screen and was NOT dropped — is the failed finding for
# an instrument whose subject should be screened, and it used to fall
# through to rc0, where an exit-code-only caller reads it as a green DROP
# gate. A leftover profile on the shared cluster is the worst outcome this
# file knows, so cleanup FAIL outranks every verdict, including VOID (whose
# rc2 used to mask it). Anything unrecognised fails closed.

probe_exit_status() {
	screen_probe_exit_status "$@"
	local rc=$?
	printf '%s' "$rc"
}

check_eq "DROPPED with a clean cleanup is rc0" 0 \
	"$(probe_exit_status "DROPPED moved +1" "PASS removed on both nodes")"
check_eq "a witnessed PASSED is rc1, never a green rc0" 1 \
	"$(probe_exit_status "PASSED not dropped" "PASS removed on both nodes")"
check_eq "VOID is rc2" 2 \
	"$(probe_exit_status "VOID witness unreadable" "PASS removed on both nodes")"
check_eq "a leftover profile is rc3" 3 \
	"$(probe_exit_status "DROPPED moved +1" "FAIL still present")"
check_eq "cleanup FAIL outranks VOID instead of being masked by rc2" 3 \
	"$(probe_exit_status "VOID witness unreadable" "FAIL still present")"
check_eq "cleanup FAIL outranks PASSED" 3 \
	"$(probe_exit_status "PASSED not dropped" "FAIL still present")"
check_eq "an unrecognised verdict fails closed at rc4" 4 \
	"$(probe_exit_status "garbage" "PASS clean")"
check_eq "an unrecognised cleanup fails closed at rc4" 4 \
	"$(probe_exit_status "DROPPED moved +1" "garbage")"
check_eq "an empty verdict fails closed at rc4" 4 "$(probe_exit_status "" "PASS clean")"

# --- #12911: the live script's own wiring, pinned by inspection -------------
#
# The live probe needs a cluster, so its two process-level promises are
# pinned statically, in the same file-level-predicate style as the #6936
# marker scan: the probe takes the shared-cluster lock its header claims,
# before any incus work; and its exit status is decided by the tested
# contract above rather than by hand-rolled code that can regress to a
# PASSED rc0 fall-through. Presence, not absence-of-an-idiom: a correct
# script may legitimately use other shapes elsewhere.

LIVE=./screen-probe.sh
live_body="$(cat "$LIVE")"
if grep -Eq '^[[:space:]]*(source|\.)[[:space:]][^#]*cluster-cell\.sh' <<<"$live_body"; then
	printf 'ok   the live probe sources cluster-cell.sh in its preamble\n'
else
	printf 'FAIL the live probe does not source cluster-cell.sh in its preamble — its header promises the shared-cluster lock (#12911)\n'
	fails=$((fails + 1))
fi
lock_line="$(grep -n 'xpf_enter_destructive_cluster_cell' "$LIVE" | head -1 | cut -d: -f1)"
first_incus="$(awk '!/^[[:space:]]*#/ && /incus exec/ { print NR; exit }' "$LIVE")"
if [[ -n "$lock_line" && -n "$first_incus" ]] && (( lock_line < first_incus )); then
	printf 'ok   the live probe takes the lock (line %s) before its first incus work (line %s)\n' "$lock_line" "$first_incus"
else
	printf 'FAIL the live probe must call xpf_enter_destructive_cluster_cell before any incus work (lock line=%s first incus line=%s) (#12911)\n' \
		"${lock_line:-none}" "${first_incus:-none}"
	fails=$((fails + 1))
fi
if grep -q 'screen_probe_exit_status' "$LIVE"; then
	printf 'ok   the live probe maps its exit status through screen_probe_exit_status\n'
else
	printf 'FAIL the live probe does not use screen_probe_exit_status — its rc contract is untested hand-rolled code (#12911)\n'
	fails=$((fails + 1))
fi
if grep -q 'screen_probe_extract_metric' "$LIVE"; then
	printf 'ok   the live probe extracts metrics through screen_probe_extract_metric\n'
else
	printf 'FAIL the live probe does not use screen_probe_extract_metric — a label-blind extractor made every witness sample empty (#12910)\n'
	fails=$((fails + 1))
fi
# --- #13129 (D10-12): count_profile_on must count on the host ----------------
#
# Previously `grep -c $PROFILE` was inside the `cli -c` argument, so cliterm
# treated `-c probe8336` as a literal grep substring. The count was empty for
# clean and leaked configs alike. Test the extracted function from the live
# script against a fake incus executable; host grep must produce a real count.
if [[ -z "${XPF_COUNT_PROFILE_TEST_SOURCE_ONLY:-}" ]]; then
	count_fixture="$(mktemp -d)"
	mkdir -p "$count_fixture/bin"
	cat >"$count_fixture/bin/incus" <<'COUNT_EOF'
#!/usr/bin/env bash
printf '%s\n' "${@: -1}" >>"$COUNT_FIXTURE_CMD_LOG"
if [[ "${COUNT_FIXTURE_ERROR:-0}" == 1 ]]; then
	exit 1
fi
if [[ "${COUNT_FIXTURE_LEAKED:-0}" == 1 ]]; then
	printf 'set security screen ids-option probe8336 ip tear-drop\n'
	printf 'set security zones security-zone lan screen probe8336\n'
fi
COUNT_EOF
	chmod +x "$count_fixture/bin/incus"
	sed -n '/^count_profile_on()/,/^}/p' ./screen-probe.sh >"$count_fixture/fn.sh"
	count_out="$(
		export PATH="$count_fixture/bin:$PATH"
		export PROFILE=probe8336
		export COUNT_FIXTURE_CMD_LOG="$count_fixture/cmd.log"
		source "$count_fixture/fn.sh"
		COUNT_FIXTURE_LEAKED=0 count_profile_on node0
	)"
	check_eq "count_profile_on on a clean node counts 0" 0 "$count_out"
	count_out="$(
		export PATH="$count_fixture/bin:$PATH"
		export PROFILE=probe8336
		export COUNT_FIXTURE_CMD_LOG="$count_fixture/cmd.log"
		source "$count_fixture/fn.sh"
		COUNT_FIXTURE_LEAKED=1 count_profile_on node0
	)"
	check_eq "count_profile_on on a leaked node counts both profile lines" 2 "$count_out"
	count_out="$(
		export PATH="$count_fixture/bin:$PATH"
		export PROFILE=probe8336
		export COUNT_FIXTURE_CMD_LOG="$count_fixture/cmd.log"
		source "$count_fixture/fn.sh"
		COUNT_FIXTURE_ERROR=1 count_profile_on node0 || true
	)"
	check_eq "an unreadable node count stays empty" "" "$count_out"
	check "a counted-clean node pair passes disarm verification" PASS \
		"$(screen_probe_disarm_verdict 0 0)"
	check "a counted-leaked node pair fails disarm verification" FAIL \
		"$(screen_probe_disarm_verdict 2 0)"
	if grep -q 'grep -c' "$count_fixture/cmd.log"; then
		printf 'FAIL count_profile_on still passes grep -c into cli -c\n'
		fails=$((fails + 1))
	else
		printf 'ok   count_profile_on does not pass grep -c into cli -c\n'
	fi
	rm -rf "$count_fixture"
fi

# --- #20258: screen-probe.sh must use deployed /usr/local/sbin/cli -----------
#
# Deployed cluster nodes install /usr/local/sbin/cli (never /usr/local/bin/cli).
# Hardcoding /usr/local/bin/cli caused arm/disarm/count_profile_on to fail on
# every clean cluster deployment and exit 3 ("shared cluster left armed").
if awk '!/^[[:space:]]*#/ && /\/usr\/local\/bin\/cli/' "$LIVE" | grep -q .; then
	printf 'FAIL screen-probe.sh still hardcodes /usr/local/bin/cli (#20258)\n'
	fails=$((fails + 1))
else
	printf 'ok   screen-probe.sh does not hardcode /usr/local/bin/cli (#20258)\n'
fi

if [[ -z "${XPF_SCREEN_PROBE_CLI_TEST_SKIP:-}" ]]; then
	cli_fixture="$(mktemp -d)"
	mkdir -p "$cli_fixture/bin" "$cli_fixture/locks/xpf-cluster-state"
	cat >"$cli_fixture/bin/sleep" <<'SLEEP_EOF'
#!/usr/bin/env bash
exit 0
SLEEP_EOF
	chmod +x "$cli_fixture/bin/sleep"
	cat >"$cli_fixture/bin/incus" <<'INCUS_EOF'
#!/usr/bin/env bash
set -uo pipefail
case "${1:-}" in
	list)
		arg2="${2:-}"
		if [[ "$arg2" == *: ]]; then
			name="${3:-}"
		else
			name="${arg2#*:}"
		fi
		printf '[{"name":"%s","type":"virtual-machine"}]\n' "$name"
		exit 0
		;;
	exec)
		shift
		target="${1:-}"
		shift || true
		[[ "${1:-}" == "--" ]] && shift || true
		cmd="$*"
		if [[ "$cmd" == *"/proc/sys/kernel/random/boot_id"* ]]; then
			printf '00000000-0000-0000-0000-000000000001\n'
			exit 0
		fi
		if [[ "$cmd" == *"apt"* || "$cmd" == *"dpkg"* || "$cmd" == *"systemctl"* || "$cmd" == *"xpf-vm-target"* || "$cmd" == *"xpf-testguard-mark-vm"* || "$cmd" == *"mkdir -p /usr/local/bin /usr/local/sbin /etc/systemd/system"* ]]; then
			exit 0
		fi
		if [[ "${1:-}" == "test" && "${2:-}" == "-x" ]]; then
			path="${3:-}"
			if [[ "$path" == "/usr/local/sbin/cli" && "${FAKE_HAS_SBIN:-1}" == "1" ]]; then
				exit 0
			fi
			if [[ "$path" == "/usr/local/bin/cli" && "${FAKE_HAS_BIN:-0}" == "1" ]]; then
				exit 0
			fi
			exit 1
		fi
		if [[ "${1:-}" == "curl" ]]; then
			step="$(cat "$FAKE_STEP_FILE")"
			case "$step" in
				0)
					printf 'xpf_screen_drops_total 10\nxpf_screen_drops_by_reason_total{reason="tear-drop"} 2\n'
					printf '1' >"$FAKE_STEP_FILE"
					;;
				1)
					printf 'xpf_screen_drops_total 11\nxpf_screen_drops_by_reason_total{reason="tear-drop"} 3\n'
					printf '2' >"$FAKE_STEP_FILE"
					;;
				2)
					printf 'xpf_screen_drops_total 11\nxpf_screen_drops_by_reason_total{reason="tear-drop"} 3\n'
					printf '3' >"$FAKE_STEP_FILE"
					;;
				*)
					printf 'xpf_screen_drops_total 12\nxpf_screen_drops_by_reason_total{reason="tear-drop"} 3\n'
					;;
			esac
			exit 0
		fi
		if [[ "${1:-}" == "/usr/local/sbin/cli" || "${1:-}" == "/usr/local/bin/cli" ]]; then
			cli_path="$1"
			printf 'CLI %s %s\n' "$target" "$cli_path" >>"$FAKE_CLI_LOG"
			if [[ "$cli_path" == "/usr/local/sbin/cli" && "${FAKE_HAS_SBIN:-1}" != "1" ]]; then
				echo "Error: executable file not found in \$PATH" >&2
				exit 127
			fi
			if [[ "$cli_path" == "/usr/local/bin/cli" && "${FAKE_HAS_BIN:-0}" != "1" ]]; then
				echo "Error: executable file not found in \$PATH" >&2
				exit 127
			fi
			if [[ "${2:-}" == "-c" ]]; then
				# Clean config after disarm
				printf 'set system host-name fw\n'
				exit 0
			fi
			cat >/dev/null
			printf 'commit complete\n'
			exit 0
		fi
		exit 0
		;;
	*)
		exit 0
		;;
esac
INCUS_EOF
	chmod +x "$cli_fixture/bin/incus"

	run_probe_fixture() {
		local tag="$1" has_sbin="$2" has_bin="$3"
		shift 3
		local log="$cli_fixture/${tag}.log"
		local step="$cli_fixture/${tag}.step"
		local out="$cli_fixture/${tag}.out"
		: >"$log"
		printf '0' >"$step"
		local rc=0
		env -i \
			PATH="$cli_fixture/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
			HOME="${HOME:-/root}" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$cli_fixture/locks" \
			XPF_CLUSTER_BUILD_PROBE=0 \
			XPF_CLUSTER_APT_QUIET=0 \
			XPF_CLUSTER_LOCK="$cli_fixture/locks/xpf-cluster.lock" \
			XPF_CLUSTER_OWNER="$cli_fixture/locks/xpf-cluster.owner" \
			XPF_CLUSTER_EPOCH="$cli_fixture/locks/xpf-cluster-state/epoch" \
			FAKE_HAS_SBIN="$has_sbin" \
			FAKE_HAS_BIN="$has_bin" \
			FAKE_CLI_LOG="$log" \
			FAKE_STEP_FILE="$step" \
			"$@" \
			bash ./screen-probe.sh "true" "true" >"$out" 2>&1 || rc=$?
		PROBE_RC="$rc"
		PROBE_LOG="$log"
		PROBE_OUT="$out"
	}

	# 1. Clean deployed node (sbin-only): must arm, drop, disarm, exit 0
	run_probe_fixture sbin_only 1 0
	if [[ "$PROBE_RC" == "0" ]] &&
		grep -q '^SCREEN PROBE: DROPPED ' "$PROBE_OUT" &&
		grep -q '^SCREEN PROBE CLEANUP: PASS ' "$PROBE_OUT" &&
		grep -q '/usr/local/sbin/cli' "$PROBE_LOG" &&
		! grep -q '/usr/local/bin/cli' "$PROBE_LOG"; then
		printf 'ok   sbin-only deployment arms, measures DROPPED, and cleans up rc0 (#20258)\n'
	else
		printf 'FAIL sbin-only deployment failed (rc=%s)\nlog:\n%s\nout:\n%s\n' "$PROBE_RC" "$(cat "$PROBE_LOG")" "$(cat "$PROBE_OUT")"
		fails=$((fails + 1))
	fi

	# 2. Both sbin and legacy bin present: must invoke sbin, never legacy bin
	run_probe_fixture both_present 1 1
	if [[ "$PROBE_RC" == "0" ]] &&
		grep -q '/usr/local/sbin/cli' "$PROBE_LOG" &&
		! grep -q '/usr/local/bin/cli' "$PROBE_LOG"; then
		printf 'ok   when legacy /usr/local/bin/cli coexists, screen-probe invokes /usr/local/sbin/cli (#20258)\n'
	else
		printf 'FAIL coexisting bin/cli was invoked or failed (rc=%s)\nlog:\n%s\n' "$PROBE_RC" "$(cat "$PROBE_LOG")"
		fails=$((fails + 1))
	fi

	# 3. Explicit SCREEN_PROBE_CLI_BIN=/usr/local/bin/cli on bin-only layout succeeds
	run_probe_fixture explicit_bin 0 1 SCREEN_PROBE_CLI_BIN=/usr/local/bin/cli
	if [[ "$PROBE_RC" == "0" ]] &&
		grep -q '/usr/local/bin/cli' "$PROBE_LOG"; then
		printf 'ok   explicit SCREEN_PROBE_CLI_BIN=/usr/local/bin/cli works on bin-only layout (#20258)\n'
	else
		printf 'FAIL explicit SCREEN_PROBE_CLI_BIN override failed (rc=%s)\nlog:\n%s\nout:\n%s\n' "$PROBE_RC" "$(cat "$PROBE_LOG")" "$(cat "$PROBE_OUT")"
		fails=$((fails + 1))
	fi

	# 4. Missing CLI binary fails before arming with VOID rc2, NOT false rc3 "left armed"
	run_probe_fixture missing_cli 0 0
	if [[ "$PROBE_RC" == "2" ]] &&
		[[ ! -s "$PROBE_LOG" ]] &&
		grep -qi 'missing\|not executable\|not found' "$PROBE_OUT"; then
		printf 'ok   missing CLI fails before arming with rc2 VOID, not false rc3 left-armed (#20258)\n'
	else
		printf 'FAIL missing CLI did not fail-closed rc2 before arming (rc=%s)\nlog:\n%s\nout:\n%s\n' "$PROBE_RC" "$(cat "$PROBE_LOG")" "$(cat "$PROBE_OUT")"
		fails=$((fails + 1))
	fi

	rm -rf "$cli_fixture"
fi

# --- totality --------------------------------------------------------------
#
# Every verdict call must produce exactly one line beginning with one of the
# three tokens. A silent return is the failure mode that started this issue.
for args in \
	"armed 10 11 100 101" "armed 10 11 100 100" "armed 10 10 100 100" \
	"not-armed 0 0 0 0" "armed x y z w" "armed 10 11 100 x" \
	" 1 2 3 4" "armed 0 0 0 0" "armed 1 2 3" "armed" ""
do
	# shellcheck disable=SC2086
	out="$(screen_probe_verdict $args)"
	lines="$(printf '%s' "$out" | grep -c . || true)"
	if [[ "$lines" != "1" ]]; then
		printf 'FAIL totality: args=[%s] produced %s lines, want exactly 1\n' "$args" "$lines"
		fails=$((fails + 1))
		continue
	fi
	case "$out" in
		VOID\ *|DROPPED\ *|PASSED\ *) ;;
		*) printf 'FAIL totality: args=[%s] produced an unrecognised verdict: %s\n' "$args" "$out"
		   fails=$((fails + 1));;
	esac
done
if (( fails == 0 )); then
	printf 'ok   totality: every input class yields exactly one recognised verdict\n'
fi

if (( fails > 0 )); then
	printf '\n%d check(s) failed\n' "$fails"
	exit 1
fi
printf '\nall screen-probe-lib checks passed\n'
