#!/usr/bin/env bash
# Self-test for scripts/harness-census.sh (#8302).
#
# Hermetic: fixture trees under a mktemp -d. No incus, no cluster, no network,
# no build. Runs in well under a second.
#
# WHY THIS EXISTS
#
# harness-census.sh is a gate about gates, and its failure mode is the one
# review cannot see: a census whose matcher is broken reports a CLEAN BOARD.
# Every green run of a broken census looks exactly like every green run of a
# healthy one. Only a mutation can tell them apart, so each defence below is
# asserted twice — once by a fixture that must score UNREACHED, and once by a
# MUTATION of the census that must make that same fixture flip to REACHED. A
# mutation that does not flip its cell is an ESCAPE and fails this self-test:
# it means the fixture was passing for some other reason and the defence it
# claims to cover is untested.
#
# The four false-registration shapes below are not invented. Each is a real
# instance in this tree at the time the census landed:
#
#   1. comment-only        Makefile:524 "Run it after touching test-mouse-latency.sh."
#   2. sibling target name `test-fbf-steering-lib` runs the SELFTEST, not the harness
#   3. lint-only           Makefile:672 `bash -n ./test/incus/newflow-ceiling-harness.sh`
#   4. bare list entry     run-selftests.sh SH_SCRIPTS holds `test/incus/test-fbf-steering.sh`
#                          with no `./`, fed only to `$interp -n`
#
# Plus the two cells that stop the census reporting a clean sweep of an
# inverted world: the EMPTY SWEEP (zero harnesses must FAIL, never pass) and
# the POSITIVE CONTROL (a known-reached harness must classify reached, so a
# matcher broken to reach nothing trips by name).
#
# And the control that fails on CORRECT input: TRANSITIVE reachability must
# actually work (cell G). Without it a matcher that reaches nothing would
# satisfy every UNREACHED cell above and this file would certify it.
set -uo pipefail

unset CENSUS_ROOT CENSUS_MAKEFILE CENSUS_UNREACHED CENSUS_POSITIVE_CONTROL \
	CENSUS_HARNESS_GLOBS CENSUS_SCAN_GLOBS CENSUS_LIBRARIES CENSUS_VERBOSE

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CENSUS="${REPO_ROOT}/scripts/harness-census.sh"

PASS=0
FAIL=0
ok()  { echo "  ok   — $*"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL — $*" >&2; FAIL=$((FAIL + 1)); }

[[ -f "$CENSUS" ]] || { echo "FATAL: census not found at $CENSUS" >&2; exit 1; }

# #16477: the pinned parent does not exist on a clean CI runner (TMPDIR
# unset, no /var/worktrees) — create it, and fail loudly instead of
# running every fixture at "/<name>" and reporting 24 bogus failures.
# A caller-supplied TMPDIR stays the caller's responsibility.
if [[ -z "${TMPDIR:-}" ]]; then mkdir -p /var/worktrees/.cache/tmpdir; fi
WORK="$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/harness-census-selftest.XXXXXX")" \
	|| { echo "FATAL: cannot create work dir under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }
[[ -n "$WORK" && -d "$WORK" ]] \
	|| { echo "FATAL: work dir not created: '$WORK'" >&2; exit 2; }
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

# ── fixture plumbing ──────────────────────────────────────────────────────
# A fixture is a miniature repo: <fx>/Makefile plus <fx>/test/incus/*.sh plus
# an optional <fx>/test/incus/HARNESSES.unreached.

new_fixture() { # new_fixture <name> -> echoes the fixture root
	local fx="$WORK/$1"
	mkdir -p "$fx/test/incus"
	: >"$fx/test/incus/HARNESSES.unreached"
	echo "$fx"
}

add_harness() { # add_harness <fx> <name.sh> [body...]
	local fx=$1 name=$2
	shift 2
	{
		echo '#!/bin/sh'
		printf '%s\n' "$@"
	} >"$fx/test/incus/$name"
	chmod +x "$fx/test/incus/$name"
}

# run_census <fx> [census-script] -> prints output, returns the census rc.
# The positive control is pointed at the fixture's own control harness, and
# the library list is emptied: these fixtures have no libraries, and a census
# that inherited the real tree's named list would fail on stale entries.
run_census() {
	local fx=$1 script=${2:-$CENSUS}
	CENSUS_ROOT="$fx" \
	CENSUS_HARNESS_GLOBS='test/incus/*.sh' \
	CENSUS_SCAN_GLOBS='test/incus/*.sh' \
	CENSUS_LIBRARIES='' \
	CENSUS_POSITIVE_CONTROL='test/incus/ctl.sh' \
		sh "$script" 2>&1
}

# mutant <name> <sed-expr>... -> echoes a path to a MUTATED copy of the census.
mutant() {
	local name=$1
	shift
	local out="$WORK/mutant-$name.sh"
	cp "$CENSUS" "$out"
	local e
	for e in "$@"; do
		sed -i "$e" "$out"
	done
	# A mutation that failed to change the file is a silent no-op that would
	# score as an ESCAPE for the wrong reason.
	if cmp -s "$CENSUS" "$out"; then
		bad "mutation '$name' changed NOTHING (its sed no longer matches the census -- the marker moved)"
	fi
	echo "$out"
}

# assert_unreached <fx> <path> <label>
assert_unreached() {
	local fx=$1 path=$2 label=$3 out rc
	out="$(run_census "$fx")" && rc=0 || rc=$?
	if [[ $rc -ne 0 && "$out" == *"$path"* && "$out" == *"UNREACHED and undeclared"* ]]; then
		ok "$label"
	else
		bad "$label (rc=$rc; census did not report $path as unreached)"
		printf '%s\n' "$out" | sed 's/^/         /' >&2
	fi
}

# assert_mutation_flips <fx> <path> <label> <mutant-path>
# The census under mutation must STOP reporting <path> as unreached. If it
# still reports it, the mutation ESCAPED and the cell above proves nothing.
assert_mutation_flips() {
	local fx=$1 path=$2 label=$3 mut=$4 out rc
	out="$(run_census "$fx" "$mut")" && rc=0 || rc=$?
	if [[ "$out" == *"UNREACHED and undeclared"* && "$out" == *"$path"* ]]; then
		bad "$label — mutation ESCAPED: the mutated census still scores $path unreached, so the cell has no power"
		printf '%s\n' "$out" | sed 's/^/         /' >&2
	else
		ok "$label"
	fi
}

# ── cell A1 — shape 1a: named only in a COMMENT inside a reached harness ──
# The real instance: with-cluster.sh (reached, via cluster-setup.sh) shows
#   #       ./test/incus/apply-cos-config.sh loss:xpf-userspace-fw0 &&
# in its usage comment. That single line is the whole difference between
# apply-cos-config.sh being "reached transitively" and being unreached — and
# the design this census implements got it wrong in exactly that direction
# before the comment strip existed. This cell isolates the comment strip: the
# reference is inside a script body, where the recipe-line filter cannot help.
FX_A1="$(new_fixture comment-in-body)"
add_harness "$FX_A1" ctl.sh 'echo control'
add_harness "$FX_A1" hcomment.sh 'echo gate'
add_harness "$FX_A1" wrapper.sh \
	'# Usage:' \
	'#       ./test/incus/hcomment.sh --flag' \
	'echo wrapper'
cat >"$FX_A1/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
	./test/incus/wrapper.sh
MK
assert_unreached "$FX_A1" "test/incus/hcomment.sh" \
	"shape 1a: a harness named only in a COMMENT inside a reached harness is UNREACHED"

M_COMMENT="$(mutant comment-strip '/census-guard: comment-strip/{n;s/.*/\tcat/;}')"
assert_mutation_flips "$FX_A1" "test/incus/hcomment.sh" \
	"shape 1a mutation: with the comment strip removed the cell flips to reached" "$M_COMMENT"

# ── cell A2 — shape 1b: named only in a full-line Makefile COMMENT ────────
# The real instance: Makefile:524 "Run it after touching test-mouse-latency.sh."
# beside a target that runs the hermetic selftest. Two independent guards stop
# it — a full-line comment is not a recipe line, AND the comment strip removes
# it — so the mutation has to remove BOTH before the cell flips. That is the
# property being asserted: defence in depth here, not a single point.
FX_A2="$(new_fixture comment-in-makefile)"
add_harness "$FX_A2" ctl.sh 'echo control'
add_harness "$FX_A2" test-mouse-latency.sh 'echo gate'
cat >"$FX_A2/Makefile" <<'MK'
control:
	./test/incus/ctl.sh

# Run it after touching ./test/incus/test-mouse-latency.sh
mouse-lib:
	@echo selftest
MK
assert_unreached "$FX_A2" "test/incus/test-mouse-latency.sh" \
	"shape 1b: a harness named only in a full-line Makefile COMMENT is UNREACHED"

M_MKCOMMENT="$(mutant makefile-comment \
	's|/\^\\t/ {   # census-guard: recipe-lines-only|{|' \
	'/census-guard: comment-strip/{n;s/.*/\tcat/;}')"
assert_mutation_flips "$FX_A2" "test/incus/test-mouse-latency.sh" \
	"shape 1b mutation: only with BOTH the recipe-line filter and the comment strip removed does the cell flip" "$M_MKCOMMENT"

# ── cell B — shape 2: matched only via a DIFFERENT TARGET's name ──────────
# The real instance: `make test-fbf-steering-lib` runs the hermetic selftest,
# not test-fbf-steering.sh. A naive census (`grep test-fbf-steering Makefile`)
# scores the harness registered.
FX_B="$(new_fixture sibling-target)"
add_harness "$FX_B" ctl.sh 'echo control'
add_harness "$FX_B" test-fbf-steering.sh 'echo gate'
add_harness "$FX_B" fbf-steering-selftest.sh 'echo selftest'
cat >"$FX_B/Makefile" <<'MK'
.PHONY: control test-fbf-steering-lib

control:
	./test/incus/ctl.sh

test-fbf-steering-lib:
	bash ./test/incus/fbf-steering-selftest.sh
MK
assert_unreached "$FX_B" "test/incus/test-fbf-steering.sh" \
	"shape 2: a harness matched only via a sibling TARGET's name is UNREACHED"

# The naive census this defends against, in two edits: scan every Makefile
# line (not just recipe lines, where a target name can never appear) and match
# the harness STEM anywhere in the caller's text instead of an exact basename.
M_NAIVE="$(mutant naive-stem-grep \
	's|/\^\\t/ {   # census-guard: recipe-lines-only|{|' \
	'/census-guard: invocation-policy/{n;s|.*|\t_b=${1##*/}; _s=${_b%.sh}; printf "%s\\n" "$3" \| grep -qF "$_s"|;}')"
assert_mutation_flips "$FX_B" "test/incus/test-fbf-steering.sh" \
	"shape 2 mutation: the naive stem grep scores the sibling target as registration" "$M_NAIVE"

# ── cell C — shape 3: named only under `bash -n` (lint-reachable) ─────────
FX_C="$(new_fixture lint-only)"
add_harness "$FX_C" ctl.sh 'echo control'
add_harness "$FX_C" lintonly.sh 'echo gate'
cat >"$FX_C/Makefile" <<'MK'
control:
	./test/incus/ctl.sh

lint:
	bash -n ./test/incus/lintonly.sh
MK
assert_unreached "$FX_C" "test/incus/lintonly.sh" \
	"shape 3: a harness named only under 'bash -n' is UNREACHED"

M_LINT="$(mutant lint-drop '/census-guard: lint-drop/{n;s/.*/\tcat/;}')"
assert_mutation_flips "$FX_C" "test/incus/lintonly.sh" \
	"shape 3 mutation: with the lint-line drop removed the cell flips to reached" "$M_LINT"

# ── cell D — shape 4: a BARE relative path in a lint list ─────────────────
# run-selftests.sh's SH_SCRIPTS holds `test/incus/test-fbf-steering.sh` with no
# `./`; every entry is fed to `$interp -n "$s"`, never run. The lint-drop
# cannot see it (the lint call is on a different line, in a loop), so the
# rooted-path rule is the only thing standing between it and a false REACHED.
FX_D="$(new_fixture bare-list)"
add_harness "$FX_D" ctl.sh 'echo control'
add_harness "$FX_D" barelist.sh 'echo gate'
add_harness "$FX_D" linter.sh \
	'SH_SCRIPTS="' \
	'test/incus/barelist.sh' \
	'"' \
	'for s in $SH_SCRIPTS; do sh -n "$s"; done'
cat >"$FX_D/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
	./test/incus/linter.sh
MK
assert_unreached "$FX_D" "test/incus/barelist.sh" \
	"shape 4: a BARE relative path in a lint list is UNREACHED"

M_ROOTED="$(mutant rooted-path '/census-guard: rooted-path/s|if (t !~ /\^\[\.\\/\$~\]/) {|if (0) {|')"
assert_mutation_flips "$FX_D" "test/incus/barelist.sh" \
	"shape 4 mutation: without the rooted-path rule the bare list entry scores reached" "$M_ROOTED"

# ── cell D2 — the other half of shape 4: `sh <bare path>` IS an invocation ─
# The control that keeps the rooted-path rule from over-rejecting. The
# Makefile runs the self-test runner as `sh scripts/run-selftests.sh` with no
# `./`; scoring that a non-invocation would put a WRONG REASON into
# HARNESSES.unreached for anything it reaches. A bare path is a list entry
# only when nothing runs it.
FX_D2="$(new_fixture interp-bare)"
add_harness "$FX_D2" ctl.sh 'echo control'
add_harness "$FX_D2" interp.sh 'echo gate'
cat >"$FX_D2/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
	sh test/incus/interp.sh
MK
out="$(run_census "$FX_D2")" && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then
	ok "shape 4 control: a bare path RUN BY an interpreter (\`sh test/incus/interp.sh\`) is REACHED"
else
	bad "an interpreter-run bare path was scored unreached (rc=$rc) -- the rooted-path rule over-rejects"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# ── cell E — the EMPTY SWEEP must FAIL, never sweep clean ─────────────────
FX_E="$(new_fixture empty)"
cat >"$FX_E/Makefile" <<'MK'
control:
	@echo nothing
MK
out="$(CENSUS_ROOT="$FX_E" CENSUS_HARNESS_GLOBS='test/incus/nosuch-*.sh' \
	CENSUS_SCAN_GLOBS='test/incus/nosuch-*.sh' CENSUS_LIBRARIES='' \
	sh "$CENSUS" 2>&1)" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"ZERO harnesses"* ]]; then
	ok "empty sweep: a census that matches NO harnesses FAILS (it did not prove a clean board)"
else
	bad "empty sweep did not fail (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# ── cell F — the POSITIVE CONTROL trips when the matcher reaches nothing ──
# The scenario: the matcher breaks, someone regenerates HARNESSES.unreached
# from its output, and the census is green over an inverted world -- every
# harness "declared unreached", nothing reported. The control is what makes
# that state loud, so the fixture declares EVERYTHING BUT the control.
FX_F="$(new_fixture positive-control)"
add_harness "$FX_F" ctl.sh 'echo control'
add_harness "$FX_F" other.sh 'echo other'
cat >"$FX_F/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK
echo 'test/incus/other.sh  DIAGNOSTIC: fixture' >"$FX_F/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_F")" && rc=0 || rc=$?
if [[ $rc -eq 0 && "$out" == *"positive control: test/incus/ctl.sh classifies REACHED"* ]]; then
	ok "positive control passes on a healthy census"
else
	bad "positive control did not pass on a healthy fixture (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

M_BLIND="$(mutant blind-matcher '/census-guard: invocation-policy/{n;s|.*|\treturn 1|;}')"
out="$(run_census "$FX_F" "$M_BLIND")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"positive control FAILED"* ]]; then
	ok "positive control mutation: a matcher that reaches NOTHING trips the control by name"
else
	bad "positive control ESCAPED: a blind matcher did not trip it (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# The control may never be declared away.
echo 'test/incus/ctl.sh  GATE: trying to suppress the control' >>"$FX_F/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_F")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"POSITIVE CONTROL and may never be declared unreached"* ]]; then
	ok "the positive control cannot be declared unreached"
else
	bad "declaring the positive control unreached was accepted (rc=$rc)"
fi

# ── cell G — the control that fails on CORRECT input: TRANSITIVITY works ──
# Without this, a matcher broken to reach nothing satisfies every UNREACHED
# cell above and this file certifies it.
FX_G="$(new_fixture transitive)"
add_harness "$FX_G" ctl.sh 'echo control'
add_harness "$FX_G" mid.sh \
	'SCRIPT_DIR=$(dirname "$0")' \
	'"${SCRIPT_DIR}/leaf.sh"'
add_harness "$FX_G" leaf.sh 'echo leaf'
cat >"$FX_G/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
	./test/incus/mid.sh
MK
out="$(run_census "$FX_G")" && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then
	ok "transitivity: a harness invoked by an invoked harness is REACHED (nothing declared)"
else
	bad "transitivity broken: leaf.sh should be reached through mid.sh (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# ── cell H — a mutually-calling cluster with no root stays UNREACHED ──────
# The real instances: cos-simul-load-smoke.sh <-> cos-gate1-small-four-alone.sh,
# and the step1/step2 capture chain. A census that only asked "does anything
# reference it" scores every one of them green. It must also TERMINATE.
FX_H="$(new_fixture cluster)"
add_harness "$FX_H" ctl.sh 'echo control'
add_harness "$FX_H" clusterx.sh 'SCRIPT_DIR=$(dirname "$0")' '"${SCRIPT_DIR}/clustery.sh"'
add_harness "$FX_H" clustery.sh 'SCRIPT_DIR=$(dirname "$0")' '"${SCRIPT_DIR}/clusterx.sh"'
cat >"$FX_H/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK
out="$(timeout 60 sh -c "CENSUS_ROOT='$FX_H' CENSUS_HARNESS_GLOBS='test/incus/*.sh' \
	CENSUS_SCAN_GLOBS='test/incus/*.sh' CENSUS_LIBRARIES='' \
	CENSUS_POSITIVE_CONTROL='test/incus/ctl.sh' sh '$CENSUS'" 2>&1)" && rc=0 || rc=$?
if [[ $rc -eq 124 ]]; then
	bad "a mutually-calling cluster made the closure LOOP (timed out)"
elif [[ $rc -ne 0 && "$out" == *"test/incus/clusterx.sh"* && "$out" == *"test/incus/clustery.sh"* ]]; then
	ok "a cluster that only calls itself is UNREACHED, and the closure terminates"
else
	bad "mutually-calling cluster was not reported unreached (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# ── cell I — a *-selftest.sh does not CONFER reachability ─────────────────
# mouse-elephant-selftest.sh invokes test-mouse-latency.sh against a fake
# iperf3. That exercises the script under mocks; it does not run the gate.
FX_I="$(new_fixture selftest-caller)"
add_harness "$FX_I" ctl.sh 'echo control'
add_harness "$FX_I" gate.sh 'echo gate'
add_harness "$FX_I" mock-selftest.sh 'SCRIPT_DIR=$(dirname "$0")' '"${SCRIPT_DIR}/gate.sh"'
cat >"$FX_I/Makefile" <<'MK'
control:
	./test/incus/ctl.sh

selftest:
	bash ./test/incus/mock-selftest.sh
MK
assert_unreached "$FX_I" "test/incus/gate.sh" \
	"a harness invoked only by a *-selftest.sh (under mocks) is UNREACHED"

# ── cell J — the declared list is a contract, and it only shrinks ─────────
FX_J="$(new_fixture declared)"
add_harness "$FX_J" ctl.sh 'echo control'
add_harness "$FX_J" idle.sh 'echo idle'
cat >"$FX_J/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK

echo 'test/incus/idle.sh' >"$FX_J/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_J")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"declared with NO reason"* ]]; then
	ok "a declaration with no reason is a FAIL (a bare path is a suppression)"
else
	bad "a reasonless declaration was accepted (rc=$rc)"
fi

echo 'test/incus/idle.sh  DIAGNOSTIC: fixture' >"$FX_J/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_J")" && rc=0 || rc=$?
[[ $rc -eq 0 ]] && ok "a declaration with a reason is accepted" \
	|| { bad "a well-formed declaration was rejected (rc=$rc)"; printf '%s\n' "$out" | sed 's/^/         /' >&2; }

echo 'test/incus/gone.sh  GATE: deleted last week' >>"$FX_J/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_J")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"stale declaration"* ]]; then
	ok "a declaration for a path that no longer exists is a FAIL (the list cannot rot)"
else
	bad "a stale declaration was accepted (rc=$rc)"
fi

# ...and the shrink-only rule: a declared harness that BECOMES reached is a FAIL.
cat >"$FX_J/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
	./test/incus/idle.sh
MK
echo 'test/incus/idle.sh  DIAGNOSTIC: fixture' >"$FX_J/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_J")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"IS reached now"* ]]; then
	ok "a declared harness that becomes reached is a FAIL (the list is only allowed to shrink)"
else
	bad "a now-reached declaration was silently kept (rc=$rc)"
fi

# ── cell K — the library exemption is a NAMED LIST, not a wildcard ────────
FX_K="$(new_fixture libraries)"
add_harness "$FX_K" ctl.sh 'echo control'
add_harness "$FX_K" shiny-lib.sh 'shiny_fn() { :; }'
cat >"$FX_K/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK
out="$(CENSUS_ROOT="$FX_K" CENSUS_HARNESS_GLOBS='test/incus/*.sh' \
	CENSUS_SCAN_GLOBS='test/incus/*.sh' CENSUS_LIBRARIES='' \
	CENSUS_POSITIVE_CONTROL='test/incus/ctl.sh' sh "$CENSUS" 2>&1)" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"undeclared library on disk: test/incus/shiny-lib.sh"* ]]; then
	ok "a new *-lib.sh must be DECLARED (a wildcard exemption would let a harness be renamed out of the census)"
else
	bad "an undeclared *-lib.sh was wildcard-exempted (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

out="$(CENSUS_ROOT="$FX_K" CENSUS_HARNESS_GLOBS='test/incus/*.sh' \
	CENSUS_SCAN_GLOBS='test/incus/*.sh' \
	CENSUS_LIBRARIES='test/incus/shiny-lib.sh test/incus/vanished-lib.sh' \
	CENSUS_POSITIVE_CONTROL='test/incus/ctl.sh' sh "$CENSUS" 2>&1)" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"declared library does not exist: test/incus/vanished-lib.sh"* ]]; then
	ok "a declared library that no longer exists is a FAIL (the named list cannot rot either)"
else
	bad "a stale library declaration was accepted (rc=$rc)"
fi

# ── #10716: the #9506 fixture and attestation harness are both reachable ──
#
# The fixture is sourced by the live T12/G2 harness, and both scripts must
# become reachable from its Makefile recipe. This positive control also
# reproduces the pre-fix state: dropping the recipe must make the census fail
# and name both scripts rather than pass with an undeclared pair.
FX_9506="$(new_fixture issue-9506)"
add_harness "$FX_9506" ctl.sh 'echo control'
add_harness "$FX_9506" ipsec-9506-fixture.sh 'echo fixture'
add_harness "$FX_9506" t12-g2-9506.sh \
	'SCRIPT_DIR=$(dirname "$0")' \
	'source "${SCRIPT_DIR}/ipsec-9506-fixture.sh"'
cat >"$FX_9506/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
test-t12-g2-9506:
	./test/incus/t12-g2-9506.sh
MK
out="$(run_census "$FX_9506")" && rc=0 || rc=$?
if [[ $rc -eq 0 && "$out" == *"3 runnable harnesses -- 3 reached, 0 declared unreached"* ]]; then
	ok "#9506 live recipe reaches both T12/G2 and its sourced fixture"
else
	bad "#9506 recipe did not reach both harnesses (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# Fail-on-revert RED cell: the census must reject the pre-fix recipe-less tree.
cat >"$FX_9506/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK
out="$(run_census "$FX_9506")" && rc=0 || rc=$?
if [[ $rc -ne 0 &&
	"$out" == *"UNREACHED and undeclared"* &&
	"$out" == *"test/incus/ipsec-9506-fixture.sh"* &&
	"$out" == *"test/incus/t12-g2-9506.sh"* ]]; then
	ok "#9506 recipe removal reds the census with both missing paths"
else
	bad "#9506 recipe removal did not expose the undeclared pair (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# ── cell M — the CI-invoked census rejects a fresh undeclared harness ────
# Keep the workflow command and the behavior it gates together: this is the
# exact command in test.yml, pointed at an isolated fixture via the census's
# supported environment overrides.
CI_WORKFLOW="${REPO_ROOT}/.github/workflows/test.yml"
# Slice the census job block through the next top-level job so checks are
# scoped to the gated job, not other workflow jobs.
CENSUS_JOB="$(awk 'BEGIN{in_job=0} /^  census:/{in_job=1; print; next} /^  [A-Za-z0-9_.-]+:/{if (in_job) exit} in_job{print}' "$CI_WORKFLOW")"
# Allowlist: the census job must equal this literal byte for byte. Its only
# `if:` values are the exact `${{ !cancelled() }}` on census and self-test
# steps: #18611 makes later checks run after a prior failure, never less.
# A deny-list cannot enumerate every fail-open edit (if:, continue-on-error,
# shell:, needs:, env:, ref:, || true, || :, heredoc decoys), so any
# deviation -- including a renamed job or moved run line -- fails closed.
# The C# WorkflowParser accepted both quoted-scalar and non-LF-break probes;
# the first-job and printable-byte checks below reject those parser-valid
# decoys before they can make the skipped job look like the allowlist.
EXPECTED_CENSUS_JOB="$(cat <<'EXPECTED_CENSUS_JOB_EOF'
  census:
    name: Harness census and self-test
    runs-on: ubuntu-latest
    timeout-minutes: 10
    # #16477: the repo pins scratch to /var/worktrees/.cache/tmpdir
    # (Makefile ?=, #14833), which does not exist on a clean runner. Use the
    # runner's writable /tmp root for Python and bare mktemp consumers instead;
    # the census self-test creates its own fixture subdirectory.
    env:
      TMPDIR: /tmp
    steps:
      # #18645, #19290: full history, so the instruction census can diff against
      # the resolved base (push before / PR base / dispatch base_ref).
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Prepare temporary directory
        run: mkdir -p "$TMPDIR"
      - name: Resolve diff range
        id: range
        if: ${{ !cancelled() }}
        env:
          EVENT_NAME: ${{ github.event_name }}
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          PUSH_BEFORE: ${{ github.event.before }}
          HEAD_SHA: ${{ github.sha }}
          DISPATCH_BASE_REF: ${{ inputs.base_ref }}
        run: bash scripts/ci_resolve_range.sh --github-output
      - name: Census runnable-harness reachability
        if: ${{ !cancelled() }}
        run: sh scripts/harness-census.sh
      - name: Self-test the census
        if: ${{ !cancelled() }}
        run: bash ./test/incus/harness-census-selftest.sh
      # #16465: rust-source reachability -- a deleted test `mod` line
      # orphans a file `cargo check --all-targets` cannot see.
      - name: Rust source census
        if: ${{ !cancelled() }}
        run: |
          python3 scripts/rust-source-census-13961.py --self-test
          python3 scripts/rust-source-census-13961.py userspace-dp/src
      # #16474: the remaining hermetic censuses. These ran only via
      # `make test` / `make selftest`, so skip/ignore drift accumulated
      # between manual runs with no merge-visible signal. Each is a
      # pure file scan (no network, no toolchain beyond python3/sh):
      # a new undeclared t.Skip or #[ignore] reds this job.
      - name: Go skip census
        if: ${{ !cancelled() }}
        run: bash scripts/go-skip-census.sh
      - name: Ignored-cell census
        if: ${{ !cancelled() }}
        run: sh scripts/ignored-cell-census.sh
      - name: Self-test the Go skip census
        if: ${{ !cancelled() }}
        run: bash ./test/incus/go-skip-census-selftest.sh
      - name: Self-test the ignored-cell census
        if: ${{ !cancelled() }}
        run: bash ./test/incus/ignored-cell-census-selftest.sh
      # #18645, #19290: expiry markers and mirrored doc blocks. Hermetic file scans.
      # The instruction census runs in diff-base mode: marker syntax everywhere,
      # an expired date only in files this push/PR touches (so a calendar day
      # cannot red every unrelated push or PR). Its --online --all sweep (closed
      # issues, every date) is the campaign keeper's, not CI's. `!cancelled()`
      # runs each step even when an earlier census step already failed, so one
      # red cannot hide the next (#18611); the job still fails.
      - name: Instruction census (expiry markers)
        if: ${{ !cancelled() }}
        env:
          BASE_SHA: ${{ steps.range.outputs.base_sha }}
        run: python3 scripts/instructions-census.py --base "$BASE_SHA"
      - name: Self-test the instruction census
        if: ${{ !cancelled() }}
        run: bash ./test/incus/instructions-census-selftest.sh
      - name: Mirror census
        if: ${{ !cancelled() }}
        run: python3 scripts/mirror-census.py
      - name: Self-test the mirror census
        if: ${{ !cancelled() }}
        run: bash ./test/incus/mirror-census-selftest.sh
      - name: Self-test the deb version allocator
        if: ${{ !cancelled() }}
        run: bash ./scripts/next-deb-version-selftest.sh
      # #17317 (R4-Q59-02): tracked-artefact size/type admission census and
      # its fixture self-test. Hermetic file/git scan; XPF_REQUIRE_GIT=1 fails
      # closed if checkout metadata is ever missing.
      - name: Tracked artefact census
        if: ${{ !cancelled() }}
        env:
          XPF_REQUIRE_GIT: "1"
        run: sh scripts/tracked-artefact-census.sh
      - name: Self-test the tracked artefact census
        if: ${{ !cancelled() }}
        run: sh scripts/tracked-artefact-census-selftest.sh
EXPECTED_CENSUS_JOB_EOF
)"
# The workflow frame around the census job is pinned too: all seven gate
# checks must pass. The ordered column-0 lines must equal the expected
# four: an explicit `? defaults` key or any extra top-level key changes
# them while a key-name grep misses colon-less explicit keys. The `on:`
# block must match the pinned push-to-master, pull_request, and
# workflow_dispatch triggers (#19290): retargeting the trigger would
# silently stop the check from running on direct pushes to master or PRs. There must be exactly one
# `  census:` line, and every jobs-level line must be a plain two-space
# job key: a copy of the literal inside a block or quoted scalar would
# otherwise satisfy the slice while the real job fails open. Lines must
# also be printable ASCII (GitHub's parser breaks lines at CR, NEL, LS
# and PS too, which could hide a top-level key), and census must be the
# first job (a quote opened in an earlier job body could carry the
# literal while the renamed real job is skipped).
TOP_LEVEL_LINES="$(grep -vE '^([[:space:]]|#|$)' "$CI_WORKFLOW" 2>/dev/null)"
EXPECTED_TOP_LEVEL_LINES="$(cat <<'EXPECTED_TOP_LEVEL_LINES_EOF'
name: CI tests
on:
permissions:
jobs:
EXPECTED_TOP_LEVEL_LINES_EOF
)"
ON_BLOCK="$(awk '/^on:/{p=1; print; next} /^[^[:space:]#]/{p=0} p' "$CI_WORKFLOW" 2>/dev/null)"
EXPECTED_ON_BLOCK="$(cat <<'EXPECTED_ON_BLOCK_EOF'
on:
  push:
    branches:
      - master
  pull_request:
  workflow_dispatch:
    inputs:
      base_ref:
        description: "Diff base git ref (default: HEAD~1)"
        required: false
        default: "HEAD~1"
        type: string
EXPECTED_ON_BLOCK_EOF
)"
CENSUS_JOB_COUNT="$(grep -c '^  census:' "$CI_WORKFLOW" 2>/dev/null || true)"
# Every jobs-level line must be a plain two-space job key; deeper lines are
# job bodies. A re-indented or flow-style jobs map can otherwise hide the
# real census job behind a quoted-scalar copy of the literal. Indent-2
# scalar content still looks like a job key, so census must also come
# first, where no earlier job body can open the quote. GitHub-valid
# styles such as three-space bodies, quoted ids, or flow-style jobs
# fail closed here instead of passing silently.
JOB_KEY_SHAPE="$(awk '
	/^jobs:$/ { in_jobs = 1; first = 1; next }
	!in_jobs { next }
	/^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
	/^    / && !first { next }
	!/^  [A-Za-z_][A-Za-z0-9_-]*:$/ { bad = 1 }
	{ first = 0 }
	END { print ((in_jobs && !bad) ? "ok" : "bad") }' "$CI_WORKFLOW" 2>/dev/null)"
# GitHub's YAML parser also breaks lines at CR, NEL, LS and PS, which grep
# and awk treat as ordinary bytes, so a comment or indented line could hide
# a top-level key. Require printable ASCII on LF-terminated lines.
WORKFLOW_NONPRINT="$(LC_ALL=C grep -c '[^[:print:]]' "$CI_WORKFLOW" 2>/dev/null || true)"
# The census job must be the first job: GitHub's parser does not enforce
# continuation indentation for quoted scalars, so a quote opened in an
# earlier job body could carry the literal while the real job is renamed.
FIRST_JOB_LINE="$(awk '/^jobs:$/ { in_jobs = 1; next } in_jobs && !/^[[:space:]]*(#|$)/ { print; exit }' "$CI_WORKFLOW" 2>/dev/null)"
CENSUS_WIRING_OK=0
if [[ "$CENSUS_JOB" == "$EXPECTED_CENSUS_JOB" &&
	"$TOP_LEVEL_LINES" == "$EXPECTED_TOP_LEVEL_LINES" &&
	"$ON_BLOCK" == "$EXPECTED_ON_BLOCK" &&
	"$CENSUS_JOB_COUNT" -eq 1 &&
	"$JOB_KEY_SHAPE" == ok &&
	"$WORKFLOW_NONPRINT" == 0 &&
	"$FIRST_JOB_LINE" == "  census:" ]]; then
	CENSUS_WIRING_OK=1
fi
if [[ $CENSUS_WIRING_OK -eq 1 ]]; then
	FX_CI="$(new_fixture ci-undeclared)"
	add_harness "$FX_CI" ctl.sh 'echo control'
	add_harness "$FX_CI" fresh-undeclared-harness.sh 'echo gate'
	cat >"$FX_CI/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK
	out="$(cd "$REPO_ROOT" && CENSUS_ROOT="$FX_CI" \
		CENSUS_HARNESS_GLOBS='test/incus/*.sh' \
		CENSUS_SCAN_GLOBS='test/incus/*.sh' CENSUS_LIBRARIES='' \
		CENSUS_POSITIVE_CONTROL='test/incus/ctl.sh' \
		sh scripts/harness-census.sh 2>&1)" && rc=0 || rc=$?
	if [[ $rc -ne 0 &&
		"$out" == *"UNREACHED and undeclared"* &&
		"$out" == *"test/incus/fresh-undeclared-harness.sh"* ]]; then
		ok "the CI-invoked census rejects a fresh undeclared harness"
	else
		bad "the CI-invoked census passed a fresh undeclared harness (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/         /' >&2
	fi
else
	bad "test.yml census wiring differs from the exact allowlist (including || true or || :)"
fi

# ── cell L — the real tree must be GREEN ──────────────────────────────────
# This is what `make harness-census` runs. Kept here so the self-test and the
# gate cannot drift into testing different things.
out="$(CENSUS_VERBOSE=1 sh "$CENSUS" 2>&1)" && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then
	ok "the real tree passes the census ($(printf '%s' "$out" | sed -n 's/^harness census: \(.*\)$/\1/p' | head -1))"
else
	bad "the real tree FAILS the census — a harness was added or a recipe removed"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# #17306: verify the real tree emits the per-token histogram, exempts
# active-fw.sh and v6-na-recovery-lib-12495.sh via LIBRARIES (not runnable
# harnesses), and has zero non-comment LIBRARY lines in HARNESSES.unreached.
if [[ $rc -eq 0 && "$out" == *"harness census: declared tokens -- GATE="* &&
	"$out" == *" DIAGNOSTIC="* && "$out" == *" COMPOSED="* && "$out" == *" LAB-ONLY="* ]]; then
	ok "#17306 real tree census emits per-token histogram"
else
	bad "#17306 real tree census missing per-token histogram (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi
if [[ $rc -eq 0 && "$out" != *"test/incus/active-fw.sh"* && "$out" != *"test/incus/v6-na-recovery-lib-12495.sh"* ]]; then
	ok "#17306 active-fw.sh and v6-na-recovery-lib-12495.sh are in LIBRARIES, not runnable harnesses"
else
	bad "#17306 active-fw.sh or v6-na-recovery-lib-12495.sh still classified as a runnable harness"
fi
lib_rows="$(awk '!/^[[:space:]]*(#|$)/ && $2 ~ /^LIBRARY:?$/ { c++ } END { print c+0 }' "$REPO_ROOT/test/incus/HARNESSES.unreached")"
if [[ "$lib_rows" -eq 0 ]]; then
	ok "#17306 HARNESSES.unreached has zero non-comment LIBRARY rows"
else
	bad "#17306 HARNESSES.unreached still has $lib_rows non-comment LIBRARY row(s)"
fi

# ── #18785: widened default census scope + selftest-*.sh non-transitivity ──
# Runs against the real tree with NO CENSUS_HARNESS_GLOBS override so the
# default glob itself is exercised: every newly-covered directory
# (test/mutation, test/daemon, test/fabricsegment, test/routing) must appear
# in the reached set, removing selftest-shim-ext-parity-acceptance.sh's
# Makefile reach must RED the census naming it, and removing
# shim-ext-parity-acceptance.sh's Makefile reach while keeping its prefix-named
# selftest must ALSO RED the census (a mock selftest never confers transitive
# reachability on a real gate).
if [[ $rc -eq 0 &&
	"$out" == *"test/mutation/shim-ext-parity-acceptance.sh"* &&
	"$out" == *"test/mutation/selftest-shim-ext-parity-acceptance.sh"* &&
	"$out" == *"test/mutation/selftest-bpf-exist-cannot-create_6923.sh"* &&
	"$out" == *"test/daemon/selftest-daemon-kernel_15241.sh"* &&
	"$out" == *"test/daemon/selftest-daemon-probes_15241.sh"* &&
	"$out" == *"test/fabricsegment/selftest-fabricsegment-kernel_18719.sh"* &&
	"$out" == *"test/routing/selftest-routing-kernel_9812.sh"* &&
	"$out" == *"test/routing/selftest-routing-probes_9812.sh"* &&
	"$out" == *"test/routing/selftest-rule-dscp_7796.sh"* &&
	"$out" == *"test/routing/selftest-rule-dscp-probes_7796.sh"* ]]; then
	ok "#18785 default census scope reaches test/mutation, test/daemon, test/fabricsegment, and test/routing harnesses"
else
	bad "#18785 default census scope missed one or more harnesses across test/{mutation,daemon,fabricsegment,routing} (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

MK_NO_SHIM="$WORK/Makefile.no-shim-selftest"
grep -v 'selftest-shim-ext-parity-acceptance\.sh' "$REPO_ROOT/Makefile" >"$MK_NO_SHIM"
if cmp -s "$REPO_ROOT/Makefile" "$MK_NO_SHIM"; then
	bad "#18785 fixture: removing selftest-shim-ext-parity-acceptance.sh changed nothing in Makefile"
else
	out="$(CENSUS_MAKEFILE="$MK_NO_SHIM" sh "$CENSUS" 2>&1)" && rc=0 || rc=$?
	if [[ $rc -ne 0 &&
		"$out" == *"UNREACHED and undeclared"* &&
		"$out" == *"test/mutation/selftest-shim-ext-parity-acceptance.sh"* ]]; then
		ok "#18785 removing selftest-shim-ext-parity-acceptance.sh's Makefile reach reds the default census"
	else
		bad "#18785 removing selftest-shim-ext-parity-acceptance.sh's Makefile reach did not red the census (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/         /' >&2
	fi
fi

MK_NO_ACCEPT="$WORK/Makefile.no-shim-accept"
grep -v '/shim-ext-parity-acceptance\.sh' "$REPO_ROOT/Makefile" >"$MK_NO_ACCEPT"
if cmp -s "$REPO_ROOT/Makefile" "$MK_NO_ACCEPT" || ! grep -q 'selftest-shim-ext-parity-acceptance\.sh' "$MK_NO_ACCEPT"; then
	bad "#18785 fixture: removing /shim-ext-parity-acceptance.sh while keeping selftest-shim-ext-parity-acceptance.sh failed"
else
	out="$(CENSUS_MAKEFILE="$MK_NO_ACCEPT" sh "$CENSUS" 2>&1)" && rc=0 || rc=$?
	if [[ $rc -ne 0 &&
		"$out" == *"UNREACHED and undeclared"* &&
		"$out" == *"test/mutation/shim-ext-parity-acceptance.sh"* &&
		"$out" != *"test/mutation/selftest-shim-ext-parity-acceptance.sh"* ]]; then
		ok "#18785 prefix-named selftest-shim-ext-parity-acceptance.sh does not confer transitive reachability on shim-ext-parity-acceptance.sh"
	else
		bad "#18785 removing shim-ext-parity-acceptance.sh's Makefile reach did not red (or misreported) the census (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/         /' >&2
	fi
fi

# ── cells V1-V3 (#17306) — reason-token vocabulary and histogram ──────────
# Cell V1: LIBRARY token -> FAIL pointing to LIBRARIES, paired with mutation.
FX_V1="$(new_fixture reason-library)"
add_harness "$FX_V1" ctl.sh 'echo control'
add_harness "$FX_V1" helper.sh 'echo helper'
cat >"$FX_V1/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK
echo 'test/incus/helper.sh  LIBRARY: sourced helper' >"$FX_V1/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_V1")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"disallowed reason token 'LIBRARY'"* && "$out" == *"LIBRARIES"* ]]; then
	ok "#17306 cell V1: LIBRARY: token FAILS with a pointer to LIBRARIES"
else
	bad "#17306 cell V1: LIBRARY: token did not fail with LIBRARIES pointer (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

echo 'test/incus/helper.sh  LIBRARY — sourced helper' >"$FX_V1/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_V1")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"disallowed reason token 'LIBRARY'"* && "$out" == *"LIBRARIES"* ]]; then
	ok "#17306 cell V1b: uncolonized LIBRARY token FAILS with a pointer to LIBRARIES"
else
	bad "#17306 cell V1b: uncolonized LIBRARY token did not fail with LIBRARIES pointer (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

M_REASON_LIB="$(mutant reason-token-library '/census-guard: reason-token-library/{n;s/.*/\t\t\t\t:/;}')"
out="$(run_census "$FX_V1" "$M_REASON_LIB")" && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then
	ok "#17306 cell V1 mutation: disabling the LIBRARY guard flips the cell to PASS"
else
	bad "#17306 cell V1 mutation ESCAPED: census still failed (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# Cell V2: unknown leading token -> FAIL, paired with mutation.
FX_V2="$(new_fixture reason-unknown)"
add_harness "$FX_V2" ctl.sh 'echo control'
add_harness "$FX_V2" mystery.sh 'echo mystery'
cat >"$FX_V2/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK
echo 'test/incus/mystery.sh  FREEFORM: not in vocabulary' >"$FX_V2/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_V2")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"unknown reason token 'FREEFORM:'"* ]]; then
	ok "#17306 cell V2: unknown leading token FAILS"
else
	bad "#17306 cell V2: unknown leading token did not fail (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

echo 'test/incus/mystery.sh  DIAGNOSTIC — missing colon' >"$FX_V2/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_V2")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"unknown reason token 'DIAGNOSTIC'"* ]]; then
	ok "#17306 cell V2b: colon-less DIAGNOSTIC token FAILS"
else
	bad "#17306 cell V2b: colon-less DIAGNOSTIC token did not fail (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

M_REASON_UNK="$(mutant reason-token-unknown '/census-guard: reason-token-unknown/{n;s/.*/\t\t\t\t:/;}')"
out="$(run_census "$FX_V2" "$M_REASON_UNK")" && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then
	ok "#17306 cell V2 mutation: disabling the unknown-token guard flips the cell to PASS"
else
	bad "#17306 cell V2 mutation ESCAPED: census still failed (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# Cell V2c: valid colon-terminated token with empty or whitespace-only explanation -> FAIL, not counted in histogram.
printf 'test/incus/mystery.sh  GATE:   \n' >"$FX_V2/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_V2")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"with NO explanation"* && "$out" == *"GATE=0 DIAGNOSTIC=0 COMPOSED=0 LAB-ONLY=0"* ]]; then
	ok "#17306 cell V2c: colon-terminated token with no explanation FAILS and is excluded from histogram"
else
	bad "#17306 cell V2c: token-only row did not fail cleanly (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# Cell V2d: duplicate declaration of the same harness path -> FAIL.
cat >"$FX_V2/test/incus/HARNESSES.unreached" <<'UNR'
test/incus/mystery.sh  GATE: first declaration
test/incus/mystery.sh  GATE: duplicate declaration
UNR
out="$(run_census "$FX_V2")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"declared more than once"* ]]; then
	ok "#17306 cell V2d: duplicate declaration of the same harness path FAILS"
else
	bad "#17306 cell V2d: duplicate declaration was accepted (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# Cell V3: valid {GATE:, DIAGNOSTIC:, COMPOSED:, LAB-ONLY:} + histogram + control + mutation.
FX_V3="$(new_fixture reason-histogram)"
add_harness "$FX_V3" ctl.sh 'echo control'
add_harness "$FX_V3" g.sh 'echo g'
add_harness "$FX_V3" d.sh 'echo d'
add_harness "$FX_V3" c.sh 'echo c'
add_harness "$FX_V3" l.sh 'echo l'
cat >"$FX_V3/Makefile" <<'MK'
control:
	./test/incus/ctl.sh
MK
cat >"$FX_V3/test/incus/HARNESSES.unreached" <<'UNR'
test/incus/g.sh  GATE: needs recipe
test/incus/d.sh  DIAGNOSTIC: operator probe
test/incus/c.sh  COMPOSED: called by another unreached harness
test/incus/l.sh  LAB-ONLY: live-cluster leg with -lib analysis target
UNR
out="$(run_census "$FX_V3")" && rc=0 || rc=$?
if [[ $rc -eq 0 && "$out" == *"harness census: declared tokens -- GATE=1 DIAGNOSTIC=1 COMPOSED=1 LAB-ONLY=1"* ]]; then
	ok "#17306 cell V3: valid vocabulary incl. LAB-ONLY passes and prints exact histogram"
else
	bad "#17306 cell V3: valid vocabulary / histogram check failed (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# Paired mutation on LAB-ONLY: removing LAB-ONLY: from the allowlist must red FX_V3.
M_NO_LABONLY="$(mutant reason-token-no-labonly '/census-guard: reason-token-allow/s/ | LAB-ONLY://')"
out="$(run_census "$FX_V3" "$M_NO_LABONLY")" && rc=0 || rc=$?
if [[ $rc -ne 0 && "$out" == *"unknown reason token 'LAB-ONLY:'"* ]]; then
	ok "#17306 cell V3 mutation: removing LAB-ONLY: from allowlist flips the cell to FAIL"
else
	bad "#17306 cell V3 mutation ESCAPED: removing LAB-ONLY: did not fail (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# Paired control on histogram: changing l.sh from LAB-ONLY: to GATE: updates counts live.
sed -i 's/LAB-ONLY:/GATE:/' "$FX_V3/test/incus/HARNESSES.unreached"
out="$(run_census "$FX_V3")" && rc=0 || rc=$?
if [[ $rc -eq 0 && "$out" == *"harness census: declared tokens -- GATE=2 DIAGNOSTIC=1 COMPOSED=1 LAB-ONLY=0"* ]]; then
	ok "#17306 cell V3 control: histogram tracks live row changes (GATE=2, LAB-ONLY=0)"
else
	bad "#17306 cell V3 control: histogram did not reflect row change (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/         /' >&2
fi

# ── #9006: the UNTRACKED branch, asserted in BOTH directions ──────────────
#
# The census scans the working tree, so an uncommitted harness fails it for one
# checkout only -- under a message asserting "a harness was added or a recipe
# removed", which points at recent commits, and offering a remedy (declare it
# in HARNESSES.unreached) that trips the separate stale-declaration FAIL. Two
# cells, because one direction alone does not bound it: the untracked case must
# produce the UNTRACKED text and NOT the generic text, and the tracked case
# must produce the generic text and NOT the UNTRACKED text. A branch that fired
# for both would look correct against either cell alone.
#
# GIT-GATED, NOT GIT-DEPENDENT. This file's contract is hermetic, and a hard
# git dependency is exactly what broke it once before (a `mktemp` added to the
# census died in the restricted-PATH leg). With no git these cells SKIP and the
# suite is unchanged; the census itself already falls back to the generic text
# in that case, which the existing cells cover.
if command -v git >/dev/null 2>&1; then
	FX_UT="$(new_fixture untracked-harness)"
	printf '#!/bin/sh\necho probe\n' >"$FX_UT/test/incus/scratch-probe.sh"
	chmod +x "$FX_UT/test/incus/scratch-probe.sh"
	(
		cd "$FX_UT" || exit 1
		git init -q . >/dev/null 2>&1
		git config user.email selftest@example.invalid
		git config user.name selftest
		git add -A ':!test/incus/scratch-probe.sh' >/dev/null 2>&1
		git commit -qm fixture >/dev/null 2>&1
	)

	out="$(run_census "$FX_UT")" && rc=0 || rc=$?
	if [[ $rc -ne 0 && "$out" == *"UNTRACKED harness"* && "$out" != *"UNREACHED and undeclared"* ]]; then
		ok "an UNTRACKED harness reports the untracked remedy, not the commit-hunting one"
	else
		bad "the untracked case did not take the #9006 branch (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/         /' >&2
	fi

	# The OTHER direction. Same file, now committed: it must fall back to the
	# generic text. Without this the branch could fire for every undeclared
	# harness and the cell above would still pass.
	( cd "$FX_UT" && git add -A >/dev/null 2>&1 && git commit -qm track >/dev/null 2>&1 )
	out="$(run_census "$FX_UT")" && rc=0 || rc=$?
	if [[ $rc -ne 0 && "$out" == *"UNREACHED and undeclared"* && "$out" != *"UNTRACKED harness"* ]]; then
		ok "a TRACKED undeclared harness still reports the original remedy"
	else
		bad "the tracked case took the wrong branch (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/         /' >&2
	fi
else
	echo "  skip — #9006 untracked-branch cells (git not on PATH; census falls back)"
fi

# ── summary ───────────────────────────────────────────────────────────────
echo ""
echo "harness-census-selftest: passed=$PASS failed=$FAIL"
[[ $FAIL -eq 0 ]] || exit 1
exit 0
