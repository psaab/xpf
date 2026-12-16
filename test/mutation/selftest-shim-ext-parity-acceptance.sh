#!/usr/bin/env bash
# Hermetic selftest for test/mutation/shim-ext-parity-acceptance.sh's own
# control flow (#18738): the signal handling and the ROWS filter. No cargo, no
# Rust build: a stub `cargo` stands in for the build and test gates, and the
# acceptance script runs from a copy inside a throwaway git checkout that
# holds a copy of the real walker, so the real mutators apply unchanged.
#
# Cells:
#   A  TERM mid-row (the stub hangs inside row 1's test gate): exit 143, the
#      walker is restored byte for byte, GOLD and the temp files are gone, no
#      "RESTORE FAILED", and row 2 never starts.
#   A0 positive control: the SAME probe against the pre-#18738 trap
#      (`trap cleanup EXIT INT TERM`, no exit) must report the resume-after-TERM
#      defect signature (HARNESS ERROR or row 2 running), or cell A could not
#      tell a fixed harness from a broken one. Fails loudly on any `fixture:`
#      rc so a broken fixture rewrite can never pass as "defect detected".
#   A0b meta-control (#18785): prove A0 fails when its own fixture rewrite fails
#      (TERM-without-exit mutant) and when cell A fails without the defect
#      signature.
#   B  ROWS=2: only row 2 (plus row 0 and RESTORED) runs, it scores, and the
#      verdict says the matrix is partial.
#   C  ROWS naming no declared row is refused (exit 2) before anything is
#      touched.
#
# Exit 0 all cells pass, 1 a cell failed, 77 a tool is missing.
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
set -uo pipefail
unset ROWS

for tool in git python3 setsid cmp timeout; do
	command -v "$tool" >/dev/null 2>&1 || { echo "SKIP: $tool not found"; exit 77; }
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_REPO="$(cd "${HERE}/../.." && pwd)"
ACCEPT="${HERE}/shim-ext-parity-acceptance.sh"
REAL_WALK="${SRC_REPO}/userspace-xdp/src/ipv6_ext_walk.rs"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/shimsel.XXXXXX")"
active_pid=""
active_mark=""
cleaned_selftest=0
cleanup_selftest() {
	[ "${cleaned_selftest}" -eq 1 ] && return
	cleaned_selftest=1
	if [ -n "${active_mark}" ] && [ -s "${active_mark}" ]; then
		local pgid
		pgid="$(cat "${active_mark}" 2>/dev/null || true)"
		[ -n "${pgid}" ] && kill -KILL -- "-${pgid}" 2>/dev/null || true
	fi
	if [ -n "${active_pid}" ]; then
		kill -KILL -- "-${active_pid}" 2>/dev/null || true
		kill -KILL "${active_pid}" 2>/dev/null || true
		wait "${active_pid}" 2>/dev/null || true
	fi
	rm -rf "${WORK}"
}
trap cleanup_selftest EXIT
trap 'cleanup_selftest; exit 130' INT
trap 'cleanup_selftest; exit 143' TERM
fails=0
pass() { echo "PASS: $*"; }
failc() { echo "FAIL: $*"; fails=$((fails + 1)); }

# sandbox <name> <trap-variant: fixed|old> [accept-src] -> prints the sandbox repo path
sandbox() {
	local name=$1 variant=$2 src="${3:-${ACCEPT}}" repo="${WORK}/$1"
	local errlog="${WORK}/$1.rewrite.err"
	: >"${errlog}"
	mkdir -p "${repo}/test/mutation" "${repo}/userspace-xdp/src" "${repo}/userspace-dp" "${WORK}/$1.tmp" 2>>"${errlog}" || return 1
	cp "${REAL_WALK}" "${repo}/userspace-xdp/src/ipv6_ext_walk.rs" 2>>"${errlog}" || return 1
	cp "${REAL_WALK}" "${WORK}/$1.pristine" 2>>"${errlog}" || return 1
	if ! python3 - "${src}" "${repo}/test/mutation/shim-ext-parity-acceptance.sh" "${WORK}/$1.lock" "${variant}" <<'PY' 2>>"${errlog}"
import sys
src, dst, lock, variant = sys.argv[1:]
s = open(src).read()
old = 'LOCK="/var/worktrees/.cache/tmpdir/xpf-4555-acceptance.lock"'
assert s.count(old) == 1, "fixture: LOCK line not found exactly once"
s = s.replace(old, 'LOCK="%s"' % lock)
if variant == "old":
    traps = ('trap cleanup EXIT\n'
             'trap \'echo "SIGNAL: INT, walker restored, run stopped" >&2; cleanup; exit 130\' INT\n'
             'trap \'echo "SIGNAL: TERM, walker restored, run stopped" >&2; cleanup; exit 143\' TERM\n')
    assert s.count(traps) == 1, "fixture: fixed trap block not found exactly once"
    s = s.replace(traps, 'trap cleanup EXIT INT TERM\n')
open(dst, "w").write(s)
PY
	then
		return 1
	fi
	git -C "${repo}" init -q 2>>"${errlog}" || return 1
	git -C "${repo}" add -A 2>>"${errlog}" || return 1
	git -C "${repo}" -c user.name=selftest -c user.email=selftest@invalid -c commit.gpgsign=false commit -qm fixture 2>>"${errlog}" || return 1
	mkdir -p "${WORK}/$1.bin" 2>>"${errlog}" || return 1
	cat >"${WORK}/$1.bin/cargo" <<'STUB' 2>>"${errlog}" || return 1
#!/usr/bin/env bash
# Stub cargo: `test --release --bin xpf-userspace-dp (--no-run | <filter>)`.
walk="${STUB_REPO}/userspace-xdp/src/ipv6_ext_walk.rs"
echo "cargo $*" >>"${STUB_LOG}"
case " $* " in
*" --no-run "*) grep -q "this is not rust" "${walk}" && exit 101; exit 0 ;;
esac
filter="${*: -1}"
[ "${filter}" = "tests_shim_ext_parity" ] || exit 0
if cmp -s "${walk}" "${STUB_PRISTINE}"; then g=ok; else g=FAILED; fi
if [ "${g}" = FAILED ] && [ -n "${STUB_HANG_MARK:-}" ]; then
	ps -o pgid= $$ | tr -d ' ' >"${STUB_HANG_MARK}"
	sleep 60
fi
for t in shim_walk_and_userspace_walk_agree_over_a_corpus shim_walk_is_not_more_permissive shim_ipv6_ext_walk_matches_userspace_walker; do
	if [ "${g}" = FAILED ] && [ "${STUB_UNTRACKED_FAIL:-0}" = "1" ]; then
		echo "test afxdp::frame::tests_shim_ext_parity::${t} ... ok"
	else
		echo "test afxdp::frame::tests_shim_ext_parity::${t} ... ${g}"
	fi
done
for t in shim_walk_corpus_negative_control shim_ext_parity_negative_control_unchanged_classifications; do
	if [ "${g}" = FAILED ] && [ "${STUB_CONTROL_FAIL:-0}" = "1" ] && [ "${t}" = "shim_walk_corpus_negative_control" ]; then
		echo "test afxdp::frame::tests_shim_ext_parity::${t} ... FAILED"
	else
		echo "test afxdp::frame::tests_shim_ext_parity::${t} ... ok"
	fi
done
if [ "${g}" = FAILED ] && [ "${STUB_UNTRACKED_FAIL:-0}" = "1" ]; then
	echo "test afxdp::frame::tests_shim_ext_parity::untracked_helper_test ... FAILED"
fi
[ "${g}" = ok ] && exit 0
echo "[l3=0] stub divergence"
exit 101
STUB
	chmod +x "${WORK}/$1.bin/cargo" 2>>"${errlog}" || return 1
	echo "${repo}"
}

# run_term <name> <variant> [accept-src]: start the harness in its own session,
# TERM its process group once the stub hangs inside row 1, and record rc + output.
run_term() {
	local name=$1 variant=$2 src="${3:-${ACCEPT}}" repo
	if ! repo="$(sandbox "${name}" "${variant}" "${src}")"; then
		local detail=""
		if [ -s "${WORK}/${name}.rewrite.err" ]; then
			detail=": $(tail -1 "${WORK}/${name}.rewrite.err")"
			cat "${WORK}/${name}.rewrite.err" >"${WORK}/${name}.out"
		else
			: >"${WORK}/${name}.out"
		fi
		echo "fixture: sandbox rewrite failed${detail}" >"${WORK}/${name}.rc"
		return
	fi
	local mark="${WORK}/${name}.hang"
	(
		unset ROWS
		export PATH="${WORK}/${name}.bin:${PATH}" TMPDIR="${WORK}/${name}.tmp"
		export STUB_REPO="${repo}" STUB_PRISTINE="${WORK}/${name}.pristine" STUB_LOG="${WORK}/${name}.cargo.log" STUB_HANG_MARK="${mark}"
		exec setsid -w bash "${repo}/test/mutation/shim-ext-parity-acceptance.sh"
	) >"${WORK}/${name}.out" 2>&1 &
	local pid=$!
	active_pid="${pid}"
	active_mark="${mark}"
	local i
	for i in $(seq 1 300); do
		[ -s "${mark}" ] && break
		case "$(ps -o stat= -p "${pid}" 2>/dev/null | tr -d ' ')" in
		"" | Z*) break ;;
		esac
		sleep 0.1
	done
	if [ ! -s "${mark}" ]; then
		kill -KILL -- "-${pid}" 2>/dev/null || true
		kill -KILL "${pid}" 2>/dev/null || true
		wait "${pid}" 2>/dev/null || true
		active_pid=""
		active_mark=""
		echo "fixture: the stub never hung inside row 1" >"${WORK}/${name}.rc"
		return
	fi
	kill -TERM -- "-$(cat "${mark}")"
	if timeout 30 tail --pid="${pid}" -f /dev/null; then
		wait "${pid}"; echo $? >"${WORK}/${name}.rc"
	else
		kill -KILL -- "-$(cat "${mark}")" 2>/dev/null || true
		kill -KILL -- "-${pid}" 2>/dev/null || true
		kill -KILL "${pid}" 2>/dev/null || true
		wait "${pid}" 2>/dev/null || true
		echo "hung after TERM" >"${WORK}/${name}.rc"
	fi
	active_pid=""
	active_mark=""
}

# verdict_term <name>: 0 when every cell-A property holds, else prints why.
verdict_term() {
	local name=$1 repo="${WORK}/$1" why=""
	local rc; rc="$(cat "${WORK}/${name}.rc")"
	[ "${rc}" = "143" ] || why+=" exit=${rc} (want 143);"
	cmp -s "${repo}/userspace-xdp/src/ipv6_ext_walk.rs" "${WORK}/${name}.pristine" || why+=" walker NOT restored;"
	ls "${WORK}/${name}.tmp"/ipv6_ext_walk.gold.* >/dev/null 2>&1 && why+=" GOLD left behind;"
	grep -q "RESTORE FAILED" "${WORK}/${name}.out" && why+=" RESTORE FAILED printed;"
	grep -q "HARNESS ERROR" "${WORK}/${name}.out" && why+=" HARNESS ERROR (the run resumed after TERM);"
	grep -qE '^ 2\. ' "${WORK}/${name}.out" && why+=" row 2 ran after TERM;"
	grep -q "SIGNAL: TERM" "${WORK}/${name}.out" || why+=" no SIGNAL: TERM line;"
	[ -z "${why}" ] && return 0
	echo "${why}"
	return 1
}

# verdict_a0 <name>: 0 iff A0's fixture ran cleanly, failed cell A, and showed
# the resume-after-TERM defect signature (HARNESS ERROR or row 2 ran). Fails
# loudly on any `fixture:` rc or missing defect signature (#18785).
verdict_a0() {
	local name=$1 rc why=""
	if [ ! -s "${WORK}/${name}.rc" ]; then
		echo "fixture broken (missing rc)"
		return 1
	fi
	rc="$(cat "${WORK}/${name}.rc")"
	case "${rc}" in
	fixture:*)
		echo "fixture broken (${rc})"
		return 1
		;;
	esac
	if why="$(verdict_term "${name}")"; then
		echo "the pre-#18738 trap (cleanup without exit) passed cell A's checks; cell A cannot detect the defect"
		return 1
	fi
	case "${why}" in
	*"HARNESS ERROR (the run resumed after TERM)"* | *"row 2 ran after TERM"*)
		echo "${why}"
		return 0
		;;
	*)
		echo "cell A failed without the resume-after-TERM defect signature:${why}"
		return 1
		;;
	esac
}

# --- A: TERM mid-row against the fixed harness -------------------------------
run_term termfix fixed
if why="$(verdict_term termfix)"; then
	pass "A  TERM mid-row 1: exit 143, walker restored, GOLD gone, row 2 never started"
else
	failc "A  TERM mid-row 1:${why}"
	sed 's/^/      /' "${WORK}/termfix.out" | tail -12
fi

# --- A0: the same probe must SEE the pre-#18738 trap defect ------------------
run_term termold old
if why="$(verdict_a0 termold)"; then
	pass "A0 positive control: the pre-#18738 trap is caught:${why}"
else
	failc "A0 positive control: ${why}"
	sed 's/^/      /' "${WORK}/termold.out" | tail -12
fi

# --- A0b: A0 must FAIL when its fixture rewrite fails or lacks signature -----
# #18785: under a TERM-without-exit mutant, A0's fixture rewrite asserts out
# ("fixed trap block not found exactly once") and writes no harness copy. A0
# must fail on the `fixture:` rc rather than passing on "stub never hung".
sed "s/; exit 143' TERM/' TERM/" "${ACCEPT}" >"${WORK}/accept-term-no-exit.sh"
if cmp -s "${ACCEPT}" "${WORK}/accept-term-no-exit.sh"; then
	failc "A0b fixture: TERM-without-exit mutant changed nothing"
else
	run_term termbad old "${WORK}/accept-term-no-exit.sh"
	if why="$(verdict_a0 termbad)"; then
		failc "A0b broken fixture rewrite PASSED A0 (should have failed on fixture: rc):${why}"
	elif [[ "${why}" == *"fixture broken (fixture:"* ]] && grep -q "fixed trap block not found exactly once" "${WORK}/termbad.out"; then
		pass "A0b broken fixture rewrite (TERM-without-exit mutant) is rejected by A0: ${why}"
	else
		failc "A0b broken fixture rewrite failed for the wrong reason: ${why}"
		sed 's/^/      /' "${WORK}/termbad.out" | tail -12
	fi
fi

mkdir -p "${WORK}/termnosig/userspace-xdp/src" "${WORK}/termnosig.tmp"
cp "${REAL_WALK}" "${WORK}/termnosig/userspace-xdp/src/ipv6_ext_walk.rs"
cp "${REAL_WALK}" "${WORK}/termnosig.pristine"
echo "1" >"${WORK}/termnosig.rc"
: >"${WORK}/termnosig.out"
if why="$(verdict_a0 termnosig)"; then
	failc "A0b non-signature failure PASSED A0 (should require HARNESS ERROR or row 2):${why}"
elif [[ "${why}" == *"without the resume-after-TERM defect signature"* ]]; then
	pass "A0b cell-A failure without the resume-after-TERM signature is rejected by A0"
else
	failc "A0b non-signature check failed for the wrong reason: ${why}"
fi

# --- B: ROWS=2 runs and scores row 2 only ------------------------------------
if ! repo="$(sandbox rows2 fixed)"; then
	failc "B  ROWS=2: fixture rewrite failed"
	sed 's/^/      /' "${WORK}/rows2.rewrite.err" | tail -12
else
	(
		export PATH="${WORK}/rows2.bin:${PATH}" TMPDIR="${WORK}/rows2.tmp" ROWS=2
		export STUB_REPO="${repo}" STUB_PRISTINE="${WORK}/rows2.pristine" STUB_LOG="${WORK}/rows2.cargo.log"
		timeout 120 bash "${repo}/test/mutation/shim-ext-parity-acceptance.sh"
	) >"${WORK}/rows2.out" 2>&1
	rc=$?
	out="${WORK}/rows2.out"
	why=""
	[ "${rc}" -eq 0 ] || why+=" exit=${rc};"
	grep -q "ROWS=2: running rows 2 of 20" "${out}" || why+=" no ROWS selection line;"
	grep -qE '^ 2\. GENERIC post-advance revalidation DELETED' "${out}" || why+=" row 2 did not run;"
	grep -qE '^ (1|3)\. ' "${out}" && why+=" an unselected row ran;"
	grep -q "rows passed: 2/2" "${out}" || why+=" accounting is not 2/2 (row 2 + RESTORED);"
	grep -q "NOT a full matrix" "${out}" || why+=" the verdict does not say the matrix is partial;"
	cmp -s "${repo}/userspace-xdp/src/ipv6_ext_walk.rs" "${WORK}/rows2.pristine" || why+=" walker not restored;"
	if [ -z "${why}" ]; then
		pass "B  ROWS=2 runs row 2 only, scores 2/2 with RESTORED, and calls itself partial"
	else
		failc "B  ROWS=2:${why}"
		tail -12 "${out}" | sed 's/^/      /'
	fi
fi

# --- C: an undeclared row is refused before anything is touched --------------
if ! repo="$(sandbox rowsbad fixed)"; then
	failc "C  ROWS refusal: fixture rewrite failed"
	sed 's/^/      /' "${WORK}/rowsbad.rewrite.err" | tail -12
else
	for bad in 21 0 3-1 x; do
		# Each refusal is judged on its own: nothing an earlier probe left behind.
		rm -f "${WORK}/rowsbad.cargo.log" "${WORK}/rowsbad.lock"
		(
			export PATH="${WORK}/rowsbad.bin:${PATH}" TMPDIR="${WORK}/rowsbad.tmp" ROWS="${bad}"
			export STUB_REPO="${repo}" STUB_PRISTINE="${WORK}/rowsbad.pristine" STUB_LOG="${WORK}/rowsbad.cargo.log"
			timeout 30 bash "${repo}/test/mutation/shim-ext-parity-acceptance.sh"
		) >"${WORK}/rowsbad.out" 2>&1
		rc=$?
		if [ "${rc}" -eq 2 ] && [ ! -e "${WORK}/rowsbad.cargo.log" ] && [ ! -e "${WORK}/rowsbad.lock" ] &&
			cmp -s "${repo}/userspace-xdp/src/ipv6_ext_walk.rs" "${WORK}/rowsbad.pristine"; then
			pass "C  ROWS=${bad} refused (exit 2) before the lock, the capture or any build"
		else
			failc "C  ROWS=${bad}: exit=${rc}, cargo log $([ -e "${WORK}/rowsbad.cargo.log" ] && echo present || echo absent), lock $([ -e "${WORK}/rowsbad.lock" ] && echo taken || echo untouched)"
		fi
	done
fi

# --- D: (#20514) untracked-test-only failure with all named guards ok fails ---
if ! repo="$(sandbox untracked fixed)"; then
	failc "D  untracked-only failure: fixture rewrite failed"
	sed 's/^/      /' "${WORK}/untracked.rewrite.err" | tail -12
else
	(
		export PATH="${WORK}/untracked.bin:${PATH}" TMPDIR="${WORK}/untracked.tmp" ROWS=2
		export STUB_REPO="${repo}" STUB_PRISTINE="${WORK}/untracked.pristine" STUB_LOG="${WORK}/untracked.cargo.log"
		export STUB_UNTRACKED_FAIL=1
		timeout 120 bash "${repo}/test/mutation/shim-ext-parity-acceptance.sh"
	) >"${WORK}/untracked.out" 2>&1
	rc=$?
	out="${WORK}/untracked.out"
	why=""
	[ "${rc}" -eq 1 ] || why+=" expected exit=1 got=${rc};"
	grep -q "UNATTRIBUTED RED" "${out}" || why+=" missing UNATTRIBUTED RED diagnostic;"
	grep -q "FAIL (unattributed red: all guards ok)" "${out}" || why+=" missing row accounting FAIL (unattributed red);"
	grep -q "PASS (red as required)" "${out}" && why+=" falsely scored PASS (red as required);"
	grep -q "acceptance FAIL" "${out}" || why+=" missing acceptance FAIL banner;"
	if [ -z "${why}" ]; then
		pass "D  untracked-only cargo failure with all 3 named guards ok scores FAIL (unattributed red), never PASS (#20514)"
	else
		failc "D  untracked-only failure:${why}"
		tail -15 "${out}" | sed 's/^/      /'
	fi

	# D0: control-moved remains distinct from unattributed red.
	(
		export PATH="${WORK}/untracked.bin:${PATH}" TMPDIR="${WORK}/untracked.tmp" ROWS=2
		export STUB_REPO="${repo}" STUB_PRISTINE="${WORK}/untracked.pristine" STUB_LOG="${WORK}/untracked.ctrl.log"
		export STUB_CONTROL_FAIL=1
		timeout 120 bash "${repo}/test/mutation/shim-ext-parity-acceptance.sh"
	) >"${WORK}/ctrlfail.out" 2>&1
	rc_ctrl=$?
	if [ "${rc_ctrl}" -eq 1 ] && grep -q "FAIL (control moved)" "${WORK}/ctrlfail.out" &&
		! grep -q "UNATTRIBUTED RED" "${WORK}/ctrlfail.out"; then
		pass "D0 control-moved failure stays distinct from unattributed red (#20514)"
	else
		failc "D0 control-moved failure: exit=${rc_ctrl}"
		tail -12 "${WORK}/ctrlfail.out" | sed 's/^/      /'
	fi
fi

[ "${fails}" -eq 0 ] && { echo "shim-ext-parity acceptance selftest: all cells pass"; exit 0; }
echo "shim-ext-parity acceptance selftest: ${fails} cell(s) failed"
exit 1
