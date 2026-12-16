#!/bin/sh
# Single entry point for the day-0 / image / dist / deploy self-tests
# (fable-165 H-19).
#
# These self-tests (grow-root stamp discipline, bake sign-ordering, the
# signed-distribution roundtrip, and the xpf-deploy pure-function + mixed-base
# HA gate coverage) all pass but were wired into NOTHING: `make test` runs only
# the Go + Rust suites (#4006), and the self-tests were reachable only by hand.
# A regression re-introducing sign-before-validate (#4017) or breaking the
# grow-root stamp discipline (#2047) merged green.
#
# This runner DISCOVERS and runs every registered self-test with one command
# (`make selftest`). It needs no live Incus cluster or network, but it is not
# hermetic or a few-second gate: image/distribution legs use host tools such as
# minisign, GPG, and libguestfs. The 60-check signed-qcow roundtrip took about
# 51 seconds on the maintainer host; the full aggregate can take longer.
# Missing tools produce a named SKIP (including how many distribution checks
# were skipped), not a false PASS. The #6923 BPF probe uses `sudo -n` when
# passwordless sudo exists, and SKIPs otherwise.
#
# Scope: all registered self-tests except the Incus/QEMU image boot matrix
# (scripts/image/validate.py) and loss-cluster smokes, which need a hypervisor
# and have their own entry points.
set -u

# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1007
ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)
PATH="$ROOT/test/support/host-bin-shims:$PATH"
export PATH
cd "$ROOT" || { echo "FATAL: cannot cd to repo root $ROOT" >&2; exit 1; }
# Scratch pin (#14833): defaults only — an explicit caller env wins.
# Children (python tempfile, shell mktemp, go test) inherit these, so
# no leg can fall back to /tmp, /dev/shm, or /var/tmp by default.
# #16494 + #19552: GOTMPDIR defaults to the short /wtgt root (5 chars), not
# /var/worktrees/.cache/go-tmp (28): Go test TempDir paths under a long root
# exceed the 107-octet AF_UNIX sun_path limit. Because Go 1.24.9 (go.mod)
# roots t.TempDir() in TMPDIR (ignoring GOTMPDIR) while Go >=1.26 reads
# GOTMPDIR, run_shell/run_bash below also pass TMPDIR="$GOTMPDIR" to Go-test
# legs when $GOTMPDIR is a writable directory (leaving non-Go legs and
# scratch-pinning-selftest.sh on the caller/default TMPDIR). See Makefile.
TMPDIR="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
GOCACHE="${GOCACHE:-/var/worktrees/.cache/go-build}"
GOTMPDIR="${GOTMPDIR:-/wtgt}"
if [ -z "${CARGO_TARGET_DIR:-}" ]; then
	_ctd_id=$(sh "$ROOT/userspace-dp/build_support/dp-target-dir-id.sh" "$ROOT") || {
		echo "FATAL: cannot compute per-worktree CARGO_TARGET_DIR ID (#19427)" >&2
		exit 1
	}
	[ -n "$_ctd_id" ] || {
		echo "FATAL: empty per-worktree CARGO_TARGET_DIR ID (#19427)" >&2
		exit 1
	}
	CARGO_TARGET_DIR="/var/worktrees/.cache/wt-cargo/$_ctd_id"
fi
export TMPDIR GOCACHE GOTMPDIR CARGO_TARGET_DIR
mkdir -p "$TMPDIR" "$GOCACHE" "$GOTMPDIR" "$CARGO_TARGET_DIR"
RESIDUE_DIR=$(mktemp -d "$TMPDIR/run-selftests-residue.XXXXXX")
"$HERE/host-residue-snapshot.sh" "$RESIDUE_DIR/before.txt"
report_residue() {
	rc=$?
	trap - EXIT
	"$HERE/host-residue-snapshot.sh" "$RESIDUE_DIR/after.txt"
	if ! cmp -s "$RESIDUE_DIR/before.txt" "$RESIDUE_DIR/after.txt"; then
		echo "HOST RESIDUE DIFFERENCE (report-only; no cleanup performed):"
		diff -u "$RESIDUE_DIR/before.txt" "$RESIDUE_DIR/after.txt" || true
	fi
	rm -rf "$RESIDUE_DIR"
	exit "$rc"
}
trap report_residue EXIT

PASS=0
FAIL=0
SKIP=0
FAILED_LEGS=""

hdr()  { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
passl() { echo "  PASS: $*"; PASS=$((PASS + 1)); }
skipl() { echo "  SKIP: $*"; SKIP=$((SKIP + 1)); }
faill() { echo "  FAIL: $*" >&2; FAIL=$((FAIL + 1)); FAILED_LEGS="$FAILED_LEGS $1"; }

# run_shell <script> [args...] — run a shell self-test. Exit 0 = PASS,
# exit 77 = SKIP (a leg self-reported a missing tool), anything else = FAIL.
# run_bash: like run_shell, but invokes the script with bash.
#
# run_shell forces `sh` regardless of the script's shebang, which is correct
# for the POSIX self-tests it was written for. A self-test that legitimately
# needs bash (arrays, [[ ]], <<< herestrings, ${var//pat/}) fails under dash
# with "Bad substitution" — a syntax error, not a real result. Rather than
# rewrite a bash library into POSIX so its own test can run, run it with the
# interpreter it is written for, and SKIP rather than fail when bash is absent.
# #19552: Go-test legs run under TMPDIR="$GOTMPDIR" when $GOTMPDIR is writable
# so Go 1.24.9 t.TempDir() honors the short /wtgt root even when make selftest
# is invoked with a long default TMPDIR. Non-Go legs and scratch-pinning-selftest
# keep the caller/default TMPDIR.
leg_tmpdir() {
	case "$1" in
	scripts/go-test-json-selftest.sh | \
	scripts/test-git-leg.sh | \
	test/routing/selftest-rule-dscp_7796.sh | \
	test/routing/selftest-routing-kernel_9812.sh | \
	test/daemon/selftest-daemon-kernel_15241.sh | \
	test/fabricsegment/selftest-fabricsegment-kernel_18719.sh | \
	test/nftables/selftest-nftables-kernel_18745.sh)
		if [ -d "$GOTMPDIR" ] && [ -w "$GOTMPDIR" ]; then
			printf '%s' "$GOTMPDIR"
			return
		fi
		;;
	esac
	printf '%s' "$TMPDIR"
}

run_bash() {
	script=$1
	shift
	if [ ! -f "$script" ]; then
		faill "$script (not present -- a registered leg that is gone)"
		return
	fi
	if ! command -v bash >/dev/null 2>&1; then
		skipl "$script (bash not installed)"
		return
	fi
	leg_tmp=$(leg_tmpdir "$script")
	out=$(TMPDIR="$leg_tmp" bash "$script" "$@" 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		passl "$script"
	elif [ "$rc" -eq 77 ]; then
		reason=$(printf '%s\n' "$out" | grep -m1 '^SKIP:' || printf '%s\n' "$out" | grep -m1 -i skip || echo 'tool unavailable')
		skipl "$script ($reason)"
	else
		faill "$script"
		echo "$out" | sed 's/^/      /'
	fi
}

run_shell() {
	script=$1
	shift
	if [ ! -f "$script" ]; then
		faill "$script (not present -- a registered leg that is gone)"
		return
	fi
	leg_tmp=$(leg_tmpdir "$script")
	out=$(TMPDIR="$leg_tmp" sh "$script" "$@" 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		passl "$script"
	elif [ "$rc" -eq 77 ]; then
		reason=$(printf '%s\n' "$out" | grep -m1 '^SKIP:' || printf '%s\n' "$out" | grep -m1 -i skip || echo 'tool unavailable')
		skipl "$script ($reason)"
	else
		faill "$script"
		echo "$out" | sed 's/^/      /'
	fi
}

# run_py <test_file.py> — run a python unittest file directly (each has a
# `unittest.main()` __main__ and resolves its target import relative to its own
# path, so cwd is irrelevant). A file with only skipped tests is a SKIP, not a
# PASS, even though unittest exits 0.
run_py() {
	script=$1
	if [ ! -f "$script" ]; then
		faill "$script (not present -- a registered leg that is gone)"
		return
	fi
	out=$(python3 "$script" 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		# Compare the number of tests run with unittest's skipped count. A
		# zero exit status is not a measured PASS when every test skipped.
		ran=$(printf '%s\n' "$out" | sed -n 's/^Ran \([0-9][0-9]*\) test.*/\1/p' | head -1)
		nskip=$(printf '%s\n' "$out" | sed -n 's/.*skipped=\([0-9][0-9]*\).*/\1/p' | head -1)
		if [ -n "$ran" ] && [ -n "$nskip" ] && [ "$ran" -gt 0 ] && [ "$ran" -eq "$nskip" ]; then
			skipl "$script (all $nskip tests skipped)"
		elif [ -n "$nskip" ] && [ "$nskip" -gt 0 ]; then
			passl "$script (skipped=$nskip)"
		else
			passl "$script"
		fi
	else
		faill "$script"
		echo "$out" | sed 's/^/      /'
	fi
}
# run_incus_py <test/incus/*_test.py> — run one test/incus file through
# `unittest discover` (see the §3b note for why discovery instead of direct
# execution). A file with only skipped tests is a SKIP, not a PASS, even
# though unittest exits 0 (mirror of run_py's #10750 classification).
run_incus_py() {
	script=$1
	if [ ! -f "$script" ]; then
		faill "$script (not present -- a registered leg that is gone)"
		return
	fi
	out=$(python3 -m unittest discover -s test/incus -p "$(basename "$script")" 2>&1)
	rc=$?
	ran=$(printf '%s\n' "$out" | sed -n 's/^Ran \([0-9][0-9]*\) test.*/\1/p' | head -1)
	nskip=$(printf '%s\n' "$out" | sed -n 's/.*skipped=\([0-9][0-9]*\).*/\1/p' | head -1)
	if [ "$rc" -eq 5 ]; then
		# unittest's "NO TESTS RAN". A registered file that executes
		# nothing is indistinguishable from a passing one by every
		# signal except this exit code, so it must be a FAIL and not
		# a pass or a skip.
		faill "$script (NO TESTS RAN -- registered but measures nothing)"
	elif [ "$rc" -eq 0 ]; then
		# Compare the number of tests run with unittest's skipped count. A
		# zero exit status is not a measured PASS when every test skipped.
		if [ -n "$ran" ] && [ -n "$nskip" ] && [ "$ran" -gt 0 ] && [ "$ran" -eq "$nskip" ]; then
			skipl "$script (all $nskip tests skipped)"
		elif [ -n "$nskip" ] && [ "$nskip" -gt 0 ]; then
			passl "$script (${ran:-?} tests, skipped=$nskip)"
		else
			passl "$script (${ran:-?} tests)"
		fi
	else
		faill "$script"
		printf '%s\n' "$out" | sed 's/^/      /'
	fi
}


# ── 1. shell-syntax lint (<interp> -n) over the image/dist/day-0 scripts ──
# The interpreter is chosen from each script's shebang: xpf-day0-config is
# bash (uses arrays), the rest are POSIX sh — linting a bash script with dash
# would false-fail on array syntax.
hdr "shell syntax (parse check)"
SH_SCRIPTS="
scripts/image/xpf-boot-fence
scripts/image/xpf-day0-config
scripts/image/xpf-grow-root
scripts/image/xpf-uefi-slots
scripts/image/xpf-kernel-promote
scripts/image/incus-agent-setup
scripts/image/grub.d/09_xpf
scripts/image/test-grow-root.sh
scripts/dist/selftest.sh
scripts/dist/install.sh
scripts/dist/build-apt-repo.sh
userspace-dp/build_support/dp-toolchain.sh
userspace-dp/build_support/dp-cargo.sh
userspace-dp/build_support/dp-target-dir-id.sh
userspace-dp/build_support/dp-source-stamp.sh
userspace-dp/build_support/build-helper.sh
scripts/deb-cargo-isolation-selftest.sh
scripts/run-selftests.sh
scripts/mutate-lib.sh
scripts/mutate.sh
scripts/mutate-selftest.sh
scripts/docs/check-upgrade-docs.sh
scripts/docs/check-upgrade-docs-selftest.sh
test/incus/fbf-steering-lib.sh
test/incus/fbf-steering-selftest.sh
test/incus/fbf-steering-harness-selftest.sh
test/incus/test-fbf-steering.sh
test/incus/newflow-ceiling-lib.sh
test/incus/newflow-ceiling-selftest.sh
test/incus/newflow-ceiling-harness.sh
test/incus/stress-failover-lib.sh
test/incus/test-stress-failover.sh
test/incus/stress-failover-selftest.sh
test/incus/restart-connectivity-lib.sh
test/incus/test-restart-connectivity.sh
test/incus/restart-connectivity-selftest.sh
test/incus/member-shim-loss-lib.sh
test/incus/member-shim-loss-failover.sh
test/incus/member-shim-loss-selftest.sh
test/incus/mouse-elephant-lib.sh
test/incus/mouse-elephant-selftest.sh
scripts/harness-census.sh
test/incus/harness-census-selftest.sh
test/incus/harness-result.sh
test/incus/harness-result-selftest.sh
test/incus/harness-ledger-mutation-selftest.sh
scripts/ignored-cell-census.sh
test/incus/ignored-cell-census-selftest.sh
scripts/go-skip-census.sh
test/incus/go-skip-census-selftest.sh
scripts/go-buildtag-census.sh
test/incus/go-buildtag-census-selftest.sh
scripts/selftest-census.sh
test/incus/selftest-census-selftest.sh
scripts/miri-census.sh
scripts/miri-leg.sh
scripts/debug-leg-census-selftest.sh
test/incus/miri-census-selftest.sh
scripts/ci_resolve_range.sh
scripts/close_keyword_lint_ci.sh
scripts/proto_regen_check.sh
scripts/proto-regen-check-selftest.sh
scripts/ci_tooling_check.sh
scripts/ci-tooling-check-selftest.sh
scripts/git-hooks/commit-msg
scripts/git-hooks/pre-push
scripts/git-hooks/install.sh
test/incus/ha-smoke-iperf-lib.sh
test/incus/rg-move-soak.sh
test/incus/instructions-census-selftest.sh
test/incus/mirror-census-selftest.sh
scripts/next-deb-version.sh
scripts/next-deb-version-selftest.sh
scripts/tracked-artefact-census.sh
scripts/tracked-artefact-census-selftest.sh
test/incus/test-wire-properties.sh
test/incus/test-wire-properties-selftest.sh
test/incus/cc-rollback-functional-selftest.sh
test/incus/ipsec-content-change-10878-selftest.sh
test/incus/t12-g2-9506-helpers.sh
test/incus/test-ha-crash.sh
test/incus/test-ha-crash-selftest.sh
test/incus/setup-deploy-selftest.sh
test/incus/cluster-deploy-ha-selftest.sh
test/incus/ha-smoke-iperf-selftest.sh
test/incus/test-failover-oracles-selftest.sh
test/xsk-repro/selftest-probe-filter_6898.sh
test/xsk-repro/selftest-veth-netns_19574.sh
debian/xpf.apt-binary-floor-check
test/debian/binary-floor-downgrade-test.sh
test/debian/boot-fence-staged-upgrade-test.sh
"
shn_err="${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-selftest-shn.$$"
for s in $SH_SCRIPTS; do
	[ -f "$s" ] || continue
	case $(head -1 "$s") in
	*bash*) interp="bash" ;;
	*) interp="sh" ;;
	esac
	if ! command -v "$interp" >/dev/null 2>&1; then
		skipl "$interp -n $s ($interp not installed)"
		continue
	fi
	if "$interp" -n "$s" 2>"$shn_err"; then
		passl "$interp -n $s"
	else
		faill "$interp -n $s"
		sed 's/^/      /' "$shn_err"
	fi
done
rm -f "$shn_err"

# ── 2. optional shellcheck lint (SKIP if not installed) ──
hdr "shellcheck (optional)"
if command -v shellcheck >/dev/null 2>&1; then
	for s in $SH_SCRIPTS; do
		[ -f "$s" ] || continue
		if out=$(shellcheck -S warning "$s" 2>&1); then
			passl "shellcheck $s"
		else
			faill "shellcheck $s"
			echo "$out" | sed 's/^/      /'
		fi
	done
else
	skipl "shellcheck not installed (apt-get install shellcheck)"
fi

# ── 3. python unittest self-tests (image / deploy / scripts root / lib) ──
# (#15241 A58-05): scripts/*_test.py is the suffix convention one level
# down from scripts/test_*.py; without it
# scripts/userspace_ha_validation_matrix_test.py ran in no gate.
hdr "python self-tests"
for t in scripts/image/test_*.py scripts/dist/test_*.py scripts/deploy/test_*.py scripts/test_*.py scripts/*_test.py scripts/lib/test_*.py; do
	[ -f "$t" ] || continue
	run_py "$t"
done

# ── 3b. python unittest self-tests under test/incus/ (#8278) ──
#
# These were reached by NO target. Section 3 above globs the PREFIX
# convention (test_*.py) in four scripts/ directories; test/incus/ uses
# the SUFFIX convention (*_test.py) and was not in the directory list at
# all -- so even test_mouse_latency_shell_test.py, which satisfies both
# conventions, went unrun. 22 files, 377 cases. That is #7296 repeating
# in the other half: it added a census so an eighth SHELL self-test could
# not accumulate unreached, and that census globs *-selftest.sh only.
#
# Run through `unittest discover` rather than executed directly: two of
# these are pytest-style modules collected by a load_tests shim
# (test/incus/unittest_shim.py, #8136), and a runner that executes a
# file whose collector is installed later measures nothing while
# reporting success. harness_discovery_test.py now asserts the two ways
# agree, so this runner may use either -- discovery is chosen because it
# does not depend on a file having a __main__ block at all.
#
# The file list is a GLOB, not a hand-maintained list, so a 23rd file
# cannot accumulate unreached the way the first 22 did. The census below
# guards the remaining failure: a glob that matches nothing would sweep
# an empty set and report a clean pass.
hdr "test/incus python self-tests"
incus_py_ran=0
incus_py_seen=""
if command -v python3 >/dev/null 2>&1; then
	for t in test/incus/*_test.py test/incus/test_*.py; do
		[ -f "$t" ] || continue
		# test_mouse_latency_shell_test.py matches both globs.
		case " $incus_py_seen " in
		*" $t "*) continue ;;
		esac
		incus_py_seen="$incus_py_seen $t"
		incus_py_ran=$((incus_py_ran + 1))
		run_incus_py "$t"
	done
else
	skipl "test/incus python self-tests (python3 not installed)"
fi

incus_py_on_disk=$(ls test/incus/*_test.py test/incus/test_*.py 2>/dev/null | sort -u | wc -l)
if [ "$incus_py_ran" -eq 0 ] && [ "$incus_py_on_disk" -gt 0 ]; then
	faill "test/incus python census (ran 0 of $incus_py_on_disk files -- the glob matched nothing)"
elif [ "$incus_py_ran" -ne "$incus_py_on_disk" ]; then
	faill "test/incus python census (ran $incus_py_ran of $incus_py_on_disk files on disk)"
else
	passl "test/incus python census ($incus_py_ran files, all invoked)"
fi

# ── 4. shell self-tests ──
hdr "shell self-tests"
run_shell scripts/image/test-grow-root.sh
run_shell scripts/dist/selftest.sh
# #10747: image day-0 state and Debian maintainer-script regressions. These
# hermetic shell tests were on disk but absent from the runner and census.
run_bash test/image/day0-configdb-guard-test.sh
run_shell test/debian/postinst-test.sh
run_shell test/debian/postrm-test.sh
run_shell test/debian/preinst-besteffort-test.sh
run_shell test/debian/preinst-migrate-test.sh
run_shell test/debian/preinst-safe-segment-test.sh
run_shell test/debian/preinst-implicit-discard-test.sh
run_shell test/debian/binary-floor-downgrade-test.sh
run_shell test/debian/boot-fence-staged-upgrade-test.sh
# #7423: the mutation harness's scoring library. Hermetic (fixture logs). The
# refusal cell is the one that matters -- a runner that gates in one language
# scores every cross-language mutation as an ESCAPE, which is a claim that the
# code is untested.
run_bash scripts/mutate-selftest.sh
run_bash scripts/go-test-json-selftest.sh
# #19084: a root run under testguard-run.sh covers the production trees with
# a throwaway overlay. Root only: a non-root run SKIPs (77) with that reason;
# `make vm-test-root` runs it as root (test-testguard-overlay).
run_bash scripts/testguard-overlay-selftest.sh
# #17154: prove the deadcode gate reds on a new dead function, a stale
# row and malformed rows, and greens on an exact fixture match. Hermetic
# (recorded analyser output via DEADCODE_OUTPUT); no toolchain.
run_bash scripts/go-deadcode-gate-selftest.sh
# #19152: a runner's Go toolchain is replaced only on a drained runner, and
# never left missing (hermetic: functions sourced, download stubbed).
run_bash scripts/provision-testrunner-selftest.sh
# #19196: the whole-lane idle sweep the runners run hourly. Hermetic: a fake
# /work; real processes of the test stand in for a lane's cwd and fd users;
# five mutants.
run_bash scripts/runner-lane-sweep-selftest.sh
run_bash scripts/no-git-stash-selftest.sh
run_shell scripts/scratch-pinning-selftest.sh
# #14647: the affected-Go-test selector must seed from non-Go paths and
# always run the import-less census packages. Real-commit legs plus a
# synthetic clone; the docs/log leg distinguishes the never-read
# allowlist from the all-seed fallback.
run_bash scripts/ci_affected_go_tests_selftest.sh
# #16195: prove the CI regen-diff leg goes red on a .proto edited
# without regeneration. Hermetic fixture; SKIPs without pinned tools.
run_shell scripts/proto-regen-check-selftest.sh
# #16197: prove the advisory tooling leg reds on seeded Python/shell
# failures, ran==0 and unexpected skips, and greens on the pinned
# baseline. Hermetic fixture; SKIPs without pinned shellcheck.
run_shell scripts/ci-tooling-check-selftest.sh
# #9783: the upgrade-docs canary (make docs-check). Hermetic fixture trees via
# DOCS_CHECK_ROOT; the row that matters is the positive control -- the phantom
# symbol in a LIVE doc must still fail once the history archives are excluded.
run_bash scripts/docs/check-upgrade-docs-selftest.sh
# #12632: no-CI claims canary; fixtures prove stale live prose fails while
# accurate manual-gate statements and archived history do not trigger it.
run_bash scripts/docs/check-no-ci-claims-selftest.sh
# AF_XDP reproducer strict-warning build — fail-on-revert gate for #4906
# (HC-081 uninitialized-counter false PASS). SKIPs on a host without a C
# toolchain / libbpf-dev / libxdp-dev / xxd.
run_shell test/xsk-repro/selftest-compile.sh
# #6289 M2: the selftest-compile.sh SKIP gate must probe a trial LINK (static
# archives), not just header syntax, so a headers-present/static-missing host
# SKIPs cleanly instead of false-RED. Hermetic (fake cc); SKIPs without make/xxd.
run_shell test/xsk-repro/selftest-skipgate_6289.sh
# #6355: selftest-compile.sh must WORD-SPLIT $CC like the Makefile's $(CC) so a
# multi-token wrapper CC (`ccache gcc`, `env cc`) that `make check` accepts runs
# through instead of false-SKIPping. Hermetic (fake cc via `env`); SKIPs without
# make/xxd/env.
run_shell test/xsk-repro/selftest-multitoken-cc_6355.sh
# #6898 A10-b5-F1: BEHAVIOURAL gate (not a strict-warning compile) for the
# reproducer's probe filter. The XDP program redirects every packet on the queue,
# so the receive counters used to count all interface traffic and `rx > 0` was
# satisfiable by an ARP or an IPv6 RA while the tool's own probes never arrived —
# the exact failure the reproducer exists to detect, reported as PASS. SKIPs
# without cargo or offline-buildable deps.
run_shell test/xsk-repro/selftest-probe-filter_6898.sh
# #12599: by-name privileged Go gates scan plain-text RUN records, so the
# actual go argv must pin -json=false against inherited GOFLAGS=-json.
# Hermetic argv probes exercise both real Makefile targets without BPF.
run_shell test/incus/make-guard-probes-selftest.sh
# The committed fixture negatives for the by-name asserts above (#9922
# SPARK-MINOR-7): stub-cargo cells proving a deleted/renamed guarded cell
# FAILs. Same file, so no discovery churn (already in the odd-set math as
# discovered, not odd).
run_shell test/xsk-repro/selftest-probe-filter_6898.sh --selftest
# #19574 (E17-R7-F1 + E17-R7-F2): live-kernel AF_XDP veth netns gate proving
# local-targeted sends loop back (rx=0), foreign peer traffic is filtered out
# (rx=0, foreign_rx>0), and peer-injected probes yield rx>0 across link DOWN/UP
# rebind for Rust xsk-rebind-test (with umem.bind) and both C reproducers.
# Root only; SKIPs (77) non-root or without tools/offline deps.
run_shell test/xsk-repro/selftest-veth-netns_19574.sh
# #7796: the FBF DSCP ip-rule APPLY LEG. The defect was invisible to every
# compile-side test — the pre-fix code built a well-formed netlink.Rule and the
# kernel rejected it (FRA_TOS masks to IPTOS_TOS_MASK, so DSCP<<2 is refused from
# dscp 8 up and the whole commit fails). The cells need CAP_NET_ADMIN, so under a
# plain `go test` they SKIP — and a skipped cell reads identically to a passing
# one. This leg runs them under `unshare -rn`. SKIPs without go/unshare/ip or
# where unprivileged user namespaces are unavailable.
run_shell test/routing/selftest-rule-dscp_7796.sh
# Nine hermetic fixtures pin the leg's post-run ip, by-name RUN/SKIP,
# `-json=false`, and testguard-runner guards; no Go build or netns.
run_shell test/routing/selftest-rule-dscp-probes_7796.sh
# #9812 (VAL-03/VAL-04): the eight routing real-kernel cells (#9420 next-table
# ingress-scope, #9819 VRF-miss terminator, #11319 PBR-before-leak, #12083
# VRF-held-source keepalive, and #16614/#17970/#17971 next-table shadow and
# carve-out cells) are the kernel halves of their fixes — they SKIP under a
# plain `go test` without a usable netns, and a skipped cell reads identically
# to a passing one. This leg runs them under `unshare -rn` with
# XPF_REQUIRE_NETNS=1, where a missing tool or a failed namespace is a failure.
# SKIPs without go/unshare/ip/bash or where unprivileged user namespaces are
# unavailable.
run_shell test/routing/selftest-routing-kernel_9812.sh
# The probes pin missing-tool, subtest-run/skip, and -json=false/-skip '' argv
# contracts. Eleven hermetic fixture cells: no Go build or netns.
run_shell test/routing/selftest-routing-probes_9812.sh
# #15241 (A58-06) + #16470: the daemon real-kernel cells. The #9637 ingress,
# #11409 unzoned-ingress, #9637 reinject-TUN, #12034 shared-VRF, #12229
# lifeline and #12087 secure-tunnel cells, plus the 21
# enterPrivateNetns9813 cells (mgmt-VRF/RI-VRF/DHCP/#9506), are the kernel halves of their
# fixes — all SKIP under a plain `go test` without a usable netns, and a
# skipped cell reads identically to a passing one. This leg runs them
# under `unshare -rn` with XPF_REQUIRE_NETNS=1, where (since A58-06) a
# missing tool is a failure, not a skip. SKIPs without
# go/unshare/ip/bash/nsenter/timeout/sleep/nft or where unprivileged
# user namespaces are unavailable.
run_shell test/daemon/selftest-daemon-kernel_15241.sh
# #18719: the fabric-segment watcher's AF_PACKET tap cells (filter counted
# with PACKET_STATISTICS, parent down/up), forced by name the same way.
run_shell test/fabricsegment/selftest-fabricsegment-kernel_18719.sh
run_shell test/nftables/selftest-nftables-kernel_18745.sh
# #18745: GOFLAGS=-run and -skip filters must not turn the whole-package
# Real Go test against the generated fixture package; fake unshare only.
run_shell test/nftables/nftables-kernel-probes_18745-selftest.sh
# #19136: that leg once took host-bin-shims/go (first in THIS runner's PATH) as
# its real go, and its fixture wrapper and the shim then recursed through
# testguard-run.sh without bound, hanging every later leg. The leg under this
# PATH must pass inside a time bound; with GO_REAL forced to the shim it must
# fail fast on the shim's nesting limit. SKIPs without go.
run_bash scripts/nftables-probes-shim-path-selftest.sh
# The daemon probes pin missing-tool behavior and the -json=false argv contract.
# Sixteen hermetic fixture cells: no Go build or netns.
run_shell test/daemon/selftest-daemon-probes_15241.sh
# #10771: prove the BPF leg's privilege contract with fake tools: without
# passwordless sudo it SKIPs; when available, the compiled probe is invoked as
# `sudo -n`. The fixture never creates a BPF map or uses host sudo.
run_shell test/mutation/selftest-bpf-exist-cannot-create_6923.sh --selftest
# #18839: `make clean` must never delete the box-wide shared cargo target dir.
# Dry runs (`make -n clean`) only, with a positive control on the old recipe.
run_shell scripts/clean-shared-cargo-selftest.sh
run_bash scripts/deb-cargo-isolation-selftest.sh
# #19133: `make test-rust` reports every failure. Its real recipe (from
# `make -n test-rust`), run line by line as make runs it: leg 1 under real
# cargo on a red fixture crate must report both failures, and the whole recipe
# under a stub cargo and census must run every leg whatever fails, name
# exactly the failed legs, and pass when none fails. Leg-drop, record-drop and
# summary mutations must each be caught. SKIPs (77) the cargo half without the
# pinned toolchain.
run_bash scripts/test-rust-leg1-selftest.sh
# #20565: privileged Rust root legs enforce list-before-exact + PASS witnesses.
run_bash scripts/test-root-rust-legs-selftest.sh
# #18738: the shim-ext-parity acceptance harness's signal handling and ROWS
# filter, against a stub cargo in a throwaway checkout. Seconds; no Rust build.
run_shell test/mutation/selftest-shim-ext-parity-acceptance.sh
# #6923: the chokepoint argument for the v6 conntrack publish path rests on
# `refresh_bpf_conntrack_last_seen` being unable to CREATE a key, because it
# updates with BPF_EXIST. "The flag is named EXIST" and "the kernel refuses
# creation under this flag" are different claims; this asks the kernel, with a
# BPF_ANY positive control so an ENOENT cannot come from a broken fixture.
# The probe runs via `sudo -n` when available. SKIPs without cc, passwordless
# sudo, or CAP_BPF; it never prompts for a password.
# #10771 coord-selftest-sudo: the aggregate runner does not require root by
# default; this privileged probe remains opt-in.
# Without XPF_SELFTEST_ALLOW_SUDO=1 it SKIPs; the --selftest contract leg
# above pins the boundary with fake tools on every run.
if [ "${XPF_SELFTEST_ALLOW_SUDO:-}" = "1" ]; then
	run_shell test/mutation/selftest-bpf-exist-cannot-create_6923.sh
else
	skipl "test/mutation/selftest-bpf-exist-cannot-create_6923.sh (needs XPF_SELFTEST_ALLOW_SUDO=1: creates a BPF map via passwordless sudo)"
fi
# #6936: FBF two-upstream steering verdicts. Hermetic — no incus, no cluster,
# no network. Guards a negative cell that used to fail to a HEALTHY value:
# "no leak" and "the probe returned nothing" both scored PASS. Needs bash.
run_bash test/incus/fbf-steering-selftest.sh
# #12139: the FBF steering harness end-to-end. Hermetic — drives the real
# harness against a deterministic fake Incus surface. Needs bash.
run_bash test/incus/fbf-steering-harness-selftest.sh
# #6962: the new-flow ceiling harness's node selection. Hermetic — no incus, no
# cluster. Guards a grep that matched the PEER's row in `show chassis cluster
# status` and therefore always selected $FW0: it failed to a PLAUSIBLE VALUE
# (a node name), not to an error, so the run completed and was refused three
# layers later by the analyzer as if the dataplane were at fault. Needs bash.
run_bash test/incus/newflow-ceiling-selftest.sh

# #7296: the remaining hermetic test/incus self-tests. Every one was on disk and
# green, and NONE was reached by this runner -- so `make selftest` reported a
# clean pass while 192 cases across seven files never executed. The issue named
# ONE of them; there were seven, which is why the census below exists rather
# than a longer list alone.
run_bash test/incus/deploy-lib-selftest.sh
run_bash test/incus/setup-deploy-selftest.sh
run_bash test/incus/cluster-deploy-ha-selftest.sh
run_bash test/incus/ha-smoke-iperf-selftest.sh
run_bash test/incus/test-failover-oracles-selftest.sh
run_bash test/incus/cluster-build-identity-selftest.sh
run_bash test/incus/cluster-cell-selftest.sh
run_bash test/incus/cluster-env-selftest.sh
run_bash test/incus/cos-apply-lib-selftest.sh
# #19072: RSS key pin/record tooling, mocked incus + ethtool, with a mutation leg.
run_bash test/incus/rss-pin-selftest.sh
run_bash test/incus/host-inbound-selftest.sh
run_bash test/incus/iperf-throughput-selftest.sh
run_bash test/incus/failover-evidence-selftest.sh
# #18977: verdict emission must follow a successful ledger write; the fixture
# .deb supplies real staged executable hashes and the cell artifacts are local.
run_bash test/incus/compare-gate-selftest.sh
# docs/regression-test-matrix.md F2/F6: the perf-matrix stall verdict.
run_bash test/incus/iperf-matrix.sh --selftest
# #12199: RG1 movement must settle in both node views; real-output
# secondary-hold, split-view, final-owner, and unchanged-owner controls are
# covered with fixture-only mocks.
run_bash test/incus/stress-failover-selftest.sh
# #11581: fail-closed HA metrics and shared pure assurance predicates.
run_bash test/incus/ha-assurance-selftest.sh
# #11581: same-load failover client JSON-stream lifecycle; hermetic fixtures.
run_bash test/incus/failover-client-selftest.sh
# #18614: NTP-convergence precondition after a crash reboot (the #11872
# resync survives only as a recorded escape); mocked incus/date/sleep.
run_bash test/incus/failover-clock-selftest.sh
run_bash test/incus/screen-probe-selftest.sh
run_bash test/incus/v6-na-recovery-12495-selftest.sh
run_bash test/incus/target-services-selftest.sh
# #16213, #19022, #19546: the mouse target's systemd address unit, real-listener
# provider checks, and #19022 UDP echo PKTINFO reply-source cells. SKIPs (77)
# when unprivileged user namespaces (or unshare/ip/ss) are unavailable;
# XPF_REQUIRE_NETNS=1 turns that SKIP into a failure.
run_bash test/incus/mouse-target-setup-selftest.sh
run_bash test/incus/with-cluster-selftest.sh
# #18987: the VM type guard uses the 7.0.1-supported JSON list interface.
# Fake Incus covers selection, fail-closed cases, and a stubbed accept tail.
run_bash test/incus/vm-target-guard-selftest.sh
# #11873: keep failover failure-journal evidence inside the test window.
run_bash test/incus/failover-journal-selftest.sh
# #12211: invocation-scoped VRRP journal cells, conf restoration, and RETH
# capture-member selection; fake Incus only, no cluster or network.
run_bash test/incus/private-rg-selftest.sh
# #12427: full-cycle private-RG cleanup through the production script, with
# fake Incus/make/sleep with abort, TERM, Ctrl-C-under-tee cleanup, journal,
# config, readiness, and two-node guards.
run_bash test/incus/private-rg-fullcycle-selftest.sh
# #19461: fail-closed ping-summary parser, bounded ping exit wait, and systemd
# InvocationID/MainPID restart attestation for test-restart-connectivity.sh.
run_bash test/incus/restart-connectivity-selftest.sh
# #19399: fail-closed ping-gap scoring (pre-T0 positive control, post-T0 reply
# requirement, trailing-silence window end, OFFL, locale/awk portability) for
# test/incus/member-shim-loss-failover.sh P4/P6.
run_bash test/incus/member-shim-loss-selftest.sh
# #9531: the wire deny-gate verdict matrices. Hermetic — each --selftest
# drives its script's shared verdict core (counts in, WIRE_GATE line out)
# with no cluster, no lock; the live probe→capture→verdict path is proven
# separately by the pass-on-good/fail-on-bad ledger pairs.
run_bash test/incus/wire-policy-deny.sh --selftest
run_bash test/incus/wire-appmatch-twins.sh --selftest
run_bash test/incus/wire-zone-matrix.sh --selftest
run_bash test/incus/wire-hostinbound-deny.sh --selftest
run_bash test/incus/wire-conntrack-lifecycle.sh --selftest
run_bash test/incus/wire-config-snapshot-selftest.sh
run_bash test/incus/wire-routing-separation.sh --selftest
# #14653: two more hermetic --selftest verdict cores sharing the wire-gate
# verdict pattern above. frag-needed (#12809) guards NAT ICMP translation;
# T12/G2 (#9506) guards its hermetic predicate cells. Their live paths run
# via `make test-wire-nat-frag-needed` / `make test-t12-g2-9506`; the
# --selftest arms need no cluster, lock, or network.
run_bash test/incus/wire-nat-frag-needed.sh --selftest
run_bash test/incus/t12-g2-9506.sh --selftest
# #20212: cc-rollback-functional.sh cluster-env target resolution and cross-cluster override refusal.
run_bash test/incus/cc-rollback-functional-selftest.sh
# #20579: ipsec-content-change-10878.sh IKE SA replacement verification across PSK rotation.
run_bash test/incus/ipsec-content-change-10878-selftest.sh
# #19549: standalone on-wire properties gate (PMTUD reflection oracle, egress
# MTU restore trap, and dual-stack IPv6 checksum check) under a fake incus.
run_bash test/incus/test-wire-properties-selftest.sh
# #19400: per-stream established-flow survival oracle and tracked-PID lifecycle
# for test-ha-crash.sh across Phase 1 (hard-stop) and Phase 2 (daemon-stop).
run_bash test/incus/test-ha-crash-selftest.sh
# #11056: the hermetic wire-gate legs — capture reduction over real tcpdump
# transcripts, the gates' --fixture modes over measured transcripts, floor
# binding, and near-miss rejection. --no-live keeps this aggregate
# unprivileged: the privileged netns pipeline (real probes, real nft drop,
# real capture) runs via `make test-wire-gate-hermetic-lib` as root.
run_bash test/incus/wire-gate-hermetic-selftest.sh --no-live
# #7159, #19546: the mouse-latency elephant generator's remote lifecycle and
# stale-client guard. Hermetic -- a fake iperf3 plus an unprivileged PID
# namespace; no incus, no cluster. The defect it guards produced a CORRUPT
# MEASUREMENT, not an error: killing the local incus-exec client left the
# remote 90 s iperf3 running, so the next rep shared the shaped class with its
# own predecessor and the whole cell voided with a plausible cwnd-not-settled
# reason. Needs bash; SKIPs (77) when unprivileged PID namespaces are
# unavailable (XPF_REQUIRE_NETNS=1 turns that SKIP into a failure).
run_bash test/incus/mouse-elephant-selftest.sh
# #8302: the harness reachability census's own self-test. Hermetic (fixture
# repos under a mktemp -d). It is a gate ABOUT gates, so every defence is
# asserted twice: a fixture that must score UNREACHED, and a MUTATION of the
# census that must make that same fixture flip to reached. A mutation that does
# NOT flip is an ESCAPE and fails -- a census with a broken matcher reports a
# clean board, and nothing but a mutation can tell it from a healthy one.
run_bash test/incus/harness-census-selftest.sh
# #18645: the instruction and mirror censuses' own self-tests, same shape:
# every verdict is a fixture AND a mutation of the census line tagged
# `census-guard: <name>` that must flip it; a non-flipping mutation is an
# ESCAPE. Hermetic (mktemp fixtures, a stub for gh, a fixed today). Needs bash.
run_bash test/incus/instructions-census-selftest.sh
run_bash test/incus/mirror-census-selftest.sh
# #18645: the shared deb version allocator. Holds the lock open so concurrent
# callers must overlap, and a flock-less mutant must hand out duplicates under
# the same load. Private counter only; never the shared one. Needs bash+flock.
run_bash scripts/next-deb-version-selftest.sh
# #19139: vm-test-run.sh hands a command's stdout and stderr back in WRITE
# order. Hermetic: a mock incus whose transport delivers stdout only after the
# command exits; a control proves it reorders, a mutation cell proves the order
# cell can fail. Needs bash and git.
run_bash scripts/vm-test-run-selftest.sh
# #19134: a reused vm-test-run.sh lane must not re-test the previous cargo
# binary. Real cargo on small crates under a mock incus: every stale-binary
# case found in review (older tree, runner edit, restore after build, deleted
# file, failed build script, clock ahead, unreadable deps, lost or old ledger)
# must rebuild and print the new value, and an unchanged re-sync must keep the
# build. A symlinked lane and a bind mount under the lane must be refused with
# an outside sentinel intact. Four mutants. SKIPs without cargo.
run_bash scripts/vm-test-run-sync-selftest.sh
# #8302: the harness result ledger. Hermetic -- fixtures only, no cluster.
#
# harness-result-selftest.sh drives the whole adapter table, whose reason for
# existing is that the tree's own tools disagree about what `exit 1` means:
# INVALID ("did not measure") in newflow_ceiling_analyze.py, a measured FAIL in
# mouse_latency_aggregate.py, and iperf-throughput-lib.sh has no void state at
# all. Its load-bearing cell EXTRACTS the real summary line from each of the
# nine gates that carry the shape, so an adapter anchored on a label prefix --
# which silently covers six of eight -- goes red here.
run_bash test/incus/harness-result-selftest.sh
# ...and the mutation gate over the comparator and the adapter table. A
# comparator with a broken band is INDISTINGUISHABLE from a healthy one on
# every green run, and a loop is green almost all the time by construction, so
# no amount of reading separates the two. Each cell removes one guard and
# asserts the suite reds; an ESCAPED mutation is the report.
run_bash test/incus/harness-ledger-mutation-selftest.sh
# #8352: the ignored-cell census's own self-test. Hermetic -- fixture trees and
# a MOCKED issue-state command, so the branch that carries the whole point (an
# issue CLOSES and the census reds) is exercised without a network. Paired
# cells throughout: a fixture that must fail and its nearly-identical twin that
# must pass, because a census that reddened on everything would satisfy every
# failure cell while being useless.
run_bash test/incus/ignored-cell-census-selftest.sh

# -- go-skip census (#9052 item 4) --
#
# The missing sibling of the three censuses above: `go test ./...` prints `ok`
# for a package whose cells all skipped, so 318 skip call sites were invisible
# to every gate in the repo. Its self-test is positive-control shaped — every
# claim is paired with a fixture the census MUST reject — because a census that
# cannot be made to fail is indistinguishable from one that examines nothing,
# which is the defect the whole of #9052 is about.
run_bash test/incus/go-skip-census-selftest.sh
# #9499 member 2. Both halves fail INVISIBLY -- a census whose claim matcher
# breaks reports a CLEAN BOARD, and a Miri leg whose scorer breaks reports a
# clean run over a filter that matched nothing. So each defence is a mutation
# cell that must flip the verdict, and the leg's scoring cells drive the real
# scripts/miri-leg.sh over a stub cargo replaying fixture logs.
# #10492: exact debug-leg registry/census fixtures. Each partition mutation
# must RED the same validator that the live Cargo census invokes.
run_bash scripts/debug-leg-census-selftest.sh
run_bash test/incus/miri-census-selftest.sh
# -- go-buildtag census self-test (#9922 F-159): the census below discovers
# tagged files and vets each single-identifier tag (vet never executes);
# complex constraints are loud NEEDS-REVIEW lines; blindness to the known
# file FAILs closed. SKIP without go (hermetic-runner convention).
run_bash test/incus/go-buildtag-census-selftest.sh
# -- selftest census self-test (#9922 F-156): fixture pairs proving each
# failure direction of the extracted #7296 census (unregistered, emptied
# glob, unguarded python, odd-set drift both ways) plus the run_* missing
# path, which is FAIL since the same member.
run_bash test/incus/selftest-census-selftest.sh
# #17317 (R4-Q59-02): tracked-artefact admission census self-test over isolated
# fixture git repos (size >1 MiB, banned types, allowlist, stale rows, vacuous
# empty-repo guard). POSIX sh, hermetic.
run_shell scripts/tracked-artefact-census-selftest.sh
# #18343, #20397: connectivity MTR RETH-VIP checker fixtures (IPv4 + IPv6).
run_bash test/incus/connectivity-mtr-selftest.sh
# #19591, #20397: NDR benchmark harness hermetic --selftest core.
run_bash scripts/ndr-bench.sh --selftest

# -- harness reachability census (#8302) --
#
# The three censuses in this runner all guard the SELF-TEST layer. One layer up
# -- the cluster and measurement harnesses under test/incus/ -- there was none,
# and 28 of 41 runnable harnesses were reached by nothing; 15 of them are gates
# the tree built, unit-tested, documented and then ran zero times. This is the
# #7296 shape one layer up, so it gets the #7296 treatment: invoked by a
# Makefile recipe (`make harness-census`) AND folded into this aggregate, red
# on an empty sweep, and carrying a positive control.
#
# `sh` is correct here: scripts/harness-census.sh declares #!/bin/sh and is
# POSIX (the #8153 interpreter census checks this).
hdr "harness reachability census"
run_shell scripts/harness-census.sh

# -- instruction + mirror censuses (#18645) --
#
# A temporary instruction carries an expiry marker. The instruction census
# fails bad marker syntax everywhere, and a Review-by date before today (UTC)
# only in files this checkout's change touches (merge-base with origin/master,
# plus uncommitted and untracked files). The --online --all sweep (closed
# issues, every expired date) needs gh and is the campaign keeper's job, not
# this runner's. The mirror census fails when copies of one mirrored block
# differ or one goes missing. Both exit 0/1, so run_py scores them directly
# (they print no unittest summary, so its skip parsing never fires).
hdr "instruction and mirror censuses"
if command -v python3 >/dev/null 2>&1; then
	run_py scripts/instructions-census.py
	run_py scripts/mirror-census.py
else
	skipl "scripts/instructions-census.py (python3 not installed)"
	skipl "scripts/mirror-census.py (python3 not installed)"
fi

# -- ignored-cell census (#8352) --
#
# An `#[ignore]`d fail-until-fixed cell has no wake-up: `#[ignore]` is invisible
# to `make test-rust`, so when the defect it documents is fixed the cell stays
# ignored, stays green, and guards nothing forever. A green run with the cell
# ignored is byte-identical to a green run with it passing.
#
# Two halves, deliberately. Checks (1) every #[ignore] carries a reason and (2)
# every reason DECLARES its kind with a marker are a pure file scan and always
# run. Check (3) -- the named issue is still OPEN, which is the wake-up -- needs
# `gh`, so without it the script exits 77 and this leg SKIPs. It exits 1 rather
# than 77 when the hermetic half failed, so a machine without gh keeps the
# census instead of losing it to a blanket skip.
#
# `sh` is correct: the script declares #!/bin/sh and is POSIX (the #8153
# interpreter census checks this).
hdr "ignored-cell census"
run_shell scripts/ignored-cell-census.sh --check-issues

# #9499 member 2: every file in userspace-dp that mentions Miri is either run
# by a module in userspace-dp/MIRI.registry or declared in MIRI.unregistered
# with a reason. The finding was that four in-tree comments asserted Miri
# coverage while no target ran Miri at all; this is what makes deleting a
# registry line loud instead of quiet. Hermetic file scan, well under a second.
run_shell scripts/miri-census.sh
# -- go-buildtag census (#9922 F-159): a build-tagged *_test.go is invisible
# to `go test ./...` AND `go vet ./...` (both silently exclude it), so the
# census gives every pre-package //go:build constraint a compile leg. With
# the other census legs, outside §4: it is a census, not a self-test.
hdr "go-buildtag census"
run_shell scripts/go-buildtag-census.sh

# -- go-skip census (#9052 item 4, folded into this aggregate by #9812) --
#
# `go test ./...` prints `ok` for a package whose cells all skipped, so the
# skip call sites were invisible to every gate until this census. It lived as a
# manual `make go-skip-census` leaf while the floors drifted (318 -> 365 with
# nothing noticing); running it here ratchets every new skip against
# scripts/go-skip-census.floors on every `make selftest`.
#
# `run_bash` is correct: the script declares #!/usr/bin/env bash, and a
# run_shell registration would be flagged by the #8153 interpreter census
# below. (The Makefile leaf and the census self-test invoke it via `sh`, which
# it tolerates; it must stay sh-compatible.) Without python3 the script exits
# 77 itself, so this leg SKIPs on a minimal host.
hdr "go-skip census"
run_bash scripts/go-skip-census.sh

# #18038: kernel-mutating Go tests must keep their isolation class and proof
# registered. The census fails on both unregistered candidates and stale rows.
hdr "host mutation census"
run_shell scripts/host-mutation-census.sh

# #17317 (R4-Q59-02): tracked-artefact admission census. Fails when tracked
# files exceed 1 MiB or match banned artefact patterns (perf.data, *.pcap*,
# *.o, .gocache/*, target/*) outside scripts/tracked-artefact-allowlist.txt,
# or when an allowlist row goes stale. Exits 77 (SKIP) on no-git runner lanes
# unless XPF_REQUIRE_GIT=1. Placed outside §4 like the other census legs.
hdr "tracked-artefact census"
run_shell scripts/tracked-artefact-census.sh

# #19080: the Go tests that need a git checkout. In a lane synced with
# `scripts/vm-test-run.sh --with-git` they run and must all PASS; anywhere
# without a git work tree this is a named SKIP (77) pointing at that leg.
# Placed outside §4 (like the census legs above): it is a Go test leg, not a
# shell self-test, so scripts/selftest-census.sh's §4 odd-name set stays exact.
hdr "git-checkout Go test leg"
run_bash scripts/test-git-leg.sh

# -- interpreter census (#8153) --
#
# run_shell forces `sh` regardless of the script's shebang. That is correct for
# the POSIX legs, and it is a SYNTAX ERROR for a bash script: dash reports
# "Bad substitution" on ${BASH_SOURCE[0]} and the leg fails for a reason that
# has nothing to do with what it tests.
#
# scripts/mutate-selftest.sh was registered with run_shell and had been failing
# that way on every `make selftest`. The doc comment on run_shell above already
# describes this failure by name and run_bash already exists for it, so the
# contract was written down and the registration did not follow it.
#
# The #7296 census below cannot catch this. It globs test/incus/*-selftest.sh,
# and this script lives in scripts/ -- but even inside that glob it asks a
# different question. "Is every self-test INVOKED" and "is every self-test
# invoked with the interpreter it DECLARES" are different properties: a script
# can be listed, be invoked, and execute none of what it tests.
interp_mismatch=""
interp_seen=0
for reg in $(sed 's/#.*//' scripts/run-selftests.sh | sed -n 's/^run_shell \([^ ]*\).*/\1/p'); do
	[ -f "$reg" ] || continue
	interp_seen=$((interp_seen + 1))
	case $(head -1 "$reg") in
	*bash*) interp_mismatch="$interp_mismatch $reg" ;;
	esac
done
if [ "$interp_seen" -eq 0 ]; then
	# Matching no run_shell registrations would report a clean census over an
	# empty set -- the swept-nothing pass #7296 guards against.
	faill "interpreter census (matched NO run_shell registrations -- the sed is wrong)"
elif [ -n "$interp_mismatch" ]; then
	faill "interpreter census (bash-shebang scripts registered with run_shell, which forces sh:$interp_mismatch)"
else
	passl "interpreter census ($interp_seen run_shell legs, none declaring bash)"
fi

# -- self-test census (#7296, extracted #9922 F-156) --
#
# The defect was not "one script was forgotten" -- it was that NOTHING NOTICED.
# The inline block that used to live here globbed ONE location
# (test/incus/*-selftest.sh); the extracted census covers all nine self-test
# locations plus the §4 odd-name exact set and the §3 __main__ guard, with
# its own self-test (test/incus/selftest-census-selftest.sh) proving each
# failure direction. `sh` is correct: the census declares #!/bin/sh and is
# POSIX (the #8153 interpreter census above checks this).
run_shell scripts/selftest-census.sh

# ── 5. ledger lint (#8302 §4.1) ──
#
# test/results/ledger.d/ is git-tracked: one <run_id>.json shard per gate run
# (#8346). Concurrent lanes never touch the same path, so the layout is
# conflict-free by construction rather than by a merge driver -- which is the
# point, because this repo's .git/config shadowed git's built-in `union` with a
# no-op for months (#8348) and silently dropped three real rows.
#
# WHAT THIS LEG CAN AND CANNOT SEE, stated plainly because an overstated
# docstring is how the gap above stayed invisible: ledger-lint reads every
# shard and applies the emitter's own contract, so a hand-edited row, a
# committed conflict marker, a shard whose filename disagrees with its run_id,
# and an EMPTY ledger are all red here. It CANNOT see a row that is simply
# GONE -- a deleted shard leaves a well-formed, internally consistent,
# perfectly lint-clean directory. That is what the separate
# ledger-merge-completeness leg below is for, and neither leg substitutes for
# the other.
hdr "harness ledger"
if command -v python3 >/dev/null 2>&1; then
	out=$(python3 test/incus/ledger_compare.py --lint --ledger test/results/ledger.d 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		passl "ledger-lint ($out)"
	else
		faill "ledger-lint"
		echo "$out" | sed 's/^/      /'
	fi
	# #8346: the completeness half. `ledger-lint` above is over the rows that
	# are PRESENT, so a row that is simply MISSING leaves a well-formed,
	# internally consistent, lint-clean file -- it cannot see a drop. Three real
	# gate records were lost to a `merge.union.driver = true` in .git/config
	# that shadowed git's BUILT-IN union with a no-op (no conflict, no warning,
	# and `git check-attr` reporting `merge: union` the whole time), and this
	# leg was green throughout. The check below compares against the merge
	# PARENTS instead of against the file alone, and is a run_id SET check --
	# a count would pass a merge that dropped one row and added another.
	#
	# #9046 widened this from HEAD-only to a 25-commit window and mapped
	# "nothing to check" from rc 0 (false PASS) to rc 3 (SKIP).
	#
	# #19545 widened it from `--merges` to `--first-parent`: under direct
	# cherry-pick landing (no new merge commits on master), `--merges` froze
	# forever on historical merges while ignoring shard deletions in ordinary
	# single-parent commits. `--lint-merge` now checks every parent of the
	# last N first-parent commits (both single-parent landings and merges),
	# exiting 3 (SKIP) only when git is unavailable, outside a git work tree,
	# or when no parented commits exist in the window.
	out=$(python3 test/incus/ledger_compare.py --lint-merge 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		passl "ledger-merge-completeness ($out)"
	elif [ "$rc" -eq 3 ]; then
		skipl "ledger-merge-completeness ($out)"
	else
		faill "ledger-merge-completeness"
		echo "$out" | sed 's/^/      /'
	fi
	# #9922 F-086: the aggregate. lint above checks the rows that are PRESENT
	# are well-formed; this judges what they SAY — every (gate, env) pair's
	# newest row against its band, red on REGRESSION or newest-FAIL, with
	# FAILs inside the baseline window surfaced. Tolerated-red pairs live in
	# test/incus/ledger-expected-red.txt (UTC-expiring and shrink-only:
	# expired or no-longer-red declarations fail). The strict form is
	# `make harness-compare-all`, the loop/human entry point.
	out=$(python3 test/incus/ledger_compare.py --all --ledger test/results/ledger.d --expected-red test/incus/ledger-expected-red.txt 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		passl "ledger-compare-all ($(echo "$out" | tail -1))"
		# The summary line above carries warning COUNTS, but a newest-PASS-
		# after-FAILs and a DRIFT-flagged WITHIN-BAND must not render
		# identically to a clean history in a successful run — that is the
		# indistinguishability the CLI boundary fixed, recreated one layer
		# up. Reprint the warning lines so success stays informative.
		echo "$out" | grep -E "FAIL rows inside the baseline window|DRIFT —" | sed 's/^/      warn: /' || true
	else
		faill "ledger-compare-all"
		echo "$out" | sed 's/^/      /'
	fi
	# #9922 F-087: the coverage census. The aggregate above judges what the
	# rows SAY; this judges whether every wrapped gate has rows at all —
	# 12 of 18 wrapped gates had ZERO rows while everything stayed green.
	# Unreached gates live in test/incus/LEDGER_COVERAGE.unreached
	# (shrink-only: a declared gate that gains a measured row fails until
	# the line is removed). Same command as `make harness-coverage`.
	out=$(python3 test/incus/ledger_compare.py --coverage --ledger test/results/ledger.d 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		passl "ledger-coverage ($(echo "$out" | tail -1))"
	else
		faill "ledger-coverage"
		echo "$out" | sed 's/^/      /'
	fi
else
	skipl "ledger-lint (python3 not installed)"
	skipl "ledger-merge-completeness (python3 not installed)"
	skipl "ledger-compare-all (python3 not installed)"
	skipl "ledger-coverage (python3 not installed)"
fi

# ── summary ──
printf '\n\033[1m== selftest summary ==\033[0m\n'
echo "  passed=$PASS  skipped=$SKIP  failed=$FAIL"
if [ "$FAIL" -ne 0 ]; then
	echo "  FAILED legs:$FAILED_LEGS" >&2
	exit 1
fi
echo "  OK — all self-tests passed (or SKIP-gated on missing tools)"
