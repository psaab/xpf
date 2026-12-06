#!/bin/sh
# selftest-rule-dscp-probes_7796.sh — pin the #7796 leg's output guards.
#
# Run the real leg against fixture PATHs and canned go test output. These nine
# hermetic fixtures need neither a Go build nor a network namespace; they catch
# regressions in the post-run ip decision, named RUN/SKIP scans, -json=false
# output pin, and fail-closed testguard runner resolution.
set -u

# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LEG=${1:-$HERE/selftest-rule-dscp_7796.sh}
case "$LEG" in
/*) ;;
*) LEG="$PWD/$LEG" ;;
esac
# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
REAL_RUNNER="$(CDPATH= cd -- "$HERE/../.." && pwd)/scripts/testguard-run.sh"
PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS: $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL: $*"; }

[ -f "$LEG" ] || { echo "FAIL: leg not found: $LEG"; exit 1; }
[ -f "$REAL_RUNNER" ] && [ -x "$REAL_RUNNER" ] || { echo "FAIL: real testguard runner not found or not executable: $REAL_RUNNER"; exit 1; }

abspath() {
	p=$(command -v "$1" 2>/dev/null)
	case "$p" in
	/*) [ -x "$p" ] && { echo "$p"; return 0; } ;;
	esac
	for d in /usr/bin /bin /usr/local/bin; do
		if [ -x "$d/$1" ]; then echo "$d/$1"; return 0; fi
	done
	return 1
}

FIX=$(mktemp -d) || { echo "FAIL: mktemp -d failed" >&2; exit 1; }
cleanup() { [ -n "${FIX:-}" ] && rm -rf "$FIX"; }
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
for t in sh grep sed true cat; do
	p=$(abspath "$t") || { echo "FAIL: cannot resolve fixture tool $t"; exit 1; }
	ln -s "$p" "$FIX/$t"
done
# go, unshare and ip are stubbed, never resolved: every fixture replaces go and
# unshare with fakes, ip is only probed with `command -v`, and this probe must
# also run on go-less and ip-less hosts.
for t in go unshare ip; do
	printf '#!/bin/sh\nexit 0\n' > "$FIX/$t"
	chmod +x "$FIX/$t"
done

# An inherited absolute GO would bypass the fixture's fake go and run a real
# build outside any netns; probes must also drop forcing/marker env vars from
# the outer environment.
unset GO XPF_REQUIRE_NETNS RUNNER_RAN_MARKER GO_RAN_MARKER

# Mirror the repo layout (test/routing/<leg> + scripts/testguard-run.sh) inside
# $FIX so the real leg exercises its production POSIX runner resolution without
# `dirname` on PATH and invokes a hermetic stub testguard-run.sh instead of the
# host-residue/namespace wrapper (#19570).
REPO="$FIX/repo"
mkdir -p "$REPO/test/routing" "$REPO/scripts"
ln -s "$LEG" "$REPO/test/routing/selftest-rule-dscp_7796.sh"
FIX_LEG="$REPO/test/routing/selftest-rule-dscp_7796.sh"
cat > "$REPO/scripts/testguard-run.sh" <<'EOF'
#!/bin/sh
if [ "${XPF_REQUIRE_NETNS:-}" != "1" ]; then
	echo "stub testguard-run: XPF_REQUIRE_NETNS=1 missing from environment" >&2
	exit 96
fi
if [ "$#" -eq 0 ]; then
	echo "stub testguard-run: usage: testguard-run.sh command [args...]" >&2
	exit 2
fi
case "$1" in
-* | *=*)
	echo "stub testguard-run: unexpected flag or env assignment before command: $1" >&2
	exit 2
	;;
esac
if [ -n "${RUNNER_RAN_MARKER:-}" ]; then
	: > "$RUNNER_RAN_MARKER"
fi
exec "$@"
EOF
chmod +x "$REPO/scripts/testguard-run.sh"

mkfix() {
	name=$1; shift
	d="$FIX/$name"; mkdir -p "$d"
	for t in sh go unshare ip grep sed true cat; do ln -s "$FIX/$t" "$d/$t"; done
	for rm_t in "$@"; do rm -f "$d/$rm_t"; done
	echo "$d"
}

write_fake_unshare() {
	cat > "$1" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
	case "$1" in
	-*) shift ;;
	*) break ;;
	esac
done
exec "$@"
EOF
	chmod +x "$1"
}

write_fake_go() {
	go_rc=${3:-0}
	printf '#!/bin/sh\n: > "%s.ran"\ncat "%s"\nexit %s\n' "$1" "$2" "$go_rc" > "$1"
	chmod +x "$1"
}

write_good_output() {
	cat > "$1" <<'EOF'
=== RUN   TestRuleAddDSCPAcceptedByKernel7796
--- PASS: TestRuleAddDSCPAcceptedByKernel7796 (0.00s)
=== RUN   TestRuleDSCPRoundTripsThroughKernel7796
--- PASS: TestRuleDSCPRoundTripsThroughKernel7796 (0.00s)
=== RUN   TestRuleAddDSCPRejectsLegacyTOS7796
--- PASS: TestRuleAddDSCPRejectsLegacyTOS7796 (0.00s)
=== RUN   TestDSCPZeroIsDistinctFromNoDSCP7796
--- PASS: TestDSCPZeroIsDistinctFromNoDSCP7796 (0.00s)
EOF
}

# 1. Missing ip still runs all four cells; only the two readback SKIPs yield 77.
d=$(mkfix noip ip); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
cat > "$d/canned.txt" <<'EOF'
=== RUN   TestRuleAddDSCPAcceptedByKernel7796
--- PASS: TestRuleAddDSCPAcceptedByKernel7796 (0.00s)
=== RUN   TestRuleDSCPRoundTripsThroughKernel7796
--- SKIP: TestRuleDSCPRoundTripsThroughKernel7796 (0.00s)
=== RUN   TestRuleAddDSCPRejectsLegacyTOS7796
--- PASS: TestRuleAddDSCPRejectsLegacyTOS7796 (0.00s)
=== RUN   TestDSCPZeroIsDistinctFromNoDSCP7796
--- SKIP: TestDSCPZeroIsDistinctFromNoDSCP7796 (0.00s)
EOF
write_fake_go "$d/go" "$d/canned.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 77 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q 'SKIP: iproute2 not found'; then
	ok "missing ip returns 77 after the two readback skips"
else
	bad "missing ip expected 77, got $rc: $out"
fi

# 2. A healthy canned run passes.
d=$(mkfix good); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"; write_good_output "$d/canned.txt"; write_fake_go "$d/go" "$d/canned.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 0 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q 'PASS: all four 7796 kernel cells ran and passed'; then
	ok "canned good run passes"
else
	bad "canned good run expected 0, got $rc: $out"
fi

# 3. A named readback SKIP with ip present must FAIL and name that cell.
d=$(mkfix skip); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
cat > "$d/canned.txt" <<'EOF'
=== RUN   TestRuleAddDSCPAcceptedByKernel7796
--- PASS: TestRuleAddDSCPAcceptedByKernel7796 (0.00s)
=== RUN   TestRuleDSCPRoundTripsThroughKernel7796
--- SKIP: TestRuleDSCPRoundTripsThroughKernel7796 (0.00s)
=== RUN   TestRuleAddDSCPRejectsLegacyTOS7796
--- PASS: TestRuleAddDSCPRejectsLegacyTOS7796 (0.00s)
=== RUN   TestDSCPZeroIsDistinctFromNoDSCP7796
--- PASS: TestDSCPZeroIsDistinctFromNoDSCP7796 (0.00s)
EOF
write_fake_go "$d/go" "$d/canned.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q 'FAIL: TestRuleDSCPRoundTripsThroughKernel7796 SKIPPED' && ! printf '%s\n' "$out" | grep -q 'FAIL: go test exited'; then
	ok "canned readback SKIP fails by cell name"
else
	bad "canned readback SKIP expected named FAIL, got $rc: $out"
fi

# 4. Omitting a guarded cell must FAIL with the did-not-run diagnostic.
d=$(mkfix missing); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
cat > "$d/canned.txt" <<'EOF'
=== RUN   TestRuleAddDSCPAcceptedByKernel7796
--- PASS: TestRuleAddDSCPAcceptedByKernel7796 (0.00s)
=== RUN   TestRuleDSCPRoundTripsThroughKernel7796
--- PASS: TestRuleDSCPRoundTripsThroughKernel7796 (0.00s)
=== RUN   TestRuleAddDSCPRejectsLegacyTOS7796
--- PASS: TestRuleAddDSCPRejectsLegacyTOS7796 (0.00s)
EOF
write_fake_go "$d/go" "$d/canned.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q 'FAIL: TestDSCPZeroIsDistinctFromNoDSCP7796 did not run' && ! printf '%s\n' "$out" | grep -q 'FAIL: go test exited'; then
	ok "canned missing cell fails as did not run"
else
	bad "canned missing cell expected named FAIL, got $rc: $out"
fi

# 5. Pin -json=false in argv even when inherited GOFLAGS requests JSON.
d=$(mkfix jsonflag); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"; write_good_output "$d/canned.txt"
cat > "$d/go" <<'EOF'
#!/bin/sh
: > "$GO_RAN_MARKER"
found=0
for arg do
	[ "$arg" = "-json=false" ] && found=1
done
if [ "$found" -ne 1 ]; then
	echo "FAIL: -json=false missing from go argv"
	exit 23
fi
exec cat "$CANNED_GO_OUTPUT"
EOF
chmod +x "$d/go"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" GO_RAN_MARKER="$d/go.ran" CANNED_GO_OUTPUT="$d/canned.txt" GOFLAGS=-json PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 0 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q 'PASS: all four 7796 kernel cells ran and passed'; then
	ok "-json=false is passed explicitly under GOFLAGS=-json"
else
	bad "-json=false argv guard expected pass, got $rc: $out"
fi
# 6. A go test failure with ip absent must FAIL, never SKIP: the pre-run gate
# and a deleted or reordered rc guard all read this shape as 77.
d=$(mkfix rc1 ip); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
cat > "$d/canned.txt" <<'EOF'
=== RUN   TestRuleAddDSCPAcceptedByKernel7796
--- FAIL: TestRuleAddDSCPAcceptedByKernel7796 (0.00s)
    rule_dscp_kernel_7796_test.go:1: kernel REJECTED a dscp 1 rule: invalid argument
=== RUN   TestRuleDSCPRoundTripsThroughKernel7796
--- SKIP: TestRuleDSCPRoundTripsThroughKernel7796 (0.00s)
=== RUN   TestRuleAddDSCPRejectsLegacyTOS7796
--- PASS: TestRuleAddDSCPRejectsLegacyTOS7796 (0.00s)
=== RUN   TestDSCPZeroIsDistinctFromNoDSCP7796
--- SKIP: TestDSCPZeroIsDistinctFromNoDSCP7796 (0.00s)
EOF
write_fake_go "$d/go" "$d/canned.txt" 1
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q '^FAIL: go test exited 1$' && printf '%s\n' "$out" | grep -q 'kernel REJECTED a dscp 1 rule'; then
	ok "go test failure with missing ip fails instead of skipping"
else
	bad "go test failure with missing ip expected rc 1, got $rc: $out"
fi

# 7. A non-readback SKIP with ip absent must FAIL and name that cell: only
# readback-only skips yield 77.
d=$(mkfix otherskip ip); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
cat > "$d/canned.txt" <<'EOF'
=== RUN   TestRuleAddDSCPAcceptedByKernel7796
--- SKIP: TestRuleAddDSCPAcceptedByKernel7796 (0.00s)
=== RUN   TestRuleDSCPRoundTripsThroughKernel7796
--- SKIP: TestRuleDSCPRoundTripsThroughKernel7796 (0.00s)
=== RUN   TestRuleAddDSCPRejectsLegacyTOS7796
--- PASS: TestRuleAddDSCPRejectsLegacyTOS7796 (0.00s)
=== RUN   TestDSCPZeroIsDistinctFromNoDSCP7796
--- SKIP: TestDSCPZeroIsDistinctFromNoDSCP7796 (0.00s)
EOF
write_fake_go "$d/go" "$d/canned.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q 'FAIL: TestRuleAddDSCPAcceptedByKernel7796 SKIPPED' && ! printf '%s\n' "$out" | grep -q 'FAIL: go test exited'; then
	ok "non-readback SKIP with missing ip fails by cell name"
else
	bad "non-readback SKIP with missing ip expected named FAIL, got $rc: $out"
fi

# 8. A missing cell with ip absent must FAIL as did not run: 77 requires all
# four cells to have run.
d=$(mkfix noipmissing ip); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
cat > "$d/canned.txt" <<'EOF'
=== RUN   TestRuleAddDSCPAcceptedByKernel7796
--- PASS: TestRuleAddDSCPAcceptedByKernel7796 (0.00s)
=== RUN   TestRuleDSCPRoundTripsThroughKernel7796
--- SKIP: TestRuleDSCPRoundTripsThroughKernel7796 (0.00s)
=== RUN   TestRuleAddDSCPRejectsLegacyTOS7796
--- PASS: TestRuleAddDSCPRejectsLegacyTOS7796 (0.00s)
EOF
write_fake_go "$d/go" "$d/canned.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q 'FAIL: TestDSCPZeroIsDistinctFromNoDSCP7796 did not run' && ! printf '%s\n' "$out" | grep -q 'FAIL: go test exited'; then
	ok "missing cell with missing ip fails as did not run"
else
	bad "missing cell with missing ip expected named FAIL, got $rc: $out"
fi

# 9. (#19570) missing or non-executable testguard-run.sh fails closed without running go.
d=$(mkfix norunner); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
write_fake_go "$d/go" /dev/null
mkdir -p "$FIX/repo-norunner/test/routing"
# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
REPO_NORUNNER=$(CDPATH= cd -- "$FIX/repo-norunner" && pwd)
ln -s "$LEG" "$REPO_NORUNNER/test/routing/selftest-rule-dscp_7796.sh"
want_diag="FAIL: testguard runner not found or not executable: $REPO_NORUNNER/scripts/testguard-run.sh"
out_missing=$(PATH="$d" sh "$REPO_NORUNNER/test/routing/selftest-rule-dscp_7796.sh" 2>&1); rc_missing=$?
mkdir -p "$REPO_NORUNNER/scripts"
printf '#!/bin/sh\nexec "$@"\n' > "$REPO_NORUNNER/scripts/testguard-run.sh"
chmod 0644 "$REPO_NORUNNER/scripts/testguard-run.sh"
out_noexec=$(PATH="$d" sh "$REPO_NORUNNER/test/routing/selftest-rule-dscp_7796.sh" 2>&1); rc_noexec=$?
if [ "$rc_missing" -eq 1 ] && [ "$rc_noexec" -eq 1 ] && [ ! -f "$d/go.ran" ] &&
	printf '%s\n' "$out_missing" | grep -qF "$want_diag" &&
	printf '%s\n' "$out_noexec" | grep -qF "$want_diag" &&
	! printf '%s\n' "$out_missing" | grep -q 'FAIL: go test exited' &&
	! printf '%s\n' "$out_noexec" | grep -q 'FAIL: go test exited'; then
	ok "missing or non-executable testguard runner fails closed with explicit diagnostic before running go"
else
	bad "missing/non-executable testguard runner: rc_missing=$rc_missing rc_noexec=$rc_noexec (want 1/1 naming '$want_diag' without running go): missing=$out_missing noexec=$out_noexec"
fi

echo
echo "  rule-dscp probes selftest: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
[ "$PASS" -gt 0 ] || { echo "FAIL: the selftest ran ZERO cells" >&2; exit 1; }
exit 0
