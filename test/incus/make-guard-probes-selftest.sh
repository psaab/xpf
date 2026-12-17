#!/bin/sh
# make-guard-probes-selftest.sh — pin the -json=false argv contract of the
# two privileged Makefile legs that scan `^=== RUN` text (#12599).
#
# test-memlock-guards and test-shim-run run `go test -v` and then require
# every guarded test name to appear as a plain-text `=== RUN` line. An
# inherited GOFLAGS=-json flips the stream to JSON records, so every cell
# false-reds as "did not run" — the #12519 defect class. The legs therefore
# pin -json=false explicitly.
#
# These fixtures prove that behaviourally, never by grepping the Makefile
# for the flag text (#12587 F1: a text grep is wrong in both directions —
# a comment satisfies it, a constructed flag defeats it). A fake `go`
# (passed as `GO="$FIX/go"` so neither an inherited GO env var nor
# Makefile's HOST_BIN_SHIMS PATH prefix under #18038/#19084 diverts the
# stub through testguard-run.sh) exits 23 unless -json=false is in its
# actual argv, then prints canned RUN lines for every name the invoked
# leg censuses.
#
# Hermetic: no Go build, no BPF, no root. A fake `id` answers 0 to `-u`
# so the legs' root gate passes without privilege; the fake `go` never
# executes a real test.
set -u

# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1007  # same CDPATH-clearing idiom
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
MAKEFILE="$ROOT/Makefile"
PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS: $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL: $*"; }

[ -f "$MAKEFILE" ] || { echo "FAIL: Makefile not found: $MAKEFILE"; exit 1; }
command -v make >/dev/null 2>&1 || { echo "SKIP: make not installed"; exit 77; }

# Pass GO="$FIX/go" explicitly so both an inherited GO env var and
# Makefile's HOST_BIN_SHIMS PATH prefix (#18038) cannot divert the
# hermetic fake-go argv probe through testguard-run.sh (#19084).
unset GO

FIX=$(mktemp -d); trap 'rm -rf "$FIX"' EXIT

# Canned output: every name either leg censuses, derived with the same
# pipelines the Makefile recipes use, so a renamed guard or new shim test
# file moves the fixture with the gate instead of silently uncoupling from it.
CANNED="$FIX/canned.txt"
SHIM_FILES=$(awk '{ line = $0; sub(/\/\/.*/, "", line); if (!seen[FILENAME] && line ~ /(loadUserspaceXDPTestCollection|runUserspaceXDPTestPacket|ebpf\.NewCollection(WithOptions)?)\(/) { seen[FILENAME]=1; print FILENAME } }' "$ROOT"/pkg/dataplane/userspace/*_test.go | sort)
[ -n "$SHIM_FILES" ] || { echo "FAIL: derived NO shim test files — fixture would prove nothing"; exit 1; }
{
	sed -n 's/.*Test: "\(Test[A-Za-z0-9_]*\)".*/\1/p' "$ROOT/pkg/memlockcensus/registry.go"
	printf '%s\n' "$SHIM_FILES" | while IFS= read -r f; do
		grep -oE '^func Test[A-Za-z0-9_]+\([^)]*\*testing\.T\)' "$f" | sed -e 's/^func //' -e 's/(.*//'
	done
} | sort -u | while IFS= read -r n; do
	printf '=== RUN   %s\n--- PASS: %s (0.00s)\n' "$n" "$n"
done > "$CANNED"
[ -s "$CANNED" ] || { echo "FAIL: derived NO canned test names — fixture would prove nothing"; exit 1; }
printf 'PASS\nok  \tfake\t0.001s\n' >> "$CANNED"

# Fake id: only `-u` is answered (0, root); anything else delegates.
cat > "$FIX/id" <<'EOF'
#!/bin/sh
if [ "$1" = "-u" ]; then echo 0; exit 0; fi
exec /usr/bin/id "$@"
EOF

# write_fake_go <path> <check|reject>: check exits 23 unless -json=false
# is in argv, then prints the canned output; reject always exits 23,
# simulating the argv the check fake sees when the pin is removed.
write_fake_go() {
	if [ "$2" = "reject" ]; then
		printf '#!/bin/sh\necho "FAIL: -json=false missing from go argv" >&2\nexit 23\n' > "$1"
	else
		cat > "$1" <<'EOF'
#!/bin/sh
if [ -n "${FAKE_GO_ARGV_LOG:-}" ]; then
	printf '%s\n' "$@" > "$FAKE_GO_ARGV_LOG"
fi
found=0
for arg do
	[ "$arg" = "-json=false" ] && found=1
done
if [ "$found" -ne 1 ]; then
	echo "FAIL: -json=false missing from go argv" >&2
	exit 23
fi
exec cat "$CANNED_GO_OUTPUT"
EOF
	fi
	chmod +x "$1"
}
chmod +x "$FIX/id"

# run_leg <target>: run one Makefile leg against the fixture PATH under
# an inherited GOFLAGS=-json. Prints output; rc is the leg's.
run_leg() {
	# shellcheck disable=SC1007  # MAKEFLAGS= clears inherited make flags
	(cd "$ROOT" && CANNED_GO_OUTPUT="$CANNED" GOFLAGS=-json MAKEFLAGS= \
		PATH="$FIX:$PATH" make "$1" GO="$FIX/go" 2>&1)
}

# ── 1. test-shim-run passes -json=false under GOFLAGS=-json ──
write_fake_go "$FIX/go" check
ARGV_LOG="$FIX/shim-argv.txt"
out=$(FAKE_GO_ARGV_LOG="$ARGV_LOG" run_leg test-shim-run); rc=$?
if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q '^=== RUN'; then
	ok "test-shim-run: -json=false is passed explicitly under GOFLAGS=-json"
else
	bad "test-shim-run argv guard expected pass, got $rc: $out"
fi

# ── 1b. #17308: test-shim-run dynamically discovers shim callers outside the old 7-file list ──
if grep -q 'TestUserspaceXDPDegradedCtrlDisabledDropsTransit' "$ARGV_LOG" &&
	grep -q 'TestUserspaceXDPLandSessionMissDropped13953' "$ARGV_LOG" &&
	grep -q 'TestUserspaceXDPProxyNDP16660' "$ARGV_LOG" &&
	grep -q 'TestFragmentHarnessInstrumentIsAlive' "$ARGV_LOG"; then
	ok "test-shim-run: -run regex dynamically covers shim callers across all pkg/dataplane/userspace files"
else
	bad "test-shim-run: -run regex missed dynamically discovered shim callers: $(cat "$ARGV_LOG")"
fi

# ── 1c. #17308: adding a helper-calling test file changes the executed set with NO Makefile edit ──
SHIM_FX="$FIX/shim-pkg"
mkdir -p "$SHIM_FX"
cat > "$SHIM_FX/a_test.go" <<'EOF'
package userspace
func TestSyntheticShimAlpha(t *testing.T) { _ = loadUserspaceXDPTestCollection(nil) }
EOF
cat > "$SHIM_FX/comment_only_test.go" <<'EOF'
package userspace
// loadUserspaceXDPTestCollection(nil) — comment mention only, must not be selected
func TestSyntheticCommentOnly(t *testing.T) {}
EOF
CANNED_FX="$FIX/canned-fx.txt"
printf '=== RUN   TestSyntheticShimAlpha\n--- PASS: TestSyntheticShimAlpha (0.00s)\nPASS\n' > "$CANNED_FX"
ARGV_FX1="$FIX/shim-fx1.txt"
out=$(cd "$ROOT" && FAKE_GO_ARGV_LOG="$ARGV_FX1" CANNED_GO_OUTPUT="$CANNED_FX" GOFLAGS=-json MAKEFLAGS='' \
	PATH="$FIX:$PATH" make test-shim-run GO="$FIX/go" SHIM_TEST_DIR="$SHIM_FX" 2>&1); rc=$?
if [ "$rc" -eq 0 ] && grep -q 'TestSyntheticShimAlpha' "$ARGV_FX1" && ! grep -q 'TestSyntheticCommentOnly' "$ARGV_FX1"; then
	ok "test-shim-run: fixture selects helper caller and excludes comment-only file"
else
	bad "test-shim-run: fixture initial discovery failed (rc=$rc): $out"
fi

cat > "$SHIM_FX/b_test.go" <<'EOF'
package userspace
func TestSyntheticShimBeta(t *testing.T) { _ = runUserspaceXDPTestPacket(nil, nil, nil) }
EOF
printf '=== RUN   TestSyntheticShimBeta\n--- PASS: TestSyntheticShimBeta (0.00s)\n' >> "$CANNED_FX"
ARGV_FX2="$FIX/shim-fx2.txt"
out=$(cd "$ROOT" && FAKE_GO_ARGV_LOG="$ARGV_FX2" CANNED_GO_OUTPUT="$CANNED_FX" GOFLAGS=-json MAKEFLAGS='' \
	PATH="$FIX:$PATH" make test-shim-run GO="$FIX/go" SHIM_TEST_DIR="$SHIM_FX" 2>&1); rc=$?
if [ "$rc" -eq 0 ] && grep -q 'TestSyntheticShimAlpha' "$ARGV_FX2" && grep -q 'TestSyntheticShimBeta' "$ARGV_FX2"; then
	ok "test-shim-run: adding a runUserspaceXDPTestPacket caller extends -run with no Makefile edit"
else
	bad "test-shim-run: adding a second helper-calling file did not extend -run (rc=$rc): $out"
fi

# ── 1d. #17308: empty shim directory fails closed ──
EMPTY_FX="$FIX/empty-pkg"
mkdir -p "$EMPTY_FX"
out=$(cd "$ROOT" && CANNED_GO_OUTPUT="$CANNED_FX" GOFLAGS=-json MAKEFLAGS='' \
	PATH="$FIX:$PATH" make test-shim-run GO="$FIX/go" SHIM_TEST_DIR="$EMPTY_FX" 2>&1); rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'derived NO shim test files'; then
	ok "test-shim-run: fails closed when zero shim test files match"
else
	bad "test-shim-run: expected fail-closed on empty shim dir, got rc=$rc: $out"
fi

# ── 1e. #17308: helper-calling file with zero func Test*(*testing.T) (incl. TestMain) fails closed ──
NOTEST_FX="$FIX/no-tests-pkg"
mkdir -p "$NOTEST_FX"
cat > "$NOTEST_FX/helper_only_test.go" <<'EOF'
package userspace
func TestMain(m *testing.M) {}
func helperOnly() { _ = runUserspaceXDPTestPacket(nil, nil, nil) }
EOF
out=$(cd "$ROOT" && CANNED_GO_OUTPUT="$CANNED_FX" GOFLAGS=-json MAKEFLAGS='' \
	PATH="$FIX:$PATH" make test-shim-run GO="$FIX/go" SHIM_TEST_DIR="$NOTEST_FX" 2>&1); rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'derived NO Test functions'; then
	ok "test-shim-run: fails closed when shim helper files define zero Test(*testing.T) functions (excluding TestMain)"
else
	bad "test-shim-run: expected fail-closed on 0-test shim dir, got rc=$rc: $out"
fi

# ── 2. test-memlock-guards passes -json=false under GOFLAGS=-json ──
out=$(run_leg test-memlock-guards); rc=$?
if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q 'every registered guard executed'; then
	ok "test-memlock-guards: -json=false is passed explicitly under GOFLAGS=-json"
else
	bad "test-memlock-guards argv guard expected pass, got $rc: $out"
fi

# ── 3. negative control: a go that rejects the argv (the shape the check
# fake produces when the pin is removed) must red the shim leg, never
# pass silently on canned output it never printed.
write_fake_go "$FIX/go" reject
out=$(run_leg test-shim-run); rc=$?
if [ "$rc" -ne 0 ]; then
	ok "test-shim-run: go exit 23 (missing -json=false) fails the leg"
else
	bad "test-shim-run expected failure when go rejects argv, got 0: $out"
fi

# ── 4. negative control, memlock leg: same rejection must red it too.
out=$(run_leg test-memlock-guards); rc=$?
if [ "$rc" -ne 0 ]; then
	ok "test-memlock-guards: go exit 23 (missing -json=false) fails the leg"
else
	bad "test-memlock-guards expected failure when go rejects argv, got 0: $out"
fi

# ── 5–8. #20867: package-qualified PASS, -short=false pin, top-level/subtest SKIP rejection, helper-only summary ──
REG_20867="$FIX/registry-20867.go"
cat > "$REG_20867" <<'EOF'
package memlockcensus
var Registry = []Site{
	{File: "pkg/alpha/a_test.go", Test: "TestGuardAlpha"},
	{File: "pkg/beta/b_test.go", Test: "TestGuardBeta"},
	{File: "pkg/beta/helper_test.go", Test: "newHelperBeta"},
}
EOF

GO_20867="$FIX/go-20867"
cat > "$GO_20867" <<'EOF'
#!/bin/sh
has_json=0; has_short=0; pkg=""
for arg do
	[ "$arg" = "-json=false" ] && has_json=1
	[ "$arg" = "-short=false" ] && has_short=1
	pkg="$arg"
done
if [ "$has_json" -ne 1 ] || [ "$has_short" -ne 1 ]; then
	echo "FAIL: missing -json=false ($has_json) or -short=false ($has_short)" >&2
	exit 23
fi
case "${CASE_20867}:$pkg" in
	pass:./pkg/alpha)
		printf '=== RUN   TestGuardAlpha\n--- PASS: TestGuardAlpha (0.00s)\n=== RUN   TestGuardAlphaExtra\n--- SKIP: TestGuardAlphaExtra (0.00s)\nPASS\nok  \tpkg/alpha\t0.001s\n'
		;;
	pass:./pkg/beta)
		printf '=== RUN   TestGuardBeta\n--- PASS: TestGuardBeta (0.00s)\nPASS\nok  \tpkg/beta\t0.001s\n'
		;;
	topskip:./pkg/alpha)
		printf '=== RUN   TestGuardAlpha\n--- SKIP: TestGuardAlpha (0.00s)\nPASS\nok  \tpkg/alpha\t0.001s\n'
		;;
	topskip:./pkg/beta)
		printf '=== RUN   TestGuardBeta\n--- PASS: TestGuardBeta (0.00s)\nPASS\nok  \tpkg/beta\t0.001s\n'
		;;
	subskip:./pkg/alpha)
		printf '=== RUN   TestGuardAlpha\n=== RUN   TestGuardAlpha/sub\n    --- SKIP: TestGuardAlpha/sub (0.00s)\n--- PASS: TestGuardAlpha (0.00s)\nPASS\nok  \tpkg/alpha\t0.001s\n'
		;;
	subskip:./pkg/beta)
		printf '=== RUN   TestGuardBeta\n--- PASS: TestGuardBeta (0.00s)\nPASS\nok  \tpkg/beta\t0.001s\n'
		;;
	wrongpkg:./pkg/alpha)
		printf '=== RUN   TestGuardBeta\n--- PASS: TestGuardBeta (0.00s)\nPASS\nok  \tpkg/alpha\t0.001s\n'
		;;
	wrongpkg:./pkg/beta)
		printf '=== RUN   TestGuardAlpha\n--- PASS: TestGuardAlpha (0.00s)\nPASS\nok  \tpkg/beta\t0.001s\n'
		;;
	missing:./pkg/alpha)
		printf 'PASS\nok  \tpkg/alpha\t0.001s\n'
		;;
	missing:./pkg/beta)
		printf '=== RUN   TestGuardBeta\n--- PASS: TestGuardBeta (0.00s)\nPASS\nok  \tpkg/beta\t0.001s\n'
		;;
	*)
		printf 'PASS\nok  \t%s\t0.001s\n' "$pkg"
		;;
esac
exit 0
EOF
chmod +x "$GO_20867"

run_20867() {
	# shellcheck disable=SC1007  # MAKEFLAGS= clears inherited make flags
	(cd "$ROOT" && CASE_20867="$1" GOFLAGS="-short -json" MAKEFLAGS= \
		PATH="$FIX:$PATH" make test-memlock-guards GO="$GO_20867" MEMLOCK_REGISTRY="$REG_20867" 2>&1)
}

out=$(run_20867 pass); rc=$?
if [ "$rc" -eq 0 ] &&
	printf '%s\n' "$out" | grep -q 'helper-only registry rows (1' &&
	printf '%s\n' "$out" | grep -q 'pkg/beta/helper_test.go:newHelperBeta' &&
	printf '%s\n' "$out" | grep -q 'every registered guard executed (2 Test guards passed; 1 helper-only rows reported separately)'; then
	ok "test-memlock-guards: pins -short=false under GOFLAGS=-short, ignores prefix-sibling SKIP, and reports helper-only rows separately"
else
	bad "test-memlock-guards #20867 pass control failed (rc=$rc): $out"
fi

out=$(run_20867 topskip); rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'did not PASS' && printf '%s\n' "$out" | grep -q './pkg/alpha:TestGuardAlpha'; then
	ok "test-memlock-guards: top-level RUN+SKIP with exit 0 fails closed"
else
	bad "test-memlock-guards #20867 top-level SKIP should fail (rc=$rc): $out"
fi

out=$(run_20867 subskip); rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'did not PASS' && printf '%s\n' "$out" | grep -q './pkg/alpha:TestGuardAlpha'; then
	ok "test-memlock-guards: indented subtest SKIP under passing parent fails closed"
else
	bad "test-memlock-guards #20867 subtest SKIP should fail (rc=$rc): $out"
fi

out=$(run_20867 wrongpkg); rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q './pkg/alpha:TestGuardAlpha' && printf '%s\n' "$out" | grep -q './pkg/beta:TestGuardBeta'; then
	ok "test-memlock-guards: wrong-package PASS is rejected (package-qualified)"
else
	bad "test-memlock-guards #20867 wrong-package PASS should fail (rc=$rc): $out"
fi

out=$(run_20867 missing); rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'did not run' && printf '%s\n' "$out" | grep -q './pkg/alpha:TestGuardAlpha'; then
	ok "test-memlock-guards: missing RUN line remains fatal"
else
	bad "test-memlock-guards #20867 missing RUN should fail (rc=$rc): $out"
fi

echo
echo "  make-guard probes selftest: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
[ "$PASS" -gt 0 ] || { echo "FAIL: the selftest ran ZERO cells" >&2; exit 1; }
exit 0
