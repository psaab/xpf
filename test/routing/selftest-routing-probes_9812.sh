#!/bin/sh
# selftest-routing-probes_9812.sh — the 9812 forcing leg's tool probes.
#
# WHY: the leg runs `go test` with XPF_REQUIRE_NETNS=1, where a missing tool
# inside the test is a Fatalf, not a skip. So every tool the test can consume
# (go, unshare, ip, bash) must be preflighted by the leg: a deleted probe (or
# a newly consumed tool without one) turns a minimal host from SKIP into a
# false FAIL. This probe runs the REAL 9812 forcing leg against fixture PATHs
# and asserts its contracts. The final seven cells pin its output and -skip
# flags, exercise the by-name, subtest-run/skip, and exit-code guards with
# canned output, and verify fail-closed testguard runner resolution: nothing
# here builds Go or creates a netns.
#
# Hermetic and fast: fixture dirs under mktemp, absolute-path symlinks (a
# `command -v` hit on a shell function is a bare name, and a symlink to a bare
# name dangles), fakes for unshare/go only.
set -u

# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LEG=${1:-$HERE/selftest-routing-kernel_9812.sh}
case "$LEG" in
/*) ;;
*) LEG="$PWD/$LEG" ;;
esac
# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
REAL_RUNNER="$(CDPATH= cd -- "$HERE/../.." && pwd)/scripts/testguard-run.sh"
PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS: $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL: $*"; }

[ -f "$LEG" ] || { echo "FAIL: leg not found: $LEG — every cell below would fail on the harness"; exit 1; }
[ -f "$REAL_RUNNER" ] && [ -x "$REAL_RUNNER" ] || { echo "FAIL: real testguard runner not found or not executable: $REAL_RUNNER"; exit 1; }

# abspath <tool>: the absolute executable path, or failure. `command -v` may
# report a shell function (a bare name); the directory fallbacks cover that,
# and the case filters anything else that is not absolute.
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
# The full tool set; each missing-tool cell deletes one entry. Every link must
# resolve or the cell would fail on the fixture, not the probe.
for t in sh go unshare ip bash grep sed true cat; do
	p=$(abspath "$t") || { echo "FAIL: cannot resolve fixture tool $t"; exit 1; }
	ln -s "$p" "$FIX/$t"
done

# Fixture PATHs must select the fake go, not an inherited absolute GO, and
# probes must not inherit forcing/marker env vars from the outer environment.
unset GO XPF_REQUIRE_NETNS RUNNER_RAN_MARKER GO_RAN_MARKER

# Mirror the repo layout (test/routing/<leg> + scripts/testguard-run.sh) inside
# $FIX so the real leg exercises its production POSIX runner resolution without
# `dirname` on PATH and invokes a hermetic stub testguard-run.sh instead of the
# host-residue/namespace wrapper (#19570).
REPO="$FIX/repo"
mkdir -p "$REPO/test/routing" "$REPO/scripts"
ln -s "$LEG" "$REPO/test/routing/selftest-routing-kernel_9812.sh"
FIX_LEG="$REPO/test/routing/selftest-routing-kernel_9812.sh"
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

# mkfix <name> [missing...]: a fresh fixture dir holding the full set minus
# the named tools. Prints the dir.
mkfix() {
	name=$1; shift
	d="$FIX/$name"; mkdir -p "$d"
	for t in sh go unshare ip bash grep sed true cat; do ln -s "$FIX/$t" "$d/$t"; done
	for rm_t in "$@"; do rm -f "$d/$rm_t"; done
	echo "$d"
}

# write_fake_unshare <path>: an unshare that drops every leading flag and
# execs the rest, so `unshare -rn true` succeeds without any namespace.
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

# write_fake_go <path> <canned> [exit_code]: a go that stamps <path>.ran,
# prints the canned `go test -v` output, and exits exit_code (default 0).
write_fake_go() {
	go_rc=${3:-0}
	printf '#!/bin/sh\n: > "%s.ran"\ncat "%s"\nexit %s\n' "$1" "$2" "$go_rc" > "$1"
	chmod +x "$1"
}

# ── 1. missing go → 77 (via the GO override in an isolated fixture) ──
d=$(mkfix nogo)
out=$(RUNNER_RAN_MARKER="$d/runner.ran" GO=tool-that-does-not-exist-9812 PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 77 ] && [ ! -f "$d/runner.ran" ] && printf '%s\n' "$out" | grep -q "SKIP:" && printf '%s\n' "$out" | grep -q "tool-that-does-not-exist-9812"; then
	ok "missing go SKIPs (77)"
else
	bad "missing go: rc=$rc (want 77/SKIP naming tool-that-does-not-exist-9812): out=$out"
fi

# ── 2. missing bash → 77, not a forced-test FAIL ──
d=$(mkfix nobash bash)
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 77 ] && [ ! -f "$d/runner.ran" ] && printf '%s\n' "$out" | grep -qi "bash"; then
	ok "missing bash SKIPs (77)"
else
	bad "missing bash: rc=$rc out=$out"
fi

# ── 3. missing ip → 77 ──
d=$(mkfix noip ip)
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 77 ] && [ ! -f "$d/runner.ran" ] && printf '%s\n' "$out" | grep -qi "iproute2"; then
	ok "missing ip SKIPs (77)"
else
	bad "missing ip: rc=$rc out=$out"
fi

# ── 4. netns denied → 77 ──
d=$(mkfix nonetns); rm -f "$d/unshare"
printf '#!/bin/sh\nexit 1\n' > "$d/unshare"; chmod +x "$d/unshare"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 77 ] && [ ! -f "$d/runner.ran" ] && printf '%s\n' "$out" | grep -qi "netns"; then
	ok "denied netns SKIPs (77)"
else
	bad "denied netns: rc=$rc out=$out"
fi

# write_full_canned_run <path>: writes a complete passing `go test -v` log
# covering all eight top-level cells and all eight required subtests.
write_full_canned_run() {
	cat > "$1" <<'EOF'
=== RUN   TestNextTableIngressScopeOnRealKernel_9420
--- PASS: TestNextTableIngressScopeOnRealKernel_9420 (0.06s)
=== RUN   TestVRFMissTerminatorOnRealKernel9819
--- PASS: TestVRFMissTerminatorOnRealKernel9819 (0.45s)
=== RUN   TestPBRPrecedesLeakBandsOnRealKernel11319
--- PASS: TestPBRPrecedesLeakBandsOnRealKernel11319 (0.13s)
=== RUN   TestTunnelKeepaliveVRFHeldSourcePeerAlive12083
--- PASS: TestTunnelKeepaliveVRFHeldSourcePeerAlive12083 (0.18s)
=== RUN   TestNextTableKernelProbe16614
--- PASS: TestNextTableKernelProbe16614 (0.02s)
=== RUN   TestNextTableTerminalDefaultsAndCarveouts17970
=== RUN   TestNextTableTerminalDefaultsAndCarveouts17970/ipv4/blackhole
=== RUN   TestNextTableTerminalDefaultsAndCarveouts17970/ipv4/unreachable
=== RUN   TestNextTableTerminalDefaultsAndCarveouts17970/ipv6/blackhole
=== RUN   TestNextTableTerminalDefaultsAndCarveouts17970/ipv6/unreachable
--- PASS: TestNextTableTerminalDefaultsAndCarveouts17970 (0.04s)
    --- PASS: TestNextTableTerminalDefaultsAndCarveouts17970/ipv4/blackhole (0.01s)
    --- PASS: TestNextTableTerminalDefaultsAndCarveouts17970/ipv4/unreachable (0.01s)
    --- PASS: TestNextTableTerminalDefaultsAndCarveouts17970/ipv6/blackhole (0.01s)
    --- PASS: TestNextTableTerminalDefaultsAndCarveouts17970/ipv6/unreachable (0.01s)
=== RUN   TestNextTableFRROmittedStaticDoesNotCreateCarveout17970
=== RUN   TestNextTableFRROmittedStaticDoesNotCreateCarveout17970/IPv4
=== RUN   TestNextTableFRROmittedStaticDoesNotCreateCarveout17970/IPv6
--- PASS: TestNextTableFRROmittedStaticDoesNotCreateCarveout17970 (0.02s)
    --- PASS: TestNextTableFRROmittedStaticDoesNotCreateCarveout17970/IPv4 (0.01s)
    --- PASS: TestNextTableFRROmittedStaticDoesNotCreateCarveout17970/IPv6 (0.01s)
=== RUN   TestNextTableDynamicCarveoutKernel17971
=== RUN   TestNextTableDynamicCarveoutKernel17971/ipv4
=== RUN   TestNextTableDynamicCarveoutKernel17971/ipv6
--- PASS: TestNextTableDynamicCarveoutKernel17971 (0.02s)
    --- PASS: TestNextTableDynamicCarveoutKernel17971/ipv4 (0.01s)
    --- PASS: TestNextTableDynamicCarveoutKernel17971/ipv6 (0.01s)
PASS
ok  	github.com/psaab/xpf/pkg/routing	0.646s
EOF
}

# ── 5. -json=false and -skip '' stay pinned against inherited GOFLAGS ──
d=$(mkfix jsonflag); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
write_full_canned_run "$d/canned.txt"
cat > "$d/go" <<'EOF'
#!/bin/sh
: > "$GO_RAN_MARKER"
found_json=0
found_skip=0
while [ "$#" -gt 0 ]; do
	case "$1" in
	-json=false) found_json=1 ;;
	-skip=) found_skip=1 ;;
	-skip)
		if [ "$#" -ge 2 ] && [ -z "$2" ]; then
			found_skip=1
			shift
		fi
		;;
	esac
	shift
done
if [ "$found_json" -ne 1 ]; then
	echo "FAIL: -json=false missing from go argv"
	exit 23
fi
if [ "$found_skip" -ne 1 ]; then
	echo "FAIL: -skip '' missing from go argv"
	exit 24
fi
exec cat "$CANNED_GO_OUTPUT"
EOF
chmod +x "$d/go"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" GO_RAN_MARKER="$d/go.ran" CANNED_GO_OUTPUT="$d/canned.txt" GOFLAGS='-json -skip=ipv4' PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 0 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q "all eight routing kernel cells ran and passed"; then
	ok "-json=false and -skip '' are passed explicitly under GOFLAGS='-json -skip=ipv4'"
else
	bad "-json=false/-skip '' argv guard expected pass, got $rc: $out"
fi

# ── 6. positive control: probes pass and the guard parses a good run ──
d=$(mkfix ok); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
write_full_canned_run "$d/canned.txt"
write_fake_go "$d/go" "$d/canned.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 0 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q "all eight routing kernel cells ran and passed"; then
	ok "positive control: good canned run passes the guard"
else
	bad "positive control: rc=$rc out=$out"
fi

# ── 7. guard control: a run where the kernel cells never ran must FAIL ──
d=$(mkfix norun); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
cat > "$d/canned.txt" <<'EOF'
=== RUN   TestSomethingElse
--- PASS: TestSomethingElse (0.00s)
PASS
ok  	github.com/psaab/xpf/pkg/routing	0.010s
EOF
write_fake_go "$d/go" "$d/canned.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q "did not run" && printf '%s\n' "$out" | grep -q "TestSomethingElse" && ! printf '%s\n' "$out" | grep -q "FAIL: go test exited"; then
	ok "guard control: rotted predicate FAILs by name"
else
	bad "guard control: rc=$rc out=$out"
fi

# ── 8. exit-code guard: nonzero go exit over a full PASS list must FAIL ──
d=$(mkfix gofail); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
write_full_canned_run "$d/canned.txt"
write_fake_go "$d/go" "$d/canned.txt" 1
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] && printf '%s\n' "$out" | grep -q '^FAIL: go test exited 1$' && ! printf '%s\n' "$out" | grep -q "did not run" && ! printf '%s\n' "$out" | grep -q "SKIPPED"; then
	ok "exit-code guard: nonzero go exit fails despite a full PASS list"
else
	bad "exit-code guard: rc=$rc out=$out"
fi

# ── 9. (#19570) missing or non-executable testguard-run.sh fails closed ──
d=$(mkfix norunner); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
write_fake_go "$d/go" /dev/null
mkdir -p "$FIX/repo-norunner/test/routing"
# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
REPO_NORUNNER=$(CDPATH= cd -- "$FIX/repo-norunner" && pwd)
ln -s "$LEG" "$REPO_NORUNNER/test/routing/selftest-routing-kernel_9812.sh"
want_diag="FAIL: testguard runner not found or not executable: $REPO_NORUNNER/scripts/testguard-run.sh"
out_missing=$(PATH="$d" sh "$REPO_NORUNNER/test/routing/selftest-routing-kernel_9812.sh" 2>&1); rc_missing=$?
mkdir -p "$REPO_NORUNNER/scripts"
printf '#!/bin/sh\nexec "$@"\n' > "$REPO_NORUNNER/scripts/testguard-run.sh"
chmod 0644 "$REPO_NORUNNER/scripts/testguard-run.sh"
out_noexec=$(PATH="$d" sh "$REPO_NORUNNER/test/routing/selftest-routing-kernel_9812.sh" 2>&1); rc_noexec=$?
if [ "$rc_missing" -eq 1 ] && [ "$rc_noexec" -eq 1 ] && [ ! -f "$d/go.ran" ] &&
	printf '%s\n' "$out_missing" | grep -qF "$want_diag" &&
	printf '%s\n' "$out_noexec" | grep -qF "$want_diag" &&
	! printf '%s\n' "$out_missing" | grep -q "FAIL: go test exited" &&
	! printf '%s\n' "$out_noexec" | grep -q "FAIL: go test exited"; then
	ok "missing or non-executable testguard runner fails closed with explicit diagnostic before running go"
else
	bad "missing/non-executable testguard runner: rc_missing=$rc_missing rc_noexec=$rc_noexec (want 1/1 naming '$want_diag' without running go): missing=$out_missing noexec=$out_noexec"
fi

# ── 10. (#19439) subtest SKIP under passing parent must still FAIL ──
d=$(mkfix subskip); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
write_full_canned_run "$d/canned.txt"
sed 's|--- PASS: TestNextTableTerminalDefaultsAndCarveouts17970/ipv4/blackhole (0.01s)|--- SKIP: TestNextTableTerminalDefaultsAndCarveouts17970/ipv4/blackhole (0.00s)|' "$d/canned.txt" > "$d/canned-skip.txt"
write_fake_go "$d/go" "$d/canned-skip.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] &&
	printf '%s\n' "$out" | grep -q "FAIL: TestNextTableTerminalDefaultsAndCarveouts17970 SKIPPED under XPF_REQUIRE_NETNS=1" &&
	! printf '%s\n' "$out" | grep -q "did not run" &&
	! printf '%s\n' "$out" | grep -q "FAIL: go test exited"; then
	ok "subtest-skip guard: indented subtest SKIP fails even when parent reports PASS"
else
	bad "subtest-skip guard: rc=$rc out=$out"
fi

# ── 11. (#19439) missing required IPv4 subtest must FAIL despite passing parent ──
d=$(mkfix submissing); rm -f "$d/unshare" "$d/go"
write_fake_unshare "$d/unshare"
write_full_canned_run "$d/canned.txt"
grep -v 'TestNextTableDynamicCarveoutKernel17971/ipv4' "$d/canned.txt" > "$d/canned-missing.txt"
write_fake_go "$d/go" "$d/canned-missing.txt"
out=$(RUNNER_RAN_MARKER="$d/runner.ran" PATH="$d" sh "$FIX_LEG" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && [ -f "$d/runner.ran" ] && [ -f "$d/go.ran" ] &&
	printf '%s\n' "$out" | grep -q "FAIL: TestNextTableDynamicCarveoutKernel17971/ipv4 did not run" &&
	! printf '%s\n' "$out" | grep -q "SKIPPED" &&
	! printf '%s\n' "$out" | grep -q "FAIL: go test exited"; then
	ok "subtest-run guard: omitted IPv4 subtest fails even when parent reports PASS"
else
	bad "subtest-run guard: rc=$rc out=$out"
fi

echo
echo "  routing-probes selftest: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
[ "$PASS" -gt 0 ] || { echo "FAIL: the selftest ran ZERO cells" >&2; exit 1; }
exit 0
