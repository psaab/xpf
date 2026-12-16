#!/usr/bin/env bash
# Self-test for scripts/go-skip-census.sh (#9052 item 4). Hermetic: a synthetic
# tree of _test.go fixtures, no repo scan, no network.
#
# THE CELLS THAT MATTER ARE THE POSITIVE CONTROLS. A census is a gate, and a
# gate that cannot be made to FAIL is indistinguishable from one that examines
# nothing — which is the defect this whole issue is about. So every claim below
# is paired with a fixture the census MUST reject.
set -u
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "PASS: $*"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL: $*"; }

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# The census script must EXIST before any cell runs. Without this, a missing
# path makes every `rc != 0` positive control below pass for the wrong reason
# — a control that fires on the harness rather than on the subject is not a
# control. Measured: it scored 3 false PASSes before this guard was added.
[ -f "$ROOT/scripts/go-skip-census.sh" ] || {
	echo "FAIL: $ROOT/scripts/go-skip-census.sh not found — every positive"
	echo "      control below would pass on the missing file instead of on the census."
	exit 1
}
# python3 is the census engine; without it the script under test exits 77, and
# every cell below would fail on the harness rather than on the subject.
if ! command -v python3 >/dev/null 2>&1; then
	echo "SKIP: python3 not installed — cannot run the census self-test"
	exit 77
fi
# #16477: TMPDIR is the caller's (CI: $RUNNER_TEMP via Makefile ?= is
# uncreatable there, so the workflow now exports a runner-local TMPDIR);
# fail loudly instead of running fixtures at "/<name>".
WORK=$(mktemp -d) || { echo "FATAL: mktemp -d failed (TMPDIR=${TMPDIR:-unset})" >&2; exit 2; }
[ -n "$WORK" ] && [ -d "$WORK" ] || { echo "FATAL: work dir not created: '$WORK'" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/pkg/alpha" "$WORK/pkg/beta"

cat > "$WORK/pkg/alpha/a_test.go" <<'GO'
package alpha
func TestOne(t *testing.T)   { t.Skip("needs root to write /etc/shadow") }
func TestTwo(t *testing.T)   { t.Skip("running as root: the 0000 dir is readable") }
func TestThree(t *testing.T) { t.Skip("no incus binary in this environment") }
GO
cat > "$WORK/pkg/beta/b_test.go" <<'GO'
package beta
func TestFour(t *testing.T) { t.SkipNow() }
func TestFive(t *testing.T) { t.Skip(someReason) }
GO

FLOORS="$WORK/floors"
run_census() { ( GO_SKIP_ROOT="$WORK" GO_SKIP_DIRS=pkg GO_SKIP_FLOORS="$FLOORS" \
	sh "$ROOT/scripts/go-skip-census.sh" 2>&1 ); }

# ── 1. Classification, including BOTH directions of privilege dependence ──
cat > "$FLOORS" <<'F'
total = 5
priv-absent = 1
priv-present = 1
other = 1
unparsed = 2
F
out=$(run_census); rc=$?
[ "$rc" = "0" ] && ok "a tree matching its floors is OK" || { bad "clean tree failed: $out"; }
echo "$out" | grep -qE "^ +priv-absent +1( |$)" && ok "a 'needs root' skip lands in priv-absent" ||
	bad "priv-absent misclassified"
echo "$out" | grep -qE "^ +priv-present +1( |$)" && ok "a 'running as root' skip lands in priv-present — the INVERSE direction, which a single 'root-gated' bucket would hide" ||
	bad "priv-present misclassified"
echo "$out" | grep -q "NO SINGLE RUN EXAMINES" &&
	ok "the census states that no single run examines both privilege groups" ||
	bad "the census does not report the two-direction finding"

# ── 2. THE LOAD-BEARING ONE: what it cannot parse is COUNTED, not dropped ──
# t.SkipNow() has no message by construction; t.Skip(someReason) has a
# non-literal one. A census that silently dropped these would shrink its own
# population exactly where somebody wrote something unusual.
echo "$out" | grep -qE "^ +unparsed +2( |$)" &&
	ok "SkipNow() and a non-literal message are COUNTED in a named 'unparsed' bucket, not dropped" ||
	bad "unparsed bucket is wrong — a dropped site is a silently shrinking population"
echo "$out" | grep -q "t.SkipNow() carries no message" &&
	ok "the unparsed sites are listed BY NAME, so an auditor can see what was not classified" ||
	bad "unparsed sites are not named"

# ── 3. POSITIVE CONTROL: a NEW skip must red. This is the subject mutation ──
cat >> "$WORK/pkg/beta/b_test.go" <<'GO'
func TestSix(t *testing.T) { t.Skip("a brand new unexplained skip") }
GO
out=$(run_census); rc=$?
[ "$rc" != "0" ] && ok "positive control: a NEW skip reds the census" ||
	bad "a new skip did NOT red the census — it reports a clean board for a subject the suite stopped examining"
echo "$out" | grep -q "total grew 5 -> 6" && ok "the failure names the delta" || bad "no delta in the failure"

# ── 4. POSITIVE CONTROL: good news must red too, or a fix is never banked ──
sed -i 's/func TestSix.*$//' "$WORK/pkg/beta/b_test.go"
sed -i 's/^total = 5/total = 9/' "$FLOORS"
out=$(run_census); rc=$?
[ "$rc" != "0" ] && ok "positive control: a floor left LOOSE reds as GOOD NEWS" ||
	bad "a loose floor passed — that is exactly the room the next regression hides in"
echo "$out" | grep -q "GOOD NEWS" && ok "the good-news branch is labelled as such" || bad "good news not labelled"

# ── 5. POSITIVE CONTROL: an UNDECLARED bucket must red, not default to zero ──
sed -i 's/^total = 9/total = 5/' "$FLOORS"
sed -i '/^unparsed/d' "$FLOORS"
out=$(run_census); rc=$?
[ "$rc" != "0" ] && ok "positive control: a bucket with no declared floor reds" ||
	bad "an undeclared bucket passed — it would ratchet against nothing"
echo "$out" | grep -q "no floor declared for 'unparsed'" &&
	ok "the failure names the undeclared bucket" || bad "undeclared bucket not named"

# ── 6. An EMPTY sweep is not a pass ──
# Cell 5 left $FLOORS without an `unparsed` line; restore the complete floors
# so this cell fails (or passes) on the EMPTY SWEEP, not on the missing
# declaration.
cat > "$FLOORS" <<'F'
total = 5
priv-absent = 1
priv-present = 1
other = 1
unparsed = 2
F
mkdir -p "$WORK/empty"
out=$( GO_SKIP_ROOT="$WORK" GO_SKIP_DIRS=empty GO_SKIP_FLOORS="$FLOORS" \
	sh "$ROOT/scripts/go-skip-census.sh" 2>&1 ); rc=$?
[ "$rc" != "0" ] && ok "an empty sweep FAILS rather than passing over nothing" ||
	bad "an empty sweep passed — a census that sweeps nothing and reports a clean board"
echo "$out" | grep -q "0 skip call sites" &&
	ok "an empty scan reports 0 rather than silently succeeding on a population it never found" ||
	bad "empty scan output is not explicit: $out"
echo "$out" | grep -q "GOOD NEWS" &&
	ok "the empty sweep fails through the shrink branch" ||
	bad "empty sweep did not report GOOD NEWS: $out"

# ── 7. Comment prose is not a call site ──
# A `t.Skip(` mentioned in `//` or `/* */` prose (or commented out) must not
# count: the census was coupled to prose — rewording one memlockcensus comment
# moved the total. Strings match first, so the URL one-liners below pin the
# other direction: a `//` inside a literal must not hide a REAL call.
mkdir -p "$WORK/pkg/gamma"
cat > "$WORK/pkg/gamma/g_test.go" <<'GO'
package gamma
// t.Skip("line-comment prose is not a call") and t.SkipNow() neither
/* t.Skip("block-comment prose is not a call") */
/*
t.Skip("a call inside a multi-line block is still prose")
*/
// func TestDead(t *testing.T) { t.Skip("commented-out code is not a call") }
func TestG(t *testing.T) {
	u := "http://example.com/x"
	_ = u
	t.Skip("needs the gamma fixture") // trailing prose: t.Skip("not a second call")
}
func TestH(t *testing.T) { _ = "http://x"; t.Skip("a same-line URL must not hide a real call") }
GO
cat > "$WORK/gfloors" <<'F'
total = 2
priv-absent = 0
priv-present = 0
other = 2
unparsed = 0
F
out=$( GO_SKIP_ROOT="$WORK" GO_SKIP_DIRS=pkg/gamma GO_SKIP_FLOORS="$WORK/gfloors" \
	sh "$ROOT/scripts/go-skip-census.sh" 2>&1 ); rc=$?
[ "$rc" = "0" ] && ok "comment prose is not counted (//, /* */, commented-out code)" ||
	bad "comment prose moved the census: $out"
echo "$out" | grep -q "2 skip call sites" && ok "both real calls still counted" ||
	bad "a real call went missing: $out"

# ── 8. String-literal contents are not a call site (#16474) ──
# A test may pin the ABSENCE of a skip by quoting it in a string literal
# (pkg/nfqueue/measure_gate_16436_test.go asserts harness_test.go does not
# contain `t.Skip("netns child completed")`). That quoted text is a fixture,
# not a call site: counting it banks a phantom skip and re-reds the census
# on a tree whose real skip was removed. The paired real call on the next
# line pins the other direction: blanking strings must not hide a genuine
# call, and its message must still classify (recovered from the original
# source at the same offset).
mkdir -p "$WORK/pkg/delta"
cat > "$WORK/pkg/delta/d_test.go" <<'GO'
package delta
func TestD(t *testing.T) {
	if strings.Contains(src, `t.Skip("netns child completed")`) { t.Fatal("x") }
	_ = "t.Skip(\"also just quoted text\")"
	t.Skip("needs root for the delta fixture")
}
GO
cat > "$WORK/dfloors" <<'F'
total = 1
priv-absent = 1
priv-present = 0
other = 0
unparsed = 0
F
out=$( GO_SKIP_ROOT="$WORK" GO_SKIP_DIRS=pkg/delta GO_SKIP_FLOORS="$WORK/dfloors" \
	sh "$ROOT/scripts/go-skip-census.sh" 2>&1 ); rc=$?
[ "$rc" = "0" ] && ok "string-literal contents are not counted (quoted t.Skip fixture)" ||
	bad "a quoted t.Skip moved the census: $out"
echo "$out" | grep -q "1 skip call sites" && ok "only the real delta call is counted" ||
	bad "string-literal cell counted the wrong population: $out"
echo "$out" | grep -qE "^ +priv-absent +1( |$)" && ok "the real call's message still classifies from the original source" ||
	bad "the real call behind blanked strings was misclassified: $out"

# ── 9. The testguard skip helpers are skip sites (#19066, #19080) ──
# testguard.NetnsUnavailable(t, "...") skips outside XPF_REQUIRE_NETNS,
# testguard.RequireChildPass(t, ...) skips when the re-executed child did, and
# testguard.RequireGitCheckout(t, ...) skips outside XPF_REQUIRE_GIT when no
# git work tree is present. Routing a t.Skip through any of them must not make
# the site vanish: before this cell's census change, #19066's routing dropped
# 49 sites with no condition removed. Definition shapes (no package qualifier /
# no bare receiver argument first) are not sites.
mkdir -p "$WORK/pkg/eps"
cat > "$WORK/pkg/eps/e_test.go" <<'GO'
package eps
func TestE(t *testing.T) {
	testguard.NetnsUnavailable(t, "netns child never started: %v", err)
	testguard.NetnsUnavailable(t, "mount unavailable: %v", err)
	testguard.RequireChildPass(t, "TestE", out, err)
	testguard.RequireGitCheckout(t, ".")
}
func NetnsUnavailable(t testing.TB, format string, args ...any) {}
func RequireGitCheckout(t testing.TB, dir string) {}
GO
cat > "$WORK/efloors" <<'F'
total = 4
priv-absent = 2
priv-present = 0
other = 2
unparsed = 0
F
out=$( GO_SKIP_ROOT="$WORK" GO_SKIP_DIRS=pkg/eps GO_SKIP_FLOORS="$WORK/efloors" \
	sh "$ROOT/scripts/go-skip-census.sh" 2>&1 ); rc=$?
[ "$rc" = "0" ] && ok "testguard.NetnsUnavailable, RequireChildPass, and RequireGitCheckout are counted as skip sites" ||
	bad "the testguard skip helpers were not counted as expected: $out"
echo "$out" | grep -qE "^ +priv-absent +2( |$)" && ok "NetnsUnavailable classifies by its message; RequireChildPass is privilege-absent" ||
	bad "testguard skip helpers misclassified priv-absent: $out"
echo "$out" | grep -qE "^ +other +2( |$)" && ok "RequireGitCheckout classifies in other and its definition shape is not counted" ||
	bad "testguard skip helpers misclassified other: $out"

# ── 10. Package-local skip helpers expand to callers & classify priv (#20503) ──
# Adding a new test calling an existing skip helper (directly or transitively)
# must grow the census, name the caller site, and classify RemoveMemlock /
# "load userspace XDP collection" as priv-absent rather than other.
mkdir -p "$WORK/pkg/zeta"
cat > "$WORK/pkg/zeta/helper_test.go" <<'GO'
package zeta
func loadUserspaceXDPTestCollection(t *testing.T) {
	t.Helper()
	if err != nil {
		t.Skipf("RemoveMemlock: %v", err)
	}
	if err2 != nil {
		t.Skipf("load userspace XDP collection: %v", err2)
	}
}
func outerShimHelper(t *testing.T) {
	t.Helper()
	loadUserspaceXDPTestCollection(t)
}
func TestCallerA(t *testing.T) {
	loadUserspaceXDPTestCollection(t)
}
func TestCallerB(t *testing.T) {
	outerShimHelper(t)
}
GO
cat > "$WORK/zfloors" <<'F'
total = 2
priv-absent = 2
priv-present = 0
other = 0
unparsed = 0
F
out=$( GO_SKIP_ROOT="$WORK" GO_SKIP_DIRS=pkg/zeta GO_SKIP_FLOORS="$WORK/zfloors" \
	sh "$ROOT/scripts/go-skip-census.sh" 2>&1 ); rc=$?
[ "$rc" = "0" ] && ok "helper expansion (#20503): direct and transitive callers counted as priv-absent" ||
	bad "helper expansion (#20503) baseline failed: $out"
echo "$out" | grep -q "pkg/zeta/helper_test.go:16  via loadUserspaceXDPTestCollection:" &&
	ok "helper expansion (#20503): direct caller site named in priv-absent" ||
	bad "helper expansion (#20503): direct caller site not named: $out"
echo "$out" | grep -q "pkg/zeta/helper_test.go:19  via outerShimHelper:" &&
	ok "helper expansion (#20503): transitive caller site named in priv-absent" ||
	bad "helper expansion (#20503): transitive caller site not named: $out"

cat >> "$WORK/pkg/zeta/helper_test.go" <<'GO'
func TestCallerC(t *testing.T) {
	loadUserspaceXDPTestCollection(t)
}
GO
out=$( GO_SKIP_ROOT="$WORK" GO_SKIP_DIRS=pkg/zeta GO_SKIP_FLOORS="$WORK/zfloors" \
	sh "$ROOT/scripts/go-skip-census.sh" 2>&1 ); rc=$?
[ "$rc" != "0" ] && ok "helper expansion (#20503): adding a new caller to an existing helper reds the ratchet" ||
	bad "helper expansion (#20503): new caller escaped the ratchet: $out"
echo "$out" | grep -q "priv-absent grew 2 -> 3" &&
	ok "helper expansion (#20503): new caller grew priv-absent 2 -> 3" ||
	bad "helper expansion (#20503): missing priv-absent growth delta: $out"

# ── 11. Pure-transitive leaf helper is NOT double-counted, and helper spans
# stop at top-level methods (`func (r *T) ...`) (#20503) ──
mkdir -p "$WORK/pkg/eta"
cat > "$WORK/pkg/eta/trans_test.go" <<'GO'
package eta
func innerLeafHelper(t *testing.T) {
	t.Helper()
	t.Skipf("RemoveMemlock: %v", err)
	t.Skipf("load userspace XDP collection: %v", err2)
}
func (s *fakeRunner) methodAfterHelper(t *testing.T) {
	t.Skip("standalone method skip")
}
func outerOnlyHelper(t *testing.T) {
	t.Helper()
	innerLeafHelper(t)
}
func TestTransitiveOnly(t *testing.T) {
	outerOnlyHelper(t)
}
GO
cat > "$WORK/etafloors" <<'F'
total = 2
priv-absent = 1
priv-present = 0
other = 1
unparsed = 0
F
out=$( GO_SKIP_ROOT="$WORK" GO_SKIP_DIRS=pkg/eta GO_SKIP_FLOORS="$WORK/etafloors" \
	sh "$ROOT/scripts/go-skip-census.sh" 2>&1 ); rc=$?
[ "$rc" = "0" ] && ok "transitive-only leaf helper is not double-counted and method after helper stays separate (#20503)" ||
	bad "transitive-only leaf helper / method boundary check failed (#20503): $out"

echo "  go-skip census selftest: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
# An empty sweep is not a pass: if the cells stopped executing, PASS is 0 and
# this is the only thing that says so.
[ "$PASS" -gt 0 ] || { echo "FAIL: the selftest ran ZERO cells" >&2; exit 1; }
exit 0
