#!/usr/bin/env bash
# Self-test for the mutation-harness scoring library (scripts/mutate-lib.sh).
#
# Hermetic: fixture logs only. No repo, no compiler, no cluster.
#
# The cell that matters most is the REFUSAL one. A single-language runner scores
# every cross-language mutation as an ESCAPE, because nothing it ran could have
# failed -- and an escape is a claim that the code is untested. The library must
# say "cannot score", never a verdict, for a mutation outside its gates.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/mutate-lib.sh"

fails=0
W="$(mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" && mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-mutate-selftest.XXXXXX")" || { echo "FATAL: mktemp failed" >&2; exit 1; }
trap 'rm -rf "$W"' EXIT

ck() { # ck <desc> <want> <got>
	if [ "$2" = "$3" ]; then
		printf '  ok   %s\n' "$1"
	else
		printf '  FAIL %s\n       want: %s\n       got:  %s\n' "$1" "$2" "$3"
		fails=$((fails + 1))
	fi
}

echo "== language detection =="
ck "go file"      "go"      "$(mutation_lang_of pkg/natshow/source.go)"
ck "rust file"    "rust"    "$(mutation_lang_of userspace-dp/src/session/mod.rs)"
ck "unknown file" "unknown" "$(mutation_lang_of bpf/headers/maps.h)"

echo "== refusal gate (the property this harness exists for) =="
mutation_can_score "go" "go rust" && r=0 || r=1
ck "go cell with both gates configured is scorable" "0" "$r"
mutation_can_score "rust" "go" && r=0 || r=1
ck "RUST cell with only the GO gate configured is NOT scorable" "1" "$r"
ck "uncovered language is named" "rust" "$(mutation_uncovered "rust" "go")"
mutation_can_score "unknown" "go rust" && r=0 || r=1
ck "unknown-language cell is not scorable" "1" "$r"

# The end-to-end refusal: a .rs cell scored by a go-only harness must not
# produce a verdict at all. Before this, it produced ESCAPED.
out="$(mutation_score_log unknown /dev/null yes)"
ck "unscorable cell yields REFUSED, not a verdict" \
	"no 0 0 REFUSED(no gate covers this language)" "$out"

echo "== go scoring =="
cat > "$W/kill.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
--- FAIL: TestSomething (0.01s)
FAIL	github.com/psaab/xpf/pkg/natshow	0.02s
EOF
ck "a named FAIL is a kill" "yes 2 1 KILLED" "$(mutation_score_log go "$W/kill.log" yes)"

cat > "$W/escape.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
ok  	github.com/psaab/xpf/pkg/natshow	0.02s
EOF
ck "no failure with real collection is an escape" "yes 2 0 ESCAPED" \
	"$(mutation_score_log go "$W/escape.log" yes)"

# A build break has rc != 0 and NO named failing test. Keying on rc scores it a
# kill; keying on "no --- FAIL" scores it an escape. It is neither.
cat > "$W/build.log" <<'EOF'
# github.com/psaab/xpf/pkg/natshow
pkg/natshow/source.go:180:5: undefined: armed
FAIL	github.com/psaab/xpf/pkg/natshow [build failed]
EOF
ck "a build break is VOID, not a kill and not an escape" \
	"no 1 0 VOID(build break)" "$(mutation_score_log go "$W/build.log" yes)"

# `make test-go` echoes every Makefile comment in the recipe region, and those
# start with `#`. Keying the build-break detector on `^# ` scored a completely
# healthy run as VOID(build break): not a false kill or escape, but it buries
# the real verdict, which is the same loss. Found by running the harness for
# real, not by reading it.
cat > "$W/make-comments.log" <<'EOF'
# go vet gate scoped to pkg/flowexport (#2224): catches the
# atomic.Uint64-copy regression class (ExportConfig embeds the live
# 1-in-N sampleCounter and must never be copied by value). NOT
# tree-wide yet -- two pre-existing vet diagnostics live outside it.
ok  	github.com/psaab/xpf/pkg/cli	6.409s
ok  	github.com/psaab/xpf/pkg/natshow	0.02s
EOF
ck "make's echoed Makefile comments are NOT a build break" \
	"yes 2 0 ESCAPED" "$(mutation_score_log go "$W/make-comments.log" yes)"

# The complement: a real diagnostic must still register even when the run also
# carries prose, which every `make test-go` log does.
cat > "$W/make-and-break.log" <<'EOF'
# go vet gate scoped to pkg/flowexport (#2224): catches the
pkg/natshow/source.go:180:5: undefined: armed
FAIL	github.com/psaab/xpf/pkg/natshow [build failed]
EOF
ck "a real diagnostic still reads as a build break amid Makefile prose" \
	"no 1 0 VOID(build break)" "$(mutation_score_log go "$W/make-and-break.log" yes)"

# A -race failure emits no `--- FAIL` line at all.
cat > "$W/race.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
WARNING: DATA RACE
Write at 0x00c000180018 by goroutine 12:
FAIL	github.com/psaab/xpf/pkg/cluster	3.1s
EOF
ck "a DATA RACE with no --- FAIL line still scores as a kill" \
	"yes 2 1 KILLED" "$(mutation_score_log go "$W/race.log" yes)"

: > "$W/empty.log"
ck "a run that collected nothing is VOID, not an escape" \
	"yes 0 0 VOID(no tests collected)" "$(mutation_score_log go "$W/empty.log" yes)"

# Collection must not move with the failure count: a package that failed to
# BUILD is hidden if `collected` counts `--- FAIL` lines, because another
# package's extra failures keep the number above zero.
cat > "$W/mixed.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
--- FAIL: TestA (0.01s)
--- FAIL: TestB (0.01s)
FAIL	github.com/psaab/xpf/pkg/natshow	0.02s
EOF
ck "collection counts PACKAGES, not failure lines" "2" \
	"$(mutation_go_collected "$W/mixed.log")"

echo "== infrastructure invalidation =="
cat > "$W/disk.log" <<'EOF'
--- FAIL: TestSomething (0.01s)
    write /tmp/go-build123/b001/x.o: no space left on device
FAIL	github.com/psaab/xpf/pkg/natshow	0.02s
EOF
ck "a full disk is VOID even though it reds a NAMED test" \
	"yes 1 1 VOID(infrastructure: disk or memory)" \
	"$(mutation_score_log go "$W/disk.log" yes)"

# #9500: the infra detector matched a string a HEALTHY run prints.
# pkg/configstore's persist-failure fixture is `injected: no space left on
# device`, and it reaches the cell log because mutate.sh runs its Go gate with
# GOTESTJSON set, which selects `go test -json` (implies -v) and streams a
# PASSING test's output. Because mutation_verdict tests infra FIRST, every Go
# cell scored VOID(infrastructure) and ESCAPED became unreachable — the harness
# reported "your disk is broken" instead of "this code is untested".
cat > "$W/injected-only.log" <<'EOF'
{"Action":"output","Test":"TestSyncApply_DegradesNotFails","Output":"level=ERROR msg=\"active config persist failed\" err=\"injected: no space left on device\"\n"}
{"Action":"pass","Test":"TestSyncApply_DegradesNotFails"}
ok  	github.com/psaab/xpf/pkg/configstore	0.04s
EOF
ck "the configstore ENOSPC FIXTURE on a green run is not infrastructure (#9500)" \
	"yes 1 0 ESCAPED" \
	"$(mutation_score_log go "$W/injected-only.log" yes)"

# THE CONTROL, and the reason the exclusion is a filter rather than a deletion:
# "stop detecting ENOSPC entirely" satisfies the cell above. A REAL full disk
# arriving in the SAME log as the fixture must still be VOID, or the repair has
# bought a false ESCAPED — a claim that code is untested — for a run that
# measured the machine.
cat > "$W/injected-plus-real.log" <<'EOF'
{"Action":"output","Test":"TestSyncApply_DegradesNotFails","Output":"level=ERROR msg=\"active config persist failed\" err=\"injected: no space left on device\"\n"}
{"Action":"pass","Test":"TestSyncApply_DegradesNotFails"}
--- FAIL: TestSomething (0.01s)
    write /tmp/go-build123/b001/x.o: no space left on device
FAIL	github.com/psaab/xpf/pkg/natshow	0.02s
EOF
ck "a REAL full disk alongside the fixture is still VOID (#9500 control)" \
	"yes 1 1 VOID(infrastructure: disk or memory)" \
	"$(mutation_score_log go "$W/injected-plus-real.log" yes)"

echo "== not-applied =="
ck "a mutation that did not apply is VOID, whatever the log says" \
	"yes 2 0 VOID(mutation not applied)" \
	"$(mutation_score_log go "$W/escape.log" no)"

echo "== rust scoring =="
# #19571: real `cargo test` output emits a column-0
# `error: test failed, to rerun pass ...` epilogue after failing tests (and
# under `--no-fail-fast`, `error: N target(s) failed:`). Matching bare `^error:`
# scored every real Rust kill as VOID(build break); omitting that epilogue here
# kept the selftest green while production scoring was broken.
cat > "$W/rust-kill.log" <<'EOF'
running 2 tests
test session::tests::reaps_on_time_wait ... FAILED
test session::tests::reaps_on_closing ... ok

failures:
    session::tests::reaps_on_time_wait

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

error: test failed, to rerun pass `--bin xpf-userspace-dp`
EOF
ck "rust named failure with cargo epilogue is a kill (#19571)" "yes 2 1 KILLED" \
	"$(mutation_score_log rust "$W/rust-kill.log" yes)"

cat > "$W/rust-kill-nofailfast.log" <<'EOF'
running 2 tests
test session::tests::reaps_on_time_wait ... FAILED
test session::tests::reaps_on_closing ... ok

---- session::tests::reaps_on_time_wait stdout ----
error: synthetic test diagnostic on stdout
thread 'session::tests::reaps_on_time_wait' panicked at src/session/mod.rs:42:9:
assertion failed

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

error: test failed, to rerun pass `--bin xpf-userspace-dp`
running 1 test
test guard_passes ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

error: 1 target failed:
    `--bin xpf-userspace-dp`
EOF
ck "rust --no-fail-fast failure with target summary is a kill (#19571)" "yes 3 1 KILLED" \
	"$(mutation_score_log rust "$W/rust-kill-nofailfast.log" yes)"

cat > "$W/rust-kill-multi-target.log" <<'EOF'
test session::tests::a ... FAILED
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
error: test failed, to rerun pass `--bin xpf-userspace-dp`
test guard_9546 ... FAILED
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
error: test failed, to rerun pass `--test integration_guard`
error: 2 targets failed:
    `--bin xpf-userspace-dp`
    `--test integration_guard`
EOF
ck "rust multi-target --no-fail-fast failure is a kill (#19571)" "yes 2 2 KILLED" \
	"$(mutation_score_log rust "$W/rust-kill-multi-target.log" yes)"

cat > "$W/rust-escape.log" <<'EOF'
running 2 tests
test session::tests::reaps_on_time_wait ... ok
test session::tests::reaps_on_closing ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
EOF
ck "rust passing run with no failures is an escape (#19571)" "yes 2 0 ESCAPED" \
	"$(mutation_score_log rust "$W/rust-escape.log" yes)"

cat > "$W/rust-build.log" <<'EOF'
error[E0308]: mismatched types
error: could not compile `userspace-dp` (lib test) due to 1 previous error
EOF
ck "rust build break is VOID" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build.log" yes)"

cat > "$W/rust-build-code-only.log" <<'EOF'
error[E0425]: cannot find value `missing_var` in this scope
 --> userspace-dp/src/session/mod.rs:42:5
EOF
ck "rust coded error[E....] without summary is VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-code-only.log" yes)"

cat > "$W/rust-build-could-not-compile.log" <<'EOF'
error: expected `;`, found `}`
 --> userspace-dp/src/session/mod.rs:42:1
error: could not compile `userspace-dp` (bin "xpf-userspace-dp" test) due to 1 previous error
EOF
ck "rust uncoded syntax/macro error with could not compile is VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-could-not-compile.log" yes)"

cat > "$W/rust-build-aborting.log" <<'EOF'
error: no rules expected the token `foo`
 --> userspace-dp/src/session/mod.rs:42:12
error: aborting due to 1 previous error
EOF
ck "rust uncoded macro error with aborting due to is VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-aborting.log" yes)"

cat > "$W/rust-build-linker.log" <<'EOF'
error: linking with `cc` failed: exit status: 1
  |
  = note: /usr/bin/ld: cannot find -lmissing
EOF
ck "rust linker failure is VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-linker.log" yes)"

cat > "$W/rust-build-script.log" <<'EOF'
error: failed to run custom build command for `userspace-dp v0.1.0 (/work/userspace-dp)`
Caused by:
  process didn't exit successfully: `/work/target/debug/build/userspace-dp-abc/build-script-build` (exit status: 1)
EOF
ck "rust custom build script failure is VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-script.log" yes)"

cat > "$W/rust-build-mixed-with-tests.log" <<'EOF'
error[E0080]: evaluation panicked: bench invariant violated
error: could not compile `userspace-dp` (bench "snat_allocator") due to 1 previous error
running 2 tests
test session::tests::reaps_on_time_wait ... FAILED
test session::tests::reaps_on_closing ... ok
error: test failed, to rerun pass `--bin xpf-userspace-dp`
EOF
ck "rust build break in one leg still outranks collected/failed tests in another (#19571)" "no 2 1 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-mixed-with-tests.log" yes)"

# #19571 R2 (Finding 1): abnormal test-binary crashes (SIGSEGV/SIGABRT) after
# passing tests emit no `... FAILED` line; they must score KILLED, never
# ESCAPED, while OOM SIGKILL must score VOID(infrastructure) and normal exit
# status 101 must not double-count.
cat > "$W/rust-kill-sigsegv.log" <<'EOF'
running 3 tests
test session::tests::ok_a ... ok
test session::tests::ok_b ... ok
test session::tests::crashes_on_null ... error: test failed, to rerun pass `--bin xpf-userspace-dp`

Caused by:
  process didn't exit successfully: `/work/target/release/deps/xpf_userspace_dp-abc --test-threads=1` (signal: 11, SIGSEGV: invalid memory reference)
note: test exited abnormally; to see the full output pass --nocapture to the harness.
EOF
ck "rust test SIGSEGV after passing tests scores KILLED (#19571)" "yes 3 1 KILLED" \
	"$(mutation_score_log rust "$W/rust-kill-sigsegv.log" yes)"

cat > "$W/rust-kill-sigabrt-nocapture.log" <<'EOF'
running 2 tests
test session::tests::ok_a ... ok
test session::tests::ok_b ... ok
error: test failed, to rerun pass `--bin xpf-userspace-dp`

Caused by:
  process didn't exit successfully: `/work/target/release/deps/xpf_userspace_dp-abc --test-threads=1 --nocapture` (signal: 6, SIGABRT: process abort signal)
EOF
ck "rust test SIGABRT without note line (--nocapture) scores KILLED (#19571)" "yes 2 1 KILLED" \
	"$(mutation_score_log rust "$W/rust-kill-sigabrt-nocapture.log" yes)"

cat > "$W/rust-oom-sigkill.log" <<'EOF'
running 2 tests
test session::tests::ok_a ... ok
test session::tests::ok_b ... ok
error: test failed, to rerun pass `--bin xpf-userspace-dp`

Caused by:
  process didn't exit successfully: `/work/target/release/deps/xpf_userspace_dp-abc --test-threads=1` (signal: 9, SIGKILL: kill)
note: test exited abnormally; to see the full output pass --nocapture to the harness.
EOF
ck "rust test OOM SIGKILL after passing tests scores VOID(infrastructure) (#19571)" \
	"yes 2 0 VOID(infrastructure: disk or memory)" \
	"$(mutation_score_log rust "$W/rust-oom-sigkill.log" yes)"

cat > "$W/rust-kill-exit101-no-double.log" <<'EOF'
test session::tests::a ... FAILED
test session::tests::b ... ok
error: test failed, to rerun pass `--bin xpf-userspace-dp`
Caused by:
  process didn't exit successfully: `/work/target/release/deps/xpf_userspace_dp-abc --test-threads=1` (exit status: 101)
EOF
ck "rust exit status 101 alongside FAILED does not double-count (#19571)" "yes 2 1 KILLED" \
	"$(mutation_score_log rust "$W/rust-kill-exit101-no-double.log" yes)"

# #19571 R2 (Finding 2): ANSI SGR/OSC colored output under
# `CARGO_TERM_COLOR=always` must not bypass build-break or failure detection.
printf '\033[1m\033[31merror[\033]8;;https://doc.rust-lang.org/error_codes/E0308.html\033\\E0308\033]8;;\033\\]\033[0m\033[1m: mismatched types\033[0m\n\033[1m\033[91merror\033[0m\033[1m:\033[0m could not compile `userspace-dp` (lib test) due to 1 previous error\n' \
	> "$W/rust-build-ansi.log"
ck "rust ANSI/OSC-colored build break scores VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-ansi.log" yes)"

printf 'test session::tests::a ... \033[32mok\033[0m\ntest session::tests::b ... \033[32mok\033[0m\n\033[1m\033[31merror[E0308]\033[0m\033[1m: mismatched types\033[0m\n' \
	> "$W/rust-build-ansi-mixed.log"
ck "rust ANSI-colored build break mixed with passing tests scores VOID(build break) (#19571)" \
	"no 2 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-ansi-mixed.log" yes)"

printf 'test session::tests::a ... \033[31mFAILED\033[0m\ntest session::tests::b ... \033[32mok\033[0m\n\033[1m\033[91merror\033[0m: test failed, to rerun pass `--bin xpf-userspace-dp`\n' \
	> "$W/rust-kill-ansi.log"
ck "rust ANSI-colored test failure with cargo epilogue scores KILLED (#19571)" "yes 2 1 KILLED" \
	"$(mutation_score_log rust "$W/rust-kill-ansi.log" yes)"

grep -qE '^[[:space:]]*gate_rust\(\).*CARGO_TERM_COLOR=never' "$here/mutate.sh" && r=0 || r=1
ck "scripts/mutate.sh sets CARGO_TERM_COLOR=never in gate_rust (#19571)" "0" "$r"

# #19571 R2 (Finding 3): Cargo/rustc/rustup build errors outside the initial 5
# prefixes (manifest, dep/feature/target/lockfile, ICE, linker-exec,
# proc-macro, unreadable source, rustup toolchain) must score VOID(build break)
# even when another leg in make test-rust collected passing tests.
cat > "$W/rust-build-feature-mixed.log" <<'EOF'
running 2 tests
test session::tests::a ... ok
test session::tests::b ... ok
error: Package `userspace-dp v0.1.0 (/work/userspace-dp)` does not have feature `debug-log`
EOF
ck "rust missing feature error alongside passing leg scores VOID(build break) (#19571)" \
	"no 2 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-feature-mixed.log" yes)"

cat > "$W/rust-build-ice-mixed.log" <<'EOF'
running 2 tests
test session::tests::a ... ok
test session::tests::b ... ok
error: internal compiler error: compiler/rustc_mir/src/lib.rs:1:1: unexpected
EOF
ck "rust internal compiler error alongside passing leg scores VOID(build break) (#19571)" \
	"no 2 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-ice-mixed.log" yes)"

cat > "$W/rust-build-manifest.log" <<'EOF'
error: failed to parse manifest at `/work/userspace-dp/Cargo.toml`
EOF
ck "rust manifest parse failure scores VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-manifest.log" yes)"

cat > "$W/rust-build-target.log" <<'EOF'
error: no bin target named `xpf-userspace-dp`
EOF
ck "rust missing target error scores VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-target.log" yes)"

cat > "$W/rust-build-lockfile.log" <<'EOF'
error: the lock file /work/userspace-dp/Cargo.lock needs to be updated but --locked was passed to prevent this
EOF
ck "rust stale lockfile error scores VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-lockfile.log" yes)"

cat > "$W/rust-build-linker-exec.log" <<'EOF'
error: linker `cc` not found
EOF
ck "rust linker not found scores VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-linker-exec.log" yes)"

cat > "$W/rust-build-proc-macro.log" <<'EOF'
error: proc-macro panicked
EOF
ck "rust proc-macro panic scores VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-proc-macro.log" yes)"

cat > "$W/rust-build-unreadable.log" <<'EOF'
error: couldn't read userspace-dp/src/missing.rs: No such file or directory
EOF
ck "rust unreadable source file scores VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-unreadable.log" yes)"

cat > "$W/rust-build-rustup.log" <<'EOF'
error: toolchain '1.98.1-x86_64-unknown-linux-gnu' is not installed
EOF
ck "rust missing rustup toolchain scores VOID(build break) (#19571)" "no 0 0 VOID(build break)" \
	"$(mutation_score_log rust "$W/rust-build-rustup.log" yes)"

cat > "$W/rust-nonbuild-epilogues.log" <<'EOF'
test session::tests::a ... FAILED
error: bench failed, to rerun pass `--bench snat_allocator`
error: doctest failed, to rerun pass `--doc`
EOF
ck "rust bench/doctest failure epilogues do not trigger build break (#19571)" "yes 1 1 KILLED" \
	"$(mutation_score_log rust "$W/rust-nonbuild-epilogues.log" yes)"

echo "== the HANG (#7611) =="
# The fifth void shape, and the only one that leaves NO trace a `^--- FAIL`
# scan can see. go's own -timeout fires inside the run and prints a panic plus
# the goroutine dump naming the stuck test; the run has by then collected and
# even FAILED real tests, so both numbers look scoreable and are not — they
# describe the prefix of a run that never finished.
# #18778: the fixture is go's REAL shape (go 1.27): "running tests:" is
# tab-indented under the panic, then a blank line and the alarm goroutine's
# first frame follow. mutation_timed_out shares the gate legs' full timeout
# shape; a printed panic+running-tests pair without that dump is still a kill.
printf '%s\n' \
	'ok  	github.com/psaab/xpf/pkg/cli	6.409s' \
	'--- FAIL: TestUnrelated (0.01s)' \
	'panic: test timed out after 10m0s' \
	'	running tests:' \
	'		TestRunReturnsOnBindFailure (600s)' \
	'' \
	'goroutine 17 [running]:' \
	'testing.(*M).startAlarm.func1()' \
	'FAIL	github.com/psaab/xpf/pkg/grpcapi	600.005s' > "$W/timeout.log"
ck "a timed-out run is VOID even though it collected and failed tests" 	"yes 2 1 VOID(run did not finish: timeout)" 	"$(mutation_score_log go "$W/timeout.log" yes)"

# #18778 seat AC: the two shapes the first predicate missed, and a bare
# column-0 panic line a test printed itself (no second signal), which is a
# real kill, not a hang.
printf '%s\n' \
	'--- FAIL: TestUnrelated (0.01s)' \
	'panic: test timed out after 2s' \
	'' \
	'goroutine 17 [running]:' \
	'testing.(*M).startAlarm.func1()' \
	'FAIL	example.com/ex	2.010s' > "$W/timeout-example.log"
ck "a hung Example (no running tests) is VOID" "yes 1 1 VOID(run did not finish: timeout)" \
	"$(mutation_score_log go "$W/timeout-example.log" yes)"
# #18779 shape-C positive uses the SIGQUIT diagnostic prefix observed from a
# real TestMain timeout. The kill marker and package FAIL alone are printable
# by an ordinary TestMain and do not establish a timeout.
printf '%s\n' \
	'--- FAIL: TestUnrelated (0.01s)' \
	'SIGQUIT: quit' \
	'PC=0x40ee0e m=0 sigcode=0' \
	'goroutine 0 gp=0x6fe6e0 m=0 mp=0x6ff6e0 [idle]:' \
	'runtime.goexit()' \
	'*** Test killed with quit: ran too long (1m1s).' \
	'FAIL	example.com/tm	61.061s' > "$W/timeout-testmain.log"
ck "a hung TestMain killed by go test is VOID" "yes 1 1 VOID(run did not finish: timeout)" \
	"$(mutation_score_log go "$W/timeout-testmain.log" yes)"
printf '%s\n' \
	'--- FAIL: TestSaysTimedOut (0.01s)' \
	'panic: test timed out after 5s' \
	'the dial timed out' \
	'FAIL	example.com/fp	0.010s' > "$W/timeout-printed.log"
ck "a panic line a test printed itself is still a kill" "yes 1 1 KILLED" \
	"$(mutation_score_log go "$W/timeout-printed.log" yes)"
# #18779 F1 (Sol+Kimi): the scorer RESCANS a merged `make test-go` log with
# DETECTONLY. With -json interleaving, the textual tail of a timed-out
# package can lose its own alarm line entirely (only its reconstructed
# Output survives, spliced against other packages), so the rescan found no
# two-signal pair and a VOID leg scored KILLED on OTHER packages' failures.
# The wrapper already knew: it exited 3 and printed its banner into this
# same merged log (make echoes it, then "Error 3"). The banner in the log
# is authoritative -- it came from the wrapper's exit, not from a text
# rescan -- and must win over the count verdict.
cat > "$W/merged-banner.log" <<'EOF'
=== RUN   TestOther
--- FAIL: TestOther (0.01s)
{"Action":"output","Package":"example.com/a","Output":"--- FAIL: TestHang (2s)\n"}
go-test VOID: go test hit its -timeout in example.com/a.
FAIL	example.com/a	2.01s
make: *** [Makefile:123: test-go] Error 3
EOF
ck "a merged wrapper-VOID log (banner present, alarm text spliced away) is VOID, not KILLED" \
	"yes 1 2 VOID(run did not finish: timeout)" \
	"$(mutation_score_log go "$W/merged-banner.log" yes)"
# Control: without the banner the same failures are a real kill.
grep -v '^go-test VOID:' "$W/merged-banner.log" > "$W/merged-no-banner.log"
ck "the same merged log WITHOUT the wrapper banner is still a kill" \
	"yes 1 2 KILLED" \
	"$(mutation_score_log go "$W/merged-no-banner.log" yes)"

# #18779 F3 (Kimi): shape A alone is forgeable. A failing test that PRINTS
# both lines adjacently -- go's panic text, then its own indented
# "running tests:" -- currently voids a real failure. Real shape A
# continues with the goroutine dump and ends at the package terminal
# FAIL<TAB> line; the print ends at a `--- FAIL` line instead. Require the
# dump to follow before the package line before shape A counts.
printf '%s\n' \
	'--- FAIL: TestPrintsTimeout (0.01s)' \
	'panic: test timed out after 5s' \
	'	running tests:' \
	'		TestPrintsTimeout (5s)' \
	'FAIL	example.com/fp	0.010s' > "$W/adjacent-print.log"
ck "a test printing the panic line AND running tests: adjacently is still a kill, not VOID" \
	"yes 1 1 KILLED" \
	"$(mutation_score_log go "$W/adjacent-print.log" yes)"

# The discriminator that keeps the detector honest: "timeout" appears in
# ordinary failure text constantly. Matching the bare word would score real
# kills as void, which is the same loss in the other direction.
cat > "$W/timeout-word.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
--- FAIL: TestDialDeadline (0.01s)
    dial_test.go:41: context deadline exceeded: dial timeout after 5s
FAIL	github.com/psaab/xpf/pkg/frr	0.30s
EOF
ck "the WORD timeout in a failure body is still a kill" "yes 2 1 KILLED" 	"$(mutation_score_log go "$W/timeout-word.log" yes)"

# An EXTERNAL kill leaves no marker at all, so the caller must report it. This
# is the case that loses a whole BATCH: the budget the hang consumed belonged
# to every later cell, and each of those produces an empty log.
ck "an externally killed run is VOID when the caller reports it" 	"yes 2 0 VOID(run did not finish: timeout)" 	"$(mutation_score_log go "$W/escape.log" yes yes)"
ck "the same log without the caller's flag scores normally" "yes 2 0 ESCAPED" 	"$(mutation_score_log go "$W/escape.log" yes)"

# ORDERING: a build break and a timeout in one log must report the build break.
# The timeout is a symptom there, and naming it sends the reader after a hang
# that is not the cause.
cat > "$W/build-and-timeout.log" <<'EOF'
# github.com/psaab/xpf/pkg/natshow
pkg/natshow/source.go:180:5: undefined: armed
FAIL	github.com/psaab/xpf/pkg/natshow [build failed]
panic: test timed out after 10m0s
EOF
ck "a build break outranks a timeout in the same log" 	"no 1 0 VOID(build break)" "$(mutation_score_log go "$W/build-and-timeout.log" yes)"

echo "== the SPLICE (#8213) =="
# Parallel `go test -v` interleaves output MID-LINE. The anchored `^--- FAIL`
# this library used to count misses a spliced marker entirely, and the cell
# scores as an ESCAPE — which reads as "the fix is not bound" and argues for
# weakening the TEST. The damaging direction.
cat > "$W/spliced.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
    frr_test.go:88: waiting for reload--- FAIL: TestSpliced (0.01s)
FAIL	github.com/psaab/xpf/pkg/frr	0.30s
EOF
ck "a SPLICED --- FAIL is still a kill" "yes 2 1 KILLED" 	"$(mutation_score_log go "$W/spliced.log" yes)"

# grep -c counts LINES; two markers can share one spliced line.
cat > "$W/spliced-double.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
  x--- FAIL: TestA (0.01s)  y--- FAIL: TestB (0.02s)
FAIL	github.com/psaab/xpf/pkg/frr	0.30s
EOF
ck "two markers on one spliced line count as two" "yes 2 2 KILLED" 	"$(mutation_score_log go "$W/spliced-double.log" yes)"

# The complement that keeps the loosened pattern honest: prose ABOUT the marker
# must not register. `--- FAIL: ` with colon and space is what distinguishes a
# real marker from a mention.
cat > "$W/prose.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
# a harness that keys on --- FAIL is unsound under parallel -v
ok  	github.com/psaab/xpf/pkg/natshow	0.02s
EOF
ck "prose mentioning the marker without a name is not a failure" "yes 2 0 ESCAPED" 	"$(mutation_score_log go "$W/prose.log" yes)"

echo "== ATTRIBUTION (#8213, the half counting cannot fix) =="
# A spliced kill whose package ALSO has a clean unrelated failure counts >= 1,
# so rc and count AGREE and the cell scores KILLED — for the wrong test.
ck "a kill naming the intended test is a real kill" "KILLED" 	"$(mutation_verdict_for_target KILLED TestTarget TestTarget TestOther)"
ck "a kill that does NOT name the target is not a kill" 	"ESCAPED(other tests failed: TestOther)" 	"$(mutation_verdict_for_target KILLED TestTarget TestOther)"
# A VOID must not be refined: an unfinished run has no trustworthy names, and
# refining it would repeat the "score the prefix" error the timeout ordering
# exists to prevent.
ck "a VOID verdict is not refined by names" "VOID(build break)" 	"$(mutation_verdict_for_target 'VOID(build break)' TestTarget TestOther)"

echo "== MESSAGE ATTRIBUTION (#9564) =="
# One stream, three tests. TestTarget fails with a LIVENESS message; TestOther
# fails with the violation text; TestQuoted's subtest fails with a message that
# carries quotes, which the JSON encodes as \".
cat > "$W/msg.json" <<'EOF'
{"Action":"run","Test":"TestTarget"}
{"Action":"output","Test":"TestTarget","Output":"    guard_test.go:10: LIVENESS: the parser found no anchors\n"}
{"Action":"fail","Test":"TestTarget"}
{"Action":"run","Test":"TestOther"}
{"Action":"output","Test":"TestOther","Output":"    other_test.go:5: violation: field Proto disagrees on the Rust side\n"}
{"Action":"fail","Test":"TestOther"}
{"Action":"run","Test":"TestQuoted"}
{"Action":"output","Test":"TestQuoted/sub","Output":"    q_test.go:7: want \"a b\" got \"c\"\n"}
{"Action":"fail","Test":"TestQuoted/sub"}
{"Action":"fail","Test":"TestQuoted"}
EOF
ck "1: the target fails WITH the expected message -> KILLED" "KILLED" \
	"$(mutation_verdict_for_message KILLED TestTarget "LIVENESS: the parser" "$W/msg.json")"
ck "2: the target fails with a DIFFERENT message -> KILLED-WRONG-MSG (the row that matters)" "KILLED-WRONG-MSG" \
	"$(mutation_verdict_for_message KILLED TestTarget "violation: field" "$W/msg.json")"
ck "3: the expected message is only in ANOTHER test's output -> KILLED-WRONG-MSG" "KILLED-WRONG-MSG" \
	"$(mutation_verdict_for_message KILLED TestTarget "Proto disagrees on the Rust side" "$W/msg.json")"
ck "4: an empty column leaves the verdict byte-identical" "KILLED" \
	"$(mutation_verdict_for_message KILLED TestTarget "" "$W/msg.json")"
ck "4b: a non-KILLED verdict is never refined" "ESCAPED(other tests failed: TestOther)" \
	"$(mutation_verdict_for_message 'ESCAPED(other tests failed: TestOther)' TestTarget "LIVENESS" "$W/msg.json")"
ck "4c: a VOID stays VOID" "VOID(build break)" \
	"$(mutation_verdict_for_message 'VOID(build break)' TestTarget "LIVENESS" "$W/msg.json")"
ck "5: a message with a quote matches through JSON escaping, in a subtest" "KILLED" \
	"$(mutation_verdict_for_message KILLED TestQuoted 'want "a b" got' "$W/msg.json")"

echo "== ANCHORING (#8213): every anchor variant fails somewhere =="
# THE FIXTURE IS THE POINT. Three real failing tests in three different
# shapes, including the spliced line captured verbatim from the #8000 matrix
# (note the truncated `TestR` fragment — two goroutines writing at once).
# A hand-written fixture with three tidy top-level lines cannot reproduce
# this and would score every pattern below identically.
cat > "$W/anchor.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
--- FAIL: TestTopLevel (0.01s)
    --- FAIL: TestParent/subtest (0.00s)
        barrier_test.go:171: took 300ms: the singular path left the barrier armed --- FAIL: TestR--- FAIL: TestRemoteFailoverDisarmsSupersededBarrier8000 (0.60s)
FAIL	github.com/psaab/xpf/pkg/cluster	1.2s
EOF

# The two anchors fail in OPPOSITE directions. Pinning both is what stops a
# future "fix" from tightening one and silently reopening the other.
ck "^--- FAIL misses the indented subtest AND the splice" \
	"1" "$(grep -cE '^--- FAIL' "$W/anchor.log")"
ck "^\\s+--- FAIL misses the TOP-LEVEL line (it has no leading whitespace)" \
	"1" "$(grep -cE '^\s+--- FAIL' "$W/anchor.log")"
ck "^\\s*--- FAIL catches both of those and still misses the splice" \
	"2" "$(grep -cE '^\s*--- FAIL' "$W/anchor.log")"

# The landed mitigation. Sound for the VERDICT because the decision is only
# "was anything named" — 3 real failures, and the count is >= 1 either way.
# FOUR, not three: the spliced line carries TWO markers (the truncated
# `TestR` fragment and the real name), so the count OVER-reports by one.
# That is the correct trade and it is why the counter is only used for the
# verdict — over-counting cannot turn a kill into an escape, while the
# anchored under-count could and did.
ck "the production unanchored counter sees every failure (and over-counts the splice)" \
	"4" "$(mutation_go_failed "$W/anchor.log")"
ck "the spliced log scores as a KILL, not an escape" \
	"yes 2 4 KILLED" "$(mutation_score_log go "$W/anchor.log" yes)"

# NEGATIVE CONTROL. Without this, a counter that returned a constant >= 1
# would satisfy every positive check above. A genuinely un-killed mutation
# must still score ESCAPED.
cat > "$W/anchor-clean.log" <<'EOF'
ok  	github.com/psaab/xpf/pkg/cli	6.409s
ok  	github.com/psaab/xpf/pkg/cluster	1.2s
EOF
ck "NEGATIVE CONTROL: a run with no failures still scores ESCAPED" \
	"yes 2 0 ESCAPED" "$(mutation_score_log go "$W/anchor-clean.log" yes)"

# ATTRIBUTION is where the unanchored count stops being enough: the splice
# yields a PHANTOM name from the truncated `TestR` fragment. Anything
# reporting WHICH test killed a mutant must use the -json path instead.
ck "the unanchored scan invents a phantom name from the truncated fragment" \
	"1" "$(grep -oE -- 'TestR--- FAIL' "$W/anchor.log" | grep -c . || true)"

# Rust is NOT exposed: libtest holds the stdout lock per result line, so its
# anchor is sound. Measured on a full parallel run of 5217 tests — zero
# markers off column 0. Pinned so nobody "fixes" it by symmetry with Go.
cat > "$W/rust-parallel.log" <<'EOF'
test afxdp::ha::tests::alpha ... ok
test afxdp::ha::tests::beta ... FAILED
test afxdp::ha::tests::gamma ... ok
EOF
ck "the Rust anchor still counts collection under parallelism" \
	"3" "$(mutation_rust_collected "$W/rust-parallel.log")"
ck "the Rust anchor still counts the failure under parallelism" \
	"1" "$(mutation_rust_failed "$W/rust-parallel.log")"

# ---------------------------------------------------------------------------
# #9158 pre-flight: refuse to mutate a target that has uncommitted changes.
#
# TWO DIRECTIONS, because a guard that only ever fires proves nothing and a
# guard that never fires proves less. The middle row is the one that makes the
# pair meaningful: identical predicate, identical caller, and the ONLY
# difference is whether the target was dirty.
#
# Fixture text rather than a repo, so this stays hermetic.
# ---------------------------------------------------------------------------
echo "== pre-flight dirty-target refusal (#9158) =="

ck "a clean target set returns 0" "0" \
	"$(mutation_dirty_targets "" >/dev/null 2>&1; echo $?)"
ck "a clean target set prints nothing" "" \
	"$(mutation_dirty_targets "" 2>/dev/null)"

ck "a MODIFIED target returns 1" "1" \
	"$(mutation_dirty_targets " M userspace-dp/src/nat/allocator.rs" >/dev/null 2>&1; echo $?)"
ck "and names the file it refused on" " M userspace-dp/src/nat/allocator.rs" \
	"$(mutation_dirty_targets " M userspace-dp/src/nat/allocator.rs" 2>/dev/null)"

# STAGED-but-uncommitted is dirty too: `git diff --quiet` (the applied-check
# this guard protects) compares against HEAD, so a staged change defeats it
# exactly as an unstaged one does.
ck "a STAGED target is dirty too" "1" \
	"$(mutation_dirty_targets "M  pkg/api/metrics.go" >/dev/null 2>&1; echo $?)"

# Whitespace-only output is what `git status --porcelain` yields for a clean
# tree through a shell that appends a newline. It must NOT read as dirty --
# that would refuse every clean run and make the guard useless.
ck "a blank line is not dirty" "0" \
	"$(mutation_dirty_targets "
" >/dev/null 2>&1; echo $?)"

ck "two dirty targets are both reported" "2" \
	"$(mutation_dirty_targets " M a.go
 M b.rs" 2>/dev/null | wc -l | tr -d ' ')"

echo "== empty / invalid GOTESTJSON_LOG guard (#19410) =="
# Pre-#19410 defect: when `test-race-dp` aborted before `test-go`'s recipe ran,
# `$GOTESTJSON_LOG` stayed empty, target attribution was skipped, and the
# pre-suite `--- FAIL:` scored every Go mutant KILLED.
: > "$W/empty-gotest.json"
printf '   \n\t\n' > "$W/whitespace-gotest.json"
printf 'not valid json at all\n' > "$W/corrupt-gotest.json"
printf '{"Action":"pass","Test":"TestA"}\n{"Action":"fail"\n' > "$W/truncated-gotest.json"
printf '{}\n' > "$W/nonevent-gotest.json"
cat > "$W/pre-suite-fail.log" <<'EOF'
--- FAIL: TestRaceGateCoversAllRaceNamedTests16715 (0.00s)
    docsref_test.go:38: repo root /work/lane does not look like a checkout: stat .git: no such file or directory
FAIL	github.com/psaab/xpf/pkg/docsref	0.02s
make: *** [Makefile:611: test-race-dp] Error 1
EOF
read -r _ _ _ pre_suite_verdict < <(mutation_score_log go "$W/pre-suite-fail.log" yes)
ck "pre-suite failure fixture initially scores KILLED before JSON guard (#19410)" \
	"KILLED" "$pre_suite_verdict"
ck "empty GOTESTJSON_LOG turns that pre-suite KILLED into VOID (#19410)" \
	"VOID(empty GOTESTJSON_LOG)" \
	"$(mutation_verdict_require_go_json "$pre_suite_verdict" "$W/empty-gotest.json")"
ck "empty path argument turns KILLED into VOID (#19410)" \
	"VOID(empty GOTESTJSON_LOG)" \
	"$(mutation_verdict_require_go_json KILLED "")"
ck "missing GOTESTJSON_LOG path turns KILLED into VOID (#19410)" \
	"VOID(empty GOTESTJSON_LOG)" \
	"$(mutation_verdict_require_go_json KILLED "$W/does-not-exist.json")"
ck "whitespace-only GOTESTJSON_LOG turns KILLED into VOID (#19410)" \
	"VOID(empty GOTESTJSON_LOG)" \
	"$(mutation_verdict_require_go_json KILLED "$W/whitespace-gotest.json")"
ck "corrupt non-JSON GOTESTJSON_LOG turns KILLED into VOID (#19410)" \
	"VOID(invalid GOTESTJSON_LOG)" \
	"$(mutation_verdict_require_go_json KILLED "$W/corrupt-gotest.json")"
ck "truncated trailing JSON in GOTESTJSON_LOG turns KILLED into VOID (#19410)" \
	"VOID(invalid GOTESTJSON_LOG)" \
	"$(mutation_verdict_require_go_json KILLED "$W/truncated-gotest.json")"
ck "valid JSON object without string Action turns KILLED into VOID (#19410)" \
	"VOID(invalid GOTESTJSON_LOG)" \
	"$(mutation_verdict_require_go_json KILLED "$W/nonevent-gotest.json")"
ck "empty GOTESTJSON_LOG turns ESCAPED into VOID (#19410)" \
	"VOID(empty GOTESTJSON_LOG)" \
	"$(mutation_verdict_require_go_json ESCAPED "$W/empty-gotest.json")"
ck "empty GOTESTJSON_LOG preserves a more specific VOID(build break) (#19410)" \
	"VOID(build break)" \
	"$(mutation_verdict_require_go_json 'VOID(build break)' "$W/empty-gotest.json")"
ck "empty GOTESTJSON_LOG preserves VOID(run did not finish: timeout) (#19410)" \
	"VOID(run did not finish: timeout)" \
	"$(mutation_verdict_require_go_json 'VOID(run did not finish: timeout)' "$W/empty-gotest.json")"
ck "empty GOTESTJSON_LOG preserves REFUSED verdicts unchanged (#19410)" \
	"REFUSED(no gate covers: rust)" \
	"$(mutation_verdict_require_go_json 'REFUSED(no gate covers: rust)' "$W/empty-gotest.json")"
ck "non-empty valid GOTESTJSON_LOG keeps KILLED (#19410 positive control)" \
	"KILLED" \
	"$(mutation_verdict_require_go_json KILLED "$W/msg.json")"
ck "non-empty valid GOTESTJSON_LOG keeps ESCAPED (#19410 positive control)" \
	"ESCAPED" \
	"$(mutation_verdict_require_go_json ESCAPED "$W/msg.json")"
# Wiring check: mutate.sh must wire the exact live assignment line calling
# mutation_verdict_require_go_json on $GOTESTJSON_LOG (anchored so comments or
# dead branches cannot satisfy it).
# shellcheck disable=SC2016  # literal shell variables matched in mutate.sh
grep -qE '^[[:space:]]*verdict=\$\(mutation_verdict_require_go_json "\$verdict" "\$GOTESTJSON_LOG"\)[[:space:]]*$' "$here/mutate.sh" && r=0 || r=1
ck "scripts/mutate.sh wires mutation_verdict_require_go_json on Go cells (#19410)" "0" "$r"

echo "== TSV spec row parser: empty new / consecutive tabs (#19572) =="
# Pre-#19572 defect: `while IFS=$'\t' read -r label file old new target expect`
# treated tab as IFS whitespace and collapsed consecutive `\t\t`, shifting
# `target` into `new` and `expect` into `target` on every deletion cell (empty
# `new`) carrying a `target` column.
p_label="" p_file="" p_old="" p_new="" p_target="" p_expect=""

# 4-column deletion row (empty new, no target, no expect).
mutation_parse_spec_row $'D4\tpkg/a.go\t\\tfoo()\\n\t' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "4-col deletion row returns 0 (#19572)" "0" "$r"
ck "4-col deletion row keeps label|file|old|new|target|expect (#19572)" \
	'D4|pkg/a.go|\tfoo()\n|||' \
	"$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

# 5-column deletion row (empty new + target, no trailing tab).
mutation_parse_spec_row $'D5\tpkg/a.go\t\\tm.refreshGenericDataMembers(cfg)\\n\t\tTestRefresh19110' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "5-col deletion row returns 0 (#19572)" "0" "$r"
ck "5-col deletion row preserves empty new and target (#19572)" \
	'D5|pkg/a.go|\tm.refreshGenericDataMembers(cfg)\n||TestRefresh19110|' \
	"$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

# 5-column deletion row with trailing tab (empty expect, like 19110.tsv M13).
mutation_parse_spec_row $'D5t\tpkg/a.go\t\\tm.refreshGenericDataMembers(cfg)\\n\t\tTestRefresh19110\t' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "5-col deletion row with trailing tab preserves empty new and target (#19572)" \
	'0|D5t|pkg/a.go|\tm.refreshGenericDataMembers(cfg)\n||TestRefresh19110|' \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

# 6-column deletion row (empty new + target + expect).
mutation_parse_spec_row $'D6\tpkg/a.go\t\\t\\tif mem.disabled {\\n\\t\\t}\\n\t\tTestDisabled19110\tunder a stale verdict' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "6-col deletion row preserves empty new, target, and expect (#19572)" \
	'0|D6|pkg/a.go|\t\tif mem.disabled {\n\t\t}\n||TestDisabled19110|under a stale verdict' \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

# Empty target with non-empty expect (both with non-empty new and empty new).
mutation_parse_spec_row $'ET1\tpkg/a.go\told\tnew\t\tonly expect' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "empty target with non-empty new and expect does not shift expect into target (#19572)" \
	'0|ET1|pkg/a.go|old|new||only expect' \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

mutation_parse_spec_row $'ET2\tpkg/a.go\told\t\t\tonly expect' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "empty new AND empty target with non-empty expect preserves both empty fields (#19572)" \
	'0|ET2|pkg/a.go|old|||only expect' \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

# Leading/trailing spaces, spaces-only new, backslashes, quotes, globs, and %s.
mutation_parse_spec_row $'WS1\tpkg/a.go\t  \\t*p[0] = "a\\\\b"  \t   \tTestWS\t  want "%s"  ' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "leading/trailing spaces, spaces-only new, backslashes, globs preserved verbatim (#19572)" \
	'0|WS1|pkg/a.go|  \t*p[0] = "a\\b"  |   |TestWS|  want "%s"  ' \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

# CRLF trailing CR stripped without eating escaped \r; extra 7th col ignored.
mutation_parse_spec_row $'CR5\tpkg/a.go\told\\r\t\tTestCR5\r' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "CRLF stripped from 5-col deletion row while escaped \\r stays (#19572)" \
	'0|CR5|pkg/a.go|old\r||TestCR5|' \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

mutation_parse_spec_row $'EX7\tpkg/a.go\told\t\tTestEX7\texpect msg\textra col 7\r' \
	p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "extra 7th column and CRLF do not corrupt expect (#19572)" \
	'0|EX7|pkg/a.go|old||TestEX7|expect msg' \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

# Comments, blank lines, whitespace-only lines, and empty-label rows return 1
# and clear output variables so stale state from a prior row never leaks.
mutation_parse_spec_row '# a comment row' p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "comment row skipped and output vars cleared (#19572)" "1||||||" \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

mutation_parse_spec_row '' p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "empty row skipped (#19572)" "1" "$r"

mutation_parse_spec_row $'   \t  ' p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "whitespace-only row skipped (#19572)" "1" "$r"

mutation_parse_spec_row $'\tpkg/a.go\told\tnew\tTestX' p_label p_file p_old p_new p_target p_expect && r=0 || r=1
ck "empty-label row skipped and output vars cleared (#19572)" "1||||||" \
	"$r|$p_label|$p_file|$p_old|$p_new|$p_target|$p_expect"

# Spec file with CRLF, comments, empty-new rows, and final line WITHOUT trailing newline.
printf '# header comment\n\nC1\tpkg/b.go\told1\t\tTestB1\r\nC2\tpkg/a.go\told2\t\tTestA2\tmsg2' > "$W/no-nl.tsv"
ck "mutation_spec_files reads CRLF and final line without trailing newline (#19572)" \
	$'pkg/a.go\npkg/b.go' "$(mutation_spec_files "$W/no-nl.tsv")"

echo "== real in-tree test/mutants/19110.tsv empty-new rows (#19572) =="
spec_19110="$here/../test/mutants/19110.tsv"
if [ -f "$spec_19110" ]; then
	r19110_total=0
	r19110_empty_new=0
	r19110_missing_target=0
	r19110_summary=""
	m13_old=""
	while IFS= read -r row || [ -n "$row" ]; do
		mutation_parse_spec_row "$row" p_label p_file p_old p_new p_target p_expect || continue
		r19110_total=$((r19110_total + 1))
		[ -z "$p_target" ] && r19110_missing_target=$((r19110_missing_target + 1))
		if [ -z "$p_new" ]; then
			r19110_empty_new=$((r19110_empty_new + 1))
			r19110_summary="${r19110_summary}${p_label}|${p_file}|${p_target}|${p_expect}"$'\n'
			[ "$p_label" = "M13-Compile-skips-refresh" ] && m13_old="$p_old"
		fi
	done < "$spec_19110"
	ck "19110.tsv parses all 81 rows with non-empty target (#19572)" \
		"81|0" "$r19110_total|$r19110_missing_target"
	ck "19110.tsv yields all 9 empty-new deletion rows without shifting target into new (#19572)" \
		"9" "$r19110_empty_new"
	ck "19110.tsv M13 old anchor preserves escaped \\t and \\n verbatim (#19572)" \
		'\tm.refreshGenericDataMembers(cfg)\n' "$m13_old"
	want_19110_del="$(cat <<'EOF'
M13-Compile-skips-refresh|pkg/dataplane/userspace/manager_compile.go|TestCompileRefreshesGenericDataMembersAfterTheAttach19110|
M15-mapper-loses-blocker|pkg/dataplane/userspace/manager_ha.go|TestGenericDataMemberBlocksTakeoverWhilePeerAlive19110|
M16-occupied-falls-back-to-generic|pkg/dataplane/loader.go|TestPersistentOccupancyFailsWithoutGenericFallback19110|
R15-disabled-member-blocks-under-a-stale-verdict|pkg/dataplane/userspace/member_shim_verdict_19140.go|TestMissingDataMemberDisabledMemberIsNotABlocker19110|under a stale verdict
R19-status-loop-never-observes|pkg/dataplane/userspace/missing_data_member_19110.go|TestStatusLoopObservesAfterUnlock19110|does not call
R19-status-loop-never-observes|pkg/dataplane/userspace/missing_data_member_19110.go|TestStatusLoopObservesAfterUnlock19110|does not call
R27-refresh-never-bumps-the-generation|pkg/dataplane/userspace/manager_link_refresh.go|TestMissingDataMemberReplacedDeviceDropsTheExemption19110|within the freshness window
R27-refresh-never-bumps-the-generation|pkg/dataplane/userspace/manager_link_refresh.go|TestMissingDataMemberReplacedDeviceDropsTheExemption19110|within the freshness window
R33-compile-records-no-baseline|pkg/dataplane/userspace/generic_data_member_19110.go|TestMissingDataMemberUnrelatedLinkEventKeepsTheExemption19110|unrelated link event
EOF
)"
	ck "19110.tsv all 9 empty-new rows preserve exact file, target, and expect (#19572)" \
		"$want_19110_del" "${r19110_summary%$'\n'}"
	# #20862: ordered unique-anchor preflight across all 74 grouped labels (incl. M2 multi-edit)
	# plus negative control with a planted stale R1 signature.
	preflight_out=$(python3 "$here/../test/mutants/run_focused.py" --preflight --src "$here/.." --spec "$spec_19110" 2>&1)
	preflight_rc=$?
	ck "19110.tsv ordered unique-anchor preflight passes on live tree (#20862)" "0" "$preflight_rc"
	sed 's/missingDataMemberReasonsForRGLocked(peerAlive, rgID)/missingDataMemberReasonsLocked(peerAlive)/' \
		"$spec_19110" > "$W/stale-r1.tsv"
	stale_out=$(python3 "$here/../test/mutants/run_focused.py" --preflight --src "$here/.." --spec "$W/stale-r1.tsv" 2>&1)
	stale_rc=$?
	ck "19110.tsv preflight rejects planted stale R1 row (#20862)" "1" "$stale_rc"
	case "$stale_out" in
		*"R1-readiness-ignores-a-missing-member"*)
			ck "19110.tsv preflight names failed R1 row (#20862)" "1" "1" ;;
		*)
			ck "19110.tsv preflight names failed R1 row (#20862)" "contains R1" "$stale_out" ;;
	esac
else
	echo "  FAIL test/mutants/19110.tsv missing at $spec_19110"
	fails=$((fails + 1))
fi

echo "== end-to-end hermetic mutate.sh deletion cells (#19572) =="
# Wiring checks on scripts/mutate.sh itself: must not have a live `IFS=$'\t' read`
# loop and must dispatch spec rows through `mutation_parse_spec_row`.
# shellcheck disable=SC2016  # literal shell syntax matched in mutate.sh
grep -qE "^[[:space:]]*[^#]*IFS=\\\$'\\\\t'[[:space:]]+read" "$here/mutate.sh" && r=1 || r=0
ck "scripts/mutate.sh contains no live IFS=\$'\\t' read loop (#19572)" "0" "$r"
grep -qE '^[[:space:]]*mutation_parse_spec_row[[:space:]]' "$here/mutate.sh" && r=0 || r=1
ck "scripts/mutate.sh parses spec rows via mutation_parse_spec_row (#19572)" "0" "$r"

# Full end-to-end dry/mock execution of scripts/mutate.sh with hermetic mock
# `git` and `make` shims: verifies deletion cells with 4/5/6 columns (plus an
# empty-target+expect cell and a final line without trailing newline) actually
# delete the Go line instead of inserting the target test name, run NAME and
# MESSAGE attribution, and restore the source file afterwards.
e2e_dir="$W/e2e"
e2e_repo="$e2e_dir/repo"
e2e_orig="$e2e_dir/orig"
e2e_bin="$e2e_dir/bin"
mkdir -p "$e2e_repo/pkg/demo" "$e2e_orig/pkg/demo" "$e2e_bin" "$e2e_dir/work"

cat > "$e2e_repo/pkg/demo/demo.go" <<'EOF'
package demo

func Compile(m *Manager, cfg *Config) {
	m.refreshGenericDataMembers(cfg)
	m.finish()
}
EOF
cp "$e2e_repo/pkg/demo/demo.go" "$e2e_orig/pkg/demo/demo.go"

cat > "$e2e_dir/expected-deleted.go" <<'EOF'
package demo

func Compile(m *Manager, cfg *Config) {
	m.finish()
}
EOF

cat > "$e2e_bin/git" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-C" ]; then
	repo="$2"
	shift 2
else
	repo="."
fi
case "${1:-}" in
status)
	exit 0
	;;
diff)
	file="${*: -1}"
	cmp -s "$repo/$file" "$E2E_ORIG_DIR/$file"
	exit $?
	;;
*)
	exit 1
	;;
esac
EOF
chmod +x "$e2e_bin/git"

cat > "$e2e_bin/make" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
seq_file="$E2E_DIR/call.seq"
n=0
[ -f "$seq_file" ] && n=$(cat "$seq_file")
n=$((n + 1))
printf '%s\n' "$n" > "$seq_file"
cp "pkg/demo/demo.go" "$E2E_DIR/observed-$n.go"

if ! cmp -s "pkg/demo/demo.go" "$E2E_DIR/expected-deleted.go"; then
	echo "# github.com/psaab/xpf/pkg/demo"
	echo "pkg/demo/demo.go:4:1: syntax error: unexpected mutated line"
	printf 'FAIL\tgithub.com/psaab/xpf/pkg/demo [build failed]\n'
	exit 1
fi

cat > "$GOTESTJSON" <<'JSON'
{"Action":"run","Package":"github.com/psaab/xpf/pkg/demo","Test":"TestCompileRefreshesGenericDataMembersAfterTheAttach19110"}
{"Action":"output","Package":"github.com/psaab/xpf/pkg/demo","Test":"TestCompileRefreshesGenericDataMembersAfterTheAttach19110","Output":"    compile_test.go:42: missing refresh after attach\n"}
{"Action":"fail","Package":"github.com/psaab/xpf/pkg/demo","Test":"TestCompileRefreshesGenericDataMembersAfterTheAttach19110"}
{"Action":"fail","Package":"github.com/psaab/xpf/pkg/demo"}
JSON
echo "--- FAIL: TestCompileRefreshesGenericDataMembersAfterTheAttach19110 (0.01s)"
echo "    compile_test.go:42: missing refresh after attach"
printf 'FAIL\tgithub.com/psaab/xpf/pkg/demo\t0.01s\n'
exit 1
EOF
chmod +x "$e2e_bin/make"

# Note: last line intentionally omits trailing newline.
{
	printf '# deletion cell e2e spec\n'
	printf 'D4-no-target\tpkg/demo/demo.go\t\\tm.refreshGenericDataMembers(cfg)\\n\t\n'
	printf 'D5-target-only\tpkg/demo/demo.go\t\\tm.refreshGenericDataMembers(cfg)\\n\t\tTestCompileRefreshesGenericDataMembersAfterTheAttach19110\t\n'
	printf 'D6-expect-hit\tpkg/demo/demo.go\t\\tm.refreshGenericDataMembers(cfg)\\n\t\tTestCompileRefreshesGenericDataMembersAfterTheAttach19110\tmissing refresh after attach\n'
	printf 'D6-empty-target\tpkg/demo/demo.go\t\\tm.refreshGenericDataMembers(cfg)\\n\t\t\tmissing refresh after attach\n'
	printf 'D6-expect-miss\tpkg/demo/demo.go\t\\tm.refreshGenericDataMembers(cfg)\\n\t\tTestCompileRefreshesGenericDataMembersAfterTheAttach19110\tunrelated failure text'
} > "$e2e_dir/spec.tsv"

e2e_out="$e2e_dir/results.tsv"
e2e_stdout="$e2e_dir/stdout.log"
PATH="$e2e_bin:$PATH" \
	REPO="$e2e_repo" \
	MUTATE_WORKDIR="$e2e_dir/work" \
	GOTESTJSON_LOG="$e2e_dir/gotest.json" \
	E2E_DIR="$e2e_dir" \
	E2E_ORIG_DIR="$e2e_orig" \
	bash "$here/mutate.sh" "$e2e_dir/spec.tsv" "$e2e_out" > "$e2e_stdout" 2>&1
e2e_rc=$?
ck "e2e mutate.sh exits 0 on deletion spec (#19572)" "0" "$e2e_rc"
ck "e2e mutate.sh ran all 5 deletion cells including no-newline last row (#19572)" \
	"5" "$(cat "$e2e_dir/call.seq" 2>/dev/null || echo 0)"

for idx in 1 2 3 4 5; do
	cmp -s "$e2e_dir/observed-$idx.go" "$e2e_dir/expected-deleted.go" && r=0 || r=1
	ck "e2e cell $idx deleted the line verbatim instead of inserting target (#19572)" "0" "$r"
done

cmp -s "$e2e_repo/pkg/demo/demo.go" "$e2e_orig/pkg/demo/demo.go" && r=0 || r=1
ck "e2e mutate.sh restored target file byte-identical after batch (#19572)" "0" "$r"

e2e_verdicts="$(awk -F'\t' 'NR>1 { print $1 "=" $8 }' "$e2e_out")"
want_e2e_verdicts="$(cat <<'EOF'
D4-no-target=KILLED
D5-target-only=KILLED
D6-expect-hit=KILLED
D6-empty-target=KILLED
D6-expect-miss=KILLED-WRONG-MSG
EOF
)"
ck "e2e deletion cells score KILLED / KILLED-WRONG-MSG with full attribution (#19572)" \
	"$want_e2e_verdicts" "$e2e_verdicts"

grep -q 'attributed by NAME to TestCompileRefreshesGenericDataMembersAfterTheAttach19110' "$e2e_stdout" && r=0 || r=1
ck "e2e stdout reports NAME attribution on deletion cell (#19572)" "0" "$r"
grep -q 'and by MESSAGE: its output contains the expected text' "$e2e_stdout" && r=0 || r=1
ck "e2e stdout reports MESSAGE attribution on 6-col deletion cell (#19572)" "0" "$r"
grep -q '\[D6-empty-target\] note: the expect column needs a target column' "$e2e_stdout" && r=0 || r=1
ck "e2e empty-target+expect cell keeps expect separate and logs note (#19572)" "0" "$r"

echo "== path-aware compile-unit refusal gate (#19573) =="
# Pre-#19573 defect: mutation_lang_of classified solely by bare `*.rs` extension,
# so mutations to `userspace-xdp/src/lib.rs` (Aya eBPF shim crate, never compiled
# by `make test-rust`) and standalone Rust crates (`test/xsk-repro/main.rs`,
# `test/incus/*/src/main.rs`) passed mutation_can_score, ran an unchanged
# `userspace-dp` test suite, and scored ESCAPED instead of REFUSED.
ck "userspace-dp src path -> rust (#19573)" "rust" \
	"$(mutation_lang_of userspace-dp/src/afxdp/frame.rs)"
ck "./userspace-dp src path -> rust (#19573)" "rust" \
	"$(mutation_lang_of ./userspace-dp/src/afxdp/frame.rs)"
ck "././userspace-dp//src/./main.rs -> rust (#19573)" "rust" \
	"$(mutation_lang_of ././userspace-dp//src/./main.rs)"
ck "userspace-dp/src/../src/main.rs -> rust (#19573)" "rust" \
	"$(mutation_lang_of userspace-dp/src/../src/main.rs)"
ck "userspace-dp tests path -> rust (#19573)" "rust" \
	"$(mutation_lang_of userspace-dp/tests/heartbeat_failclosed_doc_guard.rs)"
ck "userspace-dp build.rs -> rust (#19573)" "rust" \
	"$(mutation_lang_of userspace-dp/build.rs)"
ck "userspace-dp build_support helper -> rust (#19573)" "rust" \
	"$(mutation_lang_of userspace-dp/build_support/libversions.rs)"

# `userspace-dp/benches/*.rs` is only `cargo check --benches` in Leg 0 (never
# executed), so runtime mutations cannot be killed and must fail closed as
# `rust-bench` -> REFUSED.
ck "userspace-dp benches path -> rust-bench (#19573)" "rust-bench" \
	"$(mutation_lang_of userspace-dp/benches/snat_allocator.rs)"
ck "./userspace-dp/benches/snat_allocator.rs -> rust-bench (#19573)" "rust-bench" \
	"$(mutation_lang_of ./userspace-dp/benches/snat_allocator.rs)"

# Separate Aya eBPF crate `userspace-xdp/` fails closed as `rust-xdp` (both
# `lib.rs` and helper modules like `wg_classify.rs` / `ipv6_ext_walk.rs`, since
# `make test-rust` never compiles the BPF crate or verifies userspace_xdp_bpfel.o).
ck "userspace-xdp/src/lib.rs -> rust-xdp (#19573)" "rust-xdp" \
	"$(mutation_lang_of userspace-xdp/src/lib.rs)"
ck "./userspace-xdp/src/lib.rs -> rust-xdp (#19573)" "rust-xdp" \
	"$(mutation_lang_of ./userspace-xdp/src/lib.rs)"
ck "userspace-xdp//src/./lib.rs -> rust-xdp (#19573)" "rust-xdp" \
	"$(mutation_lang_of userspace-xdp//src/./lib.rs)"
ck "userspace-dp/../userspace-xdp/src/lib.rs cannot bypass into rust (#19573)" "rust-xdp" \
	"$(mutation_lang_of userspace-dp/../userspace-xdp/src/lib.rs)"
ck "userspace-xdp/src/wg_classify.rs helper fails closed as rust-xdp (#19573)" "rust-xdp" \
	"$(mutation_lang_of userspace-xdp/src/wg_classify.rs)"
ck "userspace-xdp/src/ipv6_ext_walk.rs helper fails closed as rust-xdp (#19573)" "rust-xdp" \
	"$(mutation_lang_of userspace-xdp/src/ipv6_ext_walk.rs)"

# Standalone `.rs` crates and non-compiled targets outside `userspace-dp`.
ck "test/xsk-repro/main.rs -> rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_lang_of test/xsk-repro/main.rs)"
ck "./test/xsk-repro/main.rs -> rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_lang_of ./test/xsk-repro/main.rs)"
ck "test/incus/newflow-gen/src/main.rs -> rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_lang_of test/incus/newflow-gen/src/main.rs)"
ck "test/incus/cold-path-flooder/src/main.rs -> rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_lang_of test/incus/cold-path-flooder/src/main.rs)"
ck "docs/log/*.rs -> rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_lang_of docs/log/9629-red-2026-09-17/red-input-coordinator-tests.rs)"
ck "userspace-dp/target/*.rs -> rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_lang_of userspace-dp/target/debug/build/x/out/gen.rs)"
ck "userspace-dp/examples/*.rs -> rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_lang_of userspace-dp/examples/demo.rs)"
ck "userspace-dp/../test/xsk-repro/main.rs -> rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_lang_of userspace-dp/../test/xsk-repro/main.rs)"

# Path escapes, absolute paths, directory-form paths (/, /., /..), empty paths
# fail closed as unknown.
ck "../userspace-dp/src/main.rs escapes repo root -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of ../userspace-dp/src/main.rs)"
ck "userspace-dp/../../userspace-dp/src/main.rs escapes repo root -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of userspace-dp/../../userspace-dp/src/main.rs)"
ck "/userspace-dp/src/main.rs absolute path -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of /userspace-dp/src/main.rs)"
ck "userspace-dp/src/main.rs/ trailing slash -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of userspace-dp/src/main.rs/)"
ck "userspace-dp/src/main.rs/. trailing dot -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of userspace-dp/src/main.rs/.)"
ck "userspace-dp/src/main.rs/x/.. trailing dotdot -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of userspace-dp/src/main.rs/x/..)"
ck "bare . -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of .)"
ck "bare .. -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of ..)"
ck "empty path -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of "")"
ck "../outside.go escapes repo root -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of ../outside.go)"
ck "/etc/outside.go absolute path -> unknown (#19573)" "unknown" \
	"$(mutation_lang_of /etc/outside.go)"

# Go path normalization and Go-ignored directories/files.
ck "./pkg/natshow/source.go -> go (#19573)" "go" \
	"$(mutation_lang_of ./pkg/natshow/source.go)"
ck "pkg/demo/testdata/fixture.go -> go-ignored (#19573)" "go-ignored" \
	"$(mutation_lang_of pkg/demo/testdata/fixture.go)"
ck "pkg/demo/_ignored.go -> go-ignored (#19573)" "go-ignored" \
	"$(mutation_lang_of pkg/demo/_ignored.go)"
ck "pkg/demo/.hidden.go -> go-ignored (#19573)" "go-ignored" \
	"$(mutation_lang_of pkg/demo/.hidden.go)"
ck "vendor/example.com/a/a.go -> go-ignored (#19573)" "go-ignored" \
	"$(mutation_lang_of vendor/example.com/a/a.go)"

# Refusal gate predicates on the new compile-unit classes.
mutation_can_score "$(mutation_langs_of userspace-dp/src/afxdp/frame.rs)" "go rust" && r=0 || r=1
ck "userspace-dp/src/afxdp/frame.rs is scorable by go+rust (#19573)" "0" "$r"
mutation_can_score "$(mutation_langs_of userspace-dp/benches/snat_allocator.rs)" "go rust" && r=0 || r=1
ck "userspace-dp/benches/snat_allocator.rs is NOT scorable by go+rust (#19573)" "1" "$r"
ck "userspace-dp/benches/snat_allocator.rs uncovered gate is rust-bench (#19573)" "rust-bench" \
	"$(mutation_uncovered "$(mutation_langs_of userspace-dp/benches/snat_allocator.rs)" "go rust")"
mutation_can_score "$(mutation_langs_of userspace-xdp/src/lib.rs)" "go rust" && r=0 || r=1
ck "userspace-xdp/src/lib.rs is NOT scorable by go+rust (#19573)" "1" "$r"
ck "userspace-xdp/src/lib.rs uncovered gate is rust-xdp (#19573)" "rust-xdp" \
	"$(mutation_uncovered "$(mutation_langs_of userspace-xdp/src/lib.rs)" "go rust")"
mutation_can_score "$(mutation_langs_of test/xsk-repro/main.rs)" "go rust" && r=0 || r=1
ck "test/xsk-repro/main.rs is NOT scorable by go+rust (#19573)" "1" "$r"
ck "test/xsk-repro/main.rs uncovered gate is rust-standalone (#19573)" "rust-standalone" \
	"$(mutation_uncovered "$(mutation_langs_of test/xsk-repro/main.rs)" "go rust")"
mixed_langs="$(mutation_langs_of userspace-dp/src/main.rs userspace-xdp/src/lib.rs | tr '\n' ' ')"
mutation_can_score "$mixed_langs" "go rust" && r=0 || r=1
ck "mixed userspace-dp + userspace-xdp cell is NOT scorable (#19573)" "1" "$r"
ck "mixed cell names rust-xdp as uncovered (#19573)" "rust-xdp" \
	"$(mutation_uncovered "$mixed_langs" "go rust")"
mutation_can_score "" "go rust" && r=0 || r=1
ck "empty lang set fails closed in mutation_can_score (#19573)" "1" "$r"
ck "mutation_score_log refuses rust-bench directly (#19573)" \
	"no 0 0 REFUSED(no gate covers this language)" \
	"$(mutation_score_log rust-bench /dev/null yes)"
ck "mutation_score_log refuses rust-xdp directly (#19573)" \
	"no 0 0 REFUSED(no gate covers this language)" \
	"$(mutation_score_log rust-xdp /dev/null yes)"
ck "mutation_score_log refuses rust-standalone directly (#19573)" \
	"no 0 0 REFUSED(no gate covers this language)" \
	"$(mutation_score_log rust-standalone /dev/null yes)"

echo "== end-to-end hermetic mutate.sh Rust path refusal (#19573) =="
# Full end-to-end mock run of scripts/mutate.sh proving:
#   1. userspace-xdp/src/lib.rs (bare, ./, and userspace-dp/../ bypass),
#      userspace-xdp/src/wg_classify.rs, and standalone crates
#      (test/xsk-repro/main.rs, test/incus/newflow-gen/src/main.rs,
#      test/incus/cold-path-flooder/src/main.rs) all score REFUSED with ZERO
#      `make test-rust` invocations and zero file modifications;
#   2. userspace-dp/src/afxdp/frame.rs (bare and ./) still runs `make test-rust`,
#      mutates cleanly, scores KILLED, and restores byte-identically;
#   3. an unsupported MUTATE_GATES value (e.g. `go rust rust-xdp`) fails closed
#      at startup with exit 2.
r19573_dir="$W/e2e-19573"
r19573_repo="$r19573_dir/repo"
r19573_orig="$r19573_dir/orig"
r19573_bin="$r19573_dir/bin"
mkdir -p \
	"$r19573_repo/userspace-dp/src/afxdp" \
	"$r19573_repo/userspace-dp/benches" \
	"$r19573_repo/userspace-xdp/src" \
	"$r19573_repo/test/xsk-repro" \
	"$r19573_repo/test/incus/newflow-gen/src" \
	"$r19573_repo/test/incus/cold-path-flooder/src" \
	"$r19573_orig/userspace-dp/src/afxdp" \
	"$r19573_orig/userspace-dp/benches" \
	"$r19573_orig/userspace-xdp/src" \
	"$r19573_orig/test/xsk-repro" \
	"$r19573_orig/test/incus/newflow-gen/src" \
	"$r19573_orig/test/incus/cold-path-flooder/src" \
	"$r19573_bin" "$r19573_dir/work"

cat > "$r19573_repo/userspace-dp/src/afxdp/frame.rs" <<'EOF'
pub fn drop_invalid() -> bool {
    true
}
EOF
cat > "$r19573_repo/userspace-dp/benches/snat_allocator.rs" <<'EOF'
fn main() { let _x = 1; }
EOF
cat > "$r19573_repo/userspace-xdp/src/lib.rs" <<'EOF'
pub fn drop_degraded_transit() -> u32 {
    1 // XDP_DROP
}
EOF
cat > "$r19573_repo/userspace-xdp/src/wg_classify.rs" <<'EOF'
pub fn is_wg_data() -> bool {
    true
}
EOF
cat > "$r19573_repo/test/xsk-repro/main.rs" <<'EOF'
fn main() { let _x = 1; }
EOF
cat > "$r19573_repo/test/incus/newflow-gen/src/main.rs" <<'EOF'
fn main() { let _x = 1; }
EOF
cat > "$r19573_repo/test/incus/cold-path-flooder/src/main.rs" <<'EOF'
fn main() { let _x = 1; }
EOF

for f in \
	userspace-dp/src/afxdp/frame.rs \
	userspace-dp/benches/snat_allocator.rs \
	userspace-xdp/src/lib.rs \
	userspace-xdp/src/wg_classify.rs \
	test/xsk-repro/main.rs \
	test/incus/newflow-gen/src/main.rs \
	test/incus/cold-path-flooder/src/main.rs; do
	cp "$r19573_repo/$f" "$r19573_orig/$f"
done

cat > "$r19573_bin/git" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-C" ]; then
	repo="$2"
	shift 2
else
	repo="."
fi
case "${1:-}" in
status)
	exit 0
	;;
diff)
	file="${*: -1}"
	cmp -s "$repo/$file" "$E2E_ORIG_DIR/$file"
	exit $?
	;;
*)
	exit 1
	;;
esac
EOF
chmod +x "$r19573_bin/git"

# Mock `make`: records every call; models real `make test-rust` by compiling
# ONLY `userspace-dp/src/afxdp/frame.rs` (passing cleanly whenever that file is
# unchanged, which is why unrefused `userspace-xdp` cells used to score ESCAPED).
cat > "$r19573_bin/make" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
printf '%s\n' "$*" >> "$E2E_DIR/make.calls"
if cmp -s "userspace-dp/src/afxdp/frame.rs" "$E2E_ORIG_DIR/userspace-dp/src/afxdp/frame.rs"; then
	echo "running 2 tests"
	echo "test afxdp::frame::tests::drop_invalid_true ... ok"
	echo "test afxdp::frame::tests::other ... ok"
	echo "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s"
	exit 0
fi
echo "running 2 tests"
echo "test afxdp::frame::tests::drop_invalid_true ... FAILED"
echo "test afxdp::frame::tests::other ... ok"
echo "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s"
echo "error: test failed, to rerun pass \`--bin xpf-userspace-dp\`"
exit 1
EOF
chmod +x "$r19573_bin/make"

# First, an XDP-only spec must invoke `make` ZERO times and score REFUSED.
printf 'XDP-only\tuserspace-xdp/src/lib.rs\t1 // XDP_DROP\t2 // XDP_PASS\n' \
	> "$r19573_dir/xdp-only.tsv"
rm -f "$r19573_dir/make.calls"
PATH="$r19573_bin:$PATH" \
	REPO="$r19573_repo" \
	MUTATE_WORKDIR="$r19573_dir/work" \
	GOTESTJSON_LOG="$r19573_dir/gotest.json" \
	E2E_DIR="$r19573_dir" \
	E2E_ORIG_DIR="$r19573_orig" \
	bash "$here/mutate.sh" "$r19573_dir/xdp-only.tsv" "$r19573_dir/xdp-only-out.tsv" \
	> "$r19573_dir/xdp-only.stdout" 2>&1
r19573_rc=$?
ck "e2e XDP-only mutate.sh exits 0 (#19573)" "0" "$r19573_rc"
ck "e2e XDP-only spec invokes make ZERO times (#19573)" "0" \
	"$([ -f "$r19573_dir/make.calls" ] && wc -l < "$r19573_dir/make.calls" | tr -d ' ' || echo 0)"
ck "e2e XDP-only spec scores REFUSED(no gate covers: rust-xdp) (#19573)" \
	"XDP-only=REFUSED(no gate covers: rust-xdp)" \
	"$(awk -F'\t' 'NR>1 { print $1 "=" $8 }' "$r19573_dir/xdp-only-out.tsv")"

# Second, mixed batch covering all refused Rust classes + two scorable dp cells.
{
	printf '# rust path refusal e2e spec (#19573)\n'
	printf 'DP-bench\tuserspace-dp/benches/snat_allocator.rs\t1\t2\n'
	printf 'XDP-lib\tuserspace-xdp/src/lib.rs\t1 // XDP_DROP\t2 // XDP_PASS\n'
	printf 'XDP-lib-dot\t./userspace-xdp/src/lib.rs\t1 // XDP_DROP\t2 // XDP_PASS\n'
	printf 'XDP-lib-dotdot\tuserspace-dp/../userspace-xdp/src/lib.rs\t1 // XDP_DROP\t2 // XDP_PASS\n'
	printf 'XDP-helper\tuserspace-xdp/src/wg_classify.rs\ttrue\tfalse\n'
	printf 'Standalone-xsk\ttest/xsk-repro/main.rs\t1\t2\n'
	printf 'Standalone-newflow\ttest/incus/newflow-gen/src/main.rs\t1\t2\n'
	printf 'Standalone-flooder\ttest/incus/cold-path-flooder/src/main.rs\t1\t2\n'
	printf 'DP-frame\tuserspace-dp/src/afxdp/frame.rs\ttrue\tfalse\n'
	printf 'DP-frame-dot\t./userspace-dp/src/afxdp/frame.rs\ttrue\tfalse\n'
} > "$r19573_dir/mixed.tsv"
rm -f "$r19573_dir/make.calls"
PATH="$r19573_bin:$PATH" \
	REPO="$r19573_repo" \
	MUTATE_WORKDIR="$r19573_dir/work" \
	GOTESTJSON_LOG="$r19573_dir/gotest.json" \
	E2E_DIR="$r19573_dir" \
	E2E_ORIG_DIR="$r19573_orig" \
	bash "$here/mutate.sh" "$r19573_dir/mixed.tsv" "$r19573_dir/mixed-out.tsv" \
	> "$r19573_dir/mixed.stdout" 2>&1
r19573_rc=$?
ck "e2e mixed Rust refusal mutate.sh exits 0 (#19573)" "0" "$r19573_rc"
ck "e2e mixed batch invokes make test-rust ONLY for the 2 userspace-dp cells (#19573)" "2" \
	"$([ -f "$r19573_dir/make.calls" ] && wc -l < "$r19573_dir/make.calls" | tr -d ' ' || echo 0)"
r19573_verdicts="$(awk -F'\t' 'NR>1 { print $1 "=" $8 }' "$r19573_dir/mixed-out.tsv")"
want_r19573_verdicts="$(cat <<'EOF'
DP-bench=REFUSED(no gate covers: rust-bench)
XDP-lib=REFUSED(no gate covers: rust-xdp)
XDP-lib-dot=REFUSED(no gate covers: rust-xdp)
XDP-lib-dotdot=REFUSED(no gate covers: rust-xdp)
XDP-helper=REFUSED(no gate covers: rust-xdp)
Standalone-xsk=REFUSED(no gate covers: rust-standalone)
Standalone-newflow=REFUSED(no gate covers: rust-standalone)
Standalone-flooder=REFUSED(no gate covers: rust-standalone)
DP-frame=KILLED
DP-frame-dot=KILLED
EOF
)"
ck "e2e mixed Rust batch scores REFUSED on non-dp/bench crates and KILLED on userspace-dp (#19573)" \
	"$want_r19573_verdicts" "$r19573_verdicts"
grep -q 'escaped=0 void_or_refused=8 killed_wrong_msg=0' "$r19573_dir/mixed.stdout" && r=0 || r=1
ck "e2e mixed Rust batch summary reports 0 escapes and 8 refused (#19573)" "0" "$r"
for f in userspace-dp/src/afxdp/frame.rs userspace-dp/benches/snat_allocator.rs userspace-xdp/src/lib.rs; do
	cmp -s "$r19573_repo/$f" "$r19573_orig/$f" && r=0 || r=1
	ck "e2e $f remains byte-identical after batch (#19573)" "0" "$r"
done

# Third, MUTATE_GATES validation: valid subsets/ordering/whitespace work;
# empty, whitespace-only, glob-bearing, and unimplemented gates fail closed (exit 2).
printf 'DP-frame\tuserspace-dp/src/afxdp/frame.rs\ttrue\tfalse\n' > "$r19573_dir/dp-only.tsv"
for valid_gates in "go" "rust" "rust go" "  rust   go  "; do
	rm -f "$r19573_dir/make.calls"
	PATH="$r19573_bin:$PATH" \
		REPO="$r19573_repo" \
		MUTATE_GATES="$valid_gates" \
		MUTATE_WORKDIR="$r19573_dir/work" \
		GOTESTJSON_LOG="$r19573_dir/gotest.json" \
		E2E_DIR="$r19573_dir" \
		E2E_ORIG_DIR="$r19573_orig" \
		bash "$here/mutate.sh" "$r19573_dir/dp-only.tsv" "$r19573_dir/valid-gate-out.tsv" \
		> "$r19573_dir/valid-gate.stdout" 2>&1
	vg_rc=$?
	ck "e2e valid MUTATE_GATES='$valid_gates' exits 0 (#19573)" "0" "$vg_rc"
	if [ "$valid_gates" = "go" ]; then
		ck "e2e MUTATE_GATES='go' refuses rust cell (#19573)" \
			"DP-frame=REFUSED(no gate covers: rust)" \
			"$(awk -F'\t' 'NR>1 { print $1 "=" $8 }' "$r19573_dir/valid-gate-out.tsv")"
	else
		ck "e2e MUTATE_GATES='$valid_gates' runs and kills dp cell (#19573)" \
			"DP-frame=KILLED" \
			"$(awk -F'\t' 'NR>1 { print $1 "=" $8 }' "$r19573_dir/valid-gate-out.tsv")"
	fi
done

for bad_spec in \
	"|MUTATE_GATES must name at least one gate" \
	"   |MUTATE_GATES must name at least one gate" \
	"*|unsupported gate in MUTATE_GATES: \*" \
	"go rust rust-xdp|unsupported gate in MUTATE_GATES: rust-xdp"; do
	bad_gates="${bad_spec%%|*}"
	bad_pat="${bad_spec#*|}"
	rm -f "$r19573_dir/make.calls"
	PATH="$r19573_bin:$PATH" \
		REPO="$r19573_repo" \
		MUTATE_GATES="$bad_gates" \
		MUTATE_WORKDIR="$r19573_dir/work" \
		GOTESTJSON_LOG="$r19573_dir/gotest.json" \
		E2E_DIR="$r19573_dir" \
		E2E_ORIG_DIR="$r19573_orig" \
		bash "$here/mutate.sh" "$r19573_dir/dp-only.tsv" "$r19573_dir/bad-gate-out.tsv" \
		> "$r19573_dir/bad-gate.stdout" 2>&1
	r19573_bad_rc=$?
	ck "e2e invalid MUTATE_GATES='$bad_gates' fails closed with exit 2 (#19573)" "2" "$r19573_bad_rc"
	grep -qE "$bad_pat" "$r19573_dir/bad-gate.stdout" && r=0 || r=1
	ck "e2e invalid MUTATE_GATES='$bad_gates' emits diagnostic (#19573)" "0" "$r"
	ck "e2e invalid MUTATE_GATES='$bad_gates' invokes make ZERO times (#19573)" "0" \
		"$([ -f "$r19573_dir/make.calls" ] && wc -l < "$r19573_dir/make.calls" | tr -d ' ' || echo 0)"
done

# Fourth, real-git pre-flight #9158 checks:
#   (a) a dirty refused target (`userspace-xdp/src/lib.rs`) in a mixed spec must
#       NOT abort clean scorable `userspace-dp` cells;
#   (b) an out-of-repo refused path (`../outside.go`) in a mixed spec must NOT
#       cause `git status` to exit 128 and silently disable #9158 on a dirty
#       scorable target;
#   (c) a non-git REPO where `git status` fails must fail closed with exit 2.
pf_dir="$W/e2e-19573-preflight"
pf_repo="$pf_dir/repo"
pf_bin="$pf_dir/bin"
pf_nongit="$pf_dir/nongit"
mkdir -p \
	"$pf_repo/userspace-dp/src/afxdp" \
	"$pf_repo/userspace-xdp/src" \
	"$pf_nongit/userspace-dp/src/afxdp" \
	"$pf_bin" "$pf_dir/work"

cp "$r19573_orig/userspace-dp/src/afxdp/frame.rs" "$pf_repo/userspace-dp/src/afxdp/frame.rs"
cp "$r19573_orig/userspace-xdp/src/lib.rs" "$pf_repo/userspace-xdp/src/lib.rs"
cp "$r19573_orig/userspace-dp/src/afxdp/frame.rs" "$pf_nongit/userspace-dp/src/afxdp/frame.rs"
cp "$r19573_bin/make" "$pf_bin/make"

git -C "$pf_repo" init -q
git -C "$pf_repo" config user.name "mutate-selftest"
git -C "$pf_repo" config user.email "mutate-selftest@example.invalid"
git -C "$pf_repo" add userspace-dp/src/afxdp/frame.rs userspace-xdp/src/lib.rs
git -C "$pf_repo" commit -q -m "base"

# (a) Dirty uncovered userspace-xdp/src/lib.rs + clean scorable userspace-dp cell.
printf '// uncommitted xdp edit\n' >> "$pf_repo/userspace-xdp/src/lib.rs"
cp "$pf_repo/userspace-xdp/src/lib.rs" "$pf_dir/xdp-dirty.expected"
{
	printf 'XDP-dirty\tuserspace-xdp/src/lib.rs\t1 // XDP_DROP\t2 // XDP_PASS\n'
	printf 'DP-clean\tuserspace-dp/src/afxdp/frame.rs\ttrue\tfalse\n'
} > "$pf_dir/dirty-xdp-mixed.tsv"
rm -f "$pf_dir/make.calls"
PATH="$pf_bin:$PATH" \
	REPO="$pf_repo" \
	MUTATE_WORKDIR="$pf_dir/work" \
	GOTESTJSON_LOG="$pf_dir/gotest.json" \
	E2E_DIR="$pf_dir" \
	E2E_ORIG_DIR="$r19573_orig" \
	bash "$here/mutate.sh" "$pf_dir/dirty-xdp-mixed.tsv" "$pf_dir/dirty-xdp-out.tsv" \
	> "$pf_dir/dirty-xdp.stdout" 2>&1
pf_a_rc=$?
ck "e2e preflight ignores dirty refused userspace-xdp target and exits 0 (#19573)" "0" "$pf_a_rc"
ck "e2e preflight runs make once for clean userspace-dp cell despite dirty xdp file (#19573)" "1" \
	"$([ -f "$pf_dir/make.calls" ] && wc -l < "$pf_dir/make.calls" | tr -d ' ' || echo 0)"
ck "e2e preflight dirty-xdp mixed verdicts (#19573)" \
	$'XDP-dirty=REFUSED(no gate covers: rust-xdp)\nDP-clean=KILLED' \
	"$(awk -F'\t' 'NR>1 { print $1 "=" $8 }' "$pf_dir/dirty-xdp-out.tsv")"
cmp -s "$pf_repo/userspace-xdp/src/lib.rs" "$pf_dir/xdp-dirty.expected" && r=0 || r=1
ck "e2e dirty refused userspace-xdp file is never overwritten (#19573)" "0" "$r"

# (b) Out-of-repo ../outside.go + dirty scorable userspace-dp/src/afxdp/frame.rs.
printf '// uncommitted dp edit\n' >> "$pf_repo/userspace-dp/src/afxdp/frame.rs"
{
	printf 'Out-of-repo\t../outside.go\told\tnew\n'
	printf 'DP-dirty\tuserspace-dp/src/afxdp/frame.rs\ttrue\tfalse\n'
} > "$pf_dir/outside-plus-dirty-dp.tsv"
rm -f "$pf_dir/make.calls"
PATH="$pf_bin:$PATH" \
	REPO="$pf_repo" \
	MUTATE_WORKDIR="$pf_dir/work" \
	GOTESTJSON_LOG="$pf_dir/gotest.json" \
	E2E_DIR="$pf_dir" \
	E2E_ORIG_DIR="$r19573_orig" \
	bash "$here/mutate.sh" "$pf_dir/outside-plus-dirty-dp.tsv" "$pf_dir/outside-dirty-out.tsv" \
	> "$pf_dir/outside-dirty.stdout" 2>&1
pf_b_rc=$?
ck "e2e out-of-repo row does NOT disable #9158 dirty check on scorable dp target (#19573)" "2" "$pf_b_rc"
grep -q 'REFUSING - these mutation targets have uncommitted changes' "$pf_dir/outside-dirty.stdout" && r=0 || r=1
ck "e2e out-of-repo + dirty dp reports #9158 dirty-target refusal (#19573)" "0" "$r"
ck "e2e out-of-repo + dirty dp invokes make ZERO times (#19573)" "0" \
	"$([ -f "$pf_dir/make.calls" ] && wc -l < "$pf_dir/make.calls" | tr -d ' ' || echo 0)"

# (c) Non-git REPO with scorable cell fails closed when git status errors.
rm -f "$pf_dir/make.calls"
GIT_CEILING_DIRECTORIES="$pf_dir" \
	PATH="$pf_bin:$PATH" \
	REPO="$pf_nongit" \
	MUTATE_WORKDIR="$pf_dir/work" \
	GOTESTJSON_LOG="$pf_dir/gotest.json" \
	E2E_DIR="$pf_dir" \
	E2E_ORIG_DIR="$r19573_orig" \
	bash "$here/mutate.sh" "$r19573_dir/dp-only.tsv" "$pf_dir/nongit-out.tsv" \
	> "$pf_dir/nongit.stdout" 2>&1
pf_c_rc=$?
ck "e2e preflight fails closed (exit 2) when git status fails (#19573)" "2" "$pf_c_rc"
grep -q 'FATAL - pre-flight git status failed' "$pf_dir/nongit.stdout" && r=0 || r=1
ck "e2e preflight git-status failure emits FATAL diagnostic (#19573)" "0" "$r"
ck "e2e preflight git-status failure invokes make ZERO times (#19573)" "0" \
	"$([ -f "$pf_dir/make.calls" ] && wc -l < "$pf_dir/make.calls" | tr -d ' ' || echo 0)"

echo "== race-leg-only kill attribution (#20396) =="
ck "empty failing-name list turns KILLED into VOID, never ESCAPED (#20396)" \
	"VOID(count-based kill unattributed: no failing test names)" \
	"$(mutation_verdict_for_target KILLED TestRaceTarget)"
ck "mutation_go_failed_names_text parses top-level, subtest, and spliced names (#20396)" \
	$'TestParent/subtest\nTestRemoteFailoverDisarmsSupersededBarrier8000\nTestTopLevel' \
	"$(mutation_go_failed_names_text "$W/anchor.log")"
cat > "$W/punct.log" <<'EOF'
    --- FAIL: TestMatrix/case=foo:bar+1,2#3 (0.01s)
    foo_test.go:10: expected --- FAIL: TestProseNoDuration
EOF
ck "mutation_go_failed_names_text keeps punctuated subtests and rejects duration-less prose (#20396)" \
	"TestMatrix/case=foo:bar+1,2#3" \
	"$(mutation_go_failed_names_text "$W/punct.log")"

r20396_dir="$W/e2e-20396"
r20396_repo="$r20396_dir/repo"
r20396_bin="$r20396_dir/bin"
mkdir -p "$r20396_repo/pkg/cluster" "$r20396_bin" "$r20396_dir/work"
cat > "$r20396_repo/pkg/cluster/race.go" <<'EOF'
package cluster
func guard() bool { return true }
EOF
git -C "$r20396_repo" init -q
git -C "$r20396_repo" config user.name "mutate-selftest"
git -C "$r20396_repo" config user.email "mutate-selftest@example.invalid"
git -C "$r20396_repo" add pkg/cluster/race.go
git -C "$r20396_repo" commit -q -m "base"

cat > "$r20396_bin/make" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cat > "$GOTESTJSON" <<'JSON'
{"Action":"run","Package":"github.com/psaab/xpf/pkg/cluster","Test":"TestRaceGuard"}
{"Action":"pass","Package":"github.com/psaab/xpf/pkg/cluster","Test":"TestRaceGuard"}
{"Action":"pass","Package":"github.com/psaab/xpf/pkg/cluster"}
JSON
case "${RACE_MODE}" in
target)
	echo "=================="
	echo "WARNING: DATA RACE"
	echo "=================="
	echo "--- FAIL: TestRaceGuard (0.02s)"
	echo "FAIL	github.com/psaab/xpf/pkg/cluster	0.10s"
	echo "ok  	github.com/psaab/xpf/pkg/cluster	0.05s"
	exit 1
	;;
other)
	echo "WARNING: DATA RACE"
	echo "--- FAIL: TestOtherRace (0.01s)"
	echo "FAIL	github.com/psaab/xpf/pkg/cluster	0.10s"
	echo "ok  	github.com/psaab/xpf/pkg/cluster	0.05s"
	exit 1
	;;
unattributed)
	echo "WARNING: DATA RACE"
	echo "FAIL	github.com/psaab/xpf/pkg/cluster	0.10s"
	echo "ok  	github.com/psaab/xpf/pkg/cluster	0.05s"
	exit 1
	;;
esac
EOF
chmod +x "$r20396_bin/make"

printf 'R1\tpkg/cluster/race.go\treturn true\treturn false\tTestRaceGuard\n' > "$r20396_dir/t.tsv"
printf 'R2\tpkg/cluster/race.go\treturn true\treturn false\tTestRaceGuard\tDATA RACE\n' > "$r20396_dir/t-expect.tsv"

for case_spec in \
	"target|$r20396_dir/t.tsv|KILLED|race-only target kill scores KILLED" \
	"target|$r20396_dir/t-expect.tsv|KILLED|race-only target kill with expect stays KILLED" \
	"other|$r20396_dir/t.tsv|ESCAPED(other tests failed: TestOtherRace)|race-only other test kill scores ESCAPED(other)" \
	"unattributed|$r20396_dir/t.tsv|VOID(count-based kill unattributed: no failing test names)|race-only unattributed kill scores VOID"; do
	IFS='|' read -r rmode rspec rwant rdesc <<< "$case_spec"
	PATH="$r20396_bin:$PATH" REPO="$r20396_repo" RACE_MODE="$rmode" \
		MUTATE_WORKDIR="$r20396_dir/work" GOTESTJSON_LOG="$r20396_dir/gotest.json" \
		bash "$here/mutate.sh" "$rspec" "$r20396_dir/out.tsv" > "$r20396_dir/run.stdout" 2>&1
	ck "e2e $rdesc (#20396)" "$rwant" "$(awk -F'\t' 'NR==2 { print $8 }' "$r20396_dir/out.tsv")"
done

echo "== slash and colliding mutate labels (#20398) =="
ck "mutation_score_log returns VOID(missing gate log) when log does not exist (#20398)" \
	"no 0 0 VOID(missing gate log)" \
	"$(mutation_score_log go "$W/no-such-dir/cell.log" yes)"

r20398_dir="$W/e2e-20398"
r20398_repo="$r20398_dir/repo"
r20398_bin="$r20398_dir/bin"
mkdir -p "$r20398_repo/pkg/dp" "$r20398_bin" "$r20398_dir/work"
cat > "$r20398_repo/pkg/dp/reclaim.go" <<'EOF'
package dp
func reclaim() int { return 1 }
EOF
git -C "$r20398_repo" init -q
git -C "$r20398_repo" config user.name "mutate-selftest"
git -C "$r20398_repo" config user.email "mutate-selftest@example.invalid"
git -C "$r20398_repo" add pkg/dp/reclaim.go
git -C "$r20398_repo" commit -q -m "base"

cat > "$r20398_bin/make" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "call" >> "$CALLS_LOG"
cat > "$GOTESTJSON" <<'JSON'
{"Action":"run","Package":"github.com/psaab/xpf/pkg/dp","Test":"TestReclaim"}
{"Action":"fail","Package":"github.com/psaab/xpf/pkg/dp","Test":"TestReclaim"}
{"Action":"fail","Package":"github.com/psaab/xpf/pkg/dp"}
JSON
echo "--- FAIL: TestReclaim (0.01s)"
echo "FAIL	github.com/psaab/xpf/pkg/dp	0.02s"
exit 1
EOF
chmod +x "$r20398_bin/make"

{
	printf 'M1-plain\tpkg/dp/reclaim.go\treturn 1\treturn 2\tTestReclaim\n'
	printf 'M7-stuck/deferred-reclaim-aborts\tpkg/dp/reclaim.go\treturn 1\treturn 3\tTestReclaim\n'
	printf 'M7-stuck_deferred-reclaim-aborts\tpkg/dp/reclaim.go\treturn 1\treturn 4\tTestReclaim\n'
} > "$r20398_dir/spec.tsv"

PATH="$r20398_bin:$PATH" REPO="$r20398_repo" CALLS_LOG="$r20398_dir/make.calls" \
	MUTATE_WORKDIR="$r20398_dir/work" GOTESTJSON_LOG="$r20398_dir/gotest.json" \
	bash "$here/mutate.sh" "$r20398_dir/spec.tsv" "$r20398_dir/out.tsv" > "$r20398_dir/run.stdout" 2>&1
ck "e2e slash + colliding labels invoke make once per row (3 total) (#20398)" "3" \
	"$(wc -l < "$r20398_dir/make.calls" | tr -d ' ')"
ck "e2e slash + colliding labels all score KILLED with no blank verdict (#20398)" \
	$'M1-plain=KILLED\nM7-stuck/deferred-reclaim-aborts=KILLED\nM7-stuck_deferred-reclaim-aborts=KILLED' \
	"$(awk -F'\t' 'NR>1 { print $1 "=" $8 }' "$r20398_dir/out.tsv")"
ck "e2e colliding sanitized labels write distinct log files (3 logs) (#20398)" "3" \
	"$(find "$r20398_dir/work" -maxdepth 1 -name 'cell-*.log' | wc -l | tr -d ' ')"

echo "== Go build-constrained file refusal (#20399) =="
repo_root="$(cd "$here/.." && pwd)"
for p in \
	pkg/fabricsegment/sampler_other.go \
	pkg/nicstats/nicstats_other.go \
	pkg/snmp/pktinfo_other.go \
	pkg/snmp/trap_route_other.go \
	pkg/upgrade/manifest/gen_bins.go; do
	ck "real excluded Go file $p -> go-build-excluded (#20399)" "go-build-excluded" \
		"$(mutation_lang_of "$p" "$repo_root")"
done
for p in \
	pkg/daemon/login_password_functional_test.go \
	pkg/daemon/shadow_utils_guard_functional_19102_test.go \
	pkg/ipsec/peer_failover_charon_19368_test.go; do
	ck "real compile-only tagged test $p -> go-build-compile-only (#20399)" "go-build-compile-only" \
		"$(mutation_lang_of "$p" "$repo_root")"
done
for p in \
	pkg/nicstats/nicstats_linux.go \
	pkg/daemon/shadow_utils_guard_19102_test.go \
	pkg/dataplane/retirement_boundary_canary_test.go \
	pkg/natshow/source.go; do
	ck "real active Linux Go file $p -> go (#20399)" "go" \
		"$(mutation_lang_of "$p" "$repo_root")"
done
ck "synthetic non-linux GOOS suffix -> go-build-excluded (#20399)" "go-build-excluded" \
	"$(mutation_lang_of pkg/demo/foo_darwin.go)"
ck "compound *_darwin_amd64.go -> go-build-excluded (#20399)" "go-build-excluded" \
	"$(MUTATE_GOARCH=amd64 mutation_lang_of pkg/demo/foo_darwin_amd64.go)"
ck "compound *_windows_amd64_test.go -> go-build-excluded (#20399)" "go-build-excluded" \
	"$(MUTATE_GOARCH=amd64 mutation_lang_of pkg/demo/foo_windows_amd64_test.go)"
ck "MUTATE_GOOS=darwin excludes *_linux.go (#20399)" "go-build-excluded" \
	"$(MUTATE_GOOS=darwin mutation_lang_of pkg/demo/foo_linux.go)"
mkdir -p "$W/buildtag-20399/pkg/demo"
printf '//+build !linux\n\npackage demo\n' > "$W/buildtag-20399/pkg/demo/nospace.go"
printf '//go:build linux\n//go:build linux\n\npackage demo\n' > "$W/buildtag-20399/pkg/demo/multi.go"
ck "legacy //+build without space after // -> go-build-excluded (#20399)" "go-build-excluded" \
	"$(mutation_lang_of pkg/demo/nospace.go "$W/buildtag-20399")"
ck "multiple //go:build lines fail closed to go-build-excluded (#20399)" "go-build-excluded" \
	"$(mutation_lang_of pkg/demo/multi.go "$W/buildtag-20399")"

r20399_dir="$W/e2e-20399"
r20399_repo="$r20399_dir/repo"
r20399_bin="$r20399_dir/bin"
mkdir -p "$r20399_repo/pkg/demo" "$r20399_bin" "$r20399_dir/work"
cat > "$r20399_repo/pkg/demo/other.go" <<'EOF'
//go:build !linux

package demo
func stub() int { return 1 }
EOF
cat > "$r20399_repo/pkg/demo/tagged_test.go" <<'EOF'
//go:build functional1944

package demo
func helper() int { return 1 }
EOF
cat > "$r20399_repo/pkg/demo/linux.go" <<'EOF'
//go:build linux

package demo
func active() int { return 1 }
EOF
git -C "$r20399_repo" init -q
git -C "$r20399_repo" config user.name "mutate-selftest"
git -C "$r20399_repo" config user.email "mutate-selftest@example.invalid"
git -C "$r20399_repo" add pkg/demo/
git -C "$r20399_repo" commit -q -m "base"

cat > "$r20399_bin/make" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "call" >> "$CALLS_LOG"
cat > "$GOTESTJSON" <<'JSON'
{"Action":"run","Package":"github.com/psaab/xpf/pkg/demo","Test":"TestActive"}
{"Action":"fail","Package":"github.com/psaab/xpf/pkg/demo","Test":"TestActive"}
{"Action":"fail","Package":"github.com/psaab/xpf/pkg/demo"}
JSON
echo "--- FAIL: TestActive (0.01s)"
echo "FAIL	github.com/psaab/xpf/pkg/demo	0.02s"
exit 1
EOF
chmod +x "$r20399_bin/make"

{
	printf 'Excl\tpkg/demo/other.go\treturn 1\treturn 2\n'
	printf 'Tagged\tpkg/demo/tagged_test.go\treturn 1\treturn 2\n'
	printf 'Linux\tpkg/demo/linux.go\treturn 1\treturn 2\tTestActive\n'
} > "$r20399_dir/spec.tsv"

PATH="$r20399_bin:$PATH" REPO="$r20399_repo" CALLS_LOG="$r20399_dir/make.calls" \
	MUTATE_WORKDIR="$r20399_dir/work" GOTESTJSON_LOG="$r20399_dir/gotest.json" \
	bash "$here/mutate.sh" "$r20399_dir/spec.tsv" "$r20399_dir/out.tsv" > "$r20399_dir/run.stdout" 2>&1
ck "e2e build-constrained Go batch invokes make once (active linux cell only) (#20399)" "1" \
	"$(wc -l < "$r20399_dir/make.calls" | tr -d ' ')"
ck "e2e build-constrained Go batch refuses excluded/tagged and kills active (#20399)" \
	$'Excl=REFUSED(no gate covers: go-build-excluded)\nTagged=REFUSED(no gate covers: go-build-compile-only)\nLinux=KILLED' \
	"$(awk -F'\t' 'NR>1 { print $1 "=" $8 }' "$r20399_dir/out.tsv")"

echo
if [ "$fails" -eq 0 ]; then
	echo "mutate-selftest: all checks passed"
else
	echo "mutate-selftest: $fails check(s) FAILED"
	exit 1
fi
