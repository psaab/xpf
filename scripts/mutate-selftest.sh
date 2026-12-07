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

echo
if [ "$fails" -eq 0 ]; then
	echo "mutate-selftest: all checks passed"
else
	echo "mutate-selftest: $fails check(s) FAILED"
	exit 1
fi
