#!/usr/bin/env bash
# Mutation-harness scoring library.
#
# Sourced by scripts/mutate.sh (the driver) and scripts/mutate-selftest.sh (the
# self-test). Every function here is pure text processing over a gate log, so
# the self-test can drive the whole verdict matrix from fixtures without a repo,
# a compiler, or a cluster.
#
# The defects this encodes, each of which has produced a WRONG VERDICT before:
#
#   1. A single-language runner scores every cross-language mutation as an
#      ESCAPE, because nothing it ran could have failed. A cell whose touched
#      files include a language no configured gate covers must be REFUSED, not
#      scored.
#   2. rc != 0 is not "the tests failed". A build break, a panic before
#      collection, and a full disk all produce rc != 0 with no failing test, and
#      a harness that keys on rc scores them as kills; one that keys on "no
#      named FAIL" scores them as escapes. Both are wrong: they are VOID.
#   3. A -race failure has NO `--- FAIL` line. It emits `WARNING: DATA RACE`
#      and a package-level FAIL, so a `^--- FAIL` counter scores a genuine race
#      red as a PASS.
#   4. A HANG prints nothing a `^--- FAIL` scan can see, and its blast radius
#      exceeds its own cell. The other void shapes each leave a trace -- a
#      compiler diagnostic, an unchanged tree, a panic trace, a DATA RACE
#      banner. A mutation that makes a test wait forever leaves none: the run
#      burns its whole time budget and is killed, so the log ends mid-stream
#      with no verdict marker at all. Worse, the budget it consumed belonged to
#      every LATER cell in the batch, and those produce no output either -- so
#      one hang can be recorded as a screen full of escapes nobody earned.
#      (Seen on #7611: a contract change made `Run` retry a bind failure
#      forever, and a test calling it with context.Background() never returned.)
#   5. `^--- FAIL` is an UNSOUND instrument, and it is the one used to detect
#      the four shapes above (#8213). Under parallel `go test -v` the output of
#      concurrently running tests interleaves MID-LINE, so a real
#      `--- FAIL: TestX` can be spliced into another test's failure text and no
#      longer start at column 0. The anchored grep misses it and the cell scores
#      as an ESCAPE -- and an escape reads as "the fix is not bound", which
#      argues for weakening the TEST. It does not merely lose a signal; it
#      manufactures a case for deleting a guard that works.
#
#      Two fixes, because there are two halves:
#        - COUNTING is made splice-tolerant below (unanchored, occurrence-wise).
#          That recovers the missed kill.
#        - ATTRIBUTION cannot be fixed by counting AT ALL. If your cell's
#          `--- FAIL` is spliced but another test in the same package fails
#          cleanly, the count is still >= 1 and the cell scores as a KILL FOR
#          THE WRONG TEST, with rc and count agreeing and nothing looking
#          wrong. Only a NAME can distinguish "my cell's test failed" from
#          "something failed" -- see mutation_go_failed_names_json and
#          mutation_verdict_for_target.

# #9158: REFUSE to mutate a file that has uncommitted changes.
#
# THE FAILURE THIS PREVENTS, measured. A mutation driver rewrites the file under
# test and restores it afterwards. If the pre-mutation content lives only in the
# WORKING TREE, that content is one interrupted cell away from gone -- a timeout
# kill, a session death or a Ctrl-C between apply and restore leaves the MUTANT
# on disk and the original nowhere git can reach. `docs/log/` already records the
# sibling shape: a dead lane's worktree carrying an applied mutant.
#
# It is worse than a lost file, because of how it SCORES. A driver that reverts
# with `git checkout --` (as an ad-hoc one did during #9158) restores to HEAD,
# so an uncommitted fix is destroyed by the FIRST cell and every later cell then
# runs against a pristine tree. The matrix comes back all-VOID "not applied" --
# including the CONTROL, which is the tell -- and that reads as "my anchors are
# wrong", which is hours of looking in the wrong place.
#
# `scripts/mutate.sh` restores by `cp` rather than `checkout`, so it does not
# destroy work on the happy path. It carried this rule as a COMMENT ("Commit
# before running: a harness that rewrites files WILL eat uncommitted work"), and
# a comment is not a mechanism: it cannot fire. This is that comment as a gate.
#
# Committing first also makes any interruption recoverable with a single
# `git checkout -- <file>`, which is the property that actually matters.
#
# Takes `git status --porcelain` OUTPUT rather than calling git, so the selftest
# can drive both directions from fixture text with no repo (`make
# test-mutate-lib` is hermetic and must stay that way). Prints the offending
# lines and returns 1 when dirty; prints nothing and returns 0 when clean.
mutation_dirty_targets() {
	local porcelain="$1"
	local dirty
	dirty="$(printf '%s\n' "$porcelain" | sed '/^[[:space:]]*$/d')"
	[ -z "$dirty" ] && return 0
	printf '%s\n' "$dirty"
	return 1
}

# mutation_parse_spec_row ROW LABEL_VAR FILE_VAR OLD_VAR NEW_VAR TARGET_VAR EXPECT_VAR
#
# #19572: Parse one TAB-separated mutation spec row:
#   label <TAB> file <TAB> old <TAB> new [<TAB> target [<TAB> expect]]
#
# `IFS=$'\t' read -r ...` is WRONG for TSV in POSIX/bash: tab is an IFS
# whitespace character, so consecutive tabs (`\t\t`) collapse into one
# delimiter. Whenever a deletion mutant has an empty `new` column followed by a
# `target` column (#8231) and optional `expect` column (#9564), `read` shifts
# `target` into `new` and `expect` into `target` (dropping `expect`), so the
# applier replaces the deleted source line with the literal target test name ->
# VOID(build break) and lost attribution.
#
# Splitting explicitly on literal `$'\t'` with parameter expansion:
#   - preserves empty fields (empty `new` with 4/5/6 columns, empty `target`
#     with non-empty `expect`, trailing tabs);
#   - preserves leading/trailing spaces and backslashes (`\t`, `\n`, `\\`)
#     verbatim inside every field;
#   - strips a single trailing CR (`\r`) for CRLF tolerance;
#   - caps at the 6 defined columns (matching `test/mutants/run_focused.py`'s
#     `f[:6]`), so trailing tabs or extra note columns do not corrupt `expect`;
#   - returns 1 (leaving output vars cleared) for blank lines, `#` comments, or
#     rows with an empty `label`.
mutation_parse_spec_row() {
	local _mpsr_rest="${1-}"
	local _mpsr_v_label="$2" _mpsr_v_file="$3" _mpsr_v_old="$4"
	local _mpsr_v_new="$5" _mpsr_v_target="$6" _mpsr_v_expect="$7"
	local _mpsr_tab=$'\t'
	local _mpsr_val _mpsr_var _mpsr_label

	_mpsr_rest="${_mpsr_rest%$'\r'}"
	for _mpsr_var in "$_mpsr_v_label" "$_mpsr_v_file" "$_mpsr_v_old" \
		"$_mpsr_v_new" "$_mpsr_v_target" "$_mpsr_v_expect"; do
		printf -v "$_mpsr_var" '%s' ""
	done

	case "$_mpsr_rest" in
	\#*) return 1 ;;
	*[![:space:]]*) ;;
	*) return 1 ;;
	esac

	for _mpsr_var in "$_mpsr_v_label" "$_mpsr_v_file" "$_mpsr_v_old" \
		"$_mpsr_v_new" "$_mpsr_v_target" "$_mpsr_v_expect"; do
		if [[ "$_mpsr_rest" == *"$_mpsr_tab"* ]]; then
			_mpsr_val="${_mpsr_rest%%"$_mpsr_tab"*}"
			_mpsr_rest="${_mpsr_rest#*"$_mpsr_tab"}"
		else
			_mpsr_val="$_mpsr_rest"
			_mpsr_rest=""
		fi
		printf -v "$_mpsr_var" '%s' "$_mpsr_val"
	done

	_mpsr_label="${!_mpsr_v_label}"
	if [ -z "$_mpsr_label" ]; then
		for _mpsr_var in "$_mpsr_v_label" "$_mpsr_v_file" "$_mpsr_v_old" \
			"$_mpsr_v_new" "$_mpsr_v_target" "$_mpsr_v_expect"; do
			printf -v "$_mpsr_var" '%s' ""
		done
		return 1
	fi
	return 0
}

# mutation_spec_files SPEC -> sorted unique target file paths from SPEC.
# Shares mutation_parse_spec_row with mutate.sh so pre-flight target discovery
# and the cell loop never disagree on comments, CRLF, or missing final newlines.
mutation_spec_files() {
	local spec="$1" row label file old new target expect
	label="" file="" old="" new="" target="" expect=""
	while IFS= read -r row || [ -n "$row" ]; do
		mutation_parse_spec_row "$row" label file old new target expect || continue
		if [ -n "$file" ]; then
			printf '%s\n' "$file"
		fi
	done < "$spec" | sort -u
	: "$label" "$old" "$new" "$target" "$expect"
}

# mutation_norm_path PATH -> normalized repo-relative path (rc=0), or rc=1 if
# empty, absolute, directory-form (trailing `/`, `/.`, `/..`), or escaping the
# repository root via `..`.
mutation_norm_path() {
	local rest="${1-}" seg depth=0 out="" i
	local -a stack=()

	case "$rest" in
	""|/*|*/|.|..|*/.|*/..) return 1 ;;
	esac

	while [ -n "$rest" ]; do
		if [[ "$rest" == */* ]]; then
			seg="${rest%%/*}"
			rest="${rest#*/}"
		else
			seg="$rest"
			rest=""
		fi
		case "$seg" in
		""|.)
			continue
			;;
		..)
			if [ "$depth" -eq 0 ]; then
				return 1
			fi
			depth=$((depth - 1))
			unset 'stack[depth]'
			;;
		*)
			stack[depth]="$seg"
			depth=$((depth + 1))
			;;
		esac
	done

	[ "$depth" -eq 0 ] && return 1
	out="${stack[0]}"
	for ((i = 1; i < depth; i++)); do
		out="$out/${stack[i]}"
	done
	printf '%s\n' "$out"
}

# mutation_go_build_class NORM [REPO_ROOT] -> go|go-build-excluded|go-build-compile-only
#
# #20399: Evaluate Go filename GOOS/GOARCH suffixes and pre-package `//go:build`
# / `// +build` constraints against the default Linux `make test-go` build
# context so build-excluded sources (`//go:build !linux`, `//go:build ignore`,
# `*_darwin.go`) and compile-only tagged tests (`//go:build functional1944`,
# `//go:build charon_integration`) are REFUSED instead of falsely scoring
# `ESCAPED` on an unchanged default Linux test run.
mutation_go_build_class() {
	local norm="$1" root="${2:-${REPO:-}}"
	local goos="${MUTATE_GOOS:-linux}" goarch="${MUTATE_GOARCH:-}"
	if [ -z "$goarch" ]; then
		case "$(uname -m)" in
		x86_64|amd64) goarch="amd64" ;;
		aarch64|arm64) goarch="arm64" ;;
		*) goarch="$(uname -m)" ;;
		esac
	fi

	# Filename-based GOARCH/GOOS suffix check (works even for synthetic paths).
	# Strip a matched _$GOARCH first so compound *_darwin_amd64.go /
	# *_windows_amd64_test.go names still have their _$GOOS checked (#20399).
	local base="${norm##*/}"
	local stem="${base%.go}"
	stem="${stem%_test}"
	case "$stem" in
	*_386|*_amd64|*_arm|*_arm64|*_loong64|*_mips|*_mips64|*_mips64le|*_mipsle|*_ppc64|*_ppc64le|*_riscv64|*_s390x|*_wasm)
		if [ "${stem##*_}" != "$goarch" ]; then
			printf 'go-build-excluded\n'
			return
		fi
		stem="${stem%_*}"
		;;
	esac
	case "$stem" in
	*_aix|*_android|*_darwin|*_dragonfly|*_freebsd|*_hurd|*_illumos|*_ios|*_js|*_linux|*_netbsd|*_openbsd|*_plan9|*_solaris|*_tamago|*_wasip1|*_windows)
		if [ "${stem##*_}" != "$goos" ]; then
			printf 'go-build-excluded\n'
			return
		fi
		;;
	esac

	local disk_path=""
	if [ -n "$root" ] && [ -f "$root/$norm" ]; then
		disk_path="$root/$norm"
	elif [ -z "$root" ] && [ -f "$norm" ]; then
		disk_path="$norm"
	fi
	[ -n "$disk_path" ] || { printf 'go\n'; return; }

	# Fast path: read only up to the first `^package ` line; skip Python when
	# the file carries no pre-package build constraint.
	local directives
	directives=$(awk '
		/^package[[:space:]]/ { exit }
		/^\/\/go:build[[:space:]]/ { print "GB:" substr($0, 11); next }
		/^\/\/[[:space:]]*\+build[[:space:]]/ {
			line = $0
			sub(/^\/\/[[:space:]]*\+build[[:space:]]+/, "", line)
			print "PB:" line
			next
		}
	' "$disk_path")
	[ -n "$directives" ] || { printf 'go\n'; return; }

	MUTATE_DIRECTIVES="$directives" MUTATE_GOOS_EFF="$goos" MUTATE_GOARCH_EFF="$goarch" \
		MUTATE_NORM="$norm" python3 - <<'PY'
import os, re

directives = os.environ["MUTATE_DIRECTIVES"].splitlines()
goos = os.environ["MUTATE_GOOS_EFF"]
goarch = os.environ["MUTATE_GOARCH_EFF"]
norm = os.environ["MUTATE_NORM"]

unix_oses = {
    "aix", "android", "darwin", "dragonfly", "freebsd", "hurd",
    "illumos", "ios", "linux", "netbsd", "openbsd", "solaris",
}
known_os_arch = unix_oses | {
    "js", "plan9", "tamago", "wasip1", "windows",
    "386", "amd64", "arm", "arm64", "loong64", "mips", "mips64",
    "mips64le", "mipsle", "ppc64", "ppc64le", "riscv64", "s390x", "wasm",
}
active = {goos, goarch, "gc", "cgo"} | {f"go1.{i}" for i in range(1, 27)}
if goos in unix_oses:
    active.add("unix")

gb = [d[3:].strip() for d in directives if d.startswith("GB:")]
pb = [d[3:].strip() for d in directives if d.startswith("PB:")]

def eval_gobuild(expr):
    tokens = re.findall(r'\|\||&&|!|\(|\)|[A-Za-z0-9_.-]+', expr)
    pos = [0]
    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None
    def parse_or():
        v = parse_and()
        while peek() == "||":
            pos[0] += 1
            r = parse_and()
            v = v or r
        return v
    def parse_and():
        v = parse_unary()
        while peek() == "&&":
            pos[0] += 1
            r = parse_unary()
            v = v and r
        return v
    def parse_unary():
        t = peek()
        if t == "!":
            pos[0] += 1
            return not parse_unary()
        if t == "(":
            pos[0] += 1
            v = parse_or()
            if peek() != ")":
                raise ValueError("missing )")
            pos[0] += 1
            return v
        if t is None or t in ("||", "&&", ")"):
            raise ValueError("unexpected token")
        pos[0] += 1
        return t in active
    res = parse_or()
    if pos[0] != len(tokens):
        raise ValueError("trailing tokens")
    return res

try:
    if gb:
        if len(gb) > 1:
            print("go-build-excluded")
        else:
            expr = gb[0]
            ok = eval_gobuild(expr)
            if ok:
                print("go")
            elif (
                norm.endswith("_test.go")
                and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', expr)
                and expr != "ignore"
                and expr not in known_os_arch
            ):
                print("go-build-compile-only")
            else:
                print("go-build-excluded")
    else:
        ok = True
        for line in pb:
            line_ok = False
            for term in line.split():
                parts = term.split(",")
                term_ok = True
                for p in parts:
                    if p.startswith("!"):
                        term_ok = term_ok and (p[1:] not in active)
                    else:
                        term_ok = term_ok and (p in active)
                line_ok = line_ok or term_ok
            ok = ok and line_ok
        if ok:
            print("go")
        elif (
            norm.endswith("_test.go")
            and len(pb) == 1
            and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', pb[0])
            and pb[0] != "ignore"
            and pb[0] not in known_os_arch
        ):
            print("go-build-compile-only")
        else:
            print("go-build-excluded")
except Exception:
    print("go-build-excluded")
PY
}

# mutation_lang_of FILE -> go|go-ignored|go-build-excluded|go-build-compile-only|rust|rust-bench|rust-xdp|rust-standalone|unknown
#
# #19573: Classify files by normalized repo-relative path and build-gate
# compile-unit membership, NOT bare file extension.
#
# `gate_rust` runs `make test-rust`, whose prerequisites (`lint-rust-baseline`,
# `check-userspace-dt-needed`) and test legs (`--release --bins --tests`,
# debug-leg, `debug-log`) compile and execute `--manifest-path
# userspace-dp/Cargo.toml` exclusively (Leg 0 only runs `cargo check --benches`
# and never executes bench bodies). Keying on bare `*.rs` let mutations to
# uncompiled crates (`userspace-xdp/src/lib.rs`, `test/xsk-repro/main.rs`,
# `test/incus/newflow-gen/src/main.rs`,
# `test/incus/cold-path-flooder/src/main.rs`) pass the refusal gate, execute an
# unchanged `userspace-dp` test suite, and score `ESCAPED` instead of `REFUSED`.
#
# Compile-unit classes after lexical repo-relative path normalization:
#   - `rust`: `.rs` sources compiled and tested by `userspace-dp/Cargo.toml`
#     (`userspace-dp/build.rs`, `userspace-dp/build_support/*.rs`,
#     `userspace-dp/src/*.rs`, `userspace-dp/tests/*.rs`).
#   - `rust-bench` (uncovered -> REFUSED): `userspace-dp/benches/*.rs`.
#     `make test-rust` Leg 0 only runs `cargo check --benches` (benches are
#     never executed), so any compiling runtime mutation in a bench cannot be
#     killed and would falsely score `ESCAPED`.
#   - `rust-xdp` (uncovered -> REFUSED): every `.rs` file under `userspace-xdp/`
#     (both `userspace-xdp/src/lib.rs` and `userspace-xdp/src/<helper>.rs`).
#     `userspace-xdp` is a separate `bpfel-unknown-none` Aya eBPF crate built
#     only via `make generate` (`pkg/dataplane/build-userspace-xdp.sh`) and
#     verified by `make test-shim-run`; even helper modules `#[path]`-included
#     into host-side `userspace-dp` unit tests are never compiled as BPF or
#     verified by `make test-rust`, and failing closed for the whole crate
#     avoids static-list drift or failing open on unincluded `userspace-xdp/`
#     files.
#   - `rust-standalone` (uncovered -> REFUSED): any other `.rs` file outside
#     `userspace-dp`'s tested targets (`test/xsk-repro/main.rs`,
#     `test/incus/*/src/main.rs`, `userspace-dp/target/*`,
#     `userspace-dp/examples/*`, `docs/log/*.rs`, etc.).
#   - `go`: root-module `.go` files covered by `make test-go` (`go test ./...`),
#     excluding Go-ignored path segments (`testdata/`, `vendor/`, leading `_`
#     or `.`, which map to `go-ignored` -> REFUSED).
#   - `unknown` (uncovered -> REFUSED): non-Go/Rust files, empty paths,
#     absolute paths, directory-form paths (trailing `/`, `/.`, `/..`), or
#     `..` escapes above repo root.
mutation_lang_of() {
	local norm
	norm="$(mutation_norm_path "${1-}")" || { printf 'unknown\n'; return; }
	case "$norm" in
	*.go)
		case "$norm" in
		testdata/*|*/testdata/*|vendor/*|*/vendor/*|_*|*/_*|.*|*/.*)
			printf 'go-ignored\n'
			;;
		*)
			mutation_go_build_class "$norm" "${2-}"
			;;
		esac
		;;
	userspace-dp/build.rs|userspace-dp/build_support/*.rs|userspace-dp/src/*.rs|userspace-dp/tests/*.rs)
		printf 'rust\n'
		;;
	userspace-dp/benches/*.rs)
		printf 'rust-bench\n'
		;;
	userspace-xdp/*.rs)
		printf 'rust-xdp\n'
		;;
	*.rs)
		printf 'rust-standalone\n'
		;;
	*)
		printf 'unknown\n'
		;;
	esac
}

# mutation_langs_of FILE... -> sorted unique language set, one per line
mutation_langs_of() {
	local f
	for f in "$@"; do mutation_lang_of "$f"; done | sort -u
}

# mutation_can_score "LANGS" "CONFIGURED" -> 0 if every language in LANGS has a
# configured gate, 1 otherwise. Both arguments are whitespace-separated sets.
# An empty LANGS set fails closed (returns 1).
#
# This is the refusal gate. It answers "could the gates I am about to run have
# observed this mutation at all", which is a different question from "did any
# test fail".
mutation_can_score() {
	local langs="$1" configured="$2" l c found seen=0
	for l in $langs; do
		seen=1
		found=0
		for c in $configured; do
			[ "$l" = "$c" ] && found=1 && break
		done
		[ "$found" = 0 ] && return 1
	done
	[ "$seen" -eq 0 ] && return 1
	return 0
}

# mutation_uncovered "LANGS" "CONFIGURED" -> the languages with no gate
mutation_uncovered() {
	local langs="$1" configured="$2" l c found
	for l in $langs; do
		found=0
		for c in $configured; do
			[ "$l" = "$c" ] && found=1 && break
		done
		[ "$found" = 0 ] && printf '%s\n' "$l"
	done
}

# mutation_infra_broken LOG -> 0 when the run was invalidated by the machine
# rather than by the mutation (full disk is the one that has bitten; it reds
# NAMED tests and reads as a real regression).
#
# #9500: the `injected:` exclusion is LOAD-BEARING, not defensive.
# pkg/configstore/persist_failure_test.go declares
#
#	var errDiskFull = errors.New("injected: no space left on device")
#
# and TestSyncApply_DegradesNotFails deliberately returns it while EXPECTING
# SyncApply to succeed; store.go routes it to noteActivePersistFailureLocked,
# which slog.Errors it. mutate.sh runs its Go gate as
# `GOTESTJSON=... make test-go` with 2>&1 into the cell log, and GOTESTJSON
# selects `go test -json`, which implies -v — so a PASSING run streams that
# literal into the very log this predicate greps.
#
# The consequence was total and silent. mutation_verdict tests infra FIRST, so
# it outranks both KILLED and ESCAPED, and every Go cell scored
# VOID(infrastructure) — turning ESCAPED, the verdict that says "this code is
# untested", into "go look at your disk", which is fine. A detector for a
# broken machine matched a string the healthy machine prints.
#
# Excluding the whole LINE is deliberate: a real ENOSPC arrives on its own line
# (a compiler or linker diagnostic), so dropping fixture lines cannot mask one.
# The memory half has no such collision today — `cannot allocate memory` appears
# in no fixture in this tree — but it is filtered through the same pass so a
# future injected-OOM fixture does not reintroduce this defect.
# #19571: Cargo reports an OOM-killed (or externally SIGKILLed) test binary or
# build process as `process didn't exit successfully: ... (signal: 9, SIGKILL:
# kill)`. Treat that as infrastructure invalidation (`VOID`) so an OOM kill
# mid-suite after earlier passing tests can never score `ESCAPED` or `KILLED`.
# Single `awk` pass (no pipe) keeps `set -o pipefail` free of SIGPIPE on early
# exit and strips ANSI SGR/OSC codes emitted under `CARGO_TERM_COLOR=always`.
mutation_infra_broken() {
	awk '
	{
		line = $0
		gsub(/\033\][^\007\033]*(\007|\033\\)/, "", line)
		gsub(/\033\[[0-9;]*[A-Za-z]/, "", line)
		low = tolower(line)
		if (low ~ /injected:/) next
		if (low ~ /no space left on device|cannot allocate memory|process didn\047t exit successfully:.*signal: 9, sigkill/) {
			found = 1
			exit 0
		}
	}
	END { exit(found ? 0 : 1) }
	' "$1"
}

# mutation_timed_out LOG -> 0 when the run did not FINISH.
#
# The wrapper's VOID banner is authoritative: it emits the banner only after
# the shared timeout watcher recognizes a timeout and exits 3. In a merged
# make log the fallback text rescan can miss a real timeout when go test -json
# interleaves package output.
#
# An EXTERNAL kill (the runner's own budget, a CI step limit) leaves no marker
# at all. The caller detects that from the exit status or elapsed time and
# passes timedout=yes to mutation_verdict directly; this function cannot see
# it.
#
# Deliberately NOT keyed on the word "timeout" alone: `--- FAIL` bodies say
# "timeout" constantly (context deadlines, dial timeouts, an assertion message
# about a configured timeout), and matching those would score healthy kills as
# void.
mutation_timed_out() {
	# Trust the wrapper's exit-3 banner before falling back to a DETECTONLY
	# rescan. The rescan can miss a real timeout in an interleaved make log.
	grep -q '^go-test VOID: go test hit its -timeout in ' "$1" && return 0
	local d
	d=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
	awk -v DETECTONLY=1 -f "$d/go-timeout-watch.awk" "$1" 2>/dev/null
	[ $? -eq 3 ]
}

# mutation_go_build_broken / mutation_rust_build_broken LOG
# A Go build break, WITHOUT matching `make`'s own echoed Makefile comments.
#
# `^# ` looks like the header go emits above a package's compile errors, but
# `make test-go` echoes every Makefile comment line in the recipe region, and
# those start with `#` too. Keying on that pattern scored a healthy run as
# VOID(build break) -- which does not produce a false KILLED or ESCAPED, but
# does bury the real verdict. Match a compile DIAGNOSTIC (file.go:line:col:) or
# go's explicit build-failure marker instead; neither appears in prose.
mutation_go_build_broken() {
	grep -qE '\[build failed\]|^[^[:space:]]+\.go:[0-9]+:[0-9]+: ' "$1"
}

# A Rust build break, WITHOUT matching Cargo's test-failure epilogue (#19571).
#
# `^error(\[E[0-9]+\])?:` made the error code optional and therefore matched any
# column-0 `error:` line, including Cargo's standard test-failure epilogue
# (`error: test failed, to rerun pass ...` and, under `--no-fail-fast`,
# `error: N target(s) failed:`). Because `mutation_verdict` checks `built != yes`
# before `failed -gt 0`, every real Rust test failure scored `VOID(build break)`
# instead of `KILLED`.
#
# Match explicit rustc/cargo/rustup build diagnostics after stripping ANSI
# SGR/OSC escape sequences (which `CARGO_TERM_COLOR=always` injects before and
# inside `error[E....]:`). Single `awk` pass avoids `sed | grep -q` SIGPIPE
# under `set -o pipefail`.
mutation_rust_build_broken() {
	awk '
	{
		line = $0
		gsub(/\033\][^\007\033]*(\007|\033\\)/, "", line)
		gsub(/\033\[[0-9;]*[A-Za-z]/, "", line)
		if (line ~ /^error\[E[0-9]+\]:/) { found = 1; exit 0 }
		if (line ~ /^error: (could not compile |aborting due to |linking with |failed to run custom build command for |failed to parse manifest|failed to load manifest|no matching package named |failed to select a version|failed to get .* as a dependency|failed to resolve|manifest path .* does not exist|[Pp]ackage .* does not have feature|no (bin|lib|test|bench|example) target named |the lock file .* needs to be updated|failed to run .*rustc.* to learn about target-specific information|internal compiler error:|linker .* not found|could not exec the linker |proc[- ]macro( derive)? panicked|couldn\047t read |toolchain .* is not installed)/) {
			found = 1
			exit 0
		}
	}
	END { exit(found ? 0 : 1) }
	' "$1"
}

# mutation_go_collected LOG -> number of PACKAGES the run reported on.
# Deliberately counts package result lines only, never `--- FAIL` lines: mixing
# them makes the collection count move with the failure count, which hides a
# package that failed to build behind another package's extra failures.
mutation_go_collected() { grep -cE '^(ok|FAIL|\?)[[:space:]]' "$1"; }

# mutation_go_failed LOG -> named failing tests, INCLUDING races.
#
# UNANCHORED and counted per OCCURRENCE, not per line (#8213). Parallel `go
# test -v` interleaves output mid-line, so a real `--- FAIL: TestX` can end up
# after other text on its line, and two of them can share one line. `grep -c`
# counts LINES, so even the unanchored form would under-count a doubly-spliced
# line; `grep -o` counts the marker itself.
#
# `--- FAIL: ` with the colon and space, rather than `--- FAIL`, so a log that
# merely discusses the marker in prose does not register. That is a weaker
# guard than anchoring was against prose, and the trade is deliberate: prose
# containing the exact go marker is rare and produces a VOID-shaped over-count,
# while a spliced miss produces an ESCAPE that argues for deleting a real test.
mutation_go_failed() {
	local named races
	named=$(grep -oE -- '--- FAIL: ' "$1" | grep -c . )
	races=$(grep -cE '^WARNING: DATA RACE' "$1")
	printf '%s\n' "$((named + races))"
}

# mutation_go_failed_names_json JSONLOG -> sorted unique failing test names.
#
# The ONLY sound attribution. `go test -json` emits one JSON object per event,
# so a name can never be spliced into another line by construction. Requires
# the driver to run `go test -json`; a `make`-driven gate cannot produce it,
# which is why the count-based path above still exists and is still needed.
mutation_go_failed_names_json() {
	jq -r 'select(.Action=="fail") | select(.Test != null) | .Test' <"$1" |
		sort -u
}

# mutation_go_failed_names_text LOG -> sorted unique failing test names from
# text-mode `go test` output (such as `-race` legs that run with `-json=false`
# before GOTESTJSON is written, #20396). Handles top-level, indented subtest,
# and mid-line spliced `--- FAIL: Name (0.01s)` records while ignoring prose
# and truncated splice fragments.
mutation_go_failed_names_text() {
	awk '
	{
		n = split($0, parts, /--- FAIL: /)
		for (i = 2; i <= n; i++) {
			seg = parts[i]
			if (match(seg, /^[^[:space:]]+[[:space:]]+\([0-9]+(\.[0-9]+)?s\)/)) {
				name = substr(seg, 1, RLENGTH)
				sub(/[[:space:]]+\(.*$/, "", name)
				names[name] = 1
			}
		}
	}
	END {
		for (name in names) print name
	}
	' "$1" | sort -u
}

mutation_rust_collected() {
	awk '
	{
		line = $0
		gsub(/\033\][^\007\033]*(\007|\033\\)/, "", line)
		gsub(/\033\[[0-9;]*[A-Za-z]/, "", line)
		if (line ~ /^test .* \.\.\. /) count++
	}
	END { print count + 0 }
	' "$1"
}

# Count failing Rust tests, including abnormal test-binary exits (SIGSEGV,
# SIGABRT, SIGBUS, SIGFPE, SIGILL, or non-101 exit status) that abort the
# harness before libtest prints `... FAILED` (#19571). Excludes:
#   - `signal: 9, SIGKILL` (OOM/external kill -> infrastructure VOID),
#   - `build-script-build` / non-test `error:` blocks (build break, not a kill),
#   - normal exit status 101 (already counted per `... FAILED` line).
# Strips ANSI SGR/OSC escapes so `CARGO_TERM_COLOR=always` never hides a
# failure marker.
mutation_rust_failed() {
	awk '
	BEGIN { count = 0; in_test_fail = 0; counted_abnormal = 0; saw_sigkill = 0 }
	{
		line = $0
		gsub(/\033\][^\007\033]*(\007|\033\\)/, "", line)
		gsub(/\033\[[0-9;]*[A-Za-z]/, "", line)

		if (line ~ /^test .* \.\.\. FAILED([[:space:]]|$)/) {
			count++
			in_test_fail = 0
			counted_abnormal = 0
			saw_sigkill = 0
			next
		}

		# A mid-test crash in single-threaded libtest writes `error: test failed`
		# immediately after `test <name> ... ` with no intervening newline.
		if (line ~ /(^| \.\.\. )error: test failed/) {
			in_test_fail = 1
			counted_abnormal = 0
			saw_sigkill = 0
			next
		}

		if (line ~ /^error(\[E[0-9]+\])?:/ || line ~ /^running [0-9]+ tests?/ || line ~ /^test .* \.\.\. /) {
			in_test_fail = 0
			counted_abnormal = 0
			saw_sigkill = 0
			next
		}

		if (line ~ /^[[:space:]]*process didn\047t exit successfully:/) {
			if (line ~ /signal: 9, SIGKILL/) {
				saw_sigkill = 1
				next
			}
			if (!in_test_fail || line ~ /build-script-build/ || line ~ /\(exit status: 101\)/) {
				next
			}
			if (!counted_abnormal) {
				count++
				counted_abnormal = 1
			}
			next
		}

		if (line ~ /^note: test exited abnormally;/) {
			if (!counted_abnormal && !saw_sigkill) {
				count++
				counted_abnormal = 1
			}
			next
		}
	}
	END { print count + 0 }
	' "$1"
}

# mutation_verdict APPLIED BUILT COLLECTED FAILED INFRA [TIMEDOUT] -> verdict
#
# Order matters. Each earlier condition makes the later numbers meaningless, so
# a harness that checks them in the wrong order reports a confident verdict
# derived from a number it should not have trusted.
#
# TIMEDOUT sits AFTER the build check and BEFORE the collected/failed numbers,
# and that position is the whole point. A timed-out run has usually collected
# and even failed some tests, so both numbers are non-zero and look scoreable —
# but they describe the PREFIX of a run that never finished. Scoring on them
# turns "we do not know" into a confident KILLED or ESCAPED. It cannot go first:
# a run that also hit a full disk or failed to build has a more specific
# explanation, and reporting the timeout would send the reader after a hang that
# is a symptom rather than the cause.
#
# TIMEDOUT is optional so existing callers keep working; omitted means "the
# caller did not check", which is not the same as "no". A caller that cannot
# distinguish a completed run from a killed one should say so rather than pass
# no.
mutation_verdict() {
	local applied="$1" built="$2" collected="$3" failed="$4" infra="$5" timedout="${6:-no}"
	if [ "$infra" = yes ]; then printf 'VOID(infrastructure: disk or memory)\n'; return; fi
	if [ "$applied" != yes ]; then printf 'VOID(mutation not applied)\n'; return; fi
	if [ "$built" != yes ]; then printf 'VOID(build break)\n'; return; fi
	if [ "$timedout" = yes ]; then printf 'VOID(run did not finish: timeout)\n'; return; fi
	if [ "$collected" -eq 0 ]; then printf 'VOID(no tests collected)\n'; return; fi
	if [ "$failed" -gt 0 ]; then printf 'KILLED\n'; return; fi
	printf 'ESCAPED\n'
}

# mutation_verdict_for_target VERDICT TARGET NAMES... -> refined verdict
#
# The attribution half of #8213, and the reason a count can never close it: a
# spliced `--- FAIL` whose package ALSO contains a cleanly-failing unrelated
# test still counts >= 1, so the cell scores KILLED with rc and count in
# agreement and nothing looking wrong. It is a kill FOR THE WRONG TEST, and it
# certifies coverage the cell never demonstrated.
#
# Given the verdict a counting scorer produced, the test the cell was written
# to kill, and the failing NAMES from a -json run, this reports:
#
#   KILLED                  - the intended test failed. The only real kill.
#   ESCAPED(other tests failed: ...)
#                           - something failed, but not the target. NOT a kill:
#                             the mutation is unbound and the run is also red
#                             for an unrelated reason, which is two findings,
#                             not one.
#
# Only refines a KILLED verdict. A VOID stays VOID — an unfinished or unbuilt
# run has no trustworthy names to compare, and refining it would be the same
# "score the prefix" error the timeout ordering exists to prevent.
mutation_verdict_for_target() {
	local verdict="$1" target="$2"
	shift 2
	if [ "$verdict" != KILLED ]; then printf '%s\n' "$verdict"; return; fi
	if [ "$#" -eq 0 ]; then
		printf 'VOID(count-based kill unattributed: no failing test names)\n'
		return
	fi
	local n
	for n in "$@"; do
		if [ "$n" = "$target" ]; then printf 'KILLED\n'; return; fi
	done
	printf 'ESCAPED(other tests failed: %s)\n' "$*"
}

# mutation_target_output_has JSONLOG TARGET EXPECT -> status 0 when EXPECT occurs
# in the DECODED Output of TARGET or one of its subtests (TARGET/...).
#
# Decoded, not grepped: `Output` is a JSON string, so a `"` or `\` in the
# message is escaped on disk, and a raw grep for the operator's text misses it.
# Scoped to the target's own events, not the whole stream: a sibling test's
# message must not satisfy another cell's expectation (#9564).
#
# The output is captured before matching. The selftest runs under pipefail,
# and `jq ... | grep -q` fails with SIGPIPE exactly when grep matches early.
mutation_target_output_has() {
	local out
	out=$(jq -r --arg t "$2" \
		'select(.Action=="output") | select(.Test != null) | select(.Test == $t or (.Test | startswith($t + "/"))) | .Output' \
		<"$1") || return 1
	case "$out" in
	*"$3"*) return 0 ;;
	esac
	return 1
}

# mutation_verdict_for_message VERDICT TARGET EXPECT JSONLOG -> refined verdict
#
# The MESSAGE half of attribution (#9564). mutation_verdict_for_target proves
# the NAMED test failed, which is not the same as failing for the reason the cell
# exists. A guard with a LIVENESS fatal ("the parser found no anchors") and a
# VIOLATION branch scores KILLED by name whichever fired. With an expected
# message:
#
#   KILLED            - the target's own output contains EXPECT.
#   KILLED-WRONG-MSG  - the target failed, but not with EXPECT. It is not KILLED,
#                       because the reason is unproven, and not ESCAPED, because
#                       the target did fail.
#
# Refines only KILLED, and only when EXPECT is non-empty. Every other verdict,
# and every spec without the column, is returned byte-identical.
mutation_verdict_for_message() {
	local verdict="$1" target="$2" expect="$3" jsonlog="$4"
	if [ "$verdict" != KILLED ] || [ -z "$expect" ]; then
		printf '%s\n' "$verdict"
		return
	fi
	if mutation_target_output_has "$jsonlog" "$target" "$expect"; then
		printf 'KILLED\n'
		return
	fi
	printf 'KILLED-WRONG-MSG\n'
}

# mutation_verdict_require_go_json VERDICT JSONLOG -> verdict
#
# #19410: Go mutation cells run `GOTESTJSON=<file> make test-go`. If the JSON
# side file is missing, empty, whitespace-only, or contains corrupt/non-event
# JSON, the main `go test -json ./...` suite never emitted a trustworthy event
# stream (e.g. a prerequisite or earlier gate aborted before `go test ./...`
# started, or output was truncated/corrupted). Previously mutate.sh only
# skipped target attribution when `$GOTESTJSON_LOG` was empty, leaving the
# count-based verdict intact and scoring every Go mutant KILLED on an
# unrelated pre-suite failure; whitespace-only or corrupt files also slipped
# past `-s` and turned KILLED into a false ESCAPED(other tests failed: ).
#
# Preserves any existing VOID(...) / REFUSED(...) verdict (e.g. build break,
# timeout, infrastructure, not applied) because those already name the more
# specific cause; converts KILLED or ESCAPED with an empty/whitespace-only
# stream into VOID(empty GOTESTJSON_LOG) and corrupt/non-event JSON into
# VOID(invalid GOTESTJSON_LOG).
mutation_verdict_require_go_json() {
	local verdict="$1" jsonlog="$2"
	case "$verdict" in
	VOID*|REFUSED*)
		printf '%s\n' "$verdict"
		return
		;;
	esac
	if [ -z "$jsonlog" ] || [ ! -f "$jsonlog" ] || [ ! -s "$jsonlog" ] || ! grep -q '[^[:space:]]' "$jsonlog"; then
		printf 'VOID(empty GOTESTJSON_LOG)\n'
		return
	fi
	if ! jq -n -e '
		reduce inputs as $ev (0;
			if ($ev | type == "object" and (.Action | type == "string")) then . + 1
			else error("not a go test event")
			end
		) > 0
	' <"$jsonlog" >/dev/null 2>&1; then
		printf 'VOID(invalid GOTESTJSON_LOG)\n'
		return
	fi
	printf '%s\n' "$verdict"
}

# mutation_score_log LANG LOG APPLIED -> "BUILT COLLECTED FAILED VERDICT"
# mutation_score_log LANG LOG APPLIED [TIMEDOUT] -> "BUILT COLLECTED FAILED VERDICT"
#
# TIMEDOUT lets a caller report an EXTERNAL kill, which leaves no marker in the
# log for this function to find. Omitted, the log is checked first for a go-test
# wrapper VOID banner, then by the shared timeout-shape fallback.
mutation_score_log() {
	local lang="$1" log="$2" applied="$3" ext_timedout="${4:-no}" built collected failed infra timedout
	case "$lang" in
	go|rust) ;;
	*)
		printf 'no 0 0 REFUSED(no gate covers this language)\n'; return ;;
	esac
	if [ -z "$log" ] || [ ! -f "$log" ] || [ ! -r "$log" ]; then
		printf 'no 0 0 VOID(missing gate log)\n'
		return
	fi
	infra=no
	mutation_infra_broken "$log" && infra=yes
	timedout="$ext_timedout"
	mutation_timed_out "$log" && timedout=yes
	case "$lang" in
	go)
		built=yes; mutation_go_build_broken "$log" && built=no
		collected=$(mutation_go_collected "$log")
		failed=$(mutation_go_failed "$log")
		;;
	rust)
		built=yes; mutation_rust_build_broken "$log" && built=no
		collected=$(mutation_rust_collected "$log")
		failed=$(mutation_rust_failed "$log")
		;;
	*)
		printf 'no 0 0 REFUSED(no gate covers this language)\n'; return ;;
	esac
	printf '%s %s %s %s\n' "$built" "$collected" "$failed" \
		"$(mutation_verdict "$applied" "$built" "$collected" "$failed" "$infra" "$timedout")"
}
