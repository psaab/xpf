#!/usr/bin/env bash
# scripts/vm-test-run-sync-selftest.sh -- #19134: a reused vm-test-run.sh lane
# (`--name`) must never re-test a previous cargo binary, and the clean that
# prevents it must never reach outside the lane.
#
# cargo calls a crate fresh when no source file is newer than its artefacts,
# and the lane's target dir outlives every sync. vm-test-run.sh keeps that dir
# only when nothing is in doubt (same tree identity, no runner-side changes, a
# current ledger, no scan error) and otherwise deletes it, through directory
# fds, inside a lane it has checked is a plain directory with no mount under
# it. Hermetic apart from cargo: a mock `incus` on PATH runs the runner side
# locally (paths under /work/ rewritten into a sandbox), and each "tree" is a
# scratch git worktree holding a small crate that prints value=<n>.
#
# Cells (each stale-binary case must rebuild and print the NEW value):
#   - control: the trap is real on this toolchain -- an older-mtime source
#     over a kept build runs the old binary;
#   - fresh lane, then an unchanged re-sync that must KEEP the build (no
#     recompile), so incremental builds survive;
#   - older tree (the issue): B, older than A's build, into A's lane;
#   - runner-side edit; restored after build (edit, build, original bytes
#     back); deleted after build (a build script probing a deleted file);
#   - a tracked __pycache__/value.txt read by include_str!, changed with an
#     OLDER mtime (synced paths are all in the tree's identity);
#   - runner-created bytecode under __pycache__/ KEEPS the build, while a
#     runner-created file, or an empty directory, elsewhere cleans it;
#   - a previous tree that cannot be scanned (a mode-000 file) cleans it;
#   - build-script-only partial build: a build script compiled, then failed
#     at run time, then the tree changed the build script;
#   - artefacts ahead of the clock (a clock stepped back after the build);
#   - unreadable deps: target/debug/deps mode 000 must still be cleaned;
#   - unbuilt middle sync; no ledger; an older-format ledger;
#   - a lane that is a symlink to another lane (/work/alias -> /work/other)
#     must be refused, and a sentinel in the other lane's target survives;
#   - a bind mount under the lane must be refused, and a sentinel in the
#     mounted directory survives (needs `unshare -Urm`; SKIP without it).
# Mutations, each KILLED only when its cell observably runs the stale binary,
# loses its sentinel, or (for the exemption) cleans when it should keep: no
# tree-identity check (older tree runs value=1); no runner-side-change check
# (restored after build runs value=9); following a symlinked lane (the alias
# sentinel is deleted); no mount check (the bind-mount sentinel is deleted);
# __pycache__ excluded from the scan again (the tracked input runs value=1);
# no bytecode exemption (runner-created bytecode cleans the build).
# Threat model (docs/testing.md): the runner is single-tenant and every writer
# is one of our own lanes, so the confinement cells cover ACCIDENTAL aliasing
# present when the sync starts. A concurrent process renaming lanes or adding
# bind mounts mid-sync is out of scope and not simulated.
# Needs cargo; exits 77 (SKIP) without it.
# The cell and mutant checks are single-quoted on purpose: they are eval'd
# after the cell has run.
# shellcheck disable=SC2016
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
script="$here/vm-test-run.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vm-test-run-sync-selftest.XXXXXX")
trap 'chmod -R u+rwx "$tmp" 2>/dev/null || true; rm -rf "$tmp"' EXIT

if ! command -v cargo >/dev/null 2>&1; then
	echo "SKIP: cargo not installed"
	exit 77
fi

pass=0
fail=0
skip=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }

mkdir -p "$tmp/bin" "$tmp/work" "$tmp/locks"
export XPF_VMTR_LOCK_DIR="$tmp/locks"
cat >"$tmp/bin/incus" <<'MOCK'
#!/usr/bin/env bash
# Mock incus (#19134 selftest): the runner side runs locally, /work/ rewritten
# into $MOCK_ROOT, `chown ... runner:runner` dropped (the selftest's own user
# owns everything). The lane step (`python3 -I -c <program> sync /work/ <name>`)
# runs as this user, so it hands nothing to runner.
case "${1:-}" in
info) echo "Status: RUNNING"; exit 0 ;;
exec) shift 2; [[ "${1:-}" == -- ]] && shift ;;
*) exit 90 ;;
esac
rewrite() {
	local body=${1//\/work\//$MOCK_ROOT/work/}
	printf '%s' "${body//chown -R runner:runner/true}"
}
case "${1:-}" in
test)
	[[ "$*" == "test -f /etc/xpf-testrunner" ]] && exit 0
	shift
	exec test "${@//\/work\//$MOCK_ROOT/work/}" ;;
find) exit 0 ;;
systemd-detect-virt) echo kvm; exit 0 ;;
python3)
	shift
	args=()
	for a in "$@"; do args+=("${a//\/work\//$MOCK_ROOT/work/}"); done
	exec python3 "${args[@]}" ;;
bash) [[ "${2:-}" == -c || "${2:-}" == -lc ]] || exit 92; exec bash -c "$(rewrite "$3")" ;;
su)
	if [[ "${2:-}" == - ]]; then
		[[ "${3:-}" == runner && ( "${4:-}" == -c || "${4:-}" == --session-command ) ]] || exit 91
		exec bash -c "$(rewrite "$5")"
	fi
	[[ "${2:-}" == runner && ( "${3:-}" == -c || "${3:-}" == --session-command ) ]] || exit 94
	exec bash -c "$(rewrite "$4")" ;;
*) exit 93 ;;
esac
MOCK
chmod +x "$tmp/bin/incus"

# new_tree <dir> <mtime>: an empty git worktree with a crate manifest.
new_tree() {
	mkdir -p "$1/src"
	git init -q "$1"
	cat >"$1/Cargo.toml" <<'TOML'
[package]
name = "stalefix19134"
version = "0.0.0"
edition = "2021"
publish = false

[workspace]
TOML
}
# finish_tree <dir> <mtime>: lockfile, then every file stamped <mtime>.
finish_tree() {
	(cd "$1" && cargo generate-lockfile --offline >/dev/null 2>&1)
	find "$1" -path "$1/.git" -prune -o -type f -exec touch -d "$2" {} +
}
# make_tree <dir> <value> <mtime>: prints value=<value>.
make_tree() {
	new_tree "$1"
	printf 'const VALUE: u32 = %s;\nfn main() {\n    println!("value={}", VALUE);\n}\n' "$2" >"$1/src/main.rs"
	finish_tree "$1" "$3"
}
# make_probe_tree <dir> <mtime>: a build script (build.rs, found by cargo on
# its own) bakes in whether flag.txt exists (flag=1/0) and asks cargo to
# re-run it when flag.txt changes.
make_probe_tree() {
	new_tree "$1"
	cat >"$1/build.rs" <<'RS'
fn main() {
    println!("cargo:rerun-if-changed=flag.txt");
    let flag = if std::path::Path::new("flag.txt").exists() { 1 } else { 0 };
    println!("cargo:rustc-env=PROBE_FLAG={flag}");
}
RS
	printf 'fn main() {\n    println!("flag={}", env!("PROBE_FLAG"));\n}\n' >"$1/src/main.rs"
	echo on >"$1/flag.txt"
	finish_tree "$1" "$2"
}
# make_script_tree <dir> <value> <mtime>: the VALUE comes from the build
# script, which fails while PROBE_FAIL is set.
make_script_tree() {
	new_tree "$1"
	cat >"$1/build.rs" <<RS
fn main() {
    if std::env::var_os("PROBE_FAIL").is_some() {
        panic!("build script failing as asked (#19134 selftest)");
    }
    println!("cargo:rustc-env=PROBE_VALUE=$2");
}
RS
	printf 'fn main() {\n    println!("value={}", env!("PROBE_VALUE"));\n}\n' >"$1/src/main.rs"
	finish_tree "$1" "$3"
}
# make_cache_tree <dir> <value> <mtime>: the value comes from a TRACKED
# __pycache__/value.txt (force-added past a .gitignore that names the
# directory, as in this repository), read by include_str!.
make_cache_tree() {
	new_tree "$1"
	mkdir -p "$1/__pycache__"
	echo "$2" >"$1/__pycache__/value.txt"
	echo '__pycache__/' >"$1/.gitignore"
	printf 'fn main() {\n    println!("value={}", include_str!("../__pycache__/value.txt").trim());\n}\n' >"$1/src/main.rs"
	(cd "$1" && git add -f __pycache__/value.txt .gitignore Cargo.toml src/main.rs)
	finish_tree "$1" "$3"
}
make_tree "$tmp/A" 1 "2020-06-01 00:00:00"
make_tree "$tmp/B" 2 "2001-01-01 00:00:00"
make_tree "$tmp/C" 2 "1999-01-01 00:00:00"
make_probe_tree "$tmp/D" "2010-01-01 00:00:00"
make_script_tree "$tmp/E1" 1 "2015-01-01 00:00:00"
make_script_tree "$tmp/E2" 2 "2005-01-01 00:00:00"
make_cache_tree "$tmp/F1" 1 "2015-01-01 00:00:00"
make_cache_tree "$tmp/F2" 2 "2005-01-01 00:00:00"

# lane <script> <tree> <name> <out> <command>: run the command on the mock
# runner from <tree>, syncing it into lane <name>; the status goes to <out>.rc.
lane() {
	local rc=0
	(cd "$2" && PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" CARGO_NET_OFFLINE=true \
		bash "$1" --runner mock:runner --name "$3" -- "$5") >"$4" 2>&1 || rc=$?
	echo "$rc" >"$4.rc"
}
run_cmd='cargo run --offline 2>&1'
compiled() { grep -q 'Compiling stalefix19134' "$1"; }
printed() { grep -qx "value=$2" "$1"; }
flagged() { grep -qx "flag=$2" "$1"; }
cleaned() { grep -q "cleaned the lane's target dir: .*$2" "$1"; }
kept() { grep -q "kept the lane's build" "$1"; }
refused() { [[ "$(cat "$1.rc")" == 2 ]] && grep -q 'refusing' "$1"; }
# show <out>: the lines that decide a cell (values, sentinels, cargo's verdict,
# the lane decision), compactly.
show() {
	{ grep -E '^(value|flag)=|^sentinel-|Compiling|Finished|^vm-test-run: (cleaned|kept|refusing)|^error' "$1" || true; } |
		sed -E 's/ v0\.0\.0 \(.*//; s/ \[unoptimized.*in / in /' | tail -n 6 | tr '\n' '|'
}

# control: the trap itself, without vm-test-run.sh.
cp -a "$tmp/A" "$tmp/ctl"
(cd "$tmp/ctl" && CARGO_TARGET_DIR="$tmp/ctl-target" cargo run --offline >/dev/null 2>&1)
cp -a "$tmp/B/src/main.rs" "$tmp/ctl/src/main.rs" # cp -a keeps B's older mtime
(cd "$tmp/ctl" && CARGO_TARGET_DIR="$tmp/ctl-target" cargo run --offline) >"$tmp/ctl.out" 2>&1 || true
if printed "$tmp/ctl.out" 1; then
	ok "control: with A's build kept, an older-mtime B runs A's binary (value=1): the trap is real"
else
	bad "control: cargo did not serve the stale binary; the cells below prove nothing ($(show "$tmp/ctl.out"))"
fi

# fresh lane, then the unchanged re-sync.
lane "$script" "$tmp/A" one "$tmp/a1.out" "$run_cmd"
if compiled "$tmp/a1.out" && printed "$tmp/a1.out" 1 && cleaned "$tmp/a1.out" "no ledger"; then
	ok "fresh lane: A compiles and prints value=1"
else
	bad "fresh lane: $(show "$tmp/a1.out")"
fi
lane "$script" "$tmp/A" one "$tmp/a2.out" "$run_cmd"
if kept "$tmp/a2.out" && ! compiled "$tmp/a2.out" && printed "$tmp/a2.out" 1; then
	ok "unchanged re-sync: the build is kept, nothing recompiles, value=1"
else
	bad "unchanged re-sync: $(show "$tmp/a2.out")"
fi

# Each cell function: <script> <lane> <out>; the final run's output is <out>.
older() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/B" "$2" "$3" "$run_cmd"
}
runner_edit() {
	lane "$1" "$tmp/B" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/B" "$2" "$3.edit" "sed -i 's/= 2;/= 9;/' src/main.rs && $run_cmd"
	lane "$1" "$tmp/B" "$2" "$3" "$run_cmd"
}
runner_restore() {
	local sum
	# The tree's bytes by checksum, not path: the mock rewrites /work/ paths.
	sum=$(sha256sum <"$tmp/B/src/main.rs" | cut -c1-64)
	lane "$1" "$tmp/B" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/B" "$2" "$3.edit" "sed -i 's/= 2;/= 9;/' src/main.rs && $run_cmd && sed -i 's/= 9;/= 2;/' src/main.rs && [ \"\$(sha256sum <src/main.rs | cut -c1-64)\" = $sum ] && echo restored-bytes"
	lane "$1" "$tmp/B" "$2" "$3" "$run_cmd"
}
runner_delete() {
	lane "$1" "$tmp/D" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/D" "$2" "$3.del" "rm flag.txt && $run_cmd"
	lane "$1" "$tmp/D" "$2" "$3" "$run_cmd"
}
script_partial() {
	lane "$1" "$tmp/E1" "$2" "$3.fail" "PROBE_FAIL=1 $run_cmd"
	lane "$1" "$tmp/E2" "$2" "$3" "$run_cmd"
}
ahead() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	find "$tmp/work/$2/target" -exec touch -h -d "@$(($(date +%s) + 86400))" {} +
	lane "$1" "$tmp/B" "$2" "$3" "$run_cmd"
}
unreadable() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	chmod 000 "$tmp/work/$2/target/debug/deps"
	lane "$1" "$tmp/B" "$2" "$3" "$run_cmd"
}
cache_input() {
	lane "$1" "$tmp/F1" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/F2" "$2" "$3" "$run_cmd"
}
bytecode() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/A" "$2" "$3.py" "mkdir -p src/__pycache__ __pycache__ && echo x >src/__pycache__/m.cpython-313.pyc && echo y >__pycache__/top.cpython-313.pyc"
	lane "$1" "$tmp/A" "$2" "$3" "$run_cmd"
}
stray_file() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/A" "$2" "$3.mk" "echo x >src/stray.txt"
	lane "$1" "$tmp/A" "$2" "$3" "$run_cmd"
}
stray_dir() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/A" "$2" "$3.mk" "mkdir src/empty"
	lane "$1" "$tmp/A" "$2" "$3" "$run_cmd"
}
scan_error() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/A" "$2" "$3.mk" "chmod 000 src/main.rs"
	lane "$1" "$tmp/A" "$2" "$3" "$run_cmd"
}
middle() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	lane "$1" "$tmp/B" "$2" "$3.mid" "true"
	lane "$1" "$tmp/C" "$2" "$3" "$run_cmd"
}
no_ledger() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	rm -f "$tmp/work/$2/.xpf-src-ledger.json"
	lane "$1" "$tmp/A" "$2" "$3" "$run_cmd"
}
old_ledger() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	printf '{"v": 2, "files": {}, "last_sync_ns": 0}' >"$tmp/work/$2/.xpf-src-ledger.json"
	lane "$1" "$tmp/A" "$2" "$3" "$run_cmd"
}
# alias: lane <name>-other built with a sentinel in its target, and
# <name>-alias a symlink to it; syncing B through the alias must be refused.
alias_lane() {
	lane "$1" "$tmp/A" "$2-other" "$3.prep" "$run_cmd"
	echo keep >"$tmp/work/$2-other/target/sentinel-19134"
	ln -sfn "$2-other" "$tmp/work/$2-alias"
	lane "$1" "$tmp/B" "$2-alias" "$3" "$run_cmd"
	[[ -f "$tmp/work/$2-other/target/sentinel-19134" ]] && echo sentinel-present >>"$3" || echo sentinel-gone >>"$3"
}
# bind: a directory outside the lane, holding a sentinel, bind-mounted inside
# the lane's target; syncing B must be refused. Runs in a private user+mount
# namespace, so the mount never leaves this cell.
bind_lane() {
	lane "$1" "$tmp/A" "$2" "$3.prep" "$run_cmd"
	mkdir -p "$tmp/outside-$2" "$tmp/work/$2/target/mnt"
	echo keep >"$tmp/outside-$2/sentinel-19134"
	unshare -Urm bash -c 'mount --bind "$1" "$2" && cd "$3" &&
		PATH="$4/bin:$PATH" MOCK_ROOT="$4" CARGO_NET_OFFLINE=true bash "$5" --runner mock:runner --name "$6" -- "$7"' \
		_ "$tmp/outside-$2" "$tmp/work/$2/target/mnt" "$tmp/B" "$tmp" "$1" "$2" "$run_cmd" >"$3" 2>&1 && echo 0 >"$3.rc" || echo $? >"$3.rc"
	[[ -f "$tmp/outside-$2/sentinel-19134" ]] && echo sentinel-present >>"$3" || echo sentinel-gone >>"$3"
}

# cell <description> <function> <lane> <check...>
cell() {
	local what=$1 fn=$2 name=$3
	shift 3
	"$fn" "$script" "$name" "$tmp/$name.out"
	if "$@"; then ok "$what"; else bad "$what: $(show "$tmp/$name.out")"; fi
}
rebuilt() { cleaned "$1" "$2" && compiled "$1" && printed "$1" "$3"; }
cell "older tree: B (older than A's build) into A's lane rebuilds (value=2)" older older \
	rebuilt "$tmp/older.out" "the synced tree changed" 2
cell "runner-side edit: a run that built value=9 on the runner is followed by a rebuild (value=2)" runner_edit edit \
	eval 'printed "$tmp/edit.out.edit" 9 && rebuilt "$tmp/edit.out" "the last run changed" 2'
cell "restored after build: original bytes written back after building value=9 still rebuild (value=2)" runner_restore restore \
	eval 'printed "$tmp/restore.out.edit" 9 && grep -qx restored-bytes "$tmp/restore.out.edit" && rebuilt "$tmp/restore.out" "the last run changed" 2'
cell "deleted after build: a run that built without flag.txt is followed by a rebuild (flag=1)" runner_delete delete \
	eval 'flagged "$tmp/delete.out.del" 0 && cleaned "$tmp/delete.out" "removed 1" && flagged "$tmp/delete.out" 1'
cell "build-script-only partial build: a changed build script after a failed run rebuilds (value=2)" script_partial partial \
	eval 'grep -q "failing as asked" "$tmp/partial.out.fail" && rebuilt "$tmp/partial.out" "the synced tree changed" 2'
cell "artefacts ahead of the clock: a changed tree still rebuilds (value=2)" ahead ahead \
	rebuilt "$tmp/ahead.out" "the synced tree changed" 2
cell "unreadable deps: a mode-000 target/debug/deps is still cleaned and the tree rebuilds (value=2)" unreadable unread \
	rebuilt "$tmp/unread.out" "the synced tree changed" 2
cell "tracked __pycache__ input: a changed value.txt with an OLDER mtime rebuilds (value=2)" cache_input cache \
	rebuilt "$tmp/cache.out" "the synced tree changed" 2
cell "runner-created bytecode under __pycache__/ keeps the build" bytecode pyc \
	eval 'kept "$tmp/pyc.out" && ! compiled "$tmp/pyc.out" && printed "$tmp/pyc.out" 1'
cell "runner-created file elsewhere cleans the build (value=1, recompiled)" stray_file stray \
	rebuilt "$tmp/stray.out" "the last run changed 1" 1
cell "runner-created empty directory cleans the build (directories are scanned)" stray_dir sdir \
	rebuilt "$tmp/sdir.out" "the last run changed 1" 1
cell "previous tree unscannable (a mode-000 file) cleans the build" scan_error scanerr \
	rebuilt "$tmp/scanerr.out" "could not scan the previous tree" 1
cell "unbuilt middle sync: C after an unbuilt B rebuilds (value=2)" middle middle \
	eval 'compiled "$tmp/middle.out" && printed "$tmp/middle.out" 2'
cell "no ledger: a lane whose ledger is gone is cleaned (value=1, recompiled)" no_ledger noledger \
	rebuilt "$tmp/noledger.out" "no ledger" 1
cell "older-format ledger: a format-2 ledger counts as none (value=1, recompiled)" old_ledger oldledger \
	rebuilt "$tmp/oldledger.out" "older format" 1
cell "symlinked lane: /work/x-alias -> /work/x-other is refused and the other lane's sentinel survives" alias_lane x \
	eval 'refused "$tmp/x.out" && grep -qx sentinel-present "$tmp/x.out"'
have_userns=1
if ! unshare -Urm true 2>/dev/null; then
	have_userns=0
	skip=$((skip + 1))
	echo "SKIP: bind mount under the lane: unshare -Urm is not available here"
else
	cell "bind mount under the lane: refused, and the mounted directory's sentinel survives" bind_lane bm \
		eval 'refused "$tmp/bm.out" && grep -qx sentinel-present "$tmp/bm.out"'
fi

# mutate <name> <sed expr> <cell function> <lane> <check>: KILLED only when
# the mutant's cell observably runs the stale binary or loses its sentinel.
mutate() {
	sed "$2" "$script" >"$tmp/$1.sh"
	if cmp -s "$script" "$tmp/$1.sh"; then
		bad "mutation $1: the anchor was not found"
		return
	fi
	"$3" "$tmp/$1.sh" "$4" "$tmp/$1.out"
	if eval "$5"; then
		ok "mutation $1: its cell showed the defect ($(grep -E '^(value|flag|pgrp-clean)=|^sentinel-' "$tmp/$1.out" | tr '\n' ' '))"
	else
		bad "mutation $1: the defect did not show ($(show "$tmp/$1.out")); the cell cannot catch it"
	fi
}
mutate no-identity 's/^        if ledger_tree != identity(new):$/        if False:/' older m1 'printed "$tmp/no-identity.out" 1'
mutate no-runner-check 's/^            if changed or gone:$/            if False:/' runner_restore m2 'printed "$tmp/no-runner-check.out" 9'
mutate follow-symlink 's/^    return os.open(name, DIR_FLAGS | os.O_NOFOLLOW, dir_fd=pfd)$/    return os.open(name, DIR_FLAGS, dir_fd=pfd)/' alias_lane m3 'grep -qx sentinel-gone "$tmp/follow-symlink.out"'
mutate blanket-pycache 's/^        if stat.S_ISDIR(st.st_mode):  # a directory: existence and mode$/        if stat.S_ISDIR(st.st_mode) and entry.name == "__pycache__":\n            continue\n&/' cache_input m5 'printed "$tmp/blanket-pycache.out" 1'
mutate no-pycache-exemption 's/ and not (rel not in ledger_files and runner_cache(rel))//' bytecode m6 'cleaned "$tmp/no-pycache-exemption.out" "the last run changed" && compiled "$tmp/no-pycache-exemption.out"'
if [[ "$have_userns" -eq 1 ]]; then
	mutate no-mount-check 's/^    return found$/    return []/' bind_lane m4 'grep -qx sentinel-gone "$tmp/no-mount-check.out"'
fi

# ── #19411: per-lane exclusion, disjoint-lane concurrency, /proc orphan
#    guard, and non-root process-group teardown ─────────────────────────────

# overlap_same_lane <script> <lane> <out_prefix>:
# Launch A (tree A, value=1) holding its command open on a barrier while B
# (tree B, value=2) starts concurrently on the SAME (mock:runner, lane).
# Records A's output in <out_prefix>.a, B's output in <out_prefix>.b, and
# mid-flight observations in <out_prefix>.mid.
overlap_same_lane() {
	local sc=$1 ln=$2 pref=$3
	local ready="$tmp/ov-${ln}-ready" go="$tmp/ov-${ln}-go"
	local sentinel="/work/${ln}/target/sentinel-a-19411"
	local real_sentinel="$tmp/work/${ln}/target/sentinel-a-19411"
	local real_main="$tmp/work/${ln}/src/src/main.rs"
	rm -f "$ready" "$go" "$pref.a" "$pref.a.rc" "$pref.b" "$pref.b.rc" "$pref.mid"

	local cmd_a
	cmd_a="echo alive >'${sentinel}' && grep -q 'VALUE: u32 = 1;' src/main.rs && touch '${ready}'; "
	cmd_a+="n=0; while [ ! -e '${go}' ] && [ \$n -lt 150 ]; do sleep 0.1; n=\$((n + 1)); done; "
	cmd_a+="if [ -f '${sentinel}' ] && grep -q 'VALUE: u32 = 1;' src/main.rs; then echo a-intact=yes; else echo a-intact=no; fi; "
	cmd_a+="$run_cmd"

	lane "$sc" "$tmp/A" "$ln" "$pref.a" "$cmd_a" &
	local pid_a=$!
	for _ in $(seq 100); do [[ -e "$ready" ]] && break; sleep 0.05; done
	if [[ ! -e "$ready" ]]; then
		echo "mid-intact=no-ready" >"$pref.mid"
		touch "$go"
		wait "$pid_a" || true
		return 0
	fi

	lane "$sc" "$tmp/B" "$ln" "$pref.b" "$run_cmd" &
	local pid_b=$!
	# Bounded poll on observable state (zero fixed sleep): stop as soon as B
	# either logs waiting on the per-lane lock, clobbers src/target (under a
	# broken mutant), or exits.
	for _ in $(seq 100); do
		if grep -q '^vm-test-run: waiting for per-lane lock' "$pref.b" 2>/dev/null; then
			break
		fi
		if [[ ! -f "$real_sentinel" ]] || ! grep -q 'VALUE: u32 = 1;' "$real_main" 2>/dev/null; then
			break
		fi
		if ! kill -0 "$pid_b" 2>/dev/null; then
			break
		fi
		sleep 0.05
	done
	if [[ -f "$real_sentinel" ]] && grep -q 'VALUE: u32 = 1;' "$real_main" 2>/dev/null; then
		echo "mid-intact=yes" >"$pref.mid"
	else
		echo "mid-intact=no" >"$pref.mid"
	fi
	touch "$go"
	wait "$pid_a" || true
	wait "$pid_b" || true
}

overlap_same_lane "$script" ov1 "$tmp/ov1"
if [[ "$(cat "$tmp/ov1.a.rc")" == 0 && "$(cat "$tmp/ov1.b.rc")" == 0 ]] &&
	grep -qx 'mid-intact=yes' "$tmp/ov1.mid" &&
	grep -qx 'a-intact=yes' "$tmp/ov1.a" && printed "$tmp/ov1.a" 1 &&
	grep -q '^vm-test-run: waiting for per-lane lock on mock:runner:ov1 ' "$tmp/ov1.b" &&
	cleaned "$tmp/ov1.b" "the synced tree changed" && printed "$tmp/ov1.b" 2; then
	ok "#19411 overlap: B waits on per-lane lock, A sees strictly T1 (value=1, sentinel intact), then B builds T2 (value=2)"
else
	bad "#19411 overlap: a_rc=$(cat "$tmp/ov1.a.rc" 2>/dev/null) b_rc=$(cat "$tmp/ov1.b.rc" 2>/dev/null) mid=$(cat "$tmp/ov1.mid" 2>/dev/null) A=[$(show "$tmp/ov1.a")] B=[$(show "$tmp/ov1.b")]"
fi

# Post-interrupt lock handoff: A runs with a SIGTERM-ignoring grandchild (so
# pgrp_run_py takes ~1s GRACE_S + SIGKILL); queued B waits on the per-lane
# lock; A is terminated with SIGTERM. A must drain runner-side teardown before
# releasing fd 9 so B syncs and builds T2 cleanly (rc=0, value=2) instead of
# hitting a spurious runner-side flock refusal.
rm -f "$tmp/ho-gc.pid" "$tmp/ho-gc.pid.tmp" "$tmp/ho-a.out" "$tmp/ho-b.out" "$tmp/ho-b.out.rc"
(cd "$tmp/A" && exec env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" CARGO_NET_OFFLINE=true \
	bash "$script" --runner mock:runner --name handoff1 -- \
	"bash -c 'trap \"\" TERM; printf \"%s\n\" \"\$\$\" >\"$tmp/ho-gc.pid.tmp\" && mv \"$tmp/ho-gc.pid.tmp\" \"$tmp/ho-gc.pid\"; exec sleep 60' </dev/null >/dev/null 2>&1 & sleep 60") \
	>"$tmp/ho-a.out" 2>&1 &
ho_a=$!
for _ in $(seq 100); do [[ -s "$tmp/ho-gc.pid" ]] && break; sleep 0.05; done
ho_gc=$(cat "$tmp/ho-gc.pid" 2>/dev/null || true)
lane "$script" "$tmp/B" handoff1 "$tmp/ho-b.out" "$run_cmd" &
ho_b=$!
for _ in $(seq 100); do
	grep -q '^vm-test-run: waiting for per-lane lock on mock:runner:handoff1 ' "$tmp/ho-b.out" 2>/dev/null && break
	! kill -0 "$ho_b" 2>/dev/null && break
	sleep 0.05
done
kill -TERM "$ho_a" 2>/dev/null || true
ho_a_rc=0
wait "$ho_a" || ho_a_rc=$?
wait "$ho_b" || true
ho_b_rc=$(cat "$tmp/ho-b.out.rc" 2>/dev/null || echo missing)
if [[ "$ho_a_rc" == 143 && "$ho_b_rc" == 0 && "$ho_gc" =~ ^[0-9]+$ ]] &&
	! kill -0 "$ho_gc" 2>/dev/null &&
	grep -q '^vm-test-run: waiting for per-lane lock on mock:runner:handoff1 ' "$tmp/ho-b.out" &&
	printed "$tmp/ho-b.out" 2; then
	ok "#19411 post-interrupt handoff: A exits 143 tearing down grandchild (pid $ho_gc), queued B cleanly builds T2 (value=2)"
else
	[[ "$ho_gc" =~ ^[0-9]+$ ]] && kill -KILL "$ho_gc" 2>/dev/null || true
	bad "#19411 post-interrupt handoff: a_rc=$ho_a_rc b_rc=$ho_b_rc gc=${ho_gc:-none} B=[$(show "$tmp/ho-b.out")]"
fi

# Disjoint lanes on the SAME runner MUST run concurrently (mutual rendezvous
# barrier: if serialized, both time out and exit 9).
dj_a="$tmp/dj-a-in"
dj_b="$tmp/dj-b-in"
rm -f "$dj_a" "$dj_b"
lane "$script" "$tmp/A" par-a "$tmp/par-a.out" \
	"touch '${dj_a}'; n=0; while [ ! -e '${dj_b}' ] && [ \$n -lt 80 ]; do sleep 0.1; n=\$((n + 1)); done; [ -e '${dj_b}' ] || exit 9; $run_cmd" &
dj_pid_a=$!
lane "$script" "$tmp/B" par-b "$tmp/par-b.out" \
	"touch '${dj_b}'; n=0; while [ ! -e '${dj_a}' ] && [ \$n -lt 80 ]; do sleep 0.1; n=\$((n + 1)); done; [ -e '${dj_a}' ] || exit 9; $run_cmd" &
dj_pid_b=$!
wait "$dj_pid_a" || true
wait "$dj_pid_b" || true
if [[ "$(cat "$tmp/par-a.out.rc")" == 0 && "$(cat "$tmp/par-b.out.rc")" == 0 ]] &&
	printed "$tmp/par-a.out" 1 && printed "$tmp/par-b.out" 2; then
	ok "#19411 disjoint lanes: par-a (value=1) and par-b (value=2) execute concurrently on the same runner"
else
	bad "#19411 disjoint lanes: a_rc=$(cat "$tmp/par-a.out.rc" 2>/dev/null) b_rc=$(cat "$tmp/par-b.out.rc" 2>/dev/null) A=[$(show "$tmp/par-a.out")] B=[$(show "$tmp/par-b.out")]"
fi

# Runner-side /proc orphan guard: even with no workstation lock held (e.g.
# surviving orphan after SIGKILL or another host), lane_py sync refuses while
# an active process has cwd under /work/<lane>, preserving src/ and target/.
orphan_guard() {
	local sc=$1 ln=$2 out=$3 holder_pid="" hold_ready="$tmp/orph-${2}-ready"
	rm -f "$hold_ready"
	lane "$sc" "$tmp/A" "$ln" "$out.prep" "$run_cmd"
	echo keep >"$tmp/work/$ln/target/sentinel-orphan-19411"
	(cd "$tmp/work/$ln/src" && touch "$hold_ready" && exec sleep 60) </dev/null >/dev/null 2>&1 &
	holder_pid=$!
	for _ in $(seq 100); do [[ -e "$hold_ready" ]] && break; sleep 0.05; done
	local rc=0
	(cd "$tmp/B" && PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" CARGO_NET_OFFLINE=true \
		XPF_VMTR_LOCK_DIR="$tmp/locks-other-$ln" \
		bash "$sc" --runner mock:runner --name "$ln" -- "$run_cmd") >"$out" 2>&1 || rc=$?
	echo "$rc" >"$out.rc"
	kill "$holder_pid" 2>/dev/null || true
	wait "$holder_pid" 2>/dev/null || true
	if [[ -f "$tmp/work/$ln/target/sentinel-orphan-19411" ]] &&
		grep -q 'VALUE: u32 = 1;' "$tmp/work/$ln/src/src/main.rs" 2>/dev/null; then
		echo sentinel-present >>"$out"
	else
		echo sentinel-gone >>"$out"
	fi
}
orphan_guard "$script" orph1 "$tmp/orph1.out"
if refused "$tmp/orph1.out" && grep -q 'in use by active process' "$tmp/orph1.out" &&
	grep -qx 'sentinel-present' "$tmp/orph1.out"; then
	ok "#19411 orphan guard: sync refuses when an active process holds /work/<lane>, preserving T1 and target sentinel"
else
	bad "#19411 orphan guard: rc=$(cat "$tmp/orph1.out.rc" 2>/dev/null) $(show "$tmp/orph1.out")"
fi

# Runner-side directory flock guard (lane_py): external holder takes flock on
# /work/<lane> while another host (distinct XPF_VMTR_LOCK_DIR) runs sync;
# lane_py must refuse specifically on the runner-side flock before touching
# src/ or target/.
runner_flock_guard() {
	local sc=$1 ln=$2 out=$3 rf_ready="$tmp/rf-${2}-ready" rf_go="$tmp/rf-${2}-go"
	rm -f "$rf_ready" "$rf_go"
	lane "$sc" "$tmp/A" "$ln" "$out.prep" "$run_cmd"
	echo keep >"$tmp/work/$ln/target/sentinel-rflock-19411"
	python3 -I - "$tmp/work/$ln" "$rf_ready" "$rf_go" <<'PY' &
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
fcntl.flock(fd, fcntl.LOCK_EX)
with open(sys.argv[2], "w") as h:
    h.write("ready\n")
while not os.path.exists(sys.argv[3]):
    time.sleep(0.05)
os.close(fd)
PY
	local rf_pid=$!
	for _ in $(seq 100); do [[ -e "$rf_ready" ]] && break; sleep 0.05; done
	local rc=0
	(cd "$tmp/B" && PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" CARGO_NET_OFFLINE=true \
		XPF_VMTR_LOCK_DIR="$tmp/locks-rf-$ln" \
		bash "$sc" --runner mock:runner --name "$ln" -- "$run_cmd") >"$out" 2>&1 || rc=$?
	echo "$rc" >"$out.rc"
	touch "$rf_go"
	wait "$rf_pid" || true
	if [[ -f "$tmp/work/$ln/target/sentinel-rflock-19411" ]] &&
		grep -q 'VALUE: u32 = 1;' "$tmp/work/$ln/src/src/main.rs" 2>/dev/null; then
		echo sentinel-present >>"$out"
	else
		echo sentinel-gone >>"$out"
	fi
}
runner_flock_guard "$script" rflock1 "$tmp/rflock1.out"
if refused "$tmp/rflock1.out" && grep -q 'is locked by another active run' "$tmp/rflock1.out" &&
	grep -qx 'sentinel-present' "$tmp/rflock1.out"; then
	ok "#19411 runner-side flock: sync refuses when /work/<lane> flock is held, preserving T1 and target sentinel"
else
	bad "#19411 runner-side flock: rc=$(cat "$tmp/rflock1.out.rc" 2>/dev/null) $(show "$tmp/rflock1.out")"
fi

# Process-group teardown (non-root):
# (a) normal exit must kill both a normal grandchild and a SIGTERM-ignoring
#     grandchild (which installs trap "" TERM, atomically publishes its PID,
#     and execs sleep 60 so no stray shell/sleep leaks).
pgrp_normal_exit() {
	local sc=$1 ln=$2 out=$3
	local f1="$tmp/pg-${ln}-1.pid" f2="$tmp/pg-${ln}-2.pid"
	rm -f "$f1" "$f1.tmp" "$f2" "$f2.tmp"
	local pcmd
	pcmd="bash -c 'printf \"%s\n\" \"\$\$\" >\"${f1}.tmp\" && mv \"${f1}.tmp\" \"${f1}\"; exec sleep 60' </dev/null >/dev/null 2>&1 & "
	pcmd+="bash -c 'trap \"\" TERM; printf \"%s\n\" \"\$\$\" >\"${f2}.tmp\" && mv \"${f2}.tmp\" \"${f2}\"; exec sleep 60' </dev/null >/dev/null 2>&1 & "
	pcmd+="n=0; while { [ ! -s '${f1}' ] || [ ! -s '${f2}' ]; } && [ \$n -lt 100 ]; do sleep 0.05; n=\$((n + 1)); done; "
	pcmd+="[ -s '${f1}' ] && [ -s '${f2}' ] || exit 9; exit 0"
	lane "$sc" "$tmp/A" "$ln" "$out" "$pcmd"
	local p1 p2
	p1=$(cat "$f1" 2>/dev/null || true)
	p2=$(cat "$f2" 2>/dev/null || true)
	echo "p1=${p1:-none} p2=${p2:-none}" >>"$out"
	if [[ "$p1" =~ ^[0-9]+$ && "$p2" =~ ^[0-9]+$ ]] &&
		! kill -0 "$p1" 2>/dev/null && ! kill -0 "$p2" 2>/dev/null; then
		echo "pgrp-clean=yes" >>"$out"
	else
		echo "pgrp-clean=no" >>"$out"
		[[ "$p1" =~ ^[0-9]+$ ]] && kill -KILL "$p1" 2>/dev/null || true
		[[ "$p2" =~ ^[0-9]+$ ]] && kill -KILL "$p2" 2>/dev/null || true
	fi
}
pgrp_normal_exit "$script" pg1 "$tmp/pg1.out"
if [[ "$(cat "$tmp/pg1.out.rc")" == 0 ]] && grep -qx 'pgrp-clean=yes' "$tmp/pg1.out"; then
	ok "#19411 pgrp teardown (non-root normal exit): normal and SIGTERM-ignoring grandchildren are killed"
else
	bad "#19411 pgrp teardown (non-root normal exit): rc=$(cat "$tmp/pg1.out.rc" 2>/dev/null) $(tail -n 4 "$tmp/pg1.out" | tr '\n' '|')"
fi

# (b) TERM to vm-test-run.sh mid-command (non-root): exits 143 and kills the
#     entire remote process group including a SIGTERM-ignoring grandchild.
rm -f "$tmp/pg2-gc.pid" "$tmp/pg2-gc.pid.tmp"
(cd "$tmp/A" && exec env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" CARGO_NET_OFFLINE=true \
	bash "$script" --runner mock:runner --name pg2 -- \
	"bash -c 'trap \"\" TERM; printf \"%s\n\" \"\$\$\" >\"$tmp/pg2-gc.pid.tmp\" && mv \"$tmp/pg2-gc.pid.tmp\" \"$tmp/pg2-gc.pid\"; exec sleep 60' </dev/null >/dev/null 2>&1 & sleep 60") \
	>"$tmp/pg2.out" 2>&1 &
pg2_vmtr=$!
for _ in $(seq 100); do [[ -s "$tmp/pg2-gc.pid" ]] && break; sleep 0.05; done
pg2_gc=$(cat "$tmp/pg2-gc.pid" 2>/dev/null || true)
kill -TERM "$pg2_vmtr" 2>/dev/null || true
pg2_rc=0
wait "$pg2_vmtr" || pg2_rc=$?
for _ in $(seq 30); do
	[[ "$pg2_gc" =~ ^[0-9]+$ ]] && ! kill -0 "$pg2_gc" 2>/dev/null && break
	sleep 0.1
done
if [[ "$pg2_rc" == 143 && "$pg2_gc" =~ ^[0-9]+$ ]] && ! kill -0 "$pg2_gc" 2>/dev/null; then
	ok "#19411 pgrp teardown (non-root TERM): exits 143 and kills SIGTERM-ignoring grandchild (pid $pg2_gc)"
else
	[[ "$pg2_gc" =~ ^[0-9]+$ ]] && kill -KILL "$pg2_gc" 2>/dev/null || true
	bad "#19411 pgrp teardown (non-root TERM): rc=$pg2_rc gc=${pg2_gc:-none} $(tail -n 4 "$tmp/pg2.out" | tr '\n' '|')"
fi

# #19411 RED-on-revert mutations:
# 1. no-exclusion: verify EACH sed substitution individually, then prove B
#    runs to completion (rc=0) AND clobbers src/target underneath live A!
sed 's#lane_lock_file="${lane_lock_dir}/lane-${safe_runner:0:40}-${name:0:60}-${lane_lock_key}.lock"#lane_lock_file="${lane_lock_dir}/lane-nolock.$$.lock"#' \
	"$script" >"$tmp/no-excl-1.sh"
sed 's#fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)#pass#' \
	"$tmp/no-excl-1.sh" >"$tmp/no-excl-2.sh"
sed 's#^    return hits$#    return []#' \
	"$tmp/no-excl-2.sh" >"$tmp/no-exclusion.sh"
if cmp -s "$script" "$tmp/no-excl-1.sh" || cmp -s "$tmp/no-excl-1.sh" "$tmp/no-excl-2.sh" || cmp -s "$tmp/no-excl-2.sh" "$tmp/no-exclusion.sh"; then
	bad "mutation no-exclusion: one or more anchors were not found"
else
	overlap_same_lane "$tmp/no-exclusion.sh" m-ov1 "$tmp/m-ov1"
	if [[ "$(cat "$tmp/m-ov1.b.rc" 2>/dev/null)" == 0 ]] &&
		{ grep -qx 'mid-intact=no' "$tmp/m-ov1.mid" || grep -qx 'a-intact=no' "$tmp/m-ov1.a" || printed "$tmp/m-ov1.a" 2; }; then
		ok "mutation no-exclusion: overlap cell caught the defect (b_rc=0, mid=$(cat "$tmp/m-ov1.mid"), A=$(grep -E '^(a-intact|value)=' "$tmp/m-ov1.a" | tr '\n' ' '))"
	else
		bad "mutation no-exclusion: overlap cell did not catch unexcluded overlap (b_rc=$(cat "$tmp/m-ov1.b.rc" 2>/dev/null), mid=$(cat "$tmp/m-ov1.mid" 2>/dev/null))"
	fi
fi

# 2. no-runner-flock: disable lane_py flock -> runner_flock_guard no longer
#    refuses with "is locked by another active run".
mutate no-runner-flock 's#fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)#pass#' runner_flock_guard m-rf '! grep -q "is locked by another active run" "$tmp/no-runner-flock.out"'

# 3. no-proc-guard: disable active_users in lane_py -> orphan_guard loses sentinel.
mutate no-proc-guard 's/^    return hits$/    return []/' orphan_guard m-orph 'grep -qx sentinel-gone "$tmp/no-proc-guard.out"'

# 4. no-pgrp-teardown: disable teardown in pgrp_run_py -> grandchild survives.
mutate no-pgrp-teardown 's/^    if pgid <= 0:$/    return\n&/' pgrp_normal_exit m-pg 'grep -qx pgrp-clean=no "$tmp/no-pgrp-teardown.out"'

# 5. no-sigkill-escalation: disable SIGKILL escalation in pgrp_run_py ->
#    SIGTERM-ignoring grandchild survives normal exit.
mutate no-sigkill-escalation 's/os.killpg(pgid, signal.SIGKILL)/pass/' pgrp_normal_exit m-sk 'grep -qx pgrp-clean=no "$tmp/no-sigkill-escalation.out"'

echo "vm-test-run sync selftest: ${pass} passed, ${fail} failed, ${skip} skipped"
[[ "$fail" -eq 0 ]]
