#!/bin/bash
# scripts/runner-lane-sweep-selftest.sh -- the whole-lane idle sweep
# (scripts/runner-lane-sweep.sh) on a fake /work. Hermetic: a scratch lane
# root, real kernel mtime+ctime aging, real processes of this test standing in
# for lane users (cwd, fd, exe), plus safety cells and fail-on-revert mutants.
#
# Lanes (idle ones are created before a >= 2 s real-clock wait, then swept with
# --idle-s 1 so real kernel mtime AND ctime are both older than the cutoff):
#   active     created after the wait                   -> kept
#   idle       untouched since before the wait          -> removed
#   deepnew    one deep file written after the wait     -> kept (newest file)
#   ctimelane  one deep file chmod'd after the wait     -> kept (ctime active)
#   cwdlane    old, a process with its cwd inside       -> kept, logged (cwd)
#   fdlane     old, a process holding an open fd inside -> kept, logged (fd)
#   exelane    old, a process executing a binary inside -> kept, logged (exe)
#   link       old symlink to an idle dir outside       -> skipped; target intact
#   .xpf-sweep.busy.<live_pid>   leftover owned by live pid -> skipped
#   .xpf-sweep.stale.999999      leftover owned by dead pid -> removed
#
# Safety cells (#19196 review folds):
#   - non-root without --allow-unprivileged refused (exit 2), idle kept;
#   - --lane "" and missing option value refused (exit 2), idle kept;
#   - --root / refused (exit 2);
#   - --idle-s 08 (leading zero) accepted as decimal 8 (not octal error);
#   - unreadable/malformed --mountinfo fails closed, idle kept;
#   - octal-escaped mount path (\040) in --mountinfo detected, idle kept;
#   - EACCES reading own-UID /proc/<pid>/fd fails closed, idle kept;
#   - --lane <name> --idle-s 0 removes a free lane, keeps a used one.
#
# Nine mutants: no-cwd-check, no-fd-check, no-exe-or-map-check, no-idle-check,
# no-ctime-check, top-level-only, follows-symlinks, mountinfo-fail-open,
# empty-lane-falls-through.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
subject="$here/runner-lane-sweep.sh"
mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" &&
	tmp=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/runner-lane-sweep-selftest.XXXXXX") || exit 2
pids=()
chmod_restore=()
cleanup() {
	local p
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	for p in "${chmod_restore[@]}"; do chmod 0700 "$p" 2>/dev/null || true; done
	rm -rf "$tmp"
}
trap cleanup EXIT

sleep_bin=$(command -v sleep) || { echo "FAIL: sleep binary not found" >&2; exit 2; }
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }

lane() { mkdir -p "$1/src/pkg" "$1/target" && echo x >"$1/src/pkg/f" && echo y >"$1/target/obj"; }

# wait_age <epoch>: wait until wall-clock seconds advance by at least 2 so real
# kernel mtime AND ctime are strictly older than `now - 1` under --idle-s 1.
wait_age() {
	local target=$(( $1 + 2 ))
	while [[ "$(date +%s)" -lt "$target" ]]; do
		sleep 0.2
	done
}

# build <root>: the fixture lanes, aged via real kernel mtime+ctime, with live
# cwd/fd/exe users started fresh.
live_aside_pid=""
build() {
	local r=$1 p t0
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	pids=()
	mkdir -p "$r" "$tmp/outside"
	lane "$r/idle"
	lane "$r/deepnew"
	lane "$r/ctimelane"
	lane "$r/cwdlane"
	lane "$r/fdlane"
	lane "$r/exelane"
	cp "$sleep_bin" "$r/exelane/my-sleep" && chmod 0755 "$r/exelane/my-sleep"
	lane "$tmp/outside/idletarget"
	ln -sfn "$tmp/outside/idletarget" "$r/link"
	# Stale leftover owned by a guaranteed-dead PID vs one owned by a live PID.
	lane "$r/.xpf-sweep.stale.999999"
	(cd / && exec "$sleep_bin" 300) </dev/null >/dev/null 2>&1 &
	live_aside_pid=$!
	pids+=("$live_aside_pid")
	lane "$r/.xpf-sweep.busy.${live_aside_pid}"

	t0=$(date +%s)
	wait_age "$t0"

	# Active lanes modified AFTER the wait.
	lane "$r/active"
	echo new >"$r/deepnew/src/pkg/f"
	# chmod updates ctime ONLY (mtime stays pre-wait).
	chmod 0640 "$r/ctimelane/src/pkg/f"

	# Users' stdio goes to /dev/null: an inherited pipe would hold command
	# substitutions open until they exit.
	(cd "$r/cwdlane/src" && exec "$sleep_bin" 300) </dev/null >/dev/null 2>&1 &
	pids+=($!)
	(cd / && exec 3<"$r/fdlane/src/pkg/f" && exec "$sleep_bin" 300) </dev/null >/dev/null 2>&1 &
	pids+=($!)
	(cd / && exec "$r/exelane/my-sleep" 300) </dev/null >/dev/null 2>&1 &
	pids+=($!)
	sleep 0.3
}

# verdict <root>: one line naming every lane's fate, for comparison.
verdict() {
	local r=$1 l out=""
	for l in active idle deepnew ctimelane cwdlane fdlane exelane link; do
		if [[ -e "$r/$l" || -L "$r/$l" ]]; then out+="$l=kept "; else out+="$l=gone "; fi
	done
	[[ -d "$r/.xpf-sweep.busy.${live_aside_pid}" ]] && out+="busy=kept " || out+="busy=gone "
	[[ ! -e "$r/.xpf-sweep.stale.999999" ]] && out+="stale=gone " || out+="stale=kept "
	[[ -f "$tmp/outside/idletarget/src/pkg/f" ]] && out+="target=intact" || out+="target=damaged"
	echo "$out"
}
want="active=kept idle=gone deepnew=kept ctimelane=kept cwdlane=kept fdlane=kept exelane=kept link=kept busy=kept stale=gone target=intact"

# sweep <subject> <tag> [extra args...]: build a fresh root and sweep it.
sweep() {
	local s=$1 tag=$2
	shift 2
	build "$tmp/$tag"
	bash "$s" --root "$tmp/$tag" --idle-s 1 --allow-unprivileged \
		--lock "$tmp/$tag.lock" --log "$tmp/$tag.log" "$@" >"$tmp/$tag.out" 2>&1
	got=$(verdict "$tmp/$tag")
}

sweep "$subject" base
if [[ "$got" == "$want" ]]; then
	ok "the sweep removes only idle and dead-aside lanes: $got"
else
	bad "the sweep: got [$got], want [$want]: $(tr '\n' '|' <"$tmp/base.out")"
fi
if grep -q 'removed idle ' "$tmp/base.log" &&
	grep -q 'kept cwdlane: .*(cwd)' "$tmp/base.log" &&
	grep -q 'kept fdlane: .*(fd)' "$tmp/base.log" &&
	grep -q 'kept exelane: .*(exe)' "$tmp/base.log" &&
	grep -q 'skipped link: not a plain directory' "$tmp/base.log" &&
	grep -q "skipped \.xpf-sweep\.busy\.${live_aside_pid}: owning sweep pid" "$tmp/base.log"; then
	ok "the log names the removal, cwd/fd/exe users, skipped symlink, and live aside"
else
	bad "the log: $(tr '\n' '|' <"$tmp/base.log")"
fi
if ! compgen -G "$tmp/base/.xpf-sweep.idle.*" >/dev/null && ! compgen -G "$tmp/base/.xpf-sweep.stale.*" >/dev/null; then
	ok "no swept lane is left renamed aside"
else
	bad "a swept .xpf-sweep.* directory was left behind"
fi

# Single-lane mode (vm-test-run.sh --cleanup-on-success).
build "$tmp/one"
bash "$subject" --root "$tmp/one" --lane active --idle-s 0 --allow-unprivileged --lock "$tmp/one.lock" --log "$tmp/one.log" >/dev/null 2>&1
bash "$subject" --root "$tmp/one" --lane cwdlane --idle-s 0 --allow-unprivileged --lock "$tmp/one.lock" --log "$tmp/one.log" >/dev/null 2>&1
if [[ ! -e "$tmp/one/active" && -d "$tmp/one/cwdlane" && -d "$tmp/one/idle" ]]; then
	ok "--lane --idle-s 0 removes a user-free lane at once, keeps a lane in use, touches no other lane"
else
	bad "--lane mode: $(verdict "$tmp/one")"
fi

# ── Safety cells (#19196 review folds) ─────────────────────────────────────
# 1. Unprivileged refusal without --allow-unprivileged (when non-root).
mkdir -p "$tmp/priv"
lane "$tmp/priv/idle"
t0=$(date +%s); wait_age "$t0"
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
	rc=0
	bash "$subject" --root "$tmp/priv" --idle-s 1 --lock "$tmp/priv.lock" --log "$tmp/priv.log" >"$tmp/priv.out" 2>&1 || rc=$?
	if [[ "$rc" -eq 2 && -d "$tmp/priv/idle" ]] && grep -q 'refusing to run unprivileged' "$tmp/priv.out"; then
		ok "unprivileged invocation without --allow-unprivileged fails closed (rc 2, idle kept)"
	else
		bad "unprivileged invocation: rc=$rc idle=$([[ -d "$tmp/priv/idle" ]] && echo kept || echo gone): $(cat "$tmp/priv.out")"
	fi
else
	ok "unprivileged refusal cell skipped as root (EUID=0)"
fi

# 2. --lane "" and missing option value refuse (exit 2) and never wipe all lanes.
rc=0
bash "$subject" --root "$tmp/priv" --lane "" --idle-s 1 --allow-unprivileged --lock "$tmp/priv.lock" --log "$tmp/priv.log" >"$tmp/empty-lane.out" 2>&1 || rc=$?
if [[ "$rc" -eq 2 && -d "$tmp/priv/idle" ]]; then
	ok "--lane '' is refused (rc 2) and never falls through to wiping all lanes"
else
	bad "--lane '': rc=$rc idle=$([[ -d "$tmp/priv/idle" ]] && echo kept || echo gone): $(cat "$tmp/empty-lane.out")"
fi
rc=0
bash "$subject" --root "$tmp/priv" --idle-s 1 --allow-unprivileged --lane >"$tmp/missing-val.out" 2>&1 || rc=$?
if [[ "$rc" -eq 2 && -d "$tmp/priv/idle" ]]; then
	ok "missing value for --lane is refused (rc 2) and keeps idle"
else
	bad "missing value for --lane: rc=$rc: $(cat "$tmp/missing-val.out")"
fi

# 3. --root / refused (exit 2).
rc=0
bash "$subject" --root / --idle-s 1 --allow-unprivileged --dry-run --lock "$tmp/root-slash.lock" --log "$tmp/root-slash.log" >"$tmp/root-slash.out" 2>&1 || rc=$?
if [[ "$rc" -eq 2 ]] && grep -q 'refusing unsafe lane root' "$tmp/root-slash.out"; then
	ok "--root / is refused (rc 2)"
else
	bad "--root /: rc=$rc: $(cat "$tmp/root-slash.out")"
fi

# 4. Leading-zero --idle-s 08 parsed as decimal 8 (not octal error); --idle-s 01 sweeps idle.
rc=0
bash "$subject" --root "$tmp/priv" --idle-s 08 --allow-unprivileged --lock "$tmp/priv.lock" --log "$tmp/octal8.log" >"$tmp/octal8.out" 2>&1 || rc=$?
if [[ "$rc" -eq 0 && -d "$tmp/priv/idle" ]]; then
	ok "--idle-s 08 parses as decimal 8 without octal error and keeps <8s-old lane"
else
	bad "--idle-s 08: rc=$rc idle=$([[ -d "$tmp/priv/idle" ]] && echo kept || echo gone): $(cat "$tmp/octal8.out")"
fi

# 5. Unreadable and malformed --mountinfo fail closed (keep idle).
rc=0
bash "$subject" --root "$tmp/priv" --idle-s 1 --allow-unprivileged --mountinfo "$tmp/no-such-mountinfo" --lock "$tmp/priv.lock" --log "$tmp/mi-missing.log" >"$tmp/mi-missing.out" 2>&1 || rc=$?
if [[ "$rc" -eq 0 && -d "$tmp/priv/idle" ]] && grep -q 'mountinfo probe failed' "$tmp/mi-missing.log"; then
	ok "unreadable mountinfo fails closed and keeps idle"
else
	bad "unreadable mountinfo: rc=$rc idle=$([[ -d "$tmp/priv/idle" ]] && echo kept || echo gone): $(cat "$tmp/mi-missing.out")"
fi
printf 'garbage line without separator\n' >"$tmp/bad-mountinfo"
rc=0
bash "$subject" --root "$tmp/priv" --idle-s 1 --allow-unprivileged --mountinfo "$tmp/bad-mountinfo" --lock "$tmp/priv.lock" --log "$tmp/mi-bad.log" >"$tmp/mi-bad.out" 2>&1 || rc=$?
if [[ "$rc" -eq 0 && -d "$tmp/priv/idle" ]] && grep -q 'mountinfo probe failed' "$tmp/mi-bad.log"; then
	ok "malformed mountinfo fails closed and keeps idle"
else
	bad "malformed mountinfo: rc=$rc idle=$([[ -d "$tmp/priv/idle" ]] && echo kept || echo gone): $(cat "$tmp/mi-bad.out")"
fi

# 6. Octal-escaped bind mount path (\040) in --mountinfo skips idle.
priv_real=$(realpath -e -- "$tmp/priv")
printf '101 100 8:1 / %s/idle/sub\\040dir rw - ext4 /dev/sda1 rw\n' "$priv_real" >"$tmp/bind-mountinfo"
rc=0
bash "$subject" --root "$tmp/priv" --idle-s 1 --allow-unprivileged --mountinfo "$tmp/bind-mountinfo" --lock "$tmp/priv.lock" --log "$tmp/mi-bind.log" >"$tmp/mi-bind.out" 2>&1 || rc=$?
if [[ "$rc" -eq 0 && -d "$tmp/priv/idle" ]] && grep -q 'skipped idle: a mount point is at or under it' "$tmp/mi-bind.log"; then
	ok "octal-escaped bind mount in mountinfo skips and keeps idle"
else
	bad "octal-escaped bind mount: rc=$rc idle=$([[ -d "$tmp/priv/idle" ]] && echo kept || echo gone): $(cat "$tmp/mi-bind.out")"
fi

# 7. EACCES reading own-UID /proc/<pid>/fd fails closed and keeps idle.
mkdir -p "$tmp/fakeproc/424242/fd"
ln -sfn / "$tmp/fakeproc/424242/cwd"
ln -sfn / "$tmp/fakeproc/424242/root"
ln -sfn "$sleep_bin" "$tmp/fakeproc/424242/exe"
chmod 0000 "$tmp/fakeproc/424242/fd"
chmod_restore+=("$tmp/fakeproc/424242/fd")
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
	rc=0
	bash "$subject" --root "$tmp/priv" --idle-s 1 --allow-unprivileged --proc-root "$tmp/fakeproc" --lock "$tmp/priv.lock" --log "$tmp/eacces.log" >"$tmp/eacces.out" 2>&1 || rc=$?
	if [[ "$rc" -eq 0 && -d "$tmp/priv/idle" ]] && grep -q '/proc user scan failed' "$tmp/eacces.log"; then
		ok "EACCES on same-UID /proc/<pid>/fd fails closed and keeps idle"
	else
		bad "EACCES /proc cell: rc=$rc idle=$([[ -d "$tmp/priv/idle" ]] && echo kept || echo gone): $(cat "$tmp/eacces.out")"
	fi
else
	ok "EACCES /proc cell skipped as root (UID 0 bypasses 0000)"
fi
chmod 0700 "$tmp/fakeproc/424242/fd"

# Control: with clean defaults on $tmp/priv and --idle-s 01, idle IS removed.
bash "$subject" --root "$tmp/priv" --idle-s 01 --allow-unprivileged --lock "$tmp/priv.lock" --log "$tmp/priv-clean.log" >/dev/null 2>&1
if [[ ! -e "$tmp/priv/idle" ]]; then
	ok "control: clean --idle-s 01 removes the aged idle lane"
else
	bad "control: clean --idle-s 01 left idle behind"
fi

# ── Mutants: each must flip its cell ───────────────────────────────────────
mutant() {
	local name=$1 expr=$2 expect=$3 m="$tmp/m-$1.sh" got
	sed "$expr" "$subject" >"$m"
	if cmp -s "$subject" "$m"; then
		bad "mutation $name: the anchor was not found"
		return
	fi
	sweep "$m" "m-$name"
	if [[ "$got" == *"$expect"* ]]; then
		ok "mutation $name: the cell fails ($expect)"
	else
		bad "mutation $name: the verdict did not move: $got"
	fi
}
mutant no-cwd-check 's/if under(os\.readlink(os\.path\.join(pdir, "cwd"))):$/if False:/' "cwdlane=gone"
mutant no-fd-check 's/if under(os\.readlink(os\.path\.join(fd_dir, fd))):$/if False:/' "fdlane=gone"
mutant no-exe-or-map-check 's/if under(os\.readlink(os\.path\.join(\(pdir, "exe"\|mf_dir, mf\)))):$/if False:/' "exelane=gone"
mutant no-idle-check 's/^\t\[\[ "\$idle_s" -gt 0 \]\] || return 1$/\treturn 1/' "active=gone"
mutant no-ctime-check 's/-o -newerct "@\$cutoff"/-o -false/g' "ctimelane=gone"
mutant top-level-only 's/find "\$1" \(.*\)-xdev/find "$1" \1-maxdepth 1 -xdev/' "deepnew=gone"
mutant follows-symlinks 's/\[\[ -L "\$\(dir\|aside\)" || ! -d/[[ ! -d/g' "link=gone"

# Mutant: mountinfo fail-open deletes idle when mountinfo is unreadable.
m_mi="$tmp/m-mountinfo-fail-open.sh"
sed '/^has_mount()/,/^PY$/ s/sys\.exit(2)/sys.exit(1)/' "$subject" >"$m_mi"
if cmp -s "$subject" "$m_mi"; then
	bad "mutation mountinfo-fail-open: anchor not found"
else
	mkdir -p "$tmp/mi-mut" && lane "$tmp/mi-mut/idle"
	t0=$(date +%s); wait_age "$t0"
	bash "$m_mi" --root "$tmp/mi-mut" --idle-s 1 --allow-unprivileged --mountinfo "$tmp/no-such-mountinfo" --lock "$tmp/mi-mut.lock" --log "$tmp/mi-mut.log" >/dev/null 2>&1 || true
	if [[ ! -e "$tmp/mi-mut/idle" ]]; then
		ok "mutation mountinfo-fail-open: unreadable mountinfo fails open and deletes idle"
	else
		bad "mutation mountinfo-fail-open: idle still survived"
	fi
fi

# Mutant: empty --lane "" falls through and deletes idle.
m_el="$tmp/m-empty-lane.sh"
sed 's/if \[\[ "\$lane_given" -eq 1 \]\]; then/if [[ -n "$only" ]]; then/g' "$subject" >"$m_el"
if cmp -s "$subject" "$m_el"; then
	bad "mutation empty-lane-falls-through: anchor not found"
else
	mkdir -p "$tmp/el-mut" && lane "$tmp/el-mut/idle"
	t0=$(date +%s); wait_age "$t0"
	bash "$m_el" --root "$tmp/el-mut" --lane "" --idle-s 1 --allow-unprivileged --lock "$tmp/el-mut.lock" --log "$tmp/el-mut.log" >/dev/null 2>&1 || true
	if [[ ! -e "$tmp/el-mut/idle" ]]; then
		ok "mutation empty-lane-falls-through: --lane '' falls through and deletes idle"
	else
		bad "mutation empty-lane-falls-through: idle still survived"
	fi
fi

# #20400: --wtgt-root sweeps idle per-lane /wtgt/<8hex> dirs and stale flat
# files while preserving active, in-use, and live-lane-paired /wtgt entries.
live_lane_id=$(printf '%s' "live-work-lane" | sha256sum | cut -c1-8)
mkdir -p "$tmp/wtgt-work/live-work-lane" "$tmp/wtgt-dir/deadbeef" "$tmp/wtgt-dir/cafebabe" \
	"$tmp/wtgt-dir/busy1234" "$tmp/wtgt-dir/$live_lane_id"
echo "leaked" >"$tmp/wtgt-dir/deadbeef/go-build-leak"
echo "busy" >"$tmp/wtgt-dir/busy1234/open.tmp"
echo "paired" >"$tmp/wtgt-dir/$live_lane_id/old.tmp"
echo "flat" >"$tmp/wtgt-dir/go-test-watch-state.stale"
t0=$(date +%s); wait_age "$t0"
# Touch ONLY the /work lane (not its /wtgt dir) to prove live-lane pairing protects old /wtgt/<id>.
echo "active" >"$tmp/wtgt-work/live-work-lane/marker"
echo "fresh" >"$tmp/wtgt-dir/cafebabe/active.tmp"
(cd / && exec 3<"$tmp/wtgt-dir/busy1234/open.tmp" && exec "$sleep_bin" 300) </dev/null >/dev/null 2>&1 &
wtgt_busy_pid=$!
pids+=("$wtgt_busy_pid")
sleep 0.2
bash "$subject" --root "$tmp/wtgt-work" --wtgt-root "$tmp/wtgt-dir" --idle-s 1 --allow-unprivileged \
	--lock "$tmp/wtgt-sweep.lock" --log "$tmp/wtgt-sweep.log" >/dev/null 2>&1
if [[ ! -e "$tmp/wtgt-dir/deadbeef" && ! -e "$tmp/wtgt-dir/go-test-watch-state.stale" && -d "$tmp/wtgt-dir/cafebabe" && -d "$tmp/wtgt-dir/busy1234" && -d "$tmp/wtgt-dir/$live_lane_id" ]]; then
	ok "#20400: --wtgt-root sweeps idle subdir + stale flat file while keeping active, in-use, and live-lane-paired dirs"
else
	bad "#20400: --wtgt-root unexpected state: deadbeef=$(test -e "$tmp/wtgt-dir/deadbeef" && echo kept || echo gone) flat=$(test -e "$tmp/wtgt-dir/go-test-watch-state.stale" && echo kept || echo gone) cafebabe=$(test -e "$tmp/wtgt-dir/cafebabe" && echo kept || echo gone) busy=$(test -e "$tmp/wtgt-dir/busy1234" && echo kept || echo gone) paired=$(test -e "$tmp/wtgt-dir/$live_lane_id" && echo kept || echo gone)"
fi
kill "$wtgt_busy_pid" 2>/dev/null || true
wait "$wtgt_busy_pid" 2>/dev/null || true

# #20400: safe single-lane flag combinations:
# (a) --lane with non-empty --wtgt-root without --wtgt-lane is refused (rc 2) and touches nothing.
# (b) --wtgt-lane without --lane sweeps ONLY that wtgt dir and leaves idle /work lanes untouched.
mkdir -p "$tmp/wtgt-flags-work/idle-lane" "$tmp/wtgt-flags-wtgt/onlythis" "$tmp/wtgt-flags-wtgt/keepother"
t0=$(date +%s); wait_age "$t0"
fl_rc=0
bash "$subject" --root "$tmp/wtgt-flags-work" --lane idle-lane --wtgt-root "$tmp/wtgt-flags-wtgt" \
	--idle-s 0 --allow-unprivileged --lock "$tmp/wtgt-flags.lock" --log "$tmp/wtgt-flags.log" >/dev/null 2>&1 || fl_rc=$?
if [[ "$fl_rc" == 2 && -d "$tmp/wtgt-flags-work/idle-lane" && -d "$tmp/wtgt-flags-wtgt/onlythis" ]]; then
	ok "#20400: --lane with --wtgt-root without --wtgt-lane is refused (rc 2) and leaves all dirs intact"
else
	bad "#20400: --lane + --wtgt-root without --wtgt-lane expected rc=2 and intact dirs, got rc=$fl_rc"
fi
bash "$subject" --root "$tmp/wtgt-flags-work" --wtgt-root "$tmp/wtgt-flags-wtgt" --wtgt-lane onlythis \
	--idle-s 0 --allow-unprivileged --lock "$tmp/wtgt-flags.lock" --log "$tmp/wtgt-flags.log" >/dev/null 2>&1
if [[ ! -e "$tmp/wtgt-flags-wtgt/onlythis" && -d "$tmp/wtgt-flags-wtgt/keepother" && -d "$tmp/wtgt-flags-work/idle-lane" ]]; then
	ok "#20400: --wtgt-lane without --lane sweeps only that wtgt dir without walking /work"
else
	bad "#20400: --wtgt-lane-only sweep left unexpected state"
fi

echo "runner-lane-sweep selftest: ${pass} passed, ${fail} failed"
[[ "$fail" -eq 0 ]]
