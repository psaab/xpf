#!/usr/bin/env bash
# scripts/vm-test-run-selftest.sh -- #19139: scripts/vm-test-run.sh hands a
# command's stdout and stderr back in WRITE order.
#
# `incus exec` carries the two as separate streams and the workstation merges
# them in arrival order, so cargo's stderr (`Running <target>`, `error: test
# failed ...`) landed in the middle of libtest's stdout result lines. Hermetic:
# a mock `incus` on PATH stands in for the runner. Its transport is the
# worst case of that defect -- the command's stdout is delivered only after the
# command exits, its stderr immediately -- so whatever order survives was
# fixed on the runner side, not by lucky timing.
#
# Every comparison is `cmp` against a fixture file holding the exact expected
# bytes, final newline included. For BOTH legs (runner user, --root):
#   - control: with --separate-stderr the mock really reorders (the stderr line
#     arrives before the stdout written ahead of it). Without this the order
#     cell could pass against a transport that never reorders.
#   - order: by default stdout is the write order, byte for byte, and nothing
#     arrives on stderr.
#   - --separate-stderr: stdout holds exactly the stdout bytes, stderr exactly
#     the stderr bytes.
#   - exit status: the command's status (3) is the script's, in both modes.
# Mutations, each also required to keep status 3 (so the assertion, not a
# crash, is what fails):
#   - `exec 2>&1` removed: the order cell fails on both legs;
#   - the root leg merging unconditionally (ignoring --separate-stderr): the
#     root separation cell fails;
#   - the user leg merging unconditionally: the user separation cell fails.
#
# #19142, disclosure (the script's own `vm-test-run:` lines are set aside
# before every byte comparison above):
#   - every run ends with exactly one paused-for line, 0s when nothing paused
#     it; every root run prints vm-proof=present, and no user run prints one;
#   - a stall (the mock stops the command's whole process group for 5 s, the
#     guest clock running on) reports paused-for >= 4 and the VOID line;
#   - unseen time (the mock delays the start by 6 s, which the runner never
#     sees: it stands in for a guest clock that stops, and is equally the
#     pre-command-delay false positive docs/testing.md names) reports
#     paused-for >= 3 and the VOID line; a quiet run of the same shape reports
#     0 and no VOID line;
#   - --root with vm-proof absent (or unknown) is refused and the command does
#     not run; --allow-unproven-root runs it with vm-proof=absent disclosed;
#   - the proof predicate itself, run under `unshare -Ur` so a test file is
#     root-owned: present only for a mode-444 root file holding the current
#     boot ID; a stale boot ID, mode 644, a symlink or no file is absent, and
#     so is a file outside the user namespace (not root-owned). SKIP without
#     unshare -Ur.
#   Mutations: the heartbeat term dropped, the wall term dropped (each KILLED
#   only when the run completes normally and its report is well formed, shows
#   the signal measured, and still reads below the threshold), the refusal
#   dropped (the command runs), the boot-ID comparison dropped (a stale proof
#   reads present). None of this pauses a real VM.
#
# #19162, runner state (the mock maps the runner's /var/lib/xpf into the
# sandbox): a --root run with an empty directory runs and prints no #19162
# line; with an entry it is refused (status 2, the entry named) and the
# command never runs; --allow-xpf-state runs it with the entry listed; a
# runner-user run warns and runs; after a --root command the entries it ADDED
# are named (only those: a pre-existing entry is not), and the command's
# status survives. Mutations: the refusal dropped (the command runs), the
# after-run report dropped, and the before/after comparison inverted (names
# the old entry, not the new one).
# Folds (Codex on b7e and b7f): a FAILED probe is not a clean directory (a
# --root run is refused, --allow-xpf-state discloses it, a failed after-probe
# is disclosed with the status kept, a runner-user leg warns); two
# overlapping --root lanes are serialized by the runner-side lock their lane
# scripts run under (B waits and names the holder, then is refused over A's
# write, and A's report names only A's entry); a TERM during the command
# exits 143 and still names the write; a TERM during the handback is ignored
# until it ends; a nested --root run is refused. Mutations: a per-run lock,
# the interrupt report dropped, an interruptible handback, no nested check.
#
# #19080, --with-git (the mock keeps the sync's tar stream; a fixture repo has
# a branch two commits off master's c2, and origin/master moved on to c5):
#   - refused, before any sync and without running the command, under
#     XPF_MUTATION_LANE=1, with --mutation, and with --no-sync;
#   - the synced .git is shallow, HEAD is the branch tip, origin/master is the
#     merge-base c2, c1 is absent, and the index lists the tracked files; the
#     worktree files (an untracked one included) sync beside it;
#   - a plain sync carries no .git; a --mutation lane exports
#     XPF_MUTATION_LANE=1 to its command.
#   Mutations: the mutation-lane refusal dropped, XPF_MUTATION_LANE ignored,
#   no index, full history instead of the merge-base cut, the export dropped.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
script="$here/vm-test-run.sh"
mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}"
tmp=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/vm-test-run-selftest.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }

mkdir -p "$tmp/bin" "$tmp/locks" "$tmp/work/lane/src" "$tmp/work/lane/tmp" "$tmp/work/lane/target" \
	"$tmp/work/lane-b/src" "$tmp/work/lane-b/tmp" "$tmp/work/lane-b/target"
export XPF_VMTR_LOCK_DIR="$tmp/locks"
# vm-test-run.sh insists on running inside a git worktree; a runner's synced
# tree has no .git, so give it a scratch one.
git init -q "$tmp/repo"
cat >"$tmp/bin/incus" <<'MOCK'
#!/usr/bin/env bash
# Mock incus (#19139 selftest). `info` reports RUNNING; the runner probes
# succeed; the lane command runs locally with /work/ rewritten into the
# sandbox. Transport: stdout is held until the command exits, stderr passes
# straight through.
case "${1:-}" in
info) echo "Status: RUNNING"; exit 0 ;;
exec) shift 2; [[ "${1:-}" == -- ]] && shift ;;
*) exit 90 ;;
esac
case "${1:-}" in
test)
	# #19080: a captured sync has no go.mod, so skip the module check.
	[[ -n "${MOCK_SYNC_CAPTURE:-}" && "${3:-}" == */go.mod ]] && exit 1
	exit 0 ;;
python3)
	# #19080: the sync. MOCK_SYNC_CAPTURE keeps the tar stream it was given.
	[[ -n "${MOCK_SYNC_CAPTURE:-}" ]] || exit 94
	cat >"$MOCK_SYNC_CAPTURE"
	exit 0 ;;
find)
	# The root handback. #19162: MOCK_FIND_DELAY_S stretches it, with
	# markers, so a cell can signal the script in the middle of it.
	touch "$MOCK_ROOT/handback-start"
	[[ -n "${MOCK_FIND_DELAY_S:-}" ]] && sleep "$MOCK_FIND_DELAY_S"
	touch "$MOCK_ROOT/handback-done"
	exit 0 ;;
cat)
	c=${2//\/work\//$MOCK_ROOT/work/}
	exec cat "${c//\/run\//$MOCK_ROOT/run/}" ;;
systemd-detect-virt) echo kvm; exit 0 ;;
su)
	[[ "${2:-}" == - && "${3:-}" == runner ]] || exit 91
	case "${4:-}" in
	--session-command) su_new_session=0; body=$5 ;;
	-c) su_new_session=1; body=$5 ;;
	*) exit 91 ;;
	esac ;;
bash)
	if [[ "${2:-}" == -s ]]; then
		# --cleanup-on-success: the lane sweep, fed on stdin, with /work and
		# its log mapped into the sandbox. Real incus exec runs as root; this
		# local mock runs unprivileged, so pass --allow-unprivileged + sandbox lock.
		shift 2
		args=()
		for a in "$@"; do
			a=${a//\/work/$MOCK_ROOT/work}
			args+=("${a//\/var\/log\//$MOCK_ROOT/}")
		done
		wtgt_opt=()
		if [[ -n "${MOCK_WTGT:-}" && -d "${MOCK_WTGT}" ]]; then
			wtgt_opt=(--wtgt-root "$MOCK_WTGT")
		else
			wtgt_opt=(--wtgt-root "")
		fi
		exec bash -s "${args[@]}" "${wtgt_opt[@]}" --allow-unprivileged --lock "$MOCK_ROOT/sweep.lock"
	fi
	if [[ "${2:-}" == -c ]]; then
		# #19142: the VM-proof probe answers MOCK_VM_PROOF (default present);
		# any other one-shot command (the clock read) runs as it is.
		# #19162: MOCK_XPF_PROBE_FAIL=<n> fails the n-th state probe as an
		# exec error would (a later exec still works).
		if [[ "${3:-}" == *"xpf-state (#19162)"* && -n "${MOCK_XPF_PROBE_FAIL:-}" ]]; then
			n=$(($(cat "$MOCK_ROOT/probe-count" 2>/dev/null || echo 0) + 1))
			echo "$n" >"$MOCK_ROOT/probe-count"
			if [[ "$n" == "$MOCK_XPF_PROBE_FAIL" ]]; then
				echo "Error: mock probe failure" >&2
				exit 1
			fi
		fi
		if [[ "${3:-}" == *"vm-proof (#19142)"* ]]; then
			echo "${MOCK_VM_PROOF:-present}"
			exit 0
		fi
		# #19162: the runner's /var/lib/xpf and root-lane lock live in the
		# sandbox too, including inside the uploaded root-lane script (it
		# carries the command).
		one=${3//\/work\//$MOCK_ROOT/work/}
		one=${one//\/var\/lib\/xpf/$MOCK_ROOT/varlibxpf}
		one=${one//\/run\/xpf-root-lane/$MOCK_ROOT/run/xpf-root-lane}
		if [[ "$one" == *".vmtr-root-lane."* ]]; then
			sed -e "s#/work/#$MOCK_ROOT/work/#g" -e "s#/var/lib/xpf#$MOCK_ROOT/varlibxpf#g" \
				-e "s#/run/xpf-root-lane#$MOCK_ROOT/run/xpf-root-lane#g" | bash -c "$one"
			exit $?
		fi
		exec bash -c "$one"
	fi
	[[ "${2:-}" == -lc ]] || exit 92
	body=$3 ;;
*) exit 93 ;;
esac
[[ -n "${MOCK_WTGT:-}" ]] && body=${body//\/wtgt/$MOCK_WTGT}
body=${body//\/work\//$MOCK_ROOT/work/}
body=${body//\/var\/lib\/xpf/$MOCK_ROOT/varlibxpf}
body=${body//\/run\/xpf-root-lane/$MOCK_ROOT/run/xpf-root-lane}
mkdir -p "$MOCK_ROOT/run"
rc=0
held="$MOCK_ROOT/held.$$"
# #19142: MOCK_PRE_DELAY_S delays the start, time a frozen guest clock never
# sees; MOCK_STALL_S stops the command's whole process group for that long
# after 1 s, a pause the guest clock runs through.
if [[ -n "${MOCK_PRE_DELAY_S:-}" ]]; then
	sleep "$MOCK_PRE_DELAY_S"
fi
if [[ -n "${MOCK_STALL_S:-}" ]]; then
	setsid bash -c "$body" >"$held" &
	pid=$!
	sleep 1
	kill -STOP -- "-$pid" 2>/dev/null || true
	sleep "$MOCK_STALL_S"
	kill -CONT -- "-$pid" 2>/dev/null || true
	wait "$pid" || rc=$?
else
	# A TERM to this client ends the remote command at once, the whole
	# process group with SIGKILL, as a dropped `incus exec` connection does
	# (#19162): the remote side gets no chance to clean up or report.
	# #19411: real util-linux `su -c` calls setsid(2) for the child shell,
	# insulating it from killing su's pgrp; `--session-command` keeps it in
	# su's session/pgrp so PR_SET_PDEATHSIG fires on disconnect.
	if [[ "${su_new_session:-0}" -eq 1 ]]; then
		setsid bash -c 'setsid --wait bash -c "$1"' _ "$body" >"$held" &
	else
		setsid bash -c "$body" >"$held" &
	fi
	child=$!
	trap 'kill -KILL -- "-$child" 2>/dev/null; wait "$child" 2>/dev/null; cat "$held"; rm -f "$held"; exit 143' TERM
	wait "$child" || rc=$?
	trap - TERM
fi
cat "$held"
rm -f "$held"
exit "$rc"
MOCK
chmod +x "$tmp/bin/incus"
# #19162 (Codex on b7g, F9): `comm` runs only in the runner-side report. With
# MOCK_COMM_DELAY_S it records the lane shell's pid (its grandparent: the
# report's command substitution sits between) and stretches the report, so a
# cell can signal that shell mid-report.
cat >"$tmp/bin/comm" <<'SHIM'
#!/usr/bin/env bash
if [[ -n "${MOCK_COMM_DELAY_S:-}" ]]; then
	ps -o ppid= -p "$PPID" | tr -d ' ' >"$MOCK_ROOT/lane-pid"
	sleep "$MOCK_COMM_DELAY_S"
fi
exec /usr/bin/comm "$@"
SHIM
chmod +x "$tmp/bin/comm"

# The lane command, shaped like cargo test: libtest writes a result line in
# two parts on stdout, then cargo reports the failure on stderr after the test
# binary exits.
# shellcheck disable=SC2016 # the backticks are cargo's literal text, expanded nowhere
lane_cmd='printf "test cell_one ... "; printf "FAILED\n"; printf "error: test failed, to rerun pass \`--bin x\`\n" >&2; printf "tail\n"; exit 3'
# The exact expected bytes, final newline included.
# shellcheck disable=SC2016 # literal backticks: cargo's own text
printf 'test cell_one ... FAILED\nerror: test failed, to rerun pass `--bin x`\ntail\n' >"$tmp/want.merged"
printf 'test cell_one ... FAILED\ntail\n' >"$tmp/want.stdout"
# shellcheck disable=SC2016 # literal backticks: cargo's own text
printf 'error: test failed, to rerun pass `--bin x`\n' >"$tmp/want.stderr"
: >"$tmp/want.empty"

# run <script> <out> <err|-> [opts...]: run the script under the mock from the
# scratch worktree and print its status. With "-" for <err>, stdout and stderr
# are merged on THIS side (`>out 2>&1`), as callers do: the file then records
# arrival order.
run() {
	local under=$1 out=$2 err=$3 rc=0
	shift 3
	if [[ "$err" == - ]]; then
		(cd "$tmp/repo" && PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" \
			bash "$under" --runner mock:runner --name lane --no-sync "$@" -- "$lane_cmd") \
			>"$out" 2>&1 || rc=$?
	else
		(cd "$tmp/repo" && PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" \
			bash "$under" --runner mock:runner --name lane --no-sync "$@" -- "$lane_cmd") \
			>"$out" 2>"$err" || rc=$?
	fi
	echo "$rc"
}

leg_opts() {
	if [[ "$1" == root ]]; then echo --root; fi
}

# strip_own <file>: <file>.cmd, the file without vm-test-run's own lines
# (#19142 adds a paused-for line to every run, a vm-proof line to root runs).
strip_own() { grep -v '^vm-test-run: ' "$1" >"$1.cmd" || true; }

# order_holds <script> <leg> <tag>: default mode; stdout is the write order and
# stderr is empty. Sets order_rc to the script's status.
order_holds() {
	local opts
	opts=$(leg_opts "$2")
	# shellcheck disable=SC2086 # opts is empty or one word
	order_rc=$(run "$1" "$tmp/$3.out" "$tmp/$3.err" $opts)
	strip_own "$tmp/$3.out"
	strip_own "$tmp/$3.err"
	cmp -s "$tmp/$3.out.cmd" "$tmp/want.merged" && cmp -s "$tmp/$3.err.cmd" "$tmp/want.empty"
}

# separation_holds <script> <leg> <tag>: --separate-stderr; each stream holds
# exactly its own bytes. Sets sep_rc to the script's status.
separation_holds() {
	local opts
	opts=$(leg_opts "$2")
	# shellcheck disable=SC2086 # opts is empty or one word
	sep_rc=$(run "$1" "$tmp/$3.out" "$tmp/$3.err" $opts --separate-stderr)
	strip_own "$tmp/$3.out"
	strip_own "$tmp/$3.err"
	cmp -s "$tmp/$3.out.cmd" "$tmp/want.stdout" && cmp -s "$tmp/$3.err.cmd" "$tmp/want.stderr"
}

show() { od -c "$1" | head -4 | tr -s ' ' | tr '\n' '|'; }

for leg in user root; do
	opts=$(leg_opts "$leg")
	# control: the mock reorders when the streams are kept apart.
	# shellcheck disable=SC2086 # opts is empty or one word
	run "$script" "$tmp/c-$leg.arrival" - $opts --separate-stderr >/dev/null
	strip_own "$tmp/c-$leg.arrival"
	if ! cmp -s "$tmp/c-$leg.arrival.cmd" "$tmp/want.merged" &&
		[[ "$(head -n 1 "$tmp/c-$leg.arrival.cmd")" == "error: test failed, to rerun pass \`--bin x\`" ]]; then
		ok "control ($leg leg): with separate streams the transport delivers stderr ahead of the stdout written before it"
	else
		bad "control ($leg leg): the mock transport did not reorder; the order cells prove nothing ($(show "$tmp/c-$leg.arrival"))"
	fi

	if order_holds "$script" "$leg" "o-$leg"; then
		ok "order ($leg leg): stdout is the write order byte for byte (cmp, final newline included); nothing on stderr"
	else
		bad "order ($leg leg): stdout=$(show "$tmp/o-$leg.out") stderr=$(show "$tmp/o-$leg.err")"
	fi
	if [[ "$order_rc" == 3 ]]; then
		ok "order ($leg leg): the command's exit status (3) is the script's"
	else
		bad "order ($leg leg): exit status $order_rc, want 3"
	fi

	if separation_holds "$script" "$leg" "s-$leg"; then
		ok "--separate-stderr ($leg leg): stdout and stderr each hold exactly their own bytes (cmp)"
	else
		bad "--separate-stderr ($leg leg): stdout=$(show "$tmp/s-$leg.out") stderr=$(show "$tmp/s-$leg.err")"
	fi
	if [[ "$sep_rc" == 3 ]]; then
		ok "--separate-stderr ($leg leg): the command's exit status (3) is the script's"
	else
		bad "--separate-stderr ($leg leg): exit status $sep_rc, want 3"
	fi
done

# #19142: the disclosure lines of the runs above.
for tag in o-user o-root s-user s-root; do
	n_pause=$(grep -c '^vm-test-run: paused-for=0s ' "$tmp/$tag.err" || true)
	n_proof=$(grep -c '^vm-test-run: vm-proof=present ' "$tmp/$tag.err" || true)
	want_proof=0
	[[ "$tag" == *-root ]] && want_proof=1
	if [[ "$n_pause" == 1 && "$n_proof" == "$want_proof" ]]; then
		ok "disclosure ($tag): one paused-for=0s line; vm-proof=present printed $want_proof time(s)"
	else
		bad "disclosure ($tag): $n_pause paused-for=0s line(s), $n_proof vm-proof=present line(s) (want 1 and $want_proof): $(tr '\n' '|' <"$tmp/$tag.err")"
	fi
done

# pause_run <script> <tag> <command> [opts...] [-- VAR=value ...]: a run of
# <command> under the mock; prints its status. The reported seconds are read
# with paused_of.
pause_run() {
	local under=$1 tag=$2 command=$3 rc=0
	shift 3
	local opts=() envs=()
	while [[ $# -gt 0 && "$1" != -- ]]; do opts+=("$1"); shift; done
	[[ "${1:-}" == -- ]] && shift
	envs=("$@")
	(cd "$tmp/repo" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" "${envs[@]}" \
		bash "$under" --runner mock:runner --name lane --no-sync "${opts[@]}" -- "$command") \
		>"$tmp/$tag.out" 2>"$tmp/$tag.err" || rc=$?
	echo "$rc" >"$tmp/$tag.rc"
	echo "$rc"
}
paused_of() { sed -n 's/^vm-test-run: paused-for=\([0-9]*\)s .*/\1/p' "$tmp/$1.err"; }
# report_of <tag>: "<paused> <workstation> <runner monotonic> <heartbeat gaps>"
# from a well-formed report line, or nothing.
report_of() {
	sed -n 's/^vm-test-run: paused-for=\([0-9]*\)s (workstation \([0-9.]*\)s, runner monotonic \([0-9.]*\)s, heartbeat gaps \([0-9.]*\)s) (#19142)$/\1 \2 \3 \4/p' "$tmp/$1.err"
}
# lost_signal <tag> <heartbeat|wall> <threshold>: the run completed normally
# (status 0, "done"), its report is well formed, the named signal was
# MEASURED (>= threshold + 1 s), and paused-for still reads below threshold.
lost_signal() {
	local rec p w g h
	rec=$(report_of "$1")
	[[ "$(cat "$tmp/$1.rc")" == 0 ]] && grep -qx 'done' "$tmp/$1.out" && [[ -n "$rec" ]] || return 1
	read -r p w g h <<<"$rec"
	[[ "$p" -lt "$3" ]] || return 1
	if [[ "$2" == heartbeat ]]; then
		awk -v h="$h" -v t="$3" 'BEGIN { exit !(h >= t + 1) }'
	else
		awk -v w="$w" -v g="$g" -v t="$3" 'BEGIN { exit !(w - g - 2 >= t + 1) }'
	fi
}
voided() { grep -q '^vm-test-run: this run was paused or stalled' "$tmp/$1.err"; }

# stall_shows <script> <tag>: a 5 s stall reads as paused-for >= 4, VOID.
stall_shows() {
	local rc
	rc=$(pause_run "$1" "$2" 'sleep 4; echo done' -- MOCK_STALL_S=5)
	[[ "$rc" == 0 && "$(paused_of "$2")" -ge 4 ]] && voided "$2" && grep -qx 'done' "$tmp/$2.out"
}
# frozen_shows <script> <tag>: 6 s the runner never saw (a start delay standing
# in for a stopped guest clock) reads as >= 3, VOID.
frozen_shows() {
	local rc
	rc=$(pause_run "$1" "$2" 'sleep 1; echo done' -- MOCK_PRE_DELAY_S=6)
	[[ "$rc" == 0 && "$(paused_of "$2")" -ge 3 ]] && voided "$2" && grep -qx 'done' "$tmp/$2.out"
}
if stall_shows "$script" stall; then
	ok "stall: a 5 s stop of the command (guest clock running) reports paused-for=$(paused_of stall)s and the VOID line"
else
	bad "stall: $(tr '\n' '|' <"$tmp/stall.err")"
fi
if frozen_shows "$script" frozen; then
	ok "unseen time: 6 s the runner never saw reports paused-for=$(paused_of frozen)s and the VOID line"
else
	bad "unseen time: $(tr '\n' '|' <"$tmp/frozen.err")"
fi
quiet_rc=$(pause_run "$script" quiet 'sleep 2; echo done')
if [[ "$quiet_rc" == 0 && "$(paused_of quiet)" == 0 ]] && ! voided quiet; then
	ok "quiet: the same shape with no pause reports paused-for=0s and no VOID line"
else
	bad "quiet: rc=$quiet_rc $(tr '\n' '|' <"$tmp/quiet.err")"
fi

# proof_refuses <script> <tag> <MOCK_VM_PROOF>: --root without the proof is
# refused before the command runs (it would create the marker).
marker="$tmp/work/lane/tmp/ran-19142"
proof_refuses() {
	local rc
	rm -f "$marker"
	rc=$(pause_run "$1" "$2" 'touch /work/lane/tmp/ran-19142' --root -- MOCK_VM_PROOF="$3")
	[[ "$rc" == 2 && ! -e "$marker" ]] && grep -q '^vm-test-run: refusing a --root run without the VM proof' "$tmp/$2.err"
}
for answer in absent garbage; do
	shown=$answer
	[[ "$answer" == garbage ]] && shown=unknown
	if proof_refuses "$script" "refuse-$answer" "$answer" && grep -q "^vm-test-run: vm-proof=$shown " "$tmp/refuse-$answer.err"; then
		ok "vm-proof=$shown: the --root run is refused (status 2) and the command never runs"
	else
		bad "vm-proof=$shown: $(tr '\n' '|' <"$tmp/refuse-$answer.err")"
	fi
done
rm -f "$marker"
allow_rc=$(pause_run "$script" allow 'touch /work/lane/tmp/ran-19142' --root --allow-unproven-root -- MOCK_VM_PROOF=absent)
if [[ "$allow_rc" == 0 && -e "$marker" ]] && grep -q '^vm-test-run: vm-proof=absent ' "$tmp/allow.err"; then
	ok "--allow-unproven-root: the command runs, with vm-proof=absent disclosed"
else
	bad "--allow-unproven-root: rc=$allow_rc $(tr '\n' '|' <"$tmp/allow.err")"
fi

# #19162: the runner's /var/lib/xpf, mapped by the mock to $tmp/varlibxpf.
# Root-lane lines name the mapped path; the regexes accept either spelling.
# Those lines travel in the command's own merged stream, the workstation's on
# stderr, so the cells read both.
state="$tmp/varlibxpf"
reset_state() { rm -rf "$state" && mkdir -p "$state"; }
wrote_re() { echo "^vm-test-run: this --root command wrote production state to mock:runner:[^ ]*: $1 \(#19162"; }
# state_refuses <script> <tag>: with an entry present, --root is refused
# before the command runs, and the entry is named.
state_refuses() {
	local rc
	rm -f "$marker"
	rc=$(pause_run "$1" "$2" 'touch /work/lane/tmp/ran-19142' --root)
	[[ "$rc" == 2 && ! -e "$marker" ]] &&
		grep -q '^vm-test-run: refusing a --root run: .*holds state .*ha-peer-epoch.lock' <(cat "$tmp/$2.out" "$tmp/$2.err")
}
# writer_named <script> <tag>: a --root command that adds an entry (and exits
# 3) has exactly that entry named, and its status survives.
writer_named() {
	local rc
	reset_state
	rc=$(pause_run "$1" "$2" 'touch /var/lib/xpf/transit-gate-owned; exit 3' --root)
	[[ "$rc" == 3 ]] && grep -qE "$(wrote_re transit-gate-owned)\)$" <(cat "$tmp/$2.out" "$tmp/$2.err")
}
# only_new_named <script> <tag>: with a pre-existing entry (allowed), only the
# entry the command added is named.
only_new_named() {
	local rc
	reset_state
	touch "$state/fabric-auth-grace"
	rc=$(pause_run "$1" "$2" 'touch /var/lib/xpf/unkeyed-authority-grace' --root --allow-xpf-state)
	[[ "$rc" == 0 ]] && grep -qE "$(wrote_re unkeyed-authority-grace)\)$" <(cat "$tmp/$2.out" "$tmp/$2.err")
}
reset_state
rm -f "$marker"
clean_rc=$(pause_run "$script" st-clean 'touch /work/lane/tmp/ran-19142' --root)
if [[ "$clean_rc" == 0 && -e "$marker" ]] && ! grep -q '(#19162)' <(cat "$tmp/st-clean.out" "$tmp/st-clean.err"); then
	ok "xpf-state empty: a --root run proceeds, with no #19162 line"
else
	bad "xpf-state empty: rc=$clean_rc $(tr '\n' '|' <"$tmp/st-clean.err")"
fi
reset_state
touch "$state/ha-peer-epoch.lock"
if state_refuses "$script" st-refuse; then
	ok "xpf-state present: the --root run is refused (status 2), the entry named, and the command never runs"
else
	bad "xpf-state present: $(tr '\n' '|' <"$tmp/st-refuse.err")"
fi
rm -f "$marker"
st_allow_rc=$(pause_run "$script" st-allow 'touch /work/lane/tmp/ran-19142' --root --allow-xpf-state)
if [[ "$st_allow_rc" == 0 && -e "$marker" ]] && grep -q '^vm-test-run: warning: .*ha-peer-epoch.lock' <(cat "$tmp/st-allow.out" "$tmp/st-allow.err"); then
	ok "--allow-xpf-state: the --root command runs, with the entry listed"
else
	bad "--allow-xpf-state: rc=$st_allow_rc $(tr '\n' '|' <"$tmp/st-allow.err")"
fi
rm -f "$marker"
st_user_rc=$(pause_run "$script" st-user 'touch /work/lane/tmp/ran-19142')
if [[ "$st_user_rc" == 0 && -e "$marker" ]] && grep -q '^vm-test-run: warning: .*ha-peer-epoch.lock' <(cat "$tmp/st-user.out" "$tmp/st-user.err"); then
	ok "xpf-state present, runner-user leg: it runs, with a warning naming the entry"
else
	bad "xpf-state present, runner-user leg: rc=$st_user_rc $(tr '\n' '|' <"$tmp/st-user.err")"
fi
if writer_named "$script" st-writer; then
	ok "xpf-state writer: a --root command that adds an entry has it named, and its status (3) survives"
else
	bad "xpf-state writer: rc=$(cat "$tmp/st-writer.rc") $(tr '\n' '|' <"$tmp/st-writer.err")"
fi
if only_new_named "$script" st-new; then
	ok "xpf-state writer: only the entry the command added is named, not the one already there"
else
	bad "xpf-state only-new: rc=$(cat "$tmp/st-new.rc") $(tr '\n' '|' <"$tmp/st-new.err")"
fi

# A failed probe is not a clean directory. On the runner side the failure is
# a /var/lib/xpf that is not a directory; on the workstation side (the
# runner-user leg) an exec failure.
rm -rf "$state" && touch "$state"
rm -f "$marker"
pe_rc=$(pause_run "$script" st-perr 'touch /work/lane/tmp/ran-19142' --root)
if [[ "$pe_rc" == 2 && ! -e "$marker" ]] && grep -q '^vm-test-run: refusing a --root run: .*could not be inspected' <(cat "$tmp/st-perr.out" "$tmp/st-perr.err"); then
	ok "xpf-state probe failed: the --root run is refused (status 2), not read as clean, and the command never runs"
else
	bad "xpf-state probe failed: rc=$pe_rc $(tr '\n' '|' <"$tmp/st-perr.err")"
fi
rm -f "$marker"
pa_rc=$(pause_run "$script" st-pallow 'touch /work/lane/tmp/ran-19142' --root --allow-xpf-state)
if [[ "$pa_rc" == 0 && -e "$marker" ]] && grep -q '^vm-test-run: warning: .*could not be inspected' <(cat "$tmp/st-pallow.out" "$tmp/st-pallow.err"); then
	ok "xpf-state probe failed + --allow-xpf-state: the command runs, the unknown state disclosed"
else
	bad "xpf-state probe failed + allow: rc=$pa_rc $(tr '\n' '|' <"$tmp/st-pallow.err")"
fi
reset_state
pf_rc=$(pause_run "$script" st-pafter 'touch /var/lib/xpf/after-wrote; rm -rf /var/lib/xpf; echo x >/var/lib/xpf; exit 3' --root)
if [[ "$pf_rc" == 3 ]] && grep -q '^vm-test-run: could not inspect .* after the --root command' <(cat "$tmp/st-pafter.out" "$tmp/st-pafter.err") &&
	! grep -q '^vm-test-run: this --root command wrote production state' <(cat "$tmp/st-pafter.out" "$tmp/st-pafter.err"); then
	ok "xpf-state after-probe failed: disclosed, and the command's status (3) survives"
else
	bad "xpf-state after-probe failed: rc=$pf_rc $(tr '\n' '|' <"$tmp/st-pafter.err")"
fi
reset_state
rm -f "$tmp/probe-count" "$marker"
pu_rc=$(pause_run "$script" st-puser 'touch /work/lane/tmp/ran-19142' -- MOCK_XPF_PROBE_FAIL=1)
if [[ "$pu_rc" == 0 && -e "$marker" ]] && grep -q '^vm-test-run: warning: .*could not be inspected' <(cat "$tmp/st-puser.out" "$tmp/st-puser.err"); then
	ok "xpf-state probe failed, runner-user leg: it runs, with the unknown state disclosed"
else
	bad "xpf-state probe failed, runner-user leg: rc=$pu_rc $(tr '\n' '|' <"$tmp/st-puser.err")"
fi
rm -f "$tmp/probe-count"

# Two overlapping --root lanes (distinct lanes on the same runner, so they do
# not serialize on the #19411 per-lane lock and instead contend on the
# runner-wide /run/xpf-root-lane.lock). A sleeps, then writes; B starts while A
# holds the runner's root lock, writes too, and marks that it ran.
# two_lanes <script> <tag>: true when B waited, was refused over A's entry
# without running, and A's report names exactly A's entry.
two_lanes() {
	local a_rc b_rc
	reset_state
	rm -f "$tmp/work/lane-b/tmp/b-ran"
	(pause_run "$1" "$2-a" 'sleep 4; touch /var/lib/xpf/a-wrote' --root >/dev/null) &
	local a_pid=$!
	sleep 1
	b_rc=$(pause_run "$1" "$2-b" 'touch /var/lib/xpf/b-wrote; touch /work/lane-b/tmp/b-ran' --name lane-b --root)
	wait "$a_pid" || true
	a_rc=$(cat "$tmp/$2-a.rc")
	[[ "$a_rc" == 0 && "$b_rc" == 2 && ! -e "$tmp/work/lane-b/tmp/b-ran" ]] &&
		grep -q '^vm-test-run: waiting for another --root run on mock:runner' <(cat "$tmp/$2-b.out" "$tmp/$2-b.err") &&
		grep -qE "$(wrote_re a-wrote)\)$" <(cat "$tmp/$2-a.out" "$tmp/$2-a.err")
}
# lock_wait_not_a_pause <script> <tag>: B (on lane-b) waits for A's (lane)
# root lock, then runs; its wait is disclosed and NOT counted as a pause (it
# reports paused-for=0s).
lock_wait_not_a_pause() {
	reset_state
	(pause_run "$1" "$2-a" 'sleep 4' --root >/dev/null) &
	local a_pid=$!
	sleep 1
	local b_rc
	b_rc=$(pause_run "$1" "$2-b" 'true' --name lane-b --root)
	wait "$a_pid" || true
	[[ "$b_rc" == 0 ]] &&
		grep -q "^vm-test-run: waited [0-9.]*s for mock:runner's root-lane lock; not counted as a pause" "$tmp/$2-b.err" &&
		grep -q '^vm-test-run: paused-for=0s ' "$tmp/$2-b.err"
}
if lock_wait_not_a_pause "$script" st-wait; then
	ok "a --root lane that waited for the lock: the wait is disclosed, and paused-for=0s"
else
	bad "lock wait: B=[$(tr '\n' '|' <"$tmp/st-wait-b.err")]"
fi
if two_lanes "$script" st-two; then
	ok "two overlapping --root lanes: B waits for A's lock, is refused over A's write without running, and A's report names only a-wrote"
else
	bad "two overlapping --root lanes: A rc=$(cat "$tmp/st-two-a.rc") A=[$(tr '\n' '|' <"$tmp/st-two-a.err")] B=[$(tr '\n' '|' <"$tmp/st-two-b.err")]"
fi
reset_state

# A TERM during the command: the mock's client kills the remote lane with
# SIGKILL (as a dropped connection would), so only the workstation's best
# effort reports. The lock ended with the lane, so it lists what is there
# with the attribution UNKNOWN and never claims the write (Codex on b7g, F8).
# term_reports <script> <tag>
term_reports() {
	local pid rc=0
	reset_state
	# exec: $pid must be vm-test-run itself, not a subshell around it.
	(cd "$tmp/repo" && exec env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" \
		bash "$1" --runner mock:runner --name lane --no-sync --root -- 'touch /var/lib/xpf/sig-wrote; sleep 20') \
		>"$tmp/$2.out" 2>"$tmp/$2.err" &
	pid=$!
	for _ in $(seq 50); do [[ -e "$state/sig-wrote" ]] && break; sleep 0.1; done
	sleep 0.5
	kill -TERM "$pid"
	wait "$pid" || rc=$?
	echo "$rc" >"$tmp/$2.rc"
	[[ "$rc" == 143 ]] &&
		grep -q "^vm-test-run: the --root command was interrupted; mock:runner:/var/lib/xpf now holds: sig-wrote (attribution unknown" <(cat "$tmp/$2.out" "$tmp/$2.err") &&
		! grep -q 'this --root command wrote' <(cat "$tmp/$2.out" "$tmp/$2.err")
}
if term_reports "$script" st-term; then
	ok "TERM during the command: exit 143, the residue listed with the attribution unknown, never claimed"
else
	bad "TERM during the command: rc=$(cat "$tmp/st-term.rc") $(tr '\n' '|' <"$tmp/st-term.err")"
fi
reset_state

# A TERM to the RUNNER-side lane shell while it reports (the mock's comm is
# stretched): the finalizer ignores it, so the report completes and the
# status is the command's (Codex on b7g, F9).
# report_survives_term <script> <tag>
report_survives_term() {
	local pid rc=0 lp=
	reset_state
	rm -f "$tmp/lane-pid"
	(cd "$tmp/repo" && exec env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_COMM_DELAY_S=3 \
		bash "$1" --runner mock:runner --name lane --no-sync --root -- 'touch /var/lib/xpf/f9-wrote') \
		>"$tmp/$2.out" 2>"$tmp/$2.err" &
	pid=$!
	for _ in $(seq 100); do [[ -s "$tmp/lane-pid" ]] && break; sleep 0.1; done
	lp=$(cat "$tmp/lane-pid" 2>/dev/null) || lp=
	[[ -n "$lp" ]] && kill -TERM "$lp" 2>/dev/null
	wait "$pid" || rc=$?
	echo "$rc" >"$tmp/$2.rc"
	[[ -n "$lp" && "$rc" == 0 ]] && grep -qE "$(wrote_re f9-wrote)\)$" <(cat "$tmp/$2.out" "$tmp/$2.err")
}
if report_survives_term "$script" st-f9; then
	ok "TERM to the runner-side lane during its report: ignored; the report completes, status 0"
else
	bad "TERM during the runner-side report: rc=$(cat "$tmp/st-f9.rc") pid=$(cat "$tmp/lane-pid" 2>/dev/null) $(tr '\n' '|' <"$tmp/st-f9.err")"
fi
reset_state

# A TERM during the finalization (the handback, which the mock delays): it is
# ignored until the handback ends; the command's status survives and the
# handback completes.
# term_in_finalize <script> <tag>
term_in_finalize() {
	local pid rc=0
	reset_state
	rm -f "$tmp/handback-start" "$tmp/handback-done"
	(cd "$tmp/repo" && exec env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_FIND_DELAY_S=3 \
		bash "$1" --runner mock:runner --name lane --no-sync --root -- 'touch /var/lib/xpf/fin-wrote') \
		>"$tmp/$2.out" 2>"$tmp/$2.err" &
	pid=$!
	for _ in $(seq 100); do [[ -e "$tmp/handback-start" ]] && break; sleep 0.1; done
	kill -TERM "$pid"
	wait "$pid" || rc=$?
	echo "$rc" >"$tmp/$2.rc"
	[[ "$rc" == 0 && -e "$tmp/handback-done" ]] && grep -qE "$(wrote_re fin-wrote)\)$" <(cat "$tmp/$2.out" "$tmp/$2.err")
}
if term_in_finalize "$script" st-fin; then
	ok "TERM during the handback: ignored until it ends; status 0 and the write named"
else
	bad "TERM during the handback: rc=$(cat "$tmp/st-fin.rc") done=$([[ -e "$tmp/handback-done" ]] && echo yes || echo no) $(tr '\n' '|' <"$tmp/st-fin.err")"
fi
reset_state

# A nested --root run inside a root lane is refused instead of waiting on its
# own lane's lock.
rm -f "$marker"
nest_rc=$(pause_run "$script" st-nested 'touch /work/lane/tmp/ran-19142' --root -- XPF_VMTR_ROOT_LANE=1)
if [[ "$nest_rc" == 2 && ! -e "$marker" ]] && grep -q '^vm-test-run: refusing a nested --root run' <(cat "$tmp/st-nested.out" "$tmp/st-nested.err"); then
	ok "nested --root run: refused (status 2), the command never runs"
else
	bad "nested --root run: rc=$nest_rc $(tr '\n' '|' <"$tmp/st-nested.err")"
fi

# --help prints the whole header: through its last comment line, and nothing
# of the code after it.
help_last=$(awk 'NR == 1 { next } /^#/ { last = $0; next } { print last; exit }' "$script")
help_out=$(bash "$script" --help)
if [[ "$(tail -n 1 <<<"$help_out")" == "$help_last" && "$(head -n 1 <<<"$help_out")" == "$(sed -n 2p "$script")" ]]; then
	ok "--help: the whole header, first line to last"
else
	bad "--help: ends with [$(tail -n 1 <<<"$help_out")], want [$help_last]"
fi

# The proof predicate itself, against test files (the probe text is taken from
# the script; only its path is replaced).
probe() { sed -n '/^# vm-proof (#19142)$/,/^fi$/p' "$1" | sed "s|^p=/run/xpf-testguard-vm-boot-id\$|p=$tmp/proof/id|"; }
have_userns=1
unshare -Ur true 2>/dev/null || have_userns=0
# proof_case <probe file> <setup> : prints present/absent under unshare -Ur.
proof_case() {
	rm -rf "$tmp/proof" && mkdir -p "$tmp/proof"
	eval "$2"
	unshare -Ur sh "$1"
}
# shellcheck disable=SC2016,SC2034 # eval'd later, reached as ${!setup_var}
setup_valid='cat /proc/sys/kernel/random/boot_id >"$tmp/proof/id"; chmod 444 "$tmp/proof/id"'
# shellcheck disable=SC2016,SC2034 # eval'd later, reached as ${!setup_var}
setup_stale='echo 00000000-0000-0000-0000-000000000000 >"$tmp/proof/id"; chmod 444 "$tmp/proof/id"'
# shellcheck disable=SC2016,SC2034 # eval'd later, reached as ${!setup_var}
setup_mode='cat /proc/sys/kernel/random/boot_id >"$tmp/proof/id"; chmod 644 "$tmp/proof/id"'
# shellcheck disable=SC2016,SC2034 # eval'd later, reached as ${!setup_var}
setup_link='cat /proc/sys/kernel/random/boot_id >"$tmp/proof/real"; chmod 444 "$tmp/proof/real"; ln -s real "$tmp/proof/id"'
# shellcheck disable=SC2016,SC2034 # eval'd later, reached as ${!setup_var}
setup_none=':'
skip=0
if [[ "$have_userns" -eq 0 ]]; then
	skip=1
	echo "SKIP: the proof predicate cells: unshare -Ur is not available here"
else
	probe "$script" >"$tmp/probe.sh"
	if [[ $(grep -c "p=$tmp/proof/id" "$tmp/probe.sh") -ne 1 ]]; then
		bad "proof predicate: could not take the probe from the script"
	else
		for c in valid:present stale:absent mode:absent link:absent none:absent; do
			setup_var="setup_${c%%:*}"
			got=$(proof_case "$tmp/probe.sh" "${!setup_var}")
			if [[ "$got" == "${c#*:}" ]]; then
				ok "proof predicate (${c%%:*}): ${got}"
			else
				bad "proof predicate (${c%%:*}): got ${got}, want ${c#*:}"
			fi
		done
		if [[ "$(id -u)" -ne 0 ]]; then
			eval "$setup_valid"
			got=$(sh "$tmp/probe.sh")
			if [[ "$got" == absent ]]; then
				ok "proof predicate (not root-owned): a valid proof owned by uid $(id -u) is absent"
			else
				bad "proof predicate (not root-owned): got $got"
			fi
		fi
	fi
fi

# mutant <name> <sed expression>: a copy of the script with one replacement;
# refuses (FAIL) when the anchor did not match.
mutant() {
	sed "$2" "$script" >"$tmp/$1.sh"
	if cmp -s "$script" "$tmp/$1.sh"; then
		bad "mutation $1: the anchor was not found; the mutant is the script itself"
		return 1
	fi
}

# The runner-side merge removed: the order cell must fail on both legs.
if mutant no-merge 's/stream_prefix="exec 2>&1; "/stream_prefix=""/'; then
	for leg in user root; do
		if ! order_holds "$tmp/no-merge.sh" "$leg" "m1-$leg" && [[ "$order_rc" == 3 ]]; then
			ok "mutation no-merge ($leg leg): the order cell fails, with the status still 3"
		else
			bad "mutation no-merge ($leg leg): the order cell still held (or status $order_rc): it cannot see the defect"
		fi
	done
fi

# The root leg merging unconditionally: --root --separate-stderr must fail.
# shellcheck disable=SC2016 # a sed program: the $ is literal
if mutant root-always-merges 's/bash -lc "${stream_prefix}export HOME=/bash -lc "exec 2>\&1; export HOME=/'; then
	if ! separation_holds "$tmp/root-always-merges.sh" root m2 && [[ "$sep_rc" == 3 ]]; then
		ok "mutation root-always-merges: the root separation cell fails, with the status still 3"
	else
		bad "mutation root-always-merges: the root separation cell still held (or status $sep_rc)"
	fi
fi

# The user leg merging unconditionally: the user separation cell must fail.
# shellcheck disable=SC2016 # a sed program: the $ is literal
if mutant user-always-merges 's/su - runner --session-command "${stream_prefix}${env_prefix}/su - runner --session-command "exec 2>\&1; ${env_prefix}/'; then
	if ! separation_holds "$tmp/user-always-merges.sh" user m3 && [[ "$sep_rc" == 3 ]]; then
		ok "mutation user-always-merges: the user separation cell fails, with the status still 3"
	else
		bad "mutation user-always-merges: the user separation cell still held (or status $sep_rc)"
	fi
fi

# #19142 mutations.
if mutant no-heartbeat-term 's/^	p = (h > x) ? h : x$/	p = x/'; then
	stall_shows "$tmp/no-heartbeat-term.sh" m4 || true
	if lost_signal m4 heartbeat 4; then
		ok "mutation no-heartbeat-term: a normal run measured the gap but reported it below threshold ($(report_of m4))"
	else
		bad "mutation no-heartbeat-term: not a clean lost-signal run (rc $(cat "$tmp/m4.rc"), report [$(report_of m4)]): $(tr '\n' '|' <"$tmp/m4.err")"
	fi
fi
if mutant no-wall-term 's/^	p = (h > x) ? h : x$/	p = h/'; then
	frozen_shows "$tmp/no-wall-term.sh" m5 || true
	if lost_signal m5 wall 3; then
		ok "mutation no-wall-term: a normal run measured the unseen time but reported it below threshold ($(report_of m5))"
	else
		bad "mutation no-wall-term: not a clean lost-signal run (rc $(cat "$tmp/m5.rc"), report [$(report_of m5)]): $(tr '\n' '|' <"$tmp/m5.err")"
	fi
fi
# shellcheck disable=SC2016 # a sed program: the $ is literal
if mutant no-proof-refusal 's/if \[\[ "$vm_proof" != present \&\& "$allow_unproven_root" -ne 1 \]\]; then/if false; then/'; then
	rm -f "$marker"
	if ! proof_refuses "$tmp/no-proof-refusal.sh" m6 absent && [[ -e "$marker" ]]; then
		ok "mutation no-proof-refusal: the command runs without the proof (the marker was created)"
	else
		bad "mutation no-proof-refusal: the refusal cell still passes"
	fi
fi
# shellcheck disable=SC2016 # a sed program: the $ is literal
if [[ "$have_userns" -eq 1 ]] &&
	mutant no-boot-check 's/^	\[ "$(cat "$p" 2>\/dev\/null)" = "$b" \]; then$/	true; then/'; then
	probe "$tmp/no-boot-check.sh" >"$tmp/probe-m7.sh"
	if [[ "$(proof_case "$tmp/probe-m7.sh" "$setup_stale")" == present ]]; then
		ok "mutation no-boot-check: a proof from another boot reads present"
	else
		bad "mutation no-boot-check: the stale-proof cell still reads absent"
	fi
fi

# #19162 mutations.
# shellcheck disable=SC2016 # sed programs: the $ is literal
if mutant no-state-refusal 's/if \[ "$VMTR_ALLOW_XPF_STATE" != 1 \]; then/if false; then/'; then
	reset_state
	touch "$state/ha-peer-epoch.lock"
	if ! state_refuses "$tmp/no-state-refusal.sh" m8 && [[ -e "$marker" ]]; then
		ok "mutation no-state-refusal: the --root command runs over the state (the marker was created)"
	else
		bad "mutation no-state-refusal: the refusal cell still passes"
	fi
	reset_state
fi
# shellcheck disable=SC2016
if mutant no-writer-report 's/^\tif \[ -n "$new" \]; then$/\tif false; then/'; then
	if ! writer_named "$tmp/no-writer-report.sh" m9 && [[ "$(cat "$tmp/m9.rc")" == 3 ]]; then
		ok "mutation no-writer-report: the writer cell fails, with the status still 3"
	else
		bad "mutation no-writer-report: the writer cell still passes"
	fi
fi
# Each run takes its OWN lock file: everything works, nothing is serialized.
# shellcheck disable=SC2016
if mutant no-root-lock 's|-E 75 /run/xpf-root-lane.lock|-E 75 /run/xpf-root-lane.$$.lock|'; then
	if ! two_lanes "$tmp/no-root-lock.sh" m11; then
		ok "mutation no-root-lock: the two-lane cell fails (unserialized lanes)"
	else
		bad "mutation no-root-lock: the two-lane cell still passes"
	fi
fi
if mutant no-interrupt-report 's/if wait_unfrozen soft; then interrupted_report || true; fi/:/'; then
	if ! term_reports "$tmp/no-interrupt-report.sh" m12 && [[ "$(cat "$tmp/m12.rc")" == 143 ]]; then
		ok "mutation no-interrupt-report: the TERM cell fails, with the status still 143"
	else
		bad "mutation no-interrupt-report: the TERM cell still passes (rc $(cat "$tmp/m12.rc"))"
	fi
fi
if mutant finalize-interruptible "/^\t# until the handback completes, so a signal here cannot cut it short/{n;n;s/^\ttrap '' INT TERM$/\t:/}"; then
	if ! term_in_finalize "$tmp/finalize-interruptible.sh" m13; then
		ok "mutation finalize-interruptible: the TERM-in-handback cell fails (rc $(cat "$tmp/m13.rc"))"
	else
		bad "mutation finalize-interruptible: the TERM-in-handback cell still passes"
	fi
fi
# shellcheck disable=SC2016
if mutant no-nested-check 's/^if \[\[ "$as_root" -eq 1 \&\& -n "${XPF_VMTR_ROOT_LANE:-}" \]\]; then$/if false; then/'; then
	reset_state
	rm -f "$marker"
	rc=$(pause_run "$tmp/no-nested-check.sh" m14 'touch /work/lane/tmp/ran-19142' --root -- XPF_VMTR_ROOT_LANE=1)
	if [[ -e "$marker" ]]; then
		ok "mutation no-nested-check: the nested run is admitted (the marker was created)"
	else
		bad "mutation no-nested-check: the nested cell still refuses (rc $rc)"
	fi
fi
# The lock wait counted as unseen time again: B reports a pause.
if mutant lockwait-counted 's/w = t1 - t0 - lw$/w = t1 - t0/'; then
	if ! lock_wait_not_a_pause "$tmp/lockwait-counted.sh" m15; then
		ok "mutation lockwait-counted: the lock-wait cell fails (the wait reads as a pause)"
	else
		bad "mutation lockwait-counted: the lock-wait cell still passes"
	fi
fi
# The runner-side finalizer restores the default signal actions (the b7g F9
# shape): a TERM mid-report kills the report.
if mutant finalizer-restores-signals "s/^\ttrap '' TERM INT HUP$/\ttrap - TERM INT HUP/"; then
	if ! report_survives_term "$tmp/finalizer-restores-signals.sh" m16; then
		ok "mutation finalizer-restores-signals: the mid-report TERM cell fails (rc $(cat "$tmp/m16.rc"))"
	else
		bad "mutation finalizer-restores-signals: the mid-report TERM cell still passes"
	fi
fi
# The interrupted report claims the write again (the b7g F8 shape).
if mutant interrupted-claims "s/ (attribution unknown: its lock ended with it, so another root lane may have written since)/ (this --root command wrote production state)/"; then
	if ! term_reports "$tmp/interrupted-claims.sh" m17; then
		ok "mutation interrupted-claims: the TERM cell fails"
	else
		bad "mutation interrupted-claims: the TERM cell still passes"
	fi
fi
if mutant inverted-compare 's/comm -13 /comm -12 /'; then
	if ! only_new_named "$tmp/inverted-compare.sh" m10 && [[ "$(cat "$tmp/m10.rc")" == 0 ]]; then
		ok "mutation inverted-compare: the only-new cell fails, with the status still 0"
	else
		bad "mutation inverted-compare: the only-new cell still passes"
	fi
fi
reset_state

# ── #19080: --with-git (a shallow repo synced with the tree) ──────────────
# Fixture: master c1-c2; the branch adds c3, c4 on c2; origin/master moved on
# to c5. So HEAD = c4, the merge-base = c2, and c1 must NOT be in the lane.
g="$tmp/grepo"
gc() { git -C "$g" -c user.name=t -c user.email=t@t "$@"; }
git init -q "$g"
for c in c1 c2; do echo "$c" >"$g/$c"; gc add "$c"; gc commit -q -m "$c"; done
git_c1=$(gc rev-parse HEAD~1) git_c2=$(gc rev-parse HEAD)
gc checkout -q -b side
for c in c3 c4; do echo "$c" >"$g/$c"; gc add "$c"; gc commit -q -m "$c"; done
git_c4=$(gc rev-parse HEAD)
gc checkout -q --detach "$git_c2"; echo c5 >"$g/c5"; gc add c5; gc commit -q -m c5
gc update-ref refs/remotes/origin/master HEAD
gc checkout -q side
echo untracked >"$g/u.txt"
# git_run <script> <tag> [opts...] [-- ENV=...]: vm-test-run.sh from the fixture
# repo with the sync captured; the command records that it ran.
git_run() {
	local under=$1 tag=$2 rc=0
	shift 2
	local opts=() envs=()
	while [[ $# -gt 0 && "$1" != -- ]]; do opts+=("$1"); shift; done
	[[ "${1:-}" == -- ]] && shift
	envs=("$@")
	mkdir -p "$tmp/$tag"
	(cd "$g" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_SYNC_CAPTURE="$tmp/$tag/sync.tar" "${envs[@]}" \
		bash "$under" --runner mock:runner --name lane "${opts[@]}" -- "touch /work/lane/tmp/ran-$tag") \
		>"$tmp/$tag.out" 2>"$tmp/$tag.err" || rc=$?
	echo "$rc"
}
# A refusal: status 2, the reason named, the command never ran, nothing synced.
git_refused() { # <tag> <rc> <reason regex>
	[[ "$2" == 2 && ! -e "$tmp/work/lane/tmp/ran-$1" && ! -e "$tmp/$1/sync.tar" ]] && grep -Eq "$3" "$tmp/$1.err"
}
# The captured stream's .git: shallow, HEAD = c4, origin/master = the merge
# base c2, c1 absent, an index that lists the tracked files, and the synced
# worktree files (the untracked one included) beside it.
git_lane_ok() { # <tag>
	local x="$tmp/$1/x"
	mkdir -p "$x" && tar -xf "$tmp/$1/sync.tar" -C "$x" 2>/dev/null || return 1
	[[ -d "$x/.git" && -f "$x/u.txt" && -f "$x/c4" ]] || return 1
	[[ ! -e "$x/.git/FETCH_HEAD" && ! -e "$x/.git/logs" ]] || return 1
	[[ "$(git -C "$x" rev-parse --is-shallow-repository)" == true ]] || return 1
	[[ "$(git -C "$x" rev-parse HEAD)" == "$git_c4" ]] || return 1
	[[ "$(git -C "$x" rev-parse refs/remotes/origin/master)" == "$git_c2" ]] || return 1
	[[ "$(git -C "$x" merge-base origin/master HEAD)" == "$git_c2" ]] || return 1
	! git -C "$x" cat-file -e "${git_c1}^{commit}" 2>/dev/null || return 1
	[[ "$(git -C "$x" ls-files | tr '\n' ' ')" == "c1 c2 c3 c4 " ]] || return 1
	[[ -z "$(git -C "$x" diff --name-only origin/master -- c1 c2)" ]]
}
rc=$(git_run "$script" g1 --with-git -- XPF_MUTATION_LANE=1)
if git_refused g1 "$rc" 'refusing --with-git in a mutation lane'; then
	ok "#19080: --with-git under XPF_MUTATION_LANE=1 is refused before the sync; the command never runs"
else
	bad "#19080: --with-git under XPF_MUTATION_LANE=1 (rc $rc): $(tr '\n' '|' <"$tmp/g1.err")"
fi
rc=$(git_run "$script" g2 --with-git --mutation)
if git_refused g2 "$rc" 'refusing --with-git in a mutation lane'; then
	ok "#19080: --with-git --mutation is refused"
else
	bad "#19080: --with-git --mutation (rc $rc): $(tr '\n' '|' <"$tmp/g2.err")"
fi
rc=$(git_run "$script" g3 --with-git --no-sync)
if git_refused g3 "$rc" 'refusing --with-git with --no-sync'; then
	ok "#19080: --with-git --no-sync is refused"
else
	bad "#19080: --with-git --no-sync (rc $rc): $(tr '\n' '|' <"$tmp/g3.err")"
fi
rc=$(git_run "$script" g4 --with-git)
if [[ "$rc" == 0 && -e "$tmp/work/lane/tmp/ran-g4" ]] && git_lane_ok g4; then
	ok "#19080: --with-git syncs a shallow .git: HEAD, origin/master at the merge-base, nothing older, the index read"
else
	bad "#19080: --with-git sync (rc $rc): $(tr '\n' '|' <"$tmp/g4.err")"
fi
rc=$(git_run "$script" g5)
if [[ "$rc" == 0 && -s "$tmp/g5/sync.tar" ]] && ! tar -tf "$tmp/g5/sync.tar" | grep -q '^\.git/'; then
	ok "#19080: a plain sync carries no .git"
else
	bad "#19080: plain sync (rc $rc) carried .git or failed: $(tr '\n' '|' <"$tmp/g5.err")"
fi
rc=$(pause_run "$script" g6 'echo "M=${XPF_MUTATION_LANE:-}" >/work/lane/tmp/g6.txt' --mutation)
if [[ "$rc" == 0 && "$(cat "$tmp/work/lane/tmp/g6.txt" 2>/dev/null)" == M=1 ]]; then
	ok "#19080: a --mutation lane exports XPF_MUTATION_LANE=1 to its command"
else
	bad "#19080: --mutation lane (rc $rc) exported '$(cat "$tmp/work/lane/tmp/g6.txt" 2>/dev/null)'"
fi
# Mutations: each must flip its cell cleanly (never pass via a crash).
if mutant git-no-refusal 's/^if \[\[ "\$with_git" -eq 1 && "\$mutation" -eq 1 \]\]; then$/if false; then/'; then
	rc=$(git_run "$tmp/git-no-refusal.sh" gm1 --with-git -- XPF_MUTATION_LANE=1)
	if [[ "$rc" == 0 && -e "$tmp/work/lane/tmp/ran-gm1" ]] && git_lane_ok gm1; then ok "mutation git-no-refusal: the mutation-lane cell fails"; else bad "mutation git-no-refusal: unexpected rc=$rc: $(tr '\n' '|' <"$tmp/gm1.err")"; fi
fi
if mutant git-env-ignored 's/^\[\[ -n "\${XPF_MUTATION_LANE:-}" \]\] && mutation=1$/true/'; then
	rc=$(git_run "$tmp/git-env-ignored.sh" gm2 --with-git -- XPF_MUTATION_LANE=1)
	if [[ "$rc" == 0 && -e "$tmp/work/lane/tmp/ran-gm2" ]] && git_lane_ok gm2; then ok "mutation git-env-ignored: the XPF_MUTATION_LANE cell fails"; else bad "mutation git-env-ignored: unexpected rc=$rc: $(tr '\n' '|' <"$tmp/gm2.err")"; fi
fi
if mutant git-no-index 's/^\t\tgit -C "\$dir" read-tree HEAD &&$/\t\ttrue \&\&/'; then
	rc=$(git_run "$tmp/git-no-index.sh" gm3 --with-git)
	if [[ "$rc" == 0 && -e "$tmp/work/lane/tmp/ran-gm3" ]] && ! git_lane_ok gm3; then ok "mutation git-no-index: the shallow-repo cell fails"; else bad "mutation git-no-index: unexpected rc=$rc or cell still passed"; fi
fi
if mutant git-full-history 's/--depth="\$((n + 1))"/--depth=1000/'; then
	rc=$(git_run "$tmp/git-full-history.sh" gm4 --with-git)
	if [[ "$rc" == 0 && -e "$tmp/work/lane/tmp/ran-gm4" ]] && ! git_lane_ok gm4; then ok "mutation git-full-history: the shallow-repo cell fails"; else bad "mutation git-full-history: unexpected rc=$rc or cell still passed"; fi
fi
if mutant git-no-export 's/^\[\[ "\$mutation" -eq 1 \]\] && env_prefix+=.*$/true/'; then
	rc=$(pause_run "$tmp/git-no-export.sh" gm5 'echo "M=${XPF_MUTATION_LANE:-}" >/work/lane/tmp/gm5.txt' --mutation)
	if [[ "$rc" == 0 && "$(cat "$tmp/work/lane/tmp/gm5.txt" 2>/dev/null)" == M= ]]; then ok "mutation git-no-export: the export cell fails"; else bad "mutation git-no-export: unexpected rc=$rc or value '$(cat "$tmp/work/lane/tmp/gm5.txt" 2>/dev/null)'"; fi
fi

# ── --cleanup-on-success (the whole-lane sweep for this one lane) ──────────
# cl_run <script> <tag> <command>: a --no-sync run in lane "cl".
cl_run() {
	local under=$1 tag=$2 command=$3 rc=0
	mkdir -p "$tmp/work/cl/src" "$tmp/work/cl/tmp"
	(cd "$tmp/repo" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" \
		bash "$under" --runner mock:runner --name cl --no-sync --cleanup-on-success -- "$command") \
		>"$tmp/$tag.out" 2>"$tmp/$tag.err" || rc=$?
	echo "$rc"
}
rc=$(cl_run "$script" cl1 'true')
if [[ "$rc" == 0 && ! -e "$tmp/work/cl" ]] && grep -q 'removed cl ' "$tmp/cl1.err"; then
	ok "--cleanup-on-success removes the lane after a command that exits 0"
else
	bad "--cleanup-on-success after success (rc $rc): lane $([[ -e "$tmp/work/cl" ]] && echo kept || echo gone): $(tr '\n' '|' <"$tmp/cl1.err")"
fi
rc=$(cl_run "$script" cl2 'exit 3')
if [[ "$rc" == 3 && -d "$tmp/work/cl" ]] && grep -q 'kept /work/cl on mock:runner for inspection: the command exited 3' "$tmp/cl2.err"; then
	ok "--cleanup-on-success keeps the lane of a failing command, status kept"
else
	bad "--cleanup-on-success after failure (rc $rc): $(tr '\n' '|' <"$tmp/cl2.err")"
fi
cl_holder=""
cleanup_cl_holder() {
	if [[ -n "${cl_holder:-}" ]]; then
		kill "$cl_holder" 2>/dev/null || true
		wait "$cl_holder" 2>/dev/null || true
		cl_holder=""
	fi
}
trap 'cleanup_cl_holder; rm -rf "$tmp"' EXIT
(cd "$tmp/work/cl/src" && exec sleep 60) </dev/null >/dev/null 2>&1 &
cl_holder=$!
sleep 0.3
rc=$(cl_run "$script" cl3 'true')
cleanup_cl_holder
if [[ "$rc" == 0 && -d "$tmp/work/cl" ]] && grep -q 'kept cl: .*in use' "$tmp/cl3.err"; then
	ok "--cleanup-on-success keeps a lane another process is using"
else
	bad "--cleanup-on-success with a user (rc $rc): $(tr '\n' '|' <"$tmp/cl3.err")"
fi
# A mutant copy runs from $tmp, and --cleanup-on-success reads the sweep beside
# the running script.
cp "$here/runner-lane-sweep.sh" "$tmp/runner-lane-sweep.sh"
if mutant cleanup-any-status 's/^\tif \[\[ "\$rc" -eq 0 \]\]; then$/\tif true; then/'; then
	rc=$(cl_run "$tmp/cleanup-any-status.sh" cm1 'exit 3')
	if [[ ! -d "$tmp/work/cl" ]]; then ok "mutation cleanup-any-status: the failing-command cell fails"; else bad "mutation cleanup-any-status: the lane survived"; fi
fi
rm -rf "$tmp/work/cl"

# ── #19552: short TMPDIR alignment with GOTMPDIR=/wtgt on Go 1.24.9 ───────
long_lane="wt-19552-very-long-lane-name"
mkdir -p "$tmp/work/$long_lane/src" "$tmp/work/$long_lane/tmp" "$tmp/wtgt" "$tmp/wtgt-ro"
chmod 0555 "$tmp/wtgt-ro"
trap 'chmod 0755 "$tmp/wtgt-ro" 2>/dev/null || true; cleanup_cl_holder; rm -rf "$tmp"' EXIT
: >"$tmp/wtgt-blocker"
wtgt_env_run() {
	local under=$1 tag=$2 mock_wtgt=$3 rc=0
	(cd "$tmp/repo" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_WTGT="$mock_wtgt" \
		bash "$under" --runner mock:runner --name "$long_lane" --no-sync -- \
		'printf "%s %s\n" "$TMPDIR" "$GOTMPDIR"') \
		>"$tmp/$tag.out" 2>"$tmp/$tag.err" || rc=$?
	echo "$rc"
}
expected_wtgt_id=$(printf '%s' "$long_lane" | sha256sum | cut -c1-8)
expected_wtgt_dir="$tmp/wtgt/$expected_wtgt_id"
rc=$(wtgt_env_run "$script" wtgt-short "$tmp/wtgt")
strip_own "$tmp/wtgt-short.out"
if [[ "$rc" == 0 && "$(cat "$tmp/wtgt-short.out.cmd")" == "$expected_wtgt_dir $expected_wtgt_dir" ]]; then
	ok "#19552/#20400: writable /wtgt aligns TMPDIR and GOTMPDIR to short per-lane /wtgt/<8hex> ($expected_wtgt_id)"
else
	bad "#19552/#20400: writable /wtgt (rc $rc) got '$(cat "$tmp/wtgt-short.out.cmd")', want '$expected_wtgt_dir $expected_wtgt_dir'"
fi
# #20400: --cleanup-on-success reclaims the per-lane /wtgt/<8hex> scratch subdir too.
echo "residue" >"$expected_wtgt_dir/go-build-leak"
rc_cl=0
(cd "$tmp/repo" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_WTGT="$tmp/wtgt" \
	bash "$script" --runner mock:runner --name "$long_lane" --no-sync --cleanup-on-success -- 'true') >"$tmp/wtgt-cleanup.out" 2>&1 || rc_cl=$?
if [[ "$rc_cl" == 0 && ! -e "$expected_wtgt_dir" ]]; then
	ok "#20400: --cleanup-on-success reclaims per-lane /wtgt/<8hex> scratch directory"
else
	bad "#20400: --cleanup-on-success left $expected_wtgt_dir behind (rc=$rc_cl): $(cat "$tmp/wtgt-cleanup.out")"
fi
mkdir -p "$tmp/work/$long_lane/src" "$tmp/work/$long_lane/tmp"
# #20400: a symlink at /wtgt/<8hex> must NOT be chmodded or used for TMPDIR/GOTMPDIR.
sym_target="$tmp/wtgt-sym-target"
mkdir -p "$sym_target"
chmod 0700 "$sym_target"
ln -s "$sym_target" "$expected_wtgt_dir"
rc_sym=$(wtgt_env_run "$script" wtgt-symlink "$tmp/wtgt")
strip_own "$tmp/wtgt-symlink.out"
sym_mode=$(stat -c '%a' "$sym_target")
rm -f "$expected_wtgt_dir"
if [[ "$rc_sym" == 0 && "$(cat "$tmp/wtgt-symlink.out.cmd")" == "$tmp/work/$long_lane/tmp $tmp/work/$long_lane/tmp" && "$sym_mode" == "700" ]]; then
	ok "#20400: symlinked /wtgt/<8hex> is refused (falls back to /work/<lane>/tmp without chmodding target)"
else
	bad "#20400: symlinked /wtgt/<8hex> (rc=$rc_sym mode=$sym_mode out='$(cat "$tmp/wtgt-symlink.out.cmd")')"
fi
rc=$(wtgt_env_run "$script" wtgt-fallback "$tmp/wtgt-blocker/wtgt")
strip_own "$tmp/wtgt-fallback.out"
if [[ "$rc" == 0 && "$(cat "$tmp/wtgt-fallback.out.cmd")" == "$tmp/work/$long_lane/tmp $tmp/work/$long_lane/tmp" ]]; then
	ok "#19552: uncreatable /wtgt falls back both TMPDIR and GOTMPDIR cleanly to /work/<lane>/tmp"
else
	bad "#19552: uncreatable /wtgt fallback (rc $rc) got '$(cat "$tmp/wtgt-fallback.out.cmd")', want '$tmp/work/$long_lane/tmp $tmp/work/$long_lane/tmp'"
fi
if [[ "$(id -u)" -ne 0 ]]; then
	rc=$(wtgt_env_run "$script" wtgt-ro "$tmp/wtgt-ro")
	strip_own "$tmp/wtgt-ro.out"
	if [[ "$rc" == 0 && "$(cat "$tmp/wtgt-ro.out.cmd")" == "$tmp/work/$long_lane/tmp $tmp/work/$long_lane/tmp" ]]; then
		ok "#19552: read-only /wtgt (0555) falls back both TMPDIR and GOTMPDIR cleanly to /work/<lane>/tmp"
	else
		bad "#19552: read-only /wtgt fallback (rc $rc) got '$(cat "$tmp/wtgt-ro.out.cmd")', want '$tmp/work/$long_lane/tmp $tmp/work/$long_lane/tmp'"
	fi
fi
if mutant no-short-tmpdir 's|if \[ -d /wtgt \] && \[ ! -L /wtgt \] && \[ -w /wtgt \]; then _wtgt_lane=.*fi; fi; fi; ||'; then
	rc=$(wtgt_env_run "$tmp/no-short-tmpdir.sh" wtgt-mut "$tmp/wtgt")
	strip_own "$tmp/wtgt-mut.out"
	if [[ "$rc" == 0 && "$(cat "$tmp/wtgt-mut.out.cmd")" == "$tmp/work/$long_lane/tmp $tmp/work/$long_lane/tmp" ]]; then
		ok "mutation no-short-tmpdir: the #19552 short-TMPDIR alignment cell fails (reverts to /work/<lane>/tmp)"
	else
		bad "mutation no-short-tmpdir: unexpected rc=$rc out='$(cat "$tmp/wtgt-mut.out.cmd")'"
	fi
fi
chmod 0755 "$tmp/wtgt-ro" 2>/dev/null || true

# ── #19411: --root & non-root pgrp teardown, lock ordering & guards ───────
# 1. --root command that spawns a SIGTERM-ignoring grandchild (which installs
#    trap "" TERM, atomically publishes its PID, and execs sleep 60) and waits
#    for the PID file before exiting 0: supervisor must kill it via SIGKILL.
reset_state
rm -f "$tmp/work/lane/tmp/root-gc.pid" "$tmp/work/lane/tmp/root-gc.pid.tmp"
# shellcheck disable=SC2016 # inner shell expands $$ on the runner
rgc_rc=$(pause_run "$script" pgrp-root-exit \
	'bash -c "trap \"\" TERM; printf \"%s\n\" \"\$\$\" >/work/lane/tmp/root-gc.pid.tmp && mv /work/lane/tmp/root-gc.pid.tmp /work/lane/tmp/root-gc.pid; exec sleep 60" </dev/null >/dev/null 2>&1 & n=0; while [ ! -s /work/lane/tmp/root-gc.pid ] && [ $n -lt 100 ]; do sleep 0.05; n=$((n + 1)); done; [ -s /work/lane/tmp/root-gc.pid ] || exit 9; exit 0' \
	--root)
rgc_pid=$(cat "$tmp/work/lane/tmp/root-gc.pid" 2>/dev/null || true)
if [[ "$rgc_rc" == 0 && "$rgc_pid" =~ ^[0-9]+$ ]] && ! kill -0 "$rgc_pid" 2>/dev/null; then
	ok "#19411: --root normal exit tears down SIGTERM-ignoring grandchild (pid $rgc_pid)"
else
	[[ "$rgc_pid" =~ ^[0-9]+$ ]] && kill -KILL "$rgc_pid" 2>/dev/null || true
	bad "#19411: --root normal exit left grandchild alive (rc=$rgc_rc pid=${rgc_pid:-none}): $(tr '\n' '|' <"$tmp/pgrp-root-exit.err")"
fi

# term_pgrp_cell <script> <tag> <root|user>: launches a run whose grandchild
# installs trap "" TERM, atomically writes its PID, and execs sleep 60; sends
# TERM to vm-test-run.sh (mock incus SIGKILLs -$child, simulating disconnect).
# Sets term_rc, term_gc, term_dead (1 if grandchild died, 0 if leaked).
term_pgrp_cell() {
	local sc=$1 tag=$2 mode=$3 pidf="$tmp/work/lane/tmp/${2}-gc.pid"
	local extra=()
	[[ "$mode" == root ]] && extra=(--root)
	reset_state
	rm -f "$pidf" "${pidf}.tmp"
	local inner_cmd
	inner_cmd="bash -c 'trap \"\" TERM; printf \"%s\n\" \"\$\$\" >\"/work/lane/tmp/${tag}-gc.pid.tmp\" && mv \"/work/lane/tmp/${tag}-gc.pid.tmp\" \"/work/lane/tmp/${tag}-gc.pid\"; exec sleep 60' </dev/null >/dev/null 2>&1 & sleep 60"
	(cd "$tmp/repo" && exec env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" \
		bash "$sc" --runner mock:runner --name lane --no-sync "${extra[@]}" -- "$inner_cmd") \
		>"$tmp/$tag.out" 2>"$tmp/$tag.err" &
	local vmtr_pid=$!
	for _ in $(seq 100); do [[ -s "$pidf" ]] && break; sleep 0.05; done
	term_gc=$(cat "$pidf" 2>/dev/null || true)
	kill -TERM "$vmtr_pid" 2>/dev/null || true
	term_rc=0
	wait "$vmtr_pid" || term_rc=$?
	term_dead=0
	if [[ "$term_gc" =~ ^[0-9]+$ ]]; then
		for _ in $(seq 30); do
			if ! kill -0 "$term_gc" 2>/dev/null; then
				term_dead=1
				break
			fi
			sleep 0.1
		done
	fi
}

cleanup_leaked_pgrp() {
	local pid=$1 pg=
	[[ "$pid" =~ ^[0-9]+$ ]] || return 0
	pg=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ' || true)
	[[ "$pg" =~ ^[0-9]+$ ]] && kill -KILL -- "-$pg" 2>/dev/null || true
	kill -KILL "$pid" 2>/dev/null || true
}

# 2. --root TERM/disconnect: PR_SET_PDEATHSIG in pgrp_run_py tears down the
#    SIGTERM-ignoring grandchild.
term_pgrp_cell "$script" pgrp-root-term root
if [[ "$term_rc" == 143 && "$term_gc" =~ ^[0-9]+$ && "$term_dead" == 1 ]]; then
	ok "#19411: --root TERM/disconnect tears down SIGTERM-ignoring grandchild via PR_SET_PDEATHSIG (pid $term_gc)"
else
	cleanup_leaked_pgrp "$term_gc"
	bad "#19411: --root TERM/disconnect left grandchild alive (rc=$term_rc pid=${term_gc:-none}): $(tr '\n' '|' <"$tmp/pgrp-root-term.err")"
fi

# 2b. RED-on-revert mutant: removing PR_SET_PDEATHSIG leaks the grandchild.
if mutant no-pdeathsig 's/libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0)/pass/'; then
	term_pgrp_cell "$tmp/no-pdeathsig.sh" pgrp-root-nopd root
	if [[ "$term_rc" == 143 && "$term_gc" =~ ^[0-9]+$ && "$term_dead" == 0 ]]; then
		cleanup_leaked_pgrp "$term_gc"
		ok "mutation no-pdeathsig: --root TERM/disconnect leaked grandchild (pid $term_gc)"
	else
		cleanup_leaked_pgrp "$term_gc"
		bad "mutation no-pdeathsig: defect did not show (rc=$term_rc pid=${term_gc:-none} dead=$term_dead)"
	fi
fi

# 3. Non-root TERM/disconnect with su --session-command: killing su's pgrp
#    kills -bash and triggers PR_SET_PDEATHSIG in pgrp_run_py.
term_pgrp_cell "$script" pgrp-user-term user
if [[ "$term_rc" == 143 && "$term_gc" =~ ^[0-9]+$ && "$term_dead" == 1 ]]; then
	ok "#19411: non-root TERM/disconnect (su --session-command) tears down SIGTERM-ignoring grandchild (pid $term_gc)"
else
	cleanup_leaked_pgrp "$term_gc"
	bad "#19411: non-root TERM/disconnect left grandchild alive (rc=$term_rc pid=${term_gc:-none}): $(tr '\n' '|' <"$tmp/pgrp-user-term.err")"
fi

# 3b. RED-on-revert mutant: reverting su --session-command to su -c (which
#     calls setsid(2) in util-linux su) insulates -bash and leaks grandchild.
# shellcheck disable=SC2016 # a sed program: the $ is literal
if mutant no-session-command 's/su - runner --session-command "${stream_prefix}/su - runner -c "${stream_prefix}/'; then
	term_pgrp_cell "$tmp/no-session-command.sh" pgrp-user-suc user
	if [[ "$term_rc" == 143 && "$term_gc" =~ ^[0-9]+$ && "$term_dead" == 0 ]]; then
		cleanup_leaked_pgrp "$term_gc"
		ok "mutation no-session-command: su -c insulated child session and leaked grandchild (pid $term_gc)"
	else
		cleanup_leaked_pgrp "$term_gc"
		bad "mutation no-session-command: defect did not show (rc=$term_rc pid=${term_gc:-none} dead=$term_dead)"
	fi
fi

# 4. Same-lane --root overlap (barrier-driven, zero fixed sleeps): two
#    overlapping --root runs on the SAME lane serialize on the per-lane lock
#    BEFORE /run/xpf-root-lane.lock without ABBA deadlock.
reset_state
sr_ready="$tmp/sr-ready"
sr_go="$tmp/sr-go"
rm -f "$sr_ready" "$sr_go"
(pause_run "$script" same-root-a \
	"touch '${sr_ready}'; n=0; while [ ! -e '${sr_go}' ] && [ \$n -lt 150 ]; do sleep 0.05; n=\$((n + 1)); done; echo a-done" \
	--root >/dev/null) &
sr_a=$!
for _ in $(seq 100); do [[ -e "$sr_ready" ]] && break; sleep 0.05; done
(pause_run "$script" same-root-b 'echo b-done' --root >/dev/null) &
sr_b=$!
for _ in $(seq 100); do
	grep -q '^vm-test-run: waiting for per-lane lock on mock:runner:lane ' "$tmp/same-root-b.err" 2>/dev/null && break
	! kill -0 "$sr_b" 2>/dev/null && break
	sleep 0.05
done
touch "$sr_go"
wait "$sr_a" || true
wait "$sr_b" || true
sr_a_rc=$(cat "$tmp/same-root-a.rc" 2>/dev/null || echo missing)
sr_b_rc=$(cat "$tmp/same-root-b.rc" 2>/dev/null || echo missing)
if [[ -e "$sr_ready" && "$sr_a_rc" == 0 && "$sr_b_rc" == 0 ]] &&
	grep -q '^vm-test-run: waiting for per-lane lock on mock:runner:lane ' "$tmp/same-root-b.err" &&
	grep -qx 'a-done' "$tmp/same-root-a.out" && grep -qx 'b-done' "$tmp/same-root-b.out"; then
	ok "#19411: same-lane --root overlap serializes on per-lane lock without deadlock"
else
	bad "#19411: same-lane --root overlap (ready=$([[ -e "$sr_ready" ]] && echo yes || echo no) a_rc=$sr_a_rc b_rc=$sr_b_rc): B=[$(tr '\n' '|' <"$tmp/same-root-b.err")]"
fi

# 5. Nested same-lane refusal (XPF_VMTR_LANE_LOCKS), symlink lock/owner
#    refusal, and XPF_TEST_RUNNER_WAIT_S exit 75 timeout.
rm -f "$marker"
lane_key=$(printf '%s\0%s' 'mock:runner' 'lane' | sha256sum | cut -c1-16)
nest_lane_rc=$(pause_run "$script" lane-nested 'touch /work/lane/tmp/ran-19142' -- XPF_VMTR_LANE_LOCKS="$lane_key")
if [[ "$nest_lane_rc" == 2 && ! -e "$marker" ]] && grep -q '^vm-test-run: refusing a nested run on mock:runner:lane' "$tmp/lane-nested.err"; then
	ok "#19411: nested same-lane run (XPF_VMTR_LANE_LOCKS) is refused (status 2), command never runs"
else
	bad "#19411: nested same-lane run (rc=$nest_lane_rc): $(tr '\n' '|' <"$tmp/lane-nested.err")"
fi

sym_dir="$tmp/locks-sym"
mkdir -p "$sym_dir"
expected_lock="$sym_dir/lane-mock_runner-lane-${lane_key}.lock"
ln -s "$tmp/symlink-target-lock" "$expected_lock"
rm -f "$marker"
sym_rc=$(pause_run "$script" lane-symlock 'touch /work/lane/tmp/ran-19142' -- XPF_VMTR_LOCK_DIR="$sym_dir")
if [[ "$sym_rc" == 2 && ! -e "$marker" ]] && grep -q '^vm-test-run: refusing symlink per-lane lock' "$tmp/lane-symlock.err"; then
	ok "#19411: symlink per-lane lock file is refused (status 2), command never runs"
else
	bad "#19411: symlink lock file (rc=$sym_rc): $(tr '\n' '|' <"$tmp/lane-symlock.err")"
fi
rm -f "$expected_lock"
ln -s "$tmp/symlink-target-owner" "${expected_lock}.owner"
rm -f "$marker"
symo_rc=$(pause_run "$script" lane-symowner 'touch /work/lane/tmp/ran-19142' -- XPF_VMTR_LOCK_DIR="$sym_dir")
if [[ "$symo_rc" == 2 && ! -e "$marker" ]] && grep -q '^vm-test-run: refusing symlink per-lane lock or owner file' "$tmp/lane-symowner.err"; then
	ok "#19411: symlink per-lane owner file is refused (status 2), command never runs"
else
	bad "#19411: symlink owner file (rc=$symo_rc): $(tr '\n' '|' <"$tmp/lane-symowner.err")"
fi
rm -f "${expected_lock}.owner"

to_dir="$tmp/locks-timeout"
mkdir -p "$to_dir"
to_lock="$to_dir/lane-mock_runner-lane-${lane_key}.lock"
to_ready="$tmp/to-lock-ready"
to_go="$tmp/to-lock-go"
rm -f "$to_ready" "$to_go" "$marker"
(exec 8>>"$to_lock" && flock 8 && touch "$to_ready" && while [[ ! -e "$to_go" ]]; do sleep 0.05; done) &
to_holder=$!
for _ in $(seq 100); do [[ -e "$to_ready" ]] && break; sleep 0.05; done
to_rc=$(pause_run "$script" lane-timeout 'touch /work/lane/tmp/ran-19142' -- XPF_VMTR_LOCK_DIR="$to_dir" XPF_TEST_RUNNER_WAIT_S=1)
touch "$to_go"
wait "$to_holder" || true
if [[ "$to_rc" == 75 && ! -e "$marker" ]] && grep -q '^vm-test-run: timed out after 1s waiting for per-lane lock' "$tmp/lane-timeout.err"; then
	ok "#19411: per-lane lock timeout honors XPF_TEST_RUNNER_WAIT_S and exits 75 without running command"
else
	bad "#19411: per-lane lock timeout (rc=$to_rc): $(tr '\n' '|' <"$tmp/lane-timeout.err")"
fi
reset_state

# ── #20574: unstaged tracked deletions/renames sync cleanly; local tar error distinct ──
u_repo="$tmp/repo-20574"
mkdir -p "$u_repo" "$tmp/work/lane20574/src" "$tmp/work/lane20574/tmp"
git init -q "$u_repo"
git -C "$u_repo" config user.email test@invalid
git -C "$u_repo" config user.name test
echo keep >"$u_repo/keep.txt"
echo gone >"$u_repo/gone.txt"
echo orig >"$u_repo/oldname.txt"
ln -s nonexistent-target "$u_repo/dangling.lnk"
git -C "$u_repo" add keep.txt gone.txt oldname.txt dangling.lnk
git -C "$u_repo" commit -q -m init

# Baseline sync captures all 4 tracked paths including the dangling symlink.
u_rc=0
(cd "$u_repo" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_SYNC_CAPTURE="$tmp/u20574-base.tar" \
	bash "$script" --runner mock:runner --name lane20574 -- 'true') >"$tmp/u20574-base.out" 2>&1 || u_rc=$?
base_list=$(tar -tf "$tmp/u20574-base.tar" 2>/dev/null | sort | tr '\n' ' ')
if [[ "$u_rc" == 0 && "$base_list" == "dangling.lnk gone.txt keep.txt oldname.txt " ]]; then
	ok "#20574: baseline sync archives tracked files and dangling symlink"
else
	bad "#20574: baseline sync failed (rc=$u_rc list='$base_list'): $(cat "$tmp/u20574-base.out")"
fi

# Unstaged rm + unstaged mv (no git rm / git add): must sync cleanly with removed paths omitted.
rm "$u_repo/gone.txt"
mv "$u_repo/oldname.txt" "$u_repo/newname.txt"
u_rc=0
(cd "$u_repo" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_SYNC_CAPTURE="$tmp/u20574-del.tar" \
	bash "$script" --runner mock:runner --name lane20574 -- 'true') >"$tmp/u20574-del.out" 2>&1 || u_rc=$?
del_list=$(tar -tf "$tmp/u20574-del.tar" 2>/dev/null | sort | tr '\n' ' ')
if [[ "$u_rc" == 0 && "$del_list" == "dangling.lnk keep.txt newname.txt " ]]; then
	ok "#20574: unstaged tracked deletion and rename sync cleanly and omit removed paths"
else
	bad "#20574: unstaged deletion/rename failed (rc=$u_rc list='$del_list'): $(cat "$tmp/u20574-del.out")"
fi

# Real local tar error (unreadable file, non-root): distinct local archive refusal, not #19134 runner error.
if [[ "$(id -u)" -ne 0 ]]; then
	echo secret >"$u_repo/unreadable.txt"
	chmod 000 "$u_repo/unreadable.txt"
	u_rc=0
	(cd "$u_repo" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_SYNC_CAPTURE="$tmp/u20574-err.tar" \
		bash "$script" --runner mock:runner --name lane20574 -- 'true') >"$tmp/u20574-tarerr.out" 2>&1 || u_rc=$?
	chmod 0644 "$u_repo/unreadable.txt"
	rm -f "$u_repo/unreadable.txt"
	if [[ "$u_rc" == 2 ]] && grep -q 'local archive failed while syncing' "$tmp/u20574-tarerr.out" &&
		! grep -q '#19134' "$tmp/u20574-tarerr.out"; then
		ok "#20574: genuine local tar error fails closed with local-archive diagnostic (not #19134)"
	else
		bad "#20574: genuine local tar error (rc=$u_rc): $(cat "$tmp/u20574-tarerr.out")"
	fi
fi

# Fail-on-revert mutant: dropping os.path.lexists breaks unstaged deletion sync again.
if mutant no-lexists-filter 's/if p and os\.path\.lexists(p):/if p:/'; then
	u_rc=0
	(cd "$u_repo" && env PATH="$tmp/bin:$PATH" MOCK_ROOT="$tmp" MOCK_SYNC_CAPTURE="$tmp/u20574-mut.tar" \
		bash "$tmp/no-lexists-filter.sh" --runner mock:runner --name lane20574 -- 'true') >"$tmp/u20574-mut.out" 2>&1 || u_rc=$?
	if [[ "$u_rc" == 2 ]]; then
		ok "mutation no-lexists-filter: unstaged tracked deletion fails sync again (rc=2)"
	else
		bad "mutation no-lexists-filter: expected rc=2, got $u_rc: $(cat "$tmp/u20574-mut.out")"
	fi
fi

echo "vm-test-run selftest: ${pass} passed, ${fail} failed, ${skip} skipped"
[[ "$fail" -eq 0 ]]
