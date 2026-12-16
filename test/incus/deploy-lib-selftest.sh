#!/usr/bin/env bash
# Self-test for test/incus/deploy-lib.sh (#2162/#2176). Runs WITHOUT incus or a
# live VM by mocking `incus exec` / `incus file push` against a local fake-VM
# rootfs ($FAKE_VM), so the reconciliation + sha-verify logic is exercised
# end-to-end. No cluster, no lock, no network.
#
# Usage: ./test/incus/deploy-lib-selftest.sh   (rc 0 = all pass)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Minimal info/warn/die the lib depends on. die exits non-zero (the whole point
# of the HARD-fail behavior), so tests that EXPECT a die run the call in a
# subshell and assert on the exit code.
info() { echo "  info: $*"; }
warn() { echo "  warn: $*" >&2; }
die()  { echo "  die: $*" >&2; exit 1; }

# shellcheck source=deploy-lib.sh
source "${SCRIPT_DIR}/deploy-lib.sh"

PASS=0
FAIL=0
ok()   { echo "PASS: $1"; PASS=$((PASS + 1)); }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

# ── Fake VM + incus mock ──────────────────────────────────────────────
# FAKE_VM is a directory that stands in for the VM rootfs. The mock maps
# absolute remote paths under it. A small state file controls dynamic answers
# (MainPID, ExecStart path) the filesystem alone cannot express.
FAKE_VM=""
FAKE_MAINPID="0"
FAKE_HELPER_PIDS=""
FAKE_EXECSTART="/usr/local/sbin/xpfd"
# #6493: verdict the fake `xpfd verify-dataplane` probe returns, and an ordered
# log of every incus call the lib made. The log is what lets a test assert what
# did NOT happen (no stop, no push to /usr/local/sbin) on the REJECT path — the
# ordering invariant the pre-flight exists to hold.
FAKE_VERIFY_RC=0
FAKE_UID=0
FAKE_HELPER_SYMLINK=0
FAKE_HELPER_LINK_UID=0
# A FILE, not an array: every call under test runs in a subshell (die() exits,
# so the rc has to be caught), and an array mutated in a subshell is discarded
# on return. A file survives, so "what did NOT happen" is still assertable
# after the abort.
FAKE_CALL_LOG=""
# #10026: verdict the fake `apt-get install` returns (0 = installed), and the
# file-backed mktemp sequence. The sequence MUST be file-backed (cf.
# CLI_IDX_FILE): _fake_exec runs in a command-substitution subshell, so a
# variable counter would stick at 0 and every slot would collide — the exact
# fixture defect that would blind the re-push regression cell.
# Rejecting an existing target models the Incus same-name re-push collision.
FAKE_REJECT_EXISTING=0
FAKE_MKTEMP_SEQ=""
# #18544: the fragment systemd has LOADED for each unit, one file per unit in
# this directory. Like FAKE_MKTEMP_SEQ it lives on disk, for the same subshell
# reason. It changes only on fake_systemd_boot and `systemctl daemon-reload`,
# never when a unit file is written or removed. That gap lets a cell catch a
# reconcile that edits the disk but forgets to reload. The directory exists
# only after a cell calls fake_systemd_boot, so other cells' daemon-reloads
# leave the fake VM tree untouched.
FAKE_SYSTEMD_DIR=""
FAKE_SYSTEMD_UNITS=(xpfd.service xpf-transit-closed.service xpf-input-closed.service)
# A remote path that the fake `rm`/`mv` reports as moved or removed but leaves
# in place. A removal that reports success says nothing about the unit systemd
# has loaded.
FAKE_REMOVE_NOOP_PATH=""
# "<unit>=<state>": systemd REJECTS that unit's packaged file and reports
# <state> (e.g. bad-setting, as for a directive the node's systemd does not
# know). It applies only while the packaged file is the loaded one.
FAKE_LOADSTATE_OVERRIDE=""
# When set to N, the Nth and every later `systemctl daemon-reload` fails
# (rc 1) and reloads nothing. The count lives in a file (subshells).
FAKE_RELOAD_FAIL_FROM=""

setup_fake_vm() {
	FAKE_VM=$(mktemp -d)
	FAKE_MAINPID="0"
	FAKE_HELPER_PIDS=""
	FAKE_EXECSTART="/usr/local/sbin/xpfd"
	FAKE_VERIFY_RC=0
	FAKE_UID=0
	FAKE_HELPER_SYMLINK=0
	FAKE_HELPER_LINK_UID=0
	FAKE_CALL_LOG=$(mktemp)
	FAKE_APT_RC=0
	FAKE_REJECT_EXISTING=0
	FAKE_MKTEMP_SEQ=$(mktemp)
	printf '0' > "$FAKE_MKTEMP_SEQ"
	FAKE_SYSTEMD_DIR="$FAKE_VM/run/fake-systemd"
	FAKE_REMOVE_NOOP_PATH=""
	FAKE_LOADSTATE_OVERRIDE=""
	FAKE_RELOAD_FAIL_FROM=""
	mkdir -p "$FAKE_VM/usr/local/sbin" "$FAKE_VM/etc/systemd/system" "$FAKE_VM/tmp"
}

# _fake_systemd_resolve <unit> prints the fragment systemd would load for
# <unit> from the fake disk right now, in unit search-path order: /etc, then
# /run/systemd/system and /usr/local/lib (both of which /etc outranks), then
# the package dirs. A symlink counts, as a mask or alias does for systemd. It
# prints nothing when no unit exists.
_fake_systemd_resolve() {
	local d
	for d in etc/systemd/system run/systemd/system usr/local/lib/systemd/system \
		usr/lib/systemd/system lib/systemd/system; do
		if [[ -e "$FAKE_VM/$d/$1" || -L "$FAKE_VM/$d/$1" ]]; then
			printf '/%s/%s\n' "$d" "$1"
			return 0
		fi
	done
}

# _fake_systemd_reload: re-read the disk for every modeled unit.
_fake_systemd_reload() {
	local u
	mkdir -p "$FAKE_SYSTEMD_DIR"
	for u in "${FAKE_SYSTEMD_UNITS[@]}"; do
		_fake_systemd_resolve "$u" >"$FAKE_SYSTEMD_DIR/$u.fragment"
	done
}

# fake_systemd_boot: systemd loads whatever units the fake disk holds now.
fake_systemd_boot() { _fake_systemd_reload; }

# fake_systemd_loaded <unit>: the fragment systemd currently has loaded.
fake_systemd_loaded() {
	cat "$FAKE_SYSTEMD_DIR/$1.fragment" 2>/dev/null
}

# fake_systemd_set_loaded <unit> <path>: model a stale load.
fake_systemd_set_loaded() {
	printf '%s\n' "$2" >"$FAKE_SYSTEMD_DIR/$1.fragment"
}

# _fake_systemd_loadstate <unit>: LoadState for the loaded fragment.
_fake_systemd_loadstate() {
	local frag
	frag=$(fake_systemd_loaded "$1")
	if [[ -z "$frag" ]]; then
		echo not-found
	elif [[ "$(readlink "$FAKE_VM$frag" 2>/dev/null)" == /dev/null ]]; then
		echo masked
	elif [[ "$FAKE_LOADSTATE_OVERRIDE" == "$1="* && ( "$frag" == /usr/lib/* || "$frag" == /lib/* ) ]]; then
		echo "${FAKE_LOADSTATE_OVERRIDE#*=}"
	else
		echo loaded
	fi
}

# fake_calls_contain <extended-regex> — did any recorded incus call match?
fake_calls_contain() {
	[[ -n "$FAKE_CALL_LOG" ]] && grep -qE "$1" "$FAKE_CALL_LOG" 2>/dev/null
}

teardown_fake_vm() {
	[[ -n "$FAKE_VM" && -d "$FAKE_VM" ]] && rm -rf "$FAKE_VM"
	FAKE_VM=""
	[[ -n "$FAKE_CALL_LOG" ]] && rm -f "$FAKE_CALL_LOG"
	FAKE_CALL_LOG=""
	FAKE_HELPER_PIDS=""
	FAKE_REJECT_EXISTING=0
	[[ -n "$FAKE_MKTEMP_SEQ" ]] && rm -f "$FAKE_MKTEMP_SEQ"
	FAKE_MKTEMP_SEQ=""
	FAKE_SYSTEMD_DIR=""
	FAKE_REMOVE_NOOP_PATH=""
	FAKE_LOADSTATE_OVERRIDE=""
	FAKE_RELOAD_FAIL_FROM=""
}

# incus mock: supports `incus exec <inst> -- <cmd...>` and
# `incus file push <local> <inst>/<path> [--mode m]`. <inst> is ignored
# (single fake VM). All paths resolve under $FAKE_VM.
incus() {
	# Record BEFORE dispatch so a call that dies/returns non-zero is still in
	# the log (the REJECT path's assertions read it).
	[[ -n "$FAKE_CALL_LOG" ]] && printf '%s\n' "$*" >> "$FAKE_CALL_LOG"
	local verb="$1"; shift
	case "$verb" in
	exec)
		# Like the real client, `incus exec` without -n reads its stdin (#9683).
		# Inside a `while read ... done <<<"$list"` loop that drains the rest of
		# the list, so the loop body runs once. Emulate it, or every cell here is
		# blind to a lib call that forgets -n. The drain never blocks: it reads
		# only input that is already there, and it leaves a terminal alone.
		local drain=1
		while [[ "$1" == -* && "$1" != "--" ]]; do
			[[ "$1" == "-n" || "$1" == "--disable-stdin" ]] && drain=0
			shift
		done
		shift          # instance name
		[[ "$1" == "--" ]] && shift
		if (( drain )) && [[ ! -t 0 ]]; then
			while read -r -t 0 _ && IFS= read -r _; do :; done
		fi
		_fake_exec "$@"
		;;
	file)
		local sub="$1"; shift
		case "$sub" in
		push)
			local src="$1" dst="$2"
			# dst is "<inst>/usr/local/sbin/xpfd" — strip the inst prefix.
			local rel="${dst#*/}"          # drop up to first slash => path after inst
			local target="$FAKE_VM/$rel"
			mkdir -p "$(dirname "$target")"
			# Mirror `incus file push` over a dangling symlink: it fails.
			if [[ -L "$target" && ! -e "$target" ]]; then
				echo "Error: push through dangling symlink $target" >&2
				return 1
			fi
			# Incus rejects an existing fixed destination in the same way the
			# live validation did for a same-name re-push (#10026).
			if [[ "${FAKE_REJECT_EXISTING:-0}" == "1" && -e "$target" ]]; then
				echo "Error: target already exists $target" >&2
				return 1
			fi
			cp -f "$src" "$target"
			;;
		*) echo "unsupported incus file $sub" >&2; return 2 ;;
		esac
		;;
	*) echo "unsupported incus verb $verb" >&2; return 2 ;;
	esac
}

# _fake_exec runs a remote command against the fake VM. It special-cases the
# few commands the lib issues; bash -c bodies are rewritten to operate under
# $FAKE_VM, and systemctl/sha256sum/test/rm/readlink are intercepted.
_fake_exec() {
	# Reconstruct argv. The lib calls:
	#   test -f <path>
	#   rm -f <path>
	#   bash -c '<script>'
	#   systemctl daemon-reload
	#   systemctl show -p ExecStart --value xpfd  (via bash -c "... sed ...")
	#   sha256sum <path>
	case "$1" in
	cli)
		# #6591: `cli -c "<command>"`. Every invocation is appended to
		# $CLI_LOG so a test can assert the ISSUED SEQUENCE (reset ->
		# transfer -> reset), and `show chassis cluster status` is answered
		# from $CLI_STATUS_QUEUE — one line-delimited response per read, the
		# last one repeating. That models the real failure: the first reads
		# after a deploy fail while the daemon settles, later ones succeed.
		shift
		[[ "$1" == "-c" ]] && shift
		local cmd="$1"
		printf '%s\n' "$cmd" >>"$CLI_LOG"
		if [[ "$cmd" == "show chassis cluster status" ]]; then
			_fake_cli_status
			return $?
		fi
		# request ... : succeed silently unless a test says otherwise.
		return "${CLI_REQUEST_RC:-0}"
		;;
	test)
		shift
		# test -f <path>  /  used by deploy_reconcile_stale_pin
		if [[ "$1" == "-f" ]]; then
			[[ -f "$FAKE_VM/${2#/}" ]]
			return $?
		fi
		# test -L <path>  /  deploy_reconcile_unit_shadow's mask guard
		if [[ "$1" == "-L" ]]; then
			[[ -L "$FAKE_VM/${2#/}" ]]
			return $?
		fi
		# test -e <path>  /  its free-/etc-path check before a restore
		if [[ "$1" == "-e" ]]; then
			[[ -e "$FAKE_VM/${2#/}" ]]
			return $?
		fi
		return 2
		;;
	rm)
		shift
		while [[ "${1:-}" == -* ]]; do shift; done
		local remote_path="${1:-}" rel
		[[ -n "$remote_path" && "$remote_path" == /* && "$remote_path" != "/" ]] || return 2
		# #18544: report success and remove nothing for the armed path.
		[[ -n "$FAKE_REMOVE_NOOP_PATH" && "$remote_path" == "$FAKE_REMOVE_NOOP_PATH" ]] && return 0
		rel="${remote_path#/}"
		rm -rf -- "$FAKE_VM/${rel:?}"
		return 0
		;;
	mv)
		# mv -f <src> <dst>, both VM paths (#18544 parks a unit file).
		shift
		[[ "${1:-}" == -f ]] && shift
		local mv_src="${1:-}" mv_dst="${2:-}"
		[[ "$mv_src" == /* && "$mv_dst" == /* ]] || return 2
		[[ -n "$FAKE_REMOVE_NOOP_PATH" && "$mv_src" == "$FAKE_REMOVE_NOOP_PATH" ]] && return 0
		mv -f "$FAKE_VM/${mv_src#/}" "$FAKE_VM/${mv_dst#/}"
		return $?
		;;
	mkdir)
		shift
		[[ "${1:-}" == -p ]] && shift
		[[ "${1:-}" == /* ]] || return 2
		mkdir -p "$FAKE_VM/${1#/}"
		return $?
		;;
	find)
		# find <dir> -mindepth 2 -maxdepth 2 -type l -name <unit>: the
		# install-link scan. Paths come back as VM paths.
		shift
		local find_dir="$1"
		shift
		[[ "$find_dir" == /* ]] || return 2
		[[ -d "$FAKE_VM$find_dir" ]] || return 1
		find "$FAKE_VM$find_dir" "$@" | sed "s|^$FAKE_VM||"
		return 0
		;;
	readlink)
		# readlink <path>: the literal link target, as on the VM.
		shift
		readlink "$FAKE_VM/${1#/}"
		return $?
		;;
	ln)
		# ln -sfn <target> <link>: the target is stored verbatim (a VM path);
		# only the link itself lives under $FAKE_VM.
		shift
		[[ "$1" == "-sfn" ]] || return 2
		local ln_target="$2" ln_link="$3"
		[[ "$ln_link" == /* ]] || return 2
		mkdir -p "$(dirname "$FAKE_VM/${ln_link#/}")"
		ln -sfn "$ln_target" "$FAKE_VM/${ln_link#/}"
		return $?
		;;
	mktemp)
		shift
		local make_dir=0 tmpl seq slot
		while [[ "${1:-}" == -* ]]; do
			[[ "$1" == "-d" ]] && make_dir=1
			shift
		done
		# mktemp <template> — replace the X-run with a file-backed sequence
		# so every call yields a distinct slot (the #10026 property).
		tmpl="${1:-/tmp/tmp.XXXXXXXXXX}"
		seq=$(cat "$FAKE_MKTEMP_SEQ" 2>/dev/null || echo 0)
		seq=$((seq + 1))
		printf '%s' "$seq" > "$FAKE_MKTEMP_SEQ"
		slot=$(sed -E "s/X+/$(printf '%06d' "$seq")/" <<<"$tmpl")
		if (( make_dir )); then
			mkdir -p "$FAKE_VM/${slot#/}"
		else
			mkdir -p "$FAKE_VM/$(dirname "${slot#/}")"
			: > "$FAKE_VM/${slot#/}"
		fi
		printf '%s\n' "$slot"
		return 0
		;;
	apt-get)
		# apt-get install -y --reinstall <slot> — the install step of
		# deploy_install_deb. Succeeds unless a test arms FAKE_APT_RC;
		# the call log records the exact slot installed.
		return "${FAKE_APT_RC:-0}"
		;;
	systemctl)
		shift
		case "$1" in
		daemon-reload)
			# #18544: reload re-reads the disk, but only once a cell has
			# booted the fake systemd (see FAKE_SYSTEMD_DIR).
			if [[ -n "$FAKE_RELOAD_FAIL_FROM" && -d "$FAKE_SYSTEMD_DIR" ]]; then
				local reload_n
				reload_n=$(( $(cat "$FAKE_SYSTEMD_DIR/reload.count" 2>/dev/null || echo 0) + 1 ))
				printf '%s' "$reload_n" >"$FAKE_SYSTEMD_DIR/reload.count"
				(( reload_n >= FAKE_RELOAD_FAIL_FROM )) && return 1
			fi
			if [[ -n "$FAKE_SYSTEMD_DIR" && -d "$FAKE_SYSTEMD_DIR" ]]; then
				_fake_systemd_reload
			fi
			return 0
			;;
		show)
			# systemctl show -p ExecStart --value xpfd  => emit a
			# "{ path=... ; ... }" line; -p MainPID --value => the pid;
			# -p FragmentPath/LoadState --value <unit> => the LOADED
			# fragment and its state (#18544); <unit> is the last arg.
			if [[ "$*" == *FragmentPath* ]]; then
				fake_systemd_loaded "${!#}"
			elif [[ "$*" == *LoadState* ]]; then
				[[ -d "$FAKE_SYSTEMD_DIR" ]] && _fake_systemd_loadstate "${!#}"
			elif [[ "$*" == *ExecStart* ]]; then
				echo "{ path=$FAKE_EXECSTART ; argv[]=$FAKE_EXECSTART ; ... }"
			elif [[ "$*" == *MainPID* ]]; then
				echo "$FAKE_MAINPID"
			fi
			return 0
			;;
		esac
		return 0
		;;
	stat)
		shift
		local stat_uid="$FAKE_UID" followed=0
		if [[ "$1" == "-L" ]]; then
			followed=1
			shift
		fi
		if [[ "$1" == "-c" && "$2" == "%u" && -n "$stat_uid" ]]; then
			if [[ "$FAKE_HELPER_SYMLINK" == "1" && $followed -eq 0 ]]; then
				stat_uid="$FAKE_HELPER_LINK_UID"
			fi
			printf '%s\n' "$stat_uid"
			return 0
		fi
		return 1
		;;
	sha256sum)
		shift
		sha256sum "$FAKE_VM/${1#/}" 2>/dev/null | awk -v p="$1" '{print $1"  "p}'
		return ${PIPESTATUS[0]}
		;;
	bash)
		# bash -c '<script>' — run the script with a tiny shim layer that
		# redirects absolute paths into $FAKE_VM and emulates systemctl/sha256sum
		# for the running-verify body.
		shift
		[[ "$1" == "-c" ]] && shift
		local body="$1"
		_fake_remote_bash "$body"
		return $?
		;;
	esac
	return 0
}

# _fake_remote_bash interprets the specific bash -c bodies the lib sends.
_fake_remote_bash() {
	local body="$1"
	# #6493 pre-flight probe: the body execs `<staged> verify-dataplane`.
	# Answer with the configured verdict. Checked FIRST so the generic
	# fall-through `return 0` at the bottom can never launder a REJECT into a
	# pass (a mock that silently returns 0 for an unrecognized body inverts the
	# result of every REJECT test in this file).
	if [[ "$body" == *"verify-dataplane"* ]]; then
		if [[ "$body" == *"--boot"* ]]; then
			echo "ERROR: deploy pre-flight must never pass --boot (#19418): $body" >&2
			return 99
		fi
		return "$FAKE_VERIFY_RC"
	fi
	# deploy_verify_running_xpfd: effective ExecStart query (systemctl show
	# ExecStart | sed path=). Emit the modeled ExecStart through the same sed
	# the lib applies, so the extraction path is exercised end-to-end.
	if [[ "$body" == *"systemctl show -p ExecStart"* ]]; then
		echo "{ path=$FAKE_EXECSTART ; argv[]=$FAKE_EXECSTART ; ... }" \
			| sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n1
		return 0
	fi
	# deploy_reconcile_stale_pin: rmdir-empty-dir guard
	if [[ "$body" == *"xpfd.service.d"* && "$body" == *rmdir* ]]; then
		local d="$FAKE_VM/etc/systemd/system/xpfd.service.d"
		[ -d "$d" ] && [ -z "$(ls -A "$d" 2>/dev/null)" ] && rmdir "$d"
		return 0
	fi
	# deploy_reconcile_stale_pin: other-ExecStart-override scan
	if [[ "$body" == *"grep -lE"* && "$body" == *ExecStart* ]]; then
		local d="$FAKE_VM/etc/systemd/system/xpfd.service.d"
		[ -d "$d" ] || return 0
		grep -lE "^[[:space:]]*ExecStart[[:space:]]*=" "$d"/*.conf 2>/dev/null || true
		return 0
	fi
	# deploy_reconcile_dangling_sbin: [ -L p ] && [ ! -e p ]
	if [[ "$body" == *"-L"* && "$body" == *"-e"* ]]; then
		# Extract the quoted path: ...'<path>'...
		local p
		p=$(sed -E "s/.*-L '([^']+)'.*/\1/" <<<"$body")
		local fp="$FAKE_VM/${p#/}"
		[ -L "$fp" ] && [ ! -e "$fp" ]
		return $?
	fi
	# deploy_verify_running_xpfd: MainPID + sha256sum /proc/PID/exe
	# deploy_running_xpf_userspace_dp_sha256: exactly one helper PID is
	# required; a missing or duplicated helper must not fall back to disk.
	if [[ "$body" == *"pidof xpf-userspace-dp"* ]]; then
		local helper_pids="$FAKE_HELPER_PIDS"
		# Match the remote `set -- $pids; [ "$#" -eq 1 ]` guard.
		read -r -a helper_pid_array <<<"$helper_pids"
		(( ${#helper_pid_array[@]} == 1 )) || return 1
		sha256sum "$FAKE_VM/usr/local/sbin/xpf-userspace-dp" 2>/dev/null || return 1
		return 0
	fi
	if [[ "$body" == *MainPID* && "$body" == *"/proc/"* ]]; then
		[[ "$FAKE_MAINPID" != "0" ]] || return 1
		# The "running exe" is the file the fake pid points at: we model it as
		# whatever currently lives at /usr/local/sbin/xpfd in the fake VM.
		sha256sum "$FAKE_VM/usr/local/sbin/xpfd" 2>/dev/null || return 1
		return 0
	fi
	return 0
}

# ── #6591 cli mock state ──────────────────────────────────────────────
# CLI_STATUS_RESPONSES is an array of status payloads consumed one per
# `show chassis cluster status`; the LAST entry repeats once exhausted.
# An empty string models an unreadable status (daemon still starting).
# The read index is FILE-BACKED, not a shell variable. `status=$(incus exec
# ...)` is a command substitution, i.e. a subshell, so a variable increment
# inside it is discarded — the counter would stick at 0 and every read would
# return the same response. That would have made the retry test below
# unfailable in one direction and permanently red in the other; it is exactly
# the kind of fixture defect that produces a confident wrong answer.
CLI_LOG=""
CLI_IDX_FILE=""
CLI_REQUEST_RC=0
declare -a CLI_STATUS_RESPONSES=()
# #12658: optional function that ANSWERS a status read from what has been
# issued so far (it reads $CLI_LOG), for cells where ownership must move only
# in response to a command -- e.g. a transfer that lands only when re-sent. A
# fixed response queue cannot express that: it advances per read, not per
# command, so a reassert that never re-sent would converge all the same.
CLI_STATUS_FN=""

_fake_cli_status() {
	if [[ -n "$CLI_STATUS_FN" ]]; then
		"$CLI_STATUS_FN"
		return $?
	fi
	local n=${#CLI_STATUS_RESPONSES[@]}
	(( n == 0 )) && return 1
	local i
	i=$(<"$CLI_IDX_FILE")
	printf '%s' "$(( i + 1 ))" >"$CLI_IDX_FILE"
	(( i >= n )) && i=$(( n - 1 ))
	local body="${CLI_STATUS_RESPONSES[$i]}"
	[[ -z "$body" ]] && return 1
	printf '%s\n' "$body"
}

reset_cli_mock() {
	CLI_LOG=$(mktemp)
	# $CLI_LOG records the command TEXT ONLY: incus() shifts the instance away
	# before _fake_exec sees it, so a reset issued to the peer is byte-identical
	# there to a duplicate reset issued to node0. $FAKE_CALL_LOG keeps the full
	# argv, so it is the only log that can answer WHICH NODE a command went to
	# -- which is the whole property under test in #7688.
	FAKE_CALL_LOG=$(mktemp)
	CLI_IDX_FILE=$(mktemp)
	printf '0' >"$CLI_IDX_FILE"
	CLI_REQUEST_RC=0
	CLI_STATUS_RESPONSES=()
	CLI_STATUS_FN=""
	# No sleeping in the self-test; the retry COUNTS are what is under test.
	DEPLOY_REASSERT_READ_DELAY=0
	DEPLOY_REASSERT_VERIFY_DELAY=0
	DEPLOY_REASSERT_READ_TRIES=3
	DEPLOY_REASSERT_VERIFY_TRIES=3
}

# ── Fixtures ──────────────────────────────────────────────────────────
make_local_bin() { printf '%s' "$2" > "$1"; }   # path, content

# ── Tests ─────────────────────────────────────────────────────────────

test_verify_pushed_sha_match() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "BINARY-A"
	cp "$lb" "$FAKE_VM/usr/local/sbin/xpfd"
	if ( deploy_verify_pushed_sha vm "$lb" /usr/local/sbin/xpfd xpfd ) >/dev/null 2>&1; then
		ok "verify_pushed_sha: matching sha passes"
	else
		bad "verify_pushed_sha: matching sha should pass"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_verify_pushed_sha_mismatch_hardfails() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "BINARY-NEW"
	make_local_bin "$FAKE_VM/usr/local/sbin/xpfd" "BINARY-OLD"
	if ( deploy_verify_pushed_sha vm "$lb" /usr/local/sbin/xpfd xpfd ) >/dev/null 2>&1; then
		bad "verify_pushed_sha: mismatch MUST hard-fail (stale binary)"
	else
		ok "verify_pushed_sha: mismatch hard-fails (rc!=0)"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_verify_pushed_sha_absent_hardfails() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "BINARY-A"
	# no file on VM
	if ( deploy_verify_pushed_sha vm "$lb" /usr/local/sbin/xpfd xpfd ) >/dev/null 2>&1; then
		bad "verify_pushed_sha: absent binary MUST hard-fail"
	else
		ok "verify_pushed_sha: absent binary hard-fails (empty readback)"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_verify_pushed_uid_root_passes() {
	setup_fake_vm
	FAKE_UID=0
	if deploy_verify_pushed_uid vm /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp >/dev/null 2>&1; then
		ok "verify_pushed_uid: root-owned helper passes"
	else
		bad "verify_pushed_uid: root-owned helper should pass"
	fi
	teardown_fake_vm
}

test_verify_pushed_uid_nonroot_hardfails() {
	setup_fake_vm
	FAKE_UID=1000
	if ( deploy_verify_pushed_uid vm /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp ) >/dev/null 2>&1; then
		bad "verify_pushed_uid: non-root helper MUST hard-fail"
	else
		ok "verify_pushed_uid: non-root helper hard-fails"
	fi
	teardown_fake_vm
}
test_verify_pushed_uid_follows_symlink_hardfails() {
	setup_fake_vm
	FAKE_UID=1000
	FAKE_HELPER_SYMLINK=1
	FAKE_HELPER_LINK_UID=0
	if ( deploy_verify_pushed_uid vm /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp ) >/dev/null 2>&1; then
		bad "verify_pushed_uid: must check a symlink target, not its root-owned link"
	else
		ok "verify_pushed_uid: follows helper symlink and rejects non-root target"
	fi
	teardown_fake_vm
}

test_verify_pushed_uid_empty_hardfails() {
	setup_fake_vm
	FAKE_UID=""
	if ( deploy_verify_pushed_uid vm /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp ) >/dev/null 2>&1; then
		bad "verify_pushed_uid: empty readback MUST hard-fail"
	else
		ok "verify_pushed_uid: empty readback hard-fails"
	fi
	teardown_fake_vm
}

test_cluster_helper_raw_deploy_uses_root_ownership() {
	local f="$SCRIPT_DIR/cluster-setup.sh" body
	body=$(awk '/^deploy_vm\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$f")
	if [[ -z "$body" ]]; then
		bad "cluster helper ownership wiring: could not extract deploy_vm"
		return
	fi
	if grep -Fq 'incus file push "$PROJECT_ROOT/xpf-userspace-dp" "${rinst}/usr/local/sbin/xpf-userspace-dp" --uid 0 --gid 0 --mode 0755' <<<"$body" &&
		grep -Fq 'deploy_verify_pushed_sha "$rinst" "$PROJECT_ROOT/xpf-userspace-dp" /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp' <<<"$body" &&
		grep -Fq 'deploy_verify_pushed_uid "$rinst" /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp' <<<"$body"; then
		ok "cluster helper ownership wiring: root-owned push keeps sha and uid verification"
	else
		bad "cluster helper ownership wiring: push must pin uid/gid 0 and verify both sha and uid"
	fi
}
test_standalone_helper_raw_deploy_uses_root_ownership() {
	local f="$SCRIPT_DIR/setup.sh" body
	body=$(awk '/^cmd_deploy\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$f")
	if [[ -z "$body" ]]; then
		bad "standalone helper ownership wiring: could not extract cmd_deploy"
		return
	fi
	if grep -Fq 'incus file push "$PROJECT_ROOT/xpf-userspace-dp" "$INSTANCE_NAME/usr/local/sbin/xpf-userspace-dp" --uid 0 --gid 0 --mode 0755' <<<"$body" &&
		grep -Fq 'deploy_verify_pushed_sha "$INSTANCE_NAME" "$PROJECT_ROOT/xpf-userspace-dp" /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp' <<<"$body" &&
		grep -Fq 'deploy_verify_pushed_uid "$INSTANCE_NAME" /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp' <<<"$body"; then
		ok "standalone helper ownership wiring: root-owned push keeps sha and uid verification"
	else
		bad "standalone helper ownership wiring: push must pin uid/gid 0 and verify both sha and uid"
	fi
}

# #10026 regression: two installs of the same local filename must not reuse a
# fixed remote /tmp/<basename> destination. The fake Incus rejects overwrite,
# matching the live permission-denied collision from #9486 validation. The
# chosen remediation is disambiguation: each attempt gets a distinct remote
# directory, and both directories are cleaned after apt succeeds.
test_deb_repush_uses_distinct_remote_slots() {
	setup_fake_vm
	local deb slots slot_count stale=0
	deb=$(mktemp --suffix=.deb)
	make_local_bin "$deb" "DEB-BYTES"
	FAKE_REJECT_EXISTING=1
	if ! deploy_install_deb vm "$deb" >/dev/null 2>&1 ||
		! deploy_install_deb vm "$deb" >/dev/null 2>&1; then
		bad "deb re-push: same-name installs must use distinct remote slots"
		rm -f "$deb"; teardown_fake_vm
		return
	fi
	slots=$(grep -oE '/tmp/xpf-deb\.[0-9]+' "$FAKE_CALL_LOG" | sort -u)
	slot_count=$(printf '%s\n' "$slots" | sed '/^$/d' | wc -l)
	if (( slot_count != 2 )); then
		bad "deb re-push: expected two distinct remote slots, got $slot_count"
		rm -f "$deb"; teardown_fake_vm
		return
	fi
	for slot in $slots; do
		if [[ -e "$FAKE_VM/${slot#/}" ]]; then
			stale=1
		fi
		if ! grep -Fq "apt-get install -y --reinstall ${slot}/" "$FAKE_CALL_LOG"; then
			bad "deb re-push: apt did not install the deb from its pushed slot $slot"
			rm -f "$deb"; teardown_fake_vm
			return
		fi
	done
	if (( stale )); then
		bad "deb re-push: temporary remote slots were not cleaned"
	else
		ok "deb re-push: same-name installs use distinct cleaned remote slots"
	fi
	rm -f "$deb"; teardown_fake_vm
}

# The helper behavior test above is not enough if the deploy script stops
# calling it. Pin the production wiring and reject the retired fixed path.
# ── #18772/#18764: the deb deploy plan ─────────────────────────────────
test_deb_plan_orders_versions() {
	local bad_rows="" row deb run want got
	for row in "0.0.29582+gfcc612e43943 0.0.29579+g218c32023079 upgrade" \
		"0.0.29579+g218c32023079 0.0.29582+gfcc612e43943 downgrade" \
		"0.0.29582+gfcc612e43943 0.0.29582+gfcc612e43943 same" \
		"0.0.10 0.0.9 upgrade" \
		"0.0.9 - fresh"; do
		read -r deb run want <<<"$row"
		[[ "$run" == - ]] && run=""
		got=$(deploy_deb_plan "$deb" "$run")
		[[ "$got" == "$want" ]] || bad_rows+=" [$deb vs '$run': $got, want $want]"
	done
	if [[ -z "$bad_rows" ]]; then
		ok "deb plan: dpkg ordering gives upgrade, downgrade, same and fresh (numeric, not lexical)"
	else
		bad "deb plan: wrong verdicts:$bad_rows"
	fi
}

# #19014: with-cluster.sh prepends the testguard shim dir to PATH; a shimmed
# host dpkg used to make every comparison fail and read as "downgrade".
test_deb_plan_host_dpkg_shim_19014() {
	local shim="$SCRIPT_DIR/../support/host-bin-shims" got err rc out
	if [[ ! -e "$shim/refuse-host-tool" ]]; then
		bad "deb plan 19014: shim fixture missing ($shim/refuse-host-tool)"
		return
	fi
	got=$(PATH="$shim:/usr/bin:/bin" deploy_deb_plan 0.0.30381+g7bceb10c0ffb 0.0.30379+g732ee94c1099)
	[[ "$got" == upgrade ]] && ok "deb plan 19014: shimmed PATH still plans upgrade via the resolved host dpkg" || bad "deb plan 19014: shimmed PATH planned '$got', want upgrade"
	got=$(XPF_DEPLOY_HOST_DPKG=/nonexistent/dpkg deploy_deb_plan 0.0.30381+g7bceb10c0ffb 0.0.30379+g732ee94c1099)
	[[ "$got" == error ]] && ok "deb plan 19014: unusable host dpkg plans error, never downgrade" || bad "deb plan 19014: unusable host dpkg planned '$got', want error"
	out=$(_plan_action_with_broken_compare 0.0.29579+g218c32023079)
	rc="${out%%|*}"; err="${out##*|}"
	if [[ "$rc" != 0 && "$err" == *"could not compare"* ]]; then
		ok "deb plan 19014: node action refuses loudly when the comparison cannot be performed"
	else
		bad "deb plan 19014: node action rc=$rc err='$err', want a loud could-not-compare refusal"
	fi
}

# _plan_action_with_broken_compare <running-version>: like _plan_action but
# the host comparison tool cannot run. Prints "<rc>|<stdout>|<stderr>".
_plan_action_with_broken_compare() {
	_plan_action_env "$1" 0 "" /nonexistent/dpkg
}

# _plan_action_env <run> <same> [allow] [host-dpkg]: _plan_action with an
# explicit XPF_DEPLOY_HOST_DPKG (empty = unset).
_plan_action_env() {
	local run="$1" same_bytes="$2" allow="${3:-}" host_dpkg="${4:-}" out err rc d
	d=$(mktemp -d)
	: >"$d/xpf_0.0.29580+gaaaaaaaaaaaa_amd64.deb"
	(
		deploy_deb_version() { deploy_deb_filename_version "$1"; }
		deploy_running_deb_version() { printf '%s\n' "$run"; }
		deploy_node_runs_deb() { [[ "$same_bytes" == 1 ]]; }
		if [[ -n "$allow" ]]; then export XPF_DEPLOY_ALLOW_DOWNGRADE="$allow"; else unset XPF_DEPLOY_ALLOW_DOWNGRADE; fi
		if [[ -n "$host_dpkg" ]]; then export XPF_DEPLOY_HOST_DPKG="$host_dpkg"; else unset XPF_DEPLOY_HOST_DPKG; fi
		deploy_deb_node_action inst:vm "$d/xpf_0.0.29580+gaaaaaaaaaaaa_amd64.deb" >"$d/out" 2>"$d/err"
	)
	rc=$?
	printf '%s|%s|%s' "$rc" "$(<"$d/out")" "$(<"$d/err")"
	rm -rf "$d"
}

# _plan_action <running-version> <runs-deb 0|1> [allow]: deploy_deb_node_action
# for a deb of version 0.0.29580 against a mocked node. Prints
# "<rc>|<stdout>|<stderr>".
_plan_action() {
	local run="$1" same_bytes="$2" allow="${3:-}" out err rc d
	d=$(mktemp -d)
	: >"$d/xpf_0.0.29580+gaaaaaaaaaaaa_amd64.deb"
	(
		deploy_deb_version() { deploy_deb_filename_version "$1"; }
		deploy_running_deb_version() { printf '%s\n' "$run"; }
		deploy_node_runs_deb() { [[ "$same_bytes" == 1 ]]; }
		if [[ -n "$allow" ]]; then export XPF_DEPLOY_ALLOW_DOWNGRADE="$allow"; else unset XPF_DEPLOY_ALLOW_DOWNGRADE; fi
		deploy_deb_node_action inst:vm "$d/xpf_0.0.29580+gaaaaaaaaaaaa_amd64.deb" >"$d/out" 2>"$d/err"
	)
	rc=$?
	printf '%s|%s|%s' "$rc" "$(<"$d/out")" "$(<"$d/err")"
	rm -rf "$d"
}

test_deb_query_failure_refuses_but_absence_is_fresh() {
	local d deploy_cmd failed failed_rc absent absent_rc
	d=$(mktemp -d)
	mkdir -p "$d/scripts"
	printf '#!/usr/bin/env bash\nexit 0\n' >"$d/scripts/with-cluster.sh"
	chmod +x "$d/scripts/with-cluster.sh"
	printf 'previous attestation\n' >"$d/manifest.json"
	deploy_cmd=$(awk '/^cmd_deploy\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$SCRIPT_DIR/cluster-setup.sh")
	failed=$(
		exec 2>&1
		SCRIPT_DIR="$d/scripts"
		PROJECT_ROOT="$d/root"
		XPF_CLUSTER_SKIP_BUILD=1
		xpf_cluster_lock_held() { return 0; }
		deploy_select_deb() { printf '/tmp/xpf_1.2_amd64.deb\n'; }
		deploy_deb_version() { printf '1.2\n'; }
		vm_name() { printf 'vm%s\n' "$1"; }
		r() { printf 'inst:%s\n' "$1"; }
		incus() { return 1; }
		deploy_manifest_invalidate() {
			rm -f "$d/manifest.json"
			: >"$d/invalidated"
		}
		die() { echo "$*" >&2; exit 1; }
		eval "$deploy_cmd"
		cmd_deploy 0
	)
	failed_rc=$?
	absent=$(
		incus() { echo "dpkg-query: no packages found matching xpf" >&2; return 1; }
		deploy_deb_version() { printf '1.2\n'; }
		deploy_deb_node_action inst:vm /tmp/xpf_1.2_amd64.deb
	) 2>&1
	absent_rc=$?
	if ((failed_rc != 0 && absent_rc == 0)) &&
		[[ "$failed" == *"could not query"* &&
			"$failed" == *"previous attestation manifest is untouched"* &&
			"$(<"$d/manifest.json")" == "previous attestation" &&
			! -e "$d/invalidated" &&
			"$absent" == "install" ]]; then
		ok "deb plan: dpkg-query failure refuses before manifest invalidation; confirmed package absence remains fresh"
	else
		bad "deb plan: query failure/absence handling wrong (failure rc=$failed_rc out=$failed; absent rc=$absent_rc out=$absent; invalidated=$([[ -e "$d/invalidated" ]] && echo yes || echo no); manifest=$(cat "$d/manifest.json" 2>/dev/null))"
	fi
	rm -rf "$d"
}

test_deb_filename_metadata_version_mismatch_refused() {
	local fixture pkg deb manifest old action action_rc write_rc
	if ! command -v dpkg-deb >/dev/null 2>&1; then
		bad "deb plan: dpkg-deb is required to validate package metadata"
		return
	fi
	fixture=$(mktemp -d)
	pkg="$fixture/pkg"
	deb="$fixture/xpf_2.0_amd64.deb"
	manifest="$fixture/manifest.json"
	mkdir -p "$pkg/DEBIAN" "$pkg/usr/local/share/xpf/staged" "$fixture/root"
	chmod 0755 "$pkg/DEBIAN"
	cat >"$pkg/DEBIAN/control" <<'CONTROL'
Package: xpf
Version: 1.0
Architecture: amd64
Maintainer: test <test@example.com>
Description: mismatched deploy fixture
CONTROL
	printf 'xpfd\n' >"$pkg/usr/local/share/xpf/staged/xpfd"
	printf 'cli\n' >"$pkg/usr/local/share/xpf/staged/cli"
	printf 'helper\n' >"$pkg/usr/local/share/xpf/staged/xpf-userspace-dp"
	if ! dpkg-deb --build "$pkg" "$deb" >/dev/null 2>&1; then
		bad "deb plan: could not build filename/metadata mismatch fixture"
		rm -rf "$fixture"
		return
	fi
	action=$(
		deploy_running_deb_version() { printf '0.5\n'; }
		deploy_node_runs_deb() { return 1; }
		unset XPF_DEPLOY_ALLOW_DOWNGRADE
		deploy_deb_node_action inst:vm "$deb" 2>"$fixture/action.err"
	)
	action_rc=$?
	old='previous attestation'
	printf '%s\n' "$old" >"$manifest"
	XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$fixture/root" "$deb" \
		0123456789abcdef0123456789abcdef01234567 0 >/dev/null 2>"$fixture/write.err"
	write_rc=$?
	if ((action_rc != 0 && write_rc != 0)) &&
		[[ "$action" == "" &&
			"$(<"$fixture/action.err")" == *"metadata Version"* &&
			"$(<"$fixture/write.err")" == *"metadata Version"* &&
			"$(<"$manifest")" == "$old" ]]; then
		ok "deb plan and attestation: filename/metadata version mismatch is refused without replacing the prior manifest"
	else
		bad "deb plan and attestation: mismatched version accepted or wrong refusal (action rc=$action_rc out=$action err=$(<"$fixture/action.err"); write rc=$write_rc err=$(<"$fixture/write.err"); manifest=$(<"$manifest"))"
	fi
	rm -rf "$fixture"
}

test_deb_package_identity_refused_before_invalidation() {
	local fixture pkg deb package architecture case_ expected deploy_cmd out rc fails=""
	if ! command -v dpkg-deb >/dev/null 2>&1; then
		bad "deb plan: dpkg-deb is required to validate package identity"
		return
	fi
	deploy_cmd=$(awk '/^cmd_deploy\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$SCRIPT_DIR/cluster-setup.sh")
	for case_ in package architecture; do
		fixture=$(mktemp -d)
		pkg="$fixture/pkg"
		deb="$fixture/xpf_1.2_amd64.deb"
		mkdir -p "$pkg/DEBIAN" "$fixture/root" "$fixture/scripts"
		printf '#!/usr/bin/env bash\nexit 0\n' >"$fixture/scripts/with-cluster.sh"
		chmod +x "$fixture/scripts/with-cluster.sh"
		chmod 0755 "$pkg/DEBIAN"
		case "$case_" in
			package) package=xpf-fixture; architecture=amd64; expected="Package='xpf-fixture'" ;;
			architecture) package=xpf; architecture=all; expected="Architecture='all'" ;;
		esac
		printf 'Package: %s\nVersion: 1.2\nArchitecture: %s\nMaintainer: test <test@example.com>\nDescription: wrong identity fixture\n' \
			"$package" "$architecture" >"$pkg/DEBIAN/control"
		if ! dpkg-deb --build "$pkg" "$deb" >/dev/null 2>&1; then
			bad "deb plan: could not build $case_ identity fixture"
			rm -rf "$fixture"
			return
		fi
		printf 'previous attestation\n' >"$fixture/manifest.json"
		out=$(
			exec 2>&1
			SCRIPT_DIR="$fixture/scripts"
			PROJECT_ROOT="$fixture/root"
			# shellcheck disable=SC2034
			XPF_CLUSTER_SKIP_BUILD=1
			xpf_cluster_lock_held() { return 0; }
			deploy_select_deb() { printf '%s\n' "$deb"; }
			vm_name() { printf 'vm%s\n' "$1"; }
			r() { printf 'inst:%s\n' "$1"; }
			incus() {
				: >"$fixture/incus-touched"
				echo "dpkg-query: no packages found matching xpf" >&2
				return 1
			}
			deploy_manifest_invalidate() {
				rm -f "$fixture/manifest.json"
				: >"$fixture/invalidated"
			}
			die() { echo "$*" >&2; exit 1; }
			eval "$deploy_cmd"
			cmd_deploy 0
		)
		rc=$?
		if ((rc == 0)) || [[ "$out" != *"$expected"* ||
			"$out" != *"expected Package='xpf' Architecture='amd64'"* ||
			"$(<"$fixture/manifest.json")" != "previous attestation" ||
			-e "$fixture/invalidated" || -e "$fixture/incus-touched" ]]; then
			fails+=" [$case_ rc=$rc out=$out]"
		fi
		rm -rf "$fixture"
	done
	if [[ -z "$fails" ]]; then
		ok "deb plan: wrong Package and Architecture are refused before manifest invalidation"
	else
		bad "deb plan: package identity preflight:$fails"
	fi
}

test_deb_node_action_upgrade_installs() {
	local got
	got=$(_plan_action 0.0.29570+gbbbbbbbbbbbb 0)
	if [[ "$got" == "0|install|" ]]; then
		ok "deb plan: an upgrade installs, with no downgrade flag"
	else
		bad "deb plan: an upgrade must print install (got $got)"
	fi
}

test_deb_node_action_downgrade_refused_without_optin() {
	local got allow fails=""
	# The opt-in is bound to the deb's exact version: a bare 1, a boolean, or
	# another version (a stale export from an earlier cell) authorizes nothing.
	for allow in "" true yes 0 1 0.0.29579+gaaaaaaaaaaaa 0.0.29580; do
		got=$(_plan_action 0.0.29590+gcccccccccccc 0 "$allow")
		[[ "${got%%|*}" == 1 && "$got" == *"xpf_0.0.29580+gaaaaaaaaaaaa is not newer than the running 0.0.29590+gcccccccccccc on inst:vm"* &&
			"$got" == *"scripts/next-deb-version.sh"* && "$got" == *"XPF_DEPLOY_ALLOW_DOWNGRADE=0.0.29580+gaaaaaaaaaaaa"* ]] ||
			fails+=" [allow='$allow': $got]"
		[[ "$got" == 1\|\|* ]] || fails+=" [allow='$allow': printed an action]"
	done
	if [[ -z "$fails" ]]; then
		ok "deb plan: a downgrade is refused up front, naming both versions and the fix, unless XPF_DEPLOY_ALLOW_DOWNGRADE is that deb's exact version"
	else
		bad "deb plan: a downgrade without the exact opt-in must be refused:$fails"
	fi
}

test_deb_node_action_downgrade_optin() {
	local got
	got=$(_plan_action 0.0.29590+gcccccccccccc 0 0.0.29580+gaaaaaaaaaaaa)
	if [[ "$got" == "0|install-downgrade|" ]]; then
		ok "deb plan: XPF_DEPLOY_ALLOW_DOWNGRADE=<that deb's version> turns a downgrade into install-downgrade"
	else
		bad "deb plan: the opted-in downgrade must print install-downgrade (got $got)"
	fi
}

test_deb_node_action_same_version() {
	local same diff
	same=$(_plan_action 0.0.29580+gaaaaaaaaaaaa 1)
	diff=$(_plan_action 0.0.29580+gaaaaaaaaaaaa 0 0.0.29580+gaaaaaaaaaaaa)
	if [[ "$same" == "0|skip-same|" && "${diff%%|*}" == 1 && "$diff" == *"not these bytes"* &&
		"$diff" == *"scripts/next-deb-version.sh"* ]]; then
		ok "deb plan: the same version byte for byte is skip-same; same version with other bytes is refused, even opted in"
	else
		bad "deb plan: same version must skip when identical and refuse otherwise (identical: $same; different: $diff)"
	fi
}

test_deb_node_runs_deb_compares_both_binaries() {
	local fails="" case_ expect
	# Each case: which binary differs (or is unreadable) on the node; "-" means none.
	for case_ in "- 0" "run-xpfd 1" "run-helper 1" "live-xpfd 1" "live-cli 1" "live-xpf-userspace-dp 1" "live-xpf-day0-config 1" "unread-cli 1"; do
		read -r _ck_odd expect <<<"$case_"
		(
			deploy_manifest_sha_from_deb() { echo "sha-$2"; }
			deploy_running_xpfd_sha256() { [[ "$_ck_odd" == run-xpfd ]] && echo other || echo sha-xpfd; }
			deploy_running_xpf_userspace_dp_sha256() { [[ "$_ck_odd" == run-helper ]] && echo other || echo sha-xpf-userspace-dp; }
			deploy_live_version_bin_sha256() {
				[[ "$_ck_odd" == "unread-$2" ]] && return 1
				[[ "$_ck_odd" == "live-$2" ]] && echo other || echo "sha-$2"
			}
			deploy_node_runs_deb inst:vm /dev/null
		)
		[[ "$?" == "$expect" ]] || fails+=" [$case_]"
	done
	if [[ -z "$fails" ]]; then
		ok "deb plan: byte identity needs the running xpfd and helper AND all four managed binaries in the live version dir; an unreadable one is not identical"
	else
		bad "deb plan: deploy_node_runs_deb verdicts wrong:$fails"
	fi
}

test_deb_running_version_reads_dpkg_state() {
	local fails="" row want got
	for row in "ii  0.0.29598+gabc|0.0.29598+gabc" "ii 0.0.29598+gabc|0.0.29598+gabc" "rc  0.0.29598+gabc|" "|" "iU  0.0.29598+gabc|!iU" "iF  0.0.29598+gabc|!iF" "un  0.0.1|"; do
		_ck_dpkg_state="${row%%|*}" want="${row#*|}"
		got=$(deploy_running_deb_state() { printf '%s' "$_ck_dpkg_state"; }; deploy_running_deb_version inst:vm)
		[[ "$got" == "$want" ]] || fails+=" ['$_ck_dpkg_state': '$got', want '$want']"
	done
	# A half-installed package is refused by the node action, naming the state.
	got=$(_plan_action '!iU' 0 2>&1)
	[[ "${got%%|*}" == 1 && "$got" == *"dpkg state iU"* ]] || fails+=" [half-installed not refused: $got]"
	if [[ -z "$fails" ]]; then
		ok "deb plan: only an installed (ii) package is a running version; rc/none is fresh, and a half-installed state is refused"
	else
		bad "deb plan: dpkg state handling wrong:$fails"
	fi
}

# _ck_floor_run <dir> <fn>: run a floor helper with incus mocked to execute its
# command locally against <dir> instead of /var/lib/xpf.
_ck_floor_run() {
	local d="$1" fn="$2"
	(
		incus() {
			[[ "$1" == exec ]] || return 0
			shift; while [[ "$1" != -- ]]; do shift; done; shift
			local -a argv=()
			local a
			for a in "$@"; do argv+=("${a//\/var\/lib\/xpf/$d}"); done
			"${argv[@]}"
		}
		warn() { :; }
		local rc
		"$fn" inst:vm
		rc=$?
		if [[ "$fn" == deploy_reset_binary_floor ]]; then
			deploy_binary_floor_guard_disarm
			trap - EXIT
		fi
		exit "$rc"
	)
}

test_deb_floor_moved_aside_and_restored() {
	local d fails=""
	d=$(mktemp -d)
	# Failure path: the floor comes back.
	printf '0.0.29598+gold\n' >"$d/binary-floor"
	_ck_floor_run "$d" deploy_reset_binary_floor
	[[ ! -e "$d/binary-floor" && -e "$d/binary-floor.lab-downgrade-saved" ]] || fails+=" reset-did-not-move"
	_ck_floor_run "$d" deploy_restore_binary_floor
	[[ "$(cat "$d/binary-floor" 2>/dev/null)" == 0.0.29598+gold && ! -e "$d/binary-floor.lab-downgrade-saved" ]] || fails+=" restore-did-not-restore"
	# Committed path: the cut re-enrolled a new floor; the saved one is dropped.
	_ck_floor_run "$d" deploy_reset_binary_floor
	printf '0.0.29580+gnew\n' >"$d/binary-floor"
	_ck_floor_run "$d" deploy_drop_saved_binary_floor
	[[ "$(cat "$d/binary-floor")" == 0.0.29580+gnew && ! -e "$d/binary-floor.lab-downgrade-saved" ]] || fails+=" drop-lost-the-new-floor"
	# A failure AFTER re-enrollment keeps the re-enrolled floor.
	_ck_floor_run "$d" deploy_reset_binary_floor
	printf '0.0.29580+gnew\n' >"$d/binary-floor"
	_ck_floor_run "$d" deploy_restore_binary_floor
	[[ "$(cat "$d/binary-floor")" == 0.0.29580+gnew && ! -e "$d/binary-floor.lab-downgrade-saved" ]] || fails+=" restore-clobbered-a-reenrolled-floor"
	rm -rf "$d"
	if [[ -z "$fails" ]]; then
		ok "deb plan: the downgrade moves the floor aside, a failure restores it, a committed cut keeps the re-enrolled one"
	else
		bad "deb plan: anti-rollback floor handling wrong:$fails"
	fi
}

# Run the real deploy_vm_deb body with only its remote effects mocked. The
# fake Incus implementation maps the production floor path into <floor_dir>.
_ck_deploy_vm_deb_with_failure() {
	local floor_dir="$1" failure="$2" mutate="${3:-0}" vmdeb
	vmdeb=$(awk '/^deploy_vm_deb\(\) \{/{f=1} f{print} f&&/^}/{exit}' "$SCRIPT_DIR/cluster-setup.sh")
	(
		# shellcheck disable=SC2034
		PROJECT_ROOT="$SCRIPT_DIR/../.."
		eval "$vmdeb"
		if [[ "$mutate" == 1 ]]; then deploy_binary_floor_guard_arm() { :; }; fi
		vm_name() { printf 'node%s\n' "$1"; }
		r() { printf 'remote:%s\n' "$1"; }
		deploy_select_deb() { printf '/tmp/xpf_1.0_amd64.deb\n'; }
		deploy_deb_version() { printf '1.0\n'; }
		deploy_deb_node_action() { printf 'install-downgrade\n'; }
		deploy_running_deb_version() { printf '2.0\n'; }
		deploy_reconcile_unit_shadows() {
			[[ -e "$floor_dir/binary-floor.lab-downgrade-saved" ]] || : >"$floor_dir/floor-move-missed"
			: >"$floor_dir/failure-reached"
			[[ "$failure" != reconcile ]] || die "injected reconcile failure"
		}
		if [[ "$failure" == reconcile ]]; then deploy_install_deb() { :; }; fi
		incus() {
			local verb="$1"
			shift
			[[ "$verb" == info ]] && return 0
			[[ "$verb" == exec ]] || return 0
			while [[ "${1:-}" == -n || "${1:-}" == --disable-stdin ]]; do shift; done
			shift # instance
			[[ "${1:-}" == -- ]] && shift
			if [[ "${1:-}" == bash && "${2:-}" == -c ]]; then
				shift 2
				local body="${1//\/var\/lib\/xpf/$floor_dir}"
				bash -c "$body"
				return $?
			fi
			if [[ "${1:-}" == mktemp ]]; then
				if [[ "$failure" == mktemp ]]; then
					[[ -e "$floor_dir/binary-floor.lab-downgrade-saved" ]] || : >"$floor_dir/floor-move-missed"
					: >"$floor_dir/failure-reached"
					return 1
				fi
				printf '/tmp/xpf-deb.injected\n'
				return 0
			fi
			return 0
		}
		export XPF_DEPLOY_ALLOW_DOWNGRADE=1.0
		deploy_vm_deb 0
	) >/dev/null 2>&1
}

test_deb_floor_restored_after_late_die_paths() {
	local failure d rc fails=""
	for failure in reconcile mktemp; do
		# Mutation control: without the floor guard, the same real late failure
		# leaves only the saved copy. This proves the injected cell distinguishes
		# the missing guard from the production EXIT restoration.
		d=$(mktemp -d)
		printf '2.0\n' >"$d/binary-floor"
		_ck_deploy_vm_deb_with_failure "$d" "$failure" 1
		rc=$?
		if ((rc == 0)) || [[ ! -e "$d/failure-reached" || -e "$d/binary-floor" ||
			! -e "$d/binary-floor.lab-downgrade-saved" ]]; then
			fails+=" [$failure guard mutation was not killed]"
		fi
		rm -rf "$d"

		d=$(mktemp -d)
		printf '2.0\n' >"$d/binary-floor"
		_ck_deploy_vm_deb_with_failure "$d" "$failure"
		rc=$?
		((rc != 0)) || fails+=" [$failure injection returned success]"
		[[ -e "$d/failure-reached" ]] || fails+=" [$failure injection was not reached]"
		[[ ! -e "$d/floor-move-missed" ]] || fails+=" [$failure ran without moving the floor]"
		[[ "$(cat "$d/binary-floor" 2>/dev/null)" == 2.0 ]] ||
			fails+=" [$failure left the floor absent]"
		[[ ! -e "$d/binary-floor.lab-downgrade-saved" ]] ||
			fails+=" [$failure left only the saved floor]"
		rm -rf "$d"
	done
	if [[ -z "$fails" ]]; then
		ok "deb plan: reconcile and remote-mktemp failures kill a missing guard and restore the floor with the EXIT guard"
	else
		bad "deb plan: late failure floor guard:$fails"
	fi
}

test_deb_floor_restore_keeps_saved_copy_when_move_fails() {
	local d rc
	d=$(mktemp -d)
	printf '2.0\n' >"$d/binary-floor.lab-downgrade-saved"
	mkdir -p "$d/bin"
	cat >"$d/bin/mv" <<'MV'
#!/usr/bin/env bash
case "$*" in
	*binary-floor.lab-downgrade-saved*) exit 1 ;;
	*) exec /bin/mv "$@" ;;
esac
MV
	chmod +x "$d/bin/mv"
	PATH="$d/bin:$PATH" _ck_floor_run "$d" deploy_restore_binary_floor
	rc=$?
	if ((rc != 0)) && [[ ! -e "$d/binary-floor" &&
		"$(cat "$d/binary-floor.lab-downgrade-saved" 2>/dev/null)" == 2.0 ]]; then
		ok "deb plan: failed floor restore reports failure and preserves the saved floor"
	else
		bad "deb plan: failed floor restore was swallowed or discarded its saved copy (rc=$rc)"
	fi
	rm -rf "$d"
}

test_deb_preflight_refuses_before_any_change() {
	local d out rc
	d=$(mktemp -d)
	: >"$d/xpf_0.0.29580+gaaaaaaaaaaaa_amd64.deb"
	out=$(
		deploy_deb_version() { deploy_deb_filename_version "$1"; }
		deploy_running_deb_version() { case "$1" in a:fw0) echo 0.0.29570+gbbbbbbbbbbbb ;; *) echo 0.0.29590+gcccccccccccc ;; esac; }
		deploy_node_runs_deb() { return 1; }
		incus() { echo "UNEXPECTED incus $*"; }
		unset XPF_DEPLOY_ALLOW_DOWNGRADE
		deploy_deb_preflight "$d/xpf_0.0.29580+gaaaaaaaaaaaa_amd64.deb" a:fw0 a:fw1 2>&1
	)
	rc=$?
	rm -rf "$d"
	if ((rc != 0)) && [[ "$out" == *"a:fw0 install"* && "$out" == *"not newer than the running 0.0.29590+gcccccccccccc on a:fw1"* &&
		"$out" != *UNEXPECTED* ]]; then
		ok "deb plan: the preflight refuses a cell when any node would downgrade, and touches no node"
	else
		bad "deb plan: preflight rc=$rc out=$out"
	fi
}

test_deb_install_downgrade_flag() {
	setup_fake_vm
	local deb plain allowed
	deb=$(mktemp --suffix=.deb)
	make_local_bin "$deb" "DEB-BYTES"
	deploy_install_deb vm "$deb" >/dev/null 2>&1
	plain=$(grep -c -- "--allow-downgrades" "$FAKE_CALL_LOG")
	deploy_install_deb vm "$deb" allow-downgrade >/dev/null 2>&1
	allowed=$(grep -c "apt-get install -y --reinstall --allow-downgrades /tmp/xpf-deb\." "$FAKE_CALL_LOG")
	if [[ "$plain" == 0 && "$allowed" == 1 ]]; then
		ok "deb plan: only the opted-in install passes --allow-downgrades to apt"
	else
		bad "deb plan: --allow-downgrades must appear only on the opted-in install (plain=$plain allowed=$allowed)"
	fi
	rm -f "$deb"; teardown_fake_vm
}

test_deb_plan_wiring() {
	local f="$SCRIPT_DIR/cluster-setup.sh" deploy vmdeb fails=""
	deploy=$(awk '/^cmd_deploy\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$f")
	vmdeb=$(awk '/^deploy_vm_deb\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$f")
	# The preflight runs before the manifest is invalidated (#18772: leave it untouched).
	awk '/deploy_deb_preflight/{p=NR} /deploy_manifest_invalidate "\$PROJECT_ROOT"/{i=NR} END{exit !(p && i && p < i)}' <<<"$deploy" ||
		fails+=" preflight-not-before-invalidate"
	# deploy_vm_deb decides before installing; only install-downgrade resets the floor and allows the downgrade.
	awk '/deploy_deb_node_action/{a=NR} /deploy_install_deb/{if(!i)i=NR} END{exit !(a && i && a < i)}' <<<"$vmdeb" ||
		fails+=" action-not-before-install"
	grep -Fq 'skip-same)' <<<"$vmdeb" || fails+=" no-skip-same"
	[[ "$(grep -c 'deploy_reset_binary_floor' <<<"$vmdeb")" == 1 && "$(grep -c 'allow-downgrade; then' <<<"$vmdeb")" == 1 ]] ||
		fails+=" floor-reset-or-allow-outside-the-branch"
	awk '/install-downgrade\)/{b=1} b&&/deploy_reset_binary_floor/{r=1} b&&/allow-downgrade; then/{a=1} b&&/deploy_restore_binary_floor/{x=1} b&&/;;/{exit} END{exit !(r && a && x)}' <<<"$vmdeb" ||
		fails+=" branch-incomplete"
	# A failed install or cut restores the floor. After a committed cut,
	# disarm restoration before dropping the old saved floor.
	grep -Fq 'deploy_restore_binary_floor "$rinst"' <<<"$vmdeb" &&
		grep -Fq 'deploy_drop_saved_binary_floor "$rinst"' <<<"$vmdeb" &&
		grep -Fq 'deploy_binary_floor_guard_disarm' <<<"$vmdeb" || fails+=" cut-floor-handling"
	awk '/if \(\(floor_saved\)\); then/{branch++; if(branch==2)committed=1; next} committed&&/deploy_binary_floor_guard_disarm/{disarm=NR} committed&&/deploy_drop_saved_binary_floor/{drop=NR} committed&&/^[[:space:]]*fi$/{committed=0} END{exit !(disarm && drop && disarm < drop)}' <<<"$vmdeb" ||
		fails+=" disarm-after-committed-cut"
	if [[ -z "$fails" ]]; then
		ok "deb plan wiring: cmd_deploy preflights before invalidating; deploy_vm_deb acts on the plan, and only install-downgrade resets the floor"
	else
		bad "deb plan wiring:$fails"
	fi
}

test_deb_repush_wiring() {
	local f="$SCRIPT_DIR/cluster-setup.sh" code
	code=$(awk '/^deploy_vm_deb\(\)/,/^}/' "$f")
	if ! grep -Fq 'deploy_install_deb "$rinst" "$deb"' <<<"$code"; then
		bad "deb re-push wiring: deploy_vm_deb bypasses deploy_install_deb"
		return
	fi
	if grep -Fq 'incus file push "$deb"' <<<"$code"; then
		bad "deb re-push wiring: deploy_vm_deb still owns a fixed-name deb push"
		return
	fi
	ok "deb re-push wiring: deploy_vm_deb uses the unique-slot helper"
}

# ── #18544: raw-deploy unit shadows on the deb path ───────────────────
# The fixture models a node that was raw-deployed once and deb-deployed
# since. The raw push left a regular-file /etc copy (for xpfd, with the
# pre-#18213 KillMode), and the deb installed the packaged unit under
# /usr/lib. The raw `systemctl enable` pointed the install link at the /etc
# copy, and systemd loaded the /etc copy. That was the measured state of
# the lab nodes on 2026-10-30. The paths are LITERALS, not the lib's
# constants, so a wrong constant in the lib cannot bring its fixture along
# with it.
#
# unit_shadow_fixture <file|mask|alias|none> <packaged: 1|0>
#   (xpfd.service, wants link in multi-user.target.wants)
unit_shadow_fixture() {
	local kind="$1" packaged="$2"
	local etc="$FAKE_VM/etc/systemd/system"
	mkdir -p "$etc/multi-user.target.wants"
	case "$kind" in
		file) printf '[Service]\nExecStart=/usr/local/sbin/xpfd\nKillMode=control-group\n' >"$etc/xpfd.service" ;;
		mask) ln -s /dev/null "$etc/xpfd.service" ;;
		alias) ln -s /opt/stale/xpfd.service "$etc/xpfd.service" ;;
		none) ;;
	esac
	if [[ "$packaged" == 1 ]]; then
		mkdir -p "$FAKE_VM/usr/lib/systemd/system"
		printf '[Service]\nExecStartPre=/usr/local/sbin/xpfd verify-dataplane --boot\nExecStart=/usr/local/sbin/xpfd\nKillMode=mixed\n' \
			>"$FAKE_VM/usr/lib/systemd/system/xpfd.service"
	fi
	ln -s /etc/systemd/system/xpfd.service "$etc/multi-user.target.wants/xpfd.service"
	fake_systemd_boot
}

# Any call that starts, stops, restarts or re-enables a unit. The reconcile
# runs while xpfd is live and forwarding, ahead of the controlled cut, so a
# single one of these is an uncontrolled restart.
UNIT_SHADOW_SERVICE_TOUCH='systemctl (start|stop|restart|try-restart|reload-or-restart|try-reload-or-restart|kill|enable|reenable|disable|mask|unmask|isolate)( |$)|--now'

# rc + stderr of one reconcile run, in a subshell because die() exits.
unit_shadow_run() {
	UNIT_SHADOW_RC=0
	UNIT_SHADOW_ERR=$( ( "$@" ) 2>&1 >/dev/null ) || UNIT_SHADOW_RC=$?
}

test_unit_shadow_removed_packaged_unit_governs_18544() {
	setup_fake_vm
	unit_shadow_fixture file 1
	local problems=() loaded link
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	loaded=$(fake_systemd_loaded xpfd.service)
	link=$(readlink "$FAKE_VM/etc/systemd/system/multi-user.target.wants/xpfd.service")
	(( UNIT_SHADOW_RC == 0 )) || problems+=("reconcile rc=$UNIT_SHADOW_RC")
	[[ -e "$FAKE_VM/etc/systemd/system/xpfd.service" ]] && problems+=("the /etc copy is still on disk")
	[[ -e "$FAKE_VM/var/lib/xpf-deploy-unit-shadow/xpfd.service" ]] && problems+=("the parked copy was not dropped")
	fake_calls_contain '^exec vm -- systemctl daemon-reload$' || problems+=("no daemon-reload was issued")
	[[ "$loaded" == /usr/lib/systemd/system/xpfd.service ]] ||
		problems+=("systemd has '${loaded:-nothing}' loaded, not the packaged unit")
	[[ "$link" == /usr/lib/systemd/system/xpfd.service ]] ||
		problems+=("wants link still -> '$link', not the packaged unit")
	grep -qx 'KillMode=mixed' "$FAKE_VM/usr/lib/systemd/system/xpfd.service" 2>/dev/null ||
		problems+=("the packaged unit was altered")
	# Idempotence: a second deploy against the reconciled node succeeds and
	# leaves it exactly as it was.
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	(( UNIT_SHADOW_RC == 0 )) || problems+=("second run rc=$UNIT_SHADOW_RC")
	[[ "$(fake_systemd_loaded xpfd.service)" == "$loaded" && -f "$FAKE_VM/usr/lib/systemd/system/xpfd.service" &&
		! -e "$FAKE_VM/etc/systemd/system/xpfd.service" &&
		"$(readlink "$FAKE_VM/etc/systemd/system/multi-user.target.wants/xpfd.service")" == "$link" ]] ||
		problems+=("second run changed the node")
	# Across BOTH runs: never start/stop/restart/re-enable the live daemon.
	fake_calls_contain "$UNIT_SHADOW_SERVICE_TOUCH" &&
		problems+=("touched the live service: $(grep -E "$UNIT_SHADOW_SERVICE_TOUCH" "$FAKE_CALL_LOG" | head -n1)")
	if (( ${#problems[@]} )); then
		bad "unit shadow (#18544): the packaged unit must govern after reconcile: ${problems[*]}"
	else
		ok "unit shadow (#18544): /etc copy removed, daemon-reloaded, packaged unit loaded, wants link re-pointed, no restart, idempotent"
	fi
	teardown_fake_vm
}

# The /etc copy was removed by an earlier run whose daemon-reload never ran:
# nothing is left on disk to find, yet systemd still has the stale unit
# loaded, and that unit governs the cut's stop.
test_unit_shadow_stale_load_without_file_reloads_18544() {
	setup_fake_vm
	unit_shadow_fixture none 1
	fake_systemd_set_loaded xpfd.service /etc/systemd/system/xpfd.service
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC == 0 )) && fake_calls_contain '^exec vm -- systemctl daemon-reload$' &&
		[[ "$(fake_systemd_loaded xpfd.service)" == /usr/lib/systemd/system/xpfd.service ]]; then
		ok "unit shadow (#18544): a /etc copy still LOADED with no file on disk is reloaded away"
	else
		bad "unit shadow (#18544): a /etc copy still loaded after its file was removed must be reloaded (rc=$UNIT_SHADOW_RC, loaded=$(fake_systemd_loaded xpfd.service))"
	fi
	teardown_fake_vm
}

# A /dev/null symlink at the /etc path is a mask (xpf-deploy.py's #7559 daemon
# hold). Removing it would unmask a deliberately held daemon.
test_unit_shadow_mask_symlink_left_alone_18544() {
	setup_fake_vm
	unit_shadow_fixture mask 1
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC == 0 )) &&
		[[ "$(readlink "$FAKE_VM/etc/systemd/system/xpfd.service")" == /dev/null ]] &&
		! fake_calls_contain '(rm|mv) .*/etc/systemd/system/xpfd\.service( |$)'; then
		ok "unit shadow (#18544): a mask symlink at the /etc path is left in place"
	else
		bad "unit shadow (#18544): a mask symlink must be left alone (rc=$UNIT_SHADOW_RC, link=$(readlink "$FAKE_VM/etc/systemd/system/xpfd.service"))"
	fi
	teardown_fake_vm
}

# Any other symlink at the /etc path is an alias this deploy did not write.
# It must not be removed, and it must not pass as "the packaged unit" when
# systemd loads it in place of the packaged file.
test_unit_shadow_alias_symlink_not_packaged_hardfails_18544() {
	setup_fake_vm
	unit_shadow_fixture alias 1
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC != 0 )) && [[ "$UNIT_SHADOW_ERR" == *"not the packaged"* ]] &&
		[[ "$(readlink "$FAKE_VM/etc/systemd/system/xpfd.service")" == /opt/stale/xpfd.service ]] &&
		! fake_calls_contain '(rm|mv) .*/etc/systemd/system/xpfd\.service( |$)'; then
		ok "unit shadow (#18544): an alias symlink that keeps governing hard-fails and is not removed"
	else
		bad "unit shadow (#18544): an alias symlink in place of the packaged unit must hard-fail, untouched (rc=$UNIT_SHADOW_RC, link=$(readlink "$FAKE_VM/etc/systemd/system/xpfd.service"))"
	fi
	teardown_fake_vm
}

# With no packaged unit to fall back to, removing the /etc copy would leave
# the node with no unit at all. The reconcile must refuse and keep it.
test_unit_shadow_kept_without_packaged_unit_18544() {
	setup_fake_vm
	unit_shadow_fixture file 0
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC != 0 )) && [[ -f "$FAKE_VM/etc/systemd/system/xpfd.service" ]] &&
		[[ "$UNIT_SHADOW_ERR" == *"refusing to remove"* ]] &&
		! fake_calls_contain '(rm|mv) .*/etc/systemd/system/xpfd\.service( |$)'; then
		ok "unit shadow (#18544): no packaged unit -> hard fail, /etc copy kept"
	else
		bad "unit shadow (#18544): with no packaged unit the /etc copy must be kept and the deploy refused (rc=$UNIT_SHADOW_RC, /etc copy present=$([[ -f "$FAKE_VM/etc/systemd/system/xpfd.service" ]] && echo yes || echo no))"
	fi
	teardown_fake_vm
}

# A move that reports success while the file stays. The verdict comes from
# the unit systemd LOADED, not from the move's exit status.
test_unit_shadow_surviving_removal_hardfails_18544() {
	setup_fake_vm
	unit_shadow_fixture file 1
	FAKE_REMOVE_NOOP_PATH=/etc/systemd/system/xpfd.service
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC != 0 )) && [[ "$UNIT_SHADOW_ERR" == *"not the packaged"* ]]; then
		ok "unit shadow (#18544): a /etc copy still loaded after removal + daemon-reload hard-fails"
	else
		bad "unit shadow (#18544): a /etc copy that survives removal must hard-fail on the LOADED unit (rc=$UNIT_SHADOW_RC)"
	fi
	teardown_fake_vm
}

# No unit anywhere, so systemd loaded nothing. The cut cannot be governed
# by the packaged unit; fail here, ahead of the cut.
test_unit_shadow_no_loaded_unit_hardfails_18544() {
	setup_fake_vm
	unit_shadow_fixture none 0
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC != 0 )) && [[ "$UNIT_SHADOW_ERR" == *"not loaded"* ]]; then
		ok "unit shadow (#18544): no loaded xpfd unit hard-fails"
	else
		bad "unit shadow (#18544): no loaded xpfd unit must hard-fail (rc=$UNIT_SHADOW_RC)"
	fi
	teardown_fake_vm
}

# The /etc copy outranked a runtime unit in /run/systemd/system. Removing it
# PROMOTES that unit over the packaged one. "A fragment exists and it is not
# /etc" would pass this; the positive check must refuse it and put the
# previous unit back, so the node is as it was before the deploy.
test_unit_shadow_promoted_runtime_unit_rolls_back_18544() {
	setup_fake_vm
	mkdir -p "$FAKE_VM/run/systemd/system"
	printf '[Service]\nExecStart=/usr/local/sbin/xpfd\n' >"$FAKE_VM/run/systemd/system/xpfd.service"
	unit_shadow_fixture file 1
	local problems=()
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	(( UNIT_SHADOW_RC != 0 )) || problems+=("reconcile passed (rc=0) with /run/systemd/system/xpfd.service loaded")
	[[ "$UNIT_SHADOW_ERR" == *"not the packaged"* ]] || problems+=("no 'not the packaged' diagnostic")
	grep -qx 'KillMode=control-group' "$FAKE_VM/etc/systemd/system/xpfd.service" 2>/dev/null ||
		problems+=("the previous /etc copy was not put back")
	[[ "$(fake_systemd_loaded xpfd.service)" == /etc/systemd/system/xpfd.service ]] ||
		problems+=("systemd has '$(fake_systemd_loaded xpfd.service)' loaded after the rollback")
	[[ "$(readlink "$FAKE_VM/etc/systemd/system/multi-user.target.wants/xpfd.service")" == /etc/systemd/system/xpfd.service ]] ||
		problems+=("the wants link was re-pointed despite the failed check")
	if (( ${#problems[@]} )); then
		bad "unit shadow (#18544): a promoted non-packaged unit must fail and roll back: ${problems[*]}"
	else
		ok "unit shadow (#18544): a promoted /run/systemd/system unit fails the positive check and the /etc copy is put back"
	fi
	teardown_fake_vm
}

# The packaged file is the fragment, but systemd rejects it (LoadState
# bad-setting, e.g. a directive the node's systemd does not know). The path
# alone would pass; LoadState must not.
test_unit_shadow_packaged_unit_rejected_rolls_back_18544() {
	setup_fake_vm
	unit_shadow_fixture file 1
	FAKE_LOADSTATE_OVERRIDE=xpfd.service=bad-setting
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC != 0 )) && [[ "$UNIT_SHADOW_ERR" == *"not loaded"* ]] &&
		grep -qx 'KillMode=control-group' "$FAKE_VM/etc/systemd/system/xpfd.service" 2>/dev/null &&
		[[ "$(fake_systemd_loaded xpfd.service)" == /etc/systemd/system/xpfd.service ]]; then
		ok "unit shadow (#18544): a packaged unit systemd rejects fails LoadState and the /etc copy is put back"
	else
		bad "unit shadow (#18544): a rejected packaged unit must fail on LoadState and roll back (rc=$UNIT_SHADOW_RC, loaded=$(fake_systemd_loaded xpfd.service))"
	fi
	teardown_fake_vm
}

# The raw deploy also pushes both boot barriers into /etc, shadowing their
# packaged copies. This uses the udp-node link shape: every install link
# (sysinit.target.wants for WantedBy=, systemd-networkd.service.requires and
# xpfd.service.requires for RequiredBy=) targets the /etc copy. After the
# reconcile, all three units load the packaged file. Every install link still
# exists, so enablement and RequiredBy= survive, and each one targets the
# packaged file.
test_unit_shadow_barrier_units_reconciled_18544() {
	setup_fake_vm
	local etc="$FAKE_VM/etc/systemd/system" u l problems=()
	local -a links=(
		multi-user.target.wants/xpfd.service
		sysinit.target.wants/xpf-transit-closed.service
		systemd-networkd.service.requires/xpf-transit-closed.service
		sysinit.target.wants/xpf-input-closed.service
		systemd-networkd.service.requires/xpf-input-closed.service
		xpfd.service.requires/xpf-input-closed.service
	)
	mkdir -p "$FAKE_VM/usr/lib/systemd/system"
	for u in xpfd.service xpf-transit-closed.service xpf-input-closed.service; do
		printf '[Unit]\nDescription=stale raw push of %s\n' "$u" >"$etc/$u"
		printf '[Unit]\nDescription=packaged %s\n' "$u" >"$FAKE_VM/usr/lib/systemd/system/$u"
	done
	for l in "${links[@]}"; do
		mkdir -p "$etc/$(dirname "$l")"
		ln -s "/etc/systemd/system/$(basename "$l")" "$etc/$l"
	done
	fake_systemd_boot
	unit_shadow_run deploy_reconcile_unit_shadows vm
	(( UNIT_SHADOW_RC == 0 )) || problems+=("rc=$UNIT_SHADOW_RC: $UNIT_SHADOW_ERR")
	for u in xpfd.service xpf-transit-closed.service xpf-input-closed.service; do
		[[ -e "$etc/$u" ]] && problems+=("$u: /etc copy still on disk")
		[[ "$(fake_systemd_loaded "$u")" == "/usr/lib/systemd/system/$u" ]] ||
			problems+=("$u: loaded '$(fake_systemd_loaded "$u")'")
	done
	for l in "${links[@]}"; do
		if [[ ! -L "$etc/$l" ]]; then
			problems+=("$l: install link gone (unit no longer enabled / RequiredBy= lost)")
		elif [[ "$(readlink "$etc/$l")" != "/usr/lib/systemd/system/$(basename "$l")" ]]; then
			problems+=("$l -> $(readlink "$etc/$l")")
		fi
	done
	fake_calls_contain "$UNIT_SHADOW_SERVICE_TOUCH" &&
		problems+=("touched a live unit: $(grep -E "$UNIT_SHADOW_SERVICE_TOUCH" "$FAKE_CALL_LOG" | head -n1)")
	if (( ${#problems[@]} )); then
		bad "unit shadow (#18544): xpfd + both boot barriers must load the packaged units with every install link kept: ${problems[*]}"
	else
		ok "unit shadow (#18544): xpfd + both boot barriers load the packaged units; all 6 install links kept and re-pointed; no unit touched"
	fi
	teardown_fake_vm
}

# An earlier run was interrupted after its move: the copy is parked, the /etc
# path is empty, and no reload ever ran. This run finds nothing to move
# (removed=0), and its check fails because a /run unit is promoted. It must
# still put the parked copy back and name it, not leave the node on an
# unverified unit with the copy stranded (seat H, round 2).
test_unit_shadow_interrupted_stash_restored_18544() {
	setup_fake_vm
	mkdir -p "$FAKE_VM/run/systemd/system" "$FAKE_VM/var/lib/xpf-deploy-unit-shadow"
	printf '[Service]\nExecStart=/usr/local/sbin/xpfd\n' >"$FAKE_VM/run/systemd/system/xpfd.service"
	unit_shadow_fixture none 1
	printf '[Service]\nExecStart=/usr/local/sbin/xpfd\nKillMode=control-group\n' \
		>"$FAKE_VM/var/lib/xpf-deploy-unit-shadow/xpfd.service"
	fake_systemd_set_loaded xpfd.service /etc/systemd/system/xpfd.service
	local problems=()
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	(( UNIT_SHADOW_RC != 0 )) || problems+=("reconcile passed with /run/systemd/system/xpfd.service loaded")
	[[ "$UNIT_SHADOW_ERR" == *"/var/lib/xpf-deploy-unit-shadow/xpfd.service"* ]] ||
		problems+=("the error does not name the parked copy")
	grep -qx 'KillMode=control-group' "$FAKE_VM/etc/systemd/system/xpfd.service" 2>/dev/null ||
		problems+=("the parked copy was not put back at /etc")
	[[ -e "$FAKE_VM/var/lib/xpf-deploy-unit-shadow/xpfd.service" ]] && problems+=("the parked copy is still stranded")
	[[ "$(fake_systemd_loaded xpfd.service)" == /etc/systemd/system/xpfd.service ]] ||
		problems+=("systemd has '$(fake_systemd_loaded xpfd.service)' loaded after the restore")
	if (( ${#problems[@]} )); then
		bad "unit shadow (#18544): a copy parked by an interrupted run must be restored on a failed check: ${problems[*]}"
	else
		ok "unit shadow (#18544): a copy parked by an interrupted earlier run is restored and named when the check fails"
	fi
	teardown_fake_vm
}

# The rollback's reload fails. The error must say so, not claim the node is
# "as it was" while systemd still has the unverified unit loaded.
test_unit_shadow_rollback_reload_failure_reported_18544() {
	setup_fake_vm
	mkdir -p "$FAKE_VM/run/systemd/system"
	printf '[Service]\nExecStart=/usr/local/sbin/xpfd\n' >"$FAKE_VM/run/systemd/system/xpfd.service"
	unit_shadow_fixture file 1
	FAKE_RELOAD_FAIL_FROM=2
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC != 0 )) && [[ "$UNIT_SHADOW_ERR" == *"daemon-reload FAILED"* ]] &&
		[[ "$UNIT_SHADOW_ERR" != *"as it was"* ]]; then
		ok "unit shadow (#18544): a failed rollback reload is reported, not claimed as a clean restore"
	else
		bad "unit shadow (#18544): a failed rollback reload must be reported truthfully (rc=$UNIT_SHADOW_RC, err=$UNIT_SHADOW_ERR)"
	fi
	teardown_fake_vm
}

# A deb pinned through XPF_DEPLOY_DEB_PATH can predate the boot barriers
# (#9852, #10751) and ship no packaged copy. On a raw-deployed node the /etc
# barrier copies are then the only ones. The barriers must be skipped with a
# warning, while xpfd, which is required, is still reconciled (seat G).
test_unit_shadow_unpackaged_barrier_skipped_18544() {
	setup_fake_vm
	unit_shadow_fixture file 1
	local etc="$FAKE_VM/etc/systemd/system" u problems=()
	for u in xpf-transit-closed.service xpf-input-closed.service; do
		printf '[Unit]\nDescription=raw push of %s\n' "$u" >"$etc/$u"
	done
	fake_systemd_boot
	unit_shadow_run deploy_reconcile_unit_shadows vm
	(( UNIT_SHADOW_RC == 0 )) || problems+=("rc=$UNIT_SHADOW_RC: $UNIT_SHADOW_ERR")
	for u in xpf-transit-closed.service xpf-input-closed.service; do
		[[ -f "$etc/$u" ]] || problems+=("$u: the only copy was removed")
		[[ "$UNIT_SHADOW_ERR" == *"No packaged $u"* ]] || problems+=("$u: no skip warning")
	done
	[[ "$(fake_systemd_loaded xpfd.service)" == /usr/lib/systemd/system/xpfd.service ]] ||
		problems+=("xpfd not reconciled: loaded '$(fake_systemd_loaded xpfd.service)'")
	if (( ${#problems[@]} )); then
		bad "unit shadow (#18544): unpackaged barriers must be skipped, xpfd still reconciled: ${problems[*]}"
	else
		ok "unit shadow (#18544): a deb with no packaged barriers skips them with a warning and still reconciles xpfd"
	fi
	teardown_fake_vm
}

# One unit in the loop fails its check. The wrapper must fail the deploy, not
# carry on to the cut with that unit unverified.
test_unit_shadow_loop_propagates_unit_failure_18544() {
	setup_fake_vm
	unit_shadow_fixture file 1
	local etc="$FAKE_VM/etc/systemd/system" u
	mkdir -p "$FAKE_VM/run/systemd/system"
	for u in xpf-transit-closed.service xpf-input-closed.service; do
		printf '[Unit]\nDescription=raw push of %s\n' "$u" >"$etc/$u"
		printf '[Unit]\nDescription=packaged %s\n' "$u" >"$FAKE_VM/usr/lib/systemd/system/$u"
	done
	printf '[Unit]\nDescription=runtime %s\n' xpf-transit-closed.service \
		>"$FAKE_VM/run/systemd/system/xpf-transit-closed.service"
	fake_systemd_boot
	unit_shadow_run deploy_reconcile_unit_shadows vm
	if (( UNIT_SHADOW_RC != 0 )) && [[ "$UNIT_SHADOW_ERR" == *"xpf-transit-closed.service"*"not the packaged"* ]]; then
		ok "unit shadow (#18544): one failing unit fails the whole reconcile"
	else
		bad "unit shadow (#18544): a failing unit in the loop must fail the deploy (rc=$UNIT_SHADOW_RC)"
	fi
	teardown_fake_vm
}

# A parked copy exists, but the /etc path is occupied (here by an alias). The
# restore must not overwrite what is there; it names both and fails.
test_unit_shadow_occupied_path_not_overwritten_18544() {
	setup_fake_vm
	unit_shadow_fixture alias 1
	mkdir -p "$FAKE_VM/var/lib/xpf-deploy-unit-shadow"
	printf '[Service]\nKillMode=control-group\n' >"$FAKE_VM/var/lib/xpf-deploy-unit-shadow/xpfd.service"
	unit_shadow_run deploy_reconcile_unit_shadow vm xpfd.service
	if (( UNIT_SHADOW_RC != 0 )) && [[ "$UNIT_SHADOW_ERR" == *"NOT restored"* ]] &&
		[[ "$(readlink "$FAKE_VM/etc/systemd/system/xpfd.service")" == /opt/stale/xpfd.service ]] &&
		[[ -f "$FAKE_VM/var/lib/xpf-deploy-unit-shadow/xpfd.service" ]]; then
		ok "unit shadow (#18544): a parked copy is never restored over an occupied /etc path"
	else
		bad "unit shadow (#18544): an occupied /etc path must not be overwritten by the restore (rc=$UNIT_SHADOW_RC)"
	fi
	teardown_fake_vm
}

# An interrupted run parked a barrier, and the deb deployed now predates the
# barriers. The parked copy is the unit's ONLY copy. It must go back to /etc,
# or the node boots without the transit barrier while its
# systemd-networkd.service.requires link still names it (both seats, round 3).
test_unit_shadow_unpackaged_barrier_stash_restored_18544() {
	setup_fake_vm
	unit_shadow_fixture file 1
	local etc="$FAKE_VM/etc/systemd/system" stash="$FAKE_VM/var/lib/xpf-deploy-unit-shadow" problems=()
	mkdir -p "$stash" "$etc/systemd-networkd.service.requires"
	printf '[Unit]\nDescription=raw push of transit barrier\n' >"$stash/xpf-transit-closed.service"
	ln -s /etc/systemd/system/xpf-transit-closed.service "$etc/systemd-networkd.service.requires/xpf-transit-closed.service"
	printf '[Unit]\nDescription=raw push of input barrier\n' >"$etc/xpf-input-closed.service"
	fake_systemd_boot
	unit_shadow_run deploy_reconcile_unit_shadows vm
	(( UNIT_SHADOW_RC == 0 )) || problems+=("rc=$UNIT_SHADOW_RC: $UNIT_SHADOW_ERR")
	grep -q 'raw push of transit barrier' "$etc/xpf-transit-closed.service" 2>/dev/null ||
		problems+=("the parked transit barrier was not put back at /etc")
	[[ -e "$stash/xpf-transit-closed.service" ]] && problems+=("the parked copy is still stranded")
	[[ "$UNIT_SHADOW_ERR" == *"Put the parked"*"xpf-transit-closed.service"* ]] ||
		problems+=("no warning naming the restore")
	[[ "$UNIT_SHADOW_ERR" == *"Leaving /etc/systemd/system/xpf-transit-closed.service as it is"* ]] &&
		problems+=("warned 'as it is' about a path that was empty")
	[[ "$(fake_systemd_loaded xpf-transit-closed.service)" == /etc/systemd/system/xpf-transit-closed.service ]] ||
		problems+=("transit barrier not loaded after the restore: '$(fake_systemd_loaded xpf-transit-closed.service)'")
	[[ -f "$etc/xpf-input-closed.service" ]] || problems+=("the input barrier's only copy was removed")
	if (( ${#problems[@]} )); then
		bad "unit shadow (#18544): a parked barrier must be restored when the deb ships none: ${problems[*]}"
	else
		ok "unit shadow (#18544): a barrier parked by an interrupted run is put back when the deployed deb ships no packaged copy"
	fi
	teardown_fake_vm
}

# The same, but the /etc path is occupied: the restore must not overwrite it,
# and the warning must name the parked copy rather than claim nothing is
# wrong.
test_unit_shadow_unpackaged_barrier_occupied_named_18544() {
	setup_fake_vm
	unit_shadow_fixture file 1
	local etc="$FAKE_VM/etc/systemd/system" stash="$FAKE_VM/var/lib/xpf-deploy-unit-shadow"
	mkdir -p "$stash"
	printf '[Unit]\nDescription=parked transit barrier\n' >"$stash/xpf-transit-closed.service"
	printf '[Unit]\nDescription=current transit barrier\n' >"$etc/xpf-transit-closed.service"
	fake_systemd_boot
	unit_shadow_run deploy_reconcile_unit_shadows vm
	if (( UNIT_SHADOW_RC == 0 )) &&
		grep -q 'current transit barrier' "$etc/xpf-transit-closed.service" 2>/dev/null &&
		[[ -f "$stash/xpf-transit-closed.service" ]] &&
		[[ "$UNIT_SHADOW_ERR" == *"/var/lib/xpf-deploy-unit-shadow/xpf-transit-closed.service"*"NOT restored"* ]]; then
		ok "unit shadow (#18544): with no packaged barrier, a parked copy is named and never restored over an occupied /etc path"
	else
		bad "unit shadow (#18544): an occupied barrier path must be kept and the parked copy named (rc=$UNIT_SHADOW_RC)"
	fi
	teardown_fake_vm
}

# The restore in the skip branch reloads; when that reload fails, the warning
# must say so rather than report a clean restore.
test_unit_shadow_unpackaged_barrier_reload_failure_reported_18544() {
	setup_fake_vm
	unit_shadow_fixture file 1
	local stash="$FAKE_VM/var/lib/xpf-deploy-unit-shadow"
	mkdir -p "$stash"
	printf '[Unit]\nDescription=raw push of transit barrier\n' >"$stash/xpf-transit-closed.service"
	fake_systemd_boot
	# Reload #1 is xpfd's own reconcile; #2 is the barrier restore.
	FAKE_RELOAD_FAIL_FROM=2
	unit_shadow_run deploy_reconcile_unit_shadows vm
	if (( UNIT_SHADOW_RC == 0 )) && [[ "$UNIT_SHADOW_ERR" == *"xpf-transit-closed.service, but daemon-reload FAILED"* ]] &&
		[[ "$UNIT_SHADOW_ERR" != *"xpf-transit-closed.service and reloaded"* ]]; then
		ok "unit shadow (#18544): a failed reload after a skip-branch restore is reported"
	else
		bad "unit shadow (#18544): a failed reload after a skip-branch restore must be reported (rc=$UNIT_SHADOW_RC)"
	fi
	teardown_fake_vm
}

# The helper is useless unless the deb path calls it, and the call's
# POSITION matters. After the deb install, the packaged units on disk are the
# ones being deployed. Before the `upgrade --rolling` cut, the cut's stop
# already runs under the packaged KillMode. The call is anchored at line end:
# a backgrounded `... &` call would race the cut.
test_unit_shadow_reconcile_wired_into_deb_deploy_18544() {
	local code n_install n_reconcile n_cut
	code=$(awk '/^deploy_vm_deb\(\)/,/^}/' "$SCRIPT_DIR/cluster-setup.sh")
	_body_line() {
		grep -nE "$1" <<<"$code" | grep -vE '^[0-9]+:[[:space:]]*#' | head -n1 | cut -d: -f1
	}
	# shellcheck disable=SC2016  # literal $rinst/$deb: matching source text
	n_install=$(_body_line '^[[:space:]]*deploy_install_deb "\$rinst" "\$deb"')
	# shellcheck disable=SC2016  # literal $rinst: matching source text
	n_reconcile=$(_body_line '^[[:space:]]*deploy_reconcile_unit_shadows "\$rinst"[[:space:]]*$')
	n_cut=$(_body_line 'xpfd upgrade --rolling')
	if [[ -z "$n_reconcile" ]]; then
		bad "unit shadow wiring (#18544): deploy_vm_deb never calls deploy_reconcile_unit_shadows as a plain foreground statement"
	elif [[ -z "$n_install" || -z "$n_cut" ]]; then
		bad "unit shadow wiring (#18544): could not locate the install/cut anchors in deploy_vm_deb; the test is stale, fix the pattern"
	elif (( n_install < n_reconcile && n_reconcile < n_cut )); then
		ok "unit shadow wiring (#18544): deploy_vm_deb reconciles after the deb install (:$n_install) and before the cut (:$n_cut)"
	else
		bad "unit shadow wiring (#18544): reconcile at :$n_reconcile must sit between the deb install (:$n_install) and the cut (:$n_cut)"
	fi
	unset -f _body_line
}

test_reconcile_stale_pin_removes_managed() {
	setup_fake_vm
	mkdir -p "$FAKE_VM/etc/systemd/system/xpfd.service.d"
	printf '[Service]\nExecStart=\nExecStart=/usr/local/share/xpf/versions/v1/xpfd\n' \
		> "$FAKE_VM$DEPLOY_VERSION_DROPIN"
	if ( deploy_reconcile_stale_pin vm ) >/dev/null 2>&1; then :; else
		bad "reconcile_stale_pin: should succeed removing the managed pin"; teardown_fake_vm; return
	fi
	if [[ -f "$FAKE_VM$DEPLOY_VERSION_DROPIN" ]]; then
		bad "reconcile_stale_pin: managed pin still present after reconcile"
	elif [[ -d "$FAKE_VM/etc/systemd/system/xpfd.service.d" ]]; then
		bad "reconcile_stale_pin: empty drop-in dir not removed"
	else
		ok "reconcile_stale_pin: managed pin + empty dir removed"
	fi
	teardown_fake_vm
}

test_reconcile_stale_pin_no_pin_noop() {
	setup_fake_vm
	if ( deploy_reconcile_stale_pin vm ) >/dev/null 2>&1; then
		ok "reconcile_stale_pin: clean VM is a no-op (passes)"
	else
		bad "reconcile_stale_pin: clean VM should pass"
	fi
	teardown_fake_vm
}

test_reconcile_stale_pin_foreign_override_hardfails() {
	setup_fake_vm
	mkdir -p "$FAKE_VM/etc/systemd/system/xpfd.service.d"
	# A NON-managed ExecStart override (operator-authored) must HARD FAIL.
	printf '[Service]\nExecStart=\nExecStart=/opt/custom/xpfd\n' \
		> "$FAKE_VM/etc/systemd/system/xpfd.service.d/50-operator.conf"
	if ( deploy_reconcile_stale_pin vm ) >/dev/null 2>&1; then
		bad "reconcile_stale_pin: foreign ExecStart override MUST hard-fail"
	else
		ok "reconcile_stale_pin: foreign ExecStart override hard-fails"
	fi
	teardown_fake_vm
}

test_reconcile_dangling_sbin_removes() {
	setup_fake_vm
	# Dangling symlink into a removed versions dir.
	ln -s /usr/local/share/xpf/versions/current/xpfd "$FAKE_VM/usr/local/sbin/xpfd"
	if ( deploy_reconcile_dangling_sbin vm ) >/dev/null 2>&1; then :; else
		bad "reconcile_dangling_sbin: should succeed"; teardown_fake_vm; return
	fi
	if [[ -L "$FAKE_VM/usr/local/sbin/xpfd" ]]; then
		bad "reconcile_dangling_sbin: dangling symlink not removed"
	else
		ok "reconcile_dangling_sbin: dangling symlink removed (push can land a file)"
	fi
	# A subsequent push must now succeed (mock fails on dangling symlink).
	local lb; lb=$(mktemp); make_local_bin "$lb" "FRESH"
	if incus file push "$lb" "vm/usr/local/sbin/xpfd" --mode 0755 2>/dev/null; then
		ok "reconcile_dangling_sbin: push lands a regular file afterward"
	else
		bad "reconcile_dangling_sbin: push still fails after reconcile"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_reconcile_dangling_sbin_keeps_valid() {
	setup_fake_vm
	# A VALID symlink (target exists) is NOT removed.
	make_local_bin "$FAKE_VM/usr/local/sbin/.xpfd-real" "REAL"
	ln -s .xpfd-real "$FAKE_VM/usr/local/sbin/xpfd"
	( deploy_reconcile_dangling_sbin vm ) >/dev/null 2>&1
	if [[ -L "$FAKE_VM/usr/local/sbin/xpfd" ]]; then
		ok "reconcile_dangling_sbin: valid symlink preserved"
	else
		bad "reconcile_dangling_sbin: wrongly removed a VALID symlink"
	fi
	teardown_fake_vm
}

test_verify_running_match() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "RUNNING-OK"
	cp "$lb" "$FAKE_VM/usr/local/sbin/xpfd"
	FAKE_MAINPID="4242"
	FAKE_EXECSTART="/usr/local/sbin/xpfd"
	if ( deploy_verify_running_xpfd vm "$lb" ) >/dev/null 2>&1; then
		ok "verify_running: running sha == pushed + base ExecStart passes"
	else
		bad "verify_running: matching run should pass"
	fi
	rm -f "$lb"; teardown_fake_vm
}

# #8302: the running-exe readback was EXTRACTED from deploy_verify_running_xpfd
# into deploy_running_xpfd_sha256 so the ledger emitter
# (test/incus/harness-result.sh) reuses the one readback rather than growing a
# second one free to disagree with it. The cells above exercise it through the
# wrapper; these two pin the extracted function's OWN contract, which the
# wrapper cannot express because it dies on both of these inputs.
test_running_sha_returns_the_live_sha() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "RUNNING-OK"
	cp "$lb" "$FAKE_VM/usr/local/sbin/xpfd"
	FAKE_MAINPID="4242"
	local want got
	want=$(sha256sum "$lb" | awk '{print $1}')
	got=$(deploy_running_xpfd_sha256 vm 1)
	if [[ "$got" == "$want" ]]; then
		ok "running_sha: echoes the LIVE process image's sha256"
	else
		bad "running_sha: got '$got', want '$want'"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_running_sha_empty_instance_does_not_read_the_local_host() {
	setup_fake_vm
	# An empty instance name must NOT fall through to reading this machine's
	# own xpfd -- that would be a value indistinguishable from a healthy
	# readback, attributing a measurement to the wrong binary entirely.
	local got rc
	got=$(deploy_running_xpfd_sha256 "" 1); rc=$?
	if [[ $rc -ne 0 && -z "$got" ]]; then
		ok "running_sha: an empty instance name returns EMPTY rc!=0, never a local fallback"
	else
		bad "running_sha: empty instance gave rc=$rc out='$got'"
	fi
	teardown_fake_vm
}

test_helper_running_sha_returns_live_sha() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "HELPER-RUNNING-OK"
	cp "$lb" "$FAKE_VM/usr/local/sbin/xpf-userspace-dp"
	FAKE_HELPER_PIDS="4242"
	local want got
	want=$(sha256sum "$lb" | awk '{print $1}')
	got=$(deploy_running_xpf_userspace_dp_sha256 vm 1)
	if [[ "$got" == "$want" ]]; then
		ok "helper_running_sha: echoes the LIVE helper image sha256"
	else
		bad "helper_running_sha: got '$got', want '$want'"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_helper_running_sha_rejects_empty_instance() {
	setup_fake_vm
	local got rc
	got=$(deploy_running_xpf_userspace_dp_sha256 "" 1); rc=$?
	if [[ $rc -ne 0 && -z "$got" ]]; then
		ok "helper_running_sha: empty instance returns EMPTY rc!=0"
	else
		bad "helper_running_sha: empty instance gave rc=$rc out='$got'"
	fi
	teardown_fake_vm
}

test_helper_running_sha_rejects_absent_helper() {
	setup_fake_vm
	FAKE_HELPER_PIDS=""
	local got rc
	got=$(deploy_running_xpf_userspace_dp_sha256 vm 1); rc=$?
	if [[ $rc -ne 0 && -z "$got" ]]; then
		ok "helper_running_sha: absent helper returns EMPTY rc!=0"
	else
		bad "helper_running_sha: absent helper gave rc=$rc out='$got'"
	fi
	teardown_fake_vm
}

test_helper_running_sha_rejects_duplicate_helpers() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "HELPER-DUPLICATE"
	cp "$lb" "$FAKE_VM/usr/local/sbin/xpf-userspace-dp"
	FAKE_HELPER_PIDS="4242 4343"
	local got rc
	got=$(deploy_running_xpf_userspace_dp_sha256 vm 1); rc=$?
	if [[ $rc -ne 0 && -z "$got" ]]; then
		ok "helper_running_sha: duplicate helper PIDs fail closed"
	else
		bad "helper_running_sha: duplicate PIDs gave rc=$rc out='$got'"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_helper_verify_stale_binary_hardfails() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "HELPER-NEW-BUILD"
	make_local_bin "$FAKE_VM/usr/local/sbin/xpf-userspace-dp" "HELPER-OLD-BUILD"
	FAKE_HELPER_PIDS="4242"
	if ( deploy_verify_running_xpf_userspace_dp vm "$lb" ) >/dev/null 2>&1; then
		bad "helper_verify_running: stale helper MUST hard-fail"
	else
		ok "helper_verify_running: stale helper hard-fails"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_verify_running_stale_pin_hardfails() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "RUNNING-OK"
	cp "$lb" "$FAKE_VM/usr/local/sbin/xpfd"
	FAKE_MAINPID="4242"
	# ExecStart points at a versioned path => a pin survived => MUST hard-fail.
	FAKE_EXECSTART="/usr/local/share/xpf/versions/v1/xpfd"
	if ( deploy_verify_running_xpfd vm "$lb" ) >/dev/null 2>&1; then
		bad "verify_running: surviving version pin MUST hard-fail"
	else
		ok "verify_running: surviving version pin hard-fails (ExecStart != base)"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_verify_running_stale_binary_hardfails() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "NEW-BUILD"
	# VM is running the OLD binary (different content) at the base path.
	make_local_bin "$FAKE_VM/usr/local/sbin/xpfd" "OLD-BUILD"
	FAKE_MAINPID="4242"
	FAKE_EXECSTART="/usr/local/sbin/xpfd"
	if ( deploy_verify_running_xpfd vm "$lb" ) >/dev/null 2>&1; then
		bad "verify_running: stale running binary MUST hard-fail"
	else
		ok "verify_running: stale running binary hard-fails (run sha != pushed)"
	fi
	rm -f "$lb"; teardown_fake_vm
}

# ── #1864 verify-dataplane pre-flight (#6493) ────────────────────────
# The gate the standalone deploy was missing. Three properties:
#   1. a REJECT hard-fails (rc != 0) AND touches nothing on the box — no
#      systemctl stop, no push into /usr/local/sbin. That is the whole point:
#      the old daemon keeps forwarding while the operator rebuilds.
#   2. a PASS returns 0 so the deploy proceeds.
#   3. the staged /tmp/xpfd.preflight is removed on BOTH paths.
# RED on revert: drop the die() and (1) flips; drop the cleanup call from
# either path and (3) flips; hoist the call below the stop in setup.sh and the
# ORDERING test below flips.

test_preflight_pass_proceeds() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "GOOD-SHIM"
	FAKE_VERIFY_RC=0
	if ( deploy_verify_dataplane_preflight vm "$lb" ) >/dev/null 2>&1; then
		ok "preflight: verifier PASS lets the deploy proceed (rc 0)"
	else
		bad "preflight: verifier PASS must not abort the deploy"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_preflight_reject_hardfails() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "BAD-SHIM"
	FAKE_VERIFY_RC=1
	if ( deploy_verify_dataplane_preflight vm "$lb" ) >/dev/null 2>&1; then
		bad "preflight: verifier REJECT MUST hard-fail (this is the #1864 mode)"
	else
		ok "preflight: verifier REJECT hard-fails (rc!=0, deploy aborts)"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_preflight_reject_touches_nothing() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "BAD-SHIM"
	# The VM is running the OLD binary; a REJECT must leave it exactly there.
	make_local_bin "$FAKE_VM/usr/local/sbin/xpfd" "OLD-RUNNING"
	FAKE_VERIFY_RC=1
	# Subshell for the rc (die() exits); the call log is a file so it survives.
	local rc=0
	( deploy_verify_dataplane_preflight vm "$lb" ) >/dev/null 2>&1 || rc=$?
	if [[ $rc -eq 0 ]]; then
		bad "preflight: REJECT must not return 0"
		rm -f "$lb"; teardown_fake_vm; return
	fi
	if fake_calls_contain "systemctl stop"; then
		bad "preflight: REJECT stopped the daemon — the box was taken down to learn the binary is bad"
	elif fake_calls_contain "vm/usr/local/sbin/xpfd"; then
		bad "preflight: REJECT pushed into /usr/local/sbin — the bad binary replaced the good one"
	elif [[ "$(cat "$FAKE_VM/usr/local/sbin/xpfd")" != "OLD-RUNNING" ]]; then
		bad "preflight: REJECT overwrote the running binary"
	else
		ok "preflight: REJECT leaves the old daemon untouched (no stop, no sbin push)"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_preflight_cleans_up_on_pass() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "GOOD-SHIM"
	FAKE_VERIFY_RC=0
	( deploy_verify_dataplane_preflight vm "$lb" ) >/dev/null 2>&1
	if [[ -e "$FAKE_VM/tmp/xpfd.preflight" ]]; then
		bad "preflight: staged candidate left behind after PASS"
	else
		ok "preflight: staged /tmp/xpfd.preflight removed after PASS"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_preflight_cleans_up_on_reject() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "BAD-SHIM"
	FAKE_VERIFY_RC=1
	( deploy_verify_dataplane_preflight vm "$lb" ) >/dev/null 2>&1
	if [[ -e "$FAKE_VM/tmp/xpfd.preflight" ]]; then
		bad "preflight: staged candidate left behind after REJECT (poisons the next probe's diagnosis)"
	else
		ok "preflight: staged /tmp/xpfd.preflight removed after REJECT"
	fi
	rm -f "$lb"; teardown_fake_vm
}

# #9558: exit 3 is the #1864 kernel-verifier reject; legacy other refusals
# (for example a live pinned-map ABI mismatch) exit 1, and "make generate"
# cannot fix those. A presence check alone would pass the pre-fix wrapper,
# which printed the #1864 text for BOTH, so the exit-1 cell asserts that
# remediation is absent. #17769 adds distinct code-4/5 remediation cells below.
test_preflight_verifier_reject_prescribes_1864_remediation() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "BAD-SHIM"
	FAKE_VERIFY_RC=3
	local out rc=0
	out=$( ( deploy_verify_dataplane_preflight vm "$lb" ) 2>&1 ) || rc=$?
	if [[ $rc -eq 0 ]]; then
		bad "preflight #9558: exit 3 (kernel-verifier REJECT) must hard-fail"
	elif [[ "$out" != *"#1864 failure mode"* || "$out" != *"make generate"* ]]; then
		bad "preflight #9558: exit 3 must print the #1864 make-generate remediation; got: $out"
	else
		ok "preflight #9558: exit 3 (kernel-verifier REJECT) prints the #1864 make-generate remediation"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_preflight_low_headroom_prescribes_budget_remediation() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "LOW-HEADROOM-SHIM"
	FAKE_VERIFY_RC=4
	local out rc=0
	out=$( ( deploy_verify_dataplane_preflight vm "$lb" ) 2>&1 ) || rc=$?
	if [[ $rc -eq 0 ]]; then
		bad "preflight #17769: exit 4 (LOW-HEADROOM) must hard-fail"
	elif [[ "$out" != *"(exit 4)"* || "$out" != *"LOW-HEADROOM"* ||
		"$out" != *"Free verifier headroom"* || "$out" != *"sufficient measured headroom"* ]]; then
		bad "preflight #17769: exit 4 must prescribe measured headroom remediation; got: $out"
	elif [[ "$out" == *"rebuilding the shim will not help"* || "$out" == *"stale pin cleared"* ]]; then
		bad "preflight #17769: exit 4 received the unrelated generic/pinned-map remediation; got: $out"
	else
		ok "preflight #17769: exit 4 refuses with low-headroom remediation, not stale-pin advice"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_preflight_unmeasured_headroom_prescribes_measurement_remediation() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "UNMEASURED-HEADROOM-SHIM"
	FAKE_VERIFY_RC=5
	local out rc=0
	out=$( ( deploy_verify_dataplane_preflight vm "$lb" ) 2>&1 ) || rc=$?
	if [[ $rc -eq 0 ]]; then
		bad "preflight #17769: exit 5 (UNMEASURED-HEADROOM) must hard-fail"
	elif [[ "$out" != *"(exit 5)"* || "$out" != *"UNMEASURED-HEADROOM"* ||
		"$out" != *"processed-instruction count was unavailable"* ||
		"$out" != *"kernel that reports processed-instruction counts"* ]]; then
		bad "preflight #17769: exit 5 must prescribe restoring measurement; got: $out"
	elif [[ "$out" == *"LOW-HEADROOM:"* || "$out" == *"Free verifier headroom"* ||
		"$out" == *"rebuilding the shim will not help"* || "$out" == *"stale pin cleared"* ]]; then
		bad "preflight #17769: exit 5 was confused with measured low headroom or generic refusal; got: $out"
	else
		ok "preflight #17769: exit 5 refuses with measurement remediation, not low-headroom/stale-pin advice"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_preflight_other_refusal_prescribes_no_make_generate() {
	setup_fake_vm
	local lb; lb=$(mktemp); make_local_bin "$lb" "PIN-ABI-MISMATCH"
	FAKE_VERIFY_RC=1
	local out rc=0
	out=$( ( deploy_verify_dataplane_preflight vm "$lb" ) 2>&1 ) || rc=$?
	if [[ $rc -eq 0 ]]; then
		bad "preflight #9558: exit 1 (non-verifier refusal) must hard-fail"
	elif [[ "$out" == *"make generate"* || "$out" == *"#1864 failure mode"* ]]; then
		bad "preflight #9558: exit 1 printed the #1864 make-generate remediation, which cannot fix a non-verifier refusal; got: $out"
	elif [[ "$out" != *"(exit 1)"* ]]; then
		bad "preflight #9558: an exit-1 refusal must name its exit status; got: $out"
	else
		ok "preflight #9558: exit 1 (non-verifier refusal) names its exit and prescribes no make generate"
	fi
	rm -f "$lb"; teardown_fake_vm
}

test_preflight_missing_local_binary_hardfails() {
	setup_fake_vm
	FAKE_VERIFY_RC=0
	# No local build at all: must fail loudly rather than push nothing and
	# "pass" a probe of a binary that does not exist.
	if ( deploy_verify_dataplane_preflight vm /nonexistent/xpfd ) >/dev/null 2>&1; then
		bad "preflight: absent local xpfd MUST hard-fail"
	else
		ok "preflight: absent local xpfd hard-fails before any remote work"
	fi
	teardown_fake_vm
}

# ── ORDERING: the call site position, not the function ───────────────
# The function can be perfect and the gate still useless if a caller runs it
# after `systemctl stop xpfd`. These read the real deploy scripts and assert the
# pre-flight call precedes every destructive step in the same function. Purely
# textual (no incus), and RED the moment either call is hoisted or removed.
# _first_line_matching <file> <grep-ere> -> line number of the first matching
# NON-COMMENT line, or empty.
#
# The comment filter is load-bearing, not tidiness: the pre-flight call sites
# are documented with prose that NAMES the destructive steps ("...runs before
# `systemctl stop xpfd`..."), so an unanchored sweep matches the explanation of
# the invariant instead of the code that breaks it — and reports the gate as
# mis-ordered while it is in fact correct. Caught by this very test on its
# first run.
_first_line_matching() {
	grep -nE "$2" "$1" 2>/dev/null \
		| awk -F: '{ line = $0; sub(/^[0-9]+:/, "", line); if (line !~ /^[[:space:]]*#/) { print $1; exit } }'
}

test_preflight_precedes_destructive_steps_standalone() {
	local f="${SCRIPT_DIR}/setup.sh"
	local pre stop push
	pre=$(_first_line_matching "$f" '^[[:space:]]*deploy_verify_dataplane_preflight ')
	stop=$(_first_line_matching "$f" 'systemctl stop xpfd')
	push=$(_first_line_matching "$f" 'incus file push .*/usr/local/sbin/xpfd')
	if [[ -z "$pre" ]]; then
		bad "ordering(setup.sh): no deploy_verify_dataplane_preflight call — the standalone deploy has NO verifier gate (#6493)"
	elif [[ -z "$stop" || -z "$push" ]]; then
		bad "ordering(setup.sh): could not locate the stop/push anchors — test is stale, fix the pattern"
	elif (( pre < stop && pre < push )); then
		ok "ordering(setup.sh): pre-flight at :$pre precedes stop(:$stop) and sbin push(:$push)"
	else
		bad "ordering(setup.sh): pre-flight at :$pre runs AFTER stop(:$stop)/push(:$push) — the box is already down when the gate fires"
	fi
}

test_preflight_precedes_destructive_steps_cluster() {
	local f="${SCRIPT_DIR}/cluster-setup.sh"
	local pre stop push
	pre=$(_first_line_matching "$f" '^[[:space:]]*deploy_verify_dataplane_preflight ')
	stop=$(_first_line_matching "$f" 'systemctl stop bpfrxd')
	push=$(_first_line_matching "$f" 'incus file push .*/usr/local/sbin/xpfd')
	if [[ -z "$pre" ]]; then
		bad "ordering(cluster-setup.sh): no deploy_verify_dataplane_preflight call — the #1869 gate was lost"
	elif [[ -z "$stop" || -z "$push" ]]; then
		bad "ordering(cluster-setup.sh): could not locate the stop/push anchors — test is stale, fix the pattern"
	elif (( pre < stop && pre < push )); then
		ok "ordering(cluster-setup.sh): pre-flight at :$pre precedes migration stop(:$stop) and sbin push(:$push)"
	else
		bad "ordering(cluster-setup.sh): pre-flight at :$pre runs AFTER stop(:$stop)/push(:$push)"
	fi
}

# ── Rolling-deploy node ordering (#4009) ─────────────────────────────
# Captured `cli -c "show chassis cluster status"` samples (FormatStatus,
# pkg/cluster/status.go). deploy_rolling_secondary_node must echo the RG0
# SECONDARY node index (upgrade it FIRST). RED-on-revert: the retired
# inline `grep "secondary:node0"` never matched these space-separated,
# lowercase rows, so a node0-secondary cluster wrongly resolved to
# node1-first — restarting the PRIMARY first → a spurious mid-deploy failover.

STATUS_NODE0_PRIMARY="Monitor Failure codes:
    CS  Cold Sync monitoring        FL  Fabric Connection monitoring

Cluster ID: 1
Node name: node0

Node    Priority  Status         Preempt  Manual   Monitor-failures

Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
node1   100       secondary      no       no       None
"

STATUS_NODE0_SECONDARY="Redundancy group: 0 , Failover count: 1
node0   100       secondary      no       no       None
node1   200       primary        no       no       None
"

# Active-active: node0 is SECONDARY for RG0 but PRIMARY for RG1. The decision
# must be scoped to RG0 (the mastership that steers the WAN path) → node0 first.
STATUS_MULTI_RG_NODE0_SEC_RG0="Redundancy group: 0 , Failover count: 1
node0   200       secondary      no       no       None
node1   100       primary        no       no       None

Redundancy group: 1 , Failover count: 2
node0   200       primary        no       no       None
node1   100       secondary      no       no       None
"

STATUS_SECONDARY_HOLD="Redundancy group: 0 , Failover count: 0
node0   100       secondary-hold no       no       None
node1   200       primary        no       no       None
"

STATUS_PEER_DOWN="Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
"

test_rolling_secondary_node0_primary() {
	local got; got=$(printf '%s' "$STATUS_NODE0_PRIMARY" | deploy_rolling_secondary_node)
	if [[ "$got" == 1 ]]; then
		ok "rolling: node0 primary -> upgrade node1 (secondary) first"
	else
		bad "rolling: node0 primary -> expected 1, got '$got'"
	fi
}

test_rolling_secondary_node0_secondary() {
	local got; got=$(printf '%s' "$STATUS_NODE0_SECONDARY" | deploy_rolling_secondary_node)
	if [[ "$got" == 0 ]]; then
		ok "rolling: node0 secondary -> upgrade node0 first (no spurious failover)"
	else
		bad "rolling: node0 secondary -> expected 0, got '$got' (retired secondary:node0 grep gives 1 -> restarts PRIMARY first)"
	fi
}

test_rolling_secondary_multi_rg_scoped_to_rg0() {
	local got; got=$(printf '%s' "$STATUS_MULTI_RG_NODE0_SEC_RG0" | deploy_rolling_secondary_node)
	if [[ "$got" == 0 ]]; then
		ok "rolling: multi-RG decision scoped to RG0 (node0 secondary in RG0)"
	else
		bad "rolling: multi-RG -> expected 0 (RG0), got '$got'"
	fi
}

test_rolling_secondary_hold_counts_as_secondary() {
	local got; got=$(printf '%s' "$STATUS_SECONDARY_HOLD" | deploy_rolling_secondary_node)
	if [[ "$got" == 0 ]]; then
		ok "rolling: node0 secondary-hold -> upgrade node0 first"
	else
		bad "rolling: secondary-hold -> expected 0, got '$got'"
	fi
}

test_rolling_secondary_peer_down_defaults() {
	local got; got=$(printf '%s' "$STATUS_PEER_DOWN" | deploy_rolling_secondary_node)
	if [[ "$got" == 1 ]]; then
		ok "rolling: node0 primary (peer down) -> default node1 first"
	else
		bad "rolling: peer-down -> expected 1, got '$got'"
	fi
}

test_rolling_secondary_empty_defaults() {
	local got; got=$(printf '' | deploy_rolling_secondary_node)
	if [[ "$got" == 1 ]]; then
		ok "rolling: empty/unparseable status -> default node1 first"
	else
		bad "rolling: empty -> expected 1, got '$got'"
	fi
}

test_rolling_rg_ids() {
	local got; got=$(printf '%s' "$STATUS_MULTI_RG_NODE0_SEC_RG0" | deploy_rolling_rg_ids | tr '\n' ' ')
	if [[ "$got" == "0 1 " ]]; then
		ok "rolling: rg-id extraction lists '0 1' for the post-deploy reassert"
	else
		bad "rolling: rg-ids -> expected '0 1 ', got '$got'"
	fi
}

# ── #6591 post-deploy reassert: fail-closed ──────────────────────────
# The pre-fix reassert read `show chassis cluster status`, and if the read
# failed it iterated ZERO redundancy groups, warned, and returned SUCCESS. The
# deploy then reported DEPLOY_RC=0 with the cluster left inverted relative to
# its configured priorities (node0 at priority 200 sitting secondary behind
# node1 at 100 — preempt=no means nothing corrects it), and the next HA smoke
# died in its own preflight where the natural first hypothesis is that the
# change under test broke HA. Measured twice on the shared gate.
#
# It also never verified the resulting role, so even a status read that
# SUCCEEDED could leave the cluster un-reasserted and still report success.

STATUS_BOTH_RG_NODE0_PRIMARY="Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None

Redundancy group: 1 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None
"

# The state the lead actually observed after a deploy that reported success.
STATUS_INVERTED_RG0="Redundancy group: 0 , Failover count: 0
node0   200       secondary      no       no       None
node1   100       primary        no       no       None
"

# The partial case a per-RG loop can produce and a `grep node0.*primary`
# cannot see: RG0 reasserted, RG1 still inverted.
STATUS_RG0_OK_RG1_INVERTED="Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None

Redundancy group: 1 , Failover count: 0
node0   200       secondary      no       no       None
node1   100       primary        no       no       None
"

test_reassert_verifier_accepts_all_primary() {
	if printf '%s' "$STATUS_BOTH_RG_NODE0_PRIMARY" | deploy_reassert_node0_primary_ok; then
		ok "reassert verify: node0 primary for every RG -> accept"
	else
		bad "reassert verify: rejected a fully reasserted cluster"
	fi
}

test_reassert_verifier_rejects_inverted() {
	if printf '%s' "$STATUS_INVERTED_RG0" | deploy_reassert_node0_primary_ok; then
		bad "reassert verify: accepted node0=secondary/node1=primary — the exact state a deploy reported success on"
	else
		ok "reassert verify: inverted RG0 -> reject"
	fi
}

test_reassert_verifier_rejects_partial() {
	if printf '%s' "$STATUS_RG0_OK_RG1_INVERTED" | deploy_reassert_node0_primary_ok; then
		bad "reassert verify: accepted RG0-ok/RG1-inverted — the property is EVERY RG, which a per-line grep cannot express"
	else
		ok "reassert verify: partial reassert (RG1 inverted) -> reject"
	fi
}

test_reassert_verifier_rejects_empty() {
	# THE FAIL-OPEN CELL. An unreadable status must not read as "nothing to
	# check, therefore fine".
	if printf '%s' "" | deploy_reassert_node0_primary_ok; then
		bad "reassert verify: accepted an EMPTY status — an unreadable cluster status must FAIL, not pass vacuously (#6591)"
	else
		ok "reassert verify: empty/unreadable status -> reject"
	fi
}

test_reassert_dies_when_status_never_readable() {
	reset_cli_mock
	CLI_STATUS_RESPONSES=("")   # every read fails, for all retries
	local rc=0
	( deploy_reassert_primary_node0 "fake:vm0" ) >/dev/null 2>&1 || rc=$?
	if (( rc != 0 )); then
		ok "reassert: unreadable status -> DIES (rc=$rc), deploy cannot report success"
	else
		bad "reassert: unreadable status returned SUCCESS — this is the #6591 fail-open that cost two gate cycles"
	fi
}

test_reassert_retries_status_read_until_settled() {
	reset_cli_mock
	# Two failed reads (daemon still settling ~20s post-deploy), then good.
	CLI_STATUS_RESPONSES=("" "$STATUS_BOTH_RG_NODE0_PRIMARY" "$STATUS_BOTH_RG_NODE0_PRIMARY")
	local rc=0
	( deploy_reassert_primary_node0 "fake:vm0" ) >/dev/null 2>&1 || rc=$?
	if (( rc == 0 )); then
		ok "reassert: retries the status read across the post-deploy settle window"
	else
		bad "reassert: gave up on a transient unreadable status (rc=$rc) — the measured failure was a read that succeeded moments later"
	fi
}

test_reassert_dies_when_role_not_achieved() {
	reset_cli_mock
	# Status is readable throughout, but node0 never becomes primary: the
	# transfer was accepted and did not land. Only a verify can tell these
	# apart, which is why the exit code of the request is not the verdict.
	CLI_STATUS_RESPONSES=("$STATUS_INVERTED_RG0")
	local rc=0
	( deploy_reassert_primary_node0 "fake:vm0" ) >/dev/null 2>&1 || rc=$?
	if (( rc != 0 )); then
		ok "reassert: role not achieved -> DIES (rc=$rc) instead of handing the next smoke an inverted cluster"
	else
		bad "reassert: reported success while node0 stayed SECONDARY for RG0"
	fi
}

# #7962: the failure message must say WHICH failure this is. A gate that fails
# identically whether the helper is broken or whether nothing asked it to
# forward a packet carries no information, and its failures get read as HA
# regressions in whatever branch happened to deploy next.
test_reassert_failure_names_the_missing_precondition_7962() {
	reset_cli_mock
	CLI_STATUS_RESPONSES=("$STATUS_INVERTED_RG0")
	# No LAN host reachable, so liveness CANNOT be primed: the fallback is the
	# only mechanism and the diagnosis must say the precondition was absent.
	local out rc=0
	out=$( CLUSTER_LAN_HOST='' IPERF_TARGET4='' \
		deploy_reassert_primary_node0 "fake:vm0" 2>&1 ) || rc=$?
	if (( rc != 0 )) && printf '%s' "$out" | grep -q "precondition was absent"; then
		ok "reassert: unprimed failure names the ABSENT PRECONDITION, not an HA regression"
	else
		bad "reassert: unprimed failure did not distinguish 'nothing drove traffic' from 'the dataplane is broken' (rc=$rc)"
	fi
}

# The other half of the same split: when traffic WAS driven and the state still
# did not converge, the gate must say so affirmatively — that one IS a signal.
test_reassert_failure_names_a_real_signal_when_primed_7962() {
	reset_cli_mock
	CLI_STATUS_RESPONSES=("$STATUS_INVERTED_RG0")
	local out rc=0
	out=$( CLUSTER_LAN_HOST="fake:lan" IPERF_TARGET4="10.0.0.1" \
		deploy_reassert_primary_node0 "fake:vm0" 2>&1 ) || rc=$?
	if (( rc != 0 )) && printf '%s' "$out" | grep -q "REAL dataplane/HA signal"; then
		ok "reassert: primed failure is reported as a REAL signal"
	else
		bad "reassert: primed failure did not report itself as a real signal (rc=$rc)"
	fi
}

# #12659: on the real `cluster-setup.sh deploy` path, CLUSTER_LAN_HOST was
# never set (only LAN_HOST comes from the env file), so priming never ran and
# every deploy verified in the fallback regime. Reproduce that exact env
# shape: the deploy path must derive the remote-qualified CLUSTER_LAN_HOST
# (the cluster-env.sh LAN_HOST -> CLUSTER_LAN_HOST bridge, via cluster-setup's
# own r() remote qualification), and priming must then actually issue the ping
# on the derived ref. A bare-name or missing derivation would ping a
# nonexistent "local" instance on remote clusters, so the FULL argv ref is
# asserted, not just that some ping happened.
test_lan_host_bridge_derives_cluster_lan_host_12659() {
	reset_cli_mock
	local derived
	derived=$( LAN_HOST="cluster-userspace-host" INCUS_REMOTE="loss" \
		deploy_lan_host_ref ) || { bad "lan-host(12659): deploy_lan_host_ref failed with LAN_HOST+INCUS_REMOTE set"; return; }
	if [[ "$derived" != "loss:cluster-userspace-host" ]]; then
		bad "lan-host(12659): want loss:cluster-userspace-host, got '$derived'"
		return
	fi
	derived=$( CLUSTER_LAN_HOST="$derived" INCUS_REMOTE="loss" deploy_lan_host_ref )
	if [[ "$derived" != "loss:cluster-userspace-host" ]]; then
		bad "lan-host(12659): repeated resolution changed the qualified ref to '$derived'"
		return
	fi
	derived=$( LAN_HOST="cluster-lan-host" INCUS_REMOTE='' \
		deploy_lan_host_ref ) || { bad "lan-host(12659): deploy_lan_host_ref failed with no remote"; return; }
	if [[ "$derived" != "cluster-lan-host" ]]; then
		bad "lan-host(12659): want cluster-lan-host (no remote), got '$derived'"
		return
	fi
	# Explicit operator override still wins, already-qualified included.
	derived=$( LAN_HOST="ignored" CLUSTER_LAN_HOST="mine:lan" INCUS_REMOTE="loss" \
		deploy_lan_host_ref ) || { bad "lan-host(12659): explicit CLUSTER_LAN_HOST override rejected"; return; }
	if [[ "$derived" != "mine:lan" ]]; then
		bad "lan-host(12659): explicit CLUSTER_LAN_HOST override lost: got '$derived'"
		return
	fi
	ok "lan-host(12659): deploy path derives remote-qualified CLUSTER_LAN_HOST from LAN_HOST and honors an explicit override"
}

# Mutant-killing priming cell: with ONLY the cluster-setup deploy env shape
# (LAN_HOST + INCUS_REMOTE + IPERF_TARGET4, CLUSTER_LAN_HOST unset), the
# reassert must take the PRIMED regime and issue the ping against the derived
# remote-qualified ref. If the derivation regresses to a bare name or drops
# out, the ping line below no longer matches and the regime flips to fallback.
test_reassert_primes_from_lan_host_without_cluster_lan_host_12659() {
	reset_cli_mock
	setup_fake_vm
	CLI_STATUS_RESPONSES=("$STATUS_BOTH_RG_NODE0_PRIMARY")
	local out rc=0
	out=$(
		unset CLUSTER_LAN_HOST
		export LAN_HOST="cluster-userspace-host" INCUS_REMOTE="loss" IPERF_TARGET4="172.16.80.200"
		CLUSTER_LAN_HOST=$(deploy_lan_host_ref)
		export CLUSTER_LAN_HOST
		DEPLOY_REASSERT_PRIME_COUNT=3 \
			deploy_reassert_primary_node0 "fake:vm0" "fake:vm1" 2>&1
	) || rc=$?
	if (( rc != 0 )) || ! printf '%s' "$out" | grep -q "primed regime"; then
		bad "reassert(12659): LAN_HOST-only deploy env did not reach the primed regime (rc=$rc)"
		return
	fi
	if ! grep -qF "exec loss:cluster-userspace-host -- ping -c 3" "$FAKE_CALL_LOG"; then
		bad "reassert(12659): priming ping was not issued on loss:cluster-userspace-host"
		return
	fi
	ok "reassert(12659): cluster-setup deploy env (LAN_HOST only) primes liveness on the remote-qualified LAN host"
	teardown_fake_vm
}

# The complement: when the LAN host genuinely cannot be named, priming must
# stay off (fallback), not guess. Empty LAN_HOST and empty CLUSTER_LAN_HOST
# must yield no ref and no ping.
test_lan_host_bridge_empty_stays_unprimed_12659() {
	reset_cli_mock
	local derived
	derived=$( LAN_HOST='' CLUSTER_LAN_HOST='' INCUS_REMOTE="loss" deploy_lan_host_ref )
	if [[ -n "$derived" ]]; then
		bad "lan-host(12659): empty LAN_HOST/CLUSTER_LAN_HOST yielded a phantom ref '$derived'"
		return
	fi
	ok "lan-host(12659): no LAN host name -> no ref, priming stays off (fallback), nothing is guessed"
}

# Wiring: cluster-setup.sh must export the derived ref before cmd_deploy's
# reassert runs. Deleting the derivation leaves the function defined but the
# deploy path unset again, so the assignment line in cluster-setup.sh is
# pinned, not just the lib helper.
test_lan_host_bridge_is_wired_into_cluster_setup_12659() {
	local f="${SCRIPT_DIR}/cluster-setup.sh"
	if grep -q 'CLUSTER_LAN_HOST="$(deploy_lan_host_ref)"' "$f"; then
		ok "wiring(12659): cluster-setup.sh derives CLUSTER_LAN_HOST from LAN_HOST via deploy_lan_host_ref"
	else
		bad "wiring(12659): cluster-setup.sh never derives CLUSTER_LAN_HOST — the deploy path still cannot prime liveness"
	fi
}

test_reassert_issues_reset_transfer_reset_per_rg() {
	reset_cli_mock
	CLI_STATUS_RESPONSES=("$STATUS_BOTH_RG_NODE0_PRIMARY")
	( deploy_reassert_primary_node0 "fake:vm0" ) >/dev/null 2>&1 || true

	# #6591: a TRANSFER must be issued per RG, not just a reset. A reset alone
	# clears the manual flag and never MOVES ownership, which was the original
	# report.
	local rg missing=""
	for rg in 0 1; do
		grep -qx "request chassis cluster failover redundancy-group $rg node 0" "$CLI_LOG" \
			|| missing="$missing rg$rg"
		grep -qx "request chassis cluster failover reset redundancy-group $rg" "$CLI_LOG" \
			|| missing="$missing rg${rg}-reset"
	done
	if [[ -n "$missing" ]]; then
		bad "reassert: missing transfer/reset for:$missing (#6591 -- a reset alone never moves ownership)"
		return
	fi

	# #7771: the pin-clearing reset must come AFTER a status read that FOLLOWS
	# the transfer. The transfer IS the pin; clearing it before the transfer
	# commits loses the RG to the natural election on a non-preempting cluster.
	#
	# Asserted as an ORDERING over the full log, deliberately NOT as a literal
	# sequence: the previous version of this cell pinned the exact byte string
	# `reset|transfer|reset` per RG, which is the RACE written down as the
	# expected answer. It also `grep -v`'d the status reads out of the log, so
	# it could not have expressed this property even if someone had thought to
	# ask -- it discarded the evidence first.
	local n_lines
	n_lines=$(wc -l <"$CLI_LOG")
	for rg in 0 1; do
		local xfer_ln clear_ln status_between
		xfer_ln=$(grep -nx "request chassis cluster failover redundancy-group $rg node 0" "$CLI_LOG" | tail -1 | cut -d: -f1)
		# The FIRST reset issued after the transfer is the one that matters. An
		# earlier draft of this cell took the LAST one (`tail -1`) and was
		# INSENSITIVE to the defect: restoring the race adds a reset right after
		# the transfer, but a later phase-3 reset still satisfies "the last reset
		# comes after a status read". Measured -- that mutation passed this cell
		# and was caught only by the #7688 reset-COUNT cell next door.
		clear_ln=$(awk -v n="$xfer_ln" 'NR>n && $0=="request chassis cluster failover reset redundancy-group '"$rg"'" {print NR; exit}' "$CLI_LOG")
		if [[ -z "$clear_ln" ]]; then
			bad "reassert rg$rg: no pin-clearing reset issued after the transfer at line $xfer_ln -- the pin is left set, which blocks the next election (#7688)"
			return
		fi
		status_between=$(sed -n "$((xfer_ln+1)),$((clear_ln-1))p" "$CLI_LOG" | grep -cx 'show chassis cluster status')
		if (( status_between < 1 )); then
			bad "reassert rg$rg: the FIRST reset after the transfer (line $clear_ln) has NO status read between it and the transfer (line $xfer_ln, of $n_lines). That is the #7771 race: the reset wins and the RG falls back to the natural election."
			return
		fi
	done
	ok "reassert: transfer per RG, and the pin is cleared only after a status read confirms it (#6591 + #7771)"
}

test_reassert_clears_the_peer_manual_pin() {
	reset_cli_mock
	CLI_STATUS_RESPONSES=("$STATUS_BOTH_RG_NODE0_PRIMARY")
	( deploy_reassert_primary_node0 "fake:vm0" "fake:vm1" ) >/dev/null 2>&1 || true
	# Assert on the INSTANCE-bearing log, not $CLI_LOG. Keyed on $CLI_LOG this
	# cell would stay green with the peer reset deleted, because node0 is reset
	# twice per RG anyway and the texts are identical.
	local peer node0
	# (-n )? keeps the count keyed on the CALL, not on its flag spelling; the
	# mock's stdin drain is what makes a missing -n visible here (#9683).
	peer=$(grep -cE '^exec (-n )?fake:vm1 -- cli -c request chassis cluster failover reset redundancy-group' "$FAKE_CALL_LOG" || true)
	node0=$(grep -cE '^exec (-n )?fake:vm0 -- cli -c request chassis cluster failover reset redundancy-group' "$FAKE_CALL_LOG" || true)
	if (( peer == 2 && node0 == 4 )); then
		ok "reassert: clears the PEER's manual pin once per RG (peer=$peer, node0=$node0)"
	else
		bad "reassert: peer resets=$peer (want 2, one per RG), node0 resets=$node0 (want 4).
ManualFailover is local, unsynced state: a pin left on node1 is invisible to
node0's CLI and blocks the election the transfer depends on (#7688)."
	fi
}

test_reassert_call_site_passes_the_peer() {
	# Bind the WIRING, not just the function. The peer is an OPTIONAL second
	# argument -- deliberately, so the other reassert cells can keep driving the
	# single-node form -- which means a call site that omits it silently gets
	# the pre-#7688 one-sided behaviour while every other test here still
	# passes. Only reading the production call site can catch that.
	local f="${SCRIPT_DIR}/cluster-setup.sh"
	local call
	call=$(grep '^[[:space:]]*deploy_reassert_primary_node0 ' "$f" | head -1)
	if [[ "$call" == *'VM0'*'VM1'* ]]; then
		ok "reassert: cluster-setup.sh call site passes BOTH nodes"
	else
		bad "reassert: cluster-setup.sh passes no peer instance, so the peer pin
is never cleared and the deploy still fails its primary reassert (#7688).
  got: $call"
	fi
}

test_reassert_transfer_rc_is_not_the_verdict() {
	reset_cli_mock
	# Every request returns non-zero, but the cluster ends up correct. The
	# verdict is the OBSERVED ROLE, so this must succeed — otherwise a noisy
	# but harmless CLI rc would fail an otherwise good deploy.
	CLI_REQUEST_RC=1
	CLI_STATUS_RESPONSES=("$STATUS_BOTH_RG_NODE0_PRIMARY")
	local rc=0
	( deploy_reassert_primary_node0 "fake:vm0" ) >/dev/null 2>&1 || rc=$?
	if (( rc == 0 )); then
		ok "reassert: a failing request rc with the correct end state still passes (role is the verdict)"
	else
		bad "reassert: failed on a request rc despite node0 being primary everywhere (rc=$rc)"
	fi
}

# ── #12658: a refused transfer is re-sent while the commit wait runs ──────
# Live shape: once RG1 lands on a freshly cut node0 that has not yet proven XSK
# liveness, node0 reads RG2 `userspace XSK liveness not proven` for ~2s and
# RequestPeerFailover REFUSES the RG2 transfer. The reassert sent it once and
# swallowed the refusal, so under preempt=no RG2 stayed on node1: 3 of 4
# rolling deploys on 2026-10-13 ended split-RG, with every LAN->WAN flow across
# the generic-XDP fabric at ~6 Gbps.
STATUS_THREE_RG_NODE0_PRIMARY="Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None

Redundancy group: 1 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None

Redundancy group: 2 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None
"

# The state those three deploys were left in.
STATUS_RG2_ON_NODE1="Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None

Redundancy group: 1 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None

Redundancy group: 2 , Failover count: 0
node0   200       secondary      no       no       None
node1   100       primary        no       no       None
"

# Ownership of RG2 moves only once its transfer has been SENT TWICE.
_status_rg2_lands_on_second_send_12658() {
	local sends
	sends=$(grep -cx 'request chassis cluster failover redundancy-group 2 node 0' "$CLI_LOG" || true)
	if (( sends >= 2 )); then
		printf '%s\n' "$STATUS_THREE_RG_NODE0_PRIMARY"
	else
		printf '%s\n' "$STATUS_RG2_ON_NODE1"
	fi
}

_status_rg2_never_lands_12658() {
	printf '%s\n' "$STATUS_RG2_ON_NODE1"
}

# #7771 for a re-sent transfer: the LAST transfer for <rg> must be followed by
# a status read before the first pin-clearing reset after it. Echoes the
# offending position on failure.
_last_transfer_read_before_clear_12658() {
	local rg="$1" xfer_ln clear_ln between
	xfer_ln=$(grep -nx "request chassis cluster failover redundancy-group $rg node 0" "$CLI_LOG" | tail -1 | cut -d: -f1)
	if [[ -z "$xfer_ln" ]]; then
		echo "no transfer issued for rg$rg"
		return 1
	fi
	clear_ln=$(awk -v n="$xfer_ln" -v want="request chassis cluster failover reset redundancy-group $rg" \
		'NR > n && $0 == want { print NR; exit }' "$CLI_LOG")
	if [[ -z "$clear_ln" ]]; then
		echo "no pin-clearing reset after the last transfer (line $xfer_ln)"
		return 1
	fi
	between=$(sed -n "$((xfer_ln + 1)),$((clear_ln - 1))p" "$CLI_LOG" | grep -cx 'show chassis cluster status' || true)
	if (( between < 1 )); then
		echo "last transfer (line $xfer_ln) is followed by its pin reset (line $clear_ln) with no status read between"
		return 1
	fi
}

test_rgs_not_role_lists_only_unowned_groups_12658() {
	local split all partial
	split=$(printf '%s' "$STATUS_RG2_ON_NODE1" | deploy_node_rgs_not_role node0 primary | tr '\n' ' ')
	all=$(printf '%s' "$STATUS_THREE_RG_NODE0_PRIMARY" | deploy_node_rgs_not_role node0 primary | tr '\n' ' ')
	partial=$(printf '%s' "$STATUS_RG0_OK_RG1_INVERTED" | deploy_node_rgs_not_role node0 primary | tr '\n' ' ')
	if [[ "$split" == "2 " && -z "$all" && "$partial" == "1 " ]]; then
		ok "reassert: rgs-not-role lists exactly the groups node0 does not own (split='2', all-primary='', partial='1')"
	else
		bad "reassert: rgs-not-role -> split='$split' (want '2 '), all-primary='$all' (want ''), partial='$partial' (want '1 ')"
	fi
}

test_reassert_resends_a_refused_transfer_12658() {
	reset_cli_mock
	CLI_STATUS_FN=_status_rg2_lands_on_second_send_12658
	local rc=0 sends why
	( DEPLOY_REASSERT_TRANSFER_DELAY=0 \
		deploy_reassert_primary_node0 "fake:vm0" "fake:vm1" ) >/dev/null 2>&1 || rc=$?
	sends=$(grep -cx 'request chassis cluster failover redundancy-group 2 node 0' "$CLI_LOG" || true)
	if (( rc != 0 || sends < 2 )); then
		bad "reassert: node0 refused the first RG2 transfer and it was sent $sends time(s) (rc=$rc). A refused transfer that is never re-sent leaves RG2 on node1 under preempt=no: split-RG, LAN->WAN across the fabric (#12658)."
		return
	fi
	if ! why=$(_last_transfer_read_before_clear_12658 2); then
		bad "reassert: the RG2 re-send broke the #7771 ordering: $why"
		return
	fi
	ok "reassert: a refused RG2 transfer is re-sent until it lands (sends=$sends); its pin is cleared only after a status read (#12658 + #7771)"
}

test_reassert_resend_is_bounded_and_ordered_12658() {
	reset_cli_mock
	CLI_STATUS_FN=_status_rg2_never_lands_12658
	local rc=0 sends why
	( DEPLOY_REASSERT_TRANSFER_TRIES=4 DEPLOY_REASSERT_TRANSFER_DELAY=0 \
		deploy_reassert_primary_node0 "fake:vm0" ) >/dev/null 2>&1 || rc=$?
	sends=$(grep -cx 'request chassis cluster failover redundancy-group 2 node 0' "$CLI_LOG" || true)
	# One initial send, then one re-send per pass EXCEPT the last: 1 + (4 - 1).
	if (( rc == 0 || sends != 4 )); then
		bad "reassert: RG2 never lands -> want rc!=0 and exactly 4 sends (1 + 3 re-sends over 4 passes), got rc=$rc sends=$sends"
		return
	fi
	if ! why=$(_last_transfer_read_before_clear_12658 2); then
		bad "reassert: a re-send on the final pass reintroduces #7771: $why"
		return
	fi
	ok "reassert: an RG that never lands is re-sent a bounded number of times (sends=$sends), the reassert still dies, and the pin is cleared only after a status read"
}

# The WIRING. Every test above drives deploy_reassert_primary_node0 directly,
# so all of them stay green if cluster-setup.sh stops calling it — which is the
# mutation that actually matters, because the function only ever runs from
# there. It is also asserted to run after BOTH deploy paths (rolling and
# rolling-deb), since a reassert wired into one of them leaves the other
# handing the next smoke an un-reasserted cluster.
test_reassert_is_wired_into_both_deploy_paths() {
	local f="${SCRIPT_DIR}/cluster-setup.sh"
	local lib call n
	lib=$(_first_line_matching "$f" '^[[:space:]]*deploy_reassert_primary_node0 ')
	n=$(grep -c '^[[:space:]]*reassert_primary_node0$' "$f" || true)
	if [[ -z "$lib" ]]; then
		bad "wiring: cluster-setup.sh never calls deploy_reassert_primary_node0 — the fail-closed reassert exists but nothing invokes it, so a deploy reasserts nothing and still reports success (#6591)"
		return
	fi
	if (( n < 2 )); then
		bad "wiring: reassert_primary_node0 is called $n time(s); expected both deploy paths (deploy_rolling and deploy_rolling_deb)"
		return
	fi
	ok "wiring: reassert routed through the lib at :$lib and called from $n deploy paths"
}

# ── #7368 ownership-vs-forwarding cross-reference ────────────────────
# test-failover.sh asserted primacy with a grep over `show chassis cluster
# status` — a field the node reports about ITSELF — and separately asserted
# that the same node carries sessions, which is a real measurement. The two
# were never compared.
#
# #6656 is what that costs: node0 reported primary for every RG with 1 session
# while node1 carried 33. The session assertion DID fail, but reported a
# session-count shortfall, so the run read as "too few session entries"
# — attributed to whatever change was under test — when the actual failure was
# that ownership and forwarding disagreed.
#
# So the property is not "add an oracle"; the oracle was already there. It is
# "decide WHICH failure this is, and say so distinctly".

test_ownership_verdict_ok() {
	local got; got=$(failover_ownership_verdict 25 24 4)
	if [[ "$got" == "ok" ]]; then
		ok "ownership: primary carries the traffic -> ok"
	else
		bad "ownership: healthy run -> expected 'ok', got '$got'"
	fi
}

test_ownership_verdict_diverged() {
	# The #6656 shape exactly.
	local got; got=$(failover_ownership_verdict 1 33 4)
	if [[ "$got" == "diverged" ]]; then
		ok "ownership: reported-primary carries 1, peer carries 33 -> diverged"
	else
		bad "ownership: the #6656 divergence -> expected 'diverged', got '$got' (it would be reported as a session-count shortfall and blamed on the change under test)"
	fi
}

test_ownership_verdict_nostream() {
	# Neither node reports session entries: the flow table is empty, a
	# DIFFERENT failure with a different fix. Reporting it as divergence would
	# be the same conflation in the other direction.
	local got; got=$(failover_ownership_verdict 0 0 4)
	if [[ "$got" == "nostream" ]]; then
		ok "ownership: neither node carries traffic -> nostream (not a divergence)"
	else
		bad "ownership: no traffic anywhere -> expected 'nostream', got '$got'"
	fi
}

test_ownership_verdict_boundary_is_inclusive() {
	# Exactly at the minimum is HEALTHY. An exclusive boundary would report a
	# cluster meeting the documented threshold as diverged.
	local got; got=$(failover_ownership_verdict 4 4 4)
	if [[ "$got" == "ok" ]]; then
		ok "ownership: primary exactly at MIN_SESSIONS -> ok (inclusive)"
	else
		bad "ownership: primary at the minimum -> expected 'ok', got '$got'"
	fi
}

test_ownership_verdict_peer_below_min_is_not_divergence() {
	# The peer carrying a FEW synced session entries while the primary carries
	# none is still a session-count shortfall — session sync means the peer
	# legitimately holds entries, so "peer has some" cannot be the discriminator.
	local got; got=$(failover_ownership_verdict 0 2 4)
	if [[ "$got" == "nostream" ]]; then
		ok "ownership: peer below the minimum -> nostream, not diverged"
	else
		bad "ownership: peer with 2 sessions -> expected 'nostream', got '$got' (session sync means the peer always holds some; 'peer has any' is not a divergence signal)"
	fi
}

# The WIRING. Every cell above calls the verdict directly, so all of them stay
# green if test-failover.sh stops consulting it — and the script is the only
# caller. Also asserts the three failure paths carry DISTINCT exit codes: a
# gate that exits 2 for a precondition abort, a failover regression AND a
# divergence teaches people to re-run it instead of reading it.
test_failover_script_wires_the_crossref() {
	local f="${SCRIPT_DIR}/test-failover.sh"
	local missing=() code
	# CODE ONLY. A first version grepped the raw file and both wiring cells
	# stayed GREEN under mutation, because the names it searched for also
	# appear in the COMMENTS explaining them — the guard was reading its own
	# documentation. Strip whole-line comments before matching.
	code=$(grep -v '^[[:space:]]*#' "$f")
	grep -q 'failover_ownership_verdict' <<<"$code" || missing+=("failover_ownership_verdict call")
	grep -q 'deploy_reassert_node0_primary_ok' <<<"$code" || missing+=("per-RG primacy predicate")
	grep -q 'die_divergence' <<<"$code" || missing+=("die_divergence")
	grep -q 'exit 3' <<<"$code" || missing+=("distinct divergence exit code")
	grep -q 'source .*deploy-lib.sh' <<<"$code" || missing+=("deploy-lib.sh source")
	if (( ${#missing[@]} == 0 )); then
		ok "wiring: test-failover.sh sources the lib, uses the per-RG predicate, cross-references, and exits distinctly"
	else
		bad "wiring: test-failover.sh is missing: ${missing[*]} — the verdict is selftested but nothing calls it (#7368)"
	fi
}

# The primacy predicate must be SCOPED per redundancy group. The retired grep
# was `node0.*primary` over the whole status output: `secondary` does not
# contain `primary`, so that part was sound, but the match is not scoped to an
# RG — a cluster with node0 SECONDARY for RG0 and primary for RG1 satisfied it.
test_primacy_predicate_is_scoped_per_rg() {
	local mixed="Redundancy group: 0 , Failover count: 0
node0   200       secondary      no       no       None
node1   100       primary        no       no       None

Redundancy group: 1 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None
"
	if printf '%s' "$mixed" | grep -q "node0.*primary"; then
		: # the retired grep DOES match this -- that is the point
	else
		bad "primacy: fixture no longer reproduces the retired grep's false accept"
		return
	fi
	if printf '%s' "$mixed" | deploy_reassert_node0_primary_ok; then
		bad "primacy: node0 is SECONDARY for RG0 and the predicate accepted it — the preflight would run a failover test against a cluster that is not in the asserted state (#7368)"
	else
		ok "primacy: node0 secondary for RG0 -> rejected (the retired whole-output grep accepted it)"
	fi
}

# ── #7368 (rejoin phase): the same unscoped shape, both roles ────────
# test_primacy_predicate_is_scoped_per_rg above covers the DEPLOY precondition.
# These cover test-failover.sh's post-reboot rejoin assertions, which kept the
# retired whole-output form after #7368 fixed the precondition.
#
# The rejoin check is an if/elif: `secondary` is tried first and `primary`
# second. So the mixed state does not merely slip past one assertion — it
# matches the FIRST branch and reports PASS, which makes the elif that names
# the auto-preempt regression unreachable in the exact case it was written for.
# The property is therefore two-sided: a mixed state must be rejected by BOTH
# roles, so the phase falls through to its failure branch.

STATUS_REJOIN_CLEAN="Redundancy group: 0 , Failover count: 1
node0   200       secondary      no       no       None
node1   100       primary        no       no       None

Redundancy group: 1 , Failover count: 1
node0   200       secondary      no       no       None
node1   100       primary        no       no       None
"

# node0 auto-preempted for RG1 only. The regression, on a subset of RGs.
STATUS_REJOIN_MIXED_PREEMPT="Redundancy group: 0 , Failover count: 1
node0   200       secondary      no       no       None
node1   100       primary        no       no       None

Redundancy group: 1 , Failover count: 1
node0   200       primary        no       no       None
node1   100       secondary      no       no       None
"

test_rejoin_predicate_rejects_mixed_preempt() {
	# Reproduce the retired grep's false accept first, so this cell cannot
	# quietly stop testing the thing it was written for.
	if printf '%s' "$STATUS_REJOIN_MIXED_PREEMPT" | grep -q "node0.*secondary"; then
		: # the retired grep matches -> old code took the PASS branch
	else
		bad "rejoin: fixture no longer reproduces the retired grep's false accept"
		return
	fi
	if printf '%s' "$STATUS_REJOIN_MIXED_PREEMPT" | deploy_node_role_every_rg_ok node0 secondary; then
		bad "rejoin: node0 is PRIMARY for RG1 and the secondary predicate accepted it — this is the auto-preempt regression reported as PASS (#7368 shape)"
		return
	fi
	# ...and the elif must not rescue it either, or a mixed state would be
	# reported as a clean full preempt instead of the partial state it is.
	if printf '%s' "$STATUS_REJOIN_MIXED_PREEMPT" | deploy_node_role_every_rg_ok node0 primary; then
		bad "rejoin: mixed state accepted as primary-for-every-RG; the phase would name the wrong failure"
		return
	fi
	ok "rejoin: RG1-only auto-preempt -> rejected by BOTH roles, so the phase fails"
}

test_rejoin_predicate_accepts_clean_rejoin() {
	if ! printf '%s' "$STATUS_REJOIN_CLEAN" | deploy_node_role_every_rg_ok node0 secondary; then
		bad "rejoin: rejected a correct no-auto-preempt rejoin (node0 secondary for every RG)"
		return
	fi
	if ! printf '%s' "$STATUS_REJOIN_CLEAN" | deploy_node_role_every_rg_ok node1 primary; then
		bad "rejoin: rejected node1 primary for every RG on a clean rejoin"
		return
	fi
	ok "rejoin: clean rejoin (node0 secondary / node1 primary for every RG) -> accept"
}

test_rejoin_predicate_names_full_preempt() {
	if printf '%s' "$STATUS_BOTH_RG_NODE0_PRIMARY" | deploy_node_role_every_rg_ok node0 secondary; then
		bad "rejoin: accepted a fully auto-preempted node0 as secondary"
		return
	fi
	if ! printf '%s' "$STATUS_BOTH_RG_NODE0_PRIMARY" | deploy_node_role_every_rg_ok node0 primary; then
		bad "rejoin: full auto-preempt not recognised as primary-for-every-RG, so the phase cannot name it"
		return
	fi
	ok "rejoin: full auto-preempt -> secondary rejects, primary accepts (the elif names it correctly)"
}

test_rejoin_predicate_rejects_empty() {
	# Fail-closed, same reason as #6591: an unreadable status is not "fine".
	if printf '%s' "" | deploy_node_role_every_rg_ok node0 secondary; then
		bad "rejoin: accepted an EMPTY status — an unreadable cluster status must FAIL, not pass vacuously"
	else
		ok "rejoin: empty/unreadable status -> reject"
	fi
}

test_rejoin_site_uses_the_scoped_predicate() {
	local f="$SCRIPT_DIR/test-failover.sh" code missing=()
	code=$(grep -v '^[[:space:]]*#' "$f")
	grep -q 'deploy_node_role_every_rg_ok node0 secondary' <<<"$code" || missing+=("scoped node0-secondary rejoin check")
	grep -q 'deploy_node_role_every_rg_ok node1 primary' <<<"$code" || missing+=("scoped node1-primary rejoin check")
	# The retired UNSCOPED form must not come back. The test that matters is
	# scoped-ness, not the substring: the failback loop legitimately writes
	# `grep -A1 "Redundancy group: $rg" | grep -q "node0.*primary"`, and an
	# earlier revision of this guard banned the substring outright and red on
	# exactly that shape. A control cell proved it, so the ban now fires only on
	# a role grep that is NOT scoped to a redundancy group on the same line.
	local unscoped
	unscoped=$(grep -E 'grep -q "node[01]\.\*(primary|secondary)"' <<<"$code" \
		| grep -v 'Redundancy group:' || true)
	[[ -z "$unscoped" ]] || missing+=("retired UNSCOPED role grep is back: ${unscoped//$'\n'/ ; }")
	if (( ${#missing[@]} == 0 )); then
		ok "rejoin: test-failover.sh uses the per-RG predicate for both roles and the unscoped greps are gone"
	else
		bad "rejoin: test-failover.sh wiring incomplete: ${missing[*]}"
	fi
}

test_manifest_node_index_maps_configured_instances() {
	local fw0="custom-remote:primary-node-alpha"
	local fw1="custom-remote:secondary-node-beta"
	local got0 got1
	if got0=$(deploy_manifest_node_index "$fw0" "$fw0" "$fw1") &&
		got1=$(deploy_manifest_node_index "$fw1" "$fw0" "$fw1") &&
		[[ "$got0" == 0 && "$got1" == 1 ]] &&
		! deploy_manifest_node_index "unrecognized-custom-node" "$fw0" "$fw1" >/dev/null 2>&1; then
		ok "deploy manifest node mapping: configured names select stable slots and unknown names are refused"
	else
		bad "deploy manifest node mapping: configured names did not select stable slots or unknown name was accepted"
	fi
}

test_manifest_raw_records_verified_binary_hashes() {
	local fixture root manifest xpfd_sha0 xpfd_sha1 helper_sha0 helper_sha1
	local before after got0 got1 got_helper0 got_helper1 rc
	fixture=$(mktemp -d)
	root="$fixture/root"
	mkdir -p "$root"
	git -C "$root" init -q
	git -C "$root" config user.email t@t
	git -C "$root" config user.name t
	printf 'tracked build source\n' >"$root/source"
	git -C "$root" add source && git -C "$root" commit -qm init
	before=$(deploy_build_git_sha "$root")
	mkdir -p "$root/test/results/ledger.d"
	printf '{"run_id":"previous-row"}\n' >"$root/test/results/ledger.d/previous.json"
	after=$(deploy_build_git_sha "$root")
	manifest="$fixture/raw-manifest.json"

	printf 'raw xpfd build for fw0\n' >"$root/xpfd"
	printf 'raw cli build for fw0\n' >"$root/cli"
	printf 'raw helper build for fw0\n' >"$root/xpf-userspace-dp"
	xpfd_sha0=$(sha256sum "$root/xpfd" | awk '{print $1}')
	helper_sha0=$(sha256sum "$root/xpf-userspace-dp" | awk '{print $1}')
	if [[ "$before" != "$after" ]]; then
		bad "manifest git identity: an existing ledger row made the deploy look dirty"
	elif ! XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$root" "" "$after" 0; then
		bad "raw deploy manifest: writer refused fw0's verified xpfd artifact"
	elif ! got0=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 0) ||
		[[ "$got0" != "$xpfd_sha0" ]]; then
		bad "raw deploy manifest: fw0 slot contains $got0, expected $xpfd_sha0"
	else
		ok "raw deploy manifest: first node deploy records its artifact in slot 0"
	fi

	printf 'raw xpfd rebuild for fw1 (different BUILD_TIME)\n' >"$root/xpfd"
	printf 'raw cli rebuild for fw1\n' >"$root/cli"
	printf 'raw helper rebuild for fw1\n' >"$root/xpf-userspace-dp"
	xpfd_sha1=$(sha256sum "$root/xpfd" | awk '{print $1}')
	helper_sha1=$(sha256sum "$root/xpf-userspace-dp" | awk '{print $1}')
	if [[ "$xpfd_sha0" == "$xpfd_sha1" || "$helper_sha0" == "$helper_sha1" ]]; then
		bad "rolling deploy fixture: per-node rebuilds must have different bytes"
	elif ! XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$root" "" "$after" 1; then
		bad "raw deploy manifest: writer refused fw1's verified xpfd artifact"
	elif ! got0=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 0) ||
		[[ "$got0" != "$xpfd_sha0" ]]; then
		bad "rolling deploy manifest: fw1 deploy overwrote fw0 slot with $got0"
	elif ! got1=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 1) ||
		[[ "$got1" != "$xpfd_sha1" ]]; then
		bad "rolling deploy manifest: fw1 slot contains $got1, expected $xpfd_sha1"
	elif ! got_helper0=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpf-userspace-dp "$root" "$after" 0) ||
		[[ "$got_helper0" != "$helper_sha0" ]]; then
		bad "rolling deploy manifest: fw0 helper slot contains $got_helper0, expected $helper_sha0"
	elif ! got_helper1=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpf-userspace-dp "$root" "$after" 1) ||
		[[ "$got_helper1" != "$helper_sha1" ]]; then
		bad "rolling deploy manifest: fw1 helper slot contains $got_helper1, expected $helper_sha1"
	elif ! python3 - "$manifest" "$after" "$xpfd_sha0" "$xpfd_sha1" "$helper_sha0" "$helper_sha1" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc["schema"] == 2 and set(doc["nodes"]) == {"0", "1"}
for i, xpfd, helper in (("0", sys.argv[3], sys.argv[5]), ("1", sys.argv[4], sys.argv[6])):
    record = doc["nodes"][i]
    assert record["build_git_sha"] == sys.argv[2]
    assert record["mode"] == "raw" and record["deb"] is None
    assert record["binaries"]["xpfd"] == xpfd
    assert record["binaries"]["xpf-userspace-dp"] == helper
PY
	then
		bad "raw deploy manifest: rolling slots do not carry their respective shipped binaries"
	else
		ok "rolling raw deploy manifest: NODE=0 then NODE=1 preserves both distinct slots and helpers"
	fi
	if got0=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "different-checkout" 0); then
		bad "deploy manifest reader: accepted a manifest from a different checkout"
	else
		rc=$?
		if ((rc == 3)); then
			ok "deploy manifest reader: rejects a manifest from a different checkout"
		else
			bad "deploy manifest reader: stale checkout returned rc=$rc, expected 3"
		fi
	fi
	if XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_invalidate "$root" 1 &&
		[[ "$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 0)" == "$xpfd_sha0" ]] &&
		! XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 1; then
		ok "deploy manifest invalidation: clears the attempted node slot and preserves its peer"
	else
		bad "deploy manifest invalidation: node 1 failure did not preserve only node 0's slot"
	fi
	if XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_invalidate "$root" all &&
		[[ ! -e "$manifest" ]]; then
		ok "deploy manifest invalidation: all-node deploy clears the prior record"
	else
		bad "deploy manifest invalidation: all-node invalidation left stale provenance"
	fi
	rm -rf "$fixture"
}

test_manifest_deb_hashes_package_payload() {
	local fixture root pkg deb manifest packaged_sha local_sha got head12 deb_ver
	if ! command -v dpkg-deb >/dev/null 2>&1; then
		echo "  (skipped deploy manifest .deb extraction: dpkg-deb unavailable)"
		return
	fi
	fixture=$(mktemp -d)
	root="$fixture/root"
	pkg="$fixture/pkg"
	manifest="$fixture/deb-manifest.json"
	mkdir -p "$root" "$pkg/DEBIAN" "$pkg/usr/local/share/xpf/staged"
	chmod 0755 "$pkg/DEBIAN"
	git -C "$root" init -q
	git -C "$root" config user.email t@t
	git -C "$root" config user.name t
	printf 'tracked build source\n' >"$root/source"
	git -C "$root" add source && git -C "$root" commit -qm init
	head12=$(git -C "$root" rev-parse --short=12 HEAD)
	deb_ver="0.0.29580+g${head12}"
	deb="$fixture/xpf_${deb_ver}_amd64.deb"
	printf 'local rebuild, not the package\n' >"$root/xpfd"
	printf 'packaged xpfd artifact\n' >"$pkg/usr/local/share/xpf/staged/xpfd"
	printf 'packaged cli artifact\n' >"$pkg/usr/local/share/xpf/staged/cli"
	printf 'packaged helper artifact\n' >"$pkg/usr/local/share/xpf/staged/xpf-userspace-dp"
	cat >"$pkg/DEBIAN/control" <<CONTROL
Package: xpf
Version: ${deb_ver}
Architecture: amd64
Maintainer: test <test@example.com>
Description: deploy manifest fixture
CONTROL
	if ! dpkg-deb --build "$pkg" "$deb" >/dev/null 2>&1; then
		bad "deb deploy manifest: could not build package fixture"
		rm -rf "$fixture"
		return
	fi
	packaged_sha=$(sha256sum "$pkg/usr/local/share/xpf/staged/xpfd" | awk '{print $1}')
	local_sha=$(sha256sum "$root/xpfd" | awk '{print $1}')
	got=$(deploy_manifest_sha_from_deb "$deb" xpfd || true)
	if [[ "$got" != "$packaged_sha" ]]; then
		bad "deb deploy manifest: extractor got $got, expected package payload $packaged_sha"
	elif [[ "$got" == "$local_sha" ]]; then
		bad "deb deploy manifest: package extractor incorrectly used local rebuild bytes"
	elif ! XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$root" "$deb" "" 0; then
		bad "deb deploy manifest: writer refused package payload"
	elif ! got=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "" 0) || [[ "$got" != "$packaged_sha" ]]; then
		bad "deb deploy manifest: recorded $got, expected package payload $packaged_sha"
	elif ! python3 - "$manifest" "$(basename "$deb")" "$deb_ver" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc["schema"] == 2 and set(doc["nodes"]) == {"0"}
record = doc["nodes"]["0"]
assert record["mode"] == "deb" and record["deb"] == sys.argv[2]
assert record["deb_version"] == sys.argv[3], record.get("deb_version")
PY
	then
		bad "deb deploy manifest: mode, package basename or deb_version (#18772) missing"
	else
		ok "deb deploy manifest: attests payload bytes rather than a fresh local rebuild"
	fi
	rm -rf "$fixture"
}

test_manifest_write_wired_after_cluster_deploy() {
	local code invalidate first_deploy raw_call deb_call rebaseline=""
	local record trap_arm disarm
	code=$(awk '/^cmd_deploy\(\)/,/^}/' "$SCRIPT_DIR/cluster-setup.sh")
	invalidate=$(grep -n 'deploy_manifest_invalidate "$PROJECT_ROOT" "$target"' <<<"$code" | cut -d: -f1)
	first_deploy=$(grep -nE 'deploy_(vm|vm_deb|rolling|rolling_deb)( |;)' <<<"$code" |
		head -1 | cut -d: -f1)
	raw_call=$(grep -n 'deploy_write_manifest "$PROJECT_ROOT" "" "$deploy_git_sha" "$target"' <<<"$code" | cut -d: -f1)
	deb_call=$(grep -n 'deploy_write_manifest "$PROJECT_ROOT" "$attestation_deb" "$deploy_git_sha" "$target"' <<<"$code" | cut -d: -f1)
	record=$(grep -n 'deploy_manifest_record_failure "$PROJECT_ROOT" "$target"' <<<"$code" | cut -d: -f1)
	trap_arm=$(grep -n 'deploy_manifest_arm_failure_guard "$PROJECT_ROOT" "$target"' <<<"$code" | cut -d: -f1)
	disarm=$(grep -n '^[[:space:]]*trap - EXIT$' <<<"$code" | cut -d: -f1)
	rebaseline=$(grep -n '^[[:space:]]*xpf_cluster_rebaseline_build$' <<<"$code" | cut -d: -f1)
	# The EXIT trap covers every `set -e` abort / die between invalidation
	# and the manifest write (#16290); it must be armed after invalidate,
	# reference the refusal recorder, and be disarmed only after the write.
	read -r -a record <<<"${record//$'\n'/ }"
	if [[ -z "$invalidate" || -z "$first_deploy" || -z "$raw_call" ||
		-z "$deb_call" || -z "$rebaseline" || ${#record[@]} -lt 2 ||
		-z "$trap_arm" || -z "$disarm" ]] ||
		((invalidate >= trap_arm || trap_arm >= first_deploy ||
			record[0] >= first_deploy || raw_call >= disarm ||
			deb_call >= disarm || disarm >= rebaseline)); then
		bad "cluster deploy wiring: invalidate before push, record refusal on abort, and record both raw/.deb artifacts before re-baselining (#16290)"
	else
		ok "cluster deploy wiring: invalidates before deploy, traps refusal before manifest write, and records raw/.deb artifact before re-baselining"
	fi
}

# #16290 hermetic sequence: deploy A (manifest written) → re-stage refused
# (invalidate, cut aborts, no write) → manifest state must name the refusal
# while attesting NOTHING, and the next successful write must clear it.
# The deploy body is modelled with the real lib calls in cmd_deploy's order;
# the refusal is the `set -e` abort a `refuse-before-PREFLIGHT` exit causes.
test_manifest_refused_deploy_sequence_16290() {
	local fixture root manifest marker after xpfd_sha got reason
	fixture=$(mktemp -d)
	root="$fixture/root"
	mkdir -p "$root"
	git -C "$root" init -q
	git -C "$root" config user.email t@t
	git -C "$root" config user.name t
	printf 'tracked build source\n' >"$root/source"
	git -C "$root" add source && git -C "$root" commit -qm init
	after=$(deploy_build_git_sha "$root")
	manifest="$fixture/xpf-deploy-manifest.json"
	marker="$manifest.failed"
	printf 'raw xpfd build A\n' >"$root/xpfd"
	printf 'raw cli build A\n' >"$root/cli"
	printf 'raw helper build A\n' >"$root/xpf-userspace-dp"
	xpfd_sha=$(sha256sum "$root/xpfd" | awk '{print $1}')

	# Deploy A succeeds: manifest written, no failure marker.
	if ! XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$root" "" "$after" all; then
		bad "#16290: fixture deploy A manifest write failed"
		rm -rf "$fixture"; return
	elif [[ -e "$marker" ]]; then
		bad "#16290: successful deploy A left a failed-deploy marker"
		rm -rf "$fixture"; return
	elif ! got=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 0) ||
		[[ "$got" != "$xpfd_sha" ]]; then
		bad "#16290: deploy A manifest does not attest build A"
		rm -rf "$fixture"; return
	else
		ok "#16290: deploy A writes its manifest with no failure marker (control)"
	fi

	# Refused re-deploy, in cmd_deploy's exact order: invalidate, then the
	# cut aborts (modelled), then record the refusal. The subshell mirrors
	# the EXIT-trap recorder without sourcing cluster-setup.sh (which would
	# enter the cluster lock / incus re-exec).
	(
		set -e
		XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_invalidate "$root" all
		# Cut refusal: `xpfd upgrade --rolling` exits nonzero pre-PREFLIGHT.
		false
	) 2>/dev/null
	XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_record_failure "$root" all \
		"attestation manifest absent because deploy deb rolling deploy failed (rc=1); re-stage under a DISTINCT version tag (refuse-before-PREFLIGHT)" || true
	if [[ -e "$manifest" ]]; then
		bad "#16290: refused deploy left a manifest behind (stale provenance revived)"
	elif ! reason=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_failure_reason "$root") ||
		[[ "$reason" != *"deploy all failed"* ]] ||
		[[ "$reason" != *"refuse-before-PREFLIGHT"* ]]; then
		bad "#16290: refused deploy marker does not name the refusal: '$reason'"
	elif XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 0 >/dev/null 2>&1; then
		bad "#16290: marker alone attested a binary (must fail closed)"
	else
		ok "#16290: invalidate→refused-cut leaves no manifest, a marker naming the refused deploy, and no attestation"
	fi

	# Single-node refusal preserves the peer slot AND records the failure;
	# the attempted slot must not attest.
	XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$root" "" "$after" all >/dev/null
	XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_invalidate "$root" 1
	XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_record_failure "$root" 1 \
		"attestation manifest absent because deploy deb deploy of node 1 failed (rc=1)" || true
	if ! got=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 0) ||
		[[ "$got" != "$xpfd_sha" ]]; then
		bad "#16290: single-node refusal erased the peer (node 0) attestation"
	elif XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "$after" 1 >/dev/null 2>&1; then
		bad "#16290: refused node 1 slot still attests the prior build"
	elif ! reason=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_failure_reason "$root") ||
		[[ "$reason" != *"deploy 1 failed"* ]]; then
		bad "#16290: single-node refusal marker names the wrong target: '$reason'"
	else
		ok "#16290: single-node refusal preserves peer attestation, voids only the attempted slot, and names deploy 1"
	fi

	# The next successful deploy clears the marker atomically with its write.
	if ! XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$root" "" "$after" all; then
		bad "#16290: recovery deploy manifest write failed"
	elif [[ -e "$marker" ]]; then
		bad "#16290: successful recovery deploy did not clear the refusal marker"
	elif XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_failure_reason "$root" >/dev/null 2>&1; then
		bad "#16290: refusal reason still readable after a successful deploy"
	else
		ok "#16290: a later successful deploy clears the refused-deploy marker"
	fi

	# A fresh attempt's invalidation also supersedes a stale marker, and an
	# empty/corrupt marker reads as no reason (never a false refusal).
	XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_record_failure "$root" all "stale refusal" || true
	XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_invalidate "$root" all
	if [[ -e "$marker" ]]; then
		bad "#16290: a new deploy attempt did not supersede the stale refusal marker"
	else
		ok "#16290: invalidation for a new attempt clears the stale refusal marker"
	fi
	printf 'target=bogus\n' >"$marker"
	if XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_failure_reason "$root" >/dev/null 2>&1; then
		bad "#16290: a marker without a reason was surfaced as a refusal"
	else
		ok "#16290: a marker without a reason fails closed (no fabricated refusal)"
	fi
	rm -rf "$fixture"
}

# #16290 fold (PR #16338): exercise the REAL EXIT-trap path, not a manual
# record_failure call. A child bash arms the guard exactly as cmd_deploy
# does (invalidate -> arm -> step -> failing command under `set -euo
# pipefail`, mirroring the refuse-before-PREFLIGHT abort), exits via the
# trap, and the parent asserts the marker the TRAP wrote: correct global
# target (a function-local target would die unbound under `set -u` and
# write nothing), the step label, and the real abort rc (7, not a
# clobbered 0/1). Two controls: a disarmed guard on an explicit-die path
# keeps the specific reason (trap must not overwrite it), and a guard
# disarmed + trap removed after success writes no marker. The child
# re-declares die after sourcing so this shell's die is not inherited
# semantics under test; only lib functions come from deploy-lib.sh.
test_manifest_failure_guard_trap_fires_16290() {
	local fixture root manifest marker child reason
	fixture=$(mktemp -d)
	root="$fixture/root"
	mkdir -p "$root"
	manifest="$fixture/xpf-deploy-manifest.json"
	marker="$manifest.failed"
	child="$fixture/guard-child.sh"
	cat >"$child" <<'CHILD'
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$1"; ROOT="$2"; MANIFEST="$3"; MODE="$4"
export XPF_DEPLOY_MANIFEST="$MANIFEST"
info() { :; }
warn() { printf 'warn: %s\n' "$*" >&2; }
die() { echo "die: $*" >&2; exit 1; }
# shellcheck disable=SC1091
source "$SCRIPT_DIR/deploy-lib.sh"
# Simulate cmd_deploy: a function with a LOCAL target (the exact shape
# that broke when the trap referenced it), arm after invalidate, then
# abort the way the refused rolling cut does.
simulate_deploy() {
	local target="all"
	XPF_DEPLOY_MANIFEST="$MANIFEST" deploy_manifest_invalidate "$ROOT" "$target"
	deploy_manifest_arm_failure_guard "$ROOT" "$target"
	deploy_manifest_guard_step "deb rolling deploy"
	case "$MODE" in
	refused)
		# `xpfd upgrade --rolling` refuse-before-PREFLIGHT: nonzero, pre-cut.
		bash -c 'exit 7'
		;;
	explicit-die)
		deploy_manifest_record_failure "$ROOT" "$target" \
			"attestation manifest absent because deploy manifest write failed; no new build was attested" || true
		deploy_manifest_guard_disarm
		die "deploy completed but its executable attestation manifest could not be written"
		;;
	success)
		deploy_manifest_guard_disarm
		trap - EXIT
		return 0
		;;
	esac
}
simulate_deploy
CHILD

	# Case 1: refused cut -> the trap itself must write the marker.
	rm -f "$manifest" "$marker"
	if bash "$child" "$SCRIPT_DIR" "$root" "$manifest" refused 2>"$fixture/refused.log"; then
		bad "#16290 guard: refused child exited 0 (the abort was swallowed)"
	elif [[ -e "$manifest" ]]; then
		bad "#16290 guard: refused deploy left a manifest behind (stale provenance revived)"
	elif ! reason=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_failure_reason "$root") ||
		[[ "$reason" != *"deploy all failed"* ]] ||
		[[ "$reason" != *"deb rolling deploy failed (rc=7)"* ]]; then
		bad "#16290 guard: trap marker missing/wrong (rc, step, or global target lost): '$reason'; child log: $(cat "$fixture/refused.log")"
	elif XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_sha xpfd "$root" "" 0 >/dev/null 2>&1; then
		bad "#16290 guard: trap marker attested a binary (must fail closed)"
	else
		ok "#16290 guard: real EXIT trap records the refused deploy (global target, step, rc=7) with no manifest"
	fi

	# Case 2: explicit die path -> specific reason survives, trap silent.
	rm -f "$marker"
	if bash "$child" "$SCRIPT_DIR" "$root" "$manifest" explicit-die 2>/dev/null; then
		bad "#16290 guard: explicit-die child exited 0"
	elif ! reason=$(XPF_DEPLOY_MANIFEST="$manifest" deploy_manifest_failure_reason "$root") ||
		[[ "$reason" != *"manifest write failed"* ]] ||
		[[ "$reason" == *"deb rolling deploy"* ]]; then
		bad "#16290 guard: trap overwrote the explicit die reason: '$reason'"
	else
		ok "#16290 guard: disarmed trap does not overwrite an explicit die-path reason"
	fi

	# Case 3: success (disarm + trap removed) -> no marker at all.
	rm -f "$marker"
	if ! bash "$child" "$SCRIPT_DIR" "$root" "$manifest" success 2>/dev/null; then
		bad "#16290 guard: success child exited nonzero"
	elif [[ -e "$marker" ]]; then
		bad "#16290 guard: successful deploy left a failure marker via the trap"
	else
		ok "#16290 guard: disarmed/removed trap writes no marker on success"
	fi
	rm -rf "$fixture"
}

test_cluster_deploy_gate_runs_in_one_ordered_wave() {
	local code wrapper runner
	code=$(awk '/^cluster-deploy-and-gate:/,/^$/' "$SCRIPT_DIR/../../Makefile")
	wrapper=$(grep -nF './test/incus/with-cluster.sh' <<<"$code" | cut -d: -f1)
	runner=$(grep -nF 'deploy_gate_wave "$$PWD" "$$1"' <<<"$code" | cut -d: -f1)
	if [[ -z "$wrapper" || -z "$runner" ]]; then
		bad "deploy/gate wave: deploy and smoke must use the fenced runner in one lock cell"
	else
		ok "deploy/gate wave: deploy and smoke use the SHA-fenced runner in one lock cell"
	fi
}

test_deploy_gate_wave_fences_checkout_sha() {
	local fixture root fake_make log
	fixture=$(mktemp -d)
	root="$fixture/root"
	mkdir -p "$root"
	git -C "$root" init -q
	git -C "$root" config user.email test@example.invalid
	git -C "$root" config user.name test
	printf 'deployed\n' >"$root/source"
	git -C "$root" add source && git -C "$root" commit -qm deployed || {
		bad "deploy/gate wave: failed to create temporary checkout"
		rm -rf "$fixture"
		return
	}
	fake_make="$fixture/fake-make"
	log="$fixture/gate-called"
	cat >"$fake_make" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == cluster-deploy && "${FAIL_DEPLOY:-0}" == 1 ]]; then
	exit 1
fi
if [[ "$1" == cluster-deploy && "${ADVANCE_CHECKOUT:-0}" == 1 ]]; then
	printf 'advanced\n' >>"$XPF_REPO_ROOT/source"
	git -C "$XPF_REPO_ROOT" add source
	git -C "$XPF_REPO_ROOT" commit -qm advanced
elif [[ "$1" != cluster-deploy ]]; then
	: >"$GATE_MARKER"
fi
SH
	chmod +x "$fake_make"
	if ! declare -F deploy_gate_wave >/dev/null; then
		bad "deploy/gate wave: SHA-fenced runner is unavailable"
		rm -rf "$fixture"
		return
	fi
	if XPF_REPO_ROOT="$root" GATE_MARKER="$log" \
		deploy_gate_wave "$root" test-gate "$fake_make" "$fake_make" cluster-deploy && [[ -e "$log" ]]; then
		ok "deploy/gate wave: unchanged checkout runs deploy then gate"
	else
		bad "deploy/gate wave: unchanged checkout did not run its gate"
	fi
	rm -f "$log"
	if XPF_REPO_ROOT="$root" GATE_MARKER="$log" ADVANCE_CHECKOUT=1 \
		deploy_gate_wave "$root" test-gate "$fake_make" "$fake_make" cluster-deploy >/dev/null 2>&1; then
		bad "deploy/gate wave: gate ran after checkout advanced past deployed SHA"
	elif [[ -e "$log" ]]; then
		bad "deploy/gate wave: advanced checkout reached the gate"
	else
		ok "deploy/gate wave: checkout advance after deploy aborts before gate"
	fi
	rm -f "$log"
	if XPF_REPO_ROOT="$root" GATE_MARKER="$log" FAIL_DEPLOY=1 \
		deploy_gate_wave "$root" test-gate "$fake_make" "$fake_make" cluster-deploy >/dev/null 2>&1; then
		bad "deploy/gate wave: gate ran after a failed deploy"
	elif [[ -e "$log" ]]; then
		bad "deploy/gate wave: failed deploy still reached the gate"
	else
		ok "deploy/gate wave: failed deploy aborts before gate"
	fi
	rm -rf "$fixture"
}


# #12203: committed regression cells for the scoped dual-active role reader.
DUAL_ACTIVE_CHAINED_CRASH="${DUAL_ACTIVE_CHAINED_CRASH:-$SCRIPT_DIR/test-chained-crash.sh}"
DUAL_ACTIVE_HA_CRASH="${DUAL_ACTIVE_HA_CRASH:-$SCRIPT_DIR/test-ha-crash.sh}"

dual_active_status() {
	local lid="$1" spec="$2" peer="${3:-}" pid=$((1 - $1))
	local tok rg role peer_role
	for tok in $spec; do
		rg=${tok%%=*}
		role=${tok#*=}
		printf 'Redundancy group: %s , Failover count: 1\n' "$rg"
		printf '%-6s %-8d %-14s %-8s %-8s %s\n' "node$lid" 200 "$role" no no None
		if [[ -n "$peer" ]]; then
			peer_role=$(tr ' ' '\n' <<<"$peer" | awk -F= -v r="$rg" '$1 == r { print $2 }')
			if [[ -n "$peer_role" ]]; then
				printf '%-6s %-8d %-14s %-8s %-8s %s\n' "node$pid" 100 "$peer_role" no no None
			fi
		fi
		printf '\n'
	done
}

dual_active_assert_row() {
	local smoke="$1" label="$2" rc0="$3" out0="$4" rc1="$5" out1="$6"
	local expected="$7" needle="$8" expected_fails="${9:-}" fn_src output sub_rc pass_count fail_count
	fn_src=$(awk '/^check_no_dual_active\(\) \{$/ { capture=1 } capture { print } capture && /^}$/ { exit }' "$smoke")
	if [[ -z "$fn_src" ]]; then
		bad "$label: could not extract check_no_dual_active from $smoke"
		return
	fi
	output=$(
		export FW0=fw0 FW1=fw1 RC0="$rc0" OUT0="$out0" RC1="$rc1" OUT1="$out1"
		PASS=0 FAIL=0
		incus() {
			case "$2" in
			fw0) printf '%s' "$OUT0"; return "$RC0" ;;
			fw1) printf '%s' "$OUT1"; return "$RC1" ;;
			esac
			return 99
		}
		pass() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$*"; }
		fail() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$*"; }
		set -euo pipefail
		eval "$fn_src"
		check_no_dual_active "$label"
		printf 'RESULT pass=%d fail=%d CONTINUED\n' "$PASS" "$FAIL"
	)
	sub_rc=$?
	if [[ "$output" != *CONTINUED* ]]; then
		bad "$label: check aborted under set -e (rc=$sub_rc)"
		return
	fi
	if [[ "$output" =~ RESULT\ pass=([0-9]+)\ fail=([0-9]+)\ CONTINUED ]]; then
		pass_count=${BASH_REMATCH[1]}
		fail_count=${BASH_REMATCH[2]}
	else
		bad "$label: missing result marker"
		return
	fi
	if [[ "$expected" == PASS ]]; then
		if [[ "$pass_count" -gt 0 && "$fail_count" -eq 0 && "$output" == *"$needle"* ]]; then
			ok "$label: PASS as expected"
		else
			bad "$label: expected PASS only with '$needle'; got pass=$pass_count fail=$fail_count"
		fi
	elif [[ "$pass_count" -eq 0 && "$fail_count" -gt 0 && "$output" == *"$needle"* ]] &&
		{ [[ -z "$expected_fails" ]] || [[ "$fail_count" -eq "$expected_fails" ]]; }; then
		ok "$label: FAIL as expected"
	else
		bad "$label: expected FAIL only with '$needle'; got pass=$pass_count fail=$fail_count"
	fi
}

test_dual_active_scoped_reader() {
	local primary='Redundancy group: 0 , Failover count: 1
node0   200       primary        no       no       None
'
	local rg10='Redundancy group: 10 , Failover count: 1
node0   200       secondary      no       no       None
'
	local duplicate='Redundancy group: 1 , Failover count: 1
node0   200       primary        no       no       None
node0   200       secondary      no       no       None
'
	local missing_row='Redundancy group: 1 , Failover count: 1
node1   100       primary        no       no       None
'
	local got
	if got=$(printf '%s' "$primary" | deploy_node_rg_role node0 0) &&
		[[ "$got" == primary ]] &&
		! printf '%s' "" | deploy_node_rg_role node0 0 >/dev/null &&
		! printf '   \n' | deploy_node_rg_role node0 0 >/dev/null &&
		! printf '%s' 'Cluster not configured' | deploy_node_rg_role node0 0 >/dev/null &&
		! printf '%s' "$missing_row" | deploy_node_rg_role node0 1 >/dev/null &&
		! printf '%s' "$duplicate" | deploy_node_rg_role node0 1 >/dev/null &&
		! printf '%s' 'Redundancy group: 0 , Failover count: 1
node0   200
' | deploy_node_rg_role node0 0 >/dev/null &&
		! printf '%s' "$rg10" | deploy_node_rg_role node0 1 >/dev/null &&
		[[ $(printf '%s' "$rg10" | deploy_node_rg_role node0 10) == secondary ]]; then
		ok "dual-active scoped reader: exact node/RG role, empty/missing/duplicate fail, RG10 does not match RG1"
	else
		bad "dual-active scoped reader: exact node/RG role contract failed"
	fi
}

# #18523: `show chassis cluster status` prints Takeover/Transfer/Forwarding
# sub-lines under the LOCAL node's row, so on fw0 the node1 row sits four
# lines below the header. The HA smokes read every (node, RG) through
# deploy_node_rg_role; the control proves the `grep -A2` window they used
# misses exactly this row.
test_rg_role_reader_skips_local_sublines_18523() {
	local split='Redundancy group: 1 , Failover count: 1
node0  200      secondary-hold no       yes      None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=active vrrp-master=none
node1  100      secondary      no       no       None
'
	local old_window
	old_window=$(printf '%s' "$split" | grep -A2 "Redundancy group: 1" | grep node1 | awk '{print $3}' || true)
	if [[ $(printf '%s' "$split" | deploy_node_rg_role node1 1) == primary ]] &&
		[[ $(printf '%s' "$split" | deploy_node_rg_role node0 1) == secondary-hold ]] &&
		[[ $(printf '%s' "$split" | deploy_node_rg_role node1 2) == secondary ]] &&
		[[ -z "$old_window" ]]; then
		ok "RG role reader: peer row below local sub-lines is read; grep -A2 misses it (#18523)"
	else
		bad "RG role reader: peer row below local sub-lines (#18523) not read, or the grep -A2 control no longer misses it"
	fi
}

# #18523: each node's own `Forwarding: rg-active=` line is the forwarding
# authority. Missing, duplicated, wrong-RG and non-active/inactive lines fail
# (rc 1). A DIVERGENCE suffix, or any token besides rg-active=/vrrp-master=,
# is surfaced (rc 2, `<value> -- <suffix>`) so a caller comparing against a
# bare value FAILs and names it; the reader used to drop it.
test_rg_local_forwarding_reader_18523() {
	local fw1_view='Redundancy group: 1 , Failover count: 4
node1  100      primary        no       no       None
  Forwarding: rg-active=active vrrp-master=none
node0  200      secondary-hold no       yes      None

Redundancy group: 2 , Failover count: 3
node1  100      secondary      no       no       None
  Forwarding: rg-active=inactive vrrp-master=none
node0  200      primary        no       no       None
'
	local dup='Redundancy group: 1 , Failover count: 1
node0  200      primary        no       no       None
  Forwarding: rg-active=active vrrp-master=none
  Forwarding: rg-active=inactive vrrp-master=none
'
	local partial='Redundancy group: 1 , Failover count: 1
node0  200      secondary-hold no       yes      None
  Forwarding: rg-active=inactive vrrp-master=partial -- DIVERGENCE: VRRP master on only some member interfaces
node1  100      primary        no       no       None
'
	local nospace='Redundancy group: 2 , Failover count: 1
node0  200      primary        no       no       None
  Forwarding: rg-active=active vrrp-master=none --DIVERGENCE: this node is forwarding for a group it does not own
'
	local odd='Redundancy group: 1 , Failover count: 1
node0  200      primary        no       no       None
  Forwarding: rg-active=maybe vrrp-master=none
'
	local got rc missing=()
	got=$(printf '%s' "$fw1_view" | deploy_rg_local_forwarding 1) && [[ "$got" == active ]] || missing+=("fw1 RG1 active")
	got=$(printf '%s' "$fw1_view" | deploy_rg_local_forwarding 2) && [[ "$got" == inactive ]] || missing+=("fw1 RG2 inactive")
	printf '%s' "$fw1_view" | deploy_rg_local_forwarding 3 >/dev/null && missing+=("RG3 absent")
	printf '%s' "$dup" | deploy_rg_local_forwarding 1 >/dev/null && missing+=("duplicate")
	printf '%s' 'No VRRP groups configured' | deploy_rg_local_forwarding 1 >/dev/null && missing+=("no block")
	printf '%s' "$odd" | deploy_rg_local_forwarding 1 >/dev/null && missing+=("value not active/inactive")
	got=$(printf '%s' "$partial" | deploy_rg_local_forwarding 1)
	rc=$?
	[[ $rc -eq 2 && "$got" == 'inactive -- DIVERGENCE: VRRP master on only some member interfaces' ]] ||
		missing+=("DIVERGENCE suffix rc=$rc got='$got'")
	got=$(printf '%s' "$nospace" | deploy_rg_local_forwarding 2)
	rc=$?
	[[ $rc -eq 2 && "$got" == 'active -- DIVERGENCE: this node is forwarding for a group it does not own' ]] ||
		missing+=("unspaced suffix rc=$rc got='$got'")
	if ((${#missing[@]} == 0)); then
		ok "RG forwarding reader: exact-RG local rg-active; missing/duplicate/odd fail; DIVERGENCE suffix surfaced rc 2 (#18523)"
	else
		bad "RG forwarding reader (#18523): ${missing[*]}"
	fi
}

# aa_view <local-node-id> then, for RG1 and RG2 in order, three words:
# <local role> <local Forwarding value, or - for no line> <peer role>.
# Renders the FormatStatus shape: local row, Takeover/Transfer/Forwarding
# sub-lines, then the peer row.
aa_view() {
	local me="$1" peer=$((1 - $1)) rg=1
	shift
	while (($# >= 3)); do
		printf 'Redundancy group: %s , Failover count: 1\n' "$rg"
		printf 'node%s  100      %-14s no       no       None\n' "$me" "$1"
		printf '  Takeover ready: yes\n  Transfer ready: yes\n'
		[[ "$2" == - ]] || printf '  Forwarding: %s\n' "$2"
		printf 'node%s  200      %-14s no       no       None\n\n' "$peer" "$3"
		rg=$((rg + 1))
		shift 3
	done
}

# aa_split_row <label> <fw0-status> <fw1-status> <want-pass> <want-fail> <needle>
# drives the real deploy_active_active_split_verdict under
# `set -euo pipefail` and checks the exact PASS/FAIL counts and one needle.
aa_split_row() {
	local label="$1" s0="$2" s1="$3" want_pass="$4" want_fail="$5" needle="$6" out
	# shellcheck disable=SC2030,SC2031,SC2329 # mocks and counters scoped to this subshell
	out=$(
		PASS=0 FAIL=0
		pass() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$*"; }
		fail() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$*"; }
		set -euo pipefail
		deploy_active_active_split_verdict "$s0" "$s1"
		printf 'RESULT pass=%d fail=%d CONTINUED\n' "$PASS" "$FAIL"
	)
	if [[ "$out" == *"RESULT pass=$want_pass fail=$want_fail CONTINUED"* && "$out" == *"$needle"* ]]; then
		ok "active-active split verdict: $label (#18523)"
	else
		bad "active-active split verdict: $label (#18523): want pass=$want_pass fail=$want_fail with '$needle'; got: $(tr '\n' '|' <<<"$out")"
	fi
}

# #18523: test-active-active.sh scores the RG split through this verdict.
# RG2 is read from BOTH views (fw1 claiming RG2 primary, or forwarding it,
# used to pass), and a DIVERGENCE suffix on any Forwarding line FAILs.
test_active_active_split_verdict_18523() {
	local a='rg-active=active vrrp-master=none' i='rg-active=inactive vrrp-master=none'
	local s0 s1
	s0=$(aa_view 0 secondary-hold "$i" primary primary "$a" secondary)
	s1=$(aa_view 1 primary "$a" secondary-hold secondary "$i" primary)
	aa_split_row "healthy split" "$s0" "$s1" 4 0 "RG2 (LAN) forwarding stayed on fw0"
	aa_split_row "old owner plain secondary" \
		"$(aa_view 0 secondary "$i" primary primary "$a" secondary)" "$s1" 4 0 "RG1 (WAN) moved to fw1"
	aa_split_row "fw1's own view does not hold RG1" \
		"$s0" "$(aa_view 1 secondary-hold "$a" secondary-hold secondary "$i" primary)" 3 1 \
		"RG1 did not move to fw1 (fw0 view: node0=secondary-hold node1=primary; fw1 view: node1=secondary-hold)"
	aa_split_row "fw1 also claims RG2 primary" \
		"$s0" "$(aa_view 1 primary "$a" secondary-hold primary "$i" primary)" 3 1 \
		"RG2 not owned by fw0 alone (fw0 view: node0=primary; fw1 view: node1=primary)"
	aa_split_row "fw1 also forwards RG2" \
		"$s0" "$(aa_view 1 primary "$a" secondary-hold secondary "$a" primary)" 3 1 \
		"RG2 (LAN) forwarding not on fw0 alone (fw0 rg-active=active, fw1 rg-active=active)"
	aa_split_row "DIVERGENCE on fw0 RG1" \
		"$(aa_view 0 secondary-hold 'rg-active=inactive vrrp-master=partial -- DIVERGENCE: VRRP master on only some member interfaces' primary primary "$a" secondary)" \
		"$s1" 3 1 "fw0 rg-active=inactive -- DIVERGENCE: VRRP master on only some member interfaces"
	aa_split_row "DIVERGENCE on fw1 RG2" \
		"$s0" "$(aa_view 1 primary "$a" secondary-hold secondary 'rg-active=inactive vrrp-master=none -- DIVERGENCE: this node owns the group but is not forwarding for it' primary)" \
		3 1 "fw1 rg-active=inactive -- DIVERGENCE"
	aa_split_row "RG1 did not move" \
		"$(aa_view 0 primary "$a" secondary primary "$a" secondary)" \
		"$(aa_view 1 secondary "$i" primary secondary "$i" primary)" 2 2 \
		"RG1 did not move to fw1 (fw0 view: node0=primary node1=secondary; fw1 view: node1=secondary)"
	aa_split_row "no Forwarding lines" \
		"$(aa_view 0 secondary-hold - primary primary - secondary)" \
		"$(aa_view 1 primary - secondary-hold secondary - primary)" 2 2 \
		"RG1 (WAN) forwarding not on fw1 alone (fw0 rg-active=missing, fw1 rg-active=missing)"
	aa_split_row "fw1 status empty" "$s0" "" 0 4 "fw1 view: node1=missing"
}

# ── #18523: restore_fw0_primary with a mocked incus and clock ──────────
# The mock keeps per-RG state in files (every `incus` call runs in a
# command-substitution subshell) and `sleep N` advances SECONDS instead of
# waiting. A granted yield makes fw1 read secondary-hold at once; fw0 reads
# primary RM_DELAY mocked seconds later. Each refused request answers with
# the barrier-fence error seen on integ7a.
RM_REFUSAL='error: demotion peer barrier failed: session sync barrier fenced seq=0'

rm_role() {
	local view="$1" rg="$2" own granted=0 at=0
	own=$(<"$RM_ST/own$rg")
	if [[ -s "$RM_ST/granted$rg" ]]; then
		granted=1
		at=$(<"$RM_ST/granted$rg")
	fi
	if [[ "$view" == 0 ]]; then
		if [[ "$own" == 0 ]] || ((granted && SECONDS >= at + RM_DELAY)); then
			echo primary
		else
			echo secondary
		fi
	elif [[ "$RM_FW1" == dual ]] || [[ "$own" == 1 && "$granted" == 0 ]]; then
		echo primary
	elif ((granted)); then
		echo secondary-hold
	else
		echo secondary
	fi
}

rm_status() {
	local me="$1" peer=$((1 - $1)) rg
	for rg in 0 1 2; do
		printf 'Redundancy group: %s , Failover count: 1\n' "$rg"
		printf 'node%s  100      %-14s no       no       None\n' "$me" "$(rm_role "$me" "$rg")"
		printf '  Takeover ready: yes\n  Transfer ready: yes\n'
		printf 'node%s  200      %-14s no       no       None\n\n' "$peer" "$(rm_role "$peer" "$rg")"
	done
}

rm_incus() {
	local inst="$2" cmd="${*: -1}" rg left
	printf '%s %s\n' "$inst" "$cmd" >>"$RM_ST/calls"
	case "$cmd" in
	"show chassis cluster status")
		if [[ "$inst" == fw0 ]]; then
			rm_status 0
		elif [[ "$RM_FW1" == unreadable ]]; then
			return 1
		else
			rm_status 1
		fi
		;;
	"request chassis cluster failover reset redundancy-group "*) ;;
	"request chassis cluster failover redundancy-group "*)
		rg=${cmd##* }
		left=$(<"$RM_ST/refuse")
		# RM_REFUSE_RG (#18559): refuse only that RG's requests (a data-RG
		# transfer refusal cannot come from RG0, which resigns locally).
		if ((left > 0)) && [[ -z "${RM_REFUSE_RG:-}" || "$rg" == "$RM_REFUSE_RG" ]]; then
			echo $((left - 1)) >"$RM_ST/refuse"
			echo "$RM_REFUSAL"
			return 1
		fi
		[[ -s "$RM_ST/granted$rg" ]] || echo "$SECONDS" >"$RM_ST/granted$rg"
		echo "Manual failover completed for redundancy group $rg"
		;;
	*) return 99 ;;
	esac
}

# rm_run <owner-at-start 0|1> <refusals> <delay> <fw1 normal|dual|unreadable>
#        [RESTORE_FW0_WAIT=<v>] [RESTORE_FW0_BUDGET=<v>]
# runs the real deploy_restore_fw0_primary and prints its verdicts plus
# `RESULT rc=<rc> pass=<n> fail=<n> yields=<n> CONTINUED`. Both knobs are
# unset unless passed, so a caller's environment cannot move a row.
rm_run() {
	local owner="$1" refuse="$2" delay="$3" fw1="$4" rg kv
	shift 4
	RM_ST=$(mktemp -d)
	for rg in 0 1 2; do echo "$owner" >"$RM_ST/own$rg"; done
	echo "$refuse" >"$RM_ST/refuse"
	: >"$RM_ST/calls"
	# shellcheck disable=SC2030,SC2031,SC2329 # mocks and counters scoped to this subshell
	(
		unset RESTORE_FW0_WAIT RESTORE_FW0_BUDGET
		for kv in "$@"; do
			case "$kv" in
			RESTORE_FW0_WAIT=*) export RESTORE_FW0_WAIT="${kv#*=}" ;;
			RESTORE_FW0_BUDGET=*) export RESTORE_FW0_BUDGET="${kv#*=}" ;;
			*) echo "rm_run: unknown setting $kv" ;;
			esac
		done
		export FW0=fw0 FW1=fw1 RM_DELAY="$delay" RM_FW1="$fw1"
		PASS=0 FAIL=0
		incus() { rm_incus "$@"; }
		sleep() { SECONDS=$((SECONDS + ${1%.*})); }
		pass() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$*"; }
		fail() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$*"; }
		info() { printf '  info  %s\n' "$*"; }
		set -euo pipefail
		rc=0
		deploy_restore_fw0_primary t || rc=$?
		printf 'RESULT rc=%d pass=%d fail=%d yields=%d CONTINUED\n' "$rc" "$PASS" "$FAIL" \
			"$(grep -c 'request chassis cluster failover redundancy-group' "$RM_ST/calls" || true)"
	)
	rm -rf "$RM_ST"
}

# rm_row <label> <want RESULT prefix> <needle> <rm_run args...>
rm_row() {
	local label="$1" want="$2" needle="$3" out
	shift 3
	out=$(rm_run "$@")
	if [[ "$out" == *"RESULT $want"* && "$out" == *CONTINUED* && "$out" == *"$needle"* ]]; then
		ok "restore verdict: $label (#18523)"
	else
		bad "restore verdict: $label (#18523): want '$want' with '$needle'; got: $(tr '\n' '|' <<<"$out")"
	fi
}

# #18523: the restore verdict both HA smokes run. A completed restore FAILs
# on any refusal or over RESTORE_FW0_BUDGET (rc 0, the run continues); one
# that never completes FAILs with rc 1. fw0 counts as restored only when
# fw1's own view agrees, so a dual-primary RG and an unreadable fw1 are
# "not restored", never an abort.
test_restore_fw0_verdict_18523() {
	rm_row "already restored" "rc=0 pass=1 fail=0 yields=0" "t: fw0 already primary" 0 0 0 normal
	rm_row "prompt, no refusal" "rc=0 pass=1 fail=0 yields=3" "(3 request(s), 0 refused, 0 waited for fw0 readiness)" 1 0 0 normal
	rm_row "one refusal" "rc=0 pass=0 fail=1 yields=4" \
		"4 request(s), 1 refused, 0 waited for fw0 readiness; last refusal: RG0: $RM_REFUSAL)" 1 1 0 normal
	rm_row "three refusals" "rc=0 pass=0 fail=1 yields=6" "6 request(s), 3 refused" 1 3 0 normal
	rm_row "over budget, no refusal" "rc=0 pass=0 fail=1 yields=3" "(budget 30s; 3 request(s), 0 refused, 0 waited for fw0 readiness)" \
		1 0 12 normal
	rm_row "same restore, RESTORE_FW0_BUDGET=45" "rc=0 pass=1 fail=0 yields=3" "(3 request(s), 0 refused, 0 waited for fw0 readiness)" \
		1 0 12 normal RESTORE_FW0_BUDGET=45
	rm_row "RESTORE_FW0_BUDGET=abc falls back to 30" "rc=0 pass=0 fail=1" "budget 30s" \
		1 0 12 normal RESTORE_FW0_BUDGET=abc
	rm_row "refused until the deadline" "rc=1 pass=0 fail=1" \
		"could not restore fw0 as primary within 60s (last refusal: RG0: $RM_REFUSAL)" 1 20 0 normal
	rm_row "RESTORE_FW0_WAIT=abc falls back to 60" "rc=1 pass=0 fail=1" "within 60s" \
		1 20 0 normal RESTORE_FW0_WAIT=abc
	rm_row "dual-primary is not restored" "rc=1 pass=0 fail=1" "could not restore fw0 as primary" \
		0 0 0 dual
	rm_row "fw1 unreadable is not restored" "rc=1 pass=0 fail=1 yields=0" "could not restore fw0 as primary" \
		0 0 0 unreadable
}

# #18559: the untargeted form on fw1 (owner of a data RG) now runs the
# transfer to fw0, so a rejoining fw0 that is still settling refuses it with
# its readiness reasons where the old local resign printed "triggered". The
# restore counts ONLY the rejoin-settling reasons as waits (startup hold, its
# own bulk receive in progress, fw1's bulk still arriving, the takeover hold
# time); every other readiness reason stays a #18521-class refusal, and both
# FAILs name the last wait. Fixtures are data-RG (RG2) transfer refusals.
rm_xfer_refusal() { # <reasons-clause>
	printf '%s' "error: rpc error: code = FailedPrecondition desc = untargeted failover of redundancy group 2 ran as a make-before-break transfer to node 0, which answered: the peer's redundancy group 2 $1; this command ran no local resign"
}
test_restore_readiness_wait_18559() {
	local settling sync_down stale aborted owed proto fabric hold mixed xsk bad=0
	settling=$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[session sync startup hold: bulk sync not yet complete]")
	hold=$(rm_xfer_refusal "not ready for explicit failover ready=true ready_since=2026-11-08T18:00:00Z reasons=[]")
	sync_down=$(rm_xfer_refusal "not transfer-ready for explicit failover reasons=[session sync disconnected]")
	stale=$(rm_xfer_refusal "not transfer-ready for explicit failover reasons=[standby config stale: applied gen=4 behind peer committed gen=5]")
	aborted=$(rm_xfer_refusal "not transfer-ready for explicit failover reasons=[local bulk receive aborted epoch=7; awaiting successful bulk reconcile]")
	owed=$(rm_xfer_refusal "not transfer-ready for explicit failover reasons=[outbound authoritative bulk retry is owed]")
	proto=$(rm_xfer_refusal "not transfer-ready for explicit failover reasons=[ha protocol mismatch local=3 peer=2]")
	fabric=$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[fabric forwarding path not ready]")
	mixed=$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[session sync startup hold: bulk sync not yet complete fabric forwarding path not ready]")
	# #12658: a freshly cut node0 arms its userspace dataplane after RG1 lands.
	xsk=$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[userspace XSK liveness not proven]")
	local t
	for t in "$settling" "$hold" "$xsk" \
		"$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[userspace HA state replay pending]")" \
		"$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[session sync startup hold: bulk sync not yet complete userspace XSK liveness not proven]")" \
		"$(rm_xfer_refusal "not transfer-ready for explicit failover reasons=[local bulk receive still in progress epoch=7 sessions=120]")" \
		"$(rm_xfer_refusal "not transfer-ready for explicit failover reasons=[peer still receiving outbound bulk epoch=3 age=1.2s]")"; do
		[[ "$(deploy_restore_reply_kind "$t")" == wait ]] || { bad=1; echo "  want wait: ${t:120:120}"; }
	done
	for t in "$sync_down" "$stale" "$aborted" "$owed" "$proto" "$fabric" "$mixed" "$RM_REFUSAL" \
		"$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[]")" \
		"$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[userspace XSK liveness failed]")" \
		"$(rm_xfer_refusal "not ready for explicit failover ready=false ready_since=<zero> reasons=[userspace XSK liveness not proven session sync disconnected]")"; do
		[[ "$(deploy_restore_reply_kind "$t")" == refusal ]] || { bad=1; echo "  want refusal: ${t:120:120}"; }
	done
	[[ "$(deploy_restore_reply_kind "Manual failover completed for redundancy group 2 (transfer committed)")" == ok &&
		"$(deploy_restore_reply_kind "Manual failover triggered for redundancy group 0")" == ok ]] || bad=1
	if ((bad == 0)); then
		ok "restore reply kind (#18559): only rejoin-settling reasons (incl. #12658 XSK liveness / HA replay) are waits; sync-down, stale, aborted, owed, protocol, fabric, XSK failed and mixed are refusals"
	else
		bad "restore reply kind (#18559): misclassified (see above)"
	fi
	local saved="$RM_REFUSAL"
	RM_REFUSE_RG=2
	RM_REFUSAL="$settling"
	rm_row "fw0 settling once, then restored (#18559)" "rc=0 pass=1 fail=0 yields=4" \
		"(4 request(s), 0 refused, 1 waited for fw0 readiness)" 1 1 0 normal
	RM_REFUSAL="$xsk"
	rm_row "fw0 XSK liveness not proven once (#12658), then restored, PASSes (#18559)" "rc=0 pass=1 fail=0 yields=4" \
		"(4 request(s), 0 refused, 1 waited for fw0 readiness)" 1 1 0 normal
	RM_REFUSAL="$sync_down"
	rm_row "fw0 sync disconnected once, then restored, FAILs (#18559)" "rc=0 pass=0 fail=1 yields=4" \
		"4 request(s), 1 refused, 0 waited for fw0 readiness; last refusal: RG2: " 1 1 0 normal
	RM_REFUSAL="$settling"
	rm_row "fw0 settling until the deadline names the wait (#18559)" "rc=1 pass=0 fail=1" \
		"could not restore fw0 as primary within 60s (last wait: RG2: " 1 40 0 normal
	RM_REFUSAL="$saved"
	unset RM_REFUSE_RG
}

# #18523: the healthy predicate at its edges: equal to the budget passes,
# one second over or one refusal fails.
test_restore_healthy_boundaries_18523() {
	if deploy_restore_healthy 0 30 0 && deploy_restore_healthy 30 30 0 &&
		! deploy_restore_healthy 31 30 0 && ! deploy_restore_healthy 0 30 1 &&
		! deploy_restore_healthy 31 30 2; then
		ok "restore healthy predicate: took<=budget and zero refusals (#18523)"
	else
		bad "restore healthy predicate (#18523): budget/refusal edges wrong"
	fi
}

# ha_smoke_pin_problems_18523 <dir> prints one problem per line for the
# HA smokes in <dir>: a missing file; a `grep -A<n>` window over
# "Redundancy group" in code (any spacing; it missed the peer row and
# aborted active-active); restore/fw0_is_primary not delegating to the
# shared, selftested deploy-lib.sh helpers; active-active not scoring the
# split through deploy_active_active_split_verdict.
ha_smoke_pin_problems_18523() {
	local dir="$1" f code fn
	for f in test-active-active.sh test-ha-crash.sh test-restart-connectivity.sh test-stress-failover.sh; do
		if [[ ! -r "$dir/$f" ]]; then
			echo "$f(missing)"
			continue
		fi
		code=$(grep -v '^[[:space:]]*#' "$dir/$f")
		if awk '/Redundancy group/ && /(-A[[:space:]]*[0-9]|--after-context)/ { hit = 1 } END { exit !hit }' <<<"$code"; then
			echo "$f(grep-A-window)"
		fi
	done
	for f in test-ha-crash.sh test-restart-connectivity.sh; do
		[[ -r "$dir/$f" ]] || continue
		if [[ $(grep -c '^restore_fw0_primary() {$' "$dir/$f") != 1 || $(grep -c '^fw0_is_primary() {$' "$dir/$f") != 1 ]]; then
			echo "$f(restore-defs-not-one)"
		fi
		fn=$(awk '/^restore_fw0_primary\(\) \{$/ { c = 1 } c { print } c && /^}$/ { exit }' "$dir/$f")
		# shellcheck disable=SC2016 # a literal harness line, not an expansion
		[[ "$fn" == *'deploy_restore_fw0_primary "$1"'* ]] || echo "$f(restore-not-shared)"
		fn=$(awk '/^fw0_is_primary\(\) \{$/ { c = 1 } c { print } c && /^}$/ { exit }' "$dir/$f")
		[[ "$fn" == *deploy_restore_fw0_owns_all* ]] || echo "$f(fw0_is_primary-not-shared)"
	done
	f=test-active-active.sh
	if [[ -r "$dir/$f" ]]; then
		code=$(grep -v '^[[:space:]]*#' "$dir/$f")
		# shellcheck disable=SC2016 # a literal harness line, not an expansion
		[[ "$code" == *'deploy_active_active_split_verdict "$fw0_status" "$fw1_status"'* ]] ||
			echo "$f(split-verdict-not-shared)"
	fi
}

# #18523: guard the HARNESS lines, not only the library. The real smokes
# must report no problem, and a fixture copy with a spaced `grep -A 2`, a
# single-quoted `grep -A2`, a local restore, and a deleted file must report
# each one (a matcher that finds nothing would otherwise pass a clean board).
test_ha_smoke_site_pins_18523() {
	local real fixture problems f missing=()
	real=$(ha_smoke_pin_problems_18523 "$SCRIPT_DIR")
	[[ -z "$real" ]] || missing+=("real smokes: $(tr '\n' ' ' <<<"$real")")
	fixture=$(mktemp -d)
	for f in test-active-active.sh test-ha-crash.sh test-restart-connectivity.sh test-stress-failover.sh; do
		cp "$SCRIPT_DIR/$f" "$fixture/$f"
	done
	# shellcheck disable=SC2016 # literal harness lines, not expansions
	printf '%s\n' 'r=$(grep -A 2 "Redundancy group: 1" <<<"$s" | grep node1 || true)' >>"$fixture/test-active-active.sh"
	# shellcheck disable=SC2016
	printf '%s\n' "r=\$(grep -A2 'Redundancy group: 1' <<<\"\$s\" || true)" >>"$fixture/test-restart-connectivity.sh"
	# shellcheck disable=SC2016 # a sed program, not an expansion
	sed -i 's/deploy_restore_fw0_primary "\$1"/local_restore "$1"/' "$fixture/test-ha-crash.sh"
	rm "$fixture/test-stress-failover.sh"
	problems=$(ha_smoke_pin_problems_18523 "$fixture")
	rm -rf "$fixture"
	for f in "test-active-active.sh(grep-A-window)" "test-restart-connectivity.sh(grep-A-window)" \
		"test-ha-crash.sh(restore-not-shared)" "test-stress-failover.sh(missing)"; do
		[[ "$problems" == *"$f"* ]] || missing+=("control not flagged: $f")
	done
	if ((${#missing[@]} == 0)); then
		ok "HA smoke pins: shared readers, restore and split verdict; controls flagged (#18523)"
	else
		bad "HA smoke pins (#18523): ${missing[*]}"
	fi
}

test_dual_active_committed_rows() {
	local allp='0=primary 1=primary 2=primary'
	local alls='0=secondary 1=secondary 2=secondary'
	local p0 p1 s0 s1 ok0 ok1
	p0=$(dual_active_status 0 "$allp")
	p1=$(dual_active_status 1 "$allp")
	s0=$(dual_active_status 0 "$alls" "$allp")
	s1=$(dual_active_status 1 "$alls" "$alls")
	ok0=$(dual_active_status 0 "$alls" "$allp")
	ok1=$(dual_active_status 1 "$allp" "$alls")
	for smoke in "$DUAL_ACTIVE_CHAINED_CRASH" "$DUAL_ACTIVE_HA_CRASH"; do
		local name
		name=$(basename "$smoke")
		dual_active_assert_row "$smoke" "$name row1 both-primary" 0 "$p0" 0 "$p1" FAIL "dual-active detected"
		dual_active_assert_row "$smoke" "$name row2 exactly-one" 0 "$s0" 0 "$ok1" PASS "no dual-active"
		dual_active_assert_row "$smoke" "$name row3 fw0-unreadable" 1 "" 0 "$ok1" FAIL "fw0 cluster status unreadable" 1
		dual_active_assert_row "$smoke" "$name row4 both-unreadable" 1 "" 1 "" FAIL "fw0 cluster status unreadable" 2
		dual_active_assert_row "$smoke" "$name row4 fw1 also read" 1 "" 1 "" FAIL "fw1 cluster status unreadable" 2
		dual_active_assert_row "$smoke" "$name row8 fw1-empty" 0 "$ok0" 0 "" FAIL "fw1 cluster status empty" 1
		dual_active_assert_row "$smoke" "$name row5 no-owner" 0 "$s0" 0 "$s1" FAIL "no primary detected"
		dual_active_assert_row "$smoke" "$name row16 whitespace-only" 0 "   " 0 "$ok1" FAIL "role unreadable"
		dual_active_assert_row "$smoke" "$name row17 duplicate-node-row" 0 "$(dual_active_status 0 '0=secondary 1=primary 1=primary 2=secondary')" 0 "$(dual_active_status 1 '0=primary 1=secondary 2=primary')" FAIL "RG1 role unreadable"
		dual_active_assert_row "$smoke" "$name row18 not-configured" 0 "Cluster not configured" 0 "$p1" FAIL "RG0 role unreadable"
		dual_active_assert_row "$smoke" "$name row19 missing-RG2" 0 "$(dual_active_status 0 '0=secondary 1=secondary')" 0 "$ok1" FAIL "RG2 role unreadable"
		dual_active_assert_row "$smoke" "$name row20 zero-RG-blocks" 0 "Status has no redundancy groups" 0 "$ok1" FAIL "RG0 role unreadable"
		dual_active_assert_row "$smoke" "$name row21 RG10" 0 "$(dual_active_status 0 '0=primary 1=primary 2=primary 10=primary')" 0 "$(dual_active_status 1 '0=secondary 1=secondary 2=secondary 10=secondary')" PASS "no dual-active"
		dual_active_assert_row "$smoke" "$name row24 fw0-rc1-nonempty" 1 "$ok0" 0 "$ok1" FAIL "fw0 cluster status unreadable" 1
		dual_active_assert_row "$smoke" "$name row25 fw1-rc1-nonempty" 0 "$ok0" 1 "$ok1" FAIL "fw1 cluster status unreadable" 1
	done
}

test_dual_active_retired_grep_counterfactual() {
	local fw0="Cluster not configured" fw1
	local old0 old1 rg
	fw1=$(dual_active_status 1 '0=primary 1=primary 2=primary')
	for rg in 0 1 2; do
		old0=$(printf '%s\n' "$fw0" | grep -A2 "Redundancy group: $rg" | grep node0 | grep -c primary || true)
		old1=$(printf '%s\n' "$fw1" | grep -A2 "Redundancy group: $rg" | grep node1 | grep -c primary || true)
		if [[ "$old0/$old1" != 0/1 ]]; then
			bad "dual-active retired-grep counterfactual: row18 fixture stopped producing vacuous 0/1 on RG$rg"
			return
		fi
	done
	dual_active_assert_row "$DUAL_ACTIVE_CHAINED_CRASH" "retired-grep counterfactual" 0 "$fw0" 0 "$fw1" FAIL "role unreadable"
}

test_dual_active_smoke_site_pins() {
	local chain ha chain_fn ha_fn missing=()
	chain=$(grep -v '^[[:space:]]*#' "$DUAL_ACTIVE_CHAINED_CRASH")
	ha=$(grep -v '^[[:space:]]*#' "$DUAL_ACTIVE_HA_CRASH")
	chain_fn=$(awk '/^check_no_dual_active\(\) \{$/ { capture=1 } capture { print } capture && /^}$/ { exit }' "$DUAL_ACTIVE_CHAINED_CRASH")
	ha_fn=$(awk '/^check_no_dual_active\(\) \{$/ { capture=1 } capture { print } capture && /^}$/ { exit }' "$DUAL_ACTIVE_HA_CRASH")
	for code in "$chain" "$ha"; do
		[[ "$code" == *'source "${SCRIPT_DIR}/deploy-lib.sh"'* ]] || missing+=("deploy-lib source")
		[[ "$code" == *'deploy_node_rg_role node0 "$rg"'* ]] || missing+=("node0 scoped reader")
		[[ "$code" == *'deploy_node_rg_role node1 "$rg"'* ]] || missing+=("node1 scoped reader")
	done
	[[ "$chain_fn" == "$ha_fn" ]] || missing+=("smoke check copies differ")
	[[ "$chain_fn" == *'return 0'* ]] || missing+=("explicit return 0")
	if grep -Eq '^[[:space:]]*return([[:space:]]+1)?[[:space:]]*$' <<<"$chain_fn"; then
		missing+=("bare/nonzero return")
	fi
	if (( ${#missing[@]} == 0 )); then
		ok "dual-active smoke pins: both smokes source the shared scoped reader and use byte-identical fail-closed checks"
	else
		bad "dual-active smoke pins: ${missing[*]}"
	fi
}
test_dual_active_scoped_reader
test_rg_role_reader_skips_local_sublines_18523
test_rg_local_forwarding_reader_18523
test_active_active_split_verdict_18523
test_restore_fw0_verdict_18523
test_restore_readiness_wait_18559
test_restore_healthy_boundaries_18523
test_ha_smoke_site_pins_18523
test_dual_active_committed_rows
test_dual_active_retired_grep_counterfactual
test_dual_active_smoke_site_pins
if [[ "${DEPLOY_LIB_SELFTEST_DUAL_ACTIVE_ONLY:-0}" == 1 ]]; then
	echo "----------------------------------------"
	echo "deploy-lib selftest (dual-active cells): $PASS passed, $FAIL failed"
	[[ $FAIL -eq 0 ]]
	exit $?
fi
# ── #16308 prebuilt-deb selection: version, never mtime ──────────────
# The defect: `make cluster-deploy` rebuilt a stock deb (its .PHONY deb
# prereq), which then won `ls -t` selection in cluster-setup.sh and died
# in apt as a downgrade over the operator's prebuilt 99.0.x. These cells
# pin (a) the version-ordered selector, (b) the explicit-pin contract,
# and (c) the Makefile prepare-deb wiring (reuse vs rebuild), driven
# hermetically with a stubbed `dpkg-buildpackage` on PATH.
DEB_FIXTURE_DIR=""
setup_deb_fixture() {
	DEB_FIXTURE_DIR=$(mktemp -d)
}
teardown_deb_fixture() {
	[[ -n "$DEB_FIXTURE_DIR" ]] && rm -rf "$DEB_FIXTURE_DIR"
	DEB_FIXTURE_DIR=""
}
# mkdeb <name> <age-seconds-ago>
mkdeb() {
	local f="$DEB_FIXTURE_DIR/$1"
	: > "$f"
	touch -d "@$(( $(date +%s) - $2 ))" "$f"
}

test_deb_version_parses_filename() {
	local v
	v=$(deploy_deb_filename_version "/x/dist-deb/xpf_99.0.16308+601c5462a991_amd64.deb") || { bad "deb version: 99 filename did not parse"; return; }
	[[ "$v" == "99.0.16308+601c5462a991" ]] && ok "deb version: parses xpf_<ver>_<arch>.deb" || bad "deb version: got '$v'"
	if deploy_deb_filename_version "/x/xpf-appliance_1.2.3_amd64.deb" >/dev/null 2>&1; then
		bad "deb version: appliance meta must not parse as runtime deb"
	else
		ok "deb version: appliance meta rejected"
	fi
}

test_deb_newest_picks_highest_version_not_newest_mtime() {
	setup_deb_fixture
	# Stock deb is NEWEST on disk (the just-rebuilt shape); 99.0.x is older.
	mkdeb "xpf_99.0.16308+601c5462a991_amd64.deb" 3600
	mkdeb "xpf_0.0.23371+g30638bcad36b_amd64.deb" 0
	local got
	got=$(deploy_deb_newest "$DEB_FIXTURE_DIR") || { bad "deb newest: no selection"; teardown_deb_fixture; return; }
	[[ "$got" == *"xpf_99.0.16308"* ]] && ok "deb newest: highest version wins over newest mtime (#16308)" || bad "deb newest: picked $got (mtime regression)"
	teardown_deb_fixture
}

test_deb_newest_stock_only_and_empty() {
	setup_deb_fixture
	if deploy_deb_newest "$DEB_FIXTURE_DIR" >/dev/null 2>&1; then
		bad "deb newest: empty dir must fail"
	else
		ok "deb newest: empty dir fails closed"
	fi
	mkdeb "xpf_0.0.23371+g30638bcad36b_amd64.deb" 0
	local got
	got=$(deploy_deb_newest "$DEB_FIXTURE_DIR") || { bad "deb newest: stock-only no selection"; teardown_deb_fixture; return; }
	[[ "$got" == *"xpf_0.0.23371"* ]] && ok "deb newest: stock-only selects the stock deb" || bad "deb newest: stock-only picked $got"
	teardown_deb_fixture
}

test_deb_select_pin_wins_and_bad_pin_dies() {
	setup_deb_fixture
	mkdeb "xpf_99.0.16308+601c5462a991_amd64.deb" 3600
	mkdeb "xpf_0.0.23371+g30638bcad36b_amd64.deb" 0
	local got
	got=$(XPF_DEPLOY_DEB_PATH="xpf_0.0.23371+g30638bcad36b_amd64.deb" deploy_select_deb "$DEB_FIXTURE_DIR") || { bad "deb select: pin failed"; teardown_deb_fixture; return; }
	[[ "$got" == *"xpf_0.0.23371"* ]] && ok "deb select: explicit pin wins over higher version" || bad "deb select: pin picked $got"
	if ( XPF_DEPLOY_DEB_PATH="xpf_1.2.3_amd64.deb" deploy_select_deb "$DEB_FIXTURE_DIR" ) >/dev/null 2>&1; then
		bad "deb select: missing pin must die"
	else
		ok "deb select: missing pin dies (fail-closed)"
	fi
	teardown_deb_fixture
}

# Makefile wiring: drive `make prepare-deb` / `make -n cluster-deploy`
# against the REAL Makefile with DEB_OUT redirected to a fixture dir.
# The decision cells are decided by make's parse-time state (what exists
# in DEB_OUT, whether DEB_VERSION was explicit) and are asserted from
# `make -n` dry-run output, so no dpkg-buildpackage ever runs and the
# cells stay hermetic and fast.
MAKE_FIXTURE_OUT=""
setup_make_fixture() {
	MAKE_FIXTURE_OUT=$(mktemp -d)
}
teardown_make_fixture() {
	[[ -n "$MAKE_FIXTURE_OUT" ]] && rm -rf "$MAKE_FIXTURE_OUT"
	MAKE_FIXTURE_OUT=""
}
_make_n() { # extra make args...
	(cd "$SCRIPT_DIR/../.." && make --no-print-directory -n "$@" DEB_OUT="$MAKE_FIXTURE_OUT" 2>&1)
}
# #19427: build a minimal real .deb in MAKE_FIXTURE_OUT carrying
# X-Xpf-Helper-Source-Stamp (default: this checkout's dp-source-stamp.sh).
# Falls back to an empty file only if dpkg-deb is absent.
_make_fixture_deb() { # <out_path> <version> [helper_stamp|-none-]
	local out="$1" ver="$2" stamp="${3:-}"
	if [[ -z "$stamp" ]]; then
		stamp=$(sh "$SCRIPT_DIR/../../userspace-dp/build_support/dp-source-stamp.sh")
	elif [[ "$stamp" == "-none-" ]]; then
		stamp=""
	fi
	if ! command -v dpkg-deb >/dev/null 2>&1; then
		: > "$out"
		return 0
	fi
	local stage
	stage=$(mktemp -d)
	mkdir -p "$stage/DEBIAN" "$stage/usr/local/share/xpf/staged"
	chmod 0755 "$stage" "$stage/DEBIAN"
	printf 'xpfd\n' >"$stage/usr/local/share/xpf/staged/xpfd"
	printf 'cli\n' >"$stage/usr/local/share/xpf/staged/cli"
	printf 'helper\n' >"$stage/usr/local/share/xpf/staged/xpf-userspace-dp"
	{
		printf 'Package: xpf\n'
		printf 'Version: %s\n' "$ver"
		printf 'Architecture: amd64\n'
		printf 'Maintainer: test <test@example.com>\n'
		[[ -n "$stamp" ]] && printf 'X-Xpf-Helper-Source-Stamp: %s\n' "$stamp"
		printf 'Description: selftest fixture\n'
	} >"$stage/DEBIAN/control"
	dpkg-deb --root-owner-group --build "$stage" "$out" >/dev/null 2>&1
	rm -rf "$stage"
}

test_prepare_deb_reuses_prebuilt_99() {
	setup_make_fixture
	_make_fixture_deb "$MAKE_FIXTURE_OUT/xpf_99.0.16308+601c5462a991_amd64.deb" "99.0.16308+601c5462a991"
	local out rc
	out=$(_make_n prepare-deb); rc=$?
	if [[ $rc -eq 0 && "$out" == *'Reusing prebuilt deb'*99.0.16308* && "$out" != *"dpkg-buildpackage"* ]]; then
		ok "prepare-deb: prebuilt 99.0.x reused, no stock rebuild (#16308)"
	else
		bad "prepare-deb reuse: rc=$rc out=$out"
	fi
	# And the full deploy path must carry the reuse decision through.
	out=$(_make_n cluster-deploy); rc=$?
	if [[ $rc -eq 0 && "$out" == *'Reusing prebuilt deb'* && "$out" == *"cluster-setup.sh deploy"* && "$out" != *"dpkg-buildpackage"* ]]; then
		ok "cluster-deploy: prebuilt 99.0.x reused end-to-end (no stock rebuild)"
	else
		bad "cluster-deploy reuse: rc=$rc out=$out"
	fi
	teardown_make_fixture
}

test_prepare_deb_fresh_tree_builds_stock() {
	setup_make_fixture
	local out rc
	out=$(_make_n prepare-deb); rc=$?
	if [[ $rc -eq 0 && "$out" == *"dpkg-buildpackage"* ]]; then
		ok "prepare-deb: fresh tree builds stock deb"
	else
		bad "prepare-deb fresh: rc=$rc out=$out"
	fi
	out=$(_make_n cluster-deploy); rc=$?
	if [[ $rc -eq 0 && "$out" == *"dpkg-buildpackage"* && "$out" == *"cluster-setup.sh deploy"* ]]; then
		ok "cluster-deploy: fresh tree builds then deploys"
	else
		bad "cluster-deploy fresh: rc=$rc out=$out"
	fi
	teardown_make_fixture
}

test_prepare_deb_older_only_rebuilds() {
	setup_make_fixture
	: > "$MAKE_FIXTURE_OUT/xpf_0.0.1+gabc_amd64.deb"
	local out rc
	# Pin the stock version's commit count. Stock is 0.0.<count>+g<sha>, and
	# the cell's premise is that the prebuilt 0.0.1 is OLDER than stock. In a
	# checkout without .git (the #19035 test-runner sync) the count is 0, so
	# stock is 0.0.0, the prebuilt is newer, and the cell failed on a false
	# premise rather than on the reuse rule.
	out=$(_make_n prepare-deb DEB_GIT_COUNT=19000); rc=$?
	if [[ $rc -eq 0 && "$out" == *"deploy_select_deb_for_checkout: rule=rebuild"* && "$out" == *"dpkg-buildpackage"* ]] &&
		! grep -q '^==> Reusing prebuilt deb:' <<<"$out"; then
		ok "prepare-deb: older-only prebuilt rebuilds stock (not reused)"
	else
		bad "prepare-deb older-only: rc=$rc out=$out"
	fi
	teardown_make_fixture
}

test_prepare_deb_explicit_version_builds() {
	setup_make_fixture
	: > "$MAKE_FIXTURE_OUT/xpf_99.0.16308+601c5462a991_amd64.deb"
	local out rc
	out=$(_make_n prepare-deb DEB_VERSION=99.0.5+selftest); rc=$?
	if [[ $rc -eq 0 && "$out" == *"dpkg-buildpackage"* && "$out" != *"Reusing prebuilt deb"* ]]; then
		ok "prepare-deb: explicit DEB_VERSION builds (no reuse shortcut)"
	else
		bad "prepare-deb explicit: rc=$rc out=$out"
	fi
	out=$(_make_n cluster-deploy DEB_VERSION=99.0.5+selftest); rc=$?
	if [[ $rc -eq 0 && "$out" == *'XPF_DEPLOY_DEB_VERSION="99.0.5+selftest"'* ]]; then
		ok "cluster-deploy: explicit DEB_VERSION threaded to script selection"
	else
		bad "cluster-deploy explicit threading: rc=$rc out=$out"
	fi
	teardown_make_fixture
}

# #19017: `make deb` under the with-cluster testguard PATH must refuse before
# dpkg-buildpackage; clean PATH stays silent, and a real dpkg beside the
# marker must not be mistaken for the shim.
test_make_deb_host_shim_guard_19017() {
	local shim="$SCRIPT_DIR/../support/host-bin-shims" make_bin tmp out rc
	tmp=$(mktemp -d)
	make_bin=$(command -v make)
	mkdir -p "$tmp/stub-bin"
	cat >"$tmp/stub-bin/dpkg-buildpackage" <<'EOF'
#!/bin/sh
: >"$DPKG_BUILDPACKAGE_MARKER"
exit 77
EOF
	chmod +x "$tmp/stub-bin/dpkg-buildpackage"

	out=$(cd "$SCRIPT_DIR/../.." && \
		PATH="$shim:$tmp/stub-bin:/usr/bin:/bin" \
		DPKG_BUILDPACKAGE_MARKER="$tmp/dpkg-buildpackage-called" \
		"$make_bin" --no-print-directory deb DEB_OUT="$tmp/deb-out" 2>&1)
	rc=$?
	if [[ $rc -ne 0 && "$out" == *"build outside the lock cell"* &&
		"$out" == *"#19017"* && ! -e "$tmp/dpkg-buildpackage-called" ]]; then
		ok "make deb: shimmed PATH refuses with #19017 before dpkg-buildpackage"
	else
		bad "make deb shim refusal: rc=$rc out='$out' called=$(test -e "$tmp/dpkg-buildpackage-called" && echo yes || echo no)"
	fi
	mkdir -p "$tmp/marked-real-dpkg-bin"
	cp /usr/bin/dpkg "$tmp/marked-real-dpkg-bin/dpkg"
	: >"$tmp/marked-real-dpkg-bin/refuse-host-tool"
	out=$(cd "$SCRIPT_DIR/../.." && \
		PATH="$tmp/marked-real-dpkg-bin:/usr/bin:/bin" \
		"$make_bin" --no-print-directory deb-cell-guard 2>&1)
	rc=$?
	if [[ $rc -eq 0 && "$out" != *"build outside the lock cell"* ]]; then
		ok "make deb guard: real dpkg beside marker is not mistaken for the shim"
	else
		bad "make deb guard real dpkg+marker: rc=$rc out='$out'"
	fi

	out=$(cd "$SCRIPT_DIR/../.." && \
		PATH="$tmp/stub-bin:/usr/bin:/bin" \
		DPKG_BUILDPACKAGE_MARKER="$tmp/dpkg-buildpackage-called-clean" \
		"$make_bin" --no-print-directory deb DEB_OUT="$tmp/deb-out" 2>&1)
	rc=$?
	if [[ $rc -ne 0 && "$out" != *"build outside the lock cell"* &&
		-e "$tmp/dpkg-buildpackage-called-clean" ]]; then
		ok "make deb: clean PATH reaches dpkg-buildpackage without shim refusal"
	else
		bad "make deb clean PATH guard: rc=$rc out='$out' called=$(test -e "$tmp/dpkg-buildpackage-called-clean" && echo yes || echo no)"
	fi

	out=$(cd "$SCRIPT_DIR/../.." && \
		PATH="$shim:$tmp/stub-bin:/usr/bin:/bin" \
		DPKG_BUILDPACKAGE_MARKER="$tmp/prepare-dpkg-buildpackage-called" \
		"$make_bin" --no-print-directory prepare-deb DEB_OUT="$tmp/deb-out" 2>&1)
	rc=$?
	if [[ $rc -ne 0 && "$out" == *"build outside the lock cell"* &&
		"$out" == *"#19017"* && ! -e "$tmp/prepare-dpkg-buildpackage-called" ]]; then
		ok "prepare-deb: rebuild path inherits #19017 shim refusal"
	else
		bad "prepare-deb shim refusal: rc=$rc out='$out' called=$(test -e "$tmp/prepare-dpkg-buildpackage-called" && echo yes || echo no)"
	fi
	rm -rf "$tmp"
}

test_prepare_deb_fast_never_builds_deb() {
	setup_make_fixture
	local out rc
	out=$(_make_n cluster-deploy XPF_DEPLOY_FAST=1); rc=$?
	if [[ $rc -eq 0 && "$out" != *"dpkg-buildpackage"* && "$out" != *"prepare-deb"* && "$out" == *"cluster-setup.sh deploy"* ]]; then
		ok "cluster-deploy FAST: raw path, no deb build"
	else
		bad "cluster-deploy FAST: rc=$rc out=$out"
	fi
	teardown_make_fixture
}

test_cluster_setup_selects_by_version_wiring() {
	local setup="$SCRIPT_DIR/cluster-setup.sh" rolling="$SCRIPT_DIR/test-rolling-upgrade.sh" missing=()
	grep -q 'deploy_select_deb "$PROJECT_ROOT/dist-deb"' "$setup" || missing+=("cluster-setup deploy/attest selection")
	grep -q 'deploy_select_deb "$PROJECT_ROOT/dist-deb"' "$rolling" || missing+=("rolling-upgrade selection")
	grep -q 'XPF_DEPLOY_DEB_PATH' "$rolling" || missing+=("rolling-upgrade names its pin (fail-closed VOID)")
	if ! awk '/^test-rolling-upgrade:/,/^$/' "$SCRIPT_DIR/../../Makefile" | grep -q 'XPF_DEPLOY_DEB_PATH="$(CURDIR)/dist-deb/xpf_$(DEB_VERSION)_amd64.deb"'; then
		missing+=("Makefile test-rolling-upgrade does not pin the built candidate")
	fi
	if grep -Eq 'ls -t .*dist-deb/xpf_' "$setup" "$rolling"; then
		missing+=("retired ls -t dist-deb selection still present")
	fi
	if grep -Eq '^cluster-deploy:.*\bdeb\b' "$SCRIPT_DIR/../../Makefile" || grep -q 'CLUSTER_DEPLOY_PREREQS = deb' "$SCRIPT_DIR/../../Makefile"; then
		missing+=("Makefile still rebuilds via .PHONY deb prereq")
	fi
	grep -q 'prepare-deb' "$SCRIPT_DIR/../../Makefile" || missing+=("Makefile prepare-deb")
	if (( ${#missing[@]} == 0 )); then
		ok "wiring: cluster-setup selects by version; rolling pins its built candidate; Makefile uses prepare-deb (#16308)"
	else
		bad "wiring #16308: ${missing[*]}"
	fi
}

test_deb_select_version_wins_and_missing_dies() {
	setup_deb_fixture
	mkdeb "xpf_99.0.16308+601c5462a991_amd64.deb" 3600
	mkdeb "xpf_0.0.23371+g30638bcad36b_amd64.deb" 0
	local got
	got=$(XPF_DEPLOY_DEB_VERSION="0.0.23371+g30638bcad36b" deploy_select_deb "$DEB_FIXTURE_DIR") || { bad "deb select: version pin failed"; teardown_deb_fixture; return; }
	[[ "$got" == *"xpf_0.0.23371"* ]] && ok "deb select: explicit version wins over higher version" || bad "deb select: version pin picked $got"
	if ( XPF_DEPLOY_DEB_VERSION="1.2.3+missing" deploy_select_deb "$DEB_FIXTURE_DIR" ) >/dev/null 2>&1; then
		bad "deb select: missing explicit version must die"
	else
		ok "deb select: missing explicit version dies (fail-closed)"
	fi
	teardown_deb_fixture
}

# Fold (#16324 Opus): test-rolling-upgrade builds its candidate via the
# `deb` prerequisite, so its selection MUST be scoped to that candidate —
# highest-version fallback would attest a foreign prebuilt (e.g. a 99.0.x
# dropped in dist-deb/ by another tree) instead of the bits this gate
# just built. The Makefile pins XPF_DEPLOY_DEB_PATH per invocation.
test_rolling_upgrade_candidate_is_pinned_to_built_deb() {
	setup_make_fixture
	setup_deb_fixture
	# Foreign high-version deb present in the fixture DEB_OUT; the gate's
	# own candidate (stock version from the Makefile) must still be pinned.
	_make_fixture_deb "$MAKE_FIXTURE_OUT/xpf_99.0.16308+601c5462a991_amd64.deb" "99.0.16308+601c5462a991"
	local out rc pin
	out=$(_make_n test-rolling-upgrade); rc=$?
	pin=$(printf '%s\n' "$out" | grep -o 'XPF_DEPLOY_DEB_PATH="[^"]*"' | head -1 || true)
	if [[ $rc -eq 0 && "$out" == *"dpkg-buildpackage"* && -n "$pin" && "$pin" != *99.0.16308* && "$pin" == 'XPF_DEPLOY_DEB_PATH="/'*'/dist-deb/xpf_'* ]]; then
		ok "rolling-upgrade: Makefile pins candidate to the just-built deb, not the foreign 99.0.x"
	else
		bad "rolling-upgrade pin: rc=$rc pin='$pin' out=$(printf '%s' "$out" | tail -3)"
	fi
	# Fold 2 (3): a relative DEB_OUT must not change or double-prefix the
	# pin — the exported path is always the canonical absolute dist-deb/.
	local out_rel pin_rel
	out_rel=$(_make_n test-rolling-upgrade DEB_OUT=dist-deb); rc=$?
	pin_rel=$(printf '%s\n' "$out_rel" | grep -o 'XPF_DEPLOY_DEB_PATH="[^"]*"' | head -1 || true)
	if [[ "$pin_rel" == "$pin" && "$pin_rel" != *"dist-deb/dist-deb"* && "$pin_rel" != *'XPF_DEPLOY_DEB_PATH="dist-deb'* ]]; then
		ok "rolling-upgrade: relative DEB_OUT still exports the canonical absolute pin (no double-prefix)"
	else
		bad "rolling-upgrade relative DEB_OUT: pin='$pin' pin_rel='$pin_rel'"
	fi
	# Selector level: with that pin set, deploy_select_deb returns the
	# pinned stock deb even though a higher foreign deb sits beside it;
	# without the pin it would (wrongly, for this gate) pick the foreign one.
	local pinned_deb="xpf_0.0.23372+g9dff3bbd6ca8_amd64.deb"
	: > "$MAKE_FIXTURE_OUT/$pinned_deb"
	local got
	got=$(XPF_DEPLOY_DEB_PATH="$MAKE_FIXTURE_OUT/$pinned_deb" deploy_select_deb "$MAKE_FIXTURE_OUT") || { bad "rolling-upgrade: pinned select failed"; teardown_make_fixture; teardown_deb_fixture; return; }
	if [[ "$got" == *"$pinned_deb" ]]; then
		ok "rolling-upgrade: pinned selection returns the built candidate over the foreign 99.0.x"
	else
		bad "rolling-upgrade: pinned selection picked $got"
	fi
	# Fold 2 (1): PATH pin must WIN when a version pin is also set — an
	# ambient XPF_DEPLOY_DEB_VERSION must not override the per-invocation
	# candidate. (Pre-fix precedence picked the version pin's deb.)
	got=$(XPF_DEPLOY_DEB_PATH="$MAKE_FIXTURE_OUT/$pinned_deb" XPF_DEPLOY_DEB_VERSION="99.0.16308+601c5462a991" deploy_select_deb "$MAKE_FIXTURE_OUT") || { bad "rolling-upgrade: PATH+VERSION select failed"; teardown_make_fixture; teardown_deb_fixture; return; }
	if [[ "$got" == *"$pinned_deb" ]]; then
		ok "deb select: PATH pin wins over VERSION pin when both are set"
	else
		bad "deb select: PATH+VERSION picked $got (version pin overrode the candidate pin)"
	fi
	got=$(deploy_select_deb "$MAKE_FIXTURE_OUT") || got=""
	if [[ "$got" == *99.0.16308* ]]; then
		ok "rolling-upgrade: unpinned fallback would pick the foreign deb (pins are load-bearing)"
	else
		bad "rolling-upgrade: unpinned fallback picked '$got' — interaction cell is vacuous"
	fi
	# Missing pinned candidate dies rather than falling back (fail-closed).
	if ( XPF_DEPLOY_DEB_PATH="$MAKE_FIXTURE_OUT/xpf_0.0.99999+gmissing_amd64.deb" deploy_select_deb "$MAKE_FIXTURE_OUT" ) >/dev/null 2>&1; then
		bad "rolling-upgrade: missing pinned candidate must die, not fall back"
	else
		ok "rolling-upgrade: missing pinned candidate dies (no fallback to foreign deb)"
	fi
	teardown_make_fixture
	teardown_deb_fixture
}

# Fold 2 (2): the rolling script itself refuses to run unpinned — even
# with a usable package in dist-deb/ it must VOID before selecting.
# (Static pin: the script cannot be executed hermetically — it enters a
# destructive cluster cell on source — so the gate is asserted on the
# script text plus the selector behaviour above.)
test_rolling_upgrade_requires_pin_env() {
	local rolling="$SCRIPT_DIR/test-rolling-upgrade.sh" missing=()
	local gate_line select_line
	gate_line=$(grep -n 'XPF_DEPLOY_DEB_PATH unset' "$rolling" | head -1 | cut -d: -f1)
	select_line=$(grep -n 'deploy_select_deb' "$rolling" | head -1 | cut -d: -f1)
	[[ -n "$gate_line" ]] || missing+=("no unset-pin VOID gate")
	[[ -n "$select_line" ]] || missing+=("no deploy_select_deb call")
	if [[ -n "$gate_line" && -n "$select_line" ]] && (( gate_line >= select_line )); then
		missing+=("unset-pin gate does not precede selection")
	fi
	grep -q 'if \[\[ -z "${XPF_DEPLOY_DEB_PATH:-}" \]\]; then' "$rolling" || missing+=("gate is not an unset/empty check on XPF_DEPLOY_DEB_PATH")
	if (( ${#missing[@]} == 0 )); then
		ok "rolling-upgrade: unset pin VOIDs before any selection (fail-closed)"
	else
		bad "rolling-upgrade pin gate: ${missing[*]}"
	fi
}
# ── #17305 (R4-Q58-03): single build-identity deb selector + manifest HEAD check ──
# Acceptance cell (i): same-count other-sha stock-shaped deb with stock absent -> rebuild.
test_select_deb_17305_same_count_other_sha_rebuilds() {
	setup_make_fixture
	local stock="0.0.23485+g0ce804221fda"
	: > "$MAKE_FIXTURE_OUT/xpf_0.0.23485+gffffffffffff_amd64.deb"
	local got err rc=0 out
	err=$(mktemp)
	got=$(deploy_select_deb_for_checkout "$MAKE_FIXTURE_OUT" "$stock" 2>"$err") || rc=$?
	if [[ $rc -eq 1 && -z "$got" && "$(<"$err")" == *"rule=rebuild"* ]]; then
		ok "#17305(i): same-count other-sha stock deb triggers rebuild in deploy_select_deb_for_checkout"
	else
		bad "#17305(i): selector rc=$rc got='$got' err='$(<"$err")'"
	fi
	out=$(_make_n prepare-deb DEB_GIT_COUNT=23485 DEB_GIT_SHA=0ce804221fda DEB_GIT_DIRTY=); rc=$?
	if [[ $rc -eq 0 && "$out" == *"deploy_select_deb_for_checkout: rule=rebuild"* && "$out" == *"dpkg-buildpackage"* ]] &&
		! grep -q '^==> Reusing prebuilt deb:' <<<"$out"; then
		ok "#17305(i): prepare-deb rebuilds when only same-count other-sha stock deb exists"
	else
		bad "#17305(i): prepare-deb rc=$rc out='$out'"
	fi
	# Control: once the exact stock deb exists, rule=reuse-exact selects it.
	: > "$MAKE_FIXTURE_OUT/xpf_${stock}_amd64.deb"
	rc=0
	got=$(deploy_select_deb_for_checkout "$MAKE_FIXTURE_OUT" "$stock" 2>"$err") || rc=$?
	if [[ $rc -eq 0 && "$got" == "$MAKE_FIXTURE_OUT/xpf_${stock}_amd64.deb" && "$(<"$err")" == *"rule=reuse-exact"* ]]; then
		ok "#17305(i): exact stock deb wins via rule=reuse-exact over same-count higher-sha deb"
	else
		bad "#17305(i): exact match control rc=$rc got='$got' err='$(<"$err")'"
	fi
	rm -f "$err"
	teardown_make_fixture
}

# Acceptance cell (ii): {0.0.9990+g..., 0.0.(N+50)+g...} -> pick announced by
# prepare-deb equals deployed pick, and Makefile has zero $(sort $(XPF_DEB_CANDIDATES)).
test_select_deb_17305_prepare_and_deploy_agree() {
	setup_make_fixture
	local n=23485 n50=23535 sha="0ce804221fda"
	local stock="0.0.${n}+g${sha}"
	: > "$MAKE_FIXTURE_OUT/xpf_0.0.9990+gaaaaaaaaaaaa_amd64.deb"
	: > "$MAKE_FIXTURE_OUT/xpf_0.0.${n50}+gbbbbbbbbbbbb_amd64.deb"
	local out rc=0 got sort_count
	out=$(_make_n prepare-deb DEB_GIT_COUNT="$n" DEB_GIT_SHA="$sha" DEB_GIT_DIRTY=); rc=$?
	if [[ $rc -eq 0 && "$out" == *"deploy_select_deb_for_checkout: rule=rebuild"* && "$out" == *"dpkg-buildpackage"* ]] &&
		! grep -q '^==> Reusing prebuilt deb:' <<<"$out"; then
		ok "#17305(ii): prepare-deb on {0.0.9990, 0.0.N+50} announces rebuild (does not reuse stale 0.0.N+50)"
	else
		bad "#17305(ii): prepare-deb before rebuild rc=$rc out='$out'"
	fi
	# Before the rebuild produces stock, deploy_select_deb also refuses stale stock debs.
	rc=0
	got=$(XPF_STOCK_DEB_VERSION="$stock" deploy_select_deb "$MAKE_FIXTURE_OUT" 2>/dev/null) || rc=$?
	if [[ $rc -eq 1 && -z "$got" ]]; then
		ok "#17305(ii): deploy_select_deb refuses stale {0.0.9990, 0.0.N+50} before stock exists"
	else
		bad "#17305(ii): deploy_select_deb before rebuild rc=$rc got='$got'"
	fi
	# Once rebuild lands the stock deb, prepare-deb and deploy_select_deb pick the EXACT same file.
	_make_fixture_deb "$MAKE_FIXTURE_OUT/xpf_${stock}_amd64.deb" "$stock"
	out=$(_make_n prepare-deb DEB_GIT_COUNT="$n" DEB_GIT_SHA="$sha" DEB_GIT_DIRTY=); rc=$?
	got=$(XPF_STOCK_DEB_VERSION="$stock" deploy_select_deb "$MAKE_FIXTURE_OUT" 2>/dev/null) || got=""
	local announced
	announced=$(printf '%s\n' "$out" | sed -nE 's/^==> Reusing prebuilt deb: ([^ ]+) .*/\1/p' | head -1)
	if [[ $rc -eq 0 && -n "$announced" && "$announced" == "$got" && "$got" == "$MAKE_FIXTURE_OUT/xpf_${stock}_amd64.deb" ]]; then
		ok "#17305(ii): prepare-deb pick equals deployed pick ($got), never stale 0.0.N+50"
	else
		bad "#17305(ii): prepare-deb announced='$announced' vs deploy_select_deb='$got' (rc=$rc out='$out')"
	fi
	sort_count=$(grep -c '$(sort $(XPF_DEB_CANDIDATES))' "$SCRIPT_DIR/../../Makefile" || true)
	if [[ "$sort_count" == "0" ]]; then
		ok "#17305(ii): Makefile has zero \$(sort \$(XPF_DEB_CANDIDATES)) references"
	else
		bad "#17305(ii): Makefile still has $sort_count \$(sort \$(XPF_DEB_CANDIDATES)) reference(s)"
	fi
	teardown_make_fixture
}

# Acceptance cell (iii): deploy_write_manifest refuses a stock-shaped deb with a
# non-HEAD +g<sha> when no pin is set, and allows it when XPF_DEPLOY_DEB_VERSION
# or XPF_DEPLOY_DEB_PATH is explicitly set.
test_manifest_17305_refuses_non_head_stock_deb_without_pin() {
	if ! command -v dpkg-deb >/dev/null 2>&1; then
		echo "  (skipped #17305(iii): dpkg-deb unavailable)"
		return
	fi
	local fixture root pkg deb manifest err rc=0 other_sha="deadbeef0000" head12
	fixture=$(mktemp -d)
	root="$fixture/root"
	pkg="$fixture/pkg"
	manifest="$fixture/manifest.json"
	err="$fixture/err"
	mkdir -p "$root" "$pkg/DEBIAN" "$pkg/usr/local/share/xpf/staged"
	chmod 0755 "$pkg/DEBIAN"
	git -C "$root" init -q
	git -C "$root" config user.email t@t
	git -C "$root" config user.name t
	printf 'tracked\n' >"$root/source"
	git -C "$root" add source && git -C "$root" commit -qm init
	head12=$(git -C "$root" rev-parse --short=12 HEAD)
	[[ "$head12" != "$other_sha" ]] || other_sha="cafebabe1111"
	local deb_ver="0.0.29580+g${other_sha}"
	deb="$fixture/xpf_${deb_ver}_amd64.deb"
	printf 'xpfd\n' >"$pkg/usr/local/share/xpf/staged/xpfd"
	printf 'cli\n' >"$pkg/usr/local/share/xpf/staged/cli"
	printf 'helper\n' >"$pkg/usr/local/share/xpf/staged/xpf-userspace-dp"
	cat >"$pkg/DEBIAN/control" <<CONTROL
Package: xpf
Version: ${deb_ver}
Architecture: amd64
Maintainer: test <test@example.com>
Description: non-HEAD stock deb fixture
CONTROL
	if ! dpkg-deb --build "$pkg" "$deb" >/dev/null 2>&1; then
		bad "#17305(iii): failed to build fixture deb"
		rm -rf "$fixture"
		return
	fi
	printf 'prior-manifest\n' >"$manifest"
	(
		unset XPF_DEPLOY_DEB_VERSION XPF_DEPLOY_DEB_PATH
		XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$root" "$deb" "" 0
	) >/dev/null 2>"$err" || rc=$?
	if (( rc != 0 )) && [[ "$(<"$err")" == *"+g${other_sha}"* && "$(<"$err")" == *"does not match HEAD"* && "$(<"$manifest")" == "prior-manifest" ]]; then
		ok "#17305(iii): deploy_write_manifest refuses non-HEAD stock deb without pin and leaves prior manifest intact"
	else
		bad "#17305(iii): unpinned non-HEAD stock deb rc=$rc err='$(<"$err")' manifest='$(<"$manifest")'"
	fi
	rc=0
	(
		unset XPF_DEPLOY_DEB_PATH
		XPF_DEPLOY_DEB_VERSION="$deb_ver" XPF_DEPLOY_MANIFEST="$manifest" \
			deploy_write_manifest "$root" "$deb" "" 0
	) >/dev/null 2>"$err" || rc=$?
	if (( rc == 0 )); then
		ok "#17305(iii): deploy_write_manifest allows non-HEAD stock deb when XPF_DEPLOY_DEB_VERSION is set"
	else
		bad "#17305(iii): pinned XPF_DEPLOY_DEB_VERSION rc=$rc err='$(<"$err")'"
	fi
	rm -f "$manifest"
	rc=0
	(
		unset XPF_DEPLOY_DEB_VERSION
		XPF_DEPLOY_DEB_PATH="$deb" XPF_DEPLOY_MANIFEST="$manifest" \
			deploy_write_manifest "$root" "$deb" "" 0
	) >/dev/null 2>"$err" || rc=$?
	if (( rc == 0 )); then
		ok "#17305(iii): deploy_write_manifest allows non-HEAD stock deb when XPF_DEPLOY_DEB_PATH is set"
	else
		bad "#17305(iii): pinned XPF_DEPLOY_DEB_PATH rc=$rc err='$(<"$err")'"
	fi
	rm -rf "$fixture"
}

# Acceptance cell (iv): operator bump 99.0.x deb is still reused (even beside a
# stale higher-count stock deb) by both prepare-deb and deploy_select_deb.
test_select_deb_17305_operator_bump_reused() {
	setup_make_fixture
	local stock="0.0.23485+g0ce804221fda"
	local op_deb="$MAKE_FIXTURE_OUT/xpf_99.0.16308+601c5462a991_amd64.deb"
	_make_fixture_deb "$op_deb" "99.0.16308+601c5462a991"
	: > "$MAKE_FIXTURE_OUT/xpf_0.0.99999+gffffffffffff_amd64.deb"
	local err got out rc=0
	err=$(mktemp)
	got=$(deploy_select_deb_for_checkout "$MAKE_FIXTURE_OUT" "$stock" 2>"$err") || rc=$?
	if [[ $rc -eq 0 && "$got" == "$op_deb" && "$(<"$err")" == *"rule=reuse-operator-bump"* ]]; then
		ok "#17305(iv): operator bump 99.0.x reused via rule=reuse-operator-bump"
	else
		bad "#17305(iv): selector rc=$rc got='$got' err='$(<"$err")'"
	fi
	out=$(_make_n prepare-deb DEB_GIT_COUNT=23485 DEB_GIT_SHA=0ce804221fda DEB_GIT_DIRTY=); rc=$?
	got=$(XPF_STOCK_DEB_VERSION="$stock" deploy_select_deb "$MAKE_FIXTURE_OUT" 2>/dev/null) || got=""
	if [[ $rc -eq 0 && "$out" == *'Reusing prebuilt deb'*99.0.16308* && "$out" != *"dpkg-buildpackage"* && "$got" == "$op_deb" ]]; then
		ok "#17305(iv): prepare-deb and deploy_select_deb both reuse 99.0.x operator bump"
	else
		bad "#17305(iv): prepare-deb/deploy_select_deb rc=$rc got='$got' out='$out'"
	fi
	rm -f "$err"
	teardown_make_fixture
}

# Round-1 review P2 (#17305): dirty-vs-clean mutual exclusion (a dirty checkout
# never reuses a clean same-SHA deb and vice versa) and fail-closed provenance
# error propagation in deploy_stock_deb_version / deploy_select_deb.
test_select_deb_17305_dirty_clean_and_provenance_fail_closed() {
	setup_make_fixture
	local clean_stock="0.0.23485+g0ce804221fda"
	local dirty_stock="0.0.23485+g0ce804221fda.dirty"
	local err got rc=0
	err=$(mktemp)

	# Dirty checkout with only a clean same-SHA deb present -> rebuild.
	: > "$MAKE_FIXTURE_OUT/xpf_${clean_stock}_amd64.deb"
	got=$(deploy_select_deb_for_checkout "$MAKE_FIXTURE_OUT" "$dirty_stock" 2>"$err") || rc=$?
	if [[ $rc -eq 1 && -z "$got" && "$(<"$err")" == *"rule=rebuild"* ]]; then
		ok "#17305(R1): dirty checkout refuses clean same-SHA deb (rule=rebuild)"
	else
		bad "#17305(R1): dirty vs clean rc=$rc got='$got' err='$(<"$err")'"
	fi

	# Clean checkout with only a dirty same-SHA deb present -> rebuild.
	rm -f "$MAKE_FIXTURE_OUT/xpf_${clean_stock}_amd64.deb"
	: > "$MAKE_FIXTURE_OUT/xpf_${dirty_stock}_amd64.deb"
	rc=0
	got=$(deploy_select_deb_for_checkout "$MAKE_FIXTURE_OUT" "$clean_stock" 2>"$err") || rc=$?
	if [[ $rc -eq 1 && -z "$got" && "$(<"$err")" == *"rule=rebuild"* ]]; then
		ok "#17305(R1): clean checkout refuses dirty same-SHA deb (rule=rebuild)"
	else
		bad "#17305(R1): clean vs dirty rc=$rc got='$got' err='$(<"$err")'"
	fi

	# Provenance probe error (untestable GOFLAGS=-overlay=...) fails closed in
	# both deploy_stock_deb_version and unpinned deploy_select_deb.
	: > "$MAKE_FIXTURE_OUT/xpf_99.0.16308+601c5462a991_amd64.deb"
	rc=0
	got=$(
		unset XPF_STOCK_DEB_VERSION XPF_DEPLOY_DEB_VERSION XPF_DEPLOY_DEB_PATH
		GOFLAGS="-overlay=/nonexistent-17305" deploy_stock_deb_version "$SCRIPT_DIR/../.." 2>"$err"
	) || rc=$?
	if (( rc != 0 )) && [[ -z "$got" && "$(<"$err")" == *"build_provenance.py failed"* ]]; then
		ok "#17305(R1): deploy_stock_deb_version fails closed on build_provenance.py error"
	else
		bad "#17305(R1): deploy_stock_deb_version provenance error rc=$rc got='$got' err='$(<"$err")'"
	fi

	rc=0
	got=$(
		unset XPF_STOCK_DEB_VERSION XPF_DEPLOY_DEB_VERSION XPF_DEPLOY_DEB_PATH
		PROJECT_ROOT="$SCRIPT_DIR/../.." GOFLAGS="-overlay=/nonexistent-17305" \
			deploy_select_deb "$MAKE_FIXTURE_OUT" 2>"$err"
	) || rc=$?
	if (( rc != 0 )) && [[ -z "$got" && "$(<"$err")" == *"build_provenance.py failed"* ]]; then
		ok "#17305(R1): deploy_select_deb propagates provenance error instead of guessing clean"
	else
		bad "#17305(R1): deploy_select_deb provenance error rc=$rc got='$got' err='$(<"$err")'"
	fi

	rm -f "$err"
	teardown_make_fixture
}

# ── Run ───────────────────────────────────────────────────────────────
test_deb_version_parses_filename
test_deb_newest_picks_highest_version_not_newest_mtime
test_deb_newest_stock_only_and_empty
test_deb_select_pin_wins_and_bad_pin_dies
test_deb_select_version_wins_and_missing_dies
test_prepare_deb_reuses_prebuilt_99
test_prepare_deb_fresh_tree_builds_stock
test_prepare_deb_explicit_version_builds
test_prepare_deb_older_only_rebuilds
test_select_deb_17305_same_count_other_sha_rebuilds
test_select_deb_17305_prepare_and_deploy_agree
test_manifest_17305_refuses_non_head_stock_deb_without_pin
test_select_deb_17305_operator_bump_reused
test_select_deb_17305_dirty_clean_and_provenance_fail_closed
test_make_deb_host_shim_guard_19017
test_rolling_upgrade_candidate_is_pinned_to_built_deb
test_rolling_upgrade_requires_pin_env
test_prepare_deb_fast_never_builds_deb
test_cluster_setup_selects_by_version_wiring
test_rolling_secondary_node0_primary
test_rolling_secondary_node0_secondary
test_rolling_secondary_multi_rg_scoped_to_rg0
test_rolling_secondary_hold_counts_as_secondary
test_rolling_secondary_peer_down_defaults
test_rolling_secondary_empty_defaults
test_rolling_rg_ids
# ── #18724: lab cluster key substitution ───────────────────────────────
# A conf carrying DEPLOY_CLUSTER_KEY_TOKEN is pushed only after the token is
# replaced by the key from the host-side secret; nothing prints the key.
_ck_conf() { # dir -> path of a two-line conf carrying the token
	printf 'chassis { cluster {\n        authentication-key "%s";\n} }\n' "$DEPLOY_CLUSTER_KEY_TOKEN" >"$1/in.conf"
	printf '%s' "$1/in.conf"
}

test_cluster_key_render_substitutes_the_token() {
	local d key src out log expect
	d=$(mktemp -d); key="AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB="
	printf '%s\n' "$key" >"$d/k.key"; chmod 0600 "$d/k.key"
	src=$(_ck_conf "$d"); out="$d/out.conf"
	# umask 022 so the 0600 check is the function's own doing, not the caller's.
	log=$(umask 022 && deploy_render_cluster_conf "$src" "$d/k.key" "$out" 2>&1)
	printf 'chassis { cluster {\n        authentication-key "%s";\n} }\n' "$key" >"$d/expect"
	# cmp, not $(<): a dropped or added final newline must be visible.
	if [[ -f "$out" ]] && cmp -s "$out" "$d/expect" && [[ "$(stat -c %a "$out")" == 600 &&
		"$log" != *"$key"* ]]; then
		ok "cluster key: the token is replaced by the key, the output is 0600, and the key is never printed"
	else
		bad "cluster key: rendering must replace the token with the key in a 0600 file without printing it"
	fi
	rm -rf "$d"
}

test_cluster_key_render_is_byte_exact() {
	local d fails=""
	d=$(mktemp -d)
	printf '%s\n' "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB=" >"$d/k.key"; chmod 0600 "$d/k.key"
	# No token: no final newline, two trailing newlines, an embedded NUL.
	printf 'set system host-name x' >"$d/a.conf"
	printf 'a\n\n' >"$d/b.conf"
	printf 'a\0b\n' >"$d/c.conf"
	for f in a b c; do
		deploy_render_cluster_conf "$d/$f.conf" "" "$d/$f.out" >/dev/null 2>&1 && cmp -s "$d/$f.conf" "$d/$f.out" ||
			fails+=" no-token-$f"
	done
	# Token, no final newline: only the token changes.
	printf 'authentication-key "%s";' "$DEPLOY_CLUSTER_KEY_TOKEN" >"$d/t.conf"
	printf 'authentication-key "%s";' "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB=" >"$d/t.expect"
	deploy_render_cluster_conf "$d/t.conf" "$d/k.key" "$d/t.out" >/dev/null 2>&1 && cmp -s "$d/t.out" "$d/t.expect" ||
		fails+=" token-no-final-newline"
	if [[ -z "$fails" ]]; then
		ok "cluster key: rendering is byte-exact (final newlines and NULs kept; only the token changes)"
	else
		bad "cluster key: rendering must preserve every byte but the token:$fails"
	fi
	rm -rf "$d"
}

test_cluster_key_render_without_token_is_unchanged() {
	local d out
	d=$(mktemp -d); out="$d/out.conf"
	printf 'chassis { cluster { authentication-key "hand-keyed-0123456789"; } }\n' >"$d/in.conf"
	if deploy_render_cluster_conf "$d/in.conf" "" "$out" >/dev/null 2>&1 && cmp -s "$d/in.conf" "$out" &&
		[[ ! -e "$d/k.key" ]]; then
		ok "cluster key: a conf without the token is copied byte for byte and needs no key file"
	else
		bad "cluster key: a conf without the token must be pushed unchanged"
	fi
	rm -rf "$d"
}

test_cluster_key_render_refuses_without_key_file() {
	local d src
	d=$(mktemp -d); src=$(_ck_conf "$d")
	if deploy_render_cluster_conf "$src" "" "$d/out.conf" >/dev/null 2>&1 || [[ -e "$d/out.conf" ]]; then
		bad "cluster key: a token-carrying conf with no CLUSTER_AUTH_KEY_FILE must be refused"
	else
		ok "cluster key: a token-carrying conf with no key file named is refused and nothing is written"
	fi
	rm -rf "$d"
}

test_cluster_key_missing_file_is_refused_on_deploy() {
	local d src
	d=$(mktemp -d); src=$(_ck_conf "$d")
	if (unset XPF_CLUSTER_KEY_GENERATE; deploy_render_cluster_conf "$src" "$d/keys/new.key" "$d/out.conf") >/dev/null 2>&1 ||
		[[ -e "$d/keys/new.key" || -e "$d/out.conf" ]]; then
		bad "cluster key: a deploy with the key file missing must be refused and must generate nothing"
	else
		ok "cluster key: a deploy with the key file missing is refused, and nothing is generated or written"
	fi
	rm -rf "$d"
}

test_cluster_key_symlink_is_refused() {
	local d src fails=""
	d=$(mktemp -d); src=$(_ck_conf "$d"); mkdir -m 0700 "$d/keys"
	printf '%s\n' "Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo=" >"$d/real.key"; chmod 0600 "$d/real.key"
	ln -s "$d/real.key" "$d/keys/live.key"
	ln -s "$d/nowhere.key" "$d/keys/dangling.key"
	deploy_render_cluster_conf "$src" "$d/keys/live.key" "$d/o1" >/dev/null 2>&1 && fails+=" live-symlink"
	deploy_ensure_cluster_key "$d/keys/dangling.key" generate >/dev/null 2>&1 && fails+=" dangling-symlink"
	[[ -e "$d/nowhere.key" ]] && fails+=" generated-through-symlink"
	if [[ -z "$fails" ]]; then
		ok "cluster key: a symlink at the key path is refused, live or dangling, even on the create generate path"
	else
		bad "cluster key: a symlinked key path must be refused:$fails"
	fi
	rm -rf "$d"
}

test_cluster_key_generation_refuses_an_unfixable_dir() {
	local d
	d=$(mktemp -d)
	# A directory the generator cannot set to 0700 (one owned by someone else,
	# or on a read-only mount) must stop generation before a key is written.
	# Only the directory chmod fails; the file chmod still works, so the cell
	# sees whether generation stopped at the directory or carried on.
	if (chmod() { [[ "$1" == 0700 ]] && return 1; command chmod "$@"; }
		deploy_ensure_cluster_key "$d/keys/new.key" generate) >/dev/null 2>&1 ||
		[[ -n "$(ls -A "$d/keys" 2>/dev/null)" ]]; then
		bad "cluster key: a key dir that cannot be set to 0700 must refuse generation and write no key"
	else
		ok "cluster key: a key dir that cannot be set to 0700 refuses generation and writes no key"
	fi
	rm -rf "$d"
}

test_cluster_key_create_mints_the_key() {
	local body
	body=$(awk '/^cmd_create\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$SCRIPT_DIR/cluster-setup.sh")
	# The mint must follow the create_vm loop (which dies on an existing VM).
	if grep -Fq 'deploy_ensure_cluster_key "$CLUSTER_AUTH_KEY_FILE" generate' <<<"$body" &&
		awk '/create_vm "\$idx"/{v=NR} /deploy_ensure_cluster_key/{k=NR} END{exit !(v && k > v)}' <<<"$body"; then
		ok "cluster key: only cluster-setup.sh create mints a key, after its VMs are newly created"
	else
		bad "cluster key: cmd_create must mint the key file after create_vm, with an explicit 'generate'"
	fi
}

test_cluster_key_generated_when_absent() {
	local d src key
	d=$(mktemp -d); src=$(_ck_conf "$d")
	if (umask 022 && deploy_ensure_cluster_key "$d/keys/new.key" generate &&
		deploy_render_cluster_conf "$src" "$d/keys/new.key" "$d/out.conf") >/dev/null 2>&1; then
		key="$(<"$d/keys/new.key")"
		if [[ "$(stat -c %a "$d/keys/new.key")" == 600 && "$(stat -c %a "$d/keys")" == 700 &&
			-z "$(deploy_cluster_key_problem "$key")" && ${#key} -ge 40 &&
			"$(<"$d/out.conf")" == *"authentication-key \"$key\";"* ]]; then
			ok "cluster key: create-path generate mints an absent key file (0700 dir, 0600 file, openssl base64) and deploy renders it"
		else
			bad "cluster key: a generated key must be 0600 in a 0700 dir, valid, and rendered in"
		fi
	else
		bad "cluster key: deploy_ensure_cluster_key generate must mint an absent key file"
	fi
	rm -rf "$d"
}

# #18756: an exported XPF_CLUSTER_KEY_GENERATE=1 (or any value) must NOT cause
# a deploy after key-cache wipe to silently mint and push a fresh key.
test_cluster_key_generate_env_refused_on_deploy() {
	local d src fails="" rc=0 deploy_body
	d=$(mktemp -d); mkdir "$d/tmp"; src=$(_ck_conf "$d")
	for val in 1 loss tcp; do
		rm -rf "$d/keys" "$d/out.conf" "$d/pushed" "$d/tmp"/*
		if (export XPF_CLUSTER_KEY_GENERATE="$val"; deploy_render_cluster_conf "$src" "$d/keys/loss.key" "$d/out.conf") >/dev/null 2>&1 ||
			[[ -e "$d/keys/loss.key" || -e "$d/out.conf" ]]; then
			fails+=" render($val)"
		fi
		rc=0
		(
			export XPF_CLUSTER_KEY_GENERATE="$val"
			incus() { printf 'called\n' >"$d/pushed"; return 0; }
			TMPDIR="$d/tmp" deploy_push_cluster_conf "$src" "$d/keys/loss.key" "inst:vm" /etc/xpf/xpf.conf
		) >/dev/null 2>&1 || rc=$?
		if [[ "$rc" != 2 || -e "$d/keys/loss.key" || -e "$d/pushed" || -n "$(ls -A "$d/tmp")" ]]; then
			fails+=" push($val,rc=$rc)"
		fi
	done
	deploy_body=$(awk '/^deploy_vm\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$SCRIPT_DIR/cluster-setup.sh")
	if grep -Eq 'deploy_ensure_cluster_key.*generate' <<<"$deploy_body"; then
		fails+=" deploy_vm-calls-generate"
	fi
	if [[ -z "$fails" ]]; then
		ok "cluster key: exported XPF_CLUSTER_KEY_GENERATE with wiped cache still refuses on deploy (#18756)"
	else
		bad "cluster key: exported XPF_CLUSTER_KEY_GENERATE must not mint or push on deploy (#18756):$fails"
	fi
	rm -rf "$d"
}

test_cluster_key_existing_file_is_never_rewritten() {
	local d src before after
	d=$(mktemp -d); src=$(_ck_conf "$d")
	printf 'Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo=\n' >"$d/k.key"; chmod 0600 "$d/k.key"
	before=$(sha256sum "$d/k.key")
	deploy_render_cluster_conf "$src" "$d/k.key" "$d/out.conf" >/dev/null 2>&1
	deploy_render_cluster_conf "$src" "$d/k.key" "$d/out2.conf" >/dev/null 2>&1
	after=$(sha256sum "$d/k.key")
	if [[ "$before" == "$after" ]] && cmp -s "$d/out.conf" "$d/out2.conf"; then
		ok "cluster key: an existing key file (the key the live cluster runs) is never rewritten"
	else
		bad "cluster key: an existing key file must be used as is, never regenerated"
	fi
	rm -rf "$d"
}

test_cluster_key_refuses_unusable_keys() {
	local d src k fails="" cases=('short' 'xpf-lab-ha-psk-cluster-22-CHANGE-ME' 'has"a-double-quote-0123456789' 'has a space 0123456789abcdef')
	d=$(mktemp -d); src=$(_ck_conf "$d")
	for k in "${cases[@]}"; do
		printf '%s\n' "$k" >"$d/k.key"; chmod 0600 "$d/k.key"; rm -f "$d/out.conf"
		if deploy_render_cluster_conf "$src" "$d/k.key" "$d/out.conf" >/dev/null 2>&1 || [[ -e "$d/out.conf" ]]; then
			fails+=" text($k)"
		fi
	done
	# #18756: exercise the Python byte-range check directly. Bash's $(<)
	# silently strips NUL bytes, and deploy_cluster_key_problem only tests
	# [[:space:]"\\], so NUL, non-ASCII, and non-whitespace control bytes
	# (0x01, 0x7f) reach the Python check only when written raw to the file.
	local label fmt
	while IFS='|' read -r label fmt; do
		# shellcheck disable=SC2059 # intentional raw escape sequences in fixture
		printf "$fmt" >"$d/k.key"; chmod 0600 "$d/k.key"; rm -f "$d/out.conf"
		if deploy_render_cluster_conf "$src" "$d/k.key" "$d/out.conf" >/dev/null 2>&1 || [[ -e "$d/out.conf" ]]; then
			fails+=" bytes($label)"
		fi
	done <<'EOF'
nul|AbCdEfGhIjKlMnOp\0QrStUvWxYz012345\n
non-ascii|AbCdEfGhIjKlMnOp\xc3\xa9QrStUvWxYz0123\n
ctrl-soh|AbCdEfGhIjKlMnOp\x01QrStUvWxYz012345\n
ctrl-del|AbCdEfGhIjKlMnOp\x7fQrStUvWxYz012345\n
EOF
	if [[ -z "$fails" ]]; then
		ok "cluster key: short, placeholder, quote/space, NUL, non-ASCII and control-byte keys are refused and nothing is written (#18756)"
	else
		bad "cluster key: unusable key(s) were rendered into a conf:$fails"
	fi
	rm -rf "$d"
}

test_cluster_key_deploy_pushes_only_the_rendered_conf() {
	local body
	body=$(awk '/^deploy_vm\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$SCRIPT_DIR/cluster-setup.sh")
	if grep -Fq 'deploy_push_cluster_conf "$CLUSTER_CONF" "${CLUSTER_AUTH_KEY_FILE:-}" "$rinst" /etc/xpf/xpf.conf' <<<"$body" &&
		! grep -Eq 'incus file push[^#]*"\$CLUSTER_CONF"' <<<"$body"; then
		ok "cluster key: deploy_vm pushes the conf only through deploy_push_cluster_conf, never \$CLUSTER_CONF itself"
	else
		bad "cluster key: deploy_vm must push \$CLUSTER_CONF through deploy_push_cluster_conf only"
	fi
}

# _ck_push <dir> <mode>: run deploy_push_cluster_conf against a mock incus
# with TMPDIR=<dir>/tmp. mode "ok" records the push; "TERM"/"INT"/"HUP"
# signals the push subshell mid-push, the shape of an operator's ^C or a
# killed session. Prints the exit status.
#
# #18756: launch bash via python3 with SIGTERM/SIGINT/SIGHUP reset to SIG_DFL.
# POSIX non-interactive shells cannot un-ignore a signal inherited as SIG_IGN
# (e.g. when the selftest runs as a background job), which previously caused
# a false red INT(rc=0).
_ck_push() {
	local d="$1" mode="$2" src
	src=$(_ck_conf "$d")
	python3 -I - "$SCRIPT_DIR/deploy-lib.sh" "$src" "$d" "$mode" <<'PY' >/dev/null 2>&1
import os, signal, sys
for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
    signal.signal(sig, signal.SIG_DFL)
lib, src, d, mode = sys.argv[1:5]
script = r'''
info() { :; }
warn() { :; }
die() { exit 1; }
ck_lib="$1" ck_src="$2" ck_dir="$3" ck_mode="$4"
source "$ck_lib"
incus() {
	printf '%s\n' "$*" >"$ck_dir/args"
	cp "${@: -2:1}" "$ck_dir/pushed"
	[[ "$ck_mode" == ok ]] || kill -s "$ck_mode" "$BASHPID"
}
TMPDIR="$ck_dir/tmp" deploy_push_cluster_conf "$ck_src" "$ck_dir/k.key" "inst:vm" /etc/xpf/xpf.conf
'''
os.execvp("bash", ["bash", "-c", script, "ck-push", lib, src, d, mode])
PY
	printf '%s' "$?"
}

test_cluster_key_push_renders_and_cleans_up() {
	local d key rc
	d=$(mktemp -d); mkdir "$d/tmp"; key="AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB="
	printf '%s\n' "$key" >"$d/k.key"; chmod 0600 "$d/k.key"
	rc=$(_ck_push "$d" ok)
	if [[ "$rc" == 0 && "$(<"$d/args")" == "file push --mode 0600 --uid 0 --gid 0 $d/tmp/"*"/xpf.conf inst:vm/etc/xpf/xpf.conf" &&
		"$(<"$d/pushed")" == *"authentication-key \"$key\";"* && -z "$(ls -A "$d/tmp")" ]]; then
		ok "cluster key: deploy_push_cluster_conf pushes the rendered conf at 0600 root:root and leaves nothing in TMPDIR"
	else
		bad "cluster key: deploy_push_cluster_conf must push the rendered conf at 0600 and remove its temp dir (rc=$rc)"
	fi
	rm -rf "$d"
}

# #18756: deploy_push_cluster_conf MUST have a subshell body `()`, not braces
# `{}`. Calling it directly in a shell that owns an EXIT trap (as deploy_vm
# does for the manifest-invalidation trap) must neither overwrite trap -p EXIT
# nor terminate the caller on rc=2/3.
test_cluster_key_push_preserves_caller_trap_and_shell() {
	local d src key fails=""
	d=$(mktemp -d); mkdir "$d/tmp"; key="AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB="
	printf '%s\n' "$key" >"$d/k.key"; chmod 0600 "$d/k.key"
	src=$(_ck_conf "$d")
	(
		expected_trap=""
		trap ': deploy-manifest-sentinel' EXIT
		expected_trap=$(trap -p EXIT)

		# 1. Success path: trap -p EXIT unchanged.
		incus() { return 0; }
		rc=0
		TMPDIR="$d/tmp" deploy_push_cluster_conf "$src" "$d/k.key" "inst:vm" /etc/xpf/xpf.conf >/dev/null 2>&1 || rc=$?
		[[ "$rc" == 0 ]] || printf 'ok-rc=%s\n' "$rc" >>"$d/err"
		[[ "$(trap -p EXIT)" == "$expected_trap" ]] || printf 'ok-trap=%s\n' "$(trap -p EXIT)" >>"$d/err"

		# 2. Render refusal (missing key -> rc=2): caller survives and trap unchanged.
		rc=0
		TMPDIR="$d/tmp" deploy_push_cluster_conf "$src" "$d/missing.key" "inst:vm" /etc/xpf/xpf.conf >/dev/null 2>&1 || rc=$?
		[[ "$rc" == 2 ]] || printf 'rc2=%s\n' "$rc" >>"$d/err"
		[[ "$(trap -p EXIT)" == "$expected_trap" ]] || printf 'rc2-trap=%s\n' "$(trap -p EXIT)" >>"$d/err"

		# 3. Push failure (incus rc=1 -> rc=3): caller survives and trap unchanged.
		incus() { return 1; }
		rc=0
		TMPDIR="$d/tmp" deploy_push_cluster_conf "$src" "$d/k.key" "inst:vm" /etc/xpf/xpf.conf >/dev/null 2>&1 || rc=$?
		[[ "$rc" == 3 ]] || printf 'rc3=%s\n' "$rc" >>"$d/err"
		[[ "$(trap -p EXIT)" == "$expected_trap" ]] || printf 'rc3-trap=%s\n' "$(trap -p EXIT)" >>"$d/err"

		printf 'survived\n' >"$d/survived"
	)
	[[ -f "$d/survived" ]] || fails+=" caller-exited"
	[[ ! -s "$d/err" ]] || fails+=" $(tr '\n' ' ' <"$d/err")"
	[[ -z "$(ls -A "$d/tmp")" ]] || fails+=" tmp-leftover"
	if [[ -z "$fails" ]]; then
		ok "cluster key: deploy_push_cluster_conf runs in its own subshell (caller EXIT trap and shell survive rc 0/2/3) (#18756)"
	else
		bad "cluster key: deploy_push_cluster_conf must preserve caller EXIT trap and survive rc 0/2/3 (#18756):$fails"
	fi
	rm -rf "$d"
}

test_cluster_key_push_cleans_up_on_a_signal() {
	local d sig rc left=""
	d=$(mktemp -d); mkdir "$d/tmp"
	printf '%s\n' "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB=" >"$d/k.key"; chmod 0600 "$d/k.key"
	for sig in TERM INT HUP; do
		rc=$(_ck_push "$d" "$sig")
		# The push was reached (the rendered copy existed) and the subshell
		# died by the signal, yet the copy is gone.
		if [[ ! -s "$d/pushed" || "$rc" == 0 || -n "$(ls -A "$d/tmp")" ]]; then
			left+=" $sig(rc=$rc)"
		fi
		rm -f "$d/pushed"; rm -rf "$d/tmp"/*
	done
	# #18756: prove INT still works when the outer shell inherits SIG_IGN for INT.
	rc=$(trap '' INT; _ck_push "$d" INT)
	if [[ ! -s "$d/pushed" || "$rc" == 0 || -n "$(ls -A "$d/tmp")" ]]; then
		left+=" INT-under-SIG_IGN(rc=$rc)"
	fi
	rm -f "$d/pushed"; rm -rf "$d/tmp"/*
	if [[ -z "$left" ]]; then
		ok "cluster key: a TERM, INT (incl. under inherited SIG_IGN) or HUP during the push still removes the rendered copy from TMPDIR (#18756)"
	else
		bad "cluster key: a signal during the push must not leave the rendered copy behind:$left"
	fi
	rm -rf "$d"
}

test_cluster_key_refuses_open_permissions() {
	local d src fails=""
	d=$(mktemp -d); src=$(_ck_conf "$d"); mkdir -m 0700 "$d/keys"
	printf '%s\n' "Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo=" >"$d/keys/k.key"
	chmod 0644 "$d/keys/k.key"
	if deploy_render_cluster_conf "$src" "$d/keys/k.key" "$d/out.conf" >/dev/null 2>&1 || [[ -e "$d/out.conf" ]]; then
		fails+=" 0644-file"
	fi
	chmod 0600 "$d/keys/k.key"; chmod 0755 "$d/keys"
	if deploy_render_cluster_conf "$src" "$d/keys/k.key" "$d/out.conf" >/dev/null 2>&1 || [[ -e "$d/out.conf" ]]; then
		fails+=" 0755-dir"
	fi
	# Positive control: the same key at 0600 in a 0700 dir renders.
	chmod 0700 "$d/keys"
	deploy_render_cluster_conf "$src" "$d/keys/k.key" "$d/out.conf" >/dev/null 2>&1 || fails+=" 0600/0700-control"
	if [[ -z "$fails" ]]; then
		ok "cluster key: a key file with group/other bits, or in such a dir, is refused; 0600 in 0700 renders"
	else
		bad "cluster key: open key-file permissions must be refused:$fails"
	fi
	rm -rf "$d"
}

test_cluster_key_each_env_names_its_own_key_file() {
	local env cluster file seen="" problems="" n=0
	for env in "$SCRIPT_DIR"/*-userspace-cluster.env; do
		cluster="$(basename "$env" -userspace-cluster.env)"
		file="$(sed -n 's/^CLUSTER_AUTH_KEY_FILE="\(.*\)"$/\1/p' "$env")"
		n=$((n + 1))
		[[ "$(basename "$file")" == "$cluster.key" ]] || problems+=" $cluster->${file:-unset}"
		[[ " $seen " == *" $file "* ]] && problems+=" $cluster(shared)"
		seen+=" $file"
	done
	if ((n >= 3)) && [[ -z "$problems" ]]; then
		ok "cluster key: each of the $n userspace cluster envs names its own <cluster>.key"
	else
		bad "cluster key: every userspace cluster env must name its own key file ($n envs):$problems"
	fi
}

# The two legacy confs no userspace env selects keep their published
# CHANGE-ME placeholder: tokenising them would re-key those regression
# clusters mid-way through their next rolling raw deploy. They may carry ONLY
# a placeholder, never a real key. Every other docs/ha-cluster*.conf must
# carry the token, and the cell fails on anything else rather than skipping.
CK_PLACEHOLDER_EXEMPT_CONFS=(ha-cluster.conf ha-cluster-loss.conf)

test_cluster_key_lab_confs_carry_only_the_token() {
	local root conf env base keyline value n=0 tokenised=0 problems=""
	root="$(cd "$SCRIPT_DIR/../.." && pwd)"
	for conf in "$root"/docs/ha-cluster*.conf; do
		n=$((n + 1))
		base="$(basename "$conf")"
		if [[ " ${CK_PLACEHOLDER_EXEMPT_CONFS[*]} " == *" $base "* ]]; then
			while IFS= read -r keyline; do
				value="${keyline#*\"}"; value="${value%%\"*}"
				[[ "${value,,}" == *change-me* || "${value,,}" == *example-only* ]] ||
					problems+=" $base(non-placeholder key)"
			done < <(grep -E '^\s*(additional-)?authentication-key\s' "$conf")
			continue
		fi
		if ! grep -Fq "$DEPLOY_CLUSTER_KEY_TOKEN" "$conf"; then
			problems+=" $base(no token)"
			continue
		fi
		tokenised=$((tokenised + 1))
		# Every authentication-key line in a tokenised conf is the token.
		while IFS= read -r keyline; do
			[[ "$keyline" == *"\"$DEPLOY_CLUSTER_KEY_TOKEN\""* ]] || problems+=" $base(literal key)"
		done < <(grep -E '^\s*(additional-)?authentication-key\s' "$conf")
		# ...and some cluster env file both selects it and names a key file.
		for env in "$SCRIPT_DIR"/*cluster.env; do
			grep -Eq "^CLUSTER_CONF=\"(\\\$\\{PROJECT_ROOT\\}/)?docs/$base\"" "$env" &&
				grep -Eq '^CLUSTER_AUTH_KEY_FILE="/[^"]+"' "$env" && continue 2
		done
		problems+=" $base(no env names a key file)"
	done
	if ((tokenised >= 3 && n == tokenised + ${#CK_PLACEHOLDER_EXEMPT_CONFS[@]})) && [[ -z "$problems" ]]; then
		ok "cluster key: $tokenised lab confs carry only the token with a key file named, and the ${#CK_PLACEHOLDER_EXEMPT_CONFS[@]} legacy confs only a placeholder"
	else
		bad "cluster key: docs/ha-cluster*.conf ($n, $tokenised tokenised):${problems:- missing confs}"
	fi
}

# ── #19112: canonical cluster config reset ──────────────────────────────

# _cr_run <dir> <mode>: run deploy_canonical_reset inside an isolated subshell
# against a dual-node incus + sleep mock that records every action with its
# exact target node in <dir>/events.log.
# Modes:
#   ok               both nodes settle primary/secondary Manual=no, identical CoS-free config
#   stop1_fail       systemctl stop xpfd fails on node1
#   stop0_fail       systemctl stop xpfd fails on node0
#   parity_mismatch  node1 serves stale pre-reset config (different sha256)
#   both_stale_cos   both nodes serve identical stale config WITH CoS lines (loss 2/7 shape)
#   cos_allowed      canonical conf itself has class-of-service, both nodes match
#   manual_stuck     node1 keeps Manual=yes on RG1 after reassert
#   rg_mismatch      fw0 reports RG 0,1 while fw1 reports RG 0,1,2
#   missing_key      tokenised conf with missing key file
#   bad_byte_key_nul tokenised conf with NUL byte inside key file (#18756)
#   bad_byte_key_ctl tokenised conf with 0x01 control byte inside key file (#18756)
_cr_run() {
	local d="$1" mode="$2" conf keyfile
	conf="$d/canonical.conf"
	keyfile="$d/cluster.key"
	if [[ "$mode" == "cos_allowed" ]]; then
		cat >"$conf" <<'EOF'
system { host-name fw; }
class-of-service { interfaces { ge-0/0/2 { shaping-rate 20g; } } }
EOF
	elif [[ "$mode" == "missing_key" ]]; then
		printf 'chassis { cluster { authentication-key "%s"; } }\n' "$DEPLOY_CLUSTER_KEY_TOKEN" >"$conf"
	elif [[ "$mode" == "bad_byte_key_nul" || "$mode" == "bad_byte_key_ctl" ]]; then
		printf 'chassis { cluster { authentication-key "%s"; } }\n' "$DEPLOY_CLUSTER_KEY_TOKEN" >"$conf"
		mkdir -m 0700 "$d/keys"
		keyfile="$d/keys/cluster.key"
		if [[ "$mode" == "bad_byte_key_nul" ]]; then
			python3 -I -c 'open(__import__("sys").argv[1], "wb").write(b"AbCdEfGh\x00IjKlMnOpQrStUvWx\n")' "$keyfile"
		else
			python3 -I -c 'open(__import__("sys").argv[1], "wb").write(b"AbCdEfGh\x01IjKlMnOpQrStUvWx\n")' "$keyfile"
		fi
		chmod 0600 "$keyfile"
	else
		printf 'system { host-name fw; }\nchassis { cluster { authentication-key "%s"; } }\n' "$DEPLOY_CLUSTER_KEY_TOKEN" >"$conf"
		mkdir -m 0700 "$d/keys"
		keyfile="$d/keys/cluster.key"
		printf 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB=\n' >"$keyfile"
		chmod 0600 "$keyfile"
	fi
	(
		export DEPLOY_CANONICAL_RESET_STAGGER_S=5
		export DEPLOY_CONFIG_PARITY_TRIES=2
		export DEPLOY_CONFIG_PARITY_DELAY=0
		export DEPLOY_REASSERT_READ_TRIES=2
		export DEPLOY_REASSERT_READ_DELAY=0
		export DEPLOY_REASSERT_TRANSFER_TRIES=2
		export DEPLOY_REASSERT_TRANSFER_DELAY=0
		export DEPLOY_REASSERT_VERIFY_TRIES=2
		export DEPLOY_REASSERT_VERIFY_DELAY=0
		export DEPLOY_REASSERT_PRIME_LIVENESS=0
		sleep() {
			printf 'SLEEP %s\n' "$*" >>"$d/events.log"
		}
		incus() {
			local verb="$1"; shift
			case "$verb" in
			file)
				local sub="$1"; shift
				[[ "$sub" == "push" ]] || return 2
				local dst="${*: -1}"
				printf 'PUSH %s\n' "$dst" >>"$d/events.log"
				return 0
				;;
			exec)
				while [[ "${1:-}" == -* && "$1" != "--" ]]; do shift; done
				local inst="$1"; shift
				[[ "${1:-}" == "--" ]] && shift
				printf 'EXEC %s %s\n' "$inst" "$*" >>"$d/events.log"
				case "$*" in
				"systemctl stop xpfd")
					[[ "$mode" == "stop1_fail" && "$inst" == "loss:fw1" ]] && return 1
					[[ "$mode" == "stop0_fail" && "$inst" == "loss:fw0" ]] && return 1
					return 0
					;;
				"cat /proc/meminfo")
					printf 'MemTotal:       8192000 kB\nHugePages_Total:      90\nHugePages_Free:       90\n'
					return 0
					;;
				*"/etc/sysctl.d/90-xpf-hugepages.conf"*)
					return 1
					;;
				"cli -c show chassis cluster status")
					local m1="no" local_node="node0"
					[[ "$inst" == "loss:fw1" ]] && local_node="node1"
					[[ "$mode" == "manual_stuck" && "$inst" == "loss:fw1" ]] && m1="yes"
					cat <<STATUS
Node name: ${local_node}
Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
  Forwarding: rg-active=active vrrp-master=active
node1   100       secondary      no       no       None
Redundancy group: 1 , Failover count: 0
node0   200       primary        no       no       None
  Takeover ready: ready=true
node1   100       secondary      no       ${m1}       None
STATUS
					if [[ "$mode" == "rg_mismatch" && "$inst" == "loss:fw1" ]]; then
						cat <<STATUS
Redundancy group: 2 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None
STATUS
					fi
					return 0
					;;
				"cli -c show configuration | display set")
					case "$mode" in
					parity_mismatch)
						if [[ "$inst" == "loss:fw0" ]]; then
							printf 'set system host-name fw\nset chassis cluster node0\n'
						else
							printf 'set system host-name fw\nset class-of-service interfaces ge-0/0/2 shaping-rate 20g\n'
						fi
						;;
					both_stale_cos|cos_allowed)
						printf 'set system host-name fw\nset class-of-service interfaces ge-0/0/2 shaping-rate 20g\n'
						;;
					*)
						printf 'set system host-name fw\nset chassis cluster node0\n'
						;;
					esac
					return 0
					;;
				*)
					return 0
					;;
				esac
				;;
			*)
				return 2
				;;
			esac
		}
		deploy_canonical_reset loss:fw0 loss:fw1 "$conf" "$keyfile"
	) >"$d/out.log" 2>"$d/err.log"
	printf '%s' "$?"
}

test_canonical_reset_stop_both_before_mutate_and_start_node1_first_19112() {
	local d rc stop1 stop0 last_stop first_mut last_mut start1 sleep5 start0
	d=$(mktemp -d)
	rc=$(_cr_run "$d" ok)
	stop1=$(grep -n '^EXEC loss:fw1 systemctl stop xpfd$' "$d/events.log" | head -1 | cut -d: -f1)
	stop0=$(grep -n '^EXEC loss:fw0 systemctl stop xpfd$' "$d/events.log" | head -1 | cut -d: -f1)
	first_mut=$(grep -nE '^(PUSH .*/etc/xpf/xpf\.conf|EXEC loss:fw[01] (rm -rf /etc/xpf/\.configdb|rm -f /etc/xpf/rescue\.conf|bash -c set -e; find /etc/xpf ))' "$d/events.log" | head -1 | cut -d: -f1)
	last_mut=$(grep -nE '^(PUSH .*/etc/xpf/xpf\.conf|EXEC loss:fw[01] (rm -rf /etc/xpf/\.configdb|rm -f /etc/xpf/rescue\.conf|bash -c set -e; find /etc/xpf ))' "$d/events.log" | tail -1 | cut -d: -f1)
	start1=$(grep -n '^EXEC loss:fw1 systemctl start xpfd$' "$d/events.log" | head -1 | cut -d: -f1)
	sleep5=$(grep -n '^SLEEP 5$' "$d/events.log" | head -1 | cut -d: -f1)
	start0=$(grep -n '^EXEC loss:fw0 systemctl start xpfd$' "$d/events.log" | head -1 | cut -d: -f1)
	last_stop=$(( stop0 > stop1 ? stop0 : stop1 ))
	if [[ "$rc" == 0 && -n "$stop1" && -n "$stop0" && -n "$first_mut" && -n "$last_mut" && -n "$start1" && -n "$sleep5" && -n "$start0" ]] &&
		(( stop1 < stop0 && last_stop < first_mut && last_mut < start1 && start1 < sleep5 && sleep5 < start0 )) &&
		grep -q '^PUSH loss:fw1/etc/xpf/xpf\.conf$' "$d/events.log" &&
		grep -q '^PUSH loss:fw0/etc/xpf/xpf\.conf$' "$d/events.log" &&
		grep -q '^EXEC loss:fw1 rm -rf /etc/xpf/\.configdb$' "$d/events.log" &&
		grep -q '^EXEC loss:fw0 rm -rf /etc/xpf/\.configdb$' "$d/events.log" &&
		grep -q '^EXEC loss:fw1 rm -f /etc/xpf/rescue\.conf$' "$d/events.log" &&
		grep -q '^EXEC loss:fw0 rm -f /etc/xpf/rescue\.conf$' "$d/events.log" &&
		grep -q '^EXEC loss:fw1 bash -c set -e; find /etc/xpf ' "$d/events.log" &&
		grep -q '^EXEC loss:fw0 bash -c set -e; find /etc/xpf ' "$d/events.log" &&
		grep -q '^EXEC loss:fw1 sysctl -w vm\.nr_hugepages=90$' "$d/events.log" &&
		grep -q '^EXEC loss:fw0 sysctl -w vm\.nr_hugepages=90$' "$d/events.log" &&
		grep -q 'Canonical reset config parity verified:' "$d/out.log"; then
		ok "canonical reset (#19112): stops node1 then node0 before mutating either, pushes/clears DB+rescue+rollbacks on both while stopped, starts node1 then sleeps 5s then starts node0, verifies parity"
	else
		bad "canonical reset (#19112): ordering/parity invariant failed (rc=$rc stop1=$stop1 stop0=$stop0 first_mut=$first_mut last_mut=$last_mut start1=$start1 sleep5=$sleep5 start0=$start0 err=$(cat "$d/err.log"))"
	fi
	rm -rf "$d"
}

test_canonical_reset_refuses_when_stop_fails_before_mutating_19112() {
	local d rc fails="" mode
	for mode in stop1_fail stop0_fail; do
		d=$(mktemp -d)
		rc=$(_cr_run "$d" "$mode")
		if [[ "$rc" == 0 ]] || grep -qE '^(PUSH |EXEC .* (rm -rf /etc/xpf/\.configdb|systemctl start xpfd))' "$d/events.log"; then
			fails+=" $mode(rc=$rc)"
		fi
		rm -rf "$d"
	done
	if [[ -z "$fails" ]]; then
		ok "canonical reset (#19112): failed systemctl stop on either node aborts before mutating config/DB or starting"
	else
		bad "canonical reset (#19112): stop failure must abort before any mutation:$fails"
	fi
}

test_canonical_reset_refuses_missing_key_before_stopping_19112() {
	local d rc
	d=$(mktemp -d)
	rc=$(_cr_run "$d" missing_key)
	if [[ "$rc" != 0 && ! -s "$d/events.log" ]] &&
		grep -q 'failed pre-stop config/key render validation' "$d/err.log"; then
		ok "canonical reset (#19112): missing cluster key refuses BEFORE stopping xpfd on either node"
	else
		bad "canonical reset (#19112): missing key must refuse before any incus stop call (rc=$rc err=$(cat "$d/err.log"))"
	fi
	rm -rf "$d"
}

test_canonical_reset_refuses_bad_byte_key_before_stopping_19112() {
	local d rc fails="" mode
	for mode in bad_byte_key_nul bad_byte_key_ctl; do
		d=$(mktemp -d)
		rc=$(_cr_run "$d" "$mode")
		if [[ "$rc" == 0 || -s "$d/events.log" ]] ||
			! grep -q 'failed pre-stop config/key render validation' "$d/err.log"; then
			fails+=" $mode(rc=$rc)"
		fi
		rm -rf "$d"
	done
	if [[ -z "$fails" ]]; then
		ok "canonical reset (#19112/#18756): NUL/control-byte keys fail pre-stop render validation BEFORE stopping xpfd on either node"
	else
		bad "canonical reset (#19112/#18756): bad-byte key must refuse before stopping xpfd:$fails"
	fi
}

test_canonical_reset_parity_mismatch_hardfails_19112() {
	local d rc
	d=$(mktemp -d)
	rc=$(_cr_run "$d" parity_mismatch)
	if [[ "$rc" != 0 ]] && grep -q 'canonical reset parity check FAILED (nodes diverged)' "$d/err.log"; then
		ok "canonical reset (#19112): post-reset display-set sha256 mismatch between nodes hard-fails"
	else
		bad "canonical reset (#19112): diverged node configs must hard-fail (rc=$rc err=$(cat "$d/err.log"))"
	fi
	rm -rf "$d"
}

test_canonical_reset_unexpected_cos_lines_hardfails_19112() {
	local d rc_fail rc_ok
	d=$(mktemp -d)
	rc_fail=$(_cr_run "$d" both_stale_cos)
	local err_fail; err_fail=$(<"$d/err.log")
	rm -rf "$d"
	d=$(mktemp -d)
	rc_ok=$(_cr_run "$d" cos_allowed)
	rm -rf "$d"
	if [[ "$rc_fail" != 0 && "$err_fail" == *"stale CoS config survived reset"* && "$rc_ok" == 0 ]]; then
		ok "canonical reset (#19112): stale CoS lines on both nodes hard-fail for CoS-free canonical conf, while CoS-bearing canonical conf passes"
	else
		bad "canonical reset (#19112): CoS parity guard failed (rc_fail=$rc_fail rc_ok=$rc_ok err=$err_fail)"
	fi
}

test_canonical_reset_cos_comment_and_expected_sha_guards_19112() {
	local d fails="" sha_ok rc
	d=$(mktemp -d)
	printf '# class-of-service { interfaces { ge-0/0/2 { shaping-rate 20g; } } }\nsystem { host-name fw; }\n' >"$d/hash-comment.conf"
	printf '/*\nclass-of-service { interfaces { ge-0/0/2 { shaping-rate 20g; } } }\n*/\nsystem { host-name fw; }\n' >"$d/block-comment.conf"
	printf 'set system host-name fw\nset class-of-service interfaces ge-0/0/2 shaping-rate 20g\n' >"$d/set-cos.conf"
	printf 'system { host-name fw; }\n' >"$d/clean.conf"

	deploy_canonical_conf_has_cos "$d/hash-comment.conf" && fails+=" hash-comment-false-pos"
	deploy_canonical_conf_has_cos "$d/block-comment.conf" && fails+=" block-comment-false-pos"
	deploy_canonical_conf_has_cos "$d/set-cos.conf" || fails+=" set-cos-false-neg"

	# Missing canonical_conf path must fail closed (never silently skip CoS check).
	rc=0
	(
		incus() { printf 'set system host-name fw\n'; }
		export DEPLOY_CONFIG_PARITY_TRIES=1 DEPLOY_CONFIG_PARITY_DELAY=0
		deploy_verify_canonical_config_parity loss:fw0 loss:fw1 "$d/does-not-exist.conf"
	) >/dev/null 2>"$d/missing.err" || rc=$?
	if [[ "$rc" == 0 ]] || ! grep -q 'canonical config file not found' "$d/missing.err"; then
		fails+=" missing-conf-did-not-fail-closed"
	fi

	# Block-commented class-of-service must still catch stale CoS lines on both nodes.
	rc=0
	(
		incus() { printf 'set system host-name fw\nset class-of-service interfaces ge-0/0/2 shaping-rate 20g\n'; }
		export DEPLOY_CONFIG_PARITY_TRIES=1 DEPLOY_CONFIG_PARITY_DELAY=0
		deploy_verify_canonical_config_parity loss:fw0 loss:fw1 "$d/block-comment.conf"
	) >/dev/null 2>"$d/blk.err" || rc=$?
	if [[ "$rc" == 0 ]] || ! grep -q 'stale CoS config survived reset' "$d/blk.err"; then
		fails+=" block-comment-stale-cos-missed"
	fi

	# XPF_CANONICAL_EXPECTED_SHA256 prefix match passes; mismatch hard-fails.
	sha_ok=$(printf 'set system host-name fw\n' | sha256sum | awk '{print $1}')
	rc=0
	(
		incus() { printf 'set system host-name fw\n'; }
		export DEPLOY_CONFIG_PARITY_TRIES=1 DEPLOY_CONFIG_PARITY_DELAY=0
		export XPF_CANONICAL_EXPECTED_SHA256="${sha_ok:0:16}"
		deploy_verify_canonical_config_parity loss:fw0 loss:fw1 "$d/clean.conf"
	) >/dev/null 2>&1 || rc=$?
	[[ "$rc" == 0 ]] || fails+=" expected-sha-match-failed"

	rc=0
	(
		incus() { printf 'set system host-name fw\n'; }
		export DEPLOY_CONFIG_PARITY_TRIES=1 DEPLOY_CONFIG_PARITY_DELAY=0
		export XPF_CANONICAL_EXPECTED_SHA256="deadbeef00000000"
		deploy_verify_canonical_config_parity loss:fw0 loss:fw1 "$d/clean.conf"
	) >/dev/null 2>"$d/sha.err" || rc=$?
	if [[ "$rc" == 0 ]] || ! grep -q 'sha256 mismatch vs XPF_CANONICAL_EXPECTED_SHA256' "$d/sha.err"; then
		fails+=" expected-sha-mismatch-passed"
	fi

	if [[ -z "$fails" ]]; then
		ok "canonical reset (#19112): comment-stripping CoS detector, missing-conf fail-closed, and XPF_CANONICAL_EXPECTED_SHA256 guard all pass"
	else
		bad "canonical reset (#19112): CoS/sha256 parity edge cases failed:$fails"
	fi
	rm -rf "$d"
}

test_canonical_reset_manual_flag_stuck_hardfails_19112() {
	local d rc
	d=$(mktemp -d)
	rc=$(_cr_run "$d" manual_stuck)
	if [[ "$rc" != 0 ]] && grep -q 'Manual=no / RG-set parity not verified on both nodes' "$d/err.log"; then
		ok "canonical reset (#19112): surviving Manual=yes on either node hard-fails"
	else
		bad "canonical reset (#19112): surviving Manual=yes must hard-fail (rc=$rc err=$(cat "$d/err.log"))"
	fi
	rm -rf "$d"
}

test_canonical_reset_manual_clear_hardened_grammar_19112() {
	local d fails="" rc
	d=$(mktemp -d)
	# Realistic status with Node name header, Forwarding/Takeover sub-lines,
	# multi-digit RG10, and peer row carrying (local: ...) annotation.
	local good_status
	good_status=$(cat <<'EOF'
Node name: node0
Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
  Forwarding: rg-active=active vrrp-master=active
node1   100       secondary-hold (local: peer-hold) no       yes      None
Redundancy group: 10 , Failover count: 1
node0   200       primary        yes      no       None
  Takeover ready: ready=true
node1   100       secondary      yes      no       None
EOF
)
	printf '%s\n' "$good_status" | deploy_node_manual_clear_every_rg_ok node0 || fails+=" good-status-rejected"
	# Swapped Node name header (status from node1 checked as node0) must reject.
	printf '%s\n' "${good_status/Node name: node0/Node name: node1}" | deploy_node_manual_clear_every_rg_ok node0 && fails+=" swapped-header-accepted"
	# Conflicting Node name headers must reject.
	printf 'Node name: node0\nNode name: node1\nRedundancy group: 0 , Failover count: 0\nnode0 200 primary no no None\n' \
		| deploy_node_manual_clear_every_rg_ok node0 && fails+=" conflicting-header-accepted"
	# Duplicate node0 row in the same RG must reject.
	printf 'Node name: node0\nRedundancy group: 0 , Failover count: 0\nnode0 200 primary no no None\nnode0 200 primary no no None\n' \
		| deploy_node_manual_clear_every_rg_ok node0 && fails+=" duplicate-row-accepted"
	# Non-numeric RG header must reject.
	printf 'Node name: node0\nRedundancy group: bogus , Failover count: 0\nnode0 200 primary no no None\n' \
		| deploy_node_manual_clear_every_rg_ok node0 && fails+=" nonnumeric-rg-accepted"
	# Cross-node RG-set mismatch must hard-fail in canonical reset (#20590 catches
	# it during deploy_reassert_primary_node0) and in deploy_verify_manual_clear itself.
	rc=$(_cr_run "$d" rg_mismatch)
	if [[ "$rc" == 0 ]] || ! grep -q 'post-deploy primary reassert FAILED' "$d/err.log"; then
		fails+=" rg-set-mismatch-accepted(rc=$rc)"
	fi
	if (
		DEPLOY_CONFIG_PARITY_TRIES=1 DEPLOY_CONFIG_PARITY_DELAY=0
		incus() {
			local inst="$3"
			printf 'Node name: %s\nRedundancy group: 0 , Failover count: 0\nnode0 200 primary no no None\nnode1 100 secondary no no None\n' \
				"$([[ "$inst" == "loss:fw0" ]] && echo node0 || echo node1)"
			if [[ "$inst" == "loss:fw1" ]]; then
				printf 'Redundancy group: 2 , Failover count: 0\nnode0 200 primary no no None\nnode1 100 secondary no no None\n'
			fi
		}
		deploy_verify_manual_clear loss:fw0 loss:fw1
	) >"$d/vmc.out" 2>"$d/vmc.err" || ! grep -q 'Manual=no / RG-set parity not verified on both nodes' "$d/vmc.err"; then
		fails+=" verify-manual-clear-rg-mismatch-failed"
	fi
	if [[ -z "$fails" ]]; then
		ok "canonical reset (#19112/#18757): hardened manual-clear parser handles headers/sub-lines/RG10 and rejects swapped headers, duplicate rows, non-numeric RGs, and cross-node RG mismatch"
	else
		bad "canonical reset (#19112/#18757): hardened manual-clear grammar failed:$fails"
	fi
	rm -rf "$d"
}

test_canonical_reset_wiring_and_rolling_preserved_19112() {
	local f="$SCRIPT_DIR/cluster-setup.sh" rolling_body reset_body deploy_body val_line inv_line phase0_line reset_val_line
	rolling_body=$(awk '/^deploy_rolling\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$f")
	reset_body=$(awk '/^canonical_reset_cluster_config\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$f")
	deploy_body=$(awk '/^cmd_deploy\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$f")
	val_line=$(grep -n 'deploy_validate_cluster_conf' <<<"$deploy_body" | head -1 | cut -d: -f1)
	inv_line=$(grep -n 'deploy_manifest_invalidate' <<<"$deploy_body" | head -1 | cut -d: -f1)
	reset_val_line=$(grep -n 'deploy_validate_cluster_conf' <<<"$reset_body" | head -1 | cut -d: -f1)
	phase0_line=$(grep -n 'push_shared_umem_phase0_artifact' <<<"$reset_body" | head -1 | cut -d: -f1)
	if grep -Fq 'reset-config) require_cluster_cell reset-config; cmd_reset_config ;;' "$f" &&
		grep -Fq 'deploy_canonical_reset "$r0" "$r1" "$CLUSTER_CONF" "${CLUSTER_AUTH_KEY_FILE:-}"' <<<"$reset_body" &&
		grep -Fq 'XPF_DEPLOY_CANONICAL_RESET' <<<"$deploy_body" &&
		grep -Fq 'canonical_reset_cluster_config' <<<"$deploy_body" &&
		[[ -n "$val_line" && -n "$inv_line" && -n "$reset_val_line" && -n "$phase0_line" ]] &&
		(( val_line < inv_line && reset_val_line < phase0_line )) &&
		grep -Fq 'deploy_vm "$secondary"' <<<"$rolling_body" &&
		grep -Fq 'deploy_vm "$primary"' <<<"$rolling_body" &&
		! grep -Fq 'deploy_canonical_reset' <<<"$rolling_body"; then
		ok "canonical reset (#19112): cluster-setup.sh wires reset-config, pre-stop/pre-phase0 render validation, and XPF_DEPLOY_CANONICAL_RESET=1 while preserving hitless deploy_rolling"
	else
		bad "canonical reset (#19112): cluster-setup.sh wiring or deploy_rolling preservation check failed"
	fi
}

# ── #18789: Lab 2 MiB hugepage sizing, provisioning, and gate preflight ──

test_hugepages_sizing_formula_18789() {
	local d fails="" got
	d=$(mktemp -d)
	# Pure ring-entries x bindings x driver formula (matches bind.rs).
	got=$(deploy_hugepages_for_ring 16384 18) || fails+=" ring16384-18-rc"
	[[ "$got" == "1440" ]] || fails+=" ring16384-18(${got})"
	got=$(deploy_hugepages_for_ring 16384 18 virtio_net) || fails+=" ring16384-18-virtio-rc"
	[[ "$got" == "1440" ]] || fails+=" ring16384-18-virtio(${got})"
	got=$(deploy_hugepages_for_ring 16384 30) || fails+=" ring16384-30-rc"
	[[ "$got" == "2400" ]] || fails+=" ring16384-30(${got})"
	got=$(deploy_hugepages_for_ring 1024 18) || fails+=" ring1024-18-rc"
	[[ "$got" == "90" ]] || fails+=" ring1024-18(${got})"
	got=$(deploy_hugepages_for_ring 1024 18 virtio_net) || fails+=" ring1024-18-virtio-rc"
	[[ "$got" == "108" ]] || fails+=" ring1024-18-virtio(${got})"
	got=$(deploy_hugepages_for_ring 4096 18) || fails+=" ring4096-18-rc"
	[[ "$got" == "360" ]] || fails+=" ring4096-18(${got})"
	got=$(deploy_hugepages_for_ring 8192 18) || fails+=" ring8192-18-rc"
	[[ "$got" == "720" ]] || fails+=" ring8192-18(${got})"
	got=$(deploy_hugepages_for_ring 8192 18 virtio_net) || fails+=" ring8192-18-virtio-rc"
	[[ "$got" == "864" ]] || fails+=" ring8192-18-virtio(${got})"
	# Small ring exercises .min(2*ring - 1) clamp from bind.rs: ring=64 -> reserved=127, frames=255 -> 1 page/binding.
	got=$(deploy_hugepages_for_ring 64 18) || fails+=" ring64-18-rc"
	[[ "$got" == "18" ]] || fails+=" ring64-18(${got})"

	# Real repo HA cluster configs.
	local repo_root="$SCRIPT_DIR/../.."
	got=$(deploy_hugepages_from_conf "$repo_root/docs/ha-cluster-userspace.conf") || fails+=" loss-conf-rc"
	[[ "$got" == "1440" ]] || fails+=" loss-conf(${got})"
	got=$(deploy_hugepages_from_conf "$repo_root/docs/ha-cluster-udp.conf") || fails+=" udp-conf-rc"
	[[ "$got" == "1440" ]] || fails+=" udp-conf(${got})"
	got=$(deploy_hugepages_from_conf "$repo_root/docs/ha-cluster-tcp.conf") || fails+=" tcp-conf-rc"
	[[ "$got" == "2400" ]] || fails+=" tcp-conf(${got})"
	got=$(deploy_hugepages_from_conf "$repo_root/docs/ha-cluster-loss.conf") || fails+=" loss-legacy-conf-rc"
	[[ "$got" == "1440" ]] || fails+=" loss-legacy-conf(${got})"
	got=$(deploy_hugepages_from_conf "$repo_root/docs/ha-cluster.conf") || fails+=" local-legacy-conf-rc"
	[[ "$got" == "90" ]] || fails+=" local-legacy-conf(${got})"

	# Env files must agree with their CLUSTER_CONF.
	local env_spec cname envf conff env_hp conf_hp
	for env_spec in "loss:loss-userspace-cluster.env:docs/ha-cluster-userspace.conf" \
		"udp:udp-userspace-cluster.env:docs/ha-cluster-udp.conf" \
		"tcp:tcp-userspace-cluster.env:docs/ha-cluster-tcp.conf"; do
		IFS=: read -r cname envf conff <<<"$env_spec"
		env_hp=$(env -i PATH="$PATH" bash -c 'source "$1"; printf "%s" "${XPF_CLUSTER_HUGEPAGES:-}"' _ "$SCRIPT_DIR/$envf")
		conf_hp=$(deploy_hugepages_from_conf "$repo_root/$conff")
		[[ "$env_hp" == "$conf_hp" ]] || fails+=" env-conf-drift-${cname}(env=${env_hp},conf=${conf_hp})"
	done

	# Comment stripping, default-ring 1024, and queue clamp at 16.
	printf '/*\nring-entries 16384;\nworkers 10;\n*/\n# ring-entries 16384;\nsystem { dataplane { workers 6; ring-entries 1024; } }\n' >"$d/small.conf"
	got=$(deploy_hugepages_from_conf "$d/small.conf") || fails+=" small-conf-rc"
	[[ "$got" == "90" ]] || fails+=" small-conf(${got})"
	printf 'system { dataplane { workers 24; ring-entries 16384; } }\n' >"$d/wide.conf"
	got=$(deploy_hugepages_from_conf "$d/wide.conf") || fails+=" wide-conf-rc"
	[[ "$got" == "3840" ]] || fails+=" wide-conf(${got})"

	# Explicit override wins; explicit empty BPFRX_CLUSTER_ENV resolves legacy docs/ha-cluster.conf (90); bare default is 1440.
	got=$(XPF_CLUSTER_HUGEPAGES=2048 deploy_hugepages_target "$d/small.conf") || fails+=" override-rc"
	[[ "$got" == "2048" ]] || fails+=" override(${got})"
	got=$(unset XPF_CLUSTER_HUGEPAGES CLUSTER_CONF; BPFRX_CLUSTER_ENV="" deploy_hugepages_target) || fails+=" legacy-empty-env-rc"
	[[ "$got" == "90" ]] || fails+=" legacy-empty-env(${got})"
	got=$(unset XPF_CLUSTER_HUGEPAGES CLUSTER_CONF BPFRX_CLUSTER_ENV; deploy_hugepages_target) || fails+=" default-rc"
	[[ "$got" == "1440" ]] || fails+=" default(${got})"

	# UTF-8 inside comment lines is allowed in deploy_parse_sysctl_hugepages_conf; non-ASCII on active lines is still rejected.
	got=$(printf '# 18 × 80 — lab pool\n; semicolon — comment\nvm.nr_hugepages = 1440\n' | deploy_parse_sysctl_hugepages_conf) || fails+=" utf8-comment-rejected"
	[[ "$got" == "1440" ]] || fails+=" utf8-comment(${got})"
	if printf 'vm.nr_hugepages = \xc2\xa01440\n' | deploy_parse_sysctl_hugepages_conf >/dev/null 2>&1; then
		fails+=" accepted-nbsp-active"
	fi

	# Invalid/zero inputs must fail closed.
	local bad_val
	for bad_val in 0 -1 abc 01440 "1440 " "+1440"; do
		if XPF_CLUSTER_HUGEPAGES="$bad_val" deploy_hugepages_target >/dev/null 2>&1; then
			fails+=" accepted-env(${bad_val})"
		fi
	done
	for bad_val in 0 1000 32768 -1024 abc ""; do
		if deploy_hugepages_for_ring "$bad_val" 18 >/dev/null 2>&1; then
			fails+=" accepted-ring(${bad_val})"
		fi
	done
	if deploy_hugepages_for_ring 16384 0 >/dev/null 2>&1 || deploy_hugepages_for_ring 16384 abc >/dev/null 2>&1 ||
		deploy_hugepages_for_ring 16384 18 bogus_drv >/dev/null 2>&1; then
		fails+=" accepted-bad-bindings-or-driver"
	fi
	printf 'system { dataplane { ring-entries 0; } }\n' >"$d/bad.conf"
	if deploy_hugepages_from_conf "$d/bad.conf" >/dev/null 2>&1 || deploy_hugepages_from_conf "$d/missing.conf" >/dev/null 2>&1; then
		fails+=" accepted-bad-conf"
	fi

	if [[ -z "$fails" ]]; then
		ok "hugepages (#18789): sizing formula (16384/1024/virtio_net/clamp/repo confs/legacy/env parity/override), UTF-8 comments, and fail-closed invalid/zero rejection pass"
	else
		bad "hugepages (#18789): sizing formula failed:$fails"
	fi
	rm -rf "$d"
}

_hp_run_provision() {
	local d="$1" mode="$2" pages="$3" extra_flag="${4:-}"
	mkdir -p "$d/vm/etc/sysctl.d" "$d/vm/proc/sys/vm"
	: >"$d/events.log"
	: >"$d/meminfo_reads"
	case "$mode" in
	stale90|persist_only_4g)
		printf 'vm.nr_hugepages = 1500\n' >"$d/vm/etc/sysctl.d/90-xpf-hugepages.conf"
		printf 'vm.nr_hugepages = 600\n' >"$d/vm/etc/sysctl.d/99-xpf-hugepages.conf"
		;;
	unknown_conflict)
		printf 'vm.nr_hugepages = 600\n' >"$d/vm/etc/sysctl.d/99-zz-local.conf"
		;;
	esac
	(
		export DEPLOY_HUGEPAGES_SYSCTL_ROOT="$d/vm"
		incus() {
			local verb="$1"; shift
			[[ "$verb" == exec ]] || return 2
			while [[ "${1:-}" == -* && "$1" != "--" ]]; do shift; done
			local inst="$1"; shift
			[[ "${1:-}" == "--" ]] && shift
			printf 'EXEC %s %s\n' "$inst" "$*" >>"$d/events.log"
			case "$*" in
			"sysctl -w vm.nr_hugepages="*)
				return 0
				;;
			"cat /proc/meminfo")
				local n mem_kb=8192000
				[[ "$mode" == "mem_small" || "$mode" == "persist_only_4g" ]] && mem_kb=4096000
				n=$(($(wc -l <"$d/meminfo_reads") + 1))
				printf '%s\n' "$n" >>"$d/meminfo_reads"
				case "$mode" in
				compact_recovers)
					# Call 1 = pre-check MemTotal; Call 2 = post-sysctl #1 (short); Call 3 = post-compact (full).
					if (( n <= 2 )); then
						printf 'MemTotal: %s kB\nHugePages_Total: 600\n' "$mem_kb"
					else
						printf 'MemTotal: %s kB\nHugePages_Total: %s\n' "$mem_kb" "$pages"
					fi
					;;
				still_short)
					printf 'MemTotal: %s kB\nHugePages_Total: 600\n' "$mem_kb"
					;;
				*)
					printf 'MemTotal: %s kB\nHugePages_Total: %s\n' "$mem_kb" "$pages"
					;;
				esac
				return 0
				;;
			"rm -f /etc/sysctl.d/90-xpf-hugepages.conf")
				rm -f "$d/vm/etc/sysctl.d/90-xpf-hugepages.conf"
				return 0
				;;
			"bash -c "*)
				shift # bash
				shift # -c
				local body="$1"; shift
				if [[ "$body" == *"/proc/sys/vm/drop_caches"* ]]; then
					if [[ "$body" == *"/proc/sys/vm/compact_memory"* && "$body" == *"sysctl -w 'vm.nr_hugepages=${pages}'"* ]]; then
						printf 'COMPACT_RETRY_FULL %s\n' "$inst" >>"$d/events.log"
					else
						printf 'COMPACT_RETRY_INCOMPLETE %s\n' "$inst" >>"$d/events.log"
					fi
					return 0
				fi
				if [[ "$body" == *'root="${1:-}"'* ]]; then
					bash -c "$body" "$@"
					return $?
				fi
				body="${body//\/etc\/sysctl\.d/$d/vm/etc/sysctl.d}"
				bash -c "$body" "$@"
				return $?
				;;
			*)
				return 2
				;;
			esac
		}
		if [[ -n "$extra_flag" ]]; then
			deploy_provision_hugepages "$extra_flag" loss:fw0 "$pages"
		else
			deploy_provision_hugepages loss:fw0 "$pages"
		fi
	) >"$d/out.log" 2>"$d/err.log"
	printf '%s' "$?"
}

test_provision_hugepages_writes_conf_removes_stale_90_18789() {
	local d rc eff
	d=$(mktemp -d)
	rc=$(_hp_run_provision "$d" stale90 1440)
	eff=$(deploy_parse_sysctl_hugepages_conf <"$d/vm/etc/sysctl.d/99-xpf-hugepages.conf" 2>/dev/null || true)
	if [[ "$rc" == 0 && ! -e "$d/vm/etc/sysctl.d/90-xpf-hugepages.conf" && "$eff" == "1440" ]] &&
		grep -q '^EXEC loss:fw0 sysctl -w vm\.nr_hugepages=1440$' "$d/events.log" &&
		! grep -q '^COMPACT_RETRY' "$d/events.log"; then
		ok "hugepages (#18789): deploy_provision_hugepages removes stale 90-xpf-hugepages.conf, writes 99-xpf-hugepages.conf=1440, and verifies HugePages_Total"
	else
		bad "hugepages (#18789): provision stale90 failed (rc=$rc eff=$eff err=$(cat "$d/err.log"))"
	fi
	rm -rf "$d"
}

test_provision_hugepages_memtotal_guard_and_persist_only_18789() {
	local d1 d2 rc1 rc2 eff2
	d1=$(mktemp -d)
	rc1=$(_hp_run_provision "$d1" mem_small 1440)
	d2=$(mktemp -d)
	rc2=$(_hp_run_provision "$d2" persist_only_4g 1440 --persist-only)
	eff2=$(deploy_parse_sysctl_hugepages_conf <"$d2/vm/etc/sysctl.d/99-xpf-hugepages.conf" 2>/dev/null || true)
	if [[ "$rc1" != 0 && ! -e "$d1/vm/etc/sysctl.d/99-xpf-hugepages.conf" ]] &&
		grep -q 'MemTotal=' "$d1/err.log" &&
		grep -q 'minimum non-hugepage RAM floor' "$d1/err.log" &&
		[[ "$rc2" == 0 && ! -e "$d2/vm/etc/sysctl.d/90-xpf-hugepages.conf" && "$eff2" == "1440" ]] &&
		! grep -q 'sysctl -w' "$d2/events.log" &&
		! grep -q 'cat /proc/meminfo' "$d2/events.log"; then
		ok "hugepages (#18789): MemTotal guard refuses 4 GiB VM before writing conf, while --persist-only stages conf without live sysctl -w"
	else
		bad "hugepages (#18789): MemTotal/--persist-only guard failed (rc1=$rc1 conf1=$(test -e "$d1/vm/etc/sysctl.d/99-xpf-hugepages.conf" && echo exists || echo absent) err1=$(cat "$d1/err.log"); rc2=$rc2 eff2=$eff2 err2=$(cat "$d2/err.log"))"
	fi
	rm -rf "$d1" "$d2"
}

test_conflicting_files_real_scanner_18789() {
	local d out fails=""
	d=$(mktemp -d)
	mkdir -p "$d/etc/sysctl.d" "$d/run/sysctl.d" "$d/usr/local/lib/sysctl.d" "$d/usr/lib/sysctl.d"
	# Legitimate / non-conflicting files (must NOT be flagged).
	printf 'vm.nr_hugepages = 1440\n' >"$d/etc/sysctl.d/99-xpf-hugepages.conf"
	printf '# vm.nr_hugepages = 0\nnet.ipv4.ip_forward = 1\n' >"$d/etc/sysctl.d/50-clean.conf"
	# Real conflict shapes across all systemd-sysctl search paths.
	printf 'vm.nr_hugepages = 600\n' >"$d/etc/sysctl.conf"
	printf '# even commented stale 90 file must be flagged\n' >"$d/etc/sysctl.d/90-xpf-hugepages.conf"
	printf 'vm//nr_hugepages = 0\n' >"$d/run/sysctl.d/50-slashes.conf"
	printf '%s\n' '-vm.nr_hugepages # bare suppressor with comment' >"$d/usr/local/lib/sysctl.d/10-suppress.conf"
	printf 'vm.nr_hugepages_mempolicy = 0\n' >"$d/usr/lib/sysctl.d/99-mempolicy.conf"

	out=$(
		export DEPLOY_HUGEPAGES_SYSCTL_ROOT="$d"
		incus() {
			local verb="$1"; shift
			[[ "$verb" == exec ]] || return 2
			while [[ "${1:-}" == -* && "$1" != "--" ]]; do shift; done
			shift # inst
			[[ "${1:-}" == "--" ]] && shift
			"$@"
		}
		_deploy_hugepages_conflicting_files loss:fw0
	) || fails+=" scanner-rc"
	local want
	for want in "$d/etc/sysctl.conf" "$d/etc/sysctl.d/90-xpf-hugepages.conf" \
		"$d/run/sysctl.d/50-slashes.conf" "$d/usr/local/lib/sysctl.d/10-suppress.conf" \
		"$d/usr/lib/sysctl.d/99-mempolicy.conf"; do
		grep -qxF "$want" <<<"$out" || fails+=" missed(${want#"$d"})"
	done
	grep -qxF "$d/etc/sysctl.d/99-xpf-hugepages.conf" <<<"$out" && fails+=" flagged-99"
	grep -qxF "$d/etc/sysctl.d/50-clean.conf" <<<"$out" && fails+=" flagged-clean"
	if [[ -z "$fails" ]]; then
		ok "hugepages (#18789): real _deploy_hugepages_conflicting_files catches all systemd-sysctl dirs, repeated slashes, bare suppressors, and mempolicy"
	else
		bad "hugepages (#18789): conflict scanner failed:$fails (out=$out)"
	fi
	rm -rf "$d"
}

test_provision_hugepages_refuses_unknown_conflict_18789() {
	local d rc
	d=$(mktemp -d)
	rc=$(_hp_run_provision "$d" unknown_conflict 1440)
	if [[ "$rc" != 0 && -f "$d/vm/etc/sysctl.d/99-zz-local.conf" ]] &&
		grep -q '99-zz-local\.conf' "$d/err.log"; then
		ok "hugepages (#18789): deploy_provision_hugepages fails closed on unknown conflicting sysctl.d file without deleting it"
	else
		bad "hugepages (#18789): unknown conflict was not refused cleanly (rc=$rc err=$(cat "$d/err.log"))"
	fi
	rm -rf "$d"
}

test_provision_hugepages_compacts_and_retries_18789() {
	local d rc
	d=$(mktemp -d)
	rc=$(_hp_run_provision "$d" compact_recovers 1440)
	if [[ "$rc" == 0 ]] &&
		grep -q '^COMPACT_RETRY_FULL loss:fw0$' "$d/events.log" &&
		grep -q 'drop_caches + compact_memory' "$d/err.log"; then
		ok "hugepages (#18789): deploy_provision_hugepages runs drop_caches + compact_memory + sysctl retry when initial HugePages_Total is short"
	else
		bad "hugepages (#18789): compact+retry recovery failed (rc=$rc events=$(cat "$d/events.log") err=$(cat "$d/err.log"))"
	fi
	rm -rf "$d"
}

test_provision_hugepages_fails_closed_when_still_short_18789() {
	local d rc
	d=$(mktemp -d)
	rc=$(_hp_run_provision "$d" still_short 1440)
	if [[ "$rc" != 0 ]] &&
		grep -q '^COMPACT_RETRY_FULL loss:fw0$' "$d/events.log" &&
		grep -q 'loss:fw0' "$d/err.log" &&
		grep -q 'HugePages_Total=600, required=1440' "$d/err.log" &&
		grep -q 'systemctl stop xpfd' "$d/err.log"; then
		ok "hugepages (#18789): deploy_provision_hugepages fails closed when HugePages_Total stays short after compaction, advising xpfd stop/compact/start"
	else
		bad "hugepages (#18789): persistent shortfall did not fail closed with actionable diagnostic (rc=$rc err=$(cat "$d/err.log"))"
	fi
	rm -rf "$d"
}

test_check_hugepage_backing_pass_and_fail_modes_18789() {
	local d fails=""
	d=$(mktemp -d)
	_hp_check_case() {
		local mode="$1" expected="$2"
		(
			incus() {
				local verb="$1"; shift
				[[ "$verb" == exec ]] || return 2
				while [[ "${1:-}" == -* && "$1" != "--" ]]; do shift; done
				local inst="$1"; shift
				[[ "${1:-}" == "--" ]] && shift
				case "$*" in
				"cli -c show chassis cluster data-plane statistics")
					case "$mode" in
					asym_fw1_fail)
						if [[ "$inst" == "loss:fw0" ]]; then
							printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  18/18\n'
						else
							printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  0/18\n'
						fi
						;;
					pass18|mem_short|conf_missing|conf_short|conf_override_zero|conf_mempolicy|conflict90)
						printf 'Userspace dataplane helper:\n  Bound bindings:            18/18\n  Hugepage-backed bindings:  18/18\n' ;;
					pass30)
						printf 'Userspace dataplane helper:\n  Bound bindings:            30/30\n  Hugepage-backed bindings:  30/30\n' ;;
					pass_multi)
						printf 'Node 0:\n  Hugepage-backed bindings:  18/18\nNode 1:\n  Hugepage-backed bindings:  18/18\n' ;;
					zero18)
						printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  0/18\n' ;;
					partial12)
						printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  12/18\n' ;;
					zero0)
						printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  0/0\n' ;;
					multi_zero0)
						printf 'Node 0:\n  Hugepage-backed bindings:  18/18\nNode 1:\n  Hugepage-backed bindings:  0/0\n' ;;
					multi_partial)
						printf 'Node 0:\n  Hugepage-backed bindings:  18/18\nNode 1:\n  Hugepage-backed bindings:  12/18\n' ;;
					corrupt_gt)
						printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  19/18\n' ;;
					missing_line)
						printf 'Userspace dataplane helper:\n  Bound bindings:            18/18\n' ;;
					unparseable)
						printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  N/A\n' ;;
					esac
					return 0
					;;
				"cat /proc/meminfo")
					case "$mode" in
					asym_fw1_fail)
						if [[ "$inst" == "loss:fw0" ]]; then
							printf 'HugePages_Total:      1440\n'
						else
							printf 'HugePages_Total:         0\n'
						fi
						;;
					mem_short) printf 'HugePages_Total:       600\n' ;;
					pass30)    printf 'HugePages_Total:      2400\n' ;;
					*)         printf 'HugePages_Total:      1440\n' ;;
					esac
					return 0
					;;
				"cat /etc/sysctl.d/99-xpf-hugepages.conf")
					case "$mode" in
					asym_fw1_fail)
						if [[ "$inst" == "loss:fw0" ]]; then
							printf 'vm.nr_hugepages = 1440\n'
						else
							return 1
						fi
						;;
					conf_missing) return 1 ;;
					conf_short) printf 'vm.nr_hugepages = 600\n' ;;
					conf_override_zero) printf 'vm.nr_hugepages = 1440\nvm.nr_hugepages = 0\n' ;;
					conf_mempolicy) printf 'vm.nr_hugepages = 1440\nvm.nr_hugepages_mempolicy = 0\n' ;;
					pass30) printf 'vm.nr_hugepages = 2400\n' ;;
					*) printf '# persisted\nvm.nr_hugepages = 1440\n' ;;
					esac
					return 0
					;;
				"bash -c "*)
					[[ "$mode" == "conflict90" ]] && printf '/etc/sysctl.d/90-xpf-hugepages.conf\n'
					return 0
					;;
				*) return 2 ;;
				esac
			}
			deploy_check_hugepage_backing --expected "$expected" loss:fw0 loss:fw1
		) >"$d/$mode.out" 2>"$d/$mode.err"
		return $?
	}

	_hp_check_case pass18 1440 || fails+=" pass18-failed"
	_hp_check_case pass30 2400 || fails+=" pass30-failed"
	_hp_check_case pass_multi 1440 || fails+=" pass_multi-failed"

	local bad_case rc err
	for bad_case in zero18 partial12 zero0 multi_zero0 multi_partial corrupt_gt \
		missing_line unparseable mem_short conf_missing conf_short \
		conf_override_zero conf_mempolicy conflict90; do
		rc=0
		_hp_check_case "$bad_case" 1440 || rc=$?
		err=$(cat "$d/$bad_case.err")
		if (( rc == 0 )); then
			fails+=" ${bad_case}-passed"
		elif [[ "$err" != *"VOID:"* || "$err" != *"loss:fw0"* || "$err" != *"HugePages_Total="* || "$err" != *"/etc/sysctl.d/99-xpf-hugepages.conf="* || "$err" != *"ABORT_CAUSE=hugepages:"* || "$err" != *"(#18789)"* ]]; then
			fails+=" ${bad_case}-missing-diag-fields"
		fi
	done
	# Asymmetric case: fw0 passes, fw1 fails -> ABORT_CAUSE must name ONLY loss:fw1.
	rc=0
	_hp_check_case asym_fw1_fail 1440 || rc=$?
	err=$(cat "$d/asym_fw1_fail.err")
	local abort_line
	abort_line=$(grep -E '^ABORT_CAUSE=hugepages:' "$d/asym_fw1_fail.err" || true)
	if (( rc == 0 )) || [[ "$abort_line" != *"loss:fw1(bindings=0/18,total=0/1440,conf=missing)"* || "$abort_line" == *"loss:fw0"* ]] ||
		! grep -q 'Hugepage backing verified on loss:fw0' "$d/asym_fw1_fail.out"; then
		fails+=" asym-fw1-fail(rc=$rc abort=$abort_line)"
	fi
	[[ "$(cat "$d/zero18.err")" == *"0/18"* ]] || fails+=" zero18-no-ratio"
	[[ "$(cat "$d/partial12.err")" == *"12/18"* ]] || fails+=" partial12-no-ratio"
	[[ "$(cat "$d/zero0.err")" == *"0/0"* ]] || fails+=" zero0-no-ratio"
	[[ "$(cat "$d/multi_zero0.err")" == *"18/18,0/0"* ]] || fails+=" multi_zero0-no-ratio"
	[[ "$(cat "$d/conflict90.err")" == *"90-xpf-hugepages.conf"* ]] || fails+=" conflict90-no-file"

	if [[ -z "$fails" ]]; then
		ok "hugepages (#18789): deploy_check_hugepage_backing passes 18/18, 30/30, multi-node and VOIDs every bad mode (incl. asymmetric fw1) with ABORT_CAUSE=hugepages:"
	else
		bad "hugepages (#18789): deploy_check_hugepage_backing failed:$fails"
	fi
	unset -f _hp_check_case
	rm -rf "$d"
}

test_provision_cluster_hugepages_rolling_18789() {
	local d fails="" rc
	d=$(mktemp -d)
	_run_cluster_hp() {
		local case_dir="$1" mode="$2" target="$3" pages="$4"
		mkdir -p "$case_dir/state"
		: >"$case_dir/events.log"
		(
			export DEPLOY_HUGEPAGES_READY_TRIES=2 DEPLOY_HUGEPAGES_READY_DELAY=0
			deploy_reassert_primary_node0() {
				printf 'REASSERT_PRIMARY %s %s\n' "$1" "$2" >>"$case_dir/events.log"
			}
			incus() {
				local verb="$1"; shift
				[[ "$verb" == exec ]] || return 2
				while [[ "${1:-}" == -* && "$1" != "--" ]]; do shift; done
				local inst="$1"; shift
				[[ "${1:-}" == "--" ]] && shift
				printf 'EXEC %s %s\n' "$inst" "$*" >>"$case_dir/events.log"
				local key="${inst//:/_}"
				case "$*" in
				"systemctl is-active --quiet xpfd")
					[[ "$mode" == "stopped_vm" ]] && return 1
					return 0
					;;
				"systemctl stop xpfd")
					printf 'stopped\n' >"$case_dir/state/${key}.svc"
					return 0
					;;
				"systemctl start xpfd")
					printf 'started\n' >"$case_dir/state/${key}.svc"
					[[ -f "$case_dir/state/${key}.prov" ]] && printf 'backed\n' >"$case_dir/state/${key}.backed"
					return 0
					;;
				"cli -c show chassis cluster status")
					cat <<'ST'
Node name: node0
Redundancy group: 0 , Failover count: 0
node0   200       primary        no       no       None
node1   100       secondary      no       no       None
ST
					return 0
					;;
				"cli -c show chassis cluster data-plane statistics")
					if [[ "$mode" == "already_healthy" || -f "$case_dir/state/${key}.backed" ]]; then
						printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  18/18\n'
					else
						printf 'Userspace dataplane helper:\n  Hugepage-backed bindings:  0/18\n'
					fi
					return 0
					;;
				"cat /proc/meminfo")
					local mem_kb=8192000
					[[ "$mode" == "mem_small" ]] && mem_kb=4096000
					if [[ "$mode" == "already_healthy" || -f "$case_dir/state/${key}.prov" ]]; then
						printf 'MemTotal: %s kB\nHugePages_Total: %s\n' "$mem_kb" "$pages"
					else
						printf 'MemTotal: %s kB\nHugePages_Total: 0\n' "$mem_kb"
					fi
					return 0
					;;
				"cat /etc/sysctl.d/99-xpf-hugepages.conf")
					if [[ "$mode" == "already_healthy" || -f "$case_dir/state/${key}.prov" ]]; then
						printf 'vm.nr_hugepages = %s\n' "$pages"
						return 0
					fi
					return 1
					;;
				"sysctl -w vm.nr_hugepages="*)
					printf 'prov\n' >"$case_dir/state/${key}.prov"
					return 0
					;;
				"bash -c "*)
					shift; shift
					local body="$1"
					[[ "$body" == *"90-xpf-hugepages.conf"* && "$body" == *"[ -e"* ]] && return 1
					return 0
					;;
				*) return 0 ;;
				esac
			}
			deploy_provision_cluster_hugepages "$target" "$pages" loss:fw0 loss:fw1
		) >"$case_dir/out.log" 2>"$case_dir/err.log"
		return $?
	}

	# 1. Rolling stop/provision/start on active unbacked cluster: secondary (fw1) before primary (fw0), then reassert.
	rc=0; _run_cluster_hp "$d/rolling" unbacked all 1440 || rc=$?
	local s1 st1 s0 st0 reas
	s1=$(grep -n '^EXEC loss:fw1 systemctl stop xpfd$' "$d/rolling/events.log" | head -1 | cut -d: -f1)
	st1=$(grep -n '^EXEC loss:fw1 systemctl start xpfd$' "$d/rolling/events.log" | head -1 | cut -d: -f1)
	s0=$(grep -n '^EXEC loss:fw0 systemctl stop xpfd$' "$d/rolling/events.log" | head -1 | cut -d: -f1)
	st0=$(grep -n '^EXEC loss:fw0 systemctl start xpfd$' "$d/rolling/events.log" | head -1 | cut -d: -f1)
	reas=$(grep -n '^REASSERT_PRIMARY loss:fw0 loss:fw1$' "$d/rolling/events.log" | head -1 | cut -d: -f1)
	if (( rc != 0 )) || [[ -z "$s1" || -z "$st1" || -z "$s0" || -z "$st0" || -z "$reas" ]] ||
		! (( s1 < st1 && st1 < s0 && s0 < st0 && st0 < reas )); then
		fails+=" rolling-order(rc=$rc s1=$s1 st1=$st1 s0=$s0 st0=$st0 reas=$reas)"
	fi

	# 2. Already-healthy active cluster: 0 restarts, 0 reasserts.
	rc=0; _run_cluster_hp "$d/healthy" already_healthy all 1440 || rc=$?
	if (( rc != 0 )) || grep -q 'systemctl stop xpfd\|systemctl start xpfd\|REASSERT_PRIMARY' "$d/healthy/events.log"; then
		fails+=" already-healthy-restarted(rc=$rc)"
	fi

	# 3. Undersized active VM: refuses MemTotal BEFORE stopping xpfd.
	rc=0; _run_cluster_hp "$d/small" mem_small 0 1440 || rc=$?
	if (( rc == 0 )) || grep -q 'systemctl stop xpfd' "$d/small/events.log"; then
		fails+=" mem-small-stopped-xpfd(rc=$rc)"
	fi

	# 4. Stopped VM: provisions without starting xpfd.
	rc=0; _run_cluster_hp "$d/stopped" stopped_vm 0 1440 || rc=$?
	if (( rc != 0 )) || grep -q 'systemctl start xpfd' "$d/stopped/events.log" ||
		! grep -q '^EXEC loss:fw0 sysctl -w vm\.nr_hugepages=1440$' "$d/stopped/events.log"; then
		fails+=" stopped-vm(rc=$rc)"
	fi

	if [[ -z "$fails" ]]; then
		ok "hugepages (#18789): deploy_provision_cluster_hugepages rolls secondary-first stop/provision/start, skips healthy nodes, pre-checks MemTotal, and leaves stopped VMs stopped"
	else
		bad "hugepages (#18789): deploy_provision_cluster_hugepages failed:$fails"
	fi
	unset -f _run_cluster_hp
	rm -rf "$d"
}

test_hugepages_gate_cells_and_ledger_adapters_18789() {
	local d fails="" cell_src after_src out row rc
	d=$(mktemp -d)
	cell_src=$(awk '/^hugepage_backing_cell\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$SCRIPT_DIR/test-connectivity.sh")
	after_src=$(awk '/^deploy_hugepages_after\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$SCRIPT_DIR/cluster-setup.sh")

	# 1. Behavioral test of real hugepage_backing_cell (PASS, SKIP, VOID + ABORT_CAUSE) + harness_adapt_smoke_cells.
	out=$(
		FW0=loss:fw0 FW1=loss:fw1 PASS=0 FAIL=0 SKIP=0 VOID=0
		pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
		skip() { echo "  SKIP  $*"; SKIP=$((SKIP + 1)); }
		void() { echo "  VOID  $*"; VOID=$((VOID + 1)); }
		deploy_check_hugepage_backing() { echo "ok"; return 0; }
		eval "$cell_src"
		XPF_REQUIRE_HUGEPAGES=1 hugepage_backing_cell
		XPF_REQUIRE_HUGEPAGES=0 hugepage_backing_cell
		printf 'COUNTS %s %s %s\n' "$PASS" "$SKIP" "$VOID"
	)
	[[ "$out" == *"COUNTS 1 1 0"* ]] || fails+=" cell-pass-skip(${out})"

	# VOID log from real hugepage_backing_cell -> harness_adapt_smoke_cells must record VOID naming ABORT_CAUSE=hugepages + #18789.
	(
		FW0=loss:fw0 FW1=loss:fw1 PASS=0 FAIL=0 SKIP=0 VOID=0
		pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
		void() { echo "  VOID  $*"; VOID=$((VOID + 1)); }
		deploy_check_hugepage_backing() {
			printf 'VOID: hugepage backing preflight failed on loss:fw0 (Hugepage-backed bindings: 0/18, HugePages_Total=0, /etc/sysctl.d/99-xpf-hugepages.conf=missing, required>=1440) (#18789)\n' >&2
			printf 'ABORT_CAUSE=hugepages: loss:fw0(bindings=0/18,total=0/1440,conf=missing) (#18789)\n' >&2
			return 1
		}
		eval "$cell_src"
		hugepage_backing_cell
		printf '  Results: 3 passed, 0 failed, 0 skipped\n'
	) >"$d/conn-void.log" 2>&1
	row=$(bash -c 'source "$1"; harness_adapt_smoke_cells 2 "$2"' _ "$SCRIPT_DIR/harness-result.sh" "$d/conn-void.log" 2>/dev/null | tail -1)
	if [[ "$row" != VOID$'\t'* || "$row" != *"ABORT_CAUSE=hugepages:"* || "$row" != *"(#18789)"* ]]; then
		fails+=" smoke-cells-void(${row})"
	fi

	# #11581 Precedence Rule 1: measured FAIL + hugepage VOID must still adapt to FAIL.
	sed 's/3 passed, 0 failed/2 passed, 1 failed/' "$d/conn-void.log" >"$d/conn-fail-and-void.log"
	row=$(bash -c 'source "$1"; harness_adapt_smoke_cells 1 "$2"' _ "$SCRIPT_DIR/harness-result.sh" "$d/conn-fail-and-void.log" 2>/dev/null | tail -1)
	if [[ "$row" != FAIL$'\t'* ]]; then
		fails+=" smoke-cells-fail-precedence(${row})"
	fi

	# ha-smoke (test-failover.sh preflight abort: no summary, ABORT_CAUSE=hugepages: + FATAL:, rc=2) -> VOID carrying #18789.
	cat >"$d/failover-void.log" <<'LOG'
VOID: hugepage backing preflight failed on tcp:xpf-tcp-fw0 (Hugepage-backed bindings: 0/30, HugePages_Total=0, /etc/sysctl.d/99-xpf-hugepages.conf=missing, required>=2400) (#18789)
ABORT_CAUSE=hugepages: tcp:xpf-tcp-fw0(bindings=0/30,total=0/2400,conf=missing) (#18789)
FATAL: hugepage backing preflight failed on firewall node(s) — measured cell is VOID (#18789)
LOG
	row=$(bash -c 'source "$1"; harness_adapt_ha_smoke 2 "$2"' _ "$SCRIPT_DIR/harness-result.sh" "$d/failover-void.log" 2>/dev/null | tail -1)
	if [[ "$row" != VOID$'\t'* || "$row" != *"ABORT_CAUSE=hugepages:"* || "$row" != *"(#18789)"* ]]; then
		fails+=" ha-smoke-void(${row})"
	fi

	# 2. Behavioral test of real deploy_hugepages_after from cluster-setup.sh.
	rc=0
	(
		vm_name() { printf 'fw%s\n' "$1"; }; r() { printf 'loss:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_check_hugepage_backing() { echo "CALLED $*" >"$d/after.called"; return 1; }
		eval "$after_src"
		XPF_REQUIRE_HUGEPAGES=0 deploy_hugepages_after all
	) >/dev/null 2>&1 || rc=$?
	if (( rc != 0 )) || [[ -e "$d/after.called" ]]; then
		fails+=" after-disabled(rc=$rc)"
	fi
	rc=0
	(
		vm_name() { printf 'fw%s\n' "$1"; }; r() { printf 'loss:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_check_hugepage_backing() { printf '%s\n' "$*" >"$d/after.ok"; return 0; }
		eval "$after_src"
		XPF_REQUIRE_HUGEPAGES=1 deploy_hugepages_after all
	) >/dev/null 2>&1 || rc=$?
	if (( rc != 0 )) || [[ "$(cat "$d/after.ok" 2>/dev/null)" != "loss:fw0 loss:fw1" ]]; then
		fails+=" after-pass(rc=$rc)"
	fi
	rc=0
	(
		vm_name() { printf 'fw%s\n' "$1"; }; r() { printf 'loss:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_check_hugepage_backing() { return 1; }
		eval "$after_src"
		XPF_REQUIRE_HUGEPAGES=1 deploy_hugepages_after 0
	) >"$d/after-fail.out" 2>"$d/after-fail.err" || rc=$?
	if (( rc == 0 )) || ! grep -q 'XPF_REQUIRE_HUGEPAGES=1: hugepage backing preflight failed' "$d/after-fail.err"; then
		fails+=" after-fail(rc=$rc)"
	fi

	if [[ -z "$fails" ]]; then
		ok "hugepages (#18789): hugepage_backing_cell, deploy_hugepages_after, and harness_adapt_{smoke_cells,ha_smoke} VOID+#18789/FAIL-precedence pass"
	else
		bad "hugepages (#18789): gate cell/adapter behavioral tests failed:$fails"
	fi
	rm -rf "$d"
}

test_hugepages_wiring_cluster_setup_and_gates_18789() {
	local cs="$SCRIPT_DIR/cluster-setup.sh" mk="$SCRIPT_DIR/../../Makefile"
	local tc="$SCRIPT_DIR/test-connectivity.sh"
	local repo_conf="$SCRIPT_DIR/../../etc/sysctl.d/99-xpf-hugepages.conf"
	local prov_body deploy_vm_body cmd_deploy_body req_body tc_body fails=""
	local hp_line apt_line stop_line start_line val_hp_line inv_line conf_line cell_line
	prov_body=$(awk '/^provision_vm\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	deploy_vm_body=$(awk '/^deploy_vm\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	cmd_deploy_body=$(awk '/^cmd_deploy\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	req_body=$(awk '/^require_cluster_cell\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	tc_body=$(awk '/^test_cluster\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$tc")

	apt_line=$(grep -n 'apt-get install' <<<"$prov_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	hp_line=$(grep -n 'deploy_provision_hugepages --persist-only' <<<"$prov_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	[[ -n "$apt_line" && -n "$hp_line" && apt_line -lt hp_line ]] || fails+=" provision_vm-persist-only-after-apt"

	stop_line=$(grep -n 'systemctl stop xpfd' <<<"$deploy_vm_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	hp_line=$(grep -n 'deploy_provision_hugepages' <<<"$deploy_vm_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	start_line=$(grep -n 'systemctl enable --now xpfd' <<<"$deploy_vm_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	[[ -n "$stop_line" && -n "$hp_line" && -n "$start_line" && stop_line -lt hp_line && hp_line -lt start_line ]] || fails+=" deploy_vm-ordering"

	val_hp_line=$(grep -n 'deploy_hugepages_target "\$CLUSTER_CONF"' <<<"$cmd_deploy_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	inv_line=$(grep -n 'deploy_manifest_invalidate' <<<"$cmd_deploy_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	[[ -n "$val_hp_line" && -n "$inv_line" && val_hp_line -lt inv_line ]] || fails+=" cmd_deploy-preval"

	conf_line=$(grep -n 'CLUSTER_CONF=' <<<"$tc_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	cell_line=$(grep -n 'hugepage_backing_cell' <<<"$tc_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	[[ -n "$conf_line" && -n "$cell_line" && conf_line -lt cell_line ]] || fails+=" tc-cluster-conf-before-cell"

	grep -Fq 'XPF_CLUSTER_SETUP_LOCK_CHECKED' <<<"$req_body" &&
		grep -Fq '"$with_cluster" "cluster-setup $*" -- true' <<<"$req_body" || fails+=" require_cluster_cell-reentrant"

	grep -Fq 'deploy_hugepages_after "$target"' <<<"$cmd_deploy_body" || fails+=" cmd_deploy-after"
	grep -Fq 'hugepages)    require_cluster_cell hugepages "${2:-all}"; cmd_hugepages "${2:-all}" ;;' "$cs" || fails+=" hugepages-cmd"
	grep -Fq 'check-hugepages) cmd_check_hugepages "${2:-all}" ;;' "$cs" || fails+=" check-hugepages-cmd"
	grep -q '^cluster-hugepages:' "$mk" || fails+=" makefile-hugepages"
	grep -q '^cluster-check-hugepages:' "$mk" || fails+=" makefile-check-hugepages"

	local g
	for g in iperf-matrix.sh rg-move-soak.sh test-failover.sh test-ha-crash.sh test-connectivity.sh; do
		if ! grep -Fq 'deploy_check_hugepage_backing' "$SCRIPT_DIR/$g" ||
			! grep -Fq 'XPF_REQUIRE_HUGEPAGES' "$SCRIPT_DIR/$g"; then
			fails+=" gate-${g}"
		fi
	done

	# #16455 invariant: repo default conf must remain at 90 pages.
	if [[ "$(deploy_parse_sysctl_hugepages_conf <"$repo_conf" 2>/dev/null || true)" != "90" ]]; then
		fails+=" repo-default-not-90"
	fi

	if [[ -z "$fails" ]]; then
		ok "hugepages (#18789): cluster-setup.sh (--persist-only/re-entrant lock/pre-val), test-connectivity.sh ordering, Makefile, and all 5 gates wire cleanly while preserving #16455 default 90"
	else
		bad "hugepages (#18789): wiring check failed:$fails"
	fi
}

# ── #18582: SR-IOV WAN trunk VF host port VLAN 0 preflight ───────────

test_sriov_wan_vf_parser_cases_18582() {
	local fails="" out rc
	local ip_link_sample
	ip_link_sample='4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000
    link/ether b8:ce:f6:aa:bb:cc brd ff:ff:ff:ff:ff:ff
    vf 0     link/ether 10:66:6a:11:22:33 brd ff:ff:ff:ff:ff:ff, spoof checking off, link-state auto, trust on, query_rss off
    vf 1     link/ether 10:66:6a:44:55:66 brd ff:ff:ff:ff:ff:ff, vlan 0, spoof checking off, link-state auto, trust on, query_rss off
    vf 2     link/ether 10:66:6a:77:88:99 brd ff:ff:ff:ff:ff:ff, vlan 80, spoof checking off, link-state auto, trust on, query_rss off
    vf 3     MAC 10:66:6a:aa:bb:cc, vlan 80 qos 0, spoof checking off, link-state auto, trust on
    vf 4     link/ether 10:66:6a:dd:ee:ff brd ff:ff:ff:ff:ff:ff, vlan 0, vlan protocol 802.1Q, spoof checking off, link-state auto, trust on
    vf 5     MAC 10:66:6a:12:34:56, vlan badval, spoof checking off, link-state auto
    vf 6     link/ether 10:66:6a:66:66:66 brd ff:ff:ff:ff:ff:ff, vlan 80, qos 0, vlan protocol 802.1ad, spoof checking off, trust on
    vf 7     link/ether 10:66:6a:77:77:77 brd ff:ff:ff:ff:ff:ff, vlan, spoof checking off, trust on
    vf 8     link/ether 10:66:6a:88:88:88 brd ff:ff:ff:ff:ff:ff, vlan   
    vf 9     link/ether 00:00:00:00:00:00 brd ff:ff:ff:ff:ff:ff, spoof checking off, trust on
    vf 10    link/ether 10:66:6a:10:10:10 brd ff:ff:ff:ff:ff:ff, vlan 90, spoof checking off, trust on'

	# (a) VF with no vlan tag -> vlan 0
	out=$(printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 0 "10:66:6a:11:22:33" 2>&1) || fails+=" vf0-rc"
	[[ "$out" == "0 10:66:6a:11:22:33 0" ]] || fails+=" vf0-out($out)"

	# (b) VF with explicit vlan 0 -> vlan 0
	out=$(printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 1 "-" 2>&1) || fails+=" vf1-rc"
	[[ "$out" == "1 10:66:6a:44:55:66 0" ]] || fails+=" vf1-out($out)"

	# Multi-digit VF index (vf 10 alongside vf 1) matches exact VF without prefix confusion
	out=$(printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 10 "10:66:6A:10:10:10" 2>&1) || fails+=" vf10-rc"
	[[ "$out" == "10 10:66:6a:10:10:10 90" ]] || fails+=" vf10-out($out)"

	# (b2) VF with vlan 0 + vlan protocol 802.1Q -> vlan 0 (protocol token is not a port VLAN error)
	out=$(printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 4 "-" 2>&1) || fails+=" vf4-rc"
	[[ "$out" == "4 10:66:6a:dd:ee:ff 0" ]] || fails+=" vf4-out($out)"

	# (c) VF with stale vlan 80 -> 80
	out=$(printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 2 "-" 2>&1) || fails+=" vf2-rc"
	[[ "$out" == "2 10:66:6a:77:88:99 80" ]] || fails+=" vf2-out($out)"

	# (d) VF with vlan 80 qos 0 (older MAC format) + uppercase MAC selector -> 80
	out=$(printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan "-" "10:66:6A:AA:BB:CC" 2>&1) || fails+=" vf3-mac-rc"
	[[ "$out" == "3 10:66:6a:aa:bb:cc 80" ]] || fails+=" vf3-mac-out($out)"

	# Comma-separated vlan 80, qos 0, vlan protocol 802.1ad -> 80
	out=$(printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 6 "-" 2>&1) || fails+=" vf6-rc"
	[[ "$out" == "6 10:66:6a:66:66:66 80" ]] || fails+=" vf6-out($out)"

	# Fail-closed: unparseable / empty / trailing vlan tokens
	rc=0; printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 5 "-" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" bad-vlan-accepted"
	rc=0; printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 7 "-" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" empty-comma-vlan-accepted"
	rc=0; printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 8 "-" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" trailing-ws-vlan-accepted"

	# Fail-closed: all-zero MAC rejected as direct selector
	rc=0; printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan "-" "00:00:00:00:00:00" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" zero-mac-selector-accepted"

	# Fail-closed: selector conflicts (vf_id disagrees with MAC on another VF, absent MAC, or all-zero VF MAC)
	rc=0; printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 0 "10:66:6a:77:88:99" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" conflict-other-vf-accepted"
	rc=0; printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 0 "de:ad:be:ef:00:01" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" conflict-absent-mac-accepted"
	rc=0; printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 9 "10:66:6a:11:22:33" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" conflict-zero-vf-mac-accepted"

	# Fail-closed: missing VF id / empty output
	rc=0; printf '%s\n' "$ip_link_sample" | deploy_parse_sriov_vf_vlan 99 "-" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" missing-vf-accepted"
	rc=0; printf '' | deploy_parse_sriov_vf_vlan 0 "-" >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" empty-accepted"

	# YAML parser: block scalar with explicit indent indicator (|2-), zero hwaddr fallback to volatile.wan-vf.hwaddr,
	# and fail-closed on truncated YAML lacking top-level devices:.
	local cfg_yaml trunc_yaml
	cfg_yaml='architecture: x86_64
config:
  user.user-data: |2-
    #cloud-config
    devices:
      wan-vf:
        nictype: bridged
  volatile.wan-vf.hwaddr: 10:66:6A:11:22:33
  volatile.wan-vf.last_state.vf.id: "0"
devices:
  eth0:
    network: incusbr0
    type: nic
  wan-vf:
    hwaddr: 00:00:00:00:00:00
    nictype: sriov
    parent: mlx0
    security.mac_filtering: "false"
    type: nic
    vlan: "0"'
	out=$(printf '%s\n' "$cfg_yaml" | deploy_parse_incus_wan_vf_config wan-vf 2>&1) || fails+=" yaml-rc"
	[[ "$out" == "1 1 mlx0 0 10:66:6a:11:22:33 0" ]] || fails+=" yaml-out($out)"

	trunc_yaml='architecture: x86_64
config:
  limits.cpu: "6"'
	rc=0; printf '%s\n' "$trunc_yaml" | deploy_parse_incus_wan_vf_config wan-vf >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" truncated-yaml-accepted"

	rc=0; printf 'Error: not found\n' | deploy_parse_incus_wan_vf_config wan-vf >/dev/null 2>&1 || rc=$?
	(( rc != 0 )) || fails+=" bad-yaml-accepted"

	if [[ -z "$fails" ]]; then
		ok "sriov-vf-vlan (#18582): ip link show & incus config YAML parsers cover untagged, vlan 0, vlan 80, vlan 80 qos 0, 802.1ad, vf 10, uppercase MAC, block indent |2-, zero-MAC fallback, truncated YAML, and all fail-closed conflicts"
	else
		bad "sriov-vf-vlan (#18582): parser cases failed:$fails"
	fi
}

test_check_wan_vf_vlan_zero_end_to_end_18582() {
	local d fails="" rc out err
	d=$(mktemp -d)

	_run_vf_case() {
		local _vf_case="$1"; shift
		(
			set -euo pipefail
			local log="$d/${_vf_case}.calls"
			incus() {
				printf 'incus %s\n' "$*" >>"$log"
				if [[ "$1" == "remote" && "$2" == "get-default" ]]; then
					case "$_vf_case" in
					bare-default-udp) printf 'udp\n' ;;
					*) printf 'local\n' ;;
					esac
					return 0
				fi
				if [[ "$1" == "remote" && "$2" == "list" ]]; then
					cat <<'CSV'
local (current),unix://,incus,file access,NO,YES,NO
myunix,unix://,incus,file access,NO,NO,NO
udp,https://172.16.100.103:8443,incus,tls,NO,NO,NO
aliasfail,https://172.16.100.109:8443,incus,tls,NO,NO,NO
CSV
					return 0
				fi
				[[ "$1" == "config" && "$2" == "show" && "$3" == "--expanded" ]] || return 1
				local inst="$4"
				case "$_vf_case:$inst" in
				clean-untagged:udp:fw0|clean-vlan0:udp:fw0|stale-vlan80:udp:fw0|stale-vlan80-qos0:udp:fw0|iplink-fail:udp:fw0|iplink-empty:udp:fw0|local-clean:xpf-fw0|local-explicit:local:xpf-fw0|bare-default-udp:xpf-udp-fw0|unix-remote:myunix:xpf-fw0|fallback-url-host:aliasfail:xpf-fw0|vf-mac-mismatch:udp:fw0)
					cat <<'YAML'
architecture: x86_64
config:
  volatile.wan-vf.hwaddr: 10:66:6a:11:22:33
  volatile.wan-vf.last_state.vf.id: "0"
devices:
  wan-vf:
    nictype: sriov
    parent: mlx0
    security.mac_filtering: "false"
    type: nic
    vlan: "0"
YAML
					;;
				clean-no-cfg-vlan:udp:fw0)
					cat <<'YAML'
architecture: x86_64
config:
  volatile.wan-vf.hwaddr: 10:66:6a:11:22:33
  volatile.wan-vf.last_state.vf.id: "0"
devices:
  wan-vf:
    nictype: sriov
    parent: mlx0
    security.mac_filtering: "false"
    type: nic
YAML
					;;
				mac-only-stale:udp:fw0)
					cat <<'YAML'
architecture: x86_64
config:
  volatile.wan-vf.hwaddr: 10:66:6a:aa:bb:cc
devices:
  wan-vf:
    nictype: sriov
    parent: mlx0
    type: nic
    vlan: "0"
YAML
					;;
				bridge-only:local-fw0)
					cat <<'YAML'
architecture: x86_64
config:
  limits.cpu: "4"
devices:
  eth0:
    network: incusbr0
    type: nic
  wan-vf:
    network: xpf-wan-br
    type: nic
YAML
					;;
				no-wan-vf:local-fw0)
					cat <<'YAML'
architecture: x86_64
config:
  limits.cpu: "4"
devices:
  eth0:
    network: incusbr0
    type: nic
YAML
					;;
				config-fail:udp:fw0)
					return 1
					;;
				config-truncated:udp:fw0)
					cat <<'YAML'
architecture: x86_64
config:
  limits.cpu: "6"
YAML
					;;
				parent-missing:udp:fw0)
					cat <<'YAML'
architecture: x86_64
config:
  volatile.wan-vf.hwaddr: 10:66:6a:11:22:33
  volatile.wan-vf.last_state.vf.id: "0"
devices:
  wan-vf:
    nictype: sriov
    type: nic
    vlan: "0"
YAML
					;;
				parent-leading-dash:udp:fw0)
					cat <<'YAML'
architecture: x86_64
config:
  volatile.wan-vf.hwaddr: 10:66:6a:11:22:33
  volatile.wan-vf.last_state.vf.id: "0"
devices:
  wan-vf:
    nictype: sriov
    parent: -mlx0
    type: nic
    vlan: "0"
YAML
					;;
				vf-unidentified:udp:fw0)
					cat <<'YAML'
architecture: x86_64
config:
  limits.cpu: "6"
devices:
  wan-vf:
    nictype: sriov
    parent: mlx0
    type: nic
    vlan: "0"
YAML
					;;
				multi-asymmetric:udp:fw0)
					cat <<'YAML'
architecture: x86_64
config:
  volatile.wan-vf.hwaddr: 10:66:6a:11:22:33
  volatile.wan-vf.last_state.vf.id: "0"
devices:
  wan-vf:
    nictype: sriov
    parent: mlx0
    type: nic
    vlan: "0"
YAML
					;;
				multi-asymmetric:udp:fw1)
					cat <<'YAML'
architecture: x86_64
config:
  volatile.wan-vf.hwaddr: 10:66:6a:77:88:99
  volatile.wan-vf.last_state.vf.id: "1"
devices:
  wan-vf:
    nictype: sriov
    parent: mlx0
    type: nic
    vlan: "0"
YAML
					;;
				*) return 1 ;;
				esac
			}
			ssh() {
				printf 'ssh %s\n' "$*" >>"$log"
				case "$_vf_case" in
				clean-untagged|clean-no-cfg-vlan|bare-default-udp)
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 0     link/ether 10:66:6a:11:22:33 brd ff:ff:ff:ff:ff:ff, spoof checking off, link-state auto, trust on\n'
					;;
				fallback-url-host)
					if [[ "$*" == *"-- aliasfail "* ]]; then
						return 255
					fi
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 0     link/ether 10:66:6a:11:22:33 brd ff:ff:ff:ff:ff:ff, spoof checking off, trust on\n'
					;;
				clean-vlan0)
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 0     link/ether 10:66:6a:11:22:33 brd ff:ff:ff:ff:ff:ff, vlan 0, spoof checking off, link-state auto, trust on\n'
					;;
				stale-vlan80)
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 0     link/ether 10:66:6a:11:22:33 brd ff:ff:ff:ff:ff:ff, vlan 80, spoof checking off, link-state auto, trust on\n'
					;;
				stale-vlan80-qos0)
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 0     MAC 10:66:6a:11:22:33, vlan 80 qos 0, spoof checking off, link-state auto, trust on\n'
					;;
				vf-mac-mismatch)
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 0     link/ether de:ad:be:ef:00:99 brd ff:ff:ff:ff:ff:ff, spoof checking off, trust on\n'
					;;
				mac-only-stale)
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 2     link/ether 10:66:6a:aa:bb:cc brd ff:ff:ff:ff:ff:ff, vlan 80 qos 0, spoof checking off, link-state auto, trust on\n'
					;;
				multi-asymmetric)
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 0     link/ether 10:66:6a:11:22:33 brd ff:ff:ff:ff:ff:ff, spoof checking off, trust on\n    vf 1     link/ether 10:66:6a:77:88:99 brd ff:ff:ff:ff:ff:ff, vlan 80, spoof checking off, trust on\n'
					;;
				iplink-fail)
					return 1
					;;
				iplink-empty)
					return 0
					;;
				*) return 99 ;;
				esac
			}
			ip() {
				printf 'ip %s\n' "$*" >>"$log"
				case "$_vf_case" in
				local-clean|local-explicit|unix-remote)
					printf '4: mlx0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    vf 0     link/ether 10:66:6a:11:22:33 brd ff:ff:ff:ff:ff:ff, spoof checking off, trust on\n'
					;;
				*) return 99 ;;
				esac
			}
			unset SRIOV_WAN_PARENT SRIOV_PARENT
			deploy_check_wan_vf_vlan_zero "$@"
		) >"$d/${_vf_case}.out" 2>"$d/${_vf_case}.err"
	}

	# (a) VF with no vlan tag (clean vlan 0) -> PASS, ssh carries ConnectTimeout + --
	rc=0; _run_vf_case clean-untagged udp:fw0 || rc=$?
	if (( rc != 0 )) || ! grep -q '^ssh -n -o BatchMode=yes -o ConnectTimeout=10 -- udp ip link show dev mlx0$' "$d/clean-untagged.calls"; then
		fails+=" a-untagged(rc=$rc)"
	fi

	# (b) VF with explicit vlan 0 -> PASS
	rc=0; _run_vf_case clean-vlan0 udp:fw0 || rc=$?
	(( rc == 0 )) || fails+=" b-vlan0(rc=$rc)"

	# Clean VF whose device config omits vlan=0 -> PASS + warning
	rc=0; _run_vf_case clean-no-cfg-vlan udp:fw0 || rc=$?
	if (( rc != 0 )) || ! grep -q 'omits vlan=0' "$d/clean-no-cfg-vlan.err"; then
		fails+=" clean-warn(rc=$rc)"
	fi

	# (c) VF with stale vlan 80 -> FAIL closed with ABORT_CAUSE=sriov-vf-vlan:
	rc=0; _run_vf_case stale-vlan80 udp:fw0 || rc=$?
	err=$(cat "$d/stale-vlan80.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"vlan=80"* || "$err" != *"(#18582)"* ]]; then
		fails+=" c-vlan80(rc=$rc)"
	fi

	# (d) VF with vlan 80 qos 0 -> FAIL closed with ABORT_CAUSE=sriov-vf-vlan:
	rc=0; _run_vf_case stale-vlan80-qos0 udp:fw0 || rc=$?
	err=$(cat "$d/stale-vlan80-qos0.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"vlan=80"* || "$err" != *"(#18582)"* ]]; then
		fails+=" d-vlan80-qos0(rc=$rc)"
	fi

	# VF-ID + mismatched/absent MAC -> FAIL closed (never silently passes on vf_id alone)
	rc=0; _run_vf_case vf-mac-mismatch udp:fw0 || rc=$?
	err=$(cat "$d/vf-mac-mismatch.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"parse=failed"* ]]; then
		fails+=" vf-mac-mismatch(rc=$rc)"
	fi

	# MAC-only match (no volatile.wan-vf.last_state.vf.id) with stale vlan 80 -> FAIL closed
	rc=0; _run_vf_case mac-only-stale udp:fw0 || rc=$?
	err=$(cat "$d/mac-only-stale.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"vf=2,vlan=80"* ]]; then
		fails+=" mac-only-stale(rc=$rc)"
	fi

	# (e) Non-SR-IOV / bridge-only VM and VM without wan-vf -> clean no-op PASS, no ssh/ip invoked
	rc=0; _run_vf_case bridge-only local-fw0 || rc=$?
	if (( rc != 0 )) || grep -qE '^(ssh|ip) ' "$d/bridge-only.calls"; then
		fails+=" e-bridge-only(rc=$rc)"
	fi
	rc=0; _run_vf_case no-wan-vf local-fw0 || rc=$?
	if (( rc != 0 )) || grep -qE '^(ssh|ip) ' "$d/no-wan-vf.calls"; then
		fails+=" e-no-wan-vf(rc=$rc)"
	fi

	# Local host resolution: bare local default, explicit local:<vm>, and unix:// remote all use local `ip`, never `ssh`
	rc=0; _run_vf_case local-clean xpf-fw0 || rc=$?
	if (( rc != 0 )) || ! grep -q '^ip link show dev mlx0$' "$d/local-clean.calls" || grep -q '^ssh ' "$d/local-clean.calls"; then
		fails+=" local-clean(rc=$rc)"
	fi
	rc=0; _run_vf_case local-explicit local:xpf-fw0 || rc=$?
	if (( rc != 0 )) || ! grep -q '^ip link show dev mlx0$' "$d/local-explicit.calls" || grep -q '^ssh ' "$d/local-explicit.calls"; then
		fails+=" local-explicit(rc=$rc)"
	fi
	rc=0; _run_vf_case unix-remote myunix:xpf-fw0 || rc=$?
	if (( rc != 0 )) || ! grep -q '^ip link show dev mlx0$' "$d/unix-remote.calls" || grep -q '^ssh ' "$d/unix-remote.calls"; then
		fails+=" unix-remote(rc=$rc)"
	fi

	# Bare <vm> when `incus remote get-default` is non-local (`udp`) uses SSH to `udp`
	rc=0; _run_vf_case bare-default-udp xpf-udp-fw0 || rc=$?
	if (( rc != 0 )) || ! grep -q '^ssh -n -o BatchMode=yes -o ConnectTimeout=10 -- udp ip link show dev mlx0$' "$d/bare-default-udp.calls" || grep -q '^ip ' "$d/bare-default-udp.calls"; then
		fails+=" bare-default-udp(rc=$rc)"
	fi

	# Remote whose name is not an SSH alias falls back to hostname from `incus remote list` URL
	rc=0; _run_vf_case fallback-url-host aliasfail:xpf-fw0 || rc=$?
	if (( rc != 0 )) || ! grep -q '^ssh -n -o BatchMode=yes -o ConnectTimeout=10 -- 172\.16\.100\.109 ip link show dev mlx0$' "$d/fallback-url-host.calls"; then
		fails+=" fallback-url-host(rc=$rc)"
	fi

	# (f) Fail-closed branches: ip link unreadable/empty, incus config unreadable/truncated, parent missing/dash, vf unidentified
	rc=0; _run_vf_case iplink-fail udp:fw0 || rc=$?
	err=$(cat "$d/iplink-fail.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"ip_link=unreadable"* ]]; then
		fails+=" f-iplink-fail(rc=$rc)"
	fi
	rc=0; _run_vf_case iplink-empty udp:fw0 || rc=$?
	err=$(cat "$d/iplink-empty.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"ip_link=unreadable"* ]]; then
		fails+=" f-iplink-empty(rc=$rc)"
	fi
	rc=0; _run_vf_case config-fail udp:fw0 || rc=$?
	err=$(cat "$d/config-fail.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"config=unreadable"* ]]; then
		fails+=" f-config-fail(rc=$rc)"
	fi
	rc=0; _run_vf_case config-truncated udp:fw0 || rc=$?
	err=$(cat "$d/config-truncated.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"config=unparseable"* ]]; then
		fails+=" f-config-truncated(rc=$rc)"
	fi
	rc=0; _run_vf_case parent-missing udp:fw0 || rc=$?
	err=$(cat "$d/parent-missing.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"parent=missing"* ]]; then
		fails+=" f-parent-missing(rc=$rc)"
	fi
	rc=0; _run_vf_case parent-leading-dash udp:fw0 || rc=$?
	err=$(cat "$d/parent-leading-dash.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"parent=-mlx0"* ]]; then
		fails+=" f-parent-dash(rc=$rc)"
	fi
	rc=0; _run_vf_case vf-unidentified udp:fw0 || rc=$?
	err=$(cat "$d/vf-unidentified.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$err" != *"vf=unidentified"* ]]; then
		fails+=" f-vf-unidentified(rc=$rc)"
	fi

	# Multi-node asymmetric: fw0 clean, fw1 stale vlan 80 -> FAIL closed naming only fw1
	rc=0; _run_vf_case multi-asymmetric udp:fw0 udp:fw1 || rc=$?
	err=$(cat "$d/multi-asymmetric.err")
	if (( rc == 0 )) || [[ "$err" != *"ABORT_CAUSE=sriov-vf-vlan: udp:fw1(parent=mlx0,vf=1,vlan=80) (#18582)"* ]]; then
		fails+=" multi-asymmetric(rc=$rc)"
	fi

	unset -f _run_vf_case
	if [[ -z "$fails" ]]; then
		ok "sriov-vf-vlan (#18582): deploy_check_wan_vf_vlan_zero handles clean, vlan 0, vlan 80, vlan 80 qos 0, MAC mismatch, bridge-only, local:/default-remote/unix://, URL fallback, and all fail-closed branches"
	else
		bad "sriov-vf-vlan (#18582): end-to-end check failed:$fails"
	fi
	rm -rf "$d"
}

test_sriov_wan_vf_wiring_and_gate_cell_18582() {
	local d fails="" cs="$SCRIPT_DIR/cluster-setup.sh" tc="$SCRIPT_DIR/test-connectivity.sh"
	local create_body cmd_deploy_body tc_body cell_src preflight_src out row rc
	local wan_add_block preflight_line inv_line start_line cell_line end_line
	d=$(mktemp -d)

	# (g) cluster-setup.sh attaches vlan=0 on wan-vf in create_vm
	create_body=$(awk '/^create_vm\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	wan_add_block=$(awk '/incus config device add.*wan-vf/{f=1} f{print; if ($0 !~ /\\$/) exit}' <<<"$create_body")
	if [[ "$wan_add_block" != *"nictype=sriov"* || "$wan_add_block" != *"vlan=0"* || "$wan_add_block" != *"security.mac_filtering=false"* ]]; then
		fails+=" create_vm-wan-vf-vlan0(${wan_add_block})"
	fi
	grep -Fq 'deploy_check_wan_vf_vlan_zero "$(r "$vm")"' <<<"$create_body" || fails+=" create_vm-post-check"

	# cmd_deploy wires deploy_sriov_wan_vf_preflight before deploy_manifest_invalidate
	cmd_deploy_body=$(awk '/^cmd_deploy\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	preflight_line=$(grep -n 'deploy_sriov_wan_vf_preflight "\$target"' <<<"$cmd_deploy_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	inv_line=$(grep -n 'deploy_manifest_invalidate' <<<"$cmd_deploy_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	[[ -n "$preflight_line" && -n "$inv_line" && preflight_line -lt inv_line ]] || fails+=" cmd_deploy-preflight-order"
	grep -Fq 'check-sriov-vf)  cmd_check_sriov_vf "${2:-all}" ;;' "$cs" || fails+=" check-sriov-vf-cmd"

	# test-connectivity.sh wires wan_vf_vlan_cell between F-158 START and END probes
	tc_body=$(awk '/^test_cluster\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$tc")
	start_line=$(grep -n 'xpf_assert_cluster_lock_idle "start"' <<<"$tc_body" | head -1 | cut -d: -f1)
	cell_line=$(grep -n 'wan_vf_vlan_cell' <<<"$tc_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	end_line=$(grep -n 'xpf_assert_cluster_lock_idle "end"' <<<"$tc_body" | head -1 | cut -d: -f1)
	[[ -n "$start_line" && -n "$cell_line" && -n "$end_line" && start_line -lt cell_line && cell_line -lt end_line ]] || fails+=" tc-cell-order"

	# Behavioral test of real deploy_sriov_wan_vf_preflight from cluster-setup.sh
	preflight_src=$(awk '/^deploy_sriov_wan_vf_preflight\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	rc=0
	(
		vm_name() { printf 'fw%s\n' "$1"; }; r() { printf 'udp:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_check_wan_vf_vlan_zero() { echo "CALLED $*" >"$d/pf.called"; return 1; }
		eval "$preflight_src"
		XPF_CHECK_SRIOV_WAN_VF=0 deploy_sriov_wan_vf_preflight all
	) >/dev/null 2>&1 || rc=$?
	(( rc == 0 )) && [[ ! -e "$d/pf.called" ]] || fails+=" preflight-disabled(rc=$rc)"

	rc=0
	(
		vm_name() { printf 'fw%s\n' "$1"; }; r() { printf 'udp:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_check_wan_vf_vlan_zero() { printf '%s\n' "$*" >"$d/pf.ok"; return 0; }
		eval "$preflight_src"
		deploy_sriov_wan_vf_preflight all
	) >/dev/null 2>&1 || rc=$?
	(( rc == 0 )) && [[ "$(cat "$d/pf.ok" 2>/dev/null)" == "udp:fw0 udp:fw1" ]] || fails+=" preflight-pass(rc=$rc)"

	rc=0
	(
		vm_name() { printf 'fw%s\n' "$1"; }; r() { printf 'udp:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_check_wan_vf_vlan_zero() { return 1; }
		eval "$preflight_src"
		deploy_sriov_wan_vf_preflight 0
	) >"$d/pf-fail.out" 2>"$d/pf-fail.err" || rc=$?
	(( rc != 0 )) && grep -q 'SR-IOV WAN VF host port VLAN preflight failed (#18582)' "$d/pf-fail.err" || fails+=" preflight-fail(rc=$rc)"

	# Behavioral test of real wan_vf_vlan_cell + harness_adapt_smoke_cells VOID & FAIL precedence
	cell_src=$(awk '/^wan_vf_vlan_cell\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$tc")
	out=$(
		FW0=udp:fw0 FW1=udp:fw1 PASS=0 FAIL=0 SKIP=0 VOID=0
		pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
		skip() { echo "  SKIP  $*"; SKIP=$((SKIP + 1)); }
		void() { echo "  VOID  $*"; VOID=$((VOID + 1)); }
		deploy_check_wan_vf_vlan_zero() { echo "ok"; return 0; }
		eval "$cell_src"
		XPF_CHECK_SRIOV_WAN_VF=1 wan_vf_vlan_cell
		XPF_CHECK_SRIOV_WAN_VF=0 wan_vf_vlan_cell
		printf 'COUNTS %s %s %s\n' "$PASS" "$SKIP" "$VOID"
	)
	[[ "$out" == *"COUNTS 1 1 0"* ]] || fails+=" cell-pass-skip($out)"

	(
		FW0=udp:fw0 FW1=udp:fw1 PASS=0 FAIL=0 SKIP=0 VOID=0
		pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
		void() { echo "  VOID  $*"; VOID=$((VOID + 1)); }
		deploy_check_wan_vf_vlan_zero() {
			printf 'VOID: SR-IOV WAN VF on udp:fw0 (mlx0 vf 0) carries stale non-zero host port VLAN 80 (#18582)\n' >&2
			printf 'ABORT_CAUSE=sriov-vf-vlan: udp:fw0(parent=mlx0,vf=0,vlan=80) (#18582)\n' >&2
			return 1
		}
		eval "$cell_src"
		wan_vf_vlan_cell
		printf '  Results: 3 passed, 0 failed, 0 skipped\n'
	) >"$d/vf-void.log" 2>&1
	row=$(bash -c 'source "$1"; harness_adapt_smoke_cells 2 "$2"' _ "$SCRIPT_DIR/harness-result.sh" "$d/vf-void.log" 2>/dev/null | tail -1)
	if [[ "$row" != VOID$'\t'* || "$row" != *"ABORT_CAUSE=sriov-vf-vlan:"* || "$row" != *"(#18582)"* ]]; then
		fails+=" smoke-cells-void($row)"
	fi

	sed 's/3 passed, 0 failed/2 passed, 1 failed/' "$d/vf-void.log" >"$d/vf-fail-and-void.log"
	row=$(bash -c 'source "$1"; harness_adapt_smoke_cells 1 "$2"' _ "$SCRIPT_DIR/harness-result.sh" "$d/vf-fail-and-void.log" 2>/dev/null | tail -1)
	if [[ "$row" != FAIL$'\t'* ]]; then
		fails+=" smoke-cells-fail-precedence($row)"
	fi

	if [[ -z "$fails" ]]; then
		ok "sriov-vf-vlan (#18582): cluster-setup.sh (vlan=0, preflight, check-sriov-vf), test-connectivity.sh cell, and smoke-cells VOID/FAIL-precedence wire cleanly"
	else
		bad "sriov-vf-vlan (#18582): wiring/gate cell check failed:$fails"
	fi
	rm -rf "$d"
}

# ── #18991: 5-way control-link key-ID parity helper & preflight ─────────

test_key_id_derivation_and_active_json_parser_18991() {
	local d fails="" key key2 expect_id expect_id2 got err rc
	d=$(mktemp -d)
	mkdir -m 0700 "$d/keys"
	key="K8vQ2mNpX7rT4wYz9bCdEfGhIjKlMnOpQrStUvWx01="
	key2="Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gF9eD8cB7aA65="

	# Independent reference vector matching pkg/cluster/control_key_rotation.go
	expect_id=$(python3 -I -c 'import hashlib, hmac, sys; print(hmac.new(sys.argv[1].encode(), b"xpf cluster control-link key-id v1", hashlib.sha256).hexdigest()[:8])' "$key")
	expect_id2=$(python3 -I -c 'import hashlib, hmac, sys; print(hmac.new(sys.argv[1].encode(), b"xpf cluster control-link key-id v1", hashlib.sha256).hexdigest()[:8])' "$key2")

	# 1. Host key file: valid (with and without trailing newline), symlink, open-perms, missing, redacted, placeholder, bad bytes
	printf '%s\n' "$key" >"$d/keys/ok.key"; chmod 0600 "$d/keys/ok.key"
	got=$(deploy_cluster_auth_key_id "$d/keys/ok.key" 2>"$d/h.err") || fails+=" host-ok-rc"
	[[ "$got" == "$expect_id" && ! -s "$d/h.err" && "$got" != *"$key"* ]] || fails+=" host-ok(got=$got,want=$expect_id)"

	printf '%s' "$key" >"$d/keys/nonl.key"; chmod 0600 "$d/keys/nonl.key"
	got=$(deploy_cluster_auth_key_id "$d/keys/nonl.key" 2>/dev/null) || fails+=" host-nonl-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" host-nonl(got=$got)"

	ln -s "$d/keys/ok.key" "$d/keys/sym.key"
	err=$(deploy_cluster_auth_key_id "$d/keys/sym.key" 2>&1) && fails+=" host-sym-accepted"
	[[ "$err" == "symlink" && "$err" != *"$key"* ]] || fails+=" host-sym-err($err)"

	cp "$d/keys/ok.key" "$d/keys/open.key"; chmod 0644 "$d/keys/open.key"
	err=$(deploy_cluster_auth_key_id "$d/keys/open.key" 2>&1) && fails+=" host-open-accepted"
	[[ "$err" == "open-perms" && "$err" != *"$key"* ]] || fails+=" host-open-err($err)"

	err=$(deploy_cluster_auth_key_id "$d/keys/absent.key" 2>&1) && fails+=" host-missing-accepted"
	[[ "$err" == "missing" ]] || fails+=" host-missing-err($err)"

	local red
	for red in "##SECRET-DATA##" "<redacted>" '$9$SpRrMLYgaZDirexdwgUDzFn9uO1RhlKW'; do
		printf '%s\n' "$red" >"$d/keys/red.key"; chmod 0600 "$d/keys/red.key"
		err=$(deploy_cluster_auth_key_id "$d/keys/red.key" 2>&1) && fails+=" host-redacted($red)"
		[[ "$err" == "redacted" && "$err" != *"$red"* ]] || fails+=" host-redacted-err($red:$err)"
	done

	printf '%s\n' "$DEPLOY_CLUSTER_KEY_TOKEN" >"$d/keys/tok.key"; chmod 0600 "$d/keys/tok.key"
	err=$(deploy_cluster_auth_key_id "$d/keys/tok.key" 2>&1) && fails+=" host-tok-accepted"
	[[ "$err" == "placeholder" ]] || fails+=" host-tok-err($err)"

	printf 'shortkey\n' >"$d/keys/short.key"; chmod 0600 "$d/keys/short.key"
	err=$(deploy_cluster_auth_key_id "$d/keys/short.key" 2>&1) && fails+=" host-short-accepted"
	[[ "$err" == "invalid" ]] || fails+=" host-short-err($err)"

	# 2. active.json parser: realistic enveloped ConfigTree with real slotted body-sha256, siblings, Children:null, KeysQuoted, unquoted, legacy, packed, chained, multiple chassis blocks
	cat >"$d/active-body.json" <<EOF
{
  "Children": [
    {
      "Keys": ["system"],
      "Children": [
        {"Keys": ["host-name", "fw0"], "Children": null, "IsLeaf": true},
        {"Keys": ["ntp"], "Children": [{"Keys": ["authentication-key", "1", "type", "md5", "value", "${key2}"], "Children": null, "IsLeaf": true}]}
      ]
    },
    {
      "Keys": ["groups"],
      "Children": [
        {"Keys": ["node0"], "Children": [{"Keys": ["chassis"], "Children": [{"Keys": ["cluster"], "Children": [{"Keys": ["authentication-key", "${key2}"], "IsLeaf": true}]}]}]}
      ]
    },
    {
      "Keys": ["protocols"],
      "Children": [
        {"Keys": ["bgp"], "Children": [{"Keys": ["authentication-key", "${key2}"], "IsLeaf": true}]}
      ]
    },
    {
      "Keys": ["chassis"],
      "Children": [
        {
          "Keys": ["cluster"],
          "Children": [
            {"Keys": ["cluster-id", "22"], "Children": null, "IsLeaf": true},
            {"Keys": ["authentication-key", "${key2}"], "Children": null, "IsLeaf": true, "Inactive": true},
            {"Keys": ["additional-authentication-key", "${key2}"], "Children": null, "IsLeaf": true},
            {"Keys": ["authentication-key", "${key}"], "Children": null, "IsLeaf": true, "KeysQuoted": [false, true]},
            {"Keys": ["reth-count", "2"], "Children": null, "IsLeaf": true}
          ]
        }
      ]
    }
  ]
}
EOF
	# Compute real #9898 F-035 slotted header+body SHA-256 matching pkg/configstore/envelope.go
	python3 -I - "$d/active-body.json" "$d/active-enveloped-quoted.json" <<'PY'
import hashlib, sys
body = open(sys.argv[1], "rb").read()
base = b"#xpf-config-envelope v=2 writer=0.1.0-test ast=1 min-reader=1 rollback-fmt=1 committed=1 body-sha256="
slotted = base + (b"0" * 64) + b"\n"
digest = hashlib.sha256(slotted + body).hexdigest().encode("ascii")
open(sys.argv[2], "wb").write(base + digest + b"\n" + body)
PY
	got=$(deploy_parse_active_config_key_id "$d/active-enveloped-quoted.json" 2>"$d/a.err") || fails+=" active-enveloped-quoted-rc"
	[[ "$got" == "$expect_id" && ! -s "$d/a.err" && "$got" != *"$key"* ]] || fails+=" active-enveloped-quoted(got=$got)"

	# v=1 envelope omitting committed= (migration rule C3) and body-sha256 succeeds
	got=$(printf '#xpf-config-envelope v=1 writer=0.1.0 ast=1 min-reader=1 rollback-fmt=1\n{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","%s"],"IsLeaf":true}]}]}]}\n' "$key" | deploy_parse_active_config_key_id 2>/dev/null) || fails+=" active-v1-legacy-env-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-v1-legacy-env(got=$got)"

	# Legacy non-enveloped unquoted active.json via stdin
	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]}]}
EOF
	) || fails+=" active-unquoted-legacy-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-unquoted-legacy(got=$got)"

	# Packed #6672 forms and chained flat-set #8939 forms in active.json
	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[{"Keys":["chassis","cluster"],"Children":[{"Keys":["authentication-key"],"Children":[{"Keys":["${key}"],"IsLeaf":true}]}]}]}
EOF
	) || fails+=" active-packed-childval-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-packed-childval(got=$got)"

	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[{"Keys":["chassis","cluster","cluster-id","22","authentication-key","${key}"],"IsLeaf":true}]}
EOF
	) || fails+=" active-packed-root-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-packed-root(got=$got)"

	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster","cluster-id","22","authentication-key","${key}"],"IsLeaf":true}]}]}
EOF
	) || fails+=" active-packed-cluster-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-packed-cluster(got=$got)"

	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["cluster-id","22","authentication-key","${key}"],"IsLeaf":true}]}]}]}
EOF
	) || fails+=" active-packed-child-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-packed-child(got=$got)"

	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["cluster-id","22"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]}]}]}
EOF
	) || fails+=" active-chained-8939-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-chained-8939(got=$got)"

	# Deeply chained #8939 promotable leaves (`cluster-id` -> `node` -> `authentication-key`) succeed
	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["cluster-id","22"],"Children":[{"Keys":["node","0"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]}]}]}]}
EOF
	) || fails+=" active-chained-8939-deep-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-chained-8939-deep(got=$got)"

	# Seat 2 MAJOR 1: valueless `authentication-key` on `cluster` / `chassis cluster` Keys must NOT steal sibling child ("cluster-id") as key value
	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster","authentication-key"],"Children":[{"Keys":["cluster-id","22"],"IsLeaf":true}]}]}]}
EOF
	) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" ]] || fails+=" active-cluster-valueless-authkey(rc=$rc,err=$err)"

	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<EOF
{"Children":[{"Keys":["chassis","cluster","authentication-key"],"Children":[{"Keys":["cluster-id","22"],"IsLeaf":true}]}]}
EOF
	) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" ]] || fails+=" active-chassis-cluster-valueless-authkey(rc=$rc,err=$err)"

	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster","authentication-key"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]}]}
EOF
	) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" && "$err" != *"$key"* ]] || fails+=" active-cluster-valueless-authkey-before-child(rc=$rc,err=$err)"

	# Seat 2 MAJOR 2: #8939 leaf promotion strictly gated on single-statement promotable schema leaves
	# (never promote under `control-ports`, unknown container keywords, or packed multi-statement children len(stmts) > 1)
	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["control-ports"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]}]}]}
EOF
	) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" && "$err" != *"$key"* ]] || fails+=" active-no-promote-control-ports(rc=$rc,err=$err)"

	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["unknown-stanza"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]}]}]}
EOF
	) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" && "$err" != *"$key"* ]] || fails+=" active-no-promote-unknown(rc=$rc,err=$err)"

	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<EOF
{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["cluster-id","22","node","0"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]}]}]}
EOF
	) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" && "$err" != *"$key"* ]] || fails+=" active-no-promote-packed-multi(rc=$rc,err=$err)"

	# Multiple active top-level chassis blocks match compileChassis:
	# - later device-map-only chassis block (no cluster) preserves prior cluster key
	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[
  {"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]},
  {"Keys":["chassis"],"Children":[{"Keys":["device-map"],"Children":[{"Keys":["unmapped-interface-policy","ignore"],"IsLeaf":true}]}]}
]}
EOF
	) || fails+=" active-chassis-devmap-keep-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-chassis-devmap-keep(got=$got)"

	# - later chassis block WITH a cluster stanza replaces cluster last-wins
	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[
  {"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]},
  {"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","${key2}"],"IsLeaf":true}]}]}
]}
EOF
	) || fails+=" active-chassis-lastwins-rc"
	[[ "$got" == "$expect_id2" ]] || fails+=" active-chassis-lastwins(got=$got)"

	# - later chassis block with unkeyed cluster replaces prior cluster -> missing
	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<EOF
{"Children":[
  {"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]},
  {"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["cluster-id","22"],"IsLeaf":true}]}]}
]}
EOF
	) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" ]] || fails+=" active-chassis-unkeyed-replace(rc=$rc,err=$err)"

	# Inactive chassis block ignored while active second chassis block succeeds
	got=$(deploy_parse_active_config_key_id <<EOF
{"Children":[
  {"Keys":["chassis"],"Inactive":true,"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","${key2}"],"IsLeaf":true}]}]},
  {"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","${key}"],"IsLeaf":true}]}]}
]}
EOF
	) || fails+=" active-inactive-skip-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" active-inactive-skip(got=$got)"

	# Conflicting duplicate active authentication-key inside the SAME cluster block -> ambiguous, zero secret leak
	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<EOF
{"Children":[
  {"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[
    {"Keys":["authentication-key","${key}"],"IsLeaf":true},
    {"Keys":["authentication-key","${key2}"],"IsLeaf":true}
  ]}]}
]}
EOF
	) || rc=$?
	if (( rc == 0 )) || [[ "$err" != "ambiguous" || "$err" == *"$key"* || "$err" == *"$key2"* ]]; then
		fails+=" active-ambiguous(rc=$rc,err=$err)"
	fi

	# Missing authentication-key stanza -> missing
	rc=0
	err=$(deploy_parse_active_config_key_id 2>&1 <<<'{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["cluster-id","1"],"IsLeaf":true}]}]}]}') || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" ]] || fails+=" active-missing(rc=$rc,err=$err)"

	# Malformed JSON, null, array, unknown top-level key, bad envelopes (bad committed=, unsupported v/min-reader/ast/rollback-fmt, tampered body-sha256) -> malformed
	local ok_body
	ok_body=$(printf '{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","%s"],"IsLeaf":true}]}]}]}\n' "$key")
	local bad_json
	for bad_json in '{truncated' 'null' '[]' '{"bogus":{}}' '#xpf-config-envelope v=2' '#bad-header\n{}'; do
		rc=0
		err=$(printf '%b' "$bad_json" | deploy_parse_active_config_key_id 2>&1) || rc=$?
		(( rc != 0 )) && [[ "$err" == "malformed" ]] || fails+=" active-malformed($bad_json:rc=$rc,err=$err)"
	done
	local bad_env
	for bad_env in \
		"#xpf-config-envelope v=2 writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=2" \
		"#xpf-config-envelope v=2 writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=false" \
		"#xpf-config-envelope v=2 writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=" \
		"#xpf-config-envelope v=99 writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=1" \
		"#xpf-config-envelope v=2 writer=dev ast=1 min-reader=99 rollback-fmt=1 committed=1" \
		"#xpf-config-envelope v=2 writer=dev ast=2 min-reader=1 rollback-fmt=1 committed=1" \
		"#xpf-config-envelope v=2 writer=dev ast=1 min-reader=1 rollback-fmt=2 committed=1" \
		"#xpf-config-envelope v=2 writer=dev rollback-fmt=1 committed=1" \
		"#xpf-config-envelope v=2 bogus-no-eq ast=1 rollback-fmt=1 committed=1" \
		"#xpf-config-envelope v=2 writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=1 body-sha256=short" \
		"#xpf-config-envelope v=2 writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=1 body-sha256=0000000000000000000000000000000000000000000000000000000000000000" \
		"#xpf-config-envelope v=٢ writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=1" \
		"#xpf-config-envelope v=2 writer=dev ast=١ min-reader=1 rollback-fmt=1 committed=1" \
		"#xpf-config-envelope v=² writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=1" \
		"#xpf-config-envelope v=2 writer=dev ast=¹ min-reader=1 rollback-fmt=1 committed=1"; do
		rc=0
		err=$(printf '%s\n%s' "$bad_env" "$ok_body" | deploy_parse_active_config_key_id 2>&1) || rc=$?
		(( rc != 0 )) && [[ "$err" == "malformed" && "$err" != *"$key"* ]] || fails+=" active-bad-env($bad_env:rc=$rc,err=$err)"
	done

	# Tampered body on a validly signed envelope -> malformed
	sed 's/"reth-count", "2"/"reth-count", "3"/' "$d/active-enveloped-quoted.json" >"$d/active-tampered.json"
	rc=0; err=$(deploy_parse_active_config_key_id "$d/active-tampered.json" 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "malformed" && "$err" != *"$key"* ]] || fails+=" active-tampered-sha(rc=$rc,err=$err)"

	# committed=0 envelope -> uncommitted
	rc=0
	err=$(printf '#xpf-config-envelope v=2 writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=0\n%s' "$ok_body" | deploy_parse_active_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "uncommitted" && "$err" != *"$key"* ]] || fails+=" active-uncommitted(rc=$rc,err=$err)"

	# Encrypted active.json -> encrypted
	rc=0
	err=$(printf '{"format":"xpf-master-password-v1","prf":"sha256","salt":"aa","nonce":"bb","data":"cc"}\n' | deploy_parse_active_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "encrypted" ]] || fails+=" active-encrypted(rc=$rc,err=$err)"

	# Redacted markers in active.json -> redacted (never hashed!)
	for red in "##SECRET-DATA##" "<redacted>" '$9$SpRrMLYgaZDirexdwgUDzFn9uO1RhlKW'; do
		rc=0
		err=$(printf '{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","%s"],"IsLeaf":true}]}]}]}\n' "$red" | deploy_parse_active_config_key_id 2>&1) || rc=$?
		(( rc != 0 )) && [[ "$err" == "redacted" && "$err" != *"$red"* ]] || fails+=" active-redacted($red:rc=$rc,err=$err)"
	done

	# Placeholder token in active.json -> placeholder
	rc=0
	err=$(printf '{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","%s"],"IsLeaf":true}]}]}]}\n' "$DEPLOY_CLUSTER_KEY_TOKEN" | deploy_parse_active_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "placeholder" ]] || fails+=" active-placeholder(rc=$rc,err=$err)"

	# 3. Disk config parser: hierarchical quoted/unquoted, comments, sibling stanzas, inactive, set format, real rendered repo confs
	cat >"$d/disk-hier.conf" <<EOF
# chassis { cluster { authentication-key "${key2}"; } }
/*
chassis { cluster { authentication-key "${key2}"; } }
*/
groups {
    node0 {
        chassis { cluster { authentication-key "${key2}"; } }
    }
}
protocols {
    bgp {
        group g1 {
            neighbor 192.0.2.1 {
                authentication-key "${key2}";
            }
        }
    }
}
inactive: chassis {
    cluster {
        authentication-key "${key2}";
    }
}
chassis {
    cluster {
        // authentication-key "${key2}";
        cluster-id 22;
        inactive: authentication-key "${key2}";
        additional-authentication-key "${key2}";
        authentication-key "${key}";
    }
}
EOF
	got=$(deploy_parse_disk_config_key_id "$d/disk-hier.conf" 2>"$d/d.err") || fails+=" disk-hier-rc"
	[[ "$got" == "$expect_id" && ! -s "$d/d.err" && "$got" != *"$key"* ]] || fails+=" disk-hier(got=$got)"

	# Unquoted hierarchical + packed #6672 forms + flat set semantics (last-wins, delete, deactivate/activate, chained)
	got=$(printf 'chassis { cluster { authentication-key %s; } }\n' "$key2" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-unquoted-rc"
	[[ "$got" == "$expect_id2" ]] || fails+=" disk-unquoted(got=$got)"

	got=$(printf 'chassis cluster cluster-id 22 authentication-key "%s";\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-packed-root-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-packed-root(got=$got)"

	got=$(printf 'chassis { cluster cluster-id 22 authentication-key "%s"; }\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-packed-cluster-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-packed-cluster(got=$got)"

	got=$(printf 'chassis { cluster { cluster-id 22 authentication-key "%s"; } }\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-packed-body-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-packed-body(got=$got)"

	got=$(printf 'chassis cluster { cluster-id 22 authentication-key "%s"; }\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-packed-hdr-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-packed-hdr(got=$got)"

	# Multiple top-level chassis blocks on disk: device-map-only preserves prior cluster; later cluster replaces last-wins
	got=$(printf 'chassis { cluster { authentication-key "%s"; } }\nchassis { device-map { unmapped-interface-policy ignore; } }\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-chassis-devmap-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-chassis-devmap(got=$got)"

	got=$(printf 'chassis { cluster { authentication-key "%s"; } }\nchassis { cluster { authentication-key "%s"; } }\n' "$key" "$key2" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-chassis-lastwins-rc"
	[[ "$got" == "$expect_id2" ]] || fails+=" disk-chassis-lastwins(got=$got)"

	# Flat set: chained #8939, repeated set last-wins, delete chassis / cluster / key, deactivate + activate
	got=$(printf 'set protocols bgp group g authentication-key "%s"\nset chassis cluster cluster-id 22 authentication-key "%s"\n' "$key2" "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-set-chained-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-set-chained(got=$got)"

	got=$(printf 'set chassis cluster authentication-key "%s"\nset chassis cluster authentication-key "%s"\n' "$key" "$key2" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-set-lastwins-rc"
	[[ "$got" == "$expect_id2" ]] || fails+=" disk-set-lastwins(got=$got)"

	rc=0; err=$(printf 'set chassis cluster authentication-key "%s"\ndelete chassis\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" ]] || fails+=" disk-set-del-chassis(rc=$rc,err=$err)"

	rc=0; err=$(printf 'set chassis cluster authentication-key "%s"\ndelete chassis cluster\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" ]] || fails+=" disk-set-del-cluster(rc=$rc,err=$err)"

	rc=0; err=$(printf 'set chassis cluster authentication-key "%s"\ndeactivate chassis\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" ]] || fails+=" disk-set-deact-chassis(rc=$rc,err=$err)"

	got=$(printf 'set chassis cluster authentication-key "%s"\ndeactivate chassis cluster\nactivate chassis cluster\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-set-react-cluster-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-set-react-cluster(got=$got)"

	# Seat 2 MAJOR 3: mixing top-level flat verbs with hierarchical blocks/statements fails closed (malformed)
	rc=0; err=$(printf 'chassis { cluster { authentication-key "%s"; } }\nset chassis cluster authentication-key "%s"\n' "$key" "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "malformed" && "$err" != *"$key"* ]] || fails+=" disk-mixed-hier-then-set(rc=$rc,err=$err)"

	rc=0; err=$(printf 'system { host-name fw0; }\nset chassis cluster authentication-key "%s"\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "malformed" && "$err" != *"$key"* ]] || fails+=" disk-mixed-sys-then-set(rc=$rc,err=$err)"

	rc=0; err=$(printf 'set system host-name fw0\nchassis { cluster { authentication-key "%s"; } }\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "malformed" && "$err" != *"$key"* ]] || fails+=" disk-mixed-set-then-hier(rc=$rc,err=$err)"

	rc=0; err=$(printf 'chassis cluster authentication-key "%s";\nset system host-name fw0\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "malformed" && "$err" != *"$key"* ]] || fails+=" disk-mixed-hierstmt-then-set(rc=$rc,err=$err)"

	# Positive control (#16698): flat-verb statement inside a hierarchical block stays hierarchical
	got=$(printf 'event-options { policy p { then { change-configuration { commands { set system host-name foo; } } } } }\nchassis { cluster { authentication-key "%s"; } }\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-hier-inner-set-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-hier-inner-set(got=$got)"

	# Seat 2 MAJOR 4: single chained `set` line with conflicting duplicate authentication-key -> ambiguous
	rc=0; err=$(printf 'set chassis cluster authentication-key "%s" authentication-key "%s"\n' "$key" "$key2" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "ambiguous" && "$err" != *"$key"* && "$err" != *"$key2"* ]] || fails+=" disk-set-chained-dup-ambiguous(rc=$rc,err=$err)"

	got=$(printf 'set chassis cluster authentication-key "%s" authentication-key "%s"\n' "$key" "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-set-chained-dup-same-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-set-chained-dup-same(got=$got)"

	# Seat 2 MAJOR 5a: inline bare `inactive:` (#4335/#15713) on statements and before `{`
	rc=0; err=$(printf 'chassis cluster node 0 inactive: authentication-key "%s";\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" && "$err" != *"$key"* ]] || fails+=" disk-inline-inact-stmt(rc=$rc,err=$err)"

	got=$(printf 'chassis { cluster { cluster-id 22 inactive: authentication-key "%s"; authentication-key "%s"; } }\n' "$key2" "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-inline-inact-stmt-keep-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-inline-inact-stmt-keep(got=$got)"

	got=$(printf 'chassis { cluster { authentication-key "%s" inactive: node 0; } }\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-inline-inact-stmt-prefix-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-inline-inact-stmt-prefix(got=$got)"

	rc=0; err=$(printf 'chassis cluster inactive: { authentication-key "%s"; }\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" && "$err" != *"$key"* ]] || fails+=" disk-inline-inact-blk(rc=$rc,err=$err)"

	got=$(printf 'chassis { cluster { authentication-key "%s"; } }\nchassis cluster inactive: { authentication-key "%s"; }\n' "$key" "$key2" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-inline-inact-blk-preserve-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-inline-inact-blk-preserve(got=$got)"

	got=$(printf 'chassis { cluster { authentication-key "%s"; } }\nchassis inactive: cluster { authentication-key "%s"; }\n' "$key" "$key2" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-inline-inact-subblk-15713-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-inline-inact-subblk-15713(got=$got)"

	# Seat 2 MAJOR 5b: bracket-list sugar (#2419), mid-token brackets (#8453), and IPv6 endpoint literals (#5182)
	got=$(printf 'chassis { cluster { authentication-key [ "%s" ]; } }\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-bracket-spaced-quoted-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-bracket-spaced-quoted(got=$got)"

	got=$(printf 'chassis { cluster { authentication-key ["%s"]; } }\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-bracket-tight-quoted-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-bracket-tight-quoted(got=$got)"

	got=$(printf 'chassis { cluster { authentication-key [%s]; } }\n' "$key2" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-bracket-tight-unquoted-rc"
	[[ "$got" == "$expect_id2" ]] || fails+=" disk-bracket-tight-unquoted(got=$got)"

	got=$(printf 'set chassis cluster authentication-key [ "%s" ]\n' "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-set-bracket-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-set-bracket(got=$got)"

	local midb_key="my[key]18991abcdef" expect_midb
	expect_midb=$(python3 -I -c 'import hashlib, hmac, sys; print(hmac.new(sys.argv[1].encode(), b"xpf cluster control-link key-id v1", hashlib.sha256).hexdigest()[:8])' "$midb_key")
	got=$(printf 'interfaces { wg0 { peer p1 { endpoint [2001:db8::1]:51820; } } }\nchassis { cluster { authentication-key %s; } }\n' "$midb_key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-midbracket-and-ipv6-rc"
	[[ "$got" == "$expect_midb" ]] || fails+=" disk-midbracket-and-ipv6(got=$got,want=$expect_midb)"

	# Seat 2 MINOR: value-scoped delete/deactivate/activate on chassis cluster authentication-key
	got=$(printf 'set chassis cluster authentication-key "%s"\ndelete chassis cluster authentication-key "%s"\n' "$key" "$key2" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-set-del-unrelated-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-set-del-unrelated(got=$got)"

	rc=0; err=$(printf 'set chassis cluster authentication-key "%s"\ndelete chassis cluster authentication-key "%s"\n' "$key" "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" && "$err" != *"$key"* ]] || fails+=" disk-set-del-matching(rc=$rc,err=$err)"

	got=$(printf 'set chassis cluster authentication-key "%s"\ndeactivate chassis cluster authentication-key "%s"\n' "$key" "$key2" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-set-deact-unrelated-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-set-deact-unrelated(got=$got)"

	rc=0; err=$(printf 'set chassis cluster authentication-key "%s"\ndeactivate chassis cluster authentication-key "%s"\nactivate chassis cluster authentication-key "%s"\n' "$key" "$key" "$key2" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "missing" && "$err" != *"$key"* && "$err" != *"$key2"* ]] || fails+=" disk-set-act-unrelated(rc=$rc,err=$err)"

	got=$(printf 'set chassis cluster authentication-key "%s"\ndeactivate chassis cluster authentication-key "%s"\nactivate chassis cluster authentication-key "%s"\n' "$key" "$key" "$key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-set-act-matching-rc"
	[[ "$got" == "$expect_id" ]] || fails+=" disk-set-act-matching(got=$got)"

	local bad_verb
	for bad_verb in delete deactivate activate; do
		rc=0; err=$(printf 'set chassis cluster authentication-key "%s"\n%s chassis cluster authentication-key "%s" extra-tok\n' "$key" "$bad_verb" "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
		(( rc != 0 )) && [[ "$err" == "malformed" && "$err" != *"$key"* ]] || fails+=" disk-set-${bad_verb}-extra(rc=$rc,err=$err)"
	done

	# Standalone quoted space/UTF-8 secrets allowed on disk & active (matching Go controlLinkKeyID), rejected on host key file
	local utf8_key="café secret key 18991" expect_utf8
	expect_utf8=$(python3 -I -c 'import hashlib, hmac, sys; print(hmac.new(sys.argv[1].encode("utf-8"), b"xpf cluster control-link key-id v1", hashlib.sha256).hexdigest()[:8])' "$utf8_key")
	printf '%s\n' "$utf8_key" >"$d/keys/utf8.key"; chmod 0600 "$d/keys/utf8.key"
	err=$(deploy_cluster_auth_key_id "$d/keys/utf8.key" 2>&1) && fails+=" host-utf8-accepted"
	[[ "$err" == "invalid" ]] || fails+=" host-utf8-err($err)"
	got=$(printf 'chassis { cluster { authentication-key "%s"; } }\n' "$utf8_key" | deploy_parse_disk_config_key_id 2>/dev/null) || fails+=" disk-utf8-rc"
	[[ "$got" == "$expect_utf8" ]] || fails+=" disk-utf8(got=$got,want=$expect_utf8)"
	got=$(printf '{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","%s"],"IsLeaf":true}]}]}]}\n' "$utf8_key" | deploy_parse_active_config_key_id 2>/dev/null) || fails+=" active-utf8-rc"
	[[ "$got" == "$expect_utf8" ]] || fails+=" active-utf8(got=$got,want=$expect_utf8)"

	# All 3 real tokenized repo cluster configs: unrendered -> placeholder, rendered -> exact host key ID
	local repo_root="$SCRIPT_DIR/../.." cbase
	for cbase in ha-cluster-userspace.conf ha-cluster-tcp.conf ha-cluster-udp.conf; do
		rc=0
		err=$(deploy_parse_disk_config_key_id "$repo_root/docs/$cbase" 2>&1) || rc=$?
		(( rc != 0 )) && [[ "$err" == "placeholder" ]] || fails+=" disk-unrendered-$cbase(rc=$rc,err=$err)"

		deploy_render_cluster_conf "$repo_root/docs/$cbase" "$d/keys/ok.key" "$d/rendered-$cbase" >/dev/null 2>&1 || fails+=" render-$cbase"
		got=$(deploy_parse_disk_config_key_id "$d/rendered-$cbase" 2>/dev/null) || fails+=" disk-rendered-$cbase-rc"
		[[ "$got" == "$expect_id" ]] || fails+=" disk-rendered-$cbase(got=$got)"
	done

	# Disk malformed (unbalanced brace, unterminated string), redacted, conflicting duplicate
	rc=0; err=$(printf 'chassis { cluster { authentication-key "%s"; }\n' "$key" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "malformed" && "$err" != *"$key"* ]] || fails+=" disk-unbalanced(rc=$rc,err=$err)"

	rc=0; err=$(printf 'chassis { cluster { authentication-key "##SECRET-DATA##"; } }\n' | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "redacted" ]] || fails+=" disk-redacted(rc=$rc,err=$err)"

	rc=0; err=$(printf 'chassis { cluster { authentication-key "%s"; authentication-key "%s"; } }\n' "$key" "$key2" | deploy_parse_disk_config_key_id 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == "ambiguous" && "$err" != *"$key"* && "$err" != *"$key2"* ]] || fails+=" disk-ambiguous(rc=$rc,err=$err)"

	if [[ -z "$fails" ]]; then
		ok "key-id-parity (#18991): HMAC-SHA256[:8] derivation, host key file, active.json tree parser, and disk config parser handle all valid/fail-closed cases without secret leaks"
	else
		bad "key-id-parity (#18991): derivation/parser check failed:$fails"
	fi
	rm -rf "$d"
}

test_verify_key_id_parity_end_to_end_18991() {
	local d fails="" key_a key_b id_a id_b rc out err
	d=$(mktemp -d)
	mkdir -m 0700 "$d/keys"
	key_a="SecretAlphaKey18991-0123456789ABCDEFGH=="
	key_b="SecretBravoKey18991-ZYXWVUTSRQPONMLKJI=="
	id_a=$(python3 -I -c 'import hashlib, hmac, sys; print(hmac.new(sys.argv[1].encode(), b"xpf cluster control-link key-id v1", hashlib.sha256).hexdigest()[:8])' "$key_a")
	id_b=$(python3 -I -c 'import hashlib, hmac, sys; print(hmac.new(sys.argv[1].encode(), b"xpf cluster control-link key-id v1", hashlib.sha256).hexdigest()[:8])' "$key_b")

	_write_node_files() {
		local dir="$1" dkey="$2" akey="$3"
		mkdir -p "$dir/etc/xpf/.configdb"
		if [[ "$dkey" != "__ABSENT__" ]]; then
			printf 'chassis { cluster { cluster-id 22; authentication-key "%s"; } }\n' "$dkey" >"$dir/etc/xpf/xpf.conf"
		fi
		if [[ "$akey" != "__ABSENT__" ]]; then
			printf '#xpf-config-envelope v=2 writer=dev ast=1 min-reader=1 rollback-fmt=1 committed=1\n{"Children":[{"Keys":["chassis"],"Children":[{"Keys":["cluster"],"Children":[{"Keys":["authentication-key","%s"],"IsLeaf":true,"KeysQuoted":[false,true]}]}]}]}\n' "$akey" >"$dir/etc/xpf/.configdb/active.json"
		fi
	}

	_run_parity_case() {
		local name="$1" host_key_val="$2" d0="$3" d1="$4" a0="$5" a1="$6" leak_mode="${7:-}"
		local case_dir="$d/$name"
		local host_file="$case_dir/keys/cluster.key"
		mkdir -p "$case_dir/n0" "$case_dir/n1"
		mkdir -m 0700 "$case_dir/keys"
		if [[ "$host_key_val" != "__ABSENT__" ]]; then
			printf '%s\n' "$host_key_val" >"$host_file"
			chmod 0600 "$host_file"
		fi
		_write_node_files "$case_dir/n0" "$d0" "$a0"
		_write_node_files "$case_dir/n1" "$d1" "$a1"
		(
			# Stub incus: executes the REAL remote python3 -I -c script in-memory against per-node fixture roots
			incus() {
				[[ "$1" == "exec" ]] || return 1
				shift
				[[ "${1:-}" == "-n" ]] && shift
				local rinst="$1"; shift
				[[ "${1:-}" == "--" ]] && shift
				local pybin="$1" pyflag1="$2" pyflag2="$3" pycode="$4" rpath="$5"
				[[ "$pybin" == "python3" && "$pyflag1" == "-I" && "$pyflag2" == "-c" ]] || return 1
				if [[ "$leak_mode" == "poison-active1" && "$rinst" == "udp:fw1" && "$rpath" == *active.json ]]; then
					printf '%s\n' "$key_a"
					printf 'LEAKED %s\n' "$key_a" >&2
					return 0
				fi
				if [[ "$leak_mode" == "missing-py-node1" && "$rinst" == "udp:fw1" ]]; then
					printf 'Error: exec: "python3": executable file not found in $PATH\n' >&2
					return 127
				fi
				local root=""
				case "$rinst" in
				udp:fw0) root="$case_dir/n0" ;;
				udp:fw1) root="$case_dir/n1" ;;
				*) return 1 ;;
				esac
				python3 -I -c "$pycode" "${root}${rpath}"
			}
			deploy_verify_key_id_parity "$host_file" udp:fw0 udp:fw1
		) >"$case_dir/out" 2>"$case_dir/err"
	}

	_assert_no_secret_leak() {
		local tag="$1" case_dir="$2"
		if grep -Fq "$key_a" "$case_dir/out" "$case_dir/err" 2>/dev/null ||
			grep -Fq "$key_b" "$case_dir/out" "$case_dir/err" 2>/dev/null; then
			fails+=" ${tag}-SECRET-LEAKED"
		fi
	}

	# 1. All 5 match -> PASS, stdout has all 5 8-char IDs and ZERO raw secret bytes
	rc=0; _run_parity_case all-match "$key_a" "$key_a" "$key_a" "$key_a" "$key_a" || rc=$?
	out=$(cat "$d/all-match/out"); err=$(cat "$d/all-match/err")
	if (( rc != 0 )) || [[ "$out" != *"host=${id_a}"* || "$out" != *"disk0(udp:fw0)=${id_a}"* || "$out" != *"disk1(udp:fw1)=${id_a}"* || "$out" != *"active0(udp:fw0)=${id_a}"* || "$out" != *"active1(udp:fw1)=${id_a}"* || -n "$err" ]]; then
		fails+=" all-match(rc=$rc,out=$out,err=$err)"
	fi
	_assert_no_secret_leak all-match "$d/all-match"

	# 2. Each of the 5 differing individually -> FAIL closed with exact ABORT_CAUSE=key-id-parity: and ZERO secret leak
	rc=0; _run_parity_case host-diff "$key_b" "$key_a" "$key_a" "$key_a" "$key_a" || rc=$?
	err=$(cat "$d/host-diff/err")
	(( rc != 0 )) && [[ "$err" == *"VOID:"* && "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_b} disk0=${id_a} disk1=${id_a} active0=${id_a} active1=${id_a} (#18991)"* ]] || fails+=" host-diff(rc=$rc,err=$err)"
	_assert_no_secret_leak host-diff "$d/host-diff"

	rc=0; _run_parity_case disk0-diff "$key_a" "$key_b" "$key_a" "$key_a" "$key_a" || rc=$?
	err=$(cat "$d/disk0-diff/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=${id_b} disk1=${id_a} active0=${id_a} active1=${id_a} (#18991)"* ]] || fails+=" disk0-diff(rc=$rc,err=$err)"
	_assert_no_secret_leak disk0-diff "$d/disk0-diff"

	rc=0; _run_parity_case disk1-diff "$key_a" "$key_a" "$key_b" "$key_a" "$key_a" || rc=$?
	err=$(cat "$d/disk1-diff/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=${id_a} disk1=${id_b} active0=${id_a} active1=${id_a} (#18991)"* ]] || fails+=" disk1-diff(rc=$rc,err=$err)"
	_assert_no_secret_leak disk1-diff "$d/disk1-diff"

	rc=0; _run_parity_case active0-diff "$key_a" "$key_a" "$key_a" "$key_b" "$key_a" || rc=$?
	err=$(cat "$d/active0-diff/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=${id_a} disk1=${id_a} active0=${id_b} active1=${id_a} (#18991)"* ]] || fails+=" active0-diff(rc=$rc,err=$err)"
	_assert_no_secret_leak active0-diff "$d/active0-diff"

	rc=0; _run_parity_case active1-diff "$key_a" "$key_a" "$key_a" "$key_a" "$key_b" || rc=$?
	err=$(cat "$d/active1-diff/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=${id_a} disk1=${id_a} active0=${id_a} active1=${id_b} (#18991)"* ]] || fails+=" active1-diff(rc=$rc,err=$err)"
	_assert_no_secret_leak active1-diff "$d/active1-diff"

	# 3. Missing/unreadable active.json on node0 or node1, missing host key, redacted marker, placeholder token -> FAIL closed
	rc=0; _run_parity_case active0-missing "$key_a" "$key_a" "$key_a" "__ABSENT__" "$key_a" || rc=$?
	err=$(cat "$d/active0-missing/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=${id_a} disk1=${id_a} active0=missing active1=${id_a} (#18991)"* ]] || fails+=" active0-missing(rc=$rc,err=$err)"
	_assert_no_secret_leak active0-missing "$d/active0-missing"

	rc=0; _run_parity_case active1-redacted "$key_a" "$key_a" "$key_a" "$key_a" "##SECRET-DATA##" || rc=$?
	err=$(cat "$d/active1-redacted/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=${id_a} disk1=${id_a} active0=${id_a} active1=redacted (#18991)"* ]] || fails+=" active1-redacted(rc=$rc,err=$err)"
	_assert_no_secret_leak active1-redacted "$d/active1-redacted"

	rc=0; _run_parity_case disk0-placeholder "$key_a" "$DEPLOY_CLUSTER_KEY_TOKEN" "$key_a" "$key_a" "$key_a" || rc=$?
	err=$(cat "$d/disk0-placeholder/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=placeholder disk1=${id_a} active0=${id_a} active1=${id_a} (#18991)"* ]] || fails+=" disk0-placeholder(rc=$rc,err=$err)"
	_assert_no_secret_leak disk0-placeholder "$d/disk0-placeholder"

	rc=0; _run_parity_case host-missing "__ABSENT__" "$key_a" "$key_a" "$key_a" "$key_a" || rc=$?
	err=$(cat "$d/host-missing/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=missing disk0=${id_a} disk1=${id_a} active0=${id_a} active1=${id_a} (#18991)"* ]] || fails+=" host-missing(rc=$rc,err=$err)"
	_assert_no_secret_leak host-missing "$d/host-missing"

	# 4. Poisoned remote output containing raw secret bytes -> sanitized to unreadable, ZERO secret leak!
	rc=0; _run_parity_case poison-leak "$key_a" "$key_a" "$key_a" "$key_a" "$key_a" "poison-active1" || rc=$?
	err=$(cat "$d/poison-leak/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=${id_a} disk1=${id_a} active0=${id_a} active1=unreadable (#18991)"* ]] || fails+=" poison-leak(rc=$rc,err=$err)"
	_assert_no_secret_leak poison-leak "$d/poison-leak"

	# 4b. Missing python3 / transport error on node1 -> sanitized to unreadable
	rc=0; _run_parity_case missing-py "$key_a" "$key_a" "$key_a" "$key_a" "$key_a" "missing-py-node1" || rc=$?
	err=$(cat "$d/missing-py/err")
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity: host=${id_a} disk0=${id_a} disk1=unreadable active0=${id_a} active1=unreadable (#18991)"* ]] || fails+=" missing-py(rc=$rc,err=$err)"
	_assert_no_secret_leak missing-py "$d/missing-py"

	# 4c. Remediation guidance distinguishes bootstrap, post-rotation disk drift, and host drift vs agreeing active DBs
	rc=0; _run_parity_case bootstrap "$key_a" "__ABSENT__" "__ABSENT__" "__ABSENT__" "__ABSENT__" || rc=$?
	err=$(cat "$d/bootstrap/err")
	(( rc != 0 )) && [[ "$err" == *"initial bootstrap"* && "$err" == *"XPF_CHECK_KEY_PARITY=0"* && "$err" != *"recover host key"* ]] || fails+=" bootstrap-remediation(rc=$rc,err=$err)"
	_assert_no_secret_leak bootstrap "$d/bootstrap"

	rc=0; _run_parity_case post-rotation "$key_a" "$key_b" "$key_b" "$key_a" "$key_a" || rc=$?
	err=$(cat "$d/post-rotation/err")
	(( rc != 0 )) && [[ "$err" == *"post-rotation"* && "$err" == *"do NOT overwrite host key from stale disk"* && "$err" == *"XPF_CHECK_KEY_PARITY=0"* ]] || fails+=" post-rotation-remediation(rc=$rc,err=$err)"
	_assert_no_secret_leak post-rotation "$d/post-rotation"

	err=$(cat "$d/host-diff/err")
	[[ "$err" == *"recover host key from a node's active config DB"* ]] || fails+=" host-drift-remediation(err=$err)"

	err=$(cat "$d/active0-diff/err")
	[[ "$err" == *"inspect host key file, node disk configs, and node active config DBs in-memory"* && "$err" == *"pass XPF_CHECK_KEY_PARITY=0 only for deliberate recovery"* && "$err" != *"recover host key from a node's active config DB"* && "$err" != *"post-rotation"* && "$err" != *"initial bootstrap"* ]] || fails+=" split-active-remediation(err=$err)"

	# 5. Empty node instance fails closed without invoking incus or reading local host
	rc=0
	err=$(deploy_verify_key_id_parity "$d/all-match/keys/cluster.key" "" udp:fw1 2>&1) || rc=$?
	(( rc != 0 )) && [[ "$err" == *"ABORT_CAUSE=key-id-parity:"* && "$err" != *"$key_a"* ]] || fails+=" empty-node(rc=$rc,err=$err)"

	unset -f _write_node_files _run_parity_case _assert_no_secret_leak
	if [[ -z "$fails" ]]; then
		ok "key-id-parity (#18991): deploy_verify_key_id_parity passes on 5-way match, fails closed on any 1-of-5 mismatch/missing/redacted/placeholder/poisoned output, and never leaks raw key material"
	else
		bad "key-id-parity (#18991): end-to-end parity check failed:$fails"
	fi
	rm -rf "$d"
}

test_key_id_parity_wiring_and_gate_cell_18991() {
	local d fails="" cs="$SCRIPT_DIR/cluster-setup.sh" tc="$SCRIPT_DIR/test-connectivity.sh" mk="$SCRIPT_DIR/../../Makefile"
	local reset_body tc_body preflight_src cell_src out row rc
	local val_line kp_line phase0_line start_line cell_line end_line
	d=$(mktemp -d)

	# 1. cluster-setup.sh: lock-free check-key-parity verb, pre-reset order, AND cmd_deploy pre-invalidation/pre-rolling order
	grep -Fq 'check-key-parity) cmd_check_key_parity "${2:-}" ;;' "$cs" || fails+=" check-key-parity-cmd"
	reset_body=$(awk '/^canonical_reset_cluster_config\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	val_line=$(grep -n 'deploy_validate_cluster_conf' <<<"$reset_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	kp_line=$(grep -n 'deploy_key_parity_preflight' <<<"$reset_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	phase0_line=$(grep -n 'push_shared_umem_phase0_artifact' <<<"$reset_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	[[ -n "$val_line" && -n "$kp_line" && -n "$phase0_line" && val_line -lt kp_line && kp_line -lt phase0_line ]] || fails+=" reset-preflight-order"

	local deploy_body deploy_kp_line deploy_inv_line deploy_roll_line
	deploy_body=$(awk '/^cmd_deploy\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	deploy_kp_line=$(grep -n 'deploy_key_parity_preflight' <<<"$deploy_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	deploy_inv_line=$(grep -n 'deploy_manifest_invalidate' <<<"$deploy_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	deploy_roll_line=$(grep -n 'deploy_rolling' <<<"$deploy_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	[[ -n "$deploy_kp_line" && -n "$deploy_inv_line" && -n "$deploy_roll_line" && deploy_kp_line -lt deploy_inv_line && deploy_inv_line -lt deploy_roll_line ]] || fails+=" cmd_deploy-kp-before-invalidate-and-rolling"
	grep -Fq 'canonical_reset_cluster_config --skip-key-parity' <<<"$deploy_body" || fails+=" cmd_deploy-skip-repeat-kp"

	# Cross-env leak guard in cluster-setup.sh: switching from tcp to empty/legacy unsets exported CLUSTER_AUTH_KEY_FILE while preserving explicit caller override
	local guard_src leaked_val override_val
	guard_src=$(awk '/^_xpf_setup_env=/,/^unset _xpf_setup_env$/' "$cs")
	leaked_val=$(env -i PATH="$PATH" PROJECT_ROOT="$SCRIPT_DIR/../.." \
		BPFRX_CLUSTER_ENV=test/incus/tcp-userspace-cluster.env \
		bash -c 'source "$PROJECT_ROOT/test/incus/cluster-env.sh" >/dev/null 2>&1
		         BPFRX_CLUSTER_ENV=""
		         eval "$1"
		         printf "%s" "${CLUSTER_AUTH_KEY_FILE-__UNSET__}"' _ "$guard_src")
	[[ "$leaked_val" == "__UNSET__" ]] || fails+=" cross-env-keyfile-leaked($leaked_val)"
	override_val=$(env -i PATH="$PATH" PROJECT_ROOT="$SCRIPT_DIR/../.." \
		BPFRX_CLUSTER_ENV=test/incus/tcp-userspace-cluster.env \
		bash -c 'source "$PROJECT_ROOT/test/incus/cluster-env.sh" >/dev/null 2>&1
		         CLUSTER_AUTH_KEY_FILE=/custom/override.key
		         BPFRX_CLUSTER_ENV=""
		         eval "$1"
		         printf "%s" "${CLUSTER_AUTH_KEY_FILE-__UNSET__}"' _ "$guard_src")
	[[ "$override_val" == "/custom/override.key" ]] || fails+=" cross-env-keyfile-override-clobbered($override_val)"

	# Makefile targets
	grep -q '^cluster-check-key-parity:' "$mk" || fails+=" makefile-check-key-parity"
	grep -q '^userspace-cluster-check-key-parity: cluster-check-key-parity$' "$mk" || fails+=" makefile-userspace-check-key-parity"

	# test-connectivity.sh: key_id_parity_cell wired between F-158 START and END probes
	tc_body=$(awk '/^test_cluster\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$tc")
	start_line=$(grep -n 'xpf_assert_cluster_lock_idle "start"' <<<"$tc_body" | head -1 | cut -d: -f1)
	cell_line=$(grep -n 'key_id_parity_cell' <<<"$tc_body" | grep -vE '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1)
	end_line=$(grep -n 'xpf_assert_cluster_lock_idle "end"' <<<"$tc_body" | head -1 | cut -d: -f1)
	[[ -n "$start_line" && -n "$cell_line" && -n "$end_line" && start_line -lt cell_line && cell_line -lt end_line ]] || fails+=" tc-cell-order"

	# Behavioral test of deploy_key_parity_preflight from cluster-setup.sh
	preflight_src=$(awk '/^deploy_key_parity_preflight\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$cs")
	printf 'chassis { cluster { authentication-key "hand-keyed-legacy-0123456789"; } }\n' >"$d/legacy.conf"
	printf 'chassis { cluster { authentication-key "%s"; } }\n' "$DEPLOY_CLUSTER_KEY_TOKEN" >"$d/tok.conf"

	# Opt-out XPF_CHECK_KEY_PARITY=0 skips without calling parity helper
	rc=0
	(
		export VM0=fw0 VM1=fw1 CLUSTER_AUTH_KEY_FILE=/tmp/k.key CLUSTER_CONF="$d/tok.conf"
		r() { printf 'udp:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_verify_key_id_parity() { echo "CALLED" >"$d/kp.called"; return 1; }
		eval "$preflight_src"
		XPF_CHECK_KEY_PARITY=0 deploy_key_parity_preflight
	) >/dev/null 2>&1 || rc=$?
	(( rc == 0 )) && [[ ! -e "$d/kp.called" ]] || fails+=" preflight-disabled(rc=$rc)"

	# Legacy hand-keyed cluster (unset CLUSTER_AUTH_KEY_FILE + untokenised conf) skips cleanly
	rc=0
	(
		export VM0=fw0 VM1=fw1 CLUSTER_AUTH_KEY_FILE="" CLUSTER_CONF="$d/legacy.conf"
		r() { printf 'udp:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_verify_key_id_parity() { echo "CALLED" >"$d/kp.legacy"; return 1; }
		eval "$preflight_src"
		deploy_key_parity_preflight
	) >/dev/null 2>&1 || rc=$?
	(( rc == 0 )) && [[ ! -e "$d/kp.legacy" ]] || fails+=" preflight-legacy-skip(rc=$rc)"

	# Active key-file cluster passes through exact args and fails closed on parity mismatch
	rc=0
	(
		export VM0=fw0 VM1=fw1 CLUSTER_AUTH_KEY_FILE=/var/worktrees/.cache/cluster-keys/udp.key CLUSTER_CONF="$d/tok.conf"
		r() { printf 'udp:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_verify_key_id_parity() { printf '%s\n' "$*" >"$d/kp.args"; return 0; }
		eval "$preflight_src"
		deploy_key_parity_preflight
	) >/dev/null 2>&1 || rc=$?
	(( rc == 0 )) && [[ "$(cat "$d/kp.args" 2>/dev/null)" == "/var/worktrees/.cache/cluster-keys/udp.key udp:fw0 udp:fw1" ]] || fails+=" preflight-pass(rc=$rc)"

	rc=0
	(
		export VM0=fw0 VM1=fw1 CLUSTER_AUTH_KEY_FILE="" CLUSTER_CONF="$d/tok.conf"
		r() { printf 'udp:%s\n' "$1"; }
		die() { echo "DIE: $*" >&2; exit 1; }
		deploy_verify_key_id_parity() { return 1; }
		eval "$preflight_src"
		deploy_key_parity_preflight
	) >"$d/kp-fail.out" 2>"$d/kp-fail.err" || rc=$?
	(( rc != 0 )) && grep -q '5-way control-link key-ID parity preflight failed (#18991)' "$d/kp-fail.err" || fails+=" preflight-fail(rc=$rc)"

	# Behavioral test of key_id_parity_cell + harness_adapt_smoke_cells VOID & FAIL precedence
	cell_src=$(awk '/^key_id_parity_cell\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$tc")
	out=$(
		FW0=udp:fw0 FW1=udp:fw1 PASS=0 FAIL=0 SKIP=0 VOID=0
		pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
		skip() { echo "  SKIP  $*"; SKIP=$((SKIP + 1)); }
		void() { echo "  VOID  $*"; VOID=$((VOID + 1)); }
		deploy_verify_key_id_parity() { echo "==> Key-ID 5-way parity verified: host=708917de disk0(udp:fw0)=708917de disk1(udp:fw1)=708917de active0(udp:fw0)=708917de active1(udp:fw1)=708917de (#18991)."; return 0; }
		eval "$cell_src"
		CLUSTER_AUTH_KEY_FILE=/tmp/k.key CLUSTER_CONF="$d/tok.conf" XPF_CHECK_KEY_PARITY=1 key_id_parity_cell
		CLUSTER_AUTH_KEY_FILE=/tmp/k.key CLUSTER_CONF="$d/tok.conf" XPF_CHECK_KEY_PARITY=0 key_id_parity_cell
		CLUSTER_AUTH_KEY_FILE="" CLUSTER_CONF="$d/legacy.conf" XPF_CHECK_KEY_PARITY=1 key_id_parity_cell
		printf 'COUNTS %s %s %s\n' "$PASS" "$SKIP" "$VOID"
	)
	[[ "$out" == *"COUNTS 1 2 0"* && "$out" == *"host=708917de"* ]] || fails+=" cell-pass-skip($out)"

	(
		export CLUSTER_AUTH_KEY_FILE=/tmp/k.key CLUSTER_CONF="$d/tok.conf"
		FW0=udp:fw0 FW1=udp:fw1 PASS=0 FAIL=0 SKIP=0 VOID=0
		pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
		skip() { echo "  SKIP  $*"; SKIP=$((SKIP + 1)); }
		void() { echo "  VOID  $*"; VOID=$((VOID + 1)); }
		deploy_verify_key_id_parity() {
			printf 'VOID: control-link 5-way key-ID parity failed: host=708917de disk0(udp:fw0)=708917de disk1(udp:fw1)=708917de active0(udp:fw0)=deadbeef active1(udp:fw1)=708917de (#18991)\n' >&2
			printf 'ABORT_CAUSE=key-id-parity: host=708917de disk0=708917de disk1=708917de active0=deadbeef active1=708917de (#18991)\n' >&2
			return 1
		}
		eval "$cell_src"
		key_id_parity_cell
		printf '  Results: 3 passed, 0 failed, 0 skipped\n'
	) >"$d/kp-void.log" 2>&1
	row=$(bash -c 'source "$1"; harness_adapt_smoke_cells 2 "$2"' _ "$SCRIPT_DIR/harness-result.sh" "$d/kp-void.log" 2>/dev/null | tail -1)
	if [[ "$row" != VOID$'\t'* || "$row" != *"ABORT_CAUSE=key-id-parity:"* || "$row" != *"(#18991)"* ]]; then
		fails+=" smoke-cells-void($row)"
	fi

	sed 's/3 passed, 0 failed/2 passed, 1 failed/' "$d/kp-void.log" >"$d/kp-fail-and-void.log"
	row=$(bash -c 'source "$1"; harness_adapt_smoke_cells 1 "$2"' _ "$SCRIPT_DIR/harness-result.sh" "$d/kp-fail-and-void.log" 2>/dev/null | tail -1)
	if [[ "$row" != FAIL$'\t'* ]]; then
		fails+=" smoke-cells-fail-precedence($row)"
	fi

	if [[ -z "$fails" ]]; then
		ok "key-id-parity (#18991): cluster-setup.sh (check-key-parity, pre-reset preflight), Makefile targets, test-connectivity.sh cell, and smoke-cells VOID/FAIL-precedence wire cleanly"
	else
		bad "key-id-parity (#18991): wiring/gate cell check failed:$fails"
	fi
	rm -rf "$d"
}

test_verify_pushed_sha_match
test_verify_pushed_sha_mismatch_hardfails
test_verify_pushed_sha_absent_hardfails
test_verify_pushed_uid_root_passes
test_verify_pushed_uid_nonroot_hardfails
test_verify_pushed_uid_follows_symlink_hardfails
test_verify_pushed_uid_empty_hardfails
test_cluster_helper_raw_deploy_uses_root_ownership
test_standalone_helper_raw_deploy_uses_root_ownership
test_deb_repush_uses_distinct_remote_slots
test_deb_repush_wiring
test_deb_plan_orders_versions
test_deb_plan_host_dpkg_shim_19014
test_deb_node_action_upgrade_installs
test_deb_node_action_downgrade_refused_without_optin
test_deb_node_action_downgrade_optin
test_deb_node_action_same_version
test_deb_node_runs_deb_compares_both_binaries
test_deb_running_version_reads_dpkg_state
test_deb_floor_moved_aside_and_restored
test_deb_query_failure_refuses_but_absence_is_fresh
test_deb_filename_metadata_version_mismatch_refused
test_deb_package_identity_refused_before_invalidation
test_deb_floor_restored_after_late_die_paths
test_deb_floor_restore_keeps_saved_copy_when_move_fails
test_deb_preflight_refuses_before_any_change
test_deb_install_downgrade_flag
test_deb_plan_wiring
test_unit_shadow_removed_packaged_unit_governs_18544
test_unit_shadow_stale_load_without_file_reloads_18544
test_unit_shadow_mask_symlink_left_alone_18544
test_unit_shadow_alias_symlink_not_packaged_hardfails_18544
test_unit_shadow_kept_without_packaged_unit_18544
test_unit_shadow_surviving_removal_hardfails_18544
test_unit_shadow_no_loaded_unit_hardfails_18544
test_unit_shadow_promoted_runtime_unit_rolls_back_18544
test_unit_shadow_packaged_unit_rejected_rolls_back_18544
test_unit_shadow_barrier_units_reconciled_18544
test_unit_shadow_interrupted_stash_restored_18544
test_unit_shadow_rollback_reload_failure_reported_18544
test_unit_shadow_unpackaged_barrier_skipped_18544
test_unit_shadow_loop_propagates_unit_failure_18544
test_unit_shadow_occupied_path_not_overwritten_18544
test_unit_shadow_unpackaged_barrier_stash_restored_18544
test_unit_shadow_unpackaged_barrier_occupied_named_18544
test_unit_shadow_unpackaged_barrier_reload_failure_reported_18544
test_unit_shadow_reconcile_wired_into_deb_deploy_18544
test_manifest_node_index_maps_configured_instances
test_manifest_raw_records_verified_binary_hashes
test_manifest_deb_hashes_package_payload
test_manifest_write_wired_after_cluster_deploy
test_manifest_refused_deploy_sequence_16290
test_manifest_failure_guard_trap_fires_16290
test_cluster_deploy_gate_runs_in_one_ordered_wave
test_deploy_gate_wave_fences_checkout_sha
test_reconcile_stale_pin_removes_managed
test_reconcile_stale_pin_no_pin_noop
test_reconcile_stale_pin_foreign_override_hardfails
test_reconcile_dangling_sbin_removes
test_reconcile_dangling_sbin_keeps_valid
test_verify_running_match
test_running_sha_returns_the_live_sha
test_running_sha_empty_instance_does_not_read_the_local_host
test_helper_running_sha_returns_live_sha
test_helper_running_sha_rejects_empty_instance
test_helper_running_sha_rejects_absent_helper
test_helper_running_sha_rejects_duplicate_helpers
test_helper_verify_stale_binary_hardfails
test_verify_running_stale_pin_hardfails
test_verify_running_stale_binary_hardfails
test_reassert_verifier_accepts_all_primary
test_reassert_verifier_rejects_inverted
test_reassert_verifier_rejects_partial
test_reassert_verifier_rejects_empty
test_reassert_dies_when_status_never_readable
test_reassert_retries_status_read_until_settled
test_reassert_dies_when_role_not_achieved
test_reassert_issues_reset_transfer_reset_per_rg
test_reassert_failure_names_the_missing_precondition_7962
test_reassert_failure_names_a_real_signal_when_primed_7962
test_lan_host_bridge_derives_cluster_lan_host_12659
test_reassert_primes_from_lan_host_without_cluster_lan_host_12659
test_lan_host_bridge_empty_stays_unprimed_12659
test_lan_host_bridge_is_wired_into_cluster_setup_12659
test_reassert_transfer_rc_is_not_the_verdict
test_rgs_not_role_lists_only_unowned_groups_12658
test_reassert_resends_a_refused_transfer_12658
test_reassert_resend_is_bounded_and_ordered_12658
test_reassert_is_wired_into_both_deploy_paths
test_reassert_clears_the_peer_manual_pin
test_reassert_call_site_passes_the_peer
test_ownership_verdict_ok
test_ownership_verdict_diverged
test_ownership_verdict_nostream
test_ownership_verdict_boundary_is_inclusive
test_ownership_verdict_peer_below_min_is_not_divergence
test_failover_script_wires_the_crossref
test_primacy_predicate_is_scoped_per_rg
test_rejoin_predicate_rejects_mixed_preempt
test_rejoin_predicate_accepts_clean_rejoin
test_rejoin_predicate_names_full_preempt
test_rejoin_predicate_rejects_empty
test_rejoin_site_uses_the_scoped_predicate
test_preflight_pass_proceeds
test_preflight_reject_hardfails
test_preflight_reject_touches_nothing
test_preflight_cleans_up_on_pass
test_preflight_cleans_up_on_reject
test_preflight_verifier_reject_prescribes_1864_remediation
test_preflight_other_refusal_prescribes_no_make_generate
test_preflight_missing_local_binary_hardfails
test_preflight_low_headroom_prescribes_budget_remediation
test_preflight_unmeasured_headroom_prescribes_measurement_remediation
test_preflight_precedes_destructive_steps_standalone
test_preflight_precedes_destructive_steps_cluster

test_cluster_key_render_substitutes_the_token
test_cluster_key_render_is_byte_exact
test_cluster_key_render_without_token_is_unchanged
test_cluster_key_render_refuses_without_key_file
test_cluster_key_missing_file_is_refused_on_deploy
test_cluster_key_symlink_is_refused
test_cluster_key_generation_refuses_an_unfixable_dir
test_cluster_key_create_mints_the_key
test_cluster_key_generated_when_absent
test_cluster_key_generate_env_refused_on_deploy
test_cluster_key_existing_file_is_never_rewritten
test_cluster_key_refuses_unusable_keys
test_cluster_key_deploy_pushes_only_the_rendered_conf
test_cluster_key_push_renders_and_cleans_up
test_cluster_key_push_preserves_caller_trap_and_shell
test_cluster_key_push_cleans_up_on_a_signal
test_cluster_key_refuses_open_permissions
test_cluster_key_each_env_names_its_own_key_file
test_cluster_key_lab_confs_carry_only_the_token
test_canonical_reset_stop_both_before_mutate_and_start_node1_first_19112
test_canonical_reset_refuses_when_stop_fails_before_mutating_19112
test_canonical_reset_refuses_missing_key_before_stopping_19112
test_canonical_reset_refuses_bad_byte_key_before_stopping_19112
test_canonical_reset_parity_mismatch_hardfails_19112
test_canonical_reset_unexpected_cos_lines_hardfails_19112
test_canonical_reset_cos_comment_and_expected_sha_guards_19112
test_canonical_reset_manual_flag_stuck_hardfails_19112
test_canonical_reset_manual_clear_hardened_grammar_19112
test_canonical_reset_wiring_and_rolling_preserved_19112
test_hugepages_sizing_formula_18789
test_provision_hugepages_writes_conf_removes_stale_90_18789
test_provision_hugepages_memtotal_guard_and_persist_only_18789
test_conflicting_files_real_scanner_18789
test_provision_hugepages_refuses_unknown_conflict_18789
test_provision_hugepages_compacts_and_retries_18789
test_provision_hugepages_fails_closed_when_still_short_18789
test_check_hugepage_backing_pass_and_fail_modes_18789
test_provision_cluster_hugepages_rolling_18789
test_hugepages_gate_cells_and_ledger_adapters_18789
test_hugepages_wiring_cluster_setup_and_gates_18789
test_sriov_wan_vf_parser_cases_18582
test_check_wan_vf_vlan_zero_end_to_end_18582
test_sriov_wan_vf_wiring_and_gate_cell_18582
test_held_cell_lock_preflight_19520() {
	local d root locks udp_lock udp_owner udp_epoch loss_lock loss_owner loss_epoch
	local manifest out rc fails="" f epoch_after loss_epoch_after dead_pid
	d=$(mktemp -d)
	_xpf_19520_tmp="$d"
	trap 'rm -rf "${_xpf_19520_tmp:-}"; unset _xpf_19520_tmp' RETURN
	root="$d/repo"
	locks="$d/locks"
	mkdir -p "$root/test/incus" "$locks/xpf-cluster-state" "$d/bin"
	for f in cluster-setup.sh apply-cos-config.sh cos-apply-lib.sh rss-pin.sh \
		ipsec-9506-fixture.sh t12-g2-9506.sh \
		with-cluster.sh cluster-lock.sh cluster-build-identity.sh cluster-env.sh \
		deploy-lib.sh vm-target-guard.sh ha-assurance-lib.sh \
		loss-userspace-cluster.env tcp-userspace-cluster.env udp-userspace-cluster.env; do
		cp "$SCRIPT_DIR/$f" "$root/test/incus/$f"
	done
	chmod +x "$root/test/incus/cluster-setup.sh" "$root/test/incus/apply-cos-config.sh" \
		"$root/test/incus/rss-pin.sh" "$root/test/incus/ipsec-9506-fixture.sh" \
		"$root/test/incus/t12-g2-9506.sh" "$root/test/incus/with-cluster.sh"
	cat >"$d/bin/incus" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "list" ]]; then
	if [[ "${2:-}" == *: ]]; then name="${3:-}"; else name="${2#*:}"; fi
	printf '[{"name":"%s","type":"virtual-machine"}]\n' "$name"
	exit 0
fi
printf '%s\n' "$*" >>"${STUB_INCUS_LOG:?}"
if [[ "$*" == *"apt-daily.service"* ]]; then
	node="${2:-}"
	if [[ "${STUB_APT_MODE:-quiet}" == "busy" && "$node" == *"fw0"* ]]; then
		printf 'UNIT|apt-daily.service|3|activating\n'
	else
		printf 'UNIT|apt-daily.service|3|inactive\n'
	fi
	printf 'UNIT|apt-daily-upgrade.service|3|inactive\n'
	printf 'PS_OK\n'
	exit 0
fi
if [[ "$*" == *"ip -o link show"* ]]; then
	exit 0
fi
exit 0
STUB
	chmod +x "$d/bin/incus"

	udp_lock="$locks/xpf-cluster-udp.lock"
	udp_owner="$locks/xpf-cluster-udp.owner"
	udp_epoch="$locks/xpf-cluster-state/epoch-udp"
	printf 'epoch-sentinel-19520\n' >"$udp_epoch"
	loss_lock="$locks/xpf-cluster.lock"
	loss_owner="$locks/xpf-cluster.owner"
	loss_epoch="$locks/xpf-cluster-state/epoch"
	printf 'epoch-sentinel-loss-19520\n' >"$loss_epoch"
	manifest="$d/manifest.json"
	printf 'previous-attestation-19520\n' >"$manifest"
	bash -c 'exit 0' &
	dead_pid=$!
	wait "$dead_pid" || true

	# (1a) cluster-setup.sh deploy: held udp lock + loss env -> refused rc=2 (#19520/#19165)
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_CLUSTER_SETUP_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_SKIP_BUILD=1 \
			XPF_CLUSTER_APT_QUIET=0 \
			XPF_DEPLOY_MANIFEST="$manifest" \
			BPFRX_CLUSTER_ENV="test/incus/loss-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/cluster-setup.sh" deploy all 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$(<"$manifest")" != "previous-attestation-19520" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV="* || "$out" != *"is not the udp cluster"* ]]; then
		fails+=" deploy-mismatch(rc=$rc,incus=$([[ -s "$d/incus.log" ]] && echo touched || echo clean),out=${out//$'\n'/|})"
	fi

	# (1b) cluster-setup.sh deploy: held udp lock + matching udp env + APT_QUIET=1 + busy apt -> refused rc=2 (#19114)
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_CLUSTER_SETUP_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_SKIP_BUILD=1 \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=busy \
			XPF_DEPLOY_MANIFEST="$manifest" \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/cluster-setup.sh" deploy all 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ "$(<"$manifest")" != "previous-attestation-19520" ]] ||
		[[ "$out" != *"apt-daily.service=activating"* ]]; then
		fails+=" deploy-apt-busy(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (1c) cluster-setup.sh deploy: matching held udp lock + udp env + quiet apt passes lock preflight cleanly (no epoch bump)
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_CLUSTER_SETUP_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_SKIP_BUILD=1 \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=quiet \
			XPF_DEPLOY_MANIFEST="$manifest" \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/cluster-setup.sh" deploy all 2>&1
	)
	rc=$?
	epoch_after=$(cat "$udp_epoch")
	if ((rc != 1)) || [[ "$epoch_after" != "epoch-sentinel-19520" ]] ||
		[[ "$out" != *"no xpf_*.deb found in dist-deb/"* ]]; then
		fails+=" deploy-match-quiet(rc=$rc,epoch=$epoch_after,out=${out//$'\n'/|})"
	fi

	# (1d) cluster-setup.sh deploy: matching held udp lock + APT_QUIET=0 (normal wave) passes lock preflight with zero extra incus calls
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_CLUSTER_SETUP_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_SKIP_BUILD=1 \
			XPF_CLUSTER_APT_QUIET=0 \
			XPF_DEPLOY_MANIFEST="$manifest" \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/cluster-setup.sh" deploy all 2>&1
	)
	rc=$?
	epoch_after=$(cat "$udp_epoch")
	if ((rc != 1)) || [[ -s "$d/incus.log" ]] || [[ "$epoch_after" != "epoch-sentinel-19520" ]] ||
		[[ "$out" != *"no xpf_*.deb found in dist-deb/"* ]]; then
		fails+=" deploy-match-wave(rc=$rc,incus=$([[ -s "$d/incus.log" ]] && echo touched || echo clean),epoch=$epoch_after,out=${out//$'\n'/|})"
	fi

	# (1e) cluster-setup.sh deploy: non-executable with-cluster.sh fails closed before deb preflight
	chmod -x "$root/test/incus/with-cluster.sh"
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_CLUSTER_SETUP_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_SKIP_BUILD=1 \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/cluster-setup.sh" deploy all 2>&1
	)
	rc=$?
	chmod +x "$root/test/incus/with-cluster.sh"
	if ((rc == 0)) || [[ "$out" != *"missing or not executable"* ]]; then
		fails+=" deploy-nonexec-wc(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (1f) cluster-setup.sh deploy: unset BPFRX_CLUSTER_ENV under held udp lock -> refused rc=2 (legacy local != udp)
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_CLUSTER_SETUP_LOCK_CHECKED -u BPFRX_CLUSTER_ENV \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_SKIP_BUILD=1 \
			XPF_CLUSTER_APT_QUIET=0 \
			XPF_DEPLOY_MANIFEST="$manifest" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/cluster-setup.sh" deploy all 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$(<"$manifest")" != "previous-attestation-19520" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV is empty"* ]]; then
		fails+=" deploy-unset-env(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (1g) cluster-setup.sh restart (require_cluster_cell): unset BPFRX_CLUSTER_ENV under held udp lock -> refused rc=2
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_CLUSTER_SETUP_LOCK_CHECKED -u BPFRX_CLUSTER_ENV \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=0 \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/cluster-setup.sh" restart 0 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV is empty"* ]]; then
		fails+=" restart-unset-env(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (1h) cluster-setup.sh deploy: leaked/forged XPF_CLUSTER_SETUP_LOCK_CHECKED=1 does NOT bypass preflight
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_SETUP_LOCK_CHECKED=1 \
			XPF_CLUSTER_SKIP_BUILD=1 \
			XPF_CLUSTER_APT_QUIET=0 \
			XPF_DEPLOY_MANIFEST="$manifest" \
			BPFRX_CLUSTER_ENV="test/incus/loss-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/cluster-setup.sh" deploy all 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV="* || "$out" != *"is not the udp cluster"* ]]; then
		fails+=" deploy-leaked-marker(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (2a) apply-cos-config.sh: held udp lock + loss env -> refused rc=2, zero incus calls
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_APPLY_COS_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=0 \
			BPFRX_CLUSTER_ENV="test/incus/loss-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/apply-cos-config.sh" --unknown-flag-19520 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV="* || "$out" != *"is not the udp cluster"* ]]; then
		fails+=" cos-mismatch(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (2b) apply-cos-config.sh: held udp lock + matching udp env + APT_QUIET=1 + busy apt -> refused rc=2
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_APPLY_COS_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=busy \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/apply-cos-config.sh" --unknown-flag-19520 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ "$out" != *"apt-daily.service=activating"* ]]; then
		fails+=" cos-apt-busy(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (2c) apply-cos-config.sh: matching held udp lock + udp env + quiet apt passes lock preflight cleanly
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_APPLY_COS_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=quiet \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/apply-cos-config.sh" --unknown-flag-19520 2>&1
	)
	rc=$?
	epoch_after=$(cat "$udp_epoch")
	if ((rc != 2)) || [[ "$epoch_after" != "epoch-sentinel-19520" ]] ||
		[[ "$out" != *"unknown flag: --unknown-flag-19520"* ]]; then
		fails+=" cos-match-quiet(rc=$rc,epoch=$epoch_after,out=${out//$'\n'/|})"
	fi

	# (2d) apply-cos-config.sh: unset BPFRX_CLUSTER_ENV under held udp lock -> refused rc=2
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_APPLY_COS_LOCK_CHECKED -u BPFRX_CLUSTER_ENV \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=0 \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/apply-cos-config.sh" --unknown-flag-19520 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV="* || "$out" != *"is not the udp cluster"* ]]; then
		fails+=" cos-unset-env(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (2e) apply-cos-config.sh: non-executable with-cluster.sh fails closed (rc=2)
	chmod -x "$root/test/incus/with-cluster.sh"
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_APPLY_COS_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/apply-cos-config.sh" --unknown-flag-19520 2>&1
	)
	rc=$?
	chmod +x "$root/test/incus/with-cluster.sh"
	if ((rc != 2)) || [[ "$out" != *"missing or not executable"* ]]; then
		fails+=" cos-nonexec-wc(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (3a) rss-pin.sh pin: held udp lock + loss env -> refused rc=2, zero incus calls
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_RSS_PIN_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=0 \
			BPFRX_CLUSTER_ENV="test/incus/loss-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/rss-pin.sh" pin udp:xpf-udp-fw0 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV="* || "$out" != *"is not the udp cluster"* ]]; then
		fails+=" rss-mismatch(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (3b) rss-pin.sh pin: held udp lock + matching udp env + APT_QUIET=1 + busy apt -> refused rc=2
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_RSS_PIN_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=busy \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/rss-pin.sh" pin udp:xpf-udp-fw0 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ "$out" != *"apt-daily.service=activating"* ]]; then
		fails+=" rss-apt-busy(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (3c) rss-pin.sh pin: matching held udp lock + udp env + quiet apt passes lock preflight into rss_pin cleanly
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_RSS_PIN_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=quiet \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/rss-pin.sh" pin udp:xpf-udp-fw0 2>&1
	)
	rc=$?
	epoch_after=$(cat "$udp_epoch")
	if ((rc != 2)) || [[ "$epoch_after" != "epoch-sentinel-19520" ]] ||
		[[ "$out" != *"rss pin udp:xpf-udp-fw0:"* || "$out" == *"[with-cluster]"* ||
			"$out" == *"REFUSED:"* || "$out" == *"apt-daily.service"* ]]; then
		fails+=" rss-match-quiet(rc=$rc,epoch=$epoch_after,out=${out//$'\n'/|})"
	fi

	# (3d) rss-pin.sh pin: unset BPFRX_CLUSTER_ENV under held udp lock -> refused rc=2
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_RSS_PIN_LOCK_CHECKED -u BPFRX_CLUSTER_ENV \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=0 \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/rss-pin.sh" pin udp:xpf-udp-fw0 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV="* || "$out" != *"is not the udp cluster"* ]]; then
		fails+=" rss-unset-env(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (3e) rss-pin.sh pin: non-executable with-cluster.sh fails closed (rc=2)
	chmod -x "$root/test/incus/with-cluster.sh"
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env -u XPF_RSS_PIN_LOCK_CHECKED \
			PATH="$d/bin:$PATH" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			BPFRX_CLUSTER_ENV="test/incus/udp-userspace-cluster.env" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/rss-pin.sh" pin udp:xpf-udp-fw0 2>&1
	)
	rc=$?
	chmod +x "$root/test/incus/with-cluster.sh"
	if ((rc != 2)) || [[ "$out" != *"missing or not executable"* ]]; then
		fails+=" rss-nonexec-wc(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (4a)-(4e) ipsec-9506-fixture.sh (fix9506_require_lock): unconditionally targets loss
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=0 \
			STUB_INCUS_LOG="$d/incus.log" \
			bash -c 'source "$1" && fix9506_require_lock' _ "$root/test/incus/ipsec-9506-fixture.sh" 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV="* || "$out" != *"is not the udp cluster"* ]]; then
		fails+=" fix9506-udp-mismatch(rc=$rc,out=${out//$'\n'/|})"
	fi

	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$loss_lock" \
			XPF_CLUSTER_OWNER="$loss_owner" \
			XPF_CLUSTER_EPOCH="$loss_epoch" \
			XPF_CLUSTER_LOCK_HELD="${loss_lock}:${dead_pid}" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash -c 'source "$1" && fix9506_require_lock' _ "$root/test/incus/ipsec-9506-fixture.sh" 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ "$out" != *"without a live with-cluster lock"* ]]; then
		fails+=" fix9506-stale-pid(rc=$rc,out=${out//$'\n'/|})"
	fi

	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$loss_lock" \
			XPF_CLUSTER_OWNER="$loss_owner" \
			XPF_CLUSTER_EPOCH="$loss_epoch" \
			XPF_CLUSTER_LOCK_HELD="${loss_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=busy \
			STUB_INCUS_LOG="$d/incus.log" \
			bash -c 'source "$1" && fix9506_require_lock' _ "$root/test/incus/ipsec-9506-fixture.sh" 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ "$out" != *"apt-daily.service=activating"* ]]; then
		fails+=" fix9506-apt-busy(rc=$rc,out=${out//$'\n'/|})"
	fi

	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$loss_lock" \
			XPF_CLUSTER_OWNER="$loss_owner" \
			XPF_CLUSTER_EPOCH="$loss_epoch" \
			XPF_CLUSTER_LOCK_HELD="${loss_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=quiet \
			STUB_INCUS_LOG="$d/incus.log" \
			bash -c 'source "$1" && fix9506_require_lock' _ "$root/test/incus/ipsec-9506-fixture.sh" 2>&1
	)
	rc=$?
	loss_epoch_after=$(cat "$loss_epoch")
	if ((rc != 0)) || [[ "$loss_epoch_after" != "epoch-sentinel-loss-19520" ]]; then
		fails+=" fix9506-loss-ok(rc=$rc,epoch=$loss_epoch_after,out=${out//$'\n'/|})"
	fi

	chmod -x "$root/test/incus/with-cluster.sh"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_CLUSTER_LOCK="$loss_lock" \
			XPF_CLUSTER_OWNER="$loss_owner" \
			XPF_CLUSTER_EPOCH="$loss_epoch" \
			XPF_CLUSTER_LOCK_HELD="${loss_lock}:$$" \
			bash -c 'source "$1" && fix9506_require_lock' _ "$root/test/incus/ipsec-9506-fixture.sh" 2>&1
	)
	rc=$?
	chmod +x "$root/test/incus/with-cluster.sh"
	if ((rc != 2)) || [[ "$out" != *"missing or not executable"* ]]; then
		fails+=" fix9506-nonexec-wc(rc=$rc,out=${out//$'\n'/|})"
	fi

	# (5a)-(5d) t12-g2-9506.sh live-mode guard: unconditionally targets loss
	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$udp_lock" \
			XPF_CLUSTER_OWNER="$udp_owner" \
			XPF_CLUSTER_EPOCH="$udp_epoch" \
			XPF_CLUSTER_LOCK_HELD="${udp_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=0 \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/t12-g2-9506.sh" 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ -s "$d/incus.log" ]] ||
		[[ "$out" != *"REFUSED: BPFRX_CLUSTER_ENV="* || "$out" != *"is not the udp cluster"* ]]; then
		fails+=" t12-udp-mismatch(rc=$rc,out=${out//$'\n'/|})"
	fi

	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$loss_lock" \
			XPF_CLUSTER_OWNER="$loss_owner" \
			XPF_CLUSTER_EPOCH="$loss_epoch" \
			XPF_CLUSTER_LOCK_HELD="${loss_lock}:${dead_pid}" \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/t12-g2-9506.sh" 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ "$out" != *"missing with-cluster lock"* ]]; then
		fails+=" t12-stale-pid(rc=$rc,out=${out//$'\n'/|})"
	fi

	rm -f "$d/incus.log"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_WITH_CLUSTER_TEST_MODE=1 \
			XPF_WITH_CLUSTER_TEST_ROOT="$locks" \
			XPF_CLUSTER_LOCK="$loss_lock" \
			XPF_CLUSTER_OWNER="$loss_owner" \
			XPF_CLUSTER_EPOCH="$loss_epoch" \
			XPF_CLUSTER_LOCK_HELD="${loss_lock}:$$" \
			XPF_CLUSTER_APT_QUIET=1 \
			STUB_APT_MODE=busy \
			STUB_INCUS_LOG="$d/incus.log" \
			bash "$root/test/incus/t12-g2-9506.sh" 2>&1
	)
	rc=$?
	if ((rc != 2)) || [[ "$out" != *"apt-daily.service=activating"* ]]; then
		fails+=" t12-apt-busy(rc=$rc,out=${out//$'\n'/|})"
	fi

	chmod -x "$root/test/incus/with-cluster.sh"
	out=$(
		cd "$root" && env \
			PATH="$d/bin:$PATH" \
			XPF_CLUSTER_LOCK="$loss_lock" \
			XPF_CLUSTER_OWNER="$loss_owner" \
			XPF_CLUSTER_EPOCH="$loss_epoch" \
			XPF_CLUSTER_LOCK_HELD="${loss_lock}:$$" \
			bash "$root/test/incus/t12-g2-9506.sh" 2>&1
	)
	rc=$?
	chmod +x "$root/test/incus/with-cluster.sh"
	if ((rc != 2)) || [[ "$out" != *"missing cluster-lock.sh or with-cluster.sh"* ]]; then
		fails+=" t12-nonexec-wc(rc=$rc,out=${out//$'\n'/|})"
	fi

	if [[ -z "$fails" ]]; then
		ok "held-cell lock preflight (#19520): cluster-setup.sh (deploy/require_cluster_cell), apply-cos-config.sh, rss-pin.sh, ipsec-9506-fixture.sh, and t12-g2-9506.sh enforce cross-cluster/unset-env/stale-PID/leaked-marker/apt-quiet/non-exec refusal and lock-free same-cluster passthrough"
	else
		bad "held-cell lock preflight (#19520):$fails"
	fi
}

test_held_cell_lock_preflight_static_audit_19520() {
	local out rc
	out=$(python3 - "$SCRIPT_DIR" <<'PY' 2>&1
import pathlib
import re
import sys

incus_dir = pathlib.Path(sys.argv[1])
# Exempt files for xpf_cluster_lock_held scan: lock definition/wrapper,
# read-only F-158 probe, and hardcoded-loss raw-flock interop helper.
exempt_lock_held = {
    "with-cluster.sh",
    "cluster-lock.sh",
    "test-connectivity.sh",
    "wg-interop.sh",
}

def strip_comment_lines(text):
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))

def check_self_lock_block(label, text, require_env_fwd=True):
    code = strip_comment_lines(text)
    errs = []
    if not re.search(r'\[\[\s*!\s*-x\s+"?\$[A-Za-z_][A-Za-z0-9_]*"?\s*\]\]', code):
        errs.append(f"{label}: missing fail-closed -x check on with-cluster.sh")
    if not re.search(r'LOCK_CHECKED="?[^"\n]+', code):
        errs.append(f"{label}: missing LOCK_CHECKED self-re-exec marker")
    elif_m = re.search(
        r'\belif\b[^\n]*XPF_CLUSTER_LOCK_HELD[^\n]*LOCK_CHECKED[^\n]*XPF_CLUSTER_LOCK_HELD'
        r'|\belif\b[^\n]*LOCK_CHECKED[^\n]*XPF_CLUSTER_LOCK_HELD',
        code,
    )
    if not elif_m:
        errs.append(f"{label}: missing elif matching LOCK_CHECKED against XPF_CLUSTER_LOCK_HELD")
        tail = code
    else:
        tail = code[elif_m.end():]
    else_m = re.search(r'\belse\b([\s\S]*?)\bfi\b', tail)
    elif_body = tail[:else_m.start()] if (elif_m and else_m) else tail
    if not re.search(r'\bunset\s+[A-Za-z0-9_]*LOCK_CHECKED\b', elif_body):
        errs.append(f"{label}: missing unset of LOCK_CHECKED on self-re-exec consumption")
    if not else_m or not re.search(r'-- true\b', else_m.group(1)):
        errs.append(f"{label}: missing else-branch re-entrant with-cluster.sh -- true preflight")
    elif require_env_fwd and not re.search(r'BPFRX_CLUSTER_ENV=', else_m.group(1)):
        errs.append(f"{label}: else-branch -- true preflight missing explicit BPFRX_CLUSTER_ENV forwarding")
    return errs

def check_require_lock_block(label, text):
    code = strip_comment_lines(text)
    errs = []
    if not re.search(r'!\s*-r\s+"?\$[A-Za-z_][A-Za-z0-9_]*"?', code):
        errs.append(f"{label}: missing fail-closed -r check on cluster-lock.sh")
    if not re.search(r'!\s*-x\s+"?\$[A-Za-z_][A-Za-z0-9_]*"?', code):
        errs.append(f"{label}: missing fail-closed -x check on with-cluster.sh")
    if not re.search(r'!\s*xpf_cluster_lock_held\b', code):
        errs.append(f"{label}: missing xpf_cluster_lock_held live-ancestry check")
    if not re.search(r'BPFRX_CLUSTER_ENV=[^\n]*loss-userspace-cluster\.env[\s\S]*?-- true\b', code):
        errs.append(f"{label}: missing loss-userspace-cluster.env with-cluster.sh -- true preflight")
    return errs

errors = []
audited_counts = {}
direct_held_env_files = set()

for p in sorted(incus_dir.glob("*.sh")):
    if p.name.endswith("-selftest.sh"):
        continue
    src = p.read_text(encoding="utf-8")
    code = strip_comment_lines(src)

    # Track every script whose code references XPF_CLUSTER_LOCK_HELD directly
    # (excluding selftest-only `env -u XPF_CLUSTER_LOCK_HELD` lines).
    non_unset_held = [
        l for l in code.splitlines()
        if "XPF_CLUSTER_LOCK_HELD" in l and "env -u XPF_CLUSTER_LOCK_HELD" not in l
    ]
    if non_unset_held:
        direct_held_env_files.add(p.name)

    if p.name in exempt_lock_held:
        continue
    call_lines = [
        l for l in code.splitlines()
        if re.search(r'\bxpf_cluster_lock_held\b', l)
        and not re.search(r'\bdeclare\s+-F\s+xpf_cluster_lock_held\b', l)
    ]
    if not call_lines:
        continue
    audited_counts[p.name] = len(call_lines)
    if p.name == "cluster-setup.sh":
        for fn in ("require_cluster_cell", "cmd_deploy"):
            m = re.search(rf"^{fn}\(\) \{{[^\n]*\n(.*?)^\}}", code, re.M | re.S)
            if not m:
                errors.append(f"cluster-setup.sh: could not extract {fn} from comment-stripped code")
            else:
                errors.extend(check_self_lock_block(f"cluster-setup.sh:{fn}", m.group(1), require_env_fwd=True))
    elif p.name in ("apply-cos-config.sh", "rss-pin.sh", "cluster-cell.sh"):
        errors.extend(check_self_lock_block(p.name, code, require_env_fwd=True))
    elif p.name == "harness-result.sh":
        errors.extend(check_self_lock_block(p.name, code, require_env_fwd=False))
    elif p.name == "ipsec-9506-fixture.sh":
        m = re.search(r"^fix9506_require_lock\(\) \{[^\n]*\n(.*?)^\}", code, re.M | re.S)
        if not m:
            errors.append("ipsec-9506-fixture.sh: could not extract fix9506_require_lock")
        else:
            errors.extend(check_require_lock_block("ipsec-9506-fixture.sh:fix9506_require_lock", m.group(1)))
    elif p.name == "t12-g2-9506.sh":
        errors.extend(check_require_lock_block("t12-g2-9506.sh", code))

expected_counts = {
    "apply-cos-config.sh": 1,
    "cluster-cell.sh": 1,
    "cluster-setup.sh": 2,
    "harness-result.sh": 1,
    "ipsec-9506-fixture.sh": 1,
    "rss-pin.sh": 1,
    "t12-g2-9506.sh": 1,
}
if audited_counts != expected_counts:
    errors.append(f"audited call-site count drift: got {audited_counts}, expected {expected_counts}")

expected_direct_held = {
    "apply-cos-config.sh",
    "cluster-cell.sh",
    "cluster-lock.sh",
    "cluster-setup.sh",
    "harness-result.sh",
    "mouse-target-setup.sh",
    "rss-pin.sh",
    "with-cluster.sh",
}
if direct_held_env_files != expected_direct_held:
    errors.append(
        f"direct XPF_CLUSTER_LOCK_HELD allowlist drift: got {sorted(direct_held_env_files)}, "
        f"expected {sorted(expected_direct_held)}"
    )

# Negative controls: verify the audit catches every regression class.
neg_missing_else = check_self_lock_block(
    "neg-missing-else",
    'if [[ ! -x "$wc" ]]; then exit 2; fi\n'
    'if ! xpf_cluster_lock_held; then XPF_X_LOCK_CHECKED="a:1" exec "$wc" "p" -- x\n'
    'elif [[ "$XPF_X_LOCK_CHECKED" == "$XPF_CLUSTER_LOCK_HELD" ]]; then unset XPF_X_LOCK_CHECKED\n'
    'fi\n',
)
if not any("missing else-branch" in e for e in neg_missing_else):
    errors.append("negative control failed to catch missing else-branch")

neg_commented_true = check_self_lock_block(
    "neg-commented-true",
    'if [[ ! -x "$wc" ]]; then exit 2; fi\n'
    'if ! xpf_cluster_lock_held; then XPF_X_LOCK_CHECKED="a:1" exec "$wc" "p" -- x\n'
    'elif [[ "$XPF_X_LOCK_CHECKED" == "$XPF_CLUSTER_LOCK_HELD" ]]; then unset XPF_X_LOCK_CHECKED\n'
    'else\n'
    '  # BPFRX_CLUSTER_ENV="" "$wc" "p" -- true\n'
    '  :\n'
    'fi\n',
)
if not any("missing else-branch" in e for e in neg_commented_true):
    errors.append("negative control failed to catch commented-out -- true in else-branch")

neg_missing_unset = check_self_lock_block(
    "neg-missing-unset",
    'if [[ ! -x "$wc" ]]; then exit 2; fi\n'
    'if ! xpf_cluster_lock_held; then XPF_X_LOCK_CHECKED="a:1" exec "$wc" "p" -- x\n'
    'else\n'
    '  BPFRX_CLUSTER_ENV="" "$wc" "p" -- true\n'
    'fi\n',
)
if not any("missing elif" in e for e in neg_missing_unset) or not any("missing unset" in e for e in neg_missing_unset):
    errors.append("negative control failed to catch missing elif/unset LOCK_CHECKED")

neg_missing_env = check_self_lock_block(
    "neg-missing-env",
    'if [[ ! -x "$wc" ]]; then exit 2; fi\n'
    'if ! xpf_cluster_lock_held; then XPF_X_LOCK_CHECKED="a:1" exec "$wc" "p" -- x\n'
    'elif [[ "$XPF_X_LOCK_CHECKED" == "$XPF_CLUSTER_LOCK_HELD" ]]; then unset XPF_X_LOCK_CHECKED\n'
    'else\n'
    '  "$wc" "p" -- true\n'
    'fi\n',
)
if not any("missing explicit BPFRX_CLUSTER_ENV" in e for e in neg_missing_env):
    errors.append("negative control failed to catch missing BPFRX_CLUSTER_ENV forwarding")

if errors:
    print("\n".join(errors))
    sys.exit(1)
PY
	)
	rc=$?
	if ((rc == 0)); then
		ok "held-cell lock preflight static audit (#19520): all 8 lock-guard call sites across 7 scripts (and XPF_CLUSTER_LOCK_HELD allowlist) verified from comment-stripped code with 4 negative controls"
	else
		bad "held-cell lock preflight static audit (#19520): ${out//$'\n'/ | }"
	fi
}

# ── #19522 (H59-R2-F4 + H59-R2-F5): scoped per-RG rejoin & takeover-ready ──
# test-ha-crash.sh previously evaluated no-auto-preempt rejoin with unscoped
# `grep -q "node0.*secondary"`, which passed on partial preemption (RG0
# secondary, RG1 primary) and on `secondary-hold` (prefix match). Sibling
# return-crash smokes (test-double-failover.sh, test-chained-crash.sh) waited
# on unscoped `grep -qi "Takeover ready.*yes"`, which RG0 alone satisfied
# before data RGs (RG1/RG2) finished userspace/VIP readiness checks.

test_rejoin_secondary_hold_and_partial_preempt_19522() {
	local partial_preempt all_hold one_hold dup_row dup_rg stray_row clean_sec clean_crlf
	local committed_fixture="$SCRIPT_DIR/../fixtures/ha-assurance/rg1-failback-mid-node1-18686.status"
	local missing=()

	partial_preempt=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None

Redundancy group: 1 , Failover count: 2
node0  200      primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=active vrrp-master=none
node1  100      secondary      no       no       None

Redundancy group: 2 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None
EOF
	)

	all_hold=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary-hold no       no       None
  Takeover ready: no (sync hold)
node1  100      primary        no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary-hold no       no       None
  Takeover ready: no (sync hold)
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 1
node0  200      secondary-hold no       no       None
  Takeover ready: no (sync hold)
node1  100      primary        no       no       None
EOF
	)

	one_hold=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
node1  100      primary        no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary-hold no       no       None
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 1
node0  200      secondary      no       no       None
node1  100      primary        no       no       None
EOF
	)

	dup_row=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      primary        no       no       None
node0  200      secondary      no       no       None
EOF
	)

	dup_rg=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None

Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
EOF
	)

	stray_row=$(cat <<'EOF'
node0  200      secondary      no       no       None
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
EOF
	)

	clean_sec=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None
EOF
	)
	clean_crlf=$(printf '%s\n' "$clean_sec" | sed 's/$/\r/')

	# Counterfactuals: retired `grep -q "node0.*secondary"` falsely matched every one.
	printf '%s\n' "$partial_preempt" | grep -q "node0.*secondary" || missing+=("counterfactual(partial_preempt)")
	printf '%s\n' "$all_hold" | grep -q "node0.*secondary" || missing+=("counterfactual(all_hold)")
	printf '%s\n' "$one_hold" | grep -q "node0.*secondary" || missing+=("counterfactual(one_hold)")

	# Scoped predicate must reject partial preemption, secondary-hold, and malformed blocks.
	! (printf '%s\n' "$partial_preempt" | deploy_node_role_every_rg_ok node0 secondary) || missing+=("accepted-partial-preempt-as-secondary")
	! (printf '%s\n' "$partial_preempt" | deploy_node_role_every_rg_ok node0 primary) || missing+=("accepted-partial-preempt-as-primary")
	! (printf '%s\n' "$all_hold" | deploy_node_role_every_rg_ok node0 secondary) || missing+=("accepted-all-secondary-hold")
	! (printf '%s\n' "$all_hold" | deploy_node_role_every_rg_ok node0 primary) || missing+=("accepted-all-secondary-hold-as-primary")
	! (printf '%s\n' "$one_hold" | deploy_node_role_every_rg_ok node0 secondary) || missing+=("accepted-one-secondary-hold")
	! (printf '%s\n' "$dup_row" | deploy_node_role_every_rg_ok node0 secondary) || missing+=("accepted-duplicate-node-row")
	! (printf '%s\n' "$dup_rg" | deploy_node_role_every_rg_ok node0 secondary) || missing+=("accepted-duplicate-rg-header")
	! (printf '%s\n' "$stray_row" | deploy_node_role_every_rg_ok node0 secondary) || missing+=("accepted-stray-node-row")

	# Real committed mid-failback capture: node0 split (secondary/primary/secondary),
	# node1 split with secondary-hold on RG1.
	if [[ ! -r "$committed_fixture" ]]; then
		missing+=("missing-committed-fixture")
	else
		grep -q "node0.*secondary" "$committed_fixture" || missing+=("counterfactual(committed-node0)")
		grep -q "node1.*secondary" "$committed_fixture" || missing+=("counterfactual(committed-node1)")
		! deploy_node_role_every_rg_ok node0 secondary <"$committed_fixture" || missing+=("accepted-committed-node0-secondary")
		! deploy_node_role_every_rg_ok node0 primary <"$committed_fixture" || missing+=("accepted-committed-node0-primary")
		! deploy_node_role_every_rg_ok node1 secondary <"$committed_fixture" || missing+=("accepted-committed-node1-secondary")
		! deploy_node_role_every_rg_ok node1 primary <"$committed_fixture" || missing+=("accepted-committed-node1-primary")
	fi

	# Clean 3-RG secondary rejoin (and CRLF variant) must pass.
	printf '%s\n' "$clean_sec" | deploy_node_role_every_rg_ok node0 secondary || missing+=("rejected-clean-secondary")
	printf '%s\n' "$clean_sec" | deploy_node_role_every_rg_ok node1 primary || missing+=("rejected-clean-primary")
	printf '%s\n' "$clean_crlf" | deploy_node_role_every_rg_ok node0 secondary || missing+=("rejected-clean-crlf")

	if ((${#missing[@]} == 0)); then
		ok "rejoin per-RG role oracle (#19522): rejects partial preemption, secondary-hold, committed split, and malformed rows; accepts clean 3-RG rejoin"
	else
		bad "rejoin per-RG role oracle (#19522): ${missing[*]}"
	fi
}

test_takeover_ready_every_rg_19522() {
	local rg0_yes_data_no rg0_yes_rg1_no_rg2_yes reason_yes yes_suffix
	local missing_line dup_line stray_line dup_rg all_yes all_yes_crlf
	local committed_fixture="$SCRIPT_DIR/../fixtures/ha-assurance/rg1-failback-mid-node1-18686.status"
	local fn_src out_fail out_pass rc_fail rc_pass missing=()

	rg0_yes_data_no=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: no (userspace helper not ready)
  Transfer ready: no (userspace helper not ready)
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: no (takeover hold: 4s of 10s remaining)
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None
EOF
	)

	rg0_yes_rg1_no_rg2_yes=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
node1  100      primary        no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: no (userspace XSK not live)
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
node1  100      primary        no       no       None
EOF
	)

	reason_yes=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes

Redundancy group: 1 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: no (peer yes)
EOF
	)

	yes_suffix=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes

Redundancy group: 1 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes (pending)
EOF
	)

	missing_line=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes

Redundancy group: 1 , Failover count: 1
node0  200      secondary      no       no       None
  Transfer ready: yes

Redundancy group: 2 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
EOF
	)

	dup_line=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes

Redundancy group: 1 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: no (sync hold)
  Takeover ready: yes
EOF
	)

	stray_line=$(cat <<'EOF'
  Takeover ready: yes
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
EOF
	)

	dup_rg=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes

Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
EOF
	)

	all_yes=$(cat <<'EOF'
Redundancy group: 0 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 1
node0  200      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=inactive vrrp-master=none
node1  100      primary        no       no       None
EOF
	)
	all_yes_crlf=$(printf '%s\n' "$all_yes" | sed 's/$/\r/')

	# Counterfactuals: retired `grep -qi "Takeover ready.*yes"` falsely matched mixed fixtures.
	printf '%s\n' "$rg0_yes_data_no" | grep -qi "Takeover ready.*yes" || missing+=("counterfactual(rg0_yes_data_no)")
	printf '%s\n' "$rg0_yes_rg1_no_rg2_yes" | grep -qi "Takeover ready.*yes" || missing+=("counterfactual(rg0_yes_rg1_no_rg2_yes)")

	# Per-RG helper must reject every partial, malformed, or empty status.
	! (printf '%s\n' "$rg0_yes_data_no" | deploy_takeover_ready_every_rg) || missing+=("accepted-rg0-yes-data-no")
	! (printf '%s\n' "$rg0_yes_rg1_no_rg2_yes" | deploy_takeover_ready_every_rg) || missing+=("accepted-rg1-no")
	! (printf '%s\n' "$reason_yes" | deploy_takeover_ready_every_rg) || missing+=("accepted-reason-with-yes")
	! (printf '%s\n' "$yes_suffix" | deploy_takeover_ready_every_rg) || missing+=("accepted-yes-with-suffix")
	! (printf '%s\n' "$missing_line" | deploy_takeover_ready_every_rg) || missing+=("accepted-missing-takeover-line")
	! (printf '%s\n' "$dup_line" | deploy_takeover_ready_every_rg) || missing+=("accepted-dup-takeover-line")
	! (printf '%s\n' "$stray_line" | deploy_takeover_ready_every_rg) || missing+=("accepted-stray-takeover-line")
	! (printf '%s\n' "$dup_rg" | deploy_takeover_ready_every_rg) || missing+=("accepted-dup-rg-header")
	! (printf '%s' "" | deploy_takeover_ready_every_rg) || missing+=("accepted-empty")
	! (printf '%s\n' "Cluster not configured" | deploy_takeover_ready_every_rg) || missing+=("accepted-unconfigured")

	# All-yes fixtures (including CRLF and real committed capture) must pass.
	printf '%s\n' "$all_yes" | deploy_takeover_ready_every_rg || missing+=("rejected-all-yes")
	printf '%s\n' "$all_yes_crlf" | deploy_takeover_ready_every_rg || missing+=("rejected-all-yes-crlf")
	if [[ -r "$committed_fixture" ]]; then
		deploy_takeover_ready_every_rg <"$committed_fixture" || missing+=("rejected-committed-all-yes")
	else
		missing+=("missing-committed-fixture")
	fi

	# Drive the real check_session_sync extracted from test-chained-crash.sh.
	fn_src=$(awk '/^check_session_sync\(\) \{$/ { capture=1 } capture { print } capture && /^}$/ { exit }' "$SCRIPT_DIR/test-chained-crash.sh")
	if [[ -z "$fn_src" ]]; then
		missing+=("missing-check_session_sync")
	else
		rc_fail=0
		out_fail=$(
			OUT="$rg0_yes_data_no"
			incus() { printf '%s\n' "$OUT"; }
			pass() { printf 'PASS:%s\n' "$*"; }
			fail() { printf 'FAIL:%s\n' "$*"; }
			eval "$fn_src"
			check_session_sync "mixed" "fw0"
		) || rc_fail=$?
		if ((rc_fail == 0)) || [[ "$out_fail" != FAIL:* ]]; then
			missing+=("check_session_sync-accepted-mixed(rc=$rc_fail,out=$out_fail)")
		fi
		rc_pass=0
		out_pass=$(
			OUT="$all_yes"
			incus() { printf '%s\n' "$OUT"; }
			pass() { printf 'PASS:%s\n' "$*"; }
			fail() { printf 'FAIL:%s\n' "$*"; }
			eval "$fn_src"
			check_session_sync "ready" "fw0"
		) || rc_pass=$?
		if ((rc_pass != 0)) || [[ "$out_pass" != PASS:* ]]; then
			missing+=("check_session_sync-rejected-all-yes(rc=$rc_pass,out=$out_pass)")
		fi
	fi

	if ((${#missing[@]} == 0)); then
		ok "takeover-ready per-RG oracle (#19522): rejects RG0=yes/RG1=no, suffixes, missing/dup/empty; accepts all-yes and check_session_sync"
	else
		bad "takeover-ready per-RG oracle (#19522): ${missing[*]}"
	fi
}

ha_unscoped_grep_census_problems_19522() {
	local dir="$1" f base code n_sec n_pri n_tr n_sec1
	for f in "$dir"/test-*.sh; do
		[[ -r "$f" ]] || continue
		base=$(basename "$f")
		[[ "$base" == *-selftest.sh ]] && continue
		code=$(grep -v '^[[:space:]]*#' "$f")
		# Unscoped node[01].*(primary|secondary) greps (same-line Redundancy group:
		# scoping such as test-failover.sh:2382 is allowed).
		if awk '
			/(^|[|;&([:space:]])e?grep[[:space:]]/ && /node(\[01\]|[01]).*(primary|secondary)/ && !/Redundancy group:/ { hit = 1 }
			END { exit !hit }
		' <<<"$code"; then
			echo "${base}(unscoped-role-grep)"
		fi
		# Any grep for Takeover ready across HA smokes is unscoped over multi-RG output.
		if awk '
			{ low = tolower($0) }
			low ~ /(^|[|;&([:space:]])e?grep[[:space:]]/ && low ~ /takeover.*ready/ { hit = 1 }
			END { exit !hit }
		' <<<"$code"; then
			echo "${base}(unscoped-takeover-ready-grep)"
		fi
	done

	# Positive site pins so required checks cannot be removed instead of scoped.
	if [[ ! -r "$dir/test-ha-crash.sh" ]]; then
		echo "test-ha-crash.sh(missing)"
	else
		code=$(grep -v '^[[:space:]]*#' "$dir/test-ha-crash.sh")
		n_sec=$(grep -c 'deploy_node_role_every_rg_ok node0 secondary' <<<"$code" || true)
		n_pri=$(grep -c 'deploy_node_role_every_rg_ok node0 primary' <<<"$code" || true)
		((n_sec >= 3 && n_pri >= 3)) || echo "test-ha-crash.sh(missing-rejoin-role-pin)"
	fi
	if [[ ! -r "$dir/test-double-failover.sh" ]]; then
		echo "test-double-failover.sh(missing)"
	else
		code=$(grep -v '^[[:space:]]*#' "$dir/test-double-failover.sh")
		n_tr=$(grep -c 'deploy_takeover_ready_every_rg' <<<"$code" || true)
		n_sec=$(grep -c 'deploy_node_role_every_rg_ok node0 secondary' <<<"$code" || true)
		((n_tr >= 1 && n_sec >= 1)) || echo "test-double-failover.sh(missing-takeover-ready-pin)"
	fi
	if [[ ! -r "$dir/test-chained-crash.sh" ]]; then
		echo "test-chained-crash.sh(missing)"
	else
		code=$(grep -v '^[[:space:]]*#' "$dir/test-chained-crash.sh")
		n_tr=$(grep -c 'deploy_takeover_ready_every_rg' <<<"$code" || true)
		n_sec=$(grep -c 'deploy_node_role_every_rg_ok node0 secondary' <<<"$code" || true)
		n_sec1=$(grep -c 'deploy_node_role_every_rg_ok node1 secondary' <<<"$code" || true)
		((n_tr >= 2 && n_sec >= 1 && n_sec1 >= 1)) || echo "test-chained-crash.sh(missing-takeover-ready-pin)"
	fi
}

test_ha_smoke_unscoped_grep_census_19522() {
	local real fixture problems f missing=()
	real=$(ha_unscoped_grep_census_problems_19522 "$SCRIPT_DIR")
	[[ -z "$real" ]] || missing+=("real smokes: $(tr '\n' ' ' <<<"$real")")

	fixture=$(mktemp -d)
	for f in "$SCRIPT_DIR"/test-*.sh; do
		[[ -r "$f" ]] || continue
		[[ "$(basename "$f")" == *-selftest.sh ]] && continue
		cp "$f" "$fixture/$(basename "$f")"
	done
	# Negative controls: reverting any banned pattern or dropping pins must fail.
	# shellcheck disable=SC2016 # literal harness lines, not expansions
	printf '%s\n' 'if echo "$fw0_status" | grep -q "node0.*secondary"; then :; fi' >>"$fixture/test-ha-crash.sh"
	# shellcheck disable=SC2016
	printf '%s\n' "if echo \"\$fw1_status\" | grep -qE 'node1.*primary'; then :; fi" >>"$fixture/test-chained-crash.sh"
	# shellcheck disable=SC2016
	printf '%s\n' 'if echo "$status" | grep -qi "Takeover ready.*yes"; then :; fi' >>"$fixture/test-double-failover.sh"
	sed -i 's/deploy_takeover_ready_every_rg/true/g' "$fixture/test-chained-crash.sh"
	sed -i 's/deploy_node_role_every_rg_ok node0 secondary/true/g' "$fixture/test-ha-crash.sh"
	problems=$(ha_unscoped_grep_census_problems_19522 "$fixture")
	rm -rf "$fixture"

	for f in \
		"test-ha-crash.sh(unscoped-role-grep)" \
		"test-chained-crash.sh(unscoped-role-grep)" \
		"test-double-failover.sh(unscoped-takeover-ready-grep)" \
		"test-chained-crash.sh(missing-takeover-ready-pin)" \
		"test-ha-crash.sh(missing-rejoin-role-pin)"; do
		[[ "$problems" == *"$f"* ]] || missing+=("control not flagged: $f")
	done

	if ((${#missing[@]} == 0)); then
		ok "HA smoke unscoped-grep census (#19522): all test-*.sh clean, site pins present, 5 revert controls caught"
	else
		bad "HA smoke unscoped-grep census (#19522): ${missing[*]}"
	fi
}

# #19427: prepare-deb, deploy_select_deb, and deploy_write_manifest refuse
# any exact-stock or operator-bump deb whose X-Xpf-Helper-Source-Stamp is
# missing or disagrees with this checkout's userspace-dp source stamp.
test_helper_source_stamp_enforcement_19427() {
	if ! command -v dpkg-deb >/dev/null 2>&1; then
		echo "  (skipped #19427: dpkg-deb unavailable)"
		return
	fi
	setup_make_fixture
	local stock="0.0.29999+g0ce804221fda"
	local wrong_stamp="00000000000000000000000000000000"
	local good_stamp
	good_stamp=$(sh "$SCRIPT_DIR/../../userspace-dp/build_support/dp-source-stamp.sh")
	[[ "$good_stamp" != "$wrong_stamp" ]] || wrong_stamp="ffffffffffffffffffffffffffffffff"

	# 1. Exact stock deb with mismatched helper stamp -> rebuild.
	_make_fixture_deb "$MAKE_FIXTURE_OUT/xpf_${stock}_amd64.deb" "$stock" "$wrong_stamp"
	local out rc=0 got=""
	out=$(_make_n prepare-deb DEB_GIT_COUNT=29999 DEB_GIT_SHA=0ce804221fda DEB_GIT_DIRTY=); rc=$?
	got=$(XPF_STOCK_DEB_VERSION="$stock" deploy_select_deb "$MAKE_FIXTURE_OUT" 2>/dev/null) || got=""
	if [[ $rc -eq 0 && "$out" == *"stale_helper_stamp=1"* && "$out" == *"dpkg-buildpackage"* && -z "$got" ]]; then
		ok "#19427: prepare-deb and deploy_select_deb refuse exact-stock deb with wrong helper stamp"
	else
		bad "#19427 wrong helper stamp: rc=$rc got='$got' out='$out'"
	fi

	# 2. Exact stock deb with missing helper stamp (pre-#19427 deb) -> rebuild.
	rm -f "$MAKE_FIXTURE_OUT"/xpf_*.deb
	_make_fixture_deb "$MAKE_FIXTURE_OUT/xpf_${stock}_amd64.deb" "$stock" "-none-"
	out=$(_make_n prepare-deb DEB_GIT_COUNT=29999 DEB_GIT_SHA=0ce804221fda DEB_GIT_DIRTY=); rc=$?
	got=$(XPF_STOCK_DEB_VERSION="$stock" deploy_select_deb "$MAKE_FIXTURE_OUT" 2>/dev/null) || got=""
	if [[ $rc -eq 0 && "$out" == *"stale_helper_stamp=1"* && "$out" == *"dpkg-buildpackage"* && -z "$got" ]]; then
		ok "#19427: prepare-deb and deploy_select_deb refuse exact-stock deb missing helper stamp"
	else
		bad "#19427 missing helper stamp: rc=$rc got='$got' out='$out'"
	fi

	# 3. Matching helper stamp -> reused by both prepare-deb and deploy_select_deb.
	rm -f "$MAKE_FIXTURE_OUT"/xpf_*.deb
	_make_fixture_deb "$MAKE_FIXTURE_OUT/xpf_${stock}_amd64.deb" "$stock" "$good_stamp"
	out=$(_make_n prepare-deb DEB_GIT_COUNT=29999 DEB_GIT_SHA=0ce804221fda DEB_GIT_DIRTY=); rc=$?
	got=$(XPF_STOCK_DEB_VERSION="$stock" deploy_select_deb "$MAKE_FIXTURE_OUT" 2>/dev/null) || got=""
	if [[ $rc -eq 0 && "$out" == *"Reusing prebuilt deb"* && "$out" != *"dpkg-buildpackage"* && "$got" == "$MAKE_FIXTURE_OUT/xpf_${stock}_amd64.deb" ]]; then
		ok "#19427: prepare-deb and deploy_select_deb reuse exact-stock deb with matching helper stamp"
	else
		bad "#19427 matching helper stamp: rc=$rc got='$got' out='$out'"
	fi

	# 4. deploy_write_manifest refuses unpinned checkout deb with wrong helper stamp
	#    and records helper_source_stamp when matching (self-contained temp git
	#    checkout so this runs even on no-git runner lanes).
	local mfix="$MAKE_FIXTURE_OUT/manifest-repo"
	mkdir -p "$mfix/userspace-dp/src" "$mfix/userspace-dp/csrc" "$mfix/userspace-dp/build_support"
	cp -a "$SCRIPT_DIR/../../userspace-dp/build_support/dp-source-stamp.sh" "$mfix/userspace-dp/build_support/"
	printf '[package]\nname="xpf-userspace-dp"\nversion="0.1.0"\n' >"$mfix/userspace-dp/Cargo.toml"
	printf 'version = 4\n' >"$mfix/userspace-dp/Cargo.lock"
	printf '[toolchain]\nchannel = "1.98.1"\n' >"$mfix/userspace-dp/rust-toolchain.toml"
	printf 'fn main() {}\n' >"$mfix/userspace-dp/build.rs"
	printf 'fn main() {}\n' >"$mfix/userspace-dp/src/main.rs"
	printf 'int x = 0;\n' >"$mfix/userspace-dp/csrc/xsk_bridge.c"
	git -C "$mfix" init -q
	git -C "$mfix" config user.email t@t
	git -C "$mfix" config user.name t
	git -C "$mfix" add userspace-dp && git -C "$mfix" commit -qm init
	local head12 head_count head_stock mfix_stamp bad_deb good_deb manifest err
	head12=$(git -C "$mfix" rev-parse --short=12 HEAD)
	head_count=$(git -C "$mfix" rev-list --count HEAD)
	head_stock="0.0.${head_count}+g${head12}"
	mfix_stamp=$(sh "$mfix/userspace-dp/build_support/dp-source-stamp.sh" "$mfix/userspace-dp")
	[[ "$mfix_stamp" != "$wrong_stamp" ]] || wrong_stamp="11111111111111111111111111111111"
	bad_deb="$MAKE_FIXTURE_OUT/xpf_${head_stock}_amd64.deb"
	manifest="$MAKE_FIXTURE_OUT/manifest.json"
	err="$MAKE_FIXTURE_OUT/manifest.err"
	_make_fixture_deb "$bad_deb" "$head_stock" "$wrong_stamp"
	rc=0
	(
		unset XPF_DEPLOY_DEB_VERSION XPF_DEPLOY_DEB_PATH
		XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$mfix" "$bad_deb" "$head12" 0
	) >/dev/null 2>"$err" || rc=$?
	if (( rc != 0 )) && [[ "$(<"$err")" == *"X-Xpf-Helper-Source-Stamp"* ]]; then
		ok "#19427: deploy_write_manifest refuses unpinned deb with wrong helper stamp"
	else
		bad "#19427 manifest wrong stamp: rc=$rc err='$(<"$err")'"
	fi

	good_deb="$MAKE_FIXTURE_OUT/xpf_${head_stock}_amd64.deb"
	_make_fixture_deb "$good_deb" "$head_stock" "$mfix_stamp"
	rc=0
	(
		unset XPF_DEPLOY_DEB_VERSION XPF_DEPLOY_DEB_PATH
		XPF_DEPLOY_MANIFEST="$manifest" deploy_write_manifest "$mfix" "$good_deb" "$head12" 0
	) >/dev/null 2>"$err" || rc=$?
	if (( rc == 0 )) && grep -q "\"helper_source_stamp\":\"$mfix_stamp\"" "$manifest"; then
		ok "#19427: deploy_write_manifest records matching helper_source_stamp in manifest"
	else
		bad "#19427 manifest matching stamp: rc=$rc err='$(<"$err")' manifest='$(cat "$manifest" 2>/dev/null || true)'"
	fi

	# 5. deploy_select_deb fails closed if dp-source-stamp.sh fails (never
	#    silently degrades to empty stamp and reuses a deb).
	rm -f "$mfix/userspace-dp/Cargo.lock"
	rc=0
	got=$(
		unset XPF_DEPLOY_DEB_VERSION XPF_DEPLOY_DEB_PATH XPF_STOCK_HELPER_SOURCE_STAMP
		PROJECT_ROOT="$mfix" XPF_STOCK_DEB_VERSION="$head_stock" \
			deploy_select_deb "$MAKE_FIXTURE_OUT" 2>"$err"
	) || rc=$?
	if (( rc != 0 )) && [[ -z "$got" ]]; then
		ok "#19427: deploy_select_deb fails closed when dp-source-stamp.sh fails"
	else
		bad "#19427 deploy_select_deb fail-closed: rc=$rc got='$got' err='$(<"$err")'"
	fi
	teardown_make_fixture
}

test_key_id_derivation_and_active_json_parser_18991
test_verify_key_id_parity_end_to_end_18991
test_key_id_parity_wiring_and_gate_cell_18991
test_held_cell_lock_preflight_19520
test_held_cell_lock_preflight_static_audit_19520
test_rejoin_secondary_hold_and_partial_preempt_19522
test_takeover_ready_every_rg_19522
test_ha_smoke_unscoped_grep_census_19522
test_helper_source_stamp_enforcement_19427
echo "----------------------------------------"
echo "deploy-lib selftest: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
