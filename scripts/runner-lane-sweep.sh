#!/bin/bash
# scripts/runner-lane-sweep.sh -- remove IDLE test-runner lanes, whole lanes
# only (#19196; runner disks hit 100% with 62 lanes on 2026-11-17).
#
# A lane is /work/<name> (scripts/vm-test-run.sh). One lane is removed only
# when ALL hold:
#   - running as root (EUID 0), so /proc/<pid> inspection is complete (pass
#     --allow-unprivileged only for unprivileged hermetic selftests);
#   - nothing under it, at any depth, had its mtime OR ctime updated in the
#     last --idle-s seconds (default 21600, 6 h; fail closed on any find error).
#     It is the NEWEST file/metadata that decides, never a per-file age: a
#     per-file sweep deletes old sources from under an active build;
#   - no process has its cwd, root, exe, open fd, mapped file (map_files), or
#     thread cwd (task/*/cwd) at or under it (single python3 -I scan; fails
#     closed on EACCES);
#   - the lane is a plain directory (not a symlink) and has no mount point at
#     or under it (python3 -I /proc/self/mountinfo parser with full octal
#     unescaping; fails closed on read/parse error).
#
# Sweeps serialize under flock (default lock in /run, outside runner-writable
# /work). Removal is two-step: the lane is renamed aside
# (<root>/.xpf-sweep.<base>.<pid>), re-checked for directory type, mounts,
# recency, and users under the new name (rolling back via RENAME_NOREPLACE if
# any check fails so a newly created lane at the original path is never
# clobbered), and otherwise deleted without crossing a filesystem boundary.
# Leftover .xpf-sweep.<base>.<pid> directories whose owning <pid> is dead are
# swept the same way without compounding PID suffixes.
#
# Every lane removed, skipped, or kept-in-use is logged on stdout (journald
# under the timer) and appended to --log (default /var/log/xpf-lane-sweep.log).
#
# Installed on every runner by scripts/provision-testrunner.sh as
# /usr/local/sbin/xpf-lane-sweep with an hourly timer (xpf-lane-sweep.timer).
# scripts/vm-test-run.sh --cleanup-on-success runs it as
#   --lane <name> --idle-s 0
# which still refuses a lane with a user or mount point.
#
# Usage: runner-lane-sweep.sh [--root DIR] [--idle-s N] [--lane NAME]
#                             [--log FILE] [--lock FILE] [--dry-run]
#                             [--allow-unprivileged]
#                             [--proc-root DIR] [--mountinfo FILE]
set -uo pipefail

root=/work
idle_s=21600
lane_given=0
only=""
log=/var/log/xpf-lane-sweep.log
lock_file=""
dry=0
allow_unprivileged=0
proc_root=/proc
mountinfo=/proc/self/mountinfo

need_val() {
	if [[ "$2" -lt 2 ]]; then
		echo "runner-lane-sweep: missing value for $1" >&2
		exit 2
	fi
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--root) need_val "$1" "$#"; root=$2; shift 2 ;;
	--idle-s) need_val "$1" "$#"; idle_s=$2; shift 2 ;;
	--lane) need_val "$1" "$#"; lane_given=1; only=$2; shift 2 ;;
	--log) need_val "$1" "$#"; log=$2; shift 2 ;;
	--lock) need_val "$1" "$#"; lock_file=$2; shift 2 ;;
	--proc-root) need_val "$1" "$#"; proc_root=$2; shift 2 ;;
	--mountinfo) need_val "$1" "$#"; mountinfo=$2; shift 2 ;;
	--dry-run) dry=1; shift ;;
	--allow-unprivileged) allow_unprivileged=1; shift ;;
	*) echo "runner-lane-sweep: unknown argument: $1" >&2; exit 2 ;;
	esac
done

if [[ "$allow_unprivileged" -eq 0 && "${EUID:-$(id -u)}" -ne 0 ]]; then
	echo "runner-lane-sweep: refusing to run unprivileged (EUID=${EUID:-$(id -u)}): root is required for complete /proc inspection" >&2
	exit 2
fi
[[ "$idle_s" =~ ^[0-9]+$ ]] || { echo "runner-lane-sweep: --idle-s must be a number of seconds" >&2; exit 2; }
idle_s=$((10#$idle_s))

if [[ "$lane_given" -eq 1 ]]; then
	if [[ -z "$only" || ! "$only" =~ ^[A-Za-z0-9._-]+$ || "$only" =~ ^\.+$ || "$only" == .xpf-sweep.* ]]; then
		echo "runner-lane-sweep: bad lane name: '$only'" >&2
		exit 2
	fi
fi

root=$(realpath -e -- "$root" 2>/dev/null) || { echo "runner-lane-sweep: no lane root" >&2; exit 2; }
if [[ ! -d "$root" || "$root" == "/" ]]; then
	echo "runner-lane-sweep: refusing unsafe lane root: $root" >&2
	exit 2
fi

if [[ -z "$lock_file" ]]; then
	root_hash=$(printf '%s' "$root" | sha256sum | cut -c1-16)
	if [[ "${EUID:-$(id -u)}" -eq 0 && -d /run ]]; then
		lock_file="/run/xpf-lane-sweep.${root_hash}.lock"
	else
		mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" || { echo "runner-lane-sweep: cannot create lock dir" >&2; exit 2; }
		lock_file="${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-lane-sweep.$(id -u).${root_hash}.lock"
	fi
fi
if [[ -L "$lock_file" ]]; then
	echo "runner-lane-sweep: refusing symlink lock file: $lock_file" >&2
	exit 2
fi
exec 9>>"$lock_file" || { echo "runner-lane-sweep: cannot open lock file: $lock_file" >&2; exit 2; }
flock 9 || { echo "runner-lane-sweep: cannot acquire lock: $lock_file" >&2; exit 2; }

say() {
	local line
	line="runner-lane-sweep: $(date -u +%FT%TZ) $*"
	echo "$line"
	echo "$line" >>"$log" 2>/dev/null || true
}

# users <dir>: print space-separated processes using dir via cwd, root, exe,
# open fd, map_files, or thread cwd. Exits 0 on a clean scan, non-zero on
# fail-closed /proc read errors.
users() {
	python3 -I - "$1" "$proc_root" "$allow_unprivileged" "$$" <<'PY'
import errno, os, sys

target = os.path.normpath(sys.argv[1])
proc_root = sys.argv[2]
allow_unpriv = sys.argv[3] == "1"
self_pid = sys.argv[4]
my_pid = str(os.getpid())

def under(path):
    if not path:
        return False
    for cand in (path, path[:-10] if path.endswith(" (deleted)") else None):
        if cand is None:
            continue
        norm = os.path.normpath(cand)
        if norm == target or norm.startswith(target + "/"):
            return True
    return False

def handle_perm(pid_dir, map_files=False):
    if not allow_unpriv:
        sys.exit(3)
    if map_files:
        return
    # Under --allow-unprivileged on real /proc, foreign-UID daemons and
    # non-dumpable PAM/systemd-user processes return EACCES to non-root.
    # On any synthetic --proc-root (and all root production runs), EACCES fails closed.
    if os.path.realpath(proc_root) == "/proc":
        return
    sys.exit(3)

try:
    entries = os.listdir(proc_root)
except OSError:
    sys.exit(3)

found = []
for pid in entries:
    if not pid.isdigit() or pid == self_pid or pid == my_pid:
        continue
    pdir = os.path.join(proc_root, pid)
    hit = None

    # 1. cwd
    try:
        if under(os.readlink(os.path.join(pdir, "cwd"))):
            hit = f"{pid}(cwd)"
    except (FileNotFoundError, ProcessLookupError):
        continue
    except PermissionError:
        handle_perm(pdir)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ESRCH):
            sys.exit(3)

    # 2. root
    if hit is None:
        try:
            if under(os.readlink(os.path.join(pdir, "root"))):
                hit = f"{pid}(root)"
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            handle_perm(pdir)
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.ESRCH):
                sys.exit(3)

    # 3. exe
    if hit is None:
        try:
            if under(os.readlink(os.path.join(pdir, "exe"))):
                hit = f"{pid}(exe)"
        except (FileNotFoundError, ProcessLookupError):
            pass
        except PermissionError:
            handle_perm(pdir)
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.ESRCH):
                sys.exit(3)

    # 4. open fds
    if hit is None:
        fd_dir = os.path.join(pdir, "fd")
        try:
            fds = os.listdir(fd_dir)
        except (FileNotFoundError, ProcessLookupError):
            fds = []
        except PermissionError:
            handle_perm(pdir)
            fds = []
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.ESRCH):
                sys.exit(3)
            fds = []
        for fd in fds:
            try:
                if under(os.readlink(os.path.join(fd_dir, fd))):
                    hit = f"{pid}(fd)"
                    break
            except (FileNotFoundError, ProcessLookupError):
                continue
            except PermissionError:
                handle_perm(pdir)
            except OSError as e:
                if e.errno not in (errno.ENOENT, errno.ESRCH):
                    sys.exit(3)

    # 5. mapped files
    if hit is None:
        mf_dir = os.path.join(pdir, "map_files")
        try:
            mfs = os.listdir(mf_dir)
        except (FileNotFoundError, ProcessLookupError):
            mfs = []
        except PermissionError:
            handle_perm(pdir, map_files=True)
            mfs = []
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.ESRCH):
                sys.exit(3)
            mfs = []
        for mf in mfs:
            try:
                if under(os.readlink(os.path.join(mf_dir, mf))):
                    hit = f"{pid}(map)"
                    break
            except (FileNotFoundError, ProcessLookupError):
                continue
            except PermissionError:
                handle_perm(pdir, map_files=True)
            except OSError as e:
                if e.errno not in (errno.ENOENT, errno.ESRCH):
                    sys.exit(3)

    # 6. thread cwds (task/*/cwd)
    if hit is None:
        task_dir = os.path.join(pdir, "task")
        try:
            tids = os.listdir(task_dir)
        except (FileNotFoundError, ProcessLookupError):
            tids = []
        except PermissionError:
            handle_perm(pdir)
            tids = []
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.ESRCH):
                sys.exit(3)
            tids = []
        for tid in tids:
            if tid == pid:
                continue
            try:
                if under(os.readlink(os.path.join(task_dir, tid, "cwd"))):
                    hit = f"{pid}(cwd)"
                    break
            except (FileNotFoundError, ProcessLookupError):
                continue
            except PermissionError:
                handle_perm(pdir)
            except OSError as e:
                if e.errno not in (errno.ENOENT, errno.ESRCH):
                    sys.exit(3)

    if hit is not None:
        found.append(hit)

if found:
    print(" ".join(found))
PY
}

# has_mount <dir>: returns 0 if a mount point is at or under dir, 1 if
# mountinfo parsed cleanly with no match, 2 on any read/parse error (fail-closed).
has_mount() {
	python3 -I - "$1" "$mountinfo" <<'PY'
import os, re, sys

target = os.path.normpath(sys.argv[1])
path = sys.argv[2]
oct_re = re.compile(r"\\([0-7]{3})")

def unescape(s):
    return oct_re.sub(lambda m: chr(int(m.group(1), 8)), s)

try:
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as fh:
        lines = fh.read().splitlines()
except OSError:
    sys.exit(2)

valid = 0
for raw in lines:
    if not raw.strip():
        continue
    if " - " not in raw:
        sys.exit(2)
    left = raw.split(" - ", 1)[0].split(" ")
    if len(left) < 5:
        sys.exit(2)
    valid += 1
    mp = os.path.normpath(unescape(left[4]))
    if mp == target or mp.startswith(target + "/"):
        sys.exit(0)

if valid == 0:
    sys.exit(2)
sys.exit(1)
PY
}

# check_mount_status <dir> <name>: return 0 if confirmed NO mount point,
# return 1 (and log) if a mount exists or the probe errored (fail-closed).
check_mount_status() {
	local dir=$1 name=$2 mrc=0
	has_mount "$dir" || mrc=$?
	if [[ "$mrc" -eq 1 ]]; then
		return 0
	elif [[ "$mrc" -eq 0 ]]; then
		say "skipped $name: a mount point is at or under it"
		return 1
	else
		say "skipped $name: mountinfo probe failed (fail-closed)"
		return 1
	fi
}

# recent <dir>: returns 0 if anything under dir had mtime OR ctime updated
# within the last idle_s seconds, OR on any find error (fail-closed).
# --idle-s 0 means "no idle requirement".
recent() {
	local cutoff out rc=0
	[[ "$idle_s" -gt 0 ]] || return 1
	cutoff=$(( $(date +%s) - idle_s ))
	out=$(find "$1" -xdev \( -newermt "@$cutoff" -o -newerct "@$cutoff" \) -print -quit 2>/dev/null) || rc=$?
	[[ "$rc" -ne 0 || -n "$out" ]]
}

# recent_post_rename <aside>: like recent(), except rename(2) bumps the
# top-level directory's own ctime to now, so check mtime on depth 0 and both
# mtime and ctime on depth >= 1. Fails closed on any find error.
recent_post_rename() {
	local cutoff out rc=0
	[[ "$idle_s" -gt 0 ]] || return 1
	cutoff=$(( $(date +%s) - idle_s ))
	out=$(find "$1" -maxdepth 0 -xdev -newermt "@$cutoff" -print -quit 2>/dev/null) || rc=$?
	[[ "$rc" -ne 0 || -n "$out" ]] && return 0
	out=$(find "$1" -mindepth 1 -xdev \( -newermt "@$cutoff" -o -newerct "@$cutoff" \) -print -quit 2>/dev/null) || rc=$?
	[[ "$rc" -ne 0 || -n "$out" ]]
}

# rollback_noreplace <aside> <orig>: atomically rename aside back to orig
# without replacing a newly created orig (RENAME_NOREPLACE).
rollback_noreplace() {
	python3 -I - "$1" "$2" <<'PY'
import ctypes, errno, os, sys

src = os.fsencode(sys.argv[1])
dst = os.fsencode(sys.argv[2])
AT_FDCWD = -100
RENAME_NOREPLACE = 1

libc = ctypes.CDLL(None, use_errno=True)
libc.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
libc.renameat2.restype = ctypes.c_int
rc = libc.renameat2(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)
if rc != 0:
    err = ctypes.get_errno()
    sys.exit(17 if err == errno.EEXIST else 1)
PY
}

rollback_aside() {
	local aside=$1 dir=$2 name=$3 reason=$4 rrc=0
	if [[ "$dir" == "$aside" ]]; then
		say "kept $name: $reason"
		return 0
	fi
	rollback_noreplace "$aside" "$dir" || rrc=$?
	if [[ "$rrc" -eq 0 ]]; then
		say "kept $name: $reason"
	elif [[ "$rrc" -eq 17 ]]; then
		say "WARNING: $name ($reason), and a new $dir appeared; kept $aside without clobbering"
	else
		say "WARNING: $name ($reason), and rollback failed; stays renamed as $aside"
	fi
}

sweep_one() {
	local dir=$1 name base_name aside_pid aside who urc
	name=$(basename -- "$dir")
	if [[ "$name" == .xpf-sweep.* ]]; then
		aside_pid=${name##*.}
		if [[ "$aside_pid" =~ ^[0-9]+$ && "$aside_pid" != "$$" && -d "$proc_root/$aside_pid" ]]; then
			say "skipped $name: owning sweep pid $aside_pid is still alive"
			return 0
		fi
		base_name=${name#.xpf-sweep.}
		if [[ "$base_name" =~ ^(.+)\.[0-9]+$ ]]; then
			base_name=${BASH_REMATCH[1]}
		fi
		[[ -n "$base_name" ]] || base_name="lane"
	else
		base_name=$name
	fi
	if [[ -L "$dir" || ! -d "$dir" ]]; then
		say "skipped $name: not a plain directory"
		return 0
	fi
	if ! check_mount_status "$dir" "$name"; then
		return 0
	fi
	if recent "$dir"; then
		return 0
	fi
	urc=0
	who=$(users "$dir") || urc=$?
	if [[ "$urc" -ne 0 ]]; then
		say "kept $name: /proc user scan failed (fail-closed)"
		return 0
	fi
	if [[ -n "$who" ]]; then
		say "kept $name: idle for ${idle_s}s but in use by ${who}"
		return 0
	fi
	if [[ "$dry" -eq 1 ]]; then
		say "would remove $name (nothing modified for ${idle_s}s, no process cwd/root/exe/fd/map under it)"
		return 0
	fi
	aside="$root/.xpf-sweep.${base_name}.$$"
	[[ "$dir" == "$aside" ]] || mv -T -- "$dir" "$aside" || { say "skipped $name: could not rename it aside"; return 0; }
	# Post-rename re-checks (TOCTOU barrier): type, mounts (including
	# same-filesystem bind mounts), recency, and process users.
	if [[ -L "$aside" || ! -d "$aside" ]]; then
		rollback_aside "$aside" "$dir" "$name" "not a plain directory after rename"
		return 0
	fi
	local mrc=0
	has_mount "$aside" || mrc=$?
	if [[ "$mrc" -ne 1 ]]; then
		rollback_aside "$aside" "$dir" "$name" "a mount point appeared or mountinfo probe failed during removal"
		return 0
	fi
	if recent_post_rename "$aside"; then
		rollback_aside "$aside" "$dir" "$name" "became active during removal"
		return 0
	fi
	urc=0
	who=$(users "$aside") || urc=$?
	if [[ "$urc" -ne 0 ]]; then
		rollback_aside "$aside" "$dir" "$name" "/proc user scan failed during removal (fail-closed)"
		return 0
	fi
	if [[ -n "$who" ]]; then
		rollback_aside "$aside" "$dir" "$name" "a user appeared during removal (${who})"
		return 0
	fi
	if rm -rf --one-file-system -- "$aside"; then
		say "removed $name (nothing modified for ${idle_s}s, no process cwd/root/exe/fd/map under it)"
	else
		say "WARNING: could not fully remove $aside"
	fi
}

if [[ "$lane_given" -eq 1 ]]; then
	[[ -e "$root/$only" || -L "$root/$only" ]] || exit 0
	sweep_one "$root/$only"
	exit 0
fi
shopt -s nullglob
for dir in "$root"/* "$root"/.xpf-sweep.*; do
	sweep_one "$dir"
done
exit 0
