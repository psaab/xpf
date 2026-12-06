#!/usr/bin/env bash
#
# #1875 — run a command in an exclusive `XPF_CLUSTER_*` lock cell,
# defaulting to the shared loss userspace cluster.
#
#   ./test/incus/with-cluster.sh "<purpose>" -- <cmd> [args...]
#
# Examples:
#   ./test/incus/with-cluster.sh "1736 S2b closure" -- bash -c '
#       make cluster-deploy &&
#       ./test/incus/apply-cos-config.sh loss:xpf-userspace-fw0 &&
#       WG_PEER_TYPE=container ./test/incus/wg-interop.sh all'
#
# This is the supported process-tree lock cell and honors the canonical
# `XPF_CLUSTER_*` tuple. Default loss path:
# `/var/worktrees/.cache/tmpdir/xpf-cluster.lock`.
# Properties:
#   - Blocks until the lock is free, printing a named-holder report
#     every 30s (who, since when, what for). Set
#     XPF_CLUSTER_LOCK_TIMEOUT=<seconds> to abort loudly instead of
#     waiting forever.
#   - Reentrant: inside a valid cell (XPF_CLUSTER_LOCK_HELD marker
#     from a live ancestor holder) the command just runs — cells nest
#     and self-locking scripts (cluster-setup.sh, apply-cos-config.sh)
#     do not deadlock.
#   - The command runs with the lock fd CLOSED (9>&-): killing the
#     cell's whole process tree releases the lock immediately; no
#     orphaned child can become an invisible holder.
#   - Fail-closed split-mutex assertion: if the owner file names a
#     LIVE holder whose recorded lock dev:ino differs from ours AND
#     that holder still has the old inode open on fd 9, someone
#     deleted/recreated the lock file mid-hold — refuse to run.
#   - Exit status of the command is propagated.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PATH="${PROJECT_ROOT}/test/support/host-bin-shims:$PATH"
export PATH
# shellcheck source=cluster-lock.sh
source "${SCRIPT_DIR}/cluster-lock.sh"
# Build identity: the lock says who may touch the cluster, not what is
# running on it. See cluster-build-identity.sh for why that gap matters.
# shellcheck source=cluster-build-identity.sh
source "${SCRIPT_DIR}/cluster-build-identity.sh"

usage() {
	echo "Usage: $0 \"<purpose>\" -- <cmd> [args...]" >&2
	exit 2
}

[[ $# -ge 3 ]] || usage
PURPOSE="$1"
shift
[[ "$1" == "--" ]] || usage
shift

# #19165: the WRAPPER's OWN targets come from the held lock's cluster. On
# 2026-11-16 a udp lock tuple without BPFRX_CLUSTER_ENV let cluster-env.sh
# default to loss, and this wrapper's own VM-target guard (shims, mark-vm,
# daemon-reload) ran on the LOSS firewalls without the loss lock.
#   - A fixed map takes the lock tuple to its cluster's env file. When
#     BPFRX_CLUSTER_ENV is unset, the wrapper exports that file, so a
#     command that sources cluster-env.sh resolves the same cluster. When it
#     names another file, the cell is refused. An EMPTY value is the legacy
#     local cluster (no env file) and pairs only with the default (loss)
#     tuple, which that flow uses.
#   - The wrapper's own actions (the VM-target guard, the #19114 apt-quiet
#     preflight, and the build-identity probe) use targets resolved from that
#     env file ALONE, in a clean environment (`env -i`). Every inherited
#     override is ignored.
#   - The command gets the resolved env file as a convenience. The wrapper
#     does NOT police variables a command reads on its own (FW0, FW1,
#     CLUSTER_LAN_HOST, HOST, …): under the lock protocol those are the
#     command author's responsibility.
#   - The map is keyed on the FULL canonical lock/owner/epoch paths (the three
#     tuples in CLAUDE.md), compared after realpath. Leaf symlinks on
#     lock/owner/epoch are refused. A basename match is not enough:
#     `…/xpf-cluster-loss.lock` is not loss's mutex (codex-c, #19165).
#     Any other tuple is refused before the wrapper's first incus action,
#     unless the caller is a hermetic selftest (XPF_WITH_CLUSTER_TEST_MODE=1
#     with a mocked `incus` on PATH; see xpf_with_cluster_test_mode_ok).
#     A selftest may also set XPF_WITH_CLUSTER_TEST_ROOT to lay the three
#     canonical tuples out under a private directory. It is honoured only in
#     test mode with a mock incus, and then every other tuple is refused as
#     in production, so the selftest exercises the real map and refusal.
XPF_WITH_CLUSTER_CANONICAL_ROOT=/var/worktrees/.cache/tmpdir
xpf_with_cluster_tuple_cluster() {
	local root lock owner epoch cl suffix
	root="$(realpath -m -- "$XPF_WITH_CLUSTER_CANONICAL_ROOT")"
	lock="$(realpath -m -- "$XPF_CLUSTER_LOCK")"
	owner="$(realpath -m -- "$XPF_CLUSTER_OWNER")"
	epoch="$(realpath -m -- "$XPF_CLUSTER_EPOCH")"
	for cl in loss tcp udp; do
		suffix="-${cl}"
		[[ "$cl" == loss ]] && suffix=
		if [[ "$lock" == "${root}/xpf-cluster${suffix}.lock" &&
			"$owner" == "${root}/xpf-cluster${suffix}.owner" &&
			"$epoch" == "${root}/xpf-cluster-state/epoch${suffix}" ]]; then
			printf '%s\n' "$cl"
			return 0
		fi
	done
	return 0
}
# Test mode is accepted only when `incus` resolves to a MOCK: not a compiled
# binary and not the system incus (resolved from the standard system PATH).
xpf_with_cluster_test_mode_ok() {
	local mock sys
	[[ "${XPF_WITH_CLUSTER_TEST_MODE:-}" == 1 ]] || return 1
	mock="$(command -v incus 2>/dev/null)" || mock=
	if [[ -z "$mock" || ! -f "$mock" ]]; then
		echo "[with-cluster] REFUSED: XPF_WITH_CLUSTER_TEST_MODE=1 needs a mocked incus on PATH, and none resolves (#19165)" >&2
		return 1
	fi
	mock="$(realpath -- "$mock")"
	sys="$(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin && hash -r && command -v incus 2>/dev/null)" || sys=
	if [[ -n "$sys" && "$mock" == "$(realpath -- "$sys")" ]] || [[ "$(head -c 4 -- "$mock" 2>/dev/null)" == $'\x7fELF' ]]; then
		echo "[with-cluster] REFUSED: XPF_WITH_CLUSTER_TEST_MODE=1 but incus resolves to a real binary (${mock}), not a mock (#19165)" >&2
		return 1
	fi
	return 0
}
if [[ -L "${XPF_CLUSTER_LOCK%/}" || -L "${XPF_CLUSTER_OWNER%/}" || -L "${XPF_CLUSTER_EPOCH%/}" ]]; then
	echo "[with-cluster] REFUSED: lock tuple path must not be a symlink (XPF_CLUSTER_LOCK=${XPF_CLUSTER_LOCK} XPF_CLUSTER_OWNER=${XPF_CLUSTER_OWNER} XPF_CLUSTER_EPOCH=${XPF_CLUSTER_EPOCH}) (#19165)" >&2
	exit 2
fi
if [[ "${XPF_WITH_CLUSTER_TEST_MODE:-}" == 1 && -n "${XPF_WITH_CLUSTER_TEST_ROOT:-}" ]]; then
	xpf_with_cluster_test_mode_ok || exit 2
	XPF_WITH_CLUSTER_CANONICAL_ROOT="$XPF_WITH_CLUSTER_TEST_ROOT"
fi
LOCK_CLUSTER="$(xpf_with_cluster_tuple_cluster)"
lock_env_refuse() {
	echo "[with-cluster] REFUSED: $*; the wrapper would act on firewalls the lock does not cover. Use the lock tuple and BPFRX_CLUSTER_ENV of the same cluster, or leave BPFRX_CLUSTER_ENV unset (#19165)" >&2
	exit 2
}
xpf_with_cluster_git_common_dir() {
	local dir=$1 raw
	raw="$(git -C "$dir" rev-parse --git-common-dir 2>/dev/null || true)"
	[[ -n "$raw" ]] || return 1
	[[ "$raw" == /* ]] || raw="${dir}/${raw}"
	realpath -m -- "$raw"
}
# Match caller-supplied BPFRX_CLUSTER_ENV against the allowed env file(s) for
# LOCK_CLUSTER: relative paths resolve against PROJECT_ROOT; absolute paths
# match either this checkout or any sibling git worktree sharing the same
# git-common-dir. Prints the local `${SCRIPT_DIR}/<env>` path on match so the
# wrapper's own target resolution always reads from this checkout.
xpf_with_cluster_match_env() {
	local given=$1 is_abs=0 given_canon env_name cand my_common given_wt given_top given_common
	local -a allowed_envs=("${LOCK_CLUSTER}-userspace-cluster.env")
	[[ "$LOCK_CLUSTER" == loss ]] && allowed_envs+=("loss-cluster.env")
	if [[ "$given" == /* ]]; then
		is_abs=1
	else
		given="${PROJECT_ROOT}/${given}"
	fi
	given_canon="$(realpath -m -- "$given")"
	for env_name in "${allowed_envs[@]}"; do
		cand="${SCRIPT_DIR}/${env_name}"
		if [[ "$given_canon" == "$(realpath -m -- "$cand")" ]]; then
			printf '%s\n' "$cand"
			return 0
		fi
	done
	if (( is_abs )); then
		my_common="$(xpf_with_cluster_git_common_dir "$PROJECT_ROOT" || true)"
		if [[ -n "$my_common" ]]; then
			for env_name in "${allowed_envs[@]}"; do
				[[ "$given_canon" == */test/incus/"$env_name" ]] || continue
				given_wt="${given_canon%"/test/incus/${env_name}"}"
				[[ -d "$given_wt" ]] || continue
				given_top="$(git -C "$given_wt" rev-parse --show-toplevel 2>/dev/null || true)"
				[[ -n "$given_top" && "$(realpath -m -- "$given_top")" == "$(realpath -m -- "$given_wt")" ]] || continue
				given_common="$(xpf_with_cluster_git_common_dir "$given_wt" || true)"
				if [[ -n "$given_common" && "$given_common" == "$my_common" ]]; then
					printf '%s\n' "${SCRIPT_DIR}/${env_name}"
					return 0
				fi
			done
		fi
	fi
	return 1
}
wrapper_env_file=
if [[ -n "$LOCK_CLUSTER" ]]; then
	wrapper_env_file="${SCRIPT_DIR}/${LOCK_CLUSTER}-userspace-cluster.env"
	if [[ ! -v BPFRX_CLUSTER_ENV ]]; then
		export BPFRX_CLUSTER_ENV="$wrapper_env_file"
	elif [[ -z "$BPFRX_CLUSTER_ENV" ]]; then
		[[ "$LOCK_CLUSTER" == loss ]] ||
			lock_env_refuse "BPFRX_CLUSTER_ENV is empty (the legacy local cluster) but the lock tuple is the ${LOCK_CLUSTER} cluster's (${XPF_CLUSTER_LOCK})"
		wrapper_env_file=
	else
		wrapper_env_file="$(xpf_with_cluster_match_env "$BPFRX_CLUSTER_ENV")" ||
			lock_env_refuse "BPFRX_CLUSTER_ENV=${BPFRX_CLUSTER_ENV} is not the ${LOCK_CLUSTER} cluster's env file but the lock tuple is the ${LOCK_CLUSTER} cluster's (${XPF_CLUSTER_LOCK})"
	fi
elif [[ -v BPFRX_CLUSTER_ENV ]]; then
	wrapper_env_file="$BPFRX_CLUSTER_ENV"
else
	wrapper_env_file="${SCRIPT_DIR}/loss-userspace-cluster.env"
fi

# #19165: whenever the wrapper acts on instances (the build probe, the
# VM-target guard, or the #19114 apt-quiet preflight), a tuple that is not
# one of the three canonical ones names no cluster; refuse it unless this is
# a hermetic selftest with a mock incus.
xpf_with_cluster_require_mapped_tuple() {
	if [[ -z "$LOCK_CLUSTER" ]] &&
		{ [[ "$XPF_WITH_CLUSTER_CANONICAL_ROOT" != /var/worktrees/.cache/tmpdir ]] || ! xpf_with_cluster_test_mode_ok; }; then
		echo "[with-cluster] REFUSED: lock tuple (XPF_CLUSTER_LOCK=${XPF_CLUSTER_LOCK} XPF_CLUSTER_OWNER=${XPF_CLUSTER_OWNER} XPF_CLUSTER_EPOCH=${XPF_CLUSTER_EPOCH}) is not one of the canonical loss/tcp/udp tuples under ${XPF_WITH_CLUSTER_CANONICAL_ROOT}; the wrapper cannot tell which cluster it covers. Export all three paths of ONE cluster's tuple (CLAUDE.md) (#19165)" >&2
		exit 2
	fi
}

# #19165: this cell's OWN targets, resolved from the env file chosen above
# in a clean environment, so no inherited FW0/FW1/INCUS_REMOTE override can
# steer the build probe, the VM-target guard, or the #19114 apt-quiet check.
xpf_with_cluster_resolve_wrapper_targets() {
	local wrapper_targets
	if ! wrapper_targets=$(env -i HOME="${HOME:-}" PATH="${PATH:-}" BPFRX_CLUSTER_ENV="$wrapper_env_file" \
		bash -c 'source "$1/cluster-env.sh" >/dev/null 2>&1 || exit 3; printf "%s %s %s\n" "${INCUS_REMOTE:--}" "$FW0" "$FW1"' _ "$SCRIPT_DIR") ||
		[[ -z "$wrapper_targets" ]]; then
		echo "[with-cluster] ABORT: cannot resolve this cell's own targets from '${wrapper_env_file:-<no env file>}' (#19165)" >&2
		exit 2
	fi
	read -r WRAPPER_REMOTE WRAPPER_FW0 WRAPPER_FW1 <<<"$wrapper_targets"
	if [[ -z "${WRAPPER_FW0:-}" || -z "${WRAPPER_FW1:-}" ]]; then
		echo "[with-cluster] ABORT: ${wrapper_env_file:-<no env file>} did not resolve both firewall targets (FW0=${WRAPPER_FW0:-} FW1=${WRAPPER_FW1:-}) (#19165)" >&2
		exit 2
	fi
	if [[ -n "$LOCK_CLUSTER" && -n "$wrapper_env_file" ]] &&
		[[ "$WRAPPER_REMOTE" != "$LOCK_CLUSTER" || "$WRAPPER_FW0" != "${LOCK_CLUSTER}:"* || "$WRAPPER_FW1" != "${LOCK_CLUSTER}:"* ]]; then
		echo "[with-cluster] ABORT: ${wrapper_env_file} does not resolve to the ${LOCK_CLUSTER} cluster (INCUS_REMOTE=${WRAPPER_REMOTE} FW0=${WRAPPER_FW0} FW1=${WRAPPER_FW1}) (#19165)" >&2
		exit 2
	fi
	export XPF_CLUSTER_WRAPPER_TARGETS="${WRAPPER_FW0} ${WRAPPER_FW1}"
}

# Reentrant case: a live ancestor cell already holds the lock. Run the
# command directly — no second acquire, no owner write, no trap (the
# outer cell owns cleanup). `env --` pins the command to an EXTERNAL
# binary: a shell builtin like `exec` would otherwise run inside this
# wrapper shell, drop the lock early, and skip the cleanup trap (Codex
# code-r1 F1). Cells are processes by contract.
if xpf_cluster_lock_held; then
	# #19114 + #19165: enforce opt-in apt-quiet preflight on reentrant cells
	# too so a measured inner cell cannot skip the check under an outer lock
	# cell, targeting only the held lock's cleanly-resolved wrapper firewalls.
	# (When XPF_CLUSTER_APT_QUIET is off, the reentrant path does no wrapper
	# incus action of its own.)
	if [[ "${XPF_CLUSTER_APT_QUIET:-0}" == "1" ]]; then
		xpf_with_cluster_require_mapped_tuple
		xpf_with_cluster_resolve_wrapper_targets
		# shellcheck source=ha-assurance-lib.sh
		source "${SCRIPT_DIR}/ha-assurance-lib.sh"
		ha_assert_no_apt_activity "$WRAPPER_FW0" "$WRAPPER_FW1" || exit 2
	fi
	exec env -- "$@"
fi

xpf_with_cluster_require_mapped_tuple
xpf_with_cluster_resolve_wrapper_targets

WAITED=0
# Timeout: digits only, forced base-10 (a leading zero like "08" must
# not become an octal arithmetic error that silently disables the
# timeout — Codex code-r1 F2), length-capped so absurd values cannot
# overflow signed arithmetic. Anything else degrades to 0 = wait
# forever, the safe direction.
TIMEOUT="${XPF_CLUSTER_LOCK_TIMEOUT:-0}"
if [[ "$TIMEOUT" =~ ^[0-9]{1,7}$ ]]; then
	TIMEOUT=$((10#$TIMEOUT))
else
	TIMEOUT=0
fi

while :; do
	# The first writer creates the inode mode 0666. Once present, open
	# read-only: O_CREAT on an existing 0666 file in sticky /tmp is
	# rejected for another user by Linux protected_regular=2. The epoch
	# witness is a separate persistent sidecar, so legacy endpoint
	# probes may truncate this lock inode without erasing the witness.
	if [[ ! -e "$XPF_CLUSTER_LOCK" ]]; then
		# noclobber makes the first creation atomic: a concurrent
		# starter that wins the race leaves this inode untouched, and
		# the loser simply opens that existing inode below.
		if ( umask 000; set -o noclobber; : >"$XPF_CLUSTER_LOCK" ) 2>/dev/null; then
			chmod 0666 "$XPF_CLUSTER_LOCK" 2>/dev/null || true
		elif [[ ! -e "$XPF_CLUSTER_LOCK" ]]; then
			echo "[with-cluster] ABORT: cannot create ${XPF_CLUSTER_LOCK}" >&2
			exit 73  # EX_CANTCREAT
		fi
	fi
	# Restore the documented shared mode when we own an older inode;
	# this is harmlessly denied for another user's inode, which then
	# fails closed at lock acquisition or sidecar publication.
	chmod 0666 "$XPF_CLUSTER_LOCK" 2>/dev/null || true
	exec 9<"$XPF_CLUSTER_LOCK" || {
		echo "[with-cluster] ABORT: cannot open ${XPF_CLUSTER_LOCK} for lock acquisition" >&2
		exit 73  # EX_CANTCREAT
	}

	# Contend in (up to) 30s flock windows so a holder release is
	# picked up immediately, while still reporting the named holder
	# periodically. The window is capped at the remaining timeout so
	# sub-30s XPF_CLUSTER_LOCK_TIMEOUT values fire on time.
	while :; do
		WINDOW=30
		if [[ "$TIMEOUT" -gt 0 ]]; then
			REMAIN=$((TIMEOUT - WAITED))
			if [[ "$REMAIN" -le 0 ]]; then
				echo "[with-cluster] ABORT: lock not acquired within XPF_CLUSTER_LOCK_TIMEOUT=${TIMEOUT}s" >&2
				xpf_cluster_owner_report >&2
				exit 75  # EX_TEMPFAIL
			fi
			[[ "$REMAIN" -lt "$WINDOW" ]] && WINDOW=$REMAIN
		fi
		if flock -w "$WINDOW" 9; then
			break
		fi
		WAITED=$((WAITED + WINDOW))
		echo "[with-cluster $(date +%H:%M:%S)] waiting for cluster lock (${WAITED}s, purpose: ${PURPOSE})" >&2
		xpf_cluster_owner_report >&2
	done

	# Post-acquire dev:ino revalidation: if the path was unlinked or
	# replaced between our open and our flock, we locked a dead inode.
	# Close and retry on the current path.
	PATH_INO=$(stat -c %d:%i "$XPF_CLUSTER_LOCK" 2>/dev/null || true)
	FD_INO=$(stat -L -c %d:%i "/proc/$$/fd/9" 2>/dev/null || true)
	if [[ -z "$PATH_INO" || "$PATH_INO" != "$FD_INO" ]]; then
		echo "[with-cluster] lock file changed under us (path ${PATH_INO:-gone} vs fd ${FD_INO:-?}) — reacquiring" >&2
		exec 9>&-
		continue
	fi
	break
done

# Split-mutex assertion (fail-closed, the one owner-file check that
# gates execution): a LIVE recorded holder with a DIFFERENT lock
# dev:ino that it provably still holds on its fd 9 means the lock
# path was deleted/recreated while held — two "holders" would both
# believe they own the cluster. Refuse and diagnose. The fd-9 probe
# defeats pid-recycling false positives (a recycled pid won't have
# the old inode open on fd 9).
OWNER_LINE=$(cat "$XPF_CLUSTER_OWNER" 2>/dev/null || true)
if [[ -n "$OWNER_LINE" ]]; then
	read -r OPID _ _ _ OINO _ <<<"$OWNER_LINE" || true
	if [[ "${OPID:-}" =~ ^[0-9]+$ && -n "${OINO:-}" && "$OINO" != "$FD_INO" ]] \
		&& kill -0 "$OPID" 2>/dev/null; then
		HOLDER_FD_INO=$(stat -L -c %d:%i "/proc/${OPID}/fd/9" 2>/dev/null || true)
		if [[ -n "$HOLDER_FD_INO" && "$HOLDER_FD_INO" == "$OINO" ]]; then
			echo "[with-cluster] ABORT: SPLIT MUTEX — pid ${OPID} still holds lock inode ${OINO} but the path now resolves to ${FD_INO}." >&2
			echo "  Someone deleted/recreated ${XPF_CLUSTER_LOCK} while it was held (never rm the lock file)." >&2
			echo "  Wait for pid ${OPID} to finish; both runs proceeding would clobber each other." >&2
			exit 70  # EX_SOFTWARE
		fi
	fi
fi

# #10126: record this successful acquisition while fd 9 is held.
# The persistent sidecar is atomically replaced in its cooperative
# non-sticky state directory; nested cells return above before this
# point and therefore do not bump it.
if ! xpf_cluster_epoch_bump; then
	echo "[with-cluster] ABORT: cannot publish the lock owner epoch — refusing to run the cell (#10126)" >&2
	exec 9>&-
	exit 73  # EX_CANTCREAT
fi

# Acquired. Publish owner metadata atomically (tmp + mv), clean it up
# on exit. Only THIS process (the successful acquirer) installs the
# trap.
OWNER_TMP=$(mktemp "${XPF_CLUSTER_OWNER}.XXXXXX")
BRANCH=$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "?")
printf '%s %s %s %s %s %s\n' \
	"$$" "$(date -Is)" "${USER:-$(id -un)}" "$BRANCH" "$FD_INO" "$PURPOSE" \
	>"$OWNER_TMP"
chmod 0666 "$OWNER_TMP" 2>/dev/null || true
mv -f "$OWNER_TMP" "$XPF_CLUSTER_OWNER"
CELL_CHILD=""
CELL_SIGNAL=""
CELL_SIGNAL_RC=0
cleanup_cell_meta() {
	rm -f "$XPF_CLUSTER_OWNER" 2>/dev/null || true
	if [[ -n "${XPF_CLUSTER_BUILD_BASELINE:-}" ]]; then
		rm -f "$XPF_CLUSTER_BUILD_BASELINE" 2>/dev/null || true
	fi
}
forward_cell_signal() {
	local sig="$1" sig_rc="$2"
	CELL_SIGNAL="$sig"
	CELL_SIGNAL_RC="$sig_rc"
	if [[ -n "$CELL_CHILD" ]]; then
		kill "-${sig}" "$CELL_CHILD" 2>/dev/null || true
	else
		exit "$sig_rc"
	fi
}
trap cleanup_cell_meta EXIT
trap 'forward_cell_signal INT 130' INT
trap 'forward_cell_signal TERM 143' TERM

export XPF_CLUSTER_LOCK_HELD="${XPF_CLUSTER_LOCK}:$$"

# Record WHICH BUILD this cell is about to measure, and export the path so
# a long cell can re-assert it before each sample rather than only at the
# boundaries — the originating incident took both of its measurements
# inside ONE cell, so boundary-only checking would not have caught it.
XPF_CLUSTER_BUILD_BASELINE="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-cluster-build.XXXXXX")"
export XPF_CLUSTER_BUILD_BASELINE
xpf_cluster_build_record "$XPF_CLUSTER_BUILD_BASELINE"

echo "[with-cluster $(date +%H:%M:%S)] lock acquired (pid $$, purpose: ${PURPOSE})" >&2
# A cluster cell is a V-class harness. Resolve its firewall targets and
# prove both are VMs before the cell can run apt/systemctl or deploy code.
# The command's own environment: cluster-env.sh as before (convenience; not
# policed, see #19165 above).
# shellcheck source=cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"
# shellcheck source=vm-target-guard.sh
source "${SCRIPT_DIR}/vm-target-guard.sh"
xpf_assert_vm_target "$WRAPPER_FW0"
xpf_assert_vm_target "$WRAPPER_FW1"

# #19114: measured cells can opt into cell-entry apt-quiet enforcement
# (XPF_CLUSTER_APT_QUIET=1) so active apt-daily/unattended-upgrade activity
# VOIDs (exit 2) before the cell runs.
if [[ "${XPF_CLUSTER_APT_QUIET:-0}" == "1" ]]; then
	# shellcheck source=ha-assurance-lib.sh
	source "${SCRIPT_DIR}/ha-assurance-lib.sh"
	ha_assert_no_apt_activity "$WRAPPER_FW0" "$WRAPPER_FW1" || exit 2
fi


# Run the cell with the lock fd closed: children never inherit fd 9,
# so killing the cell's tree releases the lock the instant this
# process dies. `env --` pins the cell to an external command — a
# builtin (`exec`, `eval`, ...) would mutate THIS wrapper instead of
# running as a child (Codex code-r1 F1). Run asynchronously and reap in
# a loop so SIGINT/SIGTERM are forwarded to the child and the #1875 flock
# remains held until the child's own cleanup trap finishes (#19559).
# Non-interactive bash sets SIGINT/SIGQUIT to SIG_IGN and redirects stdin
# to /dev/null for `&` jobs; restore SIG_DFL via GNU env and preserve fd 0
# through fd 8 so foreground Ctrl-C and piped stdin work identically.
rc=0
if { exec 8<&0; } 2>/dev/null; then
	env --default-signal=INT --default-signal=QUIT -- "$@" 0<&8 8<&- 9>&- &
	CELL_CHILD=$!
	exec 8<&-
else
	env --default-signal=INT --default-signal=QUIT -- "$@" 9>&- &
	CELL_CHILD=$!
fi
while :; do
	if wait "$CELL_CHILD"; then
		rc=0
		break
	else
		rc=$?
	fi
	if [[ -n "$CELL_SIGNAL" ]] && kill -0 "$CELL_CHILD" 2>/dev/null; then
		continue
	fi
	break
done
CELL_CHILD=""
if [[ -n "$CELL_SIGNAL" && "$rc" -eq 0 ]]; then
	rc="$CELL_SIGNAL_RC"
fi
# Report a build that changed under the cell. Advisory by default (a cell
# that deploys on purpose re-baselines; an unwired path that legitimately
# replaces the binary must not break a working target for a diagnostic),
# fatal under XPF_CLUSTER_BUILD_STRICT=1. A cell that already failed or was
# signalled keeps its own exit status — the build report never masks the
# real error or stalls signal teardown.
if [[ -z "$CELL_SIGNAL" ]]; then
	if ! xpf_cluster_build_report "cell" && [[ "$rc" -eq 0 ]]; then
		rc=71  # EX_OSERR — the run completed, but its subject changed
	fi
fi
exit "$rc"
