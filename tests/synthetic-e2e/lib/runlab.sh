#!/usr/bin/env bash
# runlab.sh: execute one synthetic-e2e scenario with a hard timeout, private
# mount+network namespace isolation (so zero host netns/links can ever leak even
# on SIGKILL), and process-group cleanup. Exit code 77 denotes SKIP.
set -euo pipefail

if [ $# -lt 2 ]; then
	echo "usage: runlab.sh <timeout-secs> <scenario-dir>" >&2
	exit 2
fi

TIMEOUT_SECS=$1
SCENARIO=$2
HERE=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$HERE/$SCENARIO/run.sh"

[ -x "$SCRIPT" ] || { echo "runlab: missing executable $SCRIPT" >&2; exit 2; }

NEED_UNSHARE=0
if [ "$(id -u)" -eq 0 ]; then
	if ! command -v unshare >/dev/null 2>&1; then
		echo "runlab: FAIL: unshare is required for isolated root scenario execution" >&2
		exit 1
	fi
	NEED_UNSHARE=1
fi

run_isolated() {
	if [ "$NEED_UNSHARE" -eq 1 ]; then
		# Private mount + network namespace with private tmpfs on /run/netns:
		# every `ip netns add` and veth inside the scenario lives strictly inside
		# this ephemeral sandbox and vanishes atomically on exit or SIGKILL.
		# shellcheck disable=SC2016
		unshare --mount --net --propagation private bash -euo pipefail -c '
			mkdir -p /run/netns
			mount -t tmpfs -o mode=0755 tmpfs /run/netns
			export XPF_SYNTHETIC_E2E_ISOLATED=1
			exec bash "$1"
		' _ "$SCRIPT"
	else
		bash "$SCRIPT"
	fi
}

if command -v timeout >/dev/null 2>&1; then
	if [ "$NEED_UNSHARE" -eq 1 ]; then
		# shellcheck disable=SC2016
		timeout --signal=TERM --kill-after=5 "${TIMEOUT_SECS}" \
			unshare --mount --net --propagation private bash -euo pipefail -c '
				mkdir -p /run/netns
				mount -t tmpfs -o mode=0755 tmpfs /run/netns
				export XPF_SYNTHETIC_E2E_ISOLATED=1
				exec bash "$1"
			' _ "$SCRIPT"
	else
		timeout --signal=TERM --kill-after=5 "${TIMEOUT_SECS}" bash "$SCRIPT"
	fi
else
	run_isolated
fi
