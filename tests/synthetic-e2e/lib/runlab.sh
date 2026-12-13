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

run_isolated() {
	if [ "$(id -u)" -eq 0 ] && command -v unshare >/dev/null 2>&1; then
		# Private mount + network namespace with private tmpfs on /run/netns:
		# every `ip netns add` and veth inside the scenario lives strictly inside
		# this ephemeral sandbox and vanishes atomically on exit or SIGKILL.
		unshare --mount --net --propagation private bash -euo pipefail -c '
			mkdir -p /run/netns
			mount -t tmpfs -o mode=0755 tmpfs /run/netns
			exec bash "$1"
		' _ "$SCRIPT"
	else
		bash "$SCRIPT"
	fi
}

if command -v timeout >/dev/null 2>&1; then
	timeout --signal=TERM --kill-after=5 "${TIMEOUT_SECS}" bash -c '
		set -euo pipefail
		if [ "$(id -u)" -eq 0 ] && command -v unshare >/dev/null 2>&1; then
			exec unshare --mount --net --propagation private bash -euo pipefail -c '\''
				mkdir -p /run/netns
				mount -t tmpfs -o mode=0755 tmpfs /run/netns
				exec bash "$1"
			'\'' _ "$1"
		else
			exec bash "$1"
		fi
	' _ "$SCRIPT"
else
	run_isolated
fi
