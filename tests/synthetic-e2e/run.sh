#!/usr/bin/env bash
# run.sh: entrypoint for xpf's single-host netns/veth synthetic E2E matrix.
#
# Usage:
#   tests/synthetic-e2e/run.sh --selftest      # unprivileged validation (<5s)
#   sudo tests/synthetic-e2e/run.sh            # full live netns/veth matrix (<60s)
#   tests/synthetic-e2e/run.sh --list          # list all scenarios
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
MODE="all"

while [ $# -gt 0 ]; do
	case $1 in
		--selftest) MODE="selftest"; shift ;;
		--list)     MODE="list"; shift ;;
		-h|--help)
			sed -n '2,8p' "$0"
			exit 0
			;;
		*)
			echo "synthetic-e2e/run.sh: unknown arg $1" >&2
			exit 2
			;;
	esac
done

case "$MODE" in
	list)
		make -s -C "$HERE" list
		;;
	selftest)
		echo "== synthetic-e2e selftest =="
		python3 "$HERE/lib/pktcraft.py" --selftest

		# Syntax-check every harness library and scenario script.
		count=0
		for f in "$HERE"/run.sh "$HERE"/lib/*.sh "$HERE"/[0-9][0-9]-*/run.sh; do
			bash -n "$f"
			count=$((count + 1))
		done
		echo "PASS  bash -n syntax validation across ${count} scripts"

		# Verify runlab.sh preserves SKIP (rc=77) when unprivileged on a scenario.
		if [ "$(id -u)" -ne 0 ]; then
			set +e
			bash "$HERE/lib/runlab.sh" 10 01-routing-forwarding >/dev/null 2>&1
			rc=$?
			set -e
			if [ "$rc" -ne 77 ]; then
				echo "FAIL  expected rc=77 (SKIP) when unprivileged, got $rc" >&2
				exit 1
			fi
			echo "PASS  runlab.sh preserves SKIP (rc=77) when unprivileged"
		fi
		# Verify make clean only deletes stray xpf-e2e-* namespaces and never
		# touches unrelated host interfaces such as xe0 / xe0.100 / xe0foo.
		tmp_clean=$(mktemp -d)
		trap 'rm -rf "$tmp_clean"' EXIT
		mkdir -p "$tmp_clean/bin"
		cat >"$tmp_clean/bin/ip" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_IP_LOG"
case "$*" in
	"netns list")
		printf 'xpf-e2e-99999-cli (id: 1)\nunrelated-ns (id: 2)\n'
		;;
	"-o link show")
		printf '1: lo: <LOOPBACK,UP>\n2: xe0: <BROADCAST,UP>\n3: xe0.100@xe0: <BROADCAST,UP>\n4: xe0foo: <BROADCAST,UP>\n'
		;;
esac
EOF
		chmod +x "$tmp_clean/bin/ip"
		FAKE_IP_LOG="$tmp_clean/ip.log" PATH="$tmp_clean/bin:$PATH" make -s -C "$HERE" clean >/dev/null
		if ! grep -qx 'netns del xpf-e2e-99999-cli' "$tmp_clean/ip.log"; then
			echo "FAIL  make clean did not delete owned xpf-e2e-* namespace" >&2
			exit 1
		fi
		if grep -q 'unrelated-ns' "$tmp_clean/ip.log"; then
			echo "FAIL  make clean touched unrelated namespace" >&2
			exit 1
		fi
		if grep -Eq 'link del|xe0' "$tmp_clean/ip.log"; then
			echo "FAIL  make clean attempted to delete host interface(s): $(cat "$tmp_clean/ip.log")" >&2
			exit 1
		fi
		rm -rf "$tmp_clean"
		trap - EXIT
		echo "PASS  make clean scopes deletion strictly to xpf-e2e-* namespaces"

		echo "synthetic-e2e selftest: ALL CHECKS PASSED"
		;;
	all)
		exec make -C "$HERE" all
		;;
esac
