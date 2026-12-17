#!/usr/bin/env bash
# run.sh: entrypoint for the single-host Linux kernel netns/veth fixture baseline (#20427).
# NON-PRODUCT BASELINE: exercises Linux kernel forwarding and inline nftables
# rules only; starts no xpf component and does not certify xpf forwarding.
#
# Usage:
#   tests/synthetic-e2e/run.sh --selftest      # unprivileged validation (<5s)
#   sudo tests/synthetic-e2e/run.sh            # full live Linux-kernel netns/veth baseline (<60s)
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

		# Verify runlab.sh fails closed when root lacks unshare (never runs scenario),
		# and common.sh require_root_netns refuses unisolated root execution.
		tmp_iso=$(mktemp -d)
		trap 'rm -rf "$tmp_iso"' EXIT
		mkdir -p "$tmp_iso/lib" "$tmp_iso/99-dummy" "$tmp_iso/bin"
		cp "$HERE/lib/runlab.sh" "$tmp_iso/lib/runlab.sh"
		cat >"$tmp_iso/99-dummy/run.sh" <<EOF
#!/usr/bin/env bash
: >"$tmp_iso/ran"
EOF
		chmod +x "$tmp_iso/99-dummy/run.sh"
		printf '#!/usr/bin/env bash\necho 0\n' >"$tmp_iso/bin/id"
		chmod +x "$tmp_iso/bin/id"
		for tool in bash dirname timeout; do
			ln -sf "$(command -v "$tool")" "$tmp_iso/bin/$tool"
		done
		set +e
		iso_out=$(PATH="$tmp_iso/bin" "$tmp_iso/bin/bash" "$tmp_iso/lib/runlab.sh" 10 99-dummy 2>&1)
		iso_rc=$?
		set -e
		if [ "$iso_rc" -ne 1 ]; then
			echo "FAIL  runlab.sh should exit 1 when root lacks unshare (got rc=$iso_rc out=$iso_out)" >&2
			exit 1
		fi
		case "$iso_out" in
			*"unshare is required"*) ;;
			*)
				echo "FAIL  unexpected missing-unshare error output: $iso_out" >&2
				exit 1
				;;
		esac
		if [ -e "$tmp_iso/ran" ]; then
			echo "FAIL  runlab.sh executed live scenario despite missing unshare" >&2
			exit 1
		fi
		set +e
		# shellcheck disable=SC2016
		common_out=$(env -u XPF_SYNTHETIC_E2E_ISOLATED PATH="$tmp_iso/bin:$PATH" bash -c 'source "$1" && require_root_netns' _ "$HERE/lib/common.sh" 2>&1)
		common_rc=$?
		set -e
		if [ "$common_rc" -ne 1 ]; then
			echo "FAIL  common.sh require_root_netns should exit 1 when unisolated (got rc=$common_rc out=$common_out)" >&2
			exit 1
		fi
		case "$common_out" in
			*"outside runlab.sh unshare isolation"*) ;;
			*)
				echo "FAIL  unexpected unisolated require_root_netns output: $common_out" >&2
				exit 1
				;;
		esac
		rm -rf "$tmp_iso"
		trap - EXIT
		echo "PASS  runlab.sh and common.sh fail closed without unshare isolation"

		# Verify runlab.sh fails closed when timeout is missing (never runs a
		# blocking scenario unbounded), rejects invalid timeout-secs, and
		# terminates a blocking scenario when timeout is present.
		tmp_to=$(mktemp -d)
		trap 'rm -rf "$tmp_to"' EXIT
		mkdir -p "$tmp_to/lib" "$tmp_to/99-hang" "$tmp_to/bin"
		cp "$HERE/lib/runlab.sh" "$tmp_to/lib/runlab.sh"
		cat >"$tmp_to/99-hang/run.sh" <<EOF
#!/usr/bin/env bash
: >"$tmp_to/started"
sleep 30
EOF
		chmod +x "$tmp_to/99-hang/run.sh"
		printf '#!/usr/bin/env bash\necho 1000\n' >"$tmp_to/bin/id"
		chmod +x "$tmp_to/bin/id"
		for tool in bash dirname sleep; do
			ln -sf "$(command -v "$tool")" "$tmp_to/bin/$tool"
		done
		set +e
		to_missing_out=$(PATH="$tmp_to/bin" "$tmp_to/bin/bash" "$tmp_to/lib/runlab.sh" 1 99-hang 2>&1)
		to_missing_rc=$?
		set -e
		if [ "$to_missing_rc" -ne 1 ]; then
			echo "FAIL  runlab.sh should exit 1 when timeout is missing (got rc=$to_missing_rc out=$to_missing_out)" >&2
			exit 1
		fi
		case "$to_missing_out" in
			*"timeout is required"*) ;;
			*)
				echo "FAIL  unexpected missing-timeout error output: $to_missing_out" >&2
				exit 1
				;;
		esac
		if [ -e "$tmp_to/started" ]; then
			echo "FAIL  runlab.sh executed blocking scenario despite missing timeout" >&2
			exit 1
		fi
		ln -sf "$(command -v timeout)" "$tmp_to/bin/timeout"
		set +e
		PATH="$tmp_to/bin" "$tmp_to/bin/bash" "$tmp_to/lib/runlab.sh" 0 99-hang >/dev/null 2>&1
		to_zero_rc=$?
		set -e
		if [ "$to_zero_rc" -ne 2 ]; then
			echo "FAIL  expected exit code 2 for timeout-secs=0, got $to_zero_rc" >&2
			exit 1
		fi
		set +e
		PATH="$tmp_to/bin" "$tmp_to/bin/bash" "$tmp_to/lib/runlab.sh" 1 99-hang >/dev/null 2>&1
		to_hit_rc=$?
		set -e
		if [ "$to_hit_rc" -ne 124 ]; then
			echo "FAIL  expected timeout exit code 124 for hanging scenario, got $to_hit_rc" >&2
			exit 1
		fi
		if [ ! -e "$tmp_to/started" ]; then
			echo "FAIL  hanging scenario did not actually start before timeout" >&2
			exit 1
		fi
		rm -rf "$tmp_to"
		trap - EXIT
		echo "PASS  runlab.sh enforces hard timeout and fails closed when timeout is missing"

		# Verify make all fails closed when zero scenarios are discovered, while
		# preserving all-skipped failure when scenarios exist and skip.
		tmp_empty=$(mktemp -d)
		trap 'rm -rf "$tmp_empty"' EXIT
		cp "$HERE/Makefile" "$tmp_empty/Makefile"
		set +e
		empty_out=$(make -s -C "$tmp_empty" all 2>&1)
		empty_rc=$?
		set -e
		if [ "$empty_rc" -eq 0 ]; then
			echo "FAIL  make all succeeded with zero discovered scenarios" >&2
			exit 1
		fi
		case "$empty_out" in
			*"NO SCENARIOS FOUND"*) ;;
			*)
				echo "FAIL  unexpected output for zero-scenario make all: $empty_out" >&2
				exit 1
				;;
		esac
		mkdir -p "$tmp_empty/lib" "$tmp_empty/99-skip"
		cp "$HERE/lib/runlab.sh" "$tmp_empty/lib/runlab.sh"
		printf '#!/usr/bin/env bash\nexit 77\n' >"$tmp_empty/99-skip/run.sh"
		chmod +x "$tmp_empty/99-skip/run.sh"
		set +e
		skip_out=$(make -s -C "$tmp_empty" all 2>&1)
		skip_rc=$?
		set -e
		if [ "$skip_rc" -eq 0 ]; then
			echo "FAIL  make all succeeded when every scenario skipped" >&2
			exit 1
		fi
		case "$skip_out" in
			*"NOTHING RAN"*) ;;
			*)
				echo "FAIL  unexpected output for all-skipped make all: $skip_out" >&2
				exit 1
				;;
		esac
		listed_count=$(make -s -C "$HERE" list | grep -c '^[[:space:]]*[0-9][0-9]-')
		if [ "$listed_count" -lt 6 ]; then
			echo "FAIL  expected at least 6 scenarios in checkout, found $listed_count" >&2
			exit 1
		fi
		rm -rf "$tmp_empty"
		trap - EXIT
		echo "PASS  make all fails closed on zero selected or all-skipped scenarios"

		# #20427: pin explicit Linux-kernel non-product scope disclosures so
		# this standalone netns/nftables fixture cannot silently re-claim xpf
		# product forwarding coverage.
		for doc_check in \
			"$HERE/README.md|NOT an xpf product dataplane gate" \
			"$HERE/README.md|starts \*\*no xpf component\*\*" \
			"$HERE/Makefile|NON-PRODUCT BASELINE" \
			"$HERE/Makefile|no xpf component started" \
			"$HERE/lib/common.sh|starts no xpf component" \
			"$HERE/run.sh|NON-PRODUCT BASELINE"; do
			dc_file="${doc_check%%|*}"
			dc_pat="${doc_check#*|}"
			if ! grep -Eq "$dc_pat" "$dc_file"; then
				echo "FAIL  missing #20427 non-product scope disclosure ($dc_pat) in $dc_file" >&2
				exit 1
			fi
		done
		echo "PASS  Linux-kernel non-product scope disclosures present (#20427)"

		# #20870: verify exact byte-for-byte payload comparison rejects trailing
		# corruption, truncation, and extra bytes, and passes only on an exact copy.
		tmp_frag=$(mktemp -d)
		trap 'rm -rf "$tmp_frag"' EXIT
		(
			source "$HERE/lib/common.sh"
			expected="xpf-frag-reassembly-ok-12345-$(printf 'A%.0s' {1..80})"
			printf '%s' "$expected" > "$tmp_frag/expected"
			printf '%s' "$expected" > "$tmp_frag/exact"
			printf '%sB' "${expected%?}" > "$tmp_frag/bad_tail"
			printf '%s' "${expected%??????????}" > "$tmp_frag/truncated"
			printf '%sZ' "$expected" > "$tmp_frag/extra"
			verify_exact_payload "$tmp_frag/expected" "$tmp_frag/exact" || {
				echo "FAIL  exact payload rejected (#20870)" >&2; exit 1; }
			if verify_exact_payload "$tmp_frag/expected" "$tmp_frag/bad_tail"; then
				echo "FAIL  corrupted trailing byte accepted (#20870)" >&2; exit 1
			fi
			if verify_exact_payload "$tmp_frag/expected" "$tmp_frag/truncated"; then
				echo "FAIL  truncated trailing payload accepted (#20870)" >&2; exit 1
			fi
			if verify_exact_payload "$tmp_frag/expected" "$tmp_frag/extra"; then
				echo "FAIL  appended trailing byte accepted (#20870)" >&2; exit 1
			fi
		)
		if grep -q 'grep -q "\$MARKER"' "$HERE/03-fragments-reassembly/run.sh"; then
			echo "FAIL  03-fragments-reassembly/run.sh still uses prefix grep (#20870)" >&2
			exit 1
		fi
		rm -rf "$tmp_frag"
		trap - EXIT
		echo "PASS  03-fragments-reassembly byte-for-byte payload check (#20870)"

		echo "synthetic-e2e selftest: ALL CHECKS PASSED"
		;;
	all)
		exec make -C "$HERE" all
		;;
esac
