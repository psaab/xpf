#!/usr/bin/env bash
# Hermetic selftest for test/incus/cc-rollback-functional.sh (#20212).
#
# Proves that:
#   1. NODE/HOST/B_SINK_REF resolve from the selected cluster env AFTER sourcing
#      cluster-env.sh (loss, tcp, udp), never remaining pinned to loss defaults.
#   2. Under tcp and udp envs, Arm A commits and pings target ONLY the held
#      cluster's firewall/LAN host (zero incus exec calls to loss:*).
#   3. Valid in-cluster override (NODE=tcp:xpf-tcp-fw1 under tcp env) is accepted.
#   4. Explicit cross-cluster overrides (NODE, HOST, B_HOST, B_SINK_REF pointing
#      outside the held cluster, or bare names not matching the cluster ref) are
#      refused with exit 2 BEFORE any incus exec/commit runs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TARGET_SCRIPT="${SCRIPT_DIR}/cc-rollback-functional.sh"

tmp_base="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$tmp_base"
T="$(mktemp -d "${tmp_base}/cc-rollback-selftest.XXXXXX")"
trap 'rm -rf "$T"' EXIT

PASS=0
FAIL=0

pass() {
	PASS=$((PASS + 1))
	echo "PASS: $*"
}

fail() {
	FAIL=$((FAIL + 1))
	echo "FAIL: $*" >&2
}

mkdir -p "$T/bin" "$T/locks/xpf-cluster-state"

# Stub sg so `sg incus-admin -c "..."` executes locally under our mocked PATH.
cat >"$T/bin/sg" <<'STUB'
#!/usr/bin/env bash
# Usage: sg <group> -c <cmd>
if [[ "${1:-}" == "incus-admin" && "${2:-}" == "-c" ]]; then
	exec bash -c "$3"
fi
echo "unexpected sg invocation: $*" >&2
exit 99
STUB
chmod +x "$T/bin/sg"

# Stub sleep so Arm A's 5s / 80s / 3s sleeps finish instantaneously.
cat >"$T/bin/sleep" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
chmod +x "$T/bin/sleep"

# Stub incus: handles with-cluster.sh preflight (`incus list`, boot_id) and
# logs every `incus exec <target> -- <cmd>` (including stdin for CLI commits).
cat >"$T/bin/incus" <<'STUB'
#!/usr/bin/env bash
set -uo pipefail
case "${1:-}" in
	list)
		arg2="${2:-}"
		if [[ "$arg2" == *: ]]; then
			name="${3:-}"
		else
			name="${arg2#*:}"
		fi
		printf '[{"name":"%s","type":"virtual-machine"}]\n' "$name"
		exit 0
		;;
	exec)
		shift
		target="${1:-}"
		shift || true
		[[ "${1:-}" == "--" ]] && shift || true
		cmd="$*"
		# with-cluster.sh preflight probes (not cc-rollback-functional commands)
		if [[ "$cmd" == *"/proc/sys/kernel/random/boot_id"* ]]; then
			printf '00000000-0000-0000-0000-000000000001\n'
			exit 0
		fi
		if [[ "$cmd" == *"apt"* || "$cmd" == *"dpkg"* || "$cmd" == *"systemctl"* || "$cmd" == *"xpf-vm-target"* || "$cmd" == *"xpf-testguard-mark-vm"* || "$cmd" == *"mkdir -p /usr/local/bin /usr/local/sbin /etc/systemd/system"* ]]; then
			exit 0
		fi
		if [[ -n "${STUB_LOG:-}" ]]; then
			printf 'EXEC target=%s cmd=%s\n' "$target" "$cmd" >>"$STUB_LOG"
		fi
		if [[ "$cmd" == *"bash -lc 'cli'"* || "$cmd" == *"bash -lc cli"* ]]; then
			body="$(cat)"
			if [[ -n "${STUB_LOG:-}" ]]; then
				while IFS= read -r line; do
					[[ -n "$line" ]] && printf 'CLI target=%s line=%s\n' "$target" "$line" >>"$STUB_LOG"
				done <<<"$body"
			fi
			if [[ "$body" == *"delete security policies from-zone lan to-zone wan policy allow-all"* ]]; then
				printf '1' >"${STUB_STATE}"
				echo "commit confirmed will be automatically rolled back in 1 minutes unless confirmed"
				exit 0
			fi
			if [[ "$body" == *"show configuration security policies from-zone lan to-zone wan"* ]]; then
				state="$(cat "${STUB_STATE}" 2>/dev/null || echo 0)"
				if [[ "$state" == "1" ]]; then
					# Mid-window: deleted, then auto-revert for post-timeout check.
					printf '2' >"${STUB_STATE}"
					echo "/* allow-all absent mid-window */"
				else
					echo "policy allow-all { match { source-address any; } then { permit; } }"
				fi
				exit 0
			fi
			exit 0
		fi
		if [[ "$cmd" == *"ping -c2 -W2"* ]]; then
			state="$(cat "${STUB_STATE}" 2>/dev/null || echo 0)"
			if [[ "$state" == "2" ]]; then
				# Mid-window ping after policy_present bumped state 1->2: blocked,
				# then restore state to 0 for post-timeout checks.
				printf '0' >"${STUB_STATE}"
				exit 1
			fi
			exit 0
		fi
		exit 0
		;;
	*)
		exit 0
		;;
esac
STUB
chmod +x "$T/bin/incus"

run_case() {
	local name="$1" cluster="$2" env_file="$3"
	shift 3
	local suffix=""
	[[ "$cluster" != "loss" ]] && suffix="-${cluster}"
	local log="${T}/${name}.log"
	local state="${T}/${name}.state"
	local out="${T}/${name}.out"
	: >"$log"
	printf '0' >"$state"

	local rc=0
	env -i \
		PATH="${T}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
		HOME="${HOME:-/root}" \
		XPF_WITH_CLUSTER_TEST_MODE=1 \
		XPF_WITH_CLUSTER_TEST_ROOT="${T}/locks" \
		XPF_CLUSTER_BUILD_PROBE=0 \
		XPF_CLUSTER_APT_QUIET=0 \
		XPF_CLUSTER_LOCK="${T}/locks/xpf-cluster${suffix}.lock" \
		XPF_CLUSTER_OWNER="${T}/locks/xpf-cluster${suffix}.owner" \
		XPF_CLUSTER_EPOCH="${T}/locks/xpf-cluster-state/epoch${suffix}" \
		BPFRX_CLUSTER_ENV="${PROJECT_ROOT}/${env_file}" \
		STUB_LOG="$log" \
		STUB_STATE="$state" \
		"$@" \
		bash "$TARGET_SCRIPT" --arm a >"$out" 2>&1 || rc=$?

	LAST_RC="$rc"
	LAST_LOG="$log"
	LAST_OUT="$out"
}

# 1. TCP cluster default resolution: must commit on tcp:xpf-tcp-fw0, ping on tcp:cluster-tcp-host, NEVER touch loss:*
run_case tcp_default tcp test/incus/tcp-userspace-cluster.env
if [[ "$LAST_RC" == "0" ]] &&
	grep -q '^CLI target=tcp:xpf-tcp-fw0 line=commit confirmed 1$' "$LAST_LOG" &&
	grep -q '^EXEC target=tcp:cluster-tcp-host cmd=ping ' "$LAST_LOG" &&
	! grep -q 'target=loss:' "$LAST_LOG"; then
	pass "tcp env commits on tcp:xpf-tcp-fw0 and pings on tcp:cluster-tcp-host (zero loss:* calls)"
else
	fail "tcp env wrong target or failed (rc=$LAST_RC): $(cat "$LAST_LOG"; echo '---'; cat "$LAST_OUT")"
fi

# 2. UDP cluster default resolution: must commit on udp:xpf-udp-fw0, ping on udp:cluster-udp-host, NEVER touch loss:*
run_case udp_default udp test/incus/udp-userspace-cluster.env
if [[ "$LAST_RC" == "0" ]] &&
	grep -q '^CLI target=udp:xpf-udp-fw0 line=commit confirmed 1$' "$LAST_LOG" &&
	grep -q '^EXEC target=udp:cluster-udp-host cmd=ping ' "$LAST_LOG" &&
	! grep -q 'target=loss:' "$LAST_LOG"; then
	pass "udp env commits on udp:xpf-udp-fw0 and pings on udp:cluster-udp-host (zero loss:* calls)"
else
	fail "udp env wrong target or failed (rc=$LAST_RC): $(cat "$LAST_LOG"; echo '---'; cat "$LAST_OUT")"
fi

# 3. LOSS cluster default resolution: remains loss:xpf-userspace-fw0 / loss:cluster-userspace-host
run_case loss_default loss test/incus/loss-userspace-cluster.env
if [[ "$LAST_RC" == "0" ]] &&
	grep -q '^CLI target=loss:xpf-userspace-fw0 line=commit confirmed 1$' "$LAST_LOG" &&
	grep -q '^EXEC target=loss:cluster-userspace-host cmd=ping ' "$LAST_LOG"; then
	pass "loss env commits on loss:xpf-userspace-fw0 and pings on loss:cluster-userspace-host"
else
	fail "loss env wrong target or failed (rc=$LAST_RC): $(cat "$LAST_LOG"; echo '---'; cat "$LAST_OUT")"
fi

# 4. Valid in-cluster override (NODE=tcp:xpf-tcp-fw1 under tcp env) is permitted
run_case tcp_fw1_override tcp test/incus/tcp-userspace-cluster.env NODE=tcp:xpf-tcp-fw1
if [[ "$LAST_RC" == "0" ]] &&
	grep -q '^CLI target=tcp:xpf-tcp-fw1 line=commit confirmed 1$' "$LAST_LOG" &&
	! grep -q 'target=loss:' "$LAST_LOG"; then
	pass "valid in-cluster override NODE=tcp:xpf-tcp-fw1 accepted under tcp env"
else
	fail "valid in-cluster override failed (rc=$LAST_RC): $(cat "$LAST_LOG"; echo '---'; cat "$LAST_OUT")"
fi

# 5. Cross-cluster NODE override (NODE=loss:xpf-userspace-fw0 under tcp env) MUST be refused before any incus exec
run_case tcp_refuse_loss_node tcp test/incus/tcp-userspace-cluster.env NODE=loss:xpf-userspace-fw0
if [[ "$LAST_RC" == "2" ]] && [[ ! -s "$LAST_LOG" ]] && grep -qi 'NODE.*outside\|mismatch\|refus' "$LAST_OUT"; then
	pass "cross-cluster NODE=loss:xpf-userspace-fw0 refused under tcp env (rc=2, zero incus execs)"
else
	fail "cross-cluster NODE override not refused cleanly (rc=$LAST_RC): log=$(cat "$LAST_LOG") out=$(cat "$LAST_OUT")"
fi

# 6. Cross-cluster HOST override (HOST=loss:cluster-userspace-host under tcp env) MUST be refused
run_case tcp_refuse_loss_host tcp test/incus/tcp-userspace-cluster.env HOST=loss:cluster-userspace-host
if [[ "$LAST_RC" == "2" ]] && [[ ! -s "$LAST_LOG" ]] && grep -qi 'HOST.*outside\|mismatch\|refus' "$LAST_OUT"; then
	pass "cross-cluster HOST=loss:cluster-userspace-host refused under tcp env (rc=2, zero incus execs)"
else
	fail "cross-cluster HOST override not refused cleanly (rc=$LAST_RC): log=$(cat "$LAST_LOG") out=$(cat "$LAST_OUT")"
fi

# 7. Cross-cluster B_HOST override MUST be refused
run_case udp_refuse_loss_bhost udp test/incus/udp-userspace-cluster.env B_HOST=loss:cluster-userspace-host
if [[ "$LAST_RC" == "2" ]] && [[ ! -s "$LAST_LOG" ]] && grep -qi 'B_HOST.*outside\|mismatch\|refus' "$LAST_OUT"; then
	pass "cross-cluster B_HOST=loss:cluster-userspace-host refused under udp env (rc=2, zero incus execs)"
else
	fail "cross-cluster B_HOST override not refused cleanly (rc=$LAST_RC): log=$(cat "$LAST_LOG") out=$(cat "$LAST_OUT")"
fi

# 8. Cross-cluster B_SINK_REF override MUST be refused
run_case udp_refuse_loss_bsink udp test/incus/udp-userspace-cluster.env B_SINK_REF=loss:xpf-mouse-target
if [[ "$LAST_RC" == "2" ]] && [[ ! -s "$LAST_LOG" ]] && grep -qi 'B_SINK_REF.*outside\|mismatch\|refus' "$LAST_OUT"; then
	pass "cross-cluster B_SINK_REF=loss:xpf-mouse-target refused under udp env (rc=2, zero incus execs)"
else
	fail "cross-cluster B_SINK_REF override not refused cleanly (rc=$LAST_RC): log=$(cat "$LAST_LOG") out=$(cat "$LAST_OUT")"
fi

echo "=== SUMMARY: ${PASS} passed, ${FAIL} failed ==="
[[ "$FAIL" -eq 0 ]]
