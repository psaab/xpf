#!/usr/bin/env bash
# Hermetic self-test for cluster-setup.sh and deploy-lib.sh HA/deploy fixes
# (#20155, #20577, #20254, #20255, #20589, #20590).
# No live Incus, cluster, or network access: all cluster commands are mocked.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE"
WORK=$(mktemp -d "${TMP_BASE}/xpf-cluster-deploy-ha-selftest.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*" >&2; FAIL=$((FAIL + 1)); }

# ── #20155: unset BPFRX_CLUSTER_ENV on direct mutating verbs must NOT hit loss ──

run_20155_case() {
	local name="$1" env_mode="$2" verb="$3" target="${4:-}" lock_cluster="${5:-loss}"
	local case_dir="$WORK/20155-$name"
	local repo="$case_dir/repo"
	local bin="$case_dir/bin"
	local lock_root="$case_dir/locks"
	local exec_log="$case_dir/incus-exec.log"
	mkdir -p "$repo/test/incus" "$bin" "$lock_root"

	cp "$ROOT/test/incus/cluster-setup.sh" \
		"$ROOT/test/incus/with-cluster.sh" \
		"$ROOT/test/incus/cluster-lock.sh" \
		"$ROOT/test/incus/cluster-env.sh" \
		"$ROOT/test/incus/cluster-build-identity.sh" \
		"$ROOT/test/incus/deploy-lib.sh" \
		"$ROOT/test/incus/rss-pin.sh" \
		"$ROOT/test/incus/vm-target-guard.sh" \
		"$ROOT/test/incus/loss-userspace-cluster.env" \
		"$ROOT/test/incus/tcp-userspace-cluster.env" \
		"$ROOT/test/incus/udp-userspace-cluster.env" \
		"$repo/test/incus/"
	chmod +x "$repo/test/incus/cluster-setup.sh" "$repo/test/incus/with-cluster.sh"
	ln -s "$ROOT/test/incus/xpf-testguard-boot-proof.service" "$repo/test/incus/xpf-testguard-boot-proof.service"
	ln -s "$ROOT/test/support" "$repo/test/support"
	mkdir -p "$repo/scripts"
	ln -s "$ROOT/scripts/mark-test-vm.sh" "$repo/scripts/mark-test-vm.sh"

	cat >"$bin/incus" <<'MOCK_INCUS'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${FAKE_EXEC_LOG:?}"
sub="${1:-}"
shift || true
case "$sub" in
list)
	if [[ "$*" == *"--format json"* ]]; then
		printf '[{"name":"xpf-fw0","type":"virtual-machine","status":"Running"},{"name":"xpf-fw1","type":"virtual-machine","status":"Running"},{"name":"xpf-userspace-fw0","type":"virtual-machine","status":"Running"},{"name":"xpf-userspace-fw1","type":"virtual-machine","status":"Running"}]\n'
	else
		printf 'xpf-fw0\nxpf-fw1\n'
	fi
	exit 0
	;;
info)
	printf 'Name: %s\nType: virtual-machine\nStatus: RUNNING\n' "${1:-}"
	exit 0
	;;
exec)
	inst="${1:-}"; shift || true
	[[ "${1:-}" == "--" ]] && shift
	case "$*" in
	*"/proc/sys/kernel/random/boot_id"*) printf '11111111-2222-3333-4444-555555555555\n' ;;
	esac
	exit 0
	;;
esac
exit 0
MOCK_INCUS
	chmod +x "$bin/incus"

	local suffix=""
	[[ "$lock_cluster" != "loss" ]] && suffix="-${lock_cluster}"

	local -a env_args=(
		"PATH=$bin:/usr/bin:/bin"
		"HOME=$case_dir"
		"FAKE_EXEC_LOG=$exec_log"
		"XPF_WITH_CLUSTER_TEST_MODE=1"
		"XPF_WITH_CLUSTER_TEST_ROOT=$lock_root"
		"XPF_CLUSTER_LOCK=$lock_root/xpf-cluster${suffix}.lock"
		"XPF_CLUSTER_OWNER=$lock_root/xpf-cluster${suffix}.owner"
		"XPF_CLUSTER_EPOCH=$lock_root/xpf-cluster-state/epoch${suffix}"
		"XPF_CLUSTER_BUILD_PROBE=0"
		"XPF_CLUSTER_APT_QUIET=0"
		"XPF_CLUSTER_SKIP_BUILD=1"
	)
	case "$env_mode" in
	unset) ;;
	empty) env_args+=("BPFRX_CLUSTER_ENV=") ;;
	loss)  env_args+=("BPFRX_CLUSTER_ENV=$repo/test/incus/loss-userspace-cluster.env") ;;
	esac

	local -a args=("$verb")
	[[ -n "$target" ]] && args+=("$target")

	CASE_OUT="$case_dir/out.txt"
	CASE_LOG="$exec_log"
	: >"$exec_log"
	CASE_RC=0
	env -i "${env_args[@]}" bash "$repo/test/incus/cluster-setup.sh" "${args[@]}" >"$CASE_OUT" 2>&1 || CASE_RC=$?
}

# (1a) Direct `cluster-setup.sh stop 0` with BPFRX_CLUSTER_ENV UNSET targets local xpf-fw0, NEVER loss:
run_20155_case "unset-stop" unset stop 0 loss
if [[ "$CASE_RC" -eq 0 ]] &&
	grep -Eq 'exec xpf-fw0 -- systemctl stop xpfd|stop xpf-fw0' "$CASE_LOG" &&
	! grep -Fq 'loss:' "$CASE_LOG"; then
	ok "#20155 direct unset 'cluster-setup.sh stop 0' targets legacy local xpf-fw0, never loss:"
else
	bad "#20155 direct unset stop targeted wrong cluster (rc=$CASE_RC) log=$(cat "$CASE_LOG") out=$(cat "$CASE_OUT")"
fi

# (1b) Direct `cluster-setup.sh stop 0` with explicit BPFRX_CLUSTER_ENV=loss targets loss:xpf-userspace-fw0
run_20155_case "loss-stop" loss stop 0 loss
if [[ "$CASE_RC" -eq 0 ]] &&
	grep -Fq 'loss:xpf-userspace-fw0' "$CASE_LOG"; then
	ok "#20155 explicit loss BPFRX_CLUSTER_ENV targets loss:xpf-userspace-fw0"
else
	bad "#20155 explicit loss stop unexpected (rc=$CASE_RC) log=$(cat "$CASE_LOG") out=$(cat "$CASE_OUT")"
fi

# (1c) Direct `cluster-setup.sh stop 0` with BPFRX_CLUSTER_ENV UNSET under tcp lock tuple -> REFUSED (rc=2)
run_20155_case "unset-stop-tcp-lock" unset stop 0 tcp
if [[ "$CASE_RC" -eq 2 ]] &&
	grep -Fq 'legacy local cluster' "$CASE_OUT" &&
	! grep -Fq 'tcp:' "$CASE_LOG"; then
	ok "#20155 direct unset stop under tcp lock tuple is refused (rc=2) without touching tcp"
else
	bad "#20155 direct unset stop under tcp lock unexpected (rc=$CASE_RC) out=$(cat "$CASE_OUT")"
fi

# (1d) Direct `cluster-setup.sh deploy 0` (cmd_deploy re-exec) with BPFRX_CLUSTER_ENV UNSET under tcp lock -> REFUSED (rc=2)
run_20155_case "unset-deploy-tcp-lock" unset deploy 0 tcp
if [[ "$CASE_RC" -eq 2 ]] &&
	grep -Fq 'legacy local cluster' "$CASE_OUT" &&
	! grep -Fq 'tcp:' "$CASE_LOG"; then
	ok "#20155 direct unset deploy under tcp lock tuple is refused (rc=2) via cmd_deploy re-exec"
else
	bad "#20155 direct unset deploy under tcp lock unexpected (rc=$CASE_RC) out=$(cat "$CASE_OUT")"
fi

# (1e) Direct `cluster-setup.sh deploy 0` with BPFRX_CLUSTER_ENV UNSET under default loss lock -> stays local xpf-fw0 (never loss:)
run_20155_case "unset-deploy-local" unset deploy 0 loss
if ! grep -Fq 'loss:' "$CASE_LOG" && ! grep -Fq 'loss:xpf-userspace-' "$CASE_OUT"; then
	ok "#20155 direct unset deploy under default lock stays on legacy local cluster, never loss:"
else
	bad "#20155 direct unset deploy redirected to loss (rc=$CASE_RC) log=$(cat "$CASE_LOG") out=$(cat "$CASE_OUT")"
fi

echo "----------------------------------------"
echo "cluster-deploy-ha selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
