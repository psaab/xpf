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

# ── #20577: raw rolling deploy wait_secondary_sync requires secondary + takeover-ready on every RG and dies on timeout ──

run_20577_case() {
	local name="$1" seq_dir="$2"
	local out_file="$WORK/20577-${name}.out"
	local primary_touched="$WORK/20577-${name}.primary"
	rm -f "$primary_touched"
	local rc=0
	(
		# Source deploy-lib.sh and extract deploy_rolling_wait_secondary_sync + deploy_rolling
		# from cluster-setup.sh to drive the real production functions hermetically.
		# shellcheck source=test/incus/deploy-lib.sh
		source "$ROOT/test/incus/deploy-lib.sh"
		eval "$(awk '/^deploy_rolling_wait_secondary_sync\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$ROOT/test/incus/cluster-setup.sh")"
		eval "$(awk '/^deploy_rolling\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$ROOT/test/incus/cluster-setup.sh")"
		info() { echo "INFO: $*"; }
		warn() { echo "WARN: $*" >&2; }
		die()  { echo "DIE: $*" >&2; exit 1; }
		vm_name() { echo "xpf-fw$1"; }
		r() { echo "$1"; }
		sleep() { :; }
		rolling_detect_secondary() { echo 1; }
		deploy_vm() {
			echo "DEPLOY_VM node$1"
			[[ "$1" == "0" ]] && : >"$primary_touched"
		}
		reassert_primary_node0() { echo "REASSERT"; }
		printf '0\n' >"${seq_dir}/poll_idx"
		incus() {
			local poll_idx
			poll_idx=$(cat "${seq_dir}/poll_idx")
			poll_idx=$((poll_idx + 1))
			printf '%s\n' "$poll_idx" >"${seq_dir}/poll_idx"
			local f="${seq_dir}/${poll_idx}.txt"
			[[ -f "$f" ]] || f="${seq_dir}/last.txt"
			cat "$f"
		}
		XPF_ROLLING_SYNC_RETRIES=3 XPF_ROLLING_SYNC_INTERVAL=0 deploy_rolling
	) >"$out_file" 2>&1 || rc=$?
	CASE_RC="$rc"
	CASE_OUT="$out_file"
	CASE_PRIMARY_TOUCHED=0
	[[ -f "$primary_touched" ]] && CASE_PRIMARY_TOUCHED=1
}

mk_status_20577() {
	local n1_role="$1" tr0="$2" tr1="$3" tr2="$4"
	cat <<EOF
Redundancy group: 0 , Failover count: 0
node1  100      ${n1_role}        no       no       None
  Takeover ready: ${tr0}
node0  200      primary        no       no       None

Redundancy group: 1 , Failover count: 0
node1  100      ${n1_role}        no       no       None
  Takeover ready: ${tr1}
node0  200      primary        no       no       None

Redundancy group: 2 , Failover count: 0
node1  100      ${n1_role}        no       no       None
  Takeover ready: ${tr2}
node0  200      primary        no       no       None
EOF
}

# (2a) secondary-hold held through all retries -> aborts BEFORE deploying primary
d20577_hold="$WORK/seq-hold"
mkdir -p "$d20577_hold"
mk_status_20577 secondary-hold yes yes yes >"$d20577_hold/last.txt"
run_20577_case "secondary-hold" "$d20577_hold"
if [[ "$CASE_RC" -ne 0 && "$CASE_PRIMARY_TOUCHED" -eq 0 ]] &&
	grep -Fq 'Timed out waiting for node1 to become secondary and takeover-ready' "$CASE_OUT"; then
	ok "#20577 secondary-hold never advances rolling deploy and aborts before primary"
else
	bad "#20577 secondary-hold unexpected (rc=$CASE_RC primary=$CASE_PRIMARY_TOUCHED): $(cat "$CASE_OUT")"
fi

# (2b) RG0 ready but RG1/RG2 still in session sync hold -> aborts BEFORE deploying primary
d20577_partial="$WORK/seq-partial"
mkdir -p "$d20577_partial"
mk_status_20577 secondary yes "no (session sync startup hold)" "no (session sync startup hold)" >"$d20577_partial/last.txt"
run_20577_case "partial-rg" "$d20577_partial"
if [[ "$CASE_RC" -ne 0 && "$CASE_PRIMARY_TOUCHED" -eq 0 ]]; then
	ok "#20577 partial RG0-only takeover-ready aborts before deploying primary"
else
	bad "#20577 partial RG0-only unexpected (rc=$CASE_RC primary=$CASE_PRIMARY_TOUCHED): $(cat "$CASE_OUT")"
fi

# (2c) Peer lost row -> aborts BEFORE deploying primary
d20577_lost="$WORK/seq-lost"
mkdir -p "$d20577_lost"
mk_status_20577 lost "no (peer lost)" "no (peer lost)" "no (peer lost)" >"$d20577_lost/last.txt"
run_20577_case "lost" "$d20577_lost"
if [[ "$CASE_RC" -ne 0 && "$CASE_PRIMARY_TOUCHED" -eq 0 ]]; then
	ok "#20577 lost secondary aborts before deploying primary"
else
	bad "#20577 lost secondary unexpected (rc=$CASE_RC primary=$CASE_PRIMARY_TOUCHED): $(cat "$CASE_OUT")"
fi

# (2d) Sequence: poll 1 secondary-hold -> poll 2 RG1 not ready -> poll 3 all secondary + takeover-ready -> advances to primary!
d20577_conv="$WORK/seq-converge"
mkdir -p "$d20577_conv"
mk_status_20577 secondary-hold yes yes yes >"$d20577_conv/1.txt"
mk_status_20577 secondary yes "no (bulk sync in progress)" yes >"$d20577_conv/2.txt"
mk_status_20577 secondary yes yes yes >"$d20577_conv/3.txt"
cp "$d20577_conv/3.txt" "$d20577_conv/last.txt"
run_20577_case "converge" "$d20577_conv"
if [[ "$CASE_RC" -eq 0 && "$CASE_PRIMARY_TOUCHED" -eq 1 ]] &&
	grep -Fq 'node1 is secondary and takeover-ready for every RG' "$CASE_OUT"; then
	ok "#20577 waits through secondary-hold and partial sync, then advances once all RGs are secondary + takeover-ready"
else
	bad "#20577 converge unexpected (rc=$CASE_RC primary=$CASE_PRIMARY_TOUCHED): $(cat "$CASE_OUT")"
fi

echo "----------------------------------------"
echo "cluster-deploy-ha selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
