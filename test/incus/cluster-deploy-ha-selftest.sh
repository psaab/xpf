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

# ── #20254: dirty-tree deb selector refuses stale same-HEAD .dirty reuse ──

run_20254_tests() {
	local d="$WORK/20254"
	local repo="$d/repo"
	local out_dir="$repo/dist-deb"
	mkdir -p "$repo/pkg/foo" "$out_dir"
	git -C "$repo" init -q
	git -C "$repo" config user.email "test@example.com"
	git -C "$repo" config user.name "Test"
	printf 'package foo\n// v0\n' >"$repo/pkg/foo/bar.go"
	printf 'package foo\n// v0b\n' >"$repo/pkg/foo/baz.go"
	git -C "$repo" add pkg/foo/bar.go pkg/foo/baz.go
	git -C "$repo" commit -q -m "init"
	touch -d '2026-01-01 00:00:01 UTC' "$repo/.git/index"

	local stock_clean="0.0.100+gabcdef012345"
	local stock_dirty="0.0.100+gabcdef012345.dirty"
	local deb_dirty="$out_dir/xpf_${stock_dirty}_amd64.deb"
	local deb_clean="$out_dir/xpf_${stock_clean}_amd64.deb"
	: >"$deb_dirty"
	: >"$deb_clean"

	# Edit 1: modify Go file, then set deb_dirty mtime AFTER edit 1 (freshly built)
	printf 'package foo\n// edit 1\n' >"$repo/pkg/foo/bar.go"
	touch -d '2026-01-01 00:00:05 UTC' "$repo/pkg/foo/bar.go"
	touch -d '2026-01-01 00:00:10 UTC' "$deb_dirty"

	local err="$d/err.txt" got rc=0

	# (3a) prepare-deb calls deploy_select_deb_for_checkout without post-build flag:
	# MUST refuse exact reuse of .dirty stock deb (rule=rebuild, dirty_stock=1)
	got=$(
		source "$ROOT/test/incus/deploy-lib.sh"
		deploy_select_deb_for_checkout "$out_dir" "$stock_dirty" 2>"$err"
	) || rc=$?
	if [[ "$rc" -eq 1 && -z "$got" ]] &&
		grep -Fq 'rule=rebuild' "$err" &&
		grep -Fq 'dirty_stock=1' "$err"; then
		ok "#20254 deploy_select_deb_for_checkout refuses cached .dirty deb reuse (rule=rebuild, dirty_stock=1)"
	else
		bad "#20254 selector reused cached .dirty deb (rc=$rc got='$got' err='$(cat "$err")')"
	fi

	# (3b) Control: clean stock deb STILL reuses via rule=reuse-exact
	rc=0
	got=$(
		source "$ROOT/test/incus/deploy-lib.sh"
		deploy_select_deb_for_checkout "$out_dir" "$stock_clean" 2>"$err"
	) || rc=$?
	if [[ "$rc" -eq 0 && "$got" == "$deb_clean" ]] && grep -Fq 'rule=reuse-exact' "$err"; then
		ok "#20254 clean stock deb continues to reuse via rule=reuse-exact"
	else
		bad "#20254 clean stock deb control failed (rc=$rc got='$got' err='$(cat "$err")')"
	fi

	# (3c) Post-build deploy_select_deb accepts freshly built .dirty deb (newer than Go edit)
	rc=0
	got=$(
		source "$ROOT/test/incus/deploy-lib.sh"
		PROJECT_ROOT="$repo" XPF_STOCK_HELPER_SOURCE_STAMP="" \
			deploy_select_deb "$out_dir" "$stock_dirty" 2>"$err"
	) || rc=$?
	if [[ "$rc" -eq 0 && "$got" == "$deb_dirty" ]]; then
		ok "#20254 deploy_select_deb accepts freshly built .dirty deb strictly newer than dirty edits"
	else
		bad "#20254 freshly built .dirty deb rejected (rc=$rc got='$got' err='$(cat "$err")')"
	fi

	# (3d) Edit 2 (Go-only edit AFTER deb_dirty was built): deploy_select_deb MUST refuse stale .dirty deb!
	printf 'package foo\n// edit 2\n' >"$repo/pkg/foo/bar.go"
	touch -d '2026-01-01 00:00:20 UTC' "$repo/pkg/foo/bar.go"
	rc=0
	got=$(
		source "$ROOT/test/incus/deploy-lib.sh"
		PROJECT_ROOT="$repo" XPF_STOCK_HELPER_SOURCE_STAMP="" \
			deploy_select_deb "$out_dir" "$stock_dirty" 2>"$err"
	) || rc=$?
	if [[ "$rc" -eq 1 && -z "$got" ]] && grep -Fq 'dirty_stock=1' "$err"; then
		ok "#20254 deploy_select_deb refuses stale .dirty deb after a Go-only edit"
	else
		bad "#20254 deploy_select_deb selected stale .dirty deb after Go edit (rc=$rc got='$got' err='$(cat "$err")')"
	fi

	# (3e) Inherited XPF_DEPLOY_ALLOW_DIRTY_EXACT=1 MUST NOT bypass stale .dirty refusal!
	rc=0
	got=$(
		source "$ROOT/test/incus/deploy-lib.sh"
		PROJECT_ROOT="$repo" XPF_STOCK_HELPER_SOURCE_STAMP="" XPF_DEPLOY_ALLOW_DIRTY_EXACT=1 \
			deploy_select_deb "$out_dir" "$stock_dirty" 2>"$err"
	) || rc=$?
	if [[ "$rc" -eq 1 && -z "$got" ]] && grep -Fq 'dirty_stock=1' "$err"; then
		ok "#20254 inherited XPF_DEPLOY_ALLOW_DIRTY_EXACT=1 cannot bypass stale .dirty deb refusal"
	else
		bad "#20254 inherited XPF_DEPLOY_ALLOW_DIRTY_EXACT=1 bypassed stale refusal (rc=$rc got='$got' err='$(cat "$err")')"
	fi

	# (3f) Edit inside an untracked subdirectory after deb build -> refused via -uall
	mkdir -p "$repo/untracked_dir"
	printf 'new\n' >"$repo/untracked_dir/sub.go"
	touch -d '2026-01-01 00:00:05 UTC' "$repo/pkg/foo/bar.go" "$repo/untracked_dir" "$repo/untracked_dir/sub.go"
	touch -d '2026-01-01 00:00:10 UTC' "$deb_dirty"
	# Modify the file INSIDE untracked_dir while keeping directory mtime OLD!
	printf 'newer\n' >"$repo/untracked_dir/sub.go"
	touch -d '2026-01-01 00:00:20 UTC' "$repo/untracked_dir/sub.go"
	touch -d '2026-01-01 00:00:05 UTC' "$repo/untracked_dir"
	rc=0
	got=$(
		source "$ROOT/test/incus/deploy-lib.sh"
		PROJECT_ROOT="$repo" XPF_STOCK_HELPER_SOURCE_STAMP="" \
			deploy_select_deb "$out_dir" "$stock_dirty" 2>"$err"
	) || rc=$?
	if [[ "$rc" -eq 1 && -z "$got" ]] && grep -Fq 'dirty_stock=1' "$err"; then
		ok "#20254 edit inside untracked subdir after deb build marks .dirty deb stale (-uall)"
	else
		bad "#20254 edit inside untracked subdir was missed (rc=$rc got='$got' err='$(cat "$err")')"
	fi
	rm -rf "$repo/untracked_dir"

	# (3g) Reverting one of two dirty files via git checkout -- updates .git/index -> refused!
	printf 'package foo\n// edit baz\n' >"$repo/pkg/foo/baz.go"
	touch -d '2026-01-01 00:00:05 UTC' "$repo/pkg/foo/bar.go" "$repo/pkg/foo/baz.go" "$repo/.git/index"
	touch -d '2026-01-01 00:00:10 UTC' "$deb_dirty"
	git -C "$repo" checkout -- pkg/foo/baz.go
	rc=0
	got=$(
		source "$ROOT/test/incus/deploy-lib.sh"
		PROJECT_ROOT="$repo" XPF_STOCK_HELPER_SOURCE_STAMP="" \
			deploy_select_deb "$out_dir" "$stock_dirty" 2>"$err"
	) || rc=$?
	if [[ "$rc" -eq 1 && -z "$got" ]] && grep -Fq 'dirty_stock=1' "$err"; then
		ok "#20254 reverting one of two dirty files via git checkout -- marks .dirty deb stale"
	else
		bad "#20254 reverting one of two dirty files was not detected (rc=$rc got='$got' err='$(cat "$err")')"
	fi

	# (3h) Clean git tree (zero non-dist-deb dirty paths) with *.dirty stock -> fails closed!
	git -C "$repo" checkout -- pkg/foo/bar.go
	touch -d '2026-01-01 00:00:01 UTC' "$repo/.git/index"
	touch -d '2026-01-01 00:00:10 UTC' "$deb_dirty"
	rc=0
	got=$(
		source "$ROOT/test/incus/deploy-lib.sh"
		PROJECT_ROOT="$repo" XPF_STOCK_HELPER_SOURCE_STAMP="" \
			deploy_select_deb "$out_dir" "$stock_dirty" 2>"$err"
	) || rc=$?
	if [[ "$rc" -eq 1 && -z "$got" ]] && grep -Fq 'dirty_stock=1' "$err"; then
		ok "#20254 empty git status with *.dirty stock fails closed (refuses reuse)"
	else
		bad "#20254 empty git status with *.dirty stock was reused (rc=$rc got='$got' err='$(cat "$err")')"
	fi

	# (3i) Nonzero git status exit -> _deploy_dirty_deb_is_stale fails closed (returns 0 stale)
	rc=0
	(
		source "$ROOT/test/incus/deploy-lib.sh"
		git() {
			if [[ "$*" == *"rev-parse --git-path index"* ]]; then
				printf '%s\n' "$repo/.git/index"
				return 0
			fi
			return 128
		}
		_deploy_dirty_deb_is_stale "$deb_dirty" "$repo"
	) || rc=$?
	if [[ "$rc" -eq 0 ]]; then
		ok "#20254 nonzero git status exit fails closed as stale"
	else
		bad "#20254 nonzero git status exit did not fail closed (rc=$rc)"
	fi
}
run_20254_tests

# ── #20255: deploy_canonical_reset preflights MemTotal & conflicts BEFORE stopping xpfd ──

run_20255_case() {
	local name="$1" mode="$2"
	local d="$WORK/20255-$name"
	mkdir -p "$d"
	local conf="$d/cluster.conf"
	printf 'system { host-name fw; }\n' >"$conf"
	local rc=0
	(
		source "$ROOT/test/incus/deploy-lib.sh"
		info() { echo "INFO: $*"; }
		warn() { echo "WARN: $*" >&2; }
		die()  { echo "DIE: $*" >&2; exit 1; }
		sleep() { :; }
		DEPLOY_CANONICAL_RESET_STAGGER_S=0
		XPF_CLUSTER_HUGEPAGES=1440
		incus() {
			local sub="$1"; shift
			if [[ "$sub" == "file" ]]; then
				printf 'PUSH %s\n' "$*" >>"$d/events.log"
				return 0
			fi
			while [[ "${1:-}" == -* && "$1" != "--" ]]; do shift; done
			local inst="$1"; shift
			[[ "${1:-}" == "--" ]] && shift
			printf 'EXEC %s %s\n' "$inst" "$*" >>"$d/events.log"
			case "$*" in
			"cat /proc/meminfo")
				if [[ "$mode" == "undersized_fw0" && "$inst" == "loss:fw0" ]]; then
					# 4 GiB VM cannot fit 1440 x 2 MiB (2880 MiB) + 2048 MiB floor
					printf 'MemTotal:       4194304 kB\nHugePages_Total:       0\nHugePages_Free:        0\n'
				else
					printf 'MemTotal:      16777216 kB\nHugePages_Total:    1440\nHugePages_Free:     1440\n'
				fi
				return 0
				;;
			"rm -f /etc/sysctl.d/90-xpf-hugepages.conf")
				: >"$d/removed-90-${inst//:/_}"
				return 0
				;;
			*"vm/nr_hugepages"*)
				if [[ "$mode" == "conflict_fw1" && "$inst" == "loss:fw1" ]]; then
					printf '/etc/sysctl.d/95-stray-hugepages.conf\n'
				elif [[ "$mode" == "stale_90_ok" && ! -f "$d/removed-90-${inst//:/_}" ]]; then
					printf '/etc/sysctl.d/90-xpf-hugepages.conf\n'
				fi
				return 0
				;;
			"rm -rf /etc/xpf/.configdb")
				if [[ "$mode" == "clear_fail" && "$inst" == "loss:fw1" ]]; then
					return 1
				fi
				return 0
				;;
			"sysctl -w vm.nr_hugepages="*)
				if [[ "$mode" == "late_fail" ]]; then
					return 1
				fi
				return 0
				;;
			"systemctl start xpfd")
				if [[ "$mode" == "late_fail" && "$inst" == "loss:fw0" ]]; then
					return 1
				fi
				return 0
				;;
			esac
			return 0
		}
		deploy_reassert_primary_node0() { :; }
		deploy_verify_manual_clear() { :; }
		deploy_verify_canonical_config_parity() { :; }
		deploy_canonical_reset loss:fw0 loss:fw1 "$conf" ""
		if declare -F _cr_late_fail >/dev/null 2>&1; then
			echo "LEAKED_CR_LATE_FAIL" >&2
			exit 1
		fi
	) >"$d/out.log" 2>"$d/err.log" || rc=$?
	CASE_RC="$rc"
	CASE_DIR="$d"
}

# (4a) Undersized VM (4 GiB) -> refuses BEFORE stopping either xpfd or clearing config DB
run_20255_case "undersized" undersized_fw0
if [[ "$CASE_RC" -ne 0 ]] &&
	! grep -q 'systemctl stop xpfd' "$CASE_DIR/events.log" &&
	! grep -q 'rm -rf /etc/xpf/\.configdb' "$CASE_DIR/events.log" &&
	grep -Fq 'failed pre-stop hugepage MemTotal check' "$CASE_DIR/err.log"; then
	ok "#20255 undersized VM refuses canonical reset BEFORE any systemctl stop or DB clear"
else
	bad "#20255 undersized VM unexpected (rc=$CASE_RC) events=$(cat "$CASE_DIR/events.log") err=$(cat "$CASE_DIR/err.log")"
fi

# (4b) Conflicting sysctl file on fw1 -> refuses BEFORE stopping either xpfd
run_20255_case "conflict" conflict_fw1
if [[ "$CASE_RC" -ne 0 ]] &&
	! grep -q 'systemctl stop xpfd' "$CASE_DIR/events.log" &&
	! grep -q 'rm -rf /etc/xpf/\.configdb' "$CASE_DIR/events.log" &&
	grep -Fq '95-stray-hugepages.conf' "$CASE_DIR/err.log"; then
	ok "#20255 conflicting hugepage sysctl refuses canonical reset BEFORE any systemctl stop"
else
	bad "#20255 conflict unexpected (rc=$CASE_RC) events=$(cat "$CASE_DIR/events.log") err=$(cat "$CASE_DIR/err.log")"
fi

# (4c) Known removable 90-xpf-hugepages.conf is NOT falsely rejected in preflight
run_20255_case "stale90" stale_90_ok
if [[ "$CASE_RC" -eq 0 ]]; then
	ok "#20255 known removable 90-xpf-hugepages.conf passes pre-stop conflict preflight"
else
	bad "#20255 stale 90-xpf-hugepages.conf unexpectedly failed (rc=$CASE_RC) err=$(cat "$CASE_DIR/err.log")"
fi

# (4d) Late Step 2 provisioning failure -> attempts best-effort restart of both nodes and reports restart error
run_20255_case "latefail" late_fail
if [[ "$CASE_RC" -ne 0 ]] &&
	grep -q '^EXEC loss:fw1 systemctl start xpfd$' "$CASE_DIR/events.log" &&
	grep -q '^EXEC loss:fw0 systemctl start xpfd$' "$CASE_DIR/events.log" &&
	grep -Fq 'failed to restart xpfd on loss:fw0' "$CASE_DIR/err.log"; then
	ok "#20255 late Step 2 failure attempts restart of both nodes and reports restart failure explicitly"
else
	bad "#20255 late failure recovery unexpected (rc=$CASE_RC) events=$(cat "$CASE_DIR/events.log") err=$(cat "$CASE_DIR/err.log")"
fi

# (4e) deploy_clear_config_state failure triggers _cr_late_fail best-effort restart of BOTH nodes
run_20255_case "clearfail" clear_fail
if [[ "$CASE_RC" -ne 0 ]] &&
	grep -q '^EXEC loss:fw1 systemctl start xpfd$' "$CASE_DIR/events.log" &&
	grep -q '^EXEC loss:fw0 systemctl start xpfd$' "$CASE_DIR/events.log" &&
	grep -Fq 'failed to clear /etc/xpf/.configdb on loss:fw1' "$CASE_DIR/err.log"; then
	ok "#20255 deploy_clear_config_state failure triggers best-effort restart of both nodes before dying"
else
	bad "#20255 deploy_clear_config_state failure did not trigger recovery (rc=$CASE_RC) events=$(cat "$CASE_DIR/events.log") err=$(cat "$CASE_DIR/err.log")"
fi
# ── #20589: deploy_reassert_prime_liveness returns 1 when LAN host incus exec fails ──

run_20589_tests() {
	local rc=0 out=""

	# (5a) Stopped/unreachable LAN host (incus exec fails) -> prime returns 1, reassert uses fallback + NOT-an-HA-regression diagnosis
	out=$(
		exec 2>&1
		source "$ROOT/test/incus/deploy-lib.sh"
		info() { echo "INFO: $*"; }
		die()  { echo "DIE: $*" >&2; exit 1; }
		sleep() { :; }
		CLUSTER_LAN_HOST="loss:lan-host" IPERF_TARGET4="172.16.80.200"
		DEPLOY_REASSERT_PRIME_LIVENESS=1
		DEPLOY_REASSERT_READ_TRIES=1 DEPLOY_REASSERT_READ_DELAY=0
		DEPLOY_REASSERT_TRANSFER_TRIES=1 DEPLOY_REASSERT_TRANSFER_DELAY=0
		DEPLOY_REASSERT_VERIFY_TRIES=2 DEPLOY_REASSERT_VERIFY_DELAY=0
		incus() {
			local inst="$2"
			if [[ "$inst" == "loss:lan-host" ]]; then
				echo "Error: Instance is not running" >&2
				return 1
			fi
			if [[ "$*" == *"show chassis cluster status"* ]]; then
				printf 'Redundancy group: 0 , Failover count: 0\nnode0  200  secondary  no  no  None\nnode1  100  primary  no  no  None\n'
			fi
			return 0
		}
		deploy_reassert_prime_liveness && { echo "UNEXPECTED_PRIME_ZERO"; exit 99; }
		deploy_reassert_primary_node0 "loss:fw0" "loss:fw1"
	) 2>&1 || rc=$?
	if [[ "$rc" -eq 1 ]] &&
		grep -Fq '(fallback regime)' <<<"$out" &&
		grep -Fq 'NOT an HA regression (#7962)' <<<"$out" &&
		! grep -Fq 'REAL dataplane/HA signal' <<<"$out"; then
		ok "#20589 failed LAN-host incus exec returns 1 and selects fallback regime + NOT-an-HA-regression diagnosis"
	else
		bad "#20589 failed LAN-host exec unexpected (rc=$rc): $out"
	fi

	# (5b) Reachable LAN host, ping sent packets with 0 replies (rc=1) -> prime returns 0 (primed regime)
	rc=0
	(
		source "$ROOT/test/incus/deploy-lib.sh"
		CLUSTER_LAN_HOST="loss:lan-host" IPERF_TARGET4="172.16.80.200"
		DEPLOY_REASSERT_PRIME_LIVENESS=1
		incus() {
			case "$*" in
			*"-- true"*) return 0 ;;
			*"-- ping "*) return 1 ;;
			esac
			return 0
		}
		deploy_reassert_prime_liveness
	) || rc=$?
	if [[ "$rc" -eq 0 ]]; then
		ok "#20589 launched ping with 0 replies (rc=1) retains primed regime (returns 0)"
	else
		bad "#20589 launched ping rc=1 should return 0, got rc=$rc"
	fi

	# (5c) Reachable LAN host, ping exited rc=2 (unreachable/usage error) -> prime returns 1 (fallback)
	rc=0
	(
		source "$ROOT/test/incus/deploy-lib.sh"
		CLUSTER_LAN_HOST="loss:lan-host" IPERF_TARGET4="172.16.80.200"
		DEPLOY_REASSERT_PRIME_LIVENESS=1
		incus() {
			case "$*" in
			*"-- true"*) return 0 ;;
			*"-- ping "*) return 2 ;;
			esac
			return 0
		}
		deploy_reassert_prime_liveness
	) || rc=$?
	if [[ "$rc" -eq 1 ]]; then
		ok "#20589 ping error rc=2 returns 1 (fallback regime)"
	else
		bad "#20589 ping error rc=2 should return 1, got rc=$rc"
	fi
}
run_20589_tests

# ── #20590: post-deploy reassert verifies BOTH nodes' views and rejects dual-primary split ──

run_20590_case() {
	local name="$1" fw0_status="$2" fw1_status="$3"
	local out rc=0
	out=$(
		exec 2>&1
		source "$ROOT/test/incus/deploy-lib.sh"
		info() { echo "INFO: $*"; }
		die()  { echo "DIE: $*" >&2; exit 1; }
		sleep() { :; }
		DEPLOY_REASSERT_PRIME_LIVENESS=0
		DEPLOY_REASSERT_READ_TRIES=1 DEPLOY_REASSERT_READ_DELAY=0
		DEPLOY_REASSERT_TRANSFER_TRIES=1 DEPLOY_REASSERT_TRANSFER_DELAY=0
		DEPLOY_REASSERT_VERIFY_TRIES=2 DEPLOY_REASSERT_VERIFY_DELAY=0
		incus() {
			local inst="$2"
			if [[ "$*" == *"show chassis cluster status"* ]]; then
				if [[ "$inst" == "loss:fw0" ]]; then
					printf '%s\n' "$fw0_status"
				else
					printf '%s\n' "$fw1_status"
				fi
			fi
			return 0
		}
		deploy_reassert_primary_node0 "loss:fw0" "loss:fw1"
	) || rc=$?
	CASE_RC="$rc"
	CASE_OUT_STR="$out"
}

s20590_clean="Redundancy group: 0 , Failover count: 0
node0  200  primary    no  no  None
node1  100  secondary  no  no  None
Redundancy group: 1 , Failover count: 0
node0  200  primary    no  no  None
node1  100  secondary  no  no  None"

s20590_dual_visible="Redundancy group: 0 , Failover count: 0
node0  200  primary    no  no  None
node1  100  primary    no  no  None
Redundancy group: 1 , Failover count: 0
node0  200  primary    no  no  None
node1  100  secondary  no  no  None"

s20590_solo_n0="Redundancy group: 0 , Failover count: 0
node0  200  primary    no  no  None
Redundancy group: 1 , Failover count: 0
node0  200  primary    no  no  None"

s20590_solo_n1="Redundancy group: 0 , Failover count: 0
node1  100  primary    no  no  None
Redundancy group: 1 , Failover count: 0
node1  100  primary    no  no  None"

s20590_fw1_rg1_primary="Redundancy group: 0 , Failover count: 0
node0  200  primary    no  no  None
node1  100  secondary  no  no  None
Redundancy group: 1 , Failover count: 0
node0  200  primary    no  no  None
node1  100  primary    no  no  None"

s20590_hold_n1="Redundancy group: 0 , Failover count: 0
node0  200  primary         no  no  None
node1  100  secondary-hold  no  no  None
Redundancy group: 1 , Failover count: 0
node0  200  primary         no  no  None
node1  100  secondary       no  no  None"

# (6a) Healthy unique-owner cluster on both views -> PASS
run_20590_case "clean" "$s20590_clean" "$s20590_clean"
if [[ "$CASE_RC" -eq 0 ]] && grep -Fq 'verified on both nodes' <<<"$CASE_OUT_STR"; then
	ok "#20590 healthy two-view node0-primary/node1-secondary passes reassert"
else
	bad "#20590 healthy two-view failed (rc=$CASE_RC): $CASE_OUT_STR"
fi

# (6b) node1 secondary-hold on peer view is non-owning -> PASS
run_20590_case "hold" "$s20590_hold_n1" "$s20590_hold_n1"
if [[ "$CASE_RC" -eq 0 ]]; then
	ok "#20590 node1 secondary-hold on both views passes reassert"
else
	bad "#20590 node1 secondary-hold failed (rc=$CASE_RC): $CASE_OUT_STR"
fi

# (6c) Dual-primary visible in fw0's own view -> FAIL
run_20590_case "dual-visible" "$s20590_dual_visible" "$s20590_dual_visible"
if [[ "$CASE_RC" -ne 0 ]] && ! grep -Fq 'Re-asserted node0 primary' <<<"$CASE_OUT_STR"; then
	ok "#20590 dual-primary with visible peer row fails reassert"
else
	bad "#20590 dual-primary visible passed (rc=$CASE_RC): $CASE_OUT_STR"
fi

# (6d) Control-link split where each node sees only itself as primary -> FAIL
run_20590_case "split-solo" "$s20590_solo_n0" "$s20590_solo_n1"
if [[ "$CASE_RC" -ne 0 ]] && ! grep -Fq 'Re-asserted node0 primary' <<<"$CASE_OUT_STR"; then
	ok "#20590 control-link split (solo primary on each node) fails reassert"
else
	bad "#20590 control-link split passed (rc=$CASE_RC): $CASE_OUT_STR"
fi

# (6e) fw0 sees clean node0-primary/node1-secondary, but fw1 claims RG1 primary -> FAIL
run_20590_case "fw1-disagrees" "$s20590_clean" "$s20590_fw1_rg1_primary"
if [[ "$CASE_RC" -ne 0 ]] && ! grep -Fq 'Re-asserted node0 primary' <<<"$CASE_OUT_STR"; then
	ok "#20590 fw1 claiming primary on RG1 while fw0 sees clean fails reassert"
else
	bad "#20590 fw1 disagreement passed (rc=$CASE_RC): $CASE_OUT_STR"
fi

# (6f) fw1 unreachable (empty peer status) while fw0 sees clean -> FAIL
run_20590_case "fw1-unreachable" "$s20590_clean" ""
if [[ "$CASE_RC" -ne 0 ]] && ! grep -Fq 'Re-asserted node0 primary' <<<"$CASE_OUT_STR"; then
	ok "#20590 unreachable fw1 fails two-view reassert"
else
	bad "#20590 unreachable fw1 passed (rc=$CASE_RC): $CASE_OUT_STR"
fi

echo "----------------------------------------"
echo "cluster-deploy-ha selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
