#!/usr/bin/env bash
# Hermetic self-test for standalone test/incus/setup.sh deploy (#20592).
# Exercises the REAL setup.sh and deploy-lib.sh against fake incus/make/cargo/sleep
# binaries in a temporary repo layout; no Incus, cluster, or network access.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE"
WORK=$(mktemp -d "${TMP_BASE}/xpf-setup-deploy-selftest.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*" >&2; FAIL=$((FAIL + 1)); }

run_setup_deploy_case() {
	local name="$1" has_cargo="$2" pre_helper="$3" running_helper_mode="$4"
	local extra_env_1="${5:-}" extra_env_2="${6:-}"
	local case_dir="$WORK/$name"
	local repo="$case_dir/repo"
	local bin="$case_dir/bin"
	local fake_home="$case_dir/home"
	local vmfs="$case_dir/vmfs"
	mkdir -p "$repo/test/incus" "$repo/scripts/image" "$bin" "$fake_home" "$vmfs/usr/local/sbin"

	cp "$ROOT/test/incus/setup.sh" "$repo/test/incus/setup.sh"
	cp "$ROOT/test/incus/deploy-lib.sh" "$repo/test/incus/deploy-lib.sh"
	cp "$ROOT/test/incus/vm-target-guard.sh" "$repo/test/incus/vm-target-guard.sh"
	cp "$ROOT/test/incus/xpfd.service" "$repo/test/incus/xpfd.service"
	ln -s "$ROOT/test/incus/xpf-testguard-boot-proof.service" "$repo/test/incus/xpf-testguard-boot-proof.service"
	ln -s "$ROOT/test/support" "$repo/test/support"
	ln -s "$ROOT/scripts/mark-test-vm.sh" "$repo/scripts/mark-test-vm.sh"
	: >"$repo/scripts/image/xpf-boot-fence"
	: >"$repo/scripts/image/xpf-transit-closed.service"
	: >"$repo/scripts/image/xpf-input-closed.service"

	if [[ "$pre_helper" == "1" ]]; then
		printf 'stale-helper-bytes\n' >"$repo/xpf-userspace-dp"
	fi

	# Fake make: writes xpfd/cli on build build-ctl, and fresh xpf-userspace-dp on build-userspace-dp
	cat >"$bin/make" <<'MOCK_MAKE'
#!/usr/bin/env bash
set -euo pipefail
dir="."
while [[ $# -gt 0 ]]; do
	case "$1" in
	-C) dir="$2"; shift 2 ;;
	build) printf 'xpfd-v1\n' >"$dir/xpfd"; shift ;;
	build-ctl) printf 'cli-v1\n' >"$dir/cli"; shift ;;
	build-userspace-dp) printf 'fresh-helper-bytes\n' >"$dir/xpf-userspace-dp"; shift ;;
	*) shift ;;
	esac
done
MOCK_MAKE
	chmod +x "$bin/make"

	if [[ "$has_cargo" == "1" ]]; then
		printf '#!/usr/bin/env bash\nexit 0\n' >"$bin/cargo"
		chmod +x "$bin/cargo"
	fi

	printf '#!/usr/bin/env bash\nexit 0\n' >"$bin/sleep"
	chmod +x "$bin/sleep"

	# Fake incus covering setup.sh cmd_deploy + deploy-lib.sh verification calls
	cat >"$bin/incus" <<'MOCK_INCUS'
#!/usr/bin/env bash
set -euo pipefail
VMFS="${FAKE_VMFS:?}"
HELPER_MODE="${FAKE_HELPER_MODE:?}"

sub="${1:-}"
shift || true
case "$sub" in
list)
	if [[ "$*" == *"--format json"* ]]; then
		printf '[{"name":"xpf-fw","type":"virtual-machine","status":"Running","devices":{}}]\n'
	else
		printf 'xpf-fw\n'
	fi
	exit 0
	;;
info)
	printf 'Name: xpf-fw\nType: virtual-machine\nStatus: RUNNING\n'
	exit 0
	;;
file)
	if [[ "${1:-}" == "push" ]]; then
		src="$2"
		dst="$3"
		rel="${dst#xpf-fw}"
		mkdir -p "$(dirname "${VMFS}${rel}")"
		cp "$src" "${VMFS}${rel}"
		exit 0
	fi
	exit 0
	;;
exec)
	shift # instance name
	[[ "${1:-}" == "--" ]] && shift
	cmd="$*"
	case "$cmd" in
	*"/proc/sys/kernel/random/boot_id"*)
		printf '11111111-2222-3333-4444-555555555555\n'
		exit 0
		;;
	*"systemctl show -p ExecStart --value xpfd"*)
		printf '/usr/local/sbin/xpfd\n'
		exit 0
		;;
	*"systemctl show -p MainPID --value xpfd"*)
		sha256sum "${VMFS}/usr/local/sbin/xpfd"
		exit 0
		;;
	*"pidof xpf-userspace-dp"*)
		case "$HELPER_MODE" in
		match)
			sha256sum "${VMFS}/usr/local/sbin/xpf-userspace-dp"
			exit 0
			;;
		stale)
			printf 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  /proc/999/exe\n'
			exit 0
			;;
		missing)
			exit 1
			;;
		esac
		;;
	"sha256sum "*)
		target="${cmd#sha256sum }"
		target="${target%% *}"
		sha256sum "${VMFS}${target}"
		exit 0
		;;
	"stat -L -c %u "*)
		printf '0\n'
		exit 0
		;;
	*"dataplane-preflight"*|*"--dataplane-preflight"*|*"verify-dataplane"*)
		exit 0
		;;
	*"test -f /etc/systemd/system/xpfd.service.d/10-xpf-version.conf"*)
		exit 1
		;;
	*"test -L /usr/local/sbin/"*)
		exit 1
		;;
	*)
		exit 0
		;;
	esac
	;;
*)
	exit 0
	;;
esac
MOCK_INCUS
	chmod +x "$bin/incus"

	# Build a restricted PATH that excludes host cargo when has_cargo=0
	local run_path="$bin:/usr/bin:/bin"
	if [[ "$has_cargo" == "0" ]]; then
		# Shadow cargo if installed in /usr/bin by checking only $bin first; if /usr/bin/cargo exists,
		# hide it behind a symlink-free path dir with coreutils only.
		if command -v cargo >/dev/null 2>&1; then
			local clean_bin="$case_dir/clean-bin"
			mkdir -p "$clean_bin"
			for tool in bash sh awk sed grep head tail tr cut sort wc cat cp mv rm mkdir dirname basename chmod mktemp sha256sum stat find readlink printf env python3; do
				local tp
				tp="$(command -v "$tool" 2>/dev/null || true)"
				[[ -n "$tp" ]] && ln -sf "$tp" "$clean_bin/$tool"
			done
			run_path="$bin:$clean_bin"
		fi
	fi

	local -a env_args=(
		"HOME=$fake_home"
		"PATH=$run_path"
		"FAKE_VMFS=$vmfs"
		"FAKE_HELPER_MODE=$running_helper_mode"
		"XPF_INSTANCE=xpf-fw"
		"XPF_DEPLOY_SKIP_PREFLIGHT=1"
	)
	[[ -n "$extra_env_1" ]] && env_args+=("$extra_env_1")
	[[ -n "$extra_env_2" ]] && env_args+=("$extra_env_2")

	LAST_OUT="$case_dir/out.txt"
	LAST_RC=0
	env -i "${env_args[@]}" bash "$repo/test/incus/setup.sh" deploy >"$LAST_OUT" 2>&1 || LAST_RC=$?
}

# 1. Matching live helper -> PASS and verified completion message
run_setup_deploy_case "healthy-helper" 1 0 match
if [[ "$LAST_RC" -eq 0 ]] &&
	grep -Fq 'Verified running xpf-userspace-dp on xpf-fw matches the pushed build' "$LAST_OUT" &&
	grep -Fq 'Deploy complete. Service and xpf-userspace-dp helper started and verified' "$LAST_OUT"; then
	ok "healthy deploy verifies running xpf-userspace-dp and prints verified completion"
else
	bad "healthy deploy failed (rc=$LAST_RC): $(cat "$LAST_OUT")"
fi

# 2. Helper process not running after start -> FAIL, never prints 'Deploy complete'
run_setup_deploy_case "missing-running-helper" 1 0 missing
if [[ "$LAST_RC" -ne 0 ]] &&
	grep -Fq 'xpf-userspace-dp is not running on xpf-fw after deploy' "$LAST_OUT" &&
	! grep -Fq 'Deploy complete' "$LAST_OUT"; then
	ok "missing running helper fails deploy and never prints Deploy complete"
else
	bad "missing running helper unexpected (rc=$LAST_RC): $(cat "$LAST_OUT")"
fi

# 3. Running helper SHA mismatch (stale helper) -> FAIL, never prints 'Deploy complete'
run_setup_deploy_case "stale-running-helper" 1 0 stale
if [[ "$LAST_RC" -ne 0 ]] &&
	grep -Fq 'running xpf-userspace-dp on xpf-fw' "$LAST_OUT" &&
	grep -Fq 'STALE helper code' "$LAST_OUT" &&
	! grep -Fq 'Deploy complete' "$LAST_OUT"; then
	ok "stale running helper SHA mismatch fails deploy and never prints Deploy complete"
else
	bad "stale running helper unexpected (rc=$LAST_RC): $(cat "$LAST_OUT")"
fi

# 4. Missing cargo and missing local helper -> FAIL closed before stopping xpfd
run_setup_deploy_case "no-cargo-no-helper" 0 0 missing
if [[ "$LAST_RC" -ne 0 ]] &&
	grep -Fq 'xpf-userspace-dp not found locally' "$LAST_OUT" &&
	! grep -Fq 'Deploy complete' "$LAST_OUT"; then
	ok "absent cargo and helper fails closed by default"
else
	bad "absent cargo and helper unexpected (rc=$LAST_RC): $(cat "$LAST_OUT")"
fi

# 5. Missing cargo with pre-existing local helper -> refuses stale reuse by default
run_setup_deploy_case "no-cargo-stale-local" 0 1 match
if [[ "$LAST_RC" -ne 0 ]] &&
	grep -Fq 'may be stale' "$LAST_OUT" &&
	! grep -Fq 'Deploy complete' "$LAST_OUT"; then
	ok "absent cargo with pre-existing local helper refuses silent stale reuse"
else
	bad "absent cargo stale local helper unexpected (rc=$LAST_RC): $(cat "$LAST_OUT")"
fi

# 6. Explicit XPF_DEPLOY_REUSE_HELPER=1 with matching running helper -> succeeds with attestation
run_setup_deploy_case "reuse-helper-explicit" 0 1 match "XPF_DEPLOY_REUSE_HELPER=1"
if [[ "$LAST_RC" -eq 0 ]] &&
	grep -Fq 'Verified running xpf-userspace-dp on xpf-fw matches the pushed build' "$LAST_OUT"; then
	ok "explicit XPF_DEPLOY_REUSE_HELPER=1 attests live helper and passes"
else
	bad "explicit XPF_DEPLOY_REUSE_HELPER=1 unexpected (rc=$LAST_RC): $(cat "$LAST_OUT")"
fi

# 7. Explicit XPF_DEPLOY_ALLOW_NO_HELPER=1 -> explicit qualified warning, never unqualified 'Deploy complete. Service'
run_setup_deploy_case "allow-no-helper-explicit" 0 0 missing "XPF_DEPLOY_ALLOW_NO_HELPER=1"
if [[ "$LAST_RC" -eq 0 ]] &&
	grep -Fq 'Deploy complete WITHOUT xpf-userspace-dp helper' "$LAST_OUT" &&
	! grep -Fq 'Deploy complete. Service' "$LAST_OUT"; then
	ok "explicit XPF_DEPLOY_ALLOW_NO_HELPER=1 prints explicit qualified warning"
else
	bad "explicit XPF_DEPLOY_ALLOW_NO_HELPER=1 unexpected (rc=$LAST_RC): $(cat "$LAST_OUT")"
fi

echo "----------------------------------------"
echo "setup-deploy selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
