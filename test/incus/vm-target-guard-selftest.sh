#!/usr/bin/env bash
# Hermetic coverage for the Incus type check in vm-target-guard.sh (#18987).
# Uses a fake Incus client; valid VM cases also stub the guard's mutation tail.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/vm-target-guard.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"

cat >"$WORK/bin/incus" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
separator=
for arg in "$@"; do
	printf '%s%q' "$separator" "$arg" >>"${INCUS_CALLS:?}"
	separator=' '
done
printf '\n' >>"$INCUS_CALLS"
case "${1:-}" in
	list)
		case "${INCUS_CASE:?}" in
			vm|vm-guest)
				printf '%s\n' '[{"name":"other","type":"container"},{"name":"target","type":"virtual-machine"}]'
				;;
			container)
				printf '%s\n' '[{"name":"target","type":"container"}]'
				;;
			missing)
				printf '%s\n' '[{"name":"other","type":"virtual-machine"}]'
				;;
			empty)
				printf '%s\n' '[]'
				;;
			blank-output)
				;;
			garbage)
				printf '%s\n' '{not json'
				;;
			non-array)
				printf '%s\n' '{"name":"target","type":"virtual-machine"}'
				;;
			duplicate)
				printf '%s\n' '[{"name":"target","type":"virtual-machine"},{"name":"target","type":"container"}]'
				;;
			list-error)
				exit 42
				;;
			*)
				echo "unexpected fixture: ${INCUS_CASE}" >&2
				exit 43
				;;
		esac
		;;
	exec)
		if [[ "${INCUS_CASE:-}" == vm-guest ]]; then
			shift 2
			[[ "${1:-}" == "--" ]] && shift
			g="${GUEST_ROOT:?}"
			if [[ "${GUEST_EXEC_FAIL:-0}" == 1 ]]; then
				exit 1
			fi
			if [[ "$1" == cat && "${2:-}" == /proc/sys/kernel/random/boot_id ]]; then
				printf '%s\n' "${GUEST_BOOT_ID:-01234567-89ab-cdef-0123-456789abcdef}"
				exit 0
			fi
			if [[ "$1" == mkdir && "${2:-}" == -p ]]; then
				shift 2
				for d in "$@"; do
					mkdir -p "${g}${d}"
				done
				exit 0
			fi
			if [[ "$1" == rm && "${2:-}" == -f ]]; then
				shift 2
				for p in "$@"; do
					rm -f "${g}${p}"
				done
				exit 0
			fi
			if [[ "$1" == /usr/local/sbin/xpf-testguard-mark-vm.sh ]]; then
				[[ -x "${g}/usr/local/sbin/xpf-testguard-mark-vm.sh" ]] || exit 1
				[[ "${GUEST_VIRT:-kvm}" != none && -n "${GUEST_VIRT:-kvm}" ]] || exit 1
				mkdir -p "${g}/run"
				rm -f "${g}/run/xpf-testguard-vm-boot-id"
				printf '%s\n' "${GUEST_BOOT_ID:-01234567-89ab-cdef-0123-456789abcdef}" >"${g}/run/xpf-testguard-vm-boot-id"
				chmod 0444 "${g}/run/xpf-testguard-vm-boot-id"
				printf '0 444\n' >"${g}/run/.marker-owner-mode"
				exit 0
			fi
			if [[ "$1" == sh && "${2:-}" == -c ]]; then
				script=$3
				shift 3
				rewritten=${script//\/usr\/local\//${g}\/usr\/local\/}
				rewritten=${rewritten//\/etc\/systemd\//${g}\/etc\/systemd\/}
				rewritten=${rewritten//\/run\/xpf-testguard-vm-boot-id/${g}\/run\/xpf-testguard-vm-boot-id}
				PATH="${GUEST_BIN:?}:$PATH" GUEST_ROOT="$g" exec sh -c "$rewritten" "$@"
			fi
			if [[ "$1" == systemctl ]]; then
				PATH="${GUEST_BIN:?}:$PATH" GUEST_ROOT="$g" exec "$@"
			fi
			echo "unexpected vm-guest exec: $*" >&2
			exit 45
		fi
		if [[ "${4:-}" == cat && "${5:-}" == /proc/sys/kernel/random/boot_id ]]; then
			printf '%s\n' '01234567-89ab-cdef-0123-456789abcdef'
		fi
		;;
	file)
		if [[ "${INCUS_CASE:-}" == vm-guest ]]; then
			# file push <src> <ref>/<path> [--mode <mode>]
			[[ "${2:-}" == push ]] || exit 46
			src=$3
			dest=$4
			mode=""
			if [[ "${5:-}" == --mode ]]; then
				mode=$6
			fi
			rel="/${dest#*/}"
			target="${GUEST_ROOT:?}${rel}"
			mkdir -p "$(dirname "$target")"
			# Mirror real `incus file push`: follow an existing symlink rather
			# than unlinking it, so missing unlink in vm-target-guard.sh leaves
			# the symlink intact and fails the selftest.
			cat "$src" >"$target"
			[[ -n "$mode" ]] && chmod "$mode" "$target"
		fi
		;;
	*)
		echo "unexpected Incus command: $*" >&2
		exit 44
		;;
esac
STUB
chmod +x "$WORK/bin/incus"
PATH="$WORK/bin:$PATH"
export PATH

PASS=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { PASS=$((PASS + 1)); echo "PASS: $*"; }

run_accept() {
	local scenario=$1 ref=$2 list_args=$3 calls="$WORK/calls" output rc first_call
	: >"$calls"
	set +e
	output=$(INCUS_CASE="$scenario" INCUS_CALLS="$calls" xpf_assert_vm_target "$ref" 2>&1)
	rc=$?
	set -e
	[[ $rc -eq 0 ]] || fail "expected accept for $ref (rc=$rc): $output"
	IFS= read -r first_call <"$calls"
	[[ "$first_call" == "list $list_args --format json" ]] \
		|| fail "wrong list arguments for $ref: $first_call"
	grep -q '^exec ' "$calls" || fail "accepted VM $ref did not reach stubbed exec tail"
	grep -q '^file push ' "$calls" || fail "accepted VM $ref did not reach stubbed file-push tail"
	ok "accepts $ref and selects the matching VM entry"
}

run_refuse() {
	local scenario=$1 ref=$2 expected=$3 calls="$WORK/calls" output rc
	: >"$calls"
	set +e
	output=$(INCUS_CASE="$scenario" INCUS_CALLS="$calls" xpf_assert_vm_target "$ref" 2>&1)
	rc=$?
	set -e
	[[ $rc -ne 0 ]] || fail "expected refusal for $ref ($scenario)"
	[[ "$output" == *"$expected"* ]] || fail "wrong refusal for $ref ($scenario): $output"
	[[ "$(wc -l <"$calls")" -eq 1 ]] || fail "refused $ref after a non-list Incus call: $(cat "$calls")"
	[[ "$(cat "$calls")" == list\ * ]] || fail "refusal for $ref did not stop at list: $(cat "$calls")"
	ok "refuses $ref for $scenario before exec/file mutations"
}

run_accept vm loss:target 'loss: target'
run_accept vm target target
run_refuse container loss:target "target type is 'container', not virtual-machine"
run_refuse missing loss:target "target type is '', not virtual-machine"
run_refuse empty loss:target "target type is '', not virtual-machine"
run_refuse blank-output loss:target "cannot decode Incus instance type for loss:target"
run_refuse garbage loss:target "cannot decode Incus instance type for loss:target"
run_refuse non-array loss:target "cannot decode Incus instance type for loss:target"
run_refuse duplicate loss:target "target type is '', not virtual-machine"
run_refuse list-error loss:target "cannot inspect target loss:target"

# ── #19114: idempotent guard skips daemon-reload when already provisioned ──
GUEST_BIN="$WORK/guest-bin"
mkdir -p "$GUEST_BIN"
REAL_STAT=$(command -v stat)

cat >"$GUEST_BIN/systemd-detect-virt" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "${GUEST_VIRT:-kvm}"
STUB

cat >"$GUEST_BIN/stat" <<STUB
#!/usr/bin/env bash
if [[ "\${1:-}" == "-c" && "\${2:-}" == "%u %a" && "\${3:-}" == "\${GUEST_ROOT:?}/run/xpf-testguard-vm-boot-id" ]]; then
	if [[ -f "\${GUEST_ROOT}/run/.marker-owner-mode" ]]; then
		cat "\${GUEST_ROOT}/run/.marker-owner-mode"
		exit 0
	fi
fi
exec "$REAL_STAT" "\$@"
STUB

cat >"$GUEST_BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
g="${GUEST_ROOT:?}"
mkdir -p "$g/systemd"
printf '%s\n' "$*" >>"$g/systemd/systemctl.log"
case "${1:-}" in
	show)
		load=$(cat "$g/systemd/load" 2>/dev/null || echo not-found)
		enabled=$(cat "$g/systemd/enabled" 2>/dev/null || echo "")
		need=$(cat "$g/systemd/need-reload" 2>/dev/null || echo no)
		printf 'LoadState=%s\nUnitFileState=%s\nNeedDaemonReload=%s\n' "$load" "$enabled" "$need"
		;;
	daemon-reload)
		if [[ -f "$g/etc/systemd/system/xpf-testguard-boot-proof.service" ]]; then
			echo loaded >"$g/systemd/load"
		else
			echo not-found >"$g/systemd/load"
		fi
		echo no >"$g/systemd/need-reload"
		;;
	enable)
		[[ -f "$g/etc/systemd/system/xpf-testguard-boot-proof.service" ]] || exit 1
		echo enabled >"$g/systemd/enabled"
		;;
	stop|disable)
		if [[ "${GUEST_ABSENT_TIMERS:-0}" == 1 ]]; then
			exit 5
		fi
		;;
	mask)
		if [[ "${GUEST_MASK_FAIL:-0}" == 1 ]]; then
			echo "host-tool-shim: refusing systemctl" >&2
			exit 125
		fi
		shift
		for unit in "$@"; do
			echo masked >"$g/systemd/masked-${unit}"
		done
		;;
	*)
		exit 1
		;;
esac
STUB
chmod +x "$GUEST_BIN/systemd-detect-virt" "$GUEST_BIN/stat" "$GUEST_BIN/systemctl"

GUEST_ROOT="$WORK/guest"
mkdir -p "$GUEST_ROOT"
CALLS="$WORK/guest-calls"

run_guest_guard() {
	: >"$CALLS"
	mkdir -p "$GUEST_ROOT/systemd"
	: >"$GUEST_ROOT/systemd/systemctl.log"
	INCUS_CASE=vm-guest INCUS_CALLS="$CALLS" GUEST_ROOT="$GUEST_ROOT" GUEST_BIN="$GUEST_BIN" \
		xpf_assert_vm_target loss:target
}

# 1. Fresh VM: pushes all 7 files, marks VM, runs daemon-reload and enable.
run_guest_guard || fail "#19114 fresh VM guard failed"
[[ "$(grep -c '^file push ' "$CALLS")" -eq 7 ]] || fail "#19114 fresh VM expected 7 pushes, got: $(cat "$CALLS")"
grep -q 'systemctl daemon-reload' "$CALLS" || fail "#19114 fresh VM must run daemon-reload"
grep -q 'systemctl enable xpf-testguard-boot-proof.service' "$CALLS" || fail "#19114 fresh VM must enable unit"
ok "#19114 fresh VM installs all 7 files and runs daemon-reload + enable"

# 2. Already-provisioned VM: zero pushes, zero daemon-reload, zero enable.
run_guest_guard || fail "#19114 already-provisioned VM guard failed"
grep -q '^file push ' "$CALLS" && fail "#19114 already-provisioned VM should not push files: $(cat "$CALLS")"
grep -q 'daemon-reload' "$CALLS" && fail "#19114 already-provisioned VM must NOT run daemon-reload: $(cat "$CALLS")"
grep -q 'systemctl enable' "$CALLS" && fail "#19114 already-provisioned VM must NOT run systemctl enable: $(cat "$CALLS")"
grep -q 'daemon-reload' "$GUEST_ROOT/systemd/systemctl.log" && fail "#19114 already-provisioned VM invoked daemon-reload"
ok "#19114 already-provisioned VM skips file pushes, daemon-reload, and enable"

# 3. Modified boot-proof unit file: pushes unit and runs daemon-reload + enable.
printf '\n# drifted\n' >>"$GUEST_ROOT/etc/systemd/system/xpf-testguard-boot-proof.service"
run_guest_guard || fail "#19114 modified unit guard failed"
[[ "$(grep -c '^file push ' "$CALLS")" -eq 1 ]] || fail "#19114 modified unit expected 1 push, got: $(cat "$CALLS")"
grep -q 'xpf-testguard-boot-proof.service' "$CALLS" || fail "#19114 modified unit did not push service file"
grep -q 'systemctl daemon-reload' "$CALLS" || fail "#19114 modified unit must run daemon-reload"
grep -q 'systemctl enable xpf-testguard-boot-proof.service' "$CALLS" || fail "#19114 modified unit must run enable"
ok "#19114 modified boot-proof unit file pushes only the unit and runs daemon-reload + enable"

# 4. Symlinked unit file: treated as invalid, unlinked before push, replaced, reloaded.
: >"$WORK/symlink-victim"
ln -sf "$WORK/symlink-victim" "$GUEST_ROOT/etc/systemd/system/xpf-testguard-boot-proof.service"
run_guest_guard || fail "#19114 symlinked unit guard failed"
[[ ! -L "$GUEST_ROOT/etc/systemd/system/xpf-testguard-boot-proof.service" ]] || fail "#19114 symlinked unit was not replaced"
[[ ! -s "$WORK/symlink-victim" ]] || fail "#19114 symlinked unit push wrote through symlink instead of unlinking first"
grep -q 'rm -f /etc/systemd/system/xpf-testguard-boot-proof.service' "$CALLS" || fail "#19114 symlinked unit did not unlink before push"
grep -q 'systemctl daemon-reload' "$CALLS" || fail "#19114 symlinked unit must run daemon-reload"
ok "#19114 symlinked unit file is unlinked before push, replaced, and triggers daemon-reload"

# 5. Unchanged unit file, but systemd reports NeedDaemonReload=yes: must run daemon-reload.
echo yes >"$GUEST_ROOT/systemd/need-reload"
run_guest_guard || fail "#19114 NeedDaemonReload=yes guard failed"
grep -q '^file push ' "$CALLS" && fail "#19114 NeedDaemonReload=yes should not push unchanged files"
grep -q 'systemctl daemon-reload' "$CALLS" || fail "#19114 NeedDaemonReload=yes must run daemon-reload"
grep -q 'systemctl enable' "$CALLS" && fail "#19114 NeedDaemonReload=yes should not re-enable already enabled unit"
ok "#19114 NeedDaemonReload=yes triggers daemon-reload without re-pushing unchanged files"

# 6. Unchanged unit file, loaded, NeedDaemonReload=no, but UnitFileState=disabled: enables without daemon-reload.
echo disabled >"$GUEST_ROOT/systemd/enabled"
run_guest_guard || fail "#19114 disabled unit guard failed"
grep -q 'daemon-reload' "$CALLS" && fail "#19114 disabled loaded unit should not run daemon-reload"
grep -q 'systemctl enable xpf-testguard-boot-proof.service' "$CALLS" || fail "#19114 disabled unit must run enable"
ok "#19114 disabled loaded unit runs enable without gratuitous daemon-reload"

# 7. Missing/stale boot-ID marker while unit file & state are intact: refreshes marker without daemon-reload.
rm -f "$GUEST_ROOT/run/xpf-testguard-vm-boot-id"
run_guest_guard || fail "#19114 missing marker guard failed"
grep -q '^file push ' "$CALLS" && fail "#19114 missing marker should not push unchanged files"
grep -q '/usr/local/sbin/xpf-testguard-mark-vm.sh' "$CALLS" || fail "#19114 missing marker must run mark-test-vm.sh"
grep -q 'daemon-reload' "$CALLS" && fail "#19114 missing marker with loaded/enabled unit must NOT run daemon-reload"
grep -q 'systemctl enable' "$CALLS" && fail "#19114 missing marker with loaded/enabled unit must NOT run enable"
ok "#19114 missing boot-ID marker refreshes proof without daemon-reload or enable"

# 8. Modified shim only: pushes only that shim, skips daemon-reload and enable.
printf '\n# drifted\n' >>"$GUEST_ROOT/usr/local/bin/dpkg"
run_guest_guard || fail "#19114 modified shim guard failed"
[[ "$(grep -c '^file push ' "$CALLS")" -eq 1 ]] || fail "#19114 modified shim expected 1 push, got: $(cat "$CALLS")"
grep -q '/usr/local/bin/dpkg' "$CALLS" || fail "#19114 modified shim did not push dpkg"
grep -q 'daemon-reload' "$CALLS" && fail "#19114 modified shim must NOT run daemon-reload"
grep -q 'systemctl enable' "$CALLS" && fail "#19114 modified shim must NOT run enable"
ok "#19114 modified shim pushes only that shim and skips daemon-reload + enable"

# 8b. Drifted systemctl shim: does not trust probe-time systemctl show; repairs shim first, then queries verified shim.
printf '\n# drifted\n' >>"$GUEST_ROOT/usr/local/bin/systemctl"
run_guest_guard || fail "#19114 drifted systemctl shim guard failed"
[[ "$(grep -c '^file push ' "$CALLS")" -eq 1 ]] || fail "#19114 drifted systemctl shim expected 1 push, got: $(cat "$CALLS")"
grep -q '/usr/local/bin/systemctl' "$CALLS" || fail "#19114 drifted systemctl shim did not push systemctl"
grep -q 'exec loss:target -- systemctl show ' "$CALLS" || fail "#19114 drifted systemctl shim did not re-query systemctl show after repairing shim"
grep -q 'daemon-reload' "$CALLS" && fail "#19114 drifted systemctl shim with loaded/enabled unit must NOT run daemon-reload"
ok "#19114 drifted systemctl shim repairs shim first and re-queries systemctl show via verified shim"

# 9. xpf_mask_apt_daily_timers stops both, disables both with --no-reload, and masks both in one call (tolerating absent units) and fails closed on mask or exec errors.
: >"$GUEST_ROOT/systemd/systemctl.log"
INCUS_CASE=vm-guest INCUS_CALLS="$CALLS" GUEST_ROOT="$GUEST_ROOT" GUEST_BIN="$GUEST_BIN" \
	xpf_mask_apt_daily_timers loss:target || fail "#19114 mask apt timers failed"
expected_mask_log=$'stop apt-daily.timer apt-daily-upgrade.timer\ndisable --no-reload apt-daily.timer apt-daily-upgrade.timer\nmask apt-daily.timer apt-daily-upgrade.timer'
actual_mask_log=$(cat "$GUEST_ROOT/systemd/systemctl.log")
[[ "$actual_mask_log" == "$expected_mask_log" ]] \
	|| fail "#19114 unexpected systemctl ordering in xpf_mask_apt_daily_timers: got [$actual_mask_log]"
[[ -f "$GUEST_ROOT/systemd/masked-apt-daily.timer" && -f "$GUEST_ROOT/systemd/masked-apt-daily-upgrade.timer" ]] \
	|| fail "#19114 mask apt timers did not mask both timers"
INCUS_CASE=vm-guest INCUS_CALLS="$CALLS" GUEST_ROOT="$GUEST_ROOT" GUEST_BIN="$GUEST_BIN" GUEST_ABSENT_TIMERS=1 \
	xpf_mask_apt_daily_timers loss:target || fail "#19114 mask apt timers failed when units absent"
if INCUS_CASE=vm-guest INCUS_CALLS="$CALLS" GUEST_ROOT="$GUEST_ROOT" GUEST_BIN="$GUEST_BIN" GUEST_MASK_FAIL=1 \
	xpf_mask_apt_daily_timers loss:target 2>/dev/null; then
	fail "#19114 mask apt timers should fail closed on systemctl mask error"
fi
if INCUS_CASE=vm-guest INCUS_CALLS="$CALLS" GUEST_ROOT="$GUEST_ROOT" GUEST_BIN="$GUEST_BIN" GUEST_EXEC_FAIL=1 \
	xpf_mask_apt_daily_timers loss:target 2>/dev/null; then
	fail "#19114 mask apt timers should fail closed on incus exec error"
fi
ok "#19114 xpf_mask_apt_daily_timers runs stop-both -> disable-both --no-reload -> mask-both and fails closed on mask/exec errors"

# 10. Provisioning wiring: cluster-setup.sh and setup.sh both mask apt-daily timers during VM provisioning.
prov_cluster=$(sed -n '/^provision_vm() {/,/^}/p' "$SCRIPT_DIR/cluster-setup.sh")
grep -q 'xpf_mask_apt_daily_timers' <<<"$prov_cluster" \
	|| fail "#19114 cluster-setup.sh provision_vm must call xpf_mask_apt_daily_timers"
prov_setup=$(sed -n '/^provision_instance() {/,/^}/p' "$SCRIPT_DIR/setup.sh")
grep -q 'xpf_mask_apt_daily_timers' <<<"$prov_setup" \
	|| fail "#19114 setup.sh provision_instance must call xpf_mask_apt_daily_timers"
ok "#19114 cluster-setup.sh and setup.sh wire xpf_mask_apt_daily_timers in VM provisioning"

echo "ALL ${PASS} CASES PASS"
