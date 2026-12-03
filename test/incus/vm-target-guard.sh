#!/usr/bin/env bash
# Sourced by Incus harnesses before any apt/systemctl operation on a target.
# Verifies the Incus instance is a VM, installs fail-closed command shims and
# a guest boot service that refreshes the current boot-ID proof after restarts.

_xpf_vm_guard_parse_unit_state() {
	local text=$1 line k v
	_XPF_UNIT_LOAD_STATE=""
	_XPF_UNIT_FILE_STATE=""
	_XPF_UNIT_NEED_RELOAD=""
	while IFS= read -r line; do
		line=${line%$'\r'}
		[[ "$line" == *=* ]] || continue
		k=${line%%=*}
		v=${line#*=}
		case "$k" in
		LoadState) _XPF_UNIT_LOAD_STATE=$v ;;
		UnitFileState) _XPF_UNIT_FILE_STATE=$v ;;
		NeedDaemonReload) _XPF_UNIT_NEED_RELOAD=$v ;;
		esac
	done <<<"$text"
}

xpf_assert_vm_target() {
	local ref=${1:?missing Incus instance reference}
	local list name remote type boot_id helper_dir shim_dir tool
	# Incus 7.0.1 accepts the remote and name as separate `list` arguments;
	# its JSON output is an array with lowercase type values.
	if [[ "$ref" == *:* ]]; then
		remote=${ref%%:*}
		name=${ref#*:}
		list=$(incus list "$remote:" "$name" --format json) || {
			echo "vm-target-guard: cannot inspect target $ref" >&2
			return 1
		}
	else
		name=$ref
		list=$(incus list "$name" --format json) || {
			echo "vm-target-guard: cannot inspect target $ref" >&2
			return 1
		}
	fi
	type=$(printf '%s' "$list" | python3 -c 'import json,sys
try:
    data = json.load(sys.stdin)
    if not isinstance(data, list):
        raise ValueError("expected an array")
    matches = [
        entry.get("type", "")
        for entry in data
        if isinstance(entry, dict) and entry.get("name") == sys.argv[1]
    ]
    print(matches[0] if len(matches) == 1 else "")
except Exception:
    sys.exit(1)' "$name") || {
		echo "vm-target-guard: cannot decode Incus instance type for $ref" >&2
		return 1
	}
	if [[ "$type" != virtual-machine ]]; then
		echo "vm-target-guard: refusing $ref: target type is '$type', not virtual-machine" >&2
		return 1
	fi
	boot_id=$(incus exec "$ref" -- cat /proc/sys/kernel/random/boot_id) || {
		echo "vm-target-guard: cannot read target boot ID for $ref" >&2
		return 1
	}
	if [[ ! "$boot_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
		echo "vm-target-guard: malformed target boot ID for $ref" >&2
		return 1
	fi
	helper_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
	shim_dir="$helper_dir/test/support/host-bin-shims"

	# #19114: probe existing guest guard state before mutating files or calling
	# `systemctl daemon-reload`. On Ubuntu 26.04 VMs, an unconditional
	# daemon-reload on every lock cell can immediately trigger Persistent=true
	# apt-daily/apt-daily-upgrade timers mid-deploy or mid-measured-cell.
	# Fail closed: if the probe output does not explicitly confirm byte-identical
	# files, valid boot-ID proof, and a loaded/enabled unit without pending
	# reload, fall through to the install/reload/enable path.
	local sha_apt sha_apt_get sha_systemctl sha_dpkg sha_refuse sha_helper sha_unit
	sha_apt=$(sha256sum "$shim_dir/apt" | awk '{print $1}') || return 1
	sha_apt_get=$(sha256sum "$shim_dir/apt-get" | awk '{print $1}') || return 1
	sha_systemctl=$(sha256sum "$shim_dir/systemctl" | awk '{print $1}') || return 1
	sha_dpkg=$(sha256sum "$shim_dir/dpkg" | awk '{print $1}') || return 1
	sha_refuse=$(sha256sum "$shim_dir/refuse-host-tool" | awk '{print $1}') || return 1
	sha_helper=$(sha256sum "$helper_dir/scripts/mark-test-vm.sh" | awk '{print $1}') || return 1
	sha_unit=$(sha256sum "$helper_dir/test/incus/xpf-testguard-boot-proof.service" | awk '{print $1}') || return 1

	local probe_out probe_script
	probe_script='
check_file() {
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	[ "$(stat -c %a "$1" 2>/dev/null || true)" = "$2" ] || return 1
	got=$(sha256sum "$1" 2>/dev/null | awk "{print \$1}")
	[ -n "$got" ] && [ "$got" = "$3" ]
}
virt=$(systemd-detect-virt --vm 2>/dev/null || true)
if [ -n "$virt" ] && [ "$virt" != none ]; then
	echo "VIRT_OK=1"
else
	echo "VIRT_OK=0"
fi
check_file /usr/local/bin/apt 755 "$2" && echo "SHIM_apt_OK=1" || echo "SHIM_apt_OK=0"
check_file /usr/local/bin/apt-get 755 "$3" && echo "SHIM_apt_get_OK=1" || echo "SHIM_apt_get_OK=0"
if check_file /usr/local/bin/systemctl 755 "$4"; then
	s_systemctl_ok=1
	echo "SHIM_systemctl_OK=1"
else
	s_systemctl_ok=0
	echo "SHIM_systemctl_OK=0"
fi
check_file /usr/local/bin/dpkg 755 "$5" && echo "SHIM_dpkg_OK=1" || echo "SHIM_dpkg_OK=0"
if check_file /usr/local/bin/refuse-host-tool 755 "$6"; then
	s_refuse_ok=1
	echo "SHIM_refuse_host_tool_OK=1"
else
	s_refuse_ok=0
	echo "SHIM_refuse_host_tool_OK=0"
fi
check_file /usr/local/sbin/xpf-testguard-mark-vm.sh 755 "$7" && echo "HELPER_OK=1" || echo "HELPER_OK=0"
check_file /etc/systemd/system/xpf-testguard-boot-proof.service 644 "$8" && echo "UNIT_FILE_OK=1" || echo "UNIT_FILE_OK=0"
proof=/run/xpf-testguard-vm-boot-id
marker_ok=0
if [ -f "$proof" ] && [ ! -L "$proof" ]; then
	owner_mode=$(stat -c "%u %a" "$proof" 2>/dev/null || true)
	if [ "$owner_mode" = "0 444" ]; then
		expected=$(cat "$proof" 2>/dev/null || true)
		[ "$expected" = "$1" ] && marker_ok=1
	fi
fi
if [ "$marker_ok" = 1 ]; then
	echo "MARKER_OK=1"
	if [ "$s_systemctl_ok" = 1 ] && [ "$s_refuse_ok" = 1 ] \
		&& out=$(systemctl show -p LoadState -p UnitFileState -p NeedDaemonReload xpf-testguard-boot-proof.service 2>/dev/null) \
		&& [ -n "$out" ]; then
		echo "UNIT_QUERY_OK=1"
		printf "%s\n" "$out"
	else
		echo "UNIT_QUERY_OK=0"
	fi
else
	echo "MARKER_OK=0"
	echo "UNIT_QUERY_OK=0"
fi
'
	probe_out=$(incus exec "$ref" -- sh -c "$probe_script" _ \
		"$boot_id" "$sha_apt" "$sha_apt_get" "$sha_systemctl" "$sha_dpkg" \
		"$sha_refuse" "$sha_helper" "$sha_unit") || {
		echo "vm-target-guard: cannot inspect guest guard state for $ref" >&2
		return 1
	}

	local virt_ok=0 helper_ok=0 unit_file_ok=0 marker_ok=0 unit_query_ok=0
	local shim_apt_ok=0 shim_apt_get_ok=0 shim_systemctl_ok=0 shim_dpkg_ok=0 shim_refuse_ok=0
	local line k v
	_XPF_UNIT_LOAD_STATE=""
	_XPF_UNIT_FILE_STATE=""
	_XPF_UNIT_NEED_RELOAD=""
	while IFS= read -r line; do
		line=${line%$'\r'}
		[[ "$line" == *=* ]] || continue
		k=${line%%=*}
		v=${line#*=}
		case "$k" in
		VIRT_OK) virt_ok=$v ;;
		SHIM_apt_OK) shim_apt_ok=$v ;;
		SHIM_apt_get_OK) shim_apt_get_ok=$v ;;
		SHIM_systemctl_OK) shim_systemctl_ok=$v ;;
		SHIM_dpkg_OK) shim_dpkg_ok=$v ;;
		SHIM_refuse_host_tool_OK) shim_refuse_ok=$v ;;
		HELPER_OK) helper_ok=$v ;;
		UNIT_FILE_OK) unit_file_ok=$v ;;
		MARKER_OK) marker_ok=$v ;;
		UNIT_QUERY_OK) unit_query_ok=$v ;;
		LoadState) _XPF_UNIT_LOAD_STATE=$v ;;
		UnitFileState) _XPF_UNIT_FILE_STATE=$v ;;
		NeedDaemonReload) _XPF_UNIT_NEED_RELOAD=$v ;;
		esac
	done <<<"$probe_out"

	if [[ "$virt_ok" == 1 && "$shim_apt_ok" == 1 && "$shim_apt_get_ok" == 1 \
		&& "$shim_systemctl_ok" == 1 && "$shim_dpkg_ok" == 1 && "$shim_refuse_ok" == 1 \
		&& "$helper_ok" == 1 && "$unit_file_ok" == 1 && "$marker_ok" == 1 \
		&& "$unit_query_ok" == 1 && "$_XPF_UNIT_LOAD_STATE" == loaded \
		&& "$_XPF_UNIT_FILE_STATE" == enabled && "$_XPF_UNIT_NEED_RELOAD" == no ]]; then
		return 0
	fi

	local -a missing_shims=() rm_paths=()
	[[ "$shim_apt_ok" == 1 ]] || { missing_shims+=(apt); rm_paths+=(/usr/local/bin/apt); }
	[[ "$shim_apt_get_ok" == 1 ]] || { missing_shims+=(apt-get); rm_paths+=(/usr/local/bin/apt-get); }
	[[ "$shim_systemctl_ok" == 1 ]] || { missing_shims+=(systemctl); rm_paths+=(/usr/local/bin/systemctl); }
	[[ "$shim_dpkg_ok" == 1 ]] || { missing_shims+=(dpkg); rm_paths+=(/usr/local/bin/dpkg); }
	[[ "$shim_refuse_ok" == 1 ]] || { missing_shims+=(refuse-host-tool); rm_paths+=(/usr/local/bin/refuse-host-tool); }
	[[ "$helper_ok" == 1 ]] || rm_paths+=(/usr/local/sbin/xpf-testguard-mark-vm.sh)
	[[ "$unit_file_ok" == 1 ]] || rm_paths+=(/etc/systemd/system/xpf-testguard-boot-proof.service)

	if (( ${#rm_paths[@]} > 0 )); then
		incus exec "$ref" -- mkdir -p /usr/local/bin /usr/local/sbin /etc/systemd/system || return 1
		# Unlink before pushing: real `incus file push` follows symlinks rather
		# than replacing them (so pushing over a symlink to /dev/null would leave
		# the symlink in place).
		incus exec "$ref" -- rm -f "${rm_paths[@]}" || return 1
	fi
	for tool in "${missing_shims[@]}"; do
		incus file push "$shim_dir/$tool" "$ref/usr/local/bin/$tool" --mode 0755 || {
			echo "vm-target-guard: cannot install $tool shim in $ref" >&2
			return 1
		}
	done
	if [[ "$helper_ok" != 1 ]]; then
		incus file push "$helper_dir/scripts/mark-test-vm.sh" \
			"$ref/usr/local/sbin/xpf-testguard-mark-vm.sh" --mode 0755 || {
			echo "vm-target-guard: cannot install boot proof helper in $ref" >&2
			return 1
		}
	fi
	if [[ "$unit_file_ok" != 1 ]]; then
		incus file push "$helper_dir/test/incus/xpf-testguard-boot-proof.service" \
			"$ref/etc/systemd/system/xpf-testguard-boot-proof.service" --mode 0644 || {
			echo "vm-target-guard: cannot install boot proof service in $ref" >&2
			return 1
		}
	fi
	if [[ "$marker_ok" != 1 || "$virt_ok" != 1 || "$helper_ok" != 1 ]]; then
		incus exec "$ref" -- /usr/local/sbin/xpf-testguard-mark-vm.sh || {
			echo "vm-target-guard: guest is not a supported VM target: $ref" >&2
			return 1
		}
	fi

	if [[ "$unit_file_ok" != 1 ]]; then
		incus exec "$ref" -- systemctl daemon-reload || return 1
		incus exec "$ref" -- systemctl enable xpf-testguard-boot-proof.service || return 1
		return 0
	fi

	if [[ "$unit_query_ok" != 1 || "$shim_systemctl_ok" != 1 || "$shim_refuse_ok" != 1 ]]; then
		_XPF_UNIT_LOAD_STATE=""
		_XPF_UNIT_FILE_STATE=""
		_XPF_UNIT_NEED_RELOAD=""
		local unit_out=""
		if unit_out=$(incus exec "$ref" -- systemctl show -p LoadState -p UnitFileState -p NeedDaemonReload xpf-testguard-boot-proof.service 2>/dev/null) \
			&& [[ -n "$unit_out" ]]; then
			_xpf_vm_guard_parse_unit_state "$unit_out"
		fi
	fi

	if [[ "$_XPF_UNIT_LOAD_STATE" != loaded || "$_XPF_UNIT_NEED_RELOAD" != no ]]; then
		incus exec "$ref" -- systemctl daemon-reload || return 1
	fi
	if [[ "$_XPF_UNIT_FILE_STATE" != enabled ]]; then
		incus exec "$ref" -- systemctl enable xpf-testguard-boot-proof.service || return 1
	fi
}

# xpf_mask_apt_daily_timers <incus-ref>
# #19114: stop, disable, and mask stock Ubuntu persistent apt timers on a lab
# firewall VM during provisioning so they cannot fire mid-deploy or
# mid-measured-cell. Idempotent and tolerates absent units.
xpf_mask_apt_daily_timers() {
	local ref=${1:?missing Incus instance reference}
	incus exec "$ref" -- sh -c '
		command -v systemctl >/dev/null 2>&1 || exit 0
		systemctl stop apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
		systemctl disable --no-reload apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
		systemctl mask apt-daily.timer apt-daily-upgrade.timer || exit 1
	'
}
