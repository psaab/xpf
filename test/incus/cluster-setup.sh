#!/usr/bin/env bash
# xpf Chassis Cluster (HA) test environment management
#
# Creates a two-VM HA cluster with heartbeat, fabric, and shared LAN
# networks, plus a test container on the cluster LAN.
#
# Single-config model: both nodes share a unified config with
# apply-groups "${node}" expansion. Node ID comes from /etc/xpf/node-id.
# Interface names follow vSRX conventions: fxp0, em0, ge-X/Y/Z.
#
# Parameterized via env file — set BPFRX_CLUSTER_ENV to source custom
# settings (remote host, SR-IOV parents, VF indices, network names, etc.).
# Without an env file, defaults match the original local cluster.
# The Makefile cluster-* aliases pass loss-userspace-cluster.env by default.
#
# Usage:
#   ./test/incus/cluster-setup.sh init              # Create networks + profile
#   ./test/incus/cluster-setup.sh create             # Launch both VMs + test container
#   ./test/incus/cluster-setup.sh destroy            # Tear down VMs + container
#   ./test/incus/cluster-setup.sh deploy [0|1|all]   # Build .deb (default) or raw binaries (XPF_DEPLOY_FAST=1), install/cut over on VM(s)
#   ./test/incus/cluster-setup.sh reset-config       # Canonical config reset on both nodes (stop both, push conf + clear DB, staggered start, verify parity)
#   ./test/incus/cluster-setup.sh hugepages [0|1|all] # Persist + apply 2 MiB hugepages (/etc/sysctl.d/99-xpf-hugepages.conf) on VM(s)
#   ./test/incus/cluster-setup.sh check-hugepages [0|1|all] # Verify 2 MiB hugepage backing, /proc/meminfo, and sysctl persistence on VM(s)
#   ./test/incus/cluster-setup.sh check-sriov-vf [0|1|all]  # Verify SR-IOV WAN VF has host port vlan 0 (clean trunk, #18582)
#   ./test/incus/cluster-setup.sh check-key-parity          # Verify 5-way control-link key-ID parity (host, disk0/1, active0/1, #18991)
#   ./test/incus/cluster-setup.sh ssh 0|1            # Shell into VM
#   ./test/incus/cluster-setup.sh status             # Show all VM status
#   ./test/incus/cluster-setup.sh logs 0|1           # Show xpfd logs
#   ./test/incus/cluster-setup.sh start [0|1|all]    # Start xpfd service
#   ./test/incus/cluster-setup.sh stop [0|1|all]     # Stop xpfd service
#   ./test/incus/cluster-setup.sh restart [0|1|all]  # Restart xpfd service

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# shellcheck source=test/incus/vm-target-guard.sh
source "${SCRIPT_DIR}/vm-target-guard.sh"

# #1875: shared-cluster lock protocol (marker validation + owner
# reporting). Mutating verbs serialize through with-cluster.sh — see
# require_cluster_cell below and the protocol header in cluster-lock.sh.
# shellcheck source=cluster-lock.sh
source "${SCRIPT_DIR}/cluster-lock.sh"
# shellcheck source=cluster-build-identity.sh
source "${SCRIPT_DIR}/cluster-build-identity.sh"

# #18576/#18789/#18991: cluster-setup.sh sources $BPFRX_CLUSTER_ENV directly
# rather than cluster-env.sh. If the caller previously sourced cluster-env.sh
# for a DIFFERENT cluster env (which exports XPF_CLUSTER_HUGEPAGES and
# CLUSTER_AUTH_KEY_FILE), reset each variable whenever it still equals the
# previous env's recorded value so switching envs (e.g. loss -> tcp, tcp ->
# loss-cluster.env, or tcp -> legacy empty BPFRX_CLUSTER_ENV) cannot leak the
# old pool size or key file path, while genuine caller overrides (value !=
# recorded) are preserved.
_xpf_setup_env="${BPFRX_CLUSTER_ENV:-}"
if [[ -n "$_xpf_setup_env" ]]; then
	_xpf_setup_env="${_xpf_setup_env#./}"
	case "$_xpf_setup_env" in
		/*) ;;
		*) _xpf_setup_env="${PROJECT_ROOT}/${_xpf_setup_env}" ;;
	esac
fi
if [[ -v _XPF_CLUSTER_ENV_FILE && "$_XPF_CLUSTER_ENV_FILE" != "$_xpf_setup_env" ]]; then
	read -r -a _xpf_prev_state <<<"${_XPF_CLUSTER_ENV_STATE:-}"
	for _xpf_kv in "${_xpf_prev_state[@]}"; do
		case "$_xpf_kv" in
			XPF_CLUSTER_HUGEPAGES=*)
				if [[ -v XPF_CLUSTER_HUGEPAGES && "$XPF_CLUSTER_HUGEPAGES" == "${_xpf_kv#*=}" ]]; then
					unset XPF_CLUSTER_HUGEPAGES
				fi
				;;
			CLUSTER_AUTH_KEY_FILE=*)
				if [[ -v CLUSTER_AUTH_KEY_FILE && "$CLUSTER_AUTH_KEY_FILE" == "${_xpf_kv#*=}" ]]; then
					unset CLUSTER_AUTH_KEY_FILE
				fi
				;;
		esac
	done
	unset _xpf_prev_state _xpf_kv
fi
unset _xpf_setup_env

# Source env file for custom deployments (remote, SR-IOV config, etc.)
if [[ -n "${BPFRX_CLUSTER_ENV:-}" && -f "$BPFRX_CLUSTER_ENV" ]]; then
	# shellcheck disable=SC1090
	source "$BPFRX_CLUSTER_ENV"
fi

# Re-exec under incus-admin group if needed. Forward ALL BPFRX_*/XPF_*
# scalar vars, not just BPFRX_CLUSTER_ENV: sg's env preservation is
# not guaranteed on every platform, and losing XPF_CLUSTER_LOCK_HELD
# here would deadlock a deploy running inside a with-cluster.sh cell
# (#1875 plan A3 / SMR r2 S1).
if ! incus list &>/dev/null 2>&1; then
	if getent group incus-admin &>/dev/null && id -nG | grep -qw incus-admin; then
		local_env=""
		for _v in "${!BPFRX_@}" "${!XPF_@}"; do
			local_env+="${_v}=$(printf '%q' "${!_v}") "
		done
		exec sg incus-admin -c "${local_env}$(printf '%q ' "$0" "$@")"
	fi
fi

# #1875: serialize a mutating verb against other agents. Either we are
# already inside a valid lock cell (marker from a live ancestor holder
# — return immediately and run lock-free), or we re-exec this whole
# invocation through with-cluster.sh, which blocks with a named-holder
# report until the cluster is ours and re-runs us with the marker set.
# The re-exec'd child runs with the lock fd closed, so killing the
# verb's process tree releases the lock instantly. ORIG_ARGS preserves
# the exact argv for the re-exec ("$SCRIPT_DIR/cluster-setup.sh", not
# "$0", to dodge PATH/symlink oddities — Codex r2).
ORIG_ARGS=("$@")
require_cluster_cell() { # require_cluster_cell <purpose words...>
	local with_cluster="${SCRIPT_DIR}/with-cluster.sh"
	if [[ ! -x "$with_cluster" ]]; then
		die "$with_cluster is missing or not executable — refusing unlocked cluster mutation"
	fi
	if ! xpf_cluster_lock_held; then
		# #20155: preserve an unset BPFRX_CLUSTER_ENV as explicitly empty across
		# the with-cluster.sh re-exec so with-cluster.sh does not treat unset as
		# "default to loss-userspace-cluster.env" and redirect a legacy local
		# mutation (e.g. destroy/stop/restart) onto the shared loss cluster.
		BPFRX_CLUSTER_ENV="${BPFRX_CLUSTER_ENV:-}" \
		XPF_CLUSTER_SETUP_LOCK_CHECKED="${XPF_CLUSTER_LOCK}:$$" \
			exec "$with_cluster" "cluster-setup $*" \
			-- "${SCRIPT_DIR}/cluster-setup.sh" "${ORIG_ARGS[@]}"
	elif [[ -n "${XPF_CLUSTER_LOCK_HELD:-}" && "${XPF_CLUSTER_SETUP_LOCK_CHECKED:-}" == "${XPF_CLUSTER_LOCK_HELD}" ]]; then
		unset XPF_CLUSTER_SETUP_LOCK_CHECKED
	else
		# #17302/#19165/#19520: external held cells still run with-cluster.sh's
		# lock-free re-entrant preflight so cross-cluster lock-vs-env mismatch
		# and XPF_CLUSTER_APT_QUIET=1 cannot be bypassed. Pass effective empty
		# BPFRX_CLUSTER_ENV when unset so legacy local defaults cannot slip past
		# a held tcp/udp lock.
		BPFRX_CLUSTER_ENV="${BPFRX_CLUSTER_ENV:-}" \
			"$with_cluster" "cluster-setup $*" -- true || exit $?
	fi
}

# ── Defaults (local cluster values if no env file) ───────────────────

INCUS_REMOTE="${INCUS_REMOTE:-}"
VM0="${VM0:-xpf-fw0}"
VM1="${VM1:-xpf-fw1}"
LAN_HOST="${LAN_HOST:-cluster-lan-host}"
PROFILE="${PROFILE:-xpf-cluster}"
# Ubuntu 26.04 to match the production appliance base (scripts/image/bake.py),
# same as the standalone test/incus/setup.sh (#1943). XPF_BASE_RELEASE pins the
# Ubuntu release; IMAGE_VM/IMAGE_CT stay env-overridable for a different *Ubuntu*
# release, NOT a Debian fallback (the script now uses Ubuntu package names + a
# >= 6.18 kernel floor). Rollback is `git revert`, not a runtime IMAGE_VM swap.
# VM uses the /cloud (cloud-init) variant; the LAN-host container uses the
# plain non-cloud alias (no need for cloud-init in a container) — Copilot r2.
XPF_BASE_RELEASE="${XPF_BASE_RELEASE:-26.04}"
IMAGE_VM="${IMAGE_VM:-images:ubuntu/${XPF_BASE_RELEASE}/cloud}"
IMAGE_CT="${IMAGE_CT:-images:ubuntu/${XPF_BASE_RELEASE}}"
LAN_ADDR="${LAN_ADDR:-}"
LAN_GW="${LAN_GW:-}"

# SR-IOV: nictype=sriov for BOTH VM and container VFs. VMs previously used raw
# type:pci passthrough with the VF VLAN/trust set out-of-band on the host PF,
# but that host-PF state is cleared on a host reboot / PF reset and nothing
# re-applied it (the 2026-07-01 LAN de-isolation outage). nictype:sriov makes
# incus re-apply vlan=/mac_filtering on every VM start — durable + native.
SRIOV_PARENT="${SRIOV_PARENT:-eno6np1}"      # WAN SR-IOV parent (nictype:sriov)
SRIOV_LAN_PARENT="${SRIOV_LAN_PARENT:-}"     # LAN SR-IOV parent (nictype:sriov)
# #12655 (docs/incus-tcp-udp-plan.md §4 item 6): SR-IOV fabric, default-off.
# Setting SRIOV_FABRIC_PARENT selects an Incus-managed VF for eth2 instead of
# a bridge; VF_FABRIC_VLAN is its PF-private access VLAN. Keeping name enp7s0
# preserves the guest PCI slot and xpf's ge-*/0/0 rename.
SRIOV_FABRIC_PARENT="${SRIOV_FABRIC_PARENT:-}"
VF_FABRIC_VLAN="${VF_FABRIC_VLAN:-}"

# WAN VF PCI addresses per VM (VF_PCI is legacy alias for VF_WAN_PCI)
if [[ -z "${VF_WAN_PCI+x}" ]]; then
	if [[ -z "${VF_PCI+x}" ]]; then
		VF_WAN_PCI=("0000:b7:06.0" "0000:b7:06.1")
	else
		VF_WAN_PCI=("${VF_PCI[@]}")
	fi
fi
VF_WAN_TRUST="${VF_WAN_TRUST:-true}"
# LAN VF PCI addresses per VM (empty = no LAN VF passthrough)
if [[ -z "${VF_LAN_PCI+x}" ]]; then VF_LAN_PCI=(); fi

# Network names (parameterized for remote)
NET_MGMT="${NET_MGMT:-incusbr0}"
NET_HEARTBEAT="${NET_HEARTBEAT:-xpf-heartbeat}"
NET_FABRIC="${NET_FABRIC:-xpf-fabric}"
# NET_CLAN: set to empty in env file to skip bridge-based LAN (SR-IOV LAN)
if [[ -z "${NET_CLAN+x}" ]]; then NET_CLAN="xpf-clan"; fi

# Config file path
CLUSTER_CONF="${CLUSTER_CONF:-${PROJECT_ROOT}/docs/ha-cluster.conf}"
SHARED_UMEM_PHASE0_ARTIFACT_DEST="${SHARED_UMEM_PHASE0_ARTIFACT_DEST:-/run/xpf/shared-umem-phase0.json}"
SHARED_UMEM_PHASE0_ARTIFACT_NODE0="${SHARED_UMEM_PHASE0_ARTIFACT_NODE0:-${PROJECT_ROOT}/test/incus/loss-userspace-shared-umem-phase0-node0.json}"
SHARED_UMEM_PHASE0_ARTIFACT_NODE1="${SHARED_UMEM_PHASE0_ARTIFACT_NODE1:-${PROJECT_ROOT}/test/incus/loss-userspace-shared-umem-phase0-node1.json}"

# Network definitions: name:subnet:nat (only for networks we manage)
NETWORKS=()
# Always manage heartbeat. Manage the fabric bridge only when SR-IOV fabric
# is disabled; NET_FABRIC may be empty when SRIOV_FABRIC_PARENT is set.
NETWORKS+=("${NET_HEARTBEAT}:none:false")
if [[ -z "$SRIOV_FABRIC_PARENT" ]]; then
	NETWORKS+=("${NET_FABRIC}:none:false")
fi
# Only manage cluster LAN bridge if it's set (not for SR-IOV LAN)
if [[ -n "$NET_CLAN" && "$NET_CLAN" != "none" ]]; then
	NETWORKS+=("${NET_CLAN}:none:false")
fi

info()  { echo "==> $*"; }
warn()  { echo "WARNING: $*" >&2; }
die()   { echo "ERROR: $*" >&2; exit 1; }

# Shared raw-deploy reconciliation + sha-verify helpers (#2162/#2176). Sourced
# after info/warn/die so the lib can use them.
# shellcheck source=deploy-lib.sh
source "${SCRIPT_DIR}/deploy-lib.sh"
# shellcheck source=rss-pin.sh
source "${SCRIPT_DIR}/rss-pin.sh"

# ── Helpers ───────────────────────────────────────────────────────────

run_on_host() {
	if [[ -n "${INCUS_REMOTE:-}" ]]; then
		ssh "$INCUS_REMOTE" "$@"
	else
		"$@"
	fi
}

suppress_host_parent_ipv6_ra() {
	local parent="$1"

	if [[ -z "$parent" ]]; then
		return
	fi

	# The host-side SR-IOV LAN parent should never learn the isolated LAN
	# prefix itself. If it accepts RAs, host traffic to the test LAN bypasses
	# the firewall and tries to resolve the destination directly on-link.
	info "Disabling IPv6 RA/autoconf on host parent $parent..."
	run_on_host sudo sysctl -qw \
		"net.ipv6.conf.${parent}.accept_ra=0" \
		"net.ipv6.conf.${parent}.autoconf=0" \
		"net.ipv6.conf.${parent}.router_solicitations=0"
	if ! run_on_host sudo ip -6 addr flush dev "$parent" scope global dynamic; then
		warn "targeted IPv6 dynamic address flush failed on host parent $parent; falling back to broader global-address flush"
		run_on_host sudo ip -6 addr flush dev "$parent" scope global ||
			die "failed to clear learned IPv6 global addresses from host parent $parent"
	fi
	run_on_host sudo ip -6 route flush dev "$parent" proto ra ||
		die "failed to clear RA-learned IPv6 routes from host parent $parent"
}

# Prefix instance name with remote if set: "loss:xpf-fw0" or "xpf-fw0"
r() {
	echo "${INCUS_REMOTE:+${INCUS_REMOTE}:}$1"
}

# The deploy liveness primer consumes CLUSTER_LAN_HOST. Cluster env files
# declare the equivalent LAN_HOST; resolve it here with the same Incus remote
# qualification used for VM references.
if [[ -n "${CLUSTER_LAN_HOST:-${LAN_HOST:-}}" ]]; then
	CLUSTER_LAN_HOST="$(deploy_lan_host_ref)"
else
	CLUSTER_LAN_HOST=""
fi

# Resolve VM name from node index (0 or 1)
vm_name() {
	case "$1" in
		0) echo "$VM0" ;;
		1) echo "$VM1" ;;
		*) die "Invalid node index: $1 (must be 0 or 1)" ;;
	esac
}

shared_umem_phase0_artifact_for_node() {
	case "$1" in
		0) echo "$SHARED_UMEM_PHASE0_ARTIFACT_NODE0" ;;
		1) echo "$SHARED_UMEM_PHASE0_ARTIFACT_NODE1" ;;
		*) die "Invalid node index: $1 (must be 0 or 1)" ;;
	esac
}

cluster_config_requests_shared_umem_phase0_artifact() {
	[[ -f "$CLUSTER_CONF" ]] && grep -Eq 'phase0-artifact-file|artifact-file' "$CLUSTER_CONF"
}

push_shared_umem_phase0_artifact() {
	local idx="$1"
	local rinst="$2"
	local artifact
	artifact=$(shared_umem_phase0_artifact_for_node "$idx")

	if ! cluster_config_requests_shared_umem_phase0_artifact; then
		return
	fi
	if [[ ! -f "$artifact" ]]; then
		die "Shared-UMEM Phase 0 artifact is configured but missing for node${idx}: $artifact"
	fi

	info "Pushing shared-UMEM Phase 0 artifact to node${idx}..."
	incus exec "$rinst" -- mkdir -p "$(dirname "$SHARED_UMEM_PHASE0_ARTIFACT_DEST")"
	incus file push "$artifact" "${rinst}${SHARED_UMEM_PHASE0_ARTIFACT_DEST}" --mode 0644
}

# Wait for incus agent to be ready inside a VM
wait_for_agent() {
	local inst="$1"
	local max="${2:-90}"
	local tries=0
	while ! incus exec "$(r "$inst")" -- true &>/dev/null; do
		sleep 2
		tries=$((tries + 1))
		if [[ $tries -ge $max ]]; then
			die "VM agent for $inst did not become ready after $((max * 2)) seconds"
		fi
	done
}

# ── Init ─────────────────────────────────────────────────────────────

cmd_init() {
	if [[ -n "$SRIOV_FABRIC_PARENT" && -z "$VF_FABRIC_VLAN" ]]; then
		die "SRIOV_FABRIC_PARENT requires VF_FABRIC_VLAN for fabric VF access"
	fi
	create_networks
	create_profile
	info "Init complete. Run '$0 create' next."
}

create_networks() {
	for entry in "${NETWORKS[@]}"; do
		IFS=: read -r name subnet nat <<< "$entry"
		if incus network show "$(r "$name")" &>/dev/null 2>&1; then
			info "Network $name already exists"
			continue
		fi
		info "Creating network $name (subnet=$subnet, nat=$nat)"
		incus network create "$(r "$name")" \
			ipv4.address="$subnet" \
			ipv4.nat="$nat" \
			ipv6.address=none
		# Jumbo frames on fabric bridge for cross-chassis throughput.
		if [[ "$name" == "$NET_FABRIC" ]]; then
			incus network set "$(r "$name")" bridge.mtu=9000
		fi
		# Enable IPv6 on cluster LAN bridge so incus doesn't strip IPv6
		# routes from containers. ra-param=*,0,0 suppresses default
		# router advertisements so only the firewall's embedded RA sender is used.
		# NOTE: fd42:cafe::/64 collides with a foreign bpfrx-clan bridge
		# present on shared lab hosts; xpf-clan uses a distinct ULA.
		if [[ "$name" == "$NET_CLAN" && "$NET_CLAN" != "none" ]]; then
			incus network set "$(r "$name")" \
				ipv6.address=fd42:cafe:1::1/64 \
				ipv6.nat=false \
				ipv6.dhcp=false \
				raw.dnsmasq=ra-param=*,0,0
		fi
	done
}

create_profile() {
	if incus profile show "$(r "$PROFILE")" &>/dev/null 2>&1; then
		info "Profile $PROFILE already exists, updating..."
		incus profile delete "$(r "$PROFILE")" 2>/dev/null || true
	fi
	info "Creating profile $PROFILE"
	incus profile create "$(r "$PROFILE")"

	# Build profile YAML dynamically based on network config
	local yaml
	yaml="config:
  limits.cpu: \"4\"
  limits.memory: ${VM_MEMORY:-4GB}
devices:
  root:
    path: /
    pool: default
    size: 20GB
    type: disk
  eth0:
    name: enp5s0
    network: ${NET_MGMT}
    type: nic
  eth1:
    name: enp6s0
    network: ${NET_HEARTBEAT}
    type: nic"
	if [[ -n "$SRIOV_FABRIC_PARENT" ]]; then
		# Incus manages the fabric VF/VLAN durably on VM starts. Keep eth2's
		# enp7s0 guest name (and thus PCI slot) stable vs the bridge profile.
		yaml+="
  eth2:
    name: enp7s0
    nictype: sriov
    parent: ${SRIOV_FABRIC_PARENT}
    vlan: \"${VF_FABRIC_VLAN}\"
    mtu: \"9000\"
    security.mac_filtering: \"false\"
    type: nic"
	else
		yaml+="
  eth2:
    name: enp7s0
    network: ${NET_FABRIC}
    type: nic"
	fi

	# Only add LAN bridge NIC if NET_CLAN is set (not SR-IOV LAN)
	if [[ -n "$NET_CLAN" && "$NET_CLAN" != "none" ]]; then
		yaml+="
  eth3:
    name: enp8s0
    network: ${NET_CLAN}
    type: nic"
	fi

	echo "$yaml" | incus profile edit "$(r "$PROFILE")"
}

# ── Instance Management ──────────────────────────────────────────────

cmd_create() {
	if [[ -n "${SRIOV_LAN_PARENT:-}" ]]; then
		suppress_host_parent_ipv6_ra "$SRIOV_LAN_PARENT"
	fi

	# Create both VMs
	for idx in 0 1; do
		create_vm "$idx"
	done

	# Create test container on cluster LAN
	create_lan_host

	# #18724: a NEW cluster is the one place a control-link key is minted.
	# create_vm dies on an existing instance, so this runs only for VMs
	# created just now; a deploy never generates one (a fresh key on a live
	# pair splits it). An existing key file is kept.
	if [[ -n "${CLUSTER_AUTH_KEY_FILE:-}" && -f "$CLUSTER_CONF" ]] &&
		grep -aqF -- "$DEPLOY_CLUSTER_KEY_TOKEN" "$CLUSTER_CONF"; then
		deploy_ensure_cluster_key "$CLUSTER_AUTH_KEY_FILE" generate ||
			die "cannot create the cluster key file $CLUSTER_AUTH_KEY_FILE"
	fi

	info "Cluster environment ready. Run '$0 deploy all' to push xpfd."
}

create_vm() {
	local idx="$1"
	local vm
	vm=$(vm_name "$idx")

	if incus info "$(r "$vm")" &>/dev/null 2>&1; then
		die "Instance $vm already exists. Run '$0 destroy' first."
	fi

	info "Launching VM $vm..."
	incus launch "$IMAGE_VM" "$(r "$vm")" --vm --profile "$PROFILE"

	info "Waiting for VM agent ($vm)..."
	wait_for_agent "$vm"

	# Stop VM to add SR-IOV VFs via PCI passthrough (hotplug doesn't work)
	info "Stopping VM to add SR-IOV VF(s)..."
	incus stop "$(r "$vm")" --force
	sleep 2

	# WAN VF: incus-managed SR-IOV nic (nictype:sriov), NOT raw type:pci
	# passthrough. incus re-applies the VF config on EVERY VM start, so the WAN
	# trunk survives a VM reboot AND a host reboot / PF reset. (The 2026-07-01
	# outage was a raw type:pci VF whose host-side VLAN/trust was set
	# out-of-band once at create and lost on the next host boot; nictype:sriov
	# makes incus own it — no systemd unit, no `ip link set vf` bolt-on.)
	# vlan=0 explicitly clears any stale host-side port VLAN on every VM start
	# so the VF acts as a clean trunk and the guest tags its own VLAN
	# subinterfaces (reth0.50/reth0.80): on Incus 7.0.1, omitting vlan= leaves
	# whatever port VLAN a reassigned VF previously held and restores
	# volatile.wan-vf.last_state.vf.vlan on stop (#18582; Incus 7.0.1 accepts
	# vlan=0 via IsNetworkVLAN, and upstream Incus 7.6.0+ clears unset VLANs on
	# start). security.mac_filtering=false lets the guest set the RETH virtual
	# MAC — the incus-native equivalent of `ip link set vf trust on`. incus
	# allocates a free VF on the parent (VF_WAN_PCI is no longer needed for the
	# VM path).
	info "Adding WAN SR-IOV nic (parent=$SRIOV_PARENT, vlan=0) to $vm..."
	incus config device add "$(r "$vm")" wan-vf nic \
		nictype=sriov parent="$SRIOV_PARENT" vlan=0 security.mac_filtering=false

	# LAN VF: incus-managed SR-IOV nic with the access VLAN set via incus
	# (nictype:sriov vlan=), NOT raw type:pci + out-of-band `ip link set vf
	# vlan`. incus re-applies vlan= on EVERY VM start so the LAN stays isolated
	# across a VM reboot AND a host reboot / PF reset — the durable,
	# incus-native fix for the 2026-07-01 LAN de-isolation outage (a raw
	# type:pci VF's host-PF VLAN was set once at create and cleared on the next
	# host boot, reverting fw0/fw1's LAN VFs to an untagged trunk and cutting
	# off the cluster host). Gated on the LAN parent being set (SR-IOV LAN);
	# vlan= is added only when VF_LAN_VLAN is set (an untagged LAN omits it).
	# incus allocates a free VF on the parent (VF_LAN_PCI is no longer needed
	# for the VM path).
	if [[ -n "${SRIOV_LAN_PARENT:-}" ]]; then
		local lan_args=(nictype=sriov parent="$SRIOV_LAN_PARENT")
		if [[ -n "${VF_LAN_VLAN:-}" ]]; then
			lan_args+=(vlan="$VF_LAN_VLAN")
		fi
		info "Adding LAN SR-IOV nic (parent=$SRIOV_LAN_PARENT${VF_LAN_VLAN:+ vlan=$VF_LAN_VLAN}) to $vm..."
		incus config device add "$(r "$vm")" lan-vf nic "${lan_args[@]}"
	fi

	info "Starting VM with VF(s)..."
	incus start "$(r "$vm")"

	# Wait for agent again after restart
	wait_for_agent "$vm"

	provision_vm "$vm" "$idx"
	if [[ "${XPF_CHECK_SRIOV_WAN_VF:-1}" != "0" ]]; then
		deploy_check_wan_vf_vlan_zero "$(r "$vm")" \
			|| die "SR-IOV WAN VF host port VLAN preflight failed after create/reboot on $vm (#18582)"
	fi
	info "VM $vm ready."
}

provision_vm() {
	local vm="$1"
	local idx="$2"
	local rinst
	rinst=$(r "$vm")
	xpf_assert_vm_target "$rinst"

	# Wait for systemd to be ready
	info "Waiting for system to be ready ($vm)..."
	local stries=0
	while ! incus exec "$rinst" -- systemctl is-system-running &>/dev/null 2>&1; do
		sleep 2
		stries=$((stries + 1))
		if [[ $stries -ge 30 ]]; then
			warn "systemd did not become ready after 60 seconds on $vm, continuing anyway"
			break
		fi
	done

	# #19114: mask stock Ubuntu persistent apt timers so they cannot fire
	# mid-deploy or mid-measured-cell (either on schedule or on daemon-reload).
	info "Masking apt-daily timers ($vm)..."
	xpf_mask_apt_daily_timers "$rinst" || die "failed to mask apt-daily timers on $vm"

	# Interface naming (fxp0, em0, ge-X/0/Y) is now handled by xpfd itself
	# at startup — no external script needed.

	info "Configuring sysctl ($vm)..."
	incus exec "$rinst" -- bash -c 'cat > /etc/sysctl.d/99-bpf.conf <<EOF
net.core.bpf_jit_enable=1
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.ipv6.conf.all.accept_ra=0
net.ipv6.conf.default.accept_ra=0
EOF'
	# #1636 option B + #19232: lower neighbor retrans_time_ms 1000ms->250ms
	# and raise gc_thresh{1,2,3} above the 128/512/1024 defaults so a
	# connected-subnet scan cannot trigger forced-GC eviction of live gateways.
	# xpfd also writes these at start; this persists across reboots.
	incus exec "$rinst" -- bash -c 'cat > /etc/sysctl.d/99-xpf-neighbor.conf <<EOF
net.ipv4.neigh.default.retrans_time_ms = 250
net.ipv6.neigh.default.retrans_time_ms = 250
net.ipv4.neigh.default.gc_thresh3 = 8192
net.ipv4.neigh.default.gc_thresh2 = 4096
net.ipv4.neigh.default.gc_thresh1 = 1024
net.ipv6.neigh.default.gc_thresh3 = 8192
net.ipv6.neigh.default.gc_thresh2 = 4096
net.ipv6.neigh.default.gc_thresh1 = 1024
EOF'
	incus exec "$rinst" -- sysctl --system

	# Ubuntu 26.04 package names, version-exact against the stock image kernel
	# (#1943) — see the matching rationale in setup.sh. Deltas vs the old Debian
	# list: linux-headers-amd64 -> linux-headers-$(uname -r); linux-perf ->
	# linux-tools-$(uname -r); host -> bind9-host; golang dropped. NO
	# linux-modules-extra: the mlx5 SR-IOV VF drivers ship in the in-image
	# linux-modules package and no linux-modules-extra-* exists for this kernel.
	# frr-pythontools and ethtool exist on Ubuntu with the same names.
	info "Installing packages ($vm, this may take a few minutes)..."
	incus exec "$rinst" -- bash -c 'DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential clang llvm libbpf-dev linux-headers-$(uname -r) linux-tools-$(uname -r) tcpdump iproute2 iperf3 bpftool frr frr-pythontools nftables strongswan strongswan-swanctl kea-dhcp4-server kea-dhcp6-server chrony ethtool mtr-tiny bind9-host pciutils curl wget ripgrep'

	# Ubuntu 26.04 ships a stock kernel >= 6.18, so the Debian-unstable kernel
	# dance is gone. Assert the floor and the SR-IOV VF driver presence (mlx5),
	# mirroring bake.py:227-242, so a regressed base fails loudly.
	info "Asserting kernel >= 6.18 and mlx5 driver present ($vm)..."
	incus exec "$rinst" -- bash -c 'kver=$(uname -r); dpkg --compare-versions "${kver%%-*}" ge 6.18 || { echo "FATAL: base kernel $kver < 6.18 (verifier floor)" >&2; exit 1; }; test -d /lib/modules/$kver/kernel/drivers/net/ethernet/mellanox || { echo "FATAL: mlx5 driver modules missing" >&2; exit 1; }' \
		|| die "base image kernel < 6.18 or mlx5 driver modules missing ($vm)"

	# Disable init_on_alloc via a grub.d drop-in (NOT a sed) — the Ubuntu
	# image's 50-*.cfg re-sets GRUB_CMDLINE_LINUX_DEFAULT, so a sed is lost.
	# Mirrors bake.py's GRUB_DROPIN. Keep a reboot so the change goes live.
	info "Disabling init_on_alloc for XDP performance ($vm, grub.d drop-in)..."
	incus exec "$rinst" -- bash -c 'cat > /etc/default/grub.d/99-xpf.cfg <<EOF
# xpf (#1943/#1879): init_on_alloc=0 in the virtio-net XDP path.
GRUB_CMDLINE_LINUX_DEFAULT="\$GRUB_CMDLINE_LINUX_DEFAULT init_on_alloc=0"
EOF'
	incus exec "$rinst" -- update-grub

	info "Rebooting VM to apply the init_on_alloc=0 grub change ($vm)..."
	incus restart "$(r "$vm")"
	local ktries=0
	while ! incus exec "$rinst" -- true &>/dev/null; do
		sleep 2
		ktries=$((ktries + 1))
		if [[ $ktries -ge 30 ]]; then
			warn "VM $vm did not come back after the grub-apply reboot"
			break
		fi
	done
	xpf_assert_vm_target "$rinst"
	incus exec "$rinst" -- uname -r

	incus exec "$rinst" -- systemctl enable frr

	# Chrony: enable and clear default pool sources
	incus exec "$rinst" -- systemctl enable chrony
	incus exec "$rinst" -- bash -c 'sed -i "s/^pool /#pool /" /etc/chrony/chrony.conf; sed -i "s/^server /#server /" /etc/chrony/chrony.conf'
	incus exec "$rinst" -- mkdir -p /etc/chrony/sources.d

	# Write cluster node ID file for ${node} variable expansion
	info "Writing node-id file ($vm, node $idx)..."
	incus exec "$rinst" -- mkdir -p /etc/xpf
	incus exec "$rinst" -- bash -c "echo $idx > /etc/xpf/node-id"

	# #18789: persist /etc/sysctl.d/99-xpf-hugepages.conf (and remove any stale
	# 90-xpf-hugepages.conf) AFTER apt-get install and the init_on_alloc reboot,
	# using --persist-only so fresh 4 GB VMs never OOM during create; live pool
	# sizing and MemTotal enforcement run once VM RAM is sized for deploy/gates.
	local hp_pages
	hp_pages=$(deploy_hugepages_target "${CLUSTER_CONF:-}") \
		|| die "failed to resolve 2 MiB hugepage target for $vm"
	deploy_provision_hugepages --persist-only "$rinst" "$hp_pages" \
		|| die "failed to persist 2 MiB hugepages (${hp_pages}) on $vm (#18789)"
}

create_lan_host() {
	local rinst
	rinst=$(r "$LAN_HOST")

	if incus info "$rinst" &>/dev/null 2>&1; then
		info "Container $LAN_HOST already exists, skipping"
		return
	fi

	info "Launching test container $LAN_HOST..."
	incus launch "$IMAGE_CT" "$rinst" -s default

	if [[ -n "$SRIOV_LAN_PARENT" ]]; then
		# SR-IOV LAN: incus picks a free VF, applies VLAN at host level
		local lan_host_args=(nictype=sriov parent="$SRIOV_LAN_PARENT")
		if [[ -n "${VF_LAN_VLAN:-}" ]]; then
			lan_host_args+=(vlan="${VF_LAN_VLAN}")
		fi
		info "Adding LAN SR-IOV VF (parent=$SRIOV_LAN_PARENT${VF_LAN_VLAN:+ vlan=$VF_LAN_VLAN}) to $LAN_HOST..."
		incus config device add "$rinst" eth0 nic "${lan_host_args[@]}"
	else
		# Bridge-based LAN
		incus config device add "$rinst" eth0 nic network="$NET_CLAN"
	fi
	incus restart "$rinst"

	info "Waiting for container to start..."
	sleep 3

	# Determine LAN IP config; allow env override for isolated labs.
	local lan_addr lan_gw
	if [[ -n "${LAN_ADDR}" && -n "${LAN_GW}" ]]; then
		lan_addr="${LAN_ADDR}"
		lan_gw="${LAN_GW}"
	elif [[ "$CLUSTER_CONF" == *"loss"* ]]; then
		lan_addr="10.0.89.102/24"
		lan_gw="10.0.89.1"
	else
		lan_addr="10.0.60.102/24"
		lan_gw="10.0.60.1"
	fi

	# Configure static IP
	info "Configuring static IP on $LAN_HOST ($lan_addr)..."
	incus exec "$rinst" -- bash -c "cat > /etc/systemd/network/10-cluster-lan.network <<EOF
[Match]
Name=eth0

[Network]
Address=${lan_addr}
Gateway=${lan_gw}
IPv6AcceptRA=true

[Link]
RequiredForOnline=no
EOF"
	incus exec "$rinst" -- systemctl restart systemd-networkd

	info "Installing packages on $LAN_HOST (may fail if firewall not yet deployed)..."
	if ! incus exec "$rinst" -- bash -c 'DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iperf3 mtr-tiny pciutils tcpdump curl wget ripgrep' 2>/dev/null; then
		warn "Package install failed (firewall not running?). Re-run after deploy: incus exec $(r "$LAN_HOST") -- apt-get install -y iperf3 mtr-tiny tcpdump curl wget"
	fi

	info "Container $LAN_HOST ready ($lan_addr)."
}

# ── Destroy ──────────────────────────────────────────────────────────

cmd_destroy() {
	for inst in "$VM0" "$VM1" "$LAN_HOST"; do
		if incus info "$(r "$inst")" &>/dev/null 2>&1; then
			info "Stopping and deleting $inst..."
			incus stop "$(r "$inst")" --force 2>/dev/null || true
			incus delete "$(r "$inst")" --force
		else
			info "$inst does not exist"
		fi
	done

	# Optionally clean up networks and profile
	read -rp "Also remove networks and profile? [y/N] " answer
	if [[ "${answer,,}" == "y" ]]; then
		for entry in "${NETWORKS[@]}"; do
			IFS=: read -r name _ _ <<< "$entry"
			if incus network show "$(r "$name")" &>/dev/null 2>&1; then
				info "Deleting network $name"
				incus network delete "$(r "$name")"
			fi
		done
		if incus profile show "$(r "$PROFILE")" &>/dev/null 2>&1; then
			info "Deleting profile $PROFILE"
			incus profile delete "$(r "$PROFILE")"
		fi
	fi
	info "Destroy complete."
}

# ── Deploy ───────────────────────────────────────────────────────────

cmd_deploy() {
	local target="${1:-all}" deploy_git_sha=""

	case "$target" in
		0|1|all) ;;
		*) die "Usage: $0 deploy [0|1|all]" ;;
	esac

	# #19112/#18756: pre-validate canonical reset requirements (target=all,
	# config present, full render + key byte-range check) BEFORE spending time
	# on build, acquiring the cluster lock, or invalidating the manifest.
	if [[ "${XPF_DEPLOY_CANONICAL_RESET:-0}" == "1" ]]; then
		if [[ "$target" != "all" ]]; then
			die "XPF_DEPLOY_CANONICAL_RESET=1 requires target 'all' (a single-node reset lets the running peer sync stale config back, #19112)"
		fi
		[[ -f "$CLUSTER_CONF" ]] || die "XPF_DEPLOY_CANONICAL_RESET=1: config file not found: $CLUSTER_CONF"
		deploy_validate_cluster_conf "$CLUSTER_CONF" "${CLUSTER_AUTH_KEY_FILE:-}" \
			|| die "XPF_DEPLOY_CANONICAL_RESET=1: refusing before deploy — $CLUSTER_CONF failed config/key render validation"
		deploy_hugepages_target "$CLUSTER_CONF" >/dev/null \
			|| die "XPF_DEPLOY_CANONICAL_RESET=1: refusing before deploy — invalid hugepage target for $CLUSTER_CONF"
	fi

	# Dogfood deploy mode (#1917 increment B, C1; default since #9486, validated
	# live on the loss userspace cluster). The default builds the .deb and drives
	# the verified in-place cut-over (`xpfd upgrade --rolling`), exercising the
	# real upgrade mechanism every cycle. XPF_DEPLOY_FAST=1 keeps the raw
	# incus-file-push + restart for the tight dev inner loop (no deb rebuild, no
	# verified cut). XPF_DEPLOY_DEB=1 is still accepted and means the default.
	#
	# #1875 lock discipline is PRESERVED: `make deb` builds OUTSIDE the
	# lock (it is multi-minute and local); only the install + cut-over
	# runs under the lock via the locked re-invocation below.
	# #12188: this is a dogfood/dev deploy, so it deliberately does not set
	# XPF_RELEASE. With no real archive-key drop-in, `make deb` warns loudly
	# and installs the placeholder, which is unpublishable. Release builds
	# must set XPF_RELEASE=1 and provide the real key; never treat this
	# disposable-cluster package path as release packaging evidence.

	# #1875: build OUTSIDE the lock — it is multi-minute and purely
	# local, and holding the shared-cluster lock across it would
	# starve other agents for no reason. The locked re-invocation
	# below skips the rebuild via XPF_CLUSTER_SKIP_BUILD.
	if [[ -z "${XPF_CLUSTER_SKIP_BUILD:-}" ]]; then
		if [[ "${XPF_DEPLOY_FAST:-}" = "1" ]]; then
			info "Building xpfd and cli (XPF_DEPLOY_FAST raw path)..."
			make -C "$PROJECT_ROOT" build build-ctl
			if [[ -x "$HOME/.cargo/bin/cargo" || -n "$(command -v cargo 2>/dev/null)" ]]; then
				info "Building xpf-userspace-dp helper..."
				make -C "$PROJECT_ROOT" build-userspace-dp
			else
				warn "Rust toolchain not found; skipping xpf-userspace-dp build"
			fi
		else
			info "Building xpf .deb (dogfood in-place upgrade)..."
			make -C "$PROJECT_ROOT" deb
		fi
	fi
	# #1875: everything past this point mutates shared state —
	# including the host-parent IPv6-RA suppression (sysctl + addr +
	# route flush on the shared SR-IOV parent, Codex r2 F1) — and runs
	# under the cluster lock. Concurrent agents queue here with a
	# visible named-holder report instead of clobbering each other's
	# validation runs mid-phase (the #1875 incident).
	local with_cluster="${SCRIPT_DIR}/with-cluster.sh"
	if [[ ! -x "$with_cluster" ]]; then
		die "$with_cluster is missing or not executable — refusing unlocked cluster mutation"
	fi
	if ! xpf_cluster_lock_held; then
		_branch=$(git -C "$PROJECT_ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')
		# #20155: preserve an unset BPFRX_CLUSTER_ENV as explicitly empty so
		# with-cluster.sh never redirects a direct local deploy onto loss.
		BPFRX_CLUSTER_ENV="${BPFRX_CLUSTER_ENV:-}" \
		XPF_CLUSTER_SETUP_LOCK_CHECKED="${XPF_CLUSTER_LOCK}:$$" \
			exec "$with_cluster" \
			"cluster-setup deploy ${target} (${_branch})" \
			-- env XPF_CLUSTER_SKIP_BUILD=1 \
			"${SCRIPT_DIR}/cluster-setup.sh" deploy "$target"
	elif [[ -n "${XPF_CLUSTER_LOCK_HELD:-}" && "${XPF_CLUSTER_SETUP_LOCK_CHECKED:-}" == "${XPF_CLUSTER_LOCK_HELD}" ]]; then
		unset XPF_CLUSTER_SETUP_LOCK_CHECKED
	else
		# #17302/#19165/#19520: external held cells still run with-cluster.sh's
		# lock-free re-entrant preflight so cross-cluster lock-vs-env mismatch
		# and XPF_CLUSTER_APT_QUIET=1 cannot be bypassed. Pass effective empty
		# BPFRX_CLUSTER_ENV when unset so legacy local defaults cannot slip past
		# a held tcp/udp lock.
		BPFRX_CLUSTER_ENV="${BPFRX_CLUSTER_ENV:-}" \
			"$with_cluster" "cluster-setup deploy ${target}" -- true || exit $?
	fi
	# #18772: on the deb path, decide every target node's action (upgrade,
	# byte-identical same version, refused or opted-in downgrade) BEFORE the
	# manifest is invalidated or anything is pushed. A refused cell then costs
	# nothing and the previous attestation survives.
	if [[ "${XPF_DEPLOY_FAST:-}" != "1" ]]; then
		local preflight_deb preflight_idx preflight_nodes=()
		preflight_deb=$(deploy_select_deb "$PROJECT_ROOT/dist-deb" || true)
		[[ -n "$preflight_deb" ]] || die "no xpf_*.deb found in dist-deb/ — run 'make deb' first (the default deploy build)"
		case "$target" in
		all) for preflight_idx in 0 1; do preflight_nodes+=("$(r "$(vm_name "$preflight_idx")")"); done ;;
		*) preflight_nodes+=("$(r "$(vm_name "$target")")") ;;
		esac
		deploy_deb_preflight "$preflight_deb" "${preflight_nodes[@]}" ||
			die "deb deploy refused before any change (see above); the previous attestation manifest is untouched"
	fi
	# #18582: fail closed before manifest invalidation if any target node's
	# SR-IOV WAN trunk VF carries a stale non-zero host port VLAN. Clean no-op
	# on non-SR-IOV / bridge-only setups; bypass only via XPF_CHECK_SRIOV_WAN_VF=0.
	deploy_sriov_wan_vf_preflight "$target"
	# #18991 (plan §6.1 step 1): when a canonical reset is requested alongside
	# deploy all, verify 5-way control-link key-ID parity BEFORE invalidating
	# the attestation manifest or starting the rolling deploy (the raw rolling
	# path wipes .configdb mid-deploy; any mismatch must refuse before mutating
	# the cluster or destroying prior attestation).
	if [[ "${XPF_DEPLOY_CANONICAL_RESET:-0}" == "1" ]]; then
		deploy_key_parity_preflight
	fi
	deploy_manifest_invalidate "$PROJECT_ROOT" "$target" ||
		die "cannot invalidate prior executable attestation manifest"
	# #16290: from here the prior attestation is gone, so ANY abort before
	# deploy_write_manifest (a refused `xpfd upgrade --rolling` cut under
	# `set -e`, a missing .deb, a manifest-write failure) must leave a
	# marker naming this deploy as the reason later gates VOID, instead of
	# a bare exe_check=UNAVAILABLE with the manifest simply missing. The
	# marker never revives provenance — the manifest stays invalidated
	# (fail-closed), including for a partially-cut rolling deploy, whose
	# completed nodes re-attest only when the whole deploy succeeds and
	# deploy_write_manifest clears the marker. The trap is armed only
	# after invalidation, so the pre-invalidation build and lock re-exec
	# above (which refuse before attestation is touched) never record.
	# Backstop for the `set -e` aborts / die() exits between here and a
	# successful manifest write (which clears the marker itself). Every
	# explicit die below first records its own reason and disarms, so the
	# trap cannot overwrite it with the generic step. Armed via the
	# deploy-lib helper: ALL guard state (root/target/step/pending) is
	# global there, because this EXIT trap fires after cmd_deploy has
	# returned and its locals — including `target` — are gone; a trap
	# referencing them would die unbound under `set -u` and record
	# nothing (#16290, PR #16338 fold).
	deploy_manifest_arm_failure_guard "$PROJECT_ROOT" "$target" ||
		die "cannot arm deploy attestation failure guard"
	deploy_git_sha=$(deploy_build_git_sha "$PROJECT_ROOT") || {
		deploy_manifest_guard_step "checkout identity capture"
		deploy_manifest_record_failure "$PROJECT_ROOT" "$target" "attestation manifest absent because deploy checkout identity capture failed; no new build was attested" || true
		deploy_manifest_guard_disarm
		die "cannot capture checkout identity before deploy"
	}

	if [[ -n "${SRIOV_LAN_PARENT:-}" ]]; then
		suppress_host_parent_ipv6_ra "$SRIOV_LAN_PARENT"
	fi
	# XPF_DEPLOY_DEB is read nowhere: the deb path has been the default since
	# #9486. Warn on PRESENCE (${var+x}), not non-emptiness, so even
	# XPF_DEPLOY_DEB= (empty) cannot silently mean something it does not —
	# and in particular XPF_DEPLOY_DEB=0 (the old raw meaning) does not
	# silently select the deb default.
	if [[ -n "${XPF_DEPLOY_DEB+x}" ]]; then
		warn "XPF_DEPLOY_DEB=${XPF_DEPLOY_DEB:-} is deprecated and ignored (deb is the default since #9486); use XPF_DEPLOY_FAST=1 for the raw path"
	fi

	if [[ "${XPF_DEPLOY_FAST:-}" = "1" ]]; then
		case "$target" in
			0)   deploy_manifest_guard_step "raw deploy of node 0"; deploy_vm 0 ;;
			1)   deploy_manifest_guard_step "raw deploy of node 1"; deploy_vm 1 ;;
			all) deploy_manifest_guard_step "raw rolling deploy"; deploy_rolling ;;
		esac
	else
		case "$target" in
			0)   deploy_manifest_guard_step "deb deploy of node 0"; deploy_vm_deb 0 ;;
			1)   deploy_manifest_guard_step "deb deploy of node 1"; deploy_vm_deb 1 ;;
			all) deploy_manifest_guard_step "deb rolling deploy"; deploy_rolling_deb ;;
		esac
	fi

	# #19112: when a canonical reset is requested alongside deploy all, run the
	# dedicated stop-both -> push/clear -> staggered-start -> parity-verified
	# reset AFTER the rolling upgrade so deploy_rolling stays hitless for normal
	# upgrades while canonical resets cannot have peer config sync restore the
	# pre-reset config. Key-ID parity was already checked BEFORE manifest
	# invalidation and deploy_rolling above (#18991), so skip repeating it here.
	if [[ "${XPF_DEPLOY_CANONICAL_RESET:-0}" == "1" ]]; then
		deploy_manifest_guard_step "canonical config reset"
		canonical_reset_cluster_config --skip-key-parity
	fi

	# Record the deployed image identity before the gate has a chance to build
	# another xpfd in this worktree. Single-node deploys replace only that
	# node's slot; an all-node deploy records the shared artifact in both.
	deploy_manifest_guard_step "manifest write"
	if [[ "${XPF_DEPLOY_FAST:-}" = "1" ]]; then
		deploy_write_manifest "$PROJECT_ROOT" "" "$deploy_git_sha" "$target" || {
			deploy_manifest_record_failure "$PROJECT_ROOT" "$target" "attestation manifest absent because deploy manifest write failed; no new build was attested" || true
			deploy_manifest_guard_disarm
			die "deploy completed but its executable attestation manifest could not be written"
		}
	else
		local attestation_deb
		attestation_deb=$(deploy_select_deb "$PROJECT_ROOT/dist-deb" || true)
		[[ -n "$attestation_deb" ]] || {
			deploy_manifest_record_failure "$PROJECT_ROOT" "$target" "attestation manifest absent because deploy found no xpf .deb to attest; no new build was attested" || true
			deploy_manifest_guard_disarm
			die "deploy completed but no xpf .deb is available to attest"
		}
		deploy_write_manifest "$PROJECT_ROOT" "$attestation_deb" "$deploy_git_sha" "$target" || {
			deploy_manifest_record_failure "$PROJECT_ROOT" "$target" "attestation manifest absent because deploy manifest write failed; no new build was attested" || true
			deploy_manifest_guard_disarm
			die "deploy completed but its executable attestation manifest could not be written"
		}
	fi
	# Attested: the marker (already cleared by deploy_write_manifest) must
	# not be re-created by the EXIT trap on the way out.
	deploy_manifest_guard_disarm
	trap - EXIT

	# This cell changed the build ON PURPOSE. Re-baseline so the cell's
	# boundary check reports only a build that changed UNDER it — without
	# this, every deploy cell would cry wolf and the warning would be
	# trained away, which is the failure mode the check exists to avoid.
	# A no-op outside a with-cluster.sh cell.
	xpf_cluster_rebaseline_build

	deploy_rss_after "$target"
	deploy_hugepages_after "$target"
}

# deploy_sriov_wan_vf_preflight <0|1|all> (#18582): fail closed if any target
# node's SR-IOV WAN trunk VF carries a non-zero host port VLAN. Clean no-op on
# non-SR-IOV / bridge-only setups. Set XPF_CHECK_SRIOV_WAN_VF=0 only to bypass.
deploy_sriov_wan_vf_preflight() {
	local target="$1" idx insts=()
	[[ "${XPF_CHECK_SRIOV_WAN_VF:-1}" == "0" ]] && return 0
	case "$target" in
	all) for idx in 0 1; do insts+=("$(r "$(vm_name "$idx")")"); done ;;
	*) insts+=("$(r "$(vm_name "$target")")") ;;
	esac
	deploy_check_wan_vf_vlan_zero "${insts[@]}" ||
		die "SR-IOV WAN VF host port VLAN preflight failed (#18582); fix with 'incus config device set <vm> wan-vf vlan=0' + VM restart (or clear host VF VLAN) before deploying"
}

# deploy_hugepages_after <0|1|all> (#18789): when XPF_REQUIRE_HUGEPAGES=1,
# assert Hugepage-backed bindings: N/N, HugePages_Total, and persisted
# /etc/sysctl.d/99-xpf-hugepages.conf on the deployed node(s).
deploy_hugepages_after() {
	local target="$1" idx insts=()
	[[ "${XPF_REQUIRE_HUGEPAGES:-0}" == "1" ]] || return 0
	case "$target" in
	all) for idx in 0 1; do insts+=("$(r "$(vm_name "$idx")")"); done ;;
	*) insts+=("$(r "$(vm_name "$target")")") ;;
	esac
	deploy_check_hugepage_backing "${insts[@]}" ||
		die "XPF_REQUIRE_HUGEPAGES=1: hugepage backing preflight failed after deploy (#18789); run 'make cluster-hugepages' (or '$0 hugepages ${target}') inside a cluster lock cell"
}

# deploy_rss_after <0|1|all> (#19072): the restarted xpfd has just programmed
# its own random RSS key (the boot's key with the #19072 fix, a new
# per-process key on older builds), overwriting any earlier pin. Record the
# key per data interface every time. With XPF_RSS_PIN=1 (the gate path), pin
# the fixed key (rss-pin.sh) and verify it; a pin that does not hold fails
# the deploy, so the gate cannot measure with uncontrolled placement. A later
# config commit (CoS apply, canonical reset) re-applies xpfd's own key: pin
# again after it.
deploy_rss_after() {
	local target="$1" idx insts=()
	case "$target" in
	all) for idx in 0 1; do insts+=("$(r "$(vm_name "$idx")")"); done ;;
	*) insts+=("$(r "$(vm_name "$target")")") ;;
	esac
	rss_record post-deploy "${insts[@]}" || warn "RSS record after deploy incomplete (see above)"
	if [[ "${XPF_RSS_PIN:-}" == "1" ]]; then
		rss_pin "${insts[@]}" ||
			die "XPF_RSS_PIN=1: the fixed RSS key did not hold on every data interface; placement is uncontrolled, so the gate is VOID"
		rss_record pinned "${insts[@]}" || true
	else
		info "RSS key not pinned (XPF_RSS_PIN unset): flow-to-worker placement is this deploy's random key"
	fi
}

# When requested by the rolling-upgrade gate, record wall-clock cut bounds
# around the controlled drain. The trace is observational only; with the
# variable unset this helper is a no-op and deploy behavior is unchanged.
rolling_upgrade_trace() {
	local event="$1" idx="$2" trace="${XPF_ROLLING_UPGRADE_TRACE:-}"
	[[ -n "$trace" ]] || return 0
	printf '%s event=%s node=%s\n' "$(date +%s.%N)" "$event" "$idx" >>"$trace" ||
		die "cannot append rolling-upgrade trace to $trace"
}

# deploy_vm_deb installs the .deb on a clustered node (STAGE-ONLY per the
# postinst HA-mode contract — node-id present => no local cut) and then
# drives the verified single-node cut via `xpfd upgrade --rolling`, which
# performs the controlled drain so the peer keeps forwarding. #1917 C1.
deploy_vm_deb() {
	local idx="$1"
	local vm rinst deb
	vm=$(vm_name "$idx")
	rinst=$(r "$vm")
	if ! incus info "$rinst" &>/dev/null 2>&1; then
		die "Instance $vm does not exist. Run '$0 create' first."
	fi
	# Select the deb to deploy via deploy_select_deb: an explicit
	# XPF_DEPLOY_DEB_PATH / XPF_DEPLOY_DEB_VERSION pin if set, else
	# deploy_select_deb_for_checkout in dist-deb/ (Makefile deb: output dir;
	# install the runtime xpf_*.deb, NOT the xpf-appliance meta).
	# Exact stock match wins, else a higher non-stock operator bump (e.g.
	# 99.0.x); stale stock-shaped debs from other commits are never reused
	# (#16308, #17305).
	deb=$(deploy_select_deb "$PROJECT_ROOT/dist-deb" || true)
	[[ -n "$deb" ]] || die "no xpf_*.deb found in dist-deb/ — run 'make deb' first (the default deploy build)"
	info "Deploying deb: $deb (version $(deploy_deb_version "$deb"))"

	# NOTICE: the deb path preserves node config — it does NOT push
	# $CLUSTER_CONF, clear the config DB, or push Phase-0 artifacts the way
	# the raw path does. Upgrades must never wipe operator config; push
	# config explicitly (and separately) if a change is intended.
	warn "NOTICE: deb deploy preserves node config (no config push, no config-DB clear, no Phase-0 artifact push) — push config explicitly if a change is intended"

	# Unique-slot deb install (#10026): push+install+cleanup through the
	# tested helper, so a same-name re-push cannot collide in a fixed slot.
	# #18772/#18764: the node's action was already vetted by cmd_deploy's
	# preflight; re-derive it here against the node as it is now.
	local action floor_saved=0
	action=$(deploy_deb_node_action "$rinst" "$deb") ||
		die "deb deploy of $vm refused (see above)"
	case "$action" in
	skip-same)
		info "$vm already runs $(basename "$deb") byte for byte; skipping the install and the cut (#18764)"
		return 0
		;;
	install-downgrade)
		warn "LAB DOWNGRADE (XPF_DEPLOY_ALLOW_DOWNGRADE=${XPF_DEPLOY_ALLOW_DOWNGRADE:-}): deploying $(basename "$deb") over $(deploy_running_deb_version "$rinst") on $vm"
		deploy_reset_binary_floor "$rinst" || die "could not move the anti-rollback floor aside on $vm"
		floor_saved=1
		if ! deploy_install_deb "$rinst" "$deb" allow-downgrade; then
			if ! deploy_restore_binary_floor "$rinst"; then
				die "downgrade install failed on $vm; the saved anti-rollback floor could not be restored and will be retried by the EXIT guard"
			fi
			deploy_binary_floor_guard_disarm
			die "downgrade install failed on $vm; its anti-rollback floor was restored"
		fi
		;;
	*)
		deploy_install_deb "$rinst" "$deb"
		;;
	esac

	# #18544: a raw deploy leaves /etc/systemd/system copies of xpfd.service
	# and the two boot barriers behind, and they shadow the units this deb
	# just installed. Without this, the cut below and every later stop run
	# under the raw push's units, however old. This runs after the install, so
	# the packaged units on disk are the deployed ones, and before the cut, so
	# the cut's stop uses the packaged KillMode. It only daemon-reloads; the
	# cut is still the only restart.
	deploy_reconcile_unit_shadows "$rinst"

	# Drive the verified controlled-drain cut on THIS node (peer keeps
	# forwarding). Run on the node directly so the rolling driver sees the
	# local cluster state.
	info "Cutting over node${idx} via 'xpfd upgrade --rolling'..."
	rolling_upgrade_trace cut_start "$idx"
	if ! incus exec "$rinst" -- /usr/local/share/xpf/staged/xpfd upgrade --rolling; then
		if ((floor_saved)); then
			if deploy_restore_binary_floor "$rinst"; then
				deploy_binary_floor_guard_disarm
			else
				die "'xpfd upgrade --rolling' failed on $vm; its saved anti-rollback floor could not be restored and will be retried by the EXIT guard"
			fi
		fi
		die "'xpfd upgrade --rolling' failed on $vm"
	fi
	if ((floor_saved)); then
		# The cut committed, so the re-enrolled floor is now authoritative.
		# Disarm restoration before deleting the saved pre-downgrade floor.
		deploy_binary_floor_guard_disarm
		deploy_drop_saved_binary_floor "$rinst" ||
			die "cut committed on $vm but its saved anti-rollback floor could not be discarded"
	fi
	rolling_upgrade_trace cut_end "$idx"
	info "Cut-over complete for $vm."
}

# rolling_detect_secondary queries node0's `show chassis cluster status` and
# echoes the RG0 SECONDARY node index (0 or 1) — the node to upgrade FIRST so
# the primary keeps forwarding. The parse lives in deploy_rolling_secondary_node
# (deploy-lib.sh, unit-tested in deploy-lib-selftest.sh, #4009). Best-effort: a
# failed query falls through to the parser default (node1) without aborting the
# set -e pipeline.
#
# #4009: this REPLACES two divergent, defective detections — deploy_rolling's
# inline `grep "secondary:node0"` (never matched the space-separated status
# rows, so it silently upgraded node1 first even when node0 was the secondary →
# a spurious mid-deploy failover) and deploy_rolling_deb's `show chassis cluster
# information` / `Local state:` grep — with ONE tested SSOT parser.
rolling_detect_secondary() {
	incus exec "$(r "$VM0")" -- cli -c "show chassis cluster status" 2>/dev/null \
		| deploy_rolling_secondary_node || true
}

# reassert_primary_node0 leaves node0 the primary for EVERY redundancy group
# after a rolling deploy, so downstream smoke (apply-cos-config, test-failover)
# starts from the documented node0-primary steady state regardless of preempt
# config — removing the force-node0-primary workaround the HA batch scripts
# needed (#4009).
#
# #6591: the body moved into deploy-lib.sh so the self-test can drive it
# against the mocked incus, and it is FAIL-CLOSED — it dies rather than
# warning. It used to swallow an unreadable status, do nothing, and return
# success; the un-reasserted cluster was then discovered minutes later by an
# unrelated smoke target's preflight, where the first hypothesis is that the
# change under test broke HA.
reassert_primary_node0() {
	deploy_reassert_primary_node0 "$(r "$VM0")" "$(r "$VM1")"
}

# deploy_rolling_deb sequences the deb cut across both nodes (secondary
# first), so the cluster keeps forwarding through the whole upgrade, then
# re-asserts node0 primary for a deterministic post-deploy state (#4009).
deploy_rolling_deb() {
	local secondary primary
	secondary=$(rolling_detect_secondary)
	primary=$(( secondary == 0 ? 1 : 0 ))
	info "Rolling deb deploy: secondary=node${secondary}, primary=node${primary}"
	deploy_vm_deb "$secondary"
	sleep 5
	deploy_vm_deb "$primary"
	reassert_primary_node0
	info "Rolling deb deploy complete."
}

# #20577: gate raw rolling deploy Phase 2 on the secondary reaching `secondary`
# (not `secondary-hold`/`lost`/`primary`) AND `Takeover ready: yes` on EVERY RG,
# failing closed on timeout instead of warning and restarting the primary.
deploy_rolling_wait_secondary_sync() {
	local secondary="$1"
	local retries="${2:-${XPF_ROLLING_SYNC_RETRIES:-30}}"
	local interval="${3:-${XPF_ROLLING_SYNC_INTERVAL:-2}}"
	local vm_sec rinst sec_node status_out
	vm_sec=$(vm_name "$secondary")
	rinst=$(r "$vm_sec")
	sec_node="node${secondary}"
	info "Waiting for ${sec_node} to reach secondary and takeover-ready on every RG..."
	while (( retries > 0 )); do
		status_out=$(incus exec "$rinst" -- cli -c "show chassis cluster status" 2>/dev/null || true)
		if [[ -n "$status_out" ]] &&
			printf '%s\n' "$status_out" | deploy_node_role_every_rg_ok "$sec_node" secondary &&
			printf '%s\n' "$status_out" | deploy_takeover_ready_every_rg; then
			info "${sec_node} is secondary and takeover-ready for every RG."
			return 0
		fi
		sleep "$interval"
		(( retries-- ))
	done
	die "Timed out waiting for ${sec_node} to become secondary and takeover-ready on every RG — aborting before deploying primary (node$(( secondary == 0 ? 1 : 0 )))"
}

# Rolling deploy: secondary first, wait for sync, then primary.
# This preserves traffic flow — the primary continues forwarding while
# the secondary upgrades, then the upgraded secondary takes over when
# the primary restarts.
deploy_rolling() {
	# Determine which node is currently the RG0 secondary (deploy it first).
	# #4009: the old inline `grep "secondary:node0"` never matched the
	# space-separated `show chassis cluster status` rows, so this ALWAYS fell
	# through to node1-first — restarting the PRIMARY first (a spurious
	# mid-deploy failover) whenever node0 was the secondary. Now via the
	# tested parser in deploy-lib.sh.
	local secondary primary
	secondary=$(rolling_detect_secondary)
	primary=$(( secondary == 0 ? 1 : 0 ))

	info "Rolling deploy: secondary=node${secondary}, primary=node${primary}"

	# Phase 1: Deploy to secondary (traffic stays on primary).
	info "Phase 1: Deploying to secondary (node${secondary})..."
	deploy_vm "$secondary"

	# Wait for the secondary to come up, settle as secondary (not secondary-hold),
	# and become takeover-ready on every RG (#20577). Aborts before touching
	# primary on timeout.
	deploy_rolling_wait_secondary_sync "$secondary"
	# Extra settle time for session sync bulk transfer.
	sleep 5

	# Phase 2: Deploy to primary (secondary takes over via VRRP).
	info "Phase 2: Deploying to primary (node${primary})..."
	deploy_vm "$primary"

	# #4009: leave node0 the primary so downstream smoke starts from a known
	# state regardless of preempt config.
	reassert_primary_node0

	info "Rolling deploy complete."
}

# deploy_key_parity_preflight (#18991, plan §6.1 step 1): fail closed BEFORE a
# canonical reset if the host key file, either node's disk config, or either
# node's active config DB disagree on the control-link key ID. Clean no-op on
# legacy hand-keyed clusters (no CLUSTER_AUTH_KEY_FILE and no token in
# CLUSTER_CONF). Set XPF_CHECK_KEY_PARITY=0 only for explicit bootstrap or
# operator recovery.
deploy_key_parity_preflight() {
	[[ "${XPF_CHECK_KEY_PARITY:-1}" == "0" ]] && return 0
	if [[ -z "${CLUSTER_AUTH_KEY_FILE:-}" ]]; then
		if [[ ! -f "${CLUSTER_CONF:-}" ]] || ! grep -aqF -- "$DEPLOY_CLUSTER_KEY_TOKEN" "$CLUSTER_CONF"; then
			return 0
		fi
	fi
	deploy_verify_key_id_parity "${CLUSTER_AUTH_KEY_FILE:-}" "$(r "$VM0")" "$(r "$VM1")" ||
		die "5-way control-link key-ID parity preflight failed (#18991); follow the VOID remediation above (never print key material; set XPF_CHECK_KEY_PARITY=0 only for deliberate bootstrap or recovery)"
}

# canonical_reset_cluster_config [--skip-key-parity] resets both nodes cleanly
# to $CLUSTER_CONF using the #19112 stop-both -> push/clear -> staggered-start
# -> parity-check sequence (deploy-lib.sh deploy_canonical_reset). Leaves
# deploy_rolling untouched for hitless rolling deploys.
canonical_reset_cluster_config() {
	local skip_key_parity=0 r0 r1 idx vm
	if [[ "${1:-}" == "--skip-key-parity" ]]; then
		skip_key_parity=1
	fi
	for idx in 0 1; do
		vm=$(vm_name "$idx")
		if ! incus info "$(r "$vm")" &>/dev/null 2>&1; then
			die "Instance $vm does not exist. Run '$0 create' first."
		fi
	done
	[[ -f "$CLUSTER_CONF" ]] || die "Canonical reset: config file not found: $CLUSTER_CONF"
	# Validate full config/key render BEFORE pushing Phase-0 artifacts or stopping daemons.
	deploy_validate_cluster_conf "$CLUSTER_CONF" "${CLUSTER_AUTH_KEY_FILE:-}" \
		|| die "Canonical reset: refusing before touching cluster — $CLUSTER_CONF failed config/key render validation"
	# #18991 (plan §6.1 step 1): verify 5-way control-link key-ID parity
	# (host, disk0/1, active0/1) BEFORE pushing Phase-0 artifacts or stopping daemons
	# (skipped when cmd_deploy already verified it prior to manifest invalidation).
	if (( ! skip_key_parity )); then
		deploy_key_parity_preflight
	fi
	r0=$(r "$VM0")
	r1=$(r "$VM1")
	push_shared_umem_phase0_artifact 1 "$r1"
	push_shared_umem_phase0_artifact 0 "$r0"
	deploy_canonical_reset "$r0" "$r1" "$CLUSTER_CONF" "${CLUSTER_AUTH_KEY_FILE:-}"
}

cmd_reset_config() {
	canonical_reset_cluster_config
	deploy_rss_after all
}

deploy_vm() {
	local idx="$1"
	local vm
	vm=$(vm_name "$idx")
	local rinst
	rinst=$(r "$vm")

	if ! incus info "$rinst" &>/dev/null 2>&1; then
		die "Instance $vm does not exist. Run '$0 create' first."
	fi

	# #1864 pre-flight: verify the NEW binary's embedded shim object
	# against the node's kernel verifier BEFORE touching the running
	# daemon. The full ORDERING INVARIANT, CPU contract and rationale live
	# with the implementation in deploy-lib.sh; the invariant this call site
	# owns is its POSITION: nothing below it here (bpfrxd migration, pin
	# reconcile, systemctl stop, pkill, binary push) may be hoisted above it.
	# The 2026-06-10 incident was exactly a stop-then-load-fail that left the
	# node in config-only mode.
	#
	# #6493: extracted from this function into deploy-lib.sh so the standalone
	# test/incus deploy runs the SAME gate instead of a second hand copy.
	deploy_verify_dataplane_preflight "$rinst" "$PROJECT_ROOT/xpfd"

	# Migrate from old bpfrxd naming if present.
	incus exec "$rinst" -- systemctl stop bpfrxd 2>/dev/null || true
	incus exec "$rinst" -- /usr/local/sbin/bpfrxd cleanup 2>/dev/null || true
	incus exec "$rinst" -- systemctl disable bpfrxd 2>/dev/null || true
	incus exec "$rinst" -- rm -f /etc/systemd/system/bpfrxd.service 2>/dev/null || true
	incus exec "$rinst" -- rm -f /usr/local/sbin/bpfrxd 2>/dev/null || true
	incus exec "$rinst" -- rm -f /usr/local/sbin/bpfrx-userspace-dp 2>/dev/null || true
	incus exec "$rinst" -- bash -c 'if [ -d /etc/bpfrx ] && [ ! -d /etc/xpf ]; then mv /etc/bpfrx /etc/xpf; elif [ -d /etc/bpfrx ] && [ -d /etc/xpf ]; then shopt -s dotglob nullglob; for f in /etc/bpfrx/*; do base=$(basename "$f"); if [ ! -e "/etc/xpf/$base" ]; then cp -a "$f" "/etc/xpf/$base"; fi; done; shopt -u dotglob nullglob; rm -rf /etc/bpfrx; fi; if [ -f /etc/xpf/bpfrx.conf ] && [ ! -f /etc/xpf/xpf.conf ]; then mv /etc/xpf/bpfrx.conf /etc/xpf/xpf.conf; fi' 2>/dev/null || true

	# Reconcile prior #1917 in-place-upgrade residue BEFORE pushing binaries
	# (#2176). A stale 10-xpf-version.conf ExecStart pin (left by a deb dogfood)
	# would make systemd keep launching an OLD versioned binary after this raw
	# push, and dangling sbin symlinks into a removed versions/ dir would break
	# `incus file push`. This was hit live during the #2166 smoke and worked
	# around by hand — both silently produce a "successful" deploy of stale code.
	deploy_reconcile_stale_pin "$rinst"
	deploy_reconcile_dangling_sbin "$rinst"

	# Stop service gracefully, then clean BPF state for binary upgrade.
	# Order matters: systemctl stop sends SIGTERM (graceful socket close),
	# then xpfd cleanup removes pinned BPF maps/links.  The final
	# pkill -9 is a safety net only — if the daemon hung during shutdown
	# the binary is still "text file busy" and the push will fail.
	incus exec "$rinst" -- systemctl stop xpfd 2>/dev/null || true
	incus exec "$rinst" -- xpfd cleanup 2>/dev/null || true
	incus exec "$rinst" -- pkill -9 xpfd 2>/dev/null || true
	incus exec "$rinst" -- pkill -9 -x xpf-userspace-d 2>/dev/null || true
	incus exec "$rinst" -- pkill -9 -x bpfrx-userspace 2>/dev/null || true
	incus exec "$rinst" -- pkill -9 cli 2>/dev/null || true
	sleep 1

	# Push each binary, then HARD-verify its on-VM sha256 == the local build
	# (#2162/#2176). An `incus file push` can silently no-op and a local build
	# can be stale — either runs old code, the #1 false-result hazard.
	info "Pushing xpfd to $vm..."
	incus file push "$PROJECT_ROOT/xpfd" "${rinst}/usr/local/sbin/xpfd" --mode 0755
	deploy_verify_pushed_sha "$rinst" "$PROJECT_ROOT/xpfd" /usr/local/sbin/xpfd xpfd

	info "Pushing cli to $vm..."
	incus file push "$PROJECT_ROOT/cli" "${rinst}/usr/local/sbin/cli" --mode 0755
	deploy_verify_pushed_sha "$rinst" "$PROJECT_ROOT/cli" /usr/local/sbin/cli cli

	if [[ -f "$PROJECT_ROOT/xpf-userspace-dp" ]]; then
		info "Pushing xpf-userspace-dp to $vm..."
		incus file push "$PROJECT_ROOT/xpf-userspace-dp" "${rinst}/usr/local/sbin/xpf-userspace-dp" --uid 0 --gid 0 --mode 0755
		deploy_verify_pushed_sha "$rinst" "$PROJECT_ROOT/xpf-userspace-dp" /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp
		deploy_verify_pushed_uid "$rinst" /usr/local/sbin/xpf-userspace-dp xpf-userspace-dp
	else
		warn "xpf-userspace-dp not found locally; helper not pushed to $vm"
	fi

	# Push the single unified HA config (same file for both nodes)
	if [[ -f "$CLUSTER_CONF" ]]; then
		info "Pushing unified HA config to $vm..."
		incus exec "$rinst" -- mkdir -p /etc/xpf
		# #18724: the lab confs carry a token in place of the cluster
		# authentication-key. deploy_push_cluster_conf renders the real key
		# in from the host-side secret ($CLUSTER_AUTH_KEY_FILE) into a
		# private temp dir, pushes it at mode 0600, and removes the temp dir
		# on every exit, including a signal. A conf without the token is
		# pushed unchanged.
		local push_rc=0
		deploy_push_cluster_conf "$CLUSTER_CONF" "${CLUSTER_AUTH_KEY_FILE:-}" "$rinst" /etc/xpf/xpf.conf || push_rc=$?
		case "$push_rc" in
		0) ;;
		2) die "refusing to push $CLUSTER_CONF to $vm (see the cluster key message above)" ;;
		*) die "pushing the cluster conf to $vm failed (exit $push_rc)" ;;
		esac
		push_shared_umem_phase0_artifact "$idx" "$rinst"
		# Clear configstore DB so daemon bootstraps from the new text file.
		# Without this, the daemon loads the OLD config from active.json.
		incus exec "$rinst" -- rm -rf /etc/xpf/.configdb
		incus exec "$rinst" -- rm -f /etc/xpf/rescue.conf
		# #10297: also clear numbered rollback slots. A .configdb-absent state
		# with surviving xpf.conf.N files is a deliberate fail-closed bootstrap
		# refusal on current master, so leaving them behind strands the deploy
		# at startup instead of importing the canonical text config. The
		# regex matches only rollback slots whose suffix is all decimal digits
		# (xpf.conf.1.backup is not a numbered slot); the post-check fails the
		# deploy if any exact numeric slot survives.
		incus exec "$rinst" -- bash -c 'find /etc/xpf -maxdepth 1 -type f -regextype posix-extended -regex ".*/xpf[.]conf[.][0-9]+" -delete; remaining=$(find /etc/xpf -maxdepth 1 -type f -regextype posix-extended -regex ".*/xpf[.]conf[.][0-9]+" -print -quit); if [ -n "$remaining" ]; then echo "refusing: rollback slot survived canonical reset: $remaining" >&2; exit 1; fi'
	else
		warn "Config file $CLUSTER_CONF not found"
	fi

	# Ensure node-id file exists
	incus exec "$rinst" -- bash -c "echo $idx > /etc/xpf/node-id"

	# Disable radvd — embedded RA sender in xpfd replaces it
	incus exec "$rinst" -- systemctl disable --now radvd 2>/dev/null || true

	# #18789: persist + apply the 2 MiB hugepage pool while xpfd is stopped
	# (UMEM is released, so pool reservation succeeds cleanly before start).
	local hp_pages
	hp_pages=$(deploy_hugepages_target "${CLUSTER_CONF:-}") \
		|| die "failed to resolve 2 MiB hugepage target for $vm"
	deploy_provision_hugepages "$rinst" "$hp_pages" \
		|| die "failed to provision 2 MiB hugepages (${hp_pages}) on $vm (#18789)"

	# Install systemd units
	info "Installing systemd services on $vm..."
	incus file push "${SCRIPT_DIR}/xpfd.service" "${rinst}/etc/systemd/system/xpfd.service"
	# #9852 / #10751 / #19403: stage the boot-fence launcher and both barriers
	# before raw xpfd; their RequiredBy= systemd-networkd.service dependencies
	# protect every reboot.
	incus file push "${PROJECT_ROOT}/scripts/image/xpf-boot-fence" "${rinst}/usr/local/sbin/xpf-boot-fence" --uid 0 --gid 0 --mode 0755
	incus file push "${PROJECT_ROOT}/scripts/image/xpf-transit-closed.service" "${rinst}/etc/systemd/system/xpf-transit-closed.service"
	incus file push "${PROJECT_ROOT}/scripts/image/xpf-input-closed.service" "${rinst}/etc/systemd/system/xpf-input-closed.service"
	incus exec "$rinst" -- systemctl daemon-reload
	incus exec "$rinst" -- systemctl enable --now xpf-transit-closed.service
	incus exec "$rinst" -- systemctl enable --now xpf-input-closed.service
	incus exec "$rinst" -- systemctl enable --now xpfd

	# Backstop (#2176): assert the LIVE xpfd is the binary we just pushed and the
	# effective ExecStart is the base-unit path — a HARD failure if a version pin
	# survived or systemd is launching stale code.
	deploy_verify_running_xpfd "$rinst" "$PROJECT_ROOT/xpfd"
	if [[ -f "$PROJECT_ROOT/xpf-userspace-dp" ]]; then
		# The helper is a child of xpfd, so verify its LIVE process image
		# separately from xpfd. A successful file push alone cannot prove
		# the process that forwards packets is the new helper.
		deploy_verify_running_xpf_userspace_dp "$rinst" "$PROJECT_ROOT/xpf-userspace-dp"
	else
		warn "xpf-userspace-dp unavailable locally; helper process provenance was not verified on $vm"
	fi

	info "Deploy complete for $vm."
}

# ── SSH / Status / Service ───────────────────────────────────────────

cmd_ssh() {
	local idx="${1:-}"
	[[ -z "$idx" ]] && die "Usage: $0 ssh 0|1"
	local vm
	vm=$(vm_name "$idx")
	if ! incus info "$(r "$vm")" &>/dev/null 2>&1; then
		die "Instance $vm does not exist."
	fi
	exec incus exec "$(r "$vm")" -- bash -l
}

cmd_status() {
	echo "── Instances ──"
	for inst in "$VM0" "$VM1" "$LAN_HOST"; do
		if incus info "$(r "$inst")" &>/dev/null 2>&1; then
			local state
			state=$(incus list "$(r "$inst")" -f csv -c s 2>/dev/null || echo "unknown")
			echo "  $inst: $state"
		else
			echo "  $inst: not created"
		fi
	done

	echo ""
	echo "── Service Status ──"
	for idx in 0 1; do
		local vm
		vm=$(vm_name "$idx")
		if incus info "$(r "$vm")" &>/dev/null 2>&1; then
			echo "  $vm:"
			incus exec "$(r "$vm")" -- systemctl is-active xpfd 2>/dev/null || echo "    (not installed)"
		fi
	done

	echo ""
	echo "── Networks ──"
	for entry in "${NETWORKS[@]}"; do
		IFS=: read -r name _ _ <<< "$entry"
		if incus network show "$(r "$name")" &>/dev/null 2>&1; then
			echo "  $name: $(incus network get "$(r "$name")" ipv4.address) nat=$(incus network get "$(r "$name")" ipv4.nat)"
		else
			echo "  $name: not created"
		fi
	done

	echo ""
	echo "── Profile ──"
	if incus profile show "$(r "$PROFILE")" &>/dev/null 2>&1; then
		echo "  $PROFILE: exists"
	else
		echo "  $PROFILE: not created"
	fi
}

cmd_logs() {
	local idx="${1:-}"
	[[ -z "$idx" ]] && die "Usage: $0 logs 0|1"
	local vm
	vm=$(vm_name "$idx")
	incus exec "$(r "$vm")" -- journalctl -u xpfd -n 50 --no-pager
}

cmd_journal() {
	local idx="${1:-}"
	[[ -z "$idx" ]] && die "Usage: $0 journal 0|1"
	local vm
	vm=$(vm_name "$idx")
	incus exec "$(r "$vm")" -- journalctl -u xpfd -f
}

cmd_start() {
	local target="${1:-all}"
	case "$target" in
		0)   incus exec "$(r "$VM0")" -- systemctl start xpfd; info "xpfd started on $VM0" ;;
		1)   incus exec "$(r "$VM1")" -- systemctl start xpfd; info "xpfd started on $VM1" ;;
		all) incus exec "$(r "$VM0")" -- systemctl start xpfd; incus exec "$(r "$VM1")" -- systemctl start xpfd; info "xpfd started on both VMs" ;;
		*)   die "Usage: $0 start [0|1|all]" ;;
	esac
}

cmd_stop() {
	local target="${1:-all}"
	case "$target" in
		0)   incus exec "$(r "$VM0")" -- systemctl stop xpfd; info "xpfd stopped on $VM0" ;;
		1)   incus exec "$(r "$VM1")" -- systemctl stop xpfd; info "xpfd stopped on $VM1" ;;
		all) incus exec "$(r "$VM0")" -- systemctl stop xpfd; incus exec "$(r "$VM1")" -- systemctl stop xpfd; info "xpfd stopped on both VMs" ;;
		*)   die "Usage: $0 stop [0|1|all]" ;;
	esac
}

cmd_restart() {
	local target="${1:-all}"
	case "$target" in
		0)   incus exec "$(r "$VM0")" -- systemctl restart xpfd; info "xpfd restarted on $VM0" ;;
		1)   incus exec "$(r "$VM1")" -- systemctl restart xpfd; info "xpfd restarted on $VM1" ;;
		all) incus exec "$(r "$VM0")" -- systemctl restart xpfd; incus exec "$(r "$VM1")" -- systemctl restart xpfd; info "xpfd restarted on both VMs" ;;
		*)   die "Usage: $0 restart [0|1|all]" ;;
	esac
}

cmd_hugepages() {
	local target="${1:-all}" pages idx vm rinst
	case "$target" in
		0|1|all) ;;
		*) die "Usage: $0 hugepages [0|1|all]" ;;
	esac
	pages=$(deploy_hugepages_target "${CLUSTER_CONF:-}") \
		|| die "failed to resolve 2 MiB hugepage target"
	local idxs=()
	case "$target" in
		all) idxs=(0 1) ;;
		*)   idxs=("$target") ;;
	esac
	for idx in "${idxs[@]}"; do
		vm=$(vm_name "$idx")
		rinst=$(r "$vm")
		if ! incus info "$rinst" &>/dev/null 2>&1; then
			die "Instance $vm does not exist. Run '$0 create' first."
		fi
	done
	deploy_provision_cluster_hugepages "$target" "$pages" "$(r "$VM0")" "$(r "$VM1")" \
		|| die "failed to provision 2 MiB hugepages (${pages}) on target '${target}' (#18789)"
}

cmd_check_hugepages() {
	local target="${1:-all}" idx vm rinst insts=()
	case "$target" in
		0|1|all) ;;
		*) die "Usage: $0 check-hugepages [0|1|all]" ;;
	esac
	local idxs=()
	case "$target" in
		all) idxs=(0 1) ;;
		*)   idxs=("$target") ;;
	esac
	for idx in "${idxs[@]}"; do
		vm=$(vm_name "$idx")
		rinst=$(r "$vm")
		if ! incus info "$rinst" &>/dev/null 2>&1; then
			die "Instance $vm does not exist. Run '$0 create' first."
		fi
		insts+=("$rinst")
	done
	deploy_check_hugepage_backing "${insts[@]}" \
		|| die "hugepage backing preflight failed (#18789)"
}

cmd_check_sriov_vf() {
	local target="${1:-all}" idx vm rinst insts=()
	case "$target" in
		0|1|all) ;;
		*) die "Usage: $0 check-sriov-vf [0|1|all]" ;;
	esac
	local idxs=()
	case "$target" in
		all) idxs=(0 1) ;;
		*)   idxs=("$target") ;;
	esac
	for idx in "${idxs[@]}"; do
		vm=$(vm_name "$idx")
		rinst=$(r "$vm")
		if ! incus info "$rinst" &>/dev/null 2>&1; then
			die "Instance $vm does not exist. Run '$0 create' first."
		fi
		insts+=("$rinst")
	done
	deploy_check_wan_vf_vlan_zero "${insts[@]}" \
		|| die "SR-IOV WAN VF host port VLAN preflight failed (#18582)"
}

cmd_check_key_parity() {
	if [[ -n "${1:-}" ]]; then
		die "Usage: $0 check-key-parity"
	fi
	local idx vm rinst
	for idx in 0 1; do
		vm=$(vm_name "$idx")
		rinst=$(r "$vm")
		if ! incus info "$rinst" &>/dev/null 2>&1; then
			die "Instance $vm does not exist. Run '$0 create' first."
		fi
	done
	deploy_verify_key_id_parity "${CLUSTER_AUTH_KEY_FILE:-}" "$(r "$VM0")" "$(r "$VM1")" \
		|| die "5-way control-link key-ID parity preflight failed (#18991)"
}

# ── Main ─────────────────────────────────────────────────────────────

usage() {
	echo "Usage: $0 {init|create|destroy|deploy|reset-config|hugepages|check-hugepages|check-sriov-vf|check-key-parity|ssh|status|logs|journal|start|stop|restart} [args]"
	echo ""
	echo "Commands:"
	echo "  init                 Create networks and profile"
	echo "  create               Launch both VMs + test container"
	echo "  destroy              Tear down VMs + container, optionally networks/profile"
	echo "  deploy [0|1|all]     Build .deb (default; XPF_DEPLOY_FAST=1 = raw push) and cut over on VM(s) (default: all)"
	echo "  reset-config         Canonical config reset on both VMs (stop both, push conf + clear DB, staggered start, verify parity)"
	echo "  hugepages [0|1|all]  Persist + apply 2 MiB hugepage pool (/etc/sysctl.d/99-xpf-hugepages.conf) on VM(s) (default: all)"
	echo "  check-hugepages [0|1|all] Verify 2 MiB hugepage backing, /proc/meminfo, and sysctl persistence on VM(s) (default: all)"
	echo "  check-sriov-vf [0|1|all]  Verify SR-IOV WAN VF has host port vlan 0 (clean trunk) on VM(s) (default: all)"
	echo "  check-key-parity          Verify 5-way control-link key-ID parity (host, disk0/1, active0/1, #18991)"
	echo "  ssh 0|1              Shell into VM"
	echo "  status               Show all VM/container/network status"
	echo "  logs 0|1             Show recent xpfd logs for VM"
	echo "  journal 0|1          Follow xpfd logs (live) for VM"
	echo "  start [0|1|all]      Start xpfd service (default: all)"
	echo "  stop [0|1|all]       Stop xpfd service (default: all)"
	echo "  restart [0|1|all]    Restart xpfd service (default: all)"
	exit 1
}

# #1875: mutating verbs serialize via require_cluster_cell (init
# creates/deletes networks+profiles; create/destroy launch/remove
# instances; start/stop/restart flip the daemon and VRRP mastership).
# deploy locks itself inside cmd_deploy (the build stays outside the
# lock). Read-only verbs (ssh/status/logs/journal/check-hugepages/
# check-sriov-vf/check-key-parity) stay lock-free — ssh is interactive
# and must never hold the cluster lock.
case "${1:-}" in
	init)       require_cluster_cell init; cmd_init ;;
	create)     require_cluster_cell create; cmd_create ;;
	destroy)    require_cluster_cell destroy; cmd_destroy ;;
	deploy)       cmd_deploy "${2:-all}" ;;
	reset-config) require_cluster_cell reset-config; cmd_reset_config ;;
	hugepages)    require_cluster_cell hugepages "${2:-all}"; cmd_hugepages "${2:-all}" ;;
	check-hugepages) cmd_check_hugepages "${2:-all}" ;;
	check-sriov-vf)  cmd_check_sriov_vf "${2:-all}" ;;
	check-key-parity) cmd_check_key_parity "${2:-}" ;;
	ssh)          cmd_ssh "${2:-}" ;;
	status)     cmd_status ;;
	logs)       cmd_logs "${2:-}" ;;
	journal)    cmd_journal "${2:-}" ;;
	start)      require_cluster_cell start "${2:-all}"; cmd_start "${2:-all}" ;;
	stop)       require_cluster_cell stop "${2:-all}"; cmd_stop "${2:-all}" ;;
	restart)    require_cluster_cell restart "${2:-all}"; cmd_restart "${2:-all}" ;;
	*)          usage ;;
esac
