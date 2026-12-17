#!/usr/bin/env bash
# common.sh: shared netns/veth Linux-kernel fixture helpers (non-xpf baseline; #20427).
# Configures plain Linux kernel IPv4/IPv6 forwarding; starts no xpf component.
set -euo pipefail

E2E_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export E2E_PKTCRAFT="$E2E_ROOT/lib/pktcraft.py"
E2E_PREFIX="xpf-e2e-$$"
declare -a E2E_NS_LIST=()
declare -a E2E_BG_PIDS=()
declare -a E2E_TMP_FILES=()

skip() {
	echo "SKIP: $*" >&2
	exit 77
}

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

pass() {
	echo "PASS: $*"
}

# verify_exact_payload compares expected vs received files byte-for-byte (#20870).
verify_exact_payload() {
	local expected_file=$1
	local actual_file=$2
	cmp -s "$expected_file" "$actual_file"
}

require_root_netns() {
	if [ "$(id -u)" -ne 0 ]; then
		skip "requires root/CAP_NET_ADMIN for netns+veth"
	fi
	if [ "${XPF_SYNTHETIC_E2E_ISOLATED:-0}" != "1" ]; then
		fail "refusing live netns execution outside runlab.sh unshare isolation"
	fi
	command -v ip >/dev/null 2>&1 || skip "iproute2 (ip) not installed"
	command -v python3 >/dev/null 2>&1 || skip "python3 not installed"
}

require_cmd() {
	command -v "$1" >/dev/null 2>&1 || skip "missing required command: $1"
}

track_bg() {
	E2E_BG_PIDS+=("$1")
}

mk_tmpfile() {
	local var_name=$1
	local path
	path=$(mktemp)
	E2E_TMP_FILES+=("$path")
	printf -v "$var_name" '%s' "$path"
}

cleanup_lab() {
	local pid ns f
	for pid in "${E2E_BG_PIDS[@]:-}"; do
		[ -n "$pid" ] && kill "$pid" 2>/dev/null || true
	done
	for pid in "${E2E_BG_PIDS[@]:-}"; do
		[ -n "$pid" ] && wait "$pid" 2>/dev/null || true
	done
	for ns in "${E2E_NS_LIST[@]:-}"; do
		[ -n "$ns" ] && ip netns del "$ns" 2>/dev/null || true
	done
	for f in "${E2E_TMP_FILES[@]:-}"; do
		[ -n "$f" ] && rm -f "$f" 2>/dev/null || true
	done
}
trap cleanup_lab EXIT

# mk_ns <var_name> <short_name>: creates a netns and records it directly in
# E2E_NS_LIST (no subshell, so cleanup_lab always tears down every namespace).
mk_ns() {
	local var_name=$1
	local short=$2
	local full="${E2E_PREFIX}-${short}"
	ip netns add "$full"
	ip -n "$full" link set lo up
	E2E_NS_LIST+=("$full")
	printf -v "$var_name" '%s' "$full"
}

# mk_veth creates the veth pair directly between ns_a and ns_b without ever
# placing an interface in the outer/host network namespace.
mk_veth() {
	local ns_a=$1 dev_a=$2 ns_b=$3 dev_b=$4
	ip -n "$ns_a" link add "$dev_a" type veth peer name "$dev_b" netns "$ns_b"
	ip -n "$ns_a" link set "$dev_a" up
	ip -n "$ns_b" link set "$dev_b" up
}

wait_for() {
	local timeout_s=$1; shift
	local deadline=$((SECONDS + timeout_s))
	while [ "$SECONDS" -lt "$deadline" ]; do
		if "$@" >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.05
	done
	return 1
}

iface_mac() {
	local ns=$1 dev=$2
	ip -n "$ns" -o link show dev "$dev" | awk '{for(i=1;i<=NF;i++) if($i=="link/ether") print $(i+1)}'
}

# setup_three_ns_router creates client <-> router <-> server topology:
#   client (10.10.1.2/24, 2001:db8:1::2/64) <-> router (10.10.1.1/24 & 10.10.2.1/24) <-> server (10.10.2.2/24, 2001:db8:2::2/64)
setup_three_ns_router() {
	mk_ns NS_CLI cli
	mk_ns NS_RTR rtr
	mk_ns NS_SRV srv

	mk_veth "$NS_CLI" eth0 "$NS_RTR" eth0
	mk_veth "$NS_RTR" eth1 "$NS_SRV" eth0

	ip -n "$NS_CLI" addr add 10.10.1.2/24 dev eth0
	ip -n "$NS_CLI" -6 addr add 2001:db8:1::2/64 dev eth0 nodad
	ip -n "$NS_CLI" route add default via 10.10.1.1
	ip -n "$NS_CLI" -6 route add default via 2001:db8:1::1

	ip -n "$NS_RTR" addr add 10.10.1.1/24 dev eth0
	ip -n "$NS_RTR" -6 addr add 2001:db8:1::1/64 dev eth0 nodad
	ip -n "$NS_RTR" addr add 10.10.2.1/24 dev eth1
	ip -n "$NS_RTR" -6 addr add 2001:db8:2::1/64 dev eth1 nodad
	ip netns exec "$NS_RTR" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

	ip -n "$NS_SRV" addr add 10.10.2.2/24 dev eth0
	ip -n "$NS_SRV" -6 addr add 2001:db8:2::2/64 dev eth0 nodad
	ip -n "$NS_SRV" route add default via 10.10.2.1
	ip -n "$NS_SRV" -6 route add default via 2001:db8:2::1
}
