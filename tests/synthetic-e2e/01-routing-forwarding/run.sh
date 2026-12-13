#!/usr/bin/env bash
# 01-routing-forwarding: dual-stack IPv4 + IPv6 L3 forwarding across 3 netns.
set -euo pipefail
source "$(cd "$(dirname "$0")/.." && pwd)/lib/common.sh"

require_root_netns
setup_three_ns_router

ip netns exec "$NS_CLI" ping -c 2 -W 2 10.10.2.2 >/dev/null \
	|| fail "IPv4 forwarding client -> server failed"
ip netns exec "$NS_CLI" ping -6 -c 2 -W 2 2001:db8:2::2 >/dev/null \
	|| fail "IPv6 forwarding client -> server failed"

pass "IPv4 and IPv6 L3 forwarding verified across 3-netns veth topology"
