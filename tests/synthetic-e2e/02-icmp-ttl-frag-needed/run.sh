#!/usr/bin/env bash
# 02-icmp-ttl-frag-needed: verifies ICMP Time Exceeded (TTL=1) and
# ICMP Fragmentation Needed (type 3 code 4) on egress MTU boundary.
set -euo pipefail
source "$(cd "$(dirname "$0")/.." && pwd)/lib/common.sh"

require_root_netns
setup_three_ns_router

# 1. TTL=1 must elicit ICMP Time Exceeded (type 11 code 0) from router.
mk_tmpfile READY1
rm -f "$READY1"
ip netns exec "$NS_CLI" python3 "$E2E_PKTCRAFT" expect-icmp \
	--type 11 --code 0 --timeout 3 --ready-file "$READY1" &
listen_pid=$!
track_bg "$listen_pid"
wait_for 3 test -f "$READY1" || fail "ICMP listener did not become ready"
ip netns exec "$NS_CLI" python3 "$E2E_PKTCRAFT" send-malformed \
	--src 10.10.1.2 --dst 10.10.2.2 --kind ttl1
wait "$listen_pid" || fail "did not receive ICMP Time Exceeded for TTL=1"

# 2. Lower egress MTU to 1280 and send DF=1 1350-byte ping -> ICMP Frag-Needed (type 3 code 4).
ip -n "$NS_RTR" link set eth1 mtu 1280
ip -n "$NS_SRV" link set eth0 mtu 1280
mk_tmpfile READY2
rm -f "$READY2"
ip netns exec "$NS_CLI" python3 "$E2E_PKTCRAFT" expect-icmp \
	--type 3 --code 4 --timeout 3 --ready-file "$READY2" &
listen_pid=$!
track_bg "$listen_pid"
wait_for 3 test -f "$READY2" || fail "ICMP frag-needed listener did not become ready"
ip netns exec "$NS_CLI" ping -M do -s 1350 -c 1 -W 1 10.10.2.2 >/dev/null 2>&1 || true
wait "$listen_pid" || fail "did not receive ICMP Fragmentation Needed on MTU boundary"

pass "ICMP Time Exceeded and Fragmentation Needed verified"
