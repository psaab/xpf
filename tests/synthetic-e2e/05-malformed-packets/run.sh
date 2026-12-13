#!/usr/bin/env bash
# 05-malformed-packets: injects bad-checksum, bad-IHL, truncated, and
# martian-source Ethernet+IPv4 frames directly on L2 (AF_PACKET) so every
# malformed frame hits the router ingress wire, and verifies zero leak while
# healthy forwarding stays intact.
set -euo pipefail
source "$(cd "$(dirname "$0")/.." && pwd)/lib/common.sh"

require_root_netns
setup_three_ns_router

CLI_MAC=$(iface_mac "$NS_CLI" eth0)
RTR_MAC=$(iface_mac "$NS_RTR" eth0)
[ -n "$CLI_MAC" ] && [ -n "$RTR_MAC" ] || fail "could not resolve veth MACs"

mk_tmpfile OUT_FILE
mk_tmpfile READY_FILE
rm -f "$READY_FILE"

ip netns exec "$NS_SRV" python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.8)
s.bind(('10.10.2.2', 5000))
open(sys.argv[2], 'w').write('ready')
got = 0
try:
    while True:
        s.recvfrom(1024)
        got += 1
except socket.timeout:
    pass
open(sys.argv[1], 'w').write(str(got))
" "$OUT_FILE" "$READY_FILE" &
srv_pid=$!
track_bg "$srv_pid"
wait_for 3 test -f "$READY_FILE" || fail "sink listener did not become ready"

for kind in bad-csum bad-ihl truncated martian-src; do
	ip netns exec "$NS_CLI" python3 "$E2E_PKTCRAFT" send-malformed-l2 \
		--iface eth0 --src-mac "$CLI_MAC" --dst-mac "$RTR_MAC" \
		--src 10.10.1.2 --dst 10.10.2.2 --kind "$kind" \
		|| fail "L2 injection failed for malformed kind=$kind"
done

wait "$srv_pid"
got=$(cat "$OUT_FILE")
[ "$got" = "0" ] || fail "malformed packets leaked to server (got=$got)"

ip netns exec "$NS_CLI" ping -c 1 -W 2 10.10.2.2 >/dev/null \
	|| fail "healthy traffic broken after malformed L2 burst"

pass "L2-injected malformed packets dropped cleanly with healthy path unaffected"
