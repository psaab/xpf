#!/usr/bin/env bash
# 03-fragments-reassembly: sends an IPv4 fragmented UDP datagram across router
# netns and verifies exact reassembled payload delivery at server netns.
set -euo pipefail
source "$(cd "$(dirname "$0")/.." && pwd)/lib/common.sh"

require_root_netns
setup_three_ns_router

MARKER="xpf-frag-reassembly-ok-$(date +%s)"
EXPECTED_PAYLOAD="${MARKER}-$(printf 'A%.0s' {1..80})"
mk_tmpfile EXPECTED_FILE
mk_tmpfile OUT_FILE
mk_tmpfile READY_FILE
rm -f "$READY_FILE"
printf '%s' "$EXPECTED_PAYLOAD" > "$EXPECTED_FILE"

ip netns exec "$NS_SRV" python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3.0)
s.bind(('10.10.2.2', 9999))
open(sys.argv[2], 'w').write('ready')
data, _ = s.recvfrom(2048)
open(sys.argv[1], 'wb').write(data)
" "$OUT_FILE" "$READY_FILE" &
srv_pid=$!
track_bg "$srv_pid"
wait_for 3 test -f "$READY_FILE" || fail "fragment receiver did not become ready"

ip netns exec "$NS_CLI" python3 "$E2E_PKTCRAFT" send-frags \
	--src 10.10.1.2 --dst 10.10.2.2 --dport 9999 --payload "$EXPECTED_PAYLOAD"

wait "$srv_pid" || fail "server did not receive reassembled fragmented datagram"
verify_exact_payload "$EXPECTED_FILE" "$OUT_FILE" || fail "reassembled payload corrupted"

pass "IPv4 fragmented datagram forwarded and reassembled intact"
