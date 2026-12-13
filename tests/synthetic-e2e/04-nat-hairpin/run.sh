#!/usr/bin/env bash
# 04-nat-hairpin: verifies both cross-interface DNAT+SNAT and same-subnet
# hairpin NAT reflection (client -> VIP -> LAN backend on same subnet).
set -euo pipefail
source "$(cd "$(dirname "$0")/.." && pwd)/lib/common.sh"

require_root_netns
require_cmd nft
setup_three_ns_router

ip -n "$NS_RTR" addr add 203.0.113.10/32 dev lo
ip netns exec "$NS_RTR" nft -f - <<'EOF'
table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		ip daddr 203.0.113.10 udp dport 8080 dnat to 10.10.2.2:8080
		ip daddr 203.0.113.10 udp dport 8081 dnat to 10.10.1.2:8081
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "eth1" masquerade
		ip saddr 10.10.1.0/24 ip daddr 10.10.1.2 udp dport 8081 snat to 10.10.1.1
	}
}
EOF

# 1. Cross-interface DNAT + masquerade SNAT (client -> VIP:8080 -> server:8080).
mk_tmpfile OUT_FILE
mk_tmpfile READY_FILE
rm -f "$READY_FILE"
ip netns exec "$NS_SRV" python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3.0)
s.bind(('10.10.2.2', 8080))
open(sys.argv[2], 'w').write('ready')
data, addr = s.recvfrom(1024)
open(sys.argv[1], 'w').write(f'{addr[0]}:{data.decode()}')
" "$OUT_FILE" "$READY_FILE" &
srv_pid=$!
track_bg "$srv_pid"
wait_for 3 test -f "$READY_FILE" || fail "DNAT backend did not become ready"

ip netns exec "$NS_CLI" python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'dnat-snat-ok', ('203.0.113.10', 8080))
"
wait "$srv_pid" || fail "DNAT+SNAT packet never arrived at backend"
grep -q "10.10.2.1:dnat-snat-ok" "$OUT_FILE" \
	|| fail "expected masqueraded src 10.10.2.1, got: $(cat "$OUT_FILE")"

# 2. Same-subnet hairpin reflection (client -> VIP:8081 -> client:8081 via router SNAT 10.10.1.1).
mk_tmpfile HAIRPIN_OUT
mk_tmpfile HAIRPIN_READY
rm -f "$HAIRPIN_READY"
ip netns exec "$NS_CLI" python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3.0)
s.bind(('10.10.1.2', 8081))
open(sys.argv[2], 'w').write('ready')
data, addr = s.recvfrom(1024)
open(sys.argv[1], 'w').write(f'{addr[0]}:{data.decode()}')
" "$HAIRPIN_OUT" "$HAIRPIN_READY" &
hp_pid=$!
track_bg "$hp_pid"
wait_for 3 test -f "$HAIRPIN_READY" || fail "hairpin listener did not become ready"

ip netns exec "$NS_CLI" python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'hairpin-ok', ('203.0.113.10', 8081))
"
wait "$hp_pid" || fail "hairpin packet never reflected back to LAN"
grep -q "10.10.1.1:hairpin-ok" "$HAIRPIN_OUT" \
	|| fail "expected hairpin SNAT src 10.10.1.1, got: $(cat "$HAIRPIN_OUT")"

pass "DNAT+SNAT and same-subnet hairpin NAT verified"
