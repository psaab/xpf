#!/usr/bin/env bash
# 06-firewall-edge-cases: verifies stateless nftables ACL drop vs permit on the
# forward path (UDP port filter + TCP SYN flag filter) across single-host netns.
set -euo pipefail
source "$(cd "$(dirname "$0")/.." && pwd)/lib/common.sh"

require_root_netns
require_cmd nft
setup_three_ns_router

ip netns exec "$NS_RTR" nft -f - <<'EOF'
table inet filter {
	chain forward {
		type filter hook forward priority 0; policy accept;
		udp dport 23 drop
		tcp dport 23 tcp flags & (syn|ack) == syn drop
	}
}
EOF

mk_tmpfile OUT_BLOCKED
mk_tmpfile OUT_ALLOWED
mk_tmpfile READY1
mk_tmpfile READY2
mk_tmpfile READY3
rm -f "$READY1" "$READY2" "$READY3"

ip netns exec "$NS_SRV" python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.6)
s.bind(('10.10.2.2', 23))
open(sys.argv[2], 'w').write('ready')
try:
    s.recvfrom(256)
    open(sys.argv[1], 'w').write('leaked')
except socket.timeout:
    open(sys.argv[1], 'w').write('dropped')
" "$OUT_BLOCKED" "$READY1" &
p1=$!
track_bg "$p1"

ip netns exec "$NS_SRV" python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
s.bind(('10.10.2.2', 5201))
open(sys.argv[2], 'w').write('ready')
data, _ = s.recvfrom(256)
open(sys.argv[1], 'w').write(data.decode())
" "$OUT_ALLOWED" "$READY2" &
p2=$!
track_bg "$p2"

# Listen on TCP port 23 so a leaked SYN would connect instead of returning
# ECONNREFUSED, and assert specifically on socket.timeout (true SYN drop).
ip netns exec "$NS_SRV" python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(1.5)
s.bind(('10.10.2.2', 23))
s.listen(4)
open(sys.argv[1], 'w').write('ready')
try:
    conn, _ = s.accept()
    conn.close()
except socket.timeout:
    pass
" "$READY3" &
p3=$!
track_bg "$p3"

wait_for 3 test -f "$READY1" || fail "blocked-port UDP listener not ready"
wait_for 3 test -f "$READY2" || fail "allowed-port UDP listener not ready"
wait_for 3 test -f "$READY3" || fail "blocked-port TCP listener not ready"

ip netns exec "$NS_CLI" python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'blocked', ('10.10.2.2', 23))
s.sendto(b'allowed-ok', ('10.10.2.2', 5201))
# Verify TCP SYN to blocked port 23 specifically times out (not ECONNREFUSED).
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t.settimeout(0.3)
try:
    t.connect(('10.10.2.2', 23))
    raise SystemExit('blocked TCP port 23 unexpectedly accepted connection')
except socket.timeout:
    pass
finally:
    t.close()
"

wait "$p1" "$p2"
[ "$(cat "$OUT_BLOCKED")" = "dropped" ] || fail "blocked UDP port 23 leaked through ACL"
[ "$(cat "$OUT_ALLOWED")" = "allowed-ok" ] || fail "permitted UDP port 5201 was dropped"

pass "stateless firewall ACL UDP + TCP-SYN deny/permit edge cases verified"
