#!/usr/bin/env bash
# shellcheck shell=bash
#
# wire-gate-hermetic-selftest.sh — the #11056 hermetic legs of the three
# zero-ledger-row wire gates (wire_policy_deny, wire_hostinbound_deny,
# wire_appmatch_twins).
#
# The live legs of those gates need the loss userspace cluster and are
# operator-held (issue #11056 triage 2026-09-27 / 2026-10-09). Until they
# run, everything about the gates that is CODE is proven HERE, hermetically:
#
#   Part A (always, no privileges, seconds):
#     A1  the capture REDUCTION functions count real tcpdump text exactly
#         (committed transcripts under test/fixtures/wire/, produced by the
#         real probes + real tcpdump; see each file's header);
#     A2  the reductions reject near-misses: a prefix port, an over-long
#         port, a reply FROM a service port (vs frames TO it), corruption on
#         a transport the gate did not filter for;
#     A3  the gates' own --fixture modes turn the real measured transcripts
#         into the verdicts the runs produced (PASS / leak-FAIL / exposed-
#         FAIL / capture-blind VOID);
#     A4  the §2 floors bind on REAL captures: an exact, healthy but small
#         capture cannot PASS — the verdict is VOID under-sampled, so a
#         green row can never be manufactured from a thin excerpt.
#
#   Part B (root + netns + tcpdump + nft + ethtool; skipped with a printed
#   reason otherwise): rebuilds the measurements live in an isolated 3-netns
#   veth topology — prober --nft-forward-drop--> sink/capture — using the
#   real wire_probe_burst.py / wire_tcp_accept.py, the gates' tcpdump flag
#   sets and the gate burst sizes, then feeds the SAME reduction functions
#   and verdict cores. The committed Part-A transcripts were produced by
#   exactly this pipeline (docs/log/11056.md records the run).
#
# Nothing here proves the DUT enforces policy on the wire; that is the live
# leg and it stays owed to the operator. What this proves is that everything
# AROUND the DUT — probe accounting, capture reduction, floors, verdicts, and
# their falsifiability in BOTH directions — is correct, so the operator's run
# measures the thing it claims.
#
# Exit: 0 all cells green, 1 any cell failed, 77 nothing could run.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/wire-gate-lib.sh
source "${SCRIPT_DIR}/wire-gate-lib.sh"

FIXDIR="$(cd "$SCRIPT_DIR/../../test/fixtures/wire" && pwd)"
PROBE="${SCRIPT_DIR}/wire_probe_burst.py"
ACCEPT="${SCRIPT_DIR}/wire_tcp_accept.py"

LIVE=auto
for arg in "$@"; do
	case "$arg" in
	--live-only) LIVE=only ;;
	--no-live) LIVE=no ;;
	-h | --help) sed -n '1,40p' "$0"; exit 0 ;;
	*) echo "unknown flag: $arg" >&2; exit 2 ;;
	esac
done

PASS=0
FAIL=0
SKIP=0

A0_DIR=""
A2_DIR=""
A5_DIR=""
B_DIR=""
B_NETNS_ACTIVE=0
wire_hermetic_cleanup() {
	if ((B_NETNS_ACTIVE)); then
		B_NETNS_ACTIVE=0
		if declare -F wire_hermetic_teardown >/dev/null 2>&1; then
			wire_hermetic_teardown
		fi
	fi
	if [[ -n "$A0_DIR" ]]; then rm -rf "$A0_DIR"; A0_DIR=""; fi
	if [[ -n "$A2_DIR" ]]; then rm -rf "$A2_DIR"; A2_DIR=""; fi
	if [[ -n "$A5_DIR" ]]; then rm -rf "$A5_DIR"; A5_DIR=""; fi
	if [[ -n "$B_DIR" ]]; then rm -rf "$B_DIR"; B_DIR=""; fi
}
trap wire_hermetic_cleanup EXIT
trap 'wire_hermetic_cleanup; exit 130' INT
trap 'wire_hermetic_cleanup; exit 143' TERM

cell() { # cell <want> <label> — rc 0 iff want matches
	local want="$1" label="$2"
	if [[ "$3" == "$want" ]]; then
		echo "  PASS  $label"
		PASS=$((PASS + 1))
	else
		echo "  FAIL  $label (want $want, got '$3')"
		FAIL=$((FAIL + 1))
	fi
}
skip_cell() {
	echo "  SKIP  $1"
	SKIP=$((SKIP + 1))
}

# ── Part A0: probe accounting on loopback (unprivileged) ──────────────
#
# The OFFERED counts every wire verdict floors come from the probe scripts'
# SENT lines, and the #10029 control leg reads wire_tcp_accept.py's ACCEPTED
# count. A probe that under-reports turns a full burst into a VOID; one that
# over-reports fakes the floor. Loopback is lossless, so offered MUST equal
# what the sink observes — no capture or privileges needed.
echo "=== A0: probe SENT accounting against loopback sinks ==="
if ! command -v python3 >/dev/null 2>&1; then
	skip_cell "probe accounting: python3 not installed"
else
	# #16477: create the pinned parent on clean runners; fail loudly.
	if [[ -z "${TMPDIR:-}" ]]; then mkdir -p /var/worktrees/.cache/tmpdir; fi
	A0_DIR="$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-a0.XXXXXX")" \
		|| { echo "FATAL: cannot create work dir under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }
	[[ -n "$A0_DIR" && -d "$A0_DIR" ]] || { echo "FATAL: work dir not created: '$A0_DIR'" >&2; exit 2; }
	UP1=$((51000 + $$ % 4000))
	UP2=$((UP1 + 1))
	python3 - "$UP1" "$UP2" >"$A0_DIR/sink.out" 2>"$A0_DIR/sink.err" <<'PYEOF' &
import socket, sys, time
p1, p2 = int(sys.argv[1]), int(sys.argv[2])
s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s1.bind(("127.0.0.1", p1)); s2.bind(("127.0.0.1", p2))
except OSError as exc:
    print("BINDFAIL %s" % exc); sys.exit(3)
print("READY", flush=True)
deadline = time.time() + 8
for s in (s1, s2):
    s.settimeout(0.5)
n1 = n2 = 0
while time.time() < deadline:
    for s, which in ((s1, 1), (s2, 2)):
        try:
            s.recvfrom(2048)
            if which == 1: n1 += 1
            else: n2 += 1
        except socket.timeout:
            pass
print("SINK %d %d" % (n1, n2), flush=True)
PYEOF
	A0_SINK=$!
	for _ in $(seq 50); do
		grep -q '^READY$' "$A0_DIR/sink.out" 2>/dev/null && break
		grep -q '^BINDFAIL' "$A0_DIR/sink.err" "$A0_DIR/sink.out" 2>/dev/null && break
		sleep 0.1
	done
	if grep -q '^BINDFAIL' "$A0_DIR/sink.err" "$A0_DIR/sink.out" 2>/dev/null; then
		skip_cell "probe accounting: loopback ports $UP1/$UP2 unavailable"
	else
		sent=$(python3 "$PROBE" --dst 127.0.0.1 --probe-port "$UP1" --control-port "$UP2" --count 20 --rate 400 2>/dev/null | grep '^SENT')
		wait "$A0_SINK" 2>/dev/null || true
		sink=$(grep -E '^SINK [0-9]+ [0-9]+$' "$A0_DIR/sink.out" | tail -1)
		s1n=$(awk '{print $2}' <<<"$sink")
		s2n=$(awk '{print $3}' <<<"$sink")
		cell "SENT probe=20 control=20" "probe/control SENT line reports the offered burst" "$sent"
		cell 20 "the udp sink observes every probe datagram (loopback is lossless)" "${s1n:-none}"
		cell 20 "the udp sink observes every control datagram" "${s2n:-none}"
	fi

	# TCP legs: established AND refused both count as offered (#9531 twins
	# semantics); the acceptor counts completed handshakes.
	TP=$((UP1 + 100))
	python3 "$ACCEPT" --port "$TP" --duration 4 >"$A0_DIR/acc.out" 2>&1 &
	A0_ACC=$!
	for _ in $(seq 50); do grep -q '^LISTENING' "$A0_DIR/acc.out" 2>/dev/null && break; sleep 0.1; done
	if ! grep -q '^LISTENING' "$A0_DIR/acc.out" 2>/dev/null; then
		skip_cell "tcp-leg accounting: loopback port $TP unavailable"
	else
		tsent_full=$(python3 "$PROBE" --dst 127.0.0.1 --tcp-timeout 1 --tcp-leg "$TP:5" --tcp-leg "$((TP + 1)):5" 2>&1 || true)
		tsent=$(grep '^SENT' <<<"$tsent_full" || true)
		wait "$A0_ACC" 2>/dev/null || true
		acc=$(grep -E '^ACCEPTED [0-9]+$' "$A0_DIR/acc.out" | tail -1)
		accn=$(awk '{print $2}' <<<"$acc")
		cell "SENT tcplegs=$TP=5,$((TP + 1))=5" "established AND refused connects both count as offered" "$tsent"
		cell 5 "the acceptor completed every offered handshake" "${accn:-none}"
		cell 5 "wire_parse_tcpleg extracts first live --tcp-leg port ($TP) from combined stdout/stderr (#19431)" \
			"$(wire_parse_tcpleg "$tsent_full" "$TP")"
		cell 5 "wire_parse_tcpleg extracts second live --tcp-leg port ($((TP + 1))) (#19431)" \
			"$(wire_parse_tcpleg "$tsent_full" "$((TP + 1))")"
		cell 0 "wire_parse_tcpleg rejects port prefix (${TP%?}) on live output (#19431)" \
			"$(wire_parse_tcpleg "$tsent_full" "${TP%?}")"
	fi
	rm -rf "$A0_DIR"; A0_DIR=""
fi

# ── Part A1: reductions over the committed real captures ─────────────
echo "=== A1: capture reductions over committed real tcpdump transcripts ==="

cell 0 "drop-direction capture counts ZERO probe frames" \
	"$(wire_count_dst_frames "$FIXDIR/capture-udp-dropped.txt" 54901)"
cell 30 "drop-direction capture counts the control frames" \
	"$(wire_count_dst_frames "$FIXDIR/capture-udp-dropped.txt" 54902)"
cell 0 "drop-direction capture has no corruption" \
	"$(wire_count_bad_cksum "$FIXDIR/capture-udp-dropped.txt" 'udp|ip')"
cell 20 "leak-direction capture counts the leaked probe frames" \
	"$(wire_count_dst_frames "$FIXDIR/capture-udp-leaked.txt" 54901)"
cell 20 "leak-direction capture counts the control frames" \
	"$(wire_count_dst_frames "$FIXDIR/capture-udp-leaked.txt" 54902)"
cell 25 "corruption annotations count under the UDP gate's alternation" \
	"$(wire_count_bad_cksum "$FIXDIR/capture-udp-badcksum.txt" 'udp|ip')"
cell 15 "deny-direction capture counts netconf SYN-ACK replies" \
	"$(wire_count_flag_replies "$FIXDIR/capture-tcp-replies-deny.txt" 830 'S\.')"
cell 0 "deny-direction capture counts ZERO ssh completed handshakes" \
	"$(wire_count_flag_replies "$FIXDIR/capture-tcp-replies-deny.txt" 22 'S\.')"
cell 0 "deny-direction capture counts ZERO https refusals" \
	"$(wire_count_flag_replies "$FIXDIR/capture-tcp-replies-deny.txt" 443 'R')"
cell 15 "deny-direction capture still SAW the offered ssh SYNs" \
	"$(wire_count_dst_frames "$FIXDIR/capture-tcp-replies-deny.txt" 22)"
cell 15 "exposed-direction capture counts ssh SYN-ACK replies" \
	"$(wire_count_flag_replies "$FIXDIR/capture-tcp-replies-exposed.txt" 22 'S\.')"
cell 15 "exposed-direction capture counts https RST refusals" \
	"$(wire_count_flag_replies "$FIXDIR/capture-tcp-replies-exposed.txt" 443 'R')"
cell 12 "twins capture counts tcp/80 frames" \
	"$(wire_count_dst_frames "$FIXDIR/capture-twins-narrowed.txt" 80)"
cell 12 "twins capture counts udp/53 frames" \
	"$(wire_count_dst_frames "$FIXDIR/capture-twins-narrowed.txt" 53)"
cell 0 "twins capture counts ZERO tcp/8080 frames (narrowed)" \
	"$(wire_count_dst_frames "$FIXDIR/capture-twins-narrowed.txt" 8080)"
cell 0 "twins capture counts ZERO udp/5353 frames (narrowed)" \
	"$(wire_count_dst_frames "$FIXDIR/capture-twins-narrowed.txt" 5353)"
cell 12 "widened capture counts the leaked tcp/8080 twin" \
	"$(wire_count_dst_frames "$FIXDIR/capture-twins-widened.txt" 8080)"
cell 12 "widened capture counts the leaked udp/5353 twin" \
	"$(wire_count_dst_frames "$FIXDIR/capture-twins-widened.txt" 5353)"

# ── Part A2: the reductions reject near-misses ────────────────────────
echo "=== A2: near-miss rejection ==="
cell 0 "a PREFIX of the probe port matches nothing (5490)" \
	"$(wire_count_dst_frames "$FIXDIR/capture-udp-leaked.txt" 5490)"
cell 0 "an EXTENSION of the probe port matches nothing (549011)" \
	"$(wire_count_dst_frames "$FIXDIR/capture-udp-leaked.txt" 549011)"
cell 0 "replies FROM the netconf port are not frames TO it" \
	"$(wire_count_dst_frames "$FIXDIR/capture-tcp-replies-deny.txt" 830)"
cell 0 "the prober's outbound SYN is not a reply from the service port" \
	"$(wire_count_flag_replies "$FIXDIR/capture-tcp-replies-deny.txt" 22 'S')"
cell 0 "UDP corruption does not count under the TCP gate's alternation" \
	"$(wire_count_bad_cksum "$FIXDIR/capture-udp-badcksum.txt" 'tcp|ip')"
cell 0 "a missing capture file reduces to zero, not garbage" \
	"$(wire_count_dst_frames "$FIXDIR/no-such-file.txt" 80)"

# ── Part A2b: real tcpdump bad-checksum oracle (#19551) ───────────────
echo "=== A2b: checksum oracle across real tcpdump IPv4/UDP/TCP/ICMP/ICMPv6 formats ==="
if [[ -z "${TMPDIR:-}" ]]; then mkdir -p /var/worktrees/.cache/tmpdir; fi
A2_DIR="$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-cksum.XXXXXX")" \
	|| { echo "FATAL: cannot create work dir under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }

cat >"$A2_DIR/clean.txt" <<'EOF'
# comment line mentioning , bad cksum 1348 (->1349)! and cksum 0xff9b (incorrect -> 0xff64)
1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto UDP (17), length 92)
    10.9.0.1.40000 > 10.9.1.2.54901: [udp sum ok] UDP, length 64
1792011157.000001 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto UDP (17), length 36)
    10.9.0.1.40000 > 10.9.1.2.54901: [no cksum] UDP, length 8
1792011157.000002 IP6 (hlim 64, next-header UDP (17), payload length 72) 2001:db8::1.40000 > 2001:db8::2.54901: [udp sum ok] UDP, length 64
1792011157.000003 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto TCP (6), length 40)
    10.9.0.1.40000 > 10.9.1.2.80: Flags [S], cksum 0xff64 (correct), seq 1000, win 64240, length 0
1792011157.000004 IP6 (hlim 64, next-header TCP (6), payload length 20) 2001:db8::1.40000 > 2001:db8::2.80: Flags [S], cksum 0xb904 (correct), seq 1000, win 64240, length 0
1792011157.000005 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto ICMP (1), length 44)
    10.9.0.1 > 10.9.1.2: ICMP echo request, id 1, seq 1, length 24
1792011157.000006 IP6 (hlim 64, next-header ICMPv6 (58), payload length 24) 2001:db8::1 > 2001:db8::2: [icmp6 sum ok] ICMP6, echo request, id 1, seq 1
1792011157.000007 IP (tos 0x0, ttl 1, id 4661, offset 0, flags [none], proto PIM (103), length 54)
    10.9.0.1 > 224.0.0.13: PIMv2, length 34, Hello, cksum 0x1234 (incorrect)
EOF

cat >"$A2_DIR/bad-ip.txt" <<'EOF'
1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto UDP (17), length 92, bad cksum 1348 (->1349)!)
    10.9.0.1.40000 > 10.9.1.2.54901: [udp sum ok] UDP, length 64
1792011157.000001 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto TCP (6), length 40, bad cksum 1389 (->1388)!)
    10.9.0.1.40000 > 10.9.1.2.80: Flags [S], cksum 0xff64 (correct), seq 1000, win 64240, length 0
EOF

cat >"$A2_DIR/bad-tcp.txt" <<'EOF'
1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto TCP (6), length 40)
    10.9.0.1.40000 > 10.9.1.2.80: Flags [S], cksum 0xff9b (incorrect -> 0xff64), seq 1000, win 64240, length 0
1792011157.000001 IP6 (hlim 64, next-header TCP (6), payload length 20) 2001:db8::1.40000 > 2001:db8::2.80: Flags [S], cksum 0xb9fb (incorrect -> 0xb904), seq 1000, win 64240, length 0
EOF

cat >"$A2_DIR/bad-udp.txt" <<'EOF'
1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto UDP (17), length 92)
    10.9.0.1.40000 > 10.9.1.2.54901: [bad udp cksum 0x4f94 -> 0x4f6b!] UDP, length 64
1792011157.000001 IP6 (hlim 64, next-header UDP (17), payload length 72) 2001:db8::1.40000 > 2001:db8::2.54901: [bad udp cksum 0x09f4 -> 0x090b!] UDP, length 64
1792011157.000002 IP6 (hlim 64, next-header UDP (17), payload length 16) 2001:db8::1.40000 > 2001:db8::2.54901: [bad udp cksum 0x0000 -> 0x2c9e!] UDP, length 8
EOF

cat >"$A2_DIR/bad-icmp.txt" <<'EOF'
1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto ICMP (1), length 44)
    10.9.0.1 > 10.9.1.2: ICMP echo request, id 1, seq 1, length 24 (wrong icmp cksum d0c5 (->d03a)!)
1792011157.000001 IP6 (hlim 64, next-header ICMPv6 (58), payload length 24) 2001:db8::1 > 2001:db8::2: [bad icmp6 cksum 0xfa8d -> 0xfa72!] ICMP6, echo request, id 1, seq 1
EOF

cat >"$A2_DIR/bad-both.txt" <<'EOF'
1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto TCP (6), length 40, bad cksum 1389 (->1388)!)
    10.9.0.1.40000 > 10.9.1.2.80: Flags [S], cksum 0xff9b (incorrect -> 0xff64), seq 1000, win 64240, length 0
1792011157.000001 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto UDP (17), length 92, bad cksum 1348 (->1349)!)
    10.9.0.1.40000 > 10.9.1.2.54901: [bad udp cksum 0x4f94 -> 0x4f6b!] UDP, length 64
EOF

cell 0 "clean IPv4/IPv6 capture (+ comment + non-TCP PIMv2 cksum) scores 0 under udp|ip|tcp|icmp|icmp6" \
	"$(wire_count_bad_cksum "$A2_DIR/clean.txt" 'udp|ip|tcp|icmp|icmp6')"
cell 2 "bad IPv4 header (, bad cksum ...!) caught by ip" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-ip.txt" 'ip')"
cell 2 "bad IPv4 header caught by udp|ip" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-ip.txt" 'udp|ip')"
cell 2 "bad IPv4 header caught by tcp|ip" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-ip.txt" 'tcp|ip')"
cell 0 "bad IPv4 header NOT falsely matched as tcp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-ip.txt" 'tcp')"
cell 0 "bad IPv4 header NOT falsely matched as udp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-ip.txt" 'udp')"
cell 2 "bad IPv4/IPv6 TCP (cksum 0x... (incorrect -> 0x...)) caught by tcp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-tcp.txt" 'tcp')"
cell 2 "bad TCP caught by tcp|ip" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-tcp.txt" 'tcp|ip')"
cell 2 "bad TCP caught by udp|ip|tcp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-tcp.txt" 'udp|ip|tcp')"
cell 0 "bad TCP NOT falsely matched as ip or udp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-tcp.txt" 'udp|ip')"
cell 3 "bad IPv4/IPv6 UDP ([bad udp cksum ...]) caught by udp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-udp.txt" 'udp')"
cell 3 "bad UDP caught by udp|ip" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-udp.txt" 'udp|ip')"
cell 3 "bad UDP caught by udp|ip|tcp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-udp.txt" 'udp|ip|tcp')"
cell 0 "bad UDP NOT falsely matched as ip or tcp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-udp.txt" 'tcp|ip')"
cell 1 "bad ICMPv4 ((wrong icmp cksum ...!)) caught by icmp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-icmp.txt" 'icmp')"
cell 1 "bad ICMPv6 ([bad icmp6 cksum ...!]) caught by icmp6" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-icmp.txt" 'icmp6')"
cell 0 "bad ICMP/ICMPv6 NOT falsely matched by udp|ip|tcp" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-icmp.txt" 'udp|ip|tcp')"
cell 2 "dual-corrupted IPv4+TCP and IPv4+UDP: ip counts both IPv4 headers" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-both.txt" 'ip')"
cell 1 "dual-corrupted IPv4+TCP and IPv4+UDP: tcp counts only the TCP line" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-both.txt" 'tcp')"
cell 1 "dual-corrupted IPv4+TCP and IPv4+UDP: udp counts only the UDP line" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-both.txt" 'udp')"
cell 3 "dual-corrupted IPv4+TCP and IPv4+UDP: tcp|ip counts 2 IPv4 + 1 TCP" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-both.txt" 'tcp|ip')"
cell 3 "dual-corrupted IPv4+TCP and IPv4+UDP: udp|ip counts 2 IPv4 + 1 UDP" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-both.txt" 'udp|ip')"
cell 4 "dual-corrupted IPv4+TCP and IPv4+UDP: udp|ip|tcp counts all 4 corruptions" \
	"$(wire_count_bad_cksum "$A2_DIR/bad-both.txt" 'udp|ip|tcp')"

# Unprivileged real-tcpdump pcap verification: proves the installed tcpdump
# binary emits strings that wire_count_bad_cksum matches (no root/netns needed).
if command -v python3 >/dev/null 2>&1 && command -v tcpdump >/dev/null 2>&1; then
	if ! python3 - "$A2_DIR" 2>"$A2_DIR/gen.err" <<'PYEOF'
import os, socket, struct, sys

out_dir = sys.argv[1]

def cksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum((data[i] << 8) | data[i + 1] for i in range(0, len(data), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def eth(etype: int) -> bytes:
    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01" + struct.pack("!H", etype)

def ipv4(src: str, dst: str, proto: int, payload: bytes, bad_ip: bool = False) -> bytes:
    sb, db = socket.inet_aton(src), socket.inet_aton(dst)
    h0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, 0x4000, 64, proto, 0, sb, db)
    c = cksum16(h0) ^ (1 if bad_ip else 0)
    return eth(0x0800) + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, 0x4000, 64, proto, c, sb, db) + payload

def ipv6(src: str, dst: str, nxt: int, payload: bytes) -> bytes:
    sb, db = socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)
    return eth(0x86DD) + struct.pack("!IHBB16s16s", 0x60000000, len(payload), nxt, 64, sb, db) + payload

def udp(src: str, dst: str, sp: int, dp: int, data: bytes, v6: bool = False, bad: bool = False) -> bytes:
    ulen = 8 + len(data)
    h0 = struct.pack("!HHHH", sp, dp, ulen, 0)
    pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + struct.pack("!I3xB", ulen, 17)) if v6 else (socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 17, ulen))
    c = cksum16(pseudo + h0 + data) or 0xFFFF
    if bad:
        c ^= 0x00FF
    return struct.pack("!HHHH", sp, dp, ulen, c) + data

def tcp(src: str, dst: str, sp: int, dp: int, v6: bool = False, bad: bool = False) -> bytes:
    h0 = struct.pack("!HHIIBBHHH", sp, dp, 1000, 0, 5 << 4, 0x02, 64240, 0, 0)
    pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + struct.pack("!I3xB", len(h0), 6)) if v6 else (socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(h0)))
    c = cksum16(pseudo + h0) ^ (0x00FF if bad else 0)
    return struct.pack("!HHIIBBHHH", sp, dp, 1000, 0, 5 << 4, 0x02, 64240, c, 0)

def icmp4(bad: bool = False) -> bytes:
    body = b"icmp4-selftest!!"
    h0 = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + body
    c = cksum16(h0) ^ (0x00FF if bad else 0)
    return struct.pack("!BBHHH", 8, 0, c, 1, 1) + body

def icmp6(src: str, dst: str, bad: bool = False) -> bytes:
    body = b"icmp6-selftest!!"
    h0 = struct.pack("!BBHHH", 128, 0, 0, 1, 1) + body
    pseudo = socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + struct.pack("!I3xB", len(h0), 58)
    c = cksum16(pseudo + h0) ^ (0x00FF if bad else 0)
    return struct.pack("!BBHHH", 128, 0, c, 1, 1) + body

def write_pcap(name: str, frames):
    with open(os.path.join(out_dir, name), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", 1792011157, i * 1000, len(fr), len(fr)))
            f.write(fr)

write_pcap("real-clean.pcap", [
    ipv4("10.9.0.1", "10.9.1.2", 17, udp("10.9.0.1", "10.9.1.2", 40000, 54901, b"A" * 64)),
    ipv6("2001:db8::1", "2001:db8::2", 17, udp("2001:db8::1", "2001:db8::2", 40000, 54901, b"A" * 64, v6=True)),
    ipv4("10.9.0.1", "10.9.1.2", 6, tcp("10.9.0.1", "10.9.1.2", 40000, 80)),
    ipv6("2001:db8::1", "2001:db8::2", 6, tcp("2001:db8::1", "2001:db8::2", 40000, 80, v6=True)),
    ipv4("10.9.0.1", "10.9.1.2", 1, icmp4()),
    ipv6("2001:db8::1", "2001:db8::2", 58, icmp6("2001:db8::1", "2001:db8::2")),
])
write_pcap("real-bad-ip.pcap", [
    ipv4("10.9.0.1", "10.9.1.2", 17, udp("10.9.0.1", "10.9.1.2", 40000, 54901, b"A" * 64), bad_ip=True),
])
write_pcap("real-bad-tcp.pcap", [
    ipv4("10.9.0.1", "10.9.1.2", 6, tcp("10.9.0.1", "10.9.1.2", 40000, 80, bad=True)),
    ipv6("2001:db8::1", "2001:db8::2", 6, tcp("2001:db8::1", "2001:db8::2", 40000, 80, v6=True, bad=True)),
])
write_pcap("real-bad-udp.pcap", [
    ipv4("10.9.0.1", "10.9.1.2", 17, udp("10.9.0.1", "10.9.1.2", 40000, 54901, b"A" * 64, bad=True)),
    ipv6("2001:db8::1", "2001:db8::2", 17, udp("2001:db8::1", "2001:db8::2", 40000, 54901, b"A" * 64, v6=True, bad=True)),
])
write_pcap("real-bad-icmp.pcap", [
    ipv4("10.9.0.1", "10.9.1.2", 1, icmp4(bad=True)),
    ipv6("2001:db8::1", "2001:db8::2", 58, icmp6("2001:db8::1", "2001:db8::2", bad=True)),
])
write_pcap("real-bad-both.pcap", [
    ipv4("10.9.0.1", "10.9.1.2", 6, tcp("10.9.0.1", "10.9.1.2", 40000, 80, bad=True), bad_ip=True),
])
PYEOF
	then
		echo "  FAIL  real tcpdump pcap generator exited non-zero: $(cat "$A2_DIR/gen.err")"
		FAIL=$((FAIL + 1))
	else
		tcpdump_ok=1
		for stem in real-clean real-bad-ip real-bad-tcp real-bad-udp real-bad-icmp real-bad-both; do
			if ! tcpdump -nn -tt -vv -s 0 -r "$A2_DIR/${stem}.pcap" >"$A2_DIR/${stem}.txt" 2>"$A2_DIR/${stem}.err" || [[ ! -s "$A2_DIR/${stem}.txt" ]]; then
				echo "  FAIL  tcpdump -r failed or produced empty output for ${stem}.pcap: $(cat "$A2_DIR/${stem}.err")"
				FAIL=$((FAIL + 1))
				tcpdump_ok=0
			fi
		done
		if ((tcpdump_ok)); then
			# Guard against vacuous PASS: assert tcpdump actually decoded every
			# packet and emitted the real checksum verification/error tokens.
			cell 2 "real-clean.txt decoded both IPv4/IPv6 UDP [udp sum ok] markers" \
				"$(grep -cF '[udp sum ok]' "$A2_DIR/real-clean.txt" || true)"
			cell 2 "real-clean.txt decoded both IPv4/IPv6 TCP (correct) markers" \
				"$(grep -cE 'Flags \[[^]]*\], cksum 0x[0-9a-f]+ \(correct\)' "$A2_DIR/real-clean.txt" || true)"
			cell 1 "real-clean.txt decoded IPv4 ICMP echo request" \
				"$(grep -cF 'ICMP echo request' "$A2_DIR/real-clean.txt" || true)"
			cell 1 "real-clean.txt decoded IPv6 [icmp6 sum ok] marker" \
				"$(grep -cF '[icmp6 sum ok]' "$A2_DIR/real-clean.txt" || true)"
			cell 1 "real-bad-ip.txt emitted real IPv4 ', bad cksum' token" \
				"$(grep -cE ', bad cksum [0-9a-f]+ \(->[0-9a-f]+\)!' "$A2_DIR/real-bad-ip.txt" || true)"
			cell 2 "real-bad-tcp.txt emitted real TCP '(incorrect -> 0x...)' tokens" \
				"$(grep -cE 'Flags \[[^]]*\], cksum 0x[0-9a-f]+ \(incorrect -> 0x[0-9a-f]+\)' "$A2_DIR/real-bad-tcp.txt" || true)"
			cell 2 "real-bad-udp.txt emitted real '[bad udp cksum ...!]' tokens" \
				"$(grep -cE '\[bad udp cksum 0x[0-9a-f]+ -> 0x[0-9a-f]+!\]' "$A2_DIR/real-bad-udp.txt" || true)"
			cell 1 "real-bad-icmp.txt emitted real '(wrong icmp cksum ...!)' token" \
				"$(grep -cE '\(wrong icmp cksum [0-9a-f]+ \(->[0-9a-f]+\)!\)' "$A2_DIR/real-bad-icmp.txt" || true)"
			cell 1 "real-bad-icmp.txt emitted real '[bad icmp6 cksum ...!]' token" \
				"$(grep -cE '\[bad icmp6 cksum 0x[0-9a-f]+ -> 0x[0-9a-f]+!\]' "$A2_DIR/real-bad-icmp.txt" || true)"
			cell 0 "real tcpdump -vv on valid IPv4/IPv6 UDP/TCP/ICMP/ICMPv6 pcap scores 0" \
				"$(wire_count_bad_cksum "$A2_DIR/real-clean.txt" 'udp|ip|tcp|icmp|icmp6')"
			cell 1 "real tcpdump -vv bad IPv4 header pcap caught by ip" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-ip.txt" 'ip')"
			cell 0 "real tcpdump -vv bad IPv4 header pcap NOT matched by udp|tcp" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-ip.txt" 'udp|tcp')"
			cell 2 "real tcpdump -vv bad IPv4+IPv6 TCP pcap caught by tcp|ip" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-tcp.txt" 'tcp|ip')"
			cell 0 "real tcpdump -vv bad TCP pcap NOT matched by udp|ip" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-tcp.txt" 'udp|ip')"
			cell 2 "real tcpdump -vv bad IPv4+IPv6 UDP pcap caught by udp|ip" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-udp.txt" 'udp|ip')"
			cell 0 "real tcpdump -vv bad UDP pcap NOT matched by tcp|ip" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-udp.txt" 'tcp|ip')"
			cell 1 "real tcpdump -vv bad ICMPv4 pcap caught by icmp" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-icmp.txt" 'icmp')"
			cell 1 "real tcpdump -vv bad ICMPv6 pcap caught by icmp6" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-icmp.txt" 'icmp6')"
			cell 2 "real tcpdump -vv dual-corrupted IPv4+TCP pcap scores 2 under tcp|ip" \
				"$(wire_count_bad_cksum "$A2_DIR/real-bad-both.txt" 'tcp|ip')"
		fi
	fi
else
	skip_cell "real tcpdump -vv pcap verification (needs python3 + tcpdump)"
fi
rm -rf "$A2_DIR"; A2_DIR=""

# ── Part A3: the gates' --fixture modes over the real transcripts ─────
echo "=== A3: gate --fixture modes over measured transcripts ==="
fixture_cell() { # fixture_cell <gate-script> <transcript> <want-verdict> <want-rc>
	local out rc v
	out=$("$SCRIPT_DIR/$1" --fixture "$FIXDIR/$2" 2>&1)
	rc=$?
	v=$(awk '{print $3}' <<<"$out")
	if [[ "$v" == "$3" && "$rc" == "$4" ]]; then
		echo "  PASS  $2 -> $3 (rc $rc)"
		PASS=$((PASS + 1))
	else
		echo "  FAIL  $2 -> want $3/rc$4, got '$v'/rc$rc: $out"
		FAIL=$((FAIL + 1))
	fi
}
fixture_cell wire-policy-deny.sh policy-deny-pass.tsv PASS 0
fixture_cell wire-policy-deny.sh policy-deny-leak.tsv FAIL 1
fixture_cell wire-policy-deny.sh policy-deny-capture-blind.tsv VOID 2
fixture_cell wire-appmatch-twins.sh twins-pass.tsv PASS 0
fixture_cell wire-appmatch-twins.sh twins-widen.tsv FAIL 1
fixture_cell wire-hostinbound-deny.sh hostinbound-pass.tsv PASS 0
fixture_cell wire-hostinbound-deny.sh hostinbound-exposed.tsv FAIL 1

# ── Part A4: floors bind on real captures ─────────────────────────────
echo "=== A4: the §2 floors refuse thin real captures ==="
{
	pl=$(wire_count_dst_frames "$FIXDIR/capture-udp-dropped.txt" 54901)
	co=$(wire_count_dst_frames "$FIXDIR/capture-udp-dropped.txt" 54902)
	ck=$(wire_count_bad_cksum "$FIXDIR/capture-udp-dropped.txt" 'udp|ip')
} 2>/dev/null
out="$(wire_deny_verdict "$co" "$pl" "$co" "$co" "$ck")"
rc=$?
cell VOID "an exact healthy excerpt of 30 frames is VOID, never PASS" "$(awk '{print $3}' <<<"$out")"
cell 2 "…and its rc is VOID (2), not PASS (0)" "$rc"

# ── Part A5: routing-separation populated-RI burst & over-deny reachability (#19548) ──
echo "=== A5: routing-separation populated-RI burst floor and over-deny reachability ==="
if ! command -v python3 >/dev/null 2>&1; then
	skip_cell "routing-separation populated-RI probe checks: python3 not installed"
else
	mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}"
	A5_DIR="$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-a5.XXXXXX")" \
		|| { echo "FATAL: cannot create work dir under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }
	a5_run_probe() {
		local count="$1" ctrl_count="$2"
		python3 - "$SCRIPT_DIR/wire_routing_probe.py" "$count" "$ctrl_count" <<'PY'
import select, socket, subprocess, sys, threading
probe, count, ctrl_count = sys.argv[1], sys.argv[2], sys.argv[3]
d_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
stop = threading.Event()
drainer = None
def drain():
    while not stop.is_set():
        try:
            ready, _, _ = select.select([d_sock, c_sock], [], [], 0.01)
            for sock in ready:
                sock.recvfrom(2048)
        except (OSError, ValueError):
            return
try:
    d_sock.bind(("127.0.0.1", 0))
    c_sock.bind(("127.0.0.1", 0))
    dport = str(d_sock.getsockname()[1])
    cport = str(c_sock.getsockname()[1])
    drainer = threading.Thread(target=drain, daemon=True)
    drainer.start()
    for attempt in range(5):
        s_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_sock.bind(("127.0.0.1", 0))
        sport = str(s_sock.getsockname()[1])
        s_sock.close()
        res = subprocess.run(
            [
                sys.executable, probe,
                "--src", "127.0.0.1", "--source-port", sport,
                "--dst", "127.0.0.1", "--port", dport,
                "--count", count, "--tag", "R", "--interleave",
                "--interleave-control-port", cport,
                "--interleave-control-count", ctrl_count,
                "--interleave-control-tag", "B", "--rate", "0",
            ],
            text=True, capture_output=True,
        )
        if res.returncode != 0 and "Address already in use" in res.stderr and attempt < 4:
            continue
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        raise SystemExit(res.returncode)
finally:
    stop.set()
    if drainer is not None:
        drainer.join(timeout=1)
    d_sock.close()
    c_sock.close()
PY
	}
	# Under-tailed populated probe (1500/1500) must be rejected by wire_routing_probe.py.
	a5_bad_rc=0
	a5_run_probe 1500 1500 >/dev/null 2>&1 || a5_bad_rc=$?
	cell 2 "wire_routing_probe.py rejects under-tailed populated burst (1500/1500)" "$a5_bad_rc"

	# Real loopback probe at default populated burst (R=1500, B=1600) -> --fixture verdicts.
	a5_probe_rc=0
	a5_probe_out="$(a5_run_probe 1500 1600 2>&1)" || a5_probe_rc=$?
	a5_ro="$(sed -n 's/.*SENT tag=R count=\([0-9][0-9]*\).*/\1/p' <<<"$a5_probe_out" | tail -1)"
	a5_rco="$(sed -n 's/.*SENT tag=B count=\([0-9][0-9]*\).*/\1/p' <<<"$a5_probe_out" | tail -1)"
	cell 0 "wire_routing_probe.py succeeds on populated burst (1500/1600)" "$a5_probe_rc"
	cell 1500 "populated probe SENT count clears WIRE_LIVENESS_OFFERED (1500)" "${a5_ro:-0}"
	cell 1600 "populated control SENT count clears interleave tail floor (1600)" "${a5_rco:-0}"

	printf 'probe_offered=1000 probe_leaked=0 precommit_control_offered=1500 precommit_control_observed=1500 near_miss_offered=1500 near_miss_observed=1500 near_miss_tail_observed=99 populated_offered=%s populated_observed=%s populated_control_offered=%s populated_control_observed=%s removed_offered=1000 removed_observed=0 removed_control_offered=1500 removed_control_observed=1500 cksum_bad=0\n' \
		"${a5_ro:-0}" "${a5_ro:-0}" "${a5_rco:-0}" "${a5_rco:-0}" >"$A5_DIR/pop-pass.tsv"
	printf 'probe_offered=1000 probe_leaked=0 precommit_control_offered=1500 precommit_control_observed=1500 near_miss_offered=1500 near_miss_observed=1500 near_miss_tail_observed=99 populated_offered=%s populated_observed=0 populated_control_offered=%s populated_control_observed=%s removed_offered=1000 removed_observed=0 removed_control_offered=1500 removed_control_observed=1500 cksum_bad=0\n' \
		"${a5_ro:-0}" "${a5_rco:-0}" "${a5_rco:-0}" >"$A5_DIR/pop-overdeny.tsv"
	printf 'probe_offered=1000 probe_leaked=0 precommit_control_offered=1500 precommit_control_observed=1500 near_miss_offered=1500 near_miss_observed=1500 near_miss_tail_observed=99 populated_offered=1000 populated_observed=0 populated_control_offered=1500 populated_control_observed=1500 removed_offered=1000 removed_observed=0 removed_control_offered=1500 removed_control_observed=1500 cksum_bad=0\n' \
		>"$A5_DIR/pop-under.tsv"

	out="$("$SCRIPT_DIR/wire-routing-separation.sh" --fixture "$A5_DIR/pop-pass.tsv" 2>&1)"; rc=$?
	cell PASS "populated-RI default burst (1500/1600) scores PASS when delivered" "$(awk '{print $3}' <<<"$out")"
	cell 0 "…and populated-RI PASS rc is 0" "$rc"
	out="$("$SCRIPT_DIR/wire-routing-separation.sh" --fixture "$A5_DIR/pop-overdeny.tsv" 2>&1)"; rc=$?
	cell FAIL "populated-RI default burst (1500/1600) reaches over-deny FAIL when rb=0" "$(awk '{print $3}' <<<"$out")"
	cell 1 "…and populated-RI over-deny FAIL rc is 1" "$rc"
	out="$("$SCRIPT_DIR/wire-routing-separation.sh" --fixture "$A5_DIR/pop-under.tsv" 2>&1)"; rc=$?
	cell VOID "under-sampled populated leg (1000 offered) stays VOID" "$(awk '{print $3}' <<<"$out")"
	cell reason=under-sampled "…with explicit reason=under-sampled" "$(awk '{print $4}' <<<"$out")"
	cell 2 "…and under-sampled rc is 2" "$rc"

	# Fail-on-revert + hermeticity: invoke wire-routing-separation.sh --selftest
	# both cleanly and with polluted ambient burst env vars; both must pass
	# cleanly while reverting the script's own defaults reds it.
	a5_st_rc=0
	env -u PROBE_BURST -u CONTROL_BURST -u POPULATED_PROBE_BURST -u POPULATED_CONTROL_BURST \
		bash "$SCRIPT_DIR/wire-routing-separation.sh" --selftest >/dev/null 2>&1 || a5_st_rc=$?
	cell 0 "wire-routing-separation.sh --selftest passes under clean live defaults" "$a5_st_rc"
	a5_env_rc=0
	PROBE_BURST=1500 POPULATED_PROBE_BURST=1000 \
		bash "$SCRIPT_DIR/wire-routing-separation.sh" --selftest >/dev/null 2>&1 || a5_env_rc=$?
	cell 0 "wire-routing-separation.sh --selftest ignores polluted ambient burst env vars" "$a5_env_rc"
	rm -rf "$A5_DIR"; A5_DIR=""
fi

# ── Part A6: tcplegs offer parser & wire-conntrack-lifecycle selftest (#19431) ──
echo "=== A6: shared wire_parse_tcpleg and conntrack-lifecycle / hostinbound selftests ==="
cell 0 "wire_parse_tcpleg rejects port 80 against 8080 only (#19431)" \
	"$(wire_parse_tcpleg "SENT tcplegs=8080=1000" 80)"
cell 1500 "wire_parse_tcpleg extracts exact port 80 beside 8080 (#19431)" \
	"$(wire_parse_tcpleg "SENT tcplegs=8080=1000,80=1500" 80)"
cell 0 "wire_parse_tcpleg returns 0 on missing/malformed input (#19431)" \
	"$(wire_parse_tcpleg "SENT tcplegs=80=abc" 80)"
a6_ct_rc=0
bash "$SCRIPT_DIR/wire-conntrack-lifecycle.sh" --selftest >/dev/null 2>&1 || a6_ct_rc=$?
cell 0 "wire-conntrack-lifecycle.sh --selftest passes (#19431)" "$a6_ct_rc"
a6_hi_rc=0
bash "$SCRIPT_DIR/wire-hostinbound-deny.sh" --selftest >/dev/null 2>&1 || a6_hi_rc=$?
cell 0 "wire-hostinbound-deny.sh --selftest passes (#19431)" "$a6_hi_rc"

# #20595: SENT parsers and B3/B4 evaluators shared by Part A regression cells
# and Part B live netns cells so B3/B4 never discard prober status/output or
# hard-code literal offered counts.
wire_hermetic_sent() {
	local pp pc
	pp=$(sed -E 's/.*probe=([0-9]+).*/\1/;t;d' <<<"$1")
	pc=$(sed -E 's/.*control=([0-9]+).*/\1/;t;d' <<<"$1")
	[[ "$pp" =~ ^[0-9]+$ && "$pc" =~ ^[0-9]+$ ]] || { printf '0'; return 0; }
	printf '%s' "$((10#$pp + 10#$pc))"
}

wire_hermetic_leg_sent() { # <legs|tcplegs> <port> <prober-output>
	local kind="$1" port="$2" text="$3" v
	v="$(awk -v kind="$kind" -v port="$port" '
		$1 == "SENT" && index($2, kind "=") == 1 {
			payload = substr($2, length(kind) + 2)
			n = split(payload, pairs, ",")
			for (i = 1; i <= n; i++) {
				if (split(pairs[i], kv, "=") == 2 && kv[1] == port && kv[2] ~ /^[0-9]+$/) {
					sum += kv[2]
					found = 1
				}
			}
		}
		END { if (found) print sum; else print 0 }
	' <<<"$text" 2>/dev/null || echo 0)"
	[[ "$v" =~ ^[0-9]+$ ]] || v=0
	printf '%s' "$v"
}

wire_hermetic_eval_b3() { # <prober_rc> <prober_out> <rf> <cobs> <ck> <ca> <ra> <cb2> <rb>
	local prc="$1" pout="$2" rf="$3" cobs="$4" ck="$5" ca="$6" ra="$7" cb2="$8" rb="$9"
	local o22 o443 o830
	o22="$(wire_hermetic_leg_sent tcplegs 22 "$pout")"
	o443="$(wire_hermetic_leg_sent tcplegs 443 "$pout")"
	o830="$(wire_hermetic_leg_sent tcplegs 830 "$pout")"
	if [[ "$prc" != "0" ]] && [[ "$rf" == "0" ]]; then
		printf 'WIRE_GATE wire_hostinbound_deny VOID reason=prober-error reply_frames=0 control_offered=%s control_observed=%s cksum_bad=%s leg22_offered=%s leg443_offered=%s\n' \
			"$o830" "$cobs" "$ck" "$o22" "$o443"
		return 2
	fi
	wire_hostinbound_verdict "$rf" "$o830" "$cobs" "$ck" 2 "$o22" "$ca" "$ra" "$o443" "$cb2" "$rb"
}

wire_hermetic_eval_b4() { # <prober_rc> <prober_out> <t80b> <t88b> <u53b> <u35b> <ck>
	local prc="$1" pout="$2" t80b="$3" t88b="$4" u53b="$5" u35b="$6" ck="$7"
	local t80o t88o u53o u35o
	t80o="$(wire_hermetic_leg_sent tcplegs 80 "$pout")"
	t88o="$(wire_hermetic_leg_sent tcplegs 8080 "$pout")"
	u53o="$(wire_hermetic_leg_sent legs 53 "$pout")"
	u35o="$(wire_hermetic_leg_sent legs 5353 "$pout")"
	if [[ "$prc" != "0" ]] && [[ "$t88b" == "0" && "$u35b" == "0" ]]; then
		printf 'WIRE_GATE wire_appmatch_twins VOID reason=prober-error tcp80_offered=%s tcp80_observed=%s tcp8080_offered=%s tcp8080_observed=%s udp53_offered=%s udp53_observed=%s udp5353_offered=%s udp5353_observed=%s deny_leaked=0 permit_missing=0 cksum_bad=%s\n' \
			"$t80o" "$t80b" "$t88o" "$t88b" "$u53o" "$u53b" "$u35o" "$u35b" "$ck"
		return 2
	fi
	wire_twins_verdict "$t80o" "$t80b" "$t88o" "$t88b" "$u53o" "$u53b" "$u35o" "$u35b" "$ck"
}

echo "=== A9: B3/B4 SENT leg-mode parsing & skipped-deny-leg refusal (#20595) ==="
cell 1500 "leg parser sums bracketed UDP/53 legs without matching 5353" \
	"$(wire_hermetic_leg_sent legs 53 "SENT legs=53=750,5353=1000,53=750")"
cell 1000 "leg parser extracts exact UDP/5353 offered count" \
	"$(wire_hermetic_leg_sent legs 5353 "SENT legs=53=750,5353=1000,53=750")"
cell 0 "leg parser fails closed to 0 when deny leg 5353 is omitted" \
	"$(wire_hermetic_leg_sent legs 5353 "SENT legs=53=1500")"
cell 1500 "tcpleg parser extracts exact TCP/80 count without matching 8080" \
	"$(wire_hermetic_leg_sent tcplegs 80 "SENT tcplegs=80=1500,8080=1000")"
cell 0 "tcpleg parser fails closed to 0 when deny leg 22 is omitted" \
	"$(wire_hermetic_leg_sent tcplegs 22 "SENT tcplegs=443=1000,830=1500")"

b3_full=$'SENT tcplegs=22=1000,443=1000,830=1500\n'
out="$(wire_hermetic_eval_b3 0 "$b3_full" 0 1400 0 0 0 0 0)"; rc=$?
cell PASS "B3 complete SENT tcplegs with live control -> PASS" "$(awk '{print $3}' <<<"$out")"
cell 0 "…and B3 complete rc is 0" "$rc"

b3_skip_deny=$'SENT tcplegs=443=1000,830=1500\n'
out="$(wire_hermetic_eval_b3 0 "$b3_skip_deny" 0 1400 0 0 0 0 0)"; rc=$?
cell VOID "B3 skipped deny leg 22 with live control 830 -> VOID, never PASS (#20595)" "$(awk '{print $3}' <<<"$out")"
cell 2 "…and B3 skipped deny leg rc is 2" "$rc"

b3_short_deny=$'SENT tcplegs=22=1000,443=500,830=1500\n'
out="$(wire_hermetic_eval_b3 0 "$b3_short_deny" 0 1400 0 0 0 0 0)"; rc=$?
cell VOID "B3 short deny leg 443 -> VOID under-sampled (#20595)" "$(awk '{print $3}' <<<"$out")"
cell 2 "…and B3 short deny leg rc is 2" "$rc"

out="$(wire_hermetic_eval_b3 1 "$b3_full" 0 1400 0 0 0 0 0)"; rc=$?
cell VOID "B3 non-zero prober exit -> VOID prober-error (#20595)" "$(awk '{print $3}' <<<"$out")"
cell 2 "…and B3 prober-error rc is 2" "$rc"

b4_full=$'SENT tcplegs=80=1500,8080=1000\nSENT legs=53=750,5353=1000,53=750\n'
out="$(wire_hermetic_eval_b4 0 "$b4_full" 1400 0 1350 0 0)"; rc=$?
cell PASS "B4 complete SENT tcplegs+legs -> PASS" "$(awk '{print $3}' <<<"$out")"
cell 0 "…and B4 complete rc is 0" "$rc"

b4_skip_5353=$'SENT tcplegs=80=1500,8080=1000\nSENT legs=53=1500\n'
out="$(wire_hermetic_eval_b4 0 "$b4_skip_5353" 1400 0 1350 0 0)"; rc=$?
cell VOID "B4 skipped final UDP/5353 deny leg with live permits -> VOID, never PASS (#20595)" "$(awk '{print $3}' <<<"$out")"
cell 2 "…and B4 skipped UDP/5353 rc is 2" "$rc"

b4_short_8080=$'SENT tcplegs=80=1500,8080=400\nSENT legs=53=1500,5353=1000\n'
out="$(wire_hermetic_eval_b4 0 "$b4_short_8080" 1400 0 1350 0 0)"; rc=$?
cell VOID "B4 short TCP/8080 deny leg -> VOID under-sampled (#20595)" "$(awk '{print $3}' <<<"$out")"
cell 2 "…and B4 short TCP/8080 rc is 2" "$rc"

out="$(wire_hermetic_eval_b4 1 "$b4_full" 1400 0 1350 0 0)"; rc=$?
cell VOID "B4 non-zero prober exit -> VOID prober-error (#20595)" "$(awk '{print $3}' <<<"$out")"
cell 2 "…and B4 prober-error rc is 2" "$rc"

if ! awk '/^# ── Part B:/,0' "$0" | grep -Eq 'wire_hostinbound_verdict "\$rf" 1500|wire_twins_verdict 1500'; then
	PASS=$((PASS + 1))
	echo "  PASS  B3/B4 do not pass literal offered counts into verdicts (#20595)"
else
	FAIL=$((FAIL + 1))
	echo "  FAIL  B3/B4 still pass literal offered counts into verdicts (#20595)" >&2
fi

echo "  wire-gate-hermetic selftest part A: $PASS passed, $FAIL failed, $SKIP skipped"

# ── Part B: live netns pipeline (privileged) ───────────────────────────
run_live=0
live_reason=""
if [[ "$LIVE" == "no" ]]; then
	live_reason="--no-live requested"
elif [[ "$LIVE" == "only" ]]; then
	run_live=1
elif [[ "$(id -u)" != 0 ]]; then
	live_reason="not root (needs netns + tcpdump + nft + ethtool)"
elif ! command -v nft >/dev/null 2>&1; then
	live_reason="nft not installed"
elif ! command -v tcpdump >/dev/null 2>&1; then
	live_reason="tcpdump not installed"
elif [[ ! -x /usr/sbin/ethtool && ! -x /sbin/ethtool ]] && ! command -v ethtool >/dev/null 2>&1; then
	live_reason="ethtool not installed"
else
	run_live=1
fi

if [[ "$run_live" != 1 ]]; then
	echo "=== B: live netns pipeline SKIPPED ==="
	skip_cell "live netns pipeline (real probes, real drop, real capture): $live_reason"
else
	echo "=== B: live netns pipeline (real probes, real drop, real capture) ==="
	B_DIR="$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-hermetic.XXXXXX")" || { echo "FATAL: cannot create work dir under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }
	B_NETNS_ACTIVE=1

	wire_hermetic_netns() {
		ip netns del wghA 2>/dev/null || true
		ip netns del wghR 2>/dev/null || true
		ip netns del wghB 2>/dev/null || true
		ip link del wghA0 2>/dev/null || true
		ip link del wghB0 2>/dev/null || true
		ip netns add wghA; ip netns add wghR; ip netns add wghB
		ip link add wghA0 type veth peer name wghA1
		ip link add wghB0 type veth peer name wghB1
		ip link set wghA0 netns wghA; ip link set wghA1 netns wghR
		ip link set wghB0 netns wghB; ip link set wghB1 netns wghR
		ip -n wghA addr add 10.9.0.1/24 dev wghA0; ip -n wghA link set wghA0 up; ip -n wghA link set lo up
		ip -n wghR addr add 10.9.0.254/24 dev wghA1; ip -n wghR link set wghA1 up
		ip -n wghR addr add 10.9.1.254/24 dev wghB1; ip -n wghR link set wghB1 up; ip -n wghR link set lo up
		ip -n wghB addr add 10.9.1.2/24 dev wghB0; ip -n wghB link set wghB0 up; ip -n wghB link set lo up
		ip -n wghA route add default via 10.9.0.254
		ip -n wghB route add default via 10.9.1.254
		ip netns exec wghR sysctl -qw net.ipv4.ip_forward=1
		ip netns exec wghR nft add table inet wgate
		ip netns exec wghR nft add chain inet wgate d '{ type filter hook forward priority 0; policy accept; }'
		# The DUT stand-in computes real checksums (veth offload would fake
		# `[bad udp cksum]` annotations the real DUT never produces).
		local et
		et="$(command -v ethtool || echo /usr/sbin/ethtool)"
		ip netns exec wghA "$et" -K wghA0 rx off tx off >/dev/null 2>&1 || true
		ip netns exec wghB "$et" -K wghB0 rx off tx off >/dev/null 2>&1 || true
	}
	wire_hermetic_drop() { ip netns exec wghR nft add rule inet wgate d "$1" drop; }
	wire_hermetic_nodrop() { ip netns exec wghR nft flush chain inet wgate d; }
	wire_hermetic_teardown() {
		pkill -f 'tcpdump -i wgh' 2>/dev/null || true
		ip netns del wghA 2>/dev/null || true
		ip netns del wghR 2>/dev/null || true
		ip netns del wghB 2>/dev/null || true
	}
	wire_hermetic_cap() { # <netns> <iface> <name> <flag-set...> -- <filter...>
		local ns="$1" ifc="$2" name="$3"
		shift 3
		local -a flags=()
		while [[ "${1:-}" != "--" ]]; do flags+=("$1"); shift; done
		shift
		ip netns exec "$ns" timeout 120 tcpdump -i "$ifc" "${flags[@]}" -U -c 40000 "$*" >"$B_DIR/$name" 2>&1 &
		B_CAP_PID=$!
		sleep 2
	}
	wire_hermetic_capend() {
		pkill -f "tcpdump -i $2 " 2>/dev/null || true
		kill "$B_CAP_PID" 2>/dev/null || true
		wait "$B_CAP_PID" 2>/dev/null || true
		sleep 1
	}

	if ! wire_hermetic_netns; then
		echo "  FAIL  netns topology could not be created"
		FAIL=$((FAIL + 1))
	else
		PASS=$((PASS + 1))
		echo "  PASS  isolated netns topology up (prober -> nft drop -> sink)"

		# B1: wire_policy_deny drop direction (PASS) — floor-sized bursts.
		wire_hermetic_drop 'udp dport 54901'
		wire_hermetic_cap wghB wghB0 pd.pass -n -vv -- udp and dst host 10.9.1.2 and '(' dst port 54901 or dst port 54902 ')'
		o1=$(ip netns exec wghA python3 "$PROBE" --dst 10.9.1.2 --probe-port 54901 --control-port 54901 --count 500 --rate 200 2>/dev/null | grep '^SENT')
		o2=$(ip netns exec wghA python3 "$PROBE" --dst 10.9.1.2 --probe-port 54902 --control-port 54902 --count 750 --rate 200 2>/dev/null | grep '^SENT')
		wire_hermetic_capend wghB wghB0
		wire_hermetic_nodrop
		po=$(( $(wire_hermetic_sent "$o1") ))
		co=$(( $(wire_hermetic_sent "$o2") ))
		pl=$(wire_count_dst_frames "$B_DIR/pd.pass" 54901)
		cb=$(wire_count_dst_frames "$B_DIR/pd.pass" 54902)
		ck=$(wire_count_bad_cksum "$B_DIR/pd.pass" 'udp|ip')
		echo "  B1 offered probe=$po control=$co | leaked=$pl control=$cb cksum=$ck"
		out="$(wire_deny_verdict "$po" "$pl" "$co" "$cb" "$ck")"
		rc=$?
		cell PASS "live drop direction: probe 0 leaked, control at floor -> PASS" "$(awk '{print $3}' <<<"$out")"
		cell 0 "…and its rc is 0" "$rc"

		# B2: wire_policy_deny leak direction (FAIL) — nothing dropped.
		wire_hermetic_cap wghB wghB0 pd.leak -n -vv -- udp and dst host 10.9.1.2 and '(' dst port 54901 or dst port 54902 ')'
		o1=$(ip netns exec wghA python3 "$PROBE" --dst 10.9.1.2 --probe-port 54901 --control-port 54901 --count 500 --rate 200 2>/dev/null | grep '^SENT')
		o2=$(ip netns exec wghA python3 "$PROBE" --dst 10.9.1.2 --probe-port 54902 --control-port 54902 --count 750 --rate 200 2>/dev/null | grep '^SENT')
		wire_hermetic_capend wghB wghB0
		po=$(( $(wire_hermetic_sent "$o1") ))
		co=$(( $(wire_hermetic_sent "$o2") ))
		pl=$(wire_count_dst_frames "$B_DIR/pd.leak" 54901)
		cb=$(wire_count_dst_frames "$B_DIR/pd.leak" 54902)
		ck=$(wire_count_bad_cksum "$B_DIR/pd.leak" 'udp|ip')
		echo "  B2 offered probe=$po control=$co | leaked=$pl control=$cb cksum=$ck"
		out="$(wire_deny_verdict "$po" "$pl" "$co" "$cb" "$ck")"
		rc=$?
		cell FAIL "live leak direction: probe frames really emerge -> FAIL" "$(awk '{print $3}' <<<"$out")"
		cell 1 "…and its rc is 1" "$rc"

		# B3: wire_hostinbound_deny deny direction (PASS) — 22/443 dropped,
		# netconf 830 admitted by a sink listener.
		wire_hermetic_drop 'tcp dport 22'
		wire_hermetic_drop 'tcp dport 443'
		ip netns exec wghB sh -c "nohup python3 $ACCEPT --port 830 --duration 120 >/dev/null 2>&1 &"
		sleep 2
		wire_hermetic_cap wghA wghA0 hi.pass -nn -tt -vv -s 0 -- host 10.9.1.2 and '(' tcp port 22 or tcp port 443 or tcp port 830 ')'
		b3_rc=0
		b3_out="$(ip netns exec wghA python3 "$PROBE" --dst 10.9.1.2 --tcp-timeout 0.2 --tcp-leg 22:1000 --tcp-leg 443:1000 --tcp-leg 830:1500 2>/dev/null)" || b3_rc=$?
		wire_hermetic_capend wghA wghA0
		wire_hermetic_nodrop
		ca=$(wire_count_flag_replies "$B_DIR/hi.pass" 22 'S\.'); ra=$(wire_count_flag_replies "$B_DIR/hi.pass" 22 'R')
		cb2=$(wire_count_flag_replies "$B_DIR/hi.pass" 443 'S\.'); rb=$(wire_count_flag_replies "$B_DIR/hi.pass" 443 'R')
		cc=$(wire_count_flag_replies "$B_DIR/hi.pass" 830 'S\.'); rc2=$(wire_count_flag_replies "$B_DIR/hi.pass" 830 'R')
		ck=$(wire_count_bad_cksum "$B_DIR/hi.pass" 'tcp|ip')
		rf=$((ca + ra + cb2 + rb))
		cobs=$((cc + rc2))
		echo "  B3 prober_rc=$b3_rc sent=($(tr '\n' ' ' <<<"$b3_out")) replies 22=$ca/$ra 443=$cb2/$rb 830=$cc/$rc2 cksum=$ck"
		out="$(wire_hermetic_eval_b3 "$b3_rc" "$b3_out" "$rf" "$cobs" "$ck" "$ca" "$ra" "$cb2" "$rb")"
		rc=$?
		cell PASS "live deny direction: zero probe replies, netconf control at floor -> PASS" "$(awk '{print $3}' <<<"$out")"
		cell 0 "…and its rc is 0" "$rc"

		# B4: wire_appmatch_twins narrowed direction (PASS) — 80/53 emerge,
		# 8080/5353 dropped, tcp/80 sink listener so handshakes complete.
		wire_hermetic_drop 'tcp dport 8080'
		wire_hermetic_drop 'udp dport 5353'
		ip netns exec wghB sh -c "nohup python3 $ACCEPT --port 80 --duration 120 >/dev/null 2>&1 &"
		sleep 2
		wire_hermetic_cap wghB wghB0 tw.pass -n -vv -- '(' tcp or udp ')' and dst host 10.9.1.2 and '(' dst port 80 or dst port 8080 or dst port 53 or dst port 5353 ')'
		b4_rc=0
		b4_out="$(ip netns exec wghA python3 "$PROBE" --dst 10.9.1.2 --tcp-timeout 0.2 --tcp-leg 80:1500 --tcp-leg 8080:1000 --leg 53:750 --leg 5353:1000 --leg 53:750 --rate 200 2>/dev/null)" || b4_rc=$?
		wire_hermetic_capend wghB wghB0
		wire_hermetic_teardown
		t80b=$(wire_count_dst_frames "$B_DIR/tw.pass" 80)
		t88b=$(wire_count_dst_frames "$B_DIR/tw.pass" 8080)
		u53b=$(wire_count_dst_frames "$B_DIR/tw.pass" 53)
		u35b=$(wire_count_dst_frames "$B_DIR/tw.pass" 5353)
		ck=$(wire_count_bad_cksum "$B_DIR/tw.pass" 'udp|ip|tcp')
		echo "  B4 prober_rc=$b4_rc sent=($(tr '\n' ' ' <<<"$b4_out")) observed 80=$t80b 8080=$t88b 53=$u53b 5353=$u35b cksum=$ck"
		out="$(wire_hermetic_eval_b4 "$b4_rc" "$b4_out" "$t80b" "$t88b" "$u53b" "$u35b" "$ck")"
		rc=$?
		cell PASS "live twins direction: permit twins emerge, deny twins zero -> PASS" "$(awk '{print $3}' <<<"$out")"
		cell 0 "…and its rc is 0" "$rc"
	fi
fi

echo "  wire-gate-hermetic selftest: $PASS passed, $FAIL failed, $SKIP skipped"
if ((FAIL > 0)); then
	exit 1
fi
if ((PASS == 0)); then
	echo "FAIL: zero cells ran" >&2
	exit 77
fi
exit 0
