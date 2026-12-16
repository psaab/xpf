#!/usr/bin/env bash
# Hermetic self-test for test/incus/fbf-steering-lib.sh (#6936/#11378).
#
# No cluster, no incus, no network. Runs in `make test-fbf-steering-lib`.
#
# The row that matters is PROBE_BLIND. Under the counting form this smoke
# shipped with, that input produced the same verdict as a healthy table, which
# is why the defect was invisible to review: only a table that includes the
# middle row can distinguish "there is no leak" from "I could not look".
# Transition cells pin unique ip-monitoring actions, exclusive route migration,
# neighbor snapshots, and correlated fallback packets with the expected source
# address and DSCP. No cluster, Incus, or network is used by these cells.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./fbf-steering-lib.sh
. "${SCRIPT_DIR}/fbf-steering-lib.sh"

pass=0
fail=0
skipped=0
GW="172.16.80.1"
GW6="2001:559:8585:80::1"

check() {
	local name="$1" want="$2" gw="$3" routes="$4" got verdict
	got="$(fbf_main_default_leak_verdict "$gw" "$routes" "${5:-}")"
	verdict="${got%% *}"
	if [[ "$verdict" == "$want" ]]; then
		pass=$((pass + 1))
		printf 'ok   %-26s -> %s\n' "$name" "$verdict"
	else
		fail=$((fail + 1))
		printf 'FAIL %-26s -> want %s got %s (%s)\n' "$name" "$want" "$verdict" "$got"
	fi
	# TOTALITY: exactly one verdict line, and it is one of the two known words.
	if [[ "$(grep -c . <<<"$got")" -ne 1 ]]; then
		fail=$((fail + 1))
		printf 'FAIL %-26s -> verdict was not exactly one line: %q\n' "$name" "$got"
	fi
	if [[ "$verdict" != "PASS" && "$verdict" != "FAIL" ]]; then
		fail=$((fail + 1))
		printf 'FAIL %-26s -> verdict word %q is neither PASS nor FAIL\n' "$name" "$verdict"
	fi
}

# --- the healthy case: a main table with an unrelated (ISP-A) default -------
check CLEAN_ONE_DEFAULT   PASS "$GW" "default via 172.16.50.1 dev ge-0-0-2 proto static"
check CLEAN_TWO_DEFAULTS  PASS "$GW" "default via 172.16.50.1 dev ge-0-0-2
default via 10.0.61.254 dev ge-0-0-1 metric 100"
check MAIN_PROBE_ERROR_STRING FAIL "$GW" "incus: exec failed: target unavailable"
check MAIN_ECMP_INLINE_LEAK FAIL "$GW" "default proto static
    nexthop via 172.16.80.1 dev ge-0-0-2.80 weight 1
    nexthop via 172.16.50.1 dev ge-0-0-2.50 weight 1"
NH4=$'id 103 group 101/102\nid 101 via 172.16.80.1 dev ge-0-0-2.80 scope link\nid 102 via 172.16.50.1 dev ge-0-0-2.50 scope link'
check MAIN_ECMP_NHID_LEAK FAIL "$GW" "default nhid 103 proto static" "$NH4"
NH4_WEIGHTED=$'id 103 group 101,5/102,11\nid 101 via 172.16.50.1 dev ge-0-0-2.80 scope link\nid 102 via 172.16.60.1 dev ge-0-0-2.50 scope link'
check MAIN_ECMP_NHID_WEIGHTED_CLEAN PASS "$GW" "default nhid 103 proto static" "$NH4_WEIGHTED"
check MAIN_PROBE_ERROR_STRING_V6 FAIL "$GW6" "ip -6 route show failed"
NH6=$'id 203 group 201/202\nid 201 via 2001:559:8585:80::1 dev ge-0-0-2.80 scope link\nid 202 via 2001:559:8585:50::1 dev ge-0-0-2.50 scope link'
check MAIN_ECMP_NHID_LEAK_V6 FAIL "$GW6" "default nhid 203 proto static" "$NH6"
check MAIN_ECMP_NHID_UNRESOLVED FAIL "$GW" "default nhid 404 proto static"

# --- the defect the cell exists to catch -----------------------------------
check LEAK_EXACT          FAIL "$GW" "default via 172.16.80.1 dev ge-0-0-2 proto static"
check LEAK_AMONG_OTHERS   FAIL "$GW" "default via 172.16.50.1 dev ge-0-0-2
default via 172.16.80.1 dev ge-0-0-2 metric 200"

# --- THE MIDDLE ROW: the counting form scored every one of these as healthy -
check PROBE_BLIND_EMPTY   FAIL "$GW" ""
check PROBE_BLIND_WS      FAIL "$GW" "   "
check PROBE_BLIND_NEWLINE FAIL "$GW" "
"
# A cell with no needle cannot certify absence either.
check NO_GATEWAY_GIVEN    FAIL ""    "default via 172.16.50.1 dev ge-0-0-2"

# --- the positive control must not be satisfiable by a near-miss -----------
# A different gateway on the same /24 must NOT read as a leak.
check NEAR_MISS_GW        PASS "$GW" "default via 172.16.80.11 dev ge-0-0-2"

# --- fbf_table_holds_default: pick the PBR table by CONTENT, not position ---
checkt() {
	local name="$1" want="$2" gw="$3" routes="$4" got
	if fbf_table_holds_default "$gw" "$routes" "${5:-}"; then got=YES; else got=NO; fi
	if [[ "$got" == "$want" ]]; then
		pass=$((pass + 1)); printf 'ok   %-26s -> %s\n' "$name" "$got"
	else
		fail=$((fail + 1)); printf 'FAIL %-26s -> want %s got %s\n' "$name" "$want" "$got"
	fi
}

checkp() {
	local name="$1" want="$2" minimum="$3" output="$4" got verdict
	got="$(fbf_ping_reply_verdict "$minimum" "$output")"
	verdict="${got%% *}"
	if [[ "$verdict" == "$want" ]]; then
		pass=$((pass + 1)); printf 'ok   %-26s -> %s\n' "$name" "$verdict"
	else
		fail=$((fail + 1)); printf 'FAIL %-26s -> want %s got %s (%s)\n' "$name" "$want" "$verdict" "$got"
	fi
}

checke() {
	local name="$1" want="$2" family="$3" destination="$4" gateway_mac="$5" minimum="$6" output="$7" want_substr="${8:-}" got verdict want_desc
	got="$(fbf_peer_egress_verdict "$family" "$destination" "$gateway_mac" "$minimum" "$output")"
	verdict="${got%% *}"
	if [[ "$verdict" == "$want" && ( -z "$want_substr" || "$got" == *"$want_substr"* ) ]]; then
		pass=$((pass + 1)); printf 'ok   %-26s -> %s\n' "$name" "$verdict"
	else
		want_desc="$want"
		[[ -z "$want_substr" ]] || want_desc="${want} (containing ${want_substr})"
		fail=$((fail + 1)); printf 'FAIL %-26s -> want %s got %s (%s)\n' \
			"$name" "$want_desc" "$verdict" "$got"
	fi
}

checkp ISP_B_ECHO_ALL       PASS 3 "5 packets transmitted, 5 received, 0% packet loss"
checkp ISP_B_ECHO_PARTIAL   PASS 3 "5 packets transmitted, 3 received, 40% packet loss"
checkp ISP_B_ECHO_DROPPED   FAIL 3 "5 packets transmitted, 0 received, 100% packet loss"
checkp ISP_B_ECHO_ERROR     FAIL 3 "ping: connect: Network is unreachable"
checkp ISP_B_ECHO_MALFORMED FAIL 3 "incus exec failed while collecting ping output"

# The real ISP-B table.
checkt TBL_HAS_ISP_B_DEFAULT  YES "$GW" "default via 172.16.80.1 dev ge-0-0-2 proto static metric 20
172.16.80.0/24 dev ge-0-0-2 proto kernel scope link"
# The PRE-EXISTING GRE table that sits at priority 31000 on the loss cluster and
# that the old first-match discovery bound instead. Verbatim shape.
checkt TBL_GRE_NOT_ISP_B      NO  "$GW" "default nhid 101 via 10.255.192.41 dev gr-0-0-0 proto static metric 20
10.255.192.40/30 dev gr-0-0-0 proto kernel scope link src 10.255.192.42
local 10.255.192.42 dev gr-0-0-0 proto kernel scope host src 10.255.192.42"
# A table with routes but no default at all.
checkt TBL_NO_DEFAULT         NO  "$GW" "172.16.80.0/24 dev ge-0-0-2 proto kernel scope link"
# Empty / unreadable table must not select.
checkt TBL_EMPTY              NO  "$GW" ""
# The gateway must match as a whole token here too.
checkt TBL_NEAR_MISS_GW       NO  "$GW" "default via 172.16.80.11 dev ge-0-0-2"
# The gateway may appear on a NON-default route without selecting the table.
checkt TBL_GW_ONLY_NONDEFAULT NO  "$GW" "172.16.80.0/24 via 172.16.80.1 dev ge-0-0-2"

checkt TBL_ECMP_INLINE_V4 YES "$GW" "default proto static
    nexthop via 172.16.80.1 dev ge-0-0-2.80 weight 1
    nexthop via 172.16.80.2 dev ge-0-0-2.80 weight 1"
checkt TBL_ECMP_WRONG_V4  NO  "$GW" "default proto static
    nexthop via 172.16.80.2 dev ge-0-0-2.80 weight 1"
checkt TBL_ECMP_NHID_V4   YES "$GW" "default nhid 103 proto static" "$NH4"
checkt TBL_IPV6_DEFAULT   YES "$GW6" "default via 2001:559:8585:80::1 dev ge-0-0-2.80 proto static"
checkt TBL_ECMP_INLINE_V6 YES "$GW6" "default proto static
    nexthop via 2001:559:8585:80::1 dev ge-0-0-2.80 weight 1
    nexthop via 2001:559:8585:80::2 dev ge-0-0-2.80 weight 1"
checkt TBL_ECMP_NHID_V6   YES "$GW6" "default nhid 203 proto static" "$NH6"

# Real multi-line tcpdump -e -nn -vv output shapes (no `IP `/`IP6 ` prefix;
# IPv4 prints `src > dst: ICMP echo request` on an indented continuation line;
# IPv6 omits `class` when traffic class is 0).
V4_CAPTURE_OK=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x68, ttl 64, id 1, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 1, length 64\n22:13:20.000002 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x69,ECT(1), ttl 64, id 2, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 2, length 64\n22:13:20.000003 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x6b,CE, ttl 64, id 3, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 3, length 64\n22:13:20.000004 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x0, ttl 64, id 4, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 1, length 64\n22:13:20.000005 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x1,ECT(1), ttl 64, id 5, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 2, length 64\n22:13:20.000006 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x2,ECT(0), ttl 64, id 6, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 3, length 64'
V6_CAPTURE_OK=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (class 0x68, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 1, seq 1\n22:13:20.000002 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (class 0x6a, flowlabel 0x12345, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 1, seq 2\n22:13:20.000003 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (class 0x6b, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 1, seq 3\n22:13:20.000004 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 2, seq 1\n22:13:20.000005 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (flowlabel 0x54321, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 2, seq 2\n22:13:20.000006 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (class 0x02, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 2, seq 3'
V4_CAPTURE_SAME_MAC="${V4_CAPTURE_OK//02:00:00:00:80:08/02:00:00:00:80:01}"
V6_CAPTURE_SAME_MAC="${V6_CAPTURE_OK//02:00:00:00:80:08/02:00:00:00:80:01}"
GW_MAC4="02:00:00:00:80:01"
GW_MAC6="02:00:00:00:80:01"
V4_CAPTURE_WRONG_GATEWAY="${V4_CAPTURE_OK//02:00:00:00:80:01/02:00:00:00:80:02}"
V6_CAPTURE_WRONG_GATEWAY="${V6_CAPTURE_OK//02:00:00:00:80:01/02:00:00:00:80:02}"
V4_CAPTURE_WRONG_DSCP="${V4_CAPTURE_OK//tos 0x68/tos 0xb8}"
V4_CAPTURE_WRONG_DSCP="${V4_CAPTURE_WRONG_DSCP//tos 0x69,ECT(1)/tos 0xb8}"
V4_CAPTURE_WRONG_DSCP="${V4_CAPTURE_WRONG_DSCP//tos 0x6b,CE/tos 0xb8}"
V6_CAPTURE_WRONG_DSCP="${V6_CAPTURE_OK//class 0x68/class 0xb8}"
V6_CAPTURE_WRONG_DSCP="${V6_CAPTURE_WRONG_DSCP//class 0x6a/class 0xb8}"
V6_CAPTURE_WRONG_DSCP="${V6_CAPTURE_WRONG_DSCP//class 0x6b/class 0xb8}"
# Non-vacuous negative fixtures: each pairs complementary valid traffic so
# breaking the specific guarded check flips FAIL -> PASS, and checke() pins
# the exact diagnostic reason.
V4_CAPTURE_NO_ETH=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x68, ttl 64, id 1, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 1, length 64\n22:13:20.000002 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x0, ttl 64, id 2, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 1, length 64\n22:13:20.000003 IP (tos 0x68, ttl 64, id 3, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 2, length 64'
V6_CAPTURE_NO_ETH=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (class 0x68, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 1, seq 1\n22:13:20.000002 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 2, seq 1\n22:13:20.000003 IP6 (class 0x68, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 1, seq 2'
V4_CAPTURE_NO_VERBOSE=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: 10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 1, length 64\n22:13:20.000002 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: 10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 1, length 64'
V4_CAPTURE_NO_VERBOSE_UNMARKED=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x68, ttl 64, id 1, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 1, length 64\n22:13:20.000002 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: 10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 1, length 64'
V6_CAPTURE_NO_VERBOSE=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: (class 0x68, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:559:8585:61::102 > 2001:559:8585:80::201: [icmp6 sum ok] ICMP6, echo request, id 1, seq 1\n22:13:20.000002 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv6 (0x86dd), length 118: 2001:559:8585:61::102 > 2001:559:8585:80::201: ICMP6, echo request, id 2, seq 1, length 64'
V4_CAPTURE_UNDERSAMPLED=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x68, ttl 64, id 1, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 1, length 64\n22:13:20.000002 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x68, ttl 64, id 2, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 2, length 64\n22:13:20.000004 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x0, ttl 64, id 4, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 1, length 64\n22:13:20.000005 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x0, ttl 64, id 5, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 2, length 64\n22:13:20.000006 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x0, ttl 64, id 6, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 3, length 64'
V4_CAPTURE_VLAN80="${V4_CAPTURE_OK//ethertype IPv4 (0x0800), length 98: /ethertype 802.1Q (0x8100), length 102: vlan 80, p 0, ethertype IPv4 (0x0800), }"
V6_CAPTURE_VLAN80="${V6_CAPTURE_OK//ethertype IPv6 (0x86dd), length 118: /ethertype 802.1Q (0x8100), length 122: vlan 80, p 0, ethertype IPv6 (0x86dd), }"
V6_CAPTURE_MULTILINE="${V6_CAPTURE_OK//) 2001:559:8585:61::102/)$'\n'    2001:559:8585:61::102}"
V4_CAPTURE_EMBEDDED_ERR=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x68, ttl 64, id 1, offset 0, flags [DF], proto ICMP (1), length 84)\n    172.16.80.1 > 10.0.61.102: ICMP time exceeded in-transit, length 36\n    (tos 0x68, ttl 1, id 9, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 1, seq 1, length 64\n22:13:20.000002 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos 0x0, ttl 64, id 2, offset 0, flags [DF], proto ICMP (1), length 84)\n    10.0.61.102 > 172.16.80.201: ICMP echo request, id 2, seq 1, length 64'
V4_CAPTURE_REPLIES="${V4_CAPTURE_OK//ICMP echo request/ICMP echo reply}"

checke PEER_V4_EXPECTED_GW      PASS 4 172.16.80.201 "$GW_MAC4" 3 "$V4_CAPTURE_OK"
checke PEER_V4_SAME_MAC         FAIL 4 172.16.80.201 "$GW_MAC4" 3 "$V4_CAPTURE_SAME_MAC" "unmarked IPv4 controls also arrived from ISP-B gateway MAC"
checke PEER_V4_WRONG_GW         FAIL 4 172.16.80.201 "$GW_MAC4" 3 "$V4_CAPTURE_WRONG_GATEWAY" "marked IPv4 requests did not arrive from ISP-B gateway MAC"
checke PEER_V4_WRONG_TARGET     FAIL 4 172.16.80.202 "$GW_MAC4" 3 "$V4_CAPTURE_OK" "saw 0 marked and 0 unmarked"
checke PEER_V4_WRONG_DSCP       FAIL 4 172.16.80.201 "$GW_MAC4" 3 "$V4_CAPTURE_WRONG_DSCP" "saw 0 marked and 3 unmarked"
checke PEER_V4_NO_ETH_MAC       FAIL 4 172.16.80.201 "$GW_MAC4" 1 "$V4_CAPTURE_NO_ETH" "without an Ethernet source address"
checke PEER_V4_NO_VERBOSE       FAIL 4 172.16.80.201 "$GW_MAC4" 1 "$V4_CAPTURE_NO_VERBOSE" "saw 0 marked and 0 unmarked"
checke PEER_V4_NO_VERBOSE_UNMK  FAIL 4 172.16.80.201 "$GW_MAC4" 1 "$V4_CAPTURE_NO_VERBOSE_UNMARKED" "saw 1 marked and 0 unmarked"
checke PEER_V4_UNDERSAMPLED     FAIL 4 172.16.80.201 "$GW_MAC4" 3 "$V4_CAPTURE_UNDERSAMPLED" "saw 2 marked and 3 unmarked"
checke PEER_V4_VLAN80_PASS      PASS 4 172.16.80.201 "$GW_MAC4" 3 "$V4_CAPTURE_VLAN80"
checke PEER_V4_EMBEDDED_ERR     FAIL 4 172.16.80.201 "$GW_MAC4" 1 "$V4_CAPTURE_EMBEDDED_ERR" "saw 0 marked and 1 unmarked"
checke PEER_V4_REPLIES_IGNORE   FAIL 4 172.16.80.201 "$GW_MAC4" 1 "$V4_CAPTURE_REPLIES" "saw 0 marked and 0 unmarked"
checke PEER_V4_NO_CAPTURE       FAIL 4 172.16.80.201 "$GW_MAC4" 3 "" "saw 0 marked and 0 unmarked"
checke PEER_V6_EXPECTED_GW      PASS 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$V6_CAPTURE_OK"
checke PEER_V6_SAME_MAC         FAIL 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$V6_CAPTURE_SAME_MAC" "unmarked IPv6 controls also arrived from ISP-B gateway MAC"
checke PEER_V6_WRONG_GW         FAIL 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$V6_CAPTURE_WRONG_GATEWAY" "marked IPv6 requests did not arrive from ISP-B gateway MAC"
checke PEER_V6_WRONG_DSCP       FAIL 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$V6_CAPTURE_WRONG_DSCP" "saw 0 marked and 3 unmarked"
checke PEER_V6_NO_ETH_MAC       FAIL 6 2001:559:8585:80::201 "$GW_MAC6" 1 "$V6_CAPTURE_NO_ETH" "without an Ethernet source address"
checke PEER_V6_NO_VERBOSE       FAIL 6 2001:559:8585:80::201 "$GW_MAC6" 1 "$V6_CAPTURE_NO_VERBOSE" "saw 1 marked and 0 unmarked"
checke PEER_V6_VLAN80_PASS      PASS 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$V6_CAPTURE_VLAN80"
checke PEER_V6_MULTILINE_PASS   PASS 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$V6_CAPTURE_MULTILINE"

FIXTURE_DIR="$(cd "${SCRIPT_DIR}/../fixtures/wire" && pwd)"
REAL_EGRESS_FIXTURE="$(<"${FIXTURE_DIR}/capture-fbf-peer-egress.txt")"
checke PEER_V4_REAL_FIXTURE   PASS 4 172.16.80.201 "$GW_MAC4" 3 "$REAL_EGRESS_FIXTURE"
checke PEER_V6_REAL_FIXTURE   PASS 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$REAL_EGRESS_FIXTURE"

checki() {
	local name="$1" want="$2" got="${3:-}"
	if [[ "$got" == "$want" ]]; then
		pass=$((pass + 1)); printf 'ok   %-26s -> %s\n' "$name" "$got"
	else
		fail=$((fail + 1)); printf 'FAIL %-26s -> want %s got %s\n' "$name" "$want" "$got"
	fi
}

IPMON_STATUS=$'Policy - fbf-fallback (Status: FAIL)\nPolicy - other-policy (Status: PASS)'
ipmon_state="$(fbf_ipmon_policy_state fbf-fallback "$IPMON_STATUS" 2>/dev/null || printf INVALID)"
checki IPMON_FAIL_STATE FAIL "$ipmon_state"
ipmon_state="$(fbf_ipmon_policy_state fbf-fallback 'Policy - fbf-fallback (Status: PASS)' 2>/dev/null || printf INVALID)"
checki IPMON_PASS_STATE PASS "$ipmon_state"
ipmon_state="$(fbf_ipmon_policy_state fbf-fallback 'Policy - fbf-fallback (Status: PARTIAL)' 2>/dev/null || printf INVALID)"
checki IPMON_PARTIAL_STATE PARTIAL "$ipmon_state"
ipmon_state="$(fbf_ipmon_policy_state fbf-fallback 'Policy - other (Status: FAIL)' 2>/dev/null || printf INVALID)"
checki IPMON_MISSING_POLICY INVALID "$ipmon_state"
ipmon_state="$(fbf_ipmon_policy_state fbf-fallback $'Policy - fbf-fallback (Status: FAIL)\nPolicy - fbf-fallback (Status: PASS)' 2>/dev/null || printf INVALID)"
checki IPMON_DUPLICATE_POLICY INVALID "$ipmon_state"

ROUTE_ACTION=$'Instance Prefix Next-Hop State\nISP-B 0.0.0.0/0 172.16.50.1 APPLIED'
if fbf_ipmon_route_action_present ISP-B 0.0.0.0/0 172.16.50.1 APPLIED "$ROUTE_ACTION"; then got=YES; else got=NO; fi
checki IPMON_FALLBACK_ACTION YES "$got"
if fbf_ipmon_route_action_present ISP-B 0.0.0.0/0 172.16.50.1 PENDING "$ROUTE_ACTION"; then got=YES; else got=NO; fi
checki IPMON_PENDING_ACTION NO "$got"
if fbf_ipmon_route_action_present ISP-B 0.0.0.0/0 172.16.80.1 APPLIED "$ROUTE_ACTION"; then got=YES; else got=NO; fi
checki IPMON_WRONG_NEXT_HOP NO "$got"

checkv() {
	local name="$1" want="$2" old="$3" new="$4" routes="$5" got
	got="$(fbf_table_transition_verdict "$old" "$new" "$routes" "${6:-}")"
	checki "$name" "$want" "${got%% *}"
}
checkv TABLE_FALLBACK_PASS PASS 172.16.80.1 172.16.50.1 \
	"default via 172.16.50.1 dev wan50 proto static"
checkv TABLE_OLD_GATEWAY_FAIL FAIL 172.16.80.1 172.16.50.1 \
	"default via 172.16.80.1 dev wan80 proto static"
checkv TABLE_BOTH_GATEWAYS_FAIL FAIL 172.16.80.1 172.16.50.1 \
	"default proto static
    nexthop via 172.16.80.1 dev wan80 weight 1
    nexthop via 172.16.50.1 dev wan50 weight 1"
checkv TABLE_NO_FALLBACK_FAIL FAIL 172.16.80.1 172.16.50.1 \
	"default via 172.16.60.1 dev wan60 proto static"
checkv TABLE_EMPTY_UNKNOWN UNKNOWN 172.16.80.1 172.16.50.1 ""
checkv TABLE_UNREADABLE_UNKNOWN UNKNOWN 172.16.80.1 172.16.50.1 \
	"route probe failed"

neighbor="$(fbf_neighbor_snapshot 172.16.80.1 wan80 '[]' 2>/dev/null || printf INVALID)"
checki NEIGHBOR_ABSENT ABSENT "$neighbor"
neighbor="$(fbf_neighbor_snapshot 172.16.80.1 wan80 \
	'[{ "dst":"172.16.80.1", "dev":"wan80", "lladdr":"02:00:00:00:80:01", "state":"PERMANENT", "flags":["router"] }]' \
	2>/dev/null || printf INVALID)"
checki NEIGHBOR_PERMANENT_ROUTER 'PRESENT|02:00:00:00:80:01|PERMANENT|router' "$neighbor"
neighbor="$(fbf_neighbor_snapshot 172.16.80.1 wan80 \
	'[{ "dst":"172.16.80.1", "dev":"wan81", "lladdr":"02:00:00:00:80:02", "state":"PERMANENT" }]' \
	2>/dev/null || printf INVALID)"
checki NEIGHBOR_OTHER_DEVICE_INVALID INVALID "$neighbor"
neighbor="$(fbf_neighbor_snapshot 172.16.80.1 wan80 \
	'[{ "dst":"172.16.80.1", "dev":"wan80", "state":"FAILED" }, { "dst":"172.16.80.1", "dev":"wan81", "state":"FAILED" }]' \
	2>/dev/null || printf INVALID)"
checki NEIGHBOR_CROSS_DEVICE_AMBIGUOUS_INVALID INVALID "$neighbor"
neighbor="$(fbf_neighbor_snapshot 172.16.80.1 wan80 \
	'[{ "dst":"172.16.80.1", "dev":"wan80", "lladdr":"02:00:00:00:80:01", "state":"REACHABLE", "flags":["unknown"] }]' \
	2>/dev/null || printf INVALID)"
checki NEIGHBOR_UNKNOWN_FLAG_INVALID INVALID "$neighbor"
neighbor="$(fbf_neighbor_snapshot 172.16.80.1 wan80 \
	'[{ "dst":"172.16.80.1", "dev":"wan80", "state":"FAILED" }, { "dst":"172.16.80.1", "dev":"wan80", "state":"FAILED" }]' \
	2>/dev/null || printf INVALID)"
checki NEIGHBOR_DUPLICATE_INVALID INVALID "$neighbor"
neighbor="$(fbf_neighbor_snapshot 172.16.80.1 wan80 \
	'[{ "dst":"172.16.80.1", "dev":"wan80", "state":"FAILED" }]' \
	2>/dev/null || printf INVALID)"
checki NEIGHBOR_FAILED_EMPTY_LLADDR 'PRESENT||FAILED|' "$neighbor"
IFS='|' read -r neighbor_kind neighbor_lladdr neighbor_nud neighbor_flags <<<"$neighbor"
checki NEIGHBOR_FAILED_EMPTY_LLADDR_PARSE 'PRESENT||FAILED|' \
	"$neighbor_kind|$neighbor_lladdr|$neighbor_nud|$neighbor_flags"
neighbor="$(fbf_neighbor_snapshot 172.16.80.1 wan80 \
	'[{ "dst":"172.16.80.1", "dev":"wan80", "state":"NONE" }]' \
	2>/dev/null || printf INVALID)"
checki NEIGHBOR_NONE_EMPTY_LLADDR 'PRESENT||NONE|' "$neighbor"

fallback_capture() {
	local marked_source="${1:-172.16.50.8}" marked_tos="${2:-0x68}"
	local marked_id="${3:-44001}" control_id="${4:-44002}"
	local control_source="${5:-172.16.80.8}" marked_ip_id="${6:-}" control_ip_id="${7:-}"
	local control_tos="${8:-0x0}"
	local seq marked_packet_id control_packet_id
	for seq in 1 2 3; do
		marked_packet_id="$seq"
		control_packet_id="$seq"
		[[ -z "$marked_ip_id" ]] || marked_packet_id="$marked_ip_id"
		[[ -z "$control_ip_id" ]] || control_packet_id="$control_ip_id"
		printf '22:13:20.00000%s 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos %s, ttl 64, id %s, offset 0, flags [DF], proto ICMP (1), length 84)\n    %s > 172.16.80.201: ICMP echo request, id %s, seq %s, length 64\n' \
			"$seq" "$marked_tos" "$marked_packet_id" "$marked_source" "$marked_id" "$seq"
		printf '22:13:21.00000%s 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: (tos %s, ttl 64, id %s, offset 0, flags [DF], proto ICMP (1), length 84)\n    %s > 172.16.80.201: ICMP echo request, id %s, seq %s, length 64\n' \
			"$seq" "$control_tos" "$control_packet_id" "$control_source" "$control_id" "$seq"
	done
}
checkf() {
	local name="$1" want="$2" source="${3:-172.16.50.8}" tos="${4:-0x68}"
	local control_source="${5:-172.16.80.8}" control_tos="${6:-0x0}" got
	got="$(fbf_peer_fallback_verdict 172.16.80.201 3 44001 44002 172.16.50.8 172.16.80.8 \
		"$(fallback_capture "$source" "$tos" 44001 44002 "$control_source" '' '' "$control_tos")")"
	checki "$name" "$want" "${got%% *}"
}

checkf FALLBACK_SOURCE_NAT_PASS PASS
checkf FALLBACK_ECN_DSCP_PASS PASS 172.16.50.8 '0x6b,CE' 172.16.80.8 '0x2,ECT(0)'
checkf FALLBACK_OLD_SOURCE_FAIL FAIL 172.16.80.8
checkf FALLBACK_WRONG_DSCP_FAIL FAIL 172.16.50.8 0x0
checkf FALLBACK_WRONG_DSCP_EF_FAIL FAIL 172.16.50.8 0xb8
checkf FALLBACK_CONTROL_WRONG_DSCP_FAIL FAIL 172.16.50.8 0x68 172.16.80.8 0x68
checkf FALLBACK_CONTROL_SOURCE_FAIL FAIL 172.16.50.8 0x68 172.16.50.8
stale_ids="$(fallback_capture 172.16.50.8 0x68 44003 44004 172.16.80.8 44001 44002)"
verdict="$(fbf_peer_fallback_verdict 172.16.80.201 3 44001 44002 \
	172.16.50.8 172.16.80.8 "$stale_ids")"
checki FALLBACK_STALE_IDS_FAIL FAIL "${verdict%% *}"
no_verbose_fallback=$'22:13:20.000001 02:00:00:00:80:01 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: 172.16.50.8 > 172.16.80.201: ICMP echo request, id 44001, seq 1, length 64\n22:13:20.000002 02:00:00:00:80:08 > 02:00:00:00:80:ee, ethertype IPv4 (0x0800), length 98: 172.16.80.8 > 172.16.80.201: ICMP echo request, id 44002, seq 1, length 64'
verdict="$(fbf_peer_fallback_verdict 172.16.80.201 1 44001 44002 \
	172.16.50.8 172.16.80.8 "$no_verbose_fallback")"
checki FALLBACK_NO_VERBOSE_FAIL FAIL "${verdict%% *}"
verdict="$(fbf_peer_fallback_verdict 172.16.80.201 3 44001 44002 \
	172.16.50.8 172.16.80.8 '')"
checki FALLBACK_NO_CAPTURE_FAIL FAIL "${verdict%% *}"
REAL_FALLBACK_FIXTURE="$(<"${FIXTURE_DIR}/capture-fbf-peer-fallback.txt")"
verdict="$(fbf_peer_fallback_verdict 172.16.80.201 3 44001 44002 \
	172.16.50.8 172.16.80.8 "$REAL_FALLBACK_FIXTURE")"
checki FALLBACK_REAL_FIXTURE PASS "${verdict%% *}"
verdict="$(fbf_peer_fallback_verdict 172.16.80.201 3 044001 44001 \
	172.16.50.8 172.16.80.8 "$REAL_FALLBACK_FIXTURE")"
if [[ "$verdict" == FAIL\ *"invalid destination, sources, minimum or ICMP identifier"* ]]; then
	pass=$((pass + 1)); printf 'ok   %-26s -> FAIL\n' FALLBACK_DUP_PADDED_ID_FAIL
else
	fail=$((fail + 1)); printf 'FAIL %-26s -> want FAIL (invalid ICMP identifier) got %s\n' FALLBACK_DUP_PADDED_ID_FAIL "$verdict"
fi

# --- End-to-end real tcpdump -e -nn -vv -l -r pcap canary (#19428) ----------
# Synthesize real Ethernet (+ 802.1Q VLAN) IPv4/IPv6 ICMP echo request pcaps
# and pipe them through the installed tcpdump binary with the exact flags used
# by test-fbf-steering.sh so the selftest cannot drift from real tcpdump output.
TCPDUMP_BIN="$(command -v tcpdump 2>/dev/null || true)"
if [[ -z "$TCPDUMP_BIN" ]]; then
	for cand in /usr/sbin/tcpdump /sbin/tcpdump; do
		if [[ -x "$cand" ]]; then TCPDUMP_BIN="$cand"; break; fi
	done
fi
if command -v python3 >/dev/null 2>&1 && [[ -n "$TCPDUMP_BIN" ]]; then
	PCAP_TMP="$(mktemp -d)"
	trap 'rm -rf "$PCAP_TMP"' EXIT
	if ! python3 - "$PCAP_TMP" 2>"$PCAP_TMP/gen.err" <<'PYEOF'
import os, socket, struct, sys

out_dir = sys.argv[1]

def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def mac_bytes(addr: str) -> bytes:
    return bytes(int(octet, 16) for octet in addr.split(":"))

def eth_hdr(src_mac: str, dst_mac: str, etype: int, vlan=None) -> bytes:
    if vlan is not None:
        return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!HHH", 0x8100, vlan, etype)
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", etype)

def ipv4_echo(src_mac: str, dst_mac: str, src_ip: str, dst_ip: str, tos: int,
              ip_id: int, icmp_id: int, seq: int, vlan=None) -> bytes:
    payload = b"\x00" * 56
    icmp0 = struct.pack("!BBHHH", 8, 0, 0, icmp_id, seq) + payload
    icmp = struct.pack("!BBHHH", 8, 0, checksum(icmp0), icmp_id, seq) + payload
    total = 20 + len(icmp)
    ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, tos, total, ip_id, 0x4000, 64, 1, 0,
                      socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, tos, total, ip_id, 0x4000, 64, 1, checksum(ip0),
                         socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    return eth_hdr(src_mac, dst_mac, 0x0800, vlan=vlan) + ip_hdr + icmp

def ipv6_echo(src_mac: str, dst_mac: str, src_ip: str, dst_ip: str, tc: int,
              flowlabel: int, icmp_id: int, seq: int, vlan=None) -> bytes:
    payload = b"\x00" * 56
    icmp0 = struct.pack("!BBHHH", 128, 0, 0, icmp_id, seq) + payload
    sb = socket.inet_pton(socket.AF_INET6, src_ip)
    db = socket.inet_pton(socket.AF_INET6, dst_ip)
    pseudo = sb + db + struct.pack("!IHBB", len(icmp0), 0, 0, 58)
    icmp = struct.pack("!BBHHH", 128, 0, checksum(pseudo + icmp0), icmp_id, seq) + payload
    vtf = (6 << 28) | ((tc & 0xFF) << 20) | (flowlabel & 0xFFFFF)
    ip6_hdr = struct.pack("!IHBB16s16s", vtf, len(icmp), 58, 64, sb, db)
    return eth_hdr(src_mac, dst_mac, 0x86DD, vlan=vlan) + ip6_hdr + icmp

def write_pcap(name: str, frames) -> None:
    with open(os.path.join(out_dir, name), "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, frame in enumerate(frames, 1):
            fh.write(struct.pack("<IIII", 1700000000, idx, len(frame), len(frame)))
            fh.write(frame)

write_pcap("egress-ok.pcap", [
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x68, 1, 2001, 1),
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x6b, 2, 2001, 2),
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x68, 3, 2001, 3, vlan=80),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 4, 2002, 1),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x02, 5, 2002, 2),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 6, 2002, 3, vlan=80),
    ipv6_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x68, 0, 2003, 1),
    ipv6_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x6a, 0x12345, 2003, 2),
    ipv6_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x68, 0, 2003, 3, vlan=80),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0, 2004, 1),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0x54321, 2004, 2),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0, 2004, 3, vlan=80),
])
write_pcap("egress-wrong-dscp.pcap", [
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0xb8, 1, 2001, 1),
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0xb8, 2, 2001, 2),
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0xb8, 3, 2001, 3),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 4, 2002, 1),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 5, 2002, 2),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 6, 2002, 3),
    ipv6_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0xb8, 0, 2003, 1),
    ipv6_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0xb8, 0, 2003, 2),
    ipv6_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0xb8, 0, 2003, 3),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0, 2004, 1),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0, 2004, 2),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0, 2004, 3),
])
write_pcap("egress-wrong-mac.pcap", [
    ipv4_echo("02:00:00:00:80:02", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x68, 1, 2001, 1),
    ipv4_echo("02:00:00:00:80:02", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x68, 2, 2001, 2),
    ipv4_echo("02:00:00:00:80:02", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x68, 3, 2001, 3),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 4, 2002, 1),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 5, 2002, 2),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 6, 2002, 3),
    ipv6_echo("02:00:00:00:80:02", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x68, 0, 2003, 1),
    ipv6_echo("02:00:00:00:80:02", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x68, 0, 2003, 2),
    ipv6_echo("02:00:00:00:80:02", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x68, 0, 2003, 3),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0, 2004, 1),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0, 2004, 2),
    ipv6_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "2001:559:8585:80::8", "2001:559:8585:80::201", 0x00, 0, 2004, 3),
])
write_pcap("fallback-ok.pcap", [
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.50.8", "172.16.80.201", 0x68, 11, 44001, 1),
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.50.8", "172.16.80.201", 0x6b, 12, 44001, 2),
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.50.8", "172.16.80.201", 0x68, 13, 44001, 3, vlan=80),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 14, 44002, 1),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x02, 15, 44002, 2),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 16, 44002, 3, vlan=80),
])
write_pcap("fallback-wrong-dscp.pcap", [
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.50.8", "172.16.80.201", 0xb8, 21, 44001, 1),
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.50.8", "172.16.80.201", 0xb8, 22, 44001, 2),
    ipv4_echo("02:00:00:00:80:01", "02:00:00:00:80:ee", "172.16.50.8", "172.16.80.201", 0xb8, 23, 44001, 3),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 24, 44002, 1),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 25, 44002, 2),
    ipv4_echo("02:00:00:00:80:08", "02:00:00:00:80:ee", "172.16.80.8", "172.16.80.201", 0x00, 26, 44002, 3),
])
PYEOF
	then
		fail=$((fail + 1))
		printf 'FAIL %-26s -> pcap generator failed: %s\n' TCPDUMP_CANARY_GEN "$(cat "$PCAP_TMP/gen.err")"
	else
		tcpdump_ok=1
		for stem in egress-ok egress-wrong-dscp egress-wrong-mac fallback-ok fallback-wrong-dscp; do
			if ! "$TCPDUMP_BIN" -e -nn -vv -l -r "$PCAP_TMP/${stem}.pcap" >"$PCAP_TMP/${stem}.txt" 2>"$PCAP_TMP/${stem}.err" || [[ ! -s "$PCAP_TMP/${stem}.txt" ]]; then
				fail=$((fail + 1))
				printf 'FAIL %-26s -> tcpdump -r failed for %s: %s\n' TCPDUMP_CANARY_RUN "$stem" "$(cat "$PCAP_TMP/${stem}.err")"
				tcpdump_ok=0
			fi
		done
		if (( tcpdump_ok )); then
			egress_ok_txt="$(<"$PCAP_TMP/egress-ok.txt")"
			egress_wrong_dscp_txt="$(<"$PCAP_TMP/egress-wrong-dscp.txt")"
			egress_wrong_mac_txt="$(<"$PCAP_TMP/egress-wrong-mac.txt")"
			fallback_ok_txt="$(<"$PCAP_TMP/fallback-ok.txt")"
			fallback_wrong_dscp_txt="$(<"$PCAP_TMP/fallback-wrong-dscp.txt")"
			# Non-vacuous format pins: verify real tcpdump actually emitted
			# multi-line IPv4, 802.1Q VLAN, and IPv6 TC=0 omitted-class lines.
			if grep -Eq '^[[:space:]]+172\.16\.80\.8 > 172\.16\.80\.201: ICMP echo request' "$PCAP_TMP/egress-ok.txt"; then
				got=YES
			else
				got=NO
			fi
			checki CANARY_IPV4_MULTILINE YES "$got"
			if grep -Fq '(hlim 64,' "$PCAP_TMP/egress-ok.txt" && grep -Fq 'ethertype 802.1Q (0x8100)' "$PCAP_TMP/egress-ok.txt"; then
				got=YES
			else
				got=NO
			fi
			checki CANARY_IPV6_TC0_VLAN YES "$got"
			checke CANARY_TCPDUMP_V4_PASS        PASS 4 172.16.80.201 "$GW_MAC4" 3 "$egress_ok_txt"
			checke CANARY_TCPDUMP_V6_PASS        PASS 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$egress_ok_txt"
			checke CANARY_TCPDUMP_V4_WRONG_DSCP  FAIL 4 172.16.80.201 "$GW_MAC4" 3 "$egress_wrong_dscp_txt"
			checke CANARY_TCPDUMP_V6_WRONG_DSCP  FAIL 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$egress_wrong_dscp_txt"
			checke CANARY_TCPDUMP_V4_WRONG_MAC   FAIL 4 172.16.80.201 "$GW_MAC4" 3 "$egress_wrong_mac_txt"
			checke CANARY_TCPDUMP_V6_WRONG_MAC   FAIL 6 2001:559:8585:80::201 "$GW_MAC6" 3 "$egress_wrong_mac_txt"
			verdict="$(fbf_peer_fallback_verdict 172.16.80.201 3 44001 44002 172.16.50.8 172.16.80.8 "$fallback_ok_txt")"
			checki CANARY_TCPDUMP_FALLBACK_PASS  PASS "${verdict%% *}"
			verdict="$(fbf_peer_fallback_verdict 172.16.80.201 3 44001 44002 172.16.50.8 172.16.80.8 "$fallback_wrong_dscp_txt")"
			checki CANARY_TCPDUMP_FALLBACK_DSCP  FAIL "${verdict%% *}"
		fi
	fi
else
	skipped=$((skipped + 1))
	printf 'SKIP: real tcpdump -r pcap canary requires python3 and tcpdump\n'
fi

# --- #20248: newest-first RenderCommitHistory (#16721) ownership check ------
check_ch() {
	local name="$1" want="$2" marker="$3" hist="$4" got
	if fbf_commit_history_latest_owned "$marker" "$hist"; then got=YES; else got=NO; fi
	if [[ "$got" == "$want" ]]; then
		pass=$((pass + 1)); printf 'ok   %-26s -> %s\n' "$name" "$got"
	else
		fail=$((fail + 1)); printf 'FAIL %-26s -> want %s got %s\n' "$name" "$want" "$got"
	fi
}

HIST_OWNED=$'   0  2026-04-01 00:01:00  commit  root  fbf-steering-test-42\n   1  2026-04-01 00:00:00  commit  root  baseline-config'
HIST_OWNED_USER=$'   0  2026-04-01 00:01:00  commit  cli:ps  fbf-steering-test-42\n   1  2026-04-01 00:00:00  commit  unknown  baseline-config'
HIST_FOREIGN_TOP=$'   0  2026-04-01 00:02:00  commit  root  external-change\n   1  2026-04-01 00:01:00  commit  root  fbf-steering-test-42\n   2  2026-04-01 00:00:00  commit  root  baseline-config'
HIST_PENDING=$'   0  2026-04-01 00:01:00  commit  root  fbf-steering-test-42\n   1  2026-04-01 00:00:00  commit  root  baseline-config\n<rollback pending>'
HIST_UNLABELLED_TOP=$'      2026-04-01 00:02:00  auto_rollback  unknown  timeout\n   0  2026-04-01 00:01:00  commit  root  fbf-steering-test-42'
HIST_OLD_NO_PRINCIPAL=$'  0  2026-04-01 00:01:00  commit  fbf-steering-test-42'

check_ch CH_OWNED_NEWEST       YES "fbf-steering-test-42" "$HIST_OWNED"
check_ch CH_OWNED_PRINCIPAL    YES "fbf-steering-test-42" "$HIST_OWNED_USER"
check_ch CH_FOREIGN_NEWEST     NO  "fbf-steering-test-42" "$HIST_FOREIGN_TOP"
check_ch CH_ROLLBACK_PENDING   NO  "fbf-steering-test-42" "$HIST_PENDING"
check_ch CH_UNLABELLED_TOP     NO  "fbf-steering-test-42" "$HIST_UNLABELLED_TOP"
check_ch CH_PRE16721_NO_PRINC  NO  "fbf-steering-test-42" "$HIST_OLD_NO_PRINCIPAL"
check_ch CH_EMPTY_HISTORY      NO  "fbf-steering-test-42" "No commit history available"
check_ch CH_EMPTY_MARKER       NO  ""                     "$HIST_OWNED"

# --- #20249: healthy PASS policy renders `(none applied)` scoped per policy --
check_nra() {
	local name="$1" want="$2" policy="$3" status="$4" got
	if fbf_ipmon_policy_no_route_action "$policy" "$status"; then got=YES; else got=NO; fi
	if [[ "$got" == "$want" ]]; then
		pass=$((pass + 1)); printf 'ok   %-26s -> %s\n' "$name" "$got"
	else
		fail=$((fail + 1)); printf 'FAIL %-26s -> want %s got %s\n' "$name" "$want" "$got"
	fi
}

IPMON_HEALTHY_REAL=$'Policy - fbf-fallback (Status: PASS)\n  RPM Probes:\n    Probe name           Test Name        Address          Status\n    ---------------------- --------------- ---------------- ---------\n    FBF-ISP-B              isp-b-gw         -                PASS\n  Route-Action:\n    (none applied)\n  Transitions: 0\n'
IPMON_HEALTHY_PLURAL=$'Policy - fbf-fallback (Status: PASS)\n  Route-Actions:\n    (none applied)\n  Transitions: 0\n'
IPMON_HEALTHY_WITH_OTHER=$'Policy - other-pol (Status: FAIL)\n  Route-Action:\n    route-instance    route             next-hop         state\n    ----------------- ----------------- ---------------- --------------------\n    ISP-B             0.0.0.0/0         172.16.80.1      APPLIED\n\nPolicy - fbf-fallback (Status: PASS)\n  Route-Action:\n    (none applied)\n  Transitions: 0\n'
IPMON_APPLIED_OVERRIDE=$'Policy - fbf-fallback (Status: PASS)\n  Route-Action:\n    route-instance    route             next-hop         state\n    ----------------- ----------------- ---------------- --------------------\n    ISP-B             0.0.0.0/0         172.16.50.1      APPLIED\n'
IPMON_PENDING_OVERRIDE=$'Policy - fbf-fallback (Status: PASS)\n  Route-Action:\n    ISP-B             0.0.0.0/0         172.16.50.1      PENDING\n'
IPMON_NO_RA_SECTION=$'Policy - fbf-fallback (Status: PASS)\n  Transitions: 0\n'

check_nra IPMON_HEALTHY_NONE_APPLIED YES fbf-fallback "$IPMON_HEALTHY_REAL"
check_nra IPMON_HEALTHY_PLURAL_RA    YES fbf-fallback "$IPMON_HEALTHY_PLURAL"
check_nra IPMON_HEALTHY_SCOPED       YES fbf-fallback "$IPMON_HEALTHY_WITH_OTHER"
check_nra IPMON_APPLIED_REJECTED     NO  fbf-fallback "$IPMON_APPLIED_OVERRIDE"
check_nra IPMON_PENDING_REJECTED     NO  fbf-fallback "$IPMON_PENDING_OVERRIDE"
check_nra IPMON_MISSING_RA_SECTION   NO  fbf-fallback "$IPMON_NO_RA_SECTION"
check_nra IPMON_MISSING_POLICY_NRA   NO  fbf-fallback "No IP monitoring policies configured"

printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skipped"
if (( fail != 0 )); then
	exit 1
fi
if (( skipped != 0 )); then
	exit 77
fi
exit 0

