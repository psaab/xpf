#!/usr/bin/env bash
# Hermetic self-test for test/incus/test-wire-properties.sh (#19549).
#
# Drives the real test/incus/test-wire-properties.sh end-to-end against a
# deterministic, stateful fake `incus` binary (no live Incus, no cluster,
# no network) that also syntax-checks every remote `sh -c` body with `sh -n`.
# Proves:
#   - real DUT-sourced ICMP Type 3 Code 4 (mtu 1300) + top-level DF=1 probe -> PASS
#   - pre-existing custom family inet MTU is restored verbatim (not deleted)
#   - plain echo reply -> FAIL (never PASS) + MTU restored cleanly
#   - local sender EMSGSIZE ('message too long') without wire DUT PTB -> FAIL + MTU restored
#   - silent drop -> FAIL + MTU restored
#   - wrong advertised MTU / wrong source IP -> FAIL + MTU restored
#   - bad IPv4 header checksum AND real tcpdump 4.99.6 `(wrong icmp cksum ...)` -> FAIL + MTU restored
#   - PTB-only capture without top-level outbound DF=1 echo request -> FAIL + MTU restored
#   - post-SNAT leaked embedded quote in DUT PTB -> FAIL + MTU restored
#   - Gate 1.2 inbound-only filter + outbound TX offload `[bad icmp6 cksum]` -> PASS
#   - Gate 1.2 bad inbound ICMPv6 checksum / missing wire echo reply -> FAIL
#   - start_trust_capture failure -> FAIL + cleanup + MTU restored
#   - falsifiable SIGTERM mid-probe -> rc=143, aborts before Gate 1.2, EXIT trap restores MTU + flushes cache
#   - failed restore commit AND live MTU stuck at 1300 after commit -> FAIL
#   - preflight cli_show failure, stopped host, small ingress MTU, invalid numeric knob -> exit 77, zero mutation
#   - Makefile does not falsely advertise NPTv6 checksum neutrality on test-wire-properties

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1007
ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)
TARGET="${XPF_WIRE_PROPERTIES_TARGET:-${ROOT}/test/incus/test-wire-properties.sh}"

PASS=0
FAIL=0
ACTIVE_CHILD_PID=""
ok()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); }

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE" 2>/dev/null || { echo "FATAL: cannot create $TMP_BASE" >&2; exit 2; }
WORK=$(mktemp -d "${TMP_BASE}/xpf-wire-properties-selftest.XXXXXX") \
	|| { echo "FATAL: mktemp failed under $TMP_BASE" >&2; exit 2; }

cleanup_selftest() {
	local rc=$?
	trap '' EXIT INT TERM
	if [[ -n "$ACTIVE_CHILD_PID" ]]; then
		kill -TERM "$ACTIVE_CHILD_PID" 2>/dev/null || true
		kill -KILL "$ACTIVE_CHILD_PID" 2>/dev/null || true
		wait "$ACTIVE_CHILD_PID" 2>/dev/null || true
		ACTIVE_CHILD_PID=""
	fi
	if [[ -n "${WORK:-}" && -d "$WORK" ]]; then
		rm -rf "$WORK"
	fi
	exit "$rc"
}
on_selftest_sig() {
	trap '' INT TERM
	exit 143
}
trap cleanup_selftest EXIT
trap on_selftest_sig INT TERM

mkdir -p "${WORK}/bin"

cat >"${WORK}/bin/incus" <<'STUB'
#!/usr/bin/env bash
set -u

STATE_DIR="${FAKE_INCUS_STATE_DIR:?}"
SCENARIO="${FAKE_INCUS_SCENARIO:-good}"
VERB="${1:-}"
shift || true

case "$VERB" in
list)
	exit 0
	;;
info)
	host="${1:-}"
	if [[ "${FAKE_STOPPED_HOST:-}" == "$host" ]]; then
		echo "Status: STOPPED"
	else
		echo "Status: RUNNING"
	fi
	exit 0
	;;
exec)
	host="${1:-}"
	shift || true
	if [[ "${1:-}" == "--" ]]; then
		shift
	fi
	cmd_str="$*"

	# Validate every remote `sh -c` script body with `sh -n` so remote syntax
	# regressions cannot hide behind substring mocks.
	if [[ "${1:-}" == "sh" && "${2:-}" == "-c" ]]; then
		body="${3:-}"
		if ! sh -n -c "$body" 2>"${STATE_DIR}/shn.err"; then
			echo "fake incus: remote sh -c syntax error:" >&2
			cat "${STATE_DIR}/shn.err" >&2
			exit 2
		fi
	fi

	# Capability probes
	if [[ "$cmd_str" == *"command -v ping"* || "$cmd_str" == *"command -v cli"* ]]; then
		exit 0
	fi

	# Route lookups on trust-host
	if [[ "$host" == "trust-host" && "$cmd_str" == "ip -o -4 route get "* ]]; then
		echo "10.0.2.102 via 10.0.1.10 dev eth0 src 10.0.1.102 uid 0"
		exit 0
	fi
	if [[ "$host" == "trust-host" && "$cmd_str" == "ip -o -6 route get "* ]]; then
		echo "2001:559:8585:bf02::102 via 2001:559:8585:bf01::1 dev eth0 src 2001:559:8585:bf01::102 metric 1024 pref medium"
		exit 0
	fi

	# Link MTU queries
	if [[ "$host" == "trust-host" && "$cmd_str" == "ip -o link show dev "* ]]; then
		trust_mtu="${FAKE_TRUST_MTU:-1500}"
		echo "2: eth0@if9: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu ${trust_mtu} qdisc noqueue state UP mode DEFAULT group default qlen 1000"
		exit 0
	fi
	if [[ "$host" == "xpf-fw" && "$cmd_str" == "ip -o link show dev "* ]]; then
		cur_mtu=$(cat "${STATE_DIR}/fw_mtu")
		echo "3: ge-0-0-1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu ${cur_mtu} qdisc fq_codel state UP mode DEFAULT group default qlen 1000"
		exit 0
	fi

	# Route cache flush
	if [[ "$host" == "trust-host" && "$cmd_str" == "ip route flush cache" ]]; then
		printf 'route-flush\n' >>"${STATE_DIR}/events.log"
		exit 0
	fi

	# Firewall CLI
	if [[ "$host" == "xpf-fw" && "$cmd_str" == "bash -lc cli" ]]; then
		stdin_cmds=$(cat)
		printf 'CLI:%s\n---\n' "$stdin_cmds" >>"${STATE_DIR}/cli.log"
		if grep -q '^show configuration interfaces ge-0/0/1 | display set' <<<"$stdin_cmds"; then
			if [[ "$SCENARIO" == "cli_show_fail" ]]; then
				echo "error: daemon socket unavailable" >&2
				exit 1
			fi
			printf 'xpf> show configuration interfaces ge-0/0/1 | display set\n'
			if [[ -f "${STATE_DIR}/fw_cfg" ]]; then
				cat "${STATE_DIR}/fw_cfg"
			fi
			exit 0
		fi
		if grep -q '^set interfaces ge-0/0/1 unit 0 family inet mtu ' <<<"$stdin_cmds"; then
			new_mtu=$(sed -n 's/^set interfaces ge-0\/0\/1 unit 0 family inet mtu \([0-9][0-9]*\).*/\1/p' <<<"$stdin_cmds" | tail -1)
			if [[ "$SCENARIO" == "restore_fail" && "$new_mtu" != "1300" ]]; then
				echo "error: simulated restore commit failure"
				exit 1
			fi
			printf '%s\n' "$new_mtu" >"${STATE_DIR}/fw_mtu"
			grep -v '^set interfaces ge-0/0/1 unit 0 family inet mtu ' "${STATE_DIR}/fw_cfg" >"${STATE_DIR}/fw_cfg.tmp" || true
			mv "${STATE_DIR}/fw_cfg.tmp" "${STATE_DIR}/fw_cfg"
			printf 'set interfaces ge-0/0/1 unit 0 family inet mtu %s\n' "$new_mtu" >>"${STATE_DIR}/fw_cfg"
			printf 'mtu-set:%s\n' "$new_mtu" >>"${STATE_DIR}/events.log"
			echo "commit complete"
			exit 0
		fi
		if grep -q '^delete interfaces ge-0/0/1 unit 0 family inet mtu' <<<"$stdin_cmds"; then
			if [[ "$SCENARIO" == "restore_fail" ]]; then
				echo "error: simulated restore commit failure"
				exit 1
			fi
			if [[ "$SCENARIO" != "restore_mtu_stuck" ]]; then
				printf '1500\n' >"${STATE_DIR}/fw_mtu"
			fi
			grep -v '^set interfaces ge-0/0/1 unit 0 family inet mtu ' "${STATE_DIR}/fw_cfg" >"${STATE_DIR}/fw_cfg.tmp" || true
			mv "${STATE_DIR}/fw_cfg.tmp" "${STATE_DIR}/fw_cfg"
			printf 'mtu-delete->%s\n' "$(cat "${STATE_DIR}/fw_mtu")" >>"${STATE_DIR}/events.log"
			echo "commit complete"
			exit 0
		fi
		echo "commit complete"
		exit 0
	fi

	# Remote capture start/stop on trust-host
	if [[ "$host" == "trust-host" && "${1:-}" == "sh" && "${2:-}" == "-c" ]]; then
		body="${3:-}"
		base="${5:-}"
		filter="${7:-}"
		if [[ "$body" == *"nohup tcpdump"* ]]; then
			printf 'cap-start:%s:%s\n' "$base" "$filter" >>"${STATE_DIR}/events.log"
			if [[ "$SCENARIO" == "cap_start_fail" && "$base" == *"-pmtud" ]]; then
				exit 1
			fi
			exit 0
		fi
		if [[ "$body" == *"kill -TERM"* ]]; then
			printf 'cap-stop:%s\n' "$base" >>"${STATE_DIR}/events.log"
			if [[ "$base" == *"-pmtud" ]]; then
				case "$SCENARIO" in
				good|good_custom_mtu|restore_fail|restore_mtu_stuck|ipv6_bad_cksum|ipv6_tx_offload_ok|ipv6_no_wire_reply)
					cat <<'CAP'
12:00:00.000100 IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
12:00:00.000220 IP (tos 0x0, ttl 64, id 2002, offset 0, flags [none], proto ICMP (1), length 576)
    10.0.1.10 > 10.0.1.102: ICMP 10.0.2.102 unreachable - need to frag (mtu 1300), length 556
	IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
CAP
					;;
				plain_echo)
					cat <<'CAP'
12:00:00.000100 IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
12:00:00.000220 IP (tos 0x0, ttl 63, id 2002, offset 0, flags [none], proto ICMP (1), length 1400)
    10.0.2.102 > 10.0.1.102: ICMP echo reply, id 42, seq 1, length 1380
CAP
					;;
				local_emsgsize)
					# Nothing emitted onto the wire when sender fails locally with EMSGSIZE.
					;;
				silent_drop)
					cat <<'CAP'
12:00:00.000100 IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
CAP
					;;
				wrong_mtu)
					cat <<'CAP'
12:00:00.000100 IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
12:00:00.000220 IP (tos 0x0, ttl 64, id 2002, offset 0, flags [none], proto ICMP (1), length 576)
    10.0.1.10 > 10.0.1.102: ICMP 10.0.2.102 unreachable - need to frag (mtu 1400), length 556
	IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
CAP
					;;
				wrong_src)
					cat <<'CAP'
12:00:00.000100 IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
12:00:00.000220 IP (tos 0x0, ttl 64, id 2002, offset 0, flags [none], proto ICMP (1), length 576)
    10.0.2.102 > 10.0.1.102: ICMP 10.0.2.102 unreachable - need to frag (mtu 1300), length 556
	IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
CAP
					;;
				bad_cksum)
					cat <<'CAP'
12:00:00.000100 IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
12:00:00.000220 IP (tos 0x0, ttl 64, id 2002, offset 0, flags [none], proto ICMP (1), length 576, bad cksum 1234 (->5678)!)
    10.0.1.10 > 10.0.1.102: ICMP 10.0.2.102 unreachable - need to frag (mtu 1300), length 556
	IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
CAP
					;;
				wrong_icmp_cksum)
					# Real tcpdump 4.99.6 -nn -vv format for bad ICMPv4 checksum.
					cat <<'CAP'
12:00:00.000100 IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
12:00:00.000220 IP (tos 0x0, ttl 64, id 2002, offset 0, flags [none], proto ICMP (1), length 576)
    10.0.1.10 > 10.0.1.102: ICMP 10.0.2.102 unreachable - need to frag (mtu 1300), length 556 (wrong icmp cksum 8191 (->d4c4)!)
	IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
CAP
					;;
				ptb_only_no_outer_probe)
					# No top-level outbound DF=1 echo request: only the PTB quoting one.
					cat <<'CAP'
12:00:00.000220 IP (tos 0x0, ttl 64, id 2002, offset 0, flags [none], proto ICMP (1), length 576)
    10.0.1.10 > 10.0.1.102: ICMP 10.0.2.102 unreachable - need to frag (mtu 1300), length 556
	IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
CAP
					;;
				post_snat_quote_leak)
					# Embedded quote carries post-SNAT source 10.0.2.10 instead of 10.0.1.102.
					cat <<'CAP'
12:00:00.000100 IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.1.102 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
12:00:00.000220 IP (tos 0x0, ttl 64, id 2002, offset 0, flags [none], proto ICMP (1), length 576)
    10.0.1.10 > 10.0.1.102: ICMP 10.0.2.102 unreachable - need to frag (mtu 1300), length 556
	IP (tos 0x0, ttl 64, id 1001, offset 0, flags [DF], proto ICMP (1), length 1400)
    10.0.2.10 > 10.0.2.102: ICMP echo request, id 42, seq 1, length 1380
CAP
					;;
				esac
			elif [[ "$base" == *"-ipv6" ]]; then
				case "$SCENARIO" in
				ipv6_bad_cksum)
					cat <<'CAP'
12:00:01.000200 IP6 (hlim 63, next-header ICMPv6 (58) payload length: 64) 2001:559:8585:bf02::102 > 2001:559:8585:bf01::102: [bad icmp6 cksum 0x1111 -> 0x2222!] ICMP6, echo reply, id 7, seq 1
CAP
					;;
				ipv6_tx_offload_ok)
					# Outbound echo request carries TX checksum offload error; inbound reply is valid.
					cat <<'CAP'
12:00:01.000100 IP6 (hlim 64, next-header ICMPv6 (58) payload length: 64) 2001:559:8585:bf01::102 > 2001:559:8585:bf02::102: [bad icmp6 cksum 0x0000 -> 0xabcd!] ICMP6, echo request, id 7, seq 1
12:00:01.000200 IP6 (hlim 63, next-header ICMPv6 (58) payload length: 64) 2001:559:8585:bf02::102 > 2001:559:8585:bf01::102: [icmp6 sum ok] ICMP6, echo reply, id 7, seq 1
CAP
					;;
				ipv6_no_wire_reply)
					# Empty inbound capture despite ping6 printing 1 received.
					;;
				*)
					cat <<'CAP'
12:00:01.000200 IP6 (hlim 63, next-header ICMPv6 (58) payload length: 64) 2001:559:8585:bf02::102 > 2001:559:8585:bf01::102: [icmp6 sum ok] ICMP6, echo reply, id 7, seq 1
CAP
					;;
				esac
			fi
			exit 0
		fi
		exit 0
	fi

	# Pings on trust-host
	if [[ "$host" == "trust-host" && "${1:-}" == "ping" ]]; then
		if [[ "$cmd_str" == *"-6"* ]]; then
			echo "PING 2001:559:8585:bf02::102(2001:559:8585:bf02::102) 56 data bytes"
			echo "64 bytes from 2001:559:8585:bf02::102: icmp_seq=1 ttl=63 time=0.40 ms"
			echo "1 packets transmitted, 1 received, 0% packet loss, time 0ms"
			exit 0
		fi
		if [[ "$cmd_str" == *"-M do"* ]]; then
			# Record MTU observed on firewall at exact probe time.
			printf 'probe-at-fw-mtu:%s\n' "$(cat "${STATE_DIR}/fw_mtu")" >>"${STATE_DIR}/events.log"
			if [[ "$SCENARIO" == "sigterm_mid_probe" ]]; then
				printf 'ready\n' >"${STATE_DIR}/sigterm_ready"
				sleep 10
				exit 1
			fi
			case "$SCENARIO" in
			good|good_custom_mtu|restore_fail|restore_mtu_stuck|ipv6_bad_cksum|ipv6_tx_offload_ok|ipv6_no_wire_reply|wrong_mtu|wrong_src|bad_cksum|wrong_icmp_cksum|ptb_only_no_outer_probe|post_snat_quote_leak)
				echo "PING 10.0.2.102 (10.0.2.102) 1372(1400) bytes of data."
				echo "From 10.0.1.10 icmp_seq=1 Frag needed and DF set (mtu = 1300)"
				echo "1 packets transmitted, 0 received, +1 errors, 100% packet loss, time 0ms"
				exit 1
				;;
			plain_echo)
				echo "PING 10.0.2.102 (10.0.2.102) 1372(1400) bytes of data."
				echo "1380 bytes from 10.0.2.102: icmp_seq=1 ttl=63 time=0.50 ms"
				echo "1 packets transmitted, 1 received, 0% packet loss, time 0ms"
				exit 0
				;;
			local_emsgsize)
				echo "PING 10.0.2.102 (10.0.2.102) 1372(1400) bytes of data."
				echo "ping: local error: message too long, mtu=1300"
				echo "1 packets transmitted, 0 received, +1 errors, 100% packet loss, time 0ms"
				exit 1
				;;
			silent_drop)
				echo "PING 10.0.2.102 (10.0.2.102) 1372(1400) bytes of data."
				echo "1 packets transmitted, 0 received, 100% packet loss, time 0ms"
				exit 1
				;;
			esac
		fi
		# Baseline IPv4 ping
		echo "1 packets transmitted, 1 received, 0% packet loss, time 0ms"
		exit 0
	fi

	echo "unexpected fake incus exec: host=$host cmd=$cmd_str" >&2
	exit 2
	;;
*)
	echo "unexpected fake incus verb: $VERB" >&2
	exit 2
	;;
esac
STUB
chmod +x "${WORK}/bin/incus"

DEFAULT_FW_CFG=$'set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.10/24\nset interfaces ge-0/0/1 unit 0 family inet6 address 2001:559:8585:bf02::1/64\n'

run_case() {
	local name="$1" scenario="$2" init_mtu="${3:-1500}" init_cfg="${4:-$DEFAULT_FW_CFG}" extra_env="${5:-}"
	local sdir="${WORK}/case-${name}"
	mkdir -p "$sdir"
	printf '%s\n' "$init_mtu" >"${sdir}/fw_mtu"
	printf '%s' "$init_cfg" >"${sdir}/fw_cfg"
	: >"${sdir}/events.log"
	: >"${sdir}/cli.log"

	# shellcheck disable=SC2086
	env PATH="${WORK}/bin:${PATH}" \
		FAKE_INCUS_STATE_DIR="$sdir" \
		FAKE_INCUS_SCENARIO="$scenario" \
		XPF_WIRE_CAPTURE_WAIT=0 \
		XPF_WIRE_POST_PROBE_WAIT=0 \
		$extra_env \
		bash "$TARGET" >"${sdir}/out.log" 2>&1
	return $?
}

# 1. Real DUT-sourced ICMP Type 3 Code 4 with matching bottleneck MTU -> PASS
run_case good good 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-good"
if [[ "$rc" -eq 0 ]] &&
	grep -q 'PASS  PMTUD reflection verified on wire: DUT 10.0.1.10 returned ICMP Type 3 Code 4 (mtu 1300)' "${sdir}/out.log" &&
	grep -q 'probe-at-fw-mtu:1300' "${sdir}/events.log" &&
	grep -q 'mtu-delete->1500' "${sdir}/events.log" &&
	grep -q 'cap-start:.*-ipv6:icmp6 and src host 2001:559:8585:bf02::102' "${sdir}/events.log" &&
	[[ "$(grep -c '^route-flush$' "${sdir}/events.log")" -ge 2 ]] &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "real DUT-sourced ICMP Type 3 Code 4 (mtu 1300) passes, restores MTU, flushes cache, and scopes Gate 1.2 inbound"
else
	bad "real DUT-sourced ICMP Type 3 Code 4 failed (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
	cat "${sdir}/events.log" >&2
fi

# 2. Pre-existing non-default family inet mtu 1480 is restored verbatim
custom_cfg="${DEFAULT_FW_CFG}set interfaces ge-0/0/1 unit 0 family inet mtu 1480"$'\n'
run_case custom_mtu good_custom_mtu 1480 "$custom_cfg"
rc=$?
sdir="${WORK}/case-custom_mtu"
if [[ "$rc" -eq 0 ]] &&
	grep -q 'probe-at-fw-mtu:1300' "${sdir}/events.log" &&
	grep -q 'mtu-set:1480' "${sdir}/events.log" &&
	! grep -q 'mtu-delete->' "${sdir}/events.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1480" ]]; then
	ok "pre-existing custom family inet mtu 1480 is restored verbatim (not deleted)"
else
	bad "custom MTU restore failed (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 3. Plain echo reply -> FAIL (not PASS) + MTU restored cleanly
run_case plain_echo plain_echo 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-plain_echo"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD reflection violated: oversized DF=1 packet.*plain echo reply' "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "plain echo reply fails (never PASS) and restores egress MTU to 1500"
else
	bad "plain echo reply did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 4. Local sender EMSGSIZE ('message too long') without wire DUT ICMP -> FAIL + MTU restored
run_case local_emsgsize local_emsgsize 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-local_emsgsize"
if [[ "$rc" -eq 1 ]] &&
	grep -q "FAIL  PMTUD reflection violated: local sender EMSGSIZE" "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "local sender EMSGSIZE without wire DUT ICMP Type 3 Code 4 fails and restores MTU"
else
	bad "local EMSGSIZE did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 5. Silent drop -> FAIL + MTU restored
run_case silent_drop silent_drop 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-silent_drop"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD reflection violated: DF=1 oversized packet.*dropped without DUT-sourced ICMP Type 3 Code 4' "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "silent drop fails and restores egress MTU to 1500"
else
	bad "silent drop did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 6. Wrong advertised MTU in DUT ICMP Type 3 Code 4 -> FAIL + MTU restored
run_case wrong_mtu wrong_mtu 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-wrong_mtu"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD reflection violated: DUT 10.0.1.10 ICMP Type 3 Code 4 did not advertise expected bottleneck MTU 1300' "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "wrong advertised MTU (1400 vs 1300) fails and restores egress MTU"
else
	bad "wrong advertised MTU did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 7. Non-DUT source IP for ICMP Type 3 Code 4 -> FAIL + MTU restored
run_case wrong_src wrong_src 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-wrong_src"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD reflection violated:' "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "non-DUT ICMP Type 3 Code 4 source IP fails and restores egress MTU"
else
	bad "non-DUT source IP did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 8. Bad IPv4 header checksum on reflected ICMP Type 3 Code 4 -> FAIL + MTU restored
run_case bad_cksum bad_cksum 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-bad_cksum"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD reflection violated: bad or wrong checksum observed' "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "bad IPv4 header checksum on reflected ICMP Type 3 Code 4 fails and restores egress MTU"
else
	bad "bad IPv4 checksum did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 9. Real tcpdump 4.99.6 `(wrong icmp cksum 8191 (->d4c4)!)` -> FAIL + MTU restored
run_case wrong_icmp_cksum wrong_icmp_cksum 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-wrong_icmp_cksum"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD reflection violated: bad or wrong checksum observed' "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "real tcpdump 4.99.6 (wrong icmp cksum ...) fails and restores egress MTU"
else
	bad "wrong icmp cksum did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 10. PTB-only capture without top-level outbound DF=1 echo request -> FAIL + MTU restored
run_case ptb_only ptb_only_no_outer_probe 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-ptb_only"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD reflection violated: missing top-level outbound 1400-byte DF=1 echo request witness' "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "PTB-only capture without top-level outbound DF=1 echo request fails and restores MTU"
else
	bad "PTB-only capture did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 11. Post-SNAT leaked embedded quote in DUT PTB -> FAIL + MTU restored
run_case post_snat post_snat_quote_leak 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-post_snat"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD reflection violated: DUT 10.0.1.10 ICMP Type 3 Code 4 embedded quote did not match original' "${sdir}/out.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "post-SNAT leaked embedded quote in DUT PTB fails and restores MTU"
else
	bad "post-SNAT leaked quote did not fail cleanly (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
fi

# 12. Gate 1.2 outbound TX offload `[bad icmp6 cksum]` with valid inbound reply -> PASS
run_case ipv6_tx_offload ipv6_tx_offload_ok 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-ipv6_tx_offload"
if [[ "$rc" -eq 0 ]] &&
	grep -q 'PASS  IPv6 transit confirmed with valid ICMPv6 checksum' "${sdir}/out.log"; then
	ok "Gate 1.2 ignores outbound TX offload [bad icmp6 cksum] when inbound reply is valid"
else
	bad "Gate 1.2 false-failed on outbound TX offload (rc=$rc)"
	cat "${sdir}/out.log" >&2
fi

# 13. Gate 1.2 bad inbound ICMPv6 checksum -> FAIL
run_case ipv6_bad_cksum ipv6_bad_cksum 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-ipv6_bad_cksum"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  IPv6 transit violated: bad or wrong inbound ICMPv6 checksum' "${sdir}/out.log"; then
	ok "bad inbound ICMPv6 checksum in Gate 1.2 fails"
else
	bad "bad inbound ICMPv6 checksum did not fail (rc=$rc)"
	cat "${sdir}/out.log" >&2
fi

# 14. Gate 1.2 missing inbound wire ICMPv6 echo reply -> FAIL
run_case ipv6_no_wire ipv6_no_wire_reply 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-ipv6_no_wire"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  IPv6 transit violated: wire capture on trust-host did not observe inbound ICMP6 echo reply' "${sdir}/out.log"; then
	ok "Gate 1.2 missing wire ICMPv6 echo reply fails even when ping -6 reports 1 received"
else
	bad "Gate 1.2 missing wire reply did not fail (rc=$rc)"
	cat "${sdir}/out.log" >&2
fi

# 15. start_trust_capture failure -> FAIL + cleanup/stop + MTU restored
run_case cap_start_fail cap_start_fail 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-cap_start_fail"
if [[ "$rc" -eq 1 ]] &&
	grep -q 'FAIL  PMTUD setup failed: unable to start tcpdump capture' "${sdir}/out.log" &&
	grep -q 'cap-stop:.*-pmtud' "${sdir}/events.log" &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "start_trust_capture failure fails Gate 1.1, runs capture cleanup, and restores MTU"
else
	bad "start_trust_capture failure did not clean up and restore (rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/out.log" >&2
	cat "${sdir}/events.log" >&2
fi

# 16. Falsifiable SIGTERM mid-probe -> rc=143, aborts before Gate 1.2, EXIT trap restores MTU
sdir="${WORK}/case-sigterm"
mkdir -p "$sdir"
printf '1500\n' >"${sdir}/fw_mtu"
printf '%s' "$DEFAULT_FW_CFG" >"${sdir}/fw_cfg"
: >"${sdir}/events.log"
: >"${sdir}/cli.log"
env PATH="${WORK}/bin:${PATH}" \
	FAKE_INCUS_STATE_DIR="$sdir" \
	FAKE_INCUS_SCENARIO="sigterm_mid_probe" \
	XPF_WIRE_CAPTURE_WAIT=0 \
	XPF_WIRE_POST_PROBE_WAIT=0 \
	bash "$TARGET" >"${sdir}/out.log" 2>&1 &
ACTIVE_CHILD_PID=$!
waited=0
while [[ ! -f "${sdir}/sigterm_ready" && "$waited" -lt 50 ]]; do
	sleep 0.1
	waited=$((waited + 1))
done
if [[ -f "${sdir}/sigterm_ready" ]]; then
	kill -TERM "$ACTIVE_CHILD_PID" 2>/dev/null || true
fi
wait "$ACTIVE_CHILD_PID"
rc=$?
ACTIVE_CHILD_PID=""
if [[ -f "${sdir}/sigterm_ready" ]] &&
	[[ "$rc" -eq 143 ]] &&
	! grep -q -- '-ipv6' "${sdir}/events.log" &&
	grep -q 'probe-at-fw-mtu:1300' "${sdir}/events.log" &&
	grep -q 'cap-stop:' "${sdir}/events.log" &&
	grep -q 'mtu-delete->1500' "${sdir}/events.log" &&
	[[ "$(grep -c '^route-flush$' "${sdir}/events.log")" -ge 2 ]] &&
	[[ "$(cat "${sdir}/fw_mtu")" == "1500" ]]; then
	ok "SIGTERM mid-probe exits 143 immediately before Gate 1.2, stops capture, restores MTU, and flushes cache"
else
	bad "SIGTERM mid-probe trap did not meet falsifiable assertions (ready=$([[ -f "${sdir}/sigterm_ready" ]] && echo yes || echo no), rc=$rc, mtu=$(cat "${sdir}/fw_mtu"))"
	cat "${sdir}/events.log" >&2
fi

# 17. Failed MTU restore commit -> FAIL (rc=1) even when probes pass
run_case restore_fail restore_fail 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-restore_fail"
if [[ "$rc" -eq 1 ]] && grep -q 'FAIL  PMTUD teardown failed:' "${sdir}/out.log"; then
	ok "failed egress MTU restore commit fails the gate instead of passing silently"
else
	bad "failed egress MTU restore commit did not fail (rc=$rc)"
	cat "${sdir}/out.log" >&2
fi

# 18. Live MTU stuck at 1300 after restore commit -> FAIL (rc=1)
run_case restore_stuck restore_mtu_stuck 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-restore_stuck"
if [[ "$rc" -eq 1 ]] && grep -q 'FAIL  PMTUD teardown failed:' "${sdir}/out.log"; then
	ok "live egress MTU stuck at 1300 after restore commit fails the gate"
else
	bad "stuck egress MTU after restore commit did not fail (rc=$rc)"
	cat "${sdir}/out.log" >&2
fi

# 19. Preflight cli_show failure -> exit 77 without mutating DUT
run_case cli_show_fail cli_show_fail 1500 "$DEFAULT_FW_CFG"
rc=$?
sdir="${WORK}/case-cli_show_fail"
if [[ "$rc" -eq 77 ]] && ! grep -q 'mtu-set:' "${sdir}/events.log"; then
	ok "preflight cli_show failure exits 77 (VOID) without mutating DUT"
else
	bad "preflight cli_show failure returned rc=$rc (want 77) or mutated DUT"
	cat "${sdir}/out.log" >&2
fi

# 20. Preflight stopped host -> exit 77 without mutating DUT
run_case stopped_host good 1500 "$DEFAULT_FW_CFG" "FAKE_STOPPED_HOST=xpf-fw"
rc=$?
sdir="${WORK}/case-stopped_host"
if [[ "$rc" -eq 77 && ! -s "${sdir}/cli.log" ]]; then
	ok "preflight stopped host exits 77 (VOID) without mutating DUT"
else
	bad "preflight stopped host returned rc=$rc (want 77) or mutated DUT"
fi

# 21. Preflight ingress MTU < probe L3 -> exit 77 without mutating DUT
run_case small_ingress good 1500 "$DEFAULT_FW_CFG" "FAKE_TRUST_MTU=1300"
rc=$?
sdir="${WORK}/case-small_ingress"
if [[ "$rc" -eq 77 && ! -s "${sdir}/cli.log" ]]; then
	ok "preflight ingress MTU (1300 < 1400) exits 77 (VOID) without mutating DUT"
else
	bad "preflight small ingress MTU returned rc=$rc (want 77) or mutated DUT"
fi

# 22. Preflight invalid numeric knob -> exit 77 without mutating DUT
run_case bad_knob good 1500 "$DEFAULT_FW_CFG" "XPF_WIRE_CAPTURE_TIMEOUT=abc"
rc=$?
sdir="${WORK}/case-bad_knob"
if [[ "$rc" -eq 77 && ! -s "${sdir}/cli.log" ]]; then
	ok "preflight invalid numeric knob exits 77 (VOID) without mutating DUT"
else
	bad "preflight invalid numeric knob returned rc=$rc (want 77) or mutated DUT"
fi

# 23. Makefile honesty check: test-wire-properties must not falsely claim NPTv6 checksum neutrality
mk_hdr=$(grep -B2 '^test-wire-properties:' "${ROOT}/Makefile" || true)
if [[ -n "$mk_hdr" ]] && ! grep -qi 'NPTv6 checksum neutrality' <<<"$mk_hdr"; then
	ok "Makefile test-wire-properties header does not falsely claim NPTv6 checksum neutrality"
else
	bad "Makefile test-wire-properties header still falsely advertises NPTv6 checksum neutrality: $mk_hdr"
fi

echo
echo "test-wire-properties-selftest: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" -eq 0 && "$PASS" -gt 0 ]]
