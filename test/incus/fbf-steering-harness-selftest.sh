#!/usr/bin/env bash
# Hermetic end-to-end test of the #11378/#11379 FBF steering gate.
#
# Runs the real harness under its real private lock-cell entry point against a
# deterministic fake Incus surface. The healthy case exercises IPv4+IPv6
# steering and IPv4 fallback; negative controls cover no transition, a
# blackholed fallback, a stale ISP-B userspace egress, a missing peer return
# route, and the healthy leg's wrong-next-hop/drop failures. No cluster, build,
# or network is used.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HARNESS="${SCRIPT_DIR}/test-fbf-steering.sh"
TCPDUMP_BIN="$(command -v tcpdump 2>/dev/null || true)"
if [[ -z "$TCPDUMP_BIN" ]]; then
	for cand in /usr/sbin/tcpdump /sbin/tcpdump; do
		if [[ -x "$cand" ]]; then TCPDUMP_BIN="$cand"; break; fi
	done
fi
if ! command -v python3 >/dev/null 2>&1 || [[ -z "$TCPDUMP_BIN" ]]; then
	printf 'SKIP: fbf-steering-harness-selftest requires python3 and tcpdump\n'
	exit 77
fi
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
mkdir -p "$TMP_DIR/bin"

cat >"$TMP_DIR/bin/incus" <<'FAKE_INCUS'
#!/usr/bin/env bash
set -euo pipefail

# #19189: with-cluster.sh runs the #18038 VM-target guard
# (test/incus/vm-target-guard.sh) on both firewalls before the harness. Its
# `list --format json` must name the instance as a virtual-machine; any other
# list keeps the old empty answer.
if [[ ${1:-} == list ]]; then
	if [[ " $* " == *" --format json "* ]]; then
		if [[ ${2:-} == *: ]]; then name=${3:-}; else name=${2#*:}; fi
		printf '[{"name":"%s","type":"virtual-machine"}]\n' "$name"
	fi
	exit 0
fi
if [[ ${1:-} == file ]]; then
	exit 0
fi
[[ ${1:-} == exec ]] || { echo "unexpected Incus command: $*" >&2; exit 2; }
target=$2
shift 2
[[ ${1:-} == -- ]] && shift
command=${1:-}
shift || true

# #19189: the rest of the guard -- the boot ID, the shim directories, the
# mark-vm helper and the boot-proof unit. None of these is a harness command,
# so answering them here hides nothing the cases below check.
case "$command" in
cat)
	if [[ ${1:-} == /proc/sys/kernel/random/boot_id ]]; then
		echo 00000000-0000-4000-8000-000000000001
		exit 0
	fi
	;;
mkdir | /usr/local/sbin/xpf-testguard-mark-vm.sh)
	exit 0
	;;
systemctl)
	case "${1:-}" in
	daemon-reload | enable) exit 0 ;;
	esac
	;;
esac

baseline_config() {
	cat <<'EOF'
set interfaces reth0 unit 50 family inet address 172.16.50.8/24
set interfaces reth0 unit 80 family inet address 172.16.80.8/24
set security nat source rule-set lan-to-wan rule snat then source-nat interface
EOF
}

ip_rules4() {
	printf '0: from all lookup local\n1000: from all lookup main\n'
}
ip_rules6() {
	printf '0: from all lookup local\n1000: from all lookup main\n'
}
base_routes4() {
	printf 'default via 172.16.50.1 dev wan50 proto static\n'
	printf '172.16.50.0/24 dev wan50 proto kernel scope link\n'
	printf '172.16.80.0/24 dev wan80 proto kernel scope link\n'
}
base_routes6() {
	printf 'default via 2001:559:8585:50::1 dev wan50 proto static\n'
	printf '2001:559:8585:50::/64 dev wan50 proto kernel scope link\n'
	printf '2001:559:8585:80::/64 dev wan80 proto kernel scope link\n'
}

render_peer_capture() {
	local cmd_text="${1:-}"
	local probes_file="${FBF_FAKE_STATE_DIR}/probes.tsv"
	local pcap_file="${FBF_FAKE_STATE_DIR}/capture.pcap"
	local snapshot_pcap="${FBF_FAKE_STATE_DIR}/last-rendered.pcap"
	local log_file="${FBF_FAKE_STATE_DIR}/capture.log"
	local renders_log="${FBF_FAKE_STATE_DIR}/tcpdump-renders.log"
	local -a raw_tokens=() tcpdump_flags=()
	local tok saw_tcpdump=0 saw_r=0
	: >"$log_file"
	[[ -f "$probes_file" ]] || return 0
	[[ -n "${FBF_REAL_TCPDUMP_BIN:-}" && -x "$FBF_REAL_TCPDUMP_BIN" ]] || {
		echo "FBF_REAL_TCPDUMP_BIN is missing or not executable" >&2
		return 1
	}
	read -r -a raw_tokens <<<"$cmd_text"
	for tok in "${raw_tokens[@]}"; do
		if (( ! saw_tcpdump )); then
			[[ "$tok" == tcpdump || "$tok" == */tcpdump ]] && saw_tcpdump=1
			continue
		fi
		if [[ "$tok" == -r ]]; then
			saw_r=1
			break
		fi
		tcpdump_flags+=("$tok")
	done
	(( saw_tcpdump && saw_r )) || {
		echo "could not parse tcpdump -r flags from: $cmd_text" >&2
		return 1
	}
	python3 - "$probes_file" "$pcap_file" "${FBF_FAKE_SCENARIO}" <<'PYEOF'
import socket, struct, sys

probes_file, pcap_file, scenario = sys.argv[1:4]

def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def mac_bytes(addr: str) -> bytes:
    return bytes(int(o, 16) for o in addr.split(":"))

def eth_hdr(src_mac: str, dst_mac: str, etype: int) -> bytes:
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", etype)

def ipv4_echo(src_mac: str, src_ip: str, tos: int, ip_id: int, icmp_id: int, seq: int) -> bytes:
    payload = b"\x00" * 56
    icmp0 = struct.pack("!BBHHH", 8, 0, 0, icmp_id, seq) + payload
    icmp = struct.pack("!BBHHH", 8, 0, checksum(icmp0), icmp_id, seq) + payload
    total = 20 + len(icmp)
    ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, tos, total, ip_id, 0x4000, 64, 1, 0,
                      socket.inet_aton(src_ip), socket.inet_aton("172.16.80.201"))
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, tos, total, ip_id, 0x4000, 64, 1, checksum(ip0),
                         socket.inet_aton(src_ip), socket.inet_aton("172.16.80.201"))
    return eth_hdr(src_mac, "02:00:00:00:80:ee", 0x0800) + ip_hdr + icmp

def ipv6_echo(src_mac: str, src_ip: str, tc: int, icmp_id: int, seq: int) -> bytes:
    payload = b"\x00" * 56
    icmp0 = struct.pack("!BBHHH", 128, 0, 0, icmp_id, seq) + payload
    sb = socket.inet_pton(socket.AF_INET6, src_ip)
    db = socket.inet_pton(socket.AF_INET6, "2001:559:8585:80::201")
    pseudo = sb + db + struct.pack("!IHBB", len(icmp0), 0, 0, 58)
    icmp = struct.pack("!BBHHH", 128, 0, checksum(pseudo + icmp0), icmp_id, seq) + payload
    vtf = (6 << 28) | ((tc & 0xFF) << 20)
    ip6_hdr = struct.pack("!IHBB16s16s", vtf, len(icmp), 58, 64, sb, db)
    return eth_hdr(src_mac, "02:00:00:00:80:ee", 0x86DD) + ip6_hdr + icmp

frames = []
with open(probes_file, "r", encoding="utf-8") as fh:
    for line in fh:
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 4 or not parts[3]:
            continue
        phase, family, pclass, ident_s = parts
        ident = int(ident_s)
        if phase == "baseline":
            if pclass == "marked":
                mac = "02:00:00:00:80:02" if scenario == "wrong-egress" else "02:00:00:00:80:01"
                src4, src6, tos = "172.16.80.8", "2001:559:8585:80::8", 0x68
            else:
                mac, src4, src6, tos = "02:00:00:00:80:08", "172.16.80.8", "2001:559:8585:80::8", 0x00
        elif pclass == "marked":
            if scenario == "fallback-drop":
                continue
            mac = "02:00:00:00:80:01"
            src4 = "172.16.80.8" if scenario == "fallback-wrong-egress" else "172.16.50.8"
            src6, tos = "2001:559:8585:80::8", 0x68
        else:
            mac, src4, src6, tos = "02:00:00:00:80:08", "172.16.80.8", "2001:559:8585:80::8", 0x00
        for seq in range(1, 6):
            if family == "4":
                frames.append(ipv4_echo(mac, src4, tos, seq, ident, seq))
            else:
                frames.append(ipv6_echo(mac, src6, tos, ident, seq))

with open(pcap_file, "wb") as out:
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for idx, frame in enumerate(frames, 1):
        out.write(struct.pack("<IIII", 1700000000, idx, len(frame), len(frame)))
        out.write(frame)
PYEOF
	cp "$pcap_file" "$snapshot_pcap"
	"$FBF_REAL_TCPDUMP_BIN" "${tcpdump_flags[@]}" -r "$pcap_file" >"$log_file" 2>/dev/null
	printf '%s\n' "${tcpdump_flags[*]}" >>"$renders_log"
}

case "$command" in
	/usr/local/sbin/cli)
		if [[ ${1:-} == -c ]]; then
			query="${2:-}"
			case "$query" in
				'show configuration | display set')
					baseline_config
					if [[ -f "${FBF_FAKE_STATE_DIR}/committed" ]]; then
						printf 'set routing-instances ISP-B instance-type forwarding\n'
						printf 'set firewall family inet filter fbf-steer term to-isp-b then routing-instance ISP-B\n'
						printf 'set services ip-monitoring policy fbf-fallback match rpm-probe FBF-ISP-B\n'
					fi
					;;
				'show system commit history')
					if [[ -f "${FBF_FAKE_STATE_DIR}/commit-marker" ]]; then
						# RenderCommitHistory (#16721): newest-first with %2d slot and principal column.
						if [[ ${FBF_FAKE_SCENARIO} == foreign-latest ]]; then
							printf '   0  2026-04-01 00:02:00  commit  root  external-change\n'
							printf '   1  2026-04-01 00:01:00  commit  root  %s\n' \
								"$(<"${FBF_FAKE_STATE_DIR}/commit-marker")"
							printf '   2  2026-04-01 00:00:00  commit  root  baseline-config\n'
						else
							printf '   0  2026-04-01 00:01:00  commit  root  %s\n' \
								"$(<"${FBF_FAKE_STATE_DIR}/commit-marker")"
							printf '   1  2026-04-01 00:00:00  commit  root  baseline-config\n'
						fi
					else
						printf 'No commit history available\n'
					fi
					;;
				'show services ip-monitoring status')
					if [[ ! -f "${FBF_FAKE_STATE_DIR}/committed" ]]; then
						printf 'No IP monitoring policies configured\n'
					elif [[ ${FBF_FAKE_SCENARIO} == disabled-transition &&
						-f "${FBF_FAKE_STATE_DIR}/poisoned" ]]; then
						printf 'Policy - fbf-fallback (Status: PASS)\n'
						printf '  Route-Action:\n'
						printf '    (none applied)\n'
					elif [[ -f "${FBF_FAKE_STATE_DIR}/poisoned" ]]; then
						printf 'Policy - fbf-fallback (Status: FAIL)\n'
						printf '  Route-Action:\n'
						printf '    route-instance    route             next-hop         state\n'
						printf '    ----------------- ----------------- ---------------- --------------------\n'
						printf '    ISP-B             0.0.0.0/0         172.16.50.1      APPLIED\n'
					else
						printf 'Policy - fbf-fallback (Status: PASS)\n'
						printf '  Route-Action:\n'
						printf '    (none applied)\n'
					fi
					;;
				*)
					echo "unexpected CLI query: $query" >&2
					exit 2
					;;
			esac
		else
			input=$(cat)
			if [[ $input == *'rollback 1'* ]]; then
				rm -f "${FBF_FAKE_STATE_DIR}/committed" "${FBF_FAKE_STATE_DIR}/commit-marker"
				printf 'configuration rolled back\ncommit complete\n'
			elif [[ $input == *'commit check'* ]]; then
				printf 'load merge complete\nconfiguration check succeeds\n'
			else
				marker="$(sed -n 's/^commit comment //p' <<<"$input")"
				[[ -n "$marker" ]] || { echo "commit marker missing" >&2; exit 2; }
				printf '%s\n' "$marker" >"${FBF_FAKE_STATE_DIR}/commit-marker"
				touch "${FBF_FAKE_STATE_DIR}/committed"
				printf 'load merge complete\ncommit complete\n'
			fi
		fi
		;;
	sh)
		text="${2:-}"
		if [[ $text == *'command -v ip'* || $text == *'command -v ping'* ||
			$text == *'command -v tcpdump'* ]]; then
			:
		elif [[ $text == *'xpf-testguard-boot-proof.service'* && $text == *'SHIM_apt_OK'* ]]; then
			# #19114 + #19189: vm-target-guard.sh's guest-state probe; returning
			# empty falls through to the guard's install/mark-vm/systemctl path.
			:
		elif [[ $text == *'apt-daily.service'* && $text == *'apt-daily-upgrade.service'* ]]; then
			# #19114 + #19189: ha_assert_no_apt_activity probe if caller exports
			# XPF_CLUSTER_APT_QUIET=1.
			printf 'UNIT|apt-daily.service|3|inactive\n'
			printf 'UNIT|apt-daily-upgrade.service|3|inactive\n'
			printf 'PS_OK\n'
		elif [[ $text == *'nohup tcpdump'* ]]; then
			touch "${FBF_FAKE_STATE_DIR}/capture-active"
			printf '9001\n' >"${FBF_FAKE_STATE_DIR}/capture.pid"
			: >"${FBF_FAKE_STATE_DIR}/probes.tsv"
			rm -f "${FBF_FAKE_STATE_DIR}/capture.pcap" "${FBF_FAKE_STATE_DIR}/capture.log"
		elif [[ $text == *'kill -TERM'* ]]; then
			rm -f "${FBF_FAKE_STATE_DIR}/capture-active"
		elif [[ $text == *'tcpdump '*' -r '* ]]; then
			render_peer_capture "$text"
		elif [[ $text == *'ip -6 rule show'* ]]; then
			printf '200\n'
		elif [[ $text == *'ip -4 rule show'* || $text == *'ip rule show'* ]]; then
			printf '100\n'
		elif [[ $text == *'curl -fsS 127.0.0.1:8080/metrics'* ]]; then
			family=inet
			[[ $text == *'family="inet6"'* ]] && family=inet6
			counter_file="${FBF_FAKE_STATE_DIR}/metric-${family}"
			n=0
			[[ -f $counter_file ]] && read -r n <"$counter_file"
			n=$((n + 1))
			printf '%s\n' "$n" >"$counter_file"
			if (( n % 2 == 1 )); then printf '0\n'; else printf '6\n'; fi
		else
			echo "unexpected remote shell command: $text" >&2
			exit 2
		fi
		;;
	ip)
		args="$*"
		if [[ "$target" == *xpf-mouse-target && $args == *'route get 172.16.50.8'* ]]; then
			if [[ ${FBF_FAKE_SCENARIO} == missing-return ]]; then
				echo 'RTNETLINK answers: Network is unreachable' >&2
				exit 2
			fi
			printf '172.16.50.8 via 172.16.80.1 dev eth0 src 172.16.80.201 uid 0\n'
		elif [[ "$target" == *xpf-mouse-target && $args == *'neigh show to 2001:559:8585:80::1'* ]]; then
			printf '2001:559:8585:80::1 dev eth0 lladdr 02:00:00:00:80:01 REACHABLE\n'
		elif [[ "$target" == *xpf-mouse-target && $args == *'neigh show to 172.16.80.1'* ]]; then
			printf '172.16.80.1 dev eth0 lladdr 02:00:00:00:80:01 REACHABLE\n'
		elif [[ $args == *'-4 -j -details neigh show'* ]]; then
			if [[ -f "${FBF_FAKE_STATE_DIR}/neighbor.json" ]]; then
				cat "${FBF_FAKE_STATE_DIR}/neighbor.json"
			else
				printf '[]\n'
			fi
		elif [[ $args == *'-4 neigh replace'* && $args == *'nud permanent'* ]]; then
			dead=""
			p_dst=""
			p_dev=""
			read -r -a parts <<<"$args"
			for ((i = 0; i < ${#parts[@]} - 1; i++)); do
				[[ ${parts[$i]} == lladdr ]] && dead="${parts[$((i + 1))]}"
				[[ ${parts[$i]} == replace ]] && p_dst="${parts[$((i + 1))]}"
				[[ ${parts[$i]} == dev ]] && p_dev="${parts[$((i + 1))]}"
			done
			if [[ -z "$p_dst" || -z "$p_dev" || -z "$dead" ]]; then
				echo "poison requires dst, dev, and lladdr argv" >&2
				exit 2
			fi
			if [[ "$p_dst" != "172.16.80.1" || "$p_dev" != "wan80" ]]; then
				echo "poison targeted $p_dst on $p_dev instead of 172.16.80.1 on wan80" >&2
				exit 2
			fi
			printf '[{"dst":"%s","dev":"%s","lladdr":"%s","state":"PERMANENT","flags":[]}]\n' \
				"$p_dst" "$p_dev" "$dead" >"${FBF_FAKE_STATE_DIR}/neighbor.json"
			touch "${FBF_FAKE_STATE_DIR}/poisoned"
		elif [[ $args == *'-4 neigh replace'* ]]; then
			restore_dst=""
			restore_dev=""
			restore_lladdr=""
			restore_nud=""
			restore_flags=()
			read -r -a parts <<<"$args"
			for ((i = 0; i < ${#parts[@]}; i++)); do
				[[ ${parts[$i]} == replace ]] && restore_dst="${parts[$((i + 1))]}"
				[[ ${parts[$i]} == dev ]] && restore_dev="${parts[$((i + 1))]}"
				[[ ${parts[$i]} == lladdr ]] && restore_lladdr="${parts[$((i + 1))]}"
				[[ ${parts[$i]} == nud ]] && restore_nud="${parts[$((i + 1))]}"
				case "${parts[$i]}" in
					extern_learn|extern_valid|managed|router|use)
						restore_flags+=("${parts[$i]}")
						;;
				esac
			done
			if [[ -z "$restore_dst" || -z "$restore_dev" || -z "$restore_nud" ]]; then
				echo "restore requires dst, dev, and nud argv" >&2
				exit 2
			fi
			restore_flags_json="["
			for flag in "${restore_flags[@]}"; do
				[[ "$restore_flags_json" == "[" ]] || restore_flags_json+=","
				restore_flags_json+="\"$flag\""
			done
			restore_flags_json+="]"
			printf '[{"dst":"%s","dev":"%s","lladdr":"%s","state":"%s","flags":%s}]\n' \
				"$restore_dst" "$restore_dev" "$restore_lladdr" "${restore_nud^^}" \
				"$restore_flags_json" >"${FBF_FAKE_STATE_DIR}/neighbor.json"
			rm -f "${FBF_FAKE_STATE_DIR}/poisoned"
		elif [[ $args == *'-4 neigh del'* ]]; then
			rm -f "${FBF_FAKE_STATE_DIR}/neighbor.json" "${FBF_FAKE_STATE_DIR}/poisoned"
		elif [[ $args == *'route get 172.16.80.1'* ]]; then
			printf '172.16.80.1 dev wan80 src 172.16.80.8 uid 0\n'
		elif [[ $args == *'-4 route show table all'* ]]; then
			base_routes4
		elif [[ $args == *'-6 route show table all'* ]]; then
			base_routes6
		elif [[ $args == *'-6 route show table 200'* ]]; then
			printf 'default via 2001:559:8585:80::1 dev wan80 proto static\n'
		elif [[ $args == *'-4 route show table 100'* ]]; then
			if [[ -f "${FBF_FAKE_STATE_DIR}/poisoned" &&
				${FBF_FAKE_SCENARIO} != disabled-transition ]]; then
				printf 'default via 172.16.50.1 dev wan50 proto static\n'
			else
				printf 'default via 172.16.80.1 dev wan80 proto static\n'
			fi
		elif [[ $args == *'-6 route show default'* ]]; then
			printf 'default via 2001:559:8585:50::1 dev wan50 proto static\n'
		elif [[ $args == *'-4 route show default'* ]]; then
			printf 'default via 172.16.50.1 dev wan50 proto static\n'
		elif [[ $args == *'rule show'* ]]; then
			if [[ $args == *'-6'* ]]; then ip_rules6; else ip_rules4; fi
		elif [[ $args == *'nexthop show'* ]]; then
			:
		else
			echo "unexpected ip command on $target: $args" >&2
			exit 2
		fi
		;;
	ping)
		args=("$@")
		identifier=""
		family=4
		class=control
		phase=baseline
		for ((i = 0; i < ${#args[@]}; i++)); do
			[[ ${args[$i]} == -6 ]] && family=6
			[[ ${args[$i]} == -Q && ${args[$((i + 1))]:-} == 0x68 ]] && class=marked
			if [[ ${args[$i]} == -e && -n ${args[$((i + 1))]:-} ]]; then
				identifier="${args[$((i + 1))]}"
			fi
		done
		if [[ -n "$identifier" ]]; then
			[[ -f "${FBF_FAKE_STATE_DIR}/poisoned" ]] && phase=fallback
			printf '%s\t%s\t%s\t%s\n' "$phase" "$family" "$class" "$identifier" \
				>>"${FBF_FAKE_STATE_DIR}/probes.tsv"
		fi
		drop=0
		if [[ ${FBF_FAKE_SCENARIO} == steer-and-drop && $phase == baseline && $class == marked ]]; then
			drop=1
		elif [[ ${FBF_FAKE_SCENARIO} == fallback-drop && $phase == fallback && $class == marked ]]; then
			drop=1
		fi
		if (( drop )); then
			printf '5 packets transmitted, 0 received, 100%% packet loss\n'
		else
			printf '5 packets transmitted, 5 received, 0%% packet loss\n'
		fi
		;;
	rm)
		if [[ "$target" == *xpf-mouse-target ]]; then
			rm -f "${FBF_FAKE_STATE_DIR}/capture-active" "${FBF_FAKE_STATE_DIR}/capture.pid" \
				"${FBF_FAKE_STATE_DIR}/capture.pcap" "${FBF_FAKE_STATE_DIR}/capture.log"
		fi
		;;
	tcpdump)
		exit 0
		;;
	cat)
		if [[ "$target" != *xpf-mouse-target ]]; then
			echo "unexpected remote cat target: $target $*" >&2
			exit 2
		fi
		[[ -f "${FBF_FAKE_STATE_DIR}/capture.log" ]] || exit 0
		cat "${FBF_FAKE_STATE_DIR}/capture.log"
		;;
	*)
		echo "unexpected remote command: $command $*" >&2
		exit 2
		;;
esac
FAKE_INCUS
chmod +x "$TMP_DIR/bin/incus"
cat >"$TMP_DIR/bin/sleep" <<'FAKE_SLEEP'
#!/usr/bin/env sh
exit 0
FAKE_SLEEP
chmod +x "$TMP_DIR/bin/sleep"

pass=0
fail=0
run_case() {
	local scenario="$1" expected="$2" state output rc=0 summary
	state="${TMP_DIR}/${scenario}"
	output="${TMP_DIR}/${scenario}.out"
	mkdir -p "$state"
	if [[ "$scenario" != healthy-absent ]]; then
		printf '[{"dst":"172.16.80.1","dev":"wan80","lladdr":"02:00:00:00:80:99","state":"STALE","flags":["router"]}]\n' \
			>"${state}/neighbor.json"
	else
		touch "${state}/neighbor-absent"
	fi
	if FBF_FAKE_SCENARIO="$scenario" FBF_FAKE_STATE_DIR="$state" \
		FBF_REAL_TCPDUMP_BIN="$TCPDUMP_BIN" \
		XPF_CLUSTER_LOCK="${state}/cluster.lock" XPF_CLUSTER_OWNER="${state}/cluster.owner" \
		XPF_CLUSTER_EPOCH="${state}/cluster.epoch" XPF_CLUSTER_EPOCH_STATE_DIR="$state" \
		XPF_CLUSTER_BUILD_PROBE=0 XPF_WITH_CLUSTER_TEST_MODE=1 FBF_FAILOVER_DEADLINE=1 \
		PATH="${TMP_DIR}/bin:${PATH}" bash "$HARNESS" >"$output" 2>&1; then
		rc=0
	else
		rc=$?
	fi
	summary="$(grep -E '[0-9]+ passed, [0-9]+ failed' "$output" || true)"
	case "$expected" in
		pass)
			if (( rc == 0 )) && grep -Fq 'PASS: FBF healthy steering plus IPv4 ip-monitoring fallback verified' "$output" \
				&& grep -Eq '[0-9]+ passed, 0 failed' <<<"$summary"; then
				pass=$((pass + 1)); printf 'ok   %-26s -> IPv4 fallback and IPv4/IPv6 healthy steering PASS\n' "$scenario"
			else
				fail=$((fail + 1)); printf 'FAIL %-26s -> expected completed PASS (exit %s)\n' "$scenario" "$rc"; cat "$output"
			fi
			;;
		missing-return)
			if (( rc == 2 )) && grep -Fq 'VOID: VLAN-80 peer has no route to ISP-A interface-SNAT source 172.16.50.8' "$output" \
				&& ! grep -Fq 'committing FBF two-upstream fixture' "$output"; then
				pass=$((pass + 1)); printf 'ok   %-26s -> missing return route is VOID before mutation\n' "$scenario"
			else
				fail=$((fail + 1)); printf 'FAIL %-26s -> absent peer return route must void before mutation (exit %s)\n' "$scenario" "$rc"; cat "$output"
			fi
			;;
		baseline-drop)
			if (( rc != 0 )) && grep -Fq 'received only 0/5 replies' "$output" \
				&& grep -Eq '[0-9]+ passed, [1-9][0-9]* failed' <<<"$summary"; then
				pass=$((pass + 1)); printf 'ok   %-26s -> healthy-leg drop rejected\n' "$scenario"
			else
				fail=$((fail + 1)); printf 'FAIL %-26s -> baseline drop must fail measured forwarding (exit %s)\n' "$scenario" "$rc"; cat "$output"
			fi
			;;
		wrong-egress)
			if (( rc != 0 )) && grep -Fq 'IPv4 target replies: ISP-B echo check received 5/5 replies' "$output" \
				&& grep -Fq 'marked IPv4 requests did not arrive from ISP-B gateway MAC' "$output"; then
				pass=$((pass + 1)); printf 'ok   %-26s -> replies with wrong healthy-leg next hop rejected\n' "$scenario"
			else
				fail=$((fail + 1)); printf 'FAIL %-26s -> wrong healthy-leg next hop must fail (exit %s)\n' "$scenario" "$rc"; cat "$output"
			fi
			;;
		no-transition)
			if (( rc != 0 )) && grep -Fq 'stayed PASS despite the deliberate ISP-B neighbor blackhole' "$output" \
				&& grep -Eq '[0-9]+ passed, [1-9][0-9]* failed' <<<"$summary"; then
				pass=$((pass + 1)); printf 'ok   %-26s -> disabled ip-monitoring transition rejected\n' "$scenario"
			else
				fail=$((fail + 1)); printf 'FAIL %-26s -> missing fallback transition must fail (exit %s)\n' "$scenario" "$rc"; cat "$output"
			fi
			;;
		fallback-drop)
			if (( rc != 0 )) && grep -Fq 'IPv4 marked fallback probe failed: ISP-B echo check received only 0/5 replies' "$output" \
				&& grep -Eq '[0-9]+ passed, [1-9][0-9]* failed' <<<"$summary"; then
				pass=$((pass + 1)); printf 'ok   %-26s -> fallback blackhole rejected\n' "$scenario"
			else
				fail=$((fail + 1)); printf 'FAIL %-26s -> dropped fallback traffic must fail (exit %s)\n' "$scenario" "$rc"; cat "$output"
			fi
			;;
		wrong-source)
			if (( rc != 0 )) && grep -Fq 'IPv4 fallback marked replies: ISP-B echo check received 5/5 replies' "$output" \
				&& grep -Fq 'did not use expected ISP-A interface-SNAT source 172.16.50.8' "$output" \
				&& grep -Eq '[0-9]+ passed, [1-9][0-9]* failed' <<<"$summary"; then
				pass=$((pass + 1)); printf 'ok   %-26s -> stale ISP-B source rejected after route transition\n' "$scenario"
			else
				fail=$((fail + 1)); printf 'FAIL %-26s -> wrong fallback egress source must fail (exit %s)\n' "$scenario" "$rc"; cat "$output"
			fi
			;;
		ownership-refused)
			if (( rc != 0 )) && grep -Fq 'latest commit is not owned by marker' "$output" \
				&& grep -Fq 'refusing rollback' "$output" \
				&& ! grep -Fq 'Restoring pre-test config' "$output" \
				&& grep -Eq '[0-9]+ passed, [1-9][0-9]* failed' <<<"$summary"; then
				pass=$((pass + 1)); printf 'ok   %-26s -> unowned latest commit is not rolled back\n' "$scenario"
			else
				fail=$((fail + 1)); printf 'FAIL %-26s -> unowned latest commit must block rollback (exit %s)\n' "$scenario" "$rc"; cat "$output"
			fi
			;;
	esac

	if ! grep -Fq 'lock acquired' "$output" || ! grep -Fq 'purpose: test-fbf-steering' "$output"; then
		fail=$((fail + 1)); printf 'FAIL %-26s -> script did not acquire the shared-cell lock\n' "$scenario"
	fi
	if [[ "$expected" == ownership-refused ]]; then
		[[ -e "${state}/committed" ]] || {
			fail=$((fail + 1)); printf 'FAIL %-26s -> script rolled back a config after ownership changed\n' "$scenario"
		}
	else
		[[ ! -e "${state}/committed" ]] || {
			fail=$((fail + 1)); printf 'FAIL %-26s -> fixture config was not restored\n' "$scenario"
		}
	fi
	[[ ! -e "${state}/poisoned" ]] || {
		fail=$((fail + 1)); printf 'FAIL %-26s -> poisoned neighbor was not restored\n' "$scenario"
	}
	if [[ "$scenario" == healthy-absent ]]; then
		[[ ! -e "${state}/neighbor.json" ]] || {
			fail=$((fail + 1)); printf 'FAIL %-26s -> absent neighbor predecessor was not restored\n' "$scenario"
		}
	elif ! grep -Fq '"dst":"172.16.80.1","dev":"wan80","lladdr":"02:00:00:00:80:99","state":"STALE","flags":["router"]' "${state}/neighbor.json"; then
		fail=$((fail + 1)); printf 'FAIL %-26s -> exact prior neighbor target/device/MAC/NUD/flags were not restored\n' "$scenario"
	fi
	local expected_renders=0 actual_renders=0
	case "$scenario" in
		healthy|healthy-absent|fallback-drop|fallback-wrong-egress|foreign-latest) expected_renders=2 ;;
		wrong-egress|disabled-transition) expected_renders=1 ;;
		steer-and-drop|missing-return) expected_renders=0 ;;
	esac
	if [[ -f "${state}/tcpdump-renders.log" ]]; then
		actual_renders="$(wc -l <"${state}/tcpdump-renders.log")"
	fi
	if (( actual_renders != expected_renders )); then
		fail=$((fail + 1)); printf 'FAIL %-26s -> expected %d real tcpdump -r render(s), got %d\n' "$scenario" "$expected_renders" "$actual_renders"
	elif (( expected_renders > 0 )) && [[ ! -s "${state}/last-rendered.pcap" ]]; then
		fail=$((fail + 1)); printf 'FAIL %-26s -> real capture.pcap was not generated before tcpdump -r\n' "$scenario"
	fi
}

run_case healthy pass
run_case healthy-absent pass
run_case steer-and-drop baseline-drop
run_case wrong-egress wrong-egress
run_case disabled-transition no-transition
run_case fallback-drop fallback-drop
run_case fallback-wrong-egress wrong-source
run_case missing-return missing-return
run_case foreign-latest ownership-refused
printf '\n%d passed, %d failed\n' "$pass" "$fail"
[[ $fail -eq 0 ]]
