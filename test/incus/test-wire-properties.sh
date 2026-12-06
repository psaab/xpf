#!/usr/bin/env bash
# xpf out-of-process on-wire properties test suite — Gate 1 (#8302, #19549)
#
# Verifies on-wire transit properties that unit tests structurally cannot:
#   1. PMTUD ICMPv4 reflection (Type 3 Code 4, Frag needed and DF set) on a
#      DF=1 packet that fits the ingress link (default 1500 B -> 1400 B L3)
#      and exceeds a temporarily lowered egress hop MTU on xpf-fw ge-0/0/1
#      (default 1300 B, restored on EXIT even on failure). Plain echo replies,
#      local sender EMSGSIZE without wire DUT ICMP Type 3 Code 4, silent drops,
#      PTB-only captures lacking a top-level outbound DF=1 probe, post-SNAT
#      embedded-quote leaks, wrong-source/wrong-MTU ICMP errors, and bad/wrong
#      checksums all FAIL.
#   2. Dual-stack IPv6 transit and inbound ICMPv6 checksum integrity across
#      firewall zones (plain IPv6 only — NPTv6 checksum neutrality is NOT
#      tested here and remains deferred until a dedicated nptv6-host fixture
#      is provisioned; see docs/firewall-validation-harness-design.md §8/§10).
#
# Strict Tri-State Exit Discipline (#8244):
#   Exit 0:  PASS (positive evidence verified, all invariants held, MTU restored)
#   Exit 1:  FAIL (invariant violated, positive evidence missing, or restore failed)
#   Exit 77: SKIP / VOID (preflight environment prerequisites missing)
#
# Usage:
#   ./test/incus/test-wire-properties.sh

set -euo pipefail

# Re-exec under incus-admin group if needed, forwarding XPF_WIRE_* overrides.
if ! incus list &>/dev/null 2>&1; then
	if getent group incus-admin &>/dev/null && id -nG | grep -qw incus-admin; then
		local_env=""
		for _v in "${!XPF_WIRE_@}"; do
			local_env+="${_v}=$(printf '%q' "${!_v}") "
		done
		exec sg incus-admin -c "${local_env}$(printf '%q ' "$0" "$@")"
	fi
fi

# #9922 F-158: this gate has NO lock interaction, deliberately. It samples
# only hardcoded dedicated local instances (xpf-fw, trust-host,
# untrust-host) — never the shared loss cluster — so there is no
# contention to detect (the dead LOCK_PATH define this comment replaces
# was never read). Corroborated by the Makefile, which wraps this gate
# --hermetic rather than --cluster.

FW_HOST="${XPF_WIRE_FW_HOST:-xpf-fw}"
TRUST_HOST="${XPF_WIRE_TRUST_HOST:-trust-host}"
UNTRUST_HOST="${XPF_WIRE_UNTRUST_HOST:-untrust-host}"
DUT_EGRESS_IFACE="${XPF_WIRE_EGRESS_IFACE:-ge-0/0/1}"
DUT_EGRESS_LINUX_IFACE="${XPF_WIRE_EGRESS_LINUX_IFACE:-ge-0-0-1}"
DUT_TRUST_IP="${XPF_WIRE_DUT_TRUST_IP:-10.0.1.10}"
UNTRUST_TARGET_V4="${XPF_WIRE_TARGET_V4:-10.0.2.102}"
UNTRUST_TARGET_V6="${XPF_WIRE_TARGET_V6:-2001:559:8585:bf02::102}"
# Bottleneck MTU >= 1280 satisfies RFC 8200 §5 / #13936 on dual-stack ge-0/0/1
# while staying strictly below the 1400-byte DF=1 probe (1372 + 8 + 20) and
# default 1500-byte ingress link MTU.
PMTUD_BOTTLENECK_MTU="${XPF_WIRE_PMTUD_MTU:-1300}"
PMTUD_PROBE_PAYLOAD="${XPF_WIRE_PMTUD_PAYLOAD:-1372}"
CAPTURE_TIMEOUT="${XPF_WIRE_CAPTURE_TIMEOUT:-30}"
CAPTURE_START_WAIT="${XPF_WIRE_CAPTURE_WAIT:-2}"
CAPTURE_POST_WAIT="${XPF_WIRE_POST_PROBE_WAIT:-1}"

PASS=0
FAIL=0
SKIP=0
ERRORS=()

MTU_MUTATED=0
ORIG_INET_MTU_LINE=""
ORIG_EGRESS_LINK_MTU=""
ACTIVE_CAP_TAG=""
ACTIVE_PROBE_PID=""
WORK_DIR=""
RESTORE_FAILED=0

pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); ERRORS+=("$*"); }
skip() { echo "  SKIP  $*"; SKIP=$((SKIP + 1)); }

is_uint() {
	[[ "${1:-}" =~ ^[0-9]+$ ]]
}

esc_ere() {
	printf '%s' "$1" | sed 's/[.[\\*^$+?(){}|]/\\&/g'
}

instance_running() {
	local status
	status=$(incus info "$1" 2>/dev/null | grep -o "RUNNING" || true)
	[[ "$status" == "RUNNING" ]]
}

get_link_mtu() {
	local host="$1" iface="$2" line
	line=$(incus exec "$host" -- ip -o link show dev "$iface" </dev/null 2>/dev/null || true)
	sed -n 's/.* mtu \([0-9][0-9]*\).*/\1/p' <<<"$line" | head -1
}

cli_show() {
	local cmd="$1"
	printf '%s\nexit\n' "$cmd" | incus exec "$FW_HOST" -- bash -lc 'cli'
}

cli_commit() {
	local name="$1" block="$2" out
	out=$(printf '%b' "$block" | incus exec "$FW_HOST" -- bash -lc 'cli' 2>&1 || true)
	if ! grep -q 'commit complete' <<<"$out"; then
		echo "  [$name] cli commit failed:" >&2
		printf '%s\n' "$out" | tail -5 >&2
		return 1
	fi
	return 0
}

flush_trust_route_cache() {
	incus exec "$TRUST_HOST" -- ip route flush cache </dev/null &>/dev/null || true
}

restore_egress_mtu() {
	local restore_block live_mtu
	restore_block="configure\nrollback 0\n"
	if [[ -n "$ORIG_INET_MTU_LINE" ]]; then
		restore_block+="${ORIG_INET_MTU_LINE}\n"
	else
		restore_block+="delete interfaces ${DUT_EGRESS_IFACE} unit 0 family inet mtu\n"
	fi
	restore_block+="commit check\ncommit\nexit\nquit\n"
	if ! cli_commit "restore-egress-mtu" "$restore_block"; then
		return 1
	fi
	live_mtu=$(get_link_mtu "$FW_HOST" "$DUT_EGRESS_LINUX_IFACE")
	if [[ "$live_mtu" != "$ORIG_EGRESS_LINK_MTU" ]]; then
		echo "  [restore-egress-mtu] ${DUT_EGRESS_LINUX_IFACE} MTU is '${live_mtu:-<unknown>}', want ${ORIG_EGRESS_LINK_MTU}" >&2
		return 1
	fi
	flush_trust_route_cache
	return 0
}

remote_cap_base() {
	printf '/tmp/xpf-wire-prop-%s-%s' "$$" "$1"
}

start_trust_capture() {
	local tag="$1" iface="$2" filter="$3" base
	base=$(remote_cap_base "$tag")
	ACTIVE_CAP_TAG="$tag"
	if ! incus exec "$TRUST_HOST" -- sh -c \
		"base=\$1; iface=\$2; filter=\$3; lifetime=\$4; wait_s=\$5
		rm -f \"\${base}.log\" \"\${base}.err\" \"\${base}.pid\" \"\${base}.wdpid\"
		nohup tcpdump -i \"\$iface\" -nn -vv -l -s 0 \"\$filter\" >\"\${base}.log\" 2>\"\${base}.err\" </dev/null &
		cap_pid=\$!
		printf '%s\n' \"\$cap_pid\" >\"\${base}.pid\"
		if [ \"\$wait_s\" -gt 0 ] 2>/dev/null; then
			ticks=\$((wait_s * 10))
			i=0
			while [ \"\$i\" -lt \"\$ticks\" ]; do
				if ! kill -0 \"\$cap_pid\" 2>/dev/null; then
					break
				fi
				if grep -q 'listening on' \"\${base}.err\" 2>/dev/null; then
					break
				fi
				sleep 0.1
				i=\$((i + 1))
			done
		fi
		if [ -z \"\$cap_pid\" ] || ! kill -0 \"\$cap_pid\" 2>/dev/null; then
			rm -f \"\${base}.log\" \"\${base}.err\" \"\${base}.pid\" \"\${base}.wdpid\"
			exit 1
		fi
		if [ \"\$wait_s\" -gt 0 ] 2>/dev/null && ! grep -q 'listening on' \"\${base}.err\" 2>/dev/null; then
			kill -TERM \"\$cap_pid\" 2>/dev/null || true
			sleep 0.1
			if kill -0 \"\$cap_pid\" 2>/dev/null; then
				kill -KILL \"\$cap_pid\" 2>/dev/null || true
			fi
			rm -f \"\${base}.log\" \"\${base}.err\" \"\${base}.pid\" \"\${base}.wdpid\"
			exit 1
		fi
		nohup sh -c 'sleep \"\$1\" & spid=\$!; trap \"kill -TERM \\\$spid 2>/dev/null || true; exit 0\" TERM INT; wait \"\$spid\" 2>/dev/null || true; [ \"\$(cat \"\$3\" 2>/dev/null)\" = \"\$2\" ] && kill -TERM \"\$2\" 2>/dev/null' \
			wire-prop-wd \"\$lifetime\" \"\$cap_pid\" \"\${base}.pid\" </dev/null >/dev/null 2>&1 &
		printf '%s\n' \"\$!\" >\"\${base}.wdpid\"" \
		sh "$base" "$iface" "$filter" "$CAPTURE_TIMEOUT" "$CAPTURE_START_WAIT" </dev/null >/dev/null 2>&1; then
		stop_trust_capture "" || true
		return 1
	fi
	return 0
}

stop_trust_capture() {
	local out_file="${1:-}" base
	[[ -n "$ACTIVE_CAP_TAG" ]] || return 0
	base=$(remote_cap_base "$ACTIVE_CAP_TAG")
	ACTIVE_CAP_TAG=""
	if [[ -n "$out_file" ]]; then
		incus exec "$TRUST_HOST" -- sh -c \
			"base=\$1
			if [ -f \"\${base}.wdpid\" ]; then
				wdpid=\$(cat \"\${base}.wdpid\" 2>/dev/null || true)
				if [ -n \"\$wdpid\" ]; then
					kill -TERM \"\$wdpid\" 2>/dev/null || true
				fi
			fi
			if [ -f \"\${base}.pid\" ]; then
				pid=\$(cat \"\${base}.pid\" 2>/dev/null || true)
				if [ -n \"\$pid\" ]; then
					kill -TERM \"\$pid\" 2>/dev/null || true
					i=0
					while kill -0 \"\$pid\" 2>/dev/null && [ \"\$i\" -lt 20 ]; do
						sleep 0.1
						i=\$((i + 1))
					done
					if kill -0 \"\$pid\" 2>/dev/null; then
						kill -KILL \"\$pid\" 2>/dev/null || true
					fi
				fi
			fi
			cat \"\${base}.log\" 2>/dev/null || true
			rm -f \"\${base}.log\" \"\${base}.err\" \"\${base}.pid\" \"\${base}.wdpid\"" \
			sh "$base" </dev/null >"$out_file" 2>/dev/null || true
	else
		incus exec "$TRUST_HOST" -- sh -c \
			"base=\$1
			if [ -f \"\${base}.wdpid\" ]; then
				wdpid=\$(cat \"\${base}.wdpid\" 2>/dev/null || true)
				if [ -n \"\$wdpid\" ]; then
					kill -TERM \"\$wdpid\" 2>/dev/null || true
				fi
			fi
			if [ -f \"\${base}.pid\" ]; then
				pid=\$(cat \"\${base}.pid\" 2>/dev/null || true)
				if [ -n \"\$pid\" ]; then
					kill -TERM \"\$pid\" 2>/dev/null || true
					sleep 0.1
					if kill -0 \"\$pid\" 2>/dev/null; then
						kill -KILL \"\$pid\" 2>/dev/null || true
					fi
				fi
			fi
			rm -f \"\${base}.log\" \"\${base}.err\" \"\${base}.pid\" \"\${base}.wdpid\"" \
			sh "$base" </dev/null >/dev/null 2>&1 || true
	fi
}

# Run a probe command in the background and await via `wait` so SIGTERM/SIGINT
# interrupts immediately and enters cleanup() without stalling on incus exec.
run_interruptible_probe() {
	local out_file="$1"
	shift
	local rc=0
	"$@" </dev/null >"$out_file" 2>&1 &
	ACTIVE_PROBE_PID=$!
	wait "$ACTIVE_PROBE_PID" || rc=$?
	ACTIVE_PROBE_PID=""
	return "$rc"
}

cleanup() {
	local rc=$?
	trap '' EXIT INT TERM
	if [[ -n "$ACTIVE_PROBE_PID" ]]; then
		kill -TERM "$ACTIVE_PROBE_PID" 2>/dev/null || true
		if kill -0 "$ACTIVE_PROBE_PID" 2>/dev/null; then
			kill -KILL "$ACTIVE_PROBE_PID" 2>/dev/null || true
		fi
		wait "$ACTIVE_PROBE_PID" 2>/dev/null || true
		ACTIVE_PROBE_PID=""
	fi
	stop_trust_capture "" || true
	if [[ "$MTU_MUTATED" -eq 1 ]]; then
		if ! restore_egress_mtu; then
			echo "ERROR: failed to restore ${DUT_EGRESS_IFACE} (${DUT_EGRESS_LINUX_IFACE}) MTU to ${ORIG_EGRESS_LINK_MTU}" >&2
			RESTORE_FAILED=1
		fi
		MTU_MUTATED=0
	fi
	if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
		rm -rf "$WORK_DIR"
	fi
	if [[ "$RESTORE_FAILED" -ne 0 && "$rc" -eq 0 ]]; then
		exit 1
	fi
	exit "$rc"
}

on_signal() {
	local sig="$1"
	trap '' INT TERM
	if [[ "$sig" == "INT" ]]; then
		exit 130
	fi
	exit 143
}

trap cleanup EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

# Evaluate PMTUD reflection strictly from wire capture + probe output.
# Parses timestamp-anchored top-level tcpdump packet blocks separately from
# indented PTB embedded quotes so:
#   - plain echo reply -> FAIL
#   - bad/wrong IPv4 or ICMP checksum (incl. tcpdump 4.99 `(wrong icmp cksum ...)`) -> FAIL
#   - local sender EMSGSIZE without DUT wire PTB -> FAIL
#   - silent drop -> FAIL
#   - PTB-only capture without top-level outbound DF=1 probe -> FAIL
#   - DUT PTB with wrong advertised MTU, wrong source, or post-SNAT leaked quote -> FAIL
#   - real DUT-sourced ICMP Type 3 Code 4 (mtu = expected) quoting client->target
#     alongside a top-level outbound DF=1 echo request -> PASS
evaluate_pmtud_reflection() {
	local dut_ip="$1" client_ip="$2" target_ip="$3" expected_mtu="$4" probe_l3_len="$5" probe_out="$6" cap_file="$7"
	local dut_re client_re target_re
	dut_re=$(esc_ere "$dut_ip")
	client_re=$(esc_ere "$client_ip")
	target_re=$(esc_ere "$target_ip")

	if grep -qE '[0-9]+ packets transmitted, [1-9][0-9]* received' <<<"$probe_out"; then
		fail "PMTUD reflection violated: oversized DF=1 packet (${probe_l3_len} B > ${expected_mtu} B) received a plain echo reply instead of DUT ICMP Type 3 Code 4"
		return 1
	fi

	local metrics plain_reply=0 bad_cksum=0 outer_df_probe=0 dut_ptb_any=0 dut_ptb_mtu=0 dut_ptb_quote_ok=0
	metrics=$(DUT_RE="$dut_re" CLIENT_RE="$client_re" TARGET_RE="$target_re" \
		EXPECTED_MTU="$expected_mtu" PROBE_LEN="$probe_l3_len" \
		awk '
		BEGIN {
			dut_re = ENVIRON["DUT_RE"]
			client_re = ENVIRON["CLIENT_RE"]
			target_re = ENVIRON["TARGET_RE"]
			expected_mtu = ENVIRON["EXPECTED_MTU"]
			probe_len = ENVIRON["PROBE_LEN"]
		}
		function is_bad_cksum(s,    ls) {
			ls = tolower(s)
			return (ls ~ /(bad|wrong)[[:space:]]+([a-z0-9]+[[:space:]]+)?(cksum|checksum)/ ||
				ls ~ /incorrect[[:space:]]+checksum/ ||
				ls ~ /\(incorrect/)
		}
		function flush_block(    i, l1, l2, is_outbound_req, is_ptb_mtu, quote_pair, quote_df) {
			if (n == 0) return
			l1 = blk[1]
			l2 = (n >= 2 ? blk[2] : "")

			is_outbound_req = (l2 ~ "^[[:space:]]*" client_re " > " target_re ": ICMP echo request")
			if (is_outbound_req && l1 ~ /flags \[DF\]/ && l1 ~ ("length " probe_len "([^0-9]|$)")) {
				outer_df_probe = 1
			}
			if (l2 ~ "^[[:space:]]*" target_re " > " client_re ": ICMP echo reply") {
				plain_reply = 1
			}

			# Check bad/wrong checksum on any non-outbound-request packet block
			# (avoids false positives on local TX offload while catching bad
			# IPv4/ICMP checksums on DUT PTB and inbound replies).
			if (!is_outbound_req) {
				for (i = 1; i <= n; i++) {
					if (is_bad_cksum(blk[i])) {
						bad_cksum = 1
					}
				}
			}

			if (l2 ~ "^[[:space:]]*" dut_re " > " client_re ": ICMP " target_re " unreachable - need to frag") {
				dut_ptb_any = 1
				is_ptb_mtu = (l2 ~ ("unreachable - need to frag \\(mtu " expected_mtu "\\)"))
				if (is_ptb_mtu) {
					dut_ptb_mtu = 1
					quote_pair = 0
					quote_df = 0
					for (i = 3; i <= n; i++) {
						if (blk[i] ~ /flags \[DF\]/ && blk[i] ~ ("length " probe_len "([^0-9]|$)")) {
							quote_df = 1
						}
						if (blk[i] ~ "^[[:space:]]*" client_re " > " target_re ": ICMP echo request") {
							quote_pair = 1
						}
					}
					if (quote_pair && quote_df) {
						dut_ptb_quote_ok = 1
					}
				}
			}
		}
		/^[0-9]/ {
			flush_block()
			delete blk
			n = 1
			blk[1] = $0
			next
		}
		{
			if (n > 0) {
				n++
				blk[n] = $0
			} else if (is_bad_cksum($0)) {
				bad_cksum = 1
			}
		}
		END {
			flush_block()
			printf "%d %d %d %d %d %d\n", plain_reply, bad_cksum, outer_df_probe, dut_ptb_any, dut_ptb_mtu, dut_ptb_quote_ok
		}
	' "$cap_file" 2>/dev/null || printf '0 0 0 0 0 0\n')
	read -r plain_reply bad_cksum outer_df_probe dut_ptb_any dut_ptb_mtu dut_ptb_quote_ok <<<"$metrics"

	if [[ "$plain_reply" -eq 1 ]]; then
		fail "PMTUD reflection violated: oversized DF=1 packet (${probe_l3_len} B > ${expected_mtu} B) received a plain echo reply on wire instead of DUT ICMP Type 3 Code 4"
		return 1
	fi

	if [[ "$bad_cksum" -eq 1 ]]; then
		fail "PMTUD reflection violated: bad or wrong checksum observed in ICMP capture"
		return 1
	fi

	if [[ "$dut_ptb_mtu" -eq 1 && "$dut_ptb_quote_ok" -eq 1 && "$outer_df_probe" -eq 1 ]]; then
		pass "PMTUD reflection verified on wire: DUT ${dut_ip} returned ICMP Type 3 Code 4 (mtu ${expected_mtu}) for ${probe_l3_len}-byte DF=1 packet"
		return 0
	fi

	if [[ "$dut_ptb_any" -eq 1 && "$dut_ptb_mtu" -eq 0 ]]; then
		fail "PMTUD reflection violated: DUT ${dut_ip} ICMP Type 3 Code 4 did not advertise expected bottleneck MTU ${expected_mtu}"
		return 1
	fi

	if [[ "$dut_ptb_mtu" -eq 1 && "$dut_ptb_quote_ok" -eq 0 ]]; then
		fail "PMTUD reflection violated: DUT ${dut_ip} ICMP Type 3 Code 4 embedded quote did not match original ${client_ip} > ${target_ip} ${probe_l3_len}-byte DF=1 probe"
		return 1
	fi

	if [[ "$dut_ptb_mtu" -eq 1 && "$outer_df_probe" -eq 0 ]]; then
		fail "PMTUD reflection violated: missing top-level outbound ${probe_l3_len}-byte DF=1 echo request witness in wire capture"
		return 1
	fi

	if grep -qiE 'message too long|local error' <<<"$probe_out"; then
		fail "PMTUD reflection violated: local sender EMSGSIZE ('message too long') without DUT-sourced ICMP Type 3 Code 4 (mtu ${expected_mtu}) on wire"
		return 1
	fi

	fail "PMTUD reflection violated: DF=1 oversized packet (${probe_l3_len} B > ${expected_mtu} B) dropped without DUT-sourced ICMP Type 3 Code 4 (mtu ${expected_mtu})"
	return 1
}

evaluate_ipv6_transit() {
	local client_ip6="$1" target_ip6="$2" ping_out="$3" cap_file="$4"
	local target_re client_re=""
	target_re=$(esc_ere "$target_ip6")
	if [[ -n "$client_ip6" ]]; then
		client_re=$(esc_ere "$client_ip6")
	fi

	local metrics reply_seen=0 reply_bad_cksum=0
	metrics=$(TARGET_RE="$target_re" CLIENT_RE="$client_re" \
		awk '
		BEGIN {
			target_re = ENVIRON["TARGET_RE"]
			client_re = ENVIRON["CLIENT_RE"]
		}
		function is_bad_cksum(s,    ls) {
			ls = tolower(s)
			return (ls ~ /(bad|wrong)[[:space:]]+([a-z0-9]+[[:space:]]+)?(cksum|checksum)/ ||
				ls ~ /incorrect[[:space:]]+checksum/ ||
				ls ~ /\(incorrect/)
		}
		function flush_block(    i, text, match_reply) {
			if (n == 0) return
			text = ""
			for (i = 1; i <= n; i++) {
				text = text (i > 1 ? "\n" : "") blk[i]
			}
			if (client_re != "") {
				match_reply = (text ~ ("(^|[[:space:]])" target_re " > " client_re ": (\\[[^]]+\\][[:space:]]+)?ICMP6, echo reply"))
			} else {
				match_reply = (text ~ ("(^|[[:space:]])" target_re " > [^:]+: (\\[[^]]+\\][[:space:]]+)?ICMP6, echo reply"))
			}
			if (match_reply) {
				reply_seen = 1
				if (is_bad_cksum(text)) {
					reply_bad_cksum = 1
				}
			} else if (text ~ ("(^|[[:space:]])" target_re " > ")) {
				if (is_bad_cksum(text)) {
					reply_bad_cksum = 1
				}
			}
		}
		/^[0-9]/ {
			flush_block()
			delete blk
			n = 1
			blk[1] = $0
			next
		}
		{
			if (n > 0) {
				n++
				blk[n] = $0
			}
		}
		END {
			flush_block()
			printf "%d %d\n", reply_seen, reply_bad_cksum
		}
	' "$cap_file" 2>/dev/null || printf '0 0\n')
	read -r reply_seen reply_bad_cksum <<<"$metrics"

	if [[ "$reply_bad_cksum" -eq 1 ]]; then
		fail "IPv6 transit violated: bad or wrong inbound ICMPv6 checksum observed on wire for ${target_ip6}"
		return 1
	fi

	if ! grep -qE '[0-9]+ packets transmitted, [1-9][0-9]* received' <<<"$ping_out"; then
		fail "IPv6 transit failed: ${UNTRUST_HOST} unreachable on ${target_ip6}"
		return 1
	fi

	if [[ "$reply_seen" -ne 1 ]]; then
		fail "IPv6 transit violated: wire capture on ${TRUST_HOST} did not observe inbound ICMP6 echo reply from ${target_ip6}"
		return 1
	fi

	pass "IPv6 transit confirmed with valid ICMPv6 checksum: ${TRUST_HOST} -> ${UNTRUST_HOST} (${target_ip6})"
	return 0
}

# ── Preflight Checks ──────────────────────────────────────────────────

if ! is_uint "$PMTUD_BOTTLENECK_MTU" || ! is_uint "$PMTUD_PROBE_PAYLOAD" ||
	! is_uint "$CAPTURE_TIMEOUT" || ! is_uint "$CAPTURE_START_WAIT" || ! is_uint "$CAPTURE_POST_WAIT"; then
	echo "invalid numeric knob (PMTUD_BOTTLENECK_MTU=${PMTUD_BOTTLENECK_MTU}, PMTUD_PROBE_PAYLOAD=${PMTUD_PROBE_PAYLOAD}, CAPTURE_TIMEOUT=${CAPTURE_TIMEOUT}, CAPTURE_START_WAIT=${CAPTURE_START_WAIT}, CAPTURE_POST_WAIT=${CAPTURE_POST_WAIT})" >&2
	exit 77
fi
if (( CAPTURE_TIMEOUT < 1 )); then
	echo "invalid CAPTURE_TIMEOUT=${CAPTURE_TIMEOUT} (must be >= 1)" >&2
	exit 77
fi
PMTUD_PROBE_L3_LEN=$((PMTUD_PROBE_PAYLOAD + 28))
if (( PMTUD_BOTTLENECK_MTU < 1280 || PMTUD_PROBE_L3_LEN <= PMTUD_BOTTLENECK_MTU )); then
	echo "invalid PMTUD geometry: bottleneck MTU (${PMTUD_BOTTLENECK_MTU}) must be >= 1280 and < probe L3 size (${PMTUD_PROBE_L3_LEN})" >&2
	exit 77
fi

if ! command -v incus &>/dev/null; then
	echo "incus not found in PATH; preflight abort"
	exit 77
fi

# Assert firewall DUT and endpoint containers are running
for host in "$FW_HOST" "$TRUST_HOST" "$UNTRUST_HOST"; do
	if ! instance_running "$host"; then
		skip "$host is not running (preflight prerequisite missing)"
		echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
		echo "  Preflight abort: $host is offline (VOID)"
		echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
		exit 77
	fi
done

if ! incus exec "$TRUST_HOST" -- sh -c 'command -v ping >/dev/null 2>&1 && command -v tcpdump >/dev/null 2>&1 && command -v ip >/dev/null 2>&1' </dev/null &>/dev/null; then
	skip "${TRUST_HOST} lacks ping/tcpdump/ip (preflight prerequisite missing)"
	exit 77
fi

if ! incus exec "$FW_HOST" -- sh -c 'command -v cli >/dev/null 2>&1 && command -v ip >/dev/null 2>&1' </dev/null &>/dev/null; then
	skip "${FW_HOST} lacks cli/ip (preflight prerequisite missing)"
	exit 77
fi

TRUST_ROUTE4=$(incus exec "$TRUST_HOST" -- ip -o -4 route get "$UNTRUST_TARGET_V4" </dev/null 2>/dev/null || true)
TRUST_IFACE=$(awk '{for (i=1; i<NF; i++) if ($i=="dev") {print $(i+1); exit}}' <<<"$TRUST_ROUTE4")
TRUST_IP=$(awk '{for (i=1; i<NF; i++) if ($i=="src") {print $(i+1); exit}}' <<<"$TRUST_ROUTE4")
if [[ -z "$TRUST_IFACE" || -z "$TRUST_IP" ]]; then
	skip "cannot resolve ${TRUST_HOST} ingress interface/source IP toward ${UNTRUST_TARGET_V4} (preflight prerequisite missing)"
	exit 77
fi

TRUST_INGRESS_MTU=$(get_link_mtu "$TRUST_HOST" "$TRUST_IFACE")
if ! is_uint "$TRUST_INGRESS_MTU" || (( TRUST_INGRESS_MTU < PMTUD_PROBE_L3_LEN )); then
	skip "${TRUST_HOST} ${TRUST_IFACE} MTU (${TRUST_INGRESS_MTU:-unknown}) < probe L3 length ${PMTUD_PROBE_L3_LEN} (would trigger local EMSGSIZE)"
	exit 77
fi

ORIG_EGRESS_LINK_MTU=$(get_link_mtu "$FW_HOST" "$DUT_EGRESS_LINUX_IFACE")
if ! is_uint "$ORIG_EGRESS_LINK_MTU" || (( ORIG_EGRESS_LINK_MTU <= PMTUD_BOTTLENECK_MTU )); then
	skip "${FW_HOST} ${DUT_EGRESS_LINUX_IFACE} baseline MTU (${ORIG_EGRESS_LINK_MTU:-unknown}) must exceed bottleneck MTU ${PMTUD_BOTTLENECK_MTU}"
	exit 77
fi

# Baseline config snapshot MUST succeed before any mutation so restore never
# destructively deletes a pre-existing family inet mtu after a blind read.
if ! ORIG_IFACE_RAW=$(cli_show "show configuration interfaces ${DUT_EGRESS_IFACE} | display set" 2>/dev/null); then
	skip "unable to read ${FW_HOST} ${DUT_EGRESS_IFACE} config snapshot via cli (preflight prerequisite missing)"
	exit 77
fi
DUT_EGRESS_IFACE_ERE=$(esc_ere "$DUT_EGRESS_IFACE")
ORIG_IFACE_CFG=$(sed -n '/^set /p' <<<"$ORIG_IFACE_RAW")
if [[ -z "$ORIG_IFACE_CFG" ]] || ! grep -qE "^set interfaces ${DUT_EGRESS_IFACE_ERE} " <<<"$ORIG_IFACE_CFG"; then
	skip "${FW_HOST} ${DUT_EGRESS_IFACE} config snapshot missing expected interface lines (preflight prerequisite missing)"
	exit 77
fi
ORIG_INET_MTU_LINE=$(grep -E "^set interfaces ${DUT_EGRESS_IFACE_ERE} unit 0 family inet mtu [0-9]+$" <<<"$ORIG_IFACE_CFG" | head -1 || true)

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE" 2>/dev/null || TMP_BASE="/tmp"
WORK_DIR=$(mktemp -d "${TMP_BASE}/xpf-wire-properties.XXXXXX")

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  xpf on-wire properties test suite (Gate 1)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo

# ── Positive Execution Evidence ───────────────────────────────────────
# Before asserting wire invariants, assert positive evidence of live connectivity.
echo "==> Precondition: verifying live baseline reachability"
if incus exec "$TRUST_HOST" -- ping -c 1 -W 2 "$UNTRUST_TARGET_V4" </dev/null &>/dev/null; then
	pass "positive baseline execution confirmed: ${TRUST_HOST} -> ${UNTRUST_HOST} reachable"
else
	fail "positive baseline execution failed: ${UNTRUST_TARGET_V4} unreachable from ${TRUST_HOST}"
fi

# ── Test 1: PMTUD Reflection ──────────────────────────────────────────
echo "==> Gate 1.1: PMTUD reflection on DF=1 oversized packet (${PMTUD_PROBE_L3_LEN} B > egress MTU ${PMTUD_BOTTLENECK_MTU} B)"
MTU_MUTATED=1
MUTATE_BLOCK="configure\nrollback 0\nset interfaces ${DUT_EGRESS_IFACE} unit 0 family inet mtu ${PMTUD_BOTTLENECK_MTU}\ncommit check\ncommit\nexit\nquit\n"
if ! cli_commit "set-egress-mtu" "$MUTATE_BLOCK"; then
	fail "PMTUD setup failed: unable to lower ${FW_HOST} ${DUT_EGRESS_IFACE} MTU to ${PMTUD_BOTTLENECK_MTU}"
else
	LIVE_EGRESS_MTU=$(get_link_mtu "$FW_HOST" "$DUT_EGRESS_LINUX_IFACE")
	if [[ "$LIVE_EGRESS_MTU" != "$PMTUD_BOTTLENECK_MTU" ]]; then
		fail "PMTUD setup failed: ${FW_HOST} ${DUT_EGRESS_LINUX_IFACE} live MTU is '${LIVE_EGRESS_MTU:-<unknown>}', want ${PMTUD_BOTTLENECK_MTU}"
	else
		# Flush stale PMTU cache on trust-host so the DF=1 probe actually hits the wire.
		flush_trust_route_cache
		PMTUD_CAP="${WORK_DIR}/pmtud.cap"
		PMTUD_PROBE_OUT_FILE="${WORK_DIR}/pmtud.probe"
		if ! start_trust_capture "pmtud" "$TRUST_IFACE" "icmp"; then
			fail "PMTUD setup failed: unable to start tcpdump capture on ${TRUST_HOST}:${TRUST_IFACE}"
		else
			run_interruptible_probe "$PMTUD_PROBE_OUT_FILE" \
				incus exec "$TRUST_HOST" -- ping -c 1 -W 2 -M "do" -s "$PMTUD_PROBE_PAYLOAD" "$UNTRUST_TARGET_V4" || true
			PMTUD_OUT=$(cat "$PMTUD_PROBE_OUT_FILE" 2>/dev/null || true)
			if (( CAPTURE_POST_WAIT > 0 )); then
				sleep "$CAPTURE_POST_WAIT"
			fi
			stop_trust_capture "$PMTUD_CAP"
			evaluate_pmtud_reflection "$DUT_TRUST_IP" "$TRUST_IP" "$UNTRUST_TARGET_V4" "$PMTUD_BOTTLENECK_MTU" "$PMTUD_PROBE_L3_LEN" "$PMTUD_OUT" "$PMTUD_CAP" || true
		fi
	fi
fi

# Restore egress MTU before Gate 1.2 (EXIT trap also guards any early abort/signal).
if [[ "$MTU_MUTATED" -eq 1 ]]; then
	if restore_egress_mtu; then
		MTU_MUTATED=0
	else
		RESTORE_FAILED=1
		MTU_MUTATED=0
		fail "PMTUD teardown failed: unable to restore ${FW_HOST} ${DUT_EGRESS_IFACE} (${DUT_EGRESS_LINUX_IFACE}) MTU to ${ORIG_EGRESS_LINK_MTU}"
	fi
fi

# ── Test 2: Dual-Stack IPv6 Transit & Checksum Integrity ──────────────
echo "==> Gate 1.2: Dual-stack IPv6 transit and inbound ICMPv6 checksum integrity (plain IPv6; NPTv6 deferred)"
TRUST_ROUTE6=$(incus exec "$TRUST_HOST" -- ip -o -6 route get "$UNTRUST_TARGET_V6" </dev/null 2>/dev/null || true)
TRUST_IFACE6=$(awk '{for (i=1; i<NF; i++) if ($i=="dev") {print $(i+1); exit}}' <<<"$TRUST_ROUTE6")
TRUST_IP6=$(awk '{for (i=1; i<NF; i++) if ($i=="src") {print $(i+1); exit}}' <<<"$TRUST_ROUTE6")
TRUST_IFACE6="${TRUST_IFACE6:-$TRUST_IFACE}"
IPV6_CAP="${WORK_DIR}/ipv6.cap"
IPV6_PROBE_OUT_FILE="${WORK_DIR}/ipv6.probe"
# Scope capture to inbound replies from target so local TX offload on outbound
# echo requests cannot produce false bad-checksum failures.
if ! start_trust_capture "ipv6" "$TRUST_IFACE6" "icmp6 and src host ${UNTRUST_TARGET_V6}"; then
	fail "IPv6 transit setup failed: unable to start tcpdump capture on ${TRUST_HOST}:${TRUST_IFACE6}"
else
	run_interruptible_probe "$IPV6_PROBE_OUT_FILE" \
		incus exec "$TRUST_HOST" -- ping -6 -c 1 -W 2 "$UNTRUST_TARGET_V6" || true
	IPV6_OUT=$(cat "$IPV6_PROBE_OUT_FILE" 2>/dev/null || true)
	if (( CAPTURE_POST_WAIT > 0 )); then
		sleep "$CAPTURE_POST_WAIT"
	fi
	stop_trust_capture "$IPV6_CAP"
	evaluate_ipv6_transit "$TRUST_IP6" "$UNTRUST_TARGET_V6" "$IPV6_OUT" "$IPV6_CAP" || true
fi

# ── Summary & Strict Tri-State Exit Discipline ────────────────────────
echo
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Results: $PASS passed, $FAIL failed, $SKIP skipped"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if [[ $FAIL -gt 0 ]]; then
	echo
	echo "Failures:"
	for err in "${ERRORS[@]}"; do
		echo "  - $err"
	done
	exit 1
fi

if [[ $PASS -eq 0 ]]; then
	echo "No tests executed successfully; run is VOID"
	exit 77
fi

exit 0
