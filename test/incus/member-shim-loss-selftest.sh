#!/usr/bin/env bash
# Hermetic self-test for test/incus/member-shim-loss-lib.sh and
# test/incus/member-shim-loss-failover.sh (#19399).
#
# No live Incus, no cluster, no network, no wall-clock sleeps:
#   Part 1 exercises `max_gap_after()` and `in_band()` directly across the
#          acceptance-criteria fixture table (healthy, gap-then-recovery within
#          and exceeding bound, replies-only-before-T0, empty file, error-only
#          output, recover-then-permanent-blackhole) plus edge cases (missing
#          pre-T0 positive control, replies-only-after-window, positive/negative
#          OFFL, IPv6/integer/CRLF ping -D lines, non-`-D`/corrupted timestamps,
#          out-of-order replies, non-C locale, and mawk/gawk portability).
#   Part 2 drives the real test/incus/member-shim-loss-failover.sh (overridable
#          via XPF_MEMBER_SHIM_LOSS_TARGET for RED-on-revert checks) against
#          deterministic fake `incus`/`date`/`sleep` binaries and scores outputs
#          through harness-result.sh `smoke-cells`.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1007
ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)
TARGET="${XPF_MEMBER_SHIM_LOSS_TARGET:-${ROOT}/test/incus/member-shim-loss-failover.sh}"

# shellcheck source=test/incus/member-shim-loss-lib.sh
source "${SCRIPT_DIR}/member-shim-loss-lib.sh"
# shellcheck source=test/incus/harness-result.sh
source "${SCRIPT_DIR}/harness-result.sh"

PASS=0
FAIL=0
ok()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL  $*" >&2; FAIL=$((FAIL + 1)); }

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE" 2>/dev/null || { echo "FATAL: cannot create $TMP_BASE" >&2; exit 2; }
WORK=$(mktemp -d "${TMP_BASE}/xpf-member-shim-loss-selftest.XXXXXX") \
	|| { echo "FATAL: mktemp failed under $TMP_BASE" >&2; exit 2; }

cleanup_selftest() {
	local rc=$?
	trap '' EXIT INT TERM
	[[ -n "${WORK:-}" && -d "$WORK" ]] && rm -rf "$WORK"
	exit "$rc"
}
trap cleanup_selftest EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Helper: generate a ping -D trace on LAN-host clock (= orch_t + offset).
# Arguments: <out-file> <target-ip> <offset> <start> <end> <step> [append]
gen_ping_range() {
	local out="$1" ip="$2" off="$3" start="$4" stop="$5" step="$6" mode="${7:-overwrite}"
	local redir_op=">"
	[[ "$mode" == "append" ]] && redir_op=">>"
	LC_ALL=C awk -v ip="$ip" -v off="$off" -v a="$start" -v b="$stop" -v s="$step" 'BEGIN {
		seq = 1
		for (t = a; t <= b + 1e-9; t += s) {
			printf "[%.6f] 64 bytes from %s: icmp_seq=%d ttl=63 time=0.250 ms\n", t + off, ip, seq++
		}
	}' >"$WORK/.gen.tmp"
	if [[ "$redir_op" == ">>" ]]; then
		cat "$WORK/.gen.tmp" >>"$out"
	else
		mv "$WORK/.gen.tmp" "$out"
	fi
}

# ── Part 1: Pure helper unit tests ───────────────────────────────────

T0="1700000000.000"
T_END="1700000077.000"

assert_gap_ok() {
	local label="$1" file="$2" t0="$3" tend="$4" off="$5" want="$6" got rc=0
	got=$(max_gap_after "$file" "$t0" "$tend" "$off") || rc=$?
	if (( rc == 0 )) && [[ "$got" == "$want" ]]; then
		ok "unit: $label (gap=${got}s)"
	else
		bad "unit: $label (rc=$rc got='${got:-<empty>}' want='$want')"
	fi
}

assert_gap_err() {
	local label="$1" file="$2" t0="$3" tend="$4" off="$5" needle="$6" got rc=0
	got=$(max_gap_after "$file" "$t0" "$tend" "$off") || rc=$?
	if (( rc != 0 )) && [[ "$got" == ERR\ * && "$got" == *"$needle"* ]]; then
		ok "unit rejects: $label ($got)"
	else
		bad "unit rejects: $label (rc=$rc got='${got:-<empty>}' want needle '$needle')"
	fi
}

# 1. Healthy trace (pre-T0 + continuous post-T0 through and past T_END)
f_healthy="$WORK/u-healthy.txt"
printf 'PING 172.16.80.202 (172.16.80.202) 56(84) bytes of data.\n' >"$f_healthy"
gen_ping_range "$f_healthy" "172.16.80.202" "0" "1699999997.00" "1700000080.00" "0.10" append
assert_gap_ok "healthy continuous trace" "$f_healthy" "$T0" "$T_END" "0" "0.10"

# 2. Gap-then-recovery within bound (12.00s gap after T0, steady to T_END)
f_rec_ok="$WORK/u-recover-ok.txt"
gen_ping_range "$f_rec_ok" "172.16.80.202" "0" "1699999997.00" "1699999999.90" "0.10"
gen_ping_range "$f_rec_ok" "172.16.80.202" "0" "1700000012.00" "1700000077.00" "0.10" append
assert_gap_ok "gap-then-recovery within bound (12.10s <= 18s)" "$f_rec_ok" "$T0" "$T_END" "0" "12.10"
if in_band "12.10" 0 18; then
	ok "unit: in_band accepts 12.10 in [0, 18]"
else
	bad "unit: in_band rejected 12.10 in [0, 18]"
fi

# 3. Gap-then-recovery exceeding bound (21.10s > 18s)
f_rec_over="$WORK/u-recover-over.txt"
gen_ping_range "$f_rec_over" "172.16.80.202" "0" "1699999997.00" "1699999999.90" "0.10"
gen_ping_range "$f_rec_over" "172.16.80.202" "0" "1700000021.00" "1700000077.00" "0.10" append
assert_gap_ok "gap-then-recovery exceeding bound (21.10s > 18s)" "$f_rec_over" "$T0" "$T_END" "0" "21.10"
if ! in_band "21.10" 0 18; then
	ok "unit: in_band rejects 21.10 outside [0, 18]"
else
	bad "unit: in_band accepted 21.10 outside [0, 18]"
fi

# 4. Replies ONLY before T0 (permanent blackout after injection — never returns 0.00)
f_pre_only="$WORK/u-pre-only.txt"
gen_ping_range "$f_pre_only" "172.16.80.202" "0" "1699999997.00" "1699999999.90" "0.10"
assert_gap_err "replies-only-before-T0" "$f_pre_only" "$T0" "$T_END" "0" "no post-T0 ping replies"

# 5. Empty file (never returns 0.00)
f_empty="$WORK/u-empty.txt"
: >"$f_empty"
assert_gap_err "empty ping file" "$f_empty" "$T0" "$T_END" "0" "no valid ping replies"

# 6. Error-only output (unreachable / ICMP error / 0-received summary)
f_err="$WORK/u-err.txt"
cat >"$f_err" <<'EOF'
PING 172.16.80.202 (172.16.80.202) 56(84) bytes of data.
[1700000001.100000] From 10.0.1.1 icmp_seq=1 Destination Host Unreachable
ping: connect: Network is unreachable
--- 172.16.80.202 ping statistics ---
10 packets transmitted, 0 received, 100% packet loss, time 9000ms
EOF
assert_gap_err "error-only ping output" "$f_err" "$T0" "$T_END" "0" "no valid ping replies"

# 7. Recover briefly after T0 then permanent blackhole (scores trailing gap to T_END!)
f_die="$WORK/u-recover-then-blackhole.txt"
gen_ping_range "$f_die" "172.16.80.202" "0" "1699999997.00" "1699999999.90" "0.10"
gen_ping_range "$f_die" "172.16.80.202" "0" "1700000012.00" "1700000014.00" "0.10" append
assert_gap_ok "recover-then-permanent-blackhole scores trailing 63.00s gap" "$f_die" "$T0" "$T_END" "0" "63.00"

# 8. Replies ONLY after T0 (missing pre-T0 positive control)
f_post_only="$WORK/u-post-only.txt"
gen_ping_range "$f_post_only" "172.16.80.202" "0" "1700000001.00" "1700000077.00" "0.10"
assert_gap_err "replies-only-after-T0 (missing pre-T0 positive control)" "$f_post_only" "$T0" "$T_END" "0" "no pre-T0 ping replies"

# 9. Pre-T0 replies + replies only AFTER T_END (dead during entire observe window)
f_after_end="$WORK/u-after-end.txt"
gen_ping_range "$f_after_end" "172.16.80.202" "0" "1699999997.00" "1699999999.90" "0.10"
gen_ping_range "$f_after_end" "172.16.80.202" "0" "1700000080.00" "1700000082.00" "0.10" append
assert_gap_err "pre-T0 plus replies only after observe window end" "$f_after_end" "$T0" "$T_END" "0" "no post-T0 ping replies"

# 10. Replies only after T_END (no pre-T0 and no in-window replies)
f_only_after="$WORK/u-only-after.txt"
gen_ping_range "$f_only_after" "172.16.80.202" "0" "1700000080.00" "1700000082.00" "0.10"
assert_gap_err "replies only after observe window end" "$f_only_after" "$T0" "$T_END" "0" "before or during observe window"

# 11. Healthy in-window trace ignores a late gap after T_END
f_late_gap="$WORK/u-late-gap.txt"
gen_ping_range "$f_late_gap" "172.16.80.202" "0" "1699999997.00" "1700000077.00" "0.10"
gen_ping_range "$f_late_gap" "172.16.80.202" "0" "1700000120.00" "1700000121.00" "0.10" append
assert_gap_ok "healthy window ignores gap after T_END" "$f_late_gap" "$T0" "$T_END" "0" "0.10"

# 12. Non-zero OFFL (positive +5.250s and negative -3.500s) + default OFFL env
f_pos_off="$WORK/u-pos-off.txt"
gen_ping_range "$f_pos_off" "172.16.80.202" "5.250" "1699999997.00" "1699999999.90" "0.10"
gen_ping_range "$f_pos_off" "172.16.80.202" "5.250" "1700000005.00" "1700000077.00" "0.10" append
assert_gap_ok "positive OFFL (+5.250s)" "$f_pos_off" "$T0" "$T_END" "5.250" "5.10"
if got=$(OFFL="5.250" max_gap_after "$f_pos_off" "$T0" "$T_END") && [[ "$got" == "5.10" ]]; then
	ok "unit: 3-arg call defaults offset to OFFL env ($got)"
else
	bad "unit: 3-arg call with OFFL env failed (got='${got:-}')"
fi

f_neg_off="$WORK/u-neg-off.txt"
gen_ping_range "$f_neg_off" "172.16.80.202" "-3.500" "1699999997.00" "1699999999.90" "0.10"
gen_ping_range "$f_neg_off" "172.16.80.202" "-3.500" "1700000004.00" "1700000077.00" "0.10" append
assert_gap_ok "negative OFFL (-3.500s)" "$f_neg_off" "$T0" "$T_END" "-3.500" "4.10"

# 13. IPv6 ping -D format, integer timestamps, CRLF, and out-of-order duplicate
f_formats="$WORK/u-formats.txt"
{
	printf '[1699999999] 64 bytes from 2001:559:8585:80::202: icmp_seq=1 ttl=63 time=0.20 ms\r\n'
	printf '[1700000002.000000] 64 bytes from 2001:559:8585:80::202: icmp_seq=2 ttl=63 time=0.20 ms\r\n'
	printf '[1700000001.500000] 64 bytes from 2001:559:8585:80::202: icmp_seq=2 ttl=63 time=0.20 ms (DUP!)\r\n'
	printf '[1700000004.000000] 64 bytes from 2001:559:8585:80::202: icmp_seq=3 ttl=63 time=0.20 ms\r\n'
} >"$f_formats"
assert_gap_ok "IPv6 + integer ts + CRLF + out-of-order DUP" "$f_formats" "$T0" "1700000005.000" "0" "3.00"

# 14. Malformed / missing -D timestamps must NOT coerce to 0
f_malformed="$WORK/u-malformed.txt"
cat >"$f_malformed" <<'EOF'
64 bytes from 172.16.80.202: icmp_seq=1 ttl=63 time=0.250 ms
[garbage] 64 bytes from 172.16.80.202: icmp_seq=2 ttl=63 time=0.250 ms
64 bytes from [2001:db8::1]: icmp_seq=3 ttl=63 time=0.250 ms
EOF
assert_gap_err "non-(-D) and corrupted timestamp lines" "$f_malformed" "$T0" "$T_END" "0" "no valid ping replies"

# 15. Missing file, directory, invalid args, t_end <= t0
assert_gap_err "missing file" "$WORK/does-not-exist.txt" "$T0" "$T_END" "0" "missing or unreadable"
assert_gap_err "directory path" "$WORK" "$T0" "$T_END" "0" "missing or unreadable"
assert_gap_err "missing t_end arg" "$f_healthy" "$T0" "" "0" "invalid arguments"
assert_gap_err "non-numeric offset" "$f_healthy" "$T0" "$T_END" "abc" "invalid arguments"
assert_gap_err "t_end <= t0" "$f_healthy" "$T0" "$T0" "0" "invalid observe window"

# 16. in_band defense-in-depth against non-numeric strings / ERR output / ANSI escapes
for bad_x in "" "ERR no valid ping replies" "0a" "10foo" "NaN" '\060' '\x30'; do
	if ! in_band "$bad_x" 0 18; then
		ok "unit: in_band rejects non-numeric '$bad_x'"
	else
		bad "unit: in_band accepted non-numeric '$bad_x'"
	fi
done
if in_band "-1.50" -5 3 && ! in_band "-5.01" -5 3; then
	ok "unit: in_band handles negative bounds correctly"
else
	bad "unit: in_band failed on negative bounds"
fi

# 16b. Filenames containing '=' and ANSI-escape args in max_gap_after
f_eq="$WORK/rg1=trace.txt"
cp "$f_healthy" "$f_eq"
assert_gap_ok "filename containing '=' read via stdin redirection" "$f_eq" "$T0" "$T_END" "0" "0.10"
assert_gap_err "ANSI-escape offset '\\060' rejected" "$f_healthy" "$T0" "$T_END" '\060' "invalid arguments"

# 17. Locale resilience (LC_ALL/LC_NUMERIC with comma decimal if installed, else C)
comma_loc=$(locale -a 2>/dev/null | grep -iE '^(de_DE|fr_FR|es_ES)\.(utf-?8|UTF-?8)$' | head -1 || true)
if [[ -n "$comma_loc" ]]; then
	if got=$(LC_ALL="$comma_loc" max_gap_after "$f_die" "$T0" "$T_END" "0") && [[ "$got" == "63.00" ]]; then
		ok "unit: locale-safe under LC_ALL=$comma_loc (got $got)"
	else
		bad "unit: failed under LC_ALL=$comma_loc (got='${got:-}')"
	fi
fi

# 18. mawk / gawk portability (test every installed awk implementation)
awk_tested=0
for awk_impl in mawk gawk; do
	impl_path=$(command -v "$awk_impl" 2>/dev/null || true)
	[[ -n "$impl_path" ]] || continue
	awk_tested=$((awk_tested + 1))
	awk_dir="$WORK/awk-$awk_impl"
	mkdir -p "$awk_dir"
	ln -sf "$impl_path" "$awk_dir/awk"
	got_ok=$(PATH="$awk_dir:$PATH" max_gap_after "$f_die" "$T0" "$T_END" "0") || got_ok="FAIL"
	got_err_rc=0
	got_err=$(PATH="$awk_dir:$PATH" max_gap_after "$f_pre_only" "$T0" "$T_END" "0") || got_err_rc=$?
	if [[ "$got_ok" == "63.00" && "$got_err_rc" -ne 0 && "$got_err" == ERR\ * ]]; then
		ok "unit: $awk_impl portability verified (trailing=63.00, pre-only=ERR)"
	else
		bad "unit: $awk_impl portability failed (got_ok='$got_ok', err_rc=$got_err_rc, got_err='$got_err')"
	fi
done
if (( awk_tested == 0 )); then
	ok "unit: system awk verified (neither mawk nor gawk separately installed)"
fi

# ── Part 2: End-to-end script tests with fake incus / date / sleep ───

mkdir -p "$WORK/bin"
REAL_SLEEP=$(command -v sleep)

cat >"$WORK/bin/date" <<'STUB'
#!/usr/bin/env bash
set -u
S="${FAKE_STATE:?}"
fmt="${1:-}"
clk=$(cat "$S/clock")

if [[ "$fmt" == "+%s.%N" ]]; then
	printf '%s000000\n' "$clk"
	exit 0
fi

if [[ "$fmt" == "+%s" ]]; then
	if [[ -f "$S/detached_0" || -f "$S/detached_1" ]]; then
		t0_int=$(cat "$S/t0_int" 2>/dev/null || echo "${clk%%.*}")
		step=$(cat "$S/obs_step" 2>/dev/null || echo 0)
		step=$((step + 1))
		echo "$step" >"$S/obs_step"
		obs_steps="${FAKE_OBS_STEPS:-1}"
		if (( step <= obs_steps )); then
			if (( obs_steps > 1 && step == 1 )); then
				t_next=$((t0_int + 11))
			else
				t_next=$((t0_int + 12))
			fi
			echo "${t_next}.000" >"$S/clock"
			echo "$t_next"
			exit 0
		else
			t_next=$((t0_int + 78))
			echo "${t_next}.000" >"$S/clock"
			echo "$t_next"
			exit 0
		fi
	fi
	printf '%s\n' "${clk%%.*}"
	exit 0
fi

printf '%s\n' "${clk%%.*}"
STUB

cat >"$WORK/bin/sleep" <<STUB
#!/usr/bin/env bash
set -u
if [[ "\${1:-}" == "3" && -n "\${FAKE_STATE:-}" ]]; then
	waited=0
	while [[ ( ! -f "\$FAKE_STATE/ping_done_rg1" || ! -f "\$FAKE_STATE/ping_done_rg2" ) && "\$waited" -lt 250 ]]; do
		"$REAL_SLEEP" 0.02
		waited=\$((waited + 1))
	done
	if [[ "\${FAKE_ADVANCE_PRE_T0:-0}" == "1" ]]; then
		clk=\$(cat "\$FAKE_STATE/clock")
		printf '%s.000\n' "\$(( \${clk%%.*} + 3 ))" >"\$FAKE_STATE/clock"
	fi
elif [[ "\${1:-}" == "5" && "\${FAKE_ADVANCE_PRE_T0:-0}" == "1" && -n "\${FAKE_STATE:-}" ]]; then
	clk=\$(cat "\$FAKE_STATE/clock")
	printf '%s.000\n' "\$(( \${clk%%.*} + 5 ))" >"\$FAKE_STATE/clock"
fi
exit 0
STUB

cat >"$WORK/bin/incus" <<'STUB'
#!/usr/bin/env bash
set -u

S="${FAKE_STATE:?}"
RG1_MODE="${FAKE_RG1_MODE:-recover-ok}"
RG2_MODE="${FAKE_RG2_MODE:-healthy}"
VARIANT="${FAKE_VARIANT:-main}"
OFFL="${FAKE_OFFL:-0.000}"

VERB="${1:-}"
shift || true
[[ "$VERB" == "exec" ]] || { echo "fake incus: unexpected verb $VERB" >&2; exit 98; }

host="${1:-}"
shift || true
[[ "${1:-}" == "--" ]] && shift

# Normalize optional `env LC_ALL=C ...` wrapper on ping calls.
if [[ "${1:-}" == "env" ]]; then
	shift
	while [[ "${1:-}" == *=* ]]; do shift; done
fi
cmd="${1:-}"
shift || true

emit_ping_range() {
	local ip="$1" off="$2" a="$3" b="$4" step="$5"
	LC_ALL=C awk -v ip="$ip" -v off="$off" -v a="$a" -v b="$b" -v s="$step" 'BEGIN {
		seq = 1
		for (t = a; t <= b + 1e-9; t += s) {
			printf "[%.6f] 64 bytes from %s: icmp_seq=%d ttl=63 time=0.250 ms\n", t + off, ip, seq++
		}
	}'
}

emit_ping_mode() {
	local mode="$1" ip="$2"
	case "$mode" in
	healthy)
		printf 'PING %s (%s) 56(84) bytes of data.\n' "$ip" "$ip"
		emit_ping_range "$ip" "$OFFL" "1699999997.00" "1700000080.00" "0.10"
		;;
	recover-ok)
		printf 'PING %s (%s) 56(84) bytes of data.\n' "$ip" "$ip"
		emit_ping_range "$ip" "$OFFL" "1699999997.00" "1699999999.90" "0.10"
		emit_ping_range "$ip" "$OFFL" "1700000012.00" "1700000079.00" "0.10"
		;;
	gap-exceeds)
		printf 'PING %s (%s) 56(84) bytes of data.\n' "$ip" "$ip"
		emit_ping_range "$ip" "$OFFL" "1699999997.00" "1699999999.90" "0.10"
		emit_ping_range "$ip" "$OFFL" "1700000021.00" "1700000079.00" "0.10"
		;;
	pre-only)
		printf 'PING %s (%s) 56(84) bytes of data.\n' "$ip" "$ip"
		emit_ping_range "$ip" "$OFFL" "1699999997.00" "1699999999.90" "0.10"
		;;
	empty)
		;;
	error-only)
		printf 'ping: connect: Network is unreachable\n'
		;;
	post-only)
		printf 'PING %s (%s) 56(84) bytes of data.\n' "$ip" "$ip"
		emit_ping_range "$ip" "$OFFL" "1700000001.00" "1700000079.00" "0.10"
		;;
	recover-then-blackhole)
		printf 'PING %s (%s) 56(84) bytes of data.\n' "$ip" "$ip"
		emit_ping_range "$ip" "$OFFL" "1699999997.00" "1699999999.90" "0.10"
		emit_ping_range "$ip" "$OFFL" "1700000012.00" "1700000014.00" "0.10"
		;;
	rg2-brief-then-blackhole)
		printf 'PING %s (%s) 56(84) bytes of data.\n' "$ip" "$ip"
		emit_ping_range "$ip" "$OFFL" "1699999997.00" "1700000000.20" "0.10"
		;;
	deadline-bounded)
		# Enforces ping -w <deadline> from the simulated clock at start_ping time.
		local start_s="$3" deadline_s="$4"
		local stop_s
		stop_s=$(LC_ALL=C awk -v a="$start_s" -v w="$deadline_s" 'BEGIN { printf "%.2f", a + w }')
		printf 'PING %s (%s) 56(84) bytes of data.\n' "$ip" "$ip"
		emit_ping_range "$ip" "$OFFL" "$start_s" "$stop_s" "0.10"
		;;
	*)
		echo "fake incus: unknown ping mode $mode" >&2
		exit 99
		;;
	esac
}

case "$cmd" in
sh)
	exit 0
	;;
date)
	clk=$(cat "$S/clock")
	if [[ "$host" != *fw0* && "$host" != *fw1* ]]; then
		LC_ALL=C awk -v c="$clk" -v o="$OFFL" 'BEGIN { printf "%.9f\n", c + o }'
	else
		printf '%s000000\n' "$clk"
	fi
	exit 0
	;;
cut)
	echo "0.42"
	exit 0
	;;
cat)
	case "${1:-}" in
	/sys/class/net/ge-0-0-2/ifindex) echo "10" ;;
	/sys/class/net/ge-7-0-2/ifindex) echo "20" ;;
	*) echo "10" ;;
	esac
	exit 0
	;;
systemctl)
	sub="${1:-}"
	case "$sub" in
	stop)
		if [[ "${FAKE_ADVANCE_PRE_T0:-0}" == "1" ]]; then
			clk=$(cat "$S/clock")
			# Simulate slow xpfd stop (TimeoutStopSec=20 -> 18s).
			printf '%s.000\n' "$(( ${clk%%.*} + 18 ))" >"$S/clock"
		fi
		: >"$S/lone_stopped"
		exit 0
		;;
	start)
		rm -f "$S/lone_stopped"
		exit 0
		;;
	is-active)
		[[ ! -f "$S/lone_stopped" ]]
		exit $?
		;;
	esac
	exit 0
	;;
bpftool)
	if [[ "${1:-}" == "-j" ]]; then
		if [[ "$host" == *fw0* ]]; then
			if [[ -f "$S/detached_0" ]]; then
				echo '[]'
			else
				echo '[{"id":101,"type":"xdp","ifindex":10}]'
			fi
		else
			if [[ -f "$S/detached_1" ]]; then
				echo '[]'
			else
				echo '[{"id":202,"type":"xdp","ifindex":20}]'
			fi
		fi
		exit 0
	fi
	if [[ "${1:-}" == "link" && "${2:-}" == "detach" ]]; then
		clk=$(cat "$S/clock")
		printf '%s\n' "${clk%%.*}" >"$S/t0_int"
		if [[ "$host" == *fw0* ]]; then
			: >"$S/detached_0"
		else
			: >"$S/detached_1"
		fi
		exit 0
	fi
	exit 0
	;;
ping)
	target="${!#}"
	ping_w="97"
	args=("$@")
	for ((i = 0; i < ${#args[@]}; i++)); do
		if [[ "${args[$i]}" == "-w" && $((i + 1)) -lt ${#args[@]} ]]; then
			ping_w="${args[$((i + 1))]}"
		fi
	done
	ping_start=$(cat "$S/clock")
	if [[ "$target" == "172.16.80.200" ]]; then
		emit_ping_mode "$RG1_MODE" "$target" "$ping_start" "$ping_w"
		: >"$S/ping_done_rg1"
	else
		emit_ping_mode "$RG2_MODE" "$target" "$ping_start" "$ping_w"
		: >"$S/ping_done_rg2"
	fi
	exit 0
	;;
cli)
	arg="${2:-}"
	if [[ "$arg" == "show configuration | display set" ]]; then
		cat <<'CFG'
set interfaces reth0 redundant-ether-options redundancy-group 1
set groups node0 interfaces ge-0/0/2 gigether-options redundant-parent reth0
set groups node1 interfaces ge-7/0/2 gigether-options redundant-parent reth0
CFG
		exit 0
	fi
	if [[ "$arg" == "show chassis cluster status" ]]; then
		clk=$(cat "$S/clock")
		rg1_n0="primary"
		rg1_n1="secondary"
		if [[ -n "${FAKE_OWNER_SEQ:-}" && ( -f "$S/detached_0" || -f "$S/detached_1" ) && ! -f "$S/restored_rg1" ]]; then
			idx=$(cat "$S/owner_seq_idx" 2>/dev/null || echo 0)
			idx=$((idx + 1))
			echo "$idx" >"$S/owner_seq_idx"
			read -r -a seq_arr <<<"$FAKE_OWNER_SEQ"
			if (( idx <= ${#seq_arr[@]} )); then
				tok="${seq_arr[$((idx - 1))]}"
			else
				tok="${seq_arr[$((${#seq_arr[@]} - 1))]}"
			fi
			case "$tok" in
			0)    rg1_n0="primary";   rg1_n1="secondary" ;;
			1)    rg1_n0="secondary"; rg1_n1="primary" ;;
			both) rg1_n0="primary";   rg1_n1="primary" ;;
			none) rg1_n0="secondary"; rg1_n1="secondary" ;;
			esac
		elif [[ "$VARIANT" == "main" && "${clk%%.*}" -ge 1700000012 && ! -f "$S/restored_rg1" ]]; then
			rg1_n0="secondary"
			rg1_n1="primary"
		fi
		cat <<STATUS
Cluster ID: 22
Node name: node0

Node   Priority Status         Preempt  Manual   Monitor-failures

Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None

Redundancy group: 1 , Failover count: 0
node0  200      ${rg1_n0}        no       no       None
node1  100      ${rg1_n1}      no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None
STATUS
		exit 0
	fi
	if [[ "$arg" == *"failover redundancy-group 1 node 0"* ]]; then
		: >"$S/restored_rg1"
	fi
	exit 0
	;;
/usr/local/sbin/cli)
	cat >/dev/null
	rm -f "$S/detached_0" "$S/detached_1"
	printf 'commit complete\ncommit complete\n'
	exit 0
	;;
journalctl)
	if [[ "$VARIANT" == "main" ]]; then
		if [[ "$host" == *fw0* ]]; then
			cat <<'J0'
1700000001.000 fw0 xpfd[1]: ERROR RETH data member ge-0-0-2 has no XDP shim attached
1700000010.000 fw0 xpfd[1]: WARN charging the RG member-shim debt rg=1
1700000011.500 fw0 xpfd[1]: INFO remote failover request from peer rg=1
1700000088.000 fw0 xpfd[1]: INFO member-shim election debt cleared rg=1
J0
		else
			cat <<'J1'
1700000011.000 fw1 xpfd[1]: WARN requests the RG through the transfer protocol rg=1
1700000012.000 fw1 xpfd[1]: INFO member-shim takeover committed rg=1
J1
		fi
	elif [[ "$VARIANT" == "standby" ]]; then
		if [[ "$host" == *fw1* ]]; then
			printf '1700000010.000 fw1 xpfd[1]: WARN charging the RG member-shim debt rg=1\n'
		fi
	elif [[ "$VARIANT" == "both" ]]; then
		printf '1700000010.000 %s xpfd[1]: WARN charging the RG member-shim debt rg=1\n' "$host"
	elif [[ "$VARIANT" == "lone" ]]; then
		if [[ "$host" == *fw0* ]]; then
			t0_int=$(cat "$S/t0_int" 2>/dev/null || echo "1700000000")
			printf '%d.000 fw0 xpfd[1]: WARN charging the RG member-shim debt rg=1\n' "$((t0_int + 10))"
		fi
	fi
	exit 0
	;;
esac

echo "fake incus: unhandled exec on $host: $cmd $*" >&2
exit 97
STUB

chmod +x "$WORK/bin/date" "$WORK/bin/sleep" "$WORK/bin/incus"

run_e2e_case() {
	local name="$1" variant="$2" rg1_mode="$3" rg2_mode="$4" offl="$5"
	local want_rc="$6" want_verdict="$7" want_p4="$8" want_p6="$9" want_needle="${10:-}"
	local adv_pre_t0="${11:-0}" owner_seq="${12:-}" obs_steps="${13:-1}"

	local T="$WORK/e2e-$name" S="$WORK/state-$name"
	mkdir -p "$T/test/incus" "$S"
	cp "$TARGET" "$T/test/incus/member-shim-loss-failover.sh"
	cp "$ROOT/test/incus/cluster-env.sh" \
		"$ROOT/test/incus/loss-userspace-cluster.env" \
		"$ROOT/test/incus/ha-assurance-lib.sh" \
		"$ROOT/test/incus/cos-apply-lib.sh" \
		"$ROOT/test/incus/member-shim-loss-lib.sh" \
		"$T/test/incus/"
	echo 'xpf_enter_destructive_cluster_cell() { :; }' >"$T/test/incus/cluster-cell.sh"
	echo "1700000000.000" >"$S/clock"

	local variant_args=()
	[[ "$variant" != "main" ]] && variant_args=("--$variant")

	local rc=0
	(
		cd "$T" || exit 99
		env -u BPFRX_CLUSTER_ENV -u FW0 -u FW1 -u CLUSTER_LAN_HOST \
			-u IPERF_TARGET4 -u LAN_VIP4 -u WAN_TARGET -u RG2_TARGET \
			PATH="$WORK/bin:$PATH" \
			FAKE_STATE="$S" \
			FAKE_VARIANT="$variant" \
			FAKE_RG1_MODE="$rg1_mode" \
			FAKE_RG2_MODE="$rg2_mode" \
			FAKE_OFFL="$offl" \
			FAKE_ADVANCE_PRE_T0="$adv_pre_t0" \
			FAKE_OWNER_SEQ="$owner_seq" \
			FAKE_OBS_STEPS="$obs_steps" \
			WAN_TARGET="172.16.80.200" \
			RG2_TARGET="10.0.61.1" \
			bash test/incus/member-shim-loss-failover.sh "${variant_args[@]}"
	) >"$S/out" 2>&1 || rc=$?

	local adapted verdict
	adapted=$(harness_adapt smoke-cells "$rc" "$S/out")
	verdict=${adapted%%$'\t'*}

	local errs=()
	if (( rc != want_rc )); then
		errs+=("rc=$rc want $want_rc")
	fi
	if [[ "$verdict" != "$want_verdict" ]]; then
		errs+=("smoke-cells verdict=$verdict want $want_verdict")
	fi
	if [[ "$want_p4" != "-" ]]; then
		if ! grep -qE "^  ${want_p4}  P4 " "$S/out"; then
			errs+=("missing '^  ${want_p4}  P4 '")
		fi
		if [[ "$want_p4" == "FAIL" ]] && grep -qE '^  PASS  P4 ' "$S/out"; then
			errs+=("false PASS emitted for P4")
		fi
	fi
	if [[ "$want_p6" != "-" ]]; then
		if ! grep -qE "^  ${want_p6}  P6 " "$S/out"; then
			errs+=("missing '^  ${want_p6}  P6 '")
		fi
		if [[ "$want_p6" == "FAIL" ]] && grep -qE '^  PASS  P6 ' "$S/out"; then
			errs+=("false PASS emitted for P6")
		fi
	fi
	if [[ -n "$want_needle" ]] && ! grep -Fq "$want_needle" "$S/out"; then
		errs+=("missing diagnostic '$want_needle'")
	fi

	if (( ${#errs[@]} == 0 )); then
		ok "e2e[$name]: rc=$rc verdict=$verdict P4=$want_p4 P6=$want_p6"
	else
		bad "e2e[$name]: ${errs[*]}"
		sed 's/^/    | /' "$S/out" >&2
	fi
}

# Acceptance criteria matrix end-to-end against member-shim-loss-failover.sh
run_e2e_case "healthy-recover-within-bound" main recover-ok healthy 0.000 0 PASS PASS PASS "P4 RG1 path loss 12.10s"
run_e2e_case "rg1-gap-exceeds-bound" main gap-exceeds healthy 0.000 1 FAIL FAIL PASS "P4 RG1 path loss 21.10s"
run_e2e_case "rg1-replies-only-before-t0" main pre-only healthy 0.000 1 FAIL FAIL PASS "no post-T0 ping replies"
run_e2e_case "rg1-empty-file" main empty healthy 0.000 1 FAIL FAIL PASS "no valid ping replies"
run_e2e_case "rg1-error-output" main error-only healthy 0.000 1 FAIL FAIL PASS "no valid ping replies"
run_e2e_case "rg1-replies-only-after-t0" main post-only healthy 0.000 1 FAIL FAIL PASS "no pre-T0 ping replies"
run_e2e_case "rg1-recover-then-blackhole" main recover-then-blackhole healthy 0.000 1 FAIL FAIL PASS "P4 RG1 path loss 63.00s"
run_e2e_case "rg2-replies-only-before-t0" main recover-ok pre-only 0.000 1 FAIL PASS FAIL "no post-T0 ping replies"
run_e2e_case "rg2-empty-file" main recover-ok empty 0.000 1 FAIL PASS FAIL "no valid ping replies"
run_e2e_case "rg2-recover-then-blackhole" main recover-ok rg2-brief-then-blackhole 0.000 1 FAIL PASS FAIL "P6 RG2-only path largest gap 76.80s"
run_e2e_case "nonzero-offl-healthy" main recover-ok healthy 5.250 0 PASS PASS PASS "P4 RG1 path loss 12.10s"
run_e2e_case "standby-rg2-dead" standby healthy pre-only 0.000 1 FAIL - FAIL "no post-T0 ping replies"
run_e2e_case "lone-slow-stop-healthy" lone deadline-bounded deadline-bounded 0.000 0 PASS - PASS "P6 RG2-only path largest gap 0.10s" 1
# #20408: dual-primary ('both') samples must FAIL in every arm, including pre-move and --standby/--both
run_e2e_case "standby-healthy-control" standby healthy healthy 0.000 0 PASS - PASS "standby: no move and no dual-primary" 0 "0 0 0" 2
run_e2e_case "standby-transient-dual-primary" standby healthy healthy 0.000 1 FAIL - PASS "dual_primary_samples=1" 0 "both 0 0" 2
run_e2e_case "both-healthy-control" both healthy healthy 0.000 0 PASS - PASS "both: no move, no flap, and no dual-primary" 0 "0 0 0" 2
run_e2e_case "both-transient-dual-primary" both healthy healthy 0.000 1 FAIL - PASS "dual_primary_samples=1" 0 "both 0 0" 2
run_e2e_case "main-pre-move-dual-primary" main recover-ok healthy 0.000 1 FAIL PASS PASS "dual_primary_samples=1" 0 "both 1 1" 2
run_e2e_case "main-transient-ownerless-distinct" main recover-ok healthy 0.000 0 PASS PASS PASS "P5 no flap and no dual-primary" 0 "none 1 1" 2

echo ""
echo "member-shim-loss-selftest: $PASS passed, $FAIL failed"
(( FAIL == 0 && PASS > 0 ))
