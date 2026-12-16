#!/usr/bin/env bash
#
# Helpers for the main iperf3 client in test-failover.sh. Its PID is recorded
# separately from the pool-mode client so a second iperf3 process cannot mask
# loss of the stream being measured.

# failover_start_main_iperf <duration> <target> <port> <streams> <log> <pidfile> [interval]
#   Optional interval preserves the default client command exactly when absent.
#   The client runs under timeout(1) with a wall clock of duration +
#   FAILOVER_IPERF_TIMEOUT_MARGIN (default 30s). --connect-timeout covers the
#   connect only, and a flaky far end can hang the final control exchange
#   forever (#11861). The pidfile records the timeout supervisor, whose cmdline
#   still carries the iperf3 match keys for failover_main_iperf_running.
failover_start_main_iperf() {
	local duration="$1" target="$2" port="$3" streams="$4" log="$5" pidfile="$6"
	local margin="${FAILOVER_IPERF_TIMEOUT_MARGIN:-30}"
	local interval="${7:-}"
	case "$margin" in ''|*[!0-9]*) margin=30 ;; esac
	local wall=$(( duration + margin ))
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		interval_args=()
		if [[ -n "$8" ]]; then interval_args=(-i "$8"); fi
		timeout -k 5 "$7" iperf3 --json-stream --forceflush --connect-timeout 5000 "${interval_args[@]}" -t "$1" -c "$2" -p "$3" -P "$4" >"$5" 2>&1 &
		echo "$!" > "$6"
	' _ "$duration" "$target" "$port" "$streams" "$log" "$pidfile" "$wall" "$interval"
}

# failover_stop_main_iperf <pidfile> <target> <port> <streams>
#   Stop only the client supervisor recorded by failover_start_main_iperf.
failover_stop_main_iperf() {
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		pid=$(cat "$1" 2>/dev/null) || exit 0
		case "$pid" in ""|*[!0-9]*) exit 0 ;; esac
		matches_iperf() {
			local proc_pid="$1" cmdline
			cmdline=$(tr "\000" " " <"/proc/$proc_pid/cmdline" 2>/dev/null) || return 1
			[[ "$cmdline" == *iperf3* && "$cmdline" == *"-c $2"* && "$cmdline" == *"-p $3"* && "$cmdline" == *"-P $4"* ]]
		}
		matches_client() {
			local cmdline
			cmdline=$(tr "\000" " " <"/proc/$pid/cmdline" 2>/dev/null) || return 1
			[[ "$cmdline" == *timeout*iperf3*"-c $2"*"-p $3"*"-P $4"* ]]
		}
		matches_client || exit 0
		children=$(pgrep -P "$pid" 2>/dev/null || true)
		pkill -TERM -P "$pid" 2>/dev/null || true
		kill -TERM "$pid" 2>/dev/null || true
		for _ in {1..5}; do
			alive=0
			if matches_client; then alive=1; fi
			for child in $children; do
				if matches_iperf "$child" "$2" "$3" "$4"; then alive=1; fi
			done
			(( alive == 0 )) && exit 0
			sleep 1
		done
		for child in $children; do
			if matches_iperf "$child" "$2" "$3" "$4"; then
				kill -KILL "$child" 2>/dev/null || true
			fi
		done
		matches_client && kill -KILL "$pid" 2>/dev/null || true
	' _ "$1" "$2" "$3" "$4" &>/dev/null
}

# failover_main_iperf_running <pidfile> <target> <port> <streams>
failover_main_iperf_running() {
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		pid=$(cat "$1" 2>/dev/null) || exit 1
		case "$pid" in ""|*[!0-9]*) exit 1 ;; esac
		kill -0 "$pid" 2>/dev/null || exit 1
		cmdline=$(tr "\000" " " <"/proc/$pid/cmdline" 2>/dev/null) || exit 1
		[[ "$cmdline" == *iperf3* && "$cmdline" == *"-c $2"* && "$cmdline" == *"-p $3"* && "$cmdline" == *"-P $4"* ]]
	' _ "$1" "$2" "$3" "$4" &>/dev/null
}
# The client emits JSON Lines. Keep these Python snippets shared by the pure
# local predicates and the remote helpers so fixture tests exercise the same
# parsing rules as the live wait/retry path.
FAILOVER_JSON_STREAM_COMPLETION_CHECK='
import json
import sys

def reject_constant(value):
    raise ValueError("non-standard JSON constant: " + value)

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        text = stream.read()
except (OSError, UnicodeError):
    raise SystemExit(1)

def completed(value):
    return isinstance(value, dict) and value.get("event") != "error" and (
        value.get("event") == "end" or value.get("completed") is True
    )

try:
    document = json.loads(text, parse_constant=reject_constant)
except (json.JSONDecodeError, ValueError):
    document = None
else:
    if completed(document):
        raise SystemExit(0)
    raise SystemExit(1)

found = False
for line in text.splitlines():
    if not line.strip():
        continue
    try:
        event = json.loads(line, parse_constant=reject_constant)
    except (json.JSONDecodeError, ValueError):
        raise SystemExit(1)
    if isinstance(event, dict) and event.get("event") == "error":
        raise SystemExit(1)
    found = completed(event) or found
raise SystemExit(0 if found else 1)
'

FAILOVER_JSON_STREAM_CONNECT_ERROR_CHECK='
import json
import sys

def reject_constant(value):
    raise ValueError("non-standard JSON constant: " + value)

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                event = json.loads(line, parse_constant=reject_constant)
            except (json.JSONDecodeError, ValueError):
                raise SystemExit(1)
            if isinstance(event, dict) and event.get("event") == "error":
                error_data = event.get("data")
                if (
                    isinstance(error_data, str)
                    and "unable to connect" in error_data.lower()
                ):
                    raise SystemExit(0)
except (OSError, UnicodeError):
    raise SystemExit(1)
raise SystemExit(1)
'

# failover_json_stream_completed <local-log>
#   Testable, local predicate shared by the remote result waiter.
failover_json_stream_completed() {
	python3 -c "$FAILOVER_JSON_STREAM_COMPLETION_CHECK" "$1" >/dev/null 2>&1
}

# failover_json_stream_connect_error <local-log>
#   True only when a valid error event carries the captured connect-failure signal.
failover_json_stream_connect_error() {
	python3 -c "$FAILOVER_JSON_STREAM_CONNECT_ERROR_CHECK" "$1" >/dev/null 2>&1
}

# failover_main_iperf_connect_failed <remote-log>
#   Check the captured connection-failure signal on the LAN host.
failover_main_iperf_connect_failed() {
	incus exec "$CLUSTER_LAN_HOST" -- python3 -c \
		"$FAILOVER_JSON_STREAM_CONNECT_ERROR_CHECK" "$1" >/dev/null 2>&1
}

# failover_main_iperf_result_complete <remote-log>
#   Check completion once without waiting; a missing marker remains false.
failover_main_iperf_result_complete() {
	incus exec "$CLUSTER_LAN_HOST" -- python3 -c \
		"$FAILOVER_JSON_STREAM_COMPLETION_CHECK" "$1" >/dev/null 2>&1
}

# failover_wait_main_iperf_result <log> <timeout>
#   Wait up to timeout seconds for a valid JSON completion event. A missing
#   end marker, malformed/truncated line, or unreadable log never implies
#   completion; expiry is a VOID for the caller to report.
failover_wait_main_iperf_result() {
	local log="$1" wait_seconds="$2"
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		log=$1
		checker=$2
		remaining=$3
		while (( remaining > 0 )); do
			if python3 -c "$checker" "$log" >/dev/null 2>&1; then
				exit 0
			fi
			sleep 1
			remaining=$((remaining - 1))
		done
		python3 -c "$checker" "$log" >/dev/null 2>&1
	' _ "$log" "$FAILOVER_JSON_STREAM_COMPLETION_CHECK" "$wait_seconds" &>/dev/null
}

# failover_start_pool_probe <src> <target> <port> <log> <pidfile> [duration] [wall_timeout]
#   Remove any prior probe log and pidfile in a separate exec (#18567), then
#   launch the #8280 post-failback pool-mode iperf3 probe under timeout(1),
#   record the supervisor PID in pidfile, and wait briefly for execve to
#   populate /proc/<pid>/cmdline so an immediate failover_wait_pool_probe call
#   cannot race fork-before-execve (#19205). Returns non-zero if either exec
#   fails so callers treat an unstarted probe as VOID and never score a stale
#   log.
failover_start_pool_probe() {
	local src="$1" target="$2" port="$3" log="$4" pidfile="$5"
	local duration="${6:-6}" wall="${7:-12}"
	case "$duration" in ''|*[!0-9]*) duration=6 ;; esac
	case "$wall" in ''|*[!0-9]*) wall=12 ;; esac
	(( 10#$duration >= 1 )) || duration=6
	(( 10#$wall > 10#$duration )) || wall=$(( 10#$duration + 6 ))
	incus exec "$CLUSTER_LAN_HOST" -- rm -f -- "$log" "$pidfile" </dev/null || return 1
	# shellcheck disable=SC2016 # positional args expand inside the remote bash -c
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		timeout -k 2 "$6" iperf3 --connect-timeout 3000 -B "$1" -t "$5" -c "$2" -p "$3" </dev/null >"$4" 2>&1 &
		pid=$!
		printf "%s\n" "$pid" > "$7" || exit 1
		for _ in {1..25}; do
			kill -0 "$pid" 2>/dev/null || exit 0
			cmdline=" $(tr "\000" " " <"/proc/$pid/cmdline" 2>/dev/null) " || exit 0
			if [[ "$cmdline" == *iperf3* && "$cmdline" == *" -B $1 "* && "$cmdline" == *" -c $2 "* && "$cmdline" == *" -p $3 "* ]]; then
				exit 0
			fi
			sleep 0.02
		done
		exit 0
	' _ "$src" "$target" "$port" "$log" "$duration" "$wall" "$pidfile" </dev/null || return 1
}

# failover_poll_pool_sessions <query_fn> <node> [max_polls] [interval_sec] [max_wall_seconds]
#   Sample <query_fn> <node> while the post-failback pool probe is actively
#   transferring (#19205). Sleeps interval_sec before each sample so a freshly
#   launched probe can finish its TCP handshake, bounds total polling by
#   max_wall_seconds so slow RPCs cannot sample after the live transfer ends,
#   breaks immediately on the first numeric count >= 1, and returns 0 only if
#   the latest in-window sample was a valid 0 (otherwise VOID). A non-zero exit
#   from query_fn is always treated as VOID regardless of stdout.
failover_poll_pool_sessions() {
	local query_fn="$1" node="$2"
	local max_polls="${3:-8}" interval="${4:-0.5}" max_wall="${5:-5}"
	case "$max_polls" in ''|*[!0-9]*) max_polls=8 ;; esac
	(( 10#$max_polls >= 1 )) || max_polls=1
	[[ "$interval" =~ ^[0-9]+(\.[0-9]+)?$ ]] || interval=0.5
	case "$max_wall" in ''|*[!0-9]*) max_wall=5 ;; esac
	local start_sec=$SECONDS deadline=0
	if (( 10#$max_wall > 0 )); then
		deadline=$(( start_sec + 10#$max_wall ))
	fi
	local attempt count last_sample=VOID
	for (( attempt = 1; attempt <= 10#$max_polls; attempt++ )); do
		if (( attempt > 1 && deadline > 0 && SECONDS >= deadline )); then
			break
		fi
		if [[ ! "$interval" =~ ^0+(\.0+)?$ ]]; then
			sleep "$interval"
		fi
		if (( attempt > 1 && deadline > 0 && SECONDS >= deadline )); then
			break
		fi
		if ! count=$("$query_fn" "$node"); then
			count=""
		fi
		case "$count" in
		''|*[!0-9]*)
			last_sample=VOID
			;;
		*)
			if (( 10#$count >= 1 )); then
				echo $(( 10#$count ))
				return 0
			fi
			if (( deadline == 0 || SECONDS < deadline )); then
				last_sample=0
			else
				break
			fi
			;;
		esac
	done
	echo "$last_sample"
}

# failover_wait_pool_probe <pidfile> <src> <target> <port> [wait_seconds] [poll_interval]
#   Wait up to wait_seconds for the post-failback pool iperf3 supervisor
#   recorded in pidfile to exit, so callers never read the probe log before
#   iperf3 finishes writing "iperf Done." and never leave a stray probe on
#   POOL_POST_PORT (#19205).
#   Exit codes:
#     0   - tracked probe exited cleanly (or no longer matches this tuple)
#     124 - probe outlived wait_seconds and was terminated (TERM -> KILL)
#     2   - inspection/transport failure (missing/corrupt pidfile or incus exec error)
failover_wait_pool_probe() {
	local pidfile="$1" src="$2" target="$3" port="$4"
	local wait_seconds="${5:-14}" poll_interval="${6:-0.5}"
	case "$wait_seconds" in ''|*[!0-9]*) wait_seconds=14 ;; esac
	[[ "$poll_interval" =~ ^[0-9]+(\.[0-9]+)?$ ]] || poll_interval=0.5
	local attempt rc=2
	for attempt in 1 2; do
		# shellcheck disable=SC2016 # positional args expand inside the remote bash -c
		if incus exec "$CLUSTER_LAN_HOST" -- bash -c '
			pidfile=$1 src=$2 target=$3 port=$4 wait_seconds=$5 poll_interval=$6
			pid=$(cat "$pidfile" 2>/dev/null) || exit 2
			case "$pid" in ""|*[!0-9]*) exit 2 ;; esac
			matches_probe() {
				local proc_pid="$1" cmdline
				kill -0 "$proc_pid" 2>/dev/null || return 1
				cmdline=" $(tr "\000" " " <"/proc/$proc_pid/cmdline" 2>/dev/null) " || return 1
				[[ "$cmdline" == *iperf3* && "$cmdline" == *" -B $src "* && "$cmdline" == *" -c $target "* && "$cmdline" == *" -p $port "* ]]
			}
			deadline=$(( SECONDS + 10#$wait_seconds ))
			while matches_probe "$pid"; do
				if (( SECONDS >= deadline )); then
					children=$(pgrep -P "$pid" 2>/dev/null || true)
					pkill -TERM -P "$pid" 2>/dev/null || true
					kill -TERM "$pid" 2>/dev/null || true
					sleep 1
					for child in $children; do
						if matches_probe "$child"; then
							kill -KILL "$child" 2>/dev/null || true
						fi
					done
					matches_probe "$pid" && kill -KILL "$pid" 2>/dev/null || true
					for _ in {1..10}; do
						still_alive=0
						matches_probe "$pid" && still_alive=1
						for child in $children; do
							matches_probe "$child" && still_alive=1
						done
						(( still_alive == 0 )) && break
						sleep 0.02
					done
					exit 124
				fi
				sleep "$poll_interval"
			done
			exit 0
		' _ "$pidfile" "$src" "$target" "$port" "$wait_seconds" "$poll_interval" </dev/null &>/dev/null; then
			return 0
		else
			rc=$?
		fi
		case "$rc" in
		124) return 124 ;;
		2)   return 2 ;;
		esac
		(( attempt == 1 )) && sleep 0.5
	done
	return 2
}

# failover_pool_probe_verdict <probe-log-text>
#   Scores the #8280 post-failback pool-mode iperf3 probe (#18567, #20247).
#   Prints `pass` only when the client finished (`iperf Done`) AND the parsed
#   `receiver` summary transferred at least FAILOVER_POOL_PROBE_MIN_BYTES
#   (default 65536 bytes, positive bitrate) — so a completed control exchange
#   whose data stream moved zero or near-zero bytes cannot pass the #8341
#   data-path gate. Prints `busy` when the server answered "the server is
#   busy" (caller maps to VOID), and `fail` otherwise.
failover_pool_probe_verdict() {
	local log="$1"
	local min_bytes="${FAILOVER_POOL_PROBE_MIN_BYTES:-65536}"
	case "$min_bytes" in ''|*[!0-9]*) min_bytes=65536 ;; esac
	(( 10#$min_bytes >= 1 )) || min_bytes=65536
	if grep -q 'iperf Done' <<<"$log"; then
		if LC_ALL=C awk -v min_bytes="$min_bytes" '
			function byte_mult(u) {
				if (u == "Bytes" || u == "Byte") return 1
				if (u == "KBytes") return 1024
				if (u == "MBytes") return 1024 * 1024
				if (u == "GBytes") return 1024 * 1024 * 1024
				if (u == "TBytes") return 1024 * 1024 * 1024 * 1024
				return -1
			}
			function bit_mult(u) {
				if (u == "bits/sec") return 1
				if (u == "Kbits/sec") return 1000
				if (u == "Mbits/sec") return 1000 * 1000
				if (u == "Gbits/sec") return 1000 * 1000 * 1000
				if (u == "Tbits/sec") return 1000 * 1000 * 1000 * 1000
				return -1
			}
			{
				sub(/\r$/, "")
				if ($NF != "receiver") next
				sec_i = 0
				for (i = 1; i <= NF; i++) {
					if ($i == "sec") { sec_i = i; break }
				}
				if (sec_i == 0 || sec_i + 4 > NF) next
				t_val = $(sec_i + 1)
				t_unit = $(sec_i + 2)
				b_val = $(sec_i + 3)
				b_unit = $(sec_i + 4)
				if (t_val !~ /^[0-9]+(\.[0-9]+)?$/ || b_val !~ /^[0-9]+(\.[0-9]+)?$/) next
				tm = byte_mult(t_unit)
				bm = bit_mult(b_unit)
				if (tm < 0 || bm < 0) next
				bytes = (t_val + 0) * tm
				bps = (b_val + 0) * bm
				if ($0 ~ /^[[:space:]]*\[SUM\]/) {
					has_sum = 1
					sum_bytes = bytes
					sum_bps = bps
				} else {
					has_stream = 1
					stream_bytes += bytes
					stream_bps += bps
				}
			}
			END {
				if (has_sum) {
					exit !(sum_bytes >= min_bytes && sum_bps > 0)
				}
				if (has_stream) {
					exit !(stream_bytes >= min_bytes && stream_bps > 0)
				}
				exit 1
			}
		' <<<"$log"; then
			echo pass
		else
			echo fail
		fi
	elif grep -q 'the server is busy' <<<"$log"; then
		echo busy
	else
		echo fail
	fi
}

# ── #19123 Revisit Plan v4: LAN-host-only ICMP/MAC crash prober ─────────
#
# Records crash bounds [T_lo, T_hi] exclusively on the LAN host's own clock
# (zero cross-host clock mapping). ICMP echo requests go to the LAN VIP every
# 5 ms with a per-run nonce payload; replies are captured via AF_PACKET with
# their Ethernet source MAC (RETH virtual MACs 02:bf:72:CC:RR:(2*idx+node)
# distinguish fw0 from fw1). A UDP listener records the pre-sysrq marker sent
# by fw0 right before sysrq-b (Mitigation 1). Every run uses a unique output
# path created exclusively and verified empty before launch.

# failover_lan_reth_macs <cluster_conf> <lan_vip4>
#   Print "<fw0_mac> <fw1_mac>" for the RETH interface carrying <lan_vip4> in
#   <cluster_conf>, using pkg/config/reth_virtual_mac_8340.go's deterministic
#   formula 02:bf:72:CC:RR:(2*idx+node). Nonzero on parse failure.
failover_lan_reth_macs() {
	local conf="${1:-}" vip="${2:-}"
	[[ -n "$conf" && -r "$conf" && -n "$vip" ]] || return 1
	python3 -I - "$conf" "$vip" <<'PY'
import re, sys

conf_path, vip = sys.argv[1], sys.argv[2]
text = open(conf_path, encoding="utf-8", errors="replace").read()
cid_m = re.search(r"\bcluster-id\s+(\d+)\s*;", text)
if not cid_m:
    raise SystemExit(1)
cid = int(cid_m.group(1))
if not (0 <= cid <= 255):
    raise SystemExit(1)

# Locate each `reth<idx> { ... }` block inside `interfaces { ... }` by balanced braces.
pos = 0
found = None
for m in re.finditer(r"\breth(\d+)\s*\{", text):
    idx = int(m.group(1))
    start = m.end() - 1
    depth = 0
    end = start
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    block = text[start:end]
    rg_m = re.search(r"\bredundancy-group\s+(\d+)\s*;", block)
    addr_m = re.search(r"\baddress\s+" + re.escape(vip) + r"(?:/\d+)?\s*;", block)
    if rg_m and addr_m:
        rg = int(rg_m.group(1))
        if 0 <= rg <= 255 and 0 <= idx <= 127:
            fw0 = f"02:bf:72:{cid:02x}:{rg:02x}:{2 * idx:02x}"
            fw1 = f"02:bf:72:{cid:02x}:{rg:02x}:{2 * idx + 1:02x}"
            found = (fw0, fw1)
            break
if found is None:
    raise SystemExit(1)
print(found[0], found[1])
PY
}

# failover_lan_clock_sample
#   Print "<rt> <mono> <boot_id>" sampled on CLUSTER_LAN_HOST.
failover_lan_clock_sample() {
	incus exec "$CLUSTER_LAN_HOST" -- python3 -I -c '
import time
rt1 = time.clock_gettime(time.CLOCK_REALTIME)
mono = time.clock_gettime(time.CLOCK_MONOTONIC)
rt2 = time.clock_gettime(time.CLOCK_REALTIME)
boot = open("/proc/sys/kernel/random/boot_id").read().strip()
print("%.6f %.6f %s" % ((rt1 + rt2) / 2.0, mono, boot))
' 2>/dev/null
}

# failover_crash_probe_nonce
#   Print a fresh 32-hex-char per-run nonce.
failover_crash_probe_nonce() {
	python3 -I -c 'import secrets; print(secrets.token_hex(16))'
}

# failover_crash_probe_init <remote_path>
#   Create <remote_path> exclusively on CLUSTER_LAN_HOST and verify size == 0.
#   Fails nonzero if the file already exists (prevents stale capture reuse).
failover_crash_probe_init() {
	local remote_path="$1"
	[[ -n "$remote_path" ]] || return 1
	incus exec "$CLUSTER_LAN_HOST" -- python3 -I - "$remote_path" <<'PY' 2>/dev/null
import os, sys

path = sys.argv[1]
fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
try:
    st = os.fstat(fd)
    if st.st_size != 0:
        raise SystemExit(2)
finally:
    os.close(fd)
PY
}

FAILOVER_CRASH_PROBER_PY='
import ctypes
import errno
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time

(
    out_path,
    ready_path,
    nonce,
    vip,
    lan_ip,
    fw0_mac,
    fw1_mac,
    start_rt_s,
    start_mono_s,
    start_boot,
    iperf_log,
    duration_s,
) = sys.argv[1:13]

start_rt = float(start_rt_s)
start_mono = float(start_mono_s)
duration = float(duration_s)
interval_s = 0.005
nonce_bytes = nonce.encode("ascii")
payload_prefix = b"XPF19123:" + nonce_bytes
marker_expected = b"XPF19123-MARKER:" + nonce_bytes
icmp_id = int(nonce[:4], 16) & 0xFFFF

stop_flag = False


def _on_signal(_signum, _frame):
    global stop_flag
    stop_flag = True


signal.signal(signal.SIGTERM, _on_signal)
signal.signal(signal.SIGINT, _on_signal)


def sample_clock():
    rt1 = time.clock_gettime(time.CLOCK_REALTIME)
    mono = time.clock_gettime(time.CLOCK_MONOTONIC)
    rt2 = time.clock_gettime(time.CLOCK_REALTIME)
    try:
        boot = open("/proc/sys/kernel/random/boot_id", encoding="ascii").read().strip()
    except OSError:
        boot = ""
    return (rt1 + rt2) / 2.0, mono, boot


def icmp_checksum(data):
    if len(data) & 1:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def find_iface(addr):
    out = subprocess.run(
        ["ip", "-o", "-4", "addr", "show"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    ).stdout
    for line in out.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[2] == "inet" and fields[3].split("/")[0] == addr:
            return fields[1].split("@")[0]
    return None


def main():
    global stop_flag
    # Verify the unique capture path exists and is strictly empty before writing.
    st = os.stat(out_path)
    if st.st_size != 0:
        raise SystemExit(2)

    ifname = find_iface(lan_ip)
    if not ifname:
        raise SystemExit(3)

    vip_bytes = socket.inet_aton(vip)
    lan_bytes = socket.inet_aton(lan_ip)

    icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    icmp_sock.setblocking(False)

    pkt_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    # Open with proto=0, attach classic BPF filter (IPv4 ICMP, untagged or
    # 802.1Q), then bind((ifname, 0x0003)) (host byte order ETH_P_ALL: CPython
    # AF_PACKET bind() calls htons() internally, so passing htons() would
    # double-swap to 0x0300 and capture 0 frames). Zero pre-filter capture
    # window, and 30 Gbps iperf3 TCP traffic is dropped in kernel space.
    bpf_insns = [
        (0x28, 0, 0, 12),        # 0: ldh [12] (ethertype)
        (0x15, 0, 2, 0x0800),    # 1: jeq #0x0800 -> 2 else 4
        (0x30, 0, 0, 23),        # 2: ldb [23] (IPv4 proto)
        (0x15, 5, 6, 1),         # 3: jeq #1 (ICMP) -> 9 else 10
        (0x15, 0, 5, 0x8100),    # 4: jeq #0x8100 (802.1Q) -> 5 else 10
        (0x28, 0, 0, 16),        # 5: ldh [16] (inner ethertype)
        (0x15, 0, 3, 0x0800),    # 6: jeq #0x0800 -> 7 else 10
        (0x30, 0, 0, 27),        # 7: ldb [27] (VLAN IPv4 proto)
        (0x15, 0, 1, 1),         # 8: jeq #1 (ICMP) -> 9 else 10
        (0x06, 0, 0, 65535),     # 9: ret #65535 (accept)
        (0x06, 0, 0, 0),         # 10: ret #0 (reject)
    ]
    bpf_raw = b"".join(struct.pack("HBBI", code, jt, jf, k) for code, jt, jf, k in bpf_insns)
    bpf_buf = ctypes.create_string_buffer(bpf_raw)
    fprog = struct.pack("HP", len(bpf_insns), ctypes.addressof(bpf_buf))
    pkt_sock.setsockopt(socket.SOL_SOCKET, 26, fprog)  # SO_ATTACH_FILTER
    try:
        pkt_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
    except OSError:
        pass
    pkt_sock.bind((ifname, 0x0003))
    pkt_sock.setblocking(False)

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind((lan_ip, 0))
    udp_sock.setblocking(False)
    udp_port = udp_sock.getsockname()[1]

    iperf_fh = None
    iperf_buf = ""
    if iperf_log and os.path.exists(iperf_log):
        try:
            iperf_fh = open(iperf_log, "r", encoding="utf-8", errors="replace")
            iperf_fh.seek(0, os.SEEK_END)
        except OSError:
            iperf_fh = None

    with open(out_path, "r+b") as raw_out:
        if os.fstat(raw_out.fileno()).st_size != 0:
            raise SystemExit(2)

        def emit(obj):
            raw_out.write((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))

        emit(
            {
                "type": "header",
                "version": 1,
                "nonce": nonce,
                "vip": vip,
                "fw0_mac": fw0_mac,
                "fw1_mac": fw1_mac,
                "interval_ms": 5,
                "initialized_empty": True,
                "capture_path": out_path,
            }
        )
        emit(
            {
                "type": "clock",
                "stage": "start",
                "rt": round(start_rt, 6),
                "mono": round(start_mono, 6),
                "boot_id": start_boot,
            }
        )
        p_rt, p_mono, p_boot = sample_clock()
        emit(
            {
                "type": "clock",
                "stage": "probe_start",
                "rt": round(p_rt, 6),
                "mono": round(p_mono, 6),
                "boot_id": p_boot,
            }
        )
        raw_out.flush()

        tmp_ready = ready_path + ".tmp"
        with open(tmp_ready, "w", encoding="ascii") as rf:
            rf.write(f"udp_port={udp_port}\n")
        os.replace(tmp_ready, ready_path)

        deadline = time.clock_gettime(time.CLOCK_MONOTONIC) + duration
        next_send = time.clock_gettime(time.CLOCK_MONOTONIC)
        seq = 0
        socket_errors = 0

        def drain_sockets():
            nonlocal socket_errors
            while True:
                try:
                    frame = pkt_sock.recv(4096)
                except BlockingIOError:
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        socket_errors += 1
                    break
                if len(frame) < 14:
                    continue
                recv_rt = time.clock_gettime(time.CLOCK_REALTIME)
                recv_mono = time.clock_gettime(time.CLOCK_MONOTONIC)
                eth_type = (frame[12] << 8) | frame[13]
                ip_off = 14
                if eth_type == 0x8100 and len(frame) >= 18:
                    eth_type = (frame[16] << 8) | frame[17]
                    ip_off = 18
                if eth_type != 0x0800 or len(frame) < ip_off + 28:
                    continue
                if frame[ip_off + 9] != 1:
                    continue
                if frame[ip_off + 12 : ip_off + 16] != vip_bytes:
                    continue
                if frame[ip_off + 16 : ip_off + 20] != lan_bytes:
                    continue
                ihl = (frame[ip_off] & 0x0F) * 4
                icmp_off = ip_off + ihl
                if ihl < 20 or len(frame) < icmp_off + 8 + len(payload_prefix) + 8:
                    continue
                itype, icode, _csum, rid, rseq = struct.unpack(
                    "!BBHHH", frame[icmp_off : icmp_off + 8]
                )
                if itype != 0 or icode != 0 or rid != icmp_id:
                    continue
                pay = frame[icmp_off + 8 :]
                if not pay.startswith(payload_prefix):
                    continue
                seq64 = struct.unpack("!Q", pay[len(payload_prefix) : len(payload_prefix) + 8])[0]
                if (seq64 & 0xFFFF) != rseq:
                    continue
                src_mac = frame[6:12].hex(":")
                emit(
                    {
                        "type": "reply",
                        "seq": seq64,
                        "rt": round(recv_rt, 6),
                        "mono": round(recv_mono, 6),
                        "src_mac": src_mac,
                        "nonce": nonce,
                    }
                )
            while True:
                try:
                    data, _addr = udp_sock.recvfrom(2048)
                except BlockingIOError:
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        socket_errors += 1
                    break
                if data == marker_expected:
                    m_rt = time.clock_gettime(time.CLOCK_REALTIME)
                    m_mono = time.clock_gettime(time.CLOCK_MONOTONIC)
                    emit(
                        {
                            "type": "marker",
                            "rt": round(m_rt, 6),
                            "mono": round(m_mono, 6),
                            "nonce": nonce,
                        }
                    )

        def poll_iperf_arrivals():
            nonlocal iperf_buf
            if iperf_fh is None:
                return
            chunk = iperf_fh.read()
            if not chunk:
                return
            arr_rt1 = time.clock_gettime(time.CLOCK_REALTIME)
            arr_mono = time.clock_gettime(time.CLOCK_MONOTONIC)
            arr_rt2 = time.clock_gettime(time.CLOCK_REALTIME)
            arr_rt = (arr_rt1 + arr_rt2) / 2.0
            iperf_buf += chunk
            while "\n" in iperf_buf:
                line, iperf_buf = iperf_buf.split("\n", 1)
                if not line.strip():
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(ev, dict) or ev.get("event") != "interval":
                    continue
                data = ev.get("data")
                summ = data.get("sum") if isinstance(data, dict) else None
                end_v = summ.get("end") if isinstance(summ, dict) else None
                if isinstance(end_v, (int, float)) and not isinstance(end_v, bool) and end_v > 0:
                    emit(
                        {
                            "type": "interval_arrival",
                            "rt": round(arr_rt, 6),
                            "mono": round(arr_mono, 6),
                            "end": float(end_v),
                            "nonce": nonce,
                        }
                    )

        while not stop_flag:
            now_mono = time.clock_gettime(time.CLOCK_MONOTONIC)
            if now_mono >= deadline:
                break
            if now_mono >= next_send:
                seq += 1
                body = payload_prefix + struct.pack("!Q", seq)
                hdr0 = struct.pack("!BBHHH", 8, 0, 0, icmp_id, seq & 0xFFFF)
                csum = icmp_checksum(hdr0 + body)
                pkt = struct.pack("!BBHHH", 8, 0, csum, icmp_id, seq & 0xFFFF) + body
                s_rt = time.clock_gettime(time.CLOCK_REALTIME)
                s_mono = time.clock_gettime(time.CLOCK_MONOTONIC)
                try:
                    icmp_sock.sendto(pkt, (vip, 0))
                    s_rt_after = time.clock_gettime(time.CLOCK_REALTIME)
                    s_mono_after = time.clock_gettime(time.CLOCK_MONOTONIC)
                    emit(
                        {
                            "type": "send",
                            "seq": seq,
                            "rt": round(s_rt, 6),
                            "mono": round(s_mono, 6),
                            "rt_after": round(s_rt_after, 6),
                            "mono_after": round(s_mono_after, 6),
                            "nonce": nonce,
                        }
                    )
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        socket_errors += 1
                next_send = max(next_send + interval_s, now_mono + interval_s * 0.5)
                poll_iperf_arrivals()
                if seq % 20 == 0:
                    raw_out.flush()
            wait_s = max(0.0, min(next_send - time.clock_gettime(time.CLOCK_MONOTONIC), 0.005))
            try:
                rlist, _, _ = select.select([pkt_sock, udp_sock], [], [], wait_s)
            except InterruptedError:
                rlist = []
            if rlist:
                drain_sockets()

        drain_sockets()
        poll_iperf_arrivals()
        c_rt, c_mono, c_boot = sample_clock()
        emit(
            {
                "type": "clock",
                "stage": "crash",
                "rt": round(c_rt, 6),
                "mono": round(c_mono, 6),
                "boot_id": c_boot,
                "socket_errors": socket_errors,
            }
        )
        raw_out.flush()

    if iperf_fh is not None:
        iperf_fh.close()
    icmp_sock.close()
    pkt_sock.close()
    udp_sock.close()


if __name__ == "__main__":
    main()
'

# failover_crash_probe_start <remote_path> <pidfile> <readyfile> <nonce> <vip> \
#   <lan_ip> <fw0_mac> <fw1_mac> <start_rt> <start_mono> <start_boot> <iperf_log> [duration_s]
#   Launch the LAN-host ICMP/MAC prober on CLUSTER_LAN_HOST against an already
#   initialized empty <remote_path>. Prints the bound UDP marker port on stdout.
failover_crash_probe_start() {
	local remote_path="$1" pidfile="$2" readyfile="$3" nonce="$4" vip="$5"
	local lan_ip="$6" fw0_mac="$7" fw1_mac="$8"
	local start_rt="$9" start_mono="${10}" start_boot="${11}" iperf_log="${12}"
	local duration="${13:-30}"
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		script_code=$1; shift
		out_path=$1; pidfile=$2; readyfile=$3; nonce=$4
		vip=$5; lan_ip=$6; fw0_mac=$7; fw1_mac=$8
		start_rt=$9; start_mono=${10}; start_boot=${11}; iperf_log=${12}; duration=${13}
		[[ -f "$out_path" && ! -s "$out_path" ]] || exit 2
		rm -f "$readyfile" "$pidfile"
		python3 -I -c "$script_code" \
			"$out_path" "$readyfile" "$nonce" "$vip" "$lan_ip" \
			"$fw0_mac" "$fw1_mac" "$start_rt" "$start_mono" "$start_boot" \
			"$iperf_log" "$duration" </dev/null >/dev/null 2>&1 &
		pid=$!
		printf "%s\n" "$pid" >"$pidfile"
		for _ in $(seq 1 30); do
			if [[ -s "$readyfile" ]]; then
				sed -n "s/^udp_port=//p" "$readyfile"
				exit 0
			fi
			kill -0 "$pid" 2>/dev/null || exit 3
			sleep 0.1
		done
		kill -TERM "$pid" 2>/dev/null || true
		exit 4
	' _ "$FAILOVER_CRASH_PROBER_PY" \
		"$remote_path" "$pidfile" "$readyfile" "$nonce" \
		"$vip" "$lan_ip" "$fw0_mac" "$fw1_mac" \
		"$start_rt" "$start_mono" "$start_boot" "$iperf_log" "$duration" 2>/dev/null
}

# failover_crash_probe_cleanup <pidfile> <remote_path> <readyfile> <nonce>
#   Stop the prober (matching <nonce> in cmdline) and remove remote temp files.
failover_crash_probe_cleanup() {
	local pidfile="${1:-}" remote_path="${2:-}" readyfile="${3:-}" nonce="${4:-}"
	[[ -n "$pidfile" || -n "$remote_path" || -n "$readyfile" ]] || return 0
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		pidfile=$1; remote_path=$2; readyfile=$3; nonce=$4
		if [[ -n "$pidfile" && -r "$pidfile" ]]; then
			pid=$(cat "$pidfile" 2>/dev/null || true)
			if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
				cmdline=$(tr "\000" " " <"/proc/$pid/cmdline" 2>/dev/null || true)
				if [[ -n "$nonce" && "$cmdline" == *"$nonce"* ]]; then
					kill -TERM "$pid" 2>/dev/null || true
					for _ in $(seq 1 30); do
						kill -0 "$pid" 2>/dev/null || break
						sleep 0.1
					done
					kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
				fi
			fi
		fi
		rm -f -- ${pidfile:+"$pidfile"} ${remote_path:+"$remote_path"} ${readyfile:+"$readyfile" "${readyfile}.tmp"} 2>/dev/null || true
	' _ "$pidfile" "$remote_path" "$readyfile" "$nonce" &>/dev/null || true
}

# failover_crash_probe_stop <pidfile> <remote_path> <readyfile> <nonce> <local_path>
#   Gracefully stop the prober on CLUSTER_LAN_HOST, fetch <remote_path> to
#   <local_path>, and remove remote temp files.
failover_crash_probe_stop() {
	local pidfile="$1" remote_path="$2" readyfile="$3" nonce="$4" local_path="$5"
	incus exec "$CLUSTER_LAN_HOST" -- bash -c '
		pidfile=$1; nonce=$2
		if [[ -r "$pidfile" ]]; then
			pid=$(cat "$pidfile" 2>/dev/null || true)
			if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
				cmdline=$(tr "\000" " " <"/proc/$pid/cmdline" 2>/dev/null || true)
				if [[ -n "$nonce" && "$cmdline" == *"$nonce"* ]]; then
					kill -TERM "$pid" 2>/dev/null || true
					for _ in $(seq 1 30); do
						kill -0 "$pid" 2>/dev/null || break
						sleep 0.1
					done
					kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
				fi
			fi
		fi
	' _ "$pidfile" "$nonce" &>/dev/null || true
	if ! incus exec "$CLUSTER_LAN_HOST" -- cat "$remote_path" >"$local_path" 2>/dev/null; then
		rm -f "$local_path"
	fi
	failover_crash_probe_cleanup "$pidfile" "$remote_path" "$readyfile" "$nonce"
}
