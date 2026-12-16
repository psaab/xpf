#!/bin/sh
# #19574 (E17-R7-F1 + E17-R7-F2): live-kernel AF_XDP veth netns gate.
#
# Proves against a real Linux kernel + veth pair across two isolated netns:
#   1. All three tools (Rust xsk-rebind-test, C libbpf-xsk-test, C
#      libbpf-xsk-shared-test) refuse local-owned --probe-target without
#      --peer-netns (naming RTN_LOCAL/local-owned) and refuse --peer-netns
#      pointing at the DUT's own netns (naming current network namespace /
#      distinct netns), before running any test phase (no RESULT: line).
#   2. Local-targeted UDP probes sent from inside the DUT netns (even with
#      SO_BINDTODEVICE) loop back via RTN_LOCAL and yield phase1_rx=0 (FAIL).
#   3. Peer-injected foreign traffic without "xsk-test-probe" yields rx=0
#      (probe frames), no non-zero probe rx in any phase, and foreign_rx>0
#      (FAIL) across Rust and both C tools.
#   4. Peer-injected "xsk-test-probe" frames yield RESULT: PASS with rx>0
#      across link DOWN/UP rebind (phase1_rx>0 and phase2_rx>0) in Rust
#      xsk-rebind-test (fails immediately if umem.bind(&user) is reverted)
#      AND in both C tools (libbpf-xsk-test, libbpf-xsk-shared-test).
#
# Root only (BPF_PROG_LOAD + AF_XDP + ip netns). Exits 77 (SKIP) when non-root
# or when required build/netns tools or offline deps are absent.
set -u

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$HERE" || { echo "FATAL: cannot cd to $HERE" >&2; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
	echo "SKIP: root required for live AF_XDP veth netns test"
	exit 77
fi

CC=${CC:-cc}
CC_BIN=${CC%% *}
CARGO=${CARGO:-cargo}

for tool in "$CC_BIN" make xxd ip python3 "$CARGO"; do
	command -v "$tool" >/dev/null 2>&1 || {
		echo "SKIP: $tool not installed"
		exit 77
	}
done

# Probe static libbpf/libxdp archives (same contract as selftest-compile.sh).
# shellcheck disable=SC2086
if ! printf '#include <bpf/bpf.h>\n#include <xdp/xsk.h>\nint main(void){return 0;}\n' \
	| $CC -x c - -o /dev/null \
		-Wl,-Bstatic -lxdp -lbpf -lelf -lz -lzstd -Wl,-Bdynamic -lpthread \
		>/dev/null 2>&1; then
	echo "SKIP: libbpf-dev / libxdp-dev headers or static archives not available"
	exit 77
fi

# Build Rust tool offline; SKIP if offline crate cache is unavailable.
if ! cargo_out=$("$CARGO" build --offline 2>&1); then
	case "$cargo_out" in
	*"no matching package"*|*"failed to download"*|*"offline"*)
		echo "SKIP: cargo cannot build offline (deps unavailable)"
		exit 77
		;;
	esac
	echo "FAIL: cargo build failed" >&2
	printf '%s\n' "$cargo_out" >&2
	exit 1
fi

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
	RUST_BIN="$CARGO_TARGET_DIR/debug/xsk-rebind-test"
else
	RUST_BIN="$HERE/target/debug/xsk-rebind-test"
fi
if [ ! -x "$RUST_BIN" ]; then
	echo "FAIL: built Rust binary not found at $RUST_BIN" >&2
	exit 1
fi

DUT_NS="xsk19574_dut_$$"
PEER_NS="xsk19574_peer_$$"
BG_PID=""
BUILT_C=0
NS_CREATED=0

stop_bg() {
	if [ -n "$BG_PID" ]; then
		kill "$BG_PID" 2>/dev/null || true
		wait "$BG_PID" 2>/dev/null || true
		BG_PID=""
	fi
}

cleanup() {
	trap - EXIT INT TERM
	stop_bg
	if [ "$NS_CREATED" -ne 0 ]; then
		ip netns del "$DUT_NS" 2>/dev/null || true
		ip netns del "$PEER_NS" 2>/dev/null || true
		NS_CREATED=0
	fi
	if [ "$BUILT_C" -ne 0 ]; then
		make -s clean >/dev/null 2>&1 || true
		BUILT_C=0
	fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

BUILT_C=1
if ! make_out=$(make -s check CC="$CC" 2>&1); then
	echo "FAIL: C reproducer build failed" >&2
	printf '%s\n' "$make_out" >&2
	exit 1
fi

NS_CREATED=1
if ! ip netns add "$DUT_NS" 2>/dev/null || ! ip netns add "$PEER_NS" 2>/dev/null; then
	echo "SKIP: ip netns add unavailable in this environment"
	exit 77
fi

run_ip_setup() {
	if ! "$@"; then
		echo "FAIL: netns setup command failed: $*" >&2
		exit 1
	fi
}

# Create veth pair with 1 RX/TX queue so queue 0 receives all frames cleanly.
run_ip_setup ip -n "$DUT_NS" link add veth-dut numrxqueues 1 numtxqueues 1 type veth \
	peer name veth-peer numrxqueues 1 numtxqueues 1 netns "$PEER_NS"
run_ip_setup ip -n "$DUT_NS" addr add 10.200.195.1/24 dev veth-dut
run_ip_setup ip -n "$PEER_NS" addr add 10.200.195.2/24 dev veth-peer
run_ip_setup ip -n "$DUT_NS" link set lo up
run_ip_setup ip -n "$PEER_NS" link set lo up
run_ip_setup ip -n "$DUT_NS" link set veth-dut up
run_ip_setup ip -n "$PEER_NS" link set veth-peer up

# Install permanent neighbor entry in peer so ARP resolution does not race with
# xdp_pass_redirect intercepting all queue-0 frames.
DUT_MAC=$(ip -n "$DUT_NS" -o link show veth-dut | awk '{for(i=1;i<=NF;i++) if($i=="link/ether") print $(i+1)}')
if [ -z "$DUT_MAC" ]; then
	echo "FAIL: could not read MAC of veth-dut" >&2
	exit 1
fi
run_ip_setup ip -n "$PEER_NS" neigh replace 10.200.195.1 lladdr "$DUT_MAC" dev veth-peer nud permanent

fail=0
pass=0

note_pass() {
	echo "  PASS: $1"
	pass=$((pass + 1))
}

note_fail() {
	echo "  FAIL: $1" >&2
	fail=$((fail + 1))
}

# --- Cell 1: CLI local-target & same-netns rejection across Rust + C ---
for tool_cmd in \
	"$RUST_BIN veth-dut 0 --copy" \
	"$HERE/libbpf-xsk-test veth-dut 0 copy" \
	"$HERE/libbpf-xsk-shared-test veth-dut 0 copy"
do
	tool_name=${tool_cmd%% *}
	# shellcheck disable=SC2086
	out=$(ip netns exec "$DUT_NS" $tool_cmd --probe-target 10.200.195.1 2>&1)
	rc=$?
	if [ "$rc" -ne 0 ] \
		&& printf '%s\n' "$out" | grep -qE 'RTN_LOCAL|local-owned' \
		&& ! printf '%s\n' "$out" | grep -q 'RESULT:'; then
		note_pass "local --probe-target rejected cleanly by: $tool_name"
	else
		note_fail "local --probe-target not refused with RTN_LOCAL/local-owned by: $tool_name (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/      /' >&2
	fi

	# shellcheck disable=SC2086
	out=$(ip netns exec "$DUT_NS" $tool_cmd --peer-netns "$DUT_NS" --probe-target 10.200.195.2 2>&1)
	rc=$?
	if [ "$rc" -ne 0 ] \
		&& printf '%s\n' "$out" | grep -qE 'current network namespace|distinct netns' \
		&& ! printf '%s\n' "$out" | grep -q 'RESULT:'; then
		note_pass "same-netns --peer-netns rejected cleanly by: $tool_name"
	else
		note_fail "same-netns --peer-netns not refused with netns diagnostic by: $tool_name (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/      /' >&2
	fi
done

# --- Cell 2: local-targeted UDP send (RTN_LOCAL loopback) yields rx=0 ---
ip netns exec "$DUT_NS" python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"veth-dut\0")
while True:
    try:
        s.sendto(b"xsk-test-probe", ("10.200.195.1", 9999))
    except OSError:
        pass
    time.sleep(0.02)
' &
BG_PID=$!
out=$(ip netns exec "$DUT_NS" "$RUST_BIN" veth-dut 0 --copy --duration-secs 1 2>&1)
rc=$?
stop_bg
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'phase1_rx=0'; then
	note_pass "local-targeted UDP probe yields phase1_rx=0 (RTN_LOCAL loopback)"
else
	note_fail "local-targeted UDP probe unexpectedly received packets (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/      /' >&2
fi

# --- Cell 3: peer-injected foreign traffic yields rx=0, foreign_rx>0 ---
ip netns exec "$PEER_NS" python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    try:
        s.sendto(b"ambient-background-chatter", ("10.200.195.1", 9999))
    except OSError:
        pass
    time.sleep(0.02)
' &
BG_PID=$!

for label_cmd in \
	"rust|$RUST_BIN veth-dut 0 --copy --duration-secs 1" \
	"libbpf-xsk-test|$HERE/libbpf-xsk-test veth-dut 0 copy --duration-secs 1" \
	"libbpf-xsk-shared-test|$HERE/libbpf-xsk-shared-test veth-dut 0 copy --duration-secs 1"
do
	label=${label_cmd%%|*}
	cmd=${label_cmd#*|}
	# shellcheck disable=SC2086
	out=$(ip netns exec "$DUT_NS" $cmd 2>&1)
	rc=$?
	if [ "$rc" -ne 0 ] \
		&& printf '%s\n' "$out" | grep -q 'rx=0 (probe frames)' \
		&& ! printf '%s\n' "$out" | grep -qE 'rx=[1-9][0-9]* \(probe frames\)' \
		&& printf '%s\n' "$out" | grep -qE 'foreign_rx=[1-9][0-9]*'; then
		note_pass "$label rejects foreign peer traffic (rx=0, foreign_rx>0)"
	else
		note_fail "$label failed foreign-traffic rejection (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/      /' >&2
	fi
done
stop_bg

# --- Cell 4: peer-injected probes yield PASS (phase1_rx>0, phase2_rx>0) in Rust ---
out=$(ip netns exec "$DUT_NS" "$RUST_BIN" veth-dut 0 --copy \
	--peer-netns "$PEER_NS" --probe-target 10.200.195.1 --duration-secs 1 2>&1)
rc=$?
if [ "$rc" -eq 0 ] \
	&& printf '%s\n' "$out" | grep -qE 'RESULT: PASS[[:space:]]+phase1_rx=[1-9][0-9]*[[:space:]]+phase2_rx=[1-9][0-9]*'; then
	note_pass "Rust xsk-rebind-test PASS with peer-injected probes (phase1_rx>0, phase2_rx>0)"
else
	note_fail "Rust xsk-rebind-test did not PASS with peer-injected probes (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/      /' >&2
fi

# --- Cell 5: peer-injected probes yield PASS (rx>0) in both C tools ---
out=$(ip netns exec "$DUT_NS" "$HERE/libbpf-xsk-test" veth-dut 0 copy \
	--peer-netns "$PEER_NS" --probe-target 10.200.195.1 --duration-secs 1 2>&1)
rc=$?
if [ "$rc" -eq 0 ] \
	&& printf '%s\n' "$out" | grep -qE 'RESULT: PASS[[:space:]]+phase1_rx=[1-9][0-9]*[[:space:]]+phase2_rx=[1-9][0-9]*'; then
	note_pass "C libbpf-xsk-test PASS with peer-injected probes (phase1_rx>0, phase2_rx>0)"
else
	note_fail "C libbpf-xsk-test did not PASS with peer-injected probes (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/      /' >&2
fi

out=$(ip netns exec "$DUT_NS" "$HERE/libbpf-xsk-shared-test" veth-dut 0 copy \
	--peer-netns "$PEER_NS" --probe-target 10.200.195.1 --duration-secs 1 2>&1)
rc=$?
if [ "$rc" -eq 0 ] \
	&& printf '%s\n' "$out" | grep -qE 'RESULT: PASS[[:space:]]+create_shared rx=[1-9][0-9]*'; then
	note_pass "C libbpf-xsk-shared-test PASS with peer-injected probes (rx>0)"
else
	note_fail "C libbpf-xsk-shared-test did not PASS with peer-injected probes (rc=$rc)"
	printf '%s\n' "$out" | sed 's/^/      /' >&2
fi

# --- Cell 6 (#20446): two-interface shared-UMEM with EQUAL queue IDs (0 and 0) ---
run_ip_setup ip -n "$DUT_NS" link add veth-dut2 numrxqueues 1 numtxqueues 1 type veth \
	peer name veth-peer2 numrxqueues 1 numtxqueues 1 netns "$PEER_NS"
run_ip_setup ip -n "$DUT_NS" addr add 10.200.196.1/24 dev veth-dut2
run_ip_setup ip -n "$PEER_NS" addr add 10.200.196.2/24 dev veth-peer2
run_ip_setup ip -n "$DUT_NS" link set veth-dut2 up
run_ip_setup ip -n "$PEER_NS" link set veth-peer2 up
DUT2_MAC=$(ip -n "$DUT_NS" -o link show veth-dut2 | awk '{for(i=1;i<=NF;i++) if($i=="link/ether") print $(i+1)}')
if [ -z "$DUT2_MAC" ]; then
	note_fail "could not read MAC of veth-dut2"
else
	run_ip_setup ip -n "$PEER_NS" neigh replace 10.200.196.1 lladdr "$DUT2_MAC" dev veth-peer2 nud permanent
	ip netns exec "$PEER_NS" python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    for dst in ("10.200.195.1", "10.200.196.1"):
        try:
            s.sendto(b"xsk-test-probe", (dst, 9999))
        except OSError:
            pass
    time.sleep(0.02)
' &
	BG_PID=$!
	out=$(ip netns exec "$DUT_NS" "$HERE/libbpf-xsk-shared-test" veth-dut 0 veth-dut2 0 copy --duration-secs 1 2>&1)
	rc=$?
	stop_bg
	if [ "$rc" -eq 0 ] \
		&& printf '%s\n' "$out" | grep -qE 'RESULT: PASS[[:space:]]+owner_rx=[1-9][0-9]*[[:space:]]+secondary_rx=[1-9][0-9]*'; then
		note_pass "C libbpf-xsk-shared-test PASS cross-interface equal queues (0, 0): owner_rx>0 and secondary_rx>0 (#20446)"
	else
		note_fail "C libbpf-xsk-shared-test cross-interface equal queues (0, 0) failed (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/      /' >&2
	fi

	# Same interface + same queue must be refused up front as XSKMAP key collision.
	out=$(ip netns exec "$DUT_NS" "$HERE/libbpf-xsk-shared-test" veth-dut 0 veth-dut 0 copy --duration-secs 1 2>&1)
	rc=$?
	if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'XSKMAP key collision'; then
		note_pass "C libbpf-xsk-shared-test refuses same-interface same-queue XSKMAP key collision (#20446)"
	else
		note_fail "C libbpf-xsk-shared-test did not refuse same-interface same-queue (rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/      /' >&2
	fi
fi

echo "xsk-repro veth netns gate: $pass passed, $fail failed"
[ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]
