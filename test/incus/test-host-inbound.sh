#!/usr/bin/env bash
# xpf on-wire host-inbound smoke — #6936 (residual of #4422).
#
# Covers the two legs the pkg/config host-inbound suite structurally cannot:
# host-inbound resolved on a TAGGED VLAN sub-unit, and admission UNCHANGED
# across an HA failover. Commits nothing. Full rationale — including why a
# DENY cell is scored against a same-address positive control and why the
# failover leg diffs the matrix rather than re-scoring it — is in the block
# below the lock preamble and in docs/host-inbound-service-matrix.md.
#
# Usage:
#   ./test/incus/test-host-inbound.sh                  # matrix only (fast)
#   ./test/incus/test-host-inbound.sh --with-failover  # + HA-failover leg
#
# Env:
#   HI_PROBE_TIMEOUT=3          seconds a TCP cell waits before scoring TIMEOUT
#   HI_SETTLE=8                 seconds to let VRRP settle after a manual failover
#   CLUSTER_WAN_VLAN50_HOST=... WAN-side prober (default $DMZ_TARGET_REF)
#   CLUSTER_WAN_VLAN80_HOST=... WAN-side prober (default $MOUSE_TARGET_REF)

set -euo pipefail

case "${1:-}" in
-h | --help)
	sed -n '2,17p' "$0"
	exit 0
	;;
esac

# #1875/#4020: with --with-failover this smoke MOVES REDUNDANCY GROUPS on the
# SHARED loss cluster. Re-exec under the incus-admin group if needed, then
# serialize as a #1875 lock cell so a concurrent deploy/smoke cannot collide
# with our failover (it queues behind the canonical cluster lock). Taken
# unconditionally rather than only for the failover leg: the matrix run pushes
# a file into the LAN prober and reads cluster state, and a lock cell that is
# sometimes taken is a lock cell nobody can reason about.
_CELL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "test-host-inbound $*" "$0" "$@"

# WHAT THIS COVERS THAT THE UNIT TESTS CANNOT
#
# pkg/config carries a large host-inbound suite (host_inbound_per_iface_3362,
# host_inbound_view_3654, host_inbound_tokens, ...). Every one of them shows
# what the COMPILER produced. None can show what the BOX ADMITTED. #6936 names
# the two on-wire legs that were never covered:
#
#   VLAN            — tagged sub-unit addresses (reth0.50 / reth0.80) are
#                     tested from their corresponding WAN-side endpoints
#                     ($DMZ_TARGET_NAME / $MOUSE_TARGET_NAME), so packets
#                     actually enter on the WAN zone. LAN addresses are
#                     tested from CLUSTER_LAN_HOST and must admit ssh; WAN
#                     addresses must deny it. Telnet is denied everywhere,
#                     and ping is the same-address positive control.
#   HA failover     — admission is UNCHANGED after the redundancy groups move
#                     to the peer node. The failure mode is silent: an
#                     admission that quietly stops working after a failover
#                     looks, to a prober, exactly like a service that is
#                     correctly denied.
#
# HOW THE SILENT FAILURE MODE IS KEPT VISIBLE
#
# A probe cannot observe a deny. It observes SILENCE, and "the firewall dropped
# it" and "my prober never reached the firewall" are the same reading. So:
#
#   * every DENY cell is scored against a POSITIVE CONTROL at the SAME
#     ADDRESS, SAME FAMILY, SAME RUN, SAME PROBER — an ICMP echo to that exact
#     address. A DENY cell whose control did not answer is scored FAIL
#     (blind), never PASS. host-inbound-lib.sh makes that verdict total and
#     host-inbound-selftest.sh drives the middle row — and, since #12912, the
#     per-port listener gate above.
#   * the prober distinguishes an RST from a timeout. xpfd binds its own
#     listeners on 127.0.0.1 only, so an admitted probe of a non-listening
#     port comes back as an RST — a packet-carrying POSITIVE signal that
#     host-inbound let it through. Without that, "admitted, nothing listening"
#     and "dropped" would be the same timeout.
#   * the failover leg asserts the matrix is IDENTICAL across the failover,
#     not merely that it still passes. A run where every admission silently
#     died would still satisfy every DENY cell; only the diff sees it.
#
# It commits NOTHING. It reads the already-committed cluster config, derives
# its probe targets from it, and refuses to run if the zone posture it depends
# on has changed — so it can neither dirty the shared cluster nor silently
# assert a stale matrix.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"
# shellcheck source=test/incus/host-inbound-lib.sh
source "${SCRIPT_DIR}/host-inbound-lib.sh"
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${SCRIPT_DIR}/ha-assurance-lib.sh"
CLUSTER_WAN_VLAN50_HOST="$(_xpf_cluster_ref "${CLUSTER_WAN_VLAN50_HOST:-${DMZ_TARGET_NAME}}")"
CLUSTER_WAN_VLAN80_HOST="$(_xpf_cluster_ref "${CLUSTER_WAN_VLAN80_HOST:-${MOUSE_TARGET_NAME}}")"

WITH_FAILOVER=0
for arg in "$@"; do
	case "$arg" in
	--with-failover) WITH_FAILOVER=1 ;;
	-h | --help) ;; # handled before the lock preamble
	*)
		echo "unknown argument: $arg" >&2
		exit 2
		;;
	esac
done

HI_PROBE_TIMEOUT="${HI_PROBE_TIMEOUT:-3}"
HI_SETTLE="${HI_SETTLE:-8}"
PROBE_SRC="${SCRIPT_DIR}/host_inbound_probe.py"
REMOTE_PROBE="/tmp/xpf-host_inbound_probe.py"
CLI=/usr/local/sbin/cli

PASS=0
FAIL=0
# #11079: Phase-0 posture checks (config-text reads) score apart from the
# on-wire matrix: cells_passed/cells_failed count OBSERVED packets only,
# posture_passed/posture_failed count config assertions.
POSTURE_PASS=0
POSTURE_FAIL=0
ERRORS=()

info() { echo "==> $*"; }
pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
fail() {
	echo "  FAIL  $*"
	FAIL=$((FAIL + 1))
	ERRORS+=("$*")
}
ppass() { echo "  PASS  $*"; POSTURE_PASS=$((POSTURE_PASS + 1)); }
pfail() {
	echo "  FAIL  $*"
	POSTURE_FAIL=$((POSTURE_FAIL + 1))
	ERRORS+=("$*")
}
die() {
	local gate="test-host-inbound"
	[[ "${WITH_FAILOVER:-0}" -eq 1 ]] && gate="test-host-inbound-failover"
	echo "FATAL: $*" >&2
	# Match the ledger envelope emitted on the normal path; otherwise a
	# precondition abort disappears from the structured run result.
	printf 'WIRE_GATE %s VOID reason=harness-void cells_passed=%s cells_failed=%s posture_passed=%s posture_failed=%s\n' \
		"$gate" "${PASS:-0}" "${FAIL:-0}" "${POSTURE_PASS:-0}" "${POSTURE_FAIL:-0}"
	exit 2
}

# score <verdict-line> — map a "PASS <why>" / "FAIL <why>" line from the lib
# onto this script's counters. The lib's verdicts are TOTAL, so the catch-all
# is unreachable in principle; it is here because a verdict word this script
# does not recognise must be an error, not a silent skip.
score() {
	local label="$1" verdict="$2"
	case "$verdict" in
	PASS\ *) pass "${label}: ${verdict#PASS }" ;;
	FAIL\ *) fail "${label}: ${verdict#FAIL }" ;;
	*) fail "${label}: verdict helper returned an unrecognised line: ${verdict:-<empty>}" ;;
	esac
}

# pscore maps a verdict line onto the POSTURE counters (Phase-0 only).
pscore() {
	local label="$1" verdict="$2"
	case "$verdict" in
	PASS\ *) ppass "${label}: ${verdict#PASS }" ;;
	FAIL\ *) pfail "${label}: ${verdict#FAIL }" ;;
	*) pfail "${label}: verdict helper returned an unrecognised line: ${verdict:-<empty>}" ;;
	esac
}

# The #9637 residual fix admits LAN→wan-addr TCP/22 in the kernel, but the
# pre-existing xpf_dp_rst OUTPUT chain drops TCP RSTs sourced from those
# interface-NAT (userspace-fronted) addresses — so without a listener the
# wire still shows TIMEOUT and the ADMIT cells below are unobservable. This
# accept-and-close python listener on TCP/22 AND TCP/23 on BOTH firewalls
# turns an admitted SYN into a completed handshake (OPEN). Port 23 is the
# over-admission tripwire: NO zone admits telnet, so a widened chain would
# complete a telnet handshake and flip those DENY cells RED — without it the
# telnet cells pass vacuously (xpf_dp_rst silences the RST either way).
# Started after the posture gate, killed by the EXIT trap (composed with the
# failover trap below); the shared marker prefix makes stale-listener cleanup
# precise (never a broad pkill) while the per-port suffixes below keep the
# two listeners individually accountable.
HI_SSH_LISTENER_MARK="xpf-hi-smoke-ssh-listener-9637"
# hi_ssh_listener_mark <port> — the pgrep marker for ONE port's probe
# listener. Per-port on purpose (#12912): while both ports shared one
# marker, pgrep answered for whichever listener was still alive, so a live
# TCP/22 process vouched for a dead TCP/23 one and the gate below could not
# tell the two ports apart.
hi_ssh_listener_mark() { echo "${HI_SSH_LISTENER_MARK}-$1"; }
start_ssh_probe_listener() {
	local inst port mark py owned verdict
	for inst in "$FW0" "$FW1"; do
		incus exec "$inst" -- pkill -f "$HI_SSH_LISTENER_MARK" >/dev/null 2>&1 || true
		for port in 22 23; do
			mark="$(hi_ssh_listener_mark "$port")"
			py="import socket; MARK=\"$mark\"; s=socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"::\", $port)); s.listen(16); [s.accept()[0].close() for _ in iter(int, 1)]"
			incus exec "$inst" -- bash -c "nohup python3 -c '$py' >/tmp/xpf-hi-ssh-listener-$port.log 2>&1 &" >/dev/null 2>&1 \
				|| die "cannot start port-$port probe listener on $inst"
		done
	done
	# Fail-closed, PER PORT (#12912): every ssh/telnet cell below needs OUR
	# listener on the exact socket the prober reaches. A bare `ss :port`
	# check can be satisfied by a sibling lane's, stale, or loopback-only
	# listener while OUR process is dead — scoring cells against someone
	# else's socket. So for each node and each port: list the pids owned by
	# THIS port's marker (a shared marker let the live TCP/22 process answer
	# for the dead TCP/23 one), then hand the node's `ss -tlnp` to
	# hi_socket_ownership_verdict, which demands a NON-EMPTY wildcard-bound
	# socket list for the exact port (a missing listener must not pass
	# vacuously through an empty ownership loop — the #12912 defect) whose
	# every pid is an owned one. Loopback-only listeners do not satisfy
	# external probers and fail there too.
	for inst in "$FW0" "$FW1"; do
		sleep 1
		for port in 22 23; do
			owned="$(incus exec "$inst" -- pgrep -f "$(hi_ssh_listener_mark "$port")" 2>/dev/null || true)"
			verdict="$(incus exec "$inst" -- ss -tlnp 2>/dev/null | hi_socket_ownership_verdict "$port" "$owned")"
			case "$verdict" in
				PASS\ *) ;;
				*) die "$inst port-$port probe listener gate: ${verdict:-hi_socket_ownership_verdict printed nothing}" ;;
			esac
		done
	done
	info "ssh probe listener on TCP/22+23 ($FW0, $FW1, per-port ownership verified)"
}
cleanup_ssh_probe_listener() {
	local inst
	for inst in "$FW0" "$FW1"; do
		incus exec "$inst" -- pkill -f "$HI_SSH_LISTENER_MARK" >/dev/null 2>&1 || true
	done
	incus exec "$CLUSTER_WAN_VLAN80_HOST" -- pkill -f "$HI_SELF_ORIGIN_MARK" >/dev/null 2>&1 || true
}

# #19214: firewall-originated TCP/UDP probe over interface-SNAT reth0.80.
# Starts a dual-stack TCP+UDP echo listener on $CLUSTER_WAN_VLAN80_HOST and
# originates IPv4/IPv6 TCP and UDP connections from the RG1 primary firewall
# bound to reth0.80's interface-SNAT address. Pre-fix, peer replies arriving on
# the ephemeral local port were dropped by the userspace host-inbound session-
# miss gate on ping-only wan before kernel ct direction reply accept saw them.
HI_SELF_ORIGIN_MARK="xpf-hi-smoke-self-origin-19214"
HI_SELF_ORIGIN_PORT="${HI_SELF_ORIGIN_PORT:-19214}"
start_self_origin_echo_listener() {
	local py
	incus exec "$CLUSTER_WAN_VLAN80_HOST" -- pkill -f "$HI_SELF_ORIGIN_MARK" >/dev/null 2>&1 || true
	py="import socket, threading
MARK = \"${HI_SELF_ORIGIN_MARK}\"
PORT = ${HI_SELF_ORIGIN_PORT}
def tcp_loop():
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((\"::\", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        try:
            d = c.recv(64)
            c.sendall(d or b\"OK\")
        finally:
            c.close()
def udp_loop():
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind((\"::\", PORT))
    while True:
        d, addr = u.recvfrom(256)
        u.sendto(d or b\"OK\", addr)
threading.Thread(target=tcp_loop, daemon=True).start()
udp_loop()"
	incus exec "$CLUSTER_WAN_VLAN80_HOST" -- bash -c "nohup python3 -c '$py' >/tmp/xpf-hi-self-origin-19214.log 2>&1 &" >/dev/null 2>&1 \
		|| die "cannot start #19214 self-origin echo listener on $CLUSTER_WAN_VLAN80_HOST"
	sleep 1
	incus exec "$CLUSTER_WAN_VLAN80_HOST" -- pgrep -f "$HI_SELF_ORIGIN_MARK" >/dev/null 2>&1 \
		|| die "#19214 self-origin echo listener failed to start on $CLUSTER_WAN_VLAN80_HOST"
	info "#19214 self-origin TCP/UDP echo listener on ${CLUSTER_WAN_VLAN80_HOST}:${HI_SELF_ORIGIN_PORT}"
}

run_self_origin_reth080_probe() {
	local label="$1" fw_inst="$2" fam src_ip peer_ip proto py_probe out
	for fam in inet inet6; do
		if [[ "$fam" == inet ]]; then
			src_ip="${TARGET_ADDR[wan-vlan80-v4]}"
			peer_ip="$(incus exec "$CLUSTER_WAN_VLAN80_HOST" -- ip -4 route get "$src_ip" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
		else
			src_ip="${TARGET_ADDR[wan-vlan80-v6]}"
			peer_ip="$(incus exec "$CLUSTER_WAN_VLAN80_HOST" -- ip -6 route get "$src_ip" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
		fi
		if [[ -z "$peer_ip" ]]; then
			fail "[${label}] self-origin reth0.80 ${fam}: could not resolve peer address on ${CLUSTER_WAN_VLAN80_HOST}"
			continue
		fi
		for proto in tcp udp; do
			py_probe="import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == 'inet6' else socket.AF_INET
socktype = socket.SOCK_STREAM if sys.argv[2] == 'tcp' else socket.SOCK_DGRAM
s = socket.socket(fam, socktype)
s.settimeout(float(sys.argv[5]))
s.bind((sys.argv[3], 0))
s.connect((sys.argv[4], int(sys.argv[6])))
s.sendall(b'XPF19214')
data = s.recv(64)
s.close()
sys.exit(0 if data == b'XPF19214' else 1)"
			if out="$(incus exec "$fw_inst" -- python3 -c "$py_probe" "$fam" "$proto" "$src_ip" "$peer_ip" "$HI_PROBE_TIMEOUT" "$HI_SELF_ORIGIN_PORT" 2>&1)"; then
				pass "[${label}] self-origin reth0.80 ${fam}/${proto} (${src_ip} -> ${peer_ip}:${HI_SELF_ORIGIN_PORT}): reply delivered (#19214)"
			else
				fail "[${label}] self-origin reth0.80 ${fam}/${proto} (${src_ip} -> ${peer_ip}:${HI_SELF_ORIGIN_PORT}): reply dropped or timed out (${out:-rc!=0})"
			fi
		done
	done
}

# ── Phase 0: preconditions ───────────────────────────────────────────

[[ -f "$PROBE_SRC" ]] || die "prober missing: $PROBE_SRC"

# `grep -q` would exit on the first match and SIGPIPE `incus info`; under
# `set -o pipefail` the pipeline then reports the WRITER's failure and a
# RUNNING instance reads as down. Consume the whole stream (the same shape
# test-active-active.sh uses) so the check measures the status, not the pipe.
for inst in "$FW0" "$FW1" "$CLUSTER_LAN_HOST" "$CLUSTER_WAN_VLAN50_HOST" "$CLUSTER_WAN_VLAN80_HOST"; do
	[[ "$(incus info "$inst" 2>/dev/null | grep -o "RUNNING" | head -1)" == "RUNNING" ]] \
		|| die "$inst is not RUNNING — bring the cluster up first (make cluster-deploy)"
done
info "firewalls and LAN/VLAN-50/VLAN-80 probe hosts are running"

# Read the ACTIVE config in flat-set form. `display set` gives whole-line
# tokens, so the posture questions below are exact-line matches rather than
# brace parsing.
ZONE_SETS="$(incus exec "$FW0" -- "$CLI" -c "show configuration security zones | display set" 2>/dev/null || true)"
IFACE_SETS="$(incus exec "$FW0" -- "$CLI" -c "show configuration interfaces | display set" 2>/dev/null || true)"

hi_config_readable "$ZONE_SETS" \
	|| die "could not read 'show configuration security zones | display set' from $FW0 — the matrix's expectations are unverified, so refusing to run (an unreadable config answers every ABSENT question the way a healthy one does)"
hi_config_readable_iface "$IFACE_SETS" \
	|| die "could not read 'show configuration interfaces | display set' from $FW0 — probe targets are derived from it"
info "read $(grep -c . <<<"$ZONE_SETS") zone and $(grep -c . <<<"$IFACE_SETS") interface set-lines from $FW0"

# The matrix below is only correct for this posture. Check it rather than
# assume it: on a shared cluster the config is not this script's to own, and
# an expectation table that has silently gone stale reports a clean pass while
# asserting the wrong thing.
info "Phase 0: zone posture the matrix depends on"
# #20504: every LAN probe enters on reth1 (or reth1.0), whose per-interface
# host-inbound stanza REPLACES the zone-level lan stanza (#6515). Query the
# effective interface scope so override drift VOIDs at Phase 0 instead of
# running wire probes and scoring config drift as a product FAIL.
LAN_POSTURE_IFACE="reth1"
if grep -qE '^set security zones security-zone lan interfaces reth1\.0( |$)' <<<"$ZONE_SETS" &&
	! grep -qE '^set security zones security-zone lan interfaces reth1( |$)' <<<"$ZONE_SETS"; then
	LAN_POSTURE_IFACE="reth1.0"
fi
pscore "posture lan/${LAN_POSTURE_IFACE} ssh" "$(hi_zone_service_verdict "$ZONE_SETS" lan ssh PRESENT "$LAN_POSTURE_IFACE")"
pscore "posture lan/${LAN_POSTURE_IFACE} ping" "$(hi_zone_service_verdict "$ZONE_SETS" lan ping PRESENT "$LAN_POSTURE_IFACE")"
pscore "posture wan/ping" "$(hi_zone_service_verdict "$ZONE_SETS" wan ping PRESENT)"
pscore "posture wan/ssh" "$(hi_zone_service_verdict "$ZONE_SETS" wan ssh ABSENT)"
pscore "posture wan/reth0.50 ssh" "$(hi_zone_service_verdict "$ZONE_SETS" wan ssh ABSENT reth0.50)"
pscore "posture wan/reth0.80 ssh" "$(hi_zone_service_verdict "$ZONE_SETS" wan ssh ABSENT reth0.80)"
pscore "posture lan/${LAN_POSTURE_IFACE} telnet" "$(hi_zone_service_verdict "$ZONE_SETS" lan telnet ABSENT "$LAN_POSTURE_IFACE")"
pscore "posture wan/telnet" "$(hi_zone_service_verdict "$ZONE_SETS" wan telnet ABSENT)"
# #9637: every probe arrives on the LAN host's segment, reth1. The ssh cells
# below are scored against that zone's posture, so the zone must own reth1.
PROBER_ZONE=lan
# The committed config spells the member either `reth1` or `reth1.0`, and an
# interface-level host-inbound override follows it on the same line (the loss
# cluster's own config reads `... interfaces reth1 host-inbound-traffic ...`).
if grep -qE "^set security zones security-zone ${PROBER_ZONE} interfaces reth1(\.0)?( |$)" <<<"$ZONE_SETS"; then
	ppass "posture ${PROBER_ZONE}/reth1: the prober's ingress interface is in ${PROBER_ZONE}, whose posture scores every ssh cell"
else
	pfail "posture ${PROBER_ZONE}/reth1: ${PROBER_ZONE} no longer owns the prober's ingress interface — the ssh cells would be scored against the wrong zone"
fi
for tagged in reth0.50 reth0.80; do
	if grep -qxF "set security zones security-zone wan interfaces ${tagged}" <<<"$ZONE_SETS"; then
		ppass "posture wan/${tagged}: the wan zone owns the tagged sub-unit (this is the VLAN leg's subject)"
	else
		pfail "posture wan/${tagged}: the wan zone no longer owns this VLAN sub-unit — the VLAN cells below would measure some other zone's posture"
	fi
done
[[ "$POSTURE_FAIL" -eq 0 ]] || die "zone posture precondition failed — update the expectation table rather than weakening a cell"
trap cleanup_ssh_probe_listener EXIT
start_ssh_probe_listener
start_self_origin_echo_listener

# ── Phase 1: derive probe targets from the box's own config ──────────

declare -A TARGET_ADDR TARGET_FAMILY TARGET_ZONE TARGET_PROBER
add_target() {
	local name="$1" iface="$2" unit="$3" family="$4" zone="$5" addr="$6" prober="$7"
	if [[ -z "$addr" ]]; then
		addr="$(hi_iface_address "$IFACE_SETS" "$iface" "$unit" "$family")"
	fi
	[[ -n "$addr" ]] \
		|| die "no ${family} address configured on ${iface} unit ${unit} — cannot derive the ${name} probe target (refusing to fall back to a hard-coded lab address, which would silently probe something else)"
	TARGET_ADDR[$name]="$addr"
	TARGET_FAMILY[$name]="$family"
	TARGET_ZONE[$name]="$zone"
	TARGET_PROBER[$name]="$prober"
}

# Probe each target from the interface whose host-inbound policy it is meant
# to exercise. Sending to a WAN VIP from the LAN host only exercises LAN
# ingress; destination ownership does not change the ingress zone.
add_target lan-v4 reth1 0 inet lan "" "$CLUSTER_LAN_HOST"
add_target lan-v6 reth1 0 inet6 lan "" "$CLUSTER_LAN_HOST"
add_target wan-vlan50-v4 reth0 50 inet wan "" "$CLUSTER_WAN_VLAN50_HOST"
add_target wan-vlan50-v6 reth0 50 inet6 wan "" "$CLUSTER_WAN_VLAN50_HOST"
add_target wan-vlan80-v4 reth0 80 inet wan "" "$CLUSTER_WAN_VLAN80_HOST"
add_target wan-vlan80-v6 reth0 80 inet6 wan "" "$CLUSTER_WAN_VLAN80_HOST"

TARGET_ORDER=(lan-v4 lan-v6 wan-vlan50-v4 wan-vlan50-v6 wan-vlan80-v4 wan-vlan80-v6)
for t in "${TARGET_ORDER[@]}"; do
	info "target ${t} = ${TARGET_ADDR[$t]} (zone ${TARGET_ZONE[$t]}, ${TARGET_FAMILY[$t]}, prober ${TARGET_PROBER[$t]})"
done

# Install the prober on every origin. Removing stale mode files first keeps a
# prior root-owned copy from making a push fail.
PROBE_HOSTS=("$CLUSTER_LAN_HOST" "$CLUSTER_WAN_VLAN50_HOST" "$CLUSTER_WAN_VLAN80_HOST")
for host in "${PROBE_HOSTS[@]}"; do
	incus exec "$host" -- rm -f "$REMOTE_PROBE" >/dev/null 2>&1 || true
	incus file push --mode 0755 "$PROBE_SRC" "${host}${REMOTE_PROBE}" >/dev/null \
		|| die "could not push the prober to $host"
done

# ── Phase 2: the matrix ──────────────────────────────────────────────

# run_matrix <label>
#   Probe every cell once and echo "<cell-name> <observation>" lines on stdout.
#   Diagnostics go to stderr so the caller can capture the observations
#   cleanly for hi_matrix_stable_verdict.
run_matrix() {
	local label="$1" t addr prober probe_out ping_out obs
	echo "==> [${label}] TCP cells: $((2 * ${#TARGET_ORDER[@]}))" >&2
	for t in "${TARGET_ORDER[@]}"; do
		addr="${TARGET_ADDR[$t]}"
		prober="${TARGET_PROBER[$t]}"
		probe_out="$(incus exec "$prober" --env "HI_PROBE_TIMEOUT=${HI_PROBE_TIMEOUT}" \
			-- python3 "$REMOTE_PROBE" "${addr}|22" "${addr}|23" 2>&1 || true)"
		echo "$probe_out" | sed 's/^/    /' >&2
		# ICMP is the same-origin, same-address positive control for both TCP
		# expectations. A failed route cannot make a TCP deny appear healthy.
		if [[ "${TARGET_FAMILY[$t]}" == inet6 ]]; then
			ping_out="$(incus exec "$prober" -- ping -6 -n -c 3 -W 2 "$addr" 2>&1 || true)"
		else
			ping_out="$(incus exec "$prober" -- ping -4 -n -c 3 -W 2 "$addr" 2>&1 || true)"
		fi
		obs="$(hi_classify_ping "$ping_out")"
		printf '%s %s\n' "${t}-ping" "$obs"
		printf '%s %s\n' "${t}-ssh" "$(hi_classify_probe "$probe_out" "$addr" 22)"
		printf '%s %s\n' "${t}-telnet" "$(hi_classify_probe "$probe_out" "$addr" 23)"
	done
}

# score_matrix <label> <observations>
#   Apply the expectation table. Each DENY cell is controlled by the ping cell
#   at the SAME address — not by a global "the cluster is up" check, because a
#   route that stopped reaching THIS address would make every DENY cell at it
#   pass for the wrong reason.
score_matrix() {
	local label="$1" obs_lines="$2" t control ssh_expect
	for t in "${TARGET_ORDER[@]}"; do
		control="$(awk -v c="${t}-ping" '$1 == c { print $2; exit }' <<<"$obs_lines")"
		control="${control:-BLIND}"
		# ping is admitted in BOTH zones, so every ping cell is an ADMIT
		# cell; it is simultaneously the control for the two TCP cells at
		# this address.
		score "[${label}] ${t}-ping (control)" \
			"$(hi_cell_verdict ADMIT "$control" "$control")"
		# LAN admits ssh; wan explicitly denies it. Each target is probed
		# from an endpoint on its own ingress leg, not merely addressed by its
		# destination VIP.
		if [[ "${TARGET_ZONE[$t]}" == lan ]]; then
			ssh_expect=ADMIT
		else
			ssh_expect=DENY
		fi
		score "[${label}] ${t}-ssh (ingress ${TARGET_ZONE[$t]} via ${TARGET_PROBER[$t]} -> ${ssh_expect})" \
			"$(hi_cell_verdict "$ssh_expect" "$(awk -v c="${t}-ssh" '$1 == c { print $2; exit }' <<<"$obs_lines")" "$control")"
		# telnet is admitted by NO zone here. On the lan address this is
		# the strongest cell in the file: same address, same prober, one
		# port admitted and another not — a reading no routing or
		# reachability story can explain away.
		score "[${label}] ${t}-telnet (no zone admits telnet -> DENY)" \
			"$(hi_cell_verdict DENY "$(awk -v c="${t}-telnet" '$1 == c { print $2; exit }' <<<"$obs_lines")" "$control")"
	done
}

rg_primary() {
	local rg="$1"
	incus exec "$FW0" -- "$CLI" -c "show chassis cluster status" 2>/dev/null |
		awk -v rg="$rg" '
			$0 ~ ("Redundancy group: " rg " ,") { inrg = 1; next }
			inrg && /Redundancy group:/ { inrg = 0 }
			inrg && $3 == "primary" { print $1; exit }'
}

info "Phase 1: host-inbound matrix (baseline)"
BASELINE="$(run_matrix baseline)"
score_matrix baseline "$BASELINE"
run_self_origin_reth080_probe baseline "$( [[ "$(rg_primary 1)" == "node1" ]] && echo "$FW1" || echo "$FW0" )"

# ── Phase 3: the HA-failover leg ─────────────────────────────────────

if [[ "$WITH_FAILOVER" -eq 1 ]]; then
	FAILED_OVER=0
	restore_primacy() {
		[[ "$FAILED_OVER" -eq 1 ]] || return 0
		echo "==> Restoring node0 primacy for RG1/RG2" >&2
		local rg
		for rg in 1 2; do
			incus exec "$FW0" -- "$CLI" -c "request chassis cluster failover reset redundancy-group $rg" >/dev/null 2>&1 || true
			incus exec "$FW1" -- "$CLI" -c "request chassis cluster failover reset redundancy-group $rg" >/dev/null 2>&1 || true
			# `failover reset` only clears the MANUAL latch; with preempt
			# disabled the current master keeps the group, so an explicit
			# failover back to node 0 is required or the shared cluster is
			# left inverted for the next lane.
			incus exec "$FW0" -- "$CLI" -c "request chassis cluster failover redundancy-group $rg node 0" >/dev/null 2>&1 || true
		done
		sleep "$HI_SETTLE" || true
		# #18757: reset ManualFailover holds on both nodes and verify no
		# Manual=yes remains on either node.
		HA_TEARDOWN_CLI_BIN="$CLI" ha_teardown_reset_manual_holds "$FW0" "$FW1" 1 2 || true
	}
	trap 'rc=$?; trap - EXIT INT TERM; set +e; restore_primacy || true; cleanup_ssh_probe_listener || true; exit "$rc"' EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM

	info "Phase 2: manual failover of RG1 (WAN/reth0) and RG2 (LAN/reth1) to node1"
	FAILED_OVER=1
	for rg in 1 2; do
		incus exec "$FW1" -- "$CLI" -c "request chassis cluster failover redundancy-group $rg node 1" 2>&1 | sed 's/^/    /'
	done
	sleep "$HI_SETTLE"
	for rg in 1 2; do
		if [[ "$(rg_primary "$rg")" == "node1" ]]; then
			pass "RG${rg} primary is node1 after the manual failover"
		else
			fail "RG${rg} primary is '$(rg_primary "$rg")' after the manual failover, expected node1 — the leg below would measure the pre-failover node and prove nothing"
		fi
	done

	info "Phase 3: host-inbound matrix (after failover to node1)"
	AFTER="$(run_matrix after-failover)"
	score_matrix after-failover "$AFTER"
	# The real assertion. Scoring each cell against its expectation is not
	# enough: a run in which every admission silently died still satisfies
	# every DENY cell. Only the diff against the pre-failover matrix sees an
	# admission that stopped working.
	score "matrix stability across failover" \
		"$(hi_matrix_stable_verdict baseline "$BASELINE" after-failover "$AFTER")"

	info "Phase 4: failing back to node0 and re-checking"
	restore_primacy
	FAILED_OVER=0
	trap cleanup_ssh_probe_listener EXIT
	for rg in 1 2; do
		if [[ "$(rg_primary "$rg")" == "node0" ]]; then
			pass "RG${rg} primary is node0 after failback"
		else
			fail "RG${rg} primary is '$(rg_primary "$rg")' after failback, expected node0 — the SHARED cluster is left inverted for the next lane; fix it before leaving"
		fi
	done
	FAILBACK="$(run_matrix after-failback)"
	score_matrix after-failback "$FAILBACK"
	score "matrix stability across failback" \
		"$(hi_matrix_stable_verdict baseline "$BASELINE" after-failback "$FAILBACK")"
fi

# ── Summary ──────────────────────────────────────────────────────────

echo
echo "════════════════════════════════════════"
echo "  Passed: $PASS"
echo "  Failed: $FAIL"
echo "════════════════════════════════════════"
# Ledger envelope line (#9531 wire-gate adapter): exactly one WIRE_GATE line
# per invocation. The gate ID matches the wrapping Makefile recipe — matrix
# runs and failover runs are separate gates with separate bands.
if [[ "$WITH_FAILOVER" -eq 1 ]]; then
	HI_GATE="test-host-inbound-failover"
else
	HI_GATE="test-host-inbound"
fi
if [[ "$FAIL" -gt 0 ]]; then
	printf 'WIRE_GATE %s FAIL reason=-- cells_passed=%s cells_failed=%s posture_passed=%s posture_failed=%s\n' "$HI_GATE" "$PASS" "$FAIL" "$POSTURE_PASS" "$POSTURE_FAIL"
else
	printf 'WIRE_GATE %s PASS reason=-- cells_passed=%s cells_failed=%s posture_passed=%s posture_failed=%s\n' "$HI_GATE" "$PASS" "$FAIL" "$POSTURE_PASS" "$POSTURE_FAIL"
fi
if [[ "$FAIL" -gt 0 ]]; then
	echo
	echo "Failures:"
	for e in "${ERRORS[@]}"; do echo "  - $e"; done
	exit 1
fi
echo "PASS: on-wire host-inbound matrix complete"
