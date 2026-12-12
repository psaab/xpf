#!/usr/bin/env bash
# xpf cluster failover test
#
# Validates that active TCP connections survive fw0 reboot and manual failback.
# Requires: cluster nodes from BPFRX_CLUSTER_ENV running (default: loss userspace cluster).
# Requires: iperf3 server reachable at IPERF_TARGET (default from IPERF_TARGET4).
#
# Tests:
#   1. Start iperf3 --json-stream -P8 through the firewall (LAN host → WAN target)
#   2. Verify sessions sync from primary (fw0) to secondary (fw1)
#   3. Reboot fw0 (unclean — no priority-0 burst)
#   4. Verify every established stream resumes within 3s and no more than two
#      consecutive one-second aggregate intervals fall below MIN_THROUGHPUT
#   5. Verify fw0 comes back as secondary (no auto-preempt)
#   6. Manual failover: fw0 becomes primary again, iperf3 survives
#
# Usage:
#   ./test/incus/test-failover.sh
#   IPERF_TARGET=10.1.2.3 ./test/incus/test-failover.sh

set -euo pipefail

# #1875/#4020: this DESTRUCTIVE smoke reboots / force-stops / fails
# over a node on the SHARED loss cluster. Re-exec under the
# incus-admin group if needed, then serialize as a #1875 lock cell
# so a concurrent deploy/smoke can't collide with our reboot (it
# queues behind the canonical cluster lock instead of colliding).
_CELL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "test-failover $*" "$0" "$@"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"
# #7368: deploy_reassert_node0_primary_ok (the per-RG primacy predicate #6591
# added) and failover_ownership_verdict, both covered by
# `make test-deploy-lib` against a mocked incus.
# shellcheck source=test/incus/deploy-lib.sh
source "${SCRIPT_DIR}/deploy-lib.sh"
# shellcheck source=test/incus/iperf-throughput-lib.sh
source "${SCRIPT_DIR}/iperf-throughput-lib.sh"
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${SCRIPT_DIR}/ha-assurance-lib.sh"
# shellcheck source=test/incus/failover-client-lib.sh
source "${SCRIPT_DIR}/failover-client-lib.sh"
# shellcheck source=test/incus/failover-clock-lib.sh
source "${SCRIPT_DIR}/failover-clock-lib.sh"
# shellcheck source=test/incus/failover-journal-lib.sh
source "${SCRIPT_DIR}/failover-journal-lib.sh"

IPERF_TARGET="${IPERF_TARGET:-$IPERF_TARGET4}"
# #6934: the IPv6 transit target. cluster-env.sh has exported IPERF_TARGET6 all
# along and this gate never read it — every assertion here was IPv4-only, which
# is why an IPv6-specific failover regression reached a human as an ad-hoc
# observation instead of reddening this gate.
IPERF_TARGET6="${IPERF_TARGET6:-2001:559:8585:80::200}"
V6_PROBE_COUNT=5        # #6934: see check_v6_transit for why this is not 1
V6_PROBE_MIN=3          # received replies required to call the path up
V6_RECHECK_DELAY=30     # #6934: seconds between the two post-failover samples
# COUPLED TO #7770 — tighten this when that is fixed.
#
# 3-of-5 is not a general-purpose tolerance; it is calibrated to absorb one
# specific KNOWN defect. #7770: a LAN/WAN redundancy-group split drops the first
# packet of every new flow, symmetrically in v4 and v6, and does not self-heal
# (measured 12.5% on 8 packets, still 12.5% on a fresh probe 45s later, against
# 0% for a full failover). A 0%-loss assertion here would red on that rather
# than on anything this gate is scoped to.
#
# So once #7770 lands, this threshold is LOOSER than it needs to be and would
# hide a one-packet regression. Raise V6_PROBE_MIN to V6_PROBE_COUNT then.
#
# Written down because a tolerance whose reason is undocumented is
# indistinguishable from a tolerance nobody thought about — the next reader
# cannot tell "3 of 5 because a known defect costs exactly one packet" from
# "3 of 5 because the author was not sure", and only the first has an expiry.
IPERF_DURATION_INPUT="${IPERF_DURATION:-}"
IPERF_STREAMS=8
MIN_SESSIONS=4          # minimum observed session entries (control + some data streams)
SYNC_WAIT=5             # seconds to wait for session sync sweep
SESSION_SYNC_IDLE_TIMEOUT="${SESSION_SYNC_IDLE_TIMEOUT:-30}"
SESSION_SYNC_IDLE_STABLE_SAMPLES="${SESSION_SYNC_IDLE_STABLE_SAMPLES:-3}"
PRE_FAILOVER_OBSERVE="${PRE_FAILOVER_OBSERVE:-10}"
REBOOT_WAIT=60          # max WALL-CLOCK seconds to wait for fw0 to come back (#1880)
MANUAL_FAILOVER_DEADLINE="${MANUAL_FAILOVER_DEADLINE:-10}"
EXTERNAL_PING_COUNT="${EXTERNAL_PING_COUNT:-4}"
EXTERNAL_V4_TARGET="${EXTERNAL_V4_TARGET:-1.1.1.1}"
EXTERNAL_V6_TARGET="${EXTERNAL_V6_TARGET:-2606:4700:4700::1111}"
STANDBY_WAN_IFACE_REGEX="${STANDBY_WAN_IFACE_REGEX:-ge-[0-9]+-0-2}"
MAX_STANDBY_WAN_TX_DELTA="${MAX_STANDBY_WAN_TX_DELTA:-0}"
REQUIRE_FABRIC_ACTIVITY="${REQUIRE_FABRIC_ACTIVITY:-1}"
MIN_FABRIC_TX_DELTA="${MIN_FABRIC_TX_DELTA:-1}"
FABRIC_ACTIVITY_TRIGGER_DELTA="${FABRIC_ACTIVITY_TRIGGER_DELTA:-8}"
# #18670/#18679/#18681: RG1 Group 1 has four judged checks over the RG1
# failback window, summed across both nodes (for counter cells).
#
# 1a, session-miss drops. An ESTABLISHED TCP flow whose session is missing
# after the move is, under the lab's SYN-first default (no `no-syn-check`), a
# transit session miss that the gate DROPS and counts as a screen drop
# (`strict_syn_check_drops_new_flow_tunnel_with_payload`, recorded as
# "strict-syn-check"; closing misses and unknown-flags fragments too). The
# helper exposes that only in the aggregate `Screen drops`, so 1a bounds
# `strict-syn-check` drops (other screen reasons add to it), not lost sessions
# as such. Recorded windows read 0 on every node (tcp master x5 and #18656 x5,
# loss master and #18656 x1 each); 0 in 12 windows bounds the per-window
# false-red rate only at about 22% (exact binomial 95% bound,
# 1 - 0.05^(1/12)), and a lost established flow drops on every retransmitted
# packet, so the budget is 4.
#
# 1b, a coarse raw `Session misses` floor. 1a is blind to a lost session whose
# miss resolves to LocalDelivery: with the labs' catch-all `source-nat
# interface`, the WAN->LAN reply half of a lost SNAT session is addressed to
# the firewall's own WAN address, LocalDelivery is exempt from the SYN-first
# gate, and the packet is counted as a host-inbound deny instead (#18531's
# third mechanism). The miss counter runs before disposition, so a raw floor
# still sees it. Recorded raw deltas: 18-61 on master, up to 71 on #18656
# (a new flow is one miss and one or two creates, depending on whether a local
# reverse companion is installed). A flow that loses its reply path stalls
# within about one RTT: roughly a window of ACK misses per stream, then one per
# RTO backoff. So 1b detects a BROAD reply-half loss (most streams, the #18531
# failback shape), with about 185 misses of headroom over the largest recorded
# delta; a single-stream loss can stay under it and is left to the iperf3
# stream-continuity cells.
#
# 1c, an independent UDP session-continuity observation. The LAN sender keeps
# one socket, boot nonce and increasing sequence while RG1 moves; the mouse
# target echoes the source IP:port seen after translation. The exact firewall
# Session ID must be present on fw0's synced standby before the move and remain
# stable through the end of the judged window. The sequence checkpoint is taken
# only after the owner poll confirms fw0 landing; replies during CLI latency and
# prelanding cannot prove survival. A changed firewall Session ID or translated
# identity is RECREATED, confirmed sends with no postlanding replies are LOST,
# and missing sync/restarted-sender evidence is VOID.
#
# 1d, host-inbound denies (`Host-inbound denies` from `show security flow
# statistics`, #18681). Direct counter for #18531's third mechanism (LocalDelivery
# misses denied at the host-inbound gate). The counter is xpfd's
# `GlobalCtrHostInboundDeny` mirror, refreshed at xpfd's 1 s status poll
# (`syncBPFCountersLocked`, with `safeDelta` absorbing helper restarts). Group
# 1d therefore guards xpfd's own systemd identity (`MainPID`,
# `ExecMainStartTimestamp`, `InvocationID`) bracketed around each capture
# rather than helper PID, and waits `RG1_FLOWSTATS_POLL_SETTLE_SEC` (default 2)
# at `phase-post` after the data-plane statistics capture so any end-of-window
# helper denies are flushed into the mirror. Measured master population across
# 37/37 consecutive windows on loss, tcp, and udp (Waves 3BH-3BU, post-#19214):
# `node0=0 node1=0` in every window (pre-#19214 self-origin interface-SNAT host
# replies accounted for 25-38 on node0). Budget 16 gives headroom for stray
# foreign WAN probes (#18558) while catching lost-SNAT LocalDelivery bursts and
# #19214-scale host-inbound regressions.
MAX_FAILOVER_SESSION_MISS_DROP_DELTA="${MAX_FAILOVER_SESSION_MISS_DROP_DELTA:-4}"
MAX_FAILOVER_RAW_SESSION_MISS_FLOOR="${MAX_FAILOVER_RAW_SESSION_MISS_FLOOR:-256}"
MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA="${MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA:-16}"
RG1_FLOWSTATS_POLL_SETTLE_SEC="${RG1_FLOWSTATS_POLL_SETTLE_SEC:-2}"
MAX_FAILOVER_NEIGHBOR_MISS_DELTA="${MAX_FAILOVER_NEIGHBOR_MISS_DELTA:-60}"
MAX_FAILOVER_ROUTE_MISS_DELTA="${MAX_FAILOVER_ROUTE_MISS_DELTA:-32}"
MAX_FAILOVER_POLICY_DENIED_DELTA="${MAX_FAILOVER_POLICY_DENIED_DELTA:-0}"
# #18617 review: the whole-run zero-interval count (aggregate + every stream,
# no window excluded) is RECORDED and judged master-relative, not gated: the
# crash alone, whose detection and activation are by design (in the lab about
# 0.8-1.05 s from the crash when the #18570 probe goes unanswered, about 1.2 s
# more without ack support, then 0.34-0.44 s to activate), puts every stream at
# zero for 1-3 intervals, so a fixed limit of 2 was red on every crash run.
# Set MAX_ZERO_INTERVALS to gate it absolutely anyway.
MAX_ZERO_INTERVALS="${MAX_ZERO_INTERVALS:-}"
MAX_STREAM_ZERO_INTERVALS="${MAX_STREAM_ZERO_INTERVALS:-0}"
# #19168: FAILOVER_ARTIFACT_DIR receives this run's iperf3 evidence (the
# json-stream log, metrics JSON, stderr, and outside-zero-intervals.tsv when
# metrics ok==true), PASS or FAIL; default
# ${TMPDIR:-/var/worktrees/.cache/tmpdir}/failover-evidence/<UTC>-<pid>.
# FAILOVER_ARTIFACT_KEEP (default 20) caps retained run dirs under the default
# root only (never pruning a caller-supplied custom FAILOVER_ARTIFACT_DIR).
# #12618: the whole-run per-stream budget applies only outside the transition
# windows (full intervals only); see the producer's --event-sec (the crash:
# EXCUSED) and --planned-move (the harness's own moves: scored PASS/COST/FAIL,
# #18617) and the outside-events counters.
MAX_PREFLIGHT_ZERO_INTERVALS="${MAX_PREFLIGHT_ZERO_INTERVALS:-0}"
MAX_PREFLIGHT_STREAM_ZERO_INTERVALS="${MAX_PREFLIGHT_STREAM_ZERO_INTERVALS:-0}"
MAX_RETRANSMITS="${MAX_RETRANSMITS:-}"
MAX_RETRANSMITS_PER_GBPS="${MAX_RETRANSMITS_PER_GBPS:-}"
MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA="${MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA:-512}"
# #19069: Group 8b (`Direct TX no-frame fb`) counts lossless copy-path fallback
# when a target binding's TX frame pool is temporarily empty, not packet loss
# (real drops are hard-gated by Groups 2, 3, and 8a). Deltas at/below this
# ceiling PASS; deltas above it score COST (counted as passed, recorded in
# cells_cost and HARNESS_METRIC: rg1_direct_tx_noframe_fb_delta=<n>, judged
# master-relative), while blind/malformed evidence remains VOID.
MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA="${MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA:-512}"
TRANSITION_PATH_TRIGGER_PKTS="${TRANSITION_PATH_TRIGGER_PKTS:-1000}"
MIN_TRANSITION_FABRIC_RX_DELTA="${MIN_TRANSITION_FABRIC_RX_DELTA:-32}"
MIN_TRANSITION_WAN_TX_DELTA="${MIN_TRANSITION_WAN_TX_DELTA:-32}"
MIN_THROUGHPUT=1.0      # Gbps — iperf3 must report at least this
# #18614: CLOCK_FLOOR_OVERSHOOT is the most the clock precondition's 40 s
# floor can run past the REBOOT_WAIT + 20 s settle it otherwise shares (after
# a comeback slower than 40 s; measured 19-22 s), so the stream still outlives
# every bounded window.
CLOCK_FLOOR_OVERSHOOT=20
if [[ ! "$RG1_FLOWSTATS_POLL_SETTLE_SEC" =~ ^[0-9]+$ ]]; then
	echo "FATAL: RG1_FLOWSTATS_POLL_SETTLE_SEC must be a non-negative integer (got '${RG1_FLOWSTATS_POLL_SETTLE_SEC}')" >&2
	exit 2
fi
IPERF_DURATION_MIN=$(( 8 + SYNC_WAIT + SESSION_SYNC_IDLE_TIMEOUT + PRE_FAILOVER_OBSERVE + 3 + REBOOT_WAIT + 20 + CLOCK_FLOOR_OVERSHOOT + SESSION_SYNC_IDLE_TIMEOUT + 3 * MANUAL_FAILOVER_DEADLINE + 10 + 10#$RG1_FLOWSTATS_POLL_SETTLE_SEC + V6_RECHECK_DELAY + 2 * V6_PROBE_COUNT + 5 * 2 * EXTERNAL_PING_COUNT + 4 * (3 * 1 + 3) + 15 ))
# #7673: the CoS output filter classifies by DESTINATION PORT, and iperf3
# defaults to 5201 -- which cos-iperf-config.set maps to `iperf-100m`, a
# `transmit-rate 100m exact` class. Measuring a deliberately-100Mbit-shaped
# class against a 1.0 Gbps floor fails by construction, and it fails looking
# exactly like a forwarding regression (~92-94 Mbits/s, every failover
# assertion passing). 5211 is the `iperf-uncapped` term, whose scheduler
# carries no transmit-rate.
#
# This only bites once apply-cos-config.sh has been run, and the CoS config
# survives until the next deploy wipes it -- so the gate passed or failed
# depending on what the PREVIOUS agent left on the cluster. That is why it
# reproduced on master and read as a real regression.
#
# iperf-throughput-selftest.sh asserts this port still maps to an unshaped
# class, so the two files cannot drift apart silently.
IPERF_PORT="${IPERF_PORT:-5211}"

PASS=0
COST=0
FAIL=0
VOID=0
ERRORS=()

info()  { echo "==> $*"; }
pass()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
# #18617/#18692/#19069: a transition-cost cell that exceeded its budget
# (planned-move single-stream stall, crash-resume straggler, or Group 8b
# lossless copy-path fallback): counted as passed, recorded as cells_cost,
# judged master-relative.
cost()  { echo "  COST  $*"; PASS=$((PASS + 1)); COST=$((COST + 1)); }
fail()  { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); ERRORS+=("$*"); }

die() { echo "FATAL: $*" >&2; exit 2; }
# #18670/#18679/#18681: the old raw session-miss budget (64) is gone; an
# override of it would be silently ignored, so refuse it.
if [[ -n "${MAX_FAILOVER_SESSION_MISS_DELTA+x}" ]]; then
	die "MAX_FAILOVER_SESSION_MISS_DELTA no longer applies (#18670): RG1 Group 1a judges Screen drops, 1b the coarse raw Session misses floor, 1c UDP sequence plus firewall Session ID continuity, and 1d Host-inbound denies"
fi
failover_duration_value() {
	local requested="$1" minimum="$2"
	if [[ ! "$minimum" =~ ^[0-9]+$ ]]; then
		printf 'required duration is malformed: %s\n' "$minimum" >&2
		return 1
	fi
	if [[ -z "$requested" ]]; then
		printf '%s\n' "$minimum"
		return 0
	fi
	if [[ ! "$requested" =~ ^[0-9]+$ ]]; then
		printf 'IPERF_DURATION must be a positive integer number of seconds\n' >&2
		return 1
	fi
	if (( requested < minimum )); then
		printf 'IPERF_DURATION=%ss is shorter than the required %ss for the bounded HA windows\n' "$requested" "$minimum" >&2
		return 1
	fi
	printf '%s\n' "$requested"
}

if ! IPERF_DURATION="$(failover_duration_value "$IPERF_DURATION_INPUT" "$IPERF_DURATION_MIN")"; then
	die "refusing an IPERF_DURATION shorter than the required bounded HA window"
fi
unset IPERF_DURATION_INPUT

void() { echo "  VOID  $*"; VOID=$((VOID + 1)); }

# Match only the main client process, not the separate pool-mode iperf3 client.
main_iperf_running() {
	failover_main_iperf_running /tmp/iperf3-failover.pid "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS"
}

HA_CAPTURE_DIR="${TMPDIR:-/var/worktrees/.cache/tmpdir}/test-failover-ha-$$"
declare -A RG1_STATS=()
declare -A RG1_INTERFACES=()
declare -A RG1_STATUS=()
# #18681: `show security flow statistics` + bracketed xpfd systemd identity
# per node and phase, for RG1 Group 1d (`Host-inbound denies`).
declare -A RG1_FLOWSTATS=()
declare -A RG1_SAMPLE_STATS=()
declare -A RG1_SAMPLE_INTERFACES=()
RG1_FAILBACK_SETTLED=false
RG1_FAILBACK_ELAPSED=0
RG1_UDP_RUN_ID="test-failover-$$"
RG1_UDP_REMOTE_DIR="/tmp/${RG1_UDP_RUN_ID}"
RG1_UDP_BEFORE="${HA_CAPTURE_DIR}/rg1-udp-before.log"
RG1_UDP_SESSION_PROBE="${HA_CAPTURE_DIR}/rg1-udp-session-probe.log"
RG1_UDP_AFTER_LANDING="${HA_CAPTURE_DIR}/rg1-udp-after-landing.log"
RG1_UDP_AFTER="${HA_CAPTURE_DIR}/rg1-udp-after.log"
RG1_UDP_SESSION_BEFORE=""
RG1_UDP_SESSION_AFTER=""
RG1_UDP_STARTED=false
RG1_UDP_READY=false
RG1_UDP_REASON="probe did not start"

ha_rg1_udp_begin() {
	mkdir -p "$HA_CAPTURE_DIR"
	RG1_UDP_STARTED=false
	RG1_UDP_READY=false
	RG1_UDP_REASON="probe runner unavailable"
	if ! ha_udp_probe_start "$RG1_UDP_RUN_ID" "$CLUSTER_LAN_HOST" \
		"$IPERF_TARGET4" 6201 "$RG1_UDP_REMOTE_DIR"; then
		RG1_UDP_REASON="could not start the sequence-numbered UDP client on ${CLUSTER_LAN_HOST}"
		return 2
	fi
	RG1_UDP_STARTED=true
	sleep 1
	if ! ha_udp_probe_snapshot "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" "$RG1_UDP_BEFORE"; then
		RG1_UDP_REASON="initial UDP probe snapshot was unavailable"
		return 2
	fi
	if ! python3 "${SCRIPT_DIR}/udp_session_probe.py" baseline "$RG1_UDP_BEFORE" >/dev/null 2>"${RG1_UDP_BEFORE}.err"; then
		RG1_UDP_REASON="$(<"${RG1_UDP_BEFORE}.err")"
		[[ -n "$RG1_UDP_REASON" ]] || RG1_UDP_REASON="initial UDP probe received no baseline replies"
		return 2
	fi
	RG1_UDP_READY=true
}

# Require the target node's synced standby session, then take the fresh
# sequence baseline immediately before CLI. Verify the sender stayed on the
# same boot/socket while the firewall session query was running.
ha_rg1_udp_before_move() {
	if [[ "$RG1_UDP_STARTED" != true ]]; then
		RG1_UDP_READY=false
		RG1_UDP_REASON="UDP sender was not running at the failover boundary"
		return 2
	fi
	if ! ha_udp_probe_snapshot "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" "$RG1_UDP_SESSION_PROBE"; then
		RG1_UDP_READY=false
		RG1_UDP_REASON="UDP probe snapshot for the synced Session ID query was unavailable"
		return 2
	fi
	# #19038: the helper's stderr names the cause (a truncated or
	# unterminated listing, a capture failure, an unbuildable query), and the
	# VOID reason carries it.
	local query_err="${HA_CAPTURE_DIR}/rg1-udp-session-before.err" why
	if ! RG1_UDP_SESSION_BEFORE=$(ha_udp_probe_session_id "$FW0" "$RG1_UDP_SESSION_PROBE" \
		"${HA_CAPTURE_DIR}/rg1-udp-session-before.txt" 2>"$query_err"); then
		why="$(tr -s '\n' ' ' <"$query_err" 2>/dev/null)"
		why="${why% }"
		RG1_UDP_READY=false
		RG1_UDP_REASON="pre-move UDP Session ID query on standby/fw0 failed${why:+: $why}"
		return 2
	fi
	if [[ "$RG1_UDP_SESSION_BEFORE" == NONE ]]; then
		RG1_UDP_READY=false
		RG1_UDP_REASON="UDP flow was not present on synced standby/fw0 before the move"
		return 2
	fi
	if ! ha_udp_probe_snapshot "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" "$RG1_UDP_BEFORE"; then
		RG1_UDP_READY=false
		RG1_UDP_REASON="immediate pre-move UDP probe snapshot was unavailable"
		return 2
	fi
	if ! python3 "${SCRIPT_DIR}/udp_session_probe.py" same-client \
		"$RG1_UDP_SESSION_PROBE" "$RG1_UDP_BEFORE" >/dev/null 2>"${RG1_UDP_BEFORE}.identity.err"; then
		RG1_UDP_READY=false
		RG1_UDP_REASON="UDP sender restarted while verifying the synced standby session"
		return 2
	fi
	if ! python3 "${SCRIPT_DIR}/udp_session_probe.py" baseline "$RG1_UDP_BEFORE" >/dev/null 2>"${RG1_UDP_BEFORE}.err"; then
		RG1_UDP_READY=false
		RG1_UDP_REASON="$(<"${RG1_UDP_BEFORE}.err")"
		[[ -n "$RG1_UDP_REASON" ]] || RG1_UDP_REASON="immediate pre-move UDP baseline has no replies"
		return 2
	fi
	RG1_UDP_READY=true
}

ha_rg1_udp_after_landing() {
	if [[ "$RG1_UDP_STARTED" != true || "$RG1_UDP_READY" != true ]]; then return 2; fi
	if ! ha_udp_probe_snapshot "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" "$RG1_UDP_AFTER_LANDING"; then
		RG1_UDP_READY=false
		RG1_UDP_REASON="post-landing UDP probe checkpoint was unavailable"
		return 2
	fi
}


ha_rg1_udp_finish() {
	if [[ "$RG1_UDP_STARTED" != true ]]; then return 2; fi
	local captured=true
	if ! ha_udp_probe_snapshot "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" "$RG1_UDP_AFTER"; then
		captured=false
		RG1_UDP_REASON="post-window UDP probe snapshot was unavailable"
	fi
	if [[ "$captured" == true && "$RG1_UDP_READY" == true ]]; then
		local query_err="${HA_CAPTURE_DIR}/rg1-udp-session-final.err" why
		if ! RG1_UDP_SESSION_AFTER=$(ha_udp_probe_session_id "$FW0" "$RG1_UDP_AFTER" \
			"${HA_CAPTURE_DIR}/rg1-udp-session-final.txt" 2>"$query_err"); then
			why="$(tr -s '\n' ' ' <"$query_err" 2>/dev/null)"
			why="${why% }"
			captured=false
			RG1_UDP_READY=false
			RG1_UDP_REASON="final post-window UDP Session ID query on primary/fw0 failed${why:+: $why}"
		fi
	fi
	ha_udp_probe_stop "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR"
	RG1_UDP_STARTED=false
	[[ "$captured" == true ]]
}
ha_ensure_capture_dir() {
	mkdir -p "$HA_CAPTURE_DIR"
}

# Capture the actual CLI output with an identity line the shared pure
# predicate verifies before any summary/interface parser consumes it.
ha_capture_cli() {
	local node="$1" command="$2" slice="$3" phase="$4" node_id="$5" rg="$6" path="$7"
	ha_ensure_capture_dir || return 2
	printf 'HA capture identity: slice=%s phase=%s node=%s rg=%s\n' \
		"$slice" "$phase" "$node_id" "$rg" >"$path" || return 2
	if ! incus exec "$node" -- cli -c "$command" >>"$path" 2>&1; then
		printf 'CLI capture failed: %s phase=%s node=%s rg=%s\n' "$command" "$phase" "$node_id" "$rg" >&2
		return 2
	fi
	if ! ha_snapshot_identity_verdict "$path" "$slice" "$phase" "$node_id" "$rg"; then
		return 2
	fi
}

ha_capture_rg1_node() {
	local phase="$1" node_id="$2" node="$3" base
	base="${HA_CAPTURE_DIR}/manual-rg1-failback-${phase}-${node_id}-rg1"
	RG1_STATS["${phase}:${node_id}"]="${base}.stats"
	RG1_INTERFACES["${phase}:${node_id}"]="${base}.interfaces"
	RG1_STATUS["${phase}:${node_id}"]="${base}.status"
	local result=0
	if ! ha_capture_cli "$node" 'show chassis cluster data-plane statistics' \
		manual-rg1-failback "$phase" "$node_id" 1 "${RG1_STATS["${phase}:${node_id}"]}"; then
		result=2
	fi
	if ! ha_capture_cli "$node" 'show chassis cluster data-plane interfaces' \
		manual-rg1-failback "$phase" "$node_id" 1 "${RG1_INTERFACES["${phase}:${node_id}"]}"; then
		result=2
	fi
	if ! ha_capture_cli "$node" 'show chassis cluster status' \
		manual-rg1-failback "$phase" "$node_id" 1 "${RG1_STATUS["${phase}:${node_id}"]}"; then
		result=2
	fi
	return "$result"
}

# #18681: capture `show security flow statistics` bracketed by xpfd's own
# systemd identity (`MainPID`, `ExecMainStartTimestamp`, `InvocationID`) in a
# single VM exec. If xpfd restarts during the read or either query fails,
# remove the capture so Group 1d scores VOID without blinding Groups 1a-8.
ha_capture_rg1_flowstats_node() {
	local phase="$1" node_id="$2" node="$3" base path raw rc=0
	base="${HA_CAPTURE_DIR}/manual-rg1-failback-${phase}-${node_id}-rg1"
	path="${base}.flowstats"
	RG1_FLOWSTATS["${phase}:${node_id}"]="$path"
	rm -f "$path"
	ha_ensure_capture_dir || return 2
	if raw=$(incus exec "$node" -- sh -c '
		pre=$(systemctl show -p MainPID -p ExecMainStartTimestamp -p InvocationID xpfd 2>/dev/null) || exit 11
		flow=$(cli -c "show security flow statistics" 2>&1) || exit 12
		post=$(systemctl show -p MainPID -p ExecMainStartTimestamp -p InvocationID xpfd 2>/dev/null) || exit 13
		[ "$pre" = "$post" ] || exit 14
		printf "%s\n---XPFD-IDENTITY---\n%s\n" "$flow" "$post"
	' </dev/null 2>&1); then
		:
	else
		rc=$?
		printf 'flowstats/xpfd capture failed (rc=%s): phase=%s node=%s rg=1\n' "$rc" "$phase" "$node_id" >&2
		return 2
	fi
	if ! ha_write_flowstats_snapshot "$path" manual-rg1-failback "$phase" "$node_id" 1 "$raw"; then
		rm -f "$path"
		return 2
	fi
	if ! ha_snapshot_identity_verdict "$path" manual-rg1-failback "$phase" "$node_id" 1; then
		rm -f "$path"
		return 2
	fi
	return 0
}

ha_capture_rg1_pair() {
	local phase="$1" result=0
	if ! ha_capture_rg1_node "$phase" node0 "$FW0"; then result=2; fi
	if ! ha_capture_rg1_node "$phase" node1 "$FW1"; then result=2; fi
	case "$phase" in
	phase-pre|phase-post)
		# #18681: GlobalCtrHostInboundDeny is refreshed at xpfd's 1 s status
		# poll (`syncBPFCountersLocked`), so wait >1 poll at phase-post after
		# the data-plane statistics capture before reading flow statistics.
		if [[ "$phase" == phase-post ]] && (( 10#$RG1_FLOWSTATS_POLL_SETTLE_SEC > 0 )); then
			sleep "$RG1_FLOWSTATS_POLL_SETTLE_SEC"
		fi
		ha_capture_rg1_flowstats_node "$phase" node0 "$FW0" || true
		ha_capture_rg1_flowstats_node "$phase" node1 "$FW1" || true
		;;
	esac
	return "$result"
}

ha_capture_rg1_status_pair() {
	local phase="$1" result=0
	RG1_STATUS["${phase}:node0"]="${HA_CAPTURE_DIR}/manual-rg1-failback-${phase}-node0-rg1.status"
	RG1_STATUS["${phase}:node1"]="${HA_CAPTURE_DIR}/manual-rg1-failback-${phase}-node1-rg1.status"
	if ! ha_capture_cli "$FW0" 'show chassis cluster status' \
		manual-rg1-failback "$phase" node0 1 "${RG1_STATUS["${phase}:node0"]}"; then
		result=2
	fi
	if ! ha_capture_cli "$FW1" 'show chassis cluster status' \
		manual-rg1-failback "$phase" node1 1 "${RG1_STATUS["${phase}:node1"]}"; then
		result=2
	fi
	return "$result"
}

ha_capture_rg1_sample_node() {
	local phase="$1" node_id="$2" node="$3" base
	base="${HA_CAPTURE_DIR}/manual-rg1-failback-${phase}-${node_id}-rg1"
	RG1_SAMPLE_STATS["${phase}:${node_id}"]="${base}.stats"
	RG1_SAMPLE_INTERFACES["${phase}:${node_id}"]="${base}.interfaces"
	local result=0
	if ! ha_capture_cli "$node" 'show chassis cluster data-plane statistics' \
		manual-rg1-failback "$phase" "$node_id" 1 "${RG1_SAMPLE_STATS["${phase}:${node_id}"]}"; then
		result=2
	fi
	if ! ha_capture_cli "$node" 'show chassis cluster data-plane interfaces' \
		manual-rg1-failback "$phase" "$node_id" 1 "${RG1_SAMPLE_INTERFACES["${phase}:${node_id}"]}"; then
		result=2
	fi
	return "$result"
}

ha_capture_rg1_sample_pair() {
	local phase="$1" result=0
	if ! ha_capture_rg1_sample_node "$phase" node0 "$FW0"; then result=2; fi
	if ! ha_capture_rg1_sample_node "$phase" node1 "$FW1"; then result=2; fi
	return "$result"
}

ha_rg1_owner_verdict() {
	local expected_node="$1" phase="$2"
	ha_rg_owner_verdict "$expected_node" 1 "$phase" \
		"${RG1_STATUS["${phase}:node0"]}" "${RG1_STATUS["${phase}:node1"]}"
}

ha_capture_sync_stats() {
	local label="$1" node_id="$2" node="$3" path
	path="${HA_CAPTURE_DIR}/sync-${label}-${node_id}.stats"
	if ! ha_capture_cli "$node" 'show chassis cluster data-plane statistics' \
		session-sync-idle "$label" "$node_id" all "$path"; then
		return 2
	fi
	printf '%s\n' "$path"
}

ha_capture_session_delta_loss_probe() {
	local label="$1" node_id="$2" node="$3" baseline_token="$4" path command
	path="${HA_CAPTURE_DIR}/sync-loss-${label}-${node_id}.stats"
	if [[ -z "$baseline_token" ]]; then
		command='show chassis cluster data-plane statistics loss-baseline'
	else
		command="show chassis cluster data-plane statistics loss-since ${baseline_token}"
	fi
	if ! ha_capture_cli "$node" "$command" session-sync-loss "$label" "$node_id" all "$path"; then
		return 2
	fi
	printf '%s\n' "$path"
}

ha_sync_idle_streak_step() {
	local stable="$1" sample_status="$2" required="$3" next
	if [[ ! "$stable" =~ ^[0-9]+$ || ! "$required" =~ ^[1-9][0-9]*$ ]]; then
		printf 'invalid session-sync stable-streak arguments\n' >&2
		return 2
	fi
	case "$sample_status" in
	0) next=$((stable + 1)) ;;
	1) next=0 ;;
	2) printf '%s\n' "$stable"; return 2 ;;
	*) printf 'invalid session-sync sample verdict: %s\n' "$sample_status" >&2; return 2 ;;
	esac
	printf '%s\n' "$next"
	(( next >= required ))
}

ha_sync_idle_timeout_verdict() {
	local stable="$1" required="$2"
	if [[ ! "$stable" =~ ^[0-9]+$ || ! "$required" =~ ^[1-9][0-9]*$ ]]; then
		printf 'invalid session-sync timeout arguments\n' >&2
		return 2
	fi
	if (( stable >= required )); then
		return 0
	fi
	printf 'session sync failed to reach %s consecutive idle samples (observed %s)\n' "$required" "$stable" >&2
	return 1
}

# #18632/#18635: idle = N paired fresh helper-measured SOURCE and TARGET
# status projections at an unchanged floor, with no create outstanding beyond
# that floor and nothing pending at those reads, followed by one more fresh
# projection from both endpoints. Go publication counters are not freshness
# proof. N is SESSION_SYNC_IDLE_STABLE_SAMPLES; timeout is SESSION_SYNC_IDLE_TIMEOUT.
ha_wait_for_session_sync_idle() {
	local label="$1" source_id="$2" source_node="$3" target_id="$4" target_node="$5"
	local attempt stable=0 source_path target_path loss_path rc wait_started="$SECONDS"
	local baseline_sent="" baseline_received="" baseline_dropped=""
	local baseline_event_stream_lost baseline_event_stream_lost_token
	local last_source_measurement_sequence="" last_target_measurement_sequence=""
	local final_source_confirmation_measurement_sequence="" final_target_confirmation_measurement_sequence=""
	local baseline_next_sent baseline_next_received baseline_next_dropped
	local baseline_next_source_measurement_sequence baseline_next_target_measurement_sequence

	# This is the immutable wait-start loss epoch. The final confirmation asks
	# the helper to evaluate this token on a fresh round trip; manager cache
	# publishers and held ordinary status projections are never proof.
	if ! loss_path="$(ha_capture_session_delta_loss_probe "${label}-baseline" "$source_id" "$source_node" "")" ||
		! baseline_event_stream_lost_token="$(ha_session_delta_loss_baseline_token "$loss_path")" ||
		! baseline_event_stream_lost="$(ha_status_summary_value "$loss_path" "Event stream HA session delta lost total")"; then
		void "${label}: helper loss baseline unavailable or malformed (${source_id}->${target_id})"
		return 2
	fi

	for ((attempt = 1; attempt <= SESSION_SYNC_IDLE_TIMEOUT; attempt++)); do
		# #18632: TARGET first, then source. A create the target counted
		# as received is counted as sent right after its enqueue, so this
		# later source read includes it and sent - received reads high.
		if ! target_path="$(ha_capture_sync_stats "${label}-${attempt}" "$target_id" "$target_node")"; then
			void "${label}: session sync CLI capture unavailable (${source_id}->${target_id})"
			return 2
		fi
		if ! source_path="$(ha_capture_sync_stats "${label}-${attempt}" "$source_id" "$source_node")"; then
			void "${label}: session sync CLI capture unavailable (${source_id}->${target_id})"
			return 2
		fi
		# The helper evaluates the entire window from the original baseline on
		# this fresh request. The ordinary status files remain sync-count evidence.
		if ! loss_path="$(ha_capture_session_delta_loss_probe "${label}-${attempt}" "$source_id" "$source_node" "$baseline_event_stream_lost_token")"; then
			void "${label}: helper loss-since query unavailable (${source_id}->${target_id})"
			return 2
		fi
		local event_stream_lost_since
		if ! event_stream_lost_since="$(ha_session_delta_loss_since_value "$loss_path")"; then
			void "${label}: helper loss-since response malformed (${source_id}->${target_id})"
			return 2
		fi
		if ! baseline_next_sent="$(ha_sync_stats_value "$source_path" "Session create" sent)" ||
			! baseline_next_received="$(ha_sync_stats_value "$target_path" "Session create" received)" ||
			! baseline_next_dropped="$(ha_status_summary_value "$source_path" "Session delta dropped")" ||
			! baseline_next_source_measurement_sequence="$(ha_status_summary_value "$source_path" "Helper status measurement sequence")" ||
			! baseline_next_target_measurement_sequence="$(ha_status_summary_value "$target_path" "Helper status measurement sequence")"; then
			void "${label}: session sync statistics malformed (${source_id}->${target_id})"
			return 2
		fi
		if [[ ! "$baseline_next_source_measurement_sequence" =~ ^[0-9]+$ ||
			! "$baseline_next_target_measurement_sequence" =~ ^[0-9]+$ ]]; then
			void "${label}: helper status measurement sequence malformed (${source_id}->${target_id})"
			return 2
		fi
		local source_measurement_fresh=1 target_measurement_fresh=1
		if [[ -n "$last_source_measurement_sequence" ]]; then
			if ha_u64_less "$baseline_next_source_measurement_sequence" "$last_source_measurement_sequence"; then
				stable=0
				final_source_confirmation_measurement_sequence=""
				source_measurement_fresh=0
			fi
			if ha_u64_less "$baseline_next_target_measurement_sequence" "$last_target_measurement_sequence"; then
				stable=0
				final_target_confirmation_measurement_sequence=""
				target_measurement_fresh=0
			fi
			if ha_u64_equal "$baseline_next_source_measurement_sequence" "$last_source_measurement_sequence"; then
				source_measurement_fresh=0
			fi
			if ha_u64_equal "$baseline_next_target_measurement_sequence" "$last_target_measurement_sequence"; then
				target_measurement_fresh=0
			fi
		fi
		last_source_measurement_sequence="$baseline_next_source_measurement_sequence"
		last_target_measurement_sequence="$baseline_next_target_measurement_sequence"
		if ha_session_sync_idle_sample "$source_id" "$target_id" "$source_path" "$target_path" "$baseline_sent" "$baseline_received" "$baseline_dropped" "$baseline_event_stream_lost" "$event_stream_lost_since"; then
			if (( source_measurement_fresh == 0 || target_measurement_fresh == 0 )); then
				final_source_confirmation_measurement_sequence=""
				final_target_confirmation_measurement_sequence=""
				printf 'session sync %s->%s cached helper status measurement sequence did not advance (source fresh=%s target fresh=%s)\n' \
					"$source_id" "$target_id" "$source_measurement_fresh" "$target_measurement_fresh" >&2
			else
				if (( stable < SESSION_SYNC_IDLE_STABLE_SAMPLES )); then
					stable=$((stable + 1))
				fi
				if (( stable >= SESSION_SYNC_IDLE_STABLE_SAMPLES )); then
					if [[ -z "$final_source_confirmation_measurement_sequence" ||
						-z "$final_target_confirmation_measurement_sequence" ]]; then
						final_source_confirmation_measurement_sequence="$baseline_next_source_measurement_sequence"
						final_target_confirmation_measurement_sequence="$baseline_next_target_measurement_sequence"
					elif ha_u64_greater "$baseline_next_source_measurement_sequence" "$final_source_confirmation_measurement_sequence" &&
						ha_u64_greater "$baseline_next_target_measurement_sequence" "$final_target_confirmation_measurement_sequence"; then
						# Only the helper-side since-baseline answer can close the
						# window; issue this round trip after the stable wait ends.
						if ! loss_path="$(ha_capture_session_delta_loss_probe "${label}-confirmation" "$source_id" "$source_node" "$baseline_event_stream_lost_token")"; then
							void "${label}: helper loss confirmation unavailable (${source_id}->${target_id})"
							return 2
						fi
						if ! event_stream_lost_since="$(ha_session_delta_loss_since_value "$loss_path")"; then
							void "${label}: helper loss confirmation malformed (${source_id}->${target_id})"
							return 2
						fi
						if ha_u64_greater "$event_stream_lost_since" 0; then
							printf 'session sync %s->%s final helper confirmation reports %s HA event-stream session delta loss since baseline total=%s\n' \
								"$source_id" "$target_id" "$event_stream_lost_since" "$baseline_event_stream_lost" >&2
							stable=0
							final_source_confirmation_measurement_sequence=""
							final_target_confirmation_measurement_sequence=""
						else
							pass "${label}: session sync idle (${source_id}->${target_id}, ${stable} samples at the floor)"
							return 0
						fi
					fi
				fi
			fi
		else
			rc=$?
			case "$rc" in
			1)
				if ha_u64_greater "$event_stream_lost_since" 0; then stable=0; fi
				final_source_confirmation_measurement_sequence=""
				final_target_confirmation_measurement_sequence=""
				if [[ -z "$baseline_sent" ]]; then
					baseline_sent="$baseline_next_sent"
					baseline_received="$baseline_next_received"
					baseline_dropped="$baseline_next_dropped"
				fi
				;;
			4|3)
				stable=0
				final_source_confirmation_measurement_sequence=""
				final_target_confirmation_measurement_sequence=""
				baseline_sent="$baseline_next_sent"
				baseline_received="$baseline_next_received"
				baseline_dropped="$baseline_next_dropped"
				;;
			2)
				void "${label}: session sync statistics malformed (${source_id}->${target_id})"
				return 2
				;;
			*)
				void "${label}: session sync sample verdict ${rc} unknown (${source_id}->${target_id})"
				return 2
				;;
			esac
		fi
		sleep 1
	done
	fail "${label}: session sync did not become idle within ${SESSION_SYNC_IDLE_TIMEOUT} attempts ($((SECONDS - wait_started))s; ${stable} of ${SESSION_SYNC_IDLE_STABLE_SAMPLES} samples at the floor) (${source_id}->${target_id})"
	return 1
}

ha_emit_verdict() {
	local label="$1" result reason
	shift
	if result=$("$@" 2>&1); then
		pass "$label"
	else
		local status=$?
		case "$status" in
		1) fail "$label${result:+: ${result}}" ;;
		2) void "$label${result:+: ${result}}" ;;
		*) void "$label: helper returned unexpected status ${status}${result:+: ${result}}" ;;
		esac
	fi
}

# #19069: emit a COST-capped verdict for lossless transition-cost counters
# (e.g. Group 8b Direct TX no-frame copy-path fallback). Status 0 -> PASS,
# status 1 -> COST (counted as passed, recorded as cells_cost, judged
# master-relative), status 2/other -> VOID (fail-closed on blind evidence).
ha_emit_cost_verdict() {
	local label="$1" result
	shift
	if result=$("$@" 2>&1); then
		pass "$label"
	else
		local status=$?
		case "$status" in
		1) cost "$label${result:+: ${result}}" ;;
		2) void "$label${result:+: ${result}}" ;;
		*) void "$label: helper returned unexpected status ${status}${result:+: ${result}}" ;;
		esac
	fi
}

ha_target_reachability_cell() {
	local label="$1" ping_output ping_rc tcp_output="" tcp_rc=125 rc
	if ping_output=$(incus exec "$CLUSTER_LAN_HOST" -- ping -c 3 -W 1 "$IPERF_TARGET" 2>&1); then
		ping_rc=0
	else
		ping_rc=$?
	fi
	if ha_ping_reply_verdict "$ping_rc" "$ping_output"; then
		pass "${label}: iperf target reachable by ping (${IPERF_TARGET})"
		return 0
	else
		rc=$?
	fi
	if (( rc == 2 )); then
		void "${label}: iperf target ping capture unavailable (${IPERF_TARGET})"
		return 2
	fi
	if tcp_output=$(incus exec "$CLUSTER_LAN_HOST" -- \
		timeout 3 bash -lc "echo > /dev/tcp/${IPERF_TARGET}/5201" 2>&1); then
		tcp_rc=0
	else
		tcp_rc=$?
	fi
	if ha_target_reachability_verdict "$ping_rc" "$ping_output" "$tcp_rc" "$tcp_output"; then
		pass "${label}: iperf target reachable by TCP fallback at ${IPERF_TARGET}:5201"
	else
		rc=$?
		if (( rc == 1 )); then
			fail "${label}: iperf target ping and TCP fallback failed (${IPERF_TARGET}:5201)"
		else
			void "${label}: iperf target ping/TCP capture unavailable (${IPERF_TARGET}:5201)"
		fi
		return "$rc"
	fi
}

ha_external_ping_capture() {
	local family="$1" target="$2"
	if [[ "$family" == 6 ]]; then
		if HA_EXTERNAL_OUTPUT=$(incus exec "$CLUSTER_LAN_HOST" -- \
			ping -6 -c "$EXTERNAL_PING_COUNT" -W 1 "$target" 2>&1); then
			HA_EXTERNAL_RC=0
		else
			HA_EXTERNAL_RC=$?
		fi
	else
		if HA_EXTERNAL_OUTPUT=$(incus exec "$CLUSTER_LAN_HOST" -- \
			ping -c "$EXTERNAL_PING_COUNT" -W 1 "$target" 2>&1); then
			HA_EXTERNAL_RC=0
		else
			HA_EXTERNAL_RC=$?
		fi
	fi
}

ha_external_sweep() {
	local label="$1" v4_rc v4_output v6_rc v6_output v4_status
	if ! main_iperf_running; then
		void "${label}: external reachability window lacked the main iperf load (IPv4)"
		void "${label}: external reachability window lacked the main iperf load (IPv6)"
		return
	fi
	ha_external_ping_capture 4 "$EXTERNAL_V4_TARGET"
	v4_rc="$HA_EXTERNAL_RC"
	v4_output="$HA_EXTERNAL_OUTPUT"
	if ! main_iperf_running; then
		void "${label}: external reachability window lost the main iperf load (IPv4)"
		void "${label}: external reachability window lost the main iperf load (IPv6)"
		return
	fi
	ha_external_ping_capture 6 "$EXTERNAL_V6_TARGET"
	v6_rc="$HA_EXTERNAL_RC"
	v6_output="$HA_EXTERNAL_OUTPUT"
	if ! main_iperf_running; then
		void "${label}: external reachability window lost the main iperf load (IPv4)"
		void "${label}: external reachability window lost the main iperf load (IPv6)"
		return
	fi
	# #18558: only a FAILING IPv4 sweep pays for the claim probe (about 3 s,
	# after both pings so it never delays them), and only a foreign claimant
	# converts that FAIL to VOID; see ha_external_ping_claim_verdict.
	HA_WAN_CLAIM_STATUS=""
	HA_WAN_CLAIM_REASON=""
	if ha_external_ping_verdict "$v4_rc" "$v4_output" >/dev/null 2>&1; then
		v4_status=0
	else
		v4_status=$?
	fi
	if (( v4_status == 1 )); then
		ha_wan_claim_check "${CLUSTER_CONF:-}" "$WAN_VIP4" "$WAN_GW4" "$FW0" "$FW1"
		info "#18558 WAN address claim check (${WAN_VIP4}): status ${HA_WAN_CLAIM_STATUS}${HA_WAN_CLAIM_REASON:+: ${HA_WAN_CLAIM_REASON}}"
	fi
	ha_emit_verdict "${label}: external IPv4 ${EXTERNAL_V4_TARGET}" \
		ha_external_ping_claim_verdict "$v4_rc" "$v4_output" \
		"$HA_WAN_CLAIM_STATUS" "$HA_WAN_CLAIM_REASON"
	ha_emit_verdict "${label}: external IPv6 ${EXTERNAL_V6_TARGET}" \
		ha_external_ping_verdict "$v6_rc" "$v6_output"
}

ha_preflight_json_metrics() {
	local log="${HA_CAPTURE_DIR}/pre-failover.jsonl"
	local metrics="${HA_CAPTURE_DIR}/pre-failover.metrics.json"
	local gate_error="${HA_CAPTURE_DIR}/pre-failover.gate.err"
	local producer_error="${HA_CAPTURE_DIR}/pre-failover.producer.err"
	local recent_error="${HA_CAPTURE_DIR}/pre-failover.recent.err"
	local gate_output reason recent_value result=0
	local avg_gbps zero_intervals_total stream_zero_intervals_total zero_streams_total
	local stream_zero_intervals_outside_events_total zero_streams_outside_events_total
	local retransmits collapse_detected collapse_reason completed observed_end_sec full_interval_count
	if ! incus exec "$CLUSTER_LAN_HOST" -- cat /tmp/iperf3-failover.log >"$log" 2>/dev/null; then
		void "pre-failover observation: aggregate zero-interval evidence unavailable"
		void "pre-failover observation: per-stream zero-interval evidence unavailable"
		void "pre-failover observation: recent dead-stream evidence unavailable"
		return 2
	fi
	if ! python3 "${SCRIPT_DIR}/../../scripts/iperf-json-metrics.py" \
		"$log" >"$metrics" 2>"$producer_error"; then
		printf '{"ok":false,"error":"metrics_parse_failed"}\n' >"$metrics"
	fi
	if gate_output=$(ha_metrics_gate "$metrics" 2>"$gate_error"); then
		eval "$gate_output"
	else
		reason=$(<"$gate_error")
		void "pre-failover observation: aggregate zero-interval evidence unavailable: ${reason:-ha_metrics_gate rejected metrics}"
		void "pre-failover observation: per-stream zero-interval evidence unavailable: ${reason:-ha_metrics_gate rejected metrics}"
		void "pre-failover observation: recent dead-stream evidence unavailable: ${reason:-ha_metrics_gate rejected metrics}"
		return 2
	fi
	if recent_value=$(ha_recent_interval_metric "$log" "$PRE_FAILOVER_OBSERVE" zero_intervals "$IPERF_STREAMS" 2>"$recent_error"); then
		ha_emit_verdict "pre-failover aggregate zero intervals (${recent_value}, limit ${MAX_PREFLIGHT_ZERO_INTERVALS})" \
			ha_counter_at_most_verdict "$recent_value" "$MAX_PREFLIGHT_ZERO_INTERVALS" "aggregate zero intervals"
	else
		reason=$(<"$recent_error")
		void "pre-failover observation: aggregate zero-interval evidence unavailable: ${reason:-recent JSON window rejected}"
		result=2
	fi
	if recent_value=$(ha_recent_interval_metric "$log" "$PRE_FAILOVER_OBSERVE" stream_zero_intervals "$IPERF_STREAMS" 2>"$recent_error"); then
		ha_emit_verdict "pre-failover per-stream zero intervals (${recent_value}, limit ${MAX_PREFLIGHT_STREAM_ZERO_INTERVALS})" \
			ha_counter_at_most_verdict "$recent_value" "$MAX_PREFLIGHT_STREAM_ZERO_INTERVALS" "per-stream zero intervals"
	else
		reason=$(<"$recent_error")
		void "pre-failover observation: per-stream zero-interval evidence unavailable: ${reason:-recent JSON window rejected}"
		result=2
	fi
	if recent_value=$(ha_recent_interval_metric "$log" 1 dead_streams "$IPERF_STREAMS" 2>"$recent_error"); then
		ha_emit_verdict "pre-failover recent dead streams (${recent_value}, limit 0)" \
			ha_counter_at_most_verdict "$recent_value" 0 "recent dead streams"
	else
		reason=$(<"$recent_error")
		void "pre-failover observation: recent dead-stream evidence unavailable: ${reason:-recent JSON window rejected}"
		result=2
	fi
	return "$result"
}

ha_pre_failover_observation() {
	local second alive=true preflight_rc
	info "observing same-load traffic for ${PRE_FAILOVER_OBSERVE}s before crash"
	for ((second = 1; second <= PRE_FAILOVER_OBSERVE; second++)); do
		sleep 1
		if ! main_iperf_running; then
			alive=false
		fi
	done
	if $alive; then
		if ha_preflight_json_metrics; then
			:
		else
			preflight_rc=$?
			if (( preflight_rc != 2 )); then
				void "pre-failover observation: metrics helper returned unexpected status ${preflight_rc}"
			fi
		fi
		ha_external_sweep "pre-failure steady"
	else
		void "pre-failover observation: main iperf client did not remain alive for ${PRE_FAILOVER_OBSERVE}s"
		void "pre-failover observation: aggregate zero-interval evidence unavailable"
		void "pre-failover observation: per-stream zero-interval evidence unavailable"
		void "pre-failover observation: recent dead-stream evidence unavailable"
		ha_external_sweep "pre-failure steady"
	fi
}

ha_recent_dead_streams_cell() {
	local label="$1"
	local log="${HA_CAPTURE_DIR}/recent-${label//[^[:alnum:]]/-}.jsonl"
	local metrics="${HA_CAPTURE_DIR}/recent-${label//[^[:alnum:]]/-}.metrics.json"
	local gate_error="${HA_CAPTURE_DIR}/recent-${label//[^[:alnum:]]/-}.gate.err"
	local parser_error="${HA_CAPTURE_DIR}/recent-${label//[^[:alnum:]]/-}.parser.err"
	local gate_output reason dead_streams
	local avg_gbps zero_intervals_total stream_zero_intervals_total zero_streams_total
	local stream_zero_intervals_outside_events_total zero_streams_outside_events_total
	local retransmits collapse_detected collapse_reason completed observed_end_sec full_interval_count
	if ! main_iperf_running; then
		void "${label}: recent dead-stream window lacked the main iperf load"
		return
	fi
	if ! incus exec "$CLUSTER_LAN_HOST" -- cat /tmp/iperf3-failover.log >"$log" 2>/dev/null; then
		void "${label}: recent dead-stream evidence unavailable (JSON log capture failed)"
		return
	fi
	if ! python3 "${SCRIPT_DIR}/../../scripts/iperf-json-metrics.py" \
		"$log" >"$metrics" 2>"$parser_error"; then
		printf '{"ok":false,"error":"metrics_parse_failed"}\n' >"$metrics"
	fi
	if gate_output=$(ha_metrics_gate "$metrics" 2>"$gate_error"); then
		eval "$gate_output"
	else
		reason=$(<"$gate_error")
		void "${label}: recent dead-stream evidence unavailable: ${reason:-ha_metrics_gate rejected metrics}"
		return
	fi
	if ! main_iperf_running; then
		void "${label}: recent dead-stream window did not remain under the main iperf load"
		return
	fi
	if dead_streams=$(ha_recent_interval_metric "$log" 1 dead_streams "$IPERF_STREAMS" 2>"$parser_error"); then
		if main_iperf_running; then
			ha_emit_verdict "${label}: recent dead streams (${dead_streams}, limit 0)" \
				ha_counter_at_most_verdict "$dead_streams" 0 "recent dead streams"
		else
			void "${label}: recent dead-stream window did not remain under the main iperf load"
		fi
	else
		reason=$(<"$parser_error")
		void "${label}: recent dead-stream evidence unavailable: ${reason:-recent JSON window rejected}"
	fi
}

ha_rg1_owner_status_cell() {
	local expected_node="$1" phase="$2" label="$3" result status
	if result=$(ha_rg1_owner_verdict "$expected_node" "$phase" 2>&1); then
		pass "$label"
		return 0
	else
		status=$?
	fi
	case "$status" in
	1) fail "$label${result:+: ${result}}" ;;
	2) void "$label${result:+: ${result}}" ;;
	*) void "$label: owner helper returned unexpected status ${status}${result:+: ${result}}" ;;
	esac
	return "$status"
}

ha_wait_rg1_owner() {
	local expected_node="$1" deadline="$2" start attempt=1 phase reason status
	local saw_valid=false
	start=$(date +%s)
	while :; do
		phase=$(printf 'owner-poll-%02d' "$attempt")
		if ha_capture_rg1_status_pair "$phase"; then
			if reason=$(ha_rg1_owner_verdict "$expected_node" "$phase" 2>&1); then
				pass "manual RG1 failback settled on ${expected_node} (both node status queries, ${phase})"
				RG1_FAILBACK_SETTLED=true
				RG1_FAILBACK_ELAPSED=$(($(date +%s) - start))
				return 0
			else
				status=$?
				if (( status == 1 )); then
					saw_valid=true
					info "RG1 owner not settled at ${phase}: ${reason}"
				else
					info "RG1 owner poll is blind at ${phase}: ${reason}"
				fi
			fi
		else
			info "RG1 owner poll status capture unavailable at ${phase}"
		fi
		if (( $(date +%s) - start >= deadline )); then
			break
		fi
		sleep 1
		attempt=$((attempt + 1))
	done
	if $saw_valid; then
		fail "manual RG1 failback did not settle on ${expected_node} within ${deadline}s"
		return 1
	fi
	void "manual RG1 failback owner evidence unavailable for the full ${deadline}s deadline"
	return 2
}

ha_emit_diagnostic_verdict() {
	local label="$1" result status
	shift
	if result=$("$@" 2>&1); then
		pass "$label${result:+: ${result}}"
	else
		status=$?
		case "$status" in
		1) fail "$label${result:+: ${result}}" ;;
		2) void "$label${result:+: ${result}}" ;;
		*) void "$label: helper returned unexpected status ${status}${result:+: ${result}}" ;;
		esac
	fi
}

ha_rg1_mark_groups_void() {
	local reason="$1"
	void "RG1 Group 1a session-miss drops: ${reason}"
	void "RG1 Group 1b raw session-miss floor: ${reason}"
	void "RG1 Group 1c UDP session continuity: ${reason}"
	void "RG1 Group 1d host-inbound denies: ${reason}"
	void "RG1 Group 2 neighbor-miss budget: ${reason}"
	void "RG1 Group 3 route-miss budget: ${reason}"
	void "RG1 Group 4 policy-denied budget: ${reason}"
	void "RG1 Group 5 former-owner WAN TX: ${reason}"
	void "RG1 Group 6 fabric TX vs old-owner churn: ${reason}"
	void "RG1 Group 7 former-owner readiness: ${reason}"
	void "RG1 Group 8a new-owner Kernel RX dropped: ${reason}"
	void "RG1 Group 8b former-owner Direct TX no-frame fb: ${reason}"
	void "RG1 Group 8c transition path: ${reason}"
	void "RG1 Group 8 report-only sampled maxima: ${reason}"
}

ha_rg1_validate_samples() {
	local index phase node
	for ((index = 1; index <= 10; index++)); do
		phase=$(printf 'sample-%02d' "$index")
		for node in node0 node1; do
			if ! ha_snapshot_identity_verdict "${RG1_SAMPLE_STATS["${phase}:${node}"]:-}" \
				manual-rg1-failback "$phase" "$node" 1; then
				return 2
			fi
			if ! ha_snapshot_identity_verdict "${RG1_SAMPLE_INTERFACES["${phase}:${node}"]:-}" \
				manual-rg1-failback "$phase" "$node" 1; then
				return 2
			fi
		done
	done
}

ha_rg1_sampled_counter_delta() {
	if [[ $# -ne 13 ]]; then
		printf 'RG1 sampled counter delta: expected <node> <label> <phase-pre-file> and ten sample files\n' >&2
		return 2
	fi
	local node="$1" label="$2" pre_file="$3" baseline maximum
	local -a args=("$@") samples=("${args[@]:3}")
	if ! ha_snapshot_identity_verdict "$pre_file" manual-rg1-failback phase-pre "$node" 1; then
		return 2
	fi
	if ! baseline=$(ha_status_summary_value "$pre_file" "$label"); then return 2; fi
	if ! maximum=$(ha_sample_window_max manual-rg1-failback 1 "$node" "$label" \
		"${samples[@]}" "$baseline"); then
		return 2
	fi
	ha_nondecreasing_delta "$baseline" "$maximum"
}

ha_rg1_sampled_interface_delta() {
	if [[ $# -ne 14 ]]; then
		printf 'RG1 sampled interface delta: expected <node> <regex> <direction> <phase-pre-file> and ten sample files\n' >&2
		return 2
	fi
	local node="$1" regex="$2" direction="$3" pre_file="$4" baseline maximum
	local -a args=("$@") samples=("${args[@]:4}")
	if ! ha_snapshot_identity_verdict "$pre_file" manual-rg1-failback phase-pre "$node" 1; then
		return 2
	fi
	if ! baseline=$(ha_interface_packets_value "$pre_file" "$regex" "$direction"); then return 2; fi
	if ! maximum=$(ha_sample_window_interface_max manual-rg1-failback 1 "$node" \
		"$regex" "$direction" "${samples[@]}" "$baseline"); then
		return 2
	fi
	ha_nondecreasing_delta "$baseline" "$maximum"
}

ha_rg1_report_sample_max() {
	local label="$1" node="$2" metric="$3" pre_file="$4" result reason baseline sample_max_fn=ha_sample_window_max
	shift 4
	if [[ $# -ne 10 ]]; then
		void "RG1 Group 8 report-only ${label} max unavailable (${node}): expected ten sample files"
		return
	fi
	if ! reason=$(ha_snapshot_identity_verdict "$pre_file" manual-rg1-failback phase-pre "$node" 1 2>&1); then
		void "RG1 Group 8 report-only ${label} max unavailable (${node}): ${reason:-phase-pre snapshot invalid}"
		return
	fi
	if ! baseline=$(ha_status_summary_value "$pre_file" "$metric" 2>&1); then
		void "RG1 Group 8 report-only ${label} max unavailable (${node}): ${baseline:-phase-pre baseline unavailable}"
		return
	fi
	case "$metric" in
	"Pending TX local"|"Outstanding TX") sample_max_fn=ha_sample_window_gauge_max ;;
	esac
	if result=$("$sample_max_fn" manual-rg1-failback 1 "$node" "$metric" "$@" "$baseline" 2>&1); then
		info "RG1 Group 8 report-only ${label} max (${node}): ${result}"
	else
		reason="$result"
		void "RG1 Group 8 report-only ${label} max unavailable (${node}): ${reason}"
	fi
}

ha_rg1_evaluate() {
	local can_measure="$1" reason="$2"
	if [[ "$can_measure" != true ]]; then
		ha_rg1_mark_groups_void "$reason"
		return
	fi

	local group1_misses group1_creates group1_line="" group1_node
	for group1_node in node0 node1; do
		if group1_misses=$(ha_snapshot_counter_delta manual-rg1-failback 1 "$group1_node" "Session misses" \
			phase-pre "${RG1_STATS[phase-pre:${group1_node}]}" phase-post "${RG1_STATS[phase-post:${group1_node}]}" 2>/dev/null) \
			&& group1_creates=$(ha_snapshot_counter_delta manual-rg1-failback 1 "$group1_node" "Session creates" \
			phase-pre "${RG1_STATS[phase-pre:${group1_node}]}" phase-post "${RG1_STATS[phase-post:${group1_node}]}" 2>/dev/null); then
			group1_line+="${group1_line:+ }${group1_node} misses=${group1_misses} creates=${group1_creates}"
		else
			group1_line+="${group1_line:+ }${group1_node} unavailable"
		fi
	done
	info "RG1 Group 1 report-only session counters (phase-pre→phase-post): ${group1_line}"
	ha_emit_verdict "RG1 Group 1a session-miss drops (Screen drops: SYN-first drops of non-SYN TCP session misses, phase-pre→phase-post, both nodes, limit ${MAX_FAILOVER_SESSION_MISS_DROP_DELTA})" \
		ha_pair_counter_budget_verdict "$MAX_FAILOVER_SESSION_MISS_DROP_DELTA" "Screen drops" \
		manual-rg1-failback 1 phase-pre phase-post \
		"${RG1_STATS[phase-pre:node0]}" "${RG1_STATS[phase-pre:node1]}" \
		"${RG1_STATS[phase-post:node0]}" "${RG1_STATS[phase-post:node1]}"
	ha_emit_verdict "RG1 Group 1b raw session-miss floor (Session misses, phase-pre→phase-post, both nodes, limit ${MAX_FAILOVER_RAW_SESSION_MISS_FLOOR})" \
		ha_pair_counter_budget_verdict "$MAX_FAILOVER_RAW_SESSION_MISS_FLOOR" "Session misses" \
		manual-rg1-failback 1 phase-pre phase-post \
		"${RG1_STATS[phase-pre:node0]}" "${RG1_STATS[phase-pre:node1]}" \
		"${RG1_STATS[phase-post:node0]}" "${RG1_STATS[phase-post:node1]}"
	if [[ "$RG1_UDP_READY" == true ]]; then
		ha_emit_diagnostic_verdict "RG1 Group 1c UDP session continuity across the RG1 move (post-landing sequence, stable firewall Session ID)" \
			ha_udp_probe_survival_verdict "$RG1_UDP_BEFORE" "$RG1_UDP_AFTER_LANDING" "$RG1_UDP_AFTER" \
			"$RG1_UDP_SESSION_BEFORE" "$RG1_UDP_SESSION_AFTER"
	else
		void "RG1 Group 1c UDP session continuity: ${RG1_UDP_REASON}"
	fi
	ha_emit_diagnostic_verdict "RG1 Group 1d host-inbound denies (Host-inbound denies: LocalDelivery host-inbound gate, phase-pre→phase-post, both nodes, limit ${MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA})" \
		ha_pair_xpfd_counter_budget_verdict "$MAX_FAILOVER_HOST_INBOUND_DENIED_DELTA" "Host-inbound denies" \
		manual-rg1-failback 1 phase-pre phase-post \
		"${RG1_FLOWSTATS[phase-pre:node0]:-}" "${RG1_FLOWSTATS[phase-pre:node1]:-}" \
		"${RG1_FLOWSTATS[phase-post:node0]:-}" "${RG1_FLOWSTATS[phase-post:node1]:-}"
	ha_emit_verdict "RG1 Group 2 neighbor misses (phase-pre→phase-post, both nodes, limit ${MAX_FAILOVER_NEIGHBOR_MISS_DELTA})" \
		ha_pair_counter_budget_verdict "$MAX_FAILOVER_NEIGHBOR_MISS_DELTA" "Neighbor misses" \
		manual-rg1-failback 1 phase-pre phase-post \
		"${RG1_STATS[phase-pre:node0]}" "${RG1_STATS[phase-pre:node1]}" \
		"${RG1_STATS[phase-post:node0]}" "${RG1_STATS[phase-post:node1]}"
	ha_emit_verdict "RG1 Group 3 route misses (phase-pre→phase-post, both nodes, limit ${MAX_FAILOVER_ROUTE_MISS_DELTA})" \
		ha_pair_counter_budget_verdict "$MAX_FAILOVER_ROUTE_MISS_DELTA" "Route misses" \
		manual-rg1-failback 1 phase-pre phase-post \
		"${RG1_STATS[phase-pre:node0]}" "${RG1_STATS[phase-pre:node1]}" \
		"${RG1_STATS[phase-post:node0]}" "${RG1_STATS[phase-post:node1]}"
	ha_emit_verdict "RG1 Group 4 policy denied packets (phase-pre→phase-post, both nodes, limit ${MAX_FAILOVER_POLICY_DENIED_DELTA})" \
		ha_pair_counter_budget_verdict "$MAX_FAILOVER_POLICY_DENIED_DELTA" "Policy denied packets" \
		manual-rg1-failback 1 phase-pre phase-post \
		"${RG1_STATS[phase-pre:node0]}" "${RG1_STATS[phase-pre:node1]}" \
		"${RG1_STATS[phase-post:node0]}" "${RG1_STATS[phase-post:node1]}"
	ha_emit_verdict "RG1 Group 5 former-owner WAN TX (mid→post, limit ${MAX_STANDBY_WAN_TX_DELTA})" \
		ha_snapshot_interface_budget_verdict "$MAX_STANDBY_WAN_TX_DELTA" \
		"$STANDBY_WAN_IFACE_REGEX" tx "former-owner WAN TX" \
		manual-rg1-failback 1 node1 mid "${RG1_INTERFACES[mid:node1]}" \
		phase-post "${RG1_INTERFACES[phase-post:node1]}"

	local session_delta neighbor_delta route_delta policy_delta old_churn fabric_delta
	local churn_error="${HA_CAPTURE_DIR}/rg1-churn.err" group6_ok=true
	if session_delta=$(ha_snapshot_counter_delta manual-rg1-failback 1 node1 "Session misses" \
		phase-pre "${RG1_STATS[phase-pre:node1]}" phase-post "${RG1_STATS[phase-post:node1]}" 2>"$churn_error") \
		&& neighbor_delta=$(ha_snapshot_counter_delta manual-rg1-failback 1 node1 "Neighbor misses" \
		phase-pre "${RG1_STATS[phase-pre:node1]}" phase-post "${RG1_STATS[phase-post:node1]}" 2>"$churn_error") \
		&& route_delta=$(ha_snapshot_counter_delta manual-rg1-failback 1 node1 "Route misses" \
		phase-pre "${RG1_STATS[phase-pre:node1]}" phase-post "${RG1_STATS[phase-post:node1]}" 2>"$churn_error") \
		&& policy_delta=$(ha_snapshot_counter_delta manual-rg1-failback 1 node1 "Policy denied packets" \
		phase-pre "${RG1_STATS[phase-pre:node1]}" phase-post "${RG1_STATS[phase-post:node1]}" 2>"$churn_error"); then
		old_churn=$((session_delta + neighbor_delta + route_delta + policy_delta))
	else
		reason=$(<"$churn_error")
		void "RG1 Group 6 fabric activity unavailable: old-owner churn evidence is blind: ${reason:-counter delta unavailable}"
		group6_ok=false
	fi
	if [[ "$group6_ok" == true ]]; then
		if fabric_delta=$(ha_snapshot_fabric_tx_delta manual-rg1-failback 1 node1 \
			mid "${RG1_INTERFACES[mid:node1]}" phase-post "${RG1_INTERFACES[phase-post:node1]}" 2>"$churn_error"); then
			ha_emit_diagnostic_verdict "RG1 Group 6 dynamic fabric TX vs old-owner churn (${fabric_delta} packets, churn ${old_churn})" \
				ha_fabric_activity_verdict "$fabric_delta" "$old_churn" "$MIN_FABRIC_TX_DELTA" \
				"$FABRIC_ACTIVITY_TRIGGER_DELTA" "$REQUIRE_FABRIC_ACTIVITY"
		else
			reason=$(<"$churn_error")
			void "RG1 Group 6 dynamic fabric TX unavailable: ${reason:-counter delta unavailable}"
		fi
	fi
	# #18686: the readiness fields (Enabled, Forwarding armed, the HA groups
	# line, Ready bindings) are in the data-plane statistics capture
	# (RG1_STATS), not the cluster-status one (RG1_STATUS). Handed .status,
	# this group was VOID on every run.
	ha_emit_verdict "RG1 Group 7 former-owner readiness on RG1" \
		ha_rg_standby_status_verdict "${RG1_STATS[mid:node1]}" \
		manual-rg1-failback mid node1 1

	local sample_error="${HA_CAPTURE_DIR}/rg1-samples.err"
	local -a node0_stats=() node1_stats=() node0_interfaces=() node1_interfaces=()
	local index phase delta lan_rx old_fabric_tx new_fabric_rx new_wan_tx
	for ((index = 1; index <= 10; index++)); do
		phase=$(printf 'sample-%02d' "$index")
		node0_stats+=("${RG1_SAMPLE_STATS["${phase}:node0"]:-}")
		node1_stats+=("${RG1_SAMPLE_STATS["${phase}:node1"]:-}")
		node0_interfaces+=("${RG1_SAMPLE_INTERFACES["${phase}:node0"]:-}")
		node1_interfaces+=("${RG1_SAMPLE_INTERFACES["${phase}:node1"]:-}")
	done
	if ! ha_rg1_validate_samples 2>"$sample_error"; then
		reason=$(<"$sample_error")
		void "RG1 Group 8a new-owner Kernel RX dropped: required ten-sample evidence unavailable: ${reason}"
		void "RG1 Group 8b former-owner Direct TX no-frame fb: required ten-sample evidence unavailable: ${reason}"
		void "RG1 Group 8c transition path: required ten-sample evidence unavailable: ${reason}"
		void "RG1 Group 8 report-only sampled maxima unavailable: ${reason}"
		return
	fi
	if delta=$(ha_rg1_sampled_counter_delta node0 "Kernel RX dropped" \
		"${RG1_STATS[phase-pre:node0]}" "${node0_stats[@]}" 2>"$sample_error"); then
		ha_emit_verdict "RG1 Group 8a new-owner Kernel RX dropped delta ${delta} (limit ${MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA})" \
			ha_counter_at_most_verdict "$delta" "$MAX_TRANSITION_KERNEL_RX_DROPPED_DELTA" "Kernel RX dropped"
	else
		reason=$(<"$sample_error")
		void "RG1 Group 8a new-owner Kernel RX dropped: ${reason:-counter delta unavailable}"
	fi
	if delta=$(ha_rg1_sampled_counter_delta node1 "Direct TX no-frame fb" \
		"${RG1_STATS[phase-pre:node1]}" "${node1_stats[@]}" 2>"$sample_error"); then
		echo "HARNESS_METRIC: rg1_direct_tx_noframe_fb_delta=${delta}"
		ha_emit_cost_verdict "RG1 Group 8b former-owner Direct TX no-frame fb delta ${delta} (cost limit ${MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA}; copy-path fallback, judged master-relative)" \
			ha_counter_at_most_verdict "$delta" "$MAX_TRANSITION_DIRECT_TX_NOFRAME_DELTA" "Direct TX no-frame fb"
	else
		reason=$(<"$sample_error")
		void "RG1 Group 8b former-owner Direct TX no-frame fb: ${reason:-counter delta unavailable}"
	fi
	if lan_rx=$(ha_rg1_sampled_interface_delta node1 'ge-[0-9]+-0-1' rx \
		"${RG1_INTERFACES[phase-pre:node1]}" "${node1_interfaces[@]}" 2>"$sample_error"); then
		if (( lan_rx < TRANSITION_PATH_TRIGGER_PKTS )); then
			ha_emit_diagnostic_verdict "RG1 Group 8c transition path below-trigger observation (old-owner LAN RX ${lan_rx}, trigger ${TRANSITION_PATH_TRIGGER_PKTS})" \
				ha_transition_path_verdict "$lan_rx" 0 0 0 "$TRANSITION_PATH_TRIGGER_PKTS" \
				"$MIN_FABRIC_TX_DELTA" "$MIN_TRANSITION_FABRIC_RX_DELTA" "$MIN_TRANSITION_WAN_TX_DELTA"
		elif old_fabric_tx=$(ha_rg1_sampled_interface_delta node1 'ge-[0-9]+-0-0' tx \
			"${RG1_INTERFACES[phase-pre:node1]}" "${node1_interfaces[@]}" 2>"$sample_error") \
			&& new_fabric_rx=$(ha_rg1_sampled_interface_delta node0 'ge-[0-9]+-0-0' rx \
			"${RG1_INTERFACES[phase-pre:node0]}" "${node0_interfaces[@]}" 2>"$sample_error") \
			&& new_wan_tx=$(ha_rg1_sampled_interface_delta node0 "$STANDBY_WAN_IFACE_REGEX" tx \
			"${RG1_INTERFACES[phase-pre:node0]}" "${node0_interfaces[@]}" 2>"$sample_error"); then
			ha_emit_diagnostic_verdict "RG1 Group 8c transition path at/above trigger (old LAN RX ${lan_rx}, fabric TX ${old_fabric_tx}, new fabric RX ${new_fabric_rx}, new WAN TX ${new_wan_tx})" \
				ha_transition_path_verdict "$lan_rx" "$old_fabric_tx" "$new_fabric_rx" "$new_wan_tx" \
				"$TRANSITION_PATH_TRIGGER_PKTS" "$MIN_FABRIC_TX_DELTA" \
				"$MIN_TRANSITION_FABRIC_RX_DELTA" "$MIN_TRANSITION_WAN_TX_DELTA"
		else
			reason=$(<"$sample_error")
			void "RG1 Group 8c transition path: ${reason:-sampled path counters unavailable}"
		fi
	else
		reason=$(<"$sample_error")
		void "RG1 Group 8c transition path: ${reason:-old-owner LAN RX evidence unavailable}"
	fi
	ha_rg1_report_sample_max "Pending TX local" node0 "Pending TX local" \
		"${RG1_STATS[phase-pre:node0]}" "${node0_stats[@]}"
	ha_rg1_report_sample_max "Pending TX local" node1 "Pending TX local" \
		"${RG1_STATS[phase-pre:node1]}" "${node1_stats[@]}"
	ha_rg1_report_sample_max "Outstanding TX" node0 "Outstanding TX" \
		"${RG1_STATS[phase-pre:node0]}" "${node0_stats[@]}"
	ha_rg1_report_sample_max "Outstanding TX" node1 "Outstanding TX" \
		"${RG1_STATS[phase-pre:node1]}" "${node1_stats[@]}"
}

# #18559: the reply type of each of H1's planned moves, counted and emitted
# as HARNESS_METRIC lines, so a run on a post-#18559 build that silently fell
# back to the local resign is visible instead of reading like master:
#   transfer   "... (transfer committed)": the make-before-break transfer ran
#   fallback   "Manual failover triggered for redundancy group N (<note>)": a
#              post-#18559 local resign (the request never reached the peer,
#              or the peer also claimed the RG)
#   triggered  the plain local-resign text: a pre-#18559 build, or RG0
#   other      anything else (an error, a refusal)
PLANNED_REPLY_TRANSFER=0
PLANNED_REPLY_FALLBACK=0
PLANNED_REPLY_TRIGGERED=0
PLANNED_REPLY_OTHER=0
# ha_planned_reply_verdict <fallback count>: H1 SCORES the reply types
# (#18559). A planned move whose reply carries a local-resign note ("fallback":
# the transfer request never reached the peer, or the peer also claimed the
# RG), or the OK "no longer primary" reply (the group left by election while
# the request ran), can only come from a build that runs the transfer, and
# that move did not run it, so the planned-move cells did not measure what
# they claim: VOID. A plain "triggered" is a pre-#18559 build (or RG0) and is
# not judged here.
ha_planned_reply_verdict() {
	local fallback="$1"
	if ((fallback > 0)); then
		void "planned moves: ${fallback} untargeted move(s) replied with a local-resign note (peer unreachable, or the peer also primary) or 'no longer primary' on a build that runs the make-before-break transfer; the planned-move cells did not measure the transfer"
	fi
}

# ha_planned_reply_note <rg> <reply text>
ha_planned_reply_note() {
	local rg="$1" text="$2" kind
	case "$text" in
	*"Redundancy group $rg is no longer primary on this node"*)
		# Match BEFORE the generic error arm (#19033): both the peer-owned OK
		# reply and the ownerless codes.Unknown error ("no node reports it
		# primary yet") mean the transfer did not run (the group left by
		# election while the request ran; docs/ha-rg-move-correctness.md).
		# Counted as fallbacks so ha_planned_reply_verdict VOIDs the run.
		kind=fallback
		PLANNED_REPLY_FALLBACK=$((PLANNED_REPLY_FALLBACK + 1))
		;;
	*"rpc error: code = "* | "error:"* | *"ownership of redundancy group $rg changed during the request"*)
		# An error reply before "(transfer committed": the Aborted "ownership
		# changed" text quotes the peer's reply, which can itself say
		# "(transfer committed)", so a transfer-first match would count a move
		# that did not happen as a transfer (#18559 review cycle 3).
		kind=error
		PLANNED_REPLY_OTHER=$((PLANNED_REPLY_OTHER + 1))
		;;
	*"(transfer committed"*)
		kind=transfer
		PLANNED_REPLY_TRANSFER=$((PLANNED_REPLY_TRANSFER + 1))
		;;
	*"Manual failover triggered for redundancy group $rg ("*)
		# Local-resign note (peer unreachable or dual-active): the transfer
		# did not run, so ha_planned_reply_verdict VOIDs the run.
		kind=fallback
		PLANNED_REPLY_FALLBACK=$((PLANNED_REPLY_FALLBACK + 1))
		;;
	*"Manual failover triggered for redundancy group $rg"*)
		kind=triggered
		PLANNED_REPLY_TRIGGERED=$((PLANNED_REPLY_TRIGGERED + 1))
		;;
	*)
		kind=other
		PLANNED_REPLY_OTHER=$((PLANNED_REPLY_OTHER + 1))
		;;
	esac
	info "RG$rg planned-move reply type: $kind"
}

ha_run_rg1_failback_slice() {
	RG1_FAILBACK_SETTLED=false
	local sync_ok=true pre_ok=true pre_capture_ok=true owner_moved=false mid_capture_ok=true
	local mid_owner_ok=true post_capture_ok=true post_owner_ok=true load_ok=true can_measure=true
	local failure_reason="" request_output request_rc index phase sample_error
	info "Manual RG1 failback: isolating fw1/node1→fw0/node0 before RG0/RG2"
	if ! main_iperf_running; then
		load_ok=false
		failure_reason="main iperf process was not alive before phase-pre"
	fi
	if ! ha_wait_for_session_sync_idle "before RG1 failback" node1 "$FW1" node0 "$FW0"; then
		sync_ok=false
		failure_reason="${failure_reason:+${failure_reason}; }RG1 precondition session sync did not pass"
	fi
	if ! main_iperf_running; then
		load_ok=false
		failure_reason="${failure_reason:+${failure_reason}; }main iperf process was not alive at phase-pre"
	fi
	if ! ha_rg1_udp_begin; then
		info "RG1 Group 1c UDP probe unavailable: ${RG1_UDP_REASON}"
	fi
	if ! ha_capture_rg1_pair phase-pre; then
		pre_capture_ok=false
		failure_reason="${failure_reason:+${failure_reason}; }phase-pre capture was blind"
	else
		if ha_rg1_owner_status_cell node1 phase-pre "RG1 phase-pre owner is fw1/node1"; then
			:
		else
			pre_ok=false
			failure_reason="${failure_reason:+${failure_reason}; }phase-pre RG1 owner was not proven as fw1/node1"
		fi
	fi
	# The RG1 move is a planned move of its own: it starts the split (RG1 on
	# node0, RG0/RG2 on node1) that the RG0/RG2 failback ends 20+ s later.
	# Sessions are on both nodes, so any stall at it is a transition cost: the
	# move is scored PASS/COST/FAIL (#18617), anchored at the request AND at
	# the observed landing, because T is integer SECONDS since the iperf
	# launch (up to ~1 s off iperf's clock) and a landing takes 1.3-3 s.
	if [[ "$RG1_UDP_STARTED" == true ]] && ! ha_rg1_udp_before_move; then
		info "RG1 Group 1c UDP probe unavailable at failover boundary: ${RG1_UDP_REASON}"
	fi
	local rg1_request_at=$((SECONDS - iperf_start_seconds))
	if request_output=$(incus exec "$FW1" -- cli -c \
		'request chassis cluster failover redundancy-group 1' 2>&1); then
		request_rc=0
	else
		request_rc=$?
	fi
	info "RG1 failover request returned status ${request_rc}; request text is not ownership proof${request_output:+: ${request_output}}"
	ha_planned_reply_note 1 "$request_output"
	if ha_wait_rg1_owner node0 "$MANUAL_FAILOVER_DEADLINE"; then
		owner_moved=true
		if [[ "$RG1_UDP_STARTED" == true && "$RG1_UDP_READY" == true ]] \
			&& ! ha_rg1_udp_after_landing; then
			info "RG1 Group 1c UDP probe unavailable after owner landing: ${RG1_UDP_REASON}"
		fi
		rg1_move_at_seconds=$rg1_request_at
		rg1_move_landed_at_seconds=$((SECONDS - iperf_start_seconds))
		info "Recorded planned RG1 move at ${rg1_move_at_seconds}s (request) and ${rg1_move_landed_at_seconds}s (landed) after iperf start (split begins)"
	else
		local owner_rc=$?
		if (( owner_rc == 1 )); then
			failure_reason="${failure_reason:+${failure_reason}; }RG1 did not move to fw0/node0"
		else
			failure_reason="${failure_reason:+${failure_reason}; }RG1 owner polling was blind"
		fi
	fi
	if [[ "$owner_moved" == true ]]; then
		if ! main_iperf_running; then
			load_ok=false
			failure_reason="${failure_reason:+${failure_reason}; }main iperf process was not alive at phase-mid"
		fi
		if ! ha_capture_rg1_pair mid; then
			mid_capture_ok=false
			RG1_FAILBACK_SETTLED=false
			failure_reason="${failure_reason:+${failure_reason}; }phase-mid capture was blind"
		else
			if ha_rg1_owner_status_cell node0 mid "RG1 phase-mid owner is fw0/node0"; then
				:
			else
				mid_owner_ok=false
				RG1_FAILBACK_SETTLED=false
				failure_reason="${failure_reason:+${failure_reason}; }phase-mid RG1 owner was not proven as fw0/node0"
			fi
		fi
		if ha_target_reachability_cell "after RG1 failback"; then :; else :; fi
		ha_external_sweep "RG1 failback immediate"
		for ((index = 1; index <= 10; index++)); do
			phase=$(printf 'sample-%02d' "$index")
			sleep 1
			if ! main_iperf_running; then
				load_ok=false
				failure_reason="${failure_reason:+${failure_reason}; }main iperf process not alive before ${phase}"
			fi
			if ! ha_capture_rg1_sample_pair "$phase"; then
				failure_reason="${failure_reason:+${failure_reason}; }${phase} statistics/interfaces capture was blind"
			fi
			if ! main_iperf_running; then
				load_ok=false
				failure_reason="${failure_reason:+${failure_reason}; }main iperf process not alive after ${phase}"
			fi
		done
		if ! main_iperf_running; then
			load_ok=false
			failure_reason="${failure_reason:+${failure_reason}; }main iperf process was not alive at phase-post"
		fi
		if ! ha_capture_rg1_pair phase-post; then
			post_capture_ok=false
			post_owner_ok=false
			RG1_FAILBACK_SETTLED=false
			failure_reason="${failure_reason:+${failure_reason}; }phase-post capture was blind"
		else
			if ha_rg1_owner_status_cell node0 phase-post "RG1 phase-post owner remains fw0/node0"; then
				:
			else
				post_owner_ok=false
				RG1_FAILBACK_SETTLED=false
				failure_reason="${failure_reason:+${failure_reason}; }phase-post RG1 owner was not proven as fw0/node0"
			fi
		fi
		if ! main_iperf_running; then
			load_ok=false
			failure_reason="${failure_reason:+${failure_reason}; }main iperf process did not remain alive through phase-post"
		fi
		if ha_target_reachability_cell "after RG1 failback post-sampler"; then :; else :; fi
		ha_external_sweep "RG1 failback post-sampler"
		ha_recent_dead_streams_cell "RG1 failback post-sampler"
	else
		if [[ "$RG1_UDP_STARTED" == true && "$RG1_UDP_READY" == true ]]; then
			RG1_UDP_READY=false
			RG1_UDP_REASON="RG1 did not land on fw0; post-move UDP session identity is unavailable"
		fi
		if ha_target_reachability_cell "after RG1 failback attempt"; then :; else :; fi
		ha_external_sweep "RG1 failback immediate"
		ha_recent_dead_streams_cell "RG1 failback immediate"
		void "RG1 failback post-sampler: target and external sweeps unavailable because RG1 did not settle on fw0"
		void "RG1 failback post-sampler: external IPv4 reachability not measured"
		void "RG1 failback post-sampler: external IPv6 reachability not measured"
	fi
	if [[ "$RG1_UDP_STARTED" == true ]] && ! ha_rg1_udp_finish; then
		RG1_UDP_READY=false
	fi
	if [[ "$sync_ok" != true || "$pre_ok" != true || "$pre_capture_ok" != true \
		|| "$owner_moved" != true || "$mid_capture_ok" != true || "$mid_owner_ok" != true \
		|| "$post_capture_ok" != true || "$post_owner_ok" != true || "$load_ok" != true ]]; then
		can_measure=false
	fi
	ha_rg1_evaluate "$can_measure" "${failure_reason:-RG1 slice prerequisites were not satisfied}"
}

# check_v6_transit asserts IPv6 traffic still crosses the firewall (#6934).
#
# It probes the WAN-side target rather than the LAN VIP deliberately. Pinging
# the VIP exercises L2 and local delivery on the same segment and never crosses
# the fabric, so it stays green through exactly the failures this is here to
# catch — measured: during a LAN/WAN redundancy-group split the VIP answers with
# 0% loss while transit is degraded.
#
# The failure message deliberately does NOT blame the neighbour cache. That was
# this issue's first instinct for three rounds and it is measurably wrong here:
# on this LAN host the IPv4 and IPv6 neigh parameters are byte-identical, and
# poisoning the default gateway's entry with a bogus MAC costs 8.51s in IPv6
# against 8.71s in IPv4 — symmetric, and 8.5s rather than the ~30/~60s the old
# message asserted. A stale neighbour entry can produce a blackhole; it cannot
# produce a v4/v6 ASYMMETRY on this host, and it cannot produce a ~60s one.
# Measurements in docs/log/6934.md.
#
# It tolerates losing packets but not all of them, and that threshold is
# measured rather than picked. A cross-node split costs the FIRST packet of a
# new flow, reproducibly and without self-healing, so a `-c 1` probe would be
# flaky on a healthy-enough cluster while a "0% loss" assertion would red on a
# condition this gate is not scoped to. Requiring 3 of 5 separates a blackhole
# (0 received — the #6934 report) from that first-packet loss (4 of 5).
check_v6_transit() {
	local label="$1" out recv
	out=$(incus exec "$CLUSTER_LAN_HOST" -- ping6 -c "$V6_PROBE_COUNT" -W 1 "$IPERF_TARGET6" 2>&1 || true)
	recv=$(printf '%s\n' "$out" | sed -n 's/.* \([0-9][0-9]*\) received.*/\1/p' | head -1)
	[ -z "$recv" ] && recv=0
	if [ "$recv" -ge "$V6_PROBE_MIN" ]; then
		pass "IPv6 transit OK ${label} (${recv}/${V6_PROBE_COUNT} to ${IPERF_TARGET6})"
	else
		fail "IPv6 transit BLACKHOLED ${label}: only ${recv}/${V6_PROBE_COUNT} replies from ${IPERF_TARGET6}. Do NOT reach for a neighbour-cache explanation first: on this LAN host every neigh parameter is byte-identical between the families (base_reachable_time_ms 30000/30000, gc_stale_time 60/60, delay_first_probe_time 5/5, retrans_time_ms 1000/1000, ucast_solicit 3/3), and a deliberately poisoned gateway entry repairs in 8.51s for v6 against 8.71s for v4 — symmetric, and 8.5s rather than 30 or 60. A v6-ONLY failure therefore has to be somewhere the families genuinely differ, and the one place they do here is the default route: v4 is proto static, v6 is proto ra with a 180s lifetime refreshed every 10-30s. Capture ip -6 route / ip -6 neigh AND their v4 twins DURING the window (#6934, docs/log/6934.md)"
	fi
}
# #7368: a PRECONDITION failure is not a failover regression, and neither is an
# ownership/forwarding divergence. All three used to exit 2, so `FO_RC=2` was
# read as "failover broke" when it meant "the cluster was not in a state to
# test" — twice, on the shared gate, against changes that were not at fault.
die_precondition() { echo "FATAL[PRECONDITION]: $*" >&2; exit 2; }
die_divergence()   { echo "FATAL[DIVERGENCE]: $*" >&2; exit 3; }

instance_running() {
	local status
	status=$(incus info "$1" 2>/dev/null | grep -o "RUNNING" || true)
	[[ "$status" == "RUNNING" ]]
}

wait_for_instance() {
	local inst="$1" max="$2"
	for i in $(seq 1 "$max"); do
		if incus exec "$inst" -- systemctl is-active --quiet xpfd 2>/dev/null; then
			return 0
		fi
		sleep 1
	done
	return 1
}

# #9087: the #8297 proxy-ARP ownership check, EXTRACTED so it can run after
# every ownership change instead of only in the preflight.
#
# It used to run exactly once, before any failover happened. The run then
# crash-failed fw0 -> fw1, rejoined, and manually failed back fw1 -> fw0, and
# never re-read the entries. So a demotion that LEAKS the entry was invisible
# to a clean run BY CONSTRUCTION — the only observation point preceded every
# transition — and surfaced only as the NEXT run's preflight failing against
# the same binaries. A cell that can only observe the state that precedes every
# transition cannot see a transition defect.
#
# $1 is the phase label, so a failure names WHICH transition leaked rather than
# leaving the reader to guess which of three observation points fired.
check_proxy_arp_ownership() {
	local phase="$1"
	fw0_proxy=$(incus exec "$FW0" -- ip neigh show proxy 2>/dev/null | grep -c "$POOL_NAT_ADDR" || true)
	fw1_proxy=$(incus exec "$FW1" -- ip neigh show proxy 2>/dev/null | grep -c "$POOL_NAT_ADDR" || true)
	if [[ "$fw0_proxy" -ge 1 && "$fw1_proxy" -ge 1 ]]; then
		# The #8297 defect. Was a tracked known_gap until #8646 closed it; now a
		# plain failure, because a regression here is a regression and not a gap.
		fail "both nodes answer proxy-ARP for $POOL_NAT_ADDR after ${phase} (fw0=$fw0_proxy fw1=$fw1_proxy); the upstream sees one IP at two RETH virtual MACs, which is the #8297 defect returning"
	elif [[ "$fw0_proxy" -ge 1 && "$fw1_proxy" -eq 0 ]]; then
		# PROMOTED from known_gap by #8646, which moved proxy-ARP ownership off
		# VRRP events and onto the cluster. Measured before promoting: ten probes
		# 6s apart on a settled cluster, fw0=1 fw1=0 on all ten. One sample was
		# not enough — it cannot distinguish "the gate selected the owner" from
		# "both answered and the owner's reply landed last", which is the error
		# #8640 made on this same address.
		pass "only the RG owner answers proxy-ARP for $POOL_NAT_ADDR (${phase})"
	else
		# THIS BRANCH IS NOT LEFTOVER SCAFFOLDING, and it is the reason this
		# cell has three states rather than two. Do not collapse it.
		#
		# Reading the two branches above as "known_gap became pass/fail" invites
		# simplifying the whole block to `if fw1 == 0: pass` — which would delete
		# this arm, and this arm is the only thing that distinguishes "the owner
		# answers and the standby does not" from "NOBODY answers". Those look
		# identical to any assertion phrased about the standby alone.
		#
		# It is a state that actually happened: #8314 gated proxy-ARP on RG
		# ownership, was merged, and was REVERTED by #8342 because
		# `ip neigh show proxy` came back EMPTY ON BOTH NODES — the failure moved
		# from two answerers to zero, which breaks pool-mode NAT outright rather
		# than merely duplicating an answer. The cause was borrowing
		# `isRethMasterState`, whose own doc says it returns false when no
		# instances exist for the RG: safe for the DHCP relay it came from, an
		# outage here.
		#
		# So the assertion above is deliberately two-sided — the owner MUST
		# answer (fw0 >= 1), not merely "the standby must not" — and this arm
		# catches the half that a one-sided phrasing would pass.
		fail "the RG OWNER does not answer proxy-ARP for $POOL_NAT_ADDR after ${phase} (fw0=$fw0_proxy fw1=$fw1_proxy). Gating the owner is the OPPOSITE failure and breaks pool-mode NAT outright — this is the #8314 over-correction, not the #8297 defect"
	fi
}

# rg_ownership_diagnosis renders WHY a redundancy group did not move, not merely
# that it did not (#9452).
#
# THREE channels, because no one of them is sufficient and the issue's own
# acceptance named only the first:
#
#   - the per-RG readiness lines from BOTH nodes. `Transfer ready: no (<reason>)`
#     names a refusal on the node GIVING the RG up — a pending outbound bulk
#     (#3912) or the #2082 peer-priority gate. `Takeover ready: no (<reason>)`
#     names the readiness gate on the node TAKING it. Which one is false matters:
#     measured on #9452, `Transfer ready` was `yes` on both nodes for all three
#     RGs and `Takeover ready` was the false one, so a message carrying only the
#     transfer-readiness reason would still have said nothing.
#
#   - the PEER's view of the same RG. A transfer-out the peer never observed and
#     one it observed and declined are the same picture from one side.
#
#   - the election's own journal lines. The status lines are a SNAPSHOT, and the
#     #7162 startup promotion hold that blocked #9452 expires on its own after
#     30s — so by the time a failing cell reads status the gate can already read
#     `yes` and the only surviving record of the refusal is the log. This is the
#     channel that actually named the #9452 cause:
#       cluster: election blocked by readiness gate rg=0 ready=false
#         reasons="[session sync startup hold: bulk sync not yet complete]"
rg_ownership_diagnosis() {
	local rg="$1" node
	printf '    ---- RG%s ownership diagnosis ----\n' "$rg"
	for node in "$FW0" "$FW1"; do
		printf '    [%s] show chassis cluster status, redundancy group %s:\n' "$node" "$rg"
		incus exec "$node" -- cli -c 'show chassis cluster status' 2>&1 |
			awk -v rg="$rg" '
				$0 ~ ("^Redundancy group: " rg "[ ,]") { p = 1; print "      " $0; next }
				p && /^Redundancy group: / { p = 0 }
				p { print "      " $0 }' || true
	done
	printf '    [%s] election / transfer / promotion-hold journal since test start:\n' "$FW0"
	if [[ -n "$FAILOVER_JOURNAL_CURSOR" ]]; then
		failover_journal_after_cursor "$FW0" "$FAILOVER_JOURNAL_CURSOR" 2>/dev/null |
			grep -E "readiness gate|transfer out|transfer-out|manual failover|promotion hold|primary transition|degraded" |
			tail -10 | sed 's/^/      /' || true
	else
		printf '      unavailable: no test-start journal cursor; unscoped history omitted\n'
	fi
}

# #11873: pin the current fw0 journal position before preflight/test activity.
# Read from this cursor only if failback diagnosis is needed, so deploy-time
# sync-hold/timeout transients cannot be blamed on this run. Cursors, unlike
# --since timestamps, remain sound across the crash reboot's clock skew.
FAILOVER_JOURNAL_CURSOR=""
if FAILOVER_JOURNAL_CURSOR=$(failover_capture_journal_cursor "$FW0"); then
	info "Captured fw0 journal cursor for the failover test window"
else
	info "Could not capture fw0 journal cursor; out-of-window journal will be omitted"
fi

# ── Preflight ────────────────────────────────────────────────────────

info "Preflight checks"

for inst in "$FW0" "$FW1" "$CLUSTER_LAN_HOST"; do
	instance_running "$inst" || die "$inst is not running"
done

# #19114: VOID before measurement if background apt/unattended-upgrade is active.
if ! ha_assert_no_apt_activity "$FW0" "$FW1"; then
	die_precondition "background apt activity detected on firewall node(s) — measured cell is VOID (#19114)"
fi
# #18789: VOID before measurement if either node lacks 2 MiB hugepage backing.
if [[ "${XPF_REQUIRE_HUGEPAGES:-1}" != "0" ]]; then
	if ! deploy_check_hugepage_backing "$FW0" "$FW1"; then
		die_precondition "hugepage backing preflight failed on firewall node(s) — measured cell is VOID (#18789)"
	fi
fi

# Reset any stale manual failover flags from previous test runs.
# Peer loss clears ManualFailover (f3184e8621), so a crash takeover still
# proceeds, but stale Manual=yes holds still block preemption and
# election-driven moves and leave the cluster in an unintended state (#18757).
for rg in 0 1 2; do
	incus exec "$FW0" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
	incus exec "$FW1" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
done
sleep 2

# Verify fw0 is primary for EVERY redundancy group.
#
# #7368: this was `grep -q "node0.*primary"` over the whole status output.
# `secondary` does not contain `primary`, so that part was sound — but the grep
# is not scoped to a redundancy group, so a cluster with node0 SECONDARY for
# RG0 and primary for RG1 satisfied it. The reassert makes node0 primary for
# all RGs, and the post-failover phase below already asserts all three, so the
# precondition should be the same shape. deploy_reassert_node0_primary_ok is
# the predicate #6591 added and `make test-deploy-lib` covers; reusing it keeps
# one definition of "node0 is primary" rather than a second grep that can drift.
fw0_status=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null)
if printf '%s\n' "$fw0_status" | deploy_reassert_node0_primary_ok; then
	pass "fw0 is primary for every redundancy group"
else
	die_precondition "fw0 is not primary for every redundancy group — cannot run the failover test. This is a PRECONDITION failure, NOT a failover regression: the cluster was not in a testable state before the change under test ran. Check the post-deploy reassert (#6591) and re-read the state directly:
$fw0_status"
fi
if ha_wait_for_session_sync_idle "before traffic" node0 "$FW0" node1 "$FW1"; then :; else :; fi

# Keep the existing two-packet check; this three-packet + TCP fallback cell
# exercises the legacy target-reachability path before the load starts.
if ha_target_reachability_cell "before traffic"; then :; else :; fi

# Verify iperf target reachable
if incus exec "$CLUSTER_LAN_HOST" -- ping -c 2 -W 2 "$IPERF_TARGET" &>/dev/null; then
	pass "iperf3 target reachable ($IPERF_TARGET)"
else
	fail "Cannot reach iperf3 target $IPERF_TARGET from ${CLUSTER_LAN_HOST} with the existing two-packet ping check"
fi

# #6934: the IPv6 baseline. Asserted BEFORE any failover so a later v6 failure
# is attributable to the transition rather than to a cluster that never had v6
# transit — without this the post-failover cells could red on a broken fixture.
check_v6_transit "at baseline (before any failover)"

# ── #8280: pool-mode source-NAT traffic, alongside the main stream ──
#
# WHY THIS EXISTS. Every source-nat rule on this cluster used to be
# `interface;` mode, which is ADDRESS-ONLY: it rewrites the source to the
# egress interface's own address and returns before any port allocation, so it
# never reaches PortAllocator / AddressOccupancy::claim. Measured on #7174 M13:
# a change to the NAT port allocator passed this smoke 17/17 while the smoke
# never executed a line of it — the run looked identical whether the change was
# correct, reverted or broken.
#
# THE STATE THIS ENTERS, stated because an assertion that never reaches it buys
# nothing:
#   fw0 (primary)  allocate_translation -> AddressOccupancy::claim  — the pool
#                  port is claimed from the fresh cursor, then from the recycle
#                  FIFO as ports free and are re-claimed.
#   fw1 (standby)  handle_upsert_synced -> reserve_flow ->
#                  occupancy.reserve() -> claim_offset  — the HA import side.
#   across the crash + failback the roles SWAP, so ports fw1 imported as
#   reservations become locally owned and released: the reserve/recycle
#   lifecycle across a role change, which is the interaction no unit test
#   reaches.
#
# The source address is the lever. It is matched by the config's
# `rule pool-snat` and is assigned to nothing (LAN host is .102, VIP .1, DHCP
# .100-.199), so adding it here is the ONLY way traffic takes the pool path and
# every other assertion in this script keeps measuring exactly what it did.
# POOL_NAT_SMOKE=0 disables this phase entirely, so the CONFIG change can be
# shown not to shift any existing path: the run must return exactly the same
# assertion count it did before the pool rule existed.
#
# #16471: POOL_SRC / POOL_NAT_ADDR are DERIVED from $CLUSTER_CONF's
# `rule pool-snat`, never trusted from literals. They used to default to the
# loss cluster's 10.0.61.240 / 172.16.80.7, and the tcp/udp envs did not
# override them, so a tcp/udp run bound a source the cluster's pool rule
# (10.0.62.240/28 resp. 10.0.63.240/28) never matches and then reported the
# resulting zeroes as #8280/#8297/#8314 product defects while never
# exercising the clusters' real pools (.12/.13). Derivation follows the
# persistent-nat-failover.sh resolve_pool precedent: the pool address must
# be the one the config proxy-ARPs, and the source must be covered by the
# pool rule's match prefix. Explicit POOL_SRC/POOL_NAT_ADDR (the cluster
# envs state them) are honoured only when they AGREE with the derivation.
# Any disagreement — no pool rule, unreadable conf, env/script override
# pointing at another cluster's pool — VOIDs the pool phase (exit 77 via
# the summary's VOID precedence) instead of emitting false FAILs.
# POOL_CONF_SRC / POOL_CONF_ADDR carry the derived values so the hermetic
# cell in pkg/configstore can pin this exact extraction.
POOL_NAT_SMOKE="${POOL_NAT_SMOKE:-1}"
POOL_PORT="${POOL_PORT:-5210}"
# The post-failback probe needs its own port: Phase 1b keeps a pool-mode
# client on POOL_PORT for the whole run, and an iperf3 server serves one test
# per port, so a probe on POOL_PORT is answered "server is busy" (#18567).
POOL_POST_PORT="${POOL_POST_PORT:-5209}"
# #19205: run the post-failback probe long enough (-t 6, timeout 12) to sample
# fw0's session table WHILE the flow is actively transferring, then wait for
# the probe process to exit before reading its log. A 2s transfer followed by
# sleep 5 raced clean TCP close/expiry (#19175) and read 0 sessions on a
# healthy flow.
POOL_POST_DURATION="${POOL_POST_DURATION:-6}"
POOL_POST_TIMEOUT="${POOL_POST_TIMEOUT:-12}"
POOL_POST_POLL_COUNT="${POOL_POST_POLL_COUNT:-8}"
POOL_POST_POLL_INTERVAL="${POOL_POST_POLL_INTERVAL:-0.5}"
POOL_POST_POLL_WALL="${POOL_POST_POLL_WALL:-5}"
POOL_POST_WAIT="${POOL_POST_WAIT:-14}"
POOL_CONF_SRC=""
POOL_CONF_ADDR=""
POOL_CONF_COVER=""
if [[ -n "${CLUSTER_CONF:-}" && -r "$CLUSTER_CONF" ]]; then
	POOL_CONF_ADDR="$(awk '
		/rule pool-snat \{/ { inrule=1 }
		inrule && /source-nat \{ pool / {
			line=$0; sub(/.*source-nat \{ pool /, "", line); sub(/;.*/, "", line); print line; exit
		}' "$CLUSTER_CONF")"
	if [[ -n "$POOL_CONF_ADDR" ]]; then
		POOL_CONF_ADDR="$(awk -v pool="$POOL_CONF_ADDR" '
			$1 == "pool" && $2 == pool { inpool=1; next }
			inpool && $1 == "address" { a=$2; sub(/;.*/, "", a); sub(/\/.*/, "", a); print a; exit }
			inpool && /^            \}/ { inpool=0 }
		' "$CLUSTER_CONF")"
	fi
	POOL_CONF_COVER="$(awk '
		/rule pool-snat \{/ { inrule=1 }
		inrule && /source-address/ {
			line=$0; sub(/.*source-address /, "", line); sub(/[; }].*/, "", line); print line; exit
		}' "$CLUSTER_CONF")"
	POOL_CONF_SRC="${POOL_CONF_COVER%/*}"
fi
POOL_VOID_REASON=""
if [[ "$POOL_NAT_SMOKE" == 1 ]]; then
	if [[ -z "$POOL_CONF_ADDR" || -z "$POOL_CONF_SRC" ]]; then
		POOL_VOID_REASON="no pool-mode source-NAT rule (rule pool-snat) found in ${CLUSTER_CONF:-<unset>}, so there is no pool path to measure"
	elif [[ -n "${POOL_SRC:-}" && "$POOL_SRC" != "$POOL_CONF_SRC" ]]; then
		POOL_VOID_REASON="POOL_SRC=${POOL_SRC} does not match the pool rule source ${POOL_CONF_SRC} derived from ${CLUSTER_CONF} (cover ${POOL_CONF_COVER})"
	elif [[ -n "${POOL_NAT_ADDR:-}" && "$POOL_NAT_ADDR" != "$POOL_CONF_ADDR" ]]; then
		POOL_VOID_REASON="POOL_NAT_ADDR=${POOL_NAT_ADDR} does not match the pool address ${POOL_CONF_ADDR} derived from ${CLUSTER_CONF}"
	fi
	if [[ -n "$POOL_VOID_REASON" ]]; then
		info "#16471/#8280: pool-mode NAT phase VOID: ${POOL_VOID_REASON}"
		POOL_NAT_SMOKE=0
	fi
fi
POOL_SRC="${POOL_SRC:-$POOL_CONF_SRC}"
POOL_NAT_ADDR="${POOL_NAT_ADDR:-$POOL_CONF_ADDR}"
POOL_LAN_IF="${POOL_LAN_IF:-$(incus exec "$CLUSTER_LAN_HOST" -- \
	bash -c "ip -4 -o route get ${LAN_GW:-10.0.61.1} 2>/dev/null | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p'" 2>/dev/null | tr -d '\r')}"

# pool_session_count echoes the number of sessions on $1 whose translated tuple
# carries the pool address, or the literal string "VOID" when the query did not
# produce a session listing at all.
#
# The three states matter. `show security flow session` is an admission-gated
# session-scan surface sharing one 4-slot budget across REST and gRPC, so a
# refusal returns no listing — and a bare `grep -c` renders that as 0, which is
# indistinguishable from "the allocator handed out nothing". The assertions
# below would then report a confident NAT-allocator defect for an admission
# event. "Total sessions:" is the listing's own terminator, so its presence is
# what separates "ran and found none" from "did not run".
# POOL_QUERY_ERR carries the last query's stderr, so a VOID can say WHY.
POOL_QUERY_ERR=""
mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}"
POOL_QUERY_ERR_FILE=$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-pool-query-err.XXXXXX")
pool_query_err_sync() {
	if [[ -n "${POOL_QUERY_ERR_FILE:-}" && -r "$POOL_QUERY_ERR_FILE" ]]; then
		POOL_QUERY_ERR=$(cat "$POOL_QUERY_ERR_FILE" 2>/dev/null || true)
	fi
}
pool_session_count() {
	local node="$1" out err_tmp
	# stderr is CAPTURED, not discarded. Verified on the path this actually
	# runs: cmd/cli/show_flow.go calls GetSessions and on error does
	# `return fmt.Errorf(...)` BEFORE printing "Total sessions:", and
	# cmd/cli/main.go writes `error: %v` to stderr. So the absence of the
	# terminator is a sound refusal signal — and the reason is on stderr, which
	# an earlier version threw away, leaving a VOID that could not be acted on.
	# Execute once, capturing stdout and stderr separately so session-scan RPC
	# load is halved and POOL_QUERY_ERR survives $(...) subshells via
	# POOL_QUERY_ERR_FILE (#19205).
	err_tmp="${POOL_QUERY_ERR_FILE:-}"
	if [[ -z "$err_tmp" ]]; then
		mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" || return 1
		err_tmp=$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-pool-query-err.XXXXXX") || return 1
	fi
	out=$(incus exec "$node" -- cli -c \
		"show security flow session source-prefix ${POOL_SRC}" </dev/null 2>"$err_tmp" || true)
	POOL_QUERY_ERR=$(cat "$err_tmp" 2>/dev/null || true)
	if [[ -z "${POOL_QUERY_ERR_FILE:-}" ]]; then
		rm -f -- "$err_tmp"
	fi
	if ! grep -q "Total sessions:" <<<"$out"; then
		echo VOID
		return
	fi
	grep -c "$POOL_NAT_ADDR" <<<"$out" || true
}

pool_src_teardown() {
	[[ -n "$POOL_LAN_IF" ]] || return 0
	incus exec "$CLUSTER_LAN_HOST" -- pkill -9 -f "iperf3.*-B ${POOL_SRC}" 2>/dev/null || true
	incus exec "$CLUSTER_LAN_HOST" -- \
		ip addr del "${POOL_SRC}/24" dev "$POOL_LAN_IF" 2>/dev/null || true
}
failover_teardown() {
	local rc=$?
	trap - EXIT INT TERM
	set +e
	failover_stop_main_iperf /tmp/iperf3-failover.pid "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" || true
	failover_crash_probe_cleanup "${FAILOVER_CRASH_PROBE_PIDFILE:-}" "${FAILOVER_CRASH_PROBE_REMOTE:-}" \
		"${FAILOVER_CRASH_PROBE_READY:-}" "${FAILOVER_CRASH_PROBE_NONCE:-}" || true
	if [[ "${RG1_UDP_STARTED:-false}" == true ]]; then
		ha_udp_probe_stop "$CLUSTER_LAN_HOST" "$RG1_UDP_REMOTE_DIR" || true
		RG1_UDP_STARTED=false
	fi
	pool_src_teardown || true
	[[ -n "${POOL_QUERY_ERR_FILE:-}" ]] && rm -f -- "$POOL_QUERY_ERR_FILE"
	# #18757: clear any ManualFailover holds left by RG0/RG1/RG2 operator moves
	# on both nodes and verify no Manual=yes remains on either node.
	ha_teardown_reset_manual_holds "$FW0" "$FW1" 0 1 2 || true
	exit "$rc"
}
# The cluster is SHARED: the secondary address and any Manual failover holds
# must not outlive this run whatever happens, including a die() or interrupt.
trap failover_teardown EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "$POOL_NAT_SMOKE" != 1 ]]; then
	POOL_LAN_IF=""
	info "#8280: pool-mode NAT phase DISABLED (POOL_NAT_SMOKE=0)"
elif [[ -z "$POOL_LAN_IF" ]]; then
	info "#8280: could not resolve the LAN interface on ${CLUSTER_LAN_HOST}; pool-mode NAT coverage will be reported as NOT MEASURED"
else
	incus exec "$CLUSTER_LAN_HOST" -- \
		ip addr add "${POOL_SRC}/24" dev "$POOL_LAN_IF" 2>/dev/null || true
fi

# Stop a previously tracked main client from an interrupted prior run.
failover_stop_main_iperf /tmp/iperf3-failover.pid "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" || true
sleep 1

# #18614: one clock reading BEFORE the first crash. If chrony is not
# synchronised here, there is no time source for a crash-rebooted node to
# converge to, and the clock cell after the crash is VOID (lab/NTP), not FAIL.
# Taken before iperf3 starts, so it adds nothing to the timed window.
failover_clock_baseline "$FW0" "$FW1"

# ── Phase 1: Start iperf3 ───────────────────────────────────────────

info "Starting iperf3 --json-stream -P${IPERF_STREAMS} -t${IPERF_DURATION} -p${IPERF_PORT} → ${IPERF_TARGET}"

# iperf3 server handles one client at a time. After a previous test
# disrupts connections (session clear / failover), the server may hold
# a stale session until TCP keepalive fires (~minutes). Retry startup
# with increasing back-off to wait for the server to become available.
iperf_started=false
for attempt in 1 2 3; do
	failover_stop_main_iperf /tmp/iperf3-failover.pid "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" || true
	sleep 1
	iperf_start_seconds=$SECONDS
	FAILOVER_LAN_CLOCK_START=$(failover_lan_clock_sample) || FAILOVER_LAN_CLOCK_START=""
	failover_start_main_iperf "$IPERF_DURATION" "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" \
		/tmp/iperf3-failover.log /tmp/iperf3-failover.pid

	sleep 8  # all parallel streams must be fully established

	if ! main_iperf_running; then
		info "iperf3 exited on attempt $attempt — server may be busy, retrying"
		sleep $((attempt * 5))
		continue
	fi

	fw0_sessions=$(incus exec "$FW0" -- cli -c \
		"show security flow session destination-prefix ${IPERF_TARGET}" 2>/dev/null | grep -c "^Session ID:" || true)
	if [[ "$fw0_sessions" -ge "$IPERF_STREAMS" ]]; then
		iperf_started=true
		break
	fi

	# The iperf3 3.20 refused-connect capture is an `event:error` JSON line on
	# stdout (fixture: failover-client-connect-error.jsonl); stderr was empty.
	# Retry only on the captured JSON connection-failure event.
	if failover_main_iperf_connect_failed /tmp/iperf3-failover.log; then
		info "iperf3 stream connect failed on attempt $attempt — server busy, retrying"
		failover_stop_main_iperf /tmp/iperf3-failover.pid "$IPERF_TARGET" "$IPERF_PORT" "$IPERF_STREAMS" || true
		sleep $((attempt * 10))
		continue
	fi

	iperf_started=true
	break
done

if ! $iperf_started; then
	if ! main_iperf_running; then
		incus exec "$CLUSTER_LAN_HOST" -- cat /tmp/iperf3-failover.log 2>/dev/null || true
		die "iperf3 failed to start after 3 attempts"
	fi
fi

# Verify iperf3 is running
if main_iperf_running; then
	pass "iperf3 running on ${CLUSTER_LAN_HOST}"
else
	incus exec "$CLUSTER_LAN_HOST" -- cat /tmp/iperf3-failover.log 2>/dev/null || true
	die "iperf3 failed to start"
fi

# Verify sessions exist on fw0.
# iperf3 server is single-client — if a stale session from the previous
# test lingers, some data streams may not connect. Accept MIN_SESSIONS
# (control + some data) rather than requiring all IPERF_STREAMS.
#
# #4052: the 8 TCP streams take a sub-second to finish their 3-way
# handshakes, so a single immediate assert here can catch the
# establishment window with only 0-3 session entries and FALSE-FAIL a
# healthy cluster (a settled cluster shows ~25 session entries at
# 23.4 Gbps / 0 retr). Poll up to 10s (20 × 0.5s), breaking as soon as
# the count reaches MIN_SESSIONS; only fail if enough session entries never
# appear within the timeout.
fw0_sessions=0
for _ in $(seq 1 20); do
	fw0_sessions=$(incus exec "$FW0" -- cli -c \
		"show security flow session destination-prefix ${IPERF_TARGET}" 2>/dev/null | grep -c "^Session ID:" || true)
	[[ "$fw0_sessions" -ge "$MIN_SESSIONS" ]] && break
	sleep 0.5
done
# #7368: cross-reference the two independent checks this script already
# performs before deciding WHICH failure this is.
#
# Primacy is read from `show chassis cluster status` — a field the node reports
# about itself, with no oracle. The session count is a real measurement. They
# were never compared, so #6656's divergence (node0 primary with 1 session,
# node1 carrying 33) surfaced as a session-count shortfall
# attributed to whatever change was under test, when the actual failure was
# that ownership and forwarding disagreed.
#
# The peer count is read ONLY on the shortfall path, so the healthy run pays
# nothing. failover_ownership_verdict is pure and selftested.
if [[ "$fw0_sessions" -ge "$MIN_SESSIONS" ]]; then
	pass "fw0 has $fw0_sessions session entries"
else
	fw1_probe=$(incus exec "$FW1" -- cli -c \
		"show security flow session destination-prefix ${IPERF_TARGET}" 2>/dev/null | grep -c "^Session ID:" || true)
	case "$(failover_ownership_verdict "$fw0_sessions" "$fw1_probe" "$MIN_SESSIONS")" in
	diverged)
		die_divergence "OWNERSHIP AND FORWARDING DISAGREE. fw0 reports PRIMARY for every redundancy group but carries only $fw0_sessions session(s), while fw1 — reported secondary — carries $fw1_probe. The cluster-state field and the session counts disagree, so neither 'failover is broken' nor 'too few session entries' is the right reading; see #6656. Read both nodes directly before re-running:
  incus exec $FW0 -- cli -c 'show chassis cluster status'
  incus exec $FW1 -- cli -c 'show chassis cluster status'"
		;;
	*)
		fail "fw0 has only $fw0_sessions session entries (expected >= $MIN_SESSIONS); fw1 carries $fw1_probe, so this is a session-count shortfall rather than an ownership/forwarding divergence"
		;;
	esac
fi

# ── Phase 1b: pool-mode NAT traffic (#8280) ─────────────────────────
#
# A SECOND iperf3, bound to the pool-matched source and aimed at a different
# CoS class port (the target's server handles one client per port). When
# `cos-iperf-config.set` is applied (a deploy wipes CoS, so this depends on
# the cluster's last apply; see the CoS note near the top of this file) it
# DOES contend with the main stream: both leave on the shaped reth0.80,
# POOL_PORT 5210 is the EXACT 24 Gb/s `iperf-24g` class and 5211 the
# non-exact `iperf-uncapped` class, so the exact class's reservation bounds
# the main stream's surplus. Before #18748 a root-starved exact queue dropped its
# reservation and starved the 5211 instances on its own worker (#18683
# phase 1); this traffic mix is the reproducer, so keep it.
if [[ -n "$POOL_LAN_IF" ]]; then
	incus exec "$CLUSTER_LAN_HOST" -- bash -c \
		"iperf3 --forceflush --connect-timeout 5000 -B ${POOL_SRC} -t ${IPERF_DURATION} -c ${IPERF_TARGET} -p ${POOL_PORT} -P 2 > /tmp/iperf3-pool-8280.log 2>&1 &"
	sleep 6
fi

# ── Phase 2: Wait for session sync ──────────────────────────────────

info "Waiting ${SYNC_WAIT}s for session sync to fw1"
sleep "$SYNC_WAIT"

fw1_sessions=$(incus exec "$FW1" -- cli -c \
	"show security flow session destination-prefix ${IPERF_TARGET}" 2>/dev/null | grep -c "^Session ID:" || true)
if [[ "$fw1_sessions" -ge "$MIN_SESSIONS" ]]; then
	pass "fw1 has $fw1_sessions synced sessions"
else
	fail "fw1 has only $fw1_sessions synced sessions (expected >= $MIN_SESSIONS)"
fi

# ── #8280: the pool allocator actually ran, and the peer imported it ──
#
# The discriminator is the TRANSLATED address. An interface-mode session shows
# reth0.80's own address in its `Out:` line; a POOL-mode session shows the
# pool's $POOL_NAT_ADDR, which only AddressOccupancy::claim can hand out.
# Asserting "a session exists" would pass on interface mode and measure nothing.
if [[ -n "$POOL_VOID_REASON" ]]; then
	void "#8280 pool-mode NAT was NOT MEASURED: ${POOL_VOID_REASON}. This is a VOID for the allocator, not a pass — the rest of this run says nothing about PortAllocator"
elif [[ "$POOL_NAT_SMOKE" != 1 ]]; then
	: # phase deliberately disabled; no assertion is owed
elif [[ -z "$POOL_LAN_IF" ]]; then
	fail "#8280 pool-mode NAT was NOT MEASURED: the LAN interface on ${CLUSTER_LAN_HOST} could not be resolved, so no traffic took the pool path. This is a VOID for the allocator, not a pass — the rest of this run says nothing about PortAllocator"
else
	pool_fw0=$(pool_session_count "$FW0")
	pool_query_err_sync
	if [[ "$pool_fw0" == VOID ]]; then
		fail "#8280: fw0's session query returned no listing, so pool-mode NAT was NOT MEASURED. This is most likely session-scan ADMISSION (the surface is gated on a 4-slot budget shared across REST and gRPC), not a NAT defect — re-run when nothing else is scanning rather than reading it as an allocator failure. Query stderr: ${POOL_QUERY_ERR:-<none>}"
	elif [[ "$pool_fw0" -ge 1 ]]; then
		pass "fw0 translated $pool_fw0 pool-mode session(s) to $POOL_NAT_ADDR (PortAllocator::claim ran)"
	else
		fail "fw0 has no session translated to the pool address $POOL_NAT_ADDR. Either the pool-mode rule did not match ${POOL_SRC}, or the allocator refused — either way this run does NOT exercise the NAT port allocator (#8280)"
	fi

	# ── #8297 acceptance: the STANDBY must not answer proxy-ARP ──────────
	#
	# The defect was TWO answerers, so this asserts the NEGATIVE. Asserting that
	# the primary has the entry passes on the broken code — both nodes had it —
	# and would be a green about nothing.
	#
	# Read from the kernel (`ip neigh show proxy`), not from config: the config
	# said the same thing on both nodes throughout, and it was the installed
	# NTF_PROXY entry that differed from what ownership required.
	check_proxy_arp_ownership "preflight, before any failover"

	pool_fw1=$(pool_session_count "$FW1")
	pool_query_err_sync
	if [[ "$pool_fw1" == VOID ]]; then
		fail "#8280: fw1's session query returned no listing, so the standby import was NOT MEASURED — see the admission note on the fw0 assertion above. Query stderr: ${POOL_QUERY_ERR:-<none>}"
	elif [[ "$pool_fw1" -ge 1 ]]; then
		pass "fw1 imported $pool_fw1 pool-mode session(s) (reserve_flow -> occupancy.reserve)"
	else
		fail "fw1 imported no pool-mode session for ${POOL_SRC}. The standby's reserve_flow -> occupancy.reserve() path is what a NAT-allocator change most affects across a role change, and it did not run (#8280)"
	fi
fi

if ha_wait_for_session_sync_idle "before fw0 crash" node0 "$FW0" node1 "$FW1"; then :; else :; fi
ha_pre_failover_observation

# ── Phase 3: Crash fw0 (sysrq reboot) ───────────────────────────────
#
# sysrq-b is the repo's proven unclean primitive (same as
# test-double-failover.sh): the guest resets instantly, with no unit
# stops, no priority-0 VRRP burst, and no shutdown-job queueing. The
# previous `reboot` here was a GRACEFUL systemd reboot despite the
# "unclean" claim — xpfd got a clean stop (emitting the planned-shutdown
# priority-0 burst, i.e. the ~1ms takeover path instead of the ~60ms
# worst-case detection this test exists to exercise) AND the whole
# shutdown queued behind any wedged stop job. The #1880 budget misses
# were exactly that: post-deploy `systemctl reload frr` poisons
# frr.service into a 2-minute stop-sigterm on FRR 10.6, and a graceful
# reboot inside that window waited out the timer.

info "Crashing fw0 (sysrq reboot — unclean shutdown, tests worst-case failover)"

# timeout is load-bearing AND needs -k: sysrq-b resets the guest
# INSTANTLY, killing the incus-agent serving this exec, so the exec
# never observes an exit status (measured: a 47-minute hang on the
# first live run). Worse, `incus exec` FORWARDS SIGTERM to the (dead)
# remote session instead of exiting (measured: `timeout 10` alone left
# the client alive for 38+ minutes), so only the -k SIGKILL follow-up
# reliably reaps the local client. `|| true` alone cannot save a
# command that never returns.
# Braces, not just 2>/dev/null on the command: bash prints its own
# "Killed" job notice for the SIGKILLed child, which would land in the
# test transcript as alarming noise.
#
# #18692: the per-stream crash cell also needs the crash instant to well
# under a second on iperf3's own clock; the integer $SECONDS difference can
# sit a second either side of it. Read:
#   - before the sysrq, the LAN host's clock minus this host's (the iperf3
#     client stamps its start with the LAN host's clock):
#     `_failover_clock_offset`'s minimum-RTT reading, "<offset_s> <rtt_s>";
#   - this host's clock just before the sysrq exec (`failover_epoch`) and
#     just after it returns or is killed as the VM dies
#     (`failover_epoch_after`). Only that pair bounds when the sysrq ran: an
#     exec round trip measured beforehand is a minimum, not a limit.
# iperf3_sum_parse.py looks for the aggregate's own stop inside that window
# and anchors on it; with no stop there, or any reading missing, the cell
# falls back to the integer anchor (judged at it and +/-1 s).
# #19123 v4: start the LAN-host-only ICMP/MAC crash prober right before the
# crash so fast takeovers without an aggregate stop get bounded [T_lo, T_hi]
# strictly on the LAN host's own clock. Best effort: any launch/init failure
# declines cleanly and falls back to the integer three-anchor cell unchanged.
FAILOVER_CRASH_PROBE_NONCE=""
FAILOVER_CRASH_PROBE_REMOTE=""
FAILOVER_CRASH_PROBE_PIDFILE=""
FAILOVER_CRASH_PROBE_READY=""
FAILOVER_CRASH_PROBE_UDP_PORT=""
LOCAL_CRASH_PROBE_LOG="${TMPDIR:-/var/worktrees/.cache/tmpdir}/iperf3-failover.$$.crash-probe.jsonl"
rm -f "$LOCAL_CRASH_PROBE_LOG"
if [[ -n "${FAILOVER_LAN_CLOCK_START:-}" && -n "${LAN_VIP4:-}" && -n "${LAN_HOST_IP:-}" ]]; then
	read -r _probe_start_rt _probe_start_mono _probe_start_boot <<<"$FAILOVER_LAN_CLOCK_START"
	if _probe_macs=$(failover_lan_reth_macs "${CLUSTER_CONF:-}" "$LAN_VIP4") &&
		[[ -n "$_probe_start_rt" && -n "$_probe_start_mono" && -n "$_probe_start_boot" ]]; then
		read -r _probe_fw0_mac _probe_fw1_mac <<<"$_probe_macs"
		if FAILOVER_CRASH_PROBE_NONCE=$(failover_crash_probe_nonce) && [[ -n "$FAILOVER_CRASH_PROBE_NONCE" ]]; then
			FAILOVER_CRASH_PROBE_REMOTE="/tmp/failover-crash-probe-$$-${FAILOVER_CRASH_PROBE_NONCE}.jsonl"
			FAILOVER_CRASH_PROBE_PIDFILE="/tmp/failover-crash-probe-$$-${FAILOVER_CRASH_PROBE_NONCE}.pid"
			FAILOVER_CRASH_PROBE_READY="/tmp/failover-crash-probe-$$-${FAILOVER_CRASH_PROBE_NONCE}.ready"
			if failover_crash_probe_init "$FAILOVER_CRASH_PROBE_REMOTE" &&
				FAILOVER_CRASH_PROBE_UDP_PORT=$(failover_crash_probe_start \
					"$FAILOVER_CRASH_PROBE_REMOTE" "$FAILOVER_CRASH_PROBE_PIDFILE" \
					"$FAILOVER_CRASH_PROBE_READY" "$FAILOVER_CRASH_PROBE_NONCE" \
					"$LAN_VIP4" "$LAN_HOST_IP" "$_probe_fw0_mac" "$_probe_fw1_mac" \
					"$_probe_start_rt" "$_probe_start_mono" "$_probe_start_boot" \
					/tmp/iperf3-failover.log 30) &&
				[[ "$FAILOVER_CRASH_PROBE_UDP_PORT" =~ ^[0-9]+$ ]]; then
				sleep 0.5
			else
				failover_crash_probe_cleanup "$FAILOVER_CRASH_PROBE_PIDFILE" \
					"$FAILOVER_CRASH_PROBE_REMOTE" "$FAILOVER_CRASH_PROBE_READY" \
					"$FAILOVER_CRASH_PROBE_NONCE"
				FAILOVER_CRASH_PROBE_UDP_PORT=""
				FAILOVER_CRASH_PROBE_REMOTE=""
				FAILOVER_CRASH_PROBE_PIDFILE=""
				FAILOVER_CRASH_PROBE_READY=""
			fi
		fi
	fi
fi

failover_client_clock=$(_failover_clock_offset "$CLUSTER_LAN_HOST" 3) || failover_client_clock=""
# #19123 v4 Mitigation 1: when the LAN-host crash prober is active, send one
# nonce-tagged UDP marker to the LAN host in program order immediately before
# sysrq-b (if the marker arrives after T_hi, fw0 was still alive past T_hi and
# the parser declines). Keep the #18692 epoch/sysrq/epoch_after bracket intact.
failover_epoch=$(date +%s.%N)
failover_at_seconds=$((SECONDS - iperf_start_seconds))
{ timeout -k 5 10 incus exec "$FW0" -- env PROBE_NONCE="${FAILOVER_CRASH_PROBE_NONCE:-}" PROBE_IP="${LAN_HOST_IP:-}" PROBE_PORT="${FAILOVER_CRASH_PROBE_UDP_PORT:-}" bash -c 'if [[ -n "$PROBE_NONCE" && -n "$PROBE_IP" && "$PROBE_PORT" =~ ^[0-9]+$ ]]; then python3 -I -c "import os,socket,time; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto((\"XPF19123-MARKER:\"+os.environ[\"PROBE_NONCE\"]).encode(),(os.environ[\"PROBE_IP\"],int(os.environ[\"PROBE_PORT\"]))); s.close(); time.sleep(0.001); fd=os.open(\"/proc/sysrq-trigger\",os.O_WRONLY); os.write(fd,b\"b\"); os.close(fd)" 2>/dev/null || printf "XPF19123-MARKER:%s" "$PROBE_NONCE" >"/dev/udp/$PROBE_IP/$PROBE_PORT" 2>/dev/null || true; fi; echo b > /proc/sysrq-trigger' || true; } 2>/dev/null
failover_epoch_after=$(date +%s.%N)
info "#18692 crash anchor: integer ${failover_at_seconds}s after iperf start; epochs ${failover_epoch}..${failover_epoch_after}; LAN-host clock offset/rtt ${failover_client_clock:-unread}"

# Wait for fw1 to detect failure and become primary
sleep 3
if [[ "${FAILOVER_CRASH_PROBE_UDP_PORT:-}" =~ ^[0-9]+$ ]]; then
	failover_crash_probe_stop "$FAILOVER_CRASH_PROBE_PIDFILE" "$FAILOVER_CRASH_PROBE_REMOTE" \
		"$FAILOVER_CRASH_PROBE_READY" "$FAILOVER_CRASH_PROBE_NONCE" "$LOCAL_CRASH_PROBE_LOG"
	FAILOVER_CRASH_PROBE_PIDFILE=""
	FAILOVER_CRASH_PROBE_REMOTE=""
	FAILOVER_CRASH_PROBE_READY=""
	info "#19123 v4 crash prober: $({ wc -l <"$LOCAL_CRASH_PROBE_LOG"; } 2>/dev/null || echo 0) lines captured (nonce ${FAILOVER_CRASH_PROBE_NONCE:0:8}...)"
fi
if ha_target_reachability_cell "after crash takeover"; then :; else :; fi
ha_external_sweep "crash takeover immediate"
ha_recent_dead_streams_cell "crash takeover immediate"

# Verify iperf3 survived the failover
if main_iperf_running; then
	pass "iperf3 survived fw0 reboot (failover to fw1)"
else
	fail "iperf3 DIED during fw0 reboot — failover broke TCP connections"
fi

# ── Phase 4: Wait for fw0 to come back as secondary (no auto-preempt) ─

info "Waiting for fw0 to reboot and rejoin as secondary (max ${REBOOT_WAIT}s)"

# Wall-clock budget (#1880): the old `seq 1 $REBOOT_WAIT` loop counted
# ITERATIONS as seconds, but each iteration costs ~1.2s (1s sleep +
# ~240ms incus exec), so "60s" silently meant ~74s and the PASS message
# under-reported by ~23%. Measured comebacks on the loss userspace
# cluster: ~22s clean (sysrq), so 60s wall keeps ~2.7x headroom.
fw0_back=false
fw0_active_at=""
wait_start=$SECONDS
crash_post_external_done=false
while (( SECONDS - wait_start < REBOOT_WAIT )); do
	if [[ "$crash_post_external_done" != true ]] && (( SECONDS - wait_start >= 10 )); then
		ha_external_sweep "crash post-10s"
		ha_recent_dead_streams_cell "crash post-10s"
		crash_post_external_done=true
	fi
	if wait_for_instance "$FW0" 1; then
		fw0_back=true
		fw0_active_at=$SECONDS
		info "fw0 xpfd active after $((SECONDS - wait_start))s"
		break
	fi
done
if [[ "$crash_post_external_done" != true ]]; then
	crash_elapsed=$((SECONDS - wait_start))
	if (( crash_elapsed < 10 )); then
		sleep $((10 - crash_elapsed))
	fi
	ha_external_sweep "crash post-10s"
	ha_recent_dead_streams_cell "crash post-10s"
fi

if $fw0_back; then
	pass "fw0 xpfd restarted after reboot"
else
	fail "fw0 xpfd did not come back within ${REBOOT_WAIT}s"
fi

# #18614 (was the #11872 resync): a crash reboot brings fw0 back on its RTC,
# and a skew past the fabric-auth window breaks the failback below. An
# operator's cluster gets no clock help, so neither does this smoke: wait for
# NTP to converge on both nodes, record the skew and the time it took, and fail
# the cell when it does not converge. XPF_FAILOVER_CLOCK_RESYNC=1 is the
# recorded no-NTP escape (test/incus/failover-clock-lib.sh).
#
# The wait spends time IPERF_DURATION_MIN already pays for, so the main stream
# still outlives every bounded window: the REBOOT_WAIT the comeback left unused
# plus the 20 s settle below. That is about 58 s after a measured 22 s
# comeback. The floor is 40 s, over 2x the measured 17-18 s convergence; it
# only binds after a comeback slower than 40 s (measured 19-22 s), and its at
# most 20 s overshoot is paid for by CLOCK_FLOOR_OVERSHOOT in
# IPERF_DURATION_MIN. An explicit
# XPF_FAILOVER_CLOCK_BUDGET_S wins. A VOID (no time source, no measurement)
# goes through void(), so the run exits 77 and the row is VOID, not FAIL.
fw0_active_at="${fw0_active_at:-$SECONDS}"
clock_budget=$(( wait_start + REBOOT_WAIT + 20 - SECONDS ))
(( clock_budget >= 40 )) || clock_budget=40
XPF_FAILOVER_CLOCK_BUDGET_S="${XPF_FAILOVER_CLOCK_BUDGET_S:-$clock_budget}" \
	failover_clock_cell pass-fail "fw0 crash reboot" "$FW0" "$FW1" "$FW0" || true


# Wait for cluster to stabilize (gRPC takes ~15s after systemctl active): 20 s
# after xpfd came back, part of which the clock wait above may already have
# spent.
settle=$(( fw0_active_at + 20 - SECONDS ))
(( settle <= 0 )) || sleep "$settle"

# Verify fw0 is secondary for EVERY redundancy group (NOT primary — no auto-preempt)
#
# These two assertions were `grep -q "node0.*secondary"` / `grep -q "node1.*primary"`
# over the whole status output — the #7368 shape, which the precondition above
# already fixed but which survived here. Unscoped, it does not just admit a
# partial state: because the secondary branch is tried FIRST, a cluster that
# auto-preempted for RG1 while staying secondary for RG0 matched it and reported
# PASS, leaving the elif that names the auto-preempt regression unreachable in
# precisely the mixed case it exists to catch. The failback loop below is already
# per-RG (`grep -A1 "Redundancy group: $rg"`); this phase was the gap between it
# and the per-RG precondition.
fw0_status_after=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null)
if printf '%s\n' "$fw0_status_after" | deploy_node_role_every_rg_ok node0 secondary; then
	pass "fw0 rejoined as secondary for every redundancy group (no auto-preempt)"
elif printf '%s\n' "$fw0_status_after" | deploy_node_role_every_rg_ok node0 primary; then
	fail "fw0 auto-preempted to primary for every redundancy group (should stay secondary)"
else
	fail "fw0 is neither secondary nor primary for EVERY redundancy group after rejoin — a MIXED or unreadable state. A mixed state is itself the auto-preempt regression, on a subset of RGs:
$fw0_status_after"
fi

# Verify fw1 is still primary for EVERY redundancy group
fw1_status_after=$(incus exec "$FW1" -- cli -c 'show chassis cluster status' 2>/dev/null)
if printf '%s\n' "$fw1_status_after" | deploy_node_role_every_rg_ok node1 primary; then
	pass "fw1 remains primary for every redundancy group after fw0 rejoin"
else
	fail "fw1 is not primary for every redundancy group after fw0 rejoin:
$fw1_status_after"
fi

# Verify iperf3 still running
if main_iperf_running; then
	pass "iperf3 survived fw0 rejoin"
elif failover_main_iperf_result_complete /tmp/iperf3-failover.log; then
	void "iperf3 completed before manual failback; no client remained to witness the failback event"
else
	fail "iperf3 DIED during fw0 rejoin"
fi

# ha_run_rg02_failback -- after the measured RG1 slice, move RG0 and RG2 to
# fw0 (each RG must be explicitly failed over; per-RG election is
# independent). Sets all_primary, slowest, failback_at_seconds (the last RG's
# poll-observed landing, for the stream oracle) and, for the planned-move
# scoring (#18617), failback_request_at_seconds (each request's instant, taken
# BEFORE it is sent) and failback_landed_at_seconds (each poll-observed
# landing), both "a b" lists against the iperf start clock.
ha_run_rg02_failback() {
	local rg fo_start fo_elapsed moved reply
	failback_at_seconds=0
	failback_epoch=""
	failback_request_at_seconds=""
	failback_landed_at_seconds=""
	info "Manual failover: requesting fw1 to failover RG0 and RG2 to fw0"
	for rg in 0 2; do
		failback_request_at_seconds="${failback_request_at_seconds:+$failback_request_at_seconds }$((SECONDS - iperf_start_seconds))"
		# stderr is CAPTURED, not discarded. `2>/dev/null` here hid every refusal
		# this command can return, so a run that printed "Manual failover triggered"
		# and a run that printed nothing at all were the same transcript (#9452).
		reply=$(incus exec "$FW1" -- cli -c "request chassis cluster failover redundancy-group $rg" 2>&1) || true
		[[ -z "$reply" ]] || sed 's/^/    /' <<<"$reply"
		ha_planned_reply_note "$rg" "$reply"
	done

	# Verify fw0 is now primary for RG0 and RG2. RG1 was checked from both node
	# status queries at phase-mid and phase-post above.
	#
	# A BOUNDED POLL, not a fixed `sleep 5`. The fixed sleep could not tell "the
	# transfer was refused" from "the transfer is still in flight", and #9452 was
	# the second: an RG moved 19-30s later, when the rejoining node's bounded
	# #7162 startup promotion hold expired. So the cell was reading a real outage —
	# fw1 had already demoted, leaving the RG owned by NEITHER node — and reporting
	# it as a refusal, while simply lengthening the sleep would report a 30s
	# blackhole as a pass.
	#
	# Polling gives the cell the ELAPSED time, which separates the two; the bound
	# stays tight enough that the blackhole #9452 fixed still reds. Each RG is
	# polled in turn, so later RGs are not charged the earlier ones' wait.
	all_primary=true
	if [[ "$RG1_FAILBACK_SETTLED" != true ]]; then
		all_primary=false
	fi
	slowest="$RG1_FAILBACK_ELAPSED"
	for rg in 0 2; do
		fo_start=$(date +%s)
		moved=0
		while :; do
			if incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null |
				grep -A1 "Redundancy group: $rg" | grep -q "node0.*primary"; then
				moved=1
				break
			fi
			if (($(date +%s) - fo_start >= MANUAL_FAILOVER_DEADLINE)); then
				break
			fi
			sleep 1
		done
		fo_elapsed=$(($(date +%s) - fo_start))
		if ((moved)); then
			failback_epoch=$(date +%s.%N) # #18692: sub-second twin of the next line
			failback_at_seconds=$((SECONDS - iperf_start_seconds))
			failback_landed_at_seconds="${failback_landed_at_seconds:+$failback_landed_at_seconds }${failback_at_seconds}"
			if ((fo_elapsed > slowest)); then
				slowest=$fo_elapsed
			fi
			info "RG$rg moved to fw0 in ${fo_elapsed}s"
		else
			all_primary=false
			fail "fw0 is not primary for RG$rg ${MANUAL_FAILOVER_DEADLINE}s after manual failover. fw1 has ALREADY demoted, so for this whole window RG$rg is owned by NEITHER node: transit is blackholed and nothing answers proxy-ARP for the pool-NAT address. That is an outage, not a declined request — read the elapsed time and the readiness reasons below rather than assuming a refusal (#9452)
$(rg_ownership_diagnosis "$rg")"
		fi
	done
}

# ha_build_planned_move_args -- planned_move_args (the producer's
# --planned-move list) and planned_moves_registered, from the instants the RG1
# slice and the RG0/RG2 failback recorded. Each move is anchored at its
# request(s) AND its observed landing(s): T is integer SECONDS since the iperf
# launch, up to ~1 s off iperf's own clock, and a landing takes 1.3-3 s, so
# one anchor would leave part of the move outside its window. A move that did
# not land is not registered; its cells already failed.
ha_build_planned_move_args() {
	local anchors
	planned_move_args=()
	planned_moves_registered=0
	if [[ -n "${rg1_move_at_seconds:-}" && -n "${rg1_move_landed_at_seconds:-}" ]]; then
		planned_move_args+=(--planned-move "rg1-split=${rg1_move_at_seconds},${rg1_move_landed_at_seconds}")
		planned_moves_registered=$((planned_moves_registered + 1))
	fi
	if [[ -n "${failback_request_at_seconds:-}" && -n "${failback_landed_at_seconds:-}" ]]; then
		anchors="${failback_request_at_seconds} ${failback_landed_at_seconds}"
		planned_move_args+=(--planned-move "rg0-rg2-failback=${anchors// /,}")
		planned_moves_registered=$((planned_moves_registered + 1))
	fi
}

# ha_planned_move_cells <metrics.json> <registered> -- one cell per planned
# move the producer scored (#18617): PASS (no stream stalled), COST (one
# stream stalled at most 10 s and recovered: H11's COST, judged
# master-relative through cells_cost), FAIL (an aggregate outage, more than one
# stream stalled, a longer stall, or a stream that never recovered). A count
# that does not match what was registered is VOID: a move went unscored. Each
# move also records its transition dip as HARNESS_METRIC lines: the low-share
# stream count, the minimum per-stream rate and the in-window aggregate rate
# (planned_<move>_*), read against master's rows like cells_cost.
ha_planned_move_cells() {
	local metrics="$1" registered="$2" lines verdict label text scored=0
	if ! lines=$(python3 - "$metrics" <<'PY'
import json, sys
moves = json.load(open(sys.argv[1], encoding="utf-8")).get("planned_moves")
if not isinstance(moves, list):
    raise SystemExit(2)
for m in moves:
    anchors = ", ".join(f"{a:g}" for a in m["anchors"])
    print(f"{m['verdict']}\t{m['label']}\t{m['text']} (anchors {anchors} s)")
    # Per-move transition-dip metrics for the ledger (person-read against
    # master's rows, like cells_cost; not an automated band).
    key = "planned_" + "".join(c if c.isalnum() else "_" for c in m["label"].lower())
    print(f"METRIC\t{key}_low_share_streams={len(m.get('low_share_streams') or [])}")
    for field in ("min_stream_gbps", "window_aggregate_gbps"):
        if isinstance(m.get(field), (int, float)):
            print(f"METRIC\t{key}_{field}={m[field]:.3f}")
PY
	); then
		void "iperf3 planned-move scoring absent from the metrics"
		return 0
	fi
	while IFS=$'\t' read -r verdict label text; do
		[[ -n "$verdict" ]] || continue
		if [[ "$verdict" == METRIC ]]; then
			echo "HARNESS_METRIC: ${label}"
			continue
		fi
		scored=$((scored + 1))
		case "$verdict" in
		PASS) pass "iperf3 planned move ${label}: ${text}" ;;
		COST) cost "iperf3 planned move ${label}: ${text} (H11 COST, judged master-relative)" ;;
		FAIL) fail "iperf3 planned move ${label}: ${text}" ;;
		*) void "iperf3 planned move ${label}: unrecognised verdict ${verdict}" ;;
		esac
	done <<<"$lines"
	if ((scored != registered)); then
		void "iperf3 planned moves: ${registered} registered, ${scored} scored"
	fi
}

# ── Phase 4b: Manual failover — fw0 becomes primary again ───────────

info "Manual failback: measuring isolated RG1 from fw1/node1 to fw0/node0"
# M1 planned-move call-site fixture begin
rg1_move_at_seconds=""
rg1_move_landed_at_seconds=""
ha_run_rg1_failback_slice
ha_run_rg02_failback
# M1 planned-move call-site fixture end
if $all_primary; then
	pass "fw0 became primary for all RGs after manual failback (slowest ${slowest}s of ${MANUAL_FAILOVER_DEADLINE}s budget)"
fi
info "Recorded planned failback at ${failback_request_at_seconds:-none} s (requests) and ${failback_landed_at_seconds:-none} s (landed) after iperf start; last RG moved at ${failback_at_seconds}s"
echo "HARNESS_METRIC: planned_reply_transfer=${PLANNED_REPLY_TRANSFER}"
echo "HARNESS_METRIC: planned_reply_fallback=${PLANNED_REPLY_FALLBACK}"
echo "HARNESS_METRIC: planned_reply_triggered=${PLANNED_REPLY_TRIGGERED}"
echo "HARNESS_METRIC: planned_reply_other=${PLANNED_REPLY_OTHER}"
ha_planned_reply_verdict "$PLANNED_REPLY_FALLBACK"

# Verify iperf3 survived manual failover
if main_iperf_running; then
	pass "iperf3 survived manual failover"
elif failover_main_iperf_result_complete /tmp/iperf3-failover.log; then
	void "iperf3 completed before manual failback; no client remained to witness the failback event"
else
	fail "iperf3 DIED during manual failover"
fi

# #9087: re-read ownership AFTER the full crash-failover + manual-failback
# cycle. This is the state the NEXT run's preflight observes, and it is the one
# that was leaking: fw1 installs the entry while primary during the crash
# phase, steps back down at the failback, and used to keep it.
# #16471: when the pool phase is VOID there is no pool address to own, so
# this cell must not read the (empty) POOL_NAT_ADDR as a 0/0 owner failure.
if [[ -n "$POOL_VOID_REASON" ]]; then
	void "proxy-ARP ownership was NOT MEASURED after the crash failover AND the manual failback: ${POOL_VOID_REASON}"
	void "#8280 post-failback pool-mode NAT was NOT MEASURED: ${POOL_VOID_REASON}"
else
check_proxy_arp_ownership "after the crash failover AND the manual failback"
fi

# ── #8280: the allocator still works AFTER a full role-change cycle ──
#
# THE STATE THIS ENTERS, which is the whole point of the phase. By this line
# fw0 has been primary -> secondary (crash) -> primary (manual failback). The
# pool ports it originally claimed were imported by fw1 as RESERVATIONS
# (reserve_flow -> occupancy.reserve -> claim_offset), then fw1 became primary
# and owned them, then primacy came back. A fresh claim now walks the recycle
# FIFO in exactly the post-churn state #7174 M13 is about: reserved-then-
# released tokens, and an `occupied` counter that must still agree with the
# bitmap. A leak leaves ports unclaimable; a drifted counter reports the address
# full when it is not. Either way this probe gets no translation.
#
# The sessions are CLEARED first. A surviving session from before the failover
# would satisfy "a pool-translated session exists" without a single new claim,
# which is a cell that passes without entering the state it names.
#
# The allocator and data path are both asserted below. #8297 fixed the
# proxy-ARP ownership needed for a pool-mode handshake; #10146 promotes the
# formerly known-gap #8341 data-path check to a real assertion.
if [[ "$POOL_NAT_SMOKE" == 1 && -n "$POOL_LAN_IF" ]]; then
	incus exec "$FW0" -- cli -c "clear security flow session source-prefix ${POOL_SRC}" &>/dev/null || true
	# A probe that never started measured nothing, and a previous run's log
	# would otherwise be scored as this run's (#18567 review). Remove the old
	# log and pidfile in a separate exec inside failover_start_pool_probe and
	# track whether launch succeeded.
	# #19205: poll fw0 sessions WHILE the live -t 6 probe is transferring, then
	# wait for the probe process to finish before reading its log so we neither
	# sample after clean TCP close/expiry (#19175) nor score an incomplete log
	# before iperf3 writes "iperf Done.".
	pool_probe_started=1
	failover_start_pool_probe "$POOL_SRC" "$IPERF_TARGET" "$POOL_POST_PORT" \
		/tmp/iperf3-pool-8280-post.log /tmp/iperf3-pool-8280-post.pid \
		"$POOL_POST_DURATION" "$POOL_POST_TIMEOUT" || pool_probe_started=0
	post_pool=""
	pool_wait_rc=0
	if [[ "$pool_probe_started" == 1 ]]; then
		post_pool=$(failover_poll_pool_sessions pool_session_count "$FW0" \
			"$POOL_POST_POLL_COUNT" "$POOL_POST_POLL_INTERVAL" "$POOL_POST_POLL_WALL")
		pool_query_err_sync
		if failover_wait_pool_probe /tmp/iperf3-pool-8280-post.pid \
			"$POOL_SRC" "$IPERF_TARGET" "$POOL_POST_PORT" "$POOL_POST_WAIT"; then
			pool_wait_rc=0
		else
			pool_wait_rc=$?
		fi
	fi
	if [[ "$pool_probe_started" != 1 ]]; then
		void "#8280/#8341: the post-failback pool probe could not be started on ${CLUSTER_LAN_HOST}, so neither the allocator nor the pool-mode data path was measured after the role change (#18567)"
	elif [[ "$post_pool" == VOID ]]; then
		fail "#8280: the post-failback session query returned no listing, so the allocator's state after the role change was NOT MEASURED — see the admission note above. A VOID here is NOT evidence the allocator is healthy. Query stderr: ${POOL_QUERY_ERR:-<none>}"
	elif [[ "$post_pool" -ge 1 ]]; then
		pass "the pool allocator still hands out a translation after a full primary->secondary->primary cycle"
		# #8297 fixed the proxy-ARP ownership needed for a pool-mode handshake,
		# so the data-path half of this phase is now assertable. #8341 is a
		# separate regression: the allocator can hand out a translation while
		# TCP still fails before egress. The assertion below keeps those two
		# observations distinct.
		# #10146 promotes the formerly known-gap #8341 check to a real
		# assertion. A successful iperf3 run emits `iperf Done.`; matching
		# that positive result avoids treating an arbitrary error message as
		# proof that the pool-mode TCP flow connected.
		# #18567: a "server is busy" reply is a probe collision on the iperf3
		# server, not the #8341 defect (the reply itself crossed the firewall),
		# so it is a VOID with that reason.
		# #19205: score the log only when the probe exited cleanly (rc=0) or
		# was terminated after outliving POOL_POST_WAIT (rc=124); an inspection
		# or transport error (rc=2) must VOID rather than score an in-flight log.
		if [[ "$pool_wait_rc" != 0 && "$pool_wait_rc" != 124 ]]; then
			void "a pool-mode TCP flow was NOT MEASURED after the role change: could not confirm probe completion on ${CLUSTER_LAN_HOST} (wait rc=${pool_wait_rc}; #19205)"
		else
			pool_log=$(incus exec "$CLUSTER_LAN_HOST" -- tail -5 /tmp/iperf3-pool-8280-post.log 2>&1 || echo "(pool probe log unreadable)")
			case "$(failover_pool_probe_verdict "$pool_log")" in
			pass)
				pass "a pool-mode TCP flow connects after the role change (data path, not just allocation)"
				;;
			busy)
				void "a pool-mode TCP flow was NOT MEASURED after the role change: the iperf3 server on ${IPERF_TARGET}:${POOL_POST_PORT} answered busy (another client holds that port; #18567). The busy reply crossed the firewall, but no test ran. Pool probe log tail: ${pool_log}"
				;;
			fail)
				fail "a pool-mode TCP flow did not complete after the role change; the #8341 TCP-specific data-path defect may have returned. Pool probe log tail: ${pool_log}"
				;;
			*)
				fail "the pool probe verdict helper returned an unrecognised verdict; the pool-mode data path was not judged. Pool probe log tail: ${pool_log}"
				;;
			esac
		fi
	else
		fail "after the crash failover AND the manual failback, a FRESH flow from ${POOL_SRC} got NO pool translation. The ports fw1 imported as reservations while it was standby are the ones a reserve/recycle lifecycle bug strands, and this is the only assertion in this suite that enters that state (#8280 / #7174 M13)"
	fi
fi

# #6934: the reported scenario. A manual RG failover moves the RETH virtual MAC,
# so every peer holding a neighbour entry for a VIP or for the stable RETH
# link-local must be corrected by the unsolicited-NA burst. The iperf3 check
# above cannot see a failure here: it is one long-lived IPv4 flow, so it
# survives on established state while a NEW IPv6 flow blackholes.
check_v6_transit "after manual failover"

# #6934: sample the window TWICE, not once. The reported symptom self-heals
# after ~60s with no intervention, and a single probe fired immediately after
# the failover reports a clean pass whether it landed before such a window
# opened or after it closed — a check that cannot distinguish "healthy" from
# "I sampled the wrong instant".
#
# Cost, counted rather than asserted: the 120s iperf3 starts at line ~207 and by
# the time control reaches here the script has already spent 8 + SYNC_WAIT + 3 +
# (reboot wait) + 20 + 5 seconds plus a 5-packet probe. That typically leaves
# ~35-55s of iperf3 still to run. Phase 5 waits for its terminal log marker for
# at most IPERF_DURATION seconds; normally this overlaps the remaining run and
# its final control exchange.
sleep "$V6_RECHECK_DELAY"
check_v6_transit "${V6_RECHECK_DELAY}s after manual failover"

# ── Phase 5: Wait for an iperf3 result and validate it ───────────────

info "Waiting for iperf3 final result (up to ${IPERF_DURATION}s)"

failover_wait_main_iperf_result /tmp/iperf3-failover.log "$IPERF_DURATION" || true

# #18617: the crash is the one EXCUSED window (--event-sec; its detection and
# activation are by design: in the lab about 0.8-1.05 s from the crash when the
# #18570 probe goes unanswered, about 1.2 s more without ack support, then
# 0.34-0.44 s to activate). The harness's own moves are PLANNED (--planned-move).
ha_build_planned_move_args

# Derive the throughput headline only from gate-validated JSON-stream metrics.
# Missing, malformed, or incomplete metrics are VOID evidence, never a
# zero-valued throughput FAIL; valid averages go through the anchored cell.
# M1 JSON capture/gate fixture begin
# ha_crash_resume_at <log> -- #18692/#19188 crash anchor: seconds plus
# uncertainty from the parser's aggregate-stop evidence, else the integer
# anchor. Preserves both fields as T,U when uncertainty > 0 (bare T when 0)
# so --resume-event-sec aligns resume_first_data_start with anchor.latest
# (T + U), matching the crash stream cell.
ha_crash_resume_at() {
	local anchor_args=() line sec unc
	if [[ "${failover_client_clock:-}" =~ ^-?[0-9.]+\ [0-9.]+$ ]]; then
		anchor_args=(--client-clock-offset "${failover_client_clock% *}"
			--client-clock-rtt "${failover_client_clock#* }"
			--crash-epoch "${failover_epoch:-}" --crash-epoch-after "${failover_epoch_after:-}")
	fi
	if [[ -s "${LOCAL_CRASH_PROBE_LOG:-}" && -n "${FAILOVER_CRASH_PROBE_NONCE:-}" ]]; then
		anchor_args+=(--crash-probe "$LOCAL_CRASH_PROBE_LOG"
			--crash-probe-nonce "$FAILOVER_CRASH_PROBE_NONCE")
	fi
	if line=$(python3 "${SCRIPT_DIR}/iperf3_sum_parse.py" --print-crash-anchor \
		--crash-at "$failover_at_seconds" "${anchor_args[@]}" <"$1" 2>/dev/null) &&
		[[ "$line" =~ ^(-?[0-9]+(\.[0-9]+)?)[[:space:]]+([0-9]+(\.[0-9]+)?)([[:space:]]|$) ]]; then
		sec="${BASH_REMATCH[1]}"
		unc="${BASH_REMATCH[3]}"
		if [[ "$unc" =~ ^0+(\.0+)?$ ]]; then
			printf '%s\n' "$sec"
		else
			printf '%s,%s\n' "$sec" "$unc"
		fi
	else
		printf '%s\n' "${failover_at_seconds:-}"
	fi
}
# ha_crash_event_sec <resume_spec> [iperf_log] -- #19206: derive --event-sec
# from ha_crash_resume_at's T[,U] anchor while keeping the 3 s excused window
# unwidened. When [iperf_log] is readable, aligns E to the iperf3 reporting
# bucket containing T: first half of [s_k, e_k) -> s_k (covers a straddling
# crash bucket even with +/- phase jitter), second half -> s_{k+1} (avoids
# masking a majority pre-crash bucket and preserves full post-crash coverage).
# Without a matching bucket/log, falls back to half-up round(T) clamped >= 0;
# on invalid spec, falls back to ${failover_at_seconds:-}.
ha_crash_event_sec() {
	local spec="${1:-}" log_path="${2:-}" aligned
	if aligned=$(python3 -c '
import json, math, sys

parts = sys.argv[1].strip().split(",")
if len(parts) > 2 or any(part == "" for part in parts):
    raise SystemExit(1)
t_lo = float(parts[0])
unc = float(parts[1]) if len(parts) == 2 else 0.0
if not math.isfinite(t_lo) or not math.isfinite(unc) or unc < 0.0:
    raise SystemExit(1)

log_path = sys.argv[2] if len(sys.argv) > 2 else ""

def _bounds(iv):
    if not isinstance(iv, dict):
        return None
    try:
        s = iv.get("sum")
        if isinstance(s, dict) and s.get("start") is not None and s.get("end") is not None:
            a, b = float(s["start"]), float(s["end"])
        else:
            st = iv.get("streams")
            if not isinstance(st, list) or not st:
                return None
            a = float(st[0].get("start") or 0.0)
            b = float(st[-1].get("end") or 0.0)
    except (TypeError, ValueError, AttributeError):
        return None
    if math.isfinite(a) and math.isfinite(b) and b > a:
        return (a, b)
    return None

intervals = []
if log_path:
    try:
        with open(log_path, encoding="utf-8") as fh:
            text = fh.read()
        parsed_json = None
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and isinstance(obj.get("intervals"), list):
                parsed_json = obj["intervals"]
        except Exception:
            pass
        if parsed_json is not None:
            for iv in parsed_json:
                b = _bounds(iv)
                if b is not None:
                    intervals.append(b)
        else:
            for raw in text.splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    ev = json.loads(raw)
                except Exception:
                    continue
                if isinstance(ev, dict) and ev.get("event") == "interval":
                    b = _bounds(ev.get("data"))
                    if b is not None:
                        intervals.append(b)
    except Exception:
        intervals = []

chosen = None
if intervals:
    intervals.sort()
    for idx, (s_k, e_k) in enumerate(intervals):
        if s_k <= t_lo < e_k:
            if (t_lo - s_k) < 0.5 * (e_k - s_k):
                chosen = max(0.0, s_k)
            else:
                chosen = max(0.0, intervals[idx + 1][0] if idx + 1 < len(intervals) else e_k)
            break
        if t_lo < s_k:
            if s_k - t_lo <= 1.0:
                chosen = max(0.0, s_k)
            break

if chosen is not None:
    print(repr(chosen))
else:
    print(max(0, int(math.floor(t_lo + 0.5))))
' "$spec" "$log_path" 2>/dev/null) && [[ "$aligned" =~ ^[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$ ]]; then
		printf '%s\n' "$aligned"
	else
		printf '%s\n' "${failover_at_seconds:-}"
	fi
}
LOCAL_IPERF_LOG="${TMPDIR:-/var/worktrees/.cache/tmpdir}/iperf3-failover.$$.json-stream.log"
LOCAL_IPERF_METRICS="${TMPDIR:-/var/worktrees/.cache/tmpdir}/iperf3-failover.$$.metrics.json"
LOCAL_IPERF_GATE_ERR="${LOCAL_IPERF_METRICS}.gate.err"
LOCAL_IPERF_PRODUCER_ERR="${LOCAL_IPERF_METRICS}.producer.err"
iperf_gate_ok=false
iperf_gate_reason=""

if ! incus exec "$CLUSTER_LAN_HOST" -- cat /tmp/iperf3-failover.log \
	>"$LOCAL_IPERF_LOG" 2>/dev/null; then
	printf '{"ok":false,"error":"metrics_capture_failed"}\n' >"$LOCAL_IPERF_METRICS"
else
	crash_resume_spec=$(ha_crash_resume_at "$LOCAL_IPERF_LOG") \
		|| crash_resume_spec="${failover_at_seconds:-}"
	crash_event_sec=$(ha_crash_event_sec "$crash_resume_spec" "$LOCAL_IPERF_LOG") \
		|| crash_event_sec="${failover_at_seconds:-}"
	if ! python3 "${SCRIPT_DIR}/../../scripts/iperf-json-metrics.py" \
		"$LOCAL_IPERF_LOG" --event-sec "$crash_event_sec" \
		"${planned_move_args[@]}" --event-window-sec 3 \
		--resume-event-sec "$crash_resume_spec" \
		>"$LOCAL_IPERF_METRICS" 2>"$LOCAL_IPERF_PRODUCER_ERR"; then
		printf '{"ok":false,"error":"metrics_parse_failed"}\n' >"$LOCAL_IPERF_METRICS"
	fi
fi

if gate_output=$(ha_metrics_gate "$LOCAL_IPERF_METRICS" 2>"$LOCAL_IPERF_GATE_ERR"); then
	eval "$gate_output"
	iperf_gate_ok=true
else
	iperf_gate_reason=$(<"$LOCAL_IPERF_GATE_ERR")
	[[ -n "$iperf_gate_reason" ]] || iperf_gate_reason="ha_metrics_gate rejected metrics"
fi
# M1 JSON capture/gate fixture end

# ha_zero_interval_details <metrics_json> -- #19188/#19168: extract the active
# zero/low-throughput threshold (Gbit/s), crash-resume excused count, and
# concrete outside-window offending (stream, start-end, optional @wall_start_utc,
# gbps) tuples so verdicts state the threshold honestly and failures reconcile
# directly against the json-stream log and wall-clock journal timestamps.
ha_zero_interval_details() {
	python3 - "$1" <<'PY'
import json, sys

m = json.load(open(sys.argv[1], encoding="utf-8"))
thr = m.get("zero_gbps_threshold", 0.05)
thr_str = f"{thr:g}" if isinstance(thr, (int, float)) else "0.05"
resume_excused = int(m.get("stream_zero_intervals_resume_excused_total", 0))
outside_total = int(m.get("stream_zero_intervals_outside_events_total", 0))
events = m.get("stream_zero_intervals_outside_events") or []
max_show = 16
parts = []
for ev in events[:max_show]:
    if not isinstance(ev, dict):
        continue
    wall = ev.get("wall_start_utc") or ""
    wall_suffix = f" @{wall}" if isinstance(wall, str) and wall else ""
    parts.append(
        f"s{ev['stream']} [{ev['start']:.3f}-{ev['end']:.3f}s{wall_suffix}]={ev['gbps']:.4f}G"
    )
extra = outside_total - len(parts)
if parts and extra > 0:
    parts.append(f"+{extra} more")
print(f"{thr_str}\t{resume_excused}\t{', '.join(parts)}")
PY
}

# #19168: failover_archive_evidence <dir> copies this run's iperf3 evidence
# (the per-stream json-stream log the LAN host keeps at a fixed path that the
# next run overwrites, the metrics JSON, and producer/gate stderr) into <dir>,
# and atomically writes outside-zero-intervals.tsv when metrics.ok is true.
# Runs PASS or FAIL right after the capture/gate block and before any verdict,
# safely under `set -euo pipefail`. Sets FAILOVER_EVIDENCE_ARCHIVED=1 only on
# actual success; any failure warns, cleans up partial files, and returns 0.
failover_archive_evidence() {
	FAILOVER_EVIDENCE_ARCHIVED=0
	local dir="${1:-}" f dst created_dir=0 failed=0 tsv_rc=0
	local -a copied=()
	local default_root keep
	if [[ -z "$dir" ]]; then
		echo "WARNING: empty evidence dir; this run's iperf3 evidence is not archived (#19168)" >&2
		return 0
	fi
	while [[ "$dir" == */ && "$dir" != "/" ]]; do
		dir="${dir%/}"
	done
	if [[ -L "$dir" ]]; then
		echo "WARNING: refusing symlinked evidence dir ${dir}; this run's iperf3 evidence is not archived (#19168)" >&2
		return 0
	fi
	if [[ -e "$dir" && ! -d "$dir" ]]; then
		echo "WARNING: evidence path ${dir} exists and is not a directory; this run's iperf3 evidence is not archived (#19168)" >&2
		return 0
	fi
	if [[ ! -d "$dir" ]]; then
		if ! mkdir -p -- "$dir" 2>/dev/null; then
			echo "WARNING: cannot create the evidence dir ${dir}; this run's iperf3 evidence is not archived (#19168)" >&2
			return 0
		fi
		created_dir=1
	fi
	if [[ -L "$dir" || ! -d "$dir" ]]; then
		echo "WARNING: evidence path ${dir} is not a real directory; this run's iperf3 evidence is not archived (#19168)" >&2
		return 0
	fi
	for f in "${LOCAL_IPERF_LOG:-}" "${LOCAL_IPERF_METRICS:-}" "${LOCAL_IPERF_PRODUCER_ERR:-}" "${LOCAL_IPERF_GATE_ERR:-}"; do
		if [[ -z "$f" ]]; then
			continue
		fi
		if [[ -L "$f" ]]; then
			echo "WARNING: refusing symlinked evidence source ${f} (#19168)" >&2
			failed=1
			break
		fi
		if [[ ! -e "$f" ]]; then
			continue
		fi
		if [[ ! -f "$f" ]]; then
			echo "WARNING: refusing non-regular evidence source ${f} (#19168)" >&2
			failed=1
			break
		fi
		dst="${dir}/$(basename -- "$f")"
		if [[ -L "$dst" ]]; then
			echo "WARNING: refusing symlinked evidence destination ${dst} (#19168)" >&2
			failed=1
			break
		fi
		if [[ -e "$dst" && "$f" -ef "$dst" ]]; then
			echo "WARNING: refusing evidence archive into source dir (${f} == ${dst}) (#19168)" >&2
			failed=1
			break
		fi
		if [[ -d "$dst" ]]; then
			echo "WARNING: refusing directory evidence destination ${dst} (#19168)" >&2
			failed=1
			break
		fi
		if cp -p -- "$f" "$dst" 2>/dev/null; then
			copied+=("$dst")
		else
			echo "WARNING: failed to archive ${f} to ${dir} (#19168)" >&2
			failed=1
			break
		fi
	done
	if [[ "$failed" -eq 0 && "${#copied[@]}" -eq 0 ]]; then
		echo "WARNING: no iperf3 evidence files found to archive into ${dir} (#19168)" >&2
		failed=1
	fi
	if [[ "$failed" -eq 0 && -n "${LOCAL_IPERF_METRICS:-}" && -f "${LOCAL_IPERF_METRICS:-}" && ! -L "${LOCAL_IPERF_METRICS:-}" ]]; then
		tsv_rc=0
		python3 - "$LOCAL_IPERF_METRICS" "$dir" <<'PY' || tsv_rc=$?
import json, os, stat, sys, tempfile

metrics_path, out_dir = sys.argv[1], sys.argv[2]
tsv_path = os.path.join(out_dir, "outside-zero-intervals.tsv")

if os.path.islink(out_dir) or not os.path.isdir(out_dir):
    print(f"WARNING: evidence dir {out_dir} is not a real directory (#19168)", file=sys.stderr)
    sys.exit(2)
if os.path.islink(tsv_path):
    print(f"WARNING: refusing symlinked TSV destination {tsv_path} (#19168)", file=sys.stderr)
    sys.exit(2)

try:
    fd = os.open(metrics_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception as exc:
    print(f"WARNING: cannot read metrics {metrics_path} for TSV ({exc}); skipping outside-zero-intervals.tsv (#19168)", file=sys.stderr)
    sys.exit(3)

if not isinstance(data, dict) or data.get("ok") is not True:
    print(f"WARNING: metrics ok!=true in {metrics_path}; skipping outside-zero-intervals.tsv (#19168)", file=sys.stderr)
    sys.exit(3)

rows = data.get("stream_zero_intervals_outside_events")
if rows is None:
    rows = []
if not isinstance(rows, list):
    print(f"WARNING: malformed stream_zero_intervals_outside_events in {metrics_path}; skipping outside-zero-intervals.tsv (#19168)", file=sys.stderr)
    sys.exit(3)

tmp_path = None
try:
    dir_fd = os.open(out_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        st_dir = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_dir.st_mode):
            raise OSError("not a directory")
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".outside-zero-intervals.", suffix=".tmp", dir=out_dir)
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as out:
                out.write("stream\tstart_s\tend_s\tgbps\twall_start_utc\n")
                for r in rows:
                    if not isinstance(r, dict):
                        continue
                    out.write(
                        f"{r.get('stream', '?')}\t{r.get('start', '')}\t{r.get('end', '')}\t{r.get('gbps', '')}\t{r.get('wall_start_utc', '')}\n"
                    )
                out.flush()
                os.fsync(out.fileno())
        except Exception:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise
        if os.path.islink(tsv_path):
            os.unlink(tmp_path)
            print(f"WARNING: refusing symlinked TSV destination {tsv_path} (#19168)", file=sys.stderr)
            sys.exit(2)
        os.replace(tmp_path, tsv_path)
        tmp_path = None
    finally:
        os.close(dir_fd)
except SystemExit:
    raise
except Exception as exc:
    if tmp_path and os.path.exists(tmp_path):
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    print(f"WARNING: failed writing {tsv_path}: {exc} (#19168)", file=sys.stderr)
    sys.exit(2)
PY
		if [[ "$tsv_rc" -eq 0 ]]; then
			copied+=("${dir}/outside-zero-intervals.tsv")
		elif [[ "$tsv_rc" -ne 3 ]]; then
			failed=1
		fi
	fi
	if [[ "$failed" -ne 0 ]]; then
		if (( ${#copied[@]} > 0 )); then
			rm -f -- "${copied[@]}" 2>/dev/null || true
		fi
		if [[ "$created_dir" -eq 1 ]]; then
			rmdir -- "$dir" 2>/dev/null || true
		fi
		echo "WARNING: failover iperf3 evidence archiving to ${dir} failed; partial files cleaned up (#19168)" >&2
		return 0
	fi
	FAILOVER_EVIDENCE_ARCHIVED=1
	if [[ "${FAILOVER_ARTIFACT_CUSTOM:-0}" -eq 0 ]]; then
		default_root="${TMPDIR:-/var/worktrees/.cache/tmpdir}/failover-evidence"
		keep="${FAILOVER_ARTIFACT_KEEP:-20}"
		if [[ ! -L "$default_root" && -d "$default_root" ]]; then
			python3 - "$default_root" "$dir" "$keep" <<'PY' || true
import os, re, shutil, sys

root, current_dir, keep_raw = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    keep = int(keep_raw)
except ValueError:
    print(f"WARNING: invalid FAILOVER_ARTIFACT_KEEP={keep_raw!r}; skipping evidence retention prune (#19168)", file=sys.stderr)
    sys.exit(0)
if keep < 1:
    print(f"WARNING: FAILOVER_ARTIFACT_KEEP={keep} < 1; skipping evidence retention prune (#19168)", file=sys.stderr)
    sys.exit(0)
if os.path.islink(root) or not os.path.isdir(root):
    sys.exit(0)
root_real = os.path.realpath(root)
cur_real = os.path.realpath(current_dir)
if os.path.dirname(cur_real) != root_real:
    sys.exit(0)
cur_name = os.path.basename(cur_real)
run_pat = re.compile(r"^\d{8}T\d{6}Z-\d+$")
entries = []
try:
    for entry in os.scandir(root_real):
        if not run_pat.match(entry.name):
            continue
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        ts_part = entry.name.split("-", 1)[0]
        entries.append((ts_part, st.st_mtime_ns, entry.name, entry.path))
except OSError as exc:
    print(f"WARNING: cannot scan evidence root {root_real}: {exc} (#19168)", file=sys.stderr)
    sys.exit(0)
entries.sort()
to_remove = len(entries) - keep
removed = 0
for _, _, name, path in entries:
    if removed >= to_remove:
        break
    if name == cur_name:
        continue
    try:
        shutil.rmtree(path)
        removed += 1
    except OSError as exc:
        print(f"WARNING: failed pruning old evidence dir {path}: {exc} (#19168)", file=sys.stderr)
PY
		fi
	fi
	echo "==> failover iperf3 evidence archived to ${dir} (#19168)"
}

FAILOVER_ARTIFACT_KEEP="${FAILOVER_ARTIFACT_KEEP:-20}"
if [[ -z "${FAILOVER_ARTIFACT_DIR:-}" ]]; then
	FAILOVER_ARTIFACT_DIR="${TMPDIR:-/var/worktrees/.cache/tmpdir}/failover-evidence/$(date -u +%Y%m%dT%H%M%SZ)-$$"
	FAILOVER_ARTIFACT_CUSTOM=0
else
	FAILOVER_ARTIFACT_CUSTOM=1
fi
FAILOVER_EVIDENCE_ARCHIVED=0
failover_archive_evidence "$FAILOVER_ARTIFACT_DIR"

if [[ "$iperf_gate_ok" == true ]]; then
	zero_gbps_threshold="0.05"
	resume_excused=0
	outside_zero_events=""
	if zero_details=$(ha_zero_interval_details "$LOCAL_IPERF_METRICS" 2>/dev/null); then
		IFS=$'\t' read -r zero_gbps_threshold resume_excused outside_zero_events <<<"$zero_details"
		[[ -n "$zero_gbps_threshold" ]] || zero_gbps_threshold="0.05"
		[[ -n "$resume_excused" ]] || resume_excused=0
	fi
	# Recorded for the master-relative comparison (the ledger's
	# whole_run_zero_intervals), gated only when MAX_ZERO_INTERVALS is set.
	echo "HARNESS_METRIC: whole_run_zero_intervals=${zero_intervals_total}"
	if [[ -n "$MAX_ZERO_INTERVALS" ]]; then
		ha_emit_verdict "iperf3 whole-run zero/low-throughput (<= ${zero_gbps_threshold} Gbit/s) intervals (${zero_intervals_total}, limit ${MAX_ZERO_INTERVALS})" \
			ha_counter_at_most_verdict "$zero_intervals_total" "$MAX_ZERO_INTERVALS" "whole-run zero/low (<= ${zero_gbps_threshold} Gbit/s) intervals"
	else
		info "iperf3 whole-run zero/low-throughput (<= ${zero_gbps_threshold} Gbit/s) intervals: ${zero_intervals_total} (recorded as whole_run_zero_intervals and judged master-relative, not gated: the crash's by-design detection and activation, about 1.1-1.5 s in the lab, alone zero every stream)"
	fi
	outside_events_note=""
	if [[ -n "$outside_zero_events" ]]; then
		outside_events_note="; events: ${outside_zero_events}"
	fi
	if [[ "$stream_zero_intervals_outside_events_total" != 0 && "${FAILOVER_EVIDENCE_ARCHIVED:-0}" -eq 1 ]]; then
		outside_events_note="${outside_events_note}; evidence ${FAILOVER_ARTIFACT_DIR}"
	fi
	ha_emit_verdict "iperf3 whole-run per-stream zero/low (<= ${zero_gbps_threshold} Gbit/s) intervals outside the crash and planned-move windows (${stream_zero_intervals_outside_events_total}, limit ${MAX_STREAM_ZERO_INTERVALS} via MAX_STREAM_ZERO_INTERVALS; ${zero_streams_outside_events_total} affected stream(s); ${stream_zero_intervals_total} total${outside_events_note})" \
		ha_counter_at_most_verdict "$stream_zero_intervals_outside_events_total" "$MAX_STREAM_ZERO_INTERVALS" "whole-run per-stream zero/low (<= ${zero_gbps_threshold} Gbit/s) intervals outside the [T, T+3] windows (MAX_STREAM_ZERO_INTERVALS)"
	info "iperf3 whole-run zero/low-throughput (<= ${zero_gbps_threshold} Gbit/s) streams: ${zero_streams_total} (${zero_streams_outside_events_total} outside the crash and planned-move windows)"
	# #18692: zero/low seconds of streams that resumed before the crash cell's
	# 10 s FAIL line are that cell's COST, not "outside" zeros; the count is
	# recorded so the excusal itself stays visible.
	echo "HARNESS_METRIC: crash_resume_excused_zero_intervals=${resume_excused}"
	info "iperf3 per-stream zero/low (<= ${zero_gbps_threshold} Gbit/s) intervals of streams that resumed within the crash cell's 10 s line (not counted outside): ${resume_excused}"
	ha_planned_move_cells "$LOCAL_IPERF_METRICS" "$planned_moves_registered"
	pass "iperf3 sender retransmits ${retransmits}"
	if [[ -n "$MAX_RETRANSMITS" ]]; then
		ha_emit_verdict "iperf3 retransmits ${retransmits} (limit ${MAX_RETRANSMITS})" \
			ha_counter_at_most_verdict "$retransmits" "$MAX_RETRANSMITS" "retransmits"
	fi
	if [[ -n "$MAX_RETRANSMITS_PER_GBPS" ]]; then
		if [[ ! "$MAX_RETRANSMITS_PER_GBPS" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
			void "iperf3 retransmits-per-Gbps limit is malformed: ${MAX_RETRANSMITS_PER_GBPS}"
		else
			retrans_per_gb="$(awk -v retransmits="$retransmits" -v throughput="$avg_gbps" \
				'BEGIN { if (throughput <= 0) print 0; else printf "%.3f", retransmits / throughput }')"
			if awk "BEGIN{exit !(${retrans_per_gb} <= ${MAX_RETRANSMITS_PER_GBPS})}"; then
				pass "iperf3 retransmits per Gbps ${retrans_per_gb} within limit ${MAX_RETRANSMITS_PER_GBPS}"
			else
				fail "iperf3 retransmits per Gbps ${retrans_per_gb} exceed limit ${MAX_RETRANSMITS_PER_GBPS}"
			fi
		fi
	fi
	if [[ "$collapse_detected" == true ]]; then
		fail "iperf3 interval collapse detected: ${collapse_reason}"
	else
		pass "iperf3 interval collapse not detected"
	fi
	completion_grace="${IPERF_COMPLETION_GRACE_SEC:-2}"
	if [[ "$completed" == true ]]; then
		pass "iperf3 completed successfully"
	elif awk "BEGIN{exit !(${observed_end_sec} >= (${IPERF_DURATION} - ${completion_grace}))}"; then
		if awk "BEGIN{exit !(${avg_gbps} >= ${MIN_THROUGHPUT})}"; then
			pass "iperf3 data transfer completed (${avg_gbps} Gbps) — observed JSON duration with adequate throughput"
		else
			fail "iperf3 reached the expected JSON duration but throughput was below ${MIN_THROUGHPUT} Gbps"
		fi
	else
		VOID=$((VOID + 1))
		echo "  VOID iperf3 completion: JSON stream has no end event and observed ${observed_end_sec}s is short of the effective duration"
	fi
else
	void "iperf3 whole-run JSON metrics unavailable: ${iperf_gate_reason}"
fi

# M1 JSON verdict fixture begin
# Only gate-validated JSON metrics may produce the anchored throughput cell.
# A rejected document is ordinary VOID evidence, not a zero-throughput FAIL.
if [[ "$iperf_gate_ok" == true ]]; then
	evidence_note="json-stream avg_gbps from ${LOCAL_IPERF_METRICS}; ${full_interval_count} full intervals"
	throughput_verdict=$(iperf_throughput_json_verdict "$MIN_THROUGHPUT" "$avg_gbps" "$evidence_note")
	case "$throughput_verdict" in
	PASS\ *) pass "${throughput_verdict#PASS }" ;;
	FAIL\ *) fail "${throughput_verdict#FAIL }" ;;
	*)       fail "iperf3 throughput: unrecognised verdict from iperf_throughput_json_verdict: ${throughput_verdict}" ;;
	esac
else
	VOID=$((VOID + 1))
	echo "  VOID iperf3 throughput: ${iperf_gate_reason}"
fi
# M1 JSON verdict fixture end

# #18543: a client that had to be interrupted is its own cell, so the run
# stays red under the right name rather than as a phantom 0.0 Gbps collapse.
if [[ "$iperf_gate_ok" == true ]]; then
	interrupt_verdict=$(iperf_client_interrupt_verdict "$LOCAL_IPERF_METRICS")
	case "$interrupt_verdict" in
	PASS\ *) pass "${interrupt_verdict#PASS }" ;;
	FAIL\ *) fail "${interrupt_verdict#FAIL }" ;;
	*)       void "${interrupt_verdict#VOID }" ;;
	esac
fi

if [[ "$iperf_gate_ok" == true ]]; then
	oracle_error="${LOCAL_IPERF_METRICS}.oracle.err"
	# #18692: the sub-second anchors read at the crash and the failback, and
	# the stream cells' policy (--straggler-cost): FAIL when a stream has not
	# resumed within 10 s, COST when it resumed after 3 s. A cell without a
	# precise anchor is the integer verdict at --crash-at/--failback-at and
	# +/-1 s, VOID when those disagree.
	oracle_anchor_args=(--straggler-cost)
	if [[ "$failover_client_clock" =~ ^-?[0-9.]+\ [0-9.]+$ ]]; then
		oracle_anchor_args+=(--client-clock-offset "${failover_client_clock% *}"
			--client-clock-rtt "${failover_client_clock#* }"
			--crash-epoch "$failover_epoch" --crash-epoch-after "$failover_epoch_after")
		if [[ -n "${failback_epoch:-}" ]]; then
			oracle_anchor_args+=(--failback-epoch "$failback_epoch")
		fi
	else
		info "#18692: the LAN-host clock reading is missing; the stream cells use the integer anchors"
	fi
	if [[ -s "${LOCAL_CRASH_PROBE_LOG:-}" && -n "${FAILOVER_CRASH_PROBE_NONCE:-}" ]]; then
		oracle_anchor_args+=(--crash-probe "$LOCAL_CRASH_PROBE_LOG"
			--crash-probe-nonce "$FAILOVER_CRASH_PROBE_NONCE")
	fi
	if failover_oracles=$(python3 "${SCRIPT_DIR}/iperf3_sum_parse.py" \
		--failover-check --json-stream --streams "$IPERF_STREAMS" \
		--min-throughput-gbps "$MIN_THROUGHPUT" --crash-at "$failover_at_seconds" \
		--failback-at "$failback_at_seconds" \
		"${oracle_anchor_args[@]}" --emit-metrics \
		<"$LOCAL_IPERF_LOG" 2>"$oracle_error"); then
		while IFS= read -r oracle; do
			case "$oracle" in
			PASS\ *) pass "${oracle#PASS }" ;;
			FAIL\ *) fail "${oracle#FAIL }" ;;
			VOID\ *) void "${oracle#VOID }" ;;
			COST\ *) cost "${oracle#COST }" ;;
			METRIC\ *) echo "HARNESS_METRIC: ${oracle#METRIC }" ;;
			*)       fail "iperf3 failover oracle returned an unrecognised verdict: ${oracle}" ;;
			esac
		done <<< "$failover_oracles"
	else
		oracle_reason=$(<"$oracle_error")
		void "iperf3 failover/failback oracle evidence unavailable: ${oracle_reason:-JSON interval parser failed}"
	fi
else
	info "Skipping JSON crash/failback oracle because the whole-run metrics gate rejected its input"
fi

# M1 JSON summary precedence fixture begin
if (( FAIL == 0 && VOID > 0 )); then
	exit 77
fi

# The summary is the one line the harness ledger parses. Its grammar is the
# pair plus ", <k> cost" (#18617: the planned-move COST count, recorded as
# cells_cost, as test-rg-move-soak's is); measured FAIL outranks ordinary
# capture VOID.
echo "  Failover test: $PASS passed, $FAIL failed, ${COST:-0} cost"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if [[ $FAIL -gt 0 ]]; then
	echo
	echo "Failures:"
	for err in "${ERRORS[@]}"; do
		echo "  - $err"
	done
	exit 1
fi
# M1 JSON summary precedence fixture end
