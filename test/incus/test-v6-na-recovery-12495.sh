#!/usr/bin/env bash
#
# test-v6-na-recovery-12495.sh — #12495's LAB leg: fail over an RG carrying
# IPv6 neighbors and decide whether neighbor recovery is attributable to the
# becomeMaster unsolicited-NA burst (vs the daemon RA's SLLA).
#
# THIS IS THE CLUSTER STEP the issue's acceptance asks for, run through the
# #1875 destructive-cluster lease cell (cluster-cell.sh), exactly like every
# other failover smoke: a standalone run re-execs through with-cluster.sh and
# QUEUES behind a held lock; a run already inside a cell proceeds lock-free.
#
# THE PROCEDURE (the attribution design lives in v6-na-recovery-lib-12495.sh
# and is hermetically tested by make test-v6-na-recovery-lib):
#
#   1. PRIME   ping6 the LAN v6 VIP once from the LAN host so it holds a
#              neighbor entry for it. Without this the discriminating entry
#              does not exist and the run can only VOID (UNPRIMED).
#   2. BASELINE  record `ip -6 neigh` for the VIP and the RA-provisioned
#              default gateway, and start a tcpdump for ARP + ND on the LAN
#              host's Ethernet device — an ordinary kernel netdev, so the
#              capture is NOT subject to the firewalls' AF_XDP blindness
#              (#6934's instrument table).
#   3. FAILOVER `request chassis cluster failover redundancy-group $RG` on
#              the current primary. t0 = command ISSUE: since #18559 the
#              command runs the make-before-break transfer and returns only
#              after the peer has promoted (and sent its NA/GARP burst), so
#              an anchor at completion would miss the burst. The neighbour
#              SAMPLING below still starts only after the command returns
#              (1-1.8 s after t0), so the first sampled flip bounds the flip
#              from above at that coarser resolution; any NA in [t0, first
#              sample] is eligible to attribute it.
#   4. SAMPLE   `ip -6 neigh` for both addresses every $V6_NA_POLL_MS for
#              $V6_NA_WINDOW_MS, then 5 pings to the WAN-side v6 target
#              (IPERF_TARGET6, the same 3-of-5 oracle check_v6_transit uses).
#   5. PARSE    the pcap locally (v6-na-parse-12495.py) into normalized
#              NA/RA/ARP/PARSEERR events.
#   6. FAIL BACK to the original primary and verify ownership returned.
#   7. VERDICT  v6na_verdict over the timeline; print the four cells.
#
# EXIT STATUS
#   0 PASS   neighbor recovery recorded AND attributable to the NA burst —
#            the evidence #12495's acceptance asks for.
#   1 FAIL   a defect shape: GARP witness with no NA (the #12201 mutant-A
#            survivor), NA on the wire but the entry never moved while
#            transit blackholed, or attributed recovery with transit dead.
#   2 VOID   the measurement did not decide (blind capture, unprimed
#            baseline, RA-attributed-only recovery, cluster unreachable —
#            the skip pattern for hermetic environments).
#   3 FAILBACK FAILURE — the shared cluster was left failed over. This
#            outranks any measurement outcome: it changes what every other
#            lane measures.
#   4 the decision layer itself is broken.
#
# ENVIRONMENT
#   V6_NA_RG        RG whose RETH carries the LAN v6 VIP (default 2 —
#                   reth1→RG2 on the loss userspace cluster).
#   V6_NA_WINDOW_MS / V6_NA_POLL_MS  observation window / sampling period
#                   (defaults 20000 / 500). LAN_IF: capture interface
#                   (default eth0). cluster-env.sh supplies FW0/FW1/
#                   CLUSTER_LAN_HOST/LAN_VIP4/LAN_VIP6/IPERF_TARGET6.
#   V6_NA_FAILOVER_CONFIRM_DEADLINE  non-negative integer seconds to wait
#                   after the initial failover request for both nodes to
#                   agree that RG ownership moved off PRIMARY_BEFORE
#                   (default 15). Unconfirmed failover aborts VOID (exit 2)
#                   rather than scoring a non-event capture (#19550).
#   V6_NA_EXPECT_MAC  optional expected new-primary RETH MAC for GARP
#                   witness qualification; auto-derived from CLUSTER_CONF
#                   + LAN_VIP4 only when the derived old-primary MAC agrees
#                   with BASE_VIP_MAC.
#   V6_NA_LOG_DIR   evidence directory. On a non-zero exit the raw
#                   cap.pcap, neigh.txt (neighbor timeline) and events.txt
#                   (when produced) are preserved under
#                   $V6_NA_LOG_DIR/v6na-12495-<run-id>/ instead of being
#                   deleted with the scratch dir (#15733). Defaults to a
#                   logs/ dir beside this script (override for CI /
#                   scratch layouts, e.g. /var/worktrees/<lab>/logs).
#                   On a zero (PASS) exit the scratch dir is removed
#                   as before.

set -euo pipefail

_CELL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# #4020/#1875: failover moves nodes on the SHARED loss cluster — serialize.
# shellcheck source=cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "test-v6-na-recovery-12495 $*" "$0" "$@"
# shellcheck source=cluster-env.sh
source "${_CELL_DIR}/cluster-env.sh"
# shellcheck source=v6-na-recovery-lib-12495.sh
source "${_CELL_DIR}/v6-na-recovery-lib-12495.sh"
# shellcheck source=ha-assurance-lib.sh
source "${_CELL_DIR}/ha-assurance-lib.sh"
# shellcheck source=failover-client-lib.sh
source "${_CELL_DIR}/failover-client-lib.sh"

V6_NA_RG="${V6_NA_RG:-2}"
V6_NA_WINDOW_MS="${V6_NA_WINDOW_MS:-20000}"
V6_NA_POLL_MS="${V6_NA_POLL_MS:-500}"
LAN_IF="${LAN_IF:-eth0}"
V6_NA_TRANSIT_MIN="${V6_NA_TRANSIT_MIN:-3}"
V6_NA_TRANSIT_COUNT="${V6_NA_TRANSIT_COUNT:-5}"
FAILOVER_DEADLINE="${FAILOVER_DEADLINE:-300}"
V6_NA_FAILOVER_CONFIRM_DEADLINE="${V6_NA_FAILOVER_CONFIRM_DEADLINE:-15}"
REMOTE_PCAP=/tmp/v6na-12495.pcap

info() { echo "==> $*"; }
cell() { echo "  $*"; }

die_void() { echo "VOID: $*" >&2; exit 2; }

# ── Preflight, including the SKIP pattern for cluster-less environments ──
[[ "$V6_NA_FAILOVER_CONFIRM_DEADLINE" =~ ^[0-9]+$ ]] ||
	die_void "V6_NA_FAILOVER_CONFIRM_DEADLINE must be a non-negative integer, got '${V6_NA_FAILOVER_CONFIRM_DEADLINE}'"
[[ "$FAILOVER_DEADLINE" =~ ^[0-9]+$ ]] ||
	die_void "FAILOVER_DEADLINE must be a non-negative integer, got '${FAILOVER_DEADLINE}'"
command -v python3 >/dev/null 2>&1 || die_void "python3 is required locally to parse the capture"
if ! incus info "$FW0" </dev/null >/dev/null 2>&1; then
	die_void "cluster instance ${FW0} is not reachable — this is the #12495 LAB leg and needs the loss cluster; the hermetic halves are the pkg/vrrp unit pins and make test-v6-na-recovery-lib"
fi
incus exec "$CLUSTER_LAN_HOST" -- sh -c "command -v tcpdump" </dev/null >/dev/null 2>&1 ||
	die_void "tcpdump is not installed on ${CLUSTER_LAN_HOST}; install it before the run (the capture is the instrument)"

# rg_primary <from-node> — prints "node0" or "node1" for V6_NA_RG's primary,
# or nothing when the status output cannot be parsed (fail-closed: callers
# VOID rather than guess; the request text is never ownership proof, #6440).
# #15959: parse by RG BLOCK, never a fixed grep window. The real block is
# 6 lines — header, local row, Takeover/Transfer/Forwarding sub-lines, peer
# row — with the queried host's own row FIRST, so in split state the peer's
# primary row sits 5 lines below the header and `grep -A2` returned empty
# on $FW0, silently skipping the failback. House style (deploy-lib.sh
# deploy_node_rg_role, dhcp-lease-failover.sh): scope by the exact
# `Redundancy group: N` header ($3 == rg) and read $3 == "primary" on a
# node row ($1) inside that block only; sub-lines never parse as rows
# ($1 is "Takeover:"/"Transfer:"/"Forwarding:", and their free text can
# contain the word "primary" — docs/log/6962.md).
rg_primary() {
	local out
	out="$(incus exec "$1" -- cli -c 'show chassis cluster status' </dev/null 2>/dev/null || true)"
	printf '%s\n' "$out" | awk -v rg="${V6_NA_RG}" '
		/^Redundancy group:[[:space:]]/ { inb = ($3 == rg); next }
		inb && ($1 == "node0" || $1 == "node1") && $3 == "primary" { print $1; exit }
	'
}

wait_primary() { # <want-node0-or-node1> <deadline-s> [poll-sleep-s]
	local want="$1" deadline="$2" sleep_s="${3:-2}" start now p0 p1
	start="$(date +%s)"
	while :; do
		p0="$(rg_primary "$FW0")"
		p1="$(rg_primary "$FW1")"
		[[ "$p0" == "$want" && "$p1" == "$want" ]] && return 0
		now="$(date +%s)"
		(( now - start < deadline )) || return 1
		sleep "$sleep_s"
	done
}

# failback_to_primary <want-node0-or-node1> — restore RG ownership to the
# pre-test primary using the #15959 operator sequence (reset + targeted node
# request on the target instance, then wait_primary for peer-agreed ownership).
failback_to_primary() {
	local want_after="$1"
	local want_node_num="${want_after#node}"
	local reset_out="" reset_rc="" target_out="" target_rc=""
	local p0 p1 want_instance
	p0="$(rg_primary "$FW0")"
	p1="$(rg_primary "$FW1")"
	cell "failback: RG${V6_NA_RG} fw0=${p0:-<empty>} fw1=${p1:-<empty>} want=${want_after}"
	if [[ "$p0" != "$want_after" || "$p1" != "$want_after" ]]; then
		want_instance="$FW0"
		[[ "$want_after" == node1 ]] && want_instance="$FW1"
		# #15959/#19550: run reset + targeted request whenever ownership is
		# not already agreed on want_after — including empty/dual-hold views,
		# so a stranded dual-hold actively recovers instead of burning the
		# full FAILOVER_DEADLINE idle. Never discard CLI output/rc; the
		# wait_primary check below remains the verdict (#6440).
		reset_out="$(incus exec "$want_instance" -- cli -c "request chassis cluster failover reset redundancy-group ${V6_NA_RG}" </dev/null 2>&1)" && reset_rc=0 || reset_rc=$?
		cell "failback reset on ${want_instance}: rc=${reset_rc} out=${reset_out:-<empty>}"
		target_out="$(incus exec "$want_instance" -- cli -c "request chassis cluster failover redundancy-group ${V6_NA_RG} node ${want_node_num}" </dev/null 2>&1)" && target_rc=0 || target_rc=$?
		cell "failback targeted node ${want_node_num} on ${want_instance}: rc=${target_rc} out=${target_out:-<empty>}"
	fi
	wait_primary "$want_after" "$FAILOVER_DEADLINE"
}

PRIMARY_BEFORE_FW0="$(rg_primary "$FW0")"
PRIMARY_BEFORE_FW1="$(rg_primary "$FW1")"
if [[ "$PRIMARY_BEFORE_FW0" != "$PRIMARY_BEFORE_FW1" ]] ||
	[[ "$PRIMARY_BEFORE_FW0" != node0 && "$PRIMARY_BEFORE_FW0" != node1 ]]; then
	die_void "cannot determine an agreed current primary for RG${V6_NA_RG} (fw0=${PRIMARY_BEFORE_FW0:-<empty>} fw1=${PRIMARY_BEFORE_FW1:-<empty>}) — refusing to fail over blind"
fi
PRIMARY_BEFORE="$PRIMARY_BEFORE_FW0"
info "RG${V6_NA_RG} primary before: ${PRIMARY_BEFORE} (FW0=node0, FW1=node1)"

GW_LL="$(incus exec "$CLUSTER_LAN_HOST" -- ip -6 route show default </dev/null 2>/dev/null |
	sed -n 's/^default via \([^ ]*\).*/\1/p' | head -1)"
[[ -n "$GW_LL" ]] || die_void "the LAN host has no IPv6 default route to watch — is v6 up on this cluster?"

T="$(mktemp -d /tmp/xpf-v6na-12495.XXXXXX)"
# #15733: the old `trap 'rm -rf "$T"' EXIT` destroyed the raw pcap and
# neighbor timeline on exactly the failing runs they were captured for
# (observed 2026-10-19 live FAIL: verdict printed, evidence deleted).
# On a non-zero exit preserve whatever evidence exists under the run
# log dir; only a PASS (rc 0) cleans the scratch dir up. Preservation
# must never mask or change the run's own exit status, and must never
# fail-open into deleting the only copy when the copy itself fails.
V6_NA_LOG_DIR="${V6_NA_LOG_DIR:-${_CELL_DIR}/logs}"
V6_NA_FAILOVER_ISSUED=0
V6_NA_CAPTURE_STARTED=0
V6_NA_NEED_FAILBACK=0
v6na_on_exit() {
	local rc=$?
	trap - EXIT INT TERM
	set +e
	if [[ "${V6_NA_CAPTURE_STARTED:-0}" == "1" ]]; then
		incus exec "$CLUSTER_LAN_HOST" -- pkill -x tcpdump </dev/null >/dev/null 2>&1 || true
		incus exec "$CLUSTER_LAN_HOST" -- rm -f "$REMOTE_PCAP" /tmp/v6na-12495.tcpdump.log </dev/null >/dev/null 2>&1 || true
	fi
	if [[ "${V6_NA_NEED_FAILBACK:-0}" == "1" ]]; then
		V6_NA_NEED_FAILBACK=0
		if ! failback_to_primary "$PRIMARY_BEFORE"; then
			echo "FAILBACK: RG${V6_NA_RG} did not return to ${PRIMARY_BEFORE} within ${FAILOVER_DEADLINE}s during exit cleanup — the shared cluster is left failed over; fix placement before any other lane runs" >&2
			rc=3
		fi
	fi
	if [[ "${V6_NA_FAILOVER_ISSUED:-0}" == "1" ]]; then
		# #18757: clear ManualFailover holds left by the failover/failback
		# on both nodes and verify no Manual=yes remains.
		ha_teardown_reset_manual_holds "$FW0" "$FW1" "$V6_NA_RG" || true
	fi
	if [[ "$rc" -eq 0 ]]; then
		rm -rf "$T"
		exit 0
	fi
	local dest
	dest="${V6_NA_LOG_DIR}/v6na-12495-$(basename "$T")"
	local kept=0 f
	if mkdir -p "$dest" 2>/dev/null; then
		for f in cap.pcap neigh.txt events.txt; do
			if [[ -e "$T/$f" ]] && cp -a "$T/$f" "$dest/$f" 2>/dev/null; then
				kept=1
			fi
		done
	fi
	if [[ "$kept" -eq 1 ]]; then
		echo "evidence preserved (exit $rc): raw pcap/timeline/events under $dest" >&2
		rm -rf "$T"
	else
		echo "evidence preserved (exit $rc): could not copy to $dest — raw evidence left under $T" >&2
	fi
	exit "$rc"
}
trap v6na_on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── 1. Prime the discriminating entry ────────────────────────────────────
incus exec "$CLUSTER_LAN_HOST" -- ping6 -c 1 -W 2 "$LAN_VIP6" </dev/null >/dev/null 2>&1 ||
	die_void "baseline ping6 to the LAN VIP ${LAN_VIP6} failed — the v6 service is not healthy pre-failover, so a post-failover observation would not be attributable to the transition"

# ── 2. Baseline + capture ───────────────────────────────────────────────
# #20515: query VIP and gateway separately and match each row by its actual
# IPv6 address and device via v6na_parse_neigh_row (never positional head/tail),
# so a missing or wrong-address VIP row can never borrow the gateway MAC.
neigh_query_one() { # <addr>
	incus exec "$CLUSTER_LAN_HOST" -- ip -6 neigh show "$1" </dev/null 2>/dev/null || true
}
norm_neigh() { # <addr> <raw-output> — emit "<ms> NEIGH <addr> <lladdr|none> <state>"
	local addr="$1" raw="$2" parsed
	parsed="$(v6na_parse_neigh_row "$addr" "$LAN_IF" "$raw")"
	printf '%s NEIGH %s %s\n' "$(date +%s%3N)" "$addr" "$parsed"
}
BASE_VIP_RAW="$(neigh_query_one "$LAN_VIP6")"
BASE_GW_RAW="$(neigh_query_one "$GW_LL")"
BASE_VIP_PARSED="$(v6na_parse_neigh_row "$LAN_VIP6" "$LAN_IF" "$BASE_VIP_RAW")"
BASE_GW_PARSED="$(v6na_parse_neigh_row "$GW_LL" "$LAN_IF" "$BASE_GW_RAW")"
printf '%s NEIGH %s %s\n' "$(date +%s%3N)" "$LAN_VIP6" "$BASE_VIP_PARSED" >>"$T/neigh.txt"
printf '%s NEIGH %s %s\n' "$(date +%s%3N)" "$GW_LL" "$BASE_GW_PARSED" >>"$T/neigh.txt"
BASE_VIP_MAC="${BASE_VIP_PARSED%% *}"
[[ "$BASE_VIP_MAC" != none ]] || BASE_VIP_MAC=""
BASE_GW_MAC="${BASE_GW_PARSED%% *}"
[[ "$BASE_GW_MAC" != none ]] || BASE_GW_MAC=""
cell "baseline: ${LAN_VIP6} -> ${BASE_VIP_MAC:-<no entry>}; ${GW_LL} -> ${BASE_GW_MAC:-<no entry>}"

incus exec "$CLUSTER_LAN_HOST" -- sh -c \
	"nohup tcpdump -i ${LAN_IF} -U -n -w ${REMOTE_PCAP} 'arp or (icmp6 and ip6[40] >= 133 and ip6[40] <= 136)' </dev/null >/tmp/v6na-12495.tcpdump.log 2>&1 &" </dev/null ||
	die_void "could not start tcpdump on ${CLUSTER_LAN_HOST}"
V6_NA_CAPTURE_STARTED=1
# Do not infer readiness from a fixed sleep: tcpdump emits its listening
# banner only after opening the capture interface and filter successfully.
# The transition begins only after this positive arming witness, which makes
# an absent NA meaningful rather than a pre-capture race.
CAPTURE_READY=0
for _ in {1..20}; do
	if incus exec "$CLUSTER_LAN_HOST" -- grep -q '^tcpdump: listening on ' /tmp/v6na-12495.tcpdump.log </dev/null 2>/dev/null; then
		CAPTURE_READY=1
		break
	fi
	sleep 1
done
(( CAPTURE_READY == 1 )) || die_void "tcpdump did not confirm capture readiness within 20s; no failover was requested"
cell "capture armed: $(incus exec "$CLUSTER_LAN_HOST" -- grep '^tcpdump: listening on ' /tmp/v6na-12495.tcpdump.log </dev/null | head -1)"

# ── 3. Fail over and verify ownership moved ─────────────────────────────
REQUEST_NODE="$FW0"
EXPECTED_AFTER="node1"
if [[ "$PRIMARY_BEFORE" == node1 ]]; then
	REQUEST_NODE="$FW1"
	EXPECTED_AFTER="node0"
fi
EXPECT_NEW_MAC="${V6_NA_EXPECT_MAC:-}"
if [[ -z "$EXPECT_NEW_MAC" && -n "${CLUSTER_CONF:-}" && -r "${CLUSTER_CONF:-}" && -n "${LAN_VIP4:-}" ]]; then
	if read -r _reth_fw0_mac _reth_fw1_mac < <(failover_lan_reth_macs "$CLUSTER_CONF" "$LAN_VIP4" 2>/dev/null); then
		if [[ "$EXPECTED_AFTER" == node1 ]]; then
			_expect_old_mac="$_reth_fw0_mac"
			_expect_new_mac="$_reth_fw1_mac"
		else
			_expect_old_mac="$_reth_fw1_mac"
			_expect_new_mac="$_reth_fw0_mac"
		fi
		# Guard against mismatched CLUSTER_CONF (different cluster-id, RETH
		# index, or override): adopt EXPECT_NEW_MAC only when the derived
		# old-primary MAC agrees with the live baseline VIP MAC.
		if [[ -n "$BASE_VIP_MAC" ]]; then
			if [[ "$(v6na_mac_norm "$BASE_VIP_MAC")" == "$(v6na_mac_norm "$_expect_old_mac")" ]]; then
				EXPECT_NEW_MAC="$_expect_new_mac"
			else
				cell "expect-mac: CLUSTER_CONF old MAC (${_expect_old_mac}) != baseline VIP MAC (${BASE_VIP_MAC}) — ignoring CLUSTER_CONF MAC pin"
			fi
		else
			EXPECT_NEW_MAC="$_expect_new_mac"
		fi
	fi
fi
info "requesting RG${V6_NA_RG} failover on ${REQUEST_NODE} (${PRIMARY_BEFORE} -> ${EXPECTED_AFTER})"
# t0 is taken BEFORE the request (#18559): the request now blocks through the
# peer's promotion, whose NA/GARP burst must fall inside [t0, t0+window].
T0="$(date +%s%3N)"
V6_NA_FAILOVER_ISSUED=1
V6_NA_NEED_FAILBACK=1
failover_out=""
failover_rc=0
# #19550: never discard exit status or output on the initial failover request
# (same #6440/#15959 discipline as failback). Request text alone is neither
# ownership proof nor sole refusal proof: verify actual RG ownership below.
failover_out="$(incus exec "$REQUEST_NODE" -- cli -c "request chassis cluster failover redundancy-group ${V6_NA_RG}" </dev/null 2>&1)" && failover_rc=0 || failover_rc=$?
cell "failover request on ${REQUEST_NODE}: rc=${failover_rc} out=${failover_out:-<empty>}"

# Confirm RG ownership actually moved off PRIMARY_BEFORE to EXPECTED_AFTER
# on BOTH nodes. Never truncate V6_NA_FAILOVER_CONFIRM_DEADLINE on non-zero
# CLI rc so an in-flight transfer completing after an RPC error is still
# observed. If the failover request was refused, no-oped, or split, abort
# VOID (exit 2) rather than scoring a non-event capture into mutant-A FAIL.
FAILOVER_CONFIRMED=0
if wait_primary "$EXPECTED_AFTER" "$V6_NA_FAILOVER_CONFIRM_DEADLINE" 1; then
	FAILOVER_CONFIRMED=1
	AFTER_FW0="$EXPECTED_AFTER"
	AFTER_FW1="$EXPECTED_AFTER"
else
	AFTER_FW0="$(rg_primary "$FW0")"
	AFTER_FW1="$(rg_primary "$FW1")"
fi
cell "post-failover ownership: RG${V6_NA_RG} before=${PRIMARY_BEFORE} want=${EXPECTED_AFTER} fw0=${AFTER_FW0:-<empty>} fw1=${AFTER_FW1:-<empty>} confirmed=${FAILOVER_CONFIRMED}"
if [[ "$FAILOVER_CONFIRMED" -ne 1 ]]; then
	incus exec "$CLUSTER_LAN_HOST" -- pkill -x tcpdump </dev/null >/dev/null 2>&1 || true
	sleep 1
	incus exec "$CLUSTER_LAN_HOST" -- cat "$REMOTE_PCAP" </dev/null >"$T/cap.pcap" 2>/dev/null || true
	incus exec "$CLUSTER_LAN_HOST" -- rm -f "$REMOTE_PCAP" /tmp/v6na-12495.tcpdump.log </dev/null >/dev/null 2>&1 || true
	V6_NA_CAPTURE_STARTED=0
	V6_NA_NEED_FAILBACK=0
	if [[ "$AFTER_FW0" != "$PRIMARY_BEFORE" || "$AFTER_FW1" != "$PRIMARY_BEFORE" ]]; then
		if ! failback_to_primary "$PRIMARY_BEFORE"; then
			echo "FAILBACK: RG${V6_NA_RG} did not return to ${PRIMARY_BEFORE} within ${FAILOVER_DEADLINE}s after unconfirmed failover — the shared cluster is left degraded; fix placement before any other lane runs" >&2
			exit 3
		fi
	fi
	die_void "RG${V6_NA_RG} failover did not move ownership from ${PRIMARY_BEFORE} to ${EXPECTED_AFTER} (cli rc=${failover_rc}, fw0=${AFTER_FW0:-<empty>}, fw1=${AFTER_FW1:-<empty>}, out=${failover_out:-<empty>}) — refusing to score capture without a confirmed failover (#19550)"
fi

# ── 4. Sample the neighbor timeline through the window ──────────────────
POLL_N=$(( V6_NA_WINDOW_MS / V6_NA_POLL_MS ))
for ((i = 0; i < POLL_N; i++)); do
	norm_neigh "$LAN_VIP6" "$(neigh_query_one "$LAN_VIP6")" >>"$T/neigh.txt"
	norm_neigh "$GW_LL" "$(neigh_query_one "$GW_LL")" >>"$T/neigh.txt"
	sleep "$(awk -v ms="$V6_NA_POLL_MS" 'BEGIN { printf "%.3f", ms / 1000 }')"
done

# End-to-end recovery oracle: same shape as test-failover's check_v6_transit.
TRANSIT_OUT="$(incus exec "$CLUSTER_LAN_HOST" -- ping6 -c "$V6_NA_TRANSIT_COUNT" -W 1 "$IPERF_TARGET6" </dev/null 2>&1 || true)"
TRANSIT_RECV="$(printf '%s\n' "$TRANSIT_OUT" | sed -n 's/.* \([0-9][0-9]*\) received.*/\1/p' | head -1)"
[[ -n "$TRANSIT_RECV" ]] || TRANSIT_RECV=0
cell "transit: ${TRANSIT_RECV}/${V6_NA_TRANSIT_COUNT} replies from ${IPERF_TARGET6}"

# ── 5. Stop capture, fetch, parse ───────────────────────────────────────
incus exec "$CLUSTER_LAN_HOST" -- pkill -x tcpdump </dev/null >/dev/null 2>&1 || true
sleep 1
incus exec "$CLUSTER_LAN_HOST" -- cat "$REMOTE_PCAP" </dev/null >"$T/cap.pcap" 2>/dev/null ||
	die_void "could not fetch the capture from ${CLUSTER_LAN_HOST}"
[[ -s "$T/cap.pcap" ]] || die_void "the capture file is empty — the instrument never armed"
python3 "${_CELL_DIR}/v6-na-parse-12495.py" "$T/cap.pcap" >"$T/events.txt" ||
	die_void "the capture could not be read (bad magic/linktype) — not evidence of anything"

# ── 6. Fail back — restore the shared cluster's placement ────────────────
# #15959: the failback MUST follow the operator sequence, not a plain
# failover request on the current primary. Before #18559 a plain
# `request chassis cluster failover redundancy-group $RG` was a LOCAL yield
# (ManualFailover): it parked the current primary in secondary-hold and
# cleared its transfer-commit pin, but under Preempt=no it did not move
# the RG to the peer — the old primary was left in secondary-hold with
# Manual=yes and the committed primary was re-elected, so waiting for the
# peer to become primary stranded the RG past any deadline (recorded
# 300s strand on 61c7d45603 and 9e94cf62ab; #15734 fixed the product
# half by releasing the spent hold, which deliberately does NOT promote
# the committed secondary). Since #18559 the plain form on the owner of a
# data RG with a live peer runs the targeted transfer itself, but it still
# resigns locally where it cannot (RG0, a dead peer, a fallback), so the
# failback keeps the explicit sequence. The operator path that converges in ~1s is:
# release the stranded hold on the target node (failover reset), then a
# TARGETED request naming the target node, which runs the coordinated
# RequestPeerFailover transfer and commits the target as primary.
# The wait below remains the verdict: request text is never ownership
# proof (#6440).
WANT_AFTER="$PRIMARY_BEFORE"
FAILBACK_RC=0
V6_NA_NEED_FAILBACK=0
failback_to_primary "$WANT_AFTER" || FAILBACK_RC=1
incus exec "$CLUSTER_LAN_HOST" -- rm -f "$REMOTE_PCAP" /tmp/v6na-12495.tcpdump.log </dev/null >/dev/null 2>&1 || true
V6_NA_CAPTURE_STARTED=0

# ── 7. Verdict ───────────────────────────────────────────────────────────
VERDICT_OUT="$(v6na_verdict "$T0" "$V6_NA_WINDOW_MS" "$LAN_VIP6" "$GW_LL" \
	"$BASE_VIP_MAC" "$BASE_GW_MAC" "$T/events.txt" "$T/neigh.txt" \
	"$TRANSIT_RECV" "$V6_NA_TRANSIT_COUNT" "$V6_NA_TRANSIT_MIN" \
	"${LAN_VIP4:-}" "${EXPECT_NEW_MAC:-}")"
printf '%s\n' "$VERDICT_OUT"
VERDICT_LINE="$(printf '%s\n' "$VERDICT_OUT" | sed -n 's/^V6NA-VERDICT: //p' | tail -1)"
RC=0
v6na_exit_status "V6NA-VERDICT: $VERDICT_LINE" || RC=$?

if [[ "$FAILBACK_RC" -ne 0 ]]; then
	echo "FAILBACK: RG${V6_NA_RG} did not return to ${WANT_AFTER} within ${FAILOVER_DEADLINE}s — the shared cluster is left failed over; fix placement before any other lane runs" >&2
	exit 3
fi
if [[ "$RC" -eq 0 ]]; then
	info "raw evidence (neigh timeline, events, pcap) was under $T and is removed on PASS"
else
	info "raw evidence (neigh timeline, events, pcap) is under $T and will be preserved under $V6_NA_LOG_DIR on exit $RC (#15733)"
fi
exit "$RC"
