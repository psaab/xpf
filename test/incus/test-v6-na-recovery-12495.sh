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
#                   CLUSTER_LAN_HOST/LAN_VIP6/IPERF_TARGET6.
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

V6_NA_RG="${V6_NA_RG:-2}"
V6_NA_WINDOW_MS="${V6_NA_WINDOW_MS:-20000}"
V6_NA_POLL_MS="${V6_NA_POLL_MS:-500}"
LAN_IF="${LAN_IF:-eth0}"
V6_NA_TRANSIT_MIN="${V6_NA_TRANSIT_MIN:-3}"
V6_NA_TRANSIT_COUNT="${V6_NA_TRANSIT_COUNT:-5}"
FAILOVER_DEADLINE="${FAILOVER_DEADLINE:-300}"
REMOTE_PCAP=/tmp/v6na-12495.pcap

info() { echo "==> $*"; }
cell() { echo "  $*"; }

die_void() { echo "VOID: $*" >&2; exit 2; }

# ── Preflight, including the SKIP pattern for cluster-less environments ──
command -v python3 >/dev/null 2>&1 || die_void "python3 is required locally to parse the capture"
if ! incus info "$FW0" >/dev/null 2>&1; then
	die_void "cluster instance ${FW0} is not reachable — this is the #12495 LAB leg and needs the loss cluster; the hermetic halves are the pkg/vrrp unit pins and make test-v6-na-recovery-lib"
fi
incus exec "$CLUSTER_LAN_HOST" -- sh -c "command -v tcpdump" >/dev/null 2>&1 ||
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
	out="$(incus exec "$1" -- cli -c 'show chassis cluster status' 2>/dev/null || true)"
	printf '%s\n' "$out" | awk -v rg="${V6_NA_RG}" '
		/^Redundancy group:[[:space:]]/ { inb = ($3 == rg); next }
		inb && ($1 == "node0" || $1 == "node1") && $3 == "primary" { print $1; exit }
	'
}

wait_primary() { # <want-node0-or-node1> <deadline-s>
	local want="$1" deadline="$2" label="${3:-}" start now
	start="$(date +%s)"
	while :; do
		[[ "$(rg_primary "$FW0")" == "$want" ]] && return 0
		now="$(date +%s)"
		(( now - start < deadline )) || return 1
		sleep 2
	done

}

PRIMARY_BEFORE="$(rg_primary "$FW0")"
[[ "$PRIMARY_BEFORE" == node0 || "$PRIMARY_BEFORE" == node1 ]] ||
	die_void "cannot determine the current primary for RG${V6_NA_RG} from show chassis cluster status — refusing to fail over blind"
info "RG${V6_NA_RG} primary before: ${PRIMARY_BEFORE} (FW0=node0, FW1=node1)"

GW_LL="$(incus exec "$CLUSTER_LAN_HOST" -- ip -6 route show default 2>/dev/null |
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
v6na_on_exit() {
	local rc=$?
	trap - EXIT INT TERM
	set +e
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
incus exec "$CLUSTER_LAN_HOST" -- ping6 -c 1 -W 2 "$LAN_VIP6" >/dev/null 2>&1 ||
	die_void "baseline ping6 to the LAN VIP ${LAN_VIP6} failed — the v6 service is not healthy pre-failover, so a post-failover observation would not be attributable to the transition"

# ── 2. Baseline + capture ───────────────────────────────────────────────
neigh_sample() { # one line pair, appended to the timeline by the caller
	incus exec "$CLUSTER_LAN_HOST" -- sh -c "ip -6 neigh show $LAN_VIP6; ip -6 neigh show $GW_LL" 2>/dev/null
}
norm_neigh() { # <addr> <raw-line> — emit "<ms> NEIGH <addr> <lladdr|none> <state>"
	local addr="$1" raw="$2" ll state
	ll="$(printf '%s\n' "$raw" | sed -n 's/.* lladdr \([^ ]*\).*/\1/p' | head -1)"
	state="$(printf '%s\n' "$raw" | awk '{print $NF}')"
	[[ -n "$ll" ]] || ll=none
	[[ -n "$state" ]] || state=unknown
	printf '%s NEIGH %s %s %s\n' "$(date +%s%3N)" "$addr" "$ll" "$state"
}
BASE_RAW="$(neigh_sample)"
BASE_VIP_LINE="$(printf '%s\n' "$BASE_RAW" | head -1)"
BASE_GW_LINE="$(printf '%s\n' "$BASE_RAW" | tail -1)"
norm_neigh "$LAN_VIP6" "$BASE_VIP_LINE" >>"$T/neigh.txt"
norm_neigh "$GW_LL" "$BASE_GW_LINE" >>"$T/neigh.txt"
BASE_VIP_MAC="$(printf '%s\n' "$BASE_VIP_LINE" | sed -n 's/.* lladdr \([^ ]*\).*/\1/p')"
BASE_GW_MAC="$(printf '%s\n' "$BASE_GW_LINE" | sed -n 's/.* lladdr \([^ ]*\).*/\1/p')"
cell "baseline: ${LAN_VIP6} -> ${BASE_VIP_MAC:-<no entry>}; ${GW_LL} -> ${BASE_GW_MAC:-<no entry>}"

incus exec "$CLUSTER_LAN_HOST" -- sh -c \
	"nohup tcpdump -i ${LAN_IF} -U -n -w ${REMOTE_PCAP} 'arp or (icmp6 and ip6[40] >= 133 and ip6[40] <= 136)' >/tmp/v6na-12495.tcpdump.log 2>&1 &" ||
	die_void "could not start tcpdump on ${CLUSTER_LAN_HOST}"
# Do not infer readiness from a fixed sleep: tcpdump emits its listening
# banner only after opening the capture interface and filter successfully.
# The transition begins only after this positive arming witness, which makes
# an absent NA meaningful rather than a pre-capture race.
CAPTURE_READY=0
for _ in {1..20}; do
	if incus exec "$CLUSTER_LAN_HOST" -- grep -q '^tcpdump: listening on ' /tmp/v6na-12495.tcpdump.log 2>/dev/null; then
		CAPTURE_READY=1
		break
	fi
	sleep 1
done
(( CAPTURE_READY == 1 )) || die_void "tcpdump did not confirm capture readiness within 20s; no failover was requested"
cell "capture armed: $(incus exec "$CLUSTER_LAN_HOST" -- grep '^tcpdump: listening on ' /tmp/v6na-12495.tcpdump.log | head -1)"

# ── 3. Fail over ────────────────────────────────────────────────────────
REQUEST_NODE="$FW0"
[[ "$PRIMARY_BEFORE" == node1 ]] && REQUEST_NODE="$FW1"
info "requesting RG${V6_NA_RG} failover on ${REQUEST_NODE} (${PRIMARY_BEFORE} is primary)"
# t0 is taken BEFORE the request (#18559): the request now blocks through the
# peer's promotion, whose NA/GARP burst must fall inside [t0, t0+window].
T0="$(date +%s%3N)"
V6_NA_FAILOVER_ISSUED=1
incus exec "$REQUEST_NODE" -- cli -c "request chassis cluster failover redundancy-group ${V6_NA_RG}" >/dev/null 2>&1 || true

# ── 4. Sample the neighbor timeline through the window ──────────────────
POLL_N=$(( V6_NA_WINDOW_MS / V6_NA_POLL_MS ))
for ((i = 0; i < POLL_N; i++)); do
	raw="$(neigh_sample)"
	norm_neigh "$LAN_VIP6" "$(printf '%s\n' "$raw" | head -1)" >>"$T/neigh.txt"
	norm_neigh "$GW_LL" "$(printf '%s\n' "$raw" | tail -1)" >>"$T/neigh.txt"
	sleep "$(awk -v ms="$V6_NA_POLL_MS" 'BEGIN { printf "%.3f", ms / 1000 }')"
done

# End-to-end recovery oracle: same shape as test-failover's check_v6_transit.
TRANSIT_OUT="$(incus exec "$CLUSTER_LAN_HOST" -- ping6 -c "$V6_NA_TRANSIT_COUNT" -W 1 "$IPERF_TARGET6" 2>&1 || true)"
TRANSIT_RECV="$(printf '%s\n' "$TRANSIT_OUT" | sed -n 's/.* \([0-9][0-9]*\) received.*/\1/p' | head -1)"
[[ -n "$TRANSIT_RECV" ]] || TRANSIT_RECV=0
cell "transit: ${TRANSIT_RECV}/${V6_NA_TRANSIT_COUNT} replies from ${IPERF_TARGET6}"

# ── 5. Stop capture, fetch, parse ───────────────────────────────────────
incus exec "$CLUSTER_LAN_HOST" -- pkill -x tcpdump >/dev/null 2>&1 || true
sleep 1
incus exec "$CLUSTER_LAN_HOST" -- cat "$REMOTE_PCAP" >"$T/cap.pcap" 2>/dev/null ||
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
WANT_NODE_NUM="${WANT_AFTER#node}"
FAILBACK_RC=0
reset_out="" reset_rc="" target_out="" target_rc=""
CURRENT="$(rg_primary "$FW0")"
cell "failback: RG${V6_NA_RG} current=${CURRENT:-<empty>} want=${WANT_AFTER}"
if [[ -z "$CURRENT" ]]; then
	# #15959 guard hardening: do not silently skip into the 300s wait
	# on an unreadable view. Cross-check the peer instance; if it
	# names a primary different from the target, fail back from
	# that evidence; otherwise fall through to the wait, which
	# keeps polling and fails closed on expiry.
	CURRENT="$(rg_primary "$FW1")"
	cell "failback: FW0 view empty; peer view current=${CURRENT:-<empty>}"
fi
if [[ -n "$CURRENT" && "$CURRENT" != "$WANT_AFTER" ]]; then
	WANT_INSTANCE="$FW0"
	[[ "$WANT_AFTER" == node1 ]] && WANT_INSTANCE="$FW1"
	# #15959: never discard the CLI output/rc — a refused targeted
	# request (already-primary, not-ready, in-progress) was
	# invisible until the 300s wait expired. Log both; the wait
	# below remains the verdict (#6440).
	reset_out="$(incus exec "$WANT_INSTANCE" -- cli -c "request chassis cluster failover reset redundancy-group ${V6_NA_RG}" 2>&1)" && reset_rc=0 || reset_rc=$?
	cell "failback reset on ${WANT_INSTANCE}: rc=${reset_rc} out=${reset_out:-<empty>}"
	target_out="$(incus exec "$WANT_INSTANCE" -- cli -c "request chassis cluster failover redundancy-group ${V6_NA_RG} node ${WANT_NODE_NUM}" 2>&1)" && target_rc=0 || target_rc=$?
	cell "failback targeted node ${WANT_NODE_NUM} on ${WANT_INSTANCE}: rc=${target_rc} out=${target_out:-<empty>}"
fi
wait_primary "$WANT_AFTER" "$FAILOVER_DEADLINE" || FAILBACK_RC=1
incus exec "$CLUSTER_LAN_HOST" -- rm -f "$REMOTE_PCAP" /tmp/v6na-12495.tcpdump.log >/dev/null 2>&1 || true

# ── 7. Verdict ───────────────────────────────────────────────────────────
VERDICT_OUT="$(v6na_verdict "$T0" "$V6_NA_WINDOW_MS" "$LAN_VIP6" "$GW_LL" \
	"$BASE_VIP_MAC" "$BASE_GW_MAC" "$T/events.txt" "$T/neigh.txt" \
	"$TRANSIT_RECV" "$V6_NA_TRANSIT_COUNT" "$V6_NA_TRANSIT_MIN")"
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
