#!/usr/bin/env bash
# #19140 smoke: when a primary's RETH data member loses its XDP shim, the
# healthy peer requests the RG through the ordinary transfer protocol.
#
# The pass criteria are PRE-REGISTERED in docs/log/19140.md (P1-P7, the
# --both/--lone/--standby variants, the VOID conditions; re-registered for the
# peer-driven redesign in the 2026-11-17 04:13Z entry). This script scores
# them; it does not decide them.
#
# A committed takeover is an ordinary transfer and PINS the roles: node0 stays
# secondary after its debt clears, and the move back is an operator action
# (P5, P7 notes in the log). The script never expects an automatic move-back.
#
# The injection is operator-style: one node, `bpftool link detach` of the
# member's XDP link (the link stays UP, exactly the #19140 shape), no clock
# changes. On the loss cluster RG1 is reth0 (WAN, ge-0-0-2 / ge-7-0-2) and RG2
# is reth1 (LAN, ge-0-0-1 / ge-7-0-1), so:
#   - the RG1 path is a ping train LAN host -> IPERF_TARGET4 (it crosses both
#     RGs; after RG1 moves it splits through the fabric);
#   - the RG2-only path (P6) is a ping train LAN host -> the LAN VIP.
#
# Usage:
#   ./test/incus/member-shim-loss-failover.sh            # the main arm
#   ./test/incus/member-shim-loss-failover.sh --both     # detach on both nodes
#   ./test/incus/member-shim-loss-failover.sh --lone     # node1's xpfd stopped
#   ./test/incus/member-shim-loss-failover.sh --standby  # detach on node1
#
# Exit: 0 all cells passed; 1 a cell failed; 2 VOID (ABORT_CAUSE= names why).

set -euo pipefail

# #1875/#4020: destructive (detaches XDP, stops xpfd for --lone, fails RGs
# over) on the SHARED cluster: serialize as a lock cell.
_CELL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "member-shim-loss $*" "$0" "$@"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"
# shellcheck source=test/incus/ha-assurance-lib.sh
source "${SCRIPT_DIR}/ha-assurance-lib.sh"
# shellcheck source=test/incus/cos-apply-lib.sh
source "${SCRIPT_DIR}/cos-apply-lib.sh"
# shellcheck source=test/incus/member-shim-loss-lib.sh
source "${SCRIPT_DIR}/member-shim-loss-lib.sh"

VARIANT=main
case "${1:-}" in
"") ;;
--both | --lone | --standby) VARIANT="${1#--}" ;;
*)
	echo "usage: $0 [--both|--lone|--standby]" >&2
	exit 2
	;;
esac

RG="${RG:-1}"
OTHER_RG="${OTHER_RG:-2}"
WAN_TARGET="${WAN_TARGET:-$IPERF_TARGET4}"
RG2_TARGET="${RG2_TARGET:-$LAN_VIP4}"
GRACE=10                # memberShimDebtGrace
CLEAR_HOLD=10           # memberShimClearHold
TOL=2                   # +/- on the grace and clear-hold (P2, P7)
MOVE_AFTER_DEBT=5       # P3: the move within 5 s of the debt
MOVE_DEADLINE=17        # P3: and by 17 s after injection at most
LOSS_BOUND=18           # P4: total RG1-path loss from injection
NO_FLAP=60              # P5 and the variants' hold
P1_BOUND=3              # P1: the ERROR within 3 s
RG2_GAP_BOUND=1         # P6: RG2-only path, no gap over 1 s
LOAD_VOID=8             # VOID: a firewall node's 1-minute loadavg above this
SKEW_VOID=1             # VOID: node clock skew above 1 s

PASS=0
FAIL=0
info() { echo "==> $*"; }
pass() {
	echo "  PASS  $*"
	PASS=$((PASS + 1))
}
fail() {
	echo "  FAIL  $*"
	FAIL=$((FAIL + 1))
}
summary() { echo "Member-shim loss (${VARIANT-}): $PASS passed, $FAIL failed"; }
void_exit() {
	echo "ABORT_CAUSE=VOID: $*"
	summary
	exit 2
}

PIDS=()
DETACHED_0=0
DETACHED_1=0
LONE_XPFD_STOPPED=0
IFACE_PATH_0=""
IFACE_PATH_1=""
TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE"
WORK="$(mktemp -d "${TMP_BASE}/member-shim-19140.XXXXXX")"
cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	set +e
	local p
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	if [[ "${LONE_XPFD_STOPPED:-0}" == 1 ]]; then
		timeout 15 incus exec "$FW1" -- systemctl start xpfd >/dev/null 2>&1 || true
		wait_xpfd_active "$FW1" 15 || true
		LONE_XPFD_STOPPED=0
	fi
	if [[ "${DETACHED_0:-0}" == 1 && -n "${M0:-}" ]] && [[ -z "$(xdp_link_id 0 "$M0")" ]]; then
		commit_reattach 0 "$M0" || true
		wait_xdp_link_id 0 "$M0" 15 >/dev/null 2>&1 || true
	fi
	if [[ "${DETACHED_1:-0}" == 1 && -n "${M1:-}" ]] && [[ -z "$(xdp_link_id 1 "$M1")" ]]; then
		commit_reattach 1 "$M1" || true
		wait_xdp_link_id 1 "$M1" 15 >/dev/null 2>&1 || true
	fi
	if [[ -n "${FW0:-}" && -n "${FW1:-}" && -n "${RG:-}" ]]; then
		ha_teardown_reset_manual_holds "$FW0" "$FW1" "$RG" || true
	fi
	rm -rf "${WORK:-}"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

node_ref() { if [[ "$1" == 0 ]]; then echo "$FW0"; else echo "$FW1"; fi; }
now() { date +%s.%N; }
elapsed() { LC_ALL=C awk -v a="$1" -v b="$2" 'BEGIN { printf "%.2f", b - a }'; }

# The local RETH member (Linux name) of RG on node n, from the node's config.
member_of() {
	local n="$1" fpc set reth
	fpc=$([[ "$n" == 0 ]] && echo 0 || echo 7)
	set=$(timeout 20 incus exec "$(node_ref "$n")" -- cli -c "show configuration | display set" 2>/dev/null || true)
	reth=$(awk -v rg="$RG" '
		$1 == "set" && $2 == "interfaces" && $4 == "redundant-ether-options" && $5 == "redundancy-group" && $6 == rg { print $3; exit }
	' <<<"$set")
	[[ -n "$reth" ]] || return 1
	awk -v reth="$reth" -v fpc="ge-$fpc/" -v grp="node$n" '
		$1 == "set" && $2 == "groups" && $3 == grp && $4 == "interfaces" && index($5, fpc) == 1 && $7 == "redundant-parent" && $8 == reth { gsub("/", "-", $5); print $5; exit }
		$1 == "set" && $2 == "interfaces" && index($3, fpc) == 1 && $5 == "redundant-parent" && $6 == reth { gsub("/", "-", $3); print $3; exit }
	' <<<"$set"
}

# Role of node<n> for RG, from `show chassis cluster status` on fw0 (or fw1).
cluster_status() { timeout 10 incus exec "$1" -- cli -c "show chassis cluster status" 2>/dev/null || true; }
role_of() {
	awk -v node="node$1" -v rg="$2" '/^Redundancy group:/ { cur = $3; next } cur == rg && $1 == node { print tolower($3); exit }'
}
owner_of_rg() { # prints 0, 1, none or both
	local s r0 r1
	s=$(cluster_status "$FW0")
	[[ -n "$s" ]] || s=$(cluster_status "$FW1")
	r0=$(role_of 0 "$1" <<<"$s")
	r1=$(role_of 1 "$1" <<<"$s")
	if [[ "$r0" == primary && "$r1" == primary ]]; then
		echo both
	elif [[ "$r0" == primary ]]; then
		echo 0
	elif [[ "$r1" == primary ]]; then
		echo 1
	else
		echo none
	fi
}

# The XDP bpf_link id on <member> of node<n>, or empty.
xdp_link_id() {
	local ref ifindex raw
	ref=$(node_ref "$1")
	ifindex=$(incus exec "$ref" -- cat "/sys/class/net/$2/ifindex" 2>/dev/null) || return 0
	raw=$(incus exec "$ref" -- bpftool -j link show 2>/dev/null || true)
	[[ -n "$raw" ]] || return 0
	jq -r --argjson ifx "$ifindex" '[.[] | select(.type == "xdp" and .ifindex == $ifx) | .id][0] // empty' <<<"$raw" 2>/dev/null || true
}
wait_xdp_link_id() { # node member [seconds]
	local n="$1" m="$2" secs="${3:-15}" deadline id
	deadline=$(($(date +%s) + secs))
	while true; do
		id=$(xdp_link_id "$n" "$m")
		if [[ -n "$id" ]]; then
			echo "$id"
			return 0
		fi
		(($(date +%s) < deadline)) || return 1
		sleep 0.5
	done
}
wait_xpfd_active() { # incus-ref [seconds]
	local ref="$1" secs="${2:-15}" deadline
	deadline=$(($(date +%s) + secs))
	while true; do
		if timeout 5 incus exec "$ref" -- systemctl is-active --quiet xpfd 2>/dev/null &&
			timeout 5 incus exec "$ref" -- cli -c "show version" >/dev/null 2>&1; then
			return 0
		fi
		(($(date +%s) < deadline)) || return 1
		sleep 0.5
	done
}
detach() { # node member
	local id
	id=$(xdp_link_id "$1" "$2")
	[[ -n "$id" ]] || void_exit "no XDP bpf_link on node$1 $2 before the injection"
	if [[ "$1" == 0 ]]; then
		DETACHED_0=1
	else
		DETACHED_1=1
	fi
	incus exec "$(node_ref "$1")" -- bpftool link detach id "$id" ||
		void_exit "bpftool link detach id $id on node$1 failed"
	sleep 0.2
	[[ -z "$(xdp_link_id "$1" "$2")" ]] || void_exit "the detach did not take on node$1 $2 (an XDP link is still attached)"
}

# Clock offsets (host clock - orchestrator clock), measured once: node
# journals and LAN-host ping stamps are converted to the orchestrator's clock,
# never paired raw.
offset_of() { # incus-ref
	local a c b
	a=$(now)
	c=$(incus exec "$1" -- date +%s.%N)
	b=$(now)
	LC_ALL=C awk -v a="$a" -v b="$b" -v c="$c" 'BEGIN { printf "%.3f", c - (a + b) / 2 }'
}
# Journal lines since orchestrator-<epoch> on node<n> matching <regex>, with
# their stamps converted to the orchestrator's clock.
journal_since() {
	local off since
	off=$([[ "$1" == 0 ]] && echo "$OFF0" || echo "$OFF1")
	since=$(LC_ALL=C awk -v t="$2" -v o="$off" 'BEGIN { printf "%d", t + o - 2 }')
	incus exec "$(node_ref "$1")" -- journalctl -u xpfd --since "@$since" -o short-unix --no-pager 2>/dev/null |
		LC_ALL=C awk -v pat="$3" -v o="$off" '$0 ~ pat { $1 = sprintf("%.3f", $1 - o); print }' || true
}
first_stamp() { awk 'NR == 1 { print $1 }'; }
first_stamp_rg() { awk -v pat="$1" '!found && $0 ~ pat { print $1; found = 1 }'; }

# A ping train from the LAN host; replies are stamped (-D) on the LAN host's
# clock for gap analysis. The -w deadline ends it even if this script dies.
start_ping() { # target outfile seconds
	incus exec "$CLUSTER_LAN_HOST" -- env LC_ALL=C ping -D -n -i 0.01 -w "$3" -- "$1" </dev/null >"$2" 2>&1 &
	PIDS+=("$!")
}

# Convert a Linux RETH member name (e.g. ge-0-0-2) back to Junos syntax
# (ge-0/0/2), preserving the interface-type hyphen.
linux_to_junos_if() {
	if [[ "$1" =~ ^([a-z]+-[0-9]+)-([0-9]+)-([0-9]+)$ ]]; then
		printf '%s/%s/%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
	else
		printf '%s\n' "$1"
	fi
}

# Resolve the commit host (always the RG0 primary, since a secondary rejects
# `configure`) and interface path (`groups node<n> interfaces ...` when present,
# else top-level `interfaces ...`).
reattach_commit_ref() { # node
	local rg0_owner
	rg0_owner=$(owner_of_rg 0)
	if [[ "$rg0_owner" == 0 || "$rg0_owner" == 1 ]]; then
		node_ref "$rg0_owner"
	else
		node_ref "$1"
	fi
}
reattach_iface_path() { # commit_ref node member
	local commit_ref="$1" n="$2" junos_if cfg
	junos_if=$(linux_to_junos_if "$3")
	cfg=$(timeout 20 incus exec "$commit_ref" -- cli -c "show configuration | display set" 2>/dev/null || true)
	[[ -n "$cfg" ]] || return 1
	if awk -v grp="node$n" -v iface="$junos_if" '
		$1 == "set" && $2 == "groups" && $3 == grp && $4 == "interfaces" && $5 == iface { found = 1; exit }
		END { exit !found }
	' <<<"$cfg"; then
		echo "groups node$n interfaces $junos_if"
	else
		echo "interfaces $junos_if"
	fi
}
cached_iface_path() { # node
	if [[ "$1" == 0 ]]; then
		echo "${IFACE_PATH_0:-}"
	else
		echo "${IFACE_PATH_1:-}"
	fi
}
# Re-attach by an operator commit (a description toggle forces a compile,
# which re-attaches; #19110 has no automatic retry).
commit_reattach() { # node member [commit_ref] [iface_path]
	local n="$1" member="$2" commit_ref="${3:-}" iface_path="${4:-}" out count
	[[ -n "$commit_ref" ]] || commit_ref=$(reattach_commit_ref "$n")
	if [[ -z "$iface_path" ]]; then
		iface_path=$(cached_iface_path "$n")
	fi
	if [[ -z "$iface_path" ]]; then
		iface_path=$(reattach_iface_path "$commit_ref" "$n" "$member") || return 1
	fi
	out="$WORK/commit-$n.txt"
	timeout 30 incus exec "$commit_ref" -- /usr/local/sbin/cli >"$out" 2>&1 <<EOF || true
configure
set $iface_path description member-shim-19140
commit
delete $iface_path description
commit
exit
quit
EOF
	cos_require_markers "reattach commit on $commit_ref (node$n $member)" "$out" "$COS_MARKER_COMMIT" || return 1
	count=$(grep -c "^${COS_MARKER_COMMIT}" "$out" 2>/dev/null || true)
	((${count:-0} >= 2))
}

restore_rg_to_node0() {
	if [[ "$(owner_of_rg "$RG")" != 0 ]]; then
		timeout 20 incus exec "$FW0" -- cli -c "request chassis cluster failover redundancy-group $RG node 0" >/dev/null 2>&1 || true
		sleep 3
		timeout 20 incus exec "$FW0" -- cli -c "request chassis cluster failover reset redundancy-group $RG" >/dev/null 2>&1 || true
	fi
}

# ── Preconditions and VOID checks ─────────────────────────────────────
info "precondition: settled roles, node0 primary for RG$RG ($VARIANT)"
[[ "$(owner_of_rg "$RG")" == 0 ]] || void_exit "node0 is not the sole primary of RG$RG before the run"
for n in 0 1; do
	incus exec "$(node_ref "$n")" -- sh -c 'command -v bpftool' >/dev/null 2>&1 || void_exit "bpftool missing on node$n"
done
M0=$(member_of 0) || true
M1=$(member_of 1) || true
[[ -n "${M0:-}" && -n "${M1:-}" ]] || void_exit "could not derive RG$RG's RETH members from the config (node0='${M0:-}' node1='${M1:-}')"
IFACE_PATH_0=$(reattach_iface_path "$(reattach_commit_ref 0)" 0 "$M0") ||
	void_exit "could not resolve config path for node0 $M0"
IFACE_PATH_1=$(reattach_iface_path "$(reattach_commit_ref 1)" 1 "$M1") ||
	void_exit "could not resolve config path for node1 $M1"
info "RG$RG members: node0 $M0 ($IFACE_PATH_0), node1 $M1 ($IFACE_PATH_1)"

OFF0=$(offset_of "$FW0")
OFF1=$(offset_of "$FW1")
OFFL=$(offset_of "$CLUSTER_LAN_HOST")
skew=$(LC_ALL=C awk -v a="$OFF0" -v b="$OFF1" 'BEGIN { d = a - b; if (d < 0) d = -d; printf "%.3f", d }')
info "node clock skew ${skew}s (offsets vs this host: node0 ${OFF0}s, node1 ${OFF1}s, LAN host ${OFFL}s)"
if LC_ALL=C awk -v s="$skew" -v m="$SKEW_VOID" 'BEGIN { exit !(s > m) }'; then
	void_exit "node clock skew ${skew}s exceeds ${SKEW_VOID}s"
fi

# ── Inject ────────────────────────────────────────────────────────────
if [[ "$VARIANT" == lone ]]; then
	info "--lone: stopping node1's xpfd"
	LONE_XPFD_STOPPED=1
	incus exec "$FW1" -- systemctl stop xpfd
	sleep 5
fi

PING_SECONDS=$((MOVE_DEADLINE + NO_FLAP + 60))
start_ping "$WAN_TARGET" "$WORK/rg1.txt" "$PING_SECONDS"
start_ping "$RG2_TARGET" "$WORK/rg2.txt" "$PING_SECONDS"
sleep 3

for n in 0 1; do
	la=$(incus exec "$(node_ref "$n")" -- cut -d' ' -f1 /proc/loadavg)
	echo "loadavg node$n=$la (firewall node)"
	if LC_ALL=C awk -v l="$la" -v m="$LOAD_VOID" 'BEGIN { exit !(l > m) }'; then
		void_exit "firewall node$n 1-minute loadavg $la exceeds $LOAD_VOID at injection"
	fi
done
echo "loadavg orchestrator=$(cut -d' ' -f1 /proc/loadavg) (context only, never VOIDs)"

T0=$(now)
case "$VARIANT" in
main | lone) detach 0 "$M0" ;;
standby) detach 1 "$M1" ;;
both)
	detach 0 "$M0"
	detach 1 "$M1"
	;;
esac
info "injected at $T0"

# ── Observe ───────────────────────────────────────────────────────────
MOVED_AT=""
FLAPS=0
NONE_SEEN=0
BOTH_SEEN=0
last=0
OBS_END=$(LC_ALL=C awk -v t="$T0" -v w="$((MOVE_DEADLINE + NO_FLAP))" 'BEGIN { printf "%.3f", t + w }')
end=$(LC_ALL=C awk -v e="$OBS_END" 'BEGIN { n = int(e); if (e > n) n++; printf "%d", n }')
while (($(date +%s) < end)); do
	o=$(owner_of_rg "$RG")
	[[ "$o" == none ]] && NONE_SEEN=$((NONE_SEEN + 1))
	[[ "$o" == both ]] && BOTH_SEEN=$((BOTH_SEEN + 1))
	if [[ "$o" != "$last" && "$o" != none ]]; then
		if [[ "$o" == 1 && -z "$MOVED_AT" ]]; then
			MOVED_AT=$(now)
		elif [[ -n "$MOVED_AT" ]]; then
			FLAPS=$((FLAPS + 1))
		fi
		last="$o"
	fi
	sleep 0.5
done
FINAL_OWNER=$(owner_of_rg "$RG")
[[ "$FINAL_OWNER" == both ]] && BOTH_SEEN=$((BOTH_SEEN + 1))

ERR_RE='has no XDP shim attached'
DEBT_RE='charging the RG member-shim debt'
REQ_RE='requests the RG through the transfer protocol'
COMMIT_RE='member-shim takeover committed'
SERVE_RE='remote failover request from peer'
err0=$(journal_since 0 "$T0" "$ERR_RE" | first_stamp)
debt0=$(journal_since 0 "$T0" "$DEBT_RE")
debt1=$(journal_since 1 "$T0" "$DEBT_RE")
debt0_rg=$(first_stamp_rg "rg=$RG( |$)" <<<"$debt0")
debt0_other=$(first_stamp_rg "rg=(0|$OTHER_RG)( |$)" <<<"$debt0")
debt1_rg=$(first_stamp_rg "rg=$RG( |$)" <<<"$debt1")
req1_rg=$(journal_since 1 "$T0" "$REQ_RE" | first_stamp_rg "rg=$RG( |$)")
commit1_rg=$(journal_since 1 "$T0" "$COMMIT_RE" | first_stamp_rg "rg=$RG( |$)")
serve0_rg=$(journal_since 0 "$T0" "$SERVE_RE" | first_stamp_rg "rg=$RG( |$)")

case "$VARIANT" in
main)
	# P1
	if [[ -n "$err0" ]] && in_band "$(elapsed "$T0" "$err0")" -5 "$P1_BOUND"; then
		pass "P1 node0 ERROR '$ERR_RE' $(elapsed "$T0" "$err0")s after injection"
	else
		fail "P1 node0 ERROR '$ERR_RE' not within ${P1_BOUND}s (first=${err0:-none})"
	fi
	# P2
	if [[ -n "$debt0_rg" && -z "$debt0_other" ]] &&
		in_band "$(elapsed "$T0" "$debt0_rg")" $((GRACE - TOL)) $((GRACE + TOL)); then
		pass "P2 member-shim debt on RG$RG only, $(elapsed "$T0" "$debt0_rg")s after injection"
	else
		fail "P2 debt on RG$RG at ${debt0_rg:+$(elapsed "$T0" "$debt0_rg")s}${debt0_rg:-never}; other RGs: ${debt0_other:-none}"
	fi
	# P3: the move, in time, AND by the peer-requested transfer
	if [[ -n "$MOVED_AT" && -n "$debt0_rg" ]] &&
		in_band "$(elapsed "$debt0_rg" "$MOVED_AT")" -1 "$MOVE_AFTER_DEBT" &&
		in_band "$(elapsed "$T0" "$MOVED_AT")" 0 "$MOVE_DEADLINE" &&
		[[ -n "$req1_rg" && -n "$commit1_rg" && -n "$serve0_rg" ]]; then
		pass "P3 RG$RG moved to node1 $(elapsed "$debt0_rg" "$MOVED_AT")s after the debt ($(elapsed "$T0" "$MOVED_AT")s after injection), by node1's request"
	else
		fail "P3 RG$RG move: ${MOVED_AT:+$(elapsed "$T0" "$MOVED_AT")s after injection}${MOVED_AT:-no move}; node1 request=${req1_rg:-none} commit=${commit1_rg:-none}; node0 served=${serve0_rg:-none}"
	fi
	# P4
	if gap=$(max_gap_after "$WORK/rg1.txt" "$T0" "$OBS_END" "$OFFL"); then
		if [[ -n "$MOVED_AT" ]] && in_band "$gap" 0 "$LOSS_BOUND"; then
			pass "P4 RG$RG path loss ${gap}s (bound ${LOSS_BOUND}s)"
		else
			fail "P4 RG$RG path loss ${gap}s (bound ${LOSS_BOUND}s, moved=${MOVED_AT:-no})"
		fi
	else
		fail "P4 RG$RG path loss invalid/unrecovered (${gap:-empty}; bound ${LOSS_BOUND}s, moved=${MOVED_AT:-no})"
	fi
	# P5
	if [[ "$FLAPS" == 0 && "$BOTH_SEEN" == 0 && "$FINAL_OWNER" == 1 ]]; then
		pass "P5 no flap and no dual-primary for ${NO_FLAP}s after the move"
	else
		fail "P5 flaps=$FLAPS dual_primary_samples=$BOTH_SEEN final owner=$FINAL_OWNER"
	fi
	;;
both)
	if [[ -z "$MOVED_AT" && "$BOTH_SEEN" == 0 && "$FINAL_OWNER" == 0 && -n "$debt0_rg" && -n "$debt1_rg" && -z "$req1_rg" ]]; then
		pass "both: no move, no flap, and no dual-primary for ${NO_FLAP}s; debt on both nodes; no request"
	else
		fail "both: moved=${MOVED_AT:-no} dual_primary_samples=$BOTH_SEEN final=$FINAL_OWNER debt node0=${debt0_rg:-none} node1=${debt1_rg:-none} request=${req1_rg:-none}"
	fi
	;;
lone)
	if [[ -z "$MOVED_AT" && "$BOTH_SEEN" == 0 && "$FINAL_OWNER" == 0 && "$NONE_SEEN" == 0 && -n "$debt0_rg" ]]; then
		pass "lone: node0 kept RG$RG with the debt, never ownerless or dual-primary"
	else
		fail "lone: moved=${MOVED_AT:-no} dual_primary_samples=$BOTH_SEEN final=$FINAL_OWNER ownerless_samples=$NONE_SEEN debt=${debt0_rg:-none}"
	fi
	;;
standby)
	if [[ -z "$MOVED_AT" && "$BOTH_SEEN" == 0 && "$FINAL_OWNER" == 0 && -n "$debt1_rg" && -z "$debt0_rg" ]]; then
		pass "standby: no move and no dual-primary; node1 charged, node0 not"
	else
		fail "standby: moved=${MOVED_AT:-no} dual_primary_samples=$BOTH_SEEN final=$FINAL_OWNER debt node1=${debt1_rg:-none} node0=${debt0_rg:-none}"
	fi
	;;
esac

# P6 (every variant): the RG2-only path.
if gap2=$(max_gap_after "$WORK/rg2.txt" "$T0" "$OBS_END" "$OFFL"); then
	if in_band "$gap2" 0 "$RG2_GAP_BOUND"; then
		pass "P6 RG$OTHER_RG-only path largest gap ${gap2}s"
	else
		fail "P6 RG$OTHER_RG-only path largest gap ${gap2}s (bound ${RG2_GAP_BOUND}s)"
	fi
else
	fail "P6 RG$OTHER_RG-only path invalid/unrecovered (${gap2:-empty}; bound ${RG2_GAP_BOUND}s)"
fi

# ── Recover (P7 on the main arm) and restore ──────────────────────────
for n in 0 1; do
	if [[ "$n" == 1 && "$LONE_XPFD_STOPPED" == 1 ]]; then
		if timeout 15 incus exec "$FW1" -- systemctl start xpfd && wait_xpfd_active "$FW1" 15; then
			LONE_XPFD_STOPPED=0
		else
			fail "restore: starting node1's xpfd failed"
			continue
		fi
	fi
	m=$([[ "$n" == 0 ]] && echo "$M0" || echo "$M1")
	if [[ -z "$(xdp_link_id "$n" "$m")" ]]; then
		commit_ref=$(reattach_commit_ref "$n")
		iface_path=$(cached_iface_path "$n")
		A0=$(now)
		if commit_reattach "$n" "$m" "$commit_ref" "$iface_path" && [[ -n "$(wait_xdp_link_id "$n" "$m" 15 || true)" ]]; then
			A1=$(now)
			if [[ "$n" == 0 ]]; then
				DETACHED_0=0
			else
				DETACHED_1=0
			fi
			info "node$n $m re-attached by a commit"
		else
			fail "recovery: a commit on $commit_ref did not re-attach node$n $m"
			continue
		fi
		if [[ "$VARIANT" == main && "$n" == 0 ]]; then
			sleep $((CLEAR_HOLD + TOL + 2))
			cleared=$(journal_since 0 "$A0" 'member-shim election debt cleared' | first_stamp_rg "rg=$RG( |$)")
			if [[ -n "$cleared" ]] && in_band "$(elapsed "$A1" "$cleared")" $((CLEAR_HOLD - TOL)) $((CLEAR_HOLD + TOL)); then
				pass "P7 debt cleared $(elapsed "$A1" "$cleared")s after the re-attach"
			else
				fail "P7 debt clear after the re-attach: ${cleared:+$(elapsed "$A1" "$cleared")s}${cleared:-never}"
			fi
		fi
	fi
done
if [[ "$VARIANT" == lone && "$LONE_XPFD_STOPPED" == 0 ]]; then
	sleep 10
fi
restore_rg_to_node0

summary
((FAIL == 0))
