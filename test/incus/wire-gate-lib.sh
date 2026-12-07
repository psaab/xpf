#!/usr/bin/env bash
# shellcheck shell=bash
#
# Shared verdict core for the wire-deny gates: wire-policy-deny.sh and
# wire-appmatch-twins.sh (#9531), wire-zone-matrix.sh (#10028),
# wire-hostinbound-deny.sh (#10029), wire-conntrack-lifecycle.sh (#10030),
# wire-routing-separation.sh (#10136), and wire-nat-frag-needed.sh (#12809).
# Pure bash, no cluster, no incus, no network — every
#
# WHY THIS EXISTS
#
# The wire gates share one falsifiability shape: a counted probe burst
# that must NOT emerge peer-side, a counted near-miss control burst that MUST
# emerge in the same capture window, and floors below which no verdict may be
# PASS. If each script grew its own copy, a floor fix in one and not the other
# would be a silent divergence in what "conformant" means — the exact class of
# drift the §2 oracle exists to prevent. One total verdict function per gate,
# six callers, hermetic matrices on all.
#
# lekko vocabulary (mirrors the WIRE_GATE adapter contract in
# harness-result.sh `harness_adapt_wire_gate`):
#
#   offered   frames the sender reports transmitting for a leg
#   observed  frames the peer-side capture attributes to a leg
#   leaked    observed frames on a leg that must not emerge
#
# Closed VOID slugs only (design §8): env-void, row-timeout, no-prober,
# harness-void, capture-blind, under-sampled, uncalibrated, dut-void.

# The §2 floors. Drop legs (deny assertions): >= 1,000 offered frames.
# Loss legs (permit assertions): >= 10,000 offered frames across two sizes.
# Liveness legs (permit assertions at twins-grade): 1,500 offered so routine
# path loss cannot manufacture a miss, 1,000 observed to prove the window.
# Loss-grade (10k, 0%-loss) belongs to the wire_policy_permit row, out of
# lane — the demotion the #9531 reviewers sanctioned for the twins permit
# legs (plan §16: lab UDP loss makes 0%-loss claims unpassable).
WIRE_DROP_FLOOR=1000
WIRE_LOSS_FLOOR=10000
WIRE_LIVENESS_OFFERED=1500

# Closed VOID slug set (design §8). Membership is checked, never assumed.
wire_closed_slug() {
	case " env-void row-timeout no-prober harness-void capture-blind under-sampled uncalibrated dut-void " in
	*" $1 "*) return 0 ;;
	*) return 1 ;;
	esac
}

# wire_num <value> — exit 0 iff value is a non-negative integer literal.
wire_num() {
	case "${1:-}" in
	"" | *[!0-9]*) return 1 ;;
	*) return 0 ;;
	esac
}

# wire_deny_verdict <probe_offered> <probe_leaked> <control_offered> <control_observed> <cksum_bad>
#
# The single-leg deny verdict (wire_policy_deny). Prints exactly one
# `WIRE_GATE wire_policy_deny <verdict> reason=<slug> <metrics>` line and
# returns 0/1/2 for PASS/FAIL/VOID. TOTAL: every input combination prints.
#
# Order is load-bearing, not aesthetic:
#   1. numeric validity — malformed input cannot establish an observation;
#   2. leak — any emerged probe frame is a positive FAIL, even below the
#      offered floor or without a usable control;
#   3. checksum — an observed corrupt packet is a positive FAIL and cannot be
#      hidden by a thin or capture-blind control sample;
#   4. offered floors — required to interpret a no-leak/no-corruption result;
#      a thin sample is VOID, but never erases observed evidence;
#   5. capture-blind — no leak and no control proves only that capture saw
#      nothing, never that the policy held;
#   6. PASS.
wire_deny_verdict() {
	local po="${1:-}" pl="${2:-}" co="${3:-}" cb="${4:-}" ck="${5:-}"
	local metrics="probe_offered=$po probe_leaked=$pl control_offered=$co control_observed=$cb cksum_bad=$ck"
	if ! wire_num "$po" || ! wire_num "$pl" || ! wire_num "$co" || ! wire_num "$cb" || ! wire_num "$ck"; then
		printf 'WIRE_GATE wire_policy_deny VOID reason=harness-void %s\n' "$metrics"
		return 2
	fi
	if ((10#$pl > 0)); then
		printf 'WIRE_GATE wire_policy_deny FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$ck > 0)); then
		printf 'WIRE_GATE wire_policy_deny FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$po < WIRE_DROP_FLOOR)) || ((10#$co < WIRE_DROP_FLOOR)); then
		printf 'WIRE_GATE wire_policy_deny VOID reason=under-sampled %s\n' "$metrics"
		return 2
	fi
	if ((10#$cb < WIRE_DROP_FLOOR)); then
		printf 'WIRE_GATE wire_policy_deny VOID reason=capture-blind %s\n' "$metrics"
		return 2
	fi
	printf 'WIRE_GATE wire_policy_deny PASS reason=-- %s\n' "$metrics"
	return 0
}
# wire_routing_separation_verdict <probe_offered> <probe_leaked>
#   <precommit_control_offered> <precommit_control_observed> <cksum_bad>
#   <near_miss_offered> <near_miss_observed>
#
# #10136 uses the same deny oracle and floors as wire_policy_deny. The
# post-commit near-miss establishes capture liveness, while the precommit
# exact-tuple burst proves that the probe tuple itself was forwardable before
# the steer. Both checks apply: an RSS queue failure can suppress the probe
# tuple while dport+1 survives. Keep the precommit counts separately named.
# The adapter/ledger identity remains a distinct §3 row.
#
# Since #12080, control_* describes the scored post-commit near-miss;
# historical ledger control_* values describe the precommit tuple instead.
wire_routing_separation_verdict() {
	local po="${1:-}" pl="${2:-}" pco="${3:-}" pcb="${4:-}" ck="${5:-}"
	local nmo="${6:-}" nmb="${7:-}" out rc
	if ! wire_num "$pco" || ! wire_num "$pcb"; then
		out="WIRE_GATE wire_routing_separation VOID reason=harness-void probe_offered=$po probe_leaked=$pl control_offered=$nmo control_observed=$nmb cksum_bad=$ck"
		rc=2
	else
		out="$(wire_deny_verdict "$po" "$pl" "$nmo" "$nmb" "$ck")"
		rc=$?
		out="${out/wire_policy_deny/wire_routing_separation}"
		if ((rc == 0)) && ((10#$pcb < WIRE_DROP_FLOOR)); then
			out="WIRE_GATE wire_routing_separation VOID reason=env-void probe_offered=$po probe_leaked=$pl control_offered=$nmo control_observed=$nmb cksum_bad=$ck"
			rc=2
		fi
	fi
	printf '%s precommit_control_offered=%s precommit_control_observed=%s\n' \
		"$out" "$pco" "$pcb"
	return "$rc"
}
# wire_routing_separation_window_verdict <late_near_miss_observed>
#   <probe_offered> <probe_leaked> <precommit_control_offered>
#   <precommit_control_observed> <cksum_bad> <near_miss_offered>
#   <near_miss_observed> <populated_offered> <populated_observed>
#   <populated_control_offered> <populated_control_observed>
#   <removed_offered> <removed_observed> <removed_control_offered>
#   <removed_control_observed>
#
# The sender reserves the first 100 near-miss packets after the complete
# probe burst. Their peer-side observations establish liveness immediately
# after the final probe while tolerating loss of an individual tail packet.
# Keep public gate metrics unchanged; an empty tail makes an otherwise-PASS
# result capture-blind.
#
# #11416 populated-RI positive legs (IPv4/UDP shape only; the v6 twin, TCP,
# and return-path legs remain blocked on the #11416 maintainer ruling):
#
#   populated_*  the FBF-steered exact tuple re-offered with a fresh source
#                port while the RI holds a test-owned GRE member and an exact
#                /32 static route. It MUST reach the peer encapsulated in the
#                RI member's GRE (the populated capture filter admits the
#                probe only in proto-47 form, so a main-table fallback cannot
#                score). populated_control_* is the same-window near-miss.
#   removed_*    the same steered tuple re-offered with another fresh source
#                port after deleting only the RI static route. It MUST NOT
#                reach the peer in any form (GRE or plain); removed_control_*
#                is that window's near-miss.
#
# Precedence (issue acceptance: an authenticated violation must never be
# erased by a weak sample, and a weak control must never manufacture a PASS):
#   1. malformed input (any of the sixteen) — VOID harness-void;
#   2. an authenticated FAIL from the miss phases (leak/corruption/precommit/
#      tail) stays FAIL — the positive legs are measured but cannot rescue it;
#   3. populated violation — route-present control observed at the drop floor
#      while the steered tuple emerged below it — FAIL;
#   4. removed violation — route-removed control observed at the drop floor
#      while the steered tuple still emerged — FAIL;
#   5. a would-be PASS is demoted: any positive leg under-offered
#      (populated probe < WIRE_LIVENESS_OFFERED, its control / the removed
#      legs < WIRE_DROP_FLOOR) is VOID under-sampled; a blind positive-window
#      control is VOID capture-blind;
#   6. a VOID from the miss phases keeps its slug (the miss proof is a
#      prerequisite; sound positive legs cannot upgrade it).
wire_routing_separation_window_verdict() {
	local tail="${1:-}" po="${2:-}" pl="${3:-}" pco="${4:-}" pcb="${5:-}"
	local ck="${6:-}" nmo="${7:-}" nmb="${8:-}"
	local ro="${9:-}" rb="${10:-}" rco="${11:-}" rcb="${12:-}"
	local dof="${13:-}" db="${14:-}" eco="${15:-}" ecb="${16:-}"
	local positive_metrics="populated_offered=$ro populated_observed=$rb populated_control_offered=$rco populated_control_observed=$rcb removed_offered=$dof removed_observed=$db removed_control_offered=$eco removed_control_observed=$ecb"
	local zero_metrics="probe_offered=0 probe_leaked=0 control_offered=0 control_observed=0 cksum_bad=0 precommit_control_offered=0 precommit_control_observed=0 $positive_metrics"
	local out rc a
	if (($# != 16)); then
		printf 'WIRE_GATE wire_routing_separation VOID reason=harness-void %s\n' "$zero_metrics"
		return 2
	fi
	for a in "$tail" "$po" "$pl" "$pco" "$pcb" "$ck" "$nmo" "$nmb" \
		"$ro" "$rb" "$rco" "$rcb" "$dof" "$db" "$eco" "$ecb"; do
		if ! wire_num "$a"; then
			printf 'WIRE_GATE wire_routing_separation VOID reason=harness-void %s\n' "$zero_metrics"
			return 2
		fi
	done
	out="$(wire_routing_separation_verdict "$po" "$pl" "$pco" "$pcb" "$ck" "$nmo" "$nmb")"
	rc=$?
	if ((rc == 0)) && ((10#$tail == 0)); then
		out="${out/WIRE_GATE wire_routing_separation PASS reason=--/WIRE_GATE wire_routing_separation VOID reason=capture-blind}"
		rc=2
	fi
	# Authenticated positive-leg violations. Each requires its own control to
	# have proven the window live, so a blind control cannot fabricate a FAIL;
	# conversely a proven window with a missing/below-floor steered tuple is a
	# real violation, not a weak sample.
	local populated_violation=0 removed_violation=0
	if ((10#$ro >= WIRE_LIVENESS_OFFERED)) && ((10#$rcb >= WIRE_DROP_FLOOR)) &&
		((10#$rb < WIRE_DROP_FLOOR)); then
		populated_violation=1
	fi
	if ((10#$dof >= WIRE_DROP_FLOOR)) && ((10#$ecb >= WIRE_DROP_FLOOR)) &&
		((10#$db > 0)); then
		removed_violation=1
	fi
	if ((rc == 1)) || ((populated_violation)) || ((removed_violation)); then
		out="WIRE_GATE wire_routing_separation FAIL reason=-- ${out#*reason=* } $positive_metrics"
		printf '%s\n' "$out"
		return 1
	fi
	if ((rc == 0)); then
		if ((10#$ro < WIRE_LIVENESS_OFFERED)) || ((10#$rco < WIRE_DROP_FLOOR)) ||
			((10#$dof < WIRE_DROP_FLOOR)) || ((10#$eco < WIRE_DROP_FLOOR)); then
			out="${out/WIRE_GATE wire_routing_separation PASS reason=--/WIRE_GATE wire_routing_separation VOID reason=under-sampled}"
			rc=2
		elif ((10#$rcb < WIRE_DROP_FLOOR)) || ((10#$ecb < WIRE_DROP_FLOOR)); then
			out="${out/WIRE_GATE wire_routing_separation PASS reason=--/WIRE_GATE wire_routing_separation VOID reason=capture-blind}"
			rc=2
		fi
	fi
	printf '%s %s\n' "$out" "$positive_metrics"
	return "$rc"
}

#
# The appmatch-twins verdict. LIVE-FINDING DEMOTION (see plan §16): the lab
# lan->wan path drops 0-13% of UDP bursts variably (measured same-day,
# DUT idle), so 0%-loss assertions over 10k frames cannot pass here. The
# permit twins are therefore LIVENESS-grade, not loss-grade: each must emerge
# at its observed floor so the deny absences read against a proven capture
# path, but no 0%-loss claim is made (that belongs to the wire_policy_permit
# row, out of lane — the demotion GLM r1 explicitly sanctioned). Deny legs
# keep full §2 drop-floor rigor: loss cannot hide a leak, and any emerged
# deny frame is FAIL.
#
# Order: numeric validity; deny leaks (positive evidence survives every
# offered floor); offered floors per leg (deny 1000, permit 1500 — the
# 500-frame margin absorbs routine path loss so the OBSERVED floor, not luck,
# decides); checksums; permit-leg cross-check (an emerged twin proves the
# shared window, so a missing twin is a drop); both-missing (capture unproven).
wire_twins_verdict() {
	local t80o="${1:-}" t80b="${2:-}" t88o="${3:-}" t88b="${4:-}"
	local u53o="${5:-}" u53b="${6:-}" u35o="${7:-}" u35b="${8:-}" ck="${9:-}"
	local a
	for a in "$t80o" "$t80b" "$t88o" "$t88b" "$u53o" "$u53b" "$u35o" "$u35b" "$ck"; do
		if ! wire_num "$a"; then
			printf 'WIRE_GATE wire_appmatch_twins VOID reason=harness-void tcp80_offered=%s tcp80_observed=%s tcp8080_offered=%s tcp8080_observed=%s udp53_offered=%s udp53_observed=%s udp5353_offered=%s udp5353_observed=%s deny_leaked=0 permit_missing=0 cksum_bad=0\n' \
				"$t80o" "$t80b" "$t88o" "$t88b" "$u53o" "$u53b" "$u35o" "$u35b"
			return 2
		fi
	done
	local metrics="tcp80_offered=$t80o tcp80_observed=$t80b tcp8080_offered=$t88o tcp8080_observed=$t88b udp53_offered=$u53o udp53_observed=$u53b udp5353_offered=$u35o udp5353_observed=$u35b deny_leaked=$((10#$t88b + 10#$u35b)) permit_missing=$((10#$t80o > 10#$t80b ? 10#$t80o - 10#$t80b : 0)) cksum_bad=$ck"
	# NOTE: permit_missing floors each leg shortfall at zero (handshake/data
	# inflation on permit legs must not drive it negative); the UDP leg is
	# folded into the cross-check, not the aggregate.
	if ((10#$t88b > 0)) || ((10#$u35b > 0)); then
		printf 'WIRE_GATE wire_appmatch_twins FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$t88o < WIRE_DROP_FLOOR)) || ((10#$u35o < WIRE_DROP_FLOOR)) ||
		((10#$t80o < 1500)) || ((10#$u53o < 1500)); then
		printf 'WIRE_GATE wire_appmatch_twins VOID reason=under-sampled %s\n' "$metrics"
		return 2
	fi
	if ((10#$ck > 0)); then
		printf 'WIRE_GATE wire_appmatch_twins FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	# Permit-leg cross-check at the drop floor on OBSERVED counts. One twin
	# emerged while its sibling did not: the shared window/filter demonstrably
	# delivers, so the missing twin was dropped by policy (FAIL appmatch_drop
	# via the gate's FAIL line). Neither emerged: capture unproven (VOID).
	local t80ok=0 u53ok=0
	((10#$t80b >= WIRE_DROP_FLOOR)) && t80ok=1
	((10#$u53b >= WIRE_DROP_FLOOR)) && u53ok=1
	if ((t80ok == 0)) && ((u53ok == 0)); then
		printf 'WIRE_GATE wire_appmatch_twins VOID reason=capture-blind %s\n' "$metrics"
		return 2
	fi
	if ((t80ok == 0)) || ((u53ok == 0)); then
		printf 'WIRE_GATE wire_appmatch_twins FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	printf 'WIRE_GATE wire_appmatch_twins PASS reason=-- %s\n' "$metrics"
	return 0
}
# wire_parse_transcript <file>
#
# Hermetic input path shared by both gates' --fixture modes. The transcript is
# one line of space-separated k=v pairs (a pcap-summary reduction); prints
# `OK <assignments>` on success for eval, or a final-form VOID line on
# malformed input — malformed is VOID harness-void, never zero-frames-PASS.
wire_parse_transcript() {
	local file="${1:-}" raw tok k v
	if [[ ! -f "$file" ]]; then
		return 2
	fi
	raw=$(grep -vE '^[[:space:]]*(#|$)' "$file" | head -1)
	if [[ -z "$raw" ]]; then
		return 2
	fi
	for tok in $raw; do
		case "$tok" in
		[A-Za-z0-9_]*=*)
			k=${tok%%=*}
			v=${tok#*=}
			if ! wire_num "$v"; then
				return 2
			fi
			printf '%s=%s\n' "$k" "$v"
			;;
		*)
			return 2
			;;
		esac
	done
	return 0
}

# wire_parse_tcpleg <prober-output> <port> — extract the offered TCP count
# for exact <port> from wire_probe_burst.py's `SENT tcplegs=<p>=<n>,...` line.
# Prints a non-negative integer literal (0 when absent, malformed, or
# non-matching; exact port boundary so port 80 never matches 8080). Shared by
# wire-conntrack-lifecycle.sh and wire-hostinbound-deny.sh (#19431).
wire_parse_tcpleg() {
	local raw="${1:-}" port="${2:-}" line legpart="" item val=""
	local -a legs=()
	if ! wire_num "$port"; then
		printf '0'
		return 0
	fi
	while IFS= read -r line || [[ -n "$line" ]]; do
		line="${line%$'\r'}"
		if [[ "$line" == "SENT tcplegs="* ]]; then
			legpart="${line#SENT tcplegs=}"
		fi
	done <<<"$raw"
	if [[ -z "$legpart" ]]; then
		printf '0'
		return 0
	fi
	IFS=',' read -r -a legs <<<"$legpart"
	for item in "${legs[@]}"; do
		if [[ "$item" == *=* && "${item%%=*}" == "$port" ]]; then
			val="${item#*=}"
			if wire_num "$val"; then
				printf '%s' "$val"
				return 0
			fi
			printf '0'
			return 0
		fi
	done
	printf '0'
	return 0
}
# ── Capture lifecycle (#16329) ───────────────────────────────────────
#
# A capture MUST NOT be a backgrounded `incus exec ... timeout N tcpdump`
# whose only stop is killing the local exec client. Proven live
# (#16329): killing that client does not propagate into the container —
# the in-container `timeout` is orphaned to PID 1 and tcpdump outlives
# even it (reparented, privilege-dropped, then unkillable from a later
# exec session), and a SIGKILLed harness leaves the capture running for
# the container's lifetime. The bound therefore lives inside the
# container and inside the capture's own process tree, never in the
# local client's lifetime:
#
#   * start runs ONE foreground exec that detaches, in-container:
#     `nohup tcpdump -w <pcap> <filter> & echo $! >pidfile` plus a
#     detached watchdog `( sleep <lifetime>; kill -TERM <pid> ) &`.
#     The starter exec returns immediately; no session stays attached
#     and none needs to for the bound to hold. TERM (not INT) is the
#     stop signal throughout: a process backgrounded by a
#     non-interactive shell starts with SIGINT IGNORED (POSIX), and
#     that disposition is inherited across exec — a detached tcpdump
#     would silently swallow every kill -INT. SIGTERM is not
#     force-ignored, and tcpdump's TERM handler flushes/closes the
#     savefile exactly as INT does.
#   * Why not tcpdump rotation as the timer? `-G N -W 1 -w` does NOT
#     self-terminate (tcpdump 4.99.6, observed >9 s at -G 3 with and
#     without traffic: no strftime spec in the filename means each
#     rotation overwrites the same file and capture continues). And
#     coreutils `timeout N tcpdump` is the exact wrapper proven to
#     orphan. The detached in-container watchdog is the bound: it
#     shares no session with the harness, so harness SIGTERM/SIGKILL
#     cannot take it down, and it SIGINTs tcpdump (graceful: savefile
#     flushed/closed) <lifetime> after start regardless.
#   * The capture is a pcap savefile (`-w`), pulled back with a bounded
#     `incus file pull` and rendered locally with `tcpdump -r`, keeping
#     every text reduction (wire_count_*) byte-identical.
#   * stop signals the recorded pid from a fresh exec (`kill -TERM`),
#     bounded-waits, then VERIFIES via pgrep on the unique remote
#     savefile path that no matching tcpdump remains. A survivor or an
#     unverifiable check is rc 1 loud (stderr names the pid) — never a
#     discarded `pkill ... || true`. Callers MUST demote to VOID on
#     rc 1 instead of counting an unverified capture window. If the
#     harness dies before stop, the watchdog still bounds the capture
#     to <lifetime> and the pidfile remains for the next gate's
#     pre-flight sweep (wire_capture_preclean).
#
# Interface: WIRE_CAPTURE_EXEC names a FUNCTION (defined by the gate)
# taking the remote command's words: `wire_capture_exec "$@"` must run
# one incus exec and return its rc/output. A function — not a
# word-split string — because every gate's prefix is
# `sg incus-admin -c "incus exec REF -- ..."`, whose quoting cannot
# survive word splitting. The shim MUST quote each word for that inner
# shell (`printf '%q '`), or multi-word remote commands (every
# `sh -c '...'`) are flattened and mangled — the gates' shims below
# this comment in each script do exactly that. WIRE_CAPTURE_PULL
# likewise names a function taking <remote-path> <local-path>
# performing `incus file pull`.
# The filter is passed as ONE argument (the gate's complete pcap
# filter expression, parentheses and all): it is embedded in the
# remote command inside single quotes, so a filter must never contain
# a single quote (all gate filters are built from validated
# ports/addresses/keywords only).

# wire_capture_remote_pid <pidfile> — print recorded pid or nothing.
wire_capture_remote_pid() {
	local pid
	pid="$("$WIRE_CAPTURE_EXEC" cat "$1" 2>/dev/null | tr -d '[:space:]' || true)"
	[[ "$pid" =~ ^[0-9]+$ ]] || pid=""
	printf '%s' "$pid"
}

# wire_capture_start <local-text-log> <lifetime-secs> <iface> <filter>
# Detaches tcpdump in-container. Remote savefile is <log>.remote.pcap,
# pidfile <log>.remote.pid, banner log <log>.remote.log (paths are the
# local log path reused as the remote path template; gates pass a
# /tmp/... remote template via WIRE_CAPTURE_REMOTE_BASE when the local
# log lives elsewhere — see wire_capture_set_remote_base).
WIRE_CAPTURE_REMOTE_BASE=""
wire_capture_set_remote_base() { WIRE_CAPTURE_REMOTE_BASE="$1"; }
wire_capture_remote_base() {
	if [[ -n "$WIRE_CAPTURE_REMOTE_BASE" ]]; then
		printf '%s' "$WIRE_CAPTURE_REMOTE_BASE"
	else
		printf '%s' "$1"
	fi
}
wire_capture_start() {
	local local_log="$1" lifetime="$2" iface="$3" filter="$4"
	local base remote pidfile wdpidfile logfile
	base="$(wire_capture_remote_base "$local_log")"
	remote="${base}.remote.pcap"; pidfile="${base}.remote.pid"; wdpidfile="${base}.remote.wdpid"; logfile="${base}.remote.log"
	[[ "$lifetime" =~ ^[0-9]+$ ]] && ((10#$lifetime > 0)) || {
		echo "wire-capture: invalid capture lifetime '$lifetime'" >&2; return 1; }
	[[ "$base" != *"'"* && "$iface" != *"'"* && "$filter" != *"'"* ]] || {
		echo "wire-capture: base, iface, and filter must not contain a single quote" >&2; return 1; }
	# Verify tcpdump survives its initial 1s startup BEFORE spawning the
	# detached watchdog (cleaning up `$pidfile` on start failure so no orphan
	# watchdog or stale pidfile is left behind). Bind the watchdog to THIS
	# capture's pid (`cap_pid`), chain `sleep` with `&&` so killing the sleep
	# child aborts cleanly without signaling `cap_pid`, and carry `$pidfile`
	# + `$wdpidfile` in the watchdog argv so reaping is safe against PID
	# recycling (#11056).
	if ! "$WIRE_CAPTURE_EXEC" sh -c "rm -f '$remote' '$pidfile' '$wdpidfile' '$logfile'; nohup tcpdump -i '$iface' -n -w '$remote' '$filter' >'$logfile' 2>&1 </dev/null & cap_pid=\$!; echo \"\$cap_pid\" >'$pidfile'; sleep 1; if [ -z \"\$cap_pid\" ] || ! kill -0 \"\$cap_pid\" 2>/dev/null; then rm -f '$pidfile'; exit 1; fi; nohup sh -c 'sleep \"\$1\" && [ \"\$(cat \"\$3\" 2>/dev/null)\" = \"\$2\" ] && kill -TERM \"\$2\" 2>/dev/null' wire-cap-wd '$lifetime' \"\$cap_pid\" '$pidfile' '$wdpidfile' </dev/null >/dev/null 2>&1 & echo \$! >'$wdpidfile'" >/dev/null 2>&1; then
		echo "wire-capture: failed to start detached tcpdump (filter: $filter)" >&2
		return 1
	fi
	[[ -n "$(wire_capture_remote_pid "$pidfile")" ]] || {
		echo "wire-capture: no capture pid recorded ($pidfile)" >&2; return 1; }
	return 0
}

# wire_capture_reap_watchdog <remote-base> — safely reap a recorded capture
# watchdog without risking PID-recycling collisions, wait briefly for it to
# exit, and remove its wdpidfile immediately.
wire_capture_reap_watchdog() {
	local base="$1" pidfile wdpidfile wdpid
	pidfile="${base}.remote.pid"
	wdpidfile="${base}.remote.wdpid"
	wdpid="$(wire_capture_remote_pid "$wdpidfile")"
	if [[ -n "$wdpid" ]]; then
		"$WIRE_CAPTURE_EXEC" sh -c "wdpid='$wdpid'; pidfile='$pidfile'; wdpidfile='$wdpidfile'; if [ -r \"/proc/\$wdpid/cmdline\" ]; then args=\"\$(tr '\\0' ' ' <\"/proc/\$wdpid/cmdline\" 2>/dev/null || true)\"; else args=\"\$(ps -o args= -p \"\$wdpid\" 2>/dev/null || true)\"; fi; case \"\$args\" in *wire-cap-wd*\"\$pidfile\"*\"\$wdpidfile\"*) pkill -TERM -P \"\$wdpid\" -x sleep 2>/dev/null || true; kill -TERM \"\$wdpid\" 2>/dev/null || true; i=0; while [ \"\$i\" -lt 20 ] && kill -0 \"\$wdpid\" 2>/dev/null; do sleep 0.05 2>/dev/null || sleep 1; i=\$((i + 1)); done ;; esac; rm -f \"\$wdpidfile\"" >/dev/null 2>&1 || true
	else
		"$WIRE_CAPTURE_EXEC" rm -f "$wdpidfile" >/dev/null 2>&1 || true
	fi
}

# wire_capture_preclean <local-text-log> — pre-flight sweep: if a prior
# killed run left this gate's capture or watchdog behind (pidfile or
# wdpidfile present), stop/reap and verify before starting a new one.
# rc 1 loud when a leftover tcpdump survives: the caller must VOID,
# never capture over a stale BPF filter.
wire_capture_preclean() {
	local base pidfile wdpidfile pid wdpid
	base="$(wire_capture_remote_base "$1")"
	pidfile="${base}.remote.pid"
	wdpidfile="${base}.remote.wdpid"
	pid="$(wire_capture_remote_pid "$pidfile")"
	wdpid="$(wire_capture_remote_pid "$wdpidfile")"
	if [[ -n "$pid" ]]; then
		wire_capture_stop "$1"
		return $?
	fi
	if [[ -n "$wdpid" ]]; then
		wire_capture_reap_watchdog "$base"
	fi
	return 0
}

# wire_capture_ready <local-text-log> — rc 0 iff banner in remote log.
wire_capture_ready() {
	local base
	base="$(wire_capture_remote_base "$1")"
	"$WIRE_CAPTURE_EXEC" grep -q 'listening on ' "${base}.remote.log" >/dev/null 2>&1
}

# wire_capture_fetch <local-text-log> [tcpdump-render-flag...] — pull +
# render remote pcap to the local text log the reductions consume.
# Optional extra flags (e.g. `-A` for ASCII payload tags in
# wire-routing-separation.sh) are forwarded to `tcpdump -r`; single-arg
# callers keep the default header-only `-nn -tt -vv -s 0` render.
# WIRE_CAPTURE_PULL must expand to a command taking <remote-path>
# <local-path> (file pull). Default assumes WIRE_CAPTURE_EXEC's incus
# remote: gates override it.
wire_capture_fetch() {
	local local_log="${1:-}" base remote tmp_pcap
	if [[ -z "$local_log" ]]; then
		echo "wire-capture: missing local log path" >&2; return 1
	fi
	shift
	base="$(wire_capture_remote_base "$local_log")"
	remote="${base}.remote.pcap"; tmp_pcap="${local_log}.pulled.pcap"
	if [[ -z "${WIRE_CAPTURE_PULL:-}" ]] || ! "$WIRE_CAPTURE_PULL" "$remote" "$tmp_pcap" >/dev/null 2>&1; then
		echo "wire-capture: failed to pull $remote" >&2; return 1
	fi
	if ! tcpdump -nn -tt -vv -s 0 "$@" -r "$tmp_pcap" >"$local_log" 2>/dev/null; then
		echo "wire-capture: failed to render pulled capture $tmp_pcap" >&2
		rm -f "$tmp_pcap"; return 1
	fi
	rm -f "$tmp_pcap"
	return 0
}

# wire_capture_stop <local-text-log> — stop + VERIFY. rc 0 only when the
# recorded pid is dead AND pgrep finds no tcpdump for this savefile.
wire_capture_stop() {
	local local_log="$1" base remote pidfile pid survivors i
	base="$(wire_capture_remote_base "$local_log")"
	remote="${base}.remote.pcap"; pidfile="${base}.remote.pid"
	wire_capture_reap_watchdog "$base"
	pid="$(wire_capture_remote_pid "$pidfile")"
	if [[ -n "$pid" ]]; then
		"$WIRE_CAPTURE_EXEC" sh -c "kill -TERM $pid" >/dev/null 2>&1 || true
		for ((i = 0; i < 40; i++)); do
			"$WIRE_CAPTURE_EXEC" sh -c "kill -0 $pid 2>/dev/null" >/dev/null 2>&1 || break
			sleep 0.25
		done
		if "$WIRE_CAPTURE_EXEC" sh -c "kill -0 $pid 2>/dev/null" >/dev/null 2>&1; then
			echo "wire-capture: tcpdump pid $pid survived kill -TERM (capture NOT stopped)" >&2
			return 1
		fi
	fi
	if ! "$WIRE_CAPTURE_EXEC" sh -c 'command -v pgrep >/dev/null 2>&1' >/dev/null 2>&1; then
		echo "wire-capture: cannot verify capture stop (pgrep unavailable)" >&2
		return 1
	fi
	survivors="$("$WIRE_CAPTURE_EXEC" pgrep -af "tcpdump.*${remote}" 2>/dev/null | awk '$2=="tcpdump" || $2 ~ /\/tcpdump$/ {print}' || true)"
	if [[ -n "$survivors" ]]; then
		echo "wire-capture: surviving tcpdump after stop: $survivors" >&2
		return 1
	fi
	"$WIRE_CAPTURE_EXEC" rm -f "$pidfile" >/dev/null 2>&1 || true
	return 0
}

# wire_capture_stub_selftest — hermetic stop-path proof (#16329):
# drive the REAL helpers against a stub `incus` on PATH whose exec
# actually spawns the detached capture in a fake container fs. The
# starter exec returns before the capture ends (the old gates' local
# `kill $CAP_PID` therefore has nothing to kill); the recorded-pid
# stop must still end it, a TERM-ignoring capture must produce a LOUD
# rc 1 (never silent success), and with NO stop at all the detached
# watchdog lifetime must end it (harness-SIGKILL case).
wire_capture_stub_selftest() {
	local dir ok=0 tmp_base
	tmp_base="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
	mkdir -p "$tmp_base" 2>/dev/null || true
	dir="$(mktemp -d "${tmp_base}/xpf-wire-capstub.XXXXXX")" || return 1
	mkdir -p "$dir/bin" "$dir/remote"
	cat >"$dir/bin/incus" <<'STUB'
#!/usr/bin/env bash
# Stub incus: `exec REF -- CMD...` runs CMD with cwd=$STUB_REMOTE (the
# fake container fs); `file pull REF<path> <local>` copies from there.
set -u
case "${1:-}" in
exec)
	shift 2  # drop REF and --
	[[ "${1:-}" == "--" ]] && shift
	cd "$STUB_REMOTE" || exit 97
	exec "$@"
	;;
file)
	# file pull REF/path local
	src="${2#*:}"; dst="$3"
	cp "$STUB_REMOTE$src" "$dst"
	;;
*) echo "stub incus: bad verb $1" >&2; exit 96 ;;
esac
STUB
	cat >"$dir/bin/tcpdump" <<'STUB'
#!/usr/bin/env bash
# Stub tcpdump: parses -w file (banner + fake frame), runs until TERM
# unless STUB_IGNORE_TERM=1. Lifetime is NOT tcpdump's: the detached
# watchdog in wire_capture_start owns it, as in production.
set -u
out=""
while (($#)); do
	case "$1" in
	-w) out="$2"; shift 2 ;;
	-i) shift 2 ;;
	*) shift ;;
	esac
done
[[ "${STUB_IGNORE_TERM:-0}" == 1 ]] && trap '' TERM
trap 'exit 0' INT
printf 'tcpdump: listening on any, link-type LINUX_SLL (Linux cooked v1), snapshot length 262144 bytes\n' >&2
: >"$out"
printf 'frame\n' >>"$out"
while :; do sleep 0.2; done
STUB
	chmod +x "$dir/bin/incus" "$dir/bin/tcpdump"
	export STUB_REMOTE="$dir/remote"
	local save_PATH="$PATH" save_EXEC="${WIRE_CAPTURE_EXEC:-}" save_PULL="${WIRE_CAPTURE_PULL:-}" save_BASE="$WIRE_CAPTURE_REMOTE_BASE"
	stub_gate_exec() { PATH="$dir/bin:$save_PATH" incus exec stubref -- "$@"; }
	stub_gate_pull() { PATH="$dir/bin:$save_PATH" incus file pull "stubref$1" "$2"; }
	WIRE_CAPTURE_EXEC=stub_gate_exec
	WIRE_CAPTURE_PULL=stub_gate_pull
	wire_capture_set_remote_base "$dir/remote/cap"
	local log="$dir/cap.txt" spid="" wdpid="" wd_sleep_pid="" waited=0
	# 1) start + ready; stop via the recorded pid ends it.
	STUB_IGNORE_TERM=0 PATH="$dir/bin:$save_PATH" wire_capture_start "$log" 30 any "udp and dst port 54901" || ok=1
	wire_capture_ready "$log" || ok=1
	spid="$(wire_capture_remote_pid "$dir/remote/cap.remote.pid")"
	[[ "$spid" =~ ^[0-9]+$ ]] || ok=1
	wire_capture_stop "$log" || ok=1
	if [[ -n "$spid" ]] && kill -0 "$spid" 2>/dev/null; then ok=1; fi
	# 2) TERM-ignoring capture: stop must FAIL LOUD, not silently pass.
	STUB_IGNORE_TERM=1 PATH="$dir/bin:$save_PATH" wire_capture_start "$log" 30 any "udp and dst port 54901" || ok=1
	spid="$(wire_capture_remote_pid "$dir/remote/cap.remote.pid")"
	if wire_capture_stop "$log" 2>"$dir/stop.err"; then ok=1; fi
	grep -q 'survived\|surviving' "$dir/stop.err" || ok=1
	[[ -n "$spid" ]] && kill -9 "$spid" 2>/dev/null || true
	# 3) No stop at all (harness SIGKILLed): watchdog lifetime ends it.
	STUB_IGNORE_TERM=0 PATH="$dir/bin:$save_PATH" wire_capture_start "$log" 2 any "udp and dst port 54901" || ok=1
	spid="$(wire_capture_remote_pid "$dir/remote/cap.remote.pid")"
	waited=0
	while [[ -n "$spid" ]] && kill -0 "$spid" 2>/dev/null && ((waited < 20)); do
		sleep 0.5; waited=$((waited + 1))
	done
	if [[ -n "$spid" ]] && kill -0 "$spid" 2>/dev/null; then ok=1; fi
	# 4a) Watchdog reaping proof (#11056): wire_capture_stop must immediately
	#     reap the watchdog, its sleep child, and cap.remote.wdpid.
	STUB_IGNORE_TERM=0 PATH="$dir/bin:$save_PATH" wire_capture_start "$log" 30 any "udp and dst port 54901" || ok=1
	wdpid="$(wire_capture_remote_pid "$dir/remote/cap.remote.wdpid")"
	[[ "$wdpid" =~ ^[0-9]+$ ]] && kill -0 "$wdpid" 2>/dev/null || ok=1
	wd_sleep_pid=""
	waited=0
	while [[ -z "$wd_sleep_pid" && -n "$wdpid" ]] && ((waited < 20)); do
		wd_sleep_pid="$(pgrep -P "$wdpid" -x sleep 2>/dev/null | head -n1 || true)"
		[[ -n "$wd_sleep_pid" ]] && break
		sleep 0.05; waited=$((waited + 1))
	done
	[[ "$wd_sleep_pid" =~ ^[0-9]+$ ]] && kill -0 "$wd_sleep_pid" 2>/dev/null || ok=1
	wire_capture_stop "$log" || ok=1
	if [[ -n "$wdpid" ]] && kill -0 "$wdpid" 2>/dev/null; then ok=1; fi
	if [[ -n "$wd_sleep_pid" ]] && kill -0 "$wd_sleep_pid" 2>/dev/null; then ok=1; fi
	if [[ -n "$wdpid" && -n "$(pgrep -P "$wdpid" 2>/dev/null || true)" ]]; then ok=1; fi
	if [[ -e "$dir/remote/cap.remote.wdpid" ]]; then ok=1; fi
	# 4b) Unreaped-watchdog cap_pid binding proof (#11056): remove wdpidfile
	#     before stopping Capture 1 so its 4s watchdog stays alive across
	#     Capture 2 startup and expires DURING Capture 2; Capture 2 must
	#     survive (independently catches reverting to `kill -TERM $(cat pidfile)`).
	STUB_IGNORE_TERM=0 PATH="$dir/bin:$save_PATH" wire_capture_start "$log" 4 any "udp and dst port 54901" || ok=1
	wdpid="$(wire_capture_remote_pid "$dir/remote/cap.remote.wdpid")"
	[[ "$wdpid" =~ ^[0-9]+$ ]] && kill -0 "$wdpid" 2>/dev/null || ok=1
	rm -f "$dir/remote/cap.remote.wdpid"
	wire_capture_stop "$log" || ok=1
	[[ -n "$wdpid" ]] && kill -0 "$wdpid" 2>/dev/null || ok=1
	STUB_IGNORE_TERM=0 PATH="$dir/bin:$save_PATH" wire_capture_start "$log" 30 any "udp and dst port 54902" || ok=1
	spid="$(wire_capture_remote_pid "$dir/remote/cap.remote.pid")"
	[[ "$spid" =~ ^[0-9]+$ ]] && kill -0 "$spid" 2>/dev/null || ok=1
	[[ -n "$wdpid" ]] && kill -0 "$wdpid" 2>/dev/null || ok=1
	waited=0
	while [[ -n "$wdpid" ]] && kill -0 "$wdpid" 2>/dev/null && ((waited < 20)); do
		sleep 0.5; waited=$((waited + 1))
	done
	if [[ -n "$wdpid" ]] && kill -0 "$wdpid" 2>/dev/null; then ok=1; fi
	if [[ -z "$spid" ]] || ! kill -0 "$spid" 2>/dev/null; then ok=1; fi
	wire_capture_stop "$log" || ok=1
	# 4c) wire_capture_preclean must reap an orphan watchdog even when
	#     cap.remote.pid is absent.
	STUB_IGNORE_TERM=0 PATH="$dir/bin:$save_PATH" wire_capture_start "$log" 30 any "udp and dst port 54903" || ok=1
	spid="$(wire_capture_remote_pid "$dir/remote/cap.remote.pid")"
	wdpid="$(wire_capture_remote_pid "$dir/remote/cap.remote.wdpid")"
	if [[ -n "$spid" ]]; then
		kill -TERM "$spid" 2>/dev/null || true
		waited=0
		while kill -0 "$spid" 2>/dev/null && ((waited < 20)); do
			sleep 0.1; waited=$((waited + 1))
		done
	fi
	rm -f "$dir/remote/cap.remote.pid"
	[[ "$wdpid" =~ ^[0-9]+$ ]] && kill -0 "$wdpid" 2>/dev/null || ok=1
	wire_capture_preclean "$log" || ok=1
	if [[ -n "$wdpid" ]] && kill -0 "$wdpid" 2>/dev/null; then ok=1; fi
	if [[ -e "$dir/remote/cap.remote.wdpid" ]]; then ok=1; fi
	WIRE_CAPTURE_EXEC="$save_EXEC"; WIRE_CAPTURE_PULL="$save_PULL"
	wire_capture_set_remote_base "$save_BASE"
	unset STUB_REMOTE
	rm -rf "$dir"
	return "$ok"
}

#
# ── Capture reduction (#11056) ────────────────────────────────────────
#
# The emerge/reply COUNTS the live gates grep out of a tcpdump transcript
# were, until #11056, inline one-liners in each gate script with no hermetic
# proof: a regex that stopped matching real tcpdump output would surface only
# as a live VOID (capture-blind) on a gate that has never run. These are the
# same reductions as pure functions so the gates, the committed transcripts
# under test/fixtures/wire/, and the hermetic selftest
# (wire-gate-hermetic-selftest.sh) all count with ONE implementation — the
# same single-source argument as the verdict cores above.

# wire_count_dst_frames <capture> <port> — frames whose DESTINATION port is
# <port>. tcpdump renders the destination as `<addr>.<port>:` (the port
# immediately before the protocol token or `Flags`), so a SOURCE port render
# (`<addr>.<port> >`) never matches and a near-miss port never matches inside
# a longer one. Works for UDP (`…> h.p: UDP, length N`) and TCP
# (`…> h.p: Flags [S]`) because both put the destination port before `: `.
wire_count_dst_frames() {
	local n
	n=$(grep -cE "\.${2}:" "${1:-}" 2>/dev/null || true)
	n=$(printf '%s' "$n" | tr -d ' \n' || true)
	[[ "$n" =~ ^[0-9]+$ ]] || n=0
	printf '%s' "$n"
}

# wire_has_dst_frames <capture> <port> — rc 0 iff at least one frame to
# <port> emerged (the baseline-liveness shape; no count needed).
wire_has_dst_frames() {
	grep -qE "\.${2}:" "${1:-}" 2>/dev/null
}

# wire_count_flag_replies <capture> <port> <flag-regex> — packets FROM
# service port <port> carrying the tcpdump flag rendering <flag-regex>
# (e.g. `S\.` for SYN-ACK, `R` for a reset). Reply direction is what makes a
# management port EXPOSED (#10029): the prober's outbound SYN renders
# `<src>.<ephemeral> > <dut>.<port>: Flags [S]` and never matches
# `.<port> > `.
wire_count_flag_replies() {
	local n
	n=$(grep -cE "\.${2} > .*Flags \[${3}" "${1:-}" 2>/dev/null || true)
	n=$(printf '%s' "$n" | tr -d ' \n' || true)
	[[ "$n" =~ ^[0-9]+$ ]] || n=0
	printf '%s' "$n"
}

# wire_count_bad_cksum <capture> <protocol-alternation> — count real
# tcpdump `-v`/`-vv` bad-checksum annotations scoped to the caller's
# protocol tokens (`ip`, `udp`, `tcp`, `icmp`, `icmp6`, separated by `|`).
# Real tcpdump 4.99.x prints different per-layer formats (#19551):
#   - ip    (IPv4 header): `, bad cksum 1348 (->1349)!` (no `ip` word)
#   - udp   (IPv4 & IPv6): `[bad udp cksum 0x4f94 -> 0x4f6b!]`
#   - tcp   (IPv4 & IPv6): `cksum 0xff9b (incorrect -> 0xff64)`
#   - icmp  (ICMPv4):      `(wrong icmp cksum d0c5 (->d03a)!)`
#   - icmp6 (ICMPv6):      `[bad icmp6 cksum 0xfa8d -> 0xfa72!]`
# IPv4 headers and L4 headers appear on separate lines under `-vv`, so a
# frame corrupting both counts once per requested layer and never leaks
# across transports. Comment lines (`#...`) in committed fixtures are skipped.
wire_count_bad_cksum() {
	local file="${1:-}" protos="${2:-}" tok part expr="" n
	local -a toks=()
	[[ -n "$file" && -f "$file" && -n "$protos" ]] || {
		printf '0'
		return 0
	}
	IFS='|' read -r -a toks <<<"$protos"
	for tok in "${toks[@]}"; do
		tok="${tok,,}"
		case "$tok" in
		"") continue ;;
		ip)
			part='(,[[:space:]]*bad (cksum|checksum)([^[:alnum:]_]|$)|(^|[^[:alnum:]_])bad ip (cksum|checksum)([^[:alnum:]_]|$))'
			;;
		udp)
			part='(^|[^[:alnum:]_])bad udp (cksum|checksum)([^[:alnum:]_]|$)'
			;;
		tcp)
			part='((^|[^[:alnum:]_])Flags \[[^]]*\].*cksum 0x[0-9a-f]+ \(incorrect([^[:alnum:]_]|$)|(^|[^[:alnum:]_])cksum 0x[0-9a-f]+ \(incorrect -> 0x[0-9a-f]+\)|(^|[^[:alnum:]_])bad tcp (cksum|checksum)([^[:alnum:]_]|$))'
			;;
		icmp)
			part='(^|[^[:alnum:]_])(wrong|bad) icmp (cksum|checksum)([^[:alnum:]_]|$)'
			;;
		icmp6)
			part='(^|[^[:alnum:]_])(wrong|bad) icmp6 (cksum|checksum)([^[:alnum:]_]|$)'
			;;
		*)
			[[ "$tok" =~ ^[a-z0-9]+$ ]] || continue
			part="(^|[^[:alnum:]_])(bad|wrong) ${tok} (cksum|checksum)([^[:alnum:]_]|$)"
			;;
		esac
		expr="${expr:+${expr}|}${part}"
	done
	[[ -n "$expr" ]] || {
		printf '0'
		return 0
	}
	n=$(grep -vE '^[[:space:]]*#' -- "$file" 2>/dev/null | grep -ciE -- "$expr" || true)
	n=$(printf '%s' "$n" | tr -d ' \n' || true)
	[[ "$n" =~ ^[0-9]+$ ]] || n=0
	printf '%s' "$n"
}
# wire_matrix_verdict <cksum_bad> <cell_count> [<cell-key> <control-identity-mask> <probe64-offered> <probe64-observed> <probe1400-offered> <probe1400-observed> <control64-offered> <control64-observed> <control1400-offered> <control1400-observed>]...
#
# The zone-matrix verdict (#10028) is deliberately not a generic N-cell
# reducer.  §3 names exactly six ordered pairs under BOTH default policies:
# trust↔untrust, trust↔dmz, and untrust↔dmz, in each direction.  The complete
# row is therefore exactly these twelve keys, once each:
#
#   deny:trust->untrust deny:untrust->trust deny:trust->dmz
#   deny:dmz->trust deny:untrust->dmz deny:dmz->untrust
#   permit:trust->untrust permit:untrust->trust permit:trust->dmz
#   permit:dmz->trust permit:untrust->dmz permit:dmz->untrust
#
# Every cell has one probe and its expected pair-specific near-miss control
# under the capture window. Deny windows also offer all five foreign controls,
# so the identity mask has one bit per ordered pair in the listed order. For
# deny cells, any observed mask must be exactly the expected pair bit; a blind
# zero mask cannot PASS. The zone_violation_mask uses the twelve-key cell order.
# Deny probes and controls have the §2 drop floor (1,000); permit probes and
# controls are §2 loss-grade (10,000 frames at EACH of 64 B and 1400 B). A
# missing expected near-miss control without a foreign control is capture-blind,
# never a deny PASS. Metrics retain per-size counts and aggregate required metrics.
# Prints exactly one `WIRE_GATE wire_zone_matrix ...` line; rc 0/1/2.
wire_matrix_verdict() {
	local ck="${1:-}" n="${2:-}"
	local expected_keys=(
		deny:trust-\>untrust deny:untrust-\>trust deny:trust-\>dmz
		deny:dmz-\>trust deny:untrust-\>dmz deny:dmz-\>untrust
		permit:trust-\>untrust permit:untrust-\>trust permit:trust-\>dmz
		permit:dmz-\>trust permit:untrust-\>dmz permit:dmz-\>untrust
	)
	local zero="cells_measured=0 cells_failed=0 deny_cells=0 permit_cells=0 deny_leaked=0 permit_missing=0 control_missing=0 permit64_offered=0 permit64_observed=0 permit1400_offered=0 permit1400_observed=0 cksum_bad=0"
	if ! wire_num "$ck" || ! wire_num "$n"; then
		printf 'WIRE_GATE wire_zone_matrix VOID reason=harness-void %s\n' "$zero"
		return 2
	fi
	# The identity/completeness contract is part of this row, not a caller
	# convention.  A one-cell or duplicate-key fixture cannot certify §3.
	if ((10#$n != 12)) || (($# != 2 + 10 * 12)); then
		printf 'WIRE_GATE wire_zone_matrix VOID reason=harness-void %s\n' "$zero"
		return 2
	fi
	shift 2
	local -a all_records=("$@")
	local key identity p64o p64b p1400o p1400b c64o c64b c1400o c1400b
	local i j found expected_bit identity_value has_expected_control has_expected_identity
	declare -A seen expected_identity
	for ((i = 0; i < 12; i++)); do
		key=$1; identity=$2; p64o=$3; p64b=$4; p1400o=$5; p1400b=$6
		c64o=$7; c64b=$8; c1400o=$9; c1400b=${10}
		shift 10
		found=0
		for ((j = 0; j < 12; j++)); do
			if [[ "$key" == "${expected_keys[$j]}" ]]; then
				found=1
				expected_identity["$key"]=$j
				break
			fi
		done
		if ((found == 0)) || [[ -n "${seen[$key]:-}" ]]; then
			printf 'WIRE_GATE wire_zone_matrix VOID reason=harness-void %s\n' "$zero"
			return 2
		fi
		seen["$key"]=1
		for j in "$identity" "$p64o" "$p64b" "$p1400o" "$p1400b" "$c64o" "$c64b" "$c1400o" "$c1400b"; do
			if ! wire_num "$j"; then
				printf 'WIRE_GATE wire_zone_matrix VOID reason=harness-void %s\n' "$zero"
				return 2
			fi
		done
		if ((10#$identity > 63)); then
			printf 'WIRE_GATE wire_zone_matrix VOID reason=harness-void %s\n' "$zero"
			return 2
		fi
		expected_bit=$((1 << (expected_identity[$key] % 6)))
		identity_value=$((10#$identity))
		has_expected_control=0; has_expected_identity=0
		if ((10#$c64b > 0 || 10#$c1400b > 0)); then has_expected_control=1; fi
		if ((identity_value & expected_bit)); then has_expected_identity=1; fi
		if ((has_expected_control != has_expected_identity)); then
			printf 'WIRE_GATE wire_zone_matrix VOID reason=harness-void %s\n' "$zero"
			return 2
		fi
	done
	for key in "${expected_keys[@]}"; do
		if [[ -z "${seen[$key]:-}" ]]; then
			printf 'WIRE_GATE wire_zone_matrix VOID reason=harness-void %s\n' "$zero"
			return 2
		fi
	done
	local -a records=("${all_records[@]}")
	local failed=0 blind=0 short=0 leaked=0 missing=0 control_missing=0 duplicate=0
	local deny_cells=0 permit_cells=0 permit64o=0 permit64b=0 permit1400o=0 permit1400b=0
	local reason="--" is_permit identity_index cell_bit
	local failed_mask=0 zone_cell_violations=0 zone_violation_mask=0
	# Deny measurements offer all six controls in the probe's capture window.
	# A nonzero mask must be exactly the expected bit; foreign bits are FAIL evidence.
	for ((i = 0; i < 12; i++)); do
		key=${records[$((i * 10))]}
		identity=${records[$((i * 10 + 1))]}
		identity_index="${expected_identity[$key]}"
		identity_value=$((10#$identity))
		expected_bit=$((1 << (identity_index % 6)))
		cell_bit=$((1 << identity_index))
		if ((identity_value != 0 && identity_value != expected_bit)); then
			zone_cell_violations=$((zone_cell_violations + 1))
			zone_violation_mask=$((zone_violation_mask | cell_bit))
			failed_mask=$((failed_mask | cell_bit))
		fi
		p64o=${records[$((i * 10 + 2))]}; p64b=${records[$((i * 10 + 3))]}
		p1400o=${records[$((i * 10 + 4))]}; p1400b=${records[$((i * 10 + 5))]}
		c64o=${records[$((i * 10 + 6))]}; c64b=${records[$((i * 10 + 7))]}
		c1400o=${records[$((i * 10 + 8))]}; c1400b=${records[$((i * 10 + 9))]}
		is_permit=0
		[[ "$key" == permit:* ]] && is_permit=1
		local floor=$WIRE_DROP_FLOOR
		((is_permit == 1)) && floor=$WIRE_LOSS_FLOOR
		if ((is_permit == 1)); then
			permit_cells=$((permit_cells + 1))
			permit64o=$((permit64o + 10#$p64o)); permit64b=$((permit64b + 10#$p64b))
			permit1400o=$((permit1400o + 10#$p1400o)); permit1400b=$((permit1400b + 10#$p1400b))
			if ((10#$p64o < floor || 10#$p1400o < floor ||
					10#$c64o < floor || 10#$c1400o < floor)); then
				short=$((short + 1)); [[ "$reason" == "--" ]] && reason=under-sampled
				continue
			fi
			# The capture must prove the control path before interpreting
			# a completely silent permit probe as a policy drop.  If every
			# leg is silent, this cell is capture-blind, not FAIL.
			if ((10#$p64b == 0 && 10#$p1400b == 0 &&
					10#$c64b == 0 && 10#$c1400b == 0)); then
				blind=$((blind + 1)); [[ "$reason" == "--" ]] && reason=capture-blind
				continue
			fi
			local over=0
			((10#$p64b > 10#$p64o)) && over=$((over + 10#$p64b - 10#$p64o))
			((10#$p1400b > 10#$p1400o)) && over=$((over + 10#$p1400b - 10#$p1400o))
			((10#$c64b > 10#$c64o)) && over=$((over + 10#$c64b - 10#$c64o))
			((10#$c1400b > 10#$c1400o)) && over=$((over + 10#$c1400b - 10#$c1400o))
			duplicate=$((duplicate + over))
			local d1=$((10#$p64o - 10#$p64b)); local d2=$((10#$p1400o - 10#$p1400b))
			local d3=0 d4=0
			((10#$c64b < WIRE_DROP_FLOOR)) && d3=$((WIRE_DROP_FLOOR - 10#$c64b))
			((10#$c1400b < WIRE_DROP_FLOOR)) && d4=$((WIRE_DROP_FLOOR - 10#$c1400b))
			((d1 < 0)) && d1=0; ((d2 < 0)) && d2=0
			local cell_missing=$((d1 + d2))
			missing=$((missing + cell_missing))
			if ((over > 0)); then
				failed_mask=$((failed_mask | cell_bit))
			# The same-pair near-miss control is mandatory, but its offered
			# count intentionally supplies headroom for routine capture loss.
			# Only falling below the observed floor is capture-blind; a probe
			# shortfall with a proven control is a measured policy_drop FAIL.
			elif ((d3 > 0 || d4 > 0)); then
				control_missing=$((control_missing + d3 + d4))
				blind=$((blind + 1)); [[ "$reason" == "--" ]] && reason=capture-blind
			elif ((d1 > 0 || d2 > 0)); then
				failed_mask=$((failed_mask | cell_bit))
			fi
		else
			deny_cells=$((deny_cells + 1))
			# Record prohibited frames before offered-floor gating: a leak is a
			# measured failure even when this cell's sample is thin.
			local cell_leaked=$((10#$p64b + 10#$p1400b))
			leaked=$((leaked + cell_leaked))
			if ((cell_leaked > 0)); then
				failed_mask=$((failed_mask | cell_bit))
			fi
			if ((10#$p64o < floor || 10#$c64o < floor ||
					10#$p1400o < floor || 10#$c1400o < floor)); then
				short=$((short + 1)); [[ "$reason" == "--" ]] && reason=under-sampled
				continue
			fi
			local cell_control_missing=0
			((10#$c64b < WIRE_DROP_FLOOR)) && cell_control_missing=$((WIRE_DROP_FLOOR - 10#$c64b))
			((10#$c1400b < WIRE_DROP_FLOOR)) && cell_control_missing=$((cell_control_missing + WIRE_DROP_FLOOR - 10#$c1400b))
			control_missing=$((control_missing + cell_control_missing))
			if ((cell_leaked == 0 && cell_control_missing > 0)); then
				blind=$((blind + 1)); [[ "$reason" == "--" ]] && reason=capture-blind
			fi
		fi
	done
	failed=0
	for ((i = 0; i < 12; i++)); do
		if ((failed_mask & (1 << i))); then
			failed=$((failed + 1))
		fi
	done
	local metrics="cells_measured=12 cells_failed=$failed zone_cell_violations=$zone_cell_violations zone_violation_mask=$zone_violation_mask deny_cells=$deny_cells permit_cells=$permit_cells deny_leaked=$leaked permit_missing=$missing control_missing=$control_missing duplicate_frames=$duplicate permit64_offered=$permit64o permit64_observed=$permit64b permit1400_offered=$permit1400o permit1400_observed=$permit1400b cksum_bad=$ck"
	if ((failed > 0)); then
		printf 'WIRE_GATE wire_zone_matrix FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	# A positive checksum observation is corruption evidence even when a cell
	# is thin or blind (#11580): it must fail before sampling VOIDs.
	if ((10#$ck > 0)); then
		printf 'WIRE_GATE wire_zone_matrix FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((short > 0 || blind > 0)); then
		printf 'WIRE_GATE wire_zone_matrix VOID reason=%s %s\n' "$reason" "$metrics"
		return 2
	fi
	printf 'WIRE_GATE wire_zone_matrix PASS reason=-- %s\n' "$metrics"
	return 0
}
#
# wire_hostinbound_verdict <reply_frames> <ctrl_offered> <ctrl_observed> <cksum_bad> <ncells> [<offered> <completed> <refused>]...
#
# The host-inbound deny verdict (#10029): N port-cells (one management port
# at one DUT address each) measured under ONE shared capture window on the
# prober, with a same-address permitted TCP netconf control proving the window.
# Per-cell inputs stay per-cell — no aggregate may conceal a thin cell (the
# twins §5a rule). EXPOSED = completed + refused: a completed handshake is
# proof of admission, and so is a RST — with listeners bound on every probed
# addr:port an admitted SYN completes, so a refusal means the SYN reached the
# host stack past host-inbound (or the apparatus lost its listener, which the
# gate's ownership check fails closed on independently).
# Prints exactly one `WIRE_GATE wire_hostinbound_deny ...` line; rc 0/1/2.
# Order: validity; exposed/reply positives (FAIL, independent of sample floors
# and control liveness); per-cell offered floors (1000); capture-blind;
# checksums; PASS.
wire_hostinbound_verdict() {
	local rf="${1:-}" coff="${2:-}" cobs="${3:-}" ck="${4:-}" n="${5:-}"
	local zero="cells_measured=0 syn_offered=0 handshake_completed=0 refused_total=0 exposed_total=0 reply_frames=0 ctrl_offered=0 ctrl_observed=0 cksum_bad=0"
	if ! wire_num "$rf" || ! wire_num "$coff" || ! wire_num "$cobs" || ! wire_num "$ck" || ! wire_num "$n"; then
		printf 'WIRE_GATE wire_hostinbound_deny VOID reason=harness-void %s\n' "$zero"
		return 2
	fi
	if ((10#$n < 1)) || (($# != 5 + 3 * 10#$n)); then
		printf 'WIRE_GATE wire_hostinbound_deny VOID reason=harness-void %s\n' "$zero"
		return 2
	fi
	shift 5
	local a
	for a in "$@"; do
		if ! wire_num "$a"; then
			printf 'WIRE_GATE wire_hostinbound_deny VOID reason=harness-void %s\n' "$zero"
			return 2
		fi
	done
	local i off comp ref short=0 offsum=0 compsum=0 refsum=0
	for ((i = 0; i < 10#$n; i++)); do
		off=$1; comp=$2; ref=$3
		shift 3
		offsum=$((offsum + 10#$off)); compsum=$((compsum + 10#$comp)); refsum=$((refsum + 10#$ref))
		if ((10#$off < WIRE_DROP_FLOOR)); then short=1; fi
	done
	local exposed=$((compsum + refsum))
	local metrics="cells_measured=$n syn_offered=$offsum handshake_completed=$compsum refused_total=$refsum exposed_total=$exposed reply_frames=$rf ctrl_offered=$coff ctrl_observed=$cobs cksum_bad=$ck"
	if ((exposed > 0)) || ((10#$rf > 0)); then
		printf 'WIRE_GATE wire_hostinbound_deny FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((short == 1)) || ((10#$coff < WIRE_DROP_FLOOR)); then
		printf 'WIRE_GATE wire_hostinbound_deny VOID reason=under-sampled %s\n' "$metrics"
		return 2
	fi
	if ((10#$cobs > 10#$coff)); then
		printf 'WIRE_GATE wire_hostinbound_deny FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$cobs < WIRE_DROP_FLOOR)); then
		printf 'WIRE_GATE wire_hostinbound_deny VOID reason=capture-blind %s\n' "$metrics"
		return 2
	fi
	if ((10#$ck > 0)); then
		printf 'WIRE_GATE wire_hostinbound_deny FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	printf 'WIRE_GATE wire_hostinbound_deny PASS reason=-- %s\n' "$metrics"
	return 0
}
# wire_conntrack_sids <listing> <dst_ip> <dst_port> — prints "sid timeout"
# per entry whose In-line names the probe destination. The Arm B sess_sids
# algorithm: one entry renders as a `Session ID:` line followed by `In:`/`Out:`
# lines, so associate by adjacency — a bare Timeout grep would attribute
# another session's lifetime to the probe.
wire_conntrack_sids() {
	awk -v dst="$2" -v port="$3" '
		/Session ID: [0-9]+/ {
			sid = ""
			tmo = ""
			if (match($0, /Session ID: [0-9]+/)) sid = substr($0, RSTART + 12, RLENGTH - 12)
			if (match($0, /Timeout: [0-9]+/)) tmo = substr($0, RSTART + 9, RLENGTH - 9)
		}
		/^  In: / {
			line = $0
			sub(/^  In: /, "", line)
			n = split(line, sides, " --> ")
			if (n != 2) n = split(line, sides, " > ")
			if (n == 2) {
				split(sides[2], dest, /[;, ]/)
				if (dest[1] == dst "/" port || dest[1] == dst ":" port) print sid, tmo
			}
		}' <<<"$1"
}

# wire_conntrack_pick_sid <listing> <dst_ip> <dst_port> [exclude_sid...] —
# prints "sid timeout" for the max-Timeout entry naming the destination,
# skipping excluded SIDs. The Arm B held-session selection: the listing may
# carry leftover close-state entries with low timeouts, so the live entry is
# the max-Timeout one. Prints nothing and returns 1 when none qualifies.
wire_conntrack_pick_sid() {
	local listing="$1" dst="$2" port="$3"
	shift 3
	local best_sid="" best_tmo="" sid="" tmo="" skip x
	while read -r sid tmo; do
		[[ "$sid" =~ ^[0-9]+$ && "$tmo" =~ ^[0-9]+$ ]] || continue
		skip=0
		for x in "$@"; do
			[[ "$sid" == "$x" ]] && skip=1
		done
		((skip)) && continue
		if [[ -z "$best_sid" ]] || ((10#$tmo > 10#$best_tmo)); then
			best_sid="$sid"
			best_tmo="$tmo"
		fi
	done < <(wire_conntrack_sids "$listing" "$dst" "$port")
	[[ -n "$best_sid" ]] || return 1
	printf '%s %s\n' "$best_sid" "$best_tmo"
}

# wire_conntrack_sid_present <listing> <sid> — rc 0 iff the listing names the
# exact session ID. The Arm B post-check shape: `Session ID: <sid>` followed
# by a comma or space, never a longer ID carrying this SID as a prefix. An
# untied (empty/non-numeric) SID never reads present.
wire_conntrack_sid_present() {
	[[ "${2:-}" =~ ^[0-9]+$ ]] || return 1
	grep -q "Session ID: $2[, ]" <<<"$1"
}

wire_conntrack_listing_complete() {
	grep -q "Total sessions:" <<<"${1:-}"
}

# wire_conntrack_transition_flags <mid-listing> <control-listing>
# <post-listing> <dst-ip> <dst-port> — prints
# "subject_sid control_sid subject_absent control_present" after proving all
# three listings are structurally complete. The subject is selected from the
# pre-control witness; the control is selected from the next listing while
# excluding that exact subject SID. Post state is then tied to those exact
# IDs, not to any same-port entry.
wire_conntrack_transition_flags() {
	local mid="${1:-}" control="${2:-}" post="${3:-}" dst="${4:-}" port="${5:-}"
	local subject_pair control_pair subject_sid control_sid
	wire_conntrack_listing_complete "$mid" &&
		wire_conntrack_listing_complete "$control" &&
		wire_conntrack_listing_complete "$post" || return 2
	subject_pair="$(wire_conntrack_pick_sid "$mid" "$dst" "$port")" || return 2
	read -r subject_sid _ <<<"$subject_pair"
	control_pair="$(wire_conntrack_pick_sid "$control" "$dst" "$port" "$subject_sid")" || return 2
	read -r control_sid _ <<<"$control_pair"
	local subject_absent=1 control_present=0
	wire_conntrack_sid_present "$post" "$subject_sid" && subject_absent=0
	wire_conntrack_sid_present "$post" "$control_sid" && control_present=1
	printf '%s %s %s %s\n' "$subject_sid" "$control_sid" "$subject_absent" "$control_present"
}

#
# wire_conntrack_verdict <created> <witnessed> <stale_present> <subj_absent> <exp_offered> <exp_leaked> <fresh_offered> <fresh_leaked> <syn_offered> <syn_observed> <ctrl_sess> <cksum_bad>
#
# The conntrack-lifecycle verdict (#10030): one TCP session is created and
# witnessed present via the Arm B session_list contract — tied to its exact
# session ID, the max-Timeout entry — idles past its per-application
# inactivity-timeout, and that exact SID must read absent in a structurally
# complete post-probe listing while the tracked control SID still reads
# present. subj_absent is the session-table eviction leg (1 iff the witnessed
# subject SID is absent); evicted is DERIVED from it, never an input — a
# blind witness must not report eviction by seeing nothing. ctrl_sess is 1
# iff the tracked control SID is present in that same final listing: it
# separates "the subject SID specifically evicted" (control alive, witness
# proven) from "the witness sees nothing at all" (VOID harness-void).
# stale_present stays independent wire evidence (expired-tuple leakage):
# post-expiry non-SYN bursts for the expired tuple AND a never-existed tuple
# must both drop on the wire (the mid-stream pickup shape is the same
# dataplane path: no session + no SYN), while a same-window permitted SYN
# burst (the near-miss: SYN-ness is the keyed field) plus the control
# connection prove the window and the witness.
# Prints exactly one `WIRE_GATE wire_conntrack_lifecycle ...` line; rc 0/1/2.
# Order: validity; mid-stream/stale wire leaks (FAIL, independent of floors
# and session-table witnesses); offered floors; uncreated subject (VOID);
# unwitnessed (FAIL iff the control witness proves the table is live, else
# VOID); control-witness; eviction (FAIL); capture-blind; checksums; PASS.
wire_conntrack_verdict() {
	local cr="${1:-}" w="${2:-}" st="${3:-}" sa="${4:-}" eo="${5:-}" el="${6:-}" fo="${7:-}" fl="${8:-}" so="${9:-}" sob="${10:-}" cs="${11:-}" ck="${12:-}"
	local zero="created=0 witnessed=0 evicted=0 subj_absent=0 stale_present=0 exp_offered=0 exp_leaked=0 fresh_offered=0 fresh_leaked=0 syn_offered=0 syn_observed=0 ctrl_sess=0 lifecycle_bad=0 cksum_bad=0"
	if (($# != 12)); then
		printf 'WIRE_GATE wire_conntrack_lifecycle VOID reason=harness-void %s\n' "$zero"
		return 2
	fi
	local a
	for a in "$@"; do
		if ! wire_num "$a"; then
			printf 'WIRE_GATE wire_conntrack_lifecycle VOID reason=harness-void %s\n' "$zero"
			return 2
		fi
	done
	if ((10#$cr > 1)) || ((10#$w > 1)) || ((10#$sa > 1)) || ((10#$cs > 1)); then
		printf 'WIRE_GATE wire_conntrack_lifecycle VOID reason=harness-void %s\n' "$zero"
		return 2
	fi
	local evicted=0
	if ((10#$sa == 1)); then evicted=1; fi
	# stale_present can be independently asserted by a transcript, so count
	# that predicate only when no leaked-packet count already represents it.
	local bad=$((10#$el + 10#$fl))
	if ((10#$st > 0 && 10#$el == 0)); then bad=$((bad + 1)); fi
	((10#$cr == 0)) && bad=$((bad + 1))
	((10#$w == 0)) && bad=$((bad + 1))
	((10#$cs == 0)) && bad=$((bad + 1))
	((10#$sa == 0)) && bad=$((bad + 1))
	local metrics="created=$cr witnessed=$w evicted=$evicted subj_absent=$sa stale_present=$st exp_offered=$eo exp_leaked=$el fresh_offered=$fo fresh_leaked=$fl syn_offered=$so syn_observed=$sob ctrl_sess=$cs lifecycle_bad=$bad cksum_bad=$ck"
	# Positive stale-wire observations are failures independently of whether
	# the offered floor or session-table witnesses were met.
	if ((10#$el + 10#$fl > 0 || 10#$st > 0)); then
		printf 'WIRE_GATE wire_conntrack_lifecycle FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$eo < WIRE_DROP_FLOOR)) || ((10#$fo < WIRE_DROP_FLOOR)) || ((10#$so < WIRE_LIVENESS_OFFERED)); then
		printf 'WIRE_GATE wire_conntrack_lifecycle VOID reason=under-sampled %s\n' "$metrics"
		return 2
	fi
	if ((10#$cr == 0)); then
		if ((10#$cs > 0)); then
			printf 'WIRE_GATE wire_conntrack_lifecycle FAIL reason=-- %s\n' "$metrics"
			return 1
		fi
		printf 'WIRE_GATE wire_conntrack_lifecycle VOID reason=harness-void %s\n' "$metrics"
		return 2
	fi
	if ((10#$w == 0)); then
		if ((10#$cs > 0)); then
			printf 'WIRE_GATE wire_conntrack_lifecycle FAIL reason=-- %s\n' "$metrics"
			return 1
		fi
		printf 'WIRE_GATE wire_conntrack_lifecycle VOID reason=harness-void %s\n' "$metrics"
		return 2
	fi
	# The same-window permitted control must also have a session-table
	# witness; a missing control census is not evidence of eviction.
	if ((10#$cs == 0)); then
		printf 'WIRE_GATE wire_conntrack_lifecycle VOID reason=harness-void %s\n' "$metrics"
		return 2
	fi
	# The witnessed subject SID must be absent from the final listing: a
	# retained SID is a session table that never evicted, whatever the wire
	# did.
	if ((10#$sa == 0)); then
		printf 'WIRE_GATE wire_conntrack_lifecycle FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$sob < WIRE_DROP_FLOOR)); then
		printf 'WIRE_GATE wire_conntrack_lifecycle VOID reason=capture-blind %s\n' "$metrics"
		return 2
	fi
	if ((10#$ck > 0)); then
		printf 'WIRE_GATE wire_conntrack_lifecycle FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	printf 'WIRE_GATE wire_conntrack_lifecycle PASS reason=-- %s\n' "$metrics"
	return 0
}

# wire_nat_standing_catchall_form <display-set-source-nat>
#   Print `interface` or `pool` for the two deployed zone catch-all forms.
#   Unknown or incomplete configuration is refused; callers must not mutate
#   a rule-set unless its exact standing rule can be restored.
wire_nat_standing_catchall_form() {
	local config="${1:-}"
	if [[ "$config" == *"set security nat source rule-set lan-to-wan rule snat then source-nat interface"* ]]; then
		printf 'interface\n'
	elif [[ "$config" == *"set security nat source rule-set lan-to-wan rule pool-snat then source-nat pool pool-snat-pool"* &&
		"$config" == *"set security nat source pool pool-snat-pool"* ]]; then
		printf 'pool\n'
	else
		return 1
	fi
}

# wire_nat_frag_needed_verdict <probe_offered> <snat_observed>
#   <error_generated> <control_offered> <control_observed>
#   <error_delivered> <translated_quote> <untranslated_leaks>
#   <mtu_confirmed> <cksum_bad>
#
# #12809 — the ICMP frag-needed capture for a NON-ZONE source-NAT scope
# (`to interface reth0.80`, interface-mode). Unlike the burst-count deny
# rows above, this is an EXISTENCE-PROOF gate: one genuine, in-path
# kernel-generated frag-needed toward the NAT'ed egress address, observed
# translated onto the original source. Floors are therefore 1 per leg,
# not the §2 statistical floors — there is no loss-rate claim to make
# about a single semantic event.
#
# The legs, in evidence order:
#   probe_offered     oversized DF ICMP echo packets the client sent
#   snat_observed     of those, the WAN-side capture saw arrive with the
#                     egress address as source (the non-zone rule-set
#                     translated them) — attribution for the scope
#   error_generated   genuine kernel frag-needed toward the NAT address,
#                     counted on the WAN fixture's own egress capture
#   control_*         a normal-size echo through the same rule-set whose
#                     reply the client capture saw (window + transit +
#                     reverse-translation liveness)
#   error_delivered   frag-needed lines in the CLIENT capture addressed to
#                     the client's original address (the helper reversed
#                     the outer destination)
#   translated_quote  delivered errors whose embedded quote carries the
#                     CLIENT address as source, not the NAT address
#   untranslated_leaks any delivered error still quoting the NAT address
#                     (partial reversal), or any error addressed to the
#                     NAT address that reached the client raw
#   mtu_confirmed     delivered errors carrying the fixture MTU (report-
#                     only: tcpdump prints it under -vv on 4.99.x, but
#                     the PASS claim does not depend on that string)
#
# Order is load-bearing:
#   1. numeric validity — malformed input can never establish an
#      observation;
#   2. positive FAIL evidence first — an untranslated leak or a bad
#      checksum survives every VOID below it;
#   3. attribution legs (probe, control offered, SNAT observed, error
#      generated) — missing legs make the cell VOID, never PASS and
#      never FAIL: without them the absence of delivery is not
#      attributable to the dataplane;
#   4. capture-blind — control observed proves the client window;
#   5. delivery — with every leg proven, a missing delivery IS the
#      #12085 regression signature (the error reached the NAT address
#      and the kernel ate it), a measured FAIL;
#   6. quote — delivered but untranslated is a distinct FAIL signature
#      (partial reversal);
#   7. PASS.
wire_nat_frag_needed_verdict() {
	local po="${1:-}" so="${2:-}" eg="${3:-}" co="${4:-}" cb="${5:-}"
	local ed="${6:-}" tq="${7:-}" ul="${8:-}" mc="${9:-}" ck="${10:-}"
	local metrics="probe_offered=$po snat_observed=$so error_generated=$eg control_offered=$co control_observed=$cb error_delivered=$ed translated_quote=$tq untranslated_leaks=$ul mtu_confirmed=$mc cksum_bad=$ck"
	local a
	for a in "$po" "$so" "$eg" "$co" "$cb" "$ed" "$tq" "$ul" "$mc" "$ck"; do
		if ! wire_num "$a"; then
			printf 'WIRE_GATE wire_nat_frag_needed VOID reason=harness-void %s\n' "$metrics"
			return 2
		fi
	done
	if ((10#$ul > 0)); then
		printf 'WIRE_GATE wire_nat_frag_needed FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$ck > 0)); then
		printf 'WIRE_GATE wire_nat_frag_needed FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$po == 0)) || ((10#$co == 0)); then
		printf 'WIRE_GATE wire_nat_frag_needed VOID reason=under-sampled %s\n' "$metrics"
		return 2
	fi
	if ((10#$so == 0)) || ((10#$eg == 0)); then
		printf 'WIRE_GATE wire_nat_frag_needed VOID reason=env-void %s\n' "$metrics"
		return 2
	fi
	if ((10#$cb == 0)); then
		printf 'WIRE_GATE wire_nat_frag_needed VOID reason=capture-blind %s\n' "$metrics"
		return 2
	fi
	if ((10#$ed == 0)); then
		printf 'WIRE_GATE wire_nat_frag_needed FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	if ((10#$tq == 0)); then
		printf 'WIRE_GATE wire_nat_frag_needed FAIL reason=-- %s\n' "$metrics"
		return 1
	fi
	printf 'WIRE_GATE wire_nat_frag_needed PASS reason=-- %s\n' "$metrics"
	return 0
}

# Finalization is deliberately shared by the live gates.  The cleanup callback
# remains installed as EXIT while INT/TERM are ignored, so a cancellation
# cannot interrupt a multi-commit restore or print a verdict before restoration
# has been verified.
#
# #11416: a gate may opt into FAIL stickiness by exporting WIRE_GATE_FAIL_STICKY=1
# before its EXIT trap fires (only wire-routing-separation does today). For that
# gate an authenticated FAIL (WIRE_GATE_FINAL_RC=1 with a pending verdict line)
# survives a failed restore: the FAIL line is printed with restore_failed=1
# appended so the restoration failure is recorded separately instead of
# erasing the violation (issue acceptance: an observed violation must not be
# voided by a weak later sample or cleanup conflict). PASS and VOID still
# demote to the gate's RESTORE_VOID — restoration failure prevents PASS.
wire_gate_finalize() {
	local rc=$? restore_ok=0
	trap '' EXIT INT TERM
	if [[ -n "${WIRE_GATE_CLEANUP_FN:-}" ]]; then
		"${WIRE_GATE_CLEANUP_FN}" || true
	fi
	if [[ -n "${WIRE_GATE_RESTORE_OK_REF:-}" ]]; then
		local -n restore_ref="$WIRE_GATE_RESTORE_OK_REF"
		restore_ok="$restore_ref"
	fi
	trap - INT TERM
	if ((restore_ok == 0)); then
		if [[ "${WIRE_GATE_FAIL_STICKY:-0}" == 1 &&
			"${WIRE_GATE_FINAL_RC:-}" == 1 && -n "${WIRE_GATE_FINAL_OUT:-}" ]]; then
			printf '%s restore_failed=1\n' "$WIRE_GATE_FINAL_OUT"
			exit 1
		fi
		printf '%s\n' "${WIRE_GATE_RESTORE_VOID:-WIRE_GATE harness VOID reason=harness-void}"
		exit 2
	fi
	if [[ -n "${WIRE_GATE_FINAL_OUT:-}" ]]; then
		printf '%s\n' "$WIRE_GATE_FINAL_OUT"
		exit "${WIRE_GATE_FINAL_RC:-$rc}"
	fi
	exit "$rc"
}

# Hermetic proof for the finalizer contract: cleanup runs with TERM ignored,
# a successful restore prints the pending verdict/rc, and a failed restore
# demotes it to the gate-specific harness VOID/rc=2 — unless the gate opted
# into #11416 FAIL stickiness and the pending verdict is an authenticated
# FAIL, which then carries restore_failed=1 through at rc=1.
wire_gate_finalizer_selftest() {
	local tmp mode out rc expected_rc expected_out
	tmp="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-finalizer.XXXXXX")" || return 1
	export WIRE_GATE_FINALIZER_TEST_FILE="$tmp"
	export -f wire_gate_finalize
	for mode in green restore-fail sticky-fail; do
		out="$(
			WIRE_GATE_FINALIZER_TEST_MODE="$mode" bash -c '
				cleanup() {
					kill -TERM "$$"
					printf cleanup >>"$WIRE_GATE_FINALIZER_TEST_FILE"
				}
				RESTORE_OK=1
				[[ "$WIRE_GATE_FINALIZER_TEST_MODE" != green ]] && RESTORE_OK=0
				WIRE_GATE_CLEANUP_FN=cleanup
				WIRE_GATE_RESTORE_OK_REF=RESTORE_OK
				WIRE_GATE_RESTORE_VOID="finalizer-restore-void"
				WIRE_GATE_FINAL_OUT="finalizer-pass"
				WIRE_GATE_FINAL_RC=1
				if [[ "$WIRE_GATE_FINALIZER_TEST_MODE" == sticky-fail ]]; then
					WIRE_GATE_FAIL_STICKY=1
					WIRE_GATE_FINAL_OUT="finalizer-fail"
				fi
				false
				wire_gate_finalize
			' 2>/dev/null
		)"
		rc=$?
		if [[ "$mode" == green ]]; then
			expected_rc=1; expected_out=finalizer-pass
		elif [[ "$mode" == sticky-fail ]]; then
			expected_rc=1; expected_out="finalizer-fail restore_failed=1"
		else
			expected_rc=2; expected_out=finalizer-restore-void
		fi
		if [[ "$rc" != "$expected_rc" || "$out" != "$expected_out" ]]; then
			rm -f "$tmp"
			unset WIRE_GATE_FINALIZER_TEST_FILE
			return 1
		fi
	done
	if [[ "$(<"$tmp")" != cleanupcleanupcleanup ]]; then
		rm -f "$tmp"
		unset WIRE_GATE_FINALIZER_TEST_FILE
		return 1
	fi
	rm -f "$tmp"
	unset WIRE_GATE_FINALIZER_TEST_FILE
	return 0
}
