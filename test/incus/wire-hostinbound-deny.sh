#!/usr/bin/env bash
# #10029 — wire_hostinbound_deny: deny host-bound management services.
#
# The loss-cluster outside fixture is xpf-mouse-target on VLAN 80. It sends
# counted TCP SYNs to the DUT's WAN address (172.16.80.8) for SSH and HTTPS;
# tcpdump on that same managed outside endpoint is the peer-side oracle for
# replies. A temporary TCP netconf listener on the same DUT port family is the
# near-miss control admitted by the WAN host-inbound stanza. A temporary
# listener on both DUT nodes makes a SYN-ACK/RST an attributable admission
# observation rather than an absent application.
#
# Usage:
#   ./test/incus/wire-hostinbound-deny.sh
#   ./test/incus/wire-hostinbound-deny.sh --fixture transcript.tsv
#   ./test/incus/wire-hostinbound-deny.sh --selftest
#
# Fixture format: `reply_frames=N ctrl_offered=N ctrl_observed=N cksum_bad=N`
# followed by `cell OFFERED COMPLETED REFUSED` lines.
set -uo pipefail

MODE=live
FIXTURE=""
while (($#)); do
    case "$1" in
    --selftest) MODE=selftest ;;
    --fixture) MODE=fixture; shift; FIXTURE="${1:-}" ;;
    -h|--help) sed -n '1,28p' "$0"; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) echo "unexpected argument: $1" >&2; exit 2 ;;
    esac
    shift
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/wire-gate-lib.sh
source "${SCRIPT_DIR}/wire-gate-lib.sh"

# wire_hostinbound_socket_listening <ss-ltnH-output> <port>
# Require a live wildcard-bound TCP listening socket on <port> (never a
# loopback-only bind, a prefix-matched port like 8300, or a stale log line).
wire_hostinbound_socket_listening() {
    local ss_out="$1" port="$2"
    grep -qE "(^|[[:space:]])(0\.0\.0\.0|\*|\[::\]|::):${port}([[:space:]]|$)" <<<"$ss_out"
}

# wire_hostinbound_verdict_from_capture <capture> <port_a> <port_b> <ctrl_port>
#   <offer_a> <offer_b> <ctrl_offered>
# Reduce the shared capture at the gate boundary, keeping the one verdict
# path used by live measurement and selftest.
wire_hostinbound_verdict_from_capture() {
    local caplog="$1" port_a="$2" port_b="$3" ctrl_port="$4"
    local offer_a="$5" offer_b="$6" ctrl_offered="$7"
    local comp_a ref_a comp_b ref_b ctrl_comp ctrl_ref ck
    comp_a="$(wire_count_flag_replies "$caplog" "$port_a" 'S\.')"; ref_a="$(wire_count_flag_replies "$caplog" "$port_a" 'R')"
    comp_b="$(wire_count_flag_replies "$caplog" "$port_b" 'S\.')"; ref_b="$(wire_count_flag_replies "$caplog" "$port_b" 'R')"
    ctrl_comp="$(wire_count_flag_replies "$caplog" "$ctrl_port" 'S\.')"; ctrl_ref="$(wire_count_flag_replies "$caplog" "$ctrl_port" 'R')"
    ck="$(wire_count_bad_cksum "$caplog" 'tcp|ip')"
    wire_hostinbound_verdict "$((10#$comp_a + 10#$ref_a + 10#$comp_b + 10#$ref_b))" "$ctrl_offered" "$((10#$ctrl_comp + 10#$ctrl_ref))" "$ck" 2 "$offer_a" "$comp_a" "$ref_a" "$offer_b" "$comp_b" "$ref_b"
}


if [[ "$MODE" == selftest ]]; then
    pass=0
    fail=0
    check() {
        local label="$1" want_v="$2" want_rc="$3"; shift 3
        local out rc v
        out=$(wire_hostinbound_verdict "$@")
        rc=$?
        v=$(awk '{print $3}' <<<"$out")
        if [[ "$v" == "$want_v" && "$rc" == "$want_rc" && "$out" == WIRE_GATE\ wire_hostinbound_deny\ * ]]; then
            echo "  PASS  $label"; pass=$((pass + 1))
        else
            echo "  FAIL  $label (got '$out' rc=$rc)"; fail=$((fail + 1))
        fi
    }
    check_capture() {
        local label="$1" fixture="$2" want_v="$3" want_rc="$4" want_reason="$5" want_replies="$6" want_observed="$7"
        local out rc v
        out="$(wire_hostinbound_verdict_from_capture "$fixture" 22 443 830 1000 1000 1500)"
        rc=$?
        v="$(awk '{print $3}' <<<"$out")"
        if [[ "$v" == "$want_v" && "$rc" == "$want_rc" && " $out " == *" reason=$want_reason "* && " $out " == *" reply_frames=$want_replies "* && " $out " == *" ctrl_observed=$want_observed "* ]]; then
            echo "  PASS  $label"; pass=$((pass + 1))
        else
            echo "  FAIL  $label (got '$out' rc=$rc)"; fail=$((fail + 1))
        fi
    }
    FIXTURE_DIR="${SCRIPT_DIR}/../../test/fixtures/wire"
    check_capture "deny capture is measured but control excerpt is capture-blind" "${FIXTURE_DIR}/capture-tcp-replies-deny.txt" VOID 2 capture-blind 0 15
    check_capture "exposed capture fails on reply frames" "${FIXTURE_DIR}/capture-tcp-replies-exposed.txt" FAIL 1 -- 30 15
    # #19551: real tcpdump -vv TCP and IPv4 header corruption must flip a
    # passing capture (1000 control SYN-ACK replies on port 830) to FAIL.
    if [[ -z "${TMPDIR:-}" ]]; then mkdir -p /var/worktrees/.cache/tmpdir; fi
    CKSUM_CAP=""
    trap 'rm -f "${CKSUM_CAP:-}"' EXIT
    trap 'rm -f "${CKSUM_CAP:-}"; exit 130' INT
    trap 'rm -f "${CKSUM_CAP:-}"; exit 143' TERM
    CKSUM_CAP="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/wire-hi-cksum.XXXXXX")" \
        || { echo "FATAL: cannot create temp capture under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }
    awk 'BEGIN { for (i = 0; i < 1000; i++) printf "1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto TCP (6), length 60)\n    10.9.1.2.830 > 10.9.0.1.40000: Flags [S.], cksum 0xff64 (correct), seq 1000, ack 1, win 64240, length 0\n" }' >"$CKSUM_CAP"
    check_capture "clean 1000-reply TCP capture passes (#19551)" "$CKSUM_CAP" PASS 0 -- 0 1000
    printf '1792011157.000001 IP (tos 0x0, ttl 64, id 4661, offset 0, flags [DF], proto TCP (6), length 40)\n    10.9.0.1.40000 > 10.9.1.2.22: Flags [S], cksum 0xff9b (incorrect -> 0xff64), seq 1000, win 64240, length 0\n' >>"$CKSUM_CAP"
    check_capture "bad TCP checksum in real tcpdump format fails capture verdict (#19551)" "$CKSUM_CAP" FAIL 1 -- 0 1000
    awk 'BEGIN { for (i = 0; i < 1000; i++) printf "1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto TCP (6), length 60)\n    10.9.1.2.830 > 10.9.0.1.40000: Flags [S.], cksum 0xff64 (correct), seq 1000, ack 1, win 64240, length 0\n" }' >"$CKSUM_CAP"
    printf '1792011157.000001 IP (tos 0x0, ttl 64, id 4661, offset 0, flags [DF], proto TCP (6), length 40, bad cksum 1389 (->1388)!)\n    10.9.0.1.40000 > 10.9.1.2.22: Flags [S], cksum 0xff64 (correct), seq 1000, win 64240, length 0\n' >>"$CKSUM_CAP"
    check_capture "bad IPv4 header checksum in real tcpdump format fails capture verdict (#19551)" "$CKSUM_CAP" FAIL 1 -- 0 1000
    rm -f "$CKSUM_CAP"; CKSUM_CAP=""

    if wire_gate_finalizer_selftest; then
        echo "  PASS  cleanup finalizer shields restore"; pass=$((pass + 1))
    else
        echo "  FAIL  cleanup finalizer shields restore"; fail=$((fail + 1))
    fi
    if wire_hostinbound_socket_listening 'LISTEN 0 100 0.0.0.0:830 0.0.0.0:*' 830 &&
        wire_hostinbound_socket_listening 'LISTEN 0 100 *:830 *:*' 830 &&
        wire_hostinbound_socket_listening 'LISTEN 0 100 [::]:830 [::]:*' 830 &&
        ! wire_hostinbound_socket_listening 'LISTEN 0 100 127.0.0.1:830 0.0.0.0:*' 830 &&
        ! wire_hostinbound_socket_listening 'LISTEN 0 100 0.0.0.0:8300 0.0.0.0:*' 830 &&
        ! wire_hostinbound_socket_listening '' 830; then
        echo "  PASS  listener check requires live wildcard socket on exact port"; pass=$((pass + 1))
    else
        echo "  FAIL  listener check wildcard socket predicate"; fail=$((fail + 1))
    fi
    GOOD=(1000 0 0 1000 0 0)
    check "denied SSH/HTTPS with TCP netconf control passes" PASS 0 0 1500 1500 0 2 "${GOOD[@]}"
    BAD=(1000 1 0 1000 0 0)
    check "SYN-ACK exposure fails" FAIL 1 0 1500 1500 0 2 "${BAD[@]}"
    REFUSED=(1000 0 1 1000 0 0)
    check "RST refusal counts as exposure" FAIL 1 0 1500 1500 0 2 "${REFUSED[@]}"
    check "under-sampled cell is VOID" VOID 2 0 1500 1500 0 2 999 0 0 1000 0 0
    check "exposure survives an under-sampled cell" FAIL 1 1 1500 1500 0 1 999 1 0
    check "missing TCP netconf control is capture-blind" VOID 2 0 1500 0 0 2 "${GOOD[@]}"
    check "duplicate control reply fails" FAIL 1 0 1500 1501 0 2 "${GOOD[@]}"
    check "bad checksum fails" FAIL 1 0 1500 1500 1 2 "${GOOD[@]}"
    check "malformed input is harness VOID" VOID 2 0 1500 1500 0 2 1000 x 0 1000 0 0
    # #19431: shared wire_parse_tcpleg extracts exact port counts from multi-leg
    # wire_probe_burst.py output without prefix collisions or trailing-line drift.
    HI_SENT=$'tcp-leg 22: offered 1000/1000 (timeout=1000)\ntcp-leg 443: offered 1000/1000 (timeout=1000)\ntcp-leg 830: offered 1500/1500 (ok=1500)\nSENT tcplegs=22=1000,443=1000,830=1500\nwarning: trailing diagnostic'
    hi_oa="$(wire_parse_tcpleg "$HI_SENT" 22)"
    hi_ob="$(wire_parse_tcpleg "$HI_SENT" 443)"
    hi_ctrl="$(wire_parse_tcpleg "$HI_SENT" 830)"
    hi_prefix="$(wire_parse_tcpleg "$HI_SENT" 83)"
    if [[ "$hi_oa" == 1000 && "$hi_ob" == 1000 && "$hi_ctrl" == 1500 && "$hi_prefix" == 0 ]]; then
        echo "  PASS  wire_parse_tcpleg parses 22/443/830 and rejects prefix 83 (#19431)"; pass=$((pass + 1))
    else
        echo "  FAIL  wire_parse_tcpleg (got 22=$hi_oa 443=$hi_ob 830=$hi_ctrl 83=$hi_prefix)"; fail=$((fail + 1))
    fi
    check "parsed multi-leg host-inbound offers pass verdict (#19431)" PASS 0 0 "$hi_ctrl" 1500 0 2 "$hi_oa" 0 0 "$hi_ob" 0 0
    echo "  wire-hostinbound-deny selftest: $pass passed, $fail failed"
    [[ "$fail" -eq 0 && "$pass" -gt 0 ]] || exit 1
    exit 0
fi

if [[ "$MODE" == fixture ]]; then
    [[ -n "$FIXTURE" && -f "$FIXTURE" ]] || { echo "usage: $0 --fixture <transcript.tsv>" >&2; exit 2; }
    RF=""; CO=""; CB=""; CK=""; CELLS=(); malformed=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        case "$line" in
        reply_frames=*) RF="${line#reply_frames=}" ;;
        ctrl_offered=*) CO="${line#ctrl_offered=}" ;;
        ctrl_observed=*) CB="${line#ctrl_observed=}" ;;
        cksum_bad=*) CK="${line#cksum_bad=}" ;;
        cell\ *)
            read -r off comp ref extra <<<"${line#cell }"
            [[ -n "${extra:-}" ]] && malformed=1
            CELLS+=("${off:-}" "${comp:-}" "${ref:-}")
            ;;
        *) malformed=1 ;;
        esac
    done <"$FIXTURE"
    if ((malformed)) || [[ -z "$RF" || -z "$CO" || -z "$CB" || -z "$CK" ]]; then
        wire_hostinbound_verdict x x x x "${#CELLS[@]}" "${CELLS[@]}"
        exit $?
    fi
    wire_hostinbound_verdict "$RF" "$CO" "$CB" "$CK" "$(( ${#CELLS[@]} / 3 ))" "${CELLS[@]}"
    exit $?
fi

if [[ -n "${WIRE_BROKEN_FIXTURE:-}" ]]; then
    export XPF_WIRE_BROKEN_FIXTURE="$WIRE_BROKEN_FIXTURE"
fi
BROKEN_FIXTURE="${XPF_WIRE_BROKEN_FIXTURE:-}"
source "${SCRIPT_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "wire-hostinbound-deny $*" "$0" "$@"
source "${SCRIPT_DIR}/cluster-env.sh"

INCUS_REMOTE="${INCUS_REMOTE:-loss}"
NODE="${NODE:-${FW0:-xpf-userspace-fw0}}"
FW_A="${FW0:-${INCUS_REMOTE}:xpf-userspace-fw0}"
FW_B="${FW1:-${INCUS_REMOTE}:xpf-userspace-fw1}"
UNTRUST_HOST="${UNTRUST_HOST:-${MOUSE_TARGET_NAME}}"
UNTRUST_HOST="${UNTRUST_HOST#*:}"
DUT_ADDR="${DUT_ADDR:-${WAN_GW80_4:-172.16.80.8}}"
PROBE_PORT_A="${PROBE_PORT_A:-22}"
PROBE_PORT_B="${PROBE_PORT_B:-443}"
CONTROL_PORT="${CONTROL_PORT:-830}"
BURST="${BURST:-1000}"
CONTROL_BURST="${CONTROL_BURST:-1500}"
STEP_TIMEOUT="${STEP_TIMEOUT:-120}"
TCP_TIMEOUT="${TCP_TIMEOUT:-0.2}"
LISTENER_SRC="${SCRIPT_DIR}/wire_tcp_accept.py"
REMOTE_LISTENER="/tmp/xpf-wire_tcp_accept.py"
REMOTE_PROBE="/tmp/xpf-wire_probe_burst.py"
PROBER_SRC="${SCRIPT_DIR}/wire_probe_burst.py"
SG="sg incus-admin -c"
UNTRUST_REF="${INCUS_REMOTE}:${UNTRUST_HOST}"
CAPLOG=""; RESTORE_NEEDED=0; RESTORE_OK=1
# #16329: detached capture (wire-gate-lib.sh) on the untrust prober.
wire_hostinbound_capture_exec() { $SG "incus exec ${UNTRUST_REF} -- $(printf '%q ' "$@")" ; }
wire_hostinbound_capture_pull() { $SG "incus file pull ${UNTRUST_REF}$1 $2" ; }
WIRE_CAPTURE_EXEC=wire_hostinbound_capture_exec
WIRE_CAPTURE_PULL=wire_hostinbound_capture_pull
CAPTURE_REMOTE_BASE="/tmp/xpf-wire-hostinbound-cap"

run_cli() { $SG "incus exec ${NODE} -- bash -lc 'cli'"; }
cli_show() { printf '%s\nexit\n' "$1" | run_cli; }
fail_void() {
    WIRE_GATE_FINAL_OUT="WIRE_GATE wire_hostinbound_deny VOID reason=$1 cells_measured=0 syn_offered=0 handshake_completed=0 refused_total=0 exposed_total=0 reply_frames=0 ctrl_offered=0 ctrl_observed=0 cksum_bad=0"
    WIRE_GATE_FINAL_RC=3
    exit 3
}

restore_config() {
    ((RESTORE_NEEDED)) || return 0
    local log=/tmp/xpf-wire-hostinbound-restore.log
    if ! printf 'configure\ndelete security zones security-zone wan host-inbound-traffic system-services netconf\ndelete security zones security-zone wan host-inbound-traffic system-services ssh\ndelete security zones security-zone wan host-inbound-traffic system-services https\ncommit\nexit\n' | $SG "incus exec ${NODE} -- bash -lc 'cli'" >"$log" 2>&1; then RESTORE_OK=0; fi
    grep -qE 'commit (complete|succeeded)' "$log" 2>/dev/null || RESTORE_OK=0
    local z; z="$(cli_show 'show configuration security zones | display set' 2>&1)" || RESTORE_OK=0
    [[ -n "$z" && "$z" == *"security-zone wan host-inbound-traffic system-services ping"* ]] || RESTORE_OK=0
    [[ "$z" != *"security-zone wan host-inbound-traffic system-services netconf"* ]] || RESTORE_OK=0
    [[ "$z" != *"security-zone wan host-inbound-traffic system-services ssh"* ]] || RESTORE_OK=0
    [[ "$z" != *"security-zone wan host-inbound-traffic system-services https"* ]] || RESTORE_OK=0
    RESTORE_NEEDED=0
}
cleanup() {
    # #16329: verified capture teardown; survivor => restore failed.
    if [[ -n "$CAPLOG" ]]; then
        wire_capture_set_remote_base "$CAPTURE_REMOTE_BASE"
        wire_capture_stop "$CAPLOG" || RESTORE_OK=0
    fi
    $SG "incus exec ${UNTRUST_REF} -- pkill -f '[w]ire_probe_burst'" >/dev/null 2>&1 || true
    for fw in "$FW_A" "$FW_B"; do
        $SG "incus exec ${fw} -- pkill -f '[w]ire_tcp_accept.py'" >/dev/null 2>&1 || true
    done
    restore_config
    [[ -n "$CAPLOG" ]] && rm -f "$CAPLOG"
}
WIRE_GATE_CLEANUP_FN=cleanup
WIRE_GATE_RESTORE_OK_REF=RESTORE_OK
WIRE_GATE_RESTORE_VOID='WIRE_GATE wire_hostinbound_deny VOID reason=harness-void cells_measured=0 syn_offered=0 handshake_completed=0 refused_total=0 exposed_total=0 reply_frames=0 ctrl_offered=0 ctrl_observed=0 cksum_bad=0'
wire_gate_signal_abort() { trap '' INT TERM; fail_void harness-void; }
trap wire_gate_finalize EXIT
trap wire_gate_signal_abort INT TERM

BASE_ZONES="$(cli_show 'show configuration security zones | display set' 2>&1)"
[[ "$BASE_ZONES" == *"security-zone wan host-inbound-traffic system-services ping"* ]] || fail_void env-void
[[ "$BASE_ZONES" != *"security-zone wan host-inbound-traffic system-services netconf"* ]] || fail_void env-void
[[ "$BASE_ZONES" != *"security-zone wan host-inbound-traffic system-services ssh"* ]] || fail_void env-void
[[ "$BASE_ZONES" != *"security-zone wan host-inbound-traffic system-services https"* ]] || fail_void env-void
[[ -f "$LISTENER_SRC" && -f "$PROBER_SRC" ]] || fail_void harness-void
$SG "incus exec ${UNTRUST_REF} -- sh -c 'command -v tcpdump && command -v python3'" >/dev/null 2>&1 || fail_void no-prober
RESTORE_NEEDED=1
printf 'configure\nset security zones security-zone wan host-inbound-traffic system-services netconf\ncommit\nexit\n' | $SG "incus exec ${NODE} -- bash -lc 'cli'" >/tmp/xpf-wire-hostinbound-control.log 2>&1 || fail_void harness-void
grep -qE 'commit (complete|succeeded)' /tmp/xpf-wire-hostinbound-control.log || fail_void harness-void
for fw in "$FW_A" "$FW_B"; do
    $SG "incus exec ${fw} -- rm -f ${REMOTE_LISTENER}" >/dev/null 2>&1 || fail_void harness-void
    $SG "incus file push --mode 0755 ${LISTENER_SRC} ${fw}${REMOTE_LISTENER}" >/dev/null 2>&1 || fail_void harness-void
done
$SG "incus exec ${UNTRUST_REF} -- rm -f ${REMOTE_PROBE}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus file push --mode 0755 ${PROBER_SRC} ${UNTRUST_REF}${REMOTE_PROBE}" >/dev/null 2>&1 || fail_void harness-void
for fw in "$FW_A" "$FW_B"; do
    $SG "incus exec ${fw} -- sh -c 'for p in ${PROBE_PORT_A} ${PROBE_PORT_B} ${CONTROL_PORT}; do nohup python3 -u ${REMOTE_LISTENER} --port \$p --duration ${STEP_TIMEOUT} >/tmp/xpf-hi-\$p.log 2>&1 </dev/null & done'" >/dev/null 2>&1 || fail_void harness-void
done
sleep 2
for fw in "$FW_A" "$FW_B"; do
    ss_out="$($SG "incus exec ${fw} -- ss -ltnH" 2>/dev/null || true)"
    for p in "$PROBE_PORT_A" "$PROBE_PORT_B" "$CONTROL_PORT"; do
        if ! wire_hostinbound_socket_listening "$ss_out" "$p"; then
            echo "wire-hostinbound-deny: no live wildcard listener on ${fw} tcp/${p}" >&2
            $SG "incus exec ${fw} -- cat /tmp/xpf-hi-${p}.log" >&2 2>/dev/null || true
            fail_void harness-void
        fi
    done
done
if [[ -n "$BROKEN_FIXTURE" ]]; then
    printf 'configure\nset security zones security-zone wan host-inbound-traffic system-services ssh\nset security zones security-zone wan host-inbound-traffic system-services https\ncommit\nexit\n' | $SG "incus exec ${NODE} -- bash -lc 'cli'" >/tmp/xpf-wire-hostinbound-commit.log 2>&1 || fail_void harness-void
    grep -qE 'commit (complete|succeeded)' /tmp/xpf-wire-hostinbound-commit.log || fail_void harness-void
fi

CAPLOG="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-hostinbound-cap.XXXXXX")"
wire_capture_set_remote_base "$CAPTURE_REMOTE_BASE"
wire_capture_preclean "$CAPLOG" || fail_void harness-void
wire_capture_start "$CAPLOG" "$STEP_TIMEOUT" eth0 "host ${DUT_ADDR} and ( tcp port ${PROBE_PORT_A} or tcp port ${PROBE_PORT_B} or tcp port ${CONTROL_PORT} )" || fail_void harness-void
sleep 2
SENT="$($SG "incus exec ${UNTRUST_REF} -- timeout ${STEP_TIMEOUT} python3 ${REMOTE_PROBE} --dst ${DUT_ADDR} --tcp-timeout ${TCP_TIMEOUT} --tcp-leg ${PROBE_PORT_A}:${BURST} --tcp-leg ${PROBE_PORT_B}:${BURST} --tcp-leg ${CONTROL_PORT}:${CONTROL_BURST}" 2>&1 || true)"
sleep 2
# Verified stop BEFORE counting (#16329): unverified window = VOID.
wire_capture_stop "$CAPLOG" || fail_void harness-void
wire_capture_fetch "$CAPLOG" || fail_void harness-void
OFFER_A="$(wire_parse_tcpleg "$SENT" "$PROBE_PORT_A")"
OFFER_B="$(wire_parse_tcpleg "$SENT" "$PROBE_PORT_B")"
CONTROL_OFFERED="$(wire_parse_tcpleg "$SENT" "$CONTROL_PORT")"
echo "── #11056 wire-hostinbound-deny evidence (dut=${DUT_ADDR} prober=${UNTRUST_REF}) ──"
printf '%s\n' "$SENT" | grep -v '^SENT ' || true
echo "capture_dst_frames: port_${PROBE_PORT_A}=$(wire_count_dst_frames "$CAPLOG" "$PROBE_PORT_A") port_${PROBE_PORT_B}=$(wire_count_dst_frames "$CAPLOG" "$PROBE_PORT_B") port_${CONTROL_PORT}=$(wire_count_dst_frames "$CAPLOG" "$CONTROL_PORT")"
WIRE_GATE_FINAL_OUT="$(wire_hostinbound_verdict_from_capture "$CAPLOG" "$PROBE_PORT_A" "$PROBE_PORT_B" "$CONTROL_PORT" "$OFFER_A" "$OFFER_B" "$CONTROL_OFFERED")"
WIRE_GATE_FINAL_RC=$?
if [[ "$WIRE_GATE_FINAL_OUT" == *"reason=capture-blind"* ]]; then
    for fw in "$FW_A" "$FW_B"; do
        echo "[listener ${fw} port ${CONTROL_PORT}]" >&2
        $SG "incus exec ${fw} -- cat /tmp/xpf-hi-${CONTROL_PORT}.log" >&2 2>/dev/null || true
    done
fi
exit "$WIRE_GATE_FINAL_RC"
