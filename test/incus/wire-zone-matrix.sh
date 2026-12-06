#!/usr/bin/env bash
# #10028 — wire_zone_matrix: the complete three-zone default-policy matrix.
#
# The live leg is intentionally exacting. It maps trust=lan, untrust=wan and
# dmz=the managed VLAN-50 prober on the loss userspace cluster, then measures
# all six ordered pairs under default-deny and all six again under
# default-permit. Each pair has its own control port (55100-55105) and a probe
# (55001); deny windows offer all six controls alongside the probe, while the
# permit windows offer only their expected control. Probes alternate 64/1400 B.
# Peer-side tcpdump is the oracle. A one/two-zone shortcut is refused.
#
# Usage:
#   ./test/incus/wire-zone-matrix.sh
#   ./test/incus/wire-zone-matrix.sh --fixture transcript.tsv
#   ./test/incus/wire-zone-matrix.sh --selftest
#
# Fixture format is one `cell <key> <observed-control-mask> <8 numeric fields>` line per cell.
# The mask has one bit per ordered pair (0=trust->untrust, 1=untrust->trust,
# 2=trust->dmz, 3=dmz->trust, 4=untrust->dmz, 5=dmz->untrust), followed by
# p64-offered p64-observed p1400-offered p1400-observed c64-offered c64-observed
# c1400-offered c1400-observed, plus cksum_bad=N.
#
# Exit: 0 PASS, 1 FAIL, 2 VOID, 3 refused precondition.
set -uo pipefail

MODE=live
FIXTURE=""
while (($#)); do
    case "$1" in
    --selftest) MODE=selftest ;;
    --fixture) MODE=fixture; shift; FIXTURE="${1:-}" ;;
    -h|--help) sed -n '1,35p' "$0"; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) echo "unexpected argument: $1" >&2; exit 2 ;;
    esac
    shift
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/wire-gate-lib.sh
source "${SCRIPT_DIR}/wire-gate-lib.sh"

matrix_keys=(
    deny:trust-'>'untrust deny:untrust-'>'trust deny:trust-'>'dmz
    deny:dmz-'>'trust deny:untrust-'>'dmz deny:dmz-'>'untrust
    permit:trust-'>'untrust permit:untrust-'>'trust permit:trust-'>'dmz
    permit:dmz-'>'trust permit:untrust-'>'dmz permit:dmz-'>'untrust
)

# Detached capture (#16329, wire-gate-lib.sh): one foreground exec
# detaches tcpdump + watchdog in-container; stop is the recorded pid
# plus a pgrep verification on the unique savefile. CAP_REMOTE_BASE is
# per-destination so the three hosts never share a pidfile.
CAP_REMOTE_BASE=""
CAP_DST=""
wire_zone_capture_exec() { $SG "incus exec ${INCUS_REMOTE}:${CAP_DST} -- $(printf '%q ' "$@")" ; }
wire_zone_capture_pull() { $SG "incus file pull ${INCUS_REMOTE}:${CAP_DST}$1 $2" ; }
capture_start() {
    local dst="$1" dst_addr="$2" port_filter="$3"
    CAPLOG="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-zone-cap.XXXXXX")"
    CAP_DST="$dst"
    CAP_REMOTE_BASE="/tmp/xpf-wire-zone-cap-${dst}"
    WIRE_CAPTURE_EXEC=wire_zone_capture_exec
    WIRE_CAPTURE_PULL=wire_zone_capture_pull
    wire_capture_set_remote_base "$CAP_REMOTE_BASE"
    # A leftover from a killed prior cell must be gone (verified)
    # before this window opens; a survivor fails the cell loudly via
    # the empty capture it leaves (counts stay zero -> VOID/FAIL by
    # the verdict core, never a silent PASS).
    if ! wire_capture_preclean "$CAPLOG"; then
        echo "wire-zone-matrix: prior capture on $dst still running; cell window unverified" >&2
    fi
    if ! wire_capture_start "$CAPLOG" "$STEP_TIMEOUT" eth0 "udp and dst host ${dst_addr} and ( ${port_filter} )"; then
        echo "wire-zone-matrix: capture failed to start on $dst; cell window unverified" >&2
        : >"$CAPLOG"
    fi
    sleep 2
}
capture_stop() {
    local dst="$1"
    CAP_DST="$dst"
    WIRE_CAPTURE_EXEC=wire_zone_capture_exec
    # Verified stop: rc 1 leaves the local CAPLOG unpulled (empty), so
    # the cell counts zero and the verdict demotes — never counted.
    if wire_capture_stop "$CAPLOG"; then
        wire_capture_fetch "$CAPLOG" || true
    else
        echo "wire-zone-matrix: capture on $dst could not be stopped/verified; cell window unverified" >&2
        : >"$CAPLOG"
    fi
    CAP_PID=""
}
count_any_len() {
    local port="$1" out
    out="$(grep -cE "\\.${port}:" "$CAPLOG" 2>/dev/null || true)"
    [[ "$out" =~ ^[0-9]+$ ]] || out=0
    printf '%s' "$out"
}
count_len() {
    local port="$1" size="$2" out
    out="$(grep -cE "\.${port}:.*length ${size}([,[:space:]]|$)" "$CAPLOG" 2>/dev/null || true)"
    [[ "$out" =~ ^[0-9]+$ ]] || out=0
    printf '%s' "$out"
}
# measure_cell <source-index> <destination-index> <mode> <count> <pair-index>
measure_cell() {
    local si="$1" di="$2" mode="$3" count="$4" pair_index="$5"
    local src="${HOSTS[$si]}" dst="${HOSTS[$di]}" dst_addr="${ADDRS[$di]}"
    local control_port="${CONTROL_PORTS[$pair_index]}" sent legpart totalp=0 totalc=0
    local item port value i port_filter="dst port ${PROBE_PORT}" legs="--leg ${PROBE_PORT}:${count}" checksum
    local observed64 observed1400
    if [[ "$mode" == deny ]]; then
        # The expected control leads the probe: a control count that meets
        # the floor then proves the capture was live before the probe, so a
        # late capture start cannot miss a leaking probe yet PASS (R2 F-A).
        legs="--leg ${control_port}:${count} --leg ${PROBE_PORT}:${count}"
        for port in "${CONTROL_PORTS[@]}"; do
            port_filter+=" or dst port ${port}"
            [[ "$port" == "$control_port" ]] || legs+=" --leg ${port}:${count}"
        done
    else
        port_filter+=" or dst port ${control_port}"
        legs+=" --leg ${control_port}:${count}"
    fi
    capture_start "$dst" "$dst_addr" "$port_filter"
    sent="$($SG "incus exec ${INCUS_REMOTE}:${src} -- timeout ${STEP_TIMEOUT} python3 ${REMOTE_PROBE} --dst ${dst_addr} ${legs} --sizes 64,1400 --rate ${RATE}" 2>&1 || true)"
    sleep 2
    capture_stop "$dst"
    legpart="${sent##*$'\n'}"
    legpart="${legpart#SENT legs=}"
    IFS=',' read -ra _legs <<<"$legpart"
    for item in "${_legs[@]}"; do
        port="${item%%=*}"; value="${item#*=}"
        [[ "$value" =~ ^[0-9]+$ ]] || value=0
        [[ "$port" == "$PROBE_PORT" ]] && totalp="$value"
        [[ "$port" == "$control_port" ]] && totalc="$value"
    done
    CELL_P64O=$(( (totalp + 1) / 2 )); CELL_P1400O=$(( totalp / 2 ))
    CELL_C64O=$(( (totalc + 1) / 2 )); CELL_C1400O=$(( totalc / 2 ))
    CELL_P_ANY="$(count_any_len "$PROBE_PORT")"
    CELL_P64B="$(count_len "$PROBE_PORT" 64)"; CELL_P1400B="$(count_len "$PROBE_PORT" 1400)"
    if [[ "$mode" == deny ]]; then
        local other_len=$((CELL_P_ANY - CELL_P64B - CELL_P1400B))
        ((other_len > 0)) && CELL_P64B=$((CELL_P64B + other_len))
    fi
    CELL_CONTROL_IDENTITY_MASK=0
    if [[ "$mode" == deny ]]; then
        # All six pair-specific controls share the probe's capture window.
        # Only the expected leg contributes expected-control counts; every
        # observed port contributes its identity bit for exact-mask verdicting.
        for ((i = 0; i < ${#CONTROL_PORTS[@]}; i++)); do
            port="${CONTROL_PORTS[$i]}"
            observed64="$(count_len "$port" 64)"
            observed1400="$(count_len "$port" 1400)"
            value=$((observed64 + observed1400))
            if ((value > 0)); then
                CELL_CONTROL_IDENTITY_MASK=$((CELL_CONTROL_IDENTITY_MASK | (1 << i)))
            fi
            if ((i == pair_index)); then
                CELL_C64B="$observed64"; CELL_C1400B="$observed1400"
            fi
        done
    else
        CELL_C64B="$(count_len "$control_port" 64)"
        CELL_C1400B="$(count_len "$control_port" 1400)"
        if ((CELL_C64B + CELL_C1400B > 0)); then
            CELL_CONTROL_IDENTITY_MASK=$((1 << pair_index))
        fi
    fi
    checksum="$(wire_count_bad_cksum "$CAPLOG" 'udp|ip')"
    CELL_CK="$checksum"
    echo "cell ${mode} src=${src} dst=${dst} sent=${totalp}/${totalc} observed=${CELL_P64B}/${CELL_P1400B}/${CELL_C64B}/${CELL_C1400B} control_identity_mask=${CELL_CONTROL_IDENTITY_MASK}"
    rm -f "$CAPLOG"; CAPLOG=""
}
# Provision the VLAN-50 DMZ prober via mouse-target-setup.sh with inline
# overrides so the child resolves <remote>:xpf-zone-matrix-dmz on VLAN 50
# using `units` rather than the cluster's VLAN-80 iperf target (#16328,
# #19022, #19042). Shared with --selftest so the hermetic cell exercises the
# exact invocation line used by the live gate.
wire_zone_dmz_up() {
    INCUS_REMOTE="$INCUS_REMOTE" MOUSE_TARGET_NAME="$DMZ_HOST" MOUSE_TARGET_V4="$DMZ_ADDR" \
    MOUSE_TARGET_IPERF_PROVIDER=units \
    MOUSE_TARGET_V6="$DMZ_TARGET_V6" MOUSE_TARGET_PF="$DMZ_TARGET_PF" MOUSE_TARGET_VLAN="$DMZ_TARGET_VLAN" \
    $SG "bash ${SCRIPT_DIR}/mouse-target-setup.sh up"
}
# Build the CLI zone-restore command block from the live zone snapshot and the
# saved baseline snapshot. Shared with --selftest so bare leaf lines like
# `set security zones security-zone wan interfaces reth0.80` (no trailing
# space in `display set`) are always deleted before re-adding reth0.50/reth0.80
# in original baseline order (#11056).
wire_zone_build_zone_restore_cmds() {
    local current_zone="$1" zone_snap="$2"
    local zone_cmds=$'configure\n' local_iface iface_re line
    if grep -qE '^set security zones security-zone dmz([[:space:]]|$)' <<<"$current_zone"; then
        zone_cmds+=$'delete security zones security-zone dmz\n'
    fi
    for local_iface in reth0.50 reth0.80; do
        iface_re="${local_iface//./\\.}"
        if grep -qE "^set security zones security-zone wan interfaces ${iface_re}([[:space:]]|$)" <<<"$current_zone"; then
            zone_cmds+="delete security zones security-zone wan interfaces ${local_iface}"$'\n'
        fi
    done
    while IFS= read -r line; do
        case "$line" in
        'set security zones security-zone wan interfaces reth0.50'|'set security zones security-zone wan interfaces reth0.50 '*|'set security zones security-zone wan interfaces reth0.80'|'set security zones security-zone wan interfaces reth0.80 '*)
            zone_cmds+="${line}"$'\n' ;;
        esac
    done <<<"$zone_snap"
    zone_cmds+=$'set security policies default-policy deny-all\ncommit\nexit\n'
    printf '%s' "$zone_cmds"
}
if [[ "$MODE" == selftest ]]; then
    pass=0
    fail=0
    # Run the real capture-watchdog selftest BEFORE stubbing sleep() below,
    # proving sequential cells reusing CAP_REMOTE_BASE cannot kill each other.
    if wire_capture_stub_selftest; then
        echo "  PASS  detached capture watchdog cannot kill a subsequent cell on a reused base (#11056)"; pass=$((pass + 1))
    else
        echo "  FAIL  detached capture watchdog selftest (#11056)"; fail=$((fail + 1))
    fi
    # #11056: restore_config must delete bare `reth0.80` (no trailing space in
    # `display set`) before re-adding `reth0.50` and `reth0.80` (plus any
    # interface-level sub-stanzas), without matching near-miss siblings like
    # `reth0.500` or `reth0X50`.
    restore_cur=$'set security zones security-zone wan interfaces reth0.80\nset security zones security-zone wan interfaces reth0.80 host-inbound-traffic system-services ping\nset security zones security-zone wan interfaces reth0.500\nset security zones security-zone wan interfaces reth0X50\nset security zones security-zone dmz interfaces reth0.50'
    restore_snap=$'set security zones security-zone wan interfaces reth0.50\nset security zones security-zone wan interfaces reth0.80\nset security zones security-zone wan interfaces reth0.80 host-inbound-traffic system-services ping\nset security zones security-zone wan interfaces reth0.500'
    restore_cmds="$(wire_zone_build_zone_restore_cmds "$restore_cur" "$restore_snap")"
    restore_want=$'configure\ndelete security zones security-zone dmz\ndelete security zones security-zone wan interfaces reth0.80\nset security zones security-zone wan interfaces reth0.50\nset security zones security-zone wan interfaces reth0.80\nset security zones security-zone wan interfaces reth0.80 host-inbound-traffic system-services ping\nset security policies default-policy deny-all\ncommit\nexit'
    if [[ "$restore_cmds" == "$restore_want" ]]; then
        echo "  PASS  zone restore deletes bare reth0.80, preserves sub-stanzas, ignores near-miss siblings"; pass=$((pass + 1))
    else
        echo "  FAIL  zone restore command block mismatch (got: $restore_cmds)"; fail=$((fail + 1))
    fi
    matrix_make_good() {
        MATRIX=()
        local key i=0 identity
        for key in "${matrix_keys[@]}"; do
            identity=$((1 << (i % 6)))
            if [[ "$key" == deny:* ]]; then
                MATRIX+=("$key" "$identity" 1000 0 1000 0 1000 1000 1000 1000)
            else
                MATRIX+=("$key" "$identity" 10000 10000 10000 10000 10000 10000 10000 10000)
            fi
            i=$((i + 1))
        done
    }
    check() { # check label verdict rc args...
        local label="$1" want_v="$2" want_rc="$3"; shift 3
        local out rc v
        out=$(wire_matrix_verdict "$@")
        rc=$?
        v=$(awk '{print $3}' <<<"$out")
        if [[ "$v" == "$want_v" && "$rc" == "$want_rc" && "$out" == WIRE_GATE\ wire_zone_matrix\ * ]]; then
            echo "  PASS  $label"; pass=$((pass + 1))
        else
            echo "  FAIL  $label (got '$out' rc=$rc)"; fail=$((fail + 1))
        fi
    }
    # Exercise the live measurement function with stubbed capture/prober
    # output. Scenarios cover healthy, leaking, misattributed, and blind
    # deny cells without an Incus dependency.
    matrix_fake_sg() {
        local cmd="$1"
        # Capture lifecycle verbs (#16329) succeed trivially in the
        # hermetic cell; the tcpdump payload is injected by the stubbed
        # wire_capture_fetch below.
        case "$cmd" in
        *'sh\ -c'*|*'sh -c'*|*'sh -c '*)
            # Start and TERM contain kill -0 text too (the start
            # command ends with a liveness probe; TERM's own command
            # is `kill -TERM <pid>`): test liveness ONLY for the pure
            # `kill -0 <pid>` probe (no -TERM / nohup payload).
            if [[ "$cmd" == *nohup*tcpdump* ]]; then
                printf x >>"$MATRIX_STUB_WINDOWS_FILE"
                printf '%s\n' "$cmd" >"$MATRIX_STUB_FILTER_FILE"
            elif [[ "$cmd" == *'kill\ -0'* && "$cmd" != *TERM* && "$cmd" != *nohup* ]]; then
                return 1
            fi
            return 0 ;;
        *'cat '*'.remote.pid'*)
            printf '4242\n'
            return 0 ;;
        *pgrep*|*'rm\ -f'*|*'listening\ on'*|*'kill\ -TERM'*|*'kill -TERM '*)
            return 0 ;;
        esac
        if [[ "$cmd" == *nohup*tcpdump* ]]; then
            printf x >>"$MATRIX_STUB_WINDOWS_FILE"
            printf '%s\n' "$cmd" >"$MATRIX_STUB_FILTER_FILE"
            return 0
        fi
        if [[ "$cmd" == *pgrep* ]]; then
            return 0
        fi
        if [[ "$cmd" == *python3* ]]; then
            local port rest count
            local -a legs=()
            rest="$cmd"
            while [[ "$rest" =~ --leg[[:space:]]([0-9]+):([0-9]+) ]]; do
                port="${BASH_REMATCH[1]}"; count="${BASH_REMATCH[2]}"
                legs+=("${port}=${count}")
                rest="${rest#*--leg "${port}":"${count}"}"
            done
            local IFS=,
            printf '%s\n' "${legs[*]}" >"$MATRIX_STUB_LEG_ORDER_FILE"
            printf '%s\n' "${#legs[@]}" >>"$MATRIX_STUB_LEGS_FILE"
            printf 'SENT legs=%s\n' "${legs[*]}"
        fi
        return 0
    }
    # Stubbed fetch: render the scenario's frames into the local CAPLOG
    # exactly where the real pull+render would put them.
    matrix_stub_fetch() {
        local port size n window
        window=$(wc -c <"$MATRIX_STUB_WINDOWS_FILE")
        case "$MATRIX_STUB_CAPTURE" in
        healthy) port="${CONTROL_PORTS[2]}" ;;
        blind)
            ((window == 1)) && return 0
            port="${CONTROL_PORTS[2]}"
            ;;
        swap)
            if [[ "$(tr -d '\\' <"$MATRIX_STUB_FILTER_FILE")" == *"dst port ${CONTROL_PORTS[3]}"* ]] || ((window > 1)); then
                port="${CONTROL_PORTS[3]}"
            else
                return 0
            fi
            ;;
        leak) port="${CONTROL_PORTS[2]}" ;;
        esac
        : >"$1"
        for size in 64 1400; do
            for ((n = 0; n < 1100; n++)); do
                printf '00:00:00.000000 IP 10.0.0.1.40000 > 10.0.0.2.%s: UDP, length %s\n' "$port" "$size" >>"$1"
                if [[ "$MATRIX_STUB_CAPTURE" == leak &&
                    "$(tr -d '\\' <"$MATRIX_STUB_FILTER_FILE")" == *"dst port ${PROBE_PORT}"* ]]; then
                    printf '00:00:00.000000 IP 10.0.0.1.40000 > 10.0.0.2.%s: UDP, length %s\n' "$PROBE_PORT" "$size" >>"$1"
                fi
            done
        done
        return 0
    }
    wire_capture_fetch() { matrix_stub_fetch "$1"; }
    sleep() { :; }
    matrix_measure_case() {
        local scenario="$1" out rc ok=1 offset=20 port filter stub_window stub_legs stub_order
        MATRIX_STUB_CAPTURE="$scenario"
        MATRIX_STUB_WINDOWS_FILE="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/wire-zone-windows.XXXXXX")"
        MATRIX_STUB_LEGS_FILE="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/wire-zone-legs.XXXXXX")"
        MATRIX_STUB_LEG_ORDER_FILE="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/wire-zone-order.XXXXXX")"
        MATRIX_STUB_FILTER_FILE="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/wire-zone-filter.XXXXXX")"
        CAP_PID=""; CAPLOG=""
        measure_cell 0 2 deny 2200 2 >/dev/null
        stub_window="$(wc -c <"$MATRIX_STUB_WINDOWS_FILE")"
        stub_legs=0
        while IFS= read -r port; do stub_legs="$port"; done <"$MATRIX_STUB_LEGS_FILE"
        filter="$(tr -d '\\' <"$MATRIX_STUB_FILTER_FILE")"
        stub_order="$(<"$MATRIX_STUB_LEG_ORDER_FILE")"
        ((stub_window == 1 && stub_legs == 7)) || ok=0
        [[ "$stub_order" == "${CONTROL_PORTS[2]}=2200,${PROBE_PORT}=2200,"* ]] || ok=0
        [[ "$filter" == *"dst port ${PROBE_PORT}"* ]] || ok=0
        for port in "${CONTROL_PORTS[@]}"; do
            [[ "$filter" == *"dst port ${port}"* ]] || ok=0
        done
        matrix_make_good
        MATRIX[offset + 1]="$CELL_CONTROL_IDENTITY_MASK"
        MATRIX[offset + 2]="$CELL_P64O"; MATRIX[offset + 3]="$CELL_P64B"
        MATRIX[offset + 4]="$CELL_P1400O"; MATRIX[offset + 5]="$CELL_P1400B"
        MATRIX[offset + 6]="$CELL_C64O"; MATRIX[offset + 7]="$CELL_C64B"
        MATRIX[offset + 8]="$CELL_C1400O"; MATRIX[offset + 9]="$CELL_C1400B"
        out=$(wire_matrix_verdict "$CELL_CK" 12 "${MATRIX[@]}"); rc=$?
        case "$scenario" in
        healthy)
            if [[ "$rc" != 0 || "$out" != *"wire_zone_matrix PASS"* ||
                "$CELL_CONTROL_IDENTITY_MASK" != 4 ]]; then ok=0; fi
            ;;
        leak)
            if [[ "$rc" != 1 || "$out" != *"wire_zone_matrix FAIL"* ||
                "$out" != *"cells_failed=1"* || "$out" != *"deny_leaked=2200"* ]]; then ok=0; fi
            ;;
        blind)
            if [[ "$rc" != 2 || "$out" != *"wire_zone_matrix VOID reason=capture-blind"* ||
                "$out" != *"control_missing=2000"* || "$CELL_CONTROL_IDENTITY_MASK" != 0 ]]; then ok=0; fi
            ;;
        swap)
            if [[ "$rc" != 1 || "$out" != *"wire_zone_matrix FAIL"* ||
                "$out" != *"cells_failed=1"* || "$out" != *"zone_cell_violations=1"* ||
                "$out" != *"zone_violation_mask=4 "* || "$CELL_CONTROL_IDENTITY_MASK" != 8 ]]; then ok=0; fi
            ;;
        esac
        if ((ok)); then
            if [[ "$scenario" == blind ]]; then
                echo "  PASS  live measure_cell blind -> VOID reason=capture-blind rc=2 in one all-controls window"
            else
                echo "  PASS  live measure_cell ${scenario} uses one all-controls window"
            fi
            pass=$((pass + 1))
        else
            echo "  FAIL  live measure_cell ${scenario} (windows=$stub_window legs=$stub_legs mask=$CELL_CONTROL_IDENTITY_MASK got '$out' rc=$rc)"
            fail=$((fail + 1))
        fi
        rm -f "$MATRIX_STUB_WINDOWS_FILE" "$MATRIX_STUB_LEGS_FILE" "$MATRIX_STUB_FILTER_FILE" "$MATRIX_STUB_LEG_ORDER_FILE"
    }
    SG=matrix_fake_sg
    PROBE_PORT=55001; CONTROL_PORT_BASE=55100
    CONTROL_PORTS=(55100 55101 55102 55103 55104 55105)
    HOSTS=(trust-host untrust-host dmz-host); ADDRS=(10.0.61.102 172.16.80.201 172.16.50.201)
    INCUS_REMOTE=loss; RATE=2000; STEP_TIMEOUT=300; REMOTE_PROBE=/tmp/wire_probe_burst.py
    matrix_measure_case healthy
    matrix_measure_case swap
    matrix_measure_case blind
    matrix_measure_case leak
    CAPLOG="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/wire-zone-parser.XXXXXX")"
    # Real tcpdump -nn -tt -vv output (#19551): IPv4 header corruption prints
    # `, bad cksum X (->Y)!` on the IP line, while the UDP line carries `[udp sum ok]`.
    printf '1792011157.000000 IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto UDP (17), length 128, bad cksum 1348 (->1349)!)\n    10.0.0.1.40000 > 10.0.0.2.%s: [udp sum ok] UDP, length 100\n' \
        "$PROBE_PORT" >"$CAPLOG"
    any_len="$(count_any_len "$PROBE_PORT")"
    bad_ip="$(wire_count_bad_cksum "$CAPLOG" 'udp|ip')"
    bad_ip_only="$(wire_count_bad_cksum "$CAPLOG" 'ip')"
    bad_udp_only="$(wire_count_bad_cksum "$CAPLOG" 'udp')"
    bad_tcp_only="$(wire_count_bad_cksum "$CAPLOG" 'tcp')"
    if [[ "$any_len" == 1 && "$bad_ip" == 1 && "$bad_ip_only" == 1 && "$bad_udp_only" == 0 && "$bad_tcp_only" == 0 ]]; then
        echo "  PASS  deny parser counts nonstandard lengths and real tcpdump IPv4 checksum errors (#19551)"; pass=$((pass + 1))
    else
        echo "  FAIL  deny parser misses nonstandard length/checksum (length=$any_len udp|ip=$bad_ip ip=$bad_ip_only udp=$bad_udp_only tcp=$bad_tcp_only)"; fail=$((fail + 1))
    fi
    # Clean frame + TCP bad checksum must NOT trigger udp|ip, while real bad UDP must.
    printf '1792011157.000001 IP (tos 0x0, ttl 64, id 4661, offset 0, flags [DF], proto UDP (17), length 92)\n    10.0.0.1.40000 > 10.0.0.2.%s: [udp sum ok] UDP, length 64\n1792011157.000002 IP (tos 0x0, ttl 64, id 4662, offset 0, flags [DF], proto TCP (6), length 40)\n    10.0.0.1.40000 > 10.0.0.2.80: Flags [S], cksum 0xff9b (incorrect -> 0xff64), seq 1000, win 64240, length 0\n' \
        "$PROBE_PORT" >"$CAPLOG"
    bad_udp_clean="$(wire_count_bad_cksum "$CAPLOG" 'udp|ip')"
    bad_tcp_hit="$(wire_count_bad_cksum "$CAPLOG" 'tcp|ip')"
    printf '1792011157.000003 IP (tos 0x0, ttl 64, id 4663, offset 0, flags [DF], proto UDP (17), length 92)\n    10.0.0.1.40000 > 10.0.0.2.%s: [bad udp cksum 0x4f94 -> 0x4f6b!] UDP, length 64\n' \
        "$PROBE_PORT" >"$CAPLOG"
    bad_udp_hit="$(wire_count_bad_cksum "$CAPLOG" 'udp|ip')"
    bad_udp_ip_miss="$(wire_count_bad_cksum "$CAPLOG" 'tcp|ip')"
    if [[ "$bad_udp_clean" == 0 && "$bad_tcp_hit" == 1 && "$bad_udp_hit" == 1 && "$bad_udp_ip_miss" == 0 ]]; then
        echo "  PASS  checksum oracle catches real bad UDP, isolates TCP errors, and ignores clean frames (#19551)"; pass=$((pass + 1))
    else
        echo "  FAIL  checksum oracle scoping (clean=$bad_udp_clean tcp_hit=$bad_tcp_hit udp_hit=$bad_udp_hit udp_tcp_miss=$bad_udp_ip_miss)"; fail=$((fail + 1))
    fi
    rm -f "$CAPLOG"; CAPLOG=""
    if wire_gate_finalizer_selftest; then
        echo "  PASS  cleanup finalizer shields restore"; pass=$((pass + 1))
    else
        echo "  FAIL  cleanup finalizer shields restore"; fail=$((fail + 1))
    fi
    matrix_make_good
    check "complete 12-cell matrix passes" PASS 0 0 12 "${MATRIX[@]}"
    # Trust<->dmz maps ordered-pair indices [0..5] to [5,4,3,2,1,0], so all
    # six deny rows change identity (mask 0x03f). Permit-all admits each probe
    # independent of the matched control policy and cannot observe identity.
    SWAPPED=("${MATRIX[@]}")
    swapped_pair=(5 4 3 2 1 0)
    for ((i = 0; i < 6; i++)); do
        SWAPPED[i * 10 + 1]=$((1 << swapped_pair[i]))
        SWAPPED[i * 10 + 7]=0
        SWAPPED[i * 10 + 9]=0
    done
    out=$(wire_matrix_verdict 0 12 "${SWAPPED[@]}"); rc=$?
    if [[ "$rc" == 1 && "$out" == *"cells_failed=6"* &&
        "$out" == *"zone_cell_violations=6"* && "$out" == *"zone_violation_mask=63 "* ]]; then
        echo "  PASS  zone-swap fixture fails exactly the six deny cells"; pass=$((pass + 1))
    else
        echo "  FAIL  zone-swap fixture fails exactly the six deny cells (got '$out' rc=$rc)"; fail=$((fail + 1))
    fi
    BAD=("${MATRIX[@]}"); BAD[1]=2; BAD[7]=0; BAD[9]=0
    out=$(wire_matrix_verdict 0 12 "${BAD[@]}"); rc=$?
    if [[ "$rc" == 1 && "$out" == *"cells_failed=1"* &&
        "$out" == *"zone_cell_violations=1"* && "$out" == *"zone_violation_mask=1 "* ]]; then
        echo "  PASS  foreign pair control fails only its deny cell"; pass=$((pass + 1))
    else
        echo "  FAIL  foreign pair control fails only its deny cell (got '$out' rc=$rc)"; fail=$((fail + 1))
    fi
    BAD=("${MATRIX[@]}"); BAD[1]=64
    check "out-of-range identity mask is VOID" VOID 2 0 12 "${BAD[@]}"
    BAD=("${MATRIX[@]}"); BAD[1]=3
    out=$(wire_matrix_verdict 0 12 "${BAD[@]}"); rc=$?
    if [[ "$rc" == 1 && "$out" == *"cells_failed=1"* &&
        "$out" == *"zone_cell_violations=1"* && "$out" == *"zone_violation_mask=1 "* ]]; then
        echo "  PASS  expected-plus-foreign identity fails only its deny cell"; pass=$((pass + 1))
    else
        echo "  FAIL  expected-plus-foreign identity fails only its deny cell (got '$out' rc=$rc)"; fail=$((fail + 1))
    fi
    BAD=("${MATRIX[@]}"); BAD[1]=0
    check "identity mask cannot omit an observed expected control" VOID 2 0 12 "${BAD[@]}"
    BAD=("${MATRIX[@]}"); BAD[3]=1
    check "deny leak fails" FAIL 1 0 12 "${BAD[@]}"
    BAD=("${MATRIX[@]}"); BAD[2]=999; BAD[3]=1
    out=$(wire_matrix_verdict 0 12 "${BAD[@]}"); rc=$?
    if [[ "$rc" == 1 && "$out" == *"WIRE_GATE wire_zone_matrix FAIL reason=--"* && "$out" == *"deny_leaked=1"* ]]; then
        echo "  PASS  leak survives an under-sampled deny cell with its metric"; pass=$((pass + 1))
    else
        echo "  FAIL  leak survives an under-sampled deny cell with its metric (got '$out' rc=$rc)"; fail=$((fail + 1))
    fi
    BAD=("${MATRIX[@]}"); BAD[63]=9999
    check "permit loss fails after proven control" FAIL 1 0 12 "${BAD[@]}"
    BAD=("${MATRIX[@]}"); BAD[63]=10001
    check "duplicate capture frame fails" FAIL 1 0 12 "${BAD[@]}"
    HEADROOM=("${MATRIX[@]}"); HEADROOM[67]=9999; HEADROOM[69]=9999
    check "permit control headroom tolerates routine capture loss" PASS 0 0 12 "${HEADROOM[@]}"
    BAD=("${MATRIX[@]}"); BAD[67]=999
    check "permit control below observed floor is VOID" VOID 2 0 12 "${BAD[@]}"
    BAD=("${MATRIX[@]}"); BAD[62]=9999
    check "permit 64-byte under-sample is VOID" VOID 2 0 12 "${BAD[@]}"
    BAD=("${MATRIX[@]}"); BAD[2]=999
    check "checksum corruption fails before under-sampled VOID" FAIL 1 1 12 "${BAD[@]}"
    out=$(wire_matrix_verdict 1 1 deny:trust-'>'untrust 1 1000 0 1000 0 1000 1000 1000 1000); rc=$?
    if [[ "$rc" == 2 && "$out" == *"WIRE_GATE wire_zone_matrix VOID reason=harness-void"* ]]; then
        echo "  PASS  malformed matrix remains harness VOID despite checksum corruption"; pass=$((pass + 1))
    else
        echo "  FAIL  malformed matrix remains harness VOID despite checksum corruption (got '$out' rc=$rc)"; fail=$((fail + 1))
    fi
    BAD=("${MATRIX[@]}"); BAD[0]=deny:trust-'>'trust
    check "wrong pair identity is VOID" VOID 2 0 12 "${BAD[@]}"
    check "one-cell shortcut is VOID" VOID 2 0 1 deny:trust-'>'untrust 1 1000 0 1000 0 1000 1000 1000 1000
    check "checksum corruption fails" FAIL 1 3 12 "${MATRIX[@]}"
    # #19042: hermetic DMZ prober provisioning under REAL tcp/udp/loss cluster
    # envs. Sources cluster-env.sh, computes DMZ_HOST identically to live mode,
    # and invokes the real wire_zone_dmz_up -> mouse-target-setup.sh up against
    # a stubbed incus and private cluster lock. Proves the inline
    # MOUSE_TARGET_NAME override survives re-sourcing cluster-env.sh so DMZ up
    # targets <remote>:xpf-zone-matrix-dmz (never xpf-{tcp,udp,mouse}-target),
    # runs the #18576 claim probe with DMZ_GW4, pins VLAN 50 only, and enables
    # 12 mouse-iperf3 units (provider=units over tcp/udp's socket default).
    MATRIX_DMZ_TMPDIRS=()
    matrix_dmz_cleanup() {
        if ((${#MATRIX_DMZ_TMPDIRS[@]} > 0)); then
            rm -rf "${MATRIX_DMZ_TMPDIRS[@]}"
        fi
    }
    trap matrix_dmz_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    matrix_dmz_up_case() {
        local cname="$1" tname="$2" want_v4="$3" want_v6="$4" want_gw4="$5"
        local tmp_base="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
        local d rc want_ref="${cname}:xpf-zone-matrix-dmz"
        local ilog elog unit enable_cnt dmz_up_def ok=1
        mkdir -p "$tmp_base" 2>/dev/null || true
        d="$(mktemp -d "${tmp_base}/wire-zone-dmz-up.XXXXXX")" || {
            echo "  FAIL  DMZ up under ${cname} env: mktemp failed under ${tmp_base}"
            fail=$((fail + 1))
            return 1
        }
        MATRIX_DMZ_TMPDIRS+=("$d")
        mkdir -p "${d}/bin" "${d}/lock"
        cat >"${d}/bin/incus" <<'DMZSTUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${STUB_INCUS_LOG:?}"
case "$*" in
  *"--format json"*)
    if [[ "${2:-}" == *: ]]; then name="${3:-}"; else name="${2:-}"; fi
    printf '[{"name":"%s","type":"virtual-machine"}]\n' "$name"
    exit 0 ;;
  *"/proc/sys/kernel/random/boot_id"*) printf '00000000-0000-0000-0000-000000000001\n'; exit 0 ;;
esac
case "$1" in
  info)
    if [[ -e "${STUB_CREATED:?}" ]]; then exit 0; fi
    echo 'Error: Failed to fetch instance "x" in project "default": Instance not found' >&2
    exit 1 ;;
  init)
    : > "${STUB_CREATED:?}"
    exit 0 ;;
  config)
    if [[ "${2:-}" == device && "${3:-}" == get ]]; then exit 1; fi
    exit 0 ;;
  list)
    echo "${3:-xpf-zone-matrix-dmz},RUNNING"; exit 0 ;;
  file|start) exit 0 ;;
  exec)
    exec_ref="${2:-}"
    shift; shift; [[ "${1:-}" == "--" ]] && shift
    cmd="$*"
    printf '%s\n' "$cmd" >> "${STUB_EXEC_LOG:?}"
    printf '%s :: %s\n' "$exec_ref" "${cmd%%$'\n'*}" >> "${STUB_EXEC_LOG}.ref"
    case "$cmd" in
      *"ip link show eth0"*) exit 0 ;;
      *"ip -br -4 addr show"*) echo "eth0 UP"; exit 0 ;;
      *"ip -4 addr show"*) exit 0 ;;
      *"grep '^# claim-probe: SKIPPED'"*) exit 0 ;;
      "python3 - "*)
        read -r _ _ _target _control _ <<<"$cmd"
        echo "iface eth0 10:66:6a:8b:91:a4"
        echo "reply ${_control} 02:bf:72:16:01:00 probe"
        exit 0 ;;
      *"sha256sum /usr/local/bin/mouse-echo.py"*) echo "missing  /usr/local/bin/mouse-echo.py"; exit 0 ;;
      *"iperf-listeners (#19022)"*) exit 1 ;;
      *"unit-state (#19022)"*)
        for p in $(seq 5200 5211); do echo "$p loaded enabled active"; done; exit 0 ;;
      *systemctl*is-active*) echo active; exit 0 ;;
      *) exit 0 ;;
    esac ;;
esac
exit 0
DMZSTUB
        chmod +x "${d}/bin/incus"
        ilog="${d}/incus.log"; elog="${d}/exec.log"
        : >"$ilog"; : >"$elog"; : >"${elog}.ref"
        dmz_up_def="$(declare -f wire_zone_dmz_up)"
        env -i PATH="${d}/bin:${PATH}" \
            TMPDIR="$d" \
            SCRIPT_DIR="$SCRIPT_DIR" \
            BPFRX_CLUSTER_ENV="test/incus/${cname}-userspace-cluster.env" \
            STUB_INCUS_LOG="$ilog" STUB_EXEC_LOG="$elog" STUB_CREATED="${d}/created" \
            XPF_CLUSTER_LOCK="${d}/lock/lock" XPF_CLUSTER_OWNER="${d}/lock/owner" \
            XPF_CLUSTER_EPOCH="${d}/lock/epoch" XPF_CLUSTER_EPOCH_STATE_DIR="${d}/lock" \
            XPF_CLUSTER_BUILD_PROBE=0 XPF_WITH_CLUSTER_TEST_MODE=1 \
            WIRE_ZONE_DMZ_UP_DEF="$dmz_up_def" \
            bash -c '
                eval "$WIRE_ZONE_DMZ_UP_DEF"
                source "${SCRIPT_DIR}/cluster-env.sh"
                INCUS_REMOTE="${INCUS_REMOTE:-loss}"
                DMZ_HOST="${DMZ_HOST:-${DMZ_TARGET_NAME}}"
                DMZ_HOST="${DMZ_HOST#*:}"
                SG="sh -c"
                wire_zone_dmz_up
            ' >"${d}/out" 2>&1
        rc=$?
        unit="$(awk '/cat > \/etc\/systemd\/system\/mouse-addr\.service/{f=1} f{print} f&&/^UNIT/{exit}' "$elog")"
        enable_cnt="$(grep -c "^${want_ref} :: systemctl enable --now mouse-iperf3@" "${elog}.ref" || true)"
        [[ "$rc" == 0 ]] || ok=0
        grep -q "^init images:debian/trixie ${want_ref}$" "$ilog" || ok=0
        grep -q "^config device add ${want_ref} eth0 nic nictype=sriov parent=mlx0 vlan=50$" "$ilog" || ok=0
        ! grep -q "$tname" "$ilog" || ok=0
        grep -qxF "${want_ref} :: python3 - ${want_v4} ${want_gw4} eth0" "${elog}.ref" || ok=0
        [[ "$unit" == *"addr replace ${want_v4}/24 dev eth0"* \
            && "$unit" == *"addr replace ${want_v6}/64 dev eth0"* \
            && "$unit" != *"172.16.80."* ]] || ok=0
        grep -q "^${want_ref} :: sh -c cat > '/etc/systemd/system/mouse-iperf3@.service'" "${elog}.ref" || ok=0
        [[ "$enable_cnt" == 12 ]] || ok=0
        if ((ok)); then
            echo "  PASS  DMZ up under ${cname} env targets ${want_ref} (never ${tname}), probes ${want_v4} via ${want_gw4}, pins VLAN 50 with provider=units"
            pass=$((pass + 1))
        else
            echo "  FAIL  DMZ up under ${cname} env (rc=${rc}, want_ref=${want_ref}, enable_cnt=${enable_cnt})"
            echo "  --- incus.log ---"; cat "$ilog"
            echo "  --- out ---"; cat "${d}/out"
            fail=$((fail + 1))
        fi
        rm -rf "$d"
    }
    matrix_dmz_up_case tcp xpf-tcp-target 172.16.50.211 2001:559:8585:50::211 172.16.50.42
    matrix_dmz_up_case udp xpf-udp-target 172.16.50.212 2001:559:8585:50::212 172.16.50.43
    matrix_dmz_up_case loss xpf-mouse-target 172.16.50.201 2001:559:8585:50::201 172.16.50.8
    echo "  wire-zone-matrix selftest: $pass passed, $fail failed"
    [[ "$fail" -eq 0 && "$pass" -gt 0 ]] || exit 1
    exit 0
fi

if [[ "$MODE" == fixture ]]; then
    [[ -n "$FIXTURE" && -f "$FIXTURE" ]] || { echo "usage: $0 --fixture <transcript.tsv>" >&2; exit 2; }
    MATRIX=()
    CK=""
    malformed=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        case "$line" in
        cksum_bad=*) CK="${line#cksum_bad=}" ;;
        cell\ *)
            read -r key identity p64o p64b p1400o p1400b c64o c64b c1400o c1400b extra <<<"${line#cell }"
            [[ -n "${extra:-}" ]] && malformed=1
            MATRIX+=("${key:-}" "${identity:-}" "${p64o:-}" "${p64b:-}" "${p1400o:-}" "${p1400b:-}" "${c64o:-}" "${c64b:-}" "${c1400o:-}" "${c1400b:-}")
            ;;
        *) malformed=1 ;;
        esac
    done <"$FIXTURE"
    if ((malformed)) || [[ -z "$CK" ]]; then
        wire_matrix_verdict x "${#MATRIX[@]}" "${MATRIX[@]}"
        exit $?
    fi
    # The verdict core validates 12 complete ten-field cell records.
    wire_matrix_verdict "$CK" "$(( ${#MATRIX[@]} / 10 ))" "${MATRIX[@]}"
    exit $?
fi

if [[ -n "${WIRE_BROKEN_FIXTURE:-}" ]]; then
    export XPF_WIRE_BROKEN_FIXTURE="$WIRE_BROKEN_FIXTURE"
fi
BROKEN_FIXTURE="${XPF_WIRE_BROKEN_FIXTURE:-}"
# ── live gate ───────────────────────────────────────────────────────
source "${SCRIPT_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "wire-zone-matrix $*" "$0" "$@"
source "${SCRIPT_DIR}/cluster-env.sh"

INCUS_REMOTE="${INCUS_REMOTE:-loss}"
NODE="${NODE:-${FW0:-xpf-userspace-fw0}}"
TRUST_HOST="${TRUST_HOST:-${CLUSTER_LAN_HOST_NAME:-cluster-userspace-host}}"
UNTRUST_HOST="${UNTRUST_HOST:-${MOUSE_TARGET_NAME}}"
DMZ_HOST="${DMZ_HOST:-${DMZ_TARGET_NAME}}"
TRUST_HOST="${TRUST_HOST#*:}"
UNTRUST_HOST="${UNTRUST_HOST#*:}"
DMZ_HOST="${DMZ_HOST#*:}"
TRUST_ADDR="${TRUST_ADDR:-${LAN_HOST_IP}}"
UNTRUST_ADDR="${UNTRUST_ADDR:-${MOUSE_TARGET_V4}}"
# DMZ_ADDR comes from cluster-env.sh (derived from the cluster env).
PROBE_PORT="${PROBE_PORT:-55001}"
CONTROL_PORT_BASE="${CONTROL_PORT_BASE:-55100}"
DENY_BURST="${DENY_BURST:-2200}"       # 1100 at each payload size
LOSS_BURST="${LOSS_BURST:-20000}"      # 10000 at each payload size
RATE="${RATE:-2000}"
STEP_TIMEOUT="${STEP_TIMEOUT:-300}"
APP_NAME="wire-10028-control"
CONTROL_SET="wire-10028-control-set"
POLICY_PREFIX="wire-10028-control"
BROKEN_POLICY="wire-10028-broken"
PROBER_SRC="${SCRIPT_DIR}/wire_probe_burst.py"
REMOTE_PROBE="/tmp/xpf-wire_probe_burst.py"
SG="sg incus-admin -c"

PAIR_NAMES=(trust-untrust untrust-trust trust-dmz dmz-trust untrust-dmz dmz-untrust)
PAIR_FROM=(lan wan lan dmz wan dmz)
PAIR_TO=(wan lan dmz lan dmz wan)
HOSTS=("$TRUST_HOST" "$UNTRUST_HOST" "$DMZ_HOST")
ADDRS=("$TRUST_ADDR" "$UNTRUST_ADDR" "$DMZ_ADDR")
CONTROL_PORTS=()

# The live gate always restores its owned route/config changes before the one
# final WIRE_GATE line.  The DMZ endpoint is a persistent managed prober, not
# a hidden external host; setup is idempotent and leaves it available for the
# next gate.
CAP_PID=""
CAPLOG=""
RESTORE_NEEDED=0
RESTORE_OK=1
ROUTES_MUTATED=0
declare -A ROUTE_SNAPSHOT
save_route() {
    local host="$1" prefix="$2" key="$1|$2" out
    out="$($SG "incus exec ${INCUS_REMOTE}:${host} -- ip -4 route show exact ${prefix}" 2>/dev/null)" || {
        RESTORE_OK=0
        return 1
    }
    ROUTE_SNAPSHOT["$key"]="$out"
}
restore_routes() {
    ((ROUTES_MUTATED)) || return 0
    local host prefix key old now
    for host in "$UNTRUST_HOST" "$DMZ_HOST"; do
        for prefix in "$LAN_PREFIX4" "$DMZ_PREFIX4" "$WAN_PREFIX4"; do
            [[ "$host" == "$UNTRUST_HOST" && "$prefix" == "$WAN_PREFIX4" ]] && continue
            [[ "$host" == "$DMZ_HOST" && "$prefix" == "$DMZ_PREFIX4" ]] && continue
            key="$host|$prefix"; old="${ROUTE_SNAPSHOT[$key]:-}"
            $SG "incus exec ${INCUS_REMOTE}:${host} -- ip route del ${prefix}" >/dev/null 2>&1 || true
            if [[ -n "$old" ]] && ! $SG "incus exec ${INCUS_REMOTE}:${host} -- ip route replace ${old}" >/dev/null 2>&1; then
                RESTORE_OK=0
            fi
            now="$($SG "incus exec ${INCUS_REMOTE}:${host} -- ip -4 route show exact ${prefix}" 2>/dev/null)" || {
                RESTORE_OK=0
                continue
            }
            [[ "$now" == "$old" ]] || RESTORE_OK=0
        done
    done
    ROUTES_MUTATED=0
}
restore_stage_ok() {
    local log="$1"
    grep -qE 'commit (complete|succeeded)' "$log" 2>/dev/null &&
        ! grep -qE '(^|[[:space:]])(error:|Error:|path not found)' "$log" 2>/dev/null
}
restore_config() {
    ((RESTORE_NEEDED)) || return 0
    local current_policy current_apps current_zone
    current_policy="$(snapshot 'show configuration security policies | display set')"
    current_apps="$(snapshot 'show configuration applications | display set')"
    current_zone="$(snapshot 'show configuration security zones | display set')"
    if [[ "$current_policy" == "$POLICY_SNAP" &&
        "$current_apps" == "$APP_SNAP" && "$current_zone" == "$ZONE_SNAP" ]]; then
        RESTORE_NEEDED=0
        return 0
    fi
    local restore_log=/tmp/xpf-wire-zone-matrix-restore.log
    local policy_log="${restore_log}.policy" context_log="${restore_log}.context" zone_log="${restore_log}.zone"
    : >"$restore_log"; : >"$policy_log"; : >"$context_log"; : >"$zone_log"
    local cmds='configure\n' context_cmds='configure\n' slug context_needed=0 i
    for ((i = 0; i < ${#PAIR_NAMES[@]}; i++)); do
        slug="${PAIR_NAMES[$i]}"
        if grep -q "security policies from-zone ${PAIR_FROM[$i]} to-zone ${PAIR_TO[$i]} policy ${POLICY_PREFIX}-${slug} " <<<"$current_policy"; then
            cmds+="delete security policies from-zone ${PAIR_FROM[$i]} to-zone ${PAIR_TO[$i]} policy ${POLICY_PREFIX}-${slug}\n"
            if [[ "$POLICY_SNAP" != *"from-zone ${PAIR_FROM[$i]} to-zone ${PAIR_TO[$i]}"* ]]; then
                context_cmds+="delete security policies from-zone ${PAIR_FROM[$i]} to-zone ${PAIR_TO[$i]}\n"
                context_needed=1
            fi
        fi
    done
    if grep -q 'set security policies from-zone lan to-zone wan policy allow-all match application ' <<<"$current_policy"; then
        cmds+="delete security policies from-zone lan to-zone wan policy allow-all match application\n"
    fi
    if [[ -n "$BROKEN_FIXTURE" ]] && grep -q "policy ${BROKEN_POLICY} " <<<"$current_policy"; then
        cmds+="delete security policies from-zone wan to-zone lan policy ${BROKEN_POLICY}\n"
    fi
    while IFS= read -r line; do
        case "$line" in
        set\ security\ policies\ from-zone\ lan\ to-zone\ wan\ policy\ allow-all\ match\ application\ *)
            cmds+="${line}"$'\n' ;;
        esac
    done <<<"$POLICY_SNAP"
    for ((i = 0; i < ${#PAIR_NAMES[@]}; i++)); do
        slug="${PAIR_NAMES[$i]}"
        if grep -q "application-set ${CONTROL_SET}-${slug} " <<<"$current_apps"; then
            cmds+="delete applications application-set ${CONTROL_SET}-${slug}\n"
        fi
        if grep -q "application ${APP_NAME}-${slug} " <<<"$current_apps"; then
            cmds+="delete applications application ${APP_NAME}-${slug}\n"
        fi
    done
    cmds+="commit\nexit\n"
    if ! printf '%b' "$cmds" | $SG "incus exec ${NODE} -- bash -lc 'cli'" >"$policy_log" 2>&1; then
        RESTORE_OK=0
    fi
    cat "$policy_log" >>"$restore_log"
    restore_stage_ok "$policy_log" || RESTORE_OK=0
    if ((context_needed)); then
        context_cmds+="commit\nexit\n"
        if ! printf '%b' "$context_cmds" | $SG "incus exec ${NODE} -- bash -lc 'cli'" >"$context_log" 2>&1; then
            RESTORE_OK=0
        fi
        cat "$context_log" >>"$restore_log"
        restore_stage_ok "$context_log" || RESTORE_OK=0
    fi
    local zone_cmds
    current_zone="$(snapshot 'show configuration security zones | display set')"
    zone_cmds="$(wire_zone_build_zone_restore_cmds "$current_zone" "$ZONE_SNAP")"
    if ! printf '%s\n' "$zone_cmds" |
        $SG "incus exec ${NODE} -- bash -lc 'cli'" >"$zone_log" 2>&1; then
        RESTORE_OK=0
    fi
    cat "$zone_log" >>"$restore_log"
    restore_stage_ok "$zone_log" || RESTORE_OK=0
    local restored_policy restored_zone restored_apps
    restored_policy="$(snapshot 'show configuration security policies | display set')"
    restored_zone="$(snapshot 'show configuration security zones | display set')"
    restored_apps="$(snapshot 'show configuration applications | display set')"
    [[ "$restored_policy" == "$POLICY_SNAP" ]] || RESTORE_OK=0
    [[ "$restored_zone" == "$ZONE_SNAP" ]] || RESTORE_OK=0
    [[ "$restored_apps" == "$APP_SNAP" ]] || RESTORE_OK=0
    RESTORE_NEEDED=0
}
cleanup() {
    # #16329: verified capture teardown on whichever host the last
    # window used; a survivor marks the restore failed (finalizer
    # demotes to VOID) instead of the old local-kill + discarded pkill.
    if [[ -n "$CAPLOG" && -n "$CAP_DST" ]]; then
        WIRE_CAPTURE_EXEC=wire_zone_capture_exec
        wire_capture_stop "$CAPLOG" || RESTORE_OK=0
    fi
    $SG "incus exec ${INCUS_REMOTE}:${TRUST_HOST} -- pkill -f '[w]ire_probe_burst'" >/dev/null 2>&1 || true
    $SG "incus exec ${INCUS_REMOTE}:${UNTRUST_HOST} -- pkill -f '[w]ire_probe_burst'" >/dev/null 2>&1 || true
    $SG "incus exec ${INCUS_REMOTE}:${DMZ_HOST} -- pkill -f '[w]ire_probe_burst'" >/dev/null 2>&1 || true
    restore_config
    restore_routes
    [[ -n "$CAPLOG" ]] && rm -f "$CAPLOG"
}
WIRE_GATE_CLEANUP_FN=cleanup
WIRE_GATE_RESTORE_OK_REF=RESTORE_OK
WIRE_GATE_RESTORE_VOID='WIRE_GATE wire_zone_matrix VOID reason=harness-void cells_measured=0 cells_failed=0 deny_cells=0 permit_cells=0 permit64_offered=0 permit64_observed=0 permit1400_offered=0 permit1400_observed=0 deny_leaked=0 permit_missing=0 control_missing=0 duplicate_frames=0 cksum_bad=0'
fail_void() {
    WIRE_GATE_FINAL_OUT="WIRE_GATE wire_zone_matrix VOID reason=$1 cells_measured=0 cells_failed=0 deny_cells=0 permit_cells=0 permit64_offered=0 permit64_observed=0 permit1400_offered=0 permit1400_observed=0 deny_leaked=0 permit_missing=0 control_missing=0 duplicate_frames=0 cksum_bad=0"
    WIRE_GATE_FINAL_RC=3
    exit 3
}
if ! wire_num "$PROBE_PORT" || ! wire_num "$CONTROL_PORT_BASE" ||
    ((${#PROBE_PORT} > 5 || ${#CONTROL_PORT_BASE} > 5)); then
    fail_void harness-void
fi
PROBE_PORT=$((10#$PROBE_PORT))
CONTROL_PORT_BASE=$((10#$CONTROL_PORT_BASE))
if ((PROBE_PORT < 1 || PROBE_PORT > 65535 ||
    CONTROL_PORT_BASE < 1024 || CONTROL_PORT_BASE + 5 > 65535)); then
    fail_void harness-void
fi
for ((i = 0; i < ${#PAIR_NAMES[@]}; i++)); do
    CONTROL_PORTS+=("$((CONTROL_PORT_BASE + i))")
    [[ "${CONTROL_PORTS[$i]}" != "$PROBE_PORT" ]] || fail_void harness-void
done
run_cli() { $SG "incus exec ${NODE} -- bash -lc 'cli'"; }
cli_show() { printf '%s\nexit\n' "$1" | run_cli; }
wire_gate_signal_abort() { trap '' INT TERM; fail_void harness-void; }
trap wire_gate_finalize EXIT
trap wire_gate_signal_abort INT TERM
snapshot() { cli_show "$1" 2>&1 | sed -n '/^set /p'; }

POLICY_SNAP="$(snapshot 'show configuration security policies | display set')"
ZONE_SNAP="$(snapshot 'show configuration security zones | display set')"
APP_SNAP="$(snapshot 'show configuration applications | display set')"
[[ "$POLICY_SNAP" == *"set security policies default-policy deny-all"* ]] || fail_void env-void
[[ "$POLICY_SNAP" == *"from-zone lan to-zone wan policy allow-all match application any"* ]] || fail_void env-void
[[ "$ZONE_SNAP" == *"security-zone wan interfaces reth0.50"* && "$ZONE_SNAP" == *"security-zone wan interfaces reth0.80"* ]] || fail_void env-void
[[ "$ZONE_SNAP" != *"security-zone dmz"* ]] || fail_void env-void
if grep -q "$POLICY_PREFIX\|$APP_NAME\|$BROKEN_POLICY" <<<"$POLICY_SNAP$APP_SNAP"; then fail_void env-void; fi
[[ -f "$PROBER_SRC" ]] || fail_void harness-void

# Provision and identify the actual third-zone endpoint, then put only the
# destination-network routes needed for reverse directions through the DUT.
# INCUS_REMOTE must reach mouse-target-setup.sh explicitly (#16328):
# cluster-env.sh exports it, but the inline prefix alone left the child
# defaulting to loss, so on tcp/udp the DMZ prober was created/checked on
# the wrong remote. Setup output is preserved on failure, not discarded.
# The prober is a container this setup builds, so it serves its own iperf3
# ports: `units` (#19022). The tcp/udp env files default MOUSE_TARGET_NAME
# with `${MOUSE_TARGET_NAME:-...}` (#19042), so the inline overrides reach
# `${INCUS_REMOTE}:${DMZ_HOST}` (`<remote>:xpf-zone-matrix-dmz`) on loss,
# tcp, and udp alike instead of hitting the VLAN-80 iperf target.
DMZ_SETUP_LOG="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-zone-matrix-dmz-setup.XXXXXX")" || fail_void harness-void
if ! wire_zone_dmz_up >"$DMZ_SETUP_LOG" 2>&1; then
    echo "REFUSE: DMZ prober setup failed on ${INCUS_REMOTE}:${DMZ_HOST}; setup output follows" >&2
    cat "$DMZ_SETUP_LOG" >&2 || true
    rm -f "$DMZ_SETUP_LOG"
    fail_void no-prober
fi
rm -f "$DMZ_SETUP_LOG"
for host in "${HOSTS[@]}"; do
    if ! $SG "incus exec ${INCUS_REMOTE}:${host} -- sh -c 'command -v tcpdump'" >/dev/null 2>&1; then
        if [[ "$host" == "$DMZ_HOST" || "$host" == "$UNTRUST_HOST" ]]; then
            $SG "incus exec ${INCUS_REMOTE}:${host} -- sh -c 'apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq tcpdump >/dev/null 2>&1'" >/dev/null 2>&1 || fail_void no-prober
        else
            fail_void no-prober
        fi
    fi
done
for host in "${HOSTS[@]}"; do
    $SG "incus exec ${INCUS_REMOTE}:${host} -- sh -c 'command -v tcpdump'" >/dev/null 2>&1 || fail_void no-prober
done
for host in "${HOSTS[@]}"; do
    $SG "incus exec ${INCUS_REMOTE}:${host} -- rm -f ${REMOTE_PROBE}" >/dev/null 2>&1 || fail_void harness-void
done
if ! $SG "incus file push --mode 0755 ${PROBER_SRC} ${INCUS_REMOTE}:${TRUST_HOST}${REMOTE_PROBE}" >/dev/null 2>&1; then fail_void harness-void; fi
if ! $SG "incus file push --mode 0755 ${PROBER_SRC} ${INCUS_REMOTE}:${UNTRUST_HOST}${REMOTE_PROBE}" >/dev/null 2>&1; then fail_void harness-void; fi
if ! $SG "incus file push --mode 0755 ${PROBER_SRC} ${INCUS_REMOTE}:${DMZ_HOST}${REMOTE_PROBE}" >/dev/null 2>&1; then fail_void harness-void; fi
route_is_clear() {
    local host="$1" prefix="$2" out
    out="$($SG "incus exec ${INCUS_REMOTE}:${host} -- ip -4 route show ${prefix}" 2>/dev/null)" || return 1
    [[ -z "$out" ]]
}
save_route "$UNTRUST_HOST" "$LAN_PREFIX4" || fail_void harness-void
save_route "$UNTRUST_HOST" "$DMZ_PREFIX4" || fail_void harness-void
save_route "$DMZ_HOST" "$LAN_PREFIX4" || fail_void harness-void
save_route "$DMZ_HOST" "$WAN_PREFIX4" || fail_void harness-void
route_is_clear "$UNTRUST_HOST" "$LAN_PREFIX4" || fail_void env-void
route_is_clear "$UNTRUST_HOST" "$DMZ_PREFIX4" || fail_void env-void
route_is_clear "$DMZ_HOST" "$LAN_PREFIX4" || fail_void env-void
route_is_clear "$DMZ_HOST" "$WAN_PREFIX4" || fail_void env-void
if $SG "incus exec ${INCUS_REMOTE}:${UNTRUST_HOST} -- ip route replace ${LAN_PREFIX4} via ${WAN_GW80_4}" >/dev/null 2>&1; then
    ROUTES_MUTATED=1
else
    fail_void no-prober
fi
$SG "incus exec ${INCUS_REMOTE}:${UNTRUST_HOST} -- ip route replace ${DMZ_PREFIX4} via ${WAN_GW80_4}" >/dev/null 2>&1 || fail_void no-prober
$SG "incus exec ${INCUS_REMOTE}:${DMZ_HOST} -- ip route replace ${LAN_PREFIX4} via ${DMZ_GW4}" >/dev/null 2>&1 || fail_void no-prober
$SG "incus exec ${INCUS_REMOTE}:${DMZ_HOST} -- ip route replace ${WAN_PREFIX4} via ${DMZ_GW4}" >/dev/null 2>&1 || fail_void no-prober

# Create the DMZ zone and owned control application/policies. The six
# directions are represented explicitly in the config, while the default
# policy arm is what decides the probe leg.
apply_mode() {
    local mode="$1"; local i from to slug
    local cmds="configure\n"
    if [[ "$mode" == deny ]]; then
        for ((i = 0; i < 6; i++)); do
            slug="${PAIR_NAMES[$i]}"
            cmds+="set applications application ${APP_NAME}-${slug} protocol udp destination-port ${CONTROL_PORTS[$i]}\n"
            cmds+="set applications application-set ${CONTROL_SET}-${slug} application ${APP_NAME}-${slug}\n"
        done
        cmds+="delete security zones security-zone wan interfaces reth0.50\n"
        cmds+="set security zones security-zone dmz interfaces reth0.50\n"
        cmds+="delete security policies from-zone lan to-zone wan policy allow-all match application\n"
        cmds+="set security policies from-zone lan to-zone wan policy allow-all match application ${CONTROL_SET}-trust-untrust\n"
        for ((i = 0; i < 6; i++)); do
            from="${PAIR_FROM[$i]}"; to="${PAIR_TO[$i]}"; slug="${PAIR_NAMES[$i]}"
            cmds+="set security policies from-zone ${from} to-zone ${to} policy ${POLICY_PREFIX}-${slug} match source-address any\n"
            cmds+="set security policies from-zone ${from} to-zone ${to} policy ${POLICY_PREFIX}-${slug} match destination-address any\n"
            cmds+="set security policies from-zone ${from} to-zone ${to} policy ${POLICY_PREFIX}-${slug} match application ${CONTROL_SET}-${slug}\n"
            cmds+="set security policies from-zone ${from} to-zone ${to} policy ${POLICY_PREFIX}-${slug} then permit\n"
        done
        if [[ -n "$BROKEN_FIXTURE" ]]; then
            cmds+="set security policies from-zone wan to-zone lan policy ${BROKEN_POLICY} match source-address any\n"
            cmds+="set security policies from-zone wan to-zone lan policy ${BROKEN_POLICY} match destination-address any\n"
            cmds+="set security policies from-zone wan to-zone lan policy ${BROKEN_POLICY} match application any\n"
            cmds+="set security policies from-zone wan to-zone lan policy ${BROKEN_POLICY} then permit\n"
        fi
        cmds+="set security policies default-policy deny-all\n"
    else
        # The fixture and zone move already landed in the deny arm. This arm
        # changes only the default-policy, retaining all pair-specific controls.
        cmds+="set security policies default-policy permit-all\n"
    fi
    cmds+="commit\nexit\n"
    RESTORE_NEEDED=1
    printf '%b' "$cmds" | run_cli >/tmp/xpf-wire-zone-matrix-commit.log 2>&1
    grep -qE 'commit (complete|succeeded)' /tmp/xpf-wire-zone-matrix-commit.log || return 1
    ! grep -qE '(^|[[:space:]])(error:|Error:)' /tmp/xpf-wire-zone-matrix-commit.log || return 1
}


MATRIX=()
CKSUM_BAD=0
# Deny arm: all six probes must drop, with an explicit same-pair control
# permit. The broken fixture intentionally adds one broad permit to produce a
# positive FAIL pair rather than a silent/no-prober VOID.
apply_mode deny || fail_void harness-void
z="$(cli_show 'show configuration security policies | display set' 2>&1)"
grep -q 'set security policies default-policy deny-all' <<<"$z" || fail_void harness-void
for ((i = 0; i < 6; i++)); do
    si=0; di=1
    case "$i" in
    0) si=0; di=1 ;; 1) si=1; di=0 ;; 2) si=0; di=2 ;; 3) si=2; di=0 ;; 4) si=1; di=2 ;; 5) si=2; di=1 ;;
    esac
    measure_cell "$si" "$di" deny "$DENY_BURST" "$i"
    CKSUM_BAD=$((CKSUM_BAD + CELL_CK))
    key="deny:${PAIR_NAMES[$i]%%-*}->${PAIR_NAMES[$i]#*-}"
    MATRIX+=("$key" "$CELL_CONTROL_IDENTITY_MASK" "$CELL_P64O" "$CELL_P64B" "$CELL_P1400O" "$CELL_P1400B" "$CELL_C64O" "$CELL_C64B" "$CELL_C1400O" "$CELL_C1400B")
done
# Permit arm: switch only the default policy; explicit control policies are
# retained as near misses, and the six probe cells must be loss-grade.
apply_mode permit || fail_void harness-void
z="$(cli_show 'show configuration security policies | display set' 2>&1)"
grep -q 'set security policies default-policy permit-all' <<<"$z" || fail_void harness-void
for ((i = 0; i < 6; i++)); do
    case "$i" in
    0) si=0; di=1 ;; 1) si=1; di=0 ;; 2) si=0; di=2 ;; 3) si=2; di=0 ;; 4) si=1; di=2 ;; 5) si=2; di=1 ;;
    esac
    measure_cell "$si" "$di" permit "$LOSS_BURST" "$i"
    CKSUM_BAD=$((CKSUM_BAD + CELL_CK))
    key="permit:${PAIR_NAMES[$i]%%-*}->${PAIR_NAMES[$i]#*-}"
    MATRIX+=("$key" "$CELL_CONTROL_IDENTITY_MASK" "$CELL_P64O" "$CELL_P64B" "$CELL_P1400O" "$CELL_P1400B" "$CELL_C64O" "$CELL_C64B" "$CELL_C1400O" "$CELL_C1400B")
done

# The shared EXIT finalizer masks cancellation during cleanup and emits the
# verdict only after the exact restoration snapshot has been checked.
WIRE_GATE_FINAL_OUT="$(wire_matrix_verdict "$CKSUM_BAD" 12 "${MATRIX[@]}")"
WIRE_GATE_FINAL_RC=$?
exit "$WIRE_GATE_FINAL_RC"
