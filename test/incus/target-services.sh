#!/usr/bin/env bash
#
# #8040 — the ONE place that knows the CoS/fairness target-service contract.
#
# Every per-class harness in test/incus (mouse-latency, fairness, the CoS
# best-effort contention sweep) sends traffic from the LAN-side source
# container, through the firewall, to a WAN-side target on VLAN 80. That
# target must be running:
#
#   * per-class iperf3 servers on 5200-5211, and
#   * per-class TCP echo daemons on 6200-6211,
#
# with the port -> forwarding-class mapping in test/incus/cos-iperf-config.set.
# None of those harnesses could create a listener, none of them checked more
# than the ONE port it was about to use, and nothing in the tree said the
# dependency existed. So the first harness to run rediscovered it, having
# already spent a build, a deploy, and the shared loss-default
# `/var/worktrees/.cache/tmpdir/xpf-cluster.lock`.
#
#   ./test/incus/target-services.sh status         # the whole grid, one table
#   ./test/incus/target-services.sh check           # exit 1 if ANY of the 24 is down
#   ./test/incus/target-services.sh check 5202 6200 # exit 1 only if THESE are down
#   ./test/incus/target-services.sh up       # start what is missing
#   ./test/incus/target-services.sh down     # stop target listeners and units
#
# #8259 UPDATE — `mouse-target-setup.sh` provisions the target service
# container. In the default loss fixture, this is `xpf-mouse-target` at
# 172.16.80.201, running this grid (iperf3 5200-5211, echo 6200-6211,
# plus port 7). There, IPERF_TARGET4=.202 is another address on that same
# host; the .201/.202 difference clears only #8467's equality-based VOID
# guard and does not provide host attribution. A separate target host is
# still required.
#
# #16213 UPDATE — THE FIRST TARGET IS THE SAME HOST. On the standing loss
# cluster, the v4 iperf target (what IPERF_TARGET4 and $TARGET_V4 point
# at) is NOT external hardware: it is a second address on
# xpf-mouse-target itself. It was 172.16.80.200 until #18576, which found
# that the external v6 box (f6:f0:06:10:77:d5, the ::200 holder) ALSO
# answers ARP for v4 .200, so the loss firewall's neighbor entry decided
# which of two servers a v4 measurement reached. loss now targets
# 172.16.80.202, which only the container holds. test-connectivity's
# iperf-target cell probes it from the container and must PASS (exactly
# one holder). The .200 alias arrived by hand (`ip addr add`,
# undocumented), so any recreate or reboot silently dropped it (observed
# UP->gone) while every harness kept measuring `.200`. TARGET_ALIAS_V4
# names it (cluster-env.sh derives it from IPERF_TARGET4; loss .202, tcp
# .210, udp .211) and
# mouse-target-setup.sh pins it declaratively in mouse-addr.service
# beside the mouse address — on the tcp/udp wire targets the alias IS
# the pinned address, so nothing extra is emitted there. The v6 ::200
# address IS external: it DAD-failed as a duplicate when tried on the
# container, so dual-stack smokes reach v6 on that hardware and v4 on this
# host. Two different hosts. That
# split is a fact to design around
# (a v6 failure is not a v4 failure), not a premise to keep stating
# wrongly for both families.
#
# WHY `up` CAN FAIL WITH A DESCRIPTION RATHER THAN A FIX. The target is
# addressed by IP. When the IP is held by an incus instance (the loss
# case today: xpf-mouse-target holds both .202 and .201, #18576), `up`
# delegates
# to mouse-target-setup.sh, which pins every service under systemd
# (mouse-iperf3@<port>, mouse-echo) so a listener survives reboot and a
# failed unit is VISIBLE in `systemctl` instead of serving by accident
# behind an orphan process (the pre-#16213 mouse-iperf3@5201 state:
# unit failed "address in use", port held by a detached spawn). On a
# target whose cluster env declares MOUSE_TARGET_IPERF_PROVIDER=socket
# (tcp, udp), the iperf3 ports are its own iperf3@<port>.socket units
# instead; `up` installs no mouse-iperf3 there and only verifies the
# listeners (#19022). When no
# instance holds the IP there is no handle to run a command on it from
# here, and `up` prints exactly what is missing and where it must be
# started. That is the honest boundary: this script cannot invent a
# management path that does not exist, but it CAN stop every harness
# from rediscovering the fact.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/cluster-env.sh" ]]; then
    # #19036: fail closed if cluster-env.sh fails to load (e.g. nonexistent
    # BPFRX_CLUSTER_ENV or broken env file) rather than silently falling open
    # to loss/units defaults.
    # shellcheck source=cluster-env.sh
    if ! source "${SCRIPT_DIR}/cluster-env.sh"; then
        echo "REFUSE: failed to load ${SCRIPT_DIR}/cluster-env.sh (BPFRX_CLUSTER_ENV='${BPFRX_CLUSTER_ENV:-}'); refusing to fall back to defaults (#19036)" >&2
        exit 2
    fi
fi

TARGET_V4="${TARGET_V4:-${IPERF_TARGET4:-172.16.80.202}}"
# #16213: the primary target's address as a declarative alias of the
# mouse host. cluster-env.sh derives it from IPERF_TARGET4 (loss .202
# since #18576);
# the literal keeps a bare invocation consistent with TARGET_V4 above.
# When TARGET_V4 == TARGET_ALIAS_V4, the alias's owner is the instance
# holding MOUSE_TARGET_V4 (the mouse host), and `up`/`status` say so.
TARGET_ALIAS_V4="${TARGET_ALIAS_V4-172.16.80.202}"
MOUSE_TARGET_V4="${MOUSE_TARGET_V4:-172.16.80.201}"
# #19022/#19036: who serves iperf3 5200-5211 on the target, declared per
# cluster env (`units` on loss, `socket` on tcp/udp). Under `socket`, `down`
# touches only mouse-echo and never signals socket-activated iperf3 or PID 1.
MOUSE_TARGET_IPERF_PROVIDER="${MOUSE_TARGET_IPERF_PROVIDER:-units}"
# The probe runs from the container the harnesses actually SEND from, not
# from the workstation and not from a firewall node.
#
# The workstation is excluded for the obvious reason: it has no route onto
# VLAN 80, so a probe from there reports every port closed on a perfectly
# healthy target.
#
# A FIREWALL NODE is excluded for a much less obvious one, and this script
# used to default to `xpf-userspace-fw0` and get it wrong (#8164). The
# firewall FORWARDS VLAN-80 traffic; it does not originate it. Its own host
# stack cannot open a TCP connection to the target even when every service is
# up. Measured on the standing loss cluster, same instrument (bash /dev/tcp),
# same 24 ports, same target, at the same moment:
#
#   from loss:cluster-userspace-host   OPEN: 23 / 24   (only 6200 closed)
#   from loss:xpf-userspace-fw0        OPEN:  0 / 24
#   from loss:xpf-userspace-fw1        (same — closed)
#
# ICMP and ARP succeed from the firewall throughout (`ping` 0% loss, neigh
# REACHABLE), and `ip route get 172.16.80.200` there resolves with
# `src 172.16.80.8` — an address `ge-0-0-2.80` does not carry, it is a
# RETH/VRRP VIP. So the firewall vantage answers a question nobody asked and
# fails to "everything closed", which is indistinguishable from the target
# host having died. #7100 and #7159 were both parked for weeks as "blocked on
# lab hardware, every TCP port closed" on exactly this reading; the services
# were up the whole time and only the single port 6200 was genuinely down.
#
# Defaulting to the cluster env's own LAN host (rather than a literal) also
# makes the probe correct on any env: cluster-env.sh derives
# CLUSTER_LAN_HOST_NAME from each env file's LAN_HOST.
PROBE_FROM="${PROBE_FROM:-${CLUSTER_LAN_HOST_NAME:-${LAN_HOST:-cluster-userspace-host}}}"
INCUS_REMOTE="${INCUS_REMOTE:-loss}"

IPERF_PORTS=(5200 5201 5202 5203 5204 5205 5206 5207 5208 5209 5210 5211)
ECHO_PORTS=(6200 6201 6202 6203 6204 6205 6206 6207 6208 6209 6210 6211)

incus_run() {
    if id -nG "$USER" 2>/dev/null | grep -qw incus-admin; then
        incus "$@"; return
    fi
    if command -v sg >/dev/null && getent group incus-admin >/dev/null 2>&1; then
        local quoted; quoted=$(printf '%q ' "$@")
        sg incus-admin -c "incus ${quoted}"; return
    fi
    incus "$@"
}

# probe_ports <host> <port>... -> prints "<port> open|closed" per line.
#
# One `incus exec` for the WHOLE range, not one per port: twenty-four execs
# cost seconds of container round-trips, and the point of this script is that
# a runner sees the entire grid before deciding anything. bash /dev/tcp rather
# than nc, because the probe container does not ship netcat.
probe_ports() {
    local host="$1"; shift
    local ports="$*"
    incus_run exec "${INCUS_REMOTE}:${PROBE_FROM}" -- bash -c "
        for p in ${ports}; do
            if timeout 2 bash -c \"exec 3<>/dev/tcp/${host}/\$p\" 2>/dev/null; then
                echo \"\$p open\"
            else
                echo \"\$p closed\"
            fi
        done" 2>/dev/null
}

# target_reachable reports whether the target answers ICMP at all. It
# separates "the host is gone" from "the host is up and the services are
# down" — two different problems with two different owners, and a table of
# twenty-four closed ports does not distinguish them.
target_reachable() {
    incus_run exec "${INCUS_REMOTE}:${PROBE_FROM}" -- \
        ping -c1 -W2 "$TARGET_V4" > /dev/null 2>&1
}

# target_instance echoes the incus instance name holding TARGET_V4, or
# nothing. `up` needs a handle, and an IP is not one.
target_instance() {
    incus_run list "${INCUS_REMOTE}:" --all-projects --format csv -c n4 2>/dev/null \
        | awk -v ip="$TARGET_V4" -F, '$0 ~ ip {print $1; exit}'
}

# alias_owner echoes the incus instance name holding MOUSE_TARGET_V4 when
# TARGET_V4 is the declarative alias (TARGET_ALIAS_V4, #16213), or
# nothing. On loss the primary .202 (.200 before #18576) is a second
# address on the mouse host (.201): when `incus list` does not surface it (an alias is not
# always listed), the owner is still that host, and naming it is what
# lets `up` delegate instead of declaring the target unmanageable.
alias_owner() {
    [[ "$TARGET_V4" == "$TARGET_ALIAS_V4" && "$TARGET_V4" != "$MOUSE_TARGET_V4" ]] || return 0
    incus_run list "${INCUS_REMOTE}:" --all-projects --format csv -c n4 2>/dev/null \
        | awk -v ip="$MOUSE_TARGET_V4" -F, '$0 ~ ip {print $1; exit}'
}

cmd_status() {
    echo "target:     ${TARGET_V4}"
    echo "probed from: ${INCUS_REMOTE}:${PROBE_FROM}"
    if target_reachable; then
        echo "icmp:       UP"
    else
        echo "icmp:       DOWN — the target host itself is unreachable from"
        echo "            ${PROBE_FROM}; the service table below is meaningless"
        echo "            until that is fixed."
    fi
    local inst; inst="$(target_instance)"
    if [[ -n "$inst" ]]; then
        echo "instance:   ${INCUS_REMOTE}:${inst}"
    elif [[ -n "$(alias_owner)" ]]; then
        echo "instance:   ${INCUS_REMOTE}:$(alias_owner) (holds ${TARGET_V4} as the"
        echo "            #16213 alias beside ${MOUSE_TARGET_V4}; pinned by"
        echo "            mouse-addr.service — run './test/incus/mouse-target-setup.sh up')"
    else
        echo "instance:   (none) — the target is not an incus instance in any"
        echo "            project on ${INCUS_REMOTE}:, so there is no handle to"
        echo "            start services on it from here."
    fi
    echo
    local down=0 line port state
    printf '%-6s %-8s %s\n' "PORT" "STATE" "PURPOSE"
    while read -r port state; do
        [[ -z "$port" ]] && continue
        printf '%-6s %-8s %s\n' "$port" "$state" "iperf3 class $((port - 5200))"
        [[ "$state" == "closed" ]] && down=$((down + 1))
    done < <(probe_ports "$TARGET_V4" "${IPERF_PORTS[@]}")
    while read -r port state; do
        [[ -z "$port" ]] && continue
        printf '%-6s %-8s %s\n' "$port" "$state" "tcp echo class $((port - 6200))"
        [[ "$state" == "closed" ]] && down=$((down + 1))
    done < <(probe_ports "$TARGET_V4" "${ECHO_PORTS[@]}")
    echo
    if (( down == 0 )); then
        echo "all 24 target services are up."
    else
        echo "${down} of 24 target services are DOWN."
        echo
        echo "Every per-class harness needs these — test-mouse-latency*.sh,"
        echo "fairness-harness.sh, fairness-cos-class-sweep.sh and"
        echo "cos-be-contention-harness.sh all send to ${TARGET_V4} on a port"
        echo "whose forwarding class comes from test/incus/cos-iperf-config.set."
        echo "make test-failover does NOT (it uses the default iperf3 port), so"
        echo "the standing smoke stays green while every per-class harness is"
        echo "unrunnable. That asymmetry is why this went unnoticed (#8040)."
        echo
        if [[ "$TARGET_V4" == "$TARGET_ALIAS_V4" || "$TARGET_V4" == "$MOUSE_TARGET_V4" ]]; then
            echo "To bring them up: ./test/incus/target-services.sh up"
            echo "(delegates to mouse-target-setup.sh — systemd-pinned, #16213)"
        else
            echo "To bring them up on the target host:"
            echo "  for p in ${IPERF_PORTS[*]}; do iperf3 -s -p \$p -D; done"
            echo "  for p in ${ECHO_PORTS[*]}; do"
            echo "    socat -d TCP-LISTEN:\$p,reuseaddr,fork EXEC:/bin/cat &"
            echo "  done"
        fi
    fi
    return "$down"
}

# cmd_check [port...] — the gate a harness calls.
#
# WHY IT TAKES PORTS. A harness that needs class 2 and class 11 must not be
# blocked because class 7's server happens to be down; requiring all 24 would
# be an over-rejection that trains runners to skip the gate. But the REPORT is
# always the whole grid: when something is missing, a runner wants to see
# every hole at once rather than fix one port, re-run, and discover the next.
# So the predicate is narrow and the diagnosis is wide.
#
# With no arguments the predicate is all 24, which is what a full sweep needs.
cmd_check() {
    local want=("$@")
    if (( ${#want[@]} == 0 )); then
        want=("${IPERF_PORTS[@]}" "${ECHO_PORTS[@]}")
    fi
    local missing=() port state
    while read -r port state; do
        [[ -z "$port" ]] && continue
        [[ "$state" == "closed" ]] && missing+=("$port")
    done < <(probe_ports "$TARGET_V4" "${want[@]}")

    if (( ${#missing[@]} == 0 )); then
        echo "target services OK on ${TARGET_V4}: ${want[*]}"
        return 0
    fi
    echo "ABORT: target services missing on ${TARGET_V4}: ${missing[*]}" >&2
    echo >&2
    cmd_status >&2
    return 1
}

cmd_up() {
    # #16213: when the target IP is the declarative alias of the mouse
    # host (or the mouse host itself), the owner is mouse-target-setup.sh:
    # it pins the address AND every listener under systemd, so no
    # detached spawn can hold a port behind a failed unit (the
    # mouse-iperf3@5201 "address in use" orphan). Resolve through the
    # alias when the primary IP itself is not listed.
    local owner="" inst; inst="$(target_instance)"
    if [[ -n "$inst" ]]; then
        owner="$inst"
    elif [[ -n "$(alias_owner)" ]]; then
        owner="$(alias_owner)"
    fi
    if [[ -n "$owner" && ( "$TARGET_V4" == "$TARGET_ALIAS_V4" || "$TARGET_V4" == "$MOUSE_TARGET_V4" ) ]]; then
        echo "starting target services on ${INCUS_REMOTE}:${owner} via mouse-target-setup.sh (systemd-pinned)..."
        TARGET_ALIAS_V4="$TARGET_ALIAS_V4" MOUSE_TARGET_V4="$MOUSE_TARGET_V4" \
            "${SCRIPT_DIR}/mouse-target-setup.sh" up || return 1
        cmd_check
        return
    fi
    if [[ -z "$inst" ]]; then
        echo "cannot start services: ${TARGET_V4} is not an incus instance on" >&2
        echo "${INCUS_REMOTE}: in any project, so there is no handle to run a" >&2
        echo "command on it from here." >&2
        echo >&2
        echo "Run './test/incus/target-services.sh status' for the grid and the" >&2
        echo "commands to run ON that host (#8040)." >&2
        return 2
    fi
    echo "starting target services on ${INCUS_REMOTE}:${inst}..."
    incus_run exec "${INCUS_REMOTE}:${inst}" -- bash -c "
        for p in ${IPERF_PORTS[*]}; do
            pgrep -f \"iperf3 -s -p \$p\" >/dev/null || iperf3 -s -p \$p -D
        done
        for p in ${ECHO_PORTS[*]}; do
            pgrep -f \"TCP-LISTEN:\$p\" >/dev/null || \
                setsid socat -d TCP-LISTEN:\$p,reuseaddr,fork EXEC:/bin/cat \
                    </dev/null >/dev/null 2>&1 &
        done
        sleep 1" || return 1
    cmd_check
}

cmd_down() {
    # #16213/#19036: stop only the systemd-pinned services we own after
    # removing any detached orphan that may still hold one of their sockets.
    # Discover holders by socket ownership rather than argv: besides missing
    # default-port and long-option iperf3 forms, pkill -f can match its own
    # bash -c caller. Never signal PID 1 or any process belonging to a systemd
    # service/socket unit or /init.scope; under MOUSE_TARGET_IPERF_PROVIDER=socket
    # (tcp/udp), leave iperf3 ports and units completely untouched.
    case "$MOUSE_TARGET_IPERF_PROVIDER" in
        units|socket) ;;
        *)
            echo "REFUSE: MOUSE_TARGET_IPERF_PROVIDER must be units or socket, got '${MOUSE_TARGET_IPERF_PROVIDER}' (#19036)" >&2
            return 2 ;;
    esac
    local inst; inst="$(target_instance)"
    if [[ -z "$inst" && -n "$(alias_owner)" ]]; then
        inst="$(alias_owner)"
    fi
    if [[ -z "$inst" ]]; then
        echo "no incus handle for ${TARGET_V4}; nothing to stop from here" >&2
        return 2
    fi
    local managed_units=0 sweep_iperf=1
    if [[ "$TARGET_V4" == "$TARGET_ALIAS_V4" || "$TARGET_V4" == "$MOUSE_TARGET_V4" ]]; then
        managed_units=1
    fi
    if [[ "$MOUSE_TARGET_IPERF_PROVIDER" == "socket" ]]; then
        sweep_iperf=0
    fi

    local remote_script
    remote_script="$(cat <<'REMOTE'
pid_in_unit_cgroup() {
    local pid="$1" unit_cgroup="$2" line path
    [[ -r "/proc/${pid}/cgroup" ]] || return 2
    while IFS= read -r line; do
        [[ "$line" == *:*:* ]] || continue
        path="${line#*:*:}"
        [[ "$path" == "$unit_cgroup" || "$path" == "$unit_cgroup/"* ]] && return 0
    done < "/proc/${pid}/cgroup"
    return 1
}

# #19036: return 0 if <pid> lives in init.scope (root or nested) or any
# systemd .service/.socket unit cgroup, 1 if confirmed outside them, 2 if
# /proc/<pid>/cgroup cannot be read or has no valid hierarchy:ctrl:path entry
# (fail closed: never kill a process whose unit ownership is unknown).
pid_in_systemd_unit_cgroup() {
    local pid="$1" line path seen=0
    [[ -r "/proc/${pid}/cgroup" ]] || return 2
    while IFS= read -r line; do
        [[ "$line" == *:*:* ]] || continue
        seen=1
        path="${line#*:*:}"
        case "$path" in
            /init.scope|/init.scope/*|*/init.scope|*/init.scope/*) return 0 ;;
            *.service|*.service/*|*.socket|*.socket/*) return 0 ;;
        esac
    done < "/proc/${pid}/cgroup"
    (( seen == 1 )) || return 2
    return 1
}

sweep_socket_orphans() {
    local port="$1" unit="$2" unit_managed="$3"
    local socket_pids main_pid="" unit_cgroup="" metadata_ok=1 pid in_unit in_systemd
    socket_pids="$(
        ss -tlnpH "sport = :${port}" 2>/dev/null |
            awk '{
                # Parse the users:((...)) spec per owner tuple: split on
                # `),(` boundaries and take the LAST pid field of each
                # tuple, so pid-shaped text inside a quoted process name
                # can never be read as an owner PID (#18626).
                users = index($0, "users:(")
                if (!users) next
                spec = substr($0, users + length("users:("))
                sub(/\)\)+.*$/, "", spec)
                n = split(spec, owners, "\\),\\(")
                for (i = 1; i <= n; i++) {
                    o = owners[i]
                    sub(/^\(+/, "", o)
                    # The owner pid is the LAST pid field of the tuple:
                    # ss appends the real pid after the comm, so pid-shaped
                    # text inside the comm (even a quote-comma) loses.
                    rest = o
                    pid = ""
                    while (match(rest, /,pid=[0-9]+/)) {
                        pid = substr(rest, RSTART + 5, RLENGTH - 5)
                        rest = substr(rest, RSTART + RLENGTH)
                    }
                    if (pid != "") {
                        print pid
                    }
                }
            }' | sort -u
    )"
    [[ -n "$socket_pids" ]] || return 0
    if [[ "$unit_managed" == 1 ]]; then
        if main_pid="$(systemctl show -p MainPID --value "$unit" 2>/dev/null)"; then
            :
        else
            metadata_ok=0
        fi
        if unit_cgroup="$(systemctl show -p ControlGroup --value "$unit" 2>/dev/null)"; then
            :
        else
            metadata_ok=0
        fi
        # A failed metadata query cannot establish process ownership. Leave
        # every socket PID alone rather than risking a kill of a live unit.
        [[ "$metadata_ok" -eq 1 ]] || return 0
        [[ "$main_pid" =~ ^[0-9]+$ ]] || return 0
        [[ "$main_pid" == 0 ]] && main_pid=""
        if [[ -n "$main_pid" && -z "$unit_cgroup" ]]; then
            # A live unit without a reported cgroup cannot safely classify
            # any other socket PID on this port.
            return 0
        fi
    fi
    while IFS= read -r pid; do
        [[ "$pid" =~ ^[1-9][0-9]*$ ]] || continue
        # #19036: NEVER signal systemd / PID 1 (e.g. socket-activated
        # iperf3@<port>.socket listeners owned by PID 1).
        [[ "$pid" -le 1 ]] && continue
        [[ "$pid" == "$main_pid" ]] && continue
        if [[ -n "$unit_cgroup" ]]; then
            if pid_in_unit_cgroup "$pid" "$unit_cgroup"; then
                continue
            else
                in_unit=$?
                # If /proc cannot establish ownership, leave the process
                # alone rather than risking a kill of a unit-owned listener.
                [[ "$in_unit" -eq 1 ]] || continue
            fi
        fi
        # #19036: defense-in-depth — never signal a process owned by any
        # systemd service/socket unit or /init.scope (such as socket-activated
        # iperf3@<port>.service), and fail closed if /proc/<pid>/cgroup cannot
        # be read.
        if pid_in_systemd_unit_cgroup "$pid"; then
            continue
        else
            in_systemd=$?
            [[ "$in_systemd" -eq 1 ]] || continue
        fi
        kill -TERM "$pid" 2>/dev/null || true
    done <<< "$socket_pids"
}

if [[ __SWEEP_IPERF__ == 1 ]]; then
    for p in __IPERF_PORTS__; do
        sweep_socket_orphans "$p" "mouse-iperf3@${p}.service" __UNIT_MANAGED__
    done
fi
for p in __ECHO_PORTS__; do
    sweep_socket_orphans "$p" mouse-echo.service __UNIT_MANAGED__
done

REMOTE
)"
    remote_script="${remote_script/__SWEEP_IPERF__/${sweep_iperf}}"
    remote_script="${remote_script/__IPERF_PORTS__/${IPERF_PORTS[*]}}"
    remote_script="${remote_script/__ECHO_PORTS__/${ECHO_PORTS[*]}}"
    remote_script="${remote_script//__UNIT_MANAGED__/${managed_units}}"
    if [[ "$managed_units" == 1 ]]; then
        if [[ "$MOUSE_TARGET_IPERF_PROVIDER" == "socket" ]]; then
            remote_script+=$'\nsystemctl stop mouse-echo 2>/dev/null || true'
            incus_run exec "${INCUS_REMOTE}:${inst}" -- bash -c "$remote_script"
            echo "stopped target services (mouse-echo + echo orphans; iperf3 provider=socket untouched) on ${INCUS_REMOTE}:${inst}"
        else
            remote_script+=$'\nsystemctl stop \'mouse-iperf3@*\' mouse-echo 2>/dev/null || true'
            incus_run exec "${INCUS_REMOTE}:${inst}" -- bash -c "$remote_script"
            echo "stopped target services (systemd units + orphans) on ${INCUS_REMOTE}:${inst}"
        fi
        return 0
    fi
    incus_run exec "${INCUS_REMOTE}:${inst}" -- bash -c "$remote_script"
    echo "stopped target services on ${INCUS_REMOTE}:${inst}"
}

case "${1:-status}" in
    status) cmd_status; exit 0 ;;
    check)  shift || true; cmd_check "$@" ;;
    up)     cmd_up ;;
    down)   cmd_down ;;
    *) echo "usage: $0 {status|check|up|down}" >&2; exit 1 ;;
esac
