#!/usr/bin/env bash
# #10030 — wire_conntrack_lifecycle: create, witness, idle-expire, and re-probe.
# The subject socket remains established and silent while the session timeout
# elapses; a later payload is sent on that same five-tuple. A fresh raw tuple
# and a permitted SYN control use the SAME destination port and capture window;
# SYN-ness is the only policy-visible near-miss dimension.
set -uo pipefail

MODE=live
FIXTURE=""
while (($#)); do
    case "$1" in
    --selftest) MODE=selftest ;;
    --fixture) MODE=fixture; shift; FIXTURE="${1:-}" ;;
    -h|--help) sed -n '1,18p' "$0"; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) echo "unexpected argument: $1" >&2; exit 2 ;;
    esac
    shift
done

if [[ -n "${WIRE_BROKEN_FIXTURE:-}" ]]; then
    export XPF_WIRE_BROKEN_FIXTURE="$WIRE_BROKEN_FIXTURE"
fi
BROKEN_FIXTURE="${XPF_WIRE_BROKEN_FIXTURE:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/wire-gate-lib.sh
source "${SCRIPT_DIR}/wire-gate-lib.sh"

# #20745: checked configuration snapshot parser. Distinguishes a genuinely empty
# subtree (rc=0 with only `^set ` lines or blank, or exact expected
# `(error: )?configuration path not found: <path>` on rc=0/1) from any CLI /
# transport failure so a transient query failure can NEVER read as empty ("")
# and trigger `delete applications` in restore_application_cmd().
wire_conntrack_parse_snapshot() {
    local rc="$1" raw="$2" path="${3:-}"
    local non_empty="" line=""
    non_empty="$(printf '%s\n' "$raw" | sed '/^[[:space:]]*$/d')"
    # Case (b): exact expected path-not-found diagnostic on rc=0 (interactive) or rc=1 (`cli -c`).
    if (( rc == 0 || rc == 1 )) && [[ -n "$non_empty" ]]; then
        if [[ -n "$path" ]]; then
            if [[ "$non_empty" == "configuration path not found: ${path}" || "$non_empty" == "error: configuration path not found: ${path}" ]]; then
                return 0
            fi
        else
            if [[ "$non_empty" != *$'\n'* && "$non_empty" =~ ^(error:\ )?configuration\ path\ not\ found:\ .+ ]]; then
                return 0
            fi
        fi
    fi
    # Case (a): rc=0 and every non-empty line is `^set ` (zero unrecognized/error lines).
    if (( rc != 0 )); then
        return 1
    fi
    if [[ -z "$non_empty" ]]; then
        return 0
    fi
    while IFS= read -r line; do
        [[ "$line" == set\ * ]] || return 1
    done <<<"$non_empty"
    printf '%s\n' "$non_empty"
    return 0
}

# Emit the parent-container delete only when the pre-run applications subtree
# was empty. `show configuration applications | display set` can hide an
# empty container while whole-config display still preserves it; cleanup must
# remove that residue without deleting unrelated pre-existing applications.
restore_application_cmd() {
    [[ -z "${APP_SNAP:-}" ]] && printf 'delete applications\n'
}
# `stale_present` is independent wire evidence: it is derived only from
# completed expired-tuple capture, never from the session census. Eviction is
# proved separately by the exact witnessed SID transition below.
wire_conntrack_stale_present() {
    local expired_wire_leak="${1:-}"
    wire_num "$expired_wire_leak" || return 2
    ((10#$expired_wire_leak > 0)) && printf '1' || printf '0'
}
# Extract the offered count for the permitted SYN control burst from
# wire_probe_burst.py `--tcp-leg` output (`SENT tcplegs=<port>=<n>,...`).
# Shared by the live measurement tail and --selftest (#19431).
wire_conntrack_syn_offered() {
    wire_parse_tcpleg "${1:-}" "${2:-}"
}


if [[ "$MODE" == selftest ]]; then
    pass=0; fail=0
    check() {
        local label="$1" want="$2" want_rc="$3"; shift 3
        local out rc v
        out=$(wire_conntrack_verdict "$@"); rc=$?; v=$(awk '{print $3}' <<<"$out")
        if [[ "$v" == "$want" && "$rc" == "$want_rc" && "$out" == WIRE_GATE\ wire_conntrack_lifecycle\ * ]]; then
            echo "  PASS  $label"; pass=$((pass + 1))
        else
            echo "  FAIL  $label (got '$out' rc=$rc)"; fail=$((fail + 1))
        fi
    }
    if wire_gate_finalizer_selftest; then
        echo "  PASS  cleanup finalizer shields restore"; pass=$((pass + 1))
    else
        echo "  FAIL  cleanup finalizer shields restore"; fail=$((fail + 1))
    fi
    APP_SNAP=""
    if [[ "$(restore_application_cmd)" == "delete applications" ]]; then
        echo "  PASS  empty applications container is removed on restore"; pass=$((pass + 1))
    else
        echo "  FAIL  empty applications container is removed on restore"; fail=$((fail + 1))
    fi
    APP_SNAP="set applications application preexisting protocol tcp"
    if [[ -z "$(restore_application_cmd)" ]]; then
        echo "  PASS  pre-existing applications are preserved on restore"; pass=$((pass + 1))
    else
        echo "  FAIL  pre-existing applications are preserved on restore"; fail=$((fail + 1))
    fi
    unset APP_SNAP
    # #20745: checked snapshot parser rejects failed/error reads and distinguishes empty subtree.
    if ! wire_conntrack_parse_snapshot 1 "Error: cannot connect to xpfd" "applications" >/dev/null; then
        echo "  PASS  failed snapshot rc=1 rejected (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  failed snapshot rc=1 accepted as empty (#20745)"; fail=$((fail + 1))
    fi
    if ! wire_conntrack_parse_snapshot 0 "Error: connection refused" "applications" >/dev/null; then
        echo "  PASS  error-bearing snapshot rc=0 rejected (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  error-bearing snapshot rc=0 accepted as empty (#20745)"; fail=$((fail + 1))
    fi
    if ! wire_conntrack_parse_snapshot 0 "unexpected unrecognized warning line" "applications" >/dev/null; then
        echo "  PASS  unrecognized non-set line rc=0 rejected (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  unrecognized non-set line rc=0 accepted (#20745)"; fail=$((fail + 1))
    fi
    if ! wire_conntrack_parse_snapshot 1 "error: configuration path not found: security flow" "applications" >/dev/null; then
        echo "  PASS  mismatched path-not-found subtree rejected (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  mismatched path-not-found subtree accepted (#20745)"; fail=$((fail + 1))
    fi
    empty_out=$(wire_conntrack_parse_snapshot 0 $'\n' "applications") && [[ -z "$empty_out" ]]
    if [[ $? -eq 0 ]]; then
        echo "  PASS  genuinely empty subtree accepted as empty (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  genuinely empty subtree rejected (#20745)"; fail=$((fail + 1))
    fi
    pnf_out=$(wire_conntrack_parse_snapshot 1 "error: configuration path not found: applications" "applications") && [[ -z "$pnf_out" ]]
    if [[ $? -eq 0 ]]; then
        echo "  PASS  cli -c rc=1 error: path-not-found accepted as empty (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  cli -c rc=1 error: path-not-found rejected (#20745)"; fail=$((fail + 1))
    fi
    pnf_int_out=$(wire_conntrack_parse_snapshot 0 "error: configuration path not found: applications" "applications") && [[ -z "$pnf_int_out" ]]
    if [[ $? -eq 0 ]]; then
        echo "  PASS  interactive rc=0 error: path-not-found accepted as empty (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  interactive rc=0 error: path-not-found rejected (#20745)"; fail=$((fail + 1))
    fi
    pop_out=$(wire_conntrack_parse_snapshot 0 $'set applications application custom protocol tcp\n' "applications")
    if [[ $? -eq 0 && "$pop_out" == "set applications application custom protocol tcp" ]]; then
        echo "  PASS  populated applications subtree preserved (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  populated applications subtree mangled (#20745): '$pop_out'"; fail=$((fail + 1))
    fi
    # Mocked failed `applications` read between healthy `policies` and `flow` reads.
    mock_seq_ok=0
    (
        cli_show() {
            case "$1" in
            *'security policies'*) printf 'set security policies default-policy deny-all\n'; return 0 ;;
            *'applications'*) printf 'error: xpfd control socket closed\n'; return 1 ;;
            *'security flow'*) printf 'set security flow tcp-session initial-timeout 30\n'; return 0 ;;
            esac
        }
        snapshot_checked() {
            local cmd="$1" out_var="$2" path="${3:-}" raw="" rc=0 parsed=""
            raw="$(cli_show "$cmd" 2>&1)" || rc=$?
            parsed="$(wire_conntrack_parse_snapshot "$rc" "$raw" "$path")" || return 1
            printf -v "$out_var" '%s' "$parsed"
            return 0
        }
        POLICY_SNAP=""; APP_SNAP="sentinel"; FLOW_SNAP=""
        snapshot_checked 'show configuration security policies | display set' POLICY_SNAP 'security policies' || exit 10
        if snapshot_checked 'show configuration applications | display set' APP_SNAP 'applications'; then
            exit 11
        fi
        [[ "$POLICY_SNAP" == "set security policies default-policy deny-all" && "$APP_SNAP" == "sentinel" ]] || exit 12
        exit 0
    ) && mock_seq_ok=1
    if (( mock_seq_ok == 1 )); then
        echo "  PASS  failed applications read between healthy reads aborts before mutation (#20745)"; pass=$((pass + 1))
    else
        echo "  FAIL  failed applications read between healthy reads was not rejected (#20745)"; fail=$((fail + 1))
    fi
    if [[ "$(wire_conntrack_stale_present 0)" == 0 ]]; then
        echo "  PASS  dropped expired tuple is not stale"; pass=$((pass + 1))
    else
        echo "  FAIL  dropped expired tuple is not stale"; fail=$((fail + 1))
    fi
    if [[ "$(wire_conntrack_stale_present 1000)" == 1 ]]; then
        echo "  PASS  leaked expired tuple is stale"; pass=$((pass + 1))
    else
        echo "  FAIL  leaked expired tuple is stale"; fail=$((fail + 1))
    fi
    RENDERER_LIST='Session ID: 4343, Policy name: allow-all/1, HA State: Active, Timeout: 300, Session State: Unknown (validity not tracked)
  In: 10.0.61.102/24001 --> 172.16.80.201/54921;tcp, Conn Tag: 0x0, If: ge-0/0/0, Zone: lan, Pkts: 1, Bytes: 64,
Total sessions: 1'
    if [[ "$(wire_conntrack_pick_sid "$RENDERER_LIST" 172.16.80.201 54921)" == "4343 300" ]]; then
        echo "  PASS  renderer-format SID witness parses"; pass=$((pass + 1))
    else
        echo "  FAIL  renderer-format SID witness parses"; fail=$((fail + 1))
    fi
    check "create witness evict and drops pass" PASS 0 1 1 0 1 1000 0 1000 0 1500 1500 1 0
    check "stale wire evidence fails" FAIL 1 1 1 1 1 1000 0 1000 0 1500 1500 1 0
    check "expired subject leak fails" FAIL 1 1 1 1 1 1000 1 1000 0 1500 1500 1 0
    out="$(wire_conntrack_verdict 1 1 1 1 1000 0 1000 0 1500 1500 1 0)"; rc=$?
    if [[ "$rc" == 1 && "$out" == *"stale_present=1"* && "$out" == *"lifecycle_bad=1"* ]]; then
        echo "  PASS  independent stale evidence has a nonzero headline"; pass=$((pass + 1))
    else
        echo "  FAIL  independent stale evidence headline (got '$out' rc=$rc)"; fail=$((fail + 1))
    fi
    out="$(wire_conntrack_verdict 1 1 1 1 1000 1000 1000 0 1500 1500 1 0)"; rc=$?
    if [[ "$rc" == 1 && "$out" == *"stale_present=1"* && "$out" == *"lifecycle_bad=1000"* ]]; then
        echo "  PASS  stale evidence is not double-counted"; pass=$((pass + 1))
    else
        echo "  FAIL  stale evidence is not double-counted (got '$out' rc=$rc)"; fail=$((fail + 1))
    fi
    check "retained witnessed SID fails eviction" FAIL 1 1 1 0 0 1000 0 1000 0 1500 1500 1 0
    check "missing subject witness is void" VOID 2 1 0 0 0 1000 0 1000 0 1500 1500 0 0
    check "missing create with control witness fails" FAIL 1 0 0 0 0 1000 0 1000 0 1500 1500 1 0
    check "missing create and control witness is void" VOID 2 0 0 0 0 1000 0 1000 0 1500 1500 0 0
    check "under-sampled post legs are void" VOID 2 1 1 0 1 999 0 1000 0 1500 1500 1 0
    check "expired-tuple leak survives an under-sampled offer" FAIL 1 1 1 1 1 999 1 1000 0 1500 1500 1 0
    check "fresh-tuple leak survives an under-sampled offer" FAIL 1 1 1 0 1 1000 0 999 1 1500 1500 1 0
    check "independent stale evidence survives an under-sampled offer" FAIL 1 1 1 1 1 999 0 1000 0 1500 1500 1 0
    check "checksum corruption fails" FAIL 1 1 1 0 1 1000 0 1000 0 1500 1500 1 1
    check "malformed field is harness void" VOID 2 1 1 0 1 1000 x 1000 0 1500 1500 1 0
    out="$(wire_conntrack_verdict 1 0 0 0 1000 0 1000 0 1500 1500 1 0)"; rc=$?
    if [[ "$rc" == 1 && "$out" == *"lifecycle_bad=2"* ]]; then
        echo "  PASS  missing witness headline records lifecycle failures"; pass=$((pass + 1))
    else
        echo "  FAIL  missing witness headline records lifecycle failures (got '$out' rc=$rc)"; fail=$((fail + 1))
    fi

    # Realistic Arm B-style listings exercise the session_list completeness
    # contract and tie post-state to the exact witnessed/control SIDs. The
    # broken fixture retains the witnessed subject SID; the fixed fixture
    # evicts it while retaining the control SID.
    MID_LIST='Session ID: 4242, Timeout: 300
  In: 10.0.61.102:24001 > 172.16.80.201:54921
  Out: 172.16.80.201:54921 > 10.0.61.102:24001
Total sessions: 1'
    CONTROL_LIST='Session ID: 4242, Timeout: 290
  In: 10.0.61.102:24001 > 172.16.80.201:54921
  Out: 172.16.80.201:54921 > 10.0.61.102:24001
Session ID: 4343, Timeout: 300
  In: 10.0.61.102:24003 > 172.16.80.201:54921
  Out: 172.16.80.201:54921 > 10.0.61.102:24003
Total sessions: 2'
    BROKEN_POST="$CONTROL_LIST"
    FIXED_POST='Session ID: 4343, Timeout: 290
  In: 10.0.61.102:24003 > 172.16.80.201:54921
  Out: 172.16.80.201:54921 > 10.0.61.102:24003
Total sessions: 1'
    transition="$(wire_conntrack_transition_flags "$MID_LIST" "$CONTROL_LIST" "$BROKEN_POST" 172.16.80.201 54921)"
    if [[ "$transition" == "4242 4343 0 1" ]]; then
        echo "  PASS  broken fixture parses complete listings and retains subject SID"; pass=$((pass + 1))
    else
        echo "  FAIL  broken fixture SID transition (got '$transition')"; fail=$((fail + 1))
    fi
    read -r subject_sid control_sid subject_absent control_present <<<"$transition"
    check "broken lifecycle fixture fails eviction" FAIL 1 1 1 0 "$subject_absent" 1000 0 1000 0 1500 1500 "$control_present" 0
    transition="$(wire_conntrack_transition_flags "$MID_LIST" "$CONTROL_LIST" "$FIXED_POST" 172.16.80.201 54921)"
    if [[ "$transition" == "4242 4343 1 1" ]]; then
        echo "  PASS  fixed fixture witnesses subject absent and control present"; pass=$((pass + 1))
    else
        echo "  FAIL  fixed fixture SID transition (got '$transition')"; fail=$((fail + 1))
    fi
    read -r subject_sid control_sid subject_absent control_present <<<"$transition"
    check "fixed lifecycle fixture passes eviction" PASS 0 1 1 0 "$subject_absent" 1000 0 1000 0 1500 1500 "$control_present" 0
    if ! wire_conntrack_transition_flags "$MID_LIST" "$CONTROL_LIST" "Session ID: 4343, Timeout: 290" 172.16.80.201 54921 >/dev/null 2>&1; then
        echo "  PASS  incomplete post listing is harness void"; pass=$((pass + 1))
    else
        echo "  FAIL  incomplete post listing was accepted"; fail=$((fail + 1))
    fi
    ZERO_POST='Total sessions: 0'
    transition="$(wire_conntrack_transition_flags "$MID_LIST" "$CONTROL_LIST" "$ZERO_POST" 172.16.80.201 54921)"
    if [[ "$transition" == "4242 4343 1 0" ]]; then
        echo "  PASS  zero-session listing is complete but lacks control"; pass=$((pass + 1))
    else
        echo "  FAIL  zero-session listing completeness (got '$transition')"; fail=$((fail + 1))
    fi
    read -r subject_sid control_sid subject_absent control_present <<<"$transition"
    check "zero-session witness is void" VOID 2 1 1 0 "$subject_absent" 1000 0 1000 0 1500 1500 "$control_present" 0

    # #19431: verify wire_probe_burst.py `--tcp-leg` offer extraction (both
    # helper edge cases and the live SYN_OFFER= assignment line) and prove
    # PASS, creation FAIL, witness FAIL, eviction FAIL, and checksum FAIL are
    # all reachable with the extracted SYN_OFFER (all go RED/under-sampled if
    # extract_leg is missing or returns 0).
    check_syn_parse() {
        local label="$1" want="$2" raw="$3" port="$4" got
        got="$(wire_conntrack_syn_offered "$raw" "$port")"
        if [[ "$got" == "$want" ]]; then
            echo "  PASS  $label"; pass=$((pass + 1))
        else
            echo "  FAIL  $label (want '$want', got '$got')"; fail=$((fail + 1))
        fi
    }
    MULTI_TCP_SENT=$'tcp-leg 40001: offered 1500/1500 (ok=1500)\ntcp-leg 40002: offered 200/200 (refused=200)\nSENT tcplegs=40001=1500,40002=200\nwarning: trailing diagnostic'
    SINGLE_TCP_SENT=$'tcp-leg 40001: offered 1500/1500 (ok=1500)\nSENT tcplegs=40001=1500'
    check_syn_parse "multi-leg tcplegs extracts primary port (#19431)" 1500 "$MULTI_TCP_SENT" 40001
    check_syn_parse "multi-leg tcplegs extracts secondary port (#19431)" 200 "$MULTI_TCP_SENT" 40002
    check_syn_parse "single-leg tcplegs extracts port (#19431)" 1500 "$SINGLE_TCP_SENT" 40001
    check_syn_parse "tcplegs rejects prefix port boundary 4000 vs 40001 (#19431)" 0 "$MULTI_TCP_SENT" 4000
    check_syn_parse "tcplegs rejects suffix port boundary 0001 vs 40001 (#19431)" 0 "$MULTI_TCP_SENT" 0001
    check_syn_parse "tcplegs rejects port 80 against 8080 only (#19431)" 0 "SENT tcplegs=8080=1000" 80
    check_syn_parse "tcplegs matches exact port 80 beside 8080 (#19431)" 1500 "SENT tcplegs=8080=1000,80=1500" 80
    check_syn_parse "tcplegs strips trailing CR (#19431)" 1500 $'SENT tcplegs=40001=1500\r' 40001
    check_syn_parse "tcplegs returns 0 for missing port (#19431)" 0 "$MULTI_TCP_SENT" 40003
    check_syn_parse "tcplegs returns 0 for empty input (#19431)" 0 "" 40001
    check_syn_parse "tcplegs returns 0 for UDP SENT legs= line (#19431)" 0 "SENT legs=40001=1500" 40001
    check_syn_parse "tcplegs returns 0 for non-numeric count (#19431)" 0 "SENT tcplegs=40001=abc" 40001
    check_syn_parse "tcplegs returns 0 for extra equals in count (#19431)" 0 "SENT tcplegs=40001=1500=2" 40001
    check_syn_parse "tcplegs returns 0 for wildcard port (#19431)" 0 "$SINGLE_TCP_SENT" '*'
    live_syn_line="$(grep -E '^SYN_OFFER=' "${BASH_SOURCE[0]}")"
    live_syn_count="$(wc -l <<<"$live_syn_line" | tr -d '[:space:]')"
    live_syn_offer=""
    if [[ -n "$live_syn_line" && "$live_syn_count" == 1 ]]; then
        run_live_syn_line() {
            # shellcheck disable=SC2034  # consumed by eval of live SYN_OFFER= line
            local SENT="$1" LIFECYCLE_PORT="$2" SYN_OFFER=""
            eval "$3" 2>/dev/null
            [[ "$SYN_OFFER" =~ ^[0-9]+$ ]] || SYN_OFFER=0
            printf '%s' "$SYN_OFFER"
        }
        live_syn_offer="$(run_live_syn_line "$SINGLE_TCP_SENT" 40001 "$live_syn_line")"
        unset -f run_live_syn_line
    fi
    if [[ "$live_syn_offer" == 1500 ]]; then
        echo "  PASS  live SYN_OFFER assignment parses SENT tcplegs=40001=1500 (#19431)"; pass=$((pass + 1))
    else
        echo "  FAIL  live SYN_OFFER assignment (line='$live_syn_line' got '$live_syn_offer')"; fail=$((fail + 1))
    fi
    check "extracted SYN_OFFER reaches PASS (#19431)" PASS 0 1 1 0 1 1000 0 1000 0 "${live_syn_offer:-0}" 1500 1 0
    check "extracted SYN_OFFER reaches creation FAIL (#19431)" FAIL 1 0 0 0 0 1000 0 1000 0 "${live_syn_offer:-0}" 1500 1 0
    check "extracted SYN_OFFER reaches witness FAIL (#19431)" FAIL 1 1 0 0 0 1000 0 1000 0 "${live_syn_offer:-0}" 1500 1 0
    check "extracted SYN_OFFER reaches retained-SID eviction FAIL (#19431)" FAIL 1 1 1 0 0 1000 0 1000 0 "${live_syn_offer:-0}" 1500 1 0
    check "extracted SYN_OFFER reaches checksum FAIL (#19431)" FAIL 1 1 1 0 1 1000 0 1000 0 "${live_syn_offer:-0}" 1500 1 1
    bad_syn_offer="$(wire_conntrack_syn_offered "error: probe failed" 40001)"
    check "missing SENT tcplegs stays under-sampled VOID (#19431)" VOID 2 1 1 0 1 1000 0 1000 0 "$bad_syn_offer" 1500 1 0
    echo "  wire-conntrack-lifecycle selftest: $pass passed, $fail failed"
    [[ "$fail" -eq 0 && "$pass" -gt 0 ]] || exit 1
    exit 0
fi

if [[ "$MODE" == fixture ]]; then
    [[ -n "$FIXTURE" && -f "$FIXTURE" ]] || { echo "usage: $0 --fixture <transcript>" >&2; exit 2; }
    vals=(); malformed=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        case "$line" in
        created=*|witnessed=*|stale_present=*|subj_absent=*|exp_offered=*|exp_leaked=*|fresh_offered=*|fresh_leaked=*|syn_offered=*|syn_observed=*|ctrl_sess=*|cksum_bad=*) vals+=("${line#*=}") ;;
        *) malformed=1 ;;
        esac
    done <"$FIXTURE"
    if ((malformed)) || ((${#vals[@]} != 12)); then
        wire_conntrack_verdict x x x x x x x x x x x x; exit $?
    fi
    wire_conntrack_verdict "${vals[@]}"; exit $?
fi

source "${SCRIPT_DIR}/cluster-cell.sh"
xpf_enter_destructive_cluster_cell "wire-conntrack-lifecycle $*" "$0" "$@"
source "${SCRIPT_DIR}/cluster-env.sh"

INCUS_REMOTE="${INCUS_REMOTE:-loss}"
EVICT_GRACE="${EVICT_GRACE:-120}"
NODE="${NODE:-${FW0:-xpf-userspace-fw0}}"
FW_A="${FW0:-${INCUS_REMOTE}:xpf-userspace-fw0}"
FW_B="${FW1:-${INCUS_REMOTE}:xpf-userspace-fw1}"
LAN_REF="${CLUSTER_LAN_HOST:-${INCUS_REMOTE}:cluster-userspace-host}"
SINK_HOST="${SINK_HOST:-${MOUSE_TARGET_NAME}}"; SINK_HOST="${SINK_HOST#*:}"
SINK_REF="${INCUS_REMOTE}:${SINK_HOST}"
LAN_ADDR="${LAN_ADDR:-${LAN_HOST_IP:-10.0.61.102}}"; LAN_ADDR="${LAN_ADDR%%/*}"
SINK_ADDR="${SINK_ADDR:-${MOUSE_TARGET_V4}}"
LIFECYCLE_PORT="${LIFECYCLE_PORT:-$((40000 + RANDOM % 20000))}"
PORT_BASE="${WIRE_PORT_BASE:-$((20000 + RANDOM % 10000))}"
LIFECYCLE_SRC_PORT="${LIFECYCLE_SRC_PORT:-$PORT_BASE}"
FRESH_SOURCE_PORT="${FRESH_SOURCE_PORT:-$((LIFECYCLE_SRC_PORT + 1))}"
while [[ "$FRESH_SOURCE_PORT" == "$LIFECYCLE_SRC_PORT" ]]; do FRESH_SOURCE_PORT="$((20000 + RANDOM % 10000))"; done
CONTROL_SOURCE_PORT="${CONTROL_SOURCE_PORT:-$((FRESH_SOURCE_PORT + 1))}"
while [[ "$CONTROL_SOURCE_PORT" == "$LIFECYCLE_SRC_PORT" || "$CONTROL_SOURCE_PORT" == "$FRESH_SOURCE_PORT" ]]; do CONTROL_SOURCE_PORT="$((20000 + RANDOM % 10000))"; done
CONTROL_BURST="${CONTROL_BURST:-1500}"
EXPIRED_BURST="${EXPIRED_BURST:-1000}"
FRESH_BURST="${FRESH_BURST:-1000}"
IDLE_WAIT="${IDLE_WAIT:-}"
APP_TIMEOUT="${APP_TIMEOUT:-10}"
STEP_TIMEOUT="${STEP_TIMEOUT:-90}"
RESERVE_DURATION=$((STEP_TIMEOUT * 3 + 30))
SUBJECT_DURATION="${SUBJECT_DURATION:-$((RESERVE_DURATION + 360))}"
SINK_DURATION="${SINK_DURATION:-$((SUBJECT_DURATION + STEP_TIMEOUT + 60))}"
APP_SET="wire-10030-lifecycle-set"
APP_LIFECYCLE="wire-10030-lifecycle"
HOLD_SRC="${SCRIPT_DIR}/wire_tcp_hold.py"
PROBER_SRC="${SCRIPT_DIR}/wire_probe_burst.py"
RAW_SRC="${SCRIPT_DIR}/wire_raw_tcp_burst.py"
REMOTE_HOLD="/tmp/xpf-wire_tcp_hold.py"
REMOTE_PROBE="/tmp/xpf-wire_probe_burst.py"
REMOTE_RAW="/tmp/xpf-wire_raw_tcp_burst.py"
SG="sg incus-admin -c"
CAPLOG=""; RESTORE_NEEDED=0; RESTORE_OK=1
# #16329: detached capture (wire-gate-lib.sh) on the sink.
wire_conntrack_capture_exec() { $SG "incus exec ${SINK_REF} -- $(printf '%q ' "$@")" ; }
wire_conntrack_capture_pull() { $SG "incus file pull ${SINK_REF}$1 $2" ; }
WIRE_CAPTURE_EXEC=wire_conntrack_capture_exec
WIRE_CAPTURE_PULL=wire_conntrack_capture_pull
CAPTURE_REMOTE_BASE="/tmp/xpf-wire-conntrack-cap"
CREATE_LOG="/tmp/xpf-wire-create.log"
CREATE_PID_FILE="/tmp/xpf-wire-create.pid"
RESERVE_LOG="/tmp/xpf-wire-reserve.log"
RESERVE_PID_FILE="/tmp/xpf-wire-reserve.pid"

run_cli() { $SG "incus exec ${NODE} -- bash -lc 'cli'"; }
run_cli_t() { timeout 90 $SG "incus exec ${NODE} -- bash -lc 'cli'" 2>&1; }
cli_show() { $SG "incus exec ${NODE} -- /usr/local/sbin/cli -c $(printf '%q' "$1")"; }
snapshot_checked() {
    local cmd="$1" out_var="$2" path="${3:-}" raw="" rc=0 parsed=""
    raw="$(cli_show "$cmd" 2>&1)" || rc=$?
    parsed="$(wire_conntrack_parse_snapshot "$rc" "$raw" "$path")" || return 1
    printf -v "$out_var" '%s' "$parsed"
    return 0
}
fail_void() {
    WIRE_GATE_FINAL_OUT="WIRE_GATE wire_conntrack_lifecycle VOID reason=$1 created=0 witnessed=0 evicted=0 subj_absent=0 stale_present=0 exp_offered=0 exp_leaked=0 fresh_offered=0 fresh_leaked=0 syn_offered=0 syn_observed=0 ctrl_sess=0 lifecycle_bad=0 cksum_bad=0"
    WIRE_GATE_FINAL_RC=3
    exit 3
}
wire_num "$EVICT_GRACE" || fail_void harness-void

session_list() {
    printf 'show security flow session destination-prefix %s destination-port %s limit 10000\nexit\n' "$SINK_ADDR" "$1" | run_cli_t
}
session_poll() {
    local port="$1" out
    for _ in 1 2 3; do
        out="$(session_list "$port")"
        if wire_conntrack_listing_complete "$out"; then
            printf '%s' "$out"
            return 0
        fi
        sleep 5
    done
    return 2
}


restore_config() {
    ((RESTORE_NEEDED)) || return 0
    local log=/tmp/xpf-wire-conntrack-restore.log
    local cmds line app_cmd
    cmds="configure\ndelete security flow\ndelete security policies from-zone lan to-zone wan policy allow-all match application\ndelete applications application-set ${APP_SET}\ndelete applications application ${APP_LIFECYCLE}\n"
    app_cmd="$(restore_application_cmd)"
    [[ -z "$app_cmd" ]] || cmds+="${app_cmd}"$'\n'
    while IFS= read -r line; do
        case "$line" in
        set\ security\ flow\ *) cmds+="${line}"$'\n' ;;
        set\ security\ policies\ from-zone\ lan\ to-zone\ wan\ policy\ allow-all\ match\ application\ *)
            cmds+="${line}"$'\n' ;;
        esac
    done <<<"$FLOW_SNAP"$'\n'"$POLICY_SNAP"
    cmds+="commit\nexit\n"
    if ! printf '%b' "$cmds" | $SG "incus exec ${NODE} -- bash -lc 'cli'" >"$log" 2>&1; then RESTORE_OK=0; fi
    grep -qE 'commit (complete|succeeded)' "$log" 2>/dev/null || RESTORE_OK=0
    local f="" p="" a=""
    if ! snapshot_checked 'show configuration security flow | display set' f 'security flow' || [[ "$f" != "$FLOW_SNAP" ]]; then RESTORE_OK=0; fi
    if ! snapshot_checked 'show configuration security policies | display set' p 'security policies' || [[ "$p" != "$POLICY_SNAP" ]]; then RESTORE_OK=0; fi
    if ! snapshot_checked 'show configuration applications | display set' a 'applications' || [[ "$a" != "$APP_SNAP" ]]; then RESTORE_OK=0; fi
    RESTORE_NEEDED=0
}
cleanup() {
    # #16329: verified capture teardown; survivor => restore failed.
    if [[ -n "$CAPLOG" ]]; then
        wire_capture_set_remote_base "$CAPTURE_REMOTE_BASE"
        wire_capture_stop "$CAPLOG" || RESTORE_OK=0
    fi
    for host in "$LAN_REF" "$SINK_REF"; do
        $SG "incus exec ${host} -- pkill -f '[w]ire_tcp_hold.py'" >/dev/null 2>&1 || true
        $SG "incus exec ${host} -- pkill -f '[w]ire_probe_burst'" >/dev/null 2>&1 || true
        $SG "incus exec ${host} -- pkill -f '[w]ire_raw_tcp_burst.py'" >/dev/null 2>&1 || true
    done
    restore_config
    [[ -n "$CAPLOG" ]] && rm -f "$CAPLOG"
}
WIRE_GATE_CLEANUP_FN=cleanup
WIRE_GATE_RESTORE_OK_REF=RESTORE_OK
WIRE_GATE_RESTORE_VOID='WIRE_GATE wire_conntrack_lifecycle VOID reason=harness-void created=0 witnessed=0 evicted=0 subj_absent=0 stale_present=0 exp_offered=0 exp_leaked=0 fresh_offered=0 fresh_leaked=0 syn_offered=0 syn_observed=0 ctrl_sess=0 lifecycle_bad=0 cksum_bad=0'
wire_gate_signal_abort() { trap '' INT TERM; fail_void harness-void; }
trap wire_gate_finalize EXIT
trap wire_gate_signal_abort INT TERM

for port in "$LIFECYCLE_SRC_PORT" "$FRESH_SOURCE_PORT" "$CONTROL_SOURCE_PORT"; do
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((10#$port <= 65535)) || fail_void harness-void
done
POLICY_SNAP=""; APP_SNAP=""; FLOW_SNAP=""
snapshot_checked 'show configuration security policies | display set' POLICY_SNAP 'security policies' || fail_void env-void
snapshot_checked 'show configuration applications | display set' APP_SNAP 'applications' || fail_void env-void
snapshot_checked 'show configuration security flow | display set' FLOW_SNAP 'security flow' || fail_void env-void
[[ "$POLICY_SNAP" == *"set security policies default-policy deny-all"* ]] || fail_void env-void
[[ "$POLICY_SNAP" == *"from-zone lan to-zone wan policy allow-all match application any"* ]] || fail_void env-void
[[ "$POLICY_SNAP" != *"wire-10030"* ]] || fail_void env-void
[[ -f "$HOLD_SRC" && -f "$PROBER_SRC" && -f "$RAW_SRC" ]] || fail_void harness-void
$SG "incus exec ${SINK_REF} -- sh -c 'command -v tcpdump && command -v python3'" >/dev/null 2>&1 || fail_void no-prober
$SG "incus exec ${LAN_REF} -- sh -c 'command -v python3 && python3 -c \"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW); s.close()\"'" >/dev/null 2>&1 || fail_void no-prober
$SG "incus exec ${LAN_REF} -- rm -f ${REMOTE_HOLD} ${REMOTE_PROBE} ${REMOTE_RAW}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus file push --mode 0755 ${HOLD_SRC} ${LAN_REF}${REMOTE_HOLD}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus file push --mode 0755 ${PROBER_SRC} ${LAN_REF}${REMOTE_PROBE}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus file push --mode 0755 ${RAW_SRC} ${LAN_REF}${REMOTE_RAW}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus exec ${SINK_REF} -- rm -f ${REMOTE_HOLD}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus file push --mode 0755 ${HOLD_SRC} ${SINK_REF}${REMOTE_HOLD}" >/dev/null 2>&1 || fail_void harness-void

RESTORE_NEEDED=1
CONFIG="configure\nset applications application ${APP_LIFECYCLE} protocol tcp destination-port ${LIFECYCLE_PORT}\nset applications application ${APP_LIFECYCLE} inactivity-timeout ${APP_TIMEOUT}\nset applications application-set ${APP_SET} application ${APP_LIFECYCLE}\n"
if [[ -n "$BROKEN_FIXTURE" ]]; then
    CONFIG+="set security flow tcp-session initial-timeout 300\n"
fi
CONFIG+="delete security policies from-zone lan to-zone wan policy allow-all match application\nset security policies from-zone lan to-zone wan policy allow-all match application ${APP_SET}\ncommit\nexit\n"
printf '%b' "$CONFIG" | $SG "incus exec ${NODE} -- bash -lc 'cli'" >/tmp/xpf-wire-conntrack-commit.log 2>&1 || fail_void harness-void
grep -qE 'commit (complete|succeeded)' /tmp/xpf-wire-conntrack-commit.log || fail_void harness-void

for p in "$LIFECYCLE_PORT"; do
    $SG "incus exec ${SINK_REF} -- sh -c 'nohup python3 -u ${REMOTE_HOLD} --serve ${p} --duration ${SINK_DURATION} >/tmp/xpf-wire-hold-${p}.log 2>&1 &'" >/dev/null 2>&1 || fail_void harness-void
done
for p in "$LIFECYCLE_PORT"; do
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        $SG "incus exec ${SINK_REF} -- grep -q 'LISTEN port=${p}' /tmp/xpf-wire-hold-${p}.log" >/dev/null 2>&1 && break
        sleep 1
    done
    $SG "incus exec ${SINK_REF} -- grep -q 'LISTEN port=${p}' /tmp/xpf-wire-hold-${p}.log" >/dev/null 2>&1 || fail_void harness-void
done

$SG "incus exec ${LAN_REF} -- rm -f ${CREATE_LOG} ${CREATE_PID_FILE}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus exec ${LAN_REF} -- sh -c 'nohup python3 -u ${REMOTE_HOLD} --client ${SINK_ADDR} ${LIFECYCLE_PORT} --duration ${SUBJECT_DURATION} --heartbeat 1 --silent-after 3 --source-port ${LIFECYCLE_SRC_PORT} >${CREATE_LOG} 2>&1 & echo \$! >${CREATE_PID_FILE}'" >/dev/null 2>&1 || fail_void harness-void
CREATED=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if $SG "incus exec ${LAN_REF} -- grep -q CONNECTED /tmp/xpf-wire-create.log" >/dev/null 2>&1; then CREATED=1; break; fi
    sleep 1
done
WITNESSED=0; QUERY_BAD=0; SUBJECT_SID=""; SUBJECT_TMO=0; MID_SESS_OUT=""
if ((CREATED)); then
    for _ in 1 2 3 4 5; do
        if MID_SESS_OUT="$(session_poll "$LIFECYCLE_PORT")"; then
            if pair="$(wire_conntrack_pick_sid "$MID_SESS_OUT" "$SINK_ADDR" "$LIFECYCLE_PORT")"; then
                read -r SUBJECT_SID SUBJECT_TMO <<<"$pair"
                WITNESSED=1
                break
            fi
        else
            QUERY_BAD=1
        fi
        sleep 1
    done
fi

if [[ -n "$BROKEN_FIXTURE" && "$WITNESSED" == 1 ]] &&
   { ! wire_num "$SUBJECT_TMO" || ((10#$SUBJECT_TMO < 250)); }; then
    fail_void harness-void
fi
if [[ -z "$IDLE_WAIT" ]]; then
    if [[ -n "$BROKEN_FIXTURE" ]]; then
        IDLE_WAIT=35
    elif ((WITNESSED)) && wire_num "$SUBJECT_TMO"; then
        IDLE_WAIT=$((10#$SUBJECT_TMO + 15))
        ((IDLE_WAIT > 120)) && IDLE_WAIT=120
    else
        fail_void harness-void
    fi
fi
sleep "$IDLE_WAIT"
if ! $SG "incus exec ${LAN_REF} -- sh -c 'pid=\$(cat ${CREATE_PID_FILE} 2>/dev/null) && kill -0 \"\$pid\" 2>/dev/null && grep -q CONNECTED ${CREATE_LOG} && ! grep -q Traceback ${CREATE_LOG}'" >/dev/null 2>&1; then
    fail_void harness-void
fi
# Keep the lifecycle application permitted for the post-expiry probes.  The
# expired tuple and the never-created tuple differ from the control only by
# conntrack state and SYN-ness; deleting the application here would make a
# policy deny, rather than lifecycle state, explain every drop.
CONTROL_LOG="/tmp/xpf-wire-control.log"
$SG "incus exec ${LAN_REF} -- rm -f ${CONTROL_LOG}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus exec ${LAN_REF} -- sh -c 'nohup python3 -u ${REMOTE_HOLD} --client ${SINK_ADDR} ${LIFECYCLE_PORT} --duration ${SUBJECT_DURATION} --heartbeat 1 --source-port ${CONTROL_SOURCE_PORT} >${CONTROL_LOG} 2>&1 &'" >/dev/null 2>&1 || fail_void harness-void
CONTROL_READY=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
    $SG "incus exec ${LAN_REF} -- grep -q CONNECTED ${CONTROL_LOG}" >/dev/null 2>&1 && { CONTROL_READY=1; break; }
    sleep 1
done
((CONTROL_READY)) || fail_void harness-void
CONTROL_SESS_OUT=""; CONTROL_SID=""; CONTROL_TMO=0
if CONTROL_SESS_OUT="$(session_poll "$LIFECYCLE_PORT")" &&
   pair="$(wire_conntrack_pick_sid "$CONTROL_SESS_OUT" "$SINK_ADDR" "$LIFECYCLE_PORT" "$SUBJECT_SID")"; then
    read -r CONTROL_SID CONTROL_TMO <<<"$pair"
else
    QUERY_BAD=1
fi

$SG "incus exec ${LAN_REF} -- rm -f ${RESERVE_LOG} ${RESERVE_PID_FILE}" >/dev/null 2>&1 || fail_void harness-void
$SG "incus exec ${LAN_REF} -- sh -c 'nohup python3 -u ${REMOTE_HOLD} --reserve ${LAN_ADDR} ${FRESH_SOURCE_PORT} --duration ${RESERVE_DURATION} >${RESERVE_LOG} 2>&1 & echo \$! >${RESERVE_PID_FILE}'" >/dev/null 2>&1 || fail_void harness-void
RESERVED=0
for _ in 1 2 3 4 5; do
    $SG "incus exec ${LAN_REF} -- grep -q RESERVED ${RESERVE_LOG}" >/dev/null 2>&1 && { RESERVED=1; break; }
    sleep 1
done
((RESERVED)) || fail_void harness-void

CAPLOG="$(mktemp "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-wire-conntrack-cap.XXXXXX")"
wire_capture_set_remote_base "$CAPTURE_REMOTE_BASE"
wire_capture_preclean "$CAPLOG" || fail_void harness-void
wire_capture_start "$CAPLOG" "$STEP_TIMEOUT" eth0 "tcp and dst host ${SINK_ADDR} and dst port ${LIFECYCLE_PORT}" || fail_void harness-void
sleep 2
EXP_RAW="$($SG "incus exec ${LAN_REF} -- timeout ${STEP_TIMEOUT} python3 ${REMOTE_RAW} --src ${LAN_ADDR} --dst ${SINK_ADDR} --sport ${LIFECYCLE_SRC_PORT} --dport ${LIFECYCLE_PORT} --count ${EXPIRED_BURST} --payload-size 64 --rate 2000" 2>&1 || true)"
FRESH_RAW="$($SG "incus exec ${LAN_REF} -- timeout ${STEP_TIMEOUT} python3 ${REMOTE_RAW} --src ${LAN_ADDR} --dst ${SINK_ADDR} --sport ${FRESH_SOURCE_PORT} --dport ${LIFECYCLE_PORT} --count ${FRESH_BURST} --payload-size 64 --rate 2000" 2>&1 || true)"
$SG "incus exec ${LAN_REF} -- sh -c 'pid=\$(cat ${RESERVE_PID_FILE} 2>/dev/null) && kill -0 \"\$pid\" 2>/dev/null'" >/dev/null 2>&1 || fail_void harness-void
SENT="$($SG "incus exec ${LAN_REF} -- timeout ${STEP_TIMEOUT} python3 ${REMOTE_PROBE} --dst ${SINK_ADDR} --tcp-timeout 0.2 --tcp-leg ${LIFECYCLE_PORT}:${CONTROL_BURST}" 2>&1 || true)"
sleep 8
# Verified stop BEFORE counting (#16329): unverified window = VOID.
wire_capture_stop "$CAPLOG" || fail_void harness-void
wire_capture_fetch "$CAPLOG" || fail_void harness-void
SYN_OFFER="$(wire_conntrack_syn_offered "$SENT" "$LIFECYCLE_PORT")"
EXP_OFFER="${EXP_RAW##*SENT raw=}"; FRESH_OFFER="${FRESH_RAW##*SENT raw=}"
for v in EXP_OFFER FRESH_OFFER SYN_OFFER; do [[ "${!v}" =~ ^[0-9]+$ ]] || printf -v "$v" '0'; done
EXP_LEAK="$(grep -cE "\\.${LIFECYCLE_SRC_PORT} > .*\\.${LIFECYCLE_PORT}:" "$CAPLOG" 2>/dev/null || true)"
FRESH_LEAK="$(grep -cE "\\.${FRESH_SOURCE_PORT} > .*\\.${LIFECYCLE_PORT}:" "$CAPLOG" 2>/dev/null || true)"
SYN_OBS="$(grep -cE "\\.${LIFECYCLE_PORT}: Flags \\[S\\]" "$CAPLOG" 2>/dev/null || true)"
for v in EXP_LEAK FRESH_LEAK SYN_OBS; do [[ "${!v}" =~ ^[0-9]+$ ]] || printf -v "$v" '0'; done
if ! STALE="$(wire_conntrack_stale_present "$EXP_LEAK")"; then
    QUERY_BAD=1
    STALE=0
fi
SUBJ_ABSENT=0
CTRL_SESS=0
POST_SESS_OUT=""
POST_QUERY_OK=0
if [[ -n "$SUBJECT_SID" && -n "$CONTROL_SID" ]]; then
    EVICT_DEADLINE=$((SECONDS + 10#$EVICT_GRACE))
    # The primary can drop the expired wire tuple before the HA close delta
    # removes the peer-visible census row. Poll the complete census for a
    # bounded grace period rather than declaring a healthy drop a lifecycle
    # failure at the first post-probe sample.
    while :; do
        if POST_SESS_OUT="$(session_poll "$LIFECYCLE_PORT")"; then
            if transition="$(wire_conntrack_transition_flags "$MID_SESS_OUT" "$CONTROL_SESS_OUT" "$POST_SESS_OUT" "$SINK_ADDR" "$LIFECYCLE_PORT")"; then
                POST_QUERY_OK=1
                read -r _ _ SUBJ_ABSENT CTRL_SESS <<<"$transition"
                ((SUBJ_ABSENT == 1 && CTRL_SESS == 1)) && break
            fi
        fi
        ((SECONDS >= EVICT_DEADLINE)) && break
        sleep 1
    done
    ((POST_QUERY_OK)) || QUERY_BAD=1
else
    QUERY_BAD=1
fi
CK="$(wire_count_bad_cksum "$CAPLOG" 'tcp|ip')"
if ((QUERY_BAD)); then WITNESSED=0; SUBJ_ABSENT=0; CTRL_SESS=0; fi
WIRE_GATE_FINAL_OUT="$(wire_conntrack_verdict "$CREATED" "$WITNESSED" "$STALE" "$SUBJ_ABSENT" "$EXP_OFFER" "$EXP_LEAK" "$FRESH_OFFER" "$FRESH_LEAK" "$SYN_OFFER" "$SYN_OBS" "$CTRL_SESS" "$CK")"
WIRE_GATE_FINAL_RC=$?
exit "$WIRE_GATE_FINAL_RC"
