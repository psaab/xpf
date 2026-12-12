#!/usr/bin/env bash
# Run fairness_multi_sample.py across every canonical CoS fixture class.
#
# This is intentionally a sequential qualification harness: each class gets its
# own sample directory and verdict, then the script emits an aggregate summary
# and returns non-zero if any class fails its multi-sample gap contract.

set -uo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
# #13070 (D10-15): the class grid below is DERIVED from the shared CoS
# schedule library instead of a sweep-local copy of cos-iperf-config.set.
# shellcheck source=cos-apply-lib.sh
source "$ROOT_DIR/test/incus/cos-apply-lib.sh"
# shellcheck source=cluster-env.sh
source "$ROOT_DIR/test/incus/cluster-env.sh"


# shellcheck source=active-fw.sh
source "$ROOT_DIR/test/incus/active-fw.sh"
# shellcheck source=cluster-env.sh
source "$ROOT_DIR/test/incus/cluster-env.sh"

TARGET=${TARGET:-$IPERF_TARGET4}
N=${N:-12}
DURATION=${DURATION:-75}
WARMUP=${WARMUP:-5}
EQUAL_FLOW_ESTIMATOR_WINDOW_SECS=${EQUAL_FLOW_ESTIMATOR_WINDOW_SECS:-30}
FINAL_BURST=${FINAL_BURST:-1}
# Default to reverse only when REVERSE is unset. REVERSE= selects a
# forward sweep.
REVERSE=${REVERSE--R}
METRICS_URL=${METRICS_URL:-http://127.0.0.1:8080/metrics}
IFACE=${IFACE:-ge-0-0-2}
COS_IFINDEX=${COS_IFINDEX:-}
COS_IFACE=${COS_IFACE:-}
CLASS_FILTER=${CLASS_FILTER:-}
SAMPLES=${SAMPLES:-3}
SAMPLE_COOLDOWN_SEC=${SAMPLE_COOLDOWN_SEC:-10}
PER_RUN_TIMEOUT_SEC=${PER_RUN_TIMEOUT_SEC:-180}
ARTIFACT_ROOT=${ARTIFACT_ROOT:-}
if [[ -z "${HARNESS:-}" ]]; then
    HARNESS="$ROOT_DIR/test/incus/fairness-harness.sh"
fi
WRAPPER=${WRAPPER:-$ROOT_DIR/test/incus/fairness_multi_sample.py}
FAIRNESS_EVAL=${FAIRNESS_EVAL:-$ROOT_DIR/userspace-dp/target/release/fairness-eval}
EQUAL_FLOW_CAPTURE=${EQUAL_FLOW_CAPTURE:-$ROOT_DIR/test/incus/fairness_equal_flow_capture.py}
COS_GATE_EMITTED=0
cos_gate_void() {
    printf 'COS_GATE fairness-cos-class-sweep VOID reason=%s\n' "$1"
    COS_GATE_EMITTED=1
}
cos_gate_exit() {
    local status=$?
    trap - EXIT
    if [[ "$COS_GATE_EMITTED" != "1" ]]; then
        local reason=harness-aborted
        ((status == 0)) && reason=harness-incomplete
        cos_gate_void "$reason"
    fi
    exit "$status"
}
trap cos_gate_exit EXIT
if [[ "${_XPF_CLUSTER_ENV_FILE:-}" != "$ROOT_DIR/test/incus/loss-userspace-cluster.env" ]]; then
    cos_gate_void unsupported-cluster-env
    exit 2
fi
if [[ "${COS_GATE_SELFTEST:-0}" == "1" ]]; then
    echo "COS_GATE fairness-cos-class-sweep PASS reason=-- max_gap=0.01"
    COS_GATE_EMITTED=1
    exit 0
fi
if [[ "${IPERF_LAUNCH_ARG_2:-}" != "$CLUSTER_LAN_HOST" ]]; then
    echo "fairness-cos-class-sweep: IPERF_LAUNCH_ARG_2 must name sourced CLUSTER_LAN_HOST ($CLUSTER_LAN_HOST)" >&2
    cos_gate_void generator-host-invalid
    exit 2
fi


CAPTURE_DATAPLANE=${CAPTURE_DATAPLANE:-1}
# D10-14 (#13069): do not hardcode a cluster node for dataplane
# telemetry. When DATAPLANE_VM is unset the sweep resolves the active
# primary itself (below) so /run/xpf/userspace-dp.json snapshots and
# counter deltas come from the node actually forwarding the traffic,
# never from a standby after a failover.
DATAPLANE_VM=${DATAPLANE_VM:-}
read -r -a DATAPLANE_VM_CANDIDATES <<< "${DATAPLANE_VM_CANDIDATES:-$FW0 $FW1}"
DATAPLANE_STATUS_PATH=${DATAPLANE_STATUS_PATH:-/run/xpf/userspace-dp.json}
DATAPLANE_STATS_CMD=${DATAPLANE_STATS_CMD:-"cli -c 'show chassis cluster data-plane statistics'"}
DATAPLANE_CAPTURE_TIMEOUT_SEC=${DATAPLANE_CAPTURE_TIMEOUT_SEC:-20}
readonly INFRA_EXIT_STATUS=2

if cos_ifindex_is_auto "$COS_IFINDEX"; then
    resolved_cos_iface="${COS_IFACE:-$(cos_default_iface "$REVERSE")}"
    resolve_vm="$DATAPLANE_VM"
    if [[ -z "$resolve_vm" ]]; then
        if ! resolve_vm="$(active_fw_detect "${DATAPLANE_VM_CANDIDATES[@]}")"; then
            echo "fairness-cos-class-sweep: unable to detect the active primary firewall to resolve COS_IFINDEX for $resolved_cos_iface (tried: ${DATAPLANE_VM_CANDIDATES[*]}); set COS_IFINDEX explicitly" >&2
            cos_gate_void cos-ifindex-unresolved
            exit 2
        fi
        DATAPLANE_VM="$resolve_vm"
    fi
    resolved_ifindex="$(cos_resolve_ifindex --require-cos "$resolve_vm" "$resolved_cos_iface" "$DATAPLANE_STATUS_PATH")"
    resolve_rc=$?
    if [[ "$resolve_rc" -eq 0 ]] && cos_ifindex_validate "$resolved_ifindex"; then
        COS_IFINDEX="$resolved_ifindex"
        echo "fairness-cos-class-sweep: resolved COS_IFINDEX=$COS_IFINDEX for $resolved_cos_iface on $resolve_vm" >&2
    elif [[ "$resolve_rc" -eq 3 ]]; then
        echo "fairness-cos-class-sweep: interface $resolved_cos_iface on $resolve_vm has no CoS scheduler-map/shaping-rate configured in $DATAPLANE_STATUS_PATH (apply --symmetric for reverse sweeps, or set REVERSE= / COS_IFACE=reth0.80 for forward sweeps)" >&2
        cos_gate_void cos-not-configured
        exit 2
    else
        echo "fairness-cos-class-sweep: unable to resolve COS_IFINDEX for $resolved_cos_iface from $resolve_vm:$DATAPLANE_STATUS_PATH; set COS_IFINDEX explicitly" >&2
        cos_gate_void cos-ifindex-unresolved
        exit 2
    fi
elif ! cos_ifindex_validate "$COS_IFINDEX"; then
    echo "fairness-cos-class-sweep: invalid COS_IFINDEX: $COS_IFINDEX (expected positive integer or 'auto')" >&2
    cos_gate_void cos-ifindex-invalid
    exit 2
else
    resolved_cos_iface="${COS_IFACE:-explicit}"
fi
if [[ ! -x "$HARNESS" ]]; then
    echo "fairness-cos-class-sweep: harness is not executable: $HARNESS" >&2
    exit 2
fi
if [[ ! -x "$WRAPPER" ]]; then
    echo "fairness-cos-class-sweep: wrapper is not executable: $WRAPPER" >&2
    exit 2
fi
if [[ ! -x "$FAIRNESS_EVAL" ]]; then
    echo "fairness-cos-class-sweep: fairness-eval is not executable: $FAIRNESS_EVAL" >&2
    echo "  build with: cargo build --manifest-path userspace-dp/Cargo.toml --release --bin fairness-eval" >&2
    exit 2
fi
if [[ ! -f "$EQUAL_FLOW_CAPTURE" ]]; then
    echo "fairness-cos-class-sweep: equal-flow capture reducer not found: $EQUAL_FLOW_CAPTURE" >&2
    exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "fairness-cos-class-sweep: python3 is required for equal-flow estimator capture" >&2
    exit 2
fi
if ! command -v curl >/dev/null 2>&1; then
    echo "fairness-cos-class-sweep: curl is required for Prometheus metrics capture" >&2
    exit 2
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "fairness-cos-class-sweep: jq is required to build the aggregate summary" >&2
    exit 2
fi
# #19113: On a 0-packet idle cluster (including right after apply-cos-config.sh,
# which calls reset_binding_cos_runtime), userspace-dp lazily materializes
# status.CoSInterfaces on the first TX packet enqueue AND populates
# status.CoSActiveFlowCounts only for flows touched within ACTIVE_WINDOW_EPOCHS
# (~650 ms). Pre-traffic preflight therefore verifies HTTP reachability plus
# the two unconditionally-emitted userspace-dp CoS/fairness collector series
# (emitted whenever fetchUserspaceStatus succeeds, even with 0 packets and
# empty CoSInterfaces/CoSActiveFlowCounts). Once sweep traffic runs, post-
# traffic checks enforce BOTH per-ifindex CoS telemetry AND active-flow rows
# for (COS_IFINDEX, queue).
cos_collector_ready() {
    awk '
        /^xpf_userspace_cos_no_owner_binding_drops_total[[:space:]]+[-+0-9.eE]+([[:space:]]+[0-9]+)?$/ {
            have_drops = 1
        }
        /^xpf_fairness_cos_active_flow_counts_truncated[[:space:]]+[-+0-9.eE]+([[:space:]]+[0-9]+)?$/ {
            have_trunc = 1
        }
        END { exit (have_drops && have_trunc) ? 0 : 1 }
    '
}

cos_metrics_present_for_ifindex() {
    local ifindex=$1
    awk -v want="ifindex=\"${ifindex}\"" '
        /^xpf_userspace_cos_[a-z0-9_]+\{[^}]+\}[[:space:]]+[-+0-9.eE]+([[:space:]]+[0-9]+)?$/ {
            labels = substr($0, index($0, "{") + 1)
            sub(/\}.*/, "", labels)
            n = split(labels, parts, ",")
            for (i = 1; i <= n; i++) {
                if (parts[i] == want) {
                    found = 1
                    exit 0
                }
            }
        }
        END { exit found ? 0 : 1 }
    '
}

active_flow_rows_present_for_class() {
    local raw_file=$1
    local ifindex=$2
    local queue_id=$3
    [[ -s "$raw_file" ]] || return 1
    awk -v want_if="ifindex=\"${ifindex}\"" -v want_q="queue_id=\"${queue_id}\"" '
        /^xpf_userspace_cos_active_flow_count\{[^}]+\}[[:space:]]+[-+0-9.eE]+([[:space:]]+[0-9]+)?$/ {
            labels = substr($0, index($0, "{") + 1)
            sub(/\}.*/, "", labels)
            n = split(labels, parts, ",")
            has_if = 0
            has_q = 0
            for (i = 1; i <= n; i++) {
                if (parts[i] == want_if) has_if = 1
                if (parts[i] == want_q) has_q = 1
            }
            if (has_if && has_q) {
                found = 1
                exit 0
            }
        }
        END { exit found ? 0 : 1 }
    ' "$raw_file"
}

if ! metrics_probe=$(curl -fsS --max-time 1 "$METRICS_URL" 2>/dev/null) || [[ -z "$metrics_probe" ]]; then
    echo "fairness-cos-class-sweep: metrics endpoint unreachable: $METRICS_URL" >&2
    cos_gate_void metrics-endpoint-unreachable
    exit 2
fi
if ! cos_collector_ready <<<"$metrics_probe"; then
    echo "fairness-cos-class-sweep: userspace CoS/fairness collector metrics absent from $METRICS_URL" >&2
    cos_gate_void cos-metrics-absent
    exit 2
fi


require_nonnegative_integer_seconds() {
    local name=$1
    local value=$2

    if [[ "$value" =~ ^(0|[1-9][0-9]*)$ ]]; then
        return 0
    fi
    echo "fairness-cos-class-sweep: $name must be a non-negative integer second count, got: $value" >&2
    exit 2
}

require_nonnegative_integer_seconds WARMUP "$WARMUP"
require_nonnegative_integer_seconds EQUAL_FLOW_ESTIMATOR_WINDOW_SECS "$EQUAL_FLOW_ESTIMATOR_WINDOW_SECS"
require_nonnegative_integer_seconds FINAL_BURST "$FINAL_BURST"

if [[ -z "$ARTIFACT_ROOT" ]]; then
    ARTIFACT_ROOT=$(mktemp -d -t cos-fairness-all.XXXXXX)
else
    mkdir -p "$ARTIFACT_ROOT"
fi
{
    printf 'target_v4=%s\n' "$TARGET"
    printf 'metrics_url=%s\ncos_ifindex=%s\ncos_iface=%s\n' "$METRICS_URL" "$COS_IFINDEX" "$resolved_cos_iface"
    printf 'lan_generator=%s\n' "$CLUSTER_LAN_HOST"
    printf 'iperf_launch_args=%s %s %s %s\n' \
        "${IPERF_LAUNCH_ARG_0:-}" "${IPERF_LAUNCH_ARG_1:-}" \
        "${IPERF_LAUNCH_ARG_2:-}" "${IPERF_LAUNCH_ARG_3:-}"
} > "$ARTIFACT_ROOT/measurement-environment.txt"

SUMMARY_TSV="$ARTIFACT_ROOT/summary.tsv"
SUMMARY_MD="$ARTIFACT_ROOT/summary.md"
DATAPLANE_SUMMARY_TSV="$ARTIFACT_ROOT/dataplane-summary.tsv"
EQUAL_FLOW_SUMMARY_TSV="$ARTIFACT_ROOT/equal-flow-summary.tsv"
if ! rm -f "$DATAPLANE_SUMMARY_TSV"; then
    echo "fairness-cos-class-sweep: failed to remove stale dataplane summary: $DATAPLANE_SUMMARY_TSV" >&2
    exit 2
fi
if ! rm -f "$EQUAL_FLOW_SUMMARY_TSV"; then
    echo "fairness-cos-class-sweep: failed to remove stale equal-flow summary: $EQUAL_FLOW_SUMMARY_TSV" >&2
    exit 2
fi

cat > "$SUMMARY_TSV" <<'HEADER'
class	port	queue_id	rate_bps	exit_status	verdict	mean_observed_cov	max_observed_cov	stdev_observed_cov	avg_mbps	avg_rate_utilization	avg_cstruct	mean_gap	max_gap	starved_flows	per_run_verdicts
HEADER

# One row per canonical class: "<label> <port> <queue> <rate_bps>",
# derived from cos-apply-lib.sh's grid (#13070 / D10-15 — this array used
# to be a hand-maintained copy of cos-iperf-config.set). The label keeps
# the sweep's historical spelling, q<queue>-<class> with a `-root` suffix
# on the two non-exact classes that are bounded by the interface (root)
# shaper instead of their own exact scheduler.
classes=()
for _cport in "${COS_SCHEDULE_PORTS[@]}"; do
    _cqueue=$(cos_port_to_queue "$_cport")
    _cclass=$(cos_port_to_class "$_cport")
    _crate=$(cos_port_to_rate_bps "$_cport")
    _clabel="q${_cqueue}-${_cclass}"
    if ! cos_port_is_exact "$_cport"; then
        _clabel="${_clabel}-root"
    fi
    classes+=("${_clabel} ${_cport} ${_cqueue} ${_crate}")
done
unset _cport _cqueue _cclass _crate _clabel

class_selected() {
    local label=$1
    local port=$2
    local queue=$3
    local raw
    local filter
    local -a filters

    [[ -n "$CLASS_FILTER" ]] || return 0
    IFS=',' read -r -a filters <<< "$CLASS_FILTER"
    for raw in "${filters[@]}"; do
        filter=${raw//[[:space:]]/}
        [[ -n "$filter" ]] || continue
        if [[ "$filter" == "$label" || "$filter" == "$port" || "$filter" == "$queue" ]]; then
            return 0
        fi
        if [[ "$filter" =~ ^q[0-9]+$ && "$label" == "$filter"-* ]]; then
            return 0
        fi
    done
    return 1
}

mark_parse_error() {
    overall_status=$INFRA_EXIT_STATUS
}

append_error_row() {
    local label=$1
    local port=$2
    local queue=$3
    local rate=$4
    local status=$5

    printf '%s\t%s\t%s\t%s\t%s\tERROR\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\n' \
        "$label" "$port" "$queue" "$rate" "$status" >> "$SUMMARY_TSV"
    printf "summary class=%s exit_status=%s verdict=ERROR mean_cov=- max_cov=-\n" \
        "$label" "$status"
}

mark_dataplane_error() {
    dataplane_status=2
}

scrape_equal_flow_metrics() {
    local dir=$1
    local raw="$dir/metrics-raw.prom"
    local stderr="$dir/metrics-scrape.stderr"

    : > "$raw"
    : > "$stderr"
    # Cadence is best-effort ~1s but can stretch toward ~2s under a slow
    # endpoint (the --max-time 1 curl and the sleep 1 are serial; hb166
    # V-12). That only thins the sample count — `ts` is captured at scrape
    # START, before curl, so the steady-window filter in
    # fairness_equal_flow_capture.py keys each scrape by its true start
    # time and stays correct regardless of curl latency.
    while true; do
        local ts
        local metrics
        local curl_status=0
        ts=$(date +%s)
        if metrics=$(curl -sS --max-time 1 "$METRICS_URL" 2>>"$stderr"); then
            curl_status=0
        else
            curl_status=$?
            metrics=
        fi
        {
            printf '# xpf_fairness_scrape_begin timestamp=%s\n' "$ts"
            if [[ "$curl_status" -ne 0 ]]; then
                printf '# xpf_fairness_scrape_error timestamp=%s status=%s\n' "$ts" "$curl_status"
            fi
            if [[ -z "$metrics" ]]; then
                printf '# xpf_fairness_scrape_empty timestamp=%s\n' "$ts"
            else
                printf '%s\n' "$metrics"
            fi
            printf '# xpf_fairness_scrape_end timestamp=%s\n' "$ts"
        } >> "$raw"
        sleep 1
    done
}

start_equal_flow_class_capture() {
    local dir=$1

    mkdir -p "$dir"
    scrape_equal_flow_metrics "$dir" &
    EQUAL_FLOW_CAPTURE_PID=$!
}

stop_equal_flow_class_capture() {
    local pid=$1

    [[ -n "$pid" ]] || return 0
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

# D10-14 (#13069): the /metrics scraper loop runs in the background for
# the whole sweep. Without traps, an INT/TERM/HUP/QUIT that ends the
# sweep leaked it indefinitely (async commands ignore SIGINT/SIGQUIT, so
# even a terminal Ctrl-C on the process group left the loop alive).
# Every exit path now stops the live capture; a normal exit re-stops the
# already-stopped last pid, which is a no-op.
stop_equal_flow_capture_and_exit() {
    local status=$1
    trap - EXIT HUP INT QUIT TERM
    stop_equal_flow_class_capture "${EQUAL_FLOW_CAPTURE_PID:-}"
    exit "$status"
}

trap 'stop_equal_flow_capture_and_exit 129' HUP
trap 'stop_equal_flow_capture_and_exit 130' INT
trap 'stop_equal_flow_capture_and_exit 131' QUIT
trap 'stop_equal_flow_capture_and_exit 143' TERM
trap 'stop_equal_flow_capture_and_exit "$?"' EXIT

analyze_equal_flow_class_capture() {
    local dir=$1
    local queue=$2
    local sample_summary=$3

    python3 "$EQUAL_FLOW_CAPTURE" \
        --raw "$dir/metrics-raw.prom" \
        --ifindex "$COS_IFINDEX" \
        --queue-id "$queue" \
        --sample-summary "$sample_summary" \
        --warmup-secs "$WARMUP" \
        --estimator-window-secs "$EQUAL_FLOW_ESTIMATOR_WINDOW_SECS" \
        --final-burst-secs "$FINAL_BURST" \
        --iperf-artifact-role single \
        --summary-json "$dir/summary.json" \
        --aggregate-tsv "$dir/aggregate.tsv" \
        --worker-tsv "$dir/worker.tsv" \
        2> "$dir/reducer.stderr"
}

append_equal_flow_class_summary() {
    local label=$1
    local port=$2
    local queue=$3
    local rate=$4
    local summary_json=$5
    local class_summary_tsv=$6
    local row_file="${class_summary_tsv}.row"

    if [[ ! -f "$EQUAL_FLOW_SUMMARY_TSV" ]]; then
        cat > "$EQUAL_FLOW_SUMMARY_TSV" <<'HEADER'
class	port	queue_id	rate_bps	scrape_count	target_scrape_count	valid_scrape_count	target_per_flow_bps_mean	observed_bps_mean	capped_bps_mean	suppressed_bps_mean	throughput_loss_ratio_mean	unsampled_active_workers_max	worker_count_latest
HEADER
    fi
    cat > "$class_summary_tsv" <<'HEADER'
class	port	queue_id	rate_bps	scrape_count	target_scrape_count	valid_scrape_count	target_per_flow_bps_mean	observed_bps_mean	capped_bps_mean	suppressed_bps_mean	throughput_loss_ratio_mean	unsampled_active_workers_max	worker_count_latest
HEADER

    if ! jq -er \
        --arg class "$label" \
        --arg port "$port" \
        --arg queue "$queue" \
        --arg rate "$rate" \
        '
        def required_number(path; field_name):
            getpath(path) as $value
            | if ($value | type) == "number" then
                $value
            else
                error("equal-flow summary missing numeric " + field_name)
            end;
        [
            $class,
            $port,
            $queue,
            $rate,
            (required_number(["scrape_count"]; "scrape_count") | tostring),
            (required_number(["target_scrape_count"]; "target_scrape_count") | tostring),
            (required_number(["complete_scrape_count"]; "complete_scrape_count") | tostring),
            (required_number(["series", "target_per_flow_bps", "mean"]; "series.target_per_flow_bps.mean") | tostring),
            (required_number(["series", "observed_bps", "mean"]; "series.observed_bps.mean") | tostring),
            (required_number(["series", "capped_bps", "mean"]; "series.capped_bps.mean") | tostring),
            (required_number(["series", "suppressed_bps", "mean"]; "series.suppressed_bps.mean") | tostring),
            (required_number(["series", "throughput_loss_ratio", "mean"]; "series.throughput_loss_ratio.mean") | tostring),
            (required_number(["series", "unsampled_active_workers", "max"]; "series.unsampled_active_workers.max") | tostring),
            (required_number(["latest", "worker_count"]; "latest.worker_count") | tostring)
        ] | @tsv
        ' "$summary_json" > "$row_file"; then
        rm -f "$row_file"
        return 1
    fi
    cat "$row_file" >> "$EQUAL_FLOW_SUMMARY_TSV" || return 1
    cat "$row_file" >> "$class_summary_tsv" || return 1
    rm -f "$row_file"
}

capture_dataplane_enabled() {
    case "${CAPTURE_DATAPLANE,,}" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

run_dataplane_cmd() {
    local stderr=$1
    shift

    if ! command -v timeout >/dev/null 2>&1; then
        echo "timeout command not found; dataplane capture cannot be bounded" > "$stderr"
        return 127
    fi

    timeout --kill-after=5s "$DATAPLANE_CAPTURE_TIMEOUT_SEC" "$@" 2> "$stderr"
    local rc=$?
    if (( rc == 124 || rc == 137 )); then
        echo "dataplane capture command timed out after ${DATAPLANE_CAPTURE_TIMEOUT_SEC}s (exit $rc): $*" >> "$stderr"
    elif (( rc != 0 )); then
        echo "dataplane capture command failed (exit $rc): $*" >> "$stderr"
    fi
    return "$rc"
}

capture_dataplane_snapshot() {
    local phase=$1
    local root=$2
    local dir="$root/dataplane"

    capture_dataplane_enabled || return 0
    mkdir -p "$dir"
    date -Is > "$dir/captured-$phase.txt"

    if ! command -v incus >/dev/null 2>&1; then
        echo "incus command not found; dataplane snapshot skipped" > "$dir/skipped-$phase.txt"
        mark_dataplane_error
        return 0
    fi

    if ! run_dataplane_cmd "$dir/status-$phase.stderr" \
        incus exec "$DATAPLANE_VM" -- sh -lc "cat \"$DATAPLANE_STATUS_PATH\"" \
        > "$dir/status-$phase.json"; then
        echo "failed to capture $DATAPLANE_STATUS_PATH from $DATAPLANE_VM" >> "$dir/status-$phase.stderr"
        mark_dataplane_error
    fi

    if ! run_dataplane_cmd "$dir/cli-$phase.stderr" \
        incus exec "$DATAPLANE_VM" -- sh -lc "$DATAPLANE_STATS_CMD" \
        > "$dir/cli-$phase.txt"; then
        echo "failed to run dataplane stats command on $DATAPLANE_VM" >> "$dir/cli-$phase.stderr"
        mark_dataplane_error
    fi
}

capture_dataplane_journal() {
    local root=$1
    local since=$2
    local dir="$root/dataplane"

    capture_dataplane_enabled || return 0
    mkdir -p "$dir"

    if ! command -v incus >/dev/null 2>&1; then
        echo "incus command not found; dataplane journal skipped" > "$dir/journal-skipped.txt"
        mark_dataplane_error
        return 0
    fi

    if ! run_dataplane_cmd "$dir/journal-since.stderr" \
        incus exec "$DATAPLANE_VM" -- sh -lc "journalctl -u xpfd --since \"$since\" --no-pager -o short-iso" \
        > "$dir/journal-since.txt"; then
        echo "failed to capture xpfd journal from $DATAPLANE_VM" >> "$dir/journal-since.stderr"
        mark_dataplane_error
    fi

    if [[ -f "$dir/journal-since.txt" ]]; then
        grep -c 'DBG SEG_MISS' "$dir/journal-since.txt" > "$dir/seg-miss-count.txt" || echo 0 > "$dir/seg-miss-count.txt"
    fi
}

write_dataplane_delta() {
    local before_json=$1
    local after_json=$2
    local dir=$3

    capture_dataplane_enabled || return 0
    mkdir -p "$dir"

    if [[ ! -s "$before_json" || ! -s "$after_json" ]]; then
        printf 'missing status snapshots: before=%s after=%s\n' "$before_json" "$after_json" > "$dir/counter-delta.skipped"
        mark_dataplane_error
        return 0
    fi

    if ! jq -s '
        def st: .status // .;
        def sum_bind($s; $f): [($s.bindings // [])[]? | .[$f] // 0] | add // 0;
        def sum_per($s; $f): [($s.per_binding // [])[]? | .[$f] // empty] | add;
        def sum_counter($s; $f):
            (sum_per($s; $f)) as $p
            | if $p == null then sum_bind($s; $f) else $p end;
        def sum_cos($s; $f): [($s.cos_interfaces // [])[]? | (.queues // [])[]? | .[$f] // 0] | add // 0;
        def counters($s): {
            tx_errors: sum_counter($s; "tx_errors"),
            tx_shared_recycle_unknown_slot_drops: sum_counter($s; "tx_shared_recycle_unknown_slot_drops"),
            tx_submit_error_drops: sum_counter($s; "tx_submit_error_drops"),
            pending_tx_local_overflow_drops: sum_counter($s; "pending_tx_local_overflow_drops"),
            dbg_tx_ring_full: sum_counter($s; "dbg_tx_ring_full"),
            dbg_sendto_enobufs: sum_counter($s; "dbg_sendto_enobufs"),
            dbg_bound_pending_overflow: sum_counter($s; "dbg_bound_pending_overflow"),
            dbg_cos_queue_overflow: sum_counter($s; "dbg_cos_queue_overflow"),
            redirect_inbox_overflow_drops: sum_counter($s; "redirect_inbox_overflow_drops"),
            cos_no_owner_binding_drops_total: ($s.cos_no_owner_binding_drops_total // 0),
            binding_post_drain_backup_bytes: sum_counter($s; "post_drain_backup_bytes"),
            binding_drain_sent_bytes_shaped_unconditional: sum_counter($s; "drain_sent_bytes_shaped_unconditional"),
            binding_post_drain_backup_cos_drops: sum_counter($s; "post_drain_backup_cos_drops"),
            binding_post_drain_backup_cos_drop_bytes: sum_counter($s; "post_drain_backup_cos_drop_bytes"),
            admission_flow_share_drops: sum_cos($s; "admission_flow_share_drops"),
            admission_buffer_drops: sum_cos($s; "admission_buffer_drops"),
            admission_ecn_marked: sum_cos($s; "admission_ecn_marked"),
            tx_ring_full_submit_stalls: sum_cos($s; "tx_ring_full_submit_stalls"),
            cos_post_drain_backup_bytes: sum_cos($s; "post_drain_backup_bytes"),
            cos_drain_sent_bytes_shaped_unconditional: sum_cos($s; "drain_sent_bytes_shaped_unconditional"),
            cos_post_drain_backup_cos_drops: sum_cos($s; "post_drain_backup_cos_drops"),
            cos_post_drain_backup_cos_drop_bytes: sum_cos($s; "post_drain_backup_cos_drop_bytes")
        };
        (.[0] | st) as $before_s
        | (.[1] | st) as $after_s
        | (counters($before_s)) as $before
        | (counters($after_s)) as $after
        | {
            before: $before,
            after: $after,
            delta: ($after | with_entries(.value = (.value - ($before[.key] // 0))))
        }
    ' "$before_json" "$after_json" > "$dir/counter-delta.json" 2> "$dir/counter-delta.stderr"; then
        mark_dataplane_error
        return 0
    fi

    if ! jq -r '
        (["metric", "before", "after", "delta"] | @tsv),
        (.delta as $delta
         | .before as $before
         | .after as $after
         | $delta
         | to_entries[]
         | [.key, ($before[.key] // 0), ($after[.key] // 0), .value]
         | @tsv)
    ' "$dir/counter-delta.json" > "$dir/counter-delta.tsv" 2> "$dir/counter-delta-tsv.stderr"; then
        mark_dataplane_error
    fi

    if ! jq -sr '
        def st: .status // .;
        def cos_rows($s):
            [($s.cos_interfaces // [])[]? as $iface
             | ($iface.queues // [])[]?
             | {
                key: (($iface.ifindex // 0 | tostring) + "\t" + (.queue_id // 0 | tostring)),
                ifindex: ($iface.ifindex // 0),
                interface: ($iface.interface_name // "-"),
                queue_id: (.queue_id // 0),
                class: (.forwarding_class // "-"),
                admission_flow_share_drops: (.admission_flow_share_drops // 0),
                admission_buffer_drops: (.admission_buffer_drops // 0),
                admission_ecn_marked: (.admission_ecn_marked // 0),
                tx_ring_full_submit_stalls: (.tx_ring_full_submit_stalls // 0),
                post_drain_backup_bytes: (.post_drain_backup_bytes // 0),
                drain_sent_bytes_shaped_unconditional: (.drain_sent_bytes_shaped_unconditional // 0),
                post_drain_backup_cos_drops: (.post_drain_backup_cos_drops // 0),
                post_drain_backup_cos_drop_bytes: (.post_drain_backup_cos_drop_bytes // 0)
             }];
        def cos_map($s): reduce cos_rows($s)[] as $r ({}; .[$r.key] = $r);
        (.[0] | st) as $before
        | (.[1] | st) as $after
        | (cos_map($before)) as $bm
        | (["ifindex", "interface", "queue_id", "class", "admission_flow_share_drops_delta", "admission_buffer_drops_delta", "admission_ecn_marked_delta", "tx_ring_full_submit_stalls_delta", "post_drain_backup_bytes_delta", "drain_sent_bytes_shaped_unconditional_delta", "post_drain_backup_cos_drops_delta", "post_drain_backup_cos_drop_bytes_delta"] | @tsv),
        (cos_rows($after)[] as $r
         | ($bm[$r.key] // {}) as $b
         | [
            $r.ifindex,
            $r.interface,
            $r.queue_id,
            $r.class,
            ($r.admission_flow_share_drops - ($b.admission_flow_share_drops // 0)),
            ($r.admission_buffer_drops - ($b.admission_buffer_drops // 0)),
            ($r.admission_ecn_marked - ($b.admission_ecn_marked // 0)),
            ($r.tx_ring_full_submit_stalls - ($b.tx_ring_full_submit_stalls // 0)),
            ($r.post_drain_backup_bytes - ($b.post_drain_backup_bytes // 0)),
            ($r.drain_sent_bytes_shaped_unconditional - ($b.drain_sent_bytes_shaped_unconditional // 0)),
            ($r.post_drain_backup_cos_drops - ($b.post_drain_backup_cos_drops // 0)),
            ($r.post_drain_backup_cos_drop_bytes - ($b.post_drain_backup_cos_drop_bytes // 0))
           ]
         | select((.[4:] | map(select(. != 0)) | length) > 0)
         | @tsv)
    ' "$before_json" "$after_json" > "$dir/cos-queue-delta.tsv" 2> "$dir/cos-queue-delta.stderr"; then
        mark_dataplane_error
    fi
}

append_dataplane_class_summary() {
    local label=$1
    local delta_json=$2

    capture_dataplane_enabled || return 0
    [[ -s "$delta_json" ]] || return 0

    if [[ ! -f "$DATAPLANE_SUMMARY_TSV" ]]; then
        cat > "$DATAPLANE_SUMMARY_TSV" <<'HEADER'
class	tx_errors_delta	tx_shared_recycle_unknown_slot_drops_delta	tx_submit_error_drops_delta	pending_tx_local_overflow_drops_delta	dbg_tx_ring_full_delta	dbg_sendto_enobufs_delta	dbg_bound_pending_overflow_delta	dbg_cos_queue_overflow_delta	redirect_inbox_overflow_drops_delta	admission_flow_share_drops_delta	admission_buffer_drops_delta	admission_ecn_marked_delta	tx_ring_full_submit_stalls_delta	binding_post_drain_backup_cos_drops_delta
HEADER
    fi

    if ! jq -r --arg class "$label" '
        .delta as $d
        | [
            $class,
            ($d.tx_errors // 0),
            ($d.tx_shared_recycle_unknown_slot_drops // 0),
            ($d.tx_submit_error_drops // 0),
            ($d.pending_tx_local_overflow_drops // 0),
            ($d.dbg_tx_ring_full // 0),
            ($d.dbg_sendto_enobufs // 0),
            ($d.dbg_bound_pending_overflow // 0),
            ($d.dbg_cos_queue_overflow // 0),
            ($d.redirect_inbox_overflow_drops // 0),
            ($d.admission_flow_share_drops // 0),
            ($d.admission_buffer_drops // 0),
            ($d.admission_ecn_marked // 0),
            ($d.tx_ring_full_submit_stalls // 0),
            ($d.binding_post_drain_backup_cos_drops // 0)
          ]
        | @tsv
    ' "$delta_json" >> "$DATAPLANE_SUMMARY_TSV" 2> "${delta_json%.json}-summary.stderr"; then
        mark_dataplane_error
    fi
}

# Resolve the dataplane VM before any class work is spent: a sweep that
# cannot tell which node forwards must not run to completion capturing
# zero-delta telemetry off a standby (#13069).
if capture_dataplane_enabled && [[ -z "$DATAPLANE_VM" ]]; then
    if ! DATAPLANE_VM="$(active_fw_detect "${DATAPLANE_VM_CANDIDATES[@]}")"; then
        echo "fairness-cos-class-sweep: unable to detect the active primary firewall for dataplane capture (tried: ${DATAPLANE_VM_CANDIDATES[*]}); set DATAPLANE_VM explicitly or set CAPTURE_DATAPLANE=0" >&2
        exit 2
    fi
fi

overall_status=0
dataplane_status=0
missing_cos_ifindex_metrics=0
missing_active_flow_rows=0
SWEEP_START_ISO=$(date -Is)
selected_classes=()
for spec in "${classes[@]}"; do
    read -r label port queue rate <<< "$spec"
    if class_selected "$label" "$port" "$queue"; then
        selected_classes+=("$spec")
    fi
done
if [[ "${#selected_classes[@]}" -eq 0 ]]; then
    echo "fairness-cos-class-sweep: CLASS_FILTER selected no classes: $CLASS_FILTER" >&2
    exit 2
fi
capture_dataplane_snapshot before "$ARTIFACT_ROOT"
for spec in "${selected_classes[@]}"; do
    read -r label port queue rate <<< "$spec"
    out="$ARTIFACT_ROOT/$label"
    mkdir -p "$out"

    echo "=== $(date -Is) class=$label port=$port queue=$queue rate=$rate ==="
    capture_dataplane_snapshot before "$out"
    equal_flow_dir="$out/equal-flow"
    EQUAL_FLOW_CAPTURE_PID=
    start_equal_flow_class_capture "$equal_flow_dir"
    env \
        FAIRNESS_EVAL="$FAIRNESS_EVAL" \
        COS_IFINDEX="$COS_IFINDEX" \
        COS_QUEUE_ID="$queue" \
        SHAPER_RATE_BPS="$rate" \
        WARMUP="$WARMUP" \
        FINAL_BURST="$FINAL_BURST" \
        IFACE="$IFACE" \
        "$WRAPPER" \
            --samples "$SAMPLES" \
            --out-dir "$out/samples" \
            --per-run-timeout-sec "$PER_RUN_TIMEOUT_SEC" \
            --sample-cooldown-sec "$SAMPLE_COOLDOWN_SEC" \
            --harness "$HARNESS" \
            -- "$TARGET" "$port" "$N" "$DURATION" "$REVERSE" "$METRICS_URL" \
        > "$out/wrapper.stdout" 2> "$out/wrapper.stderr"
    status=$?
    stop_equal_flow_class_capture "$EQUAL_FLOW_CAPTURE_PID"
    cos_ifindex_status=0
    active_flow_status=0
    # Evaluate post-traffic CoS ifindex and active-flow checks ONLY when sweep
    # traffic actually ran (wrapper returned 0/1) or when fairness-harness.sh
    # itself exited 2 reporting missing CoS active-flow rows alongside a
    # populated metrics capture — never mask pre-traffic launch/target errors.
    # fairness_multi_sample.py redirects per-sample harness stderr into
    # "$out/samples/sample-*/stderr.log" and writes only a summary pointer to
    # "$out/wrapper.stderr", so scan both.
    check_live_cos_metrics=0
    if (( status == 0 || status == 1 )); then
        check_live_cos_metrics=1
    elif [[ -s "$equal_flow_dir/metrics-raw.prom" ]] &&
        grep -q '^# xpf_fairness_scrape_end timestamp=' "$equal_flow_dir/metrics-raw.prom" 2>/dev/null; then
        for stderr_log in "$out/wrapper.stderr" "$out"/samples/sample-*/stderr.log; do
            if [[ -f "$stderr_log" ]] && grep -q 'no CoS active-flow metric rows' "$stderr_log" 2>/dev/null; then
                check_live_cos_metrics=1
                break
            fi
        done
    fi
    if (( check_live_cos_metrics == 1 )); then
        if ! [[ -s "$equal_flow_dir/metrics-raw.prom" ]] ||
            ! cos_metrics_present_for_ifindex "$COS_IFINDEX" < "$equal_flow_dir/metrics-raw.prom"; then
            cos_ifindex_status=2
            missing_cos_ifindex_metrics=1
        elif ! active_flow_rows_present_for_class "$equal_flow_dir/metrics-raw.prom" "$COS_IFINDEX" "$queue"; then
            active_flow_status=2
            missing_active_flow_rows=1
        fi
    fi
    analyze_equal_flow_class_capture "$equal_flow_dir" "$queue" "$out/samples/summary.json"
    equal_flow_status=$?
    if (( equal_flow_status == 0 )); then
        append_equal_flow_class_summary "$label" "$port" "$queue" "$rate" "$equal_flow_dir/summary.json" "$equal_flow_dir/summary.tsv" \
            2> "$equal_flow_dir/summary-row.stderr"
        equal_flow_status=$?
    fi
    capture_dataplane_snapshot after "$out"
    write_dataplane_delta "$out/dataplane/status-before.json" "$out/dataplane/status-after.json" "$out/dataplane"
    append_dataplane_class_summary "$label" "$out/dataplane/counter-delta.json"
    if (( cos_ifindex_status != 0 )); then
        overall_status=$INFRA_EXIT_STATUS
        append_error_row "$label" "$port" "$queue" "$rate" "$INFRA_EXIT_STATUS"
        echo "fairness-cos-class-sweep: CoS metric family absent under traffic for $label (ifindex=$COS_IFINDEX) from $METRICS_URL" >&2
        if (( status == INFRA_EXIT_STATUS || (status != 0 && status != 1) )); then
            sed -n '1,80p' "$out/wrapper.stderr" >&2
        fi
        continue
    fi
    if (( active_flow_status != 0 )); then
        overall_status=$INFRA_EXIT_STATUS
        append_error_row "$label" "$port" "$queue" "$rate" "$INFRA_EXIT_STATUS"
        echo "fairness-cos-class-sweep: no active-flow metric rows observed under traffic for $label (ifindex=$COS_IFINDEX queue_id=$queue) from $METRICS_URL" >&2
        if (( status == INFRA_EXIT_STATUS || (status != 0 && status != 1) )); then
            sed -n '1,80p' "$out/wrapper.stderr" >&2
        fi
        continue
    fi
    if (( equal_flow_status != 0 )); then
        overall_status=$INFRA_EXIT_STATUS
        append_error_row "$label" "$port" "$queue" "$rate" "$INFRA_EXIT_STATUS"
        echo "fairness-cos-class-sweep: invalid equal-flow estimator capture for $label: $equal_flow_dir" >&2
        [[ -f "$equal_flow_dir/reducer.stderr" ]] && sed -n '1,80p' "$equal_flow_dir/reducer.stderr" >&2
        [[ -f "$equal_flow_dir/summary-row.stderr" ]] && sed -n '1,80p' "$equal_flow_dir/summary-row.stderr" >&2
        if (( status == INFRA_EXIT_STATUS || (status != 0 && status != 1) )); then
            sed -n '1,80p' "$out/wrapper.stderr" >&2
        fi
        continue
    fi
    if (( status == INFRA_EXIT_STATUS )); then
        overall_status=$INFRA_EXIT_STATUS
        append_error_row "$label" "$port" "$queue" "$rate" "$status"
        sed -n '1,80p' "$out/wrapper.stderr" >&2
        continue
    elif (( status != 0 && status != 1 )); then
        overall_status=$INFRA_EXIT_STATUS
        append_error_row "$label" "$port" "$queue" "$rate" "$status"
        sed -n '1,80p' "$out/wrapper.stderr" >&2
        continue
    elif (( status != 0 && overall_status == 0 )); then
        overall_status=1
    fi

    summary_json="$out/samples/summary.json"
    if [[ -f "$summary_json" ]]; then
        row_file="$out/summary-row.tsv"
        jq_err="$out/summary-jq.stderr"
        if jq -er \
            --arg class "$label" \
            --arg port "$port" \
            --arg queue "$queue" \
            --arg rate "$rate" \
            --arg status "$status" \
            '
            def require_samples:
                if (.samples | type) != "array" or (.samples | length) == 0 then
                    error("summary.json has no samples")
                else
                    .
                end;
            def required_number(path; field_name):
                getpath(path) as $value
                | if ($value | type) == "number" then
                    $value
                else
                    error("summary.json missing numeric " + field_name)
                end;
            def required_string(path; field_name):
                getpath(path) as $value
                | if ($value | type) == "string" and ($value | length) > 0 then
                    $value
                else
                    error("summary.json missing string " + field_name)
                end;
            def sample_numbers(key):
                ([.samples[] | .[key]]) as $values
                | if any($values[]; (type != "number")) then
                    error("summary.json sample missing numeric " + key)
                else
                    $values
                end;
            def sample_verdicts:
                ([.samples[] | .verdict]) as $values
                | if any($values[]; (type != "string" or length == 0)) then
                    error("summary.json sample missing string verdict")
                else
                    $values
                end;
            require_samples
            | ($rate | tonumber) as $rate_bps
            | sample_numbers("aggregate_mbps") as $aggregate_mbps
            | sample_numbers("starved_flow_count") as $starved
            | sample_verdicts as $sample_verdicts
            | (($aggregate_mbps | add / length)) as $avg_mbps
            | [
                $class,
                $port,
                $queue,
                $rate,
                $status,
                required_string(["verdict"]; "verdict"),
                (required_number(["observed_cov", "mean"]; "observed_cov.mean") | tostring),
                (required_number(["observed_cov", "max"]; "observed_cov.max") | tostring),
                (required_number(["observed_cov", "sample_stdev"]; "observed_cov.sample_stdev") | tostring),
                ($avg_mbps | tostring),
                (if $rate_bps > 0 then (($avg_mbps * 1000000 / $rate_bps) | tostring) else "-" end),
                (required_number(["cstruct", "mean"]; "cstruct.mean") | tostring),
                (required_number(["gap", "mean"]; "gap.mean") | tostring),
                (required_number(["gap", "max"]; "gap.max") | tostring),
                ($starved | add | tostring),
                ($sample_verdicts | join(","))
            ] | @tsv' "$summary_json" > "$row_file" 2> "$jq_err"; then
            cat "$row_file" >> "$SUMMARY_TSV"
            awk -F'\t' '{printf "summary class=%s exit_status=%s verdict=%s mean_cov=%s max_cov=%s\n", $1, $5, $6, $7, $8}' "$row_file"
        else
            mark_parse_error
            append_error_row "$label" "$port" "$queue" "$rate" "$status"
            echo "fairness-cos-class-sweep: invalid summary for $label: $summary_json" >&2
            sed -n '1,80p' "$jq_err" >&2
        fi
    else
        mark_parse_error
        append_error_row "$label" "$port" "$queue" "$rate" "$status"
        sed -n '1,80p' "$out/wrapper.stderr" >&2
    fi
done

capture_dataplane_snapshot after "$ARTIFACT_ROOT"
capture_dataplane_journal "$ARTIFACT_ROOT" "$SWEEP_START_ISO"
write_dataplane_delta "$ARTIFACT_ROOT/dataplane/status-before.json" "$ARTIFACT_ROOT/dataplane/status-after.json" "$ARTIFACT_ROOT/dataplane"
if (( dataplane_status != 0 )); then
    overall_status=$INFRA_EXIT_STATUS
fi

{
    printf '# CoS Fairness Class Sweep\n\n'
    printf 'Artifacts: `%s`\n\n' "$ARTIFACT_ROOT"
    printf 'Target: `%s`, streams: `%s`, duration: `%s`, reverse: `%s`, metrics: `%s`, cos_ifindex: `%s`\n\n' \
        "$TARGET" "$N" "$DURATION" "$REVERSE" "$METRICS_URL" "$COS_IFINDEX"
    printf 'LAN generator host: `%s` (launch args `%s %s %s %s`)\n\n' \
        "$CLUSTER_LAN_HOST" "${IPERF_LAUNCH_ARG_0:-}" "${IPERF_LAUNCH_ARG_1:-}" \
        "${IPERF_LAUNCH_ARG_2:-}" "${IPERF_LAUNCH_ARG_3:-}"
    printf 'Steady-state window per sample: warmup `%s`s, final-burst `%s`s.\n\n' \
        "$WARMUP" "$FINAL_BURST"
    printf 'Equal-flow reduction additionally skips `%s`s after warmup for rolling-estimator flush.\n\n' \
        "$EQUAL_FLOW_ESTIMATOR_WINDOW_SECS"
    if [[ -n "$CLASS_FILTER" ]]; then
        printf 'Class filter: `%s`\n\n' "$CLASS_FILTER"
    fi
    printf '| Class | Port | Queue | Verdict | Mean CoV | Max CoV | Stdev CoV | Avg Mbps | Avg rate utilization | Avg Cstruct | Mean Gap | Max Gap | Starved | Per-run |\n'
    printf '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|\n'
    tail -n +2 "$SUMMARY_TSV" | while IFS=$'\t' read -r class port queue _rate _status verdict mean max stdev mbps util cstruct mean_gap max_gap starved per_run; do
        printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
            "$class" "$port" "$queue" "$verdict" "$mean" "$max" "$stdev" "$mbps" "$util" "$cstruct" "$mean_gap" "$max_gap" "$starved" "$per_run"
    done
    if [[ -f "$EQUAL_FLOW_SUMMARY_TSV" ]]; then
        printf '\n## Equal-Flow Estimator Capture\n\n'
        printf '| Class | Port | Queue | Scrapes | Target scrapes | Valid scrapes | Target per-flow bps mean | Observed bps mean | Capped bps mean | Suppressed bps mean | Loss ratio mean | Unsampled active workers max | Worker rows latest |\n'
        printf '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n'
        tail -n +2 "$EQUAL_FLOW_SUMMARY_TSV" | while IFS=$'\t' read -r class port queue _rate scrapes target_scrapes valid_scrapes target_bps observed_bps capped_bps suppressed_bps loss_ratio unsampled_max worker_count; do
            printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
                "$class" "$port" "$queue" "$scrapes" "$target_scrapes" "$valid_scrapes" "$target_bps" "$observed_bps" "$capped_bps" "$suppressed_bps" "$loss_ratio" "$unsampled_max" "$worker_count"
        done
    fi
    if capture_dataplane_enabled; then
        printf '\n## Dataplane Counter Deltas\n\n'
        printf 'VM: `%s`, status: `%s`\n\n' "$DATAPLANE_VM" "$DATAPLANE_STATUS_PATH"
        if [[ -f "$ARTIFACT_ROOT/dataplane/seg-miss-count.txt" ]]; then
            printf 'DBG SEG_MISS log lines since sweep start: `%s`\n\n' "$(tr -d '\n' < "$ARTIFACT_ROOT/dataplane/seg-miss-count.txt")"
        fi
        if [[ -f "$ARTIFACT_ROOT/dataplane/counter-delta.tsv" ]]; then
            printf '### Sweep Total\n\n'
            printf '| Metric | Before | After | Delta |\n'
            printf '|---|---:|---:|---:|\n'
            tail -n +2 "$ARTIFACT_ROOT/dataplane/counter-delta.tsv" | while IFS=$'\t' read -r metric before after delta; do
                printf '| %s | %s | %s | %s |\n' "$metric" "$before" "$after" "$delta"
            done
            printf '\n'
        fi
        if [[ -f "$DATAPLANE_SUMMARY_TSV" ]]; then
            printf '### Per-Class TX Attribution\n\n'
            printf '| Class | TX errors | Shared recycle unknown-slot | Submit drops | Pending overflow | TX ring full | ENOBUFS | Bound overflow | CoS overflow | Redirect overflow | Flow-share drops | Buffer drops | ECN marked | TX-ring stalls | Post-drain CoS drops |\n'
            printf '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n'
            tail -n +2 "$DATAPLANE_SUMMARY_TSV" | while IFS=$'\t' read -r class tx shared_unknown submit pending ring enobufs bound cos redirect flow buffer ecn stalls post_drain; do
                printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
                    "$class" "$tx" "$shared_unknown" "$submit" "$pending" "$ring" "$enobufs" "$bound" "$cos" "$redirect" "$flow" "$buffer" "$ecn" "$stalls" "$post_drain"
            done
            printf '\n'
        fi
        if [[ -f "$ARTIFACT_ROOT/dataplane/cos-queue-delta.tsv" ]]; then
            printf '### Nonzero CoS Queue Deltas\n\n'
            printf '| Ifindex | Interface | Queue | Class | Flow-share drops | Buffer drops | ECN marked | TX-ring stalls | Post-drain bytes | Shaped unconditional bytes | Post-drain CoS drops | Post-drain CoS drop bytes |\n'
            printf '|---:|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|\n'
            tail -n +2 "$ARTIFACT_ROOT/dataplane/cos-queue-delta.tsv" | while IFS=$'\t' read -r ifindex iface queue class flow buffer ecn stalls backup shaped drops drop_bytes; do
                printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
                    "$ifindex" "$iface" "$queue" "$class" "$flow" "$buffer" "$ecn" "$stalls" "$backup" "$shaped" "$drops" "$drop_bytes"
            done
            printf '\n'
        fi
    fi
} > "$SUMMARY_MD"

echo "fairness-cos-class-sweep: wrote $SUMMARY_TSV"
echo "fairness-cos-class-sweep: wrote $SUMMARY_MD"
gate_status=0
if (( missing_cos_ifindex_metrics != 0 )); then
    gate_output="COS_GATE fairness-cos-class-sweep VOID reason=cos-metrics-absent"
    gate_status=2
elif (( missing_active_flow_rows != 0 )); then
    gate_output="COS_GATE fairness-cos-class-sweep VOID reason=no-active-flow-rows-under-traffic"
    gate_status=2
else
    gate_output=$(python3 - "$SUMMARY_TSV" "$overall_status" "${#selected_classes[@]}" <<'PY'
import csv
import math
import sys

path, status, expected = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
try:
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh, delimiter="\t"))
except OSError:
    print("COS_GATE fairness-cos-class-sweep VOID reason=summary-unavailable")
    raise SystemExit(2)
if status == 2 or len(rows) != expected or not rows:
    print("COS_GATE fairness-cos-class-sweep VOID reason=summary-incomplete")
    raise SystemExit(2)
gaps = []
failed = False
for row in rows:
    if row.get("verdict") == "ERROR":
        print("COS_GATE fairness-cos-class-sweep VOID reason=error-row")
        raise SystemExit(2)
    if row.get("verdict") not in ("PASS", "FAIL"):
        print("COS_GATE fairness-cos-class-sweep VOID reason=summary-verdict-invalid")
        raise SystemExit(2)
    try:
        mean_gap = float(row["mean_gap"])
        max_gap = float(row["max_gap"])
        avg_mbps = float(row["avg_mbps"])
    except (KeyError, TypeError, ValueError):
        print("COS_GATE fairness-cos-class-sweep VOID reason=summary-metric-invalid")
        raise SystemExit(2)
    if not all(math.isfinite(value) for value in (mean_gap, max_gap, avg_mbps)):
        print("COS_GATE fairness-cos-class-sweep VOID reason=summary-metric-invalid")
        raise SystemExit(2)
    gaps.append(max_gap)
    failed |= row["verdict"] == "FAIL"
if status == 0 and not failed:
    verdict = "PASS"
elif status == 1 and failed:
    verdict = "FAIL"
else:
    print("COS_GATE fairness-cos-class-sweep VOID reason=summary-exit-disagree")
    raise SystemExit(2)
print(f"COS_GATE fairness-cos-class-sweep {verdict} reason=-- max_gap={max(gaps):.6f}")
raise SystemExit(status)
PY
)
    gate_status=$?
fi
if grep -q '^COS_GATE fairness-cos-class-sweep ' <<<"$gate_output"; then
    COS_GATE_EMITTED=1
else
    gate_output="COS_GATE fairness-cos-class-sweep VOID reason=aggregation-failed"
    gate_status=2
fi
printf '%s\n' "$gate_output"
exit "$gate_status"
