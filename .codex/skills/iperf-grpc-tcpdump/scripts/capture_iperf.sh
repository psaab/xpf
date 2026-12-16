#!/usr/bin/env bash

usage() {
  cat <<'EOF'
Usage: capture_iperf.sh --family 4|6 [options]

Options:
  --family 4|6              Address family to test. Required.
  --parallel N              iperf3 parallel streams. Default: 1
  --duration SEC            iperf3 duration / server capture duration. Default: 5
  --cport PORT              Optional fixed client port for iperf3.
  --target IP               Override target. Default: IPERF_TARGET4 or IPERF_TARGET6 from the cluster env
  --bpf-filter EXPR         Capture filter. Default: port 5201
  --artifact-dir DIR        Output directory. Default: /tmp/iperf-grpc-tcpdump-<timestamp>
  --capture-server HOST:PORT
                            gRPC endpoint. Default on loss family 6: 172.16.80.200:50051; other clusters/family 4 capture on the target instance.
  --capture-interface IFACE Capture interface (gRPC server or target instance). Default: eth0
  --target-instance VM      Target capture instance. Default: MOUSE_TARGET_NAME from the cluster env
  --client INSTANCE         Client instance. Default: CLUSTER_LAN_HOST_NAME from the cluster env
  --fw0 INSTANCE            Firewall node0 instance. Default: FW0_NAME from the cluster env
  --fw1 INSTANCE            Firewall node1 instance. Default: FW1_NAME from the cluster env
  --project NAME            Incus project/prefix. Default: INCUS_REMOTE from the cluster env (fallback: loss)
  --help                    Show this help.
EOF
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

# data_rg_primary_verdict <show-chassis-cluster-status-output>
#
# Classify a node's data-plane redundancy-group ownership (RG >= 1) from
# `show chassis cluster status`. Control RG0 is intentionally ignored for
# active-firewall eligibility (#19560: fw0 can hold RG0 while fw1 owns RG1/RG2).
#
# Prints exactly one line:
#   PRIMARY         <msg>   local node is primary in EVERY data RG (RG >= 1)
#                           and no peer row also reports primary in a data RG
#   PARTIAL-PRIMARY <msg>   local node is primary in SOME (not all) data RGs
#   STANDBY         <msg>   local node has valid non-primary rows in ALL data RGs
#   INVALID         <msg>   reachable output empty, malformed, incomplete,
#                           invalid state token, RG0-only, or dual-primary
data_rg_primary_verdict() {
  local status="${1-}"
  if [[ -z "${status//[[:space:]]/}" ]]; then
    printf 'INVALID %s\n' "cluster status was empty from reachable node"
    return 0
  fi
  awk '
  function is_valid_state(s) {
    return (s == "primary" || s == "secondary" || s == "secondary-hold" || s == "lost" || s == "disabled")
  }
  {
    line = $0
    sub(/\r$/, "", line)
    sub(/^[ \t]+/, "", line)
    sub(/[ \t]+$/, "", line)
    if (line == "") next
    low = tolower(line)

    if (low ~ /^node name:/) {
      n = split(line, f, /[ \t]+/)
      if (n == 3 && tolower(f[3]) ~ /^node[0-9]+$/) {
        tok = tolower(f[3])
        if (local != "" && local != tok) {
          bad_local++
        } else {
          local = tok
        }
      } else {
        bad_local++
      }
      next
    }

    if (low ~ /^redundancy group:/) {
      n = split(line, f, /[ \t]+/)
      rg_tok = (n >= 3 ? f[3] : "")
      sub(/,$/, "", rg_tok)
      if (rg_tok ~ /^[0-9]+$/) {
        rg_id = rg_tok + 0
        if (rg_id in seen_rg) {
          dup_rg++
          in_rg = 0
        } else {
          seen_rg[rg_id] = 1
          cur = rg_id
          in_rg = 1
          if (rg_id >= 1) {
            data_order[++data_nrg] = rg_id
          }
        }
      } else {
        in_rg = 0
        malformed++
      }
      next
    }

    n = split(line, f, /[ \t]+/)
    if (n >= 1 && tolower(f[1]) ~ /^node[0-9]+$/) {
      if (!in_rg) {
        stray++
      } else if (n < 3 || f[2] !~ /^[0-9]+$/) {
        malformed++
      } else {
        row_node = tolower(f[1])
        row_state = tolower(f[3])
        if (!is_valid_state(row_state)) {
          bad_state++
        } else if (local != "" && row_node == local) {
          if (saw_local[cur]) {
            dup_row++
          } else {
            saw_local[cur] = 1
            state[cur] = row_state
          }
        } else if (row_state == "primary") {
          peer_primary[cur] = 1
        }
      }
    }
  }
  END {
    if (bad_local > 0) {
      printf "INVALID %s\n", "malformed or conflicting Node name header in cluster status"
      exit 0
    }
    if (local == "") {
      printf "INVALID %s\n", "no Node name header in cluster status"
      exit 0
    }
    if (malformed > 0) {
      printf "INVALID %s\n", "status contains " malformed " malformed Redundancy group header or node row"
      exit 0
    }
    if (bad_state > 0) {
      printf "INVALID %s\n", "status contains " bad_state " invalid cluster state token(s)"
      exit 0
    }
    if (dup_rg > 0) {
      printf "INVALID %s\n", "status contains " dup_rg " duplicate Redundancy group block(s)"
      exit 0
    }
    if (dup_row > 0) {
      printf "INVALID %s\n", "status contains " dup_row " duplicate row(s) for " local
      exit 0
    }
    if (stray > 0) {
      printf "INVALID %s\n", "status contains " stray " node row(s) outside any Redundancy group block"
      exit 0
    }
    if (data_nrg == 0) {
      printf "INVALID %s\n", "status for " local " contains no data redundancy groups (RG >= 1)"
      exit 0
    }

    seen_local_data = 0
    primary_count = 0
    summary = ""
    not_primary = ""
    missing = ""
    dual_primary = ""
    for (i = 1; i <= data_nrg; i++) {
      rg = data_order[i]
      if (!saw_local[rg]) {
        summary = summary sprintf("%srg%d=<no row>", (summary == "" ? "" : " "), rg)
        missing = missing sprintf("%srg%d", (missing == "" ? "" : ","), rg)
        continue
      }
      seen_local_data++
      summary = summary sprintf("%srg%d=%s", (summary == "" ? "" : " "), rg, state[rg])
      if (state[rg] == "primary") {
        primary_count++
        if (peer_primary[rg]) {
          dual_primary = dual_primary sprintf("%srg%d", (dual_primary == "" ? "" : ","), rg)
        }
      } else {
        not_primary = not_primary sprintf("%srg%d", (not_primary == "" ? "" : ","), rg)
      }
    }

    if (seen_local_data == 0) {
      printf "INVALID %s\n", "status has " data_nrg " data redundancy group(s) but no row for " local " in any of them"
      exit 0
    }
    if (missing != "") {
      printf "INVALID %s\n", local " is missing local row in data redundancy group(s) " missing " (" summary ")"
      exit 0
    }
    if (dual_primary != "") {
      printf "INVALID %s\n", local " reports dual-primary with peer in data redundancy group(s) " dual_primary " (" summary ")"
      exit 0
    }
    if (primary_count == data_nrg) {
      printf "PRIMARY %s\n", local " is primary for all data redundancy groups (" summary ")"
      exit 0
    }
    if (primary_count > 0) {
      printf "PARTIAL-PRIMARY %s\n", local " owns only some data redundancy groups; not primary for " not_primary " (" summary ")"
      exit 0
    }
    printf "STANDBY %s\n", local " is not primary for any data redundancy group (" summary ")"
  }
  ' <<<"$status"
}

vm_data_rg_verdict() {
  local project="$1"
  local vm="$2"
  local probe_timeout="${STATUS_PROBE_TIMEOUT:-10}"
  local output rc
  if output=$(timeout "$probe_timeout" incus exec "${project}:${vm}" -- cli -c "show chassis cluster status" </dev/null 2>/dev/null); then
    data_rg_primary_verdict "$output"
    return 0
  else
    rc=$?
    if [[ "$rc" -eq 124 ]]; then
      printf 'UNREACHABLE %s\n' "timed out after ${probe_timeout}s querying cluster status on ${project}:${vm}"
    else
      printf 'UNREACHABLE %s\n' "failed to query cluster status on ${project}:${vm} (rc=${rc})"
    fi
    return 0
  fi
}

select_active_fw_from_verdicts() {
  local fw0="$1" v0="$2" fw1="$3" v1="$4"
  local w0="${v0%% *}" w1="${v1%% *}"

  if [[ "$w0" == "INVALID" || "$w1" == "INVALID" ]]; then
    echo "ambiguous active firewall (invalid cluster status from reachable node): ${fw0}: ${v0} | ${fw1}: ${v1}" >&2
    return 1
  fi
  if [[ "$w0" == "PRIMARY" && "$w1" == "PRIMARY" ]]; then
    echo "ambiguous active firewall (split-brain: both nodes claim all data RGs): ${fw0}: ${v0} | ${fw1}: ${v1}" >&2
    return 1
  fi
  if [[ "$w0" == "PRIMARY" && "$w1" == "PARTIAL-PRIMARY" ]]; then
    echo "ambiguous active firewall (partial split-brain: ${fw1} also claims data RG ownership): ${fw0}: ${v0} | ${fw1}: ${v1}" >&2
    return 1
  fi
  if [[ "$w1" == "PRIMARY" && "$w0" == "PARTIAL-PRIMARY" ]]; then
    echo "ambiguous active firewall (partial split-brain: ${fw0} also claims data RG ownership): ${fw0}: ${v0} | ${fw1}: ${v1}" >&2
    return 1
  fi
  if [[ "$w0" == "PRIMARY" && ( "$w1" == "STANDBY" || "$w1" == "UNREACHABLE" ) ]]; then
    printf '%s\n' "$fw0"
    return 0
  fi
  if [[ "$w1" == "PRIMARY" && ( "$w0" == "STANDBY" || "$w0" == "UNREACHABLE" ) ]]; then
    printf '%s\n' "$fw1"
    return 0
  fi
  if [[ "$w0" == "PARTIAL-PRIMARY" || "$w1" == "PARTIAL-PRIMARY" ]]; then
    echo "ambiguous active firewall (split data-RG ownership across nodes): ${fw0}: ${v0} | ${fw1}: ${v1}" >&2
    return 1
  fi
  echo "no active data-RG primary firewall found: ${fw0}: ${v0} | ${fw1}: ${v1}" >&2
  return 1
}

detect_active_fw() {
  local project="$1" fw0="$2" fw1="$3"
  local v0 v1
  v0=$(vm_data_rg_verdict "$project" "$fw0")
  v1=$(vm_data_rg_verdict "$project" "$fw1")
  select_active_fw_from_verdicts "$fw0" "$v0" "$fw1" "$v1"
}

fw_ifaces() {
  local fw="$1"
  case "$fw" in
    *fw0) printf 'ge-0-0-1 ge-0-0-2\n' ;;
    *fw1) printf 'ge-7-0-1 ge-7-0-2\n' ;;
    *)
      echo "unknown firewall naming for $fw" >&2
      return 1
      ;;
  esac
}

json_summary() {
  local json="$1"
  python3 - "$json" <<'PY'
import json, sys
path = sys.argv[1]
with open(path) as f:
    data = json.load(f)
err = data.get("error")
if err:
    print(f"error={err}")
    sys.exit(0)
end = data.get("end", {})
sent = (((end.get("sum_sent") or {}).get("bits_per_second")) or 0.0) / 1e9
retr = (end.get("sum_sent") or {}).get("retransmits")
intervals = []
for interval in data.get("intervals", []):
    summary = interval.get("sum", {})
    bps = (summary.get("bits_per_second") or 0.0) / 1e9
    intervals.append(bps)
print(f"throughput_gbps={sent:.3f}")
print(f"retransmits={retr}")
if intervals:
    print("interval_gbps=" + ",".join(f"{v:.3f}" for v in intervals))
    print(f"peak_interval_gbps={max(intervals):.3f}")
    print(f"tail_interval_gbps={intervals[-1]:.3f}")
PY
}

main() {
local script_dir project_root
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_root="$(cd "${script_dir}/../../../.." && pwd)"
# shellcheck source=test/incus/cluster-env.sh
source "${project_root}/test/incus/cluster-env.sh"

FAMILY=""
PARALLEL=1
DURATION=5
CPORT=""
TARGET=""
BPF_FILTER="port 5201"
ARTIFACT_DIR=""
CAPTURE_SERVER=""
CAPTURE_INTERFACE="eth0"
ENV_PROJECT="${INCUS_REMOTE:-loss}"
CLIENT_VM="${CLUSTER_LAN_HOST_NAME:-cluster-userspace-host}"
FW0_VM="${FW0_NAME:-xpf-userspace-fw0}"
FW1_VM="${FW1_NAME:-xpf-userspace-fw1}"
PROJECT="$ENV_PROJECT"
TARGET_VM="${MOUSE_TARGET_NAME:-xpf-mouse-target}"
PROJECT_SET=0
CLIENT_SET=0
FW0_SET=0
FW1_SET=0
TARGET_SET=0
TARGET_VM_SET=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --family) FAMILY="${2:-}"; shift 2 ;;
    --parallel) PARALLEL="${2:-}"; shift 2 ;;
    --duration) DURATION="${2:-}"; shift 2 ;;
    --cport) CPORT="${2:-}"; shift 2 ;;
    --target) TARGET="${2:-}"; TARGET_SET=1; shift 2 ;;
    --bpf-filter) BPF_FILTER="${2:-}"; shift 2 ;;
    --artifact-dir) ARTIFACT_DIR="${2:-}"; shift 2 ;;
    --capture-server) CAPTURE_SERVER="${2:-}"; shift 2 ;;
    --capture-interface) CAPTURE_INTERFACE="${2:-}"; shift 2 ;;
    --client) CLIENT_VM="${2:-}"; CLIENT_SET=1; shift 2 ;;
    --fw0) FW0_VM="${2:-}"; FW0_SET=1; shift 2 ;;
    --target-instance) TARGET_VM="${2:-}"; TARGET_VM_SET=1; shift 2 ;;
    --fw1) FW1_VM="${2:-}"; FW1_SET=1; shift 2 ;;
    --project) PROJECT="${2:-}"; PROJECT_SET=1; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

[[ "$FAMILY" == "4" || "$FAMILY" == "6" ]] || {
  echo "--family 4|6 is required" >&2
  usage >&2
  exit 2
}

if [[ "$PROJECT_SET" == "1" && -n "${INCUS_REMOTE:-}" && "$PROJECT" != "$INCUS_REMOTE" ]]; then
  USE_TARGET_CAPTURE_CHECK=0
  if [[ "$FAMILY" == "4" || ( -z "$CAPTURE_SERVER" && "$PROJECT" != "loss" ) ]]; then
    USE_TARGET_CAPTURE_CHECK=1
  fi
  if [[ "$FW0_SET" != "1" || "$FW1_SET" != "1" || "$CLIENT_SET" != "1" || "$TARGET_SET" != "1" || ( "$USE_TARGET_CAPTURE_CHECK" == "1" && "$TARGET_VM_SET" != "1" ) ]]; then
    echo "conflicting --project '${PROJECT}' with sourced cluster env remote '${INCUS_REMOTE}' (BPFRX_CLUSTER_ENV=${BPFRX_CLUSTER_ENV:-default}): set matching BPFRX_CLUSTER_ENV or pass explicit --fw0/--fw1/--client/--target/--target-instance overrides" >&2
    exit 2
  fi
fi

require_cmd incus
require_cmd iperf3
require_cmd python3
require_cmd timeout

if [[ -z "$TARGET" ]]; then
  if [[ "$FAMILY" == "4" ]]; then
    TARGET="$IPERF_TARGET4"
  else
    TARGET="$IPERF_TARGET6"
  fi
fi
if [[ "$FAMILY" == "6" && -z "$CAPTURE_SERVER" && "$PROJECT" == "loss" ]]; then
  CAPTURE_SERVER="172.16.80.200:50051"
fi
USE_TARGET_CAPTURE=0
if [[ "$FAMILY" == "4" || -z "$CAPTURE_SERVER" ]]; then
  USE_TARGET_CAPTURE=1
fi
[[ -z "$CAPTURE_SERVER" ]] || require_cmd grpcurl

ACTIVE_FW=$(detect_active_fw "$PROJECT" "$FW0_VM" "$FW1_VM") || {
  echo "failed to detect active firewall" >&2
  exit 1
}
read -r FW_LAN_IF FW_WAN_IF < <(fw_ifaces "$ACTIVE_FW")

if [[ -z "$ARTIFACT_DIR" ]]; then
  ARTIFACT_DIR="/tmp/iperf-grpc-tcpdump-$(date +%Y%m%d-%H%M%S)-v${FAMILY}"
fi
mkdir -p "$ARTIFACT_DIR"

FW_STATS_BEFORE="$ARTIFACT_DIR/fw-stats-before.txt"
FW_STATS_AFTER="$ARTIFACT_DIR/fw-stats-after.txt"
FW_LAN_OUT="$ARTIFACT_DIR/fw-lan.txt"
FW_WAN_OUT="$ARTIFACT_DIR/fw-wan.txt"
SERVER_OUT="$ARTIFACT_DIR/server-grpc.txt"
TARGET_OUT="$ARTIFACT_DIR/target-tcpdump.txt"
IPERF_JSON="$ARTIFACT_DIR/iperf.json"
SUMMARY="$ARTIFACT_DIR/summary.txt"

cleanup() {
  local pids=("${CAP_PID:-}" "${TARGET_PID:-}" "${LAN_PID:-}" "${WAN_PID:-}")
  for pid in "${pids[@]}"; do
    [[ -n "$pid" ]] || continue
    kill "$pid" 2>/dev/null || true
  done
}

wait_bg() {
  # Guarded wait: capture lanes skipped for the other family never set a PID.
  local pid="${1:-}"
  [[ -n "$pid" ]] || return 0
  wait "$pid" || true
}

trap cleanup EXIT

incus exec "${PROJECT}:${ACTIVE_FW}" -- cli -c 'show chassis cluster data-plane statistics' </dev/null >"$FW_STATS_BEFORE"

if [[ -n "$CAPTURE_SERVER" ]]; then
  (
    timeout "$((DURATION + 5))" grpcurl -insecure -d "{
      \"bpf_filter\": \"${BPF_FILTER//\"/\\\"}\",
      \"interface\": \"${CAPTURE_INTERFACE}\",
      \"duration_seconds\": ${DURATION},
      \"text_output\": true,
      \"no_resolve\": true,
      \"verbosity\": 1
    }" "${CAPTURE_SERVER}" capture.CaptureService/StartCapture
  ) >"$SERVER_OUT" 2>&1 &
  CAP_PID=$!
else
  printf 'not started: target-side capture is in target-tcpdump.txt\n' >"$SERVER_OUT"
fi

if [[ "$USE_TARGET_CAPTURE" == "1" ]]; then
  if ! incus exec "${PROJECT}:${TARGET_VM}" -- sh -c 'command -v tcpdump >/dev/null 2>&1' </dev/null; then
    echo "target capture requires tcpdump on ${PROJECT}:${TARGET_VM}" >&2
    exit 1
  fi
  TARGET_FILTER="(${BPF_FILTER}) and host ${TARGET} and tcp port 5201"
  (
    incus exec "${PROJECT}:${TARGET_VM}" -- timeout "$((DURATION + 2))" \
      tcpdump -ni "${CAPTURE_INTERFACE}" -nn -tttt "$TARGET_FILTER" </dev/null
  ) >"$TARGET_OUT" 2>&1 &
  TARGET_PID=$!
  TARGET_CAPTURE_READY=0
  for _ in {1..40}; do
    if grep -Eq '^(tcpdump: )?listening on ' "$TARGET_OUT"; then
      TARGET_CAPTURE_READY=1
      break
    fi
    kill -0 "$TARGET_PID" 2>/dev/null || break
    sleep 0.25
  done
  if [[ "$TARGET_CAPTURE_READY" != "1" ]]; then
    echo "target tcpdump did not confirm capture readiness on ${PROJECT}:${TARGET_VM}" >&2
    exit 1
  fi
else
  printf 'not started: gRPC target capture is in server-grpc.txt\n' >"$TARGET_OUT"
fi

(
  incus exec "${PROJECT}:${ACTIVE_FW}" -- sh -lc "timeout $((DURATION + 2)) tcpdump -ni ${FW_LAN_IF} '${BPF_FILTER}' -nn -tttt" </dev/null
) >"$FW_LAN_OUT" 2>&1 &
LAN_PID=$!

(
  incus exec "${PROJECT}:${ACTIVE_FW}" -- sh -lc "timeout $((DURATION + 2)) tcpdump -ni ${FW_WAN_IF} '${BPF_FILTER}' -nn -tttt" </dev/null
) >"$FW_WAN_OUT" 2>&1 &
WAN_PID=$!
sleep 1

IPERF_CMD=(iperf3 "-c" "$TARGET" "-P" "$PARALLEL" "-t" "$DURATION" "-J")
if [[ "$FAMILY" == "6" ]]; then
  IPERF_CMD=("${IPERF_CMD[@]:0:1}" "-6" "${IPERF_CMD[@]:1}")
fi
if [[ -n "$CPORT" ]]; then
  IPERF_CMD+=("--cport" "$CPORT")
fi

if ! incus exec "${PROJECT}:${CLIENT_VM}" -- "${IPERF_CMD[@]}" </dev/null >"$IPERF_JSON" 2>&1; then
  true
fi

wait_bg "${CAP_PID:-}"
wait_bg "${TARGET_PID:-}"
wait_bg "$LAN_PID"
wait_bg "$WAN_PID"

incus exec "${PROJECT}:${ACTIVE_FW}" -- cli -c 'show chassis cluster data-plane statistics' </dev/null >"$FW_STATS_AFTER"

if [[ "$USE_TARGET_CAPTURE" == "1" ]]; then
  WIRE_CAPTURE="target-tcpdump.txt"
else
  WIRE_CAPTURE="server-grpc.txt"
fi

{
  echo "artifacts=$ARTIFACT_DIR"
  echo "project=$PROJECT"
  echo "active_firewall=$ACTIVE_FW"
  echo "active_firewall_ref=${PROJECT}:${ACTIVE_FW}"
  echo "firewall_lan_if=$FW_LAN_IF"
  echo "firewall_wan_if=$FW_WAN_IF"
  echo "firewall_tcpdump_note=fw-lan.txt/fw-wan.txt are in-VM tcpdump and blind to AF_XDP fast-path flows (#16111); empty files do not prove the flow was absent - use ${WIRE_CAPTURE} plus fw-stats deltas"
  echo "client=${PROJECT}:${CLIENT_VM}"
  echo "target_instance=${PROJECT}:${TARGET_VM}"
  echo "target=$TARGET"
  [[ -n "$CAPTURE_SERVER" ]] && echo "capture_server=$CAPTURE_SERVER"
  echo "family=$FAMILY"
  echo "parallel=$PARALLEL"
  echo "duration=$DURATION"
  [[ -n "$CPORT" ]] && echo "cport=$CPORT"
  json_summary "$IPERF_JSON"
} | tee "$SUMMARY"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  main "$@"
fi
