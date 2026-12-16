#!/usr/bin/env bash
# #1630 Gate 1 — small-four-alone CoS A/B.
#
# Per docs/fairness-regimes.md (#1630/#20585):
# - Verifies CoS is actually configured on the measured egress interface
#   (VOID reason=cos-not-configured if absent, matching
#   fairness-cos-class-sweep.sh).
# - Default MODE=solo runs each of the small four exact classes
#   (100m/1g/3g/6g, ports 5201-5204) one class at a time; MODE=parallel
#   (--parallel) runs all four concurrently for diagnostic comparison.
# - Gated pass/fail bar (solo + v4): 100m and 1g must each reach >= 95%
#   of their configured shape; 3g and 6g (and parallel / v6 runs) are
#   reported for the record (documented mid-rate transport-physics floor).
# - Exact-class ceiling (all four classes, all modes): every exact class
#   must stay <= MAX_SHAPE_PCT (default 115%) so an unshaped class cannot
#   silently pass.
#
# Usage:
#   ./test/incus/cos-gate1-small-four-alone.sh [--solo|--parallel] [push|reverse] [v4|v6]
#
# Expects the loss userspace cluster deployed + cos-iperf-config.set
# applied (includes oversubscription-policy guarantee-rate 0.7).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# #13070 (D10-15): ports/classes/shapes come from the shared CoS schedule
# library instead of script-local copies of cos-iperf-config.set.
# shellcheck source=cos-apply-lib.sh
source "${SCRIPT_DIR}/cos-apply-lib.sh"
# shellcheck source=active-fw.sh
source "${SCRIPT_DIR}/active-fw.sh"
# shellcheck source=cluster-env.sh
source "${SCRIPT_DIR}/cluster-env.sh"

MODE="${MODE:-solo}"
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --solo) MODE="solo"; shift ;;
    --parallel) MODE="parallel"; shift ;;
    --) shift; break ;;
    *) echo "cos-gate1-small-four-alone: unknown flag: $1" >&2; exit 2 ;;
  esac
done

DIRECTION="${1:-push}"
AF="${2:-v4}"
DURATION="${DURATION:-20}"
STREAMS="${STREAMS:-12}"
MAX_SHAPE_PCT="${MAX_SHAPE_PCT:-115.0}"
TARGET_V4="${TARGET_V4:-$IPERF_TARGET4}"
TARGET_V6="${TARGET_V6:-$IPERF_TARGET6}"
HOST="${HOST:-$CLUSTER_LAN_HOST}"
DATAPLANE_VM="${DATAPLANE_VM:-}"
read -r -a DATAPLANE_VM_CANDIDATES <<< "${DATAPLANE_VM_CANDIDATES:-$FW0 $FW1}"
DATAPLANE_STATUS_PATH="${DATAPLANE_STATUS_PATH:-/run/xpf/userspace-dp.json}"
COS_IFACE="${COS_IFACE:-}"
ART="${ART:-/tmp/cos-gate1-$(date +%s)}"
COS_GATE_EMITTED=0
cos_gate_void() {
  local reason=$1
  printf 'COS_GATE cos-gate1-small-four-alone VOID reason=%s\n' "$reason"
  COS_GATE_EMITTED=1
}
cos_gate_exit() {
  local status=$?
  trap - EXIT
  if [[ "$COS_GATE_EMITTED" != "1" ]]; then
    local reason=harness-aborted
    ((status == 0)) && reason=harness-incomplete
    printf 'COS_GATE cos-gate1-small-four-alone VOID reason=%s\n' "$reason"
  fi
  exit "$status"
}
trap cos_gate_exit EXIT
if [[ "${COS_GATE_SELFTEST:-0}" == "1" ]]; then
  echo "COS_GATE cos-gate1-small-four-alone PASS reason=-- min_shape_pct=95"
  COS_GATE_EMITTED=1
  exit 0
fi

case "$MODE" in
  solo|parallel) ;;
  *)
    echo "cos-gate1-small-four-alone: invalid MODE '$MODE' (expected solo or parallel)" >&2
    cos_gate_void invalid-mode
    exit 2
    ;;
esac

TARGET="$TARGET_V4"
[ "$AF" = "v6" ] && TARGET="$TARGET_V6"

# The small four exact classes: 100m/1g/3g/6g (#13070 / D10-15 — derived
# from the canonical grid, was a hand-listed copy).
declare -a PORTS=("${COS_SCHEDULE_PORTS[@]:1:4}")
REV_FLAG=""
[ "$DIRECTION" = "reverse" ] && REV_FLAG="-R"

# #20585: fail closed (VOID reason=cos-not-configured) if the measured egress
# interface on the active primary has no CoS scheduler-map/shaping-rate.
resolved_cos_iface="${COS_IFACE:-$(cos_default_iface "$REV_FLAG")}"
if [[ -z "$DATAPLANE_VM" ]]; then
  if ! DATAPLANE_VM="$(active_fw_detect "${DATAPLANE_VM_CANDIDATES[@]}")"; then
    echo "cos-gate1-small-four-alone: unable to detect active primary firewall (tried: ${DATAPLANE_VM_CANDIDATES[*]}); set DATAPLANE_VM explicitly" >&2
    cos_gate_void active-primary-unavailable
    exit 2
  fi
fi
resolve_rc=0
resolved_ifindex="$(cos_resolve_ifindex --require-cos "$DATAPLANE_VM" "$resolved_cos_iface" "$DATAPLANE_STATUS_PATH")" || resolve_rc=$?
if [[ "$resolve_rc" -eq 3 ]]; then
  echo "cos-gate1-small-four-alone: interface $resolved_cos_iface on $DATAPLANE_VM has no CoS scheduler-map/shaping-rate configured in $DATAPLANE_STATUS_PATH" >&2
  cos_gate_void cos-not-configured
  exit 2
elif [[ "$resolve_rc" -ne 0 ]] || ! cos_ifindex_validate "$resolved_ifindex"; then
  echo "cos-gate1-small-four-alone: unable to resolve configured CoS ifindex for $resolved_cos_iface from $DATAPLANE_VM:$DATAPLANE_STATUS_PATH" >&2
  cos_gate_void cos-ifindex-unresolved
  exit 2
fi

mkdir -p "$ART"
printf 'mode=%s\ntarget=%s\ntarget_v4=%s\nlan_generator=%s\ndataplane_vm=%s\ncos_iface=%s\ncos_ifindex=%s\n' \
  "$MODE" "$TARGET" "$TARGET_V4" "$HOST" "$DATAPLANE_VM" "$resolved_cos_iface" "$resolved_ifindex" \
  > "$ART/measurement-environment.txt"
echo "#1630 Gate1 small-four-alone: mode=$MODE dir=$DIRECTION af=$AF target=$TARGET dur=${DURATION}s streams=$STREAMS art=$ART"

run_port() {
  local port=$1
  local rc=0
  incus_exec "$HOST" iperf3 -c "$TARGET" -P "$STREAMS" -t "$DURATION" -p "$port" $REV_FLAG --json \
    > "$ART/g1_${port}.json" 2>"$ART/g1_${port}.err" || rc=$?
  echo "$rc" > "$ART/g1_${port}.rc"
}

if [[ "$MODE" == "solo" ]]; then
  for port in "${PORTS[@]}"; do
    run_port "$port"
  done
else
  declare -a PIDS=()
  for port in "${PORTS[@]}"; do
    ( run_port "$port" ) &
    PIDS+=($!)
  done
  for pid in "${PIDS[@]}"; do wait "$pid"; done
fi

reducer_rc=0
reducer_output=$(python3 - "$ART" "$DIRECTION" "$AF" "$SCRIPT_DIR" "$MODE" "$MAX_SHAPE_PCT" <<'PYEOF'
import json, math, os, sys
art, direction, af, script_dir, mode = sys.argv[1:6]
try:
    max_shape_pct = float(sys.argv[6])
except ValueError:
    print("COS_GATE cos-gate1-small-four-alone VOID reason=invalid-threshold")
    sys.exit(2)
if not math.isfinite(max_shape_pct) or max_shape_pct <= 95.0:
    print("COS_GATE cos-gate1-small-four-alone VOID reason=invalid-threshold")
    sys.exit(2)
# #13070 (D10-15): ports/classes/shapes are DERIVED from the fixture via
# cos_fixture_spec (this heredoc used to carry its own copy of the grid).
sys.path.insert(0, script_dir)
from cos_fixture_spec import canonical_cos_schedule
schedule = canonical_cos_schedule()
ports = sorted(p for p in schedule if 5201 <= p <= 5204)
# #20585: per docs/fairness-regimes.md (#1630), 100m (5201) and 1g (5202)
# SOLO on v4 are the >=95% pass/fail bar; 3g/6g and parallel/v6 are reported
# for the record while ALL four exact classes must stay <= max_shape_pct.
small_bar_ports = {5201, 5202}
floor_gated_ports = small_bar_ports if (mode == "solo" and af == "v4") else set()
names = {p: schedule[p]["forwarding_class"] for p in ports}
shape = {p: schedule[p]["cap_bps"] / 1e9 for p in ports}
rows = []
all_pass = True
invalid = False
measured_pct = {}
for p in ports:
    rcf = os.path.join(art, f"g1_{p}.rc")
    try:
        rc = int(open(rcf).read().strip())
    except Exception:
        invalid = True
        rows.append((p, names[p], shape[p], None, None, "VOID missing or invalid generator rc"))
        continue
    if rc != 0:
        invalid = True
        rows.append((p, names[p], shape[p], None, None, f"VOID generator rc={rc}"))
        continue
    f = os.path.join(art, f"g1_{p}.json")
    try:
        with open(f) as fh:
            d = json.load(fh)
        sr = d.get("end", {}).get("sum_received") or {}
        ss = d.get("end", {}).get("sum_sent") or {}
        raw_bps = sr.get("bits_per_second", ss.get("bits_per_second"))
        if d.get("error") or isinstance(raw_bps, bool) or not isinstance(raw_bps, (int, float)) or not math.isfinite(raw_bps) or raw_bps < 0:
            raise ValueError("iperf result has no valid receiver measurement")
        recv = raw_bps / 1e9
    except Exception as e:
        invalid = True
        rows.append((p, names[p], shape[p], None, None, f"VOID {e}"))
        continue
    pct = recv / shape[p] * 100.0
    measured_pct[p] = pct
    if pct > max_shape_pct:
        all_pass = False
        verdict = f"FAIL (exceeds {max_shape_pct:.0f}% exact cap)"
    elif p in floor_gated_ports:
        ok = pct >= 95.0
        all_pass = all_pass and ok
        verdict = "PASS" if ok else "FAIL"
    else:
        verdict = "INFO"
    rows.append((p, names[p], shape[p], round(recv, 3), round(pct, 1), verdict))
print(f"\n#1630 Gate1 ({mode}/{direction}/{af})")
print(f"{'port':<6}{'class':<14}{'shape':>7}{'recv_G':>8}{'%shape':>8}  verdict")
for p, n, sh, recv, pct, v in rows:
    if recv is None:
        print(f"{p:<6}{n:<14}{sh:>6.2f}G {v}")
    else:
        print(f"{p:<6}{n:<14}{sh:>6.2f}G {recv:>7.2f}G {pct:>7.1f}%  {v}")
if invalid or len(measured_pct) != len(ports):
    print("COS_GATE cos-gate1-small-four-alone VOID reason=generator-evidence-invalid")
    sys.exit(2)
bar_values = [measured_pct[p] for p in sorted(small_bar_ports)]
min_shape_pct = min(bar_values)
if all_pass:
    print(f"COS_GATE cos-gate1-small-four-alone PASS reason=-- min_shape_pct={min_shape_pct:.1f}")
    sys.exit(0)
print(f"COS_GATE cos-gate1-small-four-alone FAIL reason=-- min_shape_pct={min_shape_pct:.1f}")
sys.exit(1)
PYEOF
) || reducer_rc=$?
if grep -q '^COS_GATE cos-gate1-small-four-alone ' <<<"$reducer_output"; then
  COS_GATE_EMITTED=1
fi
printf '%s\n' "$reducer_output"
exit "$reducer_rc"
