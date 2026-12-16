#!/usr/bin/env bash
# Hermetic self-test for ha-smoke-iperf-lib.sh and multi-transition HA smokes
# (#20256, #20154, #20404).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE"
WORK=$(mktemp -d "${TMP_BASE}/xpf-ha-smoke-iperf-selftest.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*" >&2; FAIL=$((FAIL + 1)); }

# shellcheck source=test/incus/ha-smoke-iperf-lib.sh
source "${SCRIPT_DIR}/ha-smoke-iperf-lib.sh"

CLUSTER_LAN_HOST="mock-lan"
failover_wait_main_iperf_result() { return 0; }
incus() {
	if [[ "$1" == "exec" && "$*" == *" cat "* ]]; then
		cat "${MOCK_CAPTURE_FILE:?}"
		return 0
	fi
	return 91
}

# ── #20256: collapse_detected MUST emit a FAIL cell in ha_smoke_iperf_verdicts ──

collapse_fixture="${WORK}/collapse.jsonl"
healthy_fixture="${WORK}/healthy.jsonl"

python3 - "$collapse_fixture" "$healthy_fixture" <<'PY'
import json, sys

def write_jsonl(path, per_sec_gbps):
    start_ts = 1700000000
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps({
            "event": "start",
            "data": {
                "timestamp": {"timesecs": start_ts, "timemillisecs": start_ts * 1000},
                "test_start": {"num_streams": 4, "duration": len(per_sec_gbps)},
            },
        }) + "\n")
        total_bytes = 0
        for sec, gbps in enumerate(per_sec_gbps):
            agg_bps = gbps * 1e9
            per_s_bps = agg_bps / 4.0
            per_s_bytes = int(per_s_bps / 8.0)
            total_bytes += int(agg_bps / 8.0)
            streams = [
                {"socket": sid, "start": float(sec), "end": float(sec + 1), "bytes": per_s_bytes, "bits_per_second": per_s_bps}
                for sid in (5, 7, 9, 11)
            ]
            f.write(json.dumps({
                "event": "interval",
                "data": {
                    "streams": streams,
                    "sum": {"start": float(sec), "end": float(sec + 1), "bytes": int(agg_bps / 8.0), "bits_per_second": agg_bps},
                },
            }) + "\n")
        avg_bps = (total_bytes * 8.0) / len(per_sec_gbps)
        f.write(json.dumps({
            "event": "end",
            "data": {
                "sum_sent": {"seconds": float(len(per_sec_gbps)), "bytes": total_bytes, "bits_per_second": avg_bps, "retransmits": 0},
                "sum_received": {"seconds": float(len(per_sec_gbps)), "bytes": total_bytes, "bits_per_second": avg_bps},
            },
        }) + "\n")

# Collapse shape: high 12 Gbps early peak, then post-transition sustained tail at 2.0 Gbps
# (above 1.0 Gbps floor, 0 zero intervals, but tail/peak = 2/12 = 0.167 < 0.35 -> collapse_detected=true!)
write_jsonl(sys.argv[1], [12.0] * 15 + [2.0] * 15)
# Healthy steady shape: steady 8.0 Gbps throughout
write_jsonl(sys.argv[2], [8.0] * 30)
PY

verdicts_collapse=$(MOCK_CAPTURE_FILE="$collapse_fixture" ha_smoke_iperf_verdicts /fixture/collapse.jsonl 30 4 1 10 20)
if grep -q '^PASS iperf3 throughput:' <<<"$verdicts_collapse" &&
	grep -q '^FAIL iperf3 interval collapse detected:' <<<"$verdicts_collapse"; then
	ok "#20256 ha_smoke_iperf_verdicts FAILs sustained tail/peak collapse even when avg_gbps passes and zero-intervals=0"
else
	bad "#20256 collapse fixture did not emit FAIL collapse cell: $verdicts_collapse"
fi

verdicts_healthy=$(MOCK_CAPTURE_FILE="$healthy_fixture" ha_smoke_iperf_verdicts /fixture/healthy.jsonl 30 4 1 10 20)
if grep -q '^PASS iperf3 interval collapse not detected$' <<<"$verdicts_healthy" &&
	! grep -q '^FAIL ' <<<"$verdicts_healthy"; then
	ok "#20256 healthy steady capture passes collapse check with zero FAIL cells"
else
	bad "#20256 healthy steady capture unexpected: $verdicts_healthy"
fi

echo "----------------------------------------"
echo "ha-smoke-iperf selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
