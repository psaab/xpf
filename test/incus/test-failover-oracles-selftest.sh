#!/usr/bin/env bash
# Hermetic self-test for test-failover.sh oracles and teardown hygiene
# (#20252, #20581, #20582).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TF="${SCRIPT_DIR}/test-failover.sh"

TMP_BASE="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_BASE"
WORK=$(mktemp -d "${TMP_BASE}/xpf-test-failover-oracles-selftest.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*" >&2; FAIL=$((FAIL + 1)); }

tf_fn() {
	awk -v fn="$1" '$0 ~ "^" fn "\\(\\) \\{" { f=1 } f { print } f && /^\}$/ { exit }' "$TF"
}

# ── #20252: RG0/RG2 failback oracle requires BOTH nodes' views and rejects dual-primary ──

rg02_src=$(tf_fn ha_run_rg02_failback)
[[ -n "$rg02_src" ]] || { bad "could not extract ha_run_rg02_failback from test-failover.sh"; exit 1; }

run_20252_case() {
	local name="$1" fw0_out="$2" fw1_out="$3"
	local out
	out=$(
		exec 2>&1
		PASS=0; FAIL=0; ERRORS=()
		info() { :; }
		fail() { echo "FAIL_CELL: $*"; FAIL=$((FAIL + 1)); }
		rg_ownership_diagnosis() { echo "DIAG RG$1"; }
		ha_planned_reply_note() { :; }
		sleep() { :; }
		date() {
			if [[ "${1:-}" == "+%s.%N" ]]; then
				echo "1700000010.000000000"
			else
				local c
				c=$(cat "$WORK/20252-${name}.clk" 2>/dev/null || echo 0)
				c=$((c + 1))
				echo "$c" >"$WORK/20252-${name}.clk"
				echo "$c"
			fi
		}
		incus() {
			local inst="$2"
			case "$*" in
			*"request chassis cluster failover redundancy-group"*) echo "Manual failover triggered" ;;
			*"show chassis cluster status"*)
				if [[ "$inst" == "fw0" ]]; then
					printf '%s\n' "$fw0_out"
				else
					printf '%s\n' "$fw1_out"
				fi
				;;
			esac
		}
		FW0=fw0 FW1=fw1 MANUAL_FAILOVER_DEADLINE=2 RG1_FAILBACK_SETTLED=true RG1_FAILBACK_ELAPSED=1
		iperf_start_seconds=0
		eval "$rg02_src"
		ha_run_rg02_failback
		echo "RESULT all_primary=${all_primary} FAIL=${FAIL}"
	)
	CASE_OUT_20252="$out"
}

s20252_clean_fw0="Redundancy group: 0 , Failover count: 2
node0  200  primary    no  no  None
  Takeover ready: no
node1  100  secondary  no  no  None
Redundancy group: 2 , Failover count: 2
node0  200  primary    no  no  None
  Takeover ready: no
node1  100  secondary  no  no  None"

s20252_clean_fw1="Redundancy group: 0 , Failover count: 2
node1  100  secondary  no  no  None
  Takeover ready: yes
node0  200  primary    no  no  None
Redundancy group: 2 , Failover count: 2
node1  100  secondary-hold  no  no  None
  Takeover ready: yes
node0  200  primary    no  no  None"

s20252_dual_rg2_fw1="Redundancy group: 0 , Failover count: 2
node1  100  secondary  no  no  None
  Takeover ready: yes
node0  200  primary    no  no  None
Redundancy group: 2 , Failover count: 2
node1  100  primary    no  no  None
  Takeover ready: yes
node0  200  primary    no  no  None"

s20252_dual_rg0_fw0="Redundancy group: 0 , Failover count: 2
node0  200  primary    no  no  None
  Takeover ready: no
node1  100  primary    no  no  None
Redundancy group: 2 , Failover count: 2
node0  200  primary    no  no  None
  Takeover ready: no
node1  100  secondary  no  no  None"

s20252_solo_fw0="Redundancy group: 0 , Failover count: 2
node0  200  primary    no  no  None
Redundancy group: 2 , Failover count: 2
node0  200  primary    no  no  None"

# (1a) Both views agree node0=primary and node1 in {secondary, secondary-hold} -> PASS
run_20252_case "clean" "$s20252_clean_fw0" "$s20252_clean_fw1"
if grep -Fq 'RESULT all_primary=true FAIL=0' <<<"$CASE_OUT_20252"; then
	ok "#20252 RG0/RG2 failback passes when both views show node0 primary and node1 secondary/secondary-hold"
else
	bad "#20252 clean two-view RG0/RG2 failback failed: $CASE_OUT_20252"
fi

# (1b) fw0 sees clean, but fw1 still claims RG2 primary (dual-primary) -> FAIL
run_20252_case "dual-rg2-fw1" "$s20252_clean_fw0" "$s20252_dual_rg2_fw1"
if grep -Fq 'RESULT all_primary=false FAIL=1' <<<"$CASE_OUT_20252" &&
	grep -Fq 'fw0 is not primary for RG2' <<<"$CASE_OUT_20252"; then
	ok "#20252 RG0/RG2 failback fails when fw1 still claims RG2 primary (dual-primary)"
else
	bad "#20252 dual-primary RG2 on fw1 was not rejected: $CASE_OUT_20252"
fi

# (1c) Dual-primary RG0 visible below sub-line in fw0's view -> FAIL
run_20252_case "dual-rg0-fw0" "$s20252_dual_rg0_fw0" "$s20252_clean_fw1"
if grep -Fq 'RESULT all_primary=false FAIL=1' <<<"$CASE_OUT_20252" &&
	grep -Fq 'fw0 is not primary for RG0' <<<"$CASE_OUT_20252"; then
	ok "#20252 RG0/RG2 failback fails when fw0 view shows dual-primary RG0 below sub-lines"
else
	bad "#20252 dual-primary RG0 on fw0 was not rejected: $CASE_OUT_20252"
fi

# (1d) fw1 unreachable (empty view) -> FAIL
run_20252_case "fw1-blind" "$s20252_clean_fw0" ""
if grep -Fq 'RESULT all_primary=false FAIL=2' <<<"$CASE_OUT_20252"; then
	ok "#20252 RG0/RG2 failback fails closed when fw1 status view is unreadable"
else
	bad "#20252 unreadable fw1 view was not rejected: $CASE_OUT_20252"
fi

# (1e) Solo fw0 view without node1 peer row -> FAIL
run_20252_case "solo-fw0" "$s20252_solo_fw0" "$s20252_clean_fw1"
if grep -Fq 'RESULT all_primary=false FAIL=2' <<<"$CASE_OUT_20252"; then
	ok "#20252 RG0/RG2 failback fails closed when fw0 omits node1 peer row"
else
	bad "#20252 solo fw0 view without peer row was not rejected: $CASE_OUT_20252"
fi

# ── #20581: failover_teardown cleans per-PID TMPDIR originals on all exits ──

teardown_src=$(tf_fn failover_teardown)
archive_src=$(tf_fn failover_archive_evidence)
[[ -n "$teardown_src" && -n "$archive_src" ]] || { bad "could not extract failover_teardown/failover_archive_evidence"; exit 1; }

# (2a) Normal post-archival exit removes all per-PID originals, keeps archive + unrelated files
d20581a="$WORK/20581-normal"
mkdir -p "$d20581a"
(
	export TMPDIR="$d20581a"
	pid=424242
	HA_CAPTURE_DIR="${TMPDIR}/test-failover-ha-${pid}"
	LOCAL_CRASH_PROBE_LOG="${TMPDIR}/iperf3-failover.${pid}.crash-probe.jsonl"
	LOCAL_IPERF_LOG="${TMPDIR}/iperf3-failover.${pid}.json-stream.log"
	LOCAL_IPERF_METRICS="${TMPDIR}/iperf3-failover.${pid}.metrics.json"
	LOCAL_IPERF_GATE_ERR="${LOCAL_IPERF_METRICS}.gate.err"
	LOCAL_IPERF_PRODUCER_ERR="${LOCAL_IPERF_METRICS}.producer.err"
	oracle_error="${LOCAL_IPERF_METRICS}.oracle.err"
	POOL_QUERY_ERR_FILE="${TMPDIR}/xpf-pool-query-err.${pid}"
	mkdir -p "$HA_CAPTURE_DIR" "${TMPDIR}/test-failover-ha-999999"
	printf 'cap\n' >"${HA_CAPTURE_DIR}/pre-failover.jsonl"
	printf 'sibling\n' >"${TMPDIR}/unrelated.tmp"
	printf 'probe\n' >"$LOCAL_CRASH_PROBE_LOG"
	printf '{"event":"start"}\n' >"$LOCAL_IPERF_LOG"
	printf '{"ok":false,"error":"stub"}\n' >"$LOCAL_IPERF_METRICS"
	printf 'gate\n' >"$LOCAL_IPERF_GATE_ERR"
	printf 'prod\n' >"$LOCAL_IPERF_PRODUCER_ERR"
	printf 'oracle\n' >"$oracle_error"
	printf 'pool\n' >"$POOL_QUERY_ERR_FILE"
	failover_stop_main_iperf() { :; }
	failover_crash_probe_cleanup() { :; }
	pool_src_teardown() { :; }
	ha_teardown_reset_manual_holds() { :; }
	IPERF_TARGET=172.16.80.200 IPERF_PORT=5201 IPERF_STREAMS=8 FW0=fw0 FW1=fw1
	RG1_UDP_STARTED=false
	FAILOVER_ARTIFACT_CUSTOM=0
	FAILOVER_ARTIFACT_KEEP=20
	FAILOVER_ARTIFACT_DIR="${TMPDIR}/failover-evidence/20261216T000000Z-${pid}"
	eval "$archive_src"
	eval "$teardown_src"
	trap failover_teardown EXIT
	failover_archive_evidence "$FAILOVER_ARTIFACT_DIR" >/dev/null 2>&1
	exit 0
)
rc_20581a=$?
ev_dir_20581a="${d20581a}/failover-evidence/20261216T000000Z-424242"
if [[ "$rc_20581a" -eq 0 ]] &&
	[[ ! -e "${d20581a}/test-failover-ha-424242" ]] &&
	[[ -z "$(find "$d20581a" -maxdepth 1 -name 'iperf3-failover.424242.*' -o -name 'xpf-pool-query-err.424242')" ]] &&
	[[ -f "${ev_dir_20581a}/iperf3-failover.424242.json-stream.log" ]] &&
	[[ -f "${ev_dir_20581a}/iperf3-failover.424242.metrics.json" ]] &&
	[[ -f "${ev_dir_20581a}/iperf3-failover.424242.crash-probe.jsonl" ]] &&
	[[ -d "${d20581a}/test-failover-ha-999999" ]] &&
	[[ -f "${d20581a}/unrelated.tmp" ]]; then
	ok "#20581 normal exit cleans all per-PID TMPDIR originals while preserving archived evidence and unrelated files"
else
	bad "#20581 normal exit cleanup failed (rc=${rc_20581a}): $(ls -la "$d20581a")"
fi

# (2b) Abnormal exit before archival still cleans per-PID originals and preserves exit code
d20581b="$WORK/20581-abort"
mkdir -p "$d20581b"
(
	export TMPDIR="$d20581b"
	pid=424243
	HA_CAPTURE_DIR="${TMPDIR}/test-failover-ha-${pid}"
	LOCAL_CRASH_PROBE_LOG="${TMPDIR}/iperf3-failover.${pid}.crash-probe.jsonl"
	LOCAL_IPERF_LOG="${TMPDIR}/iperf3-failover.${pid}.json-stream.log"
	mkdir -p "$HA_CAPTURE_DIR"
	printf 'cap\n' >"${HA_CAPTURE_DIR}/sync.stats"
	printf 'probe\n' >"$LOCAL_CRASH_PROBE_LOG"
	failover_stop_main_iperf() { :; }
	failover_crash_probe_cleanup() { :; }
	pool_src_teardown() { :; }
	ha_teardown_reset_manual_holds() { :; }
	IPERF_TARGET=172.16.80.200 IPERF_PORT=5201 IPERF_STREAMS=8 FW0=fw0 FW1=fw1
	RG1_UDP_STARTED=false
	eval "$teardown_src"
	trap failover_teardown EXIT
	exit 1
)
rc_20581b=$?
if [[ "$rc_20581b" -eq 1 ]] &&
	[[ ! -e "${d20581b}/test-failover-ha-424243" ]] &&
	[[ ! -e "${d20581b}/iperf3-failover.424243.crash-probe.jsonl" ]]; then
	ok "#20581 abnormal exit cleans per-PID TMPDIR originals and preserves exit code"
else
	bad "#20581 abnormal exit cleanup failed (rc=${rc_20581b}): $(ls -la "$d20581b")"
fi

# (2c) Opt-in FAILOVER_KEEP_SCRATCH=1 preserves originals for debugging
d20581c="$WORK/20581-keep"
mkdir -p "$d20581c"
(
	export TMPDIR="$d20581c" FAILOVER_KEEP_SCRATCH=1
	pid=424244
	HA_CAPTURE_DIR="${TMPDIR}/test-failover-ha-${pid}"
	LOCAL_IPERF_LOG="${TMPDIR}/iperf3-failover.${pid}.json-stream.log"
	mkdir -p "$HA_CAPTURE_DIR"
	printf 'log\n' >"$LOCAL_IPERF_LOG"
	failover_stop_main_iperf() { :; }
	failover_crash_probe_cleanup() { :; }
	pool_src_teardown() { :; }
	ha_teardown_reset_manual_holds() { :; }
	IPERF_TARGET=172.16.80.200 IPERF_PORT=5201 IPERF_STREAMS=8 FW0=fw0 FW1=fw1
	RG1_UDP_STARTED=false
	eval "$teardown_src"
	trap failover_teardown EXIT
	exit 0
)
if [[ -d "${d20581c}/test-failover-ha-424244" && -f "${d20581c}/iperf3-failover.424244.json-stream.log" ]]; then
	ok "#20581 opt-in FAILOVER_KEEP_SCRATCH=1 preserves per-PID scratch originals"
else
	bad "#20581 FAILOVER_KEEP_SCRATCH=1 did not preserve originals"
fi

# (2d) Symlinked HA_CAPTURE_DIR target is never deleted
d20581d="$WORK/20581-sym"
mkdir -p "$d20581d/victim"
printf 'keep\n' >"$d20581d/victim/keep.txt"
ln -s "$d20581d/victim" "$d20581d/link-cap"
(
	HA_CAPTURE_DIR="$d20581d/link-cap"
	failover_stop_main_iperf() { :; }
	failover_crash_probe_cleanup() { :; }
	pool_src_teardown() { :; }
	ha_teardown_reset_manual_holds() { :; }
	IPERF_TARGET=172.16.80.200 IPERF_PORT=5201 IPERF_STREAMS=8 FW0=fw0 FW1=fw1
	RG1_UDP_STARTED=false
	eval "$teardown_src"
	trap failover_teardown EXIT
	exit 0
)
if [[ -f "$d20581d/victim/keep.txt" ]]; then
	ok "#20581 failover_teardown refuses to rm -rf a symlinked HA_CAPTURE_DIR"
else
	bad "#20581 failover_teardown deleted symlink target"
fi

echo "----------------------------------------"
echo "test-failover-oracles selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
