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

echo "----------------------------------------"
echo "test-failover-oracles selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
