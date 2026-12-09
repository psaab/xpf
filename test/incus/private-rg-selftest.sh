#!/usr/bin/env bash
# Hermetic regression tests for test-private-rg.sh (#12211).
# No Incus, cluster, systemd journal, or network.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=test/incus/private-rg-lib.sh
source "${SCRIPT_DIR}/private-rg-lib.sh"

PASS=0
FAIL=0
ok() { echo "PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $1" >&2; FAIL=$((FAIL + 1)); }

# #16477: create the pinned parent on clean runners; fail loudly on mktemp failure.
if [[ -z "${TMPDIR:-}" ]]; then mkdir -p /var/worktrees/.cache/tmpdir; fi
WORK=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/private-rg-selftest.XXXXXX") \
	|| { echo "FATAL: cannot create work dir under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }
[[ -n "$WORK" && -d "$WORK" ]] || { echo "FATAL: work dir not created: '$WORK'" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT
FAKE_JOURNAL="$WORK/journal.tsv"
FAKE_CLI_CALLS="$WORK/cli-calls"
: > "$FAKE_JOURNAL"
: > "$FAKE_CLI_CALLS"
FAKE_INVOCATION_ID=run-current
FAKE_FW0_CONFIG="$WORK/fw0.conf"
FAKE_FW1_CONFIG="$WORK/fw1.conf"

# Fake only the live boundary used by private-rg-lib.sh. It requires the
# systemd invocation selector and filters retained records exactly as the
# live query should: current xpfd invocation only, never the previous one.
incus() {
	local node command invocation_id text seq
	[[ "$1" == exec ]] || return 90
	shift
	node="$1"
	shift
	[[ "$1" == -- ]] || return 91
	shift
	command="$1"
	shift
	case "$command" in
	systemctl)
		[[ " $* " == *" InvocationID "* ]] || return 92
		printf '%s\n' "$FAKE_INVOCATION_ID"
		;;
	journalctl)
		[[ " $* " == *" -u xpfd "* ]] || return 93
		[[ " $* " == *" _SYSTEMD_INVOCATION_ID=$FAKE_INVOCATION_ID "* ]] || return 94
		[[ " $* " != *" -n "* ]] || return 95
		while IFS=$'\t' read -r seq invocation_id text; do
			[[ -n "$seq" ]] || continue
			[[ "$invocation_id" == "$FAKE_INVOCATION_ID" ]] && printf '%s\n' "$text"
		done < "$FAKE_JOURNAL"
		;;
	cli)
		printf '%s\n' "$node" >> "$FAKE_CLI_CALLS"
		case "$node" in
		fw0) cat "$FAKE_FW0_CONFIG" ;;
		fw1) cat "$FAKE_FW1_CONFIG" ;;
		*) return 96 ;;
		esac
		;;
	*)
		echo "unexpected fake incus command: $command $*" >&2
		return 97
		;;
	esac
}

# In-window positive controls prove one captured invocation log can drive both
# the start and MASTER predicates without racing a second invocation lookup.
printf '1\t%s\tvrrp: instance starting\n2\t%s\tvrrp: state change to MASTER\n' \
	"$FAKE_INVOCATION_ID" "$FAKE_INVOCATION_ID" > "$FAKE_JOURNAL"
if current_log=$(privrg_xpfd_journal fw0) &&
   privrg_log_has_vrrp_start "$current_log" &&
   privrg_log_has_vrrp_master "$current_log"; then
	ok "in-window current-invocation VRRP start and MASTER are detected"
else
	bad "in-window current-invocation VRRP start and MASTER are detected"
fi

# A 151-entry invocation fixture puts the start event outside the old -n 100
# tail. The legacy query misses it; the invocation-scoped unbounded query
# detects it without depending on a small retained-log window.
: > "$FAKE_JOURNAL"
printf '1\t%s\tvrrp: instance starting\n' "$FAKE_INVOCATION_ID" >> "$FAKE_JOURNAL"
for seq in $(seq 2 151); do
	printf '%s\t%s\tcurrent invocation retained filler %s\n' \
		"$seq" "$FAKE_INVOCATION_ID" "$seq" >> "$FAKE_JOURNAL"
done
legacy_tail=$(tail -n 100 "$FAKE_JOURNAL")
if ! printf '%s\n' "$legacy_tail" | grep -q 'vrrp: instance starting' &&
   current_log=$(privrg_xpfd_journal fw0) &&
   privrg_log_has_vrrp_start "$current_log"; then
	ok "scrolled-out VRRP start is invisible to old tail but detected in current invocation"
else
	bad "scrolled-out VRRP start is invisible to old tail but detected in current invocation"
fi

# A prior xpfd systemd invocation can have VRRP start entries while the
# current invocation has none; old entries must not fail the absence cell.
printf '1\trun-previous\tvrrp: instance starting\n2\t%s\txpfd started without VRRP\n' \
	"$FAKE_INVOCATION_ID" > "$FAKE_JOURNAL"
if current_log=$(privrg_xpfd_journal fw0) &&
   ! privrg_log_has_vrrp_start "$current_log" &&
   ! privrg_log_has_vrrp_master "$current_log"; then
	ok "previous-invocation-only VRRP records do not affect current-invocation cells"
else
	bad "previous-invocation-only VRRP records do not affect current-invocation cells"
fi

# Capture interfaces come from the node0 RETH parent declarations, not the
# unrelated fab0 member or hardcoded interfaces.
userspace_conf="$ROOT/docs/ha-cluster-userspace.conf"
legacy_conf="$ROOT/docs/ha-cluster.conf"
if [[ "$(privrg_reth_member "$userspace_conf" reth0)" == ge-0-0-2 &&
      "$(privrg_reth_member "$userspace_conf" reth1)" == ge-0-0-1 ]]; then
	ok "userspace WAN/LAN capture interfaces are the node0 RETH members"
else
	bad "userspace WAN/LAN capture interfaces are the node0 RETH members"
fi
if [[ "$(privrg_reth_member "$legacy_conf" reth0)" == ge-0-0-3 &&
      "$(privrg_reth_member "$legacy_conf" reth1)" == ge-0-0-1 ]]; then
	ok "legacy WAN/LAN capture interfaces are the node0 RETH members"
else
	bad "legacy WAN/LAN capture interfaces are the node0 RETH members"
fi

# Snapshot and restore a tracked conf in an isolated git repo. Both the
# byte-identical comparison and git's tracked-file dirty check must flip RED
# for the temporary edit and return GREEN after restoring the saved bytes.
mkdir -p "$WORK/git"
cp "$userspace_conf" "$WORK/git/ha-cluster.conf"
git -C "$WORK/git" init -q
git -C "$WORK/git" config user.name selftest
git -C "$WORK/git" config user.email selftest@example.invalid
git -C "$WORK/git" add ha-cluster.conf
git -C "$WORK/git" commit -qm baseline
conf="$WORK/git/ha-cluster.conf"
snapshot="$WORK/config.snapshot"
if privrg_snapshot_conf "$conf" "$snapshot"; then
	printf '\n# transient private-RG selftest mutation\n' >> "$conf"
	if ! privrg_conf_byte_identical "$conf" "$snapshot" &&
	   ! (cd "$WORK/git" && privrg_conf_git_clean ha-cluster.conf); then
		privrg_restore_conf "$conf" "$snapshot"
		if privrg_conf_byte_identical "$conf" "$snapshot" &&
		   (cd "$WORK/git" && privrg_conf_git_clean ha-cluster.conf) &&
	   git -C "$WORK/git" diff --quiet -- ha-cluster.conf; then
			ok "snapshot restore returns tracked conf to byte-identical git-clean state"
		else
			bad "snapshot restore returns tracked conf to byte-identical git-clean state"
		fi
	else
		bad "snapshot detects a tracked conf mutation"
	fi
else
	bad "snapshot refuses missing config and saves present bytes"
fi

# Attestation reads each node's running configuration separately and rejects
# a split mode where only one node has the requested setting.
printf 'set chassis cluster node 0\nset chassis cluster node 1\n' > "$FAKE_FW0_CONFIG"
cp "$FAKE_FW0_CONFIG" "$FAKE_FW1_CONFIG"
: > "$FAKE_CLI_CALLS"
if privrg_assert_both_running_modes fw0 fw1 private &&
   [[ "$(wc -l < "$FAKE_CLI_CALLS")" -eq 2 ]]; then
	ok "running private-RG mode is attested on both nodes"
else
	bad "running private-RG mode is attested on both nodes"
fi
printf 'set chassis cluster no-private-rg-election\n' > "$FAKE_FW0_CONFIG"
cp "$FAKE_FW0_CONFIG" "$FAKE_FW1_CONFIG"
if privrg_assert_both_running_modes fw0 fw1 legacy; then
	ok "running legacy VRRP mode is attested on both nodes"
else
	bad "running legacy VRRP mode is attested on both nodes"
fi
: > "$FAKE_FW1_CONFIG"
if ! privrg_assert_both_running_modes fw0 fw1 legacy 2>"$WORK/split.err" &&
   grep -q "fw1" "$WORK/split.err"; then
	ok "split running modes fail the two-node attestation"
else
	bad "split running modes fail the two-node attestation"
fi

# ── #19291: split-RG ownership parser, VIP exact match, static xpfd-cli guard ──

status_split_ok='Cluster ID: 22
Node name: node0

Node   Priority Status         Preempt  Manual   Monitor-failures

Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
node1  100      secondary      no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary-hold no       yes      None
  Takeover ready: yes
  Transfer ready: yes
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
node1  100      secondary      no       no       None'

status_unsplit='Cluster ID: 22
Node name: node0

Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None

Redundancy group: 1 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None'

status_dual_primary='Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      primary        no       no       None
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None'

status_both_data_moved='Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary-hold no       yes      None
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 1
node0  200      secondary-hold no       yes      None
node1  100      primary        no       no       None'

if privrg_split_rg_verdict "$status_split_ok" "$status_split_ok" >/dev/null; then
	ok "split-RG verdict accepts RG0=node0, RG1=node1 (with secondary-hold), RG2=node0 on both nodes"
else
	bad "split-RG verdict accepts RG0=node0, RG1=node1 (with secondary-hold), RG2=node0 on both nodes"
fi

if ! reason=$(privrg_split_rg_verdict "$status_unsplit" "$status_unsplit") &&
   grep -q 'RG1 expected node1 primary' <<<"$reason"; then
	ok "split-RG verdict rejects unsplit cluster"
else
	bad "split-RG verdict rejects unsplit cluster"
fi

if ! reason=$(privrg_split_rg_verdict "$status_split_ok" "$status_unsplit") &&
   grep -q 'RG1 expected node1 primary' <<<"$reason"; then
	ok "split-RG verdict rejects one-sided split view"
else
	bad "split-RG verdict rejects one-sided split view"
fi

if ! reason=$(privrg_split_rg_verdict "$status_dual_primary" "$status_dual_primary") &&
   grep -q 'RG1 expected node1 primary' <<<"$reason"; then
	ok "split-RG verdict rejects dual-primary RG1"
else
	bad "split-RG verdict rejects dual-primary RG1"
fi

if ! reason=$(privrg_split_rg_verdict "$status_both_data_moved" "$status_both_data_moved") &&
   grep -q 'RG2 expected node0 primary' <<<"$reason"; then
	ok "split-RG verdict rejects RG2 also moved to node1 (not split)"
else
	bad "split-RG verdict rejects RG2 also moved to node1 (not split)"
fi

if ! reason=$(privrg_split_rg_verdict "" "$status_split_ok") &&
   grep -q 'BLIND' <<<"$reason"; then
	ok "split-RG verdict fails closed on blind/empty status"
else
	bad "split-RG verdict fails closed on blind/empty status"
fi

status_fw1_ingrace='Cluster ID: 22
Node name: node1

Node   Priority Status         Preempt  Manual   Monitor-failures

Redundancy group: 0 , Failover count: 0
node1  100      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
node0  200      primary        no       no       None

Redundancy group: 1 , Failover count: 1
node1  100      primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
node0  200      secondary-hold (local: transfer-commit grace) no       no       None

Redundancy group: 2 , Failover count: 0
node1  100      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
node0  200      primary        no       no       None'

if privrg_split_rg_verdict "$status_split_ok" "$status_fw1_ingrace" >/dev/null; then
	ok "split-RG verdict accepts real FormatStatus in-grace (local: transfer-commit grace) on fw1"
else
	bad "split-RG verdict accepts real FormatStatus in-grace (local: transfer-commit grace) on fw1"
fi

status_local_override='Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary-hold (local: peer lost) no       yes      None
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None'

status_transfer_out_override='Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      secondary-hold (local: transfer-out override) no       no       None
node1  100      primary        no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
node1  100      secondary      no       no       None'

if ! reason=$(privrg_split_rg_verdict "$status_local_override" "$status_fw1_ingrace") &&
   grep -q 'local-override' <<<"$reason" &&
   ! reason2=$(privrg_split_rg_verdict "$status_transfer_out_override" "$status_fw1_ingrace") &&
   grep -q 'local-override' <<<"$reason2"; then
	ok "split-RG verdict rejects non-grace local overrides (peer lost, transfer-out override)"
else
	bad "split-RG verdict rejects non-grace local overrides (peer lost, transfer-out override)"
fi

if privrg_all_node0_verdict "$status_unsplit" "$status_unsplit" >/dev/null &&
   ! privrg_all_node0_verdict "$status_split_ok" "$status_fw1_ingrace" >/dev/null; then
	ok "all-node0 verdict accepts baseline all-node0 and rejects split state"
else
	bad "all-node0 verdict accepts baseline all-node0 and rejects split state"
fi

if privrg_addrs_has_ip $'    inet 172.16.50.8/24 scope global reth0.50\n' '172.16.50.8' &&
   ! privrg_addrs_has_ip $'    inet 172.16.50.80/24 scope global reth0.50\n' '172.16.50.8' &&
   privrg_addrs_has_ip $'    inet6 2001:559:8585:ef00::1/64 scope global reth1.0\n' '2001:559:8585:ef00::1' &&
   ! privrg_addrs_has_ip $'    inet6 2001:559:8585:ef00::10/64 scope global reth1.0\n' '2001:559:8585:ef00::1'; then
	ok "VIP address match is exact for both IPv4 and IPv6"
else
	bad "VIP address match is exact for both IPv4 and IPv6"
fi

# Empty old_addrs must fail closed in privrg_wait_vip_moved (not read as "VIP absent").
if (
	incus() {
		[[ "$1" == exec ]] || return 90
		local node="$2"
		if [[ "$node" == fw1 ]]; then
			printf '    inet 172.16.50.8/24 scope global reth0.50\n'
		else
			printf '   \n'
		fi
		return 0
	}
	PRIVRG_VIP_ATTEMPTS=1 PRIVRG_VIP_INTERVAL=0
	! reason=$(privrg_wait_vip_moved fw0 fw1 172.16.50.8) &&
	  grep -q 'could not read addresses on fw0' <<<"$reason"
); then
	ok "privrg_wait_vip_moved fails closed on empty/whitespace old_addrs"
else
	bad "privrg_wait_vip_moved fails closed on empty/whitespace old_addrs"
fi

# Static guard positive/negative fixtures (construct forbidden command tokens
# dynamically so this selftest file itself stays free of forbidden invocations).
bad_cmd="xpfd"
bad_cmd="${bad_cmd} cli"
mkdir -p "$WORK/scan-bad" "$WORK/scan-ok"
printf '#!/usr/bin/env bash\nincus exec fw0 -- bash -c "echo foo | %s" || true\n' "$bad_cmd" \
	> "$WORK/scan-bad/piped.sh"
printf '#!/usr/bin/env bash\nincus exec fw0 -- /usr/local/sbin/%s -c status\n' "$bad_cmd" \
	> "$WORK/scan-bad/direct.sh"
printf '#!/usr/bin/env bash\n%s>/dev/null\n%s<<<"show"\n' "$bad_cmd" "$bad_cmd" \
	> "$WORK/scan-bad/redir.sh"
printf '#!/usr/bin/env bash\n# comment mentioning %s is allowed\ndeploy_managed_bins=(%s xpf-userspace-dp)\n' \
	"$bad_cmd" "$bad_cmd" > "$WORK/scan-ok/managed-list.sh"

if ! scan_out=$(privrg_scan_xpfd_cli_invocations "$WORK/scan-bad") &&
   grep -q 'piped.sh:2:' <<<"$scan_out" &&
   grep -q 'direct.sh:2:' <<<"$scan_out" &&
   grep -q 'redir.sh:2:' <<<"$scan_out" &&
   grep -q 'redir.sh:3:' <<<"$scan_out"; then
	ok "static guard rejects piped, direct, and redirect nonexistent xpfd-cli invocations"
else
	bad "static guard rejects piped, direct, and redirect nonexistent xpfd-cli invocations"
fi

if privrg_scan_xpfd_cli_invocations "$WORK/scan-ok" >/dev/null; then
	ok "static guard permits managed-binary array literals and comments"
else
	bad "static guard permits managed-binary array literals and comments"
fi

if live_scan_out=$(privrg_scan_xpfd_cli_invocations "$ROOT/test/incus"); then
	ok "no forbidden xpfd-cli invocations exist under test/incus/"
else
	bad "forbidden xpfd-cli invocation found under test/incus/: $live_scan_out"
fi

# ── #19291: script-level mock-incus tests driving real test-private-rg.sh ──

mkdir -p "$WORK/mock-bin"
cat > "$WORK/mock-bin/incus" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
S="$MOCK_STATE"
[[ "${1:-}" == exec ]] || exit 0
shift
node="$1"
shift
[[ "${1:-}" == -- ]] && shift
cmd="$1"
shift

rg1_owner() { cat "$S/rg1_owner" 2>/dev/null || echo node0; }
rg2_owner() { cat "$S/rg2_owner" 2>/dev/null || echo node0; }
rg1_m0()    { cat "$S/rg1_manual_n0" 2>/dev/null || echo no; }
rg1_m1()    { cat "$S/rg1_manual_n1" 2>/dev/null || echo no; }
rg1_grace() { cat "$S/rg1_grace_on" 2>/dev/null || echo none; }

print_status() {
	local qnode="$1"
	local local_name o1 o2 m0 m1 grace
	local r1_n0 r1_n1 r2_n0 r2_n1
	o1=$(rg1_owner)
	o2=$(rg2_owner)
	m0=$(rg1_m0)
	m1=$(rg1_m1)
	grace=$(rg1_grace)
	if [[ "$qnode" == "$MOCK_FW0" ]]; then
		local_name="node0"
	else
		local_name="node1"
	fi
	# One-sided view injection: fw1 still sees RG1 on node0.
	if [[ -f "$S/one-sided-fw1" && "$qnode" == "$MOCK_FW1" ]]; then
		o1=node0
		grace=none
	fi
	if [[ "$o1" == node1 ]]; then
		if [[ "$m0" == yes ]]; then
			r1_n0="secondary-hold"
		else
			r1_n0="secondary"
		fi
		r1_n1="primary"
	else
		r1_n0="primary"
		if [[ "$m1" == yes ]]; then
			r1_n1="secondary-hold"
		else
			r1_n1="secondary"
		fi
	fi
	if [[ -f "$S/stuck-hold-fw1" && "$qnode" == "$MOCK_FW1" ]]; then
		m1="yes"
	fi
	if [[ "$o2" == node1 ]]; then
		r2_n0="secondary-hold"; r2_n1="primary"
	else
		r2_n0="primary"; r2_n1="secondary"
	fi

	cat <<HEADER
Cluster ID: 22
Node name: ${local_name}

Node   Priority Status         Preempt  Manual   Monitor-failures

HEADER
	if [[ "$local_name" == node0 ]]; then
		local peer_r1="$r1_n1"
		if [[ "$o1" == node0 && "$grace" == fw0 ]]; then
			peer_r1="secondary-hold (local: transfer-commit grace)"
		fi
		cat <<STATUS0
Redundancy group: 0 , Failover count: 0
node0  200      primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
node1  100      secondary      no       no       None

Redundancy group: 1 , Failover count: 1
node0  200      ${r1_n0}       no       ${m0}       None
  Takeover ready: yes
  Transfer ready: yes
node1  100      ${peer_r1}       no       no       None

Redundancy group: 2 , Failover count: 0
node0  200      ${r2_n0}       no       no       None
  Takeover ready: yes
  Transfer ready: yes
node1  100      ${r2_n1}       no       no       None
STATUS0
	else
		local peer_r1="$r1_n0"
		if [[ "$o1" == node1 && "$grace" == fw1 ]]; then
			peer_r1="secondary-hold (local: transfer-commit grace)"
		fi
		cat <<STATUS1
Redundancy group: 0 , Failover count: 0
node1  100      secondary      no       no       None
  Takeover ready: yes
  Transfer ready: yes
node0  200      primary        no       no       None

Redundancy group: 1 , Failover count: 1
node1  100      ${r1_n1}       no       ${m1}       None
  Takeover ready: yes
  Transfer ready: yes
node0  200      ${peer_r1}       no       no       None

Redundancy group: 2 , Failover count: 0
node1  100      ${r2_n1}       no       no       None
  Takeover ready: yes
  Transfer ready: yes
node0  200      ${r2_n0}       no       no       None
STATUS1
	fi
}

case "$cmd" in
bash)
	# Model real xpfd behavior: reject nonexistent `xpfd` + `cli` subcommand.
	if printf '%s\n' "$*" | grep -Eq 'xpfd[[:space:]]+cli'; then
		echo "xpfd-cli-forbidden:$node" >> "$S/events.log"
		echo 'xpfd: unknown command "cli"' >&2
		exit 1
	fi
	exit 0
	;;
systemctl)
	if [[ "${1:-}" == show ]]; then
		echo "inv-mock-1"
	fi
	exit 0
	;;
journalctl)
	echo "xpfd: started"
	exit 0
	;;
timeout)
	echo "0 packets captured" >&2
	exit 124
	;;
cli)
	arg="${2:-}"
	case "$arg" in
	"show configuration chassis cluster | display set")
		echo "set chassis cluster cluster-id 22"
		exit 0
		;;
	"request chassis cluster failover reset redundancy-group 1")
		# Real Preempt=no behavior: reset clears ONLY local Manual=yes and
		# NEVER moves rg1_owner back to node0.
		echo "reset:$node" >> "$S/events.log"
		if [[ "$node" == "$MOCK_FW0" ]]; then
			echo no > "$S/rg1_manual_n0"
		elif [[ "$node" == "$MOCK_FW1" && ! -f "$S/stuck-hold-fw1" ]]; then
			echo no > "$S/rg1_manual_n1"
		fi
		exit 0
		;;
	"request chassis cluster failover redundancy-group 1 node 1")
		echo "failover-n1:$node" >> "$S/events.log"
		if [[ -f "$S/failover-cmd-error" ]]; then
			echo "Error: fabric RPC authentication failed" >&2
			exit 1
		fi
		if [[ -f "$S/failover-noop" ]]; then
			echo "Manual failover triggered for redundancy group 1"
			exit 0
		fi
		echo node1 > "$S/rg1_owner"
		echo yes > "$S/rg1_manual_n0"
		echo no > "$S/rg1_manual_n1"
		echo fw1 > "$S/rg1_grace_on"
		if [[ -f "$S/move-rg2-too" ]]; then
			echo node1 > "$S/rg2_owner"
		fi
		echo "Manual failover completed for redundancy group 1 (transfer committed)"
		exit 0
		;;
	"request chassis cluster failover redundancy-group 1 node 0")
		echo "failover-n0:$node" >> "$S/events.log"
		if [[ -f "$S/failback-cmd-error" ]]; then
			echo "Error: failback to node 0 refused" >&2
			exit 1
		fi
		if [[ "$(rg1_owner)" == node0 ]]; then
			echo "Redundancy group 1 is already primary on node 0"
			exit 0
		fi
		echo node0 > "$S/rg1_owner"
		echo no > "$S/rg1_manual_n0"
		echo yes > "$S/rg1_manual_n1"
		echo fw0 > "$S/rg1_grace_on"
		echo "Manual failover completed for redundancy group 1 (transfer committed)"
		exit 0
		;;
	"show chassis cluster status")
		echo "status:$node:$(rg1_owner):$(rg2_owner)" >> "$S/events.log"
		print_status "$node"
		exit 0
		;;
	*)
		echo "unexpected mock cli arg: $*" >&2
		exit 98
		;;
	esac
	;;
ip)
	o1=$(rg1_owner)
	o2=$(rg2_owner)
	echo "ip:$node:$o1:$o2" >> "$S/events.log"
	if [[ "$node" == "$MOCK_FW0" ]]; then
		if [[ "$o1" == node0 || -f "$S/dual-vip" ]]; then
			printf '    inet %s/24 scope global reth0.50\n' "$WAN_VIP4"
		fi
		if [[ "$o2" == node0 ]]; then
			printf '    inet %s/24 scope global reth1.0\n    inet6 %s/64 scope global reth1.0\n' "$LAN_VIP4" "$LAN_VIP6"
		fi
	elif [[ "$node" == "$MOCK_FW1" ]]; then
		if [[ "$o1" == node1 && ! -f "$S/vip-missing-fw1" ]]; then
			printf '    inet %s/24 scope global reth0.50\n' "$WAN_VIP4"
		fi
		if [[ "$o2" == node1 ]]; then
			printf '    inet %s/24 scope global reth1.0\n    inet6 %s/64 scope global reth1.0\n' "$LAN_VIP4" "$LAN_VIP6"
		fi
	fi
	exit 0
	;;
ping|ping6)
	o1=$(rg1_owner)
	o2=$(rg2_owner)
	if [[ "$cmd" == ping && " $* " == *" -c 1 "* ]]; then
		echo "ping-c1:$o1:$o2" >> "$S/events.log"
		if [[ -f "$S/abort-during-split" && -f "$S/script.pid" ]]; then
			rm -f "$S/abort-during-split"
			kill -TERM "$(cat "$S/script.pid")"
			exit 143
		fi
	elif [[ "$cmd" == ping && " $* " == *" -c 3 "* ]]; then
		echo "ping-c3:$o1:$o2" >> "$S/events.log"
	fi
	exit 0
	;;
*)
	echo "unexpected mock incus command: $cmd $*" >&2
	exit 97
	;;
esac
EOF
printf '#!/usr/bin/env bash\nexit 0\n' > "$WORK/mock-bin/make"
printf '#!/usr/bin/env bash\nexit 0\n' > "$WORK/mock-bin/sleep"
chmod +x "$WORK/mock-bin/"*

run_mock_failover_case() {
	local label="$1"
	shift
	local T="$WORK/case-$label" S="$WORK/state-$label"
	mkdir -p "$T/test/incus" "$T/docs" "$S"
	cp "$ROOT/test/incus/test-private-rg.sh" \
	   "$ROOT/test/incus/cluster-env.sh" \
	   "$ROOT/test/incus/loss-userspace-cluster.env" \
	   "$ROOT/test/incus/private-rg-lib.sh" \
	   "$ROOT/test/incus/ha-assurance-lib.sh" \
	   "$T/test/incus/"
	cp "$ROOT/docs/ha-cluster-userspace.conf" "$T/docs/"
	echo 'xpf_enter_destructive_cluster_cell() { :; }' > "$T/test/incus/cluster-cell.sh"
	echo node0 > "$S/rg1_owner"
	echo node0 > "$S/rg2_owner"
	echo no > "$S/rg1_manual_n0"
	echo no > "$S/rg1_manual_n1"
	echo none > "$S/rg1_grace_on"
	: > "$S/events.log"
	local flag
	for flag in "$@"; do
		: > "$S/$flag"
	done
	if [[ -f "$S/start-already-split" ]]; then
		echo node1 > "$S/rg1_owner"
	fi
	local rc=0
	(
		cd "$T"
		env -u BPFRX_CLUSTER_ENV -u CLUSTER_CONF -u PROJECT_ROOT -u FW0 -u FW1 \
			PATH="$WORK/mock-bin:$PATH" \
			MOCK_STATE="$S" \
			MOCK_FW0="loss:xpf-userspace-fw0" \
			MOCK_FW1="loss:xpf-userspace-fw1" \
			PRIVRG_SPLIT_ATTEMPTS=2 \
			PRIVRG_SPLIT_INTERVAL=0 \
			PRIVRG_VIP_ATTEMPTS=2 \
			PRIVRG_VIP_INTERVAL=0 \
			bash -c 'echo $$ > "$MOCK_STATE/script.pid"; exec bash test/incus/test-private-rg.sh enable'
	) > "$S/out" 2>&1 || rc=$?
	echo "$rc" > "$S/rc"
}

assert_restored_clean() {
	local state_dir="$1"
	[[ "$(cat "$state_dir/rg1_owner")" == node0 &&
	   "$(cat "$state_dir/rg1_manual_n0")" == no &&
	   "$(cat "$state_dir/rg1_manual_n1")" == no ]]
}

# Scenario A: happy-path real manual failover forms held split (with fw1 in-grace
# peer annotation), runs 3x #7770 probes while split, then restores RG1 to node0
# (under Preempt=no) and leaves zero Manual=yes holds.
run_mock_failover_case happy
happy_S="$WORK/state-happy"
happy_rc=$(cat "$happy_S/rc")
if [[ "$happy_rc" -eq 0 ]] &&
   ! grep -q '^xpfd-cli-forbidden:' "$happy_S/events.log" &&
   grep -qx 'failover-n1:loss:xpf-userspace-fw0' "$happy_S/events.log" &&
   grep -qx 'failover-n0:loss:xpf-userspace-fw0' "$happy_S/events.log" &&
   [[ "$(grep -cx 'ping-c1:node1:node0' "$happy_S/events.log")" -eq 3 ]] &&
   ! grep -q '^ping-c1:node0:' "$happy_S/events.log" &&
   assert_restored_clean "$happy_S" &&
   awk '
     /^reset:loss:xpf-userspace-fw0$/ && !seen_fo1 { pre_r0 = 1 }
     /^reset:loss:xpf-userspace-fw1$/ && !seen_fo1 { pre_r1 = 1 }
     /^status:loss:xpf-userspace-fw0:node0:node0$/ && pre_r0 && !seen_fo1 { base0 = 1 }
     /^status:loss:xpf-userspace-fw1:node0:node0$/ && pre_r1 && !seen_fo1 { base1 = 1 }
     /^failover-n1:loss:xpf-userspace-fw0$/ { seen_fo1 = 1 }
     /^status:loss:xpf-userspace-fw0:node1:node0$/ && seen_fo1 && !seen_p1 { st0 = 1 }
     /^status:loss:xpf-userspace-fw1:node1:node0$/ && seen_fo1 && !seen_p1 { st1 = 1 }
     /^ping-c1:node1:node0$/ { seen_p1 = 1 }
     /^failover-n0:loss:xpf-userspace-fw0$/ && seen_p1 { seen_fo0 = 1 }
     /^reset:loss:xpf-userspace-fw0$/ && seen_fo0 { post_r0 = 1 }
     /^reset:loss:xpf-userspace-fw1$/ && seen_fo0 { post_r1 = 1 }
     END { exit !(pre_r0 && pre_r1 && base0 && base1 && seen_fo1 && st0 && st1 && seen_p1 && seen_fo0 && post_r0 && post_r1) }
   ' "$happy_S/events.log"; then
	ok "mock-incus happy path: pre-reset -> baseline -> cli failover -> 2-node split (in-grace) -> 3x #7770 probes -> node0 failback -> post-reset"
else
	bad "mock-incus happy path: rc=$happy_rc owner=$(cat "$happy_S/rg1_owner") m0=$(cat "$happy_S/rg1_manual_n0") m1=$(cat "$happy_S/rg1_manual_n1")"
	cat "$happy_S/out" >&2
	cat "$happy_S/events.log" >&2
fi

# Scenario B: failover CLI command exits non-zero -> FAIL loudly, zero #7770 probes, RG1 stays node0 with zero holds.
run_mock_failover_case cmd-error failover-cmd-error
err_S="$WORK/state-cmd-error"
if [[ "$(cat "$err_S/rc")" -ne 0 ]] &&
   grep -q 'failover command exited 1' "$err_S/out" &&
   grep -q 'fabric RPC authentication failed' "$err_S/out" &&
   ! grep -q 'PASS  Manual failover: connectivity preserved' "$err_S/out" &&
   ! grep -q 'PASS  Manual failover: first packet of each new flow survives' "$err_S/out" &&
   ! grep -q '^ping-c1:' "$err_S/events.log" &&
   assert_restored_clean "$err_S"; then
	ok "mock-incus failover command failure: fails loudly, skips split probes, leaves node0 clean"
else
	bad "mock-incus failover command failure: rc=$(cat "$err_S/rc")"
	cat "$err_S/out" >&2
fi

# Scenario C: failover command exits 0 (no-op) without forming split -> FAIL loudly, zero #7770 probes.
run_mock_failover_case noop failover-noop
noop_S="$WORK/state-noop"
if [[ "$(cat "$noop_S/rc")" -ne 0 ]] &&
   grep -q 'split RG state did not form' "$noop_S/out" &&
   ! grep -q 'PASS  Manual failover: VIP moved' "$noop_S/out" &&
   ! grep -q 'PASS  Manual failover: connectivity preserved' "$noop_S/out" &&
   ! grep -q 'PASS  Manual failover: first packet of each new flow survives' "$noop_S/out" &&
   ! grep -q '^ping-c1:' "$noop_S/events.log" &&
   assert_restored_clean "$noop_S"; then
	ok "mock-incus silent-noop failover: unsplit cluster fails loudly with zero false-green PASSes"
else
	bad "mock-incus silent-noop failover: rc=$(cat "$noop_S/rc")"
	cat "$noop_S/out" >&2
fi

# Scenario D: one-sided split (fw0 says RG1=node1, fw1 says RG1=node0) -> FAIL loudly, zero #7770 probes, RG1 restored to node0.
run_mock_failover_case one-sided one-sided-fw1
os_S="$WORK/state-one-sided"
if [[ "$(cat "$os_S/rc")" -ne 0 ]] &&
   grep -q 'split RG state did not form' "$os_S/out" &&
   ! grep -q 'PASS  Manual failover: first packet of each new flow survives' "$os_S/out" &&
   ! grep -q '^ping-c1:' "$os_S/events.log" &&
   assert_restored_clean "$os_S"; then
	ok "mock-incus one-sided split view: fails closed when fw1 disagrees and restores RG1 to node0"
else
	bad "mock-incus one-sided split view: rc=$(cat "$os_S/rc")"
	cat "$os_S/out" >&2
fi

# Scenario E: RG2 also moved to node1 (not a LAN/WAN split) -> FAIL loudly, zero #7770 probes, RG1 restored to node0.
run_mock_failover_case move-rg2 move-rg2-too
rg2_S="$WORK/state-move-rg2"
if [[ "$(cat "$rg2_S/rc")" -ne 0 ]] &&
   grep -q 'RG2 expected node0 primary' "$rg2_S/out" &&
   ! grep -q 'PASS  Manual failover: first packet of each new flow survives' "$rg2_S/out" &&
   ! grep -q '^ping-c1:' "$rg2_S/events.log" &&
   assert_restored_clean "$rg2_S"; then
	ok "mock-incus RG2 moved alongside RG1: rejects non-split cluster and restores RG1 to node0"
else
	bad "mock-incus RG2 moved alongside RG1: rc=$(cat "$rg2_S/rc")"
	cat "$rg2_S/out" >&2
fi

# Scenario F: split control plane formed, but WAN VIP missing on fw1 -> FAIL loudly, zero #7770 probes, RG1 restored to node0.
run_mock_failover_case vip-missing vip-missing-fw1
vip_S="$WORK/state-vip-missing"
if [[ "$(cat "$vip_S/rc")" -ne 0 ]] &&
   grep -q 'Manual failover: VIP not on fw1' "$vip_S/out" &&
   ! grep -q 'PASS  Manual failover: connectivity preserved' "$vip_S/out" &&
   ! grep -q 'PASS  Manual failover: first packet of each new flow survives' "$vip_S/out" &&
   ! grep -q '^ping-c1:' "$vip_S/events.log" &&
   assert_restored_clean "$vip_S"; then
	ok "mock-incus missing WAN VIP on fw1: fails loudly, skips split probes, restores RG1 to node0"
else
	bad "mock-incus missing WAN VIP on fw1: rc=$(cat "$vip_S/rc") owner=$(cat "$vip_S/rg1_owner")"
	cat "$vip_S/out" >&2
fi

# Scenario G: dual-VIP (WAN VIP still on fw0 after fw1 took over) -> FAIL loudly, zero #7770 probes, RG1 restored to node0.
run_mock_failover_case dual-vip dual-vip
dvip_S="$WORK/state-dual-vip"
if [[ "$(cat "$dvip_S/rc")" -ne 0 ]] &&
   grep -q 'dual-VIP' "$dvip_S/out" &&
   ! grep -q 'PASS  Manual failover: first packet of each new flow survives' "$dvip_S/out" &&
   ! grep -q '^ping-c1:' "$dvip_S/events.log" &&
   assert_restored_clean "$dvip_S"; then
	ok "mock-incus dual-VIP on fw0+fw1: fails closed, skips split probes, restores RG1 to node0"
else
	bad "mock-incus dual-VIP on fw0+fw1: rc=$(cat "$dvip_S/rc")"
	cat "$dvip_S/out" >&2
fi

# Scenario H: pre-existing stuck Manual=yes hold on fw1 -> FAIL loudly before failover.
run_mock_failover_case stuck-hold stuck-hold-fw1
hold_S="$WORK/state-stuck-hold"
if [[ "$(cat "$hold_S/rc")" -ne 0 ]] &&
   grep -q 'could not clear pre-existing RG1 manual holds' "$hold_S/out" &&
   ! grep -q '^failover-n1:' "$hold_S/events.log" &&
   ! grep -q '^ping-c1:' "$hold_S/events.log"; then
	ok "mock-incus stuck pre-existing Manual=yes hold on fw1: aborts before failover"
else
	bad "mock-incus stuck pre-existing Manual=yes hold on fw1: rc=$(cat "$hold_S/rc")"
	cat "$hold_S/out" >&2
fi

# Scenario I: cluster starts already split (RG1 already on node1) -> baseline check fails before failover.
run_mock_failover_case already-split start-already-split
as_S="$WORK/state-already-split"
if [[ "$(cat "$as_S/rc")" -ne 0 ]] &&
   grep -q 'baseline ownership is not all-node0' "$as_S/out" &&
   ! grep -q '^failover-n1:' "$as_S/events.log" &&
   ! grep -q '^ping-c1:' "$as_S/events.log"; then
	ok "mock-incus already-split baseline: fails loudly before issuing failover"
else
	bad "mock-incus already-split baseline: rc=$(cat "$as_S/rc")"
	cat "$as_S/out" >&2
fi

# Scenario J: post-test failback to node0 fails -> normal path emits FAIL loudly.
run_mock_failover_case failback-error failback-cmd-error
fb_S="$WORK/state-failback-error"
if [[ "$(cat "$fb_S/rc")" -ne 0 ]] &&
   grep -q 'failed to restore RG1 to node0 or clear manual holds' "$fb_S/out"; then
	ok "mock-incus post-test node0 failback failure: emits FAIL loudly on normal path"
else
	bad "mock-incus post-test node0 failback failure: rc=$(cat "$fb_S/rc")"
	cat "$fb_S/out" >&2
fi

# Scenario K: SIGTERM during held split -> EXIT/TERM trap restores RG1 to node0 and clears all Manual=yes holds.
run_mock_failover_case abort-split abort-during-split
ab_S="$WORK/state-abort-split"
if [[ "$(cat "$ab_S/rc")" -eq 143 ]] &&
   grep -qx 'failover-n1:loss:xpf-userspace-fw0' "$ab_S/events.log" &&
   grep -qx 'failover-n0:loss:xpf-userspace-fw0' "$ab_S/events.log" &&
   assert_restored_clean "$ab_S"; then
	ok "mock-incus SIGTERM during held split: trap restores RG1 to node0 and clears all Manual=yes holds"
else
	bad "mock-incus SIGTERM during held split: rc=$(cat "$ab_S/rc") owner=$(cat "$ab_S/rg1_owner") m0=$(cat "$ab_S/rg1_manual_n0") m1=$(cat "$ab_S/rg1_manual_n1")"
	cat "$ab_S/out" >&2
	cat "$ab_S/events.log" >&2
fi

echo "----------------------------------------"
echo "private-rg selftest: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
