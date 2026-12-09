#!/usr/bin/env bash
# shellcheck shell=bash
#
# Shared helpers for test-private-rg.sh (#12211). Sourced, never executed.
#
# The three defects this file exists for:
#  1. The full cycle ran `sed -i` on the TRACKED canonical conf and left it
#     dirty (legacy `no-private-rg-election;` appended) on success AND abort,
#     with no restore trap or byte-identical assert.
#  2. The VRRP presence/absence cells read an UNSCOPED `journalctl -n 100`
#     window: the absence cell passed when the start line scrolled out, and
#     the presence twin redded on the same scroll-out.
#  3. The no-multicast capture watched hardcoded `ge-0-0-1`/`ge-0-0-0`, but
#     neither canonical conf has a data-plane `ge-0/0/0` (it is the fab0
#     fabric member); the WAN RETH member differs per cluster env.
#
# All live-node access goes through `incus`, which the hermetic selftest
# (test/incus/private-rg-selftest.sh) replaces with a fixture. No direct
# network, cluster, or journal access here beyond that one seam.

# privrg_snapshot_conf <conf> <snapshot>
#   Copy <conf> byte-for-byte to <snapshot>. Refuses a missing source rather
#   than snapshotting emptiness.
privrg_snapshot_conf() {
	local conf="$1" snapshot="$2"
	if [[ ! -f "$conf" ]]; then
		echo "FATAL: privrg: refusing to snapshot missing conf: $conf" >&2
		return 1
	fi
	cp -p "$conf" "$snapshot"
}

# privrg_restore_conf <conf> <snapshot>
#   Restore <conf> from a snapshot taken by privrg_snapshot_conf. Refuses an
#   empty snapshot path rather than truncating the conf.
privrg_restore_conf() {
	local conf="$1" snapshot="$2"
	if [[ -z "$snapshot" || ! -f "$snapshot" ]]; then
		echo "FATAL: privrg: refusing to restore $conf from missing snapshot" >&2
		return 1
	fi
	cp -p "$snapshot" "$conf"
}

# privrg_conf_byte_identical <conf> <snapshot>
#   rc 0 iff <conf> is byte-identical to <snapshot> (cmp, silent).
privrg_conf_byte_identical() {
	cmp -s "$1" "$2"
}

# privrg_conf_git_clean <conf>
#   rc 0 iff <conf> has no modification vs HEAD. SKIPS (rc 2) when git is
#   unavailable, the file is outside a worktree, or the file is untracked —
#   callers must still enforce privrg_conf_byte_identical against the
#   snapshot in that case; a skip is never a pass.
privrg_conf_git_clean() {
	local conf="$1"
	command -v git >/dev/null 2>&1 || return 2
	git rev-parse --show-toplevel >/dev/null 2>&1 || return 2
	git ls-files --error-unmatch "$conf" >/dev/null 2>&1 || return 2
	git diff --quiet -- "$conf"
}

# privrg_reth_member <conf> <reth>
#   Echo the node0 physical member interface of reth0 (WAN) or reth1 (LAN),
#   as the kernel dash-name tcpdump needs (e.g. ge-0-0-2). The conf carries
#   slash-names (`ge-0/0/2`); both canonical confs spell node0 members that
#   way. rc 1 when the conf has no such member (never echo a guess).
privrg_reth_member() {
	local conf="$1" reth="$2" member
	member=$(awk -v reth="$reth" '
		$1 == "node1" { in_node1 = 1 }
		in_node1 { next }
		/^[[:space:]]*ge-[0-9/]+[[:space:]]*\{/ { iface = $1; next }
		$0 ~ "redundant-parent[[:space:]]+" reth "[;[:space:]]" {
			if (iface != "") { print iface; exit }
		}
	' "$conf")
	[[ -n "$member" ]] || return 1
	printf '%s\n' "${member//\//-}"
}

# _privrg_incus_exec <args...>
#   Run `incus exec` with a bounded timeout and closed stdin (`</dev/null`)
#   so a wedged VM or stdin consumer cannot hang under cluster locks (#19291).
#   When `incus` is a shell function (unit-test seam in private-rg-selftest.sh),
#   invoke it directly with `</dev/null` because external `timeout` cannot exec
#   shell functions.
_privrg_incus_exec() {
	if [[ "$(type -t incus 2>/dev/null || true)" == function ]]; then
		incus exec "$@" </dev/null
		return $?
	fi
	timeout -k 3 "${PRIVRG_INCUS_TIMEOUT:-15}" incus exec "$@" </dev/null
}

# privrg_xpfd_journal <node>
#   Echo the CURRENT xpfd systemd invocation's journal on <node>. The
#   _SYSTEMD_INVOCATION_ID selector excludes retained records from earlier
#   daemon invocations, while the unbounded journal query ensures an old
#   VRRP start line cannot scroll out. Refuses an empty/unreadable invocation
#   ID rather than falling back to a PID or unscoped read.
privrg_xpfd_journal() {
	local node="$1" invocation_id
	invocation_id=$(_privrg_incus_exec "$node" -- systemctl show -p InvocationID --value xpfd 2>/dev/null) || return 1
	[[ -n "$invocation_id" ]] || return 1
	_privrg_incus_exec "$node" -- journalctl -u xpfd "_SYSTEMD_INVOCATION_ID=$invocation_id" --no-pager 2>/dev/null
}

# privrg_log_has_vrrp_start <journal-text>
#   rc 0 if one captured current-invocation log contains an instance start.
privrg_log_has_vrrp_start() {
	grep -q "vrrp: instance starting" <<<"$1"
}

# privrg_log_has_vrrp_master <journal-text>
#   rc 0 if one captured current-invocation log contains a MASTER transition.
privrg_log_has_vrrp_master() {
	grep -q "vrrp: state change.*MASTER" <<<"$1"
}
# privrg_assert_running_mode <node> <private|legacy>
#   Attest the config currently loaded by the node's active store. The
#   desired mode is explicit so neither phase can pass by observing the
#   previous phase's configuration.
privrg_assert_running_mode() {
	local node="$1" expected="$2" cfg
	cfg=$(_privrg_incus_exec "$node" -- cli -c "show configuration chassis cluster | display set" 2>/dev/null) || {
		echo "FATAL: privrg: cannot read running chassis cluster config on $node" >&2
		return 1
	}
	[[ -n "$cfg" ]] || {
		echo "FATAL: privrg: running chassis cluster config is empty on $node" >&2
		return 1
	}
	if ! printf '%s\n' "$cfg" | grep -q '^set chassis cluster '; then
		echo "FATAL: privrg: running config has no readable chassis cluster set lines on $node" >&2
		return 1
	fi
	case "$expected" in
	private)
		if printf '%s\n' "$cfg" | grep -q "no-private-rg-election"; then
			echo "FATAL: privrg: $node running config still disables private RG election" >&2
			return 1
		fi
		;;
	legacy)
		if ! printf '%s\n' "$cfg" | grep -q "no-private-rg-election"; then
			echo "FATAL: privrg: $node running config does not disable private RG election" >&2
			return 1
		fi
		;;
	*)
		echo "FATAL: privrg: invalid expected running mode: $expected" >&2
		return 2
		;;
	esac
}

# privrg_assert_both_running_modes <node0> <node1> <private|legacy>
privrg_assert_both_running_modes() {
	local node0="$1" node1="$2" expected="$3"
	privrg_assert_running_mode "$node0" "$expected" &&
		privrg_assert_running_mode "$node1" "$expected"
}

# privrg_parse_rg_status <status-text> <rg>
#   Parse `show chassis cluster status` output for a single RG id.
#   Prints "<node0-state> <node1-state>" (lowercased) when exactly one header
#   for <rg> and exactly one column-0 row each for node0 and node1 exist;
#   otherwise prints "BLIND". Matches the status layout contract (#8206).
#   Accepts the normal post-commit `(local: transfer-commit grace)` peer
#   annotation as its reported state (`secondary-hold`), while rejecting
#   non-grace local overrides (e.g. `(local: peer lost)`, `(local: transfer-out
#   override)`) as `local-override` (#19291).
privrg_parse_rg_status() {
	local status_text="$1" rg="$2"
	[[ "$rg" =~ ^[0-9]+$ ]] || { printf 'BLIND\n'; return 0; }
	printf '%s\n' "$status_text" | awk -v rg="$rg" '
		/^Redundancy group:[[:space:]]/ {
			id = $3
			sub(/,$/, "", id)
			if (id == rg) {
				inrg = 1
				rg_headers++
			} else {
				inrg = 0
			}
			next
		}
		inrg && /^node0[[:space:]]/ {
			if ($4 ~ /^\(local:/ && $0 !~ /\(local: transfer-commit grace\)/) {
				n0 = "local-override"
			} else {
				n0 = tolower($3)
			}
			n0_count++
		}
		inrg && /^node1[[:space:]]/ {
			if ($4 ~ /^\(local:/ && $0 !~ /\(local: transfer-commit grace\)/) {
				n1 = "local-override"
			} else {
				n1 = tolower($3)
			}
			n1_count++
		}
		END {
			if (rg_headers != 1 || n0_count != 1 || n1_count != 1 || n0 == "" || n1 == "") {
				print "BLIND"
				exit
			}
			print n0 " " n1
		}'
}

# privrg_rg_view_settled <node0|node1> "<node0-state> <node1-state>"
#   rc 0 iff expected owner is `primary` and peer is `secondary` or
#   `secondary-hold`. Rejects BLIND, dual-primary, dual-secondary, hold, etc.
privrg_rg_view_settled() {
	local expected="$1" n0="" n1=""
	read -r n0 n1 <<<"$2"
	case "$expected" in
	node0) [[ "$n0" == primary && ( "$n1" == secondary || "$n1" == secondary-hold ) ]] ;;
	node1) [[ "$n1" == primary && ( "$n0" == secondary || "$n0" == secondary-hold ) ]] ;;
	*) return 1 ;;
	esac
}

# privrg_rg_owner_verdict <rg> <node0|node1> <fw0-status> <fw1-status>
#   Pure: both node queries must independently report <expected> primary and
#   its peer non-owning (`secondary` or `secondary-hold`) for <rg>.
#   rc 0 with no output when settled; rc 1 with reason on stdout otherwise.
privrg_rg_owner_verdict() {
	local rg="$1" expected="$2" s0="$3" s1="$4"
	local r0 r1
	if [[ ! "$rg" =~ ^[0-9]+$ ]] || [[ "$expected" != node0 && "$expected" != node1 ]]; then
		printf 'invalid RG (%s) or expected owner (%s)\n' "$rg" "$expected"
		return 1
	fi
	r0=$(privrg_parse_rg_status "$s0" "$rg")
	r1=$(privrg_parse_rg_status "$s1" "$rg")
	if privrg_rg_view_settled "$expected" "$r0" && privrg_rg_view_settled "$expected" "$r1"; then
		return 0
	fi
	printf 'RG%s expected %s primary (fw0 query: %s; fw1 query: %s)\n' "$rg" "$expected" "$r0" "$r1"
	return 1
}

# privrg_all_node0_verdict <fw0-status> <fw1-status>
#   Verify baseline/restored all-node0 ownership: both nodes must independently
#   agree RG0=node0, RG1=node0, RG2=node0.
privrg_all_node0_verdict() {
	local s0="$1" s1="$2"
	local reasons="" r="" rg
	for rg in 0 1 2; do
		if ! r=$(privrg_rg_owner_verdict "$rg" node0 "$s0" "$s1"); then
			reasons="${reasons:+${reasons}; }${r}"
		fi
	done
	if [[ -z "$reasons" ]]; then
		return 0
	fi
	printf '%s\n' "$reasons"
	return 1
}

# privrg_split_rg_verdict <fw0-status> <fw1-status>
#   Verify the held split-RG ownership required before #7770 split probes:
#   both nodes must independently agree RG0=node0, RG1=node1, RG2=node0.
#   rc 0 with no output when split is proven; rc 1 with reason on stdout.
privrg_split_rg_verdict() {
	local s0="$1" s1="$2"
	local reasons="" r=""
	if ! r=$(privrg_rg_owner_verdict 0 node0 "$s0" "$s1"); then
		reasons="${reasons:+${reasons}; }${r}"
	fi
	if ! r=$(privrg_rg_owner_verdict 1 node1 "$s0" "$s1"); then
		reasons="${reasons:+${reasons}; }${r}"
	fi
	if ! r=$(privrg_rg_owner_verdict 2 node0 "$s0" "$s1"); then
		reasons="${reasons:+${reasons}; }${r}"
	fi
	if [[ -z "$reasons" ]]; then
		return 0
	fi
	printf '%s\n' "$reasons"
	return 1
}

# privrg_wait_all_node0 <fw0> <fw1>
#   Bounded-poll BOTH nodes until both queries agree RG0=node0, RG1=node0,
#   RG2=node0. Attempt-based so stubbed sleep in selftests is deterministic.
privrg_wait_all_node0() {
	local fw0="$1" fw1="$2"
	local attempts="${PRIVRG_SPLIT_ATTEMPTS:-15}"
	local interval="${PRIVRG_SPLIT_INTERVAL:-1}"
	local attempt=0 s0 s1 reason=""
	while (( attempt < attempts )); do
		s0=$(_privrg_incus_exec "$fw0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
		s1=$(_privrg_incus_exec "$fw1" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
		if reason=$(privrg_all_node0_verdict "$s0" "$s1"); then
			return 0
		fi
		attempt=$((attempt + 1))
		if (( attempt < attempts )); then
			sleep "$interval"
		fi
	done
	printf '%s\n' "${reason:-all-node0 RG ownership check failed}"
	return 1
}

# privrg_wait_split_rg <fw0> <fw1>
#   Bounded-poll BOTH nodes until both queries agree the split formed
#   (RG0=node0, RG1=node1, RG2=node0). Attempt-based so stubbed sleep in
#   hermetic selftests is deterministic. rc 0 on settle; rc 1 with the last
#   verdict reason on stdout on failure.
privrg_wait_split_rg() {
	local fw0="$1" fw1="$2"
	local attempts="${PRIVRG_SPLIT_ATTEMPTS:-15}"
	local interval="${PRIVRG_SPLIT_INTERVAL:-1}"
	local attempt=0 s0 s1 reason=""
	while (( attempt < attempts )); do
		s0=$(_privrg_incus_exec "$fw0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
		s1=$(_privrg_incus_exec "$fw1" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
		if reason=$(privrg_split_rg_verdict "$s0" "$s1"); then
			return 0
		fi
		attempt=$((attempt + 1))
		if (( attempt < attempts )); then
			sleep "$interval"
		fi
	done
	printf '%s\n' "${reason:-split RG ownership check failed}"
	return 1
}

# privrg_addrs_has_ip <ip-addr-output> <ip>
#   rc 0 iff `ip addr show` output carries exact address <ip> (CIDR prefix
#   stripped, so .8 never matches .80).
privrg_addrs_has_ip() {
	local addrs="$1" ip="$2"
	[[ -n "$ip" ]] || return 1
	printf '%s\n' "$addrs" | awk -v target="$ip" '
		$1 == "inet" || $1 == "inet6" {
			split($2, parts, "/")
			if (parts[1] == target) { found = 1; exit }
		}
		END { exit !found }
	'
}

# privrg_wait_vip_moved <old-owner> <new-owner> <vip>
#   Bounded-poll until <new-owner> holds <vip> and <old-owner> does not
#   (fail closed if either node address read fails or returns empty output).
privrg_wait_vip_moved() {
	local old_owner="$1" new_owner="$2" vip="$3"
	local attempts="${PRIVRG_VIP_ATTEMPTS:-5}"
	local interval="${PRIVRG_VIP_INTERVAL:-1}"
	local attempt=0 old_addrs new_addrs reason=""
	while (( attempt < attempts )); do
		if ! new_addrs=$(_privrg_incus_exec "$new_owner" -- ip addr show 2>/dev/null) ||
		   [[ -z "${new_addrs//[[:space:]]/}" ]]; then
			reason="could not read addresses on ${new_owner}"
		elif ! old_addrs=$(_privrg_incus_exec "$old_owner" -- ip addr show 2>/dev/null) ||
		     [[ -z "${old_addrs//[[:space:]]/}" ]]; then
			reason="could not read addresses on ${old_owner}"
		elif ! privrg_addrs_has_ip "$new_addrs" "$vip"; then
			reason="VIP ${vip} not present on ${new_owner}"
		elif privrg_addrs_has_ip "$old_addrs" "$vip"; then
			reason="VIP ${vip} still present on ${old_owner} (dual-VIP)"
		else
			return 0
		fi
		attempt=$((attempt + 1))
		if (( attempt < attempts )); then
			sleep "$interval"
		fi
	done
	printf '%s\n' "${reason:-VIP move verification failed}"
	return 1
}

# privrg_scan_xpfd_cli_invocations <dir>
#   Static guard (#19291): fail if any non-comment line under <dir> invokes the
#   nonexistent `xpfd` `cli` subcommand. Managed-binary array literals like
#   `deploy_managed_bins=(xpfd cli ...)` are excluded because `xpfd` is preceded
#   by `=(`. Prints offending `path:lineno: line` entries and returns 1 on hit.
privrg_scan_xpfd_cli_invocations() {
	local dir="$1"
	[[ -d "$dir" ]] || {
		echo "FATAL: privrg: scan target is not a directory: $dir" >&2
		return 2
	}
	python3 - "$dir" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
pattern = re.compile(r'(?:^|[\s|;&("\'`/])(?<!=\()xpfd[ \t]+cli(?=$|[\s|;&<>)"\'`])')

def strip_unquoted_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line

hits = []
for path in sorted(root.rglob("*")):
    if not path.is_file() or "__pycache__" in path.parts:
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        continue
    for lineno, line in enumerate(text.splitlines(), 1):
        code = strip_unquoted_comment(line)
        if pattern.search(code):
            hits.append(f"{path}:{lineno}: {line.strip()}")

if hits:
    for hit in hits:
        print(hit)
    raise SystemExit(1)
PY
}
