#!/usr/bin/env bash
# #10878 live regression: a same-name PSK + traffic-selector change must
# replace the established IKE/CHILD SAs and remove the old XFRM selectors.
# Run only under the isolated-cluster lock:
#   ./test/incus/with-cluster.sh '10878 IPsec content change' -- \
#       ./test/incus/ipsec-content-change-10878.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/ipsec-9506-fixture.sh
source "${SCRIPT_DIR}/ipsec-9506-fixture.sh"

shape=v4_native
count=2
old_selector=10.0.61.0/24
new_selector=10.0.61.0/25

verify_only_dir=""
if [[ "${1:-}" == "--verify-dir" ]]; then
    verify_only_dir="${2:?usage: $0 --verify-dir <artifact-dir>}"
elif [[ $# -gt 0 ]]; then
    echo "usage: $0 [--verify-dir <artifact-dir>]" >&2
    exit 2
fi

append_selectors() {
    local set_file="$1" selector="$2" i vpn peer_ts
    for ((i = 0; i < count; i++)); do
        vpn="$(fix9506_vpn "$i")"
        peer_ts="$(fix9506_inner4 "$i")"
        printf 'set security ipsec vpn %s traffic-selector ts10878 local-ip %s\n' \
            "$vpn" "$selector"
        printf 'set security ipsec vpn %s traffic-selector ts10878 remote-ip %s\n' \
            "$vpn" "$peer_ts"
    done >>"$set_file"
}

wait_for_selectors() {
    local tag="$1" selector="$2" deadline node
    deadline=$(($(date +%s) + FIX9506_CONVERGE_TIMEOUT))
    while (( $(date +%s) < deadline )); do
        fix9506_probe_node "$FIX9506_NODE0" "$workdir" "${tag}-fw0"
        fix9506_probe_node "$FIX9506_NODE1" "$workdir" "${tag}-fw1"
        local ready=1
        for node in fw0 fw1; do
            if ! grep -Fq 'ESTABLISHED' "$workdir/${tag}-${node}-sas.txt" ||
                ! grep -Fq "$selector" "$workdir/${tag}-${node}-sas.txt" ||
                ! grep -Fq "$selector" "$workdir/${tag}-${node}-xfrm-policy.txt"; then
                ready=0
            fi
        done
        if ((ready)); then
            return 0
        fi
        sleep "$FIX9506_SA_POLL_INTERVAL"
    done
    echo "10878: timed out waiting for selector ${selector} on both firewalls" >&2
    for node in fw0 fw1; do
        for surface in sas xfrm-policy; do
            file="$workdir/${tag}-${node}-${surface}.txt"
            printf '\n--- %s ---\n' "$file" >&2
            cat "$file" >&2
        done
    done
    return 1
}

assert_old_spis_removed() {
    local dir="${1:-$workdir}"
    python3 - "$dir/before-fw0-xfrm-state.txt" \
        "$dir/after-fw0-xfrm-state.txt" "$FIX9506_FW_WAN4" \
        "$FIX9506_PEER_WAN4" "$dir/before-fw1-xfrm-state.txt" \
        "$dir/after-fw1-xfrm-state.txt" "$FIX9506_FW_LAN4" \
        "$FIX9506_PEER_LAN4" <<'PY'
import re
import sys


def tunnel_spis(path, endpoint_a, endpoint_b):
    text = open(path, encoding="utf-8").read()
    in_tunnel = False
    found = set()
    for line in text.splitlines():
        endpoints = re.search(r"\bsrc\s+(\S+)\s+dst\s+(\S+)", line)
        if endpoints:
            in_tunnel = set(endpoints.groups()) == {endpoint_a, endpoint_b}
        if in_tunnel:
            spi = re.search(r"\bspi\s+(0x[0-9a-fA-F]+)", line)
            if spi:
                found.add(spi.group(1).lower())
    return found


pairs = [
    ("fw0", sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]),
    ("fw1", sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8]),
]
for node, before_path, after_path, endpoint_a, endpoint_b in pairs:
    old = tunnel_spis(before_path, endpoint_a, endpoint_b)
    new = tunnel_spis(after_path, endpoint_a, endpoint_b)
    if len(old) < 2:
        raise SystemExit(f"10878: {node} baseline has fewer than two fixture ESP SPIs: {old}")
    if len(new) < 2:
        raise SystemExit(f"10878: {node} replacement has fewer than two fixture ESP SPIs: {new}")
    stale = old & new
    if stale:
        raise SystemExit(f"10878: {node} retained old fixture ESP SPI(s): {sorted(stale)}")
    print(f"10878: {node} old fixture ESP SPIs absent; replacement SPIs present")
PY
}

# #20579: PSK rotation must replace the IKE SA itself, not merely rekey or
# replace the CHILD SA under the pre-change IKE SA. Parse top-level IKE SA
# blocks from `swanctl --list-sas`, scoped by the fixture's outer endpoint pair,
# and fail if any baseline IKE SA SPI pair survives on either firewall.
assert_old_ike_sas_replaced() {
    local dir="${1:-$workdir}"
    python3 - "$dir/before-fw0-sas.txt" \
        "$dir/after-fw0-sas.txt" "$FIX9506_FW_WAN4" \
        "$FIX9506_PEER_WAN4" "$dir/before-fw1-sas.txt" \
        "$dir/after-fw1-sas.txt" "$FIX9506_FW_LAN4" \
        "$FIX9506_PEER_LAN4" <<'PY'
import re
import sys

IKE_HEADER_RE = re.compile(
    r"^(\S+):\s+#(\d+),\s+([A-Z_]+),\s+IKEv\d+,\s+"
    r"([0-9a-fA-F]+)_i\*?\s+([0-9a-fA-F]+)_r\*?"
)
LOCAL_IP_RE = re.compile(r"^\s+local\s+.*@\s*([0-9a-fA-F.:]+)\[\d+\]")
REMOTE_IP_RE = re.compile(r"^\s+remote\s+.*@\s*([0-9a-fA-F.:]+)\[\d+\]")


def tunnel_ike_sas(path, endpoint_a, endpoint_b):
    text = open(path, encoding="utf-8").read()
    blocks = []
    cur = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            if cur is not None:
                blocks.append(cur)
                cur = None
            m = IKE_HEADER_RE.match(line)
            if m:
                cur = {
                    "name": m.group(1),
                    "uid": m.group(2),
                    "state": m.group(3),
                    "spi_pair": f"{m.group(4).lower()}_i/{m.group(5).lower()}_r",
                    "local_ip": None,
                    "remote_ip": None,
                }
            continue
        if cur is not None:
            if cur["local_ip"] is None:
                lm = LOCAL_IP_RE.match(line)
                if lm:
                    cur["local_ip"] = lm.group(1)
            if cur["remote_ip"] is None:
                rm = REMOTE_IP_RE.match(line)
                if rm:
                    cur["remote_ip"] = rm.group(1)
    if cur is not None:
        blocks.append(cur)

    want_endpoints = {endpoint_a, endpoint_b}
    established = set()
    any_state = set()
    for blk in blocks:
        if {blk["local_ip"], blk["remote_ip"]} != want_endpoints:
            continue
        any_state.add(blk["spi_pair"])
        if blk["state"] == "ESTABLISHED":
            established.add(blk["spi_pair"])
    return established, any_state


pairs = [
    ("fw0", sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]),
    ("fw1", sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8]),
]
for node, before_path, after_path, endpoint_a, endpoint_b in pairs:
    old_est, old_any = tunnel_ike_sas(before_path, endpoint_a, endpoint_b)
    new_est, new_any = tunnel_ike_sas(after_path, endpoint_a, endpoint_b)
    if not old_est:
        raise SystemExit(
            f"10878: {node} baseline has no ESTABLISHED fixture IKE SA for "
            f"{endpoint_a}<->{endpoint_b}"
        )
    if not new_est:
        raise SystemExit(
            f"10878: {node} post-change has no ESTABLISHED fixture IKE SA for "
            f"{endpoint_a}<->{endpoint_b}"
        )
    stale = old_est & new_any
    if stale:
        raise SystemExit(
            f"10878: {node} retained pre-change IKE SA SPI(s) across PSK rotation "
            f"(CHILD-only replacement?): {sorted(stale)}"
        )
    reused = old_any & new_est
    if reused:
        raise SystemExit(
            f"10878: {node} post-change ESTABLISHED IKE SA reuses pre-change SPI(s): "
            f"{sorted(reused)}"
        )
    print(f"10878: {node} old fixture IKE SA(s) absent; replacement IKE SA(s) established")
PY
}

verify_post_change_state() {
    local dir="${1:-$workdir}" node
    for node in fw0 fw1; do
        if ! grep -Fq 'ESTABLISHED' "$dir/after-${node}-sas.txt" ||
            ! grep -Fq "$new_selector" "$dir/after-${node}-sas.txt" ||
            ! grep -Fq "$new_selector" "$dir/after-${node}-xfrm-policy.txt"; then
            echo "10878: ${node} missing expected post-change selector ${new_selector} or ESTABLISHED SA" >&2
            return 1
        fi
        if grep -Fq "$old_selector" "$dir/after-${node}-sas.txt" ||
            grep -Fq "$old_selector" "$dir/after-${node}-xfrm-policy.txt"; then
            echo "10878: ${node} still exposes old selector ${old_selector}" >&2
            return 1
        fi
    done
    assert_old_spis_removed "$dir"
    assert_old_ike_sas_replaced "$dir"
}

if [[ -n "$verify_only_dir" ]]; then
    verify_post_change_state "$verify_only_dir"
    echo "10878: PASS — rotated PSK and narrowed selector replaced the live IKE and CHILD SAs; old SPIs and /24 selector are absent"
    exit 0
fi

fix9506_require_lock || exit 2
fix9506_cluster_env

workdir="$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-ipsec-10878.XXXXXX")"
chmod 0700 "$workdir"
fixture_active=0

cleanup() {
    local rc=$? cleanup_rc=0
    trap - EXIT INT TERM
    set +e
	if ((fixture_active)); then
		if fix9506_teardown "$count" "$workdir"; then
			:
		else
			cleanup_rc=$?
		fi
	fi
    rm -rf "$workdir" || true
    if ((cleanup_rc != 0)); then
        echo "10878: fixture teardown failed" >&2
        exit 1
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Establish the old connection under its initial key, then load an explicit
# /24 proxy-ID through the normal CLI commit path so both the baseline and the
# change are same-name manager applies.
if fix9506_fixture_config_present || fix9506_peer_exists; then
    echo "10878: refusing to overwrite an existing #9506 fixture" >&2
    exit 2
fi
fix9506_require_nft
fix9506_record_parent_baseline "$workdir"
fix9506_rg_record "$workdir" >&2
fixture_active=1
rg2="$(fix9506_rg_primary "$FIX9506_NODE0" 2)"
if [[ "$rg2" != node1 ]]; then
    fix9506_rg_failover 2 1 >&2
fi
fix9506_wait_outer_paths "$shape"
fix9506_peer_up "$shape" "$count" "$workdir"
read -r set_file _ < <(fix9506_gen_config "$shape" "$count" "$workdir")
fix9506_commit_file "$FIX9506_NODE0" "$set_file" "setup-${shape}x${count}"
fix9506_install_inner_routes "$shape" "$count"
for ((i = 0; i < count; i++)); do
    half="$(fix9506_half "$i")"
    node="$FIX9506_NODE0"
    [[ "$half" == wan ]] || node="$FIX9506_NODE1"
    vpn="$(fix9506_vpn "$i")"
    if ! fix9506_remote "$node" "swanctl --list-sas | grep -Fq '$vpn:'"; then
        # The regression needs a known active old SA as its baseline. Start
        # the owner-side connection explicitly, then let converge verify it.
        fix9506_remote "$node" "timeout 30 swanctl --initiate --child '$vpn'" || \
            echo "10878: explicit baseline initiation for $vpn returned non-zero; checking convergence" >&2
    fi
done
fix9506_converge "$shape" "$count" "$workdir"
read -r set_file _ < <(fix9506_gen_config "$shape" "$count" "$workdir")
append_selectors "$set_file" "$old_selector"
fix9506_commit_file "$FIX9506_NODE0" "$set_file" baseline-10878
wait_for_selectors baseline "$old_selector"

# Record the established baseline on both nodes. The scoped SPI assertion
# below matches only the fixture's WAN/LAN outer endpoint pair.
fix9506_probe_node "$FIX9506_NODE0" "$workdir" before-fw0
fix9506_probe_node "$FIX9506_NODE1" "$workdir" before-fw1

# Update the remote peer first, then commit a same-name firewall config with
# both a rotated PSK and narrowed local selector.
FIX9506_PSK=xpf-9506-lab-psk-ROTATED-10878
FIX9506_LAN_TS="${new_selector},2001:559:8585:ef00::/64"
peer_conf="$(fix9506_peer_write_swanctl "$shape" "$count" "$workdir")"
sg incus-admin -c "incus file push $(printf '%q' "$peer_conf") $(printf '%q' "$FIX9506_PEER_REF")/etc/swanctl/conf.d/xpf-9506.conf"
fix9506_remote "$FIX9506_PEER_REF" 'swanctl --load-all' >/dev/null

read -r set_file _ < <(fix9506_gen_config "$shape" "$count" "$workdir")
append_selectors "$set_file" "$new_selector"
fix9506_commit_file "$FIX9506_NODE0" "$set_file" rotate-10878
wait_for_selectors after "$new_selector"

# The old /24 proxy-ID, old ESP SPIs, and old IKE SAs must all be replaced on
# both nodes (#10878, #20579).
verify_post_change_state "$workdir"

echo "10878: PASS — rotated PSK and narrowed selector replaced the live IKE and CHILD SAs; old SPIs and /24 selector are absent"
