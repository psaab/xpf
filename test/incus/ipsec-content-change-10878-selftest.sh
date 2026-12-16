#!/usr/bin/env bash
# Hermetic selftest for test/incus/ipsec-content-change-10878.sh (#20579).
#
# Proves that post-change verification requires replacement of the IKE SA
# itself (not just CHILD ESP SPIs and traffic selectors) on both firewalls:
#   1. Full IKE + CHILD replacement -> PASS (rc 0)
#   2. CHILD-only replacement (new ESP SPIs, narrowed /25, same IKE SPIs) -> FAIL
#   3. Single-node CHILD-only replacement (fw0 rotated, fw1 retained IKE) -> FAIL
#   4. Lingering old IKE SA in REKEYING alongside new ESTABLISHED IKE SA -> FAIL
#   5. Missing baseline or post-change fixture IKE SA (unrelated tunnel only) -> FAIL
#   6. Old ESP SPI retained despite new IKE SA -> FAIL
#   7. Old /24 selector still exposed -> FAIL
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${SCRIPT_DIR}/ipsec-content-change-10878.sh"

tmp_base="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$tmp_base"
T="$(mktemp -d "${tmp_base}/ipsec-10878-selftest.XXXXXX")"
trap 'rm -rf "$T"' EXIT

PASS=0
FAIL=0

pass() {
	PASS=$((PASS + 1))
	echo "PASS: $*"
}

fail() {
	FAIL=$((FAIL + 1))
	echo "FAIL: $*" >&2
}

FW_WAN="172.16.80.8"
PEER_WAN="172.16.80.250"
FW_LAN="172.16.50.8"
PEER_LAN="172.16.50.250"

write_xfrm_state() {
	local path="$1" src="$2" dst="$3" spi_in="$4" spi_out="$5"
	cat >"$path" <<EOF
src ${src} dst ${dst}
	proto esp spi ${spi_out} reqid 1 mode tunnel
src ${dst} dst ${src}
	proto esp spi ${spi_in} reqid 1 mode tunnel
EOF
}

write_xfrm_policy() {
	local path="$1" selector="$2"
	cat >"$path" <<EOF
src ${selector} dst 10.99.0.0/24
	dir out priority 371327
EOF
}

write_sas() {
	local path="$1" name="$2" uid="$3" state="$4" ispi="$5" rspi="$6" local_ip="$7" remote_ip="$8" selector="$9"
	cat >"$path" <<EOF
${name}: #${uid}, ${state}, IKEv2, ${ispi}_i* ${rspi}_r
  local  'xpf' @ ${local_ip}[500]
  remote 'peer' @ ${remote_ip}[500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048
  established 5s ago, rekeying in 13342s
  ${name}: #${uid}, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
    local  ${selector}
    remote 10.99.0.0/24
EOF
}

make_healthy_dir() {
	local d="$1"
	mkdir -p "$d"
	write_xfrm_state "$d/before-fw0-xfrm-state.txt" "$FW_WAN" "$PEER_WAN" 0x11110001 0x11110002
	write_xfrm_state "$d/after-fw0-xfrm-state.txt"  "$FW_WAN" "$PEER_WAN" 0x22220001 0x22220002
	write_xfrm_state "$d/before-fw1-xfrm-state.txt" "$FW_LAN" "$PEER_LAN" 0x33330001 0x33330002
	write_xfrm_state "$d/after-fw1-xfrm-state.txt"  "$FW_LAN" "$PEER_LAN" 0x44440001 0x44440002
	write_xfrm_policy "$d/after-fw0-xfrm-policy.txt" "10.0.61.0/25"
	write_xfrm_policy "$d/after-fw1-xfrm-policy.txt" "10.0.61.0/25"
	write_sas "$d/before-fw0-sas.txt" gw9506t0 1 ESTABLISHED aaaa000000000001 bbbb000000000001 "$FW_WAN" "$PEER_WAN" "10.0.61.0/24"
	write_sas "$d/after-fw0-sas.txt"  gw9506t0 2 ESTABLISHED cccc000000000001 dddd000000000001 "$FW_WAN" "$PEER_WAN" "10.0.61.0/25"
	write_sas "$d/before-fw1-sas.txt" gw9506t1 1 ESTABLISHED eeee000000000001 ffff000000000001 "$FW_LAN" "$PEER_LAN" "10.0.61.0/24"
	write_sas "$d/after-fw1-sas.txt"  gw9506t1 2 ESTABLISHED 1111000000000002 2222000000000002 "$FW_LAN" "$PEER_LAN" "10.0.61.0/25"
}

run_verify() {
	local dir="$1"
	local out rc=0
	out="$(
		FIX9506_FW_WAN4="$FW_WAN" FIX9506_PEER_WAN4="$PEER_WAN" \
		FIX9506_FW_LAN4="$FW_LAN" FIX9506_PEER_LAN4="$PEER_LAN" \
		bash "$TARGET" --verify-dir "$dir" 2>&1
	)" || rc=$?
	LAST_RC="$rc"
	LAST_OUT="$out"
}

# 1. Healthy full IKE + CHILD replacement -> PASS
make_healthy_dir "$T/healthy"
run_verify "$T/healthy"
if [[ "$LAST_RC" == "0" ]] && grep -Fq 'replaced the live IKE and CHILD SAs' <<<"$LAST_OUT"; then
	pass "healthy full IKE+CHILD replacement passes"
else
	fail "healthy replacement failed (rc=$LAST_RC): $LAST_OUT"
fi

# 2. CHILD-only replacement on both nodes (ESP SPIs + selector replaced, IKE SPIs retained) -> FAIL
make_healthy_dir "$T/child-only"
write_sas "$T/child-only/after-fw0-sas.txt" gw9506t0 1 ESTABLISHED aaaa000000000001 bbbb000000000001 "$FW_WAN" "$PEER_WAN" "10.0.61.0/25"
write_sas "$T/child-only/after-fw1-sas.txt" gw9506t1 1 ESTABLISHED eeee000000000001 ffff000000000001 "$FW_LAN" "$PEER_LAN" "10.0.61.0/25"
run_verify "$T/child-only"
if [[ "$LAST_RC" != "0" ]] && grep -Fq 'retained pre-change IKE SA SPI(s)' <<<"$LAST_OUT"; then
	pass "CHILD-only replacement with retained IKE SPIs fails loudly (#20579)"
else
	fail "CHILD-only replacement was not rejected (rc=$LAST_RC): $LAST_OUT"
fi

# 3. Single-node CHILD-only replacement (fw0 rotated IKE, fw1 retained old IKE) -> FAIL
make_healthy_dir "$T/fw1-child-only"
write_sas "$T/fw1-child-only/after-fw1-sas.txt" gw9506t1 1 ESTABLISHED eeee000000000001 ffff000000000001 "$FW_LAN" "$PEER_LAN" "10.0.61.0/25"
run_verify "$T/fw1-child-only"
if [[ "$LAST_RC" != "0" ]] && grep -Fq 'fw1 retained pre-change IKE SA SPI(s)' <<<"$LAST_OUT"; then
	pass "single-node fw1 IKE SA retention fails loudly (#20579)"
else
	fail "single-node fw1 IKE SA retention was not rejected (rc=$LAST_RC): $LAST_OUT"
fi

# 4. Lingering old IKE SA in REKEYING alongside brand-new ESTABLISHED IKE SA -> FAIL
make_healthy_dir "$T/lingering-ike"
cat >>"$T/lingering-ike/after-fw0-sas.txt" <<EOF
gw9506t0: #1, REKEYING, IKEv2, aaaa000000000001_i* bbbb000000000001_r
  local  'xpf' @ ${FW_WAN}[500]
  remote 'peer' @ ${PEER_WAN}[500]
EOF
run_verify "$T/lingering-ike"
if [[ "$LAST_RC" != "0" ]] && grep -Fq 'retained pre-change IKE SA SPI(s)' <<<"$LAST_OUT"; then
	pass "lingering old IKE SA alongside new ESTABLISHED SA fails (#20579)"
else
	fail "lingering old IKE SA was not rejected (rc=$LAST_RC): $LAST_OUT"
fi

# 5. Unrelated tunnel IKE SA only (fixture outer endpoints absent) -> FAIL
make_healthy_dir "$T/wrong-endpoints"
write_sas "$T/wrong-endpoints/after-fw0-sas.txt" other-gw 9 ESTABLISHED cccc000000000001 dddd000000000001 "198.51.100.1" "198.51.100.2" "10.0.61.0/25"
run_verify "$T/wrong-endpoints"
if [[ "$LAST_RC" != "0" ]] && grep -Fq 'post-change has no ESTABLISHED fixture IKE SA' <<<"$LAST_OUT"; then
	pass "unrelated-endpoint IKE SA cannot satisfy fixture IKE check (#20579)"
else
	fail "unrelated-endpoint IKE SA was not rejected (rc=$LAST_RC): $LAST_OUT"
fi

# 6. Old ESP SPI retained despite new IKE SA -> FAIL
make_healthy_dir "$T/stale-esp"
write_xfrm_state "$T/stale-esp/after-fw0-xfrm-state.txt" "$FW_WAN" "$PEER_WAN" 0x11110001 0x22220002
run_verify "$T/stale-esp"
if [[ "$LAST_RC" != "0" ]] && grep -Fq 'retained old fixture ESP SPI(s)' <<<"$LAST_OUT"; then
	pass "retained old ESP SPI still fails"
else
	fail "retained old ESP SPI was not rejected (rc=$LAST_RC): $LAST_OUT"
fi

# 7. Old /24 selector still exposed -> FAIL
make_healthy_dir "$T/stale-selector"
printf 'src 10.0.61.0/24 dst 10.99.0.0/24\n' >>"$T/stale-selector/after-fw1-xfrm-policy.txt"
run_verify "$T/stale-selector"
if [[ "$LAST_RC" != "0" ]] && grep -Fq 'still exposes old selector 10.0.61.0/24' <<<"$LAST_OUT"; then
	pass "exposed old /24 selector still fails"
else
	fail "exposed old /24 selector was not rejected (rc=$LAST_RC): $LAST_OUT"
fi

echo "=== SUMMARY: ${PASS} passed, ${FAIL} failed ==="
[[ "$FAIL" -eq 0 ]]
