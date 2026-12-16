#!/usr/bin/env bash
#
# #5024 — self-test for the shared cluster-env resolver
# (test/incus/cluster-env.sh).
#
# The HA/failover smoke scripts (test-failover.sh and siblings) read
# ONE set of variables — $FW0, $FW1, $CLUSTER_LAN_HOST — but every
# cluster env file declares its own instance names (VM0/VM1/LAN_HOST)
# and its incus remote (INCUS_REMOTE). cluster-env.sh is the bridge:
# it must
#   (1) source the LAN host from LAN_HOST (NOT a hard-coded
#       cluster-lan-host — the #5024 misdiagnosis), and
#   (2) remote-qualify every instance ref with INCUS_REMOTE, INCLUDING
#       a caller's bare override, so `CLUSTER_LAN_HOST=<name>
#       make test-failover` reaches loss:<name> and not a stray
#       default-remote instance (the #5024 second failure).
#
# This is the RED-on-regression guard for both: reverting the
# LAN_HOST fallback or the always-remote-qualify makes a case below
# fail, naming the broken invariant. It is fully hermetic — no incus,
# no cluster, no network; it only sources cluster-env.sh in a clean
# `env -i` subshell and inspects the resolved variables.
#
# Usage: ./test/incus/cluster-env-selftest.sh   (rc 0 = all pass)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ENV_SH="${PROJECT_ROOT}/test/incus/cluster-env.sh"

[[ -f "$ENV_SH" ]] || { echo "FAIL: cluster-env.sh not found at $ENV_SH" >&2; exit 1; }

PASS=0
ok()   { PASS=$((PASS + 1)); echo "PASS ($PASS): $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# resolve <VAR> [ENV=VAL ...]
#   Source cluster-env.sh in a hermetic `env -i` subshell (only PATH +
#   PROJECT_ROOT carried, plus any caller-supplied overrides) and print
#   the resolved value of <VAR>. Keeping the environment empty means the
#   test never inherits a stray FW0/BPFRX_CLUSTER_ENV from the runner.
resolve() {
	local var="$1"; shift
	env -i PATH="$PATH" PROJECT_ROOT="$PROJECT_ROOT" "$@" \
		bash -c 'source "$PROJECT_ROOT/test/incus/cluster-env.sh" >/dev/null 2>&1
		         printf "%s" "${'"$var"'-}"'
}

eq() { # eq <label> <got> <want>
	[[ "$2" == "$3" ]] || fail "$1: got '$2', want '$3'"
	ok "$1 = $2"
}

# ── Case A: default env == loss userspace cluster ────────────────────
# No BPFRX_CLUSTER_ENV in the environment -> cluster-env.sh picks the
# canonical loss-userspace-cluster.env. Every ref must be loss:-qualified
# and the LAN host must be the env's cluster-userspace-host, NOT the
# legacy cluster-lan-host.
eq "loss FW0"              "$(resolve FW0)"              "loss:xpf-userspace-fw0"
eq "loss FW1"              "$(resolve FW1)"              "loss:xpf-userspace-fw1"
eq "loss CLUSTER_LAN_HOST" "$(resolve CLUSTER_LAN_HOST)" "loss:cluster-userspace-host"
eq "loss LAN_HOST_IP"      "$(resolve LAN_HOST_IP)"      "10.0.61.102"
# #18576: loss's v4 target is .202, which only xpf-mouse-target holds
# (.200 is also answered by the external v6 box). v6 stays ::200.
eq "loss IPERF_TARGET4"    "$(resolve IPERF_TARGET4)"    "172.16.80.202"
eq "loss IPERF_TARGET6"    "$(resolve IPERF_TARGET6)"    "2001:559:8585:80::200"

# ── Case A2: tcp/udp envs derive their own wire addressing (#16305/#16306) ─
# Group12/wire gates must measure each cluster's own targets: tcp .210,
# udp .211, never the loss .200/.201 literals. DMZ (VLAN-50) probers reuse
# the iperf target octet + 1 (the mouse-target octet); the policy-deny
# sink is that same mouse target on VLAN 80.
# #16328: the VLAN-80 instance NAME is per-cluster too — tcp provisions
# xpf-tcp-target, udp xpf-udp-target (docs/incus-tcp-udp-plan.md); only
# loss has xpf-mouse-target. The DMZ prober name is shared.
# #18558: the VLAN-50 RETH octet is NOT derived from the target octet any
# more. tcp/udp held .10/.11 (octet - 200) until a live ARP probe showed both
# addresses held by non-xpf devices on the shared segment; they moved to
# .42/.43, so the gateway octet is pinned per cluster in the spec.
for spec in "tcp 10.0.62 210 xpf-tcp-target 42 a aa00" "udp 10.0.63 211 xpf-udp-target 43 b ba00"; do
	read -r cname lanpfx octet tname wan50 gw6hex lan6hex <<<"$spec"
	envfile="BPFRX_CLUSTER_ENV=test/incus/${cname}-userspace-cluster.env"
	eq "${cname} LAN_PREFIX4"   "$(resolve LAN_PREFIX4 "$envfile")"   "${lanpfx}.0/24"
	eq "${cname} DMZ_ADDR"      "$(resolve DMZ_ADDR "$envfile")"      "172.16.50.$((octet + 1))"
	eq "${cname} DMZ_TARGET_V6" "$(resolve DMZ_TARGET_V6 "$envfile")" "2001:559:8585:50::$((octet + 1))"
	eq "${cname} MOUSE_TARGET_V4" "$(resolve MOUSE_TARGET_V4 "$envfile")" "172.16.80.${octet}"
	eq "${cname} MOUSE_TARGET_NAME" "$(resolve MOUSE_TARGET_NAME "$envfile")" "${tname}"
	eq "${cname} MOUSE_TARGET_REF" "$(resolve MOUSE_TARGET_REF "$envfile")" "${cname}:${tname}"
	# #19042: inline MOUSE_TARGET_NAME override (wire-zone-matrix's DMZ prober)
	# must win under tcp/udp envs rather than being overwritten with xpf-{tcp,udp}-target.
	eq "${cname} + MOUSE_TARGET_NAME override" "$(resolve MOUSE_TARGET_NAME "$envfile" MOUSE_TARGET_NAME=xpf-zone-matrix-dmz)" "xpf-zone-matrix-dmz"
	eq "${cname} + MOUSE_TARGET_NAME override -> MOUSE_TARGET_REF" "$(resolve MOUSE_TARGET_REF "$envfile" MOUSE_TARGET_NAME=xpf-zone-matrix-dmz)" "${cname}:xpf-zone-matrix-dmz"
	eq "${cname} DMZ_TARGET_REF" "$(resolve DMZ_TARGET_REF "$envfile")" "${cname}:xpf-zone-matrix-dmz"
	eq "${cname} INCUS_REMOTE"  "$(resolve INCUS_REMOTE "$envfile")"  "${cname}"
	eq "${cname} IPERF_TARGET4" "$(resolve IPERF_TARGET4 "$envfile")" "172.16.80.${octet}"
	eq "${cname} DMZ_GW4"       "$(resolve DMZ_GW4 "$envfile")"       "172.16.50.${wan50}"
	eq "${cname} WAN_VIP4"      "$(resolve WAN_VIP4 "$envfile")"      "172.16.50.${wan50}"
	eq "${cname} WAN_GW80_4"    "$(resolve WAN_GW80_4 "$envfile")"    "172.16.80.$((octet - 200))"
	eq "${cname} WAN_GW80_6"    "$(resolve WAN_GW80_6 "$envfile")"    "2001:559:8585:80::${gw6hex}"
	eq "${cname} LAN_ROUTED_PREFIX6" "$(resolve LAN_ROUTED_PREFIX6 "$envfile")" "2001:559:8585:${lan6hex}::/56"
	eq "${cname} IPERF_TARGET6" "$(resolve IPERF_TARGET6 "$envfile")" "2001:559:8585:80::${octet}"
done
# Loss derivation must reproduce the historical literals exactly. The DMZ
# prober stays at .201 although the iperf target is .202 (#18576): the loss
# env pins it rather than taking the iperf octet + 1, which would be .203.
eq "loss LAN_PREFIX4"     "$(resolve LAN_PREFIX4)"     "10.0.61.0/24"
eq "loss DMZ_ADDR"        "$(resolve DMZ_ADDR)"        "172.16.50.201"
eq "loss DMZ_TARGET_V6"   "$(resolve DMZ_TARGET_V6)"   "2001:559:8585:50::201"
eq "loss MOUSE_TARGET_V4" "$(resolve MOUSE_TARGET_V4)" "172.16.80.201"
eq "loss MOUSE_TARGET_NAME" "$(resolve MOUSE_TARGET_NAME)" "xpf-mouse-target"
eq "loss MOUSE_TARGET_REF" "$(resolve MOUSE_TARGET_REF)" "loss:xpf-mouse-target"
eq "loss DMZ_TARGET_REF"  "$(resolve DMZ_TARGET_REF)"  "loss:xpf-zone-matrix-dmz"
eq "loss INCUS_REMOTE"    "$(resolve INCUS_REMOTE)"    "loss"
eq "loss DMZ_TARGET_PF"   "$(resolve DMZ_TARGET_PF)"   "mlx0"
eq "loss DMZ_GW4"         "$(resolve DMZ_GW4)"         "172.16.50.8"
eq "loss WAN_GW80_4"      "$(resolve WAN_GW80_4)"      "172.16.80.8"
eq "loss WAN_GW80_6"      "$(resolve WAN_GW80_6)"      ""
eq "loss LAN_ROUTED_PREFIX6" "$(resolve LAN_ROUTED_PREFIX6)" ""
eq "loss WAN_VIP4" "$(resolve WAN_VIP4)" "172.16.50.8"
eq "loss DMZ_TARGET_VLAN" "$(resolve DMZ_TARGET_VLAN)" "50"
# The loss env pins its DMZ prober with ${VAR:-...}, so a caller override
# still wins, as it does for every derived name.
eq "loss + DMZ_ADDR override" "$(resolve DMZ_ADDR DMZ_ADDR=172.16.50.99)" "172.16.50.99"
eq "loss + DMZ_TARGET_V6 override" "$(resolve DMZ_TARGET_V6 DMZ_TARGET_V6=2001:559:8585:50::99)" "2001:559:8585:50::99"
# #8259/#18576: the elephant (iperf) and mouse targets stay distinct
# addresses on loss.
loss_t4="$(resolve IPERF_TARGET4)"
[[ "$loss_t4" != "$(resolve MOUSE_TARGET_V4)" ]] \
	|| fail "loss IPERF_TARGET4 ${loss_t4} collapsed onto MOUSE_TARGET_V4 (#8259 needs two addresses)"
ok "loss IPERF_TARGET4 differs from MOUSE_TARGET_V4"
# #16213: the declarative primary alias derives from the cluster's iperf
# target — loss .202 (alias of the .201 mouse host, .200 until #18576);
# tcp/udp equal their pinned mouse address, so no second address is ever
# emitted there.
eq "loss TARGET_ALIAS_V4" "$(resolve TARGET_ALIAS_V4)" "172.16.80.202"
eq "tcp TARGET_ALIAS_V4"  "$(resolve TARGET_ALIAS_V4 BPFRX_CLUSTER_ENV=test/incus/tcp-userspace-cluster.env)" "172.16.80.210"
eq "udp TARGET_ALIAS_V4"  "$(resolve TARGET_ALIAS_V4 BPFRX_CLUSTER_ENV=test/incus/udp-userspace-cluster.env)" "172.16.80.211"
# #18576: an EMPTY alias means "no alias" (mouse-target-setup.sh), so it
# must stay empty rather than be re-derived from IPERF_TARGET4.
eq "loss empty TARGET_ALIAS_V4 stays empty" "$(resolve TARGET_ALIAS_V4 TARGET_ALIAS_V4=)" ""
# #19022: who serves iperf3 5200-5211 on the target is declared per cluster.
eq "loss MOUSE_TARGET_IPERF_PROVIDER" "$(resolve MOUSE_TARGET_IPERF_PROVIDER)" "units"
eq "tcp MOUSE_TARGET_IPERF_PROVIDER"  "$(resolve MOUSE_TARGET_IPERF_PROVIDER BPFRX_CLUSTER_ENV=test/incus/tcp-userspace-cluster.env)" "socket"
eq "udp MOUSE_TARGET_IPERF_PROVIDER"  "$(resolve MOUSE_TARGET_IPERF_PROVIDER BPFRX_CLUSTER_ENV=test/incus/udp-userspace-cluster.env)" "socket"
eq "legacy env MOUSE_TARGET_IPERF_PROVIDER" "$(resolve MOUSE_TARGET_IPERF_PROVIDER BPFRX_CLUSTER_ENV=)" "units"
# #18789: per-cluster 2 MiB hugepage target (18 bindings=1440 on loss/udp, 30 bindings=2400 on tcp).
eq "loss XPF_CLUSTER_HUGEPAGES" "$(resolve XPF_CLUSTER_HUGEPAGES)" "1440"
eq "tcp XPF_CLUSTER_HUGEPAGES"  "$(resolve XPF_CLUSTER_HUGEPAGES BPFRX_CLUSTER_ENV=test/incus/tcp-userspace-cluster.env)" "2400"
eq "udp XPF_CLUSTER_HUGEPAGES"  "$(resolve XPF_CLUSTER_HUGEPAGES BPFRX_CLUSTER_ENV=test/incus/udp-userspace-cluster.env)" "1440"
eq "legacy XPF_CLUSTER_HUGEPAGES" "$(resolve XPF_CLUSTER_HUGEPAGES BPFRX_CLUSTER_ENV=)" ""
eq "loss + XPF_CLUSTER_HUGEPAGES override" "$(resolve XPF_CLUSTER_HUGEPAGES XPF_CLUSTER_HUGEPAGES=1600)" "1600"
# Legacy (no remote): names stay bare, refs unqualified (#16328).
eq "legacy MOUSE_TARGET_REF" "$(resolve MOUSE_TARGET_REF BPFRX_CLUSTER_ENV=)" "xpf-mouse-target"
eq "legacy DMZ_TARGET_REF"   "$(resolve DMZ_TARGET_REF BPFRX_CLUSTER_ENV=)"   "xpf-zone-matrix-dmz"

# #5024 guards: the LAN host must NOT be the unreachable legacy default,
# and it must carry the loss: remote (a bare name hits the wrong remote).
lan="$(resolve CLUSTER_LAN_HOST)"
[[ "$lan" != "cluster-lan-host" ]] \
	|| fail "loss CLUSTER_LAN_HOST resolved to the legacy cluster-lan-host (#5024 LAN_HOST fallback dropped)"
[[ "$lan" == loss:* ]] \
	|| fail "loss CLUSTER_LAN_HOST '$lan' is not remote-qualified (#5024 INCUS_REMOTE prefix dropped)"
ok "loss LAN host is remote-qualified and not the legacy default"

# ── Case B: legacy local cluster (BPFRX_CLUSTER_ENV empty) ────────────
# Empty BPFRX_CLUSTER_ENV -> cluster-setup.sh local defaults, no
# INCUS_REMOTE -> bare instance names, no remote prefix.
eq "legacy FW0"              "$(resolve FW0 BPFRX_CLUSTER_ENV=)"              "xpf-fw0"
eq "legacy FW1"              "$(resolve FW1 BPFRX_CLUSTER_ENV=)"              "xpf-fw1"
eq "legacy CLUSTER_LAN_HOST" "$(resolve CLUSTER_LAN_HOST BPFRX_CLUSTER_ENV=)" "cluster-lan-host"
legacy_lan="$(resolve CLUSTER_LAN_HOST BPFRX_CLUSTER_ENV=)"
[[ "$legacy_lan" != *:* ]] \
	|| fail "legacy CLUSTER_LAN_HOST '$legacy_lan' unexpectedly carries a remote prefix"
ok "legacy LAN host stays bare (no INCUS_REMOTE, no prefix)"

# ── Case C: bare override on the loss cluster (the #5024 comment) ─────
# `CLUSTER_LAN_HOST=cluster-userspace-host make test-failover` must
# reach loss:cluster-userspace-host, NOT a bare name on the default
# remote (which died `... is not running`).
eq "loss + bare LAN override" \
	"$(resolve CLUSTER_LAN_HOST CLUSTER_LAN_HOST=cluster-userspace-host)" \
	"loss:cluster-userspace-host"
eq "loss + bare FW0 override" \
	"$(resolve FW0 FW0=custom-fw)" \
	"loss:custom-fw"

# ── Case D: fully-qualified override is idempotent (no double prefix) ─
eq "loss + qualified LAN override" \
	"$(resolve CLUSTER_LAN_HOST CLUSTER_LAN_HOST=loss:cluster-userspace-host)" \
	"loss:cluster-userspace-host"

# ── Case E: bare override on the legacy cluster stays bare ────────────
# No INCUS_REMOTE -> _xpf_cluster_ref is a no-op even for an override.
eq "legacy + bare LAN override" \
	"$(resolve CLUSTER_LAN_HOST BPFRX_CLUSTER_ENV= CLUSTER_LAN_HOST=myhost)" \
	"myhost"

# ── Case F: no cluster env re-arms the #18576 excuse ─────────────────
# test-connectivity's iperf target claim cell FAILs any second ARP holder
# unless the env names IPERF_TARGET4_KNOWN_HOLDERS (then it SKIPs). loss's
# dual-held .200 was excused that way until #18576 moved the target. A
# re-added line would quietly turn a dual holder back into a SKIP, so no
# cluster env may set it (see test-connectivity.sh iperf_target_claim_cell).
for envf in "${PROJECT_ROOT}"/test/incus/*cluster.env; do
	rel="test/incus/${envf##*/}"
	got="$(resolve IPERF_TARGET4_KNOWN_HOLDERS BPFRX_CLUSTER_ENV="$rel")"
	[[ -z "$got" ]] \
		|| fail "${rel} sets IPERF_TARGET4_KNOWN_HOLDERS='${got}': a dual iperf-target holder would SKIP instead of FAIL (#18576)"
	ok "${rel} sets no IPERF_TARGET4_KNOWN_HOLDERS"
done

# ── Case G: a value left by ANOTHER cluster's env does not leak (#18576) ─
# Every per-cluster name resolves as ${NAME:-default}, so tcp's values,
# still set in the shell (or inherited as exports), used to read as caller
# overrides on a later loss load. That is how loss resolved
# MOUSE_TARGET_V4=.210 and MOUSE_TARGET_REF=tcp:xpf-tcp-target, the
# 2026-10-24 drift of loss's mouse-addr.service.
SEQ_TMP="$(mktemp -d)"
trap 'rm -rf "$SEQ_TMP"' EXIT
cat >"${SEQ_TMP}/seq.sh" <<'SEQ'
# seq.sh <mode> <var> <first-env> <second-env> [override]
# mode shell: both loads in one shell; mode child: the second load runs in a
# child that inherits the first load's exports. [override] is shell code
# run between the two loads (a real caller override), e.g.
# "export NAME=VALUE" or "NAME=(a b)".
mode="$1" var="$2" first="$3" second="$4" override="${5:-}"
BPFRX_CLUSTER_ENV="$first"
source "$PROJECT_ROOT/test/incus/cluster-env.sh" >/dev/null 2>&1
[[ -n "$override" ]] && eval "$override"
if [[ "$mode" == child ]]; then
	BPFRX_CLUSTER_ENV="$second" VAR="$var" bash -c \
		'source "$PROJECT_ROOT/test/incus/cluster-env.sh" >/dev/null 2>&1; printf "%s" "${!VAR-}"'
else
	BPFRX_CLUSTER_ENV="$second"
	source "$PROJECT_ROOT/test/incus/cluster-env.sh" >/dev/null 2>&1
	printf "%s" "${!var-}"
fi
SEQ
seq_resolve() { # <mode> <var> <first-env> <second-env> [override]
	env -i PATH="$PATH" PROJECT_ROOT="$PROJECT_ROOT" bash "${SEQ_TMP}/seq.sh" "$@"
}
TCP_ENV=test/incus/tcp-userspace-cluster.env
UDP_ENV=test/incus/udp-userspace-cluster.env
LOSS_ENV=test/incus/loss-userspace-cluster.env
for mode in shell child; do
	eq "tcp then loss (${mode}) MOUSE_TARGET_V4"  "$(seq_resolve "$mode" MOUSE_TARGET_V4 "$TCP_ENV" "$LOSS_ENV")"  "172.16.80.201"
	eq "tcp then loss (${mode}) TARGET_ALIAS_V4"  "$(seq_resolve "$mode" TARGET_ALIAS_V4 "$TCP_ENV" "$LOSS_ENV")"  "172.16.80.202"
	eq "tcp then loss (${mode}) DMZ_ADDR"         "$(seq_resolve "$mode" DMZ_ADDR "$TCP_ENV" "$LOSS_ENV")"         "172.16.50.201"
	eq "tcp then loss (${mode}) MOUSE_TARGET_NAME" "$(seq_resolve "$mode" MOUSE_TARGET_NAME "$TCP_ENV" "$LOSS_ENV")" "xpf-mouse-target"
	eq "tcp then loss (${mode}) MOUSE_TARGET_REF" "$(seq_resolve "$mode" MOUSE_TARGET_REF "$TCP_ENV" "$LOSS_ENV")" "loss:xpf-mouse-target"
	eq "tcp then loss (${mode}) FW0"              "$(seq_resolve "$mode" FW0 "$TCP_ENV" "$LOSS_ENV")"              "loss:xpf-userspace-fw0"
	eq "loss then tcp (${mode}) MOUSE_TARGET_V4"  "$(seq_resolve "$mode" MOUSE_TARGET_V4 "$LOSS_ENV" "$TCP_ENV")"  "172.16.80.210"
	eq "loss then tcp (${mode}) MOUSE_TARGET_NAME" "$(seq_resolve "$mode" MOUSE_TARGET_NAME "$LOSS_ENV" "$TCP_ENV")" "xpf-tcp-target"
	eq "loss then tcp (${mode}) MOUSE_TARGET_REF" "$(seq_resolve "$mode" MOUSE_TARGET_REF "$LOSS_ENV" "$TCP_ENV")" "tcp:xpf-tcp-target"
	# #19042: with conditional MOUSE_TARGET_NAME in tcp/udp env files, the
	# #18576 leak guard must still clear the previous cluster's target name on switch.
	eq "tcp then udp (${mode}) MOUSE_TARGET_NAME" "$(seq_resolve "$mode" MOUSE_TARGET_NAME "$TCP_ENV" "$UDP_ENV")" "xpf-udp-target"
	eq "tcp then udp (${mode}) MOUSE_TARGET_REF"  "$(seq_resolve "$mode" MOUSE_TARGET_REF "$TCP_ENV" "$UDP_ENV")"  "udp:xpf-udp-target"
	eq "udp then tcp (${mode}) MOUSE_TARGET_NAME" "$(seq_resolve "$mode" MOUSE_TARGET_NAME "$UDP_ENV" "$TCP_ENV")" "xpf-tcp-target"
	eq "udp then tcp (${mode}) MOUSE_TARGET_REF"  "$(seq_resolve "$mode" MOUSE_TARGET_REF "$UDP_ENV" "$TCP_ENV")"  "tcp:xpf-tcp-target"
	# #19022: tcp's `socket` must not survive into loss (whose target is
	# served by mouse-iperf3 units), and loss's `units` not into tcp.
	eq "tcp then loss (${mode}) MOUSE_TARGET_IPERF_PROVIDER" "$(seq_resolve "$mode" MOUSE_TARGET_IPERF_PROVIDER "$TCP_ENV" "$LOSS_ENV")" "units"
	eq "loss then tcp (${mode}) MOUSE_TARGET_IPERF_PROVIDER" "$(seq_resolve "$mode" MOUSE_TARGET_IPERF_PROVIDER "$LOSS_ENV" "$TCP_ENV")" "socket"
	# #19016: tcp's LAN v6 return route must never leak into loss (SNATed v6),
	# and switching between routed clusters must switch both vars cleanly.
	eq "tcp then loss (${mode}) WAN_GW80_6"         "$(seq_resolve "$mode" WAN_GW80_6 "$TCP_ENV" "$LOSS_ENV")"         ""
	eq "tcp then loss (${mode}) LAN_ROUTED_PREFIX6" "$(seq_resolve "$mode" LAN_ROUTED_PREFIX6 "$TCP_ENV" "$LOSS_ENV")" ""
	eq "loss then tcp (${mode}) WAN_GW80_6"         "$(seq_resolve "$mode" WAN_GW80_6 "$LOSS_ENV" "$TCP_ENV")"         "2001:559:8585:80::a"
	eq "loss then tcp (${mode}) LAN_ROUTED_PREFIX6" "$(seq_resolve "$mode" LAN_ROUTED_PREFIX6 "$LOSS_ENV" "$TCP_ENV")" "2001:559:8585:aa00::/56"
	eq "tcp then udp (${mode}) WAN_GW80_6"          "$(seq_resolve "$mode" WAN_GW80_6 "$TCP_ENV" "$UDP_ENV")"          "2001:559:8585:80::b"
	eq "tcp then udp (${mode}) LAN_ROUTED_PREFIX6"  "$(seq_resolve "$mode" LAN_ROUTED_PREFIX6 "$TCP_ENV" "$UDP_ENV")"  "2001:559:8585:ba00::/56"
done
# loss-only names (and arrays) must not stay set when tcp is loaded next:
# Group12 would judge tcp in split mode against loss's external box.
eq "loss then tcp IPERF_TARGET_V4_V6_SAME_HOST" "$(seq_resolve shell IPERF_TARGET_V4_V6_SAME_HOST "$LOSS_ENV" "$TCP_ENV")" ""
eq "loss then tcp IPERF_TARGET6_SPLIT_HOLDER"   "$(seq_resolve shell IPERF_TARGET6_SPLIT_HOLDER "$LOSS_ENV" "$TCP_ENV")" ""
eq "loss then tcp VF_WAN_PCI (array)"           "$(seq_resolve shell VF_WAN_PCI "$LOSS_ENV" "$TCP_ENV")" ""
eq "loss then tcp VF_LAN_PCI (array)"           "$(seq_resolve shell VF_LAN_PCI "$LOSS_ENV" "$TCP_ENV")" ""
# A caller override set AFTER the first load is not a leak, and survives.
eq "tcp, override, loss: override wins" \
	"$(seq_resolve shell MOUSE_TARGET_V4 "$TCP_ENV" "$LOSS_ENV" "export MOUSE_TARGET_V4=172.16.80.99")" "172.16.80.99"
eq "tcp, override, loss (child): override wins" \
	"$(seq_resolve child MOUSE_TARGET_V4 "$TCP_ENV" "$LOSS_ENV" "export MOUSE_TARGET_V4=172.16.80.99")" "172.16.80.99"
eq "tcp, provider override, udp: override wins (#19022)" \
	"$(seq_resolve shell MOUSE_TARGET_IPERF_PROVIDER "$TCP_ENV" "$UDP_ENV" "export MOUSE_TARGET_IPERF_PROVIDER=units")" "units"
eq "tcp, MOUSE_TARGET_NAME override, tcp (child): override wins (#19042)" \
	"$(seq_resolve child MOUSE_TARGET_NAME "$TCP_ENV" "$TCP_ENV" "export MOUSE_TARGET_NAME=xpf-zone-matrix-dmz")" "xpf-zone-matrix-dmz"
eq "udp, MOUSE_TARGET_NAME override, udp (child): override wins (#19042)" \
	"$(seq_resolve child MOUSE_TARGET_NAME "$UDP_ENV" "$UDP_ENV" "export MOUSE_TARGET_NAME=xpf-zone-matrix-dmz")" "xpf-zone-matrix-dmz"
eq "tcp, MOUSE_TARGET_NAME override, udp: override wins (#19042)" \
	"$(seq_resolve shell MOUSE_TARGET_NAME "$TCP_ENV" "$UDP_ENV" "export MOUSE_TARGET_NAME=xpf-zone-matrix-dmz")" "xpf-zone-matrix-dmz"
# #18789: XPF_CLUSTER_HUGEPAGES resets across env switches (loss 1440 <-> tcp 2400), while caller overrides persist.
eq "loss -> tcp: XPF_CLUSTER_HUGEPAGES switches 1440 -> 2400 (#18789)" \
	"$(seq_resolve shell XPF_CLUSTER_HUGEPAGES "$LOSS_ENV" "$TCP_ENV")" "2400"
eq "tcp -> loss: XPF_CLUSTER_HUGEPAGES switches 2400 -> 1440 (#18789)" \
	"$(seq_resolve shell XPF_CLUSTER_HUGEPAGES "$TCP_ENV" "$LOSS_ENV")" "1440"
eq "loss, XPF_CLUSTER_HUGEPAGES override, tcp: override kept (#18789)" \
	"$(seq_resolve shell XPF_CLUSTER_HUGEPAGES "$LOSS_ENV" "$TCP_ENV" "export XPF_CLUSTER_HUGEPAGES=1600")" "1600"

# #18789 (Seat 3 P1): cluster-setup.sh sources $BPFRX_CLUSTER_ENV directly, so
# its own leak-guard preamble must reset an exported XPF_CLUSTER_HUGEPAGES from
# an earlier cluster-env.sh load while preserving genuine caller overrides.
setup_hp_resolve() { # <first_env> <second_env> [middle_cmd]
	local first="$1" second="$2" mid="${3:-}" preamble
	preamble=$(awk '/^_xpf_setup_env=/{f=1} /^# Re-exec under incus-admin/{exit} f{print}' "${SCRIPT_DIR}/cluster-setup.sh")
	[[ "$preamble" == *'source "$BPFRX_CLUSTER_ENV"'* ]] || fail "could not extract cluster-setup.sh env preamble"
	env -i PATH="$PATH" PROJECT_ROOT="$PROJECT_ROOT" SCRIPT_DIR="$SCRIPT_DIR" \
		FIRST="$first" SECOND="$second" MID="$mid" PREAMBLE="$preamble" \
		bash -c '
			BPFRX_CLUSTER_ENV="$FIRST" source "$PROJECT_ROOT/test/incus/cluster-env.sh" >/dev/null 2>&1
			[[ -n "$MID" ]] && eval "$MID"
			export BPFRX_CLUSTER_ENV="$SECOND"
			unset CLUSTER_CONF
			eval "$PREAMBLE"
			source "$PROJECT_ROOT/test/incus/deploy-lib.sh"
			CLUSTER_CONF="${CLUSTER_CONF:-${PROJECT_ROOT}/docs/ha-cluster.conf}"
			[[ "$CLUSTER_CONF" != /* ]] && CLUSTER_CONF="${PROJECT_ROOT}/${CLUSTER_CONF}"
			deploy_hugepages_target "$CLUSTER_CONF"
		'
}
LOSS_LEGACY_ENV="${PROJECT_ROOT}/test/incus/loss-cluster.env"
eq "cluster-env(loss) -> cluster-setup(tcp): resolves 2400 (#18789)" \
	"$(setup_hp_resolve "$LOSS_ENV" "$TCP_ENV")" "2400"
eq "cluster-env(tcp) -> cluster-setup(loss): resolves 1440 (#18789)" \
	"$(setup_hp_resolve "$TCP_ENV" "$LOSS_ENV")" "1440"
eq "cluster-env(tcp) -> cluster-setup(loss-cluster.env): derives 1440 (#18789)" \
	"$(setup_hp_resolve "$TCP_ENV" "$LOSS_LEGACY_ENV")" "1440"
eq "cluster-env(tcp) -> cluster-setup(empty legacy): derives 90 (#18789)" \
	"$(setup_hp_resolve "$TCP_ENV" "")" "90"
eq "cluster-env(loss) + override -> cluster-setup(tcp): keeps 1600 (#18789)" \
	"$(setup_hp_resolve "$LOSS_ENV" "$TCP_ENV" "export XPF_CLUSTER_HUGEPAGES=1600")" "1600"
# An array is compared WHOLE: changing only a later element is an override.
eq "loss, VF_WAN_PCI[1] override, tcp: array kept" \
	"$(seq_resolve shell 'VF_WAN_PCI[*]' "$LOSS_ENV" "$TCP_ENV" "VF_WAN_PCI=(0000:65:00.4 0000:65:00.9)")" "0000:65:00.4 0000:65:00.9"
# Re-loading the SAME env keeps every value (nothing is reset).
eq "loss, override, loss: override kept" \
	"$(seq_resolve shell MOUSE_TARGET_V4 "$LOSS_ENV" "$LOSS_ENV" "export MOUSE_TARGET_V4=172.16.80.99")" "172.16.80.99"

# ── Case H: census of env-file names vs the leak guard (#18576) ─────
# Every name an env file assigns must be either in cluster-env.sh's guard
# list (_xpf_cluster_env_names) or assigned by EVERY env file. Otherwise a
# load of another env leaves it set (the gap that let loss's split-mode
# names reach tcp). A new env variable cannot slip past this.
census_out="$(python3 - "$PROJECT_ROOT" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
src = (root / "test/incus/cluster-env.sh").read_text()
m = re.search(r"^_xpf_cluster_env_names=\((.*?)^\)", src, re.S | re.M)
if not m:
    print("FAIL cannot find _xpf_cluster_env_names in cluster-env.sh"); sys.exit()
guard = set(m.group(1).split())
assign = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\[[^]]*\])?(?:\+)?=", re.M)
files = sorted((root / "test/incus").glob("*cluster.env"))
names = {f.name: set(assign.findall(f.read_text())) for f in files}
# Positive controls: the parser must see the files and known names in them.
if len(files) < 4:
    print(f"FAIL census found {len(files)} *cluster.env files, want at least 4"); sys.exit()
for need, f in (("IPERF_TARGET4", "loss-userspace-cluster.env"), ("VF_WAN_PCI", "loss-userspace-cluster.env"),
                ("MOUSE_TARGET_NAME", "tcp-userspace-cluster.env")):
    if need not in names.get(f, set()):
        print(f"FAIL census parser did not see {need} in {f}"); sys.exit()
everywhere = set.intersection(*names.values())
for f, ns in sorted(names.items()):
    for n in sorted(ns - everywhere - guard):
        print(f"FAIL {f} assigns {n}, which is neither in cluster-env.sh's guard list nor assigned by every *cluster.env")
# The every-env exemption holds only for an UNCONDITIONAL assignment: a
# `${NAME:-...}` default would keep the previous env's value.
for f in files:
    for n, val in re.findall(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", f.read_text(), re.M):
        if n in everywhere - guard and re.match(r'"?\$\{' + n + r':?[-=]', val):
            print(f"FAIL {f.name} assigns exempt {n} conditionally ({val.strip()}); guard it or assign it unconditionally")
# Every name cluster-env.sh exports must be guarded, except the env selector
# itself and the guard's own record.
exported = set(" ".join(re.findall(r"^export\s+(.*)$", src, re.M)).split())
for n in sorted(exported - guard - {"PROJECT_ROOT", "BPFRX_CLUSTER_ENV", "_XPF_CLUSTER_ENV_FILE", "_XPF_CLUSTER_ENV_STATE"}):
    print(f"FAIL cluster-env.sh exports {n}, which is not in the guard list")
print(f"OK {len(files)} files, {len(set.union(*names.values()))} names, {len(guard)} guarded")
PY
)"
if grep -q '^FAIL' <<<"$census_out"; then
	fail "env-name census (#18576): $(grep '^FAIL' <<<"$census_out" | tr '\n' ' ')"
fi
ok "env-name census: ${census_out#OK }"

# #12655: an SR-IOV fabric parent without its access VLAN must fail before init
# creates any networks or profile, rather than silently becoming an untagged VF.
FABRIC_TEST_DIR="${SEQ_TMP}/fabric-vlan-required"
mkdir -p "${FABRIC_TEST_DIR}/bin"
cat >"${FABRIC_TEST_DIR}/empty-vlan.env" <<'ENV'
SRIOV_FABRIC_PARENT="ix0"
VF_FABRIC_VLAN=""
NET_FABRIC=""
NET_HEARTBEAT="xpf-12655-hb"
NET_CLAN=""
PROFILE="xpf-12655"
ENV
cat >"${FABRIC_TEST_DIR}/bin/incus" <<'INCUS'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${INCUS_CALLS:?}"
[[ "${1:-}" == "list" ]]
INCUS
chmod +x "${FABRIC_TEST_DIR}/bin/incus"
FABRIC_LOCK="${FABRIC_TEST_DIR}/cluster.lock"
: >"$FABRIC_LOCK"
exec 9>"$FABRIC_LOCK"
flock 9
export XPF_CLUSTER_LOCK="$FABRIC_LOCK"
export XPF_CLUSTER_OWNER="${FABRIC_TEST_DIR}/cluster.owner"
export XPF_CLUSTER_EPOCH_STATE_DIR="${FABRIC_TEST_DIR}/state"
export XPF_CLUSTER_EPOCH="${FABRIC_TEST_DIR}/epoch"
export XPF_CLUSTER_LOCK_HELD="${FABRIC_LOCK}:$$"
FABRIC_CALLS="${FABRIC_TEST_DIR}/incus-calls.log"
FABRIC_OUTPUT="${FABRIC_TEST_DIR}/setup-output.log"
set +e
BPFRX_CLUSTER_ENV="${FABRIC_TEST_DIR}/empty-vlan.env" \
	PATH="${FABRIC_TEST_DIR}/bin:${PATH}" INCUS_CALLS="$FABRIC_CALLS" \
	bash "${SCRIPT_DIR}/cluster-setup.sh" init >"$FABRIC_OUTPUT" 2>&1
fabric_rc=$?
set -e
[[ "$fabric_rc" -ne 0 ]] \
	|| fail "SR-IOV fabric without VF_FABRIC_VLAN unexpectedly passed init"
grep -Fq "SRIOV_FABRIC_PARENT requires VF_FABRIC_VLAN" "$FABRIC_OUTPUT" \
	|| fail "missing-VLAN init failed without naming VF_FABRIC_VLAN"
[[ "$(cat "$FABRIC_CALLS")" == "list" ]] \
	|| fail "missing-VLAN init called Incus after its harmless availability probe"
ok "SR-IOV fabric without VF_FABRIC_VLAN fails before Incus mutations"

# #20153: cos-be-contention-harness must resolve TARGET_IP and host refs AFTER
# cluster-env.sh loads BPFRX_CLUSTER_ENV (tcp/udp/loss) rather than freezing
# loss's .202 beforehand, while still letting an explicit TARGET_IP override win.
COS_CONT_DIR="${SEQ_TMP}/cos-be-contention-20153"
mkdir -p "${COS_CONT_DIR}/bin"
cat >"${COS_CONT_DIR}/bin/incus" <<'INCUS'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${INCUS_CALLS:?}"
exit 0
INCUS
chmod +x "${COS_CONT_DIR}/bin/incus"
cat >"${COS_CONT_DIR}/target-services-stub.sh" <<'TS'
#!/usr/bin/env bash
printf 'TARGET_V4=%s ARGS=%s\n' "${TARGET_V4:-}" "$*" > "${PRECHECK_OUT:?}"
exit 0
TS
chmod +x "${COS_CONT_DIR}/target-services-stub.sh"
cat >"${COS_CONT_DIR}/validator-stub.py" <<'VAL'
#!/usr/bin/env python3
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
summary = {
    "verdict": "PASS",
    "cells": [{"label": "exact5202-vs-5200", "verdict": "PASS"}],
}
(root / "summary.json").write_text(json.dumps(summary) + "\n")
sys.exit(0)
VAL
chmod +x "${COS_CONT_DIR}/validator-stub.py"

run_cos_cont_case() {
	local label="$1"
	local env_val="$2"
	local explicit_target="$3"
	local want_ip="$4"
	local want_host="$5"
	local want_fw="$6"
	local case_dir="${COS_CONT_DIR}/${label}"
	mkdir -p "${case_dir}/art"
	local precheck_file="${case_dir}/precheck.txt"
	local incus_log="${case_dir}/incus.log"
	: >"$incus_log"
	local -a env_cmd=(
		env -i
		"PATH=${COS_CONT_DIR}/bin:${PATH}"
		"INCUS_CALLS=${incus_log}"
		"PRECHECK_OUT=${precheck_file}"
		"TARGET_SERVICES=${COS_CONT_DIR}/target-services-stub.sh"
		"VALIDATOR=${COS_CONT_DIR}/validator-stub.py"
		"ARTIFACT_ROOT=${case_dir}/art"
		"USE_SG_INCUS_ADMIN=0"
		"APPLY_CONFIG=0"
		"ACTIVE_FW=${want_fw}"
		"DURATION=1"
		"DURING_CAPTURE_AFTER_SEC=0"
		"BETWEEN_PHASE_SLEEP_SEC=0"
		"CELL_FILTER=exact5202-vs-5200"
	)
	if [[ -n "$env_val" ]]; then
		env_cmd+=("BPFRX_CLUSTER_ENV=${env_val}")
	fi
	if [[ -n "$explicit_target" ]]; then
		env_cmd+=("TARGET_IP=${explicit_target}")
	fi
	"${env_cmd[@]}" bash "${SCRIPT_DIR}/cos-be-contention-harness.sh" >/dev/null 2>&1 \
		|| fail "cos-be-contention-harness (${label}) exited non-zero"
	local got_precheck got_env got_cmd
	got_precheck="$(cat "$precheck_file")"
	[[ "$got_precheck" == "TARGET_V4=${want_ip} ARGS=check 5200 5202 5210 5211" ]] \
		|| fail "cos-be-contention-harness (${label}) precheck got '${got_precheck}', want TARGET_V4=${want_ip}"
	got_env="$(cat "${case_dir}/art/measurement-environment.txt")"
	[[ "$got_env" == "$(printf 'target_v4=%s\nlan_generator=%s' "$want_ip" "$want_host")" ]] \
		|| fail "cos-be-contention-harness (${label}) measurement-environment.txt got '${got_env}'"
	got_cmd="$(cat "${case_dir}/art/exact5202-vs-5200/baseline/exact-iperf.cmd")"
	grep -Fq -- "-c ${want_ip} " <<<"$got_cmd" \
		|| fail "cos-be-contention-harness (${label}) iperf cmd missing '-c ${want_ip}': ${got_cmd}"
	grep -Fq -- "exec ${want_host} --" "$incus_log" \
		|| fail "cos-be-contention-harness (${label}) incus never targeted ${want_host}"
	ok "cos-be-contention-harness (${label}): target=${want_ip} host=${want_host}"
}

run_cos_cont_case "tcp" "${SCRIPT_DIR}/tcp-userspace-cluster.env" "" "172.16.80.210" "tcp:cluster-tcp-host" "tcp:xpf-tcp-fw0"
run_cos_cont_case "udp" "${SCRIPT_DIR}/udp-userspace-cluster.env" "" "172.16.80.211" "udp:cluster-udp-host" "udp:xpf-udp-fw0"
run_cos_cont_case "tcp-override" "${SCRIPT_DIR}/tcp-userspace-cluster.env" "172.16.80.250" "172.16.80.250" "tcp:cluster-tcp-host" "tcp:xpf-tcp-fw0"
run_cos_cont_case "default-loss" "" "" "172.16.80.202" "loss:cluster-userspace-host" "loss:xpf-userspace-fw0"

echo "ALL ${PASS} CASES PASS"
