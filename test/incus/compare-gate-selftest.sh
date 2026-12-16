#!/usr/bin/env bash
# Hermetic regression test for compare-gate identity ordering, attestation,
# fail-closed connectivity scoring, and §6.4 per-run / 2-arm pooled retransmit
# judging (#18977, #19043, #19544).
# Builds a tiny real .deb whose staged executable bytes provide the manifest
# SHA source of truth; all cell data and ledger output live under a temp dir.
# It never invokes Incus or mutates a cluster.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PR_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPARE_GATE_SCRIPT="${COMPARE_GATE_SCRIPT:-$SCRIPT_DIR/compare-gate.sh}"
if [[ "$COMPARE_GATE_SCRIPT" != /* ]]; then
	COMPARE_GATE_SCRIPT="$PR_ROOT/$COMPARE_GATE_SCRIPT"
fi
# #20588: never depend on a mutable host-local comparator under /var/worktrees.
# By default the RED-on-revert proof synthesizes a controlled pre-#18977 revert
# of COMPARE_GATE_SCRIPT inside $T; an explicit XPF_OLD_COMPARE_GATE_SCRIPT
# override must exist (missing fails closed rather than SKIP-PASSing).
OLD_COMPARE_GATE_SCRIPT="${XPF_OLD_COMPARE_GATE_SCRIPT:-}"
MODE="${1:-all}"
T="$(mktemp -d "${TMPDIR:-/tmp}/xpf-compare-gate-selftest.XXXXXX")"
trap 'rm -rf "$T"' EXIT

PASS=0
ok() { PASS=$((PASS + 1)); printf 'PASS (%d): %s\n' "$PASS" "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
PROJECT_ROOT="$PR_ROOT"
BPFRX_CLUSTER_ENV=test/incus/loss-userspace-cluster.env
export PROJECT_ROOT BPFRX_CLUSTER_ENV
source "$SCRIPT_DIR/cluster-env.sh"
NODE0_REF="$FW0"
NODE1_REF="$FW1"
[[ -n "$NODE0_REF" && -n "$NODE1_REF" && "$NODE0_REF" != "$NODE1_REF" ]] || {
	printf 'FAIL: cluster env did not provide two distinct node refs\n' >&2
	exit 2
}

BUILD_SHA=1111111111111111111111111111111111111111
VERSION="9.9.0+g${BUILD_SHA:0:12}"
RUNTIME_VERSION="working-${VERSION}"
CLI_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

# Build a proper Debian package with the same staged-member layout consumed by
# deploy_manifest_sha_from_deb. The hashes are from the bytes dpkg-deb packs.
mkdir -p "$T/pkg/DEBIAN" "$T/pkg/usr/local/share/xpf/staged"
chmod 0755 "$T/pkg/DEBIAN"
cat >"$T/pkg/DEBIAN/control" <<EOF
Package: xpf
Version: $VERSION
Architecture: amd64
Maintainer: selftest <noreply@example.invalid>
Description: compare-gate hermetic selftest fixture
EOF
printf 'selftest xpfd payload\n' >"$T/pkg/usr/local/share/xpf/staged/xpfd"
printf 'selftest userspace helper payload\n' >"$T/pkg/usr/local/share/xpf/staged/xpf-userspace-dp"
XPFD_SHA="$(sha256sum "$T/pkg/usr/local/share/xpf/staged/xpfd" | cut -d' ' -f1)"
HELPER_SHA="$(sha256sum "$T/pkg/usr/local/share/xpf/staged/xpf-userspace-dp" | cut -d' ' -f1)"
dpkg-deb --build "$T/pkg" "$T/fixture.deb" >/dev/null

mkdir -p "$T/pkg-ctrl/DEBIAN" "$T/pkg-ctrl/usr/local/share/xpf/staged"
chmod 0755 "$T/pkg-ctrl/DEBIAN"
cat >"$T/pkg-ctrl/DEBIAN/control" <<EOF
Package: xpf
Version: 9.9.0+gmaster
Architecture: amd64
Maintainer: selftest <noreply@example.invalid>
Description: compare-gate hermetic master control fixture
EOF
printf 'selftest master control xpfd payload\n' >"$T/pkg-ctrl/usr/local/share/xpf/staged/xpfd"
printf 'selftest master control helper payload\n' >"$T/pkg-ctrl/usr/local/share/xpf/staged/xpf-userspace-dp"
CTRL_RUN_SHA="$(sha256sum "$T/pkg-ctrl/usr/local/share/xpf/staged/xpfd" | cut -d' ' -f1)"
CTRL_HELPER_SHA="$(sha256sum "$T/pkg-ctrl/usr/local/share/xpf/staged/xpf-userspace-dp" | cut -d' ' -f1)"
dpkg-deb --build "$T/pkg-ctrl" "$T/control-fixture.deb" >/dev/null

write_identity_record() {
	local idx="$1" host="$2"
	local source_sha="${3:-$BUILD_SHA}" running_sha="${4:-$XPFD_SHA}"
	local helper_sha="${5:-$HELPER_SHA}" deb_version="${6:-$VERSION}"
	printf 'node%s=%s source_sha=%s manifest_sha=%s running_sha=%s cli_sha=%s helper_sha=%s deb_version=%s xpfd_version=%s\n' \
		"$idx" "$host" "$source_sha" "$XPFD_SHA" "$running_sha" "$CLI_SHA" "$helper_sha" "$deb_version" "$RUNTIME_VERSION"
}

write_valid_identity() {
	local out="$1" prefix="${2:-}"
	{
		if [[ -n "$prefix" ]]; then
			printf '%s\n' \
				'cell_mode=pr' \
				'cell_start_epoch=1793788547' \
				'cell_start_utc=2026-11-04T10:35:47+00:00' \
				'source_root=/fixture/source' \
				"source_sha=$BUILD_SHA" \
				"package=$T/fixture.deb" \
				"package_version=$VERSION" \
				"runtime_VERSION=$RUNTIME_VERSION"
		fi
		write_identity_record 0 "$NODE0_REF"
		write_identity_record 1 "$NODE1_REF"
	} >"$out"
}

write_identity_variant() {
	local out="$1" kind="$2"
	case "$kind" in
	valid) write_valid_identity "$out" ;;
	header) write_valid_identity "$out" header ;;
	incident)
		# Exact incident shape: eight cell-identity headers followed by two
		# node-prefixed records without running_sha or manifest_sha.
		{
			printf '%s\n' \
				'cell_mode=pr' \
				'cell_start_epoch=1793788547' \
				'cell_start_utc=2026-11-04T10:35:47+00:00' \
				'source_root=/fixture/source' \
				"source_sha=$BUILD_SHA" \
				"package=$T/fixture.deb" \
				"package_version=$VERSION" \
				"runtime_VERSION=$RUNTIME_VERSION"
			printf 'node0=%s source_sha=%s helper_sha=%s deb_version=%s xpfd_version=%s\n' "$NODE0_REF" "$BUILD_SHA" "$HELPER_SHA" "$VERSION" "$RUNTIME_VERSION"
			printf 'node1=%s source_sha=%s helper_sha=%s deb_version=%s xpfd_version=%s\n' "$NODE1_REF" "$BUILD_SHA" "$HELPER_SHA" "$VERSION" "$RUNTIME_VERSION"
		} >"$out"
		;;
	missing-node)
		write_identity_record 0 "$NODE0_REF" >"$out"
		;;
	duplicate-node)
		{
			write_identity_record 0 "$NODE0_REF"
			write_identity_record 0 "$NODE0_REF"
			write_identity_record 1 "$NODE1_REF"
		} >"$out"
		;;
	duplicate-key)
		{
			printf 'node0=%s source_sha=%s manifest_sha=%s running_sha=%s running_sha=%s cli_sha=%s helper_sha=%s deb_version=%s xpfd_version=%s\n' \
				"$NODE0_REF" "$BUILD_SHA" "$XPFD_SHA" "$XPFD_SHA" "$XPFD_SHA" "$CLI_SHA" "$HELPER_SHA" "$VERSION" "$RUNTIME_VERSION"
			write_identity_record 1 "$NODE1_REF"
		} >"$out"
		;;
	wrong-node-host)
		{
			write_identity_record 0 "$NODE1_REF"
			write_identity_record 1 "$NODE1_REF"
		} >"$out"
		;;
	missing-key)
		{
			printf 'node0=%s source_sha=%s manifest_sha=%s running_sha=%s deb_version=%s\n' "$NODE0_REF" "$BUILD_SHA" "$XPFD_SHA" "$XPFD_SHA" "$VERSION"
			write_identity_record 1 "$NODE1_REF"
		} >"$out"
		;;
	bad-running-sha)
		{
			write_identity_record 0 "$NODE0_REF" "$BUILD_SHA" 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
			write_identity_record 1 "$NODE1_REF" "$BUILD_SHA" 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
		} >"$out"
		;;
	bad-helper-sha)
		write_identity_record 0 "$NODE0_REF" "$BUILD_SHA" "$XPFD_SHA" 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' >"$out"
		write_identity_record 1 "$NODE1_REF" >>"$out"
		;;
	bad-deb-version)
		{
			write_identity_record 0 "$NODE0_REF" "$BUILD_SHA" "$XPFD_SHA" "$HELPER_SHA" '9.9.1+g111111111111'
			write_identity_record 1 "$NODE1_REF"
		} >"$out"
		;;
	bad-source-sha)
		{
			write_identity_record 0 "$NODE0_REF" '2222222222222222222222222222222222222222'
			write_identity_record 1 "$NODE1_REF"
		} >"$out"
		;;
	empty) : >"$out" ;;
	*) fail "unknown identity fixture $kind" ;;
	esac
}

write_summary() {
	local path="$1" mode="$2"
	mkdir -p "$(dirname "$path")"
	printf 'cell\tcommand_rc\treceiver_bps\treceiver_bytes\tretransmits\n' >"$path"
	[[ "$mode" == empty ]] && return 0
	local name retr
	for name in single-v4-push single-v4-reverse single-v6-push single-v6-reverse \
		multi-v4-r1 multi-v4-r2 multi-v4-r3 multi-v4-r4 multi-v4-r5 \
		multi-v6-r1 multi-v6-r2 multi-v6-r3 multi-v6-r4 multi-v6-r5; do
		retr=1
		if [[ "$mode" == fail && "$name" == single-v6-reverse ]]; then retr=2; fi
		printf '%s\t0\t1000\t1000\t%s\n' "$name" "$retr" >>"$path"
	done
}

write_connectivity_log() {
	local path="$1" kind="$2"
	mkdir -p "$(dirname "$path")"
	case "$kind" in
	pass)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	tracked-fail)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  FAIL  cluster: fw0 → fw1 fabric (10.99.13.2)
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 1 failed, 1 skipped
EOF
		;;
	tracked-fail-dup)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  FAIL  cluster: fw0 → fw1 fabric (10.99.13.2)
  FAIL  cluster: fw0 → fw1 fabric (10.99.13.2)
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 2 failed, 1 skipped
EOF
		;;
	new-fail)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  FAIL  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 3 passed, 1 failed, 1 skipped
EOF
		;;
	new-fail-plus-ordinary-void)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  FAIL  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)
  VOID  cluster: Group12 read-only neighbor identity on the RG owner: target neighbor incomplete

  Results: 3 passed, 1 failed, 1 skipped
EOF
		;;
	empty)
		: >"$path"
		;;
	void-only)
		cat >"$path" <<EOF
==> Cluster HA ($NODE0_REF + $NODE1_REF)
ABORT_CAUSE=hugepages: 4 KiB fallback on $NODE0_REF
  VOID  cluster: 2 MiB hugepage backing and sysctl persistence on $NODE0_REF and $NODE1_REF (#18789): 4 KiB fallback
ABORT_CAUSE=key-id-parity: active.json key ID mismatch
  VOID  cluster: 5-way control-link key-ID parity (host, disk, active.json) on $NODE0_REF and $NODE1_REF (#18991): ABORT_CAUSE=key-id-parity: active.json key ID mismatch

  Results: 0 passed, 0 failed, 0 skipped
EOF
		;;
	pass-plus-void-only)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  VOID  cluster: 5-way control-link key-ID parity (host, disk, active.json) on $NODE0_REF and $NODE1_REF (#18991): key ID mismatch on $NODE1_REF
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	pass-plus-abort-cause-only)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
ABORT_CAUSE=key-id-parity: active.json key ID mismatch on $NODE1_REF
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	f158-start-no-summary)
		cat >"$path" <<EOF
==> Cluster HA ($NODE0_REF + $NODE1_REF)
VOID: shared-cluster lock /var/lock/xpf-cluster.lock is held by another lane at connectivity start probe — samples taken under contention are discarded (no summary)
EOF
		;;
	f158-end-after-fail)
		cat >"$path" <<EOF
==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  FAIL  cluster: fw0 → WAN gateway (172.16.50.1)
VOID: shared-cluster lock owner epoch/identity changed during connectivity sampling window — samples taken across lock contention are discarded (no summary)
EOF
		;;
	truncated-no-summary)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)
EOF
		;;
	cluster-skipped)
		cat >"$path" <<EOF
==> Cluster HA ($NODE0_REF + $NODE1_REF)
  SKIP  $NODE0_REF or $NODE1_REF not running — skipping cluster tests

  Results: 0 passed, 0 failed, 1 skipped
EOF
		;;
	standalone-only-cluster-skipped)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  PASS  standalone: xpfd service active

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  SKIP  $NODE0_REF or $NODE1_REF not running — skipping cluster tests

  Results: 1 passed, 0 failed, 1 skipped
EOF
		;;
	standalone-fail-cluster-skipped)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  FAIL  standalone: xpfd service active

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  SKIP  $NODE0_REF or $NODE1_REF not running — skipping cluster tests

  Results: 0 passed, 1 failed, 1 skipped
EOF
		;;
	preflight-bypass-skip)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  SKIP  cluster: 2 MiB hugepage backing and sysctl persistence on $NODE0_REF and $NODE1_REF (XPF_REQUIRE_HUGEPAGES=0)
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 2 skipped
EOF
		;;
	fewer-cluster-cells)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1

  Results: 2 passed, 0 failed, 1 skipped
EOF
		;;
	duplicate-cluster-padding)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	swapped-cluster-cell)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: synthetic replacement cell

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	summary-body-mismatch)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 5 passed, 0 failed, 1 skipped
EOF
		;;
	skip-count-mismatch)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 2 skipped
EOF
		;;
	summary-missing-skipped-field)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed
EOF
		;;
	multiple-summaries)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	wrapper-recorded-void)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
harness-result: recorded test-connectivity loss-userspace-cluster verdict=VOID
EOF
		;;
	wrapper-no-row-written)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
harness-result: NO ROW WRITTEN for gate 'test-connectivity' (verdict was PASS)
EOF
		;;
	clock-void)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
CLOCK_VOID: no time source available
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	clock-resync)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
CLOCK_PRECONDITION: resync=1 converged=- verdict=PASS
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	clock-precond-void)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
CLOCK_PRECONDITION: resync=0 converged=0 verdict=VOID
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	fatal-marker)
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
FATAL: unexpected preflight abort
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	long-void-reason)
		local pad
		pad=$(python3 -c 'print("x" * 450)')
		cat >"$path" <<EOF
==> Standalone firewall (xpf-fw)
  SKIP  xpf-fw not running — skipping standalone tests

==> Cluster HA ($NODE0_REF + $NODE1_REF)
  PASS  cluster: xpfd service active on fw0
  PASS  cluster: xpfd service active on fw1
  VOID  cluster: oversized diagnostic detail $pad
  PASS  cluster: fw0 → WAN gateway (172.16.50.1)
  PASS  cluster: LAN host → internet (1.1.1.1)

  Results: 4 passed, 0 failed, 1 skipped
EOF
		;;
	*)
		fail "unknown connectivity fixture $kind"
		;;
	esac
}

MASTER_SHA_A=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
MASTER_SHA_B=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
write_control_identity() {
	local out="$1" sha="$2" ver="${3:-9.9.0+gmaster}"
	{
		printf 'package=%s\n' "$T/control-fixture.deb"
		printf 'node0=%s source_sha=%s manifest_sha=%s running_sha=%s cli_sha=%s helper_sha=%s deb_version=%s xpfd_version=working-%s\n' \
			"$NODE0_REF" "$sha" "$CTRL_RUN_SHA" "$CTRL_RUN_SHA" "$CLI_SHA" "$CTRL_HELPER_SHA" "$ver" "$ver"
		printf 'node1=%s source_sha=%s manifest_sha=%s running_sha=%s cli_sha=%s helper_sha=%s deb_version=%s xpfd_version=working-%s\n' \
			"$NODE1_REF" "$sha" "$CTRL_RUN_SHA" "$CTRL_RUN_SHA" "$CLI_SHA" "$CTRL_HELPER_SHA" "$ver" "$ver"
	} >"$out"
}

setup_window() {
	local name="$1" identity_kind="$2" measurement="$3"
	RUN="$T/$name"
	BASE="$RUN/baseline"
	PR="$RUN/pr"
	CONTROL="$RUN/control"
	OUT="$RUN/comparison"
	LEDGER="$RUN/ledger"
	mkdir -p "$BASE/throughput" "$BASE/connectivity" "$PR/throughput" "$PR/connectivity" "$CONTROL/throughput" "$CONTROL/connectivity" "$OUT" "$LEDGER"
	write_summary "$BASE/throughput/summary.tsv" full
	write_summary "$PR/throughput/summary.tsv" "$measurement"
	write_summary "$CONTROL/throughput/summary.tsv" full
	printf 'throughput_rc=0\n' >"$BASE/throughput-result.txt"
	printf 'throughput_rc=0\n' >"$PR/throughput-result.txt"
	printf 'throughput_rc=0\n' >"$CONTROL/throughput-result.txt"
	printf 'post_health_rc=0\n' >"$BASE/post-health-result.txt"
	printf 'post_health_rc=0\n' >"$PR/post-health-result.txt"
	write_connectivity_log "$BASE/connectivity/connectivity.log" pass
	write_connectivity_log "$PR/connectivity/connectivity.log" pass
	write_connectivity_log "$CONTROL/connectivity/connectivity.log" pass
	printf 'verdict=PASS\n' >"$PR/connectivity-comparison.txt"
	write_identity_variant "$PR/deployed-identity.txt" "$identity_kind"
	write_control_identity "$CONTROL/deployed-identity.txt" "$MASTER_SHA_A"
}

run_gate() {
	local gate_id="${1:-xpf-compare-gate-selftest}"
	if XPF_LEDGER="$LEDGER" XPF_GATE_ID="$gate_id" \
		bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
		"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" >"$RUN/stdout" 2>"$RUN/stderr"; then
		GATE_RC=0
	else
		GATE_RC=$?
	fi
}

run_gate_without_id() {
	if env -u XPF_GATE_ID XPF_LEDGER="$LEDGER" \
		bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
		"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" >"$RUN/stdout" 2>"$RUN/stderr"; then
		GATE_RC=0
	else
		GATE_RC=$?
	fi
}

ledger_count() {
	find "$LEDGER" -maxdepth 1 -type f -name '*.json' -print | wc -l
}

assert_judged() {
	local expected="$1" label="$2" diag="${3:-}"
	[[ "$GATE_RC" -eq 0 ]] || fail "$label exited $GATE_RC: $(cat "$RUN/stderr")"
	[[ "$(grep -c '^verdict=' "$RUN/stdout")" -eq 1 ]] || fail "$label did not print exactly one verdict"
	grep -qx "verdict=$expected" "$RUN/stdout" || fail "$label printed the wrong verdict"
	[[ -f "$OUT/gate-decision.txt" ]] || fail "$label did not write $OUT/gate-decision.txt"
	[[ "$(tail -n 1 "$OUT/gate-decision.txt")" == "verdict=$expected" ]] || fail "$label gate-decision.txt did not end with verdict=$expected"
	if [[ "$expected" == VOID ]]; then
		if grep -q '^FAIL:' "$OUT/gate-decision.txt"; then
			fail "$label leaked FAIL line into VOID gate-decision.txt: $(grep '^FAIL:' "$OUT/gate-decision.txt")"
		fi
	fi
	if [[ -n "$diag" ]]; then
		grep -qF -- "$diag" "$OUT/gate-decision.txt" || fail "$label gate-decision.txt missing expected diagnostic '$diag'"
	fi
	[[ "$(ledger_count)" -eq 1 ]] || fail "$label wrote $(ledger_count) ledger shards, expected exactly one"
	python3 - "$LEDGER" "$expected" "$diag" <<'PY'
import json, pathlib, sys
paths = list(pathlib.Path(sys.argv[1]).glob("*.json"))
assert len(paths) == 1, paths
row = json.loads(paths[0].read_text())
expected, diag = sys.argv[2], sys.argv[3]
assert row["verdict"] == expected, row
if expected == "VOID":
    vr = row.get("void_reason", "")
    assert vr, row
    assert "\n" not in vr and "\t" not in vr, row
    assert len(vr) <= 400, (len(vr), vr)
    if diag:
        assert diag in vr, (diag, vr)
else:
    assert row.get("void_reason", "") == "", row
assert row["gate"] == "xpf-compare-gate-selftest", row
assert row["exe_check"] == "MATCH", row
assert row["helper_exe_check"] == "MATCH", row
assert row["running_exe_sha256"] == row["build_exe_sha256"], row
assert row["running_exe_sha256_peer"] == row["build_exe_sha256"], row
assert row["running_helper_exe_sha256"] == row["build_helper_exe_sha256"], row
assert row["running_helper_exe_sha256_peer"] == row["build_helper_exe_sha256"], row
PY
}

assert_rejected_before_verdict() {
	local label="$1"
	[[ "$GATE_RC" -ne 0 ]] || fail "$label unexpectedly succeeded"
	if grep -q '^verdict=' "$RUN/stdout"; then
		fail "$label printed a verdict before rejecting identity: $(grep '^verdict=' "$RUN/stdout")"
	fi
	[[ "$(ledger_count)" -eq 0 ]] || fail "$label wrote a judged shard"
	ok "$label is rejected pre-verdict with no ledger shard"
}

case_incident() {
	setup_window incident incident fail
	run_gate
	assert_rejected_before_verdict 'incident 8-header/missing-running-sha fixture'
}

if [[ "$MODE" != all && "$MODE" != incident-only && "$MODE" != revert-only ]]; then
	fail "usage: $0 [all|incident-only|revert-only]"
fi

run_red_on_revert_proof() {
	# #20588: build a hermetic controlled revert of the repo's compare-gate.sh
	# under $T that computes and prints the verdict BEFORE validating PR
	# identity (the exact #18977 verdict-before-abort defect), with zero
	# host-local file dependency.
	local revert_script
	if [[ -n "$OLD_COMPARE_GATE_SCRIPT" ]]; then
		[[ -f "$OLD_COMPARE_GATE_SCRIPT" ]] \
			|| fail "explicit XPF_OLD_COMPARE_GATE_SCRIPT does not exist: $OLD_COMPARE_GATE_SCRIPT"
		revert_script="$(readlink -f "$OLD_COMPARE_GATE_SCRIPT")"
	else
		revert_script="$T/reverted-compare-gate.sh"
		python3 - "$COMPARE_GATE_SCRIPT" "$revert_script" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old_call = 'validate_pr_identity "PR" "$PR_OUT" "$PR_DEB" "$PR_DEB_VERSION" "$PR_SHA"'
emit_anchor = 'if [[ "$verdict" == VOID ]]; then'
if old_call not in src or emit_anchor not in src:
    raise SystemExit("failed to locate pre-verdict identity / emit anchors for revert mutation")
mutated = src.replace(
    old_call,
    'VALIDATED_XPFD_SHA="" VALIDATED_HELPER_SHA="" VALIDATED_RUN_SHA0="" VALIDATED_RUN_SHA1="" VALIDATED_RUN_HELPER0="" VALIDATED_RUN_HELPER1=""',
    1,
).replace(
    emit_anchor,
    '[[ -f "$OUT/gate-decision.txt" ]] && cat "$OUT/gate-decision.txt"\n'
    + old_call
    + "\n"
    + emit_anchor,
    1,
)
pathlib.Path(sys.argv[2]).write_text(mutated, encoding="utf-8")
PY
		chmod 0755 "$revert_script"
	fi
	local saved_script="$COMPARE_GATE_SCRIPT"
	COMPARE_GATE_SCRIPT="$revert_script"
	setup_window revert-red incident fail
	run_gate
	COMPARE_GATE_SCRIPT="$saved_script"
	[[ "$GATE_RC" -ne 0 ]] || fail 'reverted comparator unexpectedly emitted a successful judgment for incident fixture'
	grep -qx 'verdict=FAIL' "$RUN/stdout" || fail 'reverted comparator did not reproduce verdict-before-abort behavior'
	[[ "$(ledger_count)" -eq 0 ]] || fail 'reverted comparator unexpectedly wrote an incident shard'
	ok 'RED-on-revert: hermetic reverted comparator prints verdict=FAIL before aborting without a shard'
}

if [[ "$MODE" == revert-only ]]; then
	run_red_on_revert_proof
	printf 'ALL %d REVERT CASE PASS\n' "$PASS"
	exit 0
fi

case_incident
if [[ "$MODE" == incident-only ]]; then
	printf 'ALL %d INCIDENT CASE PASS\n' "$PASS"
	exit 0
fi

# Build a second .deb fixture with a bumped version (same BUILD_SHA, distinct
# xpfd bytes) to exercise pair-2 repeat attestation under apt non-downgrade.
VERSION2="9.9.1+g${BUILD_SHA:0:12}"
RUNTIME_VERSION2="working-${VERSION2}"
mkdir -p "$T/pkg2/DEBIAN" "$T/pkg2/usr/local/share/xpf/staged"
chmod 0755 "$T/pkg2/DEBIAN"
cat >"$T/pkg2/DEBIAN/control" <<EOF
Package: xpf
Version: $VERSION2
Architecture: amd64
Maintainer: selftest <noreply@example.invalid>
Description: compare-gate hermetic repeat selftest fixture
EOF
printf 'selftest xpfd payload repeat v2\n' >"$T/pkg2/usr/local/share/xpf/staged/xpfd"
printf 'selftest userspace helper payload\n' >"$T/pkg2/usr/local/share/xpf/staged/xpf-userspace-dp"
XPFD_SHA2="$(sha256sum "$T/pkg2/usr/local/share/xpf/staged/xpfd" | cut -d' ' -f1)"
dpkg-deb --build "$T/pkg2" "$T/fixture-repeat.deb" >/dev/null

write_repeat_identity() {
	local out="$1"
	{
		printf 'node0=%s source_sha=%s manifest_sha=%s running_sha=%s cli_sha=%s helper_sha=%s deb_version=%s xpfd_version=%s\n' \
			"$NODE0_REF" "$BUILD_SHA" "$XPFD_SHA2" "$XPFD_SHA2" "$CLI_SHA" "$HELPER_SHA" "$VERSION2" "$RUNTIME_VERSION2"
		printf 'node1=%s source_sha=%s manifest_sha=%s running_sha=%s cli_sha=%s helper_sha=%s deb_version=%s xpfd_version=%s\n' \
			"$NODE1_REF" "$BUILD_SHA" "$XPFD_SHA2" "$XPFD_SHA2" "$CLI_SHA" "$HELPER_SHA" "$VERSION2" "$RUNTIME_VERSION2"
	} >"$out"
}

write_custom_summary() {
	local path="$1" single_csv="$2" v4_csv="$3" v6_csv="$4"
	mkdir -p "$(dirname "$path")"
	python3 - "$path" "$single_csv" "$v4_csv" "$v6_csv" <<'PY'
import pathlib, sys
out = pathlib.Path(sys.argv[1])
singles = [x.strip() for x in sys.argv[2].split(",")]
v4 = [x.strip() for x in sys.argv[3].split(",")]
v6 = [x.strip() for x in sys.argv[4].split(",")]
assert len(singles) == 4 and len(v4) == 5 and len(v6) == 5
rows = ["cell\tcommand_rc\treceiver_bps\treceiver_bytes\tretransmits"]
for name, val in zip(("single-v4-push", "single-v4-reverse", "single-v6-push", "single-v6-reverse"), singles):
    rows.append(f"{name}\t0\t1000\t1000\t{val}")
for i, val in enumerate(v4, 1):
    rows.append(f"multi-v4-r{i}\t0\t1000\t1000\t{val}")
for i, val in enumerate(v6, 1):
    rows.append(f"multi-v6-r{i}\t0\t1000\t1000\t{val}")
out.write_text("\n".join(rows) + "\n")
PY
}

setup_repeat_dirs() {
	PR2="$RUN/pr2"
	CONTROL2="$RUN/control2"
	mkdir -p "$PR2/throughput" "$CONTROL2/throughput"
	write_summary "$PR2/throughput/summary.tsv" full
	write_summary "$CONTROL2/throughput/summary.tsv" full
	printf 'throughput_rc=0\n' >"$PR2/throughput-result.txt"
	printf 'throughput_rc=0\n' >"$CONTROL2/throughput-result.txt"
	printf 'post_health_rc=0\n' >"$PR2/post-health-result.txt"
	write_valid_identity "$PR2/deployed-identity.txt"
	write_control_identity "$CONTROL2/deployed-identity.txt" "$MASTER_SHA_A"
}

run_gate_repeat() {
	local deb2="${1:-}" ver2="${2:-}"
	if [[ -n "$deb2" || -n "$ver2" ]]; then
		if XPF_LEDGER="$LEDGER" XPF_GATE_ID="xpf-compare-gate-selftest" \
			XPF_REPEAT_PR_DEB="$deb2" XPF_REPEAT_PR_DEB_VERSION="$ver2" \
			bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
			"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" "$PR2" "$CONTROL2" >"$RUN/stdout" 2>"$RUN/stderr"; then
			GATE_RC=0
		else
			GATE_RC=$?
		fi
	else
		if XPF_LEDGER="$LEDGER" XPF_GATE_ID="xpf-compare-gate-selftest" \
			bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
			"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" "$PR2" "$CONTROL2" >"$RUN/stdout" 2>"$RUN/stderr"; then
			GATE_RC=0
		else
			GATE_RC=$?
		fi
	fi
}

setup_window valid-fail valid fail
run_gate
assert_judged FAIL 'valid identity plus FAIL summaries'
ok 'FAIL shard carries fully matched executable and helper attestations'

setup_window header-valid header fail
run_gate
assert_judged FAIL 'header-prefixed fully attested identity'
ok 'header-prefixed identity selected by node record prefixes'
setup_window missing-gate-id valid fail
run_gate_without_id
assert_rejected_before_verdict 'unset XPF_GATE_ID'
grep -q 'XPF_GATE_ID is required' "$RUN/stderr" || fail 'unset gate ID did not fail with its required-name diagnostic'

setup_window emitter-refuses valid fail
run_gate 'invalid gate id'
assert_rejected_before_verdict 'emitter refusal for whitespace-bearing gate ID'
grep -qx 'verdict=FAIL' "$OUT/gate-decision.txt" || fail 'emitter-refusal case did not compute the fixture FAIL'
ok 'emitter refusal leaves computed FAIL off stdout and writes no shard'


for malformed in missing-node duplicate-node duplicate-key wrong-node-host missing-key empty; do
	setup_window "malformed-$malformed" "$malformed" fail
	run_gate
	assert_rejected_before_verdict "malformed identity ($malformed)"
done

for mismatch in bad-running-sha bad-helper-sha bad-deb-version bad-source-sha; do
	setup_window "mismatch-$mismatch" "$mismatch" fail
	run_gate
	assert_rejected_before_verdict "manifest mismatch ($mismatch)"
	if grep -q 'MATCH' "$RUN/stdout" "$RUN/stderr"; then
		fail "manifest mismatch ($mismatch) emitted MATCH attestation"
	fi
	ok "manifest mismatch ($mismatch) emits no MATCH attestation"
done

setup_window valid-pass valid full
run_gate
assert_judged PASS 'valid identity plus PASS summaries'
ok 'PASS shard emitted'

setup_window valid-void valid empty
run_gate
assert_judged VOID 'valid identity plus VOID measurement window'
ok 'VOID measurement shard emitted'

# ── #19544 connectivity fail-closed coverage ──────────────────────────
# Every invalid, empty, VOID-only, no-summary/F-158, skipped, padded/swapped,
# wrapper-VOID, or missing comparison connectivity fixture must fail closed
# to VOID (never PASS, and never leaking FAIL: lines), while genuine PASS
# (incl. tracked identical baseline failures) stays PASS and genuine new
# cluster FAIL regressions stay FAIL (including over ordinary PR VOID and
# missing/VOID comparison records per Precedence rule 1).

run_conn_void_case() {
	local fixture="$1" diag="$2"
	setup_window "conn-pr-void-$fixture" valid full
	write_connectivity_log "$PR/connectivity/connectivity.log" "$fixture"
	run_gate
	assert_judged VOID "PR connectivity $fixture fails closed to VOID" "$diag"
	ok "PR connectivity $fixture emits VOID with diagnostic '$diag'"
}

run_conn_void_case empty "has no measured cluster cells"
run_conn_void_case void-only "has no measured cluster cells"
run_conn_void_case pass-plus-void-only "VOID cell(s)"
run_conn_void_case pass-plus-abort-cause-only "ABORT_CAUSE="
run_conn_void_case f158-start-no-summary "connectivity global invalidation:"
run_conn_void_case f158-end-after-fail "connectivity global invalidation:"
run_conn_void_case truncated-no-summary "has no 'Results:"
run_conn_void_case cluster-skipped "has no measured cluster cells"
run_conn_void_case standalone-only-cluster-skipped "has no measured cluster cells"
run_conn_void_case standalone-fail-cluster-skipped "has no measured cluster cells"
run_conn_void_case preflight-bypass-skip "skipped required cluster check(s)"
run_conn_void_case fewer-cluster-cells "missing baseline cluster connectivity cell(s)"
run_conn_void_case duplicate-cluster-padding "duplicate cluster connectivity cell key(s)"
run_conn_void_case swapped-cluster-cell "missing baseline cluster connectivity cell(s)"
run_conn_void_case summary-body-mismatch "disagrees with transcript cells"
run_conn_void_case skip-count-mismatch "disagrees with transcript skips"
run_conn_void_case summary-missing-skipped-field "has no 'Results:"
run_conn_void_case multiple-summaries "Results: summaries (ambiguous)"
run_conn_void_case wrapper-recorded-void "wrapper recorded VOID/no-row"
run_conn_void_case wrapper-no-row-written "wrapper recorded VOID/no-row"
run_conn_void_case clock-void "clock VOID/resync"
run_conn_void_case clock-resync "clock VOID/resync"
run_conn_void_case clock-precond-void "clock VOID/resync"
run_conn_void_case fatal-marker "FATAL:"

setup_window conn-pr-long-void valid full
write_connectivity_log "$PR/connectivity/connectivity.log" long-void-reason
run_gate
assert_judged VOID 'oversized PR VOID reason truncates cleanly to 400 chars' 'oversized diagnostic detail'
python3 - "$LEDGER" <<'PY'
import json, pathlib, sys
row = json.loads(next(pathlib.Path(sys.argv[1]).glob("*.json")).read_text())
assert len(row["void_reason"]) == 400, len(row["void_reason"])
PY
ok 'oversized VOID reason truncates cleanly to 400 chars'

setup_window conn-pr-missing-log valid full
rm -f "$PR/connectivity/connectivity.log"
run_gate
assert_judged VOID 'missing PR connectivity.log emits VOID' 'missing connectivity record'
ok 'missing PR connectivity.log emits VOID'

setup_window conn-pr-rc77 valid full
printf 'connectivity_rc=77\n' >"$PR/connectivity-result.txt"
run_gate
assert_judged VOID 'PR connectivity_rc=77 fails closed to VOID' 'exited rc=77'
ok 'PR connectivity_rc=77 emits VOID (F-158 whole-run invalidation)'

setup_window conn-pr-rc77-with-fail valid full
write_connectivity_log "$PR/connectivity/connectivity.log" new-fail
printf 'connectivity_rc=77\n' >"$PR/connectivity-result.txt"
printf 'verdict=FAIL\n' >"$PR/connectivity-comparison.txt"
run_gate
assert_judged VOID 'PR connectivity_rc=77 with new FAIL and verdict=FAIL emits VOID without leaked FAIL' 'exited rc=77'
ok 'PR connectivity_rc=77 overrides new FAIL and verdict=FAIL with zero leaked FAIL lines'

setup_window conn-pr-rc2 valid full
printf 'connectivity_rc=2\n' >"$PR/connectivity-result.txt"
run_gate
assert_judged VOID 'PR connectivity_rc=2 fails closed to VOID' 'exited rc=2'
ok 'PR connectivity_rc=2 emits VOID'

setup_window conn-pr-rc0-with-fail valid full
write_connectivity_log "$BASE/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$PR/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$CONTROL/connectivity/connectivity.log" tracked-fail
printf 'connectivity_rc=0\n' >"$PR/connectivity-result.txt"
run_gate
assert_judged VOID 'PR connectivity_rc=0 contradicting failed summary emits VOID' 'exited rc=0'
ok 'PR connectivity_rc=0 contradicting failed summary emits VOID'

setup_window conn-pr-rc1-with-zero-fail valid full
printf 'connectivity_rc=1\n' >"$PR/connectivity-result.txt"
run_gate
assert_judged VOID 'PR connectivity_rc=1 contradicting 0-failed summary emits VOID' 'exited rc=1'
ok 'PR connectivity_rc=1 contradicting 0-failed summary emits VOID'

setup_window conn-missing-comparison valid full
rm -f "$PR/connectivity-comparison.txt"
run_gate
assert_judged VOID 'missing PR/connectivity-comparison.txt fails closed to VOID' 'missing PR connectivity comparison record'
ok 'missing PR/connectivity-comparison.txt emits VOID (never PASS)'

setup_window conn-comparison-void valid full
printf 'verdict=VOID\n' >"$PR/connectivity-comparison.txt"
run_gate
assert_judged VOID 'PR/connectivity-comparison.txt verdict=VOID emits VOID (not FAIL)' 'PR cell connectivity comparison verdict=VOID'
ok 'PR/connectivity-comparison.txt verdict=VOID emits VOID'

setup_window conn-comparison-empty valid full
: >"$PR/connectivity-comparison.txt"
run_gate
assert_judged VOID 'empty PR/connectivity-comparison.txt emits VOID' 'expected 1 verdict= line, found 0'
ok 'empty PR/connectivity-comparison.txt emits VOID'

setup_window conn-comparison-ambiguous valid full
printf 'verdict=PASS\nverdict=FAIL\n' >"$PR/connectivity-comparison.txt"
run_gate
assert_judged VOID 'ambiguous PR/connectivity-comparison.txt emits VOID' 'expected 1 verdict= line, found 2'
ok 'ambiguous PR/connectivity-comparison.txt emits VOID'

setup_window conn-comparison-malformed valid full
printf 'verdict=PASS_FAKE\n' >"$PR/connectivity-comparison.txt"
run_gate
assert_judged VOID 'malformed PR/connectivity-comparison.txt emits VOID' 'unrecognized verdict='
ok 'malformed PR/connectivity-comparison.txt emits VOID'

setup_window conn-comparison-fail valid full
printf 'verdict=FAIL\n' >"$PR/connectivity-comparison.txt"
run_gate
assert_judged FAIL 'PR/connectivity-comparison.txt verdict=FAIL emits FAIL' 'PR cell connectivity comparison verdict=FAIL'
ok 'PR/connectivity-comparison.txt verdict=FAIL emits FAIL'

setup_window conn-baseline-empty valid full
write_connectivity_log "$BASE/connectivity/connectivity.log" empty
run_gate
assert_judged VOID 'empty baseline connectivity log fails closed to VOID' 'baseline: connectivity transcript has no measured cluster cells'
ok 'empty baseline connectivity log emits VOID'

setup_window conn-baseline-wrapper-void valid full
write_connectivity_log "$BASE/connectivity/connectivity.log" wrapper-recorded-void
run_gate
assert_judged VOID 'baseline harness-result verdict=VOID fails closed to VOID' 'baseline: connectivity wrapper recorded VOID/no-row'
ok 'baseline harness-result verdict=VOID emits VOID'

setup_window conn-control-void valid full
write_connectivity_log "$CONTROL/connectivity/connectivity.log" void-only
run_gate
assert_judged VOID 'VOID-only control connectivity log fails closed to VOID' 'fresh master control: connectivity transcript has no measured cluster cells'
ok 'VOID-only control connectivity log emits VOID'

setup_window conn-control-wrapper-void valid full
write_connectivity_log "$CONTROL/connectivity/connectivity.log" wrapper-recorded-void
run_gate
assert_judged VOID 'control harness-result verdict=VOID fails closed to VOID' 'fresh master control: connectivity wrapper recorded VOID/no-row'
ok 'control harness-result verdict=VOID emits VOID'

setup_window conn-non-utf8-pass valid full
python3 - "$PR/connectivity/connectivity.log" "$PR/connectivity-comparison.txt" <<'PY'
import pathlib, sys
p_log, p_cmp = map(pathlib.Path, sys.argv[1:])
p_log.write_bytes(b"# noise \xff\xfe\n" + p_log.read_bytes())
p_cmp.write_bytes(b"# comment \xff\xfe\n" + p_cmp.read_bytes())
PY
run_gate
assert_judged PASS 'non-UTF-8 bytes in connectivity log and comparison file do not crash'
ok 'non-UTF-8 bytes in connectivity artifacts handled cleanly'

if [[ "$(id -u)" -ne 0 ]]; then
	setup_window conn-unreadable-log valid full
	chmod 000 "$PR/connectivity/connectivity.log"
	run_gate
	chmod 644 "$PR/connectivity/connectivity.log"
	assert_judged VOID 'unreadable PR connectivity.log fails closed to VOID' 'cannot read connectivity record'
	ok 'unreadable PR connectivity.log emits VOID cleanly'

	setup_window conn-unreadable-comparison valid full
	chmod 000 "$PR/connectivity-comparison.txt"
	run_gate
	chmod 644 "$PR/connectivity-comparison.txt"
	assert_judged VOID 'unreadable PR connectivity-comparison.txt fails closed to VOID' 'cannot read PR connectivity comparison record'
	ok 'unreadable PR connectivity-comparison.txt emits VOID cleanly'
else
	printf 'SKIP: chmod 000 unreadable-file tests require non-root UID\n'
fi

# #20157: without an explicit tracked-failure allowlist or failing same-run
# off-path control, an identical baseline/PR/control FAIL must NOT pass.
setup_window conn-untracked-baseline-void valid full
write_connectivity_log "$BASE/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$PR/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$CONTROL/connectivity/connectivity.log" tracked-fail
run_gate
assert_judged VOID 'identical untracked baseline connectivity failure fails closed to VOID (#20157)' 'baseline has untracked connectivity FAIL cell(s):'
ok 'identical untracked baseline connectivity failure emits VOID instead of PASS'

TRACKED_LIST_20157="$T/tracked-connectivity-fails.txt"
printf 'cluster: fw0 → fw1 fabric\n' >"$TRACKED_LIST_20157"

setup_window conn-tracked-baseline-pass valid full
write_connectivity_log "$BASE/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$PR/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$CONTROL/connectivity/connectivity.log" tracked-fail
XPF_TRACKED_CONNECTIVITY_FAILS="$TRACKED_LIST_20157" run_gate
assert_judged PASS 'identical explicitly tracked baseline connectivity failure across all cells stays PASS'
ok 'identical explicitly tracked baseline connectivity failure emits PASS'

setup_window conn-pr-dup-fail-regression valid full
write_connectivity_log "$BASE/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$PR/connectivity/connectivity.log" tracked-fail-dup
write_connectivity_log "$CONTROL/connectivity/connectivity.log" tracked-fail
XPF_TRACKED_CONNECTIVITY_FAILS="$TRACKED_LIST_20157" run_gate
assert_judged FAIL 'duplicate FAIL cell count increase in PR emits FAIL' 'connectivity failures worsened vs baseline:'
ok 'duplicate FAIL cell count increase in PR detected by Counter subtraction'

setup_window conn-pr-new-fail valid full
write_connectivity_log "$PR/connectivity/connectivity.log" new-fail
run_gate
assert_judged FAIL 'new PR connectivity FAIL regression emits FAIL' 'FAIL: connectivity failures worsened vs baseline:'
ok 'new PR connectivity FAIL regression emits FAIL even with verdict=PASS comparison file'

setup_window conn-pr-new-fail-sticky-over-void valid full
write_connectivity_log "$PR/connectivity/connectivity.log" new-fail-plus-ordinary-void
run_gate
assert_judged FAIL 'new PR connectivity FAIL stays FAIL over ordinary PR VOID (Precedence rule 1)' 'connectivity_pr_ordinary_void='
ok 'new PR connectivity FAIL stays FAIL over ordinary PR VOID'

setup_window conn-pr-new-fail-sticky-over-missing-cmp valid full
write_connectivity_log "$PR/connectivity/connectivity.log" new-fail
rm -f "$PR/connectivity-comparison.txt"
run_gate
assert_judged FAIL 'new PR connectivity FAIL stays FAIL over missing connectivity-comparison.txt' 'connectivity_comparison_diagnostic='
ok 'new PR connectivity FAIL stays FAIL over missing connectivity-comparison.txt'

setup_window conn-pr-new-fail-sticky-over-void-cmp valid full
write_connectivity_log "$PR/connectivity/connectivity.log" new-fail
printf 'verdict=VOID\n' >"$PR/connectivity-comparison.txt"
run_gate
assert_judged FAIL 'new PR connectivity FAIL stays FAIL over verdict=VOID connectivity-comparison.txt' 'connectivity_comparison_diagnostic='
ok 'new PR connectivity FAIL stays FAIL over verdict=VOID connectivity-comparison.txt'

setup_window conn-control-new-fail valid full
write_connectivity_log "$CONTROL/connectivity/connectivity.log" new-fail
run_gate
assert_judged FAIL 'new control connectivity FAIL regression emits FAIL' 'fresh control has new connectivity failures vs baseline:'
ok 'new control connectivity FAIL regression emits FAIL'

# ── #19043 §6.4 per-run + 2-arm pooled retransmit scoring ─────────────
# 1. Pair-1 multi-stream PASS when sum > control sum but NOT WORSE (med/Q3):
#    exact #19034 tcp v6 empirical data (sum 22,906 vs 20,475, med 2176/7637 vs 3145/5304).
setup_window retr-p1-sum-higher-not-worse valid full
write_custom_summary "$PR/throughput/summary.tsv" "0,0,0,0" "1000,1000,1000,1000,1000" "7637,1628,10071,2176,1394"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,0,0,0" "1000,1000,1000,1000,1000" "7728,5304,3145,3144,1154"
run_gate
assert_judged PASS 'multi-v6 sum>control but not per-run WORSE passes pair 1 (#19034 tcp v6)' 'per_run_worse=false'
ok 'pair-1 multi-stream PASS when sum exceeds control but median/Q3 is not WORSE'

# 2. Pair-1 multi-stream FAIL when sum <= control sum but WORSE (med/Q3):
#    exact #19067 tcp v6 pair 1 empirical data (sum 27,680 vs 35,820, med 7920/8685 vs 5412/6868).
setup_window retr-p1-sum-lower-but-worse valid full
write_custom_summary "$PR/throughput/summary.tsv" "0,0,0,0" "1000,1000,1000,1000,1000" "681,9413,981,8685,7920"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,0,0,0" "1000,1000,1000,1000,1000" "3039,20284,5412,217,6868"
run_gate
assert_judged FAIL 'multi-v6 sum<=control but per-run WORSE requires pair-2 repeat (#19067 tcp v6 p1)' 'paired same-window repeat required, §6.4'
ok 'pair-1 multi-stream flags WORSE even when sum is below control'

# 3. 2-arm pooled PASS on exact #19067 tcp (v4 + v6) with bumped pair-2 deb:
setup_window retr-2arm-19067-tcp valid full
setup_repeat_dirs
write_repeat_identity "$PR2/deployed-identity.txt"
write_custom_summary "$PR/throughput/summary.tsv" "0,449,0,0" "6624,8818,15493,6569,5443" "681,9413,981,8685,7920"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,0,368,0" "1434,8421,1819,2803,1600" "3039,20284,5412,217,6868"
write_custom_summary "$PR2/throughput/summary.tsv" "120,0,0,0" "1928,3969,4224,4198,5105" "4849,1282,5153,16560,6278"
write_custom_summary "$CONTROL2/throughput/summary.tsv" "311,0,0,0" "6776,4594,7457,3539,3321" "8614,6301,6833,3191,672"
run_gate_repeat "$T/fixture-repeat.deb" "$VERSION2"
assert_judged PASS '2-arm pooled clears #19067 tcp v4, v6, and single-stream variance' 'variance cleared by 2-arm pooled check'
grep -qF 'pooled_control_retransmit_median=3430 pooled_control_retransmit_q3=6230.5 arm1_worse_vs_pooled=true arm2_worse_vs_pooled=false' "$OUT/gate-decision.txt" || fail '#19067 tcp v4 pooled quantiles mismatch'
grep -qF 'pooled_control_retransmit_median=5856.5 pooled_control_retransmit_q3=6859.25 arm1_worse_vs_pooled=true arm2_worse_vs_pooled=false' "$OUT/gate-decision.txt" || fail '#19067 tcp v6 pooled quantiles mismatch'
grep -qF 'single-v4-reverse: single-stream exceedance did not reproduce on the same leg across both pairs' "$OUT/gate-decision.txt" || fail '#19067 tcp single-stream note missing'
python3 - "$LEDGER" <<'PY'
import json, pathlib, sys
row = json.loads(next(pathlib.Path(sys.argv[1]).glob("*.json")).read_text())
m = row["metrics"]
assert m["multi_v4_control_pooled_retransmits_median"] == 3430, m
assert m["multi_v4_control_pooled_retransmits_q3"] == 6230.5, m
assert m["multi_v6_control_pooled_retransmits_median"] == 5856.5, m
assert m["multi_v6_control_pooled_retransmits_q3"] == 6859.25, m
PY
ok '2-arm pooled PASS on exact #19067 tcp v4/v6 + single-stream with bumped pair-2 deb'

# 4. 2-arm pooled PASS on exact #19067 loss (v4 + v6):
setup_window retr-2arm-19067-loss valid full
setup_repeat_dirs
write_custom_summary "$PR/throughput/summary.tsv" "0,1381,0,94" "8316,6163,4386,2680,3774" "2559,2704,1099,1952,7008"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,33,0,157" "3165,4054,1582,1106,2972" "2483,2542,8168,764,1123"
write_custom_summary "$PR2/throughput/summary.tsv" "0,0,0,613" "2209,2889,2624,2720,2440" "5532,11410,795,1529,1386"
write_custom_summary "$CONTROL2/throughput/summary.tsv" "713,1118,0,286" "1374,2245,5291,3395,5489" "1182,9621,2413,3218,7049"
run_gate_repeat
assert_judged PASS '2-arm pooled clears #19067 loss v4 and v6' 'variance cleared by 2-arm pooled check'
grep -qF 'pooled_control_retransmit_median=3068.5 pooled_control_retransmit_q3=3889.25 arm1_worse_vs_pooled=true arm2_worse_vs_pooled=false' "$OUT/gate-decision.txt" || fail '#19067 loss v4 pooled quantiles mismatch'
grep -qF 'pooled_control_retransmit_median=2512.5 pooled_control_retransmit_q3=6091.25 arm1_worse_vs_pooled=false arm2_worse_vs_pooled=false' "$OUT/gate-decision.txt" || fail '#19067 loss v6 pooled quantiles mismatch'
ok '2-arm pooled PASS on exact #19067 loss v4/v6 + single-stream'

# 5. 2-arm pooled PASS when WORSE flips family across pairs (v4 in p1, v6 in p2):
setup_window retr-2arm-family-flip valid full
setup_repeat_dirs
write_custom_summary "$PR/throughput/summary.tsv" "0,0,0,0" "8000,9000,10000,11000,12000" "1000,1200,1400,1600,1800"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,0,0,0" "1000,1500,2000,2500,3000" "2000,2500,3000,3500,4000"
write_custom_summary "$PR2/throughput/summary.tsv" "0,0,0,0" "1000,1200,1400,1600,1800" "8000,9000,10000,11000,12000"
write_custom_summary "$CONTROL2/throughput/summary.tsv" "0,0,0,0" "1000,1500,2000,2500,3000" "2000,2500,3000,3500,4000"
run_gate_repeat
assert_judged PASS '2-arm pooled PASS when WORSE flips family between pairs' 'variance cleared by 2-arm pooled check'
ok '2-arm pooled PASS when WORSE flips family across pairs'

# 6. 2-arm pooled FAIL when BOTH PR arms are WORSE in the same family:
setup_window retr-2arm-both-worse-fail valid full
setup_repeat_dirs
write_custom_summary "$PR/throughput/summary.tsv" "0,0,0,0" "8000,9000,10000,11000,12000" "1000,1200,1400,1600,1800"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,0,0,0" "1000,1500,2000,2500,3000" "2000,2500,3000,3500,4000"
write_custom_summary "$PR2/throughput/summary.tsv" "0,0,0,0" "7500,8500,9500,10500,11500" "1000,1200,1400,1600,1800"
write_custom_summary "$CONTROL2/throughput/summary.tsv" "0,0,0,0" "1200,1600,2200,2600,3200" "2000,2500,3000,3500,4000"
run_gate_repeat
assert_judged FAIL '2-arm pooled FAIL when both PR arms WORSE in same family' 'multi-v4: both PR arms WORSE than pooled master control'
ok '2-arm pooled FAIL when both PR arms are WORSE in the same family'

# 7. Single-stream compares against fresh control, not stale baseline:
setup_window retr-single-vs-fresh-control valid full
write_custom_summary "$BASE/throughput/summary.tsv" "0,0,0,0" "1000,1000,1000,1000,1000" "1000,1000,1000,1000,1000"
write_custom_summary "$PR/throughput/summary.tsv" "0,50,0,0" "1000,1000,1000,1000,1000" "1000,1000,1000,1000,1000"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,50,0,0" "1000,1000,1000,1000,1000" "1000,1000,1000,1000,1000"
run_gate
assert_judged PASS 'single-stream PR > stale baseline but <= fresh control PASSes'
ok 'single-stream compares against fresh master control instead of stale baseline'

# 8. Single-stream 2-arm FAIL when exceedance reproduces on the SAME leg:
setup_window retr-single-reproduced-fail valid full
setup_repeat_dirs
write_custom_summary "$PR/throughput/summary.tsv" "0,449,0,0" "1000,1000,1000,1000,1000" "1000,1000,1000,1000,1000"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,10,0,0" "1000,1000,1000,1000,1000" "1000,1000,1000,1000,1000"
write_custom_summary "$PR2/throughput/summary.tsv" "0,200,0,0" "1000,1000,1000,1000,1000" "1000,1000,1000,1000,1000"
write_custom_summary "$CONTROL2/throughput/summary.tsv" "0,20,0,0" "1000,1000,1000,1000,1000" "1000,1000,1000,1000,1000"
run_gate_repeat
assert_judged FAIL 'single-stream exceedance reproduced on same leg FAILs' 'single-v4-reverse: PR retransmits exceeded fresh master control on the same leg in both pairs'
ok 'single-stream exceedance reproduced on same leg in both pairs FAILs'

# 9. Pair-2 repeat fail-closed guards (partial args, bad identity, VOID control, negative retr):
setup_window retr-repeat-partial-arg valid full
setup_repeat_dirs
if XPF_LEDGER="$LEDGER" XPF_GATE_ID="xpf-compare-gate-selftest" \
	bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
	"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" "$PR2" >"$RUN/stdout" 2>"$RUN/stderr"; then
	GATE_RC=0
else
	GATE_RC=$?
fi
assert_rejected_before_verdict 'partial pair-2 repeat args (missing repeat_control_out)'

setup_window retr-repeat-partial-deb-env valid full
setup_repeat_dirs
run_gate_repeat "$T/fixture-repeat.deb" ""
assert_rejected_before_verdict 'partial XPF_REPEAT_PR_DEB without XPF_REPEAT_PR_DEB_VERSION'

setup_window retr-repeat-bad-identity valid full
setup_repeat_dirs
write_identity_variant "$PR2/deployed-identity.txt" bad-source-sha
run_gate_repeat
assert_rejected_before_verdict 'pair-2 repeat PR identity mismatch'

setup_window retr-repeat-void-control valid full
setup_repeat_dirs
printf 'throughput_rc=1\n' >"$CONTROL2/throughput-result.txt"
run_gate_repeat
assert_judged VOID 'pair-2 repeat VOID control fails closed to VOID' 'repeat fresh master control throughput runner did not complete successfully'
ok 'pair-2 VOID control emits VOID (never clears pair 1)'

setup_window retr-negative-count-void valid full
write_custom_summary "$PR/throughput/summary.tsv" "0,-1,0,0" "1000,1000,1000,1000,1000" "1000,1000,1000,1000,1000"
run_gate
assert_judged VOID 'negative retransmit count fails closed to VOID' 'invalid/no-flow single-v4-reverse'
ok 'negative retransmit count emits VOID'

# 10. #19043 review hardening cases:
# (a) Median/Q3 tie is NOT WORSE (strictly greater required on both):
setup_window retr-tie-median-not-worse valid full
write_custom_summary "$PR/throughput/summary.tsv" "0,0,0,0" "1000,2000,3000,5000,6000" "1000,2000,4000,4000,5000"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,0,0,0" "1000,2000,3000,4000,5000" "1000,2000,3000,4000,5000"
run_gate
assert_judged PASS 'median tie (higher Q3) and Q3 tie (higher median) are both NOT WORSE' 'per_run_worse=false'
ok 'median/Q3 ties are NOT WORSE under strict > inequality'

# (b) Missing family in pair 2 -> VOID:
setup_window retr-repeat-missing-family valid full
setup_repeat_dirs
grep -v '^multi-v6-' "$PR2/throughput/summary.tsv" >"$PR2/throughput/summary.tsv.tmp"
mv "$PR2/throughput/summary.tsv.tmp" "$PR2/throughput/summary.tsv"
run_gate_repeat
assert_judged VOID 'missing multi-v6 family in pair 2 fails closed to VOID' 'repeat PR: missing iperf cells'
ok 'missing family in pair-2 summary emits VOID'

# (c) Aliased / duplicate cell directories rejected pre-verdict (exit 77, no shard):
setup_window retr-alias-repeat-pr-eq-pr valid full
setup_repeat_dirs
if XPF_LEDGER="$LEDGER" XPF_GATE_ID="xpf-compare-gate-selftest" \
	bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
	"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" "$PR" "$CONTROL2" >"$RUN/stdout" 2>"$RUN/stderr"; then
	GATE_RC=0
else
	GATE_RC=$?
fi
assert_rejected_before_verdict 'aliased pair-2 dir (repeat_pr == pr)'

setup_window retr-alias-repeat-ctrl-eq-pr valid full
setup_repeat_dirs
if XPF_LEDGER="$LEDGER" XPF_GATE_ID="xpf-compare-gate-selftest" \
	bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
	"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" "$PR2" "$PR" >"$RUN/stdout" 2>"$RUN/stderr"; then
	GATE_RC=0
else
	GATE_RC=$?
fi
assert_rejected_before_verdict 'aliased pair-2 dir (repeat_control == pr)'

setup_window retr-alias-repeat-ctrl-symlink valid full
setup_repeat_dirs
ln -s "$CONTROL" "$RUN/control2-link"
if XPF_LEDGER="$LEDGER" XPF_GATE_ID="xpf-compare-gate-selftest" \
	bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
	"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" "$PR2" "$RUN/control2-link" >"$RUN/stdout" 2>"$RUN/stderr"; then
	GATE_RC=0
else
	GATE_RC=$?
fi
assert_rejected_before_verdict 'aliased pair-2 dir (symlink repeat_control -> control)'

# (d) Control deployed-identity.txt validation (#20586: mandatory, never optional):
setup_window retr-ctrl-id-valid valid full
setup_repeat_dirs
write_control_identity "$CONTROL/deployed-identity.txt" "$MASTER_SHA_A" "9.9.0+gctrl1"
write_control_identity "$CONTROL2/deployed-identity.txt" "$MASTER_SHA_A" "9.9.1+gctrl2"
run_gate_repeat
assert_judged PASS 'matching non-PR master control identities across both pairs PASS'
ok 'valid matching master control identities across both pairs PASS'

setup_window retr-ctrl-id-matches-pr valid full
write_control_identity "$CONTROL/deployed-identity.txt" "$BUILD_SHA"
run_gate
assert_rejected_before_verdict 'control deployed-identity source_sha == PR_SHA'

setup_window retr-ctrl-id-mismatch-across-pairs valid full
setup_repeat_dirs
write_control_identity "$CONTROL/deployed-identity.txt" "$MASTER_SHA_A"
write_control_identity "$CONTROL2/deployed-identity.txt" "$MASTER_SHA_B"
run_gate_repeat
assert_rejected_before_verdict 'control2 source_sha != control1 source_sha'

setup_window retr-ctrl-id-asymmetric valid full
setup_repeat_dirs
write_control_identity "$CONTROL/deployed-identity.txt" "$MASTER_SHA_A"
rm -f "$CONTROL2/deployed-identity.txt"
run_gate_repeat
assert_rejected_before_verdict 'control deployed-identity present on pair 1 only in 2-arm mode'

# (e) Collapsed pair-2 PR throughput median FAILs even when pair-2 retransmits clear pair 1:
setup_window retr-repeat-collapsed-throughput valid full
setup_repeat_dirs
write_custom_summary "$PR/throughput/summary.tsv" "0,0,0,0" "8000,9000,10000,11000,12000" "1000,1000,1000,1000,1000"
write_custom_summary "$CONTROL/throughput/summary.tsv" "0,0,0,0" "1000,1500,2000,2500,3000" "1000,1000,1000,1000,1000"
write_custom_summary "$PR2/throughput/summary.tsv" "0,0,0,0" "1000,1200,1400,1600,1800" "1000,1000,1000,1000,1000"
write_custom_summary "$CONTROL2/throughput/summary.tsv" "0,0,0,0" "1000,1500,2000,2500,3000" "1000,1000,1000,1000,1000"
python3 - "$PR2/throughput/summary.tsv" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = []
for line in p.read_text().splitlines():
    if line.startswith("multi-v4-"):
        cols = line.split("\t")
        cols[2] = "500"
        line = "\t".join(cols)
    lines.append(line)
p.write_text("\n".join(lines) + "\n")
PY
run_gate_repeat
assert_judged FAIL 'collapsed pair-2 PR throughput median FAILs despite cleared retransmits' 'multi-v4: repeat PR median 500 is more than 10% below baseline 1000'
grep -qF 'multi-v4: retransmits PASS (variance cleared by 2-arm pooled check;' "$OUT/gate-decision.txt" || fail 'retransmits PASS log wording missing'
ok 'collapsed pair-2 PR throughput median FAILs and logs non-misleading retransmits PASS wording'

# (f) Empty retransmits field, duplicate cell names, stray repeat deb env, and repeat control post-health VOID:
setup_window retr-empty-field-void valid full
python3 - "$PR/throughput/summary.tsv" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = []
for line in p.read_text().splitlines():
    if line.startswith("multi-v4-r1\t"):
        cols = line.split("\t")
        cols[4] = ""
        line = "\t".join(cols)
    lines.append(line)
p.write_text("\n".join(lines) + "\n")
PY
run_gate
assert_judged VOID 'empty retransmits field fails closed to VOID' 'missing/empty retransmits for multi-v4-r1'
ok 'empty retransmits field emits VOID'

setup_window retr-duplicate-cell-void valid full
printf 'multi-v4-r1\t0\t1000\t1000\t1\n' >>"$PR/throughput/summary.tsv"
run_gate
assert_judged VOID 'duplicate cell row in summary.tsv fails closed to VOID' "duplicate iperf cells ['multi-v4-r1']"
ok 'duplicate cell row in summary.tsv emits VOID'

setup_window retr-stray-repeat-deb-env valid full
if XPF_LEDGER="$LEDGER" XPF_GATE_ID="xpf-compare-gate-selftest" \
	XPF_REPEAT_PR_DEB="$T/fixture-repeat.deb" XPF_REPEAT_PR_DEB_VERSION="$VERSION2" \
	bash "$COMPARE_GATE_SCRIPT" "$PR_ROOT" "$T/fixture.deb" "$VERSION" "$BUILD_SHA" \
	"$RUNTIME_VERSION" "$BASE" "$PR" "$CONTROL" "$OUT" >"$RUN/stdout" 2>"$RUN/stderr"; then
	GATE_RC=0
else
	GATE_RC=$?
fi
assert_rejected_before_verdict 'XPF_REPEAT_PR_DEB/VERSION set without pair-2 repeat dirs'

setup_window retr-repeat-ctrl-post-health-void valid full
setup_repeat_dirs
printf 'post_health_rc=1\n' >"$CONTROL2/post-health-result.txt"
run_gate_repeat
assert_judged VOID 'repeat control non-zero post-health fails closed to VOID' 'repeat fresh master control post-throughput forwarding health did not pass'
ok 'repeat control non-zero post-health emits VOID'

# #20588: hermetic RED-on-revert proof — runs deterministically on every host
# without consulting /var/worktrees or printing SKIP-and-PASS.
run_red_on_revert_proof

printf 'ALL %d CASES PASS\n' "$PASS"
