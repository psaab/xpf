#!/usr/bin/env bash
# Hermetic regression test for compare-gate identity ordering, attestation,
# and fail-closed connectivity scoring (#18977, #19544).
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
OLD_COMPARE_GATE_SCRIPT="${XPF_OLD_COMPARE_GATE_SCRIPT:-/var/worktrees/.cache/gate-docs-loss/compare-gate.sh}"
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

if [[ "$MODE" != all && "$MODE" != incident-only ]]; then
	fail "usage: $0 [all|incident-only]"
fi

case_incident
if [[ "$MODE" == incident-only ]]; then
	printf 'ALL %d INCIDENT CASE PASS\n' "$PASS"
	exit 0
fi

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

setup_window conn-tracked-baseline-pass valid full
write_connectivity_log "$BASE/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$PR/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$CONTROL/connectivity/connectivity.log" tracked-fail
run_gate
assert_judged PASS 'identical tracked baseline connectivity failure across all cells stays PASS'
ok 'identical tracked baseline connectivity failure emits PASS'

setup_window conn-pr-dup-fail-regression valid full
write_connectivity_log "$BASE/connectivity/connectivity.log" tracked-fail
write_connectivity_log "$PR/connectivity/connectivity.log" tracked-fail-dup
write_connectivity_log "$CONTROL/connectivity/connectivity.log" tracked-fail
run_gate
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

# Prove case 3 is RED against the pre-fix ephemeral comparator when it is
# available: the old implementation computes/prints verdict=FAIL from this
# same incident-shaped identity, then aborts when it indexes empty ids[0].
# That is precisely the behavior the incident assertion above forbids.
if [[ -f "$OLD_COMPARE_GATE_SCRIPT" ]]; then
	OLD_COMPARE_GATE_SCRIPT="$(readlink -f "$OLD_COMPARE_GATE_SCRIPT")"
	COMPARE_GATE_SCRIPT="$OLD_COMPARE_GATE_SCRIPT"
	setup_window revert-red incident fail
	run_gate
	[[ "$GATE_RC" -ne 0 ]] || fail 'old comparator unexpectedly emitted a successful judgment for incident fixture'
	grep -qx 'verdict=FAIL' "$RUN/stdout" || fail 'old comparator did not reproduce verdict-before-abort behavior'
	[[ "$(ledger_count)" -eq 0 ]] || fail 'old comparator unexpectedly wrote an incident shard'
	ok 'RED-on-revert: old comparator prints verdict=FAIL before aborting without a shard'
else
	printf 'SKIP: RED-on-revert proof unavailable; old comparator copy not present at %s\n' "$OLD_COMPARE_GATE_SCRIPT"
fi

printf 'ALL %d CASES PASS\n' "$PASS"
