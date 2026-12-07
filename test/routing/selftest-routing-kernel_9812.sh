#!/bin/sh
# selftest-routing-kernel_9812.sh — run the routing real-kernel cells (#9420, #9819, #11319, #12083, #16614, #17970, #17971).
#
# Why this leg exists at all: the #9420 next-table ingress-scope, #9819 VRF-miss
# terminator, #11319 PBR-before-leak, #12083 VRF-held-source keepalive, and
# #16614/#17970/#17971 next-table shadow/carve-out cells are kernel halves of
# their fixes. The pre-fix code passed compile-side tests;
# the failures were entirely in what the KERNEL resolved (an unscoped ip rule
# diverting VRF ingress into another table; a VRF miss falling through to main;
# a leak rule outranking an explicit PBR selector; or default-ingress next-table
# shadows and carve-outs mis-evaluating under real RPDB lookup). The only
# instrument that can see these is one that talks to a real kernel.
#
# Why it is not simply part of `make test-go`: the cells need to create a
# private netns, so under a plain `go test` they SKIP — and a skipped cell is
# indistinguishable from a passing one in aggregate output. That is the exact
# shape that lets a kernel-semantics regression sit green forever. This leg runs
# them under `unshare -rn` with XPF_REQUIRE_NETNS=1, where a missing tool or a
# failed namespace is a failure, not a skip.
#
# The predicate runs the issue-numbered cells in pkg/routing. The fake-ops
# cells are hermetic and harmless under unshare; the guard below pins all eight
# kernel cells BY NAME, because a `-run` predicate that rots matches nothing
# and reports a clean pass over an empty set.
#
# Exit codes follow the selftest contract: 0 = PASS, 77 = SKIP (a tool or
# capability this host does not have), anything else = FAIL.

set -u

GO=${GO:-go}

if ! command -v "$GO" >/dev/null 2>&1; then
	echo "SKIP: $GO not installed — cannot run the kernel cells"
	exit 77
fi

if ! command -v unshare >/dev/null 2>&1; then
	echo "SKIP: unshare not found — cannot self-isolate a private netns"
	exit 77
fi

if ! command -v ip >/dev/null 2>&1; then
	echo "SKIP: iproute2 not found — the kernel cells drive the FIB through ip"
	exit 77
fi

if ! command -v bash >/dev/null 2>&1; then
	echo "SKIP: bash not found — the 9420 kernel cell drives its netns script through bash"
	exit 77
fi

# Probe the capability rather than assuming it: unprivileged user namespaces are
# disabled on some hosts, and running as a non-root user without them cannot
# create a netns. A probe that cannot distinguish "denied" from "works" would
# make this leg report PASS while running nothing.
if ! unshare -rn true 2>/dev/null; then
	echo "SKIP: cannot create a private netns (needs unprivileged userns or root)"
	exit 77
fi

# -count=1 so a cached PASS can never stand in for a run that did not happen.
# -json=false pins text output: the guard below scans anchored `=== RUN`
# records, and an inherited GOFLAGS=-json would embed them in JSON Output
# records and false-red every cell as "did not run".
# -skip '' overrides any inherited GOFLAGS=-skip=... so subtests (e.g. ipv4/
# IPv4 halves) cannot be silently dropped while their parent reports PASS.
# XPF_REQUIRE_NETNS=1 turns every tool/netns skip arm in the eight kernel cells
# into a failure; without it an environment that silently degrades would read
# green. unshare propagates the environment into the namespace.
# The scoped loopback round trip is capability-gated independently and skips
# when the netns denies ICMP datagrams; testguard-run.sh now widens
# ping_group_range in its namespace (#19049), so under this runner it runs.
# The VRF acceptance cell widens ping_group_range itself (in its own child
# netns) and remains forced below.
# Resolve scripts/testguard-run.sh relative to $0 using POSIX parameter
# expansion (no external dirname, which may be absent from a minimal PATH)
# and fail closed if the runner is missing or non-executable (#19570).
case "$0" in
*/*) script_dir=${0%/*}; script_dir=${script_dir:-/} ;;
*) script_dir=. ;;
esac
# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd) || {
	echo "FAIL: cannot resolve repo root from $0" >&2
	exit 1
}
runner="$repo_root/scripts/testguard-run.sh"
if [ ! -f "$runner" ] || [ ! -x "$runner" ]; then
	echo "FAIL: testguard runner not found or not executable: $runner" >&2
	exit 1
fi
out=$(XPF_REQUIRE_NETNS=1 "$runner" "$GO" test -json=false -count=1 -v -run '9420|9819|11319|12083|16614|17970|17971' -skip '' ./pkg/routing/ 2>&1)
rc=$?

fail=0
for cell in \
	TestNextTableIngressScopeOnRealKernel_9420 \
	TestVRFMissTerminatorOnRealKernel9819 \
	TestPBRPrecedesLeakBandsOnRealKernel11319 \
	TestTunnelKeepaliveVRFHeldSourcePeerAlive12083 \
	TestNextTableKernelProbe16614 \
	TestNextTableTerminalDefaultsAndCarveouts17970 \
	TestNextTableFRROmittedStaticDoesNotCreateCarveout17970 \
	TestNextTableDynamicCarveoutKernel17971
do
	if ! printf '%s\n' "$out" | grep -q "^=== RUN   $cell\$"; then
		echo "FAIL: $cell did not run — the -run predicate has rotted"
		fail=1
	fi
	if printf '%s\n' "$out" | grep -qE "^[[:space:]]*--- SKIP: ${cell}[ /]|^[[:space:]]*--- SKIP: ${cell}\$"; then
		echo "FAIL: $cell SKIPPED under XPF_REQUIRE_NETNS=1 — the forcing broke"
		fail=1
	fi
done
for sub in \
	TestNextTableTerminalDefaultsAndCarveouts17970/ipv4/blackhole \
	TestNextTableTerminalDefaultsAndCarveouts17970/ipv4/unreachable \
	TestNextTableTerminalDefaultsAndCarveouts17970/ipv6/blackhole \
	TestNextTableTerminalDefaultsAndCarveouts17970/ipv6/unreachable \
	TestNextTableFRROmittedStaticDoesNotCreateCarveout17970/IPv4 \
	TestNextTableFRROmittedStaticDoesNotCreateCarveout17970/IPv6 \
	TestNextTableDynamicCarveoutKernel17971/ipv4 \
	TestNextTableDynamicCarveoutKernel17971/ipv6
do
	if ! printf '%s\n' "$out" | grep -qE "^[[:space:]]*=== RUN   $sub\$"; then
		echo "FAIL: $sub did not run — required subtest was omitted or skipped"
		fail=1
	fi
done
if [ "$rc" -ne 0 ]; then
	echo "FAIL: go test exited $rc"
	fail=1
fi
if [ "$fail" -ne 0 ]; then
	printf '%s\n' "$out" | sed 's/^/      /'
	exit 1
fi
echo "PASS: all eight routing kernel cells ran and passed"
exit 0
