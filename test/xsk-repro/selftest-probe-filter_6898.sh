#!/bin/sh
# #6898 A10-b5-F1 / #19574 E17-R7-F1 + E17-R7-F2: behavioural gate for the
# AF_XDP reproducers' probe filter, XSK bind-before-register contract, and
# C+Rust non-loopback probe parity.
#
# What this guards:
#   1. Rust unit tests (`cargo test --offline`):
#      - probe_frame_is_recognised_at_any_offset (#6898)
#      - foreign_traffic_is_not_counted_as_a_probe (#6898)
#      - short_frames_do_not_panic (#6898)
#      - generator_and_matcher_share_one_marker (#6898)
#      - local_owned_and_loopback_probe_targets_are_rejected (#19574)
#      - same_netns_peer_is_rejected (#19574)
#      - cli_rejects_local_probe_target_without_peer_netns (#19574)
#      - bind_must_succeed_before_xskmap_registration (#19574)
#   2. Hermetic C unit test over `xsk_probe.h` (pure libc, honors multi-token
#      $CC per #6355, no libbpf needed): proves C `XSK_PROBE_MARKER` matches
#      Rust `PROBE_MARKER`, C frame/UMEM filtering rejects foreign/NULL/OOB/
#      wraparound/UINT32_MAX descriptors, strict CLI integer parser rejects
#      malformed/out-of-range inputs, and target/netns validators reject
#      local-owned/loopback/same-netns targets.
#   3. Comment-stripped wiring/parity checks across `main.rs`,
#      `libbpf_xsk_test.c`, and `libbpf_xsk_shared_test.c`:
#      - `main.rs` calls `umem.bind(&user)` in live code (not only comments)
#      - `main.rs` has no self-addressed `get_interface_ip` loopback sender
#      - both C tools call `xsk_umem_desc_is_probe` in live code and have no
#        hardcoded `10.0.61.1` self-ping.
#
# SKIPs (77) on a host without cargo, or without offline-buildable deps.
# --selftest runs hermetic fixture cells over check_out and check_wiring (no cargo).
set -e

CLEANUP_DIR=""

cleanup_tmpdir() {
	trap - EXIT INT TERM
	if [ -n "$CLEANUP_DIR" ]; then
		rm -rf "$CLEANUP_DIR"
		CLEANUP_DIR=""
	fi
}

install_tmp_traps() {
	CLEANUP_DIR="$1"
	trap cleanup_tmpdir EXIT
	trap 'cleanup_tmpdir; exit 130' INT
	trap 'cleanup_tmpdir; exit 143' TERM
}

strip_comments() {
	# Strip C/Rust line (//...) and block (/*...*/) comments so wiring
	# checks cannot be satisfied by comments alone.
	awk '
	{
		line = $0
		out = ""
		while (length(line) > 0) {
			if (in_block) {
				p = index(line, "*/")
				if (p == 0) {
					line = ""
				} else {
					line = substr(line, p + 2)
					in_block = 0
				}
			} else {
				p_blk = index(line, "/*")
				p_ln = index(line, "//")
				if (p_ln > 0 && (p_blk == 0 || p_ln < p_blk)) {
					out = out substr(line, 1, p_ln - 1)
					line = ""
				} else if (p_blk > 0) {
					out = out substr(line, 1, p_blk - 1)
					line = substr(line, p_blk + 2)
					in_block = 1
				} else {
					out = out line
					line = ""
				}
			}
		}
		print out
	}' "$1"
}

check_out() {
	# Shared cargo-output assertions for the live gate AND --selftest cells:
	# the summary line plus each behavioural cell by name. Prints the FAIL
	# line on failure, quiet on success; returns 0/1.
	_co_out="$1"
	# Guard against a vacuous pass: cargo reports ok for zero tests just as happily.
	if ! printf '%s\n' "$_co_out" | grep -qE "test result: ok\. [1-9][0-9]* passed"; then
		echo "FAIL: no tests ran (a filter matching nothing reports ok and exits 0)"
		return 1
	fi
	# Guard against guarded-cell deletion: assert each behavioural cell by name.
	# By-name WITHOUT an exact count — future added cells must not break this gate.
	for _co_cell in \
		probe_frame_is_recognised_at_any_offset \
		foreign_traffic_is_not_counted_as_a_probe \
		short_frames_do_not_panic \
		generator_and_matcher_share_one_marker \
		local_owned_and_loopback_probe_targets_are_rejected \
		same_netns_peer_is_rejected \
		cli_rejects_local_probe_target_without_peer_netns \
		bind_must_succeed_before_xskmap_registration
	do
		if ! printf '%s\n' "$_co_out" | grep -qE "^test tests::${_co_cell} \.\.\. ok\$"; then
			echo "FAIL: expected cell tests::${_co_cell} did not pass (deleted, renamed, or failing)"
			return 1
		fi
	done
	return 0
}

check_wiring() {
	# Comment-stripped source-contract parity assertions across Rust + C
	# reproducers in dir "$1". Catches reverting umem.bind(&user),
	# reintroducing local self-ping/self-UDP, or dropping C probe filtering
	# even when helpers still exist in unit tests or comments.
	_cw_dir="$1"
	_cw_rs="$_cw_dir/main.rs"
	_cw_c1="$_cw_dir/libbpf_xsk_test.c"
	_cw_c2="$_cw_dir/libbpf_xsk_shared_test.c"
	_cw_hdr="$_cw_dir/xsk_probe.h"

	if ! strip_comments "$_cw_rs" | grep -q 'umem\.bind(&user)'; then
		echo "FAIL: main.rs missing live umem.bind(&user) call (E17-R7-F1)"
		return 1
	fi
	if strip_comments "$_cw_rs" | grep -q 'fn get_interface_ip'; then
		echo "FAIL: main.rs still contains self-addressed get_interface_ip loopback generator (E17-R7-F2)"
		return 1
	fi
	for _cw_c in "$_cw_c1" "$_cw_c2"; do
		if ! strip_comments "$_cw_c" | grep -q 'xsk_umem_desc_is_probe'; then
			echo "FAIL: $(basename "$_cw_c") missing live xsk_umem_desc_is_probe filter (E17-R7-F2)"
			return 1
		fi
		if strip_comments "$_cw_c" | grep -q 'execlp("ping"' || strip_comments "$_cw_c" | grep -q '"10\.0\.61\.1"'; then
			echo "FAIL: $(basename "$_cw_c") still contains hardcoded 10.0.61.1 self-ping (E17-R7-F2)"
			return 1
		fi
	done
	if ! strip_comments "$_cw_c2" | grep -q 'load_xdp(sec_ifindex, &sec_map_fd' \
		|| ! strip_comments "$_cw_c2" | grep -q 'bpf_map_update_elem(sec_map_fd, &skey, &sval, 0)'; then
		echo "FAIL: libbpf_xsk_shared_test.c must use a per-interface XSKMAP (sec_map_fd) for secondary socket (#20446)"
		return 1
	fi
	if strip_comments "$_cw_c2" | grep -q 'bpf_map_update_elem(map_fd, &skey, &sval, 0)'; then
		echo "FAIL: libbpf_xsk_shared_test.c overwrites owner map_fd with secondary skey (#20446)"
		return 1
	fi
	_cw_rs_marker=$(sed -n 's/^const PROBE_MARKER: &\[u8\] = b"\([^"]*\)";$/\1/p' "$_cw_rs" | head -1)
	_cw_c_marker=$(sed -n 's/^#define XSK_PROBE_MARKER[[:space:]]*"\([^"]*\)"$/\1/p' "$_cw_hdr" | head -1)
	if [ -z "$_cw_rs_marker" ] || [ "$_cw_rs_marker" != "$_cw_c_marker" ]; then
		echo "FAIL: marker drift between main.rs ('$_cw_rs_marker') and xsk_probe.h ('$_cw_c_marker')"
		return 1
	fi
	return 0
}

run_c_probe_unit_tests() {
	# Pure-libc behavioural unit test of xsk_probe.h (honors multi-token $CC
	# per #6355; requires only a C compiler, no libbpf/libxdp).
	_rc_dir="$1"
	_rc_cc=${CC:-cc}
	_rc_cc_bin=${_rc_cc%% *}
	if ! command -v "$_rc_cc_bin" >/dev/null 2>&1; then
		echo "  NOTE: $_rc_cc_bin not available; skipping hermetic C xsk_probe.h unit test"
		return 0
	fi
	_rc_tmp=$(mktemp -d)
	install_tmp_traps "$_rc_tmp"
	cat > "$_rc_tmp/test_xsk_probe.c" <<'EOF'
#define _GNU_SOURCE
#include <assert.h>
#include <arpa/inet.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include "xsk_probe.h"

static size_t build_frame(unsigned char *out, const char *payload, int vlan)
{
	size_t pos = 0;
	memset(out + pos, 0, 14); pos += 14;
	if (vlan) {
		unsigned char tag[4] = { 0x81, 0x00, 0x00, 0x64 };
		memcpy(out + pos, tag, 4); pos += 4;
	}
	memset(out + pos, 0, 28); pos += 28; /* IPv4 + UDP */
	size_t plen = strlen(payload);
	memcpy(out + pos, payload, plen); pos += plen;
	return pos;
}

int main(void)
{
	unsigned char buf[256];
	size_t n;

	/* Untagged and VLAN-tagged probes match. */
	n = build_frame(buf, XSK_PROBE_MARKER, 0);
	assert(xsk_is_probe_frame(buf, n) == 1);
	assert(xsk_umem_desc_is_probe(buf, sizeof(buf), 0, (__u32)n) == 1);

	n = build_frame(buf, XSK_PROBE_MARKER, 1);
	assert(xsk_is_probe_frame(buf, n) == 1);
	assert(xsk_umem_desc_is_probe(buf, sizeof(buf), 0, (__u32)n) == 1);

	/* Foreign frames (RA, ARP, empty, runts), NULL umem, OOB, addr+len
	 * wraparound, and UINT32_MAX len are all rejected safely. */
	n = build_frame(buf, "router advertisement", 0);
	assert(xsk_is_probe_frame(buf, n) == 0);
	assert(xsk_is_probe_frame("arp who-has", 11) == 0);
	assert(xsk_is_probe_frame("", 0) == 0);
	assert(xsk_is_probe_frame(NULL, 32) == 0);
	assert(xsk_umem_desc_is_probe(NULL, sizeof(buf), 0, 16) == 0);
	assert(xsk_umem_desc_is_probe(buf, 32, 20, 20) == 0);
	assert(xsk_umem_desc_is_probe(buf, 32, 64, 1) == 0);
	assert(xsk_umem_desc_is_probe(buf, sizeof(buf), UINT64_MAX - 5ULL, 20U) == 0);
	assert(xsk_umem_desc_is_probe(buf, sizeof(buf), 0, UINT32_MAX) == 0);

	/* Strict CLI unsigned integer range parser. */
	unsigned long v = 0;
	assert(xsk_parse_ulong_range("0", 0, 65535, &v) == 0 && v == 0);
	assert(xsk_parse_ulong_range("9999", 1, 65535, &v) == 0 && v == 9999);
	assert(xsk_parse_ulong_range("300", 1, 300, &v) == 0 && v == 300);
	assert(xsk_parse_ulong_range(NULL, 0, 10, &v) != 0);
	assert(xsk_parse_ulong_range("", 0, 10, &v) != 0);
	assert(xsk_parse_ulong_range(" 1", 0, 10, &v) != 0);
	assert(xsk_parse_ulong_range("-1", 0, 10, &v) != 0);
	assert(xsk_parse_ulong_range("+1", 0, 10, &v) != 0);
	assert(xsk_parse_ulong_range("12abc", 0, 100, &v) != 0);
	assert(xsk_parse_ulong_range("0", 1, 300, &v) != 0);
	assert(xsk_parse_ulong_range("301", 1, 300, &v) != 0);
	assert(xsk_parse_ulong_range("65536", 1, 65535, &v) != 0);
	assert(xsk_parse_ulong_range("99999999999999999999999999", 0, ULONG_MAX, &v) != 0);

	/* Target validation: local-owned, loopback, unspecified rejected; remote ok. */
	uint32_t locals[2] = { inet_addr("10.0.61.1"), inet_addr("10.200.195.2") };
	char err[128];
	assert(xsk_validate_probe_target(inet_addr("10.0.61.1"), locals, 2, err, sizeof(err)) != 0);
	assert(xsk_validate_probe_target(inet_addr("127.0.0.1"), locals, 2, err, sizeof(err)) != 0);
	assert(xsk_validate_probe_target(inet_addr("0.0.0.0"), locals, 2, err, sizeof(err)) != 0);
	assert(xsk_validate_probe_target(inet_addr("10.200.195.1"), locals, 2, err, sizeof(err)) == 0);

	/* Same-netns identity rejected; distinct accepted. */
	assert(xsk_validate_peer_netns_id(4, 1001, 4, 1001, err, sizeof(err)) != 0);
	assert(xsk_validate_peer_netns_id(4, 1001, 4, 1002, err, sizeof(err)) == 0);
	return 0;
}
EOF
	_rc_ok=0
	# $_rc_cc intentionally unquoted for multi-token wrappers (e.g. "ccache gcc", #6355).
	# shellcheck disable=SC2086
	if $_rc_cc -Wall -Wextra -Werror -I"$_rc_dir" "$_rc_tmp/test_xsk_probe.c" -o "$_rc_tmp/test_xsk_probe" \
		&& "$_rc_tmp/test_xsk_probe"; then
		_rc_ok=1
	fi
	cleanup_tmpdir
	if [ "$_rc_ok" -ne 1 ]; then
		echo "FAIL: C xsk_probe.h hermetic unit tests failed"
		return 1
	fi
	return 0
}

if [ "${1:-}" = "--selftest" ]; then
	# Hermetic fixture cells over the shared check_out and check_wiring cores:
	# no cargo, no build, no network. Each negative is a minimal delta from
	# FIX_FULL (its paired twin), proving the assertion keys on that delta.
	FIX_FULL='running 8 tests
test tests::bind_must_succeed_before_xskmap_registration ... ok
test tests::cli_rejects_local_probe_target_without_peer_netns ... ok
test tests::foreign_traffic_is_not_counted_as_a_probe ... ok
test tests::generator_and_matcher_share_one_marker ... ok
test tests::local_owned_and_loopback_probe_targets_are_rejected ... ok
test tests::probe_frame_is_recognised_at_any_offset ... ok
test tests::same_netns_peer_is_rejected ... ok
test tests::short_frames_do_not_panic ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'
	FIX_VACUOUS='running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'
	FIX_DELETED='running 7 tests
test tests::bind_must_succeed_before_xskmap_registration ... ok
test tests::cli_rejects_local_probe_target_without_peer_netns ... ok
test tests::generator_and_matcher_share_one_marker ... ok
test tests::local_owned_and_loopback_probe_targets_are_rejected ... ok
test tests::probe_frame_is_recognised_at_any_offset ... ok
test tests::same_netns_peer_is_rejected ... ok
test tests::short_frames_do_not_panic ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'
	FIX_RENAMED='running 8 tests
test tests::bind_must_succeed_before_xskmap_registration ... ok
test tests::cli_rejects_local_probe_target_without_peer_netns ... ok
test tests::foreign_traffic_is_not_counted_as_a_probe ... ok
test tests::generator_and_matcher_share_one_marker ... ok
test tests::local_owned_and_loopback_probe_targets_are_rejected ... ok
test tests::probe_frame_is_recognised_at_any_offset_renamed ... ok
test tests::same_netns_peer_is_rejected ... ok
test tests::short_frames_do_not_panic ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'
	FIX_BIND_DELETED='running 7 tests
test tests::cli_rejects_local_probe_target_without_peer_netns ... ok
test tests::foreign_traffic_is_not_counted_as_a_probe ... ok
test tests::generator_and_matcher_share_one_marker ... ok
test tests::local_owned_and_loopback_probe_targets_are_rejected ... ok
test tests::probe_frame_is_recognised_at_any_offset ... ok
test tests::same_netns_peer_is_rejected ... ok
test tests::short_frames_do_not_panic ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'
	FIX_EXTRA='running 9 tests
test tests::a_brand_new_ninth_cell ... ok
test tests::bind_must_succeed_before_xskmap_registration ... ok
test tests::cli_rejects_local_probe_target_without_peer_netns ... ok
test tests::foreign_traffic_is_not_counted_as_a_probe ... ok
test tests::generator_and_matcher_share_one_marker ... ok
test tests::local_owned_and_loopback_probe_targets_are_rejected ... ok
test tests::probe_frame_is_recognised_at_any_offset ... ok
test tests::same_netns_peer_is_rejected ... ok
test tests::short_frames_do_not_panic ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'
	ok=0; bad=0
	expect_pass() {
		_ep_label="$1"; _ep_out="$2"
		if _ep_msg=$(check_out "$_ep_out"); then
			echo "  PASS  $_ep_label"
			ok=$((ok + 1))
		else
			echo "  FAIL  $_ep_label (expected PASS, got '$_ep_msg')"
			bad=$((bad + 1))
		fi
	}
	expect_fail() {
		_ef_label="$1"; _ef_out="$2"; _ef_want="$3"
		if _ef_msg=$(check_out "$_ef_out"); then
			echo "  FAIL  $_ef_label (expected FAIL, got PASS)"
			bad=$((bad + 1))
		else
			case "$_ef_msg" in
				*"$_ef_want"*)
					echo "  PASS  $_ef_label"
					ok=$((ok + 1))
					;;
				*)
					echo "  FAIL  $_ef_label (FAIL did not name '$_ef_want': '$_ef_msg')"
					bad=$((bad + 1))
					;;
			esac
		fi
	}
	expect_pass "full canned output passes" "$FIX_FULL"
	expect_fail "summary-only vacuous output fails" "$FIX_VACUOUS" "no tests ran"
	expect_fail "THE-cell-deleted output fails naming it" "$FIX_DELETED" "foreign_traffic_is_not_counted_as_a_probe"
	expect_fail "one-cell-renamed output fails naming it" "$FIX_RENAMED" "probe_frame_is_recognised_at_any_offset"
	expect_fail "bind-cell-deleted output fails naming it" "$FIX_BIND_DELETED" "bind_must_succeed_before_xskmap_registration"
	expect_pass "added ninth cell still passes (no exact-count)" "$FIX_EXTRA"

	# Hermetic wiring-check fixture negatives (RED-on-revert for E17-R7-F1/F2).
	_st_tmp=$(mktemp -d)
	install_tmp_traps "$_st_tmp"
	_seed_good() {
		cat > "$_st_tmp/main.rs" <<'EOF'
const PROBE_MARKER: &[u8] = b"xsk-test-probe";
fn run() { umem.bind(&user); }
EOF
		cat > "$_st_tmp/xsk_probe.h" <<'EOF'
#define XSK_PROBE_MARKER "xsk-test-probe"
EOF
		cat > "$_st_tmp/libbpf_xsk_test.c" <<'EOF'
int rx(void) { return xsk_umem_desc_is_probe(0, 0, 0, 0); }
EOF
		cat > "$_st_tmp/libbpf_xsk_shared_test.c" <<'EOF'
int rx(void) { return xsk_umem_desc_is_probe(0, 0, 0, 0); }
void wire(void) { load_xdp(sec_ifindex, &sec_map_fd, &sec_obj); bpf_map_update_elem(sec_map_fd, &skey, &sval, 0); }
EOF
	}
	_expect_wiring_fail() {
		_wf_label="$1"; _wf_want="$2"
		if _wf_msg=$(check_wiring "$_st_tmp"); then
			echo "  FAIL  $_wf_label (expected FAIL, got PASS)"
			bad=$((bad + 1))
		else
			case "$_wf_msg" in
				*"$_wf_want"*)
					echo "  PASS  $_wf_label"
					ok=$((ok + 1))
					;;
				*)
					echo "  FAIL  $_wf_label (FAIL did not name '$_wf_want': '$_wf_msg')"
					bad=$((bad + 1))
					;;
			esac
		fi
	}
	_seed_good
	if _wm=$(check_wiring "$_st_tmp"); then
		echo "  PASS  clean wiring fixture passes"
		ok=$((ok + 1))
	else
		echo "  FAIL  clean wiring fixture failed: $_wm"
		bad=$((bad + 1))
	fi

	_seed_good
	printf '%s\n' 'const PROBE_MARKER: &[u8] = b"xsk-test-probe";' > "$_st_tmp/main.rs"
	_expect_wiring_fail "reverted umem.bind fails naming E17-R7-F1" "umem.bind(&user)"

	_seed_good
	cat > "$_st_tmp/main.rs" <<'EOF'
const PROBE_MARKER: &[u8] = b"xsk-test-probe";
// umem.bind(&user) only mentioned in a comment
fn run() {}
EOF
	_expect_wiring_fail "comment-only umem.bind fails naming E17-R7-F1" "umem.bind(&user)"

	_seed_good
	cat > "$_st_tmp/main.rs" <<'EOF'
const PROBE_MARKER: &[u8] = b"xsk-test-probe";
fn run() { umem.bind(&user); }
fn get_interface_ip() {}
EOF
	_expect_wiring_fail "reintroduced get_interface_ip fails naming E17-R7-F2" "get_interface_ip"

	_seed_good
	printf '%s\n' '/* xsk_umem_desc_is_probe */ int rx(void) { return 1; }' > "$_st_tmp/libbpf_xsk_test.c"
	_expect_wiring_fail "missing live probe filter in libbpf_xsk_test.c fails" "libbpf_xsk_test.c"

	_seed_good
	printf '%s\n' '/* xsk_umem_desc_is_probe */ int rx(void) { return 1; }' > "$_st_tmp/libbpf_xsk_shared_test.c"
	_expect_wiring_fail "missing live probe filter in libbpf_xsk_shared_test.c fails" "libbpf_xsk_shared_test.c"

	_seed_good
	printf '%s\n' 'int x(void) { execlp("ping", "ping", "10.0.61.1", NULL); return xsk_umem_desc_is_probe(0,0,0,0); }' > "$_st_tmp/libbpf_xsk_test.c"
	_expect_wiring_fail "reverted C self-ping fails naming E17-R7-F2" "10.0.61.1"

	_seed_good
	printf '%s\n' '#define XSK_PROBE_MARKER "drifted-marker"' > "$_st_tmp/xsk_probe.h"
	_expect_wiring_fail "drifted C/Rust marker fails naming drift" "marker drift"

	_seed_good
	cat > "$_st_tmp/libbpf_xsk_shared_test.c" <<'EOF'
int rx(void) { return xsk_umem_desc_is_probe(0, 0, 0, 0); }
void wire(void) { bpf_map_update_elem(map_fd, &skey, &sval, 0); }
EOF
	_expect_wiring_fail "shared-map secondary overwrite fails naming #20446" "sec_map_fd"

	cleanup_tmpdir
	echo "  selftest-probe-filter selftest: $ok passed, $bad failed"
	if [ "$bad" -ne 0 ]; then exit 1; fi
	if [ "$ok" -eq 0 ]; then echo "FAIL: zero cells ran"; exit 1; fi
	exit 0
fi

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$HERE" || { echo "FATAL: cannot cd to $HERE" >&2; exit 1; }

# Wiring/parity check runs unconditionally (pure POSIX text check).
if ! check_wiring "$HERE"; then
	exit 1
fi

# Hermetic C unit test over xsk_probe.h (pure libc).
if ! run_c_probe_unit_tests "$HERE"; then
	exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
	echo "SKIP: cargo not available"
	exit 77
fi

if ! out=$(cargo test --offline 2>&1); then
	case "$out" in
	*"no matching package"*|*"failed to download"*|*"offline"*)
		echo "SKIP: cargo cannot build offline (deps unavailable)"
		exit 77
		;;
	esac
	echo "FAIL: xsk-repro unit tests"
	echo "$out"
	exit 1
fi

# Shared assertions (summary + by-name cells); check_out prints the FAIL line.
if ! check_out "$out"; then
	echo "$out"
	exit 1
fi
echo "PASS: xsk-repro probe-filter, bind, and C+Rust parity tests"
exit 0
