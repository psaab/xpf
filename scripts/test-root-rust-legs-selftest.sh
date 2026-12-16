#!/usr/bin/env bash
# scripts/test-root-rust-legs-selftest.sh -- #20565: prove the privileged Rust
# Makefile legs `test-ctrl-row-root` and `test-heartbeat-array-root` enforce
# list-before-exact and executed-PASS checks (never silent `0 passed` green).
# Hermetic: drives the real Makefile recipes through dp-cargo.sh with a stub
# cargo and stub pkg-config; no Rust build or root privilege required.
set -euo pipefail

top=$(cd "$(dirname "$0")/.." && pwd)
scratch=${TMPDIR:-/var/worktrees/.cache/tmpdir}
mkdir -p "$scratch"
tmp=$(mktemp -d "$scratch/test-root-rust-legs-selftest.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }

stub="$tmp/stub"
mkdir -p "$stub"
printf 'stub-libxdp-archive\n' >"$stub/libxdp.a"
printf 'Name: libxdp\nVersion: 1.5.5\n' >"$stub/libxdp.pc"
printf 'Name: libbpf\nVersion: 1.5.0\n' >"$stub/libbpf.pc"
cat >"$stub/pkg-config" <<STUB
#!/bin/sh
case "\$*" in
	"--modversion libxdp") echo "1.5.5" ;;
	"--variable=libdir libxdp") echo "$stub" ;;
	"--variable=pcfiledir libxdp") echo "$stub" ;;
	"--variable=pcfiledir libbpf") echo "$stub" ;;
	*) exit 1 ;;
esac
STUB
cat >"$stub/cargo" <<'STUB'
#!/usr/bin/env bash
args=" $* "
case "$args" in *" --version "*) echo "cargo 0.0.0 (stub)"; exit 0 ;; esac
if [[ "$args" == *" --list "* ]]; then
	echo "list" >>"$STUB_WITNESS"
	for c in $STUB_LIST_CELLS; do echo "$c: test"; done
	exit 0
fi
if [[ "$args" == *" --exact "* ]]; then
	echo "run:$XPF_REQUIRE_ENV" >>"$STUB_WITNESS"
	if [[ -n "${STUB_REQUIRE_VAR:-}" && "${!STUB_REQUIRE_VAR:-}" != "1" ]]; then
		echo "missing required env $STUB_REQUIRE_VAR=1" >&2
		exit 99
	fi
	if [[ "${STUB_MODE:-ok}" == "cargo-fail" ]]; then
		echo "thread 'main' panicked at real BPF map assertion (#20565 diagnostic)" >&2
		echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 5000 filtered out"
		exit 101
	fi
	if [[ "${STUB_MODE:-ok}" == "zero-passed" ]]; then
		echo "running 0 tests"
		echo "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5000 filtered out"
		exit 0
	fi
	n=0
	for c in $STUB_RUN_CELLS; do
		n=$((n + 1))
		echo "test $c ... ok"
	done
	echo "test result: ok. $n passed; 0 failed; 0 ignored; 0 measured; 5000 filtered out"
	exit 0
fi
echo "unexpected cargo args: $*" >&2
exit 97
STUB
chmod +x "$stub/pkg-config" "$stub/cargo"

run_leg() {
	local target=$1 req_var=$2 list_cells=$3 run_cells=$4 mode=$5
	local witness="$tmp/$target.$mode.witness"
	: >"$witness"
	rc=0
	out=$(cd "$top" && MAKEFLAGS= PKG_CONFIG="$stub/pkg-config" \
		STUB_WITNESS="$witness" STUB_REQUIRE_VAR="$req_var" \
		XPF_REQUIRE_ENV="$req_var" STUB_LIST_CELLS="$list_cells" \
		STUB_RUN_CELLS="$run_cells" STUB_MODE="$mode" \
		make --no-print-directory "$target" CARGO="$stub/cargo" 2>&1) || rc=$?
	w=$(tr '\n' ' ' <"$witness" | sed 's/ $//')
}

ctrl_cells="afxdp::bpf_map::ctrl_row::ctrl_gen_root_tests::ctrl_gen_root_18603"
hb_cells="afxdp::bpf_map::ha::heartbeat_clear_19469_tests::clear_heartbeat_slot_writes_zero_on_real_bpf_array_19469 afxdp::coordinator::worker_manager::heartbeat_teardown_19469_tests::stop_and_clear_zeroes_heartbeat_array_slots_after_joining_workers_19469 afxdp::worker::heartbeat_drop_19469_tests::binding_worker_drop_and_bind_rollback_zero_real_bpf_array_19469"
hb_missing="afxdp::bpf_map::ha::heartbeat_clear_19469_tests::clear_heartbeat_slot_writes_zero_on_real_bpf_array_19469 afxdp::coordinator::worker_manager::heartbeat_teardown_19469_tests::stop_and_clear_zeroes_heartbeat_array_slots_after_joining_workers_19469"

for spec in \
	"test-ctrl-row-root|XPF_REQUIRE_CTRL_ROW_ROOT|$ctrl_cells|afxdp::renamed::cell" \
	"test-heartbeat-array-root|XPF_REQUIRE_HEARTBEAT_ARRAY_ROOT|$hb_cells|$hb_missing"; do
	IFS='|' read -r target req_var cells renamed_cells <<<"$spec"

	run_leg "$target" "$req_var" "$cells" "$cells" "ok"
	if [[ "$rc" -eq 0 && "$w" == "list run:$req_var" ]]; then
		ok "$target: passes when all expected cells are listed once and pass"
	else
		bad "$target: clean run failed (rc=$rc witness=[$w] out=$out)"
	fi

	run_leg "$target" "$req_var" "$renamed_cells" "$cells" "rename"
	if [[ "$rc" -ne 0 && "$w" == "list" && "$out" == *"expected exactly one listed cell"* ]]; then
		ok "$target: fails before execution when a cell is renamed/missing from --list"
	else
		bad "$target: rename mutation escaped (rc=$rc witness=[$w] out=$out)"
	fi

	run_leg "$target" "$req_var" "$cells $cells" "$cells" "dup"
	if [[ "$rc" -ne 0 && "$w" == "list" && "$out" == *"expected exactly one listed cell"* ]]; then
		ok "$target: fails before execution when --list has duplicate cell"
	else
		bad "$target: duplicate-list mutation escaped (rc=$rc witness=[$w] out=$out)"
	fi

	run_leg "$target" "$req_var" "$cells" "" "zero-passed"
	if [[ "$rc" -ne 0 && "$out" == *"expected PASS witness"* ]]; then
		ok "$target: fails when cargo exits 0 with 0 passed"
	else
		bad "$target: zero-passed mutation escaped (rc=$rc witness=[$w] out=$out)"
	fi

	run_leg "$target" "$req_var" "$cells" "" "cargo-fail"
	if [[ "$rc" -ne 0 && "$out" == *"panicked at real BPF map assertion (#20565 diagnostic)"* ]]; then
		ok "$target: preserves cargo error/panic diagnostics on failure"
	else
		bad "$target: failing cargo diagnostics were swallowed (rc=$rc witness=[$w] out=$out)"
	fi
done

echo "test-root-rust-legs selftest: ${pass} passed, ${fail} failed"
[[ "$fail" -eq 0 ]]
