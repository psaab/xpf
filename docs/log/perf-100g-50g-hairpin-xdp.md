# userspace-xdp BPF Fast-Path Optimizations (100G / 50G Hairpin)

## Problem

Under 50G hairpin profiling, `bpf_prog_try_xdp_userspace` consumed 8.6% of VM CPU due to:
1. Unconditional `xpf_global_record_trace_packed` call (18 arg-packing/spill insns + BPF-to-BPF call) on every packet even when `USERSPACE_CTRL_FLAG_TRACE` was clear.
2. Monolithic `try_xdp_userspace` body (4,411 BPF insns / 35,656 B bytecode / ~55 KB JIT) with `degraded_ctrl_disabled_action` and `parse_qinq_second_tag` inlined into the entry subprogram, thrashing the 32 KB L1i cache.
3. 42-instruction byte-by-byte load/shift/OR sequence in `xpf_global_fast_transit_bypass_applies` (101 insns total) caused by reading `dst_addr: [u8; 16]` through `*const ParsedPacket` (4-byte aligned) under `--disable-memory-builtins`.
4. Out-of-line BPF-to-BPF calls to `xpf_global_lookup_ingress_iface_flags` and `xpf_global_land_gate` on 100% of steady-state non-LAND packets.
5. Redundant IPv4 address `read_bytes` bounds checks in `parse_ipv4`, unconditional 9-byte UDP WireGuard payload peek in non-WG mode, and 10 register spills/reloads (80 B stack) across `USERSPACE_CTRL_GEN.get(0)` and aliased raw-pointer stores in `write_userspace_meta`.

## Changes

- **`userspace-xdp/src/lib.rs`**:
  - Snapshotted `ctrl.flags` exactly once at entry of `try_xdp_userspace` and `degraded_ctrl_disabled_action` via `CtrlSnapshot::load` (`core::ptr::read_volatile(&raw.flags)`) and threaded that single `u32` snapshot through all flag checks (`parse_ipv4`/`parse_ipv6`, `record_trace`, `incr_branch_stat`, `wg_steer_candidate`, `wg_fragment`, `wg_rx_enabled`, `is_degraded_local_or_control`, `fast_transit_bypass_applies`, `drop_degraded_transit`, `pass_local_control`, `cpumap_or_pass`), eliminating redundant map-memory reloads and closing any `WG_RX` `0 -> 1` TOCTOU double-fetch (`#8274`).
  - Gated the `USERSPACE_TRACE_STAGE_RECEIVED` `record_trace` call on `(ctrl.flags & USERSPACE_CTRL_FLAG_TRACE) != 0` while keeping `xpf_global_record_trace_packed` intact.
  - Marked `degraded_ctrl_disabled_action` `#[inline(never)]` and hoisted the `USERSPACE_CTRL.get(0)` enabled/version dispatch into `xdp_userspace_prog` so `try_xdp_userspace` and `degraded_ctrl_disabled_action` are sibling callees (staying within BPF's 512 B combined stack limit and `#8249`'s stack margin). Outlined `parse_qinq_second_tag_slow` as a 4-arg `#[inline(never)]` subprogram returning a 1-bit advance flag (`+4`/`+8`) so `l3_offset` keeps its tight verifier range.
  - Aligned `ParsedPacket` to 8 bytes (`#[repr(C, align(8))]`, size pinned at 64 B, `src_addr` at offset 16 and `dst_addr` at offset 32) and added `parsed_src_words` / `parsed_dst_words` for two-word `u64` loads.
  - Inlined `USERSPACE_INGRESS_IFACES_FAST.get(ifindex)` hit in `lookup_ingress_iface_flags` (falling back to `xpf_global_lookup_ingress_iface_flags` on miss) and inlined the 2-word `is_land_aligned` fast check in `land_gate` (calling `xpf_global_land_gate` only when `src == dst`).
  - Reused `&iph[12..16]` and `&iph[16..20]` in `parse_ipv4` instead of two extra `read_bytes` calls; gated the 9-byte UDP WireGuard payload peek on `(ctrl_flags & USERSPACE_CTRL_FLAG_WG_RX) != 0` after `protocol == PROTO_UDP` (preserving verifier state merging across L3 and IPv6 extension-header parsing); skipped `walk_ipv6_ext_headers` on `EH_CLASS_TERMINAL` initial next-headers.
  - Refactored `write_userspace_meta` to accept `meta: &mut MaybeUninit<UserspaceDpMeta>` (never creating `&mut UserspaceDpMeta` over uninitialized XDP headroom), initialize fixed/zero fields via `MaybeUninit::write` (returning `&mut UserspaceDpMeta`, `noalias` vs `parsed`), stream dynamic fields from `parsed` (with 4 `u64` address load/store pairs), and look up `USERSPACE_CTRL_GEN.get(0)` last.
  - Kept `binding_ready_slot`'s `bpf_ktime_get_ns()` unchanged for exact `CLOCK_MONOTONIC` ABI compatibility with `userspace-dp`.
- **`userspace-xdp/src/local_bloom.rs`**:
  - Added `local_bloom_bits_words` and `local_bloom_may_contain_words` operating on `(lo: u64, hi: u64)` words with bit-for-bit parity against `pkg/dataplane/userspace/local_bloom.go`.
- **`pkg/dataplane/userspace_xdp_bpfel.o`**, **`pkg/dataplane/userspace_xdp_manifest.json`**, **`pkg/dataplane/userspace_xdp_gate_verdict.json`**:
  - Regenerated and kernel-verifier-gated via `make generate-userspace-xdp` (`nightly-2026-05-23`, `bpf-linker 0.10.2`, kernel `7.3.6+deb14-amd64`).

## Measured Codegen & Verifier Impact

| Metric | Before (`bc5246db5a`) | After | Delta |
|---|---:|---:|---:|
| `try_xdp_userspace` static insns | 4,411 (35,656 B) | 2,684 | -1,727 (-39.2%) |
| `ctrl.flags` map-memory loads in `try_xdp_userspace` | multiple reloads | 1 (`w7 = *(u32 *)(r3 + 0x10)`) | single volatile snapshot |
| `xpf_global_fast_transit_bypass_applies` insns | 101 (42 byte-load insns) | 65 (2 `u64` loads, 0 byte loads) | -36 (-35.6%) |
| `write_userspace_meta` insns / stack | 89 insns / 80 B (10 spills) | 61 insns / 4 B (0 spills) | -28 insns / -76 B |
| `xpf_global_land_gate` on non-LAND hot path | BPF-to-BPF call (58 insns) | 3–6 insns inline (`src != dst`) | call eliminated |
| `xpf_global_lookup_ingress_iface_flags` on hit | BPF-to-BPF call (20 insns / 22 BPF slots) | inline O(1) array hit | call eliminated |
| `xpf_global_record_trace_packed` (`TRACE=0`) | 18 pack insns + call | 1 bit test + skip | call eliminated |
| Verifier processed insns | 530,511 / 1,000,000 | 587,364 / 1,000,000 | +56,853 |
| Verifier headroom (floor 15.0%) | 46.95% | 41.26% (+262,636 insns slack) | PASS |
| `#8249` stack guard (`entry + deepestSub`) | `<= 464` B | 24 + 344 = 368 / 512 B (144 B margin) | PASS |

## Verification

- `make generate-userspace-xdp`: `PASS` (`processed 587364 insns`, headroom `41.26%`, slack `262636` insns above 15.0% floor).
- `llvm-objdump -d pkg/dataplane/userspace_xdp_bpfel.o`: confirmed exactly one `*(u32 *)(r3 + 0x10)` load of `ctrl.flags` at entry of `try_xdp_userspace` (insn `1708`), `write_userspace_meta` at `61` insns / `4 B` stack / `0` spills, and `xpf_global_fast_transit_bypass_applies` at `65` insns with 2 `u64` loads and 0 byte-by-byte loads.
- Remote `udp:xpf-testrunner` Go shim/XDP/verifier/ABI/bloom/manifest/BTF-hygiene/stack-margin/headroom suite (`./scripts/testguard-run.sh go test -v -count=1 ./pkg/dataplane ./pkg/dataplane/userspace`): 104 tests PASS, 0 FAIL.
- Remote `udp:xpf-testrunner` live kernel `BPF_PROG_TEST_RUN` packet suite (root in private net+mount namespace via `unshare -n -m`): 288 tests/subtests PASS, 0 SKIP, 0 FAIL across fast-transit bypass, local bloom, fast ingress array, LAND, host screen (all 11 terminal arms), `ctrl_gen` metadata stamping, ctrl-disabled degraded, fragments, QinQ, S-tag, WireGuard, GRE inner, proxy-NDP, MPLS, ext-chain exhaustion, and branch stats.
- Remote `udp:xpf-testrunner` Rust `userspace-dp` shim parity & source-pin tests (`#5173`, `#8279`, `#9901`, `#13084`, `#13632`, `#14954`, `#16038`, `#16241`, `#17223`, `#19859`, `#7051`): 119 passed, 0 failed.
