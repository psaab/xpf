# Per-Change Log: Dataplane & xpfd 100G/50G Hairpin Optimizations

Branch: `perf/100g-50g-hairpin` (base `bc5246db5a`)

## Summary of Changes

1. **Eliminate Zero-Descriptor Zerocopy TX `sendto()` Storm (`userspace-dp/src/afxdp/tx/rings.rs`, `userspace-dp/src/afxdp/worker/tx_pipeline.rs`, `userspace-dp/src/afxdp/worker/loop_body/idle_poll.rs`)**
   - Extracted `zerocopy_tx_wake_due()` in `tx/rings.rs` and gated zerocopy `needs_wakeup()` and `backlog_wake` on `tx_pending_kick_descriptors > 0` (falling back to `TX_WAKE_MIN_INTERVAL_NS` for zero-descriptor `needs_wakeup()` while preserving `periodic_stall_wake` at `ZEROCOPY_TX_STALL_WAKE_NS`).
   - Updated `execute_tx_kick_sendto_with_clock` to return `bool` (`rc >= 0`), only advancing `timers.last_tx_wake_ns` on success (`rc >= 0`), and added `tx_pipeline.tx_kick_retry_needed` (set on retryable `EAGAIN`/`EWOULDBLOCK`/`ENOBUFS`, cleared on `rc >= 0`) so retryable `sendto()` failures retry immediately on the next tick without 50 us suppression.
   - Extracted `idle_poll_tx_kick_due()` in `worker/loop_body/idle_poll.rs` so `kick_outstanding_tx_before_idle_poll()` keeps `tx_pending_kick_descriptors > 0`, `needs_wakeup`, and `tx_kick_retry_needed` ungated before entering a 1 ms `poll(POLLIN, 1)` sleep while eliminating redundant zero-descriptor `outstanding_tx >= 256` kicks when `!needs_wakeup`.

2. **Shrink `poll_binding_process_descriptor_in_view` Stack Frame (`userspace-dp/src/afxdp/poll_descriptor/observability.rs`, `userspace-dp/src/afxdp/stage_profile.rs`, `userspace-dp/src/afxdp/loopback_pair.rs`, `userspace-dp/src/afxdp/worker/scratch.rs`, `userspace-dp/src/afxdp/poll_descriptor/mod.rs`)**
   - Boxed `PacketTraceBuilder` behind `Option<Box<PacketTraceBuilder>>` (8 bytes on stack, pinned by compile-time `const _: () = assert!(...)`, allocated only in `#[cold] #[inline(never)] start_trace_cold` when `OBS_BIT_TRACE != 0`) and outlined all trace mutation/commit helpers as `#[cold] #[inline(never)]`.
   - Boxed `BatchStageAccumulator` inside `PollBatchObs` (`Option<Box<BatchStageAccumulator>>`, allocated only in `#[cold] #[inline(never)] begin_profile_batch_cold` when `OBS_BIT_PROFILE != 0`), shrinking `PollBatchObs<'_>` from 232 B to `<= 32` B (pinned by compile-time `const _: () = assert!(...)`), and marked `stage_timer_start`, `stage_timer_end`, `BatchStageAccumulator::start_span`, and `BatchStageAccumulator::end_span` as `#[cold] #[inline(never)]`.
   - Replaced the per-batch 3,600 B `SmallVec<[(XdpDesc, UserspaceDpMeta); 32]>` stack allocation with `binding.scratch.scratch_loopback_descs` (`Vec::new()`, zero stack bytes, zero heap alloc when unused) and replaced TLS `RefCell::borrow()` in `has_worker_loopback_reinject()` with a destructor-free thread-local `Cell<usize>` (`WORKER_LOOPBACK_QUEUED_LEN`: single `fs:` load, zero cross-core atomics, zero false sharing, zero thread-exit leak).

3. **Hoist Per-Batch Feature Flags (`userspace-dp/src/afxdp/poll_descriptor/batch_memo.rs`, `poll_descriptor/mod.rs`, `poll_descriptor/flow_cache_hit.rs`, `tx/dispatch/cache_hit_gate.rs`, `tx/dispatch/mod.rs`, `tx/mod.rs`)**
   - Added 4-byte, 4-byte-aligned `Copy` bitmask `BatchFeatureFlags` (compile-time size & alignment pinned) loaded once per RX batch in `poll_binding_process_descriptor_in_view` (`has_bonds`, `has_bridge_domains`, `has_qinq_ingress`, `has_qinq_egress`, `has_mpls`, `has_vxlan`, `has_tailscale`, `has_lb_vips`, `has_loopback_peers`, `has_wg_tunnels`, `has_gre_decap`), eliminating 6 relaxed atomic loads per packet across bond RX/TX, Tailscale/WG decap, Maglev LB, and flow-cache encap detour gates.
   - Added `flow_cache_hit_requires_pending_forward_with_features` collapsing all 4 encap checks (`tailscale`, `qinq_egress`, `loopback_peers`, `mpls`) into a single register bit-test (`has_any_encap_detour()`) on plain L3 forwarding.

4. **Reduce `xpfd` `SessionSync.syncSweep` Steady-State Walks & Add Promotion Wake (`pkg/cluster/sync.go`, `pkg/cluster/sync_conn_sweep.go`, `pkg/cluster/sync_sweep_empty_backoff_test.go`, `pkg/daemon/daemon_ha.go`, `pkg/daemon/daemon_ha_coalesce_18641.go`, `pkg/durationaudit/duration_overflow_census_8642_test.go`)**
   - Raised `maxPrimaryLivenessScanIntervalSeconds` from `10` to `60` (matching `SessionSyncSweepProfile()` idle=60s, cutting steady-state BPF table walks 6x for long-lived TCP flows while keeping `!livenessScanDue` guard intact for `#16880` liveness safety and 1 Hz counter lag soundness) and updated the `#8642` duration overflow census comment/verdict to `[1,60]`.
   - Added `SessionSync.NotifyPrimaryPromotion()` (wired on RG promotion edges in `daemon_ha.go` and `daemon_ha_coalesce_18641.go`) which resets `primaryLivenessScanIntervalSeconds` from 60s back to 1s, clears any standby `lastSweepEmpty` latch via a goroutine-safe atomic flag consumed in `syncSweep`, and wakes `StartSyncSweep` immediately so promoted short-timeout flows refresh promptly after failover.

## Validation (`tcp:xpf-testrunner`)

- `bash ./scripts/testguard-run.sh go test -count=1 ./pkg/cluster/... -run 'Sweep|Liveness|PrimaryLiveness|Promotion|16880|9915|7842|19115|19135'`: PASS (69.14s)
- `bash ./scripts/testguard-run.sh go test -count=1 ./pkg/daemon/... -run 'Coalesce|18641|20344|16124|Actuation'`: PASS (2.46s)
- `go test -count=1 ./pkg/durationaudit/... ./pkg/refactoraudit/...`: PASS (`pkg/durationaudit` 0.56s, `pkg/refactoraudit` 21.15s, `pkg/refactoraudit/structaudit` 0.002s)
- `userspace-dp/build_support/dp-cargo.sh --exec python3 scripts/rust-lint-baseline.py`: OK (820 diagnostics, 225 pairs, 0 new/increased)
- `userspace-dp/build_support/dp-cargo.sh --exec python3 scripts/debug-leg-census.py --manifest userspace-dp/Cargo.toml`: OK (23 targets, 12819 listed)
- Targeted Rust release unit suite (including `#16187`, `#7689`, `tx::rings`, `idle_poll`, `observability`, `stage_profile`, `batch_memo`, `mirror_wiring_7091`, `poll_descriptor_structure_13081`, `cache_hit_pending_gate_20429`, `lt_*`, `bond_stage`, `c2_w3_qinq_trace_tests`, `tailscale_tests`, `lb_stage`, `vxlan_stage`, `mpls_stage`, `l2_bridge`, `flow_cache_hit_cross_binding_recycle_19222`): 116 passed + 3 isolated `lt_mtu_ptb_20192` passed, 0 failed
- Targeted Rust debug unit suite: 116 passed + 3 isolated `lt_mtu_ptb_20192` passed, 0 failed
