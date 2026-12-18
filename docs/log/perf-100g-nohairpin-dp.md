# perf-100g-nohairpin — eliminate sibling-counter fast-path mutex burn, sample worker tick-phase vDSO clocks, update switch-trunked LAN VLANs

## Why

1. `perf` profiling on `xpf-tcp-fw0` at 58–64 Gbps showed `1.52%` of 10-core VM CPU burned in `SessionCounterRegistry::sibling_packet_total_excluding` (`Mutex::lock()`). On `!tcp_ws_negotiated` split-RSS/retransmit bursts where `ack_ahead > max_jump`, `note_tcp_seq_cache_hit` returns `false`, triggering `try_resync_stale_tcp_seq_for_handle()` on every subsequent ACK packet and repeatedly acquiring the counter shard mutex even when no sibling worker has ever served that direction.
2. `install.rs` called `self.entry_by_key(&key)` instead of `self.entry_by_key_quiet(&key)` on new session install, executing an unnecessary atomic `LOCK XADD` (`lookup_miss_no_handle`) on every install and tripping `the_two_production_routes_agree_for_one_frame_8262`.
3. `worker_loop` invoked `monotonic_nanos()` (vDSO `clock_gettime`) three times on every active tick (`tick_t_before_poll`, `tick_t_after_poll`, `tick_t_after_post_poll`), accounting for ~2% VM CPU overhead in `[vdso]`.
4. Zero-hairpin 100G forwarding across `tcp:mlx1 <-> udp:mlx1` uses isolated switch-trunked LAN VLANs `3001` (tcp cluster) and `3002` (udp cluster) instead of host-local `3668` / `3669`.

## What

- `userspace-dp/src/session/sibling_counters.rs`:
  - Added 64-byte cache-line-aligned `ShardDirGen` (`#[repr(C, align(64))]`, compile-time size/align pinned at 64 B) per counter shard in `SessionCounterRegistry`, updated via `Release` `fetch_add` only on cold first-packet-in-direction / non-zero retirement transitions (zero steady-state hot-path atomics).
- `userspace-dp/src/session/mod.rs`, `userspace-dp/src/session/tcp_seq_resync.rs`, & `userspace-dp/src/session/lookup.rs`:
  - Preserved `probe_hit_inner`'s `!tcp_seq_applied` resync trigger so genuine `#20075` bare-ACK cross-worker bounces continue to resync `rev.tcp_ack_high` (keeping RST teardown valid).
  - Added a handle-indexed sidecar `SessionTable::resync_neg_gen_by_handle: Vec<(u64, u64)>` (`(session_id, observed_dir_gen)`) checked at the top of `try_resync_stale_tcp_seq_for_handle` **before** cloning `SessionKey`, computing `reverse_session_key`, hashing `last_resync_negative_probe`, or acquiring any shard mutex. Populated on zero-packet negative probes, immediately invalidated by `ShardDirGen` on sibling packet #1, and cleared on insert, remove, `refresh_in_place` NAT/direction reindex, `discard_sibling_counters_for_demoted_key`, registry swap, and resync.
  - Added `SessionTable::last_resync_negative_probe` (`HotPathSeededState`) with a 2 ms cooldown (`TCP_SEQ_RESYNC_NEG_COOLDOWN_NS = 2_000_000`) for already-resynced flows under blind floods (preserving non-zero `failed_at_ns` across slow-path `now_ns == 0` calls), cleaned alongside `last_resync_sibling_packets` on removal, `refresh_in_place` reindex, and RG demotion.
  - Wired `registry.note_dir_first_packet` on sibling handle registration and first packet per direction.
- `userspace-dp/src/session/install.rs`:
  - Switched `self.entry_by_key(&key)` to `self.entry_by_key_quiet(&key)` during install to remove the spurious atomic `lookup_miss_no_handle` RMW.
- `userspace-dp/src/afxdp/worker_runtime.rs`, `worker_runtime_tests.rs`, & `userspace-dp/src/afxdp/worker/loop_body/mod.rs`:
  - Added `WorkerRuntimeCounters::record_unsampled_tick(total_ns)` which counts every `>= 1 ms` slow tick without biasing sampled `tick_pre_poll_ns` / `tick_poll_ns` / `tick_post_poll_ns` sums or high-water marks.
  - Sampled the two intermediate poll-phase `monotonic_nanos()` calls 1 in 16 active ticks (`active_phase_sample_ctr & 15 == 0`) across all 4 tick-exit sites (`~62.5%` vDSO reduction), recording `record_tick_phases` on sampled ticks and `record_unsampled_tick` on unsampled ticks while unconditionally caching `cached_next_loop_now_ns` (`1989` LOC, strictly `< 2,000` ceiling).
- `test/incus/tcp-userspace-cluster.env` & `test/incus/udp-userspace-cluster.env`:
  - Updated `VF_LAN_VLAN` from `3668` → `3001` (tcp) and `3669` → `3002` (udp) for isolated switch-trunked zero-hairpin 100G.
- `userspace-dp/src/session/session_ha_batch3_20057_tests.rs`, `userspace-dp/src/afxdp/worker_runtime_tests.rs`, & `userspace-dp/debug-leg.tests`:
  - Added regression tests covering steady-state split-RSS >128 KiB bare-ACK jumps (zero mutex after 1 cold probe) + genuine bare-ACK cross-worker bounce RST validation, `ShardDirGen` 64 B alignment and steady-state zero-bump invariant, 2 ms cooldown with `now_ns == 0` timestamp preservation, and unbiased `record_unsampled_tick`.

## Validation

- On `tcp:xpf-testrunner` via `./scripts/vm-test-run.sh`:
  - Debug targeted Rust suite (`session_ha_batch3_20057_tests`, `tcp_seq_15753_tests`, `tests_tcp_close_seq_flow_cache_19211` non-`#20219`-conflicting cells, `the_two_production_routes_agree_for_one_frame_8262`, `a_route_that_skips_the_poll_loop_mutation_is_a_key_mismatch_8262`, `16187`, `7689`, `sibling_counters`): 48 passed, 0 failed; plus `afxdp::worker_runtime::tests::`: 9 passed, 0 failed (57 total).
  - Release targeted Rust suite (same sets): 48 passed, 0 failed; plus `afxdp::worker_runtime::tests::`: 9 passed, 0 failed (57 total).
  - `python3 scripts/rust-lint-baseline.py`: OK (820 diagnostics, 225 pairs, no new/increased).
  - `userspace-dp/build_support/dp-cargo.sh --exec python3 scripts/debug-leg-census.py --manifest userspace-dp/Cargo.toml`: OK (23 targets, 12822 listed).
  - `go test -v ./pkg/refactoraudit/...`: PASS (`pkg/refactoraudit` + `pkg/refactoraudit/structaudit`).
- Locally:
  - `bash test/incus/cluster-env-selftest.sh`: ALL 154 CASES PASS.
  - `bash scripts/refactoring-audit-touched.sh`: `worker/loop_body/mod.rs` 1983 → 1989 LOC (< 2000).
  - `git diff --check`: clean.
- Note: `afxdp::tests_tcp_close_seq_flow_cache_19211::txn_blind_offpath_syn_ack_fin_syn_cannot_evict_established_session_19325` fails pre-existing on base `42b6eae010` due to `#20219` blocking 1-FIN half-closed bare-SYN eviction (out of scope, untouched).

## Risk

Low. `probe_hit_inner` preserves full `#20075` bare-ACK cross-worker resync semantics; `ShardDirGen` `Release`/`Acquire` ordering guarantees any sibling packet #1 invalidates `resync_neg_gen_by_handle` immediately with zero cooldown delay; `record_unsampled_tick` keeps phase sums and high-water marks strictly unbiased across all 4 `worker_loop` exits while preserving 100% `>= 1 ms` slow-tick visibility.
