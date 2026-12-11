# 100G Throughput, Zero-C2C Counter Sharding & XDP Fast-Path Optimization

## Goal & Constraints

Maximize forwarding throughput and per-flow evenness (JFI) on the 100 Gbps ConnectX-6 Dx clusters (`tcp` and `udp`), eliminate all cross-core cache-to-cache (C2C) bouncing and atomic thrash across the userspace dataplane, preserve zero regression on the `loss` 25 Gbps CoS fairness/shaping cluster, and preserve `73/73` hitless failover across all three clusters (`loss`, `tcp`, `udp`).

## Changes (Slices 1–4 + Triple Hostile Review Fold)

### Slice 1 — Zero-Contention Worker Loop & Epoch-Gated Snapshots (`6cfd9f828e`)
- Added `#[repr(C, align(64))] EpochArcSwap<T>`, `CachePaddedAtomicU64`, and `CachePaddedAtomicBool` (`userspace-dp/src/afxdp/types/epoch_arc_swap.rs`) plus `RuntimeViewChannel`/`RuntimeViewReader` epoch gating (`types/runtime_view.rs`).
- Converted `ha.rg_runtime`, `ha.fabrics`, `mirror_targets`, all 6 `cos_state` maps, `wg_uncovered_queues`, and `IpsecInnerWorkerTransport.queues` to `EpochArcSwap<T>`, eliminating per-tick `ArcSwap::load()` RFOs.
- Removed per-loop `forwarding.clone()` in `worker_loop` (previously 39.82% of `worker_loop` / 6.53% of total CPU in `lock incq`/`lock decq`).
- Cache-line-padded global dirty/epoch flags (`INSTALL_TABLE_PURGE_NEEDED`, `SESSION_DELETE_DROP_EPOCH`, `HA_TRANSITION_DEBT_EPOCH`, `SESSION_IMPORT_REPAIR_EPOCH`) and guarded `swap(false)` with a read-first check.
- Converted 14 single-writer hot counters in `BatchCounters::flush` to `add_single_writer_relaxed` (splitting 4 RPC-inject counters onto `BindingLiveState`) and gated `BatchColdCounters` on `cold_touched`.
- Added zerocopy TX stall wakeup gating (`ZEROCOPY_TX_STALL_WAKE_NS = 500_000`) and fast-path idle gating for `run_session_housekeeping`, `run_ct_slice`, `run_export_slice`, and `run_delta_recovery`.

### Slice 2 — Zero-C2C Counter Sharding, Empty-Poll Fast Path & Lock-Free Command Peek (`7e47557975`)
- Added 64-shard `#[repr(align(64))]` per-worker counter sharding (`userspace-dp/src/afxdp/types/counter_shard.rs`, `WorkerCounterSlotGuard`) for `ZoneTotalsAtomic`, `FloodTotalsAtomic`, `PolicyRuleCounter`, `FilterTermCounter`, and `FILTER_FORWARDING_CLASS_FALLBACKS_SHARDS` with isolated 64B baseline/generation lines and 4-slot inline coalescers.
- Deferred 816 B `BatchCounters::default()` zeroing and `UmemAreaHandle::from_umem` (`Rc::clone`) past the empty-RX fast-exit in `poll_binding`.
- Added `#[repr(C, align(64))] WorkerCommandQueue` with lock-free `non_empty` updated inside `WorkerCommandQueueGuard::drop` (preserving `#1807` poison recovery).
- Added `ZEROCOPY_RX_IDLE_WAKE_NS = 10_000_000` (10 ms) gate in `maybe_wake_rx`, padded worker `heartbeat`/`stop` to 64 B, throttled `heartbeat.store` to 1 ms, and amortized VDSO `monotonic_nanos()` across empty spins.
- Added `IpsecSaStore::has_sas` empty fast-path, batched `pending_tx_admitted.fetch_sub(popped, AcqRel)` once per drain (padded to 64 B), and converted single-writer TX/CoS counters to `add_single_writer_relaxed`.

### Slice 3 — Fill-Ring Precheck, Zerocopy Backlog Wake & Passive-TX Idle Poll (`584e8922ba`)
- Added `DeviceQueue::fill_free` (`xsk_ffi.rs`) and checked fill-ring free slots in `drain_pending_fill` before popping 256 frames from `pending_fill_frames` (eliminating `10.78%` total CPU spent popping and pushing frames back in reverse when the fill ring was full).
- Added `ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD = 256` to `maybe_wake_tx_fields`, pinning `out_tx` low without per-batch `sendto()` overhead at low backlog.
- Allowed pure passive TX completion waits (`outstanding_tx > 0` with zero real work, zero control/export work, zero queued local/prepared/MPSC TX, and `cos_nonempty_interfaces == 0`) to enter `idle_iters` -> `libc::poll(POLLIN, 1)` (KVM `HLT`), freeing physical P-cores for host/target NIC softirqs while leaving `loss` CoS pacing 100% wakeful whenever any CoS queue is non-empty.
- Gated `run_pptp_control_drain` on `PptpControlInbox::has_any_pending_work()`, split cold paths in `maybe_touch_heartbeat` and `PrevViews::on_tick`, and added inline fast-exit + lazy `backstop` + `last_slot` caching in `apply_shared_recycles_split`.

### Slice 4A — Fill Wake Throttle, Neighbor Epoch Cache, Div-Free Sweep & Split-Opening Progress Cache (`95d78ebecf`, `07b78dee6b`)
- Rate-limited `drain_pending_fill` `needs_wakeup()` wakes to `TX_WAKE_MIN_INTERVAL_NS` (50 µs) above `FILL_WAKE_LOW_WATERMARK = 512` (immediate wake at `<= 512`), eliminating ~300k/s redundant `poll(POLLIN)` syscalls.
- Cached `tick_neighbor_epochs` behind a 64B-padded `ShardedNeighborMap::epoch_version` (preserving `#19034` Release/Acquire ordering), avoiding 64 shard atomic loads + 768 B of `BindingWorker` writes on steady-state loop iterations.
- Replaced 64-bit hardware division `(poll_start + offset) % bindings.len()` with branch/cmov wraparound.
- Tuned `PASSIVE_TX_INTERRUPT_SPIN_ITERS = 128` (~20–25 µs, comfortably above `rx-usecs=8` coalescing gaps so active 50–100G streams do not thrash `libc::poll(2)` while genuine idle gaps still release P-cores; CoS clusters remain at `IDLE_SPIN_ITERS = 256`).
- Replaced the two Slice 2 `unsafe { &*live_ptr }` blocks in `tx/drain/mod.rs` with safe consecutive-run scoped borrowing (restoring `afxdp/tx/drain` to its exact `#16187` unsafe ceiling).
- Added table-local `handshake_evidence_epoch` + slab-indexed `progress_refused_epochs` sidecar in `SessionTable` (preserving `SessionEntry`'s 648 B layout), eliminating repeated `cache_hit_handshake_progress` / `node_served_evidence` scans on split-worker Opening flows.

### Slice 4B — Zero-Hash XDP BPF Shim Fast Path (`43d145b7e9`)
- Deferred `ingress_domain_for()` (`userspace_ingress_domains_vlan`) lazily off the established TCP/UDP fast path.
- Added `USERSPACE_CTRL_FLAG_NO_PASS_TO_KERNEL = 64` and a 40 B L1d-hot `Array<UserspaceLocalBloom>` (`userspace_local_bloom`, 256-bit 2-hash SplitMix64 bloom filter + `populated` fail-safe sentinel) to bypass the 40 B-key, 8M-entry `userspace_sessions` DRAM hash walk for non-local TCP/UDP transit on multi-zone / multi-routing-domain firewalls.
- Added companion 4 KiB L1d-hot `userspace_ingress_ifaces_fast` (`Array<u8>`, 4096 entries with `0x80` valid bit, transparent fallback to `userspace_ingress_ifaces` HashMap on `0x00` or `ifindex >= 4096`).
- Kernel BPF verifier (`cmd/shimverify`): `PASS`, `805,000 / 1,000,000` insns (`19.50%` headroom, 45,000 insns above the `15.0%` floor), `360 / 512 B` stack.

### Triple Hostile Review Fold (`80402aa6fd` + `xsk_ffi.rs` test-module move)
- Unconditionally unlink `userspace_ingress_ifaces_fast` and `userspace_local_bloom` in `resetUserspaceAlwaysResetPins` before `NewCollectionWithOptions` so rollback -> config change -> re-upgrade cannot reuse stale pins.
- Propagate `bloomMap.Lookup` errors and hoist `unionBloom` publish above `if !enumComplete` in `syncLocalAddressMapsWithSetsLocked`.
- Sync `fastMap` before `syncIngressDomainMapLocked`; reset `ingressFastInitialized`/`localBloomSynced` in `Manager.Close`/`Teardown`/`Load`.
- Check `tx_pending_kick_descriptors > 0` and pass `force = true` in `kick_outstanding_tx_before_idle_poll`; evaluate `fill_wake_due` against pre-commit `pending().saturating_sub(inserted)` in `drain_pending_fill`.
- Use `fetch_max(raw)` in `PolicyRuleCounter::reset` / `FilterTermCounter::reset`, check `inner.is_poisoned()` in `WorkerCommandQueueGuard::drop`, and place `set_fill_needs_wakeup_for_test` inside `#[cfg(test)] mod ring_tx_kernel_side_for_test` (`#16187` ratchet clean).

## Measured Results (`0.0.30682`, `07b78dee6b`)

### CPU Profile Reduction (`perf record -a -F 999` at ~50 Gbps)
| Hotspot | Before | After (`0.0.30682`) |
|---|---:|---:|
| BPF `htab_map_hash` + `lookup_nulls_elem_raw` | `4.19%` | **`0.00%`** |
| `drain_pending_fill` | `10.78%` | **`0.00%`** |
| `worker_loop` empty-spin / epoch / `div` | `39.82%` | **`7.60%` (`udp`) / `8.93%` (`tcp`)** |
| `probe_record_with_origin` + `node_served_evidence` | `1.55%` | **`0.00%`** |
| `apply_shared_recycles_split` + `maybe_touch_heartbeat` + `pptp` + `PrevViews` | `4.13%` | **`0.00%`** |
| Spare firewall CPU (`swapper pv_native_safe_halt`) at ~50 Gbps | `0.00%` | **`34.60%` (`tcp` @ 48.89G) / `21.12%` (`udp` @ 50.11G)** |

### Throughput & Per-Flow Fairness
- **`tcp` cross-host (`-> 172.16.80.211`, 10 flows)**:
  - FWD: **`46.80 Gbps`**, `4.30G–5.02G` (**`JFI = 0.9975`**)
  - REV: **`48.89 Gbps`**, `4.75G–5.00G` (**`JFI = 0.9997`**), with **`34.60%`** spare firewall CPU (`HLT`).
- **`udp` cross-host (`-> 172.16.80.210`, 12 flows)**:
  - FWD: **`48.86 Gbps`**, `3.33G–4.80G` (**`JFI = 0.9900`**)
  - REV: **`50.11 Gbps`** (`51.1–51.2 Gbps` peak; `50.2 Gbps`, `JFI = 0.9950` with 4096 endpoint rings), with **`21–25%`** spare firewall CPU (`HLT`).
  - UDP flood (`-u -b 10G -l 1400`): **`51.46 Gbps`** sent / **`46.44 Gbps`** recv.
- **Hardware topology note**: On both `tcp` and `udp`, the LAN host VF and firewall LAN VF (`ge-0-0-1`) share ConnectX-6 Dx port `mlx1` (`vlan 3668`). Internal eSwitch VF-to-VF hairpin shares the single 100G port pipeline (`50G VF-TX + 50G VF-RX = 100G`, verified by simultaneous bidir totaling `47.0 Gbps` = `14.65G FWD + 32.33G REV`). With `34.6%` (`tcp`) and `21–25%` (`udp`) spare CPU at ~50 Gbps, the dataplane itself now projects ~65–75+ Gbps on non-hairpinned dual-port 100G topologies.
- **`loss` 25G CoS (zero regression)**:
  - BE (`dscp=0`, `-P 12`): **`22.0 Gbps`**, `1.50G–1.99G` (**`JFI = 0.993`**)
  - EF (`dscp=46`, `-P 12`): **`22.2 Gbps`**, `1.63G–1.97G` (**`JFI = 0.997`**)
  - AF11 (`dscp=10`, `-P 12`): **`22.0 Gbps`**

### Hitless Failover (`test-failover.sh`, `0.0.30682`)
- **`loss`**: **`73 passed, 0 failed, 0 cost`** (`14.549 Gbps` 347s avg)
- **`tcp`**: **`73 passed, 0 failed, 0 cost`** (`25.959 Gbps` 347s avg)
- **`udp`**: **`73 passed, 0 failed, 0 cost`** (`30.144 Gbps` 347s avg, `0` low-throughput intervals)
