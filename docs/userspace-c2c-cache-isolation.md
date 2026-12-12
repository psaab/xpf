# Userspace Dataplane C2C (Cache-to-Cache) & Atomic Contention Elimination

This document is the architectural and engineering reference for the zero-C2C
(cache-to-cache bouncing), false-sharing isolation, and lock-free fast-path
work landed on `master` in commits `8a7edb137e..9532b75a4f` (see also the
per-change benchmark log in [`log/perf-100g-throughput-c2c.md`](log/perf-100g-throughput-c2c.md)).

## 1. Hardware Physics: Why C2C Dominates Multi-Core 100G AF_XDP

On an `x86_64` multi-core firewall running 8–12 AF_XDP worker threads across
100 Gbps ConnectX-6 Dx NICs, a single worker loop executes ~10–15 million
iterations per second. At that frequency, three microarchitectural pathologies
dominate CPU time long before packet processing saturates the NIC:

1. **True sharing via atomic RMW (`LOCK XADD` / `LOCK CMPXCHG` / `XCHG`)**:
   Every atomic read-modify-write requires exclusive ownership (`M` state in
   MESI/MESIF) of the target 64-byte cache line and drains the core's store
   buffer. When 10 workers increment the same zone, policy, filter, or flood
   counter—or write hazard pointers inside `ArcSwap::load()`—the cache line
   ping-pongs across L2/L3 interconnects via Read-For-Ownership (RFO)
   transactions (`HITM` in `perf c2c`), costing ~40–100 ns per bounce instead
   of ~1 ns for an L1d hit.
2. **False sharing on packed 64-byte cache lines**:
   Placing a read-mostly control flag, clear epoch, or `Mutex` on the same
   64-byte line as a frequently mutated counter or adjacent worker's atomic
   invalidates every reader's L1d copy whenever any writer touches a neighbor
   field.
3. **Kernel/driver lock & hash contention on empty or fast-transit ticks**:
   Redundant `sendto`/`poll` wakeups, unthrottled fill-ring pop-and-pushback,
   and per-packet BPF `HashMap` walks bounce kernel spinlocks (`fput`,
   `mlx5e_xsk_wakeup`, `__pollwait`) and pull DRAM hash buckets into L1d.

The design rule applied across `userspace-dp` and `userspace-xdp` is strict:
**the steady-state forwarding fast path must perform zero cross-core atomic
RMWs, zero `ArcSwap` hazard-slot writes, zero false-shared line invalidations,
and zero per-packet BPF `HashMap` lookups.**

---

## 2. Architecture & Primitives

### 2.1 Epoch-Gated Snapshot Publishing (`EpochArcSwap<T>` & `RuntimeViewChannel`)

- **Files**:
  - `userspace-dp/src/afxdp/types/epoch_arc_swap.rs`
  - `userspace-dp/src/afxdp/types/runtime_view.rs`
- **Problem**: Workers polled shared control-plane state (`RuntimeView`, HA
  runtime groups, fabric links, mirror targets, 6 CoS maps, WireGuard uncovered
  queues, IPsec inner queues) via `ArcSwap::load()` / `.clone()` on every
  iteration. `ArcSwap::load()` writes to per-thread/shared hazard slots and
  executes fence/atomic bookkeeping; `forwarding.clone()` alone burned **39.82%**
  of `worker_loop` CPU at ~112M polls/s across 10 workers.
- **Solution**:
  - `CachePaddedAtomicU64`, `CachePaddedAtomicUsize`, and
    `CachePaddedAtomicBool` (`#[repr(align(64))]`, size = 64 B) isolate single
    atomics onto dedicated cache lines.
  - `#[repr(C, align(64))] EpochArcSwap<T>` places `inner: ArcSwap<T>` on line 0
    and a monotonically increasing `epoch: CachePaddedAtomicU64` on a separate
    cache line (`offset_of!(EpochArcSwap<u64>, epoch) >= 64`).
  - `RuntimeViewChannel` / `RuntimeViewReader` pair `Arc<ArcSwap<RuntimeView>>`
    with a separate `Arc<CachePaddedAtomicU64>` epoch.
- **Memory-Ordering Proof**:
  - **Writer (`store` / `publish`)**: writes the new `Arc<T>` into `inner`, then
    bumps `epoch` with `Ordering::Release`.
  - **Reader (`load_if_epoch_changed`)**: loads `epoch` with `Ordering::Acquire`
    (a single L1d `MOV` on `x86_64` — zero `LOCK`, zero `MFENCE`, cache line
    stays in shared `S` state across all cores indefinitely). Only when
    `cur_epoch != *last_epoch` does the worker load `inner` and refresh its
    thread-local cached `Arc<T>`.
  - Reading `epoch` *before* loading `inner` guarantees no publish can be lost:
    if a concurrent `store` completes `inner.store` before the reader's reload,
    the reader either sees the bumped epoch immediately or sees the old epoch
    and reloads harmlessly on the next poll once the `Release` bump becomes
    visible.
- **Converted Shared Maps**:
  - `RuntimeViewChannel` (`RuntimeView`, `forwarding`, `ha_groups`)
  - `ha.rg_runtime`, `ha.fabrics` (`userspace-dp/src/afxdp/coordinator/ha_state.rs`)
  - `mirror_targets`, `wg_uncovered_queues` (`userspace-dp/src/afxdp/coordinator/mod.rs`)
  - 6 CoS maps (`owner_worker_by_queue`, `owner_live_by_queue`, `root_leases`,
    `exact_backlogs`, `queue_leases`, `queue_vtime_floors` in
    `userspace-dp/src/afxdp/coordinator/cos_state.rs`)
  - `IpsecInnerWorkerTransport.queues` (`userspace-dp/src/afxdp/ipsec_inner_queue.rs`)

### 2.2 Per-Worker 64-Byte Counter Sharding with Monotonic Baselines

- **Files**:
  - `userspace-dp/src/afxdp/types/counter_shard.rs`
  - `userspace-dp/src/afxdp/zone_counters.rs`
  - `userspace-dp/src/afxdp/flood_counters.rs`
  - `userspace-dp/src/policy.rs`
  - `userspace-dp/src/filter/mod.rs`
  - `userspace-dp/src/afxdp/tx/cos_classify.rs`
- **Problem**: Multiple workers concurrently incremented shared `AtomicU64`
  packet/byte/hit/drop counters per batch (or per packet), causing continuous
  `M <-> S` RFO ping-pong across all active cores. Furthermore, operator
  `clear`/`reset` operations previously wrote directly to those same atomics,
  preventing single-writer optimization.
- **Solution**:
  - Every sharded counter allocates a heap-backed
    `Box<[CachePaddedSlot; MAX_COUNTER_SHARDS]>` (`MAX_COUNTER_SHARDS = 64`,
    each slot `#[repr(align(64))]`, size = 64 B).
  - **Slot Assignment**:
    - **Slot `0`**: Shared fallback slot for unassigned threads (main, RPC,
      unit tests, or `worker_id >= 63`). Always updated via `fetch_add`.
    - **Slots `1..64`**: Strictly single-writer slots mapped 1-to-1 to AF_XDP
      worker threads (`slot = worker_id + 1`) via the thread-local
      `WORKER_COUNTER_SLOT` bound by the RAII `WorkerCounterSlotGuard` for the
      lifetime of the worker loop.
  - **Zero-`LOCK` Single-Writer Updates**:
    `add_single_writer_relaxed(atom, delta)` executes:
    ```rust
    let cur = atom.load(Ordering::Relaxed);
    atom.store(cur.wrapping_add(delta), Ordering::Relaxed);
    ```
    On `x86_64`, this compiles to a plain L1d `MOV` + `ADD` + `MOV` with zero
    `LOCK XADD` prefix and zero cross-core RFOs because no other core ever
    writes to `shards[worker_id + 1]`.
  - **Lock-Free Monotonic Baselines for Operator Clear/Reset**:
    Each sharded counter places its `generation` (`CachePaddedAtomicU64`) and
    `baseline_*` atomics on separate 64-byte cache lines from the worker shards.
    - Readers sum all 64 shards (`wrapping_add`) and return
      `raw.saturating_sub(baseline)`.
    - Operator `reset()` computes `raw` across all shards and advances
      `baseline.fetch_max(raw, Ordering::Relaxed)` (so concurrent `reset()`
      calls can never regress the baseline downward, and worker shard lines are
      *never* dirtied by a clear).
  - **Converted Counters**:
    - `ZoneTotalsAtomic` (`CachePaddedZoneSlot` + `ZoneBaseline`)
    - `FloodTotalsAtomic` (`CachePaddedFloodSlot` + `FloodBaseline` covering
      both drops and alarms)
    - `PolicyRuleCounter` (`CachePaddedPacketsBytes` shards + isolated
      `generation` and `baseline_{packets,bytes}` + 4-slot inline coalescer)
    - `FilterTermCounter` (`CachePaddedPacketsBytes` shards + isolated
      `generation` and `baseline_{packets,bytes}` + 4-slot inline coalescer)
    - `FILTER_FORWARDING_CLASS_FALLBACKS_SHARDS` (`[CachePaddedAtomicU64; 64]`
      in `tx/cos_classify.rs`)

### 2.3 Single-Writer Binding Counters & Cold Counter Splitting (`BatchCounters`)

- **Files**:
  - `userspace-dp/src/afxdp/mod.rs` (`BatchCounters`, `BatchColdCounters`)
  - `userspace-dp/src/afxdp/binding_state/mod.rs`
  - `userspace-dp/src/afxdp/binding_state/snapshot.rs`
- **Problem**: `BindingLiveState` counters were flushed with `fetch_add` on
  every RX batch even though each binding is owned by a single AF_XDP worker,
  except for 4 counters also incremented by RPC packet injection. Additionally,
  `BatchCounters::default()` zero-initialized an 816-byte struct on the stack
  even on empty RX polls.
- **Solution**:
  - Split the 4 RPC-injected counters into dedicated `inject_metadata_packets`,
    `inject_validated_packets`, `inject_validated_bytes`, and
    `inject_forward_candidate_packets` fields on `BindingLiveState` (summed
    lazily in `snapshot()`).
  - Converted all 14 worker-owned hot binding counters in
    `BatchCounters::flush_touched` (`rx_packets`, `rx_bytes`, `rx_batches`,
    `metadata_packets`, `validated_packets`, `validated_bytes`,
    `forward_candidate_packets`, `flowless_forward_packets`,
    `flowless_forward_bytes`, `session_hits`, `session_misses`,
    `session_creates`, `snat_packets`, `dnat_packets`) to
    `add_single_writer_relaxed`.
  - Isolated ~50 rare drop/error/NAT64/screen/frag counters behind
    `BatchColdCounters` gated by a single `if self.cold_touched` branch.
  - Deferred `BatchCounters::default()` and `UmemAreaHandle::from_umem` past
    the empty-RX fast-exit in `poll_binding`.

### 2.4 Cache-Line-Isolated Control Queues, Flags, Heartbeats & Epochs

Every shared cross-thread control primitive polled in `worker_loop` was audited
and isolated to prevent false sharing and unnecessary locks/RMWs:

| Primitive | File | C2C / Contention Fix |
|---|---|---|
| `WorkerCommandQueue` | `userspace-dp/src/afxdp/worker_queue.rs` | `#[repr(C, align(64))]` puts `inner: Mutex<VecDeque<_>>` on line 0 and `non_empty: CachePaddedAtomicBool` at offset `>= 64`. `is_empty_fast()` is a single Acquire L1 load (zero `LOCK`). Guard `Drop` publishes `!guard.is_empty()` with Release before unlock, and forces `non_empty = true` when `self.inner.is_poisoned()` (preserving `#1807` poison recovery). |
| `INSTALL_TABLE_PURGE_NEEDED` | `userspace-dp/src/afxdp/session_glue/resolution.rs` | Changed from packed `[AtomicBool; N]` (where adjacent workers shared one 64 B line) to `[CachePaddedAtomicBool; N]`. |
| `SESSION_DELETE_DROP_EPOCH` | `userspace-dp/src/afxdp/session_glue/worker_commands.rs` | Changed from packed `[AtomicU64; N]` to `[CachePaddedAtomicU64; N]`. |
| `BindingLiveState::pending_tx_admitted` | `userspace-dp/src/afxdp/binding_state/mod.rs` | Padded as `CachePaddedAtomicUsize`; consumer batches decrements via a single `fetch_sub(popped, Ordering::AcqRel)` per drain instead of per-frame RMW. |
| Worker `stop` & `heartbeat` | `userspace-dp/src/afxdp/coordinator/` & `worker/loop_body/mod.rs` | Isolated to `Arc<CachePaddedAtomicBool>` and `Arc<CachePaddedAtomicU64>`; heartbeat writes throttled to 1 ms with amortized VDSO clock and cold-split `maybe_touch_heartbeat`. |
| `IpsecSaStore::has_sas` | `userspace-dp/src/afxdp/forwarding/ipsec_sa.rs` | `CachePaddedAtomicBool` fast-path skips SA lock/lookup when no IPsec SAs are installed. |
| `ShardedNeighborMap` | `userspace-dp/src/afxdp/sharded_neighbor.rs` | `insert_generation`, `epoch_version`, and `learn_cap_drops` each occupy distinct 64-byte cache lines (`offset_of! % 64 == 0`, distinct cache-line indices pinned by `const _` asserts). `tick_neighbor_epochs` checks `epoch_version` first, skipping 64-shard scans on idle ticks while preserving `#19034` transitivity. |
| `PptpControlInbox` | `userspace-dp/src/session/pptp_control.rs` | Added `has_any_pending_work()` fast-exit gate ahead of lock/drain. |
| `SessionTable` handshake evidence | `userspace-dp/src/session/mod.rs` | Table-local `handshake_evidence_epoch` + slab-indexed `progress_refused_epochs` sidecar (preserving `SessionEntry`'s 648 B layout), cutting split-worker Opening evidence scans 64x. |
| `apply_shared_recycles_split` | `userspace-dp/src/afxdp/tx/dispatch/shared_recycle.rs` | Inline fast-exit, lazy `backstop`, and `last_slot` cache eliminating empty-tick scans. |

### 2.5 AF_XDP Ring & Kernel-Boundary Contention Elimination

- **Files**: `userspace-dp/src/afxdp/tx/rings.rs`,
  `userspace-dp/src/afxdp/worker/loop_body/idle_poll.rs`,
  `userspace-dp/src/xsk_ffi.rs`
- **Eliminated Bottlenecks**:
  - `DeviceQueue::fill_free()` precheck in `drain_pending_fill` stopped
    pop-and-pushback thrash on full fill rings (**10.78% -> 0.00%** CPU).
  - `FILL_WAKE_LOW_WATERMARK = 512` (evaluated against pre-commit
    `pending().saturating_sub(inserted)`) and `ZEROCOPY_RX_IDLE_WAKE_NS = 10 ms`
    rate-limit redundant `sendto`/`poll` RX wakeups.
  - `ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD = 256` batches zerocopy TX kicks;
    `kick_outstanding_tx_before_idle_poll` forces a wake on
    `needs_wakeup() || tx_pending_kick_descriptors > 0 || outstanding_tx >= 256`
    before entering `libc::poll(POLLIN, 1)`.
  - `PASSIVE_TX_INTERRUPT_SPIN_ITERS = 128` (~20–25 µs, exceeding `mlx5`
    `rx-usecs=8`) avoids premature `poll()` entry that previously burned 20.0%
    CPU in `fput` + `mlx5e_xsk_wakeup` + `__pollwait`, dropping it to `< 2.8%`
    while still allowing genuine idle gaps to enter KVM `HLT` (CoS interfaces
    with `cos_nonempty_interfaces > 0` remain at `IDLE_SPIN_ITERS = 256`).

### 2.6 XDP BPF Shim L1d-Hot Read-Only Arrays (Slice 4B)

- **Files**: `userspace-xdp/src/lib.rs`, `userspace-xdp/src/local_bloom.rs`,
  `pkg/dataplane/userspace/local_bloom.go`, `pkg/dataplane/userspace/maps_sync.go`
- **Eliminated Bottleneck**: Every transit TCP/UDP packet previously performed
  up to 3 BPF `HashMap` lookups (`userspace_ingress_ifaces`,
  `userspace_ingress_domains_vlan`, and 8M-entry 40 B-key `userspace_sessions`),
  costing **4.19%** CPU in `htab_map_hash` + `lookup_nulls_elem_raw` and
  evicting L1d lines with DRAM hash buckets.
- **Solution**:
  - `userspace_ingress_ifaces_fast`: 4 KiB L1d-hot `Array<u8>` (4096 entries,
    `0x80` valid bit, transparent fallback to `userspace_ingress_ifaces` on
    `0x00` or `ifindex >= 4096`).
  - `userspace_local_bloom`: 40-byte L1d-hot `Array<UserspaceLocalBloom>`
    (256-bit 2-hash SplitMix64 bloom + `populated` fail-safe sentinel) paired
    with `USERSPACE_CTRL_FLAG_NO_PASS_TO_KERNEL = 64` to skip the 8M-entry
    `userspace_sessions` lookup on non-local transit traffic.
  - Lazy `ingress_domain_for()` evaluation off the established fast path.
  - Kernel BPF verifier (`cmd/shimverify`): **PASS**, `805,000 / 1,000,000`
    insns (`19.50%` headroom), `360 / 512 B` stack.

---

## 3. Compile-Time & Unit-Test Invariants

Layout and cache-line isolation are pinned at compile time so future edits
cannot silently reintroduce false sharing:

- `epoch_arc_swap.rs`:
  - `align_of::<CachePaddedAtomicU64>() == 64`, `size_of == 64`
  - `align_of::<CachePaddedAtomicBool>() == 64`, `size_of == 64`
  - `align_of::<EpochArcSwap<u64>>() == 64`,
    `offset_of!(EpochArcSwap<u64>, epoch) >= 64`
- `counter_shard.rs`:
  - `MAX_COUNTER_SHARDS == 64`
  - `align_of::<CachePaddedPacketsBytes>() == 64`, `size_of == 64`
- `zone_counters.rs` & `flood_counters.rs`:
  - `align_of::<CachePaddedZoneSlot>() == 64`, `size_of == 64`
  - `align_of::<ZoneBaseline>() == 64`, `size_of == 64`
  - `align_of::<CachePaddedFloodSlot>() == 64`, `size_of == 64`
- `policy.rs` & `filter/mod.rs`:
  - `align_of::<PolicyRuleCounter>() == 64`,
    `offset_of!(PolicyRuleCounter, baseline_packets) >= 64`
  - `align_of::<FilterTermCounter>() == 64`,
    `offset_of!(FilterTermCounter, baseline_packets) >= 64`
- `worker_queue.rs`:
  - `align_of::<WorkerCommandQueue>() == 64`,
    `offset_of!(WorkerCommandQueue, non_empty) >= 64`
- `session_glue/resolution.rs` & `worker_commands.rs`:
  - `align_of::<CachePaddedAtomicBool>() == 64` (`INSTALL_TABLE_PURGE_NEEDED`)
  - `align_of::<CachePaddedAtomicU64>() == 64` (`SESSION_DELETE_DROP_EPOCH`)
- `sharded_neighbor.rs`:
  - `offset_of!(ShardedNeighborMap, epoch_version) % 64 == 0` and distinct
    cache-line index from `insert_generation` and `learn_cap_drops`
- `session/mod.rs`:
  - `SessionEntry` 648-byte layout preserved unchanged via sidecar epoch array.

---

## 4. Measured Impact (`perf` & Cluster Benchmarks)

### CPU Profile Reduction (`perf record -a -F 999` at ~50 Gbps)

| Hotspot | Before | After |
|---|---:|---:|
| `worker_loop` empty-spin / `ArcSwap` / `div` | `39.82%` | **`7.60%` (`udp`) / `8.93%` (`tcp`)** |
| `drain_pending_fill` ring thrash | `10.78%` | **`0.00%`** |
| BPF `htab_map_hash` + `lookup_nulls_elem_raw` | `4.19%` | **`0.00%`** |
| `apply_shared_recycles_split` + `maybe_touch_heartbeat` + `pptp` + `PrevViews` | `4.13%` | **`0.00%`** |
| `probe_record_with_origin` + `node_served_evidence` | `1.55%` | **`0.00%`** |
| Spare firewall CPU (`swapper pv_native_safe_halt`) at ~50 Gbps | `0.00%` | **`34.60%` (`tcp` @ 48.89G) / `21.12%` (`udp` @ 50.11G)** |

### Cluster Throughput, Per-Flow Fairness (JFI) & Failover Verification

- **`tcp` (100G ConnectX-6 Dx, 10 flows)**:
  - FWD: **46.80 Gbps** (`4.30G–5.02G`, **JFI = 0.9975**)
  - REV: **48.89 Gbps** (`4.75G–5.00G`, **JFI = 0.9997**), **34.60%** spare CPU
- **`udp` (100G ConnectX-6 Dx, 12 flows)**:
  - FWD: **48.86 Gbps** (`3.33G–4.80G`, **JFI = 0.9900**)
  - REV: **50.11 Gbps** (`51.2G` peak; `50.2G`, **JFI = 0.9950** w/ 4096 rings),
    **21.12–24.85%** spare CPU
  - UDP flood (`-u -b 10G -l 1400`): **51.46 Gbps** sent / **46.44 Gbps** recv
- **`loss` (25G CoS non-regression)**:
  - BE **22.0 Gbps** (**JFI = 0.993**), EF **22.2 Gbps** (**JFI = 0.997**),
    AF11 **22.0 Gbps**
- **Full Hitless Failover (`test-failover.sh`)**:
  - **`loss`**: `73 passed, 0 failed, 0 cost`
  - **`tcp`**: `73 passed, 0 failed, 0 cost`
  - **`udp`**: `73 passed, 0 failed, 0 cost`

> **Hardware ceiling note**: On both `tcp` and `udp`, the LAN host VF and
> firewall LAN VF share one 100G ConnectX-6 Dx port (`mlx1`, PCIe Gen4 x16),
> capping VF-to-VF hairpin at ~50 Gbps (`50G TX + 50G RX = 100G`). With
> 21–35% spare firewall CPU at 49–51 Gbps, non-hairpinned dual-port 100G
> capacity projects to **~65–75+ Gbps**.

---

## 5. Standing Rules for Future Dataplane Changes

1. **Never call `ArcSwap::load()` / `.clone()` unconditionally inside `worker_loop`**:
   Wrap control-plane snapshots in `EpochArcSwap<T>` and check
   `load_if_epoch_changed(&mut local_epoch)` so steady-state polls are a single
   Acquire L1 `MOV`.
2. **Never use shared `AtomicU64::fetch_add` on per-packet or per-batch hot paths**:
   - If the counter is owned by one binding/worker, use `add_single_writer_relaxed`
     and split any RPC/slow-path writer into a separate `inject_*` atomic summed
     at snapshot time.
   - If the counter is shared across workers (zone, policy, filter, flood,
     global fallback), shard it across `[CachePaddedSlot; MAX_COUNTER_SHARDS]`
     using `current_worker_counter_slot()` + `add_shard_counter_relaxed`, and
     implement `clear`/`reset` via a cache-line-isolated monotonic baseline
     updated with `fetch_max(raw, Ordering::Relaxed)`.
3. **Isolate cross-thread flags, locks, and epochs with `CachePaddedAtomic*`**:
   Any `AtomicBool`/`AtomicU64`/`AtomicUsize` polled by workers and mutated by
   control threads (or indexed by `worker_id`) must be `#[repr(align(64))]` and
   pinned with `const _: () = assert!(...)` layout/offset checks.
4. **Verify under load**:
   When profiling regressions on `tcp`/`udp`/`loss`, run
   `perf record -a -F 999` (and `perf c2c record -a` on bare-metal/PMU hosts)
   and check that no `LOCK` instruction, `ArcSwap`, or BPF hash lookup reappears
   in the top hot symbols.
