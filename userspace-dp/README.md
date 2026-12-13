# userspace-dp/

> #1373 status (complete): the eBPF dataplane retirement is done. This Rust
> AF_XDP dataplane is the only runtime forwarding path. The legacy BPF source
> (`bpf/xdp/*.c`, `bpf/tc/*.c`) was deleted in #1476; the eBPF backend is
> hard-rejected at commit by the config compiler (`ErrEBPFDataplaneRetired`,
> `pkg/config`) and at runtime by the dataplane factory
> (`ErrEBPFBackendRetired`, `pkg/dataplane`).

Standalone Rust AF_XDP dataplane that mirrors the BPF pipeline
(screen → zone → conntrack → policy → NAT → forward) but in userspace.
Runs as a separate `xpf-userspace-dp` binary the Go daemon spawns over a
Unix-socket control protocol.

This crate is the only runtime dataplane backend: an empty / omitted
`system dataplane-type` resolves to userspace in
`pkg/dataplane.EffectiveType`. Operators can still pin the selection
explicitly with `set system dataplane-type userspace`. The legacy eBPF
backend is retired (#1373/#1476) and hard-rejected (commit: `pkg/config`
compiler; runtime: `pkg/dataplane` factory);
the DPDK backend is retired under #1525.

## Crate entry

`src/main.rs` — argv parsing, then `server::lifecycle::run()`.

## Top-level layout

| Path | Purpose |
|------|---------|
| `src/afxdp/` | Core dataplane: workers, UMEM, RX/TX rings, frame parsing, session glue. |
| `src/server/` | Control-socket lifecycle and request dispatch. |
| `src/session/` | Session table (slab + Fx-hash indices) + timer wheel. |
| `src/filter/` | Junos-style firewall filter compiler + engine + policer. |
| `src/event_stream/` | Push-based binary session-delta stream to the daemon. |
| `src/bin/` | Helper binaries (`fairness-eval`, `wgswarm`). |
| `src/nat/`, `src/nat64/`, `src/screen/` | Submodule feature directories (NAT rules/allocator, NAT64, screen/SYN-cookie) consumed by the worker hot path. |
| `src/nptv6.rs`, `src/policy.rs`, `src/slowpath.rs`, `src/fairness.rs` | Single-file feature modules consumed by the worker hot path. |

## Architecture

One worker thread per RSS queue. Each worker owns its AF_XDP socket,
UMEM (12K+ RX/TX frames, 256-byte headroom), RX/TX/fill/completion rings,
a per-worker reverse-NAT cache, and a per-worker session table view.

The hot path is the `worker_loop` (in `src/afxdp/worker/`), which polls
all bindings in batch (`RX_BATCH_SIZE=64`, up to `MAX_RX_BATCHES_PER_POLL=4`
per tick). Per descriptor: parse → screen → session lookup → NAT/policy
decision → forwarding build → enqueue TX or recycle.

## Queue planning (`replan_queues`)

`server::helpers::replan_queues` derives the AF_XDP binding plan from the
config snapshot. It builds a candidate list of binding-eligible Linux
netdevs, and emits one binding per `(netdev, queue_id)` for each of that
netdev's own `min(rx_queues, 16)` queues — so the plan is `Σ min(rx, 16)`
and `planned_workers` equals `min(workers, widest interface's queues)`.

Until #7497 this took `queue_count = min(rx_queues)` across ALL candidates
and applied that one number to every interface. On a symmetric box the two
rules agree; on an asymmetric one the old rule left every queue above the
global minimum **unbound**, and an unbound queue is not idle — the shim
takes `drop_degraded_transit` on `BINDING_MISSING`, so it drops every
transit packet RSS steers to it while the interface still reads up. The 16
is the binding array's per-interface stride (`BINDING_QUEUES_PER_IFACE`);
a queue id at or above it would alias the adjacent ifindex's row (#4894).

The candidate set is the shared
binding-exclusion contract (`include_userspace_binding_interface`, the
Rust mirror of the Go `UserspaceBoundLinuxInterfaces` allowlist): zoned,
non-tunnel, non-local-fabric netdevs, excluding `fxp*`/`em*`/`fab*`/`lo0`
and the mgmt/control zones.

Two dedup rules govern which netdev owns a queue. Before #7497 they also
kept the global `queue_count` minimum from COLLAPSING — a single 1-queue
candidate dragged every interface down to one queue. Per-interface counts
remove that amplification, but both rules are still required: the first
prevents a double bind on one `(netdev, queue)`, and the second attributes
a VLAN child's traffic to the hardware queues it actually arrives on.

- **#1921 (`seen_linux`)**: the snapshot lists both a physical interface
  (`ge-0/0/0`) and its non-VLAN unit (`ge-0/0/0.0`); both resolve to the
  same Linux netdev. The first wins; the duplicate is dropped (a second
  XSK bind on the same `(netdev, queue)` returns EBUSY).
- **#3091 (`vlan_child_parent_netdev`)**: a VLAN-child unit
  (`reth0.50`/`reth0.80` → Linux `ge-0-0-2.50`/`ge-0-0-2.80`) is a
  *software* VLAN device the kernel exposes with a **single** RX queue,
  but its tagged frames are delivered on the **physical parent's**
  hardware queues (`ge-0-0-2`, 6 queues). The child netdev name differs
  from the parent, so the #1921 guard misses it. A VLAN child
  (`vlan_id != 0` with a distinct non-empty `parent_linux_name`) is
  therefore deduped onto its parent: when the parent is itself a
  candidate it is skipped entirely; an orphan VLAN child (parent not a
  candidate) is re-keyed onto the parent netdev using the parent's
  hardware queue count, never the child's lone software queue. Before
  #7497 the cost of missing this was global: `min(6, 1, 1, 6) = 1` forced
  a single worker across the whole box (~6-7 Gbps; the #3091 regression).
  Under per-interface counts a missed re-key no longer collapses other
  interfaces — but it still binds the child's single software queue
  instead of the parent's six hardware ones, so the parent's traffic
  arrives on queues nothing is bound to and is dropped as
  `BINDING_MISSING`. The rule is no less load-bearing; only its blast
  radius changed.

Both `vlan_id` and `parent_linux_name` are hashed into the binding
plan key (`update_snapshot_binding_plan_key`) so a re-parenting or VLAN
change always triggers a replan — the #2915/#2916 "the plan key and the
planner agree on every layout input" invariant.

## External interfaces

- **Unix socket** (`/tmp/xpf-userspace-dp.sock`): newline-delimited text
  protocol — `BIND`, `CONFIG`, `SESSION_INJECT`, `STATUS`, `STOP`, etc.
- **AF_XDP rings** (kernel ↔ userspace): RX/TX/fill/completion.
- **BPF maps** (shared with the XDP shim): session table mirror,
  conntrack, NAT pools, heartbeat.
- **Sysctl tuning**: writes `/proc/sys/net/core/rmem_default` and
  `rmem_max` (see `userspace-dp/src/server/lifecycle.rs`); enables
  NAPI busy-poll in `BusyPoll` mode.

## Critical invariants

These invariants are enforced in code (`const_assert`s and runtime
checks). `docs/per-5-tuple/state.md` documents the AF_XDP UMEM ownership
ceiling; the batch and heartbeat constants are pinned in
`userspace-dp/src/afxdp/mod.rs`. They aren't mirrored into CLAUDE.md —
that file's authoritative content covers Go, BPF, and Rust-helper
logging rules, not these specific hot-path constants.

- AF_XDP UMEM ownership is per-queue. A flow that hashes to queue N is
  *physically tied* to worker N — there is no cross-worker descriptor
  sharing. This is why every "rebalance flows across workers" design
  has been plan-killed; see `docs/per-5-tuple/state.md` for the formal
  ceiling.
- `RX_BATCH_SIZE = 64` is paired with the L1d footprint (≤14 KB
  working set per batch) in `userspace-dp/src/afxdp/mod.rs`. A
  `const_assert` enforces it; don't bump it without re-validating.
- `TX_BATCH_SIZE = 64` is paired with the CoS guarantee quantum in
  `userspace-dp/src/afxdp/mod.rs`. Changing requires re-running the
  `guarantee_phase_*` tests.
- **(#9043, corrected)** This line used to read *"Generic-XDP fallback
  consumes UMEM frames permanently on mlx5"*. That is wrong twice over,
  and the tree itself settles it: a generic-XDP interface binds
  **`COPY_ONLY_BIND_FLAGS`** (`afxdp/bind.rs`, the `interface_uses_generic_xdp`
  branch — virtio_net is the one exception, taking AUTO), and
  `afxdp/umem/README.md` states that in copy mode `XDP_PASS` "operates on
  kernel DMA buffers, not UMEM frames". So the generic fallback cannot
  consume a UMEM frame at all. "On mlx5" is incoherent besides: mlx5
  supports native XDP and does not take the generic fallback.

  What is true and worth keeping: the XDP shim redirects `XDP_PASS` to a
  cpumap stage (`USERSPACE_CPUMAP`) that frees the XSK frame immediately.
  That mitigation is shipped and is unaffected by this correction — see
  `afxdp/umem/README.md` for what it is a mitigation *for*, and for why
  that premise is now marked unverified.
- Producer-ring writers (`WriteTx` / `WriteFill` in
  `userspace-dp/src/xsk_ffi.rs`) are **append-safe across multiple
  `insert()` calls on one reservation**: each `insert()` writes at
  `base_idx + written + n` and is bounded by the *remaining*
  reservation (`reserved - written`), so a second `insert()` appends
  after the first instead of overwriting it, and `commit()`/`Drop`
  submit the accumulated `written` count over distinct, initialized
  slots. libxdp masks the slot index against the ring size, so the
  unwrapped sum is correct. (Fixed in #2383 — the prior `base_idx + n`
  indexing was latent because every callsite did exactly one `insert()`
  per reservation; the early-out described below cuts the wasted tail of
  that retry loop (#2481); the #2374 fill-ring suffix retry re-`reserve`s a
  fresh `WriteFill` per NAPI iteration rather than re-inserting, so it
  never tripped the hazard.)
- The bringup fill-ring NAPI-trigger loop in `prime_fill_ring_offsets`
  (`userspace-dp/src/afxdp/bind.rs`) early-outs once the ring is fully
  primed (`remaining == total`) instead of always running the full
  `FILL_PRIME_MAX_ITERS` (20) cap (#2481). It still runs **at least one**
  iteration so the NAPI kick that posts the RX WQEs always fires, and a
  transiently-full ring keeps retrying the deferred suffix up to the cap;
  only the wasted tail (up to 19 × 1 ms poll per queue, ~320 ms of
  avoidable serial bringup latency across 16 queues) is cut. The
  iteration driver `drive_fill_prime_loop` is a pure seam so the early-out
  is unit-tested (fail-on-revert) without a bound `DeviceQueue`.
- **Slow-path per-outlet rate limiters and queue/writer isolation** (`src/slowpath.rs`, `RateLimiter`):
  each trusted (`xpf-usp0`), adjudicated (`xpf-usp1` q0), and delegated
  (`xpf-usp1` q1) TUN queue has its own dual **token bucket** (packets/s and
  bytes/s), its own bounded `mpsc::sync_channel` (`tx`, `tx_adjudicated`,
  `tx_delegated`), its own `SharedStatus` counters, and its own dedicated
  writer thread (`xpf-slowpath`, `xpf-slowpath-adjudicated`,
  `xpf-slowpath-delegated`) with an independent `io_uring`/sync write path
  (#13707, #19238), alongside the isolated reply-only outlet (`xpf-usp2`,
  `tx_host_reply`, `xpf-slowpath-reply`, #19214). Tokens accrue continuously at
  the configured rate and each bucket caps at one second of tokens, and
  isolated bounded channels + writers guarantee a delegated flood can never
  consume tokens, fill queues, or head-of-line block trusted control-plane
  punts or adjudicated IPsec-inner permits. On multi-queue `xpf-usp1`, queue 0
  opens with `IFF_TUN_EXCL` (failing closed with `EBUSY` if a stale `xpf-usp1`
  exists) and queue 1 attaches immediately after before spawning
  `xpf-slowpath-delegated` so queue-index assignment (`q0` →
  `ADJUDICATED_TRANSIT_MARK`, `q1` → mark 0) is deterministic;
  `DelegatedTunGuard` holds a pin reference to queue 0 and the shared TC
  classifier dropped strictly after queue 1 closes so Linux `__tun_detach` can
  never swap queue 1 into slot 0 during teardown, `QueueMarkClassifier::drop`
  detaches only its own `(handle, priority)` filter without wildcard
  `bpf_tc_hook_destroy` flushes, and `SlowPathReinjector::shutdown()` / `Drop`
  sets an atomic stop flag, abandons buffered backlog (terminally refusing
  queued `#9506` leases), and synchronously joins all 4 worker threads before
  returning (#19323). Tokens
  are returned if a rate-admitted request cannot enter its bounded queue. Each
  bucket preserves the smooth time-based admission behavior that replaced the
  fixed 1-second window (#2912); `allow_at(now, len)` keeps its boundary
  behavior unit-tested without sleeping, and `allow(len)` is the production
  wrapper.
- **dnat_table reverse-NAT lifecycle (#2979, retired in #17229)**: previously,
  dynamic SNAT reverse-NAT records were published into `dnat_table` /
  `dnat_table_v6` BPF hash maps and deleted on session Close/expiry. #17229
  removed the dead `dnat_table` BPF steering subsystem altogether (and #17250
  consolidated checksum helpers into `src/afxdp/frame/checksum.rs`).
- **Interface-mode SNAT fails closed with no egress address (#5688)**:
  interface source-NAT translates the source to the egress interface's
  OWN address of the PACKET's family (`match_source_nat_result_for_tuple`
  in `src/nat/source/match_rules.rs`). When the egress interface has NO same-family
  address (a v4 packet on an egress with only v6 addresses, or vice
  versa) there is nothing to translate to. The pre-#5688 code returned
  `Matched` with a `None` rewrite, so the packet was forwarded with its
  private/internal source UNTRANSLATED onto the egress — an address leak.
  The fix fails CLOSED: it returns
  `SourceNatLookup::Unavailable(SourceNatFailureReason::InterfaceNoEgressAddress)`,
  which funnels through the SAME drop / `nat_alloc_fail`
  (`record_source_nat_failure`) disposition a pool-mode allocation
  failure takes, so the flow is dropped and counted instead of leaking.
  The families are resolved independently (a v4 packet checks the v4
  egress address, a v6 packet the v6 one), and the working case — egress
  HAS a same-family address — still translates. No NAT tuple / map-key /
  wire layout change; disposition-only. Fail-on-revert:
  `interface_source_nat_no_v4_egress_addr_fails_closed`,
  `interface_source_nat_no_v6_egress_addr_fails_closed`, and
  `interface_source_nat_translates_when_same_family_egress_addr_present`
  in `src/nat/tests_source.rs`.
- **Source-NAT pool subnet expansion (#3049)**: a source-NAT pool
  address entry may be a bare IP, a host CIDR (`/32`, `/128`), or a
  subnet CIDR (e.g. `203.0.113.0/28`). Junos uses the FULL prefix range
  for a source-NAT pool, so `parse_source_nat_rules_with_previous`
  (`src/nat/source/mod.rs`) enumerates every address in the prefix
  (network..=broadcast inclusive) via `expand_pool_address`, populating
  `pool_addresses_v4` / `pool_addresses_v6` so the port allocator
  round-robins / hashes across the whole range. The pre-#3049 code
  stripped the mask and kept only the network host, silently collapsing
  a `/28` (16 addresses) to one — severe pool/port exhaustion with no
  signal. A single-host prefix still yields exactly one address. An
  over-broad prefix whose host count exceeds `MAX_POOL_PREFIX_HOSTS`
  (65536; covers up to a v4 `/16` or v6 `/112`) is rejected as an
  invalid pool (`SourceNatFailureReason::InvalidPool`) — fail-closed, so
  the operator gets a clear signal rather than a clamped or OOM pool.
  Fail-on-revert: `pool_snat_subnet_expands_full_cidr_range`,
  `pool_snat_host_cidr_yields_single_address`, and
  `pool_snat_overbroad_prefix_marks_invalid` in `src/nat/tests_pool.rs`.
- **Source-NAT port allocation is lock-free (#2852 Phase 1) with a
  sharded live-flow map (#15956 Phase 2, landed)**: port ownership is a
  per-pool-address atomic occupancy bitmap (`AddressOccupancy` in
  `src/nat/allocator/`: `Vec<AtomicU64>` + an atomic fresh-port cursor).
  A `fetch_or` CAS on the bit IS the ownership token — a set bit cannot
  be re-claimed — so the port CLAIM (forward-probe cursor + recycle
  drain) runs WITHOUT any allocator lock. What stays locked, in
  `src/nat/allocator/mod.rs` + `flows.rs`: the live-flow map lives in 16
  `Mutex` shards (`LiveFlowMap`), and persistent-lease / ownership / GC
  state stays under the retained `RwLock<PortAllocatorLiveState>`
  (`live`). The non-persistent new-flow hot path claims its port
  lock-free, then takes the `live` write guard by counted `try_write`
  plus its flow's counted shard mutex (live→shard order) for the
  reuse-check, wire-identity/owner publication and shard insert; a
  contended `try_write` releases the unpublished claim and falls back
  to the serialized `lock_live()` path. Read-only consumers take the
  `RwLock` read guard concurrently. The global tracked-flow cap (F4) is
  the sharded map's atomic admission counter (`admit_one`) plus its
  tracked count re-checked under the held shard, so it is EXACT — no
  cross-shard overshoot, and a tiny pool near capacity is never falsely
  exhausted. Persistent NAT keeps its lease decision + claim atomic
  under the `live` write guard (the cold path). Counted lock telemetry
  is split by domain (#17036): `flow_shard_lock_*` and
  `live_write_lock_*` Prometheus pairs, with the legacy `live_lock_*`
  pair kept as their documented sum for one release — do not use the
  summed ratio for the #15956 perf gate. Fail-on-revert:
  `pool_snat_lockfree_concurrent_fill_is_exact_and_collision_free`,
  `pool_snat_lockfree_concurrent_churn_no_double_alloc_no_leak`,
  `pool_snat_release_frees_bit_and_port_is_reusable`,
  `pool_snat_fills_to_exact_capacity_then_exhausts` in `src/nat/tests_pool.rs`,
  and `fast_path_allocation_counts_split_lock_domains_17036`,
  `persistent_mint_counts_live_write_lock_17036` in `src/nat/tests_newflow_lock.rs`.
- **Source-NAT port recycling is FIFO (#3011)**: freed SNAT source
  ports go into a per-address `VecDeque` (`AddressOccupancy::recycle` in
  `src/nat/allocator/occupancy.rs`, behind a per-ADDRESS mutex — NOT the global
  allocator mutex, #2852) — `push_back` on release, `pop_front` on
  allocation. FIFO recycles the OLDEST-freed port first, maximizing the
  wall-clock gap before any port is reassigned so reuse spreads across
  the upstream's 2MSL/TIME_WAIT window. The pre-#3011 `Vec` push/pop at
  the back was LIFO: the just-freed port was the FIRST reassigned — the
  worst case for colliding with lingering peer TIME_WAIT state. This
  composes with the #3047 (062-10) collision-retain logic: a popped port
  whose occupancy bit is already set is RETAINED (re-queued at the back),
  never discarded, so a transient collision cannot shrink the pool;
  re-queued collided ports go behind the genuinely-free ports so FIFO
  order among the free ports is preserved. Fail-on-revert:
  `pool_snat_recycle_order_is_fifo_not_lifo` in `src/nat/tests_pool.rs`
  (reverting to a back-popping LIFO queue flips the reuse order RED).
- **The recycle ring is bounded in LENGTH and in per-claim COST (#7174
  M13)**: an out-of-band `reserve()` (HA session sync, persistent NAT,
  deterministic NAT) sets a port's occupancy bit without removing the
  port's queued FIFO token, so after HA role churn the ring holds tokens
  that cannot be claimed. Two bounds, both in `AddressOccupancy`
  (`src/nat/allocator/occupancy.rs`), neither of which changes WHICH port is handed
  out:
  - **Cost.** `claim`'s recycled phase returns `None` immediately when
    `occupied == range`. The retain-at-BACK policy already amortizes the
    churn case (one O(K) sweep, then the reserved tokens sit behind the
    free ones), but the EXHAUSTED address does not amortize: with no free
    tokens left, every claim popped the whole ring, retained the whole
    ring, allocated a K-element retain buffer and returned `None` — and
    `None` is the CORRECT answer there, so nothing self-corrected. The
    test is exact rather than a scan budget on purpose: a budget returns
    `None` on exhaustion, callers read that as "this address is full",
    and the result is a spuriously dropped translation on a pool that
    still has free ports. `occupied` is a live counter maintained by the
    only two sites that transition a bit (`claim_offset` / `free_offset`),
    and `free_recycle` clears the bit AND queues the token under the same
    per-address mutex `claim` holds, so the test is exact with respect to
    the ring the claimer is about to walk rather than a hint.
  - **Length & large-pool bypass (#7174 M13, #19245).** `RecycleRing`
    retains tokens ONLY for small ranges (`range <=
    SMALL_POOL_QUARANTINE_MAX_RANGE`, 256 ports), where `#16035`
    quarantine applies. On large ranges (`range > 256`), `#16011`'s
    exhaustive keyed bitmap probe claims every clear bit directly from
    `AddressOccupancy::words`, so `free_recycle_at` clears the bit
    lock-free without acquiring `self.recycle` or retaining ring tokens
    — keeping per-slot memory strictly within `#6812`'s 1 bit/slot
    budget and eliminating the `#16035` repeat-free linear queue scan
    under the pool-wide `live` write lock. On small ranges, `RecycleRing`
    lazily boxes its small-pool state (`VecDeque<u16>`, 4-word inline
    dedup bitset, and direct-indexed `freed_at: Vec<u64>`) so a port
    holds at most ONE token and both repeat-free stamp updates and
    quarantine checks stay O(1) with zero linear scans.
  Fail-on-revert:
  `pool_snat_exhausted_address_does_not_walk_recycle_fifo_7174_m13`,
  `pool_snat_partially_occupied_address_still_scans_recycle_fifo_7174_m13`
  (the control — a NOT-full address must still scan, so a gate that fired
  one port early reds here),
  `pool_snat_recycle_ring_never_holds_a_duplicate_token_7174_m13` and
  `pool_snat_occupancy_counter_agrees_with_bitmap_7174_m13` in
  `src/nat/tests_pool.rs`. The cost assertion reads
  `debug_recycle_scan_pops`, not the return value: an exhausted address
  returns `None` with or without the short-circuit, so a test that
  asserted only the outcome would be satisfied by no fix at all.
- `HEARTBEAT_GRACE_PERIOD_NS = 6 s` is defined in
  `userspace-dp/src/afxdp/mod.rs` but currently `#[allow(dead_code)]`
  — reserved for future XDP-shim heartbeat gating logic. Workers
  write the heartbeat immediately on bind today
  (`userspace-dp/src/afxdp/worker/mod.rs`), so there is no live
  6-second grace window.

- **Wire struct literals carry `..Default::default()` (#7689).** An
  ADDITIVE snapshot field — one with `#[serde(default)]`, designed to be
  invisible to an older peer — is still a compile break at every
  EXHAUSTIVE struct literal in tests, because those literals enumerate
  every field. Most wire structs are already well defended by convention
  (`InterfaceSnapshot`: 1 exhaustive literal of 402;
  `FirewallTermSnapshot`: 12 of 330). `CoSSchedulerSnapshot` was the
  outlier at 72 of 74, which is why #6846's two new fields broke 71
  literals across five files. Those were converted, and
  `cos_scheduler_snapshot_literals_carry_an_update_tail_7689`
  (`src/protocol/cos_literal_guard_7689.rs`) keeps the count at zero.
  Deliberately NOT `#[non_exhaustive]`: that forces the tail at compile
  time but also blocks exhaustive construction outside the defining
  crate, changing a public contract to solve a test-hygiene problem.

  **Generalised.** A second cell,
  `additive_wire_exhaustive_literals_only_ever_decrease_7689`, ratchets
  the whole additive-wire population — a `Default` impl, at least one
  `#[serde(default)]` field, and >= 8 fields — at **124 exhaustive
  literals across 23 structs**, and no struct may gain one. The ceiling
  fails in BOTH directions: a count below its ceiling also reds, with an
  instruction to tighten it, so ground gained is held.

  The population is deliberately narrow, and the two exclusions are the
  load-bearing part. "Every struct with a `Default` impl" is **1497**
  literals, most harmless — `FirewallFilterSnapshot` is 276 of 276
  exhaustive and costs nothing, because it has three fields and does not
  grow. Exhaustiveness is only a tax on a struct that GAINS fields. And a
  NON-wire struct is excluded on purpose: an additive `#[serde(default)]`
  field is invisible to an older peer by design, so a literal breaking on
  one breaks for no reason, whereas adding a field to an internal struct
  is an ordinary breaking change and the compile error at each site is
  review pressure worth keeping.

- **Zone-policy re-derivation on the established-session hit path (#8356 /
  #8618 / #9381 / #9563)** — `src/afxdp/poll_descriptor/policy_revalidation.rs`
  re-asks zone policy for a session that was admitted under an older
  config generation, at most once per session per generation, on the
  forward direction only, and never for a host-bound (`LocalDelivery`)
  session (#9563). It is the zone-policy sibling of #7212's
  input-filter revalidation, and it exists because #5858/#7212 already
  tears down a live flow when a commit narrows an input FILTER — not
  doing the same when a commit narrows ZONE POLICY is the asymmetry, not
  a safe default.

  The module header owns the full contract. Two parts of it belong here
  because a reader outside that file can get them wrong:

  - **The revoke predicate is PERMIT-or-not, not "is it Deny".**
    `PolicyAction` is three-valued (`Permit` / `Deny` / `Reject`), and
    `Reject` is a TERMINAL NON-FORWARDING verdict everywhere else in the
    crate — admission requires `Permit` (`poll_descriptor/mod.rs`,
    `flowless_verdict.rs`, `host_inbound_policy.rs`,
    `forwarding/fabric.rs`), the first-packet path drops it
    (`poll_descriptor/reject_reply.rs`), and `policy.rs`'s own
    terminal-action test spells the pair `Deny | Reject`. Until #9381 this
    one arm spelled the same intent as `Deny` ALONE, so a commit narrowing
    a rule `permit` -> `reject` enforced the new verdict on NEW flows
    while every ESTABLISHED session admitted by that rule kept forwarding
    in both directions until idle timeout — and was stamped "revalidated",
    so no later packet of that generation re-asked. Test the POSITIVE
    `Permit` here: a fourth action added later then fails CLOSED instead
    of inheriting the permit arm.
  - **A revoked session is torn down SILENTLY, `Reject` included.** No
    ICMP unreachable, no TCP RST, no log record, no counter — the
    derivation is side-effect-free by contract. That loses nothing
    operator-visible: the teardown also evicts both directions'
    flow-cache slots, so the next packet of the 5-tuple is a session MISS
    and takes the full admission path, which emits the reject reply and
    the RT_FLOW deny record from the one site that owns them.

  - **The evaluated DESTINATION is the POST-translation one (#9382).**
    Admission judges the post-translation destination tuple (#2345/#2358);
    this derivation must ask the SAME question or a translated session is
    judged by two standards. The forward entry is keyed on the WIRE
    tuple, so reading the destination off `flow` gives the VIP — the
    address admission REFUSES to match a rule against. Until #9382 that
    made a permit naming the real server contribute nothing: the
    derivation matched no rule, fell to the default policy, and revoked a
    session whose policy had not changed at all. Fail-CLOSED, and it
    needed no crafted config: `PublishRouteOverlaySnapshot` bumps the
    generation for a ROUTE-ONLY publish, so ordinary BGP/OSPF churn tore
    down every live DNAT/NPTv6 service. The destination now comes from
    the entry's `decision.nat` (`rewrite_dst` / `rewrite_dst_port`),
    which is the same quantity admission folds into `policy_dst_ip` /
    `policy_dst_port` for DNAT, static-DNAT, NPTv6 and NAT64 alike. The
    SOURCE stays pre-translation in both places — Junos evaluates after
    destination NAT and before source NAT.

  - **BOTH zones are resolved LIVE, and fabric ingress is the one
    exemption (#9384).** `to_id` has always come from the egress
    interface read through the live ledger; the FROM-zone used to come
    from the session ENTRY, which the override makes win, so the module's
    claim that "a commit that moves an interface BETWEEN ZONES is caught"
    was true of the EGRESS half only. Moving an interface OUT of a
    permitted zone therefore cut off new flows and left every live
    session being judged under the zone it was admitted in, stamped fresh
    and forwarding. Go's commit-time invalidation cannot cover it either:
    it diffs policy text and referenced-object fingerprints, never zone
    MEMBERSHIP.

    The from-zone is now resolved from the interface THIS packet arrived
    on, through `resolve_ingress_logical_ifindex` (#9383 — keying the raw
    physical index here would turn a trunk mis-attribution into a
    revocation). Two guards keep it from being a revoke storm:

    * **Fabric ingress keeps the entry's zone**, and on the forward path the
      discriminator is the PACKET's fabric ingress, not the session's
      `metadata.fabric_ingress` — the latter says the session was
      installed from a punt, which says nothing about where this packet
      arrived. (Carve-out: reverse-triggered re-derivation deliberately keys
      on the forward entry's `fabric_ingress` provenance instead, since the
      reverse packet's arrival is not the flow's ingress — #9604.)
      This is load-bearing on the SHIPPED config, not
      hypothetical: `docs/ha-cluster-userspace.conf` puts `fab0` in the
      `control` zone and the ledger propagates that onto `ge-0-0-0`, so a
      live resolution there gives `control -> wan`, which nothing
      permits. Without the exemption every established cross-chassis
      session is revoked on the first packet after any commit — TCP death
      on VRRP failback, which the fabric redirect exists to prevent.
    * **An arrival that resolves to NO zone DECLINES**, via the
      pre-existing `from_id == 0` arm, because a zone lookup failure is
      not a verdict. That is a stated residual: an interface moved out of
      every zone is not torn down.

  - **Side-effect freedom here is a property of the CALL, not of the type
    signature (#9385).** This invariant used to be stated STRUCTURALLY —
    that `evaluate_policy_result_*` "takes `&PolicyState` and RETURNS a
    counter handle; it cannot count, log or meter by itself". True of the
    HANDLE, false of the EVALUATION: `apply_frag_deny_override_and_count`
    calls `matched_rule.hit_counter.add_if` on every match that survives the
    fragment override, and the implicit-default path bumps
    `state.default_counter`. `&PolicyState` does not prevent it because those
    counters are ATOMICS behind shared references. Passing
    `packet_len = 0` does not help either — the zero-length gate in
    `HitCounter::add` covers BYTES only and the packet increment is
    unconditional. So every re-derivation recorded a phantom hit, up to
    one packet per live session per config generation, arriving exactly
    when an operator is watching hit-count to confirm a narrowing took
    effect.

    The derivation now calls `evaluate_policy_result_without_counting`
    (`PolicyHitCount::Never`), mirroring the filter engine's
    `NonRoutingCountPolicy`. `HitCounter::add` was deliberately NOT
    changed to treat a zero length as "do not count": #6304's test
    accessor depends on zero-length-still-counts as a distinguisher, and
    `add` is on every counting path in the crate. The
    `to-zone junos-host` walker passes `Count` on purpose — #3706 makes it
    the counting site for a host-bound packet, and the established-hit
    path skips its own re-count for `LocalDelivery` because of that.

  - **A zone of 0 is EVALUATED; only an unresolved INTERFACE declines
    (#9513).** The decline arm used to be
    `if to_id == 0 || from_id == 0 { return None; }`, justified by a
    paragraph that was wrong in every clause after the first: it claimed
    `ifindex_unambiguous_zone_id` is filled by `populate_egress` "only for
    interfaces with a resolvable link-layer address". It is filled by
    `populate_interfaces`, it is not conditioned on a link-layer address
    at all, and #6722 is the change that made a correctly-zoned `xfrmi`
    resolve to its REAL zone — the comment restated the PRE-#6722 bug as
    current behaviour.

    A zero zone on a RESOLVED ifindex means the box does not consider that
    interface to be in any zone: an operator de-zone, a #7509 contested
    ifindex, or an uncorroborated Go claim. For a FULL ingress refusal,
    `from_id == 0` takes the #6682 unattributed-deny arm before the implicit
    default, regardless of whether the default posture is deny or permit. A
    retained ingress zone is evaluated under its zone policy instead.

    The fix is NOT "revoke on zero". Zero has a fourth cause that must
    keep declining — **no egress ifindex at all**, which is a flow with no
    route or a peer-synced import for an inactive RG (`upsert_synced`
    leaves `NoRoute`/0). Revoking there tears down the standby population
    at the moment of promotion. The split needs no new state:
    `egress_ifindex == 0` is the lookup failure, `arrival_logical == 0` is
    its ingress twin (fabric ingress keeps the entry's zone, so its twin
    is `metadata.ingress_zone == 0`), and everything else is EVALUATED.

    Evaluated with an important ingress/egress boundary:
    `evaluate_policy_result_*` (#3110) refuses to match any zone-pair or
    `junos-global` rule against a zero sentinel. A FULL ingress refusal has
    already taken the `from_id == 0` #6682 unattributed-deny arm before this
    fallback; a retained ingress zone reaches its ordinary policy tiers.
    An unresolved egress `to_id == 0` still reaches the implicit default action:
    `default-policy deny` revokes and `permit-all` keeps, preserving the
    deliberate egress scope.

  - **Only the session's OWNER may re-derive it; a packet from another
    zone is adjudicated, never trusted (#9519).** `SessionKey` has no zone
    and no logical ingress, so the authoritative lookup hands the same entry
    to a packet from ANY zone that presents the tuple. Nothing checked, and
    #9384 made that exploitable: with the from-zone read off the packet's
    arrival interface, one ACK spoofed onto a DENIED zone re-derived another
    zone's session and REVOKED it (measured on `3b24fe26e`:
    `policy_revoked_sessions = 1`, zero rows left). A packet from a
    PERMITTED zone re-stamped the entry fresh instead, shielding it from its
    own zone's narrowed policy, and a Fresh entry skipped the question and
    forwarded the foreign packet under the owner's permit and NAT.

    `poll_descriptor/session_hit_authority.rs` now decides, on every hit and
    before anything acts on it, whether the packet is the OWNER: its live
    arrival zone, resolved exactly as admission resolves it, equals
    `metadata.ingress_zone`, or it arrived over the fabric. A FOREIGN packet
    is judged by the policy of the zone it ARRIVED in — the post-DNAT
    destination for a forward entry, the wire destination for a reply, the
    arrival zone's host-inbound set for a host-bound session — forwarded on
    a permit and dropped on a deny (`foreign_authority_drops`). Dropped
    foreign verdicts and owner ICMP type-specific denials that do not trigger
    revocation emit a limiter-bounded `POLICY_DENY` event and leave the
    session untouched; established-hit evaluation does not increment policy
    hit counters.
    The one exception is #9384's own case: a foreign packet on the session's
    ADMITTING interface (the install-time `(ingress_ifindex, vlan)`, trusted
    only for locally-stamped origins) still revokes, because only a commit
    can move that interface between zones.

    Two shapes were rejected. An ordinary MISS: the table holds one entry
    per key and an install REPLACES it, so the foreign zone would overwrite
    the owner's session and reallocate its NAT. And an identity fast path
    that treats a packet on the admitting interface as the owner without a
    zone lookup: after a re-zone it gives one entry two owners with
    different from-zones under a single generation-only stamp, so a second
    interface in the old zone could re-stamp the entry and shield the moved
    interface from revocation.

  `security policies policy-rematch` is the COMMIT-time mitigation for
  the same class, and it is off by default
  (`pkg/config/types_security.go`), so on a stock box this module is the
  only mechanism — which is why the `Reject` gap was a real enforcement
  hole rather than a cosmetic one.

- **`ifindex_to_zone_id` is keyed by the LOGICAL (VLAN unit) ifindex, and
  the map deliberately lies about the parent (#921/#3618, #9383).** The
  build propagates a zoned child unit's zone onto its parent's ifindex so
  that untagged traffic on a trunk parent is attributed to its unit's
  zone. The consequence every reader must hold: on a trunk whose units
  sit in different zones, the RAW PHYSICAL key and the LOGICAL key return
  **different answers** for the same frame — not two spellings of one
  answer. Measured on a `build_forwarding_state` trunk with unit 42 in
  `lan`, unit 43 unzoned, both `parent_ifindex = 41`:
  `ifindex_to_zone_id[41] = Some(lan)` while
  `resolve_ingress_logical_ifindex(41, vlan 20) = Some(43)` and
  `ifindex_to_zone_id[43] = None`.

  So **resolve the logical unit before reading this map**:
  `resolve_ingress_logical_ifindex(fw, physical, vlan).unwrap_or(physical)`.
  The `unwrap_or` is the established spelling (`poll_descriptor/filter.rs`,
  `prerouting_scope.rs`, `poll_stages.rs`, `neighbor_dispatch.rs`,
  `forwarding/mss.rs`, `forwarding/local_delivery.rs`) and keeps an
  untagged port byte-identical, because `populate_egress` inserts a
  `(bind_ifindex, vlan_id)` row for every snapshot interface — including
  MAC-less ones, since the insert precedes the `src_mac` `continue`.

  **Duplicate parent/VID identities fail closed (#11461).** Before adding a
  parent-bound unit to this map, `populate_egress` checks whether another
  parent-bound row already claimed the same `(bind_ifindex, vlan_id)` with a
  different logical ifindex. Such a snapshot returns
  `SnapshotIntegrityError::InterfaceDuplicateIngressKey` instead of routing
  ingress to whichever unit happened to be visited last. A base-interface row
  may still be replaced by its intended logical unit.

  Two sites read the PHYSICAL index on purpose and say so in place —
  `afxdp/icmp.rs` (the socket-bind port is the identity it needs) and
  `afxdp/tx/dispatch/mod.rs`. Anywhere else, physical is a defect. #9383
  fixed three: the #7169 reverse-session synthesis in
  `session_glue/mod.rs` (a wrong arrival zone MINTS a reverse session,
  and reverse entries are exempt from zone-policy re-derivation by
  design, so it then rides the established fast path unadjudicated), the
  fabric zone stamp in `poll_descriptor/mod.rs` (the id selects the PEER
  node's ingress zone for a redirected packet), and the filter-log
  source-zone attribution in `afxdp/forward_request.rs`.

  GRE/WireGuard decap is unaffected and that is by construction, not by
  luck: `afxdp/logical_ingress.rs` builds the inner meta with
  `ingress_ifindex = logical_ifindex` and `ingress_vlan_id = 0`, and a
  tunnel row has no parent so it keys itself — the resolution is the
  identity.

## Subdir READMEs

See `src/afxdp/README.md`, `src/server/README.md`, `src/session/README.md`,
`src/filter/README.md`, `src/event_stream/README.md`, `src/bin/README.md`.

## Linked library provenance (#9726)

The helper statically links two C libraries. They ORIGINATE in different places, and the build links a private copy of each from one directory it owns:
- **libxdp** originates on the build host — the static archive pkg-config describes (`/usr/lib/x86_64-linux-gnu/libxdp.a` on the development host). `build.rs` copies it into `OUT_DIR/xpf-linked-libxdp/` as **`libxpfxdp.a`** and links `static=xpfxdp`.
- **libbpf** originates in `libbpf-sys`, which vendors and builds the version `Cargo.lock` pins. `build.rs` copies that archive (from `DEP_BPF_INCLUDE`'s parent, `libbpf-sys`'s `OUT_DIR`) into the same directory as **`libxpfbpf.a`** and links `static=xpfbpf` — before the bare `static=bpf` that `libbpf-sys` emits and that `build.rs` re-emits.

Both are linked by a file name nothing else on any search path supplies, and that is the whole mechanism. A bare `-lxdp` or `-lbpf` is decided by search ORDER, and order is not ours to fix: a `cargo rustc -- -Lnative=/usr/lib/x86_64-linux-gnu` lands ahead of every build-script `-L` (measured), and this host ships a static libxdp AND a static libbpf 1.7.0 there. Under bare names that flag alone made the link take the host's libbpf while `XPF_LINKED_LIBBPF_VERSION` reported the vendored 1.6.3 — the exact skew this section exists to prevent, for the other library. Under the unique names the same flag changes nothing, and the trailing `-lbpf` extracts no members at all, because the snapshot ahead of it has already resolved libbpf's symbols.

What the build records:
- `XPF_LINKED_LIBXDP_VERSION` is libxdp's pkg-config version, read against the bytes the build copied and links (see below).
- `XPF_LINKED_LIBBPF_VERSION` is the vendored libbpf's full version (`1.6.3`): the part after `+v` in the `libbpf-sys` version `Cargo.lock` pins (`1.6.3+v1.6.3`), or the crate version when there is no `+v`.
- `XPF_BUILD_HOST_LIBBPF_VERSION` is the build host's libbpf (pkg-config). It is not linked, and it does not identify the libbpf headers the prebuilt `libxdp.a` was compiled with.
- All three are reported in `ProcessStatus` (`linked_libxdp_version`, `linked_libbpf_version`, `build_host_libbpf_version`) and logged once at startup.

What the build refuses:
- **A libxdp outside `>= 1.6.3, < 1.7`**, the range the ring-layout asserts (#4976) were validated on. `build.rs` reads `--modversion libxdp` and checks it before anything else, so a host outside the range fails naming the version, not later in the C compile or for a missing `libxdp.a`. `debian/control` declares the same range, as `libxdp-dev (>= 1.6.3), libxdp-dev (<< 1.7)`. `make deb` runs `dpkg-buildpackage` without `-d`, and `debian/rules` builds the helper, so a host outside the range is refused before the build starts.
- **An archive the recorded version does not describe.** The bridge compiles against libxdp's pkg-config `includedir`, and `build.rs` COPIES pkg-config's `<libdir>/libxdp.a` into `OUT_DIR/xpf-linked-libxdp/` **under a name of this build's own, `libxpfxdp.a`**. It emits a `rustc-link-search` for that directory and links `static=xpfxdp`, so the linker asks for the file name `libxpfxdp.a` — and the snapshot is the only file with that name anywhere on the search path.

  *Copying rather than checking.* This script reads the version and the archive; the LINK happens later, and Cargo decides whether to re-run a build script by MTIME — so a libxdp replaced by one carrying an OLDER mtime would be linked against a cached script output that recorded the previous version, and a package upgrade can also land while cargo is running. Inspecting search paths cannot close that window, because the inspection happens at the wrong time. The linker instead opens a private file this build owns, from a directory that holds nothing else (each run deletes anything else there, including a snapshot an earlier revision of the script wrote as `libxdp.a`).

  *The unique name rather than search order.* Copying to `libxdp.a` and linking `-lxdp` chose the snapshot only by ORDER, and that failed open. A snapshot deleted from `OUT_DIR` without Cargo re-running the build script left `-lxdp` to fall through to the next directory that has one — a system or SDK libxdp — and the binary went on reporting the snapshot's version for an archive it no longer linked. It also rested on out-arguing every mechanism that can insert a `-L`: `RUSTFLAGS`, a `cargo rustc -- -Lnative=...`, a rustc wrapper, a dependency's build script. Observed on the real command line, a `cargo rustc -- -L` lands AHEAD of every build-script `-L`, and `CARGO_ENCODED_RUSTFLAGS` does not mention it, so a flag check could not have seen it. With a unique name none of that decides anything in an ORDINARY build: no distribution, SDK, dependency `OUT_DIR` or path in this repo ships a `libxpfxdp.a` or a `libxpfbpf.a`, so an added `-L` cannot supply one, and a missing snapshot fails the link with `unable to find library -lxpfxdp` (or `-lxpfbpf`) instead of silently linking something else.

  This is not total possession, and the README does not claim it. An archive deliberately PLANTED under one of these names on an earlier `-L`, a linker script or an explicit archive argument naming it, a custom linker or rustc wrapper, or a replacement of the snapshot file after the build script has run would each still substitute an archive. All of them have to be constructed on purpose by someone who could equally edit `build.rs`, so none is guarded against; what the unique name removes is the ACCIDENTAL substitution — the SDK `-L`, the stale system archive, the deleted snapshot — which is what actually happened here across five review rounds.

  *The recorded version describes the copied bytes.* The copy and the version read were once two independent operations, so a libxdp upgraded between them could record `1.6.3` while copying and linking `1.7.0` — past the range gate, which had already run. `build.rs` now reads the source's bytes, writes the snapshot from those bytes, reads `--modversion libxdp`, range-checks it, and then re-reads the source: the build fails unless the source still holds the bytes that were copied and reports the same version it did before the copy. The recorded version is the one read against the bytes that are linked. That bound is observational, not atomic — it cannot exclude an archive that changed and changed back inside the window. True atomicity would need a package-manager lock, a filesystem snapshot, or version metadata inside the archive itself; none is available to a build script, and the residual race is a package being replaced during the seconds this script runs.

  *The libbpf sibling.* The same treatment, for the same reason and with one difference. `build.rs` copies `libbpf-sys`'s vendored `libbpf.a` to `libxpfbpf.a` and links `static=xpfbpf` ahead of the bare `static=bpf`. The difference is that no version/copy window arises: the archive and the `libbpf_version.h` whose version is recorded are both outputs of the `libbpf-sys` build script, in this same cargo invocation, inside a target directory Cargo locks — not files a host package manager can replace mid-build. A `libbpf-sys` rebuild rewrites the archive, which is tracked.

  *Ordering, for the record.* On the real link command this crate's own `-L` directories (its `OUT_DIR` and the snapshot directory) come BEFORE its dependencies' — `libbpf-sys`'s `OUT_DIR`, `ring`'s, and the sysroot. Earlier rounds asserted the reverse and refused a `LIBBPF_SYS_LIBRARY_PATH` directory holding a `libxdp.a` that could not have shadowed anything; that check is gone.

  The boundary — what this does NOT do:
  - adopt a host libxdp upgrade before the build script re-runs (the price of linking a snapshot);
  - make the version and the copy atomic, as above;
  - distrust pkg-config: a `libxdp.pc` reporting one version beside an archive built from another is recorded as pkg-config states it;
  - resist a deliberately constructed substitution under the snapshot names, as above;
  - record or pin **libelf, zlib and zstd**, which the link still takes from the host (`-lelf -lz -lzstd`, visible in the link map as `/usr/lib/x86_64-linux-gnu/lib{elf,z,zstd}.a`). They are out of scope for #9726, which is about the two libraries whose ABI the dataplane depends on; nothing records which ones a binary carries.
- **A libbpf outside the 1.6 family.** `Cargo.toml` requires `libbpf-sys = "~1.6"`. The build fails unless the vendored `libbpf_version.h` says 1.6 and the libbpf version `Cargo.lock` pins has the same major.minor.

A build host's libbpf whose major.minor differs from the vendored one produces only a build warning; that is the development host today (1.7 against 1.6).

When `build.rs` re-runs, and so re-snapshots, re-records and relinks — the full list it emits, `cargo:rerun-if-*`:
- a change to `csrc/xsk_bridge.c`, or to the mtime of the installed `libxdp.a` (tracked twice: by the snapshot and by the version record), `libxdp.pc`, `libbpf.pc`, `<includedir>/xdp/xsk.h`, `libbpf-sys`'s `libbpf.a` and its `bpf/libbpf_version.h`, or `Cargo.lock`;
- a change to `PKG_CONFIG_PATH`, `PKG_CONFIG` or `XPF_LINKED_LIBS_STAMP`.

The `cc` crate adds its own `CC`/`CFLAGS`/`AR` environment triggers for the bridge compile. Nothing else re-runs the script: in particular there is no longer a trigger on `CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`, `CARGO_TARGET_<TRIPLE>_LINKER` or `LIBRARY_PATH`, because no decision reads them — under the unique names a link flag cannot redirect `-lxpfxdp` or `-lxpfbpf`.

Cargo compares mtimes only, so a library replaced by a file with an older mtime is missed. The Makefile's `build-userspace-dp`, `build-userspace-dp-debug-log` and `test-rust` recipes prefix every cargo run with `stamp=$$(sh userspace-dp/build_support/linked-libs-stamp.sh) && XPF_LINKED_LIBS_STAMP=$$stamp` (make syntax), so those builds also re-run `build.rs` on a content change. The script is POSIX `sh` under `set -eu`. It reads libxdp's version FIRST, before any file probe, and names it in every failure — the script runs before cargo, so without that a host whose libxdp is out of range and ships no `libxdp.a` would fail here with "not a readable file" and never name the version that explains it. The range itself is decided in one place, `build.rs`. It then resolves `libxdp.a`, `libxdp.pc` and `libbpf.pc` through `"${PKG_CONFIG:-pkg-config}"`, quoted so a path with spaces works, hashes each file with one `sha256sum` invocation and prints the first 32 hex digits of the sha256 of that manifest. Hashing a manifest rather than piping the files into one `sha256sum` is what makes a read failure visible: dash has no `pipefail`, so in a pipeline only `sha256sum`'s status survived and a `cat` that failed part way produced a well-formed digest over partial input. It exits non-zero with a message when pkg-config cannot run or fails, reports an empty directory or version, or names a file that is not readable, and the `&&` then fails the recipe line. A raw `cargo build` outside the Makefile relies on mtimes alone. `PKG_CONFIG` names the pkg-config command to run, as it does for the `pkg-config` crate.

The version checks are pure functions in `build_support/libversions.rs`. `build.rs` includes that file with `#[path]`, and `src/main.rs` includes it again under `cfg(test)`. `src/build_libversions_tests.rs` tests each check on both sides of its boundary, and checks that the versions this build recorded pass them.

`XSK_LIBXDP_FLAGS__INHIBIT_PROG_LOAD` keeps libxdp from loading its own XDP program. `csrc/xsk_bridge.c` sets it, with `xdp_flags = 0`, in `bridge_fill_socket_config`, which both socket-create functions use to fill their config; the Rust side passes neither flag. The create functions reach libxdp through two static function pointers that default to `xsk_socket__create` and `xsk_socket__create_shared`. A test-only seam, `bridge_xsk_capture_socket_create_for_test`, points them at capture functions (`1`) or back at libxdp's (`0`). A capture records the `libxdp_flags` of the config it receives, which `bridge_xsk_captured_libxdp_flags` returns, and returns `-EINVAL` without reading any other argument or creating a socket. `socket_create_passes_inhibit_prog_load_to_libxdp_9726` calls `bridge_xsk_socket_create_private` and `bridge_xsk_socket_create_shared` under capture with null pointers. It asserts that each returned `-EINVAL` and passed flags that are non-zero and equal to the header's value, so a create function that passes 0, another flag, or a config its fill did not set fails it. Production never calls the seam. A `_Static_assert` also pins the header's value.

## Production `unsafe` surface (#16187)

The audit surface for `unsafe` in this binary is the per-directory
ratchet in `src/protocol/unsafe_ratchet_16187.rs` (test-only; it reads
the source tree at `cargo test` time). There is deliberately **no**
crate-root `deny(unsafe_code)` and `src/xsk_ffi.rs` is deliberately
**not** split — both were proposed and unanimously rejected in the
R10 review (see the ratchet file's header for the reasoning).

Published baseline — the filing measurement, reproduced exactly:
whole-word `unsafe` hits in files under `src/` whose path contains
no `test` substring (raw text, comments and strings included):

| Count | File |
|------:|------|
| 71 | `xsk_ffi.rs` |
| 43 | `afxdp/bpf_map/mod.rs` |
| 39 | `afxdp/neighbor.rs` |
| 25 | `afxdp/coordinator/wg_control/sock.rs` |
| 22 | `slowpath.rs` |
| 12 | `afxdp/bind.rs` |
| 12 | `afxdp/bpf_map/metrics.rs` |
| 12 | `afxdp/forwarding/ipsec_sa.rs` |
| 10 | `afxdp/mpsc_inbox.rs` |
| 9 | `afxdp/neighbor_resolver.rs` |
| 9 | `afxdp/tunnel.rs` |
| 8 | `afxdp/umem/mmap.rs` |
| 7 | `afxdp/poll_descriptor/rx_telemetry.rs` |
| 6 | `afxdp/poll_descriptor/mod.rs` |
| 6 | `afxdp/tx/rings.rs` |
| 5 | `afxdp/frame/checksum.rs` |
| 5 | `afxdp/tx/dispatch/mod.rs` |
| 4 | `afxdp/bpf_map/ha.rs` |
| 4 | `afxdp/bpf_map/pin.rs` |
| 4 | `afxdp/cold_path_hist.rs` |
| 4 | `afxdp/binding_state/tx_inbox.rs` |
| 4 | `afxdp/cos/queue_service/drain.rs` |
| 4 | `afxdp/worker/lifecycle.rs` |
| 3 | `afxdp/coordinator/wg_control/mod.rs` |
| 3 | `afxdp/frame/mod.rs` |
| 3 | `afxdp/poll_descriptor/flow_cache_hit.rs` |
| 3 | `afxdp/worker/mod.rs` |
| 2 | `afxdp/bpf_map/publish_conntrack.rs` |
| 2 | `afxdp/coordinator/wg_control/kernel_path.rs` |
| 2 | `afxdp/tx/drain/mod.rs` |
| 2 | `afxdp/types/cos.rs` |
| 2 | `afxdp/umem/mod.rs` |
| 2 | `afxdp/wg/engine.rs` |
| 2 | `afxdp/worker_runtime.rs` |
| 2 | `event_stream/clock.rs` |
| 2 | `hot_hash_seed.rs` |
| 2 | `io_uring_write.rs` |
| 2 | `server/helpers/planning.rs` |
| 2 | `server/lifecycle.rs` |
| 2 | `state_writer.rs` |
| 1 | `afxdp/cos/ecn.rs` |
| 1 | `afxdp/cos/redirect_pool.rs` |
| 1 | `afxdp/frame/build/mod.rs` |
| 1 | `afxdp/frame/headers.rs` |
| 1 | `afxdp/frame/inspect.rs` |
| 1 | `afxdp/frame/rewrite/mod.rs` |
| 1 | `afxdp/mirror/fast_path.rs` |
| 1 | `afxdp/tx/cos_classify.rs` |
| 1 | `afxdp/tx/tcp_segmentation.rs` |
| 1 | `afxdp/tx/transmit/mod.rs` |
| 1 | `afxdp/tx/transmit/rewrite.rs` |
| 1 | `afxdp/types/runtime_view.rs` (prose only, see note) |
| 1 | `afxdp/wg/counters.rs` |
| 1 | `afxdp/wg/scratch.rs` (prose only, see note) |
| 1 | `afxdp/worker/loop_body/debug_report.rs` |
| 1 | `afxdp/worker/loop_body/mod.rs` |
| 1 | `afxdp/worker/loop_body/reconcile.rs` (prose only, see note) |
| 1 | `drop_order_probe.rs` (prose only, test-only module, see note) |
| 1 | `nat/source/mod.rs` (prose only, see note) |
| 1 | `policy.rs` (prose only, see note) |
| 1 | `protocol/control.rs` (prose only, see note) |
| 1 | `server/handlers/snapshot.rs` (prose only, see note) |
| 1 | `server/reinject_9506.rs` |

**390 hits in 64 files** under that rule (the column sums to it).

The ratchet itself counts a stricter thing — whole-word `unsafe`
in **code only** (comments/strings blanked, inline `#[cfg(test)]`
bodies blanked, `#[cfg(test)]`-only files excluded via the #12270
declaration graph, `test_alloc.rs` excluded by name as a test-only
crate-root module): **367 hits in 55 production files across 25
directories** at `ba55ef764a`, held per directory in
`UNSAFE_CEILING_PER_DIR`. The gap between the two measurements is
prose mentions (e.g. `policy.rs`, `state_writer.rs` — comment-only,
zero code hits), inline test-module unsafe (e.g. 7 of
`afxdp/neighbor.rs`'s 39), and test-only files the filename rule
cannot see. Both numbers are published so neither can be silently
substituted for the other; the ceiling table is the enforced one.

To change the surface: remove unsafe and tighten the ceiling in
the same commit, or add unsafe only with a raised ceiling in the
same diff — that diff is the review. A first unsafe in a
zero-ceiling directory (`forwarding_build/`, `session/`, `filter/`,
…) reds by name. Test files are not policed by this ratchet.

The five `server/` hits at this ratchet revision are retained for distinct
OS interactions; none has a safe standard-library equivalent:

| Site | Required operation |
|---|---|
| `server/accept_loop.rs` | `poll(2)` waits on the listener fd and distinguishes queued connections from hangup/error states without spinning. |
| `server/lifecycle.rs` (`getsockopt`) | `SO_PEERCRED` reads the connecting Unix peer's kernel credentials; `UnixStream::peer_cred` remains unstable. |
| `server/lifecycle.rs` (`geteuid`) | `geteuid(2)` obtains this process's uid for the peer authorization comparison. |
| `server/lifecycle.rs` (`signal`) | `signal(2)` installs `SIG_IGN` for SIGHUP before helper threads start. |
| `server/reinject_9506.rs` | `recv(MSG_PEEK | MSG_DONTWAIT)` checks the queued completion byte without consuming it or blocking the shutdown loop. |

The source ratchet reports uncovered directories, increased counts, and
untightened decreases in one failure, so a regression in one row cannot hide
the remaining rows' status.
