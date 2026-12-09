# Userspace AF_XDP Dataplane Architecture

## Overview

The userspace dataplane is a Rust-based packet forwarding engine that
processes transit traffic via AF_XDP sockets, bypassing the kernel
networking stack for stateful firewall processing. Under #1373 it is the
primary/default target for dataplane development and routine validation. It
still runs alongside the legacy BPF XDP pipeline while retirement blockers are
closed.

This document tracks the current `master` architecture. It is not a claim
that every supported configuration already reaches feature or performance
parity with the legacy eBPF dataplane. For the exact admission gate, use
[`userspace-dataplane-gaps.md`](userspace-dataplane-gaps.md). For active
debugging entry points, use [`userspace-debug-map.md`](userspace-debug-map.md).

```
                        ┌─────────────────────────────────┐
                        │          xpfd (Go)             │
                        │  ┌───────────┐  ┌────────────┐  │
                        │  │  Config   │  │  Cluster    │  │
                        │  │  Store    │  │  Sync       │  │
                        │  └─────┬─────┘  └──────┬─────┘  │
                        │        │               │         │
                        │  ┌─────▼───────────────▼─────┐  │
                        │  │  Userspace Manager         │  │
                        │  │  (snapshot, lifecycle)      │  │
                        │  └─────┬─────────────────────┘  │
                        └────────┼────────────────────────┘
                    Unix socket  │  (JSON control protocol)
                        ┌────────▼────────────────────────┐
                        │  xpf-userspace-dp (Rust)       │
                        │  ┌────────┐ ┌────────┐          │
                        │  │Worker 0│ │Worker 1│ ...      │
                        │  │ AF_XDP │ │ AF_XDP │          │
                        │  └───┬────┘ └───┬────┘          │
                        └──────┼──────────┼───────────────┘
                               │          │
                    ┌──────────▼──────────▼──────────┐
                    │       Kernel (mlx5 driver)      │
                    │  ┌──────────────────────────┐   │
                    │  │  XDP Shim (BPF program)   │   │
                    │  │  redirect → XSK socket    │   │
                    │  └──────────────────────────┘   │
                    │  ┌──────┐  ┌──────┐             │
                    │  │ NIC  │  │ NIC  │  25G mlx5   │
                    │  │ LAN  │  │ WAN  │  ConnectX-5  │
                    │  └──────┘  └──────┘             │
                    └─────────────────────────────────┘
```

## Component Architecture

### 0. Operator Buffer Telemetry

`show system buffers` and REST `/api/v1/system/buffers` use the userspace
helper status path when the active dataplane implements
`Status() (userspace.ProcessStatus, error)`; they do not depend on BPF map
occupancy for userspace mode. The rendered rows are aggregate AF_XDP UMEM
frame, TX-ring, session-table, and flow-cache utilization, with `WARNING` at
>=80% and `CRITICAL` at >=90%, plus the same dynamic userspace status
counters. `show system buffers detail` adds per-binding rows after the
aggregates so a hot binding is visible even when total aggregate usage is low.
Both userspace buffer commands preserve the legacy `Active sessions` footer.

The bounded source fields are
`ProcessStatus.PerBinding[].umem_total_frames`,
`umem_inflight_frames`, `tx_ring_capacity`, and `outstanding_tx`; the
same fields on `ProcessStatus.Bindings[]` are accepted as a fallback for
older helper status snapshots. If neither path publishes capacity, the
CLI reports the missing status fields rather than showing BPF-map
metrics for userspace buffers.

CoS queued-byte rows use `ProcessStatus.CoSInterfaces[].Queues[]`
`buffer_bytes` and `queued_bytes`. Session-table rows use
`session_table_entries/max_sessions`, and flow-cache rows use helper-published
`flow_cache_capacity`. Neighbor-cache entries, flow-cache collision evictions,
and worker queue pressure stay in the status-counter section unless Rust owns
and publishes a bounded capacity denominator. Go must not infer missing
denominators from Rust private constants.

### 1. XDP Shim (`userspace-xdp/src/lib.rs`)

A minimal BPF program attached at the NIC driver level that decides
whether each packet should be processed by userspace or the existing
kernel BPF pipeline.

**Packet decision flow:**

```
Packet arrives at NIC
  │
  ├─ Non-IP (ARP, etc.) ──────────────────► kernel stack
  ├─ Multicast / broadcast ────────────────► cpumap → kernel stack
  ├─ Local destination ────────────────────► cpumap → kernel stack
  ├─ ESP / non-native GRE to a LOCAL or ───► cpumap → kernel stack
  │    interface-NAT destination                (kernel XFRM / GRE device)
  ├─ ESP / non-native GRE to a REMOTE ─────► XDP_REDIRECT → XSK socket
  │    destination (#304)                       (worker adjudicates)
  ├─ Degraded local/control cases ─────────► kernel stack
  ├─ Degraded transit cases ───────────────► XDP_DROP
  │
  ├─ Has active session in BPF map? ───YES─► XDP_REDIRECT → XSK socket
  │
  ├─ Session miss but still transit traffic ─► XDP_REDIRECT → XSK socket
  │
  └─ Binding/heartbeat failure on DP-managed interface ─► local/control pass or transit drop
```

**#304 — ESP and non-native GRE are destination-qualified.** Until #304 the
shim diverted *every* ESP packet and every non-native GRE packet to the kernel
on a protocol-only test, with no destination predicate at all. That is correct
for a tunnel this firewall terminates (ESP is decrypted by kernel XFRM, a
non-native GRE tunnel is decapsulated by a kernel GRE device) and wrong for
everything else: a TRANSIT ESP or GRE packet addressed to a host *beyond* the
firewall was handed to the kernel forwarding path, where `ip_forward=1` and an
all-accept nft ruleset forwarded it with no zone policy evaluated. The shim now
lets both protocols fall into the ordinary session-miss classification, whose
local-destination and interface-NAT arms are destination-qualified; a remote
destination reaches the AF_XDP worker instead, where the #5620
`owns_configured_ip` gate is table-scoped — local-destined IPsec is claimed and
reinjected to the local stack, a remote destination is `NotClaimed` and
continues into transit forwarding plus zone-policy evaluation. The degraded
path (`is_degraded_local_or_control`) already demanded exactly this, so before
#304 the degraded path was *safer* than the healthy one. Measured verifier
cost: 773,966 → 777,901 processed insns (headroom 22.60% → 22.21%).

**Key design decisions:**

- **Session-aware, not session-only redirect**: live sessions skip extra
  local/interface-NAT checks, but transit session misses are still redirected
  so the Rust dataplane can perform first-packet policy/NAT/FIB evaluation.

- **cpumap for kernel delivery**: For IP packets that must reach the kernel,
  the shim uses `bpf_redirect_map` to a cpumap when available so zero-copy
  XSK frames are released before stack delivery. Direct `XDP_PASS` is reserved
  for cases such as ARP/NDP where cpumap delivery does not update the kernel
  neighbor state correctly.

- **Fail closed on dead bindings**: if a binding is missing, not ready, or
  its heartbeat is stale on a userspace-managed interface, the shim passes
  only proven local/control traffic to the kernel. Non-local transit drops in
  compat and strict modes and increments the `transit_drop` degraded-path
  counter. Go exposes the per-reason map as `degraded_path_counters`; the
  pinned BPF map keeps the internal compatibility name
  `userspace_fallback_stats` until the mixed-version boundary is retired. The
  map is a **per-CPU** array (`#4113`) — native XDP increments it per RX-queue
  CPU with a non-atomic RMW, so shared storage would drop counts under load;
  the Go/helper readers sum across CPUs. The userspace runtime does not require
  the legacy `xdp_main_prog` fallback path.

- **Heartbeat watchdog**: Each worker writes a timestamp to a BPF array
  map every 250ms. The shim checks freshness (5s timeout) and refuses
  to redirect if the worker appears stalled.

### 2. Rust Dataplane Process (`userspace-dp/`)

The main forwarding engine. Spawned by xpfd as a child process,
communicates over a Unix domain socket.

#### Process Structure

```
main thread
  ├── Control socket listener (JSON protocol)
  ├── Coordinator (manages workers and state)
  │
  ├── Worker 0 ──► AF_XDP binding (ge-0-0-1, queue 0)
  │                AF_XDP binding (ge-0-0-2, queue 0)
  │
  ├── Worker 1 ──► AF_XDP binding (ge-0-0-1, queue 1)
  │                AF_XDP binding (ge-0-0-2, queue 1)
  │
  ├── ... (one worker per RSS queue)
  │
  ├── Sync thread (session delta export)
  └── io_uring thread (state file persistence)
```

Each worker thread is pinned to a CPU and processes all packets from
its assigned RSS queues. Workers are independent — no locks on the
forwarding hot path.

#### State-file persistence: crash-safe atomic writes (`state_writer.rs`)

The io_uring state-persistence thread (`src/state_writer.rs`) writes each
state snapshot via write-temp-then-rename with a full durability contract
(`finalize_durably`): fsync the temp file, atomic `rename` onto the
destination, then fsync the parent directory so the rename survives power
loss. Each write uses a **private** temp path
`<dest>.<pid>_<starttime>.<seq>.tmp` created `O_EXCL`, so two concurrent
writers — including a replacement helper racing the old one during a
restart/upgrade handover — can never open/truncate/write the SAME temp
and publish crossed bytes (#2705). The `<pid>_<starttime>` component is
the writer's *process-instance* identity (pid + process start time from
`/proc/<pid>/stat` field 22).

Because the temp is unique per write, a crash between create and rename
leaks one orphan temp. To bound that (#2714), the writer runs a
best-effort **orphan sweep once per distinct destination** at the first
write to it: it removes only siblings matching
`<dest>.<pid>_<starttime>.<seq>.tmp` whose embedded writer *instance* is
no longer live. Liveness is keyed on the **pid AND its process start
time**, not the bare pid (#2957): pids are recycled after a crash, so a
bare-pid `/proc/<pid>` check would preserve a dead writer's orphan
forever once Linux reassigns that pid to an unrelated process, pinning
crash debris indefinitely. The sweep instead reads the candidate pid's
current start time and preserves the temp only when both the pid exists
and its start time matches the embedded one — so a reused pid (different
start time) is correctly swept while a genuinely-live writer's in-flight
temp is never deleted (preserving the #2705 guarantee). The sweep is
fail-safe — any error is swallowed so a sweep failure can never break the
subsequent write.

#### Reconcile Ordering Invariant (#2440 / #2444 / #2484)

`Coordinator::reconcile` (`coordinator/reconcile/mod.rs`) applies a new
config snapshot in phases: preflight → teardown → reset → apply/publish
→ bringup. The load-bearing invariant is **fail-closed ordering of the
mandatory BPF map FDs**:

- The mandatory map pins — `xsk`, `heartbeat`, `sessions` — are the real
  correctness boundary: a worker cannot serve traffic without them. They
  are opened in `snapshot::preflight_map_fds` **before** `tear_down`
  stops the running workers and **before** `apply_snapshot` publishes a
  newer forwarding view (`coord.forwarding`, the published `ha.runtime`
  `RuntimeView`, `ha.fabrics`) or advances
  `validation.snapshot_installed` / `config_generation`.
- If any mandatory pin is missing or its FD fails to open, the reconcile
  aborts in the preflight: it sets the typed `last_reconcile_stage`
  (`ReconcileStage::MissingPin` / `OpenMapFailed`, #6244) +
  per-registered-binding `last_error`, and returns **without** tearing
  down the prior workers or publishing a newer generation. The previous
  (stale-but-correct) forwarding generation stays published and the
  prior workers keep running.
- The optional maps (conntrack v4/v6, dnat tables) are opened in the same
  preflight with an **empty-vs-present** discipline (codex review-033
  finding 033-23, #2444). The pin string IS the "feature configured"
  signal:
  - An **empty** pin means the feature is genuinely absent — the common
    case, since many deploys carry no conntrack/dnat pins. It yields
    `None` silently and never gates the reconcile (the anti-over-gate
    case).
  - A **present** pin that fails to open means the feature WAS configured
    but its map is unopenable (permission / pin mismatch / corruption).
    That is fatal: it aborts the reconcile via the same fail-closed path
    as a mandatory map (`open_<map>_map_failed:<err>` stage +
    per-binding `last_error`, return before teardown/publish). Running
    degraded would otherwise silently lose session zone/interface
    visibility (conntrack) or break embedded-ICMP NAT reversal —
    PMTUD/traceroute breakage (dnat) — with no readiness signal.
- The **full forwarding-state build** runs in the same preflight, also
  **before** `tear_down` (#2484). The top-of-reconcile policy preflight
  only parses the policy/address-book state, so snapshot INTEGRITY faults
  reachable only inside the full build — `Nptv6UnparseableRule`, NPTv6
  overlap / unresolvable-zone integrity faults from
  `build_forwarding_state_with_policy_counters_and_previous` (NAT64 is
  fail-scoped per #3888 and no longer aborts) — used to
  surface *inside* `apply_snapshot`, after teardown had already stopped the
  workers and reset `coord.validation` / the published view. They are now
  detected by `snapshot::build_reconcile_forwarding` in the preflight: on
  an integrity `Err` the reconcile sets
  `last_reconcile_stage = ReconcileStage::SnapshotIntegrityError` (which
  renders `"snapshot_integrity_error"` byte-for-byte, #6244) and aborts before
  teardown/publish, so the prior generation + workers stay live. The built
  state is stashed on `ReconcileSnapshotFds::forwarding` and **reused** by
  `apply_snapshot` (build-once — no second build on the success path, and
  no double-insert of per-rule counter handles into the live counter
  stores). The build reads `Some(&coord.forwarding)` as its "previous"
  arg, which `tear_down` defaults to empty — another reason it MUST run
  before teardown.
- Only once all mandatory FDs, every present-and-configured optional FD,
  **and** the integrity-validated forwarding state are in hand does the
  orchestrator tear down + rebuild + publish. This completes the
  "all mandatory validation before teardown/publish" invariant across the
  #2440 (map-FD) / #2444 (optional-map) / #2484 (snapshot-integrity)
  trilogy.

This closes a fail-open partial-apply window (codex review-033 finding
033-01): previously the FD open happened *after* teardown + publish, so
a snapshot with an unopenable required pin tore down the workers,
published a newer generation, then aborted bring-up — leaving the helper
advertising a data-plane view backed by no running workers. On a
security appliance that is fail-open. Finding 033-23 (#2444) extended the
same fail-closed treatment to a present-but-unopenable optional map (the
prior `.ok()` swallowed the error and ran degraded). #2484 closed the last
window — a snapshot-integrity fault detected only inside the full
forwarding build, which previously surfaced *after* teardown. Regression
coverage lives in `coordinator/tests.rs`
(`reconcile_mandatory_map_open_failure_keeps_prior_generation_published`,
`reconcile_missing_session_pin_keeps_prior_generation_published`,
`reconcile_all_mandatory_maps_open_advances_published_generation`;
optional-map: `reconcile_present_conntrack_pin_open_failure_keeps_prior_generation`,
`reconcile_present_dnat_pin_open_failure_keeps_prior_generation`,
`reconcile_empty_optional_pins_advance_published_generation` — the
anti-over-gate control —, and
`reconcile_present_optional_pins_open_ok_advance_generation`;
snapshot-integrity:
`reconcile_snapshot_integrity_error_preserves_prior_generation_and_state`,
which seeds a prior generation + a sentinel live worker, feeds a
NAT64-unparseable rule, and asserts BOTH the prior generation and the
prior worker survive — fail-on-revert: moving the integrity build back
inside `apply_snapshot` post-teardown makes the preservation assertions
fail) using the `bpf_map::pin` sentinel-path test seam
(`TEST_MAP_PIN_OK` / `TEST_MAP_PIN_FAIL`) so the ordering is exercised
without real bpffs pins.

##### Control-plane handler observes the reconcile outcome (#3789)

The invariants above keep the *data plane* fail-closed: on a pre-teardown
abort the prior workers + forwarding + published generation stay live. But
`Coordinator::reconcile` returned `()`, so the control-socket
`apply_snapshot` handler could not tell an aborted reconcile from a
successful one. On the two legs that drive the FULL reconcile —

- the **non-same-plan full-apply** branch
  (`server/handlers/snapshot.rs`), and
- the **same-plan `needs_reconcile`** branch (deferred-binding
  reconcile after a `defer_workers` clear) —

the handler stored the incoming snapshot as the boot baseline, set
`persist_state`, and acked `ok=true` regardless of whether the reconcile
actually applied it. A snapshot that passed the policy preflight but
aborted the reconcile (a non-policy integrity build fault, or a missing /
unopenable mandatory pin) was therefore **persisted as a rejected boot
baseline and acked positive** — the M1 class #3766 fixed only for the
same-plan *refresh* leg (`refresh_runtime_snapshot`).

#3789 closes this: `reconcile` (and the `reconcile_status_bindings`
helper) now return `Result<(), ReconcileError>`
(`coordinator/reconcile/mod.rs`), where `ReconcileError::Integrity`
carries the `SnapshotIntegrityError` from the policy preflight or
`build_reconcile_forwarding`, and `ReconcileError::MapSetup` carries the
typed `ReconcileStage` failure identity for a mandatory-pin abort (#6244;
was a cloned `last_reconcile_stage` string). Both
handler legs now mirror #3766's pattern: install the new snapshot for the
reconcile, and on `Err` **restore** the prior snapshot (+ the full-apply
leg also restores `status.bindings`) and the bumped status-reporting
fields (`last_snapshot_generation` / `last_fib_generation` /
`last_snapshot_at` / `capabilities`), report `ok=false`, and do NOT set
`persist_state`. Because the reconcile aborts *before* teardown, the
restore is a status/bookkeeping rollback — the data plane never moved.

The sibling control-socket handlers reconcile the ALREADY-accepted stored
snapshot (a registration toggle / rebind / forwarding-state change, not a
new config), so there is no rejected snapshot to un-persist. But
`reconcile_status_bindings` can still return `Err` even for an accepted
snapshot — the mandatory-pin preflight can fault, or the forwarding build
can hit a non-policy integrity error. #5621 stops `set_binding_state`,
`set_queue_state`, and `rebind` (#6134) — plus `set_forwarding_state`
(#6135, the 4th site #5621 had excluded) — from **discarding** that `Err`:
on failure they report `ok=false` + "`<site> reconcile failed: {err}`",
refresh status, and return BEFORE `wait_for_binding_settle` /
`persist_state=true`, so the control-socket caller no longer mistakes a
failed (re)bind / forwarding reconcile for success (previously the
`let _ = reconcile_status_bindings(..)` discard acked `ok=true` regardless).
`rebind::handle` gained a `response` parameter to carry the error;
`set_forwarding_state`'s `set` already had one. Note the arm=false (disarm)
path still succeeds — `reconcile_status_bindings` takes the disarmed `Ok`
teardown arm — so only an arm reconcile can surface an `Err` here.

Regression coverage: `coordinator/tests.rs`
(`reconcile_build_failure_returns_integrity_err_and_keeps_prior_generation_3789`,
`reconcile_missing_pin_returns_map_setup_err_3789` — the reconcile now
returns the typed error) and `server/tests.rs`
(`apply_snapshot_full_reconcile_build_failure_rejects_and_keeps_prior_3789`,
`apply_snapshot_same_plan_needs_reconcile_build_failure_rejects_and_keeps_prior_3789`
— fail-on-revert: reverting the handler to ignore the reconcile result
makes `ok=false` / prior-snapshot-kept assertions flip). The
`main_tests.rs`
`apply_snapshot_same_plan_clearing_defer_workers_reconcile_abort_fails_closed_3789`
test (renamed from `…_reconciles_bindings`, which previously codified the
swallow) now asserts the deferred-binding reconcile is triggered but the
missing-pin abort fails closed. The #5621 sibling-handler coverage lives in
`server/tests.rs`
(`set_binding_state_failed_reconcile_reports_error_5621`,
`set_queue_state_failed_reconcile_reports_error_5621`,
`rebind_failed_reconcile_reports_error_5621`, and
`set_forwarding_state_failed_reconcile_reports_error_6135` — each faults the
reconcile with a stored `/33`-address snapshot and pins `ok=false`; reverting
the matching handler to `let _ = reconcile_status_bindings(..)` flips exactly
its assertion RED).

#### Per-Packet Processing Pipeline

```
RX from AF_XDP ring (up to 256 frames per batch, 4 batches per poll)
  │
  ├─ Parse XDP metadata (magic, version, 5-tuple, offsets)
  ├─ Validate config/FIB generation (stale → exception)
  │
  ├─ Session lookup (FxHashMap, O(1))
  │   ├─ HIT: Use cached forwarding decision
  │   ├─ SHARED HIT: Promote from shared table (HA peer)
  │   ├─ NAT REVERSE: Repair reply path from forward entry
  │   └─ MISS: Full policy + NAT + FIB evaluation
  │
  ├─ For session miss:
  │   ├─ Zone pair determination (ingress → egress zone)
  │   ├─ Policy evaluation (ordered rule match)
  │   │   └─ Deny → recycle frame, continue
  │   ├─ NAT matching (SNAT rules by zone/prefix)
  │   ├─ FIB resolution (route + neighbor + VLAN)
  │   └─ Install session (forward entry + NAT reverse index)
  │
  ├─ HA enforcement
  │   ├─ Check RG active status
  │   ├─ Watchdog timestamp freshness
  │   └─ Fabric redirect if needed
  │
  ├─ Apply NAT rewrite (incremental L3/L4 checksum)
  ├─ Build egress frame (MAC rewrite, VLAN tag)
  │
  └─ TX submission
      ├─ Same binding: in-place UMEM rewrite when possible
      └─ Cross binding: copy into target binding UMEM on the common path
```

#### Neighbor Resolution — the negative cache does not stop resolution (N1)

A `MissingNeighbor` packet buffers ONE representative per
`(egress_ifindex, next_hop)` in the per-binding `pending_neigh` map
(#1771 §2.2; same-key siblings are recycled — `pending_neigh_admission`
in `neighbor_dispatch.rs`). A hop that never resolves within the pending
timeout is negatively cached for 3 s (`neg_neigh.rs`), and subsequent
cold packets to it fast-fail at the buffer site.

**Except for an egress that can never have a neighbor (#6710).** An IPsec
`xfrmi` has no link-layer address, so `lookup_neighbor_entry` can never hit
and a LAN→tunnel packet resolves `MissingNeighbor` forever. The cache's
escape hatch is resolved-neighbor-wins — the entry is evicted the moment the
host answers — and an xfrmi has nothing to answer with, so the arm/expire
cycle would repeat for as long as the tunnel carried traffic. That is not a
3 s penalty but a permanent one: the fast-fail recycles the frame at the top
of the MissingNeighbor arm (`break 'missing_neighbor RecycleAndContinue`),
which skips the fall-through to the slow-path reinject — and that reinject is
the only way a LAN→tunnel packet reaches the kernel XFRM stack at all, since
an xfrmi gets no AF_XDP binding. `ForwardingState.lladdrless_egress`, built
from the already-shipped `InterfaceSnapshot.secure_tunnel` flag, suppresses
the ARMING for those ifindexes only. Nothing else changes: the timeout still
drops the representative packet, and the #1651 protection is untouched
everywhere else (a hop pins ≤1 `pending_neigh` entry post-#1771 §2.2, so the
cache was buying nothing here).

### NAPI bootstrap: why a bound queue can be unable to receive (#8377/#8384)

mlx5 zero-copy consumes the XSK fill ring **during RX NAPI poll**, so a bound
queue on which NAPI never runs posts no RX WQEs and cannot receive — while its
fill ring sits **full**. Three things touch that, and the relationship between
them is not what reading any one of them suggests.

**The probes.** `bootstrapNAPIQueuesLocked`
(`pkg/dataplane/userspace/process_napi.go`) sends UDP probes with varying
destination ports, so mlx5 RSS spreads them across queues and each queue sees a
real hardware RX event. Queue selection is by hash, so this is a
**coupon-collector** problem: covering `n` queues needs about
`n·(ln n + ln(1/ε))` draws, not the `2n` an older comment in that file claimed
while the code sent a hard-coded 30. With that fixed 30:

| queues | E[uncovered] | P(all covered) |
|---|---|---|
| 6 | 0.03 | 0.975 |
| 8 | 0.15 | 0.864 |
| 16 | 2.31 | **0.099** |
| 32 | 12.35 | 0.000 |

30 was generous at the **6** queues the loss cluster's mlx5 VFs expose, which is
why the shortfall has not been seen in-fleet; #8374 raised the per-interface
binding count to `min(rx, BindingQueuesPerIface)` and made 8- and 16-queue
interfaces reachable. The count is now derived — `napiProbeCount`, floored at
the historical 30 so no already-covered interface regresses, and clamped at
`BindingQueuesPerIface` because covering queues that can hold no binding buys
nothing and would make a 64-queue NIC send ~500 packets per bringup.

**The two wake paths that look like they make the probes redundant, and do
not.** `prime_fill_ring_offsets` kicks NAPI per socket at bind
(`drive_fill_prime_loop` always runs at least one iteration — pinned by
`already_primed_runs_exactly_one_iteration`, #2481), and `maybe_wake_rx`
issues `poll(POLLIN)` on every empty RX poll thereafter. It is tempting to
conclude from those that an uncovered queue self-heals. **It does not, and this
is the trap in this area** — a draft of the #8377 fix reached exactly that
conclusion and had to be withdrawn.

Three separate readings of the wake path have now inverted each other, and the
source does not settle it: `xsk_poll` forwards to `ndo_xsk_wakeup` only when
`pool->cached_need_wakeup` is set (it is seeded `XDP_WAKEUP_TX` at pool
creation, so the gate is open), but `mlx5e_xsk_wakeup` then returns 0 without
triggering NAPI when the channel NAPI is already scheduled
(`napi_if_scheduled_mark_missed`) or an XSK-TX NOP is already pending
(`MLX5E_SQ_STATE_PENDING_XSK_TX`).

**The only measurement points at the probes**, and it is in this tree's own
history:

- `ffe0b5520` — *"Known: mlx5 zero-copy fill ring consumer (frC) stays at 0
  after daemon restart despite correct XSKMAP registration. XDP_REDIRECT
  succeeds but packets are silently dropped."* Recorded **with the
  `poll(POLLIN)` wake already in the tree**.
- `e0c01ac2b` — added `SO_BUSY_POLL` on all XSK sockets because *"ndo_xsk_wakeup's
  ICOSQ NOP mechanism fails when NAPI is already scheduled from other
  sources"*, made the probes re-fire after every rebind, and observed the
  failure mode directly: *"The ARP/NDP reply for the egress next-hop may hash to
  an XSK queue that hasn't been bootstrapped yet."*

So **treat the probes as load-bearing**. Do not delete or weaken them on the
strength of a source reading that one of the wake paths "should" cover it; the
one piece of hardware evidence says otherwise. Settling it properly needs a NIC
with more than 8 RX queues bound and per-queue counters read after bootstrap —
which is also what #8377 asks for before anyone tunes the constant further.

**Three coverage holes that are NOT the coupon-collector shortfall**, found
while tracing #8377 and left for their own issues rather than folded in:

- `process_napi.go` selects the probe target from IPv4 routes and neighbours
  only (`netlink.FAMILY_V4`), and `continue`s when it finds none. An interface
  with no v4 gateway and no usable v4 neighbour — an IPv6-only segment — gets
  **zero** probes, which is a larger hole than any probe-count arithmetic.
- The 2 s debounce in `bootstrapNAPIQueuesAsyncLocked` silently dropped the
  "startup-prewarm" invocation when it landed within 2 s of "startup" — and,
  the other way round, a fixed-delay "startup" bootstrap inside 2 s of a
  prewarm that fired while some bindings were still unbound left exactly the
  late-bound queues unprobed. Closed by #18707 (below).

**When the probes fire (#18707).** Each helper generation's bootstrap fires
from the status path the first time that generation reports every
registered binding bound (`ensureXSKBoundNAPIBootstrapLocked`,
`pkg/dataplane/userspace/process.go`), not on a timer fixed at 3 s after
spawn. A probe is useful only once its queue is bound (the fill ring is primed
before bind, so the RX event is what lets NAPI consume it), so "all bound" is
the earliest moment every probe counts, which a fixed delay could only
approximate: on a crash restart the 3 s timer expired well after the sockets
were bound, and on a slow bind it could fire before them. The trigger is once
per generation and is NOT debounced, so a ctrl-enable prewarm that fired a
moment earlier (while a binding was still unbound) cannot swallow it; in a
pass that fires it, the prewarm skips its own debounced bootstrap, so the two
do not double up. The callback carries the #10436 generation fence. Rebind
paths inside a generation (`link-cycle`, `busy-xsk-wedge`) keep their own
explicit bootstraps.

**The partial-bind floor.** "All bound" never happens for a generation in
which one binding stays registered-but-unbound (an EBUSY fail-closed
shared-owner group, a queue that never binds). Ctrl still enables, because it
gates on registered+armed, and the one-shot prewarm usually fires before the
healthy queues bind. Without a floor, those bound queues would never get a
post-bind probe: a per-queue black hole that the box-wide RX liveness total
cannot see among live queues. The old 3 s spawn timer was that floor.
`ensurePartialBindNAPIBootstrapFloorLocked` keeps it: the first status pass
that sees some but not all bindings bound opens a window, and the first pass
`napiPartialBindFloor` (2 s) later fires the probes, once per generation. That
is no later than the old timer, since the first bind lands within a second of
spawn. An all-bound bootstrap retires the floor, and a binding that binds
after the floor fired still gets the all-bound bootstrap. Probing each
interface as its own bindings finish would spare healthy interfaces even that
delay. It would need a mapping from the probe path's configured names (RETH,
VLAN units) to binding ifindexes, which the probe path does not have.
- With `defer_workers` (RETH/HA bringup) the helper skips the worker spawn, so
  there are no XSK sockets at all during the probe window.

**Do not reach for a fill-ring term as the health signal either (#8384).** In
this failure the ring is **full** — primed at bind and never consumed — so both
a "fill ring is not empty" predicate and the `rx_fill_ring_empty_descs` kernel
counter read healthy in exactly the state they would be added for. That counter
increments when the driver wants a descriptor and finds none; if the driver
never runs, it stays at 0. It is a good signal for fill-ring starvation under
load and a useless one for a queue that never started. `rx_wakeups` — already
per-binding and already on the wire, though unrendered — is tempting as the
"was this queue ever kicked" signal and is **also** wrong: it counts wake
ATTEMPTS, and the whole difficulty above is that an attempt can be inert. And a
runtime liveness term does not belong in `binding.ready` regardless: forwarding admission
(`maps_sync.go`) and HA standby fitness (`manager_ha.go`) both read it as "may
I use this binding", so a term that can go false under load sheds capacity
exactly when it is needed and declares a busy node unfit to take over.

### The `bind-interface`-only secure tunnel, and why it needed a row (#7949)

The block above assumes a LAN→tunnel packet *reaches* an egress that names the
xfrmi. For one blessed config shape it did not.

#4515 accepts a secure tunnel named ONLY through `bind-interface`, with no
`set interfaces` stanza at all:

```
set security ipsec vpn v bind-interface st0.0
set security zones security-zone vpn interfaces st0.0
```

`buildInterfaceSnapshotsFrom` iterates `cfg.Interfaces.Interfaces` — the config
map this shape is absent from by definition — so the snapshot carried **no row**
for the tunnel. `populate_interfaces` (`forwarding_build/interfaces.rs`)
populates `name_to_ifindex` / `linux_to_ifindex` only for rows with
`ifindex > 0`, so `resolve_ifindex` missed on both maps, the interface-only next
hop `@st0.0` collapsed to ifindex 0, and the lookup returned **`NoRoute`**.
`NoRoute` is slow-path eligible, so on a `default-policy permit-all` box the
zero-identity frame was reinjected and the **kernel** forwarded it: no session,
no NAT, no screen, no egress zone policy. #7480's `noroute_policy_denial`
preserves the default-policy decision when the egress identity is absent; this
still permits that specific shape. A tunnel NoRoute retaining a nonzero logical
egress is instead adjudicated against that zone (#11067).

**The same tunnel written WITH a stanza (Shape A) already produced the row**, and
has since #5619, which recorded the identical transition for the other naming
bug in this area (`bind-interface st0.0 : NoRoute before -> MissingNeighbor
after`). So the fix is a **convergence of two spellings onto one behaviour**, not
a new dataplane state: `appendBindInterfaceOnlySecureTunnelRows`
(`pkg/dataplane/userspace/secure_tunnel_bind_only_7949.go`) appends a row that is
field-identical to Shape A's, and
`TestBindOnlyTunnelRowMatchesTheStanzaSpelling7949` asserts that agreement rather
than pinning either side to a literal. That is what settles the per-consumer
question #7949 asks: every consumer's disposition toward a zoned secure-tunnel
row is already shipped, reviewed behaviour, so the decision is "the two spellings
of one tunnel behave the same" rather than five independent judgements.

Four properties are load-bearing and each is pinned:

- **The row exists only alongside an authored zone.** The synthesis iterates
  `authoredZoneRefs`, so a tunnel the operator never zoned keeps today's
  behaviour exactly. An unzoned row would buy nothing in this missing-row shape:
  the tunnel lookup has no logical egress identity, so its `NoRoute` follows
  the default action. A different `NoRoute` that retains a nonzero logical
  egress is now adjudicated against that egress zone (#11067).
- **`SecureTunnel` is derived, never defaulted.** A row appended outside the
  builder loop defaults both `Tunnel` and `SecureTunnel` to `false` and escapes
  BOTH `netdevExclusionClasses` entries (`Tunnel` is stanza-derived, so it is
  false for this shape either way). The flag comes from `snapshotSecureTunnel`
  with the ref that names the row, and is true by construction: the same oracle
  (`SecureTunnelNetdevForRef`) both admits the row and sets the flag.
- **One row per device.** Both `st0` and `st0.0` can be authored as zone
  references for one tunnel, and under `bind-interface st0` both resolve to the
  netdev `st0`. Two rows on one ifindex is an egress-zone claim CONFLICT in the
  helper, which is sticky and unzones the egress for the whole ifindex.
- **`out` and `idents` grow together.** `stampEgressZones` returns early unless
  the two slices are the same length, so appending a row without its
  `egressRowIdentity` would silently disable the #6722 egress decision for the
  entire snapshot — not just for the new row.

An if_id COLLISION produces no row: `SecureTunnelNetdevForRef` refuses to name a
device because `pkg/routing/xfrm.go` creates neither, and gating on that resolver
inherits the fail-closed answer rather than re-deriving it.

**A stale claim this corrects.** #7949's R1 says a row with no zone "denies under
every policy measured, including a `from-zone any to-zone any permit` wildcard —
the tunnel goes dark", and treats that as an outage risk requiring the zone to be
authored in the same change. The first half is right — `policy.rs` gates every
rule tier, both-any included, behind `from_id != 0 && to_id != 0`. The conclusion
that this made every such flow deny was wrong: a zero egress zone reached
`state.default_action`, so `default-policy permit-all` could still forward it.
#11067 closes that fall-through for a resolved egress. Its earlier #6713
motivation was the obsolete egress-row lookup; `egress_zone_id` now reads the
unambiguous zone ledger, so a correctly configured MAC-less tunnel reaches its
actual zone and remains policy-controlled. A zero-identity NoRoute
(`egress_ifindex == 0`) with a zoned ingress adjudicates in normal Junos tier
precedence: transit exact-pair DENY/REJECT from the known ingress (deny-only),
transit `from-zone any to-zone <z>` DENY/REJECT (deny-only) merged in config
order with `to-zone any`, both-any, and `junos-global` (`Any` to-zone plus
transit to-zone-scoped DENY/REJECT, #16021/#19239), falling back to the
default-policy decision only when no eligible rule matches (egress-scoped
PERMITs never rescue it). A tunnel NoRoute retaining a logical egress uses that
zone, and a zone-0 logical egress is denied.

`pending_neigh_admission` returns one of three outcomes, each counted
separately so an operator can tell normal cold-start coalescing from an
exhaustion/attack mode (`record_pending_neigh_admission_drop`,
`neighbor_dispatch.rs`):

- **Buffer** — key absent, room available: this becomes the
  representative driving the probe/dwell clock (no drop counter).
- **DuplicateDrop** (`pending_neigh_duplicate_drops_total`) — the key is
  already pending: normal cold-start sibling coalescing (the first
  packet already drove the kernel probe).
- **CapacityDrop** (`pending_neigh_capacity_drops_total`, #2375) — a NEW
  distinct `(egress_ifindex, next_hop)` refused because the map is at
  `MAX_PENDING_NEIGH` (4096) distinct unresolved hops: distinct-hop
  neighbor exhaustion — the scan / upstream-outage failure mode. Before
  #2375 this case was silent (`CapacityDrop => {}`, counted nowhere);
  exposing it lets operators distinguish "a packet is already probing
  this destination" (duplicate) from "the worker is refusing NEW
  unresolved destinations" (capacity). The refused frame is recycled
  exactly like the duplicate case.

**Pairing contract (#1902, sibling of #1885/#1873):** an entry's
`desc`/`meta`/`decision` must all describe the SAME UMEM frame, because
`retry_pending_neigh` resumes the flow via an in-place UMEM rewrite +
TX. Admission therefore refuses (counts
`pending_neigh_decap_drops_total`, recycles) any GRE-DECAPPED packet —
its `desc` still references the un-decapped OUTER frame while
`meta`/`decision` describe the synthetic INNER frame, so a buffered
entry would retry-TX a mis-rewritten outer packet toward the inner
next-hop. Tunnel-MARKED (encap-bound) decisions are likewise excluded
(#1873 R-E: the retry cannot encapsulate, so the inner packet would TX
plaintext). In both cases the kernel probe has already fired and the
trailing decap-aware slow-path chokepoint (#1901) handles first-packet
delivery; the flow recovers normally once the neighbor resolves.

**Invariant N1 (#1771 §2.4):** while a key is negatively cached, the
shared on-demand resolver (`neighbor_resolver.rs`, #1769) continues to
issue rate-limited single-key RTM_GETNEIGH probes for it — the negative
cache drops *duplicate buffered packets*, never *resolution*. Every
fast-fail enqueues the key to the resolver; the per-key backoff window
(1 s) is strictly shorter than the negative TTL (3 s, pinned by a
compile-time assert), so at least one backoff GET fires inside every
negative window and a recovered host is re-learned instead of
blackholing in 3 s cycles. Pinned by
`invariant_n1_negative_cache_does_not_stop_resolution` (live resolver
thread) plus the admission unit tests.

Observability (#1771 §2.6, all in the status JSON → Prometheus):
`neighbor_resolver_get_backoff_attempts_total` (backoff retries — N1's
"resolution continued" signal), `neighbor_pending_keys` /
`neg_neigh_keys` (current distinct parked / negatively-cached keys,
summed per binding at the ~65 ms debug tick), and the §2.5 monitor
self-heal counters `neighbor_netlink_enobufs_total` /
`neighbor_netlink_redumps_total` / `neighbor_netlink_redump_upserts_total`
(lost-multicast detection → throttled upsert-only re-dump → entries
actually re-added).

**RFC 6583 aggregate probe containment & GC-eviction protection (#19232):**
per-key throttles alone cannot stop a permitted sender sweeping distinct
unused addresses in a connected `/64` from exhausting the kernel neighbor
table (`gc_thresh3`, Linux default 1024/family) and forcing `RTM_DELNEIGH`
evictions of active gateways. Each AF_XDP worker and the shared resolver
thread therefore own a lock-free, zero-allocation `NeighborProbeBudget`
(`neighbor_probe_budget.rs`) enforcing per-`(ifindex, family)` token-bucket
rate limits (16 burst, 16/s) and a bounded outstanding-unresolved
destination cap (32 per worker, 5 s TTL, freed immediately on resolution),
with an isolated priority bucket for precomputed route next-hops, HA fabric
peers (including unresolved `snapshot.fabrics`), and GRE/WireGuard tunnel
outer transport hops (`ForwardingState::priority_neighbor_keys`) so scans
cannot starve gateway resolution. Non-priority `CapacityDrop` packets suppress
probing, budget-denied non-priority keys skip both `neighbor_resolver` enqueue
and `pending_neigh` parking (closing multi-packet scan bypasses), and worker
refusals batch-flush once per poll tick into `neighbor_probe_budget_drops_total`
(`xpf_userspace_neighbor_probe_budget_drops_total`). On the monitor/control
side, usable-state (`NUD_STALE`/`REACHABLE`/`DELAY`/`PROBE`/`PERMANENT`) kernel
GC `RTM_DELNEIGH` evictions matching the held MAC are retained only in
`dynamic_neighbors` (never pinned in `forwarding.neighbors`) under bounded
active held-MAC verification and 30 s post-reply grace expiry
(`age_expired_gc_evicted_neighbors`), dropping immediately on `egress_link_down`,
`NUD_FAILED`/`NUD_NONE`, lladdr-less delete, or 5 s unanswered verification so
MAC changes (`M1 -> M2`) converge immediately. `cleanFailedNeighborsOnIfindexes`
bounds non-priority `NUD_FAILED` reprobe churn with a 60 s cooldown while
prioritizing gateways, HA RG-gated (`#18617`) critical gateways refresh with
bounded concurrency on the 5 s tick inside Linux's forced-GC grace window, and
`xpfd` + `etc/sysctl.d/99-xpf-neighbor.conf` raise `gc_thresh{1,2,3}` to
`1024/4096/8192` (raise-only, capture+restore).

#### AF_XDP Ring Management

Each binding manages four rings:

```
┌─────────────┐     ┌─────────────┐
│  Fill Ring   │◄────│  Free Pool  │  Userspace → Kernel
│ (empty bufs)│     │  (recycled  │  "Here are empty frames
└──────┬──────┘     │   frames)   │   for you to fill"
       │            └─────────────┘
       ▼
┌─────────────┐
│  RX Ring     │  Kernel → Userspace
│ (received)  │  "Here are received packets"
└──────┬──────┘
       │ process + rewrite
       ▼
┌─────────────┐
│  TX Ring     │  Userspace → Kernel
│ (to send)   │  "Please transmit these"
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Completion   │  Kernel → Userspace
│   Ring       │  "These TX frames are done,
└─────────────┘   you can reuse them"
```

**Frame lifecycle:**
1. Allocate UMEM frames at startup (ring_entries × 4096 bytes each)
2. Submit empty frames to fill ring
3. Kernel fills frames with received packets, posts to RX ring
4. Worker reads RX, processes, rewrites in-place or copies to TX
5. Submit to TX ring, kernel transmits
6. Completion ring returns transmitted frame offsets
7. Recycle completed frames back to fill ring

**Zero-copy vs copy mode:**
- Zero-copy: NIC DMA writes directly into UMEM. No kernel memcpy.
  Requires driver support and safe kernel-pass handling.
- Copy mode: Kernel copies packet data into UMEM. The current tree still
  contains mlx5/copy-mode mitigations and debugging around fill-ring pressure,
  so do not read "AF_XDP" as meaning "always zero-copy" on current `master`.

#### VLAN unit AF_XDP binding target: the parent-netdev SSOT (#2917)

AF_XDP binds a socket to a netdev's **hardware RX queues**. A VLAN
sub-interface (`reth0.80` → Linux netdev `ge-0-0-2.80`) is a *software*
netdev with no hardware queues of its own — its VLAN-tagged frames are
delivered on the **physical parent's** hardware queues (`ge-0-0-2`, e.g. 6
queues on an mlx5 VF) and the kernel demuxes the tag. Zero-copy AF_XDP for
a VLAN unit therefore **MUST bind the parent physical netdev**; binding the
`.80` unit netdev would fail (or fall back to copy/generic) and, in the
queue planner, collapse the per-interface `queue_count` min to the child's
lone software queue → a single worker (the #3091 ~6 Gbps regression).

This is a single contract enforced on **both** planes from one rule:

- **Rust planner** (`replan_queues` / `vlan_child_parent_netdev`,
  `userspace-dp/src/server/helpers.rs`): a VLAN child (`vlan_id != 0`, a
  non-empty `parent_linux_name` that differs from the row's own netdev) is
  deduped onto its parent — skipped when the parent is itself a candidate
  (the parent's per-queue XSKs already capture the tagged frames), else
  re-keyed onto the parent using the parent's *hardware* queue count
  (#3175). A physical interface or non-VLAN unit binds its own netdev.
- **Go control plane** (`userspaceBindTargetNetdev` →
  `UserspaceBoundLinuxInterfaces`, `pkg/dataplane/userspace/interfaces.go`):
  mirrors the same rule exactly so the D3/RSS allowlist, XDP steering, and
  shim maps all target the parent netdev the planner binds. The allowlist
  never contains a VLAN-suffixed unit netdev.

Cross-plane parity is guarded by `replan_queues_binds_vlan_unit_on_parent_netdev`
(Rust, `main_tests.rs`) and `TestUserspaceBoundLinuxInterfaces_VLANUnitBindsParent`
+ `TestUserspaceBoundLinuxInterfaces_MatchesBindTargetSSOT` (Go,
`snapshot_allowlist_test.go`). Changing one plane's rule without the other
turns these RED.

**Leaving the allowlist is a contract, not just an absence (#6801).** The
allowlist is not only a permission to bind — it is also what authorises xpf to
reshape the NIC: the D3 RSS indirection table (`pkg/daemon/rss_indirection.go`)
and interrupt coalescence (`pkg/daemon/coalescence.go`) are applied to its mlx5
members. Both reconcilers walk only the CURRENT allowlist, so until #6801 a
netdev DROPPED from it kept xpf's concentrated RSS table and its adaptive-off /
pinned-usecs coalescence — the coalescence capture was reverted only at daemon
shutdown, and the RSS table was never reverted at all. A NIC handed back to the
host stack or to another dataplane stayed limited to the old AF_XDP queue
subset.

The operator-visible contract is now symmetric: **a netdev that leaves the
userspace-dp allowlist gets its default RSS indirection table and its pre-xpf
coalescence back on the same commit** — provided that commit could derive the
allowlist (below). Withdrawal is keyed on the CONFIG signal (the userspace
dataplane being disabled), never on an empty derived list —
`UserspaceBoundLinuxInterfaces` degrades to nil on a snapshot-build error
(#2514) and on a hard xfrm-device dump failure (#12580), and treating "no
names" as "release everything" would rip the tuning off NICs the dataplane is
still forwarding on.

The two degrades differ in what the operator sees. A snapshot-build error also
fails the apply, so the commit is rejected. A hard xfrm dump failure does NOT:
the apply snapshot excludes secure tunnels by configuration ownership alone and
the commit SUCCEEDS, while RSS reshaping (and the kill-switch restore),
coalescence and this hand-back are all skipped until the next apply re-derives
the allowlist — the next commit, or the boot-time apply after a restart;
nothing retries sooner. xpfd logs a WARN naming the skipped work. Meanwhile a
NIC still on its default RSS table (first boot, newly bound, or re-enabled
after the kill switch) keeps feeding every hardware queue, and on a NIC with
more than 16 RX queues (`BindingQueuesPerIface`) the transit hashed onto queues
the planner never binds takes `drop_degraded_transit`. An interrupted xfrm dump
is incomplete evidence: known partial xfrmi names remain excluded, while the
reshape allowlist degrades to nil so an unlisted stale xfrmi cannot be granted
permission (#12710). NIC tuning resumes on the next config apply.

Mechanism, ownership records and retry-debt semantics: `pkg/daemon/README.md`,
"NIC tuning ownership + released-interface teardown (#6801)".

#### Session Table (`session.rs`)

Per-worker and shared cross-worker session hash tables using the keyed
multiply-mix hasher (`HotPathSeededState`, fast non-cryptographic hash
keyed by a per-boot secret).

> **Hot-path hash hardening (#2364, #12603, #12778, #19405).** The
> node-local hot-path hashes that key on attacker-controllable values —
> the per-worker session indices (`SessionKey`-keyed `key_to_handle` /
> `nat_reverse_index` / `forward_wire_index` / `reverse_translated_index`,
> plus the per-IP `session_limit_{src,dst}_counts`), the shared
> cross-worker session tables and indexes (`SessionManager.{synced, nat,
> forward_wire}`, `OwnerRgSessionIndex`, `SharedNatAmbiguityIndex`,
> `SharedSessionBareTupleIndex`, `SharedServedAliasIndex`,
> `SharedSessionIdIndex`, `SharedEntryKeyIndex`,
> `UnownedLocalAuthorityIndex`, `LiveServedRegistry`, and the `afxdp`
> `FastMap`/`FastSet` aliases), the flow-cache set index
> (`FlowCache::set_index`), the fabric queue hash
> (`worker::fabric_queue_hash`), and the screen SYN/ICMP/UDP-flood
> per-source/per-destination count-min sketch cell index
> (`SynRateSketch::cell_index` / `cell_index_ip_port`, #4382) — fold in a
> per-process secret seed
> (`crate::hot_hash_seed::hot_path_hash_seed`, drawn once at first use via
> the same `getrandom(2)` + CLOCK_MONOTONIC/pid/stack fallback +
> never-zero path that backs the CoS SFQ seed). The seed is:
> per-boot random (defeats offline collision construction — an off-box
> sender can no longer precompute keys that thrash one flow-cache set,
> chain a per-worker or shared session-map bucket under the global mutex,
> or pin attack flows onto one fabric worker),
> stable for the process lifetime (so a flow's set/bucket/fabric-queue is
> consistent across its life — caches/maps and fragment ordering keep
> working), and NODE-LOCAL ONLY. The seed is never part of any wire
> protocol or HA-synced structure: HA session sync transmits the explicit
> `SessionKey`, never a hash value, so peers re-bucket under their own
> seed; the fabric queue hash selects among THIS node's local fabric
> egress bindings, so the peer does not need to agree. Hashes that
> require cross-node or cross-restart determinism are therefore deliberately
> **excluded** from seeding (none of the seeded sites have that
> requirement). Per-worker `owner_rg_sessions` (keyed by `i32` RG/ifindex
> with inner sets of internally allocated `u32` handles) and small
> operator-configured zone/screen lookup maps stay on the unseeded
> `FxHasher` — neither key class is an off-box attacker surface. Cost is
> one pre-mixed seed word per hasher; no per-packet allocation.

```
SessionKey {
    addr_family: u8,     // AF_INET or AF_INET6
    protocol: u8,        // TCP=6, UDP=17, ICMP=1
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
}
    │
    ▼
SessionEntry {
    decision: SessionDecision {
        resolution: ForwardingResolution {
            disposition,     // ForwardCandidate, LocalDelivery, etc.
            egress_ifindex,
            tx_ifindex,
            neighbor_mac,
            src_mac,
            tx_vlan_id,
        },
        nat: NatDecision {
            rewrite_src,     // Option<(IpAddr, u16)>
            rewrite_dst,     // Option<(IpAddr, u16)>
        },
    },
    metadata: SessionMetadata {
        ingress_zone,
        egress_zone,
        owner_rg_id,
        is_reverse,
        synced,              // true = from HA peer
    },
    last_seen_ns: u64,
    closing: bool,           // FIN/RST received
}
```

**NAT reverse index:** A secondary index maps reply 5-tuples to their
forward session keys. When a reply packet arrives (e.g., from a SNAT'd
connection), the reverse index resolves the original session without
full table scan.

The index is a **1:N multimap** (`nat_reverse_index: reverse-key →
`SmallVec<[handle; 2]>`, #4399). NAT is not always bijective: interface-mode
SNAT with no port translation, DNAT-to-shared-backend, NAT64, and
non-bijective static NAT can map two distinct forward sessions to the SAME
external reverse tuple (the #1758 latent collision; pool-mode SNAT is immune
because PAT makes it bijective). Before #4399 the index stored one handle
per key, so a colliding install DISPLACED the earlier session — its reply
was mis-delivered to the wrong internal host, or dropped once the displacing
session closed and the key was wiped. Now both colliding handles coexist in
the bucket, `find_forward_nat_match` walks the candidates and returns the
first whose forward session reverse-maps to THIS exact reply
(validate-on-lookup), and delete removes only the closing session's handle
(the key is dropped only when its bucket empties). The common,
non-colliding case is a length-1 bucket held inline in the `SmallVec` — one
validate, zero heap — so the pool-mode-SNAT fast path is unchanged. The
`nat_reverse_key_collisions` telemetry counter (published per worker) still
bumps whenever a bucket grows past one handle, quantifying how often the
collision path is exercised.

**All three NAT session indexes are 1:N (#4438).** #4399 fixed only
`nat_reverse_index`; the other two secondary indexes — `forward_wire_index`
(forward-wire-tuple → forward handle, used by `find_forward_wire_match`) and
`reverse_translated_index` (translated/alias-tuple → reverse handle, the alias
branch of `lookup`) — still stored one handle per key and DISPLACED on the same
non-bijective collision, re-opening the exact hijack on the forward and
translated-lookup paths (interface-mode SNAT collapses the forward-wire tuple
just as it collapses the reverse-wire tuple, and DNAT-to-shared-backend / NAT64
collapse two reverse entries onto one translated tuple). #4438 makes both
multimaps with the identical discipline: a shared `NatIndexBucket =
SmallVec<[handle; 2]>`, append-not-displace on install (`nat_index_bucket_push`,
dedup on the per-packet refresh), validate-each-candidate-against-the-full-tuple
on lookup (`find_forward_wire_match_with_origin` and
`resolve_reverse_translated_handle` walk the bucket), and per-handle delete that
drops the key only when its bucket empties (`nat_index_bucket_remove`). Pool-mode
SNAT stays a length-1 inline bucket on every index (zero heap, one validate).
The `nat_reverse_key_collisions` counter now aggregates bucket-growth across all
three indexes; because one non-bijective flow-pair collides on several indexes
at once, it can bump more than once per pair — reinforcing its documented
upper-bound, not-a-pair-census character.

**The collision counter is attributed by source identity (#6751).** The
aggregate above is non-zero on a running cluster, but it cannot decide
anything on its own: it is a superset of at least three populations with three
different remedies. Two INTERNAL HOSTS racing for one source port under
interface-mode SNAT is the cross-session leak — one host's reply can reach the
other, crossing a security boundary. ONE host reusing a port across sessions
whose NAT decisions differ collides identically but cannot leak across a
boundary. The `port no-translation` / non-bijective static pairs the allocator
admits DELIBERATELY collide by construction (#6745 governs their steering row).
`nat_reverse_key_collisions_distinct_src` counts the first population only: on a
bucket that grows, it bumps when any handle already in the bucket resolves to a
session with a DIFFERENT `src_ip`. It is published per worker, aggregated into
`ProcessStatus`, and exported as
`xpf_userspace_worker_session_nat_reverse_key_collisions_distinct_src_total` and
`xpf_userspace_session_nat_reverse_key_collisions_distinct_src_total`. A
non-zero reading is the operational signal that the leak shape is actually
occurring; aggregate-non-zero with distinct-source ZERO means the collisions are
port reuse or deliberate pairs, and no remedy is owed.

Attribution runs on the FORWARD branch of `index_forward_nat_key_parts` only.
On the reverse/alias index (`reverse_translated_index`) the indexed key's
`src_ip` is the EXTERNAL SERVER, not an internal source, so counting it would
report distinct servers as distinct internal sources. Those collisions still
reach the aggregate. Cost is on the collision path only — an empty bucket
short-circuits before any comparison, so the no-collision install is unchanged.

The counter is NOT a source-NAT MODE discriminator, and that is a measured
limit rather than a preference: `NatDecision` is wire-serialized over the HA
fabric with its field shape and derive set preserved bit-for-bit, and its
equality drives both the reindex decision and whether NAT applies to a packet
at all, so a mode bit cannot be added there; threading one through
`install_with_protocol` instead reaches 120 call sites. Interface-mode and
address-only pool mode therefore remain indistinguishable in this telemetry.
Distinct-source is the axis that is both free and decisive, because the leak
shape requires two sources whatever the mode produced the shared key.

**Interface-mode SNAT reserves its translated identity (#6751).** Interface
SNAT used to preserve the source port UNCONDITIONALLY and mint no allocation,
reservation or occupancy token of any kind. Two internal hosts that picked the
same source port to the same server therefore produced ONE external five-tuple:

```
H1 10.0.0.1:5555 -> S:80  --(iface SNAT to E)-->  E:5555 -> S:80
H2 10.0.0.2:5555 -> S:80  --(iface SNAT to E)-->  E:5555 -> S:80   (same tuple)
reverse wire key for both: (S:80 -> E:5555)
```

Both forward handles sit in the 1:N bucket and BOTH validate against a reply,
because `reply_matches_forward_session` recomputes the same translated tuple for
each — the validation is a stale-index guard, not a disambiguator. The reply
carries no field that could tell them apart. So every reply for the ambiguous
tuple was un-NAT'd to whichever session installed first: H2's return traffic
delivered to H1, across the boundary the firewall exists to keep.

Admission now mints the translated identity. The mechanism is the one the
pool-mode address-only path already ships (#5269/#5336/#5341/#6041/#6226): an
occupancy token on the FULL reverse identity `(protocol, translated IP,
translated port, remote IP, remote port)` in `address_only_owners`, minted at
the decision point and freed by the EXISTING teardown (`release_flow` /
`rollback_flow` via `release_source_nat_allocation*`) — no new delete site.
What interface mode adds is the fallback pool mode cannot have: `port
no-translation` must not move the port, so pool mode denies a colliding
address-only flow as exhaustion; interface mode carries no such promise, so it
moves the LATER collider's port instead of dropping the host.

- **Preserve-first.** A flow whose reverse identity is free keeps its own
  source port and its decision leaves `rewrite_src_port` unset, so the wire is
  byte-identical to pre-#6751. Only the later collider carries `Some(port)`.
  This is an INTENTIONAL xpf semantic, not claimed Junos parity — Junos
  allocates unconditionally for interface NAT.
- **Identity, not port.** Because occupancy carries the remote endpoint and
  protocol, the same source port to two DIFFERENT servers both preserve, TCP
  and UDP on one numeric port both preserve, and a source port below 1024 is
  preserved when free (PAT candidates are drawn from 1024-65535, but
  preservation is not restricted to that range).
- **Registry.** `InterfaceNatAllocators` (`nat/iface_registry.rs`) holds ONE
  `PortAllocator` per egress ADDRESS — the granularity of the ambiguity, since
  the reverse-lookup namespace is global by address (nothing carries ingress
  interface, zone or VRF onto the reverse path; that is open #2387). It lives
  on `ForwardingState` as an `Arc` and is CARRIED across every apply from the
  build's `previous` state, exactly like the pool and NAT64 allocators.
  Rebuilding it on commit would discard the occupancy of every live session.
  Reclamation drops an allocator only when its address is absent from the new
  egress set AND it holds no live records; a cap of 256 RETAINED allocators
  fails admission closed rather than evicting live state.
- **Probe purity.** A non-first fragment (no L4 header) and the address-only
  `match_source_nat` wrapper (no tuple at all) mint NOTHING and keep their
  pre-#6751 decision.
- **Port-less protocols** (GRE/ESP/AH/OSPF, and ICMP control messages with no
  Query Identifier) have one identity per `(egress, remote)` and no port to
  move, so a genuine collision fails CLOSED — the pool-mode address-only
  contract, unchanged.
- **HA.** The synced-reserve domain scan is tri-state
  (`SyncedReserveOutcome`): a pool-owning candidate that DECLINES refuses the
  import and never falls through, while "no pool owns this address" — the
  shape interface-mode SNAT always produces (#7581) — falls through to the
  interface registry. That arm CREATES the allocator on import, so a fresh
  passive standby mirrors the active's occupied identities before its own
  first mint; without it, the first post-failover admission would preserve a
  port an imported live session already owns.
- **Telemetry.** Four additive optional status fields (#1961):
  `xpf_userspace_interface_snat_pat_collisions_total` (the #6751 shape
  occurring and being disambiguated),
  `xpf_userspace_interface_snat_identity_exhaustion_total` (fail-closed: no
  free identity for that `(egress, remote)`),
  `xpf_userspace_interface_snat_sync_identity_conflict_drops_total` (a
  peer-synced import refused because a local flow already owns the identity —
  an HA-fidelity loss, not a data-path drop, so it never inflates the
  admission counter), and
  `xpf_userspace_interface_snat_registry_cap_exhaustion_total` (fail-closed:
  no further registry state creatable — a capacity signal, not an identity
  one). Each failure mode is a separate series because each has a separate
  remedy.

Not in this increment: cross-domain overlap foreclosure with DRAIN (an
interface egress address that is ALSO a pool/NAT64 address), and the
composed-DNAT destination-PORT residual — the ownership record keys on the
effective destination IP and the RAW destination port, which is the shipped
pool-mode address-only shape, so `VIP:80` and `VIP:81` both DNAT'd to one
backend occupy two registry identities. Neither is a regression introduced
here; both are tracked on #6751.

**Protocol timeouts:**
| Protocol | Active | Closing (FIN/RST) |
|----------|--------|-------------------|
| TCP      | 300s   | 30s               |
| UDP      | 60s    | —                 |
| ICMP     | 60s    | —                 |
| OSPF     | 60s    | —                 |
| Other    | 1800s  | —                 |

#### NAT (`nat.rs`)

Stateless per-packet NAT rewrite. Session table holds the NAT decision;
the NAT module applies it:

- **SNAT (interface mode):** Rewrite source IP to egress interface address.
  Source port preserved when its translated reverse identity is free; the
  LATER colliding flow is PAT'd (#6751 — see "Interface-mode SNAT identity
  admission" below).
- **SNAT (pool mode):** Rewrite source IP to a configured source pool address
  and allocate a source port from the pool range. For an ICMP/ICMPv6 echo or
  query message the 16-bit **Query Identifier** plays the role of the L4 port
  (RFC 5508 §3.1 "ICMP Query Mappings"): the flow parser lifts it into the
  tuple `src_port` slot, so pool mode allocates a unique translated identifier
  from the same pool id space, rewrites the ICMP Identifier field, and repairs
  the ICMP checksum incrementally (`apply_nat_icmp_identifier_rewrite`,
  #4074). This lets many internal hosts pinging one target with the same id
  share a single pool address without colliding on the reverse tuple
  `(pool_addr, id)`; the reverse companion session and the reply un-NAT are
  keyed on the translated id. Whether a tuple is an ICMP query is decided by an
  authoritative "identifier present" signal threaded from the frame parser
  (`match_source_nat_result_for_tuple`'s `icmp_identifier_present` arg), NOT by
  `src_port != 0` — a SessionFlow is only built for an ICMP protocol when the
  parser matched an identifier-bearing query type, so an ICMP Query Identifier
  of **0** (a valid on-wire value, 0..=65535) is translated like any other id
  rather than misread as flowless (#4088; the earlier `src_port != 0` gate left
  id==0 colliding on `(pool_addr, 0)`). A non-identifier ICMP control/error
  message parses flowless (no SessionFlow, `icmp_identifier_present` false) and
  its L4 bytes are never rewritten. The address-only allocator supports
  decisions for port-less protocol identities, but that is not a live transit
  NAT decision by itself: flowless transit has no session carrying one.
  #10679 drops flowless packets before TX, missing-neighbor buffering, or a
  permitted NoRoute kernel-FIB reinjection whenever configured same-family NAT
  may require translation. #11066 extends the NoRoute fence to flow-backed L4
  tuples, probing each configured egress with the exact ports while avoiding
  allocator state; an untranslated NAT candidate is withheld from reinjection
  and counted separately as `nat_flowbacked_no_route_untranslated_dropped`.
  Both NoRoute probes cover every configured egress because the kernel's later
  route has no userspace-resolved egress yet. Untranslated Pref64 destinations
  retain NAT64 attribution; an already-applied NAT64 decision is translated to
  its opposite IP family before it reaches the TUN. The slow-path NAT64 builder
  preserves the ingress TTL/Hop Limit, including values <=1, leaving the kernel
  to perform the single forwarding decrement or generate Time Exceeded.
  Missing translation metadata fails closed with the distinct
  `nat64_slow_path_prepare_failed` exception reason. Raw ESP/AH non-first fragments
  retain the Stage-11/reassembly park path. With no matching NAT candidate,
  ordinary flowless forwarding and flow-backed NoRoute reinjection remain
  available.
  A genuine IPv4 **protocol 0** (HOPOPT) packet is one such port-less protocol
  and is handled correctly:
  `match_source_nat_result_for_tuple` carries the L4 protocol **out-of-band** as
  `Option<u8>`, so the synthetic "L4 tuple unknown" caller (the address-only
  `match_source_nat` wrapper) is `None` while a real HOPOPT packet is `Some(0)`
  and is distinct from it (#5687). Before that fix the value 0 doubled as the
  tuple-unknown sentinel, so a real protocol-0 flow took the synthetic
  round-robin path and minted no reverse-identity token — its reverse
  translation could not be matched. The in-map / HA-sync reverse tuple key still
  stores the real protocol as a `u8` (0 for HOPOPT), so the layout is unchanged;
  only the in-code "is this unknown?" test moved out-of-band. `port
  no-translation` preserves the
  id just as it preserves a TCP/UDP source port. By default, pool address
  selection is round-robin within the packet address family. For a flow
  carrying an address-only NAT decision, round-robin selection **probes the
  whole pool from its round-robin start**
  (`reserve_address_only_roundrobin`), mirroring the port-translating
  `allocate_translation` loop: if the chosen address's reverse identity
  `(protocol, pool_addr, preserved id, remote)` is already owned by a different
  flow for this remote, it rotates to the next pool address and mints the token
  on the FIRST free sibling, failing as exhaustion **only** when every pool
  address collides. Before #6226 the address-only branch single-probed one
  round-robin address and falsely returned exhaustion (→ drop) the moment that
  one address collided, even though a sibling address was free for the same
  remote — the shared round-robin counter is oblivious to per-remote occupancy,
  so any unrelated flow advancing it could land a later flow on an owned
  address. An `address-persistent` pool keeps its single-probe contract (the
  sticky address is intentional, not round-robin); the deterministic-CGNAT
  (#5341) branch likewise single-probes its chosen address, and has nowhere else
  to go by construction — a subscriber's block is a pure function of its
  address. The address-only PERSISTENT-NAT branch (#6041,
  `reserve_address_only_persistent`) single-probed too until **#9131**, which
  gave it the same rotation for the one case where rotating is legitimate: a
  FRESH lease on a pool with `address-persistent` OFF. The refusal is kept — it
  is the fail-CLOSED direction — for the two PINNED cases, an
  `address-persistent` pool (the address is `sticky_pool_index(src_ip)`, a pure
  function of the source) and an EXISTING lease (the address is pinned by
  `persistent-nat` for the permit scope's lifetime, and two flows sharing one
  public reverse identity are genuinely ambiguous on the return path). The
  motivating shape is a port-less protocol: for GRE(47)/ESP(50)/ICMP the
  identity degenerates to `(proto, translated_ip, 0, dst_ip, 0)`, so two tunnels
  from different subscribers to the same popular remote — a VPN concentrator, a
  cloud SASE endpoint — collided on whichever pool address they landed on, and
  the second was denied while other pool addresses sat idle. With global source
  NAT `address-persistent`, the userspace dataplane hashes the source IP with
  the keyed multiply-mix hasher under the fixed domain seed
  `STICKY_POOL_HASH_SEED` to choose a stable pool index (#14627; #2349
  replaced the prior SHA-256 selector — this is load distribution, not a
  security primitive). See `docs/userspace-dataplane-gaps.md` (Source NAT pool
  mode) for the authoritative algorithm/contract. This is sticky within the
  current pool size and order; changing either can remap existing source IPs to
  different pool addresses.
  This is intentionally documented as a userspace-only algorithm, not
  mixed-backend new-flow parity: legacy eBPF uses C-word IPv4
  modulo and IPv6 lane-XOR selection (DPDK retired #1525). Active synced sessions carry the chosen
  translated tuple, but new allocations after backend rollback may choose a
  different pool address. Pool-mode rules with missing pools, empty pools,
  invalid port ranges, malformed addresses, no address for the packet family,
  or exhausted translated tuples fail-closed at the current
  source-NAT call sites (the `session_glue::compose_outbound_source_nat`
  decision, recorded by its two callers in `poll_descriptor/mod.rs`; #19132)
  before session creation or
  forwarding, and record recent-exception reasons such as
  `source_nat_pool_missing`, `source_nat_pool_empty`,
  `source_nat_pool_invalid_port_range`, and `source_nat_pool_exhausted`.
  **A LOCAL allocation that lands on a wire identity another pool already owns
  is rolled back and refused (#6979 F6 + #8115 R1,
  `source_nat_pool_peer_address_overlap`).** The allocator issues TWO ownership
  tokens and the check asks about both: the per-address occupancy BITMAP for a
  port-translating (PAT) allocation, and the `address_only_owners`
  reverse-identity entry a `port no-translation` / port-less flow claims
  INSTEAD of a bit. #6979 F6 wired only the bitmap, which left the address-only
  route open in both directions — a peer preserving `X:P` toward a remote did
  not stop a PAT mint of `X:P` toward it, and two address-only flows in
  different pools collided whenever protocol and remote matched. The two
  sub-questions differ in precision, deliberately: the bitmap is
  REMOTE-AGNOSTIC (it means "this allocator may publish `X:P`"), so refusing on
  it can decline a flow whose remote differs, which for a PAT mint costs one
  port rotation; the address-only key carries `dst_ip`/`dst_port`, so a match
  there is an exact duplicate of the wire 5-tuple and over-rejects nothing. All
  three address-only mint arms — v4 round-robin/persistent, v6, and
  deterministic-v4 — carry the check, each bound by its own cell.
  **The HA synced reserve asks the same question, on PASS 1 only (#8115 R2).**
  Both of its arms roll back and return `Refused` — already an observable
  outcome (`SyncedImportOutcome::RejectedReserve`,
  `xpf_userspace_synced_import_reserve_refused_total`), so surfacing the
  conflict needed no new disposition. PASS 2, reached when the zone pair cannot
  be resolved, stays byte-identical: that is an HA node's entire first sync
  before any snapshot is applied, where the active's rule choice cannot be
  reproduced, and refusing there would reject every import on such a node.
  **NAT64 prefixes are members of the same index (#8115 R3).** A `Nat64Prefix`
  owns its own `port_allocator`, keyed by `(prefix_bytes, pool_v4)`, so a
  source-NAT pool sharing one of those addresses — or a second prefix over the
  same pool — is a second occupancy domain over one address; #5144 names both as
  distinct collision owners at commit. This was a registry gap, not a missing
  caller: the query worked, the domain was never added. The source-NAT index is
  built inside `parse_source_nat_rules_with_previous`, before `state.nat64`
  exists, so `wire_nat64_overlap_peers` runs as a second pass from
  `forwarding_build` once both are assigned, replacing the source-only index
  with a combined one (a strict superset) and handing it to both features. Both
  directions are closed: the NAT64 mint refuses an identity a source pool holds,
  and the source-NAT mint refuses one a prefix holds.
  **And the HA-SYNCED NAT64 import asks too, on both of its routes (#9021).**
  That arm was the one of four that never did, and this paragraph naming only
  the two MINT directions is part of why it stayed invisible: the sentence was
  true and its silence read as completeness. The refusal was not one level down
  either — `reserve_nat64_pool_port` ends at `allocator.reserve_flow`, and
  `PortAllocator` carries no `PoolAddressOwners` logic at all, so nothing on
  that path could have asked. A peer-synced import therefore reserved against
  the prefix's OWN bitmap only: with a live local source-NAT flow holding the
  identity the import succeeded, the coordinator published, and the reverse
  (1:N) index carried two live flows on one translated identity. Both routes
  needed it — the `match_ipv6_dest` narrowed arm AND the fallback pool scan,
  which is what a v4-keyed or prefix-less key takes — and the returned bool has
  to be right there, because the coordinator uses it as its ONLY refusal point
  and the worker twin discards it entirely. Two source-NAT pools whose
  addresses overlap are two independent occupancy bitmaps — the allocator key
  carries the pool NAME — so each is blind to the other's live translations and
  both would publish one `(pool address, port)` for two live flows. One
  apply-time index records every `(allocator, occupancy index)` that owns each
  SHARED pool address, and the rules that touch one hold it by `Arc`
  (`overlap_owners`); keying the counting pass by DISTINCT ALLOCATOR rather than
  by rule is what keeps it proportional to #6812's aggregate address budget;
  the `distinct` dedup and the per-rule assignment pass are bounded separately
  by the number of REAL allocators (rules whose allocator has zero occupancy
  slots are skipped, because `PortAllocator::default()` is a fresh `Arc` per
  rule and counting those made the dedup quadratic in the rule count), and
  owner counting is per distinct allocator rather than per address occurrence
  so a pool repeating one of its own members is not its own peer. Every position
  is recorded, not just the first, because `expand_pool_address` does not
  deduplicate and each vector POSITION gets its own bitmap. The check runs AFTER
  the allocation, so two workers racing on two peer allocators cannot both
  publish (at least one sees the other's bit and rolls back) — which needs a
  `SeqCst` fence between the claiming `fetch_or` and the peer read, because the
  two workers store to different bitmaps and then load the other's (the
  store-buffer litmus test, which the bitmap's `AcqRel`/`Acquire` pair does not
  forbid on its own). The fence sits after the `Option::is_none` early-out, and
  that early-out is the whole mint-path cost for every config a strict commit
  accepts, since the Go #5144 gate rejects overlapping pools at commit.
  **This covers the LOCAL PAT mint only.** The address-only path
  (`port no-translation`, port-less protocols) mints an `address_only_owners`
  token and claims no occupancy bit; the HA synced reserve calls `reserve_flow`
  on one allocator directly and never reaches the check; and NAT64 prefixes are
  their own allocators. All three remain independent domains that can still emit
  the same external tuple on a config #5144 rejects. A pool whose own configured
  members repeat one address also still self-collides — a pre-existing
  single-pool defect. The deterministic-v4 refusal costs the colliding
  subscriber its whole block rather than one port, because
  `allocate_deterministic_v4` restarts its scan at the block start.
  Per-pool `persistent-nat` lease reuse is helper-local userspace runtime
  state keyed by source tuple `(protocol, source IP, source port)` to translated
  tuple. Compatible in-process snapshot refreshes preserve it; helper restart
  does not. HA synchronization is supported: live leases are rebuilt from synced
  sessions (#7360/#8132), and idle leases are exported/imported explicitly
  (#8121).
  Idle imports and synced-session mints share the pool's
  `max_tracked_flows` lease-table cap with local mints first-come-first-served:
  after one bounded expiry-GC pressure pass, a still-full table refuses a new
  lease mint — and likewise refuses idle imports and local mints — so the cap
  bounds total table growth with shared fate across all three paths. Imported
  leases check overlapping peer PAT/address-only owners before and after claim;
  persistent address-only ownership is indexed across exact, target-host, and
  any-remote scopes, including ordinary PAT mints. A post-claim PAT conflict
  rolls back under allocator lock. Clear-fenced imports have a distinct outcome.
  capacity refusals increment `idle_lease_import_capacity_total`, exported as
  `xpf_userspace_source_nat_pool_idle_lease_import_capacity_total`.
  HA idle-lease batches carry a sender origin and durable clear generation.
  Managers persist both outbound generations and each peer's high-water mark in
  `/var/lib/xpf/persistent-nat-lease-generation.json`; a newer generation
  clears receiver leases before importing the batch, while older delayed batches
  remain rejected across daemon and helper restarts. Empty batches carry clear
  barriers, and generation-less legacy lease messages are ignored. Rust retains
  its bounded 60-second fence for session-derived/direct helper imports and
  prunes expired fences during the periodic idle/display snapshot refresh.
- **Rule-set precedence — most-specific-scope-wins (#4161, #19254).** When
  several source-NAT rule-sets overlap on a flow, selection follows Junos SRX
  lexicographic `(to-tier, from-tier)` precedence: destination (`to`) context
  dominates source (`from`) context, with **interface > zone >
  routing-instance > unscoped** on each axis (`rank = to_tier*4 + from_tier`,
  matching the 9-row Junos priority table monotonically on the 3x3 scoped
  matrix), and only THEN does within-rule-set rule order apply. This is NOT
  config-order first-match. The Rust matcher
  (`match_source_nat_result_for_tuple`, `userspace-dp/src/nat/source/match_rules.rs`)
  is a first-match loop over the published slice; precedence is achieved
  entirely on the Go side by **stable-sorting** the emitted
  `SourceNATRuleSnapshot` slice by `(to-tier, from-tier)` rank in
  `buildSourceNATSnapshotsWithFeeds` (`pkg/dataplane/userspace/nat_source.go`)
  before publishing, so "first match" == "most-specific match". One canonical
  rank definition in `pkg/config/nat_source_scope.go` (`SourceNATScopeTier`,
  `SourceNATScopeTierScoped`, `SourceNATScopeTierWire`) governs both the
  snapshot builder and the `#6812` aggregate pool budget walk
  (`sourceNATAggregateReferencedCharges`) from the six scope fields carried
  since #3096 (From/To Zone/Interface/RoutingInstance, plus the `#16604`
  explicit-default routing-instance token). Equal `(to, from)` ranks keep
  config order (stable sort), and each rule-set's rules stay contiguous, so
  rule-sets never interleave. Destination NAT and static NAT carry only a
  `from` context and apply the single-axis **interface > zone >
  routing-instance > unscoped** hierarchy (#11351).
- **Checksum update:** Incremental RFC 1624 checksum adjustment for
  IP header + TCP/UDP pseudo-header. Avoids full recomputation.

#### Policy Evaluation (`policy.rs`)

Ordered rule matching against zone pairs, address books, and applications:

```
for rule in rules:
    if rule.inactive:
        continue
    if rule.from_zone matches ingress_zone
       AND rule.to_zone matches egress_zone
       AND rule.source matches src_ip
       AND rule.destination matches dst_ip
       AND rule.application matches (proto, src_port, dst_port):
        return rule.action  // Permit or Deny
return default_deny
```

Address book entries support IPv4/IPv6 prefixes. Application matching
supports protocol + port ranges. `rule.inactive` is the policy-scheduler result
published by the Go daemon; inactive scheduled rules are skipped before any
match side effects or counters.

**Zone-pair resolution — the egress half (#6713).** `ingress_zone` and
`egress_zone` above are u16 ids resolved by
`forwarding::zone_pair_ids_for_flow_with_override`. The ingress half reads
`ForwardingState::ifindex_to_zone_id`; the egress half calls
`ForwardingState::egress_zone_id`, which is a single read of
`ForwardingState::ifindex_unambiguous_zone_id`.

*(The `EgressInterface.zone_id` arm this used to prefer went away in #6722
round 10, once `populate_egress` began sourcing that field from the same ledger:
both arms then returned the same number for every state. The paragraphs below
describe why the fallback exists and are unchanged by the collapse.)*

That fallback is load-bearing, not defensive. `forwarding_build::populate_egress`
builds an `EgressInterface` only for an interface whose link-layer address it can
resolve — the row carries `src_mac` + `bind_ifindex`, i.e. an assertion that an
Ethernet frame can be built for it and handed to an AF_XDP bind target. An IPsec
secure tunnel (`st0`, an xfrmi) is `ARPHRD_NONE` and fails that gate
unconditionally: `hardware_addr` is empty, `mac_by_ifindex[parent]` is absent
(the parent is itself a MAC-less xfrmi), and `iface.tunnel` means a Junos
`tunnel { source destination }` stanza that `st0` does not have. Reading the
to-zone from `egress` alone therefore yielded id **0** for a correctly-zoned
tunnel — and 0 is the reserved "unknown zone" sentinel that
`evaluate_policy_result_l3_aware` refuses to match ANY exact, wildcard or
`junos-global` rule against. Every LAN→tunnel packet was adjudicated as
`(lan, 0)`, no operator-authored permit could apply, and the drop was attributed
to the implicit default policy — pointing every diagnostic at the wrong place.

Scope of the fallback:

- **An ifindex is not a unit identity, so the fallback refuses to guess (#6722).**
  `pkg/dataplane/userspace/interfaces.go`'s `snapshotLinuxName` collapses a
  non-VLAN unit 0 onto its base netdev, so `st0` and `st0.0` are ONE ifindex, as
  are `ge-0/0/1` and `ge-0/0/1.0`. And `buildInterfaceZoneMap`
  (`pkg/dataplane/userspace/zones.go`) writes `out[base]` for a unit-suffixed
  zone reference, so zoning `st0.1` zones `st0` as well. `ifindex_to_zone_id` is
  therefore a per-NETDEV map: the last zoned row on that ifindex, plus the zone
  `populate_interfaces` propagates from a zoned child unit onto
  `parent_ifindex`.

  Reading it as the egress answer hands an interface a nonzero zone it was never
  configured with — and a nonzero to-zone is exactly what makes an operator's
  permit MATCH, so that direction is fail-OPEN. Three producible shapes do it:

  1. Zone only `st0.1`; the Go builder still stamps the `st0` BASE row with
     `vpnb`, and `st0.0` — which the operator deliberately left in NO zone —
     shares the base's ifindex.
  2. Two units in DIFFERENT zones on one `st0` with unit 0 unzoned. The
     `out[base]` write is first-write-wins over SORTED zone names, so unit 0's
     ifindex carries the alphabetically-first sibling's zone.
  3. StableZoneID quarantine (`zones_quarantine.go`), which blanks `Zone` on the
     interfaces of a colliding zone AFTER `buildInterfaceSnapshots` ran,
     precisely so they fail CLOSED. The base arrives unzoned beside a surviving
     zoned child, the Rust child→parent propagation re-zones the parent ifindex,
     and reading it would hand the quarantine's deliberate default-deny back the
     survivor's zone.

  So the fallback reads `ifindex_unambiguous_zone_id`, which carries an ifindex
  only when the **Go builder** decided that ifindex identifies exactly one zone
  and a row on it corroborated the name. An ifindex Go left with no answer, and
  one whose claim no row supports, are both absent, and `egress_zone_id` then
  resolves the **0 sentinel** — the pre-#6713 answer, against which no exact,
  wildcard or `junos-global` rule matches, so the default policy decides.

  Through #6722 this deliberately made the two DIRECTIONS disagree for an
  ambiguous ifindex — ingress kept attributing an arriving packet to
  `ifindex_to_zone_id` while egress answered 0 — and #6727 warned at the time
  that fixing only the egress half would be worse than leaving both alone. That
  asymmetry is now CLOSED, in two steps.

- **Ingress refuses a contested ifindex too (#8407, then #7509).** The ingress
  half is `ifindex_to_zone_id`, built in
  `userspace-dp/src/afxdp/forwarding_build/interfaces.rs`. It now declines to
  attribute a zone in exactly the cases the egress half declines:

  1. **Two zoned rows that DISAGREE about one ifindex (#8407).** Both arms that
     could guess — the same-ifindex insert (last-wins) and the child→parent
     propagation (first-wins) — refuse, and the ifindex stays unzoned for the
     REST of the walk, so a third row carrying the first zone cannot resurrect a
     guess a second row already contested.
  2. **A zoned row contradicted by an UNZONED logical UNIT on the same ifindex
     (#7509)** — shape 1 above, the reported case: `st0.1` in `vpnb`, `st0.0`
     deliberately in no zone, one base netdev.

  Case 2 needs a fact #6727 and #8407 both recorded as "not on the wire": whether
  a base row's zone was AUTHORED there or merely INHERITED from a sibling unit.
  It is on the wire — not on the row that needs it, but on that row's UNIT
  SIBLINGS. `InterfaceZoneMap` (`pkg/config/host_inbound_effective_view.go`) fans
  a BARE `security-zone <z> interfaces <ifc>` reference DOWN onto every
  configured unit and a unit-suffixed one only UP, so an authored base has unit
  rows carrying its zone and an inherited base does not. The base rows are
  byte-identical; the unit siblings are not. `UnitZoneClaim` /
  `unit_rows_admit` in `forwarding_build/interfaces.rs` read exactly that: an
  ifindex whose logical-unit rows do not unanimously name one nonzero zone takes
  no zone from a base row and none from a child→parent propagation either.

  **The refusal is scoped to ifindexes that CARRY a unit row**, which is what
  keeps #921/#3618 intact: a trunk parent whose units all have netdevs of their
  own has no unit row on its own ifindex, nothing contradicts the inheritance,
  and untagged traffic on it is still attributed to the unit's zone. That
  boundary is measured from the Go side in
  `pkg/dataplane/userspace/zone_unit_provenance_7509_test.go`
  (`TestTrunkWithNoUnitZeroPutsNoUnitRowOnTheParentIfindex_7509`, with the
  positive control that declaring unit 0 DOES put a row there).

  **The residual asymmetry, stated because it is the last one.** Ingress and
  egress now answer the same for every shape above. They still differ for two
  INTERFACES sharing one recycled ifindex that happen to AGREE on a zone: every
  row names it so ingress admits it, while `egressIdentitiesCohere`
  (`pkg/dataplane/userspace/interfaces.go`) refuses because two independent
  claimants on one device are not an authorisation whatever their rows agree on.
  That state is what
  `unzoned_interface_with_egress_row_stays_zone_zero_6713` binds after #7509 —
  it is the only remaining state in which "which map does the egress half read"
  is observable.

  **Accepted cost.** Where a unit the operator left out of every zone shares a
  device with a zoned sibling, the dataplane refuses to guess the sibling's
  zone. A FULL refusal denies transit as unattributed before the implicit
  default policy (#6682), in both default-policy postures, rather than
  adjudicating under the sibling's zone. Host-bound handling is shape-dependent:
  addressed or tunnel traffic follows the #5659 empty-zone host-inbound
  sentinel when local-target/tunnel exposure arms it (with ICMP errors/PMTUD/ND
  controls admitted and explicit per-interface overrides taking precedence),
  except narrow lifeline names, which remain admitted without that sentinel, and
  AF_XDP bind-excluded prefix-only/`lo0` names, which remain zone-gated without
  a sentinel; for ordinary, non-gated names, address-less non-tunnel traffic
  remains on the global `None => true` admit path; and a retained agreed zone is
  policy-evaluated (zone-gated). A
  contested narrow lifeline still emits the warning, but #10503 deliberately
  skips its host-inbound sentinel, so host-bound narrow-lifeline traffic remains
  admitted.

  In practice the full-refusal transit shape is untagged traffic on a mixed-zone
  trunk and unit-0 traffic on an interface-level tunnel. It is Junos parity —
  `st0.0` and `st0.1` are different units and may be in different zones or none,
  and a unit in no zone forwards nothing — and it removes a policy BYPASS: the
  sibling's zone is a policy set the operator wrote for a different interface.
  It is reported so the consequence is not silent, and the two reports are NOT
  equally effective — measured, not assumed:

  - the **runtime warning** from `forwarding_build/interfaces.rs` names the
    ifindex and the refused zone ids, one line per contested ifindex per build.
    Observed in the journal on `loss:xpf-userspace-fw0` for a second, unzoned
    unit added to `gr-0/0/0`:
    `WARNING ifindex 10 carries a logical unit the operator left out of zone
    ids [52010]`.
  - the **commit-time advisory** in
    `pkg/config/contested_trunk_zone_advisory_7509.go` names the interface and
    the units, and is produced by the real compiler
    (`TestBothZoneAdvisoriesReachTheRealCompiler7509`). It does NOT currently
    reach an operator through the remote `cli`: neither `commit` nor
    `commit check` rendered it on that box. The already-merged #8402 advisory
    behaves identically there, measured as a control in the same session, so the
    gap is in the commit RESPONSE path rather than in either advisory, and it is
    filed as #8484.

  **#11434 native VLAN resolution.** `native-vlan-id` assigns untagged VID-0
  ingress to the logical unit whose configured `vlan-id` matches the native
  VID. The Go snapshot carries that interface-level VID; the Rust builder
  installs `(parent, 0) -> native-unit-ifindex`, making the untagged unit's
  zone, routing domain, filters, and policy match tagged traffic on that unit.
  A missing or ambiguous matching unit does not fall back to the contested
  parent or explicit unit 0: VID 0 stays rejected.
  #11297's tagged-only guard remains for VID 0 when there is no explicit unit 0
  or resolvable native mapping. Ordinary untagged ports without the knob retain
  their physical fallback; other contested parent identities remain fail-closed.
  **#13979 native VLAN egress.** A native unit remains keyed by its configured
  VID for ingress identity, but forwarding emits frames through that unit
  untagged. `populate_egress` records the uniquely resolved native unit; route
  resolutions, cached sessions, reflected ICMP/PTB errors, and on-wire
  diagnostics all use wire VID 0. Reflected errors also suppress an inbound
  VLAN tag when the egress unit is native, while preserving tagged and
  priority-tag reflection on non-native interfaces. Other VLAN units retain
  their configured tag. Regression coverage includes
  `forwarding_build/tests.rs::native_vlan_native_unit_egress_is_untagged_13979`
  and `icmp_tests.rs::native_vlan_reflected_error_untags_but_other_egress_reflects_priority_13979`.


  **#12055 shim local-delivery guard.** The AF_XDP worker's tagged-only VID-0
  check runs too late for packets the XDP shim already returns to the kernel as
  firewall-local. The daemon publishes adjudicated-ingress (bit 0) and
  tagged-only VID-0 scope (bit 1) in `userspace_ingress_ifaces`. Tagged-only
  scope is attached to the bind parent only; Linux strips the VLAN header
  before generic XDP runs again on a VLAN child, where VID 0 represents the
  child's configured VLAN rather than untagged wire ingress. Before either the
  healthy or degraded shim can take a local PASS, an IP packet with VID 0 to an
  `is_local_destination` address on a tagged-only parent is dropped and counted
  as `tagged_only_local_drop`. Tagged frames received on the parent, including
  local traffic passed to its VLAN child, retain their prior behavior.


  Junos zones logical UNITS, so a gap still runs the other way: `st0.0` and
  `st0.1` cannot be given DIFFERENT zones and both forward. Closing that needs
  per-unit identity end to end — the snapshot's unit-0 ifindex collapse, both
  halves of the zone resolver, and the AF_XDP bind keying — and is tracked
  separately rather than papered over at this one read. Until then such a pair
  fails closed rather than guessing.

  The Rust child→parent zone propagation in `populate_interfaces` is
  **reachable** for a Go-produced snapshot: shape 3 above is the counterexample.
  `pkg/dataplane/userspace/zone_propagation_6722_test.go` measures all of it —
  the `out[base]` write, the unit-0 ifindex collapse, and (through the full
  `buildSnapshot`, on the lenient load path the strict commit gate rejects) the
  post-quarantine unzoned base beside a surviving zoned child — so the
  userspace-dp fixtures modelling these shapes cannot drift to a snapshot the
  builder cannot emit.
- **The egress row's `zone_id` comes from the ledger too (#6722 B1).**
  *(Historical, as of round 9.)* `egress_zone_id` then read `state.egress`
  BEFORE the fallback, and `populate_egress` writes that map **last-write-wins
  per ifindex**. While the row's own zone was the source, a zoned row emitted
  last re-armed an ifindex the ledger held ambiguous and the gate was bypassed
  entirely — the to-zone never consulted the ledger at all. Round 10 removed
  the `state.egress` arm outright; see the entry below on why it stopped being
  load-bearing. The defect and the fix are recorded here because the shape is
  what motivated the single-source rule.

  That is not confined to MAC-less interfaces. An interface-level WireGuard
  tunnel maps EVERY unit onto the base device (`TunnelNameMap`,
  `pkg/config/types.go`, whose interface-level branch explicitly admits
  WireGuard despite its empty GRE-style `source`), so `wg0`, `wg0.0` and
  `wg0.1` are one netdev and one ifindex; they carry `tunnel = true`, so
  `populate_egress`'s `src_mac` gate admits them via
  `iface.tunnel.then_some([0; 6])` and they DO get egress rows. Zone only
  `wg0.1` and transit routed out the deliberately-unzoned `wg0.0` matched
  `from-zone lan to-zone vpnb permit`.

  `populate_egress` therefore takes `zone_id` from
  `ifindex_unambiguous_zone_id` rather than from the row it is writing. That is
  still true at round 10 and is what makes the single-arm resolver sound: with
  both the resolver and `EgressInterface::zone_id` reading the same map, the
  `state.egress` arm could only ever have returned the number the remaining arm
  returns, which is why it was deleted rather than kept as a second opinion (see
  "`egress_zone_id` no longer has an `egress` arm" below). Where the rows agree
  the value is identical to the row's own zone, so an ordinary single-unit
  interface is unaffected.

- **The egress answer is decided in Go, and the helper corroborates it
  (#6722 round 10).** `stampEgressZones`
  (`pkg/dataplane/userspace/interfaces.go`) computes, per ifindex, the zone that
  ifindex egresses into, and ships it as `InterfaceSnapshot.egress_zone`.
  `populate_interfaces` reads it and adjudicates nothing.

  **The wire KEY is bound by an agreement test, not by a literal on one side
  (#7037).** Both planes spell `egress_zone` independently — Go's `json:` tag on
  `InterfaceSnapshot.EgressZone`, Rust's `#[serde(rename = "egress_zone",
  default)]` in `protocol/snapshot.rs` — and the Rust `default` is what makes a
  disagreement SILENT: an absent key does not fail to decode, it fills the empty
  String. A one-sided rename would ship a snapshot in which every interface
  resolves egress zone `""`, while both planes still agree the version is 8, so
  no version gate fires. `TestEgressZoneWireKeyLockstepWithRust_7037` parses
  `snapshot.rs` and compares it to the Go tag read by REFLECTION, asserting the
  two AGREE rather than pinning either to a literal — pinning one side encodes
  which side you trust. A consistent rename of BOTH sides passes there and is
  caught instead by `TestEgressZoneCrossesTheWireAndTheQuarantine_6722`, which
  pins the Go literal against the emitted blob. Measured: a Rust-side rename, or
  dropping the `rename` attribute altogether, reds the lockstep test and
  **nothing else** in the Go suite.

  Note what this is NOT. #7037 was filed against the version NUMBER; that premise
  is stale — reverting `ProtocolVersion` at head reds three tests, because
  #6691's pins landed after the issue was written. A fourth equality pin would be
  another copy of the same literal, and a per-feature `MinProtocolEgressZone`
  floor is ruled out by the decision recorded above in `protocol.go`: the
  acceptance question is answered in exactly ONE place
  (`ensureEgressZoneProtocolLocked`), and a second gate would be the divergent
  copy #6649 forbids.

  **Why the decision had to move.** Rounds 4 through 9 built the answer in Rust
  by polling the rows — "do all rows on this ifindex agree?" — and exempting the
  rows whose agreement or dissent was an artefact rather than an observation.
  NINE spellings of that exemption were produced across the issue's life and
  every one was holed by a config shape it had not enumerated: the raw
  `redundant-parent` string re-derived from row names; co-resident row names;
  the SET of netdevs the parent's rows occupy; and finally `snapshotLinuxName`
  of the parent's BASE row, which was holed three more times in one round (a
  multi-unit base row whose zone is fanned up from a sibling unit and votes
  against unit 0; an AUTHORED dotted name `ge-0/0/1.100` aliasing `reth1.100`;
  a WireGuard interface named as a reth member, which inherited the reth's zone
  — the one fail-OPEN of the set).

  The reason is structural. A row's `zone` is the OUTCOME of
  `buildInterfaceZoneMap`'s derivation: a unit-suffixed reference also writes
  `out[base]`, and a bare reference also writes `out[base.<unit>]` for every
  unit. By the time a row exists, "the operator zoned this identity" and "some
  other identity was zoned and this row inherited the words" are
  indistinguishable — and several identities land on ONE netdev
  (`snapshotLinuxName` collapses a non-VLAN unit 0 onto its base, a RETH onto
  its member via `ResolveReth`, and every unit of an interface-level tunnel onto
  the tunnel device). Provenance is not recoverable downstream from the outcome.
  **The enumeration was the defect, not any particular missing case.**

  So the provenance is carried instead. `authoredZoneRefs`
  (`pkg/dataplane/userspace/zones.go`) records the operator's literal
  `security-zone <z> interfaces <ref>` bindings — expanded to every identity a
  reference SPEAKS FOR, but never to one it does not. A BARE interface reference
  is fanned DOWN onto that interface's configured units, because in xpf
  `security-zone lan interfaces ge-0/0/1` MEANS "every unit of ge-0/0/1 is in
  lan": that is the semantics `buildInterfaceZoneMap` defines and the ingress
  half has always enforced, so a unit of a bare-referenced interface is authored
  rather than inheriting a sentence about somebody else. A unit-suffixed
  reference is NOT fanned UP to its base — that is the direction that
  manufactures a claim about a different identity, since the base netdev is
  shared with the sibling units the operator said nothing about.

  **The same fan-down is what routing-instance membership was missing (#9132).**
  `buildInterfaceRoutingInstances` and `buildInterfaceRouteTables` keyed a BARE
  `routing-instances <ri> interface ge-0/0/0` on the bare name alone, so it
  reached no addressed unit row and the VRF's connected prefix installed into
  `inet.0`. All three binders in `CanonicalInterfaceUnitRef`'s documented family
  now share ONE rule, `config.InterfaceUnitRefKeys`. What did NOT move into that
  helper is the zone binder's extra fan-UP (`out[base]` for a unit reference):
  it is right for zones and wrong for routing, because the base snapshot row
  inherits the kernel netdev's addresses, which are unit 0's — the same
  direction this paragraph already calls out as manufacturing a claim about a
  different identity.

  Omitting the fan-down was measured as a blackhole in its own right: a unit that
  lands on its OWN netdev (any VLAN unit, any non-zero unit) is reached by
  neither rule 2 — no reference names its row — nor rule 3, which is skipped
  because a unit row IS on that ifindex, so a bare-referenced trunk's VLAN units
  resolved the 0 sentinel on egress while the ingress half still answered the
  operator's zone. `origin/master` answered the zone in both directions.

  `stampEgressZones` resolves those bindings through the same aliasing the
  builder performs. Three rules, in order:

  1. **Contested ownership → no zone.** An ifindex carrying two or more distinct
     egress identities is one kernel device the config claims twice. That is
     legitimate for exactly one relation — a reth and the bare member port that
     names it (`egressRethMemberOf` / `egressMemberIsBarePort`) — and a fiction
     otherwise.

     ONE narrowing (`egressOneOwnerUnitsAgree`): when every identity on the
     ifindex belongs to the SAME configured interface — an interface-level
     tunnel maps every unit onto the tunnel netdev, so `gr-0/0/0.0` and
     `gr-0/0/0.1` are two identities on one device — the refusal applies only
     when they DISAGREE. If every logical-unit row on the ifindex carries the
     same authored zone there is nothing to be ambiguous about, and refusing
     costs the tunnel every transit flow it has (`origin/master` resolved it). If
     any unit row is unauthored the omission is a statement and the ifindex still
     fails closed, which is what keeps `wg0.1` zoned beside a deliberately
     unzoned `wg0.0` from adjudicating under its sibling's policy.
  2. **Authored → that zone.** Every literal binding, resolved to an ifindex by
     the row whose name it uses. Exactly one distinct zone wins; two or more is
     a real conflict about a real device and resolves to no zone.
  3. **Trunk carrier → the units' unanimous zone.** An ifindex with no authored
     binding and NO logical unit row on it is a bare tagged-parent netdev whose
     children all live on their own `<dev>.<vlan>` devices. It takes the zone its
     units unanimously name — which is what keeps the reference cluster's
     `reth0` base (ifindex 25) zoned `wan`, matching `origin/master`.
     Unanimity is over the units that actually SAY something: an unzoned unit
     and a present-but-nil unit slot (the tolerant-load / HA config-sync shape of
     #3494/#5068) are skipped rather than counted as dissent, and units naming
     DIFFERENT zones resolve no zone at all.

  Two properties hold across all three rules and are load-bearing rather than
  incidental, so each has a binder in
  `pkg/dataplane/userspace/egress_zone_identity_6722_test.go` (#6722 round 12):

  - **The two zone maps must not disagree about a UNIT reference** — and they
    CAN disagree about a base one (#7024). `authoredZoneRefs` and
    `buildInterfaceZoneMap` are built by separate code for separate consumers.
    Neither synthesizes a unit reference, so both record a `<ifd>.<unit>` from
    the operator's literal sentence and a disagreement there really is one of
    them changing its write policy or canonicalization alone.

    A BASE reference is different, and the earlier wording here — that the two
    "pick a winner the same way" — was **false**. `buildInterfaceZoneMap` fans a
    unit reference UP to its base (first write wins over sorted zone names);
    `authoredZoneRefs` deliberately does not, because it is PROVENANCE: what the
    operator literally wrote. So a bare reference in one zone plus a dotted
    reference from an alphabetically EARLIER zone naming the same interface
    yields two different answers, and both are right for their own consumer:

    ```
    set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24
    set security zones security-zone aaa interfaces ge-0/0/1.0
    set security zones security-zone zzz interfaces ge-0/0/1

    authored = map[ge-0/0/1:zzz ge-0/0/1.0:aaa]
    derived  = map[ge-0/0/1:aaa ge-0/0/1.0:aaa]
    ```

    Making them literally agree is not the fix. Fanning up in `authoredZoneRefs`
    too would DISCARD the operator's bare sentence, destroying the provenance
    that map exists to preserve; making `buildInterfaceZoneMap` stop fanning up
    would break the per-row ingress attribution it exists to derive. The maps
    SHOULD differ here; what was wrong was the claim.

    What must hold instead, and is now asserted: a base divergence is tolerated
    ONLY when the derived value is the zone of some authored unit under that
    base (i.e. the fan-up explains it), and the ifindex then resolves
    **fail-closed** — rule 2's conflict arm sees both zones and refuses, so
    `EgressZone` is `""` and nothing forwards under a zone the operator did not
    write. `TestBaseAndUnitClaimedByDifferentZonesFailsClosed_7024` pins the
    outcome, because a tolerated divergence with nothing asserting its safety
    would be the same defect one step along.

    Reachable only on the tolerant load / HA peer-sync path (#1960): strict
    `CompileConfig` rejects the doubly-claimed interface outright.
  - **Every answer must be order-stable.** Nothing here may depend on Go's
    randomized map iteration. An egress zone that varies with the map seed is a
    to-zone that changes across daemon restarts on an unchanged config, and a
    "fail closed" that holds in only some iteration orders is not failing closed.
    The fail-closed cells therefore rebuild and re-assert rather than sampling
    one order.

  Measured through the full `buildSnapshot` on `docs/ha-cluster-userspace.conf`
  (node 0 — the topology `test/incus/loss-userspace-cluster.env` points every HA
  smoke test at):

  ```
  ifindex 24: [ge-0/0/1="" reth1="lan" reth1.0="lan"]  -> egress_zone "lan" (rule 2)
  ifindex 25: [ge-0/0/2="" reth0="wan"]                -> egress_zone "wan" (rule 3)
  DefaultPolicy="deny"
  ```

  Before #6722 those ifindexes went ambiguous, collapsed the egress zone to the
  0 sentinel and — under `deny-all` — blackholed every WAN→LAN, sfmix→LAN and
  tunnel→LAN transit flow on a bondless-RETH cluster. LAN→WAN survived because
  its egress ifindex has a single identity, which is why an iperf3 smoke in the
  usual direction came back green. The INGRESS half was unaffected throughout
  (`ifindex_to_zone_id[24]` still carried `lan`); that asymmetry is the
  diagnostic tell.

- **What this makes unrepresentable, and what it does not.** There is no longer
  any per-row classification predicate on the dataplane side — no "is this row a
  projection", no exemption list, nothing for a new config shape to disagree
  with. A row's `zone` is never consulted to adjudicate. What the helper still
  does is CORROBORATE: an ifindex takes `egress_zone` only if some row on it
  literally names that zone, so a version-drifted or hostile snapshot can never
  conjure a zone no row on the ifindex named (the #2391/#2409/#2706
  helper-boundary property). An absent, unknown or uncorroborated answer
  resolves 0.

  What it does NOT make unrepresentable is the model rule itself. "A reth member
  is a bare L2 port — no logical units, no tunnel, not itself a reth" is
  imported from Junos and is irreducibly a definition. It now lives in one place,
  stated positively, and is read by both halves:
  `validateRethMemberStrict` (`pkg/config/compiler_validate_strict_reth_member.go`)
  hard-rejects a violation at commit, and `egressMemberIsBarePort` applies the
  same rule at runtime for the tolerant load / peer-sync path where that
  rejection is downgraded to a warning (#1960 no-brick). A violation admitted
  there leaves the shared device with two independent claimants, so its ifindex
  identifies no zone and fails CLOSED.

  The five rejected shapes: a member naming **itself**; a **reth** naming a
  redundant parent of its own; a member naming a parent that is **not
  configured**; a member carrying its **own logical units**; and a member
  carrying its **own tunnel**. The last two are the fail-OPEN pair — an
  independently addressed member unit, and an independently routed WireGuard
  endpoint, each silently inheriting the reth's zone.

- **The snapshot wire contract moved to version 5 (#6722 round 10).** This
  round DELETES `reth_projection` and ADDS `egress_zone`. A deletion cannot ride
  an unchanged version the way this repo's additive fields do: two binaries built
  either side of it both advertise the same number and read the same bytes
  differently, and the number that would have collided is 4 — the one master
  ships.

  The mixed pairing is not an intermediate state. Measured, feeding the v4 Go
  builder's rows to the v5 helper on `docs/ha-cluster-userspace.conf` (node 0):

  ```
  ifindex 24   egress zone 0    (origin/master and the matched v5 pair: lan)
  ifindex 25   egress zone 0    (origin/master and the matched v5 pair: wan)
  ```

  Ifindex 25 is the one that settles it — the mixed pairing loses a zone even the
  PRE-#6722 helper resolved, so it is strictly worse than either endpoint. Under
  `default-policy deny-all` that is a silent transit outage carrying a version
  both halves agree on.

  `ensureEgressZoneProtocolLocked` (`pkg/dataplane/userspace/manager_compile.go`)
  is the paired required-protocol gate. It is keyed on **equality**, not `>=`:
  the helper's own `apply_snapshot` / `bump_fib_generation` gates are
  exact-equality, so a helper NEWER than xpfd refuses our snapshot too, and a
  `> N` spelling stays green at exactly the colliding value. It takes no config —
  every snapshot carries `EgressZone`, so there is no shape to test — but it IS
  conditional on having observed a helper version, because firing on "version
  unknown" would abort every commit made while the helper is down (#1960
  no-brick). **Operator ordering: upgrade xpfd and the helper together;
  `make cluster-deploy` / `make test-deploy` already push and restart both.** A
  partial upgrade is refused loudly with the observed version and the remedy
  named.

  **What "refused" costs, corrected — this is NOT a keep-forwarding outcome.**
  An earlier revision of this section claimed the running helper keeps
  forwarding its previous-good image. Measured, it does not, and the two
  outcomes have opposite availability profiles:

  - A bump with **no** gate would leave the helper to refuse the snapshot at
    its own exact-equality check, keeping its previous-good image — available,
    but with the failure legible only as a generic apply error.
  - A bump **with** the gate, which is what this PR does, refuses in the
    control plane FIRST: `ErrEgressZoneProtocolIncompatible` is a
    required-protocol sentinel, so `disarmSnapshotProtocolFailClosedLocked`
    DISARMS the helper and the commit aborts (#2138). Transit falls to the
    kernel path — fail-CLOSED, deliberately, and consistent with every other
    member of `requiredProtocolGateSentinels`.

  `pkg/dataplane/userspace/egress_zone_failclosed_6722_test.go` measures this
  against a recording helper rather than arguing it from the call graph: the
  sentinel is returned, a `set_forwarding_state{Armed:false}` really reaches
  the helper, and NO `apply_snapshot` is sent — nothing is half-applied. A
  matched-version control proves the gate does not fence the ordinary path.

- **A deliberate behaviour change beyond the four findings: the #5832
  canonical collision (#6722 round 10).** Two interface names that merely
  CANONICALIZE onto one device (`ge-0/0/1` and `ge-0-0-1`), with a
  `redundant-parent` between them and no reth anywhere, are rejected at commit
  by `validateInterfaceNameCollisionStrict` but ADMITTED on the tolerant load /
  peer-sync path. Measured on all three trees:

  ```
  origin/master (edefb7570)   egress_zone_id(24) = 0
  PR head c9b020695           resolves `lan`        <-- fail-OPEN
  now                         egress_zone_id(24) = 0
  ```

  At the previous head the collision row is marked a projection, its empty vote
  is withheld, and the ledger resolves the zone the operator wrote on the OTHER
  name for that same device — a fail-OPEN this document previously admitted in
  passing. `egressRethMemberOf` requires the PARENT to be a `reth*`, so neither
  name is the other's member port and the device's ownership is contested. The
  net effect is a RESTORATION of master, retiring a delta an earlier round of
  this PR introduced; it is recorded here as its own change rather than as a
  side effect because the config is accepted on the tolerant path and an
  operator who has one will see the difference. Pinned by cell E4 of
  `pkg/dataplane/userspace/egress_zone_identity_6722_test.go`.

- **Both directions of the 0 sentinel, stated.** The sections above discuss the
  fail-CLOSED consequence because that is what the reference cluster runs
  (`default-policy deny-all`). Resolved zone id 0 still matches no rule in ANY
  tier — exact pair, from-any, to-any, both-any or `junos-global` — so a rule
  written for a zone pair is not an answer when the dataplane has no zone to
  adjudicate. #6682 and #11067 make unzoned transit fail closed: a zero ingress
  or a resolved zero-zone egress cannot fall through to `default-policy
  permit-all`. A base NoRoute with no logical egress identity (`egress_ifindex
  == 0`) and a zoned ingress adjudicates its eligible NoRoute tiers (#16021,
  #19239: transit exact-pair / `from-zone any to-zone <z>` / to-zone-scoped
  `junos-global` DENY/REJECT deny-only plus egress-unconstrained `to-zone any`,
  both-any, and `Any`-to-zone `junos-global` rules in normal precedence) and
  reaches the default-policy decision only when unmatched; a tunnel NoRoute with
  a nonzero logical egress uses that zone, and zone 0 is denied. The #6722 B2
  ambiguity can therefore still blackhole transit on a deny-default box through
  availability loss, but a resolved unzoned egress no longer turns a permit-all
  posture into a bypass of configured deny rules.

  **Provenance, stated so a bisect is not misled.** This ambiguity was already
  latent in the index-keyed `egress` map before #6713/#6722: on `origin/master`
  `egress_zone_id` was an `egress`-only read and `populate_egress` already
  sourced the row's own zone last-write-wins, so the WireGuard shape above
  already adjudicated `vpnb` there. #6713 did not create the defect — it added
  the fallback and routed more consumers through the same incomplete resolver,
  widening the blast radius without enforcing the invariant it stated. What the
  ledger adds is the enforcement: the gate now covers BOTH arms, so the
  pre-existing case is closed rather than merely narrowed.

- **`egress_zone_id` no longer has an `egress` arm, and the reason is worth
  recording.** Through round 9 it read `state.egress` first and fell back to the
  ledger, with a `Some(0)` short-circuit documented as load-bearing. It stopped
  being either once `populate_egress` began sourcing `EgressInterface::zone_id`
  from the SAME ledger: `egress[i].zone_id` is then the ledger's value for `i`,
  or 0 where the ledger has no entry, so both arms returned the same number for
  every state and the short-circuit could not fire on one they would have
  answered differently. Its claimed binder,
  `unzoned_interface_with_egress_row_stays_zone_zero_6713`, had gone VACUOUS
  accordingly — filtering zero before `or_else` still returned 0. The resolver is
  now a single map read, exactly equivalent for every state and with no branch
  left to mutate; the surviving binding is on the MAP it reads.

  For an ifindex that HAS an egress row the resolved to-zone is **not**
  universally bit-identical to the pre-#6713 read. It is bit-identical for every
  ifindex whose identities agree — every ordinary single-unit interface, and so
  the overwhelming majority — and it is deliberately DIFFERENT where they do
  not. `origin/master` answered whichever row `populate_egress` wrote last,
  which made the adjudicated zone a function of interface NAMING: for `ge-0/0/1`
  with unit 0 in `lan` and unit 1 in `dmz`, master answers unit 0's `lan` only
  because `ge-0/0/1.0` sorts after `ge-0/0/1`. Deciding it from the operator's
  authored bindings gives the same `lan` for a stated reason rather than a
  sorting accident.

- `egress_zone_id` is the single egress-zone resolver: policy adjudication, the
  #3651 per-zone traffic counter, the filter-log `egress_zone_id` field (both
  the flow-cache-hit path via `filter_log_egress_zone_id` and
  `forward_request`'s own independent call), and the local-origin tunnel TX
  path's `SyncedSessionEntry` zones all route through it, so the adjudicated
  zone and the logged/counted zone do not disagree.

  That holds **by enumeration of the callers, not by construction** — nothing
  prevents a new site from reading `state.egress` directly and silently
  reintroducing the #6713 split. Four sites are pinned by tests
  (`zoned_macless_unit_still_reaches_policy_6713`,
  `filter_log_egress_zone_id_reports_a_macless_tunnels_zone_6713`,
  `cached_output_filter_log_reports_the_adjudicated_zone_6722` — which drives
  the production `emit_cached_output_filter_log_tail` rather than the helper —
  and `build_live_forward_request_logs_a_macless_egress_zone_6713`). The
  zone-accounting readers (`disposition.rs`, `flow_cache_hit.rs`, the slow path)
  are **not**, so a direct `state.egress` read added there would not be caught
  by this suite. Route new consumers through the resolver.
- The MAC-less interface is still ABSENT from `state.egress`, so nothing on the
  TX path changes: `session_glue::populate_egress_resolution` still leaves
  `src_mac = None` and `tx_ifindex = egress_ifindex` for it, and the packet still
  reaches the kernel through the slow-path reinject rather than an AF_XDP TX with
  an all-zero source MAC on a link-layer-less device.

**Downstream consumers of the corrected to-zone.** Resolving a real to-zone
where the code previously saw 0 changes more than the policy verdict. All are
correct-direction — the zone the operator configured is finally the zone the
dataplane uses — but they are behavior changes on a LAN→tunnel flow and are
listed here so a bisect does not have to rediscover them. Every entry is scoped
to an **unambiguous** ifindex: an ambiguous one resolves 0, so none of these
fire for it. Note that "resolves 0" is only bit-identical to pre-#6713 for an
ambiguous ifindex with NO egress row; one that HAS an egress row previously
resolved whichever zone `populate_egress` wrote last, so for it this is a
deliberate change (see the `[Z, 0, Z]` counterexample above):

- **Source-NAT rule-set scoping** and the `MissingNeighborSeed` metadata now see
  the tunnel's zone; a rule-set scoped `to zone <vpn>` fires where it did not.
- **NPTv6 outbound translation** (`poll_descriptor::translate_outbound`, plus the
  fragment probe in `frag_assoc`) is egress-zone-scoped by #5176, so an NPTv6
  rule-set scoped to the tunnel's zone now translates LAN→tunnel traffic. This is
  a *translation* change, not only a policy change.
- **Fabric zone-encoded redirect.** The reverse companion of a LAN→tunnel
  session carries the forward session's egress zone as its `ingress_zone`, so
  when locally HA-inactive it emits a zone-stamped synthetic fabric source MAC
  where it previously emitted the real fabric MAC. The receiving side gates the
  decode on `zone_encoded_fabric_stamp_valid`, which requires `zone_to_rgs[zone]`
  to be non-empty — and `populate_zone_to_rgs` reads `state.egress`, which a
  MAC-less tunnel has no row in. For a tunnel-only zone the stamp is therefore
  rejected and the frame degrades to an ordinary unstamped fabric-ingress
  packet: wire-visible on the HA fabric, but graceful, with no drop.
- **Per-zone half-open window.** The #3527 SYN-flood `timeout` override is keyed
  on the reverse companion's `ingress_zone`, so the tunnel zone's override now
  applies where the global default used to.

**Upgrade direction.** The change is bidirectional, not permit-only. Under
`default-policy permit-all` plus an explicit `from-zone lan to-zone <vpn> ...
then deny`, the pre-#6713 build adjudicated `(lan, 0)` → default permit → traffic
flowed; it now adjudicates `(lan, vpn)` → the operator's deny matches → traffic
STOPS on upgrade. That is the configured verdict finally being honored, but it
is a live-traffic change in the deny direction.

**Malformed-address fail-closed (#3367 legacy, #3711 v3 + books).** Every
address parse path in the snapshot builder REPORTS an unparseable token and
fails the WHOLE snapshot closed rather than silently dropping it. Silent-drop is
a security fail-OPEN: a v3-shaped rule side and a book entry both use the
`from_v3_literals` factory (empty → `MatchNone`), so an all-dropped side
collapses to `MatchNone` — a `deny <malformed>` rule then matches nothing and
evaluation falls through to a later permit / default-permit. The legacy
`source_addresses` / `destination_addresses` field is reported by
`parse_legacy_address_set` → `SnapshotIntegrityError::UnrepresentableLegacyAddress`
(#3367; note the legacy empty→`MatchAny` convention makes an all-malformed
legacy list widen a deny to match-all — the inverse fail-open, same reject). The
v3 `source_literals` / `destination_literals` field is reported by
`parse_v3_literal_set` → `UnrepresentableV3Address` (#3711). The address-book
`prefixes_v4` / `prefixes_v6` arrays are parsed by `parse_book_prefix_into` →
`UnrepresentableAddressBookPrefix` (#3711), which additionally ENFORCES the
declared family (M02): a wrong-family token — e.g. an IPv6 CIDR placed in
`prefixes_v4` by a corrupt / mixed-version producer — is rejected instead of
being silently routed into the opposite family's set. The `__unsupported_address__`
sentinel preflight (`UnrepresentableAddress`, #3261) is checked FIRST, so the
more-specific "undefined book / non-literal value" diagnostic wins over the
generic malformed-literal error for the token the Go gate emits. A normal Go
snapshot only ever emits parseable, family-separated literals / `any` / family
wildcards, so these rejects guard against a corrupt / hand-built / mixed-version
HA peer-sync snapshot; the preflight keeps the previous good forwarding state.

**Legacy `any` mixed with literals stays match-all (#3947).** `parse_legacy_address_set`
now treats a bare `any` token exactly like `parse_v3_literal_set` — it sets
BOTH per-family match-all flags (`any_v4`/`any_v6` → `MatchAny`), regardless of
any literals or family-scoped wildcards present in the same list. The pre-fix
no-op arm (`"any" | "" => {}`) leaned on the legacy empty→`MatchAny` convention,
which only yields match-all when the list is otherwise EMPTY; a list MIXING
`any` with a literal (`[ any 10.0.0.0/8 ]`) DROPPED the `any` and NARROWED the
match set to just the literal. For a DENY term that narrowing is a fail-OPEN: a
deny meant to match every source (`any`) matched only the listed literal, so
traffic from other sources fell through to a later permit / default-permit. The
empty (`""`) token remains a no-op — distinct from `any` — so an otherwise-empty
list still collapses to `MatchAny` via `from_prefixes`, but a mixed
`[ "" 10.0.0.0/8 ]` keeps the literal scoping. This only bites the drift /
hand-built / mixed-version-decode legacy path; a normal Go v3 snapshot never
uses the legacy field.

**Duplicate tunnel-endpoint-id fail-closed (#5193).** `populate_tunnel_endpoints`
preflights endpoint-id uniqueness across the whole snapshot BEFORE it inserts
anything, and returns `SnapshotIntegrityError::TunnelEndpointDuplicateId` on a
repeat of a nonzero id. The function maintains two independent indexes —
`tunnel_endpoints` keyed by id and `tunnel_endpoint_by_ifindex` keyed by ifindex
— so a duplicate id used to keep only the LAST row under that id while BOTH
interfaces' ifindexes resolved to it: traffic on the losing interface
encapsulated with the winner's outer source/destination/key. Running the check
as a preflight (rather than mid-loop) is what keeps a rejected snapshot from
leaving a half-populated forwarding state behind, matching the #3713 pattern
below. The Go producer drops an id collision at build time (`usedIDs`, #1873),
so a clean commit never trips this; it is the helper-boundary backstop for a
corrupt / mixed-version peer-sync snapshot, alongside the #2410 TTL bound in the
same function. Two rows naming ONE ifindex (distinct ids) is not an integrity
failure — the first row keeps the ifindex index and the collision is logged,
rather than the later row silently overwriting it.

**Duplicate rule-identity fail-closed (#3713).** `parse_policy_state_with_counters`
preflights rule-identity uniqueness BEFORE it allocates any per-rule hit counter
or builds a `PolicyRule` entry — the FIRST validation in the function, so no
transient counter is get-or-inserted into the shared `PolicyCounterStore` for a
snapshot that is then rejected. Two failure modes are rejected:
`SnapshotIntegrityError::DuplicateRuleId` when two rules resolve to the same
stable `rule_id` (`stable_policy_rule_id` returns an explicit wire `rule_id`
verbatim, else the synthesized `from->to/name` key — an identical explicit id or
a duplicate policy name in one zone pair collides), and
`SnapshotIntegrityError::DuplicatePolicyId` when two rules carry the same
positional `policy_id`. Both alias the runtime identity: `rule_id` is the
get-or-insert key for `PolicyCounterStore::rule_hit_counter`, so a duplicate
would make two rules SHARE one `Arc<PolicyRuleCounter>` and `counter_snapshots()`
would emit two rows with the same id and the same collapsed totals (hit-count
mis-attribution); `policy_id` is the RT_FLOW / `SESSION_CLOSE` / display join key
AND the last-writer-wins value in `rule_id_to_policy_id`, so a duplicate lets an
existing session re-resolve (#3395 live-row refresh) to the WRONG policy. The Go
builder (`walkPolicyRuleSlots`) assigns each policy a distinct positional
`policy_id` (`policy_set_id * MAX_RULES_PER_POLICY + rule_index`) and a distinct
stable `rule_id` by construction, so a clean commit never trips these; they are
the helper-boundary backstop for a corrupt / hand-built / mixed-version HA
peer-sync snapshot. The `policy_id` check (M01) excludes two values: the
reserved implicit-default sentinel (`DEFAULT_POLICY_SENTINEL_ID`, `u32::MAX`),
never carried by a configured rule; and `0`, the `omitempty` wire zero-value
that is simultaneously the valid FIRST-policy id AND the "unspecified" value a
pre-`policy_id` (pre-#3056/#3057) producer or an older HA peer leaves on EVERY
rule — rejecting a duplicate `0` would fail-close a legitimate older-peer /
hand-built (all-zero) snapshot, an availability regression during a rolling
upgrade rather than the aliasing corruption this guards. A genuine collision of
two distinct rules on a real assigned (non-zero) positional `policy_id` is still
caught. Rejecting the whole snapshot mirrors `DuplicateAddressBookId` and keeps
the previous good forwarding state.

**Wildcard zone tiers (#3090).** A policy whose `from-zone` or `to-zone` is the
Junos wildcard `any` is indexed into one of three dedicated lists alongside the
exact `zone_pair_index`: **from-any** (key = concrete to-zone id), **to-any**
(key = concrete from-zone id), and **both-any** (matches every pair).
`evaluate_policy_result_with_icmp` consults them in Junos most-specific-first
precedence:

```
exact (from,to)  →  single-wildcard (from-any ∪ to-any, merged in config order)
                 →  both-any  →  junos-global  →  default policy
```

Each tier is an O(1) FxHashMap probe (or a small Vec scan only when wildcard
rules exist), so a config with no wildcard policy pays only two empty-slice
probes per cold-path evaluation — no N×N materialization of concrete pairs. A
`from-zone any to-zone junos-host` rule is enforced on the host-bound path too
(`evaluate_junos_host_policy`); `to-zone any` / `from-zone any to-zone any` are
deliberately not applied to host-bound traffic to preserve the management
lifeline guarantee. This lifted the #3018 interim commit reject. Host-bound
evaluation uses the POST-destination-translation address and port, the same tuple
transit policy is judged on (#2345, #9529); the reject reply and the deny record
stay on the wire tuple.

**Cold-path histogram slot coverage for wildcard/global policies (#3783).**
The first-packet latency histogram (#1635, sparse slot map since #3075) is
keyed at record time on the CONCRETE `(from_zone_id, to_zone_id)` a packet
traverses (`poll_descriptor::lookup_slot`), and its slot set comes from
`PolicyState::configured_zone_pairs()`. That function originally enumerated
ONLY the exact `zone_pair_index` keys, so a deployment whose only rules are
`from-zone any to-zone <z>` / `to-zone any` / `from-zone any to-zone any` or
`security policies global` produced ZERO exact pairs — the concrete pair a
packet actually took had no slot and the latency sample was silently dropped,
dark-ing the instrument for exactly the catch-all designs operators commonly
deploy. `configured_zone_pairs()` now emits two tiers: (1) the exact pairs
FIRST (they keep slot priority so a mixed config never starves a named pair),
then (2) the concrete pairs the wildcard/global scopes can match, materialized
from the snapshot's concrete-zone universe (`PolicyState::concrete_zone_ids`,
every non-zero non-reserved id in `zone_name_to_id`) constrained by each scope —
`from-zone any to-zone Z` → every `(f, Z)`; `to-zone any from-zone F` →
every `(F, t)`; both-any → the full cross-product; a `junos-global` rule → the
cross-product narrowed by its `match from-zone`/`to-zone` `GlobalZoneScope`
(#3148). The expansion is config-derived and deterministic, so both HA nodes
build the identical slot map from the identical config (the histogram counts
are per-node local telemetry scraped via status/Prometheus — not wire-synced —
but the slot LAYOUT stays symmetric). If the union exceeds the 255-slot
capacity the surplus is dropped by `ColdPathSlotMap::build` and surfaced via its
`overflow_active` flag; exact pairs are assigned first, so they win under
pressure. Since #15092 the production build path never materializes that
union: `configured_zone_pairs_bounded(COLD_PATH_ASSIGNABLE_SLOTS)` generates
the wildcard/global tier as sorted per-scope cross-product streams merged
with dedup, stops at the slot budget (plus one overflow probe), and the
build ORs the resulting `overflow` into `overflow_active` — an Any×Any
scope at 8000 zones is 64M pairs and stalled the snapshot build, while
the histogram can only ever assign 255 of them.

**Global policy zone context (#3148, #4626 M03).** A Junos global policy may
carry optional `match { from-zone [ <z> ... ]; to-zone [ <z> ... ]; }` to scope
it to a set of zone pairs (or one wildcard side) instead of every zone pair. The
scope is a zone **SET** on each side: a packet matches the global iff its
from-zone ∈ the from-set AND its to-zone ∈ the to-set. Such a rule keeps the
`junos-global` sentinel on its structural zones (so it stays classified in the
`global_indices` tier and the global config order is preserved) and carries its
context out-of-band on ADDITIVE wire fields. The singular `match_from_zone` /
`match_to_zone` keep the FIRST zone (`config.ScopeSingular`); the plural
`match_from_zones` / `match_to_zones` are AUTHORITATIVE and carry the full set.

**The singular field is a display/degradation shape, NOT a rolling-upgrade
compatibility guarantee (#5488).** #4626 added the plural fields as purely
ADDITIVE JSON while leaving `CONFIG_SNAPSHOT_PROTOCOL_VERSION` at 3 — the same
value a pre-#4626 helper advertises and accepts. That made the version handshake
say "we agree" while the two sides disagreed about what the message meant: an
old helper ignores the plural fields it does not know, reads only the singular
one, and NARROWS a global `deny` scoped `[dmz trust] -> untrust` to
`dmz -> untrust`, so trust-sourced traffic the operator denied falls through to
lower-precedence rules — a rolling-upgrade fail-OPEN. The version is now **4**
and the two constants are pinned in lockstep (see *Config-snapshot protocol
version* below).

**Corrected by #6650:** that closed the daemon<->LOCAL-helper skew only. The
sentence this replaces claimed a multi-zone scope "can never reach a reader
that would narrow it", and that was false for the CROSS-CHASSIS skew — which,
on a product whose rolling upgrade means upgrading one chassis at a time, is
the likelier of the two. See *Cross-chassis snapshot-protocol skew* below.

`parse_policy_state` prefers the plural (falling back to `[singular]`) and
resolves it at snapshot-build time into a `GlobalZoneScope` — `Any` for no
constraint, `Zones(SmallVec<[u16; 2]>)` for a set of defined zone ids
(sorted+deduped), and an unresolvable element fails the WHOLE snapshot closed
(`UnresolvableZoneReference`, #3402). An OMITTED leaf and any `"any"` element
both map to `Any` (all zones, the Junos implicit default) —
`build_global_zone_scope` short-circuits `"any"` so it can never route to a
matches-nothing scope, keeping the dataplane in agreement with the Go commit
gate (which exempts `any` and rejects a list that MIXES `any` with concrete
zones). A single-zone scope is a 1-element `Zones` set, bit-identical to the
pre-#4626 `Zone(id)` model. The reserved `junos-host` zone is direction-split as
a global match context (#3639 / #3611 Piece B): `match to-zone junos-host`
(host-INBOUND) commits and IS enforced — `evaluate_junos_host_policy_l3_aware`
consults the `global_indices` tier filtered by `global_to_zone.is_host_scope()`
(the to-set is exactly `[JUNOS_HOST_ZONE_ID]`; a to-zone list that mixes
junos-host with any other zone is rejected at commit), after the exact `from-zone
<ingress> to-zone junos-host` pair and the `from-zone any to-zone junos-host`
wildcard (a scoped global stays least-specific). `match from-zone junos-host`
(host-ORIGINATED) stays hard-rejected at commit — locally generated traffic
egresses via the kernel TX path, never the AF_XDP RX gate, so it could only ever
silently never-match (#3611 Piece A, documented not built). A multi-zone scoped
global that names a zone-local address book resolves against the GLOBAL book
(zone-local resolution is defined only for a single concrete zone — a documented
parity limitation).
The scope is checked as an extra predicate
inside the `junos-global` tier loop, **in the same tier position** shown above:
a zone-scoped global policy is NOT promoted ahead of the #3090 wildcard tiers.
Precedence example — a `from-zone any to-zone untrust` wildcard (zone-pair
tier 1) wins a `trust->untrust` flow over a conflicting `global match
from-zone trust to-zone untrust` (tier 4), because the global list is always
consulted after the zone-pair lookups (matching Junos, where the global policy
list is evaluated after the from-zone/to-zone policy set). A global policy with
no zone context keeps the historical all-zones behaviour. The Go commit gate
(`validatePolicyZoneReferencesStrict`) rejects an undefined global match zone
(downgraded to a warning on the tolerant load path); the dataplane independently
fails closed (`Unresolved` matches nothing).

This scope tier is pinned as a **cross-language SSOT regression matrix** (#4365):
the Go simulator half (which backs `show security match-policies`) is
`TestSharedMatcherGlobalScopeRegressionMatrix`
(`pkg/policymatch/global_scope_regression_4365_test.go`) and the Rust dataplane
half is `global_policy_zone_scope_tier_ordering`
(`userspace-dp/src/policy_tests.rs`, #4497 F2). The two assert the same matrix
case-for-case — both-sides-match fires the scoped global, a mismatched side
falls through to the default, empty/explicit-`any` applies to every pair, and an
exact zone-pair (Tier 1) or a both-any wildcard (Tier 3) OUTRANKS a matching
global (Tier 4) — so the operator's test output can never permit/deny
differently than the wire.

**There is no longer a deliberate divergence here, and the sentence that claimed
one was false in both halves (#9410).** It read:

> One deliberate divergence: a typo'd (undefined) scope fails closed to the
> default in the Go simulator (which runs on already-committed config) but fails
> the whole snapshot closed at build in Rust (#3402); a typo can never commit, so
> neither path ever serves it.

- *"fails closed to the default in the Go simulator"* — falling through to the
  configured default is failing **open** when that default is `permit-all`, and
  it is exactly the behaviour #3402 removed from Rust
  (`policy_tests.rs unknown_zone_pair_fails_closed`: *"under `default-policy
  permit-all` a stale `deny` became an ALLOW (fail-OPEN) … Rejecting the snapshot
  keeps the previous good state"*). The Go half of this SSOT matrix was pinning,
  on the operator-facing `show` surface, the fail-open the dataplane had already
  been fixed not to have. It was also only true for a SINGLE-element scope:
  `globalScopeSetMatches` `continue`s past an undefined element, so a
  multi-element scope kept matching its surviving siblings and returned a
  CONCRETE verdict.
- *"a typo can never commit, so neither path ever serves it"* — it cannot commit,
  but `CompileConfigLenient` downgrades the zone gate to a warning and
  `Store.Load` (boot from the persisted DB), `Store.SyncApply` (HA peer sync) and
  `cmd/xpfd/upgrade.go` all use it. A persisted config from a binary predating
  #2401/#3148, or an HA standby fed by an un-upgraded primary, is served.

#9410 gave the Go-side fail-closed mirror its zone-resolution arm
(`pkg/dataplane/userspace/policies_reject_zone_9410.go`), so both halves now
refuse an unresolvable zone reference and the matrix agrees case-for-case with no
exception. The simulator reports `ContentRejected` with a reason naming the
offending token instead of a permit/deny the helper never loaded. The mirror reads
the ZONE SNAPSHOT rather than `cfg.Security.Zones`, because
`zone_name_to_id_from_snapshot` drops a zone with id 0, an empty name, or an id at
or above the reserved floor — a config-side predicate would answer "resolvable"
for a zone the helper cannot resolve.

**Unknown-zone guard (#3110).** Zone id `0` is the reserved "unknown / no
zone" sentinel — assigned to interfaces not bound to any security zone. (The
former #2391 over-cap collapse-to-0 path is retired: #3075 made zone ids a
stable u16 name-hash and an interface naming an absent zone now fails the
snapshot closed via `InterfaceUnknownZone` rather than collapsing to 0.)
`evaluate_policy_result_with_len` evaluates zone-pair, wildcard, and
`junos-global` rules only when `from_id != 0 && to_id != 0`. A flow whose
ingress OR egress zone is unknown does not belong to any *defined* zone pair,
so it is ineligible for all those policies.

**Unzoned transit enforcement (#6682, #11067).** Being ineligible for every
rule tier is only half of safe. With `default-policy permit-all`, falling
through from an unknown zone to the implicit default can still forward transit
without a zone policy. An unzoned ingress (`from_id == 0`) returns an
unattributed `Deny`; a resolved unzoned egress (`to_id == 0`) likewise returns
an unattributed `Deny`. Neither path increments `default_counter` or a
configured policy counter. The `UNZONED_INGRESS_DENIED` and
`UNZONED_EGRESS_DENIED` atomics are in-process diagnostics only; production
visibility is the `policy=unattributed` RT_FLOW event plus aggregate
`xpf_policy_denies_total`. Exporting cause counters is tracked in #11503.

The tier gate and these denies are complementary and ordered, not redundant:
#3110 stops exact, wildcard, and global rules from matching a zone-0 flow
(deleting it lets a `from-zone any to-zone any permit` match first), while
#6682/#11067 stop the remaining default-policy fall-through. The P8 oracle adds
a global-permit case to pin that the tier walk remains skipped for a missing
egress zone.

**NoRoute without a logical egress identity.** A base NoRoute resolution has
`egress_ifindex == 0` and no egress zone to adjudicate; its dedicated
`evaluate_policy_result_l3_aware_unresolved_egress` entry point adjudicates in
normal Junos tier precedence (#16021, #19239): transit exact-pair DENY/REJECT
for the known ingress (deny-only), transit `from-zone any to-zone <z>`
DENY/REJECT (deny-only) merged in config order with egress-unconstrained
`from-zone <from> to-zone any`, `from-zone any to-zone any`, and `junos-global`
(`Any` to-zone PERMIT/DENY/REJECT plus transit to-zone-scoped DENY/REJECT,
`global_from_zone` still matching the known ingress). Egress-scoped PERMITs
stay ineligible (uncounted, never rescuing or shadowing), and only an unmatched
NoRoute flow reaches the default-policy decision so default-permit (or an
eligible egress-unconstrained permit) can still delegate that route miss to the
kernel. Tunnel resolution can remap an outer NoRoute onto a nonzero logical
egress. That shape uses the normal policy evaluator: a configured logical zone
remains policy-controlled, and a zero-zone logical egress is denied. The
distinction is identity-based, not disposition-based.

The #6713-class configured path is unaffected: the egress-zone resolver reads
the unambiguous configuration ledger rather than requiring a link-layer egress
row, so configured MAC-less tunnel units resolve to their actual zone and still
match their policy. The `junos-global` sentinel zone id (`u16::MAX`) is a
*defined* global zone, distinct from `0` (unknown), and remains available for
defined pairs.

#### Static NAT zone scoping (`nat/static_nat.rs`)

A static 1:1 rule-set may carry a `from zone <name>` scope. On inbound
translation, `match_dnat` applies it to the ingress zone. On reverse outbound
SNAT, `match_snat_with_counter_scoped` applies that same scope to the egress
zone: an egress-zone mismatch cannot use the scoped mapping. Unscoped rules
remain wildcards. When scoped and wildcard candidates coexist, the scoped
candidate is tried first. The Go compiler validates static-NAT `from-zone`
references against the defined zones at commit and warns on an undefined zone
(mirroring the source-NAT zone validation). Junos static NAT has no `to` clause.

**Pre-routing scope keys on the LOGICAL VLAN unit (#5802, security).** The
inbound DNAT / static-NAT / NPTv6 pre-routing lookups run before the FIB/zone
lookup, and their `from zone` / `from interface` / `from routing-instance`
scope is matched against the INGRESS identity — the zone name, config-interface
name, and routing-instance of the unit that received the frame. That identity
MUST be the LOGICAL VLAN unit, not the physical AF_XDP bind interface. On a
trunk the parent physical netdev carries every VLAN unit's frames (see *VLAN
unit AF_XDP binding target*), and `ifindex_to_zone_id` /
`ifindex_to_config_name` / `ifindex_to_routing_instance` are keyed by the
logical unit ifindex — the physical parent maps only to its FIRST unit. The
pre-routing site resolves the logical unit via `prerouting_ingress_scope`
(`poll_descriptor/mod.rs`, using `resolve_ingress_logical_ifindex` on the
`(bind ifindex, VLAN id)` key), the SAME identity the later zone-pair policy /
input-filter / CoS path uses (#3021). Before #5802 the scope was taken from the
raw physical `meta.ingress_ifindex`, so on a trunk whose units sit in distinct
zones / interfaces / routing-instances a packet on one unit could match another
unit's scoped NAT rule (or miss its own) — applying or skipping translation
outside the configured `from` boundary, ahead of the correct logical zone
policy (a NAT scope-escape). An untagged port has no `(parent, VLAN)` mapping,
so it resolves logical == physical and the scope is byte-identical to pre-#5802.

#### Slow Path (`slowpath.rs`)

A TUN device (`xpf-usp0`) for packets that need kernel processing:

- ICMP reject responses (policy deny with reject action)
- Packets that fail forwarding resolution
- Rate-limited: 2000 pps, 16 MB/s (prevents flooding kernel)
- Async writes via io_uring (non-blocking on worker thread)
- Bounded channel (256 depth) between enqueue and writer thread
- **TUN MTU (#2408):** the kernel creates the TUN at the default 1500 MTU.
  `slow_path_worker` programs it via `SIOCSIFMTU` (`set_if_mtu`) to the
  largest configured data-interface MTU — `ConfigSnapshot::slow_path_mtu()`,
  the max of the per-interface MTUs the control plane carries in the
  snapshot, clamped to a 1500 floor. Without this a reinjected jumbo frame
  (> 1500 bytes on a jumbo-frame topology) is silently dropped on the TUN
  egress. A failed `SIOCSIFMTU` is non-fatal: it is logged and recorded in
  `last_error`, and the TUN stays usable for frames up to its current MTU.
  - **Degraded reporting (#2471):** a failed `SIOCSIFMTU` no longer hides
    behind a bare `active = true`. `apply_mtu_status` falls the live MTU back
    to the kernel-default 1500 (`live_mtu` in the status), sets `degraded =
    true`, and records the ioctl error. The reinjector's `enqueue` then
    REFUSES any frame larger than `live_mtu` (returning
    `EnqueueOutcome::MtuExceeded`, counted in `mtu_dropped_packets` and
    `dropped_packets`/`dropped_bytes`) instead of handing it to the kernel to
    be silently dropped on TUN egress. The slow path remains usable for
    <=1500 frames, so this is degraded — not unusable — capacity. All three
    fields (`degraded`, `live_mtu`, `mtu_dropped_packets`) cross the control
    socket (Rust `protocol/control.rs` SlowPathStatus → Go
    `pkg/dataplane/userspace/protocol_status.go` SlowPathStatus, tag-matched) and
    surface in `show ... slow path` output: a `Slow path DEGRADED: true` line,
    the live MTU, and the MTU-exceeded drop counter.
  - **Day-2 reconcile (#5801):** the MTU is programmed when the worker opens
    the TUN (first apply, i.e. `apply_snapshot`'s `preserved_slow_path ==
    None` branch). Later reconciles PRESERVE the running reinjector rather
    than re-opening the device, so a config MTU change committed while the
    daemon is running would leave the live TUN at its startup ceiling — the
    accepted snapshot then advertises a jumbo MTU while reinjected frames
    above the old ceiling drop persistently (`MtuExceeded`) until restart.
    The reconcile path now CONVERGES the live TUN instead of only warning:
    when `snapshot.slow_path_mtu()` differs from the preserved reinjector's
    live MTU, `apply_snapshot` calls `reconcile_preserved_slow_path_mtu`,
    which invokes `SlowPathReinjector::reconcile_mtu` to reprogram the live
    device via `SIOCSIFMTU` and update the reinjector's `mtu()`, `live_mtu`,
    and enqueue admission together. First-boot jumbo configs remain covered by
    the creation branch. The `SIOCSIFMTU` seam is injected into
    `apply_snapshot` (production passes `set_if_mtu`) so the wiring — that the
    apply CALL SITE actually reprograms a preserved reinjector on an MTU delta
    — is unit-testable without a privileged ioctl (#6097).
    - **Trigger compares `live_mtu`, not `mtu()` (#6097):** the reconcile fires
      on `desired_mtu != slow_path.status().live_mtu`, i.e. against the MTU the
      TUN is ACTUALLY programmed with. Using `mtu()` (the creation-desired
      value) instead would miss a STARTUP-`SIOCSIFMTU`-failure state, where the
      worker records `mtu()` at the creation jumbo value (e.g. 9000) while
      `live_mtu` fell back to 1500 and `degraded` is set: a day-2 reconcile
      whose desired still equals the creation MTU would then see
      `desired == mtu()` and SKIP forever, so a transient startup failure would
      never self-heal via reconcile (only on a config CHANGE or an xpfd
      restart). Comparing against `live_mtu` makes such a degraded live TUN
      retry the program on the next reconcile.
    - **Dedup / no ioctl storm:** the reconcile is deduped per distinct desired
      value (`last_slow_path_mtu_reconciled`; renamed from
      `last_slow_path_mtu_warned` since it now records reconcile ATTEMPTS, not
      warnings) so a steady-state reconcile loop over an unchanged snapshot does
      not re-issue the ioctl every tick. This dedup is what bounds the
      `live_mtu` trigger: when a program PERSISTENTLY fails, `live_mtu` never
      converges to `desired`, so the `desired != live_mtu` guard alone would
      retry every reconcile — the `desired == last_slow_path_mtu_reconciled`
      short-circuit holds the attempt to once per distinct desired value; the
      next DISTINCT desired retries. A failed `SIOCSIFMTU` on reconcile is
      non-fatal and, unlike the creation path, KEEPS the current live MTU
      (`SharedStatus::reprogram_mtu_status`; the running TUN retains whatever it
      was last programmed with rather than resetting to 1500), marks the path
      DEGRADED, and records the error — so `mtu()`, `live_mtu`, degraded state,
      and admission stay in agreement after every reconcile.
- **Reverse-path filter (#2378):** reinjected IPv4 replies arrive on the
  TUN but their reverse route still points at the real egress interface,
  so `open_tun` writes `conf/<dev>/rp_filter=0`. The kernel, however, uses
  the **maximum** of `conf/all/rp_filter` and `conf/<dev>/rp_filter`, so a
  non-zero `net.ipv4.conf.all.rp_filter` (strict=1 / loose=2 — a common
  Debian/Ubuntu default) overrides the per-device 0 and silently drops
  every reinjected IPv4 packet. The helper does NOT own host-global
  sysctls, so it does NOT mutate `conf/all/rp_filter`; instead `open_tun`
  reads `conf/all/rp_filter` once at bringup and emits a loud `xpf-ha:`
  warning (`rp_filter_all_warning`) when it is non-zero, instructing the
  operator to `sysctl -w net.ipv4.conf.all.rp_filter=0`. The Go reload
  path (`networkd.restoreSlowPathRPFilter`) re-asserts the per-device 0
  after a `networkctl reload` and mirrors the same `conf/all` warning
  (`warnIfAllRPFilterOverrides`). Both checks are bringup/reload-only,
  never per-packet.

### 3. Go Manager (`pkg/dataplane/userspace/manager.go`)

The Go side manages the Rust process lifecycle and feeds it configuration.

#### Snapshot Protocol

On every config commit, route change, or HA state transition, the
manager builds a `ConfigSnapshot` and sends it to the Rust process:

```
ConfigSnapshot {
    zones:           [{name, interfaces}]
    interfaces:      [{ifindex, name, mac, addresses, vlan_id, zone}]
    fabrics:         [{ifindex, name, mac, peer_mac, fib_ifindex}]
    neighbors:       [{ifindex, ip, mac}]
    routes:          [{prefix, next_hop, ifindex, table}]
    policies:        [{rule_id, from_zone, to_zone, src/dst, apps, action,
                       scheduler_name, inactive}]
    source_nat_rules:[{from_zone, to_zone, src/dst, interface/pool metadata}]
    static_nat_rules:[{name, from_zone, external_ip, internal_ip}]
    flow:            {allow_dns_reply, allow_embedded_icmp}
    # NAT address fields (static_nat external_ip/internal_ip and the NAT64
    # source-pool addresses) may arrive in canonical Junos host form carrying
    # a /32 (or /128) mask — the Go compiler keeps the prefix from
    # `match destination-address X/32` / `then static-nat prefix Y/32` and
    # address-range expansion stamps /32 on every produced pool IP. These are
    # exact host IPs, so the Rust parse strips the mask before IpAddr parsing
    # (mirroring the SNAT-pool idiom in nat/source.rs). Pre-#2122/#2123 the
    # bare IpAddr::from_str rejected the mask and silently dropped the rule /
    # pool entry (no translation, external IP not even recognized).
    map_pins:        {xsk_map, heartbeat_map, sessions_map}
    ha_groups:       [{rg_id, active, watchdog_ts}]
}
```

**Live interface-link refresh (#11530).** Apply-time link revalidation keeps a
new snapshot from carrying stale ifindexes, but a later RTNL `NEWLINK` or
`DELLINK` can still change an active interface row. The daemon's always-on link
subscription queues only exact Linux names backing retained desired-config
base/unit identities or authored bind-only secure-tunnel rows, and a single
worker debounces the event burst before taking the normal apply semaphore. The
manager then rebuilds interface rows from the active desired config and current
kernel link state, revalidates immediately before publication, and fences
callbacks carrying a superseded config.
A delete therefore publishes the missing row without losing the configured
identity needed to restore it on a same-name recreation. Identical rebuilt
snapshots are skipped; after a successful interface-row publication, the FIB
generation is bumped under the same apply serialization. A failed publication
or FIB bump stays owed for a bounded retry, and a successful RTNL
resubscription queues a config-scoped refresh to cover events lost while the
socket was down.

The worker acquires `applySem` with the run context while preserving the
background-apply shutdown/bootstrap fences. Cancellation during a queued
acquire lets the worker join without releasing another apply's permit and does
not clear refresh debt as though a publication had succeeded. Failures remain
visible through the control-plane
`xpf_interface_link_snapshot_refresh_pending` gauge until a later worker pass
publishes current link state and confirms its FIB-generation bump.

**Route-snapshot construction invariants (`buildRouteSnapshots`,
`pkg/dataplane/userspace/routes.go`).** The builder derives the `routes`
section from config statics, connected prefixes, and the kernel ip-rule
mirror (rib-group / next-table leaks), then folds the ip-monitoring
overlay. Four correctness invariants (#3770/#3772):

- **Dedupe by full identity.** The per-route dedupe key is
  `Table|Family|Destination|NextHops|NextTable|Discard|Preference`. A
  discard (blackhole) route and a normal route to the same prefix are
  DISTINCT decisions, and two routes differing only in preference (a
  static next-table route vs. its preference-0 ip-rule mirror) must both
  reach the Rust FIB so `sort_routes` (`fib.rs`) can apply its
  preference tie-break. Omitting Discard/Preference from the key
  (pre-#3770) silently dropped one of a colliding pair.
- **Deterministic emission order.** The final sort is `SliceStable` over
  a TOTAL order — Table, Family, Destination, then NextHops, NextTable,
  Discard, Preference. Once same-prefix routes coexist, a partial
  comparator + unstable sort let their order track non-deterministic
  build inputs (map iteration, kernel ip-rule order), churning the
  snapshot hash and re-installing the FIB for an unchanged config.
- **ip-rule read is fail-closed.** A `netlink.RuleList` failure is
  SURFACED as a build error (not swallowed), so the apply path retains
  the prior dataplane state instead of shipping a partial snapshot that
  drops every route-leak route for that family while the kernel/FRR leak
  path stays up. This mirrors #3731's surface-don't-swallow contract on
  the RuleAdd (write) side.
- **Overlay carries Static/1.** The ip-monitoring overlay route is
  emitted at route preference 1 (the documented `Static/1`,
  `PreferredRoute` contract in `pkg/config/types_system.go`), matching
  the FRR managed-section distance-1 render. An unparseable overlay
  destination is skipped (`canonicalRoutePrefix` returns `""`) rather
  than injected verbatim as a garbage FIB prefix.
- **ip-rule leak `NextTable` is family-specific (#3768 H6).** Each
  synthetic ip-rule leak snapshot targets the routing-instance table for
  the RULE's address family: an IPv4 leak points at `<inst>.inet.0`, an
  IPv6 leak at `<inst>.inet6.0`. The builder keys the table-id map on the
  bare instance name and derives the family suffix inside the AF_INET /
  AF_INET6 loop. The pre-#3768 emitter baked `<inst>.inet.0` once and
  reused it for the v6 pass, so an IPv6 leak targeted the instance's IPv4
  table; the Rust FIB keys `routes_v6` by `canonical_route_table(table,
  true) = "<inst>.inet6.0"`, so the v6 next-table recursion missed and
  the leaked IPv6 route blackholed. Defense-in-depth: the Rust recursion
  also `canonical_route_table`s the next-table name for the current
  family before lookup, and a per-resolution visited-table set rejects an
  A→B→A cross-table next-table cycle (formerly only a direct self-loop
  was caught, so a two-table cycle burned to `MAX_NEXT_TABLE_DEPTH`)
  (#3768 M5+M6, `userspace-dp/src/afxdp/forwarding/mod.rs`).

**Deterministic emission applies to EVERY map-backed snapshot builder, not
just routes (#3962).** Any builder that ranges a Go `map` and appends the
result into a `ConfigSnapshot` slice must iterate the map in a stable order,
because that slice is serialized into the JSON that `snapshotContentHash`
(`builder.go`) hashes for the duplicate-publish dedup. Go map iteration order
is randomized per run, so ranging `cfg.Security.Zones` (a
`map[string]*ZoneConfig`) directly produces a different wire byte order every
build for an UNCHANGED config — the hash differs, the reconcile never skips,
and the dataplane re-applies the config on every reconcile (needless
control-socket + dataplane work; a screen re-apply can also re-arm SYN-cookie
state). `buildScreenSnapshots` and its siblings `buildScreenMissingProfileRefs` and
`buildScreenInertProfileRefs` (`screens.go`, feeding `Screens` /
`ScreenMissingProfiles` / `ScreenInertProfiles`) now collect the
zone names, `sort.Strings` them, and range in sorted order — matching the
long-standing pattern in `buildZoneSnapshots` (`zones.go`). The
zone-host-inbound builders already sorted, and the SYN-cookie key no longer
reads zone names at all (#9740); the NAT / tunnel / neighbor
builders range config SLICES (already ordered), so they were never affected.

**The same hash is the apply_snapshot content identity (#9520).**
`requestApplySnapshotPreparedLocked` stamps `snapshotContentHash` onto every
`apply_snapshot` as `ConfigSnapshot.ContentDigest`, and the helper refuses an
apply that reuses its installed generation with a different or empty digest. A
republish retried after a timeout-but-landed apply rebuilds its content, and new
content under the landed generation would leave that generation's flow-cache
entries and session policy stamps fresh. The refusal carries
`SNAPSHOT_CONTENT_CONFLICT_PREFIX`; Go reads it as proof the helper holds that
generation and republishes once on the next one (mechanism:
`docs/flow-cache-simplification.md`). This raises the cost of a
non-deterministic builder: two builds of unchanged content now look like
different content at one generation, so a retry costs a round trip on a fresh
generation instead of only a redundant publish. And after an apply whose outcome
is unknown, the hash stops describing the helper at all: the overlay dedup and
`syncSnapshotLocked`'s dedup and generation-only catch-up stand down until an
apply succeeds (`recordApplySnapshotOutcomeLocked`).

**A partial update's outcome can be unknown too (#9684).** `update_neighbors`
and `update_fabrics` write their section into `m.lastSnapshot` only after a
successful round trip, and a lost response can follow an applied update. Four
publishes start from `m.lastSnapshot`: the scheduler and overlay republishes,
the #5134 worker-arm re-apply and `syncSnapshotLocked`'s deferred publish. Any
of them would re-send the old section, and `apply_snapshot` replaces the
helper's manager-neighbor keys and fabric rows wholesale, rolling it back.
- Go marks the section unknown on any failure except an in-band refusal.
- Each of those publishes re-samples a marked section with the builder the
  partial update uses, instead of inheriting it.
- A partial update whose response proves it applied unmarks the section. For
  `update_neighbors` that means an ACK of exactly the generation sent; an ACK
  above it is a fence (#9696). A successful apply of a re-sampled copy also
  unmarks it.
- Compile builds its snapshot outside the manager lock, so a partial update can
  run between its build and its publish. The build's older sample would roll
  back that update, whether its response was lost or it landed.
  - A partial-update epoch advances on every `update_neighbors` /
    `update_fabrics` request, and on every re-sample into another publish, which
    can send newer content and clear a mark Compile saw. Compile reads the epoch
    before its build.
  - Under the lock, Compile re-samples both sections if the epoch moved, and
    otherwise only the marked ones. It unmarks what it re-sampled once its
    publish lands.
  - The kernel is therefore sampled under the lock only when one of those ran in
    that window.
- While a section is marked, the shortcuts that infer the helper's content from
  `m.lastSnapshot` stand down: the partial updates' neighbor equality check, the
  overlay content-hash dedup, and `syncSnapshotLocked`'s generation catch-up and
  hash dedup.
- A fabric re-sample takes every field of the fresh row except the plan half,
  which stays the published snapshot's: the parent interface and netdev, the
  netdev's ifindex and queue count, and the device verdict. Both planes' binding
  plan keys and the classifier maps read that half, so no re-sample moves the
  binding plan. The rest, including the overlay netdev the helper recognises
  fabric ingress by, comes from the sample. The helper also uses the parent
  ifindex as live forwarding identity, so a lost `update_fabrics` that moved it
  (a re-created parent netdev) is still rolled back by a republish, as before.
  That `update_fabrics` carries plan fields at all is #9803. A test classifies every
  `FabricSnapshot` field, so a new field has to be placed in one half or the
  other.
- `syncSnapshotLocked` re-samples only after its XSK-startup plan gate passes,
  so a deferred tick samples nothing.

Nothing is held and no round trip is added (`partial_update_outcome_9684.go`).

**Dynamic-address feed overlay (#2049).** The snapshot's address books carry
the live `security dynamic-address` feed prefixes, not just the static
`security address-book`. The daemon joins each `address-name ... profile
feed-name` binding to the feed manager's current last-good snapshot
(`feeds.Manager.SnapshotForBindings`) and hands the result into the manager
via `SetFeedSnapshots` (mirroring the ip-monitoring `SetRouteOverlay`) at the
top of `applyConfigLocked`. `buildAddressBookTableWithFeeds`
(`policies.go`) then merges those CIDRs into the named book's content bucket
*before* ID assignment, so the feed-backed name emits an `AddressBookSnapshot`
row and `nameToID[name]` is populated — which lets `classifyPolicyAddresses`
route a referencing policy/NAT token into `source_book_ids` /
`destination_book_ids` instead of dropping it to a no-match literal. Because
the overlay lands in the hashed `AddressBooks` rows, a feed refresh (the
manager's `onUpdate` re-runs `applyConfig` against the *same* typed config)
shifts `snapshotContentHash` and the duplicate-publish gate republishes; an
identical refresh produces an identical hash and is correctly skipped. Per the
#2050 fail-safe, a fetch failure retains the last-good prefixes
indefinitely by default, so an enforced feed is normally never empty after its
first fetch; the only empty windows are the bounded startup-before-first-fetch
case and an explicit operator `hold-interval` drop (an empty book matches
nothing — fail-closed for an allowlist, the operator-opted fail-open for a
denylist).

**Classifier-map publish is a fail-closed transaction (#4959).** The manager
keeps a `snapshotBindingPlanKey` (`maps_sync.go`) over the worker/ring/
interface-binding/fabric plan. When a commit does NOT change that key — the
common **address-only** commit that edits a local address or an interface-NAT
address — `Compile` takes the lightweight `samePlanRefresh` path: it rewrites
the ingress / local-address / interface-NAT classifier BPF maps **in place**
(`syncUserspaceClassifierMapsFailClosedLocked`) rather than re-bootstrapping the
helper, then publishes the new `apply_snapshot`. The XDP shim reads those
classifier maps live (kernel-pass vs XSK-redirect, local-vs-interface-NAT
ownership) while `ctrl.Enabled == 1`. If the publish then fails, the
freshly-mutated maps can be a generation *ahead* of the snapshot the helper is
actually enforcing while the shim is still enabled: a fail-**open**
classifier/snapshot mismatch (wrong kernel delivery / wrong XSK steering). The
publish therefore routes through `publishPreparedSnapshotFailClosedLocked` with the
`samePlanRefresh` flag.

**#7468 splits that response by error class, and the reason is a claim this
paragraph used to make.** It said the helper "keeps enforcing the previous-good
snapshot" on "a helper-side validation failure, **or any transport error**".
The second half is false: `controlRoundtripDeadline`
(`process_control.go`) exists because a fixed 3s deadline once *"reported the
apply FAILED while the dataplane had applied it live"*. On a transport failure
the helper's state is unknown and it may be enforcing the NEW snapshot. The
uniform ctrl-disable was correct precisely because it never depended on that
sentence — but it also cost a full transit outage on every rejected policy
update.

- **In-band refusal** (`errHelperRejected` — the helper decoded the request, ran
  its non-mutating integrity preflight and answered `{"ok":false}`): this is the
  only class that proves the request changed nothing in the helper. It does not
  prove the helper holds `m.lastSnapshot`: after a republish whose response was
  lost, it holds that republish (#9520). Rolling back is safe for a separate
  reason, an invariant of the republish paths: each copies `m.lastSnapshot`'s
  classifier plan and changes only routes, scheduler bits or `DeferWorkers`.
  #9684's re-sampled sections do not change it either: neighbors are not part of
  the plan, and a fabric re-sample keeps each row's plan half (the parent
  interface and netdev, the netdev's ifindex and queue count, and the device
  verdict) and refreshes every other field (`refreshFabricRowsKeepingPlan`). A
  plan-half change needs the full apply that re-derives the plan; #9803 is
  `update_fabrics` storing one without it. The
  classifier maps are rolled **back** to
  `m.lastSnapshot`
  (`retainPreviousClassifierPlanLocked`), which restores the exact plan the
  retained snapshot expects, so `ctrl` stays enabled and there is no window in
  which neither snapshot forwards transit. This is the atomic retain #6707
  asked for — note that #6707's own wording, *"do not disable ctrl when the
  helper has retained a usable previous snapshot"*, is NOT what is implemented:
  leaving the new-plan maps in place with ctrl enabled is exactly the #4959
  fail-open.
- **Any other error** (dial, write, decode, EOF, deadline): helper state
  unknown, so `ctrl` is disabled (`failClosedUserspaceCtrlMapLocked` →
  `Enabled=0`) and transit drops to the kernel-only fail-closed posture. The
  attempted snapshot is retained as retry debt (#9642: adopted as
  `m.lastSnapshot` with `publishedSnapshot` held back — except on refusal and
  on deterministic-local failures such as digest/size/socket-config errors,
  where the helper provably received nothing and revert-to-old converges), and
  the status tick republishes it without waiting for an operator commit, while
  `snapshotRetryDebtLocked` holds `ctrl` disabled and skips the tick's
  classifier re-sync until a full apply succeeds. A rollback here would leave
  the maps a generation *behind* an already-applied snapshot — the same
  fail-open with the sign flipped.
- If the **rollback itself fails**, the maps are an unknown mix of two plans,
  which is worse than either, so the ctrl-disable is the fallback and both
  errors are returned joined.

**A rejected publish also starts the reconcile worker (#7468).** The normal
`ensureStatusLoopLocked()` call sits further down `applyCompiledSnapshot` than
the publish-rejection return, so a rejection on the **first** apply used to
leave the manager inert: no status tick, no classifier re-sync, no retry-debt
consumer, and transit dropped until the operator committed again — the same
hazard #5873 fixed one branch away for the HA-clear debt. Starting the loop
there cannot re-enable `ctrl` behind a rejected first snapshot: the helper holds
no snapshot, so it reports no bindings, and
`status.enabled = forwarding_armed && … && !bindings.is_empty() && …`
(`userspace-dp/src/server/helpers/status.rs`) is what
`resolveCtrlEnableLocked` requires before it will arm. The full **bootstrap** path
(binding plan changed) already programs `ctrl.Enabled=0` in
`programBootstrapMapsLocked` before the publish, so it is fail-closed without
extra work — which is why the fix keeps the same-plan fast path instead of
forcing every address edit through a bootstrap (that would clear binding rows
and blip transit on every successful commit). Distinct from the Rust-side
reconcile-ordering invariant (#2440/#2444/#3789) above: that one keeps the Rust
process fail-closed across teardown; this one keeps the **Go-owned classifier
BPF maps** consistent with the applied snapshot.

The **same fail-closed transaction covers the deferred-publish resume path.**
There are two `apply_snapshot` publish sites for a same-plan refresh. `Compile`
publishes synchronously in the steady state, but during **XSK startup** (the
liveness-probe window after the initial publish, before liveness is proven or
failed) it takes the `pendingXSKStartup` branch: it still mutates the classifier
maps **in place** (`syncUserspaceClassifierMapsFailClosedLocked`) with `ctrl`
already flipped to `Enabled=1` to probe, but **defers** the publish and returns
success. The status loop then completes the publish via `syncSnapshotLocked`
(`process_status.go`). An address-only commit landing inside that window is
exactly this case: the maps are already a generation ahead, so a rejected
deferred publish is the identical fail-open. `syncSnapshotLocked` therefore
routes its publish through `publishPreparedSnapshotFailClosedLocked` with
`mapsMutatedInPlace=true`. That flag is unconditional there because the
`pendingXSKStartup` branch is the **sole producer** of an unpublished
`m.lastSnapshot` ahead of `m.publishedSnapshot` — every other publish site
(`Compile` steady state, route-overlay, policy-scheduler, deferred-worker-arm)
advances `publishedSnapshot` only *after* a successful publish, so none can
strand a not-yet-mutated snapshot for the status loop to pick up. On a rejection
`ctrl` drops to `Enabled=0`; a successful deferred publish is transparent and
leaves the enable side to `applyHelperStatusLocked`.

#### Capability Check

The manager evaluates the active config to determine whether the userspace
dataplane can handle it. Unsupported userspace features fail closed or disarm
helper forwarding; userspace runtime traffic must not silently fall back into
the legacy kernel BPF pipeline.

The current supported/gated split is maintained in
[`userspace-dataplane-gaps.md`](userspace-dataplane-gaps.md). In broad terms,
the Rust path now owns stateful forwarding, zone/global policies, application
matching, interface-mode SNAT, DNAT, static NAT, NAT64, NPTv6, firewall
filters, flow export, TCP MSS clamping, configurable timeouts, VLAN handling,
route/neighbor lookup, and HA/session-delta ingestion.

The original #1374-#1381 userspace feature-gap blockers are closed. Remaining
eBPF retirement work is source-removal plumbing rather than feature admission:
#1451 is migrating the remaining operator/runtime surfaces off the legacy
`dataplane.DataPlane` bridge, #1473 keeps the retained XDP shim separate from
legacy fallback behavior, #1493 documents the userspace-only loader split,
#1476 owns the final source/generated-artifact deletion, and #1477 owns live
evidence for the exact deletion candidate.
SYN-cookie, port-mirroring, dataplane-event, and CoS/fairness live artifacts
belong in #1477 if the final source-removal candidate requires them.

Policy scheduler state is no longer a propagation gap: #1396 carries scheduler
state into the userspace snapshot and Rust policy evaluator, and the 2026-05-19
#1378 live artifact set validates hit-counter lifetime, strict missing-scheduler
commit behavior, and integration/failover evidence with
`test/incus/policy_scheduler_validate.py`. The **route-overlay** partial
republish (`PublishRouteOverlaySnapshotWithLatch`, used by the ip-monitoring
actuator and kernel-route listener) co-honors this contract: the daemon obtains
`ActiveStateWithFailClosed()` as one scheduler view and passes both the active
map and stale-republish latch into the same snapshot build. While latched,
`ActiveState()` reports every scheduler inactive, and latch-aware lowering keeps
scheduled DENY/REJECT rules eligible while scheduled permits remain inactive.
This prevents a route flap from publishing stale schedule bits or renewing the
helper lease around a fail-closed DENY disposition. Previously the overlay only
cached the map and inherited the last-compiled policy sections, leaving the
helper on stale bits until the next scheduler tick or full apply. The full
`Compile` path stages the same map/latch pair before preflight and final lowering.
The scheduler-only and route-overlay republish paths share
`rebuildScheduledPolicySectionsWithLatchLocked`, which re-applies the StableZoneID
quarantine's policy scrub after rebuilding `policies` from raw config (#6480): the
raw builder has no knowledge of the quarantine and would reintroduce a policy
referencing a quarantined zone, while the inherited `next.Zones` stays reduced —
a dangling policy->zone reference the Rust `UnresolvableZoneReference` preflight
rejects wholesale. Because the ip-monitoring actuator updates FRR *before* the
publish, that reject would strand the kernel/FRR on the new routes while userspace
kept the old FIB, unable to converge; the shared scrub keeps both paths in
lockstep so neither can drift. The shared core additionally **refuses the
republish outright when the passed `cfg` content-differs from the inherited
`m.lastSnapshot.Config`** (#6480), mirroring the route-overlay path's
`routeOnlyPublishHybrid` skew guard (#5680). This closes a fold-introduced
fail-open: during a config-skew window the daemon can reconcile the scheduler to
the newly promoted config B (the store promotes B before applying, and the apply
path continues on a transient dataplane error) while the OLD snapshot A is still
live. Rebuilding + scrubbing the policies against B's quarantine set while
inheriting A's `next.Zones` can drop a policy whose zone is still a live member of
A's zones — a snapshot the preflight *accepts* but whose missing rule lets traffic
fall through to the inherited default policy (a full Compile of B would instead
drop the quarantined zone and stay fail-closed). Refusing on skew retains the
prior snapshot and reconverges once B's full apply lands
(`m.lastSnapshot.Config == cfg`), under the existing #3780 retry semantics.
#1377 now preserves unusable pool-mode source-NAT rules in the snapshot and
fails closed at the source-NAT call sites (`session_glue::compose_outbound_source_nat`, recorded in `poll_descriptor/mod.rs`) for missing
pools, empty pools, invalid pool inputs, wrong-family-only pools, or allocator
failure. The current slice adds bounded helper-local persistent-NAT lease reuse,
allocator observability, and live-port exhaustion counters. #1449 records HA
persistent-lease behavior as a capability gate rather than lease replay; #1377
still owns helper-restart persistence and the documented mixed-backend rollback
boundary. #1386 landed
userspace buffer/status rendering, and #1380 now treats helper-published
capacity as the boundary for fill percentages instead of synthesizing
utilization from dynamic counters.

### 4. HA Cluster Integration

The userspace dataplane participates in the chassis cluster HA:

```
┌──────────────────┐     fabric link      ┌──────────────────┐
│  fw0 (PRIMARY)   │◄───────────────────►│  fw1 (BACKUP)    │
│                  │                      │                  │
│  xpfd ◄──────────── session sync ────────► xpfd       │
│    │             │                      │    │             │
│    ▼             │                      │    ▼             │
│  userspace-dp    │                      │  userspace-dp    │
│  [workers 0-5]   │                      │  [workers 0-5]   │
│  sessions: local │                      │  sessions: synced│
└──────────────────┘                      └──────────────────┘
```

**Session synchronization flow:**

1. Worker creates forward session → emits `SessionDelta::Open`
2. Coordinator collects deltas from all workers
3. xpfd drains deltas via control socket
4. Cluster sync sends deltas to peer over TCP fabric link
5. Peer xpfd pushes received sessions into userspace-dp
6. Peer workers install as "synced" sessions (no further replication)

**Failover handling:**

- The compiler-default private-RG mode detects peer loss using heartbeat
  staleness (100ms × 5 = 500ms at runtime defaults, 200ms × 5 = 1s in the
  deployed lab config). <!-- mirror:private-rg-peer-loss-detection n=6 -->The receiver checks staleness every quarter heartbeat
  interval (interval / 4, floored at 10 ms; #18639), so a peer is declared
  within that check period of its last admitted heartbeat turning interval ×
  threshold old. While session sync looks connected, a peer that has acked a
  sync-level heartbeat on this incarnation (#18570) must answer a liveness
  probe sent at its first missed heartbeat (once its last heartbeat is 1.5
  intervals old); any sync frame handled after the probe counts as the answer.
  A hard-crashed peer is then declared at the threshold, provided the ack
  latch had armed and no frame the peer queued before it died is handled after
  the probe: about 0.5–0.525 s after its last heartbeat (0.4–0.525 s after the
  crash) at defaults and 1.0–1.05 s (0.8–1.05 s) in the lab. A frame is
  stamped when it is handled, not when it arrived (`notePeerLiveness`), so a
  pre-crash backlog handled after the probe answers it; on the half-open
  socket a hard crash leaves, no FIN watchdog bounds that backlog, and the
  recency rule below runs from the last such frame. If no probe could be
  pre-armed because the late heartbeats fell inside the 5 s restart grace or
  the boot floor, the crash is declared counting from the grace's end: at the
  first check after it if sync is then disconnected or more than 2 s stale;
  otherwise an ack-capable peer is probed then and gets (threshold − 1.5)
  intervals (350 ms at defaults, 700 ms in the lab) plus a check period, and a peer without ack support follows the rule below. A peer without ack
  support keeps the #17056 recency rule: max(threshold, remaining 2 s sync
  window) plus a check period, with a 5 s cap on continuous suppression. A
  process crash that sends FIN, or sync idle for more than 2 s, falls back to
  the plain threshold when the receiving standby is caught up, subject to
  startup/restart grace; a standby still draining a backlog when the peer's
  FIN/RST arrives keeps sync installed while it drains, and its frames refresh
  peer recency for up to one 1 s watchdog tick, so there detection is up to
  max(threshold, ~3 s) plus a check period — about 3.0 s at defaults and 3.05
  s in the lab, under the 5 s cap (#18521; the probe does not shorten it,
  because backlog frames handled after the probe answer it). `show chassis
  cluster information` prints "Liveness probes sent: N (unanswered at timeout:
  M, peer acks probes: yes|no)", which tells an operator which case applies.
  These are detection times, not traffic restoration: activation adds about
  0.34–0.44 s from peer-lost to the first ping reply on the lab clusters
  (#18561), so a lab crash outage lands near 1.4 s.<!-- /mirror:private-rg-peer-loss-detection --> (`compileChassis` in
  `pkg/config/compiler_chassis.go`; `timeoutCheckInterval` and
  `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `prearmPeerLivenessProbe`, `peerAnsweredLivenessProbeLocked` and
  `syncSuppressesPeerTimeoutLocked` in `pkg/cluster/heartbeat_suppress.go`;
  `notePeerLiveness` in `pkg/cluster/sync_payload_caps_16041.go`;
  `handlePeerTimeout` in `pkg/cluster/heartbeat_manager.go`;
  `docs/ha-cluster-userspace.conf:71-72`).
- Only legacy VRRP-backed RETH mode (`no-private-rg-election`, unless
  `no-reth-vrrp`) uses the 30ms advertisement default; its steady-state
  master-down timer is >90ms and <120ms for priorities 1–255, not a measured
  end-to-end latency (`pkg/vrrp/vrrp.go:153-166`;
  `pkg/vrrp/instance_timing.go:112-128`).
- New primary activates RGs → `UpdateRGActive(rg, true)`
- Workers start forwarding for activated RGs
- Synced sessions from peer are promoted on first packet match
- XDP shim session map allows immediate redirect for promoted sessions

**Fabric redirect:**

When a packet arrives on the backup node but the session owner is the
primary (or vice versa during failback), `try_fabric_redirect()` sends
the packet across the fabric link to the correct node.

## Performance Architecture

### CPU Layout (8 vCPU, 25G mlx5)

```
CPU 0: Worker 0 + NAPI (ge-0-0-1 queue 0, ge-0-0-2 queue 0)
CPU 1: Worker 1 + NAPI (ge-0-0-1 queue 1, ge-0-0-2 queue 1)
CPU 2: Worker 2 + NAPI (ge-0-0-1 queue 2, ge-0-0-2 queue 2)
CPU 3: Worker 3 + NAPI (ge-0-0-1 queue 3, ge-0-0-2 queue 3)
CPU 4: Worker 4 + NAPI (ge-0-0-1 queue 4, ge-0-0-2 queue 4)
CPU 5: Worker 5 + NAPI (ge-0-0-1 queue 5, ge-0-0-2 queue 5)
CPU 6: xpfd (Go daemon) + sync
CPU 7: main thread + io_uring + kernel
```

### Hot-Path Optimizations

| Technique | Impact | Description |
|-----------|--------|-------------|
| Lock-free forwarding | Critical | No mutexes on per-packet path; atomics for counters |
| FxHashMap sessions | ~1.7% CPU | Non-cryptographic hash for O(1) session lookup |
| Batched ring ops | ~2% CPU | Process 256 frames per RX batch, batch TX submissions |
| In-place UMEM rewrite | ~11% CPU saved | Same-binding forwarding without memcpy |
| Incremental checksums | ~1% CPU | RFC 1624 differential update vs full recomputation |
| Compile-time debug gate | ~0% overhead | `cfg!(feature = "debug-log")` compiles out all debug |
| Batched counters | ~0.5% CPU | Aggregate per-packet counts, flush atomically |
| Cached resolution | ~0.8% CPU | Reuse forwarding decision from session entry |
| NAPI busy polling | Latency | `SO_BUSY_POLL` reduces interrupt-to-userspace latency |

**Busy-poll setup is best-effort and now says so (#5190).** After each AF_XDP
bind the worker sets `SO_BUSY_POLL`, `SO_PREFER_BUSY_POLL` and
`SO_BUSY_POLL_BUDGET`. Any of the three can legitimately be refused on a
production box — `SO_PREFER_BUSY_POLL` requires `CAP_NET_ADMIN`,
`SO_BUSY_POLL_BUDGET` requires it above the sysctl default, and all three are
absent on old kernels — so a refusal is deliberately NOT fatal to the bind. It
does, however, mean the worker runs on the kernel's default NAPI/poll semantics
rather than the configured ones, which shows up as latency, not as an error.
All three returns used to be discarded (`let _ =`) and the bind logged an
unqualified "OK". `set_busy_poll_opts` now returns a `BusyPollSetup` report and
`bind.rs` emits a `WARNING ... busy-poll DEGRADED` line beside the OK line
naming each refused option and its errno. If a node is inexplicably latency-slow
after a kernel or capability change, grep the journal for that line first.

### Throughput Profile (23 Gbps, 12 streams)

| Component | CPU% | Notes |
|-----------|------|-------|
| poll_binding (user) | 22% | Main packet processing loop |
| memcpy (libc AVX-512) | 8% | Cross-UMEM frame copy (unavoidable) |
| XDP BPF programs | 7% | XDP shim + xdp_policy coordination |
| mlx5 driver (NAPI) | 12% | NIC receive/transmit processing |
| Interrupt handling | 4% | IRQ entry/exit |
| Syscalls (sendto) | 3% | AF_XDP ring kicks |
| Forwarding funcs | 8% | NAT, sessions, resolution, TX drain |
| Other kernel | 4% | TSC reads, XSK peek, fput |

### Scaling Characteristics

| Workers | RSS Queues | Throughput | Notes |
|---------|------------|------------|-------|
| 4 | 5 | 20 Gbps | CPU-bound (4 vCPU VM) |
| 6 | 6 | 23 Gbps | Near line rate (8 vCPU VM) |

Per-worker ceiling: ~4-5 Gbps (includes kernel NAPI overhead on same CPU).
RSS queue count should match worker count for optimal distribution.

### Sizing Headroom — the N-vCPU / N-queue / N-worker "no-headroom" regime

The "CPU Layout" above is the **recommended** sizing: an 8-vCPU VM running 6
workers leaves CPU 6 for the Go daemon (`xpfd`) and CPU 7 for the main thread +
kernel. That spare-core margin is what the `workers + 2` tuning guideline below
buys. When a VM is sized with **workers == vCPUs** there is no spare core, and
the box enters a *no-headroom* regime worth understanding before reading a
profile or sizing a shaper.

**The loss userspace cluster (`loss:xpf-userspace-fw0/fw1`) is exactly this
case: 6 vCPU = 6 mlx5 RX queues = 6 AF_XDP workers.** The dataplane is sized to
consume the entire machine. Consequences (all measured in #1752 on
`-P48 -p5210`):

- **All 6 cores run ~100% busy under load** (≈ `60% usr / 8% sys / 28% softirq`,
  ~0% idle). The workers busy-poll; NET_RX softirq for the same queues runs on
  the *same* cores (no separate IRQ core); and the Go control plane's GC +
  scheduler threads share those cores too (they do not get a dedicated one).
- **A configured CoS shape can sit ABOVE the box's forwarding ceiling, so the
  cap never becomes the binding constraint.** On this cluster, forwarding tops
  out CPU-bound at ~16 Gb/s with CoS enabled (the per-packet shaping code path
  still executes and costs ~19% CPU) and ~23 Gb/s with CoS disabled — both
  well under, e.g., a 24G `transmit-rate exact` scheduler. The shaper's `exact`
  cap only bites if the box can first push past it; here it cannot, so the
  observed rate is determined by the CPU ceiling rather than the configured
  shape.
- **"Headroom" does not exist at this sizing — there is no idle core to absorb a
  burst, a GC pause, or added per-packet work.** Freeing CPU on the hot path
  (e.g. #1753 session-refresh in-place mutation) buys margin but does not raise
  aggregate throughput when the binding constraint is elsewhere (the CoS path).

**To gain real headroom, scale the box, not the code:** add vCPUs **and** RX
queues **and** workers together (`ethtool -L <dev> combined N` + `workers N`),
keeping the `workers + 2` margin so the daemon and kernel get their own cores.
Reducing per-packet CPU cost only helps once the box is no longer at the
N/N/N ceiling.

> **Profiling caveat on this kernel/NIC:** `mlx5_core` ships compressed
> (`.ko.xz`), so `perf` rounds sample PCs in *unexported* static driver
> functions to the nearest *exported* symbol. On the loss cluster this
> mis-attributes real AF_XDP TX/RX wake `sendto()` cost (`mlx5e_xsk_wakeup` is
> static) to adjacent exported symbols such as the `mlx5_crypto_*_dek_*` family.
> This is not an open question: a `bpftrace` kprobe on
> `mlx5_crypto_modify_dek_key` recorded **0 calls** over 8-10 s of full load
> (while `mlx5e_napi_poll` recorded ~3.6M), i.e. those functions are not
> executing — there is **no crypto DEK work** on a plain forwarding path; the
> cost is the wake `sendto()` path. (What #1752 leaves open is the *separate*
> question of how much of that wake cost is recoverable — see #1754, not whether
> crypto is involved.) Takeaway: validate any kernel-symbol attribution with a
> `bpftrace` kprobe call-count before trusting the perf `%`.

## Configuration

```junos
system {
    dataplane-type userspace;
    dataplane {
        binary /usr/local/sbin/xpf-userspace-dp;
        control-socket /run/xpf/userspace-dp.sock;
        state-file /run/xpf/userspace-dp.json;
        workers 6;
        ring-entries 16384;
    }
}
```

| Parameter | Default | Description |
|-----------|---------|-------------|
| workers | 1 | Number of AF_XDP worker threads |
| ring-entries | 1024 | RX/TX/fill/completion ring size per binding |
| binary | — | Path to Rust binary |
| control-socket | `/run/xpf/userspace-dp.sock` | Unix socket for control protocol (typed leaf: absolute, no `.`/`..` component, ≤107 octets including all derived companion sockets -> parent dir ≤80 octets — see below) |
| state-file | `/run/xpf/userspace-dp.json` | JSON state persistence path (must be distinct from `control-socket` and all derived sibling sockets) |
| (companion sockets) | derived beside `control-socket` | `userspace-dp-sessions.sock` (26 B), `userspace-dp-events.sock` (24 B), `reinject-complete.sock` (22 B), `reinject-submit.sock` (20 B); not separately configurable |

### Socket path handling (#5273, #5839, #7139, #19556)

`control-socket` is operator-supplied and xpfd runs as root, so the control
socket and all four companion sockets derived in its parent directory
(`userspace-dp-sessions.sock`, `userspace-dp-events.sock`,
`reinject-complete.sock`, `reinject-submit.sock`) are treated as untrusted paths
at every bring-up.

**Commit check & strict compile.** `control-socket` is a typed leaf
(`ValueUnixSocketPath` / `ValidateUnixSocketPath`, `pkg/config` +
`userspace_sockets.go`): it must be an absolute path with no `.`, `..`, or empty
component, must fit the 107-octet AF_UNIX `sun_path` limit (`sizeof(sun_path)-1`)
for BOTH itself and every derived companion socket (bounding a non-root parent
directory to <= 80 octets for `userspace-dp-sessions.sock`), and must not alias
any derived companion socket. `validateHelperControlSocketStrict` and
`validateHelperStateFileStrict` enforce the same single-sourced sibling set
during strict `CompileConfig` (including `state-file` vs derived siblings).
Tolerant load / peer-sync (`CompileConfigLenient`) downgrades these gates to
warnings so a stale stored config still boots (#1960), while the runtime
preflight below protects live forwarding regardless.

**Pre-stop preflight (#5839, #19556).** `preflightHelperPaths`
(`pkg/dataplane/userspace/process.go`) runs BEFORE `stopForNewGenerationLocked`
tears down a running helper generation N (and before first bring-up creates
runtime directories or spawns a helper). Sharing the same single-sourced
`config.UserspaceDerivedSocketPaths` / `config.ValidateUserspaceDerivedSockets`
helpers, it verifies reserved-state-file exclusion, pairwise distinctness across
all five helper sockets (including `userspace-dp-sessions.sock`) and
`state-file`, exact `sun_path` <= 107 octets (covering both Go's cleaned path
and Rust's raw `rsplit_once('/')` path plus any explicit `EventSocket`), and
that no existing path at any of the five socket locations is a non-socket file.
The Rust helper's `validate_socket_paths` (`userspace-dp/src/server/lifecycle.rs`)
enforces the same `sun_path` and distinctness invariants before directory
creation or socket bind as an independent backstop.

**Runtime.** `removeStaleUnixSocket` (`pkg/dataplane/userspace/stale_socket.go`)
is the single implementation of stale-socket removal for BOTH the control socket
and the event socket. Before it unlinks anything it:

1. opens the socket's DIRECTORY once (`O_PATH|O_DIRECTORY`) and does everything
   below relative to that descriptor, then `fstatat`s the final component with
   `AT_SYMLINK_NOFOLLOW` — tolerating "does not exist" for either the socket or
   the directory (the normal first boot) and judging a symlink on its own inode
   rather than following it;
2. refuses any path that is not a Unix socket — a regular file, directory,
   FIFO, device, or symlink is preserved, not deleted;
3. refuses a socket the kernel Unix socket table still lists, i.e. one a LIVE
   listener holds. Unlinking a live socket does not stop that listener; it makes
   it unreachable (including to the #1993 boot armed-probe) while a second
   helper binds a fresh socket at the same name and then fails to claim the
   AF_XDP queues. An unreadable `/proc/net/unix` is inconclusive and fails
   closed. The probe is non-invasive by design: DIALING the event socket would
   make the daemon accept the probe as its new helper and drop the real one;
4. surfaces an `unlinkat` failure instead of discarding it.

**#7139 closed two ways, neither a stricter string test.**

*The parent is pinned.* Every check and the unlink act on one directory
descriptor, so a parent component cannot be re-pointed between them. That
window was reachable — `ValidateUnixSocketPath` accepts any absolute path, so a
committed `/tmp/xpf.sock` puts the parent in a world-writable directory — but
the primitive was bounded: `unlink(2)` does not follow a symlink in the FINAL
component, so it was "delete the configured basename in a directory of my
choosing", plus a way to defeat the live-listener refusal, not arbitrary file
deletion. What remains is a swap of the final component WITHIN the pinned
directory, which is inherent to removing by name (`unlinkat` takes a name, not
a descriptor) and requires the attacker to already be able to write the
socket's own directory.

*Liveness is keyed on the canonical path.* `/proc/net/unix` lists the string the
LISTENER passed to `bind()`, which need not be the spelling xpf holds — and
`/var/run` -> `/run` is a symlink on every systemd distro, so a LIVE socket read
as stale and was unlinked out from under its listener. Both sides are now
canonicalised, and only for entries whose basename already matches so a host
with thousands of Unix sockets does not pay a symlink resolution each. Only the
DIRECTORY is resolved: following a symlink at the socket NAME would equate two
distinct sockets, so a live listener on one would refuse the unlink of the other.

*Not inode-keyed*, which #7139 suggested: the socket file's filesystem inode and
the socket's own inode in sockfs are different objects (measured: 23374170 vs
773414179 for one live socket), so that comparison matches nothing and would
judge every live socket stale.

*Partly closed by #9003, and the remaining half is named below.* The compiled-in
DEFAULT is now `/run/xpf` (see "Socket trust" immediately below), and an
untrusted directory is refused at bring-up regardless of how the path was
reached. What is still open is dropping the arbitrary path ENTIRELY — refusing a
committed `control-socket` outside `/run/xpf` — which remains an
operator-visible config change needing its own #1960 no-brick analysis, and
which the trust check makes unnecessary for the confidentiality property.

### Socket trust: the default path, the adopted directory, and the peer (#9003)

The `apply_snapshot` body carries the **WireGuard local private key and every
per-peer preshared key in cleartext** (`WgLocalPrivkeyHex`,
`WgPresharedKeyHex`, `pkg/dataplane/userspace/tunnels.go`). The ON-DISK half of
that was already handled — `snapshot.rs` marks both fields `skip_serializing`
with a redacting `Debug` impl, so `state.json` cannot carry them — and the
SOCKET half was gated by nothing but an inherited umask. Three defects composed:

1. **The compiled-in default was under `os.TempDir()`.** A deployment that
   omitted `control-socket` got `${TMPDIR}/xpf-userspace-dp/control.sock`. The
   shipped reference configs pin `/run/xpf`, which is exactly the shape where
   "the shipped config is fine" stops being a defence — the defect is in the
   default, i.e. in every deployment that takes it.
2. **`os.MkdirAll(dir, 0755)` ADOPTS.** It returns `nil` for a pre-existing
   directory of any owner and any mode. An unprivileged local user who won the
   race to `mkdir /tmp/xpf-userspace-dp` owned the directory the root helper
   then bound inside, and could unlink that socket and bind their own.
3. **Neither end identified the peer.** `handlers/mod.rs` dispatches `ping` /
   `status` / `apply_snapshot` / `set_forwarding_state` / `update_ha_state` with
   no caller check, so a connectable socket is dataplane TAKEOVER, not merely
   key readback. The earliest reachable instance is `boot_probe.go`, which dials
   BEFORE any helper spawn (`pkg/daemon/bootstrap.go`) — so a squatter could lie
   about `Enabled` / `ForwardingArmed` to the #1993 fail-closed boot decision and
   to the #5286 upgrade-readiness gate. That is an integrity defect independent
   of the keys.

Four mechanisms close it, in `pkg/dataplane/userspace/socket_trust_9003.go` and
`userspace-dp/src/server/lifecycle.rs`:

- **Defaults moved to `/run/xpf`** on BOTH sides (`DefaultControlSocket` /
  `DefaultStateFile` in Go, `DEFAULT_CONTROL_SOCKET` / `DEFAULT_STATE_FILE` in
  Rust), pinned to each other by
  `TestHelperDefaultPathsAreInLockstepWithRust9003`. They must not skew: the
  #1993 probe dials the path the DAEMON derived while a surviving helper listens
  on the path the HELPER chose.
- **`ensureTrustedRuntimeDir` creates and then PROVES.** After `MkdirAll` the
  directory must be owned by root (or by this daemon, so a non-root test binary
  can drive the real path) and must not be world-writable without the sticky
  bit; and no ANCESTOR may be world-writable without sticky, since such an
  ancestor lets a non-owner rename the whole subtree aside. **This deliberately
  still accepts `/tmp` itself** (1777, root-owned): a deployment that committed
  `control-socket /tmp/xpf.sock` keeps booting. What is refused is the
  SUBDIRECTORY shape, which is the one an unprivileged user can own.
- **SO_PEERCRED on every dial and every accept.** `dialTrustedHelperSocket`
  reads the peer's credentials before writing a byte, on the control socket, the
  session socket and the boot probe; `EventStream.acceptLoop` does the same
  before letting a connection DISPLACE the current helper. The helper refuses a
  non-root peer on both its listeners
  (`reject_unprivileged_peer`). This is the check that does not RACE: a path
  check answers a question about a name at some earlier instant, while
  SO_PEERCRED is answered by the kernel for the socket this connection is
  attached to.
- **Explicit socket modes.** The helper `chmod`s both its sockets to 0600 after
  bind and creates its runtime directory 0750; the daemon does the same for the
  event socket. Previously the mode was `0777 &^ umask` — under the documented
  `/run/xpf` config and systemd's default umask that lands 0755 and an
  unprivileged `connect()` gets EACCES, but a `UMask=0000` in the unit converts
  it silently to full disclosure. An unasserted umask is not a control, so the
  mode is now asserted by
  `TestEventStreamSocketIsOwnerOnly9003` and `a_bound_socket_is_owner_only_9003`.

Note on framing, because the originating report got it backwards: a Unix
socket's mode gates **connect**, not reading bytes in flight. A third party can
never read AF_UNIX traffic regardless of mode, so "eavesdropping in transit" is
not the exposure; **impersonating the endpoint** is.

`EventStream.Start` additionally holds a sidecar `flock` across the call, which
serializes daemon-side owners of the socket it binds. The control socket has no
such lock because xpfd does not bind it — the Rust helper does
(`remove_stale_socket` in `userspace-dp/src/server/lifecycle.rs`), and it does
not participate in the flock protocol.

**Ordering.** `ensureProcessLocked` stops generation N before it prepares
generation N+1, so `preflightHelperPaths` runs the DETERMINISTIC path checks —
control/event/state must name distinct paths, and neither socket path may
already exist as a non-socket — BEFORE the running helper is torn down. A
config that could never bring up a new generation therefore leaves the previous
one, and its forwarding, running. The liveness check is deliberately NOT
hoisted: the control socket is live precisely until the helper holding it is
stopped.

**Tuning guidelines:**
- Set `workers` to match NIC RSS queue count (`ethtool -L <dev> combined N`)
- Set `ring-entries` to 16384 for ≥20 Gbps throughput.
  **Bound is not fed, and the sizing term is BOUND (#8378).** The RSS
  indirection table is reshaped to feed only `[0, active)` where `active` is
  `min(workers, bound)` (`pkg/daemon/rss_indirection.go`, `computeWeightVector`),
  while the planner binds `min(rx_queues, BindingQueuesPerIface)` per interface
  (#8374). When `workers < bound` the remaining bound queues are registered,
  bound, ready and heartbeating **while receiving nothing** — and each still
  holds its own UMEM:

  | workers | hw queues | bound | RSS feeds | bound-but-idle | idle UMEM @ ring=16384 |
  |---|---|---|---|---|---|
  | 2 | 6 | 6 | 2 | 4 | ~640 MB |
  | 4 | 6 | 6 | 4 | 2 | ~320 MB |
  | 8 | 32 | 16 | 8 | 8 | ~1.25 GB |

  This is **deliberate**, not a leak. Feeding only `[0, workers)` is what gives
  #785 its 1:1 worker-to-queue mapping, so a worker owns one queue rather than
  round-robining several; the idle bindings are the price of that choice. The
  bindings are also OWNED, not orphaned — `planning.rs` mints
  `worker_id = queue_id % workers`, so every bound queue is in some worker's
  set and is polled each iteration.

  What changed is the price, not the design: before #7497/#8374 the planner
  bound the global minimum across all candidates, so `bound` was small and
  usually close to `workers`. Now the gap is `bound - workers` on every
  interface independently.

  **Size the box on BOUND bindings, not on workers.** The `bindings × 160 MB`
  rule below counts every bound queue, including the idle ones.

  The alternative — planning `min(rx, 16, workers)` so no unfed binding is ever
  created — is NOT taken, and the reason is a cost that is easy to miss:
  `handlers/rebind.rs` clears every binding and calls `Coordinator::reconcile`
  → `tear_down`, which **stops all the running workers**. There is no per-slot
  rebind path. So coupling the plan to `workers` would turn
  `set system dataplane workers N` from a knob into a full dataplane teardown
  and rebuild — on a 16-queue box, fifteen healthy sockets destroyed to change
  a number. That trade is only worth revisiting once a per-slot rebind exists.

  UMEM cost per binding at ring=16384 — **160 MB for EVERY driver**:
    - mlx5 / native XDP: `reserved_tx (min(ring/2, 8192)) + 2 × ring_entries` = `8192 + 32768 = 40960 frames × 4 KB = 160 MB per binding`
    - virtio_net: prefers `ring_entries` for reserved TX, but that is **clamped to
      `MAX_RESERVED_TX_FRAMES` (8192)**, so it arrives at the same
      `8192 + 32768 = 40960 frames × 4 KB = 160 MB per binding`.
      (This entry previously read `3 × ring_entries` = 192 MB. That ignored the
      clamp and over-stated virtio by 20%; corrected in #7497.)
    - Below the clamp the drivers do differ — at ring=8192, mlx5 is 80 MB and
      virtio_net is 96 MB.
  `binding_frame_count_for_driver` in `userspace-dp/src/afxdp/bind.rs` is authoritative,
  and `umem_sizing_contract_tests` in the same file pins all four figures so a change
  to the clamp cannot silently invalidate an operator's hugepage reservation.
  At 8192, `iperf3 -P 12 @ 25 Gbps` sees 92-170K retrans/30s and median 16.9 Gbps due
  to kernel-side TX ring fill stalls (`ethtool -S` shows `tx_xsk_full` accumulating).
  Raising to 16384 dropped retrans to 0-1900/30s and lifted the median to 21.5 Gbps
  on the loss:xpf-userspace-fw test cluster (#774). **DO NOT raise to 32768** —
  measurement on the same workload showed regression to 11-18 Gbps with 17-37K retrans,
  likely TLB pressure + excess UMEM memset at bind.
- **Hugepages (REQUIRED for ring ≥ 16384)**: UMEM mapping tries `MAP_HUGETLB` (2 MB
  pages) first, falls back to `MADV_HUGEPAGE` (advisory, kernel may or may not promote).
  At ring=16384 × 4 KB pages = 40960 TLB entries per binding × 6 bindings = 245K TLB
  entries — that's larger than a typical CPU's TLB can hold, and throughput will stall
  in TLB-miss latency. With 2 MB hugepages the same UMEM needs ~480 TLB entries,
  fitting comfortably in the iTLB/dTLB.

  **Reserve via `/etc/sysctl.d/99-xpf-hugepages.conf`.** At this ring size
  the pool is:
  ```
  vm.nr_hugepages = 1440
  ```
  **Size the pool from the TOTAL binding count, not from one NIC:**
  ```
  pages = 80 × Σ over every binding candidate of min(rx_queues, 16)
  ```
  Since #7497 each interface contributes its own queue count rather than one
  global minimum, so the binding count is that SUM. Binding candidates include
  the **fabric IPVLAN parent**, which is the interface most often missed in a
  hand count. This value covers the reference topology (3 candidates × 6 queues
  = 18 bindings); it replaces a previous `600`, which was derived from one NIC's
  6 bindings and covered only 7 of those 18.

  **What ships by default is NOT this pool (#16243/#16455).** #16243 first
  shipped the reservation on every provisioning path — `scripts/image/bake.py`
  wrote the file verbatim into the image and `debian/rules` installed it in
  the `.deb` under `/usr/lib/sysctl.d/` — because before it a ring-16384 rig
  booted with `HugePages_Total=0` and reported `Hugepage-backed bindings: 0/30`
  despite the bind code being correct. #16455 then showed that shipping the
  1440-page (2.8 GiB) large-ring pool as the universal default was itself a
  defect: systemd-sysctl applies it at boot on every baked image regardless
  of the committed `ring-entries` (the default 1024 needs 5 pages per
  binding), OOM-killing the 2 GiB Tier-1 validation VM and leaving ~620 MiB
  on the documented 4 GiB appliance; and the `.deb`'s `/usr/lib/sysctl.d`
  payload is applied by systemd's file trigger at package-install time, so
  `apt install` rewrote a foreign host's pool immediately, not "next boot".
  The current contract:

  - the repo file and every default bake ship `vm.nr_hugepages = 90`
    (5 pages × 18 bindings at ring-entries 1024, 180 MiB).
    `hugepages_conf()` in bake.py — which models systemd-sysctl's
    effective-value semantics for the file (normalized-key table with the
    exact first-separator rule, kernel base-0 values) — refuses to bake
    any other shipped default; pinned by
    `scripts/image/test_bake_hugepages_16243.py`.
  - a rig image that commits ring-entries 16384 is baked with
    `bake.py --hugepages 1440` (or the sized value; the bake refuses an
    override below the 1440-page reference large-ring pool), and a running
    appliance is resized by editing `/etc/sysctl.d/99-xpf-hugepages.conf`.
  - the `.deb` installs no sysctl.d file at all (#10733): installing the
    package on an unmarked host leaves `/proc/sys/vm/nr_hugepages`
    unchanged. A foreign-host operator who wants a pool copies the repo
    file to `/etc/sysctl.d/` by hand.
  - `validate.py` scenario A asserts the booted gate VM shows
    `HugePages_Total <= 90` with at least 1 GiB `MemAvailable`, so a
    large-ring pool shipping as the default again fails the Tier-1 gate.

  At the default `ring-entries` small UMEMs still try `MAP_HUGETLB` first,
  so the 90-page pool is mostly consumed by the reference topology's
  bindings and stays free (as `HugePages_Free`) on smaller ones.

  Apply with `sysctl --system` (or reboot). Verify with `grep HugePages_ /proc/meminfo`.
  If the pool cannot back a UMEM, `MAP_HUGETLB` fails and the daemon falls back to
  THP, which is advisory and not guaranteed to promote all pages. That fallback is
  no longer silent — the helper logs
  `xpf-ha: WARNING: the 2 MB hugepage pool could not back this UMEM`, once, with the
  per-binding page count and the remedy, plus a running total of unbacked UMEM on
  each subsequent allocation.

  **This memory does not appear in RSS.** It is hugetlb-backed, so `/proc/<pid>/status`
  `VmRSS` understates the dataplane footprint by more than an order of magnitude.
  It is also not mlocked, so `RLIMIT_MEMLOCK` does not bound it. Measure it with
  `Private_Hugetlb` in `/proc/<pid>/smaps_rollup`.

  **Measured, `loss:xpf-userspace-fw1`, mlx5, `--ring-entries 16384`, 3 binding
  candidates × 6 RX queues = 18 bindings (#7497 acceptance criterion 1):**
    - `smaps_rollup`: `Private_Hugetlb: 2949120 kB` = **2.81 GiB**, `Rss: 133244 kB`
      (130 MiB), `Locked: 0 kB`
    - `/proc/meminfo`: `HugePages_Total: 1500`, `HugePages_Free: 60` — **96% of the
      pool consumed**
    - allocation breakdown: 6 × 160 MiB single-binding areas + 6 × 320 MiB
      shared-UMEM group areas (a group is sized as the SUM of its members) = 2880 MiB
    - i.e. exactly 18 × 160 MiB, matching `binding_frame_count_for_driver`

  **Measurement on loss:xpf-userspace-fw0 (8 GiB VM, kernel 7.0.0-rc7, mlx5 ConnectX):**
    - ring=8192 (no hugepages needed): median 16.9 Gbps, stddev 1.7
    - ring=16384 without hugepages: median 20.4 Gbps, stddev 1.7
    - ring=16384 with 600 hugepages: **median 22.1 Gbps, stddev 1.5** ← campaign target
- Ensure VM has enough vCPUs: workers + 2 (daemon + kernel headroom)
- Ensure VM has enough RAM: `bindings × 160 MB + 2 GB` base (at 16384 ring, either
  driver). **UMEM is allocated per BINDING, not per worker × binding** — the previous
  `workers × bindings × 160 MB` here double-counted and over-stated the reference
  topology by 6×. `bindings` is `Σ min(rx_queues, 16)` over all binding candidates.

### Config-snapshot protocol version (#5488)

Every `apply_snapshot` and `bump_fib_generation` body carries a `version`
field. Two constants define it and **MUST be bumped in lockstep**:

- **Go emitter** — `ProtocolVersion` in
  `pkg/dataplane/userspace/protocol.go`, stamped onto every snapshot the
  builder produces.
- **Rust consumer** — `CONFIG_SNAPSHOT_PROTOCOL_VERSION` in
  `userspace-dp/src/protocol/control.rs`.

Both mutating verbs gate on **EXACT equality**, not `>=`
(`userspace-dp/src/server/handlers/snapshot.rs`, `apply` and `bump_fib`):
a helper at any other version refuses the body before touching dataplane
state, rather than decoding it under its own, narrower contract. The
lockstep is pinned by `TestSnapshotProtocolVersionLockstepWithRust`,
which parses the Rust constant rather than mirroring it in a comment.

**What the version means.** It is the meaning of the snapshot message,
not a feature inventory. Bump it whenever a change makes an older reader
interpret the SAME bytes differently — in particular whenever a new field
becomes authoritative over an existing one. A field that is purely
additive *in meaning* (an old reader that ignores it still enforces
exactly what it enforced before) does not need a bump; a field that
changes what a rule COVERS does.

**EXCEPT when the old behaviour is the defect the field was added to fix
(#8892).** The additive test above asks "does an old reader still enforce
what it enforced before?" and treats *yes* as safe. That is sound for a
feature and unsound for a security fix, because there *yes* is precisely
the problem: the old behaviour is the thing being repaired.

`routing_domain` is the worked example, and it passed the rule as
written. An old helper that ignores it resolves every interface to domain
0 — exactly what it enforced before — so the rule said no bump was
needed, and none was made. But "what it enforced before" is the
cross-tenant session aliasing that #7160 exists to close, and
`userspace-dp/src/afxdp/tests_routing_domain_7160.rs` asserts that same
state is a defect. The wire note called it a safe degradation; the
regression test calls it the bug. Both describe the same behaviour.

So the rule has two questions, not one:

1. Does an old reader still enforce what it enforced before?
2. **Is "what it enforced before" acceptable?**

A *no* to either requires a bump. For a field added to close a security
hole the answer to (2) is no by construction, and the bump is the only
mechanism that refuses the mismatched pairing — the gate is exact
equality, so an unbumped field is silently ignored rather than refused.

**Rolling upgrade.** The daemon and the helper are a node-local pair over
the control socket, deployed together, so a version mismatch is a
same-node deploy skew rather than a cross-node one. On mismatch the
helper refuses the snapshot with `unsupported snapshot protocol version`
and does not arm the dataplane — loud and fail-closed, in place of
silently enforcing a weaker isolation. In an HA pair mid-upgrade each
node runs its own matched pair, so an upgraded node and an un-upgraded
peer are each internally consistent; the config-sync wire between them
carries its own version (`sync_wire_version_7990.go`) and is unaffected
by this constant.

**What pins this.** `TestSnapshotProtocolVersionLockstepWithRust` pins the
two constants to each other. It cannot catch the #8892 shape, because
both sides stayed at 8 and therefore agreed — the drift was between the
snapshot's SHAPE and its version, not between the two constants.
`TestSnapshotShapeIsPinnedToProtocolVersion8892` pins that: a digest over
the wire structs' exported fields, checked against the version it was
recorded at. Change the shape without bumping and it reds. It cannot tell
a compatible addition from an incompatible one and does not try — it
forces the decision at the moment it is cheap, which is the moment the
field is added.

#### Per-feature protocol floors (#6648, #6649)

The gates in `manager_compile.go` answer **two different questions**, and
#6648 was the consequence of one comparison being asked to answer both.

1. **"Can this helper REPRESENT this feature?"** — asked once per gated
   feature, against an **immutable floor**: the version at which that
   feature's wire representation landed. The floors live beside
   `ProtocolVersion` in `pkg/dataplane/userspace/protocol.go`:

   | feature | gate | floor | landed in |
   |---|---|---|---|
   | policy scheduler | `ensurePolicySchedulerProtocolLocked` | `MinProtocolPolicyScheduler` = 2 | `f7c4b125c` (#1396) |
   | persistent source NAT | `ensurePersistentSourceNATProtocolLocked` | `MinProtocolPersistentSourceNAT` = 3 | `c0a047ea2` (#1377) |
   | scoped-global zone set | `ensureScopedGlobalZoneSetProtocolLocked` | `MinProtocolMultiZoneScopedPolicy` = 4 | `8119bfe27` (#5488/#6644) |
   | secure-tunnel refusal | `ensureSecureTunnelProtocolLocked` | `MinProtocolSecureTunnelRefusal` = 7 | `be8aec13e` v5, `8d0e09fb8` v6, `8c011681c` v7 (#5619/#6691) |

   A floor is a **historical fact about the wire** and never moves. The
   secure-tunnel floor is the LAST of the three bumps that built its
   contract, because a helper below 7 misreads at least one part of it;
   it moves only if a fourth change to that contract lands, never to
   track the shared constant.

2. **"Will this helper ACCEPT our snapshot at all?"** — asked ONCE, by
   `ensureEgressZoneProtocolLocked` (#6722), unconditionally and on
   **exact equality**, mirroring the helper's own contract
   (`userspace-dp/src/server/handlers/snapshot.rs` compares `!=` and
   returns before any mutation).

Before #6648 all four per-feature gates compared against `ProtocolVersion`,
which conflated the two: every bump for an unrelated feature retroactively
re-armed all of them, and the operator got a misleading REASON — a helper
running a scheduled-policy config was told "policy scheduler snapshots"
required version 8, when scheduler state has been representable since v2.

**What did NOT change is fail-closed coverage.** Since #6722 the
unconditional equality gate refuses ANY version skew, so a helper between a
feature's floor and `ProtocolVersion` still disarms and still aborts the
commit — it now just gets the accurate general reason ("restart the helper
onto the matching build") instead of a feature-specific one that was not
true. `TestFeatureFlooredHelperStillFailsClosed6648` pins that composition
in both directions, including the newer-helper direction.

That newer-helper direction is **#6649**, which the same split resolves.
The Go gates admitted `>=` while the helper requires `==`, so a helper
AHEAD of the control plane passed every gate and then refused the snapshot,
raising no sentinel. #6722's unconditional equality gate closed it; the
per-feature floors keep it closed by construction, because the acceptance
rule now has exactly ONE copy in Go rather than one per gate. The rule is
single-sourced in the direction of the **helper**, which is the authority:
the helper decides what it accepts, and the Go gate exists to predict that
decision. `TestSnapshotProtocolVersionLockstepWithRust` parses the Rust
constant so the two cannot drift.

**#6647** — the ordering of that gate against the apply's irreversible work
— is closed by two earlier changes rather than by a reorder. #5485 moved the
interface DETACH (the only pre-gate step that could produce a policy bypass)
after the acceptance points, and #5488 F7 added
`disarmSnapshotProtocolFailClosedLocked`, which drives `userspace_ctrl` to
`Enabled=0` when the disarm IPC itself fails on a path that already mutated
the classifier maps in place. The surviving pre-gate work — XDP pin deletion
and the shim ATTACH — is fail-closed in both `ctrl` states, and the bootstrap
branch programs `Enabled: 0` before the gate runs, so the `mapsMutatedInPlace
== false` arm needs no compensation. The compensation is pinned by
`TestSnapshotProtocolDisarmFailureFailsClosed5488` and
`TestProtocolGateSitesRouteThroughFailClosedHelper5488` — the latter a
source-scanning guard which, until #6647 hardened `goFunctionSource` to
return CODE rather than raw file text, could be satisfied by a comment
quoting the call it demands.

**Why it went to 4.** #4626 gave a scoped global policy a zone-SET scope in
the plural `match_from_zones`/`match_to_zones` fields, made them
authoritative, and left the singular `match_from_zone`/`match_to_zone`
carrying only the FIRST element — but did not bump the version. A
pre-#4626 helper at the same advertised version 3 therefore accepted the
snapshot, read only the singular field, and NARROWED a multi-zone global
`deny` to one zone, letting the dropped zones' traffic reach a
lower-precedence permit. That is the dangerous direction: a handshake
that reports agreement while the two sides disagree about the message.
The invariant #5488 records is that **a compatibility extension which
changes deny/reject COVERAGE must not be silently ignorable under an
unchanged protocol version.**

#### Cross-chassis snapshot-protocol skew (#6650)

The gate above is node-local, and so is the version it reads. On a chassis
cluster upgraded one node at a time, the fail-open simply moves:

1. A runs a current daemon + helper; B has not been upgraded.
2. The operator commits a multi-zone scoped global deny on A.
3. **A's gate does not fire** — A's own helper is current — so the commit
   succeeds and `pushCommittedConfigToPeer` ships the config **TEXT** to B.
   `applyErrSkipsPeerSync` suppresses the push only when A's OWN gate fired.
4. B recompiles that text with its older compiler, publishes to its older
   helper, passes its own gate, and installs the deny scoped to the first
   zone alone.
5. The deny is enforced on A and not on B. On failover to B — or for any flow
   B already owns — it is simply not enforced.

B cannot defend itself: it is the old binary, and an old binary cannot be
taught a shape it does not parse. **Only the sender can decline to push**, so
the sender has to learn what the peer can represent, and nothing exchanged
that: the heartbeat carries `HAProtocolVersion` and a free-form
`SoftwareVersion`, and `cmd/xpfd protocol-versions` deliberately EXCLUDES the
local one.

**The exchange.** `syncMsgPeerCapabilities` advertises the sender's
config-snapshot protocol version once per installed session-sync connection,
beside the clock sync. It rides the session-sync channel rather than the
heartbeat for three reasons: it is the SAME connection the config push goes
over, so "peer reachable" and "peer capability known" share one lifecycle; the
heartbeat's optional sections are located by back-indexing from a fixed-size
auth trailer (the #6169 boot epoch sits at `len-68`), so a second tail section
makes both readers' offsets depend on whether the other is present; and that
epoch section requires a PSK, so an unkeyed cluster would get no advertisement
at all. The message is ADDITIVE and carries NO version bump, following the
#2239 DHCP-lease precedent — the receive switch has no default arm, so an old
peer ignores the frame. Bumping `CurrentHAProtocolVersion` instead would make
the #1930 INC-3 mixed-base gate falsely refuse SESSION sync across exactly the
rolling upgrade this makes safe, converting a narrowing bug into an outage.

**The gate.** `peerSnapshotProtocolCommitPreflight` (`pkg/daemon`) refuses the
COMMIT — in the preflight closure, before the store promotes anything. Letting
the local commit succeed and merely skipping the push would trade a narrowing
for a DIVERGENCE: config-sync exists to keep the pair identical, and on
failover the peer would enforce the other policy set.

Four conditions must all hold to refuse, and each avoids a worse failure than
the one prevented: clustered with config-sync on; a peer actually CONNECTED (a
node whose peer is down must keep being able to commit — refusing would turn a
peer outage into a config freeze); the config carries the misrepresentable
shape, decided by the SAME predicate that arms the local gate
(`userspace.ConfigHasMultiZoneScopedPolicy`, a wrapper, not a copy — two
predicates would drift); and the peer's advertised version below the floor.

An advertised **0 means INCAPABLE, not unknown**. A *connected* peer that
advertises nothing runs a build predating #6650, which necessarily predates v4.
The capability is cleared on full disconnect alongside `clockSynced`: it
belongs to the peer INCARNATION that proved it, and the peer that reconnects
may be an older process — which is the whole rolling-upgrade case.

**The floor is `MinProtocolMultiZoneScopedPolicy` (an immutable 4), NOT
`ProtocolVersion`.** The question is "can the peer represent THIS shape", and
that answer stopped changing at v4. Keying on the shared constant would make
every future unrelated wire bump retroactively refuse multi-zone commits across
any skew — the defect **#6648** described in the local gates. This was the first
per-feature floor in the tree; #6648 has since given the local gates the same
treatment (see *Per-feature protocol floors* below), and the scoped-global gate
now shares this very constant.

**Why it is at 6.** #5619/#6691 added
`InterfaceSnapshot.secure_tunnel`, and made it AUTHORITATIVE over AF_XDP
binding admission: `include_userspace_binding_interface`
(`userspace-dp/src/server/helpers/planning.rs`) refuses a candidate on
it, so a route-based IPsec xfrmi never becomes a binding candidate. A
helper that predates the field leaves it `false` and plans the xfrmi
anyway — and that is not a lost optimisation. Before #7497 the planner's
queue count was the GLOBAL MINIMUM across candidates
(`replan_bindings_from_candidates`), and an xfrm interface has exactly
ONE RX queue: `ip -d link` reports `numrxqueues 1` and
`/sys/class/net/<if>/queues` holds a single `rx-0`, which is the entry
BOTH `userspaceRXQueueCount` (Go, `interfaces.go`) and `rx_queue_count`
(Rust) count. Before #7497 one ignored flag therefore re-planned EVERY physical
interface on the box onto one queue and one worker — the #3091
single-worker regression, arriving through a door #3091 did not name (it
named the 1-queue VLAN child, which the same function already re-keys
onto its parent for exactly this reason). Nothing about the bytes is
malformed, so neither the version-equality check nor the snapshot content hash can
see it; only the reader is wrong. That is the same shape as the v4 case
— a new field that changes how existing bytes behave needs the version,
not just a new JSON tag.

**#7497 removed that amplification, and it is worth being precise about
what survives.** Each interface now contributes its own
`min(rx_queues, 16)`, so a spurious 1-queue xfrmi candidate costs exactly
one spurious binding instead of collapsing every other interface to one
queue. The flag still matters — that binding is on a netdev the dataplane
should never have bound, and it consumes a slot against the 4096-entry
slot-keyed map capacity — but the failure is now local to the offending
interface rather than global to the box.

**The bump is paired with a fail-closed gate.** On its own, a bump only
makes an old helper *refuse* the snapshot — and a refused snapshot leaves
that helper ARMED on its previous-good image, still forwarding, with the
newly committed deny never installed. So the version bump is paired with
`ensureScopedGlobalZoneSetProtocolLocked`
(`pkg/dataplane/userspace/manager_compile.go`), a required-protocol gate
in the same class as the policy-scheduler and persistent-source-NAT gates
(#2138): when the committed config carries a policy whose scope holds
more than one zone on a side and the running helper reports a
`ConfigSnapshotProtocolVersion` below `MinProtocolMultiZoneScopedPolicy`
(v4 — it was `ProtocolVersion` before #6648), the daemon
DISARMS the helper (`set_forwarding_state{armed:false}`) and the commit
ABORTS with `ErrScopedGlobalZoneSetProtocolIncompatible`, which is
registered in `requiredProtocolGateSentinels`. The lenient-load doctrine
(#1960) is unchanged: a boot or peer-sync apply of an already-persisted
config disarms and logs rather than bricking the node; only the
operator-facing commit path surfaces the abort.

The gate is keyed on the multi-zone **shape**, not the action, so it
covers both directions of misrepresentation — narrowing a `deny`/`reject`
(fail-open) and narrowing a `permit` (a fail-closed correctness break). A
**single-zone** scope emits `singular == the one zone` and an unscoped
global emits neither side, so neither can be narrowed by a singular-only
reader and neither is gated; that keeps the disarm blast radius to
exactly the misrepresentable population.

**Why it went 5 -> 6 -> 7 inside the same PR.** #6691 round 8 shipped v5 with a
refused-netdev index that refused a netdev as soon as ANY row was unbindable for
it; round 9 replaced that with EVERY-owner unanimity. Those two readers accept
identical bytes and plan DIFFERENT bindings — a round-8 v5 helper drops a zoned
VLAN sibling of a flagged parent where a round-9 v5 helper keeps it. A version
whose meaning depends on which round produced the binary is not a version, so it
moved. Round 10 then moved it again, for a NEW FIELD:
`FabricSnapshot.parent_unbindable`. None of 5, 6 or 7 has ever shipped (#6691 is
unmerged), so the bumps cost nothing, and the Go-side assertion is now an
EQUALITY (`ProtocolVersion != secureTunnelSnapshotProtocolVersion`) rather than
`> 4`, which stayed green at the colliding value.

**What v7 adds, and why a row-derived index was not enough.** The unanimity rule
is only as good as its enumeration of OWNERS, and a unanimity over an EMPTY
bucket answers "not refused" — right when nothing emits the netdev, catastrophic
when something does and was not counted. A fabric MEMBER needs no interface
stanza: `set interfaces fab0 fabric-options member-interfaces ge-0/0/0` pushes
that netdev into the ingress-adjudication map and the RSS allowlist (and into the
Rust candidate loop) with ZERO interface rows owning it. Measured on the round-9
head with a live-xfrm `ge-0-0-0`: `rows OWNING ge-0-0-0: 0`, both `refuses*`
false, the netdev present in both sets. Round 9's four fabric guards asked the
right question of an oracle that could not answer it.

Round 10 fixed the ORACLE rather than the loops, which are unchanged. An emitted
fabric parent IS an owner of its netdev, so it carries a verdict —
`fabricParentUnbindable` (`pkg/dataplane/userspace/fabric.go`), which hands a
synthetic row to the SAME `netdevExclusionClasses` table an interface row is
judged by, so a class added there covers fabric parents automatically — and it is
tallied like any other owner. Being ownerless is NOT itself a refusal: the
reference cluster authors exactly this stanza with no row for the member, so
refusing on absence would strip the fabric parent out of every cluster this
project runs. The verdict rides the wire because the Rust plane cannot recompute
it: half the evidence is a Go-side RTM_GETLINK dump of kernel link kinds. That
dump is also now taken ONCE per snapshot and shared by the row builder and the
fabric builder, so two samples of a changing kernel cannot put one netdev's
owners on opposite sides of the unanimity.

**Round 11: one device, one verdict.** Round 10 rested on an invariant it stated
and did not have — that a BASE row and a fabric parent on the same netdev never
disagree, "since production computes both from identical config fields and the
same kernel sample". Two ways to produce the disagreement were then measured, and
because the unanimity rule reads a disagreement as an ADMISSION, each was a
fail-open on a netdev the only row describing it had refused:

- **A canonical alias.** `LinuxIfName` maps `/` to `-` and nothing else, so
  `gr-0/0/3` and `gr-0-0-3` are one device under two authored names — and both
  are legal. (When this was written the reason was that a fabric member had to be
  slot-spelled with slashes for `InterfaceSlot` to resolve it to a node, while
  the interface stanza's name is a wildcard. #8829 taught `InterfaceSlot` the
  dash spelling, so BOTH spellings now resolve — the two names remain legal and
  remain one device, so the collision this round is about is if anything easier
  to reach, not harder.) `validateInterfaceNameCollisionStrict` cannot object:
  it compares authored interface-map KEYS and there is only one. The verdict's exact map
  lookup missed the stanza's `tunnel` and voted bindable against an unbindable
  row. Fixed by keying the lookup on the NETDEV (`interfaceConfigForNetdev`).
- **A re-sampled kernel.** `SyncFabricState` rebuilds the fabric rows from a
  FRESH xfrm sample and writes them back beside interface rows that only a full
  build re-derives. Neither plane replans on that path (`update_fabrics` swaps
  `snapshot.fabrics` in place; `replan_queues` runs only from the apply path), so
  the next partial republish shipped a verdict the Go ingress map had never seen
  — and an ifindex in that map with no READY binding is `drop_degraded_transit`.
  Fixed by `alignFabricVerdicts`: the refresh carries MACs, ifindexes and link
  state, and the VERDICT stays the applied snapshot's until a new one is applied,
  which is the only moment both planes recompute together.

Fixing both would still leave the next such divergence a fail-open, so the RULE
changed too: **a fabric parent votes only where no interface row owns the
netdev** (`snapshotNetdevVotes`, mirrored by the `owners == 0` guard in Rust's
`snapshot_refuses_parent_netdev`). That preserves round 9 exactly for row-owned
netdevs and round 10 exactly for ownerless ones, and it is never less refusing
than either — suppressing a bindable fabric vote can only turn "not refused" into
"refused". The disagreements the rule still tolerates are between a UNIT row and
its base, which is the case the round-9 argument was actually about.

The secure-tunnel bump carries the matching gate,
`ensureSecureTunnelProtocolLocked`, with sentinel
`ErrSecureTunnelProtocolIncompatible` (also registered in
`requiredProtocolGateSentinels`). It arms off
`snapshotRequiresRefusalProtocol`, which reads the SNAPSHOT the caller is
publishing rather than re-deriving it.

Its scope is derived from the SAME enumeration the verdicts are
(`snapshotNetdevVotes`), and that is a round-11 repair with a specific cause:
round 10 added a second producer of verdicts and taught the tally about it by
hand, while the gate kept its own walk of `snap.Interfaces` — so the gate was
silent for exactly the verdict the v7 bump exists for. An ownerless xfrm fabric
parent shipped a v7 snapshot to a v6 helper, which refuses it on the
exact-equality version check, and the commit reported success while the helper
stayed armed on a plan that binds the refused netdev. Each contributor now
declares for itself whether its verdict needs the wire, and
`TestEveryNetdevProducerIsEnumerated` zeroes each snapshot section in turn to
DISCOVER producers — a section that changes the emitted netdev set but not the
enumeration reds under its own field name, so a third producer cannot repeat
this. Until #7020 that sentence was true of the doc and not of the code: the
sweep zeroed only `Kind()==Slice` fields and compared the emitted set's SIZE, so
a producer reached through a map, pointer, or nested struct was never zeroed,
and a field that swapped WHICH netdevs are emitted without changing HOW MANY
scored equal and went unreported. It now zeroes every settable field and
compares membership (`sweepNetdevProducers`). `TestNetdevProducerSweepWidening`
varies the two widenings independently over a synthetic snapshot carrying one
instance of each blind spot, so neither is inert — and its widest row calls
`sweepNetdevProducers` itself, so narrowing production back to either bound reds
it. The enumeration is still a FLOOR, not a census: a JOINT producer — two
fields that both emit netdev N — stays invisible, because zeroing either alone
leaves N emitted. That residual is asserted in every row rather than left as a
comment. The PRIMARY assertion is membership-based and type-independent, so a
producer the sweep never names is still covered by it (#7018 records the
matching correction on the verdict-scope caveat: only `vote.counted()` is
single-sourced with production, and the fallback-role classification four lines
below it is a re-typed literal that the old "the ROLE axis" wording covered by
implication and not in fact). Round 8 hand-mirrored the builder's walk here and claimed the
two "cannot diverge"; a review round measured them diverging, because the mirror
took a SECOND RTM_GETLINK dump and an xfrm device visible to the builder and gone
by the gate produced a flagged snapshot with a silent gate — the pre-v6 helper
stayed armed on its previous-good image. Reading the rows makes "arms iff the
snapshot carries a flagged row" true by construction, and costs no dump at all. Since #6691 round 8 the flag has TWO
halves — config ownership (`Config.SecureTunnelNetdevForRef`) and the
kernel's link kind (`liveXfrmNetdevs`) — because a stale live xfrmi is exactly
the case an operator cannot fix by editing the config. Scoped that way, an
operator with neither route-based IPsec nor a leftover xfrm device is never
blocked by a helper-version mismatch that cannot affect them. The kernel half
costs one `RTM_GETLINK` dump per SNAPSHOT BUILD (the builder, once, for all
rows) — not one per gate call, and the gate itself takes none. The dump
retains partial links returned with `ErrDumpInterrupted`, and reports that
error: the snapshot can exclude known xfrmi names, while the RSS allowlist
degrades rather than treating absence from an incomplete classification as
permission to reshape the device (#12710).

**The gate arms on an OBSERVED version, never on the absence of one** (#6691
round 10). `lastStatus.ConfigSnapshotProtocolVersion == 0` is two states with
opposite verdicts — "no helper has ever answered" (nothing to be incompatible
with) and "a helper answered without the field" (genuinely too old) — and the
value alone cannot separate them, so the observation is recorded explicitly:
`setLastStatusLocked` / `clearLastStatusLocked` move `lastStatus` and
`helperStatusObserved` together at every assignment site, and the gate returns
nil when nothing has ever been observed. Without it the gate armed on silence,
which is reachable: the deferred-worker arm
(`manager_worker_arm_5134.go`) calls `ensureRequiredSnapshotProtocolLocked`
BEFORE any helper liveness check, so a pending-XSK re-apply attempted while the
helper was down disarmed the dataplane and aborted the commit on a reading that
never happened. The three sibling required-protocol gates keep the older
behaviour pending #7002, which has to weigh each one's own fail-closed argument.

If the disarm ITSELF fails, the helper is still armed on its
previous-good snapshot — and on a publish path whose classifier BPF maps
were already mutated in place, the shim would be redirecting transit to
XSK against maps a generation ahead of what the helper is enforcing. So
`disarmSnapshotProtocolFailClosedLocked` additionally drives
`userspace_ctrl` to `Enabled=0` on exactly the two paths that pass
`mapsMutatedInPlace=true` to `publishPreparedSnapshotFailClosedLocked` (Compile's
`samePlanRefresh` and `syncSnapshotLocked`), dropping transit to the
kernel-only fail-closed posture. The wrap preserves the gate sentinel, so
the commit still aborts.

**Residual: this version is node-LOCAL (#6650).** The snapshot protocol
version governs the daemon↔local-helper socket only; it never crosses the
cluster heartbeat. In a mixed-version HA pair, node A (v4) commits a
multi-zone scope, its own gate does not fire because its own helper is
v4, and `pushCommittedConfigToPeer` ships the config TEXT to node B —
whose v3 daemon compiles it and narrows the deny against its own v3
helper. That is the same fail-open relocated from "old helper" to "old
peer node", and it is NOT closed here: closing it needs a scope signal on
the config-sync/heartbeat wire. Tracked as #6650.

### Control-socket request size cap (#2523, #2744)

Each control-socket request is a single newline-delimited JSON body. The
helper reads it into memory before any schema validation can run, so a
malformed or compromised local caller could otherwise stream an
unbounded line and force a runaway read allocation. Both sides therefore
bound a single request to a fixed ceiling, **in lockstep**:

- **Rust receiver** — `MAX_CONTROL_REQUEST_BYTES` in
  `userspace-dp/src/protocol/control.rs`. The accept loop reads at most
  `cap + 1` bytes via a `take`-bounded `read_until`; a body that hits the
  cap without a terminating newline is rejected before decode
  (fail-closed: daemon alive, stale config retained, one log line).
- **Go sender** — `MaxControlRequestBytes` in
  `pkg/dataplane/userspace/process.go`. A pre-flight check serializes the
  request and, if it would exceed the cap, returns an actionable
  operator-facing config error **at apply time** instead of letting the
  helper reject it silently after the config is already committed.

**The RESPONSE direction was byte-unbounded until #9003, and this section used
to be silent about it.** Four sites decoded a helper (or Kea) reply with a bare
`json.Decoder` — `boot_probe.go`, both round trips in `process_control.go`, and
`pkg/dhcpserver/lease_sync.go`. All four set an absolute connection deadline, so
the accurate description was **byte-unbounded, deadline-bounded**; over AF_UNIX
a 3 s deadline still admits GB-scale allocation at memory bandwidth, and
`ControlResponse` carries four unbounded slice fields (`SessionDeltas`,
`IdleLeases`, `DisplayLeases`, `SessionCounters`) whose contents are RETAINED
rather than transiently buffered. Each decode now runs through a
`LimitReader` at `MaxControlResponseBytes` (= `MaxControlRequestBytes`) or, for
Kea, `maxKeaResponseBytes`. The census
`TestEveryHelperResponseDecodeIsBounded9003` asserts all four rather than
sampling one — the originating report counted three and missed the fourth.

**Sizing (#2744):** the dominant scaling dimension is NOT policy/NAT/route
count (a hand-authored config is a few MB) but **dynamic-feed-backed
address books** — `AddressBookSnapshot.prefixes_v4/v6` carry feed
prefixes inline as CIDR text (`buildAddressBookTableWithFeeds`,
`pkg/dataplane/userspace/policies.go`), bounded only by a per-line
scanner cap in `pkg/feeds`, not a total-entry cap. The original #2523
ceiling was 16 MiB and could reject a *legitimate* feed-heavy
`apply_snapshot` (~500K IPv6 CIDRs ≈ 20+ MiB). #2744 raised the ceiling
to **64 MiB** — `64 MiB / ~45 B per IPv6 CIDR ≈ 1.4M prefixes`, well
above realistic large threat-intel feeds while still bounding a single
request's read allocation to a fixed DoS guard. **The two caps MUST stay
identical**; the relationship is pinned by
`TestControlRequestCapLockstepWithRust` (Go) and the
`legitimate_feed_above_old_16mib_cap_is_now_accepted` /
`request_above_new_cap_is_still_rejected` fail-on-revert tests (Rust).

### Control-socket round-trip deadline (#4036)

The Go sender (`requestDetailedLocked`, `pkg/dataplane/userspace/process_control.go`)
sets a single read/write deadline on the control connection covering the
whole round-trip: write the request body, then block on the helper's JSON
response. The helper reads the whole body, decodes it, **applies** it, and
only then writes the response, so the deadline must cover the helper's apply
time — not just the socket transfer.

The deadline is **sized to the serialized request length** rather than fixed.
A fixed 3s was correct for the small frequent requests but too short for a
large `apply_snapshot`: at the 64 MiB ceiling the helper must decode ~1.4M
feed-backed address-book CIDRs, build the address-book LPM tables, plan
bindings, and reconcile AF_XDP before replying, which can exceed 3s. Under
the fixed deadline Go's `Decode` timed out and reported the apply **FAILED**
while the helper had actually applied the snapshot and the dataplane was
forwarding live with the new config — a spurious commit failure that could
trigger a needless rollback/retry or a false HA dp-failure.

`controlRoundtripDeadline(bodyLen)` computes the deadline: it keeps the
historical **3s base** for any sub-1-MiB request (so the 1/s status poll and
the small forwarding/HA/session requests are byte-for-byte unchanged and the
poll stays responsive per the #182 contention discipline) and adds **1s per
mebibyte** on top, capped at **120s**. At the 64 MiB request ceiling this is
`3s + 64s = 67s`, comfortably under the cap — generous enough for a legitimate
feed-heavy apply while still bounding a genuinely-hung helper (the caller holds
`m.mu` across the round-trip, so an unbounded wait would freeze status polls
and session installs). The length is the same `len(body)` the #2744 pre-flight
already serializes, so no extra marshal. The dedicated session-sync socket
(`requestSessionSync`) keeps the flat 3s: it carries only small per-session
installs; the bulk session export/drain paths run over this main control
socket and so already get the scaled deadline. Sizing math and a fail-on-revert
round-trip (a slow-but-successful large apply that trips a fixed 3s but not the
scaled deadline; a hung helper that still times out) are pinned by
`control_socket_deadline_4036_test.go`.

### Stop bound on control round trips (#8526)

The scaled deadline above is generous on purpose, and that generosity collides
with the unit's stop budget. `m.mu` is held across a control round trip by a
whole CLASS of `*Manager` methods — **21** at the time of writing, including
`UpdatePolicyScheduleStateWithLatch`, `UpdateRGActive`, `PublishRouteOverlaySnapshot`,
`ensureProcessLocked`, and the 1 Hz `statusLoop` — so the reachable **67s**
bound is also the reachable bound on how long anything can wait for `m.mu`.
The count is not pinned in prose anywhere: a hand census written for this
issue said sixteen and was already stale (it missed the #8121 idle-lease pair
and three `manager_status.go` / `manager_sessions.go` methods), so
`TestEveryControlCallerHoldsTheManagerMutex8526` recomputes and logs the list
on every run. `TimeoutStopSec` is **20s**
(`test/incus/xpfd.service`), a 3.35x overrun, and two stop paths wait on
exactly that lock:

- `Manager.Close` / `Manager.Teardown` take `m.mu` before `stopLocked`; and
- `runShutdownSequence` calls `d.stopPolicySchedulerLoop()` early, which ends
  in an **unbounded** `d.schedulerWg.Wait()`. The goroutine it joins is the
  policy scheduler, whose `updateFn` is `UpdatePolicyScheduleStateWithLatch`. A tick
  inside a 67s round trip stalls the whole shutdown sequence before FRR stop,
  RA withdraw, VRRP stop and dp teardown have run at all.

A SIGKILLed xpfd never reaches `disableCtrlBeforeTeardownLocked`, so the XDP
shim is left `ctrl`-enabled redirecting transit into the XSK fds of a helper
systemd is about to kill alongside it — transit blackholed until the next
start.

**The fix does not narrow any critical section.** Releasing `m.mu` around the
round trip in `UpdatePolicyScheduleStateWithLatch` would fix one door out of 21 (one of
the others runs every second), and the long hold is not
incidental: that method builds the snapshot from manager state, publishes it,
and commits `m.generation` / `m.lastSnapshot` / `m.publishedSnapshot` from the
same critical section. Dropping the lock across the publish opens exactly the
window where `m.policySchedulerActive` and the helper's live snapshot disagree
— the #3780 stale-permit failure the error return exists to prevent.

Instead, `m.mu` keeps its scope and the **I/O performed under it becomes short
once a stop is in progress**. `Manager.BeginControlShutdown`
(`control_shutdown_8526.go`) pulls every in-flight round trip's connection
deadline in to `controlShutdownCutover` (500ms) and caps every round trip
started afterwards at `controlShutdownCeiling` (= `controlBaseDeadline`, 3s, so
it is a no-op for every small request the teardown itself issues and binds only
on a large `apply_snapshot` that slipped past the daemon's apply fence). One
site fixes the whole class, because every member reaches the socket through
`requestDetailedLocked` — and `TestControlDeadlineHasExactlyOneSite8526`
asserts, as an EXACT set rather than a lower bound, that no other function in
the package sets a socket deadline of its own.

**Lock order.** `ctrlIOMu` guards the in-flight connection set and the
shutdown latch, and is a **leaf**: nothing holding it acquires `m.mu`, and the
only legal order is `m.mu -> ctrlIOMu`. `BeginControlShutdown` takes `ctrlIOMu`
alone, which is what lets it run — and cut the round trip — while another
goroutine holds `m.mu` across that very round trip. Registration and
`SetDeadline` happen under the same `ctrlIOMu` acquisition, so a cut cannot be
overwritten by an arm that was already computing its deadline.

**Callers, and why the latch is scoped.** There are two entry points, and the
split matters:

- `BeginControlShutdown` (cut **and** latch the ceiling) has exactly one
  caller: `runShutdownSequence`, at the very top of the daemon teardown, ahead
  of the `applySem` drain, `wg.Wait()`, and the `schedulerWg` join. The process
  does not return from there, so the latch cannot outlive the stop.
- `Manager.Close` and `Manager.Teardown` call `cutInFlightControlIO` — cut
  only, **no latch** — before taking `m.mu` (armed after the acquisition it
  could never run, because the acquisition is what is blocked).

`Teardown` must not latch because it is **not terminal**: the bootstrap
rollback (`enterBootstrapMode`, `pkg/daemon/bootstrap.go`) tears the dataplane
down and deliberately keeps the object *"so a later confirmed commit re-arms
it via `runBootstrapExitStartup`"*. A latch there would cap every subsequent
apply at `controlShutdownCeiling` for the life of the daemon, re-opening the
#4036 false timeout on the first feed-heavy commit after a bootstrap rollback.
`Close` is treated the same way rather than reasoned about separately, because
the argument for latching it is only that it happens to be terminal today.

The daemon reaches `BeginControlShutdown` through an optional interface
(`controlShutdownBounder`) against the `*LegacyDataPlaneAdapter` it actually
holds, so the adapter's pass-through is load-bearing: without it the assertion
silently stops matching and nothing fails to build.

Pinned by `control_shutdown_8526_test.go` (in-flight cut, post-stop ceiling,
the clamp firing *only* after a stop, the non-latching `Close`/`Teardown`
contract, the leaf lock-order rule, the adapter pass-through, and the
cut-before-lock ordering inside `Close`),
`control_shutdown_census_8526_test.go` (every control caller holds `m.mu`;
exactly one set of deadline sites), and
`pkg/daemon/daemon_control_shutdown_8526_test.go` (the shutdown-sequence call
site, its position ahead of the scheduler join, and compile-time assertions
that both userspace types still satisfy the interface). Every behavioural cell
is time-bounded, because the mutant fails by hanging.

### What forces a helper restart, and what does not (#8899)

Two predicates decide whether a config change needs the helper process
restarted, and they answer **different questions**. Conflating them is what
#8899 was.

| predicate | question | covers |
|---|---|---|
| `snapshotBindingPlanKey` | did the AF_XDP **binding plan** change? | workers, ring entries, and the interface/fabric topology |
| `configEqual` | did the helper's **process identity** change? | `Binary`, `ControlSocket`, `EventSocket`, `StateFile`, `Workers`, `RingEntries`, `PollMode` |

`configEqual` is defined as equality of `helperSpawnIdentity` — the values
`ensureProcessLocked` actually puts on the command line and binds its sockets
to, **after every default is resolved**. Two of those fields have resolvers
(`PollMode` "" → `busy-poll`, `EventSocket` "" → derived beside the control
socket), and comparing either raw reports a difference that does not exist in
the spawned process: an operator writing a default down explicitly would restart
the dataplane on a commit that changes nothing. Both instances shipped — the
second was found only because the first was fixed and someone checked its
sibling. Defining the comparison *as* the resolution is what makes a third
impossible rather than merely checked for.

The plan key is deliberately **insensitive** to process identity, and must stay
that way: it also gates the same-plan refresh exception that lets FIB-only
updates through during XSK startup, and it must not churn when a tunnel appears
or moves (see the four-call-site note in `ingress_exclusions.go`). Widening it
to cover process identity would be the wrong fix.

**The defect (#8899):** during the pending-XSK-startup window the restart
trigger consulted only the plan key. A config changing solely the binary, a
socket, the state file or the poll mode left the key unchanged, so the trigger
could not fire — and the branch then recorded the **desired** config as running
and returned apply-success while the child kept its original argv and socket.
Recording the desired config is what made it non-self-repairing: a later
**identical** apply compares against it, sees no change, and does not restart
either, so *reapplying the same config* — the obvious operator recovery — is
exactly the one that cannot work. `manager_compile.go` now also consults
`processRestartRequiredDuringStartup`, which wraps the `configEqual` the normal
apply path already used.

**Every field of `config.UserspaceConfig` must be classified as one or the
other**, and `process_identity_restart_8899_test.go` fails until a new one is.
The classification is not "everything restarts": the ten fields outside
`configEqual` are applied by the **daemon** out of band — CPU governor, netdev
budget, RSS indirection and ethtool coalescence go to sysfs/ethtool in
`daemon_apply_tail.go` — or travel inside the snapshot (`SharedUMEM`), or are
diagnostic (`RetiredKnobsSeen`). Adding those to `configEqual` would restart the
dataplane on a CPU-governor change, which is a worse defect than the one being
fixed.

## Limitations and Mixed Boundaries

This section is a high-level architecture note. The authoritative current gate
is [`userspace-dataplane-gaps.md`](userspace-dataplane-gaps.md).

**Still explicitly tracked for eBPF retirement:**
- Source NAT pool mode: userspace-v1 deterministic pool selection and
  fail-closed runtime handling for missing pools, empty pools, invalid pool
  inputs, wrong-family-only pools, and allocator failures have landed.
  Helper-local non-HA per-pool `persistent-nat` lease reuse and pool
  allocation/exhaustion counters have landed. #1449 closes HA behavior as an
  explicit userspace capability gate because persistent leases are not
  synchronized. Helper-restart reset and mixed-backend selector parity are
  documented contracts, not active #1377 blockers.
- SYN-cookie flood protection closeout: bounded SYN-ACK/RST TX, snapshot key
  publication (#9173: an HMAC base from the cluster authentication-key, or a
  per-daemon-start random secret on a standalone or unkeyed node, from which
  the helper derives a key that rotates just under hourly), fail-closed behavior
  when a published ring has no usable base, status counters, and gate removal
  are wired. Any final live
  HA/flood artifact belongs with #1477 on the source-removal candidate.
- RFC 2697/2698 three-color policer closeout: #1375 now preserves
  token/counter state across compatible in-process snapshot refreshes and
  admits the reviewed color-blind `then discard` runtime slice. Sharded/packed
  state, HA/restart continuity, non-drop color actions, and broader perf
  evidence are production follow-ups, not active feature-gap blockers.
- Port mirroring closeout: #1376 now has bounded userspace runtime admission,
  with final mirror-fidelity or pressure-survival artifacts belonging in #1477
  if the source-removal candidate needs them.
- Dataplane event closeout: #1379 is closed for policy-deny, screen-drop, and
  filter-log emission. Final live syslog proof, if required, belongs with
  #1477.
- `show system buffers` BPF-map display retirement: #1380 is closed for the
  current helper schema. Userspace mode uses helper status, preserves the
  active-session footer, renders session/flow utilization from Rust-owned
  helper denominators, and keeps neighbor values as counters until Rust owns a
  bounded neighbor-cache capacity.

**Handled outside the AF_XDP forwarding fast path:**
- ARP, NDP, local management traffic, and other kernel-owned packets are passed
  to cpumap/kernel handling.
- IPsec/XFRM and GRE transit use kernel/pass-through or tunnel-specific
  handling where required. Host-terminated IPsec (ESP/AH/IKE) is
  recognized by `stage_ipsec_passthrough_check` (Stage 11) and reinjected
  toward the kernel XFRM stack. Stage 11 runs BEFORE the per-zone
  host-inbound admission gate; raw ESP/AH and the IPsec data plane are
  **exempt** from it (the SA is the authorization — ratified #3616 Option
  A), but a **NEW inbound IKE initiation is GATED** on the ingress zone's
  `system-services ike`/`ipsec` (#4323 Option B). `classify_ipsec_admission`
  splits the two by the ISAKMP Responder SPI: an all-zero Responder SPI is
  the first packet of a new exchange (gated); a set Responder SPI is only
  admitted as a reply of a LIVE exchange — #6471: on the secondary path
  (DNAT-to-self / GRE-inner) a set-SPI packet must match a seeded exchange
  (Initiator SPI, peer IP, local IP), installed only AFTER the gate admits a
  zero-Responder initiation, with a 4096 cap + 24h sliding idle reap, so a
  forged set-SPI packet can no longer mint its own admission (the pre-#6471
  text here called every set-SPI packet unconditionally exempt). A denied NEW IKE
  is a silent drop (`host_inbound_denied_packets` +
  `RT_FLOW_CLOSE_REASON_HOST_INBOUND`) so it never reaches the local IKE
  daemon. The PRIMARY host-inbound enforcement for direct IPsec-to-self is
  the kernel nftables chain (`pkg/daemon/daemon_nft.go`), with the same
  ESP/AH-global-accept + NEW-IKE-gate + established-first semantics; the
  #4323 gate brings the SECONDARY AF_XDP path (DNAT-to-self, native-GRE
  inner) to parity. The synthetic Stage-11 reinject decision keeps
  `local_ifindex` = 0 (a non-zero value would divert it into the GRE
  local-tunnel-delivery channel and mis-deliver IPsec-to-self); the #4323
  gate is a separate admit check BEFORE the reinject, never a routing-
  decision change. See `userspace-dp/src/afxdp/forwarding/README.md` and
  `docs/research/3616-ipsec-host-inbound/plan.md`.
- Packets failing forwarding resolution can enter the bounded slow path,
  but ONLY for the slow-path-eligible dispositions: `LocalDelivery`,
  `NoRoute`, and `MissingNeighbor`
  (`ForwardingDisposition::is_slow_path_eligible`, the single source of
  truth). #7480 / #16021 / #19239: `NoRoute` is additionally ADJUDICATED
  against the computable zone pair in its own `poll_descriptor` arm before the
  trailing chokepoint — a denied frame is downgraded to `PolicyDenied` and
  refused there. For a base NoRoute (`egress_ifindex: 0`, `to_id == 0`) with a
  zoned ingress, `evaluate_policy_result_l3_aware_unresolved_egress_at` walks
  transit exact-pair DENY/REJECT (deny-only), transit `from-zone any to-zone
  <z>` DENY/REJECT (deny-only) merged in config order with `to-zone any`,
  both-any, and `junos-global` (`Any` to-zone plus transit to-zone-scoped
  DENY/REJECT, matching the known ingress), falling back to the default action
  only when unmatched: egress-scoped PERMITs (exact-pair, `from-zone any
  to-zone <z>`, or to-zone-scoped `junos-global`) do NOT rescue it, whereas an
  eligible egress-unconstrained PERMIT (or default-permit when unmatched) still
  delegates. It stays slow-path eligible because #7409 bounds the kernel/helper
  FIB divergence without closing it, so a PERMITTED NoRoute frame must still be
  delegated.
  **#9522 owns the cap crossing in the fail-closed direction.** The #8355
  learned-route cap still declines the ENTIRE import above ~65,000 kernel
  routes, so every dynamically learned destination resolves `NoRoute` for a
  reason that has nothing to do with the destination. The previous #9054
  exception restored pre-#7480 kernel delegation while the flag was set; that
  made every kernel-routable destination the helper did not import eligible
  for transit with no zone policy, session, NAT or screen. The arm still calls
  `noroute_policy_denial_gated`, but the entry point now ignores the cap for
  disposition: capped and uncapped NoRoute frames take the same policy path,
  and a deny is downgraded to `PolicyDenied` and dropped. The only normal
  delegation predicate is a policy `Permit` result. The cap flag remains
  diagnostic state, reported by `xpf_learned_route_import_capped`.
  Snapshot protocol **27** refuses a v26 helper that would still delegate the
  capped frame. The flag never reaches an ordinary zone-pair verdict.
  **#9654: whether the box is capped NOW is reported, not inferred.** Helper
  status carries `learned_route_import_capped`, projected by
  `Coordinator::learned_route_import_capped_now`. The value comes from the
  PUBLISHED runtime view (the state workers load, not the coordinator's
  candidate `forwarding`), and it is reported only while at least one worker
  record is live. With no live worker the key is omitted, and absence means
  unknown. That covers a teardown, the time before the first worker
  registers, a first-worker spawn failure, and every worker dead. The daemon
  decodes the field as `*bool` and exports `xpf_learned_route_import_capped`
  only when it is present, so a helper that predates the field reads as
  unknown, never as "not capped". `xpf_learned_route_cap_hits_total` still
  counts capped builds, but it cannot answer this: it stays non-zero after the
  import comes back under the cap.
  `PolicyDenied`, `HAInactive`, `DiscardRoute` and — since #6664 —
  `NextTableUnsupported` are NOT eligible: reinjecting them would hand the
  packet to the kernel FIB and silently bypass a zone-policy DENY / HA gate
  / discard route (#1913), or forward an unresolvable inter-VRF next-table
  chain with no zone policy, session, NAT or screen (#6664). They are
  dropped (counted by `record_forwarding_disposition`, recycled) instead.
  `NextTableUnsupported` additionally carries its own fail-closed drop
  counter, `next_table_unsupported_drops` — exported as
  `xpf_userspace_binding_next_table_unsupported_drops_total` — because the
  deny silences the accept-path counter it used to bump
  (`slow_path_next_table_packets`), which is still exported for existing
  dashboards but no longer advances.
- Both refusal points — the filtered `maybe_reinject_slow_path` wrapper and
  the trailing chokepoint in `poll_binding_process_descriptor` — route
  through ONE function, `slow_path_admit` (#6664), so the predicate and the
  accounting cannot disagree about a frame. Before #6664 the accounting was
  duplicated per caller, and a mutation deleting the `poll_descriptor` copy
  passed the suite because no test exercised that copy's fail-closed
  accounting at the time (the `txn_run_descriptor*` /
  `txn_run_descriptor_with_reinjector` harness drives
  `poll_binding_process_descriptor` end to end — see #10522 for the trailing
  chokepoint and #13769 / #17292 for the `NoRoute` arm).
- The raw `maybe_reinject_slow_path_from_frame` primitive does NOT apply the
  filter. It has exactly TWO intentional unfiltered non-test callers, and
  neither can carry a disposition the predicate would refuse:
  the ForwardCandidate build-failure fallback in `tx/dispatch/slow_path.rs`
  (reached only from the forward-frame TX dispatch, so the disposition is
  structurally `ForwardCandidate` or `FabricRedirect`, and #1946 drops the
  latter fail-closed before this point); and the host-terminated IPsec
  passthrough in `poll_stages.rs`, which passes a SYNTHETIC decision whose
  disposition is the literal `LocalDelivery`. This paragraph previously
  named the pair as the `tx/dispatch/mod.rs` fabric fallback plus the
  build-failure fallback — the first had already become a fail-closed drop
  in #1946 and the IPsec passthrough was never listed. The enumeration
  matters: it is the whole argument for why removing a disposition from
  `is_slow_path_eligible` is enforcement rather than decoration.
  #7480 pins the set in
  `userspace-dp/tests/slow_path_admit_single_site_6664.rs`
  (`raw_reinject_primitive_caller_set_is_pinned_7480`), so a new call site
  reds a test instead of silently invalidating this paragraph. #6664 fixed
  this paragraph and the sibling comment at the build-failure call site but
  left the primitive's OWN doc block saying "ONE" — the copy a caller reads
  before bypassing the predicate — which is the gap #7480 closed.
  Note that `MissingNeighbor` IS slow-path-eligible, so a denied flow
  must be converted to `PolicyDenied` BEFORE it reaches the gate: the
  MissingNeighbor arm has its own policy evaluation (the main
  deny→PolicyDenied conversion lives only in the ForwardCandidate
  branch) and converts a deny to `PolicyDenied` — dropping and recycling
  without seeding a session or buffering for neighbor retry — so a denied
  unresolved-neighbor cold-path packet is not slow-path-reinjected (#1913).
  This deny check runs at the TOP of the MissingNeighbor arm — before the
  negative-cache fast-fail / shared-resolver enqueue AND before the kernel
  ARP/NDP probe — so a denied flow never induces neighbor-resolution
  network traffic on the egress interface, never enqueues a resolver
  probe, and never takes the dead-host fast-fail recycle path (it would
  otherwise re-probe on every packet, since denied frames are not
  buffered).
