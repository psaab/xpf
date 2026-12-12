# userspace-dp/src/afxdp/cos/

Class-of-Service scheduler. Per-egress-interface shaping, per-queue
priorities, per-flow fair share inside a queue, ECN CE-marking, and
the cross-binding redirect path that gets a TX request to the
worker that owns the egress interface.

This is the most complex sub-module in the dataplane and the place
where every recent fairness mechanism kill happened (#1236, #1237,
#1239, #1243, #1244 — see `docs/per-5-tuple/state.md`).

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Re-export hub for the sub-modules. |
| `admission.rs` | Per-flow admission gates (share / buffer caps, ECN CE-marking) + flow-fair (SFQ) queue promotion. |
| `builders.rs` | CoS interface-runtime construction. `ensure_cos_interface_runtime` sits on the steady-state enqueue path (every enqueue checks whether the runtime exists for the egress ifindex) and is `#[inline]`. |
| `cross_binding.rs` | Cross-binding redirect: routes a TX request to the owner binding of the egress, for both `Local` and `Prepared` variants. Prepared redirects release source UMEM frames through the TX shared-recycle accumulator so foreign-slot frames return to their owning fill rings. |
| `ecn.rs` | ECN CE-marking + Ethernet L3 parser. Threshold constants and the `apply_cos_admission_ecn_policy` gate live in `admission.rs` (a byte-mutation module shouldn't own admission tuning). |
| `fairness.rs` | #1229 v7 per-bucket TX rate accounting + threshold-gated EWMA. Tracks observed bits/sec per FlowFair bucket so the cap-aware MQFQ selector can compare against `Queue_BW_bps / max(1, active_flow_buckets)`. Single-writer per `FlowFairState`. |
| `fill_budget.rs` | #19311 pure `const` priority-aware UMEM fill-frame admission budget & fill-frame ECN pressure formulas (per-queue cap `rx_fill_frames / 4`, per-ingress-slot cap `rx_fill_frames / 2`, priority-exclusive `strict-high` top 1/16 reserve, quiet-queue 1/16 headroom, and 2/3 ECN pressure threshold). |
| `flow_hash.rs` | Per-queue flow-hash machinery for SFQ admission + promotion. The bucket key is the flow's 5-tuple plus its routing domain and tunnel discriminator, each mixed only when non-default, so identical 5-tuples in two routing instances or two GRE tunnels share a bucket only by chance, never by construction (#9645). A splitmix64 avalanche finalizer runs before the bucket truncation so every bit of every field can move the bucket (#15099). |
| `queue_ops/` | CoS queue primitives: accessors, enqueue/dequeue, MQFQ ordering bookkeeping, V-min slot lifecycle. Per-byte hot-path fns carry `#[inline]` to preserve cross-module inlining. |
| `queue_service/` | CoS dispatch / drain / submit subsystem. Hot-path call chain: `drain_shaped_tx → select_cos_*_batch → service_exact_*_queue_direct → drain_exact_*_to_scratch → submit_cos_batch → settle_exact_*`. |
| `token_bucket.rs` | Token-bucket lease / refill plumbing for TX pacing. Owns `COS_MIN_BURST_BYTES` (64 × MTU) — the default (unset) floor for both root and per-queue burst caps; explicit values use the one-frame floor via `cos_effective_burst_bytes` (#16545). |
| `tx_completion.rs` | TX-completion + interface timer wheel. Owns the wheel advance / cascade / wake-due slot management, the apply paths (`apply_direct_exact_send_result`, `apply_cos_send_result`, `apply_cos_prepared_result`), and the queue-scoped `DrainShape` phase counters (`guarantee`, `surplus`, `nonexact_while_exact_backlogged`). |

`queue_ops/` and `queue_service/` are sub-directories; see their own
mod.rs for further file-level breakdown.

## Where it sits

- Reads decisions from `policy.rs` (forwarding-class + DSCP rewrite).
- Driven from `tx/dispatch/mod.rs` and `worker/lifecycle.rs::poll_binding`.
- Writes per-queue / per-binding state held in `types/cos.rs`.
- Owner-only writes; cross-binding `cross_binding.rs` is the only
  legitimate path that crosses worker boundaries.

## Notable invariants

- **Two-dimensional (byte + UMEM fill-frame) admission on `FillOnSlot*` (#19311).**
  `enqueue_cos_item` enforces both payload-byte limits and priority-aware UMEM
  RX fill-frame limits (`fill_budget.rs`) for `CoSPendingTxItem::Prepared`
  items carrying `PreparedTxRecycle::FillOnSlot*` (both FIFO and flow-fair
  queues), including a priority-exclusive `strict-high` (`priority == 0`) top
  1/16 reserve so any number of saturated low-priority queues cannot starve
  control traffic, plus fill-frame ECN CE-marking at 2/3 occupancy for admitted
  ECT frames before the drop cliff. Every push, pop, rollback, flow-fair
  promotion handoff, direct exact FIFO settle/drop, demote, reset, and
  `CoSQueueRuntime::drop` maintains `CoSQueueHotState::pinned_fill_frames`
  and the worker-local `CosFillFrameLedger` on `WorkerUmem` in lockstep with
  zero locks, zero atomics, and zero hot-path allocations. Refused frames are
  tail-dropped as `admission_buffer_drops` (never ECN-marked) and immediately
  recycled to their owning ingress binding's fill ring.

- **Every selector and runnable demand check budgets the cap-aware head its
  drain takes (#19098, #19227).** Both `build_cos_batch_from_queue` and the
  exact flow-fair drains (`drain_exact_{local,prepared}_items_to_scratch_flow_fair`)
  pop through the cap-aware `cos_queue_peek_min_bucket` at
  `compute_drain_target_bps`, which skips buckets above their per-flow target.
  All non-exact selectors (`nonexact_builder_head`, #19098), all three exact
  selectors (legacy RR and GuaranteeRate waterfill Phase 1/2 via
  `exact_builder_head`, #19227), and runnable exact demand
  (`cos_exact_queue_demands_reservation`) budget that same capped head rather
  than uncapped `cos_queue_front`. Budgeting the uncapped head covered a head
  or Local/Prepared variant the drain never took: on non-exact queues the build
  returned nothing and wedged; on exact queues the empty build tripped spurious
  `TxRetryReason::NoFreeTxFrame` + `ExactServiceOutcome::NoProgress`, skipping
  `QueueTokenStarvation` parks and suppressing the non-exact fallback until own
  tokens reached the capped head. Defensively, an empty exact scratch build
  without TX frame exhaustion (`!free_tx_frames.is_empty()` on Local, or any
  empty Prepared build) now returns `ExactServiceOutcome::EmptyBuild` (never
  stamping `NoFreeTxFrame`), refunds any Phase-1 honor, and returns `None` from
  `service_exact_guarantee_queue_direct_with_info` so `drain_primed_cos_root`
  returns unspent exact-visit root credit and falls through to non-exact service.
- **Colocated turns are worker-local and bounded (#19025, #19100).**
  `queue_service::residual::build_colocated_nonexact_turn_batch` gives a
  non-exact queue on an exact class's worker a turn after exact service.
  - **Credits.** Paid from local byte and packet credits, which committed exact
    work earns at phi/(1-phi) (`v61_accrue_turn_credit`, Q32 fixed point,
    remainders rescaled across rate changes) and committed turns pay
    (`v61_settle_turn`, called from both settle arms with the submit's true
    packet count).
  - **Never the shared residual pool.** Turns are never debited to it.
  - **Turn size.** A funded turn's packet limit is enforced in the builder
    (`build_cos_batch_from_queue_capped`). The minimum is one packet per
    1 ms epoch, out of debt only.
  - **State hygiene.** A turn attempt never parks a queue, never stamps
    #18748's floor hold, and neither banks nor charges DRR `surplus_deficit`
    (#19143: `SurplusPass::Colocated` uses `max(surplus_deficit, turn_bytes)`
    directly in `select_cos_surplus_batch_filtered` without the 2 KiB
    `saved_deficits` stack array, and turn settlement skips the DRR deficit
    debit).
  - **The shipped contract and its trades:** `docs/cos-traffic-shaping.md`,
    "Colocated Non-Exact Service Beside an Exact Class".
- **Flow-fair gate is `flow_fair_state.is_some()` (#1735).** The runtime
  `CoSQueueRuntime::flow_fair()` accessor returns
  `flow_fair_state.is_some()`, NOT `config.flow_fair`. The invariant
  `flow_fair() == flow_fair_state.is_some()` is therefore structurally
  unbreakable — a `None`-state queue always dispatches the cheap FIFO
  branch and allocation is the only thing that flips the gate.
  `config.flow_fair_eligible` (the renamed `config.flow_fair`) means
  "this shaped queue MAY ever run flow-fair MQFQ" and is decoupled from
  the runtime gate.
- **Per-flow MQFQ runs on ALL shaped queues, not just exact (#1735).**
  `promote_cos_queue_flow_fair` marks every queue that reaches it
  (exact AND non-exact) `flow_fair_eligible`. Exact queues promote
  EAGERLY at build (allocate `FlowFairState` immediately, never demote —
  their V_min / v8-lease coordination assumes stable state). Non-exact
  eligible queues (best-effort / residual) promote LAZILY: a hash-free
  front-key contention probe in `cos_queue_push_back`
  (`maybe_promote_best_effort`) compares the incoming item's
  `Option<&SessionKey>` to the FIFO front structurally (NO hash) and
  promotes only on the FIRST genuinely-distinct flow. A single-flow /
  uncontended best-effort queue stays a trivial FIFO and pays zero hash
  and zero `FlowFairState` footprint — the #1183 best-effort fast-path
  boundary. Forwarding-only / transparent interfaces never build a
  `CoSInterfaceRuntime`, so their queues never become eligible.
  `promote_to_flow_fair` migrates the resident FIFO by re-enqueueing
  each item through the normal MQFQ accounting path (hashing each into
  its own bucket — correct for any flow mix). When a lazily-promoted
  non-exact queue settles fully drained for
  `COS_DEMOTE_EMPTY_SETTLE_HYSTERESIS` consecutive batch settles,
  `maybe_demote_drained_best_effort` (called at the end of
  `apply_cos_send_result` / `apply_cos_prepared_result`, after the retry
  restore) drops its `FlowFairState` box so idle queues release the
  ~232 KB footprint. Surplus DWRR across queues + MQFQ inside the
  selected queue compose for free: `build_cos_batch_from_queue` and the
  cap-aware exact drains pop via the fused select+pop pair
  `cos_queue_peek_min_bucket` + `cos_queue_pop_known_bucket` (#1763),
  both dispatching on `flow_fair()`. The MQFQ min-head-finish scan
  (`cos_queue_min_finish_bucket`, an O(N) linear scan over the active
  flow-bucket ring, N≈14 measured under iperf3 -P48) used to run twice
  per dequeue — once for the `cos_queue_front*` peek and again inside the
  `cos_queue_pop_front*` re-scan, with no queue mutation between — so the
  fused pair hands the peek's selected bucket straight to the pop and
  removes the redundant scan. A `target_bps == u64::MAX` no-cap fast path
  scans only `flow_bucket_head_finish_bytes`, skipping the dead
  `flow_bucket_observed_bps` load. Both levers are fairness-neutral by
  construction (byte-identical bucket selection and dequeue order),
  pinned by the `fused_diff_tests.rs` differential test against the
  retained `cos_queue_pop_front*` reference oracle. This also folds in
  the residual/best-effort
  queue-level → flow-level item from the #1731 research plan (its
  finding #7; NOT GitHub issue #7, which is an unrelated SNAT bug).
  Both scans (cap-aware and no-cap) gate their "chosen bucket" on
  `Option::is_none()`, NOT a bare `finish < best` compare against a
  `best = u64::MAX` seed (#hb166 T-7): a `flow_bucket_head_finish_bytes`
  that ever SATURATES to `u64::MAX` would otherwise be indistinguishable
  from the not-found sentinel and become a permanently unselectable
  active bucket whose packets never drain. This mirrors the R-8(b)/#4271
  vtime-sentinel clamp for the head-finish domain #4271 did not cover.
  Since #13062 (deep-review D1-04) the two drain families are also
  fairness-gated identically: `build_cos_batch_from_queue` samples
  `compute_drain_target_bps` once per build (#1229 v7 per-bucket cap —
  it serves lazily-promoted non-exact guaranteed queues AND
  `surplus_sharing` exact queues in Phase 3, not just FIFO best-effort)
  and runs the #917 `cos_queue_v_min_continue` gate on the
  `shared_exact` surplus path, so a surplus-draining worker can no
  longer publish `queue_vtime` far past the peer floor. Unshaped /
  non-flow-fair builds are byte-identical (`u64::MAX` target, V_min
  self-gated no-op). Since #15187 the builder also chooses its
  Local/Prepared arm from that same capped peek (not the uncapped
  `cos_queue_front` head): a mixed-kind queue whose uncapped head
  bucket is over-cap while the other kind is under-cap previously
  broke on the arm mismatch with an empty scratch on every pass and
  wedged the class permanently.
- Single-writer per FlowFairState. The owner worker that polls a
  binding is the same worker that owns the queue's
  `FlowFairState`; therefore `observed_bps` updates and reads do not
  need atomic synchronization.
- **Per-worker batch deques (#4973).** The non-exact shaped-TX path
  (`build_cos_batch_from_queue`, driven by `drain_shaped_tx` →
  `select_nonexact_cos_guarantee_batch_into` /
  `select_cos_surplus_batch_filtered`) no longer `VecDeque::new()`s a batch
  deque per selected batch. Two reusable deques (`cos_local_batch_scratch` /
  `cos_prepared_batch_scratch` on `WorkerCos`) are `mem::take`n into the built
  `CoSBatch`, then drained empty and stored back by the submit handler
  (`submit_local` / `submit_prepared`, via the now-returning
  `apply_cos_*_result` / `restore_cos_*_items`), retaining the ring-buffer
  allocation across drains — allocation-free after warmup. Each arm `clear()`s
  its scratch at entry so a store-back that left residue (a queue-torn-down
  early return returns the deque undrained) cannot leak into the next batch.
  Mirrors the #4972 `released_queue_leases_scratch` reuse pattern.
- **Cross-worker prepared-redirect copy pool (#6310).** The two
  cross-binding prepared-redirect sites in `cross_binding.rs`
  (`redirect_prepared_cos_request_to_owner{,_binding}`) must hand OWNED bytes
  to the owner worker: the source UMEM frame is recycled the instant the
  request is enqueued (`recycle_prepared_immediately_with_shared`) — freeing
  the scarce frame — and the owner consumes the bytes ASYNCHRONOUSLY on its
  own thread (it drains the per-binding `pending_tx` MPSC inbox, re-ingests
  into a CoS queue, and only copies the bytes into a UMEM TX frame at
  drain/settle). The copy is therefore genuinely required — a single shared
  scratch reused per packet would be overwritten before the owner reads it.
  Instead of a fresh `frame.to_vec()` per packet, the source worker checks a
  buffer out of a bounded per-worker THREAD-LOCAL free-list
  (`cos::redirect_pool`, `MAX_POOLED_BUFFERS`), copies the frame into it
  (retained capacity → allocation-free once warm), and moves it into the
  `TxRequest`. The pool is replenished at the exact-Local settle sites
  (`settle_exact_local_fifo_submission` /
  `settle_exact_local_scratch_submission_flow_fair`), which run on the owner
  worker AFTER the committed bytes were copied into a UMEM TX frame — so a
  recycled buffer is always dead. Thread-local pools are never shared across
  workers, so the cross-thread hand-off stays sound by Rust move semantics
  and the inbox single-consumer invariant alone (no locks, no aliasing, no
  UAF). Buffers migrate from redirect sources to owners; under the symmetric
  cross-worker CoS spread this targets (every worker both sources redirects
  and owns shaped queues), pools stay warm and the redirect copy is
  allocation-free after warmup. An asymmetric pattern just falls back to
  allocating on the depleted side and caps the buffer count on the other —
  bounded and self-healing, never incorrect. Same warmed-path allocation
  class as #4972 / #4973 / #5189; these two sites were simply never
  enumerated there.
- **A DEAD worker's V_min slot is vacated by the coordinator, not by the
  worker (#9367).** `PaddedVtimeSlot` has no TTL, generation or liveness
  input — `participating_v_min_snapshot` counts every non-sentinel peer slot
  and takes the MIN — and both worker-side `vacate()` sites (last flow bucket
  drained in `queue_ops/accounting.rs`, binding reset / HA demotion in
  `worker/cos/mod.rs`) are executed by the OWNING worker. A worker that exits
  by PANIC executes neither: the supervisor catches the unwind, sets `dead`,
  and lets the thread go, and the floor `Arc` survives because
  `coordinator/cos_leases.rs` reuses a floor while
  `f.slots.len() == num_workers`, which a panic does not change. The frozen
  `queue_vtime` then pins the cross-worker V_min while survivors' vtimes
  advance, `cos_queue_v_min_continue` never passes, and — because the
  suspension window is restored to full ONLY on a PASSING check — the window
  decays 1000 -> 64 and sticks: steady state is 8 throttled + 64 suspended,
  i.e. the fairness brake off for 64/72 = 88.9% of drain opportunities on
  that exact class. `Coordinator::vacate_worker_v_min_slots`, called from the
  same one-shot `holders_retired` CAS that reclaims NAT holder bits
  (`coordinator/status.rs`) and gated there on `atomics.dead`, releases the
  slot. It is then the only remaining writer — the owning thread has exited and
  nothing respawns it — so the single-writer contract still holds. The sibling
  `retire_all_worker_holders` selects every id, including non-dead workers, but
  now runs only after they have been joined. It retains the dead-worker-only
  V_min repair policy because teardown discards the floors map immediately
  afterward. #4254 (R-7) closed the sibling REJOIN
  door by seeding a rebuilt worker to the peer frontier; the never-returning
  door reaches the identical state and is not closed by that fix. A worker
  that STALLS without panicking is NOT covered: the poison is a property of
  the SLOT VALUE, nothing in the V_min reduction reads liveness, and the
  sweep selects on the panic `dead` flag.
- **V_min cadence persists across drain calls (#2624).** The
  cross-worker V_min sync (`cos_queue_v_min_continue` → the expensive
  `participating_v_min_snapshot` Acquire-load scan of every peer
  worker's slot) is rate-limited to the first proceeding pop and every
  `V_MIN_READ_CADENCE`-th pop thereafter. The cadence counter
  (`VMinQueueState::v_min_pop_count`) lives on the per-queue runtime, NOT
  as a `let mut = 0` local re-initialized at the top of each
  `drain_exact_*_to_scratch_flow_fair` call: under low/medium load the
  queue is drained in many small batches, so a per-call reset re-armed
  the mandatory first-pop full scan on EVERY drain, generating continuous
  cross-core cache-line ping-pong and defeating the cadence. It is
  counted over POPS THAT ACTUALLY PROCEED — a throttled drain breaks
  WITHOUT advancing it, so the next drain re-checks at the same cadence
  position (preserving the #941 hard-cap retry semantics). The counter
  advances ONLY on a CONFIRMED pop (#2646): the commit
  (`v_min_pop_count = candidate_pop_count`) is deferred past the gate
  to the point where the peek succeeds, the root/secondary budget and
  mirror-reserve checks pass, and `cos_queue_pop_known_bucket` actually
  removes the item. The gate (`cos_queue_v_min_continue`) is still
  evaluated at `candidate_pop_count` to drive the throttle / hard-cap
  accounting, but every POST-GATE no-pop exit (empty peek, wrong-variant
  head, budget miss, mirror-reserve miss, or a pop that returns None) now
  breaks without advancing the counter — so a head packet larger than the
  remaining budget no longer burns a cadence position while draining zero
  bytes (which would otherwise skip a mandatory/cadence peer snapshot and
  count a phantom pop in the bursty low-budget regime CoS targets). The
  gate-throttle path is unchanged (it breaks before the commit, as in
  #2624), so the #941 hard-cap retry semantics are unaffected. Both
  flow-fair drains (Local + Prepared) for a queue run on that queue's
  single owner worker and share the one counter, so it is a plain `u32`
  with no atomics — the same single-writer model as the sibling
  `consecutive_v_min_skips` / `v_min_suspended_remaining` fields.
- Prepared CoS items may carry frames from another binding in the same
  shared-UMEM group. Queue overflow, capacity rejection, local
  demotion, cross-binding copy, and runtime reset must thread the
  worker shared-recycle accumulator to avoid returning a foreign slot's
  frame to the current binding.
- Hot-path constants pinned in code: `RX_BATCH_SIZE = 64`,
  `TX_BATCH_SIZE = 64` (the latter paired with the CoS guarantee
  quantum). See `userspace-dp/README.md`.
- Per-byte hot-path fns are `#[inline]` to preserve cross-module
  inlining across the `pub(in crate::afxdp)` boundary; the larger
  drain/settle bodies aren't inlined (LLVM heuristics suffice).
- The TX drain caller enters `drain_shaped_tx` only while the binding
  reports at least one nonempty CoS interface and has an interface order.
  Configured-but-idle bindings skip the no-op shaped-drain call path
  entirely; nonempty bindings still call into CoS so runnable work,
  due parked queues, and shared lease epoch progress are preserved.
- `drain_shaped_tx` primes an interface root only when queued work is
  runnable now or a parked queue's wake tick is due. Not-yet-due
  parked queues skip timer-wheel advance and shared-root lease top-up
  because no queue can service on that drain call.
- **Pop-snapshot stack is cleared at batch start on BOTH drain paths
  (#785 exact, #3968 non-exact).** Each MQFQ pop pushes a rollback
  snapshot onto the per-queue `FlowFairState::pop_snapshot_stack`
  (bounded to `TX_BATCH_SIZE`); a partial-commit `cos_queue_push_front`
  pops one per RETRIED item, but a whole-batch commit consumes none and
  leaves the batch's snapshots resident. `cos_queue_push_back` clears
  them on the next enqueue, but a saturated queue is drained across
  consecutive batches with no intervening enqueue. So every batch build
  clears the stack at entry: the exact drains
  (`drain_exact_{local,prepared}_items_to_scratch_flow_fair`) and the
  non-exact `build_cos_batch_from_queue`. Any snapshots resident at
  build entry belong to an already-submitted batch and are stale — the
  submit and its synchronous rollback completed before the next build.
- Scheduler-map queues without a positive explicit scheduler
  `transmit-rate` are residual-only under a shaped root. They keep an
  effective rate for burst sizing and surplus weight, but
  `queue_service` skips them in guarantee selectors via
  `queue.config.guarantee_enabled == false`.
- Residual-only / non-exact queues keep their explicit guarantee
  service, but their surplus service is bounded while exact queues
  have demand on the same shaped interface. The bound is the residual
  root rate after reserving each backlogged exact queue's consumable
  guarantee rate — each demanding worker's measured drain rate with
  headroom once warmed up, falling back to configured rate during cold
  start and clamped per class so one shared exact queue never reserves
  more than its configured guarantee rate once (#19023; see
  "Consumable-rate exact reservation (#19023)" below). Cross-binding
  demand is imported through `SharedCoSExactBacklog` as an exact-queue
  mask plus per-slot consumable/recent rates inside the same 64-byte
  cache line. Exact queues that explicitly enable
  `surplus-sharing` remain eligible for surplus service outside the
  non-exact residual budget.
- **The colocated non-exact turn (#19025, #19023).** Shared interfaces
  meter all ordinary non-exact surplus under exact demand with ONE
  interface-wide residual token bucket in `SharedCoSExactBacklog` (private
  interfaces use the per-root bucket), so ordinary non-exact traffic is held
  to the residual, and residual one binding cannot use stays available to the
  others. The bucket is first-come and uses **reserve-before-submit** (#19144):
  - Before building/transmitting an ordinary non-exact surplus batch, the
    selector atomically reserves a bounded visit budget (capped by the visit's
    deficit and `cos_guarantee_visit_cap_bytes()`, leaving tokens untouched on
    a `head_len` miss) via lock-free CAS
    (`SharedCoSExactBacklog::reserve_residual_surplus_budget`).
  - Any unbuilt excess (`reserved - batch_bytes`, or 100% on an aborted/empty
    build via `ResidualReservationGuard`) is refunded immediately before
    transmit starts, so concurrent workers never wait on unused reservation.
  - The batch carries the exact `batch_bytes` `ResidualSurplusReservation` into
    `submit_local` / `submit_prepared`; settlement refunds
    `reserved - sent_bytes` (0 on full commit, remainder on partial commit,
    100% on `Retry`/`Drop` or root teardown), clamped to the burst ceiling and
    generation-guarded against resets (#7206 A1-b5-F4).
  - Overlapping concurrent spenders therefore strictly conserve the pool
    (`total_sent <= initial_tokens + accrued`, zero `(k - 1) * batch`
    overspend).
  #19025 added a turn for the colocated non-exact queue on a binding whose
  exact class was just served, first drawn on that bucket through accruing
  per-binding claims. #19100 removed the claims and made the turn
  worker-local: it never draws on the bucket, and it is paid from the
  worker's own turn credits (see "Colocated turns are worker-local and
  bounded" above, and docs/cos-traffic-shaping.md). If the turn sends nothing
  (a Local batch with no free TX frame), the same drain falls through to
  exact service. On a root that takes root credit per batch (#18748 Rule 2,
  extended to all shaped shared-lease roots in #19075; colocated turns run
  only on roots with an exact class), the turn is bounded by the same
  `RootGrantLimit::nonexact` as every other non-exact batch: the pool floor,
  which is on whenever the turn runs. It holds no root after the drain.
  The residual-budget and turn functions live in `queue_service/residual.rs`.
  This relaxes the strict guarantee-before-surplus order on the worker:
  before it, a colocated non-exact queue beside a TX-capped exact class was
  never visited (#19023: 0 Gb/s), and beside a busy exact class it polled
  the shared residual far less often than its peers (#19025: 0.25 Gb/s
  against 5.7). A first version gave each binding a private `residual / n`
  part instead; it double-credited intervals when n changed, stranded parts
  a slow binding could not spend and let a part larger than the worker
  starve the exact class, so it was replaced (docs/log/19025.md).
  On/off trade, re-measured on #19100 (`meas_r2_onoff_19100`,
  report-only). The shape is R2: 4 workers at 10 Gb/s, exact 24 of 25,
  offered 14 on worker 0, which is the colocated instance; exact flips idle
  and busy; 96 KB root; exact 7.00 Gb/s in every column. Each value is the
  colocated instance's rate / its longest unserved stretch / total
  best-effort:

  | on/off | #18748 alone | #19025 (claims, removed) | #19100 (shipped) |
  |---|---|---|---|
  | 100/100 us | 3.00 / 141 us / 14.8-15.0 | 2.2 / 141 us / 15.7-15.8 | 3.00 / 141 us / 14.3-14.7 |
  | 1/1 ms | 3.00 / 1.4 ms / 8.9 | 2.0 / 238 us / 8.5 | 3.00 / 196 us / 8.6 |
  | 5/5 ms | 2.25 / 7.0 ms / 8.4 | 1.9-2.0 / 1.1 ms / 8.0 | 2.37 / 200 us / 8.0 |

  On the default root, the longest unserved stretch is 141 us / 1.4 ms /
  7.0 ms on #18748 alone against 141 / 488 / 488 us on #19100. Best-effort
  is 18.0 / 16.4 / 13.4 against 18.0 / 16.4 / 12.8.

  - #19100's turns close #18748's multi-millisecond unserved stretches.
  - The colocated rate is equal or higher.
  - The cost is about 5% of total best-effort in the longer flips
    (5/5 ms: 8.0 against 8.4 at 96 KB; 12.8 against 13.4 on the default
    root). This is measured, not attributed.
  - #19025's 2.1-2.4 Gb/s trade came from its claims and its floor-hold
    stamping, which #19100 removed. A turn now reads the floor without
    stamping it.
  (#19023's over-reservation half — reserving consumable rather than configured
  rate on TX-capped or slow-polled exact workers — is now addressed via
  `exact_demand::exact_demand_rate_bytes_consumable`, below.) A
  worker that dies by panic never runs its CoS teardown, so the
  coordinator's dead-worker sweep clears its bindings' backlog slots
  (`clear_worker_cos_backlog_slots`); otherwise their last published exact
  demand would keep its rate reserved on every surviving binding. Cells:
  `queue_service/tests/colocated_share_19025.rs`,
  `coordinator/cos_backlog_dead_worker_19025_tests.rs`.
- **What counts as exact demand (#hb166 T-6(b), #18748, #19031).** An exact
  guarantee queue is in the demand mask (`exact_demand.rs`
  `local_exact_demand_mask`, published by `publish_cos_exact_backlog` through
  `SharedCoSExactBacklog::publish_demand`) while it is backlogged and either
  its OWN token bucket covers its head
  (`queue_ops::cos_exact_queue_demands_reservation`) OR it is parked on a
  per-worker v8 `ShareExhausted` under-grant while the class still has live
  aggregate `ClassCap` headroom (#19031,
  `queue_ops::cos_exact_queue_v8_undergrant_demands_reservation`). A queue
  limited by itself (empty, un-leased or aggregate-`ClassCap`-capped own-token
  park, or `EqualFlowSuppress`-enforced v8 shortfall) releases its reservation
  so best-effort does not idle the link behind a class that ships nothing. A
  queue short only of ROOT tokens keeps it, runnable or parked on
  `RootTokenStarvation`. Every exact selector checks the root before the queue
  tokens (the guarantee selectors park a root-short queue; waterfill phase 2
  and surplus-sharing exact queues skip it without parking), so under the old
  "serviceable right now" predicate a root-short queue dropped out of both
  masks, peers' surplus ran unconstrained, the greedy root lease gave its
  worker about 1/N of the root, and the exact class (capped near one worker's
  share) starved the non-exact queue on its own worker (#18748).
  - A PARKED queue's demand is decided where it parks: every exact root-park
    site calls `tx_completion::record_exact_park_demand` (a root park with the
    queue's own tokens covering its head sets
    `CoSInterfaceRuntime::parked_exact_demand` and clears
    `parked_v8_undergrant_demand`), and every exact `QueueTokenStarvation` park
    site calls `tx_completion::record_exact_v8_undergrant_park_demand` (which
    clears `parked_exact_demand` and sets
    `CoSInterfaceRuntime::parked_v8_undergrant_demand` when
    `top_up.v8_share_under_granted_room >= head_len` — i.e., a per-worker v8
    `ShareExhausted` under-grant with live aggregate class room above rounding
    dust and no `EqualFlowSuppress` enforcement). Reading those bits is O(1) on
    the per-packet publish path instead of an MQFQ head search over up to 4,096
    flow buckets, and a head change while parked (a short packet in a
    lower-finish bucket) cannot flip them. Runnable queues still compare their
    own tokens with the current head.
    - `cos_exact_queue_demands_reservation` still checks `hot.tokens > 0`
      BEFORE `parked_exact_demand`, so `#19100` colocated funded turns still
      require unspent own tokens and a live lease-set replacement
      (`release_all_cos_queue_leases`) cannot leave stale root-parked demand
      after returning tokens.
    - Separately, `local_exact_demand_mask` preserves exact demand for a parked
      queue whose `parked_v8_undergrant_demand` bit is set even when
      `hot.tokens == 0`, provided the lock-free O(1) read-only
      `v8_epoch_has_class_room` check still sees live aggregate `ClassCap`
      headroom (so peers exhausting `ClassCap` release the reservation
      immediately without waking the parked queue, preserving T-6(b)).
      `release_all_cos_queue_leases` clears `parked_v8_undergrant_demand`
      unconditionally across all roots on lease teardown / live lease-set swap
      so cached v8-undergrant demand cannot outlive the retiring lease even
      when `hot.tokens == 0`.
  - The published mask is refreshed after a drain pass that selected
    nothing (`republish_cos_exact_demand_if_changed`): a selector top-up can
    turn a queue into demand and park it on root with no enqueue, service or
    settle to publish the change.
  - Root credit on a shaped root (#18748, #19075, #19073). On a per-batch
    shaped root, `SharedCoSRootLease::acquire_per_batch` caps each individual
    batch grant at `C` (`max_total_leased`: `burst / 4` at most on bursts
    `>= 4 × tx_frame_capacity`, floored at `min(tx_frame_capacity, burst)`
    since #19051 so a small explicit root burst down to one frame still admits
    a full frame), lets exact (`pool_floor == 0`) draw from `available_tokens`
    without being blocked by concurrent peers' `outstanding_leased_tokens`, and
    bounds aggregate outstanding credit for non-exact acquires while exact is
    active (`pool_floor > 0`) at `2 * C`; credit a worker keeps in `root.tokens`
    between drains is out of every other worker's reach. Two mechanisms make
    "a worker holds root it cannot spend" impossible rather than detected after
    the fact:
    - Rule 2, no root credit held between drains
      (`tx_completion::cos_root_credit_per_batch`: every shaped root with a
      shared root lease, whether or not it carries an exact class — #18748
      for exact roots, extended to no-exact shaped roots in #19075). It
      covers EVERY batch on such a root, exact, non-exact guarantee and
      best-effort alike. The prime takes no root on such a root; each
      selector acquires root only for the batch it is about to build, after
      that batch's own gate passes (an exact queue's own tokens cover its
      head; a non-exact guarantee's tokens cover its head; a surplus visit's
      residual budget and deficit cover its head), sized to that visit
      (`acquire_root_for_batch`, `queue_service::acquire_exact_visit_root`).
      Whatever the settle did not consume goes back before the drain returns,
      on every exit (`return_unspent_batch_root_credit`). An exact queue that
      waits on queue-lease credit therefore never holds root (the crossed
      lease: worker B holding all root credit and unable to get exact-lease
      credit while worker E held all exact-lease credit and waited on root),
      a worker whose surplus the residual budget cuts takes none, and
      backlogged best-effort workers never split a small root lease cap into
      sub-frame holdings across drains (#19075). Transparent roots
      (`shaping_rate_bytes == 0`) still take the fill-to-burst path in
      `maybe_top_up_cos_root_lease`, and roots without a shared root lease
      are untouched. Roots without an exact class skip the exact-demand pool
      floor queue walk in `build_nonexact_cos_batch_with_demand` and take
      `RootGrantLimit::FULL`.
    - An exact pass that sends nothing gives its root credit back BEFORE the
      non-exact fallback (`drain_primed_cos_root`). The exact selection
      acquires for its visit against the whole pool; a V_min skip (or a short
      own-token or TX-frame pass) can leave that credit in `root.tokens`,
      and without the return the non-exact batch found it there, skipped its
      own acquire, and so skipped the pool floor below (Codex P2 on
      2c985b38fa).
    - The pool floor, demand-gated: while an exact class on the root has
      work, and for 1 ms after (`COS_EXACT_FLOOR_HOLD_NS`), a non-exact
      grant, guarantee and surplus alike, never takes the lease's AVAILABLE
      pool below one frame `F = min(tx_frame_capacity, C / 2)`
      (`RootGrantLimit::nonexact`,
      `SharedCoSRootLease::acquire_per_batch`). Exact service takes
      the whole pool (`RootGrantLimit::FULL`). With no root credit held
      between drains, an exact frame would otherwise find the pool
      best-effort had just drained, root-park for a 50 us wheel tick and
      publish demand that throttles every non-exact instance to the residual
      while it catches up. In the drain simulation the colocated non-exact
      instance fell to 0.63-0.69 Gb/s against its 1.0 floor without a floor.
      The bound sits in the same single CAS on the same packed word, with no
      new shared state.
      - "Has work" (`cos_exact_class_has_work`) is exact backlog on this
        worker (`queued_bytes`) or exact backlog a peer published
        (`SharedCoSExactBacklog::has_peer_backlog`). `enqueue_cos_item` is
        the only path that adds an exact item. It counts the item in
        `queued_bytes` before queueing it, and it publishes the backlog
        before it returns. Pops and restores leave `queued_bytes` alone;
        only a send or a drop takes it down. So this binding's own
        accounting never reads "idle" while it has exact work queued, and a
        peer sees that work from the publish on. An exact queue holds
        queue-lease credit only while it is non-empty, so lease credit adds
        nothing to the gate.
      - The hold (`cos_exact_floor_on`, `exact_work_seen_ns` per root)
        bridges the gaps of a class running below its rate. Its queue
        empties between frames. Without the hold the floor dropped each
        time, best-effort drained the pool, and the next frame turned the
        floor back on with the pool to refill past `F` first: best-effort
        lost 2-5 Gb/s at 24 and 32 KB roots. 0.25, 1 and 4 ms were
        measured; 4 ms changed nothing against 1 ms, and 0.25 ms traded the
        steady shape against the on/off ones. The hold is a trade, not a
        free gain: at 12 and 16 KB it costs best-effort 4.6-5.0 and
        2.0-3.3 Gb/s against no hold, with exact unaffected (the table
        below).
      - An idle exact class therefore costs best-effort nothing. An exact
        class waking beside saturating best-effort is served in the step its
        first frame arrives in the serial drain simulation, because the
        enqueue's publish turns the peers' floor on.
    - What the pool floor costs. With every exact class idle past the hold:
      nothing. At 12 KB best-effort carries 12.33-12.39 Gb/s (master 11.63;
      an always-on floor carried 1.68), at 24 KB 23.52 (master 19.6-20.0)
      and at 32 KB 24.78 (master 23.0-23.2). While an exact class is active,
      best-effort Gb/s beside an exact class at 8 Gb/s of 24 (four 10 Gb/s
      workers, drain simulation; exact carries 8.00 in every column):
      | root burst | shipped (floor, 1 ms hold) | floor, no hold | no floor | exact root parks, shipped / no floor |
      |---|---|---|---|---|
      | 12 KB | 3.63-3.66 | 8.30-8.63 | 4.83-5.11 | 0 / 185-198 |
      | 16 KB | 9.86-11.14 | 13.14-13.17 | 5.33-6.23 | 0 / 192-214 |
      | 24 KB | 10.89-12.09 | 9.78-9.96 | 5.75-6.20 | 0 / 240-251 |
      | 32 KB | 12.81-13.86 | 8.73-9.41 | 6.92-7.46 | 0 / 260-283 |
      | 96 KB | 16.97-16.98 | 16.96-16.97 | 13.24-13.41 | 0 / 269-291 |
      | default | 16.99-17.00 | 16.99-17.00 | 16.99-17.00 | 0 / 289-313 |
      (R5 on #18748 at 85bf4e2155.) Read it this way:
      - The floor itself is a net gain for best-effort while an exact class
        is active at 16 KB and above. Without it exact root-parks a few
        hundred times a run, and each park publishes demand that cuts
        surplus to the residual. At 10–14 KB roots (the 12 KB-class root,
        where `#19051` floors `C = 4,096 B` and `F = 2,048 B`, leaving
        `burst - F < 12,000 B`), gating sub-tick `PoolShort` yield strictly
        on `pool_floor == 0` forced every non-exact worker onto the 50 us
        timer wheel for a ~176–480 ns shortfall during the 1 ms hold,
        capping steady BE to 3.32–3.98 Gb/s (and on/off BE to 6.76–7.79
        Gb/s). `#19074` splits `RootGrantLimit::nonexact` (live exact work,
        `has_work == true`: keeps 50 us wheel backoff so actively demanding
        exact classes are never skimmed) from
        `RootGrantLimit::nonexact_in_hold` (`!has_work`, inside the 1 ms
        hold: keeps `pool_floor = F` enforced in `acquire_per_batch` while
        enabling sub-tick `next_root_retry_ns` yield for genuine pool-short
        misses with `0 < refill_ns < 50 us` and `burst - F >= head_len`).
        That lifts 10/12/14 KB steady BE to 16.51/16.91/16.99 Gb/s, wake-up
        BE to 16.51–16.99 Gb/s (1 us first exact send), and on/off BE to
        20.92–21.00 Gb/s with 0 exact root parks and 0 drops
        (`root_reservation_18748.rs`, `docs/log/19074.md`).
      - The hold costs 12 and 16 KB best-effort what it buys at 24 and
        32 KB (above). It is kept deliberately; with `#19074`'s floor-hold
        sub-tick yield, 16 KB and 24 KB steady BE also rise to 17.00 Gb/s
        with 0 exact root parks.
      - The rest of the gap below the 17 Gb/s an 8-of-25 exact load leaves
        at 16-32 KB is not the floor. While the class is backlogged, the
        residual budget reserves its configured 24 Gb/s, not its 8 Gb/s:
        the over-reservation by configured rate (#19023). Small caps
        (#19051, #19075) bound the rest.
    - Stated limits of the demand gate (Codex on 85bf4e2155):
      - First-arrival protection is a policy on observed demand, not an
        atomic enqueue-to-grant invariant. A non-exact build samples the
        gate and fixes its limit before it acquires. A worker that sampled
        "idle" after its hold expired, and acquires after a peer has
        enqueued and published exact work, still acquires against the
        whole pool and can empty it. The new exact frame then root-parks.
        Its wake (`estimate_cos_queue_wakeup_tick`) is the refill time of
        the byte deficit at the root rate, rounded up to whole nanoseconds
        and added to now. That deadline is converted to a 50 us wheel tick
        by integer division, so it is floored, then clamped to at least the
        next tick: `max(floor((now + refill) / 50 us), floor(now / 50 us)
        + 1)`. The queue may become eligible up to a tick before the
        estimated refill. The worker's next poll after that is a service
        attempt, not a guarantee: if root credit is still short, the queue
        parks again. So the delay is not bounded by one tick. At 25 Gb/s a
        1,500-byte deficit refills in 480 ns and the queue is eligible at
        the next tick. At a 1 MB/s root it refills in 1.5 ms, 30 ticks
        later, and a slow poll adds its period. The
        serial simulation cannot interleave the race. Its floor-off column
        (the same root-park on every edge, at 25 Gb/s with 1 us polls)
        measured at most 50 us per edge (R4).
      - The gate adds scans. On a root with an exact class, each non-exact
        build walks its queues for exact bytes, and when they are zero it
        reads each peer slot's published bytes (the 64-byte slot whose
        demand mask the build already loads). The demand republish after
        an exact pass that sent nothing walks the root's queues for the
        local mask even on a root with no exact class, where a non-exact
        guarantee then succeeds at once. Scheduling there is unchanged; the
        CPU cost is unmeasured.
      - Colocated turn head scans (#19100, reduced in #19143). Previously,
        while a turn was pending, each drain's turn attempt ran up to two
        `cos_queue_front` active-bucket scans per runnable flow-fair exact
        queue (`local_exact_demand_mask` plus `exact_holds_tokens`), and
        turn settlement ran an unconditional `local_exact_demand_mask` in
        `apply_cos_{send,prepared}_result` (1 settle scan on single-worker
        private roots; 2 on multi-worker shared roots, counting
        `refresh_cos_interface_activity` → `publish_cos_exact_backlog_on_cos`).
        #19143 checks the O(1) credit gates first (`!v61_funded_credits &&
        (v6_min_turn_done || !v61_minimum_credits)` → 0 scans), skips head
        scans on minimum turns and inside the pace window when
        `elapsed < 100 us || committed >= pace` (0 scans), and folds the
        funded-behind check into a single `cos_exact_queue_demands_reservation`
        walk (≤ 1 scan per runnable exact queue, O(1) for parked queues).
        Combined with #19144 deferring `local_exact_demand_mask` in
        `apply_cos_{send,prepared}_result` to private-root ordinary surplus
        debits only, turn and guarantee settle scans drop 1 → 0 on
        single-worker private roots and 2 → 1 on multi-worker shared roots
        (where `publish_cos_exact_backlog_on_cos` still runs once). On a
        4,096-bucket flow-fair exact queue (`--release`), credit-ineligible
        turn attempts dropped from 2.00 scans / 11,229 ns to 0.00 scans /
        4.6 ns, and funded-behind attempts from 2.00 scans / 11,175 ns to
        1.00 scan / 5,635 ns; pinned by
        `queue_service/tests/turn_scan_and_cleanups_19143.rs`
        (`front_scan_probe::count()` at ≥ 1,024 active buckets). The
        post-exact `republish_cos_exact_demand_if_changed` walk remains
        separate because `service_exact_guarantee_queue_direct_with_info`
        can top up or park exact queues in between (#18748 R6 P2).
    - What it costs in lease operations: on every shaped root with a shared
      root lease (#18748, #19075), one acquire CAS per batch and one release
      CAS when a drain ends with unspent credit (a partial grant, a short TX
      ring), on top of the settle's consume. `root_reservation_18748.rs` and
      `small_cap_19075.rs` measure it (uncontended per batch, all-drains
      accounting including failed drains across 16 KB / 96 KB / default
      bursts, and a six-worker contention bench run on demand);
      `docs/log/18748.md` and `docs/log/19075.md` have the numbers.
    - No `C - R` share of the root is reserved for exact demand at the lease
      (cycle 3's "Rule 1" gave a configured non-exact guarantee nothing when
      demanding exact rates covered the root and never sent a non-exact
      packet larger than `C - R`, e.g. 3,000 B at a 16 KB root). Instead,
      #19073 solves concurrent-in-flight exact starvation via
      `SharedCoSRootLease::acquire_per_batch` on the same single packed
      `state.credits` `AtomicU64` (zero new shared atomics/cache lines): each
      batch grant is capped at `C = max_total_leased`, exact acquires
      (`pool_floor == 0`) are not blocked by concurrent peers'
      `outstanding_leased_tokens` (Rule 2 holds `outstanding == 0` between
      drains and the pool floor keeps `available >= F`), non-exact acquires
      while exact is active (`pool_floor > 0`) bound total outstanding at
      `2 * C` (allowing full exact + non-exact overlap including 3,000 B P1
      frames and G1a/G2 guarantees while bounding non-exact thundering-herd
      pool drain on 12–24 KB roots), and sub-`min_bytes` misses return the
      observed shortfall with zero CASes so concurrent peers never lose
      sub-head fragments transiently. #19073 also removed the premature
      pre-submit `refresh_cos_interface_activity` call in
      `build_nonexact_cos_batch_with_demand`, which previously refunded
      in-flight `root.tokens` back to `available_tokens` before
      `submit_cos_batch` whenever a non-exact batch emptied its queue. Pinned
      in `queue_service/tests/concurrent_root_reserve_19073.rs` and
      `shared_cos_lease_tests.rs`; `docs/log/19073.md` has the measurements.
    - This replaces cycle 1's surplus-release predicate
      (`hold_root_only_for_spendable_surplus`) and cycle 2's 200 us idle
      reclaim timer (`reclaim_idle_root_credit`), both removed: each guessed
      whether held credit would be spent, and each had a counterexample (a
      low-rate class whose credit was reclaimed on the pass that woke it, a
      waiter whose poll period missed every cooldown, a holder whose
      best-effort trickle kept resetting the timer).
  - **Consumable-rate exact reservation (#19023).** Previously the reserved
    amount was always the full configured rate of every demanding exact queue,
    so an exact class held below its configured rate by its worker's TX cap
    (R2: 10 Gb/s TX cap on a 24 Gb/s class idling 14 Gb/s of a 25 Gb/s root)
    or by a slow poll period against a small explicit burst (R4 V3-2: 400 us
    poll at 12–16 KB collapsing the link to ~0.93–1.30 Gb/s) starved peer
    non-exact surplus. `exact_demand::exact_demand_rate_bytes_consumable` now
    bounds each demanding binding slot to `min(configured_rate(slot_mask),
    measured_exact_drain_rate * 19/16)` once warmed up, while falling back to
    `configured_rate(slot_mask)` during cold start (first 1 ms continuous-demand
    window, reset on empty <-> non-empty demand transitions and on inter-commit
    gaps exceeding `EXACT_CONSUMABLE_MAX_GAP_NS = 4 ms`) so waking and bursting
    exact classes are never starved, while a second `ClassCap`-cycling exact
    queue on an already-demanding worker cannot permanently reset the 1 ms
    measurement window.
    - **Zero-C2C 64-byte slot layout.** `PaddedBacklogSlot` carries
      `consumable_rate_bytes` (3-state: `0` cold-start, `1` warming, `>= 2`
      headroom-adjusted rate) plus packed class-tagged recent-exact state
      (`recent_exact_rate_and_qid` and `recent_exact_ts_and_mask`) inside the
      existing 64-byte cache line (`size_of::<PaddedBacklogSlot>() == 64`
      pinned by `const` assertion; zero extra cache lines, zero locks, zero
      allocations). Worker-local `ExactConsumableEstimator`
      (`types/shared_cos_lease/backlog.rs`) rolls an asymmetric EWMA (skip-ramp
      on first window, immediate upward attack `inst_rate >= ewma => inst_rate`
      so `+18.75%` headroom yields full `+18.75%/ms` recovery, smooth 1/4 decay
      on drops, and 4 ms `EXACT_CONSUMABLE_MAX_GAP_NS` stale-gap reset so a
      preemption pause never collapses EWMA) with shift-only `+18.75%` (`19/16`)
      headroom on exact guarantee commits (`service.rs`, `service_prepared.rs`).
      Private single-worker roots (`shared_exact_backlog == None`) reset
      `exact_consumable` on empty demand and enforce the same 4 ms stale-gap
      cold-start fallback.
    - **Class-tagged non-demanding siblings & per-class clamping.** A
      non-backlogged sibling worker actively draining exact traffic (e.g.,
      worker 1 in `V8UNDER-20g` emptying between packets) publishes class-tagged
      `RecentExactActivity` with a 2 ms freshness horizon
      (`EXACT_RECENT_RATE_STALE_NS`), counted ONLY when at least one slot is
      demanding AND the sibling's class overlaps `union_mask` (zero cross-class
      pollution from unrelated `ClassCap`-parked or newly idle siblings).
      Single-queue slots (demanding and matching recent) are clamped per-class
      on the stack (`<= configured(q)`) so a small class active on multiple
      workers never overflows into another TX-capped class's unused configured
      headroom, with an outer `configured_rate(union_mask)` cap for multi-queue
      slots. Idle demand (`demanding_slots == 0`) returns `0` immediately
      without walking `root.queues`.
    - Pinned by `queue_service/tests/consumable_exact_rate_19023.rs` (Shape A
      R2 peers-only / colocated / explicit bursts, Shape B V3-2 400 us poll at
      12–96 KB bursts, multi-exact-queue cycling & waking, cross-class
      non-pollution & per-class clamping, stall-gap recovery, private-root
      fallback, and direct `service_exact_prepared_queue_direct` tests) and
      `coordinator/cos_backlog_dead_worker_19025_tests.rs`. Exact classes whose
      consumable demanding rates sum to the shaping rate or more still leave a
      zero residual, so best-effort surplus gets nothing while they all demand
      (strict exact-over-surplus; `oversubscription-policy guarantee-rate`
      splits the root between the exact classes, it reserves nothing for
      best-effort). A non-exact transmit-rate guarantee is not surplus: it keeps
      its rate beside such demand (`exact_starvation_18748.rs`, R4's G1a/G2).
      An exact class whose v8 lease under-grants one of its workers
      (`ShareExhausted` while the class still has aggregate configured-rate
      headroom and is not actively `EqualFlowSuppress`-enforced) retains its
      reservation across that own-token park via `parked_v8_undergrant_demand`
      and a lock-free O(1) live room check (`v8_epoch_has_class_room`, #19031),
      while classes capped by their own aggregate rate (`ClassCap`, including
      multi-worker floor-division rounding dust) still release immediately under
      T-6(b). `exact_starvation_18748.rs` and `v8_undergrant_19031.rs` pin the
      oversubscribed, under-grant, and skewed T-6(b) shapes.
    - **Oversubscribed exact-class root sharing (#19091).** Under
      `oversubscription-policy guarantee-rate <fraction>` (`fraction > 0`,
      `shaping_rate_bytes = S > 0`) with a shared root lease, `ExactOversubPlan`
      takes a static L1 fast exit (zero C2C reads, zero writes) whenever
      `Proportional` mode is configured, `< 2` exact classes exist, or the
      static sum of configured exact rates on the interface is `<= S`. Only when
      configured exact rates statically exceed `S` does it read peer demand and
      fresh recent activity via
      `SharedCoSExactBacklog::peer_exact_demand_and_recent_masks` (filtering out
      the `u16::MAX` overflow sentinel so `>= 16` activity never fabricates bits
      `0..15`, while keeping `ClassCap`-cycling small classes counted in the
      global Phase-1 budget); if the active subset sums past `S` and `>= 2`
      Phase-2 classes contend, `queue_service/exact_oversub.rs` and
      `types/shared_cos_lease/exact_fair.rs` activate a lock-free two-tier
      per-class WFQ arbiter (zero WFQ writes when dynamically inactive;
      `Proportional` mode bit-for-bit untouched):
      - **Global Phase-1 / Phase-2 split & non-bypass:** Phase-1 classes fitting
        within `fraction * S` ascending by configured rate stay honored at their
        own token bucket / v8 `ClassCap` (rotating across colocated Phase-1
        queues via `exact_guarantee_rr` instead of index-0 starvation, and never
        capped to one per-batch `C` visit per 200 us epoch when colocated with a
        Phase-2 class); Phase-2 overflow classes break out of Phase 1 into WFQ
        Phase 2, cannot be re-entered in Phase 2 when unparked in Phase 1, and
        are excluded from `select_cos_surplus_batch_filtered`
        (`SurplusPass::OrdinaryExcluding`) so `surplus_sharing` Phase-2 exact
        queues cannot bypass WFQ.
      - **Two-tier per-class virtual time (`ExactOversubFairState`):** One
        64-byte cache-line-isolated `PaddedExactClassVtime` slot per
        `queue_idx` (`0..64`, allocated once per shaped `SharedCoSRootLease`,
        zero hot-path allocs; `queue_idx >= 64` is demoted behind WFQ tiers so
        it cannot starve tracked classes) tracks `vtime_ns`, isolated
        `spare_vtime_ns`, and 50 us-debounced `last_active_ns` / `last_spare_ns`
        (2 ms stale exclusion `EXACT_WFQ_STALE_NS`). Readers always load
        `last_*_ns` (`Acquire`) before `vtime_ns` / `spare_vtime_ns`; commits at
        all 4 direct-service settle sites (`service.rs` × 2,
        `service_prepared.rs` × 2) use CAS-claimed stale-high down-reset,
        lock-free `fetch_max` rebase, saturating CAS add (never wrapping
        `u64::MAX`), and `fetch_max(..., Release)` timestamps. Local Phase-2
        candidates sort on the stack by `(tier, vtime, Reverse(ordinal))` for
        intra-worker proportionality; cross-worker progress gates on
        `global_v_min + EXACT_WFQ_LAG_NS` (20 us).
      - **Work-conserving 2-stage Schmitt-trigger spare-root mode:** A dedicated
        64-byte `PaddedSpareRootState` line (`spare_since_ns`,
        `congested_since_ns`, `overflow_since_ns`, `last_obs_ns`) observes
        read-only `SharedCoSRootLease::projected_available_tokens(now_ns)`
        (loads `last_refill_ns` before `credits`, saturating `u128` clamp, zero
        CASes). Tier-1 spare arms above `high_water` after `100 us` sustained
        hold (`EXACT_WFQ_SPARE_HOLD_NS`, immune to 50 us poll refills) and
        clears via CAS after `30 us` sustained `< low_water`
        (`EXACT_WFQ_CONGESTED_CLEAR_NS`) or after a `> 2 ms` idle gap; waiting
        classes compete via `spare_vtime_ns <= waiting_spare_v_min + 20 us`
        strictly above `spare_floor`, leaving `vtime_ns` untouched for `< 40 us`
        cap-lift recovery. When `>= 2` Phase-2 classes are TX-capped and
        `proj_avail` remains above `overflow_water` for another `100 us`, Tier-2
        overflow-spare unlocks remaining uncapped peers via `tier2_spare_v_min`
        and preserves `#19023` non-exact BE surplus reclamation (resetting
        `consumable_rate_bytes` to `CONSUMABLE_RATE_COLD_START` only when
        Phase-2 WFQ defers/starves under congested root, not under sustained
        Tier-2 idle headroom).
      - Pinned by `queue_service/tests/exact_oversub_fairness_19091.rs` (all 6
        multi-worker drain-sim shapes with explicit pairwise ratio, total
        work-conservation, and non-exact leak bounds, plus `>= 2` capped
        Phase-2, all-capped BE surplus, colocated Phase-1, `surplus_sharing`
        non-bypass, `sum == S` boundary, `queue_idx >= 16 / >= 64`, dynamic
        join/leave, `Proportional` invariance, and `service_prepared.rs` parity)
        and `exact_fair.rs` unit tests.
  - Small root caps. A root with an explicit burst below four frames previously
    left its outstanding cap (`burst / 4`) below one frame and sent nothing;
    #19051 floors `max_total_leased` at `min(tx_frame_capacity, burst)` so a
    one-frame burst still makes forward progress (bounded by the 50 us wheel
    tick; `small_root_burst_19051.rs`). For caps of at least one frame
    (`C >= frame`, including `C = 4,096 B` at a 16 KB burst after #19051),
    #19075 extended Rule 2 (per-batch root credit, zero credit retained
    between drains) to shaped roots without an exact class as well
    (`small_cap_19075.rs`): 4 best-effort workers at a 16 KB root rise from
    prime-and-hold fragmentation stall (`min_worker = 0.00 Gb/s`,
    `max_unserved = 59.90 ms`) to `19.85-20.51 Gb/s` (`min_worker = 4.62`,
    `max_unserved = 0.35 ms`), matching #18748's idle-exact arm, with zero
    regression at 96 KB and default burst (`25.00 Gb/s`, and improved
    per-worker fairness: worst worker `2.20 -> 6.04 Gb/s` at 4 workers and
    `0.98 -> 3.90 Gb/s` at 6 workers). Stated limit: under real concurrency
    at a small cap, two workers can still transiently draw sub-head slices
    in the same instant; both return them at drain exit so nothing persists.
    The scope of #19075 is persistent root-credit fragmentation only;
    non-credit stalls were split to #19098 (capped-head mismatch) and #19096
    (oversize local admission).
- **Shared queue-lease conservation for non-exact lease-metered queues
  (#4265 / #5156).** A non-exact GUARANTEED queue whose configured rate
  trips `COS_SHARED_EXACT_MIN_RATE_BYTES` runs the sharded `shared_exact`
  execution policy: it drains locally on EVERY worker, so the coordinator
  attaches a shared legacy `SharedCoSQueueLease` and its class-wide
  admission is metered through that lease instead of a private per-worker
  bucket. `CoSQueueConfig::is_shared_lease_metered()` (in `types/cos.rs`)
  is the SINGLE source of truth for "this non-exact queue is
  lease-metered" — the coordinator
  (`build_shared_cos_queue_leases_reusing_existing`) and the runtime
  builder (`build_cos_interface_runtime`) both gate on it, so the lease's
  init charge and teardown give-back stay symmetric. The conservation
  invariant: every byte the queue's `hot.tokens` ever holds is acquired
  through — and returned to — the shared lease's `outstanding` word.
  Concretely such a queue starts at 0 local tokens (like an exact queue,
  NOT pre-filled `buffer_bytes`), acquires its bank through
  `maybe_top_up_cos_queue_lease` → `acquire_via_lease`, gives an emptied
  bank back at runtime in `refresh_cos_interface_activity`, and gives its
  residual bank back at worker exit / binding reset / lease-set swap in
  `release_all_cos_queue_leases`. Both give-back sites gate the
  `core::mem::take(&mut queue.hot.tokens)` ITSELF on lease presence
  (`shared_queue_lease.is_some()`), NOT on `queue.config.exact`, so a
  truly un-leased single-owner queue (exact or non-exact) keeps its
  private per-worker burst — there is nowhere to give it back. (#6272:
  the teardown site's take was originally unconditional — only its credit
  was lease-gated — so an un-leased non-exact queue's banked burst was
  wrongly zeroed on a lease-set swap; the take is now lease-gated to
  mirror the runtime `refresh_cos_interface_activity` R-5(a) path.)
  `release_unused_v8` reduces to the legacy `release_unused` for a legacy
  (v8=None) lease.
- **Queue-wide shared_exact admission limits (#11768, #16536).** The effective
  configured base is divided by active shards, with a one-frame minimum per
  worker so even very high shard counts can admit. Flow-fair shared_exact
  queues then apply the #707 prospective-flow expansion and #717 per-worker
  delay clamp over that partitioned base; high flow counts or frame floors
  can raise the sum of worker limits above the configured base. When neither
  exception binds, integer base shares sum to no more than the queue-wide
  base. Shard-count churn can leave resident `queued_bytes` above a newly
  lowered sum of limits until workers drain; this is a limit bound, not a
  strict instantaneous queued-byte invariant. Owner-local queues keep their
  existing flow-aware admission limit. The #914 per-flow BDP floor inside
  `cos_queue_flow_share_limit_with_active_shards` uses the per-worker rate
  share (`transmit_rate_bytes / active_shards`) over the worker-local
  prospective flow count, consistently with the partitioned buffer —
  using the class-wide rate there let one local elephant hold 75-100%
  of a worker's budget at low-to-moderate local flow counts (#16536).
  Single-shard callers are bit-identical to the pre-#16536 formula.
- `COS_MIN_BURST_BYTES` (64 × MTU) is canonically owned by
  `token_bucket.rs`; siblings import it via the `cos/mod.rs`
  re-export. It is the DEFAULT (unset) floor only: an explicit
  buffer/burst value is honoured as configured, floored at one
  max frame (`tx_frame_capacity`) via `cos_effective_burst_bytes`
  (#16545), so a sub-96 KB latency/burst bound is not silently
  raised to 96 KB.
- Scheduler `buffer-size <n>%` is resolved before runtime queue creation
  as `<n>%` of the interface CoS burst pool. The pool is the explicit
  `class-of-service interfaces ... shaping-rate burst-size` value when
  configured, otherwise the same `default_cos_burst_bytes` root-burst
  fallback used by the shaper. The legacy `buffer_size_bytes` protocol
  field still wins when present; `buffer_size_percent` is additive for
  #1336 compatibility. Go-side config validation rejects per-interface
  scheduler-map percent totals above 100%, so Rust only receives
  already-admitted percent allocations. xpf rejects `0%` before the
  snapshot because zero is the additive field's legacy absent value.
