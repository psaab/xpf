# userspace-dp/src/afxdp/session_glue/

The bridge between an existing session table entry and a forwarding
resolution. Given a session's `SessionDecision` (NAT, drop, or
forward) and the cached `ForwardingResolution` from a prior packet
of the same flow, this module decides whether the cache is still
usable or the resolution must be re-derived.

Also writes the userspace dataplane's view of session state back
into the BPF session map mirror so the CLI / metrics surface
sees the same sessions the userspace path is processing.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Small module root preserving the existing `session_glue` API surface and test wiring. Not the dispatcher (that is `worker_commands.rs`). |
| `resolution.rs` | Cached FIB/table resolution and the helpers that compare/rebuild it. |
| `resolve.rs` | Per-packet flow/session resolution (`resolve_flow_session_decision*`). Its deferred Owner-verdict effects include the shared-hit materialize, which lives in `materialize.rs`. #19175 fold 1 / fold 2: `replay_owner_hit` is the poll site's #13938 Owner replay (`apply_deferred_owner_hit_with_ack`, returning `OwnerReplayOutcome { completed_forward_key, closed_key }` to preserve both #18530's one-shot BPF conntrack timeout restamp and #19175's close publication) followed, only when the replay made TCP close progress, by the shared publication of that close: the matched row and, when it is in this table, the companion F17 just closed, through `shared_ops::restamp_shared_close_classes` (canonical rows plus a forward row's NAT and forward-wire alias clones, skipping the wire-map lock for non-NAT closes; same key, NAT and NONZERO session id only; the class only rises; each map locked alone, no permit held; peer-owned unpromoted origins `SyncImport`/`SharedMaterialize` publish nothing, and `WorkerLocalImport` downgrades `Reset` -> `Closing` matching #18537). It runs after the deferred promotion, which publishes the pre-replay row (stripped of `TCP_FIN \| TCP_RST` in `promote.rs`), so the restamp is the later writer, and `publish_shared_session` preserves `tcp_close_class` monotonically across all three shared maps under the same strict incarnation predicate. Without it no worker-applied close reached shared, and a same-tuple SYN on another worker missed the closing-incarnation path (`probe_closing_syn_candidate`) and reused the old session and NAT (codex-d P2-1). Not published: a companion held only in shared or on a sibling (its identity is not in hand). The reverse synthesis (#19186 folded in): a reply FIN or RST that reaches `install_reverse_session_from_forward_match` (reachable on an ESTABLISHED or CLOSING flow whose reverse half crossed its strict idle deadline, codex-d P2-3) strips `TCP_SYN \| TCP_FIN \| TCP_RST` (M2), seeds R's closing state from an already-closing F (M1) before publishing/replicating, and sets `authority_deferred` when R installed, so the same replay applies the close after the verdict with R's own direction (`fin_own`), F17, the Update, the relay and the shared publication; a non-Owner verdict or a guard drop applies none. The poll fabric-adoption miss site, which keeps only the decision, replays a synthesized row's owed close itself (`created && authority_deferred`). |
| `materialize.rs` | Shared-hit materialize-on-miss (split out of `resolve.rs` in #19153 fold 1, for the #13082 file ceiling). #19153 contract: the poll path reaches the materialize through `apply_deferred_shared_materialization` after the Owner verdict (`materialize_capture`; the `materialize_shared_session_hit[_adopted]` wrappers are test-only since fold 2). It fences a stale-replay capture first, refuses without claiming when this worker's own table holds a live local incumbent at the key (the #10582 clobber, `SessionTable::holds_local_row`, judged race-free on the worker's own table), then takes the non-blocking worker install permit on the captured key and its companion tuple (`try_acquire_installs`, after the non-allocating `install_claim_would_refuse` pre-check), and installs through `materialize_current_shared_under_permit` (with the capture as `classify_against`; an identity-only caller passes `None` and classifies nothing). That core takes the held permits as its witness (debug-asserts one fences the key; refuses unless one fences the current row's companion), re-reads the shared row under them and installs the CURRENT shared content, never the resolve's capture. The capture only decides whether this packet resolved against the current incarnation (`promote::same_synced_incarnation`: NAT decision mandatory, session id only when the shared id is non-zero). Outcomes: `Installed`, `SharedLocal` (a locally owned shared row, installed as a `WorkerLocalImport` replica as before), and, changing nothing, `SharedAbsent`, `Superseded`, `StaleReplayFenced` and `InstallRefused`. The persistent-hold acquire is the first side effect and runs after every check. A refused permit or any non-install outcome but the stale-replay fence returns `install_failed = true`: the packet forwards on the resolved decision, the deferred promotion is dropped, the poll seed gate keeps it out of the flow cache, and the next packet retries. Folds 1-2 (Codex P1, P2), one rule, classify before apply: the packet's resolve, verdict, promotion and forwarding revalidation were derived from the capture, so the core compares the current shared row with the capture under the permit BEFORE it installs anything (`materialize_divergence`; every `SyncedSessionEntry` and `SessionMetadata` field is named, so a new field fails to compile until classified). Compared: the whole decision, every metadata field (counters and logging included: `policy_counter_idx` feeds the TUN-origin exemption and `policy_counter.is_some()` bypasses the #10612 fence, so no field is exempt), `source_nat_static`, the TCP close class and handshake stage as the install decodes them, and the leak incarnation as the incarnation each row resolves under (a zero stamp resolves on current forwarding, so it equals the live incarnation: the core's own zero-to-live derivation for peer-synced rows is not a divergence, and a revoked stamp is). Not compared: the session id (the identity rule's), origin, generation, the publisher's flags, packet counters and clocks, PPTP call ids and the publisher's lease hold. Some of these are read elsewhere on the packet path; fold 3 replaced fold 2's blanket "nothing reads them" with a reason per field in `materialize_divergence`'s doc (for example: the install takes the CURRENT origin and joins the CURRENT lease hold after the classification; the counters only rise within an incarnation, so a refresh cannot withdraw adoption evidence). Equal (`MaterializeDivergence::None`): the row is installed with this packet's TCP flags and fabric adoption and every capture-derived effect stands. #19175: except a TCP FIN or RST (`close_owed_to_owner_replay`). The install takes the row's carried flags and close class instead, and `apply_deferred_shared_materialization` sets `authority_deferred` on an installed row (`Installed` or `SharedLocal`), so the poll site's #13938 Owner replay applies the close on it after the promotion and the forwarding revalidation, exactly as for a local hit, whatever the disposition. `stamp_tcp_close` then sees real progress, and the companion propagation (#4109 F17), the HA Update (#9412), the close relay (#18520) and the #16489 baseline seed all run from that one place. Before #19175 the install stamped the close itself, nothing replayed it, and the companion, the HA peer and the sibling workers never learned it. A refusal, a fence or a `Drop` installs none of the packet's state and owes nothing. Fold 1: the replay's close is published to shared (`resolve.rs`, `replay_owner_hit`), and a re-install of the SAME incarnation (the fabric wire placeholder arm re-materializes its replica on every packet) carries the replaced row's close bits (`SessionTable::same_incarnation_close_progress` / `carry_close_progress`), because the shared CLOSING class carries no FIN direction: without the carry a retransmitted FIN read as fresh progress and F17 moved the companion's fixed close deadline (codex-d P2-2). The HA peer hears the close at most once, and only when THIS node owns the half after the packet (a promotion in the same packet, or a locally owned row); a half still peer-synced after the packet (a `Deferred` or `NotCurrent` promotion, a `FabricRedirect` row on a non-owner) announces nothing, the same as a local hit (r24 P3-1). Residuals: a FIN/RST whose materialize is dropped (#19153 `Drop`) closes nothing, and an RST is not retransmitted, so that close is lost until the endpoint elicits another RST or the idle timer runs out (#19153's own trade-off, r24 P3-2); a REFUSED materialize (a busy permit, or a #10582 local incumbent) forwards the FIN/RST with no local record and owes no replay, a µs-window residual (r24 P3-3). Different, or the captured incarnation absent or superseded (`Drop`): the current row is installed clean (its own carried flags, no adoption; nothing for absent or superseded), the promotion and revalidation are dropped, and the poll site recycles the frame after the Owner verdict, counted in `MATERIALIZE_DIVERGENCE_DROPS` (exported as `ProcessStatus.materialize_divergence_drops` and `xpf_userspace_materialize_divergence_drops_total`). The next packet promotes the installed row. Fold 3 (Codex re-check P2): a translated packet that resolves through the shared forward-wire ALIAS (a local miss, or a local row that is a fabric wire placeholder) is captured as the alias's CURRENT canonical row when the alias slot is that row's republication: a forward row under the alias's key whose own wire key is the packet's tuple (`shared_ops/lookup.rs::lookup_shared_forward_wire_capture`; keyed on the wire key, not the alias's session id, which a same-translation republish also leaves lagging). Every writer updates the canonical row and its alias in separate lock sections, so the alias can lag; before fold 3 a lagging alias capture differed from the canonical re-read and every packet dropped until the writer finished. Now only a canonical write inside one packet's capture-to-claim window can drop that one packet. Why: the commit-time policy-delete batch (`ha/session_domain.rs::delete_policy_batch`) leases the pair, deletes the worker rows, removes the shared rows and probes, all under its lease; a materialize that took no permit could restore the revoked incarnation from the shared row the coordinator had not removed yet. Lock order: the permit, then the shared lock (promotion and HA import: a lease, then the shared lock). Cells: `materialize_permit_19153_tests.rs`, `policy_batch_materialize_race_tests.rs` (the end-to-end repro), the hold cell in `shared_replica_hold_17683_tests.rs`, the core and classification cells in `materialize_core_19153_tests.rs` (fold 2: RST/FIN install clean, the equal-path FIN owed to the Owner replay since #19175, fabric adoption withheld, the field table; v4 and v6), the leak cells L1-L3 in `leak_revoke_9951_tests.rs`, the poll cells in `afxdp/tests_promote_permit_18552.rs` (the capture-replacement matrix, every case dropped), #19175's `afxdp/tests_materialize_close_19175.rs` (a materialized FIN/RST closes the companion, announces and relays it, equal to the local-hit twin; a second RST adds nothing; a dropped one closes nothing; the forward direction and the wire-alias arm; fold 1: every shared copy carries the close, a same-tuple SYN on another worker takes the closing-incarnation path, wire-arm retransmits never move the companion's deadline, an idle-crossed reverse FIN/RST on an established flow closes both halves through the synthesis replay, and a newer incarnation published mid-close keeps its class), and fold 3's `afxdp/tests_wire_alias_lag_19153.rs` (translated fabric packets through a wire alias lagging its canonical row in the handshake stage, a policy rebind or a same-translation republish: none dropped, v4 and v6; controls: an in-window change still drops one packet, and the alias of a replaced incarnation is never forwarded). |
| `forward_commit.rs` | Single source of truth for forward-session metadata, NAT composition, TCP epilogue, and shared-entry construction (#17021). |
| `worker_commands.rs` | Worker-command tick (`apply_worker_commands`), replication enqueueing, and delete-drop repair. The public entry point stays below 200 lines; the ordered match lives in `commands/worker_command_dispatch.rs`. |
| `revalidation.rs` | Policy/zone/SNAT session revalidation, purge sweeps, and BPF session-map mirror writers. |
| `tx_cancel.rs` | TCP-RST queue cancellation and pending-frame recycling. |
| `promote.rs` | Synced-session hit handling: `maybe_promote_synced_session` (promote a peer-synced hit to locally-owned) and `purge_translated_synced_hit` (drop + NAT-release a transient alias-owned hit). #13939/#17092: the worker-row flip strips the packet's FIN/RST (`promote_synced_with_origin`); the poll site's Owner replay, which runs after the promotion, re-applies the close and propagates it. That holds for a local hit and, since #19175, for a row the same packet materialized from shared (the materialize leaves the close out of its install and owes the replay). #18552 contract: a promotion takes the non-blocking worker install permit on the key and its reply tuple (`try_acquire_installs`, after a non-allocating `install_claim_would_refuse` pre-check) and holds it from before the worker-row flip through the shared publish and the sibling fan-out. Every check runs before the flip, so any outcome but `Promoted` changes nothing. A refused permit is TRANSIENT (`Deferred`): the packet forwards on the synced hit, the row stays promotable, `promotion_deferred` keeps the packet out of the flow cache so the next resolved hit retries, and (#19149) `SYNCED_PROMOTION_DEFERRED_PERMIT` counts the deferral without per-packet logging (exported as `ProcessStatus.synced_promotion_deferred_permit` and `xpf_userspace_synced_promotion_deferred_permit_total`; incremented only on permit refusal, never on `NotAttempted`/`StaleReplayFenced`/`NotCurrent`/`FlipDeclined`/`PartnerRefused`). TERMINAL skips are the #10612 stale-replay fence and `NotCurrent` (`synced_row_incarnation`: the shared row is absent, superseded, already locally owned, or `Unproven`, i.e. a peer-synced row with the zero session id; superseded is judged by `same_synced_incarnation`, the one identity rule it shares with the #19153 materialize), which the queued worker command or a purge resolves; of these `Superseded` and `Unproven` also suppress the cache seed (`SyncedPromotion::suppresses_flow_cache_seed` is the authority and has the reasons). A reverse hit also promotes its forward partner under the same permit (`reverse_hit_forward_partner`) when this worker holds it as a promotable, current peer row whose owner RG is locally active in the hit's HA view; in a split RG only the reverse is promoted and the forward's owner stays authoritative. Cycle 2: a reverse hit whose forward row is absent here but current (non-zero session id), peer-synced and locally owned in shared materializes it through the #19153 core under the same permit and promotes the pair (Codex P1), with `classify_against` `None` and none of the reply's TCP flags or fabric adoption (F is not the row the packet resolved against; a FIN or RST reply leaves F a clean install, `absent_forward_materialize_takes_none_of_the_replys_{fin,rst}_v4_18552`; since #19175 the reply's close then reaches F only through the Owner replay's companion propagation, as when F was already present); a refused materialize of that forward promotes nothing (`PartnerRefused`, seed suppressed, the next reply retries; fold 3, r24 P3-1). Fold 3 (the user's decision): a peer-synced shared row with the zero session id and the same NAT is `Unproven`, and is NEVER promoted, as the hit row or as a reply's forward partner; a reply whose forward is zero-id promotes nothing, R included, so a zero-id forward can never leave R promoted alone. The skip is TERMINAL and suppresses the cache seed (fold 4, codex-c P2): a queued same-NAT replacement installs in place without evicting the cache, and a cache hit checks only the backing row's liveness, so a cached decision would outlive it. **Residual: in a mixed-version ISSU, sessions taken over from an old-version peer that sends no session id stay peer-synced on the new owner (they keep forwarding, on the slow path for every packet), so that peer's later delete, or a different-translation import, can still drop one.** No current-version producer emits a zero shared id (`docs/log/18552.md`, fold 3 census). **#19030 post-respawn authority re-earn (Design (a')):** after `Coordinator::stop_inner(false)` / `replay_synced_sessions` preserves `shared_sessions` and replays locally-owned rows (`ForwardFlow`/`ReverseFlow`/`LocalMiss`/`SharedPromote`) to fresh workers as `WorkerLocalImport` replicas, `SharedSessionOwnerRgIndexes::unowned_local_authority` tracks those keys with a lock-free `AtomicUsize` count guard (zero locks in steady state when `count == 0`). A `WorkerLocalImport` hit (including a pre-drain shared-hit materialize in `materialize.rs`, and a reverse hit's forward partner `F`) qualifies to re-earn `SharedPromote` when: (1) this node forwards the session's RG (`node_forwards_session_rg`, rejecting standby / expired-lease / non-forwarding RGs even on fabric hits, #19065), (2) the shared row is the same non-zero incarnation and locally owned (`SessionOrigin::is_reearnable_local_authority`, excluding `SyncImport`/`TunOrigin`/transient seeds), and (3) no live local worker holds authority (`verify_reearn_row_incarnation` reads `unowned_local_authority` under the `shared_sessions` lock while the `#18552` `TupleGate` install permit fences concurrent workers, leaving the key marked unowned until `publish_shared_session` removes it under `shared_sessions` while the permit is still held — so pre-publish aborts need zero rollback and racing siblings observe `Deferred` and suppress flow-cache seeding). On forward re-earn (including a reverse hit's re-earned forward partner), `reserve_reearned_forward_nat_for_worker` ensures the winning worker holds its SNAT/NAT64 allocator bit even on a pre-drain shared-hit materialize whose queued `UpsertSynced` is subsequently declined; `handle_upsert_synced` (`commands/upsert_synced.rs`) never allows a `WorkerLocalImport` replica upsert to clobber a live local authority row (including standalone mode with empty `ha_state` and `owner_rg_id == 0`). Exactly one racing worker wins authority with no Close and no delete fan-out; siblings stay `WorkerLocalImport` replicas, and subsequent idle expiry emits Close + HA delete + RT_FLOW `SESSION_CLOSE` + NAT release exactly once. Cleared also on `publish_shared_session`, `remove_shared_session_if`, `demote_shared_owner_rgs`, `SharedSessionOwnerRgIndexes::clear`, and `prewarm_reverse_synced_sessions_for_owner_rgs` restoring `SharedPromote`. **Scope / residual:** scoped to packet-hit re-earn per #19030; an idle preserved local session that receives zero packets after a worker respawn and no RG-activation prewarm remains replicated as `WorkerLocalImport` until hit or activated. Cells: `worker/loop_body/respawn_authority_reearn_19030_tests.rs`. |
| `delete_drop_sweep.rs` | Resumable, budgeted delete-drop reconcile (`DeleteDropSweep`, #9327). |
| `install_table_purge.rs` | Flag-driven paced purge of sessions whose installing table is unresolvable (#9752). |
| `commands/` | Worker-command handlers and drain/dispatch helpers delegated from `worker_commands.rs`. The five #18144 long arms live in `query_session_counters.rs`, `list_sessions_by_policy.rs`, `upsert_local.rs`, `delete_policy_batch.rs`, and `delete_synced_if_table_unknown.rs`; wrapper handlers and bounded drain/dispatch helpers are split into files below 200 lines. #19027: `refresh_owner_rgs.rs` owns `RefreshOwnerRgsSweep` (wrap-around ring cursor, decoupled 256-slot scan / 32-row work budgets, zero table-sized `Vec`, inline `SmallVec` armed RGs, HA-only ring-lap refresh without FIB-churn livelock, non-forwarding BPF redirect publish suppression, and immediate disarm on full demote / inactive / lease-expired / removed RG). |
| `tests.rs` and `*_tests.rs` | Co-located unit tests for cache validation, mirror semantics, and per-issue behavioural cells (loaded via `#[path]` from `mod.rs`). |

## Where it sits

- Called by the worker poll loop after `session::lookup` finds an
  existing session.
- Reads from `forwarding/` for resolution rebuild when the cache is
  stale.
- Writes to the BPF session map (via `coordinator/bpf_maps.rs` FDs)
  so the eBPF data-display surface mirrors the live userspace
  session table.

## Stored fabric redirects survive an unresolved local neighbor (#18659)

`reresolve_stored_session` (`resolution.rs`) is the one stored-session
re-resolution pipeline. It serves the session-hit arm, reverse synthesis and
the HA refresh/demote commands. For a stored `FabricRedirect`,
`rehome_or_retain_fabric_redirect` decides whether a fresh local candidate
may replace the redirect. A `MissingNeighbor` candidate on a local,
non-fabric egress is judged like a `ForwardCandidate`.
- A known owner that is not forwarding-active here keeps the redirect
  (#18659), as defense-in-depth unless a strictly more-specific route covers
  the target.
- A locally active owner or an unknown owner returns the candidate directly
  (#19171 Stage B removed the #15958b/#18672 transient-FIB-lag owner-active
  retain arm and the matching `candidate_matches_destination` check in
  `fabric_redirect_rehome_agrees`, because peer-owned connected rows now stay
  in transit and the FIB answers the connected interface directly).
- Retain for an inactive owner also needs the destination's zone to be known on
  this node (`destination_zone_known`). Without it the candidate is returned.
- A fabric egress and a zero egress keep the candidate verbatim.

The packet-path backstop `reverse_hit_departed_destination_redirect`
(`resolve.rs`) is narrower than the refresh path. It converts a
`MissingNeighbor` only for a known owner that is not active here (#18659),
and #18672 did not change it. An owner-active row that missed the refresh
retain is healed by the next FIB bump, as for a `ForwardCandidate`.
Mechanism and live evidence:
`docs/fabric-cross-chassis-fwd.md` (#18659), `docs/log/18659.md`.

**Since #19171 these guards rarely decide anything.** They existed because the
split FIB withheld a peer-owned connected prefix, so a fresh lookup answered a
LAN destination with the WAN default route. The prefix now stays in the
transit FIB, and HA judges it at lookup time. A split-node refresh of such a
row therefore computes `HAInactive` on the destination's own LAN unit, where it
used to compute a retained `FabricRedirect`.
- **Delivery is unchanged.** A non-fabric packet still crosses the fabric (the
  redirect is composed when the packet is sent), and a fabric-link packet still
  drops.
- **What a refresh writes.** The SESSION TABLE row keeps its `FabricRedirect`:
  a refresh never rewrites a row to `HAInactive`. What it PUBLISHES does
  change: the BPF session map, which the data-display surface mirrors, now
  carries `HAInactive` on the LAN unit for such a row, where it carried
  `FabricRedirect` on the fabric.
- **What synthesis stores.** A reverse synthesized with no fabric peer stores
  `HAInactive` on the LAN unit, where it used to store `FabricRedirect` intent.
  Both fail closed.

**A more specific route stands (#19171 fold 1).** With the rows present, a
local candidate for a destination inside an inactive owner's connected prefix
can only be a route strictly more specific than that prefix. So the
rehome/retain verdict, #16217's reverse-hit conversion and the reverse-synth arm
consult `more_specific_route_than_connected` and keep that candidate.

The #15958b cells re-pin the stored value and assert the delivered outcome
(`fw0_refresh_then_reply_19171`). Stage B removes the guards that can no longer
fire.

## One reply verdict for replies and ICMP errors (#19164)

`reverse_reply_resolution` (`resolve.rs`) is the session-hit arm's
stored-session re-resolution, moved out of the arm by code motion only. In
order, it runs:
1. the lookup variant: #9951 leak revocation, then cache-free on a stale stamp,
   synced for a peer-synced hit, else cached;
2. `reresolve_stored_session`;
3. the hit arm's #16217 departed-destination conversion.

It has two callers:
- the session-hit arm, for every packet hit;
- the embedded-ICMP poll arm (`poll_descriptor/embedded_icmp.rs`), for an error
  that quotes a FORWARD packet of a session. The error then returns by exactly
  the route a reply on that reverse would take. Its arrival is mapped onto the
  reply's (`EmbeddedIcmpArrival`), and the verdict replaces the ICMP
  finalization, so HA runs once.

The hit arm keeps its own post-processing (the #9752 purge flag and the
deferred writes). A change to the reply's stored-session re-resolution belongs
in this function, so the ICMP return cannot drift from it.
`tests_icmp_reply_equivalence_19164.rs` pins the equivalence through the
production poll pipeline.

## Command ingest is budgeted (`apply_worker_commands`, #7201)

`apply_worker_commands` is the worker's consumer for its
`Arc<Mutex<VecDeque<WorkerCommand>>>` queue. It does **not** drain the
whole queue.

Each pass takes a contiguous FRONT prefix of at most
`worker_queue::WORKER_COMMAND_DRAIN_BUDGET` (256) commands into a
caller-owned scratch deque (`drain_bounded_into`), dispatches exactly
those, and returns `WorkerCommandResults.commands_backlogged` if the
shared queue still holds more.

Why, and what a change here must not break:

- **Every command is a session-table mutation plus a BPF-map publish
  syscall, and the worker does not touch its AF_XDP rings until the
  dispatch loop ends.** Batch size is therefore unserviced ring time.
  Draining the full #6929 queue cap of 4096 measured 3.85 ms against an
  RX ring that fills in ~1.97 ms at 25 Gbps — and the burst arrives at
  RG activation. Before #7201 this was `core::mem::take` of the whole
  deque and one uninterrupted `for` loop.
- **The prefix is contiguous and taken from the front,** so FIFO and the
  ordering groups survive a split by construction. The queue carries
  ordered state transitions (`UpsertSynced` then `DeleteSynced` for one
  key); a budget that filled its quota by skipping, or took from the
  back, would invert a key's state.
  `apply_worker_commands_dispatch_order_pin_with_demote_dedup` pins the
  order within one batch;
  `apply_worker_commands_7201_preserves_dispatch_order_across_a_budget_split`
  pins it across the seam.
- **`commands_backlogged` must reach `did_work` in
  `worker/loop_body`.** It is not a statistic. `did_work` is otherwise
  set only by `poll_binding`, so dropping this makes the budget worse
  than the defect: a promoted standby with no traffic yet runs
  `idle_iters` past `IDLE_SPIN_ITERS` and puts every remaining slice
  behind a 1 ms `poll(2)` in Interrupt mode.
- **The scratch deque is worker-owned and recycled** — entered empty,
  left empty. It is what removed the zero-capacity regrow: `mem::take`
  handed the worker the producers' allocation and left the shared deque
  at capacity 0 for the producers to rebuild under the lock every pass.
- Export acks stay monotonic across a split: `worker/loop_body` stores
  `exported_sequences.iter().max()` per pass, and FIFO makes each pass's
  max strictly greater than the last.

## A refused cross-worker `DeleteSynced` (#8114 item 4)

`replicate_session_delete` fans a `DeleteSynced` out to every sibling
worker's queue, and `push_bounded` REFUSES at
`MAX_PENDING_WORKER_COMMANDS` (4096) rather than evicting — the queue
carries ordered state transitions, so dropping from the front would
invert a key's state (see the section above).

A refused DELETE is not a missed optimisation. `handle_delete_synced` is
what a worker does with the command, and it drops **that worker's**
source-NAT and NAT64 holder bits; the port is freed by whichever worker
drops the last bit. A worker that never receives the command never drops
its bit, and it is ALIVE — so neither the dead-worker sweep (#8069) nor
the generation-teardown sweep (#7092) can see the bit. The reservation is
held for the life of the allocator. That is a port LEAK on top of the
stale-forwarding window #8114 names.

`replicate_session_delete_repairing` runs the two releases on the refused
worker's behalf, which is the worker-side twin of the repair
`Coordinator::delete_synced_session_gen` already does (#6979 F4). Three
things about it are load-bearing:

- **The worker id is resolved by `Arc` identity, not by position.**
  `peer_worker_commands` is built in `coordinator/reconcile/bringup.rs` as
  `.filter(|(id, _)| **id != worker_id).map(|(_, queue)| queue.clone())`,
  so the ids are gone by the time the fan-out sees the slice, and its
  order relative to the id-keyed map depends on which worker is excluded.
  `WorkerContext::worker_commands_by_id` is asked "which id is THIS
  allocation?". A parallel `&[u32]` would be the same fact written down
  twice and would drift.
- **Only a REFUSED push is repaired.** When the push succeeds that worker
  will run the teardown itself, and freeing the port here would hand it
  to a new flow while the old one is still being torn down — the
  direction of error `PortAllocator::drop_holder_locked` forbids. This is
  also why "release for every worker id" is not a substitute for
  resolving the id.
- **An unresolvable id is counted, not guessed.** A caller with no id map
  (every pre-#8114 fixture) takes that path and behaves exactly as before.
  `SESSION_DELETE_REPLICA_DROPPED` minus
  `SESSION_DELETE_REPLICA_DROP_REPAIRED` is the unattributed remainder;
  the per-call `DeleteReplicationOutcome` is the same pair without the
  cross-test racing a process-wide counter has.

**The other half — the sibling's own session entry and flow-cache slots
— is repaired by the refused worker itself (#8586).** It is not reachable
from the deleting thread (both live behind that worker's `&mut
SessionTable` and its per-binding caches), and the signal cannot travel
through the queue that is full, so it goes out of band:

- `SESSION_DELETE_DROP_EPOCH[worker_id]` is bumped at the refusal, next
  to #8576's NAT repair and for the same resolved worker id.
- The worker loop compares it once per pass — one relaxed load — and on a
  change ARMS a `DeleteDropSweep`, which is then stepped on subsequent
  passes plus the flat flow-cache eviction. A burst raises exactly ONE
  sweep however many refusals it caused, because the epoch is compared
  and not counted down.

**The sweep is BUDGETED, and the epoch gate is not what makes that
unnecessary (#9327).** The gate bounds how OFTEN the sweep runs, not what
one run costs, and a single refused cross-worker `DeleteSynced` — ordinary
RG-activation churn — arms it. The unbudgeted whole-table walk, measured
on this tree:

```text
n=16384 finds-nothing   1.745 ms    <- already at the ~1.97 ms RX-ring fill
n=60000 finds-nothing   6.466 ms    <- 3x the fill
n=60000 all-stale      39.148 ms    <- ~20x the fill
```

The worker does not service its AF_XDP RX/TX rings while it sweeps, so
that is wall-clock time the rings go unserviced — the same unit and the
same justification as `WORKER_COMMAND_DRAIN_BUDGET`, which is 256 for
exactly this reason. `DEFAULT_MAX_SESSIONS` is 131072, so 60k is not the
ceiling. Note the *finds-nothing* case is the cheap one and it is already
over budget by 16k sessions.

`DELETE_DROP_SWEEP_BUDGET` is 256 slab slots per pass, matching the
command-drain budget so the worker keeps one batch granularity rather
than two, and the `stale` buffer is retained across passes so a steady
state performs no allocation (the previous code cloned every peer-synced
key into a fresh `Vec`, twice — at 60k sessions and a 52-byte key, two
~3.1 MB allocations on the worker loop, per firing).

Resumption is APPROXIMATE by design: slots freed mid-cycle can be reused
below the cursor and are not revisited until the next cycle. That is
acceptable here and would not be for an expiry walk — this sweep is a
convergence step whose miss is re-armed by the next epoch bump, and a
session wrongly retained for one more cycle is the same state the
pre-#9327 code held for the whole interval between bumps. Arming
mid-sweep RESTARTS rather than queueing, because the epoch says the
shared map changed and every slot already judged against the old map has
to be re-examined.

**Why the trigger is the DELETE drop and not queue pressure**, measured
rather than assumed (#8586, `loss:xpf-userspace-fw0`): ordinary session
establishment pins the queue at the 4096 cap and discards 85,668 commands
over 32,768 creates while dropping **zero** deletes — what is lost there
is `UpsertSynced` replicas, whose content the shared map still holds. A
trigger on queue depth would run the whole-table walk continuously
through normal traffic and reconcile nothing. The harmful loss is
confined to a revocation burst or an RG activation: one `clear security
flow session` over 32,770 entries refused 30,786 delete replicas, all
attributed and NAT-repaired (`dropped - repaired = 0`).

**Why the reconcile is scoped by `SessionOrigin::is_peer_synced()`**, and
the exclusions are the safety property:

- `SharedPromote` is EXCLUDED and is the one a reader expects to be in.
  It is synced-DERIVED but no longer peer-AUTHORITATIVE — the origin an
  entry receives after local traffic promoted it — so this node owns it
  and its absence from the shared map is not evidence it should die.
  `loop_body`'s "synced-derived, never create-counted" arm DOES include
  it; that classification answers a different question and using it here
  would be the bug.
- `FabricPuntSeed` and `MissingNeighborSeed` remain transient-local and
  absent from owner-RG HA export. Missing-neighbor seeds emit local-only
  telemetry deltas (#13974); neither seed may be interpreted as peer
  authority. They are live local sessions ABSENT from the shared map by
  design. The naive "drop what the shared map does not have" sweep deletes
  them on its first pass; `is_peer_synced()` excludes them.

The worker-loop sweep still removes no shared state and replicates no delete:
the deleting worker already did both (#8576). Its production
`step_with_nat` path releases the local source-NAT and NAT64 holder bits after
the #9560 steering claims and before the table entry disappears (#10288).
That release is holder-aware and idempotent: #8576 has already cleared the bit
for a refused queue push, while an accepted-but-undelivered `DeleteSynced`
needs the sweep to close the gap. The behavioural wrapper remains
steering-only because its cells intentionally model the #8586 table/cache half
without forwarding state.

**Still not covered:** a refusal whose worker id could not be resolved
bumps no epoch, because there is no worker to name. Those are the
`SESSION_DELETE_REPLICA_DROPPED - SESSION_DELETE_REPLICA_DROP_REPAIRED`
remainder, measured at 0 across 30,786 refusals.

`teardown_tcp_rst_flow` still uses the non-repairing
`replicate_session_delete`. #15753: it is reachable only when
`rst-invalidate-session` is configured (`should_teardown_tcp_rst_with`);
default remains off per the HA stray-RST rationale. Its drops are counted.

## Terminal-filtered session teardown (`delete_terminal_filtered_session`, #5622)

When an *established* LocalDelivery session re-evaluates a terminal gate
on the session-HIT path and is now denied — host-inbound admission,
an lo0 input filter, or a `to-zone junos-host` policy (the three
`poll_descriptor` call sites) — the session is torn down. Because a
translated flow is TWO independent entries (forward `is_reverse=false`
+ reverse companion `is_reverse=true`) and the hit can land on EITHER,
the teardown must resolve and remove BOTH halves and release the
NAT pool reservation, exactly like the ordinary idle reap and the
ingress-scoped input-filter cache-revalidation purge
(`worker/loop_body::reap_expired_sessions` and
`purge_sessions_for_changed_input_filter_cached_semantics`) do per entry.

`delete_terminal_filtered_session` therefore:

- recovers the companion key with `reverse_session_key(key, decision.nat)`
  (its own inverse given the reversed decision, so it yields the forward
  key from a reverse hit and vice-versa — the same hop
  `companion_keeps_alive`/`account_packet` use);
- runs `delete_terminal_half` for the resolved key AND (if present) the
  companion. Each half releases its source-NAT / NAT64 allocation
  (`release_source_nat_allocation`/`release_nat64_allocation`, both
  self-gated on `is_reverse` and keyed on the forward flow — so the pair
  frees the reservation EXACTLY ONCE, no double free), deletes the live
  BPF session-map + conntrack aliases, drops the worker-local table entry
  and the shared HA maps, queues the cross-worker `DeleteSynced`, and
  emits its close delta (suppressed for the reverse half).

The input-filter rotation purge no longer releases allocations separately —
the helper owns that now; `release_flow` is idempotent, so a caller that
visits both halves in turn stays correct. Before #5622 the helper deleted
only the supplied key and released nothing, leaking the same-worker
companion entry and the pool port on every translated LocalDelivery terminal
deny.


For #16889, the rotation purge resolves a saved physical/VLAN ingress through
both the previous and current forwarding maps so a remapped VLAN unit still
matches the session's old filter identity. It selects reverse companions only
when their forward entry is absent; otherwise the forward row supplies the
filter identity and terminal teardown removes the pair.


## Deleted first-policy purge (`purge_sessions_bound_to_deleted_first_policy`, #9526)

The daemon's commit sweep clears a deleted policy's sessions by `policy_id`
(`pkg/daemon/daemon_policy_invalidate.go`), but it must skip id 0. The
literal first policy's id is also the value host-local, neighbor-seed, fabric,
tunnel and older-peer sessions carry. Those sessions were said to idle out.
For a one-way flow they did not: the #8356 re-derivation declines every
reverse packet, and reverse traffic keeps the forward half alive
(`companion_keeps_alive`), so a reverse-sustained flow kept transiting under
the deleted policy.

The helper has the discriminator the daemon lacks. A session a policy
admitted binds that rule's counter handle, and the overloaded-zero sessions
bind none. So on each forwarding-snapshot rotation the worker loop runs two
steps:

- **Before** assigning the new state, it asks
  `deleted_first_policy_rule_id(old, new)`. The answer is the old snapshot's
  single `policy_id` 0 rule, when the new snapshot no longer contains its
  stable id (the rule was deleted or renamed).
- **After** the assignment, it purges the forward sessions bound to that rule
  id with `delete_terminal_filtered_session`: both halves, NAT release, the
  shared HA maps, `DeleteSynced`, and a close delta the daemon turns into an HA
  peer delete.

The comparison costs O(rules) per rotation, and the session walk runs only
when the first policy actually vanished. A snapshot whose rules all carry 0
(ids never assigned) names no first policy and purges nothing. Only the
deleted half is covered: a MODIFIED first policy keeps its stable id, so
policy-rematch leaves it to the #8356 re-derivation. That covers every flow
that sends a forward packet (measured in #9596); the reverse-only half is
closed by #9604, which judges a stale reverse hit by its forward companion
and revokes both halves on a non-permit verdict. The cells are in
`deleted_first_policy_purge_9526_tests.rs`. The worker-loop wiring is bound
behaviourally in `worker/loop_body/first_policy_purge_rotation_9526_tests.rs`:
the cells run the real `worker_loop` with an empty binding plan (no AF_XDP,
`BusyPoll`), install a bound session pair and an unbound id-0 session with
`UpsertLocal`, publish a real forwarding rotation, and read the coordinator's
shared HA map. A control rotation that keeps the first policy purges nothing.
## Transient synced-hit purge (`purge_translated_synced_hit`, #5295)

When a packet hits a peer-synced translated FORWARD session whose RG is
NOT locally active (`should_keep_synced_hit_transient` in `promote.rs`),
the hit is kept *transient*: the entry is purged from the worker table,
the shared HA maps, and the kernel session-map so the local node
re-resolves instead of forwarding to the wrong node. That purged entry is
a forward, peer-synced session, so at install `handle_upsert_synced`
RESERVED its translated `(pool_addr, port)` in this node's LOCAL
source-NAT / NAT64 allocator (`reserve_synced_source_nat_allocation` /
`reserve_synced_nat64_allocation`, #4388 / #4512) so a post-failover local
allocation cannot re-hand the same tuple.

Since #6211 the source-NAT reserve picks WHICH rule's allocator to use by
re-running the active node's own match predicate against the synced zone
pair + 5-tuple, instead of taking the first rule whose pool merely contains
the translated address (they differ only when two rules carry overlapping
pool addresses in separate allocators — see
`docs/session-sync-architecture.md`). Because selection is no longer a pure
function of `rules`, a session re-upserted after the selection outcome
changes can hold a reservation in TWO independent allocators, so
`release_source_nat_allocation` now frees from EVERY pool-mode rule rather
than stopping at the first hit. Stopping at the first hit stranded the other
reservation permanently. The sweep cannot over-free: `release_flow` /
`rollback_flow` return false unless the stored translated tuple matches.

#6979 F3: an accepted same-key REPLACEMENT releases the replaced session's
reservation before installing the new one — but only when the new entry will
not re-reserve the flow. Most replacements need nothing: `reserve_flow` is
keyed on the ORIGINAL 5-tuple (`SourceNatFlowKey` carries no translated
field), so a NAT -> different-NAT re-decision finds the incumbent under the
same flow and retires it with release semantics (#6528). The hole was the
replacement that never REACHES `reserve_flow` — the reserve is gated on
`is_peer_synced() && !is_reverse` at the call site and again on
`nat.rewrite_src.is_some()` inside
`reserve_synced_source_nat_allocation_with_holder` — so a NAT -> NO-NAT
re-decision (the active re-evaluates a reused 5-tuple after its NAT rule is
withdrawn), a flip to a reverse entry, or a peer-synced -> local-origin
replace installed the new session and stranded the old port forever:
delete-sync releases the CURRENT decision, which no longer names it.
`handle_upsert_synced` captures the previous `(decision, metadata)` before
`upsert_synced_with_origin` discards `_previous` and, when
`new_entry_reserves` is false, runs the SAME teardown pair delete-sync uses.
The condition is load-bearing in both directions: releasing unconditionally
would drop this worker's holder bit and re-take it on a same-tuple refresh
(HA sync reconnect, periodic re-upsert), opening a window for another
worker's local allocation to steal the port.

#6211 F2: the synced entry is fanned out to EVERY live worker while the allocator
is one shared `Arc`, so N live workers reserve the same `(flow, translated)` and
each releases it independently. `LiveAllocation.holders` (a `u128` bitmask
keyed on `worker_id`) makes the release free the port only when the LAST
holder lets go — before it, the first worker to reap or delete-sync freed a
port the other N-1 were still forwarding through. Every release site in this
module therefore takes a `worker_id`, threaded from
`WorkerLaunchPlan::worker_id` through `apply_worker_commands` /
`resolve_flow_session_decision` / `delete_terminal_filtered_session`, and calls
the `_for_worker` entry points; the untracked twins are `#[cfg(test)]` so
missing the thread is a build failure.

`purge_translated_synced_hit` therefore ALSO releases that reservation —
`release_source_nat_allocation` + `release_nat64_allocation`, under the
same `metadata.is_reverse` ownership guard used everywhere the reservation
is freed (reap, delete-sync, terminal-filtered teardown). The guard and
`release_flow`'s track-then-free contract make this safe against a
double-free: the purge fires only for the forward translated side
(`is_translated_forward_session_key` rejects reverse/alias keys), and
`release_flow` is a no-op when the flow was never tracked. Before #5295
the purge dropped the session state but released NOTHING, LEAKING the
reserved port on every alias-owned transient purge → standby source-NAT /
NAT64 pool exhaustion under sustained HA churn. Distinct from #5178 (a
reservation released into a recycle queue the deterministic allocator
never drains) — here there was simply no release call at all.

## Extended shared-session bundle (#16185)

`SharedSessionRefs` (in `promote.rs`) is the one bundle for shared-map
wiring. #16185 extended it — deliberately not a parallel
`SharedSessionCtx` — with `peer_worker_commands`,
`worker_commands_by_id` (normalised to `&WorkerCommandQueues`),
`ConntrackFds { v4, v6 }` and `Tick` (one monotonic reading as
`ns` + derived `secs`, constructed only via `Tick::from_ns` —
#17069; the sole `secs` reader is the resolve path's HA-lease
checks), and collapsed the `resolve_*` (26→17),
`delete_terminal_*` (17→9) and purge signatures onto it.
`session_map` stays separate (per-binding steering handle, not
shared wiring); `WorkerContext` keeps the broader poll context;
no `CommandTick` and no flow-cache stage context were introduced.
Wiring cells: `shared_session_refs_16185_tests.rs`.
