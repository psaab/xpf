// #13075 (D4-12) — per-tick session housekeeping, extracted from
// `worker_loop` in loop_body/mod.rs (pure code motion).
//
// One call per worker tick: build the #2120 standby-retention HA context,
// expire stale sessions, forget expired PPTP control channels (#11053),
// count create-counted local expiries (#2428), retire missing-neighbor
// seeds (#10419), reap expired sessions, and drain/flush the resulting
// close deltas (including the #10309 overflow suffix) before any packet
// or control work runs. Returns `true` when the old in-loop `continue`
// sites fired (deferred cleanup): the caller skips the rest of the tick.
// #19026: that skip is bounded by `close_barrier::ClosePermitBarrier` —
// Closes that cannot take their tuple permits hold RX for at most
// `CLOSE_PERMIT_BARRIER_NS` per run of held ticks; at the bound the blocked
// Close is parked out of the FIFO and the rest drains before RX polls.
//
// This is an ordinary out-of-line fn, NOT a hot-path call boundary in the
// #1776 sense: the per-tick packet path is `poll_binding`
// (worker/lifecycle.rs), which this fn never touches, and the expiry/GC
// work was never inlined into it. `#[inline(never)]` pins that separation
// so the expiry drain cannot be folded back into `worker_loop`'s frame.
// The flush itself stays in the loop: `flush_drained_session_deltas!` is
// a loop-local `macro_rules!` in mod.rs and is passed in as `flush_deltas`,
// so the #5468 lossless-wedge latch and #2874 delta-loss latch keep their
// exact loop semantics.
//
// `use super::*;` chains through loop_body/mod.rs to worker/mod.rs.

use super::*;

use super::close_barrier::{
    BlockedAt, BlockedVerdict, CLOSE_OVERFLOW_FAIR_SLICE, close_permits_available,
    front_close_still_blocked,
};
// Re-exported under its pre-split path so cells that predate the
// close_barrier.rs split (and run unchanged against older heads) name it.
pub(super) use super::close_barrier::ClosePermitBarrier;

/// Fast-path idle predicate for `run_session_housekeeping`. Returns `false`
/// when no GC/expiry tick is due, no deferred sheds/conntrack deletes/overflows
/// are pending, the close-permit barrier is idle, and the delta ring is empty.
#[inline]
pub(super) fn session_housekeeping_needed(
    sessions: &crate::session::SessionTable,
    deferred_expiry_overflow_deltas: &[SessionDelta],
    close_barrier: &ClosePermitBarrier,
    loop_now_ns: u64,
) -> bool {
    sessions.expiry_due(loop_now_ns)
        || sessions.has_deferred_pressure_sheds()
        || sessions.has_deferred_conntrack_deletes()
        || !close_barrier.is_idle()
        || !deferred_expiry_overflow_deltas.is_empty()
        || sessions.has_pending_deltas()
        || sessions.close_head_blocked()
        || sessions.has_parked_close_cancellations()
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
#[inline(never)]
pub(super) fn run_session_housekeeping(
    mut sessions: &mut crate::session::SessionTable,
    mut bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    forwarding: &ForwardingState,
    ha_runtime: &BTreeMap<i32, HAGroupRuntime>,
    loop_now_ns: u64,
    loop_now_secs: u64,
    rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
    session_map: crate::afxdp::bpf_map::SteeringMap<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_id: u32,
    worker_command_queues: &crate::afxdp::types::WorkerCommandQueues,
    pptp_control: &crate::session::pptp_control::PptpControlInbox,
    worker_commands_by_id: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    shared_runtime: &RuntimeViewReader,
    worker_lossless_wedged: &mut bool,
    shared_recycles: &mut Vec<(u32, u64)>,
    deferred_expiry_overflow_deltas: &mut Vec<SessionDelta>,
    close_barrier: &mut ClosePermitBarrier,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
) -> bool {
    // #19575: periodic MAC aging sweep when bridge domains are configured (5s CAS-gated).
    if forwarding.l2.has_bridge_domains {
        let _ = forwarding.l2_runtime.maybe_sweep_aged(loop_now_ns);
    }
    if !session_housekeeping_needed(
        sessions,
        deferred_expiry_overflow_deltas,
        close_barrier,
        loop_now_ns,
    ) {
        return false;
    }
    // #19580: incremental 1-shard-per-tick Maglev DNAT expiry sweep off the RX hot path.
    if let Some(lb) = forwarding.lb.as_ref() {
        lb.housekeeping_tick(loop_now_ns);
    }
    // #2120: build the standby retention context so the wheel HOLDS
    // peer-synced sessions this node does not forward (restoring the
    // dead Go-GC `IsLocalPrimary` contract), self-heals them on RG
    // promotion (edge via rg_epochs), and reaps them at a bounded
    // ceiling if a primary delete is lost. The HA-forwarding logic
    // stays here (HAGroupRuntime's lease predicate is afxdp-private);
    // the session wheel only sees the closures + node_active.
    let ha_map = ha_runtime;
    let rg_epochs_for_gate = &rg_epochs;
    // node_active: does this node forward at least one HA RG right now?
    // A whole-node HA standby has a non-empty `ha_map` with all RGs inactive
    // (`node_active == false`), so `#19065` holds `SharedPromote` and
    // peer-synced copies. A standalone node has `ha_map.is_empty()` and
    // forwards RG-less (`owner_rg_id <= 0`) sessions via `forwards_rg` below.
    let node_active = ha_map
        .values()
        .any(|group| group.is_forwarding_active(loop_now_secs));
    let forwards_rg = |rg: i32| -> bool {
        if rg > 0 {
            ha_map
                .get(&rg)
                .map(|group| group.is_forwarding_active(loop_now_secs))
                .unwrap_or(false)
        } else if ha_map.is_empty() {
            // Standalone node (no HA groups configured): forwards RG-less
            // sessions (`owner_rg_id <= 0`), matching
            // `promote::node_forwards_session_rg`, so a standalone post-respawn
            // re-earned `SharedPromote` (#19030) ages and closes normally
            // instead of entering `#19065` standby HOLD.
            true
        } else {
            // HA cluster node with owner_rg_id <= 0 (fabric / unresolved-owner
            // reverse): "forwards here" == the node forwards anything. On a
            // whole-node standby (non-empty `ha_map` with all RGs inactive),
            // this returns false so `#19065` holds `SharedPromote` and
            // peer-synced copies.
            node_active
        }
    };
    let epoch_of = |rg: i32| -> u32 {
        // A valid per-RG index uses rg_epochs[rg]; everything else
        // (rg <= 0 or out of range) uses the node-level rg_epochs[0]
        // activation edge. As of #2466 the flow-cache consumer guard
        // (flow_cache::rg_epoch_index) applies the SAME fallback, so the
        // two gates agree: an out-of-range owner RG (>= MAX_RG_EPOCHS) and
        // owner_rg_id == 0 (fabric / unresolved-owner reverse) both
        // self-heal on the node-level rg_epochs[0] edge rather than never.
        rg_epochs_for_gate[crate::afxdp::flow_cache::rg_epoch_index(rg)].load(Ordering::Relaxed)
    };
    // #16223: node-level served evidence for the expiry retention arm:
    // the shared synced map's Established wire for the tuple (the
    // counter half is merged from this table's own serving stamps
    // inside the expire pass). #18663 keeps alias resolution keyed and
    // maintains its index with primary publish/remove.
    let shared_evidence_max_cadence_ns =
        crate::session::NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS.max(
            super::slice_pacing::shared_evidence_max_cadence_ns(sessions.ct_refresh_slab_len()),
        );
    let node_served = |key: &crate::session::SessionKey| {
        let mut evidence =
            crate::afxdp::shared_ops::shared_node_served_evidence(
                shared_sessions,
                shared_owner_rg_indexes,
                key,
            );
        evidence.shared_evidence_max_cadence_ns = Some(shared_evidence_max_cadence_ns);
        evidence
    };
    // #19063 / #19046: the restore fence's keyed shared-row read (merges
    // ct-slice `last_served_ns` with the admission-tied live clock).
    let shared_row = |key: &crate::session::SessionKey| {
        crate::afxdp::shared_ops::shared_row_identity(
            shared_sessions,
            shared_owner_rg_indexes,
            key,
        )
    };
    let ha_ctx = crate::session::ExpireHaContext {
        node_active,
        forwards_rg: &forwards_rg,
        epoch_of: &epoch_of,
        ceiling_mult: crate::session::STALE_SYNCED_CEILING_MULT,
        ceiling_abs_ns: crate::session::STALE_SYNCED_CEILING_ABS_NS,
        node_served: &node_served,
        shared_row: &shared_row,
        fence_evidence_cadence_ns: shared_evidence_max_cadence_ns,
    };
    retry_deferred_pressure_sheds(
        &mut sessions,
        &mut bindings,
        forwarding,
        session_map,
        conntrack_v4_fd,
        conntrack_v6_fd,
        worker_id,
        &peer_worker_commands,
        worker_command_queues,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        loop_now_ns,
    );
    retry_deferred_conntrack_deletes(
        &mut sessions,
        conntrack_v4_fd,
        conntrack_v6_fd,
        shared_sessions,
        shared_owner_rg_indexes,
    );
    // #19026 (R13 F1) / #19064: parked Closes are the oldest pending work
    // (each was the oldest delta of its store when it parked); retry a bounded
    // slice first, every tick, before anything queued since.
    close_barrier.begin_pass(loop_now_ns);
    // #19064 (Codex residual 3): stamp any pre-existing deferred overflow
    // entries (e.g., seeded before expiry) with the pre-expiry ring sequence
    // before new expiries push into the ring or append to the overflow suffix.
    close_barrier.sync_overflow_watermarks(
        deferred_expiry_overflow_deltas.len(),
        sessions.current_delta_seq(),
    );
    retry_parked_closes(
        sessions,
        bindings,
        binding_lookup,
        shared_recycles,
        shared_runtime,
        shared_sessions,
        shared_owner_rg_indexes,
        worker_lossless_wedged,
        close_barrier,
        flush_deltas,
    );
    let expired_entries = sessions.expire_stale_entries_ha(loop_now_ns, Some(&ha_ctx));
    // #11053 / #19303: if the control TCP session idles out, forget its PPTP
    // calls and replicate the exact control tuple to live peer workers — only
    // when this channel actually holds local or node-wide taught PPTP state.
    for expired in &expired_entries {
        let key = &expired.key;
        if key.protocol == crate::ip_proto::PROTO_TCP
            && (key.src_port == crate::session::pptp_control::PPTP_CONTROL_PORT
                || key.dst_port == crate::session::pptp_control::PPTP_CONTROL_PORT)
        {
            crate::afxdp::poll_descriptor::forget_pptp_control_channel_with_liveness(
                &mut sessions,
                &pptp_control,
                worker_commands_by_id,
                &peer_worker_commands,
                Some(worker_command_queues),
                key,
                loop_now_ns,
            );
        }
    }
    // #2428: the "Current sessions" gauge Go derives as
    // (session_creates - session_expires) is a LOCAL-forwarding gauge.
    // `session_creates` is bumped ONLY on the four local poll-descriptor
    // install paths (ForwardFlow / ReverseFlow / LocalMiss /
    // MissingNeighborSeed). Every synced-derived origin (SyncImport /
    // SharedMaterialize / WorkerLocalImport / SharedPromote) is never
    // create-counted, so counting its expiry drives session_expires past
    // session_creates, wrapping the unsigned Go subtraction to ~1.8e19.
    // count_local_session_expiries (exhaustive match, no wildcard) counts
    // only the create-counted locals so accounting is balanced on the
    // SAME node and the standby gauge stays 0.
    let local_expired = count_local_session_expiries(expired_entries.iter().map(|e| e.origin));
    retire_expired_missing_neighbor_seeds(
        &expired_entries,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
    );
    let deferred_conntrack_deletes = reap_expired_sessions(
        bindings,
        &expired_entries,
        forwarding,
        session_map,
        conntrack_v4_fd,
        conntrack_v6_fd,
        loop_now_ns,
        worker_id,
        shared_sessions,
        shared_owner_rg_indexes,
    );
    if !deferred_conntrack_deletes.is_empty() {
        sessions.defer_conntrack_deletes(deferred_conntrack_deletes);
    }
    if local_expired > 0 {
        if let Some(binding) = bindings.first() {
            binding
                .live
                .session_expires
                .fetch_add(local_expired, Ordering::Relaxed);
        }
    }
    // #10419: expire the local row and its shared/conntrack teardown
    // before polling another packet. Otherwise a lookup can miss the
    // removed local row, rematerialize the still-published shared copy,
    // and forward one more packet on an expired session.
    // #10309: every row THIS call expired has its Close queued in THIS call.
    // It is also retired in this call, with two #19026 exceptions (below;
    // both are the stated #10419 residual, `close_barrier.rs` and
    // `afxdp/worker/README.md`):
    //   - the bounded barrier parks it behind a held tuple permit;
    //   - the pass spends its parking budget (`CLOSE_PARK_PASS_BUDGET`)
    //     first. That returns with deltas still in the ring, including
    //     Closes whose permits are FREE, and defers any overflow entry whose
    //     ring watermark has not yet been passed (eligible older overflow
    //     entries still receive a bounded fairness slice,
    //     `CLOSE_OVERFLOW_FAIR_SLICE`, capped by ring room).
    // Either way, those Closes wait across the RX poll.
    // A full ring may have accepted the first Close deltas and returned the
    // suffix that did not fit on their `ExpiredSession` records. Drain the
    // pre-existing ring first (preserving Open -> Close order), then
    // flush the returned suffix in fixed-size chunks before processing
    // another packet or control event. No shared entry can remain
    // honoured merely because its Close missed the 4096-slot ring.
    // #18780 / #19037: the wheel walk itself is no longer all-in-one-call —
    // one call reaps at most `2 * EXPIRY_PASS_MAX_REAPS` (< the ring) and a
    // cut walk resumes on the next loop iteration
    // (`SessionTable::expiry_backlog`). Rows not yet visited are idle-crossed
    // and fail-closed at lookup (`SessionExpiryProbe::IdleCrossed`), exactly
    // as between two 1 s GC ticks; what must hold per call is the close of
    // what it reaped. Both budget cuts (#18780) and straddling-tick pairs
    // (#19037) are pair-atomic (`owed_pair_companions`): a reverse half a pass
    // reaped has its idle-crossed forward (`wheel_tick <= now_tick`)
    // CLASSIFIED in the same call, by the same classification an uncut walk
    // runs. Classification is the guarantee, not an unconditional reap: an
    // owed forward kept by the #18742 retention floor or an owed
    // `SharedPromote` forward hitting the #19063 restore fence (`KeepAlive` or
    // `Defer`, `session/expire.rs::promote_fence_step`) is neither reaped nor
    // Closed, and a companion already deferred/held to a future tick
    // (`wheel_tick > now_tick`) is not re-probed. A forward the classification
    // does reap has its Close queued in the same call, so the #10419 contract
    // above (with its #19026 exceptions) holds for the reverse's shared copy
    // too.
    // #19026 (cycle 2, Codex R15 P1#3 / R13 N2) + #19064 (Codex residual 3):
    // an earlier tick's deferred suffix is retired HERE, never ahead of any
    // older ring delta (`front_delta_seq <= watermark`): the ring can still
    // hold an older Open/Update of the same session, and a Close must not
    // overtake its own session's older delta. When the ring empties, the whole
    // suffix drains; when sustained budget-exhausting refills leave only newer
    // deltas (`front_delta_seq > watermark`) in the ring, the eligible prefix
    // still retires in a bounded fairness slice (`CLOSE_OVERFLOW_FAIR_SLICE`,
    // capped by `delta_ring_room()`). For the same session, newer deltas queued
    // before retirement are either a re-materialized same-id row or a new
    // incarnation (id-fenced at flush).
    let mut expiry_overflow_deltas = std::mem::take(deferred_expiry_overflow_deltas);
    expiry_overflow_deltas.extend(
        expired_entries
            .into_iter()
            .filter_map(|entry| entry.overflow_close),
    );
    close_barrier.sync_overflow_watermarks(
        expiry_overflow_deltas.len(),
        sessions.current_delta_seq(),
    );
    if drain_ring_bounded(
        sessions,
        bindings,
        binding_lookup,
        shared_recycles,
        shared_runtime,
        shared_sessions,
        shared_owner_rg_indexes,
        worker_lossless_wedged,
        close_barrier,
        worker_id,
        loop_now_ns,
        flush_deltas,
    ) {
        *deferred_expiry_overflow_deltas = expiry_overflow_deltas;
        return true;
    }
    // #19026 (R13 N7 / R14 R1) + #19064 (Codex residual 3): an overflow Close
    // must never overtake an older ring delta (so it waits while
    // `front_delta_seq <= watermark`). Once every ring delta older than the
    // overflow head has drained or parked (`front_delta_seq > watermark`), the
    // eligible overflow prefix receives a bounded fairness slice even when
    // sustained budget-exhausting refills keep the ring non-empty.
    let ring_non_empty = sessions.has_pending_deltas();
    let eligible_overflow = close_barrier.eligible_overflow_prefix(sessions.front_delta_seq());
    if eligible_overflow == 0 {
        *deferred_expiry_overflow_deltas = std::mem::take(&mut expiry_overflow_deltas);
    } else if !ring_non_empty {
        while !expiry_overflow_deltas.is_empty() {
            let before_len = expiry_overflow_deltas.len();
            let Some(rest) = flush_overflow_chunks(
                sessions,
                bindings,
                binding_lookup,
                shared_recycles,
                shared_runtime,
                shared_sessions,
                shared_owner_rg_indexes,
                worker_lossless_wedged,
                flush_deltas,
                &expiry_overflow_deltas,
            ) else {
                close_barrier.consume_overflow_watermarks(before_len);
                break;
            };
            let consumed = before_len.saturating_sub(rest.len());
            close_barrier.consume_overflow_watermarks(consumed);
            expiry_overflow_deltas = rest;
            // A chunk's flush requeued into the (otherwise drained) ring: that
            // is not a blocked head. The rest of the suffix waits for a later
            // pass, behind the requeued chunk, which the final ring drain
            // retires.
            if sessions.has_pending_deltas() {
                *deferred_expiry_overflow_deltas = expiry_overflow_deltas;
                break;
            }
            match close_barrier.on_blocked(
                sessions,
                &mut expiry_overflow_deltas,
                BlockedAt::Overflow,
                worker_id,
                loop_now_ns,
            ) {
                BlockedVerdict::HoldRx => {
                    *deferred_expiry_overflow_deltas = expiry_overflow_deltas;
                    return true;
                }
                BlockedVerdict::Parked => {
                    // Each park copies the remaining suffix once; bound the pass.
                    if close_barrier.spend(expiry_overflow_deltas.len().saturating_add(1)) {
                        *deferred_expiry_overflow_deltas = expiry_overflow_deltas;
                        break;
                    }
                }
                BlockedVerdict::PollRx => {
                    *deferred_expiry_overflow_deltas = expiry_overflow_deltas;
                    break;
                }
            }
        }
    } else {
        // #19064 (Codex residual 3): ring stayed non-empty (budget exit under
        // sustained refill), but `expiry_overflow_deltas[..eligible_overflow]`
        // are strictly older than every delta remaining in the ring. Retire
        // one bounded fairness slice capped by `delta_ring_room()` so a lost
        // permit race in `flush_deltas` never overflows/drops on requeue.
        let ring_room = sessions.delta_ring_room();
        if ring_room > 0 {
            let slice_len = eligible_overflow
                .min(ring_room)
                .min(CLOSE_OVERFLOW_FAIR_SLICE);
            let head_blocked = !close_permits_available(&expiry_overflow_deltas[0]);
            if head_blocked {
                match close_barrier.on_blocked(
                    sessions,
                    &mut expiry_overflow_deltas,
                    BlockedAt::Overflow,
                    worker_id,
                    loop_now_ns,
                ) {
                    BlockedVerdict::HoldRx => {
                        *deferred_expiry_overflow_deltas = expiry_overflow_deltas;
                        return true;
                    }
                    BlockedVerdict::Parked => {
                        close_barrier.spend(expiry_overflow_deltas.len().saturating_add(1));
                    }
                    BlockedVerdict::PollRx => {}
                }
            } else {
                let slice = &expiry_overflow_deltas[..slice_len];
                let handled = purge_queued_flows_for_closed_deltas(
                    bindings,
                    binding_lookup,
                    shared_recycles,
                    shared_runtime,
                    shared_sessions,
                    shared_owner_rg_indexes,
                    slice,
                    Some(&mut *sessions),
                );
                let mut requeued = 0usize;
                if handled > 0 {
                    sessions.clear_last_drained_seqs();
                    let queued_before = sessions.pending_delta_count();
                    let cancelled_before = sessions.cancelled_non_close_deltas();
                    flush_deltas(sessions, bindings, worker_lossless_wedged, &slice[..handled]);
                    let cancelled_in_flush =
                        (sessions.cancelled_non_close_deltas() - cancelled_before) as usize;
                    requeued = (sessions.pending_delta_count() + cancelled_in_flush)
                        .saturating_sub(queued_before);
                    if requeued > 0 {
                        sessions.stamp_front_delta_seqs(requeued, 0);
                    }
                    expiry_overflow_deltas.drain(..handled);
                    close_barrier.consume_overflow_watermarks(handled);
                }
                if requeued == 0 && handled < slice_len {
                    match close_barrier.on_blocked(
                        sessions,
                        &mut expiry_overflow_deltas,
                        BlockedAt::Overflow,
                        worker_id,
                        loop_now_ns,
                    ) {
                        BlockedVerdict::HoldRx => {
                            *deferred_expiry_overflow_deltas = expiry_overflow_deltas;
                            return true;
                        }
                        BlockedVerdict::Parked => {
                            close_barrier.spend(expiry_overflow_deltas.len().saturating_add(1));
                        }
                        BlockedVerdict::PollRx => {}
                    }
                }
            }
        }
        *deferred_expiry_overflow_deltas = expiry_overflow_deltas;
    }
    // #19026 (Codex review of bbe57884f2, P2#3): an overflow chunk's purge
    // can succeed and its flush then lose the permit race, requeueing the
    // chunk into the ring. A purge count does not prove the flush retired it.
    // Master drained the ring once more after the overflow suffix; so does
    // this, through the same bounded barrier, unless the pass already spent
    // its parking budget (a requeued chunk is stamped seq=0 and drains first
    // on the next pass).
    if sessions.has_pending_deltas()
        && !close_barrier.is_budget_exhausted()
        && drain_ring_bounded(
            sessions,
            bindings,
            binding_lookup,
            shared_recycles,
            shared_runtime,
            shared_sessions,
            shared_owner_rg_indexes,
            worker_lossless_wedged,
            close_barrier,
            worker_id,
            loop_now_ns,
            flush_deltas,
        )
    {
        return true;
    }
    // #19026 (Codex review of af0ea8415c, P2): parked Closes are retried
    // before the drain only while the ring has room (a lost flush race must
    // be able to requeue them). A ring that is full again at every
    // housekeeping entry would postpone them without bound, so retry them
    // once more here, after the drains made room. This is safe even when a
    // budget exit left deltas in the ring (R14 R1 corollary): every parked
    // Close was the HEAD of its store when it parked, so it is older than
    // everything still in the ring, and retiring it first keeps the order.
    retry_parked_closes(
        sessions,
        bindings,
        binding_lookup,
        shared_recycles,
        shared_runtime,
        shared_sessions,
        shared_owner_rg_indexes,
        worker_lossless_wedged,
        close_barrier,
        flush_deltas,
    );
    close_barrier.clear(sessions);
    false
}

/// #19026: drain the ring, a blocked head first. Inside the RX bound a
/// blocked Close holds the tick (`true`: skip RX, teardown first). Past it the
/// blocked Close is parked and the drain continues in this same tick, so the
/// deltas behind it (including the other Closes, whose permits are free)
/// retire before RX polls, up to the pass's parking budget
/// (`CLOSE_PARK_PASS_BUDGET`). Past the budget this returns `false` with
/// deltas still in the ring: they, the parked Closes, and the caller's
/// deferred overflow suffix all wait across the RX poll (R14 R2 on
/// 661d9cb6ba; the #19047 exposure covers each of them, not only the parked
/// tuple).
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn drain_ring_bounded(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    shared_recycles: &mut Vec<(u32, u64)>,
    shared_runtime: &RuntimeViewReader,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    worker_lossless_wedged: &mut bool,
    close_barrier: &mut ClosePermitBarrier,
    worker_id: u32,
    now_ns: u64,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
) -> bool {
    while sessions.has_pending_deltas() {
        let mut blocked = false;
        let pending_before = sessions.pending_delta_count();
        let drained_before = sessions.delta_drained_total();
        let _ = drain_and_flush_all_impl(
            &mut *sessions,
            &mut *bindings,
            binding_lookup,
            &mut *shared_recycles,
            shared_runtime,
            shared_sessions,
            shared_owner_rg_indexes,
            &mut blocked,
            worker_lossless_wedged,
            &mut *flush_deltas,
        );
        if !blocked {
            return false;
        }
        // Deltas this attempt drained and then put back: the re-drain cost
        // a blocked head adds over master's single stop (Codex review of
        // af0ea8415c).
        let drained = sessions.delta_drained_total().saturating_sub(drained_before) as usize;
        let retired = pending_before.saturating_sub(sessions.pending_delta_count());
        let redrained = drained.saturating_sub(retired);
        match close_barrier.on_blocked(
            sessions,
            &mut Vec::new(),
            BlockedAt::Ring,
            worker_id,
            now_ns,
        ) {
            BlockedVerdict::HoldRx => return true,
            BlockedVerdict::Parked => {
                // A next head that is itself a blocked Close is marked now, so
                // the next attempt re-tests it with one permit try instead of
                // draining and requeueing 256 deltas around it.
                if sessions.front_pending_delta().is_some_and(|front| {
                    front.kind == SessionDeltaKind::Close && !close_permits_available(front)
                }) {
                    sessions.set_close_head_blocked(true);
                }
                if close_barrier.spend(redrained.saturating_add(1)) {
                    return false;
                }
            }
            BlockedVerdict::PollRx => return false,
        }
    }
    false
}

/// #10309 overflow suffix, in fixed-size chunks. Returns the unretired
/// suffix (its head is the blocked Close) when a Close cannot take its tuple
/// permit, `None` when everything retired.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn flush_overflow_chunks(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    shared_recycles: &mut Vec<(u32, u64)>,
    shared_runtime: &RuntimeViewReader,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    worker_lossless_wedged: &mut bool,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
    overflow: &[SessionDelta],
) -> Option<Vec<SessionDelta>> {
    let mut start = 0;
    while start < overflow.len() {
        let end = (start + 256).min(overflow.len());
        let deltas = &overflow[start..end];
        // #19026 (R13 F3): a blocked head moves nothing.
        if !close_permits_available(&deltas[0]) {
            return Some(overflow[start..].to_vec());
        }
        let handled = purge_queued_flows_for_closed_deltas(
            bindings,
            binding_lookup,
            shared_recycles,
            shared_runtime,
            shared_sessions,
            shared_owner_rg_indexes,
            deltas,
            Some(&mut *sessions),
        );
        sessions.clear_last_drained_seqs();
        let queued_before = sessions.pending_delta_count();
        let cancelled_before = sessions.cancelled_non_close_deltas();
        flush_deltas(sessions, bindings, worker_lossless_wedged, &deltas[..handled]);
        let cancelled_in_flush =
            (sessions.cancelled_non_close_deltas() - cancelled_before) as usize;
        let requeued =
            (sessions.pending_delta_count() + cancelled_in_flush).saturating_sub(queued_before);
        if requeued > 0 {
            sessions.stamp_front_delta_seqs(requeued, 0);
        }
        if handled < deltas.len() {
            return Some(overflow[start + handled..].to_vec());
        }
        // #19026 (Codex review of 661d9cb6ba, P1): the flush lost a permit
        // race and requeued this chunk into the ring. Stop here: the rest of
        // the suffix is newer than that chunk (order), and stopping after one
        // chunk keeps every requeue within the ring's room (no drop).
        if requeued > 0 {
            return Some(overflow[end..].to_vec());
        }
        start = end;
    }
    None
}

/// #19026 (R13 F1) / #19064 (R13-N8 & R14): retry up to
/// `CLOSE_PARKED_RETRY_BUDGET` parked Closes per housekeeping pass in
/// round-robin key order, strictly oldest-first per key. One whose permit is
/// free retires through the ordinary purge + flush; one the flush requeued (it
/// lost the permit race) returns to the front of its key's FIFO and rotates
/// that key to the tail.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn retry_parked_closes(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    shared_recycles: &mut Vec<(u32, u64)>,
    shared_runtime: &RuntimeViewReader,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    worker_lossless_wedged: &mut bool,
    close_barrier: &mut ClosePermitBarrier,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
) {
    // #19026 (Codex review of bbe57884f2, P1): a pressure-shed Close that
    // parked is invisible to `SessionTable::cancel_pending_close`, which
    // searches the ring. Reply evidence found since then records the
    // cancellation instead; apply it before any parked Close is retried, so a
    // reply-protected flow is never torn down. Taken every call, so stale
    // records (the Close already retired) never accumulate.
    let cancelled = sessions.take_parked_close_cancellations();
    if close_barrier.parked.is_empty() {
        return;
    }
    if !cancelled.is_empty() {
        close_barrier.parked.cancel(&cancelled);
        if close_barrier.parked.is_empty() {
            return;
        }
    }
    // #19026 (Codex review of bbe57884f2, P2#2): a retry whose flush loses
    // the permit race is requeued by the flush; with no ring room that
    // requeue drops it, and the retry below would read "not requeued" as
    // retired. Retry only with room; do not burn pass budget when the ring is
    // full so the post-drain retry gets the full budget.
    if !sessions.delta_ring_has_room() {
        return;
    }
    let remaining_budget = close_barrier.remaining_parked_retry_budget();
    if remaining_budget == 0 {
        return;
    }
    // #19064 (R13-N8 & R14): bounded, per-key FIFO, starvation-free retry.
    // At most `CLOSE_PARKED_RETRY_BUDGET` parked entries are inspected per
    // housekeeping pass. Each key's oldest Close is checked first through the
    // zero-alloc read-only `TupleGate::install_claim_would_refuse` probe;
    // blocked or partially-retired keys rotate to the tail in O(1), so newer
    // arrivals never starve an older ready Close and same-key Closes strictly
    // preserve FIFO age order.
    let mut remaining_keys = close_barrier.parked.key_count();
    let mut inspected = 0usize;
    while inspected < remaining_budget && remaining_keys > 0 {
        if !sessions.delta_ring_has_room() {
            break;
        }
        let Some(front) = close_barrier.parked.front_delta() else {
            break;
        };
        inspected += 1;
        remaining_keys -= 1;
        if !close_permits_available(front) {
            close_barrier.parked.rotate_front_to_back();
            continue;
        }
        let Some((slot_idx, delta)) = close_barrier.parked.pop_front_delta_of_head_key() else {
            break;
        };
        let one = std::slice::from_ref(&delta);
        let handled = purge_queued_flows_for_closed_deltas(
            bindings,
            binding_lookup,
            shared_recycles,
            shared_runtime,
            shared_sessions,
            shared_owner_rg_indexes,
            one,
            Some(&mut *sessions),
        );
        if handled == 0 {
            close_barrier
                .parked
                .restore_front_delta_and_rotate(slot_idx, delta);
            continue;
        }
        sessions.clear_last_drained_seqs();
        let queued_before = sessions.pending_delta_count();
        let cancelled_before = sessions.cancelled_non_close_deltas();
        flush_deltas(sessions, bindings, worker_lossless_wedged, one);
        let cancelled_in_flush =
            (sessions.cancelled_non_close_deltas() - cancelled_before) as usize;
        let requeued = sessions.pending_delta_count() + cancelled_in_flush > queued_before
            && sessions.front_pending_delta().is_some_and(|front| {
                front.kind == delta.kind
                    && front.key == delta.key
                    && front.session_id == delta.session_id
            });
        if requeued {
            let back = sessions
                .pop_front_delta()
                .expect("requeued parked close must be present at ring front");
            close_barrier
                .parked
                .restore_front_delta_and_rotate(slot_idx, back);
        } else if close_barrier.parked.finish_head_retirement(slot_idx) {
            // This key has another queued Close exposed at its front; it has
            // not been inspected yet in this call.
            remaining_keys += 1;
        }
    }
    close_barrier.record_parked_retry_work(inspected);
}

/// #19064 (Round-1 P1): partial-purge requeue + prefix flush shared by
/// `drain_and_flush_all_impl` and `export_slice::run_export_slice`.
///
/// Requeues the unhandled suffix `&deltas[handled..]` with its exact saved
/// sequence numbers BEFORE calling `flush_deltas(&deltas[..handled])`, while
/// keeping `[..handled]` in `last_drained_seqs`. If `flush_deltas` loses a
/// tuple-permit race and requeues `&deltas[k..handled]` to the ring front, that
/// older prefix lands strictly IN FRONT OF `&deltas[handled..]` with its exact
/// `[s_k..s_{handled-1}]` sequence numbers (zero drops because `deltas` was
/// just drained from the ring), preserving strict FIFO order and `delta_seqs`
/// monotonicity.
pub(super) fn flush_partial_prefix_and_requeue_suffix(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    worker_lossless_wedged: &mut bool,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
    deltas: &[SessionDelta],
    handled: usize,
) {
    let suffix_seqs = sessions.split_last_drained_seqs(handled);
    sessions.requeue_deltas_front_with_seqs(&deltas[handled..], &suffix_seqs);
    flush_deltas(
        sessions,
        bindings,
        worker_lossless_wedged,
        &deltas[..handled],
    );
    sessions.clear_last_drained_seqs();
    sessions.set_close_head_blocked(true);
}

// #13075: the loop's `drain_and_flush_all!` macro as a fn (shared with
// the export slice via the loop's closure). See the macro in mod.rs for
// the #2669 unconditional-flush rationale.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn drain_and_flush_all_impl(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    shared_recycles: &mut Vec<(u32, u64)>,
    shared_runtime: &RuntimeViewReader,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    deferred_delta_cleanup: &mut bool,
    worker_lossless_wedged: &mut bool,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
) -> bool {
    while sessions.has_pending_deltas() {
        // #19026 (R13 F3): a head Close already known to be blocked is
        // re-tested with one permit try; it moves nothing while blocked.
        if front_close_still_blocked(sessions) {
            *deferred_delta_cleanup = true;
            break;
        }
        let queued_before = sessions.pending_delta_count();
        let deltas = sessions.drain_deltas(256);
        let handled = purge_queued_flows_for_closed_deltas(
            bindings,
            binding_lookup,
            shared_recycles,
            shared_runtime,
            shared_sessions,
            shared_owner_rg_indexes,
            &deltas,
            Some(&mut *sessions),
        );
        if handled < deltas.len() {
            flush_partial_prefix_and_requeue_suffix(
                sessions,
                bindings,
                worker_lossless_wedged,
                flush_deltas,
                &deltas,
                handled,
            );
            *deferred_delta_cleanup = true;
            break;
        }
        // #2669: flush UNCONDITIONALLY (see mod.rs macro for rationale).
        flush_deltas(sessions, bindings, worker_lossless_wedged, &deltas);
        sessions.clear_last_drained_seqs();
        // #19026: the flush takes the close permits again and, when one is
        // busy, requeues the suffix it could not retire. A pass that left the
        // queue no shorter made no progress: yield to the caller's bounded
        // barrier instead of re-draining the same busy close in this loop,
        // which spun with neither RX nor a heartbeat until the permit freed.
        if sessions.pending_delta_count() >= queued_before {
            sessions.set_close_head_blocked(true);
            *deferred_delta_cleanup = true;
            break;
        }
    }
    !*deferred_delta_cleanup
}
