// #13075 (D4-12) — session expiry / GC teardown helpers, extracted from
// loop_body/mod.rs (pure code motion; see that file's header).
//
// These run on the worker's ~1s GC sweep, on control-plane delete dispatch,
// and once on worker exit — never per packet. Contents: missing-neighbor
// seed retirement (#10419), the expired-session reap (SNAT/NAT64 release +
// BPF teardown + flow-cache eviction, #3776/#4381/#6211), the #10591 production
// test seams, the DeleteSynced flow-cache invalidation (#6457), the
// create-counted expiry counter (#2428), and #18693 worker-exit cleanup.
// The seams keep their `pub(in crate::afxdp)` visibility via the re-export
// in mod.rs, so `worker/mod.rs` and the #10591 window tests are unchanged.
//
// `use super::*;` chains through loop_body/mod.rs to worker/mod.rs.

use super::*;

/// #10419: retire a missing-neighbor seed's shared publication when its local
/// session expires. The local Close delta is telemetry-only (#13974), so this
/// separate path remains responsible for removing the shared snapshot; origin
/// and stable session id fence removal to the exact expired incarnation and
/// preserve a same-key replacement.
pub(super) fn retire_expired_missing_neighbor_seeds(
    expired_entries: &[crate::session::ExpiredSession],
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
) {
    for expired_entry in expired_entries {
        if expired_entry.origin != SessionOrigin::MissingNeighborSeed
            || expired_entry.session_id == 0
        {
            continue;
        }
        let expired_session_id = expired_entry.session_id;
        let _ = crate::afxdp::shared_ops::remove_shared_session_if(
            shared_sessions,
            shared_nat_sessions,
            shared_forward_wire_sessions,
            shared_owner_rg_indexes,
            &expired_entry.key,
            |entry| {
                entry.origin == SessionOrigin::MissingNeighborSeed
                    && entry.session_id == expired_session_id
            },
        );
    }
}

/// #16223 replica fence, evaluated for one reap call via keyed `session_id`
/// lookup (#19045; replaces #18780's O(N) full-table pass).
///
/// Returns `fenced[i]` for `expired_entries[i]` (empty when the call has no
/// candidate, so the shared map is not locked at all). The predicate is the
/// #16223 one, unchanged: replica `X` is fenced iff `X.origin` is
/// `WorkerLocalImport`, `X.session_id != 0`, and some shared row `E` has
/// `E.session_id == X.session_id`, the Established handshake wire, and a stored
/// key whose bare tuple, or whose derived reverse key's bare tuple
/// (`reverse_session_key(E.key, E.decision.nat)`), equals `X`'s bare tuple.
/// It is NOT protocol-gated, and must not become so. The ct-slice collector
/// (`SessionTable::established_forward_slice`) takes any answered forward
/// row, UDP included, and `restamp_shared_handshakes_established` then stamps
/// its shared rows Established, so an answered UDP flow's same-id replica is
/// fenced exactly as before
/// (`udp_shared_row_in_established_keeps_todays_fence_decision_18780`).
///
/// Cost (#19045): candidates are sorted by `session_id` once and grouped by
/// distinct id. Under one `shared_sessions -> session_id_keys` lock hold, each
/// distinct candidate id probes `session_id_keys` in O(1) and checks only the
/// shared rows actually carrying that `session_id` (typically 0-2 rows:
/// forward, reverse, or wire alias), re-verifying the unchanged predicate on
/// each row. Lock hold is O(C) in candidates and O(1) in total shared table
/// size N (eliminating the 3.7-4.7 ms full-table lock hold at 262k rows).
///
/// The locks are taken in canonical order (`shared_sessions` then
/// `session_id_keys`) with `lock_shared_recover` (engineering-style: a
/// poisoned shared-session map is recovered, never read as "no rows").
fn replica_fence_marks(
    expired_entries: &[crate::session::ExpiredSession],
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
) -> Vec<bool> {
    let mut candidates: Vec<(u64, usize)> = expired_entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.origin == SessionOrigin::WorkerLocalImport && e.session_id != 0)
        .map(|(idx, e)| (e.session_id, idx))
        .collect();
    let mut fenced = Vec::new();
    if candidates.is_empty() {
        return fenced;
    }
    candidates.sort_unstable();
    fenced.resize(expired_entries.len(), false);
    let established = crate::session::TcpHandshakeState::Established.to_wire();
    // #18792: collect candidate keys per session_id under `session_id_keys`,
    // drop it, then probe each key's shard in `ShardedSharedSessions` (zero
    // shard-to-index lock nesting).
    let grouped_keys: Vec<(u64, Vec<SessionKey>)> = {
        let id_index =
            crate::afxdp::shared_ops::lock_shared_recover(&shared_owner_rg_indexes.session_id_keys);
        candidates
            .chunk_by(|a, b| a.0 == b.0)
            .map(|group| {
                let session_id = group[0].0;
                let keys = id_index
                    .keys(session_id)
                    .map(|ks| ks.to_vec())
                    .unwrap_or_default();
                (session_id, keys)
            })
            .collect()
    };
    for (group, (session_id, keys)) in candidates.chunk_by(|a, b| a.0 == b.0).zip(grouped_keys) {
        if keys.is_empty() {
            continue;
        }
        let mut group_unresolved = group.len();
        for key in &keys {
            shared_sessions.with_entry(key, |entry| {
                let Some(entry) = entry else {
                    return;
                };
                #[cfg(test)]
                REPLICA_FENCE_ROWS_VISITED_18780.with(|c| c.set(c.get() + 1));
                if entry.session_id != session_id || entry.tcp_handshake_state != established {
                    return;
                }
                let mut reverse_bare = None;
                for &(_, idx) in group {
                    if fenced[idx] {
                        continue;
                    }
                    let bare = expired_entries[idx].key.bare_tuple();
                    let matches = entry.key.bare_tuple() == bare
                        || *reverse_bare.get_or_insert_with(|| {
                            crate::session::reverse_session_key(&entry.key, entry.decision.nat)
                                .bare_tuple()
                        }) == bare;
                    if matches {
                        fenced[idx] = true;
                        group_unresolved -= 1;
                    }
                }
            });
            if group_unresolved == 0 {
                break;
            }
        }
    }
    fenced
}

// #18780: shared rows read by `replica_fence_marks` (test-only work counter).
#[cfg(test)]
thread_local! {
    pub(super) static REPLICA_FENCE_ROWS_VISITED_18780: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// #3776: apply the per-worker teardown side effects for every session the GC
/// wheel reaped this sweep — release its SNAT allocation, delete its BPF
/// redirect/conntrack entries, AND invalidate the per-worker flow-cache slot(s)
/// that back it.
///
/// The flow-cache invalidation is the half of #2220 that was never shipped.
/// #2220 (PR #2233) added only the keepalive: on a cache HIT the hot path
/// touches the backing session so an ACTIVELY-forwarding flow's session cannot
/// be reaped out from under a live cache entry. It does not cover a flow that
/// idles PAST its timeout — the GC reaps the session and releases its SNAT
/// port, but the flow-cache slot survives (config/fib generation, RG epoch, and
/// RG lease are all unchanged, and the slot is not LRU-evicted). If traffic
/// later resumes on the same 5-tuple it HITS the surviving `RewriteDescriptor`
/// and is forwarded WITHOUT a live session — a stateful-firewall bypass (no
/// policy re-evaluation, no session install, no `show security flow session`
/// row, not HA-synced) — and via a SNAT port that `release_source_nat_allocation`
/// may already have handed to a different flow (NAT-port reuse / reverse-path
/// collision). Evicting the slot here forces the next packet to MISS the cache
/// and re-run full session lookup/creation + policy (fail-closed: no forwarding
/// without a live session, no stale-SNAT reuse via a surviving descriptor).
/// Mirrors the RST-teardown eviction in `worker/lifecycle.rs`.
///
/// Cache ownership: the flow cache is per-binding and worker-owned, and this
/// runs on the owning worker's GC sweep, so the eviction is a same-thread
/// mutation — no cross-thread flush is needed. We invalidate on EVERY binding of
/// this worker because a reaped session does not carry the ingress ifindex the
/// cache is keyed on. That is both safe and precise: the session table is keyed
/// by the 5-tuple ALONE, so at most one live session — hence at most one VALID
/// descriptor — can exist for a given key, and `invalidate_slot` only drops a
/// slot whose key AND ingress_ifindex both match. On a non-owning binding the
/// call therefore either no-ops or drops a STALE prior-flow slot with the same
/// tuple (which should go anyway); it can never drop another live flow's entry.
/// Forward and reverse directions are each their own `ExpiredSession` with their
/// own key, so both directions' slots are covered. This is the reap path
/// (bounded by the ~1/s GC sweep), so it adds no per-packet cost and does not
/// regress the #2220 keepalive fast path.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reap_expired_sessions(
    bindings: &mut [BindingWorker],
    expired_entries: &[crate::session::ExpiredSession],
    forwarding: &ForwardingState,
    session_map: SteeringMap<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    now_ns: u64,
    // #6211 F2: THIS worker's id, taken from `WorkerLaunchPlan::worker_id` at
    // the top of `worker_loop` — the worker's own identity established at
    // spawn, NOT read off a `BindingWorker` slot.
    //
    // This is the reap that motivates the whole holder set. Post-failover the
    // active's periodic `UpsertSynced` refresh stops and RSS lands traffic on
    // exactly ONE worker, so the other N-1 replicas of a synced session idle out
    // with nothing refreshing them. Whichever expires first must NOT free a
    // `(pool_addr, port)` the still-forwarding worker is using.
    worker_id: u32,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
) -> crate::session::DeferredConntrackDeletes {
    let mut deferred = crate::session::DeferredConntrackDeletes::new();
    // #19045: the replica fence for the whole call, via keyed session_id lookup.
    let fenced = replica_fence_marks(expired_entries, shared_sessions, shared_owner_rg_indexes);
    for (idx, expired_entry) in expired_entries.iter().enumerate() {
        // #18792 Phase 2: ABA-safe bit clear gated on `expired_entry.session_id`.
        shared_sessions.clear_materialized_worker_for_incarnation(
            &expired_entry.key,
            worker_id,
            expired_entry.session_id,
        );
        let replica_fenced = fenced.get(idx).copied().unwrap_or(false);
        if replica_fenced {
            // #18792: this worker is dropping its local row while another
            // live incarnation owns the shared tuple (#16223 keeps BPF/conntrack/
            // flow-cache untouched). Release THIS worker's `NatHolder::Worker`
            // bit + recorded persistent hold so the retired replica never leaks
            // its NAT holder bit.
            crate::nat::release_source_nat_allocation_for_worker_with_hold(
                &forwarding.iface_nat_allocators,
                &forwarding.source_nat_rules,
                &expired_entry.key,
                expired_entry.decision.nat,
                expired_entry.metadata.is_reverse,
                now_ns,
                worker_id,
                expired_entry.persistent_lease_hold,
            );
            crate::nat64::release_nat64_allocation_for_worker(
                &forwarding.nat64,
                &expired_entry.key,
                expired_entry.decision.nat,
                expired_entry.metadata.is_reverse,
                now_ns,
                worker_id,
            );
            continue;
        }
        crate::nat::release_source_nat_allocation_for_worker_with_hold(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            &expired_entry.key,
            expired_entry.decision.nat,
            expired_entry.metadata.is_reverse,
            now_ns,
            worker_id,
            expired_entry.persistent_lease_hold,
        );
        // #4381: return the reaped NAT64 forward flow's translated pool port to
        // its allocator (self-gated on the forward NAT64 entry).
        crate::nat64::release_nat64_allocation_for_worker(
            &forwarding.nat64,
            &expired_entry.key,
            expired_entry.decision.nat,
            expired_entry.metadata.is_reverse,
            now_ns,
            worker_id,
        );
        let result =
            crate::afxdp::bpf_map::delete_session_map_entry_for_removed_session_with_origin_and_id(
                session_map,
                &expired_entry.key,
                expired_entry.decision,
                &expired_entry.metadata,
                expired_entry.origin,
                conntrack_v4_fd,
                conntrack_v6_fd,
                expired_entry.session_id,
            );
        if result == crate::afxdp::bpf_map::ConntrackDeleteResult::GateBusy {
            deferred.push(crate::session::DeferredConntrackDelete {
                key: expired_entry.key.clone(),
                session_id: expired_entry.session_id,
            });
        }
        // #18656: also the slot keyed by the session's forward-WIRE tuple
        // (see `handle_delete_synced`): the reap would otherwise leave it for
        // the per-packet probe alone to refuse.
        let wire = (!expired_entry.metadata.is_reverse)
            .then(|| crate::session::forward_wire_key(&expired_entry.key, expired_entry.decision.nat))
            .filter(|wire| *wire != expired_entry.key);
        for binding in bindings.iter_mut() {
            binding
                .flow
                .flow_cache
                .invalidate_slot(&expired_entry.key, binding.ifindex);
            if let Some(wire) = wire.as_ref() {
                binding.flow.flow_cache.invalidate_slot(wire, binding.ifindex);
            }
        }
    }
    deferred
}
/// #10591 test seam: execute the production expire+reap pair in one call.
///
/// The worker loop calls `expire_stale_entries_ha`, then
/// `reap_expired_sessions` (with `retire_expired_missing_neighbor_seeds`,
/// `session_expires` accounting, and `drain_and_flush_all` between them that
/// this seam does NOT drive). The window harness must exercise BOTH arms; an
/// expire-only test leaves cached descriptors alive, while a reap-only test
/// cannot observe the wheel's expiry classification.
///
/// Divergences from the loop (documented, not silent): callers in the window
/// cells pass `ha=None` where production passes `Some(&ha_ctx)` (synced rows
/// AGE instead of HOLD — benign while rows stay traffic-fresh); the steering
/// map is `SteeringMap::unshared_for_test(-1)` with dummy conntrack fds
/// `-1/-1` and `worker_id 0` (BPF/conntrack teardown and per-worker NAT
/// accounting no-op); row removal plus flow-cache eviction are real and
/// asserted. Cross-worker propagation is not driven.
#[cfg(test)]
pub(in crate::afxdp) fn production_sweep_for_test(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    forwarding: &ForwardingState,
    now_ns: u64,
    ha: Option<&crate::session::ExpireHaContext<'_>>,
) -> Vec<crate::session::ExpiredSession> {
    let expired_entries = sessions.expire_stale_entries_ha(now_ns, ha);
    let session_map = crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1);
    let deferred = reap_expired_sessions(
        bindings,
        &expired_entries,
        forwarding,
        session_map,
        -1,
        -1,
        now_ns,
        0,
        &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
        &SharedSessionOwnerRgIndexes::default(),
    );
    sessions.defer_conntrack_deletes(deferred);
    expired_entries
}
/// #10591 test seam: execute the production commit-time zone purge at the
/// snapshot-rotation boundary. This keeps the window sibling out of private
/// `session_glue` helpers while still driving the same old/new set derivation
/// and pair-aware purge that `worker_loop` uses, with the
/// same dummy-map/fd/worker-id divergences as `production_sweep_for_test`
/// (fresh shared maps, no peer commands, no HA delete propagation).
#[cfg(test)]
pub(in crate::afxdp) fn production_rotation_purge_for_test(
    sessions: &mut crate::session::SessionTable,
    binding: &BindingWorker,
    old_forwarding: &ForwardingState,
    new_forwarding: &ForwardingState,
    now_ns: u64,
) -> (usize, usize) {
    let removed_zone_ids = removed_zone_ids_for_rotation(old_forwarding, new_forwarding);
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let purged = purge_sessions_with_removed_zone_ids(
        sessions,
        binding.bpf_maps.session_map.handle(),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_ns(now_ns),
        },
        new_forwarding,
        &removed_zone_ids,
        0,
    );
    (removed_zone_ids.len(), purged)
}

/// #6457: invalidate the per-worker flow-cache slot(s) backing every session
/// a control-plane `WorkerCommand::DeleteSynced` dropped this tick.
///
/// This is the delete-path twin of #3776's GC-reap invalidation in
/// `reap_expired_sessions` above. Three control-plane flows funnel through
/// `DeleteSynced` — the operator's `clear security flow session [all]`
/// (`ClearAllSessions` / singular `DeleteSession` in the Go manager), the
/// cluster-stale sweep (`BatchDeleteSessions`), and HA DeleteSynced
/// propagation from the peer (`delete_synced_session_gen` fan-out plus
/// cross-worker `replicate_session_delete`). None of them bumps
/// config/fib generation, RG epoch, or RG lease, and none is an LRU
/// eviction, so without this eviction a revoked-but-still-active 5-tuple
/// kept HITTING its cached `RewriteDescriptor` on the owning worker —
/// forwarded indefinitely with no session row, no policy re-evaluation,
/// no `show security flow session` visibility, and no HA sync (a fail-open
/// revocation primitive: the operator's explicit `clear` did not stop
/// forwarding). Evicting here forces the next packet on the tuple to MISS
/// the cache and re-run full session lookup/creation + policy — fail-closed.
///
/// Ownership and precision mirror the reap path: the flow cache is
/// per-binding and worker-owned and this runs on the owning worker's
/// command dispatch, so the eviction is a same-thread mutation — no
/// cross-thread flush. Every binding is walked because a deleted session
/// does not carry the ingress ifindex the cache is keyed on; the session
/// table is keyed by the 5-tuple alone, so at most one live session —
/// hence at most one VALID descriptor — exists per key, and
/// `invalidate_slot` drops only a slot whose key AND ingress_ifindex both
/// match (on a non-owning binding it either no-ops or evicts a stale
/// prior-flow slot with the same tuple, never another live flow's entry).
/// `delete_synced_session_gen` fans out the forward AND reverse keys, so
/// both directions' slots are covered. The work is bounded by the
/// control-plane delete rate (one Vec push per delete inside
/// `handle_delete_synced`, one `invalidate_slot` walk per binding per
/// delete here) — zero per-packet cost: the hit path is untouched and
/// empty-delete ticks skip the call entirely.
pub(super) fn invalidate_flow_cache_slots_for_deleted_sessions(
    bindings: &mut [BindingWorker],
    deleted_keys: &[crate::session::SessionKey],
) {
    for key in deleted_keys {
        for binding in bindings.iter_mut() {
            binding
                .flow
                .flow_cache
                .invalidate_slot(key, binding.ifindex);
        }
    }
}

/// #2428: count only the create-counted LOCAL-origin expired sessions for
/// the `session_expires` counter (which the Go control plane reads as
/// `GlobalCtrSessionsClosed`).
///
/// `session_creates` is bumped ONLY on the four local poll-descriptor install
/// paths — `ForwardFlow` / `ReverseFlow` / `LocalMiss` /
/// `MissingNeighborSeed`. Every other origin is synced-derived and never
/// create-counted:
///   - `SyncImport` / `SharedMaterialize` / `WorkerLocalImport` — installed
///     via the HA sync path (`upsert_synced_with_origin` /
///     `WorkerCommand::UpsertLocal`);
///   - `SharedPromote` — a re-tag of an already-synced (uncounted) entry by
///     `maybe_promote_synced_session` (`session_glue/promote.rs`); its
///     `promote_synced_with_origin` install does NOT touch `session_creates`.
///     `is_peer_synced()` returns FALSE for `SharedPromote`, so an earlier
///     `!is_peer_synced()` filter would have COUNTED a promote expiry that
///     was never create-counted — re-introducing the underflow on a node
///     that promotes synced sessions post-failover. `shared_ops.rs` already
///     groups `SharedPromote` with the peer-synced set for the wire-alias
///     contract; this counter is consistent with that.
///
/// Counting any non-create-counted origin's expiry inflates `session_expires`
/// past `session_creates`, wrapping the unsigned Go subtraction
/// `session_creates - session_expires` to ~1.8e19. We therefore match on the
/// EXACT complement of the create-counted set via an exhaustive `match` (NO
/// wildcard) so a future 9th `SessionOrigin` variant forces a compile-time
/// decision here rather than silently defaulting to "counted". The Go-side
/// `dataplane.CurrentSessions` saturating floor is the defense-in-depth
/// backstop.
pub(super) fn count_local_session_expiries(
    origins: impl Iterator<Item = crate::session::SessionOrigin>,
) -> u64 {
    use crate::session::SessionOrigin;
    origins
        .filter(|o| match o {
            // The four create-counted local install paths: count their expiry.
            SessionOrigin::ForwardFlow
            | SessionOrigin::ReverseFlow
            | SessionOrigin::LocalMiss
            | SessionOrigin::MissingNeighborSeed => true,
            // #7770: a fabric PUNT SEED is installed without bumping
            // `session_creates` — the punting node deliberately keeps its
            // operator-visible create accounting unchanged, because the
            // AUTHORITATIVE session for a punted flow is the peer's. Its expiry
            // must therefore not be counted either, or `session_creates -
            // session_expires` wraps.
            SessionOrigin::FabricPuntSeed => false,
            // Synced-derived, never create-counted: must NOT be expire-counted.
            // #10038 item 5: TUN-origin joins them (shared-hit `created` is
            // false, publish bumps nothing — counting its expiry would wrap
            // the Current-sessions gauge the same way).
            SessionOrigin::SyncImport
            | SessionOrigin::SyncLiveness
            | SessionOrigin::SharedMaterialize
            | SessionOrigin::SharedPromote
            | SessionOrigin::WorkerLocalImport
            | SessionOrigin::TunOrigin => false,
        })
        .count() as u64
}

/// Retry teardown for locally removed pressure victims whose all-key tuple
/// lease was contended. These records are outside the session table and would
/// otherwise never reach ordinary expiry cleanup.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn retry_deferred_pressure_sheds(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    forwarding: &ForwardingState,
    session_map: SteeringMap<'_>,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_id: u32,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_commands_by_id: &crate::afxdp::types::WorkerCommandQueues,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    now_ns: u64,
) {
    let shed_sessions = sessions.take_deferred_pressure_shed();
    if shed_sessions.is_empty() {
        return;
    }
    // Preserve the original retry authority: when a binding exists, clean up
    // coordinator/live rows through its session map; otherwise use the worker map.
    let binding_session_map = bindings
        .first()
        .map(|binding| binding.bpf_maps.session_map.clone());
    let session_map = binding_session_map
        .as_ref()
        .map_or(session_map, |map| map.handle());
    let _ = crate::afxdp::poll_descriptor::session_admission::teardown_pressure_shed_victims(
        sessions,
        shed_sessions,
        crate::afxdp::poll_descriptor::session_admission::ShedTeardownCtx {
            forwarding,
            session_map,
            conntrack_v4_fd,
            conntrack_v6_fd,
            worker_id,
            peer_worker_commands,
            worker_commands_by_id,
            shared_sessions,
            shared_nat_sessions,
            shared_forward_wire_sessions,
            shared_owner_rg_indexes,
            now_ns,
        },
        &mut |key| {
            for binding in bindings.iter_mut() {
                binding
                    .flow
                    .flow_cache
                    .invalidate_slot(key, binding.ifindex);
            }
        },
    );
}
pub(in crate::afxdp) fn retry_deferred_conntrack_deletes(
    sessions: &mut crate::session::SessionTable,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
) {
    let mut pending = sessions.take_deferred_conntrack_deletes().into_iter();
    if pending.len() == 0 {
        return;
    }
    // Bound per-tick work and acquire tuples independently so one contended
    // key cannot delay unrelated deferred deletions.
    const RETRY_BUDGET: usize = 64;
    let gate = crate::afxdp::bpf_map::global_tuple_gate();
    let mut busy = crate::session::DeferredConntrackDeletes::new();
    for delete in pending.by_ref().take(RETRY_BUDGET) {
        let Ok(_permit) = gate.try_acquire_install(&delete.key) else {
            busy.push(delete);
            continue;
        };
        let local_id = sessions.session_id_for_bare_tuple(&delete.key);
        // #16491: O(1) shared check under poison recovery, mirroring
        // close_delta_is_stale_incarnation. Acquire the primary map
        // before its companion index (the order every writer uses) and
        // hold both guards together so the check cannot combine
        // different publish/removal generations. The kernel conntrack
        // row is keyed by bare tuple alone, so a live shared session
        // in ANY scope sharing the tuple fences the delete: an
        // exact-scope hit fences by its session_id under the original
        // guard (an id-0 row fences nothing), and an other-scope hit
        // (has_other_scope) fences unconditionally, as in
        // close_delta_is_stale_incarnation. The previous form scanned
        // every shared value per retry (up to 64 O(N) scans per
        // housekeeping pass under the contended cross-worker mutex)
        // and was the sole `.expect` on a shared_sessions lock,
        // re-panicking on poison where every other site recovers via
        // lock_shared_recover (#2402).
        let shared_fences = {
            let sessions_guard = shared_sessions.lock_shard_for(&delete.key);
            let bare_tuple_index = crate::afxdp::shared_ops::lock_shared_recover(
                &shared_owner_rg_indexes.bare_tuple_sessions,
            );
            bare_tuple_index.has_other_scope(&delete.key)
                || sessions_guard.get(&delete.key).is_some_and(|entry| {
                    entry.session_id != 0
                        && (delete.session_id == 0 || entry.session_id != delete.session_id)
                })
        };
        if local_id.is_some_and(|session_id| {
            session_id != 0 && (delete.session_id == 0 || session_id != delete.session_id)
        }) || shared_fences
        {
            continue;
        }
        match crate::afxdp::bpf_map::delete_bpf_conntrack_entry_for_session_under_gate(
            conntrack_v4_fd,
            conntrack_v6_fd,
            &delete.key,
            delete.session_id,
        ) {
            crate::afxdp::bpf_map::ConntrackDeleteResult::GateBusy => busy.push(delete),
            crate::afxdp::bpf_map::ConntrackDeleteResult::Deleted
            | crate::afxdp::bpf_map::ConntrackDeleteResult::KernelError
            | crate::afxdp::bpf_map::ConntrackDeleteResult::Superseded => {}
        }
    }
    let mut retry = crate::session::DeferredConntrackDeletes::new();
    retry.extend(pending);
    retry.extend(busy);
    sessions.defer_conntrack_deletes(retry);
}
/// #18693: complete the worker's final resource/counter teardown after
/// `worker_loop` observes stop. This executes once on thread exit, never in
/// the steady-state loop.
pub(super) fn finish_worker_loop(
    bindings: &mut [BindingWorker],
    forwarding: &ForwardingState,
    cos_status: &WorkerCoSStatusSlot,
    cos_sojourn_peaks: &mut WorkerCoSSojournPeakState,
    heartbeat: &AtomicU64,
) {
    crate::filter::flush_recorded_filter_counters();
    // #3073: final flush on worker exit (mirrors the filter-counter flush).
    crate::policy::flush_recorded_policy_hit_counters();
    for binding in bindings.iter_mut() {
        clear_all_cos_exact_backlogs_for_binding(binding);
        release_all_cos_root_leases(binding);
        release_all_cos_queue_leases(binding);
    }
    publish_worker_cos_statuses(
        bindings,
        forwarding,
        monotonic_nanos(),
        cos_status,
        cos_sojourn_peaks,
    );
    heartbeat.store(monotonic_nanos(), Ordering::Relaxed);
}
