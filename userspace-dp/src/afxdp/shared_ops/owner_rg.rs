use super::*;

// #18641: test-only seam in the RG-activation prewarm. It runs once, after
// `prewarm_reverse_synced_sessions_for_owner_rgs` has snapshotted its
// candidates and RELEASED the shared-session lock, and before it publishes or
// fans out anything. A `sync_session` delete is served on its own socket and
// thread, off the server lock `update_ha_state` runs under (#452,
// `server/handlers/mod.rs`), so it can land exactly here; the cells run one at
// this point.
#[cfg(test)]
std::thread_local! {
    pub(in crate::afxdp) static PREWARM_AFTER_COLLECT_HOOK_18641:
        std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

// #19145: the same kind of seam inside the republish, after it has
// snapshotted its entries and released the shared lock, before it writes.
#[cfg(test)]
std::thread_local! {
    pub(in crate::afxdp) static REPUBLISH_AFTER_COLLECT_HOOK_19145:
        std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

// #19145: a seam in the prewarm, after a reverse has been admitted into the
// shared map and before that reverse's steering write. It runs once, on the
// first admitted reverse.
#[cfg(test)]
std::thread_local! {
    pub(in crate::afxdp) static PREWARM_AFTER_REVERSE_PUBLISH_HOOK_19145:
        std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

// #19145 (review Seat 2): a seam in `publish_steering_while_shared`, AFTER
// phase 1 has staged the coordinator claims and RELEASED `shared_sessions`,
// and BEFORE phase 2 issues the BPF steering writes. Used to prove (a) zero
// BPF writes occurred while `shared_sessions` was held, and (b) a concurrent
// delete landing in this gap drops the staged claim so phase 2 writes nothing.
#[cfg(test)]
std::thread_local! {
    pub(in crate::afxdp) static BETWEEN_STEERING_STAGE_AND_COMMIT_19145:
        std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

/// #19145: whether `shared` still holds the EXACT incarnation of `key` that an
/// earlier snapshot saw (`session_id`, `nat`, `is_reverse`, `generation`).
/// Presence is required, and `session_id == 0` NEVER wildcards a non-zero id
/// (or a different NAT/direction/generation on a delete-and-recreate).
pub(in crate::afxdp) fn shared_holds_incarnation(
    shared: &FastMap<SessionKey, SyncedSessionEntry>,
    key: &SessionKey,
    expected: crate::afxdp::types::SharedIncarnation,
) -> bool {
    shared.get(key).is_some_and(|current| expected.matches(current))
}

/// #19145 (review Seat 2, mirroring #19147): two-phase activation steering
/// write for snapshot entry `key`, made only while the shared map still holds
/// `expected` (and, when supplied for a reverse companion, `forward_guard`).
/// Returns `None` when it wrote nothing because the incarnation is gone, else
/// whether the BPF commit succeeded.
///
/// **Two phases — ZERO BPF syscalls under `shared_sessions`:**
/// 1. **Stage (under `shared_sessions`, bookkeeping only):** verify the
///    incarnation and call `stage_session_map_rows_deferred` (takes
///    `coordinator_publication` shared → `holdings` → `row`, records claims,
///    collects stale-row ops; NO BPF I/O). Then release `shared_sessions`.
/// 2. **Commit (after `shared_sessions` is dropped):** call
///    `commit_deferred_steering_publish`, which re-checks each row's claim
///    under `holdings` → `row` before issuing `write_steering_row` (rolling
///    back the claim on error) and commits any stale-row ops via
///    `commit_deferred_steering_ops`.
///
/// **Why this closes every removal race** (#9560 round 3, #19147):
/// `remove_shared_session_if` removes the shared entry and runs
/// `release_coordinator_held_rows_deferred` (bookkeeping) under ONE
/// `shared_sessions` lock hold, then commits its BPF deletes/restores after
/// unlock (`commit_deferred_steering_ops`).
/// - If a removal ran before Phase 1: the incarnation check fails; nothing is
///   claimed or written.
/// - If a removal runs between Phase 1 and Phase 2: `remove_shared_session_if`
///   drops the staged coordinator claim, so Phase 2 sees the claim absent
///   under `holdings` → `row` and skips the BPF write.
/// - If a removal runs after Phase 2's write: its deferred delete sees the
///   row ownerless under `row` and deletes it.
///
/// **Lock order** (`steering_owners.rs`):
/// `shared_sessions` → `coordinator_publication` → `holdings` → `row`.
#[expect(clippy::too_many_arguments, reason = "#19145: activation steering fence parameters")]
fn publish_steering_while_shared(
    shared_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    session_map: SteeringMap<'_>,
    key: &SessionKey,
    decision: crate::session::SessionDecision,
    metadata: &crate::session::SessionMetadata,
    expected: crate::afxdp::types::SharedIncarnation,
    forward_guard: Option<(&SessionKey, crate::afxdp::types::SharedIncarnation)>,
    forwarding: &ForwardingState,
) -> Option<bool> {
    let rows = crate::afxdp::bpf_map::session_map_rows_for_session(
        key,
        decision,
        metadata,
        SessionOrigin::ForwardFlow,
        forwarding.has_routing_domains,
        forwarding.has_multiple_zones,
    );
    let staged = {
        let shared = lock_shared_recover(shared_sessions);
        if !shared_holds_incarnation(&shared, key, expected) {
            return None;
        }
        if let Some((fwd_key, fwd_inc)) = forward_guard
            && !shared_holds_incarnation(&shared, fwd_key, fwd_inc)
        {
            return None;
        }
        crate::afxdp::bpf_map::stage_session_map_rows_deferred(session_map, key, &rows)
    };
    #[cfg(test)]
    BETWEEN_STEERING_STAGE_AND_COMMIT_19145.with(|hook| {
        let hook = hook.borrow_mut().take();
        if let Some(hook) = hook {
            hook();
        }
    });
    let published =
        crate::afxdp::bpf_map::commit_deferred_steering_publish(session_map, staged).is_ok();
    Some(published)
}

/// #19187: stamp `peer_egress_ifindex` from a demoted forward row's pre-demotion
/// local resolution so any subsequent materialization or split-FIB fallback on
/// this node remembers the authoritative egress.
fn stamp_demoted_peer_egress_ifindex(
    forwarding: &ForwardingState,
    entry: &mut SyncedSessionEntry,
) {
    if entry.metadata.peer_egress_ifindex.is_none()
        && matches!(
            entry.decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        )
    {
        entry.metadata.peer_egress_ifindex =
            crate::afxdp::session_glue::validated_peer_egress_ifindex(
                forwarding,
                entry.origin,
                entry.metadata.is_reverse,
                entry.metadata.egress_zone,
                entry.decision.resolution,
            );
    }
}

pub(in crate::afxdp) fn demote_shared_owner_rgs(
    shared_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    owner_rgs: &[i32],
) {
    if owner_rgs.is_empty() {
        return;
    }
    let mut demoted_entries = Vec::new();
    {
        let mut sessions = lock_shared_recover(shared_sessions);
        for key in owner_rg_session_keys(&shared_owner_rg_indexes.sessions, owner_rgs) {
            if let Some(entry) = sessions.get_mut(&key) {
                // Preserve every transient-local provenance in each alias:
                // later materialization must never make a local seed HA-exportable.
                if entry.origin.is_local_tun_origin() || entry.origin.is_transient_local_seed() {
                    continue;
                }
                let previous = entry.clone();
                entry.origin = SessionOrigin::SyncImport;
                stamp_demoted_peer_egress_ifindex(forwarding, entry);
                // #19030: demoted to peer-synced `SyncImport`, no longer a
                // locally-owned unowned row.
                shared_owner_rg_indexes
                    .unowned_local_authority
                    .remove_under_shared_lock(&key);
                // #19046: demoted to peer-synced `SyncImport`, detach any
                // live-served clock so standby RGs release entries and restore
                // `!has_any()`.
                if !entry.metadata.is_reverse {
                    shared_owner_rg_indexes.live_served_clocks.remove(&key);
                }
                demoted_entries.push((previous, entry.clone()));
            }
        }
    }
    for (previous, entry) in demoted_entries {
        refresh_reverse_prewarm_owner_rg_indexes(
            &shared_owner_rg_indexes.reverse_prewarm_sessions,
            forwarding,
            dynamic_neighbors,
            Some(&previous),
            Some(&entry),
        );
    }
    {
        let mut sessions = lock_shared_recover(shared_nat_sessions);
        for key in owner_rg_session_keys(&shared_owner_rg_indexes.nat_sessions, owner_rgs) {
            if let Some(entry) = sessions.get_mut(&key) {
                if entry.origin.is_local_tun_origin() || entry.origin.is_transient_local_seed() {
                    continue;
                }
                entry.origin = SessionOrigin::SyncImport;
                stamp_demoted_peer_egress_ifindex(forwarding, entry);
            }
        }
    }
    {
        let mut sessions = lock_shared_recover(shared_forward_wire_sessions);
        for key in owner_rg_session_keys(&shared_owner_rg_indexes.forward_wire_sessions, owner_rgs)
        {
            if let Some(entry) = sessions.get_mut(&key) {
                if entry.origin.is_local_tun_origin() || entry.origin.is_transient_local_seed() {
                    continue;
                }
                entry.origin = SessionOrigin::SyncImport;
                stamp_demoted_peer_egress_ifindex(forwarding, entry);
            }
        }
    }
}

pub(in crate::afxdp) fn synced_replica_entry(entry: &SyncedSessionEntry) -> SyncedSessionEntry {
    let mut replica = entry.clone();
    replica.origin = entry.origin.worker_replica_origin();
    replica
}

/// Union the forward owner-RG session keys with the narrower
/// reverse-prewarm keys, deduplicated, preserving order: every `forward`
/// key first (in its original order), then each `reverse` key not already
/// present, in first-seen order.
///
/// #4069: membership is tested against a hash set built once (O(M)), so the
/// merge is O(N+M) — N reverse keys, M forward keys. The prior inline
/// `forward.contains(&key)` re-scanned the growing forward Vec once per
/// reverse key, i.e. O(N·M). This merge runs on the RG-activation prewarm,
/// which is on the failover critical path (~60ms/~130ms budget); on a busy
/// cluster with thousands of synced sessions the quadratic scan measurably
/// slowed how quickly a newly-primary node fully forwarded. The result set
/// (and its order) is identical to the old dedup — only the membership data
/// structure changed.
pub(in crate::afxdp) fn merge_owner_rg_candidate_keys(
    mut forward: Vec<SessionKey>,
    reverse: Vec<SessionKey>,
) -> Vec<SessionKey> {
    // Seed the membership set with the forward keys (O(M)), then probe each
    // reverse key in O(1). `insert` returns true only for a not-yet-seen
    // key, which is exactly the old `!forward.contains(&key)` predicate and
    // also folds out duplicates within `reverse` itself.
    let mut seen: FastSet<SessionKey> = forward.iter().cloned().collect();
    for key in reverse {
        if seen.insert(key.clone()) {
            forward.push(key);
        }
    }
    forward
}

/// #18641: where one RG-activation prewarm spent its time, for the activation
/// timing line in `handle_activated_rgs`. Log-only: nothing branches on it.
/// The per-entry sections are sums of per-entry `Instant` deltas, so they add
/// up to slightly less than the prewarm's wall time (the clock reads
/// themselves are the difference).
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::afxdp) struct PrewarmTimings {
    pub(in crate::afxdp) forwards: usize,
    pub(in crate::afxdp) reverses: usize,
    /// Forward steering publishes attempted (each may write several rows).
    pub(in crate::afxdp) forward_steering_writes: usize,
    pub(in crate::afxdp) workers: usize,
    /// Candidate keys, the locked entry walk and reverse synthesis.
    pub(in crate::afxdp) collect: std::time::Duration,
    pub(in crate::afxdp) forward_steering: std::time::Duration,
    pub(in crate::afxdp) forward_fanout: std::time::Duration,
    pub(in crate::afxdp) reverse_shared: std::time::Duration,
    pub(in crate::afxdp) reverse_steering: std::time::Duration,
    pub(in crate::afxdp) reverse_fanout: std::time::Duration,
}

/// Pre-warm reverse companions in shared session maps at RG activation.
///
/// With deterministic reverse companions (#310), the Go sync path already
/// pre-installs reverse entries via UpsertSynced. This function still runs
/// at activation to re-resolve egress with local forwarding state.
///
/// #8612: the parenthetical that used to sit here — "the pre-installed
/// entries carry the peer's interface indices/MACs" — described the
/// pre-#7097 world and has been false since that scrub. They carry ZERO
/// there: `ScrubNodeLocal` zeroes `FibIfindex`, `FibVlanID`, the MACs and
/// the ingress pair on every peer-owned row. The re-resolution is therefore
/// not a correction of the peer's numbering, it is the ONLY source of that
/// numbering — which is why the re-resolve must run and cannot be skipped as
/// an optimisation.
///
/// The one field that now survives is `FibGen` under
/// `LogFlagUserspaceTunnelEndpoint`, because there it is a
/// `StableTunnelEndpointID` (a fold of the interface NAME, identical on both
/// nodes) rather than a node-local number. That is the identity this
/// re-resolution has nothing to rebuild from if it is erased in transit.
///
/// Use the union of the shared owner-RG session index and the narrower
/// reverse-prewarm index here. Activation is infrequent, and locally promoted
/// sessions can exist in the shared table without appearing in the
/// reverse-prewarm subset, while split-RG reverse companions can still resolve
/// to an activated RG even when the forward entry's current owner RG is
/// different. Both cases need their forward entries restored to worker
/// SessionTables and, when applicable, their reverse companions synthesized
/// again on activation.
///
/// #18641 step 1: this function does NOT publish the forward steering row of
/// a key in the `sessions` owner-RG index (S). Its only production caller,
/// `handle_activated_rgs`, runs `republish_bpf_session_entries_for_owner_rgs`
/// right after it, in the same request and under the same `fd >= 0`
/// condition. That republish rewrites the row of every key in S, re-reading
/// the index and the shared map at that moment and applying the same
/// stale-replay fence. Publishing those rows here as well wrote each one twice
/// per activation: the same syscalls as the republish, whose own cost was
/// measured at ~13-18 ms per RG (#18654). Forwards that are only in the
/// reverse-prewarm index keep their
/// publish: the split-RG case (#287/#524), where the forward's own owner RG is
/// not the activated one, so the republish does not reach it.
/// #18641 (B1): keys per `WorkerCommand::PrewarmKeys` batch.
///
/// 64 keys per chunk fits 4 chunks into `WORKER_COMMAND_DRAIN_BUDGET` (256)
/// per worker poll pass and keeps 8k sessions (16k forward+reverse keys =
/// 250 chunks) 16x below `MAX_PENDING_WORKER_COMMANDS` (4096) while cutting
/// cross-worker `shared_sessions` lock acquisitions by 64x.
pub(in crate::afxdp) const PREWARM_KEYS_CHUNK_SIZE: usize = 64;

const _: () = assert!(
    PREWARM_KEYS_CHUNK_SIZE > 0
        && PREWARM_KEYS_CHUNK_SIZE <= crate::afxdp::worker_queue::WORKER_COMMAND_DRAIN_BUDGET
);

/// #18641 (B1): output of the synchronous in-request RG-activation prewarm
/// phase. Steering publishes and shared reverse synthesis/publish have already
/// completed; `deferred_keys` carries ONLY the keys (never snapshot entries)
/// for the single FIFO background executor to push to live workers after
/// `SetRGActive` returns.
pub(in crate::afxdp) struct PrewarmInRequestOutcome {
    pub(in crate::afxdp) timings: PrewarmTimings,
    pub(in crate::afxdp) deferred_keys: Vec<crate::afxdp::types::PrewarmKeyItem>,
}

/// #18641 (B1): one live worker target handed to the deferred prewarm pusher.
#[derive(Clone)]
pub(in crate::afxdp) struct DeferredPrewarmWorker {
    pub(in crate::afxdp) commands: Arc<crate::afxdp::WorkerCommandQueue>,
    pub(in crate::afxdp) runtime_atomics:
        Option<Arc<crate::afxdp::worker_runtime::WorkerRuntimeAtomics>>,
}

/// #18641 (B1): summary returned by [`enqueue_prewarm_keys_for_workers`].
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::afxdp) struct DeferredPrewarmPushReport {
    pub(in crate::afxdp) total_keys: usize,
    pub(in crate::afxdp) total_chunks: usize,
    pub(in crate::afxdp) chunks_pushed: usize,
    pub(in crate::afxdp) chunks_refused: usize,
    pub(in crate::afxdp) dead_workers_skipped: usize,
    pub(in crate::afxdp) aborted_epoch_changed: bool,
    pub(in crate::afxdp) aborted_cancelled: bool,
}

/// #18641 (B1): verify every activated RG's epoch still matches the post-bump
/// epoch captured in `update_ha_state` using `Ordering::Acquire`.
///
/// Uses `flow_cache::rg_epoch_index` so out-of-range RGs (`rg_id <= 0` or
/// `rg_id >= MAX_RG_EPOCHS`, #2466) are fenced on the node-level `rg_epochs[0]`
/// slot rather than left unfenced.
///
/// MUST be called while holding the target worker's command-queue mutex so
/// that it linearizes against `update_ha_state`'s demote path (`rg_epochs`
/// Release bump -> lock worker queue -> push `DemoteOwnerRGS` -> unlock).
#[inline]
pub(in crate::afxdp) fn prewarm_epochs_match(
    rg_epochs: &[std::sync::atomic::AtomicU32; MAX_RG_EPOCHS],
    activated_epochs: &[(i32, u32)],
) -> bool {
    for &(rg_id, expected_epoch) in activated_epochs {
        let idx = crate::afxdp::flow_cache::rg_epoch_index(rg_id);
        if rg_epochs[idx].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
    }
    true
}

/// #18641 (B1): push chunked `WorkerCommand::PrewarmKeys` batches to live
/// workers under each worker's queue lock + epoch fence.
///
/// Before pushing each chunk to each worker:
/// 1. acquire that worker's queue lock (`lock_recover`),
/// 2. re-read `rg_epochs` (`Ordering::Acquire`) STILL under that lock,
/// 3. abort the remainder of the job immediately if ANY epoch moved,
/// 4. otherwise push via `#7201` `push_bounded`.
pub(in crate::afxdp) fn enqueue_prewarm_keys_for_workers(
    deferred_keys: Vec<crate::afxdp::types::PrewarmKeyItem>,
    workers: &[DeferredPrewarmWorker],
    context: Arc<crate::afxdp::types::PrewarmBatchContext>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    #[cfg(test)] mut before_lock_hook: Option<&mut dyn FnMut(usize, usize)>,
) -> DeferredPrewarmPushReport {
    let total_keys = deferred_keys.len();
    if total_keys == 0 || workers.is_empty() {
        return DeferredPrewarmPushReport {
            total_keys,
            ..DeferredPrewarmPushReport::default()
        };
    }
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return DeferredPrewarmPushReport {
            total_keys,
            total_chunks: total_keys.div_ceil(PREWARM_KEYS_CHUNK_SIZE),
            aborted_cancelled: true,
            ..DeferredPrewarmPushReport::default()
        };
    }
    // Build immutable `Arc<[PrewarmKeyItem]>` chunks once so fanning each
    // chunk across N workers performs zero per-worker Vec/SessionKey cloning
    // and zero heap allocation while holding any worker queue mutex.
    let mut chunks: Vec<Arc<[crate::afxdp::types::PrewarmKeyItem]>> =
        Vec::with_capacity(total_keys.div_ceil(PREWARM_KEYS_CHUNK_SIZE));
    let mut iter = deferred_keys.into_iter();
    loop {
        let mut batch = Vec::with_capacity(PREWARM_KEYS_CHUNK_SIZE);
        for _ in 0..PREWARM_KEYS_CHUNK_SIZE {
            match iter.next() {
                Some(item) => batch.push(item),
                None => break,
            }
        }
        if batch.is_empty() {
            break;
        }
        chunks.push(Arc::from(batch));
    }
    let total_chunks = chunks.len();
    let mut report = DeferredPrewarmPushReport {
        total_keys,
        total_chunks,
        ..DeferredPrewarmPushReport::default()
    };

    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            report.aborted_cancelled = true;
            return report;
        }
        for (worker_idx, worker) in workers.iter().enumerate() {
            if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                report.aborted_cancelled = true;
                return report;
            }
            if worker
                .runtime_atomics
                .as_ref()
                .is_some_and(|atomics| atomics.dead.load(Ordering::Relaxed))
            {
                report.dead_workers_skipped += 1;
                continue;
            }
            #[cfg(test)]
            if let Some(hook) = before_lock_hook.as_deref_mut() {
                hook(chunk_idx, worker_idx);
            }
            let _ = (chunk_idx, worker_idx);
            let mut pending = worker_queue::lock_recover(&worker.commands);
            if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                report.aborted_cancelled = true;
                return report;
            }
            if !prewarm_epochs_match(&context.rg_epochs.0, &context.activated_epochs) {
                report.aborted_epoch_changed = true;
                return report;
            }
            if worker_queue::push_bounded(
                &mut pending,
                WorkerCommand::PrewarmKeys {
                    keys: Arc::clone(chunk),
                    context: Arc::clone(&context),
                },
            ) {
                report.chunks_pushed += 1;
            } else {
                report.chunks_refused += 1;
            }
        }
    }
    report
}

/// Synchronous in-request half of RG-activation prewarm (#18641 Step 1 + B1).
///
/// Kept in-request:
/// - candidate collection under `shared_sessions` + `#10612` stale-replay fence
/// - reverse companion synthesis
/// - R-only forward steering publishes (`#287/#524`; S-forwards stay with the
///   caller's synchronous `republish_bpf_session_entries_for_owner_rgs`)
/// - reverse `publish_shared_reverse_session_if` (`#19145`) + reverse steering
///   publish (`#19145`)
///
/// Deferred until after `SetRGActive` reply:
/// - per-worker forward and reverse replica installs, returned as
///   `deferred_keys` (keys ONLY, never snapshot entries) for the single FIFO
///   background executor.
#[expect(
    clippy::too_many_arguments,
    reason = "#18641: in-request prewarm phase takes coordinator shared maps, forwarding, and HA state"
)]
pub(in crate::afxdp) fn prewarm_reverse_synced_sessions_in_request(
    shared_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    worker_count: usize,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    rg_epochs: &[std::sync::atomic::AtomicU32; MAX_RG_EPOCHS],
    owner_rgs: &[i32],
    now_secs: u64,
) -> PrewarmInRequestOutcome {
    let mut timings = PrewarmTimings {
        workers: worker_count,
        ..PrewarmTimings::default()
    };
    if owner_rgs.is_empty() {
        return PrewarmInRequestOutcome {
            timings,
            deferred_keys: Vec::new(),
        };
    }
    let collect_started = std::time::Instant::now();
    let publish_session_map = session_map.fd >= 0;
    let owner_rg_set: std::collections::BTreeSet<i32> = owner_rgs.iter().copied().collect();
    // #4069: dedup the forward and reverse-prewarm key sets in O(N+M) via a
    // hash set (see merge_owner_rg_candidate_keys) instead of the former
    // O(N·M) `Vec::contains` scan on this failover-critical prewarm path.
    let owner_index_keys = owner_rg_session_keys_serialized(
        shared_sessions,
        &shared_owner_rg_indexes.sessions,
        owner_rgs,
    );
    // #18641 step 1: the keys whose forward steering row the caller's
    // republish rewrites (see the function doc). Empty when nothing is
    // published, so the forward loop below never consults it.
    let republished_by_caller: FastSet<SessionKey> = if publish_session_map {
        owner_index_keys.iter().cloned().collect()
    } else {
        FastSet::default()
    };
    let candidate_keys = merge_owner_rg_candidate_keys(
        owner_index_keys,
        owner_rg_session_keys_serialized(
            shared_sessions,
            &shared_owner_rg_indexes.reverse_prewarm_sessions,
            owner_rgs,
        ),
    );
    // #2402: acquire the shared-session guard with poison RECOVERY. The
    // prior `.lock().map(..).unwrap_or_default()` swallowed a poisoned
    // lock into EMPTY (forward_entries, reverse_entries) — so if a worker
    // had panicked while holding this mutex, RG activation proceeded as if
    // there were NO sessions to promote and silently dropped every active
    // synced session at the exact moment of failover. Recover the existing
    // map and compute from it instead.
    let (forward_entries, reverse_entries) = {
        let sessions = lock_shared_recover(shared_sessions);
        let mut forward_entries: Vec<(SyncedSessionEntry, i32, u32)> = Vec::new();
        let mut reverse_entries = Vec::new();
        for key in candidate_keys {
            let Some(entry) = sessions.get(&key) else {
                continue;
            };
            if entry.metadata.is_reverse {
                continue;
            }
            // #10612 (M4): fence stale replays at prewarm ingress. A pre-purge
            // snapshot lingering in shared must not be BPF-published or fanned
            // out after the purge deleted it. Checked here (before reverse
            // synthesis) so a stale forward suppresses both halves.
            if crate::afxdp::session_glue::synced_entry_is_stale_replay(
                entry.origin,
                &entry.metadata,
                forwarding,
            ) {
                crate::afxdp::session_glue::note_stale_replay_fence_drop();
                continue;
            }
            let allow_reverse_prewarm = entry.origin.is_peer_synced()
                || matches!(entry.origin, SessionOrigin::SharedPromote);
            let fwd_owner_epoch = rg_epochs
                [crate::afxdp::flow_cache::rg_epoch_index(entry.metadata.owner_rg_id)]
            .load(Ordering::Acquire);
            let Some(reverse) = synthesized_synced_reverse_entry(
                forwarding,
                ha_state,
                dynamic_neighbors,
                entry,
                now_secs,
            ) else {
                // Collect forward entry even if reverse can't be synthesized,
                // as long as the forward session belongs to an activated RG.
                if owner_rg_set.contains(&entry.metadata.owner_rg_id) {
                    let batch_rg = entry.metadata.owner_rg_id;
                    forward_entries.push((entry.clone(), batch_rg, fwd_owner_epoch));
                }
                continue;
            };
            let fwd_in_activated = owner_rg_set.contains(&entry.metadata.owner_rg_id);
            let rev_in_activated = owner_rg_set.contains(&reverse.metadata.owner_rg_id);
            if fwd_in_activated || rev_in_activated {
                let fwd_batch_rg = if fwd_in_activated {
                    entry.metadata.owner_rg_id
                } else {
                    reverse.metadata.owner_rg_id
                };
                forward_entries.push((entry.clone(), fwd_batch_rg, fwd_owner_epoch));
                if allow_reverse_prewarm {
                    let rev_batch_rg = if rev_in_activated {
                        reverse.metadata.owner_rg_id
                    } else {
                        entry.metadata.owner_rg_id
                    };
                    let rev_owner_epoch = rg_epochs
                        [crate::afxdp::flow_cache::rg_epoch_index(reverse.metadata.owner_rg_id)]
                    .load(Ordering::Acquire);
                    // #19145: with the forward incarnation it was synthesized
                    // from, so its publish, steering write, and worker restore
                    // can require that forward to still be present.
                    reverse_entries.push((
                        reverse,
                        entry.key.clone(),
                        crate::afxdp::types::SharedIncarnation::of(entry),
                        rev_batch_rg,
                        rev_owner_epoch,
                    ));
                }
            }
        }
        (forward_entries, reverse_entries)
    };
    timings.collect = collect_started.elapsed();
    timings.forwards = forward_entries.len();
    timings.reverses = reverse_entries.len();
    #[cfg(test)]
    PREWARM_AFTER_COLLECT_HOOK_18641.with(|hook| {
        let hook = hook.borrow_mut().take();
        if let Some(hook) = hook {
            hook();
        }
    });
    if forward_entries.is_empty() && reverse_entries.is_empty() {
        return PrewarmInRequestOutcome {
            timings,
            deferred_keys: Vec::new(),
        };
    }
    let mut deferred_keys =
        Vec::with_capacity(forward_entries.len().saturating_add(reverse_entries.len()));
    let mut fwd_publish_errors = 0u32;
    for (forward, batch_rg_id, owner_rg_epoch) in &forward_entries {
        let steering_started = std::time::Instant::now();
        // #18641 step 1: a key in S is left to the caller's republish.
        let publish_forward =
            publish_session_map && !republished_by_caller.contains(&forward.key);
        timings.forward_steering_writes += usize::from(publish_forward);
        // #19145: written only while the shared map still holds this forward.
        if publish_forward
            && publish_steering_while_shared(
                shared_sessions,
                session_map,
                &forward.key,
                forward.decision,
                &forward.metadata,
                crate::afxdp::types::SharedIncarnation::of(forward),
                None,
                forwarding,
            ) == Some(false)
        {
            fwd_publish_errors += 1;
            // #1789: fold the activation-prewarm forward publish failures
            // into the global publish-error total.
            SESSION_PUBLISH_ERRORS_SHARED.fetch_add(1, Ordering::Relaxed);
        }
        timings.forward_steering += steering_started.elapsed();
        // #18641 (B1): defer ONLY the key (never the snapshot entry) for the
        // background executor to push to live workers after SetRGActive returns.
        // Record collect-time `restore_shared_promote_incarnation` only when
        // this row was ALREADY `SharedPromote` AND owned by the batch's
        // activated RG, bound to its `(session_id, generation)` so:
        //  - live-traffic promotion (or replacement incarnation B promoted on a
        //    worker during the deferred window) never clones `SharedPromote`
        //    onto sibling workers (Seat 2);
        //  - split-RG forwards owned by another RG never restore `SharedPromote`
        //    under this RG's fence (Seat 1).
        let restore_shared_promote_incarnation = (forward.origin == SessionOrigin::SharedPromote
            && forward.metadata.owner_rg_id == *batch_rg_id)
            .then_some((forward.session_id, forward.generation));
        deferred_keys.push(crate::afxdp::types::PrewarmKeyItem {
            key: forward.key.clone(),
            forward_key: None,
            restore_shared_promote_incarnation,
            owner_rg_id: forward.metadata.owner_rg_id,
            owner_rg_epoch: *owner_rg_epoch,
            batch_rg_id: *batch_rg_id,
        });
    }
    if fwd_publish_errors > 0 {
        eprintln!(
            "xpf-ha: prewarm forward BPF publish: {} errors out of {} entries",
            fwd_publish_errors, timings.forward_steering_writes
        );
    }
    for (reverse, forward_key, forward_incarnation, batch_rg_id, owner_rg_epoch) in reverse_entries
    {
        let shared_started = std::time::Instant::now();
        // #19145: the reverse is admitted only while the forward incarnation
        // it was synthesized from is still present, checked under the insert's
        // own lock hold. A delete since the snapshot removed both halves; an
        // unconditional publish re-inserted an orphaned reverse.
        let published = publish_shared_reverse_session_if(
            shared_sessions,
            shared_nat_sessions,
            shared_forward_wire_sessions,
            shared_owner_rg_indexes,
            &reverse,
            |shared| shared_holds_incarnation(shared, &forward_key, forward_incarnation),
        );
        let steering_started = std::time::Instant::now();
        timings.reverse_shared += steering_started - shared_started;
        if !published {
            continue;
        }
        #[cfg(test)]
        PREWARM_AFTER_REVERSE_PUBLISH_HOOK_19145.with(|hook| {
            let hook = hook.borrow_mut().take();
            if let Some(hook) = hook {
                hook();
            }
        });
        if publish_session_map {
            // #1789 + #19145: written only while the shared map still holds
            // BOTH the reverse just published and its forward companion.
            if publish_steering_while_shared(
                shared_sessions,
                session_map,
                &reverse.key,
                reverse.decision,
                &reverse.metadata,
                crate::afxdp::types::SharedIncarnation::of(&reverse),
                Some((&forward_key, forward_incarnation)),
                forwarding,
            ) == Some(false)
            {
                SESSION_PUBLISH_ERRORS_SHARED.fetch_add(1, Ordering::Relaxed);
            }
        }
        timings.reverse_steering += steering_started.elapsed();
        // #18641 (B1): defer ONLY the reverse key + forward companion key.
        deferred_keys.push(crate::afxdp::types::PrewarmKeyItem {
            key: reverse.key,
            forward_key: Some(forward_key),
            restore_shared_promote_incarnation: None,
            owner_rg_id: reverse.metadata.owner_rg_id,
            owner_rg_epoch,
            batch_rg_id,
        });
    }
    PrewarmInRequestOutcome {
        timings,
        deferred_keys,
    }
}

/// Test helper preserving the direct-call prewarm fixture signature: runs the
/// production in-request phase and immediately pushes chunked `PrewarmKeys`
/// through the production [`enqueue_prewarm_keys_for_workers`] path.
#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "#18641: test wrapper mirroring direct prewarm fixture callers"
)]
pub(in crate::afxdp) fn prewarm_reverse_synced_sessions_for_owner_rgs(
    shared_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    owner_rgs: &[i32],
    now_secs: u64,
) -> PrewarmTimings {
    let rg_epochs = Arc::new(std::array::from_fn(|_| std::sync::atomic::AtomicU32::new(0)));
    let outcome = prewarm_reverse_synced_sessions_in_request(
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        worker_commands.len(),
        session_map,
        forwarding,
        ha_state,
        dynamic_neighbors,
        &rg_epochs,
        owner_rgs,
        now_secs,
    );
    let workers: Vec<DeferredPrewarmWorker> = worker_commands
        .iter()
        .map(|commands| DeferredPrewarmWorker {
            commands: Arc::clone(commands),
            runtime_atomics: None,
        })
        .collect();
    let activated_epochs: Vec<(i32, u32)> = owner_rgs.iter().copied().map(|rg| (rg, 0)).collect();
    let context = Arc::new(crate::afxdp::types::PrewarmBatchContext {
        activated_rgs: owner_rgs.to_vec(),
        activated_epochs,
        rg_epochs: crate::afxdp::types::RgEpochsHandle(rg_epochs),
        rg_runtime: crate::afxdp::types::HaRuntimeHandle(Arc::new(
            crate::afxdp::EpochArcSwap::from_pointee(ha_state.clone()),
        )),
        shared: SharedSessionsHandle(Arc::clone(shared_sessions)),
        unowned_local_authority: crate::afxdp::types::UnownedLocalAuthorityHandle(Arc::clone(
            &shared_owner_rg_indexes.unowned_local_authority,
        )),
        live_served_clocks: crate::afxdp::types::LiveServedRegistryHandle(Arc::clone(
            &shared_owner_rg_indexes.live_served_clocks,
        )),
    });
    let _ = enqueue_prewarm_keys_for_workers(outcome.deferred_keys, &workers, context, None, None);
    outcome.timings
}

/// Republish USERSPACE_SESSIONS BPF map entries for ALL shared sessions
/// belonging to the given owner RGs.
///
/// Called during RG activation (#475) to close the gap where sessions
/// exist in the shared table (received via sync) but their BPF map entries
/// were deleted during the previous demotion cycle. The `reverse_prewarm`
/// index only covers sessions added via `upsert_synced_session` — locally
/// originated sessions that were demoted then re-synced may not appear
/// there. This function uses the comprehensive `sessions` owner-RG index
/// to ensure no session is missed.
pub(in crate::afxdp) fn republish_bpf_session_entries_for_owner_rgs(
    shared_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    session_map: SteeringMap<'_>,
    owner_rgs: &[i32],
    // #9517: this republishes peer-synced sessions on RG activation, which is
    // exactly where PASS_TO_KERNEL rows come from.
    // #10612 (N1): takes forwarding (not just the domains bool) to fence
    // stale-zone rows: a shared-transient stale row must not be BPF-resurrected.
    forwarding: &ForwardingState,
) -> u32 {
    if owner_rgs.is_empty() {
        return 0;
    }
    let keys = owner_rg_session_keys_serialized(
        shared_sessions,
        &shared_owner_rg_indexes.sessions,
        owner_rgs,
    );
    // Collect entries under the lock, then release before BPF syscalls
    // to avoid blocking concurrent session insert/remove/lookup.
    let entries: Vec<_> = {
        // #2402: recover a poisoned lock instead of returning 0 — a prior
        // worker panic must not void the activation BPF-map republish.
        let sessions = lock_shared_recover(shared_sessions);
        keys.iter()
            .filter_map(|key| {
                sessions.get(key).map(|e| {
                    (
                        e.key.clone(),
                        e.decision,
                        e.metadata.clone(),
                        e.origin,
                        crate::afxdp::types::SharedIncarnation::of(e),
                    )
                })
            })
            .collect()
    };
    #[cfg(test)]
    REPUBLISH_AFTER_COLLECT_HOOK_19145.with(|hook| {
        let hook = hook.borrow_mut().take();
        if let Some(hook) = hook {
            hook();
        }
    });
    let mut published = 0u32;
    let mut errors = 0u32;
    for (key, decision, metadata, origin, incarnation) in &entries {
        // #10612 (N1): skip stale-zone rows (fence BEFORE the BPF publish,
        // mirroring prewarm). BPF-only gap: narrow race, heals on demotion.
        if crate::afxdp::session_glue::synced_entry_is_stale_replay(*origin, metadata, forwarding) {
            crate::afxdp::session_glue::note_stale_replay_fence_drop();
            continue;
        }
        // #19145: written only while the shared map still holds the entry this
        // snapshot read. Since #18641 step 1, this is the only activation
        // writer of an owner-index forward's row.
        match publish_steering_while_shared(
            shared_sessions,
            session_map,
            key,
            *decision,
            metadata,
            *incarnation,
            None,
            forwarding,
        ) {
            None => continue,
            Some(true) => published += 1,
            Some(false) => {
                errors += 1;
                // #1789: feed the activation-republish failures into the same
                // always-on total as every other USERSPACE_SESSIONS publish
                // site.
                SESSION_PUBLISH_ERRORS_SHARED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    if errors > 0 {
        eprintln!(
            "xpf-ha: republish_bpf_session_entries: {} errors out of {} attempted",
            errors,
            published + errors
        );
    }
    published
}

pub(in crate::afxdp) fn owner_rg_session_keys(
    index: &Arc<Mutex<OwnerRgSessionIndex>>,
    owner_rgs: &[i32],
) -> Vec<SessionKey> {
    let mut keys = FastSet::default();
    {
        // #2402: recover poison so the owner-RG index is not silently
        // emptied (which hides every session from promotion/demotion).
        let index = lock_shared_recover(index);
        for owner_rg_id in owner_rgs {
            if let Some(entries) = index.get(owner_rg_id) {
                keys.extend(entries.iter().cloned());
            }
        }
    }
    keys.into_iter().collect()
}

pub(in crate::afxdp) fn owner_rg_session_keys_serialized(
    sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    index: &Arc<Mutex<OwnerRgSessionIndex>>,
    owner_rgs: &[i32],
) -> Vec<SessionKey> {
    // #2402: hold the shared-session lock (recovering poison) to serialize
    // against concurrent insert/remove while the index is read.
    let _sessions = lock_shared_recover(sessions);
    owner_rg_session_keys(index, owner_rgs)
}

/// Maintain the reverse-prewarm owner-RG index across one entry transition:
/// `(Some, None)` is a delete, `(None, Some)` an insert, `(Some, Some)` a
/// replace of the same key.
///
/// #7209: THE INDEX IS ADD-ONLY WHILE THE ENTRY IS LIVE. Un-filing happens
/// exactly once, when the entry is authoritatively REMOVED — and that is done
/// by `remove_shared_session`, not here, so that every removal path is covered
/// rather than only the coordinator's delete verb.
///
/// An entry's buckets are `reverse_prewarm_owner_rg_candidates`: the RG named
/// by its own metadata (which travels with the entry, so it cannot drift) and
/// the RG that owns the egress interface a reply to `key.src_ip` would leave
/// by — read out of the FIB, and therefore a property of WHEN the question is
/// asked. So a refresh can only ever compute the buckets the FIB can name
/// *right now*, which is a strict SUBSET of the truth whenever the FIB is
/// momentarily blind to the reply path: a RETH member down with the route not
/// yet re-homed, or `stop_inner` having emptied `forwarding` between a failed
/// reconcile and its retry.
///
/// THE TWO DIRECTIONS ARE NOT SYMMETRIC, which is the whole design.
///
///   * An EXTRA bucket costs one re-synthesis that
///     `prewarm_reverse_synced_sessions_for_owner_rgs` then discards — it
///     re-derives the reverse companion under live tables and re-checks
///     `owner_rg_set.contains(..)` before keeping anything. The consumer
///     absorbs over-filing by construction.
///   * A MISSING bucket is never checked, because the key never enters the
///     candidate set at all. The session is simply not pre-resolved when that
///     RG activates.
///
/// So over-filing degrades a scan and under-filing drops reply traffic at a
/// failover. Anything this function cannot re-derive, it must not remove.
///
/// HISTORY, because the shape here is the second attempt and the first one
/// shipped. Originally the removal half recomputed the PREVIOUS entry's
/// candidate set against the CURRENT forwarding, which stranded a key
/// permanently whenever a route moved between RGs during the entry's life —
/// the index is only READ, never rebuilt, by the activation prewarm, so
/// nothing ever named that bucket again. PR #8479 fixed that by making every
/// refresh un-file from EVERY bucket and re-file `candidates(next)`, which
/// removed the strand and introduced the inverse defect above: a refresh
/// landing in a blind-FIB window narrowed the filing and nothing restored it.
/// Splitting the two — add-only here, authoritative un-file at removal — is
/// what gets both, and it is why the un-file no longer needs `forwarding` at
/// all and could therefore move to the one place every removal goes through.
pub(in crate::afxdp) fn refresh_reverse_prewarm_owner_rg_indexes(
    index: &Arc<Mutex<OwnerRgSessionIndex>>,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    previous_entry: Option<&SyncedSessionEntry>,
    next_entry: Option<&SyncedSessionEntry>,
) {
    let Some(next_entry) = next_entry else {
        // A removal. Un-file authoritatively — the entry is gone, so no bucket
        // it holds can still be wanted, and no FIB lookup is needed to know
        // that. `remove_shared_session` already does this for every removal
        // path; keeping it here too makes the coordinator's delete verb
        // self-contained and the operation is idempotent.
        if let Some(previous_entry) = previous_entry {
            // #2402: recover poison so index maintenance is not skipped after
            // a prior worker panic.
            let mut index = lock_shared_recover(index);
            remove_owner_rg_index_key_from_every_bucket_locked(&mut index, &previous_entry.key);
        }
        return;
    };
    // The entry is live: ADD what the FIB can name now, remove nothing.
    // `previous_entry` is deliberately unused on this arm — its buckets were
    // filed by an earlier call that could see a FIB this one may not.
    let next_owner_rgs =
        reverse_prewarm_owner_rg_candidates(forwarding, dynamic_neighbors, next_entry);
    let mut index = lock_shared_recover(index);
    for owner_rg_id in next_owner_rgs {
        index
            .entry(owner_rg_id)
            .or_insert_with(FastSet::default)
            .insert(next_entry.key.clone());
    }
}

/// #7209: drop `key` from every owner-RG bucket, pruning buckets it emptied.
///
/// Needs no `forwarding`, which is the point: an authoritative un-file must not
/// depend on a table that may be unable to name the buckets the key is in.
///
/// The `retain` predicate also drops buckets that were ALREADY empty. That is
/// not a behaviour change: `remove_owner_rg_index_entry_locked` has always
/// pruned on emptying, so an empty bucket is unreachable state, and
/// `owner_rg_session_keys` reads through `get`, for which an empty set and an
/// absent one are indistinguishable.
///
/// COST, stated honestly. `HashMap::retain` is O(CAPACITY), not O(len), so this
/// walks the whole allocation and the pruning does not shrink its high-water
/// capacity. Capacity is bounded by the number of DISTINCT owner-RG ids ever
/// filed, which on a real chassis cluster is single digits — but the helper
/// does not enforce that: `metadata.owner_rg_id` arrives from the peer as a raw
/// `i32` and every positive value is filed. A peer sending N distinct ids
/// therefore inflates this walk. That is a bound worth enforcing at the import
/// boundary rather than assuming here; it is not enforced today. Runs once per
/// authoritative removal (never per refresh) on the control thread, and
/// allocates nothing.
pub(super) fn remove_owner_rg_index_key_from_every_bucket_locked(
    index: &mut OwnerRgSessionIndex,
    key: &SessionKey,
) {
    index.retain(|_, keys| {
        keys.remove(key);
        !keys.is_empty()
    });
}

/// #7209: test-only view of the candidate set, so a cell can assert which
/// arrangement its fixture is actually in rather than assuming it.
#[cfg(test)]
pub(in crate::afxdp) fn reverse_prewarm_owner_rg_candidates_for_test(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    entry: &SyncedSessionEntry,
) -> FastSet<i32> {
    reverse_prewarm_owner_rg_candidates(forwarding, dynamic_neighbors, entry)
}

fn reverse_prewarm_owner_rg_candidates(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    entry: &SyncedSessionEntry,
) -> FastSet<i32> {
    let mut owner_rgs = FastSet::default();
    if entry.metadata.is_reverse || !entry.origin.is_peer_synced() {
        return owner_rgs;
    }
    // #8486: PEER-SUPPLIED, so it is bounded here. `reverse_owner_rg_id` below
    // is derived from THIS node's own forwarding state and needs no bound.
    if is_fileable_owner_rg(entry.metadata.owner_rg_id) {
        owner_rgs.insert(entry.metadata.owner_rg_id);
    }
    // #12086 R1-F2: derive the reply target's native table exactly as
    // `synthesized_synced_reverse_entry` does. A forward PBR install stamp is
    // directional and can name a table with no route to the reply target.
    // Keep an Unresolvable native table in the add-only index as a best-effort
    // default-table candidate: over-filing is discarded by the activation
    // consumer, while under-filing omits the reverse owner RG entirely (#7209).
    let reverse_table = match super::forwarding::native_route_table_for_flow_target(
        forwarding,
        entry.key.routing_domain,
        entry.metadata.ingress_ifindex as i32,
        entry.metadata.ingress_vlan_id,
        None,
        entry.key.src_ip,
    ) {
        super::forwarding::NativeRouteTable::Default
        | super::forwarding::NativeRouteTable::Unresolvable { .. } => None,
        super::forwarding::NativeRouteTable::Table { table, .. } => Some(table),
    };
    let reverse_table = reverse_table.as_deref();
    let reverse_resolution =
        super::interface_nat_local_resolution(forwarding, entry.key.src_ip, reverse_table)
            .unwrap_or_else(|| {
                super::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
                    forwarding,
                    dynamic_neighbors,
                    entry.key.src_ip,
                    reverse_table,
                )
                .resolution
            });
    let reverse_owner_rg_id = owner_rg_for_resolution(forwarding, reverse_resolution);
    if reverse_owner_rg_id > 0 {
        owner_rgs.insert(reverse_owner_rg_id);
    }
    owner_rgs
}

pub(super) fn update_owner_rg_index(
    index: &Arc<Mutex<OwnerRgSessionIndex>>,
    key: &SessionKey,
    previous_owner_rg: Option<i32>,
    owner_rg_id: i32,
) {
    if let Some(previous_owner_rg) = previous_owner_rg
        && previous_owner_rg != owner_rg_id
    {
        remove_owner_rg_index_entry(index, previous_owner_rg, key);
    }
    // #8486: the bound is here, on the FILING, not on the import.
    if !is_fileable_owner_rg(owner_rg_id) {
        return;
    }
    // #2402: recover poison (owner-RG index maintenance).
    let mut index = lock_shared_recover(index);
    index
        .entry(owner_rg_id)
        .or_insert_with(FastSet::default)
        .insert(key.clone());
}

pub(super) fn remove_owner_rg_index_entry(
    index: &Arc<Mutex<OwnerRgSessionIndex>>,
    owner_rg_id: i32,
    key: &SessionKey,
) {
    if owner_rg_id <= 0 {
        return;
    }
    // #2402: recover poison (owner-RG index maintenance).
    let mut index = lock_shared_recover(index);
    remove_owner_rg_index_entry_locked(&mut index, owner_rg_id, key);
}

fn remove_owner_rg_index_entry_locked(
    index: &mut OwnerRgSessionIndex,
    owner_rg_id: i32,
    key: &SessionKey,
) {
    if let Some(keys) = index.get_mut(&owner_rg_id) {
        keys.remove(key);
        if keys.is_empty() {
            index.remove(&owner_rg_id);
        }
    }
}
