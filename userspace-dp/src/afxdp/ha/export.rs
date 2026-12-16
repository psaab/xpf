use crate::afxdp::coordinator::{ExportTupleKey, SessionManager};
use crate::afxdp::*;

/// #18792: collect qualifying shared forward rows as `Open` `SessionDelta`s
/// with `bulk_resync = true` and `#16217` node-wide completion-evidence
/// restamping. Locks at most one shard of `synced` at a time and never nests
/// `synced` with `forward_wire` simultaneously.
pub(super) fn collect_shared_export_deltas(
    synced: &crate::afxdp::shared_ops::ShardedSharedSessions,
    forward_wire: &Mutex<FastMap<crate::session::SessionKey, SyncedSessionEntry>>,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    owner_rgs_filter: Option<&[i32]>,
) -> Vec<crate::session::SessionDelta> {
    let mut candidates: Vec<SyncedSessionEntry> = Vec::new();
    synced.for_each_shard(|_, shard| {
        for entry in shard.values() {
            if entry.metadata.is_reverse {
                continue;
            }
            if entry.origin.is_local_tun_origin()
                || entry.origin.is_transient_local_seed()
                || entry.origin == crate::session::SessionOrigin::WorkerLocalImport
            {
                continue;
            }
            if let Some(owner_rgs) = owner_rgs_filter {
                if !owner_rgs.contains(&entry.metadata.owner_rg_id) {
                    continue;
                }
                // #18792: when HA state is populated, never leak inactive /
                // demoted / standby RG rows through `shared_tail` even if the
                // caller requested that RG id.
                if entry.metadata.owner_rg_id > 0
                    && !ha_state.is_empty()
                    && !ha_state
                        .get(&entry.metadata.owner_rg_id)
                        .is_some_and(|r| r.active)
                {
                    continue;
                }
            } else {
                let rg_active = entry.metadata.owner_rg_id > 0
                    && ha_state
                        .get(&entry.metadata.owner_rg_id)
                        .map(|r| r.active)
                        .unwrap_or(false);
                if !rg_active && entry.metadata.owner_rg_id > 0 {
                    continue;
                }
            }
            if !matches!(
                entry.decision.resolution.disposition,
                ForwardingDisposition::ForwardCandidate
                    | ForwardingDisposition::FabricRedirect
                    | ForwardingDisposition::NoRoute
                    | ForwardingDisposition::MissingNeighbor
            ) {
                continue;
            }
            candidates.push(entry.clone());
        }
    });

    if candidates.is_empty() {
        return Vec::new();
    }

    // Step 1: gather `#16217` completion evidence from `synced` (one single-key
    // shard lock at a time — zero shard-to-shard or shard-to-wire nesting).
    let mut evidences: Vec<crate::session::NodeServedEvidence> =
        Vec::with_capacity(candidates.len());
    for entry in &candidates {
        let key = &entry.key;
        let nat = entry.decision.nat;
        let reverse_key = crate::session::reverse_session_key(key, nat);
        let wire_key = crate::session::forward_wire_key(key, nat);
        let rev_wire_key = crate::session::forward_wire_key(&reverse_key, nat);
        let mut ev = crate::session::NodeServedEvidence::default();
        if entry.rev_packets > 0 {
            ev.rev_packets_any = ev.rev_packets_any.max(entry.rev_packets);
        }
        for k in [&reverse_key, &wire_key, &rev_wire_key] {
            if let Some(rev_pkts) = synced.with_entry(k, |opt| {
                opt.and_then(|e| {
                    (e.rev_packets > 0 && (e.metadata.is_reverse || *k == *key || *k == wire_key))
                        .then_some(e.rev_packets)
                })
            }) {
                ev.rev_packets_any = ev.rev_packets_any.max(rev_pkts);
            }
        }
        evidences.push(ev);
    }

    // Step 2: fold `forward_wire` completion evidence under one brief lock.
    {
        let wire_sessions = lock_shared_recover(forward_wire);
        for (entry, ev) in candidates.iter().zip(evidences.iter_mut()) {
            let key = &entry.key;
            let nat = entry.decision.nat;
            let reverse_key = crate::session::reverse_session_key(key, nat);
            let wire_key = crate::session::forward_wire_key(key, nat);
            let rev_wire_key = crate::session::forward_wire_key(&reverse_key, nat);
            for k in [key, &reverse_key, &wire_key, &rev_wire_key] {
                if let Some(e) = wire_sessions.get(k)
                    && e.rev_packets > 0
                    && (e.metadata.is_reverse || *k == *key || *k == wire_key)
                {
                    ev.rev_packets_any = ev.rev_packets_any.max(e.rev_packets);
                }
            }
        }
    }

    let mut deltas = Vec::with_capacity(candidates.len());
    for (entry, ev) in candidates.iter().zip(evidences.iter()) {
        let mut delta = crate::session::SessionDelta::from_shared(
            entry,
            crate::session::SessionDeltaKind::Open,
        );
        delta.bulk_resync = true;
        if ev.served_and_completed() {
            delta.tcp_handshake_state = crate::session::TcpHandshakeState::Established.to_wire();
        }
        deltas.push(delta);
    }
    deltas
}
/// #17127: how a kick relates to an export window. Replaces the legacy
/// bool-continuation + optional-token inner signature, which let a
/// caller express a continuation WITHOUT a token and thereby skip the
/// #9856 token check entirely. `ExportKick` makes that shape
/// unrepresentable: a continuation MUST carry the preceding page's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExportKick {
    /// Open a new window (fresh kick; also the only shape an unpaged
    /// caller needs).
    Fresh,
    /// Drain the remainder of the open window whose preceding page
    /// was stamped `(incarnation, sequence)`.
    Continue { incarnation: u64, sequence: u64 },
}

impl crate::afxdp::Coordinator {
    /// Phase 1 of the owner-RG session export (#2962): enqueue the export
    /// command to every worker and capture the lock-free handles the
    /// collect needs, then RETURN immediately. The blocking
    /// drain-while-polling collection runs in
    /// [`OwnerRgExportWait::wait_and_collect`] AFTER the caller releases
    /// the global `ServerState` mutex, so a slow/stalled worker can no
    /// longer freeze the whole control plane (status poll, session
    /// installs, snapshot/FIB bumps, HA state updates) for up to 15 s.
    ///
    /// This method MUST be called under the `ServerState` lock: it reads
    /// `workers.records`, bumps `export_seq`, and mutates the open-window
    /// guard. Those are only mutated by other control-socket handlers, which
    /// all hold the same lock, so snapshotting the per-worker ack atomics
    /// (`Arc<AtomicU64>`) and the per-worker export buffers here is
    /// equivalent to re-reading them live: the worker SET cannot change
    /// while the export waits lock-free (no TOCTOU). The worker THREADS
    /// only bump their ack atomics and push into their export buffers —
    /// both `Arc`-shared and lock-free — so the wait observes their
    /// progress without the global lock.
    /// #9344: `continuation` requests the REMAINDER of a window an earlier
    /// capped call already produced. It kicks nothing, consumes no export
    /// sequence and captures no ack atomics; it binds to THE open window
    /// (global-single-export) and collection starts draining immediately —
    /// every page of one window therefore comes from the single phase 1
    /// that opened it. Re-kicking instead would produce a second full set
    /// on top of the remainder and the caller would assemble a window out
    /// of two different instants.
    /// #9856: fallible — a fresh kick while a non-idle window is open gets
    /// BUSY (no sequence consumed); a continuation with no open window gets
    /// a re-kick error. Both fail the FullResync un-ACKed for retry.
    /// #17127: unpaged entry point for direct Rust callers. This is the
    /// only shape a caller that does not page needs — a fresh kick. The
    /// control-socket handler uses `kick_owner_rg_export_v2_client` for
    /// paged requests, which validates the request marker and opaque
    /// continuation token before reaching the same implementation.
    /// The legacy `kick_owner_rg_export(.., continuation: bool)` shape
    /// was removed: it let a caller express a continuation WITHOUT a
    /// token, skipping the #9856 token check entirely. Production never
    /// sent that shape (the handler passes literal `false` here), so
    /// the only tokenless-continuation callers were two paging test
    /// cells, now routed through `kick_owner_rg_export_v2` with page
    /// 1's token. `ExportKick` makes the shape unrepresentable.
    pub fn kick_owner_rg_export_unpaged(
        &self,
        owner_rgs: &[i32],
        max: usize,
    ) -> Result<OwnerRgExportWait, String> {
        self.kick_owner_rg_export_inner(owner_rgs, max, ExportKick::Fresh, 0)
    }

    /// `kick_owner_rg_export_v2_client` with client window 0, for the
    /// `ha_tests.rs` cells. Test-only (#19155): #18752 moved the
    /// control-socket handler to the `_client` form, which left this with
    /// no production caller.
    #[cfg(test)]
    pub fn kick_owner_rg_export_v2(
        &self,
        owner_rgs: &[i32],
        max: usize,
        continuation: bool,
        protocol_version: i32,
        continuation_incarnation: u64,
        continuation_sequence: u64,
    ) -> Result<OwnerRgExportWait, String> {
        self.kick_owner_rg_export_v2_client(
            owner_rgs,
            max,
            continuation,
            protocol_version,
            continuation_incarnation,
            continuation_sequence,
            0,
        )
    }

    /// #9856: v2 control-socket entry point. Every request carries the
    /// protocol marker; continuations additionally carry the helper
    /// incarnation and sequence from the preceding page. #18752: it also
    /// carries the client's own window id, recorded on the window a fresh
    /// kick opens (ignored on a continuation). #17127: the five refusal
    /// arms here and in `_inner` (bad version, zero-token continuation,
    /// page-1-with-token, no-open-window continuation, token mismatch) are
    /// each asserted by a named test in `ha_tests.rs`
    /// (`owner_rg_export_v2_refuses_*`).
    #[allow(clippy::too_many_arguments)]
    pub fn kick_owner_rg_export_v2_client(
        &self,
        owner_rgs: &[i32],
        max: usize,
        continuation: bool,
        protocol_version: i32,
        continuation_incarnation: u64,
        continuation_sequence: u64,
        client_window: u64,
    ) -> Result<OwnerRgExportWait, String> {
        if protocol_version != crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION {
            return Err(format!(
                "owner-RG export protocol version {protocol_version} is unsupported; want {}",
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION
            ));
        }
        let kick = if continuation {
            if continuation_incarnation == 0 || continuation_sequence == 0 {
                return Err(
                    "owner-RG export continuation requires nonzero incarnation and sequence"
                        .to_string(),
                );
            }
            ExportKick::Continue {
                incarnation: continuation_incarnation,
                sequence: continuation_sequence,
            }
        } else {
            if continuation_incarnation != 0 || continuation_sequence != 0 {
                return Err(
                    "owner-RG export page 1 must not carry a continuation token".to_string()
                );
            }
            ExportKick::Fresh
        };
        self.kick_owner_rg_export_inner(owner_rgs, max, kick, client_window)
    }

    /// #18752 / #19224: close the open window its client abandoned and cancel
    /// it on every worker buffer captured at kick time. The window is named by
    /// the client's own id (`client_window`, known even when page 1's response
    /// was lost) and/or by the helper's v2 token. The paging marker and at
    /// least one nonzero name are required. A name that matches no open window
    /// (another helper incarnation, an already-closed window) names nothing
    /// here: `Ok(false)`.
    /// Cancelling the window on each worker's `ExportBufferState` frees its
    /// buffered entries immediately and lets workers drop `worker_export`,
    /// discard `tombstone_log`, and resume `#2442` `LossResync` without
    /// waiting for a future kick. Called under the `ServerState` lock.
    pub fn abandon_owner_rg_export(
        &self,
        protocol_version: i32,
        incarnation: u64,
        sequence: u64,
        client_window: u64,
    ) -> Result<bool, String> {
        if protocol_version != crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION {
            return Err(format!(
                "owner-RG export protocol version {protocol_version} is unsupported; want {}",
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION
            ));
        }
        let token = incarnation != 0 && sequence != 0;
        if !token && client_window == 0 {
            return Err(
                "owner-RG export abandon requires a client window id or a nonzero incarnation and sequence"
                    .to_string(),
            );
        }
        if self.sessions.open_export_abandon_client_if(client_window) {
            return Ok(true);
        }
        if !token || incarnation != self.sessions.export_incarnation() {
            return Ok(false);
        }
        Ok(self.sessions.open_export_abandon_if(sequence))
    }

    /// #19224: internal helper for the control-socket dispatcher when writing
    /// a non-terminal (`more == true`) export page fails on the wire. Closes
    /// `sequence` if it is still the open window and cancels it on every
    /// captured worker buffer so `#16584`'s newly-armed `LossResync` is not
    /// suppressed behind an orphaned `worker_export`.
    pub(crate) fn abandon_owner_rg_export_by_sequence(&self, sequence: u64) -> bool {
        sequence != 0 && self.sessions.open_export_abandon_if(sequence)
    }

    fn kick_owner_rg_export_inner(
        &self,
        owner_rgs: &[i32],
        max: usize,
        kick: ExportKick,
        client_window: u64,
    ) -> Result<OwnerRgExportWait, String> {
        // Per-worker export buffers (same Arcs the workers produce into).
        // Worker-keyed, not binding-keyed: binding-less workers still
        // export (W-F10).
        let now_ns = crate::afxdp::neighbor::monotonic_nanos();
        if let ExportKick::Continue {
            incarnation: expected_incarnation,
            sequence: expected_sequence,
        } = kick
        {
            // Bind to THE open window: validate the token BEFORE refreshing
            // activity, then adopt its sequence + token + buffers + acks
            // atomically. No open window (expired/abandoned/worker-cancelled)
            // fails: resuming blind would mix instants.
            match self
                .sessions
                .open_export_adopt(now_ns, expected_incarnation, expected_sequence)
            {
                crate::afxdp::coordinator::OpenExportAdoptResult::NoOpenWindow => {
                    return Err("owner-RG export continuation with no open window \
                        (expired or never kicked); re-kick fresh"
                        .to_string());
                }
                crate::afxdp::coordinator::OpenExportAdoptResult::TokenMismatch {
                    current_incarnation,
                    current_sequence,
                } => {
                    return Err(format!(
                        "owner-RG export continuation token mismatch: got ({expected_incarnation},{expected_sequence}), current ({current_incarnation},{current_sequence})"
                    ));
                }
                crate::afxdp::coordinator::OpenExportAdoptResult::Adopted {
                    sequence,
                    incarnation,
                    buffers: export_buffers,
                    worker_ids: export_worker_ids,
                    acks: ack_atomics,
                    dropped_at_begin,
                    shed,
                    shared_tail,
                    worker_emitted,
                } => {
                    return Ok(OwnerRgExportWait {
                        sequence,
                        incarnation,
                        max,
                        skip: false,
                        shed,
                        dropped_at_begin,
                        ack_atomics,
                        export_buffers,
                        export_worker_ids,
                        sessions: self.sessions.clone(),
                        shared_tail,
                        worker_emitted,
                    });
                }
            }
        }
        if owner_rgs.is_empty() {
            // Preserve the pre-split early return: no export is kicked and
            // no sequence is consumed, and the wait drains nothing.
            return Ok(OwnerRgExportWait {
                sequence: 0,
                incarnation: self.sessions.export_incarnation(),
                max,
                skip: true,
                shed: 0,
                dropped_at_begin: Vec::new(),
                ack_atomics: Vec::new(),
                export_buffers: Vec::new(),
                export_worker_ids: Vec::new(),
                sessions: self.sessions.clone(),
                shared_tail: Arc::new(Mutex::new(VecDeque::new())),
                worker_emitted: Arc::new(Mutex::new(FastSet::default())),
            });
        }
        // #9856: global-single-export. A second fresh kick while a non-idle
        // window is open gets BUSY (the Go FullResync fails un-ACKed and
        // retries on the #9767 backoff) instead of stacking a second window
        // whose pages would interleave.
        if let Some(open_seq) = self.sessions.open_export_busy(now_ns) {
            return Err(format!(
                "owner-RG export busy (window {open_seq} open); retry with backoff"
            ));
        }
        let sequence = self
            .sessions
            .export_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let mut ack_atomics = Vec::with_capacity(self.workers.records().len());
        let mut export_buffers = Vec::with_capacity(self.workers.records().len());
        let mut export_worker_ids = Vec::with_capacity(self.workers.records().len());
        let mut shed = 0u32;
        let mut refused: Vec<u32> = Vec::new();
        for (worker_id, rec) in self.workers.records().iter() {
            if rec.shed_if_dead(1) {
                shed += 1;
                continue;
            }
            let handle = &rec.handle;
            let mut pending = worker_queue::lock_recover(&handle.commands);
            // #15950: check push_bounded — waiting for an ack to a command
            // that was never queued would burn the full 15s timeout.
            let queued = worker_queue::push_bounded(
                &mut pending,
                WorkerCommand::ExportOwnerRGSessions {
                    sequence,
                    owner_rgs: owner_rgs.to_vec(),
                },
            );
            drop(pending);
            if !queued {
                refused.push(*worker_id);
                continue;
            }
            ack_atomics.push(handle.session_export_ack.clone());
            export_buffers.push(rec.export_buffer.clone());
            export_worker_ids.push(*worker_id);
        }
        if !refused.is_empty() {
            // #19224: cancel `sequence` on every worker whose queue already
            // accepted the command so none adopt or spin on an uncollected
            // window that will never open.
            for buf in &export_buffers {
                buf.cancel_window(sequence);
            }
            return Err(format!(
                "owner-RG export refused: worker queue full for worker(s) {refused:?}; command never queued"
            ));
        }
        let incarnation = self.sessions.export_incarnation();
        let dropped_at_begin = export_buffers.iter().map(|b| b.export_dropped()).collect();
        // #18792: capture qualifying un-materialized shared forward rows for
        // `owner_rgs` (with `bulk_resync = true` and `#16217` completion
        // evidence restamping). `OwnerRgExportWait` appends them after worker
        // export buffers drain, deduplicated against worker-emitted tuples so
        // post-failover exports include every active-RG session even when zero
        // workers have materialized it yet.
        let ha_state = self.ha.rg_runtime.load();
        let mut shared_deltas = collect_shared_export_deltas(
            &self.sessions.synced,
            &self.sessions.forward_wire,
            ha_state.as_ref(),
            Some(owner_rgs),
        );
        // #20173: include live stateful LB DNAT bindings in owner-RG bulk exports.
        shared_deltas.extend(self.lb.collect_export_deltas(
            |rg| {
                if !owner_rgs.contains(&rg) {
                    return false;
                }
                if rg > 0 && !ha_state.is_empty() && !ha_state.get(&rg).is_some_and(|r| r.active) {
                    return false;
                }
                true
            },
            now_ns,
        ));
        let shared_ident = BindingIdentity {
            slot: 0,
            queue_id: 0,
            worker_id: 0,
            interface: Arc::from("shared"),
            ifindex: 0,
        };
        let mut shared_tail_queue = VecDeque::with_capacity(shared_deltas.len());
        for delta in &shared_deltas {
            let info = crate::afxdp::session_delta::session_delta_info(
                &shared_ident,
                delta,
                &self.forwarding.zone_id_to_name,
            );
            let tuple_key = ExportTupleKey::from_delta_info(&info);
            shared_tail_queue.push_back((tuple_key, info));
        }
        let shared_tail = Arc::new(Mutex::new(shared_tail_queue));
        let worker_emitted = Arc::new(Mutex::new(FastSet::default()));
        self.sessions.open_export_begin(
            sequence,
            now_ns,
            &export_buffers,
            &export_worker_ids,
            &ack_atomics,
            shed,
            client_window,
            Arc::clone(&shared_tail),
            Arc::clone(&worker_emitted),
        );
        Ok(OwnerRgExportWait {
            sequence,
            incarnation,
            max,
            skip: false,
            shed,
            dropped_at_begin,
            ack_atomics,
            export_buffers,
            export_worker_ids,
            sessions: self.sessions.clone(),
            shared_tail,
            worker_emitted,
        })
    }

    /// Snapshot all locally-owned forward sessions for a bulk HA export
    /// WITHOUT pushing them (#4054).
    ///
    /// Called on peer connect instead of the old BulkSync path. Iterates the
    /// shared session table once under a BRIEF `sessions.synced` lock, copies
    /// each qualifying session into an Open [`SessionDelta`], and captures the
    /// (Arc-cheap) event-stream handle plus an OWNED clone of the zone-name→id
    /// map. The returned [`AllSessionsExport`] carries everything the push loop
    /// needs, so the caller can run the potentially-blocking
    /// `push_delta_lossless` serialization with the global `ServerState` lock
    /// RELEASED — mirroring the owner-RG two-phase split (#2962). Before #4054
    /// the whole export (iteration + serialization + up to a 5 s per-delta
    /// lossless-queue backpressure wait) ran under the global lock, so a large
    /// bulk export at failover could starve the status poll / trip the control
    /// plane's liveness deadline and self-inflict a needless helper restart.
    ///
    /// The exported set is a consistent point-in-time snapshot: the delta
    /// vector is built under the `sessions.synced` lock, and the zone map is
    /// cloned within the same locked dispatcher phase, so a session or zone
    /// mutation racing the subsequent push is simply not reflected in THIS bulk
    /// export (it rides the incremental delta stream instead) — identical
    /// semantics to the pre-#4054 code, which likewise snapshotted the deltas
    /// under the same lock before serializing. Event-stream ordering is still
    /// governed by `producer_seq_lock` inside `push_delta_lossless`, not the
    /// `ServerState` lock, so releasing the latter does not affect the lossless
    /// seq contract (#2874 / #3878).
    pub fn snapshot_all_sessions_export(&self) -> Result<AllSessionsExport, String> {
        let handle = if let Some(es) = self.event_stream.as_ref() {
            es.worker_handle()
        } else if let Some(handle) = self.event_stream_handle.load_full() {
            (*handle).clone()
        } else {
            return Err("event stream not started".to_string());
        };

        // Clone the zone map so the push loop can run off the global lock:
        // `push_delta_lossless` borrows it, and a borrow of `self.forwarding`
        // would otherwise pin coordinator state across the (blocking) push.
        let zone_name_to_id = self.forwarding.zone_name_to_id.clone();
        let ha_state = self.ha.rg_runtime.load();
        // #20305: capture the sweeper-resync epoch BEFORE snapshotting so a
        // concurrent close loss occurring during snapshot or push cannot be
        // silently cleared when `AllSessionsExport::push` finishes.
        let sweeper_resync_start_epoch =
            self.sessions.owner_rg_indexes.sweeper_resync.epoch();
        let mut deltas = collect_shared_export_deltas(
            &self.sessions.synced,
            &self.sessions.forward_wire,
            ha_state.as_ref(),
            None,
        );
        // #20173: include live stateful LB DNAT bindings in peer-connect bulk resyncs.
        deltas.extend(self.lb.collect_export_deltas(
            |rg| rg <= 0 || ha_state.get(&rg).is_some_and(|r| r.active),
            crate::afxdp::neighbor::monotonic_nanos(),
        ));

        Ok(AllSessionsExport {
            handle,
            zone_name_to_id,
            deltas,
            sweeper_resync: Arc::clone(&self.sessions.owner_rg_indexes.sweeper_resync),
            sweeper_resync_start_epoch,
        })
    }
}

/// A prepared bulk session export captured by
/// [`Coordinator::snapshot_all_sessions_export`] under the global
/// `ServerState` lock, so the (potentially blocking) lossless push loop can
/// run with that lock RELEASED (#4054). Mirrors [`OwnerRgExportWait`]'s
/// off-lock design (#2962): everything the push needs — the Arc-cheap
/// event-stream worker handle, an OWNED zone-name→id map, and the point-in-time
/// session-delta snapshot — is captured by value, so no coordinator borrow is
/// held across `push`.
pub struct AllSessionsExport {
    handle: crate::event_stream::EventStreamWorkerHandle,
    zone_name_to_id: FxHashMap<String, u32>,
    deltas: Vec<crate::session::SessionDelta>,
    sweeper_resync: Arc<super::SweeperResyncLatch>,
    sweeper_resync_start_epoch: u64,
}

impl AllSessionsExport {
    /// Push the snapshotted Open deltas through the lossless event-stream
    /// producer. Runs WITHOUT the global `ServerState` lock (#4054), so a large
    /// or backpressured bulk export (each `push_delta_lossless` retries up to
    /// the 5 s lossless-queue timeout) can no longer freeze status polls,
    /// session installs, or HA state updates on that lock. Returns the number
    /// of sessions pushed on success.
    pub fn push(self) -> Result<usize, String> {
        let count = self.deltas.len();
        for delta in &self.deltas {
            self.handle
                .push_delta_lossless(delta, &self.zone_name_to_id)?;
        }
        // #20305: a complete bulk export repairs prior sweeper-close loss ONLY
        // when no new close loss occurred since the snapshot began.
        let _ = self
            .sweeper_resync
            .clear_all_if_epoch(self.sweeper_resync_start_epoch);
        eprintln!("xpf-ha: exported {count} sessions to event stream for bulk sync");
        Ok(count)
    }

    #[cfg(test)]
    pub(crate) fn deltas_for_test(&self) -> &[crate::session::SessionDelta] {
        &self.deltas
    }
}

/// Lock-free handle returned by [`Coordinator::kick_owner_rg_export_unpaged`] so
/// the control-socket dispatcher can release the global `ServerState`
/// mutex BEFORE blocking on the per-worker export ack-wait (#2962).
///
/// At construction the export command has already been enqueued to every
/// worker; the only state the wait still needs is the per-worker ack
/// atomics (`ack_atomics`) and the per-binding delta buffers (`live`),
/// all `Arc`-shared and advanced by the worker threads without the global
/// lock. Holding these `Arc` clones lets the wait + drain run entirely
/// off the `ServerState` lock.
pub struct OwnerRgExportWait {
    sequence: u64,
    /// #9856: per-process helper incarnation echoed on every page.
    incarnation: u64,
    max: usize,
    /// `true` when no export was kicked (empty owner-RG set):
    /// `wait_and_collect` returns an empty delta set without touching any
    /// buffer, byte-identical to the pre-split early return.
    skip: bool,
    /// Per-worker `session_export_ack` atomics captured at kick time. The
    /// worker SET is stable for the lock-free wait window (every mutator
    /// holds the `ServerState` lock), so this snapshot is equivalent to
    /// re-reading `workers.records` live. Continuations adopt (never
    /// re-snapshot): a reconcile between pages must not drop torn-down
    /// workers' buffers or add a new worker into this window.
    ack_atomics: Vec<Arc<AtomicU64>>,
    /// #9900 F-093 (GPT-3): workers shed as dead at kick time. Their
    /// sessions are missing from the drain, so a nonzero count fails
    /// `wait_and_collect` — promptly, without the 15 s ack wait — instead
    /// of returning an export the Go receiver would publish as complete.
    shed: u32,
    /// #9856: cumulative tombstone-drop baselines captured when this
    /// window opened. The collector compares the live counters against
    /// these values so a drop in this window cannot be hidden by an
    /// earlier window's metric value.
    dropped_at_begin: Vec<u64>,
    /// Per-worker export buffers captured at kick time; drained
    /// incrementally while workers produce (worker-keyed, W-F10).
    export_buffers: Vec<Arc<crate::afxdp::binding_state::ExportBufferState>>,
    /// #16584: worker ids parallel to `export_buffers` (same kick-time
    /// capture order). Drained-for-token counts on each buffer let the
    /// dispatcher attribute a collected page to its contributing workers
    /// when the response write then fails.
    export_worker_ids: Vec<u32>,
    /// Session state for the open-window guard: the wait refreshes activity
    /// per page and clears-if-ours on terminal pages and error paths.
    sessions: Arc<SessionManager>,
    /// #18792: un-materialized shared forward rows for the exported owner RGs,
    /// drained after worker export buffers complete and deduplicated against
    /// `worker_emitted`.
    shared_tail: Arc<Mutex<VecDeque<(ExportTupleKey, SessionDeltaInfo)>>>,
    worker_emitted: Arc<Mutex<FastSet<ExportTupleKey>>>,
}

/// How long phase 2 of the owner-RG export waits for every worker to ack the
/// export sequence before giving up (#2962).
///
/// #9344 NAMED this (it was a bare `Duration::from_secs(15)`) because the Go
/// caller has to size its control-socket round-trip deadline against it, and
/// `controlRoundtripDeadline` sizes off the REQUEST BODY — which for this verb
/// is ~60 bytes, so the verb got the 3 s small-request base while the helper
/// could legitimately spend 15 s here before writing its first byte. That is
/// #4036's failure shape ("Go timed out and reported failure while the helper
/// was doing the work") moved from the request-size axis to the WORK axis.
/// `pkg/dataplane/userspace` reads this constant out of this file rather than
/// restating the number, so the two cannot drift.
pub(crate) const OWNER_RG_EXPORT_ACK_WAIT: Duration = Duration::from_secs(15);

impl OwnerRgExportWait {
    /// Phase 2 of the owner-RG export (#2962): block up to 15 s for every
    /// worker to ack the export sequence, then drain the produced session
    /// deltas. Runs WITHOUT the global `ServerState` lock, so concurrent
    /// control RPCs (status poll, session installs, snapshot/FIB bumps, HA
    /// state updates) stay responsive while one export drains. Preserves
    /// the original 15 s deadline and timeout error.
    /// Returns the drained deltas and, as the second element, whether the
    /// per-binding buffers STILL hold deltas from this window because `max`
    /// capped the drain (#9344). That bit is not newly computed here —
    /// `drain_session_deltas_fair` has always returned it and the owner-RG call
    /// site discarded it into `_overflow`.
    /// Phase 2 of the owner-RG export (#2962): drain worker export buffers
    /// while polling completion, and return one page. Runs WITHOUT the global
    /// `ServerState` lock, so concurrent control RPCs (status poll, session
    /// installs, snapshot/FIB bumps, HA state updates) stay responsive while
    /// one export drains. Preserves the original 15 s deadline and timeout
    /// error (now PER COLLECT CALL: a minutes-long export spans many
    /// fast-returning pages, so only a stalled worker trips it).
    /// Returns the drained deltas and, as the second element, whether MORE
    /// pages remain: true when `max` capped this page, false at the terminal
    /// page (every worker acked AND a re-drain found nothing new).
    pub fn wait_and_collect(&self) -> Result<(Vec<SessionDeltaInfo>, bool), String> {
        self.wait_and_collect_attributed().map(|(d, m, _)| (d, m))
    }

    /// #16584: [`Self::wait_and_collect`] plus the worker ids that
    /// contributed at least one delta to this page (diffed from each
    /// buffer's cumulative drained counter). The dispatcher arms loss on
    /// exactly those workers' bindings if the response carrying the page
    /// then fails to reach the peer. A collect error contributes nothing.
    pub fn wait_and_collect_attributed(
        &self,
    ) -> Result<(Vec<SessionDeltaInfo>, bool, Vec<u32>), String> {
        let drained_before: Vec<u64> = self
            .export_buffers
            .iter()
            .map(|b| b.export_drained())
            .collect();
        let (deltas, more, shared_contributed) = self.wait_and_collect_inner()?;
        let mut contributed: Vec<u32> = self
            .export_buffers
            .iter()
            .zip(drained_before.iter())
            .zip(self.export_worker_ids.iter())
            .filter(|((buf, before), _)| buf.export_drained() > **before)
            .map(|(_, wid)| *wid)
            .collect();
        // #16584 / #18792: if `shared_tail` contributed un-materialized shared
        // rows to this page, attribute the page to `self.export_worker_ids` so
        // a socket write failure on a `shared_tail`-only page still arms
        // `LossResync` instead of silently dropping the resync window.
        if shared_contributed {
            for &wid in &self.export_worker_ids {
                if !contributed.contains(&wid) {
                    contributed.push(wid);
                }
            }
        }
        Ok((deltas, more, contributed))
    }

    fn wait_and_collect_inner(&self) -> Result<(Vec<SessionDeltaInfo>, bool, bool), String> {
        if self.skip {
            return Ok((Vec::new(), false, false));
        }
        // #9900 F-093 (GPT-3): shed workers' sessions are missing from the
        // drain. Fail promptly — without the 15 s wait — instead of
        // returning a window the Go receiver would publish as complete
        // (missing sessions read as deletions there). Same outcome class as
        // the pre-shed ack timeout (no publish), minus the stall.
        if self.shed > 0 {
            self.cancel_window_if_ours();
            return Err(format!(
                "owner-RG export incomplete: {} dead worker(s) shed at kick; refusing rather than publishing a partial window",
                self.shed
            ));
        }
        // #9856: drain WHILE polling completion. Ack-first would deadlock:
        // a worker paused on a full 8192-entry buffer while control waits
        // for its ack. Terminal = every worker acked AND a re-drain found
        // nothing new (the re-drain closes the drain-then-load race: an
        // entry pushed between our drain and our ack load is visible then).
        let deadline = std::time::Instant::now() + OWNER_RG_EXPORT_ACK_WAIT;
        let target = if self.max == 0 {
            usize::MAX
        } else {
            self.max.max(1)
        };
        let mut out = Vec::new();
        let mut cursor = 0usize;
        loop {
            if out.len() >= target {
                if self.export_dropped_in_window() {
                    self.cancel_window_if_ours();
                    return Err(format!(
                        "owner-RG export incomplete: tombstone dropped for seq={}",
                        self.sequence
                    ));
                }
                if self.export_cancelled_in_window() {
                    self.cancel_window_if_ours();
                    return Err(format!(
                        "owner-RG export cancelled for seq={}",
                        self.sequence
                    ));
                }
                self.refresh_window();
                return Ok((out, true, false));
            }
            let (round, next_cursor) = drain_export_deltas_from_workers(
                &self.export_buffers,
                self.sequence,
                target.saturating_sub(out.len()).min(1024),
                cursor,
            );
            cursor = next_cursor;
            let round_n = round.len();
            if round_n > 0 {
                let mut emitted = self
                    .worker_emitted
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                for delta in &round {
                    emitted.insert(ExportTupleKey::from_delta_info(delta));
                }
            }
            out.extend(round);
            let done = self
                .ack_atomics
                .iter()
                .all(|ack| ack.load(Ordering::Acquire) >= self.sequence);
            if self.export_dropped_in_window() {
                self.cancel_window_if_ours();
                return Err(format!(
                    "owner-RG export incomplete: tombstone dropped for seq={}",
                    self.sequence
                ));
            }
            if self.export_cancelled_in_window() {
                self.cancel_window_if_ours();
                return Err(format!(
                    "owner-RG export cancelled for seq={}",
                    self.sequence
                ));
            }
            // Terminal (checked BEFORE the cap verdict so exact-fit pages
            // report `more=false`): every worker acked AND every buffer's
            // atomic probe (checking cancellation under `pending` before
            // scanning entries) reports `Empty`. Checking cancellation inside
            // `probe_pending_export_for` plus a post-loop re-check closes the
            // fail-open TOCTOU where a concurrent `cancel_window` purges
            // undrained entries right before the terminal probe (#19224).
            if done {
                let mut any_pending = false;
                let mut any_cancelled = false;
                for b in &self.export_buffers {
                    match b.probe_pending_export_for(self.sequence) {
                        crate::afxdp::binding_state::PendingExportProbe::Cancelled => {
                            any_cancelled = true;
                            break;
                        }
                        crate::afxdp::binding_state::PendingExportProbe::HasEntries => {
                            any_pending = true;
                        }
                        crate::afxdp::binding_state::PendingExportProbe::Empty => {}
                    }
                }
                if any_cancelled || self.export_cancelled_in_window() {
                    self.cancel_window_if_ours();
                    return Err(format!(
                        "owner-RG export cancelled for seq={}",
                        self.sequence
                    ));
                }
                if !any_pending {
                    // #18792: append deduped un-materialized active-RG forward
                    // rows from `shared_tail` once all worker buffers are empty.
                    let (has_more_shared, shared_contributed) = {
                        let emitted = self
                            .worker_emitted
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let mut tail = self
                            .shared_tail
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let before_shared_len = out.len();
                        while out.len() < target {
                            let Some((tuple_key, info)) = tail.pop_front() else {
                                break;
                            };
                            if emitted.contains(&tuple_key) {
                                continue;
                            }
                            out.push(info);
                        }
                        // Discard any leading duplicates so exact-fit pages report
                        // `more = false` when only already-emitted tuples remain.
                        while let Some((tuple_key, _)) = tail.front() {
                            if emitted.contains(tuple_key) {
                                tail.pop_front();
                            } else {
                                break;
                            }
                        }
                        (!tail.is_empty(), out.len() > before_shared_len)
                    };
                    if has_more_shared {
                        self.refresh_window();
                        return Ok((out, true, shared_contributed));
                    }
                    self.clear_window_if_ours();
                    return Ok((out, false, shared_contributed));
                }
            }
            if out.len() >= target {
                self.refresh_window();
                return Ok((out, true, false));
            }
            if std::time::Instant::now() >= deadline {
                self.cancel_window_if_ours();
                return Err(format!(
                    "timed out waiting for session export ack seq={}",
                    self.sequence
                ));
            }
            if round_n == 0 {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    /// True when tombstones were genuinely dropped (session-side
    /// `tombstone_log` overflow) after this window opened. The baseline is
    /// per worker because the buffer counters are intentionally cumulative
    /// telemetry.
    fn export_dropped_in_window(&self) -> bool {
        self.export_buffers
            .iter()
            .zip(self.dropped_at_begin.iter())
            .any(|(buffer, baseline)| buffer.export_dropped() > *baseline)
    }

    /// #19224: true when any worker buffer in this window has been cancelled
    /// (concurrent explicit abandon or worker-side idle expiry).
    fn export_cancelled_in_window(&self) -> bool {
        self.export_buffers
            .iter()
            .any(|buffer| buffer.is_cancelled(self.sequence))
    }
    pub(crate) fn token(&self) -> (u64, u64) {
        (self.incarnation, self.sequence)
    }

    pub(crate) fn dropped_count(&self) -> u64 {
        self.export_buffers
            .iter()
            .zip(self.dropped_at_begin.iter())
            .map(|(buffer, baseline)| buffer.export_dropped().saturating_sub(*baseline))
            .sum()
    }

    /// Refresh the open-window activity stamp (called per page). Proves this
    /// window is being collected, so the idle-expiry can never fire under a
    /// healthy paged export no matter how many pages it spans.
    fn refresh_window(&self) {
        let now_ns = crate::afxdp::neighbor::monotonic_nanos();
        self.sessions.open_export_refresh_if(self.sequence, now_ns);
        for buffer in &self.export_buffers {
            buffer.note_window_activity(now_ns);
        }
    }

    /// Clear the open window iff it is still ours (terminal pages).
    /// Single-waiter-per-window + kick-under-lock: the sequence match means
    /// this can never clear a newer window.
    fn clear_window_if_ours(&self) {
        self.sessions.open_export_clear_if(self.sequence);
    }

    /// #19224: non-success termination (shed, tombstone drop, ack timeout, or
    /// concurrent cancel). Clears `open_export` iff it is still ours AND
    /// cancels `self.sequence` on every captured worker buffer so workers stop
    /// exporting, free buffered entries, discard tombstones, and resume
    /// `LossResync`.
    fn cancel_window_if_ours(&self) {
        self.sessions.open_export_clear_if(self.sequence);
        for buffer in &self.export_buffers {
            buffer.cancel_window(self.sequence);
        }
    }
}

/// #9856: fair rotating-cursor drain over per-worker export buffers.
/// Same shape as the retired `drain_session_deltas_from_live` (per-buffer
/// quanta, persistent cursor), but token-filtered at the source: each
/// buffer skips its stale (foreign-token) prefix without charging the
/// quantum, so a superseded window's leftovers can neither starve the
/// current window's page nor fake an empty round. Returns (collected,
/// next-cursor); the caller decides `more`.
pub(crate) fn drain_export_deltas_from_workers(
    buffers: &[Arc<crate::afxdp::binding_state::ExportBufferState>],
    token: u64,
    max: usize,
    start_cursor: usize,
) -> (Vec<SessionDeltaInfo>, usize) {
    let mut out = Vec::new();
    let n = buffers.len();
    if n == 0 || max == 0 {
        return (out, start_cursor);
    }
    let quantum = max.div_ceil(n).max(1);
    let mut cursor = if start_cursor >= n { 0 } else { start_cursor };
    for _ in 0..n {
        let remaining = max.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        out.extend(buffers[cursor].drain_export_skipping_foreign(token, quantum.min(remaining)));
        cursor = (cursor + 1) % n;
    }
    (out, cursor)
}
