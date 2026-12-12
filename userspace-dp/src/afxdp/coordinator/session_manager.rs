use super::*;

/// Cross-thread session-table state shared between the coordinator,
/// HA worker, and packet workers via `Arc<Mutex<...>>`.
///
/// The 3 session tables (synced + nat + forward-wire) plus the
/// owner-RG index live here together because they're written and
/// queried as a unit by the HA bulk-sync, incremental-sync, and
/// session-resolution paths. The `export_seq` counter is the
/// per-RG ack sequence number that pairs with the export ack
/// broadcast in HA `export_owner_rg_sessions`.
///
/// The three sync-import refusal counters below are PER-INSTANCE
/// (`AtomicU64` fields, not process-global statics) for the same reason
/// `Coordinator::last_quiesce_ms` and the `force_worker_*` seams are: a
/// process-global counter is observable by every other `Coordinator` in the
/// process. Production builds exactly one `Coordinator` (`server::lifecycle`),
/// so the exported Prometheus value (`import_cap_drops`, via
/// `server/helpers/status.rs` -> `protocol::control` -> the Go collector) is
/// unchanged; the other two have no surface outside this binary at all — their
/// accessors are called only from `ha_tests.rs`. (None of the three is in
/// `proto/`: this crate has no gRPC dependency.) The change is observable only
/// to tests, which build one `Coordinator` per `#[test]` and run them
/// concurrently in a single process — as globals, every assertion about these
/// counters depended on what every other test happened to do (#6819).
/// #9856: open-window idle expiry. A window with no `wait_and_collect`
/// activity this long is abandoned (Go side died mid-window — healthy paged
/// exports refresh every call) and the next kick clears + proceeds instead
/// of BUSY-looping. Generous vs the 15 s per-call bound; M3 replaces with
/// explicit expiry errors + measured sizing.
pub(in crate::afxdp) const EXPORT_WINDOW_IDLE_EXPIRY_NS: u64 = 60_000_000_000;

/// #9856: the currently-open owner-RG export window. Private to this module:
/// all access goes through the `open_export_*` methods so the BUSY / adopt /
/// refresh / clear-if-ours protocol has exactly one implementation. Kick-time
/// buffer+ack Arcs ride here so every continuation of the window drains the
/// EXACT worker set the kick saw (a reconcile between pages can neither drop
/// torn-down workers' buffers nor add a new worker into this window).
/// #18792: tuple identity key used to deduplicate worker-exported deltas
/// against un-materialized shared forward rows within an `OpenExportWindow`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(in crate::afxdp) struct ExportTupleKey {
    pub(in crate::afxdp) addr_family: u8,
    pub(in crate::afxdp) protocol: u8,
    pub(in crate::afxdp) src_ip: String,
    pub(in crate::afxdp) dst_ip: String,
    pub(in crate::afxdp) src_port: u16,
    pub(in crate::afxdp) dst_port: u16,
    pub(in crate::afxdp) tunnel_discriminator: u64,
    pub(in crate::afxdp) routing_domain: u32,
}

impl ExportTupleKey {
    pub(in crate::afxdp) fn from_delta_info(info: &SessionDeltaInfo) -> Self {
        Self {
            addr_family: info.addr_family,
            protocol: info.protocol,
            src_ip: info.src_ip.clone(),
            dst_ip: info.dst_ip.clone(),
            src_port: info.src_port,
            dst_port: info.dst_port,
            tunnel_discriminator: info.tunnel_discriminator,
            routing_domain: info.routing_domain,
        }
    }
}

pub(in crate::afxdp) struct OpenExportWindow {
    sequence: u64,
    /// #18752: the client's own id for this window (0 = none supplied).
    client_window: u64,
    incarnation: u64,
    since_ns: u64,
    buffers: Vec<Arc<crate::afxdp::binding_state::ExportBufferState>>,
    /// #16584: worker ids parallel to `buffers`, so a continuation page
    /// attributes its drained deltas to the same workers as the kick page.
    worker_ids: Vec<u32>,
    acks: Vec<Arc<AtomicU64>>,
    dropped_at_begin: Vec<u64>,
    shed: u32,
    /// #18792: un-materialized shared forward rows captured at kick time for
    /// the requested owner RGs, drained after workers finish and deduplicated
    /// against `worker_emitted`.
    shared_tail: Arc<Mutex<VecDeque<(ExportTupleKey, SessionDeltaInfo)>>>,
    /// #18792: tuple keys already emitted from worker export buffers during
    /// this window (carried across continuation pages).
    worker_emitted: Arc<Mutex<FastSet<ExportTupleKey>>>,
}

impl OpenExportWindow {
    /// #19224: true when any worker buffer in this window has been cancelled
    /// (explicit abandon or worker-side idle self-expiry). Treated identically
    /// to coordinator idle expiry in `open_export_busy` / `open_export_adopt`
    /// so a worker-expired window cannot keep returning BUSY for up to 60 s.
    fn any_buffer_cancelled(&self) -> bool {
        self.buffers.iter().any(|b| b.is_cancelled(self.sequence))
    }

    /// #19224: cancel this window's token on every worker buffer captured when
    /// it opened. Called AFTER dropping `SessionManager::open_export` so no
    /// lock nesting occurs between `open_export` and per-worker `pending`.
    fn cancel_buffers(&self) {
        for buffer in &self.buffers {
            buffer.cancel_window(self.sequence);
        }
    }
}

/// #19224: result of [`SessionManager::open_export_adopt`]. Validating the
/// expected `(incarnation, sequence)` token BEFORE refreshing `since_ns` keeps
/// a mismatched continuation probe from extending an open window's idle timer.
pub(in crate::afxdp) enum OpenExportAdoptResult {
    Adopted {
        sequence: u64,
        incarnation: u64,
        buffers: Vec<Arc<crate::afxdp::binding_state::ExportBufferState>>,
        worker_ids: Vec<u32>,
        acks: Vec<Arc<AtomicU64>>,
        dropped_at_begin: Vec<u64>,
        shed: u32,
        shared_tail: Arc<Mutex<VecDeque<(ExportTupleKey, SessionDeltaInfo)>>>,
        worker_emitted: Arc<Mutex<FastSet<ExportTupleKey>>>,
    },
    NoOpenWindow,
    TokenMismatch {
        current_incarnation: u64,
        current_sequence: u64,
    },
}

pub(in crate::afxdp) struct SessionManager {
    pub(in crate::afxdp) synced: Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    pub(in crate::afxdp) nat: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    pub(in crate::afxdp) forward_wire: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    /// Serializes capacity checks and shared publication of imported pairs.
    /// Concurrent imports must not both claim the same final forward/reverse
    /// slots.
    pub(in crate::afxdp) import_cap_gate: Mutex<()>,
    pub(in crate::afxdp) owner_rg_indexes: SharedSessionOwnerRgIndexes,
    pub(in crate::afxdp) export_seq: AtomicU64,
    /// #9856: random per-helper incarnation. It is emitted with every
    /// export page so a restarted helper cannot reuse a sequence number
    /// and accidentally resume an old window.
    pub(in crate::afxdp) export_incarnation: u64,
    /// #9856: the currently-open owner-RG export window (`None` = idle).
    /// Shared with in-flight `OwnerRgExportWait` handles, which refresh
    /// activity per page and clear-if-ours on terminal pages and error
    /// paths. See `OpenExportWindow` + the `open_export_*` methods.
    pub(in crate::afxdp) open_export: Arc<Mutex<Option<OpenExportWindow>>>,
    /// #2170 HA deferred-delete generation guard observability. These count how
    /// often the helper's in-memory SyncedSessionEntry generation guard refused
    /// a stale-generation install (`upsert_synced_session`, the
    /// delayed-stale-install variant) or a stale-generation delete
    /// (`delete_synced_session_gen`, belt-and-suspenders for any helper-side
    /// generation-aware delete). The authoritative guard lives in the Go
    /// cluster apply layer; these helper-side counters report any
    /// divergence/back-stop activity. Surfaced via
    /// `Coordinator::session_install_stale_ignored_total()` /
    /// `session_delete_stale_ignored_total()`.
    pub(in crate::afxdp) install_stale_ignored: AtomicU64,
    pub(in crate::afxdp) delete_stale_ignored: AtomicU64,
    /// #10512 scoped HA deletes refused on identity mismatch (the under-lock
    /// entry carries a different RT_FLOW id than captured — a replacement
    /// installed after capture). Surfaced via
    /// `Coordinator::session_delete_refused_identity_total()`.
    pub(in crate::afxdp) delete_refused_identity: AtomicU64,
    /// #10512: policy-delete micro-batch gate-lease holds: count, total hold
    /// nanoseconds, and max single hold. The average (total/count) is the
    /// empirical leg of the tree-consistent timing position (ms-typical
    /// holds); the max bounds the pathological case. Surfaced via
    /// `Coordinator::policy_batch_{count,hold_ns,hold_max_ns}_total()`.
    pub(in crate::afxdp) policy_batch_count: AtomicU64,
    pub(in crate::afxdp) policy_batch_hold_ns: AtomicU64,
    pub(in crate::afxdp) policy_batch_hold_max_ns: AtomicU64,
    /// #6979 F4: `DeleteSynced` commands dropped by a full worker command queue
    /// whose NAT reservation this coordinator released on the worker's behalf.
    ///
    /// Nonzero means a worker command queue hit
    /// `MAX_PENDING_WORKER_COMMANDS` during a synced-session delete. The
    /// reservation is NOT leaked — that is what this counter counts — but the
    /// same dropped command also cost that worker its local session-table and
    /// BPF map teardown for the key, so a climbing value is a real backpressure
    /// signal and not merely bookkeeping. Pair it with
    /// `WORKER_COMMAND_QUEUE_DROPS`, which counts every dropped command of any
    /// kind.
    pub(in crate::afxdp) delete_dropped_released: AtomicU64,
    /// #8138/#16575: import-time `Untracked` reservations released by the
    /// tunnel-remap purge, or by the synced delete the purge drives (which
    /// now releases the holder-less reservation itself). Incremented ONLY
    /// when the release actually freed a record — a counter that also
    /// counted attempts would report the leak as handled while the port
    /// stayed held.
    pub(in crate::afxdp) tunnel_purge_reservations_released: AtomicU64,
    /// #17144: tunnel-remap purge deletes refused (e.g. `RefusedGateBusy`), so
    /// no Close was emitted, no reservation was released and the key was not
    /// counted as purged. The entry survives for the next purge / GC.
    pub(in crate::afxdp) tunnel_purge_delete_refused: AtomicU64,
    /// #7209: peer-synced imports whose `(from_zone, to_zone)` pair could not
    /// be resolved locally, so the source-NAT reservation was booked WITHOUT
    /// #6211's zone narrowing.
    ///
    /// What the operator loses, which is what makes this worth a counter: the
    /// session is installed with the ACTIVE node's exact translated address and
    /// port — those come off the HA wire and are never recomputed, so nothing
    /// is mistranslated. What is lost is the narrowing that picks WHICH rule's
    /// allocator holds the reservation. With a single pool-mode rule owning the
    /// translated address the two paths agree and this is purely informational.
    /// It only diverges where two pool-mode rules' pools BOTH contain that
    /// address in separate allocators, and there the booking may sit in a
    /// different allocator than the active's — with a second booking taken if a
    /// later re-upsert does resolve, both live until teardown frees them and
    /// both counting against `max_tracked_flows`.
    ///
    /// Nonzero is not by itself a fault: it is expected while a config apply is
    /// in flight (`sync_session` reads the PUBLISHED forwarding view, which lags
    /// the pending one by design — #7209) and on an HA standby's first sync
    /// before any snapshot has been applied. Sustained growth on a settled
    /// config means the nodes' zone configuration has drifted.
    ///
    /// Surfaced via `Coordinator::synced_import_zone_unresolved_total()`.
    pub(in crate::afxdp) synced_import_zone_unresolved: AtomicU64,
    /// #7209: peer-synced imports this node was ALLOWED to publish (the local
    /// replace guard passed) but could not, because `bpf_maps.session_map_fd`
    /// was `None` — there was no kernel session map to write into.
    ///
    /// Counts the GAP only, never the ownership decision it used to share an
    /// `&&` with. Declining to publish because the PEER owns the redundancy
    /// group is correct and is not counted; a counter folding the two together
    /// would sit permanently nonzero on a healthy node and report nothing.
    ///
    /// Nonzero is EXPECTED, not a fault, on the ordinary paths where the map
    /// does not exist yet: an HA standby taking bulk sync before its first
    /// snapshot apply, and the interval between `stop_inner` and the next
    /// `reconcile::bringup`. Those imports are not lost — every reconcile opens
    /// by capturing the whole shared synced map and replays it once the new map
    /// is up.
    ///
    /// What it is FOR is #7209. Once `sync_session` is taken off the
    /// snapshot-wide `ServerState` mutex, an import landing between that
    /// capture and the replay would be recorded, answered to Go as installed,
    /// never published and never replayed. This is the instrument that makes
    /// that window observable, so the deferred-and-replay design can be SHOWN
    /// to drive it to zero rather than asserted from the lock graph.
    ///
    /// Surfaced via `Coordinator::synced_import_unpublished_total()`.
    pub(in crate::afxdp) synced_import_unpublished: AtomicU64,
    /// #7209: reverse companions RE-DERIVED at reconcile replay because the
    /// stored one no longer matched what the live forwarding table resolves.
    ///
    /// The companion is synthesized at IMPORT time from `Coordinator.forwarding`
    /// (`synthesized_synced_reverse_entry`, whose only early return is on
    /// `is_reverse` — there is no forwarding-dependent `None` arm), so an import
    /// taken while that table cannot resolve the reply path publishes a
    /// companion carrying `NoRoute`, ifindex 0 and owner RG 0. Nothing
    /// downstream re-derived it: the replay republished `entry.decision`
    /// verbatim, and the only repair was the RG-activation prewarm, which a
    /// mid-life `apply_snapshot` on an already-ACTIVE node never reaches.
    ///
    /// The replay now re-derives under the live table, which is the same shape
    /// #8171 established for the entries themselves. This counts the repairs so
    /// the window is MEASURED rather than asserted from the lock graph — a
    /// nonzero value means an import was taken while the table could not answer,
    /// which is expected on a standby taking bulk sync before its first apply
    /// and is the thing to watch once `sync_session` runs off the ServerState
    /// mutex.
    ///
    /// Surfaced via `Coordinator::synced_reverse_rederived_total()`.
    pub(in crate::afxdp) synced_reverse_rederived: AtomicU64,
    /// #5674/#18687: peer-synced session imports REJECTED by the coordinator's
    /// admission bound (`upsert_synced_session`). Worker tables are full
    /// replicas, so this node's local-admission ceiling is one per-table
    /// `DEFAULT_MAX_SESSIONS`, not a worker-count multiple. Local-origin rows
    /// use N shared-map entries; each peer forward adds up to two (forward
    /// and synthesized reverse), for an aggregate N + 2N = 3N entry bound.
    /// The gate refuses projected shared-map growth past that bound. A
    /// replacement with both rows present has no growth; standalone reverse
    /// imports are refused before admission.
    /// Surfaced via `Coordinator::synced_import_cap_drops_total()` and the
    /// Prometheus counter `xpf_userspace_synced_import_cap_drops_total`.
    pub(in crate::afxdp) import_cap_drops: AtomicU64,
    /// #7160 (#2387): peer-synced imports REFUSED because this node runs
    /// routing instances and the request named no ingress identity to resolve
    /// the session's routing DOMAIN from.
    ///
    /// Always 0 on a node with no routing-instance interface membership — the
    /// resolver returns the default domain there and nothing is refused — so a
    /// nonzero value means specifically: a VRF deployment received a synced
    /// session whose cluster-stable ingress name the sender could not supply
    /// (#7096 fabric-redirected, or a session with no such name). Those
    /// sessions are not taken over; their flows re-adjudicate through policy
    /// after a failover.
    ///
    /// Surfaced via `Coordinator::synced_import_unknown_routing_domain_total()`
    /// and the Prometheus counter
    /// `xpf_userspace_synced_import_unknown_routing_domain_total`, on the same
    /// route as every sibling refusal counter. It was briefly written as
    /// "deliberately not surfaced"; the #6641 status-wiring audit rejected
    /// that, correctly — its `UNSURFACED` allowlist is deliberately EMPTY
    /// since #7398, and this counter is the only signal that a VRF cluster is
    /// silently not taking over a subset of its peer's sessions.
    pub(in crate::afxdp) import_unknown_routing_domain: AtomicU64,
    /// #10720 F4: synced-session imports refused because their reconstructed
    /// key is incomplete (address family mismatch, unspecified address, or a
    /// zero TCP/UDP port). These records cannot be reproduced by the packet
    /// path and must not be installed.
    pub(in crate::afxdp) import_incomplete_key: AtomicU64,
    /// #6600: peer-synced imports REFUSED because this node could not reserve
    /// the translated NAT port the session names.
    ///
    /// The import path published the shared session entry BEFORE any worker
    /// reserved that port, and the reservation — which happens only inside the
    /// worker-local upsert — REFUSES to steal a port a different live
    /// allocation already holds. The refusal was returned by nothing, counted
    /// by nothing and logged by nothing, so in the window between publish and
    /// worker-apply a local flow could claim the port and the imported session
    /// went on advertising a translation this node did not own. Any packet
    /// forwarded on that shared-backed decision used it.
    ///
    /// The reservation now happens at the coordinator BEFORE the publish, and a
    /// refusal drops the import instead. That is the safe direction — no
    /// session beats a session naming someone else's port, and the peer re-syncs
    /// — but it is still a DROPPED failover session, so it must be visible: a
    /// silent drop would trade one invisible failure for another. A nonzero
    /// value means a local flow held the translated port at import time, which
    /// on a healthy standby (owning RG passive) should not happen and points at
    /// overlapping pools, an active-active RG pair sharing one SNAT pool, or
    /// genuine NAT config drift between the nodes.
    pub(in crate::afxdp) import_reserve_refused: AtomicU64,
    /// #10788-F1: strict-mirror imports refused because the conntrack mirror
    /// could not be written. This is separate from allocator admission refusal:
    /// the coordinator releases the import's untracked reservation and returns
    /// a bare `mirror-write-failed` token so Go latches mirror health.
    pub(in crate::afxdp) synced_import_mirror_refused: AtomicU64,
    /// #10788-F1: refused imports whose survivor forward mirror was republished.
    pub(in crate::afxdp) mirror_restore_republished: AtomicU64,
    /// #10788-F1: refused imports whose overwritten forward mirror was deleted
    /// because no previous authoritative survivor existed.
    pub(in crate::afxdp) mirror_restore_deleted: AtomicU64,
    /// #10788-F1: best-effort mirror rollback actions that failed. One refused
    /// import can increment this more than once when multiple restoration legs
    /// (SNAT, NAT64, or conntrack) independently fail.
    pub(in crate::afxdp) mirror_restore_failed: AtomicU64,
}

impl SessionManager {
    pub(super) fn new() -> Self {
        Self {
            synced: Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new()),
            nat: Arc::new(Mutex::new(FastMap::default())),
            forward_wire: Arc::new(Mutex::new(FastMap::default())),
            import_cap_gate: Mutex::new(()),
            owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
            export_seq: AtomicU64::new(0),
            export_incarnation: crate::protocol::session_export_incarnation(),
            open_export: Arc::new(Mutex::new(None)),
            install_stale_ignored: AtomicU64::new(0),
            synced_import_zone_unresolved: AtomicU64::new(0),
            synced_import_unpublished: AtomicU64::new(0),
            synced_reverse_rederived: AtomicU64::new(0),
            delete_stale_ignored: AtomicU64::new(0),
            delete_refused_identity: AtomicU64::new(0),
            delete_dropped_released: AtomicU64::new(0),
            tunnel_purge_reservations_released: AtomicU64::new(0),
            tunnel_purge_delete_refused: AtomicU64::new(0),
            import_cap_drops: AtomicU64::new(0),
            policy_batch_count: AtomicU64::new(0),
            policy_batch_hold_ns: AtomicU64::new(0),
            policy_batch_hold_max_ns: AtomicU64::new(0),
            import_unknown_routing_domain: AtomicU64::new(0),
            import_incomplete_key: AtomicU64::new(0),
            import_reserve_refused: AtomicU64::new(0),
            synced_import_mirror_refused: AtomicU64::new(0),
            mirror_restore_republished: AtomicU64::new(0),
            mirror_restore_deleted: AtomicU64::new(0),
            mirror_restore_failed: AtomicU64::new(0),
        }
    }
    #[cfg(test)]
    pub(in crate::afxdp) fn new_for_test() -> Self {
        Self::new()
    }

    /// #9856: BUSY check for a fresh kick. `Some(open_seq)` when a non-idle
    /// window is open (caller fails WITHOUT consuming a sequence); `None`
    /// when kick may proceed (no window, or idle-expired — the subsequent
    /// `begin` overwrites). MUST be called under the `ServerState` lock,
    /// in the same critical section as the `begin` that follows it.
    pub(in crate::afxdp) fn open_export_busy(&self, now_ns: u64) -> Option<u64> {
        let expired = {
            let mut open = self.open_export.lock().unwrap_or_else(|e| e.into_inner());
            match open.as_ref() {
                Some(w)
                    if now_ns.saturating_sub(w.since_ns) < EXPORT_WINDOW_IDLE_EXPIRY_NS
                        && !w.any_buffer_cancelled() =>
                {
                    return Some(w.sequence);
                }
                Some(_) => open.take(),
                None => None,
            }
        };
        if let Some(w) = expired {
            w.cancel_buffers();
        }
        None
    }

    /// #9856: record a fresh window after a `None` from `open_export_busy`.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::afxdp) fn open_export_begin(
        &self,
        sequence: u64,
        now_ns: u64,
        buffers: &[Arc<crate::afxdp::binding_state::ExportBufferState>],
        worker_ids: &[u32],
        acks: &[Arc<AtomicU64>],
        shed: u32,
        client_window: u64,
        shared_tail: Arc<Mutex<VecDeque<(ExportTupleKey, SessionDeltaInfo)>>>,
        worker_emitted: Arc<Mutex<FastSet<ExportTupleKey>>>,
    ) {
        for buffer in buffers {
            buffer.note_window_activity(now_ns);
        }
        let dropped_at_begin = buffers.iter().map(|b| b.export_dropped()).collect();
        *self.open_export.lock().unwrap_or_else(|e| e.into_inner()) = Some(OpenExportWindow {
            sequence,
            client_window,
            incarnation: self.export_incarnation,
            since_ns: now_ns,
            buffers: buffers.to_vec(),
            worker_ids: worker_ids.to_vec(),
            acks: acks.to_vec(),
            dropped_at_begin,
            shed,
            shared_tail,
            worker_emitted,
        });
    }

    /// #9856: helper incarnation advertised with every page.
    pub(in crate::afxdp) fn export_incarnation(&self) -> u64 {
        self.export_incarnation
    }

    /// #9856 / #19224: adopt the open window for a continuation: validates
    /// `(expected_incarnation, expected_sequence)` BEFORE updating `since_ns`
    /// so a mismatched continuation cannot extend the idle timer. If the
    /// window has crossed `EXPORT_WINDOW_IDLE_EXPIRY_NS` or any captured
    /// worker buffer is already cancelled (e.g. worker self-expiry), clears
    /// the window, cancels all remaining worker buffers, and returns
    /// `NoOpenWindow`.
    pub(in crate::afxdp) fn open_export_adopt(
        &self,
        now_ns: u64,
        expected_incarnation: u64,
        expected_sequence: u64,
    ) -> OpenExportAdoptResult {
        let mut expired = None;
        let result = {
            let mut open = self.open_export.lock().unwrap_or_else(|e| e.into_inner());
            match open.as_mut() {
                None => OpenExportAdoptResult::NoOpenWindow,
                Some(w)
                    if now_ns.saturating_sub(w.since_ns) >= EXPORT_WINDOW_IDLE_EXPIRY_NS
                        || w.any_buffer_cancelled() =>
                {
                    expired = open.take();
                    OpenExportAdoptResult::NoOpenWindow
                }
                Some(w)
                    if w.incarnation != expected_incarnation || w.sequence != expected_sequence =>
                {
                    OpenExportAdoptResult::TokenMismatch {
                        current_incarnation: w.incarnation,
                        current_sequence: w.sequence,
                    }
                }
                Some(w) => {
                    w.since_ns = now_ns;
                    OpenExportAdoptResult::Adopted {
                        sequence: w.sequence,
                        incarnation: w.incarnation,
                        buffers: w.buffers.clone(),
                        worker_ids: w.worker_ids.clone(),
                        acks: w.acks.clone(),
                        dropped_at_begin: w.dropped_at_begin.clone(),
                        shed: w.shed,
                        shared_tail: Arc::clone(&w.shared_tail),
                        worker_emitted: Arc::clone(&w.worker_emitted),
                    }
                }
            }
        };
        if let Some(w) = expired {
            w.cancel_buffers();
        }
        if let OpenExportAdoptResult::Adopted { ref buffers, .. } = result {
            for buffer in buffers {
                buffer.note_window_activity(now_ns);
            }
        }
        result
    }

    /// #9856: refresh activity iff `sequence` is still the open window
    /// (per-page proof of collection; healthy paged exports never idle out
    /// no matter how many pages they span).
    pub(in crate::afxdp) fn open_export_refresh_if(&self, sequence: u64, now_ns: u64) {
        let mut open = self.open_export.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = open.as_mut() {
            if w.sequence == sequence {
                w.since_ns = now_ns;
            }
        }
    }

    /// #9856: clear the open window iff it is still `sequence` (terminal
    /// pages and error paths). Single-waiter-per-window + kick-under-lock:
    /// the sequence match means this can never clear a newer window.
    pub(in crate::afxdp) fn open_export_clear_if(&self, sequence: u64) {
        let mut open = self.open_export.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(open.as_ref(), Some(w) if w.sequence == sequence) {
            *open = None;
        }
    }

    /// #18752 / #19224: the explicit form of the idle expiry. A client that
    /// abandoned a window mid-way (the Go pager aborting between pages) closes
    /// it now AND cancels the window on every captured worker buffer instead of
    /// leaving workers spinning on a full buffer and suppressing `LossResync`.
    /// Clears iff `sequence` is still the open window, so a late or duplicate
    /// abandon can never close a newer one; returns whether it cleared.
    pub(in crate::afxdp) fn open_export_abandon_if(&self, sequence: u64) -> bool {
        let abandoned = {
            let mut open = self.open_export.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(open.as_ref(), Some(w) if w.sequence == sequence) {
                open.take()
            } else {
                None
            }
        };
        if let Some(w) = abandoned {
            w.cancel_buffers();
            return true;
        }
        false
    }

    /// #18752 / #19224: as `open_export_abandon_if`, keyed on the client's own
    /// window id. A client that never saw page 1's response has no helper
    /// token, but it chose this id before it sent the kick. Clears iff the open
    /// window was opened with that nonzero id and cancels its worker buffers.
    pub(in crate::afxdp) fn open_export_abandon_client_if(&self, client_window: u64) -> bool {
        if client_window == 0 {
            return false;
        }
        let abandoned = {
            let mut open = self.open_export.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(open.as_ref(), Some(w) if w.client_window == client_window) {
                open.take()
            } else {
                None
            }
        };
        if let Some(w) = abandoned {
            w.cancel_buffers();
            return true;
        }
        false
    }

    /// Test seam for the idle-expiry path: overwrite the activity stamp of
    /// the open window (no-op when idle), so a cell can age a window out
    /// without sleeping 60 s.
    #[cfg(test)]
    pub(in crate::afxdp) fn open_export_set_since_for_test(&self, since_ns: u64) {
        let mut open = self.open_export.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = open.as_mut() {
            w.since_ns = since_ns;
            for buffer in &w.buffers {
                buffer.set_window_activity_for_test(since_ns);
            }
        }
    }
}
