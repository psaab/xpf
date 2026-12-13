use super::*;

/// #16185: the conntrack map fd pair that travels with the shared
/// session maps. `v4`/`v6` are named fields at one construction site
/// (instead of two bare `c_int` arguments at every call), so the
/// pair is built once and reviewed once. Named fields do not make
/// a same-typed transposition uncompilable (`v4: <v6 fd>` still
/// type-checks); the wiring cells in
/// `shared_session_refs_16185_tests.rs` pin the IPv4 fd to its
/// consumers (the IPv6 fd has no wiring cell; both cells drive
/// IPv4 keys through the v4 test fd). `-1` means unavailable
/// (no-op), matching the
/// pre-bundle scalar convention.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct ConntrackFds {
    pub v4: c_int,
    pub v6: c_int,
}

/// #16185: one packet's two clocks. `ns` (monotonic nanoseconds) and
/// `secs` (seconds for the HA-lease checks in the resolve path) are
/// two readings of the same monotonic clock: `secs == ns / 1_000_000_000`.
/// #17069: construction is only through [`Tick::from_ns`], which
/// derives `secs` from `ns`, so the pairing the bundle asserts cannot
/// be broken by a zero-filled or independently sampled `secs`. The
/// sole `secs` reader is the resolve path (`resolve.rs` reads
/// `shared.tick.secs` for `should_keep_synced_hit_transient` and the
/// HA forwarding-active checks); teardown/housekeeping bundles fed
/// through this constructor therefore carry the real seconds value
/// instead of the pre-#17069 `secs: 0`, which would have read every
/// non-zero HA lease as active (fail-open at time 0) had a teardown
/// consumer ever read it. `Tick` carries only these two: the HA
/// startup-grace deadline stays a separate named argument because it
/// is a deadline, not a clock reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct Tick {
    pub ns: u64,
    pub secs: u64,
}

impl Tick {
    /// The only clock constructor: both fields from one monotonic
    /// reading, `secs` derived so the two can never disagree.
    pub(in crate::afxdp) fn from_ns(ns: u64) -> Self {
        Self {
            ns,
            secs: ns / 1_000_000_000,
        }
    }

    /// Test-only decoupled clock: HA-lease cells need a `secs` that
    /// `from_ns` cannot express (e.g. `ns: 1_000_000, secs: 1_000`
    /// against a lease expiring at 500). Production has no caller:
    /// every production bundle goes through `from_ns`, so the
    /// `secs == ns / 1_000_000_000` invariant holds outside tests.
    #[cfg(test)]
    pub(in crate::afxdp) fn from_parts(ns: u64, secs: u64) -> Self {
        Self { ns, secs }
    }
}

/// Shared-session backing references that travel together at every
/// site that touches synced sessions. Grouping them collapses the
/// 16-param `maybe_promote_synced_session` and 10-param
/// `purge_translated_synced_hit` signatures that triggered #1346.
/// (Issue body rounded these to 17/11 by counting `&mut sessions`
/// as a leading param; the actual `fn` declarations on
/// `origin/master` carry 16 and 10 typed args respectively.)
///
/// #16185 extends this existing bundle - deliberately NOT a parallel
/// `SharedSessionCtx` - with the groupings that travel with the
/// shared maps at the resolve/teardown call sites: the peer/command
/// queues, `conntrack` ([`ConntrackFds`]) and `tick` ([`Tick`]).
/// `session_map` stays a separate argument: it is the caller's
/// per-binding steering handle, not shared-map wiring, and
/// `WorkerContext` keeps owning the broader poll context.
/// `worker_commands_by_id` is normalised to `&WorkerCommandQueues`
/// here (the type `resolve_*`/`promote.rs` already used); the
/// `delete_terminal_*` twins previously took the bare
/// `&BTreeMap<...>` deref target, so this also closes the validator
/// open check on the two queue-map types with one answer.
///
/// `Copy` because the struct is 6 `&`-references plus two small
/// `Copy` value groupings (conntrack fd pair + tick) with no
/// destructor. Passing it by value should compile to the same
/// register/stack use vs. passing the fields individually. Note:
/// `cargo-asm 0.1.16` panics parsing this codebase's symbols, so a
/// programmatic before/after asm diff was not produced. The
/// zero-cost claim rests on the structural argument (Copy +
/// pointer-sized fields + no Drop) and is empirically gated by the
/// iperf witness in the PR.
#[derive(Clone, Copy)]
pub(in crate::afxdp) struct SharedSessionRefs<'a> {
    pub sessions: &'a Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    pub nat_sessions: &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    pub forward_wire_sessions: &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    pub owner_rg_indexes: &'a SharedSessionOwnerRgIndexes,
    pub peer_worker_commands: &'a [Arc<crate::afxdp::WorkerCommandQueue>],
    pub worker_commands_by_id: &'a WorkerCommandQueues,
    pub conntrack: ConntrackFds,
    pub tick: Tick,
}

impl<'a> SharedSessionRefs<'a> {
    /// The no-conntrack, no-clock bundle for callers that only carry
    /// the shared maps (the old `-1, -1` scalar convention):
    /// conntrack fds `-1` (unavailable) and a zero tick. Production
    /// poll sites construct the full struct literally so every field
    /// is visible at the call site.
    pub(in crate::afxdp) fn detached(
        sessions: &'a Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
        nat_sessions: &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
        forward_wire_sessions: &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
        owner_rg_indexes: &'a SharedSessionOwnerRgIndexes,
        peer_worker_commands: &'a [Arc<crate::afxdp::WorkerCommandQueue>],
        worker_commands_by_id: &'a WorkerCommandQueues,
    ) -> Self {
        Self {
            sessions,
            nat_sessions,
            forward_wire_sessions,
            owner_rg_indexes,
            peer_worker_commands,
            worker_commands_by_id,
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_ns(0),
        }
    }

    /// This bundle with different conntrack fds and tick (the
    /// `_with_conntrack` entry points receive the fds/clock from
    /// their caller and graft them onto the shared-map bundle).
    pub(in crate::afxdp) fn with_conntrack_tick(
        mut self,
        conntrack: ConntrackFds,
        tick: Tick,
    ) -> Self {
        self.conntrack = conntrack;
        self.tick = tick;
        self
    }
}

/// Predicate: is `key` the forward (NAT-translated) side of a
/// synced session? Used to distinguish translated forward hits from
/// reverse-side hits when deciding whether to purge a transient
/// peer-synced entry.
pub(in crate::afxdp::session_glue) fn is_translated_forward_session_key(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
) -> bool {
    if metadata.is_reverse {
        return false;
    }
    decision.nat.rewrite_src == Some(key.src_ip) || decision.nat.rewrite_dst == Some(key.dst_ip)
}

/// Predicate: should a peer-synced hit be kept as transient (i.e.
/// purged from the shared maps so the local node re-resolves) rather
/// than being installed locally? True when the local node is not the
/// active owner of the session's RG and the key is the translated
/// forward side.
pub(in crate::afxdp::session_glue) fn should_keep_synced_hit_transient(
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
) -> bool {
    origin.is_peer_synced()
        && !owner_rg_is_locally_active(ha_state, metadata.owner_rg_id, now_secs)
        && is_translated_forward_session_key(key, decision, metadata)
}

// #18552 test seam: runs once, on the promoting thread, after the worker row
// flipped to `SharedPromote` and before the shared publish. That is the window
// the coordinator's #9678 gate cannot see (it reads only the shared row), so a
// cell can drive a peer import into it deterministically.
#[cfg(test)]
std::thread_local! {
    static PROMOTE_AFTER_FLIP_HOOK_18552: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(in crate::afxdp) fn set_promote_after_flip_hook_for_test(hook: impl FnOnce() + 'static) {
    PROMOTE_AFTER_FLIP_HOOK_18552.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_promote_after_flip_hook() {
    let hook = PROMOTE_AFTER_FLIP_HOOK_18552.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

// #18552 (review F4b) test seam: runs once, on the promoting thread, after the
// shared publish and before the sibling fan-out (`replicate_session_upsert`).
// A cell probes the tuple gate here to pin that the install permit is still
// held while the fan-out is queued.
#[cfg(test)]
std::thread_local! {
    static PROMOTE_BEFORE_FANOUT_HOOK_18552: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(in crate::afxdp) fn set_promote_before_fanout_hook_for_test(hook: impl FnOnce() + 'static) {
    PROMOTE_BEFORE_FANOUT_HOOK_18552.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_promote_before_fanout_hook() {
    let hook = PROMOTE_BEFORE_FANOUT_HOOK_18552.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// #18552 (review F2) and #19153: THE synced-incarnation identity rule. This
/// is the single place it lives. Both callers use it:
///
/// - #18552 promotion (`synced_row_incarnation`) judges the worker row (`nat`,
///   `session_id`) against the current shared row `entry`;
/// - #19153 materialize-on-miss (`materialize_current_shared_under_permit`)
///   judges the shared row it captured at resolve time against the current
///   shared row `entry`, re-read under its install permit.
///
/// It answers "not provably a different incarnation": `entry` passes iff its
/// NAT decision equals `nat` (mandatory, always compared) and, when
/// `entry.session_id` is non-zero, its session id equals `session_id`.
///
/// Identity is the RT_FLOW session id plus the NAT decision: the two fields
/// both the worker row and `SyncedSessionEntry` carry. The worker row does not
/// store the peer's install generation, and a same-incarnation resend bumps
/// the generation (the peer stamps every send from one climbing counter), so
/// generation is deliberately not compared: such a resend is the same
/// incarnation. A new incarnation of a reused 5-tuple carries a different
/// session id, and a translation change a different NAT decision; either is a
/// different incarnation.
///
/// A shared session id of 0 is the unknown/legacy sentinel (a peer whose sync
/// records carry no session id). Then only the NAT decision is compared, and a
/// pass is NOT proof of sameness (#18552 cycle 2, Codex P2): a legacy peer can
/// replace or delete-and-recreate a tuple under the same translation. The
/// worker never stores 0 (it mints a node-local id, `session/install.rs`), so
/// nothing can match it. No caller treats a zero-id pass as equality:
/// `synced_row_incarnation` reports it `Unproven` and promotion never promotes
/// such a row (#18552 fold 3); the #19153 materialize core always installs
/// current shared content, never its caller's copy.
/// #18714: for forward rows (`!entry.metadata.is_reverse`), NAT equality uses
/// [`NatDecision::semantically_eq_forward`] so a locally originated preserved-
/// port interface-SNAT row (`rewrite_src_port: None`, `source_nat_icmp: Some`)
/// matches its HA round-tripped shared row (`rewrite_src_port: Some(src_port)`,
/// `source_nat_icmp: None`) without spurious `Superseded` churn, while any
/// actual PAT port/IP/family change or conflicting ICMP type/code remains a
/// different incarnation. Reverse rows retain exact `NatDecision` equality.
pub(in crate::afxdp) fn same_synced_incarnation(
    nat: NatDecision,
    session_id: u64,
    entry: &SyncedSessionEntry,
) -> bool {
    let nat_matches = if !entry.metadata.is_reverse {
        entry.decision.nat.semantically_eq_forward(
            nat,
            entry.key.src_port,
            entry.key.dst_port,
        )
    } else {
        entry.decision.nat == nat
    };
    nat_matches && (entry.session_id == 0 || entry.session_id == session_id)
}

/// #18552 (review F2): which incarnation the SHARED row for `key` names,
/// judged against THIS worker's row for `key`, by [`same_synced_incarnation`]
/// (the session id plus the NAT decision, never the generation). A
/// same-incarnation resend is `Current`; a new incarnation of a reused 5-tuple
/// or a translation change is `Superseded`. #18552 cycle 2 (Codex P2): a
/// peer-synced shared row with the zero (unknown) session id and the same NAT
/// is `Unproven`, never `Current`.
///
/// Called under the promotion's install permit, which excludes every import
/// and delete lease of the tuple, so the answer holds until the permit drops.
/// The caller keys the reverse/forward question itself: this helper is
/// direction-agnostic and judges exactly the row stored under `key`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::afxdp) enum SyncedRowIncarnation {
    /// Shared names this worker row's incarnation and is still peer-synced.
    Current,
    /// This worker has no row under `key`.
    WorkerAbsent,
    /// No shared row under `key`: a completed delete whose `DeleteSynced` is
    /// still queued for this worker.
    SharedAbsent,
    /// Shared names a different incarnation (session id or NAT differs): a
    /// completed import whose `UpsertSynced` is still queued for this worker.
    Superseded,
    /// Shared names this incarnation but already as locally owned (a sibling's
    /// `SharedPromote`, whose replicated upsert is queued for this worker).
    SharedLocal,
    /// #18552 cycle 2 (Codex P2): shared is a peer-synced row under the same
    /// NAT decision but carries the zero (unknown) session id, so it cannot
    /// prove the worker row is its incarnation. A legacy peer's same-NAT
    /// replacement, or delete and recreate, whose worker command is still
    /// queued, looks exactly like this. #18552 fold 3 (the user's decision,
    /// after Codex's cycle-2 P1): such a row is never promoted, as a hit row
    /// or as a reverse hit's forward partner. It stays peer-synced and keeps
    /// forwarding on the synced path. No current-version producer emits it
    /// (`docs/log/18552.md`, the fold-3 census): only a peer whose sync records
    /// carry no session id does.
    Unproven,
}

pub(in crate::afxdp) fn synced_row_incarnation(
    sessions: &SessionTable,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    key: &SessionKey,
) -> SyncedRowIncarnation {
    let Some((session_id, nat)) = sessions.ct_slice_emit_identity_for(key) else {
        return SyncedRowIncarnation::WorkerAbsent;
    };
    shared_sessions.with_entry(key, |entry| match entry {
        None => SyncedRowIncarnation::SharedAbsent,
        Some(entry) if !same_synced_incarnation(nat, session_id, entry) => {
            SyncedRowIncarnation::Superseded
        }
        Some(entry) if !entry.origin.is_peer_synced() => SyncedRowIncarnation::SharedLocal,
        Some(entry) if entry.session_id == 0 => SyncedRowIncarnation::Unproven,
        Some(_) => SyncedRowIncarnation::Current,
    })
}

/// #19030: whether this node currently forwards `owner_rg_id` under `ha_state`.
///
/// Mirrors the expiry wheel's `forwards_rg` (`worker/loop_body/housekeeping.rs`):
/// - `owner_rg_id > 0`: requires `owner_rg_is_locally_active` (respecting
///   standby hold, expired leases, and non-forwarding nodes — #19065).
/// - `owner_rg_id <= 0`: true on standalone (`ha_state.is_empty()`); on an HA
///   node (`!ha_state.is_empty()`), true iff at least one RG is forwarding-active.
pub(in crate::afxdp) fn node_forwards_session_rg(
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    owner_rg_id: i32,
    now_secs: u64,
) -> bool {
    if owner_rg_id > 0 {
        owner_rg_is_locally_active(ha_state, owner_rg_id, now_secs)
    } else if ha_state.is_empty() {
        true
    } else {
        ha_state
            .values()
            .any(|group| group.is_forwarding_active(now_secs))
    }
}

/// #19030: authority re-earn counterpart of [`synced_row_incarnation`] for a
/// `WorkerLocalImport` replica hit after a worker respawn/bring-up.
///
/// Called under the promotion's install permit (`global_tuple_gate` on
/// `[key, companion_key]`, which already excludes every concurrent re-earn,
/// HA import, delete, and close for the pair). Under ONE `shared_sessions`
/// lock hold it verifies that:
/// - the shared row still exists and matches this worker row's incarnation
///   (`same_synced_incarnation`) with a non-zero `session_id`;
/// - the shared row's origin is locally owned (`is_reearnable_local_authority`,
///   not peer-synced `SyncImport`, TUN, or transient seed); and
/// - NO live local worker currently holds authority (`unowned_local_authority`
///   still contains `key`).
///
/// Deliberately read-only (does NOT remove `key` here): `key` stays marked
/// unowned until `publish_shared_session` removes it under `shared_sessions`
/// while `install_permits` is still held. Thus any pre-publish abort
/// (`ForwardPartner::Skip`, `FlipDeclined`, etc.) drops `install_permits` with
/// zero rollback mutation (preventing split-brain re-insertion against a
/// concurrent `prewarm` or local publish), and any racing sibling sees
/// `contains_fast(key) == true`, hits `TupleGate`, returns `Deferred`, and
/// suppresses flow-cache seeding until this worker finishes.
fn verify_reearn_row_incarnation(
    sessions: &SessionTable,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    key: &SessionKey,
) -> SyncedRowIncarnation {
    let Some((session_id, nat)) = sessions.ct_slice_emit_identity_for(key) else {
        return SyncedRowIncarnation::WorkerAbsent;
    };
    shared_sessions.with_entry(key, |entry| match entry {
        None => SyncedRowIncarnation::SharedAbsent,
        Some(entry) if !same_synced_incarnation(nat, session_id, entry) => {
            SyncedRowIncarnation::Superseded
        }
        Some(entry) if entry.session_id == 0 => SyncedRowIncarnation::Unproven,
        Some(entry) if !entry.origin.is_reearnable_local_authority() => {
            SyncedRowIncarnation::SharedLocal
        }
        Some(_)
            if !owner_rg_indexes
                .unowned_local_authority
                .contains_under_shared_lock(key) =>
        {
            SyncedRowIncarnation::SharedLocal
        }
        Some(_) => SyncedRowIncarnation::Current,
    })
}

/// #19030 (Seat 2 P1-2): ensure this worker holds its SNAT/NAT64 allocator
/// holder bit when re-earning local authority for a forward row.
///
/// After `stop_inner(false)` retires old worker holder bits, a packet that
/// pre-drain materializes from `shared_sessions` and immediately re-earns
/// `SharedPromote` causes the later queued `UpsertSynced(WorkerLocalImport)`
/// to be declined (`upsert_synced_import` refuses to overwrite a local row),
/// which would otherwise leave this worker without its SNAT/NAT64 holder bit.
/// Reserving here with `NatHolder::Worker(worker_id)` (preserving any
/// persistent lease hold) is idempotent when `handle_upsert_synced` already
/// ran and guarantees the authority worker holds the port until expiry Close.
fn reserve_reearned_forward_nat_for_worker(
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    source_nat_static: Option<bool>,
    now_ns: u64,
    worker_id: u32,
) {
    if metadata.is_reverse
        || (decision.nat.rewrite_src.is_none() && !decision.nat.nat64)
        || crate::session::is_forward_wire_alias(key, decision.nat)
    {
        return;
    }
    if decision.nat.rewrite_src.is_some() && !decision.nat.nat64 {
        let synced_domains = crate::nat::SyncedSourceNatDomains {
            source_nat_static,
            static_externals: forwarding.static_nat.external_identities(),
            nptv6_externals: Some(forwarding.nptv6.externals_slice()),
        };
        if !crate::nat::reserve_synced_source_nat_allocation_for_worker_preserving_persistent_hold(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            key,
            decision.nat,
            metadata.is_reverse,
            super::synced_source_nat_zone_pair(forwarding, metadata),
            now_ns,
            worker_id,
            synced_domains,
        ) {
            super::worker_commands::note_worker_synced_nat_reserve_refused();
        }
    }
    if decision.nat.nat64
        && !crate::nat64::reserve_synced_nat64_allocation_for_worker(
            &forwarding.nat64,
            key,
            decision.nat,
            metadata.is_reverse,
            now_ns,
            worker_id,
        )
    {
        super::worker_commands::note_worker_synced_nat_reserve_refused();
    }
}

/// #18552: what a reverse hit does with its forward row F.
enum ForwardPartner {
    /// R is promoted alone: a forward hit; F is not this worker's to promote
    /// (not a promotable peer row, or not R's partner); shared F is already
    /// locally owned, absent, or superseded; or a split RG (F's owner RG is
    /// not active here).
    Alone,
    /// F's decision, metadata, the shared entry to publish, and whether F is
    /// re-earning post-respawn local authority (`forward_is_reearn`), read
    /// before any flip: promote the pair.
    Pair(SessionDecision, SessionMetadata, SyncedSessionEntry, bool),
    /// Promote NOTHING this packet, R included, and report this outcome. F is
    /// this worker's to promote with R but cannot be promoted now, and R alone
    /// would leave F peer-synced with nothing to retry it (Codex cycle-1 P1):
    /// - `NotCurrent(Unproven)`: shared F carries the zero session id, which
    ///   is never promoted (fold 3); TERMINAL, the seed is suppressed (fold 4);
    /// - `PartnerRefused`: F's materialize was refused by the install itself
    ///   (r24 P3-1); TRANSIENT, the seed is suppressed;
    /// - `StaleReplayFenced`: the #10612 fence refused F's current content;
    ///   TERMINAL until a purge, the seed stays allowed.
    Skip(SyncedPromotion),
}

/// #18552 (B1: Codex P1-4 = r24 P2-1(a), the lead's Option B; cycle 2: Codex
/// P1; fold 3: the user's zero-id decision and r24 P3-1): the forward row F
/// that a reverse-hit promotion of its companion R promotes with it, under the
/// same permit (which already claims `[R, F]`). Returns F's decision and
/// metadata and the shared entry to publish for it, read BEFORE any flip.
///
/// `Alone` (R is promoted alone):
/// - `key` is not a reverse companion: forward hits are unchanged, and a
///   forward hit never promotes its reverse;
/// - this worker holds an F that is not a promotable peer row, or whose own
///   companion is not `key`;
/// - F's owner RG is not locally active in `ha_state`, the HA view the hit's
///   own verdict used. In a split RG, F's owner (which holds the source-NAT
///   allocation) stays authoritative for the pair, so its imports and deletes
///   legitimately apply to F; an owner of 0 (unknown) is not "ours" either;
/// - shared authority does not name F's incarnation (`synced_row_incarnation`:
///   absent, superseded, or already local): F is being replaced or deleted, and
///   its queued worker command repairs it.
///
/// `Skip` (nothing is promoted this packet):
/// - shared F carries the zero session id (`Unproven`), whether or not this
///   worker holds F. A zero-id row is never promoted, so the pair is left
///   peer-synced as it is. For an F absent here this is judged BEFORE shared
///   F's owner RG, which is the value the import carried (0 from a legacy
///   peer), not the worker's own FIB derivation that `handle_upsert_synced`
///   installs (Codex cycle-2 P1): R alone must never be the outcome of a
///   zero-id F;
/// - F is absent here, current and owned, and its materialize was refused
///   (`PartnerRefused`), or fenced (`StaleReplayFenced`).
///
/// Cycle 2 (Codex P1). When this worker holds NO F, but shared F is a
/// peer-synced forward row with a non-zero session id whose companion is `key`
/// and whose owner RG is locally active, F's import has completed and only its
/// `UpsertSynced` is still queued here. F is materialized from shared now,
/// through the #19153 core, under the same permit, and promoted with R; the
/// queued upsert later meets a local row and is refused, which is correct.
/// Before cycle 2 the missing F promoted R alone, and R's promotion left
/// nothing to retry F, so shared F stayed peer-synced and both gates stayed
/// blind for the flow's life. A materialize installs only a consistent synced
/// replica of current shared content; if R's later flip is declined, F stays
/// exactly that, as the queued upsert would have left it.
///
/// Why F at all: the #9678 import gate and the #9714 peer-delete guard read
/// only the FORWARD row. With R promoted alone, F stayed `SyncImport`, so a
/// late different-translation import of F passed #9678 and freed T1, and a
/// peer delete of F passed #9714 and took R with it.
/// #18714: whether `resolution` already names a live forwarding egress (or
/// tunnel endpoint) rather than a standby-terminal (`egress 0`) or
/// `FabricRedirect` / `LocalDelivery` placeholder.
#[inline]
fn resolution_is_forwarding_egress(
    forwarding: &ForwardingState,
    resolution: ForwardingResolution,
) -> bool {
    resolution.tunnel_endpoint_id != 0
        || (matches!(
            resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        ) && resolution.egress_ifindex > 0
            && forwarding.egress.contains_key(&resolution.egress_ifindex))
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn reverse_hit_forward_partner(
    sessions: &mut SessionTable,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    tick: Tick,
    key: &SessionKey,
    metadata: &SessionMetadata,
    forward_key: &SessionKey,
    worker_id: u32,
    permits: &[crate::afxdp::bpf_map::InstallPermit],
) -> ForwardPartner {
    if !metadata.is_reverse {
        return ForwardPartner::Alone;
    }
    let (forward_is_reearn, forward_was_materialized) = match sessions.entry_with_origin_quiet(forward_key) {
        Some((forward_decision, forward_metadata, forward_origin)) => {
            let reearn = forward_origin == SessionOrigin::WorkerLocalImport;
            if (!forward_origin.is_promotable_synced() && !reearn)
                || forward_metadata.is_reverse
                || reverse_session_key(forward_key, forward_decision.nat) != *key
            {
                return ForwardPartner::Alone;
            }
            if reearn {
                if !owner_rg_indexes
                    .unowned_local_authority
                    .contains_fast(forward_key)
                {
                    return ForwardPartner::Alone;
                }
                let eff_rg = if forward_metadata.owner_rg_id > 0 {
                    forward_metadata.owner_rg_id
                } else {
                    owner_rg_for_resolution(forwarding, forward_decision.resolution)
                };
                if !node_forwards_session_rg(ha_state, eff_rg, tick.secs) {
                    return ForwardPartner::Alone;
                }
                match verify_reearn_row_incarnation(
                    sessions,
                    shared_sessions,
                    owner_rg_indexes,
                    forward_key,
                ) {
                    SyncedRowIncarnation::Current => {}
                    SyncedRowIncarnation::Unproven => {
                        return ForwardPartner::Skip(SyncedPromotion::NotCurrent(
                            SyncedRowIncarnation::Unproven,
                        ));
                    }
                    _ => return ForwardPartner::Alone,
                }
            } else {
                if !owner_rg_is_locally_active(ha_state, forward_metadata.owner_rg_id, tick.secs) {
                    return ForwardPartner::Alone;
                }
                match synced_row_incarnation(sessions, shared_sessions, forward_key) {
                    SyncedRowIncarnation::Current => {}
                    // Fold 3: a zero-id F is never promoted, and R is not
                    // promoted without it.
                    SyncedRowIncarnation::Unproven => {
                        return ForwardPartner::Skip(SyncedPromotion::NotCurrent(
                            SyncedRowIncarnation::Unproven,
                        ));
                    }
                    _ => return ForwardPartner::Alone,
                }
            }
            (reearn, false)
        }
        None => {
            // Codex P1: F absent here. Only a current, peer-synced (or #19030
            // unowned locally-owned) shared F with a non-zero session id that
            // pairs with R is materialized. F's flip then writes the content
            // this materialize installed (read back below).
            let (expected, shared_reearn) = match shared_sessions.with_entry(
                forward_key,
                |shared_forward| {
                    let Some(shared_forward) = shared_forward else {
                        return Err(ForwardPartner::Alone);
                    };
                    let shared_reearn = shared_forward.origin.is_reearnable_local_authority()
                        && owner_rg_indexes
                            .unowned_local_authority
                            .contains_under_shared_lock(forward_key);
                    if (!shared_forward.origin.is_promotable_synced() && !shared_reearn)
                        || shared_forward.metadata.is_reverse
                        || reverse_session_key(forward_key, shared_forward.decision.nat) != *key
                    {
                        return Err(ForwardPartner::Alone);
                    }
                    if shared_forward.session_id == 0 {
                        return Err(ForwardPartner::Skip(SyncedPromotion::NotCurrent(
                            SyncedRowIncarnation::Unproven,
                        )));
                    }
                    if shared_reearn {
                        let eff_rg = if shared_forward.metadata.owner_rg_id > 0 {
                            shared_forward.metadata.owner_rg_id
                        } else {
                            owner_rg_for_resolution(forwarding, shared_forward.decision.resolution)
                        };
                        if !node_forwards_session_rg(ha_state, eff_rg, tick.secs) {
                            return Err(ForwardPartner::Alone);
                        }
                    } else if !owner_rg_is_locally_active(
                        ha_state,
                        shared_forward.metadata.owner_rg_id,
                        tick.secs,
                    ) {
                        return Err(ForwardPartner::Alone);
                    }
                    Ok((CapturedIncarnation::of(shared_forward), shared_reearn))
                },
            ) {
                Ok(pair) => pair,
                Err(partner) => return partner,
            };
            let install_inputs = MaterializeInstall {
                now_ns: tick.ns,
                tcp_flags: 0,
                fabric_adopted: false,
                worker_id,
            };
            let (outcome, _) = materialize_current_shared_under_permit(
                sessions,
                shared_sessions,
                forwarding,
                forward_key,
                Some(expected),
                None,
                install_inputs,
                permits,
            );
            match outcome {
                MaterializeOutcome::Installed(_) if !shared_reearn => {}
                MaterializeOutcome::SharedLocal(_) if shared_reearn => {
                    if verify_reearn_row_incarnation(
                        sessions,
                        shared_sessions,
                        owner_rg_indexes,
                        forward_key,
                    ) != SyncedRowIncarnation::Current
                    {
                        return ForwardPartner::Alone;
                    }
                }
                // F already locally owned, deleted or replaced in shared:
                // nothing of F's is this promotion's to retry.
                MaterializeOutcome::Installed(_)
                | MaterializeOutcome::SharedLocal(_)
                | MaterializeOutcome::SharedAbsent
                | MaterializeOutcome::Superseded => return ForwardPartner::Alone,
                MaterializeOutcome::StaleReplayFenced => {
                    return ForwardPartner::Skip(SyncedPromotion::StaleReplayFenced);
                }
                // r24 P3-1: a current, locally owned F whose install was
                // refused (a persistent lease hold that cannot be joined, a
                // directory conflict, a companion the permit does not fence).
                // R alone would strand F again; defer the pair.
                MaterializeOutcome::InstallRefused => {
                    return ForwardPartner::Skip(SyncedPromotion::PartnerRefused);
                }
            }
            (shared_reearn, true)
        }
    };
    // Judge the row that will flip, which a materialize above may have just
    // installed: still the forward half of this pair, still owned here.
    let Some((mut forward_decision, mut forward_metadata, _, forward_gen)) =
        sessions.entry_with_origin_and_forwarding_generation_quiet(forward_key)
    else {
        return ForwardPartner::Alone;
    };
    let forward_rg_ok = if forward_is_reearn {
        let eff_rg = if forward_metadata.owner_rg_id > 0 {
            forward_metadata.owner_rg_id
        } else {
            owner_rg_for_resolution(forwarding, forward_decision.resolution)
        };
        node_forwards_session_rg(ha_state, eff_rg, tick.secs)
    } else {
        owner_rg_is_locally_active(ha_state, forward_metadata.owner_rg_id, tick.secs)
    };
    if forward_metadata.is_reverse
        || reverse_session_key(forward_key, forward_decision.nat) != *key
        || !forward_rg_ok
    {
        return ForwardPartner::Alone;
    }
    let Some(mut forward_entry) = sessions.synced_entry_for(forward_key) else {
        return ForwardPartner::Alone;
    };
    // #18714: if this worker's copy of F still carries a non-forwarding
    // resolution (e.g. standby `ClusterTerminalHAInactive`/`DiscardRoute`/
    // `NoRoute` with `egress_ifindex == 0`, or demoted `FabricRedirect` /
    // `HAInactive`), re-resolve F against live active FIB before publishing
    // `SharedPromote`. Never touch `LocalDelivery`, and enforce owner RG,
    // egress zone, `#19187` peer_egress convergence, `#9951` leak incarnation,
    // and connected-destination ownership so split-RG / fallback routes cannot
    // be promoted prematurely.
    if forward_decision.resolution.disposition != ForwardingDisposition::LocalDelivery
        && !resolution_is_forwarding_egress(forwarding, forward_decision.resolution)
    {
        if let Some(live) = super::live_fib_forward_partner_resolution(
            forwarding,
            ha_state,
            tick.secs,
            forward_key,
            forward_decision,
            &forward_metadata,
            forward_entry.leak_incarnation,
        ) {
            forward_decision.resolution = live;
            forward_entry.decision.resolution = live;
        } else {
            let shared_forwarding = shared_sessions.with_entry(forward_key, |shared_forward| {
                let shared_forward = shared_forward?;
                let res = shared_forward.decision.resolution;
                if !shared_forward.metadata.is_reverse
                    && same_synced_incarnation(
                        forward_decision.nat,
                        forward_entry.session_id,
                        shared_forward,
                    )
                    && resolution_is_forwarding_egress(forwarding, res)
                    && (res.tunnel_endpoint_id != 0
                        || ((forward_metadata.owner_rg_id <= 0
                            || owner_rg_for_resolution(forwarding, res)
                                == forward_metadata.owner_rg_id)
                            && (forward_metadata.egress_zone == 0
                                || forwarding
                                    .egress
                                    .get(&res.egress_ifindex)
                                    .is_some_and(|egress| {
                                        egress.zone_id == forward_metadata.egress_zone
                                    }))
                            && !super::is_peer_owned_connected_gateway_fallback(
                                forwarding,
                                ha_state,
                                tick.secs,
                                forward_key,
                                forward_decision,
                            )))
                {
                    Some(res)
                } else {
                    None
                }
            });
            if let Some(shared_res) = shared_forwarding {
                forward_decision.resolution = shared_res;
                forward_entry.decision.resolution = shared_res;
            } else if (forward_decision.resolution.egress_ifindex <= 0
                && matches!(
                    forward_decision.resolution.disposition,
                    ForwardingDisposition::DiscardRoute
                        | ForwardingDisposition::ClusterTerminalHAInactive
                        | ForwardingDisposition::NoRoute
                ))
                || matches!(
                    forward_decision.resolution.disposition,
                    ForwardingDisposition::FabricRedirect | ForwardingDisposition::HAInactive
                )
            {
                // Post-activation FIB lag (or locally-owned F still carrying
                // pre-activation FabricRedirect/HAInactive): leave F
                // peer-synced and suppress flow-cache seeding so promotion
                // retries once FIB converges.
                return ForwardPartner::Skip(SyncedPromotion::Deferred);
            }
        }
    }
    // #19187: clear `peer_egress_ifindex` on `SharedPromote` ONLY once local
    // FIB has converged onto that egress; preserve it when the stored row
    // diverges OR was freshly materialized / lacks a current local FIB stamp
    // while live FIB still diverges (post-activation pre-FRR-relearn window).
    let kept_peer_egress = promoted_peer_egress_ifindex(
        sessions,
        forwarding,
        forward_key,
        forward_decision,
        forward_metadata.peer_egress_ifindex,
        forward_was_materialized,
        forward_gen,
    );
    forward_metadata.peer_egress_ifindex = kept_peer_egress;
    forward_entry.metadata.peer_egress_ifindex = kept_peer_egress;
    forward_entry.origin = SessionOrigin::SharedPromote;
    ForwardPartner::Pair(
        forward_decision,
        forward_metadata,
        forward_entry,
        forward_is_reearn,
    )
}

/// #18552: what one synced-promotion attempt did. Every outcome other than
/// `Promoted` leaves the worker row, shared authority, the conntrack origin
/// bit, steering and the sibling queues exactly as they were: every check runs
/// before the flip, so no return path can leave the worker row `SharedPromote`
/// with the shared row still peer-synced (review r24 P2-1(b)).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::afxdp) enum SyncedPromotion {
    /// Not promotable, or not a `ForwardCandidate` (the pre-#18552 no-op).
    NotAttempted,
    Promoted,
    /// TRANSIENT: the install claim on the pair was refused. The row stays
    /// promotable and only a resolved hit retries it.
    Deferred,
    /// TERMINAL: the #10612 stale-replay fence (the row's zones vanished). For
    /// a reverse hit it also reports a forward partner F whose current shared
    /// content the fence refused (#18552 fold 3): nothing is promoted.
    StaleReplayFenced,
    /// TERMINAL: shared authority does not prove this row's incarnation
    /// current: absent, superseded, already locally owned, or (#18552 fold 3)
    /// `Unproven`, the zero session id, which is never promoted. For a reverse
    /// hit, `NotCurrent(Unproven)` also reports a zero-id forward partner F:
    /// R is not promoted without F.
    NotCurrent(SyncedRowIncarnation),
    /// The worker-row flip did not apply (the pre-#18552 no-op).
    FlipDeclined,
    /// TRANSIENT (#18552 fold 3, r24 P3-1): a reverse hit's forward row F is
    /// absent here but current, peer-synced and locally owned in shared, and
    /// its materialize under this promotion's permit was refused by the
    /// install itself (`MaterializeOutcome::InstallRefused`: a persistent
    /// lease hold that cannot be joined, a directory conflict, a companion the
    /// permit does not fence). Nothing is promoted, R included: R alone would
    /// leave F peer-synced with nothing to retry it. The worker rows are as the
    /// refused install left them (R as resolved, F absent); the next resolved
    /// reply retries, and once F's queued `UpsertSynced` lands it finds F
    /// present and needs no materialize.
    PartnerRefused,
}

impl SyncedPromotion {
    /// #18552 (review F1): whether THIS packet must not seed the flow cache.
    /// Flow-cache hits never promote (`flow_cache_hit.rs`) and forwarding
    /// entries never TTL-expire, so a seeded deferral is never retried.
    ///
    /// - `Deferred` suppresses: the refusal lasts as long as its holder, so the
    ///   next packet must resolve and retry.
    /// - `NotCurrent(Superseded)` suppresses: the replacing `UpsertSynced` is
    ///   queued and lands at this worker's next command drain, which bounds it.
    ///   A cache hit checks only that the backing row is live, not its
    ///   incarnation, so an entry seeded from the superseded row would keep
    ///   serving the old decision after the repair and never promote it.
    /// - `NotCurrent(SharedAbsent)` does not: the queued `DeleteSynced` evicts
    ///   the key's cache entries itself (#6457). If no delete were queued,
    ///   suppression would cost a slow-path trip per packet with no end.
    /// - `NotCurrent(SharedLocal)` does not: shared already records local
    ///   ownership, so the #9678 and #9714 gates hold, and this worker converts
    ///   its local cluster-synced copy in place to `WorkerLocalImport` so it
    ///   stops retrying promotion and remains eligible for HA close Updates;
    ///   the incarnation is the same.
    /// - `StaleReplayFenced` does not: the fence is permanent until a purge
    ///   removes the row, so suppression would be unbounded.
    /// - `NotCurrent(Unproven)` suppresses (#18552 fold 4, codex-c P2), for a
    ///   zero-id hit row and for a reverse hit's zero-id forward partner. The
    ///   row is never promoted, so nothing is retried; the reason is cache
    ///   coherence. A zero id cannot tell this incarnation from a legacy
    ///   peer's same-NAT replacement whose `UpsertSynced` is still queued, and
    ///   that upsert replaces the row in place without evicting the key's
    ///   cache entries (only a delete does, #6457). A cache hit checks only that
    ///   the backing row is live, so an entry seeded from the old row would
    ///   keep forwarding on its decision (its installing table, its egress)
    ///   after the repair. The cost: a zero-id flow (a peer that sends no
    ///   session id; the mixed-version ISSU window) takes the slow path for
    ///   every packet. Performance only; it forwards.
    /// - `PartnerRefused` suppresses (fold 3, r24 P3-1): the pair must be
    ///   retried by a resolved reply. Bounded like `Superseded`: F's queued
    ///   `UpsertSynced` lands at this worker's next command drain, after which
    ///   the retry finds F present and needs no materialize.
    /// - The rest change nothing a later hit could retry.
    pub(in crate::afxdp) fn suppresses_flow_cache_seed(self) -> bool {
        matches!(
            self,
            Self::Deferred
                | Self::NotCurrent(SyncedRowIncarnation::Superseded)
                | Self::NotCurrent(SyncedRowIncarnation::Unproven)
                | Self::PartnerRefused
        )
    }
}

/// #19149: synced-session promotion attempts deferred because the non-blocking
/// tuple-gate install permit was refused (an HA import or delete holds the
/// tuple lease, a sibling worker holds an install or publish permit, the gate
/// shard is full, or a map-wide clear fence is active).
///
/// Cold and process-global on purpose (mirroring `MATERIALIZE_DIVERGENCE_DROPS`
/// and `FLOW_CACHE_REPLACED_EVICTIONS`): lives outside `BindingLiveState` and
/// `BatchCounters`, so it introduces zero hot-struct layout shift and zero
/// work on the uncontended fast path. Never logs per packet. Exported as
/// `ProcessStatus.synced_promotion_deferred_permit` and the Prometheus counter
/// `xpf_userspace_synced_promotion_deferred_permit_total`.
pub(in crate::afxdp) static SYNCED_PROMOTION_DEFERRED_PERMIT: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    /// Test-only per-thread mirror of [`SYNCED_PROMOTION_DEFERRED_PERMIT`], so
    /// a unit test can assert exact deltas while sibling tests bump the global.
    pub(in crate::afxdp) static SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Count one synced-promotion deferral caused by an install-permit refusal.
/// Out of line and cold: called only on the two `SyncedPromotion::Deferred`
/// returns in `promote_synced_session_with_conntrack`.
#[cold]
#[inline(never)]
fn note_synced_promotion_deferred_permit() {
    SYNCED_PROMOTION_DEFERRED_PERMIT.fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD.with(|count| count.set(count.get() + 1));
}

/// The status surface's read of [`SYNCED_PROMOTION_DEFERRED_PERMIT`]
/// (`Coordinator::synced_promotion_deferred_permit_total`).
pub(in crate::afxdp) fn synced_promotion_deferred_permit() -> u64 {
    SYNCED_PROMOTION_DEFERRED_PERMIT.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::afxdp) enum SessionHitVerdict {
    Owner,
    Foreign,
    Unresolved,
}

/// Promote a synced session hit into a locally-owned session when
/// the local node is now the active owner. No-op if the session is
/// not promotable or not currently in a `ForwardCandidate` state.
///
/// On successful promotion, the session is re-published to the
/// kernel session map, mirrored into the shared maps under
/// `SharedPromote` origin, and replicated to peer worker commands.
///
/// #18552: the worker-row flip, the shared publish and the sibling fan-out run
/// under the worker install permit for the session key and its reply tuple,
/// taken without blocking. Without it a peer import could run between the flip
/// and the publish, see the older peer row in the shared map, pass the
/// coordinator's #9678 ownership gate and retire the flow's live NAT
/// allocation. Every check runs BEFORE the flip, so an outcome other than
/// `Promoted` changes nothing:
///
/// - TRANSIENT, `Deferred`: the install claim is refused. The holder is an HA
///   import, delete, pressure-shed, policy-batch or mirror-only lease; a
///   sibling worker's install, close-barrier or GC-teardown permit; a
///   `with_publish` BPF publisher; a full gate shard; or a map-wide clear
///   fence. A non-allocating pre-check (`install_claim_would_refuse`) refuses
///   the common case before `try_acquire_installs` allocates. The packet
///   forwards on the synced hit, the row stays promotable, and the caller
///   keeps this packet out of the flow cache, so the next resolved hit
///   retries (`resolve.rs` arms a deferred promotion on every such hit).
/// - TERMINAL, `StaleReplayFenced` (#10612) or `NotCurrent`: under the permit,
///   the shared row no longer names this worker row's incarnation (it was
///   replaced or deleted, and the worker command that repairs this row is
///   still queued), or a sibling already promoted it, or it carries the zero
///   session id (`Unproven`). A later hit after the repair promotes the
///   current incarnation; an `Unproven` row is never promoted.
///
/// Judged under the permit (`synced_row_incarnation`), for the hit row:
///
/// | shared vs the worker row | action |
/// |---|---|
/// | proven current: same NAT, shared id non-zero and equal | promote the worker row (its last-seen, TCP state and counters are kept) |
/// | `Unproven`: same NAT, shared id 0 (fold 3) | never promote; TERMINAL; the seed is suppressed (fold 4: a cached decision would outlive a queued same-NAT replacement); worker and shared rows unchanged |
/// | `Superseded` (NAT, or the non-zero id, differs) | skip; the seed is suppressed |
/// | absent, `SharedLocal`, stale-replay fenced | skip |
///
/// and for a reverse hit's forward F (`reverse_hit_forward_partner`): F proven
/// current is promoted with R; F `Unproven` (shared F id 0, F present here or
/// not) promotes NOTHING, R included, and leaves the pair as it is; F ABSENT
/// here while shared F is current (non-zero id), peer-synced and locally owned
/// (its `UpsertSynced` still queued, Codex cycle-2 P1) is materialized from
/// shared, then promoted with R, and a refused materialize promotes nothing
/// (`PartnerRefused`, r24 P3-1); in a split RG (F's owner RG not active here),
/// or with F absent, superseded or already local in shared, only R is
/// promoted. No row flips until every R and F check has passed. A materialize
/// followed by a failed check or a declined flip leaves a consistent synced
/// replica of current shared content, never a half-promoted one.
///
/// [`SyncedPromotion::suppresses_flow_cache_seed`] says which outcomes keep
/// the packet out of the flow cache, and why.
///
/// #18552 (B1): the import and peer-delete gates read only the FORWARD row, so
/// a reverse hit also promotes its forward F with R, under the same permit,
/// when F is ours and current ([`reverse_hit_forward_partner`]); otherwise R is
/// promoted alone. In a split RG (F's owner RG not active here) F's owner,
/// which holds the source-NAT allocation, stays authoritative for the pair, so
/// its imports and deletes of F apply. A forward hit never promotes its reverse.
///
/// The compatibility wrapper keeps the pre-#1346 13-argument shape for tests;
/// the production variant adds the two conntrack fds to invalidate only origin.
/// #19187: retain `peer_egress_ifindex` across promotion to `SharedPromote`
/// while the promoted row's stored resolution still diverges from it OR while
/// a materialized / un-reresolved row's live FIB lookup has not yet converged
/// onto `peer_egress_ifindex` (post-activation pre-FRR-relearn window); clear
/// it only once local FIB convergence is proven.
fn promoted_peer_egress_ifindex(
    sessions: &SessionTable,
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    current: Option<std::num::NonZeroI32>,
    was_materialized: bool,
    forwarding_gen: ForwardingGenerationStamp,
) -> Option<std::num::NonZeroI32> {
    let peer = current?;
    if peer.get() != decision.resolution.egress_ifindex {
        return Some(peer);
    }
    if !was_materialized
        && forwarding_gen.valid
        && !sessions.forwarding_resolution_is_stale(forwarding_gen)
    {
        return None;
    }
    if super::live_fib_converged_to_peer_egress(forwarding, key, decision, peer.get()) {
        None
    } else {
        Some(peer)
    }
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn promote_synced_session_with_conntrack(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
    origin: SessionOrigin,
    fabric_ingress: bool,
    protocol: u8,
    tcp_flags: u8,
    ack: Option<u32>,
    worker_id: u32,
) -> (SessionMetadata, SyncedPromotion) {
    let is_worker_local_reearn = origin == SessionOrigin::WorkerLocalImport;
    if (!origin.is_promotable_synced() && !is_worker_local_reearn)
        || decision.resolution.disposition != ForwardingDisposition::ForwardCandidate
    {
        return (metadata, SyncedPromotion::NotAttempted);
    }
    // #19030: fast-path exit for steady-state `WorkerLocalImport` replicas.
    // When no unowned post-respawn local rows exist (`count == 0`), this is a
    // single atomic Acquire load with zero locks and zero tuple-gate traffic.
    if is_worker_local_reearn
        && !shared
            .owner_rg_indexes
            .unowned_local_authority
            .contains_fast(key)
    {
        return (metadata, SyncedPromotion::NotAttempted);
    }
    let effective_owner_rg_id = if metadata.owner_rg_id > 0 {
        metadata.owner_rg_id
    } else {
        owner_rg_for_resolution(forwarding, decision.resolution)
    };
    // #19030/#19065: a non-forwarding node / standby RG must NEVER re-earn
    // local authority on a `WorkerLocalImport` hit.
    if is_worker_local_reearn
        && !node_forwards_session_rg(ha_state, effective_owner_rg_id, shared.tick.secs)
    {
        return (metadata, SyncedPromotion::NotAttempted);
    }

    let mut promoted = metadata;
    if promoted.owner_rg_id <= 0 {
        promoted.owner_rg_id = effective_owner_rg_id;
    }
    if fabric_ingress {
        promoted.fabric_ingress = true;
    }
    // #10612 (M4): fence stale replays before anything changes. A row that
    // lingered through an unvalidated purge (purge no-op) must not be flipped
    // or published to shared/BPF/peer after its zones vanished. #18552 (review
    // r24 P2-1(b)): this used to run after the flip and return with the worker
    // row `SharedPromote` and the shared row still peer-synced. The fence reads
    // only the promoted metadata and the zone set, so it needs no permit.
    if crate::afxdp::session_glue::synced_entry_is_stale_replay(
        SessionOrigin::SharedPromote,
        &promoted,
        forwarding,
    ) {
        crate::afxdp::session_glue::note_stale_replay_fence_drop();
        return (promoted, SyncedPromotion::StaleReplayFenced);
    }
    // #18552: hold the install permit from before the flip until the shared
    // publish and the sibling fan-out are done. An import's tuple lease then
    // either refuses this promotion or waits for it and re-reads a shared row
    // that is already `SharedPromote`, which its #9678 gate stops. Never
    // blocks: a refusal changes nothing and the next resolved hit retries.
    // `companion_key` is the other half of the pair: the reply tuple for a
    // forward hit, the forward tuple for a reverse hit.
    let companion_key = reverse_session_key(key, decision.nat);
    let gate = crate::afxdp::bpf_map::global_tuple_gate();
    // Review r24 P3-1: refuse without allocating while a holder lasts.
    // #19149: count permit-refusal deferrals (never log per packet).
    if gate.install_claim_would_refuse(&[key, &companion_key]) {
        note_synced_promotion_deferred_permit();
        return (promoted, SyncedPromotion::Deferred);
    }
    let Ok(install_permits) = gate.try_acquire_installs([key.clone(), companion_key.clone()])
    else {
        note_synced_promotion_deferred_permit();
        return (promoted, SyncedPromotion::Deferred);
    };
    // #18552 (review F2): an import or delete that completed BEFORE the permit
    // was taken has already rewritten shared authority and queued this
    // worker's repair. The worker row is then a superseded (or deleted)
    // incarnation, and promoting it would overwrite the current shared row and
    // make the queued repair be refused as a local-ownership clobber. Promote
    // only the incarnation shared still names.
    //
    // #18552 cycle 2 (Codex P2) and fold 3 (the user's decision): a zero
    // shared id proves nothing, and an `Unproven` row is never promoted. It
    // stays peer-synced and keeps forwarding on the synced path. A row shared
    // proves current (non-zero id, same NAT) is promoted and keeps its
    // worker-local last-seen, TCP state and counters.
    let incarnation = if is_worker_local_reearn {
        verify_reearn_row_incarnation(sessions, shared.sessions, shared.owner_rg_indexes, key)
    } else {
        synced_row_incarnation(sessions, shared.sessions, key)
    };
    if incarnation != SyncedRowIncarnation::Current {
        // #19046 / #18792 Phase 2: a sibling already promoted this incarnation
        // to `SharedPromote` in `shared_sessions` (no eager `UpsertSynced` fan-out).
        // Convert this worker's local cluster-synced copy in place to
        // `WorkerLocalImport` under the held `install_permits` so subsequent
        // closes here remain eligible for HA Update & shared close publication,
        // and attach to the shared live-served clock immediately.
        if incarnation == SyncedRowIncarnation::SharedLocal {
            // #18714: if a forward hit with a valid live forwarding egress
            // encounters a `SharedLocal` incarnation whose shared forward row
            // still carries a non-forwarding resolution, heal
            // `shared_sessions[key]` in place under the already-held
            // `install_permits` so sibling reverse workers immediately observe
            // the live egress. Guard strictly against mutating peer-synced
            // rows, `LocalDelivery`, split-RG peer-owned `FabricRedirect`s,
            // connected-destination gateway fallbacks, and egress-zone drift.
            if !promoted.is_reverse
                && decision.resolution.tunnel_endpoint_id == 0
                && resolution_is_forwarding_egress(forwarding, decision.resolution)
                && !super::is_peer_owned_connected_gateway_fallback(
                    forwarding,
                    ha_state,
                    shared.tick.secs,
                    key,
                    decision,
                )
                && let Some((local_session_id, local_nat)) = sessions.ct_slice_emit_identity_for(key)
            {
                let resolved_rg = owner_rg_for_resolution(forwarding, decision.resolution);
                let resolved_zone = forwarding
                    .egress
                    .get(&decision.resolution.egress_ifindex)
                    .map(|egress| egress.zone_id)
                    .unwrap_or(0);
                shared.sessions.with_entry_mut(key, |slot| {
                    if let Some(cur) = slot
                        && !cur.metadata.is_reverse
                        && !cur.origin.is_peer_synced()
                        && same_synced_incarnation(local_nat, local_session_id, cur)
                        && cur.decision.resolution.disposition
                            != ForwardingDisposition::LocalDelivery
                        && !resolution_is_forwarding_egress(forwarding, cur.decision.resolution)
                        && (cur.metadata.owner_rg_id <= 0
                            || (owner_rg_is_locally_active(
                                ha_state,
                                cur.metadata.owner_rg_id,
                                shared.tick.secs,
                            ) && resolved_rg == cur.metadata.owner_rg_id))
                        && (cur.metadata.egress_zone == 0
                            || (resolved_zone != 0 && resolved_zone == cur.metadata.egress_zone))
                    {
                        cur.decision.resolution = decision.resolution;
                    }
                });
            }
            sessions.convert_cluster_synced_to_worker_local_import(key);
            if synced_row_incarnation(sessions, shared.sessions, &companion_key)
                == SyncedRowIncarnation::SharedLocal
            {
                sessions.convert_cluster_synced_to_worker_local_import(&companion_key);
            }
            sessions.ensure_live_served_registry(Arc::clone(
                &shared.owner_rg_indexes.live_served_clocks,
            ));
            sessions.ensure_shared_counter_registry(Arc::clone(
                &shared.owner_rg_indexes.session_counters,
            ));
            sessions.attach_live_served_from_registry(key);
            sessions.attach_live_served_from_registry(&companion_key);
        }
        return (promoted, SyncedPromotion::NotCurrent(incarnation));
    }
    // #18552 (B1): a reverse hit promotes its forward F too, when F is ours
    // and current. Decided here, with every R check, before ANY flip; when F
    // does not qualify, R is promoted alone. Cycle 2: F absent here but
    // current in shared is materialized under this same permit. Fold 3: a
    // zero-id F, or a refused materialize of F, promotes nothing: R alone
    // would leave nothing to retry F (`reverse_hit_forward_partner`).
    let forward_partner = match reverse_hit_forward_partner(
        sessions,
        shared.sessions,
        shared.owner_rg_indexes,
        forwarding,
        ha_state,
        shared.tick,
        key,
        &promoted,
        &companion_key,
        worker_id,
        &install_permits,
    ) {
        ForwardPartner::Alone => None,
        ForwardPartner::Pair(
            forward_decision,
            forward_metadata,
            forward_entry,
            forward_is_reearn,
        ) => Some((
            forward_decision,
            forward_metadata,
            forward_entry,
            forward_is_reearn,
        )),
        ForwardPartner::Skip(outcome) => return (promoted, outcome),
    };
    let established_wire = crate::session::TcpHandshakeState::Established.to_wire();
    let handshake_before = sessions.handshake_state_wire_for(key);
    // #13939/#17092: `promote_synced_with_origin` strips any FIN/RST; the
    // Owner-only `Defer::None` replay (`apply_deferred_owner_hit`) after the
    // authority verdict re-applies the close and propagates it. That holds for
    // a local hit (`authority_deferred` from the lookup) and, since #19175, for
    // a row this packet materialized from shared: the materialize installed it
    // without the packet's FIN/RST and set `authority_deferred`
    // (`apply_deferred_shared_materialization`). Before #19175 the install
    // stamped the close itself and nothing replayed it, so the strip here was
    // moot and the close never reached the companion or the HA peer.
    let orig_peer_egress_ifindex = promoted.peer_egress_ifindex;
    let hit_forwarding_gen = sessions
        .entry_with_origin_and_forwarding_generation(key)
        .map(|(_, _, _, gen_stamp)| gen_stamp)
        .unwrap_or_default();
    // #19187: clear peer-reported egress provenance on promotion to
    // `SharedPromote` only once local FIB convergence is proven; preserve
    // while diverging or un-converged, and restore on `FlipDeclined`.
    promoted.peer_egress_ifindex = promoted_peer_egress_ifindex(
        sessions,
        forwarding,
        key,
        decision,
        orig_peer_egress_ifindex,
        false,
        hit_forwarding_gen,
    );
    if !sessions.promote_synced_with_origin(SessionUpdate {
        key,
        decision,
        metadata: promoted.clone(),
        origin: SessionOrigin::SharedPromote,
        now_ns: shared.tick.ns,
        protocol,
        tcp_flags,
        ack,
    }) {
        promoted.peer_egress_ifindex = orig_peer_egress_ifindex;
        return (promoted, SyncedPromotion::FlipDeclined);
    }
    // #17058: build from the live row via the one shared construction,
    // then apply the promote overrides (origin, promoted metadata,
    // decision, protocol and the packet's tcp_flags). Every other
    // wire field (session_id, close/handshake state, counters,
    // PPTP pair, lease hold, SNAT provenance, leak incarnation) is
    // the live value `synced_entry_for` read in one lookup.
    // `synced_entry_for` leaves sibling recency empty; the shared
    // same-incarnation publish merge preserves the serving sibling's stamp.
    // #18552: read right after the flip, before any BPF write. The flip just
    // refreshed this row in place and an in-place refresh never removes a row,
    // so `None` cannot follow a flip that applied; were it to, there would be
    // no row left in `SharedPromote` and nothing published.
    let Some(mut promoted_entry) = sessions.synced_entry_for(key) else {
        return (promoted, SyncedPromotion::FlipDeclined);
    };
    promoted_entry.decision = decision;
    promoted_entry.metadata = promoted.clone();
    promoted_entry.origin = SessionOrigin::SharedPromote;
    promoted_entry.protocol = protocol;
    promoted_entry.last_activity_ns = promoted_entry.last_activity_ns.max(shared.tick.ns);
    promoted_entry.materialized_workers |= 1u128.checked_shl(worker_id).unwrap_or(0);
    // #19175 fold 2 (M3): `promote_synced_with_origin` already stripped FIN/RST
    // from the local row (the Owner replay applies the close after promotion).
    // Strip them from the pre-replay published/replicated row too so sibling
    // `UpsertSynced` replicas never stamp a close before replay or on a drop.
    promoted_entry.tcp_flags = if protocol == PROTO_TCP {
        tcp_flags & !(crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_RST)
    } else {
        tcp_flags
    };
    // #18552 (B1): flip F after R's entry is read, so no early return can
    // leave F flipped. The flip carries no TCP flags or ack: the packet belongs
    // to R, so F's TCP state is untouched (its last-seen is refreshed: a live
    // reply is evidence the flow is alive). F keeps its own stored decision and
    // metadata. A flip that does not apply leaves R promoted alone.
    let forward_partner = forward_partner.filter(|(forward_decision, forward_metadata, _, _)| {
        sessions.promote_synced_with_origin(SessionUpdate {
            key: &companion_key,
            decision: *forward_decision,
            metadata: forward_metadata.clone(),
            origin: SessionOrigin::SharedPromote,
            now_ns: shared.tick.ns,
            protocol: companion_key.protocol,
            tcp_flags: 0,
            ack: None,
        })
    });
    #[cfg(test)]
    run_promote_after_flip_hook();
    // The helper's promotion flips a peer-synced row to local ownership.
    // Clear only the origin bit in the conntrack mirror; counters,
    // timestamps, NAT state, and creation time remain untouched.
    // #18552: the `_under_permit` RMW, because the gated variant needs an
    // Idle tuple and would decline under this promotion's own permit.
    crate::afxdp::bpf_map::update_session_cluster_synced_origin_under_permit(
        shared.conntrack.v4,
        shared.conntrack.v6,
        key,
        false,
        &install_permits,
    );
    // #1789: count a failed shared-promote publish (shim would miss the
    // key -> NO_SESSION degraded path for the promoted flow).
    if publish_session_map_entry_for_session(
        session_map,
        key,
        decision,
        &promoted,
        forwarding.has_routing_domains,
        forwarding.has_multiple_zones,
    )
    .is_err()
    {
        crate::afxdp::bpf_map::SESSION_PUBLISH_ERRORS_SHARED
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    // #18552 (B1): the same legs for F: the origin bit (the permits fence F as
    // the pair's companion key) and its steering row.
    if let Some((forward_decision, forward_metadata, _, _)) = forward_partner.as_ref() {
        crate::afxdp::bpf_map::update_session_cluster_synced_origin_under_permit(
            shared.conntrack.v4,
            shared.conntrack.v6,
            &companion_key,
            false,
            &install_permits,
        );
        if publish_session_map_entry_for_session(
            session_map,
            &companion_key,
            *forward_decision,
            forward_metadata,
            forwarding.has_routing_domains,
            forwarding.has_multiple_zones,
        )
        .is_err()
        {
            crate::afxdp::bpf_map::SESSION_PUBLISH_ERRORS_SHARED
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    // #18530 / #19372: if promotion itself advanced a pending TCP handshake
    // (`Opening -> HandshakePending` or `-> Established`, before the deferred
    // Owner replay runs), refresh the canonical forward conntrack row state
    // (and timeout on Established completion) on this one-shot edge, under the
    // held #18552 install permits (covering both `key` and `companion_key`).
    let handshake_after = sessions.handshake_state_wire_for(key);
    if handshake_before != 0 && handshake_after != handshake_before {
        let forward_key = if promoted.is_reverse {
            companion_key.clone()
        } else {
            key.clone()
        };
        let timeout_secs = if handshake_after == established_wire {
            match sessions.timeout_secs_for(&forward_key) {
                0 => sessions.timeout_secs_for(key),
                secs => secs,
            }
        } else {
            0
        };
        let state = match sessions.conntrack_state_for(&forward_key) {
            crate::afxdp::bpf_map::SESS_STATE_NONE => sessions.conntrack_state_for(key),
            state => state,
        };
        crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout_and_state_under_permit(
            shared.conntrack.v4,
            shared.conntrack.v6,
            &forward_key,
            timeout_secs,
            state,
            &install_permits,
        );
    }
    if is_worker_local_reearn {
        reserve_reearned_forward_nat_for_worker(
            forwarding,
            key,
            decision,
            &promoted,
            promoted_entry.source_nat_static,
            shared.tick.ns,
            worker_id,
        );
    }
    if let Some((forward_decision, forward_metadata, forward_entry, true)) =
        forward_partner.as_ref()
    {
        reserve_reearned_forward_nat_for_worker(
            forwarding,
            &companion_key,
            *forward_decision,
            forward_metadata,
            forward_entry.source_nat_static,
            shared.tick.ns,
            worker_id,
        );
    }
    publish_shared_session(
        shared.sessions,
        shared.nat_sessions,
        shared.forward_wire_sessions,
        shared.owner_rg_indexes,
        &promoted_entry,
    );
    if let Some((_, _, mut forward_entry, _)) = forward_partner.as_ref().cloned() {
        forward_entry.last_activity_ns = forward_entry.last_activity_ns.max(shared.tick.ns);
        forward_entry.materialized_workers |= 1u128.checked_shl(worker_id).unwrap_or(0);
        publish_shared_session(
            shared.sessions,
            shared.nat_sessions,
            shared.forward_wire_sessions,
            shared.owner_rg_indexes,
            &forward_entry,
        );
    }
    // #19046: `publish_shared_session` just registered the `SharedPromote`
    // incarnation's live-served clock; bind this worker's promoted row(s) to it.
    sessions.ensure_live_served_registry(Arc::clone(&shared.owner_rg_indexes.live_served_clocks));
    sessions.ensure_shared_counter_registry(Arc::clone(&shared.owner_rg_indexes.session_counters));
    sessions.attach_live_served_from_registry(key);
    sessions.attach_live_served_from_registry(&companion_key);
    #[cfg(test)]
    run_promote_before_fanout_hook();
    // #18792 Phase 2: promoted rows (and optional forward partner) are published
    // to `ShardedSharedSessions` above; no eager sibling `UpsertSynced` fan-out.
    // #18552: released only after the shared publish completes.
    drop(install_permits);
    (promoted, SyncedPromotion::Promoted)
}

pub(in crate::afxdp) fn maybe_promote_synced_session(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
    origin: SessionOrigin,
    fabric_ingress: bool,
    protocol: u8,
    tcp_flags: u8,
    verdict: SessionHitVerdict,
) -> SessionMetadata {
    if verdict != SessionHitVerdict::Owner {
        return metadata;
    }
    // No-conntrack leg: force `-1, -1` so a caller that grafted real
    // fds onto the bundle cannot leak them into this entry point.
    let shared = shared.with_conntrack_tick(ConntrackFds { v4: -1, v6: -1 }, shared.tick);
    // No HA view on this test-only compatibility leg: no forward partner is
    // ever "ours", so a reverse hit promotes its companion alone, as before
    // #18552 (B1). Production enters through the `_with_conntrack` variant.
    let no_ha_view = BTreeMap::new();
    promote_synced_session_with_conntrack(
        sessions,
        session_map,
        shared,
        forwarding,
        &no_ha_view,
        key,
        decision,
        metadata,
        origin,
        fabric_ingress,
        protocol,
        tcp_flags,
        None,
        0,
    )
    .0
}
/// #19226: apply only the pre-gate Owner effects (translated peer-synced purge
/// and clean shared-hit materialization). Deferred synced promotion
/// (`resolved.deferred_synced_promotion`) is deliberately left untouched so the
/// poll path executes it strictly AFTER every terminal drop gate (input filter,
/// PBR, policy/SNAT revocation, host-inbound, lo0, junos-host, TTL=1, and
/// egress output filter / CoS policer).
#[expect(
    clippy::too_many_arguments,
    reason = "#19226: splits pre-gate purge/materialize from post-gate promotion"
)]
pub(in crate::afxdp) fn apply_deferred_synced_pre_gate_effects(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    tcp_flags: u8,
    worker_id: u32,
    verdict: SessionHitVerdict,
    resolved: &mut ResolvedFlowSessionDecision,
    evicted_keys: &mut Vec<SessionKey>,
) {
    if verdict != SessionHitVerdict::Owner {
        return;
    }
    apply_deferred_synced_purge(
        sessions,
        session_map,
        shared,
        forwarding,
        worker_id,
        verdict,
        resolved,
        evicted_keys,
    );

    super::apply_deferred_shared_materialization(
        sessions,
        shared.sessions,
        forwarding,
        shared.tick.ns,
        tcp_flags,
        worker_id,
        verdict,
        resolved,
    );
}

/// #19226: execute a previously deferred synced-session promotion strictly
/// after the packet cleared every terminal drop gate. Returns the promoted
/// metadata and whether the promotion outcome suppresses flow-cache seeding
/// (`#18552`).
#[expect(
    clippy::too_many_arguments,
    reason = "#19226: post-gate synced promotion commit"
)]
pub(in crate::afxdp) fn apply_deferred_synced_promotion(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    worker_id: u32,
    promotion: crate::afxdp::shared_ops::DeferredSyncedPromotion,
) -> (SessionMetadata, bool) {
    // The deferred promotion carries its own install tick; graft it
    // so the promote leg stamps the install time, not the purge's.
    let shared = shared.with_conntrack_tick(shared.conntrack, Tick::from_ns(promotion.now_ns));
    let (metadata, outcome) = promote_synced_session_with_conntrack(
        sessions,
        session_map,
        shared,
        forwarding,
        ha_state,
        &promotion.key,
        promotion.decision,
        promotion.metadata,
        promotion.origin,
        promotion.fabric_ingress,
        promotion.protocol,
        promotion.tcp_flags,
        promotion.ack,
        worker_id,
    );
    (metadata, outcome.suppresses_flow_cache_seed())
}

/// Evaluate the session-hit verdict before applying any deferred synced
/// materialization, purge, or promotion. Foreign and unresolved packets leave
/// the decision, metadata, shared maps, and local session state untouched.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "#19226: production poll path splits pre-gate effects and post-gate promotion; direct glue tests still exercise this combined entry point"
    )
)]
pub(in crate::afxdp) fn maybe_promote_synced_session_with_conntrack(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    // #18552 (B1): the HA view this packet's resolve and verdict used; it
    // decides whether a reverse hit's forward partner is locally owned.
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    tcp_flags: u8,
    worker_id: u32,
    verdict: SessionHitVerdict,
    resolved: &mut ResolvedFlowSessionDecision,
    evicted_keys: &mut Vec<SessionKey>,
) {
    if verdict != SessionHitVerdict::Owner {
        return;
    }
    apply_deferred_synced_pre_gate_effects(
        sessions,
        session_map,
        shared,
        forwarding,
        tcp_flags,
        worker_id,
        verdict,
        resolved,
        evicted_keys,
    );

    let Some(promotion) = resolved.deferred_synced_promotion.take() else {
        return;
    };
    let (metadata, suppresses_seed) = apply_deferred_synced_promotion(
        sessions,
        session_map,
        shared,
        forwarding,
        ha_state,
        worker_id,
        promotion,
    );
    resolved.metadata = metadata;
    // #18552 (review F1): the poll site keeps this packet out of the flow
    // cache, so a deferred promotion is retried by the next resolved hit.
    resolved.promotion_deferred = suppresses_seed;
}


/// Purge a translated peer-synced hit: drop the entry from the shared
/// maps, delete the kernel session-map entry, remove the local session-table
/// entry, AND return the source-NAT / NAT64 pool reservation this forward
/// session reserved at install. Used when the local node is not the active
/// owner of a translated forward session — leaving the hit live would route
/// traffic to the wrong node.
///
/// #5295: the purged entry is a peer-synced FORWARD translated session
/// (the guard below rejects reverse/non-translated keys), so at install
/// `handle_upsert_synced` reserved its translated `(pool_addr, port)` in
/// THIS node's local allocator via `reserve_synced_source_nat_allocation`
/// / `reserve_synced_nat64_allocation`. Tearing the session down without
/// the matching release LEAKED that reservation — every alias-owned
/// transient purge burned a pool port, exhausting the standby's source-NAT
/// / NAT64 pool under sustained HA churn. Mirror the `handle_delete_synced`
/// (and `delete_terminal_filtered_session`) teardown: release under the
/// same `metadata.is_reverse` ownership guard so a reverse/alias entry (or
/// a non-pool / non-reserved session) frees nothing and a double-free is
/// impossible — `release_flow` is a no-op when the flow was never tracked.
///
/// #13674 (D11-08): this purge also owns the remaining teardown legs its
/// sibling purges (`purge_one_install_table_key`) run. It must (a) delete
/// the BPF conntrack mirror — the plain
/// `delete_session_map_entry_for_removed_session` hardcodes `-1,-1`
/// conntrack fds, leaving a stale kernel row the next packet would hit;
/// (b) fan `DeleteSynced` to sibling workers only if the shared session
/// captured by the lookup still has the same identity, so a replacement
/// under the key cannot be revoked by this stale hit; and (c) push the key
/// into `evicted_keys` so the worker invalidates flow-cache slots on every
/// binding. Sibling workers evict through their delete-sync teardown.
///
/// `key` identifies the stored session and is the tuple tested by the
/// translated-forward guard. `forwarding`, `now_ns`, and `worker_id` scope
/// the local NAT reservation release.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp::session_glue) fn purge_translated_synced_hit_with_context(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    shared_identity: Option<(u64, u64)>,
    forwarding: &ForwardingState,
    // #6211 F2: THIS worker's id. This purge tears down a PEER-SYNCED forward
    // session, whose reservation every worker holds, so it must drop only this
    // worker's bit.
    worker_id: u32,
    evicted_keys: &mut Vec<SessionKey>,
) -> bool {
    if !origin.is_peer_synced() || !is_translated_forward_session_key(key, decision, metadata) {
        return false;
    }
    let removed = if let Some((shared_session_id, generation)) = shared_identity {
        remove_shared_session_if(
            shared.sessions,
            shared.nat_sessions,
            shared.forward_wire_sessions,
            shared.owner_rg_indexes,
            key,
            |entry| entry.session_id == shared_session_id && entry.generation == generation,
        )
    } else {
        SharedRemoval::Absent
    };
    let session_id = sessions.session_id_for(key);
    let delete_result =
        delete_session_map_entry_for_removed_session_with_origin_and_id(
            session_map,
            key,
            decision,
            metadata,
            origin,
            shared.conntrack.v4,
            shared.conntrack.v6,
            session_id,
        );
    if delete_result == crate::afxdp::bpf_map::ConntrackDeleteResult::GateBusy {
        sessions.defer_conntrack_delete(crate::session::DeferredConntrackDelete {
            key: key.clone(),
            session_id,
        });
    }
    let persistent_hold_16615 = sessions.take_persistent_lease_hold(key);
    sessions.delete(key);
    shared.sessions.clear_materialized_worker_for_incarnation(key, worker_id, session_id);
    evicted_keys.push(key.clone());
    if let (SharedRemoval::Removed(removed_entry), Some((session_id, _))) =
        (removed, shared_identity)
    {
        // #18792: release `NatHolder::SharedAuthority` (+ imported persistent hold)
        // when this purge authoritatively removed the shared forward row.
        if !removed_entry.metadata.is_reverse
            && !crate::session::is_forward_wire_alias(&removed_entry.key, removed_entry.decision.nat)
        {
            crate::nat::release_synced_source_nat_allocation_shared_authority_with_hold(
                &forwarding.iface_nat_allocators,
                &forwarding.source_nat_rules,
                &removed_entry.key,
                removed_entry.decision.nat,
                removed_entry.metadata.is_reverse,
                shared.tick.ns,
                removed_entry.persistent_lease_hold,
            );
            crate::nat64::release_synced_nat64_allocation_shared_authority(
                &forwarding.nat64,
                &removed_entry.key,
                removed_entry.decision.nat,
                removed_entry.metadata.is_reverse,
                shared.tick.ns,
            );
        }
        replicate_session_delete_conditional(
            shared.peer_worker_commands,
            shared.worker_commands_by_id,
            forwarding,
            key,
            decision.nat,
            metadata.is_reverse,
            shared.tick.ns,
            session_id,
            None,
            0,
        );
    }
    // #5295: return the pool reservation to the local allocator, exactly as
    // `handle_delete_synced` does on the delete-sync teardown. `is_reverse` is
    // the ownership guard (a reverse entry owns no source-NAT/NAT64 reservation);
    // both calls are a no-op for a non-pool / non-reserved session.
    crate::nat::release_source_nat_allocation_for_worker_with_hold(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        key,
        decision.nat,
        metadata.is_reverse,
        shared.tick.ns,
        worker_id,
        persistent_hold_16615,
    );
    crate::nat64::release_nat64_allocation_for_worker(
        &forwarding.nat64,
        key,
        decision.nat,
        metadata.is_reverse,
        shared.tick.ns,
        worker_id,
    );
    true
}
/// Backwards-compatible internal wrapper for tests and callers that have no
/// conntrack fds, sibling command queues, or flow-cache invalidation owner.
#[cfg(test)]
pub(in crate::afxdp::session_glue) fn purge_translated_synced_hit(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    forwarding: &ForwardingState,
    worker_id: u32,
) {
    let mut evicted_keys = Vec::new();
    purge_translated_synced_hit_with_context(
        sessions,
        session_map,
        shared,
        key,
        decision,
        metadata,
        origin,
        None,
        forwarding,
        worker_id,
        &mut evicted_keys,
    );
}
fn apply_deferred_synced_purge(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    worker_id: u32,
    verdict: SessionHitVerdict,
    resolved: &mut ResolvedFlowSessionDecision,
    evicted_keys: &mut Vec<SessionKey>,
) {
    if verdict != SessionHitVerdict::Owner {
        return;
    }
    let Some(purge) = resolved.deferred_synced_purge.take() else {
        return;
    };
    purge_translated_synced_hit_with_context(
        sessions,
        session_map,
        shared,
        &purge.key,
        purge.decision,
        &purge.metadata,
        purge.origin,
        purge.shared_identity,
        forwarding,
        worker_id,
        evicted_keys,
    );
}
