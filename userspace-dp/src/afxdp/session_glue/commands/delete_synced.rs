use super::super::*;
use crate::afxdp::DeferredRedirectDelete;
/// #17073: the caller contract of [`handle_delete_synced_with_guard`],
/// encoded once here instead of as positional bools at every call site.
/// The five real modes are exhaustive: `PeerSync`, `LocalSiblingFanout`,
/// `LocalClear`, `PolicyBatch`, and `#19047`'s `LocalCloseRetirement`.
/// Each variant carries its peer-owner guard, close reason, NAT-release
/// policy, and mirror timing together, so they can never be recombined
/// incorrectly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::afxdp::session_glue) enum DeleteOrigin {
    /// Peer-sync delete (`WorkerCommand::DeleteSynced` and its scoped
    /// conditional twin): enforce the peer-owner guard, remove the
    /// BPF mirror immediately, and emit no harvested close (the
    /// peer's local owner emits the one logical close).
    PeerSync,
    /// #19321: same-node sibling fan-out (`WorkerCommand::DeleteLocalSibling`,
    /// `WorkerCommand::DeleteLocalSiblingConditional`, and
    /// `WorkerCommand::DeleteSyncedIfTableUnknown`). Originated by a local
    /// worker on THIS node retiring a session, so the #9048 peer-owner guard
    /// does not apply (even sibling `SharedPromote` copies must be torn down),
    /// removes the BPF mirror immediately, releases this worker's NAT holder
    /// bits, invalidates flow-cache slots via `deleted_keys`, and emits no
    /// harvested close (the closing worker emits the one logical close).
    LocalSiblingFanout,
    /// Local clear (`WorkerCommand::DeleteLocalControl`): no peer-owner
    /// guard, remove the BPF mirror immediately, and emit one
    /// harvested close with reason CLEAR.
    LocalClear,
    /// Policy batch (`handle_remove_policy_item` under the abort
    /// fence): no peer-owner guard, defer every BPF redirect delete
    /// to the coordinator's phase 2 (no BPF under the fence), and
    /// emit one harvested close with reason POLICY_DELETE. The
    /// deferred-intent accumulator is passed alongside this variant,
    /// never as a bare `&mut Vec` next to positional bools.
    PolicyBatch,
    /// #19047 local close retirement: retiring a same-`session_id`
    /// local row that re-materialized on THIS worker while its own
    /// Close waited across an RX poll (parked behind a held tuple
    /// permit, left in the ring by a parking-budget exit, or in a
    /// deferred #10309 overflow suffix). No peer-owner guard (this
    /// worker is the local closer, so even a `SharedPromote` row of
    /// the same session id must go), remove BPF steering claims
    /// immediately, and emit no harvested close (the retiring Close
    /// itself is the one logical close). `release_nat` is `true` only
    /// when the retiring Close still owned shared authority
    /// (`teardown_ok`); when `false`, ordinary SNAT/NAT64 worker-bit
    /// release is skipped so a replacement incarnation's live
    /// reservation is never dropped, while any explicitly recorded
    /// persistent lease hold is still released.
    LocalCloseRetirement { release_nat: bool },
}

impl DeleteOrigin {
    /// Whether the peer-owner guard refuses a delete that would tear
    /// down a live locally-owned session (#9048). Only peer-sync
    /// deletes enforce it; locally initiated clears, policy removals,
    /// and local close retirements act on this node's own authority.
    pub(super) fn enforces_peer_owner(self) -> bool {
        matches!(self, Self::PeerSync)
    }

    /// `Some(reason)` when this origin emits one harvested close with
    /// that RT_FLOW close reason, `None` when it stays silent. The
    /// reason is a property of the origin, never of mirror timing:
    /// `LocalClear` is CLEAR and `PolicyBatch` is POLICY_DELETE by
    /// construction, independent of when the mirror rows are removed.
    pub(super) fn close_reason(self) -> Option<u8> {
        match self {
            Self::PeerSync | Self::LocalSiblingFanout | Self::LocalCloseRetirement { .. } => None,
            Self::LocalClear => Some(crate::event_stream::codec::RT_FLOW_CLOSE_REASON_CLEAR),
            Self::PolicyBatch => {
                Some(crate::event_stream::codec::RT_FLOW_CLOSE_REASON_POLICY_DELETE)
            }
        }
    }

    /// Whether the BPF mirror rows are removed immediately (`true`)
    /// or collected as deferred intents for the coordinator's phase 2
    /// (`false`, policy batch only — no BPF under the abort fence).
    pub(super) fn removes_mirror_immediately(self) -> bool {
        !matches!(self, Self::PolicyBatch)
    }
}

/// Apply one identity-conditional delete from a micro-batch envelope. The
/// session id is checked immediately before dispatching the ordinary teardown
/// so a queued policy delete cannot remove a tuple reincarnation that
/// replaced the captured row.
///
/// The check-then-teardown is atomic with respect to the table: this worker
/// is the table's sole mutator (single-threaded ownership — no other thread
/// can name these entries), and OS preemption mid-handler freezes the table
/// rather than interleaving foreign mutations, so the teardown removes
/// exactly what the check validated. Cross-worker / cross-attempt fencing is
/// the CALLER's job: the batch arm holds the report mutex (the abort fence)
/// across the cancel check and the whole per-item loop, so a coordinator
/// abort either lands before an item's check (the item then skips) or after
/// its teardown completed (its effects are final before the coordinator
/// returns).
///
/// The companion is removed ONLY on full key equality between the live
/// derivation (from the MATCHED forward's NAT — the coordinator cannot derive
/// it) and the captured companion: a mismatch preserves it (partial) rather
/// than deleting by an uncertain key, and an unexpected live companion
/// (capture expects none) refuses BEFORE any removal. Mirror (conntrack)
/// repair is deliberately NOT done here: only the coordinator, holding the
/// batch's Finalizing gate lease after every worker reports, can distinguish
/// "no survivor anywhere" (delete the bare row) from "a survivor on another
/// worker" (republish its value).
pub(in crate::afxdp::session_glue) fn handle_remove_policy_item(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    item: &crate::afxdp::PolicyDeleteItem,
    report: &mut crate::afxdp::PolicyDeleteBatchReport,
    index: usize,
    now_ns: u64,
    now_secs: u64,
    deleted_keys: &mut Vec<SessionKey>,
    worker_id: u32,
    deferred_redirects: &mut Vec<DeferredRedirectDelete>,
) -> bool {
    if item.session_id == 0 || sessions.session_id_for(&item.key) != item.session_id {
        return false;
    }
    // Validate the companion half BEFORE removing anything.
    let mut remove_companion: Option<SessionKey> = None;
    if !item.forward_only {
        let derived = sessions
            .probe_with_origin(&item.key)
            .map(|(lookup, _)| reverse_session_key(&item.key, lookup.decision.nat));
        match (&item.captured_companion, item.companion_session_id) {
            (None, 0) => {
                if let Some(companion) = derived.as_ref() {
                    if sessions.session_id_for(companion) != 0 {
                        report.refused[index] = true;
                        return false;
                    }
                }
            }
            (Some(captured), expected) if expected != 0 => match derived {
                Some(derived) if derived == *captured => {
                    // 0 is the unknown sentinel (never allocated to a live
                    // entry): an absent expected companion is already
                    // converged — the idle race won between READ and delete —
                    // not partial. Only a LIVE different incarnation preserves
                    // and reports.
                    match sessions.session_id_for(&derived) {
                        0 => {}
                        actual if actual == expected => {
                            remove_companion = Some(derived);
                        }
                        _ => {
                            report.partial[index] = true;
                        }
                    }
                }
                // Live derivation disagrees with the capture: preserve the
                // companion, remove the id-exact forward below, report
                // partial. Never delete by a key the capture did not name.
                _ => {
                    report.partial[index] = true;
                }
            },
            _ => {
                report.refused[index] = true;
                return false;
            }
        }
    }
    // Self-reversing tuple (forward and companion are the SAME key): the
    // forward call below removes it and collects its intent, so a second
    // call would find nothing and fall into the absent branch — which
    // issues BPF under the abort fence. Drop it: the forward intent's
    // execution releases a SUPERSET of that branch (derived rows plus every
    // row the holder holds for the owner, `release_entry`'s held arm), so
    // nothing — table or alias claims — is stranded.
    if remove_companion.as_ref().is_some_and(|companion| companion == &item.key) {
        remove_companion = None;
    }
    handle_delete_synced_with_guard(
        sessions,
        session_map,
        forwarding,
        ha_state,
        item.key.clone(),
        now_ns,
        now_secs,
        deleted_keys,
        worker_id,
        DeleteOrigin::PolicyBatch,
        &mut *deferred_redirects,
        0,
        None,
    );
    if let Some(companion) = remove_companion {
        // #14666: policy batch already validated companion identity above
        // (captured id matched live), so carry it as the expected id.
        handle_delete_synced_with_guard(
            sessions,
            session_map,
            forwarding,
            ha_state,
            companion,
            now_ns,
            now_secs,
            deleted_keys,
            worker_id,
            DeleteOrigin::PolicyBatch,
            &mut *deferred_redirects,
            item.companion_session_id,
            None,
        );
    }
    true
}

/// Apply `WorkerCommand::ProbePolicyBatch`: one table walk serving every
/// unfilled bare-tuple slot with its first same-bare-tuple entry as a
/// republish candidate. Read-only: no table, steering, or BPF mutation, so no
/// fence is needed. First reporter wins per slot; every survivor describes
/// the same live tuple, so any one republishes correctly (the same
/// arbitrariness as the shared path's `.find()` survivor pick).
pub(in crate::afxdp::session_glue) fn handle_probe_policy_tuples(
    sessions: &SessionTable,
    bares: &[SessionKey],
    found: &std::sync::Mutex<Vec<Option<SyncedSessionEntry>>>,
) {
    {
        let slots = found
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slots.iter().all(Option::is_some) {
            return;
        }
    }
    let wanted: std::collections::HashSet<&SessionKey> = bares.iter().collect();
    let mut hits: Vec<(usize, SyncedSessionEntry)> = Vec::new();
    sessions.iter_with_origin(|key, _decision, _metadata, _origin| {
        let mut key_bare = key.clone();
        key_bare.routing_domain = 0;
        key_bare.discriminator = Default::default();
        if !wanted.contains(&key_bare) {
            return;
        }
        let Some(index) = bares.iter().position(|bare| *bare == key_bare) else {
            return;
        };
        if hits.iter().any(|(filled, _)| *filled == index) {
            return;
        }
        let Some(entry) = sessions.synced_entry_for(key) else {
            return;
        };
        hits.push((index, entry));
    });
    if !hits.is_empty() {
        let mut slots = found
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (index, entry) in hits {
            if slots[index].is_none() {
                slots[index] = Some(entry);
            }
        }
    }
}

/// Apply `WorkerCommand::DeleteSynced`: drop the session and either
/// republish the kernel session-map alias (if the session table had
/// an entry to inspect) or just delete the live entry.
///
/// Lifted verbatim from `apply_worker_commands` at the
/// `WorkerCommand::DeleteSynced` match arm.
///
/// #6457: the deleted key is ALSO pushed onto `deleted_keys` so the worker
/// loop (which owns the per-binding flow caches `apply_worker_commands`
/// cannot see) invalidates every flow-cache slot backing it. The key is
/// recorded UNCONDITIONALLY — even when this worker's session table has no
/// entry (`delete_alias` is `None`): a stale cached `RewriteDescriptor`
/// outlives the table entry it was seeded from (that survival is exactly
/// the bug), so gating the record on the table lookup would leave the
/// stale permit in place. A superfluous record costs one no-op
/// `invalidate_slot` per binding (key+ifindex mismatch) — bounded by the
/// control-plane delete rate, never per-packet.
pub(in crate::afxdp::session_glue) fn handle_delete_synced(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    key: SessionKey,
    now_ns: u64,
    now_secs: u64,
    deleted_keys: &mut Vec<SessionKey>,
    worker_id: u32,
) {
    handle_delete_synced_with_guard(
        sessions,
        session_map,
        forwarding,
        ha_state,
        key,
        now_ns,
        now_secs,
        deleted_keys,
        worker_id,
        DeleteOrigin::PeerSync,
        &mut Vec::new(),
        0,
        None,
    );
}

/// #10512 scoped HA worker teardown: identity-conditional twin of
/// [`handle_delete_synced`] — the entry goes only when its live session
/// id still matches the captured one.
pub(in crate::afxdp::session_glue) fn handle_delete_synced_conditional(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    key: SessionKey,
    expected_id: u64,
    now_ns: u64,
    now_secs: u64,
    deleted_keys: &mut Vec<SessionKey>,
    worker_id: u32,
    companion: Option<SessionKey>,
    companion_expected_id: u64,
) {
    handle_delete_synced_with_guard(
        sessions,
        session_map,
        forwarding,
        ha_state,
        key,
        now_ns,
        now_secs,
        deleted_keys,
        worker_id,
        DeleteOrigin::PeerSync,
        &mut Vec::new(),
        expected_id,
        companion.map(|k| (k, companion_expected_id)),
    );
}

/// #19321: same-node sibling fan-out delete (`WorkerCommand::DeleteLocalSibling`
/// and `WorkerCommand::DeleteSyncedIfTableUnknown`). Tears down even a sibling
/// `SharedPromote` copy under an active RG without triggering the #9048
/// peer-owner guard, releases this worker's NAT holder bit, deletes BPF
/// steering immediately, records `deleted_keys` for flow-cache invalidation,
/// and stays silent (no harvested close).
pub(in crate::afxdp::session_glue) fn handle_delete_local_sibling(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    key: SessionKey,
    now_ns: u64,
    now_secs: u64,
    deleted_keys: &mut Vec<SessionKey>,
    worker_id: u32,
) {
    handle_delete_synced_with_guard(
        sessions,
        session_map,
        forwarding,
        ha_state,
        key,
        now_ns,
        now_secs,
        deleted_keys,
        worker_id,
        DeleteOrigin::LocalSiblingFanout,
        &mut Vec::new(),
        0,
        None,
    );
}

/// #19321: identity-conditional same-node sibling fan-out delete
/// (`WorkerCommand::DeleteLocalSiblingConditional`). Removes the sibling's
/// row (and matching companion) only when its live session id still matches,
/// using `DeleteOrigin::LocalSiblingFanout` so active `SharedPromote` sibling
/// copies are never refused by the #9048 peer-owner guard.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: mirrors handle_delete_synced_conditional signature"
)]
pub(in crate::afxdp::session_glue) fn handle_delete_local_sibling_conditional(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    key: SessionKey,
    expected_id: u64,
    now_ns: u64,
    now_secs: u64,
    deleted_keys: &mut Vec<SessionKey>,
    worker_id: u32,
    companion: Option<SessionKey>,
    companion_expected_id: u64,
) {
    handle_delete_synced_with_guard(
        sessions,
        session_map,
        forwarding,
        ha_state,
        key,
        now_ns,
        now_secs,
        deleted_keys,
        worker_id,
        DeleteOrigin::LocalSiblingFanout,
        &mut Vec::new(),
        expected_id,
        companion.map(|k| (k, companion_expected_id)),
    );
}

pub(in crate::afxdp::session_glue) fn handle_delete_local_sibling_command(
    ctx: &mut super::worker_command_dispatch::WorkerCommandDispatchContext<'_>,
    key: SessionKey,
) {
    handle_delete_local_sibling(
        ctx.sessions,
        ctx.session_map,
        ctx.forwarding,
        ctx.ha_state,
        key,
        ctx.now_ns,
        ctx.now_secs,
        ctx.deleted_synced_keys,
        ctx.worker_id,
    );
}

pub(in crate::afxdp::session_glue) fn handle_delete_local_sibling_conditional_command(
    ctx: &mut super::worker_command_dispatch::WorkerCommandDispatchContext<'_>,
    key: SessionKey,
    expected_id: u64,
    companion: Option<SessionKey>,
    companion_expected_id: u64,
) {
    handle_delete_local_sibling_conditional(
        ctx.sessions,
        ctx.session_map,
        ctx.forwarding,
        ctx.ha_state,
        key,
        expected_id,
        ctx.now_ns,
        ctx.now_secs,
        ctx.deleted_synced_keys,
        ctx.worker_id,
        companion,
        companion_expected_id,
    );
}

/// #19047: synchronously retire one same-`session_id` local row that
/// re-materialized on THIS worker while its own Close waited across an RX poll
/// (parked behind a held tuple permit, left in the ring by a parking-budget
/// exit, or in a deferred #10309 overflow suffix).
///
/// Called from `flush_session_deltas` on the closing worker's own thread
/// while the Close's tuple install permits are held and `&mut SessionTable` is
/// already borrowed — zero command-queue round-trip, zero queue-full drop
/// hazard, and zero heap allocation or clock read on the fast path when no
/// matching local row exists. `release_nat` must be `true` only when the
/// retiring Close still owned shared authority (`teardown_ok`); when `false`,
/// ordinary SNAT/NAT64 worker-bit release is skipped so a replacement
/// incarnation's live reservation is never dropped. Returns `true` iff a
/// matching local row was actually removed.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(in crate::afxdp) fn handle_delete_local_close_retirement_conditional(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    expected_id: u64,
    release_nat: bool,
    deleted_keys: &mut Vec<SessionKey>,
    worker_id: u32,
) -> bool {
    if expected_id == 0 || sessions.session_id_for(key) != expected_id {
        return false;
    }
    let now_ns = crate::afxdp::wg::counters::monotonic_now_ns();
    let empty_ha: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
    let mut deferred_redirects = Vec::new();
    handle_delete_synced_with_guard(
        sessions,
        session_map,
        forwarding,
        &empty_ha,
        key.clone(),
        now_ns,
        now_ns / 1_000_000_000,
        deleted_keys,
        worker_id,
        DeleteOrigin::LocalCloseRetirement { release_nat },
        &mut deferred_redirects,
        expected_id,
        None,
    );
    true
}

pub(in crate::afxdp::session_glue) fn handle_delete_synced_with_guard(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    key: SessionKey,
    now_ns: u64,
    now_secs: u64,
    deleted_keys: &mut Vec<SessionKey>,
    worker_id: u32,
    origin: DeleteOrigin,
    deferred_redirects: &mut Vec<DeferredRedirectDelete>,
    expected_id: u64,
    // #10512 scoped companion: torn down in this same handler after the
    // forward (never a standalone command — a declined forward must leave
    // it untouched). #14666/#15784: carries the companion incarnation
    // captured with the forward. On a scoped delete (`expected_id != 0`)
    // a live companion goes only when its id matches the captured one;
    // `companion_expected_id == 0` means uncaptured and preserves any
    // live companion (bounded leak, healed by sweep/age-out) — it is
    // never a wildcard. An absent companion (live id 0) is already
    // converged. Only an unscoped delete (`expected_id == 0`, legacy)
    // tears the companion down unconditionally.
    companion: Option<(SessionKey, u64)>,
) {
    // #10512 scoped HA delete: only the captured incarnation may go — a
    // replacement installed after the shared remove (queue delay) keeps
    // its row. Zero disables (legacy unconditional path). First: a
    // mismatched entry belongs to a different incarnation entirely, so no
    // other guard may even read it.
    if expected_id != 0 && sessions.session_id_for(&key) != expected_id {
        return;
    }
    let (delete_alias, existing_origin) = match sessions.probe_with_origin(&key) {
        Some((lookup, origin)) => (Some(lookup), Some(origin)),
        None => (None, None),
    };
    // `deferred_redirects` intentionally accumulates across calls: the batch
    // arm owns ONE vec for the whole batch (forward + companion items),
    // stashes it into the shared handoff INSIDE the fence scope, and the
    // COORDINATOR drains + executes after phase-1 acks. No per-call
    // emptiness invariant holds here — a second removal queuing behind the
    // first is the design, not a bug.
    // #9048: REFUSE a peer delete that would tear down a LIVE LOCAL session.
    //
    // This is the delete-side mirror of the install-side clobber guard in
    // `SessionTable::upsert_synced_with_origin` ("Reject peer data that would
    // clobber a locally-owned session"). Until now only the INSTALL verb had
    // one, and the asymmetry was invisible because the two verbs are guarded
    // in different files at different layers.
    //
    // WHY THE GENERATION GUARD DOES NOT COVER THIS, and why looking there is
    // the natural mistake. `deleteGenGuardV4` (Go, pkg/cluster) refuses only
    // when the STORED generation is non-zero, and `recvGenV4` is populated
    // solely by `recordInstalledGenV4` — prior PEER installs. A session this
    // node created itself has no stored generation, so the guard has no
    // ordering information and admits the delete. That is CORRECT for the
    // question it asks: it is a per-key reordering guard for one sender's
    // stream (#2170), not an ownership guard, and gen-0 means "I cannot order
    // this", not "this is safe". The ownership question is a different guard,
    // and on this verb it did not exist.
    //
    // WHEN IT FIRES. Only when both nodes are primary for the same RG — the
    // delta EMITTER is already gated on `IsPrimaryForRGFn`, so in normal
    // operation exactly one node emits and the receiver's entries at those
    // keys are peer-synced origin, leaving this guard inert. In a
    // dual-primary split both nodes forward the same flows, both create
    // LOCAL sessions under the same 5-tuples, and either node closing its
    // copy syncs a delete that tears down the other's LIVE session
    // mid-flight. Refusing is the conservative side: the worst case is a
    // session that lingers until it ages out, against a live flow killed
    // outright.
    //
    // Nothing else below runs either — not the NAT pool release, not the
    // session-map delete, and NOT the `deleted_keys` record. #6457 records
    // that key unconditionally so a stale flow-cache permit cannot outlive
    // the table entry it was seeded from; here the table entry SURVIVES, so
    // the permit is still backed and invalidating it would be wrong in the
    // one direction #6457 does not consider.
    // #9714 F4: the predicate is the INSTALL side's
    // `synced_entry_allows_local_replace`, not `owner_rg_is_locally_active`. The
    // latter hard-requires `owner_rg_id > 0`, so an entry whose owner RG is 0 —
    // UNKNOWN, not "no RG" — was unprotected on this verb while
    // `upsert_synced_with_origin` already declined to clobber it whenever ANY
    // redundancy group is forwarding-active. Owner 0 is reachable for a synced
    // forward session through the ingress-zone fallback, so this was not a
    // corner. The coordinator's #9714 guard carried the identical fail-open and
    // moved in the same change: install and delete now ask one question.
    // #18620: a punt seed yields to the peer's delete like a replica does.
    let refuse = origin.enforces_peer_owner()
        && matches!(existing_origin, Some(origin) if !origin.yields_to_peer())
        && delete_alias.as_ref().is_some_and(|lookup| {
            !synced_entry_allows_local_replace(ha_state, lookup.metadata.owner_rg_id, now_secs)
        });
    if refuse {
        note_peer_delete_refused_local_owned();
        return;
    }
    // #15950: deleting a PPTP control session (TCP/1723) by any non-expiry
    // path must forget its associations (and, via the worker loop's inbox,
    // buffered segments). Data-session (Pptp handle) deletes leave calls.
    let pptp_control_channel =
        crate::session::SessionTable::pptp_control_channel_for_key(&key);
    let persistent_hold_16615 = sessions.take_persistent_lease_hold(&key);
    // #17073 / #19318: locally initiated clears/policy removals emit one
    // harvested close with the origin's own reason; same-node sibling/close
    // retirements fold any replica counters into the registry's `retired`
    // accumulator (a no-op if the closer already harvested); peer-driven
    // deletes stay silent and detach cleanly so standby never leaks.
    match origin.close_reason() {
        Some(reason) => sessions.delete_with_control_close(&key, reason),
        None if matches!(
            origin,
            DeleteOrigin::LocalSiblingFanout | DeleteOrigin::LocalCloseRetirement { .. }
        ) =>
        {
            sessions.delete_retiring_sibling_counters(&key);
        }
        None => sessions.delete(&key),
    }
    if let Some(control) = pptp_control_channel {
        sessions.pptp_mut().forget_control_channel(control);
    }
    deleted_keys.push(key.clone());
    // #18656: a forward session with a translating decision can also back a
    // flow-cache slot keyed by its forward-WIRE tuple (a moved session's
    // post-NAT data arriving over the fabric; the probe serves it through the
    // forward-wire scope). Invalidate that slot too, so a delete followed by a
    // re-install of the same session before the next packet cannot replay the
    // old seeded decision.
    if let Some(lookup) = delete_alias.as_ref()
        && !lookup.metadata.is_reverse
    {
        let wire = crate::session::forward_wire_key(&key, lookup.decision.nat);
        if wire != key {
            deleted_keys.push(wire);
        }
    }
    if let Some(lookup) = delete_alias {
        match origin {
            DeleteOrigin::LocalCloseRetirement { release_nat } => {
                // #19047 (Seat 2 P2-1): never fall back to legacy domain-keyed
                // `release_persistent_inbound_for_session` when no recorded
                // hold exists — release ONLY an explicitly recorded hold handle
                // so a stale Close cannot decrement a replacement's inbound
                // persistent lease.
                if !lookup.metadata.is_reverse
                    && let Some(hold) = persistent_hold_16615
                {
                    crate::nat::release_recorded_persistent_inbound_hold(
                        &forwarding.source_nat_rules,
                        hold,
                        now_ns,
                    );
                }
                // #19047 (Seat 2 P1-1): on a stale Close (`release_nat == false`,
                // i.e. `teardown_ok == false`), a replacement incarnation S2
                // already owns `shared_sessions` (and its `UpsertSynced` may
                // still be queued to this worker). Releasing ordinary SNAT/NAT64
                // worker bits here would drop S2's `Untracked` (`holders == 0`)
                // or shared worker-bit reservation on the same `(flow, translated)`.
                if release_nat {
                    crate::nat::release_source_nat_allocation_for_worker_preserving_persistent_hold(
                        &forwarding.iface_nat_allocators,
                        &forwarding.source_nat_rules,
                        &key,
                        lookup.decision.nat,
                        lookup.metadata.is_reverse,
                        now_ns,
                        worker_id,
                    );
                    crate::nat64::release_nat64_allocation_for_worker(
                        &forwarding.nat64,
                        &key,
                        lookup.decision.nat,
                        lookup.metadata.is_reverse,
                        now_ns,
                        worker_id,
                    );
                }
            }
            _ => {
                // #4388: release the NAT pool port reserved for this peer-synced
                // session at install (`handle_upsert_synced` /
                // `reserve_synced_source_nat_allocation`) so the standby's local
                // allocator can reuse it. This is the same-key mirror of the
                // reservation and a no-op for a non-pool / non-reserved session
                // (`release_flow` returns false when the flow was never tracked).
                crate::nat::release_source_nat_allocation_for_worker_with_hold(
                    &forwarding.iface_nat_allocators,
                    &forwarding.source_nat_rules,
                    &key,
                    lookup.decision.nat,
                    lookup.metadata.is_reverse,
                    now_ns,
                    worker_id,
                    persistent_hold_16615,
                );
                // #4512: mirror for NAT64. `handle_upsert_synced` now RESERVES a
                // peer-synced NAT64 forward flow's translated pool port in this node's
                // local allocator (`reserve_synced_nat64_allocation`), so this release
                // frees it on delete-sync with the same flow key — the standby-side
                // reserve/release pair that stops a post-failover local flow from
                // reusing the synced port (a no-op for a non-NAT64 / non-reserved
                // session, mirroring the source-NAT release above).
                crate::nat64::release_nat64_allocation_for_worker(
                    &forwarding.nat64,
                    &key,
                    lookup.decision.nat,
                    lookup.metadata.is_reverse,
                    now_ns,
                    worker_id,
                );
            }
        }
        if origin.removes_mirror_immediately() {
            delete_session_map_entry_for_removed_session(
                session_map,
                &key,
                lookup.decision,
                &lookup.metadata,
            );
        } else {
            // Batched policy path (deferred mode): collect the redirect
            // delete for phase 2 instead of issuing the BPF syscall here.
            // The abort fence is held across this whole call, and BPF
            // syscalls can stall (reclaim) — holding them would let a slow
            // worker wedge the coordinator's abort indefinitely. Table work
            // above is microsecond, syscall-free, and tree-standard to hold.
            deferred_redirects.push(DeferredRedirectDelete {
                key: key.clone(),
                decision: lookup.decision,
                metadata: lookup.metadata.clone(),
                origin: existing_origin.expect("lookup origin"),
                worker_id,
            });
        }
    } else if origin.removes_mirror_immediately() {
        // #9560 round 3: the local entry is already gone, so there is no decision to
        // derive this session's rows from — and the bare key is only ONE of them. Its
        // NAT and forward-wire aliases were claimed by this worker too, and releasing
        // just the key left them claimed by a holder that will never name them again.
        release_all_session_rows(session_map, &key);
    }
    // PolicyBatch (deferred): the already-gone branch issues NO BPF
    // here — phase 2 executes the covering forward intent instead
    // ("NO BPF under this fence, ever").
    // Scoped companion (see param doc): same-handler teardown after the
    // forward. Reached only when the forward matched (mismatch returned
    // at the top), so a declined forward leaves both halves untouched.
    if let Some((companion_key, companion_expected_id)) = companion {
        let live_companion_id = sessions.session_id_for(&companion_key);
        if live_companion_id == 0
            || (expected_id == 0 && companion_expected_id == 0)
            || live_companion_id == companion_expected_id
        {
            handle_delete_synced_with_guard(
                sessions,
                session_map,
                forwarding,
                ha_state,
                companion_key,
                now_ns,
                now_secs,
                deleted_keys,
                worker_id,
                origin,
                deferred_redirects,
                if live_companion_id == 0 { 0 } else { companion_expected_id },
                None,
            );
        }
    }
}

#[cfg(test)]
mod local_close_retirement_19047_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// #19047 (Seat 3 F1): under a live active `ha_state` where `owner_rg_id`
    /// is forwarding-active, `DeleteOrigin::PeerSync` refuses to tear down a
    /// `SharedPromote` row (#9048 peer-owner guard), whereas
    /// `DeleteOrigin::LocalCloseRetirement` bypasses the peer-owner guard and
    /// silently retires the same-id `SharedPromote` row with zero extra Close
    /// deltas.
    #[test]
    fn local_close_retirement_bypasses_peer_owner_guard_under_active_ha_state_19047() {
        assert!(DeleteOrigin::PeerSync.enforces_peer_owner());
        assert!(!DeleteOrigin::LocalSiblingFanout.enforces_peer_owner());
        assert_eq!(DeleteOrigin::LocalSiblingFanout.close_reason(), None);
        assert!(DeleteOrigin::LocalSiblingFanout.removes_mirror_immediately());
        assert!(!DeleteOrigin::LocalCloseRetirement { release_nat: true }.enforces_peer_owner());
        assert!(!DeleteOrigin::LocalCloseRetirement { release_nat: false }.enforces_peer_owner());

        let mut sessions = SessionTable::new();
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 64, 55)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 81, 55)),
            src_port: 19_485,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let decision = SessionDecision {
            resolution: crate::afxdp::testfx::test_resolution(),
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let mut metadata = crate::afxdp::testfx::test_metadata();
        metadata.owner_rg_id = 1;
        let session_id = 0x1904_7f01;
        let now_secs = 1_000u64;
        let now_ns = now_secs * 1_000_000_000;
        assert!(sessions.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: key.clone(),
                decision,
                metadata,
                source_nat_static: None,
                origin: SessionOrigin::SharedPromote,
                now_ns,
                protocol: PROTO_UDP,
                tcp_flags: 0,
                session_id,
                generation: 0,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 0,
            },
            true,
        ));
        assert_eq!(sessions.session_id_for(&key), session_id);

        let mut ha_state = BTreeMap::new();
        ha_state.insert(
            1,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
            },
        );
        let forwarding = ForwardingState::default();

        // Control: PeerSync enforces #9048 and refuses the SharedPromote row.
        let mut deleted_peer = Vec::new();
        let mut deferred_peer = Vec::new();
        handle_delete_synced_with_guard(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_state,
            key.clone(),
            now_ns,
            now_secs,
            &mut deleted_peer,
            0,
            DeleteOrigin::PeerSync,
            &mut deferred_peer,
            session_id,
            None,
        );
        assert_eq!(
            sessions.session_id_for(&key),
            session_id,
            "control: PeerSync must refuse locally-owned SharedPromote row under active ha_state"
        );
        assert!(deleted_peer.is_empty());

        // LocalCloseRetirement bypasses #9048 and silently retires the same-id row.
        let mut deleted_local = Vec::new();
        let mut deferred_local = Vec::new();
        handle_delete_synced_with_guard(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_state,
            key.clone(),
            now_ns,
            now_secs,
            &mut deleted_local,
            0,
            DeleteOrigin::LocalCloseRetirement { release_nat: true },
            &mut deferred_local,
            session_id,
            None,
        );
        assert_eq!(
            sessions.session_id_for(&key),
            0,
            "#19047: LocalCloseRetirement must retire SharedPromote row even under active ha_state"
        );
        assert_eq!(deleted_local, vec![key]);
        assert_eq!(
            sessions.pending_delta_count(),
            0,
            "#19047: LocalCloseRetirement must stay silent (zero extra Close deltas)"
        );
    }
}
