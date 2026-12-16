use super::*;

pub(in crate::afxdp) fn session_key_has_lo0_filter(forwarding: &ForwardingState, key: &SessionKey) -> bool {
    match key.addr_family {
        family if family == libc::AF_INET as u8 => {
            forwarding.filter_state.lo0_filter_v4_fast.is_some()
        }
        family if family == libc::AF_INET6 as u8 => {
            forwarding.filter_state.lo0_filter_v6_fast.is_some()
        }
        _ => false,
    }
}

pub(in crate::afxdp) fn republish_local_delivery_sessions_for_lo0_filter(sessions: &SessionTable,
session_map: SteeringMap<'_>,
forwarding: &ForwardingState,
lo0_filter_changed: bool,) -> usize {
    // #11330: skip the full-table walk unless the lo0 filter changed
    // semantically. The caller compares the old/new snapshots O(1) per
    // family; without this gate every forwarding rotation pays O(N).
    if !lo0_filter_changed {
        return 0;
    }
    let mut republished = 0usize;
    sessions.iter_with_origin(|key, decision, metadata, _origin| {
        if metadata.is_reverse
            || decision.resolution.disposition != ForwardingDisposition::LocalDelivery
            || !session_key_has_lo0_filter(forwarding, key)
        {
            return;
        }
        if session_map.fd >= 0 {
            // #1789: count failed lo0-filter republishes (was `let _ =`).
            // No binding context in this glue path — shared counter.
            if publish_live_session_entry(session_map, key, decision.nat, metadata.is_reverse)
                .is_err()
            {
                SESSION_PUBLISH_ERRORS_SHARED.fetch_add(1, Ordering::Relaxed);
            }
        }
        republished += 1;
    });
    republished
}

/// #16026 fold: on a single→multi-zone rotation, PASS rows already in the
/// pinned steering map stay zoneless until their session ends — the
/// publish-side demotion in `uses_kernel_local_session_map_entry` only
/// governs NEW publishes. This sweep walks the worker's live
/// peer-synced, non-reverse `LocalDelivery` sessions (the exact shape
/// the kernel-local predicate selects) and republishes each through
/// `publish_worker_session_map_entry`, which now writes REDIRECT
/// because `forwarding.has_multiple_zones` is set. `publish_session_rows`
/// migrates the entry's claims atomically (new REDIRECT row written
/// before the old PASS claim is released, #9560), so there is no
/// window with no steering row. Demotion only: a multi→single rotation
/// leaves existing REDIRECT rows alone until a natural republish.
///
/// `allow_replace_local` is recomputed per session from the CURRENT HA
/// state — a standby-owned session must stay REDIRECT regardless
/// (#4805) — exactly as the refresh_owner_rgs path computes it, so the
/// sweep can be driven from the rotation site where `ha_state` and
/// `loop_now_secs` are both in hand. Returns the number demoted.
pub(in crate::afxdp) fn demote_kernel_local_sessions_for_multiple_zones(
    sessions: &SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    became_multi_zone: bool,
) -> usize {
    if !became_multi_zone || session_map.fd < 0 {
        return 0;
    }
    let mut demoted = 0usize;
    sessions.iter_with_origin(|key, decision, metadata, origin| {
        if !uses_kernel_local_demotion_candidate(key, decision, metadata, origin) {
            return;
        }
        let allow_replace_local =
            synced_entry_allows_local_replace(ha_state, metadata.owner_rg_id, now_secs);
        publish_worker_session_map_entry(
            session_map,
            forwarding,
            key,
            decision,
            metadata,
            origin,
            allow_replace_local,
        );
        demoted += 1;
    });
    demoted
}

/// The session shape whose steering row can currently be PASS: the
/// kernel-local predicate minus the scope flags the caller demotes on.
fn uses_kernel_local_demotion_candidate(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
) -> bool {
    steering_key_is_publishable(key)
        && key.discriminator.is_none()
        && origin.is_peer_synced()
        && !metadata.is_reverse
        && decision.resolution.disposition == ForwardingDisposition::LocalDelivery
        && decision.resolution.tunnel_endpoint_id == 0
        && decision.install_table_domain == 0
}

pub(in crate::afxdp) fn purge_sessions_for_changed_input_filter_cached_semantics(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    old_forwarding: &ForwardingState,
    forwarding: &ForwardingState,
    changed_v4: &rustc_hash::FxHashSet<i32>,
    changed_v6: &rustc_hash::FxHashSet<i32>,
    // #6211 F2: THIS worker's id — the purge tears down sessions that may be
    // peer-synced, whose reservation every worker holds.
    worker_id: u32,
) -> usize {
    if changed_v4.is_empty() && changed_v6.is_empty() {
        return 0;
    }
    let mut stale = Vec::new();
    sessions.iter_with_origin(|key, decision, metadata, origin| {
        let changed_ifindexes = match key.addr_family {
            family if family == libc::AF_INET as u8 => changed_v4,
            family if family == libc::AF_INET6 as u8 => changed_v6,
            _ => return,
        };
        if changed_ifindexes.is_empty() {
            return;
        }
        // Reverse companions carry no ingress identity of their own. Their
        // forward row owns the filter identity and pair teardown, so only use
        // a reverse row as a conservative fallback when it is truly orphaned.
        if metadata.is_reverse {
            let forward_key = crate::session::reverse_session_key(key, decision.nat);
            if forward_key != *key
                && sessions
                    .entry_with_origin(&forward_key)
                    .is_some_and(|(_, forward_metadata, _)| !forward_metadata.is_reverse)
            {
                return;
            }
        }
        // Forward rows retain ingress ifindex plus VLAN VID. Resolve against
        // both snapshots so a VLAN remap retains both sides of the change.
        // The old snapshot must establish the saved session identity: a child
        // appearing only in the new generation cannot retroactively validate
        // an unknown tagged ingress. When an old configured child disappears
        // from the new snapshot, keep its old identity for scoped teardown.
        let ingress_ifindexes = if metadata.ingress_ifindex == 0 {
            None
        } else {
            let physical = metadata.ingress_ifindex as i32;
            let resolve = |state: &ForwardingState| {
                crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
                    state,
                    physical,
                    metadata.ingress_vlan_id,
                )
                .or_else(|| {
                    let configured_vlan_child = state.egress.get(&physical).is_some_and(|iface| {
                        iface.bind_ifindex != physical
                            && iface.vlan_id == metadata.ingress_vlan_id
                    });
                    (metadata.ingress_vlan_id == 0 || configured_vlan_child).then_some(physical)
                })
            };
            let old = resolve(old_forwarding);
            let new = resolve(forwarding);
            match (old, new) {
                (Some(old), Some(new)) => Some((old, new)),
                (Some(old), None) => Some((old, old)),
                _ => None,
            }
        };
        let changed = match ingress_ifindexes {
            Some((old, new)) => {
                changed_ifindexes.contains(&old) || changed_ifindexes.contains(&new)
            }
            // A missing identity or unresolved tagged VID cannot identify the
            // old logical interface, so keep the conservative family fallback.
            None => true,
        };
        if changed {
            stale.push((key.clone(), decision, metadata.clone(), origin));
        }
    });
    let purged = stale.len();
    for (key, decision, metadata, origin) in stale {
        // #5622: `delete_terminal_filtered_session` owns the per-entry
        // source-NAT / NAT64 release and forward<->reverse companion teardown,
        // so the purge no longer releases separately (that would double-process
        // the pair). Reverse companions are omitted when their forward exists;
        // an orphaned reverse row is still independently selected if needed.
        // Allocator release self-gates on `is_reverse`, so a conservative
        // fallback selecting both entries still frees the reservation once.
        delete_terminal_filtered_session(
            sessions,
            session_map,
            shared,
            forwarding,
            &key,
            decision,
            &metadata,
            origin,
            worker_id,
        );
    }
    purged
}

/// #10510: derive the zone ids that disappeared during this worker's
/// forwarding-state rotation. The state maps are built from the validated
/// snapshot zone set; an empty map on either side means the producer did not
/// provide a populated zone set, so the safe answer is no removal rather than
/// interpreting an empty new set as deletion of every old zone.
/// `zone_set_validated` is carried by the producer only after it has supplied
/// a populated, collision-free zone set. Both generations must carry the
/// marker; absent/false is a safe no-op for legacy, empty, or quarantined
/// snapshots because the id-keyed maps cannot distinguish quarantine from
/// genuine disappearance.
pub(in crate::afxdp) fn removed_zone_ids_for_rotation(old_forwarding: &ForwardingState,
new_forwarding: &ForwardingState,) -> FastSet<u32> {
    if !old_forwarding.zone_set_validated
        || !new_forwarding.zone_set_validated
        || old_forwarding.zone_id_to_name.is_empty()
        || new_forwarding.zone_id_to_name.is_empty()
    {
        return FastSet::default();
    }
    old_forwarding
        .zone_id_to_name
        .iter()
        .filter(|(zone_id, old_name)| {
            **zone_id != 0
                && new_forwarding
                    .zone_id_to_name
                    .get(zone_id)
                    .is_none_or(|new_name| new_name != *old_name)
        })
        .map(|(zone_id, _)| *zone_id)
        .collect()
}

/// #10510: purge peer-derived, unbound sessions whose recorded zone identity
/// disappeared from the old snapshot. Policy id zero is overloaded on the
/// wire, so the sync-derived and unbound predicates are required in addition
/// to the zone-set test. The existing terminal delete owns pair expansion,
/// NAT release, BPF/shared-map cleanup, and HA delete propagation.
pub(in crate::afxdp) fn purge_sessions_with_removed_zone_ids(sessions: &mut SessionTable,
session_map: SteeringMap<'_>,
shared: SharedSessionRefs<'_>,
forwarding: &ForwardingState,
removed_zone_ids: &FastSet<u32>,
worker_id: u32,) -> usize {
    if removed_zone_ids.is_empty() {
        return 0;
    }
    let mut stale = Vec::new();
    sessions.iter_with_origin(|key, decision, metadata, origin| {
        if metadata.is_reverse
            || metadata.policy_counter.is_some()
            || metadata.policy_id != 0
            || !(origin.is_peer_synced() || origin == SessionOrigin::SharedPromote)
            || (!removed_zone_ids.contains(&metadata.ingress_zone)
                && !removed_zone_ids.contains(&metadata.egress_zone))
        {
            return;
        }
        stale.push((key.clone(), decision, metadata.clone(), origin));
    });
    let purged = stale.len();
    for (key, decision, metadata, origin) in stale {
        delete_terminal_filtered_session(
            sessions,
            session_map,
            shared,
            forwarding,
            &key,
            decision,
            &metadata,
            origin,
            worker_id,
        );
    }
    purged
}

/// #10612: stale-replay fence — is this synced entry's recorded zone identity
/// absent from the CURRENT validated zone set?
///
/// The #10510 rotation purge is a one-shot delete: it removes the unbound
/// sync-derived id-0 rows whose zones vanished and retains nothing. Every
/// replay/install ingress must therefore re-validate zone membership against
/// the current view at install time, or a pre-purge snapshot re-published
/// post-purge reinstalls the exact row the purge deleted (shared map and
/// worker table alike).
///
/// Mirrors the purge predicate it fences (`purge_sessions_with_removed_zone_ids`):
/// unbound (`policy_counter.is_none()`), `policy_id == 0`, sync-family
/// (`is_peer_synced()` or `SharedPromote`), either recorded zone absent from
/// the current set. Same fail-opens: an unvalidated or empty current set
/// admits (legacy/empty-snapshot safe), and zone id 0 never matches
/// (`populate_zones` never admits it; 0 is unknown/unset on the wire).
///
/// Deliberately does NOT mirror the purge's `is_reverse` exemption (review
/// finding 10619/M2): the purge deletes the pair via the forward (companion
/// expansion), but the fence drops only the fenced entry — exempting reverses
/// would install stale reverse halves standalone after their forward was
/// dropped. Zone-membership is pair-symmetric (the check ORs both legs), so
/// live reverses (zones present) still admit while stale-zone reverses drop,
/// exactly like forwards. Legitimate rotation survivors, including reverse
/// halves, remain replayable via zone presence, not via exemption.
///
/// Never-member zones (an id absent from the current set that was never a
/// member, e.g. legacy/foreign rows): the fence drops these on REPLAY paths
/// (fail-closed on unvalidatable input). Local installs are unaffected (the
/// fence guards sync/replay ingress only, never the local path).
///
/// #10620 vintage arm: cross-generation id reuse (same id, new name).
/// `removed_zone_ids_for_rotation` treats same-id/different-name as REMOVED
/// (the purge deletes those rows), but `contains_key` sees the reused id, so
/// the stateless arm above ADMITS a stale replay the purge deleted — a dead
/// zone-A row reinstalling under zone-B's live id. The entry now carries the
/// vintage it was stamped under (`ingress_zone_check` / `egress_zone_check` =
/// `zone_identity_check` of the then-current name for that id); a leg whose
/// stamped check differs from the CURRENT name's check for the same id is
/// stale and drops. Fail-open on either side unknown: a 0 stamped check
/// (unstamped row, id-0 leg, peer import without vintage) or a 0/absent
/// current leg falls back to the stateless arm. Same preconditions as the
/// stateless arm (unbound + id-0 + sync-family + validated set);
/// pair-symmetric OR over both legs, no is_reverse exemption.
pub(in crate::afxdp) fn synced_entry_is_stale_replay(
    origin: SessionOrigin,
    metadata: &SessionMetadata,
    forwarding: &ForwardingState,
) -> bool {
    // NOTE: no is_reverse exemption (see doc above). Reverses are judged by
    // zone membership exactly like forwards.
    if !forwarding.zone_set_validated || forwarding.zone_id_to_name.is_empty() {
        return false;
    }
    if metadata.policy_counter.is_some() || metadata.policy_id != 0 {
        return false;
    }
    if !(origin.is_peer_synced() || origin == SessionOrigin::SharedPromote) {
        return false;
    }
    let zone_absent = |zone: u32| zone != 0 && !forwarding.zone_id_to_name.contains_key(&zone);
    if zone_absent(metadata.ingress_zone) || zone_absent(metadata.egress_zone) {
        return true;
    }
    // #10620: the id is present — compare the vintage the entry was stamped
    // under against the CURRENT name's check for the same id. A mismatch is
    // a stale generation (A's dead row under B's live id) and drops. The
    // `None` arm is unreachable (absence returned above) and fails open.
    let vintage_stale = |zone: u32, stamped: u32| {
        if zone == 0 || stamped == 0 {
            return false;
        }
        match forwarding.zone_id_to_name.get(&zone) {
            Some(current_name) => stamped != crate::session::zone_identity_check(current_name),
            None => false,
        }
    };
    vintage_stale(metadata.ingress_zone, metadata.ingress_zone_check)
        || vintage_stale(metadata.egress_zone, metadata.egress_zone_check)
}
/// #10612 (R2 observability): process-wide count of stale-zone replay drops
/// across all 8 fence decision sites (worker arm, coordinator filter, coordinator
/// purge, import, prewarm, promote, materialize-as-miss, republish BPF skip). Bumped per fence DECISION (the worker drain evicts
/// already-counted drops; the purge bumps only on actual removal). A row
/// judged at two sites (filter + purge) counts twice — honest: two distinct
/// decisions. Mirrors the
/// `SESSION_PUBLISH_ERRORS_SHARED` static pattern (no stats-handle threading).
pub(in crate::afxdp) static STALE_REPLAY_FENCE_DROPS: AtomicU64 = AtomicU64::new(0);

/// Bump [`STALE_REPLAY_FENCE_DROPS`] for one refused stale replay.
pub(in crate::afxdp) fn note_stale_replay_fence_drop() {
    STALE_REPLAY_FENCE_DROPS.fetch_add(1, Ordering::Relaxed);
}

/// #9526: the stable rule id of the OLD snapshot's literal first policy (the
/// rule at positional `policy_id` 0) when the NEW snapshot no longer contains
/// it, because that policy was deleted or renamed (a rename is delete + add by
/// stable id). `None` otherwise, including when the old snapshot names no
/// single first policy (`PolicyState::first_policy_rule_id`).
///
/// Only this one policy needs the helper. The Go commit sweep clears every
/// other deleted policy's sessions by `policy_id`, and it must skip 0 because
/// host-local, neighbor-seed, fabric, tunnel and older-peer sessions carry 0
/// too (pkg/daemon/daemon_policy_invalidate.go). Left alone, the first
/// policy's sessions are NOT reliably reaped: the #8356 re-derivation declines
/// every reverse packet, and reverse traffic keeps the forward half alive
/// (`companion_keeps_alive`), so a one-way reverse-sustained flow kept
/// transiting under the deleted policy.
pub(in crate::afxdp) fn deleted_first_policy_rule_id(old_policy: &crate::policy::PolicyState,
new_policy: &crate::policy::PolicyState,) -> Option<String> {
    let rule_id = old_policy.first_policy_rule_id()?;
    if new_policy.has_rule_id(rule_id) {
        return None;
    }
    Some(rule_id.to_string())
}

/// #9526: purge every forward session bound to `rule_id` (a deleted first
/// policy, see `deleted_first_policy_rule_id`) together with its reverse
/// companion. The discriminator is the admitting rule's counter handle a
/// session binds at install; host-local, neighbor-seed, fabric, tunnel and
/// peer-synced sessions bind none, so they are never touched. Teardown is
/// `delete_terminal_filtered_session`, the same full-pair path the
/// input-filter rotation purge uses: NAT release, BPF/conntrack aliases,
/// shared HA maps, cross-worker `DeleteSynced`, and a close delta the daemon
/// turns into an HA peer delete. Returns the number of forward sessions purged.
pub(in crate::afxdp) fn purge_sessions_bound_to_deleted_first_policy(sessions: &mut SessionTable,
session_map: SteeringMap<'_>,
shared: SharedSessionRefs<'_>,
forwarding: &ForwardingState,
rule_id: &str,
worker_id: u32,) -> usize {
    let mut bound = Vec::new();
    sessions.iter_with_origin(|key, decision, metadata, origin| {
        if metadata.is_reverse {
            return;
        }
        if metadata
            .policy_counter
            .as_ref()
            .is_some_and(|counter| counter.rule_id() == rule_id)
        {
            bound.push((key.clone(), decision, metadata.clone(), origin));
        }
    });
    let purged = bound.len();
    for (key, decision, metadata, origin) in bound {
        delete_terminal_filtered_session(
            sessions,
            session_map,
            shared,
            forwarding,
            &key,
            decision,
            &metadata,
            origin,
            worker_id,
        );
    }
    purged
}

pub(crate) fn publish_worker_session_map_entry(
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    allow_replace_local: bool,
) {
    if session_map.fd < 0 {
        return;
    }
    let has_lo0_filter = session_key_has_lo0_filter(forwarding, key);
    // #9517: on a node WITH routing domains this is always false, so the row is
    // published as REDIRECT and an aliased publish can no longer flip a peer's
    // REDIRECT row to PASS_TO_KERNEL.
    let uses_kernel_local = uses_kernel_local_session_map_entry(
        key,
        decision,
        metadata,
        origin,
        forwarding.has_routing_domains,
        forwarding.has_multiple_zones,
    );
    if uses_kernel_local && has_lo0_filter {
        // A PASS_TO_KERNEL session-map entry cannot re-run userspace lo0
        // filters. Keep the packet visible to the helper while lo0
        // filtering is configured; the session-hit path enforces the
        // current lo0 terms before reinjection.
        //
        // #1789: count failed publishes (was `let _ =`). No binding
        // context in this glue path — shared counter.
        if publish_live_session_entry(session_map, key, decision.nat, metadata.is_reverse).is_err()
        {
            SESSION_PUBLISH_ERRORS_SHARED.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    // #1789: capture the previously-discarded publish result. Only the
    // publish outcome is counted; `delete_live_session_entry` below is a
    // removal, not a publish, and keeps its existing semantics.
    let publish_result = if force_live_redirect_for_worker_synced_entry(
        key,
        decision,
        metadata,
        origin,
        allow_replace_local,
        forwarding.has_routing_domains,
        forwarding.has_multiple_zones,
    ) {
        publish_live_session_entry(session_map, key, decision.nat, metadata.is_reverse)
    } else {
        // #9560 round 3: NO pre-delete here. It released the entry's whole old row
        // set before the new publish was attempted, so a failed PASS_TO_KERNEL or
        // SNAT-reverse REDIRECT write left the session with NO rows at all — the
        // failure-safe migration `publish_entry` exists to provide (release the rows
        // the new decision does not name, only after every write succeeded) was
        // bypassed by the very path that needed it. The publish below is entry-level
        // for both arms, so the kernel-local <-> live row-set change migrates there.
        publish_session_map_entry_for_session_with_origin(
            session_map,
            key,
            decision,
            metadata,
            origin,
            forwarding.has_routing_domains,
            forwarding.has_multiple_zones,
        )
    };
    if publish_result.is_err() {
        SESSION_PUBLISH_ERRORS_SHARED.fetch_add(1, Ordering::Relaxed);
    }
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn delete_terminal_filtered_session(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    // #6211 F2: THIS worker's id, threaded from `WorkerLaunchPlan::worker_id`
    // in the worker loop. A peer-synced reservation is held by every worker, so
    // a release must drop THIS worker's bit rather than free the port outright.
    worker_id: u32,
) {
    delete_terminal_filtered_session_with_options(
        sessions,
        session_map,
        shared,
        forwarding,
        key,
        decision,
        metadata,
        origin,
        worker_id,
        false,
    );
}

/// #19313: allocation-conflict-aware twin of [`delete_terminal_filtered_session`].
/// When `allocation_conflict` is true (`InvalidAllocationConflict`), allocator
/// release still runs using `(flow, translated, address_only)` exact mode
/// matching (so carried-over allocations revoked by a generation-N cross-domain
/// conflict are freed without leaking, while foreign-flow, newer-incumbent, and
/// mismatched-mode allocations are untouched), BPF redirect deletion avoids
/// blindly dropping colliding derived keys, and sibling deletion uses
/// identity-conditional fanout.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn delete_terminal_filtered_session_with_options(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    worker_id: u32,
    allocation_conflict: bool,
) {
    delete_terminal_filtered_session_with_options_and_id(
        sessions,
        session_map,
        shared,
        forwarding,
        key,
        decision,
        metadata,
        origin,
        worker_id,
        allocation_conflict,
        0,
    );
}

/// #20089: carries an authoritative `fallback_session_id` when revoking a
/// shared-only forward row absent from this worker's local `SessionTable`,
/// so shared removal, Close emission, and conditional sibling deletes use
/// the real incarnation id instead of `0`.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn delete_terminal_filtered_session_with_options_and_id(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    worker_id: u32,
    allocation_conflict: bool,
    fallback_session_id: u64,
) {
    // Session-hit resolution may identify a reverse-translated wire alias,
    // while removal and companion derivation require the table's canonical
    // primary key. The lookup is read-only and returns None for shared-only
    // entries, which retain the existing wire-key behavior.
    let canonical_key = sessions.revalidation_canonical_key(key);
    let key = canonical_key.as_ref().unwrap_or(key);
    // #5622: a translated LocalDelivery terminal hit (host-inbound deny, lo0
    // input-filter deny, or `to-zone junos-host` deny on the session-HIT path)
    // can fire on EITHER the forward or the reverse companion entry. The
    // pre-#5622 body deleted ONLY the supplied key and released NO allocator
    // state, so the same-worker forward<->reverse COMPANION entry AND the
    // source-NAT / NAT64 pool RESERVATION were both left behind — a resource
    // leak the ordinary idle reap (`reap_expired_sessions`) and the ingress-
    // scoped input-filter purge
    // (`purge_sessions_for_changed_input_filter_cached_semantics`) already avoid
    // by releasing per entry. Tear down BOTH halves and release each allocation
    // exactly as the reap path does per `ExpiredSession`.
    //
    // The companion key is recovered with `reverse_session_key(key, nat)` from
    // the resolved entry's OWN nat decision — the transform is its own inverse
    // given the reversed decision, so it yields the forward key from a reverse
    // hit and the reverse key from a forward hit (the same hop
    // `companion_keeps_alive` / `account_packet` use). The allocation release
    // self-gates on `is_reverse` and keys on the forward flow, so freeing both
    // halves returns the reservation EXACTLY ONCE (the reverse call is a no-op)
    // — no double free. `release_flow` is idempotent (returns false when the
    // flow was already freed), so a caller that hands both halves in turn (the
    // input-filter rotation purge) stays correct too.
    //
    // #19313: verify the stored companion's inverse points back to `*key`
    // before touching it. On a remove-then-restore SNAT port collision against
    // the same remote destination, a live Flow B can own the identical reverse
    // `SessionKey`; blindly deleting `companion_key` would blackhole Flow B's
    // return path.
    let companion_key = reverse_session_key(key, decision.nat);
    let companion = if companion_key != *key {
        sessions
            .entry_with_origin(&companion_key)
            .filter(|(companion_decision, _, _)| {
                reverse_session_key(&companion_key, companion_decision.nat) == *key
            })
    } else {
        None
    };

    delete_terminal_half_with_options_and_id(
        worker_id,
        sessions,
        session_map,
        shared,
        forwarding,
        key,
        decision,
        metadata,
        origin,
        allocation_conflict,
        fallback_session_id,
    );

    if let Some((companion_decision, companion_metadata, companion_origin)) = companion {
        delete_terminal_half_with_options_and_id(
            worker_id,
            sessions,
            session_map,
            shared,
            forwarding,
            &companion_key,
            companion_decision,
            &companion_metadata,
            companion_origin,
            allocation_conflict,
            0,
        );
    }
}

/// #5622: tear down ONE direction of a terminal-filtered session — release its
/// source-NAT / NAT64 pool reservation (self-gated on `is_reverse`, so only the
/// forward half actually frees), drop its live BPF/session-map + conntrack
/// aliases, remove it from the worker-local table + the shared HA maps, queue
/// the cross-worker `DeleteSynced`, and emit its close delta (suppressed for a
/// reverse entry). Called once per direction by `delete_terminal_filtered_session`
/// so a translated LocalDelivery terminal hit performs the SAME full-pair
/// teardown the idle reap and input-filter rotation purge do.
#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn delete_terminal_half(
    worker_id: u32,
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
) {
    delete_terminal_half_with_options_and_id(
        worker_id,
        sessions,
        session_map,
        shared,
        forwarding,
        key,
        decision,
        metadata,
        origin,
        false,
        0,
    );
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn delete_terminal_half_with_options_and_id(
    worker_id: u32,
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    allocation_conflict: bool,
    fallback_session_id: u64,
) {
    let persistent_hold = sessions.take_persistent_lease_hold(key);
    // #19313: always release with exact `(flow, translated, address_only)`
    // matching even on `allocation_conflict`: carried-over allocations revoked
    // by a generation-N cross-domain conflict (static-NAT, NPTv6, peer pool,
    // interface SNAT) are cleanly freed with zero leak, while foreign-flow
    // collisions, newer same-flow incumbents, and same-5-tuple mismatched-mode
    // (`address_only`) incumbents are left completely untouched.
    crate::nat::release_source_nat_allocation_for_worker_with_hold(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        key,
        decision.nat,
        metadata.is_reverse,
        shared.tick.ns,
        worker_id,
        persistent_hold,
    );
    crate::nat64::release_nat64_allocation_for_worker(
        &forwarding.nat64,
        key,
        decision.nat,
        metadata.is_reverse,
        shared.tick.ns,
        worker_id,
    );
    let close_snapshot = sessions.close_snapshot_for(key).unwrap_or_default();
    let local_id = sessions.session_id_for(key);
    let closed_id = if local_id != 0 {
        local_id
    } else {
        fallback_session_id
    };
    // #19313: gate shared removal on the revoked row's identity (`is_reverse`,
    // `decision.nat`, and `session_id` when known) so revoking a stale session
    // never drops a colliding live Flow B reverse entry or a newer incarnation
    // of the same 5-tuple in `shared_sessions`.
    let shared_removal = remove_shared_session_if(
        shared.sessions,
        shared.nat_sessions,
        shared.forward_wire_sessions,
        shared.owner_rg_indexes,
        key,
        |entry| {
            entry.metadata.is_reverse == metadata.is_reverse
                && entry.decision.nat == decision.nat
                && (closed_id == 0 || entry.session_id == 0 || entry.session_id == closed_id)
        },
    );
    if let SharedRemoval::Removed(ref removed) = shared_removal {
        crate::afxdp::shared_ops::release_removed_shared_forward_authority(
            forwarding,
            removed,
            shared.tick.ns,
        );
    }
    let delete_result = if matches!(shared_removal, SharedRemoval::Declined) {
        // A newer/colliding live incarnation owns `key` in `shared_sessions`;
        // never drop its BPF steering row. Only run incarnation-gated conntrack
        // cleanup for `closed_id` when non-zero.
        if closed_id != 0 {
            crate::afxdp::bpf_map::delete_bpf_conntrack_entry_for_session_result(
                shared.conntrack.v4,
                shared.conntrack.v6,
                key,
                closed_id,
            )
        } else {
            crate::afxdp::bpf_map::ConntrackDeleteResult::Superseded
        }
    } else if allocation_conflict {
        delete_session_map_entry_for_conflicting_session_with_id(
            session_map,
            key,
            shared.conntrack.v4,
            shared.conntrack.v6,
            closed_id,
        )
    } else {
        delete_session_map_entry_for_removed_session_with_origin_and_id(
            session_map,
            key,
            decision,
            metadata,
            origin,
            shared.conntrack.v4,
            shared.conntrack.v6,
            closed_id,
        )
    };
    if delete_result == crate::afxdp::bpf_map::ConntrackDeleteResult::GateBusy {
        sessions.defer_conntrack_delete(crate::session::DeferredConntrackDelete {
            key: key.clone(),
            session_id: closed_id,
        });
    }
    // #19318: forward halves emit `emit_close_delta_with_snapshot` below using
    // `close_snapshot`, so detach their own slot rather than retiring it into
    // `retired` (which would self-double-count a serving peer-synced forward row).
    // Reverse halves do not emit a close delta and must retire their volume for
    // the forward owner's close harvest.
    if metadata.is_reverse {
        sessions.delete_retiring_sibling_counters(key);
    } else {
        sessions.delete(key);
    }
    if matches!(shared_removal, SharedRemoval::Declined) {
        shared
            .sessions
            .clear_materialized_worker_for_incarnation(key, worker_id, closed_id);
    }
    // #19147 (review, seat r23 P3-1): no explicit coordinator release here.
    // The removal primitive released the coordinator's held rows for this
    // key under the shared lock. A second, identity-blind release here, after
    // that lock dropped and with no tuple permit, could drop a concurrent HA
    // import's claim on a new incarnation of the key (and BPF-delete its row
    // before any worker installs it).
    // #19318: emit (and harvest sibling counters) BEFORE fanning out sibling
    // deletes so a sibling processing its delete cannot race ahead of harvest.
    sessions.emit_close_delta_with_snapshot(
        key.clone(),
        decision,
        metadata.clone(),
        origin,
        false,
        closed_id,
        close_snapshot,
    );
    if allocation_conflict
        || matches!(shared_removal, SharedRemoval::Declined)
        || (local_id == 0 && fallback_session_id != 0 && closed_id != 0)
    {
        // #19313: never fan out an unconditional `DeleteLocalSibling(key)` on
        // a conflict or declined shared removal, which would erase a colliding
        // live Flow B reverse entry or newer incarnation on peer workers.
        if closed_id != 0 {
            let _ = replicate_session_delete_conditional(
                shared.peer_worker_commands,
                shared.worker_commands_by_id,
                forwarding,
                key,
                decision.nat,
                metadata.is_reverse,
                shared.tick.ns,
                closed_id,
                None,
                0,
            );
        }
    } else {
        replicate_session_delete_repairing(
            shared.peer_worker_commands,
            shared.worker_commands_by_id,
            forwarding,
            key,
            decision.nat,
            metadata.is_reverse,
            shared.tick.ns,
        );
    }
}

/// #9856: slice size for the collecting export-candidate walk below. The
/// worker loop (M2c) drives the cursor directly across passes; this Vec
/// path remains for tests and transitional callers.
const FORWARD_EXPORT_CANDIDATE_SLICE: usize = 2048;

/// #2442: the filter half of `export_forward_sessions_for_owner_rgs`. Walks the
/// table via the #9856 budgeted export cursor (epoch ≤ kick + owner-RG set)
/// and returns the export candidates (forward, locally-held,
/// forwarding-disposition sessions) WITHOUT pushing any delta.
///
/// #18780 (review cycle 3): the production LossResync no longer collects the
/// whole set up front. It walks it a page at a time with
/// [`forward_export_candidates_page`], so a refused export can resume from the
/// row it stopped at; this full walk is that page walk run to the end, kept for
/// the cells that pin the candidate SET.
#[cfg(test)]
pub(crate) fn forward_export_candidates_for_owner_rgs(
    sessions: &SessionTable,
    owner_rgs: &[i32],
    kick_epoch: u64,
) -> Vec<(SessionKey, SessionDecision, SessionMetadata, SessionOrigin)> {
    let mut export = Vec::new();
    if owner_rgs.is_empty() {
        return export;
    }
    let _ = forward_export_candidates_page(sessions, owner_rgs, kick_epoch, 0, usize::MAX, &mut export);
    export
}

/// #18780: one PAGE of the owner-RG export candidates, starting at slab slot
/// `cursor`: at most `limit` candidates are appended to `out` (forward,
/// locally-held, forwarding-disposition, epoch ≤ `kick_epoch`, the same
/// predicate as `SessionTable::iter_export_budgeted`). Returns `ResumeAt(slot)`
/// — the first slot NOT consumed, where the next page starts — or `Complete`.
/// Rows are read live at visit time, so a page started at a remembered slot
/// never re-exports a removed row or a replaced row's old copy.
pub(crate) fn forward_export_candidates_page(
    sessions: &SessionTable,
    owner_rgs: &[i32],
    kick_epoch: u64,
    mut cursor: usize,
    limit: usize,
    out: &mut Vec<(SessionKey, SessionDecision, SessionMetadata, SessionOrigin)>,
) -> crate::session::ExportWalkOutcome {
    let start_len = out.len();
    loop {
        match sessions.iter_export_budgeted(
            cursor,
            FORWARD_EXPORT_CANDIDATE_SLICE,
            kick_epoch,
            owner_rgs,
            |key, decision, metadata, origin| {
                if out.len() - start_len >= limit {
                    return false;
                }
                out.push((key.clone(), decision, metadata.clone(), origin));
                true
            },
        ) {
            crate::session::ExportWalkOutcome::ResumeAt(next) => {
                if out.len() - start_len >= limit {
                    return crate::session::ExportWalkOutcome::ResumeAt(next);
                }
                cursor = next;
            }
            crate::session::ExportWalkOutcome::Complete => {
                return crate::session::ExportWalkOutcome::Complete;
            }
        }
    }
}

// #2442: widened from `pub(in crate::afxdp::session_glue)` to `pub(crate)` so
// the session-module resync test can re-emit owned forward sessions through the
// same table-truth walk the `ExportOwnerRGSessions` command uses.
//
// #2653: this naive "emit the whole candidate set at once" helper is no longer
// on the production path. BOTH the worker-loop loss-of-sync resync AND the
// single-shot `ExportOwnerRGSessions` command now use the chunked
// drain-as-you-export (collect via `forward_export_candidates_for_owner_rgs`
// -> emit in < ring-cap chunks -> drain between chunks, see `worker::loop_body`)
// so a worker owning more sessions than the 4096-slot ring never overflows it
// mid-export. The unbounded helper is retained only as a test fixture that
// drives the candidate-selection walk directly (forward yes, reverse /
// worker-local-replica / transient-seed / TUN-origin no; fabric-ingress is
// authoritative and included), hence `#[cfg(test)]`.
#[cfg(test)]
pub(crate) fn export_forward_sessions_for_owner_rgs(
    sessions: &mut SessionTable,
    owner_rgs: &[i32],
) {
    for (key, decision, metadata, origin) in
        forward_export_candidates_for_owner_rgs(sessions, owner_rgs, u64::MAX)
    {
        sessions.emit_open_delta_with_origin(key, decision, metadata, origin, true);
    }
}

/// Apply due #11360 repairs from the current shared authority. These must run
/// at their queue boundary and before later queued commands; stale replay
/// filtering and eviction use the same worker-loop path as queued upserts.
/// If a later delete removed the shared row, run the existing worker delete
/// path so an earlier queued upsert cannot leave stale local state behind.
pub(in crate::afxdp) fn apply_session_import_repairs(
    repairs: &[worker_queue::SessionImportRepair],
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    stale_replay_dropped_keys: &mut Vec<SessionKey>,
    deleted_synced_keys: &mut Vec<SessionKey>,
    worker_id: u32,
) {
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let entries: Vec<_> = repairs
        .iter()
        .map(|repair| (repair.clone(), shared_sessions.get_cloned(&repair.key)))
        .collect();
    for (repair, entry) in entries {
        if let Some(entry) = entry {
            if synced_entry_is_stale_replay(entry.origin, &entry.metadata, forwarding) {
                note_stale_replay_fence_drop();
                stale_replay_dropped_keys.push(entry.key.clone());
            } else {
                // #15950: repairs must install the replica transform, not
                // the raw shared origin (else no NAT holder bit and
                // DeleteSynced is refused as locally-owned).
                commands::handle_upsert_synced_with_shared(
                    sessions,
                    session_map,
                    forwarding,
                    ha_state,
                    dynamic_neighbors,
                    Some(shared_sessions),
                    crate::afxdp::shared_ops::synced_replica_entry(&entry),
                    now_ns,
                    now_secs,
                    worker_id,
                );
                if sessions.probe_with_origin(&repair.key).is_some() {
                    shared_sessions.mark_materialized_worker(&repair.key, worker_id);
                }
            }
        } else {
            let old_id = sessions.session_id_for(&repair.key);
            commands::handle_delete_synced(
                sessions,
                session_map,
                forwarding,
                ha_state,
                repair.key.clone(),
                now_ns,
                now_secs,
                deleted_synced_keys,
                worker_id,
            );
            if sessions.probe_with_origin(&repair.key).is_none() {
                shared_sessions.clear_materialized_worker_for_incarnation(
                    &repair.key,
                    worker_id,
                    old_id,
                );
            }
        }
        worker_queue::complete_session_import_repair(worker_id, &repair);
    }
}

