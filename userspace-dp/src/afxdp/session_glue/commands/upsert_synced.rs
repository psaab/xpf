use super::super::*;

/// #6211: resolve the ACTIVE node's `(from_zone, to_zone)` NAME pair for a
/// synced session, so the standby's source-NAT reservation lands on the rule
/// the active actually matched rather than on the first rule whose pool merely
/// CONTAINS the translated address (which diverges when two rules carry
/// overlapping pool addresses in separate allocators).
///
/// The IDs come off the HA session-sync wire (`SessionSyncRequest`'s
/// `ingress_zone_id`/`egress_zone_id`, with the legacy name strings resolved
/// through `zone_name_to_id` for an older peer — see
/// `build_synced_session_entry`), so this is a pure local lookup: no new wire
/// field, and an old peer degrades to `None`.
///
/// `None` whenever EITHER side fails to resolve to a non-empty local zone name
/// — an unknown/dropped zone, or config drift between the nodes. `populate_zones`
/// never admits id 0 or an empty name, but the emptiness check is enforced here
/// too rather than assumed: an empty `from_zone` would silently EXCLUDE every
/// zone-scoped rule instead of leaving the axis unconstrained, which is the one
/// way this narrowing could pick a worse rule than the pre-#6211 fallback.
/// #6600: `pub(in crate::afxdp)` so the COORDINATOR's pre-publish reservation
/// resolves the zone pair through the SAME function the worker does. If the two
/// ever disagreed, the coordinator would reserve on one allocator and the worker
/// on another — the coordinator's check would pass while the port the session
/// actually names stayed unreserved, which is the defect wearing a new shape.
pub(in crate::afxdp) fn synced_source_nat_zone_pair<'a>(
    forwarding: &'a ForwardingState,
    metadata: &crate::session::SessionMetadata,
) -> crate::nat::SyncedNatZones<'a> {
    let from = forwarding.zone_id_to_name.get(&metadata.ingress_zone)?;
    let to = forwarding.zone_id_to_name.get(&metadata.egress_zone)?;
    (!from.is_empty() && !to.is_empty()).then_some((from.as_str(), to.as_str()))
}

/// #19187: verify that `peer_egress_ifindex` names a real local egress on this
/// node whose zone matches the session's `egress_zone` (when `egress_zone != 0`),
/// rejecting cross-zone stale aliasing or legacy raw-ifindex collisions.
#[inline]
pub(in crate::afxdp) fn peer_egress_matches_forwarding_zone(
    forwarding: &ForwardingState,
    peer_egress_ifindex: i32,
    egress_zone: u32,
) -> bool {
    forwarding
        .egress
        .get(&peer_egress_ifindex)
        .is_some_and(|egress| egress_zone == 0 || egress.zone_id == egress_zone)
}

/// #19187: validate and extract the peer-reported local logical egress ifindex
/// for a cluster-synced forward non-tunnel row. Returns `Some(ifindex)` iff
/// `origin.is_cluster_synced_origin()`, `!is_reverse`,
/// `resolution.tunnel_endpoint_id == 0`, `resolution.egress_ifindex > 0`, and
/// `forwarding.egress` contains that logical ifindex on THIS node with a
/// matching `egress_zone` (excluding legacy peers whose wire records carry
/// foreign or cross-zone colliding ifindex numbers).
pub(in crate::afxdp) fn validated_peer_egress_ifindex(
    forwarding: &ForwardingState,
    origin: SessionOrigin,
    is_reverse: bool,
    egress_zone: u32,
    resolution: ForwardingResolution,
) -> Option<std::num::NonZeroI32> {
    if !origin.is_cluster_synced_origin()
        || is_reverse
        || resolution.tunnel_endpoint_id != 0
        || resolution.egress_ifindex <= 0
        || !peer_egress_matches_forwarding_zone(forwarding, resolution.egress_ifindex, egress_zone)
    {
        return None;
    }
    std::num::NonZeroI32::new(resolution.egress_ifindex)
}

#[cfg(test)]
thread_local! {
    static HA_RESOLUTION_CARRY_DISABLED_19191: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// #19191 TRUE twin, test builds only: while the guard lives, THIS thread's
/// HA import handler states no HA judgment, so every import installs exactly
/// as under the #19173 rule (option B). Release builds have no switch.
#[cfg(test)]
pub(in crate::afxdp) struct HaResolutionCarryDisabledForTest(());

#[cfg(test)]
impl HaResolutionCarryDisabledForTest {
    pub(in crate::afxdp) fn new() -> Self {
        HA_RESOLUTION_CARRY_DISABLED_19191.with(|disabled| disabled.set(true));
        Self(())
    }
}

#[cfg(test)]
impl Drop for HaResolutionCarryDisabledForTest {
    fn drop(&mut self) {
        HA_RESOLUTION_CARRY_DISABLED_19191.with(|disabled| disabled.set(false));
    }
}

#[inline(always)]
fn ha_resolution_carry_disabled_for_test() -> bool {
    #[cfg(test)]
    let disabled = HA_RESOLUTION_CARRY_DISABLED_19191.with(std::cell::Cell::get);
    #[cfg(not(test))]
    let disabled = false;
    disabled
}

/// Apply `WorkerCommand::UpsertSynced`: re-resolve the synced
/// forward session with local egress (regardless of HA state — #326),
/// upsert into the session table, and publish the kernel session-map
/// entry if the upsert took.
///
/// Lifted verbatim from `apply_worker_commands` at the
/// `WorkerCommand::UpsertSynced` match arm.
///
/// Synced sessions arrive with the remote node's interface indices
/// and MACs which don't work on this node. By resolving on receipt
/// (even on standby), sessions are immediately forwarding-ready at
/// activation — the helper no longer needs a second activation-time
/// forward scan to fix them up. HA enforcement still happens at
/// packet time via flow cache validation
/// (`enforce_ha_resolution_snapshot`).
#[cfg(test)]
pub(in crate::afxdp::session_glue) fn handle_upsert_synced(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    entry: SyncedSessionEntry,
    now_ns: u64,
    now_secs: u64,
    worker_id: u32,
) {
    handle_upsert_synced_with_shared(
        sessions,
        session_map,
        forwarding,
        ha_state,
        dynamic_neighbors,
        None,
        entry,
        now_ns,
        now_secs,
        worker_id,
    );
}

pub(in crate::afxdp::session_glue) fn handle_upsert_synced_with_shared(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    shared_sessions: Option<&ShardedSharedSessions>,
    mut entry: SyncedSessionEntry,
    now_ns: u64,
    now_secs: u64,
    // #6211 F2: THIS worker's id, from `WorkerLaunchPlan::worker_id` via
    // `apply_worker_commands`. The synced entry is fanned out to every live worker,
    // so the reservation below must record which worker took it.
    worker_id: u32,
) {
    let key = entry.key.clone();
    // #14669: the peer's stamped owner_rg_id is not this node's ownership.
    // Compute allow_replace_local / is_active only AFTER a cache-free local
    // re-resolution yields the local owner. The cached variant would serve
    // the peer's LocalDelivery verbatim (foreign local_ifindex) and its
    // neighbor fallback would reuse the peer's egress/MAC on NoRoute.
    let mut allow_replace_local =
        synced_entry_allows_local_replace(ha_state, entry.metadata.owner_rg_id, now_secs);
    // #19191: this node's HA judgment of the import, stated below when the
    // import stores an unenforced local candidate.
    let mut local_ha_rederivation = None;
    // #20176 (X09-F6): local forwarding-group pin and peer-synced L7 app_id
    // resolved from `shared_sessions` (HA import side-table) before worker install.
    let mut synced_fwd_group_decision = crate::forwarding_groups::FwdDecision::UNDECIDED;
    let entry_session_id = entry.session_id;
    let synced_app_id = shared_sessions
        .map(|s| s.synced_app_id_for_session(&key, entry_session_id))
        .filter(|&id| id != 0)
        .unwrap_or_else(|| sessions.dpi_state_for(&key).0);
    if !entry.metadata.is_reverse {
        // #9752 round 3: resolve with the EFFECTIVE stamp. A (0,0) re-import
        // over a stamped stored entry is an old sender's resend, and the
        // install below preserves the stamp — resolving with the incoming
        // (0,0) would install a default-table resolution under it.
        if let Some((domain, check)) =
            sessions.preserved_install_table_for(&key, &entry.decision, entry.session_id)
        {
            entry.decision.install_table_domain = domain;
            entry.decision.install_table_check = check;
        }
        let flow = SessionFlow {
            src_ip: key.src_ip,
            dst_ip: key.dst_ip,
            forward_key: key.clone(),
        };
        let peer_resolution = entry.decision.resolution;
        // #19187: capture the validated peer-reported logical egress ifindex
        // BEFORE local re-resolution overwrites `entry.decision.resolution`
        // with a split-FIB fallback. Preserves any already-stamped validated
        // value on cluster-synced rows AND on `SharedPromote`/`WorkerLocalImport`
        // replicas replicated from a pre-FRR promoted row (locally created
        // `ForwardFlow` rows carry `None` and stay `None`).
        if entry.origin.is_cluster_synced_origin() {
            entry.metadata.peer_egress_ifindex = entry
                .metadata
                .peer_egress_ifindex
                .filter(|ifindex| {
                    peer_egress_matches_forwarding_zone(
                        forwarding,
                        ifindex.get(),
                        entry.metadata.egress_zone,
                    )
                })
                .or_else(|| {
                    validated_peer_egress_ifindex(
                        forwarding,
                        entry.origin,
                        entry.metadata.is_reverse,
                        entry.metadata.egress_zone,
                        peer_resolution,
                    )
                });
        } else if matches!(
            entry.origin,
            SessionOrigin::SharedPromote | SessionOrigin::WorkerLocalImport
        ) {
            entry.metadata.peer_egress_ifindex = entry.metadata.peer_egress_ifindex.filter(
                |ifindex| {
                    peer_egress_matches_forwarding_zone(
                        forwarding,
                        ifindex.get(),
                        entry.metadata.egress_zone,
                    )
                },
            );
        } else {
            entry.metadata.peer_egress_ifindex = None;
        }
        let fg_synced = crate::afxdp::poll_descriptor::forwarding_groups_stage::resolve_forwarding_group_for_synced_session(
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_secs,
            &flow,
            &entry.metadata,
            entry.decision,
            peer_resolution,
            false,
            synced_app_id,
        );
        let raw_resolved = if let Some((fg_dec, fg_res_opt)) = fg_synced {
            synced_fwd_group_decision = fg_dec;
            fg_res_opt
        } else {
            None
        }
        .unwrap_or_else(|| {
            lookup_forwarding_resolution_for_session_without_cache(
                forwarding,
                dynamic_neighbors,
                &flow,
                entry.decision,
            )
            .resolution
        });
        let new_owner = owner_rg_for_resolution(forwarding, raw_resolved);
        if new_owner > 0 {
            entry.metadata.owner_rg_id = new_owner;
        }
        allow_replace_local =
            synced_entry_allows_local_replace(ha_state, entry.metadata.owner_rg_id, now_secs);
        let is_active = !allow_replace_local;
        // On active node, enforce HA snapshot to filter out sessions
        // for inactive RGs. On standby, skip HA enforcement — store
        // the resolved ForwardCandidate so the session is ready when
        // activation happens. The packet path enforces HA state via
        // flow cache validation.
        let mut re_resolved = if is_active {
            enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, raw_resolved)
        } else {
            raw_resolved
        };
        // #326 standby readiness: when the local FIB has no route /
        // neighbor yet, keep the session forwarding-ready at activation
        // from the peer candidate, but ONLY after cached_session_resolution
        // revalidates its egress/neighbor against THIS node's live state
        // (foreign or stale bindings are rejected). Never reached for a
        // peer LocalDelivery: that disposition is not a ForwardCandidate,
        // so the foreign local_ifindex cannot survive (#14669).
        if !is_active
            && matches!(
                re_resolved.disposition,
                ForwardingDisposition::NoRoute | ForwardingDisposition::MissingNeighbor
            )
        {
            if let Some(fallback) =
                cached_session_resolution(forwarding, dynamic_neighbors, peer_resolution)
            {
                re_resolved = fallback;
            }
        }
        // #9752: a terminal re-resolve arms the purge walk (D8).
        if re_resolved.disposition == ForwardingDisposition::TableUnavailable {
            flag_install_table_purge(worker_id);
        }
        if re_resolved.disposition != ForwardingDisposition::HAInactive {
            entry.decision.resolution = re_resolved;
        }
        // #19187: on promoted/replicated local rows, clear `peer_egress_ifindex`
        // only when active-owner local FIB resolution (`raw_resolved`, not a
        // standby peer-candidate fallback or `HAInactive` skip) converged onto
        // that egress.
        if !entry.origin.is_cluster_synced_origin()
            && is_active
            && re_resolved.disposition != ForwardingDisposition::HAInactive
            && entry.decision.resolution == raw_resolved
            && entry
                .metadata
                .peer_egress_ifindex
                .is_some_and(|peer| peer.get() == entry.decision.resolution.egress_ifindex)
        {
            entry.metadata.peer_egress_ifindex = None;
        }
        // #19191: on a node where the owner RG is not forwarding-active, the
        // import stores the raw local candidate unenforced (above), while the
        // slow path persists the HA-derived redirect into the row on its
        // first packet (#12265 Owner-persist). Every periodic re-import
        // (primary liveness, 1-10 s) then differed from the row by that
        // judgment alone and minted a new install epoch, evicting every
        // cached redirected flow once per interval. State the judgment, under
        // THIS command's HA snapshot, so the install can keep the row's
        // resolution when that is the only difference. Stated only for the
        // raw lookup itself (not the #326 peer-candidate fallback) and only
        // when it derives a FabricRedirect; the install checks the rest
        // (`ha_resolution_carry_applies`).
        if !is_active
            && entry.decision.resolution == raw_resolved
            && matches!(
                raw_resolved.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
            )
            && !ha_resolution_carry_disabled_for_test()
        {
            let derived = direct_arrival_rederivation(
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                &key,
                &entry.decision,
                &entry.metadata,
                raw_resolved,
            );
            if derived.disposition == ForwardingDisposition::FabricRedirect {
                local_ha_rederivation = Some(crate::session::LocalHaRederivation {
                    from: raw_resolved,
                    to: derived,
                });
            }
        }
    }
    // #9951: a zero token carries no leak provenance and is recomputed locally
    // for peer-synced rows (wire imports always arrive as zero). A nonzero
    // token was computed before this row was published (sibling fan-out and
    // bring-up replay preserve it), so keep it as revocation evidence instead
    // of discarding it — recomputing after removal would install an unstamped
    // session the resolver arms can never revoke.
    if entry.origin.is_peer_synced() && entry.leak_incarnation == 0 {
        let target = if entry.metadata.is_reverse {
            entry.key.dst_ip
        } else {
            let flow = SessionFlow {
                src_ip: entry.key.src_ip,
                dst_ip: entry.key.dst_ip,
                forward_key: entry.key.clone(),
            };
            resolution_target_for_session(&flow, entry.decision)
        };
        entry.leak_incarnation =
            super::super::leak_incarnation_for_session(forwarding, entry.decision, target)
                .unwrap_or(0);
    }

    let metadata = entry.metadata.clone();
    // #6979 F3: the REPLACED session's reservation identity, captured before
    // `upsert_synced_with_origin` removes the entry and discards `_previous`.
    //
    // Most replacements need nothing here: `reserve_flow` is keyed on the
    // ORIGINAL 5-tuple (`SourceNatFlowKey`), so when the new decision also
    // reserves, it finds the incumbent under the same flow and retires it with
    // release semantics (#6528). That covers a NAT -> different-NAT re-decision.
    //
    // It does NOT cover a replacement that never reaches `reserve_flow`. The
    // reserve is gated twice — here on `is_peer_synced() && !is_reverse`, and
    // inside `reserve_synced_source_nat_allocation_with_holder` on
    // `nat.rewrite_src.is_some()` — so a NAT -> NO-NAT re-decision (the active
    // re-evaluates a reused 5-tuple after its NAT rule is withdrawn), a flip to
    // a reverse entry, or a peer-synced -> local-origin replace all install the
    // new session while the old port stays reserved forever. Nothing else frees
    // it: delete-sync releases the CURRENT decision, which no longer names that
    // port.
    // #15966r: a prewarm-restored SharedPromote entry is locally-owned in
    // provenance (peer deletes must refuse it) but its worker replica must
    // reserve/release NAT holders exactly like a peer-synced replica:
    // replacing a WorkerLocalImport holder with a non-reserving origin
    // would free the live translated port. Treat SharedPromote as
    // reserving for the accounting below without changing its origin.
    let reserving_origin = entry.origin.is_peer_synced()
        || entry.origin == SessionOrigin::SharedPromote;
    let previous_reservation = sessions.entry_with_origin(&key);
    // #9412: the Copy fields read after the install, captured before
    // `into_session_install` consumes the entry. It carries the peer's stable
    let (entry_origin, entry_decision, leak_incarnation, entry_source_nat_static) = (
        entry.origin,
        entry.decision,
        entry.leak_incarnation,
        entry.source_nat_static,
    );
    let pptp_call_ids = entry.pptp_call_ids;
    let previous_persistent_hold_16615 = sessions.persistent_lease_hold_for(&key);
    let reservation_target_changed = previous_reservation.as_ref().is_some_and(
        |(prev_decision, prev_metadata, _)| {
            prev_metadata.is_reverse != metadata.is_reverse
                || prev_decision.nat != entry_decision.nat
                || prev_metadata.ingress_zone != metadata.ingress_zone
                || prev_metadata.egress_zone != metadata.egress_zone
        },
    );
    let worker_will_reserve_persistent_hold = reserving_origin && !metadata.is_reverse;
    let incoming_recorded_hold = entry.persistent_lease_hold;
    let selected_persistent_hold = incoming_recorded_hold.or_else(|| {
        worker_will_reserve_persistent_hold
            .then(|| {
                crate::nat::persistent_inbound_hold_owner_for_synced(
                    &forwarding.source_nat_rules,
                    &key,
                    entry_decision.nat,
                    metadata.is_reverse,
                    now_ns,
                )
            })
            .flatten()
    });
    let preserve_unmatched_incumbent = incoming_recorded_hold.is_none()
        && worker_will_reserve_persistent_hold
        && !reservation_target_changed
        && selected_persistent_hold.is_none();
    let persistent_hold_for_install = selected_persistent_hold
        .map(|hold| {
            previous_persistent_hold_16615
                .filter(|previous| previous.same_lease(hold))
                .unwrap_or_else(|| {
                    hold.with_owner(crate::nat::PersistentLeaseOwner::LocalWorker)
                })
        })
        .or_else(|| {
            preserve_unmatched_incumbent
                .then_some(previous_persistent_hold_16615)
                .flatten()
        });
    let mut acquired_persistent_hold = false;
    if let Some(hold) = persistent_hold_for_install
        && (reservation_target_changed
            || !previous_persistent_hold_16615.is_some_and(|previous| previous.same_lease(hold)))
    {
        if !crate::nat::acquire_recorded_persistent_inbound_hold(
            &forwarding.source_nat_rules,
            hold,
            crate::nat::TranslatedTuple {
                ip: key.dst_ip,
                port: key.dst_port,
            },
            now_ns,
        ) {
            return;
        }
        acquired_persistent_hold = true;
    }
    entry.persistent_lease_hold = persistent_hold_for_install;
    // #19173: the install stamps the leak incarnation itself, so its epoch
    // carry can compare it with the replaced row's. #19191: with this node's
    // HA judgment, an import that differs from the row only by it keeps the
    // row's resolution. The publish below still names `entry_decision`: the
    // session-map row it writes depends on the resolution only through
    // `LocalDelivery`, which neither a carried row nor its import holds.
    // #19030 (Seat 2 P1-1): a `WorkerLocalImport` replica (from local
    // sibling replication or bring-up replay) must NEVER replace a live local
    // authority row (`SharedPromote`, `ForwardFlow`, etc.) even when
    // `ha_state` is empty (standalone mode, `owner_rg_id == 0`, where
    // `synced_entry_allows_local_replace` returns `true` for HA-import
    // callers). Keep `allow_replace_local` itself unchanged for standby
    // re-resolution and BPF steering publication.
    let upsert_allow_replace_local =
        allow_replace_local && entry_origin != SessionOrigin::WorkerLocalImport;
    if sessions.upsert_synced_import(
        entry.into_session_install(now_ns),
        upsert_allow_replace_local,
        leak_incarnation,
        local_ha_rederivation,
    ) {
        // #18550: on the node that forwards this entry's owner RG
        // (`!allow_replace_local`: the owner RG is locally forwarding-active,
        // or the owner RG is 0 and any RG is forwarding-active here), an
        // import that landed on a row ALREADY past its idle deadline must not
        // leave it fail-closed. The #16043 same-incarnation rule kept the
        // crossed anchor, and `IdleCrossed` does not fall back to the shared
        // row, so every lookup missed until the wheel's SELF-HEAL visited the
        // row. Here the wheel AGEs a crossed row once that edge is spent, and
        // the same import onto the reaped (absent) row installs a fresh
        // anchor, so the re-stamp only removes the dependence on which of the
        // two ran first. It mirrors the SELF-HEAL arm, including recording the
        // activation epoch, so the revived row ages after ONE window. It is a
        // no-op on a still-live row (the #16043 anchor stands), on the standby
        // (HOLD, #16880), and on a LOCAL row (which the guard above refuses to
        // replace here anyway).
        if !allow_replace_local {
            sessions.restamp_lapsed_peer_synced(&key, now_ns);
        }
        // #6979 F3 + #14669: release the replaced reservation when the new
        // entry will NOT re-reserve this flow in the SAME allocator, or will
        // not reserve at all. Mirrors `handle_delete_synced`'s teardown —
        // same helpers, same holder id. `reserve_flow`'s stale-tuple eviction
        // only retires an incumbent in the allocator the NEW reservation
        // lands in, so a Pool A -> Pool B / Pool -> static / SNAT -> NAT64
        // (or reverse) move would strand Pool A's holder bit forever. The
        // release sweep is keyed on the PREVIOUS translated tuple and
        // no-ops in allocators not holding that exact tuple, so releasing
        // before re-reserving cannot free the new (different-tuple)
        // reservation.
        //
        // #17683: the inbound persistent hold is a separate per-session
        // reference. Repeated HA refreshes of an unchanged entry must neither
        // drop it before re-reserving nor acquire a duplicate reference.
        let new_entry_reserves = reserving_origin
            && !metadata.is_reverse
            && entry_decision.nat.rewrite_src.is_some();
        let preserve_previous_persistent_hold = previous_persistent_hold_16615.is_none()
            || (persistent_hold_for_install
                .is_some_and(|hold| {
                    previous_persistent_hold_16615
                        .is_some_and(|previous| previous.same_lease(hold))
                })
                && !acquired_persistent_hold);
        if !new_entry_reserves || reservation_target_changed {
            if let Some((prev_decision, prev_metadata, _)) = previous_reservation {
                if preserve_previous_persistent_hold {
                    crate::nat::release_source_nat_allocation_for_worker_preserving_persistent_hold(
                        &forwarding.iface_nat_allocators,
                        &forwarding.source_nat_rules,
                        &key,
                        prev_decision.nat,
                        prev_metadata.is_reverse,
                        now_ns,
                        worker_id,
                    );
                } else {
                    crate::nat::release_source_nat_allocation_for_worker_with_hold(
                        &forwarding.iface_nat_allocators,
                        &forwarding.source_nat_rules,
                        &key,
                        prev_decision.nat,
                        prev_metadata.is_reverse,
                        now_ns,
                        worker_id,
                        previous_persistent_hold_16615,
                    );
                }
                crate::nat64::release_nat64_allocation_for_worker(
                    &forwarding.nat64,
                    &key,
                    prev_decision.nat,
                    prev_metadata.is_reverse,
                    now_ns,
                    worker_id,
                );
            }
        }
        if !reservation_target_changed
            && new_entry_reserves
            && let Some(previous_hold) = previous_persistent_hold_16615
            && !persistent_hold_for_install
                .is_some_and(|hold| previous_hold.same_lease(hold))
        {
            crate::nat::release_recorded_persistent_inbound_hold(
                &forwarding.source_nat_rules,
                previous_hold,
                now_ns,
            );
        }
        // #4388: reserve the synced session's translated NAT pool port in this
        // node's LOCAL source-NAT allocator. The standby imports the active
        // node's pre-computed NAT decision but never runs `allocate_translation`,
        // so without this its allocator does not know `(pool_addr, port)` is in
        // use — post-failover a new local flow could reuse it, colliding two
        // sessions on one NAT source tuple. Only forward, peer-synced entries
        // reserve (a reverse entry carries the destination rewrite, not the
        // pool source port; a local-origin entry already allocated its port on
        // the active path). The reservation is freed by the standard teardown
        // (`release_source_nat_allocation`) on reap or delete-sync.
        // #18531: an alias imported from the peer never books the
        // translation; the canonical row owns it (see
        // `upsert_synced_session_with_policy`). Nor does a `SharedPromote`
        // row of the alias shape: a promotion only re-tags the row it
        // replaces, so it takes no NEW booking and keeps whatever that row
        // held (`new_entry_reserves` below stays true, so a held booking is
        // not released). A promoted peer alias therefore still books
        // nothing and cannot refuse the canonical row's later import (review
        // E/F: before, every other worker booked the identity on the
        // promotion's replica and the canonical import was refused for the
        // flow's lifetime). A prewarm `SharedPromote` that replaces a
        // reserving `WorkerLocalImport` keeps that booking (#15966r). A
        // `WorkerLocalImport` replica reserves whatever its key: it IS this
        // node's allocation.
        let alias_books_nothing = crate::session::is_forward_wire_alias(&key, entry_decision.nat)
            && (entry_origin.is_cluster_synced_origin()
                || entry_origin == SessionOrigin::SharedPromote);
        if reserving_origin && !metadata.is_reverse && !alias_books_nothing {
            if entry_decision.nat.rewrite_src.is_some() && !entry_decision.nat.nat64 {
                // #15191 / #19247: borrow the memoized non-pool domains from
                // this same generation with zero allocation and zero Arc
                // refcount bounce, and skip the reservation altogether for
                // non-SNAT and NAT64 flows.
                let synced_domains = crate::nat::SyncedSourceNatDomains {
                    source_nat_static: entry_source_nat_static,
                    static_externals: forwarding.static_nat.external_identities(),
                    nptv6_externals: Some(forwarding.nptv6.externals_slice()),
                };
                if !crate::nat::reserve_synced_source_nat_allocation_for_worker_preserving_persistent_hold(
                    &forwarding.iface_nat_allocators,
                    &forwarding.source_nat_rules,
                    &key,
                    entry_decision.nat,
                    metadata.is_reverse,
                    synced_source_nat_zone_pair(forwarding, &metadata),
                    now_ns,
                    worker_id,
                    synced_domains,
                ) {
                    super::super::worker_commands::note_worker_synced_nat_reserve_refused();
                }
            }
            sessions.set_persistent_lease_hold(&key, persistent_hold_for_install);
            // #4512: same treatment for NAT64. The translated `(pool v4, port)`
            // rides the synced `NatDecision` (`rewrite_src_port`), but the
            // standby never runs `allocate_source`, so without this its NAT64
            // allocator does not know the port is in use — post-failover a
            // fresh local NAT64 flow could reuse it, two flows colliding on one
            // translated source (RFC 6146 BIB violation across a cross-node
            // failover). No-op for a non-NAT64 decision. Freed by the same
            // `release_nat64_allocation` on reap / delete-sync.
            if entry_decision.nat.nat64
                && !crate::nat64::reserve_synced_nat64_allocation_for_worker(
                    &forwarding.nat64,
                    &key,
                    entry_decision.nat,
                    metadata.is_reverse,
                    // #6528: same clock, same reason as the source-NAT reserve.
                    now_ns,
                    worker_id,
                )
            {
                super::super::worker_commands::note_worker_synced_nat_reserve_refused();
            }
        }
        if synced_app_id != 0 {
            sessions.seed_dpi_app_id_for_key(&key, synced_app_id);
        }
        if !synced_fwd_group_decision.is_undecided() {
            sessions.set_fwd_group_decision(&key, synced_fwd_group_decision.0);
            if let Some(shared) = shared_sessions {
                shared.set_fwd_group_decision_for_session(
                    &key,
                    entry_session_id,
                    synced_fwd_group_decision.0,
                );
            }
        }
        // #15153 (B11-01): re-derive the PPTP association from the pair the
        // shared entry still carries. A worker respawn / full reconcile
        // replays only UpsertSynced (replicate_session_upsert, replay_late,
        // and the #11360/#15105 repair re-read all funnel here), so without
        // this the respawned worker holds the Pptp(H) session but no
        // association to resolve GRE data to Pptp(H) — it falls to
        // pre-#7699 unassociated/flowless handling. The import-time
        // InstallPptpAssociation command cannot cover this: it is queued
        // once per import on the OLD worker generation. Synthesized
        // reverse companions carry pptp_call_ids 0, and a reverse key's
        // endpoints are swapped, so gating on the forward Pptp(_)
        // discriminator plus a decodable pair keeps this exact. The
        // install is idempotent for an identical call and preserves a
        // local control binding; a handle mismatch (pair decodes to a
        // different handle than the key names) is not re-derived — that
        // disagreement was already refused at HA import.
        if forwarding.pptp_enabled()
            && let crate::session::TunnelDiscriminator::Pptp(handle) = key.discriminator
        {
            if let Some(call) = crate::session::pptp::PptpCall::from_wire_call_ids_in_domain(
                key.routing_domain,
                pptp_call_ids,
                key.src_ip,
                key.dst_ip,
            ) {
                if call.handle() == handle {
                    let _ = sessions.pptp_mut().install_synced_association(call, now_ns);
                }
            }
        }
        publish_worker_session_map_entry(
            session_map,
            forwarding,
            &key,
            entry_decision,
            &metadata,
            entry_origin,
            allow_replace_local,
        );
    } else if acquired_persistent_hold {
        if let Some(hold) = persistent_hold_for_install {
            crate::nat::release_recorded_persistent_inbound_hold(
                &forwarding.source_nat_rules,
                hold,
                now_ns,
            );
        }
    }
    // #19046: attach both the upserted key and its derived companion to any
    // tracked live-served clock (zero locks when registry is absent/empty),
    // covering retained local rows when `upsert_synced_import` declines replace.
    sessions.attach_live_served_from_registry(&key);
    let companion_key = crate::session::reverse_session_key(&key, entry_decision.nat);
    sessions.attach_live_served_from_registry(&companion_key);
}
