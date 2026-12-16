use super::*;

/// #16217 (FZDiag35): the stamp-free reverse conversion test,
/// extracted verbatim from the session-hit slow path so the
/// stamp=2 unit cell judges the production predicate, not a copy.
/// Returns the zone-encoded FabricRedirect to adopt when ALL of:
/// the hit is a reverse hit, the packet did not arrive on the
/// fabric link (anti-loop), the current disposition is a local
/// ForwardCandidate, and the reply destination's connected owner
/// RG is KNOWN (>0) and NOT forwarding-active locally. Soundness
/// (no false-convert shape): a destination whose connected owner
/// is locally active is the ordinary locally-served reply and
/// keeps its candidate; an unknown owner (no connected prefix —
/// gateway/default-routed) is not peer-ownership and never
/// converts. The session's stored owner stamp is deliberately NOT
/// consulted: pre-fix rows carry the reply-egress row's RG there.
///
/// #18659: a local `MissingNeighbor` converts on the same terms as a
/// `ForwardCandidate`. In both the local egress cannot reach a
/// destination whose owner is the peer. MissingNeighbor only says the
/// local next hop (the WAN gateway, on a node that has just taken the
/// WAN RG) is not resolved yet. Without this, a row the activation
/// refresh had already laundered onto that gateway kept answering
/// MissingNeighbor, and its replies took the #1913 MissingNeighbor
/// gate (wan->wan, default deny) until the neighbor generation moved.
/// Both no-convert guards are unchanged: a locally active owner or an
/// unknown owner keeps its local MissingNeighbor.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reverse_hit_departed_destination_redirect(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    fabric_link_ingress: bool,
    is_reverse: bool,
    resolution_target: IpAddr,
    table: Option<&str>,
    egress_zone: u32,
    disposition: ForwardingDisposition,
) -> Option<ForwardingResolution> {
    if !is_reverse
        || fabric_link_ingress
        || !matches!(
            disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        )
    {
        return None;
    }
    let dest_rg = super::connected_owner_rg_for_target_in_table(
        forwarding,
        resolution_target,
        table,
    );
    let destination_local = dest_rg > 0
        && ha_state
            .get(&dest_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs));
    // #19171 fold 1 (codex-e P2-2): a route more specific than the covering
    // connected prefix makes this local answer a legitimate route, not the
    // withheld FIB's default-route mis-resolution; it stands.
    if dest_rg > 0
        && !destination_local
        && !super::forwarding::more_specific_route_than_connected(forwarding, resolution_target, table)
    {
        let redirect =
            super::forwarding::resolve_zone_encoded_fabric_redirect_by_id(forwarding, egress_zone)?;
        if let Some(peer_ifindex) = super::forwarding::connected_lpm_ifindex(
            forwarding,
            resolution_target,
            table,
            super::forwarding::ConnectedSources::RowsThenLedger,
        ) {
            let synthetic_pre = ForwardingResolution {
                disposition: ForwardingDisposition::ClusterTerminalHAInactive,
                local_ifindex: 0,
                egress_ifindex: 0,
                tx_ifindex: 0,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: peer_ifindex,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            };
            return Some(super::forwarding::stamp_fabric_redirect_peer_mtu(
                redirect,
                forwarding,
                synthetic_pre,
                Some(resolution_target),
                None,
                false,
            ));
        }
        Some(redirect)
    } else {
        None
    }
}

/// #17063: persist a deferred forwarding revalidation — the single
/// source of truth for the #12265 Owner-persist step. The production
/// poll path calls this after its #9519 Owner verdict
/// (`foreign_arrival_zone.is_none()`); the `#[cfg(test)]` wrapper
/// below calls it after its caller-supplied Owner verdict. Tests
/// therefore exercise the same persist production runs, never a
/// re-spelled copy.
pub(in crate::afxdp) fn apply_deferred_forwarding_revalidation(
    sessions: &mut SessionTable,
    resolved: &mut ResolvedFlowSessionDecision,
) {
    let Some(revalidation) = resolved.deferred_forwarding_revalidation.take() else {
        return;
    };
    if revalidation.invalidate_policy_revalidation {
        sessions.invalidate_policy_revalidation(&resolved.key);
    }
    // #14941: `new_egress_zone` is direction-relative (the hit
    // packet's egress leg). Map it to the forward flow's egress
    // before persisting: a reverse hit's resolved zone is the
    // forward ingress and must not overwrite forward `egress_zone`
    // / reverse `ingress_zone`.
    let forward_zone = crate::afxdp::shared_ops::forward_egress_zone_for_hit(
        resolved.metadata.is_reverse,
        revalidation.new_egress_zone,
        resolved.metadata.ingress_zone,
    )
    .as_option();
    sessions.revalidate_forwarding_resolution_with_egress_zone(
        &resolved.key,
        revalidation.resolution,
        revalidation.owner_rg_id,
        forward_zone,
    );
    if let Some(owner_rg_id) = revalidation.owner_rg_id {
        resolved.metadata.owner_rg_id = owner_rg_id;
    }
    if let Some(zone) = forward_zone {
        if resolved.metadata.is_reverse {
            resolved.metadata.ingress_zone = zone;
        } else {
            resolved.metadata.egress_zone = zone;
        }
    }
}

/// #13938 Owner replay of a session hit, run by the poll path only after
/// this packet's authority verdict names it an Owner, and then (#19175 fold
/// 1, Codex P2-1) the shared-map publication of any close it applied.
///
/// The replay (`apply_deferred_owner_hit_with_ack`) is the one local-hit
/// state machine: refresh, handshake, `stamp_tcp_close`, F17, the HA Update,
/// the close relay, the #16489 baseline. It reports the matched canonical
/// key only when the packet made close progress. Then, and only then, the
/// close is published to shared: the matched row and, when it is in this
/// table, the companion F17 just closed (`shared_close_publications`),
/// each by an incarnation-safe, monotonic restamp
/// (`shared_ops::restamp_shared_close_classes`).
///
/// Why here, after the replay, and not inside it or in the emit: the table
/// holds no shared-map handle, and this is the first point where both the
/// closed rows and the shared maps are in hand. It runs after the deferred
/// promotion, which published the pre-replay (still open) rows
/// (`promote.rs`, `publish_shared_session`), so the restamp is the later
/// writer and raises those rows. The same holds for a local hit and for a
/// row this packet materialized or synthesized, which owe their close to
/// this replay (`authority_deferred`).
///
/// Not published: a companion that is not in this table (it lives only in
/// shared, or on a sibling that applies the #18520 relay to its table
/// alone). Its incarnation is not in hand here, and a reverse row's shared
/// id need not equal its forward's.
#[expect(clippy::too_many_arguments, reason = "#19175: the replay's packet inputs plus the three shared maps the close is published to")]
pub(in crate::afxdp) fn replay_owner_hit(
    sessions: &mut SessionTable,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    key: &SessionKey,
    now_ns: u64,
    tcp_flags: u8,
    payload_len: u32,
    ack: Option<u32>,
) -> crate::session::OwnerReplayOutcome {
    let outcome =
        sessions.apply_deferred_owner_hit_with_ack(key, now_ns, tcp_flags, payload_len, ack);
    let Some(closed) = outcome.closed_key.as_ref() else {
        return outcome;
    };
    let [hit, companion] = sessions.shared_close_publications(closed);
    #[cfg(test)]
    run_close_publish_hook();
    match (hit, companion) {
        (Some(hit), Some(companion)) => {
            crate::afxdp::shared_ops::restamp_shared_close_classes(
                shared_sessions,
                shared_nat_sessions,
                shared_forward_wire_sessions,
                &[hit, companion],
            );
        }
        (Some(hit), None) => {
            crate::afxdp::shared_ops::restamp_shared_close_classes(
                shared_sessions,
                shared_nat_sessions,
                shared_forward_wire_sessions,
                std::slice::from_ref(&hit),
            );
        }
        _ => {}
    }
    outcome
}

#[cfg(test)]
thread_local! {
    static CLOSE_PUBLISH_HOOK_19175: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// #19175 fold 1 test seam: run `hook` once, on this thread, between the
/// Owner replay's close and its shared publication (a shared replacement
/// that lands in that window).
#[cfg(test)]
pub(in crate::afxdp) fn set_close_publish_hook_for_test(hook: impl FnOnce() + 'static) {
    CLOSE_PUBLISH_HOOK_19175.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_close_publish_hook() {
    let hook = CLOSE_PUBLISH_HOOK_19175.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// #17063: test-only convenience over the production
/// `resolve_flow_session_decision_with_conntrack_and_payload_and_ack`
/// entry point. It carries no packet frame (payload honestly 0, ack
/// honestly `None`), no conntrack fds (`-1, -1` via the caller's
/// bundle), applies the deferred promotion under the caller-supplied
/// verdict exactly as the poll Owner site does, and — only for an
/// Owner verdict — persists the deferred forwarding revalidation
/// through [`apply_deferred_forwarding_revalidation`], the same
/// helper the poll path calls. `fabric_ingress` and
/// `fabric_link_ingress` are separate arguments so a cell can drive
/// `fabric_ingress=true, fabric_link_ingress=false` (a logical fabric
/// arrival that did not arrive on the fabric link).
#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn resolve_flow_session_decision(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    flow: &SessionFlow,
    protocol: u8,
    tcp_flags: u8,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    fabric_ingress: bool,
    fabric_link_ingress: bool,
    ha_startup_grace_until_secs: u64,
    worker_id: u32,
    verdict: SessionHitVerdict,
) -> Option<ResolvedFlowSessionDecision> {
    let mut resolved = resolve_flow_session_decision_with_conntrack_and_payload_and_ack(
        sessions,
        session_map,
        shared,
        forwarding,
        ha_state,
        dynamic_neighbors,
        flow,
        protocol,
        tcp_flags,
        0,
        ingress_ifindex,
        ingress_vlan_id,
        fabric_ingress,
        fabric_link_ingress,
        ha_startup_grace_until_secs,
        worker_id,
        None,
        None,
        false,
        None,
    )?;
    let mut purged_keys = Vec::new();
    maybe_promote_synced_session_with_conntrack(
        sessions,
        session_map,
        shared.with_conntrack_tick(ConntrackFds { v4: -1, v6: -1 }, shared.tick),
        forwarding,
        ha_state,
        tcp_flags,
        worker_id,
        verdict,
        &mut resolved,
        &mut purged_keys,
    );
    if verdict == SessionHitVerdict::Owner {
        apply_deferred_forwarding_revalidation(sessions, &mut resolved);
    }

    Some(resolved)
}


/// #16042: production variant carrying TCP payload progress and the
/// parsed segment ack. This is the entry point the production poll
/// session-hit path calls; the poll fabric-adoption miss site calls
/// it with `ack = None`, since no segment ack is parsed there.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn resolve_flow_session_decision_with_conntrack_and_payload_and_ack(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared: SharedSessionRefs<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    flow: &SessionFlow,
    protocol: u8,
    tcp_flags: u8,
    payload_len: u32,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    fabric_ingress: bool,
    fabric_link_ingress: bool,
    ha_startup_grace_until_secs: u64,
    worker_id: u32,
    prevalidated_forward_nat_match: Option<crate::session::ForwardSessionMatch>,
    ack: Option<u32>,
    fabric_adopted: bool,
    adopted_recovery: Option<AdoptedRecovery>,
) -> Option<ResolvedFlowSessionDecision> {
    resolve_flow_session_decision_with_conntrack_inner(
        sessions, session_map, shared, forwarding, ha_state,
        dynamic_neighbors, flow, protocol, tcp_flags, payload_len,
        ingress_ifindex, ingress_vlan_id, fabric_ingress, fabric_link_ingress,
        ha_startup_grace_until_secs, worker_id, prevalidated_forward_nat_match, ack,
        fabric_adopted, adopted_recovery,
    )
}

/// #18620: retire this worker's `FabricPuntSeed` for the flow once this node
/// forwards the flow's egress. Returns whether the seed was retired. The
/// caller passes the seed's canonical `key`, decision and metadata from its own
/// lookup hit, so nothing is probed or cloned here for a packet that did not
/// hit a seed. `key` is the row's canonical key, not the packet's: the two
/// differ for a hit through the forward-wire alias, and deleting the packet's
/// key there would leave the seed and drop the steering row of another tuple.
///
/// A punt seed (#7770) is the punting node's record of a flow whose egress RG
/// the PEER owned when its first packet arrived. It is NAT-free and it
/// fabric-redirects. Its only job is to admit the peer's fabric-returned reply
/// until the peer's HA import lands. It is not authority: the peer adjudicated
/// and translated the flow, and the seed is never exported, replicated or
/// demoted.
///
/// That premise ends when this node forwards the flow's egress. A seed that
/// survives to that point SHADOWS the flow. Every forward packet hits it first
/// and leaves NAT-free toward a fabric peer that no longer forwards the RG,
/// and the shadowed traffic keeps it from ever idling out. On loss this was the
/// persistent half of #18620:
///   - a demotion-window revocation removed the synced rows on the old owner;
///   - the next packet minted a seed;
///   - when the RG came back, the flow stayed silent (18 s, and 455-515 s in
///     one run) until the trap moved the RG away again.
///
/// "This node forwards the egress" is asked of the FIB, not of the seed's
/// stamp. The HA-inactive arm stamps the would-be egress RG, but the
/// already-redirected arm stamps the fabric parent's RG (none), and a stamp
/// says where the flow went then, not now. The fresh resolution must name a
/// real local egress (ForwardCandidate, or MissingNeighbor while its neighbor
/// resolves) whose RG is forwarding-active here. A FIB that still withholds the
/// egress (cluster-terminal: the peer owns it), or that cannot route the flow
/// at all (#10507's NoRoute retention), keeps the seed. This lookup runs only
/// on a seed hit.
///
/// After the retirement the caller looks again. The packet then resolves
/// against the node's synced session, if the shared maps hold one, or takes
/// the ordinary miss path, which adjudicates policy and NAT afresh as the
/// owner (and drops a non-SYN TCP segment under the SYN-first guard). The
/// seed's recorded permit (#10507) is discarded with it, so nothing is
/// forwarded under it: only current policy can admit the flow. Every other
/// origin is untouched, MissingNeighborSeed included, which is minted by the
/// egress owner itself and is its own authority.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn retire_fabric_punt_seed_if_owner_active(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    conntrack: ConntrackFds,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    flow: &SessionFlow,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    now_secs: u64,
) -> bool {
    let fresh = lookup_forwarding_resolution_for_session_without_cache(
        forwarding,
        dynamic_neighbors,
        flow,
        decision,
    )
    .resolution;
    let egress_rg = if matches!(
        fresh.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) {
        owner_rg_for_resolution(forwarding, fresh)
    } else {
        0
    };
    if !owner_rg_is_locally_active(ha_state, egress_rg, now_secs) {
        return false;
    }
    let session_id = sessions.session_id_for(key);
    // A seed carries no NAT state, so there is nothing to release. The
    // steering row and the conntrack mirror go as for any removed session.
    let delete_result = delete_session_map_entry_for_removed_session_with_origin_and_id(
        session_map,
        key,
        decision,
        metadata,
        SessionOrigin::FabricPuntSeed,
        conntrack.v4,
        conntrack.v6,
        session_id,
    );
    if delete_result == crate::afxdp::bpf_map::ConntrackDeleteResult::GateBusy {
        sessions.defer_conntrack_delete(crate::session::DeferredConntrackDelete {
            key: key.clone(),
            session_id,
        });
    }
    // `delete` is the table's Terminal removal: it retires the #18562 punt
    // seed directory row and emits no delta. A seed emits none by design, and
    // the peer owns the flow's close.
    sessions.delete(key);
    true
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn resolve_flow_session_decision_with_conntrack_inner(sessions: &mut SessionTable,
session_map: SteeringMap<'_>,
shared: SharedSessionRefs<'_>,
forwarding: &ForwardingState,
ha_state: &BTreeMap<i32, HAGroupRuntime>,
dynamic_neighbors: &Arc<ShardedNeighborMap>,
flow: &SessionFlow,
protocol: u8,
tcp_flags: u8,
payload_len: u32,
ingress_ifindex: i32,
ingress_vlan_id: u16,
fabric_ingress: bool,
fabric_link_ingress: bool,
ha_startup_grace_until_secs: u64,
worker_id: u32,
prevalidated_forward_nat_match: Option<crate::session::ForwardSessionMatch>,
ack: Option<u32>,
fabric_adopted: bool,
adopted_recovery: Option<AdoptedRecovery>,) -> Option<ResolvedFlowSessionDecision> {
    if !crate::session::PMechSessionDirectory::global()
        .probe_packet_key(&flow.forward_key)
        .is_fallthrough()
    {
        return None;
    }
    let now_ns = shared.tick.ns;
    let now_secs = shared.tick.secs;
    let lookup = |sessions: &mut SessionTable| {
        lookup_session_across_scopes_with_shared_and_payload(
            sessions,
            shared.sessions,
            shared.nat_sessions,
            shared.forward_wire_sessions,
            shared.owner_rg_indexes,
            &flow.forward_key,
            now_ns,
            tcp_flags,
            payload_len,
        )
    };
    let mut found = lookup(sessions);
    // #18620: a local punt seed whose egress this node now forwards has lost
    // its premise. Retire it and look again, so the flow resolves against the
    // synced session or a fresh adjudication instead of the seed. Gated on the
    // origin the lookup already carries: no other hit pays anything.
    // The row retired is the hit's CANONICAL key, which differs from the
    // packet's key when the seed was found through its forward-wire alias
    // (a seed whose HA-transition refresh gave it a translation).
    if let Some(hit) = found.as_ref()
        && hit.origin == SessionOrigin::FabricPuntSeed
        && hit.shared_entry.is_none()
        && !hit.lookup.metadata.is_reverse
        && retire_fabric_punt_seed_if_owner_active(
            sessions,
            session_map,
            shared.conntrack,
            forwarding,
            ha_state,
            dynamic_neighbors,
            flow,
            hit.key.as_ref(&flow.forward_key),
            hit.lookup.decision,
            &hit.lookup.metadata,
            now_secs,
        )
    {
        found = lookup(sessions);
    }
    if let Some(hit) = found {
        let hit_origin = hit.origin;
        let poison_key = hit
            .shared_entry
            .as_ref()
            .map(|entry| (&entry.key, entry.decision, &entry.metadata, entry.origin))
            .or_else(|| {
                Some((
                    hit.key.as_ref(&flow.forward_key),
                    hit.lookup.decision,
                    &hit.lookup.metadata,
                    hit_origin,
                ))
            });
        let shared_was_present = hit.shared_entry.is_some();
        // Preserve the shared session incarnation before materialization takes
        // its entry out of `hit`; local-only hits read it from the table below.
        let shared_session_id = hit.shared_entry.as_ref().map(|entry| entry.session_id);
        let shared_leak_incarnation = hit.shared_entry.as_ref().map(|entry| entry.leak_incarnation);
        // #14666: a local-first hit (UpsertSynced/Demote materialized the
        // row, shared_entry None) still names a shared incarnation: the
        // local row adopted the peer's session_id at import
        // (into_session_install) and the shared entry under the same key
        // carries that id. Look it up now (read-only clone under the
        // shared lock) so the purge can conditionally remove it; the
        // purge re-checks (session_id, generation) under the removal
        // lock, so a replacement published meanwhile declines and is
        // preserved. Generation is not stored on the local row, so for
        // local hits the shared lookup is the only source — if the
        // shared entry is already gone, identity stays None and the
        // purge correctly takes the Absent/no-replicate branch.
        let shared_identity = hit
            .shared_entry
            .as_ref()
            .map(|entry| (entry.session_id, entry.generation))
            .or_else(|| {
                if !hit_origin.is_peer_synced() {
                    return None;
                }
                let local_id = hit.lookup.aux.session_id;
                if local_id == 0 {
                    return None;
                }
                let key = hit.key.as_ref(&flow.forward_key);
                shared.sessions.with_entry(key, |entry| {
                    entry
                        .filter(|entry| entry.session_id == local_id)
                        .map(|entry| (entry.session_id, entry.generation))
                })
            });
        let source_nat_static = match hit.shared_entry.as_ref() {
            Some(entry) => entry.source_nat_static,
            // #13079: reuse the lookup's aux snapshot, no re-probe.
            None => hit.lookup.aux.source_nat_static,
        };
        let keep_transient = poison_key.is_some_and(|(key, decision, metadata, origin)| {
            should_keep_synced_hit_transient(ha_state, now_secs, key, decision, metadata, origin)
        });
        let session_id_before_purge = shared_session_id
            .filter(|session_id| *session_id != 0)
            .or_else(|| (!shared_was_present).then_some(hit.lookup.aux.session_id))
            .unwrap_or(0);
        let source_nat_validation_key = if keep_transient {
            shared_source_nat_original_key(
                shared.forward_wire_sessions,
                &flow.forward_key,
                hit.key.as_ref(&flow.forward_key),
                hit.lookup.decision,
                &hit.lookup.metadata,
                hit_origin,
                source_nat_static,
                session_id_before_purge,
            )
        } else {
            None
        };
        // #18531: never purge on a fabric-link arrival. This removes the purge
        // from its ORIGINAL population: it was introduced for fabric arrivals
        // (75965fb3ff, predicate `ingress_is_fabric && synced && translated`)
        // and widened to direct arrivals by 8ea4d780eb; #6599 later showed the
        // purge-and-re-enter path is abusable by a spoofed direct packet.
        // A translated forward packet the peer redirected over the fabric
        // means the peer is handing the egress RG to this node: ownership is
        // in transit (the RG-taking node's window between the peer's demotion
        // and this node's activation). Purging removed the forward-wire alias
        // of a live flow with no Close; where it was this node's only copy,
        // the first packet after activation missed and the flow died.
        // Why holding is safe: the row stays transient (not materialized),
        // and the packet still takes its HA disposition. That is a drop (a
        // fabric arrival is never redirected back) or, for a #16217 adopted
        // hit, the adopted local candidate. The owner's Close or the row's
        // idle timeout reclaims a held row. When this node owns the RG,
        // nothing is held: `should_keep_synced_hit_transient` requires the
        // owner RG to be inactive here. The purge of a translated hit that
        // arrives DIRECTLY on a non-owner is unchanged.
        let deferred_synced_purge = if keep_transient && !fabric_link_ingress {
            poison_key.map(|(key, decision, metadata, origin)| DeferredSyncedPurge {
                key: key.clone(),
                decision,
                metadata: metadata.clone(),
                origin,
                shared_identity,
            })
        } else {
            None
        };
        let deferred_shared_materialization = if keep_transient {
            None
        } else {
            hit.shared_entry
                .clone()
                .map(|entry| DeferredSharedMaterialization { entry })
        };
        let resolved = hit.lookup.clone();
        let resolved_key = hit.key.as_ref(&flow.forward_key);
        let forwarding_stale =
            sessions.forwarding_resolution_is_stale(resolved.forwarding_generation);
        let session_id = shared_session_id
            .filter(|session_id| *session_id != 0)
            .unwrap_or_else(|| {
                if keep_transient {
                    session_id_before_purge
                } else {
                    // #13079: the resolved lookup already carries it.
                    resolved.aux.session_id
                }
            });
        let previous_policy_to_zone_id = forwarding_stale.then(|| {
            if resolved.decision.resolution.disposition == ForwardingDisposition::FabricRedirect {
                resolved.metadata.egress_zone
            } else {
                forwarding.egress_zone_id(resolved.decision.resolution.egress_ifindex)
            }
        });
        let mut decision = resolved.decision;
        // #19164 v3: the reply's stored-reverse re-resolution, extracted by code
        // motion into `reverse_reply_resolution` so the embedded-ICMP return
        // consumes the SAME verdict a reply would (no partial mirror).
        let mut raw_looked_up_disposition: Option<ForwardingDisposition> = None;
        decision.resolution = reverse_reply_resolution(
            sessions,
            Some(shared.sessions),
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_secs,
            &resolved,
            resolved_key,
            hit_origin,
            shared_leak_incarnation,
            flow,
            forwarding_stale,
            super::FabricArrival::Packet {
                fabric_ingress,
                fabric_link_ingress,
                ingress_ifindex,
                ha_startup_grace_until_secs,
                fabric_adopted,
                adopted_recovery: adopted_recovery.as_ref(),
            },
            Some(&mut raw_looked_up_disposition),
        );
        // #18637: on a FIB-stale forward hit whose fresh lookup is
        // cluster-terminal / NoRoute while the FIB snapshot itself marks the
        // stored egress RG (or a tunnel's outer underlay RG) peer-owned
        // (`connected_rg_peer_owned`) and live HA still reports that RG
        // forwarding-active (demotion-window FIB/HA skew), do not overwrite
        // the stored locally-forwarding resolution with the transient
        // non-forwarding one. #9951 leak-revoked hits yield `None` here and
        // remain strictly fail-closed.
        let demotion_window_stored_pair_only = !resolved.metadata.is_reverse
            && forwarding_stale
            && !keep_transient
            && raw_looked_up_disposition.is_some_and(|raw_disposition| {
                is_demotion_window_fib_skew_non_forwarding(
                    forwarding,
                    ha_state,
                    now_secs,
                    resolved.decision.resolution,
                    raw_disposition,
                    decision.resolution,
                )
            });
        // #9752: a terminal outcome arms this worker's purge walk (D8).
        if decision.resolution.disposition == ForwardingDisposition::TableUnavailable {
            flag_install_table_purge(worker_id);
        }
        let metadata = resolved.metadata.clone();
        let deferred_synced_promotion = (!keep_transient).then(|| DeferredSyncedPromotion {
            key: resolved_key.clone(),
            decision,
            metadata: metadata.clone(),
            origin: hit_origin,
            fabric_ingress,
            protocol,
            tcp_flags,
            now_ns,
            ack,
        });
        let deferred_forwarding_revalidation =
            if forwarding_stale && !keep_transient && !demotion_window_stored_pair_only {
                let policy_to_zone_id =
                    if decision.resolution.disposition == ForwardingDisposition::FabricRedirect {
                        metadata.egress_zone
                    } else {
                        forwarding.egress_zone_id(decision.resolution.egress_ifindex)
                    };
                let invalidate_policy_revalidation = previous_policy_to_zone_id
                    .is_some_and(|previous| previous != policy_to_zone_id);
                // #18531: a FabricRedirect keeps the recorded owner RG
                // (the fabric parent names none); see the helper.
                let owner_rg_id = crate::afxdp::forwarding::persisted_owner_rg_for_resolution(
                    forwarding,
                    decision.resolution,
                );
                // #14318: only a locally-forwarding route (or the recorded
                // zone behind a fabric redirect, already in policy_to_zone_id)
                // names the flow's new egress zone. Terminal routes do not.
                let new_egress_zone = if decision.resolution.disposition
                    == ForwardingDisposition::FabricRedirect
                {
                    Some(policy_to_zone_id)
                } else if matches!(
                    decision.resolution.disposition,
                    ForwardingDisposition::ForwardCandidate
                        | ForwardingDisposition::MissingNeighbor
                ) && decision.resolution.egress_ifindex != 0
                {
                    Some(policy_to_zone_id)
                } else {
                    None
                };
                Some(DeferredForwardingRevalidation {
                    resolution: decision.resolution,
                    owner_rg_id,
                    invalidate_policy_revalidation,
                    new_egress_zone,
                })
            } else {
                None
            };
        return Some(ResolvedFlowSessionDecision {
            key: resolved_key.clone(),
            session_id,
            timeout_secs: sessions.timeout_secs_for(&resolved_key),
            decision,
            source_nat_static,
            metadata,
            origin: hit_origin,
            source_nat_validation_key,
            created: false,
            install_failed: false,
            authority_deferred: hit.authority_deferred,
            deferred_forwarding_revalidation,
            deferred_synced_promotion,
            promotion_deferred: false,
            materialize_divergence: crate::afxdp::session_glue::MaterializeDivergence::None,
            deferred_shared_materialization,
            deferred_synced_purge,
            fabric_adopted,
            demotion_window_stored_pair_only,
        });
    }
    // #11061: a synthetic/quarantined reply domain cannot be reinterpreted
    // through a mixed-zero NAT candidate. Let policy/native routing handle it;
    // building a reverse decision here could borrow a domain-0 MAIN session.
    if crate::session::is_quarantined_routing_domain(flow.forward_key.routing_domain) {
        return None;
    }
    // #7169: the main packet path — the one that INSTALLS a reverse session
    // from the match, making the adjudication durable. Revalidate the arrival
    // zone against the session being synthesized.
    //
    // A fabric-ingress packet is exempt and must be: it arrives on the fabric
    // link from the peer node, so its arrival zone is the fabric rather than
    // the flow's logical ingress. Constraining it would break cross-chassis
    // forwarding, which is a correctness break, not a hardening.
    let reverse_ingress = if fabric_ingress {
        crate::afxdp::shared_ops::ReverseIngress::Unconstrained
    } else {
        // #9383: key the zone ledger on the LOGICAL (VLAN unit) arrival ifindex,
        // not the raw physical one `meta.ingress_ifindex` carries.
        //
        // `ifindex_to_zone_id` deliberately PROPAGATES a zoned child unit's zone
        // onto its parent's ifindex (#921/#3618), so on a trunk whose units sit
        // in different zones the physical key answers with whichever unit won the
        // propagation. Measured on a `build_forwarding_state` trunk with unit 42
        // in `lan` and unit 43 UNZONED, both `parent_ifindex = 41`:
        // `ifindex_to_zone_id[41] = Some(lan)` while
        // `resolve_ingress_logical_ifindex(41, vlan 20) = Some(43)` and
        // `ifindex_to_zone_id[43] = None`. The physical lookup answers
        // `Zone(lan)` where the logical resolution answers "unzoned" — a
        // different ANSWER, not a different spelling of the same one.
        //
        // That matters here more than at most sites: a match admitted by a wrong
        // arrival zone makes `install_reverse_session_from_forward_match` MINT a
        // reverse session, and reverse entries are exempt from zone-policy
        // re-derivation by design (`policy_revalidation.rs` gate 1), so the
        // synthesized session then rides the established fast path with no
        // further adjudication. Every zone / filter / pre-routing-NAT admission
        // site already resolves the logical unit first (#3021/#5802).
        //
        // `.unwrap_or(ingress_ifindex)` is the same fallback those sites use: an
        // untagged port, and any arrival with no `(parent, vlan)` mapping,
        // resolves logical == physical and is byte-identical to pre-#9383.
        let arrival_logical = crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
            forwarding,
            ingress_ifindex,
            ingress_vlan_id,
        )
        .unwrap_or(ingress_ifindex);
        match forwarding.ifindex_to_zone_id.get(&arrival_logical).copied() {
            Some(z) => crate::afxdp::shared_ops::ReverseIngress::Zone(z),
            // Fail CLOSED. An unmapped arrival interface gives nothing to
            // revalidate against, and treating that as "no constraint" would
            // reopen the hole for exactly the traffic least accounted for.
            None => crate::afxdp::shared_ops::ReverseIngress::Unzoned,
        }
    };
    let forward_match = if let Some(prevalidated) = prevalidated_forward_nat_match {
        // Recheck the domain-zero reverse tuple at consumption time. The
        // caller's proof authorizes this candidate only, not a general
        // relaxation of reverse-NAT domain admission.
        let mut unique_reply_key = flow.forward_key.clone();
        unique_reply_key.routing_domain = 0;
        let Some(current_match) =
            sessions.find_unique_established_forward_nat_match_at(&unique_reply_key, now_ns)
        else {
            return None;
        };
        if current_match.key != prevalidated.key
            || !crate::afxdp::shared_ops::shared_forward_nat_candidate_is_unique(
                shared.nat_sessions,
                shared.owner_rg_indexes,
                &unique_reply_key,
                &current_match.key,
                current_match.decision.nat,
            )
        {
            return None;
        }
        current_match
    } else {
        lookup_forward_nat_across_scopes_at(
            sessions,
            shared.nat_sessions,
            forwarding,
            shared.owner_rg_indexes,
            &flow.forward_key,
            reverse_ingress,
            now_ns,
        )?
    };
    // #19175 fold 1 (F2, folds #19186): a reply's FIN or RST is not stamped by
    // this install. The synthesis runs inside the resolve, before the packet's
    // authority verdict, and stamps outside the local-hit state machine: the
    // close never reached F (no F17), no HA Update or close relay ran, and the
    // row constructor recorded a FIN as `fin_peer` (it infers the FIN's
    // direction from `metadata.is_reverse`, right only for a forward
    // install's companion; here the FIN is R's own). Codex-d: reachable on an
    // ESTABLISHED flow, when R crossed its strict idle deadline (one-way
    // traffic refreshes only the hit half) and the lookup's `IdleCrossed`
    // falls through to the forward NAT match. So R installs, publishes and
    // replicates OPEN (the flags less FIN and RST: ACK, PSH and the rest
    // still set its timeout class), and the resolution owes the close to the
    // poll site's #13938 Owner replay (`authority_deferred` below), which
    // applies it after the verdict with R's direction (`fin_own`), runs F17,
    // the Update, the relay and the #16489 baseline, and publishes the close
    // to shared (`replay_owner_hit`). A non-Owner verdict, or a packet a
    // transit guard drops before the replay arm, applies no close, as for a
    // local hit.
    // #19175 fold 2 (M2): strip TCP_SYN alongside TCP_FIN | TCP_RST so
    // combined closing flags (`SYN|ACK|FIN`, `SYN|RST`) never degrade into a
    // bogus `Opening` / `SynAckFirstPending` install state.
    let owes_close = close_owed_to_owner_replay(protocol, tcp_flags);
    let install_tcp_flags = if owes_close {
        tcp_flags
            & !(crate::tcp_flags::TCP_SYN
                | crate::tcp_flags::TCP_FIN
                | crate::tcp_flags::TCP_RST)
    } else {
        tcp_flags
    };
    let (resolved, reverse_installed) = install_reverse_session_from_forward_match(
        sessions,
        session_map,
        shared.sessions,
        shared.nat_sessions,
        shared.forward_wire_sessions,
        shared.owner_rg_indexes,
        shared.peer_worker_commands,
        shared.worker_commands_by_id,
        forwarding,
        ha_state,
        dynamic_neighbors,
        &flow.forward_key,
        forward_match,
        now_ns,
        now_secs,
        ha_startup_grace_until_secs,
        protocol,
        install_tcp_flags,
    );

    let mut decision = resolved.decision;
    let resolution_target = resolution_target_for_session(flow, decision);
    let looked_up_resolution =
        lookup_forwarding_resolution_for_session(forwarding, dynamic_neighbors, flow, decision)
            .resolution;
    // #15958b/#17047: same consolidated pipeline as the hit arm
    // (single `resolution_target`, single installing-table eval).
    decision.resolution = super::reresolve_stored_session(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        &resolved.decision,
        &resolved.metadata,
        &flow.forward_key,
        resolution_target,
        looked_up_resolution,
        super::FabricArrival::Packet {
            fabric_ingress,
            fabric_link_ingress,
            ingress_ifindex,
            ha_startup_grace_until_secs,
            fabric_adopted,
            adopted_recovery: adopted_recovery.as_ref(),
        },
    );
    // #9752: terminal observation arms the purge walk (D8; reverse arm).
    if decision.resolution.disposition == ForwardingDisposition::TableUnavailable {
        flag_install_table_purge(worker_id);
    }
    let metadata = resolved.metadata;
    // #13079: one install snapshot for both fields.
    let install_info = sessions.installed_session_info(&flow.forward_key);
    Some(ResolvedFlowSessionDecision {
        key: flow.forward_key.clone(),
        session_id: install_info.map(|info| info.session_id).unwrap_or(0),
        timeout_secs: install_info.map(|info| info.timeout_secs).unwrap_or(0),
        decision,
        source_nat_static: resolved.aux.source_nat_static,
        metadata,
        origin: SessionOrigin::ReverseFlow,
        source_nat_validation_key: None,
        // #1861 §5.4 + AGY r1 F1: `created` reports the ACTUAL install
        // outcome (was unconditionally true — session_creates over-counted
        // at cap and publish_bpf_conntrack_entry fired for a session that
        // does not exist locally). `install_failed` keeps the failed-repair
        // reply out of the flow cache so the repair re-fires per packet
        // and succeeds on the first packet after the table drops below
        // max_sessions.
        created: reverse_installed,
        install_failed: !reverse_installed,
        // #10636: reverse-synthesized from a forward match; never a deferred
        // local hit. #19175 fold 1: the install left this packet's FIN or RST
        // out (above), so the resolution owes it to the Owner replay. Only
        // for a row actually installed: a refused install (the table full)
        // has nothing to replay onto, and its close is lost as before.
        authority_deferred: reverse_installed && owes_close,
        deferred_synced_promotion: None,
        promotion_deferred: false,
        materialize_divergence: crate::afxdp::session_glue::MaterializeDivergence::None,
        deferred_shared_materialization: None,
        deferred_forwarding_revalidation: None,
        deferred_synced_purge: None,
        fabric_adopted: false,
        demotion_window_stored_pair_only: false,
    })
}

pub(in crate::afxdp) fn redirect_session_via_fabric_if_needed(forwarding: &ForwardingState,
resolution: ForwardingResolution,
fabric_ingress: bool,
ingress_zone: u32,) -> ForwardingResolution {
    redirect_session_via_fabric_if_needed_at(
        forwarding,
        &BTreeMap::new(),
        0,
        resolution,
        fabric_ingress,
        ingress_zone,
    )
}

/// #16216: as `redirect_session_via_fabric_if_needed`, plus the rescue
/// of a DiscardRoute that carries cluster-terminal provenance. The HA
/// demotion preserves the FIB's `source_ifindex` stamp; when that
/// would-be egress's RG is peer-owned at conversion time, the packet
/// belongs to the peer — redirect it across the fabric so the new
/// owner creates (or hits) the authoritative session there, instead
/// of dropping on the split node forever. Operator discards carry no
/// stamp and never rescue; a fabric-ingress packet never re-redirects.
pub(in crate::afxdp) fn redirect_session_via_fabric_if_needed_at(forwarding: &ForwardingState,
ha_state: &BTreeMap<i32, HAGroupRuntime>,
now_secs: u64,
resolution: ForwardingResolution,
fabric_ingress: bool,
ingress_zone: u32,) -> ForwardingResolution {
    redirect_session_via_fabric_if_needed_at_with_context(
        forwarding,
        ha_state,
        now_secs,
        resolution,
        fabric_ingress,
        ingress_zone,
        None,
        None,
    )
}

#[expect(clippy::too_many_arguments, reason = "#19236: threads per-peer inner_dst + dynamic_neighbors into peer-egress MTU derivation")]
pub(in crate::afxdp) fn redirect_session_via_fabric_if_needed_at_with_context(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: ForwardingResolution,
    fabric_ingress: bool,
    ingress_zone: u32,
    inner_dst: Option<IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> ForwardingResolution {
    let rescuable = matches!(
        resolution.disposition,
        ForwardingDisposition::HAInactive | ForwardingDisposition::ClusterTerminalHAInactive
    ) || crate::afxdp::forwarding::discard_route_is_cluster_terminal_peer_owned(
        forwarding, ha_state, now_secs, &resolution,
    );
    if !rescuable {
        return resolution;
    }
    if fabric_ingress {
        return resolution;
    }
    resolve_fabric_redirect_for_ingress_zone(forwarding, Some(ingress_zone))
        .map(|redirect| {
            crate::afxdp::forwarding::stamp_fabric_redirect_peer_mtu(
                redirect,
                forwarding,
                resolution,
                inner_dst,
                dynamic_neighbors,
                false,
            )
        })
        .unwrap_or(resolution)
}
/// #16217: reclassify the HA-enforcement outcome for a FABRIC-ADOPTED
/// flow. The poll fabric-adoption gate
/// (`fabric_adoption_established_for_wire`) has already proven, for
/// this exact NAT'd wire tuple, that the session is Established and
/// that this node is the RG owner post-takeover; the adoption decision
/// IS the HA-activity proof for this packet. A ForwardCandidate the
/// ordinary slow path produced (the pre-failover serving shape) must
/// therefore not be terminated as `HAInactive` /
/// `ClusterTerminalHAInactive` by the poll_descriptor HA-activity
/// enforcement on the receiving worker — that terminal is the last
/// resolution the adopted tuples died on live (`ha_inactive
/// ingress-ifindex=4 egress-ifindex=14` on fw1 while RG1 read active).
/// Only the adopted resolution converts: a ForwardCandidate that HA
/// enforcement demoted is restored verbatim, and any other enforced
/// outcome (a genuine ForwardCandidate, LocalDelivery, ...) is kept
/// as enforced.
///
/// #16217 (FZDiag24): the second adoptable shape is a looked-up
/// `MissingNeighbor` whose egress RG is known. At the takeover
/// instant the new owner's FIB already nominates the WAN egress
/// (egress 14, next-hop 172.16.80.200) but the neighbor is not yet
/// resolved, so the FIB answers `MissingNeighbor` with
/// `neighbor_mac == None`; HA enforcement then strips it at
/// `forwarding/ha.rs` (`!is_forwarding_active -> HAInactive`, which
/// keeps `..resolution` and therefore the neighbor-less shape). The
/// pre-fix helper required `looked_up == ForwardCandidate`, so this
/// demoted `MissingNeighbor` was kept as `HAInactive` forever and
/// every post-FO transient reply hit the session-HIT with
/// `session_hit_fabric_adopted=true` yet still dropped (FZDiag24:
/// 3,308 `MissingNeighbor -> HAInactive` + 2,688
/// `ClusterTerminalHAInactive` resolutions, zero misses). For an
/// adopted flow the neighbor must be RECOMPUTED from the live FIB
/// instead of trusting the stripped shape: a fresh FIB lookup for
/// the packet destination that yields a `ForwardCandidate` (neighbor
/// now resolved, egress RG known) restores that candidate verbatim.
/// If the fresh lookup still answers `MissingNeighbor` with a
/// known egress RG, the adopted hit returns that retryable shape
/// instead of the terminal (FZDiag27): adoption proved
/// establishment and (via the gate) ownership, and the missing
/// piece is only the neighbor, so the poll path drops this packet
/// without terminalizing the flow, drives the neighbor probe, and
/// the next retransmit re-enters this restore once the neighbor
/// lands. Any other recomputed disposition keeps the HA terminal.
/// The recompute is gated on the looked-up egress RG being known
/// (>0): an unknown egress (rg 0) never restores.
///
/// Non-adopted flows never reach this helper (`fabric_adopted ==
/// false` at every other callsite), so the fail-closed terminal
/// stands for them bit-identically. HAInactive with unknown ownership
/// (egress RG 0: resolution never named an owner) stays terminal even
/// for adopted flows -- adoption proved session establishment, not
/// route ownership. Positive non-ownership is enforced at the
/// adoption gate and on every subsequent hit, not by re-imposing the
/// lagging snapshot's terminal here. The `dynamic_neighbors` /
/// `target` arguments are used ONLY by the MissingNeighbor and
/// ClusterTerminal recomputes; the ForwardCandidate arm ignores
/// them.
///
/// #16217 (FZDiag27): the third adoptable shape is a looked-up
/// `ClusterTerminalHAInactive` ITSELF. The stored `SyncImport` row
/// carries the cluster terminal (exported while neither node owned
/// the egress RG), so the synced-session lookup returns the stored
/// terminal verbatim: egress 0, no next-hop, and
/// `owner_rg_for_resolution` reads 0 off it — neither arm above
/// could ever fire and the fallthrough kept the terminal on every
/// adopted hit (live: hundreds of hits with
/// `stored == looked == enforced == ClusterTerminalHAInactive`).
/// The egress RG is therefore recovered from the FIB, not from the
/// terminal, with the same recompute as the MissingNeighbor arm.
/// A recomputed `ForwardCandidate` with a resolved neighbor MAC
/// and a known egress RG restores; a recomputed `MissingNeighbor`
/// (egress known, neighbor not yet landed) is returned AS
/// `MissingNeighbor` — retryable, never re-terminalized — so the
/// poll path drops this packet without terminalizing the flow and
/// the next retransmit re-enters this restore; any other
/// recomputed disposition keeps the HA terminal fail-closed.
///
/// #16217 (FZDiag28): recompute an adopted resolution against the
/// NODE neighbor map -- the dynamic map the warm pass at RG
/// activation (`Coordinator::queue_warm_pass` over the shared
/// synced rows) and the kernel monitor populate for every worker,
/// not the per-worker/per-binding pending_neigh representative frame
/// `retry_pending_neigh` parks. The FIB recompute already consults
/// this map via `lookup_forwarding_resolution_with_dynamic`; this
/// helper names the adoption-side contract and unit-pins it: a hop
/// present ONLY in the node map (never in any worker's
/// `forwarding.neighbors` snapshot, never parked) still restores
/// the adopted flow to the ForwardCandidate carrying that MAC.
///
/// #16217 (FZDiag29): live, `fabric_adopted_resolution` still did not
/// restore SyncImport rows whose stored disposition is
/// `ClusterTerminalHAInactive`. Trace (Wire26, FZ28 FILE sink):
/// `stored=looked=enforced=ClusterTerminalHAInactive, looked_egress=0`
/// for 128/146 adopted hits. That is EXPECTED to reach the
/// ClusterTerminal arm below — so the arm's recompute itself must be
/// answering a terminal. It does: the destination (172.16.80.200) is
/// ON-LINK via the connected /24 on the WAN RETH, but post-failover
/// that connected prefix is HA-suppressed on the previous BACKUP
/// (its RG was peer-owned until the failover), so `connected_v4`
/// holds no covering row; LPM falls to the pref-200 cluster Null0
/// default and the recompute returns `ClusterTerminalHAInactive`
/// again. Every unit fixture for this arm inserted the connected
/// /24 directly into `connected_v4`, so the recompute always found
/// ForwardCandidate/MissingNeighbor and the arm looked correct —
/// the live FIB shape (cluster-terminal row present, connected row
/// suppressed, egress RG recovered only from
/// `connected_*_by_ifindex` / the terminal's `source_ifindex` stamp)
/// was never exercised.
///
/// The fix uses the RESOLUTION TARGET (`dst`, the post-NAT
/// destination named by `resolution_target_for_session`), never
/// `looked_up.egress_ifindex` (0 on the terminal, so any egress-gated
/// recovery reads 0 and dead-ends): when the plain FIB recompute of
/// `dst` is itself a cluster terminal, recover the would-be egress
/// from the terminal stamp (`source_ifindex`, the
/// `select_source_ifindex_*` attribution the FIB stamped before
/// zeroing the egress — which already consults
/// `connected_*_by_ifindex`, so it works exactly when the transit
/// connected row is suppressed) and, failing that, from the
/// connected LPM over `connected_*_by_ifindex` for `dst`. If that
/// egress is known (owner RG > 0) and a neighbor for `(egress, dst)`
/// is resolved in the static snapshot or the node map, restore a
/// ForwardCandidate on that egress carrying the MAC; if the egress
/// is known but the neighbor is unresolved, return the retryable
/// MissingNeighbor on that egress; otherwise keep the terminal.
/// #16217 (Opus final4 fold): the gate-proved context the adopted
/// recovery is judged against. The poll callsites build it ONLY when
/// `fabric_adoption_gate_for_wire` qualified the tuple: the gate
/// resolved the candidate's OWN stored decision in the session's
/// validated install table and proved this node forwarding-active
/// owner of the resulting egress RG (fresh authoritative set). The
/// recovery below may therefore restore a candidate ONLY when the
/// candidate's egress RG equals `proved_rg` — adoption proved
/// establishment AND ownership of that one RG, never of whatever
/// egress a MAIN-table re-resolution happens to name. `None` (every
/// non-adopted caller) keeps the terminal bit-identically.
#[derive(Clone)]
pub(in crate::afxdp) struct AdoptedRecovery {
    /// The session decision the gate proved ownership from: its
    /// `install_table_domain`/`install_table_check` name the validated
    /// install table every recovery re-resolution must run in (never
    /// MAIN for a tenant session), and its NAT names the post-NAT
    /// target.
    pub(in crate::afxdp) decision: SessionDecision,
    /// The per-flow ECMP hash key (canonical forward key), so the
    /// recovery spread matches the session re-resolve.
    pub(in crate::afxdp) flow_key: crate::session::SessionKey,
    /// Egress RG the gate proved this node owns (forwarding-active,
    /// fresh authoritative set). A recovered candidate whose egress
    /// RG differs (or is unknown, 0) is refused.
    pub(in crate::afxdp) proved_rg: i32,
}

/// #16217 (Opus final4 fold): re-resolve the adopted target in the
/// session's VALIDATED install table — the same table the gate
/// judged ownership in — never MAIN. `Unresolvable` (stale domain /
/// owner mismatch / absent family) yields no resolution: the
/// recovery cannot name an egress in a table it cannot validate, so
/// the terminal stands. ECMP spread uses the canonical flow key,
/// exactly as `lookup_forwarding_resolution_for_session_with_cache`.
fn adopted_resolution_in_install_table(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    recovery: &AdoptedRecovery,
    target: IpAddr,
) -> Option<ForwardingResolution> {
    match super::resolve_install_table_for_session(forwarding, recovery.decision, target) {
        super::InstallTable::Unresolvable => None,
        super::InstallTable::Table(table) => Some(
            super::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                forwarding,
                dynamic_neighbors,
                target,
                &recovery.flow_key,
                table,
            )
            .resolution,
        ),
        super::InstallTable::Default => Some(
            super::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                forwarding,
                dynamic_neighbors,
                target,
                &recovery.flow_key,
            )
            .resolution,
        ),
    }
}

/// #16217 (Opus final4 fold): may the recovery restore/return
/// `resolution`? Only a named egress whose RG is EXACTLY the
/// gate-proved RG. A candidate egressing under any other RG (a
/// MAIN-table tenant leak, a gateway route into another RG, an
/// unknown egress) is not what adoption proved and is refused.
fn adopted_recovery_egress_matches_proof(
    forwarding: &ForwardingState,
    recovery: &AdoptedRecovery,
    resolution: ForwardingResolution,
) -> bool {
    recovery.proved_rg > 0
        && super::forwarding::owner_rg_for_resolution(forwarding, resolution) == recovery.proved_rg
}

pub(in crate::afxdp) fn adopted_cluster_terminal_target_resolution(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    target: IpAddr,
    terminal: ForwardingResolution,
    recovery: &AdoptedRecovery,
) -> Option<ForwardingResolution> {
    // Egress recovery, in attribution order: the FIB's own stamp on
    // the terminal, then the connected LPM for the target IN THE
    // SESSION'S INSTALL TABLE (which consults
    // `connected_*_by_ifindex` — the suppressed-row ledger).
    let table =
        super::install_table_name_for_session(forwarding, recovery.decision, target);
    let mut egress_ifindex = terminal.source_ifindex;
    if egress_ifindex <= 0 {
        egress_ifindex =
            super::connected_ifindex_for_target_in_table(forwarding, target, table);
    }
    if egress_ifindex <= 0 {
        return None;
    }
    let probe = ForwardingResolution {
        disposition: ForwardingDisposition::MissingNeighbor,
        egress_ifindex,
        tx_ifindex: egress_ifindex,
        next_hop: Some(target),
        neighbor_mac: None,
        source_ifindex: 0,
        ..terminal
    };
    // Opus final4: the recovered egress must be the gate-proved RG's
    // egress — a connected row in another table/RG never restores.
    if !adopted_recovery_egress_matches_proof(forwarding, recovery, probe) {
        return None;
    }
    let neighbor = super::forwarding::lookup_neighbor_entry(
        forwarding,
        Some(dynamic_neighbors),
        egress_ifindex,
        target,
    );
    match neighbor {
        Some(entry) => {
            let mut restored = probe;
            restored.disposition = ForwardingDisposition::ForwardCandidate;
            restored.neighbor_mac = Some(entry.mac);
            super::populate_egress_resolution(forwarding, egress_ifindex, &mut restored);
            Some(restored)
        }
        None => Some(probe),
    }
}

pub(in crate::afxdp) fn adopted_resolution_from_node_neighbor_map(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    target: IpAddr,
    recovery: &AdoptedRecovery,
) -> Option<ForwardingResolution> {
    adopted_resolution_in_install_table(forwarding, dynamic_neighbors, recovery, target)
}

pub(in crate::afxdp) fn fabric_adopted_resolution(
    forwarding: &ForwardingState,
    _ha_state: &BTreeMap<i32, HAGroupRuntime>,
    _now_secs: u64,
    looked_up: ForwardingResolution,
    enforced: ForwardingResolution,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    target: IpAddr,
    recovery: Option<&AdoptedRecovery>,
) -> ForwardingResolution {
    if !matches!(
        enforced.disposition,
        ForwardingDisposition::HAInactive | ForwardingDisposition::ClusterTerminalHAInactive
    ) {
        return enforced;
    }
    // Opus final4: without the gate-proved context there is no
    // adoption proof to restore against — every non-adopted caller
    // keeps the terminal bit-identically.
    let Some(recovery) = recovery else {
        return enforced;
    };
    if looked_up.disposition == ForwardingDisposition::ForwardCandidate {
        // Restore the candidate only when its egress RG is EXACTLY
        // the gate-proved RG: adoption proved establishment and
        // ownership of that RG (fresh authoritative set), not of any
        // egress the looked-up resolution happens to name. Unknown
        // (0) or mismatched egress RG keeps the terminal.
        if !adopted_recovery_egress_matches_proof(forwarding, recovery, looked_up) {
            return enforced;
        }
        if looked_up.neighbor_mac.is_some() {
            return looked_up;
        }
        // The looked-up candidate lost its neighbor MAC (the parked
        // representative resolved first on another worker/binding).
        // Re-resolve IN THE SESSION'S INSTALL TABLE and consult the
        // node neighbor map: a hop the warm pass landed there
        // restores the candidate with that MAC — only under the
        // gate-proved RG.
        let Some(recomputed) =
            adopted_resolution_from_node_neighbor_map(forwarding, dynamic_neighbors, target, recovery)
        else {
            return looked_up;
        };
        if recomputed.disposition == ForwardingDisposition::ForwardCandidate
            && recomputed.neighbor_mac.is_some()
            && adopted_recovery_egress_matches_proof(forwarding, recovery, recomputed)
        {
            return recomputed;
        }
        return looked_up;
    }
    if looked_up.disposition == ForwardingDisposition::MissingNeighbor {
        // FZDiag24 arm: HA enforcement stripped the (already
        // neighbor-less) MissingNeighbor to HAInactive. Recompute
        // the neighbor/egress from the FIB IN THE SESSION'S INSTALL
        // TABLE: a fresh ForwardCandidate (neighbor resolved since
        // the look-up) replaces the terminal; a still-missing
        // neighbor under the gate-proved RG is returned AS
        // MissingNeighbor (retryable, FZDiag27) so the poll path
        // drops this packet without terminalizing the flow.
        // Anything else (no install-table cover, unknown/mismatched
        // egress RG) keeps the terminal fail-closed.
        if !adopted_recovery_egress_matches_proof(forwarding, recovery, looked_up) {
            return enforced;
        }
        let Some(recomputed) =
            adopted_resolution_from_node_neighbor_map(forwarding, dynamic_neighbors, target, recovery)
        else {
            return enforced;
        };
        if recomputed.disposition == ForwardingDisposition::ForwardCandidate
            && recomputed.neighbor_mac.is_some()
            && adopted_recovery_egress_matches_proof(forwarding, recovery, recomputed)
        {
            return recomputed;
        }
        if recomputed.disposition == ForwardingDisposition::MissingNeighbor
            && adopted_recovery_egress_matches_proof(forwarding, recovery, recomputed)
        {
            return recomputed;
        }
        return enforced;
    }
    if looked_up.disposition == ForwardingDisposition::ClusterTerminalHAInactive {
        // FZDiag27 arm: the looked-up shape IS the terminal (stored
        // on the SyncImport row), so it names no egress RG and the
        // arms above can never fire. Recover the egress from the
        // live FIB IN THE SESSION'S INSTALL TABLE with the same
        // recompute the MissingNeighbor arm uses, then judge the
        // recomputed shape against the gate-proved RG: a resolved
        // ForwardCandidate (neighbor MAC present, egress RG ==
        // proved) restores; a still-missing neighbor under the
        // proved RG is returned AS MissingNeighbor (retryable);
        // anything else keeps the terminal fail-closed.
        let Some(recomputed) =
            adopted_resolution_from_node_neighbor_map(forwarding, dynamic_neighbors, target, recovery)
        else {
            return enforced;
        };
        if recomputed.disposition == ForwardingDisposition::ForwardCandidate
            && recomputed.neighbor_mac.is_some()
            && adopted_recovery_egress_matches_proof(forwarding, recovery, recomputed)
        {
            return recomputed;
        }
        if recomputed.disposition == ForwardingDisposition::MissingNeighbor
            && adopted_recovery_egress_matches_proof(forwarding, recovery, recomputed)
        {
            return recomputed;
        }
        // FZDiag29: the install-table recompute itself answered the
        // cluster terminal (the connected prefix covering the target
        // is HA-suppressed in `connected_v4` post-failover, so LPM
        // falls to the pref-200 cluster Null0). Recover the would-be
        // egress from the RESOLUTION TARGET (`target` = dst), not
        // from `looked_up` (egress 0): the terminal's `source_ifindex`
        // stamp / the connected LPM over `connected_*_by_ifindex` IN
        // THE INSTALL TABLE name it, and only an egress under the
        // gate-proved RG restores.
        if recomputed.disposition == ForwardingDisposition::ClusterTerminalHAInactive {
            // Prefer the fresh recompute's stamp; fall back to the
            // looked-up terminal's (identical FIB, either names it).
            let stamped = if recomputed.source_ifindex > 0 {
                recomputed
            } else {
                looked_up
            };
            if let Some(recovered) = adopted_cluster_terminal_target_resolution(
                forwarding,
                dynamic_neighbors,
                target,
                stamped,
                recovery,
            ) {
                return recovered;
            }
        }
        return enforced;
    }
    enforced
}


/// #19171 fold 1 (codex-e P2-1): the judgment a packet's stored-session
/// re-resolution applies to a non-redirect answer, for a producer that
/// resolved a route OUTSIDE that pipeline (the reverse PBR re-selection on a
/// session hit). Live HA judges the answer's egress; a peer-owned one becomes
/// `HAInactive`, then the fabric redirect, or stays `HAInactive` (a drop) when
/// the packet arrived on the fabric link. Since #19171 a peer-owned connected
/// prefix answers a raw lookup with that peer-owned interface, so a raw answer
/// must never reach TX or the neighbor probe unjudged.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn judge_packet_route(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: ForwardingResolution,
    ingress_ifindex: i32,
    ha_startup_grace_until_secs: u64,
    fabric_link_ingress: bool,
    redirect_zone: u32,
) -> ForwardingResolution {
    let enforced = enforce_session_ha_resolution(
        forwarding,
        ha_state,
        now_secs,
        resolution,
        ingress_ifindex,
        ha_startup_grace_until_secs,
    );
    redirect_session_via_fabric_if_needed_at(
        forwarding,
        ha_state,
        now_secs,
        enforced,
        fabric_link_ingress,
        redirect_zone,
    )
}

pub(in crate::afxdp) fn enforce_session_ha_resolution(forwarding: &ForwardingState,
ha_state: &BTreeMap<i32, HAGroupRuntime>,
now_secs: u64,
resolution: ForwardingResolution,
ingress_ifindex: i32,
ha_startup_grace_until_secs: u64,) -> ForwardingResolution {
    let enforced = enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, resolution);
    if enforced.disposition == ForwardingDisposition::HAInactive
        && should_bypass_unseeded_tunnel_ha(
            forwarding,
            ha_state,
            now_secs,
            resolution,
            ingress_ifindex,
            ha_startup_grace_until_secs,
        )
    {
        return resolution;
    }
    enforced
}

/// #19164 v3: the stored-session re-resolution a PACKET on `resolved` gets, as
/// the session-hit arm computes it, moved here verbatim so the embedded-ICMP
/// return can consume the SAME verdict. That ends the partial-mirror class:
/// round 1 missed the retain verdict, round 2 the alias handoff, and both were
/// copies of part of this.
///
/// The stages, in order:
/// 1. the lookup variant: #9951's leak revocation, then the cache-free variant
///    when the stamp is stale, the synced variant for a peer-synced hit, else
///    the cached one;
/// 2. `reresolve_stored_session` (the alias handoff, prefer-local, HA,
///    fabric composition, the retain verdict, and #19171 Stage A's live HA
///    judgment over peer-owned connected prefixes and more-specific route
///    preservation);
/// 3. #16217's departed-destination conversion for a reverse hit.
///
/// It returns the resolution only. The caller keeps its own post-processing
/// (purge flags, deferred writes).
/// #18637: does `resolution`'s egress RG — or, for a tunnel whose logical
/// endpoint is RG-0 or split-RG, its outer underlay egress RG — show a proven
/// demotion-window FIB/HA ownership skew (RG > 0, active in `ha_state` NOW,
/// AND marked `connected_rg_peer_owned` in `forwarding.peer_owned_rgs`)?
pub(in crate::afxdp) fn resolution_rg_has_demotion_window_skew(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: ForwardingResolution,
) -> bool {
    let rg_is_skewed = |rg: i32| {
        rg > 0
            && forwarding.peer_owned_rgs.contains(&rg)
            && ha_state
                .get(&rg)
                .is_some_and(|group| group.is_forwarding_active(now_secs))
    };
    let stored_rg = crate::afxdp::forwarding::owner_rg_for_resolution(forwarding, resolution);
    if rg_is_skewed(stored_rg) {
        return true;
    }
    if resolution.tunnel_endpoint_id != 0 && resolution.outer_egress_ifindex > 0 {
        let outer_rg =
            crate::afxdp::forwarding::owner_rg_for_flow(forwarding, resolution.outer_egress_ifindex);
        if rg_is_skewed(outer_rg) {
            return true;
        }
    }
    false
}

/// #18637: does a FIB-stale forward hit observe a demotion-window FIB/HA
/// ownership skew on its stored egress RG (or tunnel outer underlay RG)?
///
/// Strictly fail-closed — ALL six conditions must hold:
/// 1. `stored_resolution` is a real locally-forwarding egress
///    (`ForwardCandidate | MissingNeighbor`, `egress_ifindex > 0`) whose
///    egress interface still exists in the live snapshot (`forwarding.egress`).
/// 2. At least one of `stored_rg = owner_rg_for_resolution(forwarding, stored_resolution)`
///    or (for a tunnel with `outer_egress_ifindex > 0`) its outer underlay RG
///    is `> 0` (clustered RG only; standalone / RG-less rows never match).
/// 3. `ha_state` says that RG is still forwarding-active here NOW.
/// 4. `forwarding.peer_owned_rgs` contains that RG: the FIB snapshot itself
///    marked it peer-owned (`connected_rg_peer_owned`), giving positive proof
///    of FIB/HA skew on that exact RG.
/// 5. The raw pre-HA FIB lookup was `ClusterTerminalHAInactive` or `NoRoute`
///    — NEVER an operator `DiscardRoute` (`cluster_terminal: false`),
///    `RejectRoute`, `LocalDelivery`, a `#9951` leak-revoked synthetic
///    `NoRoute`, or a real forwarding move (`ForwardCandidate | MissingNeighbor`).
/// 6. The HA-enforced fresh resolution is non-forwarding
///    (`DiscardRoute | ClusterTerminalHAInactive | NoRoute | HAInactive`),
///    so this packet is dropped rather than forwarded out a stale route.
pub(in crate::afxdp) fn is_demotion_window_fib_skew_non_forwarding(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    stored_resolution: ForwardingResolution,
    raw_looked_up_disposition: ForwardingDisposition,
    fresh_resolution: ForwardingResolution,
) -> bool {
    if !matches!(
        stored_resolution.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) || stored_resolution.egress_ifindex <= 0
        || !forwarding
            .egress
            .contains_key(&stored_resolution.egress_ifindex)
    {
        return false;
    }
    if !resolution_rg_has_demotion_window_skew(forwarding, ha_state, now_secs, stored_resolution) {
        return false;
    }
    if !matches!(
        raw_looked_up_disposition,
        ForwardingDisposition::ClusterTerminalHAInactive | ForwardingDisposition::NoRoute
    ) {
        return false;
    }
    matches!(
        fresh_resolution.disposition,
        ForwardingDisposition::DiscardRoute
            | ForwardingDisposition::ClusterTerminalHAInactive
            | ForwardingDisposition::NoRoute
            | ForwardingDisposition::HAInactive
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reverse_reply_resolution(
    sessions: &SessionTable,
    shared_sessions: Option<&ShardedSharedSessions>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    resolved: &SessionLookup,
    resolved_key: &SessionKey,
    hit_origin: SessionOrigin,
    shared_leak_incarnation: Option<u64>,
    flow: &SessionFlow,
    forwarding_stale: bool,
    arrival: FabricArrival<'_>,
    raw_disposition_out: Option<&mut Option<ForwardingDisposition>>,
) -> ForwardingResolution {
    let mut decision = resolved.decision;
    let resolution_target = resolution_target_for_session(flow, decision);
    let fabric_link_ingress = matches!(
        arrival,
        FabricArrival::Packet {
            fabric_link_ingress: true,
            ..
        }
    );
    let leak_incarnation = shared_leak_incarnation
        .filter(|incarnation| *incarnation != 0)
        .or_else(|| sessions.leak_incarnation(&resolved_key));
    let leak_revoked = leak_incarnation.is_some_and(|incarnation| {
        !super::forwarding::leak_incarnation_is_live(forwarding, resolution_target, incarnation)
    });
    let looked_up_resolution = if let Some(stamped_incarnation) =
        leak_incarnation.filter(|_| leak_revoked)
    {
        // #9951: a revoked provenance stamp bypasses every cached arm,
        // including the synced-session fallback (which intentionally
        // keeps cached fallback for ordinary peer imports).
        let refreshed = lookup_forwarding_resolution_for_session_without_cache(
            forwarding,
            dynamic_neighbors,
            flow,
            decision,
        )
        .resolution;
        let current_incarnation =
            leak_incarnation_for_session(forwarding, decision, resolution_target);
        if current_incarnation.is_some_and(|current| current != stamped_incarnation) {
            super::no_route_resolution(None)
        } else {
            refreshed
        }
    } else if forwarding_stale {
        if let Some(fg_res) =
            crate::afxdp::poll_descriptor::forwarding_groups_stage::resolve_forwarding_group_for_hit(
                sessions,
                shared_sessions,
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                resolved,
                resolved_key,
                hit_origin,
                flow,
                decision,
                resolution_target,
                true,
            )
        {
            fg_res
        } else {
            lookup_forwarding_resolution_for_session_without_cache(
                forwarding,
                dynamic_neighbors,
                flow,
                decision,
            )
            .resolution
        }
    } else if hit_origin.is_peer_synced() {
        if let Some(fg_res) =
            crate::afxdp::poll_descriptor::forwarding_groups_stage::resolve_forwarding_group_for_hit(
                sessions,
                shared_sessions,
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                resolved,
                resolved_key,
                hit_origin,
                flow,
                decision,
                resolution_target,
                false,
            )
        {
            fg_res
        } else {
            lookup_forwarding_resolution_for_synced_session(
                forwarding,
                dynamic_neighbors,
                flow,
                decision,
            )
            .resolution
        }
    } else {
        lookup_forwarding_resolution_for_session(forwarding, dynamic_neighbors, flow, decision)
            .resolution
    };
    if let Some(slot) = raw_disposition_out {
        // #9951/#18637: a revoked leak incarnation never qualifies as a
        // demotion-window FIB/HA skew; keep synthetic leak-revocation NoRoute
        // strictly fail-closed.
        *slot = (!leak_revoked).then_some(looked_up_resolution.disposition);
    }
    // #15958b/#17047: stored-session re-resolution is the ONE
    // consolidated pipeline in resolution.rs (lookup variant
    // chosen above; prefer/HA-enforce/fabric composition and
    // the rehome-or-retain verdict inside). A stored
    // FabricRedirect companion must not be re-resolved onto a
    // gateway/default route: on the punt origin the FIB answers
    // the LAN target with the WAN gateway route, and the
    // retained-redirect guard keeps the fabric egress instead.
    decision.resolution = super::reresolve_stored_session(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        &resolved.decision,
        &resolved.metadata,
        resolved_key,
        resolution_target,
        looked_up_resolution,
        arrival,
    );
    // #16217 (FZDiag34 reverse leg; FZDiag35 conversion):
    // a REVERSE hit whose stored decision still egresses LOCALLY
    // (ForwardCandidate) while the reply destination's connected
    // owner has departed this node must cross the fabric to the
    // new owner — it must NOT be re-served/re-seeded from the
    // departed member. Live fw0 (trace cellX): reverse hits
    // re-resolve from the stored reverse decision egress=5
    // (ge-0-0-1, RG1's member; the member's egress row carries
    // the surviving RG2, so neither HA enforcement nor the
    // egress-row departed arms can see RG1's departure) and TX
    // every WAN reply into the dead member; the cache arm evicts
    // once and the slow path re-seeds the same candidate
    // forever.
    //
    // FZDiag35: the conversion no longer gates on the session's
    // stored owner stamp at all. That stamp was derived from the
    // reply-egress row at synthesis (RG2, surviving) for the
    // stamp=2 half of live rows, so the old metadata gate could
    // never convert them — the gate is dropped and the test is
    // purely destination-based: `dest_rg`, the connected owner
    // of the reply destination (the client LAN prefix's owner
    // RG, RG1 at seed), must be KNOWN (>0) and NOT
    // forwarding-active locally. Soundness: this is a reverse
    // hit on a local ForwardCandidate, so the reply would TX
    // toward `resolution_target` (the client); if that
    // destination's connected owner is a departed RG, local TX
    // is by definition into the departed member — the fabric
    // redirect to the new owner is the only correct serve.
    // There is NO false-convert shape: a destination whose
    // connected owner is locally active (the ordinary
    // locally-served reply) keeps `destination_local` and is
    // served bit-identically; an unknown owner (dest_rg==0,
    // e.g. a gateway/default-routed destination with no
    // connected prefix) is not peer-ownership and never
    // converts. Anti-loop: a fabric-link arrival never
    // re-redirects. Non-reverse hits are bit-identical.
    // #18659: a local MissingNeighbor (the unresolved WAN gateway
    // a split FIB names for a peer-owned client) converts on the
    // same terms; see the helper.
    if let Some(redirect) = reverse_hit_departed_destination_redirect(
        forwarding,
        ha_state,
        now_secs,
        fabric_link_ingress,
        resolved.metadata.is_reverse,
        resolution_target,
        install_table_name_for_session(forwarding, decision, resolution_target),
        resolved.metadata.egress_zone,
        decision.resolution.disposition,
    ) {
        decision.resolution = redirect;
    }
    decision.resolution
}
