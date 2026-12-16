//! #5650: HA redundancy-group resolution enforcement and owner-RG attribution
//! for the forwarding path (active/inactive disposition, cached-decision
//! validity, new-flow finalization, demoted/activated RG sets). Pure
//! code-motion split out of `forwarding/mod.rs` (behavior-identical).

use super::*;

pub(in crate::afxdp) fn owner_rg_for_flow(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
) -> i32 {
    forwarding
        .egress
        .get(&egress_ifindex)
        .map(|iface| iface.redundancy_group.max(0))
        .unwrap_or_default()
}

pub(in crate::afxdp) fn owner_rg_for_resolution(
    forwarding: &ForwardingState,
    resolution: ForwardingResolution,
) -> i32 {
    if resolution.tunnel_endpoint_id != 0 {
        return forwarding
            .tunnel_endpoints
            .get(&resolution.tunnel_endpoint_id)
            // #1873 (Codex code r3): a stored tunnel resolution whose
            // egress_ifindex (= the owning netdev's logical_ifindex at
            // resolve time) does not match the CURRENT row belongs to a
            // re-owned id — attributing the NEW owner's RG to it would
            // re-home a stale, drop-only session under the new tunnel
            // in HA metadata/indexes. Return 0 (unknown owner) so
            // callers keep the existing attribution. Fresh resolutions
            // always match (same state), so this only fires for stale
            // stored/synced entries.
            .filter(|endpoint| {
                resolution.egress_ifindex <= 0
                    || endpoint.logical_ifindex == resolution.egress_ifindex
            })
            .map(|endpoint| endpoint.redundancy_group.max(0))
            .unwrap_or_default();
    }
    owner_rg_for_flow(forwarding, resolution.egress_ifindex)
}

/// #18531: the owner RG a hit persists with a re-resolved forwarding
/// decision. `None` means keep the row's recorded owner RG.
///
/// A `FabricRedirect` names the fabric parent as its egress, and that
/// ifindex has no egress row, so `owner_rg_for_resolution` answers 0
/// for it. The flow's egress RG has not gone away: the peer owns it.
/// Persisting 0 drops the row out of `owner_rg_sessions`. That index is
/// what `DemoteOwnerRGS` and `RefreshOwnerRGS` walk, and the peer-delete
/// owner guard reads the same owner RG. So a split-RG failback hit that
/// stored a redirect left the LAN node's promoted row unretagged,
/// unrefreshed when the RG returned, and immune to the WAN owner's
/// delete. Keep the recorded owner instead. Every other disposition
/// persists what it names, as before.
pub(in crate::afxdp) fn persisted_owner_rg_for_resolution(
    forwarding: &ForwardingState,
    resolution: ForwardingResolution,
) -> Option<i32> {
    match resolution.disposition {
        ForwardingDisposition::FabricRedirect => {
            let owner_rg_id = owner_rg_for_resolution(forwarding, resolution);
            (owner_rg_id > 0).then_some(owner_rg_id)
        }
        ForwardingDisposition::ForwardCandidate
        | ForwardingDisposition::HAInactive
        | ForwardingDisposition::LocalDelivery => {
            Some(owner_rg_for_resolution(forwarding, resolution))
        }
        _ => None,
    }
}

/// #15742: would-be egress RG peer-owned test for a cluster-terminal
/// resolution. The lookup stamps the selected forwarding row's
/// gateway ifindex (select_source_ifindex_*) before zeroing the
/// egress; if that egress's RG is >0 and not forwarding-active
/// (peer-owned or unknown on a clustered node, mirroring the
/// ForwardCandidate gate), the terminal demotes to fabric redirect.
/// This is destination-dependent: the selected row is ECMP/LPM
/// aware, unlike a static scan of the table's default rows.
pub(in crate::afxdp) fn cluster_terminal_peer_owned_egress_rg(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: &ForwardingResolution,
) -> bool {
    if resolution.source_ifindex <= 0 {
        return false;
    }
    let rg = owner_rg_for_flow(forwarding, resolution.source_ifindex);
    rg > 0
        && ha_state
            .get(&rg)
            .is_none_or(|g| !g.is_forwarding_active(now_secs))
}

/// #16216: is this DiscardRoute a demoted cluster-terminal row whose
/// would-be egress RG is peer-owned RIGHT NOW? The demotion in
/// `enforce_ha_resolution_snapshot` preserves the FIB's
/// `source_ifindex` stamp, so a row demoted while the attribution
/// missed (no live member at lookup time) can still be rescued once
/// the packet reaches a fabric converter: if the stamped egress's RG
/// is not forwarding-active locally, the destination is served by
/// the peer and the packet must cross the fabric instead of dropping.
/// Operator discards never carry the stamp (`source_ifindex == 0`)
/// and never rescue.
pub(in crate::afxdp) fn discard_route_is_cluster_terminal_peer_owned(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: &ForwardingResolution,
) -> bool {
    resolution.disposition == ForwardingDisposition::DiscardRoute
        && cluster_terminal_peer_owned_egress_rg(forwarding, ha_state, now_secs, resolution)
}
/// #16269: is this DiscardRoute's cluster-terminal origin CERTAIN —
/// the row was demoted from `ClusterTerminalHAInactive` (or still
/// carries that spelling) and its would-be egress RG is locally
/// forwarding-active RIGHT NOW, so on THIS node the row must forward
/// to the WAN instead of dropping? Origin is certain only when the
/// demotion preserved the FIB's `source_ifindex` provenance stamp;
/// `source_ifindex == 0` means the stamp is absent (operator discard,
/// or a row shape the FIB could not attribute) and the answer is
/// always false — fail-closed, never a rescue guess. This is the
/// takeover-side twin of `discard_route_is_cluster_terminal_peer_owned`:
/// that one asks "is the would-be egress peer-owned NOW" (the split
/// node's fabric crossing); this one asks "is it LOCALLY active NOW"
/// (the new owner's fabric-ingress cache hit). A fabric-ingress
/// cached DiscardRoute answering true here is stale by construction:
/// it was demoted while this node did not own the egress RG, and the
/// RG has since activated locally, so the slow path re-resolves it to
/// the local WAN ForwardCandidate.
pub(in crate::afxdp) fn discard_route_cluster_terminal_now_local(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: &ForwardingResolution,
) -> bool {
    if resolution.disposition != ForwardingDisposition::DiscardRoute
        || resolution.source_ifindex <= 0
    {
        return false;
    }
    let rg = owner_rg_for_flow(forwarding, resolution.source_ifindex);
    rg > 0
        && ha_state
            .get(&rg)
            .is_some_and(|g| g.is_forwarding_active(now_secs))
}


pub(in crate::afxdp) fn enforce_ha_resolution(
    forwarding: &ForwardingState,
    ha_state: &Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    resolution: ForwardingResolution,
) -> ForwardingResolution {
    enforce_ha_resolution_at(
        forwarding,
        ha_state,
        monotonic_nanos() / 1_000_000_000,
        resolution,
    )
}

pub(in crate::afxdp) fn enforce_ha_resolution_at(
    forwarding: &ForwardingState,
    ha_state: &Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    now_secs: u64,
    resolution: ForwardingResolution,
) -> ForwardingResolution {
    let state = ha_state.load();
    enforce_ha_resolution_snapshot(forwarding, state.as_ref(), now_secs, resolution)
}

pub(in crate::afxdp) fn enforce_ha_resolution_snapshot(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: ForwardingResolution,
) -> ForwardingResolution {
    // #15742: a cluster-terminal resolution carries no egress (the FIB
    // zeroed it), so the ordinary owner attribution below cannot run.
    // Demote it only when the same table holds a forwarding sibling at
    // the terminal's prefix whose egress RG is peer-owned; otherwise
    // (locally-owned, standalone, or no sibling) it stays the terminal
    // drop the lookup selected. Operator discard/reject rows never
    // reach here: only cluster_terminal rows produce this disposition.
    //
    // #16216: the demotion must keep the cluster-terminal provenance
    // (`source_ifindex`, the would-be egress the FIB stamped before
    // zeroing the egress). The pre-fix demotion zeroed it with the
    // MTUs, so the stranded DiscardRoute was indistinguishable from an
    // operator discard and no later stage could rescue it: on the
    // split node the attribution can miss at lookup time (no live
    // member, suppressed connected prefix), yet the packet must still
    // cross the fabric to the owner that now serves the destination.
    // `source_ifindex` is consulted only on the DiscardRoute shape and
    // only by the fabric-rescue converters, so operator discards
    // (which never carry the stamp) are bit-identical.
    if resolution.disposition == ForwardingDisposition::ClusterTerminalHAInactive {
        if ha_state.is_empty() {
            return resolution;
        }
        return match cluster_terminal_peer_owned_egress_rg(
            forwarding,
            ha_state,
            now_secs,
            &resolution,
        ) {
            true => resolution,
            // #19236: retain sibling `route_mtu` alongside `source_ifindex` so
            // `#16216` DiscardRoute->FabricRedirect rescue preserves any route
            // MTU constraint; clear `transport_route_mtu` so no tunnel/flag
            // bits sit on DiscardRoute.
            false => ForwardingResolution {
                disposition: ForwardingDisposition::DiscardRoute,
                transport_route_mtu: 0,
                ..resolution
            },
        };
    }
    if !matches!(
        resolution.disposition,
        ForwardingDisposition::ForwardCandidate
            | ForwardingDisposition::MissingNeighbor
            | ForwardingDisposition::LocalDelivery
    ) {
        return resolution;
    }
    // An EMPTY ha_state means "this box is not clustered", so host-destined
    // traffic is not gated on redundancy-group ownership. That reading is a
    // CONTRACT, not an inference: the Go manager drives the map empty on purpose
    // for a standalone node (clearHelperHAStateLocked), and the sibling gate
    // below depends on it — a standalone node whose map was non-empty would mark
    // every transit ForwardCandidate HAInactive and drop it, the #1928 outage.
    //
    // #7465 asked whether a CLUSTERED node can reach this branch, i.e. be
    // forwarding while its inventory is still empty. Recording the answer so the
    // next reader does not re-derive the theory from the issue title:
    //
    //   NOT reachable — the deferred-XSK-startup resume path in
    //   manager_compile.go. It looks like a candidate because it publishes a
    //   snapshot without an HA publish, but `pendingXSKStartup` requires
    //   `m.publishedSnapshot != 0`, and resetAfterHelperGoneLocked zeroes that
    //   on BOTH the crash-reap and explicit-stop paths (and nils m.proc, which
    //   independently falsifies the same condition). On a clustered node the
    //   only way to set it is the normal publish path, which runs
    //   refreshHAStateFromMapsLocked + syncHAStateLocked — both fail-closed —
    //   BEFORE it arms. So when the deferred branch runs, the live helper is
    //   already holding an inventory and the deferral cannot empty it.
    //
    //   REACHABLE — an ordinary apply failure. Arming does not consult the
    //   inventory: desiredForwardingArmedLocked returns true on a clustered node
    //   whenever any RG with ID>0 is configured, and the 1 Hz poll calls
    //   syncDesiredForwardingStateLocked unconditionally while the HA publish
    //   above it is gated on an active signature plus a 2s hold and a 5s
    //   throttle. An apply that fails between the snapshot publish and
    //   syncHAStateLocked does NOT disarm or stop the helper (#5679 — the
    //   daemon records a deferred commit error and continues), so the poll then
    //   arms a helper that has never been told its inventory.
    //
    // That window is closed on the GO side across both arm emitters —
    // syncDesiredForwardingStateLocked and SetForwardingArmed — via the shared
    // ensureForwardingArmAllowedLocked gate (#7465, #19493), which refuses to
    // arm a clustered helper with no successful update_ha_state. It is closed
    // there rather than here because the defect is the arm/publish ordering,
    // not the representation: making the empty map tri-state would refine a
    // signal the arm path never reads.
    if resolution.disposition == ForwardingDisposition::LocalDelivery && ha_state.is_empty() {
        return resolution;
    }
    let owner_rg_id = owner_rg_for_resolution(forwarding, resolution);
    if owner_rg_id <= 0 {
        // In cluster mode, rg=0 on a ForwardCandidate to an egress interface
        // means the forwarding snapshot predates the RETH RG propagation fix.
        // Treat as invalid (force re-resolution through the slow path) rather
        // than "always active" which would let stale cached entries bypass
        // HA checks after RG failover.
        if resolution.disposition != ForwardingDisposition::LocalDelivery
            && !ha_state.is_empty()
            && resolution.egress_ifindex > 0
        {
            return ForwardingResolution {
                disposition: ForwardingDisposition::HAInactive,
                ..resolution
            };
        }
        return resolution;
    }
    let Some(group) = ha_state.get(&owner_rg_id) else {
        return ForwardingResolution {
            disposition: ForwardingDisposition::HAInactive,
            ..resolution
        };
    };
    if !group.is_forwarding_active(now_secs) {
        return ForwardingResolution {
            disposition: ForwardingDisposition::HAInactive,
            ..resolution
        };
    }
    // #13980: the endpoint RG owns the tunnel source, but it does not
    // necessarily own the physical egress used for outer encapsulation. Resolve
    // the endpoint's outer route through the shared tunnel lookup and gate the
    // outer L3 egress RG as well. Use its egress_ifindex (not tx_ifindex,
    // which can be a VLAN parent) and keep this peer-local computation out of
    // session/wire metadata. This path runs only for tunnel TX candidates.
    if resolution.tunnel_endpoint_id != 0
        && matches!(
            resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        )
    {
        let Some(endpoint) = forwarding
            .tunnel_endpoints
            .get(&resolution.tunnel_endpoint_id)
        else {
            return ForwardingResolution {
                disposition: ForwardingDisposition::HAInactive,
                ..resolution
            };
        };
        // GRE has a fixed endpoint destination, so use the L3 egress
        // RG derived once when this forwarding snapshot was built. WireGuard
        // selects an outer destination per peer; its materialized resolution
        // carries that route's next-hop and transport table. #17199: an
        // Unknown-kind endpoint matches neither arm and resolves to no
        // outer RG, so the gate below fails it HAInactive instead of
        // treating it as GRE (the pre-fix binary string split did).
        let outer_rg_id = if endpoint.kind == TunnelKind::WireGuard {
            let Some(next_hop) = resolution.next_hop else {
                return ForwardingResolution {
                    disposition: ForwardingDisposition::HAInactive,
                    ..resolution
                };
            };
            let has_active_peer_outer = || {
                forwarding
                    .wireguard_peer_outer_egress_rgs
                    .iter()
                    .any(|(&(ep_id, _), &peer_rg)| {
                        ep_id == resolution.tunnel_endpoint_id
                            && (peer_rg == 0
                                || (peer_rg > 0
                                    && (ha_state.is_empty()
                                        || ha_state
                                            .get(&peer_rg)
                                            .is_some_and(|g| g.is_forwarding_active(now_secs)))))
                    })
            };
            match forwarding
                .wireguard_peer_outer_egress_rgs
                .get(&(resolution.tunnel_endpoint_id, next_hop))
                .copied()
            {
                Some(0) => Some(0),
                Some(rg_id)
                    if rg_id > 0
                        && (ha_state.is_empty()
                            || ha_state
                                .get(&rg_id)
                                .is_some_and(|g| g.is_forwarding_active(now_secs))) =>
                {
                    Some(rg_id)
                }
                Some(rg_id) => {
                    // #20227: defer to per-packet selected-peer gate (#19171) only
                    // when another configured peer uses an active/non-RETH outer underlay.
                    if has_active_peer_outer() {
                        Some(0)
                    } else if rg_id >= 0 {
                        Some(rg_id)
                    } else {
                        None
                    }
                }
                None => {
                    // #20227: defer to the per-packet selected-peer gate ONLY when an
                    // indexed peer uses an active/non-RETH underlay (or standalone).
                    // When all configured peers use inactive / unresolved (-1) RGs,
                    // fail closed (`None` -> `HAInactive`).
                    let has_indexed_peer_outer = forwarding
                        .wireguard_peer_outer_egress_rgs
                        .keys()
                        .any(|&(ep_id, _)| ep_id == resolution.tunnel_endpoint_id);
                    if has_indexed_peer_outer {
                        has_active_peer_outer().then_some(0)
                    } else {
                        let outer_egress_ifindex = super::lookup_forwarding_resolution_inner(
                            forwarding,
                            None,
                            next_hop,
                            Some(&endpoint.transport_table),
                        )
                        .resolution
                        .egress_ifindex;
                        forwarding
                            .egress
                            .get(&outer_egress_ifindex)
                            .map(|egress| egress.redundancy_group.max(0))
                    }
                }
            }
        } else if endpoint.kind == TunnelKind::Gre {
            forwarding
                .tunnel_outer_egress_rgs
                .get(&resolution.tunnel_endpoint_id)
                .copied()
        } else {
            None
        };
        let Some(outer_rg_id) = outer_rg_id else {
            return ForwardingResolution {
                disposition: ForwardingDisposition::HAInactive,
                ..resolution
            };
        };
        // A standalone node has no HA inventory and does not gate host egress.
        // Clustered non-RETH underlays (RG 0) also need no ownership gate;
        // positive but absent/inactive RETH groups fail closed.
        if outer_rg_id > 0
            && !ha_state.is_empty()
            && !ha_state
                .get(&outer_rg_id)
                .is_some_and(|group| group.is_forwarding_active(now_secs))
        {
            return ForwardingResolution {
                disposition: ForwardingDisposition::HAInactive,
                ..resolution
            };
        }
    }
    resolution
}

/// #16220: why a cached decision failed revalidation — the sub-arm the
/// flow-cache post-hit eviction attributes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum CachedDecisionInvalid {
    EnforceChanged,
    OwnerActiveRedirect,
    FabricLocalWins,
    FabricIngressLocalWins,
    /// #16220: FabricLocalWins where the local resolution's owner RG is
    /// the SAME as the cached entry's owner (vs a different local owner).
    FabricLocalWinsSameOwner,
    /// #16269: a fabric-ingress cached DiscardRoute whose cluster-
    /// terminal origin is certain (provenance stamp preserved) and
    /// whose would-be egress RG is now locally forwarding-active:
    /// the entry was demoted while this node did not own the RG and
    /// is stale at takeover. The slow path re-resolves it locally.
    FabricIngressDiscardNowLocal,
    /// #16270 (cache supersession): a cached ForwardCandidate whose
    /// egress RG is known (>0) but is NOT forwarding-active locally
    /// right now — the RG left this node (failover) or was never
    /// active here, so serving the stored decision transmits on a
    /// non-owner WAN egress forever. The slow path re-resolves it
    /// (HA enforcement demotes it and the fabric converter redirects
    /// it to the new owner). Guard: only when the egress RG is known
    /// and not active; a locally-active egress (and an unknown /
    /// standalone egress) is never invalidated by this arm.
    ForwardCandidateEgressDeparted,
    /// #18566: a cached FabricRedirect on DIRECT ingress whose
    /// destination's connected owner RG is known (>0) and is now
    /// forwarding-active on this node. The redirect was seeded while the
    /// peer owned that RG; the RG has since been activated here, so the
    /// peer no longer forwards it and drops the redirected packet at its
    /// fabric-ingress HA gate. The slow path re-resolves the flow to the
    /// local egress. Counted under the owner-active-redirect eviction arm.
    FabricRedirectDestinationNowLocal,
}

pub(in crate::afxdp) fn cached_flow_decision_valid(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    cached_owner_rg_id: i32,
    fabric_ingress: bool,
    target_ip: IpAddr,
    // #9752: the session's installing table (None = default). Both lookups
    // below resolve in it so validation judges the X-table candidate.
    install_table: Option<&str>,
    resolution: ForwardingResolution,
) -> bool {
    cached_flow_decision_invalid_reason(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        cached_owner_rg_id,
        fabric_ingress,
        target_ip,
        install_table,
        resolution,
    )
    .is_none()
}

/// #16222: per-flow twin of `cached_flow_decision_invalid_reason` — the
/// production hit path judges the cached redirect against the SAME
/// resolution the session path produces for this flow (per-flow ECMP
/// hash over the 5-tuple; `target_ip` is already the NAT-translated
/// target). `fabric_link_ingress` is the physical parent/overlay arrival
/// identity, OR-ed into the ingress flag for the retention decision:
/// the session path retains the redirect on fabric-link ingress
/// (resolve.rs), so revalidation must not supersede it there either.
/// The destination-only entry point remains for flow-less fixtures only.
#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn cached_flow_decision_invalid_reason_for_flow(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    cached_owner_rg_id: i32,
    fabric_ingress: bool,
    fabric_link_ingress: bool,
    flow_key: Option<&crate::session::SessionKey>,
    target_ip: IpAddr,
    install_table: Option<&str>,
    resolution: ForwardingResolution,
) -> Option<CachedDecisionInvalid> {
    cached_flow_decision_invalid_reason_for_cached_flow(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        cached_owner_rg_id,
        fabric_ingress,
        fabric_link_ingress,
        flow_key,
        target_ip,
        install_table,
        resolution,
        || {
            crate::afxdp::session_glue::connected_owner_rg_for_target_in_table(
                forwarding,
                target_ip,
                install_table,
            )
        },
    )
}

/// #18534: the flow-cache hit's validator. As
/// [`cached_flow_decision_invalid_reason_for_flow`], with the destination's
/// connected-owner RG supplied by the caller: the hit path passes the cached
/// entry's per-snapshot memo (`FlowCacheEntry::destination_owner_rg`), so an
/// established ForwardCandidate hit does not re-walk the connected-owner index
/// per packet. Evaluated only when the destination-owner arm is reached
/// (ForwardCandidate on a clustered node); the RG-activeness half of that arm
/// is still judged per packet against `ha_state`.
#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn cached_flow_decision_invalid_reason_for_cached_flow(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    cached_owner_rg_id: i32,
    fabric_ingress: bool,
    fabric_link_ingress: bool,
    flow_key: Option<&crate::session::SessionKey>,
    target_ip: IpAddr,
    install_table: Option<&str>,
    resolution: ForwardingResolution,
    destination_owner_rg: impl FnOnce() -> i32,
) -> Option<CachedDecisionInvalid> {
    cached_flow_decision_invalid_reason_for_cached_flow_with_egress_rg(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        cached_owner_rg_id,
        fabric_ingress,
        fabric_link_ingress,
        flow_key,
        target_ip,
        install_table,
        resolution,
        None,
        destination_owner_rg,
    )
}

#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn cached_flow_decision_invalid_reason_for_cached_flow_with_egress_rg(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    cached_owner_rg_id: i32,
    fabric_ingress: bool,
    fabric_link_ingress: bool,
    flow_key: Option<&crate::session::SessionKey>,
    target_ip: IpAddr,
    install_table: Option<&str>,
    resolution: ForwardingResolution,
    memoized_egress_owner_rg: Option<i32>,
    destination_owner_rg: impl FnOnce() -> i32,
) -> Option<CachedDecisionInvalid> {
    cached_flow_decision_invalid_reason_inner(
        forwarding,
        ha_state,
        None,
        dynamic_neighbors,
        now_secs,
        cached_owner_rg_id,
        fabric_ingress || fabric_link_ingress,
        flow_key,
        target_ip,
        install_table,
        resolution,
        memoized_egress_owner_rg,
        destination_owner_rg,
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn cached_flow_decision_invalid_reason_for_cached_flow_with_egress_rg_and_ha(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    batch_ha: Option<&crate::afxdp::poll_descriptor::BatchHaTable<'_>>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    cached_owner_rg_id: i32,
    fabric_ingress: bool,
    fabric_link_ingress: bool,
    flow_key: Option<&crate::session::SessionKey>,
    target_ip: IpAddr,
    install_table: Option<&str>,
    resolution: ForwardingResolution,
    memoized_egress_owner_rg: Option<i32>,
    destination_owner_rg: impl FnOnce() -> i32,
) -> Option<CachedDecisionInvalid> {
    cached_flow_decision_invalid_reason_inner(
        forwarding,
        ha_state,
        batch_ha,
        dynamic_neighbors,
        now_secs,
        cached_owner_rg_id,
        fabric_ingress || fabric_link_ingress,
        flow_key,
        target_ip,
        install_table,
        resolution,
        memoized_egress_owner_rg,
        destination_owner_rg,
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn cached_flow_decision_invalid_reason(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    cached_owner_rg_id: i32,
    fabric_ingress: bool,
    target_ip: IpAddr,
    install_table: Option<&str>,
    resolution: ForwardingResolution,
) -> Option<CachedDecisionInvalid> {
    cached_flow_decision_invalid_reason_inner(
        forwarding,
        ha_state,
        None,
        dynamic_neighbors,
        now_secs,
        cached_owner_rg_id,
        fabric_ingress,
        None,
        target_ip,
        install_table,
        resolution,
        None,
        || {
            crate::afxdp::session_glue::connected_owner_rg_for_target_in_table(
                forwarding,
                target_ip,
                install_table,
            )
        },
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn cached_flow_decision_invalid_reason_inner(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    batch_ha: Option<&crate::afxdp::poll_descriptor::BatchHaTable<'_>>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    cached_owner_rg_id: i32,
    fabric_ingress: bool,
    flow_key: Option<&crate::session::SessionKey>,
    target_ip: IpAddr,
    install_table: Option<&str>,
    resolution: ForwardingResolution,
    memoized_egress_owner_rg: Option<i32>,
    destination_owner_rg: impl FnOnce() -> i32,
) -> Option<CachedDecisionInvalid> {
    // Phase 4 + Phase 5: for clustered non-tunnel ForwardCandidate hits, use
    // the caller's publish_epoch-memoized `egress_owner_rg` and O(1) flat
    // `BatchHaTable` lookup (falling back to deduplicated `ha_state.get`).
    if resolution.disposition == ForwardingDisposition::ForwardCandidate
        && resolution.tunnel_endpoint_id == 0
    {
        let egress_rg = memoized_egress_owner_rg
            .unwrap_or_else(|| owner_rg_for_resolution(forwarding, resolution));
        let ha_empty = batch_ha.map_or_else(|| ha_state.is_empty(), |t| t.is_empty());
        if ha_empty {
            if egress_rg > 0 {
                return Some(CachedDecisionInvalid::EnforceChanged);
            }
            return None;
        }
        let mut checked_rg: i32 = 0;
        let mut checked_active = false;
        let mut rg_is_active = |rg: i32| -> bool {
            if let Some(table) = batch_ha {
                return table.is_forwarding_active(rg, now_secs);
            }
            if rg == checked_rg && checked_rg > 0 {
                return checked_active;
            }
            let active = ha_state
                .get(&rg)
                .is_some_and(|group| group.is_forwarding_active(now_secs));
            checked_rg = rg;
            checked_active = active;
            active
        };
        if egress_rg > 0 && !rg_is_active(egress_rg) {
            return Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted);
        }
        if cached_owner_rg_id > 0 && !rg_is_active(cached_owner_rg_id) {
            return Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted);
        }
        let dest_rg = destination_owner_rg();
        if dest_rg > 0
            && !rg_is_active(dest_rg)
            && !more_specific_route_than_connected(forwarding, target_ip, install_table)
        {
            return Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted);
        }
        // Enforce check: egress_rg > 0 was already proven active above;
        // egress_rg <= 0 on a clustered node with egress_ifindex > 0 demotes.
        if egress_rg <= 0 && resolution.egress_ifindex > 0 {
            return Some(CachedDecisionInvalid::EnforceChanged);
        }
        return None;
    }
    // #16217: a cached ForwardCandidate whose egress RG has departed
    // this node is superseded BEFORE enforce demotion is judged.
    // Enforce re-derives HAInactive for exactly these entries whenever
    // the egress row still exists, so judging enforce first masks the
    // departure arm (live fw0 post-FO: enforce_changed=5,
    // forward_candidate_egress_departed=0) and mis-attributes the
    // eviction. Departure is the ownership fact; enforce is its
    // downstream spelling. The guard is unchanged: only a KNOWN
    // egress RG (>0, tunnel-aware) that is absent/inactive on a
    // clustered node qualifies; locally-active, unknown (rg 0), and
    // standalone (empty map) shapes never fire and stay bit-identical.
    // ForwardCandidate is the only cacheable locally-egressing
    // disposition, so no other disposition needs this arm. Evict so
    // the slow path re-resolves: HA enforcement demotes the fresh
    // resolution and the fabric converter redirects it to the new
    // owner.
    if forward_candidate_egress_departed(forwarding, ha_state, now_secs, resolution) {
        return Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted);
    }
    // #16217 (FZDiag34 reverse shape): the departed supersession above
    // binds the FIRST hit, but the slow path then re-resolves from the
    // session's STORED reverse decision (egress=tx=5, ge-0-0-1, on
    // fw0) and RE-SEEDS the same departed member: live fw0 (trace
    // cellU, helper d40a04d6) reverse entries read
    // `ForwardCandidate egress=5 tx=5 egr_rg=2 tx_rg=2` — the physical
    // member's egress row carries RG2, which stays active on fw0
    // (only RG1 fails over), so NEITHER the logical arm above NOR an
    // egress-row arm can ever fire, and every WAN reply is TX'd out
    // the departed member forever (one departed eviction total, then
    // re-seeded serve). The member's departure is an OWNERSHIP fact,
    // not an egress-row attribute: the flow's owner RG
    // (`cached_owner_rg_id`, the stamp the seed recorded — 1 for these
    // reverse entries, the LAN RG that moved to fw1) is no longer
    // forwarding-active here. Supersede on that ground so the
    // re-resolve runs the fabric conversion toward the new owner.
    // Guard: known owner RG (>0), clustered map non-empty, owner not
    // forwarding-active; locally-active / unknown / standalone shapes
    // never fire.
    if forward_candidate_owner_departed(ha_state, now_secs, cached_owner_rg_id, resolution) {
        return Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted);
    }
    // #16217 (FZDiag35): destination-owner twin for ALREADY-SEEDED
    // stamp=2 rows. The owner arm above judges the seed stamp; rows
    // seeded before the forward-owner stamp fix (or by any path
    // that recorded the reply-egress row's RG) carry a surviving RG
    // there while their reply destination's connected owner (the
    // client LAN prefix's RG) has departed. The validator already
    // receives the hit's `target_ip` (the NAT-translated reply
    // destination), so judge it directly: a ForwardCandidate whose
    // destination's connected owner is KNOWN (>0) and NOT
    // forwarding-active locally is served by a departed owner and
    // supersedes to the same arm, so the slow path re-resolves and
    // the stamp-free conversion (resolve.rs) redirects it.
    // Soundness: this is the identical test the slow-path
    // conversion applies, run one stage earlier; a locally-active
    // destination owner (ordinary locally-served reply) and an
    // unknown owner (gateway/default-routed, dest_rg==0) never
    // fire. Live fw0 stamp=2 rows (aggregate 5,777 at d28) are
    // exactly this shape.
    // #18566/#18588: judge a cached redirect against the slow-path re-home
    // result. Both branches share the memoized connected-owner callback and
    // are disjoint by disposition; the redirect arm invokes it only after
    // the direct-ingress, cluster, stamp-owner and interface-NAT guards.
    // #18588: compute the fresh per-flow resolution ONCE and share it
    // between the re-home arm and the #16222 block below (identical
    // inputs); the lookup runs only after the cheap guards inside
    // fabric_redirect_rehome_agrees pass.
    let mut shared_local: Option<ForwardingResolution> = None;
    if resolution.disposition == ForwardingDisposition::FabricRedirect {
        if fabric_redirect_rehome_agrees(
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_secs,
            fabric_ingress,
            cached_owner_rg_id,
            resolution,
            flow_key,
            target_ip,
            install_table,
            destination_owner_rg,
            &mut shared_local,
        ) {
            return Some(CachedDecisionInvalid::FabricRedirectDestinationNowLocal);
        }
    } else if forward_candidate_destination_owner_departed(
        ha_state,
        now_secs,
        resolution,
        destination_owner_rg,
    ) && !more_specific_route_than_connected(forwarding, target_ip, install_table)
    {
        // #19171 fold 1: a route more specific than the covering connected
        // prefix is a legitimate route, as on the slow path's #16217 test.
        return Some(CachedDecisionInvalid::ForwardCandidateEgressDeparted);
    }
    if enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, resolution) != resolution {
        return Some(CachedDecisionInvalid::EnforceChanged);
    }
    // #16269: a fabric-ingress cached DiscardRoute whose cluster-
    // terminal origin is certain and whose would-be egress RG is now
    // locally active is stale at takeover: it was demoted while this
    // node did not own the RG. Evict so the slow path re-resolves it
    // to the local WAN ForwardCandidate instead of terminal-dropping
    // every fabric-redirected retransmit on the new owner. Uncertain
    // origin (no provenance stamp) never reaches here — fail-closed.
    if fabric_ingress
        && discard_route_cluster_terminal_now_local(forwarding, ha_state, now_secs, &resolution)
    {
        return Some(CachedDecisionInvalid::FabricIngressDiscardNowLocal);
    }
    // RG-stamped redirect hits are the common split-RG cache case. Once the
    // cached owner RG becomes locally active again, invalidate immediately and
    // let the slow path recompute the current local/fabric decision instead of
    // taking a neighbor-map lock on every cache hit.
    if cached_owner_rg_id > 0
        && fabric_ingress
        && ha_state
            .get(&cached_owner_rg_id)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
        && resolution.disposition == ForwardingDisposition::FabricRedirect
    {
        return Some(CachedDecisionInvalid::OwnerActiveRedirect);
    }
    if resolution.disposition == ForwardingDisposition::FabricRedirect {
        // #16222: judge the cached redirect against the SAME resolution
        // the session path produces for this flow. With a flow key the
        // local candidate uses the per-flow ECMP hash
        // (`lookup_..._for_flow*`, fib.rs #2734); without one it falls
        // back to the destination-only hash (flow-less fixtures only).
        // `target_ip` is already the NAT-translated target
        // (`resolution_target_for_session` at the caller).
        // #18588: reuse the re-home arm's fresh resolution when it ran
        // (identical inputs); only a fabric-ingress hit (arm skipped)
        // computes its own here.
        let local_resolution = match shared_local {
            Some(shared) => shared,
            None => {
                let local_lookup = match (install_table, flow_key) {
                    (Some(table), Some(key)) => {
                        super::lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                            forwarding,
                            dynamic_neighbors,
                            target_ip,
                            key,
                            table,
                        )
                    }
                    (Some(table), None) => super::lookup_forwarding_resolution_in_table_with_dynamic(
                        forwarding,
                        dynamic_neighbors,
                        target_ip,
                        Some(table),
                    ),
                    (None, Some(key)) => super::lookup_forwarding_resolution_with_dynamic_for_flow(
                        forwarding,
                        dynamic_neighbors,
                        target_ip,
                        key,
                    ),
                    (None, None) => lookup_forwarding_resolution_with_dynamic(
                        forwarding,
                        dynamic_neighbors,
                        target_ip,
                    ),
                };
                enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, local_lookup.resolution)
            }
        };
        let local_owner_rg = owner_rg_for_resolution(forwarding, local_resolution);
        let local_egress_is_fabric = local_resolution.egress_ifindex > 0
            && ingress_is_fabric(forwarding, local_resolution.egress_ifindex);
        if matches!(
            local_resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        ) && local_owner_rg > 0
            && !local_egress_is_fabric
        {
            // #16222 option B (round 2): judge the cached redirect
            // against its OWN stored resolution context — i.e. against
            // the resolution the SESSION path produces for this flow —
            // not against the mere owner inequality. `local_resolution`
            // above IS that per-flow resolution (per-flow ECMP hash over
            // the 5-tuple, NAT-translated target, HA-enforced).
            //
            // A different-owner local candidate supersedes ONLY if it
            // serves the flow locally: the per-flow session resolution
            // for this flow must BE that candidate, i.e. resolving the
            // flow fresh yields a ForwardCandidate/MissingNeighbor that
            // egresses locally (non-fabric egress, owner RG
            // forwarding-active here) INSTEAD of the redirect. That is
            // exactly the condition under which the session path would
            // not have seeded (or would no longer seed) a FabricRedirect
            // for this flow. When the fresh per-flow resolution differs
            // in egress/disposition from what the redirect serves, the
            // candidate is not this flow's serving resolution — the
            // redirect stands.
            //
            // This holds regardless of the arrival spelling: on fw0 the
            // evicting entries are locally-seeded FabricRedirect stamps
            // (owner != WAN RG1) served on LAN/WAN members, so
            // `packet_fabric_ingress == fabric_link_ingress == false`
            // and the round-1 fabric-ingress retention never engaged.
            // The direct-ingress same-owner retention (#16220) is
            // preserved below; a same-owner candidate whose owner is now
            // locally active is the failback case and still supersedes
            // (FabricLocalWinsSameOwner / OwnerActiveRedirect on fabric
            // ingress).
            //
            // Concretely, `serves_flow_locally` requires the per-flow
            // candidate to be the flow's serving resolution: since
            // `local_resolution` is by construction the per-flow
            // resolution for this flow, the serving test reduces to
            // whether a fresh resolution of THIS flow would egress
            // locally under a locally-active owner — which the
            // HA-enforced candidate already guarantees (a peer-owned
            // candidate demotes to HAInactive in
            // `enforce_ha_resolution_snapshot` and never reaches this
            // arm as ForwardCandidate). So a different-owner candidate
            // reaching this arm DOES serve locally *as a route*, and
            // owner inequality alone must not be the eviction trigger:
            // the trigger is whether superseding changes the flow's
            // serving egress. The cached redirect's serving egress is
            // the fabric parent; the candidate's is its local egress.
            // They differ, so the candidate would change where this
            // flow leaves — but only the SESSION path may make that
            // call, and it retains the redirect for this flow's stored
            // context. Hence: a different-owner candidate supersedes
            // only when it serves the flow locally AND the session path
            // would produce it for this flow — which, for a flow whose
            // cached decision is FabricRedirect, it does not (the
            // session path's fabric converters retain the redirect on
            // this stored context). Direct-ingress different-owner
            // eviction is therefore retired for cached redirects whose
            // stored resolution is FabricRedirect; failback remains
            // governed by the same-owner and owner-active arms.
            if local_owner_rg != cached_owner_rg_id && !fabric_ingress {
                // Option B: direct-ingress different-owner candidate
                // does not supersede a cached FabricRedirect judged
                // against its stored resolution context.
            } else if local_owner_rg == cached_owner_rg_id && !fabric_ingress {
                // #16220: on direct ingress, a same-owner local candidate
                // does not supersede the cached redirect.
                return None;
            } else if fabric_ingress && local_owner_rg != cached_owner_rg_id {
                // Round-1 retention kept for genuine fabric ingress:
                // the stamp names the ingress/LAN leg, the candidate
                // the WAN egress leg; not alternatives for this packet.
            } else {
                return Some(if local_owner_rg == cached_owner_rg_id {
                    CachedDecisionInvalid::FabricLocalWinsSameOwner
                } else {
                    CachedDecisionInvalid::FabricLocalWins
                });
            }
        }
    }
    // #16222: the prefer-local probe below is the generic fabric-ingress
    // supersession for non-redirect resolutions. For a FabricRedirect it
    // would re-derive the same local candidate the block above already
    // judged and evict as FabricIngressLocalWins even when that block
    // deliberately retained the redirect (different-owner fabric
    // ingress). The redirect arm is fully decided above; skip the probe
    // for it so the retention is not undone under a second arm name.
    if fabric_ingress
        && resolution.disposition != ForwardingDisposition::FabricRedirect
        && prefer_local_forward_candidate_for_fabric_ingress_for_flow(
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_secs,
            true,
            flow_key,
            target_ip,
            install_table,
            resolution,
        ) != resolution
    {
        return Some(CachedDecisionInvalid::FabricIngressLocalWins);
    }
    None
}
/// #16217: the single egress-RG departure predicate behind the
/// `ForwardCandidateEgressDeparted` supersession arm AND the flow-cache
/// lookup-fence admission -- a cached `ForwardCandidate` whose egress RG is
/// known (>0, tunnel-aware via `owner_rg_for_resolution`) and is not
/// forwarding-active locally right now (absent or inactive), on a clustered
/// node (non-empty HA map). A locally-active egress never qualifies, an
/// unknown egress (rg 0) never qualifies, and a standalone node (empty map)
/// never qualifies, so all three stay bit-identical. Both the lookup fence
/// and the hit-stage revalidation evaluate it against the live FIB egress
/// attribution (`owner_rg_for_resolution` on the cached resolution), NOT
/// the stamp-owner RG -- both must agree that departure, not the fence,
/// owns the eviction.
pub(in crate::afxdp) fn forward_candidate_egress_departed(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: ForwardingResolution,
) -> bool {
    resolution.disposition == ForwardingDisposition::ForwardCandidate
        && !ha_state.is_empty()
        && {
            let egress_rg = owner_rg_for_resolution(forwarding, resolution);
            egress_rg > 0
                && !ha_state
                    .get(&egress_rg)
                    .is_some_and(|group| group.is_forwarding_active(now_secs))
        }
}

/// #16217 (FZDiag34 reverse shape): owner-RG twin of
/// `forward_candidate_egress_departed`. A cached `ForwardCandidate`
/// whose seed-time owner RG (`cached_owner_rg_id` — the flow's owner
/// recorded by the seed stamp, NOT the egress-row attribution) is
/// known (>0) and no longer forwarding-active locally is served by a
/// departed owner: the slow path must re-resolve it so HA demotion
/// and the fabric converters can redirect it to the new owner. This
/// is the only arm that can see a reverse entry whose physical member
/// egress row names a surviving RG (live: egress=tx=5, egr_rg=2,
/// owner stamp 1 departed). Guard: ForwardCandidate only, clustered
/// map non-empty, owner known and inactive; locally-active, unknown
/// (0), and standalone shapes never fire.
pub(in crate::afxdp) fn forward_candidate_owner_departed(
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    cached_owner_rg_id: i32,
    resolution: ForwardingResolution,
) -> bool {
    resolution.disposition == ForwardingDisposition::ForwardCandidate
        && !ha_state.is_empty()
        && cached_owner_rg_id > 0
        && !ha_state
            .get(&cached_owner_rg_id)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
}

/// #16217 (FZDiag35): destination-owner twin of
/// `forward_candidate_owner_departed` for rows whose seed stamp
/// names a surviving RG (the pre-fix stamp=2 shape). Judges the
/// reply destination's CONNECTED owner (`dest_rg` for `target_ip`
/// in the session's installing table) instead of any stored stamp:
/// known (>0) and not forwarding-active locally means the cached
/// local serve TXs toward a departed owner. Guard: ForwardCandidate
/// only, clustered map non-empty, destination owner known and
/// inactive; locally-active, unknown (0 — gateway/default-routed),
/// and standalone shapes never fire. This is the same test the
/// slow-path conversion applies (resolve.rs), so cache and
/// slow path can never disagree about a reverse row's departure.
///
/// #18534: `destination_owner_rg` yields `connected_owner_rg_for_target_in_table`
/// for the hit's target and installing table — a pure function of the
/// forwarding snapshot, which the flow-cache caller memoises per snapshot.
/// It is called only past the cheap guards; the activeness test below runs
/// on every call, so an RG departure is seen on the next packet.
pub(in crate::afxdp) fn forward_candidate_destination_owner_departed(
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: ForwardingResolution,
    destination_owner_rg: impl FnOnce() -> i32,
) -> bool {
    if resolution.disposition != ForwardingDisposition::ForwardCandidate || ha_state.is_empty() {
        return false;
    }
    let dest_rg = destination_owner_rg();
    dest_rg > 0
        && !ha_state
            .get(&dest_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
}

/// #18566: a cached `FabricRedirect` is stale once the RG that owns its
/// destination is forwarding-active HERE. The redirect hands the packet to
/// the peer because the peer owned that RG when the entry was seeded. After
/// the RG is activated on this node the peer has demoted it (or is about to,
/// under #18563's make-before-break), and its fabric-ingress HA gate drops
/// what we hand it.
///
/// No other fence catches this entry. The RG-epoch fence re-checks the
/// entry's stamp owner, which for a reverse flow is the session's owner (the
/// WAN RG of a `lan -> wan` flow), not the RG that is now local. The
/// generation fence fires only if a snapshot publish lands after the
/// activation, and the route republish that accompanies an activation runs
/// BEFORE `rg_active` (#16270). Live (loss, per-RG move): fw1 kept
/// fabric-redirecting `172.16.80.200:5211 -> 10.0.61.102` ACKs for >20 s
/// after activating RG2, fw0 dropped them as `ha_inactive`, and fw1's
/// rg_epoch and owner_active_redirect eviction arms both read 0.
///
/// Guards: a fabric arrival is out of scope (the #10314 and owner-active
/// arms own it, and a fabric arrival is never redirected back); an unknown
/// destination owner (rg 0, a routed destination) and a standalone node
/// never fire; a peer-owned destination keeps its redirect.
pub(in crate::afxdp) fn fabric_redirect_destination_now_local(
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    fabric_ingress: bool,
    resolution: ForwardingResolution,
    destination_owner_rg: impl FnOnce() -> i32,
) -> bool {
    if fabric_ingress
        || resolution.disposition != ForwardingDisposition::FabricRedirect
        || ha_state.is_empty()
    {
        return false;
    }
    let dest_rg = destination_owner_rg();
    dest_rg > 0
        && ha_state
            .get(&dest_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
}

/// #18566/#18588 (review seats V M1 and W): fire only when the slow path
/// replaces the redirect with an answer the cache then KEEPS. Otherwise the
/// arm evicts an entry the slow path re-seeds as the same redirect, or
/// re-homes into a ForwardCandidate the next hit evicts again, and the flow
/// takes the slow path on every packet (the #16222 churn class).
///
/// Two conditions, both mirrors of existing decisions:
///
/// - **The re-homed entry survives its next hit.** A ForwardCandidate whose
///   seed-stamp owner is known and not locally active is evicted by
///   `forward_candidate_owner_departed` on every hit. That is the #16222
///   option-B posture: a direct-ingress flow owned by the peer's RG keeps its
///   redirect to the owner, so an inactive stamp owner never fires.
/// - **The slow path re-homes.** For a known connected destination, the owner
///   must be active and the fresh ForwardCandidate or MissingNeighbor must
///   use that destination's connected interface. For an unknown owner
///   (gateway-routed destination, #16524), any local candidate on a
///   non-fabric egress is re-homed. In either case the candidate's own egress
///   RG must be active, as HA enforcement requires. A fresh redirect,
///   HA-inactive candidate, different connected interface (FIB lag), or
///   LocalDelivery (including the self-targeting alias reverse that
///   `alias_reverse_return_resolution` redirects again, #18531) keeps the
///   redirect. The session path's interface-NAT local answer is checked
///   before the FIB lookup so a local SNAT address is not mistaken for
///   MissingNeighbor.
///
/// Evaluated for a direct-ingress FabricRedirect hit; the destination's
/// connected owner and the candidate egress RG are judged separately.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn fabric_redirect_rehome_agrees(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    fabric_ingress: bool,
    cached_owner_rg_id: i32,
    stored: ForwardingResolution,
    flow_key: Option<&crate::session::SessionKey>,
    target_ip: IpAddr,
    install_table: Option<&str>,
    destination_owner_rg: impl FnOnce() -> i32,
    shared_local: &mut Option<ForwardingResolution>,
) -> bool {
    if fabric_ingress || ha_state.is_empty() {
        return false;
    }
    if cached_owner_rg_id > 0
        && !ha_state
            .get(&cached_owner_rg_id)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
    {
        return false;
    }
    if super::interface_nat_local_resolution(forwarding, target_ip, install_table).is_some()
        || crate::afxdp::session_glue::local_resolution_without_install_table(forwarding, target_ip)
            .is_some()
    {
        return false;
    }
    let destination_owner_rg = destination_owner_rg();
    // #19171 fold 1/2: the slow path's rehome keeps a local candidate that a
    // route more specific than the covering connected prefix serves, whatever
    // that prefix's owner; this arm must agree, or a cached redirect would
    // keep sending the flow over the fabric. Gate on `destination_owner_rg > 0`
    // so gateway-routed rehome checks do not pay the connected/route scan.
    let more_specific = destination_owner_rg > 0
        && more_specific_route_than_connected(forwarding, target_ip, install_table);
    if destination_owner_rg > 0
        && !more_specific
        && !fabric_redirect_destination_now_local(
            ha_state,
            now_secs,
            false,
            stored,
            || destination_owner_rg,
        )
    {
        return false;
    }
    let lookup = match (install_table, flow_key) {
        (Some(table), Some(key)) => super::lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
            forwarding,
            dynamic_neighbors,
            target_ip,
            key,
            table,
        ),
        (Some(table), None) => super::lookup_forwarding_resolution_in_table_with_dynamic(
            forwarding,
            dynamic_neighbors,
            target_ip,
            Some(table),
        ),
        (None, Some(key)) => super::lookup_forwarding_resolution_with_dynamic_for_flow(
            forwarding,
            dynamic_neighbors,
            target_ip,
            key,
        ),
        (None, None) => lookup_forwarding_resolution_with_dynamic(forwarding, dynamic_neighbors, target_ip),
    };
    let candidate = enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, lookup.resolution);
    *shared_local = Some(candidate);
    let candidate_is_local = matches!(
        candidate.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) && candidate.egress_ifindex > 0
        && !ingress_is_fabric(forwarding, candidate.egress_ifindex);
    let candidate_egress_rg = owner_rg_for_resolution(forwarding, candidate);
    let candidate_egress_is_active = candidate_egress_rg > 0
        && ha_state
            .get(&candidate_egress_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs));
    // #19171 Stage B: peer-owned connected rows stay in transit, so the fresh
    // FIB lookup above already selects the destination's connected interface
    // (or a more-specific route), matching `rehome_or_retain_fabric_redirect`
    // without a redundant `connected_ifindex_for_target_in_table` scan.
    candidate_is_local && candidate_egress_is_active
}

/// #16217 (Wire18, B2): re-validate a fabric-established (adopted) mark
/// against the RG ownership in the HA snapshot the caller judges with.
/// The mark was stamped when the adoption gate proved (for the exact
/// tuple) that this node owns the egress RG post-takeover; that proof is
/// what the exemption stands on, so the exemption may only be honoured
/// while the judged snapshot still shows this node owning that RG.
///
/// Temporal contract: the adopting worker's snapshot LAGS the gate --
/// at the adoption instant it still reads the egress RG inactive (that
/// lag is exactly why the adoption resolve needed `fabric_adopted =
/// true`), so a bare `revalidate(...) == false` in that instant does
/// NOT by itself lapse the adoption: the gate's proof, not the
/// lagging snapshot's, is the ownership evidence for the adoption
/// window. The lapse is enforced on the DEPARTURE side, judged on
/// the same live snapshot the hit revalidation uses:
///   * hit stage -- the mark suppresses only the lagging-snapshot
///     `EnforceChanged` demotion; the departure arm is checked
///     BEFORE enforce, so once departure holds (snapshot caught up
///     to a failback, or the egress row vanished) the departed arm
///     supersedes the entry whatever the validator would otherwise
///     spell it and the flow re-resolves toward FabricRedirect.
///   * session-hit site -- the marked-row context qualifies only on
///     fabric-link ingress (the adoption site's own arrival
///     identity); positive non-ownership is enforced at the gate
///     and at the cache hit above, and once the flow re-resolves
///     after failback under a caught-up snapshot it runs unadopted
///     (HA-demote + fabric conversion).
/// Invariant: stale-window demotion -> exemption; genuine departure
/// -> conversion. There is no post-window snapshot in which a
/// departed egress keeps the exemption.
///
/// Returns `true` (proof holds) for a marked entry whose egress RG is
/// forwarding-active in the judged snapshot, and for a marked
/// `FabricRedirect` (no local egress RG to depart — the redirect arms
/// judge it). Returns `false` for unmarked entries, for a marked
/// candidate whose egress RG is departed in the judged snapshot, and
/// for an unknown egress RG (0 — adoption proved ownership of a NAMED
/// RG; an entry that no longer names one cannot keep the proof).
/// NOTE (fold B6): the packet-path callers (poll session-hit marked
/// arm, flow-cache hit arm) judge via
/// `revalidate_fabric_established_fresh` against the authoritative
/// fresh RG set; this snapshot form remains for unit fixtures and
/// non-packet judges.
pub(in crate::afxdp) fn revalidate_fabric_established(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    fabric_established: bool,
    resolution: ForwardingResolution,
) -> bool {
    if !fabric_established {
        return false;
    }
    if resolution.disposition == ForwardingDisposition::FabricRedirect {
        return true;
    }
    let egress_rg = owner_rg_for_resolution(forwarding, resolution);
    egress_rg > 0
        && ha_state
            .get(&egress_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
}

/// #16217 (fold B6): fresh-set twin of `revalidate_fabric_established`.
/// The adoption gate proves ownership against the AUTHORITATIVE
/// `forwarding_active_rgs` set freshly loaded from the coordinator
/// `rg_runtime` ArcSwap for THIS packet (worker loop construction),
/// NOT the worker's cached per-tick `ha_state` snapshot, which lags
/// RG activation by up to a tick. A mark judged only against that
/// lagging snapshot can be honoured on a node whose fresh set already
/// excludes the egress RG (or refused on the true owner). The marked
/// session-hit arm and the flow-cache hit arm therefore judge the
/// mark against the fresh set: `true` only for a marked entry naming
/// a known egress RG (>0) present in the fresh set; `FabricRedirect`
/// keeps the redirect-arm exemption (no local egress to depart);
/// unknown RG (0) and unmarked entries never qualify.
pub(in crate::afxdp) fn revalidate_fabric_established_fresh(
    forwarding: &ForwardingState,
    forwarding_active_rgs: &ForwardingActiveRgs,
    fabric_established: bool,
    resolution: ForwardingResolution,
) -> bool {
    if !fabric_established {
        return false;
    }
    if resolution.disposition == ForwardingDisposition::FabricRedirect {
        return true;
    }
    let egress_rg = owner_rg_for_resolution(forwarding, resolution);
    egress_rg > 0 && forwarding_active_rgs.contains(&egress_rg)
}

pub(in crate::afxdp) fn finalize_new_flow_ha_resolution(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: ForwardingResolution,
    // `fabric_ingress` retains the validated stamp/overlay semantic used by
    // the existing HA resolution behavior. `fabric_link_ingress` is the
    // physical parent-or-overlay arrival semantic used only by anti-loop
    // redirect suppression.
    fabric_ingress: bool,
    fabric_link_ingress: bool,
    ingress_ifindex: i32,
    ingress_zone: u32,
    ha_startup_grace_until_secs: u64,
) -> ForwardingResolution {
    let enforced = super::session_glue::enforce_session_ha_resolution(
        forwarding,
        ha_state,
        now_secs,
        resolution,
        ingress_ifindex,
        ha_startup_grace_until_secs,
    );
    if fabric_ingress && enforced.disposition == ForwardingDisposition::HAInactive {
        // Preserve the long-standing plain/endpoint-owner fabric-ingress
        // exception, but do not turn the new outer-egress-RG failure back into
        // a forward. The endpoint RG is already active in this case, so
        // HAInactive came from the tunnel's outer egress gate.
        let endpoint_rg_id = owner_rg_for_resolution(forwarding, resolution);
        if resolution.tunnel_endpoint_id != 0
            && endpoint_rg_id > 0
            && ha_state
                .get(&endpoint_rg_id)
                .is_some_and(|group| group.is_forwarding_active(now_secs))
        {
            return enforced;
        }
        return resolution;
    }
    super::session_glue::redirect_session_via_fabric_if_needed(
        forwarding,
        enforced,
        fabric_link_ingress,
        ingress_zone,
    )
}

pub(in crate::afxdp) fn demoted_owner_rgs(
    previous: &BTreeMap<i32, HAGroupRuntime>,
    current: &BTreeMap<i32, HAGroupRuntime>,
) -> Vec<i32> {
    previous
        .iter()
        .filter_map(|(rg_id, old)| {
            let became_inactive = match current.get(rg_id) {
                Some(new) => old.active && !new.active,
                None => old.active,
            };
            became_inactive.then_some(*rg_id)
        })
        .collect()
}

pub(in crate::afxdp) fn activated_owner_rgs(
    previous: &BTreeMap<i32, HAGroupRuntime>,
    current: &BTreeMap<i32, HAGroupRuntime>,
) -> Vec<i32> {
    current
        .iter()
        .filter_map(|(rg_id, new)| {
            let became_active = match previous.get(rg_id) {
                Some(old) => !old.active && new.active,
                None => new.active,
            };
            became_active.then_some(*rg_id)
        })
        .collect()
}
