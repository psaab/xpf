use super::*;
use crate::forwarding_groups::policy::ForwardingVerdict;
use crate::forwarding_groups::{FwdDecision, PacketTuple};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ForwardingGroupMissOutcome {
    Continue,
    Drop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ForwardingGroupRewalkOutcome {
    Unchanged(FwdDecision),
    Resteered {
        decision: FwdDecision,
        resolution: ForwardingResolution,
    },
    Drop(FwdDecision),
}

/// Accounts one successfully forwarded packet/frame against the selected
/// forwarding-group member's worker-sharded counters (#19648).
///
/// Called ONLY after all ingress, policy, neighbor, output-filter, and CoS
/// policer checks have admitted the frame to TX, on session miss, session hit,
/// and flow-cache hit paths.
#[inline]
pub(super) fn account_forwarding_group_tx(
    forwarding: &ForwardingState,
    worker_idx: usize,
    decision: FwdDecision,
    pkt_bytes: u64,
) {
    if let Some(member_id) = decision.member_id() {
        forwarding
            .forwarding_groups
            .record_member_forwarded(worker_idx, member_id, pkt_bytes);
    }
}

/// Flow-cache-hit fast-path wrapper around [`account_forwarding_group_tx`]:
/// gates on `!recycle_now && !is_reverse && cached_decision != 0 &&
/// forwarding_groups.is_configured()` and shards by `worker_ctx.ident.worker_id`
/// with zero HashMap lookup (#19648).
#[inline(always)]
pub(super) fn account_forwarding_group_cache_hit_tx(
    worker_ctx: &WorkerContext,
    recycle_now: bool,
    is_reverse: bool,
    cached_decision: u16,
    meta_pkt_len: u64,
    desc_len: u64,
) {
    if !recycle_now
        && !is_reverse
        && cached_decision != 0
        && worker_ctx.forwarding.forwarding_groups.is_configured()
    {
        let fg_fwd_bytes = if meta_pkt_len > 0 {
            meta_pkt_len
        } else {
            desc_len
        };
        account_forwarding_group_tx(
            worker_ctx.forwarding,
            worker_ctx.ident.worker_id as usize,
            FwdDecision(cached_decision),
            fg_fwd_bytes,
        );
    }
}

/// Resolves egress for a selected forwarding-group member (#19646 / #20084).
///
/// - When `egress_ifindex > 0`, resolution is strictly constrained to that
///   logical egress interface (both for interface-only members targeting
///   `dst_ip` and for next-hop+interface members targeting `fg_nh`), including
///   native tunnel endpoints and unresolved-neighbor `MissingNeighbor` output.
/// - When only `next_hop` is configured (`egress_ifindex <= 0`), resolves the
///   gateway in `route_table_override` when scoped to a routing instance (never
///   falling through to `inet.0`), else through the main dynamic FIB.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19646/#20084: table-scoped forwarding-group member egress resolver"
)]
pub(in crate::afxdp) fn resolve_member_egress_in_table(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    egress_ifindex: i32,
    next_hop: Option<IpAddr>,
    dst_ip: IpAddr,
    flow_key: Option<&SessionKey>,
    route_table_override: Option<&str>,
    enforce_ha: bool,
) -> ForwardingResolution {
    let maybe_ha = |res: ForwardingResolution| {
        if enforce_ha {
            enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, res)
        } else {
            res
        }
    };
    if egress_ifindex > 0 {
        if let Some(&tunnel_endpoint_id) =
            forwarding.tunnel_endpoint_by_ifindex.get(&egress_ifindex)
        {
            return maybe_ha(resolve_tunnel_forwarding_resolution(
                forwarding,
                Some(dynamic_neighbors),
                tunnel_endpoint_id,
                0,
            ));
        }
        let target = next_hop.unwrap_or(dst_ip);
        if !forwarding.egress.contains_key(&egress_ifindex) {
            return no_route_resolution(Some(target));
        }
        let neighbor =
            lookup_neighbor_entry(forwarding, Some(dynamic_neighbors), egress_ifindex, target);
        let mut resolution = ForwardingResolution {
            disposition: if neighbor.is_some() {
                ForwardingDisposition::ForwardCandidate
            } else {
                ForwardingDisposition::MissingNeighbor
            },
            local_ifindex: 0,
            egress_ifindex,
            tx_ifindex: egress_ifindex,
            tunnel_endpoint_id: 0,
            next_hop: Some(target),
            neighbor_mac: neighbor.map(|entry| entry.mac),
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        };
        populate_egress_resolution(forwarding, egress_ifindex, &mut resolution);
        return maybe_ha(resolution);
    }

    if let Some(fg_nh) = next_hop {
        let raw = if let Some(table_name) = route_table_override {
            let synth_key;
            let fk = match flow_key {
                Some(k) => k,
                None => {
                    synth_key = SessionKey {
                        addr_family: if fg_nh.is_ipv6() {
                            libc::AF_INET6 as u8
                        } else {
                            libc::AF_INET as u8
                        },
                        protocol: 0,
                        src_ip: fg_nh,
                        dst_ip: fg_nh,
                        src_port: 0,
                        dst_port: 0,
                        discriminator: Default::default(),
                        routing_domain: 0,
                    };
                    &synth_key
                }
            };
            lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                forwarding,
                dynamic_neighbors,
                fg_nh,
                fk,
                table_name,
            )
            .resolution
        } else {
            lookup_forwarding_resolution_with_dynamic(forwarding, dynamic_neighbors, fg_nh)
                .resolution
        };
        return maybe_ha(raw);
    }

    no_route_resolution(Some(dst_ip))
}

#[cfg(test)]
#[inline]
pub(super) fn resolve_member_egress(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    egress_ifindex: i32,
    next_hop: Option<IpAddr>,
    dst_ip: IpAddr,
) -> ForwardingResolution {
    resolve_member_egress_in_table(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        egress_ifindex,
        next_hop,
        dst_ip,
        None,
        None,
        true,
    )
}

/// Evaluates intent-based forwarding groups on a transit session-miss FIB
/// resolution using the resolved `logical_ingress_ifindex` (#19647), enforcing
/// explicit member egress resolution (#19646) and routing-instance table scope
/// (#20084), and passing the real static/DPI `app_id` and `app_final` flag
/// (#19645).
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19645/#19646/#19647/#20084: poll_descriptor forwarding-groups miss stage signature"
)]
pub(super) fn apply_forwarding_groups_on_miss_in_table(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    logical_ingress_ifindex: i32,
    flow: &SessionKey,
    effective_resolution_target: IpAddr,
    protocol: u8,
    app_id: u32,
    app_final: bool,
    pkt_bytes: u64,
    route_table_override: Option<&str>,
    resolution: &mut ForwardingResolution,
) -> (ForwardingGroupMissOutcome, FwdDecision) {
    if !forwarding.forwarding_groups.is_configured() {
        return (ForwardingGroupMissOutcome::Continue, FwdDecision::UNDECIDED);
    }
    let fg_pkt = PacketTuple {
        ingress_ifindex: logical_ingress_ifindex,
        src_ip: flow.src_ip,
        dst_ip: effective_resolution_target,
        proto: protocol,
        src_port: flow.src_port,
        dst_port: flow.dst_port,
        app_id,
    };
    let Some(out) = forwarding.forwarding_groups.evaluate_packet(
        &fg_pkt,
        pkt_bytes,
        FwdDecision::UNDECIDED,
        app_final,
    ) else {
        return (ForwardingGroupMissOutcome::Continue, FwdDecision::UNDECIDED);
    };
    match out.verdict {
        ForwardingVerdict::Drop => (ForwardingGroupMissOutcome::Drop, out.decision),
        ForwardingVerdict::Member {
            egress_ifindex,
            next_hop,
            ..
        } => {
            *resolution = resolve_member_egress_in_table(
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                egress_ifindex,
                next_hop,
                effective_resolution_target,
                Some(flow),
                route_table_override,
                true,
            );
            (ForwardingGroupMissOutcome::Continue, out.decision)
        }
        ForwardingVerdict::Fib => (ForwardingGroupMissOutcome::Continue, out.decision),
    }
}

#[cfg(test)]
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19645/#19646/#19647: test wrapper preserving original miss-stage signature"
)]
pub(super) fn apply_forwarding_groups_on_miss(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    logical_ingress_ifindex: i32,
    flow: &SessionKey,
    effective_resolution_target: IpAddr,
    protocol: u8,
    app_id: u32,
    app_final: bool,
    pkt_bytes: u64,
    resolution: &mut ForwardingResolution,
) -> (ForwardingGroupMissOutcome, FwdDecision) {
    apply_forwarding_groups_on_miss_in_table(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        logical_ingress_ifindex,
        flow,
        effective_resolution_target,
        protocol,
        app_id,
        app_final,
        pkt_bytes,
        None,
        resolution,
    )
}

#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19645/#19984/#20084: shared forwarding-group verdict -> resolution converter"
)]
fn resolve_rewalk_outcome(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    flow: &SessionKey,
    effective_resolution_target: IpAddr,
    decision_opt: Option<SessionDecision>,
    out: crate::forwarding_groups::EvalOutcome,
) -> ForwardingGroupRewalkOutcome {
    let install_table = decision_opt.map(|dec| {
        crate::afxdp::session_glue::resolve_install_table_for_session(
            forwarding,
            dec,
            effective_resolution_target,
        )
    });
    let table_name = match install_table {
        Some(crate::afxdp::session_glue::InstallTable::Table(name)) => Some(name),
        Some(crate::afxdp::session_glue::InstallTable::Unresolvable) => {
            return ForwardingGroupRewalkOutcome::Resteered {
                decision: out.decision,
                resolution: crate::afxdp::table_unavailable_resolution(),
            };
        }
        Some(crate::afxdp::session_glue::InstallTable::Default) | None => None,
    };
    match out.verdict {
        ForwardingVerdict::Drop => ForwardingGroupRewalkOutcome::Drop(out.decision),
        ForwardingVerdict::Member {
            egress_ifindex,
            next_hop,
            ..
        } => {
            let resolution = resolve_member_egress_in_table(
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                egress_ifindex,
                next_hop,
                effective_resolution_target,
                Some(flow),
                table_name,
                true,
            );
            ForwardingGroupRewalkOutcome::Resteered {
                decision: out.decision,
                resolution,
            }
        }
        ForwardingVerdict::Fib => {
            let raw = match table_name {
                Some(tbl) => lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                    forwarding,
                    dynamic_neighbors,
                    effective_resolution_target,
                    flow,
                    tbl,
                )
                .resolution,
                None => lookup_forwarding_resolution_with_dynamic_for_flow(
                    forwarding,
                    dynamic_neighbors,
                    effective_resolution_target,
                    flow,
                )
                .resolution,
            };
            let resolution = enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, raw);
            ForwardingGroupRewalkOutcome::Resteered {
                decision: out.decision,
                resolution,
            }
        }
    }
}

/// Runs the one-shot late-binding DPI forwarding-group re-walk once L7 DPI
/// classification finalizes on an established flow (#19645 / #20084).
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19645/#20084: table-scoped late-DPI forwarding-group rewalk"
)]
pub(super) fn rewalk_forwarding_groups_on_dpi_final_in_table(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    logical_ingress_ifindex: i32,
    flow: &SessionKey,
    effective_resolution_target: IpAddr,
    protocol: u8,
    dpi_app_id: u32,
    pkt_bytes: u64,
    standing: FwdDecision,
    session_decision: Option<SessionDecision>,
) -> ForwardingGroupRewalkOutcome {
    if standing.is_undecided()
        || standing.app_bound()
        || !forwarding.forwarding_groups.is_configured()
    {
        return ForwardingGroupRewalkOutcome::Unchanged(standing);
    }
    let fg_pkt = PacketTuple {
        ingress_ifindex: logical_ingress_ifindex,
        src_ip: flow.src_ip,
        dst_ip: effective_resolution_target,
        proto: protocol,
        src_port: flow.src_port,
        dst_port: flow.dst_port,
        app_id: dpi_app_id,
    };
    let Some(out) = forwarding
        .forwarding_groups
        .evaluate_packet(&fg_pkt, pkt_bytes, standing, true)
    else {
        return ForwardingGroupRewalkOutcome::Unchanged(standing);
    };
    if out.decision.decision() == standing.decision() {
        return ForwardingGroupRewalkOutcome::Unchanged(out.decision);
    }
    resolve_rewalk_outcome(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        flow,
        effective_resolution_target,
        session_decision,
        out,
    )
}

#[cfg(test)]
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19645: test wrapper preserving original late-DPI rewalk signature"
)]
pub(super) fn rewalk_forwarding_groups_on_dpi_final(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    logical_ingress_ifindex: i32,
    flow: &SessionKey,
    effective_resolution_target: IpAddr,
    protocol: u8,
    dpi_app_id: u32,
    pkt_bytes: u64,
    standing: FwdDecision,
) -> ForwardingGroupRewalkOutcome {
    rewalk_forwarding_groups_on_dpi_final_in_table(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        logical_ingress_ifindex,
        flow,
        effective_resolution_target,
        protocol,
        dpi_app_id,
        pkt_bytes,
        standing,
        None,
    )
}

/// #19984 (N12-F2): re-decide an established flow whose pinned member became
/// disabled, link-down, or BMP-ineligible. Invokes `evaluate_packet` step 3 so
/// `redecided` increments and a live sibling or configured fallback (FIB/Drop)
/// replaces the unusable pin while draining members remain untouched.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19984: established-hit forwarding-group unusable-member re-decision"
)]
pub(super) fn rewalk_forwarding_groups_on_member_unusable(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    logical_ingress_ifindex: i32,
    flow: &SessionKey,
    effective_resolution_target: IpAddr,
    protocol: u8,
    app_id: u32,
    app_final: bool,
    pkt_bytes: u64,
    standing: FwdDecision,
    session_decision: SessionDecision,
) -> ForwardingGroupRewalkOutcome {
    if standing.is_undecided() || !forwarding.forwarding_groups.is_configured() {
        return ForwardingGroupRewalkOutcome::Unchanged(standing);
    }
    let fg_pkt = PacketTuple {
        ingress_ifindex: logical_ingress_ifindex,
        src_ip: flow.src_ip,
        dst_ip: effective_resolution_target,
        proto: protocol,
        src_port: flow.src_port,
        dst_port: flow.dst_port,
        app_id,
    };
    let Some(out) = forwarding
        .forwarding_groups
        .evaluate_packet(&fg_pkt, pkt_bytes, standing, app_final)
    else {
        return ForwardingGroupRewalkOutcome::Unchanged(standing);
    };
    if out.decision.decision() == standing.decision() {
        return ForwardingGroupRewalkOutcome::Unchanged(out.decision);
    }
    resolve_rewalk_outcome(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        flow,
        effective_resolution_target,
        Some(session_decision),
        out,
    )
}

/// #20176 (X09-F6): evaluate local forwarding-group policy for an HA-synced or
/// promoted forward session without trusting peer-local numeric member IDs.
/// Preserves the peer's chosen uplink when a usable member of the local
/// policy-matched group matches `peer_resolution` by next-hop or validated
/// egress ifindex; otherwise selects via local group policy.
#[expect(
    clippy::too_many_arguments,
    reason = "#20176: HA import/promotion forwarding-group pin resolution"
)]
pub(in crate::afxdp) fn resolve_forwarding_group_for_synced_session(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    flow: &SessionFlow,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    peer_resolution: ForwardingResolution,
    enforce_ha: bool,
    synced_app_id: u16,
) -> Option<(FwdDecision, Option<ForwardingResolution>)> {
    if metadata.is_reverse
        || !forwarding.forwarding_groups.is_configured()
        || peer_resolution.disposition == ForwardingDisposition::LocalDelivery
    {
        return None;
    }
    let ingress_ifindex = if metadata.ingress_ifindex > 0
        && forwarding
            .forwarding_groups
            .has_policy_for_ifindex(metadata.ingress_ifindex as i32)
    {
        metadata.ingress_ifindex as i32
    } else {
        forwarding.forwarding_groups.policy_ifindex_for_zone(
            |ifx| forwarding.ifindex_to_zone_id.get(&ifx).copied(),
            metadata.ingress_zone,
        )?
    };
    let target = crate::afxdp::session_glue::resolution_target_for_session(flow, decision);
    let app_id = if synced_app_id != 0 {
        synced_app_id as u32
    } else if !forwarding.has_dpi {
        forwarding.app_catalog.lookup_admitted(
            flow.forward_key.protocol,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
            false,
            None,
        ) as u32
    } else {
        0
    };
    let app_final = synced_app_id != 0 || !forwarding.has_dpi;
    let pkt = PacketTuple {
        ingress_ifindex,
        src_ip: flow.forward_key.src_ip,
        dst_ip: target,
        proto: flow.forward_key.protocol,
        src_port: flow.forward_key.src_port,
        dst_port: flow.forward_key.dst_port,
        app_id,
    };
    let validated_peer_egress = if peer_resolution.egress_ifindex > 0
        && forwarding
            .egress
            .get(&peer_resolution.egress_ifindex)
            .is_some_and(|e| metadata.egress_zone == 0 || e.zone_id == metadata.egress_zone)
    {
        peer_resolution.egress_ifindex
    } else {
        0
    };
    let out = forwarding.forwarding_groups.evaluate_for_ha_import(
        &pkt,
        validated_peer_egress,
        peer_resolution.next_hop,
        app_final,
    )?;
    let table_name = match crate::afxdp::session_glue::resolve_install_table_for_session(
        forwarding, decision, target,
    ) {
        crate::afxdp::session_glue::InstallTable::Table(name) => Some(name),
        crate::afxdp::session_glue::InstallTable::Unresolvable => {
            return Some((out.decision, Some(crate::afxdp::table_unavailable_resolution())));
        }
        crate::afxdp::session_glue::InstallTable::Default => None,
    };
    match out.verdict {
        ForwardingVerdict::Member {
            egress_ifindex,
            next_hop,
            ..
        } => {
            let res = resolve_member_egress_in_table(
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                egress_ifindex,
                next_hop,
                target,
                Some(&flow.forward_key),
                table_name,
                enforce_ha,
            );
            Some((out.decision, Some(res)))
        }
        ForwardingVerdict::Drop => Some((out.decision, Some(no_route_resolution(Some(target))))),
        ForwardingVerdict::Fib => Some((out.decision, None)),
    }
}

/// #19983 / #19984 / #20176: resolve a forward flow's forwarding-group member
/// egress before falling back to ordinary FIB during `forwarding_stale` or
/// `hit_origin.is_peer_synced()` re-resolution (including lazy `#18792` P1
/// promotion and simultaneous `forwarding_stale` + member-down).
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19983/#19984/#20176: forwarding-group hit re-resolution helper"
)]
pub(in crate::afxdp) fn resolve_forwarding_group_for_hit(
    sessions: &crate::session::SessionTable,
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    resolved: &crate::session::SessionLookup,
    resolved_key: &SessionKey,
    hit_origin: crate::session::SessionOrigin,
    flow: &SessionFlow,
    decision: SessionDecision,
    resolution_target: IpAddr,
    forwarding_stale: bool,
) -> Option<ForwardingResolution> {
    if resolved.metadata.is_reverse
        || !forwarding.forwarding_groups.is_configured()
        || decision.resolution.disposition == ForwardingDisposition::LocalDelivery
    {
        return None;
    }
    let local_pin = sessions.fwd_group_decision_for(resolved_key);
    let raw_pin = if local_pin != 0 {
        local_pin
    } else {
        shared_sessions
            .map(|s| s.fwd_group_decision_for_session(resolved_key, resolved.aux.session_id))
            .unwrap_or(0)
    };
    let fg_dec = FwdDecision(raw_pin);
    if let Some((member_egress_ifindex, member_next_hop)) = forwarding
        .forwarding_groups
        .pinned_member_if_usable(fg_dec, resolution_target)
    {
        return Some(
            match crate::afxdp::session_glue::resolve_install_table_for_session(
                forwarding,
                decision,
                resolution_target,
            ) {
                crate::afxdp::session_glue::InstallTable::Unresolvable => {
                    crate::afxdp::table_unavailable_resolution()
                }
                crate::afxdp::session_glue::InstallTable::Table(table_name) => {
                    resolve_member_egress_in_table(
                        forwarding,
                        ha_state,
                        dynamic_neighbors,
                        now_secs,
                        member_egress_ifindex,
                        member_next_hop,
                        resolution_target,
                        Some(&flow.forward_key),
                        Some(table_name),
                        false,
                    )
                }
                crate::afxdp::session_glue::InstallTable::Default => {
                    resolve_member_egress_in_table(
                        forwarding,
                        ha_state,
                        dynamic_neighbors,
                        now_secs,
                        member_egress_ifindex,
                        member_next_hop,
                        resolution_target,
                        Some(&flow.forward_key),
                        None,
                        false,
                    )
                }
            },
        );
    }
    let synced_app_id = {
        let local_app = sessions.dpi_state_for(resolved_key).0;
        if local_app != 0 {
            local_app
        } else {
            shared_sessions
                .map(|s| s.synced_app_id_for_session(resolved_key, resolved.aux.session_id))
                .unwrap_or(0)
        }
    };
    // #19983/#19984: simultaneous `forwarding_stale` + pinned member unusable ->
    // read-only live sibling selection so policy_revalidation sees the live
    // sibling's zone rather than ordinary FIB before #19984 commits the re-walk.
    if forwarding_stale && !fg_dec.is_undecided() {
        return resolve_forwarding_group_for_synced_session(
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_secs,
            flow,
            &resolved.metadata,
            decision,
            no_route_resolution(None),
            false,
            synced_app_id,
        )
        .and_then(|(_, res_opt)| res_opt);
    }
    // #20176: first post-failover packet on eager `UpsertSynced` or lazy
    // `#18792` P1 `shared_sessions` hit -> preserve peer's selected uplink.
    if hit_origin.is_peer_synced() {
        let mut peer_hint = decision.resolution;
        if let Some(peer_ifx) = resolved.metadata.peer_egress_ifindex {
            peer_hint.egress_ifindex = peer_ifx.get();
        }
        return resolve_forwarding_group_for_synced_session(
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_secs,
            flow,
            &resolved.metadata,
            decision,
            peer_hint,
            false,
            synced_app_id,
        )
        .and_then(|(_, res_opt)| res_opt);
    }
    None
}
