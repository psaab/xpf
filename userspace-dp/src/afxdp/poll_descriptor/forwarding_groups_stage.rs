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

/// Resolves egress for a selected forwarding-group member (#19646).
///
/// - When `egress_ifindex > 0`, resolution is strictly constrained to that
///   logical egress interface (both for interface-only members targeting
///   `dst_ip` and for next-hop+interface members targeting `fg_nh`), including
///   native tunnel endpoints and unresolved-neighbor `MissingNeighbor` output.
/// - When only `next_hop` is configured (`egress_ifindex <= 0`), resolves the
///   gateway through the dynamic FIB.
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
    if egress_ifindex > 0 {
        if let Some(&tunnel_endpoint_id) =
            forwarding.tunnel_endpoint_by_ifindex.get(&egress_ifindex)
        {
            return enforce_ha_resolution_snapshot(
                forwarding,
                ha_state,
                now_secs,
                resolve_tunnel_forwarding_resolution(
                    forwarding,
                    Some(dynamic_neighbors),
                    tunnel_endpoint_id,
                    0,
                ),
            );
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
        return enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, resolution);
    }

    if let Some(fg_nh) = next_hop {
        return enforce_ha_resolution_snapshot(
            forwarding,
            ha_state,
            now_secs,
            lookup_forwarding_resolution_with_dynamic(forwarding, dynamic_neighbors, fg_nh)
                .resolution,
        );
    }

    no_route_resolution(Some(dst_ip))
}

/// Evaluates intent-based forwarding groups on a transit session-miss FIB
/// resolution using the resolved `logical_ingress_ifindex` (#19647), enforcing
/// explicit member egress resolution (#19646), and passing the real static/DPI
/// `app_id` and `app_final` flag (#19645). Returns both the miss disposition
/// and the pinned `FwdDecision` for session/TX accounting (#19648) and
/// late-binding DPI re-walk (#19645).
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19645/#19646/#19647: poll_descriptor forwarding-groups miss stage signature"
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
            *resolution = resolve_member_egress(
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                egress_ifindex,
                next_hop,
                effective_resolution_target,
            );
            (ForwardingGroupMissOutcome::Continue, out.decision)
        }
        ForwardingVerdict::Fib => (ForwardingGroupMissOutcome::Continue, out.decision),
    }
}

/// Runs the one-shot late-binding DPI forwarding-group re-walk once L7 DPI
/// classification finalizes on an established flow (#19645).
///
/// Only re-steers when an application-specific term matches `dpi_app_id` and
/// selects a different member/verdict; otherwise keeps the standing decision
/// and marks `APP_BOUND = true` so subsequent packets skip re-walking.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19645: poll_descriptor forwarding-groups late-DPI rewalk stage signature"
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
    match out.verdict {
        ForwardingVerdict::Drop => ForwardingGroupRewalkOutcome::Drop(out.decision),
        ForwardingVerdict::Member {
            egress_ifindex,
            next_hop,
            ..
        } => {
            let resolution = resolve_member_egress(
                forwarding,
                ha_state,
                dynamic_neighbors,
                now_secs,
                egress_ifindex,
                next_hop,
                effective_resolution_target,
            );
            ForwardingGroupRewalkOutcome::Resteered {
                decision: out.decision,
                resolution,
            }
        }
        ForwardingVerdict::Fib => {
            let resolution = enforce_ha_resolution_snapshot(
                forwarding,
                ha_state,
                now_secs,
                lookup_forwarding_resolution_with_dynamic_for_flow(
                    forwarding,
                    dynamic_neighbors,
                    effective_resolution_target,
                    flow,
                )
                .resolution,
            );
            ForwardingGroupRewalkOutcome::Resteered {
                decision: out.decision,
                resolution,
            }
        }
    }
}
