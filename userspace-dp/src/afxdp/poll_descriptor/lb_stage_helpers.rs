//! Packet error, policy, input/output filter, CoS, MTU, fabric-redirect,
//! neighbor-probe, and TX queue helpers for `lb_stage` (#19580, #19974,
//! #19975, #20033, #20104, #20105, #20172).

use super::super::batch_memo::BatchHaTable;
use super::super::filter::evaluate_non_pbr_input_filter_with_logical;
use super::super::reject_reply;
use super::super::resolver_enqueue::try_enqueue_resolver_with_priority;
use super::super::worker::WorkerScratch;
use super::super::*;
use crate::afxdp::cos::redirect_pool;
use crate::afxdp::forwarding::{
    resolve_fabric_redirect, resolve_zone_encoded_fabric_redirect_by_id,
};
use crate::afxdp::icmp::reject_icmp_reply_suppressed;
use crate::afxdp::icmp_ptb::{
    build_frag_needed_v4_with_phys, build_packet_too_big_v6_with_phys, clamp_next_hop_mtu,
    ptb_reply_suppressed,
};
use crate::afxdp::icmp_ratelimit::{GeneratedErrorReason, allow_generated_error_zoned};
use crate::afxdp::neighbor_probe_budget::{NeighborProbeBudget, try_trigger_budgeted_kernel_probe};
use crate::afxdp::tx::cos_classify::{
    classify_generated_reply_deferred, resolve_cos_tx_selection_at_prenat_with_logical,
};
use crate::afxdp::{PROTO_ICMP, PROTO_ICMPV6};
use crate::lb::DnatHaMeta;
use crate::lb::packet::LbPacketError;
use crate::policy::{PolicyAction, PolicyHitCount, PolicyQuery, evaluate_policy_query};
use std::net::IpAddr;

#[inline]
pub(super) fn is_martian_lb_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast() || v6.is_unspecified(),
    }
}

#[inline]
pub(super) fn is_nonzero_mac(mac: [u8; 6]) -> bool {
    mac != [0u8; 6]
}

pub(super) enum LbEgressOutcome {
    Ready {
        tx_ifindex: i32,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        tx_vlan_id: u16,
        mtu: u16,
        resolution: ForwardingResolution,
    },
    /// #20172: Selected backend/client egress RG is owned by the cluster peer;
    /// redirect the untranslated frame over the fabric link before committing
    /// any node-local LB/DNAT state.
    FabricRedirect { resolution: ForwardingResolution },
    MissingNeighbor {
        egress_ifindex: i32,
        next_hop: IpAddr,
    },
    Drop,
}

/// #20172: Resolve a fabric redirect for a split-RG LB packet whose egress RG
/// is inactive locally. Never ping-pongs packets that already arrived over a
/// fabric link (`already_fabric_ingress == true`).
#[inline]
fn lb_fabric_redirect_outcome(
    forwarding: &ForwardingState,
    ingress_zone_id: u32,
    already_fabric_ingress: bool,
) -> LbEgressOutcome {
    if already_fabric_ingress {
        return LbEgressOutcome::Drop;
    }
    let fab_res = if ingress_zone_id != 0 {
        resolve_zone_encoded_fabric_redirect_by_id(forwarding, ingress_zone_id)
            .or_else(|| resolve_fabric_redirect(forwarding))
    } else {
        resolve_fabric_redirect(forwarding)
    };
    match fab_res {
        Some(resolution) if resolution.tx_ifindex > 0 => LbEgressOutcome::FabricRedirect { resolution },
        _ => LbEgressOutcome::Drop,
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_egress_for_lb(
    forwarding: &ForwardingState,
    batch_ha: &BatchHaTable<'_>,
    now_secs: u64,
    res: ForwardingResolution,
    override_ifindex: i32,
    static_backend_mac: Option<[u8; 6]>,
    target_ip: IpAddr,
    ingress_zone_id: u32,
    already_fabric_ingress: bool,
) -> LbEgressOutcome {
    let valid_static_mac = static_backend_mac.filter(|m| is_nonzero_mac(*m));

    if override_ifindex > 0 {
        let Some(egress) = forwarding.egress.get(&override_ifindex) else {
            return LbEgressOutcome::Drop;
        };
        if egress.redundancy_group > 0
            && !batch_ha.is_forwarding_active(egress.redundancy_group, now_secs)
        {
            return lb_fabric_redirect_outcome(
                forwarding,
                ingress_zone_id,
                already_fabric_ingress,
            );
        }
        let tx_ifindex = resolve_tx_binding_ifindex(forwarding, override_ifindex);
        if tx_ifindex <= 0 || !is_nonzero_mac(egress.src_mac) {
            return LbEgressOutcome::Drop;
        }
        let dst_mac = valid_static_mac.or_else(|| {
            if res.egress_ifindex == override_ifindex {
                res.neighbor_mac.filter(|m| is_nonzero_mac(*m))
            } else {
                None
            }
        });
        let Some(dst_mac) = dst_mac else {
            return LbEgressOutcome::MissingNeighbor {
                egress_ifindex: override_ifindex,
                next_hop: target_ip,
            };
        };
        let route_mtu = if res.egress_ifindex == override_ifindex {
            res.route_mtu
        } else {
            0
        };
        let mtu = combine_mtu(egress.mtu as u32, route_mtu);
        let mut eff_res = res;
        eff_res.disposition = ForwardingDisposition::ForwardCandidate;
        eff_res.egress_ifindex = override_ifindex;
        eff_res.tx_ifindex = tx_ifindex;
        eff_res.tx_vlan_id = egress.vlan_id;
        eff_res.src_mac = Some(egress.src_mac);
        eff_res.neighbor_mac = Some(dst_mac);
        return LbEgressOutcome::Ready {
            tx_ifindex,
            dst_mac,
            src_mac: egress.src_mac,
            tx_vlan_id: egress.vlan_id,
            mtu,
            resolution: eff_res,
        };
    }

    match res.disposition {
        ForwardingDisposition::ForwardCandidate => {}
        ForwardingDisposition::MissingNeighbor => {
            if valid_static_mac.is_none() {
                let nh = res.next_hop.unwrap_or(target_ip);
                return if res.egress_ifindex > 0 {
                    LbEgressOutcome::MissingNeighbor {
                        egress_ifindex: res.egress_ifindex,
                        next_hop: nh,
                    }
                } else {
                    LbEgressOutcome::Drop
                };
            }
        }
        ForwardingDisposition::FabricRedirect => {
            if already_fabric_ingress {
                return LbEgressOutcome::Drop;
            }
            if ingress_zone_id != 0 {
                return lb_fabric_redirect_outcome(
                    forwarding,
                    ingress_zone_id,
                    already_fabric_ingress,
                );
            }
            if res.tx_ifindex <= 0 {
                return LbEgressOutcome::Drop;
            }
            return LbEgressOutcome::FabricRedirect { resolution: res };
        }
        ForwardingDisposition::HAInactive | ForwardingDisposition::ClusterTerminalHAInactive => {
            return lb_fabric_redirect_outcome(
                forwarding,
                ingress_zone_id,
                already_fabric_ingress,
            );
        }
        ForwardingDisposition::NoRoute
        | ForwardingDisposition::DiscardRoute
        | ForwardingDisposition::LocalDelivery
        | _ => return LbEgressOutcome::Drop,
    }

    if let Some(egress) = forwarding.egress.get(&res.egress_ifindex)
        && egress.redundancy_group > 0
        && !batch_ha.is_forwarding_active(egress.redundancy_group, now_secs)
    {
        return lb_fabric_redirect_outcome(forwarding, ingress_zone_id, already_fabric_ingress);
    }

    let tx_ifindex = if res.tx_ifindex > 0 {
        res.tx_ifindex
    } else {
        resolve_tx_binding_ifindex(forwarding, res.egress_ifindex)
    };
    if tx_ifindex <= 0 {
        return LbEgressOutcome::Drop;
    }

    let src_mac = res
        .src_mac
        .or_else(|| forwarding.egress.get(&res.egress_ifindex).map(|e| e.src_mac))
        .filter(|m| is_nonzero_mac(*m));
    let Some(src_mac) = src_mac else {
        return LbEgressOutcome::Drop;
    };

    let dst_mac = valid_static_mac.or_else(|| res.neighbor_mac.filter(|m| is_nonzero_mac(*m)));
    let Some(dst_mac) = dst_mac else {
        let nh = res.next_hop.unwrap_or(target_ip);
        return if res.egress_ifindex > 0 {
            LbEgressOutcome::MissingNeighbor {
                egress_ifindex: res.egress_ifindex,
                next_hop: nh,
            }
        } else {
            LbEgressOutcome::Drop
        };
    };

    let mtu = effective_egress_mtu(forwarding, res);
    let mut eff_res = res;
    eff_res.disposition = ForwardingDisposition::ForwardCandidate;
    eff_res.tx_ifindex = tx_ifindex;
    eff_res.src_mac = Some(src_mac);
    eff_res.neighbor_mac = Some(dst_mac);
    LbEgressOutcome::Ready {
        tx_ifindex,
        dst_mac,
        src_mac,
        tx_vlan_id: res.tx_vlan_id,
        mtu,
        resolution: eff_res,
    }
}

/// Resolve real non-zero ingress/egress zone IDs and logical/TX ifindexes for
/// stateful LB DNAT HA delta replication (#20173) and zone policy (#19974).
#[inline]
pub(super) fn resolve_lb_ha_meta(
    forwarding: &ForwardingState,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    fabric_arrival_zone: Option<u32>,
    egress_ifindex: i32,
    tx_ifindex: i32,
) -> DnatHaMeta {
    let ingress_logical = resolve_ingress_logical_ifindex(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .unwrap_or(meta.ingress_ifindex as i32);
    let ingress_zone = ingress_zone_override
        .or(fabric_arrival_zone)
        .or_else(|| forwarding.ifindex_to_zone_id.get(&ingress_logical).copied())
        .or_else(|| {
            forwarding
                .ifindex_to_zone_id
                .get(&(meta.ingress_ifindex as i32))
                .copied()
        })
        .or_else(|| forwarding.egress.get(&ingress_logical).map(|e| e.zone_id).filter(|&z| z != 0))
        .unwrap_or(0);
    let egress_zone = forwarding
        .ifindex_to_zone_id
        .get(&egress_ifindex)
        .copied()
        .or_else(|| forwarding.ifindex_to_zone_id.get(&tx_ifindex).copied())
        .or_else(|| forwarding.egress.get(&egress_ifindex).map(|e| e.zone_id).filter(|&z| z != 0))
        .unwrap_or(0);
    DnatHaMeta {
        ingress_zone,
        egress_zone,
        ingress_ifindex: ingress_logical,
        ingress_vlan_id: meta.ingress_vlan_id,
        egress_ifindex,
        tx_ifindex,
    }
}

/// #19975: Lazy SYN-cookie screen context passed into `stage_lb_intercept` so
/// 0-VIP configs, non-VIP flows, and cached LB flows pay zero cost.
pub(in crate::afxdp) struct LbSynCookieScreen<'a> {
    pub(in crate::afxdp) screen: &'a mut crate::screen::ScreenState,
    pub(in crate::afxdp) logical_ingress_ifindex: i32,
    pub(in crate::afxdp) ambiguous_zone: Option<u32>,
}

/// #19975: Evaluate SYN-cookie ACK deferral lazily ONLY after a VIP match when
/// `!plan.from_cache && proto == TCP && ACK && !SYN`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn should_defer_lb_syn_cookie_ack(
    syn_cookie_screen: &mut Option<LbSynCookieScreen<'_>>,
    worker_ctx: &WorkerContext<'_>,
    packet_frame: &[u8],
    l4_off: usize,
    proto: u8,
    tcp_flags: u8,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    now_secs: u64,
) -> bool {
    if proto != crate::lb::PROTO_TCP
        || (tcp_flags & crate::tcp_flags::TCP_ACK) == 0
        || (tcp_flags & crate::tcp_flags::TCP_SYN) != 0
    {
        return false;
    }
    let Some(ctx) = syn_cookie_screen.as_mut() else {
        return false;
    };
    if !ctx.screen.has_profiles() {
        return false;
    }
    let tcp_ack = packet_frame
        .get(l4_off + 8..l4_off + 12)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_be_bytes)
        .unwrap_or(0);
    let raw_zone_name = super::super::screen_zone_roles_with_logical(
        worker_ctx,
        ctx.logical_ingress_ifindex,
        ingress_zone_override,
        ctx.ambiguous_zone,
        ctx.screen,
    )
    .raw_zone
    .map(|(_, zone_name)| zone_name);
    raw_zone_name.is_some_and(|zone_name| {
        ctx.screen.is_syn_cookie_ack_candidate(
            zone_name,
            flow.src_ip,
            flow.dst_ip,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
            tcp_flags,
            tcp_ack,
            now_secs,
        )
    })
}

/// #20172: Gate VIP/DNAT `redundancy_group` ownership for split-RG clusters.
/// - When `vip_rg` is active locally (or `<= 0`): returns `None` (proceed).
/// - When `already_fabric_ingress`: bypasses VIP standby drop and lets
///   `resolve_egress_for_lb` enforce that the egress RG is locally active
///   (which drops if inactive, preventing redirect loops).
/// - When `!already_fabric_ingress` and ingress arrived on a distinct
///   locally-active RG: fabric-redirects to the peer owning `vip_rg`.
/// - Otherwise (pure standby RG arrival): drops cleanly.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn lb_vip_rg_gate(
    forwarding: &ForwardingState,
    batch_ha: &BatchHaTable<'_>,
    now_secs: u64,
    vip_rg: i32,
    ingress_ifindex: i32,
    ingress_zone_id: u32,
    already_fabric_ingress: bool,
) -> Option<LbEgressOutcome> {
    if vip_rg <= 0 || batch_ha.is_forwarding_active(vip_rg, now_secs) {
        return None;
    }
    if already_fabric_ingress {
        return None;
    }
    let ingress_rg = forwarding
        .egress
        .get(&ingress_ifindex)
        .map(|e| e.redundancy_group)
        .unwrap_or(0);
    if ingress_rg > 0
        && ingress_rg != vip_rg
        && batch_ha.is_forwarding_active(ingress_rg, now_secs)
    {
        return Some(lb_fabric_redirect_outcome(
            forwarding,
            ingress_zone_id,
            false,
        ));
    }
    Some(LbEgressOutcome::Drop)
}

/// #19974: Policy admission verdict returned by [`enforce_lb_zone_policy`].
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct LbPolicyAdmission {
    pub(super) policy_id: u32,
    pub(super) log_session_init: bool,
    pub(super) log_session_close: bool,
}

/// #19974: Evaluate zone security policy on post-transformation VIP traffic
/// BEFORE committing any LB/DNAT state, backend counters, or TX frames.
/// Blocks default-deny and explicit-deny/reject flows with RT_FLOW policy
/// logging and active reject replies when configured.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn enforce_lb_zone_policy(
    worker_ctx: &WorkerContext<'_>,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
    counters: &mut BatchCounters,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ha_meta: DnatHaMeta,
    policy_dst_ip: IpAddr,
    policy_dst_port: u16,
    nat_for_log: &crate::nat::NatDecision,
    owner_rg_id: i32,
    l3_len: usize,
    is_new_flow: bool,
    now_ns: u64,
) -> Option<LbPolicyAdmission> {
    let query = PolicyQuery {
        from_id: ha_meta.ingress_zone,
        to_id: ha_meta.egress_zone,
        src_ip: flow.src_ip,
        dst_ip: policy_dst_ip,
        protocol: flow.forward_key.protocol,
        src_port: flow.forward_key.src_port,
        dst_port: policy_dst_port,
        packet_icmp: None,
        packet_len: l3_len as u64,
        l4_present: true,
        hit_count: if is_new_flow {
            PolicyHitCount::Count
        } else {
            PolicyHitCount::Never
        },
        egress_resolved: true,
        now_ns,
    };
    let result = evaluate_policy_query(&worker_ctx.forwarding.policy, &query);
    if matches!(result.action, PolicyAction::Permit) {
        return Some(LbPolicyAdmission {
            policy_id: result.policy_id,
            log_session_init: result.log_session_init,
            log_session_close: result.log_session_close,
        });
    }
    let reject_reply_enqueued = if matches!(result.action, PolicyAction::Reject) {
        reject_reply::enqueue_deny_reply(
            tx_pipeline,
            worker_ctx.forwarding,
            worker_ctx.event_stream,
            meta.ingress_ifindex as i32,
            packet_frame,
            meta,
            flow,
            counters,
            true,
        )
    } else {
        false
    };
    counters.cold().policy_denied_packets += 1;
    crate::afxdp::event_emit::emit_policy_deny_event(
        worker_ctx.event_stream,
        flow,
        nat_for_log,
        meta,
        ha_meta.ingress_zone,
        ha_meta.egress_zone,
        owner_rg_id,
        result.policy_id,
        result.action,
        crate::afxdp::event_emit::resolve_policy_deny_app_id(
            &worker_ctx.forwarding.app_catalog,
            flow,
            policy_dst_port,
        ),
        reject_reply_enqueued,
        now_ns,
    );
    None
}

/// #19974: Emit `RT_FLOW_SESSION_CREATE` for a newly admitted LB DSR flow when
/// the admitting security policy requests `then log session-init` (DNAT flows
/// stamp `policy_id`/`log_session_init`/`log_session_close` onto their HA
/// `SessionDelta::Open` so both HA sync and RT_FLOW logging share one delta).
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_lb_dsr_session_create(
    worker_ctx: &WorkerContext<'_>,
    flow: &SessionFlow,
    ha_meta: DnatHaMeta,
    owner_rg_id: i32,
    policy: LbPolicyAdmission,
    resolution: ForwardingResolution,
    now_ns: u64,
) {
    if !policy.log_session_init {
        return;
    }
    let Some(es) = worker_ctx.event_stream else {
        return;
    };
    let delta = crate::session::SessionDelta {
        kind: crate::session::SessionDeltaKind::Open,
        key: flow.forward_key.clone(),
        decision: SessionDecision {
            resolution,
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: crate::session::SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: ha_meta.ingress_zone,
            egress_zone: ha_meta.egress_zone,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: u32::try_from(ha_meta.ingress_ifindex).unwrap_or(0),
            ingress_vlan_id: ha_meta.ingress_vlan_id,
            forward_ingress_vlan_id: None,
            owner_rg_id,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: policy.log_session_init,
            log_session_close: policy.log_session_close,
            policy_id: policy.policy_id,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        origin: crate::session::SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        source_nat_static: None,
        policy_generation: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        created_ns: now_ns,
        last_seen_ns: now_ns,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: 0,
        bulk_resync: false,
        is_admission: true,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        purge_retirement: false,
        pptp_call_ids: 0,
        app_id: 0,
    };
    let app_id = crate::afxdp::event_emit::resolve_flow_app_id_l4(
        &worker_ctx.forwarding.app_catalog,
        flow,
        true,
    );
    let rt_flow_ingress_ifindex = crate::afxdp::session_delta::resolve_rt_flow_ingress_ifindex(
        worker_ctx.forwarding,
        &delta.metadata,
    );
    es.emit_session_create_rt_flow(&delta, app_id, rt_flow_ingress_ifindex);
}

/// #19974: Emit `RT_FLOW_SESSION_CREATE` alongside HA `push_delta` on newly
/// opened LB DNAT sessions when `log_session_init` is enabled on the policy.
#[inline]
pub(super) fn emit_lb_dnat_session_create_rt_flow(
    worker_ctx: &WorkerContext<'_>,
    es: &crate::event_stream::EventStreamWorkerHandle,
    flow: &SessionFlow,
    delta: &crate::session::SessionDelta,
) {
    if delta.kind != crate::session::SessionDeltaKind::Open || !delta.metadata.log_session_init {
        return;
    }
    let app_id = crate::afxdp::event_emit::resolve_flow_app_id_l4(
        &worker_ctx.forwarding.app_catalog,
        flow,
        true,
    );
    let rt_flow_ingress_ifindex = crate::afxdp::session_delta::resolve_rt_flow_ingress_ifindex(
        worker_ctx.forwarding,
        &delta.metadata,
    );
    es.emit_session_create_rt_flow(delta, app_id, rt_flow_ingress_ifindex);
}

/// #20105: Enforce outer egress MTU on DSR-Encap BEFORE zone policy/output-filter
/// evaluation so oversized encap packets emit PTB without double-counting filters.
#[inline]
pub(super) fn check_lb_dsr_encap_mtu(
    l3_len: usize,
    encap_overhead: u16,
    mtu: u16,
) -> Result<(), LbPacketError> {
    let outer_l3_len = l3_len.saturating_add(encap_overhead as usize);
    if outer_l3_len > u16::MAX as usize || (mtu > 0 && outer_l3_len > mtu as usize) {
        return Err(LbPacketError::MtuExceeded {
            needed: outer_l3_len,
            mtu,
        });
    }
    Ok(())
}

/// #20105: Enforce egress MTU on non-encap LB modes (DSR-L2, DNAT forward,
/// DNAT reverse) before committing state or enqueuing a prebuilt frame.
#[inline]
pub(super) fn check_lb_egress_mtu(
    packet_frame: &[u8],
    l3_off: usize,
    l3_len: usize,
    is_v6: bool,
    mtu: u16,
) -> Result<(), LbPacketError> {
    if mtu == 0 || l3_len <= mtu as usize {
        return Ok(());
    }
    if is_v6 {
        return Err(LbPacketError::MtuExceeded {
            needed: l3_len,
            mtu,
        });
    }
    let df = packet_frame
        .get(l3_off + 6)
        .is_some_and(|&b| (b & 0x40) != 0);
    if df {
        return Err(LbPacketError::MtuExceeded {
            needed: l3_len,
            mtu,
        });
    }
    Err(LbPacketError::FrameTooLarge {
        needed: l3_len,
        max: mtu as usize,
    })
}

/// #20033: Resolve egress interface output filter + CoS queue + DSCP rewrite
/// on the post-translation wire tuple BEFORE committing LB state. Returns
/// `None` if dropped by output filter / policer (handling active reject replies
/// and filter log emission).
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_lb_egress_tx_selection(
    worker_ctx: &WorkerContext<'_>,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
    counters: &mut BatchCounters,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_flow: &SessionFlow,
    wire_key: &SessionKey,
    egress_ifindex: i32,
    ingress_logical: i32,
    now_ns: u64,
) -> Option<(Option<u8>, Option<u8>)> {
    let extra = crate::afxdp::frame::term_match_extra_from_frame(packet_frame, meta);
    let cos = resolve_cos_tx_selection_at_prenat_with_logical(
        worker_ctx.forwarding,
        egress_ifindex,
        meta,
        Some(wire_key),
        Some(&ingress_flow.forward_key),
        extra,
        now_ns,
        None,
        None,
        Some(ingress_logical),
    );
    let reject_reply_enqueued = if cos.drop && cos.reject {
        reject_reply::enqueue_filter_reject_reply(
            tx_pipeline,
            worker_ctx.forwarding,
            worker_ctx.event_stream,
            meta.ingress_ifindex as i32,
            packet_frame,
            meta,
            ingress_flow,
            counters,
            cos.reject_message,
        )
    } else {
        false
    };
    if let Some(log_match) = cos.filter_log {
        let ingress_zone_id = worker_ctx
            .forwarding
            .ifindex_to_zone_id
            .get(&ingress_logical)
            .copied()
            .unwrap_or(0);
        let egress_zone_id = worker_ctx
            .forwarding
            .ifindex_to_zone_id
            .get(&egress_ifindex)
            .copied()
            .unwrap_or(0);
        crate::afxdp::event_emit::emit_filter_log_event(
            worker_ctx.event_stream,
            ingress_flow,
            meta,
            ingress_zone_id,
            egress_zone_id,
            log_match.filter_id,
            log_match.term_id,
            log_match.action,
            crate::afxdp::event_emit::FilterLogSource::Output,
            crate::afxdp::event_emit::resolve_flow_app_id_l4(
                &worker_ctx.forwarding.app_catalog,
                ingress_flow,
                true,
            ),
            reject_reply_enqueued,
            now_ns,
        );
    }
    if cos.drop {
        return None;
    }
    Some((cos.queue_id, cos.dscp_rewrite))
}

/// #20172: Enqueue an untranslated split-RG LB packet onto the normal fabric
/// redirect TX path before any node-local LB/DNAT state mutation.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn queue_lb_fabric_redirect(
    scratch: &mut WorkerScratch,
    binding_index: usize,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    fab_res: ForwardingResolution,
    owned_packet_frame: &mut Option<Vec<u8>>,
    overlap_admissions: &mut Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    worker_ctx: &WorkerContext<'_>,
) {
    let target_ifindex = fab_res.tx_ifindex;
    let target_binding_index = worker_ctx.binding_lookup.target_index(
        binding_index,
        worker_ctx.ident.ifindex,
        worker_ctx.ident.queue_id,
        target_ifindex,
    );
    let frame = match owned_packet_frame.take() {
        Some(inner) => PendingForwardFrame::Owned(inner),
        None => PendingForwardFrame::Live,
    };
    scratch.scratch_forwards.push(PendingForwardRequest {
        target_ifindex,
        target_binding_index,
        ingress_queue_id: worker_ctx.ident.queue_id,
        desc,
        frame,
        meta: meta.into(),
        decision: SessionDecision {
            resolution: fab_res,
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        apply_nat_on_fabric: false,
        expected_ports: None,
        flow_key: Some(flow.forward_key.clone()),
        nat64_reverse: None,
        overlap_admissions: overlap_admissions.take(),
        cos_queue_id: None,
        dscp_rewrite: None,
        cos_tx_selection_resolved: false,
    });
}

#[inline]
pub(super) fn trigger_lb_neighbor_probe(
    neigh_probe_budget: &mut NeighborProbeBudget,
    resolver_throttle: &mut FastMap<(i32, IpAddr), u64>,
    worker_ctx: &WorkerContext<'_>,
    egress_ifindex: i32,
    next_hop: IpAddr,
    now_ns: u64,
) {
    let key = (egress_ifindex, next_hop);
    let outcome = try_trigger_budgeted_kernel_probe(
        neigh_probe_budget,
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        key,
        false,
        now_ns,
    );
    if outcome != ProbeAttemptOutcome::BudgetDenied
        && let Some(resolver) = worker_ctx.neighbor_resolver
    {
        let is_priority = worker_ctx.forwarding.is_priority_neighbor_key(&key);
        let _ = try_enqueue_resolver_with_priority(
            resolver,
            resolver_throttle,
            &worker_ctx.forwarding.ifindex_to_name,
            key,
            is_priority,
            now_ns,
        );
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(in crate::afxdp::poll_descriptor) fn enforce_lb_input_filter(
    worker_ctx: &WorkerContext<'_>,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
    counters: &mut BatchCounters,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    tunnel_outer_filter_accepted: bool,
    now_ns: u64,
) -> bool {
    if tunnel_outer_filter_accepted {
        return true;
    }
    let logical_ingress = crate::afxdp::forwarding::resolve_ingress_logical_ifindex_with_frame(
        worker_ctx.forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        packet_frame,
    );
    let eval = evaluate_non_pbr_input_filter_with_logical(
        worker_ctx.forwarding,
        crate::afxdp::frame::term_match_extra_from_frame(packet_frame, meta),
        Some(flow),
        meta,
        logical_ingress,
        ingress_zone_override,
        false,
        crate::filter::InputPolicerMeter::Inline,
        now_ns,
    );
    if eval.policer_drop || !matches!(eval.action, crate::filter::FilterAction::Accept) {
        if matches!(eval.action, crate::filter::FilterAction::Reject(_)) {
            let _ = reject_reply::enqueue_deny_reply(
                tx_pipeline,
                worker_ctx.forwarding,
                worker_ctx.event_stream,
                meta.ingress_ifindex as i32,
                packet_frame,
                meta,
                flow,
                counters,
                true,
            );
        }
        return false;
    }
    true
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn handle_lb_packet_error(
    err: LbPacketError,
    is_v6: bool,
    encap_overhead: u16,
    ingress_zone_id: u32,
    scratch: &mut WorkerScratch,
    binding_index: usize,
    desc: XdpDesc,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    now_ns: u64,
    now_secs: u64,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext<'_>,
) {
    match err {
        LbPacketError::TtlExpired => {
            if let Some(req) = build_local_time_exceeded_request(
                packet_frame,
                desc,
                meta,
                &worker_ctx.ident,
                flow,
                worker_ctx.forwarding,
                worker_ctx.event_stream,
                worker_ctx.dynamic_neighbors,
                worker_ctx.ha_state,
                now_secs,
                counters,
            ) {
                scratch.scratch_forwards.push(req);
                return;
            }
            scratch.scratch_recycle.push(desc.addr);
        }
        LbPacketError::MtuExceeded { mtu, .. } => {
            // #20104: enforce shared RFC 1812/4443 PTB suppression gate
            // (L2 group/broadcast, non-first fragment, invalid src/dst,
            // directed broadcast, inbound ICMP errors) BEFORE building or
            // consuming a rate-limit token.
            if ptb_reply_suppressed(packet_frame, meta, meta.l3_offset as usize, worker_ctx.forwarding)
                || (matches!(meta.protocol, PROTO_ICMP | PROTO_ICMPV6)
                    && packet_frame
                        .get(meta.l4_offset as usize)
                        .is_none_or(|&icmp_type| {
                            reject_icmp_reply_suppressed(meta.protocol, icmp_type)
                        }))
            {
                scratch.scratch_recycle.push(desc.addr);
                return;
            }
            let inner_mtu =
                clamp_next_hop_mtu(mtu.saturating_sub(encap_overhead) as usize, meta.addr_family);
            let ingress_ifindex = resolve_ingress_logical_ifindex(
                worker_ctx.forwarding,
                meta.ingress_ifindex as i32,
                meta.ingress_vlan_id,
            )
            .unwrap_or(meta.ingress_ifindex as i32);
            // #20104: verify TX binding BEFORE taking rate-limit tokens or settling filter effects.
            let target_ifindex = resolve_tx_binding_ifindex(worker_ctx.forwarding, ingress_ifindex);
            if target_ifindex <= 0 {
                scratch.scratch_recycle.push(desc.addr);
                return;
            }
            // #5567 build-before-consume: build reply FIRST before taking a rate-limit token.
            let icmp_frame = if is_v6 {
                build_packet_too_big_v6_with_phys(
                    packet_frame,
                    meta,
                    ingress_ifindex,
                    worker_ctx.ident.ifindex,
                    worker_ctx.forwarding,
                    inner_mtu as u32,
                )
            } else {
                build_frag_needed_v4_with_phys(
                    packet_frame,
                    meta,
                    ingress_ifindex,
                    worker_ctx.ident.ifindex,
                    worker_ctx.forwarding,
                    inner_mtu,
                )
            };
            let Some(reply_bytes) = icmp_frame else {
                crate::afxdp::icmp_ptb::counters::PTB_UNBUILDABLE_TOTAL
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                scratch.scratch_recycle.push(desc.addr);
                return;
            };
            // #20104: classify generated PTB against egress output filter & CoS (deferred).
            let mut reply_verdict = classify_generated_reply_deferred(
                worker_ctx.forwarding,
                ingress_ifindex,
                &reply_bytes,
            );
            if reply_verdict.drop {
                let _ = reply_verdict.settle_deferred_side_effects(now_ns);
                scratch.scratch_recycle.push(desc.addr);
                return;
            }
            // #20104: per-zone + per-source PacketTooBig token-bucket limiter
            // honoring resolved ingress zone precedence (`ingress_ha.ingress_zone`).
            let from_zone_id = if ingress_zone_id != 0 {
                ingress_zone_id
            } else {
                worker_ctx
                    .forwarding
                    .ifindex_to_zone_id
                    .get(&ingress_ifindex)
                    .copied()
                    .unwrap_or(0)
            };
            let ptb_src = (!flow.src_ip.is_unspecified()).then_some(flow.src_ip);
            if !allow_generated_error_zoned(
                worker_ctx.forwarding,
                GeneratedErrorReason::PacketTooBig,
                from_zone_id,
                ptb_src,
            ) {
                scratch.scratch_recycle.push(desc.addr);
                return;
            }
            if reply_verdict.settle_deferred_side_effects(now_ns) {
                scratch.scratch_recycle.push(desc.addr);
                return;
            }
            {
                let target_binding_index = worker_ctx.binding_lookup.target_index(
                    binding_index,
                    worker_ctx.ident.ifindex,
                    worker_ctx.ident.queue_id,
                    target_ifindex,
                );
                let decision = SessionDecision {
                    resolution: ForwardingResolution {
                        disposition: ForwardingDisposition::ForwardCandidate,
                        local_ifindex: 0,
                        egress_ifindex: ingress_ifindex,
                        tx_ifindex: target_ifindex,
                        tunnel_endpoint_id: 0,
                        next_hop: None,
                        neighbor_mac: None,
                        src_mac: None,
                        tx_vlan_id: meta.ingress_vlan_id,
                        source_ifindex: 0,
                        route_mtu: 0,
                        transport_route_mtu: 0,
                        outer_egress_ifindex: 0,
                    },
                    nat: crate::nat::NatDecision::default(),
                    install_table_domain: 0,
                    install_table_check: 0,
                };
                scratch.scratch_forwards.push(PendingForwardRequest {
                    target_ifindex,
                    target_binding_index,
                    ingress_queue_id: worker_ctx.ident.queue_id,
                    desc,
                    frame: PendingForwardFrame::Prebuilt(reply_bytes.into()),
                    meta: meta.into(),
                    decision,
                    apply_nat_on_fabric: false,
                    expected_ports: None,
                    flow_key: None,
                    nat64_reverse: None,
                    overlap_admissions: None,
                    cos_queue_id: reply_verdict.cos_queue_id,
                    dscp_rewrite: reply_verdict.dscp_rewrite,
                    cos_tx_selection_resolved: true,
                });
            }
        }
        LbPacketError::Truncated
        | LbPacketError::Fragmented
        | LbPacketError::UnsupportedProtocol
        | LbPacketError::FrameTooLarge { .. } => {
            scratch.scratch_recycle.push(desc.addr);
        }
    }
}

#[inline]
pub(super) fn combine_mtu(iface_mtu: u32, route_mtu: u32) -> u16 {
    let mtu = match (iface_mtu, route_mtu) {
        (0, r) => r,
        (i, 0) => i,
        (i, r) => i.min(r),
    };
    mtu.min(u16::MAX as u32) as u16
}

pub(super) fn effective_egress_mtu(forwarding: &ForwardingState, res: ForwardingResolution) -> u16 {
    let iface_mtu = forwarding
        .egress
        .get(&res.egress_ifindex)
        .map(|e| e.mtu as u32)
        .unwrap_or(0);
    combine_mtu(iface_mtu, res.route_mtu)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn queue_lb_prebuilt_frame(
    scratch: &mut WorkerScratch,
    binding_index: usize,
    target_ifindex: i32,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    resolution: ForwardingResolution,
    wire_frame: redirect_pool::PooledBuffer,
    ingress_source: PrebuiltTransitIngress,
    overlap_admissions: Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    cos_queue_id: Option<u8>,
    dscp_rewrite: Option<u8>,
    worker_ctx: &WorkerContext<'_>,
) {
    let target_binding_index = worker_ctx.binding_lookup.target_index(
        binding_index,
        worker_ctx.ident.ifindex,
        worker_ctx.ident.queue_id,
        target_ifindex,
    );
    let forward_meta: ForwardPacketMeta = meta.into();
    let decision = SessionDecision {
        resolution,
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    scratch.scratch_forwards.push(PendingForwardRequest {
        target_ifindex,
        target_binding_index,
        ingress_queue_id: worker_ctx.ident.queue_id,
        desc,
        frame: PendingForwardFrame::PrebuiltTransit {
            frame: wire_frame,
            ingress_source,
            ingress_meta: forward_meta,
        },
        meta: forward_meta,
        decision,
        apply_nat_on_fabric: false,
        expected_ports: None,
        flow_key: None,
        nat64_reverse: None,
        overlap_admissions,
        cos_queue_id,
        dscp_rewrite,
        cos_tx_selection_resolved: true,
    });
}
