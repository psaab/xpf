//! Packet error, input-filter, neighbor-probe, and TX queue helpers for `lb_stage` (#19580).

use super::super::filter::evaluate_non_pbr_input_filter;
use super::super::reject_reply;
use super::super::resolver_enqueue::try_enqueue_resolver_with_priority;
use super::super::worker::WorkerScratch;
use super::super::*;
use crate::afxdp::cos::redirect_pool;
use crate::afxdp::icmp_ptb::{
    build_frag_needed_v4, build_packet_too_big_v6, clamp_next_hop_mtu,
};
use crate::afxdp::neighbor_probe_budget::{NeighborProbeBudget, try_trigger_budgeted_kernel_probe};
use crate::lb::packet::LbPacketError;
use std::net::IpAddr;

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
pub(super) fn enforce_lb_input_filter(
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
    let eval = evaluate_non_pbr_input_filter(
        worker_ctx.forwarding,
        crate::afxdp::frame::term_match_extra_from_frame(packet_frame, meta),
        Some(flow),
        meta,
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
    scratch: &mut WorkerScratch,
    binding_index: usize,
    desc: XdpDesc,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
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
            let inner_mtu =
                clamp_next_hop_mtu(mtu.saturating_sub(encap_overhead) as usize, meta.addr_family);
            let ingress_ifindex = resolve_ingress_logical_ifindex(
                worker_ctx.forwarding,
                meta.ingress_ifindex as i32,
                meta.ingress_vlan_id,
            )
            .unwrap_or(meta.ingress_ifindex as i32);
            let icmp_frame = if is_v6 {
                build_packet_too_big_v6(
                    packet_frame,
                    meta,
                    ingress_ifindex,
                    worker_ctx.forwarding,
                    inner_mtu as u32,
                )
            } else {
                build_frag_needed_v4(
                    packet_frame,
                    meta,
                    ingress_ifindex,
                    worker_ctx.forwarding,
                    inner_mtu,
                )
            };
            if let Some(reply_bytes) = icmp_frame {
                let target_ifindex = resolve_tx_binding_ifindex(worker_ctx.forwarding, ingress_ifindex);
                if target_ifindex > 0 {
                    let target_binding_index = worker_ctx.binding_lookup.target_index(
                        binding_index,
                        worker_ctx.ident.ifindex,
                        worker_ctx.ident.queue_id,
                        target_ifindex,
                    );
                    let forward_meta: ForwardPacketMeta = meta.into();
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
                        meta: forward_meta,
                        decision,
                        apply_nat_on_fabric: false,
                        expected_ports: None,
                        flow_key: None,
                        nat64_reverse: None,
                        overlap_admissions: None,
                        cos_queue_id: None,
                        dscp_rewrite: None,
                        cos_tx_selection_resolved: true,
                    });
                    return;
                }
            }
            scratch.scratch_recycle.push(desc.addr);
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
        cos_queue_id: None,
        dscp_rewrite: None,
        cos_tx_selection_resolved: true,
    });
}
