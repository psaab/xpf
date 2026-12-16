//! Cold-path ICMPv4 Frag-Needed / ICMPv6 PTB delivery hook for `lb_stage` (#20032).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;
use crate::lb::icmp::{rewrite_dnat_icmpv4_error, rewrite_dnat_icmpv6_error};
use crate::lb::{LbEngine, LbTable};

#[allow(clippy::too_many_arguments)]
pub(super) fn try_handle_lb_icmp_v4(
    lb: &LbEngine,
    table: &LbTable,
    lb_flow_cache: &WorkerLbFlowCache,
    routing_domain: u32,
    dst_v4: Ipv4Addr,
    scratch: &mut WorkerScratch,
    neigh_probe_budget: &mut NeighborProbeBudget,
    resolver_throttle: &mut FastMap<(i32, IpAddr), u64>,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
    binding_index: usize,
    desc: XdpDesc,
    raw_frame: &[u8],
    owned_packet_frame: &mut Option<Vec<u8>>,
    overlap_admissions: &mut Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    fabric_arrival_zone: Option<u32>,
    tunnel_outer_filter_accepted: bool,
    l3_off: usize,
    l4_off: usize,
    now_ns: u64,
    now_secs: u64,
    batch_ha: &BatchHaTable<'_>,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext<'_>,
) -> bool {
    let packet_frame: &[u8] = owned_packet_frame.as_deref().unwrap_or(raw_frame);
    let Some(plan) = lb.plan_icmp_error_v4(
        table,
        lb_flow_cache,
        routing_domain,
        dst_v4,
        packet_frame,
        l3_off,
        l4_off,
        now_ns,
    ) else {
        return false;
    };
    if !enforce_lb_input_filter(
        worker_ctx,
        tx_pipeline,
        counters,
        packet_frame,
        meta,
        flow,
        ingress_zone_override,
        tunnel_outer_filter_accepted,
        now_ns,
    ) {
        scratch.scratch_recycle.push(desc.addr);
        return true;
    }
    let ingress_ha = resolve_lb_ha_meta(
        worker_ctx.forwarding,
        meta,
        ingress_zone_override,
        fabric_arrival_zone,
        0,
        0,
    );
    if let Some(gate_out) = lb_vip_rg_gate(
        worker_ctx.forwarding,
        batch_ha,
        now_secs,
        plan.redundancy_group,
        ingress_ha.ingress_ifindex,
        ingress_ha.ingress_zone,
        fabric_arrival_zone.is_some(),
    ) {
        match gate_out {
            LbEgressOutcome::FabricRedirect { resolution } => {
                queue_lb_fabric_redirect(
                    scratch,
                    binding_index,
                    desc,
                    meta,
                    flow,
                    resolution,
                    owned_packet_frame,
                    overlap_admissions,
                    worker_ctx,
                );
            }
            _ => scratch.scratch_recycle.push(desc.addr),
        }
        return true;
    }
    let Some(res) = resolve_lb_fib_in_domain(
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        routing_domain,
        meta,
        fabric_arrival_zone,
        IpAddr::V4(plan.backend_ip),
    ) else {
        scratch.scratch_recycle.push(desc.addr);
        return true;
    };
    let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, eff_res) = match resolve_egress_for_lb(
        worker_ctx.forwarding,
        batch_ha,
        now_secs,
        res,
        plan.egress_ifindex,
        plan.backend_mac,
        IpAddr::V4(plan.backend_ip),
        ingress_ha.ingress_zone,
        fabric_arrival_zone.is_some(),
    ) {
        LbEgressOutcome::Ready {
            tx_ifindex,
            dst_mac,
            src_mac,
            tx_vlan_id,
            mtu,
            resolution,
        } => (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, resolution),
        LbEgressOutcome::FabricRedirect { resolution } => {
            queue_lb_fabric_redirect(
                scratch,
                binding_index,
                desc,
                meta,
                flow,
                resolution,
                owned_packet_frame,
                overlap_admissions,
                worker_ctx,
            );
            return true;
        }
        LbEgressOutcome::MissingNeighbor {
            egress_ifindex,
            next_hop,
        } => {
            trigger_lb_neighbor_probe(
                neigh_probe_budget,
                resolver_throttle,
                worker_ctx,
                egress_ifindex,
                next_hop,
                now_ns,
            );
            scratch.scratch_recycle.push(desc.addr);
            return true;
        }
        LbEgressOutcome::Drop => {
            scratch.scratch_recycle.push(desc.addr);
            return true;
        }
    };

    let mut wire = redirect_pool::checkout_with_capacity(UMEM_FRAME_SIZE as usize);
    let rw_res = match plan.mode {
        LbMode::Dnat => copy_frame_with_egress_l2_into(
            &mut wire.buf,
            packet_frame,
            l3_off,
            dst_mac,
            src_mac,
            tx_vlan_id,
            false,
            UMEM_FRAME_SIZE as usize,
        )
        .and_then(|(new_l3_off, _)| rewrite_dnat_icmpv4_error(&mut wire.buf, new_l3_off, &plan)),
        LbMode::DsrL2 => copy_frame_with_egress_l2_into(
            &mut wire.buf,
            packet_frame,
            l3_off,
            dst_mac,
            src_mac,
            tx_vlan_id,
            false,
            UMEM_FRAME_SIZE as usize,
        )
        .and_then(|(new_l3_off, _)| {
            rewrite_dsr_l2(&mut wire.buf, new_l3_off, dst_mac, src_mac, false)
        }),
        LbMode::DsrEncap => match plan.encap_source {
            Some(encap_src) => encap_dsr_ipip_v4_into(
                &mut wire.buf,
                packet_frame,
                l3_off,
                encap_src,
                plan.backend_ip,
                dst_mac,
                src_mac,
                tx_vlan_id,
                mtu,
                UMEM_FRAME_SIZE as usize,
            ),
            None => {
                redirect_pool::recycle(wire);
                scratch.scratch_recycle.push(desc.addr);
                return true;
            }
        },
    };
    // RFC 1122 s3.2.2 / RFC 4443 s2.4(e): NEVER emit an ICMP error in response
    // to an ICMP error message (recycle & drop cleanly on MTU/TTL/rewrite error, #20032).
    if rw_res.is_err() {
        redirect_pool::recycle(wire);
        scratch.scratch_recycle.push(desc.addr);
        return true;
    }

    let wire_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: flow.forward_key.protocol,
        src_ip: flow.src_ip,
        dst_ip: if plan.mode == LbMode::Dnat {
            IpAddr::V4(plan.backend_ip)
        } else {
            flow.dst_ip
        },
        src_port: flow.forward_key.src_port,
        dst_port: flow.forward_key.dst_port,
        discriminator: flow.forward_key.discriminator,
        routing_domain,
    };
    let Some((cos_queue_id, dscp_rewrite)) = resolve_lb_egress_tx_selection(
        worker_ctx,
        tx_pipeline,
        counters,
        packet_frame,
        meta,
        flow,
        &wire_key,
        eff_res.egress_ifindex,
        ingress_ha.ingress_ifindex,
        now_ns,
    ) else {
        redirect_pool::recycle(wire);
        scratch.scratch_recycle.push(desc.addr);
        return true;
    };
    if let Some(dscp) = dscp_rewrite {
        let _ = crate::afxdp::frame::apply_dscp_rewrite_to_frame(&mut wire.buf, dscp);
    }

    let wire_len = wire.buf.len();
    let pooled = redirect_pool::PooledBuffer::new(wire.buf, wire_len);
    let ingress_source = match owned_packet_frame.take() {
        Some(inner) => PrebuiltTransitIngress::Owned(inner),
        None => PrebuiltTransitIngress::Descriptor,
    };
    queue_lb_prebuilt_frame(
        scratch,
        binding_index,
        tx_ifindex,
        desc,
        meta,
        eff_res,
        pooled,
        ingress_source,
        overlap_admissions.take(),
        cos_queue_id,
        dscp_rewrite,
        worker_ctx,
    );
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn try_handle_lb_icmp_v6(
    lb: &LbEngine,
    table: &LbTable,
    lb_flow_cache: &WorkerLbFlowCache,
    routing_domain: u32,
    dst_v6: Ipv6Addr,
    scratch: &mut WorkerScratch,
    neigh_probe_budget: &mut NeighborProbeBudget,
    resolver_throttle: &mut FastMap<(i32, IpAddr), u64>,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
    binding_index: usize,
    desc: XdpDesc,
    raw_frame: &[u8],
    owned_packet_frame: &mut Option<Vec<u8>>,
    overlap_admissions: &mut Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    fabric_arrival_zone: Option<u32>,
    tunnel_outer_filter_accepted: bool,
    l3_off: usize,
    l4_off: usize,
    now_ns: u64,
    now_secs: u64,
    batch_ha: &BatchHaTable<'_>,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext<'_>,
) -> bool {
    let packet_frame: &[u8] = owned_packet_frame.as_deref().unwrap_or(raw_frame);
    let Some(plan) = lb.plan_icmp_error_v6(
        table,
        lb_flow_cache,
        routing_domain,
        dst_v6,
        packet_frame,
        l3_off,
        l4_off,
        now_ns,
    ) else {
        return false;
    };
    if !enforce_lb_input_filter(
        worker_ctx,
        tx_pipeline,
        counters,
        packet_frame,
        meta,
        flow,
        ingress_zone_override,
        tunnel_outer_filter_accepted,
        now_ns,
    ) {
        scratch.scratch_recycle.push(desc.addr);
        return true;
    }
    let ingress_ha = resolve_lb_ha_meta(
        worker_ctx.forwarding,
        meta,
        ingress_zone_override,
        fabric_arrival_zone,
        0,
        0,
    );
    if let Some(gate_out) = lb_vip_rg_gate(
        worker_ctx.forwarding,
        batch_ha,
        now_secs,
        plan.redundancy_group,
        ingress_ha.ingress_ifindex,
        ingress_ha.ingress_zone,
        fabric_arrival_zone.is_some(),
    ) {
        match gate_out {
            LbEgressOutcome::FabricRedirect { resolution } => {
                queue_lb_fabric_redirect(
                    scratch,
                    binding_index,
                    desc,
                    meta,
                    flow,
                    resolution,
                    owned_packet_frame,
                    overlap_admissions,
                    worker_ctx,
                );
            }
            _ => scratch.scratch_recycle.push(desc.addr),
        }
        return true;
    }
    let Some(res) = resolve_lb_fib_in_domain(
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        routing_domain,
        meta,
        fabric_arrival_zone,
        IpAddr::V6(plan.backend_ip),
    ) else {
        scratch.scratch_recycle.push(desc.addr);
        return true;
    };
    let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, eff_res) = match resolve_egress_for_lb(
        worker_ctx.forwarding,
        batch_ha,
        now_secs,
        res,
        plan.egress_ifindex,
        plan.backend_mac,
        IpAddr::V6(plan.backend_ip),
        ingress_ha.ingress_zone,
        fabric_arrival_zone.is_some(),
    ) {
        LbEgressOutcome::Ready {
            tx_ifindex,
            dst_mac,
            src_mac,
            tx_vlan_id,
            mtu,
            resolution,
        } => (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, resolution),
        LbEgressOutcome::FabricRedirect { resolution } => {
            queue_lb_fabric_redirect(
                scratch,
                binding_index,
                desc,
                meta,
                flow,
                resolution,
                owned_packet_frame,
                overlap_admissions,
                worker_ctx,
            );
            return true;
        }
        LbEgressOutcome::MissingNeighbor {
            egress_ifindex,
            next_hop,
        } => {
            trigger_lb_neighbor_probe(
                neigh_probe_budget,
                resolver_throttle,
                worker_ctx,
                egress_ifindex,
                next_hop,
                now_ns,
            );
            scratch.scratch_recycle.push(desc.addr);
            return true;
        }
        LbEgressOutcome::Drop => {
            scratch.scratch_recycle.push(desc.addr);
            return true;
        }
    };

    let mut wire = redirect_pool::checkout_with_capacity(UMEM_FRAME_SIZE as usize);
    let rw_res = match plan.mode {
        LbMode::Dnat => copy_frame_with_egress_l2_into(
            &mut wire.buf,
            packet_frame,
            l3_off,
            dst_mac,
            src_mac,
            tx_vlan_id,
            true,
            UMEM_FRAME_SIZE as usize,
        )
        .and_then(|(new_l3_off, _)| rewrite_dnat_icmpv6_error(&mut wire.buf, new_l3_off, &plan)),
        LbMode::DsrL2 => copy_frame_with_egress_l2_into(
            &mut wire.buf,
            packet_frame,
            l3_off,
            dst_mac,
            src_mac,
            tx_vlan_id,
            true,
            UMEM_FRAME_SIZE as usize,
        )
        .and_then(|(new_l3_off, _)| {
            rewrite_dsr_l2(&mut wire.buf, new_l3_off, dst_mac, src_mac, true)
        }),
        LbMode::DsrEncap => match plan.encap_source {
            Some(encap_src) => encap_dsr_ipip_v6_into(
                &mut wire.buf,
                packet_frame,
                l3_off,
                encap_src,
                plan.backend_ip,
                dst_mac,
                src_mac,
                tx_vlan_id,
                mtu,
                UMEM_FRAME_SIZE as usize,
            ),
            None => {
                redirect_pool::recycle(wire);
                scratch.scratch_recycle.push(desc.addr);
                return true;
            }
        },
    };
    // RFC 1122 s3.2.2 / RFC 4443 s2.4(e): NEVER emit an ICMPv6 error in response
    // to an ICMPv6 error message (recycle & drop cleanly on MTU/TTL/rewrite error, #20032).
    if rw_res.is_err() {
        redirect_pool::recycle(wire);
        scratch.scratch_recycle.push(desc.addr);
        return true;
    }

    let wire_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: flow.forward_key.protocol,
        src_ip: flow.src_ip,
        dst_ip: if plan.mode == LbMode::Dnat {
            IpAddr::V6(plan.backend_ip)
        } else {
            flow.dst_ip
        },
        src_port: flow.forward_key.src_port,
        dst_port: flow.forward_key.dst_port,
        discriminator: flow.forward_key.discriminator,
        routing_domain,
    };
    let Some((cos_queue_id, dscp_rewrite)) = resolve_lb_egress_tx_selection(
        worker_ctx,
        tx_pipeline,
        counters,
        packet_frame,
        meta,
        flow,
        &wire_key,
        eff_res.egress_ifindex,
        ingress_ha.ingress_ifindex,
        now_ns,
    ) else {
        redirect_pool::recycle(wire);
        scratch.scratch_recycle.push(desc.addr);
        return true;
    };
    if let Some(dscp) = dscp_rewrite {
        let _ = crate::afxdp::frame::apply_dscp_rewrite_to_frame(&mut wire.buf, dscp);
    }

    let wire_len = wire.buf.len();
    let pooled = redirect_pool::PooledBuffer::new(wire.buf, wire_len);
    let ingress_source = match owned_packet_frame.take() {
        Some(inner) => PrebuiltTransitIngress::Owned(inner),
        None => PrebuiltTransitIngress::Descriptor,
    };
    queue_lb_prebuilt_frame(
        scratch,
        binding_index,
        tx_ifindex,
        desc,
        meta,
        eff_res,
        pooled,
        ingress_source,
        overlap_admissions.take(),
        cos_queue_id,
        dscp_rewrite,
        worker_ctx,
    );
    true
}
