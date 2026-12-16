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
    if plan.redundancy_group > 0 && !batch_ha.is_forwarding_active(plan.redundancy_group, now_secs)
    {
        scratch.scratch_recycle.push(desc.addr);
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
    ) {
        LbEgressOutcome::Ready {
            tx_ifindex,
            dst_mac,
            src_mac,
            tx_vlan_id,
            mtu,
            resolution,
            ..
        } => (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, resolution),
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
    if let Err(err) = rw_res {
        redirect_pool::recycle(wire);
        handle_lb_packet_error(
            err,
            false,
            if plan.mode == LbMode::DsrEncap { 20 } else { 0 },
            scratch,
            binding_index,
            desc,
            packet_frame,
            meta,
            flow,
            now_secs,
            counters,
            worker_ctx,
        );
        return true;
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
    if plan.redundancy_group > 0 && !batch_ha.is_forwarding_active(plan.redundancy_group, now_secs)
    {
        scratch.scratch_recycle.push(desc.addr);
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
    ) {
        LbEgressOutcome::Ready {
            tx_ifindex,
            dst_mac,
            src_mac,
            tx_vlan_id,
            mtu,
            resolution,
            ..
        } => (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, resolution),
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
    if let Err(err) = rw_res {
        redirect_pool::recycle(wire);
        handle_lb_packet_error(
            err,
            true,
            if plan.mode == LbMode::DsrEncap { 40 } else { 0 },
            scratch,
            binding_index,
            desc,
            packet_frame,
            meta,
            flow,
            now_secs,
            counters,
            worker_ctx,
        );
        return true;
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
        worker_ctx,
    );
    true
}
