//! Post-screen / pre-session Maglev L4 Load Balancer ingress stage (#19580).
//!
//! Zero cost when 0 VIPs are configured and no DNAT sessions are active:
//! callers gate entry on `lb.has_vips()` (relaxed atomic load).
//!
//! Security, HA, and HPC invariants enforced here:
//! - Never intercepts packets denied by stateless input filters, pending SYN
//!   cookie challenges, IP fragments, martians/loopback/multicast, or held
//!   generation passes.
//! - Runs `evaluate_non_pbr_input_filter` on matched VIP / DNAT-reverse traffic
//!   before mutating any LB state or forwarding.
//! - Enforces VRF / routing-domain isolation for VIP lookup, flow cache, DNAT
//!   reverse store, and FIB resolution (`native_route_table_for_flow_target`).
//! - Checks HA active status, FIB `ForwardingDisposition`, egress RG ownership,
//!   and valid non-zero `src_mac`/`dst_mac` BEFORE mutating flow cache, DNAT
//!   store, or per-backend counters.
//! - Standby RG VIP hits drop cleanly without falling through to local host
//!   delivery (preventing standby TCP RSTs on `lo0` VIPs).
//! - Missing neighbor MAC triggers budgeted neighbor resolution and drops cleanly
//!   (never transmitting frames with ingress or zeroed MACs).
//! - Uses pooled buffers (`redirect_pool`) for zero-alloc warmed-path packet
//!   rewrites, rewrites 802.1Q VLAN tags across all modes, emits ICMP PTB /
//!   Frag-Needed on `MtuExceeded` and ICMP Time Exceeded on `TtlExpired`, and
//!   preserves `PrebuiltTransitIngress::Owned` + `overlap_admissions`.

use super::batch_memo::BatchHaTable;
use super::transit_source_class_drop;
use super::worker::WorkerScratch;
use super::*;
use crate::afxdp::cos::redirect_pool;
use crate::afxdp::neighbor_probe_budget::NeighborProbeBudget;
use crate::afxdp::forwarding::{
    NativeRouteTable, effective_routing_domain_for_flow, native_route_table_for_flow_target,
};
use crate::lb::packet::{
    LbPacketError, copy_frame_with_egress_l2_into, encap_dsr_ipip_v4_into, encap_dsr_ipip_v6_into,
    rewrite_dnat_v4, rewrite_dnat_v6_at, rewrite_dsr_l2, tcp_flags_at, validated_l3_len,
};
use crate::lb::{LbMode, WorkerLbFlowCache};
use std::net::IpAddr;

#[inline]
fn is_martian_lb_addr(ip: IpAddr) -> bool {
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
fn is_nonzero_mac(mac: [u8; 6]) -> bool {
    mac != [0u8; 6]
}

enum LbEgressOutcome {
    Ready {
        tx_ifindex: i32,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        tx_vlan_id: u16,
        mtu: u16,
        resolution: ForwardingResolution,
    },
    MissingNeighbor {
        egress_ifindex: i32,
        next_hop: IpAddr,
    },
    Drop,
}

#[inline]
fn resolve_lb_fib_in_domain(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    routing_domain: u32,
    meta: UserspaceDpMeta,
    fabric_arrival_zone: Option<u32>,
    target: IpAddr,
) -> Option<ForwardingResolution> {
    match native_route_table_for_flow_target(
        forwarding,
        routing_domain,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        fabric_arrival_zone,
        target,
    ) {
        NativeRouteTable::Default => Some(
            lookup_forwarding_resolution_with_dynamic(forwarding, dynamic_neighbors, target)
                .resolution,
        ),
        NativeRouteTable::Table { table, .. } => Some(
            lookup_forwarding_resolution_in_table_with_dynamic(
                forwarding,
                dynamic_neighbors,
                target,
                Some(&table),
            )
            .resolution,
        ),
        NativeRouteTable::Unresolvable { .. } => None,
    }
}

#[inline]
fn resolve_egress_for_lb(
    forwarding: &ForwardingState,
    batch_ha: &BatchHaTable<'_>,
    now_secs: u64,
    res: ForwardingResolution,
    override_ifindex: i32,
    static_backend_mac: Option<[u8; 6]>,
    target_ip: IpAddr,
) -> LbEgressOutcome {
    let valid_static_mac = static_backend_mac.filter(|m| is_nonzero_mac(*m));

    if override_ifindex > 0 {
        let Some(egress) = forwarding.egress.get(&override_ifindex) else {
            return LbEgressOutcome::Drop;
        };
        if egress.redundancy_group > 0
            && !batch_ha.is_forwarding_active(egress.redundancy_group, now_secs)
        {
            return LbEgressOutcome::Drop;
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
        ForwardingDisposition::HAInactive
        | ForwardingDisposition::ClusterTerminalHAInactive
        | ForwardingDisposition::FabricRedirect
        | ForwardingDisposition::NoRoute
        | ForwardingDisposition::DiscardRoute
        | ForwardingDisposition::LocalDelivery
        | _ => return LbEgressOutcome::Drop,
    }

    if let Some(egress) = forwarding.egress.get(&res.egress_ifindex)
        && egress.redundancy_group > 0
        && !batch_ha.is_forwarding_active(egress.redundancy_group, now_secs)
    {
        return LbEgressOutcome::Drop;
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


#[path = "lb_stage_helpers.rs"]
mod helpers;
use helpers::*;

/// Attempt to handle `packet_frame` in the Maglev L4 load balancer.
///
/// Returns `true` if the packet was consumed (forwarded via
/// `scratch.scratch_forwards` or dropped/recycled via `scratch.scratch_recycle`),
/// in which case the caller MUST `continue` the descriptor loop without
/// touching `desc.addr`. Returns `false` to fall through to normal firewall /
/// session / local delivery processing.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn stage_lb_intercept(
    lb_flow_cache: &mut WorkerLbFlowCache,
    scratch: &mut WorkerScratch,
    neigh_probe_budget: &mut NeighborProbeBudget,
    resolver_throttle: &mut FastMap<(i32, IpAddr), u64>,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
    binding_index: usize,
    worker_id: usize,
    desc: XdpDesc,
    raw_frame: &[u8],
    owned_packet_frame: &mut Option<Vec<u8>>,
    overlap_admissions: &mut Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    fabric_arrival_zone: Option<u32>,
    tunnel_outer_filter_accepted: bool,
    now_ns: u64,
    now_secs: u64,
    batch_ha: &BatchHaTable<'_>,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext<'_>,
) -> bool {
    let Some(lb) = worker_ctx.forwarding.lb.as_ref() else {
        return false;
    };
    if !lb.has_vips() {
        return false;
    }

    // Reject martian / loopback / multicast / unspecified addresses before matching.
    if is_martian_lb_addr(flow.src_ip) || is_martian_lb_addr(flow.dst_ip) {
        return false;
    }
    if transit_source_class_drop(
        worker_ctx.forwarding,
        ForwardingDisposition::ForwardCandidate,
        flow.src_ip,
        flow.forward_key.routing_domain,
        meta.into(),
        fabric_arrival_zone,
    ) {
        return false;
    }

    let packet_frame: &[u8] = owned_packet_frame.as_deref().unwrap_or(raw_frame);
    let l3_off = meta.l3_offset as usize;
    let l4_off = meta.l4_offset as usize;
    if l3_off < 14 || packet_frame.len() <= l3_off {
        return false;
    }
    let proto = flow.forward_key.protocol;
    let tcp_flags = tcp_flags_at(packet_frame, l3_off, l4_off, proto);
    let routing_domain = effective_routing_domain_for_flow(
        worker_ctx.forwarding,
        flow.forward_key.routing_domain,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        fabric_arrival_zone,
    );
    let guard = lb.load_table();

    match (flow.src_ip, flow.dst_ip) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            // 1. Forward: client -> VIP (pure read-only plan first)
            if let Some(table) = guard.as_deref()
                && let Some(plan) = lb.plan_forward_v4(
                    table,
                    lb_flow_cache,
                    routing_domain,
                    src_v4,
                    dst_v4,
                    flow.forward_key.src_port,
                    flow.forward_key.dst_port,
                    proto,
                    tcp_flags,
                    now_ns,
                )
            {
                // Stateless input filter enforcement before any state mutation.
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
                // Standby RG drops matched VIP traffic cleanly (never falls through
                // to local host delivery where Linux would send TCP RSTs on lo0).
                if plan.redundancy_group > 0
                    && !batch_ha.is_forwarding_active(plan.redundancy_group, now_secs)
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
                let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, eff_res) =
                    match resolve_egress_for_lb(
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

                // Validate IP-declared length & TTL BEFORE mutating LB state.
                let l3_len = match validated_l3_len(packet_frame, l3_off, false) {
                    Ok(n) => n,
                    Err(err) => {
                        handle_lb_packet_error(
                            err,
                            false,
                            0,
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
                };
                if packet_frame[l3_off + 8] <= 1 {
                    handle_lb_packet_error(
                        LbPacketError::TtlExpired,
                        false,
                        0,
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

                let mut wire = redirect_pool::checkout_with_capacity(UMEM_FRAME_SIZE as usize);
                match plan.mode {
                    LbMode::DsrL2 => {
                        let res_rw = copy_frame_with_egress_l2_into(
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
                        });
                        if let Err(err) = res_rw {
                            redirect_pool::recycle(wire);
                            handle_lb_packet_error(
                                err,
                                false,
                                0,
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
                        if lb
                            .commit_forward_v4(
                                table,
                                lb_flow_cache,
                                &plan,
                                worker_id,
                                crate::lb::DnatHaMeta::default(),
                                tcp_flags,
                                l3_len as u64,
                                now_ns,
                            )
                            .is_none()
                        {
                            redirect_pool::recycle(wire);
                            scratch.scratch_recycle.push(desc.addr);
                            return true;
                        }
                    }
                    LbMode::DsrEncap => {
                        let Some(encap_src) = plan.encap_source else {
                            redirect_pool::recycle(wire);
                            scratch.scratch_recycle.push(desc.addr);
                            return true;
                        };
                        if let Err(err) = encap_dsr_ipip_v4_into(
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
                        ) {
                            redirect_pool::recycle(wire);
                            handle_lb_packet_error(
                                err,
                                false,
                                20,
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
                        if lb
                            .commit_forward_v4(
                                table,
                                lb_flow_cache,
                                &plan,
                                worker_id,
                                crate::lb::DnatHaMeta::default(),
                                tcp_flags,
                                l3_len as u64,
                                now_ns,
                            )
                            .is_none()
                        {
                            redirect_pool::recycle(wire);
                            scratch.scratch_recycle.push(desc.addr);
                            return true;
                        }
                    }
                    LbMode::Dnat => {
                        let new_l3_off = match copy_frame_with_egress_l2_into(
                            &mut wire.buf,
                            packet_frame,
                            l3_off,
                            dst_mac,
                            src_mac,
                            tx_vlan_id,
                            false,
                            UMEM_FRAME_SIZE as usize,
                        ) {
                            Ok((off, _)) => off,
                            Err(err) => {
                                redirect_pool::recycle(wire);
                                handle_lb_packet_error(
                                    err,
                                    false,
                                    0,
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
                        };
                        // Pre-validate IPv4 IHL, TTL > 1, and L4 checksum bounds BEFORE
                        // committing DNAT/flow-cache/counters so truncated or TTL-expired
                        // packets never pollute LB state (#19580).
                        let l4_csum_rel = if proto == crate::lb::PROTO_TCP { 16 } else { 6 };
                        let ihl = wire
                            .buf
                            .get(new_l3_off)
                            .map(|b| ((b & 0x0f) as usize) * 4)
                            .unwrap_or(0);
                        let pre_err = if new_l3_off + 20 > wire.buf.len()
                            || ihl < 20
                            || ihl + l4_csum_rel + 2 > l3_len
                            || new_l3_off + l3_len > wire.buf.len()
                        {
                            Some(LbPacketError::Truncated)
                        } else if wire.buf[new_l3_off + 8] <= 1 {
                            Some(LbPacketError::TtlExpired)
                        } else {
                            None
                        };
                        if let Some(err) = pre_err {
                            redirect_pool::recycle(wire);
                            handle_lb_packet_error(
                                err,
                                false,
                                0,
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
                        let ha_meta = resolve_lb_ha_meta(
                            worker_ctx.forwarding,
                            meta,
                            ingress_zone_override,
                            fabric_arrival_zone,
                            eff_res.egress_ifindex,
                            tx_ifindex,
                        );
                        let Some(committed) = lb.commit_forward_v4(
                            table,
                            lb_flow_cache,
                            &plan,
                            worker_id,
                            ha_meta,
                            tcp_flags,
                            l3_len as u64,
                            now_ns,
                        ) else {
                            counters.cold().nat_alloc_fail += 1;
                            redirect_pool::recycle(wire);
                            scratch.scratch_recycle.push(desc.addr);
                            return true;
                        };
                        if let Some(es) = worker_ctx.event_stream {
                            lb.attach_event_stream_if_unset(es);
                            if let Some(rec) = committed.dnat_record
                                && let Some(delta) = crate::lb::ha_sync::build_dnat_ha_delta_v4(
                                    &plan,
                                    rec,
                                    committed.translated_sport,
                                    ha_meta,
                                    now_ns,
                                )
                            {
                                es.push_delta(&delta, &worker_ctx.forwarding.zone_name_to_id);
                            }
                        }
                        let new_dport = (plan.target_port != 0).then_some(plan.target_port);
                        if let Err(err) = rewrite_dnat_v4(
                            &mut wire.buf,
                            new_l3_off,
                            plan.snat_source,
                            Some(plan.backend_ip),
                            committed.translated_sport,
                            new_dport,
                            true,
                        ) {
                            redirect_pool::recycle(wire);
                            handle_lb_packet_error(
                                err,
                                false,
                                0,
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
                    }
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
                return true;
            }

            // 2. Reverse DNAT: pure read-only peek first so ACL-denied, standby-RG,
            // or malformed FIN/RST packets cannot downgrade an established session.
            if let Some(rev) = lb.peek_reverse_dnat_v4(
                routing_domain,
                src_v4,
                dst_v4,
                flow.forward_key.src_port,
                flow.forward_key.dst_port,
                proto,
                now_ns,
            ) {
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
                if rev.redundancy_group > 0
                    && !batch_ha.is_forwarding_active(rev.redundancy_group, now_secs)
                {
                    scratch.scratch_recycle.push(desc.addr);
                    return true;
                }
                let target_client = rev.orig_client_ip.unwrap_or(dst_v4);
                let Some(res) = resolve_lb_fib_in_domain(
                    worker_ctx.forwarding,
                    worker_ctx.dynamic_neighbors,
                    routing_domain,
                    meta,
                    fabric_arrival_zone,
                    IpAddr::V4(target_client),
                ) else {
                    scratch.scratch_recycle.push(desc.addr);
                    return true;
                };
                let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, eff_res) =
                    match resolve_egress_for_lb(
                        worker_ctx.forwarding,
                        batch_ha,
                        now_secs,
                        res,
                        0,
                        None,
                        IpAddr::V4(target_client),
                    ) {
                        LbEgressOutcome::Ready {
                            tx_ifindex,
                            dst_mac,
                            src_mac,
                            tx_vlan_id,
                            resolution,
                            ..
                        } => (tx_ifindex, dst_mac, src_mac, tx_vlan_id, resolution),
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
                let new_sport = (rev.vip_port != 0).then_some(rev.vip_port);
                let rw = copy_frame_with_egress_l2_into(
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
                    rewrite_dnat_v4(
                        &mut wire.buf,
                        new_l3_off,
                        Some(rev.vip_ip),
                        rev.orig_client_ip,
                        new_sport,
                        rev.orig_client_port,
                        true,
                    )
                });
                if let Err(err) = rw {
                    redirect_pool::recycle(wire);
                    handle_lb_packet_error(
                        err,
                        false,
                        0,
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
                let (_, rev_delta) = lb.advance_reverse_dnat_v4(rev.receipt, tcp_flags, now_ns);
                if let Some(es) = worker_ctx.event_stream {
                    lb.attach_event_stream_if_unset(es);
                    if let Some(delta) = rev_delta {
                        es.push_delta(&delta, &worker_ctx.forwarding.zone_name_to_id);
                    }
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
                return true;
            }
            // 3. Cold-path ICMPv4 Fragmentation Needed addressed to a VIP (#20032).
            if proto == crate::lb::icmp::PROTO_ICMP
                && let Some(table) = guard.as_deref()
                && lb_stage_icmp::try_handle_lb_icmp_v4(
                    lb,
                    table,
                    lb_flow_cache,
                    routing_domain,
                    dst_v4,
                    scratch,
                    neigh_probe_budget,
                    resolver_throttle,
                    tx_pipeline,
                    binding_index,
                    desc,
                    raw_frame,
                    owned_packet_frame,
                    overlap_admissions,
                    meta,
                    flow,
                    ingress_zone_override,
                    fabric_arrival_zone,
                    tunnel_outer_filter_accepted,
                    l3_off,
                    l4_off,
                    now_ns,
                    now_secs,
                    batch_ha,
                    counters,
                    worker_ctx,
                )
            {
                return true;
            }
            false
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            // 1. Forward IPv6: client -> VIP (pure read-only plan first)
            if let Some(table) = guard.as_deref()
                && let Some(plan) = lb.plan_forward_v6(
                    table,
                    lb_flow_cache,
                    routing_domain,
                    src_v6,
                    dst_v6,
                    flow.forward_key.src_port,
                    flow.forward_key.dst_port,
                    proto,
                    tcp_flags,
                    now_ns,
                )
            {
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
                if plan.redundancy_group > 0
                    && !batch_ha.is_forwarding_active(plan.redundancy_group, now_secs)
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
                let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, eff_res) =
                    match resolve_egress_for_lb(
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

                let l3_len = match validated_l3_len(packet_frame, l3_off, true) {
                    Ok(n) => n,
                    Err(err) => {
                        handle_lb_packet_error(
                            err,
                            true,
                            0,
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
                };
                if packet_frame[l3_off + 7] <= 1 {
                    handle_lb_packet_error(
                        LbPacketError::TtlExpired,
                        true,
                        0,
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

                let l4_rel = l4_off.saturating_sub(l3_off);
                let mut wire = redirect_pool::checkout_with_capacity(UMEM_FRAME_SIZE as usize);
                match plan.mode {
                    LbMode::DsrL2 => {
                        let rw = copy_frame_with_egress_l2_into(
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
                        });
                        if let Err(err) = rw {
                            redirect_pool::recycle(wire);
                            handle_lb_packet_error(
                                err,
                                true,
                                0,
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
                        if lb
                            .commit_forward_v6(
                                table,
                                lb_flow_cache,
                                &plan,
                                worker_id,
                                crate::lb::DnatHaMeta::default(),
                                tcp_flags,
                                l3_len as u64,
                                now_ns,
                            )
                            .is_none()
                        {
                            redirect_pool::recycle(wire);
                            scratch.scratch_recycle.push(desc.addr);
                            return true;
                        }
                    }
                    LbMode::DsrEncap => {
                        let Some(encap_src) = plan.encap_source else {
                            redirect_pool::recycle(wire);
                            scratch.scratch_recycle.push(desc.addr);
                            return true;
                        };
                        if let Err(err) = encap_dsr_ipip_v6_into(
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
                        ) {
                            redirect_pool::recycle(wire);
                            handle_lb_packet_error(
                                err,
                                true,
                                40,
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
                        if lb
                            .commit_forward_v6(
                                table,
                                lb_flow_cache,
                                &plan,
                                worker_id,
                                crate::lb::DnatHaMeta::default(),
                                tcp_flags,
                                l3_len as u64,
                                now_ns,
                            )
                            .is_none()
                        {
                            redirect_pool::recycle(wire);
                            scratch.scratch_recycle.push(desc.addr);
                            return true;
                        }
                    }
                    LbMode::Dnat => {
                        let new_l3_off = match copy_frame_with_egress_l2_into(
                            &mut wire.buf,
                            packet_frame,
                            l3_off,
                            dst_mac,
                            src_mac,
                            tx_vlan_id,
                            true,
                            UMEM_FRAME_SIZE as usize,
                        ) {
                            Ok((off, _)) => off,
                            Err(err) => {
                                redirect_pool::recycle(wire);
                                handle_lb_packet_error(
                                    err,
                                    true,
                                    0,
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
                        };
                        let new_l4_off = new_l3_off.saturating_add(l4_rel);
                        // Pre-validate IPv6 Hop Limit > 1 and L4 checksum bounds BEFORE
                        // committing DNAT/flow-cache/counters so truncated or TTL-expired
                        // packets never pollute LB state (#19580).
                        let l4_csum_rel = if proto == crate::lb::PROTO_TCP { 16 } else { 6 };
                        let pre_err = if new_l3_off + 40 > wire.buf.len()
                            || l4_rel < 40
                            || l4_rel + l4_csum_rel + 2 > l3_len
                            || new_l3_off + l3_len > wire.buf.len()
                        {
                            Some(LbPacketError::Truncated)
                        } else if wire.buf[new_l3_off + 7] <= 1 {
                            Some(LbPacketError::TtlExpired)
                        } else {
                            None
                        };
                        if let Some(err) = pre_err {
                            redirect_pool::recycle(wire);
                            handle_lb_packet_error(
                                err,
                                true,
                                0,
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
                        let ha_meta = resolve_lb_ha_meta(
                            worker_ctx.forwarding,
                            meta,
                            ingress_zone_override,
                            fabric_arrival_zone,
                            eff_res.egress_ifindex,
                            tx_ifindex,
                        );
                        let Some(committed) = lb.commit_forward_v6(
                            table,
                            lb_flow_cache,
                            &plan,
                            worker_id,
                            ha_meta,
                            tcp_flags,
                            l3_len as u64,
                            now_ns,
                        ) else {
                            counters.cold().nat_alloc_fail += 1;
                            redirect_pool::recycle(wire);
                            scratch.scratch_recycle.push(desc.addr);
                            return true;
                        };
                        if let Some(es) = worker_ctx.event_stream {
                            lb.attach_event_stream_if_unset(es);
                            if let Some(rec) = committed.dnat_record
                                && let Some(delta) = crate::lb::ha_sync::build_dnat_ha_delta_v6(
                                    &plan,
                                    rec,
                                    committed.translated_sport,
                                    ha_meta,
                                    now_ns,
                                )
                            {
                                es.push_delta(&delta, &worker_ctx.forwarding.zone_name_to_id);
                            }
                        }
                        let new_dport = (plan.target_port != 0).then_some(plan.target_port);
                        if let Err(err) = rewrite_dnat_v6_at(
                            &mut wire.buf,
                            new_l3_off,
                            new_l4_off,
                            proto,
                            plan.snat_source,
                            Some(plan.backend_ip),
                            committed.translated_sport,
                            new_dport,
                            true,
                        ) {
                            redirect_pool::recycle(wire);
                            handle_lb_packet_error(
                                err,
                                true,
                                0,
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
                    }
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
                return true;
            }

            // 2. Reverse DNAT IPv6: pure read-only peek first so ACL-denied,
            // standby-RG, or malformed FIN/RST packets cannot mutate session state.
            if let Some(rev) = lb.peek_reverse_dnat_v6(
                routing_domain,
                src_v6,
                dst_v6,
                flow.forward_key.src_port,
                flow.forward_key.dst_port,
                proto,
                now_ns,
            ) {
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
                if rev.redundancy_group > 0
                    && !batch_ha.is_forwarding_active(rev.redundancy_group, now_secs)
                {
                    scratch.scratch_recycle.push(desc.addr);
                    return true;
                }
                let target_client = rev.orig_client_ip.unwrap_or(dst_v6);
                let Some(res) = resolve_lb_fib_in_domain(
                    worker_ctx.forwarding,
                    worker_ctx.dynamic_neighbors,
                    routing_domain,
                    meta,
                    fabric_arrival_zone,
                    IpAddr::V6(target_client),
                ) else {
                    scratch.scratch_recycle.push(desc.addr);
                    return true;
                };
                let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, eff_res) =
                    match resolve_egress_for_lb(
                        worker_ctx.forwarding,
                        batch_ha,
                        now_secs,
                        res,
                        0,
                        None,
                        IpAddr::V6(target_client),
                    ) {
                        LbEgressOutcome::Ready {
                            tx_ifindex,
                            dst_mac,
                            src_mac,
                            tx_vlan_id,
                            resolution,
                            ..
                        } => (tx_ifindex, dst_mac, src_mac, tx_vlan_id, resolution),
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

                let l4_rel = l4_off.saturating_sub(l3_off);
                let mut wire = redirect_pool::checkout_with_capacity(UMEM_FRAME_SIZE as usize);
                let new_sport = (rev.vip_port != 0).then_some(rev.vip_port);
                let rw = copy_frame_with_egress_l2_into(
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
                    let new_l4_off = new_l3_off.saturating_add(l4_rel);
                    rewrite_dnat_v6_at(
                        &mut wire.buf,
                        new_l3_off,
                        new_l4_off,
                        proto,
                        Some(rev.vip_ip),
                        rev.orig_client_ip,
                        new_sport,
                        rev.orig_client_port,
                        true,
                    )
                });
                if let Err(err) = rw {
                    redirect_pool::recycle(wire);
                    handle_lb_packet_error(
                        err,
                        true,
                        0,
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
                let (_, rev_delta) = lb.advance_reverse_dnat_v6(rev.receipt, tcp_flags, now_ns);
                if let Some(es) = worker_ctx.event_stream {
                    lb.attach_event_stream_if_unset(es);
                    if let Some(delta) = rev_delta {
                        es.push_delta(&delta, &worker_ctx.forwarding.zone_name_to_id);
                    }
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
                return true;
            }
            // 3. Cold-path ICMPv6 Packet Too Big addressed to a VIP (#20032).
            if proto == crate::lb::icmp::PROTO_ICMPV6
                && let Some(table) = guard.as_deref()
                && lb_stage_icmp::try_handle_lb_icmp_v6(
                    lb,
                    table,
                    lb_flow_cache,
                    routing_domain,
                    dst_v6,
                    scratch,
                    neigh_probe_budget,
                    resolver_throttle,
                    tx_pipeline,
                    binding_index,
                    desc,
                    raw_frame,
                    owned_packet_frame,
                    overlap_admissions,
                    meta,
                    flow,
                    ingress_zone_override,
                    fabric_arrival_zone,
                    tunnel_outer_filter_accepted,
                    l3_off,
                    l4_off,
                    now_ns,
                    now_secs,
                    batch_ha,
                    counters,
                    worker_ctx,
                )
            {
                return true;
            }
            false
        }
        _ => false,
    }
}

#[path = "lb_stage_icmp.rs"]
mod lb_stage_icmp;

#[cfg(test)]
#[path = "lb_stage_tests.rs"]
mod tests;
