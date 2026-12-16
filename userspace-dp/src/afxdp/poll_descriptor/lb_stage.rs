//! Post-screen / pre-session Maglev L4 Load Balancer ingress stage (#19580).
//!
//! Zero cost when 0 VIPs are configured and no DNAT sessions are active:
//! callers gate entry on `lb.has_vips()` (relaxed atomic load).
//!
//! Security, HA, and HPC invariants enforced here:
//! - Never intercepts packets denied by stateless input filters, pending SYN
//!   cookie challenges, unestablished returning SYN-cookie ACKs (#19975),
//!   IP fragments, martians/loopback/multicast, or held generation passes.
//! - Runs `evaluate_non_pbr_input_filter` on matched VIP / DNAT-reverse traffic
//!   before mutating any LB state or forwarding.
//! - Enforces zone security-policy evaluation + RT_FLOW logging on forward VIP
//!   traffic before committing LB/DNAT state (#19974).
//! - Enforces VRF / routing-domain isolation for VIP lookup, flow cache, DNAT
//!   reverse store, and FIB resolution (`native_route_table_for_flow_target`).
//! - Checks HA active status, FIB `ForwardingDisposition`, egress RG ownership
//!   (with split-RG fabric redirect before node-local commit, #20172), and valid
//!   non-zero `src_mac`/`dst_mac` BEFORE mutating LB state.
//! - Checks egress MTU across ALL LB modes and directions (#20105) with shared
//!   PTB suppression, per-zone/source rate limiting, and output classification (#20104).
//! - Resolves egress interface output filters, CoS queues, and DSCP rewrites
//!   on the post-translation wire tuple before committing LB state (#20033).

use super::batch_memo::BatchHaTable;
use super::transit_source_class_drop;
use super::worker::WorkerScratch;
use super::*;
use crate::afxdp::cos::redirect_pool;
use crate::afxdp::forwarding::effective_routing_domain_for_flow;
use crate::afxdp::neighbor_probe_budget::NeighborProbeBudget;
use crate::lb::packet::{
    LbPacketError, copy_frame_with_egress_l2_into, encap_dsr_ipip_v4_into, encap_dsr_ipip_v6_into,
    rewrite_dnat_v4, rewrite_dnat_v6_at, rewrite_dsr_l2, tcp_flags_at, validated_l3_len,
};
use crate::lb::{LbMode, WorkerLbFlowCache};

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
use std::net::IpAddr;

#[path = "lb_stage_helpers.rs"]
mod helpers;
pub(in crate::afxdp) use helpers::LbSynCookieScreen;
#[cfg(test)]
pub(super) use helpers::enforce_lb_input_filter;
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
    mut syn_cookie_screen: Option<LbSynCookieScreen<'_>>,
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
    let already_fabric_ingress = fabric_arrival_zone.is_some();
    let ingress_ha = resolve_lb_ha_meta(
        worker_ctx.forwarding,
        meta,
        ingress_zone_override,
        fabric_arrival_zone,
        0,
        0,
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
                // #19975: never intercept an unestablished returning SYN-cookie ACK
                // before `stage_screen_syn_cookie_ack_on_session_miss` validates it
                // (computed lazily ONLY after VIP match on uncached non-SYN TCP ACKs).
                if !plan.from_cache
                    && should_defer_lb_syn_cookie_ack(
                        &mut syn_cookie_screen,
                        worker_ctx,
                        packet_frame,
                        l4_off,
                        proto,
                        tcp_flags,
                        flow,
                        ingress_zone_override,
                        now_secs,
                    )
                {
                    return false;
                }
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
                // #20172: Split-RG VIP gate — active RG proceeds, fabric-arriving
                // split-RG bypasses VIP standby drop so `resolve_egress_for_lb`
                // enforces local egress RG activity, active-ingress split-RG
                // redirects across fabric, and pure standby drops cleanly.
                if let Some(gate_out) = lb_vip_rg_gate(
                    worker_ctx.forwarding,
                    batch_ha,
                    now_secs,
                    plan.redundancy_group,
                    ingress_ha.ingress_ifindex,
                    ingress_ha.ingress_zone,
                    already_fabric_ingress,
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
                let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, eff_res) =
                    match resolve_egress_for_lb(
                        worker_ctx.forwarding,
                        batch_ha,
                        now_secs,
                        res,
                        plan.egress_ifindex,
                        plan.backend_mac,
                        IpAddr::V4(plan.backend_ip),
                        ingress_ha.ingress_zone,
                        already_fabric_ingress,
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

                // Validate IP-declared length & TTL BEFORE mutating LB state.
                let l3_len = match validated_l3_len(packet_frame, l3_off, false) {
                    Ok(n) => n,
                    Err(err) => {
                        handle_lb_packet_error(
                            err,
                            false,
                            0,
                            ingress_ha.ingress_zone,
                            scratch,
                            binding_index,
                            desc,
                            packet_frame,
                            meta,
                            flow,
                            now_ns,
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
                        ingress_ha.ingress_zone,
                        scratch,
                        binding_index,
                        desc,
                        packet_frame,
                        meta,
                        flow,
                        now_ns,
                        now_secs,
                        counters,
                        worker_ctx,
                    );
                    return true;
                }
                // #20105: enforce egress MTU across ALL forward modes (including
                // DSR-Encap outer overhead) BEFORE zone policy / output filter / commit.
                let mtu_res = if plan.mode == LbMode::DsrEncap {
                    check_lb_dsr_encap_mtu(l3_len, 20, mtu)
                } else {
                    check_lb_egress_mtu(packet_frame, l3_off, l3_len, false, mtu)
                };
                if let Err(err) = mtu_res {
                    let encap_oh = if plan.mode == LbMode::DsrEncap { 20 } else { 0 };
                    handle_lb_packet_error(
                        err,
                        false,
                        encap_oh,
                        ingress_ha.ingress_zone,
                        scratch,
                        binding_index,
                        desc,
                        packet_frame,
                        meta,
                        flow,
                        now_ns,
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
                // #19974: zone security policy admission BEFORE committing LB/DNAT state.
                let policy_dst_ip = if plan.mode == LbMode::Dnat {
                    IpAddr::V4(plan.backend_ip)
                } else {
                    flow.dst_ip
                };
                let policy_dst_port = if plan.mode == LbMode::Dnat && plan.target_port != 0 {
                    plan.target_port
                } else {
                    flow.forward_key.dst_port
                };
                let nat_for_log = if plan.mode == LbMode::Dnat {
                    crate::nat::NatDecision {
                        rewrite_src: plan.snat_source.map(IpAddr::V4),
                        rewrite_dst: Some(IpAddr::V4(plan.backend_ip)),
                        rewrite_dst_port: (plan.target_port != 0).then_some(plan.target_port),
                        ..Default::default()
                    }
                } else {
                    crate::nat::NatDecision::default()
                };
                let Some(policy_admission) = enforce_lb_zone_policy(
                    worker_ctx,
                    tx_pipeline,
                    counters,
                    packet_frame,
                    meta,
                    flow,
                    ha_meta,
                    policy_dst_ip,
                    policy_dst_port,
                    &nat_for_log,
                    plan.redundancy_group,
                    l3_len,
                    !plan.from_cache,
                    now_ns,
                ) else {
                    scratch.scratch_recycle.push(desc.addr);
                    return true;
                };
                // #20033: egress output filter + CoS classification BEFORE commit.
                let wire_key = SessionKey {
                    addr_family: libc::AF_INET as u8,
                    protocol: proto,
                    src_ip: if plan.mode == LbMode::Dnat {
                        plan.snat_source.map_or(flow.src_ip, IpAddr::V4)
                    } else {
                        flow.src_ip
                    },
                    dst_ip: policy_dst_ip,
                    src_port: flow.forward_key.src_port,
                    dst_port: policy_dst_port,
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
                    ha_meta.ingress_ifindex,
                    now_ns,
                ) else {
                    scratch.scratch_recycle.push(desc.addr);
                    return true;
                };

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
                                ingress_ha.ingress_zone,
                                scratch,
                                binding_index,
                                desc,
                                packet_frame,
                                meta,
                                flow,
                                now_ns,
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
                        if !plan.from_cache {
                            emit_lb_dsr_session_create(
                                worker_ctx,
                                flow,
                                ha_meta,
                                plan.redundancy_group,
                                policy_admission,
                                eff_res,
                                now_ns,
                            );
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
                                ingress_ha.ingress_zone,
                                scratch,
                                binding_index,
                                desc,
                                packet_frame,
                                meta,
                                flow,
                                now_ns,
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
                        if !plan.from_cache {
                            emit_lb_dsr_session_create(
                                worker_ctx,
                                flow,
                                ha_meta,
                                plan.redundancy_group,
                                policy_admission,
                                eff_res,
                                now_ns,
                            );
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
                                    ingress_ha.ingress_zone,
                                    scratch,
                                    binding_index,
                                    desc,
                                    packet_frame,
                                    meta,
                                    flow,
                                    now_ns,
                                    now_secs,
                                    counters,
                                    worker_ctx,
                                );
                                return true;
                            }
                        };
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
                                ingress_ha.ingress_zone,
                                scratch,
                                binding_index,
                                desc,
                                packet_frame,
                                meta,
                                flow,
                                now_ns,
                                now_secs,
                                counters,
                                worker_ctx,
                            );
                            return true;
                        }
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
                                && let Some(mut delta) = crate::lb::ha_sync::build_dnat_ha_delta_v4(
                                    &plan,
                                    rec,
                                    committed.translated_sport,
                                    ha_meta,
                                    now_ns,
                                )
                            {
                                delta.metadata.policy_id = policy_admission.policy_id;
                                delta.metadata.log_session_init = policy_admission.log_session_init;
                                delta.metadata.log_session_close =
                                    policy_admission.log_session_close;
                                es.push_delta(&delta, &worker_ctx.forwarding.zone_name_to_id);
                                emit_lb_dnat_session_create_rt_flow(worker_ctx, es, flow, &delta);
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
                                ingress_ha.ingress_zone,
                                scratch,
                                binding_index,
                                desc,
                                packet_frame,
                                meta,
                                flow,
                                now_ns,
                                now_secs,
                                counters,
                                worker_ctx,
                            );
                            return true;
                        }
                    }
                }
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
                if let Some(gate_out) = lb_vip_rg_gate(
                    worker_ctx.forwarding,
                    batch_ha,
                    now_secs,
                    rev.redundancy_group,
                    ingress_ha.ingress_ifindex,
                    ingress_ha.ingress_zone,
                    already_fabric_ingress,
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
                let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, eff_res) =
                    match resolve_egress_for_lb(
                        worker_ctx.forwarding,
                        batch_ha,
                        now_secs,
                        res,
                        0,
                        None,
                        IpAddr::V4(target_client),
                        ingress_ha.ingress_zone,
                        already_fabric_ingress,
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
                // #20105: validate length, TTL <= 1, and client-side egress MTU
                // BEFORE output filter / CoS / commit on reverse DNAT replies.
                let l3_len = match validated_l3_len(packet_frame, l3_off, false) {
                    Ok(n) => n,
                    Err(err) => {
                        handle_lb_packet_error(
                            err,
                            false,
                            0,
                            ingress_ha.ingress_zone,
                            scratch,
                            binding_index,
                            desc,
                            packet_frame,
                            meta,
                            flow,
                            now_ns,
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
                        ingress_ha.ingress_zone,
                        scratch,
                        binding_index,
                        desc,
                        packet_frame,
                        meta,
                        flow,
                        now_ns,
                        now_secs,
                        counters,
                        worker_ctx,
                    );
                    return true;
                }
                if let Err(err) = check_lb_egress_mtu(packet_frame, l3_off, l3_len, false, mtu) {
                    handle_lb_packet_error(
                        err,
                        false,
                        0,
                        ingress_ha.ingress_zone,
                        scratch,
                        binding_index,
                        desc,
                        packet_frame,
                        meta,
                        flow,
                        now_ns,
                        now_secs,
                        counters,
                        worker_ctx,
                    );
                    return true;
                }
                // #20033: egress output filter + CoS classification on reverse reply.
                let new_sport = (rev.vip_port != 0).then_some(rev.vip_port);
                let wire_key = SessionKey {
                    addr_family: libc::AF_INET as u8,
                    protocol: proto,
                    src_ip: IpAddr::V4(rev.vip_ip),
                    dst_ip: IpAddr::V4(target_client),
                    src_port: new_sport.unwrap_or(flow.forward_key.src_port),
                    dst_port: rev.orig_client_port.unwrap_or(flow.forward_key.dst_port),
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
                    scratch.scratch_recycle.push(desc.addr);
                    return true;
                };

                let mut wire = redirect_pool::checkout_with_capacity(UMEM_FRAME_SIZE as usize);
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
                        ingress_ha.ingress_zone,
                        scratch,
                        binding_index,
                        desc,
                        packet_frame,
                        meta,
                        flow,
                        now_ns,
                        now_secs,
                        counters,
                        worker_ctx,
                    );
                    return true;
                }
                if let Some(dscp) = dscp_rewrite {
                    let _ = crate::afxdp::frame::apply_dscp_rewrite_to_frame(&mut wire.buf, dscp);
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
                    cos_queue_id,
                    dscp_rewrite,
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
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => lb_stage_v6::stage_lb_intercept_v6(
            lb,
            &guard,
            lb_flow_cache,
            scratch,
            neigh_probe_budget,
            resolver_throttle,
            tx_pipeline,
            binding_index,
            worker_id,
            desc,
            raw_frame,
            owned_packet_frame,
            overlap_admissions,
            meta,
            flow,
            src_v6,
            dst_v6,
            proto,
            tcp_flags,
            l3_off,
            l4_off,
            routing_domain,
            ingress_ha,
            already_fabric_ingress,
            ingress_zone_override,
            fabric_arrival_zone,
            tunnel_outer_filter_accepted,
            syn_cookie_screen,
            now_ns,
            now_secs,
            batch_ha,
            counters,
            worker_ctx,
        ),
        _ => false,
    }
}

#[path = "lb_stage_v6.rs"]
mod lb_stage_v6;

#[path = "lb_stage_icmp.rs"]
mod lb_stage_icmp;

#[cfg(test)]
#[path = "lb_stage_tests.rs"]
mod tests;
