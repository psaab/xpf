//! IPv6 Maglev L4 Load Balancer forward and reverse DNAT paths for `lb_stage`
//! (#19580, #19974, #19975, #20033, #20104, #20105, #20172).

use super::*;
use crate::lb::LbEngine;
use std::net::{IpAddr, Ipv6Addr};

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn stage_lb_intercept_v6(
    lb: &LbEngine,
    guard: &arc_swap::Guard<Option<std::sync::Arc<crate::lb::LbTable>>>,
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
    src_v6: Ipv6Addr,
    dst_v6: Ipv6Addr,
    proto: u8,
    tcp_flags: u8,
    l3_off: usize,
    l4_off: usize,
    routing_domain: u32,
    ingress_ha: crate::lb::DnatHaMeta,
    already_fabric_ingress: bool,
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
    let packet_frame: &[u8] = owned_packet_frame.as_deref().unwrap_or(raw_frame);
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

        let l3_len = match validated_l3_len(packet_frame, l3_off, true) {
            Ok(n) => n,
            Err(err) => {
                handle_lb_packet_error(
                    err,
                    true,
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
        if packet_frame[l3_off + 7] <= 1 {
            handle_lb_packet_error(
                LbPacketError::TtlExpired,
                true,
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
        let mtu_res = if plan.mode == LbMode::DsrEncap {
            check_lb_dsr_encap_mtu(l3_len, 40, mtu)
        } else {
            check_lb_egress_mtu(packet_frame, l3_off, l3_len, true, mtu)
        };
        if let Err(err) = mtu_res {
            let encap_oh = if plan.mode == LbMode::DsrEncap { 40 } else { 0 };
            handle_lb_packet_error(
                err,
                true,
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
        let policy_dst_ip = if plan.mode == LbMode::Dnat {
            IpAddr::V6(plan.backend_ip)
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
                rewrite_src: plan.snat_source.map(IpAddr::V6),
                rewrite_dst: Some(IpAddr::V6(plan.backend_ip)),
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
        let wire_key = SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: proto,
            src_ip: if plan.mode == LbMode::Dnat {
                plan.snat_source.map_or(flow.src_ip, IpAddr::V6)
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
                let new_l4_off = new_l3_off.saturating_add(l4_rel);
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
                        && let Some(mut delta) = crate::lb::ha_sync::build_dnat_ha_delta_v6(
                            &plan,
                            rec,
                            committed.translated_sport,
                            ha_meta,
                            now_ns,
                        )
                    {
                        delta.metadata.policy_id = policy_admission.policy_id;
                        delta.metadata.log_session_init = policy_admission.log_session_init;
                        delta.metadata.log_session_close = policy_admission.log_session_close;
                        es.push_delta(&delta, &worker_ctx.forwarding.zone_name_to_id);
                        emit_lb_dnat_session_create_rt_flow(worker_ctx, es, flow, &delta);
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
        let (tx_ifindex, dst_mac, src_mac, tx_vlan_id, mtu, eff_res) = match resolve_egress_for_lb(
            worker_ctx.forwarding,
            batch_ha,
            now_secs,
            res,
            0,
            None,
            IpAddr::V6(target_client),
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
        let l3_len = match validated_l3_len(packet_frame, l3_off, true) {
            Ok(n) => n,
            Err(err) => {
                handle_lb_packet_error(
                    err,
                    true,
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
        if packet_frame[l3_off + 7] <= 1 {
            handle_lb_packet_error(
                LbPacketError::TtlExpired,
                true,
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
        if let Err(err) = check_lb_egress_mtu(packet_frame, l3_off, l3_len, true, mtu) {
            handle_lb_packet_error(
                err,
                true,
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
        let new_sport = (rev.vip_port != 0).then_some(rev.vip_port);
        let wire_key = SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: proto,
            src_ip: IpAddr::V6(rev.vip_ip),
            dst_ip: IpAddr::V6(target_client),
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

        let l4_rel = l4_off.saturating_sub(l3_off);
        let mut wire = redirect_pool::checkout_with_capacity(UMEM_FRAME_SIZE as usize);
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
            cos_queue_id,
            dscp_rewrite,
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
