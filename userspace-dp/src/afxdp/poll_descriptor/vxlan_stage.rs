//! AF_XDP worker integration for RFC 7348 VXLAN encap/decap and PMTU (#19576).
//!
//! Keeps `poll_descriptor/mod.rs` and `l2_bridge.rs` compact while providing:
//! - Underlay FIB + live `dynamic_neighbors` resolution (including separate underlay VRFs)
//! - Zero-heap-alloc VXLAN encap into `PooledBuffer` with HA active-RG gating
//! - Zero transit UDP/4789 hijacking on ingress decap
//! - RFC 1812/4443 VXLAN PMTU ICMPv4 Frag-Needed / ICMPv6 PTB emission with per-zone rate limiting

use super::super::*;
use super::l2_bridge::{
    L2PollOutcome, bvi_eth_is_ip, enqueue_l2_tx_target_split, handle_bvi_terminate_arp,
    record_bvi_neighbor_hint, try_learn_bvi_arp_or_ndp,
};
use crate::afxdp::cos::redirect_pool::recycle;
use crate::afxdp::icmp_ratelimit::{GeneratedErrorReason, allow_generated_error_zoned};
use crate::afxdp::worker::WorkerTxPipeline;
use crate::l2::vxlan::{
    VxlanDecapAction, VxlanDomainRuntime, VxlanEncapError, VxlanUnderlayTarget,
    encap_vxlan_into_pooled, evaluate_vxlan_decap_with_filter,
};
use crate::l2::vxlan_pmtu::{VxlanPmtuReplyParams, build_vxlan_pmtu_icmp_reply};
use std::net::IpAddr;
use std::sync::atomic::Ordering;

/// Resolve the underlay FIB + neighbor (including separate underlay VRF and live
/// `dynamic_neighbors`) for encapsulating a VXLAN packet to `remote_vtep`.
pub(super) fn resolve_vxlan_underlay_target(
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    vx: &VxlanDomainRuntime,
    remote_vtep: IpAddr,
    ecmp_flow_hash: Option<u64>,
) -> Option<VxlanUnderlayTarget> {
    let lookup = match remote_vtep {
        IpAddr::V4(ip4) => crate::afxdp::forwarding::lookup_forwarding_resolution_v4(
            forwarding,
            dynamic_neighbors,
            ip4,
            &vx.underlay_table_v4,
            0,
            false,
            ecmp_flow_hash,
        ),
        IpAddr::V6(ip6) => crate::afxdp::forwarding::lookup_forwarding_resolution_v6(
            forwarding,
            dynamic_neighbors,
            ip6,
            &vx.underlay_table_v6,
            0,
            false,
            ecmp_flow_hash,
        ),
    };
    let res = lookup.resolution;
    if res.disposition != ForwardingDisposition::ForwardCandidate {
        return None;
    }
    if res.egress_ifindex <= 0 || res.tx_ifindex <= 0 {
        return None;
    }
    if forwarding.egress_link_down.contains(&res.egress_ifindex) {
        return None;
    }
    let dst_mac = res.neighbor_mac?;
    let src_mac = res.src_mac?;
    if dst_mac == [0; 6] || (dst_mac[0] & 0x01) != 0 || src_mac == [0; 6] {
        return None;
    }

    let egress_if = forwarding.egress.get(&res.egress_ifindex);
    let iface_mtu = egress_if.map(|e| e.mtu).filter(|&m| m > 0).unwrap_or(1500);
    let effective_mtu = if res.route_mtu > 0 {
        iface_mtu.min(res.route_mtu as usize)
    } else {
        iface_mtu
    };
    let tx_vlan_id = if forwarding
        .native_vlan_egress_ifindexes
        .contains(&res.egress_ifindex)
    {
        0
    } else {
        res.tx_vlan_id
    };
    let egress_rg = egress_if.map(|e| e.redundancy_group.max(0)).unwrap_or(0);

    Some(VxlanUnderlayTarget {
        egress_ifindex: res.egress_ifindex,
        tx_ifindex: res.tx_ifindex,
        tx_vlan_id,
        src_mac,
        dst_mac,
        mtu: effective_mtu,
        redundancy_group: egress_rg,
    })
}

/// Encapsulate `inner_frame` to `(bd_id, remote_vtep)` and enqueue it on the resolved
/// underlay TX queue. Updates persistent `vxlan_stats` atomics.
#[allow(clippy::too_many_arguments)]
pub(super) fn encap_and_enqueue_vxlan_target(
    left: &mut [BindingWorker],
    ingress_ifindex: i32,
    ingress_tx_pipeline: &mut WorkerTxPipeline,
    ingress_live: &BindingLiveState,
    right: &mut [BindingWorker],
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    bd_id: u16,
    remote_vtep: IpAddr,
    inner_frame: &[u8],
    is_bum: bool,
    ha_active: &impl Fn(i32) -> bool,
) -> Result<(), VxlanEncapError> {
    let l2_rt = &forwarding.l2_runtime;
    let Some(&bd_idx) = forwarding.l2.domain_by_id.get(&bd_id) else {
        l2_rt
            .vxlan_stats
            .unknown_vni_dropped
            .fetch_add(1, Ordering::Relaxed);
        return Err(VxlanEncapError::InvalidInnerFrame);
    };
    let Some(bd) = forwarding.l2.domains.get(bd_idx as usize) else {
        l2_rt
            .vxlan_stats
            .unknown_vni_dropped
            .fetch_add(1, Ordering::Relaxed);
        return Err(VxlanEncapError::InvalidInnerFrame);
    };
    let Some(vx) = bd.vxlan.as_ref() else {
        l2_rt
            .vxlan_stats
            .unknown_vni_dropped
            .fetch_add(1, Ordering::Relaxed);
        return Err(VxlanEncapError::InvalidInnerFrame);
    };
    if vx.underlay_rg > 0 && !ha_active(vx.underlay_rg) {
        l2_rt
            .vxlan_stats
            .ha_inactive_dropped
            .fetch_add(1, Ordering::Relaxed);
        return Err(VxlanEncapError::HaInactive);
    }

    let entropy_hash = crate::l2::vxlan::vxlan_entropy_src_port(inner_frame) as u64;
    let Some(underlay) = resolve_vxlan_underlay_target(
        forwarding,
        dynamic_neighbors,
        vx,
        remote_vtep,
        Some(entropy_hash),
    ) else {
        l2_rt
            .vxlan_stats
            .underlay_miss_dropped
            .fetch_add(1, Ordering::Relaxed);
        return Err(VxlanEncapError::InvalidInnerFrame);
    };

    match encap_vxlan_into_pooled(
        vx.local_vtep,
        remote_vtep,
        vx.vni,
        vx.dst_port,
        underlay,
        inner_frame,
        ha_active,
    ) {
        Ok(target) => {
            let wire_bytes = target.frame_bytes.len() as u64;
            if enqueue_l2_tx_target_split(
                left,
                ingress_ifindex,
                ingress_tx_pipeline,
                ingress_live,
                right,
                l2_rt,
                target,
            ) {
                l2_rt
                    .vxlan_stats
                    .encap_packets
                    .fetch_add(1, Ordering::Relaxed);
                l2_rt
                    .vxlan_stats
                    .encap_bytes
                    .fetch_add(wire_bytes, Ordering::Relaxed);
                if is_bum {
                    l2_rt
                        .vxlan_stats
                        .head_end_replications
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(())
        }
        Err(err) => {
            match err {
                VxlanEncapError::HaInactive => {
                    l2_rt
                        .vxlan_stats
                        .ha_inactive_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
                VxlanEncapError::FrameTooLarge => {
                    l2_rt
                        .vxlan_stats
                        .frame_too_large_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
                VxlanEncapError::MtuExceeded { .. } => {
                    l2_rt
                        .vxlan_stats
                        .pmtu_exceeded
                        .fetch_add(1, Ordering::Relaxed);
                }
                VxlanEncapError::FamilyMismatch | VxlanEncapError::InvalidInnerFrame => {
                    l2_rt
                        .vxlan_stats
                        .underlay_miss_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(err)
        }
    }
}

/// Evaluate an incoming UDP packet for VXLAN decapsulation on a local VTEP.
/// Called from `poll_descriptor/mod.rs` ONLY when `forwarding.has_vxlan` and `protocol == UDP`.
/// Transit UDP/4789 packets not addressed to a local VTEP return `L2PollOutcome::NotBridged`
/// untouched!
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::afxdp) fn try_handle_vxlan_ingress(
    left: &mut [BindingWorker],
    ingress_ifindex: i32,
    ingress_queue_id: u32,
    ingress_tx_pipeline: &mut WorkerTxPipeline,
    ingress_live: &BindingLiveState,
    right: &mut [BindingWorker],
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    logical_ingress_ifindex: i32,
    now_ns: u64,
    now_secs: u64,
    batch_ha: &super::batch_memo::BatchHaTable<'_>,
    obs_batch: &super::observability::PollBatchObs<'_>,
    worker_ctx: &WorkerContext<'_>,
) -> L2PollOutcome {
    let mut local_counters = BatchCounters::default();
    try_handle_vxlan_ingress_with_filter(
        left,
        ingress_ifindex,
        ingress_queue_id,
        ingress_tx_pipeline,
        ingress_live,
        right,
        raw_frame,
        meta,
        logical_ingress_ifindex,
        now_ns,
        now_secs,
        batch_ha,
        obs_batch,
        None,
        &mut local_counters,
        worker_ctx,
    )
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::afxdp) fn try_handle_vxlan_ingress_with_filter(
    left: &mut [BindingWorker],
    ingress_ifindex: i32,
    ingress_queue_id: u32,
    ingress_tx_pipeline: &mut WorkerTxPipeline,
    ingress_live: &BindingLiveState,
    right: &mut [BindingWorker],
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    logical_ingress_ifindex: i32,
    now_ns: u64,
    now_secs: u64,
    batch_ha: &super::batch_memo::BatchHaTable<'_>,
    obs_batch: &super::observability::PollBatchObs<'_>,
    mut neigh_limiter: Option<
        &mut crate::afxdp::neighbor_program_limiter::KernelNeighborProgramLimiter,
    >,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext<'_>,
) -> L2PollOutcome {
    let forwarding = worker_ctx.forwarding;
    let underlay_domain = crate::afxdp::forwarding::ingress_routing_domain(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        None,
    );
    let ingress_rg = forwarding
        .egress
        .get(&logical_ingress_ifindex)
        .map(|e| e.redundancy_group.max(0))
        .unwrap_or(0);
    let ha_active = |rg: i32| -> bool {
        if rg <= 0 || batch_ha.is_empty() {
            true
        } else {
            batch_ha.is_forwarding_active(rg, now_secs)
        }
    };
    let l2_rt = &forwarding.l2_runtime;

    match evaluate_vxlan_decap_with_filter(
        &forwarding.l2,
        l2_rt,
        underlay_domain,
        ingress_rg,
        raw_frame,
        now_ns,
        |ip, table| forwarding.owns_interface_ip_in_table(ip, table),
        ha_active,
        || {
            !matches!(
                super::filter::enforce_tunnel_outer_input_filter(
                    ingress_tx_pipeline,
                    forwarding,
                    worker_ctx.event_stream,
                    ingress_ifindex,
                    raw_frame,
                    meta,
                    counters,
                    now_ns,
                ),
                super::filter::TunnelOuterInputFilterOutcome::Rejected
            )
        },
    ) {
        VxlanDecapAction::NotVxlan => L2PollOutcome::NotBridged,
        VxlanDecapAction::Drop(_) => L2PollOutcome::Consumed,
        VxlanDecapAction::BviTerminate {
            irb_ifindex,
            untagged_frame,
            ..
        } => {
            obs_batch.capture_bvi_in(irb_ifindex, ingress_queue_id, &untagged_frame);
            handle_bvi_terminate_arp(worker_ctx, irb_ifindex, untagged_frame, now_ns, neigh_limiter)
        }
        VxlanDecapAction::BviOverlayReply {
            irb_ifindex,
            bd_id,
            remote_vtep,
            reply_inner_frame,
            learned_neighbor,
            ..
        } => {
            if obs_batch.capture_armed() {
                let inner_eth = crate::l2::vxlan::vxlan_inner_eth_slice(raw_frame);
                obs_batch.capture_bvi_in(irb_ifindex, ingress_queue_id, inner_eth);
            }
            if let Some(hint) = learned_neighbor {
                record_bvi_neighbor_hint(worker_ctx, hint, now_ns, neigh_limiter.as_deref_mut());
            }
            if encap_and_enqueue_vxlan_target(
                left,
                ingress_ifindex,
                ingress_tx_pipeline,
                ingress_live,
                right,
                forwarding,
                Some(worker_ctx.dynamic_neighbors),
                bd_id,
                remote_vtep,
                &reply_inner_frame,
                false,
                &ha_active,
            )
            .is_ok()
            {
                obs_batch.capture_bvi_out(irb_ifindex, ingress_queue_id, &reply_inner_frame);
            }
            L2PollOutcome::Consumed
        }
        VxlanDecapAction::UnicastLocalTx(target) => {
            let _ = enqueue_l2_tx_target_split(
                left,
                ingress_ifindex,
                ingress_tx_pipeline,
                ingress_live,
                right,
                l2_rt,
                target,
            );
            L2PollOutcome::Consumed
        }
        VxlanDecapAction::FloodLocalTx {
            targets,
            bvi_punt,
            bvi_overlay_reply,
        } => {
            let mut l3_punt_irb: Option<i32> = None;
            let inner_eth = crate::l2::vxlan::vxlan_inner_eth_slice(raw_frame);
            if let Some(punt) = bvi_punt {
                if obs_batch.capture_armed() {
                    obs_batch.capture_bvi_in(punt.irb_ifindex, ingress_queue_id, inner_eth);
                }
                if let Some(hint) = punt.learned_neighbor {
                    record_bvi_neighbor_hint(
                        worker_ctx,
                        hint,
                        now_ns,
                        neigh_limiter.as_deref_mut(),
                    );
                }
                if punt.punt_to_l3 && bvi_overlay_reply.is_none() {
                    let _ = try_learn_bvi_arp_or_ndp(
                        forwarding,
                        worker_ctx.dynamic_neighbors,
                        punt.irb_ifindex,
                        inner_eth,
                        now_ns,
                        neigh_limiter.as_deref_mut(),
                    );
                    if bvi_eth_is_ip(inner_eth) {
                        l3_punt_irb = Some(punt.irb_ifindex);
                    }
                }
            }
            if let Some((bd_id, _vni, remote_vtep, reply_inner_frame, hint)) = bvi_overlay_reply {
                let overlay_irb_ifindex = forwarding
                    .l2
                    .domains
                    .iter()
                    .find(|d| d.bd_id == bd_id)
                    .and_then(|d| d.bvi.as_ref())
                    .map(|b| b.irb_ifindex)
                    .unwrap_or(0);
                if overlay_irb_ifindex > 0 && obs_batch.capture_armed() {
                    obs_batch.capture_bvi_in(overlay_irb_ifindex, ingress_queue_id, inner_eth);
                }
                if let Some(h) = hint {
                    record_bvi_neighbor_hint(worker_ctx, h, now_ns, neigh_limiter.as_deref_mut());
                }
                if encap_and_enqueue_vxlan_target(
                    left,
                    ingress_ifindex,
                    ingress_tx_pipeline,
                    ingress_live,
                    right,
                    forwarding,
                    Some(worker_ctx.dynamic_neighbors),
                    bd_id,
                    remote_vtep,
                    &reply_inner_frame,
                    false,
                    &ha_active,
                )
                .is_ok()
                    && overlay_irb_ifindex > 0
                {
                    obs_batch.capture_bvi_out(
                        overlay_irb_ifindex,
                        ingress_queue_id,
                        &reply_inner_frame,
                    );
                }
            }
            for target in targets {
                let _ = enqueue_l2_tx_target_split(
                    left,
                    ingress_ifindex,
                    ingress_tx_pipeline,
                    ingress_live,
                    right,
                    l2_rt,
                    target,
                );
            }
            if let Some(irb_ifindex) = l3_punt_irb {
                // #20026: strip any outer 802.1Q/802.1ad tag from inner Ethernet before
                // handing off to BVI L3 (mirroring `l2/vxlan.rs` unicast BVI termination).
                let pooled = crate::l2::forward::strip_outer_vlan_for_bvi_pooled(inner_eth)
                    .unwrap_or_else(|| {
                        let mut p =
                            crate::afxdp::cos::redirect_pool::checkout_with_capacity(inner_eth.len());
                        p.buf.extend_from_slice(inner_eth);
                        p
                    });
                return L2PollOutcome::BviTerminate {
                    irb_ifindex,
                    ingress_vlan_id: 0,
                    untagged_frame: Some(pooled),
                };
            }
            L2PollOutcome::Consumed
        }
    }
}

/// Emit ICMPv4 Fragmentation Needed (Type 3 Code 4) or ICMPv6 Packet Too Big (Type 2 Code 0)
/// back to the sender when an IRB/BVI L3 -> VXLAN routed packet exceeds effective post-encap
/// underlay MTU (`underlay_mtu - outer_overhead`). Respects HA active-RG gating, router-local
/// source IP selection, RFC 1812/4443 error/fragment suppression, and per-zone rate limiting.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_vxlan_pmtu_icmp(
    ingress_binding: &mut BindingWorker,
    ingress_area: &UmemAreaHandle,
    request: &PendingForwardRequest,
    effective_inner_mtu: usize,
    forwarding: &ForwardingState,
    now_secs: u64,
) {
    // NEVER emit raw unencapsulated tenant ICMP onto a physical underlay NIC when
    // the triggering frame arrived decapsulated from a tunnel (VXLAN/GRE/WG/IPsec).
    if request.meta.meta_flags & crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG != 0 {
        return;
    }
    let source_slice: Option<&[u8]> = match &request.frame {
        PendingForwardFrame::Live => ingress_area
            .area()
            .slice(request.desc.addr as usize, request.desc.len as usize),
        PendingForwardFrame::Owned(bytes) => Some(bytes.as_slice()),
        // Prebuilt holds the already-rewritten egress frame (src MAC = our own BVI/egress MAC),
        // not the original ingress sender's frame — never reflect ICMP off it.
        PendingForwardFrame::Prebuilt(_) => return,
        PendingForwardFrame::PrebuiltTransit {
            ingress_source: PrebuiltTransitIngress::Owned(bytes),
            ..
        } => Some(bytes.as_slice()),
        PendingForwardFrame::PrebuiltTransit {
            ingress_source: PrebuiltTransitIngress::Descriptor,
            ..
        } => ingress_area
            .area()
            .slice(request.desc.addr as usize, request.desc.len as usize),
    };
    let Some(trigger_frame) = source_slice else {
        return;
    };
    if trigger_frame.len() < 14 {
        return;
    }

    let logical_ingress = resolve_ingress_logical_ifindex(
        forwarding,
        request.meta.ingress_ifindex as i32,
        request.meta.ingress_vlan_id,
    )
    .unwrap_or(ingress_binding.ifindex);

    let egress_if = forwarding.egress.get(&logical_ingress);
    let ingress_rg = egress_if.map(|e| e.redundancy_group.max(0)).unwrap_or(0);
    if ingress_rg > 0 && !forwarding.l2_runtime.is_rg_active_at(ingress_rg, now_secs) {
        return;
    }
    if ingress_rg > 0 && forwarding.peer_owned_rgs.contains(&ingress_rg) {
        return;
    }

    let mut reply_dst_mac = [0u8; 6];
    let mut reply_src_mac = [0u8; 6];
    reply_dst_mac.copy_from_slice(&trigger_frame[6..12]);
    reply_src_mac.copy_from_slice(&trigger_frame[0..6]);
    if let Some(e) = egress_if
        && e.src_mac != [0; 6]
    {
        reply_src_mac = e.src_mac;
    }
    // Preserve tagged ingress member VLAN on BVI->L3->VXLAN (where BviTerminate cleared
    // meta.ingress_vlan_id = 0) by inspecting the original RX descriptor when meta VLAN is 0.
    let raw_rx_vlan = if request.meta.ingress_vlan_id > 0 {
        request.meta.ingress_vlan_id
    } else {
        ingress_area
            .area()
            .slice(request.desc.addr as usize, request.desc.len as usize)
            .and_then(|s| {
                if s.len() >= 18 && u16::from_be_bytes([s[12], s[13]]) == 0x8100 {
                    let vid = u16::from_be_bytes([s[14], s[15]]) & 0x0fff;
                    (vid > 0).then_some(vid)
                } else {
                    None
                }
            })
            .unwrap_or(0)
    };
    let reply_vlan_id = if forwarding
        .native_vlan_egress_ifindexes
        .contains(&logical_ingress)
    {
        0
    } else {
        raw_rx_vlan
    };

    let from_zone_id = forwarding
        .ifindex_to_zone_id
        .get(&logical_ingress)
        .copied()
        .unwrap_or(0);

    let params = VxlanPmtuReplyParams {
        reply_src_mac,
        reply_dst_mac,
        reply_vlan_id,
        router_local_v4: egress_if.and_then(|e| e.primary_v4),
        router_local_v6: egress_if.and_then(|e| e.primary_v6),
        effective_inner_mtu: effective_inner_mtu.min(u32::MAX as usize) as u32,
    };

    let Some(reply_buf) = build_vxlan_pmtu_icmp_reply(trigger_frame, params, |orig_src| {
        allow_generated_error_zoned(
            forwarding,
            GeneratedErrorReason::PacketTooBig,
            from_zone_id,
            Some(orig_src),
        )
    }) else {
        return;
    };

    let max_pending = ingress_binding.tx_pipeline.max_pending_tx;
    if max_pending > 0 && ingress_binding.tx_pipeline.pending_tx_local.len() >= max_pending {
        recycle(reply_buf);
        return;
    }
    forwarding
        .l2_runtime
        .vxlan_stats
        .pmtu_icmp_sent
        .fetch_add(1, Ordering::Relaxed);
    ingress_binding
        .tx_pipeline
        .pending_tx_local
        .push_back(TxRequest {
            bytes: reply_buf,
            expected_ports: None,
            expected_addr_family: 0,
            expected_protocol: 0,
            flow_key: None,
            egress_ifindex: ingress_binding.ifindex,
            cos_queue_id: None,
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: 0,
        });
}

/// Rebuild `UserspaceDpMeta` for an inner IPv4/IPv6 frame decapsulated from VXLAN
/// and terminated onto `irb_ifindex` (#19576).
pub(super) fn build_vxlan_bvi_inner_meta(
    base: UserspaceDpMeta,
    inner_eth: &[u8],
    irb_ifindex: i32,
) -> Option<UserspaceDpMeta> {
    if inner_eth.len() < 14 {
        return None;
    }
    let (l3_off, eth_type) = crate::l2::vxlan::inner_l3_offset(inner_eth);
    let is_ipv6 = match eth_type {
        0x0800 => false,
        0x86DD => true,
        _ => return None,
    };
    let mut next = base;
    next.ingress_ifindex = irb_ifindex as u32;
    next.ingress_vlan_id = 0;
    next.ingress_vlan_present = 0;
    next.ingress_pcp = 0;
    next.ingress_zone = 0;
    next.routing_table = 0;
    next.dscp_rewrite = 0;
    // Stamp TUNNEL_DECAP_INGRESS_FLAG (0x20) and clear all stale outer flags (e.g. FABRIC_INGRESS_FLAG)
    // so downstream ICMP/reject builders never leak raw tenant ICMP onto the underlay NIC.
    next.meta_flags = crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG;
    next.addr_family = if is_ipv6 {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    };
    next.l3_offset = l3_off as u16;
    next.pkt_len = inner_eth.len().min(u16::MAX as usize) as u16;
    next.tcp_flags = 0;
    next.tcp_flags_unknown = 0;
    next.flow_src_port = 0;
    next.flow_dst_port = 0;

    let (l4_off, payload_off, l3_end, is_non_first_frag) = if is_ipv6 {
        if inner_eth.len() < l3_off + 40 || (inner_eth[l3_off] >> 4) != 6 {
            return None;
        }
        let payload_len =
            u16::from_be_bytes([inner_eth[l3_off + 4], inner_eth[l3_off + 5]]) as usize;
        let end = l3_off.checked_add(40)?.checked_add(payload_len)?;
        if end > inner_eth.len() {
            return None;
        }
        let tc = ((inner_eth[l3_off] & 0x0f) << 4) | (inner_eth[l3_off + 1] >> 4);
        next.dscp = tc >> 2;
        // #20002: walk the IPv6 extension-header chain via the canonical inner-L4
        // parser so DestOpts/HbH/Routing headers never hide TCP/UDP from policy
        // or filters, non-first fragments get SHIM_PROTO_FRAGMENT_NO_L4, and
        // unresolved/truncated chains fail closed.
        let (protocol, rel_l4, rel_payload) = crate::afxdp::frame::parse_inner_protocol_and_offsets(
            &inner_eth[l3_off..end],
            libc::AF_INET6 as u8,
        )?;
        next.protocol = protocol;
        next.flow_src_addr
            .copy_from_slice(&inner_eth[l3_off + 8..l3_off + 24]);
        next.flow_dst_addr
            .copy_from_slice(&inner_eth[l3_off + 24..l3_off + 40]);
        let non_first = protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
        (
            l3_off + usize::from(rel_l4),
            l3_off + usize::from(rel_payload),
            end,
            non_first,
        )
    } else {
        if inner_eth.len() < l3_off + 20 || (inner_eth[l3_off] >> 4) != 4 {
            return None;
        }
        let ihl = ((inner_eth[l3_off] & 0x0f) as usize) * 4;
        if ihl < 20 || inner_eth.len() < l3_off + ihl {
            return None;
        }
        let total_len = u16::from_be_bytes([inner_eth[l3_off + 2], inner_eth[l3_off + 3]]) as usize;
        let end = l3_off.checked_add(total_len)?;
        if total_len < ihl || end > inner_eth.len() {
            return None;
        }
        let frag = u16::from_be_bytes([inner_eth[l3_off + 6], inner_eth[l3_off + 7]]);
        let non_first = (frag & 0x1fff) != 0;
        next.dscp = inner_eth[l3_off + 1] >> 2;
        next.protocol = inner_eth[l3_off + 9];
        next.flow_src_addr = [0u8; 16];
        next.flow_dst_addr = [0u8; 16];
        next.flow_src_addr[..4].copy_from_slice(&inner_eth[l3_off + 12..l3_off + 16]);
        next.flow_dst_addr[..4].copy_from_slice(&inner_eth[l3_off + 16..l3_off + 20]);
        (l3_off + ihl, l3_off + ihl, end, non_first)
    };
    next.l4_offset = l4_off as u16;
    next.payload_offset = payload_off as u16;
    if !is_non_first_frag && (next.protocol == 6 || next.protocol == 17) {
        if l3_end >= l4_off + 4 {
            next.flow_src_port = u16::from_be_bytes([inner_eth[l4_off], inner_eth[l4_off + 1]]);
            next.flow_dst_port = u16::from_be_bytes([inner_eth[l4_off + 2], inner_eth[l4_off + 3]]);
        }
        if next.protocol == 6 {
            if l3_end >= l4_off + 14 {
                next.tcp_flags = inner_eth[l4_off + 13];
            } else {
                next.tcp_flags_unknown = 1;
            }
        }
    }
    Some(next)
}
