//! AF_XDP worker integration for MPLS ingress (0x8847/0x8848) and IP-to-MPLS imposition.
//!
//! Zero fast-path overhead when MPLS is disabled: callers gate entry on the
//! inline `forwarding.has_mpls` boolean (no `Arc<MplsLfib>` pointer chase) plus
//! `is_mpls_frame_inline` before invoking any `#[cold]` function in this module.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use super::poll_descriptor::BatchHaTable;
use super::*;
use crate::mpls::{
    build_mpls_ttl_exceeded_icmp, impose_mpls_labels, inspect_mpls_ethertype, is_valid_unicast_mac,
    process_mpls_ingress, MplsFrameClass, MplsIcmpContext, MplsImposeError, MplsIngressOutcome,
    MplsNexthop, MPLS_LABEL_BYTES, MPLS_MAX_STACK_DEPTH,
};

/// Result of attempting MPLS ingress handling on a received Ethernet frame.
pub(in crate::afxdp) enum MplsStageOutcome {
    /// Not an MPLS frame (EtherType != 0x8847/0x8848): proceed with IP/tunnel pipeline.
    NotMpls,
    /// MPLS packet dropped or replied with ICMP-TE: recycle RX descriptor.
    HandledRecycle,
    /// MPLS swap/PHP pushed a Prebuilt `PendingForwardRequest` onto `scratch_forwards`
    /// which now owns `desc.addr` until TX dispatch completes: do NOT recycle now.
    Forwarded,
    /// BoS pop / VRF pop / explicit-null disposition: continue normal IP forwarding with
    /// the decapsulated IPv4/IPv6 frame, refreshed inner metadata, and optional VRF target.
    DisposeToIp {
        meta: UserspaceDpMeta,
        frame: Vec<u8>,
        vrf_table: Option<String>,
        table_id: u32,
    },
}

/// Stage 5b — MPLS ingress label switching (Swap / Swap+Push / PHP / Pop / VRF-Pop / TTL-Expired).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(in crate::afxdp) fn stage_mpls_ingress(
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    logical_ingress_ifindex: i32,
    desc: XdpDesc,
    binding_queue_id: u32,
    now_secs: u64,
    batch_ha: &BatchHaTable<'_>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    forwarding: &ForwardingState,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
    scratch_forwards: &mut Vec<PendingForwardRequest>,
) -> MplsStageOutcome {
    match inspect_mpls_ethertype(raw_frame) {
        MplsFrameClass::NotMpls => return MplsStageOutcome::NotMpls,
        MplsFrameClass::Multicast => {
            forwarding.mpls.stats.multicast_drops.inc();
            return MplsStageOutcome::HandledRecycle;
        }
        MplsFrameClass::Malformed => {
            forwarding.mpls.stats.malformed_drops.inc();
            return MplsStageOutcome::HandledRecycle;
        }
        MplsFrameClass::Unicast => {}
    }

    // HA standby gating on ingress: standby node MUST NOT forward or emit ICMP on standby RETH.
    let ingress_rg = forwarding
        .egress
        .get(&logical_ingress_ifindex)
        .map(|e| e.redundancy_group)
        .unwrap_or(0);
    if ingress_rg > 0 && !batch_ha.is_forwarding_active(ingress_rg, now_secs) {
        forwarding.mpls.stats.ha_standby_drops.inc();
        return MplsStageOutcome::HandledRecycle;
    }

    let capacity = raw_frame
        .len()
        .saturating_add(MPLS_MAX_STACK_DEPTH * MPLS_LABEL_BYTES + 4);
    let mut pooled = crate::afxdp::cos::redirect_pool::checkout_with_capacity(capacity);
    crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut pooled, capacity);

    let outcome = process_mpls_ingress(
        raw_frame,
        logical_ingress_ifindex,
        &forwarding.mpls,
        &mut pooled,
        |nh: &MplsNexthop| {
            resolve_live_mpls_path_mac(nh, forwarding, batch_ha, now_secs, dynamic_neighbors)
        },
    );

    match outcome {
        MplsIngressOutcome::Transmit {
            egress_ifindex,
            tx_ifindex,
            len,
        } => {
            pooled.truncate(len);
            enqueue_mpls_transmit(
                pooled,
                len,
                egress_ifindex,
                tx_ifindex,
                meta,
                desc,
                binding_queue_id,
                forwarding,
                scratch_forwards,
            );
            MplsStageOutcome::Forwarded
        }
        MplsIngressOutcome::DisposeToIp {
            len,
            l2_len,
            is_ipv6,
            table_id,
            vrf_table,
        } => {
            let frame = pooled[..len].to_vec();
            crate::afxdp::cos::redirect_pool::recycle(pooled);
            let next_meta = build_disposed_ip_meta(meta, &frame, l2_len, is_ipv6);
            MplsStageOutcome::DisposeToIp {
                meta: next_meta,
                frame,
                vrf_table,
                table_id,
            }
        }
        MplsIngressOutcome::TtlExceeded {
            l2_len,
            inner_offset,
        } => {
            crate::afxdp::cos::redirect_pool::recycle(pooled);
            maybe_emit_mpls_ttl_exceeded(
                raw_frame,
                l2_len,
                inner_offset,
                logical_ingress_ifindex,
                forwarding,
                tx_pipeline,
            );
            MplsStageOutcome::HandledRecycle
        }
        MplsIngressOutcome::Drop(_) => {
            crate::afxdp::cos::redirect_pool::recycle(pooled);
            MplsStageOutcome::HandledRecycle
        }
    }
}

/// Checks HA active RG, egress operational link availability (#19667), and
/// resolves authoritative live neighbor MAC for one WCMP candidate against
/// `forwarding.neighbors` and `dynamic_neighbors` (#19666), allocation-free.
#[inline]
fn resolve_live_mpls_path_mac(
    nh: &MplsNexthop,
    forwarding: &ForwardingState,
    batch_ha: &BatchHaTable<'_>,
    now_secs: u64,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) -> Option<[u8; 6]> {
    if nh.redundancy_group > 0 && !batch_ha.is_forwarding_active(nh.redundancy_group, now_secs) {
        return None;
    }
    if forwarding.egress_link_down.contains(&nh.egress_ifindex)
        || (nh.tx_ifindex != nh.egress_ifindex
            && forwarding.egress_link_down.contains(&nh.tx_ifindex))
    {
        return None;
    }
    if let Some(ip) = nh.next_hop_ip {
        return crate::afxdp::forwarding::lookup_neighbor_entry(
            forwarding,
            Some(dynamic_neighbors),
            nh.egress_ifindex,
            ip,
        )
        .map(|entry| entry.mac)
        .filter(|&mac| is_valid_unicast_mac(mac));
    }
    if is_valid_unicast_mac(nh.dst_mac) {
        return Some(nh.dst_mac);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn enqueue_mpls_transmit(
    pooled: crate::afxdp::cos::redirect_pool::PooledBuffer,
    len: usize,
    egress_ifindex: i32,
    tx_ifindex: i32,
    meta: UserspaceDpMeta,
    desc: XdpDesc,
    binding_queue_id: u32,
    forwarding: &ForwardingState,
    scratch_forwards: &mut Vec<PendingForwardRequest>,
) {
    let mut req_meta = ForwardPacketMeta::from(meta);
    req_meta.pkt_len = len.min(u16::MAX as usize) as u16;
    let tx_vlan_id = forwarding
        .egress
        .get(&egress_ifindex)
        .map(|e| e.vlan_id)
        .unwrap_or(0);
    let resolution = ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex,
        tx_ifindex,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    scratch_forwards.push(PendingForwardRequest {
        target_ifindex: tx_ifindex,
        target_binding_index: None,
        ingress_queue_id: binding_queue_id,
        desc,
        frame: PendingForwardFrame::Prebuilt(pooled),
        meta: req_meta,
        decision: SessionDecision {
            resolution,
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        apply_nat_on_fabric: false,
        expected_ports: None,
        flow_key: None,
        nat64_reverse: None,
        overlap_admissions: None,
        cos_queue_id: Some(0),
        dscp_rewrite: None,
        cos_tx_selection_resolved: true,
    });
}

fn maybe_emit_mpls_ttl_exceeded(
    raw_frame: &[u8],
    l2_len: usize,
    inner_offset: usize,
    logical_ingress_ifindex: i32,
    forwarding: &ForwardingState,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
) {
    let ingress_egress = forwarding.egress.get(&logical_ingress_ifindex);
    let Some(src_mac) = ingress_egress
        .map(|e| e.src_mac)
        .filter(|&m| is_valid_unicast_mac(m))
    else {
        return;
    };
    let from_zone_id = forwarding
        .egress
        .get(&logical_ingress_ifindex)
        .map(|e| e.zone_id)
        .unwrap_or(0);
    let inner_src_ip = extract_inner_src_ip(raw_frame, inner_offset);
    if !crate::afxdp::icmp_ratelimit::allow_generated_error_zoned(
        forwarding,
        crate::afxdp::icmp_ratelimit::GeneratedErrorReason::TimeExceeded,
        from_zone_id,
        inner_src_ip,
    ) {
        return;
    }

    let local_v4 = forwarding
        .connected_v4
        .iter()
        .find(|c| c.ifindex == logical_ingress_ifindex)
        .map(|c| c.host);
    let local_v6 = forwarding
        .connected_v6
        .iter()
        .find(|c| c.ifindex == logical_ingress_ifindex)
        .map(|c| c.host);

    let mut icmp_buf = [0u8; 1400];
    let Some(len) = build_mpls_ttl_exceeded_icmp(
        raw_frame,
        l2_len,
        inner_offset,
        MplsIcmpContext {
            src_mac,
            local_v4,
            local_v6,
        },
        &mut icmp_buf,
    ) else {
        return;
    };
    let is_ipv6 = inner_offset < raw_frame.len() && (raw_frame[inner_offset] >> 4) == 6;
    let pooled = crate::afxdp::cos::redirect_pool::checkout(&icmp_buf[..len]);
    tx_pipeline.pending_tx_local.push_back(TxRequest {
        bytes: pooled,
        expected_ports: None,
        expected_addr_family: if is_ipv6 {
            libc::AF_INET6 as u8
        } else {
            libc::AF_INET as u8
        },
        expected_protocol: if is_ipv6 { 58 } else { 1 },
        flow_key: None,
        egress_ifindex: logical_ingress_ifindex,
        cos_queue_id: Some(0),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    });
    forwarding.mpls.stats.ttl_exceeded_icmp_tx.inc();
}

fn extract_inner_src_ip(frame: &[u8], inner_offset: usize) -> Option<IpAddr> {
    let inner = frame.get(inner_offset..)?;
    if inner.is_empty() {
        return None;
    }
    match inner[0] >> 4 {
        4 if inner.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            inner[12], inner[13], inner[14], inner[15],
        ))),
        6 if inner.len() >= 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&inner[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

/// Refreshes `UserspaceDpMeta` L3/L4/DSCP/port fields from the popped inner IP frame.
fn build_disposed_ip_meta(
    meta: UserspaceDpMeta,
    frame: &[u8],
    l2_len: usize,
    is_ipv6: bool,
) -> UserspaceDpMeta {
    let mut next = meta;
    next.addr_family = if is_ipv6 {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    };
    next.l3_offset = l2_len as u16;
    next.pkt_len = frame.len().min(u16::MAX as usize) as u16;
    next.tcp_flags = 0;
    next.tcp_flags_unknown = 0;
    next.flow_src_port = 0;
    next.flow_dst_port = 0;

    let l4_off = if is_ipv6 {
        if frame.len() >= l2_len + 40 {
            let tc = ((frame[l2_len] & 0x0f) << 4) | (frame[l2_len + 1] >> 4);
            next.dscp = tc >> 2;
            next.protocol = frame[l2_len + 6];
            next.flow_src_addr.copy_from_slice(&frame[l2_len + 8..l2_len + 24]);
            next.flow_dst_addr.copy_from_slice(&frame[l2_len + 24..l2_len + 40]);
        }
        l2_len + 40
    } else {
        let mut ihl = 20usize;
        if frame.len() >= l2_len + 20 {
            ihl = (((frame[l2_len] & 0x0f) as usize) * 4).max(20);
            next.dscp = frame[l2_len + 1] >> 2;
            next.protocol = frame[l2_len + 9];
            next.flow_src_addr = [0u8; 16];
            next.flow_dst_addr = [0u8; 16];
            next.flow_src_addr[..4].copy_from_slice(&frame[l2_len + 12..l2_len + 16]);
            next.flow_dst_addr[..4].copy_from_slice(&frame[l2_len + 16..l2_len + 20]);
        }
        l2_len + ihl
    };
    next.l4_offset = l4_off as u16;
    next.payload_offset = l4_off as u16;

    if (next.protocol == 6 || next.protocol == 17) && frame.len() >= l4_off + 4 {
        next.flow_src_port = u16::from_be_bytes([frame[l4_off], frame[l4_off + 1]]);
        next.flow_dst_port = u16::from_be_bytes([frame[l4_off + 2], frame[l4_off + 3]]);
        if next.protocol == 6 && frame.len() >= l4_off + 14 {
            next.tcp_flags = frame[l4_off + 13];
        }
    }
    next
}

/// Extracts destination IPv4/IPv6 address from a frame at `l3_off` with zero allocations.
#[inline]
pub(in crate::afxdp) fn extract_frame_dst_ip(
    frame: &[u8],
    l3_off: usize,
    is_ipv6: bool,
) -> Option<IpAddr> {
    if is_ipv6 {
        let end = l3_off.checked_add(40)?;
        if frame.len() < end {
            return None;
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&frame[l3_off + 24..l3_off + 40]);
        Some(IpAddr::V6(Ipv6Addr::from(b)))
    } else {
        let end = l3_off.checked_add(20)?;
        if frame.len() < end {
            return None;
        }
        Some(IpAddr::V4(Ipv4Addr::new(
            frame[l3_off + 16],
            frame[l3_off + 17],
            frame[l3_off + 18],
            frame[l3_off + 19],
        )))
    }
}

/// Fast zero-alloc check used by `flow_cache_hit.rs` and `tx/dispatch/mod.rs` to
/// disable in-place UMEM rewrite on routes requiring IP-to-MPLS label imposition.
#[inline]
pub(in crate::afxdp) fn decision_has_mpls_imposition(
    decision: &SessionDecision,
    dst_ip: IpAddr,
    routing_domain: u32,
    forwarding: &ForwardingState,
) -> bool {
    if !forwarding.has_mpls
        || !forwarding.mpls.has_imposition
        || decision.resolution.tunnel_endpoint_id != 0
    {
        return false;
    }
    let effective_dst = decision.nat.rewrite_dst.unwrap_or(dst_ip);
    let domain = if decision.install_table_domain != 0 {
        decision.install_table_domain
    } else {
        routing_domain
    };
    forwarding
        .mpls
        .lookup_imposition(
            effective_dst,
            domain,
            decision.resolution.egress_ifindex,
            decision.resolution.next_hop,
        )
        .is_some()
}

/// Derives the effective routing domain for IP-to-MPLS label imposition.
/// Native VRF ingress interfaces have `decision.install_table_domain == 0` when
/// no explicit PBR route override was applied, so fall back to the ingress
/// interface's VRF routing domain.
#[inline]
pub(in crate::afxdp) fn effective_imposition_domain(
    decision: &SessionDecision,
    meta: ForwardPacketMeta,
    forwarding: &ForwardingState,
) -> u32 {
    if decision.install_table_domain != 0 {
        decision.install_table_domain
    } else {
        crate::afxdp::forwarding::ingress_routing_domain(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            None,
        )
    }
}

/// Computes the byte overhead (`out_labels.len() * 4`) of any MPLS imposition
/// matching `source_frame` + `decision`, or `0` when no imposition applies.
#[inline]
pub(in crate::afxdp) fn mpls_imposition_overhead_for_frame(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> usize {
    if !forwarding.has_mpls
        || !forwarding.mpls.has_imposition
        || decision.resolution.tunnel_endpoint_id != 0
    {
        return 0;
    }
    let is_ipv6 = meta.addr_family as i32 == libc::AF_INET6;
    let dst_ip = decision
        .nat
        .rewrite_dst
        .or_else(|| extract_frame_dst_ip(source_frame, meta.l3_offset as usize, is_ipv6));
    let Some(dst_ip) = dst_ip else {
        return 0;
    };
    let domain = effective_imposition_domain(decision, meta, forwarding);
    forwarding
        .mpls
        .lookup_imposition(
            dst_ip,
            domain,
            decision.resolution.egress_ifindex,
            decision.resolution.next_hop,
        )
        .map(|imp| imp.out_labels.len() * MPLS_LABEL_BYTES)
        .unwrap_or(0)
}

/// Applies an MPLS VRF-pop target routing table as fallback ONLY when stateless
/// PBR input-filter evaluation returned `RouteOverride::None`, preserving full
/// stateless ACL enforcement (`then { routing-instance X; discard|reject; }`).
#[inline]
pub(in crate::afxdp) fn apply_mpls_vrf_fallback(
    route_override: crate::afxdp::forwarding::RouteOverride,
    mpls_vrf_disposition: &mut Option<(String, u32)>,
    forwarding: &ForwardingState,
) -> crate::afxdp::forwarding::RouteOverride {
    if !matches!(route_override, crate::afxdp::forwarding::RouteOverride::None) {
        return route_override;
    }
    let Some((vrf_table, domain)) = mpls_vrf_disposition.take() else {
        return route_override;
    };
    let check = forwarding
        .install_tables
        .get(&domain)
        .map(|t| t.h2)
        .unwrap_or(0);
    crate::afxdp::forwarding::RouteOverride::Table {
        table: vrf_table,
        domain,
        check,
    }
}

/// Applies prefix-bound IP-to-MPLS label imposition in-place onto a freshly built
/// Ethernet+IPv4/IPv6 frame in `out` (valid bytes `0..frame_len`, backing capacity `out.len()`).
///
/// Never runs on tunnel-inner plaintext (`tunnel_endpoint_id != 0`).
#[inline]
pub(in crate::afxdp) fn maybe_impose_mpls_on_built_frame(
    out: &mut [u8],
    frame_len: usize,
    eth_len: usize,
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> Result<usize, ()> {
    if !forwarding.has_mpls
        || !forwarding.mpls.has_imposition
        || decision.resolution.tunnel_endpoint_id != 0
    {
        return Ok(frame_len);
    }
    let is_ipv6 = meta.addr_family as i32 == libc::AF_INET6;
    let Some(dst_ip) = extract_frame_dst_ip(&out[..frame_len], eth_len, is_ipv6) else {
        return Ok(frame_len);
    };
    let domain = effective_imposition_domain(decision, meta, forwarding);
    let Some(imp) = forwarding.mpls.lookup_imposition(
        dst_ip,
        domain,
        decision.resolution.egress_ifindex,
        decision.resolution.next_hop,
    ) else {
        return Ok(frame_len);
    };
    let egress_mtu = forwarding
        .egress
        .get(&decision.resolution.egress_ifindex)
        .map(|e| e.mtu)
        .unwrap_or(0);
    match impose_mpls_labels(out, frame_len, eth_len, is_ipv6, imp, egress_mtu) {
        Ok(new_len) => {
            forwarding.mpls.stats.imposed_packets.inc();
            forwarding.mpls.stats.imposed_bytes.add(new_len as u64);
            Ok(new_len)
        }
        Err(MplsImposeError::MtuExceeded) => {
            forwarding.mpls.stats.mtu_exceeded_drops.inc();
            Err(())
        }
        Err(_) => Err(()),
    }
}

#[cfg(test)]
mod mpls_stage_tests {
    use super::*;
    use crate::mpls::{MplsImpositionEntry, MplsLfibBuilder, MplsTtlMode};
    use smallvec::smallvec;

    #[test]
    fn mpls_native_vrf_imposition_uses_ingress_vrf_domain_not_global() {
        let mut forwarding = ForwardingState::default();
        forwarding.has_routing_domains = true;
        // Native VRF ingress interface ifindex 10 belongs to VRF domain 7.
        forwarding.ifindex_to_routing_domain.insert(10, 7);

        let mut b = MplsLfibBuilder::new();
        // Global domain 0 rule pushes label 9999; VRF domain 7 pushes [700, 701].
        b.add_imposition_v4(
            0,
            Ipv4Addr::new(10, 50, 0, 0),
            16,
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            20,
            MplsImpositionEntry {
                out_labels: smallvec![9999],
                ttl_mode: MplsTtlMode::Uniform,
                exp_override: None,
            },
        );
        b.add_imposition_v4(
            7,
            Ipv4Addr::new(10, 50, 0, 0),
            16,
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            20,
            MplsImpositionEntry {
                out_labels: smallvec![700, 701],
                ttl_mode: MplsTtlMode::Uniform,
                exp_override: None,
            },
        );
        forwarding.mpls = Arc::new(b.build());
        forwarding.has_mpls = forwarding.mpls.has_mpls;

        // Build a minimal Ethernet + IPv4 packet destined to 10.50.1.5.
        let mut pkt = vec![0u8; 64];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        pkt[14] = 0x45;
        pkt[16..18].copy_from_slice(&20u16.to_be_bytes());
        pkt[22] = 64; // TTL
        pkt[23] = 17; // UDP
        pkt[26..30].copy_from_slice(&[10, 1, 1, 1]);
        pkt[30..34].copy_from_slice(&[10, 50, 1, 5]);
        let frame_len = 34usize;

        let decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 20,
                tx_ifindex: 20,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: crate::nat::NatDecision::default(),
            // Native VRF interface: install_table_domain is 0 (no PBR override).
            install_table_domain: 0,
            install_table_check: 0,
        };

        let mut meta = ForwardPacketMeta::default();
        meta.ingress_ifindex = 10;
        meta.addr_family = libc::AF_INET as u8;
        meta.l3_offset = 14;

        assert_eq!(effective_imposition_domain(&decision, meta, &forwarding), 7);
        assert_eq!(
            mpls_imposition_overhead_for_frame(&pkt[..frame_len], meta, &decision, &forwarding),
            8,
            "VRF domain 7 pushes 2 labels (8 bytes), not global domain 0's 1 label"
        );

        let new_len = maybe_impose_mpls_on_built_frame(
            &mut pkt,
            frame_len,
            14,
            meta,
            &decision,
            &forwarding,
        )
        .expect("imposition succeeds");
        assert_eq!(new_len, frame_len + 8);
        assert_eq!(u16::from_be_bytes([pkt[12], pkt[13]]), 0x8847);
        let top = crate::mpls::MplsLabelWord::decode([pkt[14], pkt[15], pkt[16], pkt[17]]);
        let inner = crate::mpls::MplsLabelWord::decode([pkt[18], pkt[19], pkt[20], pkt[21]]);
        assert_eq!(top.label, 700);
        assert_eq!(inner.label, 701);

        // An interface NOT in domain 7 (e.g. ifindex 11 -> domain 0) resolves domain 0
        // and picks domain 0's 1-label rule (4 bytes), never leaking domain 7's rule.
        meta.ingress_ifindex = 11;
        assert_eq!(effective_imposition_domain(&decision, meta, &forwarding), 0);
        let mut pkt_g = vec![0u8; 64];
        pkt_g[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        pkt_g[14] = 0x45;
        pkt_g[16..18].copy_from_slice(&20u16.to_be_bytes());
        pkt_g[22] = 64;
        pkt_g[26..30].copy_from_slice(&[10, 1, 1, 1]);
        pkt_g[30..34].copy_from_slice(&[10, 50, 1, 5]);
        assert_eq!(
            mpls_imposition_overhead_for_frame(&pkt_g[..frame_len], meta, &decision, &forwarding),
            4
        );

        // And when ONLY domain 7 has a rule (domain 0 empty), domain 0 matches nothing.
        let mut b_vrf_only = MplsLfibBuilder::new();
        b_vrf_only.add_imposition_v4(
            7,
            Ipv4Addr::new(10, 50, 0, 0),
            16,
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            20,
            MplsImpositionEntry {
                out_labels: smallvec![700],
                ttl_mode: MplsTtlMode::Uniform,
                exp_override: None,
            },
        );
        forwarding.mpls = Arc::new(b_vrf_only.build());
        assert_eq!(
            mpls_imposition_overhead_for_frame(&pkt_g[..frame_len], meta, &decision, &forwarding),
            0,
            "global domain 0 must never match VRF domain 7 imposition rule"
        );
        meta.ingress_ifindex = 10;
        assert_eq!(
            mpls_imposition_overhead_for_frame(&pkt_g[..frame_len], meta, &decision, &forwarding),
            4,
            "native VRF interface (domain 7, install_table_domain=0) must match VRF domain 7"
        );
    }

    #[test]
    fn mpls_live_neighbor_replacement_and_withdrawal_without_lfib_rebuild_19666() {
        use crate::afxdp::forwarding_build::build_forwarding_state;
        use crate::mpls::MplsLabelWord;
        use crate::mpls::lfib::MplsDropReason;
        use crate::protocol::{
            ConfigSnapshot, InterfaceSnapshot, MplsConfigSnapshot, MplsLabelRouteSnapshot,
            NeighborSnapshot,
        };
        use std::collections::BTreeMap;

        let mac_a = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01];
        let mac_b = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x02];
        let nh_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let snap = ConfigSnapshot {
            interfaces: vec![
                InterfaceSnapshot {
                    name: "ge-0/0/0.0".into(),
                    linux_name: "ge-0-0-0".into(),
                    ifindex: 10,
                    hardware_addr: "02:00:00:00:00:0a".into(),
                    mtu: 1500,
                    family_mpls: true,
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/1.0".into(),
                    linux_name: "ge-0-0-1".into(),
                    ifindex: 11,
                    hardware_addr: "02:00:00:00:00:0b".into(),
                    mtu: 1500,
                    family_mpls: true,
                    ..Default::default()
                },
            ],
            neighbors: vec![NeighborSnapshot {
                ifindex: 11,
                ip: "10.0.0.2".into(),
                mac: "02:aa:00:00:00:01".into(),
                state: "permanent".into(),
                ..Default::default()
            }],
            mpls: Some(MplsConfigSnapshot {
                enabled_interfaces: vec!["ge-0/0/0.0".into(), "ge-0/0/1.0".into()],
                label_routes: vec![MplsLabelRouteSnapshot {
                    in_label: 100,
                    action: "swap".into(),
                    out_labels: vec![200],
                    next_hops: vec!["10.0.0.2".into()],
                    egress_interfaces: vec!["ge-0/0/1.0".into()],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };

        let mut forwarding = build_forwarding_state(&snap);
        let original_lfib = Arc::clone(&forwarding.mpls);
        let dynamic = Arc::new(ShardedNeighborMap::new());
        dynamic.insert_permanent((11, nh_ip), NeighborEntry { mac: mac_a });
        let ha_state: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
        let batch_ha = BatchHaTable::from_map(&ha_state);

        // Build a minimal labeled IPv4 packet for label 100.
        let mut pkt = vec![0u8; 14 + 4 + 20];
        pkt[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
        pkt[6..12].copy_from_slice(&[0x02, 0x99, 0x00, 0x00, 0x00, 0x01]);
        pkt[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        let word = MplsLabelWord {
            label: 100,
            tc: 0,
            bos: true,
            ttl: 64,
        };
        pkt[14..18].copy_from_slice(&word.encode());
        pkt[18] = 0x45;
        pkt[20..22].copy_from_slice(&20u16.to_be_bytes());
        pkt[26] = 64;

        let mut out = vec![0u8; 128];
        // 1. Initial forwarding uses MAC A.
        match process_mpls_ingress(&pkt, 10, &forwarding.mpls, &mut out, |nh| {
            resolve_live_mpls_path_mac(nh, &forwarding, &batch_ha, 10, &dynamic)
        }) {
            MplsIngressOutcome::Transmit { .. } => assert_eq!(&out[0..6], &mac_a),
            other => panic!("initial MPLS swap must transmit with MAC A, got {other:?}"),
        }

        // 2. Incremental neighbor replacement (A -> B) WITHOUT rebuilding LFIB Arc.
        forwarding
            .neighbors
            .insert((11, nh_ip), NeighborEntry { mac: mac_b });
        dynamic.insert_permanent((11, nh_ip), NeighborEntry { mac: mac_b });
        assert!(
            Arc::ptr_eq(&forwarding.mpls, &original_lfib),
            "LFIB Arc must not be rebuilt to observe incremental neighbor MAC replacement"
        );
        match process_mpls_ingress(&pkt, 10, &forwarding.mpls, &mut out, |nh| {
            resolve_live_mpls_path_mac(nh, &forwarding, &batch_ha, 10, &dynamic)
        }) {
            MplsIngressOutcome::Transmit { .. } => {
                assert_eq!(&out[0..6], &mac_b, "MPLS must immediately switch to MAC B");
            }
            other => panic!("replaced neighbor must transmit with MAC B, got {other:?}"),
        }

        // 3. Incremental withdrawal of a non-permanent neighbor WITHOUT rebuilding LFIB Arc
        //    must stop selecting the path (Drop(NoNeighbor)), never falling back to copied MAC A.
        let dynamic_withdrawn = Arc::new(ShardedNeighborMap::new());
        dynamic_withdrawn.insert((11, nh_ip), NeighborEntry { mac: mac_b });
        forwarding.neighbors.remove(&(11, nh_ip));
        dynamic_withdrawn.remove(&(11, nh_ip));
        assert!(Arc::ptr_eq(&forwarding.mpls, &original_lfib));
        assert_eq!(
            process_mpls_ingress(&pkt, 10, &forwarding.mpls, &mut out, |nh| {
                resolve_live_mpls_path_mac(nh, &forwarding, &batch_ha, 10, &dynamic_withdrawn)
            }),
            MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor),
            "withdrawn neighbor must not fall back to stale copied dst_mac"
        );
    }

    #[test]
    fn mpls_wcmp_excludes_link_down_egress_and_restores_on_up_19667() {
        use crate::afxdp::forwarding_build::build_forwarding_state;
        use crate::mpls::MplsLabelWord;
        use crate::protocol::{
            ConfigSnapshot, InterfaceSnapshot, MplsConfigSnapshot, MplsLabelRouteSnapshot,
            NeighborSnapshot,
        };
        use std::collections::BTreeMap;

        let build_snap = |link11_up: bool| ConfigSnapshot {
            interfaces: vec![
                InterfaceSnapshot {
                    name: "ge-0/0/0.0".into(),
                    linux_name: "ge-0-0-0".into(),
                    ifindex: 10,
                    hardware_addr: "02:00:00:00:00:0a".into(),
                    mtu: 1500,
                    family_mpls: true,
                    link_up: Some(true),
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/1.0".into(),
                    linux_name: "ge-0-0-1".into(),
                    ifindex: 11,
                    hardware_addr: "02:00:00:00:00:0b".into(),
                    mtu: 1500,
                    family_mpls: true,
                    link_up: Some(link11_up),
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/2.0".into(),
                    linux_name: "ge-0-0-2".into(),
                    ifindex: 12,
                    hardware_addr: "02:00:00:00:00:0c".into(),
                    mtu: 1500,
                    family_mpls: true,
                    link_up: Some(true),
                    ..Default::default()
                },
            ],
            neighbors: vec![
                NeighborSnapshot {
                    ifindex: 11,
                    ip: "10.0.0.2".into(),
                    mac: "02:aa:00:00:00:11".into(),
                    state: "permanent".into(),
                    ..Default::default()
                },
                NeighborSnapshot {
                    ifindex: 12,
                    ip: "10.0.0.6".into(),
                    mac: "02:bb:00:00:00:12".into(),
                    state: "permanent".into(),
                    ..Default::default()
                },
            ],
            mpls: Some(MplsConfigSnapshot {
                enabled_interfaces: vec![
                    "ge-0/0/0.0".into(),
                    "ge-0/0/1.0".into(),
                    "ge-0/0/2.0".into(),
                ],
                label_routes: vec![MplsLabelRouteSnapshot {
                    in_label: 100,
                    action: "swap".into(),
                    out_labels: vec![200],
                    path_out_labels: vec![vec![201], vec![202]],
                    next_hops: vec!["10.0.0.2".into(), "10.0.0.6".into()],
                    next_hop_weights: vec![3, 1],
                    egress_interfaces: vec!["ge-0/0/1.0".into(), "ge-0/0/2.0".into()],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };

        let dynamic = Arc::new(ShardedNeighborMap::new());
        let ha_state: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
        let batch_ha = BatchHaTable::from_map(&ha_state);
        let run_flows = |fwd: &ForwardingState| -> (usize, usize) {
            let mut hit_11 = 0usize;
            let mut hit_12 = 0usize;
            let mut out = vec![0u8; 128];
            for i in 1u8..=64 {
                let mut pkt = vec![0u8; 14 + 4 + 20];
                pkt[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
                pkt[6..12].copy_from_slice(&[0x02, 0x99, 0x00, 0x00, 0x00, i]);
                pkt[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
                let word = MplsLabelWord {
                    label: 100,
                    tc: 0,
                    bos: true,
                    ttl: 64,
                };
                pkt[14..18].copy_from_slice(&word.encode());
                pkt[18] = 0x45;
                pkt[20..22].copy_from_slice(&20u16.to_be_bytes());
                pkt[26] = 64;
                pkt[30..34].copy_from_slice(&[10, 1, 0, i]);
                pkt[34..38].copy_from_slice(&[10, 2, 0, i]);
                match process_mpls_ingress(&pkt, 10, &fwd.mpls, &mut out, |nh| {
                    resolve_live_mpls_path_mac(nh, fwd, &batch_ha, 10, &dynamic)
                }) {
                    MplsIngressOutcome::Transmit {
                        egress_ifindex: 11 | 110,
                        ..
                    } => hit_11 += 1,
                    MplsIngressOutcome::Transmit {
                        egress_ifindex: 12, ..
                    } => hit_12 += 1,
                    other => panic!("unexpected MPLS outcome: {other:?}"),
                }
            }
            (hit_11, hit_12)
        };

        // 1. Both links up -> both weighted paths receive flows.
        let fwd_up = build_forwarding_state(&build_snap(true));
        let (up11, up12) = run_flows(&fwd_up);
        assert!(
            up11 > 0 && up12 > 0,
            "expected both up links selected, got ({up11}, {up12})"
        );

        // 2. Link 11 carrier down (permanent neighbor still present) -> ZERO selections on 11, ALL 64 on 12.
        let fwd_down = build_forwarding_state(&build_snap(false));
        assert!(fwd_down.egress_link_down.contains(&11));
        let (down11, down12) = run_flows(&fwd_down);
        assert_eq!(
            down11, 0,
            "carrier-down link 11 must receive zero WCMP selections"
        );
        assert_eq!(
            down12, 64,
            "healthy alternate link 12 must receive all 64 flows"
        );

        // 3. Link 11 carrier restored -> weighted selection resumes on 11.
        let fwd_back = build_forwarding_state(&build_snap(true));
        assert!(!fwd_back.egress_link_down.contains(&11));
        let (back11, back12) = run_flows(&fwd_back);
        assert!(
            back11 > 0 && back12 > 0,
            "expected link 11 restored in WCMP, got ({back11}, {back12})"
        );

        // 4. Verify single-evaluation HPC invariant (#19666/#19667): each candidate
        //    resolves at most once per packet (2 calls for 2-way WCMP, not 2*N+1 = 5).
        let resolve_calls = std::cell::Cell::new(0usize);
        let mut pkt1 = vec![0u8; 14 + 4 + 20];
        pkt1[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
        pkt1[6..12].copy_from_slice(&[0x02, 0x99, 0x00, 0x00, 0x00, 0x01]);
        pkt1[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        pkt1[14..18].copy_from_slice(
            &MplsLabelWord {
                label: 100,
                tc: 0,
                bos: true,
                ttl: 64,
            }
            .encode(),
        );
        pkt1[18] = 0x45;
        pkt1[20..22].copy_from_slice(&20u16.to_be_bytes());
        pkt1[26] = 64;
        let mut out1 = vec![0u8; 128];
        let _ = process_mpls_ingress(&pkt1, 10, &fwd_back.mpls, &mut out1, |nh| {
            resolve_calls.set(resolve_calls.get() + 1);
            resolve_live_mpls_path_mac(nh, &fwd_back, &batch_ha, 10, &dynamic)
        });
        assert_eq!(
            resolve_calls.get(),
            2,
            "select_nexthop_resolved must evaluate each WCMP candidate at most once"
        );

        // 5. Parent physical tx_ifindex carrier-down excludes a VLAN subinterface path
        //    even when the subinterface row itself reports link_up = Some(true).
        let snap_vlan_parent_down = ConfigSnapshot {
            interfaces: vec![
                InterfaceSnapshot {
                    name: "ge-0/0/0.0".into(),
                    linux_name: "ge-0-0-0".into(),
                    ifindex: 10,
                    hardware_addr: "02:00:00:00:00:0a".into(),
                    mtu: 1500,
                    family_mpls: true,
                    link_up: Some(true),
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/1".into(),
                    linux_name: "ge-0-0-1".into(),
                    ifindex: 11,
                    hardware_addr: "02:00:00:00:00:0b".into(),
                    mtu: 1500,
                    link_up: Some(false),
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/1.100".into(),
                    linux_name: "ge-0-0-1.100".into(),
                    parent_linux_name: "ge-0-0-1".into(),
                    ifindex: 110,
                    parent_ifindex: 11,
                    vlan_id: 100,
                    hardware_addr: "02:00:00:00:00:0b".into(),
                    mtu: 1500,
                    family_mpls: true,
                    link_up: Some(true),
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/2.0".into(),
                    linux_name: "ge-0-0-2".into(),
                    ifindex: 12,
                    hardware_addr: "02:00:00:00:00:0c".into(),
                    mtu: 1500,
                    family_mpls: true,
                    link_up: Some(true),
                    ..Default::default()
                },
            ],
            neighbors: vec![
                NeighborSnapshot {
                    ifindex: 110,
                    ip: "10.0.0.2".into(),
                    mac: "02:aa:00:00:00:11".into(),
                    state: "permanent".into(),
                    ..Default::default()
                },
                NeighborSnapshot {
                    ifindex: 12,
                    ip: "10.0.0.6".into(),
                    mac: "02:bb:00:00:00:12".into(),
                    state: "permanent".into(),
                    ..Default::default()
                },
            ],
            mpls: Some(MplsConfigSnapshot {
                enabled_interfaces: vec![
                    "ge-0/0/0.0".into(),
                    "ge-0/0/1.100".into(),
                    "ge-0/0/2.0".into(),
                ],
                label_routes: vec![MplsLabelRouteSnapshot {
                    in_label: 100,
                    action: "swap".into(),
                    out_labels: vec![200],
                    path_out_labels: vec![vec![201], vec![202]],
                    next_hops: vec!["10.0.0.2".into(), "10.0.0.6".into()],
                    next_hop_weights: vec![3, 1],
                    egress_interfaces: vec!["ge-0/0/1.100".into(), "ge-0/0/2.0".into()],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let fwd_parent_down = build_forwarding_state(&snap_vlan_parent_down);
        assert!(fwd_parent_down.egress_link_down.contains(&11));
        assert!(!fwd_parent_down.egress_link_down.contains(&110));
        let (p_sub, p_alt) = run_flows(&fwd_parent_down);
        assert_eq!(
            p_sub, 0,
            "VLAN subinterface on carrier-down parent tx_ifindex must be excluded"
        );
        assert_eq!(
            p_alt, 64,
            "healthy alternate link 12 must receive all 64 flows"
        );
    }
}
