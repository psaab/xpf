//! AF_XDP worker integration for MPLS ingress (0x8847/0x8848) and IP-to-MPLS imposition.
//!
//! Zero fast-path overhead when MPLS is disabled: callers gate entry on the
//! inline `forwarding.has_mpls` boolean (no `Arc<MplsLfib>` pointer chase) plus
//! `is_mpls_frame_inline` before invoking any `#[cold]` function in this module.

use std::cell::{Cell, RefCell};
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

    let (outcome, _) = resolve_and_probe_mpls_ingress_with(
        raw_frame,
        logical_ingress_ifindex,
        now_secs,
        crate::afxdp::neighbor::monotonic_nanos,
        batch_ha,
        dynamic_neighbors,
        forwarding,
        &mut pooled,
        |budget, key, now_ns| {
            crate::afxdp::neighbor_probe_budget::try_trigger_budgeted_kernel_probe(
                budget,
                forwarding,
                dynamic_neighbors,
                key,
                false,
                now_ns,
            )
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
            let Some(next_meta) = build_disposed_ip_meta(meta, &frame, l2_len, is_ipv6) else {
                return MplsStageOutcome::HandledRecycle;
            };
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
        MplsIngressOutcome::Drop(_reason) => {
            crate::afxdp::cos::redirect_pool::recycle(pooled);
            MplsStageOutcome::HandledRecycle
        }
    }
}

/// #19973: stack-allocated fixed collector of unresolved active link-up WCMP
/// next-hop candidates (zero heap allocation).
const MPLS_UNRESOLVED_CANDIDATES_CAP: usize = 8;

struct UnresolvedMplsCandidates {
    keys: [(i32, IpAddr); MPLS_UNRESOLVED_CANDIDATES_CAP],
    len: usize,
}

impl UnresolvedMplsCandidates {
    #[inline]
    fn new() -> Self {
        Self {
            keys: [(0, IpAddr::V4(Ipv4Addr::UNSPECIFIED)); MPLS_UNRESOLVED_CANDIDATES_CAP],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, key: (i32, IpAddr)) {
        if self.len >= MPLS_UNRESOLVED_CANDIDATES_CAP {
            return;
        }
        if self.keys[..self.len].contains(&key) {
            return;
        }
        self.keys[self.len] = key;
        self.len += 1;
    }

    #[inline]
    fn as_slice(&self) -> &[(i32, IpAddr)] {
        &self.keys[..self.len]
    }
}

/// Checks HA active RG, egress operational link availability (#19667), and
/// resolves authoritative live neighbor MAC for one WCMP candidate against
/// `forwarding.neighbors` and `dynamic_neighbors` (#19666), allocation-free.
/// Records up to 8 unresolved active link-up `next_hop_ip` candidates so #19973
/// probes ALL unresolved WCMP siblings without probing standby, link-down, or
/// static-MAC paths.
#[cfg(test)]
#[inline]
fn resolve_live_mpls_path_mac(
    nh: &MplsNexthop,
    forwarding: &ForwardingState,
    batch_ha: &BatchHaTable<'_>,
    now_secs: u64,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) -> Option<[u8; 6]> {
    resolve_live_mpls_path_mac_tracking(nh, forwarding, batch_ha, now_secs, dynamic_neighbors, None)
}

#[inline]
fn resolve_live_mpls_path_mac_tracking(
    nh: &MplsNexthop,
    forwarding: &ForwardingState,
    batch_ha: &BatchHaTable<'_>,
    now_secs: u64,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    unresolved: Option<&mut UnresolvedMplsCandidates>,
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
        let mac = crate::afxdp::forwarding::lookup_neighbor_entry(
            forwarding,
            Some(dynamic_neighbors),
            nh.egress_ifindex,
            ip,
        )
        .map(|entry| entry.mac)
        .filter(|&mac| is_valid_unicast_mac(mac));
        if mac.is_none()
            && let Some(collector) = unresolved
        {
            collector.push((nh.egress_ifindex, ip));
        }
        return mac;
    }
    if is_valid_unicast_mac(nh.dst_mac) {
        return Some(nh.dst_mac);
    }
    None
}

/// #19973: worker-local budgeted ARP/NDP prober for unresolved MPLS swap/PHP
/// next hops. Combines a 500ms per-key inline throttle with the canonical
/// #19232 `NeighborProbeBudget` (zero locks, zero per-packet heap allocs).
const MPLS_NEIGH_PROBE_THROTTLE_NS: u64 = 500_000_000;
const MPLS_NEIGH_RECENT_CAP: usize = 32;

struct MplsNeighborProber {
    budget: crate::afxdp::neighbor_probe_budget::NeighborProbeBudget,
    recent: [(i32, IpAddr, u64, bool); MPLS_NEIGH_RECENT_CAP],
    cursor: usize,
    outstanding_count: usize,
}

impl MplsNeighborProber {
    fn new() -> Self {
        Self {
            budget: crate::afxdp::neighbor_probe_budget::NeighborProbeBudget::new(),
            recent: [(0, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, false); MPLS_NEIGH_RECENT_CAP],
            cursor: 0,
            outstanding_count: 0,
        }
    }

    fn is_throttled(&self, key: (i32, IpAddr), now_ns: u64) -> bool {
        self.recent.iter().any(|&(ifidx, ip, ts, _)| {
            ifidx == key.0
                && ip == key.1
                && ts != 0
                && now_ns.saturating_sub(ts) < MPLS_NEIGH_PROBE_THROTTLE_NS
        })
    }

    fn record_probe(&mut self, key: (i32, IpAddr), now_ns: u64) {
        if let Some(slot) = self
            .recent
            .iter_mut()
            .find(|s| s.0 == key.0 && s.1 == key.1)
        {
            slot.2 = now_ns;
            if !slot.3 {
                slot.3 = true;
                self.outstanding_count += 1;
            }
            return;
        }
        let prev_outstanding = self.recent[self.cursor].3;
        self.recent[self.cursor] = (key.0, key.1, now_ns, true);
        self.cursor = (self.cursor + 1) % MPLS_NEIGH_RECENT_CAP;
        if !prev_outstanding {
            self.outstanding_count += 1;
        }
    }

    fn mark_resolved(&mut self, key: (i32, IpAddr)) -> bool {
        self.budget.mark_resolved(key);
        for slot in &mut self.recent {
            if slot.3 && slot.0 == key.0 && slot.1 == key.1 {
                slot.2 = 0;
                slot.3 = false;
                self.outstanding_count = self.outstanding_count.saturating_sub(1);
            }
        }
        self.outstanding_count > 0
    }
}

thread_local! {
    static MPLS_NEIGH_PROBER: RefCell<Option<MplsNeighborProber>> = const { RefCell::new(None) };
    static MPLS_NEIGH_HAS_OUTSTANDING: Cell<bool> = const { Cell::new(false) };
}

#[inline]
fn mark_mpls_neighbor_resolved(key: (i32, IpAddr)) {
    if !MPLS_NEIGH_HAS_OUTSTANDING.get() {
        return;
    }
    MPLS_NEIGH_PROBER.with(|cell| {
        if let Some(prober) = cell.borrow_mut().as_mut() {
            let still_outstanding = prober.mark_resolved(key);
            MPLS_NEIGH_HAS_OUTSTANDING.set(still_outstanding);
        }
    });
}

#[cold]
#[inline(never)]
fn probe_unresolved_mpls_candidates_with<F>(
    candidates: &[(i32, IpAddr)],
    now_ns: u64,
    mut emit_probe: F,
) -> usize
where
    F: FnMut(
        &mut crate::afxdp::neighbor_probe_budget::NeighborProbeBudget,
        (i32, IpAddr),
        u64,
    ) -> crate::afxdp::neighbor_probe_budget::ProbeAttemptOutcome,
{
    MPLS_NEIGH_PROBER.with(|cell| {
        let mut guard = cell.borrow_mut();
        let prober = guard.get_or_insert_with(MplsNeighborProber::new);
        let mut probed = 0usize;
        for &key in candidates {
            if prober.is_throttled(key, now_ns) {
                continue;
            }
            let outcome = emit_probe(&mut prober.budget, key, now_ns);
            if outcome != crate::afxdp::neighbor_probe_budget::ProbeAttemptOutcome::BudgetDenied {
                prober.record_probe(key, now_ns);
                MPLS_NEIGH_HAS_OUTSTANDING.set(true);
                if outcome == crate::afxdp::neighbor_probe_budget::ProbeAttemptOutcome::Probed {
                    probed += 1;
                }
            }
        }
        probed
    })
}

/// Shared production MPLS ingress resolution + WCMP neighbor-probe dispatch
/// helper (#19973): probes ALL unresolved active link-up WCMP candidates on
/// both `NoNeighbor` drops and partial-resolution `Transmit` outcomes.
#[allow(clippy::too_many_arguments)]
fn resolve_and_probe_mpls_ingress_with<F>(
    raw_frame: &[u8],
    logical_ingress_ifindex: i32,
    now_secs: u64,
    now_ns_fn: impl FnOnce() -> u64,
    batch_ha: &BatchHaTable<'_>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    forwarding: &ForwardingState,
    out: &mut [u8],
    emit_probe: F,
) -> (MplsIngressOutcome, usize)
where
    F: FnMut(
        &mut crate::afxdp::neighbor_probe_budget::NeighborProbeBudget,
        (i32, IpAddr),
        u64,
    ) -> crate::afxdp::neighbor_probe_budget::ProbeAttemptOutcome,
{
    let mut unresolved = UnresolvedMplsCandidates::new();
    let outcome = process_mpls_ingress(
        raw_frame,
        logical_ingress_ifindex,
        &forwarding.mpls,
        out,
        |nh: &MplsNexthop| {
            let mac = resolve_live_mpls_path_mac_tracking(
                nh,
                forwarding,
                batch_ha,
                now_secs,
                dynamic_neighbors,
                Some(&mut unresolved),
            );
            if mac.is_some()
                && let Some(ip) = nh.next_hop_ip
            {
                mark_mpls_neighbor_resolved((nh.egress_ifindex, ip));
            }
            mac
        },
    );
    let probed = if !unresolved.as_slice().is_empty()
        && matches!(
            outcome,
            MplsIngressOutcome::Transmit { .. }
                | MplsIngressOutcome::Drop(crate::mpls::lfib::MplsDropReason::NoNeighbor)
        ) {
        probe_unresolved_mpls_candidates_with(unresolved.as_slice(), now_ns_fn(), emit_probe)
    } else {
        0
    };
    (outcome, probed)
}

#[cfg(test)]
fn mpls_neigh_has_outstanding_for_test() -> bool {
    MPLS_NEIGH_HAS_OUTSTANDING.get()
}

#[cfg(test)]
fn reset_mpls_neigh_prober_for_test() {
    MPLS_NEIGH_HAS_OUTSTANDING.set(false);
    MPLS_NEIGH_PROBER.with(|cell| {
        *cell.borrow_mut() = None;
    });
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
    let inner = match raw_frame.get(inner_offset..) {
        Some(slice) if !slice.is_empty() => slice,
        _ => return,
    };
    let is_ipv6 = (inner[0] >> 4) == 6;
    let addr_family = if is_ipv6 {
        libc::AF_INET6 as u8
    } else if (inner[0] >> 4) == 4 {
        libc::AF_INET as u8
    } else {
        return;
    };
    // #20430: enforce the full shared ICMP-error suppression gate (L2 group,
    // non-first fragment, invalid source/dest, and IPv4 subnet-directed
    // broadcast source/dest) BEFORE building or consuming a rate-limit token.
    if let Some(eth_dst) = raw_frame.get(0..6).and_then(|s| <&[u8; 6]>::try_from(s).ok())
        && crate::afxdp::frame::l2_dst_is_group_or_broadcast(eth_dst)
    {
        return;
    }
    if crate::afxdp::frame::is_non_first_fragment(inner, addr_family)
        || crate::afxdp::frame::source_is_invalid_for_icmp_error(addr_family, inner)
        || crate::afxdp::frame::dest_is_multicast_or_broadcast(addr_family, inner)
    {
        return;
    }
    if !is_ipv6 {
        let icmp_table = crate::afxdp::frame::icmp_error_table_for_meta(
            forwarding,
            logical_ingress_ifindex,
            ingress_egress.map(|e| e.vlan_id).unwrap_or(0),
        );
        if crate::afxdp::frame::src_is_directed_broadcast(forwarding, inner, icmp_table)
            || crate::afxdp::frame::dest_is_directed_broadcast(forwarding, inner, icmp_table)
        {
            return;
        }
    }

    let inner_src_ip = extract_inner_src_ip(raw_frame, inner_offset);
    let local_v4 = select_mpls_icmp_local_v4(forwarding, logical_ingress_ifindex);
    let local_v6 = select_mpls_icmp_local_v6(forwarding, logical_ingress_ifindex, inner_src_ip);

    // #20430: prove the ICMP Time Exceeded reply is eligible and buildable
    // BEFORE consuming a shared generated-error rate-limit token.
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
    let from_zone_id = ingress_egress.map(|e| e.zone_id).unwrap_or(0);
    if !crate::afxdp::icmp_ratelimit::allow_generated_error_zoned(
        forwarding,
        crate::afxdp::icmp_ratelimit::GeneratedErrorReason::TimeExceeded,
        from_zone_id,
        inner_src_ip,
    ) {
        return;
    }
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

/// #20424: Scope-aware IPv4 source selection for MPLS ICMPv4 Time Exceeded.
fn select_mpls_icmp_local_v4(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
) -> Option<Ipv4Addr> {
    let is_peer_owned = |ifidx: i32, host: Ipv4Addr| {
        forwarding.connected_v4_peer_owned.iter().any(|h| h.ifindex == ifidx && h.host == host)
    };
    if let Some(p) = forwarding.egress.get(&ingress_ifindex).and_then(|e| e.primary_v4)
        && !is_peer_owned(ingress_ifindex, p)
    {
        return Some(p);
    }
    forwarding.connected_v4.iter().find(|c| c.ifindex == ingress_ifindex && !is_peer_owned(c.ifindex, c.host)).map(|c| c.host)
}

/// #20424: Scope-aware IPv6 source selection for MPLS ICMPv6 Time Exceeded
/// (mirrors `icmp_ptb::build_packet_too_big_v6`). Never selects a link-local
/// source for an off-link traceroute origin (RFC 4291 §2.5.6) or a peer-owned
/// HA address (#19171); prefers ingress `primary_v6` / non-LL connected row,
/// then falls back to same-instance `lo0` and other non-LL addresses.
fn select_mpls_icmp_local_v6(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    inner_src_ip: Option<IpAddr>,
) -> Option<Ipv6Addr> {
    let reply_dst_is_ll =
        matches!(inner_src_ip, Some(IpAddr::V6(v6)) if v6.is_unicast_link_local());
    let is_peer_owned = |ifidx: i32, host: Ipv6Addr| {
        forwarding.connected_v6_peer_owned.iter().any(|h| h.ifindex == ifidx && h.host == host)
    };
    if let Some(p) = forwarding.egress.get(&ingress_ifindex).and_then(|e| e.primary_v6)
        && !is_peer_owned(ingress_ifindex, p)
        && (!p.is_unicast_link_local() || reply_dst_is_ll)
    {
        return Some(p);
    }
    let mut ingress_ll: Option<Ipv6Addr> = None;
    for c in &forwarding.connected_v6 {
        if c.ifindex != ingress_ifindex || is_peer_owned(c.ifindex, c.host) { continue; }
        if !c.host.is_unicast_link_local() { return Some(c.host); }
        if reply_dst_is_ll && ingress_ll.is_none() { ingress_ll = Some(c.host); }
    }
    if ingress_ll.is_some() { return ingress_ll; }
    let routing_instance = forwarding.ifindex_to_routing_instance.get(&ingress_ifindex).map(String::as_str).unwrap_or("");
    let (mut loopback_primary, mut interface_primary) = (None, None);
    for connected in &forwarding.connected_v6 {
        if is_peer_owned(connected.ifindex, connected.host) { continue; }
        let in_inst = if routing_instance.is_empty() {
            connected.table.is_empty() || connected.table == "inet6.0"
        } else {
            connected.table.strip_suffix(".inet6.0") == Some(routing_instance)
        };
        let conn_inst = forwarding.ifindex_to_routing_instance.get(&connected.ifindex).map(String::as_str).unwrap_or("");
        if !in_inst || conn_inst != routing_instance { continue; }
        let source = forwarding.egress.get(&connected.ifindex)
            .and_then(|e| e.primary_v6)
            .filter(|a| !a.is_unicast_link_local() && !is_peer_owned(connected.ifindex, *a))
            .unwrap_or(connected.host);
        if source.is_unicast_link_local() { continue; }
        let name = forwarding.ifindex_to_config_name.get(&connected.ifindex).map(String::as_str).unwrap_or("");
        let slot = if name == "lo0" || name.starts_with("lo0.") { &mut loopback_primary } else { &mut interface_primary };
        if slot.is_none() { *slot = Some(source); }
    }
    loopback_primary.or(interface_primary)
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
/// Returns `None` (fail closed) on malformed or unresolved IPv6 extension chains (#20002).
pub(in crate::afxdp) fn build_disposed_ip_meta(
    meta: UserspaceDpMeta,
    frame: &[u8],
    l2_len: usize,
    is_ipv6: bool,
) -> Option<UserspaceDpMeta> {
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

    let (l4_off, payload_off, l3_end, is_non_first_frag) = if is_ipv6 {
        if frame.len() < l2_len + 40 {
            return None;
        }
        let trimmed = crate::afxdp::frame::packet_trimmed_len(
            &frame[l2_len..],
            libc::AF_INET6 as u8,
        )?;
        let end = l2_len.checked_add(trimmed)?;
        let tc = ((frame[l2_len] & 0x0f) << 4) | (frame[l2_len + 1] >> 4);
        next.dscp = tc >> 2;
        let (protocol, rel_l4, rel_payload) = crate::afxdp::frame::parse_inner_protocol_and_offsets(
            &frame[l2_len..end],
            libc::AF_INET6 as u8,
        )?;
        next.protocol = protocol;
        next.flow_src_addr
            .copy_from_slice(&frame[l2_len + 8..l2_len + 24]);
        next.flow_dst_addr
            .copy_from_slice(&frame[l2_len + 24..l2_len + 40]);
        let non_first = protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
        (
            l2_len + usize::from(rel_l4),
            l2_len + usize::from(rel_payload),
            end,
            non_first,
        )
    } else {
        if frame.len() < l2_len + 20 {
            return None;
        }
        let ihl = (((frame[l2_len] & 0x0f) as usize) * 4).max(20);
        if frame.len() < l2_len + ihl {
            return None;
        }
        let non_first = (frame[l2_len + 6] & 0x1f) != 0 || frame[l2_len + 7] != 0;
        next.dscp = frame[l2_len + 1] >> 2;
        next.protocol = if non_first {
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4
        } else {
            frame[l2_len + 9]
        };
        next.flow_src_addr = [0u8; 16];
        next.flow_dst_addr = [0u8; 16];
        next.flow_src_addr[..4].copy_from_slice(&frame[l2_len + 12..l2_len + 16]);
        next.flow_dst_addr[..4].copy_from_slice(&frame[l2_len + 16..l2_len + 20]);
        (l2_len + ihl, l2_len + ihl, frame.len(), non_first)
    };
    next.l4_offset = l4_off as u16;
    next.payload_offset = payload_off as u16;

    if !is_non_first_frag && (next.protocol == 6 || next.protocol == 17) && l3_end >= l4_off + 4 {
        next.flow_src_port = u16::from_be_bytes([frame[l4_off], frame[l4_off + 1]]);
        next.flow_dst_port = u16::from_be_bytes([frame[l4_off + 2], frame[l4_off + 3]]);
        if next.protocol == 6 {
            if l3_end >= l4_off + 14 {
                next.tcp_flags = frame[l4_off + 13];
            } else {
                next.tcp_flags_unknown = 1;
            }
        }
    }
    Some(next)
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

/// #20029: resolve the winning FIB route's `(resolving_domain, prefix_len)`
/// before querying `MplsLfib` so an unlabelled more-specific route never
/// inherits a broader labelled route's stack and leaked / next-table routes
/// impose labels from the target table.
#[inline]
fn lookup_resolved_imposition<'a>(
    dst_ip: IpAddr,
    initial_domain: u32,
    egress_ifindex: i32,
    next_hop: Option<IpAddr>,
    forwarding: &'a ForwardingState,
) -> Option<&'a crate::mpls::MplsImpositionEntry> {
    if !forwarding
        .mpls
        .has_imposition_candidate(dst_ip, egress_ifindex, next_hop)
    {
        return None;
    }
    let (domain, min_prefix_len) =
        crate::afxdp::forwarding::resolve_winning_route_for_mpls_imposition(
            forwarding,
            dst_ip,
            initial_domain,
        )?;
    forwarding.mpls.lookup_imposition_with_min_prefix_len(
        dst_ip,
        domain,
        egress_ifindex,
        next_hop,
        min_prefix_len,
    )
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
    lookup_resolved_imposition(
        effective_dst,
        domain,
        decision.resolution.egress_ifindex,
        decision.resolution.next_hop,
        forwarding,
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
    lookup_resolved_imposition(
        dst_ip,
        domain,
        decision.resolution.egress_ifindex,
        decision.resolution.next_hop,
        forwarding,
    )
    .map(|imp| imp.out_labels.len() * MPLS_LABEL_BYTES)
    .unwrap_or(0)
}

/// Applies an MPLS VRF-pop target routing table when no explicit stateless PBR
/// routing-instance term matched (`pbr_matched == false`) and the filter did not
/// drop the packet (`RouteOverride::Drop`), preserving full stateless ACL
/// enforcement (`then { routing-instance X; discard|reject; }`).
///
/// #20267: an explicit MPLS target of domain `0` (`vrf default` / `inet.0`)
/// overrides a native ingress-interface VRF `RouteOverride::Table` with
/// `RouteOverride::None` (global table `inet.0`/`inet6.0`).
#[inline]
pub(in crate::afxdp) fn apply_mpls_vrf_fallback(
    route_override: crate::afxdp::forwarding::RouteOverride,
    pbr_matched: bool,
    mpls_vrf_disposition: &mut Option<(String, u32)>,
    forwarding: &ForwardingState,
) -> crate::afxdp::forwarding::RouteOverride {
    if pbr_matched || matches!(route_override, crate::afxdp::forwarding::RouteOverride::Drop) {
        return route_override;
    }
    let Some((vrf_table, domain)) = mpls_vrf_disposition.take() else {
        return route_override;
    };
    if domain == 0 {
        return crate::afxdp::forwarding::RouteOverride::None;
    }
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
    let Some(imp) = lookup_resolved_imposition(
        dst_ip,
        domain,
        decision.resolution.egress_ifindex,
        decision.resolution.next_hop,
        forwarding,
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
#[path = "../mpls/tests_stage.rs"]
mod mpls_stage_tests;

#[cfg(test)]
#[path = "../mpls/tests_c2_stage.rs"]
mod tests_c2_stage;
