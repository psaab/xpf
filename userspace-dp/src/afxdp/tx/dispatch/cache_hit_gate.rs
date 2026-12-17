//! Flow-cache hit pending-forward detour gate (#20429).
//!
//! Single canonical source for whether a flow-cache hit must bypass the inline
//! rewrite path and enter `enqueue_pending_forwards` (for Tailscale, MPLS
//! imposition, QinQ egress tagging, `lt-*` loopback peer re-injection, NAT64,
//! native tunnels, or MTU/segmentation/PTB handling). Consumed by both
//! `poll_descriptor/flow_cache_hit.rs` (with memoized `egress_mtu` and
//! `parsed_l3_info`) and `flow_cache_hit_requires_pending_forward`.

#[cfg(test)]
use super::forwarded_egress_mtu;
use super::{
    EgressMtuDecision, ForwardPacketMeta, ForwardingState, SessionDecision,
    forwarded_egress_mtu_decision, frame_l3_offset,
};

use crate::afxdp::poll_descriptor::BatchFeatureFlags;

/// Shared encapsulation check forcing a flow-cache hit onto the pending-forward
/// dispatcher (#20429), gated by the per-batch [`BatchFeatureFlags`] bitmask so
/// plain L3 forwarding collapses all four encapsulation/detour checks into a
/// single register bit-test with zero atomic loads.
#[inline(always)]
pub(in crate::afxdp) fn flow_cache_hit_encap_requires_pending_forward_with_features(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    mpls_dst: Option<(std::net::IpAddr, u32)>,
    features: BatchFeatureFlags,
) -> bool {
    if !features.has_any_encap_detour() {
        return false;
    }
    if features.has_tailscale()
        && forwarding
            .tailscale
            .matches_egress_ifindex_in(forwarding, decision.resolution.egress_ifindex)
    {
        return true;
    }
    if features.has_qinq_egress()
        && forwarding
            .parity
            .qinq_egress_tag(decision.resolution.egress_ifindex)
            .is_some()
    {
        return true;
    }
    if features.has_loopback_peers()
        && forwarding
            .parity
            .loopback_peer(decision.resolution.egress_ifindex)
            .is_some()
    {
        return true;
    }
    if features.has_mpls()
        && let Some((dst_ip, routing_domain)) = mpls_dst
        && crate::afxdp::mpls_stage::decision_has_mpls_imposition(
            decision,
            dst_ip,
            routing_domain,
            forwarding,
        )
    {
        return true;
    }
    false
}

/// Live-path decision for whether a flow-cache hit must detour to
/// `enqueue_pending_forwards` (#20429), using batch-hoisted
/// [`BatchFeatureFlags`] to eliminate per-packet atomic loads and collapse
/// encapsulation checks on the established-flow fast path.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(in crate::afxdp) fn flow_cache_hit_requires_pending_forward_with_features(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    egress_mtu: usize,
    parsed_l3_ip_len: Option<u16>,
    mpls_dst: Option<(std::net::IpAddr, u32)>,
    features: BatchFeatureFlags,
) -> bool {
    if flow_cache_hit_encap_requires_pending_forward_with_features(
        decision, forwarding, mpls_dst, features,
    ) {
        return true;
    }
    if let Some(ip_declared_len) = parsed_l3_ip_len {
        if decision.nat.nat64
            || decision.resolution.tunnel_endpoint_id != 0
            || decision.resolution.fabric_redirect_peer_nat64()
        {
            return true;
        }
        if egress_mtu == 0 || usize::from(ip_declared_len) <= egress_mtu {
            return false;
        }
    }
    flow_cache_hit_requires_pending_forward_with_mtu(frame, meta, decision, egress_mtu)
}

/// Test-facing wrapper that derives [`BatchFeatureFlags`] directly from
/// `forwarding` while sharing the exact live-path gate above (#20429).
#[cfg(test)]
#[inline(always)]
pub(in crate::afxdp) fn flow_cache_hit_requires_pending_forward_with_hints(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    egress_mtu: usize,
    parsed_l3_ip_len: Option<u16>,
    mpls_dst: Option<(std::net::IpAddr, u32)>,
) -> bool {
    flow_cache_hit_requires_pending_forward_with_features(
        frame,
        meta,
        decision,
        forwarding,
        egress_mtu,
        parsed_l3_ip_len,
        mpls_dst,
        BatchFeatureFlags::from_forwarding(forwarding),
    )
}

/// Whether a cache hit can skip the pending-forward dispatcher.
///
/// The inline rewrite path is valid only when the plain egress MTU decision is
/// `Forward`. Every oversized decision reaches the dispatcher, where TCP
/// segmentation runs before PTB handling. NAT64 is not currently cacheable,
/// and native tunnels / Tailscale / MPLS / QinQ / `lt-*` require the
/// dispatcher's encapsulation and PMTUD path.
#[cfg(test)]
#[inline(always)]
pub(in crate::afxdp) fn flow_cache_hit_requires_pending_forward(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> bool {
    let meta = meta.into();
    let mpls_dst = if forwarding.has_mpls {
        let l3 = frame_l3_offset(frame).or_else(|| {
            crate::afxdp::frame::nibble_trusted_stamp(frame, meta.l3_offset, meta.addr_family)
        });
        l3.and_then(|off| {
            let ip = frame.get(off..)?;
            match ip.first()? >> 4 {
                4 if ip.len() >= 20 => Some((
                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19])),
                    decision.install_table_domain,
                )),
                6 if ip.len() >= 40 => {
                    let bytes: [u8; 16] = ip[24..40].try_into().ok()?;
                    Some((
                        std::net::IpAddr::V6(std::net::Ipv6Addr::from(bytes)),
                        decision.install_table_domain,
                    ))
                }
                _ => None,
            }
        })
    } else {
        None
    };
    let mtu = forwarded_egress_mtu(decision, forwarding);
    flow_cache_hit_requires_pending_forward_with_hints(
        frame, meta, decision, forwarding, mtu, None, mpls_dst,
    )
}

#[inline(always)]
pub(in crate::afxdp) fn flow_cache_hit_requires_pending_forward_with_mtu(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    egress_mtu: usize,
) -> bool {
    let meta = meta.into();
    if decision.nat.nat64
        || decision.resolution.tunnel_endpoint_id != 0
        || decision.resolution.fabric_redirect_peer_nat64()
    {
        return true;
    }
    let l3_offset = frame_l3_offset(frame).or_else(|| {
        crate::afxdp::frame::nibble_trusted_stamp(frame, meta.l3_offset, meta.addr_family)
    });
    let Some(l3_offset) = l3_offset else {
        return false;
    };
    !matches!(
        forwarded_egress_mtu_decision(frame, l3_offset, meta.addr_family, egress_mtu),
        EgressMtuDecision::Forward
    )
}
