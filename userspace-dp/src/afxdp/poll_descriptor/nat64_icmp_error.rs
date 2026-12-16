// #6472: NAT64 (cross-family) ICMP error translation on the FLOWLESS poll
// arm — the path every non-query ICMP error takes (#3290). RFC 7915
// §4.2/§5.2 PMTUD, traceroute, and destination-unreachable signaling across
// the NAT64 boundary.
//
// Reachability bug this fixes: the RFC 7915 translators in `nat64.rs` were
// previously callable only via `build_nat64_forwarded_frame`, which runs on
// the FLOW-BACKED path — an ICMP error never has a flow, so PTB /
// Time-Exceeded / Dest-Unreachable toward a NAT64 session never reached
// them. The same-family #5690 reversal matched the NAT64 session but its
// single-family builders declined the cross-family `original_src`
// (`builders.rs` returns `None`), and the flowless L3 enforcement that
// followed dropped the error: a v4 error to the pool address resolved
// MissingNeighbor (the pool address is not a local v4 socket), a v6 error
// to the synthetic Pref64 destination resolved NoRoute. PMTUD and
// traceroute were dead across the boundary despite the #2219 doc claim.
//
// This arm runs BEFORE the same-family #5690 reversal and is NOT gated on
// `allow_embedded_icmp`: translating errors for the translator's OWN
// admitted sessions is core NAT64 translator behavior (RFC 7915 §4.2/§5.2),
// not the optional third-party embedded-ICMP passthrough that flag
// controls. Ordering is safe: a NAT64 session match is translated here and
// consumed; anything else falls through to the same-family reversal and
// then normal flowless enforcement, both unchanged.

use super::embedded_icmp::{
    actual_embedded_icmp_ingress_zone, outer_is_related_path_error,
    queued_embedded_icmp_identity, related_forward_zones, EmbeddedIcmpReversal,
    queue_prebuilt_embedded_icmp_error,
};
use super::*;

/// Attempt the NAT64 ICMP-error translation for a non-query ICMP error on
/// the flowless poll path. Returns [`EmbeddedIcmpReversal`] telling the
/// caller how the descriptor was consumed (the same tri-state the
/// same-family arm uses). Only invoked when the packet is classified as an
/// ICMP error AND at least one NAT64 prefix is configured (both checked by
/// the caller); the match itself re-verifies the error class.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn try_translate_nat64_icmp_error(
    desc: XdpDesc,
    // #8271: see the note on `try_reverse_embedded_icmp_error`. This is the
    // frame this function PARSES — the owned inner frame after native-GRE
    // decap, matching the inner `meta`. `desc` remains the OUTER descriptor and
    // is used only for queueing.
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    binding_index: usize,
    sessions: &mut SessionTable,
    worker_ctx: &WorkerContext,
    scratch_forwards: &mut Vec<PendingForwardRequest>,
    now_ns: u64,
    now_secs: u64,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
) -> EmbeddedIcmpReversal {
    let nat64_match = match try_nat64_icmp_error_match_from_frame(
        packet_frame,
        meta,
        sessions,
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        worker_ctx.shared_sessions,
        worker_ctx.shared_nat_sessions,
        worker_ctx.shared_owner_rg_indexes,
        worker_ctx.shared_forward_wire_sessions,
        now_ns,
        ingress_zone_override,
    ) {
        EmbeddedMatchOutcome::Match(m) => m,
        // #9901 (F-077): twin of the same-family arm — a matched-but-
        // over-budget NAT64 error drops; it must neither translate NOR
        // fall through to flowless forwarding.
        EmbeddedMatchOutcome::BudgetDenied => return EmbeddedIcmpReversal::Dropped,
        EmbeddedMatchOutcome::NoMatch => return EmbeddedIcmpReversal::NotHandled,
    };
    match nat64_match {
        Nat64IcmpErrorMatch::V4ToV6 {
            orig_src_v6,
            orig_dst_v6,
            orig_client_port,
            resolution,
            metadata,
            budget_key,
        } => {
            // SPARK-m6: verify L3 — a wrong stamp misreads the hop address.
            let l3 = crate::afxdp::frame::verified_l3_or_stamp(
                packet_frame,
                meta.l3_offset,
                meta.addr_family,
            );
            // RFC 7915 §4.1/§6: the translated error's outer source is the
            // stateless Pref64 mapping of the error's v4 source (the hop
            // that generated it). The NAT64 prefix is the high 96 bits of
            // the session's synthetic destination (`orig_dst_v6`) — NAT64
            // prefixes here are /96-only (config gate in `from_snapshots`),
            // so the split is exact.
            let Some(router_v4) = packet_frame
                .get(l3 + 12..l3 + 16)
                .and_then(|b| <[u8; 4]>::try_from(b).ok().map(Ipv4Addr::from))
            else {
                // #14123: the matcher already charged the F-077 token; a
                // matched-but-unbuildable arm must refund before declining,
                // or a transient failure starves later valid errors.
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::NotHandled;
            };
            // #14316: capture the original ICMPv4 type/code before the
            // RFC 7915 translation rewrites them into ICMPv6 numbers, and
            // retain the v4 sender so the queued gate's #14123
            // PROTO_ICMP arm can fire. Fail closed (refund + drop) if
            // either cannot be read — never judge the Pref64-mapped
            // source or the translated type/code.
            let Some(policy_icmp) = super::policy_packet_icmp(packet_frame, meta) else {
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::Dropped;
            };
            // #20290: reject corrupted inbound ICMPv4 errors as Dropped (not
            // NotHandled) so they never leak onto flowless L3 forwarding.
            if !crate::nat64::inbound_nat64_icmp_error_checksum_valid(
                packet_frame,
                meta.addr_family,
            ) {
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::Dropped;
            }
            let mut src_v6_octets = [0u8; 16];
            src_v6_octets[..12].copy_from_slice(&orig_dst_v6.octets()[..12]);
            src_v6_octets[12..].copy_from_slice(&router_v4.octets());
            let src_v6 = Ipv6Addr::from(src_v6_octets);

            // #16053: finalize on the raw arrival zone, then promote the
            // withheld ambiguous claim only on the finalized resolution's
            // owner-RG proof (never before owner proof, never for the
            // FabricRedirect stamp).
            let raw_arrival_zone = actual_embedded_icmp_ingress_zone(
                worker_ctx.forwarding,
                meta,
                ingress_zone_override,
            );
            let icmp_resolution = finalize_embedded_icmp_resolution_parts(
                worker_ctx.forwarding,
                worker_ctx.ha_state,
                now_secs,
                meta.ingress_ifindex as i32,
                resolution,
                raw_arrival_zone,
            );
            // #17031: ungated promoted-or-raw in transit_policy.
            let effective_ingress_zone_override =
                super::transit_policy::promoted_zone_override(
                    worker_ctx.forwarding,
                    worker_ctx.ha_state,
                    now_secs,
                    ingress_zone_override,
                    ambiguous_zone,
                    icmp_resolution,
                );
            let arrival_zone = actual_embedded_icmp_ingress_zone(
                worker_ctx.forwarding,
                meta,
                effective_ingress_zone_override,
            );
            // The frame build needs the FINAL resolution's L2 addresses. A
            // FabricRedirect source MAC carries the actual ingress zone for
            // the peer; using the pre-finalization client MAC loses that stamp.
            let (Some(dst_mac), Some(src_mac)) =
                (icmp_resolution.neighbor_mac, icmp_resolution.src_mac)
            else {
                // #14123: missing neighbor after a charged match — refund.
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::NotHandled;
            };
            let qinq_parts = worker_ctx
                .forwarding
                .parity
                .qinq_egress_tag(icmp_resolution.egress_ifindex)
                .map(|t| (t.outer_tpid, t.outer_vlan_id, t.inner_vlan_id));
            let Some(capacity) =
                packet_frame.len().checked_add(crate::nat64::NAT64_V4_TO_V6_MAX_FRAME_DELTA)
            else {
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::NotHandled;
            };
            let mut rewritten_frame =
                crate::afxdp::cos::redirect_pool::checkout_with_capacity(capacity);
            crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut rewritten_frame, capacity);
            let Some(written) = crate::nat64::build_nat64_v4_to_v6_icmp_error_frame_into_with_qinq(
                &mut rewritten_frame,
                packet_frame,
                src_v6,
                orig_src_v6,
                Some(orig_client_port),
                dst_mac,
                src_mac,
                icmp_resolution.tx_vlan_id,
                qinq_parts,
            ) else {
                crate::afxdp::cos::redirect_pool::recycle(rewritten_frame);
                // #14123: frame-build failure after a charged match — refund.
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::NotHandled;
            };
            rewritten_frame.truncate(written);
            let queued = queue_prebuilt_embedded_icmp_error(
                desc,
                meta,
                binding_index,
                worker_ctx,
                scratch_forwards,
                now_ns,
                sessions,
                &budget_key,
                icmp_resolution,
                rewritten_frame,
                #[cfg(feature = "debug-log")]
                false,
            );
            // #10666/#18557: the v4 error arrives on the translator's v4
            // (egress) side — a supported path error is RELATED iff it
            // arrives from the session's forward egress zone. Anything else
            // keeps `related_admit` false and the caller adjudicates the
            // queued prebuilt against zone policy; a wrong-zone forgery still
            // drops under default-deny.
            let (_, fwd_egress_zone) = related_forward_zones(&metadata);
            match queued {
                EmbeddedIcmpReversal::Queued { budget_key, .. } => {
                    EmbeddedIcmpReversal::Queued {
                        related_admit: fwd_egress_zone != 0
                            && arrival_zone == fwd_egress_zone
                            && outer_is_related_path_error(packet_frame, meta),
                        policy_src_ip: Some(IpAddr::V4(router_v4)),
                        policy_icmp: Some(policy_icmp),
                        budget_key,
                    }
                }
                other => other,
            }
        }
        Nat64IcmpErrorMatch::V6ToV4 {
            pool_v4,
            server_v4,
            translated_port,
            resolution,
            metadata,
            budget_key,
        } => {
            // #14123: the original IPv6 error sender (outer source of the
            // arriving frame, before the RFC 7915 §5.2 pool rewrite writes
            // `pool_v4`). Retained so the queued policy gate judges the
            // original sender in the #2358 cross-family (V6 src, V4 dst)
            // form. Fail closed (refund + drop) if it cannot be read — never
            // silently fall back to judging the rewritten pool source.
            let Some(original_src) =
                queued_embedded_icmp_identity(packet_frame).map(|(flow, _)| flow.src_ip)
            else {
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::Dropped;
            };
            // #14316: capture the original ICMPv6 type/code before the
            // RFC 7915 §5.2 translation rewrites them into ICMPv4 numbers.
            let Some(policy_icmp) = super::policy_packet_icmp(packet_frame, meta) else {
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::Dropped;
            };
            // #20290: reject corrupted inbound ICMPv6 errors as Dropped (not
            // NotHandled) so they never leak onto flowless L3 forwarding.
            if !crate::nat64::inbound_nat64_icmp_error_checksum_valid(
                packet_frame,
                meta.addr_family,
            ) {
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::Dropped;
            }
            // #16053: as the V4ToV6 arm — raw-zone finalize, then
            // owner-RG-gated promotion of the withheld ambiguous claim.
            let raw_arrival_zone = actual_embedded_icmp_ingress_zone(
                worker_ctx.forwarding,
                meta,
                ingress_zone_override,
            );
            let icmp_resolution = finalize_embedded_icmp_resolution_parts(
                worker_ctx.forwarding,
                worker_ctx.ha_state,
                now_secs,
                meta.ingress_ifindex as i32,
                resolution,
                raw_arrival_zone,
            );
            // #17031: ungated promoted-or-raw in transit_policy.
            let effective_ingress_zone_override =
                super::transit_policy::promoted_zone_override(
                    worker_ctx.forwarding,
                    worker_ctx.ha_state,
                    now_secs,
                    ingress_zone_override,
                    ambiguous_zone,
                    icmp_resolution,
                );
            let arrival_zone = actual_embedded_icmp_ingress_zone(
                worker_ctx.forwarding,
                meta,
                effective_ingress_zone_override,
            );
            let (Some(dst_mac), Some(src_mac)) =
                (icmp_resolution.neighbor_mac, icmp_resolution.src_mac)
            else {
                // #14123: missing neighbor after a charged match — refund.
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::NotHandled;
            };
            let qinq_parts = worker_ctx
                .forwarding
                .parity
                .qinq_egress_tag(icmp_resolution.egress_ifindex)
                .map(|t| (t.outer_tpid, t.outer_vlan_id, t.inner_vlan_id));
            let l2_extra = if qinq_parts.is_some() { 8 } else { 4 };
            let Some(capacity) = packet_frame.len().checked_add(l2_extra) else {
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::NotHandled;
            };
            let mut rewritten_frame =
                crate::afxdp::cos::redirect_pool::checkout_with_capacity(capacity);
            crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut rewritten_frame, capacity);
            let Some(written) = crate::nat64::build_nat64_v6_to_v4_icmp_error_frame_into_with_qinq(
                &mut rewritten_frame,
                packet_frame,
                pool_v4,
                server_v4,
                Some(translated_port),
                dst_mac,
                src_mac,
                icmp_resolution.tx_vlan_id,
                qinq_parts,
                worker_ctx.forwarding.nat64.no_v6_frag_header,
            ) else {
                crate::afxdp::cos::redirect_pool::recycle(rewritten_frame);
                // #14123: frame-build failure after a charged match — refund.
                sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                return EmbeddedIcmpReversal::NotHandled;
            };
            rewritten_frame.truncate(written);
            let queued = queue_prebuilt_embedded_icmp_error(
                desc,
                meta,
                binding_index,
                worker_ctx,
                scratch_forwards,
                now_ns,
                sessions,
                &budget_key,
                icmp_resolution,
                rewritten_frame,
                #[cfg(feature = "debug-log")]
                false,
            );
            // #10666/#18557: the v6 error arrives on the translator's v6
            // (ingress) side — a supported path error is RELATED iff it
            // arrives from the session's forward ingress zone (the mirror of
            // the v4 arm above).
            let (fwd_ingress_zone, _) = related_forward_zones(&metadata);
            match queued {
                EmbeddedIcmpReversal::Queued { budget_key, .. } => {
                    EmbeddedIcmpReversal::Queued {
                        related_admit: fwd_ingress_zone != 0
                            && arrival_zone == fwd_ingress_zone
                            && outer_is_related_path_error(packet_frame, meta),
                        policy_src_ip: Some(original_src),
                        policy_icmp: Some(policy_icmp),
                        budget_key,
                    }
                }
                other => other,
            }
        }
    }
}

#[cfg(test)]
#[path = "nat64_icmp_error_first_frag_19441_tests.rs"]
mod first_frag_19441_tests;
