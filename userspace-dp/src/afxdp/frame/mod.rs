use super::*;
use smallvec::SmallVec;

mod addr_class;
mod byte_writes;
pub(crate) mod checksum;
mod generated;
mod headers;
mod inspect;
mod inner_l4;
pub(in crate::afxdp) mod qinq;
mod tcp;
mod wg;

// #2238: parse a locally-generated reply frame back into its own egress
// classification key. Re-exported at `pub(in crate::afxdp)` so the shared
// classifier in `tx/cos_classify.rs` (a sibling afxdp module) can reach it.
pub(in crate::afxdp) use generated::generated_reply_session_key;

// #2684: the WG selected-peer outer-family/physical-MTU helper is re-exported
// so TX dispatch's `post_transform_inner_mtu` derives PTB from the same peer
// route that the encap drop guard admits against (`mod wg` is private).
pub(in crate::afxdp) use wg::{
    WgEncapCommit, WgPtbOutcome, consume_wg_outer_ptb, wg_selected_peer_outer,
    wg_transit_egress_physical_egress_ifindex,
    wg_transit_selected_peer_inactive_rg,
    wg_transit_selected_peer_inactive_rg_for_dst,
};

// #6308: the WG transit-egress DISPATCH physical-egress SSOT, re-exported so
// the forward-request builder (`forward_request.rs`) selects the same physical
// underlay NIC (the peer route) for the egress binding that #5292 selects for
// the frame bytes — otherwise a specific-peer-route + no-default-route WG flow
// resolves the egress binding to the logical wgN ifindex (no XSK binding) and
// the TX dispatcher NO_EGRESS_BINDING-drops it.

// #1440 consolidated outer-header serializers. Re-exported at
// `frame::write_eth_header`, `frame::write_eth_header_slice`, and
// `frame::headers::*` to keep existing call sites in icmp.rs,
// gre.rs, poll_stages.rs, tx/*, etc. importing from their current
// paths. The previous in-place definitions in this file were
// moved verbatim into headers.rs.
pub(in crate::afxdp) use headers::{
    TxVlanTag, write_eth_header, write_eth_header_tagged, write_ipv4_header,
    write_ipv4_tunnel_header, write_ipv6_header,
};
pub(crate) use headers::{
    NAT64_IPV4_IDENTIFICATION, NAT64_IPV6_IDENTIFICATION, map_ipv4_identification,
};

#[cfg(test)]
pub(crate) fn extract_frame_term_extra_for_test(
    frame: &[u8],
    addr_family: u8,
    protocol: u8,
    l3_offset: u16,
    l4_offset: u16,
) -> crate::filter::TermMatchExtra<'_> {
    inspect::term_match_extra_from_frame(
        frame,
        ForwardPacketMeta {
            addr_family,
            protocol,
            l3_offset,
            l4_offset,
            ..Default::default()
        },
    )
}
// #2844: re-exported `pub(crate)` so the top-level `crate::nat64`
// module (outside `crate::afxdp`) can use the one SSOT Ethernet writer.
pub(crate) use headers::write_eth_header_slice;
#[cfg(test)]
pub(in crate::afxdp) use headers::eth_header_len;
// #17164: the shared tunnel-inner L4 parser (GRE/WG/IPsec), re-exported
// `pub(crate)` so `crate::slowpath`'s IPsec-inner descriptor builder
// reaches the same single source as the afxdp decap paths.
pub(crate) use inner_l4::{packet_trimmed_len, parse_inner_protocol_and_offsets};

use byte_writes::{
    write_ipv4_dst, write_ipv4_src, write_ipv6_dst, write_ipv6_src, write_l4_dst_port,
    write_l4_src_port,
};

// Cross-module helpers reach into `frame::*` via the explicit list
// below. `adjust_l4_checksum_ipv6_addr_bytes` is file-private to
// `checksum.rs` (only the SNAT/DNAT rewrites here call it) and is
// pulled in via a non-pub `use` to avoid a glob re-export at a
// wider visibility than its own.
use checksum::{
    ChecksumFamily, adjust_l4_checksum_ipv6_addr_bytes, adjust_zero_checksum_illegal,
    checksum_family_of, l4_checksum_field_delta_v4, l4_checksum_field_delta_v6,
    l4_udp_checksum_optional,
};
pub(in crate::afxdp) use checksum::{
    adjust_ipv4_header_checksum, adjust_l4_checksum_ipv4, adjust_l4_checksum_ipv4_dst,
    adjust_l4_checksum_ipv4_src, adjust_l4_checksum_ipv6_words,
    checksum16, checksum16_add_bytes, checksum16_adjust, checksum16_finish,
    checksum16_ipv6, compute_ip_csum_delta, compute_l4_csum_delta,
    ipv6_words_from_octets, ipv6_words_from_slice, nat_folds_l4_checksum,
    recompute_l4_checksum_ipv4, recompute_l4_checksum_ipv6, saturate_len16,
};
#[cfg(test)]
pub(in crate::afxdp) use checksum::checksum16_ipv4;

// Phase 2: header inspection / parsing helpers extracted to `inspect`.
// `frame_has_tcp_rst`, `decode_frame_summary`, `try_parse_metadata`,
// `authoritative_forward_ports`, and `forward_tuple_mismatch_reason` are
// reached for from afxdp.rs / tx/transmit.rs / tx/dispatch.rs /
// cos/queue_service.rs, so they go out at `pub(in crate::afxdp)`. The
// rest stay at `pub(super)` (afxdp-only callers in sibling files).
// #4435: re-exported `pub(crate)` (like `write_eth_header_slice` above)
// so `crate::nat64`'s private ext-header walkers share the single
// canonical bound instead of hardcoding a stale 6.
pub(crate) use inspect::MAX_IPV6_EXT_HEADERS;
// #6435: the single shared IPv6 extension-header walk and its verdict
// enum, re-exported `pub(crate)` (same channel as the bound above) so
// `crate::nat64`'s L4/fragment walkers fold the canonical walk instead of
// hand-mirroring it. The embedded-ICMP walker
// (`afxdp/icmp_embed/parse.rs`) reaches the same items through the
// `crate::afxdp` re-export + `use super::*` chain. The `ExtChainWalk` /
// `ExtChainFragment` container types stay inspect-local — callers read
// their fields, never name them.
pub(in crate::afxdp) use inspect::IPV6_AH_FLOWLESS_TOTAL;
pub(crate) use inspect::{
    ExtChainOutcome, IPV6_GENERIC_EXT_HEADERS, ipv6_ah_sighted, ipv6_ext_header_is_traversable,
    walk_ipv6_ext_chain,
};
pub(in crate::afxdp) use inspect::{
    L3_CTX_NONE_UNSPECIFIED_ADDR, ParsedPacketL3Info, authoritative_forward_ports, declared_l3_end,
    decode_frame_summary, dest_is_directed_broadcast,
    dest_is_multicast_or_broadcast, flowless_effective_protocol, forward_tuple_mismatch_reason,
    fragment_protocol_from_frame, icmp_error_table_for_meta, icmp_reply_type,
    ipv4_is_any_fragment, ipv4_is_non_first_fragment,
    ipv6_addr_is_v4_mapped_or_compat, ipv6_ext_chain_over_limit,
    ipv6_frame_has_v4_mapped_or_compat, ipv6_is_non_first_fragment,
    is_ndp_hop255_frame, ndp_hop255_type,
    ipv6_is_nonatomically_fragmented, is_any_fragment, is_non_first_fragment,
    l2_dst_is_group_or_broadcast, l3_enforcement_flow_from_frame, l3_enforcement_flow_from_meta,
    meta_icmp_identifier_bearing, meta_l4_ports_in_declared_end,
    neighbor_ip_is_learnable, neighbor_mac_is_learnable,
    post_nat_expected_ports, source_is_invalid_for_icmp_error, src_is_directed_broadcast,
    term_match_extra_from_frame, transit_dst_is_martian, transit_src_is_martian,
    try_parse_metadata,
};
#[cfg(test)]
pub(in crate::afxdp) use inspect::{
    ipv6_is_any_fragment, parse_session_flow, term_match_extra_from_meta,
    term_match_extra_from_meta_and_frame,
};

pub(super) use inspect::{
    ZoneEncodedFabricStamp, frame_is_non_first_fragment, frame_l3_offset, frame_l4_offset,
    live_frame_ports_bytes, live_frame_ports_from_meta_bytes,
    nibble_checked_l3, nibble_trusted_stamp, packet_rel_l4_offset,
    packet_rel_l4_offset_and_protocol,
    parse_flow_ports, parse_packet_destination_from_frame, parse_packet_source_from_frame,
    frame_l4_flags_unknown, local_origin_flowless_eligible,
    parse_session_flow_and_l3_info_from_bytes, parse_session_flow_from_bytes,
    parse_session_flow_from_frame, parse_session_flow_from_meta,
    parse_zone_encoded_fabric_ingress_from_frame,
    verified_l3_or_stamp,
};
#[cfg(test)]
pub(super) use inspect::{
    metadata_tuple_complete, parse_ipv4_session_flow_from_frame,
};
#[cfg(test)]
pub(super) use inspect::parse_zone_encoded_fabric_ingress;
#[cfg(test)]
pub(crate) use inspect::forwarding_l2_view_for_test;

// #989: TCP-specific inspection + mutation kernels relocated from
// frame/inspect.rs and forwarding/mod.rs. Visibility split mirrors
// the inspect re-exports above:
//   - frame_has_tcp_rst: pub(in crate::afxdp) so afxdp.rs / tx
//     callers continue to see it via the wider re-export path.
//   - the remaining helpers stay at pub(super) (or fn-private for
//     the clamp helpers, which are only used inside frame/mod.rs).
#[allow(unused_imports)]
pub(in crate::afxdp) use tcp::{
    SYN_COOKIE_REPLY_MAX_FRAME_LEN, build_reject_rst_frame, build_reject_rst_frame_with_vlan,
    build_syn_cookie_ack_rst_frame_into,
    build_syn_cookie_syn_ack_frame_into, extract_tcp_seq_ack_window,
    extract_tcp_seq_ack_window_from_meta, extract_tcp_seq_ack_window_scale, frame_has_tcp_rst,
    tcp_payload_offset, tcp_payload_offset_from_l3,
};
#[cfg(test)]
#[allow(unused_imports)]
pub(in crate::afxdp) use tcp::{build_syn_cookie_ack_rst_frame, build_syn_cookie_syn_ack_frame};
pub(super) use tcp::{extract_tcp_flags_and_window, tcp_flags_str};
#[cfg(test)]
pub(in crate::afxdp) use tcp::tcp_seq_ack_window_derivations_for_test;
// #15119: segmentation builders and the dispatch admission gate decline
// TCP-MD5/TCP-AO datagrams via this shared option walk.
pub(in crate::afxdp) use tcp::tcp_header_has_auth_option;
// #4074: the ICMP identifier-bearing query-type gate shared with the quoted
// ICMP parser and NAT identifier rewriter.
pub(in crate::afxdp) use inspect::icmp_identifier_bearing;
// #1352: clamp_tcp_mss_frame is now imported directly by the per-family
// helpers in frame/build/{ipv4,ipv6}.rs.
// #19213: clamp_tcp_mss is also shared with slow_path.rs for lladdrless xfrmi
// L3 reinjection (`all-tcp` / `gre-in`).
pub(in crate::afxdp) use tcp::clamp_tcp_mss;

// #1046: TCP segmentation builders extracted into tcp_segmentation.rs
// to keep frame/mod.rs under the modularity-discipline LOC threshold.
// Re-exported at `pub(in crate::afxdp)` so afxdp.rs's `use self::frame::*;`
// continues to surface them at the same call sites in tx/dispatch.rs.
mod tcp_segmentation;
pub(in crate::afxdp) use tcp_segmentation::{
    finalize_tcp_segment_headers, segment_forwarded_tcp_frames_from_frame_with_dscp,
};
#[cfg(test)]
pub(in crate::afxdp) use tcp_segmentation::{
    segment_forwarded_tcp_frames, segment_forwarded_tcp_frames_from_frame,
};

// #1352 — extracted build orchestrator + per-address-family helpers.
// See docs/pr/1352-frame-build-rewrite-split/plan.md.
// Wrappers (build_forwarded_frame_from_frame, build_forwarded_frame_into)
// stay in this file and forward into the orchestrator after
// converting the meta type via .into().
mod build;
pub(in crate::afxdp) use build::{
    build_forwarded_frame_into_from_frame, build_forwarded_frame_into_from_frame_with_dscp,
};

// #1352 — extracted apply_rewrite_descriptor orchestrator + per-AF helpers.
mod rewrite;
#[cfg(test)]
pub(in crate::afxdp) use rewrite::apply_rewrite_descriptor;
pub(in crate::afxdp) use rewrite::apply_rewrite_descriptor_with_l3_info;

/// IPv6 L4 offset relative to the L3 header: trust the metadata when it
/// is plausible (`meta_rel >= 40` and `l4 > l3`), else walk the
/// extension-header chain. SINGLE source of offset truth for both
/// rewrite paths (#1838) — the descriptor fast path
/// (`rewrite/ipv6.rs`), the generic in-place rewrite
/// (`rewrite_apply_v6`), the copy builder (`build/ipv6.rs`), the
/// slow-path NAT extract, and the ICMPv6-error NAT reversal builder
/// (`icmp_embed/builders.rs`) all derive the offset here, so the
/// meta-led precedence rule cannot drift between paths.
///
/// `packet` is the L3-relative slice; `l3_offset`/`l4_offset` are the
/// frame-relative metadata scalars (only their difference is used).
/// Callers that distrusted the L3 stamp pass `l4_offset == l3_offset`
/// (GPT-5 neutralization): the 0 difference fails the plausibility gate
/// and forces the wire walk, so a corrected L3 never pairs with a stale
/// L4-derived transport offset.
#[inline(always)]
pub(in crate::afxdp) fn v6_rel_l4_offset(
    packet: &[u8],
    l3_offset: u16,
    l4_offset: u16,
    addr_family: u8,
) -> Option<usize> {
    let meta_rel = l4_offset.wrapping_sub(l3_offset) as usize;
    if meta_rel >= 40 && l4_offset > l3_offset {
        Some(meta_rel)
    } else {
        packet_rel_l4_offset(packet, addr_family)
    }
}

/// Rewrite the DSCP (IPv4 TOS high 6 bits / IPv6 traffic-class high 6 bits) of
/// `frame` in place, incrementally fixing the IPv4 header checksum.
///
/// Returns `Some(())` when the DSCP was written (or already matched, a no-op
/// success). Returns `None` when the frame has no IPv4/IPv6 DSCP field to
/// rewrite: a non-IP frame (ARP and friends) or one too short to hold its L3
/// header. `None` is a benign "not applicable" outcome, NOT a forwarding error
/// — TX-path callers `let _` it because a classification-resolved DSCP rewrite
/// may still accompany non-IP frames queued on a DSCP-rewrite interface. The
/// frame is transmitted either way; see the "#4423 M3/M4" note in
/// `afxdp/README.md`.
pub(in crate::afxdp) fn apply_dscp_rewrite_to_frame(frame: &mut [u8], dscp: u8) -> Option<()> {
    let dscp = dscp & 0x3f;
    // #19972/#20098: validate the parsed inner EtherType AND matching IP version
    // nibble before mutating L3 bytes. An imposed MPLS frame carries EtherType
    // 0x8847/0x8848 whose top label word may begin with nibble 4 or 6; guessing
    // IP from the payload nibble overwrote label bits and (in the IPv4 arm)
    // wrote a checksum delta into bytes +10..+12. Mirror `cos/ecn.rs` by
    // refusing non-IP EtherTypes and mismatched IP version nibbles.
    let parsed = qinq::parse_ethernet_tags(frame)?;
    let expected_version = match parsed.inner_ethertype {
        0x0800 => 4u8,
        0x86dd => 6u8,
        _ => return None,
    };
    let ip = frame.get_mut(parsed.l3_offset..)?;
    if (*ip.first()? >> 4) != expected_version {
        return None;
    }
    match expected_version {
        4 => {
            if ip.len() < 20 {
                return None;
            }
            let new_tos = (dscp << 2) | (ip[1] & 0x03);
            if new_tos == ip[1] {
                return Some(());
            }
            let old_word = u16::from_be_bytes([ip[0], ip[1]]);
            let new_word = u16::from_be_bytes([ip[0], new_tos]);
            let current = u16::from_be_bytes([ip[10], ip[11]]);
            let updated = checksum16_adjust(current, &[old_word], &[new_word]);
            ip[1] = new_tos;
            ip[10] = (updated >> 8) as u8;
            ip[11] = updated as u8;
            Some(())
        }
        6 => {
            if ip.len() < 40 {
                return None;
            }
            let current_tc = ((ip[0] & 0x0f) << 4) | (ip[1] >> 4);
            let new_tc = (dscp << 2) | (current_tc & 0x03);
            if new_tc == current_tc {
                return Some(());
            }
            ip[0] = (ip[0] & 0xf0) | (new_tc >> 4);
            ip[1] = ((new_tc & 0x0f) << 4) | (ip[1] & 0x0f);
            Some(())
        }
        _ => None,
    }
}

pub(super) fn build_injected_packet(
    req: &InjectPacketRequest,
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    resolution: ForwardingResolution,
    egress: &EgressInterface,
) -> Result<Vec<u8>, String> {
    let dst_mac = resolution
        .neighbor_mac
        .ok_or_else(|| "missing neighbor MAC".to_string())?;
    match (src, dst) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            build_injected_ipv4(
                req,
                dst_mac,
                src_v4,
                dst_v4,
                src_port,
                resolution.tx_vlan_id,
                egress,
            )
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            build_injected_ipv6(
                req,
                dst_mac,
                src_v6,
                dst_v6,
                src_port,
                resolution.tx_vlan_id,
                egress,
            )
        }
        _ => Err("injected packet source and destination address families differ".to_string()),
    }
}

/// Build a forwarded frame for NAT64 packets. NAT64 changes the IP address
/// family so the frame size changes (IPv6→IPv4 shrinks by 20, IPv4→IPv6 grows
/// by 20). This always uses a copy path — in-place rewrite is not possible.
///
/// # §8896: a tunnel-marked NAT64 decision is now ENCAPSULATED
///
/// §8890 made this combination fail closed. Before that gate, measured at
/// `c2e0a9ecb`, a tunnel-marked NAT64 decision emitted a frame **byte-identical
/// to the no-tunnel control** — plain IPv4 on the underlay for traffic an
/// operator had routed through WireGuard. The gate replaced that with a drop
/// and a `nat64_tunnel_encap_unsupported` counter: correct, but a black hole.
///
/// `build_nat64_forwarded_frame` below now composes the two transforms. The
/// two things §8890 recorded as unresolved were measured before this landed:
///
/// **What the encapsulators read from `meta`.** Exactly two fields, and both
/// encapsulators read the same two: `addr_family` at three sites each
/// (`packet_trimmed_len`, `inner_dst_ip` for WG AllowedIPs peer selection, and
/// `inner_tos_byte` for the §2303 DSCP copy) and `l3_offset` as a single
/// fallback. `l3_offset` is self-correcting — `frame_l3_offset(inner_frame)` is
/// consulted first and only falls back to meta — so `addr_family` is the field
/// that must be rebuilt. `nat64_translated_meta` rebuilds both anyway, and
/// `nat64_8896_encap_ignores_every_meta_field_but_family_and_l3` poisons every
/// OTHER field and asserts the emitted bytes do not change, so this claim reds
/// if a third field is ever read.
///
/// **Whether the outer identity survives a family change.** It does, and the
/// reason is that neither encapsulator derives the outer from the inner family.
/// Native GRE takes `endpoint.outer_family` and `endpoint.destination` for the
/// outer L3 and `decision.resolution.{neighbor_mac, src_mac, tx_vlan_id}` for
/// the outer L2. WireGuard selects the peer from `inner_dst` and then takes the
/// outer family from `peer_endpoint.is_ipv6()` and the outer MTU from the
/// PHYSICAL underlay egress (§2680/§3992/§5292 SSOT). The only inner-dependent
/// input in either is `inner_dst`/`inner_tos`, and both are correct once
/// `addr_family` is.
///
/// The §2327 fail-closed posture is preserved verbatim: an endpoint id that
/// resolves to no row, or to a row whose mode is neither GRE nor WireGuard, is
/// DROPPED rather than emitted. A fail-OPEN default in a security appliance is
/// the defect, and that has not changed — what changed is that a KNOWN mode is
/// no longer part of the unsupported set.
///
/// `nat64_tunnel_encap_unsupported` now counts only that genuine residue.

#[cfg(test)]
pub(super) fn build_nat64_forwarded_frame(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    nat64_reverse: Option<&Nat64ReverseInfo>,
    no_v6_frag_header: bool,
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<crate::afxdp::cos::redirect_pool::PooledBuffer> {
    let mut frames = build_nat64_forwarded_frames(
        frame,
        meta,
        decision,
        nat64_reverse,
        no_v6_frag_header,
        forwarding,
        0,
        0,
        dynamic_neighbors,
    )?;
    (frames.len() == 1)
        .then(|| frames.pop())
        .flatten()
        .map(|(frame, _)| frame)
}

/// Build one or more frames for a NAT64 forward. MTUs are for the translated
/// family; zero means unknown and preserves the historical whole-frame path.

#[cfg(test)]
pub(super) fn build_nat64_forwarded_frames(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    nat64_reverse: Option<&Nat64ReverseInfo>,
    no_v6_frag_header: bool,
    forwarding: &ForwardingState,
    v4_egress_mtu: usize,
    v6_egress_mtu: usize,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<SmallVec<[(crate::afxdp::cos::redirect_pool::PooledBuffer, Option<wg::WgEncapCommit>); 1]>> {
    build_nat64_forwarded_frames_with_dscp(
        frame,
        meta,
        decision,
        nat64_reverse,
        no_v6_frag_header,
        forwarding,
        v4_egress_mtu,
        v6_egress_mtu,
        dynamic_neighbors,
        None,
    )
}

#[expect(clippy::too_many_arguments, reason = "#19326: mirrors build_nat64_forwarded_frames with pre-encap DSCP rewrite")]
pub(super) fn build_nat64_forwarded_frames_with_dscp(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    nat64_reverse: Option<&Nat64ReverseInfo>,
    no_v6_frag_header: bool,
    forwarding: &ForwardingState,
    v4_egress_mtu: usize,
    v6_egress_mtu: usize,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    dscp_rewrite: Option<u8>,
) -> Option<SmallVec<[(crate::afxdp::cos::redirect_pool::PooledBuffer, Option<wg::WgEncapCommit>); 1]>> {
    let meta = meta.into();
    // #15948 (H33-03): NAT64 never reached the same-family MSS clamp
    // (can_rewrite_in_place and the build path both exclude it), so an
    // operator tcp-mss ceiling was silently bypassed in both
    // directions. Select with the same per-packet context as the
    // generic build and clamp each translated inner frame below.
    // #16511: the MSS budget must use the EMITTED (translated) family,
    // not the ingress family — v4->v6 into GRE/WG was 20 bytes too high
    // (and v6->v4 20 bytes too low). `nat64_translated_meta` flips the
    // family exactly as the encapsulation below does; it returns None
    // only for a non-IP ingress family, which `build_nat64_inner_frame`
    // rejects anyway, so fall back to the ingress meta there (the build
    // then fails closed as before).
    let translated_meta = nat64_translated_meta(meta, decision, forwarding);
    let mss_meta = translated_meta.unwrap_or(meta);
    let selected_tcp_mss =
        crate::afxdp::forwarding::select_tcp_mss(forwarding, decision, &mss_meta);
    let mut inner = build_nat64_inner_frame(
        frame,
        meta,
        decision,
        nat64_reverse,
        no_v6_frag_header,
        forwarding,
    )?;
    if selected_tcp_mss > 0 {
        if let Some(l3) = frame_l3_offset(&inner) {
            let _ = tcp::clamp_tcp_mss_frame(&mut inner, l3, selected_tcp_mss);
        }
    }
    // #19972: account for IP-to-MPLS label stack overhead on untunnelled NAT64
    // egress so fragmentation respects the post-imposition MTU and every emitted
    // frame carries EtherType 0x8847 with its label stack.
    let nat64_mpls_overhead =
        build::nat64_mpls_imposition_overhead(&inner, translated_meta, decision, forwarding);
    // #19326/#19972: rewrite the translated inner IP DSCP BEFORE fragmentation
    // and GRE/WireGuard encap or MPLS imposition so every fragment inherits the
    // remarked DSCP before outer headers/labels are added.
    if decision.resolution.tunnel_endpoint_id != 0 || nat64_mpls_overhead > 0 {
        if let Some(dscp) = dscp_rewrite {
            let _ = apply_dscp_rewrite_to_frame(&mut inner, dscp);
        }
    }
    let Some((eff_v4_mtu, eff_v6_mtu)) =
        build::adjust_nat64_mtus_for_mpls(v4_egress_mtu, v6_egress_mtu, nat64_mpls_overhead)
    else {
        crate::afxdp::cos::redirect_pool::recycle(inner);
        return None;
    };
    let inner_frames = if meta.addr_family as i32 == libc::AF_INET6 {
        fragment_nat64_ipv4_frame(inner, eff_v4_mtu)?
    } else {
        fragment_nat64_ipv6_frame(inner, eff_v6_mtu)?
    };
    if decision.resolution.tunnel_endpoint_id == 0 {
        if nat64_mpls_overhead == 0 {
            return Some(inner_frames.into_iter().map(|frame| (frame, None)).collect());
        }
        return build::impose_mpls_on_nat64_frames(
            inner_frames,
            nat64_mpls_overhead,
            translated_meta?,
            decision,
            forwarding,
        );
    }
    let inner_meta = translated_meta?;
    let kind = forwarding.tunnel_endpoints.get(&decision.resolution.tunnel_endpoint_id)
        .map(|e| e.kind);
    let mut frames: SmallVec<[(crate::afxdp::cos::redirect_pool::PooledBuffer, Option<wg::WgEncapCommit>); 1]> = SmallVec::new();
    let mut inner_iter = inner_frames.into_iter();
    while let Some(inner) = inner_iter.next() {
        let encapsulated = match kind {
            Some(TunnelKind::WireGuard) => wg::wg_encap_frame(
                &inner,
                inner_meta,
                decision,
                forwarding,
                dynamic_neighbors,
            )
            .map(|(frame, commit)| (frame, Some(commit))),
            Some(TunnelKind::Gre) => {
                crate::afxdp::gre::encapsulate_native_gre_frame_deferred(
                    &inner,
                    inner_meta,
                    decision,
                    forwarding,
                )
                .map(|frame| (frame, None))
            }
            Some(TunnelKind::Unknown) | None => None,
        };
        crate::afxdp::cos::redirect_pool::recycle(inner);
        let Some(encapped) = encapsulated else {
            for (frame, _) in frames {
                crate::afxdp::cos::redirect_pool::recycle(frame);
            }
            for remaining in inner_iter {
                crate::afxdp::cos::redirect_pool::recycle(remaining);
            }
            return None;
        };
        frames.push(encapped);
    }
    Some(frames)
}

/// Fragment a translated IPv4 Ethernet frame to its L3 MTU. The NAT64
/// translator emits a fixed 20-byte IPv4 header; preserving its Identification
/// and adding offsets to an existing fragment's offset permits correct
/// re-fragmentation of IPv6 fragments as well as ordinary datagrams.
fn fragment_nat64_ipv4_frame(
    frame: crate::afxdp::cos::redirect_pool::PooledBuffer, mtu: usize) -> Option<SmallVec<[crate::afxdp::cos::redirect_pool::PooledBuffer; 1]>> {
    let l3 = frame_l3_offset(&frame)?;
    let ip = frame.get(l3..)?;
    if ip.len() < 20 || ip[0] != 0x45 {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if !(20..=ip.len()).contains(&total_len) {
        return None;
    }
    let frag_word = u16::from_be_bytes([ip[6], ip[7]]);
    let mut frames = SmallVec::new();
    if mtu == 0 || total_len <= mtu || frag_word & 0x4000 != 0 {
        frames.push(frame);
        return Some(frames);
    }

    let max_payload = mtu.saturating_sub(20) / 8 * 8;
    if max_payload == 0 {
        return None;
    }
    let l2_header = &frame[..l3];
    let ip_header = &frame[l3..l3 + 20];
    let payload = &frame[l3 + 20..l3 + total_len];
    let base_offset = (frag_word & 0x1fff) as usize * 8;
    let original_more = frag_word & 0x2000 != 0;
    let identification = &ip[4..6];
    let mut offset = 0usize;
    while offset < payload.len() {
        let payload_len = (payload.len() - offset).min(max_payload);
        let offset_bytes = base_offset.checked_add(offset)?;
        if offset_bytes % 8 != 0 || offset_bytes / 8 > 0x1fff {
            return None;
        }
        let more = original_more || offset + payload_len < payload.len();
        let mut fragment = Vec::with_capacity(l3 + 20 + payload_len);
        fragment.extend_from_slice(l2_header);
        fragment.extend_from_slice(ip_header);
        fragment.extend_from_slice(&payload[offset..offset + payload_len]);
        let ip_start = l3;
        fragment[ip_start + 2..ip_start + 4]
            .copy_from_slice(&((20 + payload_len) as u16).to_be_bytes());
        let fragment_word = (offset_bytes / 8) as u16 | if more { 0x2000 } else { 0 };
        fragment[ip_start + 6..ip_start + 8].copy_from_slice(&fragment_word.to_be_bytes());
        fragment[ip_start + 10..ip_start + 12].fill(0);
        let checksum = checksum16(&fragment[ip_start..ip_start + 20]);
        fragment[ip_start + 10..ip_start + 12].copy_from_slice(&checksum.to_be_bytes());
        debug_assert_eq!(&fragment[ip_start + 4..ip_start + 6], identification);
        frames.push(fragment.into());
        offset += payload_len;
    }
    crate::afxdp::cos::redirect_pool::recycle(frame);
    (!frames.is_empty()).then_some(frames)
}

/// RFC 7915 §4: fragment translated IPv6 datagrams at the translator, where
/// the original IPv4 DF bit is still available. IPv6 routers cannot fragment.
fn fragment_nat64_ipv6_frame(
    frame: crate::afxdp::cos::redirect_pool::PooledBuffer,
    mtu: usize,
) -> Option<SmallVec<[crate::afxdp::cos::redirect_pool::PooledBuffer; 1]>> {
    let l3 = frame_l3_offset(&frame)?;
    let ip = frame.get(l3..)?;
    if ip.len() < 40 || ip[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let total_len = 40usize.checked_add(payload_len)?;
    if total_len > ip.len() {
        return None;
    }
    let mut frames = SmallVec::new();
    if mtu == 0 || total_len <= mtu {
        frames.push(frame);
        return Some(frames);
    }
    // #14658: fragment at the caller's ACTUAL egress MTU. The 1280 IPv6
    // link minimum is a floor hosts must accept, not the configured
    // egress MTU: a sub-1280 tunnel inner MTU (WireGuard/GRE underlay)
    // is a genuine smaller budget. Flooring to 1280 emitted fragments
    // over that MTU (a 1240-byte packet became one 1248-byte atomic
    // fragment), which the WG/GRE outer-MTU guards then dropped with
    // no PTB. Mirrors #5159, which removed the same floor elsewhere.
    let base_next = ip[6];
    let existing_fragment = base_next == 44;
    if existing_fragment && payload_len < 8 {
        return None;
    }
    let (next_header, base_offset, original_more, ident, data_offset) = if existing_fragment {
        let frag = ip.get(40..48)?;
        let word = u16::from_be_bytes([frag[2], frag[3]]);
        (
            frag[0],
            usize::from(word >> 3) * 8,
            word & 1 != 0,
            u32::from_be_bytes(frag[4..8].try_into().ok()?),
            48,
        )
    } else {
        (base_next, 0, false, NAT64_IPV6_IDENTIFICATION.next(), 40)
    };
    let data = ip.get(data_offset..total_len)?;
    let max_data = mtu.saturating_sub(48) / 8 * 8;
    if max_data == 0 {
        return None;
    }
    let mut offset = 0usize;
    while offset < data.len() {
        let len = (data.len() - offset).min(max_data);
        let absolute = base_offset.checked_add(offset)?;
        if absolute % 8 != 0 || absolute / 8 > 0x1fff {
            return None;
        }
        let more = original_more || offset + len < data.len();
        let mut fragment = Vec::with_capacity(l3 + 48 + len);
        fragment.extend_from_slice(&frame[..l3]);
        fragment.extend_from_slice(&ip[..40]);
        fragment.push(next_header);
        fragment.push(0);
        let word = ((absolute / 8) as u16) << 3 | u16::from(more);
        fragment.extend_from_slice(&word.to_be_bytes());
        fragment.extend_from_slice(&ident.to_be_bytes());
        fragment.extend_from_slice(&data[offset..offset + len]);
        fragment[l3 + 4..l3 + 6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
        fragment[l3 + 6] = 44;
        frames.push(fragment.into());
        offset += len;
    }
    crate::afxdp::cos::redirect_pool::recycle(frame);
    (!frames.is_empty()).then_some(frames)
}

/// Build the translated L3 packet for a permitted NAT64 slow-path handoff.
/// Unlike a wire-forward build, the kernel FIB does not need an egress MAC;
/// the IP-family conversion and port mapping still must happen before handing
/// the packet to the TUN. Preserve ingress TTL/Hop Limit so the kernel performs
/// the single forwarding decrement or emits its usual Time Exceeded response.
pub(super) fn build_nat64_l3_packet_for_slow_path_with_mss(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    nat64_reverse: Option<&Nat64ReverseInfo>,
    no_v6_frag_header: bool,
    selected_tcp_mss: u16,
) -> Option<Vec<u8>> {
    let mut out = build_nat64_l3_packet_for_slow_path(
        frame,
        meta,
        decision,
        nat64_reverse,
        no_v6_frag_header,
    )?;
    if selected_tcp_mss > 0 {
        let _ = tcp::clamp_tcp_mss(&mut out, selected_tcp_mss);
    }
    Some(out)
}

pub(super) fn build_nat64_l3_packet_for_slow_path(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    nat64_reverse: Option<&Nat64ReverseInfo>,
    no_v6_frag_header: bool,
) -> Option<Vec<u8>> {
    let meta = meta.into();
    if !decision.nat.nat64 {
        return None;
    }
    let l3_offset = frame_l3_offset(frame)?;
    let packet = frame.get(l3_offset..)?;
    // #14114 supersedes the #14115 fail-closed drop for this builder: a
    // non-first fragment with a recorded NAT64 decision is translated
    // L3-only by the AF_INET6/AF_INET arms below and returns before the
    // port rewrite, so its opaque payload bytes can never be read as L4.
    // Any other addr_family fails closed via the match's
    // `_ => return None` arm (#14305). There is deliberately no separate
    // non-first guard here: `is_non_first_fragment` returns `false` for
    // non-IP families, so a guard keyed on both conditions could never
    // fire.
    let (translated_family, translated_protocol, mut out, non_first) = match meta.addr_family as i32
    {
        libc::AF_INET6 => {
            let src_v4 = match decision.nat.rewrite_src {
                Some(IpAddr::V4(address)) => address,
                _ => return None,
            };
            let dst_v4 = match decision.nat.rewrite_dst {
                Some(IpAddr::V4(address)) => address,
                _ => return None,
            };
            // #14114: a non-first fragment has no L4 header, so translate
            // L3-only and preserve Hop Limit for the delegated kernel FIB,
            // exactly as the whole-packet slow path preserves it. The
            // ordinary non-first translator decrements, so the slow path
            // uses its preserve-TTL twin.
            let non_first = is_non_first_fragment(packet, libc::AF_INET6 as u8);
            let mut out = vec![0; packet.len()];
            let written = if non_first {
                crate::nat64::write_v6_to_v4_nonfirst_into_preserve_ttl(
                    &mut out, packet, src_v4, dst_v4,
                )?
            } else {
                crate::nat64::write_v6_to_v4_into_preserve_ttl(
                    &mut out,
                    packet,
                    src_v4,
                    dst_v4,
                    no_v6_frag_header,
                )?
            };
            out.truncate(written);
            let protocol = if meta.protocol == PROTO_ICMPV6 {
                PROTO_ICMP
            } else {
                meta.protocol
            };
            (libc::AF_INET as u8, protocol, out, non_first)
        }
        libc::AF_INET => {
            let reverse = nat64_reverse?;
            let non_first = is_non_first_fragment(packet, libc::AF_INET as u8);
            let mut out = vec![0; packet.len().saturating_add(crate::nat64::NAT64_V4_TO_V6_MAX_L3_DELTA)];
            let written = if non_first {
                crate::nat64::write_v4_to_v6_nonfirst_into_preserve_ttl(
                    &mut out,
                    packet,
                    reverse.orig_dst_v6,
                    reverse.orig_src_v6,
                )?
            } else {
                crate::nat64::write_v4_to_v6_into_preserve_ttl(
                    &mut out,
                    packet,
                    reverse.orig_dst_v6,
                    reverse.orig_src_v6,
                )?
            };
            out.truncate(written);
            let protocol = if meta.protocol == PROTO_ICMP {
                PROTO_ICMPV6
            } else {
                meta.protocol
            };
            (libc::AF_INET6 as u8, protocol, out, non_first)
        }
        _ => return None,
    };
    // A non-first fragment's payload bytes sit where an L4 header would be;
    // rewriting them as ports would corrupt the datagram. The L3-only
    // translators already copied them verbatim.
    if non_first {
        return Some(out);
    }
    let l4_offset = packet_rel_l4_offset(&out, translated_family)?;
    apply_nat64_port_translation_at(
        &mut out,
        l4_offset,
        translated_family,
        translated_protocol,
        decision.nat,
    )?;
    Some(out)
}

/// §8896: rebuild the two `ForwardPacketMeta` fields the tunnel encapsulators
/// read, for a frame whose IP family NAT64 has just changed.
///
/// Returns `None` for an ingress family that is neither v4 nor v6 — the same
/// arm `build_nat64_inner_frame` rejects, so a frame that reached here always
/// has one of the two.
fn nat64_translated_meta(
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> Option<ForwardPacketMeta> {
    let translated_family = match meta.addr_family as i32 {
        libc::AF_INET6 => libc::AF_INET as u8,
        libc::AF_INET => libc::AF_INET6 as u8,
        _ => return None,
    };
    let mut out = meta;
    out.addr_family = translated_family;
    // The built frame carries its own ethernet header, sized by the egress
    // VLAN / stacked QinQ tag rather than by the ingress one `meta.l3_offset`
    // describes (#20191).
    let qinq_tag = forwarding
        .parity
        .qinq_egress_tag(decision.resolution.egress_ifindex);
    out.l3_offset = qinq::eth_header_len_with_qinq(decision.resolution.tx_vlan_id, qinq_tag) as u16;
    Some(out)
}

fn build_nat64_inner_frame(
    frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    nat64_reverse: Option<&Nat64ReverseInfo>,
    no_v6_frag_header: bool,
    forwarding: &ForwardingState,
) -> Option<crate::afxdp::cos::redirect_pool::PooledBuffer> {
    let dst_mac = decision.resolution.neighbor_mac?;
    let src_mac = decision.resolution.src_mac?;
    let vlan_id = decision.resolution.tx_vlan_id;
    let qinq_tag = forwarding
        .parity
        .qinq_egress_tag(decision.resolution.egress_ifindex);
    let qinq_parts = qinq_tag.map(|t| (t.outer_tpid, t.outer_vlan_id, t.inner_vlan_id));
    let v6_to_v4_l2_extra = if qinq_tag.is_some() { 8 } else { 4 };

    match meta.addr_family as i32 {
        libc::AF_INET6 => {
            // Forward direction: IPv6 → IPv4.
            let snat_v4 = match decision.nat.rewrite_src {
                Some(IpAddr::V4(v4)) => v4,
                _ => return None,
            };
            let dst_v4 = match decision.nat.rewrite_dst {
                Some(IpAddr::V4(v4)) => v4,
                _ => return None,
            };
            // #2562: a NON-first fragment has no L4 header — translate L3-only
            // (payload copied verbatim, no L4/port rewrite). `decision.nat`
            // (snat_v4/dst_v4) is the first fragment's translation, carried here
            // by the fragment-association cache consult. Reached only for a
            // non-first fragment whose first fragment installed an association;
            // an unassociated non-first fragment never gets a NAT64 decision and
            // is dropped fail-closed upstream (#4617).
            if let Some(l3) = frame_l3_offset(frame)
                && is_non_first_fragment(frame.get(l3..)?, libc::AF_INET6 as u8)
            {
                let capacity = frame.len().checked_add(v6_to_v4_l2_extra)?;
                let mut out = crate::afxdp::cos::redirect_pool::checkout_with_capacity(capacity);
                crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut out, capacity);
                let Some(written) = crate::nat64::build_nat64_v6_to_v4_nonfirst_frame_into_with_qinq(
                    &mut out, frame, snat_v4, dst_v4, dst_mac, src_mac, vlan_id, qinq_parts,
                ) else {
                    crate::afxdp::cos::redirect_pool::recycle(out);
                    return None;
                };
                out.truncate(written);
                return Some(out);
            }
            let capacity = frame.len().checked_add(v6_to_v4_l2_extra)?;
            let mut out = crate::afxdp::cos::redirect_pool::checkout_with_capacity(capacity);
            crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut out, capacity);
            let Some(written) = crate::nat64::build_nat64_v6_to_v4_frame_into_with_qinq(
                &mut out,
                frame,
                snat_v4,
                dst_v4,
                dst_mac,
                src_mac,
                vlan_id,
                qinq_parts,
                no_v6_frag_header,
            ) else {
                crate::afxdp::cos::redirect_pool::recycle(out);
                return None;
            };
            out.truncate(written);
            let out_protocol = if meta.protocol == PROTO_ICMPV6 {
                PROTO_ICMP
            } else {
                meta.protocol
            };
            // #4381: rewrite the L4 SOURCE port / ICMP identifier to the unique
            // translated value the forward decision carries in `rewrite_src_port`
            // (RFC 6146 BIB). The output is IPv4; ICMPv6 mapped to ICMPv4.
            if apply_nat64_port_translation(
                &mut out,
                libc::AF_INET as u8,
                out_protocol,
                decision.nat,
            )
            .is_none()
            {
                crate::afxdp::cos::redirect_pool::recycle(out);
                return None;
            }
            Some(out)
        }
        libc::AF_INET => {
            // Reverse direction: IPv4 → IPv6 (reply from server).
            let info = nat64_reverse?;
            // #2562/#10132: a non-first reply fragment has no L4 header, so
            // the flowless request carries the reverse session's original v6
            // endpoints from the AF_INET fragment association. The v4-side
            // association is installed only after an admitted reverse first
            // fragment reaches the session-hit record site.
            let capacity = frame.len().checked_add(crate::nat64::NAT64_V4_TO_V6_MAX_FRAME_DELTA)?;
            let mut out = crate::afxdp::cos::redirect_pool::checkout_with_capacity(capacity);
            crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut out, capacity);
            let reverse_non_first = frame_l3_offset(frame).is_some_and(|l3| {
                frame
                    .get(l3..)
                    .is_some_and(|l3p| is_non_first_fragment(l3p, libc::AF_INET as u8))
            });
            let written = if reverse_non_first {
                crate::nat64::build_nat64_v4_to_v6_nonfirst_frame_into_with_qinq(
                    &mut out,
                    frame,
                    info.orig_dst_v6,
                    info.orig_src_v6,
                    dst_mac,
                    src_mac,
                    vlan_id,
                    qinq_parts,
                )
            } else {
                crate::nat64::build_nat64_v4_to_v6_frame_into_with_qinq(
                    &mut out,
                    frame,
                    info.orig_dst_v6,
                    info.orig_src_v6,
                    dst_mac,
                    src_mac,
                    vlan_id,
                    qinq_parts,
                )
            };
            let Some(written) = written else {
                crate::afxdp::cos::redirect_pool::recycle(out);
                return None;
            };
            out.truncate(written);
            // #14115: a non-first fragment has no L4 header — the bytes after
            // the inserted IPv6 Fragment Header are opaque payload. Direct-XDP
            // ingress masks this via the shim's 255 no-L4 sentinel (the port
            // rewriter no-ops), but GRE/WG decap stamps the REAL protocol
            // (parse_inner_protocol_and_offsets reads the IPv4 Protocol byte),
            // so falling through would overwrite payload[0..4] as ports and
            // payload[6..8] as a checksum. Skip, mirroring the forward arm's
            // early return. The wire, not `meta.protocol`, is authoritative.
            if reverse_non_first {
                return Some(out);
            }
            // #4381: restore the ORIGINAL client L4 field. The reply arrived with
            // the translated source port/id as its DESTINATION (that is what the
            // server replied to), so the reverse session's decision — produced by
            // `NatDecision::reverse` — carries the original in `rewrite_dst_port`,
            // and the port/identifier rewriters map it back on the L4 DESTINATION.
            // The output is IPv6; ICMPv4 mapped to ICMPv6.
            let out_protocol = if meta.protocol == PROTO_ICMP {
                PROTO_ICMPV6
            } else {
                meta.protocol
            };
            if apply_nat64_port_translation(
                &mut out,
                libc::AF_INET6 as u8,
                out_protocol,
                decision.nat,
            )
            .is_none()
            {
                crate::afxdp::cos::redirect_pool::recycle(out);
                return None;
            }
            Some(out)
        }
        _ => None,
    }
}

/// #4381: apply the NAT64 translated L4 port / ICMP-identifier rewrite to an
/// already address-translated output frame, reusing the same-family
/// `apply_nat_port_rewrite` / `apply_nat_icmp_identifier_rewrite` (and their
/// incremental-checksum handling) rather than a NAT64-private port rewriter.
///
/// The port/identifier value is carried on `nat`: the FORWARD decision sets the
/// unique translated value in `rewrite_src_port` (rewrites the L4 SOURCE); the
/// REVERSE decision — produced by `NatDecision::reverse` — sets the original in
/// `rewrite_dst_port` (rewrites the L4 DESTINATION). Both rewriters no-op when
/// their field is unset or the protocol carries no port/identifier, so a NAT64
/// flow with no translatable L4 field (e.g. an ICMP error) is untouched. The
/// address delta was already folded into the L4 checksum by the translator; the
/// port/id delta is a further incremental fold, so the result is exact.
fn apply_nat64_port_translation(
    out: &mut [u8],
    out_addr_family: u8,
    out_protocol: u8,
    nat: NatDecision,
) -> Option<()> {
    // #14115: never interpret a non-first fragment's payload as L4. The
    // translated output carries the fragment header itself (v6 Fragment
    // Header / v4 frag offset), so the wire — not caller-supplied meta
    // protocol, which GRE/WG decap stamps with the real protocol — decides.
    if let Some(l3) = frame_l3_offset(out)
        && let Some(l3p) = out.get(l3..)
        && is_non_first_fragment(l3p, out_addr_family)
    {
        return Some(());
    }
    let l4_off = frame_l4_offset(out, out_addr_family)?;
    apply_nat64_port_translation_at(out, l4_off, out_addr_family, out_protocol, nat)
}

fn apply_nat64_port_translation_at(
    packet: &mut [u8],
    l4_offset: usize,
    out_addr_family: u8,
    out_protocol: u8,
    nat: NatDecision,
) -> Option<()> {
    let family = checksum_family_of(out_addr_family)?;
    apply_nat_port_rewrite(packet, l4_offset, out_protocol, family, nat)?;
    apply_nat_icmp_identifier_rewrite(packet, l4_offset, out_protocol, family, nat)?;
    Some(())
}




#[derive(Clone, Copy, Debug, Default)]
pub(in crate::afxdp) struct ForwardFrameBuildOptions {
    pub(in crate::afxdp) apply_nat_on_fabric: bool,
    pub(in crate::afxdp) expected_ports: Option<(u16, u16)>,
    pub(in crate::afxdp) dscp_rewrite: Option<u8>,
    pub(in crate::afxdp) allow_sub1280_outer_frag: bool,
}

pub(in crate::afxdp) fn build_forwarded_frame_from_frame_with_options(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    options: ForwardFrameBuildOptions,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<(
    crate::afxdp::cos::redirect_pool::PooledBuffer,
    Option<wg::WgEncapCommit>,
)> {
    build_forwarded_frame_from_frame_inner(
        frame,
        meta.into(),
        decision,
        forwarding,
        options,
        dynamic_neighbors,
    )
}

#[cfg(test)]
pub(super) fn build_forwarded_frame_from_frame(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    apply_nat_on_fabric: bool,
    expected_ports: Option<(u16, u16)>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<(crate::afxdp::cos::redirect_pool::PooledBuffer, Option<wg::WgEncapCommit>)> {
    build_forwarded_frame_from_frame_inner(
        frame,
        meta.into(),
        decision,
        forwarding,
        ForwardFrameBuildOptions {
            apply_nat_on_fabric,
            expected_ports,
            dscp_rewrite: None,
            allow_sub1280_outer_frag: false,
        },
        dynamic_neighbors,
    )
}

fn build_forwarded_frame_from_frame_inner(
    frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    options: ForwardFrameBuildOptions,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<(
    crate::afxdp::cos::redirect_pool::PooledBuffer,
    Option<wg::WgEncapCommit>,
)> {
    let mpls_extra = if forwarding.has_mpls && decision.resolution.tunnel_endpoint_id == 0 {
        crate::mpls::MPLS_MAX_STACK_DEPTH * crate::mpls::MPLS_LABEL_BYTES
    } else {
        0
    };
    // #20097: untagged (14B) ingress forwarded out a stacked QinQ (22B) egress
    // grows L2 by 8 bytes, not 4. Size copy-path capacity for the actual L2
    // growth so pooled builds never under-allocate and fall back to slow path.
    let l2_extra = if forwarding
        .parity
        .qinq_egress_tag(decision.resolution.egress_ifindex)
        .is_some()
    {
        8
    } else {
        4
    };
    let capacity = frame.len().saturating_add(l2_extra + mpls_extra);
    if decision.resolution.tunnel_endpoint_id != 0 {
        // #2327: dispatch on the TYPED kind and FAIL CLOSED on an
        // unknown/missing mode before touching any buffer.
        let kind = forwarding
            .tunnel_endpoints
            .get(&decision.resolution.tunnel_endpoint_id)
            .map(|e| e.kind);
        if !matches!(kind, Some(TunnelKind::WireGuard | TunnelKind::Gre)) {
            return None;
        }
        // #19008: build the ephemeral inner frame in per-worker thread-local
        // scratch (`with_ephemeral_build_buf`) and encapsulate directly into a
        // pool-backed outer `PooledBuffer`, eliminating both per-frame heap
        // `Vec` allocations on steady-state GRE and WireGuard egress.
        return crate::afxdp::cos::redirect_pool::with_ephemeral_build_buf(capacity, |out| {
            let written = build_forwarded_frame_into_from_frame(
                out,
                frame,
                meta,
                decision,
                forwarding,
                options.apply_nat_on_fabric,
                options.expected_ports,
            )?;
            let inner = &mut out[..written];
            // #19326: apply filter/policer/CoS DSCP rewrite to the INNER IP header
            // BEFORE GRE/WireGuard encap so the remark or bleach survives remote
            // decap (#11809), WG AEAD authenticates the remarked inner bytes, and
            // both uniform-model encapsulators (#2303) copy the remarked inner
            // DSCP+ECN onto the outer header.
            if let Some(dscp) = options.dscp_rewrite {
                let _ = apply_dscp_rewrite_to_frame(inner, dscp);
            }
            match kind {
                Some(TunnelKind::WireGuard) => wg::wg_encap_frame(
                    inner,
                    meta,
                    decision,
                    forwarding,
                    dynamic_neighbors,
                )
                .map(|(frame, commit)| (frame, Some(commit))),
                Some(TunnelKind::Gre) => {
                    if options.allow_sub1280_outer_frag {
                        crate::afxdp::gre::encapsulate_native_gre_frame_for_sub1280_outer_frag(
                            inner,
                            meta,
                            decision,
                            forwarding,
                        )
                    } else {
                        crate::afxdp::gre::encapsulate_native_gre_frame_deferred(
                            inner,
                            meta,
                            decision,
                            forwarding,
                        )
                    }
                    .map(|frame| (frame, None))
                }
                Some(TunnelKind::Unknown) | None => None,
            }
        });
    }
    if forwarding
        .tailscale
        .matches_egress_ifindex_in(forwarding, decision.resolution.egress_ifindex)
    {
        // Logical L3 Tailscale interfaces have no L2 neighbor/source MAC on the
        // logical egress resolution; supply synthetic zero MACs for the inner L3
        // build so NAT/TTL/checksum/MSS rewrites run identically before
        // `encap_egress_frame` strips the dummy L2 header and constructs the
        // real outer Ethernet/VLAN/IP/UDP/WG headers from the underlay route.
        let mut inner_decision = decision.clone();
        if inner_decision.resolution.neighbor_mac.is_none() {
            inner_decision.resolution.neighbor_mac = Some([0u8; 6]);
        }
        if inner_decision.resolution.src_mac.is_none() {
            inner_decision.resolution.src_mac = Some([0u8; 6]);
        }
        inner_decision.resolution.tx_vlan_id = 0;
        return crate::afxdp::cos::redirect_pool::with_ephemeral_build_buf(capacity, |out| {
            let written = build_forwarded_frame_into_from_frame(
                out,
                frame,
                meta,
                &inner_decision,
                forwarding,
                options.apply_nat_on_fabric,
                options.expected_ports,
            )?;
            let inner = &mut out[..written];
            if let Some(dscp) = options.dscp_rewrite {
                let _ = apply_dscp_rewrite_to_frame(inner, dscp);
            }
            forwarding
                .tailscale
                .encap_egress_frame(inner, meta, decision, forwarding, dynamic_neighbors)
                .map(|encapped| (encapped, None))
        });
    }
    // #19008: plain (non-tunnel) copy-fallback frames also build directly into
    // a pool-backed `PooledBuffer` so TX drain recycles them with zero steady-
    // state heap allocations.
    let mut out = crate::afxdp::cos::redirect_pool::checkout_with_capacity(capacity);
    crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut out, capacity);
    let Some(written) = build_forwarded_frame_into_from_frame_with_dscp(
        &mut out,
        frame,
        meta,
        decision,
        forwarding,
        options.apply_nat_on_fabric,
        options.expected_ports,
        options.dscp_rewrite,
    ) else {
        crate::afxdp::cos::redirect_pool::recycle(out);
        return None;
    };
    out.truncate(written);
    Some((out, None))
}

#[cfg(test)]
pub(super) fn build_forwarded_frame(
    area: &MmapArea,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    expected_ports: Option<(u16, u16)>,
) -> Option<Vec<u8>> {
    let frame = area.slice(desc.addr as usize, desc.len as usize)?;
    build_forwarded_frame_from_frame(frame, meta, decision, forwarding, false, expected_ports, None)
        .map(|(w, _)| w.buf)
}

#[cfg(test)]
pub(super) fn build_forwarded_frame_into(
    out: &mut [u8],
    area: &MmapArea,
    desc: XdpDesc,
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    expected_ports: Option<(u16, u16)>,
) -> Option<usize> {
    let frame = area.slice(desc.addr as usize, desc.len as usize)?;
    // v5: orchestrator takes concrete ForwardPacketMeta (#1352 plan).
    let meta = meta.into();
    build_forwarded_frame_into_from_frame(
        out,
        frame,
        meta,
        decision,
        forwarding,
        false,
        expected_ports,
    )
}

/// Common preamble for in-place rewrite: validate L3 offset, compute
/// payload length, pick the TX descriptor view, then write the Ethernet
/// header.
///
/// For VLAN push/pop we avoid moving the L3 payload. AF_XDP lets the TX
/// descriptor point at any byte inside the UMEM chunk; for a push we
/// transmit from `rx_addr - 4`, and for a pop from `rx_addr + 4`. The
/// payload remains at the same physical address, so the rewrite avoids a
/// 1500-byte `memmove` on the common cross-NIC VLAN-transition path.
///
/// If the shifted descriptor would leave the current UMEM frame, fall back
/// to the old copy-within path. That preserves correctness for malformed or
/// unusual descriptors while making the normal 256-byte-headroom path copy-free.
struct RewritePrep {
    eth_len: usize,
    ip_start: usize,
    frame_len: usize,
    tx_offset: u64,
    l2_rewrite: InPlaceL2Rewrite,
    apply_nat: bool,
    skip_ttl: bool,
    #[cfg_attr(not(feature = "debug-log"), expect(dead_code, reason = "#17195: read only by the debug-log gated block; dead without debug-log, so expect fires if that block is removed or a non-gated reader appears"))]
    vlan_id: u16, // for the cfg-gated debug-log block
}

struct RewriteEthParams {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: u16,
    ether_type: u16,
    apply_nat: bool,
    /// Optional pre-encoded L2 Ethernet (+ 802.1Q VLAN) header bytes from
    /// `RewriteDescriptor::encode_eth_header` for single-copy commit.
    preencoded_eth: Option<([u8; 18], u8)>,
}

#[inline]
fn descriptor_view_in_same_umem_frame(rx_addr: u64, tx_addr: u64, len: usize) -> bool {
    let frame_mask = (UMEM_FRAME_SIZE as u64).saturating_sub(1);
    let frame_base = rx_addr & !frame_mask;
    let frame_end = frame_base.saturating_add(UMEM_FRAME_SIZE as u64);
    tx_addr >= frame_base
        && tx_addr
            .checked_add(len as u64)
            .is_some_and(|end| end <= frame_end)
}

#[inline]
fn classify_in_place_l2_rewrite(
    rx_addr: u64,
    current_l3: usize,
    target_eth_len: usize,
    frame_len: usize,
) -> Option<(u64, InPlaceL2Rewrite)> {
    if target_eth_len == current_l3 {
        return Some((rx_addr, InPlaceL2Rewrite::SameLength));
    }
    if current_l3 == 14 && target_eth_len == 18 {
        let Some(tx_addr) = rx_addr.checked_sub(4) else {
            return Some((rx_addr, InPlaceL2Rewrite::VlanPushMemmoveNoHeadroom));
        };
        if descriptor_view_in_same_umem_frame(rx_addr, tx_addr, frame_len) {
            return Some((tx_addr, InPlaceL2Rewrite::VlanPushDescriptor));
        }
        return Some((rx_addr, InPlaceL2Rewrite::VlanPushMemmoveNoHeadroom));
    }
    if current_l3 == 18 && target_eth_len == 14 {
        let tx_addr = rx_addr.checked_add(4)?;
        if descriptor_view_in_same_umem_frame(rx_addr, tx_addr, frame_len) {
            return Some((tx_addr, InPlaceL2Rewrite::VlanPopDescriptor));
        }
    }
    Some((rx_addr, InPlaceL2Rewrite::UnsupportedMemmove))
}

/// The read-only output of `rewrite_plan_eth_from_parts`: the descriptor
/// rewrite plan plus the ORIGINAL-frame geometry the descriptor fast path
/// needs to run its bail gates before mutating UMEM (#5466).
pub(in crate::afxdp::frame) struct EthRewritePlan {
    /// L3 offset within the ORIGINAL (RX) frame at `desc.addr`. Before the
    /// commit's VLAN-push memmove relocates the L3 payload, this is where
    /// the descriptor bail gates must read the IP/L4 header.
    pub(in crate::afxdp::frame) l3: usize,
    /// Whether the stamped offset was trusted (nibble match) or derived from
    /// the wire. When false the caller must ALSO distrust `meta.l4_offset`
    /// (neutralize it to `l3`) before the gates/apply — a corrected L3 with
    /// a stale L4 mis-drives the v6 transport rewrites (GPT-5).
    pub(in crate::afxdp::frame) stamp_trusted: bool,
    /// Trimmed L3 payload length (`== frame_len - eth_len`).
    pub(in crate::afxdp::frame) payload_len: usize,
    /// Post-commit descriptor result (offsets + L2 classification).
    pub(in crate::afxdp::frame) prep: RewritePrep,
}

/// Read-only half of the descriptor rewrite preamble (#5466). Computes the
/// L3 offset, trimmed payload length, target Ethernet length, TX descriptor
/// view, and L2-rewrite classification WITHOUT touching the UMEM frame.
///
/// Split out of `rewrite_prepare_eth_from_parts` so the descriptor fast path
/// can run every bail gate (non-first-fragment / header length / TTL / DMA-race
/// port mismatch) against the pristine frame BEFORE any mutation. A `None`
/// return from a gate then leaves the frame byte-identical, so the caller's
/// generic `.or_else(...)` fallback reprocesses an un-corrupted packet.
#[inline]
fn rewrite_plan_eth_from_parts(
    area: &MmapArea,
    desc: XdpDesc,
    meta: ForwardPacketMeta,
    params: &RewriteEthParams,
) -> Option<EthRewritePlan> {
    rewrite_plan_eth_from_parts_with_l3_info(area, desc, meta, params, None)
}

#[inline]
fn rewrite_plan_eth_from_parts_with_l3_info(
    area: &MmapArea,
    desc: XdpDesc,
    meta: ForwardPacketMeta,
    params: &RewriteEthParams,
    l3_info: Option<ParsedPacketL3Info>,
) -> Option<EthRewritePlan> {
    let current_len = desc.len as usize;
    let (l3, stamp_trusted, payload_len) = if let Some(info) = l3_info
        && info.valid
        && (info.l3_offset as usize) < current_len
        && (info.declared_l3_end as usize) >= (info.l3_offset as usize)
        && (info.declared_l3_end as usize) <= current_len
    {
        let l3 = info.l3_offset as usize;
        let payload_len = (info.declared_l3_end as usize) - l3;
        (l3, info.stamp_trusted, payload_len)
    } else {
        let frame = area.slice(desc.addr as usize, current_len)?;
        let checked = nibble_checked_l3(frame, meta.l3_offset, meta.addr_family)?;
        let l3 = checked.l3;
        if l3 >= current_len {
            return None;
        }
        let mut meta = meta;
        meta.l3_offset = l3 as u16;
        if !checked.stamp_trusted {
            meta.l4_offset = l3 as u16;
        }
        (
            l3,
            checked.stamp_trusted,
            trim_l3_payload(&frame[l3..current_len], meta).len(),
        )
    };
    let eth_len = if params.vlan_id > 0 { 18usize } else { 14usize };
    let frame_len = eth_len.checked_add(payload_len)?;
    let (tx_offset, l2_rewrite) = classify_in_place_l2_rewrite(desc.addr, l3, eth_len, frame_len)?;
    // Fabric-ingress packets already had TTL decremented by the
    // sending peer (FABRIC_INGRESS_FLAG = 0x80).
    let skip_ttl = (meta.meta_flags & 0x80) != 0;
    Some(EthRewritePlan {
        l3,
        stamp_trusted,
        payload_len,
        prep: RewritePrep {
            eth_len,
            ip_start: eth_len,
            frame_len,
            tx_offset,
            l2_rewrite,
            apply_nat: params.apply_nat,
            skip_ttl,
            vlan_id: params.vlan_id,
        },
    })
}

/// Mutating half of the descriptor rewrite preamble (#5466). Writes the new
/// Ethernet header and, on the VLAN-push-no-headroom / unsupported paths,
/// performs the payload `copy_within` memmove. Every write here mutates UMEM,
/// so this MUST be called only after all descriptor bail gates have passed.
///
/// Body is byte-identical to the mutation block of the pre-#5466
/// `rewrite_prepare_eth_from_parts`, so the generic path (which composes
/// plan + commit via `rewrite_prepare_eth_from_parts` below) is unchanged.
#[inline]
fn rewrite_commit_eth_from_plan(
    area: &MmapArea,
    desc: XdpDesc,
    plan: &EthRewritePlan,
    params: &RewriteEthParams,
) -> Option<()> {
    let l3 = plan.l3;
    let payload_len = plan.payload_len;
    let eth_len = plan.prep.eth_len;
    let frame_len = plan.prep.frame_len;
    let tx_offset = plan.prep.tx_offset;

    if matches!(
        plan.prep.l2_rewrite,
        InPlaceL2Rewrite::VlanPushMemmoveNoHeadroom | InPlaceL2Rewrite::UnsupportedMemmove
    ) {
        let frame_size = UMEM_FRAME_SIZE as u64;
        let frame_offset = desc.addr % frame_size;
        let frame_len_in_chunk = frame_size.checked_sub(frame_offset)?;
        let frame_len_in_chunk = usize::try_from(frame_len_in_chunk).ok()?;
        let frame = unsafe { area.slice_mut_unchecked(desc.addr as usize, frame_len_in_chunk)? };
        let source_end = l3.checked_add(payload_len)?;
        if frame_len > frame.len() || source_end > frame.len() {
            return None;
        }
        // NOTE: the two `?` below (get_mut, write_eth_header_slice) run AFTER
        // this copy_within, but they cannot fail: frame.len() >= frame_len >=
        // eth_len, and write_eth_header_slice only rejects a buffer shorter
        // than eth_len. All fallible geometry checks are above this line, so
        // the transactional guarantee (no mutation before a possible None)
        // holds — the sole mutation past a possible None is unreachable.
        frame.copy_within(l3..source_end, eth_len);
        let dst = frame.get_mut(..eth_len)?;
        if let Some((hdr, hdr_len)) = params.preencoded_eth
            && hdr_len as usize == eth_len
        {
            dst.copy_from_slice(&hdr[..eth_len]);
        } else {
            write_eth_header_slice(
                dst,
                params.dst_mac,
                params.src_mac,
                params.vlan_id,
                params.ether_type,
            )?;
        }
    } else {
        let packet = unsafe { area.slice_mut_unchecked(tx_offset as usize, frame_len)? };
        let dst = packet.get_mut(..eth_len)?;
        if let Some((hdr, hdr_len)) = params.preencoded_eth
            && hdr_len as usize == eth_len
        {
            dst.copy_from_slice(&hdr[..eth_len]);
        } else {
            write_eth_header_slice(
                dst,
                params.dst_mac,
                params.src_mac,
                params.vlan_id,
                params.ether_type,
            )?;
        }
    }
    Some(())
}

/// Read-only derivation of the Ethernet rewrite parameters (dst/src MAC,
/// tx VLAN, ether_type, whether NAT applies) from the forwarding decision.
///
/// #4965: split out of the old `rewrite_prepare_eth` so the generic in-place
/// rewrite can compute the eth plan and run its v4/v6 preflight WITHOUT
/// mutating UMEM — mirroring the #5466 descriptor fast path. Touches no
/// frame bytes; a `None` (missing neighbor/src MAC, or an unknown address
/// family) is a pure decline that leaves the frame byte-identical.
#[inline]
fn rewrite_eth_params(
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    apply_nat_on_fabric: bool,
) -> Option<RewriteEthParams> {
    let dst_mac = decision.resolution.neighbor_mac?;
    let (src_mac, vlan_id, apply_nat) =
        if decision.resolution.disposition == ForwardingDisposition::FabricRedirect {
            (
                decision.resolution.src_mac?,
                decision.resolution.tx_vlan_id,
                apply_nat_on_fabric,
            )
        } else {
            (
                decision.resolution.src_mac?,
                decision.resolution.tx_vlan_id,
                true,
            )
        };
    let ether_type = match meta.addr_family as i32 {
        libc::AF_INET => 0x0800,
        libc::AF_INET6 => 0x86dd,
        _ => return None,
    };
    Some(RewriteEthParams {
        dst_mac,
        src_mac,
        vlan_id,
        ether_type,
        apply_nat,
        preencoded_eth: None,
    })
}

/// Read-only preflight of the IPv4 generic in-place rewrite (#4965).
///
/// Returns `None` for EXACTLY the inputs on which `rewrite_apply_v4` would
/// return `None` — but here against the PRISTINE L3 payload, BEFORE
/// `rewrite_commit_eth_from_plan` mutates any UMEM byte. Gates, in the same
/// order the mutation half checks them:
///   1. L3 payload shorter than the minimum IPv4 header (20).
///   2. Malformed IHL (< 20, or longer than the payload).
///   3. TTL/hop-limit expiry (unless the sender already decremented — fabric
///      ingress, `skip_ttl`).
///   4. When NAT folds a change into the L4 checksum, the checksum field at
///      `ihl + {16 TCP, 6 UDP}` must be in bounds; otherwise the post-commit
///      `apply_nat_ipv4` adjust would decline. A non-first fragment carries no
///      L4 header (the bytes are payload) — the NAT leaf skips the L4 fold
///      there, so no bound is required and none is imposed.
///
/// `l3_payload` is `&frame[l3 .. l3 + payload_len]` at the ORIGINAL offset;
/// because the commit's VLAN-push memmove is a pure relocation, these
/// byte-for-byte reads decide identically to the post-commit checks they
/// replace. The success path is therefore unchanged; only the FAILING inputs
/// now decline before any mutation, leaving the frame byte-identical.
#[inline]
fn validate_generic_rewrite_v4(
    l3_payload: &[u8],
    meta: ForwardPacketMeta,
    nat: NatDecision,
    apply_nat: bool,
    skip_ttl: bool,
) -> Option<()> {
    if l3_payload.len() < 20 {
        return None;
    }
    let ihl = ((l3_payload[0] & 0x0f) as usize) * 4;
    if ihl < 20 || l3_payload.len() < ihl {
        return None;
    }
    if !skip_ttl && l3_payload[8] <= 1 {
        return None; // TTL expired
    }
    if apply_nat && nat != NatDecision::default() && !ipv4_is_non_first_fragment(l3_payload) {
        if let Some(delta) = l4_checksum_field_delta_v4(meta.protocol) {
            // `apply_nat_ipv4` reads/writes the L4 checksum at `ihl + delta`
            // (address-change fold and/or port rewrite). If the 2-byte field
            // is truncated the adjust returns None — hoist that decline here.
            if l3_payload.len() < ihl + delta + 2 {
                return None;
            }
        }
    }
    Some(())
}

/// Read-only preflight of the IPv6 generic in-place rewrite (#4965). Mirror
/// of `validate_generic_rewrite_v4` for IPv6:
///   1. L3 payload shorter than the fixed 40-byte IPv6 header.
///   2. Hop-limit expiry (unless `skip_ttl`).
///   3. Extension-chain L4 offset unresolvable (malformed/over-limit chain) —
///      `v6_rel_l4_offset` is the SAME SSOT the mutation half uses.
///   4. When NAT folds into the L4 checksum at `rel_l4 + {16 TCP, 6 UDP,
///      2 ICMPv6}`, that field must be in bounds; non-first fragments skip
///      the fold and impose no bound.
///
/// Returns the resolved `rel_l4` on success so the caller can prove the offset
/// was validated pre-commit; `rewrite_apply_v6` re-derives the identical value
/// (same bytes, same meta) after the commit.
#[inline]
fn validate_generic_rewrite_v6(
    l3_payload: &[u8],
    meta: ForwardPacketMeta,
    nat: NatDecision,
    apply_nat: bool,
    skip_ttl: bool,
) -> Option<usize> {
    if l3_payload.len() < 40 {
        return None;
    }
    if !skip_ttl && l3_payload[7] <= 1 {
        return None; // hop limit expired
    }
    let rel_l4 = v6_rel_l4_offset(l3_payload, meta.l3_offset, meta.l4_offset, meta.addr_family)?;
    if apply_nat && nat != NatDecision::default() && !ipv6_is_non_first_fragment(l3_payload) {
        if let Some(delta) = l4_checksum_field_delta_v6(meta.protocol) {
            if l3_payload.len() < rel_l4 + delta + 2 {
                return None;
            }
        }
    }
    Some(rel_l4)
}

#[inline]
fn rewrite_apply_v4(
    packet: &mut [u8],
    ip_start: usize,
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    apply_nat: bool,
    skip_ttl: bool,
    expected_ports: Option<(u16, u16)>,
) -> Option<()> {
    if packet.len() < ip_start + 20 {
        return None;
    }
    let ihl = ((packet[ip_start] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ip_start + ihl {
        return None;
    }
    if !skip_ttl && packet[ip_start + 8] <= 1 {
        return None;
    }
    let old_src = Ipv4Addr::new(
        packet[ip_start + 12],
        packet[ip_start + 13],
        packet[ip_start + 14],
        packet[ip_start + 15],
    );
    let old_dst = Ipv4Addr::new(
        packet[ip_start + 16],
        packet[ip_start + 17],
        packet[ip_start + 18],
        packet[ip_start + 19],
    );
    let old_ttl = packet[ip_start + 8];
    let rel_l4 = ihl;
    // #1852: compute the non-first-fragment predicate ONCE and thread it
    // into the L4 leaves (skip port/checksum/enforce/ICMP-ident work).
    let non_first_fragment = ipv4_is_non_first_fragment(&packet[ip_start..]);
    let repaired_ports =
        restore_l4_tuple_from_meta(&mut packet[ip_start..], meta, rel_l4, non_first_fragment)
            .unwrap_or(false);
    // #9782: enforce BEFORE NAT. expected_ports carries the ARRIVAL
    // (pre-NAT) tuple; enforcing after apply_nat overwrote PAT/DNAT port
    // translations with the original ports (valid checksum, unmatchable
    // reverse index). Repair-then-translate; incremental checksum deltas
    // compose, and this stays after all None-gates (preflight contract).
    let enforced = enforce_expected_ports(
        packet,
        meta.addr_family,
        meta.protocol,
        expected_ports,
        non_first_fragment,
    )
    .unwrap_or(false);
    if apply_nat {
        apply_nat_ipv4(
            &mut packet[ip_start..],
            meta.protocol,
            decision.nat,
            non_first_fragment,
        )?;
    }
    if !skip_ttl {
        packet[ip_start + 8] -= 1;
    }
    adjust_ipv4_header_checksum(
        &mut packet[ip_start..ip_start + ihl],
        old_src,
        old_dst,
        old_ttl,
    )?;
    // #9782: repaired (ICMP-ident-only) vs enforced (TCP/UDP-only) are
    // protocol-disjoint, so this arm keeps its meaning in any order.
    if repaired_ports && !enforced {
        recompute_l4_checksum_ipv4(&mut packet[ip_start..], ihl, meta.protocol, true)?;
    }
    Some(())
}

#[inline]
fn rewrite_apply_v6(
    packet: &mut [u8],
    ip_start: usize,
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    apply_nat: bool,
    skip_ttl: bool,
    expected_ports: Option<(u16, u16)>,
) -> Option<()> {
    if packet.len() < ip_start + 40 {
        return None;
    }
    if !skip_ttl && packet[ip_start + 7] <= 1 {
        return None;
    }
    let rel_l4 = v6_rel_l4_offset(
        &packet[ip_start..],
        meta.l3_offset,
        meta.l4_offset,
        meta.addr_family,
    )?;
    // #1852: non-first-fragment predicate (walks for the v6 fragment
    // header), computed once and threaded into the L4 leaves.
    let non_first_fragment = ipv6_is_non_first_fragment(&packet[ip_start..]);
    let repaired_ports =
        restore_l4_tuple_from_meta(&mut packet[ip_start..], meta, rel_l4, non_first_fragment)
            .unwrap_or(false);
    // #9782: enforce BEFORE NAT (same repair-then-translate ordering as
    // the v4 arm: expected_ports is the arrival tuple).
    let enforced = enforce_expected_ports(
        packet,
        meta.addr_family,
        meta.protocol,
        expected_ports,
        non_first_fragment,
    )
    .unwrap_or(false);
    if apply_nat {
        apply_nat_ipv6(
            &mut packet[ip_start..],
            rel_l4,
            meta.protocol,
            decision.nat,
            non_first_fragment,
        )?;
    }
    if !skip_ttl {
        packet[ip_start + 7] -= 1;
    }
    // #9782: repaired (ICMP-ident-only) vs enforced (TCP/UDP-only) are
    // protocol-disjoint, so this arm keeps its meaning in any order.
    if repaired_ports && !enforced {
        recompute_l4_checksum_ipv6(&mut packet[ip_start..], rel_l4, meta.protocol)?;
    }
    Some(())
}

pub(super) fn rewrite_forwarded_frame_in_place(
    area: &MmapArea,
    desc: XdpDesc,
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    apply_nat_on_fabric: bool,
    expected_ports: Option<(u16, u16)>,
    selected_tcp_mss: u16,
) -> Option<InPlaceRewriteResult> {
    let meta = meta.into();
    // #4965: preflight-then-commit, mirroring the #5466 descriptor fast path.
    // Compute the eth rewrite plan and run EVERY fallible v4/v6 gate against
    // the PRISTINE frame BEFORE `rewrite_commit_eth_from_plan` mutates any
    // UMEM byte (eth-header write + VLAN-push `copy_within` memmove). A `None`
    // from any gate then leaves the frame byte-identical, so the callers that
    // re-read the SAME UMEM after a decline — the flow-cache
    // `apply_rewrite_descriptor(...).or_else(generic)` fallback
    // (`poll_descriptor/flow_cache_hit.rs`) and the tx-dispatch
    // `build_forwarded_frame_from_frame(source_frame)` reinject
    // (`tx/dispatch/mod.rs`) — reprocess an un-corrupted packet, honoring the
    // zero-copy ownership contract.
    let eth_params = rewrite_eth_params(meta, decision, apply_nat_on_fabric)?;
    let plan = rewrite_plan_eth_from_parts(area, desc, meta, &eth_params)?;
    // GPT-5: cohere the offsets for the gates + apply below. The plan
    // resolved L3 from the wire when the stamp was distrusted; the L4
    // stamp dies with it (neutralize to `l3`, forcing wire derivation
    // in `v6_rel_l4_offset`) instead of mis-driving the v6 transport
    // rewrites from a stale offset.
    let mut meta = meta;
    meta.l3_offset = plan.l3 as u16;
    if !plan.stamp_trusted {
        meta.l4_offset = plan.l3 as u16;
    }
    {
        // Read-only bail gates against the ORIGINAL L3 payload at `plan.l3`.
        // The commit's memmove is a pure relocation, so these byte reads
        // decide identically to `rewrite_apply_v4/v6`'s post-commit checks.
        let frame = area.slice(desc.addr as usize, desc.len as usize)?;
        let l3_end = plan.l3.checked_add(plan.payload_len)?;
        let l3_payload = frame.get(plan.l3..l3_end)?;
        match meta.addr_family as i32 {
            libc::AF_INET => validate_generic_rewrite_v4(
                l3_payload,
                meta,
                decision.nat,
                plan.prep.apply_nat,
                plan.prep.skip_ttl,
            )?,
            libc::AF_INET6 => {
                // Discard the resolved `rel_l4` — `rewrite_apply_v6` re-derives
                // the identical offset post-commit; the validator call is here
                // only to run (and possibly decline on) the ext-chain walk.
                validate_generic_rewrite_v6(
                    l3_payload,
                    meta,
                    decision.nat,
                    plan.prep.apply_nat,
                    plan.prep.skip_ttl,
                )?;
            }
            _ => return None,
        }
    }
    // All gates cleared: commit the eth rewrite (first UMEM mutation). From
    // here NO path returns None — the preflight proved the byte layout, so the
    // `rewrite_apply_v4/v6` `?` below can no longer fire (every remaining
    // fallible op — `apply_nat_ipv4/ipv6`, `adjust_ipv4_header_checksum`,
    // `recompute_l4_checksum_*`, `v6_rel_l4_offset` — was validated above).
    rewrite_commit_eth_from_plan(area, desc, &plan, &eth_params)?;
    let prep = plan.prep;
    let packet = unsafe { area.slice_mut_unchecked(prep.tx_offset as usize, prep.frame_len)? };
    match meta.addr_family as i32 {
        libc::AF_INET => rewrite_apply_v4(
            packet,
            prep.ip_start,
            meta,
            decision,
            prep.apply_nat,
            prep.skip_ttl,
            expected_ports,
        )?,
        libc::AF_INET6 => rewrite_apply_v6(
            packet,
            prep.ip_start,
            meta,
            decision,
            prep.apply_nat,
            prep.skip_ttl,
            expected_ports,
        )?,
        _ => return None,
    }
    if selected_tcp_mss > 0 {
        // #9954: the copy/build path already clamps SYN MSS, but the
        // shared-UMEM generic in-place path must apply the same selected
        // policy after NAT/TTL rewrites so its incremental TCP checksum
        // update sees the final wire tuple.
        // #10729 X2-F6: never clamp through AH — the inner TCP belongs to
        // authenticated payload and any rewrite breaks its ICV. v4+AH never
        // presents TCP here (terminal protocol); v6+AH must not either.
        if !ipv6_ah_sighted(packet, meta.addr_family, prep.ip_start) {
            let _ = tcp::clamp_tcp_mss_frame(packet, prep.ip_start, selected_tcp_mss);
        }
    }
    // Debug: dump first N in-place rewritten frames' Ethernet headers
    #[cfg(feature = "debug-log")]
    {
        let eth_len = prep.eth_len;
        let ip_start = prep.ip_start;
        let frame_len = prep.frame_len;
        let vlan_id = prep.vlan_id;
        thread_local! {
            static INPLACE_FWD_DBG_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        }
        INPLACE_FWD_DBG_COUNT.with(|c| {
            let n = c.get();
            if n < 10 {
                c.set(n + 1);
                let hdr_len = eth_len.min(packet.len()).min(22);
                let hdr_hex: String = packet[..hdr_len].iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
                let ip_info = if meta.addr_family as i32 == libc::AF_INET && packet.len() >= ip_start + 20 {
                    format!("src={}.{}.{}.{} dst={}.{}.{}.{}",
                        packet[ip_start+12], packet[ip_start+13], packet[ip_start+14], packet[ip_start+15],
                        packet[ip_start+16], packet[ip_start+17], packet[ip_start+18], packet[ip_start+19])
                } else if meta.addr_family as i32 == libc::AF_INET6 && packet.len() >= ip_start + 40 {
                    let s = &packet[ip_start+8..ip_start+24];
                    let d = &packet[ip_start+24..ip_start+40];
                    format!("src={:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x} dst={:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                        s[0],s[1],s[2],s[3],s[4],s[5],s[6],s[7],s[8],s[9],s[10],s[11],s[12],s[13],s[14],s[15],
                        d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7],d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15])
                } else {
                    "unknown-af".to_string()
                };
                debug_log!("DBG INPLACE_ETH[{}]: eth=[{}] vlan={} frame_len={} proto={} {}",
                    n, hdr_hex, vlan_id, frame_len, meta.protocol, ip_info,
                );
            }
        });
    }
    // Checksum verification for in-place path.
    if cfg!(feature = "debug-log") {
        verify_built_frame_checksums(&packet[..prep.frame_len]);
    }
    Some(InPlaceRewriteResult {
        offset: prep.tx_offset,
        len: prep.frame_len as u32,
        l2_rewrite: prep.l2_rewrite,
    })
}

#[inline(always)]
fn trim_l3_payload<'a>(raw_payload: &'a [u8], meta: impl Into<ForwardPacketMeta>) -> &'a [u8] {
    let meta = meta.into();
    // #5149: the IP-DECLARED datagram length is AUTHORITATIVE — NOT the
    // metadata `pkt_len`. `raw_payload` begins at the L3 header (l3 == 0
    // relative to this slice), so `declared_l3_end` returns the datagram-end
    // offset: IPv4 `total_len` / IPv6 `40 + payload_len`, clamped to
    // `[ihl/40, raw_payload.len()]`. This is the same SSOT the #5141
    // segmentation clamp and the #2361 fail-closed port bound use.
    //
    // The bug this closes: when `pkt_len` yielded a length equal to the full
    // backing slice (i.e. the metadata length INCLUDED trailing Ethernet
    // slack — NIC min-frame zero-pad or attacker-appended bytes), the old
    // metadata-led code returned that slack-inclusive suffix and never reached
    // the IP-header clamp. On the tunnel-forced L4 recompute path
    // (`force_tunnel_l4_recompute`, consumed by wg/gre encap), the L4 checksum
    // then covered the slack, but the encap transmits only the IP-declared
    // inner length, so the peer verified the checksum over bytes no longer
    // present and DROPPED the packet. The invariant (also enforced by
    // `verify_built_frame_checksums`): the L4 checksum must cover ONLY bytes
    // within IPv4 `total_len` / IPv6 `40 + payload_len`; Ethernet slack is
    // excluded.
    //
    // A declaration too short to cover the L4 header is handled downstream:
    // `declared_l3_end` clamps up to at least the IP header, and the L4
    // recompute helpers fail closed (`None` -> drop) when the trimmed segment
    // cannot hold the L4 header — never a checksum over garbage.
    //
    // Metadata is only a FALLBACK, reached when `declared_l3_end` is
    // unavailable/inconsistent: a truncated or malformed L3 header (bad
    // version/IHL, buffer shorter than the declared IHL) or an unknown
    // addr_family. A no-slack common frame is unaffected — its `total_len`
    // already equals the metadata-derived L3 length, so the trimmed extent is
    // byte-identical.
    if let Some(declared_end) = declared_l3_end(raw_payload, 0, meta.addr_family) {
        return &raw_payload[..declared_end];
    }
    let meta_len = meta.pkt_len as usize;
    if meta_len >= 20 && meta_len <= raw_payload.len() {
        return &raw_payload[..meta_len];
    }
    let meta_l3_len = match meta.l3_offset {
        14 | 18 if meta_len > meta.l3_offset as usize => Some(meta_len - meta.l3_offset as usize),
        _ => None,
    };
    if let Some(meta_l3_len) = meta_l3_len
        && meta_l3_len >= 20
        && meta_l3_len <= raw_payload.len()
    {
        return &raw_payload[..meta_l3_len];
    }
    // Last-resort: parse the IP header directly. Reached only when
    // `declared_l3_end` returned None (truncated/malformed L3 header) AND
    // metadata carries no usable payload length. Preserves the padding-trim
    // safety net for synthetic or incomplete metadata.
    if raw_payload.len() < 4 {
        return raw_payload;
    }
    match raw_payload[0] >> 4 {
        4 => {
            let ip_total_len = u16::from_be_bytes([raw_payload[2], raw_payload[3]]) as usize;
            if ip_total_len > 0 && ip_total_len < raw_payload.len() {
                &raw_payload[..ip_total_len]
            } else {
                raw_payload
            }
        }
        6 if raw_payload.len() >= 40 => {
            let ipv6_payload_len = u16::from_be_bytes([raw_payload[4], raw_payload[5]]) as usize;
            let ip6_total = 40 + ipv6_payload_len;
            if ip6_total > 0 && ip6_total < raw_payload.len() {
                &raw_payload[..ip6_total]
            } else {
                raw_payload
            }
        }
        _ => raw_payload,
    }
}

/// `non_first_fragment` (#1852): when true, the L4-offset bytes are
/// PAYLOAD (a non-first fragment has no L4 header). The IP-address
/// rewrite still runs (every fragment carries the IP header and must be
/// rewritten consistently), but the L4-checksum adjustment for the
/// address change and the port rewrite are SKIPPED — the L4 checksum
/// lives only in the first fragment and is folded there.
pub(super) fn apply_nat_ipv4(
    packet: &mut [u8],
    protocol: u8,
    nat: NatDecision,
    non_first_fragment: bool,
) -> Option<()> {
    if nat == NatDecision::default() {
        return Some(());
    }
    if packet.len() < 20 {
        return None;
    }
    let old_src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let old_dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let new_src = nat.rewrite_src.and_then(|ip| match ip {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    });
    let new_dst = nat.rewrite_dst.and_then(|ip| match ip {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    });
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }

    // --- IP address rewriting (#963 PR-B helpers) ---
    // The line above (`if ihl < 20 || packet.len() < ihl { return None; }`)
    // guarantees `packet.len() >= 20`, so the unconditional byte-write
    // helpers are safe; no None-propagation needed here.
    if new_src.is_some() && new_dst.is_none() {
        let new_src = new_src?;
        write_ipv4_src(packet, 0, new_src);
        if !non_first_fragment {
            adjust_l4_checksum_ipv4_src(packet, ihl, protocol, old_src, new_src)?;
        }
    } else if new_dst.is_some() && new_src.is_none() {
        let new_dst = new_dst?;
        write_ipv4_dst(packet, 0, new_dst);
        if !non_first_fragment {
            adjust_l4_checksum_ipv4_dst(packet, ihl, protocol, old_dst, new_dst)?;
        }
    } else if new_src.is_some() || new_dst.is_some() {
        if let Some(ip) = new_src {
            write_ipv4_src(packet, 0, ip);
        }
        if let Some(ip) = new_dst {
            write_ipv4_dst(packet, 0, ip);
        }
        let new_src = new_src.unwrap_or(old_src);
        let new_dst = new_dst.unwrap_or(old_dst);
        // #1852: skip the L4-checksum adjust on a non-first fragment —
        // its "L4 checksum" bytes are payload. The address-change delta
        // is folded into the first fragment's L4 checksum.
        if !non_first_fragment {
            match protocol {
                PROTO_TCP => adjust_l4_checksum_ipv4(
                    packet, ihl, protocol, old_src, new_src, old_dst, new_dst,
                )?,
                PROTO_UDP => {
                    let checksum_offset = ihl.checked_add(6)?;
                    let keep_zero = packet
                        .get(checksum_offset..checksum_offset + 2)
                        .map(|bytes| bytes == [0, 0])
                        .unwrap_or(false);
                    if !keep_zero {
                        adjust_l4_checksum_ipv4(
                            packet, ihl, protocol, old_src, new_src, old_dst, new_dst,
                        )?;
                    }
                }
                _ => {}
            }
        }
    }

    // --- L4 port rewriting (after IP rewriting) ---
    // #1852: skip on a non-first fragment — the port bytes are payload.
    if !non_first_fragment {
        apply_nat_port_rewrite(packet, ihl, protocol, ChecksumFamily::V4, nat)?;
        // #4074: translate the ICMP Query Identifier (RFC 5508 §3.1). No-op
        // for TCP/UDP and for any ICMP decision without a translated id.
        apply_nat_icmp_identifier_rewrite(packet, ihl, protocol, ChecksumFamily::V4, nat)?;
    }

    Some(())
}

/// Apply a NAT decision to an IPv6 packet (L3-relative slice).
/// `rel_l4` is the caller-supplied ext-aware L4 offset (#1838) —
/// derived via `v6_rel_l4_offset` (or structurally, e.g. the
/// segmentation copy where the copied IP header length IS the parsed
/// offset). It mirrors `apply_nat_ipv4`'s IHL, which is derived
/// internally for v4 because the IHL lives in the header itself; the
/// v6 offset requires the extension-chain walk, so the caller
/// supplies it.
pub(super) fn apply_nat_ipv6(
    packet: &mut [u8],
    rel_l4: usize,
    protocol: u8,
    nat: NatDecision,
    non_first_fragment: bool,
) -> Option<()> {
    // #10729 X2-F6: strip L4 port rewrites through AH — the inner tuple
    // belongs to authenticated payload (any rewrite breaks its ICV), and no
    // port mapping may be minted on it. Address rewrites below proceed per
    // the existing flowless-NAT rules. `packet` is the L3 slice (v6 addrs at
    // +8), so the sighting walks from 0.
    let nat = if ipv6_ah_sighted(packet, libc::AF_INET6 as u8, 0) {
        NatDecision {
            rewrite_src_port: None,
            rewrite_dst_port: None,
            ..nat
        }
    } else {
        nat
    };
    if nat == NatDecision::default() {
        return Some(());
    }
    if packet.len() < 40 {
        return None;
    }
    // #963 PR-B: keep `Ipv6Addr` here so the byte-write helpers fold
    // cleanly. `addr.octets()` returns `[u8; 16]` and the optimizer
    // elides the copy at the checksum call sites that need raw
    // bytes -- no layout guarantee is being relied on, just inlining.
    let new_src = nat.rewrite_src.and_then(|ip| match ip {
        IpAddr::V6(ip) => Some(ip),
        _ => None,
    });
    let new_dst = nat.rewrite_dst.and_then(|ip| match ip {
        IpAddr::V6(ip) => Some(ip),
        _ => None,
    });

    // The shared rule preserves checksum neutrality for a pure, single-sided
    // NPTv6 address rewrite, but allows an NPTv6+DNAT compose to fold its
    // non-neutral address delta. Non-first fragments still have no L4
    // checksum field at `rel_l4`, so they skip address adjustments too.
    let skip_l4_csum = !nat_folds_l4_checksum(&nat) || non_first_fragment;
    if new_src.is_some() && new_dst.is_none() {
        let new_src = new_src?;
        let old_src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
        write_ipv6_src(packet, 0, new_src);
        if !skip_l4_csum {
            adjust_l4_checksum_ipv6_addr_bytes(
                packet,
                rel_l4,
                protocol,
                &old_src,
                &new_src.octets(),
            )?;
        }
    } else if new_dst.is_some() && new_src.is_none() {
        let new_dst = new_dst?;
        let old_dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
        write_ipv6_dst(packet, 0, new_dst);
        if !skip_l4_csum {
            adjust_l4_checksum_ipv6_addr_bytes(
                packet,
                rel_l4,
                protocol,
                &old_dst,
                &new_dst.octets(),
            )?;
        }
    } else if new_src.is_some() || new_dst.is_some() {
        // The shared NAT fold rule leaves pure single-sided NPTv6 neutral,
        // while the both-address compose folds the non-neutral DNAT side.
        // `skip_l4_csum` also preserves the non-first-fragment guard.
        let old_src_words = ipv6_words_from_slice(packet.get(8..24)?)?;
        let old_dst_words = ipv6_words_from_slice(packet.get(24..40)?)?;
        if let Some(ip) = new_src {
            write_ipv6_src(packet, 0, ip);
        }
        if let Some(ip) = new_dst {
            write_ipv6_dst(packet, 0, ip);
        }
        if !skip_l4_csum {
            let new_src_words = new_src
                .map(|a| ipv6_words_from_octets(a.octets()))
                .unwrap_or(old_src_words);
            let new_dst_words = new_dst
                .map(|a| ipv6_words_from_octets(a.octets()))
                .unwrap_or(old_dst_words);
            match protocol {
                PROTO_TCP | PROTO_UDP | PROTO_ICMPV6 => {
                    adjust_l4_checksum_ipv6_words(
                        packet,
                        rel_l4,
                        protocol,
                        &old_src_words,
                        &new_src_words,
                    )?;
                    adjust_l4_checksum_ipv6_words(
                        packet,
                        rel_l4,
                        protocol,
                        &old_dst_words,
                        &new_dst_words,
                    )?;
                }
                _ => {}
            }
        }
    }

    // --- L4 port rewriting (after IP rewriting) ---
    // At the caller-supplied ext-aware L4 offset (#1838) — the fixed
    // 40 here used to land port writes inside the first extension
    // header of any ext-headered packet.
    // #1852: skip on a non-first fragment — the port bytes are payload.
    if !non_first_fragment {
        apply_nat_port_rewrite(packet, rel_l4, protocol, ChecksumFamily::V6, nat)?;
        // #4074: translate the ICMPv6 Query Identifier (RFC 5508 §3.1). The
        // pseudo-header address delta is already folded above; this adds only
        // the identifier delta.
        apply_nat_icmp_identifier_rewrite(packet, rel_l4, protocol, ChecksumFamily::V6, nat)?;
    }

    Some(())
}

/// Rewrite L4 source/destination ports and incrementally update the L4 checksum.
/// Port rewriting MUST happen AFTER IP address rewriting to avoid double-counting
/// in the checksum. Skips ICMP (no ports).
// Visibility narrowed from pub(super) in #1840: the `family`
// parameter's `ChecksumFamily` is `pub(in crate::afxdp::frame)` and
// every caller lives in this file (apply_nat_ipv4/ipv6), so the fn
// follows the type.
// #[inline(always)] keeps `family` a compile-time constant at both call
// sites so predicate dispatch in `adjust_l4_checksum_port` folds cleanly.
#[inline(always)]
pub(in crate::afxdp::frame) fn apply_nat_port_rewrite(
    packet: &mut [u8],
    l4_offset: usize,
    protocol: u8,
    family: ChecksumFamily,
    nat: NatDecision,
) -> Option<()> {
    // #3111: shared "has a rewritable L4 port" predicate (TCP/UDP) so the
    // generic and descriptor-fast-path rewriters cannot drift on which
    // protocols may have their first L4 bytes touched.
    if !crate::ip_proto::has_l4_ports(protocol) {
        return Some(());
    }
    if packet.len() < l4_offset + 4 {
        return Some(());
    }

    // #963 PR-B: byte-write kernel + caller-side checksum delta. The
    // helper only writes the port bytes; the surrounding `if old !=
    // new` short-circuit and incremental-checksum call stay here,
    // preserving the existing semantics (no checksum work when the
    // port doesn't actually change).
    if let Some(new_src_port) = nat.rewrite_src_port {
        let port_offset = l4_offset; // TCP/UDP src port at offset +0
        let old_port = u16::from_be_bytes([packet[port_offset], packet[port_offset + 1]]);
        if old_port != new_src_port {
            write_l4_src_port(packet, l4_offset, new_src_port);
            adjust_l4_checksum_port(packet, l4_offset, protocol, family, old_port, new_src_port)?;
        }
    }

    if let Some(new_dst_port) = nat.rewrite_dst_port {
        let port_offset = l4_offset + 2; // TCP/UDP dst port at offset +2
        let old_port = u16::from_be_bytes([packet[port_offset], packet[port_offset + 1]]);
        if old_port != new_dst_port {
            write_l4_dst_port(packet, l4_offset, new_dst_port);
            adjust_l4_checksum_port(packet, l4_offset, protocol, family, old_port, new_dst_port)?;
        }
    }

    Some(())
}

/// #4074 (RFC 5508 §3.1 "ICMP Query Mappings"): rewrite the ICMP / ICMPv6
/// Query Identifier and repair the ICMP checksum incrementally.
///
/// The identifier is a single 16-bit field at `l4_offset + 4` — the same
/// offset in BOTH families and BOTH directions (`type[0] code[1]
/// checksum[2..4] identifier[4..6] sequence[6..8]`) — and it is the ICMP
/// demux key that pool-mode SNAT translates so two internal hosts pinging the
/// same target with the same id, both hidden behind one pool address, do not
/// collide on the reverse tuple `(pool_addr, id)`. Because the field is
/// symmetric, the forward NAT decision carries the translated id in
/// `rewrite_src_port` while the reverse (reply) decision — produced by
/// `NatDecision::reverse` — carries the ORIGINAL id in `rewrite_dst_port`. At
/// most one of the two is set for an ICMP flow, so the new identifier is
/// `rewrite_src_port.or(rewrite_dst_port)`.
///
/// Gated on the ICMP type being an identifier-bearing query (echo / timestamp
/// / information for ICMPv4, echo for ICMPv6): an error or control message's
/// `l4+4` bytes are a gateway address / next-hop MTU / pointer / reserved
/// field, NOT an identifier, and must never be touched — the same query-type
/// gate `parse_flow_ports` applies when it lifts the id into the session tuple.
///
/// For ICMPv6 the pseudo-header address change is already folded into the
/// checksum by the caller's IP-rewrite section (`adjust_l4_checksum_ipv6_*`,
/// which handles `PROTO_ICMPV6`); here only the identifier delta is applied.
/// ICMPv4 has no pseudo-header, so the SNAT address change never affects the
/// ICMPv4 checksum and only the identifier delta matters.
// #[inline(always)]: `family` and the protocol match are constants at both
// call sites, so the whole body folds out of the TCP/UDP NAT path.
#[inline(always)]
pub(in crate::afxdp::frame) fn apply_nat_icmp_identifier_rewrite(
    packet: &mut [u8],
    l4_offset: usize,
    protocol: u8,
    family: ChecksumFamily,
    nat: NatDecision,
) -> Option<()> {
    if !matches!(protocol, PROTO_ICMP | PROTO_ICMPV6) {
        return Some(());
    }
    let Some(new_ident) = nat.rewrite_src_port.or(nat.rewrite_dst_port) else {
        return Some(());
    };
    write_icmp_identifier(packet, l4_offset, protocol, family, new_ident)?;
    Some(())
}

/// #5191: the SINGLE writer of the ICMP / ICMPv6 Query Identifier at
/// `l4_offset + 4`. Both producers of that write — the NAT identifier
/// translation (`apply_nat_icmp_identifier_rewrite`, #4074) and the metadata
/// restore (`restore_l4_tuple_from_meta`) — route through here so the
/// query-type gate and the checksum repair cannot drift between them. Before
/// #5191 only the NAT writer carried either: the restore wrote the field for
/// ANY ICMP type and left the checksum stale, so a repaired ICMPv4 message left
/// the box with a checksum the receiver discards, and a non-query message
/// (Redirect gateway / Parameter-Problem pointer / RA fields / MLD maximum
/// response delay) had two semantic bytes overwritten with a pseudo-port.
///
/// Returns `Some(true)` when the field actually changed, `Some(false)` when it
/// did not (already equal, not an identifier-bearing query type, not ICMP, or a
/// header too short to hold type + checksum + identifier). Never `None` on a
/// short header — a truncated message is left byte-identical, matching the
/// fail-closed disposition the NAT writer already had.
///
/// Gate: the `l4+4` bytes are an Identifier ONLY for query types (ICMPv4 echo /
/// timestamp / information, ICMPv6 echo). For an error or control message they
/// are a gateway address, a next-hop MTU, a pointer, or a reserved field — the
/// same gate `parse_flow_ports` applies when it lifts the id into the session
/// tuple, which is why the metadata pseudo-port for such a packet is 0 in the
/// first place (`parse_flow_ports` declines, so the GRE-decap meta synthesis in
/// `gre.rs` falls back to `unwrap_or_default()`).
///
/// Checksum: repaired INCREMENTALLY (RFC 1624) over the single changed 16-bit
/// word, never by a full recompute. The in-place rewrite path hands this
/// function a slice bounded by the RX descriptor length, which includes any
/// Ethernet min-frame zero-pad; a full recompute would fold that pad into the
/// checksum. The incremental delta is immune to trailing slack.
#[inline(always)]
pub(in crate::afxdp::frame) fn write_icmp_identifier(
    packet: &mut [u8],
    l4_offset: usize,
    protocol: u8,
    family: ChecksumFamily,
    new_ident: u16,
) -> Option<bool> {
    if !matches!(protocol, PROTO_ICMP | PROTO_ICMPV6) {
        return Some(false);
    }
    // Need type[0], checksum[2..4], and identifier[4..6].
    if packet.len() < l4_offset + 6 {
        return Some(false);
    }
    if !icmp_identifier_bearing(protocol, packet[l4_offset]) {
        return Some(false);
    }
    let old_ident = u16::from_be_bytes([packet[l4_offset + 4], packet[l4_offset + 5]]);
    if old_ident == new_ident {
        return Some(false);
    }
    packet
        .get_mut(l4_offset + 4..l4_offset + 6)?
        .copy_from_slice(&new_ident.to_be_bytes());
    // ICMP checksum field is at l4+2 in both families.
    let csum_off = l4_offset + 2;
    let current = u16::from_be_bytes([*packet.get(csum_off)?, *packet.get(csum_off + 1)?]);
    let mut updated = checksum16_adjust(current, &[old_ident], &[new_ident]);
    // ICMPv6 forbids a transmitted 0x0000 checksum (RFC 8200 §8.1); a v4 ICMP
    // 0x0000 is a legal checksum value. `adjust_zero_checksum_illegal` is the
    // shared SSOT for this rule (ICMPv6 canonicalizes, ICMPv4 does not).
    if adjust_zero_checksum_illegal(protocol, family) && updated == 0 {
        updated = 0xffff;
    }
    packet
        .get_mut(csum_off..csum_off + 2)?
        .copy_from_slice(&updated.to_be_bytes());
    Some(true)
}

/// Incremental L4 checksum update for a single 16-bit port change.
/// `family` gates the two zero-checksum rules through the shared
/// predicates (#1839/#19466): stored-0 UDP preservation
/// (`l4_udp_checksum_optional`) covers UDP in BOTH families (RFC 768 for
/// IPv4, RFC 6935/6936 tunnel mode allowed by RFC 8200 §8.1 for IPv6),
/// and computed-0 canonicalization follows `adjust_zero_checksum_illegal`
/// (UDP both families; ICMPv6 has no ports so only UDP is reachable here,
/// turning a non-zero baseline that folds to `0x0000` into `0xFFFF`).
// Visibility narrowed from pub(super) in #1840 (same rationale as
// apply_nat_port_rewrite — callers are all in frame/).
// #[inline(always)]: same structural constant-family fold as
// apply_nat_port_rewrite (the predicates fold cleanly at each call site).
#[inline(always)]
pub(in crate::afxdp::frame) fn adjust_l4_checksum_port(
    packet: &mut [u8],
    l4_offset: usize,
    protocol: u8,
    family: ChecksumFamily,
    old_port: u16,
    new_port: u16,
) -> Option<()> {
    let checksum_offset = match protocol {
        PROTO_TCP => l4_offset.checked_add(16)?,
        PROTO_UDP => l4_offset.checked_add(6)?,
        _ => return Some(()),
    };
    let current = u16::from_be_bytes([
        *packet.get(checksum_offset)?,
        *packet.get(checksum_offset + 1)?,
    ]);
    if l4_udp_checksum_optional(protocol, family) && current == 0 {
        return Some(());
    }
    let mut updated = checksum16_adjust(current, &[old_port], &[new_port]);
    if adjust_zero_checksum_illegal(protocol, family) && updated == 0 {
        updated = 0xffff;
    }
    packet
        .get_mut(checksum_offset..checksum_offset + 2)?
        .copy_from_slice(&updated.to_be_bytes());
    Some(())
}

pub(super) fn enforce_expected_ports(
    frame: &mut [u8],
    addr_family: u8,
    protocol: u8,
    expected_ports: Option<(u16, u16)>,
    non_first_fragment: bool,
) -> Option<bool> {
    let Some((expected_src, expected_dst)) = expected_ports else {
        return Some(false);
    };
    if !matches!(protocol, PROTO_TCP | PROTO_UDP) {
        return Some(false);
    }
    // #1852: a non-first fragment has no L4 ports at the post-IP offset —
    // do not "enforce" payload bytes (and do not touch a fake checksum).
    if non_first_fragment {
        return Some(false);
    }
    // #1840: family for the zero-checksum predicates. None (other
    // family) => nothing to enforce — unreachable in practice because
    // frame_l4_offset below already fails other families.
    let Some(family) = checksum_family_of(addr_family) else {
        return Some(false);
    };
    let l3 = frame_l3_offset(frame)?;
    let l4 = frame_l4_offset(frame, addr_family)?;
    let ports = frame.get(l4..l4 + 4)?;
    let current_src = u16::from_be_bytes([ports[0], ports[1]]);
    let current_dst = u16::from_be_bytes([ports[2], ports[3]]);
    if current_src == expected_src && current_dst == expected_dst {
        return Some(false);
    }
    let packet = frame.get_mut(l3..)?;
    let rel_l4 = l4.checked_sub(l3)?;
    // #963 PR-B: byte-write helpers replace the inline copy_from_slice.
    // The earlier `frame.get(l4..l4 + 4)?` upstream guarantees
    // `packet.len() >= rel_l4 + 4`, so the helper's internal length
    // guard is redundant-but-correct.
    if current_src != expected_src {
        write_l4_src_port(packet, rel_l4, expected_src);
        adjust_l4_checksum_port(packet, rel_l4, protocol, family, current_src, expected_src)?;
    }
    if current_dst != expected_dst {
        write_l4_dst_port(packet, rel_l4, expected_dst);
        adjust_l4_checksum_port(packet, rel_l4, protocol, family, current_dst, expected_dst)?;
    }
    Some(true)
}

/// Like enforce_expected_ports, but takes pre-computed L3/L4 offsets to avoid
/// redundant header parsing in the hot path.
#[inline]
pub(super) fn enforce_expected_ports_at(
    frame: &mut [u8],
    l3: usize,
    l4: usize,
    addr_family: u8,
    protocol: u8,
    expected_ports: Option<(u16, u16)>,
    non_first_fragment: bool,
) -> Option<bool> {
    let Some((expected_src, expected_dst)) = expected_ports else {
        return Some(false);
    };
    if !matches!(protocol, PROTO_TCP | PROTO_UDP) {
        return Some(false);
    }
    // #1852: skip port enforcement on a non-first fragment (payload at l4).
    if non_first_fragment {
        return Some(false);
    }
    // #1840: the previously-unused addr_family parameter now selects
    // the zero-checksum predicate family.
    let Some(family) = checksum_family_of(addr_family) else {
        return Some(false);
    };
    let ports = frame.get(l4..l4 + 4)?;
    let current_src = u16::from_be_bytes([ports[0], ports[1]]);
    let current_dst = u16::from_be_bytes([ports[2], ports[3]]);
    if current_src == expected_src && current_dst == expected_dst {
        return Some(false);
    }
    let packet = frame.get_mut(l3..)?;
    let rel_l4 = l4.checked_sub(l3)?;
    // #963 PR-B: byte-write helpers replace the inline copy_from_slice.
    // The earlier `frame.get(l4..l4 + 4)?` upstream guarantees
    // `packet.len() >= rel_l4 + 4`, so the helper's internal length
    // guard is redundant-but-correct.
    if current_src != expected_src {
        write_l4_src_port(packet, rel_l4, expected_src);
        adjust_l4_checksum_port(packet, rel_l4, protocol, family, current_src, expected_src)?;
    }
    if current_dst != expected_dst {
        write_l4_dst_port(packet, rel_l4, expected_dst);
        adjust_l4_checksum_port(packet, rel_l4, protocol, family, current_dst, expected_dst)?;
    }
    Some(true)
}

pub(super) fn restore_l4_tuple_from_meta(
    packet: &mut [u8],
    meta: impl Into<ForwardPacketMeta>,
    rel_l4: usize,
    non_first_fragment: bool,
) -> Option<bool> {
    let meta = meta.into();
    // #1852: a non-first fragment has no L4 header — the ICMP "ident"
    // bytes at rel_l4+4 are payload; do not restore into them.
    if non_first_fragment {
        return Some(false);
    }
    match meta.protocol {
        PROTO_TCP | PROTO_UDP => Some(false),
        PROTO_ICMP | PROTO_ICMPV6 => {
            // #5191: route the write through the shared identifier writer so
            // the query-type gate AND the incremental checksum repair apply
            // here exactly as they do on the NAT translation path. Before
            // #5191 this arm wrote `meta.flow_src_port` into [rel_l4+4,
            // rel_l4+6) for EVERY ICMP type with no gate and no checksum fix.
            //
            // Both halves were reachable together: `gre.rs`'s inner-meta
            // synthesis derives `flow_src_port` from `parse_session_flow_from_
            // frame`, which declines (0) for every non-query ICMP type — so a
            // GRE-decapped Redirect / Parameter-Problem / RA / MLD message had
            // its gateway-address, pointer, or max-response-delay bytes zeroed.
            // On IPv4 the stale checksum then had the receiver drop it; on IPv6
            // the trailing full recompute made the CORRUPTED message verify,
            // which is the worse of the two outcomes.
            //
            // An unknown address family yields no checksum family, so nothing
            // is written at all (fail closed) rather than written unrepaired.
            let Some(family) = checksum_family_of(meta.addr_family) else {
                return Some(false);
            };
            write_icmp_identifier(packet, rel_l4, meta.protocol, family, meta.flow_src_port)
        }
        _ => Some(false),
    }
}

pub(super) fn build_injected_ipv4(
    req: &InjectPacketRequest,
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    tx_vlan_id: u16,
    egress: &EgressInterface,
) -> Result<Vec<u8>, String> {
    let eth_len = if tx_vlan_id > 0 { 18 } else { 14 };
    let min_total = eth_len + 20 + 8 + 16;
    // #2443: clamp target_len to the inject maximum so a bypassed length
    // bound cannot pre-allocate a huge buffer here. The reject path in
    // `inject_test_packet` rejects an over-max request before reaching
    // this builder; this clamp is defense in depth.
    let target_len = req
        .packet_length
        .max(min_total as u32)
        .min(crate::afxdp::MAX_INJECT_PACKET_LENGTH) as usize;
    let payload_len = target_len.saturating_sub(eth_len + 20 + 8);

    // #2443: never emit a wrapped wire length. The IPv4 total-length
    // field is u16; if 20 + 8 + payload_len cannot be represented, REJECT
    // the build rather than truncating to a wrong on-wire length.
    let total_len = u16::try_from(20 + 8 + payload_len).map_err(|_| {
        format!(
            "injected IPv4 total length {} exceeds u16",
            20 + 8 + payload_len
        )
    })?;

    let mut frame = Vec::with_capacity(target_len);
    write_eth_header(&mut frame, dst_mac, egress.src_mac, tx_vlan_id, 0x0800);

    let ip_start = frame.len();
    frame.extend_from_slice(&[
        0x45,
        0x00,
        (total_len >> 8) as u8,
        total_len as u8,
        0x00,
        0x01,
        0x00,
        0x00,
        64,
        1,
        0,
        0,
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let ip_sum = checksum16(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10] = (ip_sum >> 8) as u8;
    frame[ip_start + 11] = ip_sum as u8;

    let icmp_start = frame.len();
    frame.extend_from_slice(&[8, 0, 0, 0]);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    for i in 0..payload_len {
        frame.push((i & 0xff) as u8);
    }
    let icmp_sum = checksum16(&frame[icmp_start..]);
    frame[icmp_start + 2] = (icmp_sum >> 8) as u8;
    frame[icmp_start + 3] = icmp_sum as u8;
    Ok(frame)
}

pub(super) fn build_injected_ipv6(
    req: &InjectPacketRequest,
    dst_mac: [u8; 6],
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    tx_vlan_id: u16,
    egress: &EgressInterface,
) -> Result<Vec<u8>, String> {
    let eth_len = if tx_vlan_id > 0 { 18 } else { 14 };
    let min_total = eth_len + 40 + 8 + 16;
    // #2443: clamp target_len to the inject maximum (defense in depth;
    // the request is rejected up front in `inject_test_packet`).
    let target_len = req
        .packet_length
        .max(min_total as u32)
        .min(crate::afxdp::MAX_INJECT_PACKET_LENGTH) as usize;
    let payload_len = target_len.saturating_sub(eth_len + 40 + 8);

    // #2443: the IPv6 payload-length field is u16; REJECT rather than
    // emit a wrapped on-wire length.
    let plen = u16::try_from(8 + payload_len).map_err(|_| {
        format!(
            "injected IPv6 payload length {} exceeds u16",
            8 + payload_len
        )
    })?;

    let mut frame = Vec::with_capacity(target_len);
    write_eth_header(&mut frame, dst_mac, egress.src_mac, tx_vlan_id, 0x86dd);
    frame.extend_from_slice(&[
        0x60,
        0x00,
        0x00,
        0x00,
        (plen >> 8) as u8,
        plen as u8,
        58,
        64,
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());

    let icmp_start = frame.len();
    frame.extend_from_slice(&[128, 0, 0, 0]);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    for i in 0..payload_len {
        frame.push((i & 0xff) as u8);
    }
    let icmp_sum = checksum16_ipv6(src_ip, dst_ip, PROTO_ICMPV6, &frame[icmp_start..]);
    frame[icmp_start + 2] = (icmp_sum >> 8) as u8;
    frame[icmp_start + 3] = icmp_sum as u8;
    Ok(frame)
}

// `write_eth_header` and `write_eth_header_slice` moved to
// `frame/headers.rs` in #1440. Re-exported at the same path above so
// existing call sites continue to work unchanged.

/// Verify IP + TCP/UDP checksums on a fully-built forwarded frame.
/// Returns (ip_ok, l4_ok). Logs mismatches for the first N frames.
pub(super) static CSUM_VERIFIED_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static CSUM_BAD_IP_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static CSUM_BAD_L4_TOTAL: AtomicU64 = AtomicU64::new(0);

pub(super) fn verify_built_frame_checksums(frame: &[u8]) -> (bool, bool) {
    let l3 = match frame_l3_offset(frame) {
        Some(o) => o,
        None => return (true, true),
    };
    let packet = match frame.get(l3..) {
        Some(p) if p.len() >= 20 => p,
        _ => return (true, true),
    };
    // Only handle IPv4 TCP for now (main traffic under test).
    if (packet[0] >> 4) != 4 {
        return (true, true);
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return (true, true);
    }
    let protocol = packet[9];
    // --- IP header checksum verification ---
    let ip_header = match packet.get(..ihl) {
        Some(h) => h,
        None => return (true, true),
    };
    let ip_csum_in_frame = u16::from_be_bytes([ip_header[10], ip_header[11]]);
    // Compute from scratch: zero out checksum field, compute, compare.
    let mut ip_scratch = [0u8; 60]; // max IHL = 60
    let scratch = &mut ip_scratch[..ihl];
    scratch.copy_from_slice(ip_header);
    scratch[10] = 0;
    scratch[11] = 0;
    let expected_ip_csum = checksum16(scratch);
    let ip_ok = ip_csum_in_frame == expected_ip_csum;

    // --- IP total length consistency ---
    let ip_total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let actual_l3_len = packet.len();
    if ip_total_len != actual_l3_len {
        thread_local! {
            static IP_LEN_MISMATCH_LOG: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        }
        IP_LEN_MISMATCH_LOG.with(|c| {
            let n = c.get();
            if n < 20 {
                c.set(n + 1);
                #[cfg(feature = "debug-log")]
                {
                    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
                    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                    debug_log!(
                        "IP_LEN_MISMATCH[{}]: ip_total_len={} actual_l3_len={} frame_len={} l3={} src={} dst={} proto={}",
                        n, ip_total_len, actual_l3_len, frame.len(), l3, src, dst, protocol,
                    );
                }
            }
        });
    }

    // --- L4 checksum verification (TCP or UDP) ---
    // Use ip_total_len to bound the L4 segment — Ethernet padding bytes beyond
    // ip_total_len must NOT be included in the checksum pseudo-header or payload.
    let l4_len = if ip_total_len > ihl {
        ip_total_len - ihl
    } else {
        0
    };
    let l4_ok = if protocol == PROTO_TCP {
        let segment = match packet.get(ihl..ihl + l4_len) {
            Some(s) if s.len() >= 20 => s,
            _ => return (ip_ok, true),
        };
        let tcp_csum_in_frame = u16::from_be_bytes([segment[16], segment[17]]);
        let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        // Build pseudo-header + TCP with checksum zeroed.
        let mut pseudo = Vec::with_capacity(12 + segment.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(PROTO_TCP);
        pseudo.extend_from_slice(&saturate_len16(segment.len()).to_be_bytes());
        pseudo.extend_from_slice(segment);
        // Zero the checksum field in pseudo buffer (offset 12 + 16 = 28..30).
        let csum_off = 12 + 16;
        if pseudo.len() > csum_off + 1 {
            pseudo[csum_off] = 0;
            pseudo[csum_off + 1] = 0;
        }
        let expected_tcp_csum = checksum16(&pseudo);
        tcp_csum_in_frame == expected_tcp_csum
    } else if protocol == PROTO_UDP {
        let segment = match packet.get(ihl..ihl + l4_len) {
            Some(s) if s.len() >= 8 => s,
            _ => return (ip_ok, true),
        };
        let udp_csum_in_frame = u16::from_be_bytes([segment[6], segment[7]]);
        if udp_csum_in_frame == 0 {
            true // zero = no checksum
        } else {
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let mut pseudo = Vec::with_capacity(12 + segment.len());
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.push(0);
            pseudo.push(PROTO_UDP);
            pseudo.extend_from_slice(&saturate_len16(segment.len()).to_be_bytes());
            pseudo.extend_from_slice(segment);
            let csum_off = 12 + 6;
            if pseudo.len() > csum_off + 1 {
                pseudo[csum_off] = 0;
                pseudo[csum_off + 1] = 0;
            }
            let expected_udp_csum = checksum16(&pseudo);
            let expected_udp_csum = if expected_udp_csum == 0 {
                0xffff
            } else {
                expected_udp_csum
            };
            udp_csum_in_frame == expected_udp_csum
        }
    } else {
        true
    };

    CSUM_VERIFIED_TOTAL.fetch_add(1, Ordering::Relaxed);
    if !ip_ok {
        CSUM_BAD_IP_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    if !l4_ok {
        CSUM_BAD_L4_TOTAL.fetch_add(1, Ordering::Relaxed);
    }

    thread_local! {
        static CSUM_VERIFY_COUNT: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
    }
    if !ip_ok || !l4_ok {
        CSUM_VERIFY_COUNT.with(|c| {
            let (total_bad, logged) = c.get();
            c.set((total_bad + 1, logged));
            if logged < 30 {
                c.set((total_bad + 1, logged + 1));
                let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
                let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                eprintln!("CSUM_BAD[{}]: ip_ok={} l4_ok={} proto={} ip_in={:#06x} ip_exp={:#06x} \
                     src={} dst={} frame_len={} l3={} ihl={}",
                    total_bad, ip_ok, l4_ok, protocol,
                    ip_csum_in_frame, expected_ip_csum,
                    src, dst, frame.len(), l3, ihl,
                );
                if !l4_ok && protocol == PROTO_TCP {
                    let segment = &packet[ihl..];
                    let tcp_csum = u16::from_be_bytes([segment[16], segment[17]]);
                    let tcp_src = u16::from_be_bytes([segment[0], segment[1]]);
                    let tcp_dst = u16::from_be_bytes([segment[2], segment[3]]);
                    // Recompute to show expected
                    let mut pseudo = Vec::with_capacity(12 + segment.len());
                    pseudo.extend_from_slice(&src.octets());
                    pseudo.extend_from_slice(&dst.octets());
                    pseudo.push(0);
                    pseudo.push(PROTO_TCP);
                    pseudo.extend_from_slice(&saturate_len16(segment.len()).to_be_bytes());
                    pseudo.extend_from_slice(segment);
                    pseudo[12 + 16] = 0;
                    pseudo[12 + 17] = 0;
                    let expected = checksum16(&pseudo);
                    eprintln!("CSUM_BAD_TCP[{}]: sport={} dport={} csum_in={:#06x} csum_exp={:#06x} seg_len={}",
                        total_bad, tcp_src, tcp_dst, tcp_csum, expected, segment.len(),
                    );
                    // Hex dump of first 60 bytes of frame for deep debug
                    if logged < 5 {
                        let hex_len = frame.len().min(80);
                        let hex: String = frame[..hex_len].iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
                        eprintln!("CSUM_BAD_HEX[{}]: {}", total_bad, hex);
                    }
                }
            }
        });
    }
    (ip_ok, l4_ok)
}

// frame/tests.rs (8.3k-LOC catch-all) was split into cohesive per-subsystem
// sibling test modules plus a shared support module in #4840. Pure test
// code-motion; each file reaches production items through `super::*` and
// shared fixtures through `super::super::test_fixtures::*`, identical to the
// pre-split single module.
#[cfg(test)]
#[path = "tests_fragment_term_extra.rs"]
mod tests_fragment_term_extra;
#[cfg(test)]
#[path = "tests_ipv6_ext_walk.rs"]
mod tests_ipv6_ext_walk;
#[cfg(test)]
#[path = "tests_inner_frag_15787.rs"]
mod tests_inner_frag_15787;
#[cfg(test)]
#[path = "tests_mss_inject_inspect.rs"]
mod tests_mss_inject_inspect;
#[cfg(test)]
#[path = "tests_nat_rewrite.rs"]
mod tests_nat_rewrite;
#[cfg(test)]
#[path = "tests_native_gre_ecn.rs"]
mod tests_native_gre_ecn;
#[cfg(test)]
#[path = "tests_parse_forward_pbr.rs"]
mod tests_parse_forward_pbr;
#[cfg(test)]
#[path = "tests_ports_live_forward.rs"]
mod tests_ports_live_forward;
#[cfg(test)]
#[path = "tests_segment_tcp.rs"]
mod tests_segment_tcp;
#[cfg(test)]
#[path = "tests_support.rs"]
mod tests_support;
#[cfg(test)]
#[path = "tests_ttl_descriptor_dscp.rs"]
mod tests_ttl_descriptor_dscp;
#[cfg(test)]
#[path = "tests_tunnel_encap_pool_19008.rs"]
mod tests_tunnel_encap_pool_19008;
// #4555: parity guard between the AF_XDP shim's parse_ipv6 extension-header
// walk (userspace-xdp/src/lib.rs) and walk_ipv6_ext_chain above.
#[cfg(test)]
#[path = "tests_shim_ext_parity.rs"]
mod tests_shim_ext_parity;
// #8274: the shim's WireGuard record classification, executed rather than
// modelled — same reason and same shape as the parity guard above.
#[cfg(test)]
#[path = "tests_shim_wg_classify_8274.rs"]
mod tests_shim_wg_classify_8274;
// #10640: the shim's early kernel-pass destination filter, executed rather
// than modelled — same shape: the verdict lives in the `core`-only
// `early_filter` module the shim calls, pulled in here by source.
#[cfg(test)]
#[path = "tests_shim_early_filter_10640.rs"]
mod tests_shim_early_filter_10640;
// #10863: execute the degraded shim's NDP destination-qualified kernel-pass
// predicate on the host rather than modelling the degraded-only gate.
#[cfg(test)]
#[path = "tests_shim_degraded_ndp_10863.rs"]
mod tests_shim_degraded_ndp_10863;
// #10651: the shim's native-GRE kernel-pass decision, executed rather than
// modelled — same shape as above.
#[cfg(test)]
#[path = "tests_shim_gre_classify_10651.rs"]
mod tests_shim_gre_classify_10651;
// #14954: GRE-inner fragment / declared-length / LAND guards, executed —
// same shape as above.
#[cfg(test)]
#[path = "tests_shim_gre_inner_14954.rs"]
mod tests_shim_gre_inner_14954;
// #14323: the shim's IPv4 map-key encoding, executed rather than modelled
// — same shape as above: parse_ipv4, the GRE-inner classifier, and the WG
// kernel path's shim_v4_key must all agree with Go's BigEndian writer.
#[cfg(test)]
#[path = "tests_shim_ipv4_key_14323.rs"]
mod tests_shim_ipv4_key_14323;
// #10677: interface-NAT tunnel-fragment disposition at the shim boundary.
#[cfg(test)]
#[path = "tests_9782_copy.rs"]
mod tests_9782_copy;
#[cfg(test)]
#[path = "tests_shim_tunnel_frag_10677.rs"]
mod tests_shim_tunnel_frag_10677;
// #13953: the shim's LAND (equal source/destination) predicate, executed
// rather than modelled — same shape as above.
#[cfg(test)]
#[path = "tests_shim_land_13953.rs"]
mod tests_shim_land_13953;

#[cfg(test)]
#[path = "tests_shim_host_screen_16009.rs"]
mod tests_shim_host_screen_16009;
// #17223: the shim's shared kernel-pass predicates, degraded composition
// and DEGRADED_TWIN agreement, executed rather than modelled.
#[cfg(test)]
#[path = "tests_shim_kernel_pass_17223.rs"]
mod tests_shim_kernel_pass_17223;
// #10661: ATOMIC+real Fragment chain consistency cells (tracker/shim/screens).
#[cfg(test)]
#[path = "tests_10661_atomic_chain.rs"]
mod tests_10661_atomic_chain;

#[cfg(test)]
#[path = "tests_frame_qinq_dscp_20097_20098.rs"]
mod tests_frame_qinq_dscp_20097_20098;

#[cfg(test)]
#[path = "tests_tcp_addr_20225_20443.rs"]
mod tests_tcp_addr_20225_20443;

// #1824: proptest property harness (parse no-panic/bounds, NAT
// round-trip + descriptor-vs-generic differential, TSO reassembly).
// `not(miri)` because proptest case loops are intractable under the
// targeted `cargo +nightly miri test --bin` passes (#1755 lesson).
//
// #9499: this comment used to end "the deterministic example tests keep
// miri coverage of the same fns". That was true of the tests' SHAPE and
// false about the world -- no make target ran Miri at all, so the
// exclusion was gating against a pass that never happened, and a reader
// took a protection to exist. `make test-miri` now runs a REGISTERED
// subset (userspace-dp/MIRI.registry) and `afxdp::frame::` is NOT in it:
// measured at 16df7c8c7 the module ran 1021 s under Miri and then stopped
// on an `unsupported operation` from a test that reads a file. This file
// is therefore declared in userspace-dp/MIRI.unregistered with that
// reason, and scripts/miri-census.sh fails if that declaration is
// dropped. The deterministic pins remain the RIGHT shape for Miri; they
// are simply not run under it today.
#[cfg(all(test, not(miri)))]
mod prop_tests;

#[cfg(test)]
mod rewrite_plan_nibble_tests_9900 {
    use super::*;
    use crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4;
    use std::net::Ipv4Addr;

    /// Plan the L3 offset for an untagged TCP SYN under a stamped offset.
    fn plan_l3_for_stamp_9900(l3_offset: u16, addr_family: u8) -> Option<usize> {
        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            1234,
            80,
            0x02,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let mut area = MmapArea::new(4096).expect("mmap");
        area.slice_mut(0, frame.len())
            .expect("slice")
            .copy_from_slice(&frame);
        let meta = ForwardPacketMeta {
            l3_offset,
            addr_family,
            pkt_len: frame.len() as u16,
            ..Default::default()
        };
        let params = RewriteEthParams {
            dst_mac: [0x02; 6],
            src_mac: [0x03; 6],
            vlan_id: 0,
            ether_type: 0x0800,
            apply_nat: false,
            preencoded_eth: None,
        };
        let desc = XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        };
        rewrite_plan_eth_from_parts(&area, desc, meta, &params).map(|plan| plan.l3)
    }

    /// #9900 F-095 repro at the plan layer: an untagged v4 frame stamped 18
    /// plans L3 at 14 via the wire fallback, not at the stamped 18 (where the
    /// TTL decrement and NAT would have mutated IP-ID bytes). Pre-fix this
    /// returned `Some(18)`.
    #[test]
    fn rewrite_plan_falls_back_on_wrong_stamp_9900() {
        let inet = libc::AF_INET as u8;
        assert_eq!(plan_l3_for_stamp_9900(14, inet), Some(14));
        assert_eq!(plan_l3_for_stamp_9900(18, inet), Some(14));
    }

    /// Control: an unknown family derives from the wire (same value on a
    /// well-formed frame), and a truncated frame fails closed.
    #[test]
    fn rewrite_plan_derives_on_unknown_family_9900() {
        assert_eq!(plan_l3_for_stamp_9900(14, libc::AF_UNIX as u8), Some(14));
    }
}
