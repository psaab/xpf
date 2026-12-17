// #2301: locally-generated Path-MTU-Discovery ICMP errors for the generic
// forwarder.
//
// The TX dispatcher only had a TCP-specific segmentation decision
// (`forwarded_tcp_may_need_segmentation`). Every other oversized forwarded
// L3 packet — UDP, ICMP, ESP, GRE, a TCP segmentation MISS, a tunnelled
// inner that grew past the egress MTU — was enqueued for TX past the egress
// MTU with no MTU signal to the sender. (What then happens to a DF-clear IPv4
// datagram is stated once, on `EgressMtuDecision::ForwardOversizeNoDf`.)
// PMTUD therefore never converged on a mixed-MTU /
// tunnel-underlay path (PPPoE 1492, cloud ~1450, VLAN stacks). For a
// routing/security appliance that is a forwarding-correctness gap, not a
// perf nicety.
//
// This module adds the egress-MTU decision and the matching ICMP error
// generators:
//   - ICMPv4 Destination Unreachable, type 3 code 4 (Fragmentation Needed
//     and DF Set) carrying the next-hop MTU in the low 16 bits of the
//     "unused" word (RFC 1191).
//   - ICMPv6 Packet Too Big, type 2 code 0, carrying the MTU in the 32-bit
//     field that replaces the "unused" word (RFC 4443 §3.2).
//
// The builders deliberately mirror `icmp::build_local_icmp_error_v4/v6`
// (L2 reflect + ingress-sourced outer IP + quoted inbound packet) rather
// than calling them, because those two functions hardcode the post-checksum
// word to zero and have no MTU parameter. icmp.rs is being edited in
// parallel (#2237/#2242), so keeping the PTB builders in their own module
// keeps the diff additive and conflict-free; the shared header/checksum
// helpers (`write_eth_header_tagged`, `write_ipv4_header`,
// `write_ipv6_header`, `checksum16`, `checksum16_ipv6`, `TxVlanTag`) and the
// RFC suppression gate (`icmp::reject_icmp_reply_suppressed`,
// `is_non_first_fragment`) are reused verbatim.

use super::*;

use super::icmp::reject_icmp_reply_suppressed;

/// Process-wide counters for egress-MTU decisions and PTB reply failures.
#[path = "icmp_ptb_counters.rs"]
pub(in crate::afxdp) mod counters;

/// Outcome of the per-forward egress-MTU decision. The fast path (the
/// forwarded L3 size fits the egress MTU) is `Forward` and adds a single
/// `usize` comparison to the dispatcher; everything else is a cold arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum EgressMtuDecision {
    /// The frame fits the egress MTU (or no egress MTU is known) — forward
    /// it unchanged. An OVERSIZED IPv4 frame without DF is
    /// [`Self::ForwardOversizeNoDf`] instead (#9328).
    Forward,
    /// The frame EXCEEDS the egress MTU, but the sender did not forbid
    /// fragmentation (IPv4 DF=0), so it is forwarded at full length anyway
    /// (#9328).
    ///
    /// Behaviourally identical to [`Self::Forward`] — that is deliberate and
    /// this variant changes no forwarding decision. It exists because the two
    /// were the SAME value, so nothing downstream could tell "it fits" from
    /// "it does not fit and we sent it anyway", and the second was booked as
    /// `enqueue_ok` + `tx_bytes_total` like any healthy forward. An operator
    /// investigating a downstream loss saw a HEALTHY counter — a wrong
    /// diagnostic, not a missing one.
    ///
    /// WHAT HAPPENS TO THE FRAME (#9395). There is no IPv4 transit fragmenter
    /// in this dataplane: a positive-controlled grep for MF/offset WRITERS finds
    /// only the three in `nat64.rs`, which copy MF/offset verbatim from an
    /// existing IPv6 Fragment Header. So the datagram leaves this decision
    /// WHOLE.
    ///
    /// POLICY (#9395): keep forwarding, and record this exception. It was
    /// decided from a PLAIN forward, where the wire size does not change: on
    /// the loss userspace cluster (mlx5 VF, 1500-byte L2 path), with `reth0.80`
    /// configured at MTU
    /// 1400, DF-clear 1450-byte UDP and ICMP datagrams reached the far host
    /// whole (no reassembly there, no NIC TX error). A drop there would break a
    /// path that delivered, and a downstream router that cannot carry the
    /// datagram may fragment it (RFC 791).
    ///
    /// NOT covered by that measurement, and not changed by the decision:
    ///   - a transformed path (NAT64, native GRE, WireGuard), where `mtu` is the
    ///     #2330 post-transform inner MTU and the translated or encapsulated
    ///     frame then meets that path's own handling. On a NATIVE-TUNNEL path
    ///     specifically the dispatcher converts this variant into a PTB
    ///     advertising the tunnel inner MTU (#10705): the encap builders
    ///     refuse to emit the frame (#2331 GRE / #1865 WG), so forward-whole
    ///     would die there as a counter-only drop with no PMTUD signal;
    ///   - a plain datagram larger than the PHYSICAL egress link (#9758).
    ///
    /// The exception is SAMPLED (see `record_exception`), so it shows that such
    /// decisions happen, delivered or not, but is neither a count nor a loss
    /// counter. Every already-fragmented IPv4 datagram is DF-clear by
    /// construction, so forwarded non-first fragments are inside this
    /// population.
    ForwardOversizeNoDf,
    /// The frame exceeds the egress MTU and the sender asked us not to
    /// fragment (IPv4 DF=1) or cannot be fragmented in transit (IPv6) —
    /// generate an ICMP Frag-Needed / Packet-Too-Big advertising
    /// `next_hop_mtu` and drop the original.
    EmitPacketTooBig { next_hop_mtu: u16 },
}

/// Compute the egress-MTU decision for a forwarded L3 frame that the TCP
/// segmentation path did NOT handle.
///
/// `frame` is the pre-NAT / pre-encap ingress (or decapsulated inner) frame
/// whose IP-declared L3 length is checked against `mtu`: plain NAT44/NAT66
/// preserves L3 datagram length, while size-changing paths (NAT64, native GRE,
/// WireGuard) pass this same pre-translation/pre-encap inner frame together
/// with a derived inner MTU (see `compute_forwarded_egress_ptb`). `l3_offset`
/// is where the L3 header starts in that frame. The decision compares the
/// IP-DECLARED L3 datagram length (the same length authority the PTB builders
/// quote — IPv4 `total_len`, IPv6 `40 + payload_len`, each clamped to the
/// buffer) against `mtu`. It deliberately does NOT use the raw buffer length
/// (`frame.len() - l3_offset`): ethernet padding / trailing bytes beyond the
/// IP datagram would otherwise mis-fire or mis-size the PTB (#2783).
///
/// Returns `Forward` whenever:
///   - no egress MTU is known for the resolution (fail-open: never invent
///     an MTU smaller than the link),
///   - the IP header is unparseable / too short to read the declared length
///     (fail-open rather than over-read a truncated buffer),
///   - the L3 datagram fits the MTU, or
///   - the frame is otherwise unparseable for the MTU check.
///
/// An oversized IPv4 datagram without DF returns
/// [`EgressMtuDecision::ForwardOversizeNoDf`]: no PTB, because the sender did
/// not forbid fragmentation (#9328, #9395). The TX dispatcher converts that
/// variant into a PTB on native-tunnel paths (#10705) — the encap builders
/// would refuse the frame, so forward-whole is not an option there.
#[inline]
pub(in crate::afxdp) fn forwarded_egress_mtu_decision(
    frame: &[u8],
    l3_offset: usize,
    addr_family: u8,
    mtu: usize,
) -> EgressMtuDecision {
    if mtu == 0 || l3_offset >= frame.len() {
        return EgressMtuDecision::Forward;
    }
    let packet = &frame[l3_offset..];
    // #2783: size the decision off the IP-DECLARED L3 length — the exact
    // length authority the PTB builders quote — not the AF_XDP buffer
    // length. A buffer that carries ethernet padding / trailing bytes
    // beyond the IP datagram would otherwise fire (or drop) a PTB for a
    // datagram that actually fits the egress MTU, then quote the smaller
    // declared packet, hiding why the decision fired. An unparseable /
    // truncated header (declared length unreadable) fails open to Forward
    // rather than over-reading the buffer.
    let Some(l3_len) = ip_declared_l3_len(packet, addr_family) else {
        return EgressMtuDecision::Forward;
    };
    if l3_len <= mtu {
        return EgressMtuDecision::Forward;
    }
    let next_hop_mtu = clamp_next_hop_mtu(mtu, addr_family);
    match addr_family as i32 {
        libc::AF_INET => {
            // Only signal PTB when the sender forbade fragmentation
            // (DF=1). A non-DF oversized datagram is the downstream's to
            // fragment; PTB-storming it would regress the prior behaviour.
            if ipv4_df_set(packet) {
                EgressMtuDecision::EmitPacketTooBig { next_hop_mtu }
            } else {
                // #9328 records it and #9395 decided to keep forwarding it. No
                // PTB: ICMP Fragmentation-Needed is meaningful only to a sender
                // that set DF, and this one did not. What happens next on each
                // path is stated once, on `ForwardOversizeNoDf`.
                EgressMtuDecision::ForwardOversizeNoDf
            }
        }
        // IPv6 routers never fragment in transit (RFC 8200 §4.5) — always
        // signal Packet-Too-Big.
        libc::AF_INET6 => EgressMtuDecision::EmitPacketTooBig { next_hop_mtu },
        _ => EgressMtuDecision::Forward,
    }
}

/// Clamp an egress (or post-transform inner) MTU to the next-hop MTU a PTB
/// advertises: floored at the per-family protocol minimum so a
/// misconfigured tiny MTU never tells the sender to use an illegal MSS,
/// capped at u16. Shared by the DF/IPv6 arm of
/// `forwarded_egress_mtu_decision` and the #10705 tunnel-NoDf conversion
/// so both quote the SAME value for one inner budget.
#[inline]
pub(in crate::afxdp) fn clamp_next_hop_mtu(mtu: usize, addr_family: u8) -> u16 {
    let floor = match addr_family as i32 {
        libc::AF_INET6 => 1280usize,
        _ => 68usize, // RFC 791 minimum IPv4 reassembly buffer / link MTU floor
    };
    mtu.max(floor).min(u16::MAX as usize) as u16
}

/// #16512: an IPv6 inner whose tunnel inner budget is below the RFC 8200
/// §5 link minimum (1280). For such a packet a PTB advertising the floored
/// 1280 can never help: RFC 8201 §4 forbids the sender reducing below
/// 1280, so `EmitPacketTooBig{1280}` + drop is a permanent blackhole for
/// every non-TCP IPv6 datagram in `(budget, 1280]` (1280-byte DNS-EDNS /
/// QUIC included). The dispatch must instead deliver such packets up to
/// 1280 by fragmenting the OUTER datagram (RFC 8200 §5 link-specific
/// fragmentation below IPv6), which the tunnel peer reassembles before
/// decap (#14645/#15102). Only the tunnel path is eligible: a plain
/// sub-1280 egress is a link that cannot carry IPv6 at all and keeps the
/// floored PTB (the #13936 commit gate rejects such links).
#[inline]
pub(in crate::afxdp) fn ipv6_tunnel_inner_below_link_minimum(
    addr_family: u8,
    inner_mtu: usize,
    uses_native_tunnel: bool,
) -> bool {
    uses_native_tunnel && addr_family as i32 == libc::AF_INET6 && inner_mtu > 0 && inner_mtu < 1280
}

/// Destination key consumed by WireGuard's AllowedIPs peer lookup when
/// calculating the transformed packet's underlay MTU. NAT64's source frame
/// still carries the original-family destination, while the builder selects
/// its WG peer from the translated inner frame; use the NAT decision's output
/// destination instead.
///
/// `needs_inner_dst` gates the frame parse (perf #14300): the destination
/// is consumed ONLY by the WireGuard arm of `post_transform_inner_mtu`
/// (per-peer underlay MTU, #2845). Plain forwards, NAT64-only (returns
/// `rewrite_dst` above) and GRE tunnels never read it, so callers pass
/// `post_transform_needs_inner_dst(..)` and skip parsing a value that
/// would be dropped on the floor.
#[inline(always)]
pub(super) fn post_transform_inner_destination(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    is_nat64: bool,
    needs_inner_dst: bool,
) -> Option<std::net::IpAddr> {
    if is_nat64 {
        return decision.nat.rewrite_dst;
    }
    if !needs_inner_dst {
        return None;
    }
    frame_l3_offset(source_frame)
        .or_else(|| {
            crate::afxdp::frame::nibble_trusted_stamp(
                source_frame,
                meta.l3_offset,
                meta.addr_family,
            )
        })
        .and_then(|l3| source_frame.get(l3..))
        .and_then(|packet| crate::afxdp::gre::inner_dst_ip(packet, meta.addr_family))
}

/// Whether `post_transform_inner_mtu` will consume `inner_dst` for this
/// decision: only a WireGuard tunnel endpoint reads it (per-peer MTU).
/// Single source of truth for the PTB caller's parse-skip gate.
#[inline]
pub(in crate::afxdp) fn post_transform_needs_inner_dst(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> bool {
    if decision.resolution.tunnel_endpoint_id == 0 {
        return forwarding
            .tailscale
            .matches_egress_ifindex_in(forwarding, decision.resolution.egress_ifindex);
    }
    forwarding
        .tunnel_endpoints
        .get(&decision.resolution.tunnel_endpoint_id)
        .is_some_and(|e| e.kind == TunnelKind::WireGuard)
}

/// #2330: the inner-source post-transform MTU for a size-changing forward
/// path (NAT64 / native GRE / WireGuard).
///
/// #2301's `forwarded_egress_mtu_decision` compares the SOURCE frame against
/// the egress MTU, which is correct ONLY for a plain forward where the
/// on-wire size does not change. For a transformed path the on-wire frame
/// GROWS (GRE/WG encap) or its header SHRINKS/GROWS (NAT64 v6<->v4), so a
/// source-frame-vs-egress-MTU comparison is wrong and #2301 deliberately
/// SKIPS these paths (`if !is_nat64 && !uses_native_tunnel`). The result was
/// a silent blackhole: an inner source whose packet will not fit
/// post-transform got NO PMTUD signal.
///
/// This returns the largest INNER IP packet length (the L3 size of the
/// pre-transform `source_frame` the dispatcher already holds) whose
/// transformed frame is guaranteed to fit the egress/transport MTU. Feeding
/// it to `forwarded_egress_mtu_decision` as the `mtu` argument turns the
/// existing per-family DF/IPv6 decision + the existing PTB builders into the
/// correct INNER-source signal:
///   - GRE: the #2300 SSOT `native_gre_inner_mtu` (transport MTU minus the
///     outer IP + GRE[+key] header) — the SAME value the #2331 encap drop
///     guard enforces, so this site and that drop site agree.
///   - WireGuard: `wg::mss::wg_inner_mtu` for the selected peer's
///     PHYSICAL underlay egress MTU (`frame::wg_selected_peer_outer`,
///     the #2680 SSOT) minus WG outer overhead only — no worst-case pad
///     term. #16499 caps the §5.4.6 pad at the inner budget, so for the
///     UNCLAMPED outer-derived budget a full-budget inner packet encapps
///     to exactly the outer MTU. `wg_inner_mtu` additionally clamps that
///     budget to the engine ceiling `WG_ENGINE_MAX_INNER_MTU` (4096,
///     #2457): when the clamp binds (e.g. outer 9000/v4: 8940 -> 4096)
///     the clamped 4096-byte inner encapps to 4156, NOT to the 9000-byte
///     outer MTU. This is the inverse of the guard's outer-MTU-fit
///     threshold; the engine ceiling is an independent bound, so the
///     advertised inner MTU matches their combined limit (#2684), not
///     the frame guard alone.
///     NOT `tunnel_outer_mtu`: for a WG flow
///     `endpoint.destination` is zeroed, so that helper falls back to
///     the LOGICAL ifindex MTU (already underlay − encap) and
///     double-subtracts the encap overhead.
///   - NAT64: the egress MTU adjusted by the v6<->v4 header-size delta
///     (RFC 7915): a v6 inner translated to a v4 egress may be 20 bytes
///     LARGER on the inner side; a v4 inner translated to a v6 egress 20
///     bytes SMALLER. The advertised value is floored at the per-family
///     minimum by `forwarded_egress_mtu_decision`.
///
/// Returns 0 (fail-open — never invent a too-small MTU) when the endpoint
/// row is missing, the tunnel kind is unknown, or the computed inner MTU is
/// below the usable minimum (the per-kind inner-MTU helper returns 0). Note:
/// the outer/transport MTU itself always resolves — both `tunnel_outer_mtu`
/// (GRE) and `wg_selected_peer_outer` (WG) fall back to a non-zero MTU — so
/// a 0 return reflects a missing/unknown endpoint or an unusably-small inner
/// budget, never an unresolved outer MTU.
/// `egress_mtu` is the effective plain-forward MTU (minimum known interface
/// and selected-route MTU); used only for the NAT64-only arm (tunnel arms
/// resolve physical transport MTUs separately).
pub(in crate::afxdp) fn post_transform_inner_mtu(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    is_nat64: bool,
    inner_addr_family: u8,
    egress_mtu: usize,
    inner_dst: Option<std::net::IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> usize {
    // §8896: NAT64 THROUGH A TUNNEL COMPOSES BOTH BUDGETS.
    //
    // Before #8896 the two transforms could not co-occur (§8890 dropped the
    // combination), and this function SELECTED rather than composed: the
    // `is_nat64` arm below returns before any tunnel arm can run, and the
    // `egress_mtu` it adjusts comes from `forwarded_egress_mtu`, which resolves
    // `decision.resolution.egress_ifindex` -- the tunnel LOGICAL ifindex, not
    // the physical underlay the outer header actually egresses.
    //
    // So a composed packet clamped by the `is_nat64` arm alone would advertise
    // an inner MTU too large by the whole GRE/WG encapsulation overhead:
    // packets that satisfy the clamp, encapsulate, and then exceed the
    // underlay. Measured: 1420 where 1396 is correct for an IPv4-outer GRE at
    // a 1400 transport MTU -- 24 bytes over, exactly the outer IP + GRE header.
    // That failure is worse than the black hole §8890 left, because it is
    // intermittent and looks like a path problem rather than a configuration
    // one.
    //
    // Resolve the TUNNEL inner budget first -- it already subtracts the encap
    // overhead from the physical underlay MTU via the §2680 SSOT -- then apply
    // the RFC 7915 header delta on top of that, in the same direction the
    // NAT64-only arm uses.
    if is_nat64 && decision.resolution.tunnel_endpoint_id != 0 {
        let tunnel_inner = tunnel_inner_mtu(
            decision,
            forwarding,
            inner_dst,
            dynamic_neighbors,
        );
        if tunnel_inner == 0 {
            return 0;
        }
        let tunnel_inner = crate::afxdp::forwarding::min_nonzero_mtu(
            tunnel_inner,
            decision.resolution.route_mtu as usize,
        );
        return match inner_addr_family as i32 {
            libc::AF_INET6 => tunnel_inner.saturating_add(20),
            libc::AF_INET => tunnel_inner.saturating_sub(20),
            _ => 0,
        };
    }
    if is_nat64 {
        if egress_mtu == 0 {
            return 0;
        }
        // RFC 7915 §4 / §5: the translator changes the IP header size by 20
        // bytes (IPv6 40 vs IPv4 20). The inner source advertises a PTB in
        // ITS family, so the inner MTU is the egress MTU adjusted by the
        // header delta in the direction that keeps the TRANSLATED frame at
        // or under the egress MTU.
        return match inner_addr_family as i32 {
            // Inner v6 -> egress v4: translated v4 is 20 bytes SMALLER, so a
            // v6 inner up to egress_mtu + 20 still fits the v4 egress. Floor
            // at the IPv6 minimum is applied by the decision helper.
            libc::AF_INET6 => egress_mtu.saturating_add(20),
            // Inner v4 -> egress v6: translated v6 is 20 bytes LARGER, so the
            // v4 inner must be 20 bytes SMALLER than the v6 egress MTU.
            libc::AF_INET => egress_mtu.saturating_sub(20),
            _ => 0,
        };
    }
    if decision.resolution.tunnel_endpoint_id == 0 {
        if forwarding
            .tailscale
            .matches_egress_ifindex_in(forwarding, decision.resolution.egress_ifindex)
        {
            let ts_inner = forwarding.tailscale.inner_mtu_for_dst(
                forwarding,
                inner_dst,
                dynamic_neighbors,
            );
            if ts_inner == 0 {
                return 0;
            }
            return crate::afxdp::forwarding::min_nonzero_mtu(
                ts_inner,
                decision.resolution.route_mtu as usize,
            );
        }
        return 0;
    }
    let tunnel_inner = tunnel_inner_mtu(
        decision,
        forwarding,
        inner_dst,
        dynamic_neighbors,
    );
    if tunnel_inner == 0 {
        return 0;
    }
    crate::afxdp::forwarding::min_nonzero_mtu(tunnel_inner, decision.resolution.route_mtu as usize)
}

/// The tunnel-only inner MTU: the physical underlay MTU less this tunnel
/// mode's encapsulation overhead.
///
/// Extracted from `post_transform_inner_mtu` by §8896 so the NAT64+tunnel arm
/// can compose the RFC 7915 header delta ON TOP of it rather than replacing
/// it. Returns 0 for a missing endpoint row or an unknown mode, matching the
/// §2327 fail-closed posture the frame builders use.
fn tunnel_inner_mtu(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    inner_dst: Option<std::net::IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> usize {
    let Some(endpoint) = forwarding
        .tunnel_endpoints
        .get(&decision.resolution.tunnel_endpoint_id)
    else {
        return 0;
    };
    match endpoint.kind {
        // GRE's `endpoint.destination` is the real outer hop, so
        // `native_gre_inner_mtu`'s `tunnel_outer_mtu` resolves to the
        // physical underlay MTU correctly — leave it.
        TunnelKind::Gre => native_gre_inner_mtu(forwarding, decision),
        TunnelKind::WireGuard => {
            // #2684: resolve the outer MTU via the PHYSICAL underlay egress
            // (the #2680 SSOT), NOT `tunnel_outer_mtu`. For a WG transit flow
            // `endpoint.destination` is zeroed (the peer carries the outer
            // hop), so `tunnel_outer_mtu` falls back to the tunnel LOGICAL
            // ifindex MTU (~1420) — already underlay − encap. Feeding that to
            // `wg_inner_mtu` double-subtracts the WG encap overhead and
            // under-advertises the inner PMTU by ~one encap. Using the
            // physical underlay MTU (~1500) makes the advertised inner MTU
            // match the encap drop guard's admit threshold
            // (`wg_inner_mtu(physical)`), so DF-IPv4 / IPv6 inners get the
            // same PMTU the guard tolerates instead of ~100B too small.
            //
            // #2845: thread the inner destination so the underlay MTU is
            // derived from the SAME peer the encap path will select (per-peer
            // underlay), not an arbitrary first peer's. Two peers of one wg
            // interface can egress different underlays with different MTUs.
            //
            // #14118: the outer FAMILY must follow that same selected peer
            // too. Peers of one interface may mix v4 and v6 endpoints; the
            // endpoint row's `outer_family` (its placeholder transport)
            // charges the wrong overhead (20B) for a peer of the other
            // family, mis-sizing the advertised inner MTU.
            let (outer_family, outer_mtu) =
                crate::afxdp::frame::wg_selected_peer_outer(
                    decision,
                    forwarding,
                    endpoint,
                    inner_dst,
                    dynamic_neighbors,
                );
            crate::afxdp::wg::mss::wg_inner_mtu(outer_family, outer_mtu)
        }
        TunnelKind::Unknown => 0,
    }
}

/// Compute the IP-declared L3 datagram length (header + payload) for the
/// egress-MTU decision, mirroring exactly what the PTB builders quote.
///
/// `packet` is the L3 (IP-header-first) slice of the frame. Returns the
/// number of bytes the IP header *says* the datagram is, clamped to what is
/// actually present in the buffer:
///   - IPv4: `total_len` (bytes 2..4), `.min(packet.len())`
///     (`build_frag_needed_v4`).
///   - IPv6: `40 + payload_len` (bytes 4..6), `.min(packet.len())`
///     (`build_packet_too_big_v6`).
///
/// Returns `None` when the IP header is too short to read the declared
/// length (a truncated / malformed packet) so the decision can fail-open to
/// `Forward` rather than over-read or invent a length. This is the SINGLE
/// length authority shared by the decision and the builders (#2783): using
/// the on-wire buffer length (`frame.len() - l3_offset`) for the decision
/// while the builders quote the IP-declared length lets ethernet padding /
/// trailing bytes mis-fire a PTB (false positive) or, conversely, a
/// short-buffer-but-large-declared packet miss one.
#[inline]
fn ip_declared_l3_len(packet: &[u8], addr_family: u8) -> Option<usize> {
    match addr_family as i32 {
        libc::AF_INET => {
            if packet.len() < 20 {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            Some(total_len.min(packet.len()))
        }
        libc::AF_INET6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            Some((40 + payload_len).min(packet.len()))
        }
        _ => None,
    }
}

/// Read the IPv4 Don't-Fragment bit from an L3 (IP-header-first) slice.
#[inline]
fn ipv4_df_set(packet: &[u8]) -> bool {
    // Bytes 6..8 are flags+fragment-offset; DF is bit 14 (0x4000).
    packet.get(6).map(|&b| (b & 0x40) != 0).unwrap_or(false)
}

/// RFC error-suppression gate shared by the PTB path. Mirrors the reject
/// path for non-first IPv4 fragments (no transport header to quote/key), and
/// also suppresses replies to trigger frames whose link-layer (L2)
/// destination was group/broadcast (RFC 1812 §4.3.2.7 / RFC 4443 §2.4(e),
/// #2325 — a datagram delivered as an L2 broadcast/multicast must not
/// generate an error), to trigger packets whose IP (L3) destination was
/// multicast/broadcast (#2314 — a multicast flood must not be amplified
/// into an ICMP-error backscatter storm), or to inbound ICMP/ICMPv6 *error*
/// messages (avoid error loops and amplification). IPv6 non-first fragments
/// are eligible for PTB: RFC 4443 permits quoting their fragment payload
/// without interpreting it as a transport header. Returns true when a PTB
/// MUST be suppressed.
///
/// `forwarding` supplies the connected-route table for the #2411 IPv4
/// directed-broadcast check (RFC 1812 §4.3.2.7): a PTB to the all-ones
/// host of a connected subnet (e.g. `10.0.1.255` for `10.0.1.0/24`) is a
/// subnet-directed broadcast and must be suppressed. v4-only; the table
/// scan is a cold-path lookup that runs only when a PTB is about to be
/// generated.
#[inline]
pub(in crate::afxdp) fn ptb_reply_suppressed(
    frame: &[u8],
    meta: UserspaceDpMeta,
    l3_offset: usize,
    forwarding: &ForwardingState,
) -> bool {
    // #14642 (#12864 parity): GRE/WireGuard decap fabricates a zero-MAC
    // Ethernet header for the inner packet. Reflecting it would emit an
    // unencapsulated PTB onto the underlay with destination MAC
    // 00:00:00:00:00:00. Suppress it; the oversize original is still
    // dropped by the caller (`mtu_signalled`), so this fails closed.
    if meta.meta_flags & super::icmp::TUNNEL_DECAP_INGRESS_FLAG != 0 {
        return true;
    }
    // #2325: never generate a PTB in reply to a datagram delivered as an
    // L2 broadcast/multicast frame. This gives the PTB path the same L2
    // suppression that the reject / Time-Exceeded path
    // (`can_generate_icmp_error_reply`) has. `frame` is the full trigger
    // ethernet frame (the same slice the PTB builders read the reflected
    // destination MAC from), so the L2 dst is the first 6 bytes.
    if let Some(eth_dst) = frame.get(0..6)
        && let Ok(eth_dst) = <&[u8; 6]>::try_from(eth_dst)
        && l2_dst_is_group_or_broadcast(eth_dst)
    {
        return true;
    }
    // #12647: PTB builders reflect the Ethernet source into the reply's
    // destination. On fabric ingress, a V1/V2 synthetic source stamp is not
    // the originating client's MAC, so that reply is unreachable backscatter.
    // Share the existing stamped-fabric gate with reject and cookie replies;
    // unstamped peer traffic and stamp-shaped native traffic remain eligible.
    if crate::afxdp::forwarding::ingress_has_synthetic_fabric_source(
        forwarding,
        meta.ingress_ifindex as i32,
        frame,
    ) {
        return true;
    }
    let Some(packet) = frame.get(l3_offset..) else {
        return true;
    };
    // Record fragment status once. IPv4 non-first fragments have no
    // transport header to quote/key, so suppress their PTB per RFC 792.
    // IPv6 PTB may quote a non-first fragment as-is (RFC 4443), and must
    // not share this IPv4-only rule.
    let non_first_fragment = is_non_first_fragment(packet, meta.addr_family);
    let v6_non_first_fragment =
        meta.addr_family as i32 == libc::AF_INET6 && non_first_fragment;
    if meta.addr_family as i32 == libc::AF_INET && non_first_fragment {
        return true;
    }
    // #2367: never generate a PTB in reply to a datagram whose IP SOURCE
    // is not a single unicast host (unspecified, loopback, multicast, or
    // — for IPv4 — broadcast). The PTB is addressed to the trigger's
    // source, so a forbidden source would produce spoofable ICMP
    // backscatter. Routes through the shared predicate so the PTB,
    // reject, and Time-Exceeded paths agree on the bad-source set
    // (RFC 1812 §4.3.2.7 / RFC 4443 §2.4(e)).
    if source_is_invalid_for_icmp_error(meta.addr_family, packet) {
        return true;
    }
    // #2487: never generate a PTB in reply to an IPv4 subnet-directed
    // broadcast SOURCE (all-ones host of a connected prefix). The PTB is
    // addressed to the trigger's source, so a directed-broadcast source
    // would send the PTB to that directed broadcast (Smurf backscatter);
    // `source_is_invalid_for_icmp_error` only catches the limited
    // broadcast (255.255.255.255). v4-only — IPv6 has no broadcast and
    // `src_is_directed_broadcast` reads the v4 source octets, so it is
    // gated on AF_INET (matching the #2411 destination gate below).
    // #14654: scope both directed-broadcast checks to the trigger's table.
    let icmp_table = if meta.addr_family as i32 == libc::AF_INET {
        crate::afxdp::frame::icmp_error_table_for_meta(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
        )
    } else {
        None
    };
    if meta.addr_family as i32 == libc::AF_INET
        && crate::afxdp::frame::src_is_directed_broadcast(
            forwarding,
            packet,
            icmp_table,
        )
    {
        return true;
    }
    if dest_is_multicast_or_broadcast(meta.addr_family, packet) {
        return true;
    }
    if meta.addr_family as i32 == libc::AF_INET
        && crate::afxdp::frame::dest_is_directed_broadcast(
            forwarding,
            packet,
            icmp_table,
        )
    {
        return true;
    }
    // The L4 offset on a non-first IPv6 fragment points into opaque fragment
    // payload; a byte that resembles an ICMP error type is not evidence of an
    // inbound ICMP error. Skip type-based loop suppression for that case.
    if matches!(meta.protocol, PROTO_ICMP | PROTO_ICMPV6) && !v6_non_first_fragment {
        let Some(&icmp_type) = frame.get(meta.l4_offset as usize) else {
            return true;
        };
        if reject_icmp_reply_suppressed(meta.protocol, icmp_type) {
            return true;
        }
    }
    false
}

/// Build a local-origin ICMPv4 Destination Unreachable (type 3, code 4 —
/// Fragmentation Needed and DF Set), reflecting L2 back to the sender and
/// sourcing the outer IP from the ingress primary, or when absent from a
/// loopback/other primary in the same routing instance. The next-hop MTU is
/// written into the low 16 bits of the otherwise-unused word per RFC 1191.
/// Quotes the inbound IP header plus the first 8 L4 bytes (RFC 792).
#[cfg(test)]
pub(in crate::afxdp) fn build_frag_needed_v4(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    forwarding: &ForwardingState,
    next_hop_mtu: u16,
) -> Option<Vec<u8>> {
    build_frag_needed_v4_with_phys(
        frame,
        meta,
        ingress_ifindex,
        ingress_ifindex,
        forwarding,
        next_hop_mtu,
    )
}

pub(in crate::afxdp) fn build_frag_needed_v4_with_phys(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    physical_ifindex: i32,
    forwarding: &ForwardingState,
    next_hop_mtu: u16,
) -> Option<Vec<u8>> {
    // #14642: never reflect a tunnel-decap synthetic zero-MAC header.
    if meta.meta_flags & super::icmp::TUNNEL_DECAP_INGRESS_FLAG != 0 {
        return None;
    }
    // #20158/#20191: resolve logical ingress supporting IRB/BVI (rebound on
    // `meta.ingress_ifindex`) and stacked QinQ frames even when caller passed
    // the physical bind port.
    let effective_ingress = super::icmp::resolve_generated_reply_logical_ingress(
        forwarding,
        ingress_ifindex,
        meta,
        frame,
    );
    let egress = forwarding.egress.get(&effective_ingress)?;
    let (dst_mac, fallback_src_mac, ingress_tag, ingress_qinq) =
        super::icmp::ingress_reply_l2_with_qinq(frame)?;
    // Cross-interface fallbacks must be non-link-local because link-local scope
    // is tied to its source interface; prefer lo0 within the same RI.
    let src_ip = egress.primary_v4.or_else(|| {
        let routing_instance = forwarding
            .ifindex_to_routing_instance
            .get(&effective_ingress)
            .map(String::as_str)
            .unwrap_or("");
        let mut loopback_primary: Option<Ipv4Addr> = None;
        let mut interface_primary: Option<Ipv4Addr> = None;
        for connected in &forwarding.connected_v4 {
            // #19171: peer-owned rows are in transit now; their host address
            // is a VIP the peer holds, never this node's source.
            if forwarding
                .connected_v4_peer_owned
                .iter()
                .any(|held| held.ifindex == connected.ifindex && held.host == connected.host)
            {
                continue;
            }
            let connected_in_instance = if routing_instance.is_empty() {
                connected.table == "inet.0"
            } else {
                connected.table.strip_suffix(".inet.0") == Some(routing_instance)
            };
            let connected_instance = forwarding
                .ifindex_to_routing_instance
                .get(&connected.ifindex)
                .map(String::as_str)
                .unwrap_or("");
            if !connected_in_instance || connected_instance != routing_instance {
                continue;
            }
            let name = forwarding
                .ifindex_to_config_name
                .get(&connected.ifindex)
                .map(String::as_str)
                .unwrap_or("");
            let is_loopback = name == "lo0" || name.starts_with("lo0.");
            let source = forwarding
                .egress
                .get(&connected.ifindex)
                .and_then(|candidate| candidate.primary_v4)
                .unwrap_or(connected.host);
            if connected.ifindex != effective_ingress && source.is_link_local() {
                continue;
            }
            let candidate = if is_loopback {
                &mut loopback_primary
            } else {
                &mut interface_primary
            };
            if candidate.is_none() {
                *candidate = Some(source);
            }
        }
        loopback_primary.or(interface_primary)
    })?;
    let src_mac = egress.src_mac;
    let l3 = match meta.l3_offset {
        14 | 18 | 22 => meta.l3_offset as usize,
        _ => frame_l3_offset(frame)?,
    };
    let packet = frame.get(l3..)?;
    if packet.len() < 20 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let dst_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let packet_len = total_len.min(packet.len());
    let quoted_len = packet_len.min(ihl.saturating_add(8));
    let total_len = 20usize.checked_add(8)?.checked_add(quoted_len)?;
    let mut out = Vec::with_capacity(22 + total_len);
    super::icmp::write_reflected_eth_header(
        &mut out,
        dst_mac,
        if src_mac == [0; 6] {
            fallback_src_mac
        } else {
            src_mac
        },
        forwarding,
        effective_ingress,
        physical_ifindex,
        meta.ingress_vlan_id,
        ingress_tag,
        ingress_qinq,
        0x0800,
        true,
    )?;
    let ip_start = out.len();
    out.resize(ip_start + 20, 0);
    write_ipv4_header(
        &mut out[ip_start..ip_start + 20],
        src_ip,
        dst_ip,
        PROTO_ICMP,
        /* tos */ 0,
        /* ttl */ 64,
        total_len as u16,
    )?;
    let icmp_start = out.len();
    // type=3 code=4; bytes 4..6 unused (0); bytes 6..8 = next-hop MTU.
    out.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
    out.extend_from_slice(&next_hop_mtu.to_be_bytes());
    out.extend_from_slice(packet.get(..quoted_len)?);
    let icmp_sum = checksum16(&out[icmp_start..]);
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(out)
}

/// Build a local-origin ICMPv6 Packet Too Big (type 2, code 0), reflecting
/// L2 back to the sender. Source selection prefers the ingress primary, then
/// a loopback/other primary in the same routing instance. The MTU is stored in
/// the 32-bit field after the checksum (RFC 4443 §3.2). The quote is capped
/// so the error stays within the IPv6 minimum MTU (1280) and is never itself
/// oversized.
#[cfg(test)]
pub(in crate::afxdp) fn build_packet_too_big_v6(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    forwarding: &ForwardingState,
    mtu: u32,
) -> Option<Vec<u8>> {
    build_packet_too_big_v6_with_phys(frame, meta, ingress_ifindex, ingress_ifindex, forwarding, mtu)
}

pub(in crate::afxdp) fn build_packet_too_big_v6_with_phys(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    physical_ifindex: i32,
    forwarding: &ForwardingState,
    mtu: u32,
) -> Option<Vec<u8>> {
    // #14642: never reflect a tunnel-decap synthetic zero-MAC header.
    if meta.meta_flags & super::icmp::TUNNEL_DECAP_INGRESS_FLAG != 0 {
        return None;
    }
    // #20158/#20191: resolve logical ingress supporting IRB/BVI and stacked QinQ.
    let effective_ingress = super::icmp::resolve_generated_reply_logical_ingress(
        forwarding,
        ingress_ifindex,
        meta,
        frame,
    );
    let egress = forwarding.egress.get(&effective_ingress)?;
    let (dst_mac, fallback_src_mac, ingress_tag, ingress_qinq) =
        super::icmp::ingress_reply_l2_with_qinq(frame)?;
    // Cross-interface fallbacks must be non-link-local because link-local scope
    // is tied to its source interface; prefer lo0 within the same RI.
    let src_ip = egress.primary_v6.or_else(|| {
        let routing_instance = forwarding
            .ifindex_to_routing_instance
            .get(&effective_ingress)
            .map(String::as_str)
            .unwrap_or("");
        let mut loopback_primary: Option<Ipv6Addr> = None;
        let mut interface_primary: Option<Ipv6Addr> = None;
        for connected in &forwarding.connected_v6 {
            // #19171: peer-owned rows are in transit now; their host address
            // is a VIP the peer holds, never this node's source.
            if forwarding
                .connected_v6_peer_owned
                .iter()
                .any(|held| held.ifindex == connected.ifindex && held.host == connected.host)
            {
                continue;
            }
            let connected_in_instance = if routing_instance.is_empty() {
                connected.table == "inet6.0"
            } else {
                connected.table.strip_suffix(".inet6.0") == Some(routing_instance)
            };
            let connected_instance = forwarding
                .ifindex_to_routing_instance
                .get(&connected.ifindex)
                .map(String::as_str)
                .unwrap_or("");
            if !connected_in_instance || connected_instance != routing_instance {
                continue;
            }
            let name = forwarding
                .ifindex_to_config_name
                .get(&connected.ifindex)
                .map(String::as_str)
                .unwrap_or("");
            let is_loopback = name == "lo0" || name.starts_with("lo0.");
            let source = forwarding
                .egress
                .get(&connected.ifindex)
                .and_then(|candidate| candidate.primary_v6)
                .unwrap_or(connected.host);
            if connected.ifindex != effective_ingress && source.is_unicast_link_local() {
                continue;
            }
            let candidate = if is_loopback {
                &mut loopback_primary
            } else {
                &mut interface_primary
            };
            if candidate.is_none() {
                *candidate = Some(source);
            }
        }
        loopback_primary.or(interface_primary)
    })?;
    let src_mac = egress.src_mac;
    let l3 = match meta.l3_offset {
        14 | 18 | 22 => meta.l3_offset as usize,
        _ => frame_l3_offset(frame)?,
    };
    let packet = frame.get(l3..)?;
    if packet.len() < 40 {
        return None;
    }
    let dst_ip = Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?);
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let packet_len = (40 + payload_len).min(packet.len());
    // RFC 4443 §3.2: the error must not exceed the IPv6 minimum MTU. Cap
    // the quote so eth + 40 (outer IP) + 8 (ICMPv6 header) + quote <= 1280.
    let max_quote = 1280usize.saturating_sub(40 + 8);
    let quoted_len = packet_len.min(max_quote);
    let outer_payload_len = 8usize.checked_add(quoted_len)?;
    let mut out = Vec::with_capacity(22 + 40 + outer_payload_len);
    super::icmp::write_reflected_eth_header(
        &mut out,
        dst_mac,
        if src_mac == [0; 6] {
            fallback_src_mac
        } else {
            src_mac
        },
        forwarding,
        effective_ingress,
        physical_ifindex,
        meta.ingress_vlan_id,
        ingress_tag,
        ingress_qinq,
        0x86dd,
        true,
    )?;
    let ip_start = out.len();
    out.resize(ip_start + 40, 0);
    write_ipv6_header(
        &mut out[ip_start..ip_start + 40],
        src_ip,
        dst_ip,
        PROTO_ICMPV6,
        /* traffic_class */ 0,
        /* flow_label */ 0,
        /* hop_limit */ 64,
        outer_payload_len as u16,
    )?;
    let icmp_start = out.len();
    // type=2 code=0; bytes 4..8 = MTU (replaces the "unused" word).
    out.extend_from_slice(&[2, 0, 0, 0]);
    out.extend_from_slice(&mtu.to_be_bytes());
    out.extend_from_slice(packet.get(..quoted_len)?);
    let icmp_sum = checksum16_ipv6(src_ip, dst_ip, PROTO_ICMPV6, &out[icmp_start..]);
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(out)
}


#[cfg(test)]
#[path = "icmp_ptb_tests.rs"]
mod tests;
