//! #8274 step 3: WireGuard transport-data decap INSIDE the AF_XDP worker.
//!
//! # What this fixes
//!
//! WireGuard's two directions were asymmetric. Encap has always run inside the
//! worker, on a packet that has been through screen, session, route, policy and
//! NAT. Decap did not: the shim steered every datagram on the listen port to
//! the kernel, the control thread's socket read it, `try_decap` authenticated
//! it, and `slowpath::write_packet_nonblocking` put the plaintext straight onto
//! the `wgN` TUN for the kernel to route. Between `try_decap` and that write
//! there was an RFC 6040 ECN combine and nothing else — no zone lookup, no
//! session, no route/PBR/filter/NAT, no zone counter, no policy-deny event.
//!
//! A peer's `allowed-ips` is a cryptographic check on the inner SOURCE address.
//! It has no destination, no zone pair, no application and no direction. It is
//! not a security policy, and it was the only thing standing between an
//! authenticated peer and the kernel's forwarding path.
//!
//! # Why this half is cheap
//!
//! Every input was already here. `ForwardingState.wg_engines` holds the live
//! engine (the encap path reads it per packet); `try_decap` takes `&self` and is
//! internally synchronised, so N workers may call it concurrently on one `Arc`;
//! the tunnel's `logical_ifindex` is on the endpoint; and
//! `logical_ingress::build_logical_ingress_packet` (#8062) does the
//! synthesize / ECN-combine / reparse / logical-rebind tail that native GRE
//! already proves in production.
//!
//! Two things are strictly BETTER here than in the control thread:
//!
//!   * **the outer ECN bits.** The outer IP header is still in the frame, so
//!     `outer_ecn_bits` reads them directly. The socket path has to recover them
//!     out-of-band through `IP_RECVTOS` / `IPV6_RECVTCLASS` cmsg, because the
//!     kernel UDP stack stripped the header before the record arrived.
//!   * **the attachment generations.** `LogicalIngressParams` deliberately has
//!     no `Default` and no `Option` on `config_generation` / `fib_generation`,
//!     and its doc names the WireGuard control thread as the caller that has no
//!     value to inherit and would have to fabricate one — which "would compile,
//!     adjudicate, and violate the fencing invariant SILENTLY, because a
//!     fabricated generation always looks current". A worker caller inherits
//!     both from the triggering RX meta, exactly as GRE does.
//!
//! # Direction of the change
//!
//! This is a TIGHTENING, and it is visible on the first packet. Inner traffic
//! that an authenticated peer sends today is forwarded by the kernel with no
//! zone adjudication at all; after this it is adjudicated like any other
//! transit packet, under the tunnel's logical ingress zone. Traffic that flows
//! today can therefore start being DENIED — by the operator's own policy, which
//! previously never ran on it. That is the point of the issue, not a regression,
//! but it is availability-visible on upgrade and it is why this is a security
//! label rather than a cleanup.

use super::super::*;
use super::WG_TYPE_DATA;
use crate::afxdp::frame::{packet_trimmed_len, parse_inner_protocol_and_offsets};
use crate::afxdp::gre::{outer_datagram_end, outer_ecn_bits};

/// A decapsulated WireGuard transport-data record, ready to replace its outer
/// frame for the rest of the worker's pass.
///
/// Shaped exactly like `NativeGrePacket` because the consumer is the same: the
/// poll loop shadows `meta` and rebinds `packet_frame`, and everything
/// downstream adjudicates the INNER packet.
pub(in crate::afxdp) struct WgDecapPacket {
    pub(in crate::afxdp) frame: Vec<u8>,
    pub(in crate::afxdp) meta: UserspaceDpMeta,
    /// The peer whose session keys authenticated the record. Proven, not
    /// inferred: `try_decap` demuxes the session from `hdr.receiver_index`
    /// before any AEAD work and the record is authenticated by the time the
    /// outcome is built.
    #[expect(dead_code, reason = "proven peer identity retained for test assertions (#17212)")]
    pub(in crate::afxdp) peer_pubkey: [u8; 32],
}

/// Resolve packet ingress to its logical VLAN/bridge ifindex, falling back to
/// the physical ingress index when no logical mapping exists.
fn logical_ingress_ifindex(forwarding: &ForwardingState, meta: UserspaceDpMeta) -> i32 {
    resolve_ingress_logical_ifindex(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .unwrap_or(meta.ingress_ifindex as i32)
}

/// A mapped/compatible IPv6 destination (`::ffff:a.b.c.d` / `::a.b.c.d`,
/// #10686) names an IPv4 identity in IPv6 wire form. It is never the wire
/// destination of a legitimate WireGuard listener record on AF_XDP: a
/// v4-bound listener receives native v4 frames, a v6-bound listener
/// receives native v6 frames, and the dual-stack socket's mapped reporting
/// is a kernel `recvfrom` artefact that `canonicalize_endpoint` folds back
/// to v4 — it never appears on the wire. Admitting it here exempted the
/// frame from the #10686 mapped-v6 ingress drop.
fn wg_dst_is_mapped_or_compat(dst_ip: std::net::IpAddr) -> bool {
    match dst_ip {
        std::net::IpAddr::V6(v6) => crate::afxdp::frame::ipv6_addr_is_v4_mapped_or_compat(v6),
        std::net::IpAddr::V4(_) => false,
    }
}

/// The WG socket's outer source and packet destination must both be uniquely
/// owned in the packet's actual ingress zone. TunnelEndpoint.zone is the
/// separate inner-policy zone and is intentionally not consulted here.
///
/// #14326: the packet destination must also BE the endpoint's configured
/// local source (or the endpoint must carry an unspecified source, the
/// dual-stack wildcard).
/// Without the equality, two tunnels sharing a listen port in one zone
/// but bound to different local IPs satisfied this check for whichever
/// endpoint the port scan happened to select first.
///
/// Mapped/compat destinations are rejected outright (#14957). A SPECIFIC
/// cross-family source (native v6 dst vs v4-bound source or vice versa)
/// is admitted on the destination's owner zone alone (#10686: the
/// source-zone lookup is skipped, ingress zone substituted) — but only
/// as the #15123 fallback when no exact same-family owner exists on
/// that port/instance (see wg_endpoint_for_listen_port). An UNSPECIFIED
/// (dual-stack wildcard, [::]:port) source may serve either family, and
/// then only when the destination's owner zone equals the ingress zone.
fn wg_outer_zone_matches(
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    ingress_ifindex: i32,
    dst_ip: std::net::IpAddr,
) -> bool {
    if wg_dst_is_mapped_or_compat(dst_ip) {
        return false;
    }
    let ingress_zone_id = forwarding
        .ifindex_to_zone_id
        .get(&ingress_ifindex)
        .copied()
        .unwrap_or(0);
    if ingress_zone_id == 0 {
        return false;
    }
    // Cross-family specific sources reach here only via the #15123
    // fallback pass (no same-family owner on the port/instance).
    // Same-family with a specific source: the destination must BE the
    // endpoint's configured source, and the source's owner zone is
    // consulted below. Cross-family with a SPECIFIC source: the
    // destination's owner zone alone binds it (#10686) — the source
    // names another family's local address, so its own family zone map
    // has no entry for this destination and the source-zone lookup
    // below is skipped (ingress zone substituted). #15123: such a
    // candidate is only ever reached from the fallback pass of
    // wg_endpoint_for_listen_port, when no exact same-family owner
    // exists on that port/instance.
    // #19237: canonicalize `endpoint.source` via the single SSOT shared with
    // encap, control-socket emit, and snapshot build (unspecified and
    // IPv4-mapped/compatible IPv6 forms normalize to `None` / wildcard).
    let source = super::canonical_wg_outer_source(endpoint.source);
    let same_family = source.is_some_and(|src| src.is_ipv4() == dst_ip.is_ipv4());
    if let Some(src) = source
        && same_family
        && src != dst_ip
    {
        return false;
    }
    let local_zone = match dst_ip {
        std::net::IpAddr::V4(ip) => forwarding
            .wg_local_address_zone_v4
            .get(&ip)
            .copied()
            .unwrap_or(0),
        std::net::IpAddr::V6(ip) => forwarding
            .wg_local_address_zone_v6
            .get(&ip)
            .copied()
            .unwrap_or(0),
    };
    if local_zone == 0 || local_zone != ingress_zone_id {
        return false;
    }
    let Some(src) = source else {
        // Dual-stack wildcard listener ([::]:port serves both families,
        // bind_wg_socket): no family-specific local address exists to
        // bind to, so the destination's owner zone equalling the
        // ingress zone (checked above) IS the zone binding. A mapped
        // destination was already rejected, so this cannot exempt the
        // #10686 mapped-v6 drop.
        return true;
    };

    let source_zone = if same_family {
        match src {
            std::net::IpAddr::V4(ip) => forwarding
                .wg_local_address_zone_v4
                .get(&ip)
                .copied()
                .unwrap_or(0),
            std::net::IpAddr::V6(ip) => forwarding
                .wg_local_address_zone_v6
                .get(&ip)
                .copied()
                .unwrap_or(0),
        }
    } else {
        ingress_zone_id
    };
    source_zone == ingress_zone_id
}

/// Whether a UDP flow is addressed to a locally owned WireGuard listener in
/// the packet's actual ingress zone. Unlike `is_wg_underlay_frame`, this
/// tuple-only form is also used after the worker declines an authenticated
/// keepalive, when the poll loop has already parsed the flow key.
#[inline]
pub(in crate::afxdp) fn is_wg_listener_tuple(
    dst_port: u16,
    dst_ip: std::net::IpAddr,
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
) -> bool {
    if !forwarding.has_wg_tunnels || meta.protocol != PROTO_UDP {
        return false;
    }
    let ingress_ifindex = logical_ingress_ifindex(forwarding, meta);
    let Some((endpoint, _)) =
        wg_endpoint_for_listen_port(forwarding, dst_port, dst_ip, ingress_ifindex)
    else {
        return false;
    };
    wg_outer_zone_matches(forwarding, endpoint, ingress_ifindex, dst_ip)
        && forwarding.owns_configured_ip(dst_ip)
}

/// #19214: whether `(dst_ip, dst_port)` matches ANY configured WireGuard
/// listener regardless of the packet's ingress zone or transport instance.
/// Used on the session-miss `LocalDelivery` reply-delegation gate so a
/// cross-zone UDP probe addressed to a WireGuard listen port on an
/// interface-SNAT IP is never delegated to `xpf-usp2` and remains denied in
/// userspace under ingress-zone host-inbound enforcement.
#[inline]
pub(in crate::afxdp) fn is_configured_wg_listener_destination(
    dst_port: u16,
    dst_ip: std::net::IpAddr,
    forwarding: &ForwardingState,
) -> bool {
    if !forwarding.has_wg_tunnels || dst_port == 0 {
        return false;
    }
    forwarding.wg_engines.keys().any(|id| {
        forwarding.tunnel_endpoints.get(id).is_some_and(|endpoint| {
            let source = super::canonical_wg_outer_source(endpoint.source);
            endpoint.kind == TunnelKind::WireGuard
                && endpoint.wg_listen_port == dst_port
                && match source {
                    None => true,
                    Some(src) => src == dst_ip || src.is_ipv4() != dst_ip.is_ipv4(),
                }
        })
    })
}

/// The WireGuard tunnel endpoint listening on `dst_port` at local address
/// `dst_ip` in the resolved ingress interface's transport routing instance,
/// with its live engine.
///
/// Walks `wg_engines` rather than `tunnel_endpoints` deliberately: that map IS
/// the WireGuard-only set, so the scan is over the number of WG tunnels (0, 1 or
/// 2 in practice) instead of over every tunnel endpoint on the box. A GRE-mode
/// row cannot appear in it, so no kind re-check is needed — but the mode is
/// checked anyway, for the same defence-in-depth reason `match_tunnel_endpoint`
/// re-checks `TunnelKind::Gre` against its own index. #11568 additionally
/// requires the outer ingress to be in the endpoint's transport routing
/// instance before either decap or underlay exemption can claim the datagram.
///
/// #14326: `(dst_port, transport_instance)` does not identify a listener
/// when several tunnels share a port. A candidate must additionally pass
/// the outer-zone ownership check for this ingress. This selection serves
/// the AF_XDP worker path, where same-port tunnels are told apart by
/// destination; it does not make the tunnels' kernel listen sockets
/// coexist — since #16531, strict commit refuses same-port pairs whose
/// helper sockets cannot both bind (same instance, or default plus any
/// VRF), so a worker-visible same-port set is either VRF-separated or
/// an already-committed (leniently loaded) configuration.
///
/// #15123 (A86-04, #14326 residual): selection is two-pass and
/// order-independent over the unordered `wg_engines` map.
///   Pass 0 (exact): `endpoint.source == dst_ip` — the same-family owner.
///   Pass 1 (#10686 fallback): a SPECIFIC cross-family source
///   (`source.is_ipv4() != dst_ip.is_ipv4()`), admitted only when no exact
///   owner exists on that port/instance, via `wg_outer_zone_matches`.
/// An unspecified (dual-stack wildcard) source matches either family here;
/// `wg_outer_zone_matches` then binds it to the destination owner zone
/// equalling the ingress zone and rejects mapped destinations outright.
/// Pre-#15123 the single pass returned the first FastMap entry whose
/// source was unspecified OR equal OR cross-family, so a v4-bound tunnel
/// iterated first claimed a native-v6 record that belonged to the v6-bound
/// tunnel sharing the port; its AEAD failed and the record fell back to
/// the kernel/control-socket path, which drops transit.
/// An engine row whose endpoint row is missing is skipped
/// (`continue`), never allowed to abort the scan for its siblings.
fn wg_endpoint_for_listen_port(
    forwarding: &ForwardingState,
    dst_port: u16,
    dst_ip: std::net::IpAddr,
    ingress_ifindex: i32,
) -> Option<(&TunnelEndpoint, &std::sync::Arc<super::WgEngine>)> {
    let ingress_instance = forwarding
        .ifindex_to_routing_instance
        .get(&ingress_ifindex)
        .map(String::as_str)
        .unwrap_or("");
    // 0 = exact same-family, 1 = cross-family (#10686). An unspecified
    // source is the dual-stack wildcard and belongs to pass 0's family
    // test via `source == dst_ip` being false but wildcard admitted in
    // both passes' predicate below; rank it exact so a wildcard never
    // defers to a specific cross-family candidate.
    for pass in 0..2u8 {
        for (id, engine) in forwarding.wg_engines.iter() {
            let Some(endpoint) = forwarding.tunnel_endpoints.get(id) else {
                continue;
            };
            let source = super::canonical_wg_outer_source(endpoint.source);
            let exact = source == Some(dst_ip);
            let cross_family_specific =
                source.is_some_and(|src| src.is_ipv4() != dst_ip.is_ipv4());
            let source_matches = if pass == 0 {
                exact || source.is_none()
            } else {
                cross_family_specific
            };
            if endpoint.wg_listen_port == dst_port
                && endpoint.kind == TunnelKind::WireGuard
                && transport_instance_of_table(&endpoint.transport_table) == ingress_instance
                && source_matches
                && wg_outer_zone_matches(forwarding, endpoint, ingress_ifindex, dst_ip)
            {
                return Some((endpoint, engine));
            }
        }
    }
    None
}

/// Is this a UDP datagram addressed to one of OUR OWN configured WireGuard
/// sockets — a listen port on a locally owned destination?
/// `poll_descriptor` uses this to keep an undecapsulated WG underlay datagram
/// outside inner IPv6 ingress policy classification (handshakes and records the
/// worker declines remain owned by the kernel/control socket). Successfully
/// decapsulated transport data is checked on its INNER frame instead.
///
/// #10686 (review advisory): the port match alone is NOT enough. A transit
/// datagram to an unrelated destination that merely shares the listen-port
/// number is not underlay — exempting it would let embedded-v4 IPv6 reach
/// policy via permit-any, the exact bypass the ingress gate closes. The
/// destination must be an address this box answers for
/// (`owns_configured_ip`: interface IPs plus NAT/DNAT locals).
#[inline]
pub(in crate::afxdp) fn is_wg_underlay_frame(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
) -> bool {
    if !forwarding.has_wg_tunnels || meta.protocol != PROTO_UDP {
        return false;
    }
    let Some(end) = outer_datagram_end(frame, meta) else {
        return false;
    };
    let l4 = meta.l4_offset as usize;
    let Some(udp_end) = l4.checked_add(8) else {
        return false;
    };
    if udp_end > end {
        return false;
    }
    let Some(udp) = frame.get(l4..udp_end) else {
        return false;
    };
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let ingress_ifindex = logical_ingress_ifindex(forwarding, meta);
    // #14326: the destination must be parsed BEFORE the endpoint lookup --
    // the lookup is keyed on it. This helper is reached only for a
    // mapped/compatible IPv6 packet. Mirror the ingress gate's wire-L3
    // derivation and version check before trusting the destination address.
    if meta.addr_family as i32 != libc::AF_INET6 {
        return false;
    }
    let Some(l3) = frame_l3_offset(frame) else {
        return false;
    };
    let Some(v6_end) = l3.checked_add(40) else {
        return false;
    };
    let Some(hdr) = frame.get(l3..v6_end) else {
        return false;
    };
    if hdr[0] >> 4 != 6 {
        return false;
    }
    let Ok(raw_dst) = <[u8; 16]>::try_from(&hdr[24..40]) else {
        return false;
    };
    let dst_ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(raw_dst));
    let Some((endpoint, _)) =
        wg_endpoint_for_listen_port(forwarding, dst_port, dst_ip, ingress_ifindex)
    else {
        return false;
    };
    wg_outer_zone_matches(forwarding, endpoint, ingress_ifindex, dst_ip)
        && forwarding.owns_configured_ip(dst_ip)
}

/// #19529: classification of an outer UDP fragment against configured
/// WireGuard listeners before reassembly-pool admission.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::afxdp) enum WgFragmentDecision {
    /// Admit to the worker's reassembly pool: either a WG transport-data head
    /// passing listener/zone/ownership + canonical type + live `receiver_index`
    /// checks, or a UDP tail matching an already-buffered head.
    Admit,
    /// Addressed to a configured WG listener as a transport-data head
    /// (`type == 4`), but failed head verification (truncated < 8 B WG header
    /// within declared outer IP length, nonzero reserved bytes, or unknown /
    /// expired `receiver_index`). Consume and drop with zero pool state.
    RejectHead,
    /// Not a worker-owned WG fragment (transit UDP, non-listener port, wrong
    /// zone, non-data WG record such as handshake/cookie, or stray tail).
    NotCandidate,
}

/// #15102/#19529: classify whether `frame` is a WireGuard outer fragment
/// (head or tail) to admit, reject at head admission, or leave untouched.
/// Heads must pass listener/zone/ownership gates AND carry a canonical
/// `WG_TYPE_DATA` 4-byte type word plus a live 4-byte `receiver_index` within
/// the outer IP header's declared length (`outer_datagram_end`). Non-data
/// payloads (handshake/cookie/unknown types) remain `NotCandidate` for the
/// kernel/control socket. Tails carry no UDP header, so they are admitted only
/// when the reassembler already holds the head for the same outer identity
/// (`has_head_for_tail`).
pub(in crate::afxdp) fn classify_wg_fragment(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    has_head_for_tail: bool,
) -> WgFragmentDecision {
    if !forwarding.has_wg_tunnels {
        return WgFragmentDecision::NotCandidate;
    }
    // #14652/#19528: refuse IPv6 chains sighting an Authentication Header
    // before Fragment/UDP so AH-wrapped WireGuard fragments never enter WG
    // reassembly or bypass underlay AH/filter adjudication.
    if crate::afxdp::frame::ipv6_ah_sighted(
        frame,
        meta.addr_family,
        crate::afxdp::frame::verified_l3_or_stamp(frame, meta.l3_offset, meta.addr_family),
    ) {
        return WgFragmentDecision::NotCandidate;
    }
    if crate::afxdp::gre_reassembly::frame_is_first_fragment(frame, meta) {
        // Head: full listener admission on its UDP header.
        if meta.protocol != crate::ip_proto::PROTO_UDP {
            return WgFragmentDecision::NotCandidate;
        }
        let Some(end) = outer_datagram_end(frame, meta) else {
            return WgFragmentDecision::NotCandidate;
        };
        let l4 = meta.l4_offset as usize;
        let Some(udp_end) = l4.checked_add(8) else {
            return WgFragmentDecision::NotCandidate;
        };
        if udp_end > end {
            return WgFragmentDecision::NotCandidate;
        }
        let Some(udp) = frame.get(l4..udp_end) else {
            return WgFragmentDecision::NotCandidate;
        };
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let Some(dst_ip) = outer_destination_ip(frame, meta) else {
            return WgFragmentDecision::NotCandidate;
        };
        let ingress_ifindex = logical_ingress_ifindex(forwarding, meta);
        let Some((endpoint, engine)) =
            wg_endpoint_for_listen_port(forwarding, dst_port, dst_ip, ingress_ifindex)
        else {
            return WgFragmentDecision::NotCandidate;
        };
        if !wg_outer_zone_matches(forwarding, endpoint, ingress_ifindex, dst_ip)
            || !forwarding.owns_configured_ip(dst_ip)
        {
            return WgFragmentDecision::NotCandidate;
        }
        // Bound WG payload strictly by the outer IP declared length (`end`) so
        // trailing capture bytes past IP total_len cannot spoof a valid header.
        let payload = frame.get(udp_end..end).unwrap_or(&[]);
        if payload.first().copied() != Some(WG_TYPE_DATA) {
            return WgFragmentDecision::NotCandidate;
        }
        // Require the 4-byte canonical type word ([4, 0, 0, 0]) and 4-byte
        // little-endian receiver_index naming a live session before allocating
        // any reassembly slot.
        let Some(wg_head) = payload.get(..8) else {
            return WgFragmentDecision::RejectHead;
        };
        if !super::handshake::is_canonical_type(wg_head, WG_TYPE_DATA) {
            return WgFragmentDecision::RejectHead;
        }
        let receiver_index = u32::from_le_bytes([wg_head[4], wg_head[5], wg_head[6], wg_head[7]]);
        if !engine.has_live_session(receiver_index) {
            return WgFragmentDecision::RejectHead;
        }
        WgFragmentDecision::Admit
    } else if has_head_for_tail
        && crate::afxdp::gre_reassembly::fragment_upper_protocol(frame, meta)
            == Some(crate::ip_proto::PROTO_UDP)
    {
        WgFragmentDecision::Admit
    } else {
        WgFragmentDecision::NotCandidate
    }
}

/// Decapsulate an inbound WireGuard transport-data record, or `None`.
///
/// `None` means "not ours, or not decryptable" and the caller leaves the packet
/// alone — it is NOT a drop. Every rejection here is a record this stage has no
/// business claiming: a non-UDP packet, a datagram on no configured listen
/// port, a handshake record (which the shim still steers to the kernel, where
/// the control thread owns the state machine), or a record whose AEAD failed.
///
/// # The decap buffer
///
/// `scratch` is the per-worker `WgWorkerScratch`, whose module doc has named
/// this integration as its consumer since it was written: "No `vec![]` in
/// encap/decap." Allocating per packet on the decap path would be the hot-path
/// allocation `docs/engineering-style.md` treats as a defect by default.
#[cfg(test)]
pub(in crate::afxdp) fn try_wg_decap_from_frame(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    scratch: &super::WgWorkerScratch,
) -> Option<WgDecapPacket> {
    let mut filter_rejected = false;
    try_wg_decap_from_frame_with_input_filter(
        frame,
        meta,
        forwarding,
        scratch,
        &mut |_, _| true,
        &mut filter_rejected,
    )
}

pub(in crate::afxdp) fn try_wg_decap_from_frame_with_input_filter(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    scratch: &super::WgWorkerScratch,
    outer_input_filter_allows: &mut impl FnMut(&[u8], UserspaceDpMeta) -> bool,
    input_filter_rejected: &mut bool,
) -> Option<WgDecapPacket> {
    // #1432 §4.5's cheap gate first: a box with no WireGuard tunnel never
    // probes the engine map, and a non-UDP packet never reads a byte.
    if !forwarding.has_wg_tunnels || meta.protocol != PROTO_UDP {
        return None;
    }
    // #14652/#19528: refuse decap of an IPv6 outer chain sighting an
    // Authentication Header before UDP, matching native GRE decap so neither
    // fragmented nor unfragmented IPv6->AH->UDP->WG strips an unverified AH
    // or bypasses underlay AH/filter handling.
    if crate::afxdp::frame::ipv6_ah_sighted(
        frame,
        meta.addr_family,
        crate::afxdp::frame::verified_l3_or_stamp(frame, meta.l3_offset, meta.addr_family),
    ) {
        return None;
    }
    // #6748's bound, for the same reason GRE takes it: the outer IP header's
    // own declared length is the authoritative end of this datagram, and bytes
    // past it are a trailer the sender appended rather than part of the record.
    // Reading the WireGuard record out of the FRAME instead would let a peer
    // append bytes past the datagram and have them authenticated as ciphertext.
    let outer_end = outer_datagram_end(frame, meta)?;
    let outer = frame.get(..outer_end)?;

    let l4 = meta.l4_offset as usize;
    let udp = outer.get(l4..l4.checked_add(8)?)?;
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);

    let record = outer.get(meta.payload_offset as usize..)?;
    // Only TRANSPORT DATA. Handshake and cookie records (types 1, 2, 3) belong
    // to the control thread, which owns the handshake state machine and the
    // #1865 unknown-type accounting; the shim still steers those to the kernel.
    if record.first().copied() != Some(WG_TYPE_DATA) {
        return None;
    }

    let ingress_ifindex = logical_ingress_ifindex(forwarding, meta);
    // #14326: resolve the outer destination BEFORE selecting the endpoint --
    // with several tunnels sharing a listen port the destination (plus the
    // ingress zone) is what identifies the listener.
    let dst_ip = outer_destination_ip(outer, meta)?;
    let (endpoint, engine) =
        wg_endpoint_for_listen_port(forwarding, dst_port, dst_ip, ingress_ifindex)?;
    // The listener's local source address and the datagram destination must
    // both resolve uniquely to the actual ingress zone before AEAD work.
    // (Already enforced inside the lookup; kept as the explicit fail-closed
    // gate at the AEAD boundary.)
    if !wg_outer_zone_matches(forwarding, endpoint, ingress_ifindex, dst_ip) {
        return None;
    }
    // Apply the physical ingress firewall before AEAD work. Apart from avoiding
    // wasted crypto for denied packets, this prevents denied authenticated
    // records from consuming replay/session state or changing peer endpoints
    // through the Keepalive and MalformedInner outcome arms below.
    if !outer_input_filter_allows(frame, meta) {
        *input_filter_rejected = true;
        return None;
    }
    let mut decap_buf = scratch.decap_out.borrow_mut();
    // #9018: `.ok()?` used to collapse EVERY error arm here, and two of them
    // carry the proven peer public key on purpose: `Keepalive` (#7230) and
    // `MalformedInner` (#7686) were both given a `[u8; 32]` payload precisely
    // so the identity would stop dying with the error. Both are POST-AEAD —
    // `try_decap` demuxes the session from `hdr.receiver_index` before any AEAD
    // work and the record is authenticated by the time either is constructed —
    // so the peer they name is proven, not guessed. That is the same basis the
    // success arm's roam report stands on a few dozen lines below.
    //
    // A keepalive is the case that matters. It is a type-4 transport record, so
    // `wg_worker_claims_record` claims it for the worker and the shim declines
    // `cpumap_or_pass`; the socket path in wg_control/dispatch.rs, which DOES
    // map both arms to `InboundOutcome::Authenticated(pk)`, never sees it. So a
    // keepalive from a NAT-rebound or roaming endpoint — the exact situation
    // WireGuard keepalives exist for — moved nothing.
    //
    // Scope: the endpoint is observed and the frame is then declined exactly as
    // before. There is no inner packet to adjudicate on either arm, so the "no
    // delivery" contract is unchanged; this is a cold path with no fast-path
    // cost.
    let outcome = match engine.try_decap(record, &mut decap_buf) {
        Ok(outcome) => outcome,
        Err(super::engine::DecapError::Keepalive(peer_pubkey))
        | Err(super::engine::DecapError::MalformedInner(peer_pubkey)) => {
            if let Some(src_ip) = outer_source_ip(outer, meta) {
                engine.note_worker_observed_endpoint(
                    &peer_pubkey,
                    std::net::SocketAddr::new(src_ip, src_port),
                );
            }
            return None;
        }
        // Every other arm is unauthenticated or carries no identity. An
        // unauthenticated datagram must never move a peer's endpoint, or anyone
        // who can reach the listen port could redirect a tunnel's egress.
        Err(_) => return None,
    };
    // The contract on `try_decap` is that `out` MUST NOT be inspected on Err —
    // every post-AEAD error arm zeroes it — which the `?` above honours by not
    // reaching this line.
    let inner = decap_buf.get(..outcome.len)?;
    // Defensive only. A keepalive does NOT arrive here: `try_decap` returns
    // `Err(DecapError::Keepalive(..))` for a zero-length plaintext before it can
    // produce an `Ok`, so `outcome.len` is never 0 today and this branch is
    // unreachable. It used to carry a comment saying the control thread's
    // endpoint learning "still wants it" — describing, on an unreachable arm,
    // the very work the `.ok()?` above was throwing away (#9018). The endpoint
    // observation now happens on the real keepalive arm; this stays as a guard
    // against a future `Ok` with an empty plaintext rather than as a claim about
    // what keepalives do.
    if inner.is_empty() {
        return None;
    }

    let (inner_family, inner_eth_proto) = match inner.first().map(|b| b >> 4) {
        // Same ethertypes `gre_inner_family_and_proto` writes, for the same
        // synthesized Ethernet header.
        Some(4) => (libc::AF_INET as u8, 0x0800u16),
        Some(6) => (libc::AF_INET6 as u8, 0x86ddu16),
        _ => return None,
    };
    let inner_len = packet_trimmed_len(inner, inner_family)?;
    let inner = inner.get(..inner_len)?;

    let (protocol, rel_l4_offset, payload_offset) =
        parse_inner_protocol_and_offsets(inner, inner_family)?;

    let (synthetic, inner_meta) =
        crate::afxdp::logical_ingress::build_logical_ingress_ethernet_packet(
            forwarding,
            &crate::afxdp::logical_ingress::LogicalIngressParams {
                inner_packet: inner,
                inner_family,
                inner_eth_proto,
                protocol,
                rel_l4_offset,
                payload_offset,
                // The TUNNEL's logical ifindex, never the underlay's. This is what
                // makes the inner packet adjudicate under the tunnel's zone
                // (#7167 invariant 2) instead of the WAN's.
                logical_ifindex: endpoint.logical_ifindex,
                // Strictly better than the control thread has it: the outer IP
                // header is still in the frame.
                outer_ecn: outer_ecn_bits(frame, meta),
                ecn_illegal_drops: &crate::afxdp::gre::WG_DECAP_ECN_ILLEGAL_DROPS,
                // NOT `GRE_DECAP_INGRESS_FLAG`: that flag selects the
                // `tcp-mss gre-in` clamp value (#2486), which is wrong for
                // WireGuard. Its endpoint clamp is computed by `wg_tcp_mss`
                // on egress. Mark tunnel provenance separately so reject
                // handling will not reflect the fabricated zero-MAC Ethernet
                // header onto the physical binding.
                meta_flags: crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG,
                rx_queue_index: meta.rx_queue_index,
                // Inherited from the triggering RX meta, which is the whole reason
                // this decap belongs in the worker. See the module comment.
                config_generation: meta.config_generation,
                fib_generation: meta.fib_generation,
            },
        )?;

    // #8274 step 3: the roam report, made HERE because this is where the
    // authentication is proven and the engine is already in hand. `try_decap`
    // demuxed the session from `hdr.receiver_index` before any AEAD work and
    // the record is authenticated by the time `outcome` exists, so the peer
    // this endpoint is attributed to is proven rather than guessed — the same
    // basis the control thread's own learning stands on.
    //
    // Reported only for a record that DECRYPTED. An unauthenticated datagram
    // must never move a peer's endpoint, or anyone who can send to the listen
    // port could redirect a tunnel's egress.
    if let Some(src_ip) = outer_source_ip(outer, meta) {
        engine.note_worker_observed_endpoint(
            &outcome.peer_pubkey,
            std::net::SocketAddr::new(src_ip, src_port),
        );
    }

    Some(WgDecapPacket {
        frame: synthetic,
        meta: inner_meta,
        peer_pubkey: outcome.peer_pubkey,
    })
}

/// Coalesces a burst of bare-L3 WireGuard inner payloads through a per-worker
/// reusable `WorkerTunnelGro` when Tunnel GRO is enabled on `ForwardingState`
/// (#19808). Pays a single relaxed atomic load when disabled (zero locks,
/// zero heap allocations on default AF_XDP).
#[inline(never)]
pub(crate) fn coalesce_wg_inner_batch_with_worker(
    forwarding: &ForwardingState,
    worker_gro: &mut crate::pktio::runtime::WorkerTunnelGro,
    inner_packets: Vec<crate::pktio::PktBuf>,
    out: &mut Vec<crate::pktio::PktBuf>,
) {
    out.clear();
    let Some(ref pktio) = forwarding.pktio else {
        out.extend(inner_packets);
        return;
    };
    if !pktio.tunnel_gro_enabled() {
        out.extend(inner_packets);
        return;
    }
    let _ = worker_gro.coalesce_burst(pktio, inner_packets, out);
}

/// Convenience burst-coalescing helper used by coordinator/integration callers.
#[inline(never)]
pub(crate) fn coalesce_wg_inner_batch(
    forwarding: &ForwardingState,
    inner_packets: Vec<crate::pktio::PktBuf>,
) -> Vec<crate::pktio::PktBuf> {
    let mut worker_gro = crate::pktio::runtime::WorkerTunnelGro::new_bare_l3(64);
    let mut out = Vec::with_capacity(inner_packets.len());
    coalesce_wg_inner_batch_with_worker(forwarding, &mut worker_gro, inner_packets, &mut out);
    out
}

/// The outer datagram's SOURCE address, for the roam report.
///
/// Read from the outer IP header still present in the frame — the same header
/// `outer_ecn_bits` reads. The control thread gets this from `recvfrom`; here
/// it is parsed, which is why it is bounds-checked rather than assumed.
/// Nibble-gated (#9900 F-095 SPARK-M6): the read feeds PERSISTENT roam
/// learning, so a wrong stamp fails closed (skip the observation) instead
/// of learning a garbage endpoint.
fn outer_source_ip(outer: &[u8], meta: UserspaceDpMeta) -> Option<std::net::IpAddr> {
    let l3 = crate::afxdp::frame::nibble_checked_l3(outer, meta.l3_offset, meta.addr_family)?.l3;
    match meta.addr_family as i32 {
        libc::AF_INET => {
            let b = outer.get(l3.checked_add(12)?..l3.checked_add(16)?)?;
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                b[0], b[1], b[2], b[3],
            )))
        }
        libc::AF_INET6 => {
            let b = outer.get(l3.checked_add(8)?..l3.checked_add(24)?)?;
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

/// The outer datagram's DESTINATION address for WireGuard owner-zone checks.
fn outer_destination_ip(outer: &[u8], meta: UserspaceDpMeta) -> Option<std::net::IpAddr> {
    let l3 = crate::afxdp::frame::nibble_checked_l3(outer, meta.l3_offset, meta.addr_family)?.l3;
    match meta.addr_family as i32 {
        libc::AF_INET => {
            let b = outer.get(l3.checked_add(16)?..l3.checked_add(20)?)?;
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                b[0], b[1], b[2], b[3],
            )))
        }
        libc::AF_INET6 => {
            let b = outer.get(l3.checked_add(24)?..l3.checked_add(40)?)?;
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod outer_source_ip_tests_9900 {
    use super::*;

    /// #9900 F-095 (SPARK-M6): the roam source read falls back on a wrong
    /// stamp instead of learning a garbage endpoint. Pre-fix a stamp of 18
    /// read the DESTINATION (bytes 30..34) as the source.
    #[test]
    fn outer_source_ip_falls_back_on_wrong_stamp_9900() {
        let mut outer = vec![0u8; 14 + 20 + 8];
        outer[12..14].copy_from_slice(&[0x08, 0x00]);
        outer[14] = 0x45;
        outer[16..18].copy_from_slice(&[0x00, 0x1c]);
        outer[26..30].copy_from_slice(&[10, 0, 0, 1]);
        outer[30..34].copy_from_slice(&[10, 0, 0, 2]);
        let expected = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let meta_for = |l3_offset: u16| UserspaceDpMeta {
            l3_offset,
            addr_family: libc::AF_INET as u8,
            ..UserspaceDpMeta::default()
        };
        assert_eq!(
            outer_source_ip(&outer, meta_for(14)),
            Some(expected),
            "correct stamp reads the source"
        );
        assert_eq!(
            outer_source_ip(&outer, meta_for(18)),
            Some(expected),
            "wrong stamp falls back to the wire source, not the dst bytes"
        );
    }
}
