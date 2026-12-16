// Tests for afxdp/frame/wg.rs (#4671) — relocated verbatim out of the former
// inline `#[cfg(test)] mod wg_frame_tests { ... }` block to keep the production
// file (WG encap) readable. The production WG encap was DELIBERATELY not split
// (codex-review-174 #8): splitting it risks hiding the single-underlay-FIB-
// lookup invariant (#3992) / inviting duplicate lookups. Loaded as a sibling
// submodule via `#[path = "wg_tests.rs"]` from wg.rs. No test logic changed.

use super::super::super::test_fixtures::*;
use super::*;
use crate::afxdp::wg::pad_to_16;

#[test]
fn pad_to_16_rounds_up() {
    assert_eq!(pad_to_16(0), 0);
    assert_eq!(pad_to_16(1), 16);
    assert_eq!(pad_to_16(16), 16);
    assert_eq!(pad_to_16(17), 32);
}

#[test]
fn wg_encapped_size_is_pad_aware() {
    // inner 1 byte: pads to 16; record = 16 (hdr) + 16 (pad) + 16
    // (tag) = 48; + outer v4 IP(20) + UDP(8) = 76.
    assert_eq!(wg_encapped_size(1, false), 16 + 16 + 16 + 20 + 8);
    // v6 adds 20 more for the bigger outer IP header.
    assert_eq!(
        wg_encapped_size(1, true),
        wg_encapped_size(1, false) + 20
    );
    // An inner already a 16-multiple does not over-pad.
    assert_eq!(
        wg_encapped_size(32, false),
        WG_DATA_HEADER_LEN + 32 + POLY1305_TAG_LEN + 20 + 8
    );
}

// === #2680: the OUTER MTU guard gates against the PHYSICAL underlay
// egress MTU, not the tunnel LOGICAL ifindex MTU. ===

/// A tunnel-resolved `SessionDecision` whose resolution carries
/// `egress_ifindex` = the tunnel LOGICAL ifindex (what the resolver
/// stores) and `tunnel_endpoint_id` = the WG endpoint id.
fn wg_tunnel_decision(logical_ifindex: i32, tunnel_endpoint_id: u16) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::MissingNeighbor,
            local_ifindex: 0,
            egress_ifindex: logical_ifindex,
            tx_ifindex: 0,
            tunnel_endpoint_id,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

// The peer endpoint the WG fixture's single peer learns / is configured
// with — the REAL outer hop (the endpoint-level destination is zeroed for
// WG). The route to this IP egresses on the physical underlay (reth0.80).
const WG_PEER_OUTER_DST: IpAddr =
    IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

#[test]
fn outer_mtu_uses_physical_egress_not_tunnel_logical() {
    // The WG endpoint's logical interface (wg0.0, ifindex 400) has MTU
    // 1420; the outer transport egresses on reth0.80 (ifindex 12, MTU
    // 1500) via the route to the peer endpoint. The guard must use the
    // PHYSICAL 1500, NOT the logical 1420.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    // Sanity: both interfaces really do carry the distinct MTUs the
    // fixture claims, so the assertion below is meaningful.
    assert_eq!(state.egress.get(&400).map(|e| e.mtu), Some(1420));
    assert_eq!(state.egress.get(&12).map(|e| e.mtu), Some(1500));

    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");
    let decision = wg_tunnel_decision(400, 1);
    // The fix: the guard MTU is the physical underlay (1500). Reverting
    // to the logical-ifindex lookup would return 1420 → this fails red.
    assert_eq!(
        outer_physical_egress_mtu(&decision, &state, endpoint, WG_PEER_OUTER_DST, None),
        1500,
        "outer guard must use the PHYSICAL underlay MTU (reth0.80=1500), \
         not the tunnel LOGICAL ifindex MTU (wg0.0=1420)"
    );
}

#[test]
fn fits_physical_but_exceeds_logical_inner_is_not_dropped() {
    // An inner packet whose OUTER encapped size fits the PHYSICAL egress
    // (1500) but exceeds the tunnel LOGICAL MTU (1420) must NOT be
    // dropped. Pick an inner length whose encapped size is in (1420,
    // 1500].
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");
    let decision = wg_tunnel_decision(400, 1);
    let physical_mtu =
        outer_physical_egress_mtu(&decision, &state, endpoint, WG_PEER_OUTER_DST, None);
    let logical_mtu = 1420usize;

    // 1400-byte inner → ~1460-ish outer (v4): fits 1500, exceeds 1420.
    let inner = 1400usize;
    let encapped = wg_encapped_size(inner, false);
    assert!(
        encapped > logical_mtu,
        "the test inner must exceed the logical MTU (else it proves nothing): \
         {encapped} <= {logical_mtu}"
    );
    // With the fix the guard compares against physical_mtu → NOT dropped.
    // Reverting to the logical MTU would make physical_mtu == 1420 and
    // this assertion would fail red (the silent drop the bug caused).
    assert!(
        encapped <= physical_mtu,
        "fits-physical-exceeds-logical inner must be forwarded, not dropped \
         ({encapped} > {physical_mtu})"
    );
}

#[test]
fn genuinely_oversized_outer_still_drops_against_physical() {
    // An inner whose OUTER encapped size exceeds even the PHYSICAL MTU
    // (1500) is still correctly dropped — the fix widens the guard to the
    // underlay, it does not disable it.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");
    let decision = wg_tunnel_decision(400, 1);
    let physical_mtu =
        outer_physical_egress_mtu(&decision, &state, endpoint, WG_PEER_OUTER_DST, None);
    assert_eq!(physical_mtu, 1500);
    // 1480-byte inner pads to 1488; record 1488+16+16=1520; +20+8 = 1548
    // > 1500 → drop.
    assert!(
        wg_encapped_size(1480, false) > physical_mtu,
        "a genuinely oversized outer must still exceed the physical MTU"
    );
}

#[test]
fn outer_mtu_falls_back_to_logical_when_outer_unresolvable() {
    // Conservative fallback: if the outer destination has no FIB entry the
    // route lookup NoRoutes → fall back to the resolution's own
    // egress_ifindex MTU (the pre-#2680 behaviour), never tighter.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");
    let decision = wg_tunnel_decision(400, 1);
    // 198.51.100.9 has no route → NoRoute → fall back to egress_ifindex
    // (400, the logical, MTU 1420).
    let unrouted = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 9));
    assert_eq!(
        outer_physical_egress_mtu(&decision, &state, endpoint, unrouted, None),
        1420
    );
}

// === #2701: the OUTER IP SOURCE follows the PHYSICAL underlay egress,
// not the tunnel LOGICAL ifindex. ===

#[test]
fn outer_source_uses_physical_egress_not_tunnel_logical() {
    // The WG endpoint's logical interface (wg0.0, ifindex 400) carries a
    // TUNNEL address (10.123.0.1) and no WAN primary; the outer transport
    // egresses on reth0.80 (ifindex 12, primary 172.16.80.8) via the route
    // to the peer endpoint. The outer source must be the PHYSICAL WAN
    // primary, NOT the logical tunnel address (or None).
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");
    let decision = wg_tunnel_decision(400, 1);

    // Sanity: the logical iface's primary really is the tunnel address —
    // sourcing from it (the bug) would leak a tunnel source / fail policy.
    assert_eq!(
        state.egress.get(&400).and_then(|e| e.primary_v4),
        Some(std::net::Ipv4Addr::new(10, 123, 0, 1)),
        "logical wg0.0 primary is the tunnel address (the wrong source)"
    );

    // The fix: resolve the physical egress (reth0.80, ifindex 12) and read
    // its WAN primary. Reverting to `decision.resolution.egress_ifindex`
    // (400) would read the tunnel address → this fails red.
    let physical =
        outer_physical_egress_ifindex(&decision, &state, endpoint, WG_PEER_OUTER_DST, None);
    assert_eq!(physical, 12, "outer source must follow the PHYSICAL egress");
    assert_eq!(
        state.egress.get(&physical).and_then(|e| e.primary_v4),
        Some(std::net::Ipv4Addr::new(172, 16, 80, 8)),
        "outer source must be the PHYSICAL WAN primary (172.16.80.8), \
         not the tunnel-logical address"
    );
}

#[test]
fn outer_source_falls_back_to_logical_when_outer_unresolvable() {
    // Conservative fallback parity with the MTU helper: an unresolvable
    // outer destination falls back to the resolution's own egress_ifindex
    // (the logical), so the source is no worse than the pre-#2701 lookup.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");
    let decision = wg_tunnel_decision(400, 1);
    let unrouted = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 9));
    assert_eq!(
        outer_physical_egress_ifindex(&decision, &state, endpoint, unrouted, None),
        400,
        "unresolvable outer with no stored tx_ifindex falls back to the \
         logical egress_ifindex"
    );
}

// === #2837 (NON-REPRODUCING): the report claimed outer re-resolution
// drops the physical tx_ifindex and falls back to the logical wg ifindex
// for a dynamic-learned underlay neighbor. It does not reproduce: the
// FIRST arm of `outer_physical_egress_ifindex` re-resolves the route to the
// real peer endpoint and returns the PHYSICAL underlay egress even when the
// neighbor is unresolved (dynamic-learned), because the egress ifindex is
// ROUTE-derived, not neighbor-derived. These tests drive the helper with
// the REAL resolver values a WG session actually produces (tx_ifindex = 0,
// dynamic_neighbors visible only through the route). No fabricated
// tx_ifindex is used — the real resolver never produces a usable one for
// WG (it stores tx_ifindex = 0, or the VLAN parent which has no egress
// row). See the helper doc comment for the full analysis. ===

#[test]
fn outer_egress_returns_physical_for_dynamic_learned_underlay_neighbor() {
    // #2837 core claim, refuted. The fixture has NO static neighbor for the
    // peer-endpoint next-hop (172.16.80.1), so resolving the route to the
    // real peer endpoint with the dynamic-neighbor map elided (the
    // `outer_physical_egress_ifindex` helper passes `None`) yields
    // disposition `MissingNeighbor` — exactly the dynamic-learned-underlay
    // case the report worried about. The route still resolves the PHYSICAL
    // egress (reth0.80, ifindex 12), and the FIRST arm accepts
    // `MissingNeighbor`, so the helper returns the physical underlay (12),
    // NOT the logical wg ifindex (400). The dynamic map (if threaded) would
    // only change the disposition / neighbor_mac, never this ifindex.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");

    // The real resolver value for this route, with the dynamic-neighbor map
    // elided: MissingNeighbor (no static neighbor) but the PHYSICAL egress.
    let real = lookup_forwarding_resolution_v4(
        &state,
        None,
        std::net::Ipv4Addr::new(203, 0, 113, 7),
        &endpoint.transport_table,
        1,
        false,
        None,
    )
    .resolution;
    assert_eq!(
        real.disposition,
        ForwardingDisposition::MissingNeighbor,
        "the dynamic-learned-underlay case must be MissingNeighbor, not NoRoute"
    );
    assert_eq!(
        real.egress_ifindex, 12,
        "MissingNeighbor still carries the route-derived PHYSICAL egress"
    );

    let decision = wg_tunnel_decision(400, 1);
    assert_eq!(
        outer_physical_egress_ifindex(&decision, &state, endpoint, WG_PEER_OUTER_DST, None),
        12,
        "the first arm returns the PHYSICAL underlay (12) for a \
         dynamic-learned underlay neighbor, NOT the logical wg ifindex (400)"
    );
}

#[test]
fn wg_resolver_stores_zero_tx_ifindex_so_no_tx_fallback_is_possible() {
    // #2837 second leg, refuted: there is no admit-time physical
    // `tx_ifindex` to fall back TO for a WG session. The build zeroes the
    // WG endpoint destination, so `resolve_tunnel_forwarding_resolution`
    // NoRoutes the outer and stores `tx_ifindex = 0` with `egress_ifindex`
    // = the LOGICAL tunnel ifindex. A `tx_ifindex`-based fallback would be
    // dead code; the conservative fallback is the logical ifindex.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");
    // The build zeroed the WG outer destination.
    assert_eq!(
        endpoint.destination,
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        "WG endpoint destination is zeroed by the build (peer carries the hop)"
    );
    let real = resolve_tunnel_forwarding_resolution(&state, None, 1, 0);
    assert_eq!(
        real.disposition,
        ForwardingDisposition::NoRoute,
        "the WG admit-time outer resolution NoRoutes (zeroed destination)"
    );
    assert_eq!(
        real.tx_ifindex, 0,
        "the real WG resolver stores tx_ifindex = 0 — no physical underlay \
         tx_ifindex exists to fall back to"
    );
    assert_eq!(
        real.egress_ifindex, 400,
        "egress_ifindex is the LOGICAL tunnel ifindex"
    );
}

#[test]
fn outer_egress_falls_back_to_logical_when_peer_genuinely_unrouted() {
    // The only case that reaches the fallback: the peer endpoint genuinely
    // has no route (undeliverable). The helper falls back to the LOGICAL
    // egress_ifindex (400) — the conservative pre-#2680/#2701 behaviour. No
    // ifindex choice can rescue an undeliverable packet here.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let endpoint = state.tunnel_endpoints.get(&1).expect("wg endpoint present");
    let decision = wg_tunnel_decision(400, 1);
    let unrouted = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 9));
    assert_eq!(
        outer_physical_egress_ifindex(&decision, &state, endpoint, unrouted, None),
        400,
        "a genuinely unrouted peer endpoint falls back to the logical ifindex"
    );
}

// === #2701 END-TO-END: `wg_encap_frame` writes the PHYSICAL WAN primary
// into the BUILT outer IP header — the call-site guard, not just the
// helper. ===
//
// The helper tests above prove `outer_physical_egress_ifindex` resolves
// the physical egress, but they do NOT call `wg_encap_frame`: reverting
// ONLY the call-site source lookup (back to
// `forwarding.egress.get(&decision.resolution.egress_ifindex)`) leaves
// them green. These tests close that gap by asserting on the emitted
// outer-IP source bytes of a real built frame, for BOTH outer families.

use crate::afxdp::wg::session::{SessionRole, WgSession};
use crate::afxdp::wg::{WgEngine, WgEngineConfig, WgPeerConfig};
use std::sync::Arc;

fn wg_keypair() -> ([u8; 32], [u8; 32]) {
    let kp = snow::Builder::new(crate::afxdp::wg::WG_NOISE_PATTERN.parse().unwrap())
        .generate_keypair()
        .unwrap();
    let mut priv_k = [0u8; 32];
    let mut pub_k = [0u8; 32];
    priv_k.copy_from_slice(&kp.private);
    pub_k.copy_from_slice(&kp.public);
    (priv_k, pub_k)
}

/// Build an ESTABLISHED initiator engine whose single peer's endpoint is
/// `peer_ep` (the real outer hop, so `peer_for_dest` returns a concrete
/// destination that the FIB route resolves to the physical egress) and
/// whose AllowedIPs cover `peer_cidr` (so the inner dst LPM-selects it).
/// `try_encap` succeeds because a real Noise IKpsk2 handshake is driven.
fn established_initiator_engine(
    peer_ep: std::net::SocketAddr,
    peer_cidr: &str,
) -> WgEngine {
    let (init_priv, init_pub) = wg_keypair();
    let (resp_priv, resp_pub) = wg_keypair();

    let init_engine = WgEngine::new(WgEngineConfig {
        local_private_key: init_priv.into(),
        listen_port: 51820,
        peers: vec![WgPeerConfig {
            pubkey: resp_pub,
            endpoint: Some(peer_ep),
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec![peer_cidr.parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });
    let resp_engine = WgEngine::new(WgEngineConfig {
        local_private_key: resp_priv.into(),
        listen_port: 51820,
        peers: vec![WgPeerConfig {
            pubkey: init_pub,
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });

    let mut init_hs = init_engine.build_initiator_handshake(&resp_pub).unwrap();
    let mut resp_hs = resp_engine.build_responder_handshake().unwrap();
    let mut buf = [0u8; 1024];
    let mut sink = [0u8; 1024];
    let n1 = init_hs.write_message(&[], &mut buf).unwrap();
    resp_hs.read_message(&buf[..n1], &mut sink).unwrap();
    let n2 = resp_hs.write_message(&[], &mut buf).unwrap();
    init_hs.read_message(&buf[..n2], &mut sink).unwrap();
    let init_xport = init_hs.into_stateless_transport_mode().unwrap();
    let now = crate::afxdp::wg::counters::monotonic_now_ns();
    init_engine
        .install_session(
            &resp_pub,
            Arc::new(WgSession::new_with_role(
                init_xport,
                0xaaaa_0001u32,
                0xbbbb_0001u32,
                resp_pub,
                SessionRole::Initiator,
                now,
            )),
        )
        .unwrap();
    init_engine
}

/// Build an ESTABLISHED initiator/responder PAIR sharing one real Noise
/// handshake. The initiator (returned `.0`) encaps via `wg_encap_frame`;
/// the responder (returned `.1`) can `try_decap` the resulting WG record,
/// recovering the original inner IP packet. Used by the #2792 in-place
/// encrypt byte-identity / round-trip proof: if the in-place encrypt wrote
/// to the wrong slice offset (or the truncation/length math drifted), the
/// decap would fail to authenticate or recover the wrong plaintext.
fn established_pair(
    peer_ep: std::net::SocketAddr,
    peer_cidr: &str,
) -> (WgEngine, WgEngine) {
    let (init_priv, init_pub) = wg_keypair();
    let (resp_priv, resp_pub) = wg_keypair();

    let init_engine = WgEngine::new(WgEngineConfig {
        local_private_key: init_priv.into(),
        listen_port: 51820,
        peers: vec![WgPeerConfig {
            pubkey: resp_pub,
            endpoint: Some(peer_ep),
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec![peer_cidr.parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });
    let resp_engine = WgEngine::new(WgEngineConfig {
        local_private_key: resp_priv.into(),
        listen_port: 51820,
        peers: vec![WgPeerConfig {
            pubkey: init_pub,
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });

    let mut init_hs = init_engine.build_initiator_handshake(&resp_pub).unwrap();
    let mut resp_hs = resp_engine.build_responder_handshake().unwrap();
    let mut buf = [0u8; 1024];
    let mut sink = [0u8; 1024];
    let n1 = init_hs.write_message(&[], &mut buf).unwrap();
    resp_hs.read_message(&buf[..n1], &mut sink).unwrap();
    let n2 = resp_hs.write_message(&[], &mut buf).unwrap();
    init_hs.read_message(&buf[..n2], &mut sink).unwrap();
    let init_xport = init_hs.into_stateless_transport_mode().unwrap();
    let resp_xport = resp_hs.into_stateless_transport_mode().unwrap();
    let now = crate::afxdp::wg::counters::monotonic_now_ns();
    // Initiator: local index 0xaaaa_0001, sends to responder index
    // 0xbbbb_0001 (the value snow stamps into the WG data header as the
    // RECEIVER index). The responder must therefore be reachable in its
    // sessions_by_local_index under 0xbbbb_0001.
    init_engine
        .install_session(
            &resp_pub,
            Arc::new(WgSession::new_with_role(
                init_xport,
                0xaaaa_0001u32,
                0xbbbb_0001u32,
                resp_pub,
                SessionRole::Initiator,
                now,
            )),
        )
        .unwrap();
    resp_engine
        .install_session(
            &init_pub,
            Arc::new(WgSession::new_with_role(
                resp_xport,
                0xbbbb_0001u32,
                0xaaaa_0001u32,
                init_pub,
                SessionRole::Responder,
                now,
            )),
        )
        .unwrap();
    (init_engine, resp_engine)
}

/// A tunnel-resolved decision with the LOGICAL egress_ifindex (400, the
/// `wg0.0` tunnel iface — its primary is the tunnel address 10.123.0.1)
/// and both MACs resolved so `wg_encap_frame` builds rather than dropping
/// on a missing neighbor.
fn wg_encap_decision() -> SessionDecision {
    let mut d = wg_tunnel_decision(400, 1);
    d.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    d.resolution.neighbor_mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    d.resolution.src_mac = Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    d
}

/// Minimal L2/IPv4/UDP inner frame with dst in the WG peer's AllowedIPs
/// (10.123.0.0/24) so `peer_for_dest` selects the established peer.
fn inner_v4_frame() -> Vec<u8> {
    let src_ip = std::net::Ipv4Addr::new(10, 0, 61, 50);
    let dst_ip = std::net::Ipv4Addr::new(10, 123, 0, 9);
    let payload = [0xabu8; 32];
    let total_len = (20 + 8 + payload.len()) as u16;
    let mut frame = Vec::new();
    // eth
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    frame.extend_from_slice(&[0x08, 0x00]);
    // ipv4
    frame.extend_from_slice(&[
        0x45, 0x00,
        (total_len >> 8) as u8, total_len as u8,
        0x00, 0x01, 0x00, 0x00,
        64, PROTO_UDP, 0x00, 0x00,
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    // udp
    frame.extend_from_slice(&4000u16.to_be_bytes());
    frame.extend_from_slice(&5000u16.to_be_bytes());
    frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&payload);
    let ip_sum = crate::afxdp::frame::checksum::checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = ip_sum as u8;
    frame
}

fn inner_v4_meta() -> ForwardPacketMeta {
    ForwardPacketMeta {
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        ..ForwardPacketMeta::default()
    }
}

fn install_v4_peer_next_hop_neighbor(state: &mut ForwardingState) {
    state.neighbors.insert(
        (12, IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 1))),
        crate::afxdp::types::NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
}

fn install_v6_peer_next_hop_neighbor(state: &mut ForwardingState) {
    state.neighbors.insert(
        (12, IpAddr::V6("2001:559:8585:80::1".parse().unwrap())),
        crate::afxdp::types::NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
}

#[test]
fn wg_encap_frame_sources_outer_from_physical_wan_primary_v4() {
    // Build the real forwarding state from the shared #2680 fixture:
    // reth0.80 (ifindex 12, primary 172.16.80.8) is the physical egress
    // via the route to the peer endpoint (203.0.113.7); wg0.0
    // (ifindex 400, primary 10.123.0.1) is the LOGICAL tunnel iface.
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    install_v4_peer_next_hop_neighbor(&mut state);
    // Swap in an ESTABLISHED engine (the snapshot one has no session, so
    // try_encap would NoSession) whose peer endpoint == the fixture route
    // target so the FIB resolves to the physical egress (ifindex 12).
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));

    let decision = wg_encap_decision();
    let frame = inner_v4_frame();
    let out = wg_encap_frame(&frame, inner_v4_meta(), &decision, &state, None).map(|(frame, _)| frame)
        .expect("wg_encap_frame must build (established session, routed peer)");

    // #5292: the outer now correctly carries reth0.80's VLAN 80 tag (the
    // physical egress the peer routes out of), so the layout is
    // eth(18, 802.1Q) + IPv4(20). Pre-#5292 the frame was emitted UNTAGGED
    // (VLAN read from the zeroed-endpoint `decision.resolution`, VID 0) — that
    // was the bug. The IPv4 source is at bytes 18+12 ..= 18+15 and is sourced
    // from the PHYSICAL WAN primary (172.16.80.8). Reverting the call-site
    // source lookup to the LOGICAL egress_ifindex (400) would write the tunnel
    // address 10.123.0.1 → red.
    assert_eq!(&out[12..14], &[0x81, 0x00], "outer must carry reth0.80's 802.1Q tag");
    assert_eq!(
        u16::from_be_bytes([out[14], out[15]]) & 0x0fff,
        80,
        "outer VLAN must be reth0.80's VID 80 (the peer's physical egress)"
    );
    let outer_src = &out[30..34];
    assert_eq!(
        outer_src,
        &[172, 16, 80, 8],
        "outer IPv4 source must be the PHYSICAL WAN primary (172.16.80.8), \
         not the tunnel-logical address (10.123.0.1) — call-site #2701 guard"
    );
    // Sanity: it is NOT the logical tunnel address.
    assert_ne!(outer_src, &[10, 123, 0, 1], "outer source must not be the tunnel addr");
    // And the destination is the peer endpoint (203.0.113.7).
    assert_eq!(&out[34..38], &[203, 0, 113, 7], "outer dst is the peer endpoint");
    let outer_frag_word = u16::from_be_bytes([out[24], out[25]]);
    assert_eq!(
        outer_frag_word & 0x4000,
        0,
        "WireGuard outer IPv4 must leave DF clear for underlay fragmentation"
    );
}
#[test]
fn wg_encap_native_vlan_underlay_egress_is_untagged_13979() {
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    install_v4_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));
    state.native_vlan_egress_ifindexes.insert(12);

    let out = wg_encap_frame(&inner_v4_frame(), inner_v4_meta(), &wg_encap_decision(), &state, None).map(|(frame, _)| frame)
        .expect("WG encap must build against the selected peer underlay");

    assert_eq!(&out[12..14], &[0x08, 0x00], "native underlay must emit untagged IPv4");
    assert_eq!(&out[14..15], &[0x45], "outer IPv4 header immediately follows Ethernet");
    assert_eq!(&out[26..30], &[172, 16, 80, 8], "outer source remains physical WAN primary");
}


#[test]
fn wg_encap_frame_resolves_outer_route_once_v4() {
    // #3992 RED-on-revert: `wg_encap_frame` must resolve the outer underlay
    // route (a FIB LPM via `outer_physical_egress_resolution`) EXACTLY once
    // per encapped packet. Pre-#3992 the outer-MTU guard and the outer IP
    // SOURCE lookup each ran the IDENTICAL resolution (same peer endpoint,
    // same transport table) → 2 FIB LPMs per packet on the encrypt hot
    // path. Reverting the dedup makes this count 2 → red.
    //
    // #6294: `OUTER_ROUTE_RESOLVE_COUNT` is thread-local, so the reset/read
    // window is isolated to THIS test thread — a parallel sibling bumping the
    // counter can no longer corrupt the exact `== 1` assertion (this test no
    // longer relies on `--test-threads=1`). See the counter's doc in `wg.rs`.
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    install_v4_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));
    let decision = wg_encap_decision();
    let frame = inner_v4_frame();

    // Count only the resolutions performed INSIDE wg_encap_frame: reset
    // immediately before the single call, read immediately after.
    outer_route_resolve_count_reset();
    let out = wg_encap_frame(&frame, inner_v4_meta(), &decision, &state, None).map(|(frame, _)| frame)
        .expect("wg_encap_frame must build (established session, routed peer)");
    let resolves = outer_route_resolve_count();
    assert_eq!(
        resolves, 1,
        "wg_encap_frame must resolve the outer underlay route ONCE per \
         packet (got {resolves}; pre-#3992 it resolved twice — MTU guard + \
         outer source)"
    );

    // Byte-identity of the outer header: the single-lookup dedup does NOT
    // change WHICH route is chosen, so the emitted outer L2/L3 header is
    // stable. #5292: the outer now carries reth0.80's VLAN 80 tag, so the
    // layout is eth(18, 802.1Q) + IPv4(20); dst/src MAC in the eth header,
    // TPID @ 12..14, TCI @ 14..16, ethertype @ 16..18, outer src @ 30..34,
    // outer dst @ 34..38, outer UDP dst port @ 40..42.
    assert_eq!(&out[0..6], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], "outer dst MAC from resolved peer next hop");
    assert_eq!(&out[6..12], &[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08], "outer src MAC unchanged");
    assert_eq!(&out[12..14], &[0x81, 0x00], "outer 802.1Q TPID");
    assert_eq!(
        u16::from_be_bytes([out[14], out[15]]) & 0x0fff,
        80,
        "outer VLAN = reth0.80 VID 80"
    );
    assert_eq!(&out[16..18], &[0x08, 0x00], "outer ethertype IPv4");
    assert_eq!(
        &out[30..34],
        &[172, 16, 80, 8],
        "outer IPv4 source = PHYSICAL WAN primary (unchanged by the dedup)"
    );
    assert_eq!(&out[34..38], &[203, 0, 113, 7], "outer IPv4 dst = peer endpoint (unchanged)");
    assert_eq!(
        &out[40..42],
        &51820u16.to_be_bytes(),
        "outer UDP dst port = peer endpoint port (unchanged)"
    );
}

/// #6294 fail-on-revert: `OUTER_ROUTE_RESOLVE_COUNT` must be THREAD-LOCAL so
/// that two tests resolving outer routes in parallel cannot corrupt each
/// other's count. Before #6294 the counter was a process-global `AtomicUsize`;
/// under the default parallel `cargo test` a sibling `wg_encap_frame` /
/// `outer_*` test bumping it between `wg_encap_frame_resolves_outer_route_once_v4`'s
/// reset and read made the `== 1` assertion flake.
///
/// This test hammers the counter from two threads that each reset, bump
/// `ITERS` times, then read — concurrently, released from a barrier so their
/// bumps genuinely interleave. A thread-local counter makes each thread
/// observe EXACTLY its own `ITERS` bumps. Reverting the counter to a shared
/// atomic lets the sibling thread's bumps (and its racing reset) leak in, so
/// the per-thread `== ITERS` assertion fails — deterministic red on revert.
#[test]
fn outer_route_resolve_count_is_thread_local_isolated() {
    use std::sync::{Arc, Barrier};
    use std::thread;
    const ITERS: usize = 50_000;
    let start = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let start = start.clone();
        handles.push(thread::spawn(move || {
            // Reset THIS thread's counter, then bump it ITERS times while the
            // sibling thread does the same — synchronized on the barrier so a
            // shared (reverted) counter reliably interleaves.
            outer_route_resolve_count_reset();
            start.wait();
            for _ in 0..ITERS {
                outer_route_resolve_count_bump();
            }
            outer_route_resolve_count()
        }));
    }
    for h in handles {
        let observed = h.join().expect("counter worker panicked");
        assert_eq!(
            observed, ITERS,
            "OUTER_ROUTE_RESOLVE_COUNT must be thread-local: each thread must \
             observe exactly its own {ITERS} bumps (got {observed}); a shared \
             process-global counter leaks the sibling thread's increments and \
             reintroduces the #6294 flake"
        );
    }
}

// === #5292: the outer L2/VLAN must follow the SELECTED peer's physical
// egress, NOT `decision.resolution` (resolved against the zeroed WG endpoint
// destination `0.0.0.0`/`::`, which NoRoutes → blackhole, or matches the WRONG
// default route's adjacency). The outer IP SOURCE already follows the peer
// (#2701); before #5292 the L2 (dst/src MAC) and VLAN were taken from
// `decision.resolution`, so a peer reached via a different underlay than the
// default emitted an internally inconsistent frame (peer source IP on the
// default route's L2/VLAN) or blackholed. ===

/// A tunnel-resolved decision whose stored resolution carries the WRONG
/// adjacency — mimicking the zeroed-endpoint admission resolving against a
/// default route on a DIFFERENT interface/VLAN: a bogus neighbor MAC, a bogus
/// source MAC, and VLAN 50 (not reth0.80's VID 80), plus the LOGICAL wg
/// egress_ifindex the resolver actually stores.
fn wg_decision_with_wrong_default_adjacency() -> SessionDecision {
    let mut d = wg_tunnel_decision(400, 1);
    d.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    d.resolution.neighbor_mac = Some([0xde, 0xad, 0xde, 0xad, 0xde, 0xad]);
    d.resolution.src_mac = Some([0xba, 0xd0, 0xba, 0xd0, 0xba, 0xd0]);
    d.resolution.tx_vlan_id = 50;
    d
}

#[test]
fn wg_encap_outer_l2_vlan_follows_selected_peer_not_zeroed_decision() {
    // #5292 RED-on-revert: the emitted outer dst MAC, src MAC, and VLAN must
    // come from the SELECTED peer's physical egress (reth0.80, ifindex 12: src
    // MAC 02:bf:72:00:50:08, VLAN 80, next-hop 172.16.80.1), NOT the wrong
    // default-route adjacency stored on `decision.resolution`. Reverting any of
    // dst_mac/src_mac/vlan back to `decision.resolution` fails this red.
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));
    // Static neighbor for the peer's outer next-hop so the outer route resolves
    // a real dst MAC (distinct from the wrong decision.resolution neighbor).
    const PEER_NEXTHOP_MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    state.neighbors.insert(
        (12, IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 1))),
        crate::afxdp::types::NeighborEntry { mac: PEER_NEXTHOP_MAC },
    );

    let decision = wg_decision_with_wrong_default_adjacency();
    let out = wg_encap_frame(&inner_v4_frame(), inner_v4_meta(), &decision, &state, None).map(|(frame, _)| frame)
        .expect("wg_encap_frame must build against the SELECTED peer's underlay");

    // Outer eth (802.1Q): dst[0..6], src[6..12], TPID[12..14]=0x8100,
    // TCI[14..16] (VID low 12 bits), ethertype[16..18].
    assert_eq!(
        &out[0..6], &PEER_NEXTHOP_MAC,
        "outer dst MAC must be the SELECTED peer's outer next-hop neighbor, \
         not the zeroed-endpoint decision's default neighbor (de:ad:..)"
    );
    assert_eq!(
        &out[6..12], &[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08],
        "outer src MAC must be the peer's physical egress reth0.80, not the \
         decision's default-route src MAC (ba:d0:..)"
    );
    assert_eq!(&out[12..14], &[0x81, 0x00], "outer must be 802.1Q VLAN-tagged");
    assert_eq!(
        u16::from_be_bytes([out[14], out[15]]) & 0x0fff,
        80,
        "outer VLAN must be the peer's physical egress VID 80 (reth0.80), not \
         the decision's wrong VLAN 50"
    );
    assert_eq!(&out[16..18], &[0x08, 0x00], "outer ethertype IPv4");
    // The outer IP source + dst prove the L2/VLAN and L3 are now consistent:
    // same physical egress (172.16.80.8) toward the same peer (203.0.113.7).
    assert_eq!(&out[30..34], &[172, 16, 80, 8], "outer IPv4 source = physical WAN primary");
    assert_eq!(&out[34..38], &[203, 0, 113, 7], "outer IPv4 dst = peer endpoint");
}

#[test]
fn wg_encap_builds_when_zeroed_decision_has_no_l2() {
    // #5292 RED-on-revert (the NoRoute-blackhole leg): even when the stored
    // `decision.resolution` carries NO usable L2 (neighbor_mac = None,
    // src_mac = None, VLAN 0 — exactly what the zeroed-endpoint admission
    // produces when 0.0.0.0/:: has no default route), the builder must still
    // resolve the peer's underlay and emit a valid frame — NOT drop. Pre-#5292
    // `decision.resolution.neighbor_mac?` / `src_mac?` short-circuited to None
    // (drop) — the blackhole. Reverting reintroduces the drop → `.expect()`
    // panics → red.
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));
    const PEER_NEXTHOP_MAC: [u8; 6] = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f];
    state.neighbors.insert(
        (12, IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 1))),
        crate::afxdp::types::NeighborEntry { mac: PEER_NEXTHOP_MAC },
    );

    // The blackhole shape: the admit-time resolution NoRoute'd the zeroed
    // endpoint, so it carries no L2 and the logical wg egress_ifindex.
    let mut decision = wg_tunnel_decision(400, 1);
    decision.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    decision.resolution.neighbor_mac = None;
    decision.resolution.src_mac = None;
    decision.resolution.tx_vlan_id = 0;

    let out = wg_encap_frame(&inner_v4_frame(), inner_v4_meta(), &decision, &state, None).map(|(frame, _)| frame)
        .expect("wg_encap_frame must build against the peer even when the \
                 zeroed-endpoint decision.resolution has no L2 (no blackhole)");

    // The emitted L2/VLAN is the peer's physical egress, recovered entirely
    // from the peer route (decision.resolution contributed nothing usable).
    assert_eq!(&out[0..6], &PEER_NEXTHOP_MAC, "dst MAC recovered from the peer route");
    assert_eq!(&out[6..12], &[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08], "src MAC = reth0.80");
    assert_eq!(
        u16::from_be_bytes([out[14], out[15]]) & 0x0fff,
        80,
        "VLAN recovered from the peer's physical egress (VID 80)"
    );
}

// === #13978 (H23-01): the outer dst MAC must never be borrowed from
// `decision.resolution` when the SELECTED peer's underlay next hop is
// unresolved. ===

#[test]
fn wg_encap_outer_dst_mac_never_borrows_unresolved_peer_nexthop_13978() {
    // RED-on-revert: like the #5292 L2 test, but the static neighbor for the
    // peer's outer next hop (172.16.80.1 on ifindex 12) is absent. Before the
    // fix this emitted a frame addressed to the default adjacency MAC.
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state.wg_engines.insert(1, Arc::new(
        established_initiator_engine(peer_ep, "10.123.0.0/24"),
    ));
    // No state.neighbors entry for (12, 172.16.80.1).
    let decision = wg_decision_with_wrong_default_adjacency();
    let out = wg_encap_frame(&inner_v4_frame(), inner_v4_meta(), &decision, &state, None).map(|(frame, _)| frame);
    assert!(out.is_none(), "#13978: unresolved peer next hop must fail closed, \
        not borrow the default adjacency's dst MAC onto the peer egress");
}

// === #14657: the outer dst MAC must resolve from the runtime
// `dynamic_neighbors` map when the selected peer's next hop is learned only
// there. After #13978 removed the session-neighbor fallback, passing
// `dynamic_neighbors = None` into the outer re-resolution made
// `neighbor_mac` permanently `None` for such neighbors and blackholed every
// WG transit packet. ===

#[test]
fn wg_encap_dynamic_only_neighbor_resolves_outer_dst_mac_14657() {
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state.wg_engines.insert(1, Arc::new(
        established_initiator_engine(peer_ep, "10.123.0.0/24"),
    ));
    // No static neighbor for (12, 172.16.80.1): the encap must fail closed
    // without the dynamic map, and must build with the dynamic-only MAC.
    const DYNAMIC_MAC: [u8; 6] = [0x02, 0x57, 0x00, 0x00, 0x14, 0x57];
    let dynamic = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    dynamic.insert(
        (12, IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 1))),
        crate::afxdp::types::NeighborEntry { mac: DYNAMIC_MAC },
    );
    let decision = wg_decision_with_wrong_default_adjacency();
    // RED on pre-fix: the old signature had no dynamic map to pass, so this
    // call resolved with `None` and returned `None`.
    assert!(
        wg_encap_frame(&inner_v4_frame(), inner_v4_meta(), &decision, &state, None).map(|(frame, _)| frame).is_none(),
        "without the dynamic map the dynamic-only neighbor must fail closed (#13978 preserved)"
    );
    let out = wg_encap_frame(
        &inner_v4_frame(),
        inner_v4_meta(),
        &decision,
        &state,
        Some(&dynamic),
    )
    .map(|(frame, _)| frame)
    .expect("dynamic-only underlay neighbor must resolve the WG outer dst MAC");
    assert_eq!(
        &out[0..6], &DYNAMIC_MAC,
        "outer dst MAC must come from the dynamic neighbor entry for the selected peer route"
    );
    assert_eq!(
        &out[6..12], &[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08],
        "outer src MAC remains the selected peer's physical egress"
    );
}

#[test]
fn wg_encap_dynamic_only_neighbor_via_forwarded_builder_14657() {
    // Same mechanism through the production builder wiring
    // (`build_forwarded_frame_from_frame`), so deleting the
    // dynamic threading at the frame/mod.rs dispatch arm reds here too.
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state.wg_engines.insert(1, Arc::new(
        established_initiator_engine(peer_ep, "10.123.0.0/24"),
    ));
    const DYNAMIC_MAC: [u8; 6] = [0x02, 0x57, 0x00, 0x00, 0x14, 0x58];
    let dynamic = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    dynamic.insert(
        (12, IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 1))),
        crate::afxdp::types::NeighborEntry { mac: DYNAMIC_MAC },
    );
    let decision = wg_encap_decision();
    let built = crate::afxdp::frame::build_forwarded_frame_from_frame(
        &inner_v4_frame(),
        inner_v4_meta(),
        &decision,
        &state,
        false,
        None,
        Some(&dynamic),
    )
    .map(|(frame, _)| frame)
    .expect("forwarded builder must encapsulate when the peer next hop is dynamic-only");
    assert_eq!(
        &built[0..6], &DYNAMIC_MAC,
        "builder-emitted outer dst MAC must be the dynamic neighbor MAC"
    );
}

#[test]
fn wg_encap_dynamic_only_neighbor_via_nat64_builder_14657() {
    // NAT64+WG arm (`mod.rs:381`): the translated peer's next hop is
    // dynamic-only, so the NAT64 builder must thread the same map.
    // Selecting peer B here: its next hop (13, 172.16.50.1) exists ONLY in
    // `dynamic_neighbors`, peer A's next hop is static — so without the map
    // the encap must fail closed, and with it the emitted dst MAC must be
    // peer B's dynamic MAC. (An earlier draft made peer B static and peer A
    // dynamic-only; the builder selected peer B, so that fixture passed
    // even with the dynamic threading deleted — test-only-green.)
    let mut state = build_forwarding_state(&wg_two_peer_dnat_snapshot());
    state.neighbors.insert(
        (12, IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 1))),
        crate::afxdp::types::NeighborEntry {
            mac: [0x02, 0xbf, 0x72, 0x00, 0x50, 0x08],
        },
    );
    // Peer B's next hop (13, 172.16.50.1) is intentionally dynamic-only.
    const DYNAMIC_MAC: [u8; 6] = [0x02, 0x57, 0x00, 0x00, 0x14, 0x59];
    let dynamic = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    dynamic.insert(
        (13, IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 50, 1))),
        crate::afxdp::types::NeighborEntry { mac: DYNAMIC_MAC },
    );
    let peer_b_dst = std::net::Ipv4Addr::new(10, 200, 0, 9);
    let mut decision = wg_tunnel_decision(400, 1);
    decision.resolution.neighbor_mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    decision.resolution.src_mac = Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    decision.nat.nat64 = true;
    decision.nat.rewrite_src = Some(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)));
    decision.nat.rewrite_dst = Some(IpAddr::V4(peer_b_dst));
    // The encap path needs an ESTABLISHED session for the selected peer;
    // `two_peer_config_engine` is config-only (no handshake), so install the
    // established initiator engine for peer B (mirrors the #14117 sibling).
    let peer_b_ep: std::net::SocketAddr = "198.51.100.7:51820".parse().unwrap();
    state.wg_engines.insert(
        1,
        Arc::new(established_initiator_engine(peer_b_ep, "10.200.0.0/24")),
    );
    let nat64_meta = ForwardPacketMeta {
        l3_offset: 14,
        l4_offset: 54,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        ..ForwardPacketMeta::default()
    };
    let mut nat64_frame = inner_v6_frame();
    let mut synthetic_dst = "64:ff9b::".parse::<std::net::Ipv6Addr>().unwrap().octets();
    synthetic_dst[12..].copy_from_slice(&peer_b_dst.octets());
    nat64_frame[38..54].copy_from_slice(&synthetic_dst);
    // RED on pre-fix: the selected peer (B) resolves only via the dynamic
    // map is absent here, so the production builder must fail closed (#13978).
    assert!(
        crate::afxdp::frame::build_nat64_forwarded_frames(
            &nat64_frame,
            nat64_meta,
            &decision,
            None,
            false,
            &state,
            0,
            0,
            None,
        )
        .is_none(),
        "NAT64 encap must fail closed when the selected peer's next hop is dynamic-only and no map is threaded"
    );
    let built = crate::afxdp::frame::build_nat64_forwarded_frames(
        &nat64_frame,
        nat64_meta,
        &decision,
        None,
        false,
        &state,
        0,
        0,
        Some(&dynamic),
    )
    .expect("NAT64 builder must encapsulate with the dynamic map threaded");
    assert_eq!(built.len(), 1);
    assert_eq!(
        &built[0].0[0..6],
        &DYNAMIC_MAC,
        "NAT64 outer dst MAC must be peer B's dynamic neighbor MAC"
    );
}

// === #6308: the WG transit-egress TX DISPATCH must target the SELECTED peer's
// PHYSICAL egress NIC — the SAME physical egress #5292 resolved the frame BYTES
// against — even when the WG transport table carries ONLY a specific peer route
// and NO default route. The zeroed WG endpoint destination (#2837) resolves to
// tx_ifindex = 0 / egress_ifindex = the LOGICAL wgN ifindex, so the pre-#6308
// dispatch fallback `resolve_tx_binding_ifindex(logical wgN)` returned the
// logical ifindex (no XSK binding) and the TX dispatcher NO_EGRESS_BINDING-
// dropped a correctly-built frame. ===

#[test]
fn wg_transit_egress_dispatch_specific_peer_no_default_6308() {
    // The shared #2680 fixture is EXACTLY the #6308 scenario: the WG transport
    // table (inet.0) has ONLY the specific peer route 203.0.113.0/24 → reth0.80
    // (ifindex 12) and NO default route. Sanity-assert the no-default
    // precondition so the test can't silently stop exercising it.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    assert!(
        state
            .routes_v4
            .values()
            .flatten()
            .all(|r| r.prefix.prefix_len() != 0),
        "fixture must carry NO default route (the #6308 specific-peer-route + \
         no-default-route case)"
    );

    // The resolution the SSOT actually stores for this flow (zeroed WG endpoint
    // destination → NoRoute for 0.0.0.0): tx_ifindex = 0, egress_ifindex = the
    // logical wgN ifindex (400).
    let decision = wg_tunnel_decision(400, 1);
    assert_eq!(
        decision.resolution.tx_ifindex, 0,
        "no-default-route WG resolution stores tx_ifindex 0"
    );
    assert_eq!(
        decision.resolution.egress_ifindex, 400,
        "WG resolution stores the LOGICAL wgN egress ifindex"
    );

    let frame = inner_v4_frame(); // dst 10.123.0.9 ∈ AllowedIPs 10.123.0.0/24
    let meta = inner_v4_meta();

    // The peer-route physical-egress SSOT resolves reth0.80 (ifindex 12) — the
    // SAME physical egress #5292 resolves the frame bytes against — NOT the
    // logical wgN ifindex (400).
    assert_eq!(
        wg_transit_egress_physical_egress_ifindex(
            &decision,
            &state,
            &frame,
            meta.addr_family,
            meta.l3_offset, None),
        Some(12),
        "WG dispatch must resolve the SELECTED peer's physical egress \
         (reth0.80 ifindex 12), not the logical wgN ifindex (400)"
    );

    // The DISPATCH target the TX dispatcher looks up an XSK binding for: the
    // physical PARENT NIC of reth0.80 (bind_ifindex, which HAS a binding), NOT
    // the logical wgN 400 (which does not → NO_EGRESS_BINDING drop).
    let expected_physical_bind = state
        .egress
        .get(&12)
        .map(|e| e.bind_ifindex)
        .expect("reth0.80 egress row present");
    let target = crate::afxdp::forward_request::resolve_forward_target_ifindex(
        &decision,
        &state,
        &frame,
        meta.addr_family,
        meta.l3_offset,
    );
    assert_eq!(
        target, expected_physical_bind,
        "dispatch must target reth0.80's physical parent NIC \
         (bind_ifindex {expected_physical_bind})"
    );
    assert_ne!(
        target, 400,
        "dispatch must NOT target the logical wgN ifindex (400) — the pre-#6308 \
         fallback that has no XSK binding and NO_EGRESS_BINDING-drops the frame"
    );

    // Common case (no regression): a WG transport table WITH a default route
    // resolves tx_ifindex > 0 (the default egress bind ifindex = the physical
    // WAN parent). In a SINGLE-underlay config the peer route resolves to that
    // same physical parent, so dispatch is unchanged (#6345 made the peer route
    // authoritative on this branch too — same NIC, same answer). Simulate the
    // resolved decision and assert dispatch returns it unchanged.
    let mut default_route_decision = decision;
    default_route_decision.resolution.tx_ifindex = expected_physical_bind;
    assert_eq!(
        crate::afxdp::forward_request::resolve_forward_target_ifindex(
            &default_route_decision,
            &state,
            &frame,
            meta.addr_family,
            meta.l3_offset,
        ),
        expected_physical_bind,
        "default-route WG flow (tx_ifindex > 0) must dispatch to the default \
         egress verbatim — the common case is unchanged"
    );

    // A non-WG (plain-forward) decision must NOT trigger the WG dispatch
    // resolution: the helper returns None so the caller keeps the pre-#6308
    // logical fallback for every non-tunnel flow.
    let mut plain = decision;
    plain.resolution.tunnel_endpoint_id = 0;
    plain.resolution.egress_ifindex = 12;
    plain.resolution.tx_ifindex = 0;
    assert_eq!(
        wg_transit_egress_physical_egress_ifindex(
            &plain,
            &state,
            &frame,
            meta.addr_family,
            meta.l3_offset, None),
        None,
        "a non-WG decision must not trigger the WG dispatch resolution"
    );
}

/// #6340: an engine with TWO cryptokey-routed peers on ONE wg interface, each
/// covering a DISTINCT AllowedIPs prefix that routes to a DISTINCT physical
/// underlay egress. `peer_for_dest` (the encap + dispatch peer selector) reads
/// the AllowedIPs trie + per-peer endpoint from config alone — no transport
/// session is required to resolve WHICH physical NIC a dst egresses — so this
/// builds the two peers without driving a handshake (the function under test
/// routes, it does not encrypt). Peer A: 10.123.0.0/24 → 203.0.113.7 (reth0.80);
/// peer B: 10.200.0.0/24 → 198.51.100.7 (reth0.50).
fn two_peer_config_engine() -> WgEngine {
    let (local_priv, _local_pub) = wg_keypair();
    let (_a_priv, a_pub) = wg_keypair();
    let (_b_priv, b_pub) = wg_keypair();
    WgEngine::new(WgEngineConfig {
        local_private_key: local_priv.into(),
        listen_port: 51820,
        peers: vec![
            WgPeerConfig {
                pubkey: a_pub,
                endpoint: Some("203.0.113.7:51820".parse().unwrap()),
                endpoint_host: None,
                persistent_keepalive: 0,
                allowed_ips: vec!["10.123.0.0/24".parse().unwrap()],
                preshared_key: [0u8; 32].into(),
            },
            WgPeerConfig {
                pubkey: b_pub,
                endpoint: Some("198.51.100.7:51820".parse().unwrap()),
                endpoint_host: None,
                persistent_keepalive: 0,
                allowed_ips: vec!["10.200.0.0/24".parse().unwrap()],
                preshared_key: [0u8; 32].into(),
            },
        ],
    })
}

#[test]
fn wg_transit_egress_dispatch_follows_post_nat_peer_6308() {
    // #6340: the #6308 DNAT SSOT hole. A WG transit-egress flow where DNAT
    // rewrites the inner dst ACROSS two AllowedIPs peers that live on DISTINCT
    // physical underlay egresses. The encap builder applies DNAT into `out`
    // BEFORE `wg_encap_frame` selects the peer from the POST-NAT dst
    // (`inner_dst_ip(&out)`); DISPATCH must resolve the SAME (post-NAT) peer's
    // physical NIC, not the PRE-NAT peer's — otherwise dispatch targets one
    // NIC while the bytes carry the other peer's L2 (a wire mismatch).
    let mut state = build_forwarding_state(&wg_two_peer_dnat_snapshot());
    state
        .wg_engines
        .insert(1, Arc::new(two_peer_config_engine()));

    // The two peers really do resolve to DISTINCT physical egresses / binds.
    let peer_a_egress = 12; // reth0.80
    let peer_b_egress = 13; // reth0.50
    let bind_a = state
        .egress
        .get(&peer_a_egress)
        .map(|e| e.bind_ifindex)
        .expect("reth0.80 egress row present");
    let bind_b = state
        .egress
        .get(&peer_b_egress)
        .map(|e| e.bind_ifindex)
        .expect("reth0.50 egress row present");
    assert_ne!(
        bind_a, bind_b,
        "the two peers must live on DISTINCT physical NICs for this test to \
         distinguish pre- vs post-NAT dispatch"
    );

    // Ingress (PRE-NAT) frame: inner dst 10.123.0.9 ∈ peer A's AllowedIPs
    // (10.123.0.0/24). DNAT rewrites it to 10.200.0.9 ∈ peer B's AllowedIPs
    // (10.200.0.0/24) — a DIFFERENT physical underlay.
    let frame = inner_v4_frame(); // dst 10.123.0.9 (peer A)
    let meta = inner_v4_meta();
    let mut decision = wg_tunnel_decision(400, 1);
    decision.nat.rewrite_dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 200, 0, 9)));

    // Baseline (no DNAT): the un-rewritten frame egresses peer A (reth0.80,
    // ifindex 12). Proves the fixture selects A on the pre-NAT dst so the
    // post-NAT assertion below is meaningful (not a fixture that always
    // resolves B).
    let mut no_nat = decision;
    no_nat.nat.rewrite_dst = None;
    assert_eq!(
        wg_transit_egress_physical_egress_ifindex(
            &no_nat,
            &state,
            &frame,
            meta.addr_family,
            meta.l3_offset, None),
        Some(peer_a_egress),
        "without DNAT the frame egresses peer A (reth0.80 ifindex 12)"
    );

    // The fix: DISPATCH follows the POST-NAT dst → peer B's physical egress
    // (reth0.50, ifindex 13) — the SAME NIC `wg_encap_frame` emits bytes for
    // (it reads `inner_dst_ip(&out)` on the DNAT'd `out`). Reverting the fold
    // (select from the pre-NAT frame dst) resolves peer A (12) → RED.
    assert_eq!(
        wg_transit_egress_physical_egress_ifindex(
            &decision,
            &state,
            &frame,
            meta.addr_family,
            meta.l3_offset, None),
        Some(peer_b_egress),
        "DNAT-across-peers: dispatch must follow the POST-NAT dst to peer B's \
         physical egress (reth0.50 ifindex 13), NOT the pre-NAT peer A (12)"
    );

    // And the full dispatch target (the XSK bind ifindex the TX dispatcher
    // looks up) is peer B's physical bind, not peer A's.
    let target = crate::afxdp::forward_request::resolve_forward_target_ifindex(
        &decision,
        &state,
        &frame,
        meta.addr_family,
        meta.l3_offset,
    );
    assert_eq!(
        target, bind_b,
        "dispatch must target peer B's physical bind ({bind_b})"
    );
    assert_ne!(
        target, bind_a,
        "dispatch must NOT target the pre-NAT peer A's physical bind ({bind_a})"
    );
}

/// #14117: a NAT64 forward (v6->v4) packet routed through WireGuard must be
/// DISPATCHED to the physical underlay of the peer selected by the TRANSLATED
/// IPv4 destination — the same peer `build_nat64_forwarded_frame` encapsulates
/// toward — not to the logical wgN ifindex or an unrelated default-route NIC.
/// Before the fix `wg_transit_egress_physical_egress_ifindex` returned `None`
/// for every NAT64 decision, so dispatch fell back to the pre-translation
/// resolution while the bytes were encapsulated for the translated peer.
#[test]
fn nat64_wg_dispatch_follows_translated_peer_14117() {
    let mut state = build_forwarding_state(&wg_two_peer_dnat_snapshot());
    state
        .wg_engines
        .insert(1, Arc::new(two_peer_config_engine()));
    // Peer B's underlay next hop must resolve a neighbor, exactly as the
    // encap builder requires; peer A's is installed by the sibling helper.
    state.neighbors.insert(
        (13, IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 50, 1))),
        crate::afxdp::types::NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x50],
        },
    );
    install_v4_peer_next_hop_neighbor(&mut state);

    let peer_a_egress = 12;
    let peer_b_egress = 13;
    let bind_a = state
        .egress
        .get(&peer_a_egress)
        .map(|e| e.bind_ifindex)
        .expect("peer A egress row present");
    let bind_b = state
        .egress
        .get(&peer_b_egress)
        .map(|e| e.bind_ifindex)
        .expect("peer B egress row present");
    assert_ne!(bind_a, bind_b, "peers must live on distinct physical NICs");

    // Pre-translation frame: an IPv6 packet whose synthetic NAT64 destination
    // embeds peer B's translated IPv4 destination (10.200.0.9, peer B's
    // AllowedIPs). The frame's own IPv6 destination must never select a peer.
    let frame = inner_v6_frame();
    let meta = inner_v6_meta();
    let peer_b_dst = std::net::Ipv4Addr::new(10, 200, 0, 9);
    let mut decision = wg_tunnel_decision(400, 1);
    // The stored resolution carries a mismatching default-route NIC, as a
    // transport table with an unrelated default would produce.
    decision.resolution.tx_ifindex = bind_a;
    decision.resolution.neighbor_mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    decision.resolution.src_mac = Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    decision.nat.nat64 = true;
    decision.nat.rewrite_src = Some(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)));
    decision.nat.rewrite_dst = Some(IpAddr::V4(peer_b_dst));

    assert_eq!(
        wg_transit_egress_physical_egress_ifindex(
            &decision,
            &state,
            &frame,
            meta.addr_family,
            meta.l3_offset, None),
        Some(peer_b_egress),
        "NAT64 dispatch must resolve the translated destination's peer-B \
         physical egress (reth0.50 ifindex 13), not the logical wgN fallback"
    );
    let target = crate::afxdp::forward_request::resolve_forward_target_ifindex(
        &decision,
        &state,
        &frame,
        meta.addr_family,
        meta.l3_offset,
    );
    assert_eq!(
        target, bind_b,
        "NAT64 dispatch must target peer B's physical bind ({bind_b})"
    );
    assert_ne!(
        target, bind_a,
        "NAT64 dispatch must NOT target the mismatching default-route NIC ({bind_a})"
    );
    assert_ne!(target, 400, "NAT64 dispatch must NOT target the logical wgN ifindex");

    // The encapsulated bytes agree: the same decision builds a frame whose
    // outer header is peer B's endpoint, sourced from peer B's underlay.
    let nat64_meta = ForwardPacketMeta {
        l3_offset: 14,
        l4_offset: 54,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        ..ForwardPacketMeta::default()
    };
    let mut nat64_frame = inner_v6_frame();
    let mut synthetic_dst = "64:ff9b::".parse::<std::net::Ipv6Addr>().unwrap().octets();
    synthetic_dst[12..].copy_from_slice(&peer_b_dst.octets());
    nat64_frame[38..54].copy_from_slice(&synthetic_dst);
    // The encapsulator needs an established session for peer B; install one
    // and assert on the outer identity it emits.
    let peer_b_ep: std::net::SocketAddr = "198.51.100.7:51820".parse().unwrap();
    state.wg_engines.insert(
        1,
        Arc::new(established_initiator_engine(peer_b_ep, "10.200.0.0/24")),
    );
    let built = crate::afxdp::frame::build_nat64_forwarded_frame(
        &nat64_frame,
        nat64_meta,
        &decision,
        None,
        false,
        &state, None)
    .expect("NAT64->WG encapsulation must build for the translated peer");
    // Peer B egresses reth0.50 (VLAN 50), so the outer carries its 802.1Q tag.
    let outer_l3 = if &built[12..14] == [0x81, 0x00] { 18 } else { 14 };
    assert_eq!(built[outer_l3] >> 4, 4, "encapsulated outer must be IPv4");
    assert_eq!(
        &built[0..6],
        &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x50],
        "encapsulated outer dst MAC must be peer B's underlay next hop — \
         the same underlay dispatch targets"
    );
    assert_eq!(
        &built[outer_l3 + 16..outer_l3 + 20],
        &[198, 51, 100, 7],
        "encapsulated outer destination must be peer B's endpoint"
    );
}

#[test]
fn nat64_wg_dispatch_reverse_keeps_logical_fallback_14117() {
    // The reverse (v4->v6) translated destination lives only in
    // Nat64ReverseInfo, which the dispatch helper does not receive. It must
    // keep the logical fallback rather than select a peer from the
    // pre-translation IPv4 destination (fail-closed, never mis-selected).
    let mut state = build_forwarding_state(&wg_two_peer_dnat_snapshot());
    state
        .wg_engines
        .insert(1, Arc::new(two_peer_config_engine()));
    let frame = inner_v4_frame();
    let meta = inner_v4_meta();
    let mut decision = wg_tunnel_decision(400, 1);
    decision.nat.nat64 = true;
    decision.nat.rewrite_dst = Some(IpAddr::V6("2001:db8::1".parse().unwrap()));
    assert_eq!(
        wg_transit_egress_physical_egress_ifindex(
            &decision,
            &state,
            &frame,
            meta.addr_family,
            meta.l3_offset, None),
        None,
        "reverse NAT64 must not guess a peer from the pre-translation destination"
    );

    // A forward NAT64 decision without a translated destination likewise
    // fails closed instead of LPM-ing the pre-translation IPv6 destination.
    let mut missing = decision;
    missing.nat.rewrite_dst = None;
    let v6frame = inner_v6_frame();
    let v6meta = inner_v6_meta();
    assert_eq!(
        wg_transit_egress_physical_egress_ifindex(
            &missing,
            &state,
            &v6frame,
            v6meta.addr_family,
            v6meta.l3_offset, None),
        None,
        "forward NAT64 without rewrite_dst must fail closed to the logical fallback"
    );
}

/// Minimal L2/IPv6/UDP inner frame with dst in `fd00:123::/64` so
/// `peer_for_dest` selects the v6-endpoint peer.
fn inner_v6_frame() -> Vec<u8> {
    let src_ip: std::net::Ipv6Addr = "fd00:61::50".parse().unwrap();
    let dst_ip: std::net::Ipv6Addr = "fd00:123::9".parse().unwrap();
    let payload = [0xabu8; 32];
    let payload_len = (8 + payload.len()) as u16; // UDP header + data
    let mut frame = Vec::new();
    // eth
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    frame.extend_from_slice(&[0x86, 0xdd]);
    // ipv6: version/tc/flow, payload len, next header (UDP), hop limit
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(PROTO_UDP);
    frame.push(64);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    // udp
    frame.extend_from_slice(&4000u16.to_be_bytes());
    frame.extend_from_slice(&5000u16.to_be_bytes());
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn inner_v6_meta() -> ForwardPacketMeta {
    ForwardPacketMeta {
        l3_offset: 14,
        l4_offset: 54,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        ..ForwardPacketMeta::default()
    }
}

#[test]
fn wg_encap_frame_sources_outer_from_physical_wan_primary_v6() {
    // Clone the shared fixture and extend it with an IPv6 WAN primary on
    // reth0.80 + a v6 route to a v6 peer endpoint, so the outer family is
    // IPv6 and the physical egress (ifindex 12) carries a v6 primary
    // (2001:559:8585:80::8) distinct from the logical wg0.0 v6 address.
    let mut snap = wg_outer_mtu_snapshot();
    // reth0.80 gets the WAN v6 primary; wg0.0 gets a tunnel v6 address.
    snap.interfaces[0].addresses.push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "2001:559:8585:80::8/64".to_string(), scope: 0, ..Default::default() });
    snap.interfaces[1].addresses.push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "fd00:dead::1/64".to_string(), scope: 0, ..Default::default() });
    // v6 route to the peer endpoint prefix, egressing reth0.80.
    snap.routes.push(crate::RouteSnapshot { reject: false, cluster_terminal: false, table: "inet6.0".to_string(),
    family: "inet6".to_string(),
    destination: "2001:db8:113::/48".to_string(),
    next_hop_weights: vec![],
    next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
    discard: false,
    next_table: String::new(),
    preference: 0,
    rule_priority: 0, mtu: 0, next_table_route: false });
    // The WG endpoint's transport table follows the v6 outer family.
    snap.tunnel_endpoints[0].outer_family = "inet6".to_string();
    snap.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
    snap.tunnel_endpoints[0].source = "2001:559:8585:80::8".to_string();
    snap.tunnel_endpoints[0].destination = "2001:db8:113::7".to_string();
    snap.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips = vec!["fd00:123::/64".to_string()];
    snap.tunnel_endpoints[0].wg_peers[0].wg_endpoint = "[2001:db8:113::7]:51820".to_string();

    let mut state = build_forwarding_state(&snap);
    install_v6_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "[2001:db8:113::7]:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "fd00:123::/64")));

    let decision = wg_encap_decision();
    let frame = inner_v6_frame();
    let out = wg_encap_frame(&frame, inner_v6_meta(), &decision, &state, None).map(|(frame, _)| frame)
        .expect("wg_encap_frame must build a v6 outer (established session, routed peer)");

    // #5292: the outer now carries reth0.80's VLAN 80 tag, so the layout is
    // eth(18, 802.1Q) + IPv6(40). The IPv6 source is at bytes 18+8 ..= 18+23,
    // i.e. out[26..42]. It must be the PHYSICAL WAN v6 primary. Reverting the
    // call-site lookup to the LOGICAL ifindex (400) would write the tunnel v6
    // address (fd00:dead::1) → red.
    assert_eq!(&out[12..14], &[0x81, 0x00], "outer must carry reth0.80's 802.1Q tag");
    assert_eq!(
        u16::from_be_bytes([out[14], out[15]]) & 0x0fff,
        80,
        "outer VLAN must be reth0.80's VID 80"
    );
    assert_eq!(&out[16..18], &[0x86, 0xdd], "outer ethertype IPv6");
    let expected: std::net::Ipv6Addr = "2001:559:8585:80::8".parse().unwrap();
    let tunnel_addr: std::net::Ipv6Addr = "fd00:dead::1".parse().unwrap();
    assert_eq!(
        &out[26..42],
        &expected.octets(),
        "outer IPv6 source must be the PHYSICAL WAN v6 primary, not the tunnel-logical address"
    );
    assert_ne!(&out[26..42], &tunnel_addr.octets());
    // Destination is the v6 peer endpoint.
    let dst: std::net::Ipv6Addr = "2001:db8:113::7".parse().unwrap();
    assert_eq!(&out[42..58], &dst.octets(), "outer v6 dst is the peer endpoint");
}

#[test]
fn wg_encap_in_place_matches_separate_buffer() {
    // #2792 correctness lock: the in-place encrypt (the WG record is
    // written DIRECTLY into the output frame's UDP payload slot, removing
    // the pre-#2792 intermediate `wg_record` Vec + copy) must produce a
    // frame whose WG record (a) sits at the exact UDP payload offset, (b)
    // is the exact pad-aware record length, and (c) decrypts back to the
    // ORIGINAL inner IP packet under the paired peer's transport. A revert
    // that wrote the encrypt to the wrong offset, mis-sized the buffer, or
    // truncated incorrectly fails the decap (auth/length) → red.
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    install_v4_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let (init_engine, resp_engine) = established_pair(peer_ep, "10.123.0.0/24");
    state.wg_engines.insert(1, Arc::new(init_engine));

    let decision = wg_encap_decision();
    let frame = inner_v4_frame();
    // The inner IP packet the encap path actually encrypts: strip L2,
    // trim to the IP total-length (mirrors wg_encap_frame's own slicing).
    let inner_l3 = 14usize;
    let inner_packet = &frame[inner_l3..];
    let inner_len =
        packet_trimmed_len(inner_packet, libc::AF_INET as u8).unwrap();
    let expected_inner = inner_packet[..inner_len].to_vec();

    let out = wg_encap_frame(&frame, inner_v4_meta(), &decision, &state, None).map(|(frame, _)| frame)
        .expect("wg_encap_frame must build (established session, routed peer)");

    // Outer framing: #5292 tags reth0.80's VLAN 80, so eth(18, 802.1Q) +
    // IPv4(20) + UDP(8) = 46-byte payload offset.
    let payload_start = 18 + 20 + 8;
    // The WG record is the remainder of the frame. Its length must be the
    // exact pad-aware record size (header + pad_to_16(inner) + tag).
    let expected_record_len =
        WG_DATA_HEADER_LEN + pad_to_16(expected_inner.len()) + POLY1305_TAG_LEN;
    let wg_record = &out[payload_start..];
    assert_eq!(
        wg_record.len(),
        expected_record_len,
        "in-place encrypt must leave exactly the pad-aware WG record at the UDP payload offset"
    );

    // Round-trip: the paired responder must decrypt the in-place-written
    // record back to the ORIGINAL inner IP packet. This proves the
    // ciphertext+tag landed at the correct offset and the framing is
    // byte-faithful to the pre-#2792 separate-buffer path.
    let mut recovered = vec![0u8; expected_record_len];
    let dec = resp_engine
        .try_decap(wg_record, &mut recovered)
        .expect("paired responder must authenticate the in-place WG record");
    assert_eq!(
        &recovered[..dec.len],
        &expected_inner[..],
        "decapped plaintext must equal the original inner IP packet (in-place encrypt is byte-faithful)"
    );

    // Outer total-length fields must agree with the truncated frame size
    // (the truncation math, not the max-sized scratch, drives the wire).
    // IPv4 total-length @ 18+2..18+4 (eth 18 incl. VLAN tag); UDP length @
    // 18+20+4..18+20+6.
    let ip_total = u16::from_be_bytes([out[20], out[21]]) as usize;
    assert_eq!(ip_total, 20 + 8 + expected_record_len, "IPv4 total length tracks the real record");
    let udp_len = u16::from_be_bytes([out[42], out[43]]) as usize;
    assert_eq!(udp_len, 8 + expected_record_len, "UDP length tracks the real record");
    assert_eq!(out.len(), payload_start + expected_record_len, "frame truncated to the real size");
}

#[test]
fn wg_mtu_guard_drops_oversize_inner() {
    // #16499 capped pad: budget v4/1500 = 1440, full budget encapps to
    // exactly 1500; 1441 exceeds the budget and is dropped.
    let mtu = 1500usize;
    assert_eq!(wg_inner_budget(mtu, false), 1440);
    assert_eq!(wg_encapped_size_with_outer_mtu(1440, false, mtu), mtu);
    assert!(1441 > wg_inner_budget(mtu, false), "1441 exceeds the 1440 budget");
    assert_eq!(wg_encapped_size_with_outer_mtu(1420, true, mtu), mtu);
}

#[test]
fn wg_encapped_size_capped_at_budget_16499() {
    assert_eq!(wg_encapped_size_with_outer_mtu(1420, true, 1500), 1500);
    assert_eq!(wg_encapped_size_with_outer_mtu(1432, false, 1492), 1492);
    assert_eq!(wg_encapped_size_with_outer_mtu(1390, false, 1450), 1450);
    assert_eq!(wg_encapped_size_with_outer_mtu(1370, true, 1450), 1450);
}

// === #2651: the WG IPv6 outer UDP checksum optimization. The
// production path swapped the scalar word-at-a-time `udp6_checksum`
// loop for the AVX2-backed `checksum16_ipv6` helper. These tests prove
// the swap is byte-identical on the wire and lock the output so a
// future regression in the optimized path is caught. ===

/// A small deterministic xorshift PRNG — no external `rand` dependency,
/// matching the multiply-hash style used by the `checksum.rs` tests.
/// Seeded for reproducibility; the parity property is exercised over a
/// wide, fixed sweep of sizes and contents.
struct Xorshift64(u64);
impl Xorshift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xff) as u8;
        }
    }
}

#[test]
fn udp6_checksum_matches_scalar_reference() {
    // Property: the optimized helper equals the independent scalar
    // one's-complement reference for EVERY input. Sweep lengths from 8
    // (a bare UDP header) through a jumbo payload, hitting every
    // odd/even boundary (odd-length tail handling) and many random
    // contents per length, across multiple distinct src/dst pairs.
    let mut rng = Xorshift64(0x2651_5151_a5a5_1234);
    let addr_pairs = [
        (
            std::net::Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200),
            std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0xdead, 0xbeef, 0, 1),
        ),
        (std::net::Ipv6Addr::UNSPECIFIED, std::net::Ipv6Addr::LOCALHOST),
        (
            std::net::Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
        ),
    ];
    // The udp slice MUST be at least 8 bytes (UDP header). Sweep every
    // length in [8, 1500] plus a few large sizes for carry stress.
    let mut lengths: Vec<usize> = (8..=1500).collect();
    lengths.extend_from_slice(&[2048, 4096, 9000, 65000]);
    for &len in &lengths {
        for &(src, dst) in &addr_pairs {
            let mut udp = vec![0u8; len];
            rng.fill(&mut udp);
            // Zero the checksum field (bytes 6..8) as the production
            // path does before summing.
            udp[6] = 0;
            udp[7] = 0;
            let reference = udp6_checksum_scalar_reference(src, dst, &udp);
            let optimized = udp6_checksum_optimized(src, dst, &udp);
            assert_eq!(
                optimized, reference,
                "len={len} src={src} dst={dst}: optimized UDPv6 checksum \
                 diverged from the scalar reference"
            );
            // RFC 768 / RFC 8200: the transmitted UDPv6 checksum is
            // MANDATORY and must never be 0x0000 on the wire.
            assert_ne!(
                optimized, 0,
                "UDPv6 checksum must never be transmitted as 0x0000"
            );
        }
    }
}

#[test]
fn udp6_checksum_canonicalizes_zero_sum_to_ffff() {
    // Construct a UDP datagram + pseudo-header whose one's-complement
    // sum is 0xFFFF, so the raw complement is 0x0000 and MUST be
    // emitted as 0xFFFF. The simplest construction: an all-zero
    // pseudo-header (UNSPECIFIED src/dst, next-header byte 0 via... no
    // — next-header is fixed to UDP). Instead drive a payload whose
    // sum cancels the pseudo-header contribution. We brute-force a
    // tiny 2-byte tail so the raw sum hits 0xFFFF.
    let src = std::net::Ipv6Addr::UNSPECIFIED;
    let dst = std::net::Ipv6Addr::UNSPECIFIED;
    // Minimal 8-byte UDP header, checksum field zeroed; the pseudo-
    // header contributes len(8) + next-header(17 = PROTO_UDP). We want
    // the total one's-complement sum == 0xFFFF (-> complement 0x0000).
    // src_port + dst_port + udp_len(8) + 0(csum) + pseudo(len 8 +
    // proto 17) — choose ports so the folded sum is exactly 0xFFFF.
    let mut udp = vec![0u8; 8];
    udp[4] = 0;
    udp[5] = 8; // UDP length field = 8
    // pseudo-header sum so far: 8 (payload-len-u32 low) + 17 (proto)
    //   + udp_len field 8 = 33. Need ports summing to 0xFFFF - 33.
    let want: u32 = 0xffff - 33;
    let p0 = (want >> 16) as u16; // 0 here
    let _ = p0;
    let src_port = (want & 0xffff) as u16;
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    // dst_port left 0.
    let reference = udp6_checksum_scalar_reference(src, dst, &udp);
    let optimized = udp6_checksum_optimized(src, dst, &udp);
    assert_eq!(
        reference, 0xffff,
        "fixture must drive the raw complement to 0x0000 (emitted as 0xFFFF)"
    );
    assert_eq!(
        optimized, 0xffff,
        "optimized path must canonicalize a 0x0000 raw checksum to 0xFFFF"
    );
}

#[test]
fn udp6_checksum_locked_value_for_known_frame() {
    // FAIL-ON-REVERT: lock the exact wire checksum for a fixed WG IPv6
    // outer UDP datagram. Any divergence in the optimized helper (e.g.
    // a perturbed pseudo-header layout or a dropped odd-tail byte)
    // flips this constant and the test goes red. The literal below is
    // the value computed by the byte-identical scalar reference for
    // this exact input.
    let src = std::net::Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x8);
    let dst = std::net::Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200);
    // A 13-byte UDP datagram (8-byte header + 5-byte payload) — ODD
    // total length, so the odd-tail path is exercised. src_port 51820
    // (WG default), dst_port 51820, length 13, checksum field zeroed,
    // payload 0xDE 0xAD 0xBE 0xEF 0x42.
    let mut udp = vec![0u8; 13];
    udp[0..2].copy_from_slice(&51820u16.to_be_bytes());
    udp[2..4].copy_from_slice(&51820u16.to_be_bytes());
    udp[4..6].copy_from_slice(&13u16.to_be_bytes());
    // bytes 6..8 = checksum = 0
    udp[8..13].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x42]);
    let reference = udp6_checksum_scalar_reference(src, dst, &udp);
    let optimized = udp6_checksum_optimized(src, dst, &udp);
    // The two must agree (cross-check), and both must equal the locked
    // literal. If a future edit perturbs the optimized impl, optimized
    // != reference fails first; if both drift together (impossible for
    // a one's-complement sum), the literal lock catches it.
    assert_eq!(optimized, reference, "optimized must match the scalar reference");
    assert_eq!(
        optimized, LOCKED_WG_UDP6_CHECKSUM,
        "the WG IPv6 outer UDP checksum for the fixed known frame changed — \
         a regression in the optimized checksum path"
    );
}

/// Locked wire checksum for the `udp6_checksum_locked_value_for_known_frame`
/// fixture. Derived from the byte-identical scalar one's-complement
/// reference; a change here means the on-wire checksum changed.
const LOCKED_WG_UDP6_CHECKSUM: u16 = 0x3296;

// === #6345: the `tx_ifindex > 0` dispatch branch must ALSO follow the selected
// peer's physical egress. #6308 fixed only the `tx_ifindex == 0` branch, so a
// WG transit-egress flow whose transport table DOES carry a default route kept
// dispatching to the DEFAULT-route parent while `wg_encap_frame` built the
// outer L2/VLAN/src against the SELECTED PEER's more-specific route (#6306).
// With one underlay both are the same NIC; with several the frame went out one
// NIC carrying another segment's source MAC and VLAN. ===

#[test]
fn wg_transit_egress_dispatch_follows_peer_route_over_tx_ifindex_6345() {
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));

    let frame = inner_v4_frame(); // dst 10.123.0.9 ∈ AllowedIPs 10.123.0.0/24
    let meta = inner_v4_meta();

    // The peer's physical egress: reth0.80 (ifindex 12) → its parent NIC.
    let peer_bind = state
        .egress
        .get(&12)
        .map(|e| e.bind_ifindex)
        .expect("reth0.80 egress row present");

    // The multi-underlay shape: the WG transport table also has a DEFAULT route,
    // and it resolves to a DIFFERENT physical NIC than the peer's specific
    // route. That is exactly what the stored resolution carries as
    // `tx_ifindex > 0`.
    const OTHER_UNDERLAY_BIND: i32 = 77;
    assert_ne!(
        peer_bind, OTHER_UNDERLAY_BIND,
        "premise: the two underlays must be distinguishable"
    );
    let mut decision = wg_tunnel_decision(400, 1);
    decision.resolution.tx_ifindex = OTHER_UNDERLAY_BIND;

    let target = crate::afxdp::forward_request::resolve_forward_target_ifindex(
        &decision,
        &state,
        &frame,
        meta.addr_family,
        meta.l3_offset,
    );
    assert_eq!(
        target, peer_bind,
        "dispatch must target the SELECTED PEER's physical egress ({peer_bind}) —          the same NIC wg_encap_frame builds the outer L2/VLAN/src against"
    );
    assert_ne!(
        target, OTHER_UNDERLAY_BIND,
        "dispatch followed the DEFAULT-route parent ({OTHER_UNDERLAY_BIND}) while the          frame bytes carry the peer route's egress — the frame leaves one NIC          carrying another segment's source MAC and VLAN (#6345)"
    );
}

#[test]
fn non_wg_forward_keeps_the_tx_ifindex_fast_path_6345() {
    // Anti-over-reject: #6345 must not change a plain (non-tunnel) forward. The
    // resolver's first act is `tunnel_endpoint_id == 0 -> None`, so such a flow
    // still takes `tx_ifindex` verbatim — asserting this pins the fast path a
    // future refactor could quietly route through the peer resolution.
    let state = build_forwarding_state(&wg_outer_mtu_snapshot());
    let frame = inner_v4_frame();
    let meta = inner_v4_meta();

    let mut decision = wg_tunnel_decision(400, 1);
    decision.resolution.tunnel_endpoint_id = 0; // a plain forward
    decision.resolution.tx_ifindex = 77;

    assert_eq!(
        crate::afxdp::forward_request::resolve_forward_target_ifindex(
            &decision,
            &state,
            &frame,
            meta.addr_family,
            meta.l3_offset,
        ),
        77,
        "a non-tunnel forward must take tx_ifindex verbatim"
    );
}

// === #7167: the tunnel-kind DISPATCHER's WireGuard arm ===

/// FAIL-ON-REVERT for the WIRING, not the builder.
///
/// Every other WireGuard encap cell in this file calls `wg_encap_frame`
/// DIRECTLY. None of them drives `build_forwarded_frame_from_frame`, so none
/// of them can see the `match kind { Some(TunnelKind::WireGuard) => ... }` arm
/// in `frame/mod.rs` that actually reaches it. Deleting that arm leaves this
/// file's other 20+ WG cells green while every WireGuard packet on the box
/// falls to the #2327 fail-closed `None` and is silently dropped. Native GRE
/// has had `build_forwarded_frame_from_frame_encapsulates_native_gre` guarding
/// its arm of the same `match` since #2327; WireGuard had no counterpart.
///
/// This matters beyond the missing cell. #7167's adjudication rests on the
/// fact that WireGuard ENCAPSULATION already runs inside the AF_XDP worker,
/// post-adjudication, while DECAPSULATION runs in the control thread with no
/// adjudication at all — the asymmetry IS the defect, and the reason the fix
/// is "move decap to the side that already does encap" rather than "build a
/// bounded cross-thread packet handoff". If this arm were ever removed or
/// re-pointed, that argument would rot silently, exactly the way this issue's
/// other premises did (`docs/research/7167-tunnel-ingress/adjudication.md`).
///
/// Asserted STRUCTURALLY rather than by comparing against `wg_encap_frame`'s
/// own output: WireGuard encap is not deterministic (each call consumes a
/// fresh nonce counter and produces different ciphertext), so a byte-equality
/// pairing would fail for a reason that has nothing to do with the wiring.
/// The properties below are ones ONLY a WireGuard encapsulation has — the
/// sibling GRE arm of the same `match` emits IP protocol 47 with no UDP
/// header and no type-4 record, so re-pointing the arm reds here too.
#[test]
fn build_forwarded_frame_from_frame_encapsulates_wireguard_7167() {
    let (state, decision, frame) = wireguard_builder_fixture();

    let built = crate::afxdp::frame::build_forwarded_frame_from_frame(
        &frame,
        inner_v4_meta(),
        &decision,
        &state,
        false,
        None, None).map(|(frame, _)| frame)
    .expect(
        "the tunnel-kind dispatcher must route TunnelKind::WireGuard to wg_encap_frame; \
         `None` here means the arm was deleted and every WG packet now fail-closed drops",
    );

    // Outer L2: reth0.80's 802.1Q tag, so the IPv4 header starts at 18.
    assert_eq!(
        &built[12..14],
        &[0x81, 0x00],
        "outer must carry the physical egress 802.1Q tag"
    );
    assert_eq!(&built[16..18], &[0x08, 0x00], "outer ethertype must be IPv4");

    // Outer L3: UDP to the peer endpoint. The GRE arm of the same `match`
    // would write PROTO_GRE (47) here and no UDP header at all.
    assert_eq!(built[18] >> 4, 4, "outer must be IPv4");
    assert_eq!(
        built[18 + 9],
        PROTO_UDP,
        "WireGuard's outer transport is UDP — PROTO_GRE here means the \
         dispatcher arm was re-pointed at the GRE builder"
    );
    assert_eq!(
        &built[34..38],
        &[203, 0, 113, 7],
        "outer destination must be the WG peer endpoint"
    );

    // Outer L4: the peer's listen port, then the WireGuard type-4
    // transport-data record (type=4, 3 reserved zero bytes).
    assert_eq!(
        u16::from_be_bytes([built[40], built[41]]),
        51820,
        "outer UDP destination port must be the peer's WG endpoint port"
    );
    assert_eq!(
        &built[46..50],
        &[0x04, 0x00, 0x00, 0x00],
        "the UDP payload must open with the WireGuard type-4 transport-data \
         header — this is what distinguishes a real WG encapsulation from any \
         other builder the dispatcher could have selected"
    );
}

fn wireguard_builder_fixture() -> (ForwardingState, SessionDecision, Vec<u8>) {
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    install_v4_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));
    (state, wg_encap_decision(), inner_v4_frame())
}

// #19008: ephemeral inner-frame scratch + pool-backed WireGuard output +
// inline SmallVec WG commit staging eliminate all per-frame heap allocations
// on the warmed live path.
#[test]
fn wireguard_live_forwarded_builder_has_no_allocations_17272() {
    let mut forwarding = build_forwarding_state(&wg_outer_mtu_snapshot());
    install_v4_peer_next_hop_neighbor(&mut forwarding);
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    forwarding.wg_engines.insert(
        1,
        Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")),
    );
    let ha_state = crate::afxdp::tests_support::txn_ha_state();
    let mut bindings = vec![
        crate::afxdp::BindingWorker::new_for_mirror_test(0, 0, 24, 0),
        crate::afxdp::BindingWorker::new_for_mirror_test(1, 0, 6, 0),
    ];
    bindings[0].interface = std::sync::Arc::<str>::from("reth1.0");
    bindings[1].interface = std::sync::Arc::<str>::from("reth0");
    let mut harness =
        crate::afxdp::tests_support::LiveTunnelAllocHarness::new(&bindings);
    harness.seed_static_neighbors(&forwarding);

    // The pending request is a real Live descriptor view into ingress UMEM;
    // only the production TX enqueue/build/encapsulation is measured.
    let source = std::net::Ipv4Addr::new(10, 0, 61, 50);
    let destination = std::net::Ipv4Addr::new(10, 123, 0, 9);
    let mut frame = inner_v4_frame();
    frame[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x01, 0x00, 0x01]);
    let mut packet_meta =
        crate::afxdp::tests_support::txn_meta_v4(24, 0, frame.len() as u16);
    packet_meta.protocol = PROTO_UDP;
    packet_meta.payload_offset = 42;
    packet_meta.flow_src_addr[..4].copy_from_slice(&source.octets());
    packet_meta.flow_dst_addr[..4].copy_from_slice(&destination.octets());
    packet_meta.flow_src_port = 4000;
    packet_meta.flow_dst_port = 5000;

    let mut decision = wg_encap_decision();
    assert_eq!(
        decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(decision.resolution.egress_ifindex, 400);
    assert_eq!(decision.resolution.tunnel_endpoint_id, 1);
    decision.resolution.tx_ifindex = 6;
    decision.resolution.tx_vlan_id = 80;

    let mut sessions = SessionTable::new();
    let warm_request = crate::afxdp::tests_support::LiveTunnelAllocHarness::live_request(
        &mut bindings,
        0,
        &frame,
        packet_meta,
        decision,
        6,
        1,
    );
    let warm = harness.warm_live_request_and_enqueue(
        &mut bindings,
        0,
        &mut sessions,
        &forwarding,
        &ha_state,
        warm_request,
    );
    assert_wireguard_live_egress(
        warm.egress
            .as_deref()
            .expect("warm Live request must emit WireGuard"),
    );
    assert_eq!(warm.dbg.enqueue_ok, 1, "warm WG forward must be enqueued");
    assert_eq!(warm.batch.forward_build_failures, 0);
    assert_eq!(warm.batch.no_egress_binding_drops, 0);

    let measured_request = crate::afxdp::tests_support::LiveTunnelAllocHarness::live_request(
        &mut bindings,
        0,
        &frame,
        packet_meta,
        decision,
        6,
        1,
    );
    let (measured, allocations) = harness.measure_live_request_enqueue(
        &mut bindings,
        0,
        &mut sessions,
        &forwarding,
        &ha_state,
        measured_request,
    );
    let egress = measured
        .egress
        .as_deref()
        .expect("measured Live request must emit WireGuard");
    assert_wireguard_live_egress(egress);
    assert_eq!(measured.dbg.enqueue_ok, 1, "measured WG forward must be enqueued");
    assert_eq!(measured.batch.forward_build_failures, 0, "WG builder must not fail");
    assert_eq!(measured.batch.no_egress_binding_drops, 0, "WG egress binding must exist");
    assert_eq!(measured.dbg.build_fail, 0, "WG builder debug failure counter");
    assert_eq!(measured.dbg.no_egress_binding, 0, "WG egress debug drop counter");
    assert_eq!(
        allocations, 0,
        "#17272: warmed live WireGuard forwarding enqueue/build/encapsulation must not allocate"
    );
}

fn assert_wireguard_live_egress(built: &[u8]) {
    assert_eq!(&built[12..14], &[0x81, 0x00], "outer egress must be VLAN tagged");
    assert_eq!(
        u16::from_be_bytes([built[14], built[15]]) & 0x0fff,
        80,
        "outer egress VLAN must be 80"
    );
    assert_eq!(&built[16..18], &[0x08, 0x00], "WireGuard outer must be IPv4");
    assert_eq!(built[18] >> 4, 4, "outer network header must be IPv4");
    assert_eq!(built[18 + 9], PROTO_UDP, "WireGuard outer transport must be UDP");
    assert_eq!(&built[34..38], &[203, 0, 113, 7], "outer dst must be the WG peer");
    assert_eq!(
        u16::from_be_bytes([built[40], built[41]]),
        51820,
        "outer UDP destination must be the WG peer port"
    );
    assert_eq!(
        &built[46..50],
        &[0x04, 0x00, 0x00, 0x00],
        "UDP payload must contain a WireGuard type-4 transport-data header"
    );
}

// === #16711: underlay PTB learning (per-peer outer PMTU soft state) ===

/// The v6 WG fixture from `wg_encap_frame_sources_outer_from_physical_wan_primary_v6`,
/// plus the local outer source in `local_v6` so a PTB addressed to it is ours.
fn pmtu_v6_state() -> (ForwardingState, std::net::SocketAddr, Vec<u8>) {
    pmtu_v6_state_with_route_mtu(0)
}

fn pmtu_v6_state_with_route_mtu(
    route_mtu: i32,
) -> (ForwardingState, std::net::SocketAddr, Vec<u8>) {
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0].addresses.push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "2001:559:8585:80::8/64".to_string(), scope: 0, ..Default::default() });
    snap.interfaces[1].addresses.push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "fd00:dead::1/64".to_string(), scope: 0, ..Default::default() });
    snap.routes.push(crate::RouteSnapshot { reject: false, cluster_terminal: false, table: "inet6.0".to_string(),
    family: "inet6".to_string(),
    destination: "2001:db8:113::/48".to_string(),
    next_hop_weights: vec![],
    next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
    discard: false,
    next_table: String::new(),
    preference: 0,
    rule_priority: 0, mtu: route_mtu, next_table_route: false });
    snap.tunnel_endpoints[0].outer_family = "inet6".to_string();
    snap.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
    snap.tunnel_endpoints[0].source = "2001:559:8585:80::8".to_string();
    snap.tunnel_endpoints[0].destination = "2001:db8:113::7".to_string();
    snap.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips = vec!["fd00:123::/64".to_string()];
    snap.tunnel_endpoints[0].wg_peers[0].wg_endpoint = "[2001:db8:113::7]:51820".to_string();
    let mut state = build_forwarding_state(&snap);
    install_v6_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "[2001:db8:113::7]:51820".parse().unwrap();
    state.wg_engines.insert(1, Arc::new(established_initiator_engine(peer_ep, "fd00:123::/64")));
    (state, peer_ep, inner_v6_frame())
}

/// Build an ICMPv6 Packet-Too-Big frame (eth + v6 + icmpv6) quoting a
/// WG outer from `outer_src` to `peer_ep` with UDP ports src/dst, a
/// quoted IPv6 length strictly larger than `mtu` (RFC 4443 §3.2), and
/// a valid ICMPv6 checksum.
fn ptb_v6_frame(
    outer_src: &str,
    peer_ep: std::net::SocketAddr,
    mtu: u32,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    let src: std::net::Ipv6Addr = outer_src.parse().unwrap();
    let dst = match peer_ep.ip() {
        IpAddr::V6(v6) => v6,
        _ => panic!("v6 peer"),
    };
    let quoted_payload_len =
        ((mtu as usize).saturating_add(1).saturating_sub(40).max(40)).min(u16::MAX as usize) as u16;
    let mut quote = Vec::new();
    quote.extend_from_slice(&[0x60, 0, 0, 0]);
    quote.extend_from_slice(&quoted_payload_len.to_be_bytes());
    quote.extend_from_slice(&[PROTO_UDP, 64]);
    quote.extend_from_slice(&src.octets());
    quote.extend_from_slice(&dst.octets());
    quote.extend_from_slice(&src_port.to_be_bytes());
    quote.extend_from_slice(&dst_port.to_be_bytes());
    quote.extend_from_slice(&quoted_payload_len.to_be_bytes());
    quote.extend_from_slice(&[0u8; 34]);
    let router: std::net::Ipv6Addr = "2001:559:8585:80::1".parse().unwrap();
    let mut f = Vec::new();
    f.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    f.extend_from_slice(&[0x86, 0xdd]);
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&((8 + quote.len()) as u16).to_be_bytes());
    f.push(PROTO_ICMPV6);
    f.push(64);
    f.extend_from_slice(&router.octets());
    f.extend_from_slice(&src.octets());
    let icmp_start = f.len();
    f.push(2);
    f.push(0);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&mtu.to_be_bytes());
    f.extend_from_slice(&quote);
    let csum =
        crate::afxdp::frame::checksum::checksum16_ipv6(router, src, PROTO_ICMPV6, &f[icmp_start..]);
    f[icmp_start + 2..icmp_start + 4].copy_from_slice(&csum.to_be_bytes());
    f
}

fn pmtu_v4_state() -> (ForwardingState, std::net::SocketAddr) {
    let snap = wg_outer_mtu_snapshot();
    let mut state = build_forwarding_state(&snap);
    install_v4_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state.wg_engines.insert(
        1,
        Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")),
    );
    (state, peer_ep)
}

fn ptb_v4_frame_with_quote(
    outer_src: &str,
    peer_ep: std::net::SocketAddr,
    mtu: u16,
    src_port: u16,
    dst_port: u16,
    quoted_df: bool,
    quoted_total_len: u16,
) -> Vec<u8> {
    let src: std::net::Ipv4Addr = outer_src.parse().unwrap();
    let dst = match peer_ep.ip() {
        IpAddr::V4(v4) => v4,
        _ => panic!("v4 peer"),
    };
    let flags_frag: [u8; 2] = if quoted_df { [0x40, 0x00] } else { [0, 0] };
    let mut quote = vec![0x45, 0];
    quote.extend_from_slice(&quoted_total_len.to_be_bytes());
    quote.extend_from_slice(&[0, 0, flags_frag[0], flags_frag[1], 64, PROTO_UDP, 0, 0]);
    quote.extend_from_slice(&src.octets());
    quote.extend_from_slice(&dst.octets());
    let qsum = crate::afxdp::frame::checksum::checksum16(&quote[..20]);
    quote[10..12].copy_from_slice(&qsum.to_be_bytes());
    quote.extend_from_slice(&src_port.to_be_bytes());
    quote.extend_from_slice(&dst_port.to_be_bytes());
    quote.extend_from_slice(&(quoted_total_len.saturating_sub(20)).to_be_bytes());
    quote.extend_from_slice(&[0u8; 2]);

    let router: std::net::Ipv4Addr = "172.16.80.1".parse().unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x08, 0x00]);
    let ip_start = frame.len();
    frame.extend_from_slice(&[0x45, 0]);
    frame.extend_from_slice(&((20 + 8 + quote.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 64, PROTO_ICMP, 0, 0]);
    frame.extend_from_slice(&router.octets());
    frame.extend_from_slice(&src.octets());
    let ip_sum = crate::afxdp::frame::checksum::checksum16(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_sum.to_be_bytes());
    let icmp_start = frame.len();
    frame.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
    frame.extend_from_slice(&mtu.to_be_bytes());
    frame.extend_from_slice(&quote);
    let icmp_sum = crate::afxdp::frame::checksum::checksum16(&frame[icmp_start..]);
    frame[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_sum.to_be_bytes());
    frame
}

fn ptb_v4_frame(
    outer_src: &str,
    peer_ep: std::net::SocketAddr,
    mtu: u16,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    ptb_v4_frame_with_quote(outer_src, peer_ep, mtu, src_port, dst_port, false, 1500)
}

/// Inner v4 frame with a UDP payload of `total_inner_len` L3 bytes.
fn inner_v4_frame_sized(total_inner_len: usize) -> Vec<u8> {
    let src_ip = std::net::Ipv4Addr::new(10, 0, 61, 50);
    let dst_ip = std::net::Ipv4Addr::new(10, 123, 0, 9);
    assert!(total_inner_len >= 28);
    let total_len = total_inner_len as u16;
    let udp_len = (total_inner_len - 20) as u16;
    let data_len = total_inner_len - 28;
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&[
        0x45,
        0x00,
        (total_len >> 8) as u8,
        total_len as u8,
        0x00,
        0x01,
        0x40,
        0x00,
        64,
        PROTO_UDP,
        0x00,
        0x00,
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(&4000u16.to_be_bytes());
    frame.extend_from_slice(&5000u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&vec![0xabu8; data_len]);
    let ip_sum = crate::afxdp::frame::checksum::checksum16(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_sum.to_be_bytes());
    frame
}

/// Inner v6 frame with a UDP payload of `total_inner_len` L3 bytes.
fn inner_v6_frame_sized(total_inner_len: usize) -> Vec<u8> {
    let src_ip: std::net::Ipv6Addr = "fd00:61::50".parse().unwrap();
    let dst_ip: std::net::Ipv6Addr = "fd00:123::9".parse().unwrap();
    assert!(total_inner_len >= 48);
    let payload_len = (total_inner_len - 40) as u16;
    let data_len = total_inner_len - 40 - 8;
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    frame.extend_from_slice(&[0x86, 0xdd]);
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(PROTO_UDP);
    frame.push(64);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(&4000u16.to_be_bytes());
    frame.extend_from_slice(&5000u16.to_be_bytes());
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&vec![0xabu8; data_len]);
    frame
}

#[test]
fn wg_pmtu_ptb_learns_and_caps_encap_16711() {
    let (state, peer_ep, _small) = pmtu_v6_state();
    let decision = wg_encap_decision();
    // Pre-PTB: a 1320-byte inner fits the 1500 local MTU (outer 1400).
    let inner = inner_v6_frame_sized(1320);
    assert!(
        wg_encap_frame(&inner, inner_v6_meta(), &decision, &state, None)
            .map(|(frame, _)| frame)
            .is_some(),
        "pre-PTB 1320 inner must encap at local 1500"
    );
    // Valid PTB(1400) quoting the live peer outer (src port = listen 51820).
    let ptb = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &ptb, 14, 12, monotonic_nanos()),
        WgPtbOutcome::Learned
    );
    // Post-PTB: post_transform inner MTU advertises wg_inner_mtu(v6,1400)=1320.
    let inner_mtu = crate::afxdp::icmp_ptb::post_transform_inner_mtu(
        &decision,
        &state,
        false,
        libc::AF_INET6 as u8,
        0,
        Some("fd00:123::9".parse().unwrap()),
        None,
    );
    assert_eq!(
        inner_mtu,
        crate::afxdp::wg::mss::wg_inner_mtu(libc::AF_INET6, 1400)
    );
    assert_eq!(inner_mtu, 1320);
    // Next 1321-byte inner now exceeds the learned budget (encap guard drops).
    // (1320 exactly fits: outer = 1320+80 = 1400.)
    assert!(
        wg_encap_frame(&inner, inner_v6_meta(), &decision, &state, None)
            .map(|(frame, _)| frame)
            .is_some(),
        "1320 inner must still encap after PTB(1400) (outer exactly 1400)"
    );
    let big = inner_v6_frame_sized(1321);
    assert!(
        wg_encap_frame(&big, inner_v6_meta(), &decision, &state, None)
            .map(|(frame, _)| frame)
            .is_none(),
        "1321 inner must drop after PTB(1400): outer 1401 > learned 1400"
    );
}
/// #17775: a host-bound PTB received by RX polling must learn the live
/// WireGuard peer's PMTU, and the next forwarded inner must use that budget.
///
/// Fail-on-revert: removing the `consume_wg_outer_ptb` call from the poll
/// hook leaves the PMTU unknown; the 1321-byte inner still encapsulates and
/// the post-transform MTU remains at the physical-link budget.
#[test]
fn wg_ptb_learning_through_rx_poll_affects_forwarded_mtu_17775() {
    use crate::afxdp::tests_support::{txn_ha_state, txn_run_descriptor_at};

    let (state, peer_ep, _small) = pmtu_v6_state();
    let decision = wg_encap_decision();
    let engine = state.wg_engines.get(&1).unwrap();
    let peer_pubkey = engine.peer_endpoints()[0].0;

    let mtu_before = crate::afxdp::icmp_ptb::post_transform_inner_mtu(
        &decision,
        &state,
        false,
        libc::AF_INET6 as u8,
        0,
        Some("fd00:123::9".parse().unwrap()),
        None,
    );
    assert_eq!(
        mtu_before, 1420,
        "control: before a PTB, the 1500-byte underlay permits a 1420-byte inner"
    );
    assert_eq!(engine.peer_pmtu(&peer_pubkey, monotonic_nanos()), None);

    // Model the actual VLAN-80 RX frame on reth0.80. Metadata offsets, L3
    // flow addresses (matching the real XDP shim), and packet length track
    // the on-wire 802.1Q header.
    let router: std::net::Ipv6Addr = "2001:559:8585:80::1".parse().unwrap();
    let local_outer: std::net::Ipv6Addr = "2001:559:8585:80::8".parse().unwrap();
    let mut ptb = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
    ptb.splice(12..12, [0x81, 0x00, 0x00, 0x50]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 12,
        ingress_vlan_id: 80,
        ingress_vlan_present: 1,
        l3_offset: 18,
        l4_offset: 58,
        payload_offset: 66,
        pkt_len: ptb.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        flow_src_addr: router.octets(),
        flow_dst_addr: local_outer.octets(),
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();
    let (batch, dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &state,
        &txn_ha_state(),
        &ptb,
        meta,
        monotonic_nanos(),
    );
    assert_eq!(dbg.rx, 1, "the PTB must traverse the native RX poll path");
    assert_eq!(batch.metadata_packets, 1);
    assert_eq!(
        engine.peer_pmtu(&peer_pubkey, monotonic_nanos()),
        Some(1400),
        "#17775: valid received PTB must learn 1400 through the poll hook"
    );

    let mtu_after = crate::afxdp::icmp_ptb::post_transform_inner_mtu(
        &decision,
        &state,
        false,
        libc::AF_INET6 as u8,
        0,
        Some("fd00:123::9".parse().unwrap()),
        None,
    );
    assert_eq!(
        mtu_after, 1320,
        "subsequent forwarded packets must use wg_inner_mtu(v6, learned 1400)"
    );

    // The forwarded packet's WG encap MTU guard admits exactly the learned
    // inner budget and rejects the first byte beyond it.
    let fits = inner_v6_frame_sized(mtu_after);
    assert!(
        wg_encap_frame(&fits, inner_v6_meta(), &decision, &state, None).is_some(),
        "the 1320-byte inner at the learned PMTU must be forwarded"
    );
    let exceeds = inner_v6_frame_sized(mtu_after + 1);
    assert!(
        wg_encap_frame(&exceeds, inner_v6_meta(), &decision, &state, None).is_none(),
        "the 1321-byte inner must be rejected by the learned 1400-byte outer budget"
    );
}

#[test]
fn wg_pmtu_forged_ptb_ignored_16711() {
    let (state, peer_ep, _s) = pmtu_v6_state();
    let now_ns = monotonic_nanos();
    // Wrong dst port (not the peer endpoint port).
    let bad_port = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1300, 51820, 9999);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &bad_port, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );
    // Wrong src port (not wg_listen_port).
    let bad_src = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1300, 1234, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &bad_src, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );
    // Quoted dst is not any live peer endpoint.
    let other: std::net::SocketAddr = "[2001:db8:999::7]:51820".parse().unwrap();
    let bad_dst = ptb_v6_frame("2001:559:8585:80::8", other, 1300, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &bad_dst, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );
    // A larger PTB must never raise a learned smaller value or bump pmtu_learned.
    let good = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &good, 14, 12, now_ns),
        WgPtbOutcome::Learned
    );
    let bigger = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1500, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &bigger, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );
    let engine = state.wg_engines.get(&1).unwrap();
    let pk = engine.peer_endpoints()[0].0;
    assert_eq!(
        engine
            .counters()
            .pmtu_learned
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "repeat/larger PTB must not inflate pmtu_learned"
    );
    assert_eq!(
        engine.peer_pmtu(&pk, now_ns),
        Some(1400),
        "larger forged/repeat PTB must not raise the learned 1400"
    );
}

#[test]
fn wg_pmtu_floor_and_aging_16711() {
    // Pure store rules: sub-floor v6 PTB clamps to 1280; aged entry expires.
    assert_eq!(crate::afxdp::wg::pmtu::wg_pmtu_floor(true), 1280);
    assert_eq!(
        crate::afxdp::wg::pmtu::pmtu_after_offer(None, 1000, true, 1500),
        Some(1280)
    );
    assert_eq!(
        crate::afxdp::wg::pmtu::pmtu_after_offer(Some(1400), 1500, true, 1500),
        None
    );
    let t0 = 1_000_000u64;
    assert_eq!(
        crate::afxdp::wg::pmtu::effective_pmtu(1400, t0, t0 + 1000),
        Some(1400)
    );
    assert_eq!(
        crate::afxdp::wg::pmtu::effective_pmtu(
            1400,
            t0,
            t0 + crate::afxdp::wg::pmtu::WG_PMTU_AGE_NS + 1
        ),
        None
    );
}

#[test]
fn wg_pmtu_ceiling_clamps_offer_and_preserves_floor_shrink_17747() {
    use crate::afxdp::wg::pmtu::{WG_PMTU_FLOOR_V4, pmtu_after_offer as offer};
    assert_eq!(offer(None, 9000, true, 1500), Some(1500));
    assert_eq!(offer(None, 1400, true, 1500), Some(1400));
    // The family floor still wins if the local MTU is smaller than it.
    assert_eq!(offer(None, 9000, true, 1000), Some(1280));
    // The capped result remains shrink-only against a fresh stored value.
    assert_eq!(offer(Some(1400), 9000, true, 1500), None);
    assert_eq!(offer(Some(1500), 1400, true, 1500), Some(1400));
    // Unknown local MTU keeps the previous unbounded offer behavior.
    assert_eq!(offer(None, 9000, true, 0), Some(9000));
    // #17747 / #19234: IPv4 honors the local ceiling and usable floor (636 =
    // WG_OVERHEAD_V4 + 576), while rejecting sub-floor offers instead of
    // clamping them to an unusable 68B outer MTU.
    assert_eq!(offer(None, 9000, false, 1500), Some(1500));
    assert_eq!(offer(None, 9000, false, 500), Some(WG_PMTU_FLOOR_V4));
    assert_eq!(
        offer(None, WG_PMTU_FLOOR_V4, false, 1500),
        Some(WG_PMTU_FLOOR_V4)
    );
    assert_eq!(offer(None, 68, false, 1500), None);
    assert_eq!(offer(None, 10, false, 1500), None);
}

#[test]
fn wg_pmtu_ptb_clamps_to_local_egress_budget_17747() {
    let (state, peer_ep, _s) = pmtu_v6_state();
    let engine = state.wg_engines.get(&1).unwrap();
    let pk = engine.peer_endpoints()[0].0;
    let now_ns = monotonic_nanos();
    // Valid first PTB advertising 9000 on a 1500 local egress: the store
    // must carry the local budget, not the unbound advertised value.
    let ptb = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 9000, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &ptb, 14, 12, now_ns),
        WgPtbOutcome::Learned
    );
    assert_eq!(
        engine.peer_pmtu(&pk, now_ns),
        Some(1500),
        "oversized validated PTB must be clamped to the 1500 local egress budget"
    );
    // Control: a normal 1400 PTB on a fresh peer still learns 1400.
    let (state2, peer_ep2, _s2) = pmtu_v6_state();
    let engine2 = state2.wg_engines.get(&1).unwrap();
    let pk2 = engine2.peer_endpoints()[0].0;
    let ptb2 = ptb_v6_frame("2001:559:8585:80::8", peer_ep2, 1400, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state2, None, &ptb2, 14, 12, now_ns),
        WgPtbOutcome::Learned
    );
    assert_eq!(engine2.peer_pmtu(&pk2, now_ns), Some(1400));
    // Control: a forged quote advertising 9000 is still ignored.
    let (state3, peer_ep3, _s3) = pmtu_v6_state();
    let engine3 = state3.wg_engines.get(&1).unwrap();
    let pk3 = engine3.peer_endpoints()[0].0;
    let forged = ptb_v6_frame("2001:559:8585:80::8", peer_ep3, 9000, 51820, 9999);
    assert_eq!(
        consume_wg_outer_ptb(&state3, None, &forged, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );
    assert_eq!(engine3.peer_pmtu(&pk3, now_ns), None);
}

#[test]
fn wg_pmtu_v4_ptb_clamps_to_local_egress_budget_17747() {
    let (state, peer_ep) = pmtu_v4_state();
    let engine = state.wg_engines.get(&1).unwrap();
    let pk = engine.peer_endpoints()[0].0;
    let now_ns = monotonic_nanos();
    // #19234: ICMPv4 Frag-Needed is ignored on the wire while dataplane WG
    // IPv4 outers are DF-clear.
    let ptb = ptb_v4_frame("172.16.80.8", peer_ep, 9000, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &ptb, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );
    assert_eq!(engine.peer_pmtu(&pk, now_ns), None);
    // #17747 ceiling still holds at the peer PMTU store boundary.
    assert!(engine.note_peer_pmtu(&pk, 9000, false, 1500, now_ns));
    assert_eq!(
        engine.peer_pmtu(&pk, now_ns),
        Some(1500),
        "IPv4 oversized offer must still be clamped to the 1500 local egress budget"
    );
}

#[test]
fn wg_pmtu_ptb_clamps_to_static_route_mtu_17747() {
    // The selected route is tighter than the physical interface: the
    // learned offer must use min(interface MTU, static route MTU).
    let (state, peer_ep, _s) = pmtu_v6_state_with_route_mtu(1400);
    let engine = state.wg_engines.get(&1).unwrap();
    let pk = engine.peer_endpoints()[0].0;
    let now_ns = monotonic_nanos();
    let ptb = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 9000, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &ptb, 14, 12, now_ns),
        WgPtbOutcome::Learned
    );
    assert_eq!(
        engine.peer_pmtu(&pk, now_ns),
        Some(1400),
        "static route MTU must cap an oversized PTB below the 1500 interface MTU"
    );
}

// === #19234: forged ICMPv4 Frag-Needed & boundary-hardening regressions ===

#[test]
fn wg_pmtu_forged_v4_frag_needed_ignored_and_encap_survives_19234() {
    let (state, peer_ep) = pmtu_v4_state();
    let decision = wg_encap_decision();
    let engine = state.wg_engines.get(&1).unwrap();
    let pk = engine.peer_endpoints()[0].0;

    // Feed forged ICMPv4 3/4 packets quoting the peer's public 4-tuple across
    // low MTUs (1..68, 552, 635) and plausible MTUs (1200), both DF-clear and
    // DF-set with valid checksums. Because dataplane WG IPv4 outers are
    // DF-clear, every one must be Ignored and leave peer PMTU untouched.
    for (mtu, df) in [
        (1u16, false),
        (68, false),
        (552, false),
        (635, false),
        (1200, false),
        (68, true),
        (1200, true),
    ] {
        let forged = ptb_v4_frame_with_quote("172.16.80.8", peer_ep, mtu, 51820, 51820, df, 1500);
        assert_eq!(
            consume_wg_outer_ptb(&state, None, &forged, 14, 12, monotonic_nanos()),
            WgPtbOutcome::Ignored,
            "#19234: forged ICMPv4 Frag-Needed (mtu={mtu}, df={df}) must be Ignored"
        );
    }

    assert_eq!(
        engine.peer_pmtu(&pk, monotonic_nanos()),
        None,
        "#19234: forged ICMPv4 Frag-Needed must never store a peer PMTU"
    );
    assert_eq!(
        engine
            .counters()
            .pmtu_learned
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "#19234: ignored ICMPv4 Frag-Needed must not bump pmtu_learned"
    );

    // Post-attack: inner MTU must remain the full 1500 - 60 = 1440 (not 8!),
    // and both 576B and 1440B IPv4 inner packets must still encapsulate.
    let inner_mtu = crate::afxdp::icmp_ptb::post_transform_inner_mtu(
        &decision,
        &state,
        false,
        libc::AF_INET as u8,
        0,
        Some("10.123.0.9".parse().unwrap()),
        None,
    );
    assert_eq!(inner_mtu, 1440);
    for inner_len in [60usize, 576, 1440] {
        let inner = inner_v4_frame_sized(inner_len);
        let (encapped, _) = wg_encap_frame(&inner, inner_v4_meta(), &decision, &state, None)
            .unwrap_or_else(|| {
                panic!("#19234: {inner_len}B IPv4 inner must still encap after forged ICMPv4 PTB")
            });
        // Confirm the emitted outer IPv4 header really has DF clear (bit 0x40 = 0).
        let outer_l3 = frame_l3_offset(&encapped).expect("outer IPv4 header");
        assert_eq!(
            encapped[outer_l3 + 6] & 0x40,
            0,
            "dataplane WG IPv4 outer must remain DF-clear"
        );
    }
}

#[test]
fn wg_pmtu_v4_floor_rejects_subfloor_and_keeps_576_inner_19234() {
    use crate::afxdp::wg::WG_OVERHEAD_V4;
    use crate::afxdp::wg::pmtu::{WG_PMTU_FLOOR_V4, pmtu_after_offer, wg_pmtu_floor};

    assert_eq!(wg_pmtu_floor(false), WG_OVERHEAD_V4 + 576);
    assert_eq!(WG_PMTU_FLOOR_V4, 636);
    assert!(
        wg_inner_budget(WG_PMTU_FLOOR_V4, false) >= 576,
        "IPv4 PMTU floor must leave >= 576B inner budget"
    );
    assert!(
        crate::afxdp::wg::mss::wg_inner_mtu(libc::AF_INET, WG_PMTU_FLOOR_V4) >= 576,
        "wg_inner_mtu at IPv4 PMTU floor must be >= 576B"
    );

    // Sub-floor and zero offers must be rejected, never clamped to 68 or 636.
    for bad in [0usize, 1, 68, 552, 635] {
        assert_eq!(
            pmtu_after_offer(None, bad, false, 1500),
            None,
            "#19234: sub-floor IPv4 offer {bad} must be rejected"
        );
    }
    assert_eq!(pmtu_after_offer(None, 0, true, 1500), None);

    let (state, _peer_ep) = pmtu_v4_state();
    let decision = wg_encap_decision();
    let engine = state.wg_engines.get(&1).unwrap();
    let pk = engine.peer_endpoints()[0].0;

    // Seed a valid 1200B PMTU at t0, then verify sub-floor offers neither
    // lower it nor refresh its aging timestamp (entry still expires at
    // t0 + WG_PMTU_AGE_NS + 1).
    let t0 = 10_000u64;
    let age_ns = crate::afxdp::wg::pmtu::WG_PMTU_AGE_NS;
    assert!(engine.note_peer_pmtu(&pk, 1200, false, 1500, t0));
    assert_eq!(engine.peer_pmtu(&pk, t0), Some(1200));
    for bad in [0usize, 1, 68, 552, 635] {
        assert!(!engine.note_peer_pmtu(&pk, bad, false, 1500, t0 + age_ns));
    }
    assert_eq!(engine.peer_pmtu(&pk, t0 + age_ns), Some(1200));
    assert_eq!(
        engine.peer_pmtu(&pk, t0 + age_ns + 1),
        None,
        "#19234: rejected sub-floor offer must not refresh pmtu_learned_ns"
    );

    // At the exact IPv4 floor (636), a 576-byte IPv4 inner packet still
    // encapsulates cleanly.
    let now_ns = monotonic_nanos();
    assert!(engine.note_peer_pmtu(&pk, WG_PMTU_FLOOR_V4, false, 1500, now_ns));
    assert_eq!(engine.peer_pmtu(&pk, now_ns), Some(WG_PMTU_FLOOR_V4));
    let inner_576 = inner_v4_frame_sized(576);
    assert!(
        wg_encap_frame(&inner_576, inner_v4_meta(), &decision, &state, None).is_some(),
        "#19234: 576B IPv4 inner must remain encapsulable at WG_PMTU_FLOOR_V4"
    );
}

#[test]
fn wg_pmtu_v6_ptb_rejects_bad_checksum_small_quote_wrong_vrf_wrong_src_19234() {
    let (mut state, peer_ep, _s) = pmtu_v6_state();
    let now_ns = monotonic_nanos();
    // Add an unrelated local IPv6 interface (ifindex 99) in a separate VRF
    // ("red") to prove wrong-VRF and wrong-outer-source PTBs are rejected.
    let other_local: std::net::Ipv6Addr = "2001:db8:99::1".parse().unwrap();
    state.local_v6.insert(other_local);
    state
        .ifindex_to_routing_instance
        .insert(99, "red".to_string());
    let engine = state.wg_engines.get(&1).unwrap();
    let pk = engine.peer_endpoints()[0].0;

    // 1. Corrupted ICMPv6 checksum -> Ignored.
    let mut bad_csum = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
    bad_csum[56] ^= 0xff;
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &bad_csum, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );

    // 2. Advertised MTU == 0 -> Ignored.
    let zero_mtu = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 0, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &zero_mtu, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );

    // Helper to rewrite quoted IPv6 payload_len + recompute valid ICMPv6 csum.
    let rewrite_quote_payload_len = |frame: &mut Vec<u8>, q_payload_len: u16| {
        frame[66..68].copy_from_slice(&q_payload_len.to_be_bytes());
        frame[56..58].copy_from_slice(&[0, 0]);
        let router: std::net::Ipv6Addr = "2001:559:8585:80::1".parse().unwrap();
        let local: std::net::Ipv6Addr = "2001:559:8585:80::8".parse().unwrap();
        let csum = crate::afxdp::frame::checksum::checksum16_ipv6(
            router,
            local,
            PROTO_ICMPV6,
            &frame[54..],
        );
        frame[56..58].copy_from_slice(&csum.to_be_bytes());
    };

    // 3a. Quoted packet length < advertised MTU -> Ignored (RFC 4443 §3.2).
    let mut small_quote = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
    rewrite_quote_payload_len(&mut small_quote, 40);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &small_quote, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );

    // 3b. Exact boundary: quoted_len == advertised (40 + 1360 == 1400) -> Ignored.
    let mut equal_quote = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
    rewrite_quote_payload_len(&mut equal_quote, 1360);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &equal_quote, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );

    // 3c. Structurally impossible UDP quote (quoted_payload_len = 7 < 8) -> Ignored.
    let mut impossible_udp = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 40, 51820, 51820);
    rewrite_quote_payload_len(&mut impossible_udp, 7);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &impossible_udp, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );

    // 4. Addressed to an unrelated local IPv6 address (with matching qsrc) ->
    //    Ignored (must match the peer's WG outer source).
    let wrong_src = ptb_v6_frame("2001:db8:99::1", peer_ep, 1400, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &wrong_src, 14, 12, now_ns),
        WgPtbOutcome::Ignored
    );

    // 5. Valid PTB arriving on a different VRF interface (ifindex 99, "red") ->
    //    Ignored (endpoint transport_table is "inet6.0" / default instance).
    let valid = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &valid, 14, 99, now_ns),
        WgPtbOutcome::Ignored
    );

    // 6. Valid PTB arriving on a tunnel logical interface (wg0.0, ifindex 400)
    //    or invalid ifindex 0 -> Ignored.
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &valid, 14, 400, now_ns),
        WgPtbOutcome::Ignored
    );
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &valid, 14, 0, now_ns),
        WgPtbOutcome::Ignored
    );
    assert_eq!(engine.peer_pmtu(&pk, now_ns), None);

    // Control: valid IPv6 PTB on reth0.80 (ifindex 12) learns 1400, trailing
    // non-zero Ethernet padding is trimmed before checksum verification, and a
    // valid sub-1280 IPv6 PTB clamps to the RFC 8201 §4 1280B floor.
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &valid, 14, 12, now_ns),
        WgPtbOutcome::Learned
    );
    assert_eq!(engine.peer_pmtu(&pk, now_ns), Some(1400));

    let mut padded = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1380, 51820, 51820);
    padded.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x55, 0xaa]);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &padded, 14, 12, now_ns),
        WgPtbOutcome::Learned,
        "#19234: trailing non-zero Ethernet padding beyond payload_len must be trimmed"
    );
    assert_eq!(engine.peer_pmtu(&pk, now_ns), Some(1380));

    let sub1280 = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1000, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state, None, &sub1280, 14, 12, now_ns),
        WgPtbOutcome::Learned
    );
    assert_eq!(engine.peer_pmtu(&pk, now_ns), Some(1280));
}

#[test]
fn wg_pmtu_v6_snat_ecmp_secondary_src_and_noroute_19234() {
    let now_ns = monotonic_nanos();

    // (i) IPv6 interface-mode SNAT WAN: `dst` lives in `configured_iface_v6`
    //     but has been excluded from `local_v6`. Valid PTB must still learn.
    let (mut state_snat, peer_ep, _) = pmtu_v6_state();
    let wan_v6: std::net::Ipv6Addr = "2001:559:8585:80::8".parse().unwrap();
    state_snat.local_v6.remove(&wan_v6);
    assert!(
        state_snat.configured_iface_v6.contains(&wan_v6),
        "control: WAN IPv6 must remain in configured_iface_v6"
    );
    let ptb_snat = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(&state_snat, None, &ptb_snat, 14, 12, now_ns),
        WgPtbOutcome::Learned,
        "#19234: IPv6 interface-mode SNAT WAN (configured_iface_v6 only) must still learn"
    );
    let engine_snat = state_snat.wg_engines.get(&1).unwrap();
    let pk_snat = engine_snat.peer_endpoints()[0].0;
    assert_eq!(engine_snat.peer_pmtu(&pk_snat, now_ns), Some(1400));

    // (ii) Unspecified `endpoint.source` with secondary IPv6 on the resolved
    //      egress AND ECMP sibling interface resolved via dynamic_neighbors.
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:559:8585:80::8/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:559:8585:80::9/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.interfaces.push(crate::InterfaceSnapshot {
        name: "reth0.81".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-2.81".to_string(),
        ifindex: 13,
        parent_ifindex: 6,
        vlan_id: 81,
        mtu: 1500,
        redundancy_group: 1,
        hardware_addr: "02:bf:72:00:50:09".to_string(),
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:559:8585:81::8/64".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snap.interfaces[1]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "fd00:dead::1/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "2001:db8:113::/48".to_string(),
        next_hop_weights: vec![1, 1],
        next_hops: vec![
            "2001:559:8585:80::1@reth0.80".to_string(),
            "2001:559:8585:81::1@reth0.81".to_string(),
        ],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    snap.tunnel_endpoints[0].outer_family = "inet6".to_string();
    snap.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
    snap.tunnel_endpoints[0].source = "::".to_string();
    snap.tunnel_endpoints[0].destination = "2001:db8:113::7".to_string();
    snap.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips = vec!["fd00:123::/64".to_string()];
    snap.tunnel_endpoints[0].wg_peers[0].wg_endpoint = "[2001:db8:113::7]:51820".to_string();
    let mut state_ecmp = build_forwarding_state(&snap);
    let unrelated_v6: std::net::Ipv6Addr = "2001:db8:99::1".parse().unwrap();
    state_ecmp.local_v6.insert(unrelated_v6);
    state_ecmp.wg_engines.insert(
        1,
        Arc::new(established_initiator_engine(peer_ep, "fd00:123::/64")),
    );
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    dynamic_neighbors.insert(
        (13, IpAddr::V6("2001:559:8585:81::1".parse().unwrap())),
        crate::afxdp::types::NeighborEntry {
            mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
        },
    );

    // Secondary IPv6 address on reth0.80 (ifindex 12) must learn.
    let ptb_secondary = ptb_v6_frame("2001:559:8585:80::9", peer_ep, 1420, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(
            &state_ecmp,
            Some(&dynamic_neighbors),
            &ptb_secondary,
            14,
            12,
            now_ns,
        ),
        WgPtbOutcome::Learned,
        "#19234: secondary IPv6 address on underlay egress must learn"
    );
    // ECMP sibling reth0.81 (ifindex 13) address must also learn.
    let ptb_ecmp_sibling = ptb_v6_frame("2001:559:8585:81::8", peer_ep, 1380, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(
            &state_ecmp,
            Some(&dynamic_neighbors),
            &ptb_ecmp_sibling,
            14,
            13,
            now_ns,
        ),
        WgPtbOutcome::Learned,
        "#19234: ECMP underlay sibling IPv6 address must learn"
    );
    let engine_ecmp = state_ecmp.wg_engines.get(&1).unwrap();
    let pk_ecmp = engine_ecmp.peer_endpoints()[0].0;
    assert_eq!(engine_ecmp.peer_pmtu(&pk_ecmp, now_ns), Some(1380));

    // Unrelated local IPv6 address must still be Ignored.
    let ptb_unrelated = ptb_v6_frame("2001:db8:99::1", peer_ep, 1300, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(
            &state_ecmp,
            Some(&dynamic_neighbors),
            &ptb_unrelated,
            14,
            12,
            now_ns,
        ),
        WgPtbOutcome::Ignored,
        "#19234: unrelated local IPv6 must not match ECMP underlay"
    );

    // (iii) NoRoute fallback with unspecified `endpoint.source` must NOT match.
    let mut state_noroute = state_ecmp;
    state_noroute.routes_v6.clear();
    let ptb_noroute = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1300, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(
            &state_noroute,
            Some(&dynamic_neighbors),
            &ptb_noroute,
            14,
            12,
            now_ns,
        ),
        WgPtbOutcome::Ignored,
        "#19234: NoRoute underlay with unspecified endpoint.source must be Ignored"
    );
    let ptb_tunnel_ip = ptb_v6_frame("fd00:dead::1", peer_ep, 1300, 51820, 51820);
    assert_eq!(
        consume_wg_outer_ptb(
            &state_noroute,
            Some(&dynamic_neighbors),
            &ptb_tunnel_ip,
            14,
            12,
            now_ns,
        ),
        WgPtbOutcome::Ignored,
        "#19234: NoRoute fallback must never match wg0 logical tunnel IP"
    );
}

#[test]
fn wg_ptb_poll_gate_blocks_decap_and_host_inbound_denied_19234() {
    use crate::afxdp::tests_support::{txn_ha_state, txn_run_descriptor_at};

    let build_vlan_ptb_and_meta = |peer_ep: std::net::SocketAddr, extra_flags: u8| {
        let router: std::net::Ipv6Addr = "2001:559:8585:80::1".parse().unwrap();
        let local_outer: std::net::Ipv6Addr = "2001:559:8585:80::8".parse().unwrap();
        let mut ptb = ptb_v6_frame("2001:559:8585:80::8", peer_ep, 1400, 51820, 51820);
        ptb.splice(12..12, [0x81, 0x00, 0x00, 0x50]);
        let meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            ingress_ifindex: 12,
            ingress_vlan_id: 80,
            ingress_vlan_present: 1,
            l3_offset: 18,
            l4_offset: 58,
            payload_offset: 66,
            pkt_len: ptb.len() as u16,
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_ICMPV6,
            meta_flags: extra_flags,
            flow_src_addr: router.octets(),
            flow_dst_addr: local_outer.octets(),
            config_generation: 7,
            fib_generation: 9,
            ..UserspaceDpMeta::default()
        };
        (ptb, meta)
    };

    // (a) Decapped inner ICMPv6 PTB (TUNNEL_DECAP_INGRESS_FLAG set) must NOT
    //     learn outer WG PMTU on the RX poll path even when host-bound
    //     admission permits it.
    let (state_decap, peer_ep, _) = pmtu_v6_state();
    let engine_decap = state_decap.wg_engines.get(&1).unwrap();
    let pk_decap = engine_decap.peer_endpoints()[0].0;
    let (ptb_decap, meta_decap) =
        build_vlan_ptb_and_meta(peer_ep, crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();
    let now_ns = monotonic_nanos();
    let (batch_decap, dbg_decap) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &state_decap,
        &txn_ha_state(),
        &ptb_decap,
        meta_decap,
        now_ns,
    );
    assert_eq!(dbg_decap.rx, 1, "decapped PTB must enter RX poll");
    assert_eq!(batch_decap.metadata_packets, 1);
    assert_eq!(
        dbg_decap.policy_deny, 0,
        "control: decapped PTB reached Deliver without policy deny"
    );
    assert_eq!(
        dbg_decap.host_inbound_deny, 0,
        "control: decapped PTB reached Deliver without host-inbound deny"
    );
    assert_eq!(
        engine_decap.peer_pmtu(&pk_decap, now_ns),
        None,
        "#19234: tunnel-decapped inner PTB must never poison outer WG PMTU"
    );

    // (b) Host-bound ICMPv6 PTB denied by `from-zone wan to-zone junos-host`
    //     policy must be dropped before WG PMTU learning.
    let (mut state_denied, peer_ep_denied, _) = pmtu_v6_state();
    let zone_name_to_id: rustc_hash::FxHashMap<String, u32> =
        [("wan".to_string(), crate::test_zone_ids::TEST_WAN_ZONE_ID)]
            .into_iter()
            .collect();
    state_denied.policy = crate::policy::parse_policy_state(
        "permit",
        &[crate::PolicyRuleSnapshot {
            name: "host-deny-wan".into(),
            from_zone: "wan".into(),
            to_zone: crate::policy::JUNOS_HOST_ZONE_NAME.into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            application_terms: Vec::new(),
            action: "deny".into(),
            ..Default::default()
        }],
        &zone_name_to_id,
    );
    let engine_denied = state_denied.wg_engines.get(&1).unwrap();
    let pk_denied = engine_denied.peer_endpoints()[0].0;
    let (ptb_denied, meta_denied) = build_vlan_ptb_and_meta(peer_ep_denied, 0);
    let mut binding_denied = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding_denied.interface = std::sync::Arc::<str>::from("reth0.80");
    let mut sessions_denied = SessionTable::new();
    let (_batch_denied, dbg_denied) = txn_run_descriptor_at(
        &mut binding_denied,
        &mut sessions_denied,
        &state_denied,
        &txn_ha_state(),
        &ptb_denied,
        meta_denied,
        now_ns,
    );
    assert_eq!(
        dbg_denied.policy_deny, 1,
        "control: junos-host deny policy must drop the host-bound ICMPv6 PTB"
    );
    assert_eq!(
        engine_denied.peer_pmtu(&pk_denied, now_ns),
        None,
        "#19234: policy-denied PTB must never learn outer WG PMTU"
    );

    // (c) Control: without decap flag or junos-host deny, a whole host-bound
    //     ICMPv6 PTB on a configured ssh-only zone is admitted via #3171 and
    //     learns 1400.
    let mut snap_ctrl = wg_outer_mtu_snapshot();
    snap_ctrl.zones[0].host_inbound_configured = true;
    snap_ctrl.zones[0].host_inbound_system_services = vec!["ssh".to_string()];
    snap_ctrl.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:559:8585:80::8/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap_ctrl.interfaces[1]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "fd00:dead::1/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap_ctrl.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "2001:db8:113::/48".to_string(),
        next_hop_weights: vec![],
        next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    snap_ctrl.tunnel_endpoints[0].outer_family = "inet6".to_string();
    snap_ctrl.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
    snap_ctrl.tunnel_endpoints[0].source = "2001:559:8585:80::8".to_string();
    snap_ctrl.tunnel_endpoints[0].destination = "2001:db8:113::7".to_string();
    snap_ctrl.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips = vec!["fd00:123::/64".to_string()];
    snap_ctrl.tunnel_endpoints[0].wg_peers[0].wg_endpoint = "[2001:db8:113::7]:51820".to_string();
    let mut state_ctrl = build_forwarding_state(&snap_ctrl);
    install_v6_peer_next_hop_neighbor(&mut state_ctrl);
    state_ctrl.wg_engines.insert(
        1,
        Arc::new(established_initiator_engine(peer_ep, "fd00:123::/64")),
    );
    let engine_ctrl = state_ctrl.wg_engines.get(&1).unwrap();
    let pk_ctrl = engine_ctrl.peer_endpoints()[0].0;
    let (ptb_ctrl, meta_ctrl) = build_vlan_ptb_and_meta(peer_ep, 0);
    let mut binding_ctrl = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding_ctrl.interface = std::sync::Arc::<str>::from("reth0.80");
    let mut sessions_ctrl = SessionTable::new();
    let _ = txn_run_descriptor_at(
        &mut binding_ctrl,
        &mut sessions_ctrl,
        &state_ctrl,
        &txn_ha_state(),
        &ptb_ctrl,
        meta_ctrl,
        now_ns,
    );
    assert_eq!(
        engine_ctrl.peer_pmtu(&pk_ctrl, now_ns),
        Some(1400),
        "control: admitted unfragmented ICMPv6 PTB must learn 1400 on ssh-only wan zone"
    );
}

fn verify_ipv4_hdr_checksum_19237(hdr: &[u8]) -> u16 {
    assert_eq!(hdr.len(), 20);
    let mut sum: u32 = 0;
    for chunk in hdr.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// #19237 fail-on-revert (worker transit encap IPv4): when a WireGuard tunnel
/// configures a non-primary same-family `tunnel source` (secondary WAN IP or
/// loopback IP in the WAN zone), `wg_encap_frame` MUST source the outer IPv4
/// header from `endpoint.source` (with a valid IPv4 header checksum and a
/// single outer-route FIB LPM), never from `egress.primary_v4` — even when the
/// physical egress is unnumbered (`primary_v4 = None`).
#[test]
fn wg_encap_frame_uses_configured_non_primary_source_v4_19237() {
    let mut snap = wg_outer_mtu_snapshot();
    // Primary WAN IP is 172.16.80.8; add secondary WAN IP 172.16.80.99 and
    // configure wg0's tunnel source to that secondary IP.
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "172.16.80.99/24".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.tunnel_endpoints[0].source = "172.16.80.99".to_string();

    let mut state = build_forwarding_state(&snap);
    install_v4_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));

    outer_route_resolve_count_reset();
    let out = wg_encap_frame(
        &inner_v4_frame(),
        inner_v4_meta(),
        &wg_encap_decision(),
        &state,
        None,
    )
    .map(|(f, _)| f)
    .expect("wg_encap_frame must succeed with non-primary configured v4 source");
    assert_eq!(
        outer_route_resolve_count(),
        1,
        "#3992 invariant: outer route must still be resolved exactly once"
    );
    // eth(18, VLAN 80) + IPv4(20): src IP is at out[30..34].
    assert_eq!(&out[12..14], &[0x81, 0x00]);
    assert_eq!(
        &out[30..34],
        &[172, 16, 80, 99],
        "#19237: outer IPv4 src must be configured secondary tunnel source 172.16.80.99, not egress primary 172.16.80.8"
    );
    assert_eq!(
        verify_ipv4_hdr_checksum_19237(&out[18..38]),
        0,
        "outer IPv4 header checksum must verify over configured source IP"
    );

    // Loopback source on an unnumbered physical egress (`primary_v4 = None`):
    // must still emit using the configured loopback source.
    let lo_src = std::net::Ipv4Addr::new(198, 51, 100, 99);
    state.tunnel_endpoints.get_mut(&1).unwrap().source = IpAddr::V4(lo_src);
    state.egress.get_mut(&12).unwrap().primary_v4 = None;
    let out_lo = wg_encap_frame(
        &inner_v4_frame(),
        inner_v4_meta(),
        &wg_encap_decision(),
        &state,
        None,
    )
    .map(|(f, _)| f)
    .expect("wg_encap_frame must succeed with loopback source even when physical egress has no primary_v4");
    assert_eq!(&out_lo[30..34], &lo_src.octets());
    assert_eq!(verify_ipv4_hdr_checksum_19237(&out_lo[18..38]), 0);
}

/// #19237 fail-on-revert (worker transit encap IPv6): when a WireGuard tunnel
/// configures a non-primary IPv6 `tunnel source`, `wg_encap_frame` MUST stamp
/// that source into the IPv6 outer header AND compute the mandatory non-zero
/// IPv6 UDP checksum over the configured source pseudo-header.
#[test]
fn wg_encap_frame_uses_configured_non_primary_source_v6_19237() {
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:559:8585:80::8/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:559:8585:80::99/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.interfaces[1]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "fd00:dead::1/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "2001:db8:113::/48".to_string(),
        next_hop_weights: vec![],
        next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    snap.tunnel_endpoints[0].outer_family = "inet6".to_string();
    snap.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
    snap.tunnel_endpoints[0].source = "2001:559:8585:80::99".to_string();
    snap.tunnel_endpoints[0].destination = "2001:db8:113::7".to_string();
    snap.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips = vec!["fd00:123::/64".to_string()];
    snap.tunnel_endpoints[0].wg_peers[0].wg_endpoint = "[2001:db8:113::7]:51820".to_string();

    let mut state = build_forwarding_state(&snap);
    install_v6_peer_next_hop_neighbor(&mut state);
    let peer_ep: std::net::SocketAddr = "[2001:db8:113::7]:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "fd00:123::/64")));

    let out = wg_encap_frame(
        &inner_v6_frame(),
        inner_v6_meta(),
        &wg_encap_decision(),
        &state,
        None,
    )
    .map(|(f, _)| f)
    .expect("wg_encap_frame must succeed with non-primary configured v6 source");

    let expected_src: std::net::Ipv6Addr = "2001:559:8585:80::99".parse().unwrap();
    let expected_dst: std::net::Ipv6Addr = "2001:db8:113::7".parse().unwrap();
    // eth(18, VLAN 80) + IPv6(40) + UDP(...): src is out[26..42], dst is out[42..58], UDP starts at 58.
    assert_eq!(
        &out[26..42],
        &expected_src.octets(),
        "#19237: outer IPv6 src must be configured secondary source ::99, not egress primary ::8"
    );
    assert_eq!(&out[42..58], &expected_dst.octets());
    let wire_csum = u16::from_be_bytes([out[58 + 6], out[58 + 7]]);
    assert_ne!(wire_csum, 0, "IPv6 UDP checksum must be non-zero");
    let mut udp_zero_csum = out[58..].to_vec();
    udp_zero_csum[6] = 0;
    udp_zero_csum[7] = 0;
    let ref_csum = udp6_checksum_scalar_reference(expected_src, expected_dst, &udp_zero_csum);
    assert_eq!(
        wire_csum, ref_csum,
        "IPv6 UDP checksum must cover the configured non-primary outer source pseudo-header"
    );
}

/// #19237 fallback contract: when `endpoint.source` is unspecified (`0.0.0.0` /
/// `::`) OR configured in the OPPOSITE address family relative to the selected
/// peer endpoint (dual-stack cross-family), `wg_encap_frame` falls back cleanly
/// to the physical underlay egress primary (#2701).
#[test]
fn wg_encap_frame_falls_back_to_egress_primary_when_source_unspecified_or_cross_family_19237() {
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:559:8585:80::8/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "2001:db8:113::/48".to_string(),
        next_hop_weights: vec![],
        next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    let mut state = build_forwarding_state(&snap);
    install_v4_peer_next_hop_neighbor(&mut state);
    install_v6_peer_next_hop_neighbor(&mut state);

    // 1. Unspecified source + v4 peer -> egress.primary_v4 (172.16.80.8).
    let v4_peer: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(v4_peer, "10.123.0.0/24")));
    state.tunnel_endpoints.get_mut(&1).unwrap().source = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    let out = wg_encap_frame(&inner_v4_frame(), inner_v4_meta(), &wg_encap_decision(), &state, None)
        .map(|(f, _)| f)
        .expect("unspecified source v4 encap");
    assert_eq!(&out[30..34], &[172, 16, 80, 8]);

    // 2. Cross-family v6 source + v4 peer -> egress.primary_v4 (172.16.80.8).
    state.tunnel_endpoints.get_mut(&1).unwrap().source =
        IpAddr::V6("2001:559:8585:80::99".parse().unwrap());
    let out = wg_encap_frame(&inner_v4_frame(), inner_v4_meta(), &wg_encap_decision(), &state, None)
        .map(|(f, _)| f)
        .expect("cross-family v6 source with v4 peer must fall back to egress primary_v4");
    assert_eq!(&out[30..34], &[172, 16, 80, 8]);

    // 3. Unspecified v6 source + v6 peer -> egress.primary_v6 (2001:559:8585:80::8).
    let v6_peer: std::net::SocketAddr = "[2001:db8:113::7]:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(v6_peer, "fd00:123::/64")));
    state.tunnel_endpoints.get_mut(&1).unwrap().transport_table = "inet6.0".to_string();
    state.tunnel_endpoints.get_mut(&1).unwrap().source = IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
    let out = wg_encap_frame(&inner_v6_frame(), inner_v6_meta(), &wg_encap_decision(), &state, None)
        .map(|(f, _)| f)
        .expect("unspecified source v6 encap");
    let primary_v6: std::net::Ipv6Addr = "2001:559:8585:80::8".parse().unwrap();
    assert_eq!(&out[26..42], &primary_v6.octets());

    // 4. Cross-family v4 source + v6 peer -> egress.primary_v6 (2001:559:8585:80::8).
    state.tunnel_endpoints.get_mut(&1).unwrap().source =
        IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 99));
    let out = wg_encap_frame(&inner_v6_frame(), inner_v6_meta(), &wg_encap_decision(), &state, None)
        .map(|(f, _)| f)
        .expect("cross-family v4 source with v6 peer must fall back to egress primary_v6");
    assert_eq!(&out[26..42], &primary_v6.octets());
}

/// #19237 end-to-end encap -> peer reply -> worker decap symmetry proof (IPv4
/// and IPv6): with a non-primary secondary WAN `tunnel source` X (distinct from
/// egress primary Y), the peer observes the wire outer source emitted by
/// `wg_encap_frame` and addresses its encrypted transport-data reply back to
/// that exact observed address. `try_wg_decap_from_frame` MUST accept and
/// decapsulate the reply.
///
/// FAIL-ON-REVERT: reverting `wg_encap_frame` to `egress.primary_v4/v6` emits
/// outer source Y, so the peer replies to Y, and `try_wg_decap_from_frame`
/// rejects it (`None`) because worker decap requires `dst_ip == endpoint.source`
/// (X) — reproducing the exact #19237 silent blackhole.
#[test]
fn wg_encap_to_decap_symmetry_with_non_primary_source_v4_and_v6_19237() {
    let scratch = crate::afxdp::wg::WgWorkerScratch::new(2048);

    // --- IPv4 symmetry ---
    {
        let mut snap = wg_outer_mtu_snapshot();
        snap.interfaces[0]
            .addresses
            .push(crate::InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.80.99/24".to_string(),
                scope: 0,
                ..Default::default()
            });
        snap.tunnel_endpoints[0].source = "172.16.80.99".to_string();
        let mut state = build_forwarding_state(&snap);
        install_v4_peer_next_hop_neighbor(&mut state);
        let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
        let (init_engine, resp_engine) = established_pair(peer_ep, "10.123.0.0/24");
        let init_pub = resp_engine.peer_pubkeys()[0];
        state.wg_engines.insert(1, Arc::new(init_engine));

        let inner_v4 = inner_v4_frame();
        let (encapped, _) = wg_encap_frame(
            &inner_v4,
            inner_v4_meta(),
            &wg_encap_decision(),
            &state,
            None,
        )
        .expect("v4 wg_encap_frame must build");
        // Peer reads the outer source IP & port from the wire (eth 18B + IPv4 20B + UDP 8B).
        let observed_src = std::net::Ipv4Addr::new(
            encapped[30],
            encapped[31],
            encapped[32],
            encapped[33],
        );
        let observed_port = u16::from_be_bytes([encapped[38], encapped[39]]);
        let mut plain = vec![0u8; 2048];
        let dec = resp_engine
            .try_decap(&encapped[46..], &mut plain)
            .expect("peer must authenticate encapped v4 record");
        assert_eq!(&plain[..dec.len], &inner_v4[14..]);

        // Peer encrypts an inner reply (10.123.0.9 -> 10.123.0.1) and sends it
        // back to `(observed_src, observed_port)` — the address it saw on the wire.
        let mut reply_inner = vec![0u8; 28];
        reply_inner[0] = 0x45;
        reply_inner[2..4].copy_from_slice(&28u16.to_be_bytes());
        reply_inner[8] = 64;
        reply_inner[9] = PROTO_UDP;
        reply_inner[12..16].copy_from_slice(&[10, 123, 0, 9]);
        reply_inner[16..20].copy_from_slice(&[10, 123, 0, 1]);
        reply_inner[24..26].copy_from_slice(&8u16.to_be_bytes());
        let mut reply_wg = vec![0u8; 256];
        let reply_enc = resp_engine
            .try_encap(&init_pub, &reply_inner, &mut reply_wg)
            .expect("peer encap v4 reply");

        let udp_len = (8 + reply_enc.len) as u16;
        let ip_len = 20 + udp_len;
        let mut reply_frame = vec![0u8; 14 + ip_len as usize];
        reply_frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        write_ipv4_tunnel_header(
            &mut reply_frame[14..34],
            std::net::Ipv4Addr::new(203, 0, 113, 7),
            observed_src,
            PROTO_UDP,
            0,
            64,
            ip_len,
            false,
        )
        .unwrap();
        write_udp_header(&mut reply_frame[34..42], 51820, observed_port, udp_len, 0).unwrap();
        reply_frame[42..].copy_from_slice(&reply_wg[..reply_enc.len]);

        let rx_meta = UserspaceDpMeta {
            ingress_ifindex: 12,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            l3_offset: 14,
            l4_offset: 34,
            payload_offset: 42,
            pkt_len: reply_frame.len() as u16,
            ..Default::default()
        };
        let decapped = crate::afxdp::wg::decap::try_wg_decap_from_frame(
            &reply_frame,
            rx_meta,
            &state,
            &scratch,
        )
        .expect(
            "#19237: worker decap MUST accept peer reply addressed to observed outer src (secondary WAN IP)",
        );
        assert_eq!(&decapped.frame[14..14 + reply_inner.len()], &reply_inner[..]);
    }

    // --- IPv6 symmetry ---
    {
        let mut snap = wg_outer_mtu_snapshot();
        snap.interfaces[0]
            .addresses
            .push(crate::InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:559:8585:80::8/64".to_string(),
                scope: 0,
                ..Default::default()
            });
        snap.interfaces[0]
            .addresses
            .push(crate::InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:559:8585:80::99/64".to_string(),
                scope: 0,
                ..Default::default()
            });
        snap.interfaces[1]
            .addresses
            .push(crate::InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "fd00:dead::1/64".to_string(),
                scope: 0,
                ..Default::default()
            });
        snap.routes.push(crate::RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet6.0".to_string(),
            family: "inet6".to_string(),
            destination: "2001:db8:113::/48".to_string(),
            next_hop_weights: vec![],
            next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
            discard: false,
            next_table: String::new(),
            preference: 0,
            rule_priority: 0,
            mtu: 0,
            next_table_route: false,
        });
        snap.tunnel_endpoints[0].outer_family = "inet6".to_string();
        snap.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
        snap.tunnel_endpoints[0].source = "2001:559:8585:80::99".to_string();
        snap.tunnel_endpoints[0].destination = "2001:db8:113::7".to_string();
        snap.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips = vec!["fd00:123::/64".to_string()];
        snap.tunnel_endpoints[0].wg_peers[0].wg_endpoint = "[2001:db8:113::7]:51820".to_string();

        let mut state = build_forwarding_state(&snap);
        install_v6_peer_next_hop_neighbor(&mut state);
        let peer_ep: std::net::SocketAddr = "[2001:db8:113::7]:51820".parse().unwrap();
        let (init_engine, resp_engine, init_pub, resp_pub) =
            crate::afxdp::wg::tests::established_pair(
                vec!["fd00:123::/64".parse().unwrap()],
                vec!["::/0".parse().unwrap()],
            );
        init_engine.adopt_live_endpoint(&resp_pub, peer_ep);
        state.wg_engines.insert(1, Arc::new(init_engine));

        let inner_v6 = inner_v6_frame();
        let (encapped, _) = wg_encap_frame(
            &inner_v6,
            inner_v6_meta(),
            &wg_encap_decision(),
            &state,
            None,
        )
        .expect("v6 wg_encap_frame must build");
        // eth(18) + IPv6(40) + UDP(8)
        let observed_src = std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&encapped[26..42]).unwrap(),
        );
        let observed_port = u16::from_be_bytes([encapped[58], encapped[59]]);
        let mut plain = vec![0u8; 2048];
        let dec = resp_engine
            .try_decap(&encapped[66..], &mut plain)
            .expect("peer must authenticate encapped v6 record");
        assert_eq!(&plain[..dec.len], &inner_v6[14..]);

        let mut reply_inner = vec![0u8; 48];
        reply_inner[0] = 0x60;
        reply_inner[4..6].copy_from_slice(&8u16.to_be_bytes());
        reply_inner[6] = PROTO_UDP;
        reply_inner[7] = 64;
        let peer_in: std::net::Ipv6Addr = "fd00:123::9".parse().unwrap();
        let fw_in: std::net::Ipv6Addr = "fd00:dead::1".parse().unwrap();
        reply_inner[8..24].copy_from_slice(&peer_in.octets());
        reply_inner[24..40].copy_from_slice(&fw_in.octets());
        reply_inner[44..46].copy_from_slice(&8u16.to_be_bytes());
        let mut reply_wg = vec![0u8; 256];
        let reply_enc = resp_engine
            .try_encap(&init_pub, &reply_inner, &mut reply_wg)
            .expect("peer encap v6 reply");

        let udp_len = (8 + reply_enc.len) as u16;
        let mut reply_frame = vec![0u8; 14 + 40 + udp_len as usize];
        reply_frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let peer_v6: std::net::Ipv6Addr = "2001:db8:113::7".parse().unwrap();
        write_ipv6_header(
            &mut reply_frame[14..54],
            peer_v6,
            observed_src,
            PROTO_UDP,
            0,
            0,
            64,
            udp_len,
        )
        .unwrap();
        write_udp_header(&mut reply_frame[54..62], 51820, observed_port, udp_len, 0).unwrap();
        reply_frame[62..].copy_from_slice(&reply_wg[..reply_enc.len]);
        let csum = udp6_checksum_optimized(peer_v6, observed_src, &reply_frame[54..]);
        reply_frame[54 + 6..54 + 8].copy_from_slice(&csum.to_be_bytes());

        let rx_meta = UserspaceDpMeta {
            ingress_ifindex: 12,
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_UDP,
            l3_offset: 14,
            l4_offset: 54,
            payload_offset: 62,
            pkt_len: reply_frame.len() as u16,
            ..Default::default()
        };
        let decapped = crate::afxdp::wg::decap::try_wg_decap_from_frame(
            &reply_frame,
            rx_meta,
            &state,
            &scratch,
        )
        .expect(
            "#19237: worker decap MUST accept peer v6 reply addressed to observed outer src (secondary WAN IPv6)",
        );
        assert_eq!(&decapped.frame[14..14 + reply_inner.len()], &reply_inner[..]);
    }
}

/// #19237 Fold 1 fail-on-revert: IPv4-mapped (`::ffff:172.16.80.99`) and
/// IPv4-compatible (`::172.16.80.99`) IPv6 `endpoint.source` values MUST be
/// treated identically as unspecified/wildcard across `forwarding_build`,
/// `wg_encap_frame`, and `wg/decap.rs` (`try_wg_decap_from_frame` +
/// `is_configured_wg_listener_destination`).
///
/// FAIL-ON-REVERT: if `wg/decap.rs` reads raw `endpoint.source` instead of
/// `canonical_wg_outer_source(endpoint.source)`, a direct `TunnelEndpoint`
/// carrying `::ffff:172.16.80.99` or `::172.16.80.99` causes `wg_encap_frame`
/// to fall back to `egress.primary_v6` (`2001:559:8585:80::8`) while
/// `try_wg_decap_from_frame` treats `endpoint.source` as a specific IPv6
/// address (`!= 2001:559:8585:80::8`) and silently drops the IPv6 reply.
#[test]
fn wg_mapped_and_compat_v6_source_matches_encap_and_decap_19237() {
    let scratch = crate::afxdp::wg::WgWorkerScratch::new(2048);
    let primary_v6: std::net::Ipv6Addr = "2001:559:8585:80::8".parse().unwrap();
    let peer_v6: std::net::Ipv6Addr = "2001:db8:113::7".parse().unwrap();
    let peer_ep_v6: std::net::SocketAddr = "[2001:db8:113::7]:51820".parse().unwrap();

    for raw_source in ["::ffff:172.16.80.99", "::172.16.80.99"] {
        let mut snap = wg_outer_mtu_snapshot();
        snap.interfaces[0]
            .addresses
            .push(crate::InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.80.99/24".to_string(),
                scope: 0,
                ..Default::default()
            });
        snap.interfaces[0]
            .addresses
            .push(crate::InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:559:8585:80::8/64".to_string(),
                scope: 0,
                ..Default::default()
            });
        snap.interfaces[1]
            .addresses
            .push(crate::InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "fd00:dead::1/64".to_string(),
                scope: 0,
                ..Default::default()
            });
        snap.routes.push(crate::RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet6.0".to_string(),
            family: "inet6".to_string(),
            destination: "2001:db8:113::/48".to_string(),
            next_hop_weights: vec![],
            next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
            discard: false,
            next_table: String::new(),
            preference: 0,
            rule_priority: 0,
            mtu: 0,
            next_table_route: false,
        });
        snap.tunnel_endpoints[0].outer_family = "inet6".to_string();
        snap.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
        snap.tunnel_endpoints[0].source = raw_source.to_string();
        snap.tunnel_endpoints[0].destination = "2001:db8:113::7".to_string();
        snap.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips = vec!["fd00:123::/64".to_string()];
        snap.tunnel_endpoints[0].wg_peers[0].wg_endpoint = "[2001:db8:113::7]:51820".to_string();

        let mut state = build_forwarding_state(&snap);
        assert!(
            state.tunnel_endpoints.get(&1).unwrap().source.is_unspecified(),
            "forwarding_build must normalize {raw_source} to unspecified"
        );
        install_v6_peer_next_hop_neighbor(&mut state);
        let (init_engine, resp_engine, init_pub, resp_pub) =
            crate::afxdp::wg::tests::established_pair(
                vec!["fd00:123::/64".parse().unwrap()],
                vec!["::/0".parse().unwrap()],
            );
        init_engine.adopt_live_endpoint(&resp_pub, peer_ep_v6);
        state.wg_engines.insert(1, Arc::new(init_engine));

        // Also test direct raw `TunnelEndpoint.source` (bypassing forwarding_build)
        // to prove encap and decap BOTH go through `canonical_wg_outer_source`.
        let raw_ip: IpAddr = raw_source.parse().unwrap();
        state.tunnel_endpoints.get_mut(&1).unwrap().source = raw_ip;

        assert!(
            crate::afxdp::wg::decap::is_configured_wg_listener_destination(
                51820,
                IpAddr::V6(primary_v6),
                &state,
            ),
            "{raw_source}: decap listener check must treat mapped/compat source as wildcard"
        );

        let inner_v6 = inner_v6_frame();
        let (encapped, _) = wg_encap_frame(
            &inner_v6,
            inner_v6_meta(),
            &wg_encap_decision(),
            &state,
            None,
        )
        .expect("v6 wg_encap_frame must fall back to egress.primary_v6 for mapped/compat source");
        let observed_src =
            std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&encapped[26..42]).unwrap());
        assert_eq!(
            observed_src, primary_v6,
            "{raw_source}: encap must fall back to egress.primary_v6"
        );
        let observed_port = u16::from_be_bytes([encapped[58], encapped[59]]);

        let mut reply_inner = vec![0u8; 48];
        reply_inner[0] = 0x60;
        reply_inner[4..6].copy_from_slice(&8u16.to_be_bytes());
        reply_inner[6] = PROTO_UDP;
        reply_inner[7] = 64;
        let peer_in: std::net::Ipv6Addr = "fd00:123::9".parse().unwrap();
        let fw_in: std::net::Ipv6Addr = "fd00:dead::1".parse().unwrap();
        reply_inner[8..24].copy_from_slice(&peer_in.octets());
        reply_inner[24..40].copy_from_slice(&fw_in.octets());
        reply_inner[44..46].copy_from_slice(&8u16.to_be_bytes());
        let mut reply_wg = vec![0u8; 256];
        let reply_enc = resp_engine
            .try_encap(&init_pub, &reply_inner, &mut reply_wg)
            .expect("peer encap v6 reply");

        let udp_len = (8 + reply_enc.len) as u16;
        let mut reply_frame = vec![0u8; 14 + 40 + udp_len as usize];
        reply_frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        write_ipv6_header(
            &mut reply_frame[14..54],
            peer_v6,
            observed_src,
            PROTO_UDP,
            0,
            0,
            64,
            udp_len,
        )
        .unwrap();
        write_udp_header(&mut reply_frame[54..62], 51820, observed_port, udp_len, 0).unwrap();
        reply_frame[62..].copy_from_slice(&reply_wg[..reply_enc.len]);
        let csum = udp6_checksum_optimized(peer_v6, observed_src, &reply_frame[54..]);
        reply_frame[54 + 6..54 + 8].copy_from_slice(&csum.to_be_bytes());

        let rx_meta = UserspaceDpMeta {
            ingress_ifindex: 12,
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_UDP,
            l3_offset: 14,
            l4_offset: 54,
            payload_offset: 62,
            pkt_len: reply_frame.len() as u16,
            ..Default::default()
        };
        let decapped = crate::afxdp::wg::decap::try_wg_decap_from_frame(
            &reply_frame,
            rx_meta,
            &state,
            &scratch,
        )
        .unwrap_or_else(|| {
            panic!("{raw_source}: worker decap MUST agree with encap and accept v6 reply to primary_v6")
        });
        assert_eq!(&decapped.frame[14..14 + reply_inner.len()], &reply_inner[..]);
    }
}

#[test]
fn wg_encap_frame_emits_22b_qinq_underlay_header_20191() {
    let mut state = build_forwarding_state(&wg_outer_mtu_snapshot());
    install_v4_peer_next_hop_neighbor(&mut state);
    state.parity.qinq_egress.insert(
        12,
        crate::afxdp::types::QinqEgressTag {
            outer_tpid: 0x88a8,
            outer_vlan_id: 100,
            inner_vlan_id: 200,
        },
    );
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    state
        .wg_engines
        .insert(1, Arc::new(established_initiator_engine(peer_ep, "10.123.0.0/24")));

    let decision = wg_encap_decision();
    let frame = inner_v4_frame();
    let (out, _commit) = wg_encap_frame(&frame, inner_v4_meta(), &decision, &state, None)
        .expect("wg_encap_frame must build over stacked QinQ underlay (#20191)");
    assert_eq!(
        &out[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00],
        "WG underlay over QinQ unit must emit 22-byte S-TAG (0x88a8/100) + C-TAG (0x8100/200) (#20191)"
    );
    assert_eq!(out[22] >> 4, 4, "outer IPv4 header must start at offset 22");
}
