//! #19530: sub-1280 tunnel outer-fragmentation delivery (#16512) must include
//! already-fragmented IPv6 inners (first, middle, last, and RFC 6946 atomic
//! fragments) up to 1280 bytes across both WireGuard and GRE IPv4-outer
//! tunnels. After xpf emits PTB(1280) for a >1280B non-TCP IPv6 datagram, a
//! conformant sender fragments to 1280-byte IPv6 fragments; excluding them
//! blackholed every >1280B non-TCP IPv6 datagram forever (RFC 8200 §5).

use super::*;
use crate::afxdp::forwarding_build::build_forwarding_state;
use crate::afxdp::test_fixtures::{native_gre_snapshot, wg_outer_mtu_snapshot};
use crate::afxdp::wg::session::{SessionRole, WgSession};
use crate::afxdp::wg::{WgEngine, WgEngineConfig, WgPeerConfig};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;

const INNER_SRC_V6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
];
const INNER_DST_V6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09,
];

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

fn established_wg_pair(peer_ep: std::net::SocketAddr, peer_cidr: &str) -> (WgEngine, WgEngine) {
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
            allowed_ips: vec!["::/0".parse().unwrap()],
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

/// Build an Ethernet + IPv6 frame of exact IPv6 L3 length `l3_len`, optionally
/// carrying an 8-byte IPv6 Fragment header (`offset_bytes` must be a multiple
/// of 8; `more` sets the M bit).
fn build_ipv6_udp_or_frag_frame(
    l3_len: usize,
    frag: Option<(u16, bool, u32)>,
    fill_byte: u8,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + l3_len);
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x00, 0x25, 0x90, 0x12, 0x34, 0x56]);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    let payload_len = (l3_len - 40) as u16;
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(if frag.is_some() { 44 } else { PROTO_UDP });
    frame.push(64); // hop limit
    frame.extend_from_slice(&INNER_SRC_V6);
    frame.extend_from_slice(&INNER_DST_V6);

    let is_non_first = frag.is_some_and(|(off, _, _)| off > 0);
    if let Some((offset_bytes, more, ident)) = frag {
        assert_eq!(offset_bytes % 8, 0);
        frame.push(PROTO_UDP);
        frame.push(0);
        let word = offset_bytes | u16::from(more);
        frame.extend_from_slice(&word.to_be_bytes());
        frame.extend_from_slice(&ident.to_be_bytes());
    }

    if !is_non_first {
        let l4_start = frame.len();
        let udp_len = (14 + l3_len - l4_start) as u16;
        frame.extend_from_slice(&49152u16.to_be_bytes());
        frame.extend_from_slice(&5353u16.to_be_bytes());
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.resize(14 + l3_len, fill_byte);
        let csum = crate::afxdp::frame::checksum16_ipv6(
            Ipv6Addr::from(INNER_SRC_V6),
            Ipv6Addr::from(INNER_DST_V6),
            PROTO_UDP,
            &frame[l4_start..],
        );
        let csum = if csum == 0 { u16::MAX } else { csum };
        frame[l4_start + 6..l4_start + 8].copy_from_slice(&csum.to_be_bytes());
    } else {
        frame.resize(14 + l3_len, fill_byte);
    }
    frame
}

fn meta_for_v6_frame(frame: &[u8], l4_offset: u16, protocol: u8) -> ForwardPacketMeta {
    let mut meta = ForwardPacketMeta {
        ingress_ifindex: 11,
        l3_offset: 14,
        l4_offset,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol,
        ..ForwardPacketMeta::default()
    };
    meta.flow_src_addr.copy_from_slice(&INNER_SRC_V6);
    meta.flow_dst_addr.copy_from_slice(&INNER_DST_V6);
    meta
}

fn add_v6_ingress_egress(state: &mut ForwardingState) {
    state.egress.insert(
        11,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x16, 0x00, 0x01],
            zone_id: TEST_TRUST_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: Some("2001:db8:1::fe".parse().unwrap()),
        },
    );
}

fn sub1280_wg_state_and_responder(
    underlay_mtu: usize,
) -> (ForwardingState, SessionDecision, WgEngine) {
    let mut snapshot = wg_outer_mtu_snapshot();
    // Set physical underlay reth0.80 (ifindex 12) below 1340 so wg_inner_mtu
    // (1300 - 60 = 1240) is sub-1280 while logical wg0.0 (ifindex 400) keeps
    // its default 1420 MTU.
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .expect("reth0.80 physical underlay")
        .mtu = underlay_mtu as i32;
    let mut state = build_forwarding_state(&snapshot);
    add_v6_ingress_egress(&mut state);
    state.neighbors.insert(
        (12, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
        crate::afxdp::types::NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let (init_engine, resp_engine) = established_wg_pair(peer_ep, "2001:db8:2::/64");
    state.wg_engines.insert(1, Arc::new(init_engine));

    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 400,
            tx_ifindex: 22,
            tunnel_endpoint_id: 1,
            next_hop: None,
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    (state, decision, resp_engine)
}

fn sub1280_gre_state_and_decision(underlay_mtu: usize) -> (ForwardingState, SessionDecision) {
    let mut state = build_forwarding_state(&native_gre_snapshot(false));
    add_v6_ingress_egress(&mut state);
    {
        let ep = state.tunnel_endpoints.get_mut(&1).expect("GRE endpoint");
        ep.outer_family = libc::AF_INET;
        ep.source = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
        ep.destination = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    }
    state.egress.insert(
        12,
        EgressInterface {
            bind_ifindex: 12,
            vlan_id: 80,
            mtu: underlay_mtu,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x50, 0x08],
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 1,
            primary_v4: Some(Ipv4Addr::new(172, 16, 80, 8)),
            primary_v6: None,
        },
    );
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 12,
            egress_ifindex: 362,
            tx_ifindex: 12,
            tunnel_endpoint_id: 1,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
            tx_vlan_id: 80,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 12,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    assert_eq!(
        crate::afxdp::forwarding::native_gre_inner_mtu(&state, &decision),
        underlay_mtu - 24,
        "GRE fixture must derive sub-1280 inner budget from underlay_mtu"
    );
    (state, decision)
}

/// Validate RFC 791 IPv4 outer fragments and reassemble their IPv4 payload.
fn verify_and_reassemble_ipv4_outer(
    fragments: &[Vec<u8>],
    outer_mtu: usize,
    expected_proto: u8,
) -> Vec<u8> {
    assert!(
        fragments.len() >= 2,
        "expected >=2 outer IPv4 fragments at outer_mtu={outer_mtu}, got {}",
        fragments.len()
    );
    let mut reassembled = Vec::new();
    let mut shared_id = None;
    for (i, frag) in fragments.iter().enumerate() {
        let l3 = crate::afxdp::frame::frame_l3_offset(frag).expect("outer l3 offset");
        let ip = &frag[l3..];
        assert_eq!(ip[0], 0x45, "outer fragment {i} must be IPv4 IHL=5");
        let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        assert!(
            total_len <= outer_mtu,
            "outer fragment {i} total_len={total_len} exceeds outer_mtu={outer_mtu}"
        );
        assert_eq!(
            ip.len(),
            total_len,
            "outer fragment {i} length matches IP total_len"
        );
        assert_eq!(ip[9], expected_proto, "outer fragment {i} protocol");
        let id = u16::from_be_bytes([ip[4], ip[5]]);
        assert_ne!(id, 0, "outer fragment {i} Identification must be non-zero");
        assert_eq!(
            *shared_id.get_or_insert(id),
            id,
            "shared outer Identification"
        );
        let word = u16::from_be_bytes([ip[6], ip[7]]);
        assert_eq!(word & 0x4000, 0, "outer fragment {i} must have DF clear");
        assert_eq!(
            (word & 0x1fff) as usize * 8,
            reassembled.len(),
            "outer fragment {i} offset chain"
        );
        let is_last = i + 1 == fragments.len();
        assert_eq!(word & 0x2000 != 0, !is_last, "outer fragment {i} MF flag");
        let payload_len = total_len - 20;
        if !is_last {
            assert_eq!(
                payload_len % 8,
                0,
                "non-last fragment payload must be 8B-aligned"
            );
        }
        assert_eq!(
            crate::afxdp::frame::checksum16(&ip[..20]),
            0,
            "outer fragment {i} IPv4 header checksum"
        );
        reassembled.extend_from_slice(&ip[20..total_len]);
    }
    reassembled
}

#[test]
fn sub1280_wg_delivers_1280_ipv6_first_middle_last_and_atomic_fragments_19530() {
    let _rate_limit = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (state, decision, resp_engine) = sub1280_wg_state_and_responder(1300);
    let ingress = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let cases: [(&str, (u16, bool, u32), u16, u8, u8); 5] = [
        ("first", (0, true, 0x1122_3344), 14 + 48, PROTO_UDP, 0xA1),
        (
            "middle",
            (1232, true, 0x1122_3344),
            14 + 48,
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            0xB2,
        ),
        (
            "middle_zero_l4_offset",
            (1232, true, 0x1122_3344),
            0,
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            0xC3,
        ),
        (
            "last",
            (2464, false, 0x1122_3344),
            14 + 48,
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            0xD4,
        ),
        ("atomic", (0, false, 0x5566_7788), 14 + 48, PROTO_UDP, 0xE5),
    ];

    for (label, frag_spec, l4_off, proto, fill) in cases {
        let frame = build_ipv6_udp_or_frag_frame(1280, Some(frag_spec), fill);
        let meta = meta_for_v6_frame(&frame, l4_off, proto);

        let outcome = compute_forwarded_egress_ptb_with_dynamic(
            &frame,
            meta,
            &decision,
            &state,
            false,
            true,
            &ingress.identity(),
            &recent_exceptions,
            None,
        );
        assert!(
            outcome.ptb_reply.is_none(),
            "{label}: 1280B IPv6 fragment on sub-1280 IPv4-outer WG must not emit PTB(1280)"
        );
        assert!(
            !outcome.mtu_signalled,
            "{label}: 1280B IPv6 fragment must be delivered, not dropped"
        );
        let outer_udp = verify_and_reassemble_ipv4_outer(&outcome.outer_fragments, 1300, PROTO_UDP);
        assert!(
            outer_udp.len() > 8,
            "{label}: reassembled outer must hold UDP+WG record"
        );
        let wg_record = &outer_udp[8..];
        let mut plaintext = vec![0u8; 2048];
        let decap = resp_engine
            .try_decap(wg_record, &mut plaintext)
            .unwrap_or_else(|e| panic!("{label}: WG responder decap failed: {e:?}"));
        let inner = &plaintext[..decap.len];
        assert_eq!(inner.len(), 1280, "{label}: decrypted inner length");
        let mut expected_inner = frame[14..].to_vec();
        expected_inner[7] -= 1; // Hop Limit decremented by 1
        assert_eq!(
            inner,
            expected_inner.as_slice(),
            "{label}: decrypted inner IPv6 fragment must survive outer fragmentation intact"
        );
    }
}

#[test]
fn sub1280_wg_oversize_over_1280_still_emits_ptb_1280_19530() {
    let _rate_limit = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (state, decision, _resp_engine) = sub1280_wg_state_and_responder(1300);
    let ingress = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    for (label, frame, l4_off) in [
        (
            "unfragmented_1400",
            build_ipv6_udp_or_frag_frame(1400, None, 0x33),
            14 + 40,
        ),
        (
            "first_frag_1288",
            build_ipv6_udp_or_frag_frame(1288, Some((0, true, 0x9988_7766)), 0x44),
            14 + 48,
        ),
    ] {
        let meta = meta_for_v6_frame(&frame, l4_off, PROTO_UDP);
        let outcome = compute_forwarded_egress_ptb_with_dynamic(
            &frame,
            meta,
            &decision,
            &state,
            false,
            true,
            &ingress.identity(),
            &recent_exceptions,
            None,
        );
        assert!(
            outcome.outer_fragments.is_empty(),
            "{label}: >1280 IPv6 inner must not take sub-1280 outer-frag path"
        );
        assert!(
            outcome.mtu_signalled,
            "{label}: >1280 inner must be dropped"
        );
        let ptb = outcome
            .ptb_reply
            .unwrap_or_else(|| panic!("{label}: >1280 inner must emit PTB(1280)"));
        let icmp = 14 + 40;
        assert_eq!(ptb[icmp], 2, "{label}: ICMPv6 Packet Too Big");
        assert_eq!(
            u32::from_be_bytes([ptb[icmp + 4], ptb[icmp + 5], ptb[icmp + 6], ptb[icmp + 7]]),
            1280,
            "{label}: PTB must advertise RFC 8200 minimum 1280"
        );
    }
    let engine = state.wg_engines.get(&1).expect("wg engine");
    assert_eq!(
        engine.counters().encap_mtu_drops.load(Ordering::Relaxed),
        0,
        ">1280 inners must fall through to PTB without hitting WG encap_mtu_drops"
    );
}

#[test]
fn sub1280_gre_delivers_1280_ipv6_unfragmented_and_fragments_19530() {
    let _rate_limit = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (state, decision) = sub1280_gre_state_and_decision(1300);
    let ingress = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let cases: [(&str, Option<(u16, bool, u32)>, u16, u8, u8); 4] = [
        ("unfragmented", None, 14 + 40, PROTO_UDP, 0x11),
        (
            "first",
            Some((0, true, 0xCAFE_BABE)),
            14 + 48,
            PROTO_UDP,
            0x22,
        ),
        (
            "middle",
            Some((1232, true, 0xCAFE_BABE)),
            14 + 48,
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            0x33,
        ),
        (
            "atomic",
            Some((0, false, 0xDEAD_BEEF)),
            14 + 48,
            PROTO_UDP,
            0x44,
        ),
    ];

    for (label, frag_spec, l4_off, proto, fill) in cases {
        let frame = build_ipv6_udp_or_frag_frame(1280, frag_spec, fill);
        let meta = meta_for_v6_frame(&frame, l4_off, proto);

        // Non-fragmenting GRE callers must remain guarded against emitting
        // an unfragmented oversize outer frame.
        assert!(
            crate::afxdp::gre::encapsulate_native_gre_frame(&frame, meta, &decision, &state)
                .is_none(),
            "{label}: direct non-fragmenting GRE encap must still refuse 1304 > 1300"
        );

        let outcome = compute_forwarded_egress_ptb_with_dynamic(
            &frame,
            meta,
            &decision,
            &state,
            false,
            true,
            &ingress.identity(),
            &recent_exceptions,
            None,
        );
        assert!(
            outcome.ptb_reply.is_none(),
            "{label}: 1280B IPv6 inner on GRE-1300 must not emit PTB(1280)"
        );
        assert!(
            !outcome.mtu_signalled,
            "{label}: 1280B IPv6 inner on GRE-1300 must be delivered"
        );
        let outer_gre = verify_and_reassemble_ipv4_outer(&outcome.outer_fragments, 1300, PROTO_GRE);
        assert_eq!(outer_gre.len(), 4 + 1280, "{label}: GRE(4) + IPv6(1280)");
        assert_eq!(
            &outer_gre[0..4],
            &[0x00, 0x00, 0x86, 0xdd],
            "{label}: GRE IPv6 header"
        );
        let mut expected_inner = frame[14..].to_vec();
        expected_inner[7] -= 1;
        assert_eq!(
            &outer_gre[4..],
            expected_inner.as_slice(),
            "{label}: reassembled GRE inner must match original with Hop Limit decremented"
        );
    }

    // Negative control: an IPv6-outer GRE tunnel cannot fragment the outer
    // header in transit (RFC 8200 §4.5) and must still fall through to
    // PTB(1280)+drop even for a 1280-byte IPv6 fragment.
    let (mut v6_outer_state, v6_outer_decision) = sub1280_gre_state_and_decision(1300);
    {
        let ep = v6_outer_state
            .tunnel_endpoints
            .get_mut(&1)
            .expect("GRE endpoint");
        ep.outer_family = libc::AF_INET6;
        ep.source = IpAddr::V6("2001:559:8585:80::8".parse().unwrap());
        ep.destination = IpAddr::V6("2001:559:8585:80::1".parse().unwrap());
    }
    let frag_frame = build_ipv6_udp_or_frag_frame(1280, Some((0, true, 0xABCD_1234)), 0x55);
    let frag_meta = meta_for_v6_frame(&frag_frame, 14 + 48, PROTO_UDP);
    let v6_outcome = compute_forwarded_egress_ptb_with_dynamic(
        &frag_frame,
        frag_meta,
        &v6_outer_decision,
        &v6_outer_state,
        false,
        true,
        &ingress.identity(),
        &recent_exceptions,
        None,
    );
    assert!(
        v6_outcome.outer_fragments.is_empty(),
        "IPv6-outer GRE must not produce outer fragments"
    );
    assert!(
        v6_outcome.mtu_signalled,
        "IPv6-outer GRE sub-1280 must fall through to PTB+drop"
    );
    assert!(
        v6_outcome.ptb_reply.is_some(),
        "IPv6-outer GRE sub-1280 first fragment must emit PTB(1280)"
    );
}

#[test]
fn sub1280_enqueue_pending_forwards_delivers_only_outer_fragments_19530() {
    let _rate_limit = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let frag_ident = 0x1357_2468u32;
    let frame = build_ipv6_udp_or_frag_frame(1280, Some((0, true, frag_ident)), 0x77);

    let (wg_state, wg_decision, _resp) = sub1280_wg_state_and_responder(1300);
    let (gre_state, gre_decision) = sub1280_gre_state_and_decision(1300);

    for (label, state, decision, expected_proto) in [
        ("wg", wg_state, wg_decision, PROTO_UDP),
        ("gre", gre_state, gre_decision, PROTO_GRE),
    ] {
        let egress_bind_ifindex = decision.resolution.tx_ifindex;
        let mut request = test_live_forward_request_for_frame(frame.len(), decision);
        request.meta = meta_for_v6_frame(&frame, 14 + 48, PROTO_UDP);
        let overlap_key = crate::fragment_overlap::OverlapKey {
            addr_family: libc::AF_INET6 as u8,
            src: IpAddr::V6(Ipv6Addr::from(INNER_SRC_V6)),
            dst: IpAddr::V6(Ipv6Addr::from(INNER_DST_V6)),
            ident: frag_ident,
            protocol: PROTO_UDP,
            routing_domain: 0,
            ingress_zone: 0,
            fairness_origin: None,
        };
        let mut overlap_res = state.nat64.frag_overlap.check_and_record_fragment_detailed(
            overlap_key,
            0,
            1232,
            true,
            1_000,
            &crate::fragment_overlap::FRAG_OVERLAP_DROPPED,
        );
        let admission = overlap_res.admission.take().expect("overlap admission");
        request.overlap_admissions = Some(Box::new(crate::fragment_overlap::OverlapAdmissionTokens::new(
            state.nat64.frag_overlap.clone(),
            Some(admission),
            None,
        )));

        let mut bindings = vec![
            BindingWorker::new_for_mirror_test(0, 0, 11, 0),
            BindingWorker::new_for_mirror_test(1, 0, egress_bind_ifindex, 0),
        ];
        unsafe { bindings[0].umem.area().slice_mut_unchecked(0, frame.len()) }
            .expect("ingress frame")
            .copy_from_slice(&frame);
        let lookup = WorkerBindingLookup::from_bindings(&bindings);
        let mirror_targets = MirrorTargetMap::default();
        let mut pending = vec![request];
        let mut post_recycles = Vec::new();
        let ingress_ident = bindings[0].identity();
        let ingress_live = &*bindings[0].live as *const BindingLiveState;
        let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
            Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
            BTreeMap::new();
        let mut dbg = DebugPollCounters::default();
        let mut counters = BatchCounters::default();

        let (left, rest) = bindings.split_at_mut(0);
        let (ingress, right) = rest.split_first_mut().expect("ingress binding");
        enqueue_pending_forwards(
            left,
            0,
            ingress,
            right,
            &lookup,
            &mirror_targets,
            &mut pending,
            &mut post_recycles,
            1,
            &state,
            None,
            &ingress_ident,
            unsafe { &*ingress_live },
            None,
            &local_tunnel_deliveries,
            &recent_exceptions,
            &mut dbg,
            &mut counters,
            0,
            &worker_commands_by_id,
        );

        assert!(
            bindings[0].tx_pipeline.pending_tx_local.is_empty(),
            "{label}: ingress must not receive a PTB reply"
        );
        assert_eq!(
            ingress_recycled_count(&bindings[0]),
            1,
            "{label}: ingress descriptor must be recycled exactly once"
        );
        assert_eq!(
            bindings[1].tx_pipeline.pending_tx_local.len(),
            2,
            "{label}: egress must receive ONLY the 2 outer fragments (no duplicate whole frame)"
        );
        assert!(
            bindings[1].tx_pipeline.pending_tx_local[0]
                .overlap_admissions
                .is_some(),
            "{label}: first outer fragment must carry fragment-overlap admission tokens"
        );
        assert!(
            bindings[1].tx_pipeline.pending_tx_local[1]
                .overlap_admissions
                .is_none(),
            "{label}: tail outer fragment must not duplicate overlap admission tokens"
        );
        bindings[1].tx_pipeline.pending_tx_local[0]
            .overlap_admissions
            .take()
            .expect("tokens on frag 0")
            .commit();
        let queued: Vec<Vec<u8>> = bindings[1]
            .tx_pipeline
            .pending_tx_local
            .iter()
            .map(|req| req.bytes.to_vec())
            .collect();
        assert!(
            bindings[1].tx_pipeline.pending_tx_prepared.is_empty(),
            "{label}: no prepared whole frame may be queued alongside outer fragments"
        );
        let _ = verify_and_reassemble_ipv4_outer(&queued, 1300, expected_proto);
        if label == "wg" {
            let engine = state.wg_engines.get(&1).expect("wg engine");
            assert_eq!(
                engine.counters().encap_packets.load(Ordering::Relaxed),
                1,
                "wg: encap_packets must commit once all outer fragments enqueue cleanly"
            );
        }
        let exceptions: Vec<String> = recent_exceptions
            .lock()
            .expect("exceptions")
            .iter()
            .map(|e| e.reason().to_string())
            .collect();
        assert!(
            exceptions.is_empty(),
            "{label}: no build/MTU exceptions expected on clean sub-1280 delivery, got {exceptions:?}"
        );
    }
}

/// R1 BLOCKER-1 regression: a NAT64+tunnel flow carrying a NAT64-ineligible
/// 1280-byte IPv6 packet (AH proto 51 or Routing Header with segments_left>0,
/// where `v6_to_v4_output_len` returns `None`) MUST NOT enter
/// `build_sub1280_tunnel_outer_fragments` and leak untranslated raw IPv6 onto
/// the tunnel.
#[test]
fn sub1280_v6_to_v4_translated_tunnel_never_leaks_raw_ipv6_19530() {
    let _rate_limit = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (wg_state, mut wg_decision, _resp) = sub1280_wg_state_and_responder(1300);
    // GRE-1270 => tunnel_inner = 1246, NAT64 v6->v4 inner MTU = 1246 + 20 = 1266 < 1280.
    // WG-1300  => tunnel_inner = 1240, NAT64 v6->v4 inner MTU = 1240 + 20 = 1260 < 1280.
    let (gre_state, mut gre_decision) = sub1280_gre_state_and_decision(1270);
    for d in [&mut wg_decision, &mut gre_decision] {
        d.nat.nat64 = true;
        d.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
        d.nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)));
    }
    let ingress = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    // 1) 1280B IPv6 with AH (next-header 51): NAT64 refuses translation.
    let mut ah_frame = build_ipv6_udp_or_frag_frame(1280, None, 0x61);
    ah_frame[14 + 6] = 51; // AH
    ah_frame[14 + 40] = PROTO_UDP;
    ah_frame[14 + 41] = 1; // (1 + 2) * 4 = 12B AH header

    // 2) 1280B IPv6 with Routing Header (next-header 43, segments_left = 1).
    let mut rh_frame = build_ipv6_udp_or_frag_frame(1280, None, 0x62);
    rh_frame[14 + 6] = 43; // Routing Header
    rh_frame[14 + 40] = PROTO_UDP;
    rh_frame[14 + 41] = 0; // 8B Routing Header
    rh_frame[14 + 42] = 0; // routing type
    rh_frame[14 + 43] = 1; // segments_left = 1 -> NAT64 ineligible

    for (pkt_label, frame, l4_off) in [
        ("ah", &ah_frame, (14 + 40 + 12) as u16),
        ("rh_seg_left", &rh_frame, (14 + 40 + 8) as u16),
    ] {
        let meta = meta_for_v6_frame(frame, l4_off, PROTO_UDP);
        for (tun_label, state, decision) in [
            ("gre", &gre_state, &gre_decision),
            ("wg", &wg_state, &wg_decision),
        ] {
            let outcome = compute_forwarded_egress_ptb_with_dynamic(
                frame,
                meta,
                decision,
                state,
                true,
                true,
                &ingress.identity(),
                &recent_exceptions,
                None,
            );
            assert!(
                outcome.outer_fragments.is_empty(),
                "{tun_label}/{pkt_label}: NAT64+tunnel must never leak raw IPv6 via sub-1280 outer_fragments"
            );
            assert!(
                outcome.mtu_signalled,
                "{tun_label}/{pkt_label}: ineligible NAT64+tunnel 1280B packet must keep PTB+drop"
            );
            assert!(
                build_sub1280_tunnel_outer_fragments(frame, meta, decision, state, None, None)
                    .is_none(),
                "{tun_label}/{pkt_label}: build_sub1280_tunnel_outer_fragments must fail closed on decision.nat.nat64"
            );
        }
    }
}

/// R1 MAJOR-1 regression: an IPv6 packet with 7 extension headers followed by
/// an 8th non-first Fragment header hits `ExtChainOutcome::OverLimit` while
/// recording `non_first_fragment_offset_seen = true`. With `meta.l4_offset == 0`,
/// `build_forwarded_frame_into_from_frame` must fail closed (`None`) instead of
/// accepting `None => 0`. A 6-ext + 7th non-first Fragment control builds.
#[test]
fn sub1280_ipv6_overlimit_ext_chain_nonfirst_fails_closed_19530() {
    fn make_chain_with_nonfirst_frag(num_dest_opts: usize) -> Vec<u8> {
        let payload_len = (num_dest_opts * 8 + 8 + 64) as u16;
        let mut frame = Vec::with_capacity(14 + 40 + payload_len as usize);
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame.extend_from_slice(&[0x00, 0x25, 0x90, 0x12, 0x34, 0x56]);
        frame.extend_from_slice(&0x86ddu16.to_be_bytes());
        frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(&payload_len.to_be_bytes());
        frame.push(if num_dest_opts > 0 { 60 } else { 44 });
        frame.push(64);
        frame.extend_from_slice(&INNER_SRC_V6);
        frame.extend_from_slice(&INNER_DST_V6);
        for i in 0..num_dest_opts {
            let next = if i + 1 < num_dest_opts { 60 } else { 44 };
            frame.extend_from_slice(&[next, 0, 1, 4, 0, 0, 0, 0]);
        }
        // Non-first Fragment header: next=UDP, offset=1232, M=1.
        frame.push(PROTO_UDP);
        frame.push(0);
        frame.extend_from_slice(&(1232u16 | 1).to_be_bytes());
        frame.extend_from_slice(&0x4242_4242u32.to_be_bytes());
        frame.resize(frame.len() + 64, 0xAB);
        frame
    }

    let decision = test_forwarding_decision_to_bound_ifindex(22);
    let forwarding = test_forwarding_with_egress_mtu(1500);

    // 7 DestOpts + 8th non-first Fragment => OverLimit with non_first_fragment_offset_seen=true.
    let overlimit = make_chain_with_nonfirst_frag(7);
    let walk = crate::afxdp::frame::walk_ipv6_ext_chain(&overlimit[14..], 0);
    assert_eq!(
        walk.outcome,
        crate::afxdp::frame::ExtChainOutcome::OverLimit
    );
    assert!(walk.non_first_fragment_offset_seen);
    let meta = meta_for_v6_frame(&overlimit, 0, crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
    let mut out = vec![0u8; overlimit.len() + 4];
    assert!(
        crate::afxdp::frame::build_forwarded_frame_into_from_frame(
            &mut out,
            &overlimit,
            meta,
            &decision,
            &forwarding,
            false,
            None,
        )
        .is_none(),
        "OverLimit 8th-header non-first IPv6 fragment must fail closed when l4_offset == 0"
    );

    // Positive control: 6 DestOpts + 7th non-first Fragment => NonFirstFragment (valid).
    let valid = make_chain_with_nonfirst_frag(6);
    let valid_walk = crate::afxdp::frame::walk_ipv6_ext_chain(&valid[14..], 0);
    assert_eq!(
        valid_walk.outcome,
        crate::afxdp::frame::ExtChainOutcome::NonFirstFragment
    );
    let valid_meta = meta_for_v6_frame(&valid, 0, crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
    let mut valid_out = vec![0u8; valid.len() + 4];
    assert!(
        crate::afxdp::frame::build_forwarded_frame_into_from_frame(
            &mut valid_out,
            &valid,
            valid_meta,
            &decision,
            &forwarding,
            false,
            None,
        )
        .is_some(),
        "valid 7-header non-first IPv6 fragment must build when l4_offset == 0"
    );
}

/// R1 MINOR-3 regression: a sub-1280 IPv6-outer WireGuard tunnel cannot
/// fragment the outer header in transit (RFC 8200 §4.5) and must keep
/// PTB(1280)+drop without bumping `encap_mtu_drops` or committing `encap_packets`.
#[test]
fn sub1280_wg_ipv6_outer_keeps_ptb_1280_without_encap_commit_19530() {
    let _rate_limit = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0].mtu = 1300;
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
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "2001:db8:113::/48".to_string(),
        next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
        ..Default::default()
    });
    snap.tunnel_endpoints[0].outer_family = "inet6".to_string();
    snap.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
    snap.tunnel_endpoints[0].source = "2001:559:8585:80::8".to_string();
    snap.tunnel_endpoints[0].destination = "2001:db8:113::7".to_string();
    snap.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips = vec!["2001:db8:2::/64".to_string()];
    snap.tunnel_endpoints[0].wg_peers[0].wg_endpoint = "[2001:db8:113::7]:51820".to_string();

    let mut state = build_forwarding_state(&snap);
    add_v6_ingress_egress(&mut state);
    state.neighbors.insert(
        (12, IpAddr::V6("2001:559:8585:80::1".parse().unwrap())),
        crate::afxdp::types::NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
    let peer_ep: std::net::SocketAddr = "[2001:db8:113::7]:51820".parse().unwrap();
    let (init_engine, _resp_engine) = established_wg_pair(peer_ep, "2001:db8:2::/64");
    state.wg_engines.insert(1, Arc::new(init_engine));

    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 400,
            tx_ifindex: 22,
            tunnel_endpoint_id: 1,
            next_hop: None,
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    let ingress = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let frame = build_ipv6_udp_or_frag_frame(1280, Some((0, true, 0x8877_6655)), 0x99);
    let meta = meta_for_v6_frame(&frame, 14 + 48, PROTO_UDP);

    let outcome = compute_forwarded_egress_ptb_with_dynamic(
        &frame,
        meta,
        &decision,
        &state,
        false,
        true,
        &ingress.identity(),
        &recent_exceptions,
        None,
    );
    assert!(
        outcome.outer_fragments.is_empty(),
        "IPv6-outer WG must not produce outer fragments"
    );
    assert!(
        outcome.outer_wg_commit.is_none(),
        "IPv6-outer WG must not produce a deferred WG encap commit"
    );
    assert!(
        outcome.mtu_signalled,
        "IPv6-outer WG sub-1280 must fall through to PTB+drop"
    );
    let ptb = outcome
        .ptb_reply
        .expect("IPv6-outer WG first fragment must emit PTB(1280)");
    let icmp = 14 + 40;
    assert_eq!(ptb[icmp], 2, "ICMPv6 Packet Too Big");
    assert_eq!(
        u32::from_be_bytes([ptb[icmp + 4], ptb[icmp + 5], ptb[icmp + 6], ptb[icmp + 7]]),
        1280,
        "PTB must advertise 1280"
    );
    let engine = state.wg_engines.get(&1).expect("wg engine");
    assert_eq!(
        engine.counters().encap_mtu_drops.load(Ordering::Relaxed),
        0,
        "IPv6-outer WG pre-check must return before bumping encap_mtu_drops"
    );
    assert_eq!(
        engine.counters().encap_packets.load(Ordering::Relaxed),
        0,
        "IPv6-outer WG must commit zero encap_packets"
    );
}

/// R1 MAJOR-1 (Seat 3) regression:
/// 1) `retry_pending_neigh` enforces the `#1873 R-E` fence on any parked
///    tunnel-marked entry (dropped + counted, never emitted plaintext).
/// 2) `enqueue_replayed_outer_fragments` (the neighbor-replay outer-fragment
///    delivery helper) enqueues 2 DF-clear outer fragments by value, attaches
///    retry fragment-overlap admission tokens ONLY to fragment 0 (`Some` on
///    frag 0, `None` on frag 1), and commits deferred WG `encap_packets` once
///    enqueued.
#[test]
fn sub1280_retry_pending_neigh_delivers_gre_outer_frags_and_overlap_19530() {
    let _rate_limit = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (gre_state, mut parked_decision) = sub1280_gre_state_and_decision(1300);
    let next_hop = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1));
    parked_decision.resolution.disposition = ForwardingDisposition::MissingNeighbor;
    parked_decision.resolution.neighbor_mac = None;
    let key = (parked_decision.resolution.egress_ifindex, next_hop);

    let frag_ident = 0x3141_5926u32;
    let frame = build_ipv6_udp_or_frag_frame(1280, Some((0, true, frag_ident)), 0x5A);
    let meta: UserspaceDpMeta = meta_for_v6_frame(&frame, 14 + 48, PROTO_UDP).into();

    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, parked_decision.resolution.tx_ifindex, 0),
    ];
    unsafe {
        bindings[0]
            .umem
            .area()
            .slice_mut_unchecked(0, frame.len())
            .expect("ingress frame")
            .copy_from_slice(&frame);
    }
    let queued_ns = 1_000_000_000u64;
    bindings[0].pending_neigh.insert(
        key,
        crate::afxdp::PendingNeighPacket {
            addr: 0,
            desc: XdpDesc {
                addr: 0,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            fabric_ingress_zone: None,
            decision: parked_decision,
            flow_key: None,
            queued_ns,
            probe_attempts: 0,
            dpi_app_id: 0,
        },
    );
    bindings[0].pending_neigh_schedule.arm(
        key,
        crate::afxdp::neigh_schedule::next_due_for_pending(
            queued_ns,
            queued_ns,
            0,
            crate::afxdp::PENDING_NEIGH_TIMEOUT_NS,
            crate::afxdp::neighbor_dispatch::PROBE_SCHEDULE_NS,
        ),
    );
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    dynamic_neighbors.insert(
        key,
        crate::afxdp::types::NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        },
    );
    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let mut counters = BatchCounters::default();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut dbg = DebugPollCounters::default();

    crate::afxdp::neighbor_dispatch::retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &binding_lookup,
        &mirror_targets,
        &gre_state,
        &dynamic_neighbors,
        None,
        queued_ns + 100,
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut counters,
        &recent_exceptions,
        &mut dbg,
    );

    assert!(
        bindings[0].pending_neigh.is_empty(),
        "resolved neighbor replay must consume the parked entry"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.front(),
        Some(&0),
        "fenced ingress descriptor must be recycled once"
    );
    assert_eq!(
        bindings[0]
            .live
            .tunnel_encap_unresolved_drops
            .load(Ordering::Relaxed),
        1,
        "#1873 R-E defense-in-depth must drop parked tunnel-marked entries rather than TX plaintext"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_local.is_empty(),
        "fenced parked tunnel entry must not leak onto egress"
    );

    // Now directly drive `enqueue_replayed_outer_fragments` for both GRE-1300
    // and WG-1300 outcomes produced by `compute_forwarded_egress_ptb_with_dynamic`.
    let (gre_state2, gre_decision) = sub1280_gre_state_and_decision(1300);
    let (wg_state, wg_decision, _resp) = sub1280_wg_state_and_responder(1300);
    let ingress_ident = bindings[0].identity();

    for (label, state, decision, expected_proto) in [
        ("gre", gre_state2, gre_decision, PROTO_GRE),
        ("wg", wg_state, wg_decision, PROTO_UDP),
    ] {
        let outcome = compute_forwarded_egress_ptb_with_dynamic(
            &frame,
            meta.into(),
            &decision,
            &state,
            false,
            true,
            &ingress_ident,
            &recent_exceptions,
            None,
        );
        assert_eq!(
            outcome.outer_fragments.len(),
            2,
            "{label}: expected 2 outer fragments from sub-1280 dispatcher"
        );
        let overlap_key = crate::fragment_overlap::OverlapKey {
            addr_family: libc::AF_INET6 as u8,
            src: IpAddr::V6(Ipv6Addr::from(INNER_SRC_V6)),
            dst: IpAddr::V6(Ipv6Addr::from(INNER_DST_V6)),
            ident: frag_ident,
            protocol: PROTO_UDP,
            routing_domain: 0,
            ingress_zone: 0,
            fairness_origin: None,
        };
        let mut overlap_res = state.nat64.frag_overlap.check_and_record_fragment_detailed(
            overlap_key,
            0,
            1232,
            true,
            2_000,
            &crate::fragment_overlap::FRAG_OVERLAP_DROPPED,
        );
        let admission = overlap_res
            .admission
            .take()
            .expect("retry overlap admission");
        let mut tokens = Some(Box::new(crate::fragment_overlap::OverlapAdmissionTokens::new(
            state.nat64.frag_overlap.clone(),
            Some(admission),
            None,
        )));
        let mut target =
            BindingWorker::new_for_mirror_test(1, 0, decision.resolution.tx_ifindex, 0);
        let ctx = crate::afxdp::neighbor_dispatch::OuterFragReplayTarget {
            forwarding: &state,
            decision: &decision,
            meta,
            flow_key: None,
            cos_queue_id: None,
            dscp_rewrite: None,
            mirror_targets: None,
        };
        let mut replay_dbg = DebugPollCounters::default();
        crate::afxdp::neighbor_dispatch::enqueue_replayed_outer_fragments(
            &mut target,
            outcome.outer_fragments,
            outcome.outer_wg_commit,
            &mut tokens,
            &ctx,
            &mut replay_dbg,
        );
        assert!(
            tokens.is_none(),
            "{label}: overlap tokens must be moved onto frag 0"
        );
        assert_eq!(
            target.tx_pipeline.pending_tx_local.len(),
            2,
            "{label}: replay helper must enqueue 2 outer fragments"
        );
        assert!(
            target.tx_pipeline.pending_tx_local[0]
                .overlap_admissions
                .is_some(),
            "{label}: frag 0 must own retry overlap admission tokens"
        );
        assert!(
            target.tx_pipeline.pending_tx_local[1]
                .overlap_admissions
                .is_none(),
            "{label}: frag 1 must carry None for overlap admission tokens"
        );
        target.tx_pipeline.pending_tx_local[0]
            .overlap_admissions
            .take()
            .expect("tokens on frag 0")
            .commit();
        let queued: Vec<Vec<u8>> = target
            .tx_pipeline
            .pending_tx_local
            .iter()
            .map(|req| req.bytes.to_vec())
            .collect();
        let reassembled = verify_and_reassemble_ipv4_outer(&queued, 1300, expected_proto);
        if label == "gre" {
            assert_eq!(reassembled.len(), 4 + 1280);
            assert_eq!(&reassembled[0..4], &[0x00, 0x00, 0x86, 0xdd]);
            let mut expected_inner = frame[14..].to_vec();
            expected_inner[7] -= 1;
            assert_eq!(&reassembled[4..], expected_inner.as_slice());
        } else {
            let engine = state.wg_engines.get(&1).expect("wg engine");
            assert_eq!(
                engine.counters().encap_packets.load(Ordering::Relaxed),
                1,
                "wg: replay enqueue helper must commit encap_packets after TX admission"
            );
        }
    }
}
